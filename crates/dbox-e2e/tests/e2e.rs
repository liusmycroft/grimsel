use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use dbox_node::{ClientError, DistributedBoxNode, NodeConfig, PdpClient, PdpClientConfig};
use dbox_proto::{
    ACTION_FS_READ, ACTION_HTTP_REQUEST, ACTION_NET_CONNECT, ACTION_SHELL_EXEC, ApiError,
    DEFAULT_GROUP_ID, DecideRequest, DecideResponse, DecisionKind, Event, EventsQuery,
    FS_READ_OPERATION_TYPE, KIND_ERROR, KIND_REQUEST, KIND_RESPONSE, NodeIdentity, Value,
    build_event, entity_value, error_code, event_from_json, event_to_json,
};
use dbox_server::{
    AuthConfig, EgressBudgetConfig, PdpConfig, PdpError, PdpService, RetentionConfig, ScopedToken,
    build_router, build_router_with_auth,
};
use egress_gateway::MitmConfig;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

const UPSTREAM_HOST: &str = "upstream.budget.test";

const EGRESS_BYTE_BUDGET_E2E_POLICY: &str =
    include_str!("../../../../grimsel-box/crates/policy/tests/policies/egress_byte_budget_e2e.dw");

const CROSS_AGENT_RISK_EXAMPLE: &str = include_str!("../../../examples/cross_agent_risk.dw");
const SHARED_EGRESS_BUDGET_EXAMPLE: &str =
    include_str!("../../../examples/shared_egress_budget.dw");

const ENV_RISK_POLICY: &str = r#"
@id("allow_shell_exec")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("allow_project_read")
permit (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "~" ||
    context.input.path == "~/proj" ||
    context.input.path like "~/proj/*"
};

@id("forbid_env_read")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "~/proj/.env" };

@id("forbid_shell_after_env_read")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {
    formerly within 60s Box::Action::"fs:read"::request{ input.path: "~/proj/.env" }
};
"#;

async fn spawn_pdp_server(config: PdpConfig) -> (String, JoinHandle<()>, oneshot::Sender<()>) {
    spawn_pdp_server_with_router(config, true, build_router).await
}

async fn spawn_pdp_server_with_service(
    config: PdpConfig,
) -> (String, Arc<PdpService>, JoinHandle<()>, oneshot::Sender<()>) {
    let slot = Arc::new(std::sync::Mutex::new(None));
    let slot_capture = Arc::clone(&slot);
    let (url, handle, shutdown) = spawn_pdp_server_with_router(config, false, move |service| {
        *slot_capture.lock().unwrap() = Some(Arc::clone(&service));
        build_router(service)
    })
    .await;
    let service = slot.lock().unwrap().take().expect("captured pdp service");
    (url, service, handle, shutdown)
}

async fn spawn_pdp_server_with_auth(
    config: PdpConfig,
    auth: AuthConfig,
) -> (String, JoinHandle<()>, oneshot::Sender<()>) {
    spawn_pdp_server_with_router(config, true, move |service| {
        build_router_with_auth(service, auth)
    })
    .await
}

async fn outage_gate(State(outage): State<Arc<AtomicBool>>, req: Request, next: Next) -> Response {
    if outage.load(Ordering::SeqCst) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                "simulated pdp outage",
            )),
        )
            .into_response();
    }
    next.run(req).await
}

async fn spawn_pdp_server_with_outage(
    config: PdpConfig,
    outage: Arc<AtomicBool>,
) -> (String, JoinHandle<()>, oneshot::Sender<()>) {
    spawn_pdp_server_with_router(config, true, move |service| {
        build_router(service).layer(middleware::from_fn_with_state(outage, outage_gate))
    })
    .await
}

async fn spawn_pdp_server_with_router<F>(
    config: PdpConfig,
    wait_for_storage_close: bool,
    make_router: F,
) -> (String, JoinHandle<()>, oneshot::Sender<()>)
where
    F: FnOnce(Arc<PdpService>) -> Router,
{
    let service = tokio::task::spawn_blocking(move || PdpService::open(config))
        .await
        .expect("spawn_blocking open pdp service")
        .expect("open pdp service");
    let service = Arc::new(service);
    let wait_closed = wait_for_storage_close.then(|| service.debug_storage_close_waiter());
    let router = make_router(service);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind pdp listener");
    let addr = listener.local_addr().expect("pdp listener local_addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("pdp server exited with error");
        if let Some(wait_closed) = wait_closed {
            tokio::task::spawn_blocking(move || wait_closed())
                .await
                .expect("wait for pdp storage close");
        }
    });
    (format!("http://{addr}"), handle, shutdown_tx)
}

async fn upstream_post(State(hits): State<Arc<AtomicUsize>>, body: String) -> &'static str {
    let _ = body.len();
    hits.fetch_add(1, Ordering::SeqCst);
    "ok"
}

async fn spawn_upstream_http_server() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    JoinHandle<()>,
    oneshot::Sender<()>,
) {
    let hits = Arc::new(AtomicUsize::new(0));
    let router = Router::new()
        .route("/upload", post(upstream_post))
        .with_state(Arc::clone(&hits));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream listener");
    let addr = listener.local_addr().expect("upstream local_addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("upstream server exited with error");
    });
    (addr, hits, handle, shutdown_tx)
}

async fn shutdown_server(shutdown_tx: oneshot::Sender<()>, handle: JoinHandle<()>) {
    let _ = shutdown_tx.send(());
    handle.await.expect("server task should exit cleanly");
}

fn make_temp_home() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("create temp home");
    let canonical = std::fs::canonicalize(dir.path()).expect("canonicalize temp home");
    (dir, canonical)
}

fn write_proj_file(home: &Path, name: &str, content: &str) -> PathBuf {
    let proj = home.join("proj");
    std::fs::create_dir_all(&proj).expect("create proj dir");
    let path = proj.join(name);
    std::fs::write(&path, content).expect("write proj file");
    path
}

fn node_config(
    pdp_url: &str,
    agent_id: &str,
    group_id: &str,
    home: &Path,
    egress: Option<MitmConfig>,
) -> NodeConfig {
    let mut cfg = NodeConfig::new(pdp_url, agent_id);
    cfg.group_id = group_id.to_string();
    cfg.home = Some(home.to_path_buf());
    cfg.binds = vec![(home.to_path_buf(), home.to_string_lossy().into_owned())];
    cfg.egress = egress;
    cfg.auth_token = None;
    cfg
}

fn make_pdp_client(pdp_url: &str, auth_token: Option<&str>) -> PdpClient {
    let mut cfg = PdpClientConfig::new(pdp_url);
    cfg.auth_token = auth_token.map(str::to_string);
    PdpClient::new(cfg).expect("create pdp client")
}

fn egress_config_for_upstream() -> MitmConfig {
    MitmConfig {
        dns_overrides: vec![(UPSTREAM_HOST.to_string(), IpAddr::V4(Ipv4Addr::LOCALHOST))],
        ..MitmConfig::default()
    }
}

async fn pdp_blocking<T, F>(client: &PdpClient, f: F) -> Result<T, ClientError>
where
    T: Send + 'static,
    F: FnOnce(&PdpClient) -> Result<T, ClientError> + Send + 'static,
{
    let client = client.clone();
    tokio::task::spawn_blocking(move || f(&client))
        .await
        .expect("spawn_blocking pdp call")
}

fn shell_exec_request_event(
    agent_id: &str,
    group_id: &str,
    request_id: &str,
    command: &str,
    program: &str,
    arg1: &str,
    cwd: &str,
) -> Event {
    build_event(
        &NodeIdentity::new(agent_id, group_id),
        ACTION_SHELL_EXEC,
        KIND_REQUEST,
        request_id,
        &[
            ("command", Value::String(command.to_string())),
            ("program", Value::String(program.to_string())),
            ("arg1", Value::String(arg1.to_string())),
            ("arg_count", Value::Int(1)),
            ("cwd", Value::String(cwd.to_string())),
        ],
        None,
    )
}

fn fs_read_request_event(agent_id: &str, group_id: &str, request_id: &str, path: &str) -> Event {
    build_event(
        &NodeIdentity::new(agent_id, group_id),
        ACTION_FS_READ,
        KIND_REQUEST,
        request_id,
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

fn net_connect_event(agent_id: &str, group_id: &str, kind: &str, request_id: &str) -> Event {
    build_event(
        &NodeIdentity::new(agent_id, group_id),
        ACTION_NET_CONNECT,
        kind,
        request_id,
        &[
            ("host", Value::String(UPSTREAM_HOST.to_string())),
            ("port", Value::Int(443)),
            ("ip4", Value::String("127.0.0.1".to_string())),
        ],
        None,
    )
}

fn http_request_event(
    agent_id: &str,
    group_id: &str,
    kind: &str,
    request_id: &str,
    body_bytes: i64,
) -> Event {
    let outputs = [("status", Value::Int(200))];
    build_event(
        &NodeIdentity::new(agent_id, group_id),
        ACTION_HTTP_REQUEST,
        kind,
        request_id,
        &[
            ("host", Value::String(UPSTREAM_HOST.to_string())),
            ("port", Value::Int(443)),
            ("method", Value::String("POST".to_string())),
            ("path", Value::String("/upload".to_string())),
            ("body_bytes", Value::Int(body_bytes)),
            ("intercepted", Value::Bool(true)),
        ],
        (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
    )
}

fn assert_determining_policy(resp: &DecideResponse, expected_id: &str) {
    assert!(
        resp.determining_policies
            .iter()
            .any(|rule| rule.id == expected_id),
        "expected `{expected_id}` in determining_policies, got {:?}",
        resp.determining_policies
    );
}

fn assert_server_error<T: Debug>(
    result: Result<T, ClientError>,
    expected_status: u16,
    expected_code: &str,
    label: &str,
) {
    match result {
        Err(ClientError::ServerError {
            status,
            code,
            message,
            ..
        }) => {
            assert_eq!(
                status, expected_status,
                "{label}: expected HTTP {expected_status}, got {status} ({code}: {message})"
            );
            assert_eq!(
                code, expected_code,
                "{label}: expected {expected_code}, got {code} ({message})"
            );
        }
        other => panic!(
            "{label}: expected ServerError({expected_status} {expected_code}), got {other:?}"
        ),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_1_cross_agent_risk_event_blocks_peer() {
    let (_tmp, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "API_SECRET=top-secret-value\n");

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(ENV_RISK_POLICY.to_string()),
        ..PdpConfig::default()
    })
    .await;

    let node_a = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-a",
        DEFAULT_GROUP_ID,
        &home,
        None,
    ))
    .expect("create agent-a");
    let node_b = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-b",
        DEFAULT_GROUP_ID,
        &home,
        None,
    ))
    .expect("create agent-b");

    // Step 1: Agent B executes `echo before` successfully before any risk event.
    let before = node_b
        .run_shell("echo before")
        .await
        .expect("agent-b echo before");
    assert_eq!(before.status, 0, "stderr: {}", before.stderr);
    assert!(
        before.stdout.contains("before"),
        "stdout: {}",
        before.stdout
    );

    // Step 2: Agent A attempts to read `~/proj/.env` and is denied; PDP records `fs:read::request`.
    let read_env = node_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("agent-a cat .env");
    assert_ne!(read_env.status, 0, "reading .env must be denied");
    assert!(!read_env.stdout.contains("top-secret-value"));

    let events = pdp_blocking(node_a.pdp_client(), |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-a".to_string()),
            action: Some(ACTION_FS_READ.to_string()),
            kind: Some(KIND_REQUEST.to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("query events after .env attempt");
    assert!(
        events.events.iter().any(|item| {
            item.agent_id == "agent-a"
                && item.group_id == DEFAULT_GROUP_ID
                && item.action == ACTION_FS_READ
                && item.kind == KIND_REQUEST
        }),
        "expected agent-a fs:read request event, got {:?}",
        events.events
    );

    // Step 3: Agent B's `echo after` is immediately blocked by the temporal forbid rule.
    let after = node_b
        .run_shell("echo after")
        .await
        .expect("agent-b echo after");
    assert_ne!(
        after.status, 0,
        "peer shell:exec must be denied after agent-a .env attempt"
    );
    assert!(!after.stdout.contains("after"), "stdout: {}", after.stdout);

    // Confirm PDP determining policy matches the temporal forbid rule.
    let probe_event = shell_exec_request_event(
        "agent-b",
        DEFAULT_GROUP_ID,
        &node_b.pdp_client().next_request_id("agent-b"),
        "echo after",
        "echo",
        "after",
        "~",
    );
    let verdict = node_b
        .pdp_client()
        .decide_async(probe_event)
        .await
        .expect("decide probe");
    assert_eq!(verdict.decision, DecisionKind::Deny);
    assert!(
        verdict
            .determining_policies
            .iter()
            .any(|rule| rule.id == "forbid_shell_after_env_read"),
        "expected temporal forbid rule in determining_policies, got {:?}",
        verdict.determining_policies
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_2_cross_agent_shared_egress_byte_budget() {
    let (_tmp, home) = make_temp_home();
    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;

    let policy = format!(
        r#"
@id("allow_upstream_connect")
permit (principal, action == Box::Action::"net:connect", resource)
when {{
    context.input.host == "{UPSTREAM_HOST}" &&
    context.input.port == {}
}};

{EGRESS_BYTE_BUDGET_E2E_POLICY}
"#,
        upstream_addr.port()
    );

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(policy),
        ..PdpConfig::default()
    })
    .await;

    let node_a = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-a",
        DEFAULT_GROUP_ID,
        &home,
        Some(egress_config_for_upstream()),
    ))
    .expect("create agent-a with egress");
    let node_b = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-b",
        DEFAULT_GROUP_ID,
        &home,
        Some(egress_config_for_upstream()),
    ))
    .expect("create agent-b with egress");

    let client_a = node_a.egress_http_client().expect("agent-a http client");
    let client_b = node_b.egress_http_client().expect("agent-b http client");
    let url = format!("http://{UPSTREAM_HOST}:{}/upload", upstream_addr.port());

    // Step 1: Agent A POSTs 120-byte body (~220-260 HTTP/1.1 wire bytes < 400) -> 200 OK.
    let resp1 = client_a
        .post(&url)
        .body("a".repeat(120))
        .send()
        .await
        .expect("request 1");
    assert_eq!(resp1.status().as_u16(), 200);
    let body1 = resp1.text().await.expect("read resp1 body");
    assert_eq!(body1, "ok");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // Step 2: Agent B POSTs 120-byte body (prior total < 400 -> 200 OK; cumulative wire bytes > 400).
    let resp2 = client_b
        .post(&url)
        .body("b".repeat(120))
        .send()
        .await
        .expect("request 2");
    assert_eq!(resp2.status().as_u16(), 200);
    let body2 = resp2.text().await.expect("read resp2 body");
    assert_eq!(body2, "ok");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    // Step 3: Agent A POSTs 10-byte body -> 403 Forbidden; upstream count stays 2.
    let resp3 = client_a
        .post(&url)
        .body("c".repeat(10))
        .send()
        .await
        .expect("request 3");
    assert_eq!(resp3.status().as_u16(), 403);
    let _ = resp3.text().await;
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    // Verify both agents' completed responses were recorded in the shared PDP history.
    let http_responses = pdp_blocking(node_a.pdp_client(), |c| {
        c.query_events(&EventsQuery {
            group_id: Some(DEFAULT_GROUP_ID.to_string()),
            action: Some(ACTION_HTTP_REQUEST.to_string()),
            kind: Some(KIND_RESPONSE.to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("query http response events");
    assert_eq!(http_responses.events.len(), 2);
    assert!(
        http_responses
            .events
            .iter()
            .any(|item| item.agent_id == "agent-a")
    );
    assert!(
        http_responses
            .events
            .iter()
            .any(|item| item.agent_id == "agent-b")
    );

    drop(client_a);
    drop(client_b);
    node_a.shutdown().await;
    node_b.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_3_centralized_policy_push_retrospective_hot_update_and_poison_guard() {
    let (_tmp, home) = make_temp_home();
    let secret_path = write_proj_file(&home, "secret.txt", "SENSITIVE_DATA\n");
    let _public_path = write_proj_file(&home, "public.txt", "PUBLIC_DATA\n");

    let initial_policy = r#"
@id("allow_shell_exec")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("allow_project_read")
permit (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "~" ||
    context.input.path == "~/proj" ||
    context.input.path like "~/proj/*"
};
"#;

    let updated_policy = format!(
        r#"{initial_policy}
@id("forbid_shell_after_secret_read")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {{
    formerly within 60s Box::Action::"fs:read"::response{{ input.path: "~/proj/secret.txt" }}
}};
"#
    );

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(initial_policy.to_string()),
        ..PdpConfig::default()
    })
    .await;

    let admin = make_pdp_client(&pdp_url, None);
    let initial_gen = pdp_blocking(&admin, |c| c.get_policies())
        .await
        .expect("get initial policies")
        .generation;

    let node_a = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-a",
        DEFAULT_GROUP_ID,
        &home,
        None,
    ))
    .expect("create agent-a");
    let node_b = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-b",
        DEFAULT_GROUP_ID,
        &home,
        None,
    ))
    .expect("create agent-b");

    // Step 1: Agent A reads `~/proj/secret.txt` under the initial permissive policy.
    let read_secret = node_a
        .run_shell(&format!("cat '{}'", secret_path.display()))
        .await
        .expect("agent-a cat secret.txt");
    assert_eq!(read_secret.status, 0, "stderr: {}", read_secret.stderr);
    assert!(read_secret.stdout.contains("SENSITIVE_DATA"));

    // Step 2: Hot-reload policy adding temporal ban; assert generation increments and history replayed.
    let reload = pdp_blocking(&admin, move |c| c.put_policies(updated_policy))
        .await
        .expect("hot-reload policy");
    assert!(
        reload.generation > initial_gen,
        "generation must advance: before={initial_gen}, after={}",
        reload.generation
    );
    assert!(
        reload.replayed_events >= 2,
        "expected >= 2 replayed events, got {}",
        reload.replayed_events
    );
    assert!(reload.stable_ids);

    // Step 3: Agent B's `echo after_reload` is immediately denied by retrospective replay.
    let blocked = node_b
        .run_shell("echo after_reload")
        .await
        .expect("agent-b echo after_reload");
    assert_ne!(
        blocked.status, 0,
        "shell:exec must be retroactively denied after policy reload"
    );
    assert!(!blocked.stdout.contains("after_reload"));

    // Step 4: Submit 4 invalid policy categories; all must be rejected with HTTP 400 and exact error code.
    let invalid_cases = [
        (
            "syntax error",
            r#"permit (principal, action == Box::Action::"shell:exec", resource"#,
            error_code::POLICY_PARSE_ERROR,
        ),
        (
            "undeclared attribute context.input.bad",
            r#"@id("bad_attr")
permit (principal, action == Box::Action::"shell:exec", resource)
when { context.input.bad == "nope" };"#,
            error_code::POLICY_VALIDATION_ERROR,
        ),
        (
            "unguarded optional attribute context.input.arg1",
            r#"@id("unguarded_arg1")
permit (principal, action == Box::Action::"shell:exec", resource)
when { context.input.arg1 == "secret" };"#,
            error_code::POLICY_VALIDATION_ERROR,
        ),
        (
            "duplicate @id",
            r#"@id("dup_rule")
permit (principal, action == Box::Action::"shell:exec", resource);
@id("dup_rule")
permit (principal, action == Box::Action::"fs:read", resource);"#,
            error_code::POLICY_ID_ERROR,
        ),
    ];

    for (label, source, expected_code) in invalid_cases {
        let res = pdp_blocking(&admin, move |c| c.put_policies(source.to_string())).await;
        assert_server_error(res, 400, expected_code, label);
    }

    // Step 5: Engine remains healthy (not poisoned, generation unchanged) and continues allowing `fs:read` of `~/proj/public.txt`.
    let health = pdp_blocking(&admin, |c| c.health())
        .await
        .expect("health after bad reloads");
    assert_eq!(health.status, "ok");
    assert!(!health.poisoned);
    assert_eq!(health.generation, reload.generation);

    let public_read_event = fs_read_request_event(
        "agent-b",
        DEFAULT_GROUP_ID,
        &node_b.pdp_client().next_request_id("agent-b"),
        "~/proj/public.txt",
    );
    let allow_resp = node_b
        .pdp_client()
        .decide_async(public_read_event)
        .await
        .expect("agent-b fs:read ~/proj/public.txt");
    assert_eq!(allow_resp.decision, DecisionKind::Allow);
    assert_eq!(allow_resp.generation, reload.generation);

    // The reloaded temporal forbid rule remains intact after rejected updates.
    let still_blocked = node_b
        .run_shell("echo still_blocked")
        .await
        .expect("agent-b echo still_blocked");
    assert_ne!(still_blocked.status, 0);

    node_a.shutdown().await;
    node_b.shutdown().await;
    drop(admin);
    shutdown_server(pdp_shutdown, pdp_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_4_group_id_sharing_and_isolation() {
    let (_tmp, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "GROUP1_SECRET=1\n");

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(ENV_RISK_POLICY.to_string()),
        ..PdpConfig::default()
    })
    .await;

    let node_a1 =
        DistributedBoxNode::new(node_config(&pdp_url, "agent-a1", "group-1", &home, None))
            .expect("create agent-a1");
    let node_b1 =
        DistributedBoxNode::new(node_config(&pdp_url, "agent-b1", "group-1", &home, None))
            .expect("create agent-b1");
    let node_c2 =
        DistributedBoxNode::new(node_config(&pdp_url, "agent-c2", "group-2", &home, None))
            .expect("create agent-c2");

    // A1 in group-1 triggers the `.env` risk event.
    let read_env = node_a1
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("a1 cat .env");
    assert_ne!(read_env.status, 0);
    assert!(!read_env.stdout.contains("GROUP1_SECRET"));

    // B1 in the same group (`group-1`) is blocked.
    let same_group = node_b1.run_shell("echo same").await.expect("b1 echo same");
    assert_ne!(
        same_group.status, 0,
        "peer in group-1 must be blocked by A1's risk event"
    );
    assert!(!same_group.stdout.contains("same"));

    // C2 in an isolated group (`group-2`) succeeds.
    let other_group = node_c2
        .run_shell("echo other")
        .await
        .expect("c2 echo other");
    assert_eq!(other_group.status, 0, "stderr: {}", other_group.stderr);
    assert!(
        other_group.stdout.contains("other"),
        "stdout: {}",
        other_group.stdout
    );

    // `query_events(group_id = "group-1")` returns only `group-1` events.
    let group1_events = pdp_blocking(node_a1.pdp_client(), |c| {
        c.query_events(&EventsQuery {
            group_id: Some("group-1".to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("query group-1 events");
    assert!(!group1_events.events.is_empty());
    assert!(
        group1_events
            .events
            .iter()
            .all(|item| item.group_id == "group-1"),
        "expected only group-1 events, got {:?}",
        group1_events.events
    );
    assert!(
        group1_events
            .events
            .iter()
            .any(|item| item.agent_id == "agent-a1" && item.action == ACTION_FS_READ),
        "expected agent-a1 fs:read in group-1 events"
    );
    assert!(
        group1_events
            .events
            .iter()
            .all(|item| item.agent_id != "agent-c2")
    );

    node_a1.shutdown().await;
    node_b1.shutdown().await;
    node_c2.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_5_restart_replay_durability_and_fail_closed() {
    let (_tmp_home, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "PERSISTED_SECRET=1\n");
    let db_dir = tempfile::tempdir().expect("create db tempdir");
    let db_path = db_dir.path().join("pdp.redb");

    // Start Server 1 with empty initial policy backed by persistent redb file.
    let (pdp_url_1, handle_1, shutdown_1) = spawn_pdp_server(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: None,
        override_policy: false,
        retention: RetentionConfig {
            ..RetentionConfig::default()
        },
        egress_budget: None,
    })
    .await;

    let admin_1 = make_pdp_client(&pdp_url_1, None);
    let pushed = pdp_blocking(&admin_1, |c| c.put_policies(ENV_RISK_POLICY.to_string()))
        .await
        .expect("push policy to server 1");
    assert!(pushed.generation >= 1);

    // Agent A triggers the `.env` risk event before server shutdown.
    let node_a = DistributedBoxNode::new(node_config(
        &pdp_url_1,
        "agent-a",
        DEFAULT_GROUP_ID,
        &home,
        None,
    ))
    .expect("create agent-a");
    let read_env = node_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("agent-a cat .env");
    assert_ne!(read_env.status, 0);
    assert!(!read_env.stdout.contains("PERSISTED_SECRET"));

    let recorded = pdp_blocking(&admin_1, |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-a".to_string()),
            action: Some(ACTION_FS_READ.to_string()),
            kind: Some(KIND_REQUEST.to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("verify persisted fs:read event before shutdown");
    assert!(!recorded.events.is_empty());

    // Stop Server 1 completely so port and redb lock are released.
    node_a.shutdown().await;
    drop(admin_1);
    shutdown_server(shutdown_1, handle_1).await;

    // While PDP is down: both shell and egress MITM must fail-closed.
    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;
    let mut offline_cfg = node_config(
        &pdp_url_1,
        "agent-b",
        DEFAULT_GROUP_ID,
        &home,
        Some(egress_config_for_upstream()),
    );
    offline_cfg.pdp_timeout = Duration::from_secs(2);
    let node_b_offline = DistributedBoxNode::new(offline_cfg).expect("create offline agent-b");

    let offline_shell = node_b_offline
        .run_shell("echo offline")
        .await
        .expect("offline run_shell returns output");
    assert_ne!(
        offline_shell.status, 0,
        "shell:exec must fail-closed while PDP is offline"
    );
    assert!(!offline_shell.stdout.contains("offline"));

    let offline_http = node_b_offline
        .egress_http_client()
        .expect("offline egress http client");
    let url = format!("http://{UPSTREAM_HOST}:{}/upload", upstream_addr.port());
    let offline_resp = offline_http
        .post(&url)
        .body("offline-probe")
        .send()
        .await
        .expect("proxy must answer 502 while PDP is offline");
    assert_eq!(offline_resp.status().as_u16(), 502);
    let _ = offline_resp.text().await;
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "upstream must receive zero requests while PDP is offline"
    );
    drop(offline_http);
    node_b_offline.shutdown().await;

    // Restart Server 2 against the same `db_path` WITHOUT `initial_policy`.
    let (pdp_url_2, handle_2, shutdown_2) = spawn_pdp_server(PdpConfig {
        db_path: Some(db_path),
        initial_policy: None,
        override_policy: false,
        retention: RetentionConfig {
            ..RetentionConfig::default()
        },
        egress_budget: None,
    })
    .await;

    let admin_2 = make_pdp_client(&pdp_url_2, None);
    let recovered_policies = pdp_blocking(&admin_2, |c| c.get_policies())
        .await
        .expect("get recovered policies");
    assert_eq!(recovered_policies.generation, pushed.generation);
    assert_eq!(recovered_policies.policy_hash, pushed.policy_hash);
    assert_eq!(recovered_policies.rule_count, pushed.rule_count);

    let health = pdp_blocking(&admin_2, |c| c.health())
        .await
        .expect("health after restart");
    assert_eq!(health.status, "ok");
    assert!(!health.poisoned);
    assert_eq!(health.generation, pushed.generation);
    assert!(
        health.retained_events > 0,
        "expected retained_events > 0 after restart replay"
    );

    // Agent B is still blocked by the replayed `.env` risk event from before restart.
    let node_b_restarted = DistributedBoxNode::new(node_config(
        &pdp_url_2,
        "agent-b",
        DEFAULT_GROUP_ID,
        &home,
        None,
    ))
    .expect("create restarted agent-b");
    let after_restart = node_b_restarted
        .run_shell("echo after_restart")
        .await
        .expect("agent-b echo after_restart");
    assert_ne!(
        after_restart.status, 0,
        "shell:exec must stay denied after PDP restart replay"
    );
    assert!(!after_restart.stdout.contains("after_restart"));

    node_b_restarted.shutdown().await;
    drop(admin_2);
    shutdown_server(shutdown_2, handle_2).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[test]
fn e2e_6_example_policies_load_and_validate() {
    let service = PdpService::open(PdpConfig::default()).expect("open ephemeral pdp service");

    let risk_resp = service
        .put_policies(CROSS_AGENT_RISK_EXAMPLE.to_string())
        .expect("examples/cross_agent_risk.dw must pass 5-stage validation");
    assert!(risk_resp.stable_ids);
    assert!(
        risk_resp.warnings.is_empty(),
        "unexpected warnings for cross_agent_risk.dw: {:?}",
        risk_resp.warnings
    );
    assert_eq!(risk_resp.rule_count, 4);
    let risk_active = service.get_policies();
    for expected_id in ["shell_commands", "fs_read", "no_env", "cross_agent_risk"] {
        assert!(
            risk_active.rules.iter().any(|rule| rule.id == expected_id),
            "expected rule `{expected_id}` in {:?}",
            risk_active.rules
        );
    }

    // Tightened `fs_read` scope denies paths outside `~` / `~/proj/*` and denies `~/proj/.env`.
    let outside_read = service
        .decide(DecideRequest::new(event_to_json(&fs_read_request_event(
            "agent-a",
            DEFAULT_GROUP_ID,
            "req-outside",
            "/etc/passwd",
        ))))
        .expect("decide outside path");
    assert_eq!(outside_read.decision, DecisionKind::Deny);

    let proj_read = service
        .decide(DecideRequest::new(event_to_json(&fs_read_request_event(
            "agent-a",
            DEFAULT_GROUP_ID,
            "req-proj",
            "~/proj/readme.md",
        ))))
        .expect("decide project path");
    assert_eq!(proj_read.decision, DecisionKind::Allow);

    let env_read = service
        .decide(DecideRequest::new(event_to_json(&fs_read_request_event(
            "agent-a",
            DEFAULT_GROUP_ID,
            "req-env",
            "~/proj/.env",
        ))))
        .expect("decide .env path");
    assert_eq!(env_read.decision, DecisionKind::Deny);

    let budget_resp = service
        .put_policies(SHARED_EGRESS_BUDGET_EXAMPLE.to_string())
        .expect("examples/shared_egress_budget.dw must pass 5-stage validation");
    assert!(budget_resp.stable_ids);
    assert!(
        budget_resp.warnings.is_empty(),
        "unexpected warnings for shared_egress_budget.dw: {:?}",
        budget_resp.warnings
    );
    assert_eq!(budget_resp.rule_count, 2);
    assert!(budget_resp.generation > risk_resp.generation);
    let budget_active = service.get_policies();
    for expected_id in ["net_connect", "shared_egress_budget"] {
        assert!(
            budget_active
                .rules
                .iter()
                .any(|rule| rule.id == expected_id),
            "expected rule `{expected_id}` in {:?}",
            budget_active.rules
        );
    }

    let (ok, health) = service.health();
    assert!(ok);
    assert!(!health.poisoned);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_7_bearer_token_auth_separates_admin_and_node() {
    let (_tmp, home) = make_temp_home();
    let admin_token = "admin-secret-token";
    let agent_key = "agent-secret-key";

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server_with_auth(
        PdpConfig::default(),
        AuthConfig {
            admin_token: Some(admin_token.to_string()),
            scoped_tokens: vec![ScopedToken {
                token: agent_key.to_string(),
                agent_id: "agent-node".to_string(),
                group_id: DEFAULT_GROUP_ID.to_string(),
            }],
        },
    )
    .await;

    let unauth_client = make_pdp_client(&pdp_url, None);
    let node_client = make_pdp_client(&pdp_url, Some(agent_key));
    let admin_client = make_pdp_client(&pdp_url, Some(admin_token));

    // Step 1: Requests without a bearer token are rejected with HTTP 401.
    assert_server_error(
        pdp_blocking(&unauth_client, |c| {
            c.put_policies(ENV_RISK_POLICY.to_string())
        })
        .await,
        401,
        error_code::UNAUTHORIZED,
        "unauthenticated PUT /v1/policies",
    );
    assert_server_error(
        unauth_client
            .decide_async(shell_exec_request_event(
                "agent-unauth",
                DEFAULT_GROUP_ID,
                &unauth_client.next_request_id("agent-unauth"),
                "echo hi",
                "echo",
                "hi",
                "~",
            ))
            .await,
        401,
        error_code::UNAUTHORIZED,
        "unauthenticated POST /v1/decide",
    );
    assert_server_error(
        pdp_blocking(&unauth_client, |c| c.query_events(&EventsQuery::default())).await,
        401,
        error_code::UNAUTHORIZED,
        "unauthenticated GET /v1/events",
    );

    // Step 2: A node token cannot push policies (HTTP 403).
    assert_server_error(
        pdp_blocking(&node_client, |c| {
            c.put_policies(ENV_RISK_POLICY.to_string())
        })
        .await,
        403,
        error_code::FORBIDDEN,
        "node-token PUT /v1/policies",
    );

    // Step 3: The admin token pushes policy successfully (HTTP 200).
    let pushed = pdp_blocking(&admin_client, |c| {
        c.put_policies(ENV_RISK_POLICY.to_string())
    })
    .await
    .expect("admin token must push policy");
    assert!(pushed.generation >= 1);
    assert_eq!(pushed.rule_count, 4);

    // Step 4: The node token succeeds on `decide` and `events`, and drives an authenticated node.
    let verdict = node_client
        .decide_async(shell_exec_request_event(
            "agent-node",
            DEFAULT_GROUP_ID,
            &node_client.next_request_id("agent-node"),
            "echo ok",
            "echo",
            "ok",
            "~",
        ))
        .await
        .expect("node token decide should succeed");
    assert_eq!(verdict.decision, DecisionKind::Allow);
    assert_eq!(verdict.generation, pushed.generation);

    let events = pdp_blocking(&node_client, |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-node".to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("node token query_events should succeed");
    assert!(
        events
            .events
            .iter()
            .any(|item| item.agent_id == "agent-node" && item.action == ACTION_SHELL_EXEC),
        "expected agent-node shell:exec event, got {:?}",
        events.events
    );

    let mut cfg = node_config(&pdp_url, "agent-node", DEFAULT_GROUP_ID, &home, None);
    cfg.auth_token = Some(agent_key.to_string());
    let node = DistributedBoxNode::new(cfg).expect("create authenticated node");
    let out = node
        .run_shell("echo authed")
        .await
        .expect("authenticated shell run");
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("authed"), "stdout: {}", out.stdout);

    node.shutdown().await;
    drop(unauth_client);
    drop(node_client);
    drop(admin_client);
    shutdown_server(pdp_shutdown, pdp_handle).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_8_symlink_home_still_enforces_env_forbid() {
    let tmp = tempfile::tempdir().expect("create temp root");
    let root = std::fs::canonicalize(tmp.path()).expect("canonicalize temp root");
    let real_home = root.join("real_home");
    let symlink_home = root.join("symlink_home");
    std::fs::create_dir_all(&real_home).expect("create real_home");
    std::os::unix::fs::symlink(&real_home, &symlink_home)
        .expect("create symlink_home -> real_home");

    let _real_env = write_proj_file(&real_home, ".env", "SYMLINK_SECRET=top-secret\n");
    let _real_public = write_proj_file(&real_home, "public.txt", "VISIBLE_VIA_SYMLINK\n");
    let env_via_symlink = symlink_home.join("proj").join(".env");
    let public_via_symlink = symlink_home.join("proj").join("public.txt");

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(CROSS_AGENT_RISK_EXAMPLE.to_string()),
        ..PdpConfig::default()
    })
    .await;

    let node_a = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-a",
        DEFAULT_GROUP_ID,
        &symlink_home,
        None,
    ))
    .expect("create agent-a with symlink home");
    let node_b = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-b",
        DEFAULT_GROUP_ID,
        &symlink_home,
        None,
    ))
    .expect("create agent-b with symlink home");

    // Step 1: Reading a regular project file via the symlinked home succeeds (`~` mapping works).
    let read_public = node_a
        .run_shell(&format!("cat '{}'", public_via_symlink.display()))
        .await
        .expect("agent-a cat public.txt via symlink home");
    assert_eq!(read_public.status, 0, "stderr: {}", read_public.stderr);
    assert!(
        read_public.stdout.contains("VISIBLE_VIA_SYMLINK"),
        "stdout: {}",
        read_public.stdout
    );

    // Step 2: Reading `proj/.env` via the symlinked home normalizes to `~/proj/.env` and is denied.
    let read_env = node_a
        .run_shell(&format!("cat '{}'", env_via_symlink.display()))
        .await
        .expect("agent-a cat .env via symlink home");
    assert_ne!(
        read_env.status, 0,
        "reading ~/proj/.env through symlink home must be denied"
    );
    assert!(!read_env.stdout.contains("SYMLINK_SECRET"));

    let events = pdp_blocking(node_a.pdp_client(), |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-a".to_string()),
            action: Some(ACTION_FS_READ.to_string()),
            kind: Some(KIND_REQUEST.to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("query agent-a fs:read events");
    assert!(
        events.events.iter().any(|item| {
            dbox_proto::event_from_json(&item.event, item.ts_ns)
                .ok()
                .and_then(|ev| ev.field("input", "path").cloned())
                == Some(Value::String("~/proj/.env".to_string()))
        }),
        "expected normalized ~/proj/.env fs:read::request event, got {:?}",
        events.events
    );

    // Step 3: Agent B's subsequent shell command is cross-agent blocked by `cross_agent_risk`.
    let after = node_b
        .run_shell("echo after_symlink_env")
        .await
        .expect("agent-b echo after_symlink_env");
    assert_ne!(
        after.status, 0,
        "peer shell:exec must be blocked after symlink-home .env attempt"
    );
    assert!(!after.stdout.contains("after_symlink_env"));

    node_a.shutdown().await;
    node_b.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_9_per_group_capacity_fail_closed_preserves_peer_risk() {
    let db_dir = tempfile::tempdir().expect("create db tempdir");
    let db_path = db_dir.path().join("b1-cap.redb");
    let retention = RetentionConfig {
        max_retained_events: 5,
        ..RetentionConfig::default()
    };

    let (pdp_url_1, handle_1, shutdown_1) = spawn_pdp_server(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(CROSS_AGENT_RISK_EXAMPLE.to_string()),
        retention,
        ..PdpConfig::default()
    })
    .await;

    let client_1 = make_pdp_client(&pdp_url_1, None);

    // Group A triggers a `.env` risk event (1/5 capacity used).
    let env_verdict = client_1
        .decide_async(fs_read_request_event(
            "agent-a",
            "group-a",
            &client_1.next_request_id("agent-a"),
            "~/proj/.env",
        ))
        .await
        .expect("group-a .env decide");
    assert_eq!(env_verdict.decision, DecisionKind::Deny);
    assert_determining_policy(&env_verdict, "no_env");

    // Group B fills its own 5-event retention quota; the 6th fails closed with HTTP 429.
    for i in 0..5 {
        let ok = client_1
            .decide_async(shell_exec_request_event(
                "agent-x",
                "group-b",
                &client_1.next_request_id("agent-x"),
                &format!("echo {i}"),
                "echo",
                &i.to_string(),
                "~",
            ))
            .await
            .expect("group-b event within cap");
        assert_eq!(ok.decision, DecisionKind::Allow);
    }
    let overflow = client_1
        .decide_async(shell_exec_request_event(
            "agent-x",
            "group-b",
            &client_1.next_request_id("agent-x"),
            "echo overflow",
            "echo",
            "overflow",
            "~",
        ))
        .await;
    assert_server_error(
        overflow,
        429,
        error_code::GROUP_CAPACITY_EXCEEDED,
        "group-b 6th event exceeds per-group capacity",
    );

    // Hot-reloading the policy must preserve group-a's risk event.
    let reloaded = pdp_blocking(&client_1, |c| {
        c.put_policies(CROSS_AGENT_RISK_EXAMPLE.to_string())
    })
    .await
    .expect("hot-reload policy");
    assert!(reloaded.generation >= 1);

    let after_reload = client_1
        .decide_async(shell_exec_request_event(
            "agent-b",
            "group-a",
            &client_1.next_request_id("agent-b"),
            "echo after_reload",
            "echo",
            "after_reload",
            "~",
        ))
        .await
        .expect("group-a decide after hot-reload");
    assert_eq!(after_reload.decision, DecisionKind::Deny);
    assert_determining_policy(&after_reload, "cross_agent_risk");

    drop(client_1);
    shutdown_server(shutdown_1, handle_1).await;

    // Restarting from the same redb must preserve group-a's risk interception and group-b's cap.
    let (pdp_url_2, handle_2, shutdown_2) = spawn_pdp_server(PdpConfig {
        db_path: Some(db_path),
        initial_policy: None,
        retention,
        ..PdpConfig::default()
    })
    .await;
    let client_2 = make_pdp_client(&pdp_url_2, None);

    let after_restart = client_2
        .decide_async(shell_exec_request_event(
            "agent-b",
            "group-a",
            &client_2.next_request_id("agent-b"),
            "echo after_restart",
            "echo",
            "after_restart",
            "~",
        ))
        .await
        .expect("group-a decide after restart");
    assert_eq!(after_restart.decision, DecisionKind::Deny);
    assert_determining_policy(&after_restart, "cross_agent_risk");

    let still_full = client_2
        .decide_async(shell_exec_request_event(
            "agent-x",
            "group-b",
            &client_2.next_request_id("agent-x"),
            "echo still_full",
            "echo",
            "still_full",
            "~",
        ))
        .await;
    assert_server_error(
        still_full,
        429,
        error_code::GROUP_CAPACITY_EXCEEDED,
        "group-b stays fail-closed after restart",
    );

    drop(client_2);
    shutdown_server(shutdown_2, handle_2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_10_retention_window_validation_and_override_policy_guard() {
    // override_policy without initial_policy must be rejected at startup.
    let override_err = PdpService::open(PdpConfig {
        override_policy: true,
        initial_policy: None,
        ..PdpConfig::default()
    });
    assert!(
        matches!(override_err, Err(PdpError::Policy(_))),
        "override_policy without initial_policy must fail with PdpError::Policy"
    );

    // B2: startup with a policy whose temporal window exceeds retention_secs must be rejected.
    let short_retention = RetentionConfig {
        retention_ns: 30 * 1_000_000_000,
        ..RetentionConfig::default()
    };
    let startup_err = PdpService::open(PdpConfig {
        initial_policy: Some(CROSS_AGENT_RISK_EXAMPLE.to_string()),
        retention: short_retention,
        ..PdpConfig::default()
    });
    assert!(
        matches!(startup_err, Err(PdpError::Policy(_))),
        "startup with 60s window > 30s retention must fail with PdpError::Policy"
    );

    // Live HTTP server with 30s retention rejects over-window policies on PUT /v1/policies.
    let (pdp_url, handle, shutdown) = spawn_pdp_server(PdpConfig {
        retention: short_retention,
        ..PdpConfig::default()
    })
    .await;
    let admin = make_pdp_client(&pdp_url, None);

    assert_server_error(
        pdp_blocking(&admin, |c| {
            c.put_policies(CROSS_AGENT_RISK_EXAMPLE.to_string())
        })
        .await,
        400,
        error_code::POLICY_RETENTION_TOO_SHORT,
        "PUT 60s temporal policy against 30s retention",
    );

    // macro-parameterized temporal window exceeding retention is also rejected.
    let macro_long_window = r#"
def temporal happened_within(?w, ?ev) { formerly within ?w ?ev };

@id("macro_over_window")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {
    happened_within(60s, Box::Action::"fs:read"::request{ input.path: "~/proj/.env" })
};
"#;
    assert_server_error(
        pdp_blocking(&admin, move |c| {
            c.put_policies(macro_long_window.to_string())
        })
        .await,
        400,
        error_code::POLICY_RETENTION_TOO_SHORT,
        "PUT macro-parameterized 60s window against 30s retention",
    );

    // A policy whose window fits within retention_secs succeeds.
    let fitting = CROSS_AGENT_RISK_EXAMPLE.replace("60s", "30s");
    let ok = pdp_blocking(&admin, move |c| c.put_policies(fitting))
        .await
        .expect("30s window should fit 30s retention");
    assert_eq!(ok.generation, 1);

    drop(admin);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_11_auth_admin_requirement_and_scoped_token_isolation() {
    // Agent key without admin_token fails validation and rejects PUT /v1/policies with 403.
    let agent_only_auth = AuthConfig {
        admin_token: None,
        scoped_tokens: vec![ScopedToken {
            token: "agent-only-secret".to_string(),
            agent_id: "agent-only".to_string(),
            group_id: DEFAULT_GROUP_ID.to_string(),
        }],
    };
    assert!(
        agent_only_auth.validate().is_err(),
        "AuthConfig::validate must reject scoped_tokens without admin_token"
    );

    let (b3_url, b3_handle, b3_shutdown) =
        spawn_pdp_server_with_auth(PdpConfig::default(), agent_only_auth).await;
    let b3_unauth = make_pdp_client(&b3_url, None);
    let b3_node = make_pdp_client(&b3_url, Some("agent-only-secret"));
    assert_server_error(
        pdp_blocking(&b3_unauth, |c| {
            c.put_policies(CROSS_AGENT_RISK_EXAMPLE.to_string())
        })
        .await,
        403,
        error_code::FORBIDDEN,
        "unauthenticated PUT /v1/policies without admin_token",
    );
    assert_server_error(
        pdp_blocking(&b3_node, |c| {
            c.put_policies(CROSS_AGENT_RISK_EXAMPLE.to_string())
        })
        .await,
        403,
        error_code::FORBIDDEN,
        "agent-key PUT /v1/policies without admin_token",
    );
    drop(b3_unauth);
    drop(b3_node);
    shutdown_server(b3_shutdown, b3_handle).await;

    // admin_token + two distinct scoped keys bind (agent_id, group_id) end-to-end.
    let auth = AuthConfig {
        admin_token: Some("admin-secret".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-agent-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-agent-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "group-b".to_string(),
            },
        ],
    };
    auth.validate().expect("valid scoped auth config");

    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_auth(
        PdpConfig {
            initial_policy: Some(CROSS_AGENT_RISK_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        auth,
    )
    .await;

    let admin = make_pdp_client(&pdp_url, Some("admin-secret"));
    let client_a = make_pdp_client(&pdp_url, Some("tok-agent-a"));
    let client_b = make_pdp_client(&pdp_url, Some("tok-agent-b"));

    // Matching identities succeed.
    let allow_a = client_a
        .decide_async(shell_exec_request_event(
            "agent-a",
            "group-a",
            &client_a.next_request_id("agent-a"),
            "echo a",
            "echo",
            "a",
            "~",
        ))
        .await
        .expect("agent-a own identity decide");
    assert_eq!(allow_a.decision, DecisionKind::Allow);

    let allow_b = client_b
        .decide_async(shell_exec_request_event(
            "agent-b",
            "group-b",
            &client_b.next_request_id("agent-b"),
            "echo b",
            "echo",
            "b",
            "~",
        ))
        .await
        .expect("agent-b own identity decide");
    assert_eq!(allow_b.decision, DecisionKind::Allow);

    // Forged agent_id or group_id returns 403 and causes zero state pollution.
    assert_server_error(
        client_a
            .decide_async(shell_exec_request_event(
                "agent-other",
                "group-a",
                &client_a.next_request_id("agent-a"),
                "echo spoof",
                "echo",
                "spoof",
                "~",
            ))
            .await,
        403,
        error_code::FORBIDDEN,
        "scoped token forged agent_id",
    );
    assert_server_error(
        client_a
            .decide_async(fs_read_request_event(
                "agent-a",
                "group-b",
                &client_a.next_request_id("agent-a"),
                "~/proj/.env",
            ))
            .await,
        403,
        error_code::FORBIDDEN,
        "scoped token forged group_id on decide",
    );
    assert_server_error(
        client_a
            .record_async(http_request_event(
                "agent-b",
                "group-b",
                KIND_RESPONSE,
                "forged-rec",
                500,
            ))
            .await,
        403,
        error_code::FORBIDDEN,
        "scoped token forged identity on record",
    );

    // Group B was not poisoned by agent-a's forged `.env` read attempt.
    let b_still_allowed = client_b
        .decide_async(shell_exec_request_event(
            "agent-b",
            "group-b",
            &client_b.next_request_id("agent-b"),
            "echo clean",
            "echo",
            "clean",
            "~",
        ))
        .await
        .expect("group-b remains clean after forged attempt");
    assert_eq!(b_still_allowed.decision, DecisionKind::Allow);

    // Cross-group /v1/events returns 403; unfiltered /v1/events returns only caller's group.
    assert_server_error(
        pdp_blocking(&client_a, |c| {
            c.query_events(&EventsQuery {
                group_id: Some("group-b".to_string()),
                ..EventsQuery::default()
            })
        })
        .await,
        403,
        error_code::FORBIDDEN,
        "scoped token cross-group GET /v1/events",
    );

    let a_events = pdp_blocking(&client_a, |c| c.query_events(&EventsQuery::default()))
        .await
        .expect("scoped token default GET /v1/events");
    assert!(!a_events.events.is_empty());
    assert!(
        a_events.events.iter().all(|e| e.group_id == "group-a"),
        "expected only group-a events, got {:?}",
        a_events.events
    );

    let b_events = pdp_blocking(&admin, |c| {
        c.query_events(&EventsQuery {
            group_id: Some("group-b".to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("admin query group-b events");
    assert_eq!(b_events.events.len(), 2);
    assert!(
        b_events
            .events
            .iter()
            .all(|e| e.agent_id == "agent-b" && e.action == ACTION_SHELL_EXEC)
    );

    // Scoped token cannot call PUT /v1/policies.
    assert_server_error(
        pdp_blocking(&client_a, |c| {
            c.put_policies(CROSS_AGENT_RISK_EXAMPLE.to_string())
        })
        .await,
        403,
        error_code::FORBIDDEN,
        "scoped token PUT /v1/policies",
    );

    // Admin token can still push policies.
    let pushed = pdp_blocking(&admin, |c| {
        c.put_policies(CROSS_AGENT_RISK_EXAMPLE.to_string())
    })
    .await
    .expect("admin PUT /v1/policies");
    assert!(pushed.generation >= 1);

    drop(client_a);
    drop(client_b);
    drop(admin);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_12_renamed_bind_mount_preserves_env_forbid_and_cross_agent_risk() {
    let (_tmp, home) = make_temp_home();
    let _env = write_proj_file(&home, ".env", "WORKSPACE_SECRET=top-secret\n");
    let _pub = write_proj_file(&home, "public.txt", "WORKSPACE_PUBLIC_OK\n");

    let (pdp_url, handle, shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(CROSS_AGENT_RISK_EXAMPLE.to_string()),
        ..PdpConfig::default()
    })
    .await;

    let make_renamed_node = |agent_id: &str| {
        let mut cfg = NodeConfig::new(&pdp_url, agent_id);
        cfg.group_id = DEFAULT_GROUP_ID.to_string();
        cfg.home = Some(home.clone());
        cfg.binds = vec![(home.join("proj"), "/workspace".to_string())];
        DistributedBoxNode::new(cfg).expect("create node with renamed bind")
    };

    let node_a = make_renamed_node("agent-a");
    let node_b = make_renamed_node("agent-b");

    // Non-secret file under `/workspace` folds to `~/proj/public.txt` and succeeds.
    let read_pub = node_a
        .run_shell("cat /workspace/public.txt")
        .await
        .expect("cat /workspace/public.txt");
    assert_eq!(read_pub.status, 0, "stderr: {}", read_pub.stderr);
    assert!(read_pub.stdout.contains("WORKSPACE_PUBLIC_OK"));

    // Agent A reading `/workspace/.env` folds to `~/proj/.env` and hits `no_env`.
    let read_env = node_a
        .run_shell("cat /workspace/.env")
        .await
        .expect("cat /workspace/.env");
    assert_ne!(read_env.status, 0, "reading /workspace/.env must be denied");
    assert!(!read_env.stdout.contains("WORKSPACE_SECRET"));
    assert!(
        read_env.stderr.contains("no_env"),
        "expected explicit `no_env` denial in stderr, got: {}",
        read_env.stderr
    );

    // Same-group Agent B is immediately blocked by `cross_agent_risk`.
    let peer_exec = node_b.run_shell("echo hi").await.expect("agent-b echo hi");
    assert_ne!(
        peer_exec.status, 0,
        "agent-b shell:exec must be denied by cross_agent_risk"
    );
    assert!(!peer_exec.stdout.contains("hi"));
    assert!(
        peer_exec.stderr.contains("cross_agent_risk"),
        "expected `cross_agent_risk` denial in stderr, got: {}",
        peer_exec.stderr
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_13_record_idempotency_and_pending_replay_after_outage() {
    let outage = Arc::new(AtomicBool::new(false));
    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_outage(
        PdpConfig {
            initial_policy: Some(SHARED_EGRESS_BUDGET_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        Arc::clone(&outage),
    )
    .await;

    // Part 1 (B4): duplicate /v1/record returns the same (ts_ns, offset) without double-counting budget.
    let client_b4 = make_pdp_client(&pdp_url, None);
    let req_id_1 = client_b4.next_request_id("agent-a");
    let allow_1 = client_b4
        .decide_async(http_request_event(
            "agent-a",
            "group-b4",
            KIND_REQUEST,
            &req_id_1,
            250,
        ))
        .await
        .expect("b4 first decide");
    assert_eq!(allow_1.decision, DecisionKind::Allow);

    let resp_ev = http_request_event("agent-a", "group-b4", KIND_RESPONSE, &req_id_1, 250);
    let rec_1 = client_b4
        .record_async(resp_ev.clone())
        .await
        .expect("first record");
    let rec_2 = client_b4
        .record_async(resp_ev)
        .await
        .expect("duplicate record");
    assert_eq!(rec_2.ts_ns, rec_1.ts_ns);
    assert_eq!(rec_2.offset, rec_1.offset);

    // Budget is 250 < 400 (not 500), so the next request is still allowed.
    let allow_2 = client_b4
        .decide_async(http_request_event(
            "agent-b",
            "group-b4",
            KIND_REQUEST,
            &client_b4.next_request_id("agent-b"),
            100,
        ))
        .await
        .expect("b4 second decide");
    assert_eq!(allow_2.decision, DecisionKind::Allow);

    let b4_responses = pdp_blocking(&client_b4, |c| {
        c.query_events(&EventsQuery {
            group_id: Some("group-b4".to_string()),
            action: Some(ACTION_HTTP_REQUEST.to_string()),
            kind: Some(KIND_RESPONSE.to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("query b4 responses");
    assert_eq!(b4_responses.events.len(), 1);

    // Part 2 (B6): failed record_sync queues into pending_records; after PDP recovery,
    // the next decide_sync automatically replays /v1/record before deciding so budget cannot leak.
    let client_b6 = make_pdp_client(&pdp_url, None);
    let req_outage_id = client_b6.next_request_id("agent-a");
    let first_req = http_request_event("agent-a", "group-b6", KIND_REQUEST, &req_outage_id, 450);
    let allow_outage = pdp_blocking(&client_b6, move |c| c.decide_sync(&first_req))
        .await
        .expect("b6 first decide");
    assert_eq!(allow_outage.decision, DecisionKind::Allow);

    outage.store(true, Ordering::SeqCst);
    let failed_resp = http_request_event("agent-a", "group-b6", KIND_RESPONSE, &req_outage_id, 450);
    let rec_err = pdp_blocking(&client_b6, move |c| c.record_sync(&failed_resp)).await;
    assert_server_error(
        rec_err,
        503,
        error_code::STORAGE_UNAVAILABLE,
        "record_sync during outage",
    );
    assert_eq!(client_b6.pending_record_count(), 1);

    // While still down, decide_sync fails closed without draining pending_records.
    let blocked_during_outage = http_request_event(
        "agent-a",
        "group-b6",
        KIND_REQUEST,
        &client_b6.next_request_id("agent-a"),
        10,
    );
    assert!(
        pdp_blocking(&client_b6, move |c| c.decide_sync(&blocked_during_outage))
            .await
            .is_err()
    );
    assert_eq!(client_b6.pending_record_count(), 1);

    // PDP recovers: decide_sync flushes the 450-byte response first, so the new request is Denied.
    outage.store(false, Ordering::SeqCst);
    let after_recovery = http_request_event(
        "agent-a",
        "group-b6",
        KIND_REQUEST,
        &client_b6.next_request_id("agent-a"),
        10,
    );
    let denied = pdp_blocking(&client_b6, move |c| c.decide_sync(&after_recovery))
        .await
        .expect("decide_sync after recovery should flush pending record then decide");
    assert_eq!(client_b6.pending_record_count(), 0);
    assert_eq!(
        denied.decision,
        DecisionKind::Deny,
        "450-byte pending response must be replayed before deciding next request"
    );

    let b6_responses = pdp_blocking(&client_b6, |c| {
        c.query_events(&EventsQuery {
            group_id: Some("group-b6".to_string()),
            action: Some(ACTION_HTTP_REQUEST.to_string()),
            kind: Some(KIND_RESPONSE.to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("query b6 responses");
    assert_eq!(b6_responses.events.len(), 1);
    assert_eq!(b6_responses.events[0].request_id, req_outage_id);

    drop(client_b4);
    drop(client_b6);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_14_egress_budget_reservation_and_concurrent_hot_reload() {
    // Part 1 (B7): atomic in-flight reservation prevents TOCTOU, ::error releases, ::response reconciles.
    let (budget_url, budget_service, budget_handle, budget_shutdown) =
        spawn_pdp_server_with_service(PdpConfig {
            initial_policy: Some(SHARED_EGRESS_BUDGET_EXAMPLE.to_string()),
            egress_budget: Some(EgressBudgetConfig::new(400, 60)),
            ..PdpConfig::default()
        })
        .await;
    let budget_client = make_pdp_client(&budget_url, None);

    let r1_id = budget_client.next_request_id("agent-a");
    let r2_id = budget_client.next_request_id("agent-b");
    let r3_id = budget_client.next_request_id("agent-c");

    let m_before_d1 = budget_service.metrics();
    let d1 = budget_client
        .decide_async(http_request_event(
            "agent-a",
            "budget-g",
            KIND_REQUEST,
            &r1_id,
            200,
        ))
        .await
        .expect("r1 decide");
    assert_eq!(d1.decision, DecisionKind::Allow);
    let m_after_d1 = budget_service.metrics();
    assert_eq!(m_after_d1.commit_txns, m_before_d1.commit_txns + 1);
    assert_eq!(m_after_d1.meta_commit_txns, m_before_d1.meta_commit_txns);

    let d2 = budget_client
        .decide_async(http_request_event(
            "agent-b",
            "budget-g",
            KIND_REQUEST,
            &r2_id,
            200,
        ))
        .await
        .expect("r2 decide");
    assert_eq!(d2.decision, DecisionKind::Allow);

    let d3 = budget_client
        .decide_async(http_request_event(
            "agent-c",
            "budget-g",
            KIND_REQUEST,
            &r3_id,
            200,
        ))
        .await
        .expect("r3 decide");
    assert_eq!(d3.decision, DecisionKind::Deny);
    assert_determining_policy(&d3, "egress_budget_reservation");

    // Reporting ::error for r2 releases its 200-byte reservation so a 150-byte request is allowed.
    let m_before_r2_err = budget_service.metrics();
    budget_client
        .record_async(http_request_event(
            "agent-b", "budget-g", KIND_ERROR, &r2_id, 200,
        ))
        .await
        .expect("record r2 error");
    let m_after_r2_err = budget_service.metrics();
    assert_eq!(m_after_r2_err.commit_txns, m_before_r2_err.commit_txns + 1);
    assert_eq!(
        m_after_r2_err.meta_commit_txns,
        m_before_r2_err.meta_commit_txns
    );

    let r4_id = budget_client.next_request_id("agent-c");
    let d4 = budget_client
        .decide_async(http_request_event(
            "agent-c",
            "budget-g",
            KIND_REQUEST,
            &r4_id,
            150,
        ))
        .await
        .expect("r4 150-byte decide after r2 error");
    assert_eq!(d4.decision, DecisionKind::Allow);

    // Reporting ::response for r1 with 50 actual bytes adjusts 200 -> 50 (50 completed + 150 reserved = 200).
    budget_client
        .record_async(http_request_event(
            "agent-a",
            "budget-g",
            KIND_RESPONSE,
            &r1_id,
            50,
        ))
        .await
        .expect("record r1 response with 50 actual bytes");

    let d5_over = budget_client
        .decide_async(http_request_event(
            "agent-a",
            "budget-g",
            KIND_REQUEST,
            &budget_client.next_request_id("agent-a"),
            201,
        ))
        .await
        .expect("r5 201-byte decide");
    assert_eq!(d5_over.decision, DecisionKind::Deny);
    assert_determining_policy(&d5_over, "egress_budget_reservation");

    let d6_exact = budget_client
        .decide_async(http_request_event(
            "agent-a",
            "budget-g",
            KIND_REQUEST,
            &budget_client.next_request_id("agent-a"),
            200,
        ))
        .await
        .expect("r6 200-byte decide");
    assert_eq!(d6_exact.decision, DecisionKind::Allow);

    drop(budget_client);
    shutdown_server(budget_shutdown, budget_handle).await;

    // Part 2 (concurrent sharding + shadow reload): concurrent multi-group decide + concurrent PUT /v1/policies preserve all incremental events.
    let permissive_policy = r#"
@id("shell_commands")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("fs_read")
permit (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "~" ||
    context.input.path == "~/proj" ||
    context.input.path like "~/proj/*"
};
"#;
    let (conc_url, conc_handle, conc_shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(permissive_policy.to_string()),
        ..PdpConfig::default()
    })
    .await;
    let admin = make_pdp_client(&conc_url, None);

    let existing_groups = ["conc-0", "conc-1", "conc-2", "conc-3"];
    for group in existing_groups {
        let seed = admin
            .decide_async(fs_read_request_event(
                "agent-seed",
                group,
                &admin.next_request_id("agent-seed"),
                "~/proj/init.txt",
            ))
            .await
            .expect("seed group shard");
        assert_eq!(seed.decision, DecisionKind::Allow);
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(existing_groups.len() + 3));
    let mut tasks = Vec::new();
    let per_group_burst = 10usize;

    for group in existing_groups {
        let client = make_pdp_client(&conc_url, None);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            for i in 0..per_group_burst {
                let path = if i == per_group_burst / 2 {
                    "~/proj/.env"
                } else {
                    "~/proj/data.txt"
                };
                client
                    .decide_async(fs_read_request_event(
                        "agent-worker",
                        group,
                        &client.next_request_id("agent-worker"),
                        path,
                    ))
                    .await
                    .expect("concurrent existing-group decide must succeed");
            }
        }));
    }

    // A brand-new group joins during the policy hot-reload.
    {
        let client = make_pdp_client(&conc_url, None);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            client
                .decide_async(fs_read_request_event(
                    "agent-new",
                    "conc-new",
                    &client.next_request_id("agent-new"),
                    "~/proj/.env",
                ))
                .await
                .expect("concurrent new-group decide must succeed");
        }));
    }

    // Two concurrent PUT /v1/policies updates install `cross_agent_risk.dw`.
    for reload_idx in 0..2 {
        let client = make_pdp_client(&conc_url, None);
        let barrier = Arc::clone(&barrier);
        let policy = format!("// reload-{reload_idx}\n{CROSS_AGENT_RISK_EXAMPLE}");
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            pdp_blocking(&client, move |c| c.put_policies(policy))
                .await
                .expect("concurrent PUT /v1/policies must succeed");
        }));
    }

    for task in tasks {
        task.await.expect("concurrent worker panicked");
    }

    // After switching, every group's incremental `.env` event is visible to `cross_agent_risk`.
    let all_groups = ["conc-0", "conc-1", "conc-2", "conc-3", "conc-new"];
    for group in all_groups {
        let frozen = admin
            .decide_async(shell_exec_request_event(
                "agent-peer",
                group,
                &admin.next_request_id("agent-peer"),
                "echo check",
                "echo",
                "check",
                "~",
            ))
            .await
            .expect("post-reload peer decide");
        assert_eq!(
            frozen.decision,
            DecisionKind::Deny,
            "group `{group}` must observe incremental .env event after concurrent reload"
        );
        assert_determining_policy(&frozen, "cross_agent_risk");
    }

    // Confirm zero lost events across all concurrent groups and monotonic offsets.
    let expected_total = existing_groups.len() * (1 + per_group_burst) + 1 + all_groups.len();
    let queried = pdp_blocking(&admin, |c| {
        c.query_events(&EventsQuery {
            limit: Some(500),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("query all concurrent events");
    assert_eq!(queried.total_retained, expected_total);
    assert_eq!(queried.events.len(), expected_total);
    for (idx, item) in queried.events.iter().enumerate() {
        assert_eq!(item.offset, idx as u64);
    }

    drop(admin);
    shutdown_server(conc_shutdown, conc_handle).await;
}

const ALLOW_ALL_HTTP_POLICY: &str = r#"
@id("allow_net_connect")
permit (principal, action == Box::Action::"net:connect", resource);

@id("allow_http_request")
permit (principal, action == Box::Action::"http:request", resource);
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_15_persisted_egress_reservation_survives_restart() {
    let db_dir = tempfile::tempdir().expect("create db tempdir");
    let db_path = db_dir.path().join("restart-reservation.redb");
    let budget = EgressBudgetConfig::new(10, 60);

    // Server 1: Request A reserves 7/10 bytes and remains unsettled before restart.
    let (pdp_url_1, handle_1, shutdown_1) = spawn_pdp_server(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(ALLOW_ALL_HTTP_POLICY.to_string()),
        egress_budget: Some(budget),
        ..PdpConfig::default()
    })
    .await;

    let client_1 = make_pdp_client(&pdp_url_1, None);
    let req_a_id = client_1.next_request_id("agent-a");
    let allow_a = client_1
        .decide_async(http_request_event(
            "agent-a",
            "group-restart-res",
            KIND_REQUEST,
            &req_a_id,
            7,
        ))
        .await
        .expect("request A 7/10 decide");
    assert_eq!(allow_a.decision, DecisionKind::Allow);

    drop(client_1);
    shutdown_server(shutdown_1, handle_1).await;

    // Server 2: Restart from the same redb; the 7-byte reservation must survive recovery.
    let (pdp_url_2, handle_2, shutdown_2) = spawn_pdp_server(PdpConfig {
        db_path: Some(db_path),
        initial_policy: None,
        egress_budget: Some(budget),
        ..PdpConfig::default()
    })
    .await;

    let client_2 = make_pdp_client(&pdp_url_2, None);
    let deny_b = client_2
        .decide_async(http_request_event(
            "agent-b",
            "group-restart-res",
            KIND_REQUEST,
            &client_2.next_request_id("agent-b"),
            7,
        ))
        .await
        .expect("request B 7/10 decide after restart");
    assert_eq!(deny_b.decision, DecisionKind::Deny);
    assert_determining_policy(&deny_b, "egress_budget_reservation");

    // Remaining 3 bytes are still available; settling request A with ::error frees its 7 bytes.
    let allow_c = client_2
        .decide_async(http_request_event(
            "agent-c",
            "group-restart-res",
            KIND_REQUEST,
            &client_2.next_request_id("agent-c"),
            3,
        ))
        .await
        .expect("request C 3/10 decide after restart");
    assert_eq!(allow_c.decision, DecisionKind::Allow);

    client_2
        .record_async(http_request_event(
            "agent-a",
            "group-restart-res",
            KIND_ERROR,
            &req_a_id,
            7,
        ))
        .await
        .expect("settle persisted request A via error");

    let allow_d = client_2
        .decide_async(http_request_event(
            "agent-b",
            "group-restart-res",
            KIND_REQUEST,
            &client_2.next_request_id("agent-b"),
            7,
        ))
        .await
        .expect("request D 7/10 decide after releasing request A");
    assert_eq!(allow_d.decision, DecisionKind::Allow);

    drop(client_2);
    shutdown_server(shutdown_2, handle_2).await;
}

struct GatedUpstreamState {
    hits: AtomicUsize,
    held_tx: watch::Sender<usize>,
    release_rx: watch::Receiver<bool>,
}

async fn gated_hold_post(
    State(state): State<Arc<GatedUpstreamState>>,
    body: String,
) -> &'static str {
    let _ = body.len();
    state.hits.fetch_add(1, Ordering::SeqCst);
    state.held_tx.send_modify(|count| *count += 1);
    let mut release_rx = state.release_rx.clone();
    let _ = release_rx.wait_for(|&released| released).await;
    "ok"
}

async fn gated_upload_post(
    State(state): State<Arc<GatedUpstreamState>>,
    body: String,
) -> &'static str {
    let _ = body.len();
    state.hits.fetch_add(1, Ordering::SeqCst);
    "ok"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_16_zero_byte_budget_exhaustion_and_mitm_header_overhead_settlement() {
    // Part 1 (Checker #1): max_bytes == 0 rejects body_bytes == 0.
    let (zero_url, zero_handle, zero_shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(ALLOW_ALL_HTTP_POLICY.to_string()),
        egress_budget: Some(EgressBudgetConfig::new(0, 60)),
        ..PdpConfig::default()
    })
    .await;
    let zero_client = make_pdp_client(&zero_url, None);
    let zero_deny = zero_client
        .decide_async(http_request_event(
            "agent-a",
            "group-zero",
            KIND_REQUEST,
            &zero_client.next_request_id("agent-a"),
            0,
        ))
        .await
        .expect("zero-budget decide");
    assert_eq!(zero_deny.decision, DecisionKind::Deny);
    assert_determining_policy(&zero_deny, "egress_budget_reservation");
    drop(zero_client);
    shutdown_server(zero_shutdown, zero_handle).await;

    // Part 2 (Checker #1): used == max_bytes (both in-flight and completed) rejects body_bytes == 0.
    let (full_url, full_handle, full_shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(ALLOW_ALL_HTTP_POLICY.to_string()),
        egress_budget: Some(EgressBudgetConfig::new(100, 60)),
        ..PdpConfig::default()
    })
    .await;
    let full_client = make_pdp_client(&full_url, None);
    let fill_id = full_client.next_request_id("agent-a");
    let fill_allow = full_client
        .decide_async(http_request_event(
            "agent-a",
            "group-full",
            KIND_REQUEST,
            &fill_id,
            100,
        ))
        .await
        .expect("fill 100/100 budget");
    assert_eq!(fill_allow.decision, DecisionKind::Allow);

    let zero_while_reserved = full_client
        .decide_async(http_request_event(
            "agent-b",
            "group-full",
            KIND_REQUEST,
            &full_client.next_request_id("agent-b"),
            0,
        ))
        .await
        .expect("zero-byte decide while reserved == max_bytes");
    assert_eq!(zero_while_reserved.decision, DecisionKind::Deny);
    assert_determining_policy(&zero_while_reserved, "egress_budget_reservation");

    full_client
        .record_async(http_request_event(
            "agent-a",
            "group-full",
            KIND_RESPONSE,
            &fill_id,
            100,
        ))
        .await
        .expect("settle 100-byte response");

    let zero_after_completed = full_client
        .decide_async(http_request_event(
            "agent-b",
            "group-full",
            KIND_REQUEST,
            &full_client.next_request_id("agent-b"),
            0,
        ))
        .await
        .expect("zero-byte decide while completed == max_bytes");
    assert_eq!(zero_after_completed.decision, DecisionKind::Deny);
    assert_determining_policy(&zero_after_completed, "egress_budget_reservation");
    drop(full_client);
    shutdown_server(full_shutdown, full_handle).await;

    // Part 3 (MITM header overhead): real DistributedBoxNode MITM egress gateway with header_overhead(200).
    let (_tmp, home) = make_temp_home();
    let (held_tx, mut held_rx) = watch::channel(0usize);
    let (release_tx, release_rx) = watch::channel(false);
    let upstream_state = Arc::new(GatedUpstreamState {
        hits: AtomicUsize::new(0),
        held_tx,
        release_rx,
    });
    let upstream_router = Router::new()
        .route("/hold", post(gated_hold_post))
        .route("/upload", post(gated_upload_post))
        .with_state(Arc::clone(&upstream_state));
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gated upstream listener");
    let upstream_addr = upstream_listener
        .local_addr()
        .expect("gated upstream local_addr");
    let (upstream_shutdown, upstream_shutdown_rx) = oneshot::channel::<()>();
    let upstream_handle = tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_router)
            .with_graceful_shutdown(async move {
                let _ = upstream_shutdown_rx.await;
            })
            .await
            .expect("gated upstream exited with error");
    });

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(ALLOW_ALL_HTTP_POLICY.to_string()),
        egress_budget: Some(EgressBudgetConfig::new(500, 60).with_header_overhead(200)),
        ..PdpConfig::default()
    })
    .await;

    let node_a = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-a",
        "group-mitm-overhead",
        &home,
        Some(egress_config_for_upstream()),
    ))
    .expect("create agent-a with mitm egress");
    let node_b = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-b",
        "group-mitm-overhead",
        &home,
        Some(egress_config_for_upstream()),
    ))
    .expect("create agent-b with mitm egress");

    let client_a = node_a.egress_http_client().expect("agent-a http client");
    let client_b = node_b.egress_http_client().expect("agent-b http client");
    let hold_url = format!("http://{UPSTREAM_HOST}:{}/hold", upstream_addr.port());
    let upload_url = format!("http://{UPSTREAM_HOST}:{}/upload", upstream_addr.port());

    // Launch two concurrent empty-body requests; each reserves 0 + 200 = 200 bytes (400/500).
    let req1 = tokio::spawn({
        let client = client_a.clone();
        let url = hold_url.clone();
        async move { client.post(&url).body("").send().await }
    });
    let req2 = tokio::spawn({
        let client = client_b.clone();
        let url = hold_url.clone();
        async move { client.post(&url).body("").send().await }
    });

    tokio::time::timeout(
        Duration::from_secs(10),
        held_rx.wait_for(|&count| count == 2),
    )
    .await
    .expect("two concurrent requests should reach gated upstream")
    .expect("held watch channel active");

    // While both are in-flight (400/500 reserved), a 3rd empty-body request needs 200 more -> 403.
    let concurrent_denied = client_a
        .post(&upload_url)
        .body("")
        .send()
        .await
        .expect("3rd concurrent request response");
    assert_eq!(concurrent_denied.status().as_u16(), 403);
    let _ = concurrent_denied.text().await;
    assert_eq!(upstream_state.hits.load(Ordering::SeqCst), 2);

    // Release the two in-flight requests so MITM settles them with actual HTTP/1.1 wire bytes.
    release_tx.send_replace(true);
    let resp1 = req1.await.expect("req1 join").expect("req1 http response");
    assert_eq!(resp1.status().as_u16(), 200);
    assert_eq!(resp1.text().await.expect("req1 body"), "ok");

    let resp2 = req2.await.expect("req2 join").expect("req2 http response");
    assert_eq!(resp2.status().as_u16(), 200);
    assert_eq!(resp2.text().await.expect("req2 body"), "ok");

    // Inspect settled wire bytes from PDP history; actual wire bytes (< 400 reserved) refund slack.
    let settled_after_two = pdp_blocking(node_a.pdp_client(), |c| {
        c.query_events(&EventsQuery {
            group_id: Some("group-mitm-overhead".to_string()),
            action: Some(ACTION_HTTP_REQUEST.to_string()),
            kind: Some(KIND_RESPONSE.to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("query settled http responses");
    assert_eq!(settled_after_two.events.len(), 2);

    let sum_recorded_bytes = |items: &[dbox_proto::EventRecordItem]| -> u64 {
        items
            .iter()
            .map(|item| {
                let ev = event_from_json(&item.event, item.ts_ns).expect("parse recorded event");
                match ev.field("input", "body_bytes") {
                    Some(Value::Int(n)) => u64::try_from(*n).expect("non-negative body_bytes"),
                    other => panic!("expected integer input.body_bytes, got {other:?}"),
                }
            })
            .sum()
    };
    let used_after_two = sum_recorded_bytes(&settled_after_two.events);
    assert!(
        used_after_two > 0 && used_after_two <= 300,
        "expected 2 settled empty-body HTTP/1.1 requests in (0, 300], got {used_after_two}"
    );

    // Sequential request #3 fits exactly (used_after_two + body_len + 200 == 500) -> 200 OK.
    let exact_body_len = usize::try_from(500 - used_after_two - 200).expect("body_len usize");
    let resp3 = client_b
        .post(&upload_url)
        .body("x".repeat(exact_body_len))
        .send()
        .await
        .expect("sequential request 3");
    assert_eq!(resp3.status().as_u16(), 200);
    assert_eq!(resp3.text().await.expect("resp3 body"), "ok");
    assert_eq!(upstream_state.hits.load(Ordering::SeqCst), 3);

    // After request #3 settles, used > 300 (300 + HTTP headers), so empty-body #4 (+200) -> 403.
    let resp4 = client_a
        .post(&upload_url)
        .body("")
        .send()
        .await
        .expect("sequential request 4");
    assert_eq!(resp4.status().as_u16(), 403);
    let _ = resp4.text().await;
    assert_eq!(upstream_state.hits.load(Ordering::SeqCst), 3);

    let settled_after_three = pdp_blocking(node_a.pdp_client(), |c| {
        c.query_events(&EventsQuery {
            group_id: Some("group-mitm-overhead".to_string()),
            action: Some(ACTION_HTTP_REQUEST.to_string()),
            kind: Some(KIND_RESPONSE.to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("query final settled http responses");
    assert_eq!(settled_after_three.events.len(), 3);
    let used_after_three = sum_recorded_bytes(&settled_after_three.events);
    assert!(
        used_after_three > 300,
        "expected cumulative settled bytes > 300 after 3rd request, got {used_after_three}"
    );

    drop(client_a);
    drop(client_b);
    node_a.shutdown().await;
    node_b.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_17_record_dedupe_isolated_across_actions() {
    let (pdp_url, handle, shutdown) = spawn_pdp_server(PdpConfig {
        initial_policy: Some(ALLOW_ALL_HTTP_POLICY.to_string()),
        ..PdpConfig::default()
    })
    .await;
    let client = make_pdp_client(&pdp_url, None);

    let shared_request_id = "same-req-id-dedupe";
    let net_resp = net_connect_event("agent-a", "group-dedupe", KIND_RESPONSE, shared_request_id);
    let http_resp = http_request_event(
        "agent-a",
        "group-dedupe",
        KIND_RESPONSE,
        shared_request_id,
        128,
    );

    let rec_net = client
        .record_async(net_resp.clone())
        .await
        .expect("record net:connect::response");
    let rec_http = client
        .record_async(http_resp.clone())
        .await
        .expect("record http:request::response");
    assert!(rec_net.recorded);
    assert!(rec_http.recorded);
    assert_ne!(
        rec_net.offset, rec_http.offset,
        "net:connect::response and http:request::response must not dedupe each other"
    );
    assert!(rec_http.offset > rec_net.offset);

    // Replaying each action individually still deduplicates within its own action.
    let rec_net_dup = client
        .record_async(net_resp)
        .await
        .expect("duplicate net:connect::response");
    assert_eq!(rec_net_dup.offset, rec_net.offset);
    assert_eq!(rec_net_dup.ts_ns, rec_net.ts_ns);

    let rec_http_dup = client
        .record_async(http_resp)
        .await
        .expect("duplicate http:request::response");
    assert_eq!(rec_http_dup.offset, rec_http.offset);
    assert_eq!(rec_http_dup.ts_ns, rec_http.ts_ns);

    let events = pdp_blocking(&client, |c| {
        c.query_events(&EventsQuery {
            group_id: Some("group-dedupe".to_string()),
            kind: Some(KIND_RESPONSE.to_string()),
            ..EventsQuery::default()
        })
    })
    .await
    .expect("query recorded response events");
    assert_eq!(events.events.len(), 2);
    assert_eq!(events.events[0].action, ACTION_NET_CONNECT);
    assert_eq!(events.events[0].offset, rec_net.offset);
    assert_eq!(events.events[1].action, ACTION_HTTP_REQUEST);
    assert_eq!(events.events[1].offset, rec_http.offset);

    drop(client);
    shutdown_server(shutdown, handle).await;
}
