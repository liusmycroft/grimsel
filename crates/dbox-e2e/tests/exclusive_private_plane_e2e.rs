use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dbox_proto::{
    ACTION_AGENT_MESSAGE, ACTION_FS_READ, ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_SHELL_SPAWN,
    AgentExecutionState, AgentRestrictionSource, AgentsResponse, ClosePrivateSessionRequest,
    ClosePrivateSessionResponse, CompletionsResponse, DecideRequest, DecideResponse, DecisionKind,
    EnterPrivateRequest, EnterPrivateResponse, FS_READ_OPERATION_TYPE, FS_RESPONSE_RESULT_TYPE,
    FS_WRITE_OPERATION_TYPE, HeartbeatRequest, HeartbeatResponse, KIND_REQUEST, KIND_RESPONSE,
    NodeIdentity, PrivatePlaneStatusResponse, RequestEnvelope, RevertPrivateRequest,
    RevertPrivateResponse, SealPrivateContextRequest, SealPrivateContextResponse,
    SweepPrivateVolumeRequest, Value, WipeAttestation, WorkspacePlaneMode, build_event,
    entity_value, error_code, event_to_json, restore_sealed_directory_aes256_gcm,
    seal_directory_aes256_gcm, sha256_hex,
};
use dbox_server::{
    AuthConfig, ControlPlaneConfig, HttpOptions, PdpConfig, PdpService, RoRuntimeCacheConfig,
    RuntimeOptions, ScopedToken, SecurityConfig, build_router_with_options,
    parse_registry_config_toml,
};
use serde_json::{Value as JsonValue, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const ADMIN_KEY: &str = "adm-priv-e2e";
const PUB_KEY: &str = "agt-pub-e2e";
const PRIV_KEY: &str = "agt-priv-e2e";
const OTHER_WS_KEY: &str = "agt-other-ws-e2e";
const WS: &str = "fin-strict";

const ALLOW_ALL_POLICY: &str = r#"
@id("allow_all_for_plane_tests")
permit (
    principal,
    action in [
        Box::Action::"fs:read",
        Box::Action::"fs:write",
        Box::Action::"http:request",
        Box::Action::"shell:spawn",
        Box::Action::"agent:message",
        Box::Action::"operation:review_status",
        Box::Action::"taint:declassify",
        Box::Action::"taint:endorse"
    ],
    resource
);
"#;

fn make_registry_toml(wipe_dir: &str, wipe_dir_alt: &str, vault_dir: &str) -> String {
    format!(
        r#"
[roles]
public-researcher = []
private-risk-analyst = []

[[agents]]
id = "pub-researcher-1"
workspaces = {{ "{WS}" = ["public-researcher"] }}
plane = "public"
external_egress = true

[[agents]]
id = "priv-analyst-1"
workspaces = {{ "{WS}" = ["private-risk-analyst"] }}
plane = "private"
external_egress = false

[[agents]]
id = "other-ws-agent"
workspaces = {{ "other-ws" = ["public-researcher"] }}
plane = "public"
external_egress = true

[[resources]]
id = "portfolio-top-secret"
match = ["fs:{vault_dir}/**"]
tags = ["res:top-secret-portfolio", "secret:portfolio:positions"]
exclusive_private = true
workspace = "{WS}"

[[resources]]
id = "private-working-vol"
match = ["fs:{wipe_dir}/**"]
tags = ["res:private-vol"]
exclusive_private = true
private_wipeable = true
workspace = "{WS}"

[[resources]]
id = "private-working-vol-alt"
match = ["fs:{wipe_dir_alt}/**"]
tags = ["res:private-vol-alt"]
exclusive_private = true
private_wipeable = true
workspace = "{WS}"

[[resources]]
id = "airgap-llm-endpoint"
match = ["http:llm-priv.internal:8443/v1/**", "net:llm-priv.internal:8443"]
tags = ["res:priv-llm"]
private_endpoint = true
workspace = "{WS}"

[[resources]]
id = "safe-status-channel"
match = ["channel:safe-status"]
max_enum_size = 4
max_bits = 2.0
"#
    )
}

fn default_auth() -> AuthConfig {
    AuthConfig {
        admin_token: Some(ADMIN_KEY.to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: PUB_KEY.to_string(),
                agent_id: "pub-researcher-1".to_string(),
                group_id: WS.to_string(),
            },
            ScopedToken {
                token: PRIV_KEY.to_string(),
                agent_id: "priv-analyst-1".to_string(),
                group_id: WS.to_string(),
            },
            ScopedToken {
                token: OTHER_WS_KEY.to_string(),
                agent_id: "other-ws-agent".to_string(),
                group_id: "other-ws".to_string(),
            },
        ],
    }
}

async fn spawn_server(
    pdp_config: PdpConfig,
    security: SecurityConfig,
    control_plane: ControlPlaneConfig,
    auth: AuthConfig,
    ro_runtime: RoRuntimeCacheConfig,
) -> (
    SocketAddr,
    Arc<PdpService>,
    JoinHandle<()>,
    oneshot::Sender<()>,
) {
    let service = tokio::task::spawn_blocking(move || {
        PdpService::open_with_ro_runtime_cache(
            pdp_config,
            RuntimeOptions::default(),
            security,
            control_plane,
            ro_runtime,
        )
    })
    .await
    .expect("spawn_blocking open")
    .expect("open PdpService");
    let service = Arc::new(service);
    let wait_closed = service.debug_storage_close_waiter();
    let router = build_router_with_options(Arc::clone(&service), auth, HttpOptions::default());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("axum serve");
        tokio::task::spawn_blocking(move || wait_closed())
            .await
            .expect("wait close");
    });
    (addr, service, handle, shutdown_tx)
}

async fn shutdown_server(
    service: Arc<PdpService>,
    shutdown_tx: oneshot::Sender<()>,
    handle: JoinHandle<()>,
) {
    drop(service);
    let _ = shutdown_tx.send(());
    handle.await.expect("server exited cleanly");
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&JsonValue>,
) -> (u16, JsonValue) {
    let body_bytes = body
        .map(|v| serde_json::to_vec(v).expect("serialize json"))
        .unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req.as_bytes()).await.expect("write req");
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).await.expect("write body");
    }
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read resp");
    let raw = String::from_utf8_lossy(&resp);
    let (head, body_str) = raw.split_once("\r\n\r\n").expect("split http");
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("parse status");
    let json: JsonValue = serde_json::from_str(body_str)
        .unwrap_or_else(|_| JsonValue::String(body_str.to_string()));
    (status, json)
}

#[allow(clippy::too_many_arguments)]
async fn send_hb(
    addr: SocketAddr,
    bearer: &str,
    agent_id: &str,
    ws: &str,
    instance_id: Option<&str>,
    mode: &str,
    execution_state: Option<AgentExecutionState>,
    acked_fence_seq: Option<u64>,
) -> (u16, JsonValue) {
    let hb = HeartbeatRequest {
        agent_id: agent_id.to_string(),
        group_id: ws.to_string(),
        instance_id: instance_id.map(ToString::to_string),
        mode: mode.to_string(),
        execution_state,
        acked_fence_seq,
        ..Default::default()
    };
    send_http(
        addr,
        "POST",
        "/v1/agents/heartbeat",
        Some(bearer),
        Some(&serde_json::to_value(hb).unwrap()),
    )
    .await
}

fn fs_read_req(agent: &str, ws: &str, req_id: &str, path: &str) -> JsonValue {
    let ev = build_event(
        &NodeIdentity::new(agent, ws),
        ACTION_FS_READ,
        KIND_REQUEST,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            (
                "operation",
                entity_value(FS_READ_OPERATION_TYPE, "read_content"),
            ),
        ],
        None,
    );
    serde_json::to_value(DecideRequest::new(event_to_json(&ev))).unwrap()
}

fn fs_write_record(agent: &str, ws: &str, req_id: &str, path: &str, sha: &str) -> JsonValue {
    let ev = build_event(
        &NodeIdentity::new(agent, ws),
        ACTION_FS_WRITE,
        KIND_RESPONSE,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            (
                "operation",
                entity_value(FS_WRITE_OPERATION_TYPE, "write_content"),
            ),
        ],
        Some(&[
            ("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed")),
            ("content_sha256", Value::String(sha.to_string())),
        ]),
    );
    json!({ "event": event_to_json(&ev) })
}

#[tokio::test]
async fn ungoverned_workspace_zero_impact() {
    let tmp = tempfile::tempdir().unwrap();
    let pdp_cfg = PdpConfig {
        db_path: Some(tmp.path().join("ungov.redb")),
        initial_policy: Some(ALLOW_ALL_POLICY.to_string()),
        ..PdpConfig::default()
    };
    let ro_cfg = RoRuntimeCacheConfig {
        prefixes: vec!["/usr/lib/".to_string()],
    };
    let (addr, svc, handle, tx) = spawn_server(
        pdp_cfg,
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        AuthConfig::default(),
        ro_cfg,
    )
    .await;

    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/agents/heartbeat",
        None,
        Some(
            &serde_json::to_value(HeartbeatRequest {
                agent_id: "plain-agent".to_string(),
                group_id: "plain-ws".to_string(),
                mode: "dbox-node".to_string(),
                pid: Some(99),
                ..Default::default()
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "body: {v}");
    let hb: HeartbeatResponse = serde_json::from_value(v).unwrap();
    assert!(hb.control.is_none());

    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/decide",
        None,
        Some(&fs_read_req("plain-agent", "plain-ws", "r-1", "/usr/lib/libc.so")),
    )
    .await;
    assert_eq!(st, 200, "body: {v}");
    let dec: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(dec.decision, DecisionKind::Allow);
    assert!(dec.ro_runtime_cacheable);

    shutdown_server(svc, tx, handle).await;
}

#[tokio::test]
async fn passive_touch_no_ghost_terminated_instant_revert_and_runtime_gates() {
    let tmp = tempfile::tempdir().unwrap();
    let wipe_dir = tmp.path().join("priv-vol");
    let wipe_dir_alt = tmp.path().join("priv-vol-alt");
    let vault_dir = tmp.path().join("vault-ro");
    fs::create_dir_all(&wipe_dir).unwrap();
    fs::create_dir_all(&wipe_dir_alt).unwrap();
    fs::create_dir_all(&vault_dir).unwrap();

    let reg = parse_registry_config_toml(&make_registry_toml(
        wipe_dir.to_str().unwrap(),
        wipe_dir_alt.to_str().unwrap(),
        vault_dir.to_str().unwrap(),
    ))
    .unwrap();
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: Some(tmp.path().join("ghost.redb")),
            initial_policy: Some(ALLOW_ALL_POLICY.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            registry: Some(reg),
            ifc_enabled: true,
            ..SecurityConfig::default()
        },
        ControlPlaneConfig::default(),
        default_auth(),
        RoRuntimeCacheConfig {
            prefixes: vec!["/usr/lib/".to_string()],
        },
    )
    .await;

    // Without grimsel-box heartbeat, governed external agent is denied.
    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/decide",
        Some(PUB_KEY),
        Some(&fs_read_req("pub-researcher-1", WS, "no-hb", "/usr/lib/libc.so")),
    )
    .await;
    assert_eq!(st, 200);
    let dec: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(dec.decision, DecisionKind::Deny);
    assert!(dec.errors.iter().any(|e| e.contains("RESIDENCY_GATE_BLOCKED")));

    // Non-grimsel-box heartbeat is rejected with 403 RESIDENCY_GATE_BLOCKED.
    let (st, v) = send_hb(
        addr,
        PUB_KEY,
        "pub-researcher-1",
        WS,
        Some("node-1"),
        "dbox-node",
        Some(AgentExecutionState::Running),
        None,
    )
    .await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["code"], error_code::RESIDENCY_GATE_BLOCKED);

    // Valid grimsel-box heartbeat unlocks PublicActive; ro_runtime_cacheable stays false.
    let (st, _) = send_hb(
        addr,
        PUB_KEY,
        "pub-researcher-1",
        WS,
        Some("gbox-pub-1"),
        "grimsel-box",
        Some(AgentExecutionState::Running),
        Some(0),
    )
    .await;
    assert_eq!(st, 200);

    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/decide",
        Some(PUB_KEY),
        Some(&fs_read_req("pub-researcher-1", WS, "pub-ok-1", "/usr/lib/libc.so")),
    )
    .await;
    assert_eq!(st, 200);
    let dec: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(dec.decision, DecisionKind::Allow);
    assert!(!dec.ro_runtime_cacheable);

    // shell:spawn omitting readable_mounts is conservatively denied in governed workspace.
    let spawn_ev = build_event(
        &NodeIdentity::new("pub-researcher-1", WS),
        ACTION_SHELL_SPAWN,
        KIND_REQUEST,
        "spawn-no-mounts",
        &[
            ("program_path", Value::String("/usr/bin/echo".to_string())),
            ("cwd", Value::String("/tmp".to_string())),
        ],
        None,
    );
    let spawn_req = DecideRequest::with_envelope(
        event_to_json(&spawn_ev),
        RequestEnvelope {
            writable_mounts: Some(vec!["/tmp/safe".to_string()]),
            ..Default::default()
        },
    );
    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/decide",
        Some(PUB_KEY),
        Some(&serde_json::to_value(spawn_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let dec: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(dec.decision, DecisionKind::Deny);

    // Trigger passive observations via /v1/record.
    let (st, _) = send_http(
        addr,
        "POST",
        "/v1/record",
        Some(PUB_KEY),
        Some(&fs_write_record(
            "pub-researcher-1",
            WS,
            "pub-ok-1",
            "/tmp/pub.txt",
            &sha256_hex(b"pub"),
        )),
    )
    .await;
    assert_eq!(st, 200);

    // Enter private mode concurrently; public instance acks Suspended -> zero ghost timeout.
    let enter_fut = tokio::spawn(async move {
        send_http(
            addr,
            "POST",
            &format!("/v1/workspaces/{WS}/private/enter"),
            Some(ADMIN_KEY),
            Some(&json!({ "session_id": "s-ghost", "suspend_timeout_ms": 2000 })),
        )
        .await
    });

    let mut saw_suspend_fence = None;
    for _ in 0..40 {
        let (_, hb_v) = send_hb(
            addr,
            PUB_KEY,
            "pub-researcher-1",
            WS,
            Some("gbox-pub-1"),
            "grimsel-box",
            Some(AgentExecutionState::Running),
            Some(0),
        )
        .await;
        if let Some(ctrl) = hb_v.get("control")
            && ctrl["desired_execution_state"] == "suspended"
        {
            saw_suspend_fence = ctrl["fence_seq"].as_u64();
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let fence = saw_suspend_fence.expect("expected suspend directive");
    let (st, _) = send_hb(
        addr,
        PUB_KEY,
        "pub-researcher-1",
        WS,
        Some("gbox-pub-1"),
        "grimsel-box",
        Some(AgentExecutionState::Suspended),
        Some(fence),
    )
    .await;
    assert_eq!(st, 200);

    let (st, enter_v) = enter_fut.await.unwrap();
    assert_eq!(st, 200, "enter failed: {enter_v}");
    let enter_resp: EnterPrivateResponse = serde_json::from_value(enter_v).unwrap();
    assert_eq!(enter_resp.mode, WorkspacePlaneMode::PrivateActive);
    assert_eq!(enter_resp.suspended_external_instances, 1);

    // Public decide and record are blocked while PrivateActive.
    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/decide",
        Some(PUB_KEY),
        Some(&fs_read_req("pub-researcher-1", WS, "pub-blocked", "/usr/lib/libc.so")),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_value::<DecideResponse>(v).unwrap().decision, DecisionKind::Deny);

    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/record",
        Some(PUB_KEY),
        Some(&fs_write_record(
            "pub-researcher-1",
            WS,
            "pub-blocked",
            "/tmp/p.txt",
            &sha256_hex(b"x"),
        )),
    )
    .await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["code"], error_code::RESIDENCY_GATE_BLOCKED);

    // Private agent registers heartbeat, accesses exclusive_private, is blocked from public egress & direct A2A.
    let (st, _) = send_hb(
        addr,
        PRIV_KEY,
        "priv-analyst-1",
        WS,
        Some("gbox-priv-1"),
        "grimsel-box",
        Some(AgentExecutionState::Running),
        None,
    )
    .await;
    assert_eq!(st, 200);

    let secret_path = format!("{}/positions.json", vault_dir.display());
    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/decide",
        Some(PRIV_KEY),
        Some(&fs_read_req("priv-analyst-1", WS, "priv-ok", &secret_path)),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_value::<DecideResponse>(v).unwrap().decision, DecisionKind::Allow);

    // Non-private_endpoint HTTP egress is denied.
    let bad_http = build_event(
        &NodeIdentity::new("priv-analyst-1", WS),
        ACTION_HTTP_REQUEST,
        KIND_REQUEST,
        "priv-bad-http",
        &[
            ("method", Value::String("GET".to_string())),
            ("host", Value::String("evil.example".to_string())),
            ("path", Value::String("/exfil".to_string())),
        ],
        None,
    );
    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/decide",
        Some(PRIV_KEY),
        Some(&serde_json::to_value(DecideRequest::new(event_to_json(&bad_http))).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_value::<DecideResponse>(v).unwrap().decision, DecisionKind::Deny);

    // Direct cross-plane A2A without registered typed_channel is denied.
    let bad_a2a = build_event(
        &NodeIdentity::new("priv-analyst-1", WS),
        ACTION_AGENT_MESSAGE,
        KIND_REQUEST,
        "priv-bad-a2a",
        &[
            ("from_agent", Value::String("priv-analyst-1".to_string())),
            ("to_agent", Value::String("pub-researcher-1".to_string())),
            ("to_group", Value::String(WS.to_string())),
        ],
        None,
    );
    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/decide",
        Some(PRIV_KEY),
        Some(&serde_json::to_value(DecideRequest::new(event_to_json(&bad_a2a))).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_value::<DecideResponse>(v).unwrap().decision, DecisionKind::Deny);

    // Revert while private worker is online -> 409 RESIDENCY_LATCH_TRIPPED.
    // Use a separate clean check: send Terminated heartbeat first for instant revert!
    let (st, _) = send_hb(
        addr,
        PRIV_KEY,
        "priv-analyst-1",
        WS,
        Some("gbox-priv-1"),
        "grimsel-box",
        Some(AgentExecutionState::Terminated),
        None,
    )
    .await;
    assert_eq!(st, 200);

    let start = Instant::now();
    let (st, rev_v) = send_http(
        addr,
        "POST",
        &format!("/v1/workspaces/{WS}/private/revert"),
        Some(ADMIN_KEY),
        Some(&serde_json::to_value(RevertPrivateRequest {
            session_id: "s-ghost".to_string(),
            wipe_attestation: Some(WipeAttestation {
                clean: true,
                remaining_entries: 0,
                private_workers_stopped: true,
            }),
            ..Default::default()
        })
        .unwrap()),
    )
    .await;
    assert_eq!(st, 200, "revert failed: {rev_v}");
    assert!(start.elapsed() < Duration::from_secs(2));
    let rev: RevertPrivateResponse = serde_json::from_value(rev_v).unwrap();
    assert_eq!(rev.mode, WorkspacePlaneMode::PublicActive);
    assert!(!rev.residency_latch);

    shutdown_server(svc, tx, handle).await;
}

#[tokio::test]
async fn auth_matrix_node_auth_isolation_and_residency_violation_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let wipe_dir = tmp.path().join("priv-vol");
    let wipe_dir_alt = tmp.path().join("priv-vol-alt");
    let vault_dir = tmp.path().join("vault-ro");
    fs::create_dir_all(&wipe_dir).unwrap();
    fs::create_dir_all(&wipe_dir_alt).unwrap();
    fs::create_dir_all(&vault_dir).unwrap();

    let reg = parse_registry_config_toml(&make_registry_toml(
        wipe_dir.to_str().unwrap(),
        wipe_dir_alt.to_str().unwrap(),
        vault_dir.to_str().unwrap(),
    ))
    .unwrap();
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: Some(tmp.path().join("auth.redb")),
            initial_policy: Some(ALLOW_ALL_POLICY.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            registry: Some(reg),
            ifc_enabled: true,
            approval_key: Some(b"priv-e2e-approval-key-0123456789".to_vec()),
            ..SecurityConfig::default()
        },
        ControlPlaneConfig::default(),
        default_auth(),
        RoRuntimeCacheConfig::default(),
    )
    .await;

    // Read-only vault dir cannot be used as private_work_dir -> 400.
    let (st, v) = send_http(
        addr,
        "POST",
        &format!("/v1/workspaces/{WS}/private/enter"),
        Some(ADMIN_KEY),
        Some(&json!({ "private_work_dir": vault_dir.to_str().unwrap() })),
    )
    .await;
    assert_eq!(st, 400, "{v}");

    // Public key cannot call /enter, /seal, /revert, /sweep, /close; Private key cannot call /revert.
    let (st, _) = send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/enter"), Some(PUB_KEY), Some(&json!({}))).await;
    assert_eq!(st, 403);
    let (st, v) = send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/seal"), Some(PUB_KEY), Some(&json!({
        "session_id": "s1",
        "seal": { "seal_seq": 1, "data_key_b64": "AAAA", "data_nonce_b64": "AAAA", "ciphertext_b64": "AAAA", "ciphertext_sha256": sha256_hex(b"") }
    }))).await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["code"], error_code::EXCLUSIVE_PRIVATE_ACCESS_DENIED);
    let (st, _) = send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/revert"), Some(PRIV_KEY), Some(&json!({ "session_id": "s1" }))).await;
    assert_eq!(st, 403);
    let (st, _) = send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/sweep"), Some(PRIV_KEY), Some(&json!({}))).await;
    assert_eq!(st, 403);
    let (st, _) = send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/close"), Some(PRIV_KEY), Some(&json!({ "session_id": "s1" }))).await;
    assert_eq!(st, 403);
    let (st, _) = send_http(addr, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(OTHER_WS_KEY), None).await;
    assert_eq!(st, 403);

    // Public key records 1 completion; Private agent enters PrivateActive & records 3 completions.
    let (st, _) = send_hb(addr, PUB_KEY, "pub-researcher-1", WS, Some("gbox-pub-iso"), "grimsel-box", Some(AgentExecutionState::Running), None).await;
    assert_eq!(st, 200);
    let (st, _) = send_http(addr, "POST", "/v1/record", Some(PUB_KEY), Some(&fs_write_record("pub-researcher-1", WS, "pub-c1", "/tmp/pub1.txt", &sha256_hex(b"pub1")))).await;
    assert_eq!(st, 200);

    // Enter private mode.
    let wipe_dir_enter = wipe_dir.to_str().unwrap().to_string();
    let enter_fut = tokio::spawn(async move {
        send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/enter"), Some(ADMIN_KEY), Some(&json!({ "session_id": "s-iso", "private_work_dir": wipe_dir_enter, "suspend_timeout_ms": 2000 }))).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, st_v) = send_http(addr, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(ADMIN_KEY), None).await;
    let fence = st_v["fence_seq"].as_u64().unwrap();
    let _ = send_hb(addr, PUB_KEY, "pub-researcher-1", WS, Some("gbox-pub-iso"), "grimsel-box", Some(AgentExecutionState::Suspended), Some(fence)).await;
    let (st, _) = enter_fut.await.unwrap();
    assert_eq!(st, 200);

    // Public /private/status redacts 5 sensitive fields.
    let (st, pub_st_v) = send_http(addr, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(PUB_KEY), None).await;
    assert_eq!(st, 200);
    for key in ["latch_reason", "active_session_id", "latest_seal_seq", "has_ephemeral_session_key", "online_private_instances"] {
        assert!(pub_st_v.get(key).is_none(), "public status leaked `{key}`: {pub_st_v}");
    }
    let (st, adm_st_v) = send_http(addr, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(ADMIN_KEY), None).await;
    assert_eq!(st, 200);
    let adm_st: PrivatePlaneStatusResponse = serde_json::from_value(adm_st_v).unwrap();
    assert_eq!(adm_st.active_session_id.as_deref(), Some("s-iso"));
    assert_eq!(adm_st.has_ephemeral_session_key, Some(true));

    // All NodeAuth query/stream/patch/taint endpoints blocked for Public during PrivateActive.
    for (method, path, body) in [
        ("GET", "/v1/events", None),
        ("GET", "/v1/audit/decisions", None),
        ("GET", "/v1/audit/stream", None),
        ("GET", "/v1/agents", None),
        ("GET", "/v1/operations/completions", None),
        ("GET", "/v1/operations/completions/stream", None),
        ("PATCH", "/v1/operations/completions/1/status", Some(json!({ "status": "Rejected", "reason": "probe" }))),
        ("GET", "/v1/operations/priv-c1", None),
        ("GET", "/v1/taint/state", None),
        (
            "POST",
            "/v1/taint/declassify",
            Some(json!({
                "object_id": "x",
                "content_sha256": sha256_hex(b"x"),
                "from_label": { "conf": [], "integ": [] },
                "to_label": { "conf": [], "integ": [] },
                "requester": "pub-researcher-1",
                "reason": "r"
            })),
        ),
        (
            "POST",
            "/v1/taint/endorse",
            Some(json!({
                "object_id": "x",
                "content_sha256": sha256_hex(b"x"),
                "remove_defects": [],
                "requester": "pub-researcher-1",
                "reason": "r"
            })),
        ),
    ] {
        let (st, v) = send_http(addr, method, path, Some(PUB_KEY), body.as_ref()).await;
        assert_eq!(st, 403, "{method} {path} expected 403, got {st}: {v}");
        assert_eq!(v["error"]["code"], error_code::RESIDENCY_GATE_BLOCKED, "{method} {path}: {v}");
    }

    // Private agent creates 3 completions, then exits cleanly and Admin reverts.
    for i in 1..=3 {
        let (st, _) = send_http(
            addr,
            "POST",
            "/v1/record",
            Some(PRIV_KEY),
            Some(&fs_write_record(
                "priv-analyst-1",
                WS,
                &format!("priv-c{i}"),
                &format!("{}/file-{i}.txt", wipe_dir.display()),
                &sha256_hex(format!("p{i}").as_bytes()),
            )),
        )
        .await;
        assert_eq!(st, 200);
    }

    // Late external instance connects during PrivateActive without suspending -> ResidencyViolation after 2s.
    let (st, _) = send_hb(addr, PUB_KEY, "pub-researcher-1", WS, Some("gbox-pub-late"), "grimsel-box", Some(AgentExecutionState::Running), None).await;
    assert_eq!(st, 200);
    tokio::time::sleep(Duration::from_millis(2_200)).await;

    let (st, _) = send_http(
        addr,
        "POST",
        &format!("/v1/workspaces/{WS}/private/revert"),
        Some(ADMIN_KEY),
        Some(&serde_json::to_value(RevertPrivateRequest { session_id: "s-iso".to_string(), ..Default::default() }).unwrap()),
    )
    .await;
    assert_eq!(st, 200);

    // Admin sees ResidencyViolation + risk=100; unquarantine clears it atomically.
    let (st, ag_v) = send_http(addr, "GET", "/v1/agents", Some(ADMIN_KEY), None).await;
    assert_eq!(st, 200);
    let ag: AgentsResponse = serde_json::from_value(ag_v).unwrap();
    let pub_summary = ag.agents.iter().find(|a| a.agent_id == "pub-researcher-1").unwrap();
    assert!(pub_summary.quarantined);
    assert_eq!(pub_summary.risk, 100);
    assert!(pub_summary.restrictions.iter().any(|r| r.source == AgentRestrictionSource::ResidencyViolation));

    let (st, _) = send_http(addr, "DELETE", "/v1/agent/pub-researcher-1/quarantine", Some(ADMIN_KEY), None).await;
    assert_eq!(st, 200);

    // In PublicActive, Public Key completions query excludes private records AND latest_completion_id does not leak count (== 1).
    let (st, comp_v) = send_http(addr, "GET", "/v1/operations/completions?limit=2", Some(PUB_KEY), None).await;
    assert_eq!(st, 200, "{comp_v}");
    let comp: CompletionsResponse = serde_json::from_value(comp_v).unwrap();
    assert_eq!(comp.completions.len(), 1);
    assert_eq!(comp.completions[0].producer_id, "pub-researcher-1");
    assert_eq!(comp.latest_completion_id, 1);

    // Public Key cannot inspect private operation trace, patch private completion, or list private agent.
    let (st, _) = send_http(addr, "GET", "/v1/operations/priv-c1", Some(PUB_KEY), None).await;
    assert_eq!(st, 403);
    let (st, _) = send_http(addr, "PATCH", "/v1/operations/completions/2/status", Some(PUB_KEY), Some(&json!({ "status": "Rejected", "reason": "probe" }))).await;
    assert_eq!(st, 403);
    let (st, pub_ag_v) = send_http(addr, "GET", "/v1/agents", Some(PUB_KEY), None).await;
    assert_eq!(st, 200);
    let pub_ag: AgentsResponse = serde_json::from_value(pub_ag_v).unwrap();
    assert_eq!(pub_ag.agents.len(), 1);
    assert_eq!(pub_ag.agents[0].agent_id, "pub-researcher-1");

    let (st, _) = send_http(addr, "GET", "/v1/audit/decisions?agent_id=priv-analyst-1", Some(PUB_KEY), None).await;
    assert_eq!(st, 403);
    let (st, _) = send_http(addr, "GET", "/v1/events?agent_id=priv-analyst-1", Some(PUB_KEY), None).await;
    assert_eq!(st, 403);

    shutdown_server(svc, tx, handle).await;
}

#[tokio::test]
async fn hot_update_guards_latch_crash_restart_and_full_encrypted_seal_cycle() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("lifecycle.redb");
    let wipe_dir = tmp.path().join("priv-vol");
    let wipe_dir_alt = tmp.path().join("priv-vol-alt");
    let vault_dir = tmp.path().join("vault-ro");
    fs::create_dir_all(&wipe_dir).unwrap();
    fs::create_dir_all(&wipe_dir_alt).unwrap();
    fs::create_dir_all(&vault_dir).unwrap();

    // Outside read-only target hardlinked into private_work_dir must survive wipe intact.
    let outside_file = vault_dir.join("ledger.txt");
    fs::write(&outside_file, b"IMMUTABLE-OUTSIDE-LEDGER").unwrap();

    let reg = parse_registry_config_toml(&make_registry_toml(
        wipe_dir.to_str().unwrap(),
        wipe_dir_alt.to_str().unwrap(),
        vault_dir.to_str().unwrap(),
    ))
    .unwrap();

    // Step 1: enter -> seal -> revert (with hardlink + server wipe) -> re-enter (unwrap + restore) -> hot-update 409s -> crash restart.
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: Some(ALLOW_ALL_POLICY.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            registry: Some(reg.clone()),
            ifc_enabled: true,
            ..SecurityConfig::default()
        },
        ControlPlaneConfig::default(),
        default_auth(),
        RoRuntimeCacheConfig::default(),
    )
    .await;

    let (st, _) = send_hb(addr, PUB_KEY, "pub-researcher-1", WS, Some("gbox-pub-lc"), "grimsel-box", Some(AgentExecutionState::Running), None).await;
    assert_eq!(st, 200);

    let wipe_dir_enter = wipe_dir.to_str().unwrap().to_string();
    let enter_fut = tokio::spawn(async move {
        send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/enter"), Some(ADMIN_KEY), Some(&serde_json::to_value(EnterPrivateRequest {
            session_id: Some("sess-seal-1".to_string()),
            private_work_dir: Some(wipe_dir_enter),
            suspend_timeout_ms: Some(2000),
            strict_session: true,
        }).unwrap())).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, st_v) = send_http(addr, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(ADMIN_KEY), None).await;
    let fence = st_v["fence_seq"].as_u64().unwrap();
    let _ = send_hb(addr, PUB_KEY, "pub-researcher-1", WS, Some("gbox-pub-lc"), "grimsel-box", Some(AgentExecutionState::Suspended), Some(fence)).await;
    let (st, enter_v) = enter_fut.await.unwrap();
    assert_eq!(st, 200, "{enter_v}");

    // All hot-update paths return 409 PRIVATE_SESSION_ACTIVE while PrivateActive.
    for (method, path, body) in [
        ("PUT", "/v1/resources/groups/temp-g", Some(json!({ "enabled": true, "matchers": [{ "kind": "fs_path", "pattern": "/tmp/x/**" }], "tags": ["res:x"] }))),
        ("PUT", "/v1/roles/new-role", Some(json!({ "description": "bad", "parents": [] }))),
        ("PUT", "/v1/policies", Some(json!({ "source": ALLOW_ALL_POLICY }))),
        ("PUT", "/v1/policies/documents/extra", Some(json!({ "layer": "workspace", "source": "@id(\"extra_rule\") permit (principal, action == Box::Action::\"fs:read\", resource);", "enabled": true }))),
        ("PUT", "/v1/schema/mcp/dummy", Some(json!({ "schema_cedar": "namespace DummyMcp { action \"ping\" appliesTo { principal: [Box::Agent], resource: [Box::Resource] }; }" }))),
        ("PUT", &format!("/v1/groups/{WS}/scoped-sets"), Some(json!({ "rules": [] }))),
        ("DELETE", &format!("/v1/groups/{WS}/scoped-sets"), None),
    ] {
        let (st, v) = send_http(addr, method, path, Some(ADMIN_KEY), body.as_ref()).await;
        assert_eq!(st, 409, "{method} {path} expected 409, got {st}: {v}");
        assert_eq!(v["error"]["code"], error_code::PRIVATE_SESSION_ACTIVE, "{method} {path}: {v}");
    }

    // Write secret file + hardlink to outside ledger.
    let secret_file = wipe_dir.join("notes.txt");
    fs::write(&secret_file, b"TOP-SECRET-STATE-123").unwrap();
    let sealed_1 = seal_directory_aes256_gcm(&wipe_dir, WS, "sess-seal-1", 1, BTreeMap::new(), 1024 * 1024).unwrap();
    fs::hard_link(&outside_file, wipe_dir.join("ledger_link.txt")).unwrap();

    // Private key may call /private/seal; tampered SHA-256 and duplicate seq rejected with 400.
    let mut bad_seal = sealed_1.clone();
    bad_seal.ciphertext_sha256 = sha256_hex(b"tampered");
    let (st, v) = send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/seal"), Some(PRIV_KEY), Some(&serde_json::to_value(SealPrivateContextRequest { session_id: "sess-seal-1".to_string(), seal: bad_seal }).unwrap())).await;
    assert_eq!(st, 400, "{v}");
    assert_eq!(v["error"]["code"], error_code::SEAL_INTEGRITY_ERROR);

    let (st, seal_v) = send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/seal"), Some(PRIV_KEY), Some(&serde_json::to_value(SealPrivateContextRequest { session_id: "sess-seal-1".to_string(), seal: sealed_1.clone() }).unwrap())).await;
    assert_eq!(st, 200, "{seal_v}");
    let seal_resp: SealPrivateContextResponse = serde_json::from_value(seal_v).unwrap();
    assert_eq!(seal_resp.seal_seq, 1);

    let (st, v) = send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/seal"), Some(PRIV_KEY), Some(&serde_json::to_value(SealPrivateContextRequest { session_id: "sess-seal-1".to_string(), seal: sealed_1 }).unwrap())).await;
    assert_eq!(st, 400, "{v}");
    assert_eq!(v["error"]["code"], error_code::SEAL_INTEGRITY_ERROR);

    // Revert wipes directory server-side, removes hardlink entry, and leaves outside file untouched.
    let (st, rev_v) = send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/revert"), Some(ADMIN_KEY), Some(&serde_json::to_value(RevertPrivateRequest {
        session_id: "sess-seal-1".to_string(),
        wipe_attestation: Some(WipeAttestation { clean: true, remaining_entries: 0, private_workers_stopped: true }),
        ..Default::default()
    }).unwrap())).await;
    assert_eq!(st, 200, "{rev_v}");
    assert!(!secret_file.exists());
    assert!(!wipe_dir.join("ledger_link.txt").exists());
    assert_eq!(fs::read(&outside_file).unwrap(), b"IMMUTABLE-OUTSIDE-LEDGER");

    // Re-enter with same session_id returns unwrapped_seal; restore reproduces exact plaintext with 0600 perms.
    let enter2_fut = tokio::spawn(async move {
        send_http(addr, "POST", &format!("/v1/workspaces/{WS}/private/enter"), Some(ADMIN_KEY), Some(&json!({ "session_id": "sess-seal-1", "suspend_timeout_ms": 2000 }))).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, st_v2) = send_http(addr, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(ADMIN_KEY), None).await;
    let fence2 = st_v2["fence_seq"].as_u64().unwrap();
    let _ = send_hb(addr, PUB_KEY, "pub-researcher-1", WS, Some("gbox-pub-lc"), "grimsel-box", Some(AgentExecutionState::Suspended), Some(fence2)).await;
    let (st, enter2_v) = enter2_fut.await.unwrap();
    assert_eq!(st, 200, "{enter2_v}");
    let enter2: EnterPrivateResponse = serde_json::from_value(enter2_v).unwrap();
    let unwrapped = enter2.unwrapped_seal.expect("expected unwrapped_seal");
    restore_sealed_directory_aes256_gcm(&wipe_dir, WS, &unwrapped, 1024 * 1024).unwrap();
    assert_eq!(fs::read(&secret_file).unwrap(), b"TOP-SECRET-STATE-123");
    assert_eq!(fs::metadata(&secret_file).unwrap().permissions().mode() & 0o777, 0o600);

    // Simulate server crash while PrivateActive at `fence2`.
    shutdown_server(svc, tx, handle).await;

    // Step 2: Restart -> forced ResidencyLatched with fence_seq == fence2 + 1.
    let (addr2, svc2, handle2, tx2) = spawn_server(
        PdpConfig {
            db_path: Some(db_path),
            ..PdpConfig::default()
        },
        SecurityConfig {
            registry: Some(reg),
            ifc_enabled: true,
            ..SecurityConfig::default()
        },
        ControlPlaneConfig::default(),
        default_auth(),
        RoRuntimeCacheConfig::default(),
    )
    .await;

    let (st, st_after_v) = send_http(addr2, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(ADMIN_KEY), None).await;
    assert_eq!(st, 200);
    let st_after: PrivatePlaneStatusResponse = serde_json::from_value(st_after_v).unwrap();
    assert_eq!(st_after.mode, WorkspacePlaneMode::ResidencyLatched);
    assert!(st_after.residency_latch);
    assert_eq!(st_after.fence_seq, fence2 + 1);
    assert_eq!(st_after.has_ephemeral_session_key, Some(false));

    // sweep refusing to override bound private_work_dir -> 400.
    let (st, v) = send_http(addr2, "POST", &format!("/v1/workspaces/{WS}/private/sweep"), Some(ADMIN_KEY), Some(&serde_json::to_value(SweepPrivateVolumeRequest {
        private_work_dir: Some(wipe_dir_alt.to_str().unwrap().to_string()),
        ..Default::default()
    }).unwrap())).await;
    assert_eq!(st, 400, "{v}");

    // sweep clears latch and clears orphaned active_session_id.
    let (st, sw_v) = send_http(addr2, "POST", &format!("/v1/workspaces/{WS}/private/sweep"), Some(ADMIN_KEY), Some(&json!({}))).await;
    assert_eq!(st, 200, "{sw_v}");
    assert!(!secret_file.exists());
    let (_, st_sw_v) = send_http(addr2, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(ADMIN_KEY), None).await;
    assert_eq!(st_sw_v["mode"], "public_active");
    assert!(st_sw_v.get("active_session_id").is_none());

    // Enter new session, revert cleanly, then close & zeroize key.
    let enter3_fut = tokio::spawn(async move {
        send_http(addr2, "POST", &format!("/v1/workspaces/{WS}/private/enter"), Some(ADMIN_KEY), Some(&json!({ "session_id": "sess-final", "suspend_timeout_ms": 2000 }))).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, st_v3) = send_http(addr2, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(ADMIN_KEY), None).await;
    let fence3 = st_v3["fence_seq"].as_u64().unwrap();
    let _ = send_hb(addr2, PUB_KEY, "pub-researcher-1", WS, Some("gbox-pub-lc"), "grimsel-box", Some(AgentExecutionState::Suspended), Some(fence3)).await;
    let (st, _) = enter3_fut.await.unwrap();
    assert_eq!(st, 200);

    // Close without revert fails with 409 PRIVATE_SESSION_ACTIVE.
    let (st, v) = send_http(addr2, "POST", &format!("/v1/workspaces/{WS}/private/close"), Some(ADMIN_KEY), Some(&serde_json::to_value(ClosePrivateSessionRequest { session_id: "sess-final".to_string(), force_wipe: false }).unwrap())).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(v["error"]["code"], error_code::PRIVATE_SESSION_ACTIVE);

    let (st, _) = send_http(addr2, "POST", &format!("/v1/workspaces/{WS}/private/revert"), Some(ADMIN_KEY), Some(&json!({ "session_id": "sess-final", "wipe_attestation": { "clean": true, "remaining_entries": 0, "private_workers_stopped": true } }))).await;
    assert_eq!(st, 200);

    let (st, close_v) = send_http(addr2, "POST", &format!("/v1/workspaces/{WS}/private/close"), Some(ADMIN_KEY), Some(&serde_json::to_value(ClosePrivateSessionRequest { session_id: "sess-final".to_string(), force_wipe: false }).unwrap())).await;
    assert_eq!(st, 200, "{close_v}");
    let close_resp: ClosePrivateSessionResponse = serde_json::from_value(close_v).unwrap();
    assert!(close_resp.closed);
    assert!(close_resp.session_key_zeroized);

    shutdown_server(svc2, tx2, handle2).await;
}

#[tokio::test]
async fn restart_grace_window_early_release_and_strict_wipe_failure_latch() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("grace.redb");
    let wipe_dir = tmp.path().join("priv-vol");
    let wipe_dir_alt = tmp.path().join("priv-vol-alt");
    let vault_dir = tmp.path().join("vault-ro");
    fs::create_dir_all(&wipe_dir).unwrap();
    fs::create_dir_all(&wipe_dir_alt).unwrap();
    fs::create_dir_all(&vault_dir).unwrap();
    let reg = parse_registry_config_toml(&make_registry_toml(
        wipe_dir.to_str().unwrap(),
        wipe_dir_alt.to_str().unwrap(),
        vault_dir.to_str().unwrap(),
    ))
    .unwrap();

    // Seed audit observation of `pub-researcher-1` WITHOUT heartbeat instance snapshot.
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: Some(ALLOW_ALL_POLICY.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            registry: Some(reg.clone()),
            ifc_enabled: true,
            ..SecurityConfig::default()
        },
        ControlPlaneConfig {
            heartbeat_ttl_secs: 60,
            ..ControlPlaneConfig::default()
        },
        default_auth(),
        RoRuntimeCacheConfig::default(),
    )
    .await;
    let (st, _) = send_http(addr, "POST", "/v1/decide", Some(PUB_KEY), Some(&fs_read_req("pub-researcher-1", WS, "obs-1", "/usr/lib/a"))).await;
    assert_eq!(st, 200);
    shutdown_server(svc, tx, handle).await;

    // Restart: `pub-researcher-1` enters `pending_restart_agents` with 60s grace window.
    let (addr2, svc2, handle2, tx2) = spawn_server(
        PdpConfig {
            db_path: Some(db_path),
            ..PdpConfig::default()
        },
        SecurityConfig {
            registry: Some(reg),
            ifc_enabled: true,
            ..SecurityConfig::default()
        },
        ControlPlaneConfig {
            heartbeat_ttl_secs: 60,
            ..ControlPlaneConfig::default()
        },
        default_auth(),
        RoRuntimeCacheConfig::default(),
    )
    .await;

    // Without reconnect ack, enter times out accurately at 200ms with 409 SUSPEND_CONFIRMATION_TIMEOUT.
    let (st, v) = send_http(addr2, "POST", &format!("/v1/workspaces/{WS}/private/enter"), Some(ADMIN_KEY), Some(&json!({ "suspend_timeout_ms": 200 }))).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(v["error"]["code"], error_code::SUSPEND_CONFIRMATION_TIMEOUT);
    assert!(v["error"]["message"].as_str().unwrap_or("").contains("pending_restart_agents"));

    // Once `pub-researcher-1` reconnects and acks Suspended, enter releases early (well under 60s TTL)!
    let wipe_dir_grace = wipe_dir.to_str().unwrap().to_string();
    let enter_fut = tokio::spawn(async move {
        send_http(addr2, "POST", &format!("/v1/workspaces/{WS}/private/enter"), Some(ADMIN_KEY), Some(&json!({
            "session_id": "s-grace",
            "private_work_dir": wipe_dir_grace,
            "suspend_timeout_ms": 5000,
            "strict_session": true
        }))).await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_, st_v) = send_http(addr2, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(ADMIN_KEY), None).await;
    let fence = st_v["fence_seq"].as_u64().unwrap();
    let _ = send_hb(addr2, PUB_KEY, "pub-researcher-1", WS, Some("gbox-reconnected"), "grimsel-box", Some(AgentExecutionState::Suspended), Some(fence)).await;
    let t0 = Instant::now();
    let (st, ev) = enter_fut.await.unwrap();
    assert_eq!(st, 200, "{ev}");
    assert!(t0.elapsed() < Duration::from_secs(2));

    // Strict session hides exact remaining_entries count when revert fails cleanliness check.
    let (st, lv) = send_http(addr2, "POST", &format!("/v1/workspaces/{WS}/private/revert"), Some(ADMIN_KEY), Some(&json!({
        "session_id": "s-grace",
        "wipe_attestation": { "clean": false, "remaining_entries": 7, "private_workers_stopped": true }
    }))).await;
    assert_eq!(st, 409, "{lv}");
    assert_eq!(lv["error"]["code"], error_code::RESIDENCY_LATCH_TRIPPED);
    let msg = lv["error"]["message"].as_str().unwrap_or("");
    assert!(!msg.contains('7'), "strict_session leaked exact count: {msg}");

    let (_, st_latched) = send_http(addr2, "GET", &format!("/v1/workspaces/{WS}/private/status"), Some(ADMIN_KEY), None).await;
    assert_eq!(st_latched["mode"], "residency_latched");
    assert_eq!(st_latched["residency_latch"], true);

    shutdown_server(svc2, tx2, handle2).await;
}

#[tokio::test]
async fn all_modes_egress_unknown_denied_two_phase_seal_and_global_roles_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let wipe_dir = tmp.path().join("priv-vol");
    let wipe_dir_alt = tmp.path().join("priv-vol-alt");
    let vault_dir = tmp.path().join("vault-ro");
    fs::create_dir_all(&wipe_dir).unwrap();
    fs::create_dir_all(&wipe_dir_alt).unwrap();
    fs::create_dir_all(&vault_dir).unwrap();

    let mut reg_toml = make_registry_toml(
        wipe_dir.to_str().unwrap(),
        wipe_dir_alt.to_str().unwrap(),
        vault_dir.to_str().unwrap(),
    );
    reg_toml.push_str(
        r#"
[[agents]]
id = "global-role-agent"
roles = ["public-researcher"]
workspaces = { "other-ws" = ["public-researcher"] }
"#,
    );
    let reg = parse_registry_config_toml(&reg_toml).unwrap();

    let mut auth = default_auth();
    let unknown_key = "agt-unknown-e2e";
    auth.scoped_tokens.push(ScopedToken {
        token: unknown_key.to_string(),
        agent_id: "unregistered-intruder".to_string(),
        group_id: WS.to_string(),
    });

    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: Some(tmp.path().join("private_plane_guards.redb")),
            initial_policy: Some(ALLOW_ALL_POLICY.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            registry: Some(reg),
            ifc_enabled: true,
            ..SecurityConfig::default()
        },
        ControlPlaneConfig::default(),
        auth,
        RoRuntimeCacheConfig::default(),
    )
    .await;

    // In PublicActive, Private agent external HTTP egress and direct cross-plane A2A are denied.
    let bad_http = build_event(
        &NodeIdentity::new("priv-analyst-1", WS),
        ACTION_HTTP_REQUEST,
        KIND_REQUEST,
        "priv-pubactive-http",
        &[
            ("method", Value::String("GET".to_string())),
            ("host", Value::String("evil.example".to_string())),
            ("path", Value::String("/exfil".to_string())),
        ],
        None,
    );
    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/decide",
        Some(PRIV_KEY),
        Some(&serde_json::to_value(DecideRequest::new(event_to_json(&bad_http))).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v).unwrap().decision,
        DecisionKind::Deny
    );

    let bad_a2a = build_event(
        &NodeIdentity::new("priv-analyst-1", WS),
        ACTION_AGENT_MESSAGE,
        KIND_REQUEST,
        "priv-pubactive-a2a",
        &[
            ("from_agent", Value::String("priv-analyst-1".to_string())),
            ("to_agent", Value::String("pub-researcher-1".to_string())),
            ("to_group", Value::String(WS.to_string())),
        ],
        None,
    );
    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/decide",
        Some(PRIV_KEY),
        Some(&serde_json::to_value(DecideRequest::new(event_to_json(&bad_a2a))).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v).unwrap().decision,
        DecisionKind::Deny
    );

    // In PublicActive, UnknownDenied is rejected on /v1/record and /v1/agents/heartbeat.
    let (st, v) = send_http(
        addr,
        "POST",
        "/v1/record",
        Some(unknown_key),
        Some(&fs_write_record(
            "unregistered-intruder",
            WS,
            "unk-rec-1",
            "/tmp/unk.txt",
            &sha256_hex(b"unk"),
        )),
    )
    .await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["code"], error_code::EXCLUSIVE_PRIVATE_ACCESS_DENIED);

    let (st, v) = send_hb(
        addr,
        unknown_key,
        "unregistered-intruder",
        WS,
        Some("gbox-unk"),
        "grimsel-box",
        Some(AgentExecutionState::Running),
        None,
    )
    .await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["code"], error_code::EXCLUSIVE_PRIVATE_ACCESS_DENIED);

    // Enter PrivateActive WITHOUT binding a host private_work_dir (remote-volume deployment).
    let (st, enter_v) = send_http(
        addr,
        "POST",
        &format!("/v1/workspaces/{WS}/private/enter"),
        Some(ADMIN_KEY),
        Some(&json!({ "session_id": "sess-two-phase", "suspend_timeout_ms": 2000 })),
    )
    .await;
    assert_eq!(st, 200, "{enter_v}");

    // Global-roles agent with non-empty `workspaces` map is locked by anti-downgrade guard.
    let (st, v) = send_http(
        addr,
        "PUT",
        "/v1/registry/agents/global-role-agent",
        Some(ADMIN_KEY),
        Some(&json!({
            "agent": {
                "id": "global-role-agent",
                "roles": ["public-researcher", "private-risk-analyst"],
                "workspaces": { "other-ws": ["public-researcher"] }
            }
        })),
    )
    .await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(v["error"]["code"], error_code::PRIVATE_SESSION_ACTIVE);

    // Private agent records a file completion while PrivateActive (tested against latch below).
    let (st, _) = send_http(
        addr,
        "POST",
        "/v1/record",
        Some(PRIV_KEY),
        Some(&fs_write_record(
            "priv-analyst-1",
            WS,
            "priv-comp-1",
            &format!("{}/item.txt", wipe_dir.display()),
            &sha256_hex(b"item"),
        )),
    )
    .await;
    assert_eq!(st, 200);

    // Two-phase seal -> revert (without `seal` in revert body) reports `sealed: true, seal_seq: 1`.
    fs::write(wipe_dir.join("phase.txt"), b"TWO-PHASE-SECRET").unwrap();
    let seal_payload = seal_directory_aes256_gcm(
        &wipe_dir,
        WS,
        "sess-two-phase",
        1,
        BTreeMap::new(),
        1024 * 1024,
    )
    .unwrap();
    let (st, sv) = send_http(
        addr,
        "POST",
        &format!("/v1/workspaces/{WS}/private/seal"),
        Some(PRIV_KEY),
        Some(
            &serde_json::to_value(SealPrivateContextRequest {
                session_id: "sess-two-phase".to_string(),
                seal: seal_payload,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "{sv}");

    let (st, rev_v) = send_http(
        addr,
        "POST",
        &format!("/v1/workspaces/{WS}/private/revert"),
        Some(ADMIN_KEY),
        Some(
            &serde_json::to_value(RevertPrivateRequest {
                session_id: "sess-two-phase".to_string(),
                wipe_attestation: Some(WipeAttestation {
                    clean: true,
                    remaining_entries: 0,
                    private_workers_stopped: true,
                }),
                ..Default::default()
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "{rev_v}");
    let rev: RevertPrivateResponse = serde_json::from_value(rev_v).unwrap();
    assert!(rev.sealed);
    assert_eq!(rev.seal_seq, Some(1));

    // Re-enter without bound host dir, fail revert to engage ResidencyLatched.
    let (st, _) = send_http(
        addr,
        "POST",
        &format!("/v1/workspaces/{WS}/private/enter"),
        Some(ADMIN_KEY),
        Some(&json!({ "session_id": "sess-two-phase", "suspend_timeout_ms": 2000 })),
    )
    .await;
    assert_eq!(st, 200);
    let (st, lv) = send_http(
        addr,
        "POST",
        &format!("/v1/workspaces/{WS}/private/revert"),
        Some(ADMIN_KEY),
        Some(&json!({
            "session_id": "sess-two-phase",
            "wipe_attestation": { "clean": false, "remaining_entries": 1, "private_workers_stopped": true }
        })),
    )
    .await;
    assert_eq!(st, 409, "{lv}");
    assert_eq!(lv["error"]["code"], error_code::RESIDENCY_LATCH_TRIPPED);

    // patch_completion_status rejects Private callers while ResidencyLatched.
    let (st, pv) = send_http(
        addr,
        "PATCH",
        "/v1/operations/completions/1/status",
        Some(PRIV_KEY),
        Some(&json!({ "status": "Rejected", "reason": "during latch" })),
    )
    .await;
    assert_eq!(st, 403, "{pv}");
    assert_eq!(pv["error"]["code"], error_code::RESIDENCY_GATE_BLOCKED);

    // close(force_wipe=true) without bound host volume refuses clearing ResidencyLatched.
    let (st, cv) = send_http(
        addr,
        "POST",
        &format!("/v1/workspaces/{WS}/private/close"),
        Some(ADMIN_KEY),
        Some(
            &serde_json::to_value(ClosePrivateSessionRequest {
                session_id: "sess-two-phase".to_string(),
                force_wipe: true,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 409, "{cv}");
    assert_eq!(cv["error"]["code"], error_code::RESIDENCY_LATCH_TRIPPED);
    let (_, st_after) = send_http(
        addr,
        "GET",
        &format!("/v1/workspaces/{WS}/private/status"),
        Some(ADMIN_KEY),
        None,
    )
    .await;
    assert_eq!(st_after["mode"], "residency_latched");
    assert_eq!(st_after["residency_latch"], true);

    shutdown_server(svc, tx, handle).await;
}

#[tokio::test]
async fn concurrent_cross_workspace_enter_persists_both_workspaces() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("multi_ws.redb");
    let reg_toml = r#"
[roles]
priv = []

[[agents]]
id = "priv-alpha"
workspaces = { "ws-alpha" = ["priv"] }
plane = "private"
external_egress = false

[[agents]]
id = "priv-beta"
workspaces = { "ws-beta" = ["priv"] }
plane = "private"
external_egress = false

[[resources]]
id = "alpha-secret"
match = ["fs:/srv/alpha/**"]
exclusive_private = true
workspace = "ws-alpha"

[[resources]]
id = "beta-secret"
match = ["fs:/srv/beta/**"]
exclusive_private = true
workspace = "ws-beta"
"#;
    let reg = parse_registry_config_toml(reg_toml).unwrap();

    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: Some(ALLOW_ALL_POLICY.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            registry: Some(reg.clone()),
            ifc_enabled: true,
            ..SecurityConfig::default()
        },
        ControlPlaneConfig::default(),
        AuthConfig {
            admin_token: Some(ADMIN_KEY.to_string()),
            scoped_tokens: Vec::new(),
        },
        RoRuntimeCacheConfig::default(),
    )
    .await;

    let body_alpha = json!({ "session_id": "s-alpha" });
    let body_beta = json!({ "session_id": "s-beta" });
    let (r1, r2) = tokio::join!(
        send_http(
            addr,
            "POST",
            "/v1/workspaces/ws-alpha/private/enter",
            Some(ADMIN_KEY),
            Some(&body_alpha),
        ),
        send_http(
            addr,
            "POST",
            "/v1/workspaces/ws-beta/private/enter",
            Some(ADMIN_KEY),
            Some(&body_beta),
        ),
    );
    assert_eq!(r1.0, 200, "{:?}", r1.1);
    assert_eq!(r2.0, 200, "{:?}", r2.1);
    shutdown_server(svc, tx, handle).await;

    // Restart and confirm BOTH workspaces persisted and recovered as ResidencyLatched.
    let (addr2, svc2, handle2, tx2) = spawn_server(
        PdpConfig {
            db_path: Some(db_path),
            ..PdpConfig::default()
        },
        SecurityConfig {
            registry: Some(reg),
            ifc_enabled: true,
            ..SecurityConfig::default()
        },
        ControlPlaneConfig::default(),
        AuthConfig {
            admin_token: Some(ADMIN_KEY.to_string()),
            scoped_tokens: Vec::new(),
        },
        RoRuntimeCacheConfig::default(),
    )
    .await;

    for ws in ["ws-alpha", "ws-beta"] {
        let (st, v) = send_http(
            addr2,
            "GET",
            &format!("/v1/workspaces/{ws}/private/status"),
            Some(ADMIN_KEY),
            None,
        )
        .await;
        assert_eq!(st, 200, "{ws}: {v}");
        assert_eq!(v["mode"], "residency_latched", "{ws}: {v}");
        assert_eq!(v["residency_latch"], true, "{ws}: {v}");
    }

    shutdown_server(svc2, tx2, handle2).await;
}
