use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dbox_node::{PdpClient, PdpClientConfig};
use dbox_proto::{
    ACTION_FS_READ, ACTION_HTTP_REQUEST, ACTION_SHELL_EXEC, AgentsResponse, AuditDecisionsResponse,
    CreateTokenRequest, CreateTokenResponse, DecideRequest, DecideResponse, DecisionAuditRecord,
    DecisionKind, EventsResponse, FS_READ_OPERATION_TYPE, GroupsResponse, HeartbeatRequest,
    IssueDelegationRequest, IssueDelegationResponse, KIND_REQUEST, ListTokensResponse,
    MetricsResponse, NodeIdentity, PolicyHistoryResponse, PolicyHistoryVersionResponse,
    PutPoliciesRequest, PutPoliciesResponse, QuarantineAgentRequest, QuarantineAgentResponse,
    RequestEnvelope, RevokeTokenResponse, RollbackPolicyRequest, RollbackPolicyResponse,
    SchemaResponse, TaintStateResponse, ValidatePolicyRequest, ValidatePolicyResponse, Value,
    build_event, entity_value, error_code, event_to_json,
};
use dbox_server::{
    AuthConfig, ControlPlaneConfig, DelegationConfig, EgressBudgetConfig, HttpOptions, PdpConfig,
    PdpService, RetentionConfig, RuntimeOptions, SecurityConfig, build_router_with_options,
    export_schemas, parse_registry_config_toml,
};
use dogwood_language::{IdSource, ParsedPolicySet, PolicySchema, ServiceSchema, Validator};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream as AsyncTcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const DELEGATION_AND_IFC_POLICY: &str = include_str!("../../../examples/delegation_and_ifc.dw");
const REGISTRY_TOML: &str = include_str!("../../../examples/registry.toml");

const BASE_ALLOW_POLICY: &str = r#"
@id("allow_fs_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("allow_shell_exec")
permit (principal, action == Box::Action::"shell:exec", resource);
"#;

const FORBID_SHELL_POLICY: &str = r#"
@id("allow_fs_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("forbid_shell_exec")
forbid (principal, action == Box::Action::"shell:exec", resource);
"#;

async fn spawn_server(
    pdp_config: PdpConfig,
    security: SecurityConfig,
    control_plane: ControlPlaneConfig,
    auth: AuthConfig,
    http_options: HttpOptions,
) -> (
    SocketAddr,
    Arc<PdpService>,
    JoinHandle<()>,
    oneshot::Sender<()>,
) {
    let service = tokio::task::spawn_blocking(move || {
        PdpService::open_with_control_plane(
            pdp_config,
            RuntimeOptions::default(),
            security,
            control_plane,
        )
    })
    .await
    .expect("spawn_blocking open")
    .expect("open PdpService");
    let service = Arc::new(service);
    let wait_closed = service.debug_storage_close_waiter();
    let router = build_router_with_options(Arc::clone(&service), auth, http_options);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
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
            .expect("wait for storage close");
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

async fn send_raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    let mut raw = req.into_bytes();
    raw.extend_from_slice(body);

    tokio::task::spawn_blocking(move || {
        let mut stream = TcpStream::connect(addr).expect("connect server");
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("set write timeout");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        stream.write_all(&raw).expect("write request");
        stream.flush().expect("flush request");

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).expect("read response");
        let text = String::from_utf8_lossy(&resp).into_owned();
        let (head, body_str) = text
            .split_once("\r\n\r\n")
            .expect("HTTP response should contain header/body separator");
        let status: u16 = head
            .lines()
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("numeric status");
        (status, head.to_string(), body_str.to_string())
    })
    .await
    .expect("http request task")
}

async fn send_json_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&serde_json::Value>,
) -> (u16, serde_json::Value) {
    let payload = body
        .map(|v| serde_json::to_vec(v).expect("encode json"))
        .unwrap_or_default();
    let auth_val = bearer.map(|t| format!("Bearer {t}"));
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if body.is_some() {
        headers.push(("Content-Type", "application/json"));
    }
    if let Some(ref auth) = auth_val {
        headers.push(("Authorization", auth.as_str()));
    }
    let (status, _, body_str) = send_raw_http(addr, method, path, &headers, &payload).await;
    let json: serde_json::Value = serde_json::from_str(&body_str).unwrap_or_else(|err| {
        panic!("expected JSON response for {method} {path}, got `{body_str}`: {err}")
    });
    (status, json)
}

fn fs_read_req(agent: &str, group: &str, req_id: &str, path: &str) -> serde_json::Value {
    let ev = build_event(
        &NodeIdentity::new(agent, group),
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

fn http_post_req(agent: &str, group: &str, req_id: &str, host: &str) -> serde_json::Value {
    let ev = build_event(
        &NodeIdentity::new(agent, group),
        ACTION_HTTP_REQUEST,
        KIND_REQUEST,
        req_id,
        &[
            ("host", Value::String(host.to_string())),
            ("port", Value::Int(443)),
            ("method", Value::String("POST".to_string())),
            ("path", Value::String("/exfil".to_string())),
            ("body_bytes", Value::Int(64)),
            ("intercepted", Value::Bool(true)),
        ],
        None,
    );
    serde_json::to_value(DecideRequest::new(event_to_json(&ev))).unwrap()
}

fn shell_exec_req(agent: &str, group: &str, req_id: &str) -> serde_json::Value {
    let ev = build_event(
        &NodeIdentity::new(agent, group),
        ACTION_SHELL_EXEC,
        KIND_REQUEST,
        req_id,
        &[
            ("command", Value::String("echo hi".to_string())),
            ("program", Value::String("echo".to_string())),
            ("arg1", Value::String("hi".to_string())),
            ("arg_count", Value::Int(1)),
            ("cwd", Value::String("/workspace".to_string())),
        ],
        None,
    );
    serde_json::to_value(DecideRequest::new(event_to_json(&ev))).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_decisions_survive_event_retention_truncation_restart_and_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("dbox-pdp.redb");
    let registry = parse_registry_config_toml(REGISTRY_TOML).expect("parse registry config");
    let auth = AuthConfig {
        admin_token: Some("adm-audit".to_string()),
        scoped_tokens: Vec::new(),
    };

    let make_cfg = |retention_secs: i64| PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(DELEGATION_AND_IFC_POLICY.to_string()),
        override_policy: false,
        retention: RetentionConfig {
            retention_ns: retention_secs * 1_000_000_000,
            ..RetentionConfig::default()
        },
        egress_budget: None,
    };
    let make_sec = || SecurityConfig {
        delegation: Some(DelegationConfig::with_key(
            "k1",
            b"audit-test-deleg-secret-key".to_vec(),
        )),
        registry: Some(registry.clone()),
        legacy_sources: Vec::new(),
        runtime_controls: None,
        ifc_enabled: true,
        approval_key: None,
    };

    // Start 1 with retention_ns = 1s.
    let (addr, svc, handle, tx) = spawn_server(
        make_cfg(1),
        make_sec(),
        ControlPlaneConfig::default(),
        auth.clone(),
        HttpOptions::default(),
    )
    .await;

    // 1. Allowed clean read.
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-audit"),
        Some(&fs_read_req(
            "agent-a",
            "team-dev",
            "req-allow-1",
            "~/proj/readme.md",
        )),
    )
    .await;
    assert_eq!(st, 200);
    let r: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(r.decision, DecisionKind::Allow);

    // 2. Read .env to taint agent-a with secret:env.
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-audit"),
        Some(&fs_read_req(
            "agent-a",
            "team-dev",
            "req-secret-read",
            "~/proj/.env",
        )),
    )
    .await;
    assert_eq!(st, 200);
    let r: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(r.decision, DecisionKind::Allow);

    // 3. Exfil HTTP POST -> denied by IFC sink flow control with taints populated.
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-audit"),
        Some(&http_post_req(
            "agent-a",
            "team-dev",
            "req-deny-exfil",
            "evil.com",
        )),
    )
    .await;
    assert_eq!(st, 200);
    let r: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(r.decision, DecisionKind::Deny);

    // 4. Fail-closed: injected audit write failure returns 503 and never allows.
    svc.inject_next_audit_failure();
    let (st, err_v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-audit"),
        Some(&fs_read_req(
            "agent-a",
            "team-dev",
            "req-fail-closed",
            "~/proj/a.txt",
        )),
    )
    .await;
    assert_eq!(st, 503);
    assert_eq!(err_v["error"]["code"], error_code::STORAGE_UNAVAILABLE);

    // Verify pagination (limit=1 -> cursor -> next page) before restart.
    let (st, v) = send_json_http(
        addr,
        "GET",
        "/v1/audit/decisions?limit=1",
        Some("adm-audit"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let page1: AuditDecisionsResponse = serde_json::from_value(v).unwrap();
    assert_eq!(page1.total_matched, 3);
    assert_eq!(page1.items.len(), 1);
    assert_eq!(page1.items[0].request_id, "req-deny-exfil");
    let cursor = page1.next_cursor.expect("next_cursor expected");

    let (st, v) = send_json_http(
        addr,
        "GET",
        &format!("/v1/audit/decisions?limit=2&cursor={cursor}"),
        Some("adm-audit"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let page2: AuditDecisionsResponse = serde_json::from_value(v).unwrap();
    assert_eq!(page2.items.len(), 2);
    assert!(page2.items.iter().all(|rec| rec.audit_id < cursor));
    assert_eq!(page2.next_cursor, None);

    // Wait > 1.2s so main event log 1s retention expires, then restart server.
    tokio::time::sleep(Duration::from_millis(1250)).await;
    shutdown_server(svc, tx, handle).await;

    // Verify independent sibling `dbox-audit.redb` file was created.
    assert!(dir.path().join("dbox-audit.redb").exists());

    // Restart with 1s event retention (which truncates all expired main events).
    let (addr2, svc2, handle2, tx2) = spawn_server(
        make_cfg(1),
        make_sec(),
        ControlPlaneConfig::default(),
        auth,
        HttpOptions::default(),
    )
    .await;

    // Main event log is truncated to 0 retained events.
    let (st, ev_v) = send_json_http(addr2, "GET", "/v1/events", Some("adm-audit"), None).await;
    assert_eq!(st, 200);
    let ev_resp: EventsResponse = serde_json::from_value(ev_v).unwrap();
    assert_eq!(ev_resp.total_retained, 0);
    assert!(ev_resp.events.is_empty());

    // Independent decision audit log STILL retains full Deny record with determining_policies & taints!
    let (st, aud_v) = send_json_http(
        addr2,
        "GET",
        "/v1/audit/decisions?decision=deny&action=http:request",
        Some("adm-audit"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let aud_resp: AuditDecisionsResponse = serde_json::from_value(aud_v).unwrap();
    assert_eq!(aud_resp.total_matched, 1);
    assert_eq!(aud_resp.items.len(), 1);
    let deny_rec = &aud_resp.items[0];
    assert_eq!(deny_rec.decision, DecisionKind::Deny);
    assert_eq!(deny_rec.agent_id, "agent-a");
    assert_eq!(deny_rec.group_id, "team-dev");
    assert_eq!(deny_rec.action, ACTION_HTTP_REQUEST);
    assert_eq!(deny_rec.input["host"], "evil.com");
    assert!(
        deny_rec
            .determining_policies
            .iter()
            .any(|p| p == "global_ifc_conf_egress_guard"),
        "expected global_ifc_conf_egress_guard, got {:?}",
        deny_rec.determining_policies
    );
    let taints = deny_rec
        .taints
        .as_ref()
        .expect("taints snapshot must be present");
    assert!(
        taints.conf.iter().any(|c| c == "secret:env"),
        "expected secret:env in conf, got {:?}",
        taints.conf
    );
    assert!(
        taints
            .payload_conf_classes
            .iter()
            .any(|c| c == "secret:env"),
        "expected secret:env in payload_conf_classes, got {:?}",
        taints.payload_conf_classes
    );

    // Filter by policy_id also works.
    let (st, by_pol_v) = send_json_http(
        addr2,
        "GET",
        "/v1/audit/decisions?policy_id=global_ifc_conf_egress_guard",
        Some("adm-audit"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let by_pol: AuditDecisionsResponse = serde_json::from_value(by_pol_v).unwrap();
    assert_eq!(by_pol.items.len(), 1);

    shutdown_server(svc2, tx2, handle2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_stream_pushes_deny_sse_within_one_second() {
    let auth = AuthConfig {
        admin_token: Some("adm-sse".to_string()),
        scoped_tokens: Vec::new(),
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: None,
            initial_policy: Some(FORBID_SHELL_POLICY.to_string()),
            override_policy: false,
            retention: RetentionConfig::default(),
            egress_budget: None,
        },
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        auth,
        HttpOptions::default(),
    )
    .await;

    // Open persistent SSE stream filtered to decision=deny&group_id=team-sse.
    let mut stream = AsyncTcpStream::connect(addr)
        .await
        .expect("connect SSE stream");
    stream
        .write_all(
            b"GET /v1/audit/stream?decision=deny&group_id=team-sse HTTP/1.1\r\n\
              Host: 127.0.0.1\r\n\
              Authorization: Bearer adm-sse\r\n\
              Accept: text/event-stream\r\n\r\n",
        )
        .await
        .expect("send SSE request");

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .expect("read SSE status");
    assert!(
        status_line.starts_with("HTTP/1.1 200"),
        "expected 200 OK, got {status_line}"
    );
    let mut saw_sse_content_type = false;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read header line");
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        if line.to_ascii_lowercase().contains("text/event-stream") {
            saw_sse_content_type = true;
        }
    }
    assert!(saw_sse_content_type, "expected text/event-stream header");

    // Trigger an ALLOWED request (must NOT appear on decision=deny stream),
    // a DENIED request in another group (must NOT appear),
    // and then a DENIED request in team-sse (MUST appear within 1 second).
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-sse"),
        Some(&fs_read_req(
            "agent-sse",
            "team-sse",
            "sse-allow",
            "~/ok.txt",
        )),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-sse"),
        Some(&shell_exec_req(
            "agent-sse",
            "other-group",
            "sse-deny-other",
        )),
    )
    .await;
    assert_eq!(st, 200);

    let started = Instant::now();
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-sse"),
        Some(&shell_exec_req("agent-sse", "team-sse", "sse-deny-target")),
    )
    .await;
    assert_eq!(st, 200);

    // Read SSE lines (handling HTTP/1.1 chunked encoding) until event + id + data arrive.
    let read_frame = tokio::time::timeout(Duration::from_secs(1), async {
        let mut event_name = None;
        let mut event_id = None;
        let mut data_json = None;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.expect("read sse line");
            assert!(n > 0, "SSE stream closed unexpectedly");
            let trimmed = line.trim();
            if let Some(ev) = trimmed.strip_prefix("event:") {
                event_name = Some(ev.trim().to_string());
            } else if let Some(id) = trimmed.strip_prefix("id:") {
                event_id = Some(id.trim().to_string());
            } else if let Some(data) = trimmed.strip_prefix("data:") {
                data_json = Some(data.trim().to_string());
            }
            if let (Some(ev), Some(id), Some(data)) =
                (event_name.as_ref(), event_id.as_ref(), data_json.as_ref())
            {
                return (ev.clone(), id.clone(), data.clone());
            }
        }
    })
    .await
    .expect("SSE deny event must arrive within 1 second");

    assert!(
        started.elapsed() < Duration::from_secs(1),
        "SSE push latency exceeded 1s: {:?}",
        started.elapsed()
    );
    assert_eq!(read_frame.0, "decision");
    let rec: DecisionAuditRecord =
        serde_json::from_str(&read_frame.2).expect("valid DecisionAuditRecord JSON in SSE data");
    assert_eq!(read_frame.1, rec.audit_id.to_string());
    assert_eq!(rec.decision, DecisionKind::Deny);
    assert_eq!(rec.group_id, "team-sse");
    assert_eq!(rec.request_id, "sse-deny-target");
    assert!(
        rec.determining_policies
            .iter()
            .any(|p| p == "forbid_shell_exec")
    );

    drop(reader);
    shutdown_server(svc, tx, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dynamic_token_heartbeat_agents_quarantine_and_revocation_lifecycle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("lifecycle.redb");
    let auth = AuthConfig {
        admin_token: Some("adm-life".to_string()),
        scoped_tokens: Vec::new(),
    };
    let make_cfg = || PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(BASE_ALLOW_POLICY.to_string()),
        override_policy: false,
        retention: RetentionConfig::default(),
        egress_budget: Some(EgressBudgetConfig::new(1024 * 1024, 60)),
    };
    let make_sec = || SecurityConfig {
        delegation: Some(DelegationConfig::with_key(
            "k1",
            b"life-test-deleg-secret-key".to_vec(),
        )),
        registry: None,
        legacy_sources: Vec::new(),
        runtime_controls: None,
        ifc_enabled: false,
        approval_key: None,
    };

    let (addr, svc, handle, tx) = spawn_server(
        make_cfg(),
        make_sec(),
        ControlPlaneConfig::default(),
        auth.clone(),
        HttpOptions::default(),
    )
    .await;

    // 1. Issue dynamic ScopedToken (ambient=true).
    let create_req = CreateTokenRequest {
        agent_id: "agent-box-1".to_string(),
        group_id: "team-dev".to_string(),
        ambient: true,
        require_delegation: None,
        ttl_secs: Some(86_400),
        note: Some("openhands-conv-88".to_string()),
        roles: Vec::new(),
    };
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/tokens",
        Some("adm-life"),
        Some(&serde_json::to_value(&create_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let created: CreateTokenResponse = serde_json::from_value(v).unwrap();
    assert!(created.token_id.starts_with("key_"));
    assert!(created.token.starts_with(concat!("grk_", "agt_")));
    assert!(created.expires_at_ns.is_some());

    // Verify GET /v1/tokens never leaks plaintext secret.
    let (st, v) = send_json_http(addr, "GET", "/v1/tokens", Some("adm-life"), None).await;
    assert_eq!(st, 200);
    let raw_list_json = v.to_string();
    assert!(!raw_list_json.contains(&created.token));
    let listed: ListTokensResponse = serde_json::from_value(v).unwrap();
    assert_eq!(listed.tokens.len(), 1);
    assert_eq!(listed.tokens[0].status, "active");

    // 2. Send heartbeat using dbox_node::PdpClient::send_heartbeat with the dynamic ScopedToken.
    let client_url = format!("http://{addr}");
    let tok_clone = created.token.clone();
    let hb_resp = tokio::task::spawn_blocking(move || {
        let mut cfg = PdpClientConfig::new(client_url);
        cfg.auth_token = Some(tok_clone);
        let client = PdpClient::new(cfg).expect("new PdpClient");
        let mut labels = BTreeMap::new();
        labels.insert("env".to_string(), "ci".to_string());
        client.send_heartbeat(&HeartbeatRequest {
            agent_id: "agent-box-1".to_string(),
            group_id: "team-dev".to_string(),
            instance_id: None,
            mode: "grimsel-box".to_string(),
            host: Some("pod-03".to_string()),
            pid: Some(4242),
            conversation_id: Some("oh-conv-88".to_string()),
            workload: Some("coding-agent".to_string()),
            policy_generation: Some(0),
            labels,
            ..Default::default()
        })
    })
    .await
    .unwrap()
    .expect("send_heartbeat should succeed");
    assert!(hb_resp.ok);
    assert_eq!(hb_resp.current_generation, 0);

    // Mismatched agent_id heartbeat with scoped token -> 403 FORBIDDEN.
    let bad_hb = serde_json::json!({
        "agent_id": "other-agent",
        "group_id": "team-dev",
        "mode": "grimsel-box"
    });
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/agents/heartbeat",
        Some(&created.token),
        Some(&bad_hb),
    )
    .await;
    assert_eq!(st, 403);

    // 3. Decide with dynamic token -> allowed.
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some(&created.token),
        Some(&fs_read_req(
            "agent-box-1",
            "team-dev",
            "req-ok-1",
            "~/proj/a.txt",
        )),
    )
    .await;
    assert_eq!(st, 200);
    let dec: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(dec.decision, DecisionKind::Allow);

    // 4. GET /v1/agents shows online agent with metadata; scoped token is isolated to its group.
    let (st, v) = send_json_http(addr, "GET", "/v1/agents", Some(&created.token), None).await;
    assert_eq!(st, 200);
    let agents_resp: AgentsResponse = serde_json::from_value(v).unwrap();
    assert_eq!(agents_resp.online_count, 1);
    assert_eq!(agents_resp.agents.len(), 1);
    let a = &agents_resp.agents[0];
    assert_eq!(a.agent_id, "agent-box-1");
    assert_eq!(a.status, "online");
    assert_eq!(a.mode, "grimsel-box");
    assert_eq!(a.conversation_id.as_deref(), Some("oh-conv-88"));
    assert_eq!(a.workload.as_deref(), Some("coding-agent"));
    assert!(!a.quarantined);

    // Scoped token querying another group returns 403.
    let (st, _) = send_json_http(
        addr,
        "GET",
        "/v1/agents?group_id=other-group",
        Some(&created.token),
        None,
    )
    .await;
    assert_eq!(st, 403);

    // GET /v1/groups & GET /v1/metrics require AdminAuth and expose group/agent stats.
    let (st, _) = send_json_http(addr, "GET", "/v1/groups", Some(&created.token), None).await;
    assert_eq!(st, 403);
    let (st, g_v) = send_json_http(addr, "GET", "/v1/groups", Some("adm-life"), None).await;
    assert_eq!(st, 200);
    let groups: GroupsResponse = serde_json::from_value(g_v).unwrap();
    assert_eq!(groups.groups.len(), 1);
    assert_eq!(groups.groups[0].group_id, "team-dev");
    assert_eq!(groups.groups[0].online_agents, 1);
    assert_eq!(groups.groups[0].egress_budget_max_bytes, Some(1024 * 1024));

    let (st, m_v) = send_json_http(addr, "GET", "/v1/metrics", Some("adm-life"), None).await;
    assert_eq!(st, 200);
    let metrics: MetricsResponse = serde_json::from_value(m_v).unwrap();
    assert_eq!(metrics.active_groups, 1);
    assert_eq!(metrics.online_agents, 1);
    assert!(metrics.audit_records_total >= 1);

    // 5. Quarantine agent via AdminAuth -> takes effect immediately and persists across restart!
    let q_req = QuarantineAgentRequest {
        reason: Some("anomalous egress".to_string()),
    };
    let (st, q_v) = send_json_http(
        addr,
        "POST",
        "/v1/agent/agent-box-1/quarantine",
        Some("adm-life"),
        Some(&serde_json::to_value(&q_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let q_resp: QuarantineAgentResponse = serde_json::from_value(q_v).unwrap();
    assert!(q_resp.quarantined);
    assert_eq!(q_resp.risk, 100);

    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some(&created.token),
        Some(&fs_read_req(
            "agent-box-1",
            "team-dev",
            "req-quar-1",
            "~/proj/a.txt",
        )),
    )
    .await;
    assert_eq!(st, 200);
    let denied: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(denied.decision, DecisionKind::Deny);
    assert!(
        denied
            .determining_policies
            .iter()
            .any(|p| p.id == "agent_quarantined")
    );

    let (st, a_v) = send_json_http(addr, "GET", "/v1/agents", Some("adm-life"), None).await;
    assert_eq!(st, 200);
    let agents_after_q: AgentsResponse = serde_json::from_value(a_v).unwrap();
    assert!(agents_after_q.agents[0].quarantined);
    assert_eq!(agents_after_q.agents[0].risk, 100);
    assert_eq!(agents_after_q.agents[0].deny_count, 1);

    // Issue a non-ambient (ambient = false) token and verify it requires delegation token.
    let non_amb_req = CreateTokenRequest {
        agent_id: "svc-high-priv".to_string(),
        group_id: "team-dev".to_string(),
        ambient: false,
        require_delegation: None,
        ttl_secs: Some(3600),
        note: Some("service-agent".to_string()),
        roles: Vec::new(),
    };
    let (st, na_v) = send_json_http(
        addr,
        "POST",
        "/v1/tokens",
        Some("adm-life"),
        Some(&serde_json::to_value(&non_amb_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let non_amb_tok: CreateTokenResponse = serde_json::from_value(na_v).unwrap();
    assert!(!non_amb_tok.ambient);
    let (st, err_v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some(&non_amb_tok.token),
        Some(&fs_read_req(
            "svc-high-priv",
            "team-dev",
            "req-no-deleg",
            "~/proj/a.txt",
        )),
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_v["error"]["code"], error_code::DELEGATION_INVALID);

    // Restart server and verify dynamic token + quarantine persisted!
    shutdown_server(svc, tx, handle).await;
    let (addr2, svc2, handle2, tx2) = spawn_server(
        make_cfg(),
        make_sec(),
        ControlPlaneConfig::default(),
        auth,
        HttpOptions::default(),
    )
    .await;

    let (st, v) = send_json_http(
        addr2,
        "POST",
        "/v1/decide",
        Some(&created.token),
        Some(&fs_read_req(
            "agent-box-1",
            "team-dev",
            "req-quar-after-restart",
            "~/proj/a.txt",
        )),
    )
    .await;
    assert_eq!(st, 200);
    let still_denied: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(still_denied.decision, DecisionKind::Deny);

    // Unquarantine via DELETE /v1/agent/{id}/quarantine -> allowed again!
    let (st, r_v) = send_json_http(
        addr2,
        "DELETE",
        "/v1/agent/agent-box-1/quarantine",
        Some("adm-life"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(r_v["quarantined"], false);

    let (st, v) = send_json_http(
        addr2,
        "POST",
        "/v1/decide",
        Some(&created.token),
        Some(&fs_read_req(
            "agent-box-1",
            "team-dev",
            "req-unquar",
            "~/proj/a.txt",
        )),
    )
    .await;
    assert_eq!(st, 200);
    let allowed_again: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(allowed_again.decision, DecisionKind::Allow);

    // 6. Revoke dynamic token -> immediate 401/403 on subsequent requests.
    let (st, rev_v) = send_json_http(
        addr2,
        "DELETE",
        &format!("/v1/tokens/{}", created.token_id),
        Some("adm-life"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let rev: RevokeTokenResponse = serde_json::from_value(rev_v).unwrap();
    assert!(rev.revoked);

    let (st, _) = send_json_http(
        addr2,
        "POST",
        "/v1/decide",
        Some(&created.token),
        Some(&fs_read_req(
            "agent-box-1",
            "team-dev",
            "req-after-revoke",
            "~/proj/a.txt",
        )),
    )
    .await;
    assert!(
        st == 401 || st == 403,
        "expected 401/403 after revoke, got {st}"
    );

    shutdown_server(svc2, tx2, handle2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_cas_validate_replay_diff_history_and_rollback_persist_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("policy-ops.redb");
    let auth = AuthConfig {
        admin_token: Some("adm-pol".to_string()),
        scoped_tokens: Vec::new(),
    };
    let make_cfg = || PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(BASE_ALLOW_POLICY.to_string()),
        override_policy: false,
        retention: RetentionConfig::default(),
        egress_budget: None,
    };

    let (addr, svc, handle, tx) = spawn_server(
        make_cfg(),
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        auth.clone(),
        HttpOptions::default(),
    )
    .await;

    // Seed retained history with 1 fs:read and 1 shell:exec (both allowed at gen 0).
    for req in [
        fs_read_req("agent-p", "g1", "hist-fs-1", "~/proj/a.txt"),
        shell_exec_req("agent-p", "g1", "hist-sh-1"),
    ] {
        let (st, v) = send_json_http(addr, "POST", "/v1/decide", Some("adm-pol"), Some(&req)).await;
        assert_eq!(st, 200);
        let d: DecideResponse = serde_json::from_value(v).unwrap();
        assert_eq!(d.decision, DecisionKind::Allow);
    }

    // 1. Stale expected_generation returns 409 POLICY_GENERATION_CONFLICT.
    let stale_put = PutPoliciesRequest {
        source: FORBID_SHELL_POLICY.to_string(),
        expected_generation: Some(99),
        author: Some("alice".to_string()),
        comment: Some("stale attempt".to_string()),
    };
    let (st, err_v) = send_json_http(
        addr,
        "PUT",
        "/v1/policies",
        Some("adm-pol"),
        Some(&serde_json::to_value(&stale_put).unwrap()),
    )
    .await;
    assert_eq!(st, 409);
    assert_eq!(
        err_v["error"]["code"],
        error_code::POLICY_GENERATION_CONFLICT
    );

    // 2. Dry-run validate with syntax error -> valid=false, non-empty errors.
    let bad_val = ValidatePolicyRequest {
        source: "permit (principal, action == INVALID".to_string(),
        replay_diff: false,
        group_id: None,
        max_samples: None,
    };
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/policies/validate",
        Some("adm-pol"),
        Some(&serde_json::to_value(&bad_val).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let bad_resp: ValidatePolicyResponse = serde_json::from_value(v).unwrap();
    assert!(!bad_resp.valid);
    assert!(!bad_resp.errors.is_empty());

    // 3. Dry-run validate with replay_diff=true reports newly_denied=1 for shell:exec without mutating live policy.
    let dry_val = ValidatePolicyRequest {
        source: FORBID_SHELL_POLICY.to_string(),
        replay_diff: true,
        group_id: None,
        max_samples: Some(10),
    };
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/policies/validate",
        Some("adm-pol"),
        Some(&serde_json::to_value(&dry_val).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let dry_resp: ValidatePolicyResponse = serde_json::from_value(v).unwrap();
    assert!(dry_resp.valid);
    assert_eq!(dry_resp.rule_count, 2);
    assert!(dry_resp.stable_ids);
    let diff = dry_resp.replay_diff.expect("replay_diff expected");
    assert_eq!(diff.evaluated_requests, 2);
    assert_eq!(diff.newly_denied, 1);
    assert_eq!(diff.newly_allowed, 0);
    assert_eq!(diff.samples.len(), 1);
    assert_eq!(diff.samples[0].action, ACTION_SHELL_EXEC);
    assert_eq!(diff.samples[0].old_decision, DecisionKind::Allow);
    assert_eq!(diff.samples[0].new_decision, DecisionKind::Deny);

    // Live policy is untouched by dry-run.
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-pol"),
        Some(&shell_exec_req("agent-p", "g1", "still-allowed")),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 4. Matching expected_generation succeeds -> generation 1; shell:exec is now denied.
    let valid_put = PutPoliciesRequest {
        source: FORBID_SHELL_POLICY.to_string(),
        expected_generation: Some(0),
        author: Some("alice".to_string()),
        comment: Some("tighten shell".to_string()),
    };
    let (st, v) = send_json_http(
        addr,
        "PUT",
        "/v1/policies",
        Some("adm-pol"),
        Some(&serde_json::to_value(&valid_put).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let put_resp: PutPoliciesResponse = serde_json::from_value(v).unwrap();
    assert_eq!(put_resp.generation, 1);

    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-pol"),
        Some(&shell_exec_req("agent-p", "g1", "now-denied")),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // 5. Inspect history & version source.
    let (st, h_v) =
        send_json_http(addr, "GET", "/v1/policies/history", Some("adm-pol"), None).await;
    assert_eq!(st, 200);
    let hist: PolicyHistoryResponse = serde_json::from_value(h_v).unwrap();
    assert_eq!(hist.current_generation, 1);
    assert_eq!(hist.items.len(), 2);
    assert_eq!(hist.items[0].generation, 1);
    assert_eq!(hist.items[0].author.as_deref(), Some("alice"));
    assert_eq!(hist.items[1].generation, 0);

    let (st, v0) =
        send_json_http(addr, "GET", "/v1/policies/history/0", Some("adm-pol"), None).await;
    assert_eq!(st, 200);
    let ver0: PolicyHistoryVersionResponse = serde_json::from_value(v0).unwrap();
    assert_eq!(ver0.source, BASE_ALLOW_POLICY);

    // 6. Rollback to generation 0 with CAS check -> generation 2; shell:exec allowed again.
    let rb_req = RollbackPolicyRequest {
        target_generation: 0,
        expected_generation: Some(1),
        author: Some("bob".to_string()),
        comment: Some("restore baseline".to_string()),
    };
    let (st, rb_v) = send_json_http(
        addr,
        "POST",
        "/v1/policies/rollback",
        Some("adm-pol"),
        Some(&serde_json::to_value(&rb_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let rb_resp: RollbackPolicyResponse = serde_json::from_value(rb_v).unwrap();
    assert_eq!(rb_resp.generation, 2);
    assert_eq!(rb_resp.restored_from, 0);

    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-pol"),
        Some(&shell_exec_req("agent-p", "g1", "restored-allow")),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 7. Restart server without initial_policy override and verify generation 2 + history survive!
    shutdown_server(svc, tx, handle).await;
    let (addr2, svc2, handle2, tx2) = spawn_server(
        PdpConfig {
            db_path: Some(db_path),
            initial_policy: None,
            override_policy: false,
            retention: RetentionConfig::default(),
            egress_budget: None,
        },
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        auth,
        HttpOptions::default(),
    )
    .await;

    let (st, h_v2) =
        send_json_http(addr2, "GET", "/v1/policies/history", Some("adm-pol"), None).await;
    assert_eq!(st, 200);
    let hist2: PolicyHistoryResponse = serde_json::from_value(h_v2).unwrap();
    assert_eq!(hist2.current_generation, 2);
    assert_eq!(hist2.items.len(), 3);
    assert_eq!(hist2.items[0].restored_from, Some(0));

    let (st, v) = send_json_http(
        addr2,
        "POST",
        "/v1/decide",
        Some("adm-pol"),
        Some(&shell_exec_req("agent-p", "g1", "after-restart-allow")),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    shutdown_server(svc2, tx2, handle2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn schema_export_validates_with_dogwood_and_cors_preflight_succeeds() {
    let auth = AuthConfig {
        admin_token: Some("adm-schema".to_string()),
        scoped_tokens: Vec::new(),
    };
    let http_opts = HttpOptions {
        cors_allow_origins: vec!["http://127.0.0.1:8000".to_string()],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: None,
            initial_policy: Some(DELEGATION_AND_IFC_POLICY.to_string()),
            override_policy: false,
            retention: RetentionConfig::default(),
            egress_budget: None,
        },
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        auth,
        http_opts,
    )
    .await;

    // 1. CORS preflight OPTIONS succeeds without auth and returns allow headers/origin.
    let (st, head, _) = send_raw_http(
        addr,
        "OPTIONS",
        "/v1/schema",
        &[
            ("Origin", "http://127.0.0.1:8000"),
            ("Access-Control-Request-Method", "GET"),
            (
                "Access-Control-Request-Headers",
                "authorization, content-type",
            ),
        ],
        b"",
    )
    .await;
    assert_eq!(st, 200, "CORS preflight should succeed: {head}");
    let head_lower = head.to_ascii_lowercase();
    assert!(head_lower.contains("access-control-allow-origin: http://127.0.0.1:8000"));
    assert!(head_lower.contains("authorization"));

    // 2. GET /v1/schema returns schemas identical to public export_schemas().
    let (st, v) = send_json_http(addr, "GET", "/v1/schema", Some("adm-schema"), None).await;
    assert_eq!(st, 200);
    let schema_resp: SchemaResponse = serde_json::from_value(v).unwrap();
    let (lib_action, lib_event) = export_schemas().expect("export_schemas");
    assert_eq!(schema_resp.action_schema, lib_action);
    assert_eq!(schema_resp.event_schema, lib_event);

    // 3. Exported .cedarschema and .dwschema validate directly with dogwood_language!
    let policy_schema = PolicySchema::from_cedarschema_str(&schema_resp.action_schema)
        .expect("exported action_schema must parse as Cedar schema");
    let service_schema = ServiceSchema::builder()
        .event_schema_str(&schema_resp.event_schema)
        .build()
        .expect("exported event_schema must parse as Dogwood service schema");

    let parsed = ParsedPolicySet::parse(DELEGATION_AND_IFC_POLICY, &service_schema)
        .expect("delegation_and_ifc.dw must parse against exported event_schema")
        .with_ids(IdSource::Annotation)
        .expect("stable @id annotations");
    let lowered = parsed
        .lower(&policy_schema)
        .expect("delegation_and_ifc.dw must lower against exported action_schema");
    let validation = Validator::new().validate(&lowered);
    assert!(
        validation.validation_passed(),
        "exported schema validation errors: {:?}",
        validation
            .validation_errors()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    );

    shutdown_server(svc, tx, handle).await;
}

const ALLOW_READ_ONLY_POLICY: &str = r#"
@id("allow_fs_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#;

const ALLOW_READ_AND_HTTP_POLICY: &str = r#"
@id("allow_fs_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("allow_http_request")
permit (principal, action == Box::Action::"http:request", resource);
"#;

/// Helper for reading the next complete SSE frame `(event_name, id, data)` from a chunked
/// HTTP/1.1 SSE stream.
async fn read_next_sse_frame(
    reader: &mut BufReader<AsyncTcpStream>,
    timeout: Duration,
) -> (Option<String>, Option<String>, String) {
    tokio::time::timeout(timeout, async {
        let mut event_name = None;
        let mut event_id = None;
        let mut data_lines: Vec<String> = Vec::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.expect("read sse line");
            assert!(n > 0, "SSE stream closed unexpectedly");
            let trimmed = line.trim();
            if trimmed.is_empty() {
                if !data_lines.is_empty() {
                    return (event_name, event_id, data_lines.join("\n"));
                }
                continue;
            }
            // Ignore HTTP/1.1 chunk-size hex lines and SSE comment/keep-alive lines.
            if trimmed.starts_with(':') || trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                continue;
            }
            if let Some(ev) = trimmed.strip_prefix("event:") {
                event_name = Some(ev.trim().to_string());
            } else if let Some(id) = trimmed.strip_prefix("id:") {
                event_id = Some(id.trim().to_string());
            } else if let Some(data) = trimmed.strip_prefix("data:") {
                data_lines.push(data.trim().to_string());
            }
        }
    })
    .await
    .expect("timed out waiting for SSE frame")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn override_policy_startup_archives_history_truncates_to_limit_and_allows_rollback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("override-history.redb");
    let auth = AuthConfig {
        admin_token: Some("adm-ovr".to_string()),
        scoped_tokens: Vec::new(),
    };
    let make_cfg = |policy: &str, override_policy: bool| PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(policy.to_string()),
        override_policy,
        retention: RetentionConfig::default(),
        egress_budget: None,
    };

    // Initial boot at generation 0 with BASE_ALLOW_POLICY.
    let (_addr0, svc0, h0, tx0) = spawn_server(
        make_cfg(BASE_ALLOW_POLICY, false),
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        auth.clone(),
        HttpOptions::default(),
    )
    .await;
    shutdown_server(svc0, tx0, h0).await;

    // First --override-policy restart -> generation 1 (FORBID_SHELL_POLICY).
    let (_addr1, svc1, h1, tx1) = spawn_server(
        make_cfg(FORBID_SHELL_POLICY, true),
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        auth.clone(),
        HttpOptions::default(),
    )
    .await;
    shutdown_server(svc1, tx1, h1).await;

    // Second consecutive --override-policy restart -> generation 2 (ALLOW_READ_ONLY_POLICY).
    let (addr2, svc2, h2, tx2) = spawn_server(
        make_cfg(ALLOW_READ_ONLY_POLICY, true),
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        auth.clone(),
        HttpOptions::default(),
    )
    .await;

    let (st, hist_v) =
        send_json_http(addr2, "GET", "/v1/policies/history", Some("adm-ovr"), None).await;
    assert_eq!(st, 200);
    let hist: PolicyHistoryResponse = serde_json::from_value(hist_v).unwrap();
    assert_eq!(hist.current_generation, 2);
    assert_eq!(hist.items.len(), 3);
    assert!(hist.items.len() <= 50);

    // Previous version (gen 1) and initial version (gen 0) must both return 200 (never 404).
    let (st, v1) = send_json_http(
        addr2,
        "GET",
        "/v1/policies/history/1",
        Some("adm-ovr"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let ver1: PolicyHistoryVersionResponse = serde_json::from_value(v1).unwrap();
    assert_eq!(ver1.source, FORBID_SHELL_POLICY);

    let (st, v0) = send_json_http(
        addr2,
        "GET",
        "/v1/policies/history/0",
        Some("adm-ovr"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let ver0: PolicyHistoryVersionResponse = serde_json::from_value(v0).unwrap();
    assert_eq!(ver0.source, BASE_ALLOW_POLICY);

    // Rollback to gen 1 (pre-second-override) succeeds -> generation 3.
    let rb = RollbackPolicyRequest {
        target_generation: 1,
        expected_generation: Some(2),
        author: Some("ops".to_string()),
        comment: Some("rollback after override".to_string()),
    };
    let (st, rb_v) = send_json_http(
        addr2,
        "POST",
        "/v1/policies/rollback",
        Some("adm-ovr"),
        Some(&serde_json::to_value(&rb).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let rb_resp: RollbackPolicyResponse = serde_json::from_value(rb_v).unwrap();
    assert_eq!(rb_resp.generation, 3);
    assert_eq!(rb_resp.restored_from, 1);

    // Fill history up to the 50-version cap via PUT /v1/policies (gen 4..=49 -> 50 items total).
    for generation in 4u64..=49 {
        let pol = format!(
            "@id(\"allow_fs_read_{generation}\")\npermit (principal, action == Box::Action::\"fs:read\", resource);\n"
        );
        let put = PutPoliciesRequest {
            source: pol,
            expected_generation: Some(generation - 1),
            author: Some("ci".to_string()),
            comment: Some(format!("rev {generation}")),
        };
        let (st, _) = send_json_http(
            addr2,
            "PUT",
            "/v1/policies",
            Some("adm-ovr"),
            Some(&serde_json::to_value(&put).unwrap()),
        )
        .await;
        assert_eq!(st, 200, "PUT gen {generation} should succeed");
    }
    let (st, full_v) =
        send_json_http(addr2, "GET", "/v1/policies/history", Some("adm-ovr"), None).await;
    assert_eq!(st, 200);
    let full_hist: PolicyHistoryResponse = serde_json::from_value(full_v).unwrap();
    assert_eq!(full_hist.current_generation, 49);
    assert_eq!(full_hist.items.len(), 50);
    shutdown_server(svc2, tx2, h2).await;

    // Two consecutive --override-policy restarts at the 50-version cap must keep history <= 50
    // and retain the immediately preceding version (gen 50) without 404.
    let (_addr50, svc50, h50, tx50) = spawn_server(
        make_cfg(FORBID_SHELL_POLICY, true),
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        auth.clone(),
        HttpOptions::default(),
    )
    .await;
    shutdown_server(svc50, tx50, h50).await;

    let (addr51, svc51, h51, tx51) = spawn_server(
        make_cfg(BASE_ALLOW_POLICY, true),
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        auth,
        HttpOptions::default(),
    )
    .await;

    let (st, capped_v) =
        send_json_http(addr51, "GET", "/v1/policies/history", Some("adm-ovr"), None).await;
    assert_eq!(st, 200);
    let capped_hist: PolicyHistoryResponse = serde_json::from_value(capped_v).unwrap();
    assert_eq!(capped_hist.current_generation, 51);
    assert_eq!(
        capped_hist.items.len(),
        50,
        "history must stay truncated to 50 versions"
    );
    assert_eq!(capped_hist.items.first().unwrap().generation, 51);
    assert_eq!(capped_hist.items.last().unwrap().generation, 2);

    // Previous version (gen 50) returns 200; evicted gen 0 and gen 1 return 404.
    let (st, v50) = send_json_http(
        addr51,
        "GET",
        "/v1/policies/history/50",
        Some("adm-ovr"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let ver50: PolicyHistoryVersionResponse = serde_json::from_value(v50).unwrap();
    assert_eq!(ver50.source, FORBID_SHELL_POLICY);

    let (st, _) = send_json_http(
        addr51,
        "GET",
        "/v1/policies/history/0",
        Some("adm-ovr"),
        None,
    )
    .await;
    assert_eq!(st, 404);
    let (st, _) = send_json_http(
        addr51,
        "GET",
        "/v1/policies/history/1",
        Some("adm-ovr"),
        None,
    )
    .await;
    assert_eq!(st, 404);

    // Rollback to gen 50 succeeds -> generation 52.
    let rb50 = RollbackPolicyRequest {
        target_generation: 50,
        expected_generation: Some(51),
        author: Some("ops".to_string()),
        comment: Some("restore gen 50".to_string()),
    };
    let (st, rb50_v) = send_json_http(
        addr51,
        "POST",
        "/v1/policies/rollback",
        Some("adm-ovr"),
        Some(&serde_json::to_value(&rb50).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let rb50_resp: RollbackPolicyResponse = serde_json::from_value(rb50_v).unwrap();
    assert_eq!(rb50_resp.generation, 52);
    assert_eq!(rb50_resp.restored_from, 50);

    shutdown_server(svc51, tx51, h51).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validate_policies_replay_diff_has_zero_side_effects_on_live_state() {
    let registry = parse_registry_config_toml(REGISTRY_TOML).expect("parse registry config");
    let auth = AuthConfig {
        admin_token: Some("adm-dry".to_string()),
        scoped_tokens: Vec::new(),
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: None,
            initial_policy: Some(ALLOW_READ_AND_HTTP_POLICY.to_string()),
            override_policy: false,
            retention: RetentionConfig {
                retention_ns: 1_000_000_000, // 1 second
                ..RetentionConfig::default()
            },
            egress_budget: Some(EgressBudgetConfig::new(1024 * 1024, 1)),
        },
        SecurityConfig {
            delegation: None,
            registry: Some(registry),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        ControlPlaneConfig::default(),
        auth,
        HttpOptions::default(),
    )
    .await;

    // 1. Trigger an HTTP request (reserves egress budget) + a secret .env read (taints agent-dry).
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-dry"),
        Some(&http_post_req(
            "agent-dry",
            "team-dry",
            "dry-http-1",
            "api.example.com",
        )),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-dry"),
        Some(&fs_read_req(
            "agent-dry",
            "team-dry",
            "dry-env-1",
            "~/proj/.env",
        )),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Wait past the 1s retention_ns so retained events are expired-but-unpruned in memory;
    // a buggy validate_policies calling `history.prune_expired(cutoff)` would mutate them.
    tokio::time::sleep(Duration::from_millis(1150)).await;

    let shard_before = svc
        .debug_shard_retention_snapshot("team-dry")
        .expect("team-dry shard must exist");
    assert!(
        shard_before.0 >= 2 && shard_before.1 > 0 && shard_before.3 > 0,
        "expected non-zero retained events, bytes, and reserved egress before dry-run: {shard_before:?}"
    );
    let (st, taint_before_v) =
        send_json_http(addr, "GET", "/v1/taint/state", Some("adm-dry"), None).await;
    assert_eq!(st, 200);
    let taint_before: TaintStateResponse = serde_json::from_value(taint_before_v).unwrap();
    assert!(!taint_before.principals.is_empty());

    // Run dry-run validate with replay_diff=true.
    let val_req = ValidatePolicyRequest {
        source: ALLOW_READ_ONLY_POLICY.to_string(),
        replay_diff: true,
        group_id: Some("team-dry".to_string()),
        max_samples: Some(10),
    };
    let (st, val_v) = send_json_http(
        addr,
        "POST",
        "/v1/policies/validate",
        Some("adm-dry"),
        Some(&serde_json::to_value(&val_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let val_resp: ValidatePolicyResponse = serde_json::from_value(val_v).unwrap();
    assert!(val_resp.valid);
    // Expired events were filtered out in read-only replay without mutating live shard.
    let diff = val_resp.replay_diff.expect("replay_diff expected");
    assert_eq!(diff.evaluated_requests, 0);

    // Assert live shard retention, bytes, egress budget, and taint state are 100% untouched.
    let shard_after = svc
        .debug_shard_retention_snapshot("team-dry")
        .expect("team-dry shard must still exist");
    assert_eq!(
        shard_after, shard_before,
        "validate_policies(replay_diff=true) must never mutate live shard state"
    );
    let (st, taint_after_v) =
        send_json_http(addr, "GET", "/v1/taint/state", Some("adm-dry"), None).await;
    assert_eq!(st, 200);
    let taint_after: TaintStateResponse = serde_json::from_value(taint_after_v).unwrap();
    assert_eq!(taint_after, taint_before);

    shutdown_server(svc, tx, handle).await;
}

#[tokio::test]
async fn audit_stream_resumes_from_last_event_id_and_emits_explicit_lagged_frame() {
    let auth = AuthConfig {
        admin_token: Some("adm-sse".to_string()),
        scoped_tokens: Vec::new(),
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: None,
            initial_policy: Some(FORBID_SHELL_POLICY.to_string()),
            override_policy: false,
            retention: RetentionConfig::default(),
            egress_budget: None,
        },
        SecurityConfig::default(),
        ControlPlaneConfig {
            audit_stream_capacity: 4,
            ..ControlPlaneConfig::default()
        },
        auth,
        HttpOptions::default(),
    )
    .await;

    // Invalid Last-Event-ID header must return 400 JSON ApiError envelope.
    let (st, head, body_str) = send_raw_http(
        addr,
        "GET",
        "/v1/audit/stream",
        &[
            ("Authorization", "Bearer adm-sse"),
            ("Last-Event-ID", "not-a-number"),
        ],
        b"",
    )
    .await;
    assert_eq!(st, 400);
    assert!(head.to_ascii_lowercase().contains("application/json"));
    let err_json: serde_json::Value = serde_json::from_str(&body_str).unwrap();
    assert_eq!(err_json["error"]["code"], error_code::INVALID_QUERY);

    // 1. Generate 3 denies (audit_id 1, 2, 3) before connecting SSE.
    for i in 1..=3 {
        let (st, _) = send_json_http(
            addr,
            "POST",
            "/v1/decide",
            Some("adm-sse"),
            Some(&shell_exec_req(
                "agent-sse",
                "team-sse",
                &format!("pre-{i}"),
            )),
        )
        .await;
        assert_eq!(st, 200);
    }

    // Connect with Last-Event-ID: 1 -> must backfill ids 2, 3 in ascending order and seamlessly stream live id 4.
    let mut stream = AsyncTcpStream::connect(addr).await.expect("connect SSE");
    stream
        .write_all(
            b"GET /v1/audit/stream?decision=deny HTTP/1.1\r\n\
              Host: 127.0.0.1\r\n\
              Authorization: Bearer adm-sse\r\n\
              Last-Event-ID: 1\r\n\
              Accept: text/event-stream\r\n\r\n",
        )
        .await
        .expect("send SSE request");
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader.read_line(&mut status).await.expect("status");
    assert!(status.starts_with("HTTP/1.1 200"));
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("hdr");
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }

    // Trigger live deny #4 right after connecting.
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-sse"),
        Some(&shell_exec_req("agent-sse", "team-sse", "live-4")),
    )
    .await;
    assert_eq!(st, 200);

    let mut received_ids = Vec::new();
    for _ in 0..3 {
        let (ev, id, data) = read_next_sse_frame(&mut reader, Duration::from_secs(2)).await;
        assert_eq!(ev.as_deref(), Some("decision"));
        let rec: DecisionAuditRecord = serde_json::from_str(&data).expect("valid audit json");
        assert_eq!(id.as_deref(), Some(rec.audit_id.to_string().as_str()));
        received_ids.push(rec.audit_id);
    }
    assert_eq!(received_ids, vec![2, 3, 4]);
    drop(reader);

    // Also verify query parameter `?since_audit_id=2` backfills 3 and 4 in order.
    let mut q_stream = AsyncTcpStream::connect(addr)
        .await
        .expect("connect SSE query");
    q_stream
        .write_all(
            b"GET /v1/audit/stream?decision=deny&since_audit_id=2 HTTP/1.1\r\n\
              Host: 127.0.0.1\r\n\
              Authorization: Bearer adm-sse\r\n\
              Accept: text/event-stream\r\n\r\n",
        )
        .await
        .expect("send SSE query request");
    let mut q_reader = BufReader::new(q_stream);
    loop {
        let mut line = String::new();
        q_reader.read_line(&mut line).await.expect("hdr");
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }
    let mut q_ids = Vec::new();
    for _ in 0..2 {
        let (ev, _, data) = read_next_sse_frame(&mut q_reader, Duration::from_secs(2)).await;
        assert_eq!(ev.as_deref(), Some("decision"));
        let rec: DecisionAuditRecord = serde_json::from_str(&data).unwrap();
        q_ids.push(rec.audit_id);
    }
    assert_eq!(q_ids, vec![3, 4]);
    drop(q_reader);

    // 2. Slow consumer test: broadcast capacity is 4; connect SSE without reading frames while
    // firing 20 decisions, then assert an explicit `event: lagged` frame is received.
    let mut slow_stream = AsyncTcpStream::connect(addr)
        .await
        .expect("connect slow SSE");
    slow_stream
        .write_all(
            b"GET /v1/audit/stream?decision=deny HTTP/1.1\r\n\
              Host: 127.0.0.1\r\n\
              Authorization: Bearer adm-sse\r\n\
              Accept: text/event-stream\r\n\r\n",
        )
        .await
        .expect("send slow SSE request");
    let mut slow_reader = BufReader::new(slow_stream);
    let mut slow_status = String::new();
    slow_reader
        .read_line(&mut slow_status)
        .await
        .expect("status");
    assert!(slow_status.starts_with("HTTP/1.1 200"));
    loop {
        let mut line = String::new();
        slow_reader.read_line(&mut line).await.expect("hdr");
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }

    // Flood 20 decisions synchronously without yielding to the single-threaded Tokio runtime,
    // deterministically overflowing the 4-slot broadcast channel before the SSE stream can poll.
    for i in 0..20 {
        let req: DecideRequest = serde_json::from_value(shell_exec_req(
            "agent-sse",
            "team-sse",
            &format!("burst-{i}"),
        ))
        .expect("decode decide request");
        let resp = svc.decide(req).expect("sync decide");
        assert_eq!(resp.decision, DecisionKind::Deny);
    }

    // The very first frame read after overflow must be an explicit `event: lagged` notification
    // with `resync_required: true` and `skipped == 16` (20 sent - 4 capacity).
    let (ev, _, data) = read_next_sse_frame(&mut slow_reader, Duration::from_secs(2)).await;
    assert_eq!(
        ev.as_deref(),
        Some("lagged"),
        "slow SSE consumer must receive explicit `event: lagged` notification, got {ev:?} {data}"
    );
    let payload: serde_json::Value = serde_json::from_str(&data).expect("lagged json");
    assert_eq!(payload["resync_required"], true);
    assert_eq!(
        payload["skipped"].as_u64(),
        Some(16),
        "expected skipped == 16, got {payload}"
    );

    // Verify stream remains usable after lagged notification.
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-sse"),
        Some(&shell_exec_req("agent-sse", "team-sse", "after-lag")),
    )
    .await;
    assert_eq!(st, 200);
    let mut saw_after_lag = false;
    for _ in 0..10 {
        let (ev, _, data) = read_next_sse_frame(&mut slow_reader, Duration::from_secs(2)).await;
        if ev.as_deref() == Some("decision") {
            let rec: DecisionAuditRecord = serde_json::from_str(&data).unwrap();
            if rec.request_id == "after-lag" {
                saw_after_lag = true;
                break;
            }
        }
    }
    assert!(
        saw_after_lag,
        "SSE stream should keep delivering decisions after lagged event"
    );

    drop(slow_reader);
    shutdown_server(svc, tx, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_param_json_errors_and_security_boundary_regressions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("sec-reg.redb");
    let auth = AuthConfig {
        admin_token: Some("adm-sec".to_string()),
        scoped_tokens: Vec::new(),
    };
    let make_cfg = || PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(BASE_ALLOW_POLICY.to_string()),
        override_policy: false,
        retention: RetentionConfig::default(),
        egress_budget: None,
    };
    let make_sec = || SecurityConfig {
        delegation: Some(DelegationConfig::with_key(
            "k1",
            b"sec-reg-delegation-secret-key".to_vec(),
        )),
        registry: None,
        legacy_sources: Vec::new(),
        runtime_controls: None,
        ifc_enabled: false,
        approval_key: None,
    };

    let (addr, svc, handle, tx) = spawn_server(
        make_cfg(),
        make_sec(),
        ControlPlaneConfig::default(),
        auth.clone(),
        HttpOptions::default(),
    )
    .await;

    // 1. Non-numeric path parameter returns 400 + standard ApiError JSON envelope (never plain text).
    for bad_path in ["/v1/policies/history/x", "/v1/policies/history/-1"] {
        let (st, head, body) = send_raw_http(
            addr,
            "GET",
            bad_path,
            &[("Authorization", "Bearer adm-sec")],
            b"",
        )
        .await;
        assert_eq!(st, 400, "expected 400 for {bad_path}, got {st}: {body}");
        assert!(
            head.to_ascii_lowercase().contains("application/json"),
            "expected JSON content-type for {bad_path}, got headers:\n{head}"
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&body).expect("error body must be valid JSON");
        assert_eq!(parsed["error"]["code"], error_code::INVALID_QUERY);
    }

    // 2. Dynamic token with ambient=false: denied (403) without delegation, allowed (200) with valid root delegation token.
    let (st, tok_v) = send_json_http(
        addr,
        "POST",
        "/v1/tokens",
        Some("adm-sec"),
        Some(
            &serde_json::to_value(&CreateTokenRequest {
                agent_id: "svc-strict".to_string(),
                group_id: "group-1".to_string(),
                ambient: false,
                require_delegation: None,
                ttl_secs: Some(3600),
                note: Some("non-ambient-test".to_string()),
                roles: Vec::new(),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let strict_tok: CreateTokenResponse = serde_json::from_value(tok_v).unwrap();
    assert!(!strict_tok.ambient);

    // Without delegation -> 403 DELEGATION_INVALID.
    let (st, err_v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some(&strict_tok.token),
        Some(&fs_read_req(
            "svc-strict",
            "group-1",
            "strict-no-deleg",
            "~/proj/a.txt",
        )),
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_v["error"]["code"], error_code::DELEGATION_INVALID);

    // Issue root delegation token for svc-strict in group-1 -> decide succeeds with Allow!
    let (st, deleg_v) = send_json_http(
        addr,
        "POST",
        "/v1/delegate/root",
        Some("adm-sec"),
        Some(
            &serde_json::to_value(&IssueDelegationRequest {
                origin: "user-root".to_string(),
                origin_group: Some("group-1".to_string()),
                task_id: "task-strict-1".to_string(),
                parent_task_id: None,
                to_agent: "svc-strict".to_string(),
                to_group: "group-1".to_string(),
                scopes: vec!["fs:read".to_string()],
                max_hops: 2,
                max_fanout: 4,
                max_total: 10,
                ttl_secs: 300,
                redelegate: false,
                cross_group_allowed: false,
                clearance: Vec::new(),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let deleg: IssueDelegationResponse = serde_json::from_value(deleg_v).unwrap();

    let ev = build_event(
        &NodeIdentity::new("svc-strict", "group-1"),
        ACTION_FS_READ,
        KIND_REQUEST,
        "strict-with-deleg",
        &[
            ("path", Value::String("~/proj/a.txt".to_string())),
            (
                "operation",
                entity_value(FS_READ_OPERATION_TYPE, "read_content"),
            ),
        ],
        None,
    );
    let req_with_deleg = DecideRequest::with_envelope(
        event_to_json(&ev),
        RequestEnvelope {
            delegation_permit: Some(deleg.token),
            ..RequestEnvelope::default()
        },
    );
    let (st, ok_v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some(&strict_tok.token),
        Some(&serde_json::to_value(&req_with_deleg).unwrap()),
    )
    .await;
    assert_eq!(st, 200, "valid delegation must pass: {ok_v}");
    let dec: DecideResponse = serde_json::from_value(ok_v).unwrap();
    assert_eq!(dec.decision, DecisionKind::Allow);

    // 3. ScopedToken cross-group isolation across /v1/audit/decisions, /v1/audit/stream, /v1/agents.
    let (st, g1_tok_v) = send_json_http(
        addr,
        "POST",
        "/v1/tokens",
        Some("adm-sec"),
        Some(
            &serde_json::to_value(&CreateTokenRequest {
                agent_id: "agent-g1".to_string(),
                group_id: "group-1".to_string(),
                ambient: true,
                require_delegation: None,
                ttl_secs: Some(3600),
                note: Some("group-1-scoped".to_string()),
                roles: Vec::new(),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let g1_tok: CreateTokenResponse = serde_json::from_value(g1_tok_v).unwrap();

    // Seed decisions in both group-1 and group-2.
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some(&g1_tok.token),
        Some(&fs_read_req("agent-g1", "group-1", "iso-g1", "~/a.txt")),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("adm-sec"),
        Some(&fs_read_req("agent-g2", "group-2", "iso-g2", "~/b.txt")),
    )
    .await;
    assert_eq!(st, 200);

    // /v1/audit/decisions: own group only by default, cross-group -> 403.
    let (st, aud_v) = send_json_http(
        addr,
        "GET",
        "/v1/audit/decisions",
        Some(&g1_tok.token),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let aud: AuditDecisionsResponse = serde_json::from_value(aud_v).unwrap();
    assert!(!aud.items.is_empty());
    assert!(aud.items.iter().all(|r| r.group_id == "group-1"));
    let (st, _) = send_json_http(
        addr,
        "GET",
        "/v1/audit/decisions?group_id=group-2",
        Some(&g1_tok.token),
        None,
    )
    .await;
    assert_eq!(st, 403);

    // /v1/audit/stream: cross-group -> 403 JSON error envelope.
    let (st, _, stream_err_body) = send_raw_http(
        addr,
        "GET",
        "/v1/audit/stream?group_id=group-2",
        &[("Authorization", &format!("Bearer {}", g1_tok.token))],
        b"",
    )
    .await;
    assert_eq!(st, 403);
    let stream_err: serde_json::Value = serde_json::from_str(&stream_err_body).unwrap();
    assert_eq!(stream_err["error"]["code"], error_code::FORBIDDEN);

    // /v1/agents: own group only by default, cross-group -> 403.
    let (st, ag_v) = send_json_http(addr, "GET", "/v1/agents", Some(&g1_tok.token), None).await;
    assert_eq!(st, 200);
    let ag: AgentsResponse = serde_json::from_value(ag_v).unwrap();
    assert!(!ag.agents.is_empty());
    assert!(ag.agents.iter().all(|a| a.group_id == "group-1"));
    let (st, _) = send_json_http(
        addr,
        "GET",
        "/v1/agents?group_id=group-2",
        Some(&g1_tok.token),
        None,
    )
    .await;
    assert_eq!(st, 403);

    // 4. Concurrent PUT /v1/policies and POST /v1/policies/rollback racing on the same expected_generation.
    // First advance to generation 1 so rollback to gen 0 is valid.
    let (st, _) = send_json_http(
        addr,
        "PUT",
        "/v1/policies",
        Some("adm-sec"),
        Some(
            &serde_json::to_value(&PutPoliciesRequest {
                source: FORBID_SHELL_POLICY.to_string(),
                expected_generation: Some(0),
                author: Some("alice".to_string()),
                comment: Some("prepare race".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);

    let put_body = serde_json::to_value(&PutPoliciesRequest {
        source: ALLOW_READ_ONLY_POLICY.to_string(),
        expected_generation: Some(1),
        author: Some("racer-put".to_string()),
        comment: Some("put race".to_string()),
    })
    .unwrap();
    let rb_body = serde_json::to_value(&RollbackPolicyRequest {
        target_generation: 0,
        expected_generation: Some(1),
        author: Some("racer-rb".to_string()),
        comment: Some("rollback race".to_string()),
    })
    .unwrap();

    let ((st_put, body_put), (st_rb, body_rb)) = tokio::join!(
        send_json_http(
            addr,
            "PUT",
            "/v1/policies",
            Some("adm-sec"),
            Some(&put_body)
        ),
        send_json_http(
            addr,
            "POST",
            "/v1/policies/rollback",
            Some("adm-sec"),
            Some(&rb_body)
        ),
    );
    let mut statuses = [st_put, st_rb];
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        [200, 409],
        "expected exactly one 200 and one 409; put=({st_put}, {body_put}), rb=({st_rb}, {body_rb})"
    );
    let conflict_body = if st_put == 409 { &body_put } else { &body_rb };
    assert_eq!(
        conflict_body["error"]["code"],
        error_code::POLICY_GENERATION_CONFLICT
    );

    // 5. Revoke dynamic token, restart dbox-server, and assert revoked token STILL returns 401.
    let (st, _) = send_json_http(
        addr,
        "DELETE",
        &format!("/v1/tokens/{}", g1_tok.token_id),
        Some("adm-sec"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, err_before) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some(&g1_tok.token),
        Some(&fs_read_req(
            "agent-g1",
            "group-1",
            "revoked-before-restart",
            "~/a.txt",
        )),
    )
    .await;
    assert_eq!(st, 401, "revoked token must return 401: {err_before}");

    shutdown_server(svc, tx, handle).await;
    let (addr2, svc2, handle2, tx2) = spawn_server(
        make_cfg(),
        make_sec(),
        ControlPlaneConfig::default(),
        auth,
        HttpOptions::default(),
    )
    .await;

    let (st, err_after) = send_json_http(
        addr2,
        "POST",
        "/v1/decide",
        Some(&g1_tok.token),
        Some(&fs_read_req(
            "agent-g1",
            "group-1",
            "revoked-after-restart",
            "~/a.txt",
        )),
    )
    .await;
    assert_eq!(
        st, 401,
        "revoked dynamic token must STILL return 401 after server restart: {err_after}"
    );
    assert_eq!(err_after["error"]["code"], error_code::UNAUTHORIZED);

    shutdown_server(svc2, tx2, handle2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_decides_stream_all_audit_ids_in_strict_order_without_gaps() {
    let auth = AuthConfig {
        admin_token: Some("adm-conc".to_string()),
        scoped_tokens: Vec::new(),
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: None,
            initial_policy: Some(FORBID_SHELL_POLICY.to_string()),
            override_policy: false,
            retention: RetentionConfig::default(),
            egress_budget: None,
        },
        SecurityConfig::default(),
        ControlPlaneConfig {
            audit_stream_capacity: 256,
            ..ControlPlaneConfig::default()
        },
        auth,
        HttpOptions::default(),
    )
    .await;

    const WORKERS: usize = 8;
    const PER_WORKER: usize = 6;
    const TOTAL_DECISIONS: usize = WORKERS * PER_WORKER; // 48 concurrent decisions

    // Open SSE subscription before concurrent writes begin.
    let mut sse_stream = AsyncTcpStream::connect(addr).await.expect("connect SSE");
    sse_stream
        .write_all(
            b"GET /v1/audit/stream HTTP/1.1\r\n\
              Host: 127.0.0.1\r\n\
              Authorization: Bearer adm-conc\r\n\
              Accept: text/event-stream\r\n\r\n",
        )
        .await
        .expect("send SSE request");
    let mut sse_reader = BufReader::new(sse_stream);
    let mut status_line = String::new();
    sse_reader
        .read_line(&mut status_line)
        .await
        .expect("read SSE status");
    assert!(status_line.starts_with("HTTP/1.1 200"));
    loop {
        let mut line = String::new();
        sse_reader
            .read_line(&mut line)
            .await
            .expect("read SSE header");
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
    }

    // Consume all 48 SSE frames concurrently while the 8 worker tasks race on /v1/decide.
    let sse_consumer = tokio::spawn(async move {
        let mut ids = Vec::with_capacity(TOTAL_DECISIONS);
        while ids.len() < TOTAL_DECISIONS {
            let (ev, id, data) =
                read_next_sse_frame(&mut sse_reader, Duration::from_secs(10)).await;
            assert_eq!(
                ev.as_deref(),
                Some("decision"),
                "unexpected non-decision SSE event during non-lagging burst: {ev:?} {data}"
            );
            let rec: DecisionAuditRecord =
                serde_json::from_str(&data).expect("valid audit JSON in SSE frame");
            assert_eq!(id.as_deref(), Some(rec.audit_id.to_string().as_str()));
            ids.push(rec.audit_id);
        }
        ids
    });

    // Launch 8 synchronized concurrent workers firing 48 /v1/decide requests in parallel.
    let barrier = Arc::new(tokio::sync::Barrier::new(WORKERS));
    let mut worker_handles = Vec::with_capacity(WORKERS);
    for w in 0..WORKERS {
        let b = Arc::clone(&barrier);
        worker_handles.push(tokio::spawn(async move {
            b.wait().await;
            for j in 0..PER_WORKER {
                let req = if (w + j) % 2 == 0 {
                    fs_read_req(
                        &format!("agent-w{w}"),
                        "team-conc",
                        &format!("conc-w{w}-j{j}"),
                        "~/proj/f.txt",
                    )
                } else {
                    shell_exec_req(
                        &format!("agent-w{w}"),
                        "team-conc",
                        &format!("conc-w{w}-j{j}"),
                    )
                };
                let (st, _) =
                    send_json_http(addr, "POST", "/v1/decide", Some("adm-conc"), Some(&req)).await;
                assert_eq!(st, 200);
            }
        }));
    }
    for wh in worker_handles {
        wh.await.expect("worker task finished");
    }

    let sse_ids = sse_consumer
        .await
        .expect("SSE consumer collected all 48 ids");
    assert_eq!(sse_ids.len(), TOTAL_DECISIONS);
    for pair in sse_ids.windows(2) {
        assert!(
            pair[0] < pair[1],
            "SSE audit_ids must be strictly increasing with zero duplicates/drops: {sse_ids:?}"
        );
    }

    // Compare SSE sequence against persisted GET /v1/audit/decisions set.
    let (st, aud_v) = send_json_http(
        addr,
        "GET",
        "/v1/audit/decisions?limit=100",
        Some("adm-conc"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let persisted: AuditDecisionsResponse = serde_json::from_value(aud_v).unwrap();
    assert_eq!(persisted.total_matched, TOTAL_DECISIONS);
    let mut persisted_ids: Vec<u64> = persisted.items.iter().map(|r| r.audit_id).collect();
    persisted_ids.sort_unstable();
    assert_eq!(
        sse_ids, persisted_ids,
        "SSE stream must deliver the exact complete persisted audit_id sequence"
    );

    shutdown_server(svc, tx, handle).await;
}
