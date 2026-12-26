use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use axum::response::Response;
use axum::routing::any;
use dbox_proto::{
    ACTION_AGENT_MESSAGE, ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_READ, ACTION_FS_WRITE,
    ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_SHELL_EXEC, ACTION_SHELL_SPAWN,
    ACTION_TAINT_DECLASSIFY, AgentsResponse, AuditDecisionsResponse, CompletionsResponse,
    DecideRequest, DecideResponse, DecisionKind, DeclassifyRequest, EndorseRequest, Event,
    FS_DELETE_OPERATION_TYPE, FS_MOVE_OPERATION_TYPE, FS_READ_OPERATION_TYPE,
    FS_RESPONSE_RESULT_TYPE, FS_WRITE_OPERATION_TYPE, FileObjectMeta, FileReviewStatus,
    HeartbeatRequest, IssueApprovalRequest, IssueApprovalResponse, IssueDelegationRequest,
    IssueDelegationResponse, KIND_ERROR, KIND_REQUEST, KIND_RESPONSE, NodeIdentity,
    OperationLifecycleState, OperationTraceResponse, PutPoliciesRequest, RecordRequest,
    RegistryConfig, RequestEnvelope, RollbackPolicyRequest, TaintLabel, TaintStateResponse, Value,
    build_event, entity_value, error_code, event_to_json, sha256_hex,
};
use dbox_redactor::{
    CompletionAction, FiltersConfig, PRESET_SECRETS_DEFAULT, PathMapping, RedactorConfig,
    RedactorDaemon, ReviewConfig, ScriptFilterConfig, ServerConfig, WatchConfig,
};
use dbox_server::{
    AuthConfig, ControlPlaneConfig, DelegationConfig, HttpOptions, LayeredBootstrapConfig,
    PdpConfig, PdpService, RoRuntimeCacheConfig, RuntimeOptions, ScopedToken, SecurityConfig,
    build_router_with_options,
};
use serde_json::{Value as JsonValue, json};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

const DELEG_KEY: &[u8] = b"unified-e2e-delegation-hmac-key-0123456789";
const APPROVAL_KEY: &[u8] = b"unified-e2e-approval-hmac-key-9876543210";

const BASE_UNIFIED_POLICY: &str = r#"
@id("permit_coder_workload")
permit (
    principal in Box::Role::"coder",
    action in [
        Box::Action::"fs:read",
        Box::Action::"fs:write",
        Box::Action::"fs:move",
        Box::Action::"fs:delete",
        Box::Action::"http:request",
        Box::Action::"net:connect",
        Box::Action::"mcp:call",
        Box::Action::"shell:exec",
        Box::Action::"shell:spawn",
        Box::Action::"agent:message",
        Box::Action::"agent:handoff"
    ],
    resource
);

@id("permit_reviewer_read")
permit (
    principal in Box::Role::"reviewer",
    action == Box::Action::"fs:read",
    resource
);

@id("permit_deliverer_outbox_read")
permit (
    principal in Box::Role::"deliverer",
    action == Box::Action::"fs:read",
    resource
)
when {
    context.input.path == "/workspace/outbox" ||
    context.input.path like "/workspace/outbox/*"
};

@id("permit_deliverer_http")
permit (
    principal in Box::Role::"deliverer",
    action in [
        Box::Action::"http:request",
        Box::Action::"net:connect",
        Box::Action::"agent:message"
    ],
    resource
);

@id("global_ifc_conf_egress_guard")
forbid (
    principal,
    action in [
        Box::Action::"http:request",
        Box::Action::"net:connect",
        Box::Action::"websocket:connect",
        Box::Action::"mcp:call"
    ],
    resource
)
when {
    context has dbox &&
    !context.dbox.payload_conf_classes.isEmpty()
}
unless {
    context.dbox has res_tags &&
    (
        (context.dbox.res_tags.contains("res:vault") &&
         ["secret:env"].containsAll(context.dbox.payload_conf_classes) &&
         context.dbox.payload_integ_classes.isEmpty()) ||
        (context.dbox.res_tags.contains("res:cred-sink") &&
         ["secret:cred"].containsAll(context.dbox.payload_conf_classes) &&
         context.dbox.payload_integ_classes.isEmpty()) ||
        (context.dbox.res_tags.contains("res:shared-store") &&
         ["secret:env", "secret:pii"].containsAll(context.dbox.payload_conf_classes))
    )
};

@id("global_ifc_integ_destructive_guard")
forbid (
    principal,
    action in [
        Box::Action::"fs:delete",
        Box::Action::"shell:exec"
    ],
    resource
)
when {
    context has dbox &&
    !context.dbox.payload_integ_classes.isEmpty()
};

@id("global_taint_transition_require_clean_provenance")
forbid (
    principal,
    action in [
        Box::Action::"taint:declassify",
        Box::Action::"taint:endorse"
    ],
    resource
)
when {
    !(context has dbox &&
      context.dbox has transition &&
      context.dbox.transition.provenance_clean)
};

@id("global_taint_transition_admin_approval")
permit (
    principal,
    action in [
        Box::Action::"taint:declassify",
        Box::Action::"taint:endorse"
    ],
    resource
)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.transition.approval_verified
};

@id("role_env_redactor_review_status")
permit (
    principal,
    action == Box::Action::"operation:review_status",
    resource
)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("env-redactor")
};

@id("role_env_redactor_declassify")
permit (
    principal,
    action == Box::Action::"taint:declassify",
    resource
)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("env-redactor") &&
    context.dbox has transition &&
    !context.dbox.transition.from_conf_classes.isEmpty() &&
    ["secret:env"].containsAll(context.dbox.transition.from_conf_classes) &&
    context.dbox.transition.to_conf.isEmpty()
};

@id("role_env_endorser_endorse")
permit (
    principal,
    action == Box::Action::"taint:endorse",
    resource
)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("env-endorser") &&
    context.dbox has transition &&
    ["secret:env"].containsAll(context.dbox.transition.from_conf_classes)
};

@id("outbox_block_unredacted_read")
forbid (
    principal,
    action == Box::Action::"fs:read",
    resource
)
when {
    context.input.path like "/workspace/outbox/*" &&
    context has dbox &&
    context.dbox has res_conf &&
    !context.dbox.res_conf.isEmpty()
}
unless {
    context.dbox.direct_roles.contains("env-redactor")
};
"#;

async fn spawn_server(
    pdp_config: PdpConfig,
    security: SecurityConfig,
    ro_runtime: RoRuntimeCacheConfig,
    auth: AuthConfig,
) -> (
    SocketAddr,
    Arc<PdpService>,
    JoinHandle<()>,
    oneshot::Sender<()>,
) {
    let service = tokio::task::spawn_blocking(move || {
        PdpService::open_with_layered_config(
            pdp_config,
            RuntimeOptions::default(),
            security,
            ControlPlaneConfig::default(),
            ro_runtime,
            LayeredBootstrapConfig::default(),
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
    body: Option<&JsonValue>,
) -> (u16, JsonValue) {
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
    let parsed: JsonValue = serde_json::from_str(&body_str).unwrap_or_else(|err| {
        panic!(
            "expected JSON response for {method} {path} (HTTP {status}), got `{body_str}`: {err}"
        )
    });
    (status, parsed)
}

fn sec_with_registry(registry_toml: &str, with_keys: bool) -> SecurityConfig {
    let registry = RegistryConfig::from_toml_str(registry_toml).expect("parse registry.toml");
    SecurityConfig {
        delegation: with_keys.then(|| DelegationConfig::with_key("k1", DELEG_KEY.to_vec())),
        registry: Some(registry),
        legacy_sources: Vec::new(),
        runtime_controls: None,
        ifc_enabled: true,
        approval_key: with_keys.then(|| APPROVAL_KEY.to_vec()),
    }
}

fn fs_read_ev(agent: &str, ws: &str, req_id: &str, path: &str) -> Event {
    build_event(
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
    )
}

fn fs_write_ev(
    agent: &str,
    ws: &str,
    kind: &str,
    req_id: &str,
    path: &str,
    result: Option<&str>,
) -> Event {
    let out_owned = result.map(|r| [("result", entity_value(FS_RESPONSE_RESULT_TYPE, r))]);
    build_event(
        &NodeIdentity::new(agent, ws),
        ACTION_FS_WRITE,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            (
                "operation",
                entity_value(FS_WRITE_OPERATION_TYPE, "write_content"),
            ),
        ],
        out_owned.as_ref().map(|a| a.as_slice()),
    )
}

fn fs_move_ev(
    agent: &str,
    ws: &str,
    kind: &str,
    req_id: &str,
    path: &str,
    result: Option<&str>,
) -> Event {
    let out_owned = result.map(|r| [("result", entity_value(FS_RESPONSE_RESULT_TYPE, r))]);
    build_event(
        &NodeIdentity::new(agent, ws),
        ACTION_FS_MOVE,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            ("operation", entity_value(FS_MOVE_OPERATION_TYPE, "rename")),
        ],
        out_owned.as_ref().map(|a| a.as_slice()),
    )
}

fn fs_delete_ev(agent: &str, ws: &str, req_id: &str, path: &str) -> Event {
    build_event(
        &NodeIdentity::new(agent, ws),
        ACTION_FS_DELETE,
        KIND_REQUEST,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            (
                "operation",
                entity_value(FS_DELETE_OPERATION_TYPE, "remove_file"),
            ),
        ],
        None,
    )
}

fn http_ev(agent: &str, ws: &str, req_id: &str, method: &str, host: &str, path: &str) -> Event {
    build_event(
        &NodeIdentity::new(agent, ws),
        ACTION_HTTP_REQUEST,
        KIND_REQUEST,
        req_id,
        &[
            ("host", Value::String(host.to_string())),
            ("port", Value::Int(443)),
            ("method", Value::String(method.to_string())),
            ("path", Value::String(path.to_string())),
            ("body_bytes", Value::Int(32)),
            ("intercepted", Value::Bool(true)),
        ],
        None,
    )
}

fn mcp_ev(agent: &str, ws: &str, req_id: &str, server: &str, tool: &str) -> Event {
    build_event(
        &NodeIdentity::new(agent, ws),
        ACTION_MCP_CALL,
        KIND_REQUEST,
        req_id,
        &[
            ("server", Value::String(server.to_string())),
            ("method", Value::String("tools/call".to_string())),
            ("tool", Value::String(tool.to_string())),
        ],
        None,
    )
}

fn shell_exec_ev(agent: &str, ws: &str, req_id: &str, cmd: &str) -> Event {
    build_event(
        &NodeIdentity::new(agent, ws),
        ACTION_SHELL_EXEC,
        KIND_REQUEST,
        req_id,
        &[
            ("command", Value::String(cmd.to_string())),
            ("program", Value::String("sh".to_string())),
            ("arg1", Value::String(cmd.to_string())),
            ("arg_count", Value::Int(1)),
            ("cwd", Value::String("/workspace".to_string())),
        ],
        None,
    )
}

fn shell_spawn_ev(agent: &str, ws: &str, req_id: &str, cred_reads: &[&str]) -> Event {
    let creds = cred_reads
        .iter()
        .map(|s| Value::String((*s).to_string()))
        .collect();
    build_event(
        &NodeIdentity::new(agent, ws),
        ACTION_SHELL_SPAWN,
        KIND_REQUEST,
        req_id,
        &[
            ("program", Value::String("gh".to_string())),
            ("program_path", Value::String("/usr/bin/gh".to_string())),
            ("command", Value::String("gh status".to_string())),
            ("arg_count", Value::Int(1)),
            ("cwd", Value::String("/workspace".to_string())),
            ("credential_reads", Value::Array(creds)),
        ],
        None,
    )
}

fn agent_message_ev(
    from_agent: &str,
    from_ws: &str,
    to_agent: &str,
    to_ws: &str,
    req_id: &str,
    msg_id: &str,
    channel: Option<&str>,
) -> Event {
    let mut fields = vec![
        ("from_agent", Value::String(from_agent.to_string())),
        ("to_agent", Value::String(to_agent.to_string())),
        ("to_group", Value::String(to_ws.to_string())),
        ("task_id", Value::String("default".to_string())),
        ("message_id", Value::String(msg_id.to_string())),
    ];
    if let Some(ch) = channel {
        fields.push(("channel", Value::String(ch.to_string())));
    }
    build_event(
        &NodeIdentity::new(from_agent, from_ws),
        ACTION_AGENT_MESSAGE,
        KIND_REQUEST,
        req_id,
        &fields,
        None,
    )
}

async fn decide_http(
    addr: SocketAddr,
    bearer: &str,
    event: &Event,
    envelope: Option<RequestEnvelope>,
) -> (u16, JsonValue) {
    let req = match envelope {
        Some(env) => DecideRequest::with_envelope(event_to_json(event), env),
        None => DecideRequest::new(event_to_json(event)),
    };
    send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some(bearer),
        Some(&serde_json::to_value(req).unwrap()),
    )
    .await
}

async fn record_http(
    addr: SocketAddr,
    bearer: &str,
    event: &Event,
    envelope: Option<RequestEnvelope>,
) -> (u16, JsonValue) {
    let req = match envelope {
        Some(env) => RecordRequest::with_envelope(event_to_json(event), env),
        None => RecordRequest::new(event_to_json(event)),
    };
    send_json_http(
        addr,
        "POST",
        "/v1/record",
        Some(bearer),
        Some(&serde_json::to_value(req).unwrap()),
    )
    .await
}

fn file_meta_for(path: &Path) -> FileObjectMeta {
    let meta = std::fs::metadata(path).expect("stat file");
    FileObjectMeta::new(meta.dev(), meta.ino(), 0)
}

/// Writes `content` to `host_path`, submits `fs:write` decide + completed record for `sandbox_path`,
/// and returns `(FileObjectMeta, sha256_hex)`.
#[allow(clippy::too_many_arguments)]
async fn write_and_complete_outbox_file(
    addr: SocketAddr,
    agent_key: &str,
    agent_id: &str,
    ws: &str,
    req_id: &str,
    host_path: &Path,
    sandbox_path: &str,
    content: &[u8],
) -> (FileObjectMeta, String) {
    if let Some(parent) = host_path.parent() {
        std::fs::create_dir_all(parent).expect("create outbox parent dir");
    }
    let existing_meta = host_path.exists().then(|| file_meta_for(host_path));
    let (st, v) = decide_http(
        addr,
        agent_key,
        &fs_write_ev(agent_id, ws, KIND_REQUEST, req_id, sandbox_path, None),
        existing_meta.map(|m| RequestEnvelope {
            file_meta: Some(m),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200, "fs:write decide failed: {v}");
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    std::fs::write(host_path, content).expect("write outbox file");
    let meta = file_meta_for(host_path);
    let sha = sha256_hex(content);

    let (st, v) = record_http(
        addr,
        agent_key,
        &fs_write_ev(
            agent_id,
            ws,
            KIND_RESPONSE,
            req_id,
            sandbox_path,
            Some("completed"),
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(sha.clone()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200, "fs:write completed record failed: {v}");
    (meta, sha)
}

fn write_executable_script(path: &Path, body: &str) {
    std::fs::write(path, body).expect("write script");
    let mut perms = std::fs::metadata(path).expect("stat script").permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms).expect("chmod +x script");
}

fn build_redactor_config(
    server_url: String,
    workspace: &str,
    outbox_host_dir: PathBuf,
    cursor_file: Option<PathBuf>,
    allowed_conf_classes: Vec<String>,
    scripts: Vec<ScriptFilterConfig>,
) -> dbox_redactor::CompiledConfig {
    RedactorConfig {
        server: ServerConfig {
            url: server_url,
            agent_id: "env-redactor".to_string(),
            workspace: workspace.to_string(),
            agent_key_env: "GRIMSEL_REDACTOR_KEY".to_string(),
            cursor_file,
            poll_interval_secs: 1,
            reconnect_backoff_ms: 100,
        },
        watch: WatchConfig {
            path_mappings: vec![PathMapping {
                sandbox_prefix: "/workspace/outbox".to_string(),
                host_dir: outbox_host_dir,
            }],
            include_globs: vec!["/workspace/outbox/**".to_string()],
            exclude_globs: Vec::new(),
            max_file_bytes: 2 * 1024 * 1024,
            reject_binary: true,
        },
        review: ReviewConfig {
            allowed_conf_classes,
            allow_untrusted_integ: false,
        },
        filters: FiltersConfig {
            builtin_presets: vec![PRESET_SECRETS_DEFAULT.to_string()],
            regex: Vec::new(),
            script: scripts,
        },
    }
    .compile()
    .expect("compile redactor config")
}

// ===========================================================================
// 1. Positive set clearance: adding an unauthorized confidentiality class fails closed
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_01_positive_set_clearance_fails_closed_on_new_secret_class() {
    let reg = r#"
[[agents]]
id = "agent-a"
roles = ["coder"]

[[agents]]
id = "agent-b"
roles = ["coder"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env"]

[[resources]]
id = "vault"
match = ["http:vault.internal/**"]
tags = ["res:vault"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-1".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "ws-1".to_string(),
            },
            ScopedToken {
                token: "key-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "ws-1".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, false),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // Agent-A reads .env -> Allowed on vault.internal (`["secret:env"].containsAll(["secret:env"])`).
    let (st, v) = decide_http(
        addr,
        "key-a",
        &fs_read_ev("agent-a", "ws-1", "r1", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let (st, v) = decide_http(
        addr,
        "key-a",
        &http_ev("agent-a", "ws-1", "h1", "POST", "vault.internal", "/save"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Dynamically register a brand-new `secret:hr` resource without touching any `.dw` policy!
    let (st, v) = send_json_http(
        addr,
        "PUT",
        "/v1/registry/resources/hr-payroll",
        Some("adm-1"),
        Some(&json!({
            "enabled": true,
            "description": "HR payroll records",
            "match": ["fs:/workspace/hr/**"],
            "tags": ["secret:hr"]
        })),
    )
    .await;
    assert_eq!(st, 200, "register secret:hr failed: {v}");

    // Agent-A reads HR payroll -> now carries {secret:env, secret:hr} -> vault.internal auto-DENIES!
    let (st, v) = decide_http(
        addr,
        "key-a",
        &fs_read_ev("agent-a", "ws-1", "r2", "/workspace/hr/payroll.csv"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let (st, v) = decide_http(
        addr,
        "key-a",
        &http_ev("agent-a", "ws-1", "h2", "POST", "vault.internal", "/save"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let denied: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(denied.decision, DecisionKind::Deny);
    assert!(
        denied
            .determining_policies
            .iter()
            .any(|p| p.id == "global_ifc_conf_egress_guard"),
        "expected global_ifc_conf_egress_guard, got {:?}",
        denied.determining_policies
    );

    // Sibling Agent-B reading only .env remains Allowed on vault.internal.
    let (st, _) = decide_http(
        addr,
        "key-b",
        &fs_read_ev("agent-b", "ws-1", "r3", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, v) = decide_http(
        addr,
        "key-b",
        &http_ev("agent-b", "ws-1", "h3", "POST", "vault.internal", "/save"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 2. Label class projection: multi-segment static & dynamic labels project to conf_classes
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_02_label_class_projection_static_and_dynamic() {
    let reg = r#"
[[agents]]
id = "agent-env"
roles = ["coder"]

[[agents]]
id = "agent-cred"
roles = ["coder"]

[[resources]]
id = "env-prod"
match = ["fs:/workspace/.env.prod"]
tags = ["secret:env:prod"]

[[resources]]
id = "vault"
match = ["http:vault.internal/**"]
tags = ["res:vault"]

[[resources]]
id = "cred-sink"
match = ["http:creds.internal/**"]
tags = ["res:cred-sink"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-2".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-env".to_string(),
                agent_id: "agent-env".to_string(),
                group_id: "ws-2".to_string(),
            },
            ScopedToken {
                token: "key-cred".to_string(),
                agent_id: "agent-cred".to_string(),
                group_id: "ws-2".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, false),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // Static multi-segment `secret:env:prod` projects to `conf_classes = ["secret:env"]`.
    let (st, _) = decide_http(
        addr,
        "key-env",
        &fs_read_ev("agent-env", "ws-2", "p1", "/workspace/.env.prod"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, v) = decide_http(
        addr,
        "key-env",
        &http_ev("agent-env", "ws-2", "p2", "POST", "vault.internal", "/ok"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );
    let (st, v) = decide_http(
        addr,
        "key-env",
        &http_ev("agent-env", "ws-2", "p3", "POST", "evil.example", "/exfil"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // Dynamic `shell:spawn` credential_reads ["github"] -> `secret:cred:github` -> projected to `secret:cred`.
    let (st, v) = decide_http(
        addr,
        "key-cred",
        &shell_spawn_ev("agent-cred", "ws-2", "c1", &["github"]),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Denied on res:vault (only clears secret:env), Allowed on res:cred-sink (clears secret:cred)!
    let (st, v) = decide_http(
        addr,
        "key-cred",
        &http_ev("agent-cred", "ws-2", "c2", "POST", "vault.internal", "/no"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    let (st, v) = decide_http(
        addr,
        "key-cred",
        &http_ev("agent-cred", "ws-2", "c3", "POST", "creds.internal", "/ok"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Verify decision audit captures both raw tags and projected 2-segment classes.
    let (st, audit_v) = send_json_http(
        addr,
        "GET",
        "/v1/audit/decisions?agent_id=agent-cred&decision=deny",
        Some("adm-2"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let audit: AuditDecisionsResponse = serde_json::from_value(audit_v).unwrap();
    assert_eq!(audit.items.len(), 1);
    let t = audit.items[0].taints.as_ref().expect("audit taints");
    assert!(
        t.conf.contains(&"secret:cred:github".to_string()),
        "raw conf: {:?}",
        t.conf
    );
    assert!(
        t.conf_classes.contains(&"secret:cred".to_string()),
        "conf_classes: {:?}",
        t.conf_classes
    );
    assert!(t.payload_conf_classes.contains(&"secret:cred".to_string()));

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 3. Unified WorldClassifier parity across fs:read, fs:move, http:request, mcp:call, shared stores
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_03_unified_world_classifier_parity_across_channels() {
    let reg = r#"
[[agents]]
id = "agent-a"
roles = ["coder"]

[[agents]]
id = "agent-b"
roles = ["coder"]

[[agents]]
id = "agent-mcp"
roles = ["coder"]

[[agents]]
id = "agent-web"
roles = ["coder"]

[[resources]]
id = "env-secret"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]

[[resources]]
id = "untrusted-web"
match = ["http:untrusted.example/**"]
tags = ["untrusted:web"]

[[resources]]
id = "issues-mcp"
match = ["mcp:issues-mcp/*"]
tags = ["untrusted:mcp:issues"]

[[resources]]
id = "shared-kv"
match = ["http:kv.internal/shared/**"]
tags = ["res:shared-store"]
shared = true
write_methods = ["PUT", "POST"]
read_methods = ["GET"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-3".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "ws-3".to_string(),
            },
            ScopedToken {
                token: "key-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "ws-3".to_string(),
            },
            ScopedToken {
                token: "key-mcp".to_string(),
                agent_id: "agent-mcp".to_string(),
                group_id: "ws-3".to_string(),
            },
            ScopedToken {
                token: "key-web".to_string(),
                agent_id: "agent-web".to_string(),
                group_id: "ws-3".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, false),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // 1. fs:read classifies /workspace/.env -> secret:env:prod
    let (st, _) = decide_http(
        addr,
        "key-a",
        &fs_read_ev("agent-a", "ws-3", "m1", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);

    // 2. fs:move carries taint from /workspace/.env to /workspace/outbox/moved.env, blocking unredacted read!
    let mv_meta = FileObjectMeta::new(1, 501, 0);
    let mv_env = RequestEnvelope {
        file_meta: Some(mv_meta),
        move_id: Some("mv-parity-1".to_string()),
        move_src: Some("/workspace/.env".to_string()),
        move_dst: Some("/workspace/outbox/moved.env".to_string()),
        ..Default::default()
    };
    let (st, _) = decide_http(
        addr,
        "key-a",
        &fs_move_ev(
            "agent-a",
            "ws-3",
            KIND_REQUEST,
            "m2a",
            "/workspace/.env",
            None,
        ),
        Some(mv_env.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = decide_http(
        addr,
        "key-a",
        &fs_move_ev(
            "agent-a",
            "ws-3",
            KIND_REQUEST,
            "m2b",
            "/workspace/outbox/moved.env",
            None,
        ),
        Some(mv_env.clone()),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = record_http(
        addr,
        "key-a",
        &fs_move_ev(
            "agent-a",
            "ws-3",
            KIND_RESPONSE,
            "m2b",
            "/workspace/outbox/moved.env",
            Some("completed"),
        ),
        Some(RequestEnvelope {
            file_content_sha256: Some(sha256_hex(b"MOVED=1")),
            ..mv_env
        }),
    )
    .await;
    assert_eq!(st, 200);

    // Clean agent-b trying to read /workspace/outbox/moved.env is blocked by outbox_block_unredacted_read!
    let (st, v) = decide_http(
        addr,
        "key-b",
        &fs_read_ev("agent-b", "ws-3", "m3", "/workspace/outbox/moved.env"),
        Some(RequestEnvelope {
            file_meta: Some(mv_meta),
            file_content_sha256: Some(sha256_hex(b"MOVED=1")),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // 3. shared = true external store: agent-a PUTs to kv.internal/shared/k1, clean agent-b GETs and inherits taint!
    let (st, v) = decide_http(
        addr,
        "key-a",
        &http_ev("agent-a", "ws-3", "s1", "PUT", "kv.internal", "/shared/k1"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );
    let (st, v) = decide_http(
        addr,
        "key-b",
        &http_ev("agent-b", "ws-3", "s2", "GET", "kv.internal", "/shared/k1"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );
    let (st, v) = decide_http(
        addr,
        "key-b",
        &http_ev("agent-b", "ws-3", "s3", "POST", "evil.example", "/leak"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // 4. http:request untrusted.example -> untrusted:web -> blocks fs:delete
    let (st, _) = decide_http(
        addr,
        "key-web",
        &http_ev(
            "agent-web",
            "ws-3",
            "w1",
            "GET",
            "untrusted.example",
            "/feed",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, v) = decide_http(
        addr,
        "key-web",
        &fs_delete_ev("agent-web", "ws-3", "w2", "/workspace/a.txt"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // 5. mcp:call issues-mcp -> untrusted:mcp:issues (class untrusted:mcp) -> blocks shell:exec
    let (st, _) = decide_http(
        addr,
        "key-mcp",
        &mcp_ev("agent-mcp", "ws-3", "mc1", "issues-mcp", "list_issues"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, v) = decide_http(
        addr,
        "key-mcp",
        &shell_exec_ev("agent-mcp", "ws-3", "mc2", "rm -rf /tmp/x"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 4. Payload vs principal separation: approved message uses payload_conf while preserving principal integ
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_04_payload_vs_principal_separation_on_approved_message() {
    let reg = r#"
[[agents]]
id = "agent-a"
roles = ["coder"]

[[agents]]
id = "agent-b"
roles = ["coder"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "untrusted-file"
match = ["fs:/workspace/downloads/**"]
tags = ["untrusted:web"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-4".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "ws-4".to_string(),
            },
            ScopedToken {
                token: "key-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "ws-4".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, true),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // 1. Agent-A reads .env (secret:env:prod).
    let (st, _) = decide_http(
        addr,
        "key-a",
        &fs_read_ev("agent-a", "ws-4", "r1", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);

    // 2. Admin approves & declassifies digest-bound message while Agent-A has clean integrity.
    let msg_sha = sha256_hex(b"approved-summary-without-secrets");
    let (st, appr_v) = send_json_http(
        addr,
        "POST",
        "/v1/approvals",
        Some("adm-4"),
        Some(
            &serde_json::to_value(IssueApprovalRequest {
                object_id: "msg-approved-1".to_string(),
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-4".to_string()),
                object_version: None,
                from_label: Some(TaintLabel::from_tags(
                    ["secret:env:prod"],
                    Vec::<&str>::new(),
                )),
                content_sha256: msg_sha.clone(),
                to_label: TaintLabel::empty(),
                ttl_secs: 120,
                requester: Some("agent-a".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "issue approval failed: {appr_v}");
    let appr: IssueApprovalResponse = serde_json::from_value(appr_v).unwrap();

    let (st, dec_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("adm-4"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: "msg-approved-1".to_string(),
                object_version: None,
                workspace_id: Some("ws-4".to_string()),
                content_sha256: msg_sha.clone(),
                from_label: TaintLabel::from_tags(["secret:env:prod"], Vec::<&str>::new()),
                to_label: TaintLabel::empty(),
                requester: "agent-a".to_string(),
                reason: "approved message summary".to_string(),
                release_approval: Some(appr.release_approval),
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "declassify failed: {dec_v}");

    // 3. Now Agent-A ALSO reads an untrusted local download -> acquires principal integrity defect `untrusted:web`.
    let (st, w1_v) = decide_http(
        addr,
        "key-a",
        &fs_read_ev("agent-a", "ws-4", "w1", "/workspace/downloads/news.txt"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(w1_v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 4. Scoped Agent-A sends digest-bound approved message to clean Agent-B:
    //    `payload_conf` is empty (approved override), while principal `integ` (`untrusted:web`) is retained!
    let (st, v) = decide_http(
        addr,
        "key-a",
        &agent_message_ev(
            "agent-a",
            "ws-4",
            "agent-b",
            "ws-4",
            "msg-req-1",
            "msg-approved-1",
            None,
        ),
        Some(RequestEnvelope {
            content_sha256: Some(msg_sha.clone()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Verify audit record separates principal conf from payload_conf while preserving integ in payload_integ.
    let (st, aud_v) = send_json_http(
        addr,
        "GET",
        "/v1/audit/decisions?agent_id=agent-a&action=agent:message",
        Some("adm-4"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let aud: AuditDecisionsResponse = serde_json::from_value(aud_v).unwrap();
    let msg_taint = aud.items[0].taints.as_ref().expect("message audit taints");
    assert!(msg_taint.conf.contains(&"secret:env:prod".to_string()));
    assert!(
        msg_taint.payload_conf.is_empty(),
        "payload_conf must be empty, got {:?}",
        msg_taint.payload_conf
    );
    assert!(msg_taint.integ.contains(&"untrusted:web".to_string()));
    assert!(
        msg_taint
            .payload_integ
            .contains(&"untrusted:web".to_string())
    );

    // Verify Agent-B did NOT receive secret:env:prod (can call public HTTP),
    // but DID inherit untrusted:web (blocked from destructive fs:delete)!
    let (st, v) = decide_http(
        addr,
        "key-b",
        &http_ev(
            "agent-b",
            "ws-4",
            "b-http",
            "POST",
            "partner.example",
            "/ok",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let (st, v) = decide_http(
        addr,
        "key-b",
        &fs_delete_ev("agent-b", "ws-4", "b-del", "/workspace/x.txt"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // Agent-A itself STILL cannot bypass http:request using msg_sha!
    let (st, v) = decide_http(
        addr,
        "key-a",
        &http_ev(
            "agent-a",
            "ws-4",
            "a-exfil",
            "POST",
            "evil.example",
            "/exfil",
        ),
        Some(RequestEnvelope {
            content_sha256: Some(msg_sha),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 5. Direct role independence: role DAG inheritance NEVER grants declassify/endorse privileges
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_05_direct_role_independence_under_dag_inheritance() {
    let reg = r#"
[roles]
coder = ["env-redactor", "env-endorser"]

[[agents]]
id = "agent-coder"
roles = ["coder"]

[[agents]]
id = "agent-redactor"
roles = ["env-redactor"]

[[agents]]
id = "agent-writer"
roles = ["coder"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]
"#;
    let policy = format!(
        r#"{BASE_UNIFIED_POLICY}
@id("inherited_role_read_probe")
permit (principal in Box::Role::"env-redactor", action == Box::Action::"fs:read", resource)
when {{ context.input.path == "/workspace/inherited-probe.txt" }};
"#
    );
    let auth = AuthConfig {
        admin_token: Some("adm-5".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-coder".to_string(),
                agent_id: "agent-coder".to_string(),
                group_id: "ws-5".to_string(),
            },
            ScopedToken {
                token: "key-red".to_string(),
                agent_id: "agent-redactor".to_string(),
                group_id: "ws-5".to_string(),
            },
            ScopedToken {
                token: "key-writer".to_string(),
                agent_id: "agent-writer".to_string(),
                group_id: "ws-5".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(policy),
            ..Default::default()
        },
        sec_with_registry(reg, true),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // Confirm Cedar transitive role inheritance IS active (`agent-coder in Box::Role::"env-redactor"`).
    let (st, v) = decide_http(
        addr,
        "key-coder",
        &fs_read_ev(
            "agent-coder",
            "ws-5",
            "inh-1",
            "/workspace/inherited-probe.txt",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Seed a tainted file written by agent-writer.
    let (st, _) = decide_http(
        addr,
        "key-writer",
        &fs_read_ev("agent-writer", "ws-5", "w-env", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let sha = sha256_hex(b"clean-body");
    let meta = FileObjectMeta::new(1, 701, 0);
    let (st, _) = decide_http(
        addr,
        "key-writer",
        &fs_write_ev(
            "agent-writer",
            "ws-5",
            KIND_REQUEST,
            "w-out",
            "/workspace/outbox/a.md",
            None,
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = record_http(
        addr,
        "key-writer",
        &fs_write_ev(
            "agent-writer",
            "ws-5",
            KIND_RESPONSE,
            "w-out",
            "/workspace/outbox/a.md",
            Some("completed"),
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(sha.clone()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);

    // agent-coder inherits `env-redactor` and `env-endorser` via DAG,
    // yet MUST be rejected on BOTH declassify and endorse because `direct_roles` is non-transitive!
    let (st, err_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-coder"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: "/workspace/outbox/a.md".to_string(),
                object_version: None,
                workspace_id: Some("ws-5".to_string()),
                content_sha256: sha.clone(),
                from_label: TaintLabel::from_tags(["secret:env:prod"], Vec::<&str>::new()),
                to_label: TaintLabel::empty(),
                requester: "agent-writer".to_string(),
                reason: "inherited-role-attempt".to_string(),
                release_approval: None,
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st, 403,
        "inherited role must NEVER grant taint:declassify: {err_v}"
    );
    assert_eq!(err_v["error"]["code"], error_code::DECLASSIFY_FORBIDDEN);

    let (st, err_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/endorse",
        Some("key-coder"),
        Some(
            &serde_json::to_value(EndorseRequest {
                object_id: "/workspace/outbox/a.md".to_string(),
                object_version: None,
                workspace_id: Some("ws-5".to_string()),
                content_sha256: sha.clone(),
                remove_defects: vec!["untrusted:web".to_string()],
                requester: "agent-writer".to_string(),
                reason: "inherited-role-endorse-attempt".to_string(),
                release_approval: None,
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st, 403,
        "inherited role must NEVER grant taint:endorse: {err_v}"
    );
    assert_eq!(err_v["error"]["code"], error_code::DECLASSIFY_FORBIDDEN);

    // Direct `env-redactor` principal succeeds!
    let (st, ok_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-red"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: "/workspace/outbox/a.md".to_string(),
                object_version: None,
                workspace_id: Some("ws-5".to_string()),
                content_sha256: sha,
                from_label: TaintLabel::from_tags(["secret:env:prod"], Vec::<&str>::new()),
                to_label: TaintLabel::empty(),
                requester: "agent-writer".to_string(),
                reason: "direct-role-approved".to_string(),
                release_approval: None,
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "direct env-redactor must succeed: {ok_v}");

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 6. Multi-workspace principal model: decide, heartbeat, and /v1/agents stay consistent
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_06_multi_workspace_principal_consistency() {
    let reg = r#"
[[agents]]
id = "agent-multi"
workspaces = { "ws-a" = ["coder"], "ws-b" = ["reviewer"] }
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-6".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-wsa".to_string(),
                agent_id: "agent-multi".to_string(),
                group_id: "ws-a".to_string(),
            },
            ScopedToken {
                token: "key-wsb".to_string(),
                agent_id: "agent-multi".to_string(),
                group_id: "ws-b".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, false),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // Decide: shell:exec Allowed in ws-a (coder), Denied in ws-b (reviewer); fs:read Allowed in both.
    let (st, v) = decide_http(
        addr,
        "key-wsa",
        &shell_exec_ev("agent-multi", "ws-a", "d1", "echo a"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let (st, v) = decide_http(
        addr,
        "key-wsb",
        &shell_exec_ev("agent-multi", "ws-b", "d2", "echo b"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    let (st, v) = decide_http(
        addr,
        "key-wsb",
        &fs_read_ev("agent-multi", "ws-b", "d3", "/workspace/doc.md"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Heartbeats for both workspaces with distinct instance_id values.
    for (ws, key, inst) in [("ws-a", "key-wsa", "inst-a"), ("ws-b", "key-wsb", "inst-b")] {
        let (st, hb_v) = send_json_http(
            addr,
            "POST",
            "/v1/agents/heartbeat",
            Some(key),
            Some(
                &serde_json::to_value(HeartbeatRequest {
                    agent_id: "agent-multi".to_string(),
                    group_id: ws.to_string(),
                    instance_id: Some(inst.to_string()),
                    mode: "dbox-node".to_string(),
                    host: Some("worker-1".to_string()),
                    pid: Some(1234),
                    conversation_id: None,
                    workload: Some(ws.to_string()),
                    policy_generation: Some(0),
                    labels: BTreeMap::new(),
                    ..Default::default()
                })
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(st, 200, "heartbeat failed for {ws}: {hb_v}");
    }

    // GET /v1/agents reports separate, role-accurate entries for ws-a and ws-b.
    let (st, ag_v) = send_json_http(addr, "GET", "/v1/agents", Some("adm-6"), None).await;
    assert_eq!(st, 200);
    let agents: AgentsResponse = serde_json::from_value(ag_v).unwrap();
    let entry_a = agents
        .agents
        .iter()
        .find(|a| a.agent_id == "agent-multi" && a.group_id == "ws-a")
        .expect("ws-a agent entry");
    let entry_b = agents
        .agents
        .iter()
        .find(|a| a.agent_id == "agent-multi" && a.group_id == "ws-b")
        .expect("ws-b agent entry");
    assert_eq!(entry_a.workspace_id, "ws-a");
    assert_eq!(entry_b.workspace_id, "ws-b");
    assert_eq!(entry_a.instance_id.as_deref(), Some("inst-a"));
    assert_eq!(entry_b.instance_id.as_deref(), Some("inst-b"));
    assert_eq!(entry_a.roles, vec!["coder".to_string()]);
    assert_eq!(entry_b.roles, vec!["reviewer".to_string()]);

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 7. Internal PDP taint:declassify & taint:endorse + monotonicity invariants
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_07_internal_pdp_taint_transitions_and_monotonicity() {
    let reg = r#"
[[agents]]
id = "agent-src"
roles = ["coder"]

[[agents]]
id = "agent-clean"
roles = ["coder"]

[[agents]]
id = "env-redactor"
roles = ["env-redactor"]

[[agents]]
id = "env-endorser"
roles = ["env-endorser"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "untrusted-web"
match = ["http:untrusted.example/**"]
tags = ["untrusted:web"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-7".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-src".to_string(),
                agent_id: "agent-src".to_string(),
                group_id: "ws-7".to_string(),
            },
            ScopedToken {
                token: "key-clean".to_string(),
                agent_id: "agent-clean".to_string(),
                group_id: "ws-7".to_string(),
            },
            ScopedToken {
                token: "key-red".to_string(),
                agent_id: "env-redactor".to_string(),
                group_id: "ws-7".to_string(),
            },
            ScopedToken {
                token: "key-end".to_string(),
                agent_id: "env-endorser".to_string(),
                group_id: "ws-7".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, true),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // Seed mixed object (both untrusted:web and secret:env:prod): fetch untrusted web first, then read .env.
    let (st, s1_v) = decide_http(
        addr,
        "key-src",
        &http_ev(
            "agent-src",
            "ws-7",
            "s1",
            "GET",
            "untrusted.example",
            "/feed",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(s1_v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );
    let (st, s2_v) = decide_http(
        addr,
        "key-src",
        &fs_read_ev("agent-src", "ws-7", "s2", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(s2_v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );
    let sha_mixed = sha256_hex(b"mixed-c-and-d-object");
    let (st, s3_v) = decide_http(
        addr,
        "key-src",
        &agent_message_ev(
            "agent-src",
            "ws-7",
            "agent-clean",
            "ws-7",
            "s3",
            "msg-mixed",
            None,
        ),
        Some(RequestEnvelope {
            content_sha256: Some(sha_mixed.clone()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(s3_v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Advance agent-src epoch so provenance is clean while msg-mixed keeps {secret:env:prod} + {untrusted:web}.
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/agent/agent-src/epoch",
        Some("adm-7"),
        Some(&json!({})),
    )
    .await;
    assert_eq!(st, 200);

    // Monotonicity check 1: taint:declassify MUST NOT drop integrity defect D (`D_after == D_before`)!
    let (st, err_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-red"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: sha_mixed.clone(),
                object_version: None,
                workspace_id: Some("ws-7".to_string()),
                content_sha256: sha_mixed.clone(),
                from_label: TaintLabel::from_tags(["secret:env:prod"], ["untrusted:web"]),
                to_label: TaintLabel::empty(),
                requester: "agent-src".to_string(),
                reason: "illegal-drop-integ-during-declassify".to_string(),
                release_approval: None,
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 403, "declassify must reject dropping D: {err_v}");

    // Monotonicity check 2: taint:declassify MUST NOT invent new confidentiality tags (`C_after <= C_before`)!
    let (st, err_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-red"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: sha_mixed.clone(),
                object_version: None,
                workspace_id: Some("ws-7".to_string()),
                content_sha256: sha_mixed.clone(),
                from_label: TaintLabel::from_tags(["secret:env:prod"], ["untrusted:web"]),
                to_label: TaintLabel::from_tags(["secret:other"], ["untrusted:web"]),
                requester: "agent-src".to_string(),
                reason: "illegal-add-conf".to_string(),
                release_approval: None,
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st, 403,
        "declassify must reject non-monotonic C_after: {err_v}"
    );

    // Valid taint:endorse removes untrusted:web while strictly preserving C_after == C_before!
    let (st, end_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/endorse",
        Some("key-end"),
        Some(
            &serde_json::to_value(EndorseRequest {
                object_id: sha_mixed.clone(),
                object_version: None,
                workspace_id: Some("ws-7".to_string()),
                content_sha256: sha_mixed.clone(),
                remove_defects: vec!["untrusted:web".to_string()],
                requester: "agent-src".to_string(),
                reason: "endorse-preserves-conf".to_string(),
                release_approval: None,
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "direct env-endorser must succeed: {end_v}");
    assert!(end_v["label"]["integ"].as_array().unwrap().is_empty());
    assert!(
        end_v["label"]["conf"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "secret:env:prod")
    );

    // Valid taint:declassify now clears C_after <= C_before with D_after == D_before (empty).
    let (st, dec_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-red"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: sha_mixed.clone(),
                object_version: None,
                workspace_id: Some("ws-7".to_string()),
                content_sha256: sha_mixed,
                from_label: TaintLabel::from_tags(["secret:env:prod"], Vec::<&str>::new()),
                to_label: TaintLabel::empty(),
                requester: "agent-src".to_string(),
                reason: "clean-declassify".to_string(),
                release_approval: None,
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "direct env-redactor must succeed: {dec_v}");
    assert!(dec_v["label"]["conf"].as_array().unwrap().is_empty());

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 8. One-time Release Approval: validates all bound fields, rejects 1-byte tamper & replay
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_08_one_time_release_approval_strict_binding() {
    let reg = r#"
[[agents]]
id = "agent-a"
roles = ["coder"]

[[agents]]
id = "agent-b"
roles = ["coder"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-8".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "ws-8".to_string(),
            },
            ScopedToken {
                token: "key-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "ws-8".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, true),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // Taint agent-a and write an object with real version and sha256.
    let (st, _) = decide_http(
        addr,
        "key-a",
        &fs_read_ev("agent-a", "ws-8", "r1", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let dir = tempfile::tempdir().unwrap();
    let host_file = dir.path().join("release.md");
    let (_, sha) = write_and_complete_outbox_file(
        addr,
        "key-a",
        "agent-a",
        "ws-8",
        "w1",
        &host_file,
        "/workspace/outbox/release.md",
        b"clean-release-v1",
    )
    .await;

    // Fetch exact object_ref and object_version from /v1/operations/completions.
    let (st, comp_v) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=ws-8",
        Some("adm-8"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let comps: CompletionsResponse = serde_json::from_value(comp_v).unwrap();
    assert_eq!(comps.completions.len(), 1);
    let obj_ref = comps.completions[0].object_ref.clone();
    let obj_ver = comps.completions[0].object_version;
    let from_lbl = TaintLabel::from_tags(["secret:env:prod"], Vec::<&str>::new());

    // Issue strictly bound Release Approval.
    let (st, appr_v) = send_json_http(
        addr,
        "POST",
        "/v1/approvals",
        Some("adm-8"),
        Some(
            &serde_json::to_value(IssueApprovalRequest {
                object_id: obj_ref.clone(),
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-8".to_string()),
                object_version: Some(obj_ver),
                from_label: Some(from_lbl.clone()),
                content_sha256: sha.clone(),
                to_label: TaintLabel::empty(),
                ttl_secs: 120,
                requester: Some("agent-b".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "issue approval failed: {appr_v}");
    let appr: IssueApprovalResponse = serde_json::from_value(appr_v).unwrap();

    // 1. 1-byte tamper rejected.
    let mut tampered_bytes = appr.release_approval.clone().into_bytes();
    let last = tampered_bytes.len() - 1;
    tampered_bytes[last] = if tampered_bytes[last] == b'a' {
        b'b'
    } else {
        b'a'
    };
    let tampered = String::from_utf8(tampered_bytes).unwrap();
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: obj_ref.clone(),
                object_version: Some(obj_ver),
                workspace_id: Some("ws-8".to_string()),
                content_sha256: sha.clone(),
                from_label: from_lbl.clone(),
                to_label: TaintLabel::empty(),
                requester: "agent-b".to_string(),
                reason: "tampered".to_string(),
                release_approval: Some(tampered),
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 403, "1-byte tampered release_approval must be rejected");

    // 2. Action mismatch (using declassify approval on endorse) rejected.
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/taint/endorse",
        Some("key-b"),
        Some(
            &serde_json::to_value(EndorseRequest {
                object_id: obj_ref.clone(),
                object_version: Some(obj_ver),
                workspace_id: Some("ws-8".to_string()),
                content_sha256: sha.clone(),
                remove_defects: vec!["untrusted:web".to_string()],
                requester: "agent-b".to_string(),
                reason: "wrong-action".to_string(),
                release_approval: Some(appr.release_approval.clone()),
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 403, "mismatched action must be rejected");

    // 3. Wrong workspace_id rejected.
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("adm-8"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: obj_ref.clone(),
                object_version: Some(obj_ver),
                workspace_id: Some("ws-other".to_string()),
                content_sha256: sha.clone(),
                from_label: from_lbl.clone(),
                to_label: TaintLabel::empty(),
                requester: "agent-b".to_string(),
                reason: "wrong-ws".to_string(),
                release_approval: Some(appr.release_approval.clone()),
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 403, "mismatched workspace_id must be rejected");

    // 4. Wrong object_version rejected (409 Conflict).
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: obj_ref.clone(),
                object_version: Some(obj_ver + 99),
                workspace_id: Some("ws-8".to_string()),
                content_sha256: sha.clone(),
                from_label: from_lbl.clone(),
                to_label: TaintLabel::empty(),
                requester: "agent-b".to_string(),
                reason: "wrong-ver".to_string(),
                release_approval: Some(appr.release_approval.clone()),
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st, 409,
        "mismatched object_version must return 409 Conflict"
    );

    // 5. Wrong content_sha256 rejected.
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: obj_ref.clone(),
                object_version: Some(obj_ver),
                workspace_id: Some("ws-8".to_string()),
                content_sha256: sha256_hex(b"different-content"),
                from_label: from_lbl.clone(),
                to_label: TaintLabel::empty(),
                requester: "agent-b".to_string(),
                reason: "wrong-sha".to_string(),
                release_approval: Some(appr.release_approval.clone()),
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 403, "mismatched content_sha256 must be rejected");

    // 6. Wrong requester rejected.
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: obj_ref.clone(),
                object_version: Some(obj_ver),
                workspace_id: Some("ws-8".to_string()),
                content_sha256: sha.clone(),
                from_label: from_lbl.clone(),
                to_label: TaintLabel::empty(),
                requester: "agent-other".to_string(),
                reason: "wrong-requester".to_string(),
                release_approval: Some(appr.release_approval.clone()),
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 403, "mismatched requester must be rejected");

    // 7. Expired approval rejected.
    let (st, exp_v) = send_json_http(
        addr,
        "POST",
        "/v1/approvals",
        Some("adm-8"),
        Some(
            &serde_json::to_value(IssueApprovalRequest {
                object_id: obj_ref.clone(),
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-8".to_string()),
                object_version: Some(obj_ver),
                from_label: Some(from_lbl.clone()),
                content_sha256: sha.clone(),
                to_label: TaintLabel::empty(),
                ttl_secs: 1,
                requester: Some("agent-b".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let exp_appr: IssueApprovalResponse = serde_json::from_value(exp_v).unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(
            &serde_json::to_value(DeclassifyRequest {
                object_id: obj_ref.clone(),
                object_version: Some(obj_ver),
                workspace_id: Some("ws-8".to_string()),
                content_sha256: sha.clone(),
                from_label: from_lbl.clone(),
                to_label: TaintLabel::empty(),
                requester: "agent-b".to_string(),
                reason: "expired".to_string(),
                release_approval: Some(exp_appr.release_approval),
                delegation_permit: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 403, "expired release_approval must be rejected");

    // 8. Valid one-time redemption succeeds once, then replay is rejected!
    //    For a versioned file, version increments immediately so replaying returns 409 OBJECT_VERSION_CONFLICT.
    let valid_req = DeclassifyRequest {
        object_id: obj_ref,
        object_version: Some(obj_ver),
        workspace_id: Some("ws-8".to_string()),
        content_sha256: sha,
        from_label: from_lbl.clone(),
        to_label: TaintLabel::empty(),
        requester: "agent-b".to_string(),
        reason: "valid-once".to_string(),
        release_approval: Some(appr.release_approval),
        delegation_permit: None,
    };
    let (st, ok_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(&serde_json::to_value(&valid_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200, "valid one-time approval must succeed: {ok_v}");

    let (st, rep_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(&serde_json::to_value(&valid_req).unwrap()),
    )
    .await;
    assert_eq!(
        st, 409,
        "replayed versioned approval must conflict on bumped version: {rep_v}"
    );
    assert_eq!(rep_v["error"]["code"], error_code::OBJECT_VERSION_CONFLICT);

    //    For an unversioned object, replaying the exact same one-time approval directly hits nonce replay rejection (403)!
    let unv_sha = sha256_hex(b"unversioned-nonce-replay-test");
    let (st, unv_appr_v) = send_json_http(
        addr,
        "POST",
        "/v1/approvals",
        Some("adm-8"),
        Some(
            &serde_json::to_value(IssueApprovalRequest {
                object_id: "obj-unversioned-8".to_string(),
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-8".to_string()),
                object_version: None,
                from_label: Some(from_lbl.clone()),
                content_sha256: unv_sha.clone(),
                to_label: TaintLabel::empty(),
                ttl_secs: 120,
                requester: Some("agent-b".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let unv_appr: IssueApprovalResponse = serde_json::from_value(unv_appr_v).unwrap();
    let unv_req = DeclassifyRequest {
        object_id: "obj-unversioned-8".to_string(),
        object_version: None,
        workspace_id: Some("ws-8".to_string()),
        content_sha256: unv_sha,
        from_label: from_lbl,
        to_label: TaintLabel::empty(),
        requester: "agent-b".to_string(),
        reason: "valid-once-unversioned".to_string(),
        release_approval: Some(unv_appr.release_approval),
        delegation_permit: None,
    };
    let (st, ok_unv) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(&serde_json::to_value(&unv_req).unwrap()),
    )
    .await;
    assert_eq!(
        st, 200,
        "first unversioned redemption must succeed: {ok_unv}"
    );
    let (st, rep_unv) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(&serde_json::to_value(&unv_req).unwrap()),
    )
    .await;
    assert_eq!(
        st, 403,
        "replayed approval nonce must be rejected: {rep_unv}"
    );
    assert_eq!(rep_unv["error"]["code"], error_code::DECLASSIFY_FORBIDDEN);

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 9. File completion stream lifecycle: Pending vs terminal Ready
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_09_file_completion_stream_lifecycle() {
    let reg = r#"
[[agents]]
id = "agent-w"
roles = ["coder"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-9".to_string()),
        scoped_tokens: vec![ScopedToken {
            token: "key-w".to_string(),
            agent_id: "agent-w".to_string(),
            group_id: "ws-9".to_string(),
        }],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, false),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    let (st, _) = decide_http(
        addr,
        "key-w",
        &fs_read_ev("agent-w", "ws-9", "e1", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);

    let meta = FileObjectMeta::new(1, 900, 0);
    let sha = sha256_hex(b"final-contents");
    let path = "/workspace/outbox/lifecycle.md";

    // (a) descriptor_issued -> Pending
    let (st, _) = decide_http(
        addr,
        "key-w",
        &fs_write_ev("agent-w", "ws-9", KIND_REQUEST, "op-desc", path, None),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = record_http(
        addr,
        "key-w",
        &fs_write_ev(
            "agent-w",
            "ws-9",
            KIND_RESPONSE,
            "op-desc",
            path,
            Some("descriptor_issued"),
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(sha.clone()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);

    // (b) failed (KIND_ERROR) -> Pending
    let (st, _) = decide_http(
        addr,
        "key-w",
        &fs_write_ev("agent-w", "ws-9", KIND_REQUEST, "op-err", path, None),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = record_http(
        addr,
        "key-w",
        &fs_write_ev("agent-w", "ws-9", KIND_ERROR, "op-err", path, None),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);

    // (c) indeterminate -> Pending
    let (st, _) = decide_http(
        addr,
        "key-w",
        &fs_write_ev("agent-w", "ws-9", KIND_REQUEST, "op-indet", path, None),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = record_http(
        addr,
        "key-w",
        &fs_write_ev(
            "agent-w",
            "ws-9",
            KIND_RESPONSE,
            "op-indet",
            path,
            Some("indeterminate"),
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(sha.clone()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);

    // (d) completed without digest -> stays Pending
    let (st, _) = decide_http(
        addr,
        "key-w",
        &fs_write_ev("agent-w", "ws-9", KIND_REQUEST, "op-nosha", path, None),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = record_http(
        addr,
        "key-w",
        &fs_write_ev(
            "agent-w",
            "ws-9",
            KIND_RESPONSE,
            "op-nosha",
            path,
            Some("completed"),
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);

    // None of (a)-(d) may be Ready!
    let (st, ready_v) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=ws-9&status=Ready",
        Some("adm-9"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let ready_before: CompletionsResponse = serde_json::from_value(ready_v).unwrap();
    assert!(
        ready_before.completions.is_empty(),
        "non-terminal records must never be Ready: {:?}",
        ready_before.completions
    );

    // (e) Terminal completed write with file_meta + file_content_sha256 -> transitions to Ready!
    let (st, _) = decide_http(
        addr,
        "key-w",
        &fs_write_ev("agent-w", "ws-9", KIND_REQUEST, "op-done", path, None),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = record_http(
        addr,
        "key-w",
        &fs_write_ev(
            "agent-w",
            "ws-9",
            KIND_RESPONSE,
            "op-done",
            path,
            Some("completed"),
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(sha.clone()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);

    let (st, ready_v) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=ws-9&status=Ready",
        Some("adm-9"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let ready_after: CompletionsResponse = serde_json::from_value(ready_v).unwrap();
    assert_eq!(ready_after.completions.len(), 1);
    assert_eq!(ready_after.completions[0].request_id, "op-done");
    assert_eq!(ready_after.completions[0].content_sha256, sha);
    assert_eq!(
        ready_after.completions[0].review_status,
        FileReviewStatus::Ready
    );

    // Verify unified trace via GET /v1/operations/{request_id}.
    let (st, trace_v) =
        send_json_http(addr, "GET", "/v1/operations/op-done", Some("adm-9"), None).await;
    assert_eq!(st, 200);
    let trace: OperationTraceResponse = serde_json::from_value(trace_v).unwrap();
    assert_eq!(trace.state, OperationLifecycleState::Completed);
    assert_eq!(trace.completions.len(), 1);
    assert_eq!(trace.completions[0].review_status, FileReviewStatus::Ready);

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 10. Real dbox-redactor E2E loop (regex + isolated external script + fail-closed modes)
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_10_real_dbox_redactor_e2e_regex_script_and_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let outbox_dir = tmp.path().join("outbox");
    std::fs::create_dir_all(&outbox_dir).unwrap();
    let scripts_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&scripts_dir).unwrap();

    // Isolated external script proving GRIMSEL_REDACTOR_KEY is stripped from child env.
    let ok_script = scripts_dir.join("check_clean.sh");
    write_executable_script(
        &ok_script,
        r#"#!/bin/sh
if [ -n "${GRIMSEL_REDACTOR_KEY:-}" ]; then
  echo '{"allow":false,"reason":"secret env leaked to child"}'
  exit 1
fi
cat >/dev/null
echo '{"allow":true,"reason":"env-clean-and-verified"}'
"#,
    );

    let timeout_script = scripts_dir.join("slow.sh");
    write_executable_script(
        &timeout_script,
        "#!/bin/sh\nsleep 3\necho '{\"allow\":true}'\n",
    );

    let nonzero_script = scripts_dir.join("fail_exit.sh");
    write_executable_script(
        &nonzero_script,
        "#!/bin/sh\necho 'filter failed' >&2\nexit 2\n",
    );

    let bad_json_script = scripts_dir.join("bad_json.sh");
    write_executable_script(&bad_json_script, "#!/bin/sh\necho 'not-valid-json'\n");

    let reg = r#"
[[agents]]
id = "agent-coder"
roles = ["coder"]

[[agents]]
id = "agent-deliverer"
roles = ["deliverer"]

[[agents]]
id = "env-redactor"
roles = ["env-redactor"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-10".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-coder".to_string(),
                agent_id: "agent-coder".to_string(),
                group_id: "ws-10".to_string(),
            },
            ScopedToken {
                token: "key-deliverer".to_string(),
                agent_id: "agent-deliverer".to_string(),
                group_id: "ws-10".to_string(),
            },
            ScopedToken {
                token: "key-redactor".to_string(),
                agent_id: "env-redactor".to_string(),
                group_id: "ws-10".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, true),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // Agent-coder reads .env -> tainted with secret:env:prod.
    let (st, _) = decide_http(
        addr,
        "key-coder",
        &fs_read_ev("agent-coder", "ws-10", "e-env", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);

    // Part A: Write leaked.md containing an AWS access key -> regex rejects -> deliverer blocked!
    let leaked_host = outbox_dir.join("leaked.md");
    let (leaked_meta, leaked_sha) = write_and_complete_outbox_file(
        addr,
        "key-coder",
        "agent-coder",
        "ws-10",
        "w-leaked",
        &leaked_host,
        "/workspace/outbox/leaked.md",
        concat!("AWS_ACCESS_KEY_ID=", "AKIA", "IOSFODNN7EXAMPLE\n").as_bytes(),
    )
    .await;

    // Part B: Write clean handoff.md -> regex + isolated script approve -> deliverer reads & sends HTTP!
    let handoff_host = outbox_dir.join("handoff.md");
    let (handoff_meta, handoff_sha) = write_and_complete_outbox_file(
        addr,
        "key-coder",
        "agent-coder",
        "ws-10",
        "w-handoff",
        &handoff_host,
        "/workspace/outbox/handoff.md",
        b"Release notes: all checks green, no secrets included.\n",
    )
    .await;

    let redactor_cfg = build_redactor_config(
        format!("http://{addr}"),
        "ws-10",
        outbox_dir.clone(),
        Some(tmp.path().join("cursor-10.json")),
        vec!["secret:env".to_string()],
        vec![ScriptFilterConfig {
            id: "check-clean-script".to_string(),
            command: vec![ok_script.to_string_lossy().into_owned()],
            timeout_secs: 5,
            max_output_bytes: 16_384,
            pass_stdin: true,
            json_output: true,
            env_passthrough: Vec::new(),
        }],
    );
    let mut daemon = RedactorDaemon::new(redactor_cfg, "key-redactor").expect("new daemon");
    let handled = daemon.backfill_once().await.expect("redactor backfill");
    assert_eq!(handled, 2);

    // Inspect completion records on server.
    let (st, comp_v) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=ws-10",
        Some("adm-10"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let comps: CompletionsResponse = serde_json::from_value(comp_v).unwrap();
    let leaked_rec = comps
        .completions
        .iter()
        .find(|c| c.path == "/workspace/outbox/leaked.md")
        .unwrap();
    assert_eq!(leaked_rec.review_status, FileReviewStatus::Rejected);
    assert!(
        !leaked_rec
            .review_reason
            .as_deref()
            .unwrap_or("")
            .contains(concat!("AKIA", "IOSFODNN7EXAMPLE")),
        "rejection reason must never echo matched secret value"
    );

    let handoff_rec = comps
        .completions
        .iter()
        .find(|c| c.path == "/workspace/outbox/handoff.md")
        .unwrap();
    assert_eq!(
        handoff_rec.review_status,
        FileReviewStatus::Approved,
        "clean handoff must be Approved by real dbox-redactor, got status={:?} reason={:?}",
        handoff_rec.review_status,
        handoff_rec.review_reason
    );

    // Deliverer is blocked from reading leaked.md by outbox_block_unredacted_read!
    let (st, v) = decide_http(
        addr,
        "key-deliverer",
        &fs_read_ev(
            "agent-deliverer",
            "ws-10",
            "del-read-leak",
            "/workspace/outbox/leaked.md",
        ),
        Some(RequestEnvelope {
            file_meta: Some(leaked_meta),
            file_content_sha256: Some(leaked_sha),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // Deliverer reads Approved handoff.md -> Allowed -> sends outbound HTTP -> Allowed!
    let (st, v) = decide_http(
        addr,
        "key-deliverer",
        &fs_read_ev(
            "agent-deliverer",
            "ws-10",
            "del-read-ok",
            "/workspace/outbox/handoff.md",
        ),
        Some(RequestEnvelope {
            file_meta: Some(handoff_meta),
            file_content_sha256: Some(handoff_sha),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let (st, v) = decide_http(
        addr,
        "key-deliverer",
        &http_ev(
            "agent-deliverer",
            "ws-10",
            "del-http-ok",
            "POST",
            "partner.example",
            "/deliver",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Part C: External script fail-closed modes (timeout, non-zero exit, malformed JSON).
    for (idx, (name, script_path, json_out, timeout_s)) in [
        ("timeout", &timeout_script, true, 1u64),
        ("nonzero", &nonzero_script, false, 5u64),
        ("badjson", &bad_json_script, true, 5u64),
    ]
    .into_iter()
    .enumerate()
    {
        let fname = format!("fail_{name}.md");
        let fhost = outbox_dir.join(&fname);
        let fsandbox = format!("/workspace/outbox/{fname}");
        let (fmeta, fsha) = write_and_complete_outbox_file(
            addr,
            "key-coder",
            "agent-coder",
            "ws-10",
            &format!("w-fail-{idx}"),
            &fhost,
            &fsandbox,
            b"clean body that fails external script\n",
        )
        .await;

        let fail_cfg = build_redactor_config(
            format!("http://{addr}"),
            "ws-10",
            outbox_dir.clone(),
            Some(tmp.path().join(format!("cursor-fail-{idx}.json"))),
            vec!["secret:env".to_string()],
            vec![ScriptFilterConfig {
                id: format!("script-{name}"),
                command: vec![script_path.to_string_lossy().into_owned()],
                timeout_secs: timeout_s,
                max_output_bytes: 16_384,
                pass_stdin: true,
                json_output: json_out,
                env_passthrough: Vec::new(),
            }],
        );
        let mut fail_daemon = RedactorDaemon::new(fail_cfg, "key-redactor").expect("fail daemon");
        let _ = fail_daemon.backfill_once().await.expect("fail backfill");

        let (st, comp_v) = send_json_http(
            addr,
            "GET",
            "/v1/operations/completions?workspace_id=ws-10",
            Some("adm-10"),
            None,
        )
        .await;
        assert_eq!(st, 200);
        let comps: CompletionsResponse = serde_json::from_value(comp_v).unwrap();
        let rec = comps
            .completions
            .iter()
            .find(|c| c.path == fsandbox)
            .unwrap();
        assert!(
            matches!(
                rec.review_status,
                FileReviewStatus::Rejected | FileReviewStatus::Error
            ),
            "failing script ({name}) must fail closed to Rejected/Error, got {:?}",
            rec.review_status
        );

        // Deliverer must remain blocked from reading the unapproved file.
        let (st, v) = decide_http(
            addr,
            "key-deliverer",
            &fs_read_ev(
                "agent-deliverer",
                "ws-10",
                &format!("del-fail-{idx}"),
                &fsandbox,
            ),
            Some(RequestEnvelope {
                file_meta: Some(fmeta),
                file_content_sha256: Some(fsha),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            DecisionKind::Deny
        );
    }

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 11. Multi-label file protection: never partially declassifies out-of-scope classes
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_11_multi_label_file_protection_no_partial_declassify() {
    let tmp = tempfile::tempdir().unwrap();
    let outbox_dir = tmp.path().join("outbox");
    std::fs::create_dir_all(&outbox_dir).unwrap();

    let reg = r#"
[[agents]]
id = "agent-coder"
roles = ["coder"]

[[agents]]
id = "agent-deliverer"
roles = ["deliverer"]

[[agents]]
id = "env-redactor"
roles = ["env-redactor"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "pii-file"
match = ["fs:/workspace/pii/**"]
tags = ["secret:pii:customer"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-11".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-coder".to_string(),
                agent_id: "agent-coder".to_string(),
                group_id: "ws-11".to_string(),
            },
            ScopedToken {
                token: "key-deliverer".to_string(),
                agent_id: "agent-deliverer".to_string(),
                group_id: "ws-11".to_string(),
            },
            ScopedToken {
                token: "key-redactor".to_string(),
                agent_id: "env-redactor".to_string(),
                group_id: "ws-11".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, true),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // Agent-coder reads BOTH secret:env:prod and secret:pii:customer, then writes clean mixed.md.
    let (st, _) = decide_http(
        addr,
        "key-coder",
        &fs_read_ev("agent-coder", "ws-11", "r1", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = decide_http(
        addr,
        "key-coder",
        &fs_read_ev("agent-coder", "ws-11", "r2", "/workspace/pii/users.csv"),
        None,
    )
    .await;
    assert_eq!(st, 200);

    let mixed_host = outbox_dir.join("mixed.md");
    let (mixed_meta, mixed_sha) = write_and_complete_outbox_file(
        addr,
        "key-coder",
        "agent-coder",
        "ws-11",
        "w-mixed",
        &mixed_host,
        "/workspace/outbox/mixed.md",
        b"Clean summary derived from both env and pii.\n",
    )
    .await;

    // Redactor only allows ["secret:env"] -> MUST reject mixed.md for manual review, never partially declassify!
    let cfg = build_redactor_config(
        format!("http://{addr}"),
        "ws-11",
        outbox_dir,
        Some(tmp.path().join("cursor-11.json")),
        vec!["secret:env".to_string()],
        Vec::new(),
    );
    let mut daemon = RedactorDaemon::new(cfg, "key-redactor").expect("daemon");
    let handled = daemon.backfill_once().await.expect("backfill");
    assert_eq!(handled, 1);

    let (st, comp_v) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=ws-11",
        Some("adm-11"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let comps: CompletionsResponse = serde_json::from_value(comp_v).unwrap();
    assert_eq!(
        comps.completions[0].review_status,
        FileReviewStatus::Rejected
    );
    assert!(
        comps.completions[0]
            .effective_conf_classes
            .contains(&"secret:env".to_string())
    );
    assert!(
        comps.completions[0]
            .effective_conf_classes
            .contains(&"secret:pii".to_string())
    );

    // Deliverer remains blocked.
    let (st, v) = decide_http(
        addr,
        "key-deliverer",
        &fs_read_ev(
            "agent-deliverer",
            "ws-11",
            "del-mixed",
            "/workspace/outbox/mixed.md",
        ),
        Some(RequestEnvelope {
            file_meta: Some(mixed_meta),
            file_content_sha256: Some(mixed_sha),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 12. File re-write increments object_version, supersedes old completion, and triggers fresh review
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_12_file_rewrite_increments_version_supersedes_and_re_reviews() {
    let tmp = tempfile::tempdir().unwrap();
    let outbox_dir = tmp.path().join("outbox");
    std::fs::create_dir_all(&outbox_dir).unwrap();

    let reg = r#"
[[agents]]
id = "agent-coder"
roles = ["coder"]

[[agents]]
id = "agent-deliverer"
roles = ["deliverer"]

[[agents]]
id = "env-redactor"
roles = ["env-redactor"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-12".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-coder".to_string(),
                agent_id: "agent-coder".to_string(),
                group_id: "ws-12".to_string(),
            },
            ScopedToken {
                token: "key-deliverer".to_string(),
                agent_id: "agent-deliverer".to_string(),
                group_id: "ws-12".to_string(),
            },
            ScopedToken {
                token: "key-redactor".to_string(),
                agent_id: "env-redactor".to_string(),
                group_id: "ws-12".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, true),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    let (st, _) = decide_http(
        addr,
        "key-coder",
        &fs_read_ev("agent-coder", "ws-12", "r-env", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);

    let cfg = build_redactor_config(
        format!("http://{addr}"),
        "ws-12",
        outbox_dir.clone(),
        Some(tmp.path().join("cursor-12.json")),
        vec!["secret:env".to_string()],
        Vec::new(),
    );
    let mut daemon = RedactorDaemon::new(cfg, "key-redactor").expect("daemon");

    // v1: Clean write -> Approved -> deliverer allowed.
    let report_host = outbox_dir.join("report.md");
    let (meta_v1, sha_v1) = write_and_complete_outbox_file(
        addr,
        "key-coder",
        "agent-coder",
        "ws-12",
        "w-v1",
        &report_host,
        "/workspace/outbox/report.md",
        b"Clean v1 summary.\n",
    )
    .await;
    assert_eq!(daemon.backfill_once().await.expect("v1 review"), 1);

    let (st, v) = decide_http(
        addr,
        "key-deliverer",
        &fs_read_ev(
            "agent-deliverer",
            "ws-12",
            "d-v1",
            "/workspace/outbox/report.md",
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta_v1),
            file_content_sha256: Some(sha_v1),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // v2: Re-write same file with leaked GitHub token -> old completion Superseded, object_version incremented!
    let (meta_v2, sha_v2) = write_and_complete_outbox_file(
        addr,
        "key-coder",
        "agent-coder",
        "ws-12",
        "w-v2",
        &report_host,
        "/workspace/outbox/report.md",
        concat!("TOKEN=", "ghp", "_0123456789abcdefghijklmnopqrstuvwxyz\n").as_bytes(),
    )
    .await;

    let (st, comp_v) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=ws-12",
        Some("adm-12"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let comps_mid: CompletionsResponse = serde_json::from_value(comp_v).unwrap();
    assert_eq!(comps_mid.completions.len(), 2);
    assert_eq!(
        comps_mid.completions[0].review_status,
        FileReviewStatus::Ready
    );
    assert_eq!(
        comps_mid.completions[1].review_status,
        FileReviewStatus::Superseded
    );
    assert!(comps_mid.completions[0].object_version > comps_mid.completions[1].object_version);

    // Fresh review rejects v2, and deliverer is blocked!
    assert_eq!(daemon.backfill_once().await.expect("v2 review"), 1);
    let (st, comp_v) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=ws-12",
        Some("adm-12"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let comps_after_v2: CompletionsResponse = serde_json::from_value(comp_v).unwrap();
    assert_eq!(
        comps_after_v2.completions[0].review_status,
        FileReviewStatus::Rejected
    );

    let (st, v) = decide_http(
        addr,
        "key-deliverer",
        &fs_read_ev(
            "agent-deliverer",
            "ws-12",
            "d-v2",
            "/workspace/outbox/report.md",
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta_v2),
            file_content_sha256: Some(sha_v2),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // v3: Re-write cleanly again -> v2 Superseded, v3 Approved, deliverer allowed again!
    let (meta_v3, sha_v3) = write_and_complete_outbox_file(
        addr,
        "key-coder",
        "agent-coder",
        "ws-12",
        "w-v3",
        &report_host,
        "/workspace/outbox/report.md",
        b"Clean v3 summary after remediation.\n",
    )
    .await;
    assert_eq!(daemon.backfill_once().await.expect("v3 review"), 1);
    let (st, v) = decide_http(
        addr,
        "key-deliverer",
        &fs_read_ev(
            "agent-deliverer",
            "ws-12",
            "d-v3",
            "/workspace/outbox/report.md",
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta_v3),
            file_content_sha256: Some(sha_v3),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 13. SSE lag & restart recovery without missing or double-processing completions
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_13_sse_lag_and_restart_recovery_without_gaps_or_duplicates() {
    let tmp = tempfile::tempdir().unwrap();
    let outbox_dir = tmp.path().join("outbox");
    std::fs::create_dir_all(&outbox_dir).unwrap();
    let cursor_file = tmp.path().join("redactor_cursor.json");

    let reg = r#"
[[agents]]
id = "agent-coder"
roles = ["coder"]

[[agents]]
id = "env-redactor"
roles = ["env-redactor"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-13".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-coder".to_string(),
                agent_id: "agent-coder".to_string(),
                group_id: "ws-13".to_string(),
            },
            ScopedToken {
                token: "key-redactor".to_string(),
                agent_id: "env-redactor".to_string(),
                group_id: "ws-13".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, true),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    let (st, _) = decide_http(
        addr,
        "key-coder",
        &fs_read_ev("agent-coder", "ws-13", "e-env", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);

    // Part 1: Restart recovery with durable cursor (2 before restart, 2 while stopped -> zero duplicates/gaps).
    for i in 1..=2 {
        write_and_complete_outbox_file(
            addr,
            "key-coder",
            "agent-coder",
            "ws-13",
            &format!("w-pre-{i}"),
            &outbox_dir.join(format!("f{i}.md")),
            &format!("/workspace/outbox/f{i}.md"),
            format!("clean file {i}\n").as_bytes(),
        )
        .await;
    }

    let cfg1 = build_redactor_config(
        format!("http://{addr}"),
        "ws-13",
        outbox_dir.clone(),
        Some(cursor_file.clone()),
        vec!["secret:env".to_string()],
        Vec::new(),
    );
    let mut daemon1 = RedactorDaemon::new(cfg1, "key-redactor").expect("daemon1");
    assert_eq!(daemon1.backfill_once().await.expect("initial backfill"), 2);
    let cursor_after_1 = daemon1.cursor_snapshot();
    assert_eq!(cursor_after_1.last_completion_id, 2);
    drop(daemon1);

    // Emit 2 more completions while daemon is offline.
    for i in 3..=4 {
        write_and_complete_outbox_file(
            addr,
            "key-coder",
            "agent-coder",
            "ws-13",
            &format!("w-off-{i}"),
            &outbox_dir.join(format!("f{i}.md")),
            &format!("/workspace/outbox/f{i}.md"),
            format!("clean file {i}\n").as_bytes(),
        )
        .await;
    }

    // Restart daemon with same cursor_file -> processes ONLY completions 3 and 4 (zero double-processing).
    let cfg2 = build_redactor_config(
        format!("http://{addr}"),
        "ws-13",
        outbox_dir.clone(),
        Some(cursor_file.clone()),
        vec!["secret:env".to_string()],
        Vec::new(),
    );
    let mut daemon2 = RedactorDaemon::new(cfg2, "key-redactor").expect("daemon2");
    assert_eq!(daemon2.backfill_once().await.expect("restart backfill"), 2);
    assert_eq!(daemon2.cursor_snapshot().last_completion_id, 4);
    // Calling process_completion again on an already-processed record deduplicates cleanly.
    let (st, comp_v) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=ws-13",
        Some("adm-13"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let comps: CompletionsResponse = serde_json::from_value(comp_v).unwrap();
    let rec1: dbox_redactor::FileCompletionRecord =
        serde_json::from_value(serde_json::to_value(&comps.completions[0]).unwrap()).unwrap();
    assert_eq!(
        daemon2.process_completion(&rec1).await.unwrap(),
        CompletionAction::IgnoredTerminal
    );
    drop(daemon2);

    // Part 2: Explicit SSE `event: lagged` recovery via a lightweight proxy forwarding to real dbox-server!
    #[derive(Clone)]
    struct LagProxyState {
        upstream: SocketAddr,
        sse_calls: Arc<AtomicUsize>,
    }
    async fn lag_proxy_handler(
        State(st): State<LagProxyState>,
        req: Request<Body>,
    ) -> Response<Body> {
        let path_and_q = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        if req.uri().path() == "/v1/operations/completions/stream" {
            let n = st.sse_calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // First SSE connect emits `event: lagged` forcing immediate REST backfill!
                let body = "event: lagged\ndata: {\"skipped\":2,\"latest_completion_id\":6}\n\n";
                return Response::builder()
                    .status(200)
                    .header(CONTENT_TYPE, "text/event-stream")
                    .body(Body::from(body))
                    .unwrap();
            }
            // Subsequent SSE connect stays open briefly and cleanly ends.
            let body = ": connected\n\n";
            return Response::builder()
                .status(200)
                .header(CONTENT_TYPE, "text/event-stream")
                .body(Body::from(body))
                .unwrap();
        }
        // Forward REST requests directly to real dbox-server.
        let method = req.method().as_str().to_string();
        let auth_hdr = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let ct_hdr = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let accept_hdr = req
            .headers()
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let body_bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
            .await
            .unwrap_or_default();
        let mut hdrs: Vec<(&str, &str)> = Vec::new();
        if let Some(ref a) = auth_hdr {
            hdrs.push(("Authorization", a.as_str()));
        }
        if let Some(ref c) = ct_hdr {
            hdrs.push(("Content-Type", c.as_str()));
        }
        if let Some(ref ac) = accept_hdr {
            hdrs.push(("Accept", ac.as_str()));
        }
        let (status, _, resp_body) =
            send_raw_http(st.upstream, &method, &path_and_q, &hdrs, &body_bytes).await;
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(resp_body))
            .unwrap()
    }

    let sse_calls = Arc::new(AtomicUsize::new(0));
    let proxy_router = Router::new()
        .fallback(any(lag_proxy_handler))
        .with_state(LagProxyState {
            upstream: addr,
            sse_calls: Arc::clone(&sse_calls),
        });
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (proxy_tx, proxy_rx) = oneshot::channel::<()>();
    let proxy_handle = tokio::spawn(async move {
        axum::serve(proxy_listener, proxy_router)
            .with_graceful_shutdown(async move {
                let _ = proxy_rx.await;
            })
            .await
            .unwrap();
    });

    // Emit completions 5 and 6; start daemon against proxy which triggers `event: lagged`!
    for i in 5..=6 {
        write_and_complete_outbox_file(
            addr,
            "key-coder",
            "agent-coder",
            "ws-13",
            &format!("w-lag-{i}"),
            &outbox_dir.join(format!("f{i}.md")),
            &format!("/workspace/outbox/f{i}.md"),
            format!("clean lagged file {i}\n").as_bytes(),
        )
        .await;
    }

    let cfg3 = build_redactor_config(
        format!("http://{proxy_addr}"),
        "ws-13",
        outbox_dir,
        Some(cursor_file),
        vec!["secret:env".to_string()],
        Vec::new(),
    );
    let mut daemon3 = RedactorDaemon::new(cfg3, "key-redactor").expect("daemon3");
    let (shut_tx, shut_rx) = watch::channel(false);
    let run_handle = tokio::spawn(async move { daemon3.run(shut_rx).await });

    // Wait up to 4s until all 6 completions are Approved and SSE lagged branch fired.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let (st, comp_v) = send_json_http(
            addr,
            "GET",
            "/v1/operations/completions?workspace_id=ws-13",
            Some("adm-13"),
            None,
        )
        .await;
        assert_eq!(st, 200);
        let comps: CompletionsResponse = serde_json::from_value(comp_v).unwrap();
        let all_approved = comps.completions.len() == 6
            && comps
                .completions
                .iter()
                .all(|c| c.review_status == FileReviewStatus::Approved);
        if all_approved && sse_calls.load(Ordering::SeqCst) >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for SSE lag recovery; sse_calls={}, statuses={:?}",
            sse_calls.load(Ordering::SeqCst),
            comps
                .completions
                .iter()
                .map(|c| (c.completion_id, c.review_status))
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = shut_tx.send(true);
    run_handle.await.unwrap().expect("daemon3 stopped cleanly");
    let _ = proxy_tx.send(());
    proxy_handle.await.unwrap();
    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 14. Bundle atomic rollback: restores historical Registry & Policies while preserving runtime security state
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_14_bundle_atomic_rollback_preserves_runtime_security_state() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("rollback.redb");

    let reg_v0 = r#"
[[agents]]
id = "agent-a"
roles = ["coder"]

[[agents]]
id = "agent-b"
roles = ["coder"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "task-status"
match = ["channel:task_status"]
max_enum_size = 4
max_bits = 4.0
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-14".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "ws-14".to_string(),
            },
            ScopedToken {
                token: "key-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "ws-14".to_string(),
            },
        ],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            db_path: Some(db_path),
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg_v0, true),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    let (st, b0) =
        send_json_http(addr, "GET", "/v1/verification/bundle", Some("adm-14"), None).await;
    assert_eq!(st, 200);
    assert_eq!(b0["generation"], 0);
    let reg_hash_0 = b0["registry_hash"].as_str().unwrap().to_string();
    let pol_hash_0 = b0["policy_hash"].as_str().unwrap().to_string();

    // Mutate Registry (gen 1) adding extra resource `extra-secret`.
    let (st, r1) = send_json_http(
        addr,
        "PUT",
        "/v1/registry/resources/extra-secret",
        Some("adm-14"),
        Some(&json!({
            "enabled": true,
            "match": ["fs:/workspace/extra.txt"],
            "tags": ["secret:extra"]
        })),
    )
    .await;
    assert_eq!(st, 200, "put resource failed: {r1}");
    assert_eq!(r1["generation"], 1);

    // Mutate Policy (gen 2) forbidding shell:exec globally.
    let policy_v2 = format!(
        r#"{BASE_UNIFIED_POLICY}
@id("forbid_all_shell_v2")
forbid (principal, action == Box::Action::"shell:exec", resource);
"#
    );
    let (st, p2) = send_json_http(
        addr,
        "PUT",
        "/v1/policies",
        Some("adm-14"),
        Some(
            &serde_json::to_value(PutPoliciesRequest {
                source: policy_v2,
                expected_generation: Some(1),
                author: Some("admin".to_string()),
                comment: Some("v2 forbid shell".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "put policy failed: {p2}");
    assert_eq!(p2["generation"], 2);

    // Confirm gen 2 denies shell:exec.
    let (st, v) = decide_http(
        addr,
        "key-b",
        &shell_exec_ev("agent-b", "ws-14", "sh-v2", "echo hi"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // Mutate runtime security state:
    // (1) Taint agent-a via .env.
    let (st, _) = decide_http(
        addr,
        "key-a",
        &fs_read_ev("agent-a", "ws-14", "env-1", "/workspace/.env"),
        None,
    )
    .await;
    assert_eq!(st, 200);

    // (2) Issue and consume a one-time Release Approval (consuming its nonce).
    let sha_obj = sha256_hex(b"rollback-consumed-nonce-obj");
    let (st, appr_v) = send_json_http(
        addr,
        "POST",
        "/v1/approvals",
        Some("adm-14"),
        Some(
            &serde_json::to_value(IssueApprovalRequest {
                object_id: "obj-rb-nonce".to_string(),
                action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: Some("ws-14".to_string()),
                object_version: None,
                from_label: Some(TaintLabel::from_tags(
                    ["secret:env:prod"],
                    Vec::<&str>::new(),
                )),
                content_sha256: sha_obj.clone(),
                to_label: TaintLabel::empty(),
                ttl_secs: 300,
                requester: Some("agent-b".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let appr: IssueApprovalResponse = serde_json::from_value(appr_v).unwrap();
    let consume_req = DeclassifyRequest {
        object_id: "obj-rb-nonce".to_string(),
        object_version: None,
        workspace_id: Some("ws-14".to_string()),
        content_sha256: sha_obj,
        from_label: TaintLabel::from_tags(["secret:env:prod"], Vec::<&str>::new()),
        to_label: TaintLabel::empty(),
        requester: "agent-b".to_string(),
        reason: "consume-before-rollback".to_string(),
        release_approval: Some(appr.release_approval),
        delegation_permit: None,
    };
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(&serde_json::to_value(&consume_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200);

    // (3) Consume all 4.0 bits of agent-a's typed channel budget (2 messages x 2 bits).
    for i in 1..=2 {
        let (st, v) = decide_http(
            addr,
            "key-a",
            &agent_message_ev(
                "agent-a",
                "ws-14",
                "agent-b",
                "ws-14",
                &format!("tc-{i}"),
                &format!("m-tc-{i}"),
                Some("task_status"),
            ),
            Some(RequestEnvelope {
                typed_channel: Some("task_status".to_string()),
                typed_enum_size: Some(4),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
    }
    // Agent-b is still clean (within 4-bit budget).
    let (st, ts_pre) = send_json_http(
        addr,
        "GET",
        "/v1/taint/state?agent_id=agent-b",
        Some("adm-14"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let ts_pre_parsed: TaintStateResponse = serde_json::from_value(ts_pre).unwrap();
    assert!(
        ts_pre_parsed
            .principals
            .iter()
            .all(|p| p.label.conf.is_empty())
    );

    // Roll back bundle atomically to generation 0!
    let (st, rb_v) = send_json_http(
        addr,
        "POST",
        "/v1/registry/rollback",
        Some("adm-14"),
        Some(
            &serde_json::to_value(RollbackPolicyRequest {
                target_generation: 0,
                expected_generation: Some(2),
                author: Some("admin".to_string()),
                comment: Some("atomic bundle rollback to gen 0".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "rollback failed: {rb_v}");
    assert_eq!(rb_v["restored_from"], 0);
    assert_eq!(rb_v["generation"], 3);

    // Verify BOTH Registry and Policy restored to gen 0 hashes!
    let (st, b_after) =
        send_json_http(addr, "GET", "/v1/verification/bundle", Some("adm-14"), None).await;
    assert_eq!(st, 200);
    assert_eq!(b_after["registry_hash"], reg_hash_0);
    assert_eq!(b_after["policy_hash"], pol_hash_0);
    // Policy v0 allows shell:exec again for clean agent-b!
    let (st, v) = decide_http(
        addr,
        "key-b",
        &shell_exec_ev("agent-b", "ws-14", "sh-v0", "echo restored"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Runtime state 1: agent-a's taint MUST survive rollback!
    let (st, v) = decide_http(
        addr,
        "key-a",
        &http_ev(
            "agent-a",
            "ws-14",
            "exfil-after-rb",
            "POST",
            "evil.example",
            "/leak",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // Runtime state 2: Consumed approval nonce MUST remain rejected after rollback!
    let (st, rep_v) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some("key-b"),
        Some(&serde_json::to_value(&consume_req).unwrap()),
    )
    .await;
    assert_eq!(
        st, 403,
        "consumed approval nonce must remain rejected after rollback: {rep_v}"
    );

    // Runtime state 3: Typed channel bit budget (4.0/4.0 used) MUST survive rollback -> 3rd message leaks taint to agent-b!
    let (st, _) = decide_http(
        addr,
        "key-a",
        &agent_message_ev(
            "agent-a",
            "ws-14",
            "agent-b",
            "ws-14",
            "tc-3",
            "m-tc-3",
            Some("task_status"),
        ),
        Some(RequestEnvelope {
            typed_channel: Some("task_status".to_string()),
            typed_enum_size: Some(4),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    let (st, ts_post) = send_json_http(
        addr,
        "GET",
        "/v1/taint/state?agent_id=agent-b",
        Some("adm-14"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let ts_post_parsed: TaintStateResponse = serde_json::from_value(ts_post).unwrap();
    assert!(
        ts_post_parsed
            .principals
            .iter()
            .any(|p| p.label.conf.contains("secret:env:prod")),
        "channel bit budget must survive rollback so 3rd message propagates taint, got {:?}",
        ts_post_parsed.principals
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 15. Cache invalidation contract: dynamic fields disable ro_runtime_cacheable; changes bump generation
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_15_cache_invalidation_contract_dynamic_fields_and_generation_bump() {
    let static_policy = r#"
@id("allow_runtime_read")
permit (principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "/usr/lib/*" };
"#;
    let reg = r#"
[[agents]]
id = "agent-cache"
roles = ["coder"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-15".to_string()),
        scoped_tokens: vec![ScopedToken {
            token: "key-cache".to_string(),
            agent_id: "agent-cache".to_string(),
            group_id: "ws-15".to_string(),
        }],
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(static_policy.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, false),
        RoRuntimeCacheConfig {
            prefixes: vec!["/usr/lib/".to_string()],
        },
        auth,
    )
    .await;

    // 1. Static policy without dynamic dbox field references -> ro_runtime_cacheable == true.
    let (st, v) = decide_http(
        addr,
        "key-cache",
        &fs_read_ev("agent-cache", "ws-15", "c1", "/usr/lib/libc.so.6"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let d1: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(d1.decision, DecisionKind::Allow);
    assert_eq!(d1.generation, 0);
    assert!(
        d1.ro_runtime_cacheable,
        "static runtime read must be ro_runtime_cacheable"
    );

    // 2. Policy referencing dynamic field (`context.dbox.direct_roles` / `conf_classes`) conservatively disables cache!
    let dynamic_policy = r#"
@id("allow_runtime_read")
permit (principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "/usr/lib/*" };

@id("forbid_dynamic_guard")
forbid (principal, action == Box::Action::"fs:read", resource)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("blocked-role") &&
    !context.dbox.conf_classes.isEmpty()
};
"#;
    let (st, put_v) = send_json_http(
        addr,
        "PUT",
        "/v1/policies",
        Some("adm-15"),
        Some(
            &serde_json::to_value(PutPoliciesRequest {
                source: dynamic_policy.to_string(),
                expected_generation: Some(0),
                author: None,
                comment: Some("add dynamic field".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200, "put dynamic policy failed: {put_v}");
    assert_eq!(put_v["generation"], 1);
    let mh1 = put_v["model_hash"].as_str().unwrap().to_string();
    assert_ne!(mh1, d1.model_hash);

    let (st, v) = decide_http(
        addr,
        "key-cache",
        &fs_read_ev("agent-cache", "ws-15", "c2", "/usr/lib/libc.so.6"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let d2: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(d2.decision, DecisionKind::Allow);
    assert_eq!(d2.generation, 1);
    assert!(
        !d2.ro_runtime_cacheable,
        "dynamic field reference must disable ro_runtime_cacheable"
    );

    // 3. Registry change bumps generation & model_hash atomically!
    let (st, res_v) = send_json_http(
        addr,
        "PUT",
        "/v1/registry/resources/new-res",
        Some("adm-15"),
        Some(&json!({
            "enabled": true,
            "match": ["fs:/workspace/new/**"],
            "tags": ["res:new-area"]
        })),
    )
    .await;
    assert_eq!(st, 200, "put registry resource failed: {res_v}");
    assert_eq!(res_v["generation"], 2);
    assert_ne!(res_v["model_hash"].as_str().unwrap(), mh1);

    // 4. Restoring static policy re-enables ro_runtime_cacheable under bumped generation 3.
    let (st, put_s) = send_json_http(
        addr,
        "PUT",
        "/v1/policies",
        Some("adm-15"),
        Some(
            &serde_json::to_value(PutPoliciesRequest {
                source: static_policy.to_string(),
                expected_generation: Some(2),
                author: None,
                comment: Some("restore static".to_string()),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(put_s["generation"], 3);

    let (st, v) = decide_http(
        addr,
        "key-cache",
        &fs_read_ev("agent-cache", "ws-15", "c3", "/usr/lib/libc.so.6"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let d3: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(d3.generation, 3);
    assert!(
        d3.ro_runtime_cacheable,
        "restoring static policy must re-enable ro_runtime_cacheable"
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 16. Credential simplification, route compatibility & deprecated node_token fail-closed
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_16_credential_simplification_compat_and_node_token_fail_closed() {
    let reg = r#"
[[agents]]
id = "agent-cred"
roles = ["coder"]

[[agents]]
id = "user-ops"
roles = ["coder"]

[[resources]]
id = "env-file"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]
"#;
    let auth = AuthConfig {
        admin_token: Some("adm-16".to_string()),
        scoped_tokens: Vec::new(),
    };
    let (addr, svc, handle, tx) = spawn_server(
        PdpConfig {
            initial_policy: Some(BASE_UNIFIED_POLICY.to_string()),
            ..Default::default()
        },
        sec_with_registry(reg, true),
        RoRuntimeCacheConfig::default(),
        auth,
    )
    .await;

    // 1. Primary /v1/keys returns `key_id` + `key` (and `keys` on list).
    let (st, k_new) = send_json_http(
        addr,
        "POST",
        "/v1/keys",
        Some("adm-16"),
        Some(&json!({
            "agent_id": "agent-cred",
            "workspace_id": "ws-16",
            "roles": ["coder"],
            "require_delegation": true,
            "ttl_secs": 300
        })),
    )
    .await;
    assert_eq!(st, 200, "POST /v1/keys failed: {k_new}");
    let key_id = k_new["key_id"].as_str().unwrap().to_string();
    let key_secret = k_new["key"].as_str().unwrap().to_string();
    assert!(key_id.starts_with("key_"));
    assert!(key_secret.starts_with(concat!("grk_", "agt_")));

    let (st, k_list) = send_json_http(addr, "GET", "/v1/keys", Some("adm-16"), None).await;
    assert_eq!(st, 200);
    assert_eq!(k_list["keys"].as_array().unwrap().len(), 1);

    // 2. Compat /v1/tokens returns `token_id` + `token` (and `tokens` on list).
    let (st, t_compat) = send_json_http(
        addr,
        "POST",
        "/v1/tokens",
        Some("adm-16"),
        Some(&json!({
            "agent_id": "agent-cred",
            "group_id": "ws-16",
            "ambient": true,
            "ttl_secs": 300
        })),
    )
    .await;
    assert_eq!(st, 200, "POST /v1/tokens failed: {t_compat}");
    let tok_id = t_compat["token_id"].as_str().unwrap().to_string();
    let tok_secret = t_compat["token"].as_str().unwrap().to_string();
    assert!(tok_id.starts_with("key_"));
    assert!(tok_secret.starts_with(concat!("grk_", "agt_")));
    let (st, t_list) = send_json_http(addr, "GET", "/v1/tokens", Some("adm-16"), None).await;
    assert_eq!(st, 200);
    assert_eq!(t_list["tokens"].as_array().unwrap().len(), 2);

    // 3. Delegation Permit works with both `delegation_permit` and legacy `delegation` alias.
    let (st, _) = decide_http(
        addr,
        &key_secret,
        &fs_read_ev("agent-cred", "ws-16", "nd-1", "/workspace/a.txt"),
        None,
    )
    .await;
    assert_eq!(
        st, 403,
        "require_delegation key must reject missing Delegation Permit"
    );

    let (st, del_v) = send_json_http(
        addr,
        "POST",
        "/v1/delegate/root",
        Some("adm-16"),
        Some(
            &serde_json::to_value(IssueDelegationRequest {
                origin: "user-ops".to_string(),
                origin_group: Some("ws-16".to_string()),
                task_id: "t-cred-1".to_string(),
                parent_task_id: None,
                to_agent: "agent-cred".to_string(),
                to_group: "ws-16".to_string(),
                scopes: vec!["fs:read".to_string()],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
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
    let deleg: IssueDelegationResponse = serde_json::from_value(del_v).unwrap();
    assert_eq!(deleg.delegation_permit, deleg.token);

    let (st, v) = decide_http(
        addr,
        &key_secret,
        &fs_read_ev("agent-cred", "ws-16", "wd-1", "/workspace/a.txt"),
        Some(RequestEnvelope {
            delegation_permit: Some(deleg.delegation_permit.clone()),
            task_id: Some("t-cred-1".to_string()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v.clone())
            .unwrap()
            .decision,
        DecisionKind::Allow,
        "acceptance_16 wd-1 response: {v}"
    );

    // Legacy `delegation` alias in RequestEnvelope JSON also works.
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some(&key_secret),
        Some(&json!({
            "event": event_to_json(&fs_read_ev("agent-cred", "ws-16", "wd-2", "/workspace/b.txt")),
            "envelope": { "delegation": deleg.delegation_permit, "task_id": "t-cred-1" }
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 4. Primary POST /v1/approvals & compat POST /v1/taint/approval both issue valid Release Approvals.
    let appr_payload = json!({
        "action": "taint:declassify",
        "workspace_id": "ws-16",
        "object_id": "obj-16",
        "content_sha256": sha256_hex(b"approved-16"),
        "to_label": { "conf": [], "integ": [] },
        "ttl_secs": 120
    });
    let (st, a1) = send_json_http(
        addr,
        "POST",
        "/v1/approvals",
        Some("adm-16"),
        Some(&appr_payload),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        a1["release_approval"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    let (st, a2) = send_json_http(
        addr,
        "POST",
        "/v1/taint/approval",
        Some("adm-16"),
        Some(&appr_payload),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(a2["approval_token"], a2["release_approval"]);

    // 5. Revoking via /v1/keys/{id} and /v1/tokens/{id} both invalidate keys immediately.
    let (st, _) = send_json_http(
        addr,
        "DELETE",
        &format!("/v1/keys/{key_id}"),
        Some("adm-16"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = send_json_http(
        addr,
        "DELETE",
        &format!("/v1/tokens/{tok_id}"),
        Some("adm-16"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = decide_http(
        addr,
        &key_secret,
        &fs_read_ev("agent-cred", "ws-16", "rev-1", "/workspace/a.txt"),
        None,
    )
    .await;
    assert_eq!(st, 401);

    // 6. Deprecated `node_token` fail-closed check:
    //    - AuthConfig rejects scoped keys without admin_token.
    //    - When `dbox-server` binary is built in target/, spawning with `--node-token` or
    //      `DBOX_NODE_TOKEN` MUST exit non-zero fail-closed!
    let bad_auth = AuthConfig {
        admin_token: None,
        scoped_tokens: vec![ScopedToken {
            token: "orphan-key".to_string(),
            agent_id: "agent-cred".to_string(),
            group_id: "ws-16".to_string(),
        }],
    };
    assert!(bad_auth.validate().is_err());

    if let Some(server_bin) = find_workspace_bin("dbox-server") {
        let cli_out = Command::new(&server_bin)
            .arg("--node-token")
            .arg("legacy-shared-secret")
            .env_remove("DBOX_NODE_TOKEN")
            .output()
            .expect("spawn dbox-server --node-token");
        assert!(
            !cli_out.status.success(),
            "dbox-server --node-token must fail closed"
        );
        let stderr = String::from_utf8_lossy(&cli_out.stderr);
        assert!(
            stderr.contains("node-token")
                || stderr.contains("node_token")
                || stderr.contains("DBOX_NODE_TOKEN"),
            "expected migration error mentioning node_token, got: {stderr}"
        );

        let env_out = Command::new(&server_bin)
            .env("DBOX_NODE_TOKEN", "legacy-shared-secret")
            .output()
            .expect("spawn dbox-server with DBOX_NODE_TOKEN");
        assert!(
            !env_out.status.success(),
            "dbox-server with DBOX_NODE_TOKEN must fail closed"
        );
    }

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 17. Verbatim deploy/dbox-server turnkey E2E (registry + redactor.example + policies)
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_17_verbatim_deploy_turnkey_redactor_pii_block_and_mcp_non_tool_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let outbox_dir = tmp.path().join("outbox");
    std::fs::create_dir_all(&outbox_dir).unwrap();
    let cursor_file = tmp.path().join("redactor-cursor.json");

    let deploy_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/dbox-server");
    let deploy_reg_toml = std::fs::read_to_string(deploy_dir.join("registry.toml"))
        .expect("read deploy/dbox-server/registry.toml");
    let deploy_redactor_toml = std::fs::read_to_string(deploy_dir.join("redactor.example.toml"))
        .expect("read deploy/dbox-server/redactor.example.toml");
    let deploy_docs = dbox_server::load_policy_dir(&deploy_dir.join("policies"))
        .expect("load deploy/dbox-server/policies");

    let reg_cfg = RegistryConfig::from_toml_str(&deploy_reg_toml)
        .expect("parse verbatim deploy/dbox-server/registry.toml");
    let mut redactor_cfg = RedactorConfig::from_toml_str(&deploy_redactor_toml)
        .expect("parse verbatim deploy/dbox-server/redactor.example.toml");
    assert_eq!(redactor_cfg.server.agent_id, "redactor");
    assert_eq!(redactor_cfg.server.workspace, "prod-service");

    let svc = tokio::task::spawn_blocking(move || {
        PdpService::open_with_layered_config(
            PdpConfig {
                db_path: None,
                initial_policy: None,
                override_policy: false,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(reg_cfg),
                legacy_sources: Vec::new(),
                runtime_controls: None,
                ifc_enabled: true,
                approval_key: Some(b"deploy-turnkey-approval-key-0123".to_vec()),
            },
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: Some(deploy_docs),
                roles_config: None,
                initial_mcp_schemas: None,
            },
        )
    })
    .await
    .expect("spawn_blocking open")
    .expect("open PDP with verbatim deploy/dbox-server assets");
    let svc = Arc::new(svc);

    let adm_turnkey = test_adm_key("deploy_turnkey");
    let coder_turnkey = test_agt_key("coder_turnkey");
    let deliverer_turnkey = test_agt_key("deliverer_turnkey");
    let redactor_turnkey = test_agt_key("redactor_turnkey");
    let coder_mcp_turnkey = test_agt_key("coder_mcp_turnkey");
    let auth = AuthConfig {
        admin_token: Some(adm_turnkey.clone()),
        scoped_tokens: vec![
            ScopedToken {
                token: coder_turnkey.clone(),
                agent_id: "agent-coder-1".to_string(),
                group_id: "prod-service".to_string(),
            },
            ScopedToken {
                token: deliverer_turnkey.clone(),
                agent_id: "agent-deliverer-1".to_string(),
                group_id: "prod-service".to_string(),
            },
            ScopedToken {
                token: redactor_turnkey.clone(),
                agent_id: redactor_cfg.server.agent_id.clone(),
                group_id: redactor_cfg.server.workspace.clone(),
            },
            ScopedToken {
                token: coder_mcp_turnkey.clone(),
                agent_id: "agent-coder-mcp".to_string(),
                group_id: "prod-service".to_string(),
            },
        ],
    };
    let wait_closed = svc.debug_storage_close_waiter();
    let router = build_router_with_options(Arc::clone(&svc), auth, HttpOptions::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .expect("serve");
        tokio::task::spawn_blocking(move || wait_closed())
            .await
            .expect("wait storage close");
    });

    // 1. MCP non-tool methods (`resources/read`, `prompts/get`) on `prod-pay` MUST be denied
    //    to `agent-coder-1` (`res:restricted-mcp`), and `resources/read` on `issues-mcp` MUST
    //    attach `untrusted:mcp:issues` integrity defect!
    for method in ["resources/read", "prompts/get"] {
        let pay_ev = build_event(
            &NodeIdentity::new("agent-coder-1", "prod-service"),
            dbox_proto::ACTION_MCP_CALL,
            KIND_REQUEST,
            &format!("pay-{method}"),
            &[
                ("server", Value::String("prod-pay".to_string())),
                ("method", Value::String(method.to_string())),
            ],
            None,
        );
        let (st, v) = decide_http(addr, &coder_turnkey, &pay_ev, None).await;
        assert_eq!(st, 200);
        let dec: DecideResponse = serde_json::from_value(v).unwrap();
        assert_eq!(
            dec.decision,
            DecisionKind::Deny,
            "coder MCP {method} on prod-pay must be denied by res:restricted-mcp"
        );
    }

    // 2. Coder reads `.env` -> writes clean summary to `/workspace/outbox/report.md` ->
    //    verbatim `redactor.example.toml` daemon (`agent_id = "redactor"`) auto-declassifies it!
    let (st, _) = decide_http(
        addr,
        &coder_turnkey,
        &fs_read_ev(
            "agent-coder-1",
            "prod-service",
            "r-env-turnkey",
            "/workspace/.env",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);

    let report_host = outbox_dir.join("report.md");
    let (meta, sha) = write_and_complete_outbox_file(
        addr,
        &coder_turnkey,
        "agent-coder-1",
        "prod-service",
        "w-outbox-turnkey",
        &report_host,
        "/workspace/outbox/report.md",
        b"Clean turnkey deployment summary with zero secrets.\n",
    )
    .await;

    // Rewrite only local runtime paths & server URL on the parsed verbatim redactor config.
    redactor_cfg.server.url = format!("http://{addr}");
    redactor_cfg.server.cursor_file = Some(cursor_file);
    redactor_cfg.watch.path_mappings = vec![PathMapping {
        sandbox_prefix: "/workspace/outbox".to_string(),
        host_dir: outbox_dir,
    }];
    let compiled_redactor = redactor_cfg.compile().expect("compile redactor config");
    let mut daemon =
        RedactorDaemon::new(compiled_redactor, &redactor_turnkey).expect("build redactor");
    assert_eq!(
        daemon.backfill_once().await.expect("turnkey backfill"),
        1,
        "verbatim redactor.example.toml + deploy/dbox-server/registry.toml must auto-approve outbox file"
    );

    // Deliverer reads approved outbox file cleanly!
    let (st, v) = decide_http(
        addr,
        &deliverer_turnkey,
        &fs_read_ev(
            "agent-deliverer-1",
            "prod-service",
            "d-turnkey",
            "/workspace/outbox/report.md",
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(sha),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 3. Static PII file (`/workspace/pii/customers.csv`) MUST be blocked from env-redactor declassify!
    let pii_sha = sha256_hex(b"alice,123-45-6789\n");
    let pii_decl = serde_json::json!({
        "object_id": "path:/workspace/pii/customers.csv",
        "workspace_id": "prod-service",
        "content_sha256": pii_sha,
        "from_label": { "conf": ["secret:env"], "integ": [] },
        "to_label": { "conf": [], "integ": [] },
        "requester": "agent-coder-1",
        "reason": "attempt-pii-declass"
    });
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/taint/declassify",
        Some(&redactor_turnkey),
        Some(&pii_decl),
    )
    .await;
    assert_eq!(
        st, 403,
        "env-redactor must be blocked from declassifying static PII path"
    );

    // 4. `resources/read` on `issues-mcp`:
    //    - Blocked for `agent-coder-1` because it already carries `secret:env:prod` taint.
    //    - Allowed for a clean coder and attaches `untrusted:mcp:issues` integrity defect!
    let issues_tainted_ev = build_event(
        &NodeIdentity::new("agent-coder-1", "prod-service"),
        dbox_proto::ACTION_MCP_CALL,
        KIND_REQUEST,
        "issues-res-read-tainted",
        &[
            ("server", Value::String("issues-mcp".to_string())),
            ("method", Value::String("resources/read".to_string())),
        ],
        None,
    );
    let (st, v) = decide_http(addr, &coder_turnkey, &issues_tainted_ev, None).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    let (st, _) = send_json_http(
        addr,
        "PUT",
        "/v1/agents/agent-coder-mcp/roles",
        Some(&adm_turnkey),
        Some(&serde_json::json!({
            "roles": ["coder"],
            "workspaces": {}
        })),
    )
    .await;
    assert_eq!(st, 200);

    let issues_clean_ev = build_event(
        &NodeIdentity::new("agent-coder-mcp", "prod-service"),
        dbox_proto::ACTION_MCP_CALL,
        KIND_REQUEST,
        "issues-res-read-clean",
        &[
            ("server", Value::String("issues-mcp".to_string())),
            ("method", Value::String("resources/read".to_string())),
        ],
        None,
    );
    let (st, v) = decide_http(addr, &coder_mcp_turnkey, &issues_clean_ev, None).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );
    let coder_taint = svc.taint_state(Some("agent-coder-mcp"), None).unwrap();
    assert!(
        coder_taint
            .principals
            .iter()
            .any(|p| p.label.integ.contains("untrusted:mcp:issues")),
        "resources/read on issues-mcp must propagate untrusted:mcp:issues: {:?}",
        coder_taint.principals
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 18. End-to-end outbox delivery flow (coder -> redactor -> deliverer L4 + L7)
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_18_deliverer_l4_l7_outbox_delivery_and_taint_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let outbox_dir = tmp.path().join("outbox");
    std::fs::create_dir_all(&outbox_dir).unwrap();
    let cursor_file = tmp.path().join("redactor-cursor.json");

    let deploy_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/dbox-server");
    let deploy_reg_toml = std::fs::read_to_string(deploy_dir.join("registry.toml"))
        .expect("read deploy/dbox-server/registry.toml");
    let deploy_redactor_toml = std::fs::read_to_string(deploy_dir.join("redactor.example.toml"))
        .expect("read deploy/dbox-server/redactor.example.toml");
    let deploy_docs = dbox_server::load_policy_dir(&deploy_dir.join("policies"))
        .expect("load deploy/dbox-server/policies");

    let reg_cfg = RegistryConfig::from_toml_str(&deploy_reg_toml).unwrap();
    let mut redactor_cfg = RedactorConfig::from_toml_str(&deploy_redactor_toml).unwrap();

    let svc = tokio::task::spawn_blocking(move || {
        PdpService::open_with_layered_config(
            PdpConfig {
                db_path: None,
                initial_policy: None,
                override_policy: false,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(reg_cfg),
                legacy_sources: Vec::new(),
                runtime_controls: None,
                ifc_enabled: true,
                approval_key: Some(b"deliverer-flow-approval-key-0123".to_vec()),
            },
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: Some(deploy_docs),
                roles_config: None,
                initial_mcp_schemas: None,
            },
        )
    })
    .await
    .unwrap()
    .unwrap();
    let svc = Arc::new(svc);

    let adm_flow = test_adm_key("deliverer_flow");
    let coder_flow = test_agt_key("coder_flow");
    let redactor_flow = test_agt_key("redactor_flow");
    let deliverer_prod = test_agt_key("deliverer_prod");
    let deliverer_staging = test_agt_key("deliverer_staging");
    let auth = AuthConfig {
        admin_token: Some(adm_flow.clone()),
        scoped_tokens: vec![
            ScopedToken {
                token: coder_flow.clone(),
                agent_id: "agent-coder-1".to_string(),
                group_id: "prod-service".to_string(),
            },
            ScopedToken {
                token: redactor_flow.clone(),
                agent_id: "redactor".to_string(),
                group_id: "prod-service".to_string(),
            },
            ScopedToken {
                token: deliverer_prod.clone(),
                agent_id: "agent-deliverer-1".to_string(),
                group_id: "prod-service".to_string(),
            },
            ScopedToken {
                token: deliverer_staging.clone(),
                agent_id: "agent-deliverer-1".to_string(),
                group_id: "staging".to_string(),
            },
        ],
    };
    let wait_closed = svc.debug_storage_close_waiter();
    let router = build_router_with_options(Arc::clone(&svc), auth, HttpOptions::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || wait_closed())
            .await
            .unwrap();
    });

    let net_connect_ev = |agent: &str, ws: &str, req_id: &str, host: &str| {
        build_event(
            &NodeIdentity::new(agent, ws),
            dbox_proto::ACTION_NET_CONNECT,
            KIND_REQUEST,
            req_id,
            &[
                ("host", Value::String(host.to_string())),
                ("port", Value::Int(443)),
            ],
            None,
        )
    };

    // 1. Coder reads `.env` and writes sanitized report to `/workspace/outbox/report.md`.
    let (st, v) = decide_http(
        addr,
        &coder_flow,
        &fs_read_ev(
            "agent-coder-1",
            "prod-service",
            "c-read-env",
            "/workspace/.env",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let report_host = outbox_dir.join("report.md");
    let (meta, sha) = write_and_complete_outbox_file(
        addr,
        &coder_flow,
        "agent-coder-1",
        "prod-service",
        "c-write-report",
        &report_host,
        "/workspace/outbox/report.md",
        b"Release notes summary with zero credentials.\n",
    )
    .await;

    // 2. Deliverer MUST be blocked from reading unredacted outbox file before redactor runs.
    let (st, v) = decide_http(
        addr,
        &deliverer_prod,
        &fs_read_ev(
            "agent-deliverer-1",
            "prod-service",
            "d-pre-read",
            "/workspace/outbox/report.md",
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(sha.clone()),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny,
        "deliverer must be blocked from reading unredacted outbox file"
    );

    // 3. Redactor daemon scans & declassifies the outbox report (using operation:review_status + taint:declassify).
    let outbox_dir_for_taint = outbox_dir.clone();
    redactor_cfg.server.url = format!("http://{addr}");
    redactor_cfg.server.cursor_file = Some(cursor_file);
    redactor_cfg.watch.path_mappings = vec![PathMapping {
        sandbox_prefix: "/workspace/outbox".to_string(),
        host_dir: outbox_dir,
    }];
    let mut daemon = RedactorDaemon::new(redactor_cfg.compile().unwrap(), &redactor_flow).unwrap();
    assert_eq!(daemon.backfill_once().await.unwrap(), 1);

    // 4. Deliverer reads approved outbox file -> Allowed, and stays confidentiality-clean.
    let (st, v) = decide_http(
        addr,
        &deliverer_prod,
        &fs_read_ev(
            "agent-deliverer-1",
            "prod-service",
            "d-post-read",
            "/workspace/outbox/report.md",
        ),
        Some(RequestEnvelope {
            file_meta: Some(meta),
            file_content_sha256: Some(sha),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 5a. In `prod-service`, deliverer can connect L4 + L7 to `*.internal` endpoints...
    let (st, v) = decide_http(
        addr,
        &deliverer_prod,
        &net_connect_ev(
            "agent-deliverer-1",
            "prod-service",
            "d-l4-int",
            "webhook.internal",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow,
        "clean deliverer must be allowed L4 net:connect to *.internal in prod-service"
    );
    let (st, v) = decide_http(
        addr,
        &deliverer_prod,
        &http_ev(
            "agent-deliverer-1",
            "prod-service",
            "d-l7-int",
            "POST",
            "webhook.internal",
            "/deliver",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 5b. ...while `prod-service` workspace guardrail still forbids external delivery hosts!
    let (st, v) = decide_http(
        addr,
        &deliverer_prod,
        &net_connect_ev(
            "agent-deliverer-1",
            "prod-service",
            "d-l4-ext-prod",
            "hooks.example.com",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny,
        "prod-service must still block external L4 net:connect"
    );

    // 5c. In non-restricted `staging` workspace, clean deliverer succeeds on BOTH L4 + L7 external delivery!
    let (st, v) = decide_http(
        addr,
        &deliverer_staging,
        &net_connect_ev(
            "agent-deliverer-1",
            "staging",
            "d-l4-ext-stg",
            "hooks.example.com",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow,
        "clean deliverer must be allowed L4 net:connect to external host in staging"
    );
    let (st, v) = decide_http(
        addr,
        &deliverer_staging,
        &http_ev(
            "agent-deliverer-1",
            "staging",
            "d-l7-ext-stg",
            "POST",
            "hooks.example.com",
            "/deliver",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 6. Defense-in-depth: even if `agent-deliverer-1` is granted `coder` and reads `.env`
    //    (acquiring `secret:env` taint), outbound L4 net:connect and L7 http:request MUST be blocked!
    let _ = outbox_dir_for_taint;
    let (st, _) = send_json_http(
        addr,
        "PUT",
        "/v1/agents/agent-deliverer-1/roles",
        Some(&adm_flow),
        Some(&serde_json::json!({
            "roles": ["deliverer", "coder"],
            "workspaces": {}
        })),
    )
    .await;
    assert_eq!(st, 200);

    let (st, v) = decide_http(
        addr,
        &deliverer_staging,
        &fs_read_ev(
            "agent-deliverer-1",
            "staging",
            "d-read-env",
            "/workspace/.env",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let (st, v) = decide_http(
        addr,
        &deliverer_staging,
        &net_connect_ev(
            "agent-deliverer-1",
            "staging",
            "d-l4-tainted",
            "hooks.example.com",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny,
        "tainted deliverer must be blocked on L4 net:connect"
    );
    let (st, v) = decide_http(
        addr,
        &deliverer_staging,
        &http_ev(
            "agent-deliverer-1",
            "staging",
            "d-l7-tainted",
            "POST",
            "hooks.example.com",
            "/deliver",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny,
        "tainted deliverer must be blocked on L7 http:request"
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 19. Shipped OpenHands & Paseo wildcard coder agents + home-folded .env.* taint
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_19_shipped_wildcard_openhands_paseo_agents_and_home_env_taint() {
    let deploy_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/dbox-server");
    let deploy_reg_toml = std::fs::read_to_string(deploy_dir.join("registry.toml"))
        .expect("read deploy/dbox-server/registry.toml");
    let deploy_docs = dbox_server::load_policy_dir(&deploy_dir.join("policies"))
        .expect("load deploy/dbox-server/policies");
    let reg_cfg = RegistryConfig::from_toml_str(&deploy_reg_toml).unwrap();

    let svc = tokio::task::spawn_blocking(move || {
        PdpService::open_with_layered_config(
            PdpConfig {
                db_path: None,
                initial_policy: None,
                override_policy: false,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(reg_cfg),
                legacy_sources: Vec::new(),
                runtime_controls: None,
                ifc_enabled: true,
                approval_key: Some(b"wildcard-agent-approval-key-0123".to_vec()),
            },
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: Some(deploy_docs),
                roles_config: None,
                initial_mcp_schemas: None,
            },
        )
    })
    .await
    .unwrap()
    .unwrap();
    let svc = Arc::new(svc);

    let adm_wildcard = test_adm_key("wildcard");
    let oh_demo_tok = test_agt_key("oh_demo");
    let paseo_claude_tok = test_agt_key("paseo_claude");
    let auth = AuthConfig {
        admin_token: Some(adm_wildcard),
        scoped_tokens: vec![
            ScopedToken {
                token: oh_demo_tok.clone(),
                agent_id: "oh-agent-server-demo1".to_string(),
                group_id: "openhands".to_string(),
            },
            ScopedToken {
                token: paseo_claude_tok.clone(),
                agent_id: "paseo-grimsel-claude-1".to_string(),
                group_id: "default".to_string(),
            },
        ],
    };
    let wait_closed = svc.debug_storage_close_waiter();
    let router = build_router_with_options(Arc::clone(&svc), auth, HttpOptions::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || wait_closed())
            .await
            .unwrap();
    });

    // 1. Dynamic OpenHands and Paseo agents can read, write, delete workspace files and reach LLM APIs.
    for (token, agent, ws, prefix) in [
        (
            oh_demo_tok.as_str(),
            "oh-agent-server-demo1",
            "openhands",
            "/workspace",
        ),
        (
            paseo_claude_tok.as_str(),
            "paseo-grimsel-claude-1",
            "default",
            "~/proj",
        ),
    ] {
        let read_path = format!("{prefix}/src/main.rs");
        let tmp_path = format!("{prefix}/tmp-check.txt");
        let (st, v) = decide_http(
            addr,
            token,
            &fs_read_ev(agent, ws, &format!("{agent}-r"), &read_path),
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            DecisionKind::Allow,
            "{agent} must be allowed workspace fs:read"
        );

        let (st, v) = decide_http(
            addr,
            token,
            &fs_write_ev(
                agent,
                ws,
                KIND_REQUEST,
                &format!("{agent}-w"),
                &tmp_path,
                None,
            ),
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            DecisionKind::Allow,
            "{agent} must be allowed workspace fs:write"
        );

        let (st, v) = decide_http(
            addr,
            token,
            &fs_delete_ev(agent, ws, &format!("{agent}-d"), &tmp_path),
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            DecisionKind::Allow,
            "{agent} must be allowed workspace fs:delete when clean"
        );

        let (st, v) = decide_http(
            addr,
            token,
            &http_ev(
                agent,
                ws,
                &format!("{agent}-llm"),
                "POST",
                "api.anthropic.com",
                "/v1/messages",
            ),
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            DecisionKind::Allow,
            "{agent} must be allowed LLM API egress when clean"
        );

        let ws_ev = build_event(
            &NodeIdentity::new(agent, ws),
            dbox_proto::ACTION_WEBSOCKET_CONNECT,
            KIND_REQUEST,
            &format!("{agent}-ws"),
            &[
                ("host", Value::String("api.openai.com".to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("GET".to_string())),
                ("path", Value::String("/v1/realtime".to_string())),
                ("intercepted", Value::Bool(true)),
            ],
            None,
        );
        let (st, v) = decide_http(addr, token, &ws_ev, None).await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            DecisionKind::Allow,
            "{agent} must be allowed LLM WebSocket egress when clean"
        );

        // Host secrets (~/.ssh, ~/.aws, nested .ssh) MUST remain denied even under `~/*`!
        for secret_path in [
            "~/.ssh/id_rsa",
            "~/.aws/credentials",
            "~/proj/.ssh/id_ed25519",
        ] {
            let (st, v) = decide_http(
                addr,
                token,
                &fs_read_ev(
                    agent,
                    ws,
                    &format!("{agent}-sec-{secret_path}"),
                    secret_path,
                ),
                None,
            )
            .await;
            assert_eq!(st, 200);
            assert_eq!(
                serde_json::from_value::<DecideResponse>(v)
                    .unwrap()
                    .decision,
                DecisionKind::Deny,
                "{agent} must be denied reading {secret_path}"
            );
        }
    }

    // 2. Reading home-folded nested variant `~/proj/apps/api/.env.local` MUST taint the Paseo agent
    //    with `secret:env` and block subsequent exfiltration to LLM APIs!
    let (st, v) = decide_http(
        addr,
        &paseo_claude_tok,
        &fs_read_ev(
            "paseo-grimsel-claude-1",
            "default",
            "paseo-read-nested-env",
            "~/proj/apps/api/.env.local",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let (st, v) = decide_http(
        addr,
        &paseo_claude_tok,
        &http_ev(
            "paseo-grimsel-claude-1",
            "default",
            "paseo-exfil-after-env",
            "POST",
            "api.anthropic.com",
            "/v1/messages",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny,
        "home-folded nested .env.local must taint agent and block subsequent LLM egress"
    );

    shutdown_server(svc, tx, handle).await;
}

fn test_adm_key(suffix: &str) -> String {
    format!("{}{suffix}", concat!("grk_", "adm_"))
}

fn test_agt_key(suffix: &str) -> String {
    format!("{}{suffix}", concat!("grk_", "agt_"))
}

// ===========================================================================
// 20. Shipped strict registry validation + host (`~/proj/outbox`) & Compose
//     (`/workspace/outbox`) three-role handoff with L4 net:connect + L7 http:request
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_20_strict_registries_and_host_plus_compose_three_role_handoff() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let deploy_dir = repo_root.join("deploy/dbox-server");
    let deploy_reg_toml = std::fs::read_to_string(deploy_dir.join("registry.toml"))
        .expect("read deploy/dbox-server/registry.toml");
    let example_reg_toml = std::fs::read_to_string(repo_root.join("examples/registry.toml"))
        .expect("read examples/registry.toml");

    // Both shipped registries must pass strict role validation with zero undeclared-role warnings!
    let deploy_reg = RegistryConfig::from_toml_str(&deploy_reg_toml).unwrap();
    assert!(
        deploy_reg.validate_warnings().unwrap().is_empty(),
        "deploy/dbox-server/registry.toml must emit zero warnings"
    );
    deploy_reg
        .validate_strict()
        .expect("deploy/dbox-server/registry.toml must pass validate_strict");

    let example_reg = RegistryConfig::from_toml_str(&example_reg_toml).unwrap();
    assert!(
        example_reg.validate_warnings().unwrap().is_empty(),
        "examples/registry.toml must emit zero warnings"
    );
    example_reg
        .validate_strict()
        .expect("examples/registry.toml must pass validate_strict");

    // Verify both Compose (`/workspace/outbox/...`) and host-folded (`~/proj/outbox/...`)
    // resolve to the `outbox` resource (`res:outbox`).
    let classifier = deploy_reg.compile_strict().unwrap();
    assert!(
        classifier
            .classify_fs_path("/workspace/outbox/a.md")
            .tags
            .res_tags
            .contains("res:outbox")
    );
    assert!(
        classifier
            .classify_fs_path("~/proj/outbox/a.md")
            .tags
            .res_tags
            .contains("res:outbox")
    );

    let deploy_docs = dbox_server::load_policy_dir(&deploy_dir.join("policies"))
        .expect("load deploy/dbox-server/policies");
    let redactor_template = std::fs::read_to_string(deploy_dir.join("redactor.example.toml"))
        .expect("read redactor.example.toml");

    let tmp = tempfile::TempDir::new().unwrap();
    let compose_outbox = tmp.path().join("compose-outbox");
    let host_outbox = tmp.path().join("host-outbox");
    std::fs::create_dir_all(&compose_outbox).unwrap();
    std::fs::create_dir_all(&host_outbox).unwrap();

    let svc = tokio::task::spawn_blocking(move || {
        PdpService::open_with_layered_config(
            PdpConfig {
                db_path: None,
                initial_policy: None,
                override_policy: false,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(deploy_reg),
                legacy_sources: Vec::new(),
                runtime_controls: None,
                ifc_enabled: true,
                approval_key: Some(b"host-compose-handoff-key-0123456".to_vec()),
            },
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: Some(deploy_docs),
                roles_config: None,
                initial_mcp_schemas: None,
            },
        )
    })
    .await
    .unwrap()
    .unwrap();
    let svc = Arc::new(svc);

    let adm_tok = test_adm_key("handoff_dual");
    let coder_tok = test_agt_key("coder_dual");
    let redactor_tok = test_agt_key("redactor_dual");
    let deliverer_tok = test_agt_key("deliverer_dual");
    let auth = AuthConfig {
        admin_token: Some(adm_tok),
        scoped_tokens: vec![
            ScopedToken {
                token: coder_tok.clone(),
                agent_id: "agent-coder-1".to_string(),
                group_id: "prod-service".to_string(),
            },
            ScopedToken {
                token: redactor_tok.clone(),
                agent_id: "redactor".to_string(),
                group_id: "prod-service".to_string(),
            },
            ScopedToken {
                token: deliverer_tok.clone(),
                agent_id: "agent-deliverer-1".to_string(),
                group_id: "prod-service".to_string(),
            },
        ],
    };

    let wait_closed = svc.debug_storage_close_waiter();
    let router = build_router_with_options(Arc::clone(&svc), auth, HttpOptions::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || wait_closed())
            .await
            .unwrap();
    });

    // Taint `agent-coder-1` by reading a home-folded secret `.env` file.
    let (st, v) = decide_http(
        addr,
        &coder_tok,
        &fs_read_ev(
            "agent-coder-1",
            "prod-service",
            "read-home-env",
            "~/proj/.env",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // Stage BOTH a Compose outbox file and a host-folded outbox file.
    let (compose_meta, compose_sha) = write_and_complete_outbox_file(
        addr,
        &coder_tok,
        "agent-coder-1",
        "prod-service",
        "w-compose",
        &compose_outbox.join("compose-notes.md"),
        "/workspace/outbox/compose-notes.md",
        b"Compose sanitized release summary.\n",
    )
    .await;
    let (host_meta, host_sha) = write_and_complete_outbox_file(
        addr,
        &coder_tok,
        "agent-coder-1",
        "prod-service",
        "w-host",
        &host_outbox.join("host-notes.md"),
        "~/proj/outbox/host-notes.md",
        b"Host-mode sanitized release summary.\n",
    )
    .await;

    // Both outbox files are blocked from deliverer before redaction.
    for (req_id, vpath, meta, sha) in [
        (
            "pre-compose",
            "/workspace/outbox/compose-notes.md",
            compose_meta,
            &compose_sha,
        ),
        (
            "pre-host",
            "~/proj/outbox/host-notes.md",
            host_meta,
            &host_sha,
        ),
    ] {
        let (st, v) = decide_http(
            addr,
            &deliverer_tok,
            &fs_read_ev("agent-deliverer-1", "prod-service", req_id, vpath),
            Some(RequestEnvelope {
                file_meta: Some(meta),
                file_content_sha256: Some(sha.clone()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            DecisionKind::Deny,
            "deliverer must be blocked from reading unredacted {vpath}"
        );
    }

    // Verbatim `redactor.example.toml` include_globs cover BOTH `/workspace/outbox/**` and `~/proj/outbox/**`!
    let mut redactor_cfg = RedactorConfig::from_toml_str(&redactor_template).unwrap();
    redactor_cfg.server.url = format!("http://{addr}");
    redactor_cfg.server.cursor_file = Some(tmp.path().join("dual-cursor.json"));
    redactor_cfg.watch.path_mappings = vec![
        PathMapping {
            sandbox_prefix: "/workspace/outbox".to_string(),
            host_dir: compose_outbox,
        },
        PathMapping {
            sandbox_prefix: "~/proj/outbox".to_string(),
            host_dir: host_outbox,
        },
    ];
    let mut daemon = RedactorDaemon::new(redactor_cfg.compile().unwrap(), &redactor_tok).unwrap();
    assert_eq!(
        daemon.backfill_once().await.unwrap(),
        2,
        "redactor must auto-approve both Compose and host-folded outbox completions"
    );

    // Deliverer reads BOTH approved outbox files cleanly and performs L4 net:connect + L7 http:request!
    for (req_id, vpath, meta, sha) in [
        (
            "post-compose",
            "/workspace/outbox/compose-notes.md",
            compose_meta,
            &compose_sha,
        ),
        (
            "post-host",
            "~/proj/outbox/host-notes.md",
            host_meta,
            &host_sha,
        ),
    ] {
        let (st, v) = decide_http(
            addr,
            &deliverer_tok,
            &fs_read_ev("agent-deliverer-1", "prod-service", req_id, vpath),
            Some(RequestEnvelope {
                file_meta: Some(meta),
                file_content_sha256: Some(sha.clone()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            DecisionKind::Allow,
            "deliverer must read redacted {vpath}"
        );
    }

    let l4_ev = build_event(
        &NodeIdentity::new("agent-deliverer-1", "prod-service"),
        dbox_proto::ACTION_NET_CONNECT,
        KIND_REQUEST,
        "deliver-l4",
        &[
            ("host", Value::String("artifacts.internal".to_string())),
            ("port", Value::Int(443)),
        ],
        None,
    );
    let (st, v) = decide_http(addr, &deliverer_tok, &l4_ev, None).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let (st, v) = decide_http(
        addr,
        &deliverer_tok,
        &http_ev(
            "agent-deliverer-1",
            "prod-service",
            "deliver-l7",
            "POST",
            "artifacts.internal",
            "/upload",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 21. dbox-node closed-enum typed channel (`task-status`: pending/success/failed,
//     missing/unknown members, zero debit for clean labels)
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_21_dbox_node_closed_enum_typed_channel_and_zero_clean_debit() {
    let deploy_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/dbox-server");
    let deploy_reg = RegistryConfig::from_toml_str(
        &std::fs::read_to_string(deploy_dir.join("registry.toml")).unwrap(),
    )
    .unwrap();
    let deploy_docs = dbox_server::load_policy_dir(&deploy_dir.join("policies")).unwrap();

    let svc = tokio::task::spawn_blocking(move || {
        PdpService::open_with_layered_config(
            PdpConfig {
                db_path: None,
                initial_policy: None,
                override_policy: false,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(deploy_reg),
                legacy_sources: Vec::new(),
                runtime_controls: None,
                ifc_enabled: true,
                approval_key: Some(b"typed-channel-e2e-approval-key01".to_vec()),
            },
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: Some(deploy_docs),
                roles_config: None,
                initial_mcp_schemas: None,
            },
        )
    })
    .await
    .unwrap()
    .unwrap();
    let svc = Arc::new(svc);

    let coder_tok = test_agt_key("coder_typed");
    let auth = AuthConfig {
        admin_token: Some(test_adm_key("typed_e2e")),
        scoped_tokens: vec![ScopedToken {
            token: coder_tok.clone(),
            agent_id: "agent-coder-1".to_string(),
            group_id: "default".to_string(),
        }],
    };
    let wait_closed = svc.debug_storage_close_waiter();
    let router = build_router_with_options(Arc::clone(&svc), auth, HttpOptions::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || wait_closed())
            .await
            .unwrap();
    });

    let base_url = format!("http://{addr}");
    let tok_for_node = coder_tok.clone();
    let svc_ref = Arc::clone(&svc);
    tokio::task::spawn_blocking(move || {
        let mut cfg = dbox_node::PdpClientConfig::new(base_url);
        cfg.auth_token = Some(tok_for_node);
        let client = dbox_node::PdpClient::new(cfg).unwrap();
        let coder = NodeIdentity::new("agent-coder-1", "default");

        // 1. Clean sender: send 10 messages over `task-status` -> zero bit debit (never exhausts 8-bit cap).
        for i in 0..10 {
            let val = ["pending", "success", "failed"][i % 3];
            let resp = client
                .send_typed_message_value(
                    &coder,
                    "agent-reviewer-1",
                    "default",
                    "task-clean",
                    "task-status",
                    val,
                    Some(3),
                    None,
                )
                .unwrap();
            assert_eq!(resp.decision, DecisionKind::Allow);
        }

        // 2. Taint sender with `secret:env:prod` by reading `/workspace/.env`.
        let env_ev = fs_read_ev(
            "agent-coder-1",
            "default",
            "read-env-typed",
            "/workspace/.env",
        );
        assert_eq!(
            client
                .decide_with_envelope_sync(
                    &env_ev,
                    Some(RequestEnvelope {
                        task_id: Some("task-tainted".into()),
                        ..Default::default()
                    }),
                )
                .unwrap()
                .decision,
            DecisionKind::Allow
        );

        // 3. All 3 declared `task-status` members (`pending`, `success`, `failed`) suppress conf taint transfer!
        for val in ["pending", "success", "failed"] {
            let resp = client
                .send_typed_message_value(
                    &coder,
                    "agent-reviewer-1",
                    "default",
                    "task-tainted",
                    "task-status",
                    val,
                    Some(3),
                    None,
                )
                .unwrap();
            assert_eq!(resp.decision, DecisionKind::Allow);
        }
        let rev_after_valid = svc_ref
            .taint_state(Some("agent-reviewer-1"), Some("task-tainted"))
            .unwrap();
        assert!(
            rev_after_valid
                .principals
                .iter()
                .all(|p| p.label.conf.is_empty()),
            "valid closed-enum task-status values must suppress conf taint transfer: {:?}",
            rev_after_valid.principals
        );

        // 4. Missing member (size-only helper on closed-enum channel) propagates conf taint!
        let missing_resp = client
            .send_agent_message(
                &coder,
                "agent-deliverer-1",
                "default",
                "task-tainted",
                Some("task-status"),
                None,
                Some(3),
            )
            .unwrap();
        assert_eq!(missing_resp.decision, DecisionKind::Allow);
        let deliv_after_missing = svc_ref
            .taint_state(Some("agent-deliverer-1"), Some("task-tainted"))
            .unwrap();
        assert!(
            deliv_after_missing
                .principals
                .iter()
                .any(|p| !p.label.conf.is_empty()),
            "missing typed_enum_value on closed-enum channel must NOT suppress conf taint"
        );

        // 5. Unknown member (`"exfiltrate-secret"`) propagates conf taint!
        let unknown_resp = client
            .send_typed_message_value(
                &coder,
                "agent-reviewer-1",
                "default",
                "task-tainted",
                "task-status",
                "exfiltrate-secret",
                Some(3),
                None,
            )
            .unwrap();
        assert_eq!(unknown_resp.decision, DecisionKind::Allow);
        let rev_after_unknown = svc_ref
            .taint_state(Some("agent-reviewer-1"), Some("task-tainted"))
            .unwrap();
        assert!(
            rev_after_unknown
                .principals
                .iter()
                .any(|p| !p.label.conf.is_empty()),
            "unknown typed_enum_value must NOT suppress conf taint"
        );
    })
    .await
    .unwrap();

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 22. Durable `Clean` completion status + integrity-only explicit handling +
//     daemon restart + subsequent tainted version
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_22_durable_clean_completion_restart_and_subsequent_tainted_version() {
    let deploy_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/dbox-server");
    let deploy_reg = RegistryConfig::from_toml_str(
        &std::fs::read_to_string(deploy_dir.join("registry.toml")).unwrap(),
    )
    .unwrap();
    let deploy_docs = dbox_server::load_policy_dir(&deploy_dir.join("policies")).unwrap();
    let redactor_template =
        std::fs::read_to_string(deploy_dir.join("redactor.example.toml")).unwrap();

    let tmp = tempfile::TempDir::new().unwrap();
    let outbox = tmp.path().join("outbox");
    std::fs::create_dir_all(&outbox).unwrap();
    let cursor_file = tmp.path().join("cursor.json");

    let svc = tokio::task::spawn_blocking(move || {
        PdpService::open_with_layered_config(
            PdpConfig {
                db_path: None,
                initial_policy: None,
                override_policy: false,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(deploy_reg),
                legacy_sources: Vec::new(),
                runtime_controls: None,
                ifc_enabled: true,
                approval_key: Some(b"durable-clean-e2e-approval-key01".to_vec()),
            },
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: Some(deploy_docs),
                roles_config: None,
                initial_mcp_schemas: None,
            },
        )
    })
    .await
    .unwrap()
    .unwrap();
    let svc = Arc::new(svc);

    let adm_tok = test_adm_key("clean_e2e");
    let coder_clean_tok = test_agt_key("coder_clean");
    let coder_integ_tok = test_agt_key("coder_integ");
    let redactor_tok = test_agt_key("redactor_clean");
    let deliverer_tok = test_agt_key("deliverer_clean");
    let auth = AuthConfig {
        admin_token: Some(adm_tok.clone()),
        scoped_tokens: vec![
            ScopedToken {
                token: coder_clean_tok.clone(),
                agent_id: "agent-coder-1".to_string(),
                group_id: "prod-service".to_string(),
            },
            ScopedToken {
                token: coder_integ_tok.clone(),
                agent_id: "oh-agent-server-integ1".to_string(),
                group_id: "prod-service".to_string(),
            },
            ScopedToken {
                token: redactor_tok.clone(),
                agent_id: "redactor".to_string(),
                group_id: "prod-service".to_string(),
            },
            ScopedToken {
                token: deliverer_tok.clone(),
                agent_id: "agent-deliverer-1".to_string(),
                group_id: "prod-service".to_string(),
            },
        ],
    };

    let wait_closed = svc.debug_storage_close_waiter();
    let router = build_router_with_options(Arc::clone(&svc), auth, HttpOptions::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || wait_closed())
            .await
            .unwrap();
    });

    // 1. Clean write by untainted coder -> server sets initial `Clean` and `ready_count == 0`!
    let report_path = outbox.join("summary.md");
    let (_v1_meta, _v1_sha) = write_and_complete_outbox_file(
        addr,
        &coder_clean_tok,
        "agent-coder-1",
        "prod-service",
        "w-clean-v1",
        &report_path,
        "/workspace/outbox/summary.md",
        b"Clean v1 summary.\n",
    )
    .await;

    let (st, comps_v1) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=prod-service",
        Some(&redactor_tok),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let parsed_v1: CompletionsResponse = serde_json::from_value(comps_v1).unwrap();
    assert_eq!(parsed_v1.completions.len(), 1);
    assert_eq!(
        parsed_v1.completions[0].review_status,
        FileReviewStatus::Clean
    );
    assert_eq!(parsed_v1.ready_count, Some(0));

    // 2. Integrity-only tainted write stays `Ready` (NOT `Clean`) and redactor rejects it explicitly.
    let mcp_ev = build_event(
        &NodeIdentity::new("oh-agent-server-integ1", "prod-service"),
        dbox_proto::ACTION_MCP_CALL,
        KIND_REQUEST,
        "read-issues-integ",
        &[
            ("server", Value::String("issues-mcp".to_string())),
            ("method", Value::String("resources/read".to_string())),
        ],
        None,
    );
    let (st, v) = decide_http(addr, &coder_integ_tok, &mcp_ev, None).await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    let _ = write_and_complete_outbox_file(
        addr,
        &coder_integ_tok,
        "oh-agent-server-integ1",
        "prod-service",
        "w-integ-only",
        &outbox.join("untrusted.md"),
        "/workspace/outbox/untrusted.md",
        b"Untrusted MCP derived notes.\n",
    )
    .await;

    let (st, comps_integ) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=prod-service",
        Some(&redactor_tok),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let parsed_integ: CompletionsResponse = serde_json::from_value(comps_integ).unwrap();
    let integ_rec = parsed_integ
        .completions
        .iter()
        .find(|r| r.path == "/workspace/outbox/untrusted.md")
        .unwrap();
    assert_eq!(integ_rec.review_status, FileReviewStatus::Ready);
    assert_eq!(parsed_integ.ready_count, Some(1));

    let mut redactor_cfg = RedactorConfig::from_toml_str(&redactor_template).unwrap();
    redactor_cfg.server.url = format!("http://{addr}");
    redactor_cfg.server.cursor_file = Some(cursor_file.clone());
    redactor_cfg.watch.path_mappings = vec![PathMapping {
        sandbox_prefix: "/workspace/outbox".to_string(),
        host_dir: outbox.clone(),
    }];
    let compiled = redactor_cfg.compile().unwrap();
    let mut daemon1 = RedactorDaemon::new(compiled.clone(), &redactor_tok).unwrap();
    // Initial Clean record is treated as AlreadyClean immediately (and excluded from Ready backfill).
    assert_eq!(
        daemon1
            .process_completion(&parsed_v1.completions[0])
            .await
            .unwrap(),
        dbox_redactor::CompletionAction::AlreadyClean
    );
    // Backfill queries `status=Ready`, returning only the integrity-only completion (1 record).
    let processed = daemon1.backfill_once().await.unwrap();
    assert_eq!(processed, 1);

    // Verify integrity-only record was Rejected (NEVER marked Clean) and ready_count is now 0!
    let (st, comps_after1) = send_json_http(
        addr,
        "GET",
        "/v1/operations/completions?workspace_id=prod-service",
        Some(&redactor_tok),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let parsed_after1: CompletionsResponse = serde_json::from_value(comps_after1).unwrap();
    assert_eq!(parsed_after1.ready_count, Some(0));
    let integ_after = parsed_after1
        .completions
        .iter()
        .find(|r| r.path == "/workspace/outbox/untrusted.md")
        .unwrap();
    assert_eq!(integ_after.review_status, FileReviewStatus::Rejected);

    // 3. Restart daemon with the same cursor file; then coder reads `.env` and writes v2 of `summary.md`.
    drop(daemon1);
    let mut daemon2 = RedactorDaemon::new(compiled, &redactor_tok).unwrap();
    assert_eq!(
        daemon2.backfill_once().await.unwrap(),
        0,
        "restarted daemon must not reprocess clean v1 or rejected record"
    );

    let (st, _) = decide_http(
        addr,
        &coder_clean_tok,
        &fs_read_ev(
            "agent-coder-1",
            "prod-service",
            "read-env-v2",
            "/workspace/.env",
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (v2_meta, v2_sha) = write_and_complete_outbox_file(
        addr,
        &coder_clean_tok,
        "agent-coder-1",
        "prod-service",
        "w-tainted-v2",
        &report_path,
        "/workspace/outbox/summary.md",
        b"Updated v2 summary without credentials.\n",
    )
    .await;

    assert_eq!(daemon2.backfill_once().await.unwrap(), 1);
    let (st, v) = decide_http(
        addr,
        &deliverer_tok,
        &fs_read_ev(
            "agent-deliverer-1",
            "prod-service",
            "deliv-read-v2",
            "/workspace/outbox/summary.md",
        ),
        Some(RequestEnvelope {
            file_meta: Some(v2_meta),
            file_content_sha256: Some(v2_sha),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    shutdown_server(svc, tx, handle).await;
}

// ===========================================================================
// 23. Server-side CAS 409 Conflict on competing registry DELETE (agents/resources/roles)
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acceptance_23_server_side_cas_409_on_competing_registry_delete() {
    let deploy_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/dbox-server");
    let deploy_reg = RegistryConfig::from_toml_str(
        &std::fs::read_to_string(deploy_dir.join("registry.toml")).unwrap(),
    )
    .unwrap();
    let deploy_docs = dbox_server::load_policy_dir(&deploy_dir.join("policies")).unwrap();

    let svc = tokio::task::spawn_blocking(move || {
        PdpService::open_with_layered_config(
            PdpConfig {
                db_path: None,
                initial_policy: None,
                override_policy: false,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            SecurityConfig {
                delegation: None,
                registry: Some(deploy_reg),
                legacy_sources: Vec::new(),
                runtime_controls: None,
                ifc_enabled: true,
                approval_key: None,
            },
            ControlPlaneConfig::default(),
            RoRuntimeCacheConfig::default(),
            LayeredBootstrapConfig {
                initial_documents: Some(deploy_docs),
                roles_config: None,
                initial_mcp_schemas: None,
            },
        )
    })
    .await
    .unwrap()
    .unwrap();
    let svc = Arc::new(svc);

    let adm_tok = test_adm_key("cas_delete");
    let auth = AuthConfig {
        admin_token: Some(adm_tok.clone()),
        scoped_tokens: Vec::new(),
    };
    let wait_closed = svc.debug_storage_close_waiter();
    let router = build_router_with_options(Arc::clone(&svc), auth, HttpOptions::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || wait_closed())
            .await
            .unwrap();
    });

    // Seed temporary role, agent, and resource.
    let (st, _) = send_json_http(
        addr,
        "PUT",
        "/v1/registry/roles/temp-cas-role",
        Some(&adm_tok),
        Some(&json!({ "parents": [] })),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = send_json_http(
        addr,
        "PUT",
        "/v1/registry/agents/temp-cas-agent",
        Some(&adm_tok),
        Some(&json!({ "roles": ["temp-cas-role"] })),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = send_json_http(
        addr,
        "PUT",
        "/v1/registry/resources/temp-cas-res",
        Some(&adm_tok),
        Some(&json!({ "match": ["fs:/workspace/cas/**"], "tags": ["res:cas"] })),
    )
    .await;
    assert_eq!(st, 200);

    // Read current generation `stale_gen`, then perform a competing registry update.
    let (st, reg_snap) = send_json_http(addr, "GET", "/v1/registry", Some(&adm_tok), None).await;
    assert_eq!(st, 200);
    let stale_gen = reg_snap["generation"].as_u64().unwrap();

    let (st, _) = send_json_http(
        addr,
        "PUT",
        "/v1/registry/roles/competing-role",
        Some(&adm_tok),
        Some(&json!({ "parents": [], "expected_generation": stale_gen })),
    )
    .await;
    assert_eq!(st, 200);

    // Stale expected_generation on DELETE agent/resource/role MUST return HTTP 409 Conflict!
    for path in [
        format!(
            "/v1/registry/agents/temp-cas-agent?expected_generation={stale_gen}&updated_by=ops&note=stale"
        ),
        format!(
            "/v1/registry/resources/temp-cas-res?expected_generation={stale_gen}&updated_by=ops&note=stale"
        ),
        format!(
            "/v1/registry/roles/temp-cas-role?expected_generation={stale_gen}&updated_by=ops&note=stale"
        ),
    ] {
        let (st, err_v) = send_json_http(addr, "DELETE", &path, Some(&adm_tok), None).await;
        assert_eq!(
            st, 409,
            "stale CAS DELETE {path} must return 409, got {err_v}"
        );
        assert_eq!(err_v["error"]["code"], "POLICY_GENERATION_CONFLICT");
    }

    // Retrying with the fresh generation succeeds cleanly for all three.
    for (offset, path_base) in [
        "/v1/registry/agents/temp-cas-agent",
        "/v1/registry/resources/temp-cas-res",
        "/v1/registry/roles/temp-cas-role",
    ]
    .into_iter()
    .enumerate()
    {
        let cur_gen = stale_gen + 1 + offset as u64;
        let path =
            format!("{path_base}?expected_generation={cur_gen}&updated_by=ops&note=clean-delete");
        let (st, ok_v) = send_json_http(addr, "DELETE", &path, Some(&adm_tok), None).await;
        assert_eq!(st, 200, "fresh CAS DELETE {path} failed: {ok_v}");
        assert_eq!(ok_v["deleted"], true);
    }

    shutdown_server(svc, tx, handle).await;
}

fn find_workspace_bin(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let target_profile_dir = exe.parent()?.parent()?;
    let candidate = target_profile_dir.join(name);
    candidate.is_file().then_some(candidate)
}
