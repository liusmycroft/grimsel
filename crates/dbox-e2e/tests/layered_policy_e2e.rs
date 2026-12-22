use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use dbox_proto::{
    ACTION_FS_READ, ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_NET_CONNECT, ACTION_SHELL_EXEC,
    AgentRolesResponse, AgentsResponse, AuditDecisionsResponse, CreateTokenRequest,
    CreateTokenResponse, DecideRequest, DecideResponse, DecisionKind, DeletePolicyDocumentResponse,
    DeleteResourceGroupResponse, DeleteRoleResponse, FS_READ_OPERATION_TYPE, GetPoliciesResponse,
    KIND_REQUEST, KIND_RESPONSE, ListPolicyDocumentsResponse, ListResourceGroupsResponse,
    ListRolesResponse, NodeIdentity, PolicyBindings, PolicyDocumentDetail, PolicyLayer,
    PutPolicyDocumentResponse, RecordRequest, RegistryConfig, ResourceGroup, ResourceMatcher,
    ResourceMatcherKind, RoleSummary, RollbackPolicyRequest, RollbackPolicyResponse,
    SetAgentRolesRequest, TogglePolicyDocumentRequest, UpsertPolicyDocumentRequest,
    UpsertResourceGroupRequest, UpsertRoleRequest, ValidatePolicyDocumentRequest,
    ValidatePolicyResponse, Value, build_event, entity_value, error_code, event_to_json,
};
use dbox_server::{
    AuthConfig, ControlPlaneConfig, HttpOptions, LayeredBootstrapConfig, PdpConfig, PdpService,
    RetentionConfig, RoRuntimeCacheConfig, RuntimeOptions, ScopedToken, SecurityConfig,
    build_router_with_options, load_policy_dir, parse_roles_config_toml,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

async fn spawn_layered_server(
    pdp_config: PdpConfig,
    security: SecurityConfig,
    ro_runtime: RoRuntimeCacheConfig,
    layered: LayeredBootstrapConfig,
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
            layered,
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

async fn send_json_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&serde_json::Value>,
) -> (u16, serde_json::Value) {
    let body_bytes = body
        .map(|v| serde_json::to_vec(v).expect("serialize request body"))
        .unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    let mut raw = req.into_bytes();
    raw.extend_from_slice(&body_bytes);

    tokio::task::spawn_blocking(move || {
        let mut stream = TcpStream::connect(addr).expect("connect test server");
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .expect("write timeout");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        stream.write_all(&raw).expect("write request");
        stream.flush().expect("flush request");

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).expect("read response");
        let text = String::from_utf8_lossy(&resp);
        let (head, body_str) = text
            .split_once("\r\n\r\n")
            .expect("HTTP response header/body separator");
        let status: u16 = head
            .lines()
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("parse status code");
        let parsed: serde_json::Value = serde_json::from_str(body_str)
            .unwrap_or_else(|err| panic!("expected JSON response, got `{body_str}`: {err}"));
        (status, parsed)
    })
    .await
    .expect("http request task")
}

fn fs_read_event(
    agent: &str,
    group: &str,
    kind: &str,
    req_id: &str,
    path: &str,
) -> serde_json::Value {
    event_to_json(&build_event(
        &NodeIdentity::new(agent, group),
        ACTION_FS_READ,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            (
                "operation",
                entity_value(FS_READ_OPERATION_TYPE, "read_content"),
            ),
        ],
        None,
    ))
}

fn shell_exec_event(agent: &str, group: &str, req_id: &str, command: &str) -> serde_json::Value {
    event_to_json(&build_event(
        &NodeIdentity::new(agent, group),
        ACTION_SHELL_EXEC,
        KIND_REQUEST,
        req_id,
        &[
            ("command", Value::String(command.to_string())),
            ("program", Value::String("sh".to_string())),
            ("arg_count", Value::Int(1)),
            ("cwd", Value::String("/workspace".to_string())),
        ],
        None,
    ))
}

fn http_req_event(
    agent: &str,
    group: &str,
    req_id: &str,
    method: &str,
    host: &str,
    path: &str,
) -> serde_json::Value {
    event_to_json(&build_event(
        &NodeIdentity::new(agent, group),
        ACTION_HTTP_REQUEST,
        KIND_REQUEST,
        req_id,
        &[
            ("host", Value::String(host.to_string())),
            ("port", Value::Int(443)),
            ("method", Value::String(method.to_string())),
            ("path", Value::String(path.to_string())),
            ("body_bytes", Value::Int(16)),
            ("intercepted", Value::Bool(true)),
        ],
        None,
    ))
}

fn net_connect_event(agent: &str, group: &str, req_id: &str, host: &str) -> serde_json::Value {
    event_to_json(&build_event(
        &NodeIdentity::new(agent, group),
        ACTION_NET_CONNECT,
        KIND_REQUEST,
        req_id,
        &[
            ("host", Value::String(host.to_string())),
            ("port", Value::Int(443)),
        ],
        None,
    ))
}

fn mcp_call_event(
    agent: &str,
    group: &str,
    req_id: &str,
    server: &str,
    tool: &str,
) -> serde_json::Value {
    event_to_json(&build_event(
        &NodeIdentity::new(agent, group),
        ACTION_MCP_CALL,
        KIND_REQUEST,
        req_id,
        &[
            ("server", Value::String(server.to_string())),
            ("method", Value::String("tools/call".to_string())),
            ("tool", Value::String(tool.to_string())),
        ],
        None,
    ))
}

#[tokio::test]
async fn e2e_multi_policy_documents_dir_bootstrap_crud_toggle_validate_diff_and_rollback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("layered-docs.redb");
    let policy_dir = dir.path().join("policies");
    std::fs::create_dir_all(policy_dir.join("global")).unwrap();
    std::fs::create_dir_all(policy_dir.join("roles")).unwrap();
    std::fs::create_dir_all(policy_dir.join("workspaces")).unwrap();
    std::fs::create_dir_all(policy_dir.join("resources")).unwrap();

    std::fs::write(
        policy_dir.join("global/00-base.dw"),
        r#"
@id("global_allow_fs_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#,
    )
    .unwrap();
    std::fs::write(
        policy_dir.join("roles/10-role-ops.dw"),
        r#"
@id("ops_shell_exec")
permit (principal in Box::Role::"ops", action == Box::Action::"shell:exec", resource);
"#,
    )
    .unwrap();
    std::fs::write(
        policy_dir.join("workspaces/20-ws-pay.dw"),
        r#"
@id("pay_forbid_tmp")
forbid (principal, action == Box::Action::"fs:read", resource == Box::Resource::"pay-service")
when { context.input.path like "/tmp/*" };
"#,
    )
    .unwrap();
    std::fs::write(
        policy_dir.join("resources/30-res-env.dw"),
        r#"
@id("res_forbid_env")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "*/.env" };
"#,
    )
    .unwrap();

    let initial_documents = load_policy_dir(&policy_dir).expect("load policy dir");
    let auth = AuthConfig {
        admin_token: Some("adm-docs".to_string()),
        scoped_tokens: vec![ScopedToken {
            token: "nod-docs".to_string(),
            agent_id: "agent-1".to_string(),
            group_id: "pay-service".to_string(),
        }],
    };

    let (addr, service, handle, shutdown_tx) = spawn_layered_server(
        PdpConfig {
            db_path: Some(db_path.clone()),
            retention: RetentionConfig::default(),
            ..Default::default()
        },
        SecurityConfig::default(),
        RoRuntimeCacheConfig::default(),
        LayeredBootstrapConfig {
            initial_documents: Some(initial_documents),
            roles_config: None,
            initial_mcp_schemas: None,
        },
        auth.clone(),
    )
    .await;

    // 1. Verify directory bootstrap order across GET /v1/policies/documents and GET /v1/policies.
    let (st, v) = send_json_http(
        addr,
        "GET",
        "/v1/policies/documents",
        Some("adm-docs"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let list: ListPolicyDocumentsResponse = serde_json::from_value(v).unwrap();
    assert_eq!(list.generation, 0);
    let ids: Vec<&str> = list.documents.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["00-base", "10-role-ops", "20-ws-pay", "30-res-env"]
    );

    let (st, v) = send_json_http(addr, "GET", "/v1/policies", Some("nod-docs"), None).await;
    assert_eq!(st, 200);
    let legacy_get: GetPoliciesResponse = serde_json::from_value(v).unwrap();
    assert_eq!(legacy_get.documents.len(), 4);
    let p0 = legacy_get.source.find("00-base").unwrap();
    let p1 = legacy_get.source.find("10-role-ops").unwrap();
    let p2 = legacy_get.source.find("20-ws-pay").unwrap();
    let p3 = legacy_get.source.find("30-res-env").unwrap();
    assert!(p0 < p1 && p1 < p2 && p2 < p3);

    // 2. Seed retained requests so replay_diff can evaluate impact.
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("nod-docs"),
        Some(
            &serde_json::to_value(DecideRequest::new(fs_read_event(
                "agent-1",
                "pay-service",
                KIND_REQUEST,
                "seed-env",
                "/workspace/.env",
            )))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("nod-docs"),
        Some(
            &serde_json::to_value(DecideRequest::new(fs_read_event(
                "agent-1",
                "pay-service",
                KIND_REQUEST,
                "seed-readme",
                "/workspace/README.md",
            )))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 3. Dry-run validate disabling `30-res-env` with replay_diff -> reports 1 newly_allowed.
    let val_req = ValidatePolicyDocumentRequest {
        document_id: "30-res-env".to_string(),
        layer: PolicyLayer::Resource,
        enabled: false,
        priority: 30,
        bindings: PolicyBindings::default(),
        source: r#"
@id("res_forbid_env")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "*/.env" };
"#
        .to_string(),
        delete: false,
        replay_diff: true,
        group_id: Some("pay-service".to_string()),
        max_samples: Some(20),
    };
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/policies/documents/validate",
        Some("adm-docs"),
        Some(&serde_json::to_value(&val_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let val_resp: ValidatePolicyResponse = serde_json::from_value(v).unwrap();
    assert!(val_resp.valid);
    let diff = val_resp.replay_diff.expect("replay diff present");
    assert_eq!(diff.evaluated_requests, 2);
    assert_eq!(diff.newly_allowed, 1);
    assert_eq!(diff.newly_denied, 0);

    // 4. Reject cross-document duplicate @id on PUT /v1/policies/documents/{doc_id}.
    let dup_req = UpsertPolicyDocumentRequest {
        layer: PolicyLayer::Workspace,
        description: Some("duplicate id".to_string()),
        enabled: true,
        priority: 1,
        source: r#"
@id("global_allow_fs_read")
permit (principal, action == Box::Action::"fs:write", resource);
"#
        .to_string(),
        bindings: PolicyBindings::default(),
        expected_generation: Some(0),
        author: Some("admin".to_string()),
        comment: None,
    };
    let (st, err_v) = send_json_http(
        addr,
        "PUT",
        "/v1/policies/documents/dup-doc",
        Some("adm-docs"),
        Some(&serde_json::to_value(&dup_req).unwrap()),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(err_v["error"]["code"], error_code::POLICY_ID_ERROR);

    // 5. Reject stale expected_generation with 409 POLICY_GENERATION_CONFLICT.
    let stale_toggle = TogglePolicyDocumentRequest {
        enabled: false,
        expected_generation: Some(99),
        author: Some("admin".to_string()),
        comment: None,
    };
    let (st, err_v) = send_json_http(
        addr,
        "PATCH",
        "/v1/policies/documents/30-res-env/enabled",
        Some("adm-docs"),
        Some(&serde_json::to_value(&stale_toggle).unwrap()),
    )
    .await;
    assert_eq!(st, 409);
    assert_eq!(
        err_v["error"]["code"],
        error_code::POLICY_GENERATION_CONFLICT
    );

    // 6. Toggle `30-res-env` off (gen 1) -> `.env` now Allowed.
    let toggle_req = TogglePolicyDocumentRequest {
        enabled: false,
        expected_generation: Some(0),
        author: Some("admin".to_string()),
        comment: Some("disable env rule".to_string()),
    };
    let (st, v) = send_json_http(
        addr,
        "PATCH",
        "/v1/policies/documents/30-res-env/enabled",
        Some("adm-docs"),
        Some(&serde_json::to_value(&toggle_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let toggled: PutPolicyDocumentResponse = serde_json::from_value(v).unwrap();
    assert_eq!(toggled.generation, 1);
    assert!(!toggled.document.enabled);

    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("nod-docs"),
        Some(
            &serde_json::to_value(DecideRequest::new(fs_read_event(
                "agent-1",
                "pay-service",
                KIND_REQUEST,
                "after-disable",
                "/workspace/.env",
            )))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 7. Delete `20-ws-pay` (gen 2).
    let (st, v) = send_json_http(
        addr,
        "DELETE",
        "/v1/policies/documents/20-ws-pay?expected_generation=1&author=admin",
        Some("adm-docs"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let del_resp: DeletePolicyDocumentResponse = serde_json::from_value(v).unwrap();
    assert_eq!(del_resp.deleted_id, "20-ws-pay");
    assert_eq!(del_resp.generation, 2);

    // 8. Rollback to generation 0 -> restores all 4 documents including `20-ws-pay` and enabled `30-res-env`!
    let rb_req = RollbackPolicyRequest {
        target_generation: 0,
        expected_generation: Some(2),
        author: Some("admin".to_string()),
        comment: Some("restore initial bundle".to_string()),
    };
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/policies/rollback",
        Some("adm-docs"),
        Some(&serde_json::to_value(&rb_req).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let rb_resp: RollbackPolicyResponse = serde_json::from_value(v).unwrap();
    assert_eq!(rb_resp.generation, 3);
    assert_eq!(rb_resp.restored_from, 0);

    // Restart from disk and verify exact multi-document snapshot and enforcement survived!
    shutdown_server(service, shutdown_tx, handle).await;
    let (addr2, service2, handle2, shutdown_tx2) = spawn_layered_server(
        PdpConfig {
            db_path: Some(db_path),
            retention: RetentionConfig::default(),
            ..Default::default()
        },
        SecurityConfig::default(),
        RoRuntimeCacheConfig::default(),
        LayeredBootstrapConfig::default(),
        auth,
    )
    .await;

    let (st, v) = send_json_http(
        addr2,
        "GET",
        "/v1/policies/documents",
        Some("adm-docs"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let list2: ListPolicyDocumentsResponse = serde_json::from_value(v).unwrap();
    assert_eq!(list2.generation, 3);
    assert_eq!(list2.documents.len(), 4);

    let (st, v) = send_json_http(
        addr2,
        "GET",
        "/v1/policies/documents/30-res-env",
        Some("adm-docs"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let detail: PolicyDocumentDetail = serde_json::from_value(v).unwrap();
    assert!(detail.enabled);

    let (st, v) = send_json_http(
        addr2,
        "POST",
        "/v1/decide",
        Some("nod-docs"),
        Some(
            &serde_json::to_value(DecideRequest::new(fs_read_event(
                "agent-1",
                "pay-service",
                KIND_REQUEST,
                "after-restart-env",
                "/workspace/.env",
            )))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    shutdown_server(service2, shutdown_tx2, handle2).await;
}

#[tokio::test]
async fn e2e_role_hierarchy_workspace_bindings_token_least_privilege_and_anti_spoofing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("roles-e2e.redb");

    let roles_cfg = parse_roles_config_toml(
        r#"
[[roles]]
role_id = "readonly"
description = "Read-only access"
parent_roles = []

[[roles]]
role_id = "reviewer"
description = "Code reviewer"
parent_roles = ["readonly"]

[[roles]]
role_id = "coder"
description = "Code editor and runner"
parent_roles = ["reviewer"]

[[agent_roles]]
agent_id = "agent-dev"
roles = ["reviewer"]

[[agent_roles]]
agent_id = "agent-dev"
group_id = "ws-backend"
roles = ["coder"]
"#,
    )
    .expect("parse bootstrap roles config");

    let policy = r#"
@id("readonly_read")
permit (principal in Box::Role::"readonly", action == Box::Action::"fs:read", resource);

@id("coder_shell")
permit (principal in Box::Role::"coder", action == Box::Action::"shell:exec", resource);
"#;

    let auth = AuthConfig {
        admin_token: Some("adm-roles".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "key-dev-docs".to_string(),
                agent_id: "agent-dev".to_string(),
                group_id: "ws-docs".to_string(),
            },
            ScopedToken {
                token: "key-dev-backend".to_string(),
                agent_id: "agent-dev".to_string(),
                group_id: "ws-backend".to_string(),
            },
            ScopedToken {
                token: "key-guest-docs".to_string(),
                agent_id: "agent-guest".to_string(),
                group_id: "ws-docs".to_string(),
            },
        ],
    };

    let (addr, service, handle, shutdown_tx) = spawn_layered_server(
        PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: Some(policy.to_string()),
            ..Default::default()
        },
        SecurityConfig::default(),
        RoRuntimeCacheConfig::default(),
        LayeredBootstrapConfig {
            initial_documents: None,
            roles_config: Some(roles_cfg),
            initial_mcp_schemas: None,
        },
        auth.clone(),
    )
    .await;

    // 1. Verify GET /v1/roles returns bootstrapped hierarchy and bindings.
    let (st, v) = send_json_http(addr, "GET", "/v1/roles", Some("adm-roles"), None).await;
    assert_eq!(st, 200);
    let listed: ListRolesResponse = serde_json::from_value(v).unwrap();
    assert_eq!(listed.roles.len(), 3);
    assert_eq!(listed.bindings.len(), 2);

    // 2. Reject cyclic inheritance (readonly -> coder) and unknown parent.
    let (st, _) = send_json_http(
        addr,
        "PUT",
        "/v1/roles/readonly",
        Some("adm-roles"),
        Some(
            &serde_json::to_value(UpsertRoleRequest {
                description: Some("bad cycle".to_string()),
                parent_roles: vec!["coder".to_string()],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 400);

    let (st, _) = send_json_http(
        addr,
        "PUT",
        "/v1/roles/lead",
        Some("adm-roles"),
        Some(
            &serde_json::to_value(UpsertRoleRequest {
                description: Some("Lead".to_string()),
                parent_roles: vec!["nonexistent".to_string()],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 400);

    // 3. Create valid role `lead -> coder` via PUT /v1/roles/lead.
    let (st, v) = send_json_http(
        addr,
        "PUT",
        "/v1/roles/lead",
        Some("adm-roles"),
        Some(
            &serde_json::to_value(UpsertRoleRequest {
                description: Some("Tech lead".to_string()),
                parent_roles: vec!["coder".to_string()],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let lead: RoleSummary = serde_json::from_value(v).unwrap();
    assert_eq!(lead.role_id, "lead");
    assert_eq!(lead.parent_roles, vec!["coder".to_string()]);

    // 4. Verify transitive inheritance & workspace isolation:
    //    `agent-dev` in `ws-docs` has global `reviewer` -> inherits `readonly` (Allow fs:read), NOT `coder` (Deny shell:exec).
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("key-dev-docs"),
        Some(
            &serde_json::to_value(DecideRequest::new(fs_read_event(
                "agent-dev",
                "ws-docs",
                KIND_REQUEST,
                "dev-read-docs",
                "/workspace/doc.md",
            )))
            .unwrap(),
        ),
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
        Some("key-dev-docs"),
        Some(
            &serde_json::to_value(DecideRequest::new(shell_exec_event(
                "agent-dev",
                "ws-docs",
                "dev-shell-docs",
                "cargo test",
            )))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    //    In `ws-backend`, `agent-dev` has `coder` -> Allow shell:exec.
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("key-dev-backend"),
        Some(
            &serde_json::to_value(DecideRequest::new(shell_exec_event(
                "agent-dev",
                "ws-backend",
                "dev-shell-backend",
                "cargo test",
            )))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Allow
    );

    // 5. Issue a dynamic Bearer token restricted to `roles: ["readonly"]` (least-privilege).
    let (st, _) = send_json_http(
        addr,
        "POST",
        "/v1/tokens",
        Some("adm-roles"),
        Some(
            &serde_json::to_value(CreateTokenRequest {
                agent_id: "agent-dev".to_string(),
                group_id: "ws-backend".to_string(),
                ambient: true,
                require_delegation: None,
                ttl_secs: Some(3600),
                note: Some("bad role".to_string()),
                roles: vec!["ghost-role".to_string()],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 400);

    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/tokens",
        Some("adm-roles"),
        Some(
            &serde_json::to_value(CreateTokenRequest {
                agent_id: "agent-dev".to_string(),
                group_id: "ws-backend".to_string(),
                ambient: true,
                require_delegation: None,
                ttl_secs: Some(3600),
                note: Some("narrow-readonly".to_string()),
                roles: vec!["readonly".to_string()],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let narrow_tok: CreateTokenResponse = serde_json::from_value(v).unwrap();
    assert_eq!(narrow_tok.roles, vec!["readonly".to_string()]);

    // Using the narrow token in `ws-backend`: fs:read Allowed, shell:exec Denied!
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some(&narrow_tok.token),
        Some(
            &serde_json::to_value(DecideRequest::new(fs_read_event(
                "agent-dev",
                "ws-backend",
                KIND_REQUEST,
                "narrow-read",
                "/workspace/src/main.rs",
            )))
            .unwrap(),
        ),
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
        Some(&narrow_tok.token),
        Some(
            &serde_json::to_value(DecideRequest::new(shell_exec_event(
                "agent-dev",
                "ws-backend",
                "narrow-shell",
                "rm -rf /",
            )))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // 6. Anti-spoofing: reject caller-supplied `event.entities` / `event.parents` on decide & record.
    let spoof_decide = event_to_json(
        &build_event(
            &NodeIdentity::new("agent-guest", "ws-docs"),
            ACTION_SHELL_EXEC,
            KIND_REQUEST,
            "spoof-d",
            &[
                ("command", Value::String("id".to_string())),
                ("program", Value::String("id".to_string())),
                ("arg_count", Value::Int(0)),
                ("cwd", Value::String("/workspace".to_string())),
            ],
            None,
        )
        .into_builder()
        .parents_for(
            dbox_proto::PRINCIPAL_TYPE,
            "agent-guest",
            [(dbox_proto::ROLE_TYPE, "coder")],
        )
        .build(),
    );
    let (st, err_v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("key-guest-docs"),
        Some(&serde_json::to_value(DecideRequest::new(spoof_decide)).unwrap()),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(
        err_v["error"]["code"],
        error_code::SELF_REPORTED_CONTEXT_FORBIDDEN
    );

    let mut spoof_record = fs_read_event(
        "agent-guest",
        "ws-docs",
        KIND_RESPONSE,
        "spoof-r",
        "/workspace/x",
    );
    spoof_record["entities"] = serde_json::json!({ "Box::Role::\"coder\"": {} });
    let (st, err_v) = send_json_http(
        addr,
        "POST",
        "/v1/record",
        Some("key-guest-docs"),
        Some(&serde_json::to_value(RecordRequest::new(spoof_record)).unwrap()),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(
        err_v["error"]["code"],
        error_code::SELF_REPORTED_CONTEXT_FORBIDDEN
    );

    // 7. Replay diff evaluates role-based rules using authoritative RoleStore edges!
    let val_role_doc = ValidatePolicyDocumentRequest {
        document_id: "default".to_string(),
        layer: PolicyLayer::Global,
        enabled: true,
        priority: 0,
        bindings: PolicyBindings::default(),
        source: r#"
@id("readonly_read")
permit (principal in Box::Role::"readonly", action == Box::Action::"fs:read", resource);

@id("lead_only_shell")
permit (principal in Box::Role::"lead", action == Box::Action::"shell:exec", resource);
"#
        .to_string(),
        delete: false,
        replay_diff: true,
        group_id: Some("ws-backend".to_string()),
        max_samples: Some(20),
    };
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/policies/documents/validate",
        Some("adm-roles"),
        Some(&serde_json::to_value(&val_role_doc).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    let val_resp: ValidatePolicyResponse = serde_json::from_value(v).unwrap();
    assert!(val_resp.valid);
    let diff = val_resp.replay_diff.expect("role replay diff");
    assert!(diff.newly_denied >= 1);

    // 8. Verify GET /v1/agents and GET /v1/audit/decisions expose effective roles.
    let (st, v) = send_json_http(
        addr,
        "GET",
        "/v1/agents?group_id=ws-backend",
        Some("adm-roles"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let agents: AgentsResponse = serde_json::from_value(v).unwrap();
    let dev = agents
        .agents
        .iter()
        .find(|a| a.agent_id == "agent-dev")
        .expect("agent-dev present");
    assert_eq!(
        dev.roles,
        vec![
            "coder".to_string(),
            "readonly".to_string(),
            "reviewer".to_string()
        ]
    );

    let (st, v) = send_json_http(
        addr,
        "GET",
        "/v1/audit/decisions?group_id=ws-backend&agent_id=agent-dev",
        Some("adm-roles"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let audit: AuditDecisionsResponse = serde_json::from_value(v).unwrap();
    let backend_shell = audit
        .items
        .iter()
        .find(|r| r.request_id == "dev-shell-backend")
        .expect("backend shell audit");
    assert_eq!(
        backend_shell.roles,
        vec![
            "coder".to_string(),
            "readonly".to_string(),
            "reviewer".to_string()
        ]
    );
    let narrow_audit = audit
        .items
        .iter()
        .find(|r| r.request_id == "narrow-shell")
        .expect("narrow shell audit");
    assert_eq!(narrow_audit.roles, vec!["readonly".to_string()]);

    // 9. Update agent roles and delete role `lead`, then restart and verify durability.
    let (st, v) = send_json_http(
        addr,
        "PUT",
        "/v1/agents/agent-lead/roles",
        Some("adm-roles"),
        Some(
            &serde_json::to_value(SetAgentRolesRequest {
                roles: vec!["lead".to_string()],
                group_id: None,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let lead_roles: AgentRolesResponse = serde_json::from_value(v).unwrap();
    assert_eq!(lead_roles.global_roles, vec!["lead".to_string()]);

    let (st, v) = send_json_http(addr, "DELETE", "/v1/roles/lead", Some("adm-roles"), None).await;
    assert_eq!(st, 200);
    let del_role: DeleteRoleResponse = serde_json::from_value(v).unwrap();
    assert!(del_role.deleted);
    assert_eq!(del_role.detached_bindings, 1);

    shutdown_server(service, shutdown_tx, handle).await;
    let (addr2, service2, handle2, shutdown_tx2) = spawn_layered_server(
        PdpConfig {
            db_path: Some(db_path),
            ..Default::default()
        },
        SecurityConfig::default(),
        RoRuntimeCacheConfig::default(),
        LayeredBootstrapConfig::default(),
        auth,
    )
    .await;

    let (st, v) = send_json_http(addr2, "GET", "/v1/roles", Some("adm-roles"), None).await;
    assert_eq!(st, 200);
    let after_restart: ListRolesResponse = serde_json::from_value(v).unwrap();
    assert_eq!(after_restart.roles.len(), 3);
    assert!(after_restart.roles.iter().all(|r| r.role_id != "lead"));

    let (st, v) = send_json_http(
        addr2,
        "GET",
        "/v1/agents/agent-lead/roles",
        Some("adm-roles"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let lead_after: AgentRolesResponse = serde_json::from_value(v).unwrap();
    assert!(lead_after.global_roles.is_empty());

    shutdown_server(service2, shutdown_tx2, handle2).await;
}

#[tokio::test]
async fn e2e_dynamic_resource_groups_pure_dogwood_ifc_taint_and_ro_runtime_cache_guard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pure_db = dir.path().join("res-pure.redb");
    let ifc_db = dir.path().join("res-ifc.redb");

    let pure_policy = r#"
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);

@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);

@id("allow_net")
permit (principal, action == Box::Action::"net:connect", resource);

@id("allow_mcp")
permit (principal, action == Box::Action::"mcp:call", resource);

@id("deny_tagged_resources")
forbid (principal, action, resource)
when {
    context has dbox && context.dbox has res_tags && (
        context.dbox.res_tags.contains("res:migrations") ||
        context.dbox.res_tags.contains("res:blocked-host") ||
        context.dbox.res_tags.contains("res:prod-api-write") ||
        context.dbox.res_tags.contains("res:prod-mcp")
    )
};
"#;

    let auth = AuthConfig {
        admin_token: Some("adm-res".to_string()),
        scoped_tokens: vec![
            ScopedToken {
                token: "nod-res".to_string(),
                agent_id: "agent-1".to_string(),
                group_id: "g1".to_string(),
            },
            ScopedToken {
                token: "key-agent-pii".to_string(),
                agent_id: "agent-pii".to_string(),
                group_id: "g1".to_string(),
            },
            ScopedToken {
                token: "key-agent-web".to_string(),
                agent_id: "agent-web".to_string(),
                group_id: "g1".to_string(),
            },
        ],
    };
    let ro_cfg = RoRuntimeCacheConfig {
        prefixes: vec!["/usr/lib/".to_string()],
    };

    // --- Part A: Pure Dogwood server (no IFC) enforcing all 4 matcher kinds + ro_runtime guard ---
    let (addr, service, handle, shutdown_tx) = spawn_layered_server(
        PdpConfig {
            db_path: Some(pure_db.clone()),
            initial_policy: Some(pure_policy.to_string()),
            ..Default::default()
        },
        SecurityConfig::default(),
        ro_cfg.clone(),
        LayeredBootstrapConfig::default(),
        auth.clone(),
    )
    .await;

    let groups_to_create = [
        (
            "migrations",
            UpsertResourceGroupRequest {
                description: Some("SQL migrations".to_string()),
                enabled: true,
                tags: vec!["res:migrations".to_string()],
                conf_tags: Vec::new(),
                integ_tags: Vec::new(),
                matchers: vec![ResourceMatcher {
                    kind: ResourceMatcherKind::FsPath,
                    pattern: "/workspace/migrations/*".to_string(),
                    tool_pattern: None,
                    method: None,
                    url_path_pattern: None,
                }],
            },
        ),
        (
            "blocked-net",
            UpsertResourceGroupRequest {
                description: Some("Blocked internal host".to_string()),
                enabled: true,
                tags: vec!["res:blocked-host".to_string()],
                conf_tags: Vec::new(),
                integ_tags: Vec::new(),
                matchers: vec![ResourceMatcher {
                    kind: ResourceMatcherKind::HttpHost,
                    pattern: "*.internal.corp".to_string(),
                    tool_pattern: None,
                    method: None,
                    url_path_pattern: None,
                }],
            },
        ),
        (
            "prod-api",
            UpsertResourceGroupRequest {
                description: Some("Prod API POST".to_string()),
                enabled: true,
                tags: vec!["res:prod-api-write".to_string()],
                conf_tags: Vec::new(),
                integ_tags: Vec::new(),
                matchers: vec![ResourceMatcher {
                    kind: ResourceMatcherKind::HttpUrl,
                    pattern: "api.prod.example".to_string(),
                    tool_pattern: None,
                    method: Some("POST".to_string()),
                    url_path_pattern: Some("/v1/payments/*".to_string()),
                }],
            },
        ),
        (
            "prod-mcp",
            UpsertResourceGroupRequest {
                description: Some("Prod MCP tools".to_string()),
                enabled: true,
                tags: vec!["res:prod-mcp".to_string()],
                conf_tags: Vec::new(),
                integ_tags: Vec::new(),
                matchers: vec![ResourceMatcher {
                    kind: ResourceMatcherKind::McpServer,
                    pattern: "db-*".to_string(),
                    tool_pattern: Some("drop_*".to_string()),
                    method: None,
                    url_path_pattern: None,
                }],
            },
        ),
    ];

    for (gid, req) in groups_to_create {
        let (st, v) = send_json_http(
            addr,
            "PUT",
            &format!("/v1/resources/groups/{gid}"),
            Some("adm-res"),
            Some(&serde_json::to_value(&req).unwrap()),
        )
        .await;
        assert_eq!(st, 200, "create resource group {gid}");
        let created: ResourceGroup = serde_json::from_value(v).unwrap();
        assert_eq!(created.id, gid);
    }

    let (st, v) = send_json_http(addr, "GET", "/v1/resources/groups", Some("adm-res"), None).await;
    assert_eq!(st, 200);
    let listed: ListResourceGroupsResponse = serde_json::from_value(v).unwrap();
    assert_eq!(listed.groups.len(), 4);

    // 1. fs_path -> Deny migrations, Allow src.
    for (req_id, path, expected) in [
        (
            "fs-mig",
            "/workspace/migrations/002.sql",
            DecisionKind::Deny,
        ),
        ("fs-src", "/workspace/src/main.rs", DecisionKind::Allow),
    ] {
        let (st, v) = send_json_http(
            addr,
            "POST",
            "/v1/decide",
            Some("nod-res"),
            Some(
                &serde_json::to_value(DecideRequest::new(fs_read_event(
                    "agent-1",
                    "g1",
                    KIND_REQUEST,
                    req_id,
                    path,
                )))
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            expected
        );
    }

    // 2. http_host on net:connect -> Deny *.internal.corp, Allow public.example.
    for (req_id, host, expected) in [
        ("net-int", "vault.internal.corp", DecisionKind::Deny),
        ("net-pub", "public.example", DecisionKind::Allow),
    ] {
        let (st, v) = send_json_http(
            addr,
            "POST",
            "/v1/decide",
            Some("nod-res"),
            Some(
                &serde_json::to_value(DecideRequest::new(net_connect_event(
                    "agent-1", "g1", req_id, host,
                )))
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            expected
        );
    }

    // 3. http_url -> Deny POST /v1/payments/charge, Allow GET /v1/payments/charge.
    for (req_id, method, expected) in [
        ("http-post", "POST", DecisionKind::Deny),
        ("http-get", "GET", DecisionKind::Allow),
    ] {
        let (st, v) = send_json_http(
            addr,
            "POST",
            "/v1/decide",
            Some("nod-res"),
            Some(
                &serde_json::to_value(DecideRequest::new(http_req_event(
                    "agent-1",
                    "g1",
                    req_id,
                    method,
                    "api.prod.example",
                    "/v1/payments/charge",
                )))
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            expected
        );
    }

    // 4. mcp_server -> Deny db-main/drop_table, Allow db-main/list_tables.
    for (req_id, tool, expected) in [
        ("mcp-drop", "drop_table", DecisionKind::Deny),
        ("mcp-list", "list_tables", DecisionKind::Allow),
    ] {
        let (st, v) = send_json_http(
            addr,
            "POST",
            "/v1/decide",
            Some("nod-res"),
            Some(
                &serde_json::to_value(DecideRequest::new(mcp_call_event(
                    "agent-1", "g1", req_id, "db-main", tool,
                )))
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_value::<DecideResponse>(v)
                .unwrap()
                .decision,
            expected
        );
    }

    // 5. Because pure_policy references `res_tags`, ro_runtime_cacheable MUST be false on /usr/lib/.
    let (st, v) = send_json_http(
        addr,
        "POST",
        "/v1/decide",
        Some("nod-res"),
        Some(
            &serde_json::to_value(DecideRequest::new(fs_read_event(
                "agent-1",
                "g1",
                KIND_REQUEST,
                "ro-check",
                "/usr/lib/libc.so",
            )))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    let ro_resp: DecideResponse = serde_json::from_value(v).unwrap();
    assert_eq!(ro_resp.decision, DecisionKind::Allow);
    assert!(!ro_resp.ro_runtime_cacheable);

    // 6. Audit log captures `resource_tags`.
    let (st, v) = send_json_http(
        addr,
        "GET",
        "/v1/audit/decisions?group_id=g1",
        Some("adm-res"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let audit: AuditDecisionsResponse = serde_json::from_value(v).unwrap();
    let mig_rec = audit
        .items
        .iter()
        .find(|r| r.request_id == "fs-mig")
        .expect("audit record for fs-mig");
    assert_eq!(mig_rec.resource_tags, vec!["res:migrations".to_string()]);

    // Delete one group, restart, verify remaining 3 groups survive restart.
    let (st, v) = send_json_http(
        addr,
        "DELETE",
        "/v1/resources/groups/prod-mcp",
        Some("adm-res"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        serde_json::from_value::<DeleteResourceGroupResponse>(v)
            .unwrap()
            .deleted
    );

    shutdown_server(service, shutdown_tx, handle).await;
    let (addr_re, service_re, handle_re, shutdown_re) = spawn_layered_server(
        PdpConfig {
            db_path: Some(pure_db),
            ..Default::default()
        },
        SecurityConfig::default(),
        ro_cfg.clone(),
        LayeredBootstrapConfig::default(),
        auth.clone(),
    )
    .await;
    let (st, v) = send_json_http(
        addr_re,
        "GET",
        "/v1/resources/groups",
        Some("adm-res"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<ListResourceGroupsResponse>(v)
            .unwrap()
            .groups
            .len(),
        3
    );
    shutdown_server(service_re, shutdown_re, handle_re).await;

    // --- Part B: IFC-enabled server merging dynamic conf_tags & integ_tags into TaintManager ---
    let ifc_policy = r#"
@id("allow_all_for_ifc")
permit (principal, action, resource);

@id("forbid_exfil_conf")
forbid (principal, action == Box::Action::"http:request", resource)
when {
    context has dbox &&
    !context.dbox.payload_conf_classes.isEmpty() &&
    context.input.host like "*.exfil.example"
};

@id("forbid_untrusted_shell")
forbid (principal, action == Box::Action::"shell:exec", resource)
when {
    context has dbox &&
    !context.dbox.integ_classes.isEmpty()
};
"#;
    let (addr_ifc, svc_ifc, handle_ifc, tx_ifc) = spawn_layered_server(
        PdpConfig {
            db_path: Some(ifc_db),
            initial_policy: Some(ifc_policy.to_string()),
            ..Default::default()
        },
        SecurityConfig {
            delegation: None,
            registry: Some(RegistryConfig::default()),
            legacy_sources: Vec::new(),
            runtime_controls: None,
            ifc_enabled: true,
            approval_key: None,
        },
        ro_cfg,
        LayeredBootstrapConfig::default(),
        auth,
    )
    .await;

    let (st, _) = send_json_http(
        addr_ifc,
        "PUT",
        "/v1/resources/groups/dyn-pii",
        Some("adm-res"),
        Some(
            &serde_json::to_value(UpsertResourceGroupRequest {
                description: Some("Dynamic PII files".to_string()),
                enabled: true,
                tags: vec!["res:pii".to_string()],
                conf_tags: vec!["secret:dyn-pii".to_string()],
                integ_tags: Vec::new(),
                matchers: vec![ResourceMatcher {
                    kind: ResourceMatcherKind::FsPath,
                    pattern: "/workspace/customers/*".to_string(),
                    tool_pattern: None,
                    method: None,
                    url_path_pattern: None,
                }],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = send_json_http(
        addr_ifc,
        "PUT",
        "/v1/resources/groups/untrusted-feed",
        Some("adm-res"),
        Some(
            &serde_json::to_value(UpsertResourceGroupRequest {
                description: Some("Untrusted external web feed".to_string()),
                enabled: true,
                tags: vec!["res:ext-feed".to_string()],
                conf_tags: Vec::new(),
                integ_tags: vec!["untrusted:web".to_string()],
                matchers: vec![ResourceMatcher {
                    kind: ResourceMatcherKind::HttpHost,
                    pattern: "feed.untrusted.example".to_string(),
                    tool_pattern: None,
                    method: None,
                    url_path_pattern: None,
                }],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);

    // Agent-A reads dynamic PII file -> Allowed, becomes tainted, then exfil HTTP is Denied!
    let (st, v) = send_json_http(
        addr_ifc,
        "POST",
        "/v1/decide",
        Some("key-agent-pii"),
        Some(
            &serde_json::to_value(DecideRequest::new(fs_read_event(
                "agent-pii",
                "g1",
                KIND_REQUEST,
                "ifc-pii-read",
                "/workspace/customers/records.csv",
            )))
            .unwrap(),
        ),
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
        addr_ifc,
        "POST",
        "/v1/decide",
        Some("key-agent-pii"),
        Some(
            &serde_json::to_value(DecideRequest::new(http_req_event(
                "agent-pii",
                "g1",
                "ifc-pii-exfil",
                "POST",
                "drop.exfil.example",
                "/upload",
            )))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    // Agent-B fetches from dynamic untrusted HTTP feed -> receives integ_tags, then shell:exec is Denied!
    let (st, v) = send_json_http(
        addr_ifc,
        "POST",
        "/v1/decide",
        Some("key-agent-web"),
        Some(
            &serde_json::to_value(DecideRequest::new(http_req_event(
                "agent-web",
                "g1",
                "ifc-web-fetch",
                "GET",
                "feed.untrusted.example",
                "/rss",
            )))
            .unwrap(),
        ),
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
        addr_ifc,
        "POST",
        "/v1/decide",
        Some("key-agent-web"),
        Some(
            &serde_json::to_value(DecideRequest::new(shell_exec_event(
                "agent-web",
                "g1",
                "ifc-web-shell",
                "sh -c payload",
            )))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<DecideResponse>(v)
            .unwrap()
            .decision,
        DecisionKind::Deny
    );

    shutdown_server(svc_ifc, tx_ifc, handle_ifc).await;
}
