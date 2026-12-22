//! Tests for server-issued `ro_runtime_cacheable` decisions, the standalone example
//! `examples/standalone-policy.dw`, and per-group retention capacity behavior observed through [`PdpService`].

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use super::*;
use dbox_proto::{
    ACTION_FS_WRITE, FS_READ_OPERATION_TYPE, FS_WRITE_OPERATION_TYPE, KIND_REQUEST, NodeIdentity,
    build_event, entity_value, event_to_json,
};

const DEPLOY_POLICY: &str = include_str!("../../../examples/standalone-policy.dw");
const DEPLOY_REGISTRY: &str = include_str!("../../../deploy/dbox-server/registry.toml");
const LIBC: &str = "/usr/lib/x86_64-linux-gnu/libc.so.6";

const PERMISSIVE_FS_POLICY: &str = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("allow_write")
permit (principal, action == Box::Action::"fs:write", resource);
"#;

fn fs_read_json(agent: &str, group: &str, req_id: &str, op: &str, path: &str) -> serde_json::Value {
    event_to_json(&build_event(
        &NodeIdentity::new(agent, group),
        ACTION_FS_READ,
        KIND_REQUEST,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            ("operation", entity_value(FS_READ_OPERATION_TYPE, op)),
        ],
        None,
    ))
}

fn fs_write_json(agent: &str, group: &str, req_id: &str, path: &str) -> serde_json::Value {
    event_to_json(&build_event(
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
    ))
}

fn http_json(agent: &str, group: &str, req_id: &str, host: &str) -> serde_json::Value {
    event_to_json(&build_event(
        &NodeIdentity::new(agent, group),
        ACTION_HTTP_REQUEST,
        KIND_REQUEST,
        req_id,
        &[
            ("host", Value::String(host.to_string())),
            ("port", Value::Int(443)),
            ("method", Value::String("POST".to_string())),
            ("path", Value::String("/upload".to_string())),
            ("body_bytes", Value::Int(64)),
            ("intercepted", Value::Bool(true)),
        ],
        Some(&[("status", Value::Int(200))]),
    ))
}

fn open_service(
    policy: &str,
    registry: Option<RegistryConfig>,
    options: RuntimeOptions,
    ro_runtime: RoRuntimeCacheConfig,
) -> PdpService {
    let ifc_enabled = registry.is_some();
    PdpService::open_with_ro_runtime_cache(
        PdpConfig {
            initial_policy: Some(policy.to_string()),
            ..PdpConfig::default()
        },
        options,
        SecurityConfig {
            delegation: None,
            registry,
            ifc_enabled,
            ..SecurityConfig::default()
        },
        ControlPlaneConfig::default(),
        ro_runtime,
    )
    .expect("open PDP service")
}

fn deploy_registry() -> RegistryConfig {
    parse_registry_config_toml(DEPLOY_REGISTRY).expect("deploy registry.toml parses")
}

fn decide(service: &PdpService, event: serde_json::Value) -> DecideResponse {
    service
        .decide(DecideRequest::new(event))
        .expect("decide succeeds")
}

fn read(service: &PdpService, req_id: &str, op: &str, path: &str) -> DecideResponse {
    decide(service, fs_read_json("agent-a", "g1", req_id, op, path))
}

#[test]
fn ro_runtime_config_defaults_validation_and_coverage() {
    let cfg = RoRuntimeCacheConfig::default();
    assert_eq!(
        cfg.prefixes,
        vec![
            "/lib/",
            "/lib64/",
            "/usr/lib/",
            "/usr/lib64/",
            "/usr/share/",
            "/etc/ld.so.cache"
        ]
    );
    assert!(cfg.validate().is_ok());
    assert!(RoRuntimeCacheConfig::disabled().prefixes.is_empty());

    for covered in [
        LIBC,
        "/lib/ld-linux-x86-64.so.2",
        "/lib64/ld-linux-x86-64.so.2",
        "/usr/lib64/libz.so.1",
        "/usr/share/zoneinfo/UTC",
        "/etc/ld.so.cache",
    ] {
        assert!(cfg.covers(covered), "{covered} must be covered");
    }
    for uncovered in [
        "/usr/lib",
        "/usr/lib/",
        "/usr/libexec/sudo",
        "/usr/lib/../../etc/shadow",
        "/usr/lib/./libc.so.6",
        "/usr/lib//libc.so.6",
        "/etc/ld.so.cache.bak",
        "/etc/ld.so.conf",
        "/etc/shadow",
        "/etc/ssh/ssh_host_rsa_key",
        "/workspace/a.txt",
        "/workspace/.env",
        "~/proj/a.txt",
        "/tmp/x",
        "usr/lib/libc.so.6",
    ] {
        assert!(!cfg.covers(uncovered), "{uncovered} must not be covered");
    }

    for bad in [
        "/",
        "//",
        "/etc/",
        "/etc",
        "/usr/",
        "relative/lib/",
        "/usr/lib/../",
        "/usr/./lib/",
        "/usr//lib/",
        "/usr/lib//",
        "/usr/lib/*",
        "/tmp/",
        "/workspace/",
        "/home/",
        "/root/",
        "/etc/ssh/",
        "/etc/shadow",
        "/etc/sudoers.d/",
        "/var/lib/",
        "/proc/self/",
        "/dev/",
        "~/lib/",
    ] {
        let cfg = RoRuntimeCacheConfig {
            prefixes: vec![bad.to_string()],
        };
        assert!(cfg.validate().is_err(), "{bad} must be rejected");
    }
    let custom = RoRuntimeCacheConfig {
        prefixes: vec![
            "/opt/runtime/lib/".to_string(),
            "/etc/ld.so.cache".to_string(),
        ],
    };
    assert!(custom.validate().is_ok());
    assert!(custom.covers("/opt/runtime/lib/libpython3.so"));
    assert!(!custom.covers(LIBC));
}

#[test]
fn ro_runtime_invalid_config_fails_service_open() {
    let err = PdpService::open_with_ro_runtime_cache(
        PdpConfig {
            initial_policy: Some(PERMISSIVE_FS_POLICY.to_string()),
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        SecurityConfig::default(),
        ControlPlaneConfig::default(),
        RoRuntimeCacheConfig {
            prefixes: vec!["/".to_string()],
        },
    )
    .err()
    .expect("root prefix must fail closed at startup");
    assert!(matches!(err, PdpError::Policy(_)));
}

#[test]
fn temporal_keyword_scanner_ignores_comments_and_strings() {
    assert!(source_mentions_temporal_keyword(
        "forbid (principal, action, resource) when temporal { formerly within 1s x };"
    ));
    assert!(!source_mentions_temporal_keyword(
        "// formerly within\n@description(\"formerly within since\")\npermit (principal, action, resource);"
    ));
    assert!(!source_mentions_temporal_keyword(
        "/* temporal formerly */ permit (principal, action, resource);"
    ));
    assert!(!source_mentions_temporal_keyword(DEPLOY_POLICY));
}

#[test]
fn ro_runtime_cacheable_positive_and_negative_matrix_without_ifc() {
    let service = open_service(
        PERMISSIVE_FS_POLICY,
        None,
        RuntimeOptions::default(),
        RoRuntimeCacheConfig::default(),
    );

    let libc = read(&service, "r1", "read_content", LIBC);
    assert_eq!(libc.decision, DecisionKind::Allow);
    assert!(libc.ro_runtime_cacheable);
    assert!(read(&service, "r2", "read_content", "/etc/ld.so.cache").ro_runtime_cacheable);
    assert!(read(&service, "r3", "enumerate", "/usr/lib/x86_64-linux-gnu").ro_runtime_cacheable);
    assert!(read(&service, "r4", "read_content", "/usr/share/zoneinfo/UTC").ro_runtime_cacheable);

    for (idx, (op, path)) in [
        ("read_content", "/workspace/.env"),
        ("read_content", "/workspace/a.txt"),
        ("read_content", "~/proj/a.txt"),
        ("read_content", "/etc/shadow"),
        ("read_content", "/etc/ssh/ssh_host_rsa_key"),
        ("read_content", "/tmp/build.log"),
        ("read_content", "/usr/lib/../../etc/shadow"),
        ("read_content", "/usr/lib/x86_64-linux-gnu/../libc.so.6"),
        ("read_content", "/usr/lib/./x86_64-linux-gnu/libc.so.6"),
        ("read_content", "/usr/lib//x86_64-linux-gnu/libc.so.6"),
        ("read_content", "/usr/lib"),
        ("read_metadata", LIBC),
        ("read_link", LIBC),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = read(&service, &format!("neg-{idx}"), op, path);
        assert_eq!(resp.decision, DecisionKind::Allow, "{op} {path}");
        assert!(
            !resp.ro_runtime_cacheable,
            "{op} {path} must not be cacheable"
        );
    }

    let write = decide(&service, fs_write_json("agent-a", "g1", "w1", LIBC));
    assert_eq!(write.decision, DecisionKind::Allow);
    assert!(!write.ro_runtime_cacheable);

    let json = serde_json::to_value(read(&service, "r5", "read_content", "/workspace/a.txt"))
        .expect("serialize decide response");
    assert!(json.get("ro_runtime_cacheable").is_none());
    let json = serde_json::to_value(read(&service, "r6", "read_content", LIBC))
        .expect("serialize decide response");
    assert_eq!(json["ro_runtime_cacheable"], serde_json::json!(true));
}

#[test]
fn ro_runtime_cacheable_is_false_for_denied_reads() {
    let service = open_service(
        r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("deny_libc")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "/usr/lib/x86_64-linux-gnu/libc*" };
"#,
        None,
        RuntimeOptions::default(),
        RoRuntimeCacheConfig::default(),
    );
    let denied = read(&service, "d1", "read_content", LIBC);
    assert_eq!(denied.decision, DecisionKind::Deny);
    assert!(!denied.ro_runtime_cacheable);

    let default_deny = open_service(
        r#"permit (principal, action == Box::Action::"fs:read", resource) when { context.input.path like "/workspace/*" };"#,
        None,
        RuntimeOptions::default(),
        RoRuntimeCacheConfig::default(),
    );
    let resp = read(&default_deny, "d2", "read_content", LIBC);
    assert_eq!(resp.decision, DecisionKind::Deny);
    assert!(!resp.ro_runtime_cacheable);
}

#[test]
fn ro_runtime_cacheable_is_false_when_disabled_or_prefix_not_configured() {
    let disabled = open_service(
        PERMISSIVE_FS_POLICY,
        None,
        RuntimeOptions::default(),
        RoRuntimeCacheConfig::disabled(),
    );
    assert!(!read(&disabled, "x1", "read_content", LIBC).ro_runtime_cacheable);

    let custom = open_service(
        PERMISSIVE_FS_POLICY,
        None,
        RuntimeOptions::default(),
        RoRuntimeCacheConfig {
            prefixes: vec!["/opt/runtime/lib/".to_string()],
        },
    );
    assert!(!read(&custom, "x2", "read_content", LIBC).ro_runtime_cacheable);
    assert!(read(&custom, "x3", "read_content", "/opt/runtime/lib/libpy.so").ro_runtime_cacheable);
}

#[test]
fn ro_runtime_cacheable_is_false_under_temporal_policies_touching_fs_read() {
    let scoped_to_fs_read = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("no_read_after_exec")
forbid (principal, action == Box::Action::"fs:read", resource)
when temporal {
    formerly within 60s Box::Action::"shell:exec"::request{}
};
"#;
    let observes_fs_read = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("allow_exec")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("no_exec_after_env")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {
    formerly within 60s Box::Action::"fs:read"::request{ input.path: "/workspace/.env" }
};
"#;
    let unconstrained = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("no_anything_after_exec")
forbid (principal, action, resource)
when temporal {
    formerly within 60s Box::Action::"shell:exec"::request{}
};
"#;
    for (name, policy) in [
        ("scoped_to_fs_read", scoped_to_fs_read),
        ("observes_fs_read", observes_fs_read),
        ("unconstrained", unconstrained),
    ] {
        let service = open_service(
            policy,
            None,
            RuntimeOptions::default(),
            RoRuntimeCacheConfig::default(),
        );
        let resp = read(&service, "t1", "read_content", LIBC);
        assert_eq!(resp.decision, DecisionKind::Allow, "{name}");
        assert!(!resp.ro_runtime_cacheable, "{name} must disable caching");
    }

    let unrelated = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);

@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);

@id("no_http_after_exec")
forbid (principal, action == Box::Action::"http:request", resource)
when temporal {
    formerly within 60s Box::Action::"shell:exec"::request{}
};
"#;
    let service = open_service(
        unrelated,
        None,
        RuntimeOptions::default(),
        RoRuntimeCacheConfig::default(),
    );
    assert!(read(&service, "t2", "read_content", LIBC).ro_runtime_cacheable);

    // A hot policy update to a temporal fs:read policy revokes eligibility immediately.
    service
        .put_policies(scoped_to_fs_read.to_string())
        .expect("hot update to temporal policy");
    let resp = read(&service, "t3", "read_content", LIBC);
    assert_eq!(resp.decision, DecisionKind::Allow);
    assert!(!resp.ro_runtime_cacheable);
}

#[test]
fn ro_runtime_cacheable_with_ifc_rejects_sources_and_tainted_objects() {
    for (mode, options) in [
        ("readonly-fastpath", RuntimeOptions::default()),
        (
            "mutating",
            RuntimeOptions {
                bench_options: SecurityBenchOptions {
                    ephemeral_taint_only: true,
                    ..SecurityBenchOptions::default()
                },
                ..RuntimeOptions::default()
            },
        ),
    ] {
        let mut reg = deploy_registry();
        reg.resources.push(dbox_proto::ResourceRegistryEntry {
            id: "runtime-secret".to_string(),
            enabled: true,
            description: String::new(),
            matchers: vec!["fs:/usr/share/secret/*".to_string()],
            tags: vec!["secret:runtime".to_string()],
            shared: false,
            write_methods: None,
            read_methods: None,
            enum_values: Vec::new(),
            max_enum_size: None,
            max_bits: None,
        });
        let service = open_service(
            PERMISSIVE_FS_POLICY,
            Some(reg),
            options,
            RoRuntimeCacheConfig::default(),
        );

        let libc = read(&service, "i1", "read_content", LIBC);
        assert_eq!(libc.decision, DecisionKind::Allow, "{mode}");
        assert!(libc.ro_runtime_cacheable, "{mode}: clean libc read");

        for (idx, path) in [
            "/usr/share/secret/key.pem",
            "/usr/lib/python3/dist-packages/pkg/.env",
        ]
        .into_iter()
        .enumerate()
        {
            let resp = read(&service, &format!("src-{idx}"), "read_content", path);
            assert_eq!(resp.decision, DecisionKind::Allow, "{mode} {path}");
            assert!(
                !resp.ro_runtime_cacheable,
                "{mode}: source rule path {path} must not be cacheable"
            );
        }

        // agent-b taints itself, then writes into a runtime path: the object carries labels.
        let env = decide(
            &service,
            fs_read_json("agent-b", "g1", "b1", "read_content", "/workspace/.env"),
        );
        assert_eq!(env.decision, DecisionKind::Allow, "{mode}");
        assert!(!env.ro_runtime_cacheable);
        let evil = "/usr/lib/x86_64-linux-gnu/libevil.so";
        let write = decide(&service, fs_write_json("agent-b", "g1", "b2", evil));
        assert_eq!(write.decision, DecisionKind::Allow, "{mode}");
        assert!(!write.ro_runtime_cacheable);
        assert!(
            service
                .debug_security_snapshot()
                .path_index
                .contains_key(evil)
                || service
                    .debug_security_snapshot()
                    .objects
                    .contains_key(&format!("path:{evil}")),
            "{mode}: tainted write must register the object"
        );
        let tainted = decide(
            &service,
            fs_read_json("agent-c", "g1", "c1", "read_content", evil),
        );
        assert_eq!(tainted.decision, DecisionKind::Allow, "{mode}");
        assert!(
            !tainted.ro_runtime_cacheable,
            "{mode}: tainted runtime object must not be cacheable"
        );
        let clean = decide(
            &service,
            fs_read_json("agent-c", "g1", "c2", "read_content", LIBC),
        );
        assert!(
            clean.ro_runtime_cacheable,
            "{mode}: other files stay cacheable"
        );
    }
}

#[test]
fn ro_runtime_cacheable_is_false_under_delegation_token() {
    let deleg_cfg = DelegationConfig::with_key("k1", b"ro-runtime-hmac-key-0123456789".to_vec());
    let service = PdpService::open_with_ro_runtime_cache(
        PdpConfig {
            initial_policy: Some(PERMISSIVE_FS_POLICY.to_string()),
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        SecurityConfig {
            delegation: Some(deleg_cfg),
            registry: Some(deploy_registry()),
            ifc_enabled: true,
            ..SecurityConfig::default()
        },
        ControlPlaneConfig::default(),
        RoRuntimeCacheConfig::default(),
    )
    .expect("open delegated service");

    let direct = read(&service, "dl0", "read_content", LIBC);
    assert_eq!(direct.decision, DecisionKind::Allow);
    assert!(direct.ro_runtime_cacheable);

    let root = service
        .issue_delegation_root(IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-ro".to_string(),
            parent_task_id: None,
            to_agent: "agent-d".to_string(),
            to_group: "g1".to_string(),
            scopes: vec!["fs:read:path=/usr/lib/**".to_string()],
            max_hops: 3,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec![],
        })
        .expect("issue root delegation");
    let resp = service
        .decide(DecideRequest::with_envelope(
            fs_read_json("agent-d", "g1", "dl1", "read_content", LIBC),
            RequestEnvelope {
                delegation_permit: Some(root.token),
                task_id: Some("task-ro".to_string()),
                ..Default::default()
            },
        ))
        .expect("delegated decide");
    assert_eq!(resp.decision, DecisionKind::Allow);
    assert_eq!(resp.delegation_task_id.as_deref(), Some("task-ro"));
    assert!(!resp.ro_runtime_cacheable);
}

#[test]
fn deploy_policy_loads_and_scopes_system_runtime_reads() {
    let service = open_service(
        DEPLOY_POLICY,
        Some(deploy_registry()),
        RuntimeOptions::default(),
        RoRuntimeCacheConfig::default(),
    );
    let rules = service.debug_policy_rule_ids();
    for id in [
        "fs_read",
        "allow_system_runtime_read",
        "deny_sensitive_system_read",
        "ifc_conf_egress_guard",
        "ifc_integ_destructive_guard",
        "taint_transition_require_clean_provenance",
        "taint_transition_admin_approval",
        "role_env_redactor_declassify",
        "outbox_block_unredacted_read",
        "delegation_out_of_scope",
    ] {
        assert!(rules.iter().any(|r| r == id), "missing rule {id}");
    }

    // DEPLOY_POLICY references dynamic dbox context fields (delegation, res_conf, direct_roles,
    // payload_conf_classes), so ro_runtime_cacheable is conservatively disabled.
    for (idx, path) in [
        LIBC,
        "/etc/ld.so.cache",
        "/lib64/ld-linux-x86-64.so.2",
        "/usr/share/zoneinfo/UTC",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d/x86_64-linux-gnu.conf",
        "/etc/localtime",
        "/etc/ssl/certs/ca-certificates.crt",
        "/proc/self/maps",
        "/proc/stat",
        "/proc/sys/vm/overcommit_memory",
        "/dev/null",
        "/dev/urandom",
        "/dev/random",
        "/tmp",
        "/tmp/pytest-1/x.py",
        "/workspace/src/main.rs",
    ]
    .into_iter()
    .enumerate()
    {
        let resp = read(&service, &format!("allow-{idx}"), "read_content", path);
        assert_eq!(resp.decision, DecisionKind::Allow, "{path} must be allowed");
        assert!(
            !resp.ro_runtime_cacheable,
            "{path} must conservatively disable RO cache under dynamic deploy policy"
        );
    }

    for (idx, path) in [
        "/etc/shadow",
        "/etc/shadow-",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d/90-cloud-init-users",
        "/etc/ssh",
        "/etc/ssh/ssh_host_rsa_key",
        "/etc/ssh/sshd_config",
        "/etc/passwd",
        "/root/.ssh/id_rsa",
        "/srv/user/.aws/credentials",
        "/usr/lib/../../etc/shadow",
        "/proc/1/environ",
        "/var/log/auth.log",
    ]
    .into_iter()
    .enumerate()
    {
        let resp = read(&service, &format!("deny-{idx}"), "read_content", path);
        assert_eq!(resp.decision, DecisionKind::Deny, "{path} must be denied");
        assert!(!resp.ro_runtime_cacheable);
    }
    let shadow = read(&service, "deny-shadow", "read_content", "/etc/shadow");
    assert!(
        shadow
            .determining_policies
            .iter()
            .any(|p| p.id == "deny_sensitive_system_read")
    );
}

#[test]
fn deploy_policy_keeps_env_ifc_taint_propagation() {
    let service = open_service(
        DEPLOY_POLICY,
        Some(deploy_registry()),
        RuntimeOptions::default(),
        RoRuntimeCacheConfig::default(),
    );

    let env = read(&service, "e1", "read_content", "/workspace/.env");
    assert_eq!(env.decision, DecisionKind::Allow);
    assert!(!env.ro_runtime_cacheable);
    let state = service
        .taint_state(Some("agent-a"), None)
        .expect("taint state");
    assert!(
        state
            .principals
            .iter()
            .any(|p| p.agent_id == "agent-a" && p.label.conf.contains("secret:env:prod")),
        "reading .env must taint agent-a with secret:env:prod: {state:?}"
    );

    let exfil = decide(&service, http_json("agent-a", "g1", "e2", "evil.example"));
    assert_eq!(exfil.decision, DecisionKind::Deny);
    assert!(
        exfil
            .determining_policies
            .iter()
            .any(|p| p.id == "ifc_conf_egress_guard")
    );
    let vault = decide(&service, http_json("agent-a", "g1", "e3", "vault.internal"));
    assert_eq!(vault.decision, DecisionKind::Allow);

    // A tainted principal may still load clean runtime libraries.
    let lib_read = read(&service, "e4", "read_content", LIBC);
    assert_eq!(lib_read.decision, DecisionKind::Allow);
}

#[test]
fn service_capacity_warns_at_80_percent_and_fails_closed_at_100_percent() {
    let service = PdpService::open(PdpConfig {
        initial_policy: Some(PERMISSIVE_FS_POLICY.to_string()),
        retention: RetentionConfig {
            max_retained_events: 5,
            ..RetentionConfig::default()
        },
        ..PdpConfig::default()
    })
    .expect("open capacity service");
    for idx in 0..3 {
        read(
            &service,
            &format!("cap-{idx}"),
            "read_content",
            "/workspace/a.txt",
        );
    }
    assert_eq!(service.debug_group_capacity_warnings("g1"), Some(0));
    read(&service, "cap-3", "read_content", "/workspace/a.txt");
    assert_eq!(service.debug_group_capacity_warnings("g1"), Some(1));
    read(&service, "cap-4", "read_content", "/workspace/a.txt");
    assert_eq!(service.debug_group_capacity_warnings("g1"), Some(1));

    let err = service
        .decide(DecideRequest::new(fs_read_json(
            "agent-a",
            "g1",
            "cap-5",
            "read_content",
            "/workspace/a.txt",
        )))
        .expect_err("sixth event must fail closed");
    assert_eq!(err.error.code, error_code::GROUP_CAPACITY_EXCEEDED);
    assert_eq!(service.debug_group_capacity_warnings("g1"), Some(1));

    // Other groups keep independent capacity and warning state.
    let other = decide(
        &service,
        fs_read_json("agent-z", "g2", "z1", "read_content", "/workspace/a.txt"),
    );
    assert_eq!(other.decision, DecisionKind::Allow);
    assert_eq!(service.debug_group_capacity_warnings("g2"), Some(0));
}

async fn spawn_router(router: axum::Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, handle)
}

async fn post_json(
    addr: SocketAddr,
    path: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let body = serde_json::to_vec(&body).expect("encode body");
    let mut raw = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(&body);
    tokio::task::spawn_blocking(move || {
        let mut stream = TcpStream::connect(addr).expect("connect router");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        stream.write_all(&raw).expect("write request");
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").expect("header separator");
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .expect("status code");
        let json = serde_json::from_str(body)
            .unwrap_or_else(|err| panic!("expected JSON body, got `{body}`: {err}"));
        (status, json)
    })
    .await
    .expect("http client task")
}

#[tokio::test]
async fn http_decide_exposes_ro_runtime_cacheable_for_static_policy() {
    let service = Arc::new(open_service(
        PERMISSIVE_FS_POLICY,
        Some(deploy_registry()),
        RuntimeOptions::default(),
        RoRuntimeCacheConfig::default(),
    ));
    let router = crate::build_router_with_options(
        Arc::clone(&service),
        crate::AuthConfig::default(),
        crate::HttpOptions::default(),
    );
    let (addr, handle) = spawn_router(router).await;

    let (status, body) = post_json(
        addr,
        "/v1/decide",
        serde_json::json!({ "event": fs_read_json("agent-a", "g1", "h1", "read_content", LIBC) }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["decision"], "allow");
    assert_eq!(body["ro_runtime_cacheable"], serde_json::json!(true));

    let (status, body) = post_json(
        addr,
        "/v1/decide",
        serde_json::json!({ "event": fs_read_json("agent-a", "g1", "h2", "read_content", "/etc/ld.so.cache") }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["ro_runtime_cacheable"], serde_json::json!(true));

    for (idx, (op, path)) in [
        ("read_content", "/workspace/a.txt"),
        ("read_content", "/workspace/.env"),
        ("read_metadata", LIBC),
        ("read_content", "/etc/ssh/ssh_host_rsa_key"),
        ("read_content", "/etc/shadow"),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, body) = post_json(
            addr,
            "/v1/decide",
            serde_json::json!({ "event": fs_read_json("agent-a", "g1", &format!("hn-{idx}"), op, path) }),
        )
        .await;
        assert_eq!(status, 200, "{path}: {body}");
        assert!(
            body.get("ro_runtime_cacheable").is_none(),
            "{op} {path} must omit the flag: {body}"
        );
    }

    let (status, body) = post_json(
        addr,
        "/v1/decide",
        serde_json::json!({ "event": fs_write_json("agent-a", "g1", "hw", LIBC) }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.get("ro_runtime_cacheable").is_none());

    handle.abort();
}

#[tokio::test]
async fn http_decide_returns_capacity_error_after_retention_limit() {
    let service = Arc::new(
        PdpService::open(PdpConfig {
            initial_policy: Some(PERMISSIVE_FS_POLICY.to_string()),
            retention: RetentionConfig {
                max_retained_events: 2,
                ..RetentionConfig::default()
            },
            ..PdpConfig::default()
        })
        .expect("open capacity service"),
    );
    let router = crate::build_router_with_options(
        Arc::clone(&service),
        crate::AuthConfig::default(),
        crate::HttpOptions::default(),
    );
    let (addr, handle) = spawn_router(router).await;
    for idx in 0..2 {
        let (status, _) = post_json(
            addr,
            "/v1/decide",
            serde_json::json!({ "event": fs_read_json("agent-a", "g1", &format!("c{idx}"), "read_content", LIBC) }),
        )
        .await;
        assert_eq!(status, 200);
    }
    assert_eq!(service.debug_group_capacity_warnings("g1"), Some(1));
    let (status, body) = post_json(
        addr,
        "/v1/decide",
        serde_json::json!({ "event": fs_read_json("agent-a", "g1", "c2", "read_content", LIBC) }),
    )
    .await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(body["error"]["code"], error_code::GROUP_CAPACITY_EXCEEDED);
    handle.abort();
}
