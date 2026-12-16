use std::collections::BTreeMap;
use std::fs::{self, File};
use std::hint::black_box;
use std::io::{BufRead, BufReader, Read, Write as _};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::routing::any;
use box_shell::{
    EffectAttempt as ShellAttempt, EffectInterceptor as _, EffectOutcome as ShellOutcome,
    EffectResult as ShellResult, FsOperation,
};
use dbox_node::{
    DistributedEgressInterceptor, DistributedShellInterceptor, PdpClient, PdpClientConfig,
    StdioMcpProxy,
};
use dbox_proto::{
    ACTION_AGENT_HANDOFF, DecideRequest, DecideResponse, DecisionKind, DeclassifierRule,
    DelegationCaveat, DelegationToken, Event, ExternalStoreRule, IfcConfig, IssueDelegationRequest,
    KIND_REQUEST, McpServerRule, NodeIdentity, PeerRule, RequestEnvelope, SinkRule, SourceRule,
    TypedChannelRule, Value, build_event, event_to_json, sha256_hex,
};
use dbox_server::{
    AuthConfig, DelegationConfig, PdpConfig, PdpMetrics, PdpService, RetentionConfig,
    RuntimeOptions, SecurityConfig, build_router_with_auth,
};
use egress_gateway::{
    EffectAttempt as EgressAttempt, EffectInterceptor as _, EffectOutcome as EgressOutcome,
};
use serde_json::{Value as JsonValue, json};
use tokio::net::TcpListener;
use tokio::sync::{Barrier, oneshot};
use tokio::task::JoinHandle;

use crate::common::{
    AnyResult, ENV_PATH, JsonlWriter, LatencyStats, PUBLIC_PATH, fs_read_event, fs_write_event,
    make_pdp_client, round3,
};

const DELEG_KEY: &[u8] = b"ifc-ext-perf-deleg-hmac-key-0123456";
const APPROVAL_KEY: &[u8] = b"ifc-ext-perf-approval-hmac-key-9876";

const MOCK_STDIO_MCP_PY: &str = r#"
import json, sys
filler = "a" * max(0, int(sys.argv[1]) - 64)
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    try:
        req_id = json.loads(line).get("id", 0)
    except Exception:
        req_id = 0
    resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": filler}]}}
    sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
    sys.stdout.flush()
"#;

const IFC_BENCH_POLICY: &str = r#"
@id("shell_exec")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("fs_read")
permit (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "~" ||
    context.input.path == "~/proj" ||
    context.input.path like "~/proj/*"
};

@id("fs_write")
permit (principal, action == Box::Action::"fs:write", resource);

@id("fs_move")
permit (principal, action == Box::Action::"fs:move", resource);

@id("fs_delete")
permit (principal, action == Box::Action::"fs:delete", resource);

@id("net_connect")
permit (principal, action == Box::Action::"net:connect", resource);

@id("http_request")
permit (principal, action == Box::Action::"http:request", resource);

@id("mcp_call")
permit (principal, action == Box::Action::"mcp:call", resource);

@id("agent_handoff")
permit (principal, action == Box::Action::"agent:handoff", resource);

@id("agent_message")
permit (principal, action == Box::Action::"agent:message", resource);

@id("max_delegation_depth")
forbid (principal, action, resource)
when {
    context has dbox &&
    context.dbox has delegation &&
    context.dbox.delegation.hop_count > 8
};

@id("delegation_out_of_scope")
forbid (principal, action, resource)
when {
    context has dbox &&
    context.dbox has delegation &&
    !context.dbox.delegation.in_scope
};

@id("delegation_risky_chain")
forbid (principal, action, resource)
when {
    context has dbox &&
    context.dbox has delegation &&
    context.dbox.risk >= 2
};

@id("ifc_sink_flow_control")
forbid (
    principal,
    action in [
        Box::Action::"http:request",
        Box::Action::"net:connect",
        Box::Action::"mcp:call",
        Box::Action::"shell:exec",
        Box::Action::"fs:delete",
        Box::Action::"fs:write",
        Box::Action::"fs:move",
        Box::Action::"agent:handoff",
        Box::Action::"agent:message"
    ],
    resource
)
when {
    context has dbox &&
    !context.dbox.flow_ok
};

@id("ifc_block_untrusted_delete")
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
    (context.dbox.integ.contains("untrusted:web") ||
     context.dbox.integ.contains("untrusted:mcp") ||
     context.dbox.integ.contains("untrusted:external_doc"))
};
"#;

fn round6(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 1_000_000.0).round() / 1_000_000.0
}

fn size_tag(bytes: usize) -> String {
    if bytes >= 1024 * 1024 && bytes.is_multiple_of(1024 * 1024) {
        format!("{}m", bytes / (1024 * 1024))
    } else if bytes >= 1024 && bytes.is_multiple_of(1024) {
        format!("{}k", bytes / 1024)
    } else {
        format!("{bytes}b")
    }
}

fn bench_delegation_config() -> DelegationConfig {
    DelegationConfig::with_key("k1", DELEG_KEY.to_vec()).with_non_ambient("redactor")
}

fn bench_ifc_config() -> IfcConfig {
    IfcConfig {
        sources: vec![
            SourceRule {
                match_spec: "fs:read:path=~/proj/.env".to_string(),
                conf: vec!["secret:env".to_string()],
                integ: Vec::new(),
                meta_conf: vec!["meta:env".to_string()],
            },
            SourceRule {
                match_spec: "fs:read:path=~/proj/pii/*".to_string(),
                conf: vec!["secret:pii".to_string()],
                integ: Vec::new(),
                meta_conf: vec!["meta:pii".to_string()],
            },
            SourceRule {
                match_spec: "http:request:host=untrusted.example".to_string(),
                conf: Vec::new(),
                integ: vec!["untrusted:web".to_string()],
                meta_conf: Vec::new(),
            },
        ],
        sinks: vec![
            SinkRule {
                match_spec: "http:request:host=vault.internal".to_string(),
                clear: vec!["secret:env:*".to_string(), "public".to_string()],
                tol: Vec::new(),
            },
            SinkRule {
                match_spec: "http:request:host=agent-b.internal".to_string(),
                clear: vec!["secret:env:*".to_string(), "public".to_string()],
                tol: vec!["untrusted:*".to_string()],
            },
            SinkRule {
                match_spec: "http:request:host=kv.internal".to_string(),
                clear: vec!["secret:env:*".to_string(), "public".to_string()],
                tol: vec!["untrusted:*".to_string()],
            },
            SinkRule {
                match_spec: "http:request:host=mcp.internal".to_string(),
                clear: vec!["public".to_string()],
                tol: vec!["untrusted:*".to_string()],
            },
            SinkRule {
                match_spec: "http:request".to_string(),
                clear: vec!["public".to_string()],
                tol: vec!["untrusted:*".to_string()],
            },
            SinkRule {
                match_spec: "mcp:call".to_string(),
                clear: vec!["public".to_string()],
                tol: vec!["untrusted:*".to_string()],
            },
            SinkRule {
                match_spec: "fs:delete".to_string(),
                clear: vec!["*".to_string()],
                tol: Vec::new(),
            },
            SinkRule {
                match_spec: "shell:exec".to_string(),
                clear: vec!["*".to_string()],
                tol: Vec::new(),
            },
        ],
        peers: vec![PeerRule {
            host: "agent-b.internal".to_string(),
            port: None,
            agent_id: "agent-b".to_string(),
            group_id: Some("group-h".to_string()),
        }],
        mcp_servers: vec![McpServerRule {
            server: "issues-mcp".to_string(),
            result_conf: Vec::new(),
            result_integ: vec![
                "untrusted:mcp".to_string(),
                "untrusted:mcp:issues".to_string(),
            ],
        }],
        external_stores: vec![ExternalStoreRule {
            host: "kv.internal".to_string(),
            path_pattern: None,
            write_methods: vec!["PUT".to_string(), "POST".to_string(), "PATCH".to_string()],
            read_methods: vec!["GET".to_string(), "HEAD".to_string()],
        }],
        declassifiers: vec![DeclassifierRule {
            agent_id: "redactor".to_string(),
            from_conf: vec!["secret:env:*".to_string()],
            to_conf: vec!["public".to_string()],
            endorse_defects: Vec::new(),
            clearance: Vec::new(),
        }],
        typed_channels: vec![TypedChannelRule {
            name: "task_status".to_string(),
            max_enum_size: 4,
            max_bits: 8.0,
        }],
        max_objects: 50_000,
        max_task_ttl_secs: 3_600,
        spread_alert_threshold: 0.5,
    }
}

fn full_security_config() -> SecurityConfig {
    SecurityConfig {
        delegation: Some(bench_delegation_config()),
        ifc: Some(bench_ifc_config()),
        approval_key: Some(APPROVAL_KEY.to_vec()),
    }
}

fn ifc_only_security_config() -> SecurityConfig {
    SecurityConfig {
        delegation: None,
        ifc: Some(bench_ifc_config()),
        approval_key: Some(APPROVAL_KEY.to_vec()),
    }
}

fn bench_pdp_config(db_path: Option<std::path::PathBuf>) -> PdpConfig {
    PdpConfig {
        db_path,
        initial_policy: Some(IFC_BENCH_POLICY.to_owned()),
        retention: RetentionConfig {
            max_retained_events: 100_000,
            ..RetentionConfig::default()
        },
        ..PdpConfig::default()
    }
}

struct SecServerHandle {
    url: String,
    service: Arc<PdpService>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl SecServerHandle {
    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for SecServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn spawn_pdp_security(
    config: PdpConfig,
    options: RuntimeOptions,
    security: SecurityConfig,
) -> AnyResult<SecServerHandle> {
    let service = Arc::new(
        tokio::task::spawn_blocking(move || {
            PdpService::open_with_security(config, options, security)
        })
        .await??,
    );
    let router = build_router_with_auth(Arc::clone(&service), AuthConfig::default());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    Ok(SecServerHandle {
        url: format!("http://{addr}"),
        service,
        shutdown: Some(tx),
        task: Some(task),
    })
}

fn handoff_event(
    from_agent: &str,
    from_group: &str,
    to_agent: &str,
    to_group: &str,
    task_id: &str,
    req_id: &str,
    content_sha256: &str,
) -> Event {
    let id = NodeIdentity::new(from_agent, from_group);
    build_event(
        &id,
        ACTION_AGENT_HANDOFF,
        KIND_REQUEST,
        req_id,
        &[
            ("from_agent", Value::String(from_agent.to_string())),
            ("to_agent", Value::String(to_agent.to_string())),
            ("to_group", Value::String(to_group.to_string())),
            ("task_id", Value::String(task_id.to_string())),
            ("session_id", Value::String(task_id.to_string())),
            ("direction", Value::String("forward".to_string())),
            ("message_id", Value::String(req_id.to_string())),
            ("content_sha256", Value::String(content_sha256.to_string())),
        ],
        None,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpDecideOutcome {
    Allow,
    Deny,
    Error,
}

async fn post_decide_bytes(
    client: &reqwest::Client,
    url: &str,
    body: Vec<u8>,
) -> HttpDecideOutcome {
    match client
        .post(url)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(bytes) = resp.bytes().await
                && let Ok(dec) = serde_json::from_slice::<DecideResponse>(&bytes)
            {
                match dec.decision {
                    DecisionKind::Allow => HttpDecideOutcome::Allow,
                    DecisionKind::Deny => HttpDecideOutcome::Deny,
                }
            } else {
                HttpDecideOutcome::Error
            }
        }
        _ => HttpDecideOutcome::Error,
    }
}

fn build_keepalive_client(pool_idle: usize) -> AnyResult<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(2))
        .pool_max_idle_per_host(pool_idle)
        .no_proxy()
        .build()?)
}

fn make_decide_request(ev: &Event, env: Option<RequestEnvelope>) -> DecideRequest {
    match env {
        Some(e) => DecideRequest::with_envelope(event_to_json(ev), e),
        None => DecideRequest::new(event_to_json(ev)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct DurableCommitStats {
    event_commits_per_1k: f64,
    meta_commits_per_1k: f64,
    audit_commits_per_1k: f64,
    durable_commits_per_1k: f64,
    avg_audit_batch_size: f64,
}

fn compute_durable_commit_stats(
    before: &PdpMetrics,
    after: &PdpMetrics,
    total_ok_ops: u64,
) -> DurableCommitStats {
    let delta_commit_txns = after.commit_txns.saturating_sub(before.commit_txns);
    let delta_meta_txns = after
        .meta_commit_txns
        .saturating_sub(before.meta_commit_txns);
    let delta_audit_txns = after
        .audit_commit_txns
        .saturating_sub(before.audit_commit_txns);
    let delta_audit_records = after
        .audit_committed_records
        .saturating_sub(before.audit_committed_records);
    let ok_denom = total_ok_ops.max(1) as f64;
    let total_durable = delta_commit_txns
        .saturating_add(delta_meta_txns)
        .saturating_add(delta_audit_txns);
    DurableCommitStats {
        event_commits_per_1k: round3((delta_commit_txns as f64) * 1000.0 / ok_denom),
        meta_commits_per_1k: round3((delta_meta_txns as f64) * 1000.0 / ok_denom),
        audit_commits_per_1k: round3((delta_audit_txns as f64) * 1000.0 / ok_denom),
        durable_commits_per_1k: round3((total_durable as f64) * 1000.0 / ok_denom),
        avg_audit_batch_size: round3(
            (delta_audit_records as f64) / (delta_audit_txns.max(1) as f64),
        ),
    }
}

fn worker_group_idx(cid: usize, seq: usize, groups: usize, concurrency: usize) -> usize {
    let g = groups.max(1);
    let c = concurrency.max(1);
    let start_gid = if c < g { (cid * g) / c } else { cid % g };
    (start_gid + seq) % g
}

fn is_group_mutating_op(mutate_pct: usize, group_idx: usize, g_seq: usize, seed: u64) -> bool {
    let phase = (seed as usize).wrapping_add(group_idx);
    match mutate_pct {
        0 => false,
        10 => g_seq.wrapping_add(phase).is_multiple_of(10),
        50 => g_seq.wrapping_add(phase).is_multiple_of(2),
        100.. => true,
        pct => g_seq.wrapping_add(phase).wrapping_mul(17) % 100 < pct,
    }
}

fn group_mut_frac_bounds(group_ok: &[u64], group_mut: &[u64]) -> (f64, f64) {
    debug_assert_eq!(group_ok.len(), group_mut.len());
    if group_ok.is_empty() {
        return (0.0, 0.0);
    }
    let mut min_frac = f64::INFINITY;
    let mut max_frac = 0.0_f64;
    for (&ok, &muts) in group_ok.iter().zip(group_mut.iter()) {
        let frac = if ok > 0 {
            (muts as f64 / ok as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        min_frac = min_frac.min(frac);
        max_frac = max_frac.max(frac);
    }
    (round6(min_frac), round6(max_frac))
}

fn pep_variant_order(rep: usize, orig_idx: usize) -> [(&'static str, bool); 2] {
    let pep_first = (rep + orig_idx) % 2 == 1;
    if pep_first {
        [("dbox_pep", true), ("direct_no_pep", false)]
    } else {
        [("direct_no_pep", false), ("dbox_pep", true)]
    }
}

// ---------------------------------------------------------------------------
// 1. E1: 5-rep Latin-Square Interleaved Microbenchmark Retest
// (<out_dir>/ext_micro_retest.jsonl)
// ---------------------------------------------------------------------------

const MICRO_CELLS: [(&str, &str); 4] = [
    ("in_process", "memory"),
    ("in_process", "disk"),
    ("loopback_http", "memory"),
    ("loopback_http", "disk"),
];

const MICRO_MODES: [&str; 5] = [
    "dogwood_only",
    "full_steady_no_deleg",
    "full_steady_fastpath",
    "full_taint_mutate",
    "full_cross_group_handoff",
];

fn issue_paired_micro_delegation(svc: &PdpService) -> AnyResult<String> {
    let root = svc.issue_delegation_root(IssueDelegationRequest {
        origin: "user-origin".to_string(),
        origin_group: Some("group-origin".to_string()),
        task_id: "t-ext-steady".to_string(),
        to_agent: "agent-steady".to_string(),
        to_group: "group-g".to_string(),
        scopes: vec![
            "fs:read:path=~/proj/*".to_string(),
            "fs:write:path=~/proj/*".to_string(),
        ],
        max_hops: 3,
        max_fanout: 8,
        max_total: 16,
        ttl_secs: 3_600,
        redelegate: false,
        cross_group_allowed: false,
        clearance: vec!["secret:env:*".to_string()],
    })?;
    Ok(root.token)
}

fn prepare_micro_requests(
    svc: &PdpService,
    mode: &str,
    total_ops: usize,
) -> AnyResult<Vec<DecideRequest>> {
    match mode {
        "dogwood_only" => {
            let mut reqs = Vec::with_capacity(total_ops);
            for i in 0..total_ops {
                let ev = fs_read_event(
                    "agent-dw",
                    "group-g",
                    KIND_REQUEST,
                    &format!("p2-dw-{i}"),
                    PUBLIC_PATH,
                    None,
                );
                reqs.push(make_decide_request(&ev, None));
            }
            Ok(reqs)
        }
        "full_steady_no_deleg" => {
            let mut reqs = Vec::with_capacity(total_ops);
            for i in 0..total_ops {
                let ev = fs_read_event(
                    "agent-steady",
                    "group-g",
                    KIND_REQUEST,
                    &format!("p2-fs-nd-{i}"),
                    PUBLIC_PATH,
                    None,
                );
                reqs.push(make_decide_request(&ev, None));
            }
            Ok(reqs)
        }
        "full_steady_fastpath" => {
            let tok = issue_paired_micro_delegation(svc)?;
            let mut reqs = Vec::with_capacity(total_ops);
            for i in 0..total_ops {
                let ev = fs_read_event(
                    "agent-steady",
                    "group-g",
                    KIND_REQUEST,
                    &format!("p2-fs-{i}"),
                    PUBLIC_PATH,
                    None,
                );
                let env = RequestEnvelope {
                    delegation: Some(tok.clone()),
                    task_id: Some("t-ext-steady".to_string()),
                    ..Default::default()
                };
                reqs.push(make_decide_request(&ev, Some(env)));
            }
            Ok(reqs)
        }
        "full_cross_group_handoff" => {
            let cap = (total_ops + 64) as u32;
            let root = svc.issue_delegation_root(IssueDelegationRequest {
                origin: "user-origin".to_string(),
                origin_group: Some("group-origin".to_string()),
                task_id: "t-ext-ho".to_string(),
                to_agent: "agent-ho-src".to_string(),
                to_group: "group-g1".to_string(),
                scopes: vec![
                    "agent:handoff".to_string(),
                    "fs:read:path=~/proj/*".to_string(),
                ],
                max_hops: 3,
                max_fanout: cap,
                max_total: cap,
                ttl_secs: 3_600,
                redelegate: true,
                cross_group_allowed: true,
                clearance: vec!["secret:env:*".to_string()],
            })?;
            let seed_ev = fs_read_event(
                "agent-ho-src",
                "group-g1",
                KIND_REQUEST,
                "seed-ext-ho-env",
                ENV_PATH,
                None,
            );
            let seed_res = svc.decide(DecideRequest::with_envelope(
                event_to_json(&seed_ev),
                RequestEnvelope {
                    delegation: Some(root.token.clone()),
                    task_id: Some("t-ext-ho".to_string()),
                    ..Default::default()
                },
            ))?;
            if seed_res.decision != DecisionKind::Allow {
                return Err("full_cross_group_handoff seed read expected Allow".into());
            }
            let root_tok = DelegationToken::decode(&root.token)?;
            let mut reqs = Vec::with_capacity(total_ops);
            for i in 0..total_ops {
                let dst = format!("agent-ho-dst-{i}");
                let child = root_tok
                    .attenuate(DelegationCaveat {
                        to_agent: dst.clone(),
                        to_group: "group-g2".to_string(),
                        scopes: vec!["fs:read:path=~/proj/*".to_string()],
                        expires_at_ns: root.expires_at_ns - 1 - i as i64,
                        redelegate: false,
                        cross_group_allowed: false,
                    })?
                    .encode()?;
                let sha = sha256_hex(format!("p2-ho-msg-{i}").as_bytes());
                let ev = handoff_event(
                    "agent-ho-src",
                    "group-g1",
                    &dst,
                    "group-g2",
                    "t-ext-ho",
                    &format!("p2-ho-{i}"),
                    &sha,
                );
                let env = RequestEnvelope {
                    delegation: Some(child),
                    task_id: Some("t-ext-ho".to_string()),
                    content_sha256: Some(sha),
                    ..Default::default()
                };
                reqs.push(make_decide_request(&ev, Some(env)));
            }
            Ok(reqs)
        }
        "full_taint_mutate" => {
            let tok = issue_paired_micro_delegation(svc)?;
            let seed_ev = fs_read_event(
                "agent-steady",
                "group-g",
                KIND_REQUEST,
                "seed-ext-mut-env",
                ENV_PATH,
                None,
            );
            let seed_res = svc.decide(DecideRequest::with_envelope(
                event_to_json(&seed_ev),
                RequestEnvelope {
                    delegation: Some(tok.clone()),
                    task_id: Some("t-ext-steady".to_string()),
                    ..Default::default()
                },
            ))?;
            if seed_res.decision != DecisionKind::Allow {
                return Err("full_taint_mutate seed read expected Allow".into());
            }
            let mut reqs = Vec::with_capacity(total_ops);
            for i in 0..total_ops {
                let ev = fs_write_event(
                    "agent-steady",
                    "group-g",
                    KIND_REQUEST,
                    &format!("p2-mut-{i}"),
                    &format!("~/proj/ext_taint_mut_{i}.txt"),
                    None,
                );
                let env = RequestEnvelope {
                    delegation: Some(tok.clone()),
                    task_id: Some("t-ext-steady".to_string()),
                    ..Default::default()
                };
                reqs.push(make_decide_request(&ev, Some(env)));
            }
            Ok(reqs)
        }
        other => Err(format!("unknown micro mode: {other}").into()),
    }
}

fn verify_micro_mode_metrics(
    transport: &str,
    storage: &str,
    mode: &str,
    measured_ops: usize,
    before: &PdpMetrics,
    after: &PdpMetrics,
) -> AnyResult<()> {
    if matches!(mode, "full_steady_no_deleg" | "full_steady_fastpath") {
        if after.taint_clone_count != before.taint_clone_count
            || after.meta_commit_txns != before.meta_commit_txns
        {
            return Err(format!(
                "{transport}/{storage}/{mode} violated zero-clone/zero-meta fastpath: clone_delta={}, meta_delta={}",
                after.taint_clone_count.saturating_sub(before.taint_clone_count),
                after.meta_commit_txns.saturating_sub(before.meta_commit_txns),
            )
            .into());
        }
        let fast_delta = after
            .security_fastpath_decisions
            .saturating_sub(before.security_fastpath_decisions);
        let mut_delta = after
            .security_mutating_decisions
            .saturating_sub(before.security_mutating_decisions);
        if fast_delta != measured_ops as u64 || mut_delta != 0 {
            return Err(format!(
                "{transport}/{storage}/{mode} expected {measured_ops} fastpath and 0 mutating decisions, got fast={fast_delta}, mut={mut_delta}"
            )
            .into());
        }
    } else if matches!(mode, "full_taint_mutate" | "full_cross_group_handoff") {
        let mut_delta = after
            .security_mutating_decisions
            .saturating_sub(before.security_mutating_decisions);
        if mut_delta != measured_ops as u64 {
            return Err(format!(
                "{transport}/{storage}/{mode} expected {measured_ops} mutating decisions, got mut={mut_delta}"
            )
            .into());
        }
    }
    Ok(())
}

async fn run_micro_cell(
    transport: &str,
    storage: &str,
    mode: &str,
    warmup_ops: usize,
    measured_ops: usize,
) -> AnyResult<LatencyStats> {
    let security = if mode == "dogwood_only" {
        SecurityConfig::default()
    } else {
        full_security_config()
    };
    let disk_dir = match storage {
        "memory" => None,
        "disk" => Some(tempfile::tempdir()?),
        other => return Err(format!("unknown micro storage: {other}").into()),
    };
    let db_path = disk_dir.as_ref().map(|d| d.path().join("micro.redb"));
    let total_ops = warmup_ops + measured_ops;

    match transport {
        "in_process" => {
            let mode_owned = mode.to_owned();
            let storage_owned = storage.to_owned();
            let stats = tokio::task::spawn_blocking(move || -> AnyResult<LatencyStats> {
                let svc = PdpService::open_with_security(
                    bench_pdp_config(db_path),
                    RuntimeOptions::default(),
                    security,
                )?;
                let reqs = prepare_micro_requests(&svc, &mode_owned, total_ops)?;
                let mut it = reqs.into_iter();
                for _ in 0..warmup_ops {
                    let req = it.next().ok_or("missing warmup request")?;
                    let resp = svc.decide(req)?;
                    if resp.decision != DecisionKind::Allow {
                        return Err(format!(
                            "in_process/{storage_owned}/{mode_owned} warmup expected Allow"
                        )
                        .into());
                    }
                }
                let before = svc.metrics();
                let mut lats_us = Vec::with_capacity(measured_ops);
                for _ in 0..measured_ops {
                    let req = it.next().ok_or("missing measured request")?;
                    let t0 = Instant::now();
                    let resp = svc.decide(req)?;
                    lats_us.push(t0.elapsed().as_secs_f64() * 1e6);
                    if resp.decision != DecisionKind::Allow {
                        return Err(format!(
                            "in_process/{storage_owned}/{mode_owned} sample expected Allow"
                        )
                        .into());
                    }
                }
                let after = svc.metrics();
                verify_micro_mode_metrics(
                    "in_process",
                    &storage_owned,
                    &mode_owned,
                    measured_ops,
                    &before,
                    &after,
                )?;
                Ok(LatencyStats::from_us(&mut lats_us))
            })
            .await??;
            drop(disk_dir);
            Ok(stats)
        }
        "loopback_http" => {
            let srv = spawn_pdp_security(
                bench_pdp_config(db_path),
                RuntimeOptions::default(),
                security,
            )
            .await?;
            let svc = Arc::clone(&srv.service);
            let mode_owned = mode.to_owned();
            let payloads: Vec<Vec<u8>> =
                tokio::task::spawn_blocking(move || -> AnyResult<Vec<Vec<u8>>> {
                    let reqs = prepare_micro_requests(&svc, &mode_owned, total_ops)?;
                    let mut out = Vec::with_capacity(reqs.len());
                    for req in reqs {
                        out.push(serde_json::to_vec(&req)?);
                    }
                    Ok(out)
                })
                .await??;

            let client = build_keepalive_client(4)?;
            let decide_url = format!("{}/v1/decide", srv.url);
            let mut it = payloads.into_iter();
            for _ in 0..warmup_ops {
                let body = it.next().ok_or("missing warmup payload")?;
                if post_decide_bytes(&client, &decide_url, body).await != HttpDecideOutcome::Allow {
                    drop(client);
                    srv.stop().await;
                    return Err(
                        format!("loopback_http/{storage}/{mode} warmup expected Allow").into(),
                    );
                }
            }
            let before = srv.service.metrics();
            let mut lats_us = Vec::with_capacity(measured_ops);
            for _ in 0..measured_ops {
                let body = it.next().ok_or("missing measured payload")?;
                let t0 = Instant::now();
                let outcome = post_decide_bytes(&client, &decide_url, body).await;
                let elapsed_us = t0.elapsed().as_secs_f64() * 1e6;
                if outcome != HttpDecideOutcome::Allow {
                    drop(client);
                    srv.stop().await;
                    return Err(
                        format!("loopback_http/{storage}/{mode} sample expected Allow").into(),
                    );
                }
                lats_us.push(elapsed_us);
            }
            let after = srv.service.metrics();
            drop(client);
            srv.stop().await;
            drop(disk_dir);
            verify_micro_mode_metrics(
                "loopback_http",
                storage,
                mode,
                measured_ops,
                &before,
                &after,
            )?;
            Ok(LatencyStats::from_us(&mut lats_us))
        }
        other => Err(format!("unknown micro transport: {other}").into()),
    }
}

async fn run_ext_micro_retest(
    out_dir: &Path,
    run_id: &str,
    seed: u64,
    smoke: bool,
) -> AnyResult<()> {
    let reps = if smoke { 2usize } else { 5usize };
    let (mem_warmup, mem_measured) = if smoke { (25, 120) } else { (100, 500) };
    let (disk_warmup, disk_measured) = if smoke { (10, 40) } else { (20, 120) };

    let mut writer = JsonlWriter::create(&out_dir.join("ext_micro_retest.jsonl"))?;

    for rep in 0..reps {
        let mut order_pos = 0usize;
        for c_offset in 0..MICRO_CELLS.len() {
            let (transport, storage) = MICRO_CELLS[(rep + c_offset) % MICRO_CELLS.len()];
            let (warmup_ops, measured_ops) = if storage == "memory" {
                (mem_warmup, mem_measured)
            } else {
                (disk_warmup, disk_measured)
            };
            for m_offset in 0..MICRO_MODES.len() {
                let mode = MICRO_MODES[(rep + m_offset) % MICRO_MODES.len()];
                let stats =
                    run_micro_cell(transport, storage, mode, warmup_ops, measured_ops).await?;
                writer.write_value(&json!({
                    "run_id": run_id,
                    "seed": seed,
                    "rep": rep,
                    "order_pos": order_pos,
                    "transport": transport,
                    "storage": storage,
                    "mode": mode,
                    "warmup_ops": warmup_ops,
                    "measured_ops": stats.samples,
                    "p50_us": stats.p50_us,
                    "p95_us": stats.p95_us,
                    "p99_us": stats.p99_us,
                    "mean_us": stats.mean_us,
                }))?;
                order_pos += 1;
            }
        }
    }

    writer.finish()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. E3: 5-rep Latin-Square Interleaved Concurrency Scaling Retest
// (<out_dir>/ext_scale_conc_retest.jsonl)
// ---------------------------------------------------------------------------

const CONC_MODES: [&str; 4] = [
    "dogwood_sharded",
    "full_fastpath",
    "full_realistic_10",
    "full_heavy_50",
];

struct ConcCellSpec<'a> {
    run_id: &'a str,
    seed: u64,
    rep: usize,
    order_pos: usize,
    mode: &'a str,
    groups: usize,
    concurrency: usize,
    warm_per_worker: usize,
    min_requests: usize,
    measure_duration: Duration,
    hard_duration: Duration,
}

async fn run_conc_retest_cell(spec: ConcCellSpec<'_>) -> AnyResult<JsonValue> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("conc_retest.redb");
    let security = if spec.mode == "dogwood_sharded" {
        SecurityConfig::default()
    } else {
        full_security_config()
    };
    let srv = spawn_pdp_security(
        bench_pdp_config(Some(db_path)),
        RuntimeOptions::default(),
        security,
    )
    .await?;

    let mutate_pct: usize = match spec.mode {
        "full_realistic_10" => 10,
        "full_heavy_50" => 50,
        _ => 0,
    };

    if mutate_pct > 0 {
        for cid in 0..spec.concurrency {
            let gid = cid % spec.groups.max(1);
            let ev = fs_read_event(
                &format!("c-mut-{cid}"),
                &format!("grp-{gid}"),
                KIND_REQUEST,
                &format!("seed-ext-c-{cid}"),
                ENV_PATH,
                None,
            );
            let resp = srv.service.decide(DecideRequest::new(event_to_json(&ev)))?;
            if resp.decision != DecisionKind::Allow {
                srv.stop().await;
                return Err(format!("E3 retest seed read failed for worker {cid}").into());
            }
        }
    }

    let client = build_keepalive_client(spec.concurrency + 16)?;
    let decide_url = format!("{}/v1/decide", srv.url);

    // Warmup each worker connection before opening the measurement window.
    let mut warm_handles = Vec::with_capacity(spec.concurrency);
    for cid in 0..spec.concurrency {
        let c = client.clone();
        let u = decide_url.clone();
        let groups = spec.groups.max(1);
        let warm_per = spec.warm_per_worker;
        warm_handles.push(tokio::spawn(async move {
            let gid = cid % groups;
            for w in 0..warm_per {
                let ev = fs_read_event(
                    &format!("c-fast-{cid}"),
                    &format!("grp-{gid}"),
                    KIND_REQUEST,
                    &format!("p2-cw-{cid}-{w}"),
                    PUBLIC_PATH,
                    None,
                );
                let body = serde_json::to_vec(&DecideRequest::new(event_to_json(&ev)))?;
                if post_decide_bytes(&c, &u, body).await != HttpDecideOutcome::Allow {
                    return Err(format!("E3 retest warmup fastpath failed for worker {cid}").into());
                }
            }
            if mutate_pct > 0 {
                let mut_ev = fs_write_event(
                    &format!("c-mut-{cid}"),
                    &format!("grp-{gid}"),
                    KIND_REQUEST,
                    &format!("p2-cw-mut-{cid}"),
                    &format!("~/proj/ext_conc_mut_{cid}.txt"),
                    None,
                );
                let body = serde_json::to_vec(&DecideRequest::new(event_to_json(&mut_ev)))?;
                if post_decide_bytes(&c, &u, body).await != HttpDecideOutcome::Allow {
                    return Err(format!("E3 retest warmup mutate failed for worker {cid}").into());
                }
            }
            AnyResult::Ok(())
        }));
    }
    for h in warm_handles {
        if let Err(err) = h.await? {
            drop(client);
            srv.stop().await;
            return Err(err);
        }
    }

    let groups = spec.groups.max(1);
    let group_seq: Arc<Vec<AtomicUsize>> =
        Arc::new((0..groups).map(|_| AtomicUsize::new(0)).collect());
    let m_before = srv.service.metrics();
    let wall_start = Instant::now();
    let soft_deadline = wall_start + spec.measure_duration;
    let hard_deadline = wall_start + spec.hard_duration;
    let done_counter = Arc::new(AtomicUsize::new(0));
    let start_barrier = Arc::new(Barrier::new(spec.concurrency));

    let mut handles = Vec::with_capacity(spec.concurrency);
    for cid in 0..spec.concurrency {
        let c = client.clone();
        let u = decide_url.clone();
        let counter = Arc::clone(&done_counter);
        let barrier = Arc::clone(&start_barrier);
        let g_seqs = Arc::clone(&group_seq);
        let concurrency = spec.concurrency;
        let min_req = spec.min_requests;
        let seed = spec.seed;
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let mut lats = Vec::new();
            let mut group_ok = vec![0u64; groups];
            let mut group_mut = vec![0u64; groups];
            let mut denies = 0u64;
            let mut errors = 0u64;
            let mut seq = 0usize;
            loop {
                let now = Instant::now();
                let remaining = hard_deadline.saturating_duration_since(now);
                if remaining.is_zero() {
                    break;
                }
                if now >= soft_deadline && counter.load(Ordering::Relaxed) >= min_req {
                    break;
                }
                let gid = worker_group_idx(cid, seq, groups, concurrency);
                let g_seq = g_seqs[gid].fetch_add(1, Ordering::Relaxed);
                let is_mut = is_group_mutating_op(mutate_pct, gid, g_seq, seed);
                let req_id = format!("p2-e3-{cid}-{seq}");
                seq += 1;
                let ev = if is_mut {
                    fs_write_event(
                        &format!("c-mut-{cid}"),
                        &format!("grp-{gid}"),
                        KIND_REQUEST,
                        &req_id,
                        &format!("~/proj/ext_conc_mut_{cid}.txt"),
                        None,
                    )
                } else {
                    fs_read_event(
                        &format!("c-fast-{cid}"),
                        &format!("grp-{gid}"),
                        KIND_REQUEST,
                        &req_id,
                        PUBLIC_PATH,
                        None,
                    )
                };
                let Ok(body) = serde_json::to_vec(&DecideRequest::new(event_to_json(&ev))) else {
                    errors += 1;
                    continue;
                };
                let req_timeout = hard_deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(5));
                if req_timeout.is_zero() {
                    break;
                }
                let t0 = Instant::now();
                let Ok(outcome) =
                    tokio::time::timeout(req_timeout, post_decide_bytes(&c, &u, body)).await
                else {
                    if Instant::now() >= hard_deadline {
                        break;
                    }
                    errors += 1;
                    continue;
                };
                let dt_us = t0.elapsed().as_secs_f64() * 1e6;
                match outcome {
                    HttpDecideOutcome::Allow => {
                        lats.push(dt_us);
                        group_ok[gid] += 1;
                        if is_mut {
                            group_mut[gid] += 1;
                        }
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    HttpDecideOutcome::Deny => denies += 1,
                    HttpDecideOutcome::Error => errors += 1,
                }
            }
            (lats, group_ok, group_mut, denies, errors)
        }));
    }

    let mut all_lats = Vec::with_capacity(spec.min_requests * 2);
    let mut total_group_ok = vec![0u64; groups];
    let mut total_group_mut = vec![0u64; groups];
    let mut denied_ops = 0u64;
    let mut error_ops = 0u64;
    for h in handles {
        let (lats, g_ok, g_mut, denies, errs) = h.await?;
        all_lats.extend(lats);
        for g in 0..groups {
            total_group_ok[g] += g_ok[g];
            total_group_mut[g] += g_mut[g];
        }
        denied_ops += denies;
        error_ops += errs;
    }
    let wall_secs = wall_start.elapsed().as_secs_f64().max(1e-6);
    let elapsed_ms = round3(wall_secs * 1000.0);
    let m_after = srv.service.metrics();
    drop(client);
    srv.stop().await;

    let stats = LatencyStats::from_us(&mut all_lats);
    let ok_ops = stats.samples as u64;
    if ok_ops == 0 {
        return Err(format!(
            "E3 retest {} rep={} G={} C={}: 0 Allow responses (denied_ops={denied_ops}, error_ops={error_ops})",
            spec.mode, spec.rep, spec.groups, spec.concurrency
        )
        .into());
    }
    if error_ops > 0 || denied_ops > 0 {
        return Err(format!(
            "E3 retest {} rep={} G={} C={}: unexpected non-allow outcomes (ok_ops={ok_ops}, denied_ops={denied_ops}, error_ops={error_ops})",
            spec.mode, spec.rep, spec.groups, spec.concurrency
        )
        .into());
    }

    let delta_commit_txns = m_after.commit_txns.saturating_sub(m_before.commit_txns);
    let delta_events = m_after
        .committed_events
        .saturating_sub(m_before.committed_events);
    let delta_fast = m_after
        .security_fastpath_decisions
        .saturating_sub(m_before.security_fastpath_decisions);
    let delta_mut = m_after
        .security_mutating_decisions
        .saturating_sub(m_before.security_mutating_decisions);

    let commit_stats = compute_durable_commit_stats(&m_before, &m_after, ok_ops);
    let avg_batch_size = if delta_commit_txns > 0 {
        delta_events as f64 / delta_commit_txns as f64
    } else {
        1.0
    };
    let sec_total = delta_fast.saturating_add(delta_mut);
    let mutating_frac = if sec_total > 0 {
        (delta_mut as f64 / sec_total as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let (min_group_mut_frac, max_group_mut_frac) =
        group_mut_frac_bounds(&total_group_ok, &total_group_mut);
    let qps = (ok_ops as f64) / wall_secs;

    Ok(json!({
        "run_id": spec.run_id,
        "seed": spec.seed,
        "rep": spec.rep,
        "order_pos": spec.order_pos,
        "mode": spec.mode,
        "groups": spec.groups,
        "concurrency": spec.concurrency,
        "ok_ops": ok_ops,
        "denied_ops": denied_ops,
        "error_ops": error_ops,
        "elapsed_ms": elapsed_ms,
        "qps": round3(qps),
        "p50_ms": stats.p50_ms(),
        "p95_ms": stats.p95_ms(),
        "p99_ms": stats.p99_ms(),
        "avg_batch_size": round3(avg_batch_size),
        "event_commits_per_1k": commit_stats.event_commits_per_1k,
        "meta_commits_per_1k": commit_stats.meta_commits_per_1k,
        "audit_commits_per_1k": commit_stats.audit_commits_per_1k,
        "durable_commits_per_1k": commit_stats.durable_commits_per_1k,
        "avg_audit_batch_size": commit_stats.avg_audit_batch_size,
        "fsyncs_per_1k": commit_stats.durable_commits_per_1k,
        "mutating_frac": round6(mutating_frac),
        "min_group_mut_frac": min_group_mut_frac,
        "max_group_mut_frac": max_group_mut_frac,
    }))
}

async fn run_ext_scale_conc_retest(
    out_dir: &Path,
    run_id: &str,
    seed: u64,
    smoke: bool,
) -> AnyResult<()> {
    let reps = if smoke { 2usize } else { 5usize };
    let groups_grid: &[usize] = if smoke { &[4, 8] } else { &[1, 4, 8] };
    let conc_grid: &[usize] = if smoke { &[4, 16] } else { &[4, 16, 32] };
    let warm_per_worker = if smoke { 2 } else { 4 };
    let measure_duration = if smoke {
        Duration::from_millis(180)
    } else {
        Duration::from_millis(450)
    };
    let hard_duration = if smoke {
        Duration::from_secs(2)
    } else {
        Duration::from_secs(4)
    };

    let mut gc_pairs = Vec::with_capacity(groups_grid.len() * conc_grid.len());
    for &g in groups_grid {
        for &c in conc_grid {
            gc_pairs.push((g, c));
        }
    }

    let mut writer = JsonlWriter::create(&out_dir.join("ext_scale_conc_retest.jsonl"))?;

    for rep in 0..reps {
        let mut order_pos = 0usize;
        for pair_offset in 0..gc_pairs.len() {
            let (groups, concurrency) = gc_pairs[(rep + pair_offset) % gc_pairs.len()];
            let min_requests = if smoke {
                (groups * 10).max(20)
            } else {
                (groups * 20).max(80)
            };
            for m_offset in 0..CONC_MODES.len() {
                let mode = CONC_MODES[(rep + m_offset) % CONC_MODES.len()];
                let row = run_conc_retest_cell(ConcCellSpec {
                    run_id,
                    seed,
                    rep,
                    order_pos,
                    mode,
                    groups,
                    concurrency,
                    warm_per_worker,
                    min_requests,
                    measure_duration,
                    hard_duration,
                })
                .await?;
                writer.write_value(&row)?;
                order_pos += 1;
            }
        }
    }

    writer.finish()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. E4: Direct No-PEP Baseline vs. DBox PEP (5-rep Interleaved)
// (<out_dir>/ext_node_pep_direct.jsonl)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum PepOpKind {
    ShellReadContent,
    ShellReadMeta,
    EgressHttpProxy,
    StdioMcpProxy,
}

#[derive(Debug, Clone, Copy)]
struct PepOpSpec {
    kind: PepOpKind,
    payload_bytes: usize,
}

impl PepOpSpec {
    fn operation_name(self) -> String {
        let tag = size_tag(self.payload_bytes);
        match self.kind {
            PepOpKind::ShellReadContent => format!("shell_read_{tag}"),
            PepOpKind::ShellReadMeta => format!("shell_meta_{tag}"),
            PepOpKind::EgressHttpProxy => format!("egress_http_{tag}"),
            PepOpKind::StdioMcpProxy => format!("stdio_mcp_{tag}"),
        }
    }
}

fn pep_operation_grid() -> Vec<PepOpSpec> {
    vec![
        PepOpSpec {
            kind: PepOpKind::ShellReadContent,
            payload_bytes: 1024,
        },
        PepOpSpec {
            kind: PepOpKind::ShellReadContent,
            payload_bytes: 65_536,
        },
        PepOpSpec {
            kind: PepOpKind::ShellReadContent,
            payload_bytes: 1_048_576,
        },
        PepOpSpec {
            kind: PepOpKind::ShellReadContent,
            payload_bytes: 4_194_304,
        },
        PepOpSpec {
            kind: PepOpKind::ShellReadMeta,
            payload_bytes: 1024,
        },
        PepOpSpec {
            kind: PepOpKind::ShellReadMeta,
            payload_bytes: 65_536,
        },
        PepOpSpec {
            kind: PepOpKind::ShellReadMeta,
            payload_bytes: 1_048_576,
        },
        PepOpSpec {
            kind: PepOpKind::ShellReadMeta,
            payload_bytes: 4_194_304,
        },
        PepOpSpec {
            kind: PepOpKind::EgressHttpProxy,
            payload_bytes: 1024,
        },
        PepOpSpec {
            kind: PepOpKind::EgressHttpProxy,
            payload_bytes: 65_536,
        },
        PepOpSpec {
            kind: PepOpKind::StdioMcpProxy,
            payload_bytes: 1024,
        },
        PepOpSpec {
            kind: PepOpKind::StdioMcpProxy,
            payload_bytes: 65_536,
        },
    ]
}

fn write_blob_file(path: &Path, size: usize) -> AnyResult<()> {
    let mut f = File::create(path)?;
    let chunk = vec![0x5au8; 64 * 1024];
    let mut rem = size;
    while rem > 0 {
        let n = rem.min(chunk.len());
        f.write_all(&chunk[..n])?;
        rem -= n;
    }
    f.flush()?;
    Ok(())
}

async fn spawn_local_upstream() -> AnyResult<(SocketAddr, oneshot::Sender<()>, JoinHandle<()>)> {
    let router = Router::new().fallback(any(|_body: Bytes| async { "ok" }));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    Ok((addr, tx, task))
}

async fn bench_shell_fs_variant(
    read_content: bool,
    with_pep: bool,
    payload_bytes: usize,
    warmup: usize,
    samples: usize,
) -> AnyResult<LatencyStats> {
    let home_dir = tempfile::tempdir()?;
    let home = fs::canonicalize(home_dir.path())?;
    let proj = home.join("proj");
    fs::create_dir_all(&proj)?;
    let file_path = proj.join(format!("blob_{}.bin", size_tag(payload_bytes)));
    write_blob_file(&file_path, payload_bytes)?;

    if !with_pep {
        let stats = tokio::task::spawn_blocking(move || -> AnyResult<LatencyStats> {
            for _ in 0..warmup {
                if read_content {
                    let data = fs::read(&file_path)?;
                    if black_box(data.len()) != payload_bytes {
                        return Err("direct shell_read length mismatch".into());
                    }
                } else {
                    let meta = fs::metadata(&file_path)?;
                    if black_box(meta.len()) as usize != payload_bytes {
                        return Err("direct shell_meta length mismatch".into());
                    }
                }
            }
            let mut lats_us = Vec::with_capacity(samples);
            for _ in 0..samples {
                let t0 = Instant::now();
                if read_content {
                    let data = fs::read(&file_path)?;
                    if black_box(data.len()) != payload_bytes {
                        return Err("direct shell_read length mismatch".into());
                    }
                } else {
                    let meta = fs::metadata(&file_path)?;
                    if black_box(meta.len()) as usize != payload_bytes {
                        return Err("direct shell_meta length mismatch".into());
                    }
                }
                lats_us.push(t0.elapsed().as_secs_f64() * 1e6);
            }
            Ok(LatencyStats::from_us(&mut lats_us))
        })
        .await??;
        return Ok(stats);
    }

    let srv = spawn_pdp_security(
        bench_pdp_config(None),
        RuntimeOptions::default(),
        ifc_only_security_config(),
    )
    .await?;
    let client = make_pdp_client(&srv.url, None, Duration::from_secs(10))?;
    let interceptor = DistributedShellInterceptor::new(
        client.clone(),
        NodeIdentity::new("agent-ext-fh", "group-g"),
        Some(home),
        BTreeMap::new(),
    );
    let path_str = file_path.to_string_lossy().into_owned();
    let fs_op = if read_content {
        FsOperation::ReadContent
    } else {
        FsOperation::ReadMetadata {
            follow_symlinks: true,
        }
    };

    for _ in 0..warmup {
        let permit = interceptor
            .intercept(&ShellAttempt::Filesystem {
                path: &path_str,
                operation: fs_op,
            })
            .await?;
        if read_content {
            let data = fs::read(&file_path)?;
            if black_box(data.len()) != payload_bytes {
                client.flush_indeterminate(Duration::ZERO);
                srv.stop().await;
                return Err("dbox_pep shell_read length mismatch".into());
            }
        } else {
            let meta = fs::metadata(&file_path)?;
            if black_box(meta.len()) as usize != payload_bytes {
                client.flush_indeterminate(Duration::ZERO);
                srv.stop().await;
                return Err("dbox_pep shell_meta length mismatch".into());
            }
        }
        permit
            .record_outcome(ShellOutcome::Kernel(ShellResult::Completed))
            .await?;
    }

    let mut lats_us = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        let permit = interceptor
            .intercept(&ShellAttempt::Filesystem {
                path: &path_str,
                operation: fs_op,
            })
            .await?;
        if read_content {
            let data = fs::read(&file_path)?;
            if black_box(data.len()) != payload_bytes {
                client.flush_indeterminate(Duration::ZERO);
                srv.stop().await;
                return Err("dbox_pep shell_read length mismatch".into());
            }
        } else {
            let meta = fs::metadata(&file_path)?;
            if black_box(meta.len()) as usize != payload_bytes {
                client.flush_indeterminate(Duration::ZERO);
                srv.stop().await;
                return Err("dbox_pep shell_meta length mismatch".into());
            }
        }
        permit
            .record_outcome(ShellOutcome::Kernel(ShellResult::Completed))
            .await?;
        lats_us.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    client.flush_indeterminate(Duration::ZERO);
    srv.stop().await;
    Ok(LatencyStats::from_us(&mut lats_us))
}

async fn bench_egress_http_variant(
    with_pep: bool,
    payload_bytes: usize,
    warmup: usize,
    samples: usize,
) -> AnyResult<LatencyStats> {
    let (upstream_addr, up_tx, up_task) = spawn_local_upstream().await?;
    let upstream_port = upstream_addr.port();
    let url = format!("http://{upstream_addr}/data");
    let body = Bytes::from(vec![b'x'; payload_bytes]);
    let http_client = build_keepalive_client(4)?;

    if !with_pep {
        let mut lats_us = Vec::with_capacity(samples);
        for i in 0..(warmup + samples) {
            let t0 = Instant::now();
            let resp = http_client.post(&url).body(body.clone()).send().await?;
            if !resp.status().is_success() {
                drop(http_client);
                let _ = up_tx.send(());
                let _ = up_task.await;
                return Err(format!("direct egress upstream status {}", resp.status()).into());
            }
            let _ = resp.bytes().await?;
            if i >= warmup {
                lats_us.push(t0.elapsed().as_secs_f64() * 1e6);
            }
        }
        drop(http_client);
        let _ = up_tx.send(());
        let _ = up_task.await;
        return Ok(LatencyStats::from_us(&mut lats_us));
    }

    let dir = tempfile::tempdir()?;
    let srv = spawn_pdp_security(
        bench_pdp_config(Some(dir.path().join("egress_pep.redb"))),
        RuntimeOptions::default(),
        full_security_config(),
    )
    .await?;
    let seed_ev = fs_read_event(
        "agent-ext-egress",
        "group-g",
        KIND_REQUEST,
        "seed-ext-egress",
        ENV_PATH,
        None,
    );
    let _ = srv
        .service
        .decide(DecideRequest::new(event_to_json(&seed_ev)))?;

    let pdp_client = make_pdp_client(&srv.url, None, Duration::from_secs(10))?;
    let interceptor = Arc::new(DistributedEgressInterceptor::new(
        pdp_client.clone(),
        NodeIdentity::new("agent-ext-egress", "group-g"),
    ));

    let mut lats_us = Vec::with_capacity(samples);
    for i in 0..(warmup + samples) {
        let t0 = Instant::now();
        let int_c = Arc::clone(&interceptor);
        let permit = tokio::task::spawn_blocking(move || {
            int_c.intercept(&EgressAttempt::HttpRequest {
                host: "vault.internal",
                port: upstream_port,
                method: "POST",
                path: "/data",
                body_bytes: payload_bytes,
                intercepted: true,
                mcp: None,
                mcp_source: None,
                websocket: false,
            })
        })
        .await??;
        let resp = http_client.post(&url).body(body.clone()).send().await?;
        let status = resp.status().as_u16();
        let _ = resp.bytes().await?;
        tokio::task::spawn_blocking(move || {
            permit.record_outcome(EgressOutcome::Replied {
                accepted_bytes: payload_bytes,
                status,
            })
        })
        .await??;
        if i >= warmup {
            lats_us.push(t0.elapsed().as_secs_f64() * 1e6);
        }
    }

    pdp_client.flush_indeterminate(Duration::ZERO);
    drop(http_client);
    srv.stop().await;
    let _ = up_tx.send(());
    let _ = up_task.await;
    Ok(LatencyStats::from_us(&mut lats_us))
}

fn validate_stdio_mcp_reply(
    raw_line: &str,
    expected_id: u64,
    min_payload_bytes: usize,
    label: &str,
) -> AnyResult<()> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return Err(format!("{label}: empty reply").into());
    }
    let val: JsonValue = serde_json::from_str(trimmed)
        .map_err(|err| format!("{label}: invalid JSON reply ({err})"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{label}: reply is not a JSON object"))?;
    if obj.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
        return Err(format!("{label}: missing jsonrpc 2.0").into());
    }
    if obj.get("id").and_then(JsonValue::as_u64) != Some(expected_id) {
        return Err(format!("{label}: reply id mismatch (expected {expected_id})").into());
    }
    if obj.get("error").is_some_and(|v| !v.is_null()) {
        return Err(format!("{label}: returned JSON-RPC error").into());
    }
    if trimmed.len() < min_payload_bytes {
        return Err(format!(
            "{label}: reply shorter than expected ({} < {min_payload_bytes})",
            trimmed.len()
        )
        .into());
    }
    Ok(())
}

fn exchange_stdio_mcp_frames<W: std::io::Write, R: Read>(
    mut writer: W,
    reader_src: R,
    warmup: usize,
    samples: usize,
    payload_bytes: usize,
    label: &str,
) -> AnyResult<LatencyStats> {
    let mut reader = BufReader::new(reader_src);
    let mut resp_line = String::new();

    for i in 0..warmup {
        let req_id = (i + 1) as u64;
        let req = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{req_id},\"method\":\"tools/call\",\"params\":{{\"name\":\"echo\",\"arguments\":{{}}}}}}\n"
        );
        writer.write_all(req.as_bytes())?;
        writer.flush()?;
        resp_line.clear();
        if reader.read_line(&mut resp_line)? == 0 {
            return Err(format!("{label}: unexpected EOF during warmup {i}").into());
        }
        validate_stdio_mcp_reply(&resp_line, req_id, payload_bytes, label)?;
    }

    let mut lats_us = Vec::with_capacity(samples);
    for i in 0..samples {
        let req_id = (warmup + i + 1) as u64;
        let req = match i % 3 {
            0 => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{req_id},\"method\":\"tools/call\",\"params\":{{\"name\":\"echo\",\"arguments\":{{}}}}}}\n"
            ),
            1 => format!("{{\"jsonrpc\":\"2.0\",\"id\":{req_id},\"method\":\"tools/list\"}}\n"),
            _ => format!(
                concat!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{req_id},\"method\":\"resources/read\",\"params\":{{\"uri\":\"file:",
                    "//",
                    "/proj/doc.txt\"}}}}\n"
                ),
                req_id = req_id
            ),
        };
        let t0 = Instant::now();
        writer.write_all(req.as_bytes())?;
        writer.flush()?;
        resp_line.clear();
        let n = reader.read_line(&mut resp_line)?;
        let elapsed_us = t0.elapsed().as_secs_f64() * 1e6;
        if n == 0 {
            return Err(format!("{label}: unexpected EOF during sample {i}").into());
        }
        validate_stdio_mcp_reply(&resp_line, req_id, payload_bytes, label)?;
        lats_us.push(elapsed_us);
    }

    Ok(LatencyStats::from_us(&mut lats_us))
}

fn spawn_mock_mcp_child(payload_bytes: usize) -> AnyResult<Child> {
    Ok(Command::new("python3")
        .args(["-u", "-c", MOCK_STDIO_MCP_PY, &payload_bytes.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?)
}

fn bench_stdio_mcp_direct_blocking(
    payload_bytes: usize,
    warmup: usize,
    samples: usize,
) -> AnyResult<LatencyStats> {
    let mut child = spawn_mock_mcp_child(payload_bytes)?;
    let child_stdin = child.stdin.take().ok_or("direct mcp: missing stdin")?;
    let child_stdout = child.stdout.take().ok_or("direct mcp: missing stdout")?;
    let res = exchange_stdio_mcp_frames(
        child_stdin,
        child_stdout,
        warmup,
        samples,
        payload_bytes,
        "stdio_mcp_direct",
    );
    if res.is_err() {
        let _ = child.kill();
    }
    let output = child.wait_with_output()?;
    let stats = res?;
    if !output.status.success() {
        return Err(format!(
            "stdio_mcp_direct child failed: {} ({})",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(stats)
}

fn bench_stdio_mcp_pep_blocking(
    pdp_url: &str,
    payload_bytes: usize,
    warmup: usize,
    samples: usize,
) -> AnyResult<LatencyStats> {
    let mut cfg = PdpClientConfig::new(pdp_url);
    cfg.strict_record = true;
    cfg.timeout = Duration::from_secs(10);
    let client = PdpClient::new(cfg)?;
    let proxy = StdioMcpProxy::new(
        client.clone(),
        NodeIdentity::new("agent-ext-stdio-mcp", "group-mcp"),
        "issues-mcp",
    );

    let mut child = spawn_mock_mcp_child(payload_bytes)?;
    let child_stdin = child.stdin.take().ok_or("pep mcp: missing child stdin")?;
    let child_stdout = child.stdout.take().ok_or("pep mcp: missing child stdout")?;
    let (c2p_read, c2p_write) = std::io::pipe()?;
    let (p2c_read, p2c_write) = std::io::pipe()?;

    let proxy_thread = std::thread::spawn(move || {
        proxy.proxy_streams(c2p_read, child_stdin, child_stdout, p2c_write)
    });

    let res = exchange_stdio_mcp_frames(
        c2p_write,
        p2c_read,
        warmup,
        samples,
        payload_bytes,
        "stdio_mcp_pep",
    );
    if res.is_err() {
        let _ = child.kill();
    }
    let proxy_res = proxy_thread
        .join()
        .map_err(|_| "stdio_mcp_pep proxy thread panicked")?;
    let output = child.wait_with_output()?;
    client.flush_indeterminate(Duration::ZERO);
    let stats = res?;
    proxy_res?;
    if !output.status.success() {
        return Err(format!(
            "stdio_mcp_pep child failed: {} ({})",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(stats)
}

async fn bench_stdio_mcp_variant(
    with_pep: bool,
    payload_bytes: usize,
    warmup: usize,
    samples: usize,
) -> AnyResult<LatencyStats> {
    if !with_pep {
        return tokio::task::spawn_blocking(move || {
            bench_stdio_mcp_direct_blocking(payload_bytes, warmup, samples)
        })
        .await?;
    }
    let dir = tempfile::tempdir()?;
    let srv = spawn_pdp_security(
        bench_pdp_config(Some(dir.path().join("stdio_mcp_pep.redb"))),
        RuntimeOptions::default(),
        full_security_config(),
    )
    .await?;
    let url = srv.url.clone();
    let res = tokio::task::spawn_blocking(move || {
        bench_stdio_mcp_pep_blocking(&url, payload_bytes, warmup, samples)
    })
    .await?;
    srv.stop().await;
    res
}

async fn run_ext_node_pep_direct(
    out_dir: &Path,
    run_id: &str,
    seed: u64,
    smoke: bool,
) -> AnyResult<()> {
    let reps = if smoke { 2usize } else { 5usize };
    let ops = pep_operation_grid();

    let mut writer = JsonlWriter::create(&out_dir.join("ext_node_pep_direct.jsonl"))?;

    for rep in 0..reps {
        let mut order_pos = 0usize;
        // Shift by (rep * 3) % ops.len() so rep 0 emits canonical display order while reps 1..4
        // interleave both operation families and payload sizes across the run.
        let op_shift = (rep * 3) % ops.len();
        for idx in 0..ops.len() {
            let orig_idx = (op_shift + idx) % ops.len();
            let spec = ops[orig_idx];
            let op_name = spec.operation_name();
            let (warmup, samples) = match spec.kind {
                PepOpKind::ShellReadContent | PepOpKind::ShellReadMeta => {
                    if smoke {
                        (10, 30)
                    } else {
                        (30, 100)
                    }
                }
                PepOpKind::EgressHttpProxy | PepOpKind::StdioMcpProxy => {
                    if smoke {
                        (5, 30)
                    } else {
                        (15, 120)
                    }
                }
            };
            for (variant_name, with_pep) in pep_variant_order(rep, orig_idx) {
                let stats = match spec.kind {
                    PepOpKind::ShellReadContent => {
                        bench_shell_fs_variant(true, with_pep, spec.payload_bytes, warmup, samples)
                            .await?
                    }
                    PepOpKind::ShellReadMeta => {
                        bench_shell_fs_variant(false, with_pep, spec.payload_bytes, warmup, samples)
                            .await?
                    }
                    PepOpKind::EgressHttpProxy => {
                        bench_egress_http_variant(with_pep, spec.payload_bytes, warmup, samples)
                            .await?
                    }
                    PepOpKind::StdioMcpProxy => {
                        bench_stdio_mcp_variant(with_pep, spec.payload_bytes, warmup, samples)
                            .await?
                    }
                };
                writer.write_value(&json!({
                    "run_id": run_id,
                    "seed": seed,
                    "rep": rep,
                    "order_pos": order_pos,
                    "operation": op_name,
                    "variant": variant_name,
                    "payload_bytes": spec.payload_bytes,
                    "measured_ops": stats.samples,
                    "p50_ms": round6(stats.p50_us / 1000.0),
                    "p95_ms": round6(stats.p95_us / 1000.0),
                    "p99_ms": round6(stats.p99_us / 1000.0),
                    "mean_ms": round6(stats.mean_us / 1000.0),
                }))?;
                order_pos += 1;
            }
        }
    }

    writer.finish()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Noisy-Neighbor Cross-Group Write-Lock Interference
// (<out_dir>/ext_noisy_neighbor.jsonl)
// ---------------------------------------------------------------------------

const NOISY_SCENARIOS: [(&str, usize); 4] = [
    ("quiet_only", 0),
    ("attacker_100pct_mutate", 1),
    ("attacker_100pct_mutate", 4),
    ("attacker_100pct_mutate", 8),
];

struct NoisyCellSpec<'a> {
    run_id: &'a str,
    seed: u64,
    rep: usize,
    order_pos: usize,
    scenario: &'a str,
    victim_groups: usize,
    victim_concurrency: usize,
    attacker_concurrency: usize,
    warm_per_worker: usize,
    min_victim_requests: usize,
    measure_duration: Duration,
    hard_duration: Duration,
}

async fn run_noisy_cell(spec: NoisyCellSpec<'_>) -> AnyResult<JsonValue> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("noisy.redb");
    let srv = spawn_pdp_security(
        bench_pdp_config(Some(db_path)),
        RuntimeOptions::default(),
        full_security_config(),
    )
    .await?;

    // Pre-taint every attacker principal in disjoint "group-attacker" so every attacker fs:write
    // triggers `security_eval_lock.write()` + dirty taint persistence commit.
    for aid in 0..spec.attacker_concurrency {
        let ev = fs_read_event(
            &format!("attacker-{aid}"),
            "group-attacker",
            KIND_REQUEST,
            &format!("seed-nn-atk-{aid}"),
            ENV_PATH,
            None,
        );
        let resp = srv.service.decide(DecideRequest::new(event_to_json(&ev)))?;
        if resp.decision != DecisionKind::Allow {
            srv.stop().await;
            return Err(format!("noisy_neighbor attacker seed read failed for {aid}").into());
        }
    }

    let total_workers = spec.victim_concurrency + spec.attacker_concurrency;
    let client = build_keepalive_client(total_workers + 16)?;
    let decide_url = format!("{}/v1/decide", srv.url);

    // Warmup both victim and attacker connection pools before timing.
    let mut warm_handles = Vec::with_capacity(total_workers);
    for vid in 0..spec.victim_concurrency {
        let c = client.clone();
        let u = decide_url.clone();
        let vg = spec.victim_groups.max(1);
        let warm_per = spec.warm_per_worker;
        warm_handles.push(tokio::spawn(async move {
            let gid = vid % vg;
            for w in 0..warm_per {
                let ev = fs_read_event(
                    &format!("victim-{vid}"),
                    &format!("grp-victim-{gid}"),
                    KIND_REQUEST,
                    &format!("nn-vw-{vid}-{w}"),
                    PUBLIC_PATH,
                    None,
                );
                let body = serde_json::to_vec(&DecideRequest::new(event_to_json(&ev)))?;
                if post_decide_bytes(&c, &u, body).await != HttpDecideOutcome::Allow {
                    return Err(
                        format!("noisy_neighbor victim warmup failed for worker {vid}").into(),
                    );
                }
            }
            AnyResult::Ok(())
        }));
    }
    for aid in 0..spec.attacker_concurrency {
        let c = client.clone();
        let u = decide_url.clone();
        let warm_per = (spec.warm_per_worker / 2).max(1);
        warm_handles.push(tokio::spawn(async move {
            for w in 0..warm_per {
                let ev = fs_write_event(
                    &format!("attacker-{aid}"),
                    "group-attacker",
                    KIND_REQUEST,
                    &format!("nn-aw-{aid}-{w}"),
                    &format!("~/proj/nn_attacker_{aid}.txt"),
                    None,
                );
                let body = serde_json::to_vec(&DecideRequest::new(event_to_json(&ev)))?;
                if post_decide_bytes(&c, &u, body).await != HttpDecideOutcome::Allow {
                    return Err(
                        format!("noisy_neighbor attacker warmup failed for worker {aid}").into(),
                    );
                }
            }
            AnyResult::Ok(())
        }));
    }
    for h in warm_handles {
        if let Err(err) = h.await? {
            drop(client);
            srv.stop().await;
            return Err(err);
        }
    }

    let m_before = srv.service.metrics();
    let start_barrier = Arc::new(Barrier::new(total_workers + 1));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let victim_done = Arc::new(AtomicUsize::new(0));
    let hard_duration = spec.hard_duration;
    let measure_duration = spec.measure_duration;

    let mut victim_handles = Vec::with_capacity(spec.victim_concurrency);
    for vid in 0..spec.victim_concurrency {
        let c = client.clone();
        let u = decide_url.clone();
        let barrier = Arc::clone(&start_barrier);
        let stop = Arc::clone(&stop_flag);
        let v_cnt = Arc::clone(&victim_done);
        let vg = spec.victim_groups.max(1);
        victim_handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let hard_deadline = Instant::now() + hard_duration;
            let gid = vid % vg;
            let mut lats = Vec::new();
            let mut denies = 0u64;
            let mut errors = 0u64;
            let mut seq = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let remaining = hard_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let ev = fs_read_event(
                    &format!("victim-{vid}"),
                    &format!("grp-victim-{gid}"),
                    KIND_REQUEST,
                    &format!("nn-v-{vid}-{seq}"),
                    PUBLIC_PATH,
                    None,
                );
                seq += 1;
                let Ok(body) = serde_json::to_vec(&DecideRequest::new(event_to_json(&ev))) else {
                    errors += 1;
                    continue;
                };
                let t0 = Instant::now();
                let Ok(outcome) = tokio::time::timeout(
                    remaining.min(Duration::from_secs(5)),
                    post_decide_bytes(&c, &u, body),
                )
                .await
                else {
                    if Instant::now() >= hard_deadline {
                        break;
                    }
                    errors += 1;
                    continue;
                };
                let dt_us = t0.elapsed().as_secs_f64() * 1e6;
                match outcome {
                    HttpDecideOutcome::Allow => {
                        lats.push(dt_us);
                        v_cnt.fetch_add(1, Ordering::Relaxed);
                    }
                    HttpDecideOutcome::Deny => denies += 1,
                    HttpDecideOutcome::Error => errors += 1,
                }
            }
            (lats, denies, errors)
        }));
    }

    let mut attacker_handles = Vec::with_capacity(spec.attacker_concurrency);
    for aid in 0..spec.attacker_concurrency {
        let c = client.clone();
        let u = decide_url.clone();
        let barrier = Arc::clone(&start_barrier);
        let stop = Arc::clone(&stop_flag);
        attacker_handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let hard_deadline = Instant::now() + hard_duration;
            let mut lats = Vec::new();
            let mut denies = 0u64;
            let mut errors = 0u64;
            let mut seq = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let remaining = hard_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let ev = fs_write_event(
                    &format!("attacker-{aid}"),
                    "group-attacker",
                    KIND_REQUEST,
                    &format!("nn-a-{aid}-{seq}"),
                    &format!("~/proj/nn_attacker_{aid}.txt"),
                    None,
                );
                seq += 1;
                let Ok(body) = serde_json::to_vec(&DecideRequest::new(event_to_json(&ev))) else {
                    errors += 1;
                    continue;
                };
                let t0 = Instant::now();
                let Ok(outcome) = tokio::time::timeout(
                    remaining.min(Duration::from_secs(5)),
                    post_decide_bytes(&c, &u, body),
                )
                .await
                else {
                    if Instant::now() >= hard_deadline {
                        break;
                    }
                    errors += 1;
                    continue;
                };
                let dt_us = t0.elapsed().as_secs_f64() * 1e6;
                match outcome {
                    HttpDecideOutcome::Allow => lats.push(dt_us),
                    HttpDecideOutcome::Deny => denies += 1,
                    HttpDecideOutcome::Error => errors += 1,
                }
            }
            (lats, denies, errors)
        }));
    }

    // Release all victims and attackers together and drive the shared stop signal.
    start_barrier.wait().await;
    let wall_start = Instant::now();
    let soft_deadline = wall_start + measure_duration;
    let hard_deadline = wall_start + hard_duration;
    tokio::time::sleep_until(tokio::time::Instant::from_std(soft_deadline)).await;
    while victim_done.load(Ordering::Relaxed) < spec.min_victim_requests
        && Instant::now() < hard_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop_flag.store(true, Ordering::Relaxed);

    let mut victim_lats = Vec::with_capacity(spec.min_victim_requests * 2);
    let mut victim_denied_ops = 0u64;
    let mut victim_error_ops = 0u64;
    for h in victim_handles {
        let (lats, denies, errs) = h.await?;
        victim_lats.extend(lats);
        victim_denied_ops += denies;
        victim_error_ops += errs;
    }
    let mut attacker_lats = Vec::new();
    let mut attacker_denied_ops = 0u64;
    let mut attacker_error_ops = 0u64;
    for h in attacker_handles {
        let (lats, denies, errs) = h.await?;
        attacker_lats.extend(lats);
        attacker_denied_ops += denies;
        attacker_error_ops += errs;
    }
    let wall_secs = wall_start.elapsed().as_secs_f64().max(1e-6);
    let elapsed_ms = round3(wall_secs * 1000.0);
    let m_after = srv.service.metrics();
    drop(client);
    srv.stop().await;

    let victim_stats = LatencyStats::from_us(&mut victim_lats);
    let attacker_stats = LatencyStats::from_us(&mut attacker_lats);
    let victim_ok_ops = victim_stats.samples as u64;
    let attacker_ok_ops = attacker_stats.samples as u64;
    if victim_ok_ops == 0 {
        return Err(format!(
            "noisy_neighbor {} rep={} G={} Ac={}: 0 victim Allow responses (victim_denied_ops={victim_denied_ops}, victim_error_ops={victim_error_ops})",
            spec.scenario, spec.rep, spec.victim_groups, spec.attacker_concurrency
        )
        .into());
    }
    if victim_error_ops > 0
        || victim_denied_ops > 0
        || attacker_error_ops > 0
        || attacker_denied_ops > 0
    {
        return Err(format!(
            "noisy_neighbor {} rep={} G={} Ac={}: unexpected non-allow outcomes (victim_ok={victim_ok_ops}, victim_denied={victim_denied_ops}, victim_error={victim_error_ops}, attacker_ok={attacker_ok_ops}, attacker_denied={attacker_denied_ops}, attacker_error={attacker_error_ops})",
            spec.scenario, spec.rep, spec.victim_groups, spec.attacker_concurrency
        )
        .into());
    }

    let victim_qps = (victim_ok_ops as f64) / wall_secs;
    let (attacker_qps, attacker_p99_ms) = if spec.attacker_concurrency == 0 {
        (0.0, 0.0)
    } else {
        (
            (attacker_ok_ops as f64) / wall_secs,
            attacker_stats.p99_ms(),
        )
    };

    let total_ok_ops = victim_ok_ops.saturating_add(attacker_ok_ops);
    let commit_stats = compute_durable_commit_stats(&m_before, &m_after, total_ok_ops);

    Ok(json!({
        "run_id": spec.run_id,
        "seed": spec.seed,
        "rep": spec.rep,
        "order_pos": spec.order_pos,
        "scenario": spec.scenario,
        "victim_groups": spec.victim_groups,
        "victim_concurrency": spec.victim_concurrency,
        "attacker_concurrency": spec.attacker_concurrency,
        "victim_ok_ops": victim_ok_ops,
        "victim_denied_ops": victim_denied_ops,
        "victim_error_ops": victim_error_ops,
        "attacker_ok_ops": attacker_ok_ops,
        "attacker_error_ops": attacker_error_ops,
        "elapsed_ms": elapsed_ms,
        "victim_qps": round3(victim_qps),
        "victim_p50_ms": victim_stats.p50_ms(),
        "victim_p95_ms": victim_stats.p95_ms(),
        "victim_p99_ms": victim_stats.p99_ms(),
        "attacker_qps": round3(attacker_qps),
        "attacker_p99_ms": attacker_p99_ms,
        "event_commits_per_1k": commit_stats.event_commits_per_1k,
        "meta_commits_per_1k": commit_stats.meta_commits_per_1k,
        "audit_commits_per_1k": commit_stats.audit_commits_per_1k,
        "durable_commits_per_1k": commit_stats.durable_commits_per_1k,
        "avg_audit_batch_size": commit_stats.avg_audit_batch_size,
        "total_fsyncs_per_1k": commit_stats.durable_commits_per_1k,
    }))
}

async fn run_ext_noisy_neighbor(
    out_dir: &Path,
    run_id: &str,
    seed: u64,
    smoke: bool,
) -> AnyResult<()> {
    let reps = if smoke { 2usize } else { 5usize };
    let victim_groups_grid: &[usize] = if smoke { &[4] } else { &[4, 7] };
    let victim_concurrency = 16usize;
    let warm_per_worker = if smoke { 2 } else { 4 };
    let min_victim_requests = if smoke { 20 } else { 60 };
    let measure_duration = if smoke {
        Duration::from_millis(250)
    } else {
        Duration::from_millis(600)
    };
    let hard_duration = if smoke {
        Duration::from_secs(3)
    } else {
        Duration::from_secs(5)
    };

    let mut writer = JsonlWriter::create(&out_dir.join("ext_noisy_neighbor.jsonl"))?;

    for rep in 0..reps {
        let mut order_pos = 0usize;
        for vg_offset in 0..victim_groups_grid.len() {
            let victim_groups = victim_groups_grid[(rep + vg_offset) % victim_groups_grid.len()];
            for s_offset in 0..NOISY_SCENARIOS.len() {
                let (scenario, attacker_concurrency) =
                    NOISY_SCENARIOS[(rep + s_offset) % NOISY_SCENARIOS.len()];
                let row = run_noisy_cell(NoisyCellSpec {
                    run_id,
                    seed,
                    rep,
                    order_pos,
                    scenario,
                    victim_groups,
                    victim_concurrency,
                    attacker_concurrency,
                    warm_per_worker,
                    min_victim_requests,
                    measure_duration,
                    hard_duration,
                })
                .await?;
                writer.write_value(&row)?;
                order_pos += 1;
            }
        }
    }

    writer.finish()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Entry Point
// ---------------------------------------------------------------------------

pub async fn run(
    out_dir: &Path,
    seed: u64,
    smoke: bool,
    run_id: Option<&str>,
    only: Option<&str>,
) -> AnyResult<()> {
    fs::create_dir_all(out_dir)?;
    let resolved_run_id = match run_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_owned(),
        None if smoke => format!("ifc-ext-smoke-seed{seed}"),
        None => format!("ifc-ext-seed{seed}"),
    };

    let target = only
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all");
    match target {
        "all" => {
            run_ext_micro_retest(out_dir, &resolved_run_id, seed, smoke).await?;
            run_ext_scale_conc_retest(out_dir, &resolved_run_id, seed, smoke).await?;
            run_ext_node_pep_direct(out_dir, &resolved_run_id, seed, smoke).await?;
            run_ext_noisy_neighbor(out_dir, &resolved_run_id, seed, smoke).await?;
            Ok(())
        }
        "micro" => run_ext_micro_retest(out_dir, &resolved_run_id, seed, smoke).await,
        "conc" => run_ext_scale_conc_retest(out_dir, &resolved_run_id, seed, smoke).await,
        "pep" => run_ext_node_pep_direct(out_dir, &resolved_run_id, seed, smoke).await,
        "noisy" => run_ext_noisy_neighbor(out_dir, &resolved_run_id, seed, smoke).await,
        other => Err(format!(
            "unsupported `only` selector `{other}`; expected one of: all, micro, conc, pep, noisy"
        )
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_commit_stats_separates_tiers_and_includes_audit() {
        let before = PdpMetrics {
            commit_txns: 10,
            meta_commit_txns: 2,
            audit_commit_txns: 5,
            audit_committed_records: 20,
            ..PdpMetrics::default()
        };
        let after = PdpMetrics {
            commit_txns: 60,
            meta_commit_txns: 7,
            audit_commit_txns: 30,
            audit_committed_records: 270,
            ..PdpMetrics::default()
        };
        let stats = compute_durable_commit_stats(&before, &after, 250);
        assert_eq!(stats.event_commits_per_1k, 200.0);
        assert_eq!(stats.meta_commits_per_1k, 20.0);
        assert_eq!(stats.audit_commits_per_1k, 100.0);
        assert_eq!(stats.durable_commits_per_1k, 320.0);
        assert_eq!(stats.avg_audit_batch_size, 10.0);

        let zero_audit = compute_durable_commit_stats(&before, &before, 100);
        assert_eq!(zero_audit.durable_commits_per_1k, 0.0);
        assert_eq!(zero_audit.avg_audit_batch_size, 0.0);
    }

    #[test]
    fn group_mutation_schedule_uniform_across_groups_g4_and_g8() {
        for &groups in &[4usize, 8usize] {
            for &mutate_pct in &[10usize, 50usize] {
                for &concurrency in &[4usize, 16usize, 32usize] {
                    for &seed in &[17u64, 42u64] {
                        let group_seq: Vec<AtomicUsize> =
                            (0..groups).map(|_| AtomicUsize::new(0)).collect();
                        let mut group_ok = vec![0u64; groups];
                        let mut group_mut = vec![0u64; groups];
                        let ops_per_worker = 200usize;
                        for seq in 0..ops_per_worker {
                            for cid in 0..concurrency {
                                let gid = worker_group_idx(cid, seq, groups, concurrency);
                                let g_seq = group_seq[gid].fetch_add(1, Ordering::Relaxed);
                                group_ok[gid] += 1;
                                if is_group_mutating_op(mutate_pct, gid, g_seq, seed) {
                                    group_mut[gid] += 1;
                                }
                            }
                        }
                        let expected = (mutate_pct as f64) / 100.0;
                        let (min_frac, max_frac) = group_mut_frac_bounds(&group_ok, &group_mut);
                        for (gid, &ok) in group_ok.iter().enumerate() {
                            assert!(
                                ok >= 100,
                                "G={groups} pct={mutate_pct} C={concurrency} seed={seed} grp={gid} ok={ok}"
                            );
                        }
                        assert!(
                            (min_frac - expected).abs() <= 0.015
                                && (max_frac - expected).abs() <= 0.015,
                            "G={groups} pct={mutate_pct} C={concurrency} seed={seed}: expected ~{expected}, got min={min_frac}, max={max_frac}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn pep_variant_order_alternates_across_5_reps_for_all_12_ops() {
        let ops = pep_operation_grid();
        assert_eq!(ops.len(), 12);

        let mut direct_first = vec![0usize; ops.len()];
        let mut pep_first = vec![0usize; ops.len()];
        for rep in 0..5usize {
            let op_shift = (rep * 3) % ops.len();
            let mut seen = vec![false; ops.len()];
            for idx in 0..ops.len() {
                let orig_idx = (op_shift + idx) % ops.len();
                assert!(
                    !seen[orig_idx],
                    "duplicate op index {orig_idx} in rep {rep}"
                );
                seen[orig_idx] = true;
                let order = pep_variant_order(rep, orig_idx);
                assert_ne!(order[0].0, order[1].0);
                assert_ne!(order[0].1, order[1].1);
                if order[0].0 == "direct_no_pep" {
                    direct_first[orig_idx] += 1;
                } else {
                    assert_eq!(order[0].0, "dbox_pep");
                    pep_first[orig_idx] += 1;
                }
            }
            assert!(seen.into_iter().all(|v| v));
        }

        for orig_idx in 0..ops.len() {
            assert!(
                direct_first[orig_idx] >= 2 && pep_first[orig_idx] >= 2,
                "op {orig_idx} ({}) failed to alternate: direct_first={}, pep_first={}",
                ops[orig_idx].operation_name(),
                direct_first[orig_idx],
                pep_first[orig_idx],
            );
            assert_eq!(direct_first[orig_idx] + pep_first[orig_idx], 5);
        }
    }

    #[tokio::test]
    async fn micro_orthogonal_matrix_and_paired_taint_mutate() {
        assert_eq!(
            MICRO_CELLS,
            [
                ("in_process", "memory"),
                ("in_process", "disk"),
                ("loopback_http", "memory"),
                ("loopback_http", "disk"),
            ]
        );
        assert_eq!(
            MICRO_MODES,
            [
                "dogwood_only",
                "full_steady_no_deleg",
                "full_steady_fastpath",
                "full_taint_mutate",
                "full_cross_group_handoff",
            ]
        );
        for mode in MICRO_MODES {
            let stats = run_micro_cell("in_process", "memory", mode, 2, 5)
                .await
                .unwrap_or_else(|err| panic!("in_process/memory/{mode} failed: {err}"));
            assert_eq!(stats.samples, 5);
        }
        let disk_http = run_micro_cell("loopback_http", "disk", "full_taint_mutate", 1, 3)
            .await
            .expect("loopback_http/disk/full_taint_mutate failed");
        assert_eq!(disk_http.samples, 3);
    }

    #[tokio::test]
    async fn conc_and_noisy_cells_emit_frozen_fields_and_uniform_groups() {
        let conc_row = run_conc_retest_cell(ConcCellSpec {
            run_id: "unit-test",
            seed: 17,
            rep: 0,
            order_pos: 0,
            mode: "full_heavy_50",
            groups: 4,
            concurrency: 4,
            warm_per_worker: 1,
            min_requests: 40,
            measure_duration: Duration::from_millis(120),
            hard_duration: Duration::from_secs(3),
        })
        .await
        .expect("conc cell should succeed with zero errors/denies");

        assert!(conc_row["ok_ops"].as_u64().unwrap_or(0) >= 40);
        assert_eq!(conc_row["denied_ops"].as_u64(), Some(0));
        assert_eq!(conc_row["error_ops"].as_u64(), Some(0));
        assert!(conc_row["elapsed_ms"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(conc_row["event_commits_per_1k"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(conc_row["audit_commits_per_1k"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(conc_row["avg_audit_batch_size"].as_f64().unwrap_or(0.0) >= 1.0);
        assert_eq!(
            conc_row["fsyncs_per_1k"],
            conc_row["durable_commits_per_1k"]
        );
        let min_g = conc_row["min_group_mut_frac"].as_f64().unwrap_or(0.0);
        let max_g = conc_row["max_group_mut_frac"].as_f64().unwrap_or(1.0);
        assert!(
            min_g >= 0.35 && max_g <= 0.65,
            "expected uniform ~0.50 per-group mut fraction for G=4 seed=17, got min={min_g}, max={max_g}"
        );

        let noisy_row = run_noisy_cell(NoisyCellSpec {
            run_id: "unit-test",
            seed: 17,
            rep: 0,
            order_pos: 0,
            scenario: "attacker_100pct_mutate",
            victim_groups: 4,
            victim_concurrency: 4,
            attacker_concurrency: 1,
            warm_per_worker: 1,
            min_victim_requests: 20,
            measure_duration: Duration::from_millis(120),
            hard_duration: Duration::from_secs(3),
        })
        .await
        .expect("noisy cell should succeed with zero errors/denies");

        assert!(noisy_row["victim_ok_ops"].as_u64().unwrap_or(0) >= 20);
        assert_eq!(noisy_row["victim_denied_ops"].as_u64(), Some(0));
        assert_eq!(noisy_row["victim_error_ops"].as_u64(), Some(0));
        assert!(noisy_row["attacker_ok_ops"].as_u64().unwrap_or(0) > 0);
        assert_eq!(noisy_row["attacker_error_ops"].as_u64(), Some(0));
        assert!(noisy_row["elapsed_ms"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(noisy_row["event_commits_per_1k"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(noisy_row["audit_commits_per_1k"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(noisy_row["avg_audit_batch_size"].as_f64().unwrap_or(0.0) >= 1.0);
        assert_eq!(
            noisy_row["total_fsyncs_per_1k"],
            noisy_row["durable_commits_per_1k"]
        );
    }
}
