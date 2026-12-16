use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write as _};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request as AxumRequest, State};
use axum::middleware::{self, Next};
use axum::response::Response as AxumResponse;
use axum::routing::any;
use box_shell::{
    EffectAttempt as ShellAttempt, EffectInterceptor as _, EffectOutcome as ShellOutcome,
    EffectResult as ShellResult, FsOperation,
};
use dbox_node::{DistributedEgressInterceptor, DistributedShellInterceptor, PdpClient};
use dbox_proto::{
    ACTION_AGENT_HANDOFF, ACTION_FS_DELETE, DecideRequest, DecideResponse, DecisionKind,
    DeclassifierRule, DeclassifyRequest, DelegationCaveat, DelegationToken, Event,
    ExternalStoreRule, FS_DELETE_OPERATION_TYPE, IfcConfig, IssueApprovalRequest,
    IssueDelegationRequest, KIND_REQUEST, McpServerRule, NodeIdentity, PeerRule, RecordRequest,
    RequestEnvelope, SinkRule, SourceRule, TaintLabel, TypedChannelRule, Value, build_event,
    entity_value, event_to_json, sha256_hex,
};
use dbox_server::{
    AuthConfig, DelegationConfig, PdpConfig, PdpService, RetentionConfig, RuntimeOptions,
    SecurityBenchOptions, SecurityConfig, build_router_with_auth,
};
use dogwood_local_engine::{DurableLog, Write as LogWrite};
use egress_gateway::{
    EffectAttempt as EgressAttempt, EffectInterceptor as _, EffectOutcome as EgressOutcome,
    McpFrame,
};
use serde_json::{Value as JsonValue, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::common::{
    AnyResult, ENV_PATH, JsonlWriter, LatencyStats, NANOS_PER_SEC, PUBLIC_PATH, cfg_u64, cfg_usize,
    cfg_usize_vec, fs_read_event, fs_write_event, http_request_event, load_config, make_pdp_client,
    round3,
};

const DELEG_KEY: &[u8] = b"ifc-perf-deleg-hmac-key-0123456789";
const APPROVAL_KEY: &[u8] = b"ifc-perf-approval-hmac-key-9876543";
const TAINT_BUCKET_COUNT: usize = 64;
const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;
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

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn bucket_idx_str(s: &str) -> usize {
    let mut hash = FNV1A_OFFSET_BASIS;
    for &b in s.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    (hash as usize) & (TAINT_BUCKET_COUNT - 1)
}

fn taint_bucket_key(idx: usize) -> String {
    format!("dbox.taint.bucket.{idx:02}")
}

fn deleg_bucket_key(idx: usize) -> String {
    format!("dbox.deleg.bucket.{idx:02}")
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

fn deleg_only_security_config() -> SecurityConfig {
    SecurityConfig {
        delegation: Some(bench_delegation_config()),
        ifc: None,
        approval_key: None,
    }
}

fn ifc_only_security_config() -> SecurityConfig {
    SecurityConfig {
        delegation: None,
        ifc: Some(bench_ifc_config()),
        approval_key: Some(APPROVAL_KEY.to_vec()),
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

fn fs_delete_req_event(agent: &str, group: &str, req_id: &str, path: &str) -> Event {
    let id = NodeIdentity::new(agent, group);
    build_event(
        &id,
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

fn current_rss_kib() -> u64 {
    let pid = std::process::id().to_string();
    let Ok(out) = Command::new("ps").args(["-o", "rss=", "-p", &pid]).output() else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .unwrap_or(0)
}

fn file_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// E1: Microbenchmark & Security Path Latency Breakdown (ifc_micro.jsonl)
// ---------------------------------------------------------------------------

enum MicroRunner {
    InProc(Arc<PdpService>),
    Loopback {
        srv: SecServerHandle,
        client: PdpClient,
    },
}

impl MicroRunner {
    async fn open(mode: &str, security: SecurityConfig, dir: &Path, name: &str) -> AnyResult<Self> {
        let pdp_cfg = PdpConfig {
            db_path: (mode == "loopback_http_redb").then(|| dir.join(format!("{name}.redb"))),
            initial_policy: Some(IFC_BENCH_POLICY.to_owned()),
            retention: RetentionConfig {
                max_retained_events: 100_000,
                ..RetentionConfig::default()
            },
            ..PdpConfig::default()
        };
        if mode == "inproc_mem" {
            let svc = tokio::task::spawn_blocking(move || {
                PdpService::open_with_security(pdp_cfg, RuntimeOptions::default(), security)
            })
            .await??;
            Ok(Self::InProc(Arc::new(svc)))
        } else {
            let srv = spawn_pdp_security(pdp_cfg, RuntimeOptions::default(), security).await?;
            let client = make_pdp_client(&srv.url, None, Duration::from_secs(10))?;
            Ok(Self::Loopback { srv, client })
        }
    }

    fn service(&self) -> Arc<PdpService> {
        match self {
            Self::InProc(s) => Arc::clone(s),
            Self::Loopback { srv, .. } => Arc::clone(&srv.service),
        }
    }

    fn client(&self) -> Option<PdpClient> {
        match self {
            Self::InProc(_) => None,
            Self::Loopback { client, .. } => Some(client.clone()),
        }
    }

    async fn stop(self) {
        if let Self::Loopback { srv, client } = self {
            client.flush_indeterminate(Duration::ZERO);
            srv.stop().await;
        }
    }
}

fn run_timed_micro(
    svc: &Arc<PdpService>,
    warmup: usize,
    samples: usize,
    mut op: impl FnMut(usize) -> AnyResult<()>,
) -> AnyResult<(LatencyStats, u64, u64)> {
    for i in 0..warmup {
        op(i)?;
    }
    let before = svc.metrics();
    let mut lats_us = Vec::with_capacity(samples);
    for i in 0..samples {
        let t0 = Instant::now();
        op(warmup + i)?;
        lats_us.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    let after = svc.metrics();
    let meta_delta = after
        .meta_commit_txns
        .saturating_sub(before.meta_commit_txns);
    let clone_delta = after
        .taint_clone_count
        .saturating_sub(before.taint_clone_count);
    Ok((LatencyStats::from_us(&mut lats_us), meta_delta, clone_delta))
}

fn exec_decide(
    svc: &Arc<PdpService>,
    client: Option<&PdpClient>,
    ev: &Event,
    env: Option<RequestEnvelope>,
) -> AnyResult<DecideResponse> {
    if let Some(c) = client {
        Ok(c.decide_with_envelope_sync(ev, env)?)
    } else {
        let req = match env {
            Some(e) => DecideRequest::with_envelope(event_to_json(ev), e),
            None => DecideRequest::new(event_to_json(ev)),
        };
        Ok(svc.decide(req)?)
    }
}

fn build_hop_chain(svc: &PdpService, task_id: &str, hops: usize) -> AnyResult<(String, String)> {
    let root = svc.issue_delegation_root(IssueDelegationRequest {
        origin: "user-origin".to_string(),
        origin_group: Some("group-origin".to_string()),
        task_id: task_id.to_string(),
        to_agent: "hop-1".to_string(),
        to_group: "group-g".to_string(),
        scopes: vec!["fs:read:path=~/proj/*".to_string()],
        max_hops: 8,
        max_fanout: 16,
        max_total: 64,
        ttl_secs: 3_600,
        redelegate: true,
        cross_group_allowed: false,
        clearance: vec!["secret:env:*".to_string()],
    })?;
    let mut tok = DelegationToken::decode(&root.token)?;
    let mut tail_agent = "hop-1".to_string();
    for h in 2..=hops {
        let next_agent = format!("hop-{h}");
        tok = tok.attenuate(DelegationCaveat {
            to_agent: next_agent.clone(),
            to_group: "group-g".to_string(),
            scopes: vec!["fs:read:path=~/proj/*".to_string()],
            expires_at_ns: root.expires_at_ns - h as i64,
            redelegate: h < hops,
            cross_group_allowed: false,
        })?;
        tail_agent = next_agent;
    }
    Ok((tail_agent, tok.encode()?))
}

#[allow(clippy::too_many_arguments)]
fn emit_micro_row(
    writer: &mut JsonlWriter,
    mode: &str,
    workload: &str,
    hop_count: usize,
    obligations: usize,
    stats: LatencyStats,
    meta_delta: u64,
    clone_delta: u64,
) -> AnyResult<()> {
    writer.write_value(&json!({
        "mode": mode,
        "workload": workload,
        "hop_count": hop_count,
        "obligations": obligations,
        "samples": stats.samples,
        "p50_us": stats.p50_us,
        "p95_us": stats.p95_us,
        "p99_us": stats.p99_us,
        "mean_us": stats.mean_us,
        "meta_commit_txns_delta": meta_delta,
        "taint_clone_count_delta": clone_delta,
    }))
}

async fn run_e1_micro(out_dir: &Path, cfg: &JsonValue, smoke: bool) -> AnyResult<()> {
    let inproc_warmup = cfg_usize(
        cfg,
        &["ifc_micro", "inproc_warmup"],
        if smoke { 15 } else { 200 },
    );
    let inproc_samples = cfg_usize(
        cfg,
        &["ifc_micro", "inproc_samples"],
        if smoke { 40 } else { 1000 },
    );
    let loopback_warmup = cfg_usize(
        cfg,
        &["ifc_micro", "loopback_warmup"],
        if smoke { 5 } else { 200 },
    );
    let loopback_samples = cfg_usize(
        cfg,
        &["ifc_micro", "loopback_samples"],
        if smoke { 20 } else { 1000 },
    );
    let hop_counts = cfg_usize_vec(cfg, &["ifc_micro", "hop_counts"], &[1, 2, 4, 8]);
    let obligation_counts = cfg_usize_vec(cfg, &["ifc_micro", "obligation_counts"], &[1, 2, 4]);

    let mut writer = JsonlWriter::create(&out_dir.join("ifc_micro.jsonl"))?;

    for mode in ["inproc_mem", "loopback_http_redb"] {
        let (warmup, samples) = if mode == "inproc_mem" {
            (inproc_warmup, inproc_samples)
        } else {
            (loopback_warmup, loopback_samples)
        };
        let dir = tempfile::tempdir()?;

        // 1. dogwood_only
        {
            let runner =
                MicroRunner::open(mode, SecurityConfig::default(), dir.path(), "dw").await?;
            let svc = runner.service();
            let cli = runner.client();
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let ev = fs_read_event(
                        "agent-dw",
                        "group-g",
                        KIND_REQUEST,
                        &format!("dw-{i}"),
                        PUBLIC_PATH,
                        None,
                    );
                    let r = exec_decide(&svc, cli.as_ref(), &ev, None)?;
                    if r.decision != DecisionKind::Allow {
                        return Err("dogwood_only expected Allow".into());
                    }
                    Ok(())
                })
            })
            .await??;
            emit_micro_row(
                &mut writer,
                mode,
                "dogwood_only",
                0,
                0,
                stats,
                meta_d,
                clone_d,
            )?;
            runner.stop().await;
        }

        // 2. deleg_direct_clean
        {
            let runner = MicroRunner::open(
                mode,
                deleg_only_security_config(),
                dir.path(),
                "deleg_clean",
            )
            .await?;
            let svc = runner.service();
            let cli = runner.client();
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let ev = fs_read_event(
                        "agent-clean",
                        "group-g",
                        KIND_REQUEST,
                        &format!("dc-{i}"),
                        PUBLIC_PATH,
                        None,
                    );
                    let r = exec_decide(&svc, cli.as_ref(), &ev, None)?;
                    if r.decision != DecisionKind::Allow {
                        return Err("deleg_direct_clean expected Allow".into());
                    }
                    Ok(())
                })
            })
            .await??;
            emit_micro_row(
                &mut writer,
                mode,
                "deleg_direct_clean",
                0,
                0,
                stats,
                meta_d,
                clone_d,
            )?;
            runner.stop().await;
        }

        // 3-6. deleg_token_hop{1,2,4,8}_steady
        for &hops in &hop_counts {
            let wl = format!("deleg_token_hop{hops}_steady");
            let runner = MicroRunner::open(
                mode,
                deleg_only_security_config(),
                dir.path(),
                &format!("hop_{hops}"),
            )
            .await?;
            let svc = runner.service();
            let cli = runner.client();
            let task_id = format!("t-hop-{hops}");
            let (tail_agent, encoded_tok) = build_hop_chain(&svc, &task_id, hops)?;
            let tid_c = task_id.clone();
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let ev = fs_read_event(
                        &tail_agent,
                        "group-g",
                        KIND_REQUEST,
                        &format!("hop{hops}-{i}"),
                        PUBLIC_PATH,
                        None,
                    );
                    let env = RequestEnvelope {
                        delegation: Some(encoded_tok.clone()),
                        task_id: Some(tid_c.clone()),
                        ..Default::default()
                    };
                    let r = exec_decide(&svc, cli.as_ref(), &ev, Some(env))?;
                    if r.decision != DecisionKind::Allow {
                        return Err(format!("hop{hops}_steady expected Allow").into());
                    }
                    Ok(())
                })
            })
            .await??;
            if meta_d != 0 {
                return Err(
                    format!("{mode}/{wl}: expected 0 steady meta commits, got {meta_d}").into(),
                );
            }
            emit_micro_row(&mut writer, mode, &wl, hops, 0, stats, meta_d, clone_d)?;
            runner.stop().await;
        }

        // 7. deleg_token_first_fanout (hop_count = 0 so it does not collide with steady hop scan)
        {
            let runner =
                MicroRunner::open(mode, deleg_only_security_config(), dir.path(), "fanout").await?;
            let svc = runner.service();
            let cli = runner.client();
            let total = warmup + samples;
            let cap = (total + 64) as u32;
            let root = svc.issue_delegation_root(IssueDelegationRequest {
                origin: "user-origin".to_string(),
                origin_group: Some("group-origin".to_string()),
                task_id: "t-fanout".to_string(),
                to_agent: "fan-root".to_string(),
                to_group: "group-g".to_string(),
                scopes: vec!["fs:read:path=~/proj/*".to_string()],
                max_hops: 2,
                max_fanout: cap,
                max_total: cap,
                ttl_secs: 3_600,
                redelegate: true,
                cross_group_allowed: false,
                clearance: vec![],
            })?;
            let root_tok = DelegationToken::decode(&root.token)?;
            let mut children = Vec::with_capacity(total);
            for i in 0..total {
                let ag = format!("fan-child-{i}");
                let child = root_tok
                    .attenuate(DelegationCaveat {
                        to_agent: ag.clone(),
                        to_group: "group-g".to_string(),
                        scopes: vec!["fs:read:path=~/proj/*".to_string()],
                        expires_at_ns: root.expires_at_ns - 1 - i as i64,
                        redelegate: false,
                        cross_group_allowed: false,
                    })?
                    .encode()?;
                children.push((ag, child));
            }
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let (ref ag, ref tok) = children[i];
                    let ev = fs_read_event(
                        ag,
                        "group-g",
                        KIND_REQUEST,
                        &format!("fan-{i}"),
                        PUBLIC_PATH,
                        None,
                    );
                    let env = RequestEnvelope {
                        delegation: Some(tok.clone()),
                        task_id: Some("t-fanout".to_string()),
                        ..Default::default()
                    };
                    let r = exec_decide(&svc, cli.as_ref(), &ev, Some(env))?;
                    if r.decision != DecisionKind::Allow {
                        return Err("deleg_token_first_fanout expected Allow".into());
                    }
                    Ok(())
                })
            })
            .await??;
            emit_micro_row(
                &mut writer,
                mode,
                "deleg_token_first_fanout",
                0,
                0,
                stats,
                meta_d,
                clone_d,
            )?;
            runner.stop().await;
        }

        // 8-10. deleg_obligations_{1,2,4}
        for &obs in &obligation_counts {
            let wl = format!("deleg_obligations_{obs}");
            let runner = MicroRunner::open(
                mode,
                deleg_only_security_config(),
                dir.path(),
                &format!("ob_{obs}"),
            )
            .await?;
            let svc = runner.service();
            let cli = runner.client();
            for k in 0..obs {
                let _ = svc.issue_delegation_root(IssueDelegationRequest {
                    origin: format!("user-ob-{k}"),
                    origin_group: Some("group-origin".to_string()),
                    task_id: format!("t-ob-{obs}-{k}"),
                    to_agent: "agent-ob".to_string(),
                    to_group: "group-g".to_string(),
                    scopes: vec!["fs:read:path=~/proj/*".to_string()],
                    max_hops: 2,
                    max_fanout: 4,
                    max_total: 8,
                    ttl_secs: 3_600,
                    redelegate: false,
                    cross_group_allowed: false,
                    clearance: vec![],
                })?;
            }
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let ev = fs_read_event(
                        "agent-ob",
                        "group-g",
                        KIND_REQUEST,
                        &format!("ob{obs}-{i}"),
                        PUBLIC_PATH,
                        None,
                    );
                    let r = exec_decide(&svc, cli.as_ref(), &ev, None)?;
                    if r.decision != DecisionKind::Allow {
                        return Err(format!("deleg_obligations_{obs} expected Allow").into());
                    }
                    Ok(())
                })
            })
            .await??;
            emit_micro_row(&mut writer, mode, &wl, 0, obs, stats, meta_d, clone_d)?;
            runner.stop().await;
        }

        // 11. ifc_fastpath_clean
        {
            let runner =
                MicroRunner::open(mode, ifc_only_security_config(), dir.path(), "ifc_clean")
                    .await?;
            let svc = runner.service();
            let cli = runner.client();
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let ev = fs_read_event(
                        "agent-ifc-clean",
                        "group-g",
                        KIND_REQUEST,
                        &format!("ic-{i}"),
                        PUBLIC_PATH,
                        None,
                    );
                    let r = exec_decide(&svc, cli.as_ref(), &ev, None)?;
                    if r.decision != DecisionKind::Allow {
                        return Err("ifc_fastpath_clean expected Allow".into());
                    }
                    Ok(())
                })
            })
            .await??;
            if meta_d != 0 || clone_d != 0 {
                return Err(format!(
                    "{mode}/ifc_fastpath_clean violated zero-clone/zero-meta fastpath: meta={meta_d}, clone={clone_d}"
                )
                .into());
            }
            emit_micro_row(
                &mut writer,
                mode,
                "ifc_fastpath_clean",
                0,
                0,
                stats,
                meta_d,
                clone_d,
            )?;
            runner.stop().await;
        }

        // 12. ifc_fastpath_already_tainted
        {
            let runner =
                MicroRunner::open(mode, ifc_only_security_config(), dir.path(), "ifc_tainted")
                    .await?;
            let svc = runner.service();
            let cli = runner.client();
            // Pre-taint principal once so warmup & sampling hit the already-tainted zero-clone fastpath.
            let seed_ev = fs_read_event(
                "agent-tainted",
                "group-g",
                KIND_REQUEST,
                "seed-env",
                ENV_PATH,
                None,
            );
            let _ = svc.decide(DecideRequest::new(event_to_json(&seed_ev)))?;
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let ev = fs_read_event(
                        "agent-tainted",
                        "group-g",
                        KIND_REQUEST,
                        &format!("it-{i}"),
                        ENV_PATH,
                        None,
                    );
                    let r = exec_decide(&svc, cli.as_ref(), &ev, None)?;
                    if r.decision != DecisionKind::Allow {
                        return Err("ifc_fastpath_already_tainted expected Allow".into());
                    }
                    Ok(())
                })
            })
            .await??;
            if meta_d != 0 || clone_d != 0 {
                return Err(format!(
                    "{mode}/ifc_fastpath_already_tainted violated zero-clone/zero-meta fastpath: meta={meta_d}, clone={clone_d}"
                )
                .into());
            }
            emit_micro_row(
                &mut writer,
                mode,
                "ifc_fastpath_already_tainted",
                0,
                0,
                stats,
                meta_d,
                clone_d,
            )?;
            runner.stop().await;
        }

        // 13. ifc_mutate_first_taint
        {
            let runner =
                MicroRunner::open(mode, ifc_only_security_config(), dir.path(), "ifc_mut").await?;
            let svc = runner.service();
            let cli = runner.client();
            let seed_ev = fs_read_event(
                "agent-mut",
                "group-g",
                KIND_REQUEST,
                "seed-mut-env",
                ENV_PATH,
                None,
            );
            let _ = svc.decide(DecideRequest::new(event_to_json(&seed_ev)))?;
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let path = format!("~/proj/first_taint_{i}.txt");
                    let ev = fs_write_event(
                        "agent-mut",
                        "group-g",
                        KIND_REQUEST,
                        &format!("im-{i}"),
                        &path,
                        None,
                    );
                    let r = exec_decide(&svc, cli.as_ref(), &ev, None)?;
                    if r.decision != DecisionKind::Allow {
                        return Err("ifc_mutate_first_taint expected Allow".into());
                    }
                    Ok(())
                })
            })
            .await??;
            emit_micro_row(
                &mut writer,
                mode,
                "ifc_mutate_first_taint",
                0,
                0,
                stats,
                meta_d,
                clone_d,
            )?;
            runner.stop().await;
        }

        // 14. ifc_declassify_hmac
        {
            let runner =
                MicroRunner::open(mode, ifc_only_security_config(), dir.path(), "ifc_declass")
                    .await?;
            let svc = runner.service();
            let cli = runner.client();
            let total = warmup + samples;
            let from_label = TaintLabel::from_tags(["secret:env"], Vec::<&str>::new());
            let to_label = TaintLabel::from_tags(["public"], Vec::<&str>::new());
            let mut reqs = Vec::with_capacity(total);
            for i in 0..total {
                let obj_id = format!("msg-declass-{i}");
                let sha = sha256_hex(format!("redacted-payload-{i}").as_bytes());
                let appr = svc.issue_approval(IssueApprovalRequest {
                    object_id: obj_id.clone(),
                    content_sha256: sha.clone(),
                    to_label: to_label.clone(),
                    ttl_secs: 3_600,
                    requester: Some("agent-req".to_string()),
                })?;
                reqs.push(DeclassifyRequest {
                    object_id: obj_id,
                    content_sha256: sha,
                    from_label: from_label.clone(),
                    to_label: to_label.clone(),
                    requester: "agent-req".to_string(),
                    reason: "bench-hmac-declassify".to_string(),
                    approval_token: Some(appr.approval_token),
                });
            }
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let req = reqs[i].clone();
                    if let Some(ref c) = cli {
                        let _ = c.declassify(&req)?;
                    } else {
                        let _ = svc.declassify(None, req)?;
                    }
                    Ok(())
                })
            })
            .await??;
            emit_micro_row(
                &mut writer,
                mode,
                "ifc_declassify_hmac",
                0,
                0,
                stats,
                meta_d,
                clone_d,
            )?;
            runner.stop().await;
        }

        // 15. full_steady_fastpath (Deleg + IFC, steady 1-hop token, 0 clones & 0 meta commits)
        {
            let runner =
                MicroRunner::open(mode, full_security_config(), dir.path(), "full_steady").await?;
            let svc = runner.service();
            let cli = runner.client();
            let root = svc.issue_delegation_root(IssueDelegationRequest {
                origin: "user-origin".to_string(),
                origin_group: Some("group-origin".to_string()),
                task_id: "t-full-steady".to_string(),
                to_agent: "agent-steady".to_string(),
                to_group: "group-g".to_string(),
                scopes: vec!["fs:read:path=~/proj/*".to_string()],
                max_hops: 3,
                max_fanout: 8,
                max_total: 16,
                ttl_secs: 3_600,
                redelegate: false,
                cross_group_allowed: false,
                clearance: vec!["secret:env:*".to_string()],
            })?;
            let tok = root.token;
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let ev = fs_read_event(
                        "agent-steady",
                        "group-g",
                        KIND_REQUEST,
                        &format!("fs-{i}"),
                        PUBLIC_PATH,
                        None,
                    );
                    let env = RequestEnvelope {
                        delegation: Some(tok.clone()),
                        task_id: Some("t-full-steady".to_string()),
                        ..Default::default()
                    };
                    let r = exec_decide(&svc, cli.as_ref(), &ev, Some(env))?;
                    if r.decision != DecisionKind::Allow {
                        return Err("full_steady_fastpath expected Allow".into());
                    }
                    Ok(())
                })
            })
            .await??;
            if meta_d != 0 || clone_d != 0 {
                return Err(format!(
                    "{mode}/full_steady_fastpath violated zero-clone/zero-meta fastpath: meta={meta_d}, clone={clone_d}"
                )
                .into());
            }
            emit_micro_row(
                &mut writer,
                mode,
                "full_steady_fastpath",
                0,
                0,
                stats,
                meta_d,
                clone_d,
            )?;
            runner.stop().await;
        }

        // 16. full_cross_group_handoff (Deleg + IFC, single atomic set_meta_batch per handoff)
        {
            let runner =
                MicroRunner::open(mode, full_security_config(), dir.path(), "full_handoff").await?;
            let svc = runner.service();
            let cli = runner.client();
            let total = warmup + samples;
            let cap = (total + 64) as u32;
            let root = svc.issue_delegation_root(IssueDelegationRequest {
                origin: "user-origin".to_string(),
                origin_group: Some("group-origin".to_string()),
                task_id: "t-full-ho".to_string(),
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
            // Taint source agent once so every handoff propagates taint + obligation + fanout atomically.
            let seed_ev = fs_read_event(
                "agent-ho-src",
                "group-g1",
                KIND_REQUEST,
                "seed-ho-env",
                ENV_PATH,
                None,
            );
            let _ = svc.decide(DecideRequest::with_envelope(
                event_to_json(&seed_ev),
                RequestEnvelope {
                    delegation: Some(root.token.clone()),
                    task_id: Some("t-full-ho".to_string()),
                    ..Default::default()
                },
            ))?;
            let root_tok = DelegationToken::decode(&root.token)?;
            let mut children = Vec::with_capacity(total);
            for i in 0..total {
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
                let sha = sha256_hex(format!("ho-msg-{i}").as_bytes());
                children.push((dst, child, sha));
            }
            let (stats, meta_d, clone_d) = tokio::task::spawn_blocking(move || {
                run_timed_micro(&svc, warmup, samples, |i| {
                    let (ref dst, ref tok, ref sha) = children[i];
                    let ev = handoff_event(
                        "agent-ho-src",
                        "group-g1",
                        dst,
                        "group-g2",
                        "t-full-ho",
                        &format!("ho-{i}"),
                        sha,
                    );
                    let env = RequestEnvelope {
                        delegation: Some(tok.clone()),
                        task_id: Some("t-full-ho".to_string()),
                        content_sha256: Some(sha.clone()),
                        ..Default::default()
                    };
                    let r = exec_decide(&svc, cli.as_ref(), &ev, Some(env))?;
                    if r.decision != DecisionKind::Allow {
                        return Err("full_cross_group_handoff expected Allow".into());
                    }
                    Ok(())
                })
            })
            .await??;
            emit_micro_row(
                &mut writer,
                mode,
                "full_cross_group_handoff",
                0,
                0,
                stats,
                meta_d,
                clone_d,
            )?;
            runner.stop().await;
        }
    }

    writer.finish()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// E2: State-Size Scalability & Sharded-64 Ablation (ifc_scale_state.jsonl)
// ---------------------------------------------------------------------------

fn seed_state_redb(
    db_path: &Path,
    monolithic: bool,
    objects_n: usize,
    closed_tasks_k: usize,
    retention_ns: i64,
) -> AnyResult<()> {
    let ts = now_ns();
    let log = DurableLog::open(db_path)?;

    let principals = json!([
        [
            {"agent_id": "agent-mut", "task_id": "default", "epoch": 0},
            {"label": {"conf": ["secret:env"], "integ": []}, "version": 1, "updated_ns": ts}
        ]
    ]);
    let union_versions = json!([[["agent-mut", 0], 1]]);

    let mut writes_owned: Vec<(String, Vec<u8>)> = Vec::new();
    writes_owned.push((
        "dbox.policy.source".to_string(),
        IFC_BENCH_POLICY.as_bytes().to_vec(),
    ));
    writes_owned.push((
        "dbox.policy.generation".to_string(),
        0u64.to_be_bytes().to_vec(),
    ));
    writes_owned.push(("dbox.last_ts_ns".to_string(), ts.to_be_bytes().to_vec()));

    if monolithic {
        let mut objs = Vec::with_capacity(objects_n);
        let mut path_idx = serde_json::Map::with_capacity(objects_n);
        for i in 0..objects_n {
            let p = format!("~/proj/e2_obj_{i:05}.txt");
            let key = json!({"Path": p});
            let rec = json!({
                "label": {"conf": ["secret:env"], "integ": []},
                "version": (i as u64) + 1,
                "updated_ns": ts,
                "provenance": ["agent-mut"],
                "explicitly_declassified": false
            });
            objs.push(json!([key, rec]));
            path_idx.insert(p.clone(), json!({"Path": p}));
        }
        let payload = serde_json::to_vec(&json!({
            "v": 1,
            "state": {
                "principals": principals,
                "agent_epochs": {},
                "principal_union_versions": union_versions,
                "objects": objs,
                "next_object_version": objects_n as u64,
                "declassified_hashes": [],
                "path_index": path_idx,
                "object_index": {},
                "pending_moves": {},
                "typed_channel_bits": [],
                "task_opened_ns": {},
                "closed_tasks": {},
                "quarantined_tasks": [],
                "consumed_nonces": {},
                "alerts": [],
                "audit_trail": []
            }
        }))?;
        writes_owned.push(("dbox.taint.state".to_string(), payload));
    } else {
        let mut bucket_objs: Vec<Vec<JsonValue>> = vec![Vec::new(); TAINT_BUCKET_COUNT];
        let mut bucket_paths: Vec<serde_json::Map<String, JsonValue>> =
            vec![serde_json::Map::new(); TAINT_BUCKET_COUNT];
        for i in 0..objects_n {
            let p = format!("~/proj/e2_obj_{i:05}.txt");
            let idx = bucket_idx_str(&p);
            let key = json!({"Path": p});
            let rec = json!({
                "label": {"conf": ["secret:env"], "integ": []},
                "version": (i as u64) + 1,
                "updated_ns": ts,
                "provenance": ["agent-mut"],
                "explicitly_declassified": false
            });
            bucket_objs[idx].push(json!([key, rec]));
            bucket_paths[idx].insert(p.clone(), json!({"Path": p}));
        }
        // Principals and principal_union_versions reside in the sharded bucket for `agent_id`,
        // keeping `dbox.taint.core` compact and separating `dbox.taint.seq`.
        let p_idx = bucket_idx_str("agent-mut");
        let mut nonempty_buckets = 1u64 << p_idx;
        for (idx, objs) in bucket_objs.iter().enumerate() {
            if !objs.is_empty() {
                nonempty_buckets |= 1u64 << idx;
            }
        }
        let core_payload = serde_json::to_vec(&json!({
            "v": 1,
            "state": {
                "bucket_count": TAINT_BUCKET_COUNT,
                "nonempty_buckets": nonempty_buckets,
                "agent_epochs": {},
                "mount_objects": {},
                "pending_moves": {},
                "typed_channel_bits": [],
                "task_opened_ns": {},
                "closed_tasks": {},
                "quarantined_tasks": [],
                "consumed_nonces": {}
            }
        }))?;
        writes_owned.push(("dbox.taint.core".to_string(), core_payload));
        if objects_n > 0 {
            writes_owned.push((
                "dbox.taint.seq".to_string(),
                (objects_n as u64).to_be_bytes().to_vec(),
            ));
        }

        for idx in 0..TAINT_BUCKET_COUNT {
            if (nonempty_buckets & (1u64 << idx)) != 0 {
                let bucket_val = if idx == p_idx {
                    json!({
                        "objects": bucket_objs[idx],
                        "declassified_hashes": [],
                        "path_index": bucket_paths[idx],
                        "object_index": {},
                        "principals": principals,
                        "principal_union_versions": union_versions
                    })
                } else {
                    json!({
                        "objects": bucket_objs[idx],
                        "declassified_hashes": [],
                        "path_index": bucket_paths[idx],
                        "object_index": {}
                    })
                };
                let bytes = serde_json::to_vec(&json!({
                    "v": 1,
                    "bucket": bucket_val
                }))?;
                writes_owned.push((taint_bucket_key(idx), bytes));
            }
        }
    }

    if closed_tasks_k > 0 {
        // Closed tasks expired well before `now - retention_ns` so expired-task reclamation cleans them on next deleg write.
        let expired_at = ts.saturating_sub(retention_ns.saturating_add(60 * NANOS_PER_SEC));
        let opened_at = expired_at.saturating_sub(60 * NANOS_PER_SEC);
        let mut deleg_buckets: Vec<serde_json::Map<String, JsonValue>> =
            vec![serde_json::Map::new(); TAINT_BUCKET_COUNT];
        let mut revoked = Vec::with_capacity(closed_tasks_k);
        for k in 0..closed_tasks_k {
            let tid = format!("t-hist-{k:05}");
            let nonce = format!("{k:032x}");
            let idx = bucket_idx_str(&tid);
            deleg_buckets[idx].insert(
                tid,
                json!({
                    "origin": "user-origin",
                    "nonce": nonce,
                    "open": false,
                    "opened_ns": opened_at,
                    "closed_ns": expired_at,
                    "expires_at_ns": expired_at,
                    "max_fanout": 4,
                    "max_total": 8,
                    "clearance": [],
                    "total_derived": 0,
                    "fanout_children": {}
                }),
            );
            revoked.push(nonce);
        }
        let mut deleg_nonempty = 0u64;
        for (idx, tasks_map) in deleg_buckets.iter().enumerate() {
            if !tasks_map.is_empty() {
                deleg_nonempty |= 1u64 << idx;
            }
        }
        let deleg_core = serde_json::to_vec(&json!({
            "version": 2,
            "bucket_count": TAINT_BUCKET_COUNT,
            "nonempty_buckets": deleg_nonempty,
            "revoked_nonces": revoked,
            "risk_scores": {},
            "quarantined_agents": []
        }))?;
        writes_owned.push(("dbox.deleg.state".to_string(), deleg_core));
        for (idx, tasks_map) in deleg_buckets.into_iter().enumerate() {
            if !tasks_map.is_empty() {
                let b_bytes = serde_json::to_vec(&json!({
                    "tasks": tasks_map,
                    "obligations": {}
                }))?;
                writes_owned.push((deleg_bucket_key(idx), b_bytes));
            }
        }
    }

    let writes: Vec<LogWrite<'_>> = writes_owned
        .iter()
        .map(|(k, v)| LogWrite::Meta {
            key: k.as_str(),
            value: v.as_slice(),
        })
        .collect();
    log.commit(&writes)?;
    drop(log);
    Ok(())
}

fn measure_state_cell(
    storage_mode: &str,
    objects_n: usize,
    closed_tasks_k: usize,
    warmup: usize,
    samples: usize,
) -> AnyResult<(JsonValue, JsonValue)> {
    let monolithic = storage_mode == "monolithic";
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join(format!(
        "e2_{storage_mode}_{objects_n}_{closed_tasks_k}.redb"
    ));
    let retention = RetentionConfig {
        retention_ns: 60 * NANOS_PER_SEC,
        max_retained_events: 100_000,
        ..RetentionConfig::default()
    };

    seed_state_redb(
        &db_path,
        monolithic,
        objects_n,
        closed_tasks_k,
        retention.retention_ns,
    )?;

    let make_opts = || RuntimeOptions {
        bench_options: SecurityBenchOptions {
            monolithic_taint_meta: monolithic,
            ..SecurityBenchOptions::default()
        },
        ..RuntimeOptions::default()
    };
    let make_cfg = || PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: None,
        retention,
        ..PdpConfig::default()
    };

    let svc = PdpService::open_with_security(make_cfg(), make_opts(), full_security_config())?;
    let loaded_objs = svc.taint_state(None, None)?.object_count;
    if loaded_objs != objects_n {
        return Err(format!(
            "E2 seeded object mismatch for {storage_mode} N={objects_n}: got {loaded_objs}"
        )
        .into());
    }

    // Issue one live root task: when closed_tasks_k > 0 this exercises expired-task reclamation.
    let _ = svc.issue_delegation_root(IssueDelegationRequest {
        origin: "user-origin".to_string(),
        origin_group: Some("group-origin".to_string()),
        task_id: format!("t-e2-live-{objects_n}-{closed_tasks_k}"),
        to_agent: "agent-deleg-live".to_string(),
        to_group: "group-g".to_string(),
        scopes: vec!["fs:read:path=~/proj/*".to_string()],
        max_hops: 2,
        max_fanout: 4,
        max_total: 8,
        ttl_secs: 3_600,
        redelegate: false,
        cross_group_allowed: false,
        clearance: vec![],
    })?;

    // Admit one delete permit so admitted_deletes_bytes reflects real persisted delete-permit metadata.
    let del_ev = fs_delete_req_event("agent-del", "group-g", "e2-del-permit", "~/proj/del_e2.txt");
    let del_res = svc.decide(DecideRequest::new(event_to_json(&del_ev)))?;
    if del_res.decision != DecisionKind::Allow {
        return Err("E2 delete permit setup expected Allow".into());
    }

    // 1. Measure zero-clone read-only fastpath.
    for i in 0..warmup {
        let ev = fs_read_event(
            "agent-fast",
            "group-g",
            KIND_REQUEST,
            &format!("e2-fw-{i}"),
            PUBLIC_PATH,
            None,
        );
        let r = svc.decide(DecideRequest::new(event_to_json(&ev)))?;
        if r.decision != DecisionKind::Allow {
            return Err("E2 fastpath warmup expected Allow".into());
        }
    }
    let m_before_fast = svc.metrics();
    let mut fast_lats = Vec::with_capacity(samples);
    for i in 0..samples {
        let ev = fs_read_event(
            "agent-fast",
            "group-g",
            KIND_REQUEST,
            &format!("e2-f-{i}"),
            PUBLIC_PATH,
            None,
        );
        let req = DecideRequest::new(event_to_json(&ev));
        let t0 = Instant::now();
        let r = svc.decide(req)?;
        fast_lats.push(t0.elapsed().as_secs_f64() * 1e6);
        if r.decision != DecisionKind::Allow {
            return Err("E2 fastpath sample expected Allow".into());
        }
    }
    let m_after_fast = svc.metrics();
    if m_after_fast.taint_clone_count != m_before_fast.taint_clone_count {
        return Err(
            format!("E2 fastpath cloned taint state at {storage_mode} N={objects_n}").into(),
        );
    }
    let fast_written_total = m_after_fast
        .taint_meta_written_bytes
        .saturating_sub(m_before_fast.taint_meta_written_bytes);
    if fast_written_total != 0 {
        return Err(format!(
            "E2 fastpath wrote {fast_written_total} taint metadata bytes at {storage_mode} N={objects_n}"
        )
        .into());
    }
    let fast_taint_state_bytes = m_after_fast.taint_state_bytes;
    let fast_written_delta = fast_written_total / (samples.max(1) as u64);
    let fast_deleg_state_bytes = m_after_fast.deleg_state_bytes;
    let fast_stats = LatencyStats::from_us(&mut fast_lats);

    // 2. Measure taint-mutating write path (updates target object in place via bump_version_always).
    let mut_probe_path = if objects_n > 0 {
        "~/proj/e2_obj_00000.txt"
    } else {
        "~/proj/e2_mut_probe.txt"
    };
    for i in 0..warmup {
        let ev = fs_write_event(
            "agent-mut",
            "group-g",
            KIND_REQUEST,
            &format!("e2-mw-{i}"),
            mut_probe_path,
            None,
        );
        let r = svc.decide(DecideRequest::new(event_to_json(&ev)))?;
        if r.decision != DecisionKind::Allow {
            return Err("E2 mutate warmup expected Allow".into());
        }
    }
    let m_before_mut = svc.metrics();
    let mut mut_lats = Vec::with_capacity(samples);
    for i in 0..samples {
        let ev = fs_write_event(
            "agent-mut",
            "group-g",
            KIND_REQUEST,
            &format!("e2-m-{i}"),
            mut_probe_path,
            None,
        );
        let req = DecideRequest::new(event_to_json(&ev));
        let t0 = Instant::now();
        let r = svc.decide(req)?;
        mut_lats.push(t0.elapsed().as_secs_f64() * 1e6);
        if r.decision != DecisionKind::Allow {
            return Err("E2 mutate sample expected Allow".into());
        }
    }
    let m_after_mut = svc.metrics();
    let mut_written_total = m_after_mut
        .taint_meta_written_bytes
        .saturating_sub(m_before_mut.taint_meta_written_bytes);
    if mut_written_total == 0 {
        return Err(format!(
            "E2 mutate wrote 0 taint metadata bytes at {storage_mode} N={objects_n}"
        )
        .into());
    }
    let mut_taint_state_bytes = m_after_mut.taint_state_bytes;
    let mut_written_delta = mut_written_total / (samples.max(1) as u64);
    let mut_deleg_state_bytes = m_after_mut.deleg_state_bytes;
    let mut_stats = LatencyStats::from_us(&mut mut_lats);

    let rss_kib = current_rss_kib();
    drop(svc);

    let redb_file_bytes = file_len(&db_path);
    let admitted_deletes_bytes = {
        let log = DurableLog::open(&db_path)?;
        log.get_meta("dbox.admitted.deletes")?
            .map_or(0, |b| b.len() as u64)
    };

    // 3. Measure cold restart recovery time until health + first tainted Deny decision.
    let t_rec = Instant::now();
    let svc2 = PdpService::open_with_security(make_cfg(), make_opts(), full_security_config())?;
    let (healthy, _) = svc2.health();
    if !healthy {
        return Err("E2 cold recovery health returned false".into());
    }
    let exfil_ev = http_request_event(
        "agent-mut",
        "group-g",
        KIND_REQUEST,
        "e2-rec-check",
        "evil.example",
        443,
        "/leak",
        32,
        None,
    );
    let exfil_res = svc2.decide(DecideRequest::new(event_to_json(&exfil_ev)))?;
    let cold_recover_ms = round3(t_rec.elapsed().as_secs_f64() * 1000.0);
    if exfil_res.decision != DecisionKind::Deny {
        return Err("E2 cold recovery lost principal taint".into());
    }
    drop(svc2);

    let make_row = |path_kind: &str,
                    stats: LatencyStats,
                    taint_state_bytes: u64,
                    taint_meta_written_bytes_delta: u64,
                    deleg_state_bytes: u64| {
        json!({
            "storage_mode": storage_mode,
            "path_kind": path_kind,
            "objects_n": objects_n,
            "closed_tasks_k": closed_tasks_k,
            "samples": stats.samples,
            "p50_us": stats.p50_us,
            "p95_us": stats.p95_us,
            "p99_us": stats.p99_us,
            "taint_state_bytes": taint_state_bytes,
            "taint_meta_written_bytes_delta": taint_meta_written_bytes_delta,
            "deleg_state_bytes": deleg_state_bytes,
            "admitted_deletes_bytes": admitted_deletes_bytes,
            "redb_file_bytes": redb_file_bytes,
            "rss_kib": rss_kib,
            "cold_recover_ms": cold_recover_ms,
        })
    };

    Ok((
        make_row(
            "fastpath",
            fast_stats,
            fast_taint_state_bytes,
            fast_written_delta,
            fast_deleg_state_bytes,
        ),
        make_row(
            "mutate",
            mut_stats,
            mut_taint_state_bytes,
            mut_written_delta,
            mut_deleg_state_bytes,
        ),
    ))
}

async fn run_e2_scale_state(out_dir: &Path, cfg: &JsonValue, smoke: bool) -> AnyResult<()> {
    let objects_grid = cfg_usize_vec(
        cfg,
        &["ifc_scale_state", "objects_n"],
        if smoke {
            &[0, 100, 500]
        } else {
            &[0, 100, 1000, 5000, 10000]
        },
    );
    let closed_k_grid = cfg_usize_vec(
        cfg,
        &["ifc_scale_state", "closed_tasks_k"],
        if smoke { &[200] } else { &[1000, 5000] },
    );
    let warmup = cfg_usize(
        cfg,
        &["ifc_scale_state", "warmup"],
        if smoke { 3 } else { 10 },
    );
    let samples = cfg_usize(
        cfg,
        &["ifc_scale_state", "samples"],
        if smoke { 12 } else { 100 },
    );

    let mut writer = JsonlWriter::create(&out_dir.join("ifc_scale_state.jsonl"))?;

    // Primary sweep: K = 0 across all N for both monolithic and sharded_64.
    for storage_mode in ["monolithic", "sharded_64"] {
        for &n in &objects_grid {
            let sm = storage_mode.to_string();
            let (fast_row, mut_row) =
                tokio::task::spawn_blocking(move || measure_state_cell(&sm, n, 0, warmup, samples))
                    .await??;
            writer.write_value(&fast_row)?;
            writer.write_value(&mut_row)?;
        }
    }

    // Secondary closed-task reclamation sweep at max(N).
    let max_n = *objects_grid.last().unwrap_or(&0);
    for &k in &closed_k_grid {
        if k == 0 {
            continue;
        }
        for storage_mode in ["monolithic", "sharded_64"] {
            let sm = storage_mode.to_string();
            let (fast_row, mut_row) = tokio::task::spawn_blocking(move || {
                measure_state_cell(&sm, max_n, k, warmup, samples)
            })
            .await??;
            writer.write_value(&fast_row)?;
            writer.write_value(&mut_row)?;
        }
    }

    writer.finish()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// E3: Concurrency Scaling & security_eval_lock Cost (ifc_scale_conc.jsonl)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConcOutcome {
    Allow,
    Deny,
    Error,
}

async fn post_decide_json(client: &reqwest::Client, url: &str, body: Vec<u8>) -> ConcOutcome {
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
                    DecisionKind::Allow => ConcOutcome::Allow,
                    DecisionKind::Deny => ConcOutcome::Deny,
                }
            } else {
                ConcOutcome::Error
            }
        }
        _ => ConcOutcome::Error,
    }
}

fn resolve_hard_deadline(
    configured_ms: u64,
    default_ms: u64,
    round_duration: Duration,
) -> Duration {
    if configured_ms == 0 {
        Duration::from_millis(default_ms.max(1)).max(round_duration.saturating_mul(2))
    } else {
        Duration::from_millis(configured_ms)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_conc_round(
    mode: &str,
    concurrency: usize,
    groups: usize,
    warmup: usize,
    target_requests: usize,
    min_requests: usize,
    max_duration: Duration,
    hard_max_duration: Duration,
    min_poll_samples: usize,
) -> AnyResult<JsonValue> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("conc.redb");
    let security = if mode == "dogwood_sharded" {
        SecurityConfig::default()
    } else {
        full_security_config()
    };
    let srv = spawn_pdp_security(
        PdpConfig {
            db_path: Some(db_path),
            initial_policy: Some(IFC_BENCH_POLICY.to_owned()),
            retention: RetentionConfig {
                max_retained_events: 100_000,
                ..RetentionConfig::default()
            },
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        security,
    )
    .await?;

    let mutate_pct: usize = match mode {
        "full_realistic_10" => 10,
        "full_heavy_50" => 50,
        _ => 0,
    };
    let with_poll = mode == "full_fastpath_with_poll";

    // Pre-taint worker agents for mutate modes so fs:write triggers real dirty-bucket commits.
    if mutate_pct > 0 {
        for cid in 0..concurrency {
            let gid = cid % groups.max(1);
            let ev = fs_read_event(
                &format!("c-mut-{cid}"),
                &format!("grp-{gid}"),
                KIND_REQUEST,
                &format!("seed-c-{cid}"),
                ENV_PATH,
                None,
            );
            let _ = srv.service.decide(DecideRequest::new(event_to_json(&ev)))?;
        }
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(2))
        .pool_max_idle_per_host(concurrency + 16)
        .no_proxy()
        .build()?;
    let decide_url = format!("{}/v1/decide", srv.url);
    let taint_url = format!("{}/v1/taint/state", srv.url);

    // Warmup
    let warm_per = (warmup / concurrency.max(1)).clamp(1, 4);
    let mut warm_handles = Vec::with_capacity(concurrency);
    for cid in 0..concurrency {
        let c = client.clone();
        let u = decide_url.clone();
        warm_handles.push(tokio::spawn(async move {
            let gid = cid % groups.max(1);
            for w in 0..warm_per {
                let ev = fs_read_event(
                    &format!("c-fast-{cid}"),
                    &format!("grp-{gid}"),
                    KIND_REQUEST,
                    &format!("cw-{cid}-{w}"),
                    PUBLIC_PATH,
                    None,
                );
                if let Ok(body) = serde_json::to_vec(&DecideRequest::new(event_to_json(&ev))) {
                    let _ = post_decide_json(&c, &u, body).await;
                }
            }
        }));
    }
    for h in warm_handles {
        let _ = h.await;
    }

    let m_before = srv.service.metrics();
    let wall_start = Instant::now();
    let hard_duration = hard_max_duration.max(Duration::from_millis(1));
    let soft_deadline = wall_start + max_duration.min(hard_duration);
    let hard_deadline_at = wall_start + hard_duration;
    let done_counter = Arc::new(AtomicUsize::new(0));
    let min_req = min_requests.min(target_requests);

    let stop_poll = Arc::new(AtomicBool::new(false));
    let poll_counter = Arc::new(AtomicUsize::new(0));
    let poll_handle = if with_poll {
        let pc = client.clone();
        let pu = taint_url.clone();
        let stop_flag = Arc::clone(&stop_poll);
        let p_cnt = Arc::clone(&poll_counter);
        Some(tokio::spawn(async move {
            let mut lats = Vec::new();
            while !stop_flag.load(Ordering::Relaxed) {
                let remaining = hard_deadline_at.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let req_timeout = remaining.min(Duration::from_secs(10));
                let t0 = Instant::now();
                let poll_fut = async {
                    let resp = pc.get(&pu).send().await.ok()?;
                    if !resp.status().is_success() {
                        return None;
                    }
                    resp.bytes().await.ok()?;
                    Some(())
                };
                match tokio::time::timeout(req_timeout, poll_fut).await {
                    Ok(Some(())) => {
                        lats.push(t0.elapsed().as_secs_f64() * 1e6);
                        p_cnt.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(None) => {}
                    Err(_) => {
                        if remaining <= Duration::from_secs(10)
                            || Instant::now() >= hard_deadline_at
                        {
                            break;
                        }
                    }
                }
                tokio::task::yield_now().await;
            }
            lats
        }))
    } else {
        None
    };

    let mut handles = Vec::with_capacity(concurrency);
    for cid in 0..concurrency {
        let c = client.clone();
        let u = decide_url.clone();
        let counter = Arc::clone(&done_counter);
        let p_cnt = Arc::clone(&poll_counter);
        handles.push(tokio::spawn(async move {
            let mut lats = Vec::new();
            let mut deny_count = 0usize;
            let mut error_count = 0usize;
            let mut seq = 0usize;
            loop {
                let now = Instant::now();
                let remaining = hard_deadline_at.saturating_duration_since(now);
                if remaining.is_zero() {
                    break;
                }
                let done = counter.load(Ordering::Relaxed);
                let polls_ready = !with_poll || p_cnt.load(Ordering::Relaxed) >= min_poll_samples;
                if polls_ready
                    && (done >= target_requests || (done >= min_req && now >= soft_deadline))
                {
                    break;
                }
                let gid = (cid + seq) % groups.max(1);
                let is_mut = mutate_pct > 0 && ((cid * 31 + seq * 17) % 100) < mutate_pct;
                let req_id = format!("e3-{cid}-{seq}");
                seq += 1;
                let ev = if is_mut {
                    fs_write_event(
                        &format!("c-mut-{cid}"),
                        &format!("grp-{gid}"),
                        KIND_REQUEST,
                        &req_id,
                        &format!("~/proj/conc_mut_{cid}.txt"),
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
                let body =
                    serde_json::to_vec(&DecideRequest::new(event_to_json(&ev))).unwrap_or_default();
                let remaining = hard_deadline_at.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let req_timeout = remaining.min(Duration::from_secs(10));
                let t0 = Instant::now();
                let timed = tokio::time::timeout(req_timeout, post_decide_json(&c, &u, body)).await;
                let Ok(outcome) = timed else {
                    if remaining <= Duration::from_secs(10) || Instant::now() >= hard_deadline_at {
                        break;
                    }
                    error_count += 1;
                    continue;
                };
                let dt_us = t0.elapsed().as_secs_f64() * 1e6;
                match outcome {
                    ConcOutcome::Allow => {
                        lats.push(dt_us);
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    ConcOutcome::Deny => {
                        deny_count += 1;
                    }
                    ConcOutcome::Error => {
                        error_count += 1;
                    }
                }
            }
            (lats, deny_count, error_count)
        }));
    }

    let mut all_lats = Vec::with_capacity(target_requests);
    let mut total_denies = 0usize;
    let mut total_errors = 0usize;
    for h in handles {
        let (lats, denies, errs) = h.await?;
        all_lats.extend(lats);
        total_denies += denies;
        total_errors += errs;
    }
    let wall_secs = wall_start.elapsed().as_secs_f64().max(1e-6);
    stop_poll.store(true, Ordering::Relaxed);
    let (poll_p99_ms, poll_samples) = match poll_handle {
        Some(h) => {
            let mut pl = h.await?;
            let n = pl.len();
            if n == 0 {
                (None, 0usize)
            } else {
                (Some(LatencyStats::from_us(&mut pl).p99_ms()), n)
            }
        }
        None => (None, 0usize),
    };

    let m_after = srv.service.metrics();
    let delta_commit_txns = m_after.commit_txns.saturating_sub(m_before.commit_txns);
    let delta_events = m_after
        .committed_events
        .saturating_sub(m_before.committed_events);
    let delta_meta_txns = m_after
        .meta_commit_txns
        .saturating_sub(m_before.meta_commit_txns);
    let avg_batch_size = if delta_commit_txns > 0 {
        delta_events as f64 / delta_commit_txns as f64
    } else {
        1.0
    };
    let stats = LatencyStats::from_us(&mut all_lats);
    drop(client);
    srv.stop().await;

    if stats.samples == 0 {
        return Err(format!(
            "E3 {mode} C={concurrency} G={groups}: 0 valid Allow responses (denies={total_denies}, errors={total_errors})"
        )
        .into());
    }

    let allow_count = stats.samples;
    let total_requests = allow_count
        .saturating_add(total_denies)
        .saturating_add(total_errors);
    let total_fsyncs = delta_commit_txns.saturating_add(delta_meta_txns);
    let fsyncs_per_1k = (total_fsyncs as f64) * 1000.0 / (total_requests as f64);
    let qps = (allow_count as f64) / wall_secs;

    Ok(json!({
        "mode": mode,
        "concurrency": concurrency,
        "groups": groups,
        "requests": total_requests,
        "allow_count": allow_count,
        "deny_count": total_denies,
        "error_count": total_errors,
        "qps": round3(qps),
        "p50_ms": stats.p50_ms(),
        "p95_ms": stats.p95_ms(),
        "p99_ms": stats.p99_ms(),
        "avg_batch_size": round3(avg_batch_size),
        "fsyncs_per_1k": round3(fsyncs_per_1k),
        "poll_p99_ms": poll_p99_ms,
        "poll_samples": poll_samples,
    }))
}

async fn run_e3_scale_conc(out_dir: &Path, cfg: &JsonValue, smoke: bool) -> AnyResult<()> {
    let concs = cfg_usize_vec(
        cfg,
        &["ifc_scale_conc", "concurrency"],
        if smoke { &[1, 4] } else { &[1, 4, 16, 32] },
    );
    let groups_grid = cfg_usize_vec(
        cfg,
        &["ifc_scale_conc", "groups"],
        if smoke { &[1, 4] } else { &[1, 4, 8] },
    );
    let repeats = cfg_usize(
        cfg,
        &["ifc_scale_conc", "repeats"],
        if smoke { 1 } else { 3 },
    )
    .max(1);
    let warmup = cfg_usize(
        cfg,
        &["ifc_scale_conc", "warmup"],
        if smoke { 4 } else { 20 },
    );
    let target_requests = cfg_usize(
        cfg,
        &["ifc_scale_conc", "target_requests"],
        if smoke { 30 } else { 400 },
    );
    let min_requests = cfg_usize(
        cfg,
        &["ifc_scale_conc", "min_requests"],
        if smoke { 10 } else { 60 },
    );
    let max_duration = Duration::from_millis(cfg_u64(
        cfg,
        &["ifc_scale_conc", "max_duration_ms"],
        if smoke { 220 } else { 800 },
    ));
    let high_conc_duration = Duration::from_millis(cfg_u64(
        cfg,
        &["ifc_scale_conc", "high_conc_duration_ms"],
        if smoke { 250 } else { 2000 },
    ));
    let default_hard_deadline_ms = if smoke { 1500 } else { 5000 };
    let configured_hard_deadline_ms = cfg_u64(
        cfg,
        &["ifc_scale_conc", "hard_deadline_ms"],
        default_hard_deadline_ms,
    );
    let min_poll_samples = cfg_usize(cfg, &["ifc_scale_conc", "min_poll_samples"], 20);

    let modes = [
        "dogwood_sharded",
        "full_fastpath",
        "full_realistic_10",
        "full_heavy_50",
        "full_fastpath_with_poll",
    ];

    let mut writer = JsonlWriter::create(&out_dir.join("ifc_scale_conc.jsonl"))?;

    for mode in modes {
        for &g in &groups_grid {
            for &c in &concs {
                let round_duration = if c >= 4 {
                    high_conc_duration.max(max_duration)
                } else {
                    max_duration
                };
                let hard_max_duration = resolve_hard_deadline(
                    configured_hard_deadline_ms,
                    default_hard_deadline_ms,
                    round_duration,
                );
                for _ in 0..repeats {
                    let row = run_conc_round(
                        mode,
                        c,
                        g,
                        warmup,
                        target_requests,
                        min_requests,
                        round_duration,
                        hard_max_duration,
                        min_poll_samples,
                    )
                    .await?;
                    writer.write_value(&row)?;
                }
            }
        }
    }

    writer.finish()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// E4: Node Enforcement Overhead (ifc_node_pep.jsonl)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn emit_pep_row(
    writer: &mut JsonlWriter,
    component: &str,
    variant: &str,
    payload_bytes: usize,
    stats: LatencyStats,
    hashed: Option<bool>,
    harness: &str,
) -> AnyResult<()> {
    writer.write_value(&json!({
        "component": component,
        "variant": variant,
        "payload_bytes": payload_bytes,
        "samples": stats.samples,
        "p50_us": stats.p50_us,
        "p95_us": stats.p95_us,
        "p99_us": stats.p99_us,
        "mean_us": stats.mean_us,
        "hashed": hashed,
        "harness": harness,
    }))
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

#[derive(Default)]
struct EnvelopeHashObserver {
    observing: AtomicBool,
    decide_calls: AtomicUsize,
    decide_hashed: AtomicUsize,
    record_calls: AtomicUsize,
    record_hashed: AtomicUsize,
}

impl EnvelopeHashObserver {
    fn reset(&self) {
        self.decide_calls.store(0, Ordering::Relaxed);
        self.decide_hashed.store(0, Ordering::Relaxed);
        self.record_calls.store(0, Ordering::Relaxed);
        self.record_hashed.store(0, Ordering::Relaxed);
    }

    fn set_observing(&self, enabled: bool) {
        self.observing.store(enabled, Ordering::Release);
    }
}

async fn observe_envelope_hash_middleware(
    State(obs): State<Arc<EnvelopeHashObserver>>,
    req: AxumRequest,
    next: Next,
) -> AxumResponse {
    if !obs.observing.load(Ordering::Acquire) {
        return next.run(req).await;
    }
    let path = req.uri().path().to_owned();
    if path != "/v1/decide" && path != "/v1/record" {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1024 * 1024)
        .await
        .unwrap_or_default();
    if path == "/v1/decide" {
        obs.decide_calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(dec_req) = serde_json::from_slice::<DecideRequest>(&bytes)
            && dec_req
                .envelope
                .as_ref()
                .and_then(|e| e.file_content_sha256.as_ref())
                .is_some()
        {
            obs.decide_hashed.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        obs.record_calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(rec_req) = serde_json::from_slice::<RecordRequest>(&bytes)
            && rec_req
                .envelope
                .as_ref()
                .and_then(|e| e.file_content_sha256.as_ref())
                .is_some()
        {
            obs.record_hashed.fetch_add(1, Ordering::Relaxed);
        }
    }
    next.run(AxumRequest::from_parts(parts, Body::from(bytes)))
        .await
}

async fn spawn_pdp_with_envelope_observer(
    config: PdpConfig,
    options: RuntimeOptions,
    security: SecurityConfig,
) -> AnyResult<(SecServerHandle, Arc<EnvelopeHashObserver>)> {
    let service = Arc::new(
        tokio::task::spawn_blocking(move || {
            PdpService::open_with_security(config, options, security)
        })
        .await??,
    );
    let observer = Arc::new(EnvelopeHashObserver::default());
    let router = build_router_with_auth(Arc::clone(&service), AuthConfig::default()).layer(
        middleware::from_fn_with_state(Arc::clone(&observer), observe_envelope_hash_middleware),
    );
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
    Ok((
        SecServerHandle {
            url: format!("http://{addr}"),
            service,
            shutdown: Some(tx),
            task: Some(task),
        },
        observer,
    ))
}

async fn run_e4_file_hash(writer: &mut JsonlWriter, cfg: &JsonValue, smoke: bool) -> AnyResult<()> {
    let sizes = cfg_usize_vec(
        cfg,
        &["ifc_node_pep", "file_hash_sizes"],
        &[1024, 65536, 1048576, 4194304, 8388608],
    );
    let warmup = cfg_usize(
        cfg,
        &["ifc_node_pep", "file_hash_warmup"],
        if smoke { 3 } else { 20 },
    );
    let samples = cfg_usize(
        cfg,
        &["ifc_node_pep", "file_hash_samples"],
        if smoke { 10 } else { 200 },
    );

    // Component-level DistributedShellInterceptor benchmark over loopback in-memory PDP;
    // middleware observes actual `RequestEnvelope.file_content_sha256` during warmup.
    let (srv, observer) = spawn_pdp_with_envelope_observer(
        PdpConfig {
            db_path: None,
            initial_policy: Some(IFC_BENCH_POLICY.to_owned()),
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        ifc_only_security_config(),
    )
    .await?;

    let home_dir = tempfile::tempdir()?;
    let home = fs::canonicalize(home_dir.path())?;
    let proj = home.join("proj");
    fs::create_dir_all(&proj)?;

    let client = make_pdp_client(&srv.url, None, Duration::from_secs(10))?;
    let interceptor = DistributedShellInterceptor::new(
        client.clone(),
        NodeIdentity::new("agent-fh", "group-g"),
        Some(home.clone()),
        BTreeMap::new(),
    );

    for &sz in &sizes {
        let tag = size_tag(sz);
        let file_path = proj.join(format!("blob_{tag}.bin"));
        {
            let mut f = File::create(&file_path)?;
            let chunk = vec![0x5au8; 64 * 1024];
            let mut rem = sz;
            while rem > 0 {
                let n = rem.min(chunk.len());
                f.write_all(&chunk[..n])?;
                rem -= n;
            }
            f.flush()?;
        }
        let path_str = file_path.to_string_lossy().into_owned();

        let ops: [(&str, FsOperation); 3] = [
            ("read", FsOperation::ReadContent),
            (
                "write",
                FsOperation::WriteContent {
                    create: false,
                    truncate: false,
                },
            ),
            (
                "meta",
                FsOperation::ReadMetadata {
                    follow_symlinks: true,
                },
            ),
        ];

        for (prefix, op) in ops {
            let obs_runs = warmup.max(1);
            observer.reset();
            observer.set_observing(true);
            for _ in 0..obs_runs {
                let permit = interceptor
                    .intercept(&ShellAttempt::Filesystem {
                        path: &path_str,
                        operation: op,
                    })
                    .await?;
                permit
                    .record_outcome(ShellOutcome::Kernel(ShellResult::Completed))
                    .await?;
            }
            observer.set_observing(false);

            let dec_calls = observer.decide_calls.load(Ordering::Relaxed);
            let rec_calls = observer.record_calls.load(Ordering::Relaxed);
            let dec_hashed = observer.decide_hashed.load(Ordering::Relaxed);
            let rec_hashed = observer.record_hashed.load(Ordering::Relaxed);
            if dec_calls != obs_runs || rec_calls != obs_runs {
                return Err(format!(
                    "E4 file_hash {prefix}_{tag}: expected {obs_runs} decide/record envelopes, observed decide={dec_calls}, record={rec_calls}"
                )
                .into());
            }
            if (dec_hashed != 0 && dec_hashed != obs_runs)
                || (rec_hashed != 0 && rec_hashed != obs_runs)
            {
                return Err(format!(
                    "E4 file_hash {prefix}_{tag}: inconsistent envelope hashing across {obs_runs} calls (decide_hashed={dec_hashed}, record_hashed={rec_hashed})"
                )
                .into());
            }
            let observed_hashed = dec_hashed > 0 || rec_hashed > 0;

            let mut lats_us = Vec::with_capacity(samples);
            for _ in 0..samples {
                let t0 = Instant::now();
                let permit = interceptor
                    .intercept(&ShellAttempt::Filesystem {
                        path: &path_str,
                        operation: op,
                    })
                    .await?;
                permit
                    .record_outcome(ShellOutcome::Kernel(ShellResult::Completed))
                    .await?;
                lats_us.push(t0.elapsed().as_secs_f64() * 1e6);
            }
            let stats = LatencyStats::from_us(&mut lats_us);
            emit_pep_row(
                writer,
                "file_hash",
                &format!("{prefix}_{tag}"),
                sz,
                stats,
                Some(observed_hashed),
                "component_shell_interceptor",
            )?;
        }
    }

    client.flush_indeterminate(Duration::ZERO);
    srv.stop().await;
    Ok(())
}

fn validate_stdio_mcp_response(
    raw_line: &str,
    expected_id: u64,
    expected_payload_bytes: Option<usize>,
    label: &str,
    phase: &str,
) -> AnyResult<()> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return Err(format!("{label}: empty {phase} reply").into());
    }
    let val: JsonValue = serde_json::from_str(trimmed)
        .map_err(|err| format!("{label}: invalid JSON in {phase} reply ({err}): {trimmed}"))?;
    let Some(obj) = val.as_object() else {
        return Err(format!("{label}: {phase} reply is not a JSON object: {trimmed}").into());
    };
    if obj.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
        return Err(format!("{label}: {phase} reply missing jsonrpc \"2.0\": {trimmed}").into());
    }
    let id_matches = obj
        .get("id")
        .and_then(JsonValue::as_u64)
        .is_some_and(|id| id == expected_id);
    if !id_matches {
        return Err(format!(
            "{label}: {phase} reply id mismatch (expected {expected_id}, got {:?})",
            obj.get("id")
        )
        .into());
    }
    if obj.get("error").is_some_and(|v| !v.is_null()) {
        return Err(format!("{label}: {phase} reply returned JSON-RPC error: {trimmed}").into());
    }
    let Some(result_obj) = obj.get("result").and_then(JsonValue::as_object) else {
        return Err(
            format!("{label}: {phase} reply missing JSON object `result`: {trimmed}").into(),
        );
    };
    if result_obj.is_empty() {
        return Err(format!("{label}: {phase} reply has empty `result` object: {trimmed}").into());
    }
    if let Some(min_bytes) = expected_payload_bytes {
        if trimmed.len() < min_bytes {
            return Err(format!(
                "{label}: {phase} reply payload shorter than expected ({} < {min_bytes} bytes)",
                trimmed.len()
            )
            .into());
        }
        let content_valid = result_obj
            .get("content")
            .and_then(JsonValue::as_array)
            .is_some_and(|items| {
                !items.is_empty()
                    && items.iter().all(|item| {
                        item.as_object().is_some_and(|entry| {
                            entry.get("type").and_then(JsonValue::as_str).is_some()
                                && entry.get("text").and_then(JsonValue::as_str).is_some()
                        })
                    })
            });
        if !content_valid {
            return Err(format!(
                "{label}: {phase} reply missing valid `result.content` entries: {trimmed}"
            )
            .into());
        }
    }
    Ok(())
}

fn run_stdio_mcp_frames(
    mut child: Child,
    warmup: usize,
    samples: usize,
    expected_payload_bytes: Option<usize>,
    label: &str,
) -> AnyResult<LatencyStats> {
    let mut writer = child
        .stdin
        .take()
        .ok_or_else(|| format!("{label}: failed to capture child stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("{label}: failed to capture child stdout"))?;
    let mut reader = BufReader::new(stdout);
    let mut resp_line = String::new();

    let run_res: AnyResult<LatencyStats> = (|| {
        for i in 0..warmup {
            let req_id = (i + 1) as u64;
            let req = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{req_id},\"method\":\"tools/call\",\"params\":{{\"name\":\"echo\",\"arguments\":{{}}}}}}\n"
            );
            writer.write_all(req.as_bytes())?;
            writer.flush()?;
            resp_line.clear();
            let n = reader.read_line(&mut resp_line)?;
            if n == 0 {
                return Err(format!("{label}: unexpected EOF during warmup {i}").into());
            }
            validate_stdio_mcp_response(
                &resp_line,
                req_id,
                expected_payload_bytes,
                label,
                "warmup",
            )?;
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
            validate_stdio_mcp_response(
                &resp_line,
                req_id,
                expected_payload_bytes,
                label,
                "sample",
            )?;
            lats_us.push(elapsed_us);
        }
        Ok(LatencyStats::from_us(&mut lats_us))
    })();

    drop(writer);
    drop(reader);
    if run_res.is_err() {
        let _ = child.kill();
    }
    let output = child.wait_with_output()?;
    let stats = run_res?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "{label}: subprocess exited with {} (stderr: {})",
            output.status,
            stderr.trim()
        )
        .into());
    }
    Ok(stats)
}

fn bench_stdio_direct(
    payload_bytes: usize,
    warmup: usize,
    samples: usize,
) -> AnyResult<LatencyStats> {
    let child = Command::new("python3")
        .args(["-u", "-c", MOCK_STDIO_MCP_PY, &payload_bytes.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    run_stdio_mcp_frames(
        child,
        warmup,
        samples,
        Some(payload_bytes),
        "stdio_direct_subprocess",
    )
}

fn bench_stdio_proxied(
    pdp_url: &str,
    payload_bytes: usize,
    warmup: usize,
    samples: usize,
) -> AnyResult<LatencyStats> {
    let exe = std::env::current_exe()?;
    let child = Command::new(exe)
        .args([
            "stdio-mcp-proxy",
            "--pdp",
            pdp_url,
            "--agent",
            "agent-stdio-mcp",
            "--group",
            "group-mcp",
            "--server-name",
            "issues-mcp",
            "--",
            "python3",
            "-u",
            "-c",
            MOCK_STDIO_MCP_PY,
            &payload_bytes.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    run_stdio_mcp_frames(
        child,
        warmup,
        samples,
        Some(payload_bytes),
        "stdio_proxy_subprocess",
    )
}

async fn run_e4_stdio_mcp(writer: &mut JsonlWriter, cfg: &JsonValue, smoke: bool) -> AnyResult<()> {
    let sizes = cfg_usize_vec(cfg, &["ifc_node_pep", "stdio_mcp_sizes"], &[1024, 65536]);
    let warmup = cfg_usize(
        cfg,
        &["ifc_node_pep", "stdio_mcp_warmup"],
        if smoke { 3 } else { 20 },
    );
    let samples = cfg_usize(
        cfg,
        &["ifc_node_pep", "stdio_mcp_samples"],
        if smoke { 12 } else { 200 },
    );

    let mem_srv = spawn_pdp_security(
        PdpConfig {
            db_path: None,
            initial_policy: Some(IFC_BENCH_POLICY.to_owned()),
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        full_security_config(),
    )
    .await?;

    let disk_dir = tempfile::tempdir()?;
    let disk_srv = spawn_pdp_security(
        PdpConfig {
            db_path: Some(disk_dir.path().join("stdio_mcp.redb")),
            initial_policy: Some(IFC_BENCH_POLICY.to_owned()),
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        full_security_config(),
    )
    .await?;

    for &sz in &sizes {
        let tag = size_tag(sz);

        let direct_stats =
            tokio::task::spawn_blocking(move || bench_stdio_direct(sz, warmup, samples)).await??;
        emit_pep_row(
            writer,
            "stdio_mcp",
            &format!("direct_pipe_{tag}"),
            sz,
            direct_stats,
            None,
            "real_subprocess_stdio_mcp",
        )?;

        let mem_url = mem_srv.url.clone();
        let mem_stats =
            tokio::task::spawn_blocking(move || bench_stdio_proxied(&mem_url, sz, warmup, samples))
                .await??;
        emit_pep_row(
            writer,
            "stdio_mcp",
            &format!("proxy_mem_{tag}"),
            sz,
            mem_stats,
            None,
            "real_subprocess_stdio_mcp",
        )?;

        let disk_url = disk_srv.url.clone();
        let disk_stats = tokio::task::spawn_blocking(move || {
            bench_stdio_proxied(&disk_url, sz, warmup, samples)
        })
        .await??;
        emit_pep_row(
            writer,
            "stdio_mcp",
            &format!("proxy_disk_{tag}"),
            sz,
            disk_stats,
            None,
            "real_subprocess_stdio_mcp",
        )?;
    }

    disk_srv.stop().await;
    mem_srv.stop().await;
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

async fn run_e4_mitm_egress(
    writer: &mut JsonlWriter,
    cfg: &JsonValue,
    smoke: bool,
) -> AnyResult<()> {
    let warmup = cfg_usize(
        cfg,
        &["ifc_node_pep", "mitm_egress_warmup"],
        if smoke { 3 } else { 20 },
    );
    let samples = cfg_usize(
        cfg,
        &["ifc_node_pep", "mitm_egress_samples"],
        if smoke { 10 } else { 150 },
    );

    let (upstream_addr, up_tx, up_task) = spawn_local_upstream().await?;
    let upstream_port = upstream_addr.port();
    let dir = tempfile::tempdir()?;
    let srv = spawn_pdp_security(
        PdpConfig {
            db_path: Some(dir.path().join("mitm_egress.redb")),
            initial_policy: Some(IFC_BENCH_POLICY.to_owned()),
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        full_security_config(),
    )
    .await?;

    // Seed agent-a with secret:env so L4/L7 vault projection and peer A2A propagation are actively exercised.
    let seed_a = fs_read_event(
        "agent-a",
        "group-g",
        KIND_REQUEST,
        "seed-mitm-a",
        ENV_PATH,
        None,
    );
    let _ = srv
        .service
        .decide(DecideRequest::new(event_to_json(&seed_a)))?;

    let payload_bytes = 256usize;
    let body_bytes = vec![b'x'; payload_bytes];
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .build()?;

    // 1. l4_l7_http: L4 net:connect projection + L7 http:request + upstream POST + outcome recording
    {
        let pdp_client = make_pdp_client(&srv.url, None, Duration::from_secs(10))?;
        let interceptor = Arc::new(DistributedEgressInterceptor::new(
            pdp_client.clone(),
            NodeIdentity::new("agent-a", "group-g"),
        ));
        let url = format!("http://{upstream_addr}/data");
        let mut lats_us = Vec::with_capacity(samples);
        for i in 0..(warmup + samples) {
            let t0 = Instant::now();
            let int_c = Arc::clone(&interceptor);
            let (conn_permit, http_permit) = tokio::task::spawn_blocking(move || {
                let cp = int_c.intercept(&EgressAttempt::Connect {
                    host: "vault.internal",
                    port: upstream_port,
                    address: upstream_addr,
                    http_visibility: true,
                })?;
                let hp = int_c.intercept(&EgressAttempt::HttpRequest {
                    host: "vault.internal",
                    port: upstream_port,
                    method: "POST",
                    path: "/data",
                    body_bytes: payload_bytes,
                    intercepted: true,
                    mcp: None,
                    mcp_source: None,
                    websocket: false,
                })?;
                Ok::<_, std::io::Error>((cp, hp))
            })
            .await??;
            let resp = http_client
                .post(&url)
                .body(body_bytes.clone())
                .send()
                .await?;
            let status = resp.status().as_u16();
            let _ = resp.bytes().await?;
            tokio::task::spawn_blocking(move || {
                http_permit.record_outcome(EgressOutcome::Replied {
                    accepted_bytes: payload_bytes,
                    status,
                })?;
                conn_permit.record_outcome(EgressOutcome::Connected(upstream_addr))?;
                Ok::<_, std::io::Error>(())
            })
            .await??;
            if i >= warmup {
                lats_us.push(t0.elapsed().as_secs_f64() * 1e6);
            }
        }
        pdp_client.flush_indeterminate(Duration::ZERO);
        emit_pep_row(
            writer,
            "mitm_egress",
            "l4_l7_http",
            payload_bytes,
            LatencyStats::from_us(&mut lats_us),
            None,
            "component_egress_interceptor",
        )?;
    }

    // 2. http_mcp_double_gate: Gate 1 http:request + Gate 2 mcp:call + upstream POST + dual record
    {
        let pdp_client = make_pdp_client(&srv.url, None, Duration::from_secs(10))?;
        let interceptor = Arc::new(DistributedEgressInterceptor::new(
            pdp_client.clone(),
            NodeIdentity::new("agent-mcp-http", "group-g"),
        ));
        let url = format!("http://{upstream_addr}/mcp");
        let mut lats_us = Vec::with_capacity(samples);
        for i in 0..(warmup + samples) {
            let t0 = Instant::now();
            let int_c = Arc::clone(&interceptor);
            let permit = tokio::task::spawn_blocking(move || {
                int_c.intercept(&EgressAttempt::HttpRequest {
                    host: "mcp.internal",
                    port: upstream_port,
                    method: "POST",
                    path: "/mcp",
                    body_bytes: payload_bytes,
                    intercepted: true,
                    mcp: Some(McpFrame::ToolCall {
                        server: "issues-mcp",
                        tool: "get_issue",
                        arguments: "{\"id\":1}",
                    }),
                    mcp_source: None,
                    websocket: false,
                })
            })
            .await??;
            let resp = http_client
                .post(&url)
                .body(body_bytes.clone())
                .send()
                .await?;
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
        emit_pep_row(
            writer,
            "mitm_egress",
            "http_mcp_double_gate",
            payload_bytes,
            LatencyStats::from_us(&mut lats_us),
            None,
            "component_egress_interceptor",
        )?;
    }

    // 3. peers_a2a_bidirectional: A2A-over-HTTP peer bidirectional taint propagation + upstream POST
    {
        let pdp_client = make_pdp_client(&srv.url, None, Duration::from_secs(10))?;
        let interceptor = Arc::new(DistributedEgressInterceptor::new(
            pdp_client.clone(),
            NodeIdentity::new("agent-a", "group-g"),
        ));
        let url = format!("http://{upstream_addr}/a2a");
        let mut lats_us = Vec::with_capacity(samples);
        for i in 0..(warmup + samples) {
            let t0 = Instant::now();
            let int_c = Arc::clone(&interceptor);
            let permit = tokio::task::spawn_blocking(move || {
                int_c.intercept(&EgressAttempt::HttpRequest {
                    host: "agent-b.internal",
                    port: upstream_port,
                    method: "POST",
                    path: "/a2a",
                    body_bytes: payload_bytes,
                    intercepted: true,
                    mcp: None,
                    mcp_source: None,
                    websocket: false,
                })
            })
            .await??;
            let resp = http_client
                .post(&url)
                .body(body_bytes.clone())
                .send()
                .await?;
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
        emit_pep_row(
            writer,
            "mitm_egress",
            "peers_a2a_bidirectional",
            payload_bytes,
            LatencyStats::from_us(&mut lats_us),
            None,
            "component_egress_interceptor",
        )?;
    }

    drop(http_client);
    srv.stop().await;
    let _ = up_tx.send(());
    let _ = up_task.await;
    Ok(())
}

async fn run_e4_node_pep(out_dir: &Path, cfg: &JsonValue, smoke: bool) -> AnyResult<()> {
    let mut writer = JsonlWriter::create(&out_dir.join("ifc_node_pep.jsonl"))?;
    run_e4_file_hash(&mut writer, cfg, smoke).await?;
    run_e4_stdio_mcp(&mut writer, cfg, smoke).await?;
    run_e4_mitm_egress(&mut writer, cfg, smoke).await?;
    writer.finish()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub async fn run(out_dir: &Path, config: Option<&Path>, _seed: u64, smoke: bool) -> AnyResult<()> {
    fs::create_dir_all(out_dir)?;
    let cfg = load_config(config)?;

    run_e1_micro(out_dir, &cfg, smoke).await?;
    run_e2_scale_state(out_dir, &cfg, smoke).await?;
    run_e3_scale_conc(out_dir, &cfg, smoke).await?;
    run_e4_node_pep(out_dir, &cfg, smoke).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_stdio_mcp_response_rejects_malformed_and_accepts_valid() {
        assert!(validate_stdio_mcp_response("garbage", 1, None, "test", "sample").is_err());
        assert!(validate_stdio_mcp_response("", 1, None, "test", "sample").is_err());
        assert!(validate_stdio_mcp_response("[1,2,3]", 1, None, "test", "sample").is_err());
        assert!(
            validate_stdio_mcp_response(
                r#"{"jsonrpc":"1.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}"#,
                1,
                None,
                "test",
                "sample"
            )
            .is_err()
        );
        assert!(
            validate_stdio_mcp_response(
                r#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}"#,
                1,
                None,
                "test",
                "sample"
            )
            .is_err()
        );
        assert!(
            validate_stdio_mcp_response(
                r#"{"jsonrpc":"2.0","id":"1","result":{"content":[{"type":"text","text":"ok"}]}}"#,
                1,
                None,
                "test",
                "sample"
            )
            .is_err()
        );
        assert!(
            validate_stdio_mcp_response(
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"denied"}}"#,
                1,
                None,
                "test",
                "sample"
            )
            .is_err()
        );
        assert!(
            validate_stdio_mcp_response(
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000},"result":{"content":[{"type":"text","text":"ok"}]}}"#,
                1,
                None,
                "test",
                "sample"
            )
            .is_err()
        );
        assert!(
            validate_stdio_mcp_response(
                r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
                1,
                None,
                "test",
                "sample"
            )
            .is_err()
        );
        assert!(
            validate_stdio_mcp_response(
                r#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#,
                1,
                Some(32),
                "test",
                "sample"
            )
            .is_err()
        );
        assert!(
            validate_stdio_mcp_response(
                r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"short"}]}}"#,
                1,
                Some(1024),
                "test",
                "sample"
            )
            .is_err()
        );

        let valid_1k = format!(
            r#"{{"jsonrpc":"2.0","id":7,"error":null,"result":{{"content":[{{"type":"text","text":"{}"}}]}}}}"#,
            "a".repeat(960)
        );
        validate_stdio_mcp_response(&valid_1k, 7, Some(1024), "test", "sample")
            .expect("valid JSON-RPC 2.0 1KiB response must pass");
    }

    #[test]
    fn run_stdio_mcp_frames_rejects_garbage_subprocess() {
        let child = Command::new("sh")
            .args(["-c", "IFS= read -r _line; printf 'garbage\\n'"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn garbage responder");
        let err = run_stdio_mcp_frames(child, 0, 1, None, "test_garbage")
            .expect_err("garbage stdout line must fail stdio_mcp measurement");
        assert!(
            err.to_string().contains("invalid JSON"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_hard_deadline_respects_configured_value() {
        assert_eq!(
            resolve_hard_deadline(200, 1500, Duration::from_millis(800)),
            Duration::from_millis(200)
        );
        assert_eq!(
            resolve_hard_deadline(5000, 5000, Duration::from_millis(2000)),
            Duration::from_millis(5000)
        );
        assert_eq!(
            resolve_hard_deadline(0, 1500, Duration::from_millis(800)),
            Duration::from_millis(1600)
        );
        assert_eq!(
            resolve_hard_deadline(0, 1500, Duration::from_millis(250)),
            Duration::from_millis(1500)
        );
    }
}
