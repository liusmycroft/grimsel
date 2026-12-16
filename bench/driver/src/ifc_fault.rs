use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dbox_proto::{
    ACTION_AGENT_HANDOFF, ACTION_FS_DELETE, ACTION_HTTP_REQUEST, DecideRequest, DecisionKind,
    DelegationCaveat, DelegationToken, Event, EventsQuery, ExternalStoreRule,
    FS_DELETE_OPERATION_TYPE, FS_RESPONSE_RESULT_TYPE, FileObjectMeta, IfcConfig,
    IssueDelegationRequest, KIND_REQUEST, KIND_RESPONSE, NodeIdentity, RecordRequest,
    RequestEnvelope, SinkRule, SourceRule, Value, build_event, entity_value, error_code,
    event_to_json, sha256_hex,
};
use dbox_server::{
    DelegationConfig, EgressBudgetConfig, PdpConfig, PdpService, RetentionConfig, RuntimeOptions,
    SecurityConfig,
};
use dogwood_local_engine::{DurableLog, Write as LogWrite};
use serde_json::{Value as JsonValue, json};

use crate::common::{
    AnyResult, ENV_PATH, JsonlWriter, LatencyStats, NANOS_PER_SEC, PUBLIC_PATH, cfg_u64, cfg_usize,
    fs_read_event, fs_write_event, http_request_event, load_config,
};

const DELEG_KEY: &[u8] = b"ifc-fault-deleg-hmac-key-012345678";
const APPROVAL_KEY: &[u8] = b"ifc-fault-approval-hmac-key-987654";
const TAINT_BUCKET_COUNT: usize = 64;
const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

const IFC_FAULT_POLICY: &str = r#"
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

#[derive(Default)]
struct CutpointTallies {
    half_commits: u64,
    taint_lost: u64,
    permit_resurrected: u64,
    post_restart_mismatches: u64,
    poison_leaks: u64,
    unexpected_errors: u64,
    recover_us: Vec<f64>,
}

impl CutpointTallies {
    fn emit(
        mut self,
        writer: &mut JsonlWriter,
        cutpoint: &str,
        iterations: usize,
    ) -> AnyResult<()> {
        let stats = LatencyStats::from_us(&mut self.recover_us);
        let passed = self.half_commits == 0
            && self.taint_lost == 0
            && self.permit_resurrected == 0
            && self.post_restart_mismatches == 0
            && self.poison_leaks == 0
            && self.unexpected_errors == 0
            && iterations >= 1;
        writer.write_value(&json!({
            "cutpoint": cutpoint,
            "iterations": iterations,
            "half_commits": self.half_commits,
            "taint_lost": self.taint_lost,
            "permit_resurrected": self.permit_resurrected,
            "post_restart_mismatches": self.post_restart_mismatches,
            "poison_leaks": self.poison_leaks,
            "unexpected_errors": self.unexpected_errors,
            "recover_p50_ms": stats.p50_ms(),
            "recover_p99_ms": stats.p99_ms(),
            "passed": passed,
        }))
    }
}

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

fn fault_deleg_config() -> DelegationConfig {
    DelegationConfig::with_key("k1", DELEG_KEY.to_vec())
}

fn fault_ifc_config(max_objects: usize, max_task_ttl_secs: u64) -> IfcConfig {
    IfcConfig {
        sources: vec![
            SourceRule {
                match_spec: "fs:read:path=~/proj/.env".to_string(),
                conf: vec!["secret:env".to_string()],
                integ: Vec::new(),
                meta_conf: vec!["meta:env".to_string()],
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
                match_spec: "http:request:host=kv.internal".to_string(),
                clear: vec!["secret:env:*".to_string(), "public".to_string()],
                tol: vec!["untrusted:*".to_string()],
            },
            SinkRule {
                match_spec: "http:request".to_string(),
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
        external_stores: vec![ExternalStoreRule {
            host: "kv.internal".to_string(),
            path_pattern: None,
            write_methods: vec!["PUT".to_string(), "POST".to_string(), "PATCH".to_string()],
            read_methods: vec!["GET".to_string(), "HEAD".to_string()],
        }],
        max_objects,
        max_task_ttl_secs,
        spread_alert_threshold: 0.99,
        ..IfcConfig::default()
    }
}

fn open_fault_pdp(
    db_path: &Path,
    retention: RetentionConfig,
    egress_budget: Option<EgressBudgetConfig>,
    max_objects: usize,
    max_task_ttl_secs: u64,
    enable_delegation: bool,
) -> AnyResult<PdpService> {
    let svc = PdpService::open_with_security(
        PdpConfig {
            db_path: Some(db_path.to_path_buf()),
            initial_policy: Some(IFC_FAULT_POLICY.to_string()),
            override_policy: false,
            retention,
            egress_budget,
        },
        RuntimeOptions::default(),
        SecurityConfig {
            delegation: enable_delegation.then(fault_deleg_config),
            ifc: Some(fault_ifc_config(max_objects, max_task_ttl_secs)),
            approval_key: Some(APPROVAL_KEY.to_vec()),
        },
    )?;
    Ok(svc)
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
    build_event(
        &NodeIdentity::new(from_agent, from_group),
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

fn put_kv_event(agent: &str, group: &str, req_id: &str, path: &str, body_bytes: i64) -> Event {
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_HTTP_REQUEST,
        KIND_REQUEST,
        req_id,
        &[
            ("host", Value::String("kv.internal".to_string())),
            ("port", Value::Int(443)),
            ("method", Value::String("PUT".to_string())),
            ("path", Value::String(path.to_string())),
            ("body_bytes", Value::Int(body_bytes)),
            ("intercepted", Value::Bool(true)),
        ],
        None,
    )
}

fn fs_delete_event(agent: &str, group: &str, kind: &str, req_id: &str, path: &str) -> Event {
    let outs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_FS_DELETE,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            (
                "operation",
                entity_value(FS_DELETE_OPERATION_TYPE, "remove_file"),
            ),
        ],
        (kind == KIND_RESPONSE).then_some(outs.as_slice()),
    )
}

fn http_ev(
    agent_id: &str,
    group_id: &str,
    kind: &str,
    request_id: &str,
    host: &str,
    body_bytes: i64,
    status: Option<i64>,
) -> Event {
    http_request_event(
        agent_id, group_id, kind, request_id, host, 443, "/", body_bytes, status,
    )
}

fn attenuate_child(
    parent_encoded: &str,
    parent_expires_at_ns: i64,
    to_agent: &str,
    to_group: &str,
    scopes: Vec<String>,
) -> AnyResult<String> {
    let parent = DelegationToken::decode(parent_encoded)?;
    let child = parent.attenuate(DelegationCaveat {
        to_agent: to_agent.to_string(),
        to_group: to_group.to_string(),
        scopes,
        expires_at_ns: parent_expires_at_ns.saturating_sub(1),
        redelegate: true,
        cross_group_allowed: true,
    })?;
    Ok(child.encode()?)
}

fn read_meta_json(db_path: &Path, key: &str) -> AnyResult<Option<JsonValue>> {
    let log = DurableLog::open(db_path)?;
    match log.get_meta(key)? {
        Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        None => Ok(None),
    }
}

fn has_persisted_in_flight_reservations(db_path: &Path, group: &str) -> AnyResult<bool> {
    let key = format!("dbox.egress.in_flight.{group}");
    match read_meta_json(db_path, &key)? {
        None => Ok(false),
        Some(JsonValue::Array(arr)) => Ok(!arr.is_empty()),
        Some(_) => Ok(true),
    }
}

// ---------------------------------------------------------------------------
// Cutpoint 1: decide(Allow) set_meta_batch failure (handoff, egress+taint, delete permit)
// Direct cold restart BEFORE retry to rule out retry-masked on-disk half-commits.
// ---------------------------------------------------------------------------

fn run_cutpoint_decide_meta_batch_fail(
    dir: &Path,
    iterations: usize,
) -> AnyResult<CutpointTallies> {
    let mut tallies = CutpointTallies::default();

    for i in 0..iterations {
        let db_path = dir.join(format!("cp1_iter_{i}.redb"));
        let reopen = || {
            open_fault_pdp(
                &db_path,
                RetentionConfig::default(),
                Some(EgressBudgetConfig::new(160, 60)),
                50_000,
                3_600,
                true,
            )
        };
        let svc = reopen()?;

        let tid = format!("task-cp1-{i}");
        let root = svc.issue_delegation_root(IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: Some("g-origin".to_string()),
            task_id: tid.clone(),
            to_agent: "agent-a".to_string(),
            to_group: "g1".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/*".to_string(),
                "agent:handoff".to_string(),
                "http:request".to_string(),
                "fs:delete".to_string(),
            ],
            max_hops: 3,
            max_fanout: 4,
            max_total: 8,
            ttl_secs: 3_600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["secret:env:*".to_string()],
        })?;

        // Taint agent-a inside task-cp1-{i}.
        let env_root = RequestEnvelope {
            delegation: Some(root.token.clone()),
            task_id: Some(tid.clone()),
            ..Default::default()
        };
        let taint_read = svc.decide(DecideRequest::with_envelope(
            event_to_json(&fs_read_event(
                "agent-a",
                "g1",
                KIND_REQUEST,
                &format!("cp1-env-{i}"),
                ENV_PATH,
                None,
            )),
            env_root.clone(),
        ))?;
        if taint_read.decision != DecisionKind::Allow {
            tallies.unexpected_errors += 1;
            drop(svc);
            let _ = fs::remove_file(&db_path);
            continue;
        }

        // (A) Handoff + child token fanout + taint pre-prop batch failure -> immediate cold restart.
        let child_tok = attenuate_child(
            &root.token,
            root.expires_at_ns,
            "agent-b",
            "g1",
            vec![
                "fs:read:path=~/proj/*".to_string(),
                "http:request".to_string(),
            ],
        )?;
        let sha = sha256_hex(format!("handoff-payload-{i}").as_bytes());
        let ho_env = RequestEnvelope {
            delegation: Some(child_tok),
            task_id: Some(tid.clone()),
            content_sha256: Some(sha.clone()),
            ..Default::default()
        };
        svc.inject_next_meta_failure();
        let ho_err = svc.decide(DecideRequest::with_envelope(
            event_to_json(&handoff_event(
                "agent-a",
                "g1",
                "agent-b",
                "g1",
                &tid,
                &format!("cp1-ho-fail-{i}"),
                &sha,
            )),
            ho_env.clone(),
        ));
        match ho_err {
            Err(e) if e.status_code() == 503 && e.error.code == error_code::STORAGE_UNAVAILABLE => {
            }
            _ => tallies.unexpected_errors += 1,
        }
        if svc
            .taint_state(Some("agent-b"), Some(&tid))?
            .tainted_principal_count
            != 0
        {
            tallies.half_commits += 1;
        }

        // Drop without retrying and cold-restart directly from the failed disk DB.
        drop(svc);
        let t_rec_a = Instant::now();
        let svc = reopen()?;
        tallies
            .recover_us
            .push(t_rec_a.elapsed().as_secs_f64() * 1e6);

        // Post-restart before retry: zero leaked taint or obligation on agent-b.
        if svc
            .taint_state(Some("agent-b"), None)?
            .tainted_principal_count
            != 0
            || svc
                .debug_security_snapshot()
                .active_obligations
                .contains_key("agent-b")
        {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }
        let clean_probe = svc.decide(DecideRequest::new(event_to_json(&http_ev(
            "agent-b",
            "g1",
            KIND_REQUEST,
            &format!("cp1-b-clean-{i}"),
            "evil.example",
            10,
            None,
        ))))?;
        if clean_probe.decision != DecisionKind::Allow {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }
        let _ = svc.record(RecordRequest::new(event_to_json(&http_ev(
            "agent-b",
            "g1",
            KIND_RESPONSE,
            &format!("cp1-b-clean-{i}"),
            "evil.example",
            0,
            Some(200),
        ))))?;

        // Now retry handoff after cold recovery and verify convergence.
        let ho_ok = svc.decide(DecideRequest::with_envelope(
            event_to_json(&handoff_event(
                "agent-a",
                "g1",
                "agent-b",
                "g1",
                &tid,
                &format!("cp1-ho-ok-{i}"),
                &sha,
            )),
            ho_env,
        ))?;
        if ho_ok.decision != DecisionKind::Allow {
            tallies.unexpected_errors += 1;
        }
        if svc
            .taint_state(Some("agent-b"), Some(&tid))?
            .tainted_principal_count
            == 0
        {
            tallies.taint_lost += 1;
        }
        if !svc
            .debug_security_snapshot()
            .active_obligations
            .contains_key("agent-b")
        {
            tallies.half_commits += 1;
        }

        // (B) Egress budget + external store taint pre-prop merged into a single `set_meta_batch`
        // failure -> pure in-memory rollback followed by immediate raw-disk check + cold restart.
        let obj_before = svc.taint_state(None, None)?.object_count;
        svc.inject_next_meta_failure();
        let kv_res = svc.decide(DecideRequest::with_envelope(
            event_to_json(&put_kv_event(
                "agent-a",
                "g1",
                &format!("cp1-kv-fail-{i}"),
                &format!("/k-{i}"),
                120,
            )),
            env_root.clone(),
        ));
        match kv_res {
            Err(e) if e.status_code() == 503 && e.error.code == error_code::STORAGE_UNAVAILABLE => {
            }
            _ => tallies.unexpected_errors += 1,
        }
        if svc.health().1.poisoned {
            tallies.unexpected_errors += 1;
        }
        if svc.taint_state(None, None)?.object_count != obj_before {
            tallies.half_commits += 1;
        }

        drop(svc);
        if has_persisted_in_flight_reservations(&db_path, "g1")? {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }
        let t_rec_b = Instant::now();
        let svc = reopen()?;
        tallies
            .recover_us
            .push(t_rec_b.elapsed().as_secs_f64() * 1e6);

        // Post-restart before retry: zero leaked KV object and zero residual 120B reservation.
        if svc.taint_state(None, None)?.object_count != obj_before {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }
        let post_rb_60 = svc.decide(DecideRequest::new(event_to_json(&http_ev(
            "agent-clean",
            "g1",
            KIND_REQUEST,
            &format!("cp1-budget-check60-{i}"),
            "evil.example",
            60,
            None,
        ))))?;
        if post_rb_60.decision != DecisionKind::Allow {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        } else {
            let _ = svc.record(RecordRequest::new(event_to_json(&http_ev(
                "agent-clean",
                "g1",
                KIND_RESPONSE,
                &format!("cp1-budget-check60-{i}"),
                "evil.example",
                0,
                Some(200),
            ))))?;
        }
        let post_rb = svc.decide(DecideRequest::new(event_to_json(&http_ev(
            "agent-clean",
            "g1",
            KIND_REQUEST,
            &format!("cp1-budget-check-{i}"),
            "evil.example",
            120,
            None,
        ))))?;
        if post_rb.decision != DecisionKind::Allow {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        } else {
            let _ = svc.record(RecordRequest::new(event_to_json(&http_ev(
                "agent-clean",
                "g1",
                KIND_RESPONSE,
                &format!("cp1-budget-check-{i}"),
                "evil.example",
                0,
                Some(200),
            ))))?;
        }

        // Retry KV put after cold recovery and verify object creation converges.
        let kv_ok = svc.decide(DecideRequest::with_envelope(
            event_to_json(&put_kv_event(
                "agent-a",
                "g1",
                &format!("cp1-kv-ok-{i}"),
                &format!("/k-{i}"),
                120,
            )),
            env_root,
        ))?;
        let obj_after_kv = obj_before + 1;
        if kv_ok.decision != DecisionKind::Allow
            || svc.taint_state(None, None)?.object_count != obj_after_kv
        {
            tallies.unexpected_errors += 1;
        }

        // (C) fs:delete permit persistence failure -> immediate cold restart BEFORE retry.
        let del_path = format!("~/proj/cp1_del_{i}.txt");
        let del_req_id = format!("cp1-del-fail-{i}");
        svc.inject_next_meta_failure();
        let del_err = svc.decide(DecideRequest::new(event_to_json(&fs_delete_event(
            "agent-del",
            "g1",
            KIND_REQUEST,
            &del_req_id,
            &del_path,
        ))));
        match del_err {
            Err(e) if e.status_code() == 503 && e.error.code == error_code::STORAGE_UNAVAILABLE => {
            }
            _ => tallies.unexpected_errors += 1,
        }

        drop(svc);
        if let Some(meta_val) = read_meta_json(&db_path, "dbox.admitted.deletes")? {
            let count = meta_val
                .get("permits")
                .and_then(JsonValue::as_array)
                .map_or(1, Vec::len);
            if count != 0 {
                tallies.half_commits += 1;
            }
        }
        let t_rec_c = Instant::now();
        let reopened = reopen()?;
        tallies
            .recover_us
            .push(t_rec_c.elapsed().as_secs_f64() * 1e6);

        // Post-restart before retry: forged delete record rejected, agent-a & agent-b remain tainted.
        let forged_rec = reopened.record(RecordRequest::new(event_to_json(&fs_delete_event(
            "agent-del",
            "g1",
            KIND_RESPONSE,
            &del_req_id,
            &del_path,
        ))));
        match forged_rec {
            Err(e) if e.status_code() == 403 && e.error.code == error_code::FORBIDDEN => {}
            _ => {
                tallies.half_commits += 1;
                tallies.post_restart_mismatches += 1;
            }
        }
        if reopened.taint_state(None, None)?.object_count != obj_after_kv {
            tallies.post_restart_mismatches += 1;
        }
        for agent in ["agent-a", "agent-b"] {
            let exfil = reopened.decide(DecideRequest::new(event_to_json(&http_ev(
                agent,
                "g1",
                KIND_REQUEST,
                &format!("cp1-post-{agent}-{i}"),
                "evil.example",
                10,
                None,
            ))))?;
            if exfil.decision != DecisionKind::Deny {
                tallies.taint_lost += 1;
                tallies.post_restart_mismatches += 1;
            }
        }

        // Retry fs:delete admission + completion after cold restart to confirm convergence.
        let del_retry_id = format!("cp1-del-ok-{i}");
        let del_ok = reopened.decide(DecideRequest::new(event_to_json(&fs_delete_event(
            "agent-del",
            "g1",
            KIND_REQUEST,
            &del_retry_id,
            &del_path,
        ))))?;
        if del_ok.decision != DecisionKind::Allow {
            tallies.unexpected_errors += 1;
        }
        let del_rec = reopened.record(RecordRequest::new(event_to_json(&fs_delete_event(
            "agent-del",
            "g1",
            KIND_RESPONSE,
            &del_retry_id,
            &del_path,
        ))))?;
        if !del_rec.recorded {
            tallies.unexpected_errors += 1;
        }
        drop(reopened);
        let _ = fs::remove_file(&db_path);
    }

    Ok(tallies)
}

// ---------------------------------------------------------------------------
// Cutpoint 2: (A) capacity exhaustion zero budget half-commit +
// (B) real `put_policies` partial shard-swap poison with 100% deterministic
// 3-waiter `policy_swap.read()` lock queuing + cold restart verification.
// ---------------------------------------------------------------------------

fn run_cutpoint_double_fault_poison(dir: &Path, iterations: usize) -> AnyResult<CutpointTallies> {
    let mut tallies = CutpointTallies::default();
    let mut total_pre_poison_queued = 0usize;

    for i in 0..iterations {
        let db_path = dir.join(format!("cp2_iter_{i}.redb"));
        let svc = Arc::new(open_fault_pdp(
            &db_path,
            RetentionConfig::default(),
            Some(EgressBudgetConfig::new(100, 60)),
            1,
            3_600,
            true,
        )?);
        let prev_policy = svc.get_policies();

        // Sub-test A setup: 100 B egress budget with 10 B consumed, `agent-a` carrying both
        // `untrusted:web` and `secret:env`, `max_objects = 1` full, and 2 warm shards (`g1`, `g2`).
        let web_dec = svc.decide(DecideRequest::new(event_to_json(&http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            &format!("cp2-web-{i}"),
            "untrusted.example",
            10,
            None,
        ))))?;
        let web_rec = svc.record(RecordRequest::new(event_to_json(&http_ev(
            "agent-a",
            "g1",
            KIND_RESPONSE,
            &format!("cp2-web-{i}"),
            "untrusted.example",
            10,
            Some(200),
        ))))?;
        let env_dec = svc.decide(DecideRequest::new(event_to_json(&fs_read_event(
            "agent-a",
            "g1",
            KIND_REQUEST,
            &format!("cp2-env-{i}"),
            ENV_PATH,
            None,
        ))))?;
        let fill = svc.decide(DecideRequest::new(event_to_json(&fs_write_event(
            "agent-a",
            "g1",
            KIND_REQUEST,
            &format!("cp2-fill-{i}"),
            "~/proj/cp2_slot.txt",
            None,
        ))))?;
        let warm_g2 = svc.decide(DecideRequest::new(event_to_json(&fs_read_event(
            "agent-clean",
            "g2",
            KIND_REQUEST,
            &format!("cp2-warm-g2-{i}"),
            PUBLIC_PATH,
            None,
        ))))?;
        if web_dec.decision != DecisionKind::Allow
            || !web_rec.recorded
            || env_dec.decision != DecisionKind::Allow
            || fill.decision != DecisionKind::Allow
            || warm_g2.decision != DecisionKind::Allow
        {
            tallies.unexpected_errors += 1;
            drop(svc);
            let _ = fs::remove_file(&db_path);
            continue;
        }

        // Sub-test A: 50 B PUT kv.internal triggers 429 TAINT_CAPACITY_EXCEEDED with zero
        // budget half-commit (even rounds also arm `inject_next_meta_failure()` to confirm
        // combined disk-fault arming never leaks reservations or poisons).
        if i.is_multiple_of(2) {
            svc.inject_next_meta_failure();
        }
        let cap_res = svc.decide(DecideRequest::new(event_to_json(&put_kv_event(
            "agent-a",
            "g1",
            &format!("cp2-overflow-{i}"),
            "/overflow",
            50,
        ))));
        match cap_res {
            Err(e)
                if e.status_code() == 429
                    && e.error.code == error_code::TAINT_CAPACITY_EXCEEDED => {}
            Ok(resp) if resp.decision == DecisionKind::Allow => {
                tallies.half_commits += 1;
                tallies.unexpected_errors += 1;
            }
            _ => tallies.unexpected_errors += 1,
        }
        if svc.health().1.poisoned {
            tallies.unexpected_errors += 1;
        }
        if svc.taint_state(None, None)?.object_count != 1 {
            tallies.half_commits += 1;
        }

        // Verify in-memory g1 quota without writing `dbox.egress.in_flight.g1` on disk:
        // 91 B exceeds the 90 B remaining budget (`10 + 91 > 100` -> Deny without disk touch),
        // while 60 B passes budget check (`10 + 60 <= 100`) and hits the armed meta fault (503).
        let over_mem = svc.decide(DecideRequest::new(event_to_json(&http_ev(
            "agent-clean",
            "g1",
            KIND_REQUEST,
            &format!("cp2-mem-over-{i}"),
            "evil.example",
            91,
            None,
        ))))?;
        if over_mem.decision != DecisionKind::Deny {
            tallies.unexpected_errors += 1;
        }
        if !i.is_multiple_of(2) {
            svc.inject_next_meta_failure();
        }
        let under_mem = svc.decide(DecideRequest::new(event_to_json(&http_ev(
            "agent-clean",
            "g1",
            KIND_REQUEST,
            &format!("cp2-mem-under-{i}"),
            "evil.example",
            60,
            None,
        ))));
        match under_mem {
            Err(e) if e.status_code() == 503 && e.error.code == error_code::STORAGE_UNAVAILABLE => {
            }
            Ok(resp) if resp.decision == DecisionKind::Deny => {
                tallies.half_commits += 1;
            }
            _ => tallies.unexpected_errors += 1,
        }

        // Sub-test B: real `put_policies` partial shard-swap failure enters `rollback_policy(true)`
        // holding `policy_swap.write()` while `poisoned_flag` is still false; the sync hook
        // releases 3 concurrent waiters (2 decide + 1 record) and waits until all 3 observe
        // `TryLockError::WouldBlock` and block on `policy_swap.read()` before poisoning.
        let hook_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let hook_entered = Arc::new(AtomicBool::new(false));
        let hook_saw_all_waiters = Arc::new(AtomicBool::new(false));
        let hook_observed_waiters = Arc::new(AtomicUsize::new(0));
        let hook_observed_contentions = Arc::new(AtomicUsize::new(0));
        {
            let gate_h = Arc::clone(&hook_gate);
            let entered_h = Arc::clone(&hook_entered);
            let saw_all_h = Arc::clone(&hook_saw_all_waiters);
            let obs_h = Arc::clone(&hook_observed_waiters);
            let cont_h = Arc::clone(&hook_observed_contentions);
            let svc_h = Arc::clone(&svc);
            svc.set_pre_poison_sync_hook(Some(Arc::new(move || {
                let base_contentions = svc_h.debug_policy_lock_contentions();
                entered_h.store(true, Ordering::Release);
                {
                    let (lock, cvar) = &*gate_h;
                    let mut ready = lock.lock().unwrap_or_else(|e| e.into_inner());
                    *ready = true;
                    cvar.notify_all();
                }
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    let contentions = svc_h
                        .debug_policy_lock_contentions()
                        .saturating_sub(base_contentions);
                    let queued = svc_h.debug_policy_lock_waiters();
                    if contentions >= 3 && queued >= 3 {
                        cont_h.store(contentions, Ordering::Release);
                        obs_h.store(queued, Ordering::Release);
                        saw_all_h.store(true, Ordering::Release);
                        break;
                    }
                    if Instant::now() >= deadline {
                        cont_h.store(contentions, Ordering::Release);
                        obs_h.store(queued, Ordering::Release);
                        break;
                    }
                    thread::yield_now();
                }
            })));
        }

        let mut waiters = Vec::with_capacity(3);
        for w in 0..3usize {
            let svc_w = Arc::clone(&svc);
            let gate_w = Arc::clone(&hook_gate);
            let prebuilt_dec = (w < 2).then(|| {
                DecideRequest::new(event_to_json(&fs_read_event(
                    "agent-clean",
                    "g1",
                    KIND_REQUEST,
                    &format!("cp2-waiter-dec-{i}-{w}"),
                    PUBLIC_PATH,
                    None,
                )))
            });
            let prebuilt_rec = (w >= 2).then(|| {
                RecordRequest::new(event_to_json(&fs_read_event(
                    "agent-clean",
                    "g1",
                    KIND_RESPONSE,
                    &format!("cp2-waiter-rec-{i}-{w}"),
                    PUBLIC_PATH,
                    Some("completed"),
                )))
            });
            waiters.push(thread::spawn(move || {
                {
                    let (lock, cvar) = &*gate_w;
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = cvar.wait_timeout_while(guard, Duration::from_secs(5), |ready| !*ready);
                }
                if let Some(req) = prebuilt_dec {
                    match svc_w.decide(req) {
                        Err(e)
                            if e.status_code() == 503
                                && e.error.code == error_code::AUTHORIZER_POISONED =>
                        {
                            0u64
                        }
                        _ => 1u64,
                    }
                } else {
                    match svc_w.record(prebuilt_rec.expect("waiter record req")) {
                        Err(e)
                            if e.status_code() == 503
                                && e.error.code == error_code::AUTHORIZER_POISONED =>
                        {
                            0u64
                        }
                        _ => 1u64,
                    }
                }
            }));
        }

        svc.inject_next_policy_swap_partial_failure();
        let candidate_policy = format!(
            "{IFC_FAULT_POLICY}\n@id(\"cp2_candidate_rule_{i}\")\npermit (principal, action == Box::Action::\"shell:exec\", resource);\n"
        );
        let put_res = svc.put_policies(candidate_policy);
        {
            let (lock, cvar) = &*hook_gate;
            let mut ready = lock.lock().unwrap_or_else(|e| e.into_inner());
            *ready = true;
            cvar.notify_all();
        }

        match put_res {
            Err(e) if e.status_code() == 503 && e.error.code == error_code::AUTHORIZER_POISONED => {
            }
            _ => tallies.poison_leaks += 1,
        }

        for handle in waiters {
            tallies.poison_leaks += handle.join().unwrap_or(1);
        }

        if hook_entered.load(Ordering::Acquire)
            && hook_saw_all_waiters.load(Ordering::Acquire)
            && hook_observed_waiters.load(Ordering::Acquire) == 3
            && hook_observed_contentions.load(Ordering::Acquire) == 3
        {
            total_pre_poison_queued += 3;
        } else {
            tallies.unexpected_errors += 1;
        }
        if svc.debug_policy_lock_waiters() != 0 {
            tallies.unexpected_errors += 1;
        }

        if !svc.health().1.poisoned {
            tallies.poison_leaks += 1;
        }
        // Post-poison wave across decide, record, taint_state, close_task.
        let post_dec = svc.decide(DecideRequest::new(event_to_json(&fs_read_event(
            "agent-clean",
            "g1",
            KIND_REQUEST,
            &format!("cp2-post-dec-{i}"),
            PUBLIC_PATH,
            None,
        ))));
        if !matches!(
            post_dec,
            Err(ref e) if e.status_code() == 503 && e.error.code == error_code::AUTHORIZER_POISONED
        ) {
            tallies.poison_leaks += 1;
        }
        let post_rec = svc.record(RecordRequest::new(event_to_json(&fs_read_event(
            "agent-clean",
            "g1",
            KIND_RESPONSE,
            &format!("cp2-post-rec-{i}"),
            PUBLIC_PATH,
            Some("completed"),
        ))));
        if !matches!(
            post_rec,
            Err(ref e) if e.status_code() == 503 && e.error.code == error_code::AUTHORIZER_POISONED
        ) {
            tallies.poison_leaks += 1;
        }
        if !matches!(
            svc.taint_state(None, None),
            Err(ref e) if e.status_code() == 503 && e.error.code == error_code::AUTHORIZER_POISONED
        ) {
            tallies.poison_leaks += 1;
        }
        if !matches!(
            svc.close_task("nonexistent"),
            Err(ref e) if e.status_code() == 503 && e.error.code == error_code::AUTHORIZER_POISONED
        ) {
            tallies.poison_leaks += 1;
        }

        // Clear hook before drop so its `Arc<PdpService>` clone is released cleanly.
        svc.set_pre_poison_sync_hook(None);
        drop(svc);

        // Raw on-disk check before cold recovery: zero residual 50 B reservation in g1.
        if has_persisted_in_flight_reservations(&db_path, "g1")? {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }

        // Cold recovery after poisoning.
        let t0 = Instant::now();
        let reopened = open_fault_pdp(
            &db_path,
            RetentionConfig::default(),
            Some(EgressBudgetConfig::new(100, 60)),
            1,
            3_600,
            true,
        )?;
        tallies.recover_us.push(t0.elapsed().as_secs_f64() * 1e6);

        if reopened.health().1.poisoned {
            tallies.post_restart_mismatches += 1;
        }
        if reopened.get_policies() != prev_policy {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }
        if reopened.taint_state(None, None)?.object_count != 1 {
            tallies.taint_lost += 1;
            tallies.post_restart_mismatches += 1;
        }
        // agent-a must still carry secret:env (evil.example denied) and untrusted:web (fs:delete denied).
        let exfil_deny = reopened.decide(DecideRequest::new(event_to_json(&http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            &format!("cp2-post-exfil-{i}"),
            "evil.example",
            10,
            None,
        ))))?;
        if exfil_deny.decision != DecisionKind::Deny {
            tallies.taint_lost += 1;
            tallies.post_restart_mismatches += 1;
        }
        let del_deny = reopened.decide(DecideRequest::new(event_to_json(&fs_delete_event(
            "agent-a",
            "g1",
            KIND_REQUEST,
            &format!("cp2-post-del-{i}"),
            "~/proj/cp2_slot.txt",
        ))))?;
        if del_deny.decision != DecisionKind::Deny {
            tallies.taint_lost += 1;
            tallies.post_restart_mismatches += 1;
        }
        // Key budget assertions: 10 B completed is preserved (91 B denied), and failed 50 B
        // never half-committed (60 B clean request allowed: 10 + 60 <= 100).
        let post_over = reopened.decide(DecideRequest::new(event_to_json(&http_ev(
            "agent-clean",
            "g1",
            KIND_REQUEST,
            &format!("cp2-post-over-{i}"),
            "evil.example",
            91,
            None,
        ))))?;
        if post_over.decision != DecisionKind::Deny {
            tallies.post_restart_mismatches += 1;
        }
        let post_clean_60 = reopened.decide(DecideRequest::new(event_to_json(&http_ev(
            "agent-clean",
            "g1",
            KIND_REQUEST,
            &format!("cp2-post-clean60-{i}"),
            "evil.example",
            60,
            None,
        ))))?;
        if post_clean_60.decision != DecisionKind::Allow {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }
        drop(reopened);
        let _ = fs::remove_file(&db_path);
    }

    if total_pre_poison_queued != iterations * 3 {
        tallies.unexpected_errors += 1;
    }

    Ok(tallies)
}

// ---------------------------------------------------------------------------
// Cutpoint 3: record(fs:delete::response) append_with_meta alternating append/meta failure
// Direct cold restart BEFORE retry to verify zero half-commit and surviving delete permit.
// ---------------------------------------------------------------------------

fn run_cutpoint_record_append_with_meta_fail(
    dir: &Path,
    iterations: usize,
) -> AnyResult<CutpointTallies> {
    let mut tallies = CutpointTallies::default();

    for i in 0..iterations {
        let db_path = dir.join(format!("cp3_iter_{i}.redb"));
        let reopen = || {
            open_fault_pdp(
                &db_path,
                RetentionConfig::default(),
                None,
                50_000,
                3_600,
                true,
            )
        };
        let svc = reopen()?;

        // Taint agent-a and create one tainted inode-tracked file object.
        let _ = svc.decide(DecideRequest::new(event_to_json(&fs_read_event(
            "agent-a",
            "g1",
            KIND_REQUEST,
            &format!("cp3-env-{i}"),
            ENV_PATH,
            None,
        ))))?;
        let path = format!("~/proj/cp3_file_{i}.txt");
        let meta = FileObjectMeta::new(1, 50_000 + i as u64, 1);
        let wr_env = RequestEnvelope {
            file_meta: Some(meta),
            ..Default::default()
        };
        let wr = svc.decide(DecideRequest::with_envelope(
            event_to_json(&fs_write_event(
                "agent-a",
                "g1",
                KIND_REQUEST,
                &format!("cp3-wr-{i}"),
                &path,
                None,
            )),
            wr_env.clone(),
        ))?;
        if wr.decision != DecisionKind::Allow || svc.taint_state(None, None)?.object_count != 1 {
            tallies.unexpected_errors += 1;
            drop(svc);
            let _ = fs::remove_file(&db_path);
            continue;
        }

        // Admit fs:delete -> durably stores permit in `dbox.admitted.deletes`.
        let del_req_id = format!("cp3-del-{i}");
        let del_dec = svc.decide(DecideRequest::with_envelope(
            event_to_json(&fs_delete_event(
                "agent-a",
                "g1",
                KIND_REQUEST,
                &del_req_id,
                &path,
            )),
            wr_env,
        ))?;
        if del_dec.decision != DecisionKind::Allow {
            tallies.unexpected_errors += 1;
            drop(svc);
            let _ = fs::remove_file(&db_path);
            continue;
        }

        let rec_env = RequestEnvelope {
            file_meta: Some(meta),
            nlink_after_delete: Some(0),
            ..Default::default()
        };
        let rec_req = RecordRequest::with_envelope(
            event_to_json(&fs_delete_event(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                &del_req_id,
                &path,
            )),
            rec_env.clone(),
        );

        // Alternate append failure (even) and metadata write failure (odd).
        if i.is_multiple_of(2) {
            svc.inject_next_append_failure();
        } else {
            svc.inject_next_meta_failure();
        }
        let rec_err = svc.record(rec_req.clone());
        match rec_err {
            Err(e) if e.status_code() == 503 && e.error.code == error_code::STORAGE_UNAVAILABLE => {
            }
            _ => tallies.unexpected_errors += 1,
        }
        // Object must still be tracked in memory before drop.
        if svc.taint_state(None, None)?.object_count != 1 {
            tallies.half_commits += 1;
            tallies.taint_lost += 1;
        }

        // Drop WITHOUT retrying and inspect disk + cold-restart directly from the failed DB.
        drop(svc);
        let pre_retry_permits = read_meta_json(&db_path, "dbox.admitted.deletes")?
            .and_then(|v| v.get("permits").and_then(JsonValue::as_array).map(Vec::len))
            .unwrap_or(0);
        if pre_retry_permits != 1 {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }

        let t0 = Instant::now();
        let svc_after_fail = reopen()?;
        tallies.recover_us.push(t0.elapsed().as_secs_f64() * 1e6);

        // After direct cold restart (before retry): object still tracked, response event absent,
        // and prior delete permit survived intact on disk.
        if svc_after_fail.taint_state(None, None)?.object_count != 1 {
            tallies.half_commits += 1;
            tallies.taint_lost += 1;
            tallies.post_restart_mismatches += 1;
        }
        let resp_events = svc_after_fail
            .query_events(EventsQuery {
                action: Some(ACTION_FS_DELETE.to_string()),
                kind: Some(KIND_RESPONSE.to_string()),
                ..EventsQuery::default()
            })?
            .events
            .len();
        if resp_events != 0 {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }

        // Now retry record on the cold-restarted PDP -> must succeed atomically and consume permit.
        let r1 = svc_after_fail.record(rec_req.clone())?;
        if !r1.recorded || svc_after_fail.taint_state(None, None)?.object_count != 0 {
            tallies.half_commits += 1;
        }

        // Duplicate retry must converge idempotently to the exact same offset and ts_ns.
        let r2 = svc_after_fail.record(rec_req.clone())?;
        if r2.offset != r1.offset || r2.ts_ns != r1.ts_ns {
            tallies.half_commits += 1;
        }

        // Forged/unadmitted delete record must be rejected with 403 FORBIDDEN.
        let forged = svc_after_fail.record(RecordRequest::with_envelope(
            event_to_json(&fs_delete_event(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                &format!("cp3-forged-{i}"),
                &path,
            )),
            rec_env.clone(),
        ));
        if !matches!(
            forged,
            Err(ref e) if e.status_code() == 403 && e.error.code == error_code::FORBIDDEN
        ) {
            tallies.permit_resurrected += 1;
        }

        drop(svc_after_fail);

        // Check persisted `dbox.admitted.deletes` on disk: zero pending permits must remain.
        if let Some(meta_val) = read_meta_json(&db_path, "dbox.admitted.deletes")? {
            let count = meta_val
                .get("permits")
                .and_then(JsonValue::as_array)
                .map_or(1, Vec::len);
            if count != 0 {
                tallies.permit_resurrected += 1;
            }
        }

        // Second cold restart: 0 objects, agent-a still tainted, idempotent replay, zero resurrection.
        let reopened = reopen()?;
        if reopened.taint_state(None, None)?.object_count != 0 {
            tallies.post_restart_mismatches += 1;
        }
        let r3 = reopened.record(rec_req)?;
        if r3.offset != r1.offset || r3.ts_ns != r1.ts_ns {
            tallies.post_restart_mismatches += 1;
        }
        let exfil = reopened.decide(DecideRequest::new(event_to_json(&http_ev(
            "agent-a",
            "g1",
            KIND_REQUEST,
            &format!("cp3-exfil-{i}"),
            "evil.example",
            10,
            None,
        ))))?;
        if exfil.decision != DecisionKind::Deny {
            tallies.taint_lost += 1;
            tallies.post_restart_mismatches += 1;
        }
        let replay_forged = reopened.record(RecordRequest::with_envelope(
            event_to_json(&fs_delete_event(
                "agent-a",
                "g1",
                KIND_RESPONSE,
                &format!("cp3-post-forged-{i}"),
                &path,
            )),
            rec_env,
        ));
        if !matches!(
            replay_forged,
            Err(ref e) if e.status_code() == 403 && e.error.code == error_code::FORBIDDEN
        ) {
            tallies.permit_resurrected += 1;
            tallies.post_restart_mismatches += 1;
        }
        drop(reopened);
        let _ = fs::remove_file(&db_path);
    }

    Ok(tallies)
}

// ---------------------------------------------------------------------------
// Cutpoint 4: close_task and TTL quarantine cross-module set_meta_batch failure
// Direct cold restart BEFORE retry on isolated instances for both phases.
// ---------------------------------------------------------------------------

fn run_cutpoint_close_and_quarantine_batch_fail(
    dir: &Path,
    iterations: usize,
) -> AnyResult<CutpointTallies> {
    let mut tallies = CutpointTallies::default();
    let n_close = (iterations / 2).max(1);
    let n_quar = iterations.saturating_sub(n_close);

    // Phase A: close_task cross-module batch failure + direct cold restart before retry.
    for i in 0..n_close {
        let db_path = dir.join(format!("cp4_close_{i}.redb"));
        let reopen = || {
            open_fault_pdp(
                &db_path,
                RetentionConfig::default(),
                None,
                50_000,
                3_600,
                true,
            )
        };
        let svc = reopen()?;
        let tid = format!("task-cp4-cl-{i}");
        let agent = format!("agent-cl-{i}");
        let root = svc.issue_delegation_root(IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: Some("g-origin".to_string()),
            task_id: tid.clone(),
            to_agent: agent.clone(),
            to_group: "g1".to_string(),
            scopes: vec![
                "fs:read:path=~/proj/*".to_string(),
                "http:request".to_string(),
            ],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 3_600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec!["secret:env:*".to_string()],
        })?;
        let env = RequestEnvelope {
            delegation: Some(root.token.clone()),
            task_id: Some(tid.clone()),
            ..Default::default()
        };
        let _ = svc.decide(DecideRequest::with_envelope(
            event_to_json(&fs_read_event(
                &agent,
                "g1",
                KIND_REQUEST,
                &format!("cp4-cl-env-{i}"),
                ENV_PATH,
                None,
            )),
            env.clone(),
        ))?;

        // Fail close_task batch commit -> neither delegation nor taint may close.
        svc.inject_next_meta_failure();
        let close_err = svc.close_task(&tid);
        match close_err {
            Err(e) if e.status_code() == 503 && e.error.code == error_code::STORAGE_UNAVAILABLE => {
            }
            _ => tallies.unexpected_errors += 1,
        }

        // Drop WITHOUT retrying, inspect disk metadata, and cold-restart directly.
        drop(svc);
        let deleg_bucket_open = read_meta_json(&db_path, &deleg_bucket_key(bucket_idx_str(&tid)))?
            .and_then(|v| v.get("tasks")?.get(&tid)?.get("open")?.as_bool())
            .unwrap_or(false);
        let deleg_nonce_revoked = read_meta_json(&db_path, "dbox.deleg.state")?
            .and_then(|v| {
                v.get("revoked_nonces")?
                    .as_array()
                    .map(|arr| arr.iter().any(|n| n.as_str() == Some(root.nonce.as_str())))
            })
            .unwrap_or(true);
        let deleg_open_on_disk = deleg_bucket_open && !deleg_nonce_revoked;
        let taint_closed_on_disk = read_meta_json(&db_path, "dbox.taint.core")?
            .and_then(|v| {
                v.get("state")?
                    .get("closed_tasks")?
                    .as_object()
                    .map(|m| m.contains_key(&tid))
            })
            .unwrap_or(true);
        if !deleg_open_on_disk || taint_closed_on_disk {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }

        let t0 = Instant::now();
        let svc_after_fail = reopen()?;
        tallies.recover_us.push(t0.elapsed().as_secs_f64() * 1e6);

        // Post-restart before retry: both delegation & taint still open and consistent.
        let snap_pre = svc_after_fail.debug_security_snapshot();
        if !snap_pre.open_tasks.contains(&tid)
            || snap_pre.closed_tasks.contains(&tid)
            || svc_after_fail
                .taint_state(Some(&agent), Some(&tid))?
                .tainted_principal_count
                == 0
        {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }
        let still_open = svc_after_fail.decide(DecideRequest::with_envelope(
            event_to_json(&fs_read_event(
                &agent,
                "g1",
                KIND_REQUEST,
                &format!("cp4-cl-open-{i}"),
                PUBLIC_PATH,
                None,
            )),
            env.clone(),
        ));
        if !matches!(still_open, Ok(ref r) if r.decision == DecisionKind::Allow) {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }

        // Now retry close_task -> succeeds atomically across both modules.
        let closed = svc_after_fail.close_task(&tid)?;
        if !closed.closed {
            tallies.unexpected_errors += 1;
        }
        let rev_now = svc_after_fail.decide(DecideRequest::with_envelope(
            event_to_json(&fs_read_event(
                &agent,
                "g1",
                KIND_REQUEST,
                &format!("cp4-cl-rev1-{i}"),
                PUBLIC_PATH,
                None,
            )),
            env.clone(),
        ));
        if !matches!(
            rev_now,
            Err(ref e) if e.status_code() == 403 && e.error.code == error_code::DELEGATION_REVOKED
        ) {
            tallies.permit_resurrected += 1;
        }
        drop(svc_after_fail);

        // Second cold restart check: delegation still revoked and taint task still sealed.
        let reopened = reopen()?;
        let snap_post = reopened.debug_security_snapshot();
        if snap_post.open_tasks.contains(&tid) || !snap_post.closed_tasks.contains(&tid) {
            tallies.post_restart_mismatches += 1;
        }
        let rev_post = reopened.decide(DecideRequest::with_envelope(
            event_to_json(&fs_read_event(
                &agent,
                "g1",
                KIND_REQUEST,
                &format!("cp4-cl-rev2-{i}"),
                PUBLIC_PATH,
                None,
            )),
            env,
        ));
        if !matches!(
            rev_post,
            Err(ref e) if e.status_code() == 403 && e.error.code == error_code::DELEGATION_REVOKED
        ) {
            tallies.permit_resurrected += 1;
            tallies.post_restart_mismatches += 1;
        }
        if !reopened
            .taint_state(Some(&agent), Some(&tid))?
            .principals
            .is_empty()
        {
            tallies.post_restart_mismatches += 1;
        }
        drop(reopened);
        let _ = fs::remove_file(&db_path);
    }

    // Phase B: TTL quarantine cross-module batch failure on `n_quar` isolated DB instances.
    // Seed all isolated DBs first, sleep once to expire all TTLs, then inject failure -> direct
    // cold restart -> consistency check -> retry -> second cold restart for each instance.
    if n_quar > 0 {
        let mut instances = Vec::with_capacity(n_quar);
        for j in 0..n_quar {
            let db_path = dir.join(format!("cp4_quar_{j}.redb"));
            let svc = open_fault_pdp(
                &db_path,
                RetentionConfig::default(),
                None,
                50_000,
                1, // max_task_ttl_secs = 1s
                true,
            )?;
            let tid = format!("task-cp4-q-{j}");
            let agent = format!("agent-q-{j}");
            let root = svc.issue_delegation_root(IssueDelegationRequest {
                origin: "user-alice".to_string(),
                origin_group: Some("g-origin".to_string()),
                task_id: tid.clone(),
                to_agent: agent.clone(),
                to_group: "g1".to_string(),
                scopes: vec![
                    "fs:read:path=~/proj/*".to_string(),
                    "http:request".to_string(),
                ],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 3_600,
                redelegate: false,
                cross_group_allowed: false,
                clearance: vec!["secret:env:*".to_string()],
            })?;
            let env = RequestEnvelope {
                delegation: Some(root.token.clone()),
                task_id: Some(tid.clone()),
                ..Default::default()
            };
            let r = svc.decide(DecideRequest::with_envelope(
                event_to_json(&fs_read_event(
                    &agent,
                    "g1",
                    KIND_REQUEST,
                    &format!("cp4-q-env-{j}"),
                    ENV_PATH,
                    None,
                )),
                env.clone(),
            ))?;
            if r.decision != DecisionKind::Allow {
                tallies.unexpected_errors += 1;
            }
            drop(svc);
            instances.push((db_path, tid, agent, env));
        }

        // Single sleep to expire all `n_quar` isolated instances past `max_task_ttl_secs = 1`.
        thread::sleep(Duration::from_millis(1_150));

        for (j, (db_path, tid, agent, env)) in instances.iter().enumerate() {
            let reopen_q =
                || open_fault_pdp(db_path, RetentionConfig::default(), None, 50_000, 1, true);
            let svc = reopen_q()?;

            svc.inject_next_meta_failure();
            let q_err = svc.decide(DecideRequest::with_envelope(
                event_to_json(&fs_read_event(
                    agent,
                    "g1",
                    KIND_REQUEST,
                    &format!("cp4-q-fail-{j}"),
                    PUBLIC_PATH,
                    None,
                )),
                env.clone(),
            ));
            match q_err {
                Err(e)
                    if e.status_code() == 503
                        && e.error.code == error_code::STORAGE_UNAVAILABLE => {}
                _ => tallies.unexpected_errors += 1,
            }
            let pre_state = svc.taint_state(Some(agent), Some(tid))?;
            if pre_state.principals.iter().any(|p| p.quarantined) {
                tallies.half_commits += 1;
            }

            // Drop WITHOUT retrying -> verify disk has 0 half-quarantine in EITHER module.
            drop(svc);
            let deleg_quar_pre = read_meta_json(db_path, "dbox.deleg.state")?
                .and_then(|v| {
                    v.get("quarantined_agents")?
                        .as_array()
                        .map(|arr| arr.iter().any(|a| a.as_str() == Some(agent.as_str())))
                })
                .unwrap_or(true);
            let taint_quar_pre = read_meta_json(db_path, "dbox.taint.core")?
                .and_then(|v| {
                    v.get("state")?
                        .get("quarantined_tasks")?
                        .as_array()
                        .map(|arr| arr.iter().any(|t| t.as_str() == Some(tid.as_str())))
                })
                .unwrap_or(true);
            if deleg_quar_pre || taint_quar_pre {
                tallies.half_commits += 1;
                tallies.post_restart_mismatches += 1;
            }

            // Direct cold restart before retry: verify neither module half-quarantined.
            let t0 = Instant::now();
            let svc_after_fail = reopen_q()?;
            tallies.recover_us.push(t0.elapsed().as_secs_f64() * 1e6);
            let post_fail_state = svc_after_fail.taint_state(Some(agent), Some(tid))?;
            if post_fail_state.principals.iter().any(|p| p.quarantined)
                || post_fail_state.tainted_principal_count == 0
            {
                tallies.half_commits += 1;
                tallies.post_restart_mismatches += 1;
            }

            // Retry triggers atomic quarantine commit across taint + delegation and denies cleared sink.
            let q_ok = svc_after_fail.decide(DecideRequest::with_envelope(
                event_to_json(&http_ev(
                    agent,
                    "g1",
                    KIND_REQUEST,
                    &format!("cp4-q-ok-{j}"),
                    "vault.internal",
                    16,
                    None,
                )),
                env.clone(),
            ))?;
            if q_ok.decision != DecisionKind::Deny {
                tallies.taint_lost += 1;
            }
            let post_state = svc_after_fail.taint_state(Some(agent), Some(tid))?;
            if !post_state.principals.iter().any(|p| p.quarantined) {
                tallies.half_commits += 1;
            }
            drop(svc_after_fail);

            // Verify persisted `dbox.deleg.state` and `dbox.taint.core` both recorded quarantine.
            let deleg_quar_post = read_meta_json(db_path, "dbox.deleg.state")?
                .and_then(|v| {
                    v.get("quarantined_agents")?
                        .as_array()
                        .map(|arr| arr.iter().any(|a| a.as_str() == Some(agent.as_str())))
                })
                .unwrap_or(false);
            let taint_quar_post = read_meta_json(db_path, "dbox.taint.core")?
                .and_then(|v| {
                    v.get("state")?
                        .get("quarantined_tasks")?
                        .as_array()
                        .map(|arr| arr.iter().any(|t| t.as_str() == Some(tid.as_str())))
                })
                .unwrap_or(false);
            if !deleg_quar_post || !taint_quar_post {
                tallies.half_commits += 1;
                tallies.post_restart_mismatches += 1;
            }

            // Second cold restart check: quarantined agent remains quarantined and denied.
            let reopened = reopen_q()?;
            let st = reopened.taint_state(Some(agent), Some(tid))?;
            if !st.principals.iter().any(|p| p.quarantined) {
                tallies.post_restart_mismatches += 1;
            }
            let denied = reopened.decide(DecideRequest::with_envelope(
                event_to_json(&http_ev(
                    agent,
                    "g1",
                    KIND_REQUEST,
                    &format!("cp4-q-post-{j}"),
                    "vault.internal",
                    16,
                    None,
                )),
                env.clone(),
            ))?;
            if denied.decision != DecisionKind::Deny {
                tallies.taint_lost += 1;
                tallies.post_restart_mismatches += 1;
            }
            drop(reopened);
            let _ = fs::remove_file(db_path);
        }
    }

    Ok(tallies)
}

// ---------------------------------------------------------------------------
// Cutpoint 5: 10k event retention prefix prune + 1k tainted objects + 200 tasks + restart
// Iteration 0 runs the full 10k/1k/200 bulk DB; rounds 1..iterations execute real independent
// incremental write -> retention-expiry -> physical prune -> cold-restart cycles.
// ---------------------------------------------------------------------------

fn seed_retention_prune_db(
    db_path: &Path,
    events_n: usize,
    objects_n: usize,
    bulk_tasks_n: usize,
) -> AnyResult<(i64, i64)> {
    let base_ts = now_ns();
    let log = DurableLog::open(db_path)?;

    // 1. Seed `events_n` valid PersistedEventRecord entries in batches of 1,000.
    let batch_sz = 1_000usize;
    let mut seq = 0usize;
    while seq < events_n {
        let end = (seq + batch_sz).min(events_n);
        let mut payloads = Vec::with_capacity(end - seq);
        for i in seq..end {
            let ts = base_ts + i as i64;
            let ev = fs_read_event(
                "agent-log",
                "g1",
                KIND_REQUEST,
                &format!("ret-ev-{i}"),
                PUBLIC_PATH,
                None,
            );
            let rec = json!({
                "v": 1,
                "ts_ns": ts,
                "payload": event_to_json(&ev),
            });
            payloads.push(serde_json::to_vec(&rec)?);
        }
        let writes: Vec<LogWrite<'_>> = payloads
            .iter()
            .map(|p| LogWrite::Append(p.as_slice()))
            .collect();
        log.commit(&writes)?;
        seq = end;
    }

    let last_ts = base_ts + events_n as i64;

    // 2. Seed sharded-64 taint state (`objects_n` tainted objects + `agent-tainted` principal)
    // with exact `nonempty_buckets` bitmask for sharded-bucket startup validation.
    let mut meta_owned: Vec<(String, Vec<u8>)> = Vec::new();
    meta_owned.push((
        "dbox.policy.source".to_string(),
        IFC_FAULT_POLICY.as_bytes().to_vec(),
    ));
    meta_owned.push((
        "dbox.policy.generation".to_string(),
        0u64.to_be_bytes().to_vec(),
    ));
    meta_owned.push((
        "dbox.last_ts_ns".to_string(),
        last_ts.to_be_bytes().to_vec(),
    ));

    let mut bucket_objs: Vec<Vec<JsonValue>> = vec![Vec::new(); TAINT_BUCKET_COUNT];
    let mut bucket_paths: Vec<serde_json::Map<String, JsonValue>> =
        vec![serde_json::Map::new(); TAINT_BUCKET_COUNT];
    for i in 0..objects_n {
        let p = format!("~/proj/ret_obj_{i:05}.txt");
        let idx = bucket_idx_str(&p);
        let key = json!({"Path": p});
        let rec = json!({
            "label": {"conf": ["secret:env"], "integ": []},
            "version": (i as u64) + 1,
            "updated_ns": last_ts,
            "provenance": ["agent-tainted"],
            "explicitly_declassified": false
        });
        bucket_objs[idx].push(json!([key, rec]));
        bucket_paths[idx].insert(p.clone(), json!({"Path": p}));
    }
    let p_idx = bucket_idx_str("agent-tainted");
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
    meta_owned.push(("dbox.taint.core".to_string(), core_payload));
    if objects_n > 0 {
        meta_owned.push((
            "dbox.taint.seq".to_string(),
            (objects_n as u64).to_be_bytes().to_vec(),
        ));
    }

    let principals = json!([
        [
            {"agent_id": "agent-tainted", "task_id": "default", "epoch": 0},
            {"label": {"conf": ["secret:env"], "integ": []}, "version": 1, "updated_ns": last_ts}
        ]
    ]);
    let union_versions = json!([[["agent-tainted", 0], 1]]);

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
            meta_owned.push((taint_bucket_key(idx), bytes));
        }
    }

    // 3. Seed `bulk_tasks_n` delegation tasks (half closed/revoked, half open) in v2 sharded format.
    let mut deleg_buckets: Vec<serde_json::Map<String, JsonValue>> =
        vec![serde_json::Map::new(); TAINT_BUCKET_COUNT];
    let mut revoked = Vec::new();
    let future_exp = last_ts + 3_600 * NANOS_PER_SEC;
    for k in 0..bulk_tasks_n {
        let tid = format!("task-ret-bulk-{k:04}");
        let nonce = format!("{k:032x}");
        let is_open = k % 2 == 1;
        if !is_open {
            revoked.push(nonce.clone());
        }
        let idx = bucket_idx_str(&tid);
        deleg_buckets[idx].insert(
            tid,
            json!({
                "origin": "user-alice",
                "nonce": nonce,
                "open": is_open,
                "opened_ns": last_ts,
                "closed_ns": if is_open { JsonValue::Null } else { json!(last_ts) },
                "expires_at_ns": future_exp,
                "max_fanout": 4,
                "max_total": 8,
                "clearance": ["secret:env:*"],
                "total_derived": 0,
                "fanout_children": {}
            }),
        );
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
    meta_owned.push(("dbox.deleg.state".to_string(), deleg_core));
    for (idx, tasks_map) in deleg_buckets.into_iter().enumerate() {
        if !tasks_map.is_empty() {
            let b_bytes = serde_json::to_vec(&json!({
                "tasks": tasks_map,
                "obligations": {}
            }))?;
            meta_owned.push((deleg_bucket_key(idx), b_bytes));
        }
    }

    let writes: Vec<LogWrite<'_>> = meta_owned
        .iter()
        .map(|(k, v)| LogWrite::Meta {
            key: k.as_str(),
            value: v.as_slice(),
        })
        .collect();
    log.commit(&writes)?;
    Ok((base_ts, last_ts))
}

#[allow(clippy::too_many_arguments)]
fn verify_post_prune_restart(
    db_path: &Path,
    retention: RetentionConfig,
    max_objects: usize,
    expected_objects: usize,
    iter: usize,
    closed_tokens: &[(String, String, String)],
    open_obligated_agents: &[String],
    absent_object_path: Option<&str>,
    tallies: &mut CutpointTallies,
) -> AnyResult<()> {
    let t0 = Instant::now();
    let reopened = open_fault_pdp(db_path, retention, None, max_objects, 3_600, true)?;
    tallies.recover_us.push(t0.elapsed().as_secs_f64() * 1e6);

    if reopened.health().1.retained_events != 0 {
        tallies.post_restart_mismatches += 1;
    }
    if reopened.taint_state(None, None)?.object_count != expected_objects {
        tallies.taint_lost += 1;
        tallies.post_restart_mismatches += 1;
    }
    if let Some(absent_path) = absent_object_path {
        let snap = reopened.debug_security_snapshot();
        if snap.path_index.contains_key(absent_path)
            || snap.objects.contains_key(&format!("path:{absent_path}"))
        {
            tallies.half_commits += 1;
            tallies.post_restart_mismatches += 1;
        }
    }

    // 1. Tainted principal must remain denied on evil.example after event prune.
    let exfil = reopened.decide(DecideRequest::new(event_to_json(&http_ev(
        "agent-tainted",
        "g1",
        KIND_REQUEST,
        &format!("cp5-exfil-{iter}"),
        "evil.example",
        16,
        None,
    ))))?;
    if exfil.decision != DecisionKind::Deny {
        tallies.taint_lost += 1;
        tallies.post_restart_mismatches += 1;
    }

    // 2. Closed task tokens must stay permanently revoked (403 DELEGATION_REVOKED).
    for (k, (tid, agent, tok)) in closed_tokens.iter().enumerate() {
        let res = reopened.decide(DecideRequest::with_envelope(
            event_to_json(&fs_read_event(
                agent,
                "g1",
                KIND_REQUEST,
                &format!("cp5-rev-{iter}-{k}"),
                PUBLIC_PATH,
                None,
            )),
            RequestEnvelope {
                delegation: Some(tok.clone()),
                task_id: Some(tid.clone()),
                ..Default::default()
            },
        ));
        if !matches!(
            res,
            Err(ref e) if e.status_code() == 403 && e.error.code == error_code::DELEGATION_REVOKED
        ) {
            tallies.permit_resurrected += 1;
            tallies.post_restart_mismatches += 1;
        }
    }

    // 3. Open obligated agents must stay scope-constrained even when dropping tokens.
    for (k, agent) in open_obligated_agents.iter().enumerate() {
        let out_of_scope = reopened.decide(DecideRequest::new(event_to_json(&http_ev(
            agent,
            "g1",
            KIND_REQUEST,
            &format!("cp5-ob-{iter}-{k}"),
            "evil.example",
            16,
            None,
        ))))?;
        if out_of_scope.decision != DecisionKind::Deny {
            tallies.post_restart_mismatches += 1;
        }
    }

    // 4. Clean ambient agent continues to succeed normally.
    let clean = reopened.decide(DecideRequest::new(event_to_json(&fs_read_event(
        "agent-clean",
        "g1",
        KIND_REQUEST,
        &format!("cp5-clean-{iter}"),
        PUBLIC_PATH,
        None,
    ))))?;
    if clean.decision != DecisionKind::Allow {
        tallies.post_restart_mismatches += 1;
    }

    drop(reopened);
    Ok(())
}

fn run_cutpoint_retention_prune_restart_10k(
    dir: &Path,
    iterations: usize,
    events_n: usize,
    objects_n: usize,
    tasks_n: usize,
    retention_secs: u64,
) -> AnyResult<CutpointTallies> {
    let mut tallies = CutpointTallies::default();
    let live_db = dir.join("cp5_live_prune.redb");
    let sentinel_tasks = 4usize.min(tasks_n);
    let bulk_tasks = tasks_n.saturating_sub(sentinel_tasks);
    let max_objects = (objects_n + iterations + 1024).max(50_000);

    // Iteration 0: full bulk DB (`events_n` events, `objects_n` objects, `tasks_n` tasks).
    let (seed_start_ns, max_seed_ts) =
        seed_retention_prune_db(&live_db, events_n, objects_n, bulk_tasks)?;
    let build_elapsed_ns = now_ns().saturating_sub(seed_start_ns);
    let min_retention_ns = (retention_secs as i64).saturating_mul(NANOS_PER_SEC);
    let round0_retention_ns = build_elapsed_ns
        .saturating_mul(2)
        .saturating_add(1_500_000_000)
        .max(min_retention_ns);

    let bulk_retention = RetentionConfig {
        retention_ns: round0_retention_ns,
        max_retained_events: (events_n + 2_048).max(16_384),
        max_retained_bytes: 128 * 1024 * 1024,
        prune_batch: 2_048,
    };

    let svc = open_fault_pdp(&live_db, bulk_retention, None, max_objects, 3_600, true)?;

    // Verify all seeded events and tainted objects loaded cleanly before pruning.
    let pre_health = svc.health().1;
    if pre_health.retained_events != events_n {
        tallies.unexpected_errors += 1;
    }
    if svc.taint_state(None, None)?.object_count != objects_n {
        tallies.taint_lost += 1;
    }

    // Issue 2 real signed closed tasks + 2 real signed open obligated tasks.
    let mut closed_tokens = Vec::new();
    for k in 0..2 {
        let tid = format!("task-ret-closed-sentinel-{k}");
        let resp = svc.issue_delegation_root(IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: Some("g-origin".to_string()),
            task_id: tid.clone(),
            to_agent: format!("agent-ret-cl-{k}"),
            to_group: "g1".to_string(),
            scopes: vec!["fs:read:path=~/proj/*".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 3_600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec!["secret:env:*".to_string()],
        })?;
        let _ = svc.close_task(&tid)?;
        closed_tokens.push((tid, format!("agent-ret-cl-{k}"), resp.token));
    }

    let mut open_obligated_agents = Vec::new();
    for k in 0..2 {
        let tid = format!("task-ret-open-sentinel-{k}");
        let agent = format!("agent-ret-ob-{k}");
        let _ = svc.issue_delegation_root(IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: Some("g-origin".to_string()),
            task_id: tid,
            to_agent: agent.clone(),
            to_group: "g1".to_string(),
            scopes: vec!["fs:read:path=~/proj/*".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 3_600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec!["secret:env:*".to_string()],
        })?;
        open_obligated_agents.push(agent);
    }

    // Inject a metadata write failure on an object-mutating decide during iteration 0 and verify
    // zero half-committed object both before and after pruning + cold restart.
    let r0_fail_path = "~/proj/ret_r0_fail.txt";
    svc.inject_next_meta_failure();
    let r0_fail = svc.decide(DecideRequest::new(event_to_json(&fs_write_event(
        "agent-tainted",
        "g1",
        KIND_REQUEST,
        "cp5-r0-fail-wr",
        r0_fail_path,
        None,
    ))));
    match r0_fail {
        Err(e) if e.status_code() == 503 && e.error.code == error_code::STORAGE_UNAVAILABLE => {}
        _ => tallies.unexpected_errors += 1,
    }
    if svc.taint_state(None, None)?.object_count != objects_n {
        tallies.half_commits += 1;
    }

    // Wait past exact expiry of all seeded events, then poll `health()` until in-memory events
    // drain and force full on-disk prefix compaction across all batches.
    let expire_target_ns = max_seed_ts
        .saturating_add(round0_retention_ns)
        .saturating_add(100_000_000);
    let sleep_ns = expire_target_ns.saturating_sub(now_ns());
    if sleep_ns > 0 {
        thread::sleep(Duration::from_nanos(sleep_ns.unsigned_abs()));
    }
    let r0_prune_deadline = Instant::now() + Duration::from_secs(5);
    let mut r0_drained = false;
    loop {
        if svc.health().1.retained_events == 0 {
            r0_drained = true;
            break;
        }
        if Instant::now() >= r0_prune_deadline {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if r0_drained {
        let prune_calls = (events_n / bulk_retention.prune_batch) + 4;
        for _ in 0..prune_calls {
            let _ = svc.health();
        }
    } else {
        tallies.unexpected_errors += 1;
    }
    drop(svc);

    // Confirm real physical event deletion in redb (`base_offset == next_offset >= events_n`).
    {
        let log = DurableLog::open(&live_db)?;
        let base = log.base_offset();
        if base != log.next_offset() || base < events_n as u64 {
            tallies.post_restart_mismatches += 1;
        }
    }

    let mut expected_objects = objects_n;
    if iterations > 0 {
        verify_post_prune_restart(
            &live_db,
            bulk_retention,
            max_objects,
            expected_objects,
            0,
            &closed_tokens,
            &open_obligated_agents,
            Some(r0_fail_path),
            &mut tallies,
        )?;
    }

    // Rounds 1..iterations: real independent incremental write + meta-failure injection ->
    // retention prune -> cold restart cycles on the live DB (strictly advancing `base_offset`).
    const INC_RETENTION_MS: u64 = 50;
    let inc_retention = RetentionConfig {
        retention_ns: (INC_RETENTION_MS as i64) * 1_000_000,
        max_retained_events: (events_n + 2_048).max(16_384),
        max_retained_bytes: 128 * 1024 * 1024,
        prune_batch: 2_048,
    };

    for iter in 1..iterations {
        let (round_prev_base, round_prev_next) = {
            let log = DurableLog::open(&live_db)?;
            (log.base_offset(), log.next_offset())
        };
        let svc = open_fault_pdp(&live_db, inc_retention, None, max_objects, 3_600, true)?;

        // Inject a metadata write failure on an object-mutating decide during this prune cycle.
        let fail_path = format!("~/proj/ret_inc_fail_{iter:04}.txt");
        svc.inject_next_meta_failure();
        let inc_fail = svc.decide(DecideRequest::new(event_to_json(&fs_write_event(
            "agent-tainted",
            "g1",
            KIND_REQUEST,
            &format!("cp5-inc-fail-wr-{iter}"),
            &fail_path,
            None,
        ))));
        match inc_fail {
            Err(e) if e.status_code() == 503 && e.error.code == error_code::STORAGE_UNAVAILABLE => {
            }
            _ => tallies.unexpected_errors += 1,
        }
        if svc.taint_state(None, None)?.object_count != expected_objects {
            tallies.half_commits += 1;
        }

        // Write fresh events and verify persistence deterministically via `RecordResponse.offset`
        // (completely decoupled from wall-clock jitter and OS scheduling delays).
        for e in 0..12usize {
            let r = svc.decide(DecideRequest::new(event_to_json(&fs_read_event(
                "agent-log",
                "g1",
                KIND_REQUEST,
                &format!("cp5-inc-ev-{iter}-{e}"),
                PUBLIC_PATH,
                None,
            ))))?;
            if r.decision != DecisionKind::Allow {
                tallies.unexpected_errors += 1;
            }
        }
        let rec = svc.record(RecordRequest::new(event_to_json(&fs_read_event(
            "agent-log",
            "g1",
            KIND_RESPONSE,
            &format!("cp5-inc-ev-{iter}-0"),
            PUBLIC_PATH,
            Some("completed"),
        ))))?;
        if !rec.recorded || rec.offset < round_prev_next {
            tallies.unexpected_errors += 1;
        }
        let min_expected_base = rec.offset.saturating_add(1);

        let inc_path = format!("~/proj/ret_inc_{iter:04}.txt");
        let wr = svc.decide(DecideRequest::new(event_to_json(&fs_write_event(
            "agent-tainted",
            "g1",
            KIND_REQUEST,
            &format!("cp5-inc-wr-{iter}"),
            &inc_path,
            None,
        ))))?;
        if wr.decision != DecisionKind::Allow {
            tallies.unexpected_errors += 1;
        }
        expected_objects += 1;

        let inc_tid = format!("task-ret-inc-cl-{iter:04}");
        let inc_agent = format!("agent-ret-inc-cl-{iter:04}");
        let inc_root = svc.issue_delegation_root(IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: Some("g-origin".to_string()),
            task_id: inc_tid.clone(),
            to_agent: inc_agent.clone(),
            to_group: "g1".to_string(),
            scopes: vec!["fs:read:path=~/proj/*".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 3_600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec!["secret:env:*".to_string()],
        })?;
        let _ = svc.close_task(&inc_tid)?;

        if svc.taint_state(None, None)?.object_count != expected_objects {
            tallies.taint_lost += 1;
        }

        // Wait past incremental retention window and compact on disk with bounded retry.
        thread::sleep(Duration::from_millis(INC_RETENTION_MS + 25));
        let prune_deadline = Instant::now() + Duration::from_millis(500);
        let mut drained = false;
        loop {
            let _ = svc.query_events(EventsQuery::default())?;
            if svc.health().1.retained_events == 0 {
                let _ = svc.health();
                drained = true;
                break;
            }
            if Instant::now() >= prune_deadline {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if !drained {
            tallies.unexpected_errors += 1;
        }
        drop(svc);

        // Verify physical event deletion advanced `base_offset` strictly past the previous round.
        {
            let log = DurableLog::open(&live_db)?;
            let base = log.base_offset();
            let next = log.next_offset();
            if base != next || base <= round_prev_base || base < min_expected_base {
                tallies.post_restart_mismatches += 1;
            }
        }

        // Cold restart and verify sentinel + this round's newly closed task + exact objects survive.
        let mut round_closed = closed_tokens.clone();
        round_closed.push((inc_tid, inc_agent, inc_root.token));
        verify_post_prune_restart(
            &live_db,
            inc_retention,
            max_objects,
            expected_objects,
            iter,
            &round_closed,
            &open_obligated_agents,
            Some(&fail_path),
            &mut tallies,
        )?;
    }

    let _ = fs::remove_file(&live_db);
    Ok(tallies)
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

pub async fn run(out: &Path, config: Option<&Path>, _seed: u64, smoke: bool) -> AnyResult<()> {
    let cfg = load_config(config)?;
    let iterations = cfg_usize(
        &cfg,
        &["ifc_fault", "iterations_per_cutpoint"],
        if smoke { 5 } else { 50 },
    );
    let prune_events = cfg_usize(
        &cfg,
        &["ifc_fault", "retention_prune_events"],
        if smoke { 500 } else { 10_000 },
    );
    let prune_objects = cfg_usize(
        &cfg,
        &["ifc_fault", "retention_prune_objects"],
        if smoke { 100 } else { 1_000 },
    );
    let prune_tasks = cfg_usize(
        &cfg,
        &["ifc_fault", "retention_prune_tasks"],
        if smoke { 20 } else { 200 },
    );
    let retention_secs = cfg_u64(&cfg, &["ifc_fault", "retention_secs"], 1).max(1);

    let out_owned = out.to_path_buf();
    tokio::task::spawn_blocking(move || -> AnyResult<()> {
        let work_dir = tempfile::tempdir()?;
        let mut writer = JsonlWriter::create(&out_owned)?;

        let t1 = run_cutpoint_decide_meta_batch_fail(work_dir.path(), iterations)?;
        t1.emit(&mut writer, "cutpoint_decide_meta_batch_fail", iterations)?;

        let t2 = run_cutpoint_double_fault_poison(work_dir.path(), iterations)?;
        t2.emit(&mut writer, "cutpoint_double_fault_poison", iterations)?;

        let t3 = run_cutpoint_record_append_with_meta_fail(work_dir.path(), iterations)?;
        t3.emit(
            &mut writer,
            "cutpoint_record_append_with_meta_fail",
            iterations,
        )?;

        let t4 = run_cutpoint_close_and_quarantine_batch_fail(work_dir.path(), iterations)?;
        t4.emit(
            &mut writer,
            "cutpoint_close_and_quarantine_batch_fail",
            iterations,
        )?;

        let t5 = run_cutpoint_retention_prune_restart_10k(
            work_dir.path(),
            iterations,
            prune_events,
            prune_objects,
            prune_tasks,
            retention_secs,
        )?;
        t5.emit(
            &mut writer,
            "cutpoint_retention_prune_restart_10k",
            iterations,
        )?;

        writer.finish()?;
        Ok(())
    })
    .await??;

    Ok(())
}
