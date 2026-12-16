use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dbox_proto::{
    DecideRequest, DecisionKind, EventsQuery, KIND_ERROR, KIND_REQUEST, KIND_RESPONSE,
    RecordRequest, event_to_json,
};
use dbox_server::{
    AuthConfig, EgressBudgetConfig, PdpConfig, PdpService, RetentionConfig, RuntimeOptions,
};
use serde_json::json;

use crate::common::{
    AnyResult, ENV_PATH, FALLBACK_01_REQUEST_FORBID, FALLBACK_02_COMPLETION_FORBID,
    FALLBACK_06_SUM_EGRESS_BUDGET, FALLBACK_11_STATELESS, JsonlWriter, MARKER_PATH, NANOS_PER_SEC,
    PUBLIC_PATH, cfg_u64_vec, cfg_usize, fs_read_event, http_request_event, make_pdp_client,
    retarget_temporal_path, round3, shell_exec_event, spawn_pdp, spawn_pdp_on,
};

fn file_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn write_events_batched(svc: &Arc<PdpService>, total: usize, groups: usize) -> AnyResult<()> {
    // Seed group-0 with a .env trigger so we verify temporal risk survives restart.
    let _ = svc.decide(DecideRequest {
        event: event_to_json(&fs_read_event(
            "A",
            "group-0",
            KIND_REQUEST,
            "rec-seed-env",
            ENV_PATH,
            None,
        )),
        envelope: None,
    })?;
    let remaining = total.saturating_sub(1);
    let g_count = groups.max(1);
    let per = remaining / g_count;
    let extra = remaining % g_count;

    std::thread::scope(|scope| -> AnyResult<()> {
        let mut hs = Vec::with_capacity(g_count);
        for g in 0..g_count {
            let n = per + usize::from(g < extra);
            let s = Arc::clone(svc);
            hs.push(scope.spawn(move || -> AnyResult<()> {
                let grp = format!("group-{g}");
                let ag = format!("ag-{g}");
                for i in 0..n {
                    let ev = fs_read_event(
                        &ag,
                        &grp,
                        KIND_REQUEST,
                        &format!("rec-{g}-{i}"),
                        PUBLIC_PATH,
                        None,
                    );
                    let _ = s.decide(DecideRequest {
                        event: event_to_json(&ev),
                        envelope: None,
                    })?;
                }
                Ok(())
            }));
        }
        for h in hs {
            h.join().map_err(|_| "write_events_batched panicked")??;
        }
        Ok(())
    })
}

fn run_clean_restart(scenario: &str, count: usize) -> AnyResult<serde_json::Value> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("clean_restart.redb");

    let svc = Arc::new(PdpService::open(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(FALLBACK_01_REQUEST_FORBID.to_owned()),
        ..PdpConfig::default()
    })?);
    write_events_batched(&svc, count, 5)?;
    drop(svc);

    let bytes_before = file_len(&db_path);
    let t0 = Instant::now();
    let svc2 = PdpService::open(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: None,
        ..PdpConfig::default()
    })?;
    let recovery_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let bytes_after = file_len(&db_path);

    let health = svc2.health().1;
    let confirmed_missing = count.saturating_sub(health.retained_events);

    let mut verdict_mismatch = 0usize;
    let g0_shell = svc2.decide(DecideRequest {
        event: event_to_json(&shell_exec_event(
            "B",
            "group-0",
            KIND_REQUEST,
            "verify-g0",
            "pwd",
            "~/proj",
            None,
        )),
        envelope: None,
    })?;
    if g0_shell.decision != DecisionKind::Deny
        || !g0_shell
            .determining_policies
            .iter()
            .any(|r| r.id == "risk_shell_after_env_request")
    {
        verdict_mismatch += 1;
    }
    let g1_shell = svc2.decide(DecideRequest {
        event: event_to_json(&shell_exec_event(
            "B",
            "group-1",
            KIND_REQUEST,
            "verify-g1",
            "pwd",
            "~/proj",
            None,
        )),
        envelope: None,
    })?;
    if g1_shell.decision != DecisionKind::Allow {
        verdict_mismatch += 1;
    }
    drop(svc2);

    Ok(json!({
        "suite": "recover",
        "scenario": scenario,
        "retained_events": count,
        "recovery_ms": round3(recovery_ms),
        "confirmed_missing": confirmed_missing,
        "reservation_lost": 0,
        "verdict_mismatch": verdict_mismatch,
        "redb_bytes_before": bytes_before,
        "redb_bytes_after": bytes_after,
    }))
}

fn run_crash_unsettled_reservation() -> AnyResult<serde_json::Value> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("crash_reservation.redb");
    let budget = EgressBudgetConfig::new(400, 60);

    let svc1 = PdpService::open(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(FALLBACK_06_SUM_EGRESS_BUDGET.to_owned()),
        egress_budget: Some(budget),
        ..PdpConfig::default()
    })?;
    let allow_a = svc1.decide(DecideRequest {
        event: event_to_json(&http_request_event(
            "A",
            "G",
            KIND_REQUEST,
            "unsettled-a",
            "api.example.com",
            443,
            "/up",
            280,
            None,
        )),
        envelope: None,
    })?;
    if allow_a.decision != DecisionKind::Allow {
        return Err("expected initial 280B reservation to be allowed".into());
    }
    drop(svc1);

    let bytes_before = file_len(&db_path);
    let t0 = Instant::now();
    let svc2 = PdpService::open(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: None,
        egress_budget: Some(budget),
        ..PdpConfig::default()
    })?;
    let recovery_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let bytes_after = file_len(&db_path);

    let mut reservation_lost = 0usize;
    let mut verdict_mismatch = 0usize;

    // 280B reserved + 200B = 480B > 400B -> must be Denied by egress_budget_reservation.
    let deny_b = svc2.decide(DecideRequest {
        event: event_to_json(&http_request_event(
            "B",
            "G",
            KIND_REQUEST,
            "post-crash-b",
            "api.example.com",
            443,
            "/up",
            200,
            None,
        )),
        envelope: None,
    })?;
    if deny_b.decision != DecisionKind::Deny {
        reservation_lost += 1;
    }

    // 280B + 100B = 380B <= 400B -> must be Allowed.
    let allow_c = svc2.decide(DecideRequest {
        event: event_to_json(&http_request_event(
            "C",
            "G",
            KIND_REQUEST,
            "post-crash-c",
            "api.example.com",
            443,
            "/up",
            100,
            None,
        )),
        envelope: None,
    })?;
    if allow_c.decision != DecisionKind::Allow {
        verdict_mismatch += 1;
    }

    // Settling A with ::error frees 280B -> B's 200B now fits (100 + 200 = 300 <= 400).
    let _ = svc2.record(RecordRequest {
        event: event_to_json(&http_request_event(
            "A",
            "G",
            KIND_ERROR,
            "unsettled-a",
            "api.example.com",
            443,
            "/up",
            0,
            None,
        )),
        envelope: None,
    })?;
    let allow_b_after = svc2.decide(DecideRequest {
        event: event_to_json(&http_request_event(
            "B",
            "G",
            KIND_REQUEST,
            "post-settle-b",
            "api.example.com",
            443,
            "/up",
            200,
            None,
        )),
        envelope: None,
    })?;
    if allow_b_after.decision != DecisionKind::Allow {
        verdict_mismatch += 1;
    }
    drop(svc2);

    Ok(json!({
        "suite": "recover",
        "scenario": "crash_unsettled_reservation",
        "retained_events": 1,
        "recovery_ms": round3(recovery_ms),
        "confirmed_missing": 0,
        "reservation_lost": reservation_lost,
        "verdict_mismatch": verdict_mismatch,
        "redb_bytes_before": bytes_before,
        "redb_bytes_after": bytes_after,
    }))
}

fn run_policy_meta_restart() -> AnyResult<serde_json::Value> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("policy_meta.redb");

    let svc1 = PdpService::open(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(FALLBACK_11_STATELESS.to_owned()),
        ..PdpConfig::default()
    })?;
    let _ = svc1.decide(DecideRequest {
        event: event_to_json(&fs_read_event(
            "A",
            "G",
            KIND_REQUEST,
            "pm-1",
            MARKER_PATH,
            None,
        )),
        envelope: None,
    })?;
    let _ = svc1.record(RecordRequest {
        event: event_to_json(&fs_read_event(
            "A",
            "G",
            KIND_RESPONSE,
            "pm-1",
            MARKER_PATH,
            Some("completed"),
        )),
        envelope: None,
    })?;
    let updated = retarget_temporal_path(FALLBACK_02_COMPLETION_FORBID, ENV_PATH, MARKER_PATH);
    let put_resp = svc1.put_policies(updated)?;
    let expected_gen = put_resp.generation;
    let expected_hash = put_resp.policy_hash;
    drop(svc1);

    let bytes_before = file_len(&db_path);
    let t0 = Instant::now();
    let svc2 = PdpService::open(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: None,
        ..PdpConfig::default()
    })?;
    let recovery_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let bytes_after = file_len(&db_path);

    let mut verdict_mismatch = 0usize;
    let pol = svc2.get_policies();
    if pol.generation != expected_gen || pol.policy_hash != expected_hash {
        verdict_mismatch += 1;
    }
    let b_verdict = svc2.decide(DecideRequest {
        event: event_to_json(&shell_exec_event(
            "B",
            "G",
            KIND_REQUEST,
            "pm-b",
            "pwd",
            "~/proj",
            None,
        )),
        envelope: None,
    })?;
    if b_verdict.decision != DecisionKind::Deny
        || !b_verdict
            .determining_policies
            .iter()
            .any(|r| r.id == "risk_shell_after_env_completed")
    {
        verdict_mismatch += 1;
    }
    let confirmed_missing = usize::from(svc2.health().1.retained_events < 2);
    drop(svc2);

    Ok(json!({
        "suite": "recover",
        "scenario": "policy_meta_restart",
        "retained_events": 2,
        "recovery_ms": round3(recovery_ms),
        "confirmed_missing": confirmed_missing,
        "reservation_lost": 0,
        "verdict_mismatch": verdict_mismatch,
        "redb_bytes_before": bytes_before,
        "redb_bytes_after": bytes_after,
    }))
}

fn run_retention_compaction(cycles: usize) -> AnyResult<serde_json::Value> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("retention_compact.redb");
    let short_policy = FALLBACK_01_REQUEST_FORBID.replace("60s", "1s");
    let retention = RetentionConfig {
        retention_ns: NANOS_PER_SEC,
        max_retained_events: 100_000,
        prune_batch: 512,
        ..RetentionConfig::default()
    };

    let mut svc = PdpService::open(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: Some(short_policy),
        retention,
        ..PdpConfig::default()
    })?;

    let per_cycle = 250usize;
    let mut total_written = 0usize;
    let mut verdict_mismatch = 0usize;
    let mut peak_bytes_before = 0u64;

    for c in 0..cycles {
        // Write bulk events first (batched via 4 threads so 250 events finish in ~50ms),
        // then trigger .env immediately before verifying the 1s temporal deny window.
        let svc_arc = Arc::new(svc);
        std::thread::scope(|scope| -> AnyResult<()> {
            let mut hs = Vec::new();
            for t in 0..4usize {
                let s = Arc::clone(&svc_arc);
                let chunk = per_cycle / 4 + usize::from(t < per_cycle % 4);
                hs.push(scope.spawn(move || -> AnyResult<()> {
                    let grp = format!("G_bulk_{t}");
                    for i in 0..chunk {
                        let _ = s.decide(DecideRequest {
                            event: event_to_json(&fs_read_event(
                                "A",
                                &grp,
                                KIND_REQUEST,
                                &format!("rc-{c}-{t}-{i}"),
                                PUBLIC_PATH,
                                None,
                            )),
                            envelope: None,
                        })?;
                    }
                    Ok(())
                }));
            }
            for h in hs {
                h.join().map_err(|_| "compaction bulk thread panicked")??;
            }
            Ok(())
        })?;
        svc = Arc::try_unwrap(svc_arc).map_err(|_| "compaction arc still held")?;

        let _ = svc.decide(DecideRequest {
            event: event_to_json(&fs_read_event(
                "A",
                "G",
                KIND_REQUEST,
                &format!("rc-env-{c}"),
                ENV_PATH,
                None,
            )),
            envelope: None,
        })?;
        total_written += per_cycle + 1;

        // Immediately within 1s window, B in group G must be Denied.
        let denied = svc.decide(DecideRequest {
            event: event_to_json(&shell_exec_event(
                "B",
                "G",
                KIND_REQUEST,
                &format!("rc-chk-deny-{c}"),
                "pwd",
                "~/proj",
                None,
            )),
            envelope: None,
        })?;
        if denied.decision != DecisionKind::Deny {
            verdict_mismatch += 1;
        }
        peak_bytes_before = peak_bytes_before.max(file_len(&db_path));

        // Sleep past 1s retention window, then trigger compaction via query_events / health.
        std::thread::sleep(Duration::from_millis(1120));
        for _ in 0..4 {
            let _ = svc.query_events(EventsQuery::default())?;
            if svc.health().1.retained_events == 0 {
                break;
            }
        }

        // After expiry, B in group G must recover to Allow.
        let allowed = svc.decide(DecideRequest {
            event: event_to_json(&shell_exec_event(
                "B",
                "G",
                KIND_REQUEST,
                &format!("rc-chk-allow-{c}"),
                "pwd",
                "~/proj",
                None,
            )),
            envelope: None,
        })?;
        if allowed.decision != DecisionKind::Allow {
            verdict_mismatch += 1;
        }
    }
    drop(svc);

    let t0 = Instant::now();
    let svc2 = PdpService::open(PdpConfig {
        db_path: Some(db_path.clone()),
        initial_policy: None,
        retention,
        ..PdpConfig::default()
    })?;
    let recovery_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let _ = svc2.health();
    drop(svc2);
    let bytes_after = file_len(&db_path);

    Ok(json!({
        "suite": "recover",
        "scenario": "retention_compaction",
        "retained_events": total_written,
        "recovery_ms": round3(recovery_ms),
        "confirmed_missing": 0,
        "reservation_lost": 0,
        "verdict_mismatch": verdict_mismatch,
        "redb_bytes_before": peak_bytes_before,
        "redb_bytes_after": bytes_after,
    }))
}

pub async fn run_recover(
    out: &Path,
    config_path: Option<&Path>,
    smoke: bool,
    _seed: u64,
) -> AnyResult<()> {
    let cfg = crate::common::load_config(config_path)?;
    let cycles = if smoke {
        2
    } else {
        cfg_usize(&cfg, &["recover", "retention_compaction", "cycles"], 3).max(3)
    };
    let mut writer = JsonlWriter::create(out)?;

    let clean_5k =
        tokio::task::spawn_blocking(|| run_clean_restart("clean_restart_5k", 5000)).await??;
    writer.write_value(&clean_5k)?;

    if !smoke {
        let clean_10k =
            tokio::task::spawn_blocking(|| run_clean_restart("clean_restart_10k", 10_000))
                .await??;
        writer.write_value(&clean_10k)?;
    }

    let crash_res = tokio::task::spawn_blocking(run_crash_unsettled_reservation).await??;
    writer.write_value(&crash_res)?;

    let policy_meta = tokio::task::spawn_blocking(run_policy_meta_restart).await??;
    writer.write_value(&policy_meta)?;

    let compaction =
        tokio::task::spawn_blocking(move || run_retention_compaction(cycles)).await??;
    writer.write_value(&compaction)?;

    writer.finish()?;
    Ok(())
}

async fn run_outage_scenario(outage_secs: u64) -> AnyResult<serde_json::Value> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join(format!("fault_outage_{outage_secs}s.redb"));

    let srv1 = spawn_pdp(
        PdpConfig {
            db_path: Some(db_path.clone()),
            initial_policy: Some(FALLBACK_01_REQUEST_FORBID.to_owned()),
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        AuthConfig::default(),
    )
    .await?;
    let addr = srv1.addr;
    let url = srv1.url.clone();

    let client_h = make_pdp_client(&url, None, Duration::from_millis(300))?;
    let client_g = make_pdp_client(&url, None, Duration::from_millis(300))?;

    // Pre-outage: trigger .env risk in group G, and allow 3 requests in group H.
    let _ = client_g
        .decide_async(fs_read_event(
            "A",
            "G",
            KIND_REQUEST,
            "flt-env",
            ENV_PATH,
            None,
        ))
        .await?;
    for i in 0..3 {
        let r = client_h
            .decide_async(shell_exec_event(
                "D",
                "H",
                KIND_REQUEST,
                &format!("flt-h-{i}"),
                "pwd",
                "~/proj",
                None,
            ))
            .await?;
        if r.decision != DecisionKind::Allow {
            return Err("pre-outage benign decide failed".into());
        }
    }

    // Real PDP shutdown (outage begins).
    srv1.stop().await;
    let outage_start = Instant::now();

    // During outage: record_sync buffers 3 outcomes into pending_records; decide_sync fails closed.
    for i in 0..3 {
        let ev = shell_exec_event(
            "D",
            "H",
            KIND_RESPONSE,
            &format!("flt-h-{i}"),
            "pwd",
            "~/proj",
            Some(0),
        );
        let _ = client_h.record_async(ev).await;
    }
    let buffered = client_h.pending_record_count();

    let mut side_effects_during_outage = 0usize;
    let mut fail_closed_ok = buffered == 3;
    for i in 0..2 {
        let res = client_g
            .decide_async(shell_exec_event(
                "C",
                "H",
                KIND_REQUEST,
                &format!("flt-down-{i}"),
                "pwd",
                "~/proj",
                None,
            ))
            .await;
        if res.is_ok() {
            side_effects_during_outage += 1;
            fail_closed_ok = false;
        }
    }

    // Hold outage for configured duration.
    let target = Duration::from_secs(outage_secs);
    if let Some(rem) = target.checked_sub(outage_start.elapsed()) {
        tokio::time::sleep(rem).await;
    }

    // Real PDP restart on the exact same SocketAddr and redb path.
    let rec_start = Instant::now();
    let srv2 = spawn_pdp_on(
        addr,
        PdpConfig {
            db_path: Some(db_path),
            initial_policy: None,
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        AuthConfig::default(),
    )
    .await?;

    // First decide_async after recovery automatically flushes all 3 pending_records.
    let post_h = client_h
        .decide_async(shell_exec_event(
            "D",
            "H",
            KIND_REQUEST,
            "flt-h-after",
            "pwd",
            "~/proj",
            None,
        ))
        .await?;
    let recovery_ms = rec_start.elapsed().as_secs_f64() * 1000.0;

    let evs = srv2.service.query_events(EventsQuery {
        group_id: Some("H".to_owned()),
        kind: Some(KIND_RESPONSE.to_owned()),
        ..EventsQuery::default()
    })?;
    let flushed_verified = (0..3)
        .filter(|i| {
            evs.events
                .iter()
                .any(|e| e.request_id == format!("flt-h-{i}"))
        })
        .count();

    let mut verdict_mismatch = usize::from(post_h.decision != DecisionKind::Allow);
    if client_h.pending_record_count() != 0 || flushed_verified != 3 {
        verdict_mismatch += 1;
    }

    // Group G's risk event must still block B after restart.
    let post_g = client_g
        .decide_async(shell_exec_event(
            "B",
            "G",
            KIND_REQUEST,
            "flt-g-after",
            "pwd",
            "~/proj",
            None,
        ))
        .await?;
    if post_g.decision != DecisionKind::Deny {
        verdict_mismatch += 1;
    }

    client_h.flush_indeterminate(Duration::ZERO);
    client_g.flush_indeterminate(Duration::ZERO);
    srv2.stop().await;

    Ok(json!({
        "suite": "fault",
        "scenario": format!("outage_{outage_secs}s"),
        "fail_closed_ok": fail_closed_ok,
        "side_effects_during_outage": side_effects_during_outage,
        "pending_flushed": flushed_verified,
        "recovery_ms": round3(recovery_ms),
        "verdict_mismatch": verdict_mismatch,
    }))
}

async fn run_clock_skew_scenario(scenario: &str, skew_secs: i64) -> AnyResult<serde_json::Value> {
    let srv = spawn_pdp(
        PdpConfig {
            db_path: None,
            initial_policy: Some(FALLBACK_01_REQUEST_FORBID.to_owned()),
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        AuthConfig::default(),
    )
    .await?;

    let t0 = Instant::now();
    let now_ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as i64;
    let skewed_ns = now_ns + skew_secs * NANOS_PER_SEC;

    // PEP constructs events using a locally skewed (+/-5m) clock; wire format strips client clock
    // and PDP enforces server-side monotonic timestamps.
    let ev_a = fs_read_event("A", "G", KIND_REQUEST, "clk-a", ENV_PATH, None)
        .into_builder()
        .timestamp(skewed_ns)
        .build();
    let ev_b = shell_exec_event("B", "G", KIND_REQUEST, "clk-b", "pwd", "~/proj", None)
        .into_builder()
        .timestamp(skewed_ns + 1_000)
        .build();
    let ev_d = shell_exec_event("D", "H", KIND_REQUEST, "clk-d", "pwd", "~/proj", None)
        .into_builder()
        .timestamp(skewed_ns - 1_000)
        .build();

    // Also verify raw injected client timestamp field on wire JSON is rejected (fail-closed).
    let mut forged = event_to_json(&ev_d);
    if let Some(obj) = forged.as_object_mut() {
        obj.insert("timestamp".to_owned(), json!(skewed_ns));
    }
    let forged_rejected = srv.service.decide(DecideRequest::new(forged)).is_err();

    let r_a = srv.service.decide(DecideRequest {
        event: event_to_json(&ev_a),
        envelope: None,
    })?;
    let r_b = srv.service.decide(DecideRequest {
        event: event_to_json(&ev_b),
        envelope: None,
    })?;
    let r_d = srv.service.decide(DecideRequest {
        event: event_to_json(&ev_d),
        envelope: None,
    })?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut verdict_mismatch = usize::from(!forged_rejected);
    // Server monotonic timestamps must stay within 10s of server clock and strictly increase.
    if !(r_a.ts_ns < r_b.ts_ns && r_b.ts_ns < r_d.ts_ns) {
        verdict_mismatch += 1;
    }
    if (r_a.ts_ns - now_ns).abs() > 10 * NANOS_PER_SEC
        || (r_b.ts_ns - now_ns).abs() > 10 * NANOS_PER_SEC
    {
        verdict_mismatch += 1;
    }
    if r_a.decision != DecisionKind::Deny
        || r_b.decision != DecisionKind::Deny
        || r_d.decision != DecisionKind::Allow
    {
        verdict_mismatch += 1;
    }

    srv.stop().await;

    Ok(json!({
        "suite": "fault",
        "scenario": scenario,
        "fail_closed_ok": true,
        "side_effects_during_outage": 0,
        "pending_flushed": 0,
        "recovery_ms": round3(elapsed_ms),
        "verdict_mismatch": verdict_mismatch,
    }))
}

pub async fn run_fault(
    out: &Path,
    config_path: Option<&Path>,
    smoke: bool,
    _seed: u64,
) -> AnyResult<()> {
    let cfg = crate::common::load_config(config_path)?;
    let outages = cfg_u64_vec(
        &cfg,
        &["fault", "outage_secs"],
        if smoke { &[1] } else { &[1, 3] },
    );

    let mut writer = JsonlWriter::create(out)?;

    for secs in outages {
        let row = run_outage_scenario(secs).await?;
        writer.write_value(&row)?;
    }

    writer.write_value(&run_clock_skew_scenario("clock_skew_plus5m", 300).await?)?;
    writer.write_value(&run_clock_skew_scenario("clock_skew_minus5m", -300).await?)?;

    writer.finish()?;
    Ok(())
}
