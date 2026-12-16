use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dbox_proto::{
    DecideRequest, DecideResponse, DecisionKind, KIND_REQUEST, KIND_RESPONSE, PutPoliciesRequest,
    PutPoliciesResponse, RecordRequest, event_to_json,
};
use dbox_server::{
    AuthConfig, PdpConfig, PdpService, RetentionConfig, RuntimeOptions, SecurityBenchOptions,
};
use serde_json::json;

use crate::common::{
    AnyResult, ENV_PATH, FALLBACK_02_COMPLETION_FORBID, FALLBACK_11_STATELESS, JsonlWriter,
    LatencyStats, MARKER_PATH, PUBLIC_PATH, cfg_usize, cfg_usize_vec, fs_read_event,
    make_reqwest_client, retarget_temporal_path, round3, shell_exec_event, spawn_pdp,
};

const PHASE_BEFORE: u8 = 0;
const PHASE_DURING: u8 = 1;
const PHASE_AFTER: u8 = 2;
const PHASE_STOP: u8 = 3;

fn build_updated_policy() -> String {
    let base = retarget_temporal_path(FALLBACK_02_COMPLETION_FORBID, ENV_PATH, MARKER_PATH);
    format!(
        r#"{base}

@id("retro_rate_limit_extra")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {{
    (count for (t: Timepoint). where (
        formerly within 60s (Box::Action::"fs:read"::request{{ input.path: "~/proj/never_hit.env" }} && tp(t))
    )) >= 10
}};

@id("retro_ordered_extra")
forbid (principal, action == Box::Action::"http:request", resource)
when temporal {{
    formerly within 60s (
        Box::Action::"fs:read"::request{{ input.path: "~/proj/never_stage.txt" }} &&
        formerly within 60s Box::Action::"fs:read"::request{{ input.path: "~/proj/never_hit.env" }}
    )
}};
"#
    )
}

fn prefill_template_db(db_path: &Path, retained_events: usize, groups: usize) -> AnyResult<()> {
    let svc = Arc::new(PdpService::open_with_options(
        PdpConfig {
            db_path: Some(db_path.to_path_buf()),
            initial_policy: Some(FALLBACK_11_STATELESS.to_owned()),
            retention: RetentionConfig {
                max_retained_events: 100_000,
                ..RetentionConfig::default()
            },
            ..PdpConfig::default()
        },
        RuntimeOptions {
            max_commit_batch: 256,
            global_serialize: false,
            blocking_policy_replay: false,
            bench_options: SecurityBenchOptions::default(),
        },
    )?);

    let remaining = retained_events.saturating_sub(2);
    let g_count = groups.max(1);
    let per_group = remaining / g_count;
    let extra = remaining % g_count;

    std::thread::scope(|scope| -> AnyResult<()> {
        let mut handles = Vec::with_capacity(g_count);
        for g in 0..g_count {
            let count = per_group + usize::from(g < extra);
            let svc = Arc::clone(&svc);
            handles.push(scope.spawn(move || -> AnyResult<()> {
                let grp = format!("group-{g}");
                let ag = format!("prefill-{g}");
                for i in 0..count {
                    let ev = fs_read_event(
                        &ag,
                        &grp,
                        KIND_REQUEST,
                        &format!("pf-{g}-{i}"),
                        PUBLIC_PATH,
                        None,
                    );
                    let _ = svc.decide(DecideRequest {
                        event: event_to_json(&ev),
                        envelope: None,
                    })?;
                }
                Ok(())
            }));
        }
        for h in handles {
            h.join().map_err(|_| "prefill thread panicked")??;
        }
        Ok(())
    })?;

    // Seed group-0 with a completed ~/proj/marker read AFTER bulk prefill so it stays inside
    // the 60s temporal rule window even when prefilling 50k+ background events.
    let _ = svc.decide(DecideRequest {
        event: event_to_json(&fs_read_event(
            "A",
            "group-0",
            KIND_REQUEST,
            "seed-marker",
            MARKER_PATH,
            None,
        )),
        envelope: None,
    })?;
    let _ = svc.record(RecordRequest {
        event: event_to_json(&fs_read_event(
            "A",
            "group-0",
            KIND_RESPONSE,
            "seed-marker",
            MARKER_PATH,
            Some("completed"),
        )),
        envelope: None,
    })?;

    drop(svc);
    Ok(())
}

struct UpdateMetrics {
    put_total_ms: f64,
    replay_ms: f64,
    swap_pause_ms: f64,
    online_p99_before_ms: f64,
    online_p99_during_ms: f64,
    online_p99_after_ms: f64,
    online_timeouts: usize,
    online_samples: usize,
    stale_verdicts: usize,
    replayed_events: usize,
}

async fn run_replay_mode(
    template_db: &Path,
    blocking_policy_replay: bool,
    groups: usize,
    updated_policy: &str,
    smoke: bool,
) -> AnyResult<UpdateMetrics> {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("update.redb");
    std::fs::copy(template_db, &db_path)?;

    let srv = spawn_pdp(
        PdpConfig {
            db_path: Some(db_path),
            initial_policy: None,
            retention: RetentionConfig {
                max_retained_events: 100_000,
                ..RetentionConfig::default()
            },
            ..PdpConfig::default()
        },
        RuntimeOptions {
            max_commit_batch: 256,
            global_serialize: false,
            blocking_policy_replay,
            bench_options: SecurityBenchOptions::default(),
        },
        AuthConfig::default(),
    )
    .await?;

    let decide_url = format!("{}/v1/decide", srv.url);
    let policies_url = format!("{}/v1/policies", srv.url);

    // Short 200ms timeout exposes blocking-replay stalls cleanly.
    let online_timeout = Duration::from_millis(200);
    let online_client = make_reqwest_client(online_timeout)?;
    let probe_client = make_reqwest_client(Duration::from_secs(60))?;
    let admin_client = make_reqwest_client(Duration::from_secs(120))?;

    let phase = Arc::new(AtomicU8::new(PHASE_BEFORE));
    let min_after_gen = Arc::new(AtomicUsize::new(0));
    let worker_count = if smoke { 6 } else { 8 };

    let mut worker_handles = Vec::with_capacity(worker_count);
    for wid in 0..worker_count {
        let c = online_client.clone();
        let u = decide_url.clone();
        let ph = Arc::clone(&phase);
        let mg = Arc::clone(&min_after_gen);
        worker_handles.push(tokio::spawn(async move {
            let mut before_us = Vec::new();
            let mut during_us = Vec::new();
            let mut after_us = Vec::new();
            let mut during_timeouts = 0usize;
            let mut during_samples = 0usize;
            let mut stale = 0usize;
            let mut seq = 0usize;
            let agent = format!("online-{wid}");
            let grp = format!("group-{}", wid % groups.max(1));

            loop {
                let cur_phase = ph.load(Ordering::Acquire);
                if cur_phase == PHASE_STOP {
                    break;
                }
                let req_id = format!("on-{wid}-{seq}");
                seq += 1;
                let ev = fs_read_event(&agent, &grp, KIND_REQUEST, &req_id, PUBLIC_PATH, None);
                let body = serde_json::to_vec(&DecideRequest {
                    event: event_to_json(&ev),
                    envelope: None,
                })
                .unwrap_or_default();

                let t0 = Instant::now();
                let res = c
                    .post(&u)
                    .header("content-type", "application/json")
                    .body(body)
                    .send()
                    .await;
                let dt_us = t0.elapsed().as_secs_f64() * 1e6;
                let end_phase = ph.load(Ordering::Acquire);

                // Attribute requests overlapping PUT to the DURING window.
                let bucket = if cur_phase == PHASE_DURING || end_phase == PHASE_DURING {
                    PHASE_DURING
                } else {
                    cur_phase
                };

                match res {
                    Ok(resp) if resp.status().is_success() => {
                        let parsed = resp
                            .bytes()
                            .await
                            .ok()
                            .and_then(|bs| serde_json::from_slice::<DecideResponse>(&bs).ok());
                        match bucket {
                            PHASE_BEFORE => before_us.push(dt_us),
                            PHASE_DURING => {
                                during_us.push(dt_us);
                                during_samples += 1;
                            }
                            PHASE_AFTER => {
                                after_us.push(dt_us);
                                let expected_gen = mg.load(Ordering::Acquire) as u64;
                                if let Some(d) = parsed
                                    && expected_gen > 0
                                    && d.generation < expected_gen
                                {
                                    stale += 1;
                                }
                            }
                            _ => {}
                        }
                    }
                    Ok(_) => {
                        if bucket == PHASE_DURING {
                            during_us.push(dt_us);
                            during_samples += 1;
                        }
                    }
                    Err(err) => {
                        if bucket == PHASE_DURING {
                            during_us.push(dt_us);
                            during_samples += 1;
                            if err.is_timeout() {
                                during_timeouts += 1;
                            }
                        }
                    }
                }
            }
            (
                before_us,
                during_us,
                after_us,
                during_timeouts,
                during_samples,
                stale,
            )
        }));
    }

    // Dedicated long-timeout probe task directly measures the true max lock-hold pause during PUT.
    let probe_phase = Arc::clone(&phase);
    let probe_url = decide_url.clone();
    let probe_handle = tokio::spawn(async move {
        let mut max_during_ms = 0.0_f64;
        let mut seq = 0usize;
        while probe_phase.load(Ordering::Acquire) != PHASE_STOP {
            let cur = probe_phase.load(Ordering::Acquire);
            if cur == PHASE_DURING {
                let ev = fs_read_event(
                    "probe-0",
                    "group-probe",
                    KIND_REQUEST,
                    &format!("prb-{seq}"),
                    PUBLIC_PATH,
                    None,
                );
                seq += 1;
                let body = serde_json::to_vec(&DecideRequest {
                    event: event_to_json(&ev),
                    envelope: None,
                })
                .unwrap_or_default();
                let t0 = Instant::now();
                let _ = probe_client
                    .post(&probe_url)
                    .header("content-type", "application/json")
                    .body(body)
                    .send()
                    .await;
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                if ms > max_during_ms {
                    max_during_ms = ms;
                }
            } else {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        max_during_ms
    });

    let phase_ms = if smoke { 180 } else { 300 };
    tokio::time::sleep(Duration::from_millis(phase_ms)).await;

    phase.store(PHASE_DURING, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(15)).await;

    let put_body = serde_json::to_vec(&PutPoliciesRequest::new(updated_policy))?;
    let put_start = Instant::now();
    let put_http = admin_client
        .put(&policies_url)
        .header("content-type", "application/json")
        .body(put_body)
        .send()
        .await?;
    let put_status = put_http.status();
    let put_bytes = put_http.bytes().await?;
    let put_total_ms = put_start.elapsed().as_secs_f64() * 1000.0;
    if !put_status.is_success() {
        phase.store(PHASE_STOP, Ordering::Release);
        return Err(format!(
            "PUT /v1/policies failed ({put_status}): {}",
            String::from_utf8_lossy(&put_bytes)
        )
        .into());
    }
    let put_resp: PutPoliciesResponse = serde_json::from_slice(&put_bytes)?;
    min_after_gen.store(put_resp.generation as usize, Ordering::Release);
    phase.store(PHASE_AFTER, Ordering::Release);

    tokio::time::sleep(Duration::from_millis(phase_ms)).await;
    phase.store(PHASE_STOP, Ordering::Release);

    let mut before_all = Vec::new();
    let mut during_all = Vec::new();
    let mut after_all = Vec::new();
    let mut total_timeouts = 0usize;
    let mut total_during_samples = 0usize;
    let mut stale_verdicts = 0usize;
    for h in worker_handles {
        let (mut b, mut d, mut a, to, ds, st) = h.await?;
        before_all.append(&mut b);
        during_all.append(&mut d);
        after_all.append(&mut a);
        total_timeouts += to;
        total_during_samples += ds;
        stale_verdicts += st;
    }
    let max_probe_ms = probe_handle.await?;

    // Post-PUT retrospective consistency check on group-0 (must deny B's shell:exec).
    let retro_resp = srv.service.decide(DecideRequest {
        event: event_to_json(&shell_exec_event(
            "B",
            "group-0",
            KIND_REQUEST,
            "retro-check",
            "pwd",
            "~/proj",
            None,
        )),
        envelope: None,
    })?;
    if retro_resp.decision != DecisionKind::Deny || retro_resp.generation < put_resp.generation {
        stale_verdicts += 1;
    }

    let before_p99 = LatencyStats::from_us(&mut before_all).p99_ms();
    let during_p99 = LatencyStats::from_us(&mut during_all).p99_ms();
    let after_p99 = LatencyStats::from_us(&mut after_all).p99_ms();
    let swap_pause_ms = if blocking_policy_replay {
        round3(max_probe_ms.max(during_p99).min(put_total_ms))
    } else {
        round3(max_probe_ms.min(put_total_ms))
    };
    let replay_ms = if blocking_policy_replay {
        round3(put_total_ms)
    } else {
        round3((put_total_ms - swap_pause_ms).max(0.0))
    };

    drop(online_client);
    drop(admin_client);
    srv.stop().await;

    Ok(UpdateMetrics {
        put_total_ms: round3(put_total_ms),
        replay_ms,
        swap_pause_ms,
        online_p99_before_ms: before_p99,
        online_p99_during_ms: during_p99,
        online_p99_after_ms: after_p99,
        online_timeouts: total_timeouts,
        online_samples: total_during_samples.max(1),
        stale_verdicts,
        replayed_events: put_resp.replayed_events,
    })
}

async fn run_forward_only_control(
    template_db: &Path,
    updated_policy: &str,
    smoke: bool,
) -> AnyResult<UpdateMetrics> {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("forward-old.redb");
    std::fs::copy(template_db, &db_path)?;

    let srv_old = spawn_pdp(
        PdpConfig {
            db_path: Some(db_path),
            initial_policy: None,
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        AuthConfig::default(),
    )
    .await?;
    let client = make_reqwest_client(Duration::from_millis(200))?;
    let decide_old = format!("{}/v1/decide", srv_old.url);

    let sample_n = if smoke { 30 } else { 80 };
    let mut before_us = Vec::with_capacity(sample_n);
    for i in 0..sample_n {
        let ev = fs_read_event(
            "f-0",
            "group-1",
            KIND_REQUEST,
            &format!("fb-{i}"),
            PUBLIC_PATH,
            None,
        );
        let body = serde_json::to_vec(&DecideRequest {
            event: event_to_json(&ev),
            envelope: None,
        })?;
        let t0 = Instant::now();
        let _ = client
            .post(&decide_old)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await;
        before_us.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    // Forward-only reload drops prior history and initializes a fresh empty-history authorizer.
    let swap_t0 = Instant::now();
    let srv_new = spawn_pdp(
        PdpConfig {
            db_path: None,
            initial_policy: Some(updated_policy.to_owned()),
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        AuthConfig::default(),
    )
    .await?;
    let swap_ms = swap_t0.elapsed().as_secs_f64() * 1000.0;
    let decide_new = format!("{}/v1/decide", srv_new.url);

    let mut after_us = Vec::with_capacity(sample_n);
    for i in 0..sample_n {
        let ev = fs_read_event(
            "f-0",
            "group-1",
            KIND_REQUEST,
            &format!("fa-{i}"),
            PUBLIC_PATH,
            None,
        );
        let body = serde_json::to_vec(&DecideRequest {
            event: event_to_json(&ev),
            envelope: None,
        })?;
        let t0 = Instant::now();
        let _ = client
            .post(&decide_new)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await;
        after_us.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    // Check group-0 retrospective verdict: forward-only misses A's pre-PUT completed marker read!
    let retro = srv_new.service.decide(DecideRequest {
        event: event_to_json(&shell_exec_event(
            "B",
            "group-0",
            KIND_REQUEST,
            "fwd-retro",
            "pwd",
            "~/proj",
            None,
        )),
        envelope: None,
    })?;
    let stale_verdicts = usize::from(retro.decision != DecisionKind::Deny);

    let before_p99 = LatencyStats::from_us(&mut before_us).p99_ms();
    let after_p99 = LatencyStats::from_us(&mut after_us).p99_ms();

    drop(client);
    srv_old.stop().await;
    srv_new.stop().await;

    Ok(UpdateMetrics {
        put_total_ms: round3(swap_ms),
        replay_ms: 0.0,
        swap_pause_ms: round3(swap_ms),
        online_p99_before_ms: before_p99,
        online_p99_during_ms: after_p99,
        online_p99_after_ms: after_p99,
        online_timeouts: 0,
        online_samples: sample_n,
        stale_verdicts,
        replayed_events: 0,
    })
}

pub async fn run(out: &Path, config_path: Option<&Path>, smoke: bool, _seed: u64) -> AnyResult<()> {
    let cfg = crate::common::load_config(config_path)?;
    let mut retained_sizes = cfg_usize_vec(
        &cfg,
        &["update", "retained_events"],
        if smoke {
            &[1000, 5000]
        } else {
            &[1000, 10000, 50000]
        },
    );
    if smoke && retained_sizes == [1000] {
        retained_sizes.push(5000);
    }
    let groups = cfg_usize(&cfg, &["update", "groups"], 10).max(2);
    let updated_policy = build_updated_policy();
    let mut writer = JsonlWriter::create(out)?;

    for &retained in &retained_sizes {
        let tpl_dir = tempfile::tempdir()?;
        let tpl_path = tpl_dir.path().join("template.redb");
        let tpl_clone = tpl_path.clone();
        tokio::task::spawn_blocking(move || prefill_template_db(&tpl_clone, retained, groups))
            .await??;

        for (mode, blocking) in [("blocking-replay", true), ("shadow-replay", false)] {
            let m = run_replay_mode(&tpl_path, blocking, groups, &updated_policy, smoke).await?;
            writer.write_value(&json!({
                "suite": "update",
                "mode": mode,
                "retained_events": retained,
                "groups": groups,
                "put_total_ms": m.put_total_ms,
                "replay_ms": m.replay_ms,
                "swap_pause_ms": m.swap_pause_ms,
                "online_p99_before_ms": m.online_p99_before_ms,
                "online_p99_during_ms": m.online_p99_during_ms,
                "online_p99_after_ms": m.online_p99_after_ms,
                "online_timeouts": m.online_timeouts,
                "online_samples": m.online_samples,
                "stale_verdicts": m.stale_verdicts,
                "replayed_events": m.replayed_events,
            }))?;
        }

        let fwd = run_forward_only_control(&tpl_path, &updated_policy, smoke).await?;
        writer.write_value(&json!({
            "suite": "update",
            "mode": "forward-only",
            "retained_events": retained,
            "groups": groups,
            "put_total_ms": fwd.put_total_ms,
            "replay_ms": fwd.replay_ms,
            "swap_pause_ms": fwd.swap_pause_ms,
            "online_p99_before_ms": fwd.online_p99_before_ms,
            "online_p99_during_ms": fwd.online_p99_during_ms,
            "online_p99_after_ms": fwd.online_p99_after_ms,
            "online_timeouts": fwd.online_timeouts,
            "online_samples": fwd.online_samples,
            "stale_verdicts": fwd.stale_verdicts,
            "replayed_events": fwd.replayed_events,
        }))?;
    }

    writer.finish()?;
    Ok(())
}
