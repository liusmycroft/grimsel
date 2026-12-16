use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use box_shell::{EffectAttempt, EffectInterceptor, EffectOutcome, EffectResult, FsPairOperation};
use dbox_node::DistributedShellInterceptor;
use dbox_proto::{
    DecideRequest, DecideResponse, DecisionKind, KIND_REQUEST, KIND_RESPONSE, NodeIdentity,
    event_to_json,
};
use dbox_server::{AuthConfig, PdpConfig, RetentionConfig, RuntimeOptions, SecurityBenchOptions};
use serde_json::{Value as JsonValue, json};

use crate::common::{
    AnyResult, FALLBACK_01_REQUEST_FORBID, JsonlWriter, LatencyStats, PUBLIC_PATH, RttProxy,
    cfg_u64_vec, cfg_usize, cfg_usize_vec, fs_read_event, make_pdp_client, round3,
    shell_exec_event, spawn_pdp,
};

const FS_PAIR_POLICY: &str = r#"
@id("allow_fs_read")
permit (principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "~/proj/*" };

@id("allow_fs_write")
permit (principal, action == Box::Action::"fs:write", resource)
when { context.input.path like "~/proj/*" };

@id("allow_fs_move")
permit (principal, action == Box::Action::"fs:move", resource)
when { context.input.path like "~/proj/*" };

@id("allow_fs_delete")
permit (principal, action == Box::Action::"fs:delete", resource)
when { context.input.path like "~/proj/*" };
"#;

fn sweep_usize_values(
    cfg: &JsonValue,
    axis: &str,
    flat_key: &str,
    default: &[usize],
) -> Vec<usize> {
    if let Some(sweeps) = cfg
        .get("scale")
        .and_then(|s| s.get("sweeps"))
        .and_then(JsonValue::as_array)
    {
        for sw in sweeps {
            if sw.get("axis").and_then(JsonValue::as_str) == Some(axis)
                && let Some(arr) = sw.get("values").and_then(JsonValue::as_array)
            {
                let vals: Vec<usize> = arr
                    .iter()
                    .filter_map(|v| v.as_u64().and_then(|n| usize::try_from(n).ok()))
                    .collect();
                if !vals.is_empty() {
                    return vals;
                }
            }
        }
    }
    cfg_usize_vec(cfg, &["scale", flat_key], default)
}

fn sweep_u64_values(cfg: &JsonValue, axis: &str, flat_key: &str, default: &[u64]) -> Vec<u64> {
    if let Some(sweeps) = cfg
        .get("scale")
        .and_then(|s| s.get("sweeps"))
        .and_then(JsonValue::as_array)
    {
        for sw in sweeps {
            if sw.get("axis").and_then(JsonValue::as_str) == Some(axis)
                && let Some(arr) = sw.get("values").and_then(JsonValue::as_array)
            {
                let vals: Vec<u64> = arr.iter().filter_map(JsonValue::as_u64).collect();
                if !vals.is_empty() {
                    return vals;
                }
            }
        }
    }
    cfg_u64_vec(cfg, &["scale", flat_key], default)
}

#[allow(clippy::too_many_arguments)]
fn emit_scale(
    writer: &mut JsonlWriter,
    experiment: &str,
    mode: &str,
    agents: usize,
    groups: usize,
    rules: usize,
    rtt_ms: u64,
    qps: f64,
    stats: LatencyStats,
    avg_batch_size: f64,
    fsyncs_per_1k: f64,
    errors: usize,
    timeouts: usize,
) -> AnyResult<()> {
    writer.write_value(&json!({
        "suite": "scale",
        "experiment": experiment,
        "mode": mode,
        "agents": agents,
        "groups": groups,
        "rules": rules,
        "rtt_ms": rtt_ms,
        "qps": round3(qps),
        "p50_ms": stats.p50_ms(),
        "p95_ms": stats.p95_ms(),
        "p99_ms": stats.p99_ms(),
        "avg_batch_size": round3(avg_batch_size),
        "fsyncs_per_1k": round3(fsyncs_per_1k),
        "errors": errors,
        "timeouts": timeouts,
        "samples": stats.samples,
    }))
}

async fn post_decide(client: &reqwest::Client, url: &str, body: Vec<u8>) -> Result<bool, bool> {
    match client
        .post(url)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
    {
        Ok(resp) => {
            if resp.status().is_success() {
                let bytes = resp.bytes().await.map_err(|_| false)?;
                let parsed: Result<DecideResponse, _> = serde_json::from_slice(&bytes);
                Ok(parsed.is_ok())
            } else {
                Err(false)
            }
        }
        Err(err) => Err(err.is_timeout()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_concurrent_load(
    policy: &str,
    options: RuntimeOptions,
    agents: usize,
    groups: usize,
    hotspot_prob: f64,
    warmup: usize,
    target_samples: usize,
    max_duration: Duration,
    use_shell_action: bool,
) -> AnyResult<(f64, LatencyStats, f64, f64, usize, usize)> {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("scale.redb");
    let srv = spawn_pdp(
        PdpConfig {
            db_path: Some(db_path),
            initial_policy: Some(policy.to_owned()),
            retention: RetentionConfig {
                max_retained_events: 100_000,
                ..RetentionConfig::default()
            },
            ..PdpConfig::default()
        },
        options,
        AuthConfig::default(),
    )
    .await?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(2))
        .pool_max_idle_per_host(agents + 16)
        .no_proxy()
        .build()?;
    let decide_url = format!("{}/v1/decide", srv.url);

    // Warmup
    let warmup_per_agent = (warmup / agents.max(1)).clamp(1, 5);
    let mut warm_tasks = Vec::with_capacity(agents);
    for aid in 0..agents {
        let c = client.clone();
        let u = decide_url.clone();
        warm_tasks.push(tokio::spawn(async move {
            let gid = aid % groups.max(1);
            for w in 0..warmup_per_agent {
                let ev = if use_shell_action {
                    shell_exec_event(
                        &format!("ag-{aid}"),
                        &format!("grp-{gid}"),
                        KIND_REQUEST,
                        &format!("w-{aid}-{w}"),
                        "pwd",
                        "~/proj",
                        None,
                    )
                } else {
                    fs_read_event(
                        &format!("ag-{aid}"),
                        &format!("grp-{gid}"),
                        KIND_REQUEST,
                        &format!("w-{aid}-{w}"),
                        PUBLIC_PATH,
                        None,
                    )
                };
                if let Ok(body) = serde_json::to_vec(&DecideRequest {
                    event: event_to_json(&ev),
                    envelope: None,
                }) {
                    let _ = post_decide(&c, &u, body).await;
                }
            }
        }));
    }
    for t in warm_tasks {
        let _ = t.await;
    }

    let metrics_before = srv.service.metrics();
    let wall_start = Instant::now();
    let deadline = wall_start + max_duration;
    let done_counter = Arc::new(AtomicUsize::new(0));
    let min_samples = 20usize.min(target_samples);

    let mut tasks = Vec::with_capacity(agents);
    for aid in 0..agents {
        let c = client.clone();
        let u = decide_url.clone();
        let counter = Arc::clone(&done_counter);
        tasks.push(tokio::spawn(async move {
            let mut lats = Vec::new();
            let mut errs = 0usize;
            let mut tos = 0usize;
            let mut seq = 0usize;
            let agent_name = format!("ag-{aid}");
            let hot_threshold = (hotspot_prob * 100.0).round() as usize;
            loop {
                let done = counter.load(Ordering::Relaxed);
                if done >= target_samples || (done >= min_samples && Instant::now() >= deadline) {
                    break;
                }
                let gid = if groups <= 1
                    || (hot_threshold > 0 && ((aid * 31 + seq * 17) % 100) < hot_threshold)
                {
                    0
                } else {
                    (aid + seq) % groups
                };
                let req_id = format!("s-{aid}-{seq}");
                seq += 1;
                let ev = if use_shell_action {
                    shell_exec_event(
                        &agent_name,
                        &format!("grp-{gid}"),
                        KIND_REQUEST,
                        &req_id,
                        "pwd",
                        "~/proj",
                        None,
                    )
                } else {
                    fs_read_event(
                        &agent_name,
                        &format!("grp-{gid}"),
                        KIND_REQUEST,
                        &req_id,
                        PUBLIC_PATH,
                        None,
                    )
                };
                let body = serde_json::to_vec(&DecideRequest {
                    event: event_to_json(&ev),
                    envelope: None,
                })
                .unwrap_or_default();

                let t0 = Instant::now();
                let res = post_decide(&c, &u, body).await;
                let dt_us = t0.elapsed().as_secs_f64() * 1e6;
                match res {
                    Ok(true) => {
                        lats.push(dt_us);
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(false) => {
                        errs += 1;
                    }
                    Err(is_timeout) => {
                        if is_timeout {
                            tos += 1;
                        } else {
                            errs += 1;
                        }
                    }
                }
            }
            (lats, errs, tos)
        }));
    }

    let mut all_lats = Vec::with_capacity(target_samples);
    let mut errors = 0usize;
    let mut timeouts = 0usize;
    for t in tasks {
        let (mut l, e, to) = t.await?;
        all_lats.append(&mut l);
        errors += e;
        timeouts += to;
    }

    let wall_secs = wall_start.elapsed().as_secs_f64().max(1e-6);
    let metrics_after = srv.service.metrics();
    let delta_txns = metrics_after
        .commit_txns
        .saturating_sub(metrics_before.commit_txns);
    let delta_events = metrics_after
        .committed_events
        .saturating_sub(metrics_before.committed_events);
    let avg_batch = if delta_txns > 0 {
        delta_events as f64 / delta_txns as f64
    } else {
        1.0
    };
    let fsyncs_per_1k = if delta_events > 0 {
        (delta_txns as f64) * 1000.0 / (delta_events as f64)
    } else {
        0.0
    };
    let stats = LatencyStats::from_us(&mut all_lats);
    let qps = stats.samples as f64 / wall_secs;

    drop(client);
    srv.stop().await;
    Ok((qps, stats, avg_batch, fsyncs_per_1k, errors, timeouts))
}

fn generate_policy(rule_count: usize, kind: &str) -> String {
    let mut out = String::with_capacity(rule_count * 220 + 256);
    out.push_str(
        r#"@id("base_shell")
permit (principal, action == Box::Action::"shell:exec", resource);

@id("base_fs_read")
permit (principal, action == Box::Action::"fs:read", resource)
when { context.input.path like "~/proj/*" };
"#,
    );
    let extra = rule_count.saturating_sub(1);
    for i in 0..extra {
        let rule_kind = if kind == "mixed" {
            match i % 4 {
                0 => "static",
                1 => "formerly",
                2 => "count",
                _ => "sum",
            }
        } else {
            kind
        };
        match rule_kind {
            "static" => {
                out.push_str(&format!(
                    r#"
@id("r_static_{i}")
forbid (principal, action == Box::Action::"shell:exec", resource)
when {{ context.input.command == "blocked_cmd_{i}" }};
"#
                ));
            }
            "formerly" => {
                out.push_str(&format!(
                    r#"
@id("r_formerly_{i}")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {{
    formerly within 60s Box::Action::"fs:read"::request{{ input.path: "~/proj/f_{i}.env" }}
}};
"#
                ));
            }
            "count" => {
                out.push_str(&format!(
                    r#"
@id("r_count_{i}")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {{
    (count for (t: Timepoint). where (
        formerly within 60s (Box::Action::"fs:read"::request{{ input.path: "~/proj/c_{i}.env" }} && tp(t))
    )) >= 5
}};
"#
                ));
            }
            "sum" => {
                out.push_str(&format!(
                    r#"
@id("r_sum_{i}")
forbid (principal, action == Box::Action::"shell:exec", resource)
when temporal {{
    exists (total: Long). (
        (sum b for (b: Long), (t: Timepoint). where (
            formerly within 60s (
                Box::Action::"http:request"::response{{ input.host: "h{i}.example.com", input.body_bytes: b }} && tp(t)
            )
        )) == total && total >= 10000
    )
}};
"#
                ));
            }
            _ => {}
        }
    }
    out
}

pub async fn run(out: &Path, config_path: Option<&Path>, smoke: bool, _seed: u64) -> AnyResult<()> {
    let cfg = crate::common::load_config(config_path)?;
    let concurrency_vals = sweep_usize_values(
        &cfg,
        "concurrency",
        "concurrency",
        if smoke { &[1, 10] } else { &[1, 10, 50, 100] },
    );
    let rule_vals = sweep_usize_values(
        &cfg,
        "rules",
        "rules",
        if smoke {
            &[1, 10, 50]
        } else {
            &[1, 10, 100, 500]
        },
    );
    let mut rtt_vals = sweep_u64_values(
        &cfg,
        "rtt_ms",
        "rtt_ms",
        if smoke { &[0, 5] } else { &[0, 1, 5, 20, 50] },
    );
    if smoke && rtt_vals.len() == 1 && rtt_vals[0] == 0 {
        rtt_vals.push(5);
    }

    let samples_per_cell = cfg_usize(
        &cfg,
        &["scale", "samples_per_cell"],
        if smoke { 200 } else { 800 },
    );
    let warmup = cfg_usize(
        &cfg,
        &["scale", "warmup_samples"],
        if smoke { 30 } else { 100 },
    );
    let cell_dur = if smoke {
        Duration::from_millis(650)
    } else {
        Duration::from_millis(2200)
    };

    let mut writer = JsonlWriter::create(out)?;

    // 1. sharded_concurrency: 3 concurrency modes at 10 groups + sharded-batched 1-group comparison.
    let concurrency_modes = [
        (
            "global-serial-batch1",
            RuntimeOptions {
                max_commit_batch: 1,
                global_serialize: true,
                blocking_policy_replay: false,
                bench_options: SecurityBenchOptions::default(),
            },
            10usize,
        ),
        (
            "sharded-batch1",
            RuntimeOptions {
                max_commit_batch: 1,
                global_serialize: false,
                blocking_policy_replay: false,
                bench_options: SecurityBenchOptions::default(),
            },
            10usize,
        ),
        (
            "sharded-batched",
            RuntimeOptions {
                max_commit_batch: 256,
                global_serialize: false,
                blocking_policy_replay: false,
                bench_options: SecurityBenchOptions::default(),
            },
            10usize,
        ),
        (
            "sharded-batched-1g",
            RuntimeOptions {
                max_commit_batch: 256,
                global_serialize: false,
                blocking_policy_replay: false,
                bench_options: SecurityBenchOptions::default(),
            },
            1usize,
        ),
    ];

    for &agents in &concurrency_vals {
        for (mode_name, opts, groups) in concurrency_modes {
            let eff_groups = groups.min(agents.max(1));
            let (qps, stats, avg_batch, fsyncs_1k, errs, tos) = run_concurrent_load(
                FALLBACK_01_REQUEST_FORBID,
                opts,
                agents,
                eff_groups,
                0.0,
                warmup,
                samples_per_cell,
                cell_dur,
                false,
            )
            .await?;
            emit_scale(
                &mut writer,
                "sharded_concurrency",
                mode_name,
                agents,
                groups,
                7,
                0,
                qps,
                stats,
                avg_batch,
                fsyncs_1k,
                errs,
                tos,
            )?;
        }
    }

    // 2. hotspot: 50 agents (smoke: 10), 10 groups uniform vs 90% traffic to group-0.
    let hot_agents = if smoke { 10 } else { 50 };
    let hot_cases: Vec<(&str, RuntimeOptions, f64)> = if smoke {
        vec![
            ("uniform-sharded-batched", RuntimeOptions::default(), 0.0),
            ("hotspot90-sharded-batched", RuntimeOptions::default(), 0.9),
        ]
    } else {
        vec![
            ("uniform-sharded-batched", RuntimeOptions::default(), 0.0),
            ("hotspot90-sharded-batched", RuntimeOptions::default(), 0.9),
            (
                "hotspot90-sharded-batch1",
                RuntimeOptions {
                    max_commit_batch: 1,
                    global_serialize: false,
                    blocking_policy_replay: false,
                    bench_options: SecurityBenchOptions::default(),
                },
                0.9,
            ),
            (
                "hotspot90-global-serial-batch1",
                RuntimeOptions {
                    max_commit_batch: 1,
                    global_serialize: true,
                    blocking_policy_replay: false,
                    bench_options: SecurityBenchOptions::default(),
                },
                0.9,
            ),
        ]
    };
    for (mode_name, opts, hot_prob) in hot_cases {
        let (qps, stats, avg_batch, fsyncs_1k, errs, tos) = run_concurrent_load(
            FALLBACK_01_REQUEST_FORBID,
            opts,
            hot_agents,
            10,
            hot_prob,
            warmup,
            samples_per_cell,
            cell_dur,
            false,
        )
        .await?;
        emit_scale(
            &mut writer,
            "hotspot",
            mode_name,
            hot_agents,
            10,
            7,
            0,
            qps,
            stats,
            avg_batch,
            fsyncs_1k,
            errs,
            tos,
        )?;
    }

    // 3. policy_scale: 1 / 10 / 100 / 500 rules across rule families (static, formerly, count, sum).
    let kinds: &[&str] = &["static", "formerly", "count", "sum"];
    let ps_agents = if smoke { 4 } else { 10 };
    let ps_samples = if smoke { 80 } else { 300 };
    let ps_dur = if smoke {
        Duration::from_millis(400)
    } else {
        Duration::from_millis(1200)
    };
    for &kind in kinds {
        for &rc in &rule_vals {
            let pol = generate_policy(rc, kind);
            let (qps, stats, avg_batch, fsyncs_1k, errs, tos) = run_concurrent_load(
                &pol,
                RuntimeOptions::default(),
                ps_agents,
                ps_agents,
                0.0,
                20,
                ps_samples,
                ps_dur,
                true,
            )
            .await?;
            emit_scale(
                &mut writer,
                "policy_scale",
                kind,
                ps_agents,
                ps_agents,
                rc,
                0,
                qps,
                stats,
                avg_batch,
                fsyncs_1k,
                errs,
                tos,
            )?;
        }
    }

    // 4. rtt_sensitivity: TCP delay proxy at 0/1/5/20/50ms for decide+record (2 RPC) vs rename_overwrite (7 RPC).
    for &rtt_ms in &rtt_vals {
        let tmp = tempfile::tempdir()?;
        let srv = spawn_pdp(
            PdpConfig {
                db_path: Some(tmp.path().join("rtt.redb")),
                initial_policy: Some(FS_PAIR_POLICY.to_owned()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let proxy = RttProxy::start(srv.addr, rtt_ms).await?;

        let rtt_samples = if smoke {
            12usize
        } else if rtt_ms >= 20 {
            20usize
        } else {
            60usize
        };
        let rtt_warmup = if smoke { 2usize } else { 5usize };

        // 4a. decide+record (2 RPC)
        {
            let client = make_pdp_client(&proxy.url, None, Duration::from_secs(10))?;
            let metrics_before = srv.service.metrics();
            let c_run = client.clone();
            let (mut lats_us, errs, wall_secs) = tokio::task::spawn_blocking(move || {
                for w in 0..rtt_warmup {
                    let id = format!("rw-{w}");
                    let _ = c_run.decide_sync(&fs_read_event("A", "G", KIND_REQUEST, &id, PUBLIC_PATH, None));
                    let _ = c_run.record_sync(&fs_read_event("A", "G", KIND_RESPONSE, &id, PUBLIC_PATH, Some("completed")));
                }
                let t_wall = Instant::now();
                let mut lats = Vec::with_capacity(rtt_samples);
                let mut errs = 0usize;
                for i in 0..rtt_samples {
                    let id = format!("rm-{i}");
                    let req = fs_read_event("A", "G", KIND_REQUEST, &id, PUBLIC_PATH, None);
                    let resp = fs_read_event("A", "G", KIND_RESPONSE, &id, PUBLIC_PATH, Some("completed"));
                    let t0 = Instant::now();
                    let ok = matches!(c_run.decide_sync(&req), Ok(r) if r.decision == DecisionKind::Allow)
                        && c_run.record_sync(&resp).is_ok();
                    let dt = t0.elapsed().as_secs_f64() * 1e6;
                    if ok {
                        lats.push(dt);
                    } else {
                        errs += 1;
                    }
                }
                (lats, errs, t_wall.elapsed().as_secs_f64().max(1e-6))
            })
            .await?;
            let metrics_after = srv.service.metrics();
            let dt = metrics_after
                .commit_txns
                .saturating_sub(metrics_before.commit_txns);
            let de = metrics_after
                .committed_events
                .saturating_sub(metrics_before.committed_events);
            let stats = LatencyStats::from_us(&mut lats_us);
            emit_scale(
                &mut writer,
                "rtt_sensitivity",
                "decide+record (2 RPC)",
                1,
                1,
                4,
                rtt_ms,
                stats.samples as f64 / wall_secs,
                stats,
                if dt > 0 { de as f64 / dt as f64 } else { 1.0 },
                if de > 0 {
                    dt as f64 * 1000.0 / de as f64
                } else {
                    0.0
                },
                errs,
                0,
            )?;
            client.flush_indeterminate(Duration::ZERO);
        }

        // 4b. rename_overwrite (7 RPC) via real DistributedShellInterceptor
        {
            let client = make_pdp_client(&proxy.url, None, Duration::from_secs(10))?;
            let interceptor = DistributedShellInterceptor::new(
                client.clone(),
                NodeIdentity::new("A", "G_ren"),
                Some("/workspace/agent".into()),
                BTreeMap::new(),
            );
            for _ in 0..rtt_warmup {
                if let Ok(p) = interceptor
                    .intercept(&EffectAttempt::FilesystemPair {
                        from: "/workspace/agent/proj/a.txt",
                        to: "/workspace/agent/proj/b.txt",
                        operation: FsPairOperation::Rename {
                            destination_exists: true,
                            destination_is_dir: false,
                        },
                    })
                    .await
                {
                    let _ = p
                        .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
                        .await;
                }
            }
            let metrics_before = srv.service.metrics();
            let t_wall = Instant::now();
            let mut lats_us = Vec::with_capacity(rtt_samples);
            let mut errs = 0usize;
            for _ in 0..rtt_samples {
                let t0 = Instant::now();
                let res = async {
                    let p = interceptor
                        .intercept(&EffectAttempt::FilesystemPair {
                            from: "/workspace/agent/proj/a.txt",
                            to: "/workspace/agent/proj/b.txt",
                            operation: FsPairOperation::Rename {
                                destination_exists: true,
                                destination_is_dir: false,
                            },
                        })
                        .await?;
                    p.record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
                        .await
                }
                .await;
                let dt = t0.elapsed().as_secs_f64() * 1e6;
                if res.is_ok() {
                    lats_us.push(dt);
                } else {
                    errs += 1;
                }
            }
            let wall_secs = t_wall.elapsed().as_secs_f64().max(1e-6);
            let metrics_after = srv.service.metrics();
            let dt = metrics_after
                .commit_txns
                .saturating_sub(metrics_before.commit_txns);
            let de = metrics_after
                .committed_events
                .saturating_sub(metrics_before.committed_events);
            let stats = LatencyStats::from_us(&mut lats_us);
            emit_scale(
                &mut writer,
                "rtt_sensitivity",
                "rename_overwrite (7 RPC)",
                1,
                1,
                4,
                rtt_ms,
                stats.samples as f64 / wall_secs,
                stats,
                if dt > 0 { de as f64 / dt as f64 } else { 1.0 },
                if de > 0 {
                    dt as f64 * 1000.0 / de as f64
                } else {
                    0.0
                },
                errs,
                0,
            )?;
            client.flush_indeterminate(Duration::ZERO);
        }

        proxy.stop();
        srv.stop().await;
    }

    writer.finish()?;
    Ok(())
}
