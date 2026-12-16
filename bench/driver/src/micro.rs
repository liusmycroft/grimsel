use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use box_shell::{
    EffectAttempt, EffectInterceptor, EffectOutcome, EffectResult, FsOperation, FsPairOperation,
};
use dbox_node::DistributedShellInterceptor;
use dbox_proto::{
    DecideRequest, DecisionKind, KIND_REQUEST, KIND_RESPONSE, NodeIdentity, RecordRequest,
    event_from_json, event_to_json,
};
use dbox_server::{AuthConfig, PdpConfig, PdpService, RuntimeOptions, ScopedToken};
use serde_json::json;

use crate::common::{
    AnyResult, ENV_PATH, FALLBACK_01_REQUEST_FORBID, JsonlWriter, LatencyStats, PUBLIC_PATH,
    cfg_usize, cfg_usize_vec, fs_read_event, make_pdp_client, shell_exec_event, spawn_pdp,
    spawn_pdp_with_counter,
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

#[allow(clippy::too_many_arguments)]
fn emit_micro(
    writer: &mut JsonlWriter,
    experiment: &str,
    label: &str,
    payload_bytes: usize,
    scoped_tokens: usize,
    rpc_count: usize,
    latencies_us: &mut [f64],
    errors: usize,
) -> AnyResult<()> {
    let stats = LatencyStats::from_us(latencies_us);
    writer.write_value(&json!({
        "suite": "micro",
        "experiment": experiment,
        "label": label,
        "payload_bytes": payload_bytes,
        "scoped_tokens": scoped_tokens,
        "rpc_count": rpc_count,
        "samples": stats.samples,
        "p50_us": stats.p50_us,
        "p95_us": stats.p95_us,
        "p99_us": stats.p99_us,
        "mean_us": stats.mean_us,
        "errors": errors,
    }))
}

fn run_sync_bench(
    warmup: usize,
    samples: usize,
    mut f: impl FnMut(usize) -> bool,
) -> (Vec<f64>, usize) {
    for i in 0..warmup {
        let _ = f(i);
    }
    let mut vals = Vec::with_capacity(samples);
    let mut errors = 0usize;
    for i in 0..samples {
        let t0 = Instant::now();
        let ok = f(warmup + i);
        let dt = t0.elapsed().as_secs_f64() * 1e6;
        if ok {
            vals.push(dt);
        } else {
            errors += 1;
        }
    }
    (vals, errors)
}

pub async fn run(out: &Path, config_path: Option<&Path>, smoke: bool, _seed: u64) -> AnyResult<()> {
    let cfg = crate::common::load_config(config_path)?;
    let default_samples = if smoke { 120 } else { 500 };
    let default_warmup = if smoke { 30 } else { 100 };
    let samples = cfg_usize(&cfg, &["micro", "samples"], default_samples);
    let warmup = cfg_usize(&cfg, &["micro", "warmup_samples"], default_warmup);
    let disk_samples = samples.min(if smoke { 80 } else { 300 });
    let disk_warmup = warmup.min(if smoke { 20 } else { 50 });
    let payload_sizes = cfg_usize_vec(
        &cfg,
        &["micro", "payload_bytes"],
        if smoke {
            &[512, 4096]
        } else {
            &[512, 4096, 32768]
        },
    );
    let token_counts = cfg_usize_vec(
        &cfg,
        &["micro", "scoped_tokens"],
        if smoke { &[1, 100] } else { &[1, 100, 1000] },
    );
    let fs_pair_reps = cfg_usize(
        &cfg,
        &["micro", "fs_pair_reps"],
        if smoke { 20 } else { 80 },
    );

    let mut writer = JsonlWriter::create(out)?;

    // 1. payload_encode: event_to_json + event_from_json at configured payload sizes.
    for target_bytes in payload_sizes {
        let base_ev = shell_exec_event("A", "G", KIND_REQUEST, "codec-0", "echo ", "~/proj", None);
        let base_len = event_to_json(&base_ev).to_string().len();
        // `build_event` writes input.command into both `logged` and `request_context` (2x bytes).
        let pad_len = target_bytes.saturating_sub(base_len) / 2;
        let cmd = format!("echo {}", "a".repeat(pad_len));
        let ev = shell_exec_event("A", "G", KIND_REQUEST, "codec-1", &cmd, "~/proj", None);
        let actual_len = event_to_json(&ev).to_string().len();

        let (mut vals, errs) = run_sync_bench(warmup, samples, |i| {
            let j = event_to_json(black_box(&ev));
            let decoded = event_from_json(black_box(&j), 1_700_000_000_000_000_000 + i as i64);
            decoded.is_ok()
        });
        let label = if target_bytes >= 1024 && target_bytes % 1024 == 0 {
            format!("codec_{}KB", target_bytes / 1024)
        } else {
            format!("codec_{target_bytes}B")
        };
        emit_micro(
            &mut writer,
            "payload_encode",
            &label,
            actual_len,
            0,
            0,
            &mut vals,
            errs,
        )?;
    }

    // 2. inproc: ephemeral vs persistent redb (allow / deny) + record (first / dedupe).
    {
        let allow_json = event_to_json(&fs_read_event(
            "A",
            "G",
            KIND_REQUEST,
            "ip-allow",
            PUBLIC_PATH,
            None,
        ));
        let deny_json = event_to_json(&fs_read_event(
            "A",
            "G_deny",
            KIND_REQUEST,
            "ip-deny",
            ENV_PATH,
            None,
        ));
        let allow_bytes = allow_json.to_string().len();
        let deny_bytes = deny_json.to_string().len();

        // Ephemeral in-process
        let mem_pdp = PdpService::open(PdpConfig {
            db_path: None,
            initial_policy: Some(FALLBACK_01_REQUEST_FORBID.to_owned()),
            ..PdpConfig::default()
        })?;
        let (mut vals, errs) = run_sync_bench(warmup, samples, |i| {
            let ev = event_to_json(&fs_read_event(
                "A",
                "G",
                KIND_REQUEST,
                &format!("ma-{i}"),
                PUBLIC_PATH,
                None,
            ));
            matches!(mem_pdp.decide(DecideRequest::new(ev)), Ok(r) if r.decision == DecisionKind::Allow)
        });
        emit_micro(
            &mut writer,
            "inproc",
            "inproc_mem_allow",
            allow_bytes,
            0,
            1,
            &mut vals,
            errs,
        )?;

        let (mut vals, errs) = run_sync_bench(warmup, samples, |i| {
            let ev = event_to_json(&fs_read_event(
                "A",
                "G_deny",
                KIND_REQUEST,
                &format!("md-{i}"),
                ENV_PATH,
                None,
            ));
            matches!(mem_pdp.decide(DecideRequest::new(ev)), Ok(r) if r.decision == DecisionKind::Deny)
        });
        emit_micro(
            &mut writer,
            "inproc",
            "inproc_mem_deny",
            deny_bytes,
            0,
            1,
            &mut vals,
            errs,
        )?;

        // Persistent redb in-process
        let tmp = tempfile::tempdir()?;
        let redb_pdp = PdpService::open(PdpConfig {
            db_path: Some(tmp.path().join("inproc.redb")),
            initial_policy: Some(FALLBACK_01_REQUEST_FORBID.to_owned()),
            ..PdpConfig::default()
        })?;
        let (mut vals, errs) = run_sync_bench(disk_warmup, disk_samples, |i| {
            let ev = event_to_json(&fs_read_event(
                "A",
                "G",
                KIND_REQUEST,
                &format!("da-{i}"),
                PUBLIC_PATH,
                None,
            ));
            matches!(redb_pdp.decide(DecideRequest::new(ev)), Ok(r) if r.decision == DecisionKind::Allow)
        });
        emit_micro(
            &mut writer,
            "inproc",
            "inproc_redb_allow",
            allow_bytes,
            0,
            1,
            &mut vals,
            errs,
        )?;

        let (mut vals, errs) = run_sync_bench(disk_warmup, disk_samples, |i| {
            let ev = event_to_json(&fs_read_event(
                "A",
                "G_deny",
                KIND_REQUEST,
                &format!("dd-{i}"),
                ENV_PATH,
                None,
            ));
            matches!(redb_pdp.decide(DecideRequest::new(ev)), Ok(r) if r.decision == DecisionKind::Deny)
        });
        emit_micro(
            &mut writer,
            "inproc",
            "inproc_redb_deny",
            deny_bytes,
            0,
            1,
            &mut vals,
            errs,
        )?;

        // Record: first insert vs duplicate dedupe hit
        let rec_sample = event_to_json(&fs_read_event(
            "A",
            "G_rec",
            KIND_RESPONSE,
            "rec-0",
            PUBLIC_PATH,
            Some("completed"),
        ));
        let rec_bytes = rec_sample.to_string().len();
        let (mut vals, errs) = run_sync_bench(disk_warmup, disk_samples, |i| {
            let ev = event_to_json(&fs_read_event(
                "A",
                "G_rec",
                KIND_RESPONSE,
                &format!("rf-{i}"),
                PUBLIC_PATH,
                Some("completed"),
            ));
            redb_pdp.record(RecordRequest::new(ev)).is_ok()
        });
        emit_micro(
            &mut writer,
            "inproc",
            "inproc_rec_first",
            rec_bytes,
            0,
            1,
            &mut vals,
            errs,
        )?;

        let dup_ev = event_to_json(&fs_read_event(
            "A",
            "G_rec",
            KIND_RESPONSE,
            "dup-fixed",
            PUBLIC_PATH,
            Some("completed"),
        ));
        let _ = redb_pdp.record(RecordRequest {
            event: dup_ev.clone(),
            envelope: None,
        })?;
        let (mut vals, errs) = run_sync_bench(warmup, samples, |_| {
            redb_pdp
                .record(RecordRequest {
                    event: dup_ev.clone(),
                    envelope: None,
                })
                .is_ok()
        });
        emit_micro(
            &mut writer,
            "inproc",
            "inproc_rec_dedupe",
            rec_bytes,
            0,
            1,
            &mut vals,
            errs,
        )?;
    }

    // 3. loopback_http: real Axum HTTP PdpClient::decide_sync & record_sync.
    {
        let tmp = tempfile::tempdir()?;
        let srv = spawn_pdp(
            PdpConfig {
                db_path: Some(tmp.path().join("http.redb")),
                initial_policy: Some(FALLBACK_01_REQUEST_FORBID.to_owned()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let url = srv.url.clone();
        let client = make_pdp_client(&url, None, Duration::from_secs(5))?;
        let payload_len = event_to_json(&fs_read_event(
            "A",
            "G",
            KIND_REQUEST,
            "h-0",
            PUBLIC_PATH,
            None,
        ))
        .to_string()
        .len();

        let c_allow = client.clone();
        let (mut vals, errs) = tokio::task::spawn_blocking(move || {
            run_sync_bench(disk_warmup, disk_samples, |i| {
                let ev = fs_read_event(
                    "A",
                    "G",
                    KIND_REQUEST,
                    &format!("ha-{i}"),
                    PUBLIC_PATH,
                    None,
                );
                matches!(c_allow.decide_sync(&ev), Ok(r) if r.decision == DecisionKind::Allow)
            })
        })
        .await?;
        emit_micro(
            &mut writer,
            "loopback_http",
            "http_decide_allow",
            payload_len,
            0,
            1,
            &mut vals,
            errs,
        )?;

        let c_deny = client.clone();
        let (mut vals, errs) = tokio::task::spawn_blocking(move || {
            run_sync_bench(disk_warmup, disk_samples, |i| {
                let ev = fs_read_event(
                    "A",
                    "G_deny",
                    KIND_REQUEST,
                    &format!("hd-{i}"),
                    ENV_PATH,
                    None,
                );
                matches!(c_deny.decide_sync(&ev), Ok(r) if r.decision == DecisionKind::Deny)
            })
        })
        .await?;
        emit_micro(
            &mut writer,
            "loopback_http",
            "http_decide_deny",
            payload_len,
            0,
            1,
            &mut vals,
            errs,
        )?;

        let c_rec = client.clone();
        let rec_len = event_to_json(&fs_read_event(
            "A",
            "G",
            KIND_RESPONSE,
            "hr-0",
            PUBLIC_PATH,
            Some("completed"),
        ))
        .to_string()
        .len();
        let (mut vals, errs) = tokio::task::spawn_blocking(move || {
            run_sync_bench(disk_warmup, disk_samples, |i| {
                let ev = fs_read_event(
                    "A",
                    "G",
                    KIND_RESPONSE,
                    &format!("hr-{i}"),
                    PUBLIC_PATH,
                    Some("completed"),
                );
                c_rec.record_sync(&ev).is_ok()
            })
        })
        .await?;
        emit_micro(
            &mut writer,
            "loopback_http",
            "http_record",
            rec_len,
            0,
            1,
            &mut vals,
            errs,
        )?;

        client.flush_indeterminate(Duration::ZERO);
        srv.stop().await;
    }

    // 4. scoped_tokens: 1 / 100 / 1000 ScopedToken linear constant-time scan cost on loopback HTTP.
    let tok_samples = cfg_usize(&cfg, &["micro", "scoped_token_samples"], samples);
    for count in token_counts {
        let mut scoped_tokens = Vec::with_capacity(count);
        for i in 0..count {
            scoped_tokens.push(ScopedToken {
                token: format!("scoped-tok-{i:06}-secret-material"),
                agent_id: format!("agent-{i}"),
                group_id: format!("group-{}", i % 10),
            });
        }
        let target_idx = count.saturating_sub(1);
        let target_tok = scoped_tokens[target_idx].token.clone();
        let target_agent = scoped_tokens[target_idx].agent_id.clone();
        let target_group = scoped_tokens[target_idx].group_id.clone();

        let auth = AuthConfig {
            admin_token: Some("adm-micro-secret".to_owned()),
            node_token: None,
            scoped_tokens,
        };
        let srv = spawn_pdp(
            PdpConfig {
                db_path: None,
                initial_policy: Some(FALLBACK_01_REQUEST_FORBID.to_owned()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            auth,
        )
        .await?;
        let client = make_pdp_client(&srv.url, Some(&target_tok), Duration::from_secs(5))?;
        let payload_len = event_to_json(&fs_read_event(
            &target_agent,
            &target_group,
            KIND_REQUEST,
            "st-0",
            PUBLIC_PATH,
            None,
        ))
        .to_string()
        .len();

        let c_tok = client.clone();
        let ag = target_agent.clone();
        let grp = target_group.clone();
        let (mut vals, errs) = tokio::task::spawn_blocking(move || {
            run_sync_bench(warmup, tok_samples, |i| {
                let ev = fs_read_event(
                    &ag,
                    &grp,
                    KIND_REQUEST,
                    &format!("st-{i}"),
                    PUBLIC_PATH,
                    None,
                );
                matches!(c_tok.decide_sync(&ev), Ok(r) if r.decision == DecisionKind::Allow)
            })
        })
        .await?;
        emit_micro(
            &mut writer,
            "scoped_tokens",
            &format!("tokens_{count}"),
            payload_len,
            count,
            1,
            &mut vals,
            errs,
        )?;

        client.flush_indeterminate(Duration::ZERO);
        srv.stop().await;
    }

    // 5. fs_pair: real DistributedShellInterceptor driving 4 ops with exact server RPC counts (2/4/5/7).
    {
        let (srv, rpc_counter) = spawn_pdp_with_counter(
            PdpConfig {
                db_path: None,
                initial_policy: Some(FS_PAIR_POLICY.to_owned()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let client = make_pdp_client(&srv.url, None, Duration::from_secs(5))?;
        let interceptor = DistributedShellInterceptor::new(
            client.clone(),
            NodeIdentity::new("A", "G_fs"),
            Some("/workspace/agent".into()),
            BTreeMap::new(),
        );

        enum FsCase {
            Read,
            Symlink,
            RenameNew,
            RenameOverwrite,
        }
        let cases = [
            ("read_content", FsCase::Read, 2usize),
            ("symlink", FsCase::Symlink, 4usize),
            ("rename_new", FsCase::RenameNew, 5usize),
            ("rename_overwrite", FsCase::RenameOverwrite, 7usize),
        ];

        for (label, kind, expected_rpcs) in cases {
            // Warmup
            for _ in 0..5 {
                let permit = match kind {
                    FsCase::Read => {
                        interceptor
                            .intercept(&EffectAttempt::Filesystem {
                                path: "/workspace/agent/proj/a.txt",
                                operation: FsOperation::ReadContent,
                            })
                            .await?
                    }
                    FsCase::Symlink => {
                        interceptor
                            .intercept(&EffectAttempt::FilesystemPair {
                                from: "/workspace/agent/proj/src.txt",
                                to: "/workspace/agent/proj/link.txt",
                                operation: FsPairOperation::Symlink,
                            })
                            .await?
                    }
                    FsCase::RenameNew => {
                        interceptor
                            .intercept(&EffectAttempt::FilesystemPair {
                                from: "/workspace/agent/proj/src.txt",
                                to: "/workspace/agent/proj/dst.txt",
                                operation: FsPairOperation::Rename {
                                    destination_exists: false,
                                    destination_is_dir: false,
                                },
                            })
                            .await?
                    }
                    FsCase::RenameOverwrite => {
                        interceptor
                            .intercept(&EffectAttempt::FilesystemPair {
                                from: "/workspace/agent/proj/src.txt",
                                to: "/workspace/agent/proj/dst.txt",
                                operation: FsPairOperation::Rename {
                                    destination_exists: true,
                                    destination_is_dir: false,
                                },
                            })
                            .await?
                    }
                };
                permit
                    .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
                    .await?;
            }

            let before_rpcs = rpc_counter.load(Ordering::Relaxed);
            let mut vals = Vec::with_capacity(fs_pair_reps);
            let mut errs = 0usize;
            for _ in 0..fs_pair_reps {
                let t0 = Instant::now();
                let res = async {
                    let permit = match kind {
                        FsCase::Read => {
                            interceptor
                                .intercept(&EffectAttempt::Filesystem {
                                    path: "/workspace/agent/proj/a.txt",
                                    operation: FsOperation::ReadContent,
                                })
                                .await?
                        }
                        FsCase::Symlink => {
                            interceptor
                                .intercept(&EffectAttempt::FilesystemPair {
                                    from: "/workspace/agent/proj/src.txt",
                                    to: "/workspace/agent/proj/link.txt",
                                    operation: FsPairOperation::Symlink,
                                })
                                .await?
                        }
                        FsCase::RenameNew => {
                            interceptor
                                .intercept(&EffectAttempt::FilesystemPair {
                                    from: "/workspace/agent/proj/src.txt",
                                    to: "/workspace/agent/proj/dst.txt",
                                    operation: FsPairOperation::Rename {
                                        destination_exists: false,
                                        destination_is_dir: false,
                                    },
                                })
                                .await?
                        }
                        FsCase::RenameOverwrite => {
                            interceptor
                                .intercept(&EffectAttempt::FilesystemPair {
                                    from: "/workspace/agent/proj/src.txt",
                                    to: "/workspace/agent/proj/dst.txt",
                                    operation: FsPairOperation::Rename {
                                        destination_exists: true,
                                        destination_is_dir: false,
                                    },
                                })
                                .await?
                        }
                    };
                    permit
                        .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
                        .await
                }
                .await;
                let dt = t0.elapsed().as_secs_f64() * 1e6;
                if res.is_ok() {
                    vals.push(dt);
                } else {
                    errs += 1;
                }
            }
            let after_rpcs = rpc_counter.load(Ordering::Relaxed);
            let measured_rpc = if !vals.is_empty() {
                ((after_rpcs - before_rpcs) as usize) / vals.len()
            } else {
                expected_rpcs
            };
            if measured_rpc != expected_rpcs {
                return Err(format!(
                    "fs_pair {label}: expected {expected_rpcs} RPCs/op, observed {measured_rpc}"
                )
                .into());
            }
            emit_micro(
                &mut writer,
                "fs_pair",
                label,
                0,
                0,
                measured_rpc,
                &mut vals,
                errs,
            )?;
        }

        client.flush_indeterminate(Duration::ZERO);
        srv.stop().await;
    }

    writer.finish()?;
    Ok(())
}
