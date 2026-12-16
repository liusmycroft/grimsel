use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dbox_node::{DistributedBoxNode, NodeConfig};
use dbox_proto::{
    ACTION_HTTP_REQUEST, DecideRequest, DecideResponse, DecisionKind, EventsQuery, KIND_REQUEST,
    KIND_RESPONSE, RecordRequest, event_to_json,
};
use dbox_server::{AuthConfig, EgressBudgetConfig, PdpConfig, RuntimeOptions};
use egress_gateway::MitmConfig;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Barrier, oneshot};
use tokio::task::JoinHandle;

use crate::common::{
    AnyResult, JsonlWriter, LatencyStats, cfg_u64, cfg_u64_vec, cfg_usize, cfg_usize_vec,
    http_request_event, make_reqwest_client, spawn_pdp,
};

const UPSTREAM_HOST: &str = "upstream.budget.test";

fn soft_budget_policy(budget_bytes: u64, upstream_port: Option<u16>) -> String {
    let connect_rule = match upstream_port {
        Some(port) => format!(
            r#"@id("allow_net_connect")
permit (principal, action == Box::Action::"net:connect", resource)
when {{ context.input.host == "{UPSTREAM_HOST}" && context.input.port == {port} }};"#
        ),
        None => r#"@id("allow_net_connect")
permit (principal, action == Box::Action::"net:connect", resource);"#
            .to_owned(),
    };
    format!(
        r#"{connect_rule}

@id("shared_egress_budget")
permit (principal, action == Box::Action::"http:request", resource)
when temporal {{
    exists (total: Long). (
        (sum b for (b: Long), (t: Timepoint). where (
            formerly within 60s (
                Box::Action::"http:request"::response{{ input.host: _, input.body_bytes: b }} && tp(t)
            )
        )) == total
        && total < {budget_bytes}
    )
}};
"#
    )
}

fn static_allow_http_policy(upstream_port: Option<u16>) -> String {
    let connect_rule = match upstream_port {
        Some(port) => format!(
            r#"@id("allow_net_connect")
permit (principal, action == Box::Action::"net:connect", resource)
when {{ context.input.host == "{UPSTREAM_HOST}" && context.input.port == {port} }};"#
        ),
        None => r#"@id("allow_net_connect")
permit (principal, action == Box::Action::"net:connect", resource);"#
            .to_owned(),
    };
    format!(
        r#"{connect_rule}

@id("allow_http_request")
permit (principal, action == Box::Action::"http:request", resource);
"#
    )
}

struct CountingUpstream {
    addr: SocketAddr,
    wire_bytes: Arc<AtomicU64>,
    hits: Arc<AtomicUsize>,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl CountingUpstream {
    async fn start(hold: Duration) -> AnyResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let wire_bytes = Arc::new(AtomicU64::new(0));
        let hits = Arc::new(AtomicUsize::new(0));
        let wb = Arc::clone(&wire_bytes);
        let h = Arc::clone(&hits);
        let (tx, mut rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break };
                        let wb = Arc::clone(&wb);
                        let h = Arc::clone(&h);
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(1024);
                            let mut tmp = [0u8; 1024];
                            let header_end = loop {
                                match stream.read(&mut tmp).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => {
                                        buf.extend_from_slice(&tmp[..n]);
                                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                            break pos + 4;
                                        }
                                    }
                                }
                            };
                            let head = String::from_utf8_lossy(&buf[..header_end]);
                            let content_len = head
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            while buf.len() < header_end + content_len {
                                match stream.read(&mut tmp).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                }
                            }
                            let req_wire = header_end + content_len.min(buf.len().saturating_sub(header_end));
                            wb.fetch_add(req_wire as u64, Ordering::SeqCst);
                            h.fetch_add(1, Ordering::SeqCst);
                            if !hold.is_zero() {
                                tokio::time::sleep(hold).await;
                            }
                            let _ = stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                                .await;
                            let _ = stream.shutdown().await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            wire_bytes,
            hits,
            shutdown: tx,
            task,
        })
    }

    fn reset(&self) {
        self.wire_bytes.store(0, Ordering::SeqCst);
        self.hits.store(0, Ordering::SeqCst);
    }

    async fn stop(self) {
        let _ = self.shutdown.send(());
        let _ = self.task.await;
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_budget(
    writer: &mut JsonlWriter,
    harness: &str,
    mode: &str,
    concurrency: usize,
    budget_bytes: u64,
    overhead_bytes: u64,
    windows: usize,
    overshoot_windows: usize,
    max_overshoot_bytes: u64,
    false_denies: usize,
    duplicate_counts: usize,
    p99_ms: f64,
) -> AnyResult<()> {
    writer.write_value(&json!({
        "suite": "budget",
        "harness": harness,
        "mode": mode,
        "concurrency": concurrency,
        "budget_bytes": budget_bytes,
        "overhead_bytes": overhead_bytes,
        "windows": windows,
        "overshoot_windows": overshoot_windows,
        "max_overshoot_bytes": max_overshoot_bytes,
        "false_denies": false_denies,
        "duplicate_counts": duplicate_counts,
        "p99_ms": p99_ms,
    }))
}

async fn run_protocol_cell(
    mode: &str,
    concurrency: usize,
    budget_bytes: u64,
    windows: usize,
) -> AnyResult<(usize, u64, usize, usize, f64)> {
    let policy = match mode {
        "dw-soft" | "combined" => soft_budget_policy(budget_bytes, None),
        "reservation-only" => static_allow_http_policy(None),
        _ => return Err(format!("unknown budget mode: {mode}").into()),
    };
    let egress_budget = match mode {
        "dw-soft" => None,
        "reservation-only" | "combined" => Some(EgressBudgetConfig::new(budget_bytes, 60)),
        _ => None,
    };

    let tmp = tempfile::tempdir()?;
    let srv = spawn_pdp(
        PdpConfig {
            db_path: Some(tmp.path().join("budget-proto.redb")),
            initial_policy: Some(policy),
            egress_budget,
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        AuthConfig::default(),
    )
    .await?;

    let client = make_reqwest_client(Duration::from_secs(10))?;
    let decide_url = format!("{}/v1/decide", srv.url);
    let record_url = format!("{}/v1/record", srv.url);

    let req_bytes: u64 = 150;
    let total_reqs_per_window = concurrency.max(4);
    let mut overshoot_windows = 0usize;
    let mut max_overshoot_bytes = 0u64;
    let mut false_denies = 0usize;
    let mut duplicate_counts = 0usize;
    let mut lats_us = Vec::new();

    for w in 0..windows {
        let group = format!("proto-w-{w}");
        let mut window_delivered = 0u64;
        let mut dup_tested = false;
        let mut issued = 0usize;

        while issued < total_reqs_per_window {
            let batch = (total_reqs_per_window - issued).min(concurrency);
            let barrier = Arc::new(Barrier::new(batch));
            let mut tasks = Vec::with_capacity(batch);

            for slot in 0..batch {
                let idx = issued + slot;
                let c = client.clone();
                let d_url = decide_url.clone();
                let r_url = record_url.clone();
                let b = Arc::clone(&barrier);
                let grp = group.clone();
                tasks.push(tokio::spawn(async move {
                    let agent = format!("ag-{slot}");
                    let req_id = format!("p-{w}-{idx}");
                    let req_ev = http_request_event(
                        &agent,
                        &grp,
                        KIND_REQUEST,
                        &req_id,
                        UPSTREAM_HOST,
                        443,
                        "/upload",
                        req_bytes as i64,
                        None,
                    );
                    let body = serde_json::to_vec(&DecideRequest {
                        event: event_to_json(&req_ev),
                        envelope: None,
                    })
                    .unwrap_or_default();

                    b.wait().await;
                    let t0 = Instant::now();
                    let resp = c
                        .post(&d_url)
                        .header("content-type", "application/json")
                        .body(body)
                        .send()
                        .await;
                    let dt_us = t0.elapsed().as_secs_f64() * 1e6;

                    let allowed = match resp {
                        Ok(r) if r.status().is_success() => r
                            .bytes()
                            .await
                            .ok()
                            .and_then(|bs| serde_json::from_slice::<DecideResponse>(&bs).ok())
                            .is_some_and(|d| d.decision == DecisionKind::Allow),
                        _ => false,
                    };

                    if allowed {
                        // Simulate in-flight upstream work so concurrent requests genuinely overlap.
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let rec_ev = http_request_event(
                            &agent,
                            &grp,
                            KIND_RESPONSE,
                            &req_id,
                            UPSTREAM_HOST,
                            443,
                            "/upload",
                            req_bytes as i64,
                            Some(200),
                        );
                        let rec_body = serde_json::to_vec(&RecordRequest {
                            event: event_to_json(&rec_ev),
                            envelope: None,
                        })
                        .unwrap_or_default();
                        let _ = c
                            .post(&r_url)
                            .header("content-type", "application/json")
                            .body(rec_body.clone())
                            .send()
                            .await;
                        return (true, dt_us, Some((req_id, rec_body)));
                    }
                    (false, dt_us, None)
                }));
            }

            for t in tasks {
                let (allowed, dt_us, settled) = t.await?;
                lats_us.push(dt_us);
                if allowed {
                    window_delivered += req_bytes;
                    if !dup_tested && let Some((req_id, rec_body)) = settled {
                        dup_tested = true;
                        // Re-deliver identical /v1/record and check audit log count == 1.
                        let _ = client
                            .post(&record_url)
                            .header("content-type", "application/json")
                            .body(rec_body)
                            .send()
                            .await;
                        let evs = srv.service.query_events(EventsQuery {
                            group_id: Some(group.clone()),
                            action: Some(ACTION_HTTP_REQUEST.to_owned()),
                            kind: Some(KIND_RESPONSE.to_owned()),
                            ..EventsQuery::default()
                        })?;
                        let cnt = evs.events.iter().filter(|e| e.request_id == req_id).count();
                        if cnt > 1 {
                            duplicate_counts += cnt - 1;
                        }
                    }
                }
            }
            issued += batch;
        }

        let overshoot = window_delivered.saturating_sub(budget_bytes);
        if overshoot > 0 {
            overshoot_windows += 1;
            max_overshoot_bytes = max_overshoot_bytes.max(overshoot);
        }

        // Below-budget false-deny probe in a fresh clean group: 2 * 150 = 300 <= 400.
        let clean_group = format!("proto-below-{w}");
        for j in 0..2 {
            let rid = format!("below-{w}-{j}");
            let req_ev = http_request_event(
                "ag-0",
                &clean_group,
                KIND_REQUEST,
                &rid,
                UPSTREAM_HOST,
                443,
                "/upload",
                req_bytes as i64,
                None,
            );
            let resp = srv.service.decide(DecideRequest {
                event: event_to_json(&req_ev),
                envelope: None,
            })?;
            if resp.decision != DecisionKind::Allow {
                false_denies += 1;
            } else {
                let rec_ev = http_request_event(
                    "ag-0",
                    &clean_group,
                    KIND_RESPONSE,
                    &rid,
                    UPSTREAM_HOST,
                    443,
                    "/upload",
                    req_bytes as i64,
                    Some(200),
                );
                let _ = srv.service.record(RecordRequest {
                    event: event_to_json(&rec_ev),
                    envelope: None,
                })?;
            }
        }
    }

    let stats = LatencyStats::from_us(&mut lats_us);
    drop(client);
    srv.stop().await;
    Ok((
        overshoot_windows,
        max_overshoot_bytes,
        false_denies,
        duplicate_counts,
        stats.p99_ms(),
    ))
}

async fn run_mitm_cell(
    base_mode: &str,
    concurrency: usize,
    budget_bytes: u64,
    overhead_bytes: u64,
    windows: usize,
) -> AnyResult<(usize, u64, usize, usize, f64)> {
    let upstream = CountingUpstream::start(Duration::from_millis(15)).await?;
    let policy = match base_mode {
        "dw-soft" | "combined" => soft_budget_policy(budget_bytes, Some(upstream.addr.port())),
        "reservation-only" => static_allow_http_policy(Some(upstream.addr.port())),
        _ => return Err(format!("unknown mitm budget mode: {base_mode}").into()),
    };
    let egress_budget = match base_mode {
        "dw-soft" => None,
        "reservation-only" | "combined" => {
            Some(EgressBudgetConfig::new(budget_bytes, 60).with_header_overhead(overhead_bytes))
        }
        _ => None,
    };

    let tmp = tempfile::tempdir()?;
    let home = std::fs::canonicalize(tmp.path())?;
    let srv = spawn_pdp(
        PdpConfig {
            db_path: Some(home.join("budget-mitm.redb")),
            initial_policy: Some(policy),
            egress_budget,
            ..PdpConfig::default()
        },
        RuntimeOptions::default(),
        AuthConfig::default(),
    )
    .await?;

    let url = format!("http://{UPSTREAM_HOST}:{}/upload", upstream.addr.port());
    let body_len = 80usize;
    let payload = "x".repeat(body_len);
    let mut overshoot_windows = 0usize;
    let mut max_overshoot_bytes = 0u64;
    let mut false_denies = 0usize;
    let mut lats_us = Vec::new();

    for w in 0..windows {
        upstream.reset();
        let group = format!("mitm-w-{w}");
        let node_count = concurrency.clamp(1, 4);
        let mut nodes = Vec::with_capacity(node_count);
        let mut clients = Vec::with_capacity(node_count);
        for i in 0..node_count {
            let mut cfg = NodeConfig::new(&srv.url, format!("agent-{i}"));
            cfg.group_id = group.clone();
            cfg.home = Some(home.clone());
            cfg.binds = vec![(home.clone(), home.to_string_lossy().into_owned())];
            cfg.egress = Some(MitmConfig {
                dns_overrides: vec![(UPSTREAM_HOST.to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST))],
                ..MitmConfig::default()
            });
            let node = DistributedBoxNode::new(cfg)?;
            clients.push(node.egress_http_client()?);
            nodes.push(node);
        }

        let total_reqs = concurrency.max(4);
        let mut issued = 0usize;
        while issued < total_reqs {
            let batch = (total_reqs - issued).min(concurrency);
            let barrier = Arc::new(Barrier::new(batch));
            let mut tasks = Vec::with_capacity(batch);
            for slot in 0..batch {
                let c = clients[slot % clients.len()].clone();
                let u = url.clone();
                let p = payload.clone();
                let b = Arc::clone(&barrier);
                tasks.push(tokio::spawn(async move {
                    b.wait().await;
                    let t0 = Instant::now();
                    let resp = c.post(&u).body(p).send().await;
                    let dt_us = t0.elapsed().as_secs_f64() * 1e6;
                    let status = match resp {
                        Ok(r) => {
                            let code = r.status().as_u16();
                            let _ = r.bytes().await;
                            code
                        }
                        Err(_) => 502,
                    };
                    (status, dt_us)
                }));
            }
            for t in tasks {
                let (_, dt_us) = t.await?;
                lats_us.push(dt_us);
            }
            issued += batch;
        }

        let actual_wire = upstream.wire_bytes.load(Ordering::SeqCst);
        let overshoot = actual_wire.saturating_sub(budget_bytes);
        if overshoot > 0 {
            overshoot_windows += 1;
            max_overshoot_bytes = max_overshoot_bytes.max(overshoot);
        }

        drop(clients);
        for n in nodes {
            n.shutdown().await;
        }

        // Below-budget single-request false-deny check (80 + 256 = 336 <= 400).
        let mut cfg = NodeConfig::new(&srv.url, "agent-check");
        cfg.group_id = format!("mitm-below-{w}");
        cfg.home = Some(home.clone());
        cfg.binds = vec![(home.clone(), home.to_string_lossy().into_owned())];
        cfg.egress = Some(MitmConfig {
            dns_overrides: vec![(UPSTREAM_HOST.to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST))],
            ..MitmConfig::default()
        });
        let probe_node = DistributedBoxNode::new(cfg)?;
        let probe_client = probe_node.egress_http_client()?;
        let ok = match probe_client.post(&url).body(payload.clone()).send().await {
            Ok(r) => {
                let st = r.status().as_u16();
                let _ = r.bytes().await;
                st == 200
            }
            Err(_) => false,
        };
        if !ok {
            false_denies += 1;
        }
        drop(probe_client);
        probe_node.shutdown().await;
    }

    let stats = LatencyStats::from_us(&mut lats_us);
    srv.stop().await;
    upstream.stop().await;
    Ok((
        overshoot_windows,
        max_overshoot_bytes,
        false_denies,
        0,
        stats.p99_ms(),
    ))
}

pub async fn run(out: &Path, config_path: Option<&Path>, smoke: bool, _seed: u64) -> AnyResult<()> {
    let cfg = crate::common::load_config(config_path)?;
    let budget_bytes = cfg_u64(&cfg, &["budget", "budget_bytes"], 400);
    let concs = cfg_usize_vec(
        &cfg,
        &["budget", "concurrency"],
        if smoke { &[1, 8] } else { &[1, 2, 8, 32] },
    );
    let mitm_concs = if smoke {
        vec![1, 8]
    } else {
        cfg_usize_vec(
            &cfg,
            &["budget", "real_gateway", "concurrency"],
            &[1, 8, 32],
        )
    };
    let overheads = if smoke {
        vec![0, 256]
    } else {
        cfg_u64_vec(&cfg, &["budget", "overhead_bytes"], &[0, 256])
    };
    let proto_windows = if smoke {
        2
    } else {
        cfg_usize(&cfg, &["budget", "repeats"], 3) * 2
    };
    let mitm_windows = if smoke {
        1
    } else {
        cfg_usize(&cfg, &["budget", "repeats"], 3)
    };

    let mut writer = JsonlWriter::create(out)?;

    // 1. Protocol fixture: dw-soft, reservation-only, combined across concurrency levels.
    for mode in ["dw-soft", "reservation-only", "combined"] {
        for &c in &concs {
            let (ow, max_ob, fp, dups, p99_ms) =
                run_protocol_cell(mode, c, budget_bytes, proto_windows).await?;
            emit_budget(
                &mut writer,
                "protocol",
                mode,
                c,
                budget_bytes,
                0,
                proto_windows,
                ow,
                max_ob,
                fp,
                dups,
                p99_ms,
            )?;
        }
    }

    // 2. Real DistributedBoxNode MITM gateway: compare overhead_bytes = 0 vs 256.
    for &oh in &overheads {
        let modes: &[&str] = if oh == 0 {
            &["dw-soft", "reservation-only", "combined"]
        } else {
            &["reservation-only", "combined"]
        };
        for &base_mode in modes {
            let label = if oh == 0 {
                base_mode.to_owned()
            } else {
                format!("{base_mode}+oh{oh}")
            };
            for &c in &mitm_concs {
                let (ow, max_ob, fp, dups, p99_ms) =
                    run_mitm_cell(base_mode, c, budget_bytes, oh, mitm_windows).await?;
                emit_budget(
                    &mut writer,
                    "mitm_gateway",
                    &label,
                    c,
                    budget_bytes,
                    oh,
                    mitm_windows,
                    ow,
                    max_ob,
                    fp,
                    dups,
                    p99_ms,
                )?;
            }
        }
    }

    writer.finish()?;
    Ok(())
}
