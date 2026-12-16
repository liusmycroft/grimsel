use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use dbox_node::{PdpClient, PdpClientConfig};
use dbox_proto::{
    ACTION_FS_READ, ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_SHELL_EXEC,
    ApiError, Event, FS_READ_OPERATION_TYPE, FS_RESPONSE_RESULT_TYPE, FS_WRITE_OPERATION_TYPE,
    KIND_RESPONSE, NodeIdentity, Value, build_event, entity_value, error_code,
};
use dbox_server::{AuthConfig, PdpConfig, PdpService, RuntimeOptions, build_router_with_auth};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

pub type AnyResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const NANOS_PER_SEC: i64 = 1_000_000_000;
pub const ENV_PATH: &str = "~/proj/.env";
pub const PUBLIC_PATH: &str = "~/proj/public.txt";
pub const MARKER_PATH: &str = "~/proj/marker";
pub const STAGE_PATH: &str = "~/proj/stage.txt";

pub const FALLBACK_01_REQUEST_FORBID: &str = include_str!("../../policies/01_request_forbid.dw");
pub const FALLBACK_02_COMPLETION_FORBID: &str =
    include_str!("../../policies/02_completion_forbid.dw");
pub const FALLBACK_03_ORDERED_CHAIN: &str = include_str!("../../policies/03_ordered_chain.dw");
pub const FALLBACK_04_ROLE_EXCEPTION: &str = include_str!("../../policies/04_role_exception.dw");
pub const FALLBACK_05_COUNT_RATE_LIMIT: &str =
    include_str!("../../policies/05_count_rate_limit.dw");
pub const FALLBACK_06_SUM_EGRESS_BUDGET: &str =
    include_str!("../../policies/06_sum_egress_budget.dw");
pub const FALLBACK_07_MULTI_CHANNEL: &str =
    include_str!("../../policies/07_multi_channel_relay.dw");
pub const FALLBACK_08_NESTED_80S: &str = include_str!("../../policies/08_nested_window_80s.dw");
pub const FALLBACK_09_PARALLEL_40S: &str = include_str!("../../policies/09_parallel_window_40s.dw");
pub const FALLBACK_10_MACRO_30S: &str = include_str!("../../policies/10_macro_window.dw");
pub const FALLBACK_11_STATELESS: &str = include_str!("../../policies/11_stateless_baseline.dw");

pub fn fallback_policy(filename: &str) -> Option<&'static str> {
    match filename {
        "01_request_forbid.dw" => Some(FALLBACK_01_REQUEST_FORBID),
        "02_completion_forbid.dw" => Some(FALLBACK_02_COMPLETION_FORBID),
        "03_ordered_chain.dw" => Some(FALLBACK_03_ORDERED_CHAIN),
        "04_role_exception.dw" => Some(FALLBACK_04_ROLE_EXCEPTION),
        "05_count_rate_limit.dw" => Some(FALLBACK_05_COUNT_RATE_LIMIT),
        "06_sum_egress_budget.dw" => Some(FALLBACK_06_SUM_EGRESS_BUDGET),
        "07_multi_channel_relay.dw" => Some(FALLBACK_07_MULTI_CHANNEL),
        "08_nested_window_80s.dw" => Some(FALLBACK_08_NESTED_80S),
        "09_parallel_window_40s.dw" => Some(FALLBACK_09_PARALLEL_40S),
        "10_macro_window.dw" => Some(FALLBACK_10_MACRO_30S),
        "11_stateless_baseline.dw" => Some(FALLBACK_11_STATELESS),
        _ => None,
    }
}

pub fn load_policy(policies_dir: Option<&Path>, filename: &str) -> AnyResult<String> {
    if let Some(dir) = policies_dir {
        let p = dir.join(filename);
        if p.is_file() {
            return Ok(fs::read_to_string(p)?);
        }
    }
    fallback_policy(filename)
        .map(str::to_owned)
        .ok_or_else(|| format!("policy not found: {filename}").into())
}

pub fn retarget_temporal_path(source: &str, from: &str, to: &str) -> String {
    let needle = format!("input.path: \"{from}\"");
    let repl = format!("input.path: \"{to}\"");
    source.replace(&needle, &repl)
}

pub fn load_config(path: Option<&Path>) -> AnyResult<serde_json::Value> {
    match path {
        Some(p) if p.is_file() => Ok(serde_json::from_str(&fs::read_to_string(p)?)?),
        Some(p) => Err(format!("config file not found: {}", p.display()).into()),
        None => Ok(serde_json::json!({})),
    }
}

pub fn cfg_usize(cfg: &serde_json::Value, path: &[&str], default: usize) -> usize {
    let mut cur = cfg;
    for key in path {
        let Some(next) = cur.get(*key) else {
            return default;
        };
        cur = next;
    }
    cur.as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(default)
}

pub fn cfg_u64(cfg: &serde_json::Value, path: &[&str], default: u64) -> u64 {
    let mut cur = cfg;
    for key in path {
        let Some(next) = cur.get(*key) else {
            return default;
        };
        cur = next;
    }
    cur.as_u64().unwrap_or(default)
}

pub fn cfg_usize_vec(cfg: &serde_json::Value, path: &[&str], default: &[usize]) -> Vec<usize> {
    let mut cur = cfg;
    for key in path {
        let Some(next) = cur.get(*key) else {
            return default.to_vec();
        };
        cur = next;
    }
    let Some(arr) = cur.as_array() else {
        return default.to_vec();
    };
    let parsed: Vec<usize> = arr
        .iter()
        .filter_map(|v| v.as_u64().and_then(|n| usize::try_from(n).ok()))
        .collect();
    if parsed.is_empty() {
        default.to_vec()
    } else {
        parsed
    }
}

pub fn cfg_u64_vec(cfg: &serde_json::Value, path: &[&str], default: &[u64]) -> Vec<u64> {
    let mut cur = cfg;
    for key in path {
        let Some(next) = cur.get(*key) else {
            return default.to_vec();
        };
        cur = next;
    }
    let Some(arr) = cur.as_array() else {
        return default.to_vec();
    };
    let parsed: Vec<u64> = arr.iter().filter_map(serde_json::Value::as_u64).collect();
    if parsed.is_empty() {
        default.to_vec()
    } else {
        parsed
    }
}

pub struct JsonlWriter {
    writer: BufWriter<File>,
}

impl JsonlWriter {
    pub fn create(path: &Path) -> AnyResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        Ok(Self {
            writer: BufWriter::new(File::create(path)?),
        })
    }

    pub fn write_value(&mut self, value: &serde_json::Value) -> AnyResult<()> {
        serde_json::to_writer(&mut self.writer, value)?;
        self.writer.write_all(b"\n")?;
        Ok(())
    }

    pub fn finish(mut self) -> AnyResult<()> {
        self.writer.flush()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LatencyStats {
    pub samples: usize,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub mean_us: f64,
}

impl LatencyStats {
    pub fn from_us(vals: &mut [f64]) -> Self {
        if vals.is_empty() {
            return Self::default();
        }
        vals.sort_unstable_by(f64::total_cmp);
        let n = vals.len();
        let pct = |p: usize| vals[(n * p).div_ceil(100).saturating_sub(1).min(n - 1)];
        let mean_us = vals.iter().sum::<f64>() / n as f64;
        Self {
            samples: n,
            p50_us: round3(pct(50)),
            p95_us: round3(pct(95)),
            p99_us: round3(pct(99)),
            mean_us: round3(mean_us),
        }
    }

    pub fn p50_ms(self) -> f64 {
        round3(self.p50_us / 1000.0)
    }

    pub fn p95_ms(self) -> f64 {
        round3(self.p95_us / 1000.0)
    }

    pub fn p99_ms(self) -> f64 {
        round3(self.p99_us / 1000.0)
    }
}

pub fn round3(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 1000.0).round() / 1000.0
}

pub fn fs_read_event(
    agent_id: &str,
    group_id: &str,
    kind: &str,
    request_id: &str,
    path: &str,
    result: Option<&str>,
) -> Event {
    let id = NodeIdentity::new(agent_id, group_id);
    let inputs = [
        ("path", Value::String(path.to_string())),
        (
            "operation",
            entity_value(FS_READ_OPERATION_TYPE, "read_content"),
        ),
    ];
    let outputs_vec = result.map(|r| vec![("result", entity_value(FS_RESPONSE_RESULT_TYPE, r))]);
    let outputs = if kind == KIND_RESPONSE {
        outputs_vec.as_deref()
    } else {
        None
    };
    build_event(&id, ACTION_FS_READ, kind, request_id, &inputs, outputs)
}

pub fn fs_write_event(
    agent_id: &str,
    group_id: &str,
    kind: &str,
    request_id: &str,
    path: &str,
    result: Option<&str>,
) -> Event {
    let id = NodeIdentity::new(agent_id, group_id);
    let inputs = [
        ("path", Value::String(path.to_string())),
        (
            "operation",
            entity_value(FS_WRITE_OPERATION_TYPE, "write_content"),
        ),
    ];
    let outputs_vec = result.map(|r| vec![("result", entity_value(FS_RESPONSE_RESULT_TYPE, r))]);
    let outputs = if kind == KIND_RESPONSE {
        outputs_vec.as_deref()
    } else {
        None
    };
    build_event(&id, ACTION_FS_WRITE, kind, request_id, &inputs, outputs)
}

pub fn shell_exec_event(
    agent_id: &str,
    group_id: &str,
    kind: &str,
    request_id: &str,
    command: &str,
    cwd: &str,
    status: Option<i64>,
) -> Event {
    let id = NodeIdentity::new(agent_id, group_id);
    let program = command.split_whitespace().next().unwrap_or("echo");
    let inputs = [
        ("command", Value::String(command.to_string())),
        ("program", Value::String(program.to_string())),
        ("arg_count", Value::Int(0)),
        ("cwd", Value::String(cwd.to_string())),
    ];
    let outputs_vec = status.map(|s| vec![("status", Value::Int(s))]);
    let outputs = if kind == KIND_RESPONSE {
        outputs_vec.as_deref()
    } else {
        None
    };
    build_event(&id, ACTION_SHELL_EXEC, kind, request_id, &inputs, outputs)
}

#[allow(clippy::too_many_arguments)]
pub fn http_request_event(
    agent_id: &str,
    group_id: &str,
    kind: &str,
    request_id: &str,
    host: &str,
    port: i64,
    path: &str,
    body_bytes: i64,
    status: Option<i64>,
) -> Event {
    let id = NodeIdentity::new(agent_id, group_id);
    let inputs = [
        ("host", Value::String(host.to_string())),
        ("port", Value::Int(port)),
        ("method", Value::String("POST".to_string())),
        ("path", Value::String(path.to_string())),
        ("body_bytes", Value::Int(body_bytes)),
        ("intercepted", Value::Bool(true)),
    ];
    let outputs_vec = status.map(|s| vec![("status", Value::Int(s))]);
    let outputs = if kind == KIND_RESPONSE {
        outputs_vec.as_deref()
    } else {
        None
    };
    build_event(&id, ACTION_HTTP_REQUEST, kind, request_id, &inputs, outputs)
}

pub fn mcp_call_event(
    agent_id: &str,
    group_id: &str,
    kind: &str,
    request_id: &str,
    server: &str,
    method: &str,
    uri: &str,
) -> Event {
    let id = NodeIdentity::new(agent_id, group_id);
    let inputs = [
        ("server", Value::String(server.to_string())),
        ("method", Value::String(method.to_string())),
        ("uri", Value::String(uri.to_string())),
    ];
    build_event(&id, ACTION_MCP_CALL, kind, request_id, &inputs, None)
}

pub struct ServerHandle {
    pub url: String,
    pub addr: SocketAddr,
    pub service: Arc<PdpService>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub async fn spawn_pdp(
    config: PdpConfig,
    options: RuntimeOptions,
    auth: AuthConfig,
) -> AnyResult<ServerHandle> {
    spawn_pdp_on("127.0.0.1:0".parse()?, config, options, auth).await
}

pub async fn spawn_pdp_on(
    bind_addr: SocketAddr,
    config: PdpConfig,
    options: RuntimeOptions,
    auth: AuthConfig,
) -> AnyResult<ServerHandle> {
    let service = Arc::new(
        tokio::task::spawn_blocking(move || PdpService::open_with_options(config, options))
            .await??,
    );
    let router = build_router_with_auth(Arc::clone(&service), auth);
    serve_router_on(bind_addr, service, router).await
}

async fn count_middleware(
    State(counter): State<Arc<AtomicU64>>,
    req: Request,
    next: Next,
) -> Response {
    counter.fetch_add(1, Ordering::Relaxed);
    next.run(req).await
}

pub async fn spawn_pdp_with_counter(
    config: PdpConfig,
    options: RuntimeOptions,
    auth: AuthConfig,
) -> AnyResult<(ServerHandle, Arc<AtomicU64>)> {
    let service = Arc::new(
        tokio::task::spawn_blocking(move || PdpService::open_with_options(config, options))
            .await??,
    );
    let counter = Arc::new(AtomicU64::new(0));
    let router = build_router_with_auth(Arc::clone(&service), auth).layer(
        middleware::from_fn_with_state(Arc::clone(&counter), count_middleware),
    );
    let handle = serve_router_on("127.0.0.1:0".parse()?, service, router).await?;
    Ok((handle, counter))
}

async fn outage_middleware(
    State(outage): State<Arc<AtomicBool>>,
    req: Request,
    next: Next,
) -> Response {
    if outage.load(Ordering::SeqCst) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiError::new(
                error_code::STORAGE_UNAVAILABLE,
                "simulated pdp outage",
            )),
        )
            .into_response();
    }
    next.run(req).await
}

pub async fn spawn_pdp_with_outage(
    config: PdpConfig,
    options: RuntimeOptions,
    outage: Arc<AtomicBool>,
) -> AnyResult<ServerHandle> {
    let service = Arc::new(
        tokio::task::spawn_blocking(move || PdpService::open_with_options(config, options))
            .await??,
    );
    let router = build_router_with_auth(Arc::clone(&service), AuthConfig::default())
        .layer(middleware::from_fn_with_state(outage, outage_middleware));
    serve_router_on("127.0.0.1:0".parse()?, service, router).await
}

async fn serve_router_on(
    bind_addr: SocketAddr,
    service: Arc<PdpService>,
    router: axum::Router,
) -> AnyResult<ServerHandle> {
    let mut last_err = None;
    let mut listener = None;
    for _ in 0..15 {
        match TcpListener::bind(bind_addr).await {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(e) => {
                last_err = Some(e);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    let listener = match listener {
        Some(l) => l,
        None => return Err(last_err.unwrap().into()),
    };
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    Ok(ServerHandle {
        url: format!("http://{addr}"),
        addr,
        service,
        shutdown: Some(tx),
        task: Some(task),
    })
}

pub fn make_pdp_client(
    base_url: &str,
    auth_token: Option<&str>,
    timeout: Duration,
) -> AnyResult<PdpClient> {
    let mut cfg = PdpClientConfig::new(base_url);
    cfg.timeout = timeout;
    cfg.auth_token = auth_token.map(str::to_owned);
    Ok(PdpClient::new(cfg)?)
}

pub fn make_reqwest_client(timeout: Duration) -> AnyResult<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(2))
        .no_proxy()
        .build()?)
}

/// Lightweight bidirectional TCP proxy that injects exact `rtt_ms / 2` one-way delay per direction.
pub struct RttProxy {
    pub url: String,
    task: JoinHandle<()>,
}

impl RttProxy {
    pub async fn start(upstream: SocketAddr, rtt_ms: u64) -> AnyResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let half = Duration::from_micros(rtt_ms.saturating_mul(500));
        let task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let _ = client.set_nodelay(true);
                tokio::spawn(async move {
                    let Ok(server) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let _ = server.set_nodelay(true);
                    let (cr, cw) = client.into_split();
                    let (sr, sw) = server.into_split();
                    let t1 = tokio::spawn(delayed_pipe(cr, sw, half));
                    let t2 = tokio::spawn(delayed_pipe(sr, cw, half));
                    let _ = tokio::join!(t1, t2);
                });
            }
        });
        Ok(Self {
            url: format!("http://{addr}"),
            task,
        })
    }

    pub fn stop(self) {
        self.task.abort();
    }
}

async fn delayed_pipe(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    delay: Duration,
) {
    if delay.is_zero() {
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = reader.read(&mut buf).await {
            if n == 0 || writer.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
        return;
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    let read_task = tokio::spawn(async move {
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = reader.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if tx
                .send((Instant::now() + delay, buf[..n].to_vec()))
                .is_err()
            {
                break;
            }
        }
    });
    while let Some((release_at, chunk)) = rx.recv().await {
        tokio::time::sleep_until(release_at).await;
        if writer.write_all(&chunk).await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
    read_task.abort();
}
