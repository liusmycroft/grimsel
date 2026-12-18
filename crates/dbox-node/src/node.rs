//! High-level PEP node assembly combining virtual shell, egress MITM proxy, and PDP client.
//!
//! [`DistributedBoxNode`] validates node identity and filesystem bindings, wires
//! [`DistributedShellInterceptor`] and [`DistributedEgressInterceptor`] to a shared
//! [`PdpClient`], and exposes [`DistributedBoxNode::run_shell`] and
//! [`DistributedBoxNode::shutdown`].

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use dbox_proto::{DEFAULT_GROUP_ID, DecideResponse, NodeIdentity};
use strands_shell::os::{
    CommandFallback, CommandRequest, DirEntry, Fd, FdKind, FileStat, FileTimes, HttpRequest,
    HttpResponse, Kernel, OpenFlags, Process, SystemInfo,
};

use crate::client::{ClientError, PdpClient, PdpClientConfig};
use crate::egress::DistributedEgressInterceptor;
use crate::shell::{
    DistributedShellInterceptor, ReadSnapshotCache, read_verified_canonical_file_snapshot,
    scope_fallback_read_capture,
};

const MAX_VFS_FILE_SIZE: usize = 10 * 1024 * 1024;
const MAX_VFS_INODES: usize = 10_000;
const MAX_GATEWAY_ERROR_BYTES: usize = 16 * 1024;
const EGRESS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const EGRESS_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Configuration for initializing a [`DistributedBoxNode`].
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Base HTTP(S) URL of the remote `dbox-server` PDP.
    pub pdp_url: String,
    /// Non-empty agent identifier (`Box::Agent` principal).
    pub agent_id: String,
    /// Shared policy group identifier (`Box::Resource` scope); empty defaults to `"default"`.
    pub group_id: String,
    /// Optional absolute non-root home directory exposed as `HOME` and folded to `~`.
    pub home: Option<PathBuf>,
    /// Host directory to virtual filesystem bind mounts as `(host_dir, virtual_path)` pairs.
    pub binds: Vec<(PathBuf, String)>,
    /// Map from host program path to credential file paths reported on `shell:spawn`.
    pub spawn_credentials: BTreeMap<String, Vec<String>>,
    /// Optional MITM egress proxy configuration; `None` disables outbound network access.
    pub egress: Option<egress_gateway::MitmConfig>,
    /// Per-request timeout for PDP HTTP calls.
    pub pdp_timeout: Duration,
    /// When `true`, audit outcome recording failures propagate as errors.
    pub strict_record: bool,
    /// Optional bearer token forwarded to the PDP as `Authorization: Bearer <token>`.
    pub auth_token: Option<String>,
    /// Optional URL-safe base64-encoded chained-HMAC delegation token attached to PDP requests.
    pub delegation_token: Option<String>,
    /// Optional task identifier scoping delegation and IFC taint state on PDP requests.
    pub task_id: Option<String>,
}

impl NodeConfig {
    /// Creates a [`NodeConfig`] with `"default"` group, 5-second PDP timeout, and no egress proxy.
    pub fn new(pdp_url: impl Into<String>, agent_id: impl Into<String>) -> Self {
        Self {
            pdp_url: pdp_url.into(),
            agent_id: agent_id.into(),
            group_id: DEFAULT_GROUP_ID.to_string(),
            home: None,
            binds: Vec::new(),
            spawn_credentials: BTreeMap::new(),
            egress: None,
            pdp_timeout: Duration::from_secs(5),
            strict_record: false,
            auth_token: None,
            delegation_token: None,
            task_id: None,
        }
    }

    /// Configures the workspace scope identifier (`Box::Resource`).
    pub fn with_workspace_id(mut self, workspace_id: impl Into<String>) -> Self {
        self.group_id = workspace_id.into();
        self
    }

    /// Configures the Bearer Agent Key forwarded to the PDP as `Authorization: Bearer <key>`.
    pub fn with_agent_key(mut self, key: impl Into<String>) -> Self {
        self.auth_token = Some(key.into());
        self
    }

    /// Configures the default chained-HMAC Delegation Permit attached to PDP requests.
    pub fn with_delegation_permit(mut self, permit: impl Into<String>) -> Self {
        self.delegation_token = Some(permit.into());
        self
    }

    /// Compatibility alias for [`Self::with_delegation_permit`].
    pub fn with_delegation_token(mut self, token: impl Into<String>) -> Self {
        self.delegation_token = Some(token.into());
        self
    }

    /// Configures the default task identifier attached to PDP requests.
    pub fn with_task_id(mut self, task_id: impl Into<String>) -> Self {
        self.task_id = Some(task_id.into());
        self
    }
}

/// Errors produced while configuring or running a [`DistributedBoxNode`].
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// Node or PDP client configuration failed validation.
    #[error("invalid node config: {0}")]
    Config(String),
    /// Virtual filesystem initialization or host bind setup failed.
    #[error("filesystem error: {0}")]
    Filesystem(#[from] std::io::Error),
    /// Egress MITM gateway startup or CA certificate loading failed.
    #[error("egress gateway error: {0}")]
    Egress(String),
    /// Building the egress HTTP client failed.
    #[error("http client error: {0}")]
    HttpClient(String),
    /// Shell runtime creation or worker task execution failed.
    #[error("shell execution error: {0}")]
    Shell(String),
}

/// Captured exit status and standard streams from [`DistributedBoxNode::run_shell`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellRunOutput {
    /// Shell exit status code (`0` indicates success).
    pub status: i32,
    /// Captured standard output.
    pub stdout: String,
    /// Captured standard error.
    pub stderr: String,
}

struct GatewayNetwork {
    client: reqwest::Client,
}

impl GatewayNetwork {
    fn from_handle(handle: &egress_gateway::MitmHandle) -> Result<Option<Self>, NodeError> {
        let Some(port) = handle.port() else {
            return Ok(None);
        };
        let ca_path = handle.intercept_ca_path().ok_or_else(|| {
            NodeError::Egress("egress gateway has no intercept CA certificate path".to_string())
        })?;
        let ca_pem = std::fs::read(ca_path).map_err(|err| {
            NodeError::Egress(format!(
                "failed to read intercept CA cert {}: {err}",
                ca_path.display()
            ))
        })?;
        let proxy_url = format!("http://127.0.0.1:{port}");
        let client = build_egress_client(&proxy_url, &ca_pem)?;
        Ok(Some(Self { client }))
    }

    fn client(&self) -> reqwest::Client {
        self.client.clone()
    }
}

#[async_trait]
impl box_shell::Network for GatewayNetwork {
    async fn send(&self, req: HttpRequest) -> io::Result<HttpResponse> {
        let method: reqwest::Method = req.method.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad HTTP method: {}", req.method),
            )
        })?;

        let mut request = self.client.request(method, &req.url);
        for (name, value) in &req.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        let needs_zero_length = req.body.as_ref().is_some_and(Vec::is_empty)
            && !req
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
        if needs_zero_length {
            request = request.header(reqwest::header::CONTENT_LENGTH, "0");
        }
        if let Some(body) = req.body {
            request = request.body(body);
        }

        let mut response = request
            .send()
            .await
            .map_err(|err| map_reqwest_error(&err))?;

        if let Some(origin) = response.headers().get(egress_gateway::PROXY_ORIGIN_HEADER) {
            let kind = if origin.as_bytes() == egress_gateway::PROXY_ORIGIN_VALUE.as_bytes() {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::Other
            };
            let body = read_error_body(&mut response, MAX_GATEWAY_ERROR_BYTES).await;
            return Err(gateway_error(kind, &String::from_utf8_lossy(&body)));
        }

        let status = response.status();
        let version = match response.version() {
            reqwest::Version::HTTP_2 => "2",
            reqwest::Version::HTTP_11 => "1.1",
            _ => "1.0",
        };
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap_or("").to_string()))
            .collect();
        let body = read_response_body(&mut response, req.max_response).await?;

        Ok(HttpResponse {
            status: status.as_u16(),
            headers,
            body,
            version: version.to_string(),
            reason: status.canonical_reason().unwrap_or("").to_string(),
        })
    }
}

struct PermitGuard(Option<Box<dyn box_shell::EffectPermit>>);

impl PermitGuard {
    async fn record(mut self, result: box_shell::EffectResult) -> io::Result<()> {
        match self.0.take() {
            Some(permit) => {
                permit
                    .record_outcome(box_shell::EffectOutcome::Kernel(result))
                    .await
            }
            None => Ok(()),
        }
    }
}

impl Drop for PermitGuard {
    fn drop(&mut self) {
        if let Some(permit) = self.0.take() {
            permit.mark_indeterminate();
        }
    }
}

/// Wraps `box_shell::ShellKernel` at the `strands_shell::os::Kernel` boundary (`box_shell::Filesystem`
/// is a concrete struct rather than a trait) so read-only host file opens within `MAX_HASHED_FILE_BYTES`
/// serve the exact single-open byte buffer approved by `/v1/decide` without a second `open()`.
struct SnapshotCachingKernel {
    inner: Arc<box_shell::ShellKernel>,
    interceptor: Arc<DistributedShellInterceptor>,
    snapshots: ReadSnapshotCache,
    binds: Arc<[(PathBuf, PathBuf)]>,
}

impl SnapshotCachingKernel {
    async fn settle(&self) {
        self.inner.settle().await;
    }
}

fn resolve_bind_read_target(binds: &[(PathBuf, PathBuf)], abs: &str) -> Option<(String, PathBuf)> {
    let abs_path = Path::new(abs);
    let (virtual_mount, host_dir) = binds
        .iter()
        .find(|(mount, _)| abs_path.strip_prefix(mount).is_ok())?;
    let rel = abs_path.strip_prefix(virtual_mount).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    let canonical_host = std::fs::canonicalize(host_dir.join(rel)).ok()?;
    if !canonical_host.starts_with(host_dir) {
        return None;
    }
    let tail = canonical_host.strip_prefix(host_dir).ok()?.to_str()?;
    if tail.is_empty() {
        return None;
    }
    let mount_str = virtual_mount.to_string_lossy();
    let resolved_virtual = if mount_str == "/" {
        format!("/{tail}")
    } else {
        format!("{}/{tail}", mount_str.trim_end_matches('/'))
    };
    Some((resolved_virtual, canonical_host))
}

#[async_trait]
impl Kernel for SnapshotCachingKernel {
    fn new_process(&self) -> Process {
        self.inner.new_process()
    }

    async fn open(&self, proc: &mut Process, path: &str, flags: OpenFlags) -> io::Result<Fd> {
        let is_read_only = flags.read && !flags.write && !flags.create && !flags.truncate;
        if !is_read_only {
            return self.inner.open(proc, path, flags).await;
        }

        let abs = strands_shell::vfs::absolute(&proc.cwd, path)?;
        if let Some((resolved_virtual, canonical_host)) =
            resolve_bind_read_target(&self.binds, &abs)
            && let Some(snapshot) = read_verified_canonical_file_snapshot(&canonical_host)
        {
            let (permit, host_path, snapshot_id) = self
                .interceptor
                .intercept_verified_read(&resolved_virtual, snapshot)
                .await?;
            let permit_guard = PermitGuard(Some(permit));
            let bytes = self
                .snapshots
                .take_by_id(&host_path, snapshot_id)
                .ok_or_else(|| io::Error::other("verified read snapshot was not available"))?;
            let (tx, rx) = strands_shell::os::pipe(1);
            drop(tx);
            let opened = proc.alloc_fd(FdKind::ChannelReader { rx, buf: bytes });
            let result = match &opened {
                Ok(_) => box_shell::EffectResult::DescriptorIssued,
                Err(err) => box_shell::EffectResult::Failed(err.kind()),
            };
            permit_guard.record(result).await?;
            return opened;
        }

        // Fallback for >4 MiB files, non-regular entries, VFS memory files, and VFS symlinks.
        // If a VFS symlink resolves to a host file <=4 MiB, the capture slot still replaces the
        // opened descriptor with the hash-verified bytes captured at `/v1/decide` time.
        let slot = Arc::new(Mutex::new(None));
        let opened =
            scope_fallback_read_capture(Arc::clone(&slot), self.inner.open(proc, path, flags))
                .await;
        if let Ok(fd) = opened
            && let Some(bytes) = slot.lock().unwrap_or_else(|e| e.into_inner()).take()
        {
            let (tx, rx) = strands_shell::os::pipe(1);
            drop(tx);
            proc.restore_fd(fd, FdKind::ChannelReader { rx, buf: bytes });
        }
        opened
    }

    async fn list_dir(&self, proc: &Process, path: &str) -> io::Result<Vec<DirEntry>> {
        self.inner.list_dir(proc, path).await
    }

    async fn change_dir(&self, proc: &mut Process, path: &str) -> io::Result<()> {
        self.inner.change_dir(proc, path).await
    }

    async fn stat(&self, proc: &Process, path: &str) -> FileStat {
        self.inner.stat(proc, path).await
    }

    async fn lstat(&self, proc: &Process, path: &str) -> FileStat {
        self.inner.lstat(proc, path).await
    }

    async fn access(&self, proc: &Process, path: &str, mode: i32) -> bool {
        self.inner.access(proc, path, mode).await
    }

    async fn canonicalize(&self, proc: &Process, path: &str) -> io::Result<PathBuf> {
        self.inner.canonicalize(proc, path).await
    }

    async fn try_stat(&self, proc: &Process, path: &str) -> io::Result<FileStat> {
        self.inner.try_stat(proc, path).await
    }

    async fn is_executable(&self, proc: &Process, path: &str) -> bool {
        self.inner.is_executable(proc, path).await
    }

    async fn glob(&self, proc: &Process, pattern: &str) -> Vec<String> {
        self.inner.glob(proc, pattern).await
    }

    fn isatty(&self, fd: i32) -> bool {
        self.inner.isatty(fd)
    }

    async fn remove_file(&self, proc: &Process, path: &str) -> io::Result<()> {
        self.inner.remove_file(proc, path).await
    }

    async fn remove_dir(&self, proc: &Process, path: &str) -> io::Result<()> {
        self.inner.remove_dir(proc, path).await
    }

    async fn create_dir(&self, proc: &Process, path: &str) -> io::Result<()> {
        self.inner.create_dir(proc, path).await
    }

    async fn rename(&self, proc: &Process, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(proc, from, to).await
    }

    async fn symlink(&self, proc: &Process, target: &str, link: &str) -> io::Result<()> {
        self.inner.symlink(proc, target, link).await
    }

    async fn read_link(&self, proc: &Process, path: &str) -> io::Result<String> {
        self.inner.read_link(proc, path).await
    }

    async fn set_permissions(&self, proc: &Process, path: &str, mode: u32) -> io::Result<()> {
        self.inner.set_permissions(proc, path, mode).await
    }

    async fn set_times(&self, proc: &Process, path: &str, times: FileTimes) -> io::Result<()> {
        self.inner.set_times(proc, path, times).await
    }

    fn now(&self) -> std::time::SystemTime {
        self.inner.now()
    }

    fn uname(&self) -> SystemInfo {
        self.inner.uname()
    }

    fn check_url(&self, url: &str) -> io::Result<()> {
        self.inner.check_url(url)
    }

    fn resolve_credential(&self, url: &str, method: &str) -> Vec<(String, String)> {
        self.inner.resolve_credential(url, method)
    }

    async fn http_request(&self, req: HttpRequest) -> io::Result<HttpResponse> {
        self.inner.http_request(req).await
    }

    fn command_fallback(&self) -> Option<&dyn CommandFallback> {
        self.inner.command_fallback()
    }

    async fn check_command(&self, request: &CommandRequest) -> io::Result<()> {
        self.inner.check_command(request).await
    }

    async fn check_fallback(&self, request: &CommandRequest) -> io::Result<()> {
        self.inner.check_fallback(request).await
    }

    async fn command_finished(&self, request: &CommandRequest, status: i32) -> io::Result<()> {
        self.inner.command_finished(request, status).await
    }

    fn command_dropped(&self, request: &CommandRequest) {
        self.inner.command_dropped(request);
    }
}

struct VfsSetup {
    filesystem: Arc<box_shell::Filesystem>,
    initial_cwd: Option<String>,
    shell_home: Option<String>,
    interceptor_homes: Vec<PathBuf>,
    bind_mappings: Vec<(PathBuf, PathBuf)>,
}

type EgressParts = (
    Option<egress_gateway::MitmHandle>,
    Option<tempfile::TempDir>,
    Option<Arc<GatewayNetwork>>,
);

/// Running Grimsel PEP node hosting a governed virtual shell and optional egress proxy.
///
/// Inside single-threaded or low-worker Tokio runtimes, prefer [`DistributedBoxNode::shutdown`]
/// over `drop(node)` so synchronous gateway stop and indeterminate event draining do not block
/// async executor threads.
pub struct DistributedBoxNode {
    egress_network: Option<Arc<GatewayNetwork>>,
    // Keep `egress` declared before `_ca_dir` and `pdp_client` so the MITM handle stops before
    // the temp CA dir is removed and before `pdp_client` drains on final drop.
    egress: Option<egress_gateway::MitmHandle>,
    _ca_dir: Option<tempfile::TempDir>,
    filesystem: Arc<box_shell::Filesystem>,
    shell_interceptor: Arc<DistributedShellInterceptor>,
    read_snapshots: ReadSnapshotCache,
    bind_mappings: Arc<[(PathBuf, PathBuf)]>,
    initial_cwd: Option<String>,
    shell_home: Option<String>,
    identity: NodeIdentity,
    pdp_client: PdpClient,
}

impl DistributedBoxNode {
    /// Validates `config`, initializes the virtual filesystem and PDP client, and optionally
    /// starts the MITM egress gateway.
    pub fn new(config: NodeConfig) -> Result<Self, NodeError> {
        let identity = NodeIdentity::new(config.agent_id, config.group_id);
        identity.validate().map_err(NodeError::Config)?;

        let mut client_cfg = PdpClientConfig::new(config.pdp_url);
        client_cfg.timeout = config.pdp_timeout;
        client_cfg.strict_record = config.strict_record;
        client_cfg.auth_token = config.auth_token;
        let pdp_client =
            PdpClient::new(client_cfg).map_err(|err| NodeError::Config(err.to_string()))?;

        if let Some(token) = config.delegation_token.filter(|v| !v.is_empty()) {
            pdp_client.set_delegation_token(Some(token));
        }
        if let Some(task_id) = config.task_id.filter(|v| !v.is_empty()) {
            pdp_client.set_task_id(Some(task_id));
        }

        let vfs_setup = build_vfs_filesystem(config.home.as_deref(), &config.binds)?;
        let read_snapshots = ReadSnapshotCache::default();
        let mut homes = vfs_setup.interceptor_homes.into_iter();
        let mut shell_interceptor = DistributedShellInterceptor::new(
            pdp_client.clone(),
            identity.clone(),
            homes.next(),
            config.spawn_credentials,
        )
        .with_snapshot_cache(read_snapshots.clone());
        for alias in homes {
            shell_interceptor = shell_interceptor.with_home_alias(alias);
        }
        let mut sorted_binds: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (virtual_mount, host_dir) in vfs_setup.bind_mappings {
            shell_interceptor =
                shell_interceptor.with_bind_mapping(virtual_mount.clone(), host_dir.clone());
            if let Some((_, existing)) = sorted_binds
                .iter_mut()
                .find(|(existing_mount, _)| existing_mount == &virtual_mount)
            {
                *existing = host_dir;
            } else {
                sorted_binds.push((virtual_mount, host_dir));
            }
        }
        sorted_binds.sort_by(|(a, _), (b, _)| {
            b.components()
                .count()
                .cmp(&a.components().count())
                .then_with(|| a.cmp(b))
        });
        let shell_interceptor = Arc::new(shell_interceptor);

        let (egress, ca_dir, egress_network) =
            start_egress_gateway(config.egress, pdp_client.clone(), identity.clone())?;

        Ok(Self {
            egress_network,
            egress,
            _ca_dir: ca_dir,
            filesystem: vfs_setup.filesystem,
            shell_interceptor,
            read_snapshots,
            bind_mappings: sorted_binds.into(),
            initial_cwd: vfs_setup.initial_cwd,
            shell_home: vfs_setup.shell_home,
            identity,
            pdp_client,
        })
    }

    /// Returns a reference to the node's shared [`PdpClient`].
    pub fn pdp_client(&self) -> &PdpClient {
        &self.pdp_client
    }

    /// Sets or clears the default chained-HMAC Delegation Permit attached to PDP requests.
    pub fn set_delegation_permit(&self, permit: Option<String>) {
        self.pdp_client.set_delegation_permit(permit);
    }

    /// Compatibility alias for [`Self::set_delegation_permit`].
    pub fn set_delegation_token(&self, token: Option<String>) {
        self.pdp_client.set_delegation_permit(token);
    }

    /// Sets or clears the default task identifier attached to PDP requests.
    pub fn set_task_id(&self, task_id: Option<String>) {
        self.pdp_client.set_task_id(task_id);
    }

    /// Authorizes an `agent:handoff` from this node to `(to_agent, to_group)` under `task_id`.
    ///
    /// Optionally attaches an attenuated `child_delegation_token` and lowercase hex
    /// `content_sha256` digest of the handed-off payload for PDP obligation and IFC tracking.
    pub fn handoff_to(
        &self,
        to_agent: &str,
        to_group: &str,
        task_id: &str,
        child_delegation_token: Option<String>,
        content_sha256: Option<String>,
    ) -> Result<DecideResponse, ClientError> {
        self.pdp_client.handoff(
            &self.identity,
            to_agent,
            to_group,
            task_id,
            child_delegation_token,
            content_sha256,
        )
    }

    /// Authorizes an `agent:handoff` from this node to `(to_agent, to_group)` under `task_id`,
    /// binding `content_sha256` directly to `payload` inside the node PEP.
    ///
    /// Returns both the PDP [`DecideResponse`] and the lowercase 64-character SHA-256 hex digest
    /// computed over `payload`.
    pub fn handoff_payload(
        &self,
        to_agent: &str,
        to_group: &str,
        task_id: &str,
        child_delegation_token: Option<String>,
        payload: &[u8],
    ) -> Result<(DecideResponse, String), ClientError> {
        self.pdp_client.handoff_payload(
            &self.identity,
            to_agent,
            to_group,
            task_id,
            child_delegation_token,
            payload,
        )
    }

    /// Authorizes and records an `agent:message` from this node to `(to_agent, to_group)`,
    /// binding `content_sha256` directly to `payload` inside the node PEP.
    ///
    /// Returns both the PDP [`DecideResponse`] and the lowercase 64-character SHA-256 hex digest
    /// computed over `payload`.
    pub fn send_agent_message_payload(
        &self,
        to_agent: &str,
        to_group: &str,
        task_id: Option<&str>,
        payload: &[u8],
    ) -> Result<(DecideResponse, String), ClientError> {
        self.pdp_client.send_agent_message_payload(
            &self.identity,
            to_agent,
            to_group,
            task_id,
            payload,
        )
    }

    /// Executes `command` inside an isolated policy-enforced virtual shell session.
    pub async fn run_shell(&self, command: &str) -> Result<ShellRunOutput, NodeError> {
        let filesystem = Arc::clone(&self.filesystem);
        let interceptor = Arc::clone(&self.shell_interceptor);
        let read_snapshots = self.read_snapshots.clone();
        let binds = Arc::clone(&self.bind_mappings);
        let network: Option<Arc<dyn box_shell::Network>> = self
            .egress_network
            .as_ref()
            .map(|net| Arc::clone(net) as Arc<dyn box_shell::Network>);
        let initial_cwd = self.initial_cwd.clone();
        let shell_home = self.shell_home.clone();
        let egress_env = self
            .egress
            .as_ref()
            .map(egress_gateway::MitmHandle::env_vars)
            .unwrap_or_default();
        let cmd = command.to_string();

        tokio::task::spawn_blocking(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| {
                    NodeError::Shell(format!("failed to create shell runtime: {err}"))
                })?;

            let mut inner = box_shell::ShellKernel::over(
                filesystem,
                Arc::clone(&interceptor) as Arc<dyn box_shell::EffectInterceptor>,
            );
            if let Some(network) = network {
                inner = inner.network(network);
            }
            let kernel = Arc::new(SnapshotCachingKernel {
                inner: Arc::new(inner),
                interceptor,
                snapshots: read_snapshots,
                binds,
            });
            let mut shell = strands_shell::Shell::with_kernel(
                Arc::clone(&kernel) as Arc<dyn strands_shell::os::Kernel>
            );

            shell.proc.max_depth = 64;
            shell.proc.max_output = 1024 * 1024;
            shell.proc.max_fds = 128;
            shell.proc.max_bg_jobs = 8;
            shell.proc.max_pipeline = 16;
            shell.proc.max_input = 1024 * 1024;

            if let Some(cwd) = initial_cwd {
                shell.proc.cwd = PathBuf::from(&cwd);
                shell.set_env("PWD", cwd);
            }
            if let Some(home) = shell_home {
                shell.set_env("HOME", home);
            }
            for (key, value) in egress_env {
                shell.set_env(key, value);
            }

            let local = tokio::task::LocalSet::new();
            let out = local.block_on(&rt, shell.run(&cmd));
            rt.block_on(local);
            rt.block_on(kernel.settle());

            Ok(ShellRunOutput {
                status: out.status,
                stdout: out.stdout,
                stderr: out.stderr,
            })
        })
        .await
        .map_err(|err| NodeError::Shell(format!("shell worker task failed: {err}")))?
    }

    /// Returns the running MITM egress gateway handle if egress was enabled.
    pub fn egress_handle(&self) -> Option<&egress_gateway::MitmHandle> {
        self.egress.as_ref()
    }

    /// Returns a cloned [`reqwest::Client`] configured to route through the node's egress proxy
    /// and trust only its ephemeral intercept CA.
    pub fn egress_http_client(&self) -> Result<reqwest::Client, NodeError> {
        let network = self.egress_network.as_ref().ok_or_else(|| {
            if self.egress.is_some() {
                NodeError::Egress("egress gateway does not have a TCP listener".to_string())
            } else {
                NodeError::Config("egress gateway is not enabled on this node".to_string())
            }
        })?;
        Ok(network.client())
    }

    /// Gracefully shuts down the node on a blocking worker thread.
    ///
    /// Offloading `drop(self)` via [`tokio::task::spawn_blocking`] avoids starving single-threaded
    /// or low-worker Tokio runtimes while stopping the egress proxy and draining indeterminate
    /// audit events.
    pub async fn shutdown(self) {
        let _ = tokio::task::spawn_blocking(move || drop(self)).await;
    }
}

fn build_vfs_filesystem(
    home: Option<&Path>,
    binds: &[(PathBuf, String)],
) -> Result<VfsSetup, NodeError> {
    let (raw_home, canonical_home_str) = match home {
        Some(path) => {
            let home_str = path.to_str().ok_or_else(|| {
                NodeError::Config(format!("home path is not valid UTF-8: {}", path.display()))
            })?;
            if !path.is_absolute() {
                return Err(NodeError::Config(format!(
                    "home path must be absolute: {home_str}"
                )));
            }
            let normalized_raw = strands_shell::vfs::normalize(home_str);
            if normalized_raw == "/" {
                return Err(NodeError::Config(
                    "home path must not be root directory '/'".to_string(),
                ));
            }
            let canonical = canonicalize_best_effort(path);
            let normalized_canon = strands_shell::vfs::normalize(&canonical.to_string_lossy());
            if normalized_canon == "/" {
                return Err(NodeError::Config(
                    "canonical home path must not be root directory '/'".to_string(),
                ));
            }
            (Some(normalized_raw), Some(normalized_canon))
        }
        None => (None, None),
    };

    let mut normalized_binds = Vec::with_capacity(binds.len());
    for (host_dir, visible) in binds {
        let meta = std::fs::metadata(host_dir).map_err(|err| {
            NodeError::Config(format!(
                "bind host path '{}' is not accessible: {err}",
                host_dir.display()
            ))
        })?;
        if !meta.is_dir() {
            return Err(NodeError::Config(format!(
                "bind host path '{}' must be a directory",
                host_dir.display()
            )));
        }
        let canonical_host = std::fs::canonicalize(host_dir).map_err(|err| {
            NodeError::Config(format!(
                "failed to canonicalize bind host path '{}': {err}",
                host_dir.display()
            ))
        })?;
        let host_str = canonical_host.to_str().ok_or_else(|| {
            NodeError::Config(format!(
                "bind host path is not valid UTF-8: {}",
                canonical_host.display()
            ))
        })?;
        if visible.trim().is_empty() {
            return Err(NodeError::Config(
                "bind virtual path must not be empty".to_string(),
            ));
        }
        if !visible.starts_with('/') {
            return Err(NodeError::Config(format!(
                "bind virtual path '{visible}' must start with '/'"
            )));
        }
        normalized_binds.push((host_str.to_string(), strands_shell::vfs::normalize(visible)));
    }

    let shell_home = resolve_shell_home(
        raw_home.as_deref(),
        canonical_home_str.as_deref(),
        &normalized_binds,
    );
    let initial_cwd = normalized_binds
        .first()
        .map(|(_, visible)| visible.clone())
        .or_else(|| shell_home.clone());

    let mut interceptor_homes = Vec::new();
    for candidate in [
        shell_home.as_deref(),
        canonical_home_str.as_deref(),
        raw_home.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let path = PathBuf::from(candidate);
        if !interceptor_homes.contains(&path) {
            interceptor_homes.push(path);
        }
    }

    let mut vfs = strands_shell::vfs_config::build_vfs(&Default::default())?;
    vfs.max_file_size = MAX_VFS_FILE_SIZE;
    vfs.max_inodes = MAX_VFS_INODES;
    if let Some(ref cwd) = initial_cwd
        && vfs.resolve(cwd, true).is_err()
    {
        vfs.mkdir_p(
            cwd,
            0o755,
            strands_shell::vfs::LASH_UID,
            strands_shell::vfs::LASH_GID,
        )?;
    }

    let bind_refs: Vec<(&str, &str)> = normalized_binds
        .iter()
        .map(|(source, visible)| (source.as_str(), visible.as_str()))
        .collect();
    let filesystem = Arc::new(box_shell::Filesystem::serving(vfs, &bind_refs)?);
    let bind_mappings = normalized_binds
        .into_iter()
        .map(|(host_str, visible)| (PathBuf::from(visible), PathBuf::from(host_str)))
        .collect();

    Ok(VfsSetup {
        filesystem,
        initial_cwd,
        shell_home,
        interceptor_homes,
        bind_mappings,
    })
}

fn start_egress_gateway(
    egress: Option<egress_gateway::MitmConfig>,
    pdp_client: PdpClient,
    identity: NodeIdentity,
) -> Result<EgressParts, NodeError> {
    let Some(mut mitm_cfg) = egress else {
        return Ok((None, None, None));
    };
    let mut owned_ca_dir = None;
    if mitm_cfg.intercept_ca_dir.is_none() {
        let dir = tempfile::TempDir::new().map_err(|err| {
            NodeError::Egress(format!("failed to create temporary CA dir: {err}"))
        })?;
        mitm_cfg.intercept_ca_dir = Some(dir.path().to_path_buf());
        owned_ca_dir = Some(dir);
    }
    let egress_interceptor: Arc<dyn egress_gateway::EffectInterceptor> =
        Arc::new(DistributedEgressInterceptor::new(pdp_client, identity));
    let handle = egress_gateway::MitmInterceptor::start(
        mitm_cfg,
        egress_gateway::CapabilitySet::default(),
        egress_interceptor,
    )
    .map_err(|err| NodeError::Egress(err.to_string()))?;
    let network = GatewayNetwork::from_handle(&handle)?.map(Arc::new);
    Ok((Some(handle), owned_ca_dir, network))
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn resolve_shell_home(
    raw_home: Option<&str>,
    canonical_home: Option<&str>,
    binds: &[(String, String)],
) -> Option<String> {
    let matches_bind = |base: &str| {
        binds.iter().any(|(_, visible)| {
            base == "/"
                || visible == "/"
                || visible == base
                || visible
                    .strip_prefix(base)
                    .is_some_and(|rest| rest.starts_with('/'))
                || base
                    .strip_prefix(visible)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    };
    match (raw_home, canonical_home) {
        (Some(raw), Some(canon)) => {
            if raw != canon && matches_bind(raw) && !matches_bind(canon) {
                Some(raw.to_string())
            } else {
                Some(canon.to_string())
            }
        }
        (_, Some(canon)) => Some(canon.to_string()),
        (Some(raw), None) => Some(raw.to_string()),
        (None, None) => None,
    }
}

fn build_egress_client(proxy_url: &str, ca_pem: &[u8]) -> Result<reqwest::Client, NodeError> {
    let proxy = reqwest::Proxy::all(proxy_url).map_err(|err| {
        NodeError::HttpClient(format!("invalid egress proxy url {proxy_url}: {err}"))
    })?;
    let certs = reqwest::Certificate::from_pem_bundle(ca_pem)
        .map_err(|err| NodeError::HttpClient(format!("invalid egress CA certificate: {err}")))?;
    if certs.is_empty() {
        return Err(NodeError::HttpClient(
            "invalid egress CA certificate: no PEM certificates found".to_string(),
        ));
    }
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(EGRESS_CONNECT_TIMEOUT)
        .timeout(EGRESS_REQUEST_TIMEOUT)
        .proxy(proxy)
        .tls_built_in_root_certs(false)
        // `run_shell` runs each command on a fresh `current_thread` Tokio runtime; disabling idle
        // pooling keeps hyper connections and reaper tasks from leaking across runtimes while
        // still reusing the parsed CA trust store and TLS config.
        .pool_max_idle_per_host(0);
    for cert in certs {
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|err| NodeError::HttpClient(format!("failed to build egress http client: {err}")))
}

fn map_reqwest_error(err: &reqwest::Error) -> io::Error {
    if err.is_timeout() {
        return io::Error::new(io::ErrorKind::TimedOut, err.to_string());
    }
    if error_chain_contains_tunnel_denial(err) {
        return io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("egress gateway refused HTTPS tunnel: {err}"),
        );
    }
    io::Error::new(io::ErrorKind::ConnectionRefused, err.to_string())
}

fn error_chain_contains_tunnel_denial(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(err);
    while let Some(cause) = current {
        let text = cause.to_string();
        if text.contains("tunnel error: unsuccessful")
            || text.contains("proxy authorization required")
            || (text.contains("tunnel") && text.contains("403"))
        {
            return true;
        }
        current = cause.source();
    }
    false
}

async fn read_error_body(response: &mut reqwest::Response, limit: usize) -> Vec<u8> {
    let mut read = Vec::new();
    while read.len() < limit {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let room = limit - read.len();
                read.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            _ => break,
        }
    }
    read
}

async fn read_response_body(response: &mut reqwest::Response, limit: usize) -> io::Result<Vec<u8>> {
    let mut read = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| io::Error::other(err.to_string()))?
    {
        if limit > 0
            && read
                .len()
                .checked_add(chunk.len())
                .is_none_or(|total| total > limit)
        {
            return Err(io::Error::other("response body too large"));
        }
        read.extend_from_slice(&chunk);
    }
    Ok(read)
}

fn gateway_error(kind: io::ErrorKind, body: &str) -> io::Error {
    let fallback = if kind == io::ErrorKind::PermissionDenied {
        "the egress gateway refused this request"
    } else {
        "the egress gateway could not complete this request"
    };
    let reason = body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(fallback);
    io::Error::new(kind, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_shell_home_prefers_matching_bind_alias() {
        let binds = vec![(
            "/private/var/folders/tmp1".to_string(),
            "/var/folders/tmp1".to_string(),
        )];
        assert_eq!(
            resolve_shell_home(
                Some("/var/folders/tmp1"),
                Some("/private/var/folders/tmp1"),
                &binds,
            )
            .as_deref(),
            Some("/var/folders/tmp1")
        );

        let canon_binds = vec![(
            "/private/var/folders/tmp1".to_string(),
            "/private/var/folders/tmp1".to_string(),
        )];
        assert_eq!(
            resolve_shell_home(
                Some("/var/folders/tmp1"),
                Some("/private/var/folders/tmp1"),
                &canon_binds,
            )
            .as_deref(),
            Some("/private/var/folders/tmp1")
        );
    }

    #[test]
    fn node_config_validation_rejects_invalid_identity_home_url_and_binds() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("not_a_dir");
        std::fs::write(&file_path, "x").unwrap();

        let bad_agent = NodeConfig::new("http://127.0.0.1:8080", "   ");
        assert!(matches!(
            DistributedBoxNode::new(bad_agent),
            Err(NodeError::Config(_))
        ));

        let bad_url = NodeConfig::new("ftp://127.0.0.1:8080", "agent-a");
        assert!(matches!(
            DistributedBoxNode::new(bad_url),
            Err(NodeError::Config(_))
        ));

        let mut rel_home = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        rel_home.home = Some(PathBuf::from("relative/home"));
        assert!(matches!(
            DistributedBoxNode::new(rel_home),
            Err(NodeError::Config(_))
        ));

        let mut root_home = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        root_home.home = Some(PathBuf::from("/"));
        assert!(matches!(
            DistributedBoxNode::new(root_home),
            Err(NodeError::Config(_))
        ));

        let mut missing_bind = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        missing_bind.binds = vec![(dir.path().join("does-not-exist"), "/work".to_string())];
        assert!(matches!(
            DistributedBoxNode::new(missing_bind),
            Err(NodeError::Config(_))
        ));

        let mut file_bind = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        file_bind.binds = vec![(file_path, "/work".to_string())];
        assert!(matches!(
            DistributedBoxNode::new(file_bind),
            Err(NodeError::Config(_))
        ));

        let mut rel_virtual = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        rel_virtual.binds = vec![(dir.path().to_path_buf(), "work".to_string())];
        assert!(matches!(
            DistributedBoxNode::new(rel_virtual),
            Err(NodeError::Config(_))
        ));

        let mut empty_virtual = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        empty_virtual.binds = vec![(dir.path().to_path_buf(), "   ".to_string())];
        assert!(matches!(
            DistributedBoxNode::new(empty_virtual),
            Err(NodeError::Config(_))
        ));
    }

    #[test]
    fn gateway_error_extracts_first_non_empty_line_or_fallback() {
        let err = gateway_error(
            io::ErrorKind::PermissionDenied,
            "\n  blocked by policy \nmore",
        );
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(err.to_string(), "blocked by policy");

        let fallback = gateway_error(io::ErrorKind::Other, "   \n");
        assert_eq!(fallback.kind(), io::ErrorKind::Other);
        assert!(fallback.to_string().contains("egress gateway"));
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<(String, Vec<u8>)> {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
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
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();
        Some((head, body))
    }

    async fn spawn_allow_all_pdp() -> (String, tokio::task::JoinHandle<()>) {
        use dbox_proto::{DecideResponse, DecisionKind, RecordResponse};
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut offset = 0u64;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                offset += 1;
                let seq = offset;
                tokio::spawn(async move {
                    let Some((head, _)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let request_line = head.lines().next().unwrap_or("");
                    let body = if request_line.starts_with("POST /v1/decide ") {
                        serde_json::to_string(&DecideResponse {
                            decision: DecisionKind::Allow,
                            ts_ns: seq as i64,
                            request_id: format!("req-{seq}"),
                            generation: 1,
                            policy_hash: "test".to_string(),
                            model_hash: String::new(),
                            determining_policies: Vec::new(),
                            errors: Vec::new(),
                            taint_version: None,
                            delegation_task_id: None,
                            ro_runtime_cacheable: false,
                        })
                        .unwrap()
                    } else {
                        serde_json::to_string(&RecordResponse {
                            recorded: true,
                            ts_ns: seq as i64,
                            offset: seq,
                        })
                        .unwrap()
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    async fn spawn_upstream_echo_server() -> (
        std::net::SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits_conn = Arc::clone(&hits_bg);
                tokio::spawn(async move {
                    let Some((head, _)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let path = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let n = hits_conn.fetch_add(1, Ordering::SeqCst) + 1;
                    let body = format!("hit={n} path={path}");
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (addr, hits, handle)
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn symlink_home_still_enforces_tilde_policy() {
        use std::sync::Mutex;

        use dbox_proto::{DecideResponse, DecisionKind, PolicyRuleInfo, RecordResponse};
        use tokio::io::AsyncWriteExt;

        let root = tempfile::tempdir().unwrap();
        let real_home = root.path().join("ws_real");
        let link_home = root.path().join("ws_link");
        std::fs::create_dir_all(real_home.join("proj")).unwrap();
        std::fs::write(real_home.join("proj/.env"), "SYMLINK_SECRET=42\n").unwrap();
        std::os::unix::fs::symlink(&real_home, &link_home).unwrap();

        let seen_bodies = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = Arc::clone(&seen_bodies);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pdp_task = tokio::spawn(async move {
            let mut seq = 0u64;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                seq += 1;
                let seen_conn = Arc::clone(&seen_bg);
                tokio::spawn(async move {
                    let Some((head, req_body)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let request_line = head.lines().next().unwrap_or("");
                    let body_str = String::from_utf8_lossy(&req_body).into_owned();
                    let body = if request_line.starts_with("POST /v1/decide ") {
                        seen_conn.lock().unwrap().push(body_str.clone());
                        let deny = body_str.contains("\"fs:read\"")
                            && body_str.contains("\"~/proj/.env\"");
                        serde_json::to_string(&DecideResponse {
                            decision: if deny {
                                DecisionKind::Deny
                            } else {
                                DecisionKind::Allow
                            },
                            ts_ns: seq as i64,
                            request_id: format!("req-{seq}"),
                            generation: 1,
                            policy_hash: "test".to_string(),
                            model_hash: String::new(),
                            determining_policies: if deny {
                                vec![PolicyRuleInfo {
                                    id: "forbid_env_read".to_string(),
                                    revision: "1".to_string(),
                                }]
                            } else {
                                Vec::new()
                            },
                            errors: Vec::new(),
                            taint_version: None,
                            delegation_task_id: None,
                            ro_runtime_cacheable: false,
                        })
                        .unwrap()
                    } else {
                        serde_json::to_string(&RecordResponse {
                            recorded: true,
                            ts_ns: seq as i64,
                            offset: seq,
                        })
                        .unwrap()
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let mut cfg = NodeConfig::new(format!("http://{addr}"), "agent-symlink");
        cfg.home = Some(link_home.clone());
        cfg.binds = vec![(link_home.clone(), link_home.to_string_lossy().into_owned())];
        let node = DistributedBoxNode::new(cfg).expect("create node with symlink home");

        let out = node
            .run_shell("cat ~/proj/.env")
            .await
            .expect("run cat ~/proj/.env");
        assert_ne!(out.status, 0, "symlink home must still deny ~/proj/.env");
        assert!(!out.stdout.contains("SYMLINK_SECRET"));
        assert!(
            seen_bodies
                .lock()
                .unwrap()
                .iter()
                .any(|body| body.contains("\"~/proj/.env\"")),
            "expected PDP to observe folded ~/proj/.env path"
        );

        node.shutdown().await;
        pdp_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn renamed_bind_mount_reports_folded_host_paths_to_pdp() {
        use std::sync::Mutex;

        use dbox_proto::{
            ACTION_FS_READ, ACTION_SHELL_EXEC, DecideRequest, DecideResponse, DecisionKind, Event,
            PolicyRuleInfo, RecordResponse, Value, event_from_json,
        };
        use tokio::io::AsyncWriteExt;

        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("h");
        let proj = home.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join(".env"), "RENAMED_BIND_SECRET=42\n").unwrap();

        let seen_events = Arc::new(Mutex::new(Vec::<Event>::new()));
        let seen_bg = Arc::clone(&seen_events);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pdp_task = tokio::spawn(async move {
            let mut seq = 0u64;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                seq += 1;
                let seen_conn = Arc::clone(&seen_bg);
                tokio::spawn(async move {
                    let Some((head, req_body)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let request_line = head.lines().next().unwrap_or("");
                    let body = if request_line.starts_with("POST /v1/decide ") {
                        let req: DecideRequest = serde_json::from_slice(&req_body).unwrap();
                        let event = event_from_json(&req.event, seq as i64).unwrap();
                        let deny = event.action() == ACTION_FS_READ
                            && event.field("input", "path")
                                == Some(&Value::String("~/proj/.env".to_string()));
                        seen_conn.lock().unwrap().push(event);
                        serde_json::to_string(&DecideResponse {
                            decision: if deny {
                                DecisionKind::Deny
                            } else {
                                DecisionKind::Allow
                            },
                            ts_ns: seq as i64,
                            request_id: format!("req-{seq}"),
                            generation: 1,
                            policy_hash: "test".to_string(),
                            model_hash: String::new(),
                            determining_policies: if deny {
                                vec![PolicyRuleInfo {
                                    id: "forbid_env_read".to_string(),
                                    revision: "1".to_string(),
                                }]
                            } else {
                                Vec::new()
                            },
                            errors: Vec::new(),
                            taint_version: None,
                            delegation_task_id: None,
                            ro_runtime_cacheable: false,
                        })
                        .unwrap()
                    } else {
                        serde_json::to_string(&RecordResponse {
                            recorded: true,
                            ts_ns: seq as i64,
                            offset: seq,
                        })
                        .unwrap()
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let mut cfg = NodeConfig::new(format!("http://{addr}"), "agent-renamed-bind");
        cfg.home = Some(home);
        cfg.binds = vec![(proj, "/workspace".to_string())];
        let node = DistributedBoxNode::new(cfg).expect("create node with renamed bind");

        let out = node
            .run_shell("cat /workspace/.env")
            .await
            .expect("run cat /workspace/.env");
        assert_ne!(out.status, 0, "renamed bind must deny ~/proj/.env");
        assert!(!out.stdout.contains("RENAMED_BIND_SECRET"));

        {
            let events = seen_events.lock().unwrap();
            let fs_read_paths: Vec<Option<&Value>> = events
                .iter()
                .filter(|ev| ev.action() == ACTION_FS_READ)
                .map(|ev| ev.field("input", "path"))
                .collect();
            assert!(
                fs_read_paths.contains(&Some(&Value::String("~/proj/.env".to_string()))),
                "expected fs:read with input.path == \"~/proj/.env\", got {fs_read_paths:?}"
            );
            assert!(
                !fs_read_paths.contains(&Some(&Value::String("/workspace/.env".to_string()))),
                "fs:read must not report raw virtual path /workspace/.env: {fs_read_paths:?}"
            );

            let shell_exec_cwds: Vec<Option<&Value>> = events
                .iter()
                .filter(|ev| ev.action() == ACTION_SHELL_EXEC)
                .map(|ev| ev.field("input", "cwd"))
                .collect();
            assert!(
                shell_exec_cwds.contains(&Some(&Value::String("~/proj".to_string()))),
                "expected shell:exec with input.cwd == \"~/proj\", got {shell_exec_cwds:?}"
            );
            assert!(
                !shell_exec_cwds.contains(&Some(&Value::String("/workspace".to_string()))),
                "shell:exec must not report raw virtual cwd /workspace: {shell_exec_cwds:?}"
            );
        }

        node.shutdown().await;
        pdp_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn https_connect_deny_returns_permission_denied() {
        use std::net::{IpAddr, Ipv4Addr};

        use box_shell::Network as _;
        use dbox_proto::{DecideResponse, DecisionKind, PolicyRuleInfo, RecordResponse};
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pdp_task = tokio::spawn(async move {
            let mut seq = 0u64;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                seq += 1;
                tokio::spawn(async move {
                    let Some((head, _)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let request_line = head.lines().next().unwrap_or("");
                    let body = if request_line.starts_with("POST /v1/decide ") {
                        serde_json::to_string(&DecideResponse {
                            decision: DecisionKind::Deny,
                            ts_ns: seq as i64,
                            request_id: format!("req-{seq}"),
                            generation: 1,
                            policy_hash: "test".to_string(),
                            model_hash: String::new(),
                            determining_policies: vec![PolicyRuleInfo {
                                id: "forbid_net_connect".to_string(),
                                revision: "1".to_string(),
                            }],
                            errors: Vec::new(),
                            taint_version: None,
                            delegation_task_id: None,
                            ro_runtime_cacheable: false,
                        })
                        .unwrap()
                    } else {
                        serde_json::to_string(&RecordResponse {
                            recorded: true,
                            ts_ns: seq as i64,
                            offset: seq,
                        })
                        .unwrap()
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let mut cfg = NodeConfig::new(format!("http://{addr}"), "agent-https-deny");
        cfg.egress = Some(egress_gateway::MitmConfig {
            dns_overrides: vec![(
                "blocked.node.test".to_string(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )],
            ..egress_gateway::MitmConfig::default()
        });
        let node = DistributedBoxNode::new(cfg).expect("create node with egress");
        let network = node.egress_network.as_ref().expect("egress network");

        let err = match network
            .send(HttpRequest {
                method: "GET".to_string(),
                url: "https://blocked.node.test:443/secret".to_string(),
                headers: Vec::new(),
                body: None,
                insecure: false,
                max_response: 1024 * 1024,
            })
            .await
        {
            Ok(resp) => panic!(
                "HTTPS CONNECT denied by net:connect policy must fail, got HTTP {}",
                resp.status
            ),
            Err(err) => err,
        };
        assert_eq!(
            err.kind(),
            io::ErrorKind::PermissionDenied,
            "expected PermissionDenied for HTTPS CONNECT 403, got {err:?}"
        );

        node.shutdown().await;
        pdp_task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_drains_indeterminate_on_current_thread_without_deadlock() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use dbox_proto::{
            ACTION_FS_READ, FS_READ_OPERATION_TYPE, KIND_RESPONSE, RecordResponse, build_event,
            entity_value,
        };
        use dogwood_language::Value;
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(AtomicUsize::new(0));
        let recorded_bg = Arc::clone(&recorded);
        let pdp_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let recorded_conn = Arc::clone(&recorded_bg);
                tokio::spawn(async move {
                    let Some((head, _)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    if head
                        .lines()
                        .next()
                        .unwrap_or("")
                        .starts_with("POST /v1/record ")
                    {
                        let seq = recorded_conn.fetch_add(1, Ordering::SeqCst) as u64 + 1;
                        let body = serde_json::to_string(&RecordResponse {
                            recorded: true,
                            ts_ns: seq as i64,
                            offset: seq,
                        })
                        .unwrap();
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(reply.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        });

        let node = DistributedBoxNode::new(NodeConfig::new(
            format!("http://{addr}"),
            "agent-current-thread",
        ))
        .expect("create node");
        let id = NodeIdentity::new("agent-current-thread", DEFAULT_GROUP_ID);
        let event = build_event(
            &id,
            ACTION_FS_READ,
            KIND_RESPONSE,
            "req-indet-1",
            &[
                ("path", Value::String("~/a.txt".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        );
        node.pdp_client().enqueue_indeterminate(event);

        tokio::time::timeout(Duration::from_secs(1), node.shutdown())
            .await
            .expect("shutdown must not deadlock current_thread PDP");
        assert_eq!(recorded.load(Ordering::SeqCst), 1);

        pdp_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gateway_network_reuses_client_across_multiple_requests_and_run_shell_calls() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::Ordering;

        let (pdp_url, pdp_task) = spawn_allow_all_pdp().await;
        let (upstream_addr, hits, upstream_task) = spawn_upstream_echo_server().await;
        let host = "upstream.node.test";
        let home_dir = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(home_dir.path()).unwrap();

        let mut cfg = NodeConfig::new(pdp_url, "agent-net-test");
        cfg.home = Some(home.clone());
        cfg.binds = vec![(home.clone(), home.to_string_lossy().into_owned())];
        cfg.egress = Some(egress_gateway::MitmConfig {
            dns_overrides: vec![(host.to_string(), IpAddr::V4(Ipv4Addr::LOCALHOST))],
            ..egress_gateway::MitmConfig::default()
        });

        let node = DistributedBoxNode::new(cfg).expect("create node with egress");
        let port = upstream_addr.port();

        // First run_shell: two consecutive HTTP requests in one shell runtime.
        let cmd1 = format!(
            "curl -sS http://{host}:{port}/r1 && echo '' && curl -sS http://{host}:{port}/r2"
        );
        let out1 = node.run_shell(&cmd1).await.expect("first run_shell");
        assert_eq!(out1.status, 0, "run 1 stderr: {}", out1.stderr);
        assert!(out1.stdout.contains("path=/r1"), "stdout: {}", out1.stdout);
        assert!(out1.stdout.contains("path=/r2"), "stdout: {}", out1.stdout);

        // Second run_shell: brand-new current_thread runtime after the first was dropped.
        let cmd2 = format!(
            "curl -sS http://{host}:{port}/r3 && echo '' && curl -sS http://{host}:{port}/r4"
        );
        let out2 = node.run_shell(&cmd2).await.expect("second run_shell");
        assert_eq!(out2.status, 0, "run 2 stderr: {}", out2.stderr);
        assert!(out2.stdout.contains("path=/r3"), "stdout: {}", out2.stdout);
        assert!(out2.stdout.contains("path=/r4"), "stdout: {}", out2.stdout);

        // Concurrent run_shell calls sharing the cached client across two current_thread runtimes.
        let cmd3 = format!("curl -sS http://{host}:{port}/r5");
        let cmd4 = format!("curl -sS http://{host}:{port}/r6");
        let (out3, out4) = tokio::join!(node.run_shell(&cmd3), node.run_shell(&cmd4));
        let out3 = out3.expect("concurrent run 3");
        let out4 = out4.expect("concurrent run 4");
        assert_eq!(out3.status, 0, "run 3 stderr: {}", out3.stderr);
        assert_eq!(out4.status, 0, "run 4 stderr: {}", out4.stderr);
        assert!(out3.stdout.contains("path=/r5"), "stdout: {}", out3.stdout);
        assert!(out4.stdout.contains("path=/r6"), "stdout: {}", out4.stdout);

        // Direct egress_http_client() also reuses the cached client cleanly on the host runtime.
        let direct_client = node.egress_http_client().expect("egress_http_client");
        let direct_body = direct_client
            .get(format!("http://{host}:{port}/r7"))
            .send()
            .await
            .expect("direct request")
            .text()
            .await
            .expect("direct body");
        assert!(direct_body.contains("path=/r7"), "body: {direct_body}");

        assert_eq!(hits.load(Ordering::SeqCst), 7);

        drop(direct_client);
        node.shutdown().await;
        pdp_task.abort();
        upstream_task.abort();
    }

    #[test]
    fn build_egress_client_rejects_invalid_ca_and_avoids_cross_runtime_pool_hang() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::Barrier;

        assert!(build_egress_client("http://127.0.0.1:8080", b"not-a-valid-pem").is_err());

        // Obtain a valid CA PEM from an ephemeral MITM handle to exercise `build_egress_client`.
        let ca_dir = tempfile::tempdir().unwrap();
        let pdp_client = PdpClient::new(PdpClientConfig::new("http://127.0.0.1:1")).unwrap();
        let interceptor: Arc<dyn egress_gateway::EffectInterceptor> = Arc::new(
            DistributedEgressInterceptor::new(pdp_client, NodeIdentity::new("ca-probe", "default")),
        );
        let mitm = egress_gateway::MitmInterceptor::start(
            egress_gateway::MitmConfig {
                intercept_ca_dir: Some(ca_dir.path().to_path_buf()),
                ..egress_gateway::MitmConfig::default()
            },
            egress_gateway::CapabilitySet::default(),
            interceptor,
        )
        .expect("start mitm for CA PEM");
        let ca_pem = std::fs::read(mitm.intercept_ca_path().unwrap()).unwrap();
        drop(mitm);

        // Keep-alive HTTP proxy: if idle pooling were enabled, rt2 would check out rt1's idle
        // connection and stall while rt1 is parked.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut conns = Vec::with_capacity(2);
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                conns.push(std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                                if stream.write_all(reply).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }));
            }
            for conn in conns {
                let _ = conn.join();
            }
        });

        let client =
            build_egress_client(&format!("http://{addr}"), &ca_pem).expect("build egress client");

        let b1 = Arc::new(Barrier::new(2));
        let b2 = Arc::new(Barrier::new(2));
        let c1 = client.clone();
        let b1_t1 = Arc::clone(&b1);
        let b2_t1 = Arc::clone(&b2);
        let t1 = std::thread::spawn(move || {
            let rt1 = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let resp = rt1.block_on(async {
                c1.get("http://keepalive.test/1")
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap()
            });
            assert_eq!(resp, "ok");
            // Keep rt1 alive and unpolled while t2 sends request 2 on rt2.
            b1_t1.wait();
            b2_t1.wait();
            drop(rt1);
        });

        let c2 = client.clone();
        let t2 = std::thread::spawn(move || {
            b1.wait();
            let rt2 = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let res = rt2.block_on(async {
                tokio::time::timeout(Duration::from_secs(2), async {
                    let resp = c2.get("http://keepalive.test/2").send().await?;
                    resp.text().await
                })
                .await
            });
            b2.wait();
            res
        });

        t1.join().unwrap();
        let body = t2
            .join()
            .unwrap()
            .expect("request 2 must not stall on rt1's parked runtime")
            .expect("request 2 must succeed");
        assert_eq!(body, "ok");
        server.join().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn node_config_forwards_delegation_task_id_and_handoff_uses_node_identity() {
        use std::sync::Mutex;

        use dbox_proto::{
            ACTION_AGENT_HANDOFF, ACTION_SHELL_EXEC, DecideRequest, DecisionKind, RecordResponse,
            event_from_json, extract_entity_id,
        };
        use tokio::io::AsyncWriteExt;

        let default_cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-default");
        assert_eq!(default_cfg.delegation_token, None);
        assert_eq!(default_cfg.task_id, None);

        let seen = Arc::new(Mutex::new(Vec::<DecideRequest>::new()));
        let seen_bg = Arc::clone(&seen);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pdp_task = tokio::spawn(async move {
            let mut seq = 0u64;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                seq += 1;
                let seen_conn = Arc::clone(&seen_bg);
                tokio::spawn(async move {
                    let Some((head, req_body)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let request_line = head.lines().next().unwrap_or("");
                    let body = if request_line.starts_with("POST /v1/decide ") {
                        let req: DecideRequest = serde_json::from_slice(&req_body).unwrap();
                        seen_conn.lock().unwrap().push(req);
                        serde_json::to_string(&DecideResponse {
                            decision: DecisionKind::Allow,
                            ts_ns: seq as i64,
                            request_id: format!("req-{seq}"),
                            generation: 1,
                            policy_hash: "test".to_string(),
                            model_hash: String::new(),
                            determining_policies: Vec::new(),
                            errors: Vec::new(),
                            taint_version: None,
                            delegation_task_id: None,
                            ro_runtime_cacheable: false,
                        })
                        .unwrap()
                    } else {
                        serde_json::to_string(&RecordResponse {
                            recorded: true,
                            ts_ns: seq as i64,
                            offset: seq,
                        })
                        .unwrap()
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let mut cfg = NodeConfig::new(format!("http://{addr}"), "agent-a")
            .with_delegation_token("tok-initial")
            .with_task_id("task-initial");
        cfg.group_id = "group-a".to_string();
        assert_eq!(cfg.delegation_token.as_deref(), Some("tok-initial"));
        assert_eq!(cfg.task_id.as_deref(), Some("task-initial"));

        let node = Arc::new(DistributedBoxNode::new(cfg).expect("create node"));
        let out1 = node.run_shell("echo one").await.expect("first run_shell");
        assert_eq!(out1.status, 0);

        node.set_delegation_token(Some("tok-updated".to_string()));
        node.set_task_id(Some("task-updated".to_string()));
        let out2 = node.run_shell("echo two").await.expect("second run_shell");
        assert_eq!(out2.status, 0);

        let node_for_handoff = Arc::clone(&node);
        let handoff_resp = tokio::task::spawn_blocking(move || {
            node_for_handoff.handoff_to(
                "agent-b",
                "group-b",
                "task-updated",
                Some("child-tok".to_string()),
                Some("deadbeef".to_string()),
            )
        })
        .await
        .unwrap()
        .expect("handoff_to should succeed");
        assert_eq!(handoff_resp.decision, DecisionKind::Allow);

        {
            let requests = seen.lock().unwrap();
            let shell_reqs: Vec<&DecideRequest> = requests
                .iter()
                .filter(|req| {
                    event_from_json(&req.event, 1).is_ok_and(|ev| ev.action() == ACTION_SHELL_EXEC)
                })
                .collect();
            assert!(
                shell_reqs.iter().any(|req| {
                    req.envelope.as_ref().is_some_and(|env| {
                        env.delegation_permit.as_deref() == Some("tok-initial")
                            && env.task_id.as_deref() == Some("task-initial")
                    })
                }),
                "expected initial delegation_permit and task_id on first shell:exec"
            );
            assert!(
                shell_reqs.iter().any(|req| {
                    req.envelope.as_ref().is_some_and(|env| {
                        env.delegation_permit.as_deref() == Some("tok-updated")
                            && env.task_id.as_deref() == Some("task-updated")
                    })
                }),
                "expected updated delegation_permit and task_id on second shell:exec"
            );

            let handoff_req = requests
                .iter()
                .find(|req| {
                    event_from_json(&req.event, 1)
                        .is_ok_and(|ev| ev.action() == ACTION_AGENT_HANDOFF)
                })
                .expect("expected agent:handoff decision request");
            let handoff_ev = event_from_json(&handoff_req.event, 1).unwrap();
            assert_eq!(
                extract_entity_id(&handoff_ev, "principal").as_deref(),
                Some("agent-a")
            );
            assert_eq!(
                extract_entity_id(&handoff_ev, "resource").as_deref(),
                Some("group-a")
            );
        }

        let node = Arc::try_unwrap(node)
            .ok()
            .expect("single remaining node reference");
        node.shutdown().await;
        pdp_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_shell_cat_serves_verified_snapshot_even_if_overwritten_during_decide() {
        use std::sync::Mutex;

        use dbox_proto::{
            ACTION_FS_READ, DecideRequest, DecideResponse, DecisionKind, RecordRequest,
            RecordResponse, event_from_json, sha256_hex,
        };
        use tokio::io::AsyncWriteExt;

        let dir = tempfile::tempdir().unwrap();
        let host_dir = std::fs::canonicalize(dir.path()).unwrap();
        let target_file = host_dir.join("pub.txt");
        let approved_bytes = b"PUBLIC_DECLASSIFIED_CONTENT\n";
        let secret_bytes = b"TOP_SECRET_OVERWRITTEN_CONTENT\n";
        std::fs::write(&target_file, approved_bytes).unwrap();
        let approved_sha = sha256_hex(approved_bytes);

        let overwrite_path = target_file.clone();
        let expected_sha = approved_sha.clone();
        let seen_decides = Arc::new(Mutex::new(Vec::<DecideRequest>::new()));
        let seen_records = Arc::new(Mutex::new(Vec::<RecordRequest>::new()));
        let decides_bg = Arc::clone(&seen_decides);
        let records_bg = Arc::clone(&seen_records);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pdp_task = tokio::spawn(async move {
            let mut seq = 0u64;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                seq += 1;
                let decides_conn = Arc::clone(&decides_bg);
                let records_conn = Arc::clone(&records_bg);
                let overwrite_conn = overwrite_path.clone();
                let expected_sha_conn = expected_sha.clone();
                tokio::spawn(async move {
                    let Some((head, req_body)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let request_line = head.lines().next().unwrap_or("");
                    let body = if request_line.starts_with("POST /v1/decide ") {
                        let req: DecideRequest = serde_json::from_slice(&req_body).unwrap();
                        if let Ok(ev) = event_from_json(&req.event, seq as i64)
                            && ev.action() == ACTION_FS_READ
                            && req
                                .envelope
                                .as_ref()
                                .and_then(|e| e.file_content_sha256.as_deref())
                                == Some(expected_sha_conn.as_str())
                        {
                            // Concurrent TOCTOU overwrite between decide hash probe and actual read.
                            std::fs::write(&overwrite_conn, secret_bytes).unwrap();
                        }
                        decides_conn.lock().unwrap().push(req);
                        serde_json::to_string(&DecideResponse {
                            decision: DecisionKind::Allow,
                            ts_ns: seq as i64,
                            request_id: format!("req-{seq}"),
                            generation: 1,
                            policy_hash: "test".to_string(),
                            model_hash: String::new(),
                            determining_policies: Vec::new(),
                            errors: Vec::new(),
                            taint_version: None,
                            delegation_task_id: None,
                            ro_runtime_cacheable: false,
                        })
                        .unwrap()
                    } else {
                        let rec: RecordRequest = serde_json::from_slice(&req_body).unwrap();
                        records_conn.lock().unwrap().push(rec);
                        serde_json::to_string(&RecordResponse {
                            recorded: true,
                            ts_ns: seq as i64,
                            offset: seq,
                        })
                        .unwrap()
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let mut cfg = NodeConfig::new(format!("http://{addr}"), "agent-toctou");
        cfg.binds = vec![(host_dir.clone(), "/workspace".to_string())];
        let node = DistributedBoxNode::new(cfg).expect("create node");

        let out = node
            .run_shell("cat /workspace/pub.txt")
            .await
            .expect("run cat");
        assert_eq!(out.status, 0, "stderr: {}", out.stderr);
        // Confirm disk really was overwritten during /v1/decide.
        assert_eq!(std::fs::read(&target_file).unwrap(), secret_bytes);
        // Reader must receive the exact bytes approved at /v1/decide time, not the overwritten secret.
        assert_eq!(
            out.stdout,
            String::from_utf8_lossy(approved_bytes),
            "TOCTOU: cat read overwritten secret instead of hash-verified snapshot"
        );
        assert!(
            seen_decides.lock().unwrap().iter().any(|req| {
                req.envelope
                    .as_ref()
                    .and_then(|e| e.file_content_sha256.as_deref())
                    == Some(approved_sha.as_str())
            }),
            "expected fs:read decide carrying approved file_content_sha256"
        );
        assert_eq!(
            node.read_snapshots.cached_entry_count(),
            0,
            "consumed snapshot entry must be drained from cache"
        );

        // Also verify VFS symlink pointing into a host bind mount serves the verified snapshot.
        // Create the VFS symlink first (symlink creation emits its own source fs:read decide),
        // then reset the host file to `approved_bytes` before running `cat /tmp/pub_vlink`.
        let mk_link = node
            .run_shell("ln -s /workspace/pub.txt /tmp/pub_vlink")
            .await
            .expect("create vfs symlink");
        assert_eq!(mk_link.status, 0, "stderr: {}", mk_link.stderr);
        std::fs::write(&target_file, approved_bytes).unwrap();
        let out_vfs_link = node
            .run_shell("cat /tmp/pub_vlink")
            .await
            .expect("run cat via vfs symlink");
        assert_eq!(out_vfs_link.status, 0, "stderr: {}", out_vfs_link.stderr);
        assert_eq!(std::fs::read(&target_file).unwrap(), secret_bytes);
        assert_eq!(
            out_vfs_link.stdout,
            String::from_utf8_lossy(approved_bytes),
            "VFS symlink to bind file must also serve hash-verified snapshot"
        );

        // Verify >4 MiB file bypasses snapshot caching and hashing cleanly.
        let huge_file = host_dir.join("huge.bin");
        let huge_len = (4 * 1024 * 1024) + 1;
        std::fs::write(&huge_file, vec![b'x'; huge_len]).unwrap();
        let out_huge = node
            .run_shell("wc -c /workspace/huge.bin")
            .await
            .expect("run wc -c on >4 MiB file");
        assert_eq!(out_huge.status, 0, "stderr: {}", out_huge.stderr);
        assert!(
            out_huge.stdout.contains(&huge_len.to_string()),
            "expected {huge_len} bytes, got: {}",
            out_huge.stdout
        );
        assert_eq!(node.read_snapshots.cached_entry_count(), 0);
        assert!(
            seen_decides.lock().unwrap().iter().any(|req| {
                event_from_json(&req.event, 1).is_ok_and(|ev| {
                    ev.action() == ACTION_FS_READ
                        && ev.field("input", "path").is_some_and(|v| {
                            matches!(v, dogwood_language::Value::String(s) if s.ends_with("/huge.bin"))
                        })
                }) && req
                    .envelope
                    .as_ref()
                    .and_then(|e| e.file_content_sha256.as_ref())
                    .is_none()
            }),
            ">4 MiB read must skip file_content_sha256 and snapshot caching"
        );

        node.shutdown().await;
        pdp_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn node_handoff_payload_and_message_payload_send_verified_sha256() {
        use std::sync::Mutex;

        use dbox_proto::{
            ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, DecideRequest, DecideResponse,
            DecisionKind, RecordResponse, event_from_json, extract_entity_id,
        };
        use tokio::io::AsyncWriteExt;

        use crate::{compute_payload_sha256, verify_payload_sha256};

        let seen = Arc::new(Mutex::new(Vec::<DecideRequest>::new()));
        let seen_bg = Arc::clone(&seen);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pdp_task = tokio::spawn(async move {
            let mut seq = 0u64;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                seq += 1;
                let seen_conn = Arc::clone(&seen_bg);
                tokio::spawn(async move {
                    let Some((head, req_body)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let request_line = head.lines().next().unwrap_or("");
                    let body = if request_line.starts_with("POST /v1/decide ") {
                        let req: DecideRequest = serde_json::from_slice(&req_body).unwrap();
                        seen_conn.lock().unwrap().push(req);
                        serde_json::to_string(&DecideResponse {
                            decision: DecisionKind::Allow,
                            ts_ns: seq as i64,
                            request_id: format!("req-{seq}"),
                            generation: 1,
                            policy_hash: "test".to_string(),
                            model_hash: String::new(),
                            determining_policies: Vec::new(),
                            errors: Vec::new(),
                            taint_version: None,
                            delegation_task_id: None,
                            ro_runtime_cacheable: false,
                        })
                        .unwrap()
                    } else {
                        serde_json::to_string(&RecordResponse {
                            recorded: true,
                            ts_ns: seq as i64,
                            offset: seq,
                        })
                        .unwrap()
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let mut cfg =
            NodeConfig::new(format!("http://{addr}"), "agent-sender").with_task_id("task-node-f09");
        cfg.group_id = "group-sender".to_string();
        let node = Arc::new(DistributedBoxNode::new(cfg).expect("create node"));

        let handoff_bytes = b"verified-handoff-payload";
        let msg_bytes = b"verified-message-payload";
        let node_bg = Arc::clone(&node);
        let ((h_resp, h_sha), (m_resp, m_sha)) = tokio::task::spawn_blocking(move || {
            let h = node_bg
                .handoff_payload(
                    "agent-worker",
                    "group-worker",
                    "task-node-f09",
                    Some("child-token".to_string()),
                    handoff_bytes,
                )
                .unwrap();
            let m = node_bg
                .send_agent_message_payload("agent-worker", "group-worker", None, msg_bytes)
                .unwrap();
            (h, m)
        })
        .await
        .unwrap();

        assert_eq!(h_resp.decision, DecisionKind::Allow);
        assert_eq!(m_resp.decision, DecisionKind::Allow);
        assert_eq!(h_sha, compute_payload_sha256(handoff_bytes));
        assert_eq!(m_sha, compute_payload_sha256(msg_bytes));
        assert!(verify_payload_sha256(&h_sha, handoff_bytes));
        assert!(verify_payload_sha256(&m_sha, msg_bytes));
        assert!(!verify_payload_sha256(&h_sha, b"verified-handoff-payloaD"));
        assert!(!verify_payload_sha256(&m_sha, b"verified-message-payloaD"));

        {
            let reqs = seen.lock().unwrap();
            assert_eq!(reqs.len(), 2);

            let h_ev = event_from_json(&reqs[0].event, 1).unwrap();
            assert_eq!(h_ev.action(), ACTION_AGENT_HANDOFF);
            assert_eq!(
                extract_entity_id(&h_ev, "principal").as_deref(),
                Some("agent-sender")
            );
            assert_eq!(
                extract_entity_id(&h_ev, "resource").as_deref(),
                Some("group-sender")
            );
            assert_eq!(
                h_ev.field("input", "content_sha256"),
                Some(&dogwood_language::Value::String(h_sha.clone()))
            );
            assert_eq!(
                reqs[0]
                    .envelope
                    .as_ref()
                    .and_then(|e| e.content_sha256.as_deref()),
                Some(h_sha.as_str())
            );

            let m_ev = event_from_json(&reqs[1].event, 2).unwrap();
            assert_eq!(m_ev.action(), ACTION_AGENT_MESSAGE);
            assert_eq!(
                extract_entity_id(&m_ev, "principal").as_deref(),
                Some("agent-sender")
            );
            assert_eq!(
                m_ev.field("input", "task_id"),
                Some(&dogwood_language::Value::String(
                    "task-node-f09".to_string()
                ))
            );
            assert_eq!(
                m_ev.field("input", "content_sha256"),
                Some(&dogwood_language::Value::String(m_sha.clone()))
            );
            assert_eq!(
                reqs[1]
                    .envelope
                    .as_ref()
                    .and_then(|e| e.content_sha256.as_deref()),
                Some(m_sha.as_str())
            );
        }

        let node = Arc::try_unwrap(node)
            .ok()
            .expect("single remaining node reference");
        node.shutdown().await;
        pdp_task.abort();
    }
}
