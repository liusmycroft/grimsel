//! Policy interceptor bridging `box-shell` filesystem and command effects to the remote PDP.
//!
//! [`DistributedShellInterceptor`] translates virtual shell effects (`fs:*`, `shell:exec`,
//! `shell:spawn`) into Dogwood events, enforces fail-closed authorization via [`PdpClient`],
//! and records post-execution or indeterminate outcomes.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use box_shell::{
    EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, EffectResult, FsOperation,
    FsPairOperation,
};
#[cfg(test)]
use dbox_proto::sha256_hex;
use dbox_proto::{
    ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_OTHER, ACTION_FS_READ, ACTION_FS_WRITE,
    ACTION_SHELL_EXEC, ACTION_SHELL_SPAWN, DecisionKind, FS_DELETE_OPERATION_TYPE,
    FS_MOVE_OPERATION_TYPE, FS_OTHER_OPERATION_TYPE, FS_READ_OPERATION_TYPE,
    FS_RESPONSE_RESULT_TYPE, FS_WRITE_OPERATION_TYPE, FileObjectMeta, KIND_ERROR, KIND_REQUEST,
    KIND_RESPONSE, NodeIdentity, RequestEnvelope, build_event, clamp_len, entity_value,
    reported_path,
};
use dogwood_language::{Event, Value};

use crate::client::{PdpClient, compute_payload_sha256};
use crate::format_denial;

/// Maximum regular file size (4 MiB) hashed by `dbox-node` for `file_content_sha256`
/// completion and read-drift verification. Files above this cap skip hashing and stay `Pending`
/// for automated review unless reviewed manually; keep `dbox-redactor`'s `watch.max_file_bytes`
/// at or below this limit (default 2 MiB).
pub const MAX_HASHED_FILE_BYTES: u64 = 4 * 1024 * 1024;

tokio::task_local! {
    static FALLBACK_READ_CAPTURE: Arc<Mutex<Option<Vec<u8>>>>;
}

/// Runs `fut` inside a task-local capture scope so fallback `ShellKernel::open` paths (such as VFS
/// symlinks pointing into a bind mount) can still substitute the hash-verified bytes from decide.
pub(crate) async fn scope_fallback_read_capture<F: std::future::Future>(
    slot: Arc<Mutex<Option<Vec<u8>>>>,
    fut: F,
) -> F::Output {
    FALLBACK_READ_CAPTURE.scope(slot, fut).await
}

/// Single-open verified snapshot of a regular file within `MAX_HASHED_FILE_BYTES`.
pub(crate) struct VerifiedReadSnapshot {
    pub(crate) bytes: Vec<u8>,
    pub(crate) file_meta: Option<FileObjectMeta>,
    pub(crate) sha256: String,
}

struct CachedSnapshotEntry {
    id: u64,
    bytes: Vec<u8>,
    consumed: Arc<AtomicBool>,
}

/// Shared one-shot buffer of `/v1/decide`-approved file reads consumed by `SnapshotCachingKernel`.
#[derive(Clone, Default)]
pub(crate) struct ReadSnapshotCache {
    next_id: Arc<AtomicU64>,
    entries: Arc<Mutex<HashMap<PathBuf, VecDeque<CachedSnapshotEntry>>>>,
}

impl ReadSnapshotCache {
    fn insert(&self, host_path: PathBuf, bytes: Vec<u8>) -> SnapshotHandle {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let consumed = Arc::new(AtomicBool::new(false));
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(host_path.clone())
            .or_default()
            .push_back(CachedSnapshotEntry {
                id,
                bytes,
                consumed: Arc::clone(&consumed),
            });
        SnapshotHandle {
            cache: self.clone(),
            host_path,
            id,
            consumed,
        }
    }

    pub(crate) fn take_by_id(&self, host_path: &Path, id: u64) -> Option<Vec<u8>> {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let queue = map.get_mut(host_path)?;
        let pos = queue.iter().position(|entry| entry.id == id)?;
        let entry = queue.remove(pos)?;
        if queue.is_empty() {
            map.remove(host_path);
        }
        entry.consumed.store(true, Ordering::Release);
        Some(entry.bytes)
    }

    fn remove_unconsumed(&self, host_path: &Path, id: u64) {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(queue) = map.get_mut(host_path) {
            if let Some(pos) = queue.iter().position(|entry| entry.id == id) {
                queue.remove(pos);
            }
            if queue.is_empty() {
                map.remove(host_path);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn cached_entry_count(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(VecDeque::len)
            .sum()
    }
}

struct SnapshotHandle {
    cache: ReadSnapshotCache,
    host_path: PathBuf,
    id: u64,
    consumed: Arc<AtomicBool>,
}

impl SnapshotHandle {
    fn id(&self) -> u64 {
        self.id
    }

    fn is_consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }
}

impl Drop for SnapshotHandle {
    fn drop(&mut self) {
        if !self.consumed.load(Ordering::Acquire) {
            self.cache.remove_unconsumed(&self.host_path, self.id);
        }
    }
}

/// `box-shell` [`EffectInterceptor`] that authorizes shell and filesystem effects via a remote PDP.
pub struct DistributedShellInterceptor {
    client: PdpClient,
    identity: NodeIdentity,
    homes: Vec<PathBuf>,
    bind_mappings: Vec<(PathBuf, PathBuf)>,
    spawn_credentials: BTreeMap<String, Vec<String>>,
    snapshot_cache: Option<ReadSnapshotCache>,
}

impl DistributedShellInterceptor {
    /// Creates a new [`DistributedShellInterceptor`] bound to `client` and `identity`.
    ///
    /// When `home` is `Some`, paths beneath it are folded to `~` / `~/...` before evaluation.
    /// Use [`Self::with_home_alias`] to register additional canonical or symlinked home prefixes
    /// that must fold identically, and [`Self::with_bind_mapping`] to translate virtual bind mount
    /// paths back to host paths before `~` folding.
    pub fn new(
        client: PdpClient,
        identity: NodeIdentity,
        home: Option<PathBuf>,
        spawn_credentials: BTreeMap<String, Vec<String>>,
    ) -> Self {
        Self {
            client,
            identity,
            homes: home.into_iter().collect(),
            bind_mappings: Vec::new(),
            spawn_credentials,
            snapshot_cache: None,
        }
    }

    /// Attaches a shared one-shot verified read snapshot cache used by `DistributedBoxNode`.
    pub(crate) fn with_snapshot_cache(mut self, cache: ReadSnapshotCache) -> Self {
        self.snapshot_cache = Some(cache);
        self
    }

    /// Registers an additional home directory alias checked during `~` path normalization.
    ///
    /// Aliases are evaluated in registration order after the primary `home` passed to
    /// [`Self::new`], ensuring symlinked virtual homes and canonical host homes fold consistently.
    pub fn with_home_alias(mut self, alias: PathBuf) -> Self {
        if !self.homes.contains(&alias) {
            self.homes.push(alias);
        }
        self
    }

    /// Registers a virtual-to-host bind mount mapping used to translate virtual shell paths
    /// back to host paths before `~` home folding and policy evaluation.
    ///
    /// Mappings are matched by longest normalized virtual prefix first.
    pub fn with_bind_mapping(mut self, virtual_mount: PathBuf, host_dir: PathBuf) -> Self {
        let virtual_mount = if virtual_mount.is_absolute() {
            PathBuf::from(normalize_virtual(&virtual_mount.to_string_lossy()))
        } else {
            virtual_mount
        };
        if virtual_mount.as_os_str().is_empty() {
            return self;
        }
        if let Some((_, existing_host)) = self
            .bind_mappings
            .iter_mut()
            .find(|(existing_virtual, _)| existing_virtual.as_path() == virtual_mount.as_path())
        {
            *existing_host = host_dir;
        } else {
            self.bind_mappings.push((virtual_mount, host_dir));
            self.bind_mappings.sort_by(|(a, _), (b, _)| {
                b.components()
                    .count()
                    .cmp(&a.components().count())
                    .then_with(|| a.cmp(b))
            });
        }
        self
    }

    fn fold_home_path(&self, target: &Path) -> String {
        for home in &self.homes {
            let reported = reported_path(target, Some(home.as_path()));
            if reported == "~" || reported.starts_with("~/") {
                return reported;
            }
        }
        reported_path(target, None)
    }

    fn resolve_host_path(&self, virtual_path: &str) -> PathBuf {
        let normalized_input: Cow<'_, str> = if Path::new(virtual_path).is_absolute() {
            Cow::Owned(normalize_virtual(virtual_path))
        } else {
            Cow::Borrowed(virtual_path)
        };
        let normalized_path = Path::new(normalized_input.as_ref());
        self.bind_mappings
            .iter()
            .find_map(|(virtual_mount, host_dir)| {
                let rel = normalized_path.strip_prefix(virtual_mount).ok()?;
                Some(if rel.as_os_str().is_empty() {
                    host_dir.clone()
                } else {
                    host_dir.join(rel)
                })
            })
            .unwrap_or_else(|| normalized_path.to_path_buf())
    }

    fn report_virtual_path(&self, path: &str) -> String {
        let host_path = self.resolve_host_path(path);
        self.fold_home_path(&host_path)
    }

    fn report_host_path(&self, path: &str) -> String {
        self.fold_home_path(Path::new(path))
    }

    fn credential_reads(&self, program_path: &str) -> &[String] {
        self.spawn_credentials
            .get(program_path)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    fn writable_mounts(&self) -> Vec<String> {
        let mut mounts = BTreeSet::new();
        for (virtual_mount, host_dir) in &self.bind_mappings {
            let host_reported = self.fold_home_path(host_dir);
            if !host_reported.is_empty() {
                mounts.insert(host_reported);
            }
            let raw_virtual = virtual_mount.to_string_lossy();
            let virtual_reported = if raw_virtual == "/" {
                "/"
            } else {
                raw_virtual.trim_end_matches('/')
            };
            if !virtual_reported.is_empty() {
                mounts.insert(virtual_reported.to_string());
            }
        }
        if !self.homes.is_empty() {
            mounts.insert("~".to_string());
        }
        if mounts.is_empty() {
            mounts.insert("/".to_string());
        }
        mounts.into_iter().collect()
    }

    fn permit(&self, admitted: Admitted) -> Box<dyn EffectPermit> {
        Box::new(DistributedShellPermit {
            client: self.client.clone(),
            identity: self.identity.clone(),
            admitted,
        })
    }

    async fn authorize(&self, action: &str, inputs: &[(&str, Value)]) -> io::Result<String> {
        self.authorize_with_envelope(action, inputs, None).await
    }

    async fn authorize_with_envelope(
        &self,
        action: &str,
        inputs: &[(&str, Value)],
        envelope: Option<RequestEnvelope>,
    ) -> io::Result<String> {
        let request_id = self.client.next_request_id(&self.identity.agent_id);
        let event = build_event(
            &self.identity,
            action,
            KIND_REQUEST,
            &request_id,
            inputs,
            None,
        );
        let resp = self
            .client
            .decide_with_envelope_async(event, envelope)
            .await
            .map_err(|err| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("pdp authorization failed for {action}: {err}"),
                )
            })?;
        match resp.decision {
            DecisionKind::Allow => Ok(request_id),
            DecisionKind::Deny => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format_denial(action, &resp),
            )),
        }
    }

    async fn authorize_fs(
        &self,
        path: &str,
        op: FsOp,
        envelope: Option<RequestEnvelope>,
    ) -> io::Result<String> {
        let inputs = fs_inputs(path, op);
        self.authorize_with_envelope(op.action_id(), &inputs, envelope)
            .await
    }

    /// Authorizes a single-open verified read snapshot and, only on `Allow`, stages its bytes in
    /// the shared [`ReadSnapshotCache`] for immediate one-shot consumption without a second open.
    pub(crate) async fn intercept_verified_read(
        &self,
        virtual_path: &str,
        snapshot: VerifiedReadSnapshot,
    ) -> io::Result<(Box<dyn EffectPermit>, PathBuf, u64)> {
        let host_path = self.resolve_host_path(virtual_path);
        let reported = self.fold_home_path(&host_path);
        let VerifiedReadSnapshot {
            bytes,
            file_meta,
            sha256,
        } = snapshot;
        let decide_envelope = RequestEnvelope {
            file_meta,
            file_content_sha256: Some(sha256.clone()),
            ..RequestEnvelope::default()
        };
        // On Deny or PDP error, `bytes` is dropped immediately and never enters the cache.
        let request_id = self
            .authorize_fs(&reported, FsOp::ReadContent, Some(decide_envelope))
            .await?;
        let cache = self
            .snapshot_cache
            .as_ref()
            .ok_or_else(|| io::Error::other("snapshot_cache is not configured"))?;
        let handle = cache.insert(host_path.clone(), bytes);
        let snapshot_id = handle.id();
        let permit = self.permit(Admitted::Filesystem {
            request_id,
            path: reported,
            host_path: host_path.clone(),
            file_meta,
            initial_sha256: Some(sha256),
            follow_symlinks: true,
            pre_nlink: None,
            operation: FsOp::ReadContent,
            snapshot: Some(handle),
            snapshot_served: false,
        });
        Ok((permit, host_path, snapshot_id))
    }
}

#[async_trait]
impl EffectInterceptor for DistributedShellInterceptor {
    async fn intercept(&self, effect: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        match effect {
            EffectAttempt::Filesystem {
                operation: FsOperation::Locate,
                ..
            } => Ok(Box::new(LocatePermit)),
            EffectAttempt::Filesystem { path, operation } => {
                let op = map_fs_operation(*operation);
                let follow_symlinks = operation_follows_symlinks(*operation);
                let host_path = self.resolve_host_path(path);
                let reported = self.fold_home_path(&host_path);
                let fallback_slot = if op == FsOp::ReadContent && self.snapshot_cache.is_some() {
                    FALLBACK_READ_CAPTURE.try_with(Arc::clone).ok()
                } else {
                    None
                };
                let (decide_envelope, pending_bytes) = if fallback_slot.is_some() {
                    if let Some(snapshot) = read_verified_file_snapshot(&host_path) {
                        let env = RequestEnvelope {
                            file_meta: snapshot.file_meta,
                            file_content_sha256: Some(snapshot.sha256),
                            ..RequestEnvelope::default()
                        };
                        (Some(env), Some(snapshot.bytes))
                    } else {
                        (fs_decide_envelope(&host_path, op, follow_symlinks), None)
                    }
                } else {
                    (fs_decide_envelope(&host_path, op, follow_symlinks), None)
                };
                let file_meta = decide_envelope.as_ref().and_then(|env| env.file_meta);
                let initial_sha256 = decide_envelope
                    .as_ref()
                    .and_then(|env| env.file_content_sha256.clone());
                let pre_nlink = (op.action_id() == ACTION_FS_DELETE)
                    .then(|| probe_nlink(&host_path))
                    .flatten();
                let request_id = self.authorize_fs(&reported, op, decide_envelope).await?;
                let snapshot_served =
                    if let (Some(slot), Some(bytes)) = (fallback_slot, pending_bytes) {
                        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(bytes);
                        true
                    } else {
                        false
                    };
                Ok(self.permit(Admitted::Filesystem {
                    request_id,
                    path: reported,
                    host_path,
                    file_meta,
                    initial_sha256,
                    follow_symlinks,
                    pre_nlink,
                    operation: op,
                    snapshot: None,
                    snapshot_served,
                }))
            }
            EffectAttempt::FilesystemPair {
                from,
                to,
                operation,
            } => {
                let pair_op = map_fs_pair_operation(*operation);
                let judged_src = judged_source(from, to, *operation);
                let source_host_path = self.resolve_host_path(&judged_src);
                let source_reported = self.fold_home_path(&source_host_path);
                let dest_host_path = self.resolve_host_path(to);
                let dest_reported = self.fold_home_path(&dest_host_path);

                let is_rename = matches!(operation, FsPairOperation::Rename { .. });
                let removal = destination_removal(*operation);
                let (
                    source_read_envelope,
                    source_file_meta,
                    dest_file_meta,
                    dest_pre_nlink,
                    move_envelope,
                ) = if is_rename {
                    let src_read_env =
                        fs_decide_envelope(&source_host_path, FsOp::ReadContent, false);
                    let src_meta = src_read_env.as_ref().and_then(|env| env.file_meta);
                    let (dst_meta, dst_nlink) = if removal.is_some() {
                        (
                            probe_file_meta(&dest_host_path, false),
                            probe_nlink(&dest_host_path),
                        )
                    } else {
                        (None, None)
                    };
                    let move_id = self.client.next_request_id("move");
                    let env = RequestEnvelope {
                        file_meta: src_meta,
                        move_id: Some(move_id),
                        move_src: Some(source_reported.clone()),
                        move_dst: Some(dest_reported.clone()),
                        ..RequestEnvelope::default()
                    };
                    (src_read_env, src_meta, dst_meta, dst_nlink, Some(env))
                } else if matches!(operation, FsPairOperation::Symlink) {
                    let src_read_env =
                        fs_decide_envelope(&source_host_path, FsOp::ReadContent, true);
                    let src_meta = src_read_env.as_ref().and_then(|env| env.file_meta);
                    (src_read_env, src_meta, None, None, None)
                } else {
                    (None, None, None, None, None)
                };

                let _ = self
                    .authorize_fs(&source_reported, pair_op, move_envelope.clone())
                    .await?;
                let source_read_id = self
                    .authorize_fs(&source_reported, FsOp::ReadContent, source_read_envelope)
                    .await?;
                let removal_id = match removal {
                    Some(rem_op) => Some(
                        self.authorize_fs(
                            &dest_reported,
                            rem_op,
                            file_meta_envelope(dest_file_meta),
                        )
                        .await?,
                    ),
                    None => None,
                };
                let request_id = self
                    .authorize_fs(&dest_reported, pair_op, move_envelope.clone())
                    .await?;

                Ok(
                    self.permit(Admitted::FilesystemPair(Box::new(AdmittedFilesystemPair {
                        request_id,
                        source_read_id,
                        removal_id,
                        source_read_path: is_rename.then_some(source_reported),
                        target_path: dest_reported,
                        dest_host_path,
                        destination_removal: removal,
                        operation: pair_op,
                        source_file_meta,
                        dest_file_meta,
                        dest_pre_nlink,
                        move_envelope,
                    }))),
                )
            }
            EffectAttempt::ShellRun {
                command,
                program,
                args,
                cwd,
                ..
            } => {
                let reported_cwd = self.report_virtual_path(cwd);
                let inputs = shell_exec_inputs(command, program, args, &reported_cwd);
                let request_id = self.authorize(ACTION_SHELL_EXEC, &inputs).await?;
                Ok(self.permit(Admitted::Command {
                    action: ACTION_SHELL_EXEC,
                    request_id,
                    inputs,
                    envelope: None,
                }))
            }
            EffectAttempt::ShellSpawn {
                command,
                program,
                program_path,
                args,
                cwd,
                ..
            } => {
                let reported_program_path = self.report_host_path(program_path);
                let reported_cwd = self.report_virtual_path(cwd);
                let credential_reads = self.credential_reads(program_path);
                let inputs = shell_spawn_inputs(
                    command,
                    program,
                    &reported_program_path,
                    credential_reads,
                    args,
                    &reported_cwd,
                );
                let spawn_envelope = RequestEnvelope {
                    writable_mounts: Some(self.writable_mounts()),
                    ..RequestEnvelope::default()
                };
                let request_id = self
                    .authorize_with_envelope(
                        ACTION_SHELL_SPAWN,
                        &inputs,
                        Some(spawn_envelope.clone()),
                    )
                    .await?;
                Ok(self.permit(Admitted::Command {
                    action: ACTION_SHELL_SPAWN,
                    request_id,
                    inputs,
                    envelope: Some(Box::new(spawn_envelope)),
                }))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "policy does not support this Shell effect",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsOp {
    ReadContent,
    ReadMetadata,
    Enumerate,
    ReadLink,
    ChangeDir,
    ExecFile,
    WriteContent,
    CreateDir,
    SetPermissions,
    Symlink,
    RemoveFile,
    RemoveDir,
    Rename,
    Other,
}

impl FsOp {
    fn action_id(self) -> &'static str {
        match self {
            Self::ReadContent
            | Self::ReadMetadata
            | Self::Enumerate
            | Self::ReadLink
            | Self::ChangeDir
            | Self::ExecFile => ACTION_FS_READ,
            Self::WriteContent | Self::CreateDir | Self::SetPermissions | Self::Symlink => {
                ACTION_FS_WRITE
            }
            Self::RemoveFile | Self::RemoveDir => ACTION_FS_DELETE,
            Self::Rename => ACTION_FS_MOVE,
            Self::Other => ACTION_FS_OTHER,
        }
    }

    fn operation_entity(self) -> (&'static str, &'static str) {
        match self {
            Self::ReadContent => (FS_READ_OPERATION_TYPE, "read_content"),
            Self::ReadMetadata => (FS_READ_OPERATION_TYPE, "read_metadata"),
            Self::Enumerate => (FS_READ_OPERATION_TYPE, "enumerate"),
            Self::ReadLink => (FS_READ_OPERATION_TYPE, "read_link"),
            Self::ChangeDir => (FS_READ_OPERATION_TYPE, "change_dir"),
            Self::ExecFile => (FS_READ_OPERATION_TYPE, "exec"),
            Self::WriteContent => (FS_WRITE_OPERATION_TYPE, "write_content"),
            Self::CreateDir => (FS_WRITE_OPERATION_TYPE, "create_dir"),
            Self::SetPermissions => (FS_WRITE_OPERATION_TYPE, "set_permissions"),
            Self::Symlink => (FS_WRITE_OPERATION_TYPE, "symlink"),
            Self::RemoveFile => (FS_DELETE_OPERATION_TYPE, "remove_file"),
            Self::RemoveDir => (FS_DELETE_OPERATION_TYPE, "remove_dir"),
            Self::Rename => (FS_MOVE_OPERATION_TYPE, "rename"),
            Self::Other => (FS_OTHER_OPERATION_TYPE, "other"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsOutcome {
    Completed,
    DescriptorIssued,
    Failed,
    Indeterminate,
}

impl FsOutcome {
    fn response_result(self) -> Option<&'static str> {
        match self {
            Self::Completed => Some("completed"),
            Self::DescriptorIssued => Some("descriptor_issued"),
            Self::Indeterminate => Some("indeterminate"),
            Self::Failed => None,
        }
    }
}

struct AdmittedFilesystemPair {
    request_id: String,
    source_read_id: String,
    removal_id: Option<String>,
    source_read_path: Option<String>,
    target_path: String,
    dest_host_path: PathBuf,
    destination_removal: Option<FsOp>,
    operation: FsOp,
    source_file_meta: Option<FileObjectMeta>,
    dest_file_meta: Option<FileObjectMeta>,
    dest_pre_nlink: Option<u64>,
    move_envelope: Option<RequestEnvelope>,
}

enum Admitted {
    Command {
        action: &'static str,
        request_id: String,
        inputs: Vec<(&'static str, Value)>,
        envelope: Option<Box<RequestEnvelope>>,
    },
    Filesystem {
        request_id: String,
        path: String,
        host_path: PathBuf,
        file_meta: Option<FileObjectMeta>,
        initial_sha256: Option<String>,
        follow_symlinks: bool,
        pre_nlink: Option<u64>,
        operation: FsOp,
        snapshot: Option<SnapshotHandle>,
        snapshot_served: bool,
    },
    FilesystemPair(Box<AdmittedFilesystemPair>),
}

struct LocatePermit;

#[async_trait]
impl EffectPermit for LocatePermit {
    fn record_opened(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn record_outcome(self: Box<Self>, _outcome: EffectOutcome) -> io::Result<()> {
        Ok(())
    }

    fn mark_indeterminate(self: Box<Self>) {}
}

struct DistributedShellPermit {
    client: PdpClient,
    identity: NodeIdentity,
    admitted: Admitted,
}

#[async_trait]
impl EffectPermit for DistributedShellPermit {
    fn record_opened(&mut self) -> io::Result<()> {
        // Remote PDP deduplicates `::response` records per `(group, agent, action, request_id, kind)`;
        // skip emitting an early `DescriptorIssued` response so the terminal `Completed` outcome
        // (carrying post-write `(dev, inode, 0)` metadata) is recorded cleanly.
        Ok(())
    }

    async fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()> {
        let this = *self;
        let (fs_outcome, reported_status) = match outcome {
            EffectOutcome::ShellCommand { reported_status } => {
                (FsOutcome::Completed, Some(reported_status))
            }
            EffectOutcome::Kernel(result) => (map_fs_result(result), None),
            _ => (FsOutcome::Indeterminate, None),
        };
        let events = build_outcome_events(
            &this.identity,
            this.admitted,
            fs_outcome,
            reported_status,
            true,
        );
        let mut first_error = None;
        for (event, envelope) in events {
            if let Err(err) = this
                .client
                .record_with_envelope_async(event, envelope)
                .await
            {
                if this.client.strict_record() {
                    if first_error.is_none() {
                        first_error = Some(io::Error::other(err));
                    }
                } else {
                    eprintln!("dbox-node: failed to record shell outcome event: {err}");
                }
                continue;
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn mark_indeterminate(self: Box<Self>) {
        let this = *self;
        let events = build_outcome_events(
            &this.identity,
            this.admitted,
            FsOutcome::Indeterminate,
            None,
            false,
        );
        for (event, envelope) in events {
            this.client
                .enqueue_indeterminate_with_envelope(event, envelope);
        }
    }
}

#[cfg(unix)]
fn file_meta_from_metadata(meta: &std::fs::Metadata) -> Option<FileObjectMeta> {
    use std::os::unix::fs::MetadataExt as _;

    Some(FileObjectMeta::new(meta.dev(), meta.ino(), 0))
}

#[cfg(not(unix))]
fn file_meta_from_metadata(_meta: &std::fs::Metadata) -> Option<FileObjectMeta> {
    None
}

#[cfg(unix)]
fn probe_file_meta(host_path: &Path, follow_symlinks: bool) -> Option<FileObjectMeta> {
    let meta = if follow_symlinks {
        std::fs::metadata(host_path).ok()?
    } else {
        std::fs::symlink_metadata(host_path).ok()?
    };
    file_meta_from_metadata(&meta)
}

#[cfg(not(unix))]
fn probe_file_meta(_host_path: &Path, _follow_symlinks: bool) -> Option<FileObjectMeta> {
    None
}

#[cfg(unix)]
fn same_file_identity(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file_identity(_a: &std::fs::Metadata, _b: &std::fs::Metadata) -> bool {
    true
}

fn read_verified_file_snapshot_inner(
    host_path: &Path,
    reject_symlink: bool,
) -> Option<VerifiedReadSnapshot> {
    let pre_meta = if reject_symlink {
        let meta = std::fs::symlink_metadata(host_path).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        meta
    } else {
        std::fs::metadata(host_path).ok()?
    };
    if !pre_meta.is_file() || pre_meta.len() > MAX_HASHED_FILE_BYTES {
        return None;
    }
    let file = std::fs::File::open(host_path).ok()?;
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() || fd_meta.len() > MAX_HASHED_FILE_BYTES {
        return None;
    }
    if reject_symlink && !same_file_identity(&pre_meta, &fd_meta) {
        return None;
    }
    let cap = usize::try_from(fd_meta.len()).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    let mut limited = file.take(MAX_HASHED_FILE_BYTES + 1);
    limited.read_to_end(&mut bytes).ok()?;
    if (bytes.len() as u64) > MAX_HASHED_FILE_BYTES {
        return None;
    }
    let file_meta = file_meta_from_metadata(&fd_meta);
    let sha256 = compute_payload_sha256(&bytes);
    Some(VerifiedReadSnapshot {
        bytes,
        file_meta,
        sha256,
    })
}

/// Reads a regular file `<= MAX_HASHED_FILE_BYTES` with a single `File::open`, returning its exact
/// bytes, metadata from the same descriptor, and SHA-256 digest.
pub(crate) fn read_verified_file_snapshot(host_path: &Path) -> Option<VerifiedReadSnapshot> {
    read_verified_file_snapshot_inner(host_path, false)
}

/// Like [`read_verified_file_snapshot`], but requires `host_path` (already canonicalized) not to
/// be swapped to a symlink or different inode between canonicalization and open.
pub(crate) fn read_verified_canonical_file_snapshot(
    host_path: &Path,
) -> Option<VerifiedReadSnapshot> {
    read_verified_file_snapshot_inner(host_path, true)
}

#[cfg(unix)]
fn probe_nlink(host_path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::symlink_metadata(host_path)
        .ok()
        .map(|meta| meta.nlink())
}

#[cfg(not(unix))]
fn probe_nlink(_host_path: &Path) -> Option<u64> {
    None
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
        target_arch = "mips",
        target_arch = "mips64"
    )
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;

fn probe_file_content_sha256(host_path: &Path) -> Option<String> {
    probe_file_content_sha256_with_follow(host_path, true)
}

fn probe_file_content_sha256_with_follow(
    host_path: &Path,
    follow_symlinks: bool,
) -> Option<String> {
    const STREAM_BUF_BYTES: usize = 8 * 1024;
    let meta = if follow_symlinks {
        std::fs::metadata(host_path).ok()?
    } else {
        let lmeta = std::fs::symlink_metadata(host_path).ok()?;
        if lmeta.file_type().is_symlink() {
            return None;
        }
        lmeta
    };
    if !meta.is_file() || meta.len() > MAX_HASHED_FILE_BYTES {
        return None;
    }
    let mut file = if follow_symlinks {
        std::fs::File::open(host_path).ok()?
    } else {
        open_regular_file_nofollow(host_path)?
    };
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() || fd_meta.len() > MAX_HASHED_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    if !follow_symlinks {
        use std::os::unix::fs::MetadataExt as _;
        if fd_meta.dev() != meta.dev() || fd_meta.ino() != meta.ino() {
            return None;
        }
    }
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
    else {
        unreachable!("TLS13_AES_128_GCM_SHA256 is always a TLS 1.3 suite");
    };
    let mut ctx = suite.common.hash_provider.start();
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64)?;
        if total > MAX_HASHED_FILE_BYTES {
            return None;
        }
        ctx.update(&buf[..n]);
    }
    let digest = ctx.finish();
    let mut hex_out = String::with_capacity(digest.as_ref().len() * 2);
    for &byte in digest.as_ref() {
        let _ = write!(&mut hex_out, "{byte:02x}");
    }
    Some(hex_out)
}

fn open_regular_file_nofollow(host_path: &Path) -> Option<std::fs::File> {
    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "loongarch64",
                target_arch = "s390x",
                target_arch = "mips",
                target_arch = "mips64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(UNIX_O_NOFOLLOW)
            .open(host_path)
            .ok()
    }

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "loongarch64",
                target_arch = "s390x",
                target_arch = "mips",
                target_arch = "mips64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        std::fs::File::open(host_path).ok()
    }
}

fn operation_follows_symlinks(operation: FsOperation) -> bool {
    match operation {
        FsOperation::ReadLink | FsOperation::RemoveFile | FsOperation::RemoveDir => false,
        FsOperation::ReadMetadata { follow_symlinks } => follow_symlinks,
        FsOperation::ReadContent
        | FsOperation::WriteContent { .. }
        | FsOperation::SetTimes
        | FsOperation::Enumerate
        | FsOperation::Exec
        | FsOperation::CreateDir
        | FsOperation::SetPermissions { .. }
        | FsOperation::ChangeDir => true,
        _ => true,
    }
}

fn fs_decide_envelope(
    host_path: &Path,
    op: FsOp,
    follow_symlinks: bool,
) -> Option<RequestEnvelope> {
    let file_meta = probe_file_meta(host_path, follow_symlinks);
    let file_content_sha256 = (op == FsOp::ReadContent)
        .then(|| probe_file_content_sha256(host_path))
        .flatten();
    let env = RequestEnvelope {
        file_meta,
        file_content_sha256,
        ..RequestEnvelope::default()
    };
    (!env.is_empty()).then_some(env)
}

fn file_meta_envelope(file_meta: Option<FileObjectMeta>) -> Option<RequestEnvelope> {
    file_meta.map(|meta| RequestEnvelope {
        file_meta: Some(meta),
        ..RequestEnvelope::default()
    })
}

fn delete_record_envelope(
    file_meta: Option<FileObjectMeta>,
    pre_nlink: Option<u64>,
    fs_outcome: FsOutcome,
) -> Option<RequestEnvelope> {
    let nlink_after_delete = if fs_outcome == FsOutcome::Completed {
        pre_nlink.map(|n| n.saturating_sub(1))
    } else {
        None
    };
    let env = RequestEnvelope {
        file_meta,
        nlink_after_delete,
        ..RequestEnvelope::default()
    };
    (!env.is_empty()).then_some(env)
}

#[allow(clippy::too_many_arguments)]
fn fs_record_envelope(
    operation: FsOp,
    host_path: &Path,
    initial_meta: Option<FileObjectMeta>,
    initial_sha256: Option<&str>,
    follow_symlinks: bool,
    pre_nlink: Option<u64>,
    fs_outcome: FsOutcome,
    probe_post: bool,
    served_from_snapshot: bool,
) -> Option<RequestEnvelope> {
    let mut meta = if !probe_post {
        initial_meta
    } else if matches!(
        operation,
        FsOp::WriteContent | FsOp::CreateDir | FsOp::SetPermissions | FsOp::Symlink
    ) {
        probe_file_meta(host_path, follow_symlinks).or(initial_meta)
    } else {
        initial_meta.or_else(|| probe_file_meta(host_path, follow_symlinks))
    };

    let nlink_after_delete =
        if operation.action_id() == ACTION_FS_DELETE && fs_outcome == FsOutcome::Completed {
            pre_nlink.map(|n| n.saturating_sub(1))
        } else {
            None
        };

    let mut file_hash_drift_unverifiable = false;
    let file_content_sha256 = if !probe_post {
        None
    } else if operation == FsOp::WriteContent && fs_outcome == FsOutcome::Completed {
        probe_file_content_sha256(host_path)
    } else if operation == FsOp::ReadContent
        && !served_from_snapshot
        && matches!(
            fs_outcome,
            FsOutcome::Completed | FsOutcome::DescriptorIssued
        )
    {
        // Defense-in-depth post-read verification when the read was not served from a cached
        // verified snapshot (e.g., direct interceptor callers or >4 MiB fallback).
        let post_meta = probe_file_meta(host_path, follow_symlinks);
        let post_sha = probe_file_content_sha256(host_path);
        if post_sha.as_deref() != initial_sha256 || post_meta != initial_meta {
            meta = post_meta.or(initial_meta);
            if initial_sha256.is_some() && post_sha.is_none() {
                file_hash_drift_unverifiable = true;
            }
            post_sha
        } else {
            None
        }
    } else {
        None
    };

    let env = RequestEnvelope {
        file_meta: meta,
        file_content_sha256,
        file_hash_drift_unverifiable,
        nlink_after_delete,
        ..RequestEnvelope::default()
    };
    (!env.is_empty()).then_some(env)
}

fn map_fs_operation(operation: FsOperation) -> FsOp {
    match operation {
        FsOperation::ReadContent => FsOp::ReadContent,
        FsOperation::WriteContent { .. } | FsOperation::SetTimes => FsOp::WriteContent,
        FsOperation::ReadMetadata { .. } => FsOp::ReadMetadata,
        FsOperation::Enumerate => FsOp::Enumerate,
        FsOperation::Exec => FsOp::ExecFile,
        FsOperation::RemoveFile => FsOp::RemoveFile,
        FsOperation::RemoveDir => FsOp::RemoveDir,
        FsOperation::CreateDir => FsOp::CreateDir,
        FsOperation::SetPermissions { .. } => FsOp::SetPermissions,
        FsOperation::ChangeDir => FsOp::ChangeDir,
        FsOperation::ReadLink => FsOp::ReadLink,
        _ => FsOp::Other,
    }
}

fn map_fs_pair_operation(operation: FsPairOperation) -> FsOp {
    match operation {
        FsPairOperation::Rename { .. } => FsOp::Rename,
        FsPairOperation::Symlink => FsOp::Symlink,
        _ => FsOp::Other,
    }
}

fn destination_removal(operation: FsPairOperation) -> Option<FsOp> {
    match operation {
        FsPairOperation::Rename {
            destination_exists: true,
            destination_is_dir,
        } => Some(if destination_is_dir {
            FsOp::RemoveDir
        } else {
            FsOp::RemoveFile
        }),
        _ => None,
    }
}

fn map_fs_result(result: EffectResult) -> FsOutcome {
    match result {
        EffectResult::Completed => FsOutcome::Completed,
        EffectResult::DescriptorIssued => FsOutcome::DescriptorIssued,
        EffectResult::Failed(_) => FsOutcome::Failed,
        EffectResult::Indeterminate => FsOutcome::Indeterminate,
        _ => FsOutcome::Indeterminate,
    }
}

fn normalize_virtual(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            named => parts.push(named),
        }
    }
    if parts.is_empty() {
        return "/".to_string();
    }
    let mut normalized = String::with_capacity(path.len() + 1);
    for part in parts {
        normalized.push('/');
        normalized.push_str(part);
    }
    normalized
}

fn judged_source(from: &str, to: &str, operation: FsPairOperation) -> String {
    match operation {
        FsPairOperation::Symlink if from.starts_with('/') => normalize_virtual(from),
        FsPairOperation::Symlink if !from.is_empty() => {
            let link_dir = Path::new(to)
                .parent()
                .map(Path::to_string_lossy)
                .unwrap_or(Cow::Borrowed("/"));
            normalize_virtual(&format!("{link_dir}/{from}"))
        }
        _ => from.to_string(),
    }
}

fn fs_inputs(path: &str, op: FsOp) -> [(&'static str, Value); 2] {
    let (ty, id) = op.operation_entity();
    [
        ("path", Value::String(path.to_string())),
        ("operation", entity_value(ty, id)),
    ]
}

fn shell_exec_inputs(
    command: &str,
    program: &str,
    args: &[String],
    cwd: &str,
) -> Vec<(&'static str, Value)> {
    let mut fields = vec![
        ("command", Value::String(command.to_string())),
        ("program", Value::String(program.to_string())),
        ("cwd", Value::String(cwd.to_string())),
        ("arg_count", Value::Int(clamp_len(args.len()))),
    ];
    if let Some(arg1) = args.first() {
        fields.push(("arg1", Value::String(arg1.clone())));
    }
    if let Some(arg2) = args.get(1) {
        fields.push(("arg2", Value::String(arg2.clone())));
    }
    fields
}

fn shell_spawn_inputs(
    command: &str,
    program: &str,
    program_path: &str,
    credential_reads: &[String],
    args: &[String],
    cwd: &str,
) -> Vec<(&'static str, Value)> {
    let mut fields = shell_exec_inputs(command, program, args, cwd);
    fields.push(("program_path", Value::String(program_path.to_string())));
    if !credential_reads.is_empty() {
        fields.push((
            "credential_reads",
            Value::Array(
                credential_reads
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        ));
    }
    fields
}

fn build_fs_outcome_event(
    identity: &NodeIdentity,
    request_id: &str,
    path: &str,
    op: FsOp,
    outcome: FsOutcome,
) -> Event {
    let inputs = fs_inputs(path, op);
    match outcome.response_result() {
        Some(result_id) => {
            let outputs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, result_id))];
            build_event(
                identity,
                op.action_id(),
                KIND_RESPONSE,
                request_id,
                &inputs,
                Some(&outputs),
            )
        }
        None => build_event(
            identity,
            op.action_id(),
            KIND_ERROR,
            request_id,
            &inputs,
            None,
        ),
    }
}

fn build_outcome_events(
    identity: &NodeIdentity,
    admitted: Admitted,
    fs_outcome: FsOutcome,
    reported_status: Option<i32>,
    probe_post: bool,
) -> Vec<(Event, Option<RequestEnvelope>)> {
    match admitted {
        Admitted::Command {
            action,
            request_id,
            inputs,
            envelope,
        } => {
            let outputs = [(
                "status",
                Value::Int(i64::from(reported_status.unwrap_or(-1))),
            )];
            vec![(
                build_event(
                    identity,
                    action,
                    KIND_RESPONSE,
                    &request_id,
                    &inputs,
                    Some(&outputs),
                ),
                envelope.map(|env| *env),
            )]
        }
        Admitted::Filesystem {
            request_id,
            path,
            host_path,
            file_meta,
            initial_sha256,
            follow_symlinks,
            pre_nlink,
            operation,
            snapshot,
            snapshot_served,
        } => {
            let served_from_snapshot =
                snapshot_served || snapshot.as_ref().is_some_and(SnapshotHandle::is_consumed);
            // Explicitly drop any unconsumed snapshot entry before recording so memory is freed.
            drop(snapshot);
            vec![(
                build_fs_outcome_event(identity, &request_id, &path, operation, fs_outcome),
                fs_record_envelope(
                    operation,
                    &host_path,
                    file_meta,
                    initial_sha256.as_deref(),
                    follow_symlinks,
                    pre_nlink,
                    fs_outcome,
                    probe_post,
                    served_from_snapshot,
                ),
            )]
        }
        Admitted::FilesystemPair(pair) => {
            let AdmittedFilesystemPair {
                request_id,
                source_read_id,
                removal_id,
                source_read_path,
                target_path,
                dest_host_path,
                destination_removal,
                operation,
                source_file_meta,
                dest_file_meta,
                dest_pre_nlink,
                mut move_envelope,
            } = *pair;
            let mut events = Vec::with_capacity(3);
            if let Some(src_path) = source_read_path
                && fs_outcome.response_result().is_some()
            {
                events.push((
                    build_fs_outcome_event(
                        identity,
                        &source_read_id,
                        &src_path,
                        FsOp::ReadContent,
                        fs_outcome,
                    ),
                    file_meta_envelope(source_file_meta),
                ));
            }
            if let (Some(rem_op), Some(rem_id)) = (destination_removal, removal_id) {
                events.push((
                    build_fs_outcome_event(identity, &rem_id, &target_path, rem_op, fs_outcome),
                    delete_record_envelope(dest_file_meta, dest_pre_nlink, fs_outcome),
                ));
            }
            if probe_post
                && operation == FsOp::Rename
                && fs_outcome.response_result().is_some()
                && let Some(ref mut env) = move_envelope
            {
                if env.file_meta.is_none() {
                    env.file_meta = probe_file_meta(&dest_host_path, false);
                }
                if fs_outcome == FsOutcome::Completed {
                    env.file_content_sha256 =
                        probe_file_content_sha256_with_follow(&dest_host_path, false);
                }
            }
            events.push((
                build_fs_outcome_event(identity, &request_id, &target_path, operation, fs_outcome),
                move_envelope,
            ));
            events
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    use dbox_proto::{
        DecideRequest, DecideResponse, RecordResponse, event_from_json, extract_request_id,
    };

    use super::*;
    use crate::client::PdpClientConfig;

    fn read_http_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut tmp).unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let request_line = head.lines().next().unwrap_or("").to_string();
        let content_len = head
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        buf.truncate(header_end + content_len);
        (request_line, buf.split_off(header_end))
    }

    fn read_http_request_body(stream: &mut TcpStream) -> Vec<u8> {
        read_http_request(stream).1
    }

    fn allow_decide_response_json(seq: i64) -> String {
        serde_json::to_string(&DecideResponse {
            decision: DecisionKind::Allow,
            ts_ns: seq,
            request_id: format!("req-{seq}"),
            generation: 1,
            policy_hash: "h".to_string(),
            model_hash: String::new(),
            determining_policies: Vec::new(),
            errors: Vec::new(),
            taint_version: None,
            delegation_task_id: None,
            ro_runtime_cacheable: false,
        })
        .unwrap()
    }

    #[test]
    fn judged_source_resolves_relative_symlinks_lexically() {
        assert_eq!(
            judged_source("../.env", "/work/sub/link", FsPairOperation::Symlink),
            "/work/.env"
        );
        assert_eq!(
            judged_source("./a/../b", "/work/link", FsPairOperation::Symlink),
            "/work/b"
        );
        assert_eq!(
            judged_source("../../../etc/hosts", "/work/link", FsPairOperation::Symlink),
            "/etc/hosts"
        );
        assert_eq!(
            judged_source("/abs/secret", "/work/link", FsPairOperation::Symlink),
            "/abs/secret"
        );
        assert_eq!(
            judged_source(
                "relative",
                "/work/dest",
                FsPairOperation::Rename {
                    destination_exists: false,
                    destination_is_dir: false,
                },
            ),
            "relative"
        );
    }

    #[test]
    fn fs_operation_mapping_matches_schema() {
        assert_eq!(
            map_fs_operation(FsOperation::ReadContent),
            FsOp::ReadContent
        );
        assert_eq!(
            map_fs_operation(FsOperation::ReadMetadata {
                follow_symlinks: true,
            }),
            FsOp::ReadMetadata
        );
        assert_eq!(map_fs_operation(FsOperation::Enumerate), FsOp::Enumerate);
        assert_eq!(map_fs_operation(FsOperation::ReadLink), FsOp::ReadLink);
        assert_eq!(map_fs_operation(FsOperation::ChangeDir), FsOp::ChangeDir);
        assert_eq!(map_fs_operation(FsOperation::Exec), FsOp::ExecFile);
        assert_eq!(
            map_fs_operation(FsOperation::WriteContent {
                create: true,
                truncate: false,
            }),
            FsOp::WriteContent
        );
        assert_eq!(map_fs_operation(FsOperation::SetTimes), FsOp::WriteContent);
        assert_eq!(map_fs_operation(FsOperation::CreateDir), FsOp::CreateDir);
        assert_eq!(
            map_fs_operation(FsOperation::SetPermissions { mode: 0o600 }),
            FsOp::SetPermissions
        );
        assert_eq!(map_fs_operation(FsOperation::RemoveFile), FsOp::RemoveFile);
        assert_eq!(map_fs_operation(FsOperation::RemoveDir), FsOp::RemoveDir);
        assert_eq!(FsOp::ExecFile.action_id(), ACTION_FS_READ);
        assert_eq!(
            FsOp::ExecFile.operation_entity(),
            (FS_READ_OPERATION_TYPE, "exec")
        );
        assert_eq!(
            FsOp::Other.operation_entity(),
            (FS_OTHER_OPERATION_TYPE, "other")
        );
    }

    #[test]
    fn report_path_matches_primary_and_symlink_home_aliases() {
        let client = PdpClient::new(PdpClientConfig::new("http://127.0.0.1:1")).unwrap();
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            Some(PathBuf::from("/opt/ws_link")),
            BTreeMap::new(),
        )
        .with_home_alias(PathBuf::from("/opt/ws_real"));

        assert_eq!(interceptor.report_virtual_path("/opt/ws_link"), "~");
        assert_eq!(
            interceptor.report_virtual_path("/opt/ws_link/proj/.env"),
            "~/proj/.env"
        );
        assert_eq!(
            interceptor.report_virtual_path("/opt/ws_real/proj/.env"),
            "~/proj/.env"
        );
        assert_eq!(
            interceptor.report_virtual_path("/opt/ws_link_other/.env"),
            "/opt/ws_link_other/.env"
        );
    }

    #[test]
    fn absolute_symlink_dotdot_targets_are_lexically_normalized_before_reporting() {
        let client = PdpClient::new(PdpClientConfig::new("http://127.0.0.1:1")).unwrap();
        let with_home = DistributedShellInterceptor::new(
            client.clone(),
            NodeIdentity::new("agent-a", "default"),
            Some(PathBuf::from("/h")),
            BTreeMap::new(),
        );
        let without_home = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            None,
            BTreeMap::new(),
        );

        let escaped = judged_source(
            "/h/proj/../../../../etc/passwd",
            "/tmp/link",
            FsPairOperation::Symlink,
        );
        assert_eq!(escaped, "/etc/passwd");
        assert_eq!(with_home.report_virtual_path(&escaped), "/etc/passwd");
        assert_eq!(
            with_home.report_virtual_path("/h/proj/../../../../etc/passwd"),
            "/etc/passwd"
        );
        assert_eq!(
            without_home.report_virtual_path("/h/proj/../../../../etc/passwd"),
            "/etc/passwd"
        );
        assert_eq!(
            judged_source("/../../..", "/tmp/link", FsPairOperation::Symlink),
            "/"
        );

        let inside = judged_source("/h/proj/sub/../.env", "/tmp/link", FsPairOperation::Symlink);
        assert_eq!(inside, "/h/proj/.env");
        assert_eq!(with_home.report_virtual_path(&inside), "~/proj/.env");
        assert_eq!(
            with_home.report_virtual_path("/h/proj/sub/../.env"),
            "~/proj/.env"
        );
        assert_eq!(
            without_home.report_virtual_path("/h/proj/sub/../.env"),
            "/h/proj/.env"
        );
    }

    #[test]
    fn report_path_translates_renamed_bind_mounts_before_home_folding() {
        let client = PdpClient::new(PdpClientConfig::new("http://127.0.0.1:1")).unwrap();
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            Some(PathBuf::from("/h")),
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/workspace/"), PathBuf::from("/h/proj"));

        assert_eq!(
            interceptor.report_virtual_path("/workspace/.env"),
            "~/proj/.env"
        );
        assert_eq!(interceptor.report_virtual_path("/workspace"), "~/proj");
        assert_eq!(interceptor.report_virtual_path("/workspace/"), "~/proj");
        assert_eq!(
            interceptor.report_virtual_path("/workspace/sub/../.env"),
            "~/proj/.env"
        );
        assert_eq!(
            interceptor.report_virtual_path("/workspace/../etc/passwd"),
            "/etc/passwd"
        );
        assert_eq!(
            interceptor.report_virtual_path("/workspace2/.env"),
            "/workspace2/.env"
        );

        let rel_link = judged_source(".env", "/workspace/link", FsPairOperation::Symlink);
        assert_eq!(rel_link, "/workspace/.env");
        assert_eq!(interceptor.report_virtual_path(&rel_link), "~/proj/.env");

        let abs_link = judged_source(
            "/workspace/sub/../.env",
            "/tmp/link",
            FsPairOperation::Symlink,
        );
        assert_eq!(abs_link, "/workspace/.env");
        assert_eq!(interceptor.report_virtual_path(&abs_link), "~/proj/.env");

        let escaped_link =
            judged_source("../etc/passwd", "/workspace/link", FsPairOperation::Symlink);
        assert_eq!(escaped_link, "/etc/passwd");
        assert_eq!(
            interceptor.report_virtual_path(&escaped_link),
            "/etc/passwd"
        );
    }

    #[test]
    fn report_path_bind_mappings_prefer_longest_prefix_without_cascading() {
        let client = PdpClient::new(PdpClientConfig::new("http://127.0.0.1:1")).unwrap();
        let nested = DistributedShellInterceptor::new(
            client.clone(),
            NodeIdentity::new("agent-a", "default"),
            Some(PathBuf::from("/h")),
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/workspace"), PathBuf::from("/h/proj"))
        .with_bind_mapping(PathBuf::from("/workspace/sub"), PathBuf::from("/h/secret"))
        .with_bind_mapping(PathBuf::from("/a"), PathBuf::from("/b"))
        .with_bind_mapping(PathBuf::from("/b"), PathBuf::from("/h/c"));

        assert_eq!(
            nested.report_virtual_path("/workspace/sub/key"),
            "~/secret/key"
        );
        assert_eq!(nested.report_virtual_path("/workspace/sub"), "~/secret");
        assert_eq!(
            nested.report_virtual_path("/workspace/sub2/key"),
            "~/proj/sub2/key"
        );
        assert_eq!(
            nested.report_virtual_path("/workspace/sub/../.env"),
            "~/proj/.env"
        );
        // Single-pass translation only: `/a/file` maps to `/b/file` and does not cascade via `/b`.
        assert_eq!(nested.report_virtual_path("/a/file"), "/b/file");
        assert_eq!(nested.report_virtual_path("/b/file"), "~/c/file");

        let overridden = nested.with_bind_mapping(
            PathBuf::from("/workspace/sub/."),
            PathBuf::from("/h/override"),
        );
        assert_eq!(
            overridden.report_virtual_path("/workspace/sub/key"),
            "~/override/key"
        );

        let symlink_home = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            Some(PathBuf::from("/var/folders/xx/h")),
            BTreeMap::new(),
        )
        .with_home_alias(PathBuf::from("/private/var/folders/xx/h"))
        .with_bind_mapping(
            PathBuf::from("/workspace"),
            PathBuf::from("/private/var/folders/xx/h/proj"),
        );
        assert_eq!(
            symlink_home.report_virtual_path("/workspace/.env"),
            "~/proj/.env"
        );
        assert_eq!(symlink_home.report_virtual_path("/workspace"), "~/proj");
    }

    #[test]
    fn outcome_events_match_shell_fs_and_pair_contracts() {
        let id = NodeIdentity::new("agent-a", "default");

        let shell_events = build_outcome_events(
            &id,
            Admitted::Command {
                action: ACTION_SHELL_EXEC,
                request_id: "r1".to_string(),
                inputs: shell_exec_inputs("echo hi", "echo", &["hi".to_string()], "~/work"),
                envelope: None,
            },
            FsOutcome::Completed,
            Some(2),
            true,
        );
        assert_eq!(shell_events.len(), 1);
        assert_eq!(shell_events[0].0.action(), ACTION_SHELL_EXEC);
        assert_eq!(shell_events[0].0.kind(), KIND_RESPONSE);
        assert_eq!(shell_events[0].1, None);
        assert_eq!(
            shell_events[0].0.field("output", "status"),
            Some(&Value::Int(2))
        );
        assert_eq!(
            shell_events[0].0.field("input", "arg1"),
            Some(&Value::String("hi".to_string()))
        );
        assert_eq!(shell_events[0].0.field("input", "arg2"), None);

        let spawn_indet = build_outcome_events(
            &id,
            Admitted::Command {
                action: ACTION_SHELL_SPAWN,
                request_id: "r2".to_string(),
                inputs: shell_spawn_inputs(
                    "git status",
                    "git",
                    "/usr/bin/git",
                    &["~/.git-credentials".to_string()],
                    &["status".to_string()],
                    "~/work",
                ),
                envelope: None,
            },
            FsOutcome::Indeterminate,
            None,
            false,
        );
        assert_eq!(spawn_indet[0].0.action(), ACTION_SHELL_SPAWN);
        assert_eq!(
            spawn_indet[0].0.field("output", "status"),
            Some(&Value::Int(-1))
        );
        assert_eq!(
            spawn_indet[0].0.field("input", "credential_reads"),
            Some(&Value::Array(vec![Value::String(
                "~/.git-credentials".to_string()
            )]))
        );

        let fs_err = build_outcome_events(
            &id,
            Admitted::Filesystem {
                request_id: "r3".to_string(),
                path: "~/secret".to_string(),
                host_path: PathBuf::from("/nonexistent/secret"),
                file_meta: None,
                initial_sha256: None,
                follow_symlinks: true,
                pre_nlink: None,
                operation: FsOp::ReadContent,
                snapshot: None,
                snapshot_served: false,
            },
            FsOutcome::Failed,
            None,
            true,
        );
        assert_eq!(fs_err[0].0.kind(), KIND_ERROR);
        assert_eq!(fs_err[0].0.field("output", "result"), None);

        let pair_ok = build_outcome_events(
            &id,
            Admitted::FilesystemPair(Box::new(AdmittedFilesystemPair {
                request_id: "dst-id".to_string(),
                source_read_id: "src-id".to_string(),
                removal_id: Some("rem-id".to_string()),
                source_read_path: Some("~/a".to_string()),
                target_path: "~/b".to_string(),
                dest_host_path: PathBuf::from("/nonexistent/b"),
                destination_removal: Some(FsOp::RemoveFile),
                operation: FsOp::Rename,
                source_file_meta: None,
                dest_file_meta: None,
                dest_pre_nlink: None,
                move_envelope: None,
            })),
            FsOutcome::Completed,
            None,
            true,
        );
        assert_eq!(pair_ok.len(), 3);
        assert_eq!(pair_ok[0].0.action(), ACTION_FS_READ);
        assert_eq!(extract_request_id(&pair_ok[0].0).as_deref(), Some("src-id"));
        assert_eq!(pair_ok[1].0.action(), ACTION_FS_DELETE);
        assert_eq!(extract_request_id(&pair_ok[1].0).as_deref(), Some("rem-id"));
        assert_eq!(pair_ok[2].0.action(), ACTION_FS_MOVE);
        assert_eq!(extract_request_id(&pair_ok[2].0).as_deref(), Some("dst-id"));
        assert_eq!(
            pair_ok[2].0.field("output", "result"),
            Some(&entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))
        );

        let pair_failed = build_outcome_events(
            &id,
            Admitted::FilesystemPair(Box::new(AdmittedFilesystemPair {
                request_id: "dst-id".to_string(),
                source_read_id: "src-id".to_string(),
                removal_id: Some("rem-id".to_string()),
                source_read_path: Some("~/a".to_string()),
                target_path: "~/b".to_string(),
                dest_host_path: PathBuf::from("/nonexistent/b"),
                destination_removal: Some(FsOp::RemoveDir),
                operation: FsOp::Rename,
                source_file_meta: None,
                dest_file_meta: None,
                dest_pre_nlink: None,
                move_envelope: None,
            })),
            FsOutcome::Failed,
            None,
            true,
        );
        assert_eq!(pair_failed.len(), 2);
        assert_eq!(pair_failed[0].0.action(), ACTION_FS_DELETE);
        assert_eq!(pair_failed[0].0.kind(), KIND_ERROR);
        assert_eq!(pair_failed[0].0.field("output", "result"), None);
        assert_eq!(pair_failed[1].0.action(), ACTION_FS_MOVE);
        assert_eq!(pair_failed[1].0.kind(), KIND_ERROR);
    }

    #[tokio::test]
    async fn locate_bypasses_pdp_and_unreachable_pdp_fails_closed() {
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let mut cfg = PdpClientConfig::new(format!("http://{closed_addr}"));
        cfg.timeout = Duration::from_millis(500);
        let client = PdpClient::new(cfg).unwrap();
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            None,
            BTreeMap::new(),
        );

        let locate_permit = interceptor
            .intercept(&EffectAttempt::Filesystem {
                path: "/bin/echo",
                operation: FsOperation::Locate,
            })
            .await
            .expect("Locate must not contact PDP");
        locate_permit
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        let err = interceptor
            .intercept(&EffectAttempt::Filesystem {
                path: "/etc/hosts",
                operation: FsOperation::ReadContent,
            })
            .await
            .err()
            .expect("unreachable PDP must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn record_outcome_continues_after_first_event_failure_in_both_modes() {
        async fn run_case(strict_record: bool) -> (io::Result<()>, usize) {
            let rec_ok = serde_json::to_string(&RecordResponse {
                recorded: true,
                ts_ns: 1,
                offset: 1,
            })
            .unwrap();
            let responses = vec![
                (
                    400u16,
                    r#"{"error":{"code":"INVALID_EVENT_PAYLOAD","message":"first failed"}}"#
                        .to_string(),
                ),
                (200u16, rec_ok.clone()),
                (200u16, rec_ok),
            ];
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let mut count = 0usize;
                for (status, body) in responses {
                    let (mut stream, _) = listener.accept().unwrap();
                    let _ = read_http_request_body(&mut stream);
                    count += 1;
                    let reply = format!(
                        "HTTP/1.1 {status} TEST\r\n\
                         Content-Type: application/json\r\n\
                         Content-Length: {}\r\n\
                         Connection: close\r\n\r\n\
                         {body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes());
                }
                count
            });

            let mut cfg = PdpClientConfig::new(format!("http://{addr}"));
            cfg.strict_record = strict_record;
            let client = PdpClient::new(cfg).unwrap();
            let permit: Box<dyn EffectPermit> = Box::new(DistributedShellPermit {
                client,
                identity: NodeIdentity::new("agent-a", "default"),
                admitted: Admitted::FilesystemPair(Box::new(AdmittedFilesystemPair {
                    request_id: "dst-id".to_string(),
                    source_read_id: "src-id".to_string(),
                    removal_id: Some("rem-id".to_string()),
                    source_read_path: Some("~/a".to_string()),
                    target_path: "~/b".to_string(),
                    dest_host_path: PathBuf::from("/nonexistent/b"),
                    destination_removal: Some(FsOp::RemoveFile),
                    operation: FsOp::Rename,
                    source_file_meta: None,
                    dest_file_meta: None,
                    dest_pre_nlink: None,
                    move_envelope: None,
                })),
            });

            let res = permit
                .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
                .await;
            let seen = server.join().unwrap();
            (res, seen)
        }

        let (best_effort_res, best_effort_seen) = run_case(false).await;
        assert!(best_effort_res.is_ok(), "non-strict should succeed");
        assert_eq!(
            best_effort_seen, 3,
            "non-strict must still report events 2 and 3 after event 1 fails"
        );

        let (strict_res, strict_seen) = run_case(true).await;
        assert!(
            strict_res.is_err(),
            "strict_record must surface first error"
        );
        assert_eq!(
            strict_seen, 3,
            "strict_record must still attempt events 2 and 3 before returning first error"
        );
    }

    #[tokio::test]
    async fn shell_spawn_reports_host_program_path_without_bind_remapping() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut captured = Vec::with_capacity(2);
            for seq in 1i64..=2 {
                let (mut stream, _) = listener.accept().unwrap();
                let req_body = read_http_request_body(&mut stream);
                let req: DecideRequest = serde_json::from_slice(&req_body).unwrap();
                captured.push(event_from_json(&req.event, seq).unwrap());

                let reply_body = allow_decide_response_json(seq);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n\
                     {reply_body}",
                    reply_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
            captured
        });

        let client = PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).unwrap();
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            Some(PathBuf::from("/work/u")),
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/usr/bin"), PathBuf::from("/tmp/fake-bin"))
        .with_bind_mapping(PathBuf::from("/"), PathBuf::from("/tmp/root-bind"))
        .with_bind_mapping(PathBuf::from("/workspace"), PathBuf::from("/work/u/proj"));

        assert_eq!(
            interceptor.report_host_path("/usr/bin/true"),
            "/usr/bin/true"
        );
        assert_eq!(interceptor.report_host_path("/bin/sh"), "/bin/sh");
        assert_eq!(
            interceptor.report_host_path("/work/u/bin/tool"),
            "~/bin/tool"
        );
        assert_eq!(interceptor.report_virtual_path("/workspace"), "~/proj");
        assert_eq!(
            interceptor.report_virtual_path("/usr/bin/true"),
            "/tmp/fake-bin/true"
        );
        assert_eq!(
            interceptor.report_virtual_path("/bin/sh"),
            "/tmp/root-bind/bin/sh"
        );

        let _ = interceptor
            .intercept(&EffectAttempt::ShellSpawn {
                command: "true",
                program: "true",
                program_path: "/usr/bin/true",
                args: &[],
                literal: &[],
                cwd: "/workspace",
            })
            .await
            .expect("first ShellSpawn should be allowed");

        let _ = interceptor
            .intercept(&EffectAttempt::ShellSpawn {
                command: "tool",
                program: "tool",
                program_path: "/work/u/bin/tool",
                args: &[],
                literal: &[],
                cwd: "/workspace",
            })
            .await
            .expect("second ShellSpawn should be allowed");

        let events = server.join().unwrap();
        assert_eq!(events.len(), 2);

        assert_eq!(events[0].action(), ACTION_SHELL_SPAWN);
        assert_eq!(
            events[0].field("input", "program_path"),
            Some(&Value::String("/usr/bin/true".to_string()))
        );
        assert_eq!(
            events[0].field("input", "cwd"),
            Some(&Value::String("~/proj".to_string()))
        );

        assert_eq!(events[1].action(), ACTION_SHELL_SPAWN);
        assert_eq!(
            events[1].field("input", "program_path"),
            Some(&Value::String("~/bin/tool".to_string()))
        );
        assert_eq!(
            events[1].field("input", "cwd"),
            Some(&Value::String("~/proj".to_string()))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fs_read_under_renamed_bind_reports_host_dev_and_inode_in_envelope() {
        use std::os::unix::fs::MetadataExt as _;

        use dbox_proto::RecordRequest;

        let dir = tempfile::tempdir().unwrap();
        let host_dir = std::fs::canonicalize(dir.path()).unwrap();
        let secret_path = host_dir.join(".env");
        std::fs::write(&secret_path, "SECRET=1\n").unwrap();
        let meta = std::fs::symlink_metadata(&secret_path).unwrap();
        let expected_meta = FileObjectMeta::new(meta.dev(), meta.ino(), 0);
        assert_eq!(probe_file_meta(&host_dir.join("missing.txt"), true), None);
        assert_eq!(probe_file_meta(&host_dir.join("missing.txt"), false), None);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut captured = Vec::with_capacity(4);
            for seq in 1i64..=4 {
                let (mut stream, _) = listener.accept().unwrap();
                let (request_line, req_body) = read_http_request(&mut stream);
                let reply_body = if request_line.starts_with("POST /v1/decide ") {
                    allow_decide_response_json(seq)
                } else {
                    serde_json::to_string(&RecordResponse {
                        recorded: true,
                        ts_ns: seq,
                        offset: seq as u64,
                    })
                    .unwrap()
                };
                captured.push((request_line, req_body));
                let reply = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n\
                     {reply_body}",
                    reply_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
            captured
        });

        let client = PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).unwrap();
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            Some(host_dir.clone()),
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/workspace"), host_dir.clone());

        let read_permit = interceptor
            .intercept(&EffectAttempt::Filesystem {
                path: "/workspace/.env",
                operation: FsOperation::ReadContent,
            })
            .await
            .expect("fs:read should be allowed");
        read_permit
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        let created_path = host_dir.join("created.txt");
        let write_permit = interceptor
            .intercept(&EffectAttempt::Filesystem {
                path: "/workspace/created.txt",
                operation: FsOperation::WriteContent {
                    create: true,
                    truncate: true,
                },
            })
            .await
            .expect("fs:write for non-existent file should be allowed");
        std::fs::write(&created_path, "fresh").unwrap();
        let created_meta = std::fs::symlink_metadata(&created_path).unwrap();
        let expected_created = FileObjectMeta::new(created_meta.dev(), created_meta.ino(), 0);
        write_permit
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 4);

        let read_decide: DecideRequest = serde_json::from_slice(&captured[0].1).unwrap();
        let read_event = event_from_json(&read_decide.event, 1).unwrap();
        assert_eq!(read_event.action(), ACTION_FS_READ);
        assert_eq!(
            read_event.field("input", "path"),
            Some(&Value::String("~/.env".to_string()))
        );
        assert_eq!(
            read_decide.envelope.as_ref().and_then(|env| env.file_meta),
            Some(expected_meta)
        );
        assert_eq!(
            read_decide
                .envelope
                .as_ref()
                .and_then(|env| env.file_content_sha256.as_deref()),
            Some(sha256_hex(b"SECRET=1\n").as_str()),
            "fs:read decide envelope must carry file_content_sha256"
        );

        let read_record: RecordRequest = serde_json::from_slice(&captured[1].1).unwrap();
        assert_eq!(
            read_record.envelope.as_ref().and_then(|env| env.file_meta),
            Some(expected_meta)
        );
        assert_eq!(
            read_record
                .envelope
                .as_ref()
                .and_then(|env| env.file_content_sha256.as_deref()),
            None,
            "fs:read record envelope must not compute redundant file_content_sha256"
        );

        let write_decide: DecideRequest = serde_json::from_slice(&captured[2].1).unwrap();
        assert_eq!(
            write_decide.envelope.as_ref().and_then(|env| env.file_meta),
            None
        );
        assert_eq!(
            write_decide
                .envelope
                .as_ref()
                .and_then(|env| env.file_content_sha256.as_deref()),
            None
        );

        let write_record: RecordRequest = serde_json::from_slice(&captured[3].1).unwrap();
        assert_eq!(
            write_record.envelope.as_ref().and_then(|env| env.file_meta),
            Some(expected_created)
        );
        assert_eq!(
            write_record
                .envelope
                .as_ref()
                .and_then(|env| env.file_content_sha256.as_deref()),
            Some(sha256_hex(b"fresh").as_str()),
            "fs:write record envelope must continue carrying file_content_sha256"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rename_pair_correlates_both_fs_move_decisions_and_record_with_move_envelope() {
        use std::os::unix::fs::MetadataExt as _;

        use dbox_proto::RecordRequest;

        let dir = tempfile::tempdir().unwrap();
        let host_dir = std::fs::canonicalize(dir.path()).unwrap();
        let src_path = host_dir.join("secret.txt");
        let existing_dst_path = host_dir.join("existing.txt");
        std::fs::write(&src_path, "TOP_SECRET").unwrap();
        std::fs::write(&existing_dst_path, "OLD").unwrap();
        let src_stat = std::fs::symlink_metadata(&src_path).unwrap();
        let dst_stat = std::fs::symlink_metadata(&existing_dst_path).unwrap();
        let expected_src_meta = FileObjectMeta::new(src_stat.dev(), src_stat.ino(), 0);
        let expected_dst_meta = FileObjectMeta::new(dst_stat.dev(), dst_stat.ino(), 0);

        // Case 1 (destination_exists=false): 3 decides + 2 records = 5 requests.
        // Case 2 (destination_exists=true): 4 decides + 3 records = 7 requests.
        let total_requests = 12i64;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut captured = Vec::with_capacity(total_requests as usize);
            for seq in 1..=total_requests {
                let (mut stream, _) = listener.accept().unwrap();
                let (request_line, req_body) = read_http_request(&mut stream);
                let reply_body = if request_line.starts_with("POST /v1/decide ") {
                    allow_decide_response_json(seq)
                } else {
                    serde_json::to_string(&RecordResponse {
                        recorded: true,
                        ts_ns: seq,
                        offset: seq as u64,
                    })
                    .unwrap()
                };
                captured.push((request_line, req_body));
                let reply = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n\
                     {reply_body}",
                    reply_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
            captured
        });

        let client = PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).unwrap();
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            Some(host_dir.clone()),
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/workspace"), host_dir);

        let permit1 = interceptor
            .intercept(&EffectAttempt::FilesystemPair {
                from: "/workspace/secret.txt",
                to: "/workspace/public.txt",
                operation: FsPairOperation::Rename {
                    destination_exists: false,
                    destination_is_dir: false,
                },
            })
            .await
            .expect("rename without overwrite should be allowed");
        permit1
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        let permit2 = interceptor
            .intercept(&EffectAttempt::FilesystemPair {
                from: "/workspace/secret.txt",
                to: "/workspace/existing.txt",
                operation: FsPairOperation::Rename {
                    destination_exists: true,
                    destination_is_dir: false,
                },
            })
            .await
            .expect("rename with overwrite should be allowed");
        permit2
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 12);

        // Case 1 checks: decides at 0, 1, 2; records at 3, 4.
        let src_move: DecideRequest = serde_json::from_slice(&captured[0].1).unwrap();
        let src_read: DecideRequest = serde_json::from_slice(&captured[1].1).unwrap();
        let dst_move: DecideRequest = serde_json::from_slice(&captured[2].1).unwrap();
        let rec_read: RecordRequest = serde_json::from_slice(&captured[3].1).unwrap();
        let rec_move: RecordRequest = serde_json::from_slice(&captured[4].1).unwrap();

        assert_eq!(
            event_from_json(&src_move.event, 1).unwrap().action(),
            ACTION_FS_MOVE
        );
        assert_eq!(
            event_from_json(&src_read.event, 2).unwrap().action(),
            ACTION_FS_READ
        );
        assert_eq!(
            event_from_json(&dst_move.event, 3).unwrap().action(),
            ACTION_FS_MOVE
        );

        let src_env = src_move
            .envelope
            .as_ref()
            .expect("source fs:move must include move envelope");
        let dst_env = dst_move
            .envelope
            .as_ref()
            .expect("dest fs:move must include move envelope");
        assert!(
            src_env
                .move_id
                .as_deref()
                .is_some_and(|id| id.starts_with("move-")),
            "expected move-* correlation id, got {:?}",
            src_env.move_id
        );
        assert_eq!(src_env.move_id, dst_env.move_id);
        assert_eq!(src_env.move_src.as_deref(), Some("~/secret.txt"));
        assert_eq!(src_env.move_dst.as_deref(), Some("~/public.txt"));
        assert_eq!(dst_env.move_src.as_deref(), Some("~/secret.txt"));
        assert_eq!(dst_env.move_dst.as_deref(), Some("~/public.txt"));
        assert_eq!(src_env.file_meta, Some(expected_src_meta));
        assert_eq!(dst_env.file_meta, Some(expected_src_meta));
        assert_eq!(
            src_read.envelope.as_ref().and_then(|env| env.file_meta),
            Some(expected_src_meta)
        );
        assert_eq!(
            src_read
                .envelope
                .as_ref()
                .and_then(|env| env.file_content_sha256.as_deref()),
            Some(sha256_hex(b"TOP_SECRET").as_str())
        );
        assert_eq!(
            rec_read.envelope.as_ref().and_then(|env| env.file_meta),
            Some(expected_src_meta)
        );
        assert_eq!(
            rec_read
                .envelope
                .as_ref()
                .and_then(|env| env.file_content_sha256.as_deref()),
            None
        );
        assert_eq!(rec_move.envelope.as_ref(), Some(src_env));

        // Case 2 checks: decides at 5..=8, records at 9..=11.
        let overwrite_del_decide: DecideRequest = serde_json::from_slice(&captured[7].1).unwrap();
        let overwrite_del_record: RecordRequest = serde_json::from_slice(&captured[10].1).unwrap();
        let overwrite_move_record: RecordRequest = serde_json::from_slice(&captured[11].1).unwrap();
        assert_eq!(
            event_from_json(&overwrite_del_decide.event, 8)
                .unwrap()
                .action(),
            ACTION_FS_DELETE
        );
        assert_eq!(
            overwrite_del_decide
                .envelope
                .as_ref()
                .and_then(|env| env.file_meta),
            Some(expected_dst_meta),
            "overwrite fs:delete must report the overwritten destination inode, not source"
        );
        assert_eq!(
            overwrite_del_record
                .envelope
                .as_ref()
                .and_then(|env| env.file_meta),
            Some(expected_dst_meta)
        );
        let overwrite_move_env = overwrite_move_record
            .envelope
            .as_ref()
            .expect("overwrite fs:move record must carry move envelope");
        assert_eq!(overwrite_move_env.file_meta, Some(expected_src_meta));
        assert_eq!(overwrite_move_env.move_src.as_deref(), Some("~/secret.txt"));
        assert_eq!(
            overwrite_move_env.move_dst.as_deref(),
            Some("~/existing.txt")
        );
        assert_ne!(overwrite_move_env.move_id, src_env.move_id);
    }

    #[tokio::test]
    async fn shell_exec_propagates_client_delegation_token_and_task_id_envelope() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let req_body = read_http_request_body(&mut stream);
            let req: DecideRequest = serde_json::from_slice(&req_body).unwrap();
            let reply_body = allow_decide_response_json(1);
            let reply = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n\
                 {reply_body}",
                reply_body.len()
            );
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.flush();
            req
        });

        let client = PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).unwrap();
        client.set_delegation_token(Some("deleg-token-xyz".to_string()));
        client.set_task_id(Some("task-99".to_string()));
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            None,
            BTreeMap::new(),
        );

        let args = vec!["hi".to_string()];
        let literal = vec![true];
        let _ = interceptor
            .intercept(&EffectAttempt::ShellRun {
                command: "echo hi",
                program: "echo",
                args: &args,
                literal: &literal,
                cwd: "/tmp",
            })
            .await
            .expect("shell:exec should be allowed");

        let req = server.join().unwrap();
        let event = event_from_json(&req.event, 1).unwrap();
        assert_eq!(event.action(), ACTION_SHELL_EXEC);
        let env = req
            .envelope
            .as_ref()
            .expect("shell:exec decide request must carry default client envelope");
        assert_eq!(env.delegation_permit.as_deref(), Some("deleg-token-xyz"));
        assert_eq!(env.task_id.as_deref(), Some("task-99"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_probe_follows_target_for_dereferencing_ops_and_symlink_pair() {
        use std::os::unix::fs::{MetadataExt as _, symlink};

        let dir = tempfile::tempdir().unwrap();
        let host_dir = std::fs::canonicalize(dir.path()).unwrap();
        let target_path = host_dir.join(".env");
        let link_path = host_dir.join("public_alias");
        let chained_link_path = host_dir.join("chained_alias");
        std::fs::write(&target_path, "API_KEY=secret\n").unwrap();
        symlink(&target_path, &link_path).unwrap();
        symlink(&link_path, &chained_link_path).unwrap();

        let target_stat = std::fs::metadata(&target_path).unwrap();
        let link_lstat = std::fs::symlink_metadata(&link_path).unwrap();
        let target_meta = FileObjectMeta::new(target_stat.dev(), target_stat.ino(), 0);
        let link_meta = FileObjectMeta::new(link_lstat.dev(), link_lstat.ino(), 0);
        assert_ne!(target_meta, link_meta);

        assert_eq!(probe_file_meta(&link_path, true), Some(target_meta));
        assert_eq!(probe_file_meta(&chained_link_path, true), Some(target_meta));
        assert_eq!(probe_file_meta(&link_path, false), Some(link_meta));

        // 5 single-path fs decides + 3 symlink-pair decides = 8 decides.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut captured = Vec::with_capacity(8);
            for seq in 1i64..=8 {
                let (mut stream, _) = listener.accept().unwrap();
                let req_body = read_http_request_body(&mut stream);
                let req: DecideRequest = serde_json::from_slice(&req_body).unwrap();
                captured.push(req);
                let reply_body = allow_decide_response_json(seq);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
                    reply_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
            captured
        });

        let client = PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).unwrap();
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            Some(host_dir.clone()),
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/workspace"), host_dir);

        for op in [
            FsOperation::ReadContent,
            FsOperation::ReadMetadata {
                follow_symlinks: true,
            },
            FsOperation::ReadMetadata {
                follow_symlinks: false,
            },
            FsOperation::ReadLink,
            FsOperation::RemoveFile,
        ] {
            let _ = interceptor
                .intercept(&EffectAttempt::Filesystem {
                    path: "/workspace/public_alias",
                    operation: op,
                })
                .await
                .expect("fs decide should succeed");
        }

        // FsPairOperation::Symlink from chained symlink must attach target's inode on fs:read.
        let _ = interceptor
            .intercept(&EffectAttempt::FilesystemPair {
                from: "/workspace/chained_alias",
                to: "/workspace/new_link",
                operation: FsPairOperation::Symlink,
            })
            .await
            .expect("symlink decide should succeed");

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 8);
        assert_eq!(
            captured[0].envelope.as_ref().and_then(|e| e.file_meta),
            Some(target_meta),
            "ReadContent through symlink must report target inode"
        );
        assert_eq!(
            captured[1].envelope.as_ref().and_then(|e| e.file_meta),
            Some(target_meta),
            "ReadMetadata(follow=true) must report target inode"
        );
        assert_eq!(
            captured[2].envelope.as_ref().and_then(|e| e.file_meta),
            Some(link_meta),
            "ReadMetadata(follow=false) must report symlink's own inode"
        );
        assert_eq!(
            captured[3].envelope.as_ref().and_then(|e| e.file_meta),
            Some(link_meta),
            "ReadLink must report symlink's own inode"
        );
        assert_eq!(
            captured[4].envelope.as_ref().and_then(|e| e.file_meta),
            Some(link_meta),
            "RemoveFile must report symlink's own inode"
        );

        // Symlink pair: captured[5]=fs:write(src), captured[6]=fs:read(src), captured[7]=fs:write(dst).
        let src_read_ev = event_from_json(&captured[6].event, 7).unwrap();
        assert_eq!(src_read_ev.action(), ACTION_FS_READ);
        assert_eq!(
            captured[6].envelope.as_ref().and_then(|e| e.file_meta),
            Some(target_meta),
            "Symlink source fs:read must include resolved target file_meta"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_nlink_write_sha256_rename_backfill_and_spawn_mounts_populate_envelope() {
        use std::os::unix::fs::MetadataExt as _;

        use dbox_proto::RecordRequest;

        let dir = tempfile::tempdir().unwrap();
        let host_dir = std::fs::canonicalize(dir.path()).unwrap();

        let single_file = host_dir.join("single.txt");
        std::fs::write(&single_file, "one-link").unwrap();

        let hard_a = host_dir.join("hard_a.txt");
        let hard_b = host_dir.join("hard_b.txt");
        std::fs::write(&hard_a, "two-links").unwrap();
        std::fs::hard_link(&hard_a, &hard_b).unwrap();
        assert_eq!(probe_nlink(&single_file), Some(1));
        assert_eq!(probe_nlink(&hard_a), Some(2));

        // Requests:
        // 1-2: delete single.txt (decide + record)
        // 3-4: delete hard_a.txt (decide + record)
        // 5-6: write small.txt (decide + record)
        // 7-8: write huge.bin > 4 MiB (decide + record)
        // 9-13: rename missing_src -> created_dst (3 decides + 2 records; backfills file_meta)
        // 14: shell:spawn (decide with writable_mounts)
        let total = 14i64;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut captured = Vec::with_capacity(total as usize);
            for seq in 1..=total {
                let (mut stream, _) = listener.accept().unwrap();
                let (request_line, req_body) = read_http_request(&mut stream);
                let reply_body = if request_line.starts_with("POST /v1/decide ") {
                    allow_decide_response_json(seq)
                } else {
                    serde_json::to_string(&RecordResponse {
                        recorded: true,
                        ts_ns: seq,
                        offset: seq as u64,
                    })
                    .unwrap()
                };
                captured.push((request_line, req_body));
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
                    reply_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
            captured
        });

        let client = PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).unwrap();
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            Some(host_dir.clone()),
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/zeta"), host_dir.clone())
        .with_bind_mapping(PathBuf::from("/workspace"), host_dir.clone())
        .with_bind_mapping(PathBuf::from("/workspace/"), host_dir.clone());

        // 1. Delete single-linked file -> nlink_after_delete == Some(0).
        let del_single = interceptor
            .intercept(&EffectAttempt::Filesystem {
                path: "/workspace/single.txt",
                operation: FsOperation::RemoveFile,
            })
            .await
            .unwrap();
        std::fs::remove_file(&single_file).unwrap();
        del_single
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        // 2. Delete hard-linked file -> nlink_after_delete == Some(1).
        let del_hard = interceptor
            .intercept(&EffectAttempt::Filesystem {
                path: "/workspace/hard_a.txt",
                operation: FsOperation::RemoveFile,
            })
            .await
            .unwrap();
        std::fs::remove_file(&hard_a).unwrap();
        del_hard
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        // 3. Write small regular file -> file_content_sha256 populated.
        let small_path = host_dir.join("small.txt");
        let write_small = interceptor
            .intercept(&EffectAttempt::Filesystem {
                path: "/workspace/small.txt",
                operation: FsOperation::WriteContent {
                    create: true,
                    truncate: true,
                },
            })
            .await
            .unwrap();
        std::fs::write(&small_path, b"redacted-output").unwrap();
        write_small
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        // 4. Write file exceeding 4 MiB -> file_content_sha256 omitted.
        let huge_path = host_dir.join("huge.bin");
        let write_huge = interceptor
            .intercept(&EffectAttempt::Filesystem {
                path: "/workspace/huge.bin",
                operation: FsOperation::WriteContent {
                    create: true,
                    truncate: true,
                },
            })
            .await
            .unwrap();
        std::fs::write(
            &huge_path,
            vec![0x42u8; (MAX_HASHED_FILE_BYTES as usize) + 1],
        )
        .unwrap();
        write_huge
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        // 5. Rename whose source file_meta was missing at decide time backfills dst inode on record.
        let dst_path = host_dir.join("moved_dst.txt");
        let rename_permit = interceptor
            .intercept(&EffectAttempt::FilesystemPair {
                from: "/workspace/nonexistent_src.txt",
                to: "/workspace/moved_dst.txt",
                operation: FsPairOperation::Rename {
                    destination_exists: false,
                    destination_is_dir: false,
                },
            })
            .await
            .unwrap();
        std::fs::write(&dst_path, b"moved-body").unwrap();
        let dst_stat = std::fs::symlink_metadata(&dst_path).unwrap();
        let expected_dst_meta = FileObjectMeta::new(dst_stat.dev(), dst_stat.ino(), 0);
        rename_permit
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        // 6. shell:spawn attaches deduplicated sorted writable_mounts.
        let _ = interceptor
            .intercept(&EffectAttempt::ShellSpawn {
                command: "env",
                program: "env",
                program_path: "/usr/bin/env",
                args: &[],
                literal: &[],
                cwd: "/workspace",
            })
            .await
            .unwrap();

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), total as usize);

        let rec_del_single: RecordRequest = serde_json::from_slice(&captured[1].1).unwrap();
        assert_eq!(
            rec_del_single
                .envelope
                .as_ref()
                .and_then(|e| e.nlink_after_delete),
            Some(0)
        );

        let rec_del_hard: RecordRequest = serde_json::from_slice(&captured[3].1).unwrap();
        assert_eq!(
            rec_del_hard
                .envelope
                .as_ref()
                .and_then(|e| e.nlink_after_delete),
            Some(1)
        );

        let rec_write_small: RecordRequest = serde_json::from_slice(&captured[5].1).unwrap();
        assert_eq!(
            rec_write_small
                .envelope
                .as_ref()
                .and_then(|e| e.file_content_sha256.as_deref()),
            Some(sha256_hex(b"redacted-output").as_str())
        );

        let rec_write_huge: RecordRequest = serde_json::from_slice(&captured[7].1).unwrap();
        assert_eq!(
            rec_write_huge
                .envelope
                .as_ref()
                .and_then(|e| e.file_content_sha256.as_deref()),
            None
        );

        let rec_rename_move: RecordRequest = serde_json::from_slice(&captured[12].1).unwrap();
        assert_eq!(
            rec_rename_move.envelope.as_ref().and_then(|e| e.file_meta),
            Some(expected_dst_meta),
            "rename record must backfill missing move_envelope.file_meta from destination"
        );
        assert_eq!(
            rec_rename_move
                .envelope
                .as_ref()
                .and_then(|e| e.file_content_sha256.as_deref()),
            Some(sha256_hex(b"moved-body").as_str()),
            "completed rename record must attach destination file_content_sha256 for file completion tracking"
        );

        let dec_spawn: DecideRequest = serde_json::from_slice(&captured[13].1).unwrap();
        assert_eq!(
            dec_spawn
                .envelope
                .as_ref()
                .and_then(|e| e.writable_mounts.as_ref()),
            Some(&vec![
                "/workspace".to_string(),
                "/zeta".to_string(),
                "~".to_string(),
            ])
        );
    }

    #[test]
    fn writable_mounts_aligns_host_and_virtual_coordinates_and_handles_home_fallback() {
        let client = PdpClient::new(PdpClientConfig::new("http://127.0.0.1:1")).unwrap();

        // 1. Bind outside home with no `--home`: includes both host and virtual paths, no `~`.
        let bind_only = DistributedShellInterceptor::new(
            client.clone(),
            NodeIdentity::new("agent-a", "default"),
            None,
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/shared/"), PathBuf::from("/tmp/shared"));
        assert_eq!(
            bind_only.writable_mounts(),
            vec!["/shared".to_string(), "/tmp/shared".to_string()]
        );

        // 2. With `--home`: includes `~` alongside folded host path and virtual mount.
        let with_home = DistributedShellInterceptor::new(
            client.clone(),
            NodeIdentity::new("agent-a", "default"),
            Some(PathBuf::from("/opt/work")),
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/shared"), PathBuf::from("/tmp/shared"))
        .with_bind_mapping(PathBuf::from("/workspace"), PathBuf::from("/opt/work/proj"));
        assert_eq!(
            with_home.writable_mounts(),
            vec![
                "/shared".to_string(),
                "/tmp/shared".to_string(),
                "/workspace".to_string(),
                "~".to_string(),
                "~/proj".to_string(),
            ]
        );

        // 3. Home only (no bind mappings): includes `~`.
        let home_only = DistributedShellInterceptor::new(
            client.clone(),
            NodeIdentity::new("agent-a", "default"),
            Some(PathBuf::from("/opt/home")),
            BTreeMap::new(),
        );
        assert_eq!(home_only.writable_mounts(), vec!["~".to_string()]);

        // 4. Neither bind nor home: falls back conservatively to `["/"]`.
        let neither = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            None,
            BTreeMap::new(),
        );
        assert_eq!(neither.writable_mounts(), vec!["/".to_string()]);
    }

    #[test]
    fn streaming_probe_file_content_sha256_matches_proto_and_enforces_4mib_cap() {
        let dir = tempfile::tempdir().unwrap();

        let empty_path = dir.path().join("empty.bin");
        std::fs::write(&empty_path, b"").unwrap();
        assert_eq!(
            probe_file_content_sha256(&empty_path),
            Some(sha256_hex(b""))
        );

        let small_path = dir.path().join("small.txt");
        std::fs::write(&small_path, b"hello streaming sha256").unwrap();
        assert_eq!(
            probe_file_content_sha256(&small_path),
            Some(sha256_hex(b"hello streaming sha256"))
        );

        // Multi-chunk (> 8 KiB) payload verifies incremental hashing across read iterations.
        let multi: Vec<u8> = (0..25_000_usize)
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        let multi_path = dir.path().join("multi.bin");
        std::fs::write(&multi_path, &multi).unwrap();
        assert_eq!(
            probe_file_content_sha256(&multi_path),
            Some(sha256_hex(&multi))
        );

        // Exact 4 MiB boundary succeeds; 4 MiB + 1 byte returns None.
        let exact_cap = vec![0x5a_u8; MAX_HASHED_FILE_BYTES as usize];
        let exact_path = dir.path().join("exact_4mib.bin");
        std::fs::write(&exact_path, &exact_cap).unwrap();
        assert_eq!(
            probe_file_content_sha256(&exact_path),
            Some(sha256_hex(&exact_cap))
        );

        let over_cap = vec![0x5a_u8; (MAX_HASHED_FILE_BYTES + 1) as usize];
        let over_path = dir.path().join("over_4mib.bin");
        std::fs::write(&over_path, &over_cap).unwrap();
        assert_eq!(probe_file_content_sha256(&over_path), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_interceptor_reports_post_read_sha256_on_drift() {
        use dbox_proto::RecordRequest;

        let dir = tempfile::tempdir().unwrap();
        let host_dir = std::fs::canonicalize(dir.path()).unwrap();
        let target = host_dir.join("pub.txt");
        let before = b"PUBLIC_BEFORE_READ\n";
        let after = b"SECRET_AFTER_DECIDE\n";
        std::fs::write(&target, before).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut captured = Vec::with_capacity(2);
            for seq in 1i64..=2 {
                let (mut stream, _) = listener.accept().unwrap();
                let (request_line, req_body) = read_http_request(&mut stream);
                let reply_body = if request_line.starts_with("POST /v1/decide ") {
                    allow_decide_response_json(seq)
                } else {
                    serde_json::to_string(&RecordResponse {
                        recorded: true,
                        ts_ns: seq,
                        offset: seq as u64,
                    })
                    .unwrap()
                };
                captured.push((request_line, req_body));
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
                    reply_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
            captured
        });

        let client = PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).unwrap();
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            Some(host_dir.clone()),
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/workspace"), host_dir);

        let permit = interceptor
            .intercept(&EffectAttempt::Filesystem {
                path: "/workspace/pub.txt",
                operation: FsOperation::ReadContent,
            })
            .await
            .expect("fs:read should be allowed");

        // Overwrite file after decide, before after_fs / record_outcome.
        std::fs::write(&target, after).unwrap();

        permit
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 2);

        let decide_req: DecideRequest = serde_json::from_slice(&captured[0].1).unwrap();
        assert_eq!(
            decide_req
                .envelope
                .as_ref()
                .and_then(|e| e.file_content_sha256.as_deref()),
            Some(sha256_hex(before).as_str())
        );

        let record_req: RecordRequest = serde_json::from_slice(&captured[1].1).unwrap();
        assert_eq!(
            record_req
                .envelope
                .as_ref()
                .and_then(|e| e.file_content_sha256.as_deref()),
            Some(sha256_hex(after).as_str()),
            "direct interceptor without snapshot consumption must report post-read drifted sha256"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unconsumed_snapshot_is_cleaned_up_on_record_and_deny_does_not_cache() {
        let dir = tempfile::tempdir().unwrap();
        let host_dir = std::fs::canonicalize(dir.path()).unwrap();
        let target = host_dir.join("file.txt");
        std::fs::write(&target, b"PUBLIC_ONE").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            // 1: Allow decide, 2: Record, 3: Deny decide
            for seq in 1i64..=3 {
                let (mut stream, _) = listener.accept().unwrap();
                let (request_line, _req_body) = read_http_request(&mut stream);
                let reply_body = if seq == 3 {
                    serde_json::to_string(&DecideResponse {
                        decision: DecisionKind::Deny,
                        ts_ns: seq,
                        request_id: format!("req-{seq}"),
                        generation: 1,
                        policy_hash: "h".to_string(),
                        model_hash: String::new(),
                        determining_policies: Vec::new(),
                        errors: Vec::new(),
                        taint_version: None,
                        delegation_task_id: None,
                        ro_runtime_cacheable: false,
                    })
                    .unwrap()
                } else if request_line.starts_with("POST /v1/decide ") {
                    allow_decide_response_json(seq)
                } else {
                    serde_json::to_string(&RecordResponse {
                        recorded: true,
                        ts_ns: seq,
                        offset: seq as u64,
                    })
                    .unwrap()
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
                    reply_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
        });

        let cache = ReadSnapshotCache::default();
        let client = PdpClient::new(PdpClientConfig::new(format!("http://{addr}"))).unwrap();
        let interceptor = DistributedShellInterceptor::new(
            client,
            NodeIdentity::new("agent-a", "default"),
            Some(host_dir.clone()),
            BTreeMap::new(),
        )
        .with_bind_mapping(PathBuf::from("/workspace"), host_dir)
        .with_snapshot_cache(cache.clone());

        // 1. Allowed snapshot that is never consumed is released during record_outcome.
        let snap1 = read_verified_canonical_file_snapshot(&target).unwrap();
        let (permit, _host_path, _id) = interceptor
            .intercept_verified_read("/workspace/file.txt", snap1)
            .await
            .unwrap();
        assert_eq!(cache.cached_entry_count(), 1);
        permit
            .record_outcome(EffectOutcome::Kernel(EffectResult::Completed))
            .await
            .unwrap();
        assert_eq!(
            cache.cached_entry_count(),
            0,
            "unconsumed snapshot must be purged in after_fs"
        );

        // 2. Denied decision drops snapshot bytes immediately without caching.
        let snap2 = read_verified_canonical_file_snapshot(&target).unwrap();
        let err = interceptor
            .intercept_verified_read("/workspace/file.txt", snap2)
            .await
            .err()
            .expect("denied read must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            cache.cached_entry_count(),
            0,
            "denied read must not retain bytes in snapshot cache"
        );

        server.join().unwrap();
    }

    #[test]
    fn fs_record_envelope_flags_unverifiable_drift_when_file_grows_over_4mib() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("grow.env");
        std::fs::write(&target, b"SMALL_PUBLIC_APPROVED").unwrap();

        let initial_meta = probe_file_meta(&target, true);
        let initial_sha = probe_file_content_sha256(&target);
        assert!(initial_sha.is_some());

        // Overwrite the file so it exceeds the 4 MiB hashing cap before post-read probing.
        std::fs::write(&target, vec![b'S'; (MAX_HASHED_FILE_BYTES as usize) + 1]).unwrap();

        let env = fs_record_envelope(
            FsOp::ReadContent,
            &target,
            initial_meta,
            initial_sha.as_deref(),
            true,
            None,
            FsOutcome::Completed,
            true,
            false,
        )
        .expect("non-snapshot read growing >4 MiB must emit drift-unverifiable envelope");
        assert!(
            env.file_hash_drift_unverifiable,
            "growing >4 MiB after decide must set file_hash_drift_unverifiable = true"
        );
        assert_eq!(env.file_content_sha256, None);

        // Snapshot-served reads already returned the exact decide-time bytes, so no drift flag.
        let snap_env = fs_record_envelope(
            FsOp::ReadContent,
            &target,
            initial_meta,
            initial_sha.as_deref(),
            true,
            None,
            FsOutcome::Completed,
            true,
            true,
        );
        assert!(
            !snap_env.is_some_and(|e| e.file_hash_drift_unverifiable),
            "snapshot-served read must not set file_hash_drift_unverifiable"
        );

        // Removing the file after decide also yields post_sha == None -> unverifiable drift!
        std::fs::remove_file(&target).unwrap();
        let removed_env = fs_record_envelope(
            FsOp::ReadContent,
            &target,
            initial_meta,
            initial_sha.as_deref(),
            true,
            None,
            FsOutcome::Completed,
            true,
            false,
        )
        .expect("unreadable file after decide must emit drift-unverifiable envelope");
        assert!(removed_env.file_hash_drift_unverifiable);
        assert_eq!(removed_env.file_content_sha256, None);
    }

    #[cfg(unix)]
    #[test]
    fn rename_hash_probe_refuses_symlinks_with_o_nofollow() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("target.txt");
        let link = dir.path().join("renamed-link.txt");
        std::fs::write(&regular, b"secret-content").unwrap();
        std::os::unix::fs::symlink(&regular, &link).unwrap();

        // Following symlinks hashes the target file.
        assert_eq!(
            probe_file_content_sha256_with_follow(&link, true),
            Some(sha256_hex(b"secret-content"))
        );
        // Non-following (used for FsOp::Rename) refuses symlinks cleanly.
        assert_eq!(probe_file_content_sha256_with_follow(&link, false), None);
        // Regular files still hash cleanly under O_NOFOLLOW.
        assert_eq!(
            probe_file_content_sha256_with_follow(&regular, false),
            Some(sha256_hex(b"secret-content"))
        );
    }
}
