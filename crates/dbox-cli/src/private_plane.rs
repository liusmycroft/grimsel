use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::Duration;

use dbox_proto::{
    ClosePrivateSessionRequest, ClosePrivateSessionResponse, DEFAULT_MAX_SEALED_CONTEXT_BYTES,
    DEFAULT_PRIVATE_SUSPEND_TIMEOUT_MS, EnterPrivateRequest, EnterPrivateResponse,
    MAX_PRIVATE_SUSPEND_TIMEOUT_MS, MIN_PRIVATE_SUSPEND_TIMEOUT_MS, PRIVATE_SEAL_BODY_LIMIT_BYTES,
    PrivatePlaneStatusResponse, RevertPrivateRequest, RevertPrivateResponse,
    SealPrivateContextRequest, SealPrivateContextResponse, SweepPrivateVolumeRequest,
    WipeAttestation, WorkspacePlaneMode, normalize_and_verify_nofollow_dir,
    restore_sealed_directory_aes256_gcm, seal_directory_aes256_gcm, wipe_and_verify_directory,
};
use serde::Serialize;

use crate::error::{CliError, Result};
use crate::governance::{
    AuthHintKind, GovernanceTarget, build_endpoint_url, decode_response, decode_response_with_hint,
    format_json, registry_get, require_non_empty_id, short_hash,
};
use crate::http_client::{HttpClient, HttpResponse};

/// Maximum response body size accepted by `/private/{enter,seal,revert}` (96 MiB).
pub const PRIVATE_SEAL_MAX_RESPONSE_BYTES: u64 = PRIVATE_SEAL_BODY_LIMIT_BYTES as u64;

/// Computes the HTTP request timeout for exclusive private-plane lifecycle calls.
pub fn private_request_timeout(suspend_timeout_ms: Option<u64>) -> Duration {
    let base_ms = suspend_timeout_ms.unwrap_or(DEFAULT_PRIVATE_SUSPEND_TIMEOUT_MS);
    Duration::from_millis(base_ms.saturating_add(30_000)).max(Duration::from_secs(60))
}

#[derive(Debug, Clone)]
pub struct PrivateEnterOptions {
    pub workspace_id: String,
    pub session_id: Option<String>,
    pub work_dir: Option<String>,
    pub suspend_timeout_ms: Option<u64>,
    pub strict: bool,
    pub max_sealed_bytes: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct PrivateSealOptions {
    pub workspace_id: String,
    pub session_id: String,
    pub work_dir: String,
    pub seal_seq: Option<u64>,
    pub max_sealed_bytes: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct PrivateRevertOptions {
    pub workspace_id: String,
    pub session_id: String,
    pub work_dir: Option<String>,
    pub no_seal: bool,
    pub local_wipe: bool,
    pub max_sealed_bytes: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct PrivateSweepOptions {
    pub workspace_id: String,
    pub work_dir: Option<String>,
    pub local_wipe: bool,
}

#[derive(Debug, Clone)]
pub struct PrivateCloseOptions {
    pub workspace_id: String,
    pub session_id: String,
    pub force_wipe: bool,
}

fn format_workspace_plane_mode(mode: WorkspacePlaneMode) -> &'static str {
    match mode {
        WorkspacePlaneMode::PublicActive => "public_active",
        WorkspacePlaneMode::EnteringPrivate => "entering_private",
        WorkspacePlaneMode::PrivateActive => "private_active",
        WorkspacePlaneMode::Reverting => "reverting",
        WorkspacePlaneMode::ResidencyLatched => "residency_latched",
    }
}

fn validate_raw_abs_dir_arg(raw_dir: &str) -> Result<()> {
    if raw_dir.is_empty() || raw_dir != raw_dir.trim() || raw_dir.contains('\0') {
        return Err(CliError::Validation(
            "private work directory must be non-empty without surrounding whitespace or NUL bytes"
                .to_string(),
        ));
    }
    if !raw_dir.starts_with('/') {
        return Err(CliError::Validation(format!(
            "private work directory '{raw_dir}' must be an absolute path starting with '/'"
        )));
    }
    if raw_dir.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(CliError::Validation(format!(
            "private work directory '{raw_dir}' must not contain '.' or '..' segments"
        )));
    }
    Ok(())
}

fn set_dir_mode_0700(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(dir, perms).map_err(|err| {
            CliError::Validation(format!(
                "failed to set mode 0700 on private work directory '{}': {err}",
                dir.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn ensure_private_dir_0700(raw_dir: &str) -> Result<PathBuf> {
    validate_raw_abs_dir_arg(raw_dir)?;
    let path = Path::new(raw_dir);
    match fs::symlink_metadata(path) {
        Ok(_) => {
            let verified =
                normalize_and_verify_nofollow_dir(raw_dir).map_err(CliError::Validation)?;
            set_dir_mode_0700(&verified)?;
            Ok(verified)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or_else(|| {
                CliError::Validation(format!(
                    "private work directory '{raw_dir}' must have a parent directory"
                ))
            })?;
            let parent_str = parent.to_str().ok_or_else(|| {
                CliError::Validation("private work directory parent is not valid UTF-8".into())
            })?;
            let verified_parent =
                normalize_and_verify_nofollow_dir(parent_str).map_err(CliError::Validation)?;
            let name = path.file_name().ok_or_else(|| {
                CliError::Validation(format!(
                    "private work directory '{raw_dir}' must not end with '/'"
                ))
            })?;
            let target = verified_parent.join(name);
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&target).map_err(|create_err| {
                CliError::Validation(format!(
                    "failed to create private work directory '{}': {create_err}",
                    target.display()
                ))
            })?;
            let verified =
                normalize_and_verify_nofollow_dir(raw_dir).map_err(CliError::Validation)?;
            set_dir_mode_0700(&verified)?;
            Ok(verified)
        }
        Err(err) => Err(CliError::Validation(format!(
            "failed to inspect private work directory '{raw_dir}': {err}"
        ))),
    }
}

fn resolve_next_seal_seq(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    workspace_id: &str,
) -> Result<u64> {
    let status = private_status(client, target, workspace_id)?;
    status
        .latest_seal_seq
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| CliError::Validation("seal sequence overflow (reached u64::MAX)".into()))
}

fn zeroize_bytes_in_place(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively borrowed mutable reference.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn post_zeroized_json_with_limits<T: Serialize>(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    url: &str,
    payload: &T,
    timeout: Duration,
    max_response_bytes: u64,
) -> Result<HttpResponse> {
    let mut body_bytes = serde_json::to_vec(payload)?;
    let res = client.post_json_bytes_with_limits(
        url,
        &body_bytes,
        target.bearer(),
        timeout,
        max_response_bytes,
    );
    zeroize_bytes_in_place(&mut body_bytes);
    res
}

fn verify_remote_wipeable_dir(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    workspace_id: &str,
    verified_dir: &Path,
) -> Result<String> {
    let norm_dir = verified_dir
        .to_str()
        .ok_or_else(|| CliError::Validation("private work directory is not valid UTF-8".into()))?;
    let reg_resp = registry_get(client, target)?;
    let classifier = reg_resp.registry.compile().map_err(|err| {
        CliError::Validation(format!(
            "failed to compile server registry before local wipe: {err}"
        ))
    })?;
    classifier
        .validate_private_wipeable_dir(workspace_id, norm_dir)
        .map_err(|err| CliError::Validation(format!("refusing --local-wipe for '{norm_dir}': {err}")))?;
    Ok(norm_dir.to_string())
}

#[allow(clippy::too_many_arguments)]
fn seal_and_upload_dir(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    workspace_id: &str,
    session_id: &str,
    verified_dir: &Path,
    explicit_seal_seq: Option<u64>,
    max_sealed_bytes: usize,
    auth_hint: AuthHintKind,
) -> Result<SealPrivateContextResponse> {
    let seal_seq = match explicit_seal_seq {
        Some(0) => {
            return Err(CliError::Validation("seal_seq must be >= 1".to_string()));
        }
        Some(seq) => seq,
        None => resolve_next_seal_seq(client, target, workspace_id)?,
    };

    let seal = seal_directory_aes256_gcm(
        verified_dir,
        workspace_id,
        session_id,
        seal_seq,
        BTreeMap::new(),
        max_sealed_bytes,
    )
    .map_err(CliError::Validation)?;

    let req = SealPrivateContextRequest {
        session_id: session_id.to_string(),
        seal,
    };
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "workspaces", workspace_id, "private", "seal"],
        &[],
    )?;
    let resp = post_zeroized_json_with_limits(
        client,
        target,
        &url,
        &req,
        private_request_timeout(None),
        PRIVATE_SEAL_MAX_RESPONSE_BYTES,
    )?;
    drop(req);
    decode_response_with_hint(resp, target.admin_token.is_some(), auth_hint)
}

fn local_wipe_attestation(dir: &Path) -> Result<WipeAttestation> {
    let report = wipe_and_verify_directory(dir).map_err(CliError::Validation)?;
    Ok(WipeAttestation {
        clean: report.remaining_entries == 0,
        remaining_entries: report.remaining_entries,
        private_workers_stopped: true,
    })
}

// ---------------------------------------------------------------------------
// Exclusive Private Plane API operations
// ---------------------------------------------------------------------------

pub fn private_status(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    workspace_id: &str,
) -> Result<PrivatePlaneStatusResponse> {
    require_non_empty_id("workspace ID", workspace_id)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "workspaces", workspace_id, "private", "status"],
        &[],
    )?;
    let resp = client.get(&url, target.bearer())?;
    decode_response_with_hint(
        resp,
        target.admin_token.is_some(),
        AuthHintKind::AdminOrAgent,
    )
}

pub fn private_enter(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &PrivateEnterOptions,
) -> Result<EnterPrivateResponse> {
    require_non_empty_id("workspace ID", &opts.workspace_id)?;
    if let Some(ms) = opts.suspend_timeout_ms
        && !(MIN_PRIVATE_SUSPEND_TIMEOUT_MS..=MAX_PRIVATE_SUSPEND_TIMEOUT_MS).contains(&ms)
    {
        return Err(CliError::Validation(format!(
            "suspend_timeout_ms ({ms}) must be within {MIN_PRIVATE_SUSPEND_TIMEOUT_MS}..={MAX_PRIVATE_SUSPEND_TIMEOUT_MS}"
        )));
    }
    if let Some(ref dir) = opts.work_dir {
        validate_raw_abs_dir_arg(dir)?;
    }

    let req = EnterPrivateRequest {
        session_id: opts.session_id.clone(),
        private_work_dir: opts.work_dir.clone(),
        suspend_timeout_ms: opts.suspend_timeout_ms,
        strict_session: opts.strict,
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "workspaces", &opts.workspace_id, "private", "enter"],
        &[],
    )?;
    let timeout = private_request_timeout(opts.suspend_timeout_ms);
    let resp = client.post_json_with_limits(
        &url,
        &body,
        target.bearer(),
        timeout,
        PRIVATE_SEAL_MAX_RESPONSE_BYTES,
    )?;
    let decoded: EnterPrivateResponse = decode_response(resp, target.admin_token.is_some())?;

    if let Some(raw_dir) = opts.work_dir.as_deref() {
        let verified_dir = ensure_private_dir_0700(raw_dir)?;
        if let Some(unwrapped) = &decoded.unwrapped_seal {
            let max_bytes = opts
                .max_sealed_bytes
                .unwrap_or(DEFAULT_MAX_SEALED_CONTEXT_BYTES);
            restore_sealed_directory_aes256_gcm(
                &verified_dir,
                &opts.workspace_id,
                unwrapped,
                max_bytes,
            )
            .map_err(CliError::Validation)?;
        }
    }

    Ok(decoded)
}

pub fn private_seal(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &PrivateSealOptions,
) -> Result<SealPrivateContextResponse> {
    require_non_empty_id("workspace ID", &opts.workspace_id)?;
    require_non_empty_id("session ID", &opts.session_id)?;
    let verified_dir =
        normalize_and_verify_nofollow_dir(&opts.work_dir).map_err(CliError::Validation)?;
    let max_bytes = opts
        .max_sealed_bytes
        .unwrap_or(DEFAULT_MAX_SEALED_CONTEXT_BYTES);
    seal_and_upload_dir(
        client,
        target,
        &opts.workspace_id,
        &opts.session_id,
        &verified_dir,
        opts.seal_seq,
        max_bytes,
        AuthHintKind::AdminOrAgent,
    )
}

pub fn private_revert(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &PrivateRevertOptions,
) -> Result<RevertPrivateResponse> {
    require_non_empty_id("workspace ID", &opts.workspace_id)?;
    require_non_empty_id("session ID", &opts.session_id)?;
    if opts.local_wipe && opts.work_dir.is_none() {
        return Err(CliError::Validation(
            "--local-wipe requires --work-dir".to_string(),
        ));
    }

    let wipe_attestation = if let Some(ref raw_dir) = opts.work_dir {
        let verified_dir =
            normalize_and_verify_nofollow_dir(raw_dir).map_err(CliError::Validation)?;
        if !opts.no_seal {
            let max_bytes = opts
                .max_sealed_bytes
                .unwrap_or(DEFAULT_MAX_SEALED_CONTEXT_BYTES);
            // Step 1: persist the encrypted seal on the server BEFORE any local wipe.
            let _ = seal_and_upload_dir(
                client,
                target,
                &opts.workspace_id,
                &opts.session_id,
                &verified_dir,
                None,
                max_bytes,
                AuthHintKind::AdminOnly,
            )?;
        }
        if opts.local_wipe {
            // Only remote deployments with explicit --local-wipe clear locally, and only after
            // /private/seal succeeded and the server registry confirms `private_wipeable`.
            let _ = verify_remote_wipeable_dir(client, target, &opts.workspace_id, &verified_dir)?;
            Some(local_wipe_attestation(&verified_dir)?)
        } else {
            None
        }
    } else {
        None
    };

    let req = RevertPrivateRequest {
        session_id: opts.session_id.clone(),
        seal: None,
        wipe_attestation,
        advance_private_epochs: true,
    };
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "workspaces", &opts.workspace_id, "private", "revert"],
        &[],
    )?;
    let resp = post_zeroized_json_with_limits(
        client,
        target,
        &url,
        &req,
        private_request_timeout(None),
        PRIVATE_SEAL_MAX_RESPONSE_BYTES,
    )?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn private_sweep(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &PrivateSweepOptions,
) -> Result<RevertPrivateResponse> {
    require_non_empty_id("workspace ID", &opts.workspace_id)?;
    if opts.local_wipe && opts.work_dir.is_none() {
        return Err(CliError::Validation(
            "--local-wipe requires --work-dir".to_string(),
        ));
    }

    let (private_work_dir, wipe_attestation) = if let Some(ref raw_dir) = opts.work_dir {
        let verified_dir =
            normalize_and_verify_nofollow_dir(raw_dir).map_err(CliError::Validation)?;
        if opts.local_wipe {
            let norm_dir =
                verify_remote_wipeable_dir(client, target, &opts.workspace_id, &verified_dir)?;
            let status = private_status(client, target, &opts.workspace_id)?;
            if !status.governed
                || (status.mode == WorkspacePlaneMode::PublicActive && !status.residency_latch)
            {
                return Err(CliError::Validation(format!(
                    "refusing --local-wipe on workspace '{}': workspace must be governed and in a non-public_active or residency_latched state (got governed={}, mode={}, residency_latch={})",
                    opts.workspace_id,
                    status.governed,
                    format_workspace_plane_mode(status.mode),
                    status.residency_latch
                )));
            }
            let attestation = local_wipe_attestation(&verified_dir)?;
            (Some(norm_dir), Some(attestation))
        } else {
            let norm_dir = verified_dir.to_string_lossy().into_owned();
            (Some(norm_dir), None)
        }
    } else {
        (None, None)
    };

    let req = SweepPrivateVolumeRequest {
        private_work_dir,
        wipe_attestation,
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "workspaces", &opts.workspace_id, "private", "sweep"],
        &[],
    )?;
    let resp = client.post_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn private_close(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &PrivateCloseOptions,
) -> Result<ClosePrivateSessionResponse> {
    require_non_empty_id("workspace ID", &opts.workspace_id)?;
    require_non_empty_id("session ID", &opts.session_id)?;
    let req = ClosePrivateSessionRequest {
        session_id: opts.session_id.clone(),
        force_wipe: opts.force_wipe,
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "workspaces", &opts.workspace_id, "private", "close"],
        &[],
    )?;
    let resp = client.post_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

// ---------------------------------------------------------------------------
// Output formatting
// ---------------------------------------------------------------------------

pub fn format_private_status(resp: &PrivatePlaneStatusResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = String::new();
    out.push_str(&format!("Workspace:          {}\n", resp.workspace_id));
    out.push_str(&format!("Governed:           {}\n", resp.governed));
    out.push_str(&format!(
        "Mode:               {}\n",
        format_workspace_plane_mode(resp.mode)
    ));
    out.push_str(&format!("Residency latch:    {}\n", resp.residency_latch));
    if let Some(ref reason) = resp.latch_reason {
        out.push_str(&format!("Latch reason:       {reason}\n"));
    }
    out.push_str(&format!("Fence seq:          {}\n", resp.fence_seq));
    if let Some(ref sid) = resp.active_session_id {
        out.push_str(&format!("Active session:     {sid}\n"));
    }
    if let Some(seq) = resp.latest_seal_seq {
        out.push_str(&format!("Latest seal seq:    {seq}\n"));
    }
    if let Some(has_key) = resp.has_ephemeral_session_key {
        out.push_str(&format!("Session key held:   {has_key}\n"));
    }
    out.push_str(&format!(
        "External instances: online={}, suspended={}\n",
        resp.online_external_instances, resp.suspended_external_instances
    ));
    if let Some(priv_count) = resp.online_private_instances {
        out.push_str(&format!("Private instances:  online={priv_count}\n"));
    }
    Ok(out)
}

pub fn format_private_enter(
    resp: &EnterPrivateResponse,
    restored_dir: Option<&str>,
    json: bool,
) -> Result<String> {
    if json {
        if restored_dir.is_some() && resp.unwrapped_seal.is_some() {
            let mut redacted = resp.clone();
            if let Some(ref mut out_seal) = redacted.unwrapped_seal {
                out_seal.data_key_b64 = "[REDACTED]".to_string();
                out_seal.ciphertext_b64 = "[RESTORED_TO_WORK_DIR]".to_string();
            }
            return format_json(&redacted);
        }
        return format_json(resp);
    }
    let mut out = format!(
        "✓ Entered private plane on workspace '{}' (session={}, mode={}, fence_seq={}, suspended_external={})\n",
        resp.workspace_id,
        resp.session_id,
        format_workspace_plane_mode(resp.mode),
        resp.fence_seq,
        resp.suspended_external_instances
    );
    if let Some(ref seal) = resp.unwrapped_seal {
        out.push_str(&format!("  Unwrapped seal seq: {}\n", seal.seal_seq));
        if let Some(dir) = restored_dir {
            out.push_str(&format!("  Restored work dir:  {dir} (mode 0700)\n"));
        }
    }
    Ok(out)
}

pub fn format_private_seal(resp: &SealPrivateContextResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    Ok(format!(
        "✓ Sealed private context for workspace '{}' (session={}, seal_seq={}, sha256={})\n",
        resp.workspace_id,
        resp.session_id,
        resp.seal_seq,
        short_hash(&resp.ciphertext_sha256)
    ))
}

pub fn format_private_revert(
    resp: &RevertPrivateResponse,
    verb: &str,
    json: bool,
) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "✓ {} workspace '{}' (mode={}, reverted={}, clean={}, sealed={}, residency_latch={}, fence_seq={}",
        verb,
        resp.workspace_id,
        format_workspace_plane_mode(resp.mode),
        resp.reverted,
        resp.clean,
        resp.sealed,
        resp.residency_latch,
        resp.fence_seq
    );
    if let Some(ref sid) = resp.session_id {
        out.push_str(&format!(", session={sid}"));
    }
    if let Some(seq) = resp.seal_seq {
        out.push_str(&format!(", seal_seq={seq}"));
    }
    out.push_str(")\n");
    Ok(out)
}

pub fn format_private_close(resp: &ClosePrivateSessionResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    Ok(format!(
        "✓ Closed private session '{}' on workspace '{}' (closed={}, session_key_zeroized={}, mode={}, residency_latch={})\n",
        resp.session_id,
        resp.workspace_id,
        resp.closed,
        resp.session_key_zeroized,
        format_workspace_plane_mode(resp.mode),
        resp.residency_latch
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use tempfile::TempDir;

    use crate::http_client::HttpResponse;

    #[derive(Debug, Clone)]
    struct RecordedCall {
        method: String,
        url: String,
        body: Option<Value>,
        bearer: Option<String>,
        used_limits: bool,
        used_bytes_api: bool,
        timeout: Option<Duration>,
        max_response_bytes: Option<u64>,
    }

    #[derive(Clone, Default)]
    struct MockPrivateClient {
        routes: Arc<Mutex<HashMap<(String, String), HttpResponse>>>,
        calls: Arc<Mutex<Vec<RecordedCall>>>,
    }

    impl MockPrivateClient {
        fn on(&self, method: &str, url: &str, status: u16, body: Value) {
            self.routes.lock().unwrap().insert(
                (method.to_string(), url.to_string()),
                HttpResponse {
                    status,
                    body: body.to_string(),
                },
            );
        }

        fn calls(&self) -> Vec<RecordedCall> {
            self.calls.lock().unwrap().clone()
        }

        fn dispatch(&self, call: RecordedCall) -> Result<HttpResponse> {
            let key = (call.method.clone(), call.url.clone());
            self.calls.lock().unwrap().push(call);
            if let Some(resp) = self.routes.lock().unwrap().get(&key).cloned() {
                return Ok(resp);
            }
            Ok(HttpResponse {
                status: 404,
                body: json!({
                    "error": {
                        "code": "NOT_FOUND",
                        "message": format!("no route for {} {}", key.0, key.1)
                    }
                })
                .to_string(),
            })
        }
    }

    impl HttpClient for MockPrivateClient {
        fn get(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse> {
            self.dispatch(RecordedCall {
                method: "GET".to_string(),
                url: url.to_string(),
                body: None,
                bearer: bearer.map(ToString::to_string),
                used_limits: false,
                used_bytes_api: false,
                timeout: None,
                max_response_bytes: None,
            })
        }

        fn post_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse> {
            self.dispatch(RecordedCall {
                method: "POST".to_string(),
                url: url.to_string(),
                body: Some(body.clone()),
                bearer: bearer.map(ToString::to_string),
                used_limits: false,
                used_bytes_api: false,
                timeout: None,
                max_response_bytes: None,
            })
        }

        fn post_json_with_limits(
            &self,
            url: &str,
            body: &Value,
            bearer: Option<&str>,
            timeout: Duration,
            max_response_bytes: u64,
        ) -> Result<HttpResponse> {
            self.dispatch(RecordedCall {
                method: "POST".to_string(),
                url: url.to_string(),
                body: Some(body.clone()),
                bearer: bearer.map(ToString::to_string),
                used_limits: true,
                used_bytes_api: false,
                timeout: Some(timeout),
                max_response_bytes: Some(max_response_bytes),
            })
        }

        fn post_json_bytes_with_limits(
            &self,
            url: &str,
            body_bytes: &[u8],
            bearer: Option<&str>,
            timeout: Duration,
            max_response_bytes: u64,
        ) -> Result<HttpResponse> {
            let parsed: Value = serde_json::from_slice(body_bytes)?;
            self.dispatch(RecordedCall {
                method: "POST".to_string(),
                url: url.to_string(),
                body: Some(parsed),
                bearer: bearer.map(ToString::to_string),
                used_limits: true,
                used_bytes_api: true,
                timeout: Some(timeout),
                max_response_bytes: Some(max_response_bytes),
            })
        }

        fn put_json(&self, _url: &str, _body: &Value, _bearer: Option<&str>) -> Result<HttpResponse> {
            unreachable!()
        }

        fn patch_json(
            &self,
            _url: &str,
            _body: &Value,
            _bearer: Option<&str>,
        ) -> Result<HttpResponse> {
            unreachable!()
        }

        fn delete(&self, _url: &str, _bearer: Option<&str>) -> Result<HttpResponse> {
            unreachable!()
        }

        fn download_bytes(&self, _url: &str) -> Result<Vec<u8>> {
            unreachable!()
        }
    }

    fn admin_target() -> GovernanceTarget {
        GovernanceTarget {
            base_url: "http://127.0.0.1:8080".to_string(),
            admin_token: Some("adm-secret".to_string()),
        }
    }

    #[test]
    fn timeout_calculation_matches_spec() {
        assert_eq!(private_request_timeout(None), Duration::from_secs(60));
        assert_eq!(private_request_timeout(Some(100)), Duration::from_secs(60));
        assert_eq!(private_request_timeout(Some(5_000)), Duration::from_secs(60));
        assert_eq!(private_request_timeout(Some(30_000)), Duration::from_secs(60));
        assert_eq!(private_request_timeout(Some(45_000)), Duration::from_secs(75));
        assert_eq!(private_request_timeout(Some(60_000)), Duration::from_secs(90));
    }

    #[test]
    fn status_full_and_redacted_formatting_and_auth_hints() {
        let client = MockPrivateClient::default();
        let target = admin_target();

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/status",
            200,
            json!({
                "workspace_id": "fin-strict",
                "governed": true,
                "mode": "private_active",
                "residency_latch": false,
                "fence_seq": 7,
                "active_session_id": "sess-1",
                "latest_seal_seq": 2,
                "has_ephemeral_session_key": true,
                "online_external_instances": 1,
                "suspended_external_instances": 1,
                "online_private_instances": 1
            }),
        );
        let full = private_status(&client, &target, "fin-strict").unwrap();
        let full_text = format_private_status(&full, false).unwrap();
        assert!(full_text.contains("private_active"));
        assert!(full_text.contains("Active session:     sess-1"));
        assert!(full_text.contains("Latest seal seq:    2"));
        assert!(full_text.contains("Private instances:  online=1"));
        assert!(format_private_status(&full, true).unwrap().contains("\"fence_seq\": 7"));

        // Redacted response for Public caller omits sensitive fields.
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/status",
            200,
            json!({
                "workspace_id": "fin-strict",
                "governed": true,
                "mode": "private_active",
                "residency_latch": false,
                "fence_seq": 7,
                "online_external_instances": 1,
                "suspended_external_instances": 1
            }),
        );
        let redacted = private_status(&client, &target, "fin-strict").unwrap();
        let redacted_text = format_private_status(&redacted, false).unwrap();
        assert!(!redacted_text.contains("Active session"));
        assert!(!redacted_text.contains("Latest seal seq"));
        assert!(!redacted_text.contains("Private instances"));

        // Unauthenticated 401 mentions GRIMSEL_AGENT_KEY on status and GRIMSEL_ADMIN_TOKEN on enter.
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/status",
            401,
            json!({ "error": { "code": "UNAUTHORIZED", "message": "missing key" } }),
        );
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/enter",
            401,
            json!({ "error": { "code": "UNAUTHORIZED", "message": "missing key" } }),
        );
        let no_tok = GovernanceTarget {
            base_url: "http://127.0.0.1:8080".to_string(),
            admin_token: None,
        };
        let status_err = private_status(&client, &no_tok, "fin-strict").unwrap_err();
        assert!(status_err.to_string().contains("GRIMSEL_AGENT_KEY"));
        let enter_err = private_enter(
            &client,
            &no_tok,
            &PrivateEnterOptions {
                workspace_id: "fin-strict".into(),
                session_id: None,
                work_dir: None,
                suspend_timeout_ms: None,
                strict: false,
                max_sealed_bytes: None,
            },
        )
        .unwrap_err();
        assert!(enter_err.to_string().contains("GRIMSEL_ADMIN_TOKEN"));
    }

    #[test]
    fn full_seal_revert_wipe_and_enter_restore_roundtrip_with_96_mib_limits() {
        let client = MockPrivateClient::default();
        let target = admin_target();
        let tmp = TempDir::new().unwrap();
        let work_dir_1 = tmp.path().join("priv-vol-1");
        fs::create_dir(&work_dir_1).unwrap();
        fs::create_dir(work_dir_1.join("nested")).unwrap();
        fs::write(work_dir_1.join("portfolio.csv"), "symbol,qty\nACME,42\n").unwrap();
        fs::write(work_dir_1.join("nested/note.txt"), "top secret memo").unwrap();

        // 1. Mock status showing no prior seal (latest_seal_seq omitted).
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/status",
            200,
            json!({
                "workspace_id": "fin-strict",
                "governed": true,
                "mode": "private_active",
                "residency_latch": false,
                "fence_seq": 3,
                "active_session_id": "sess-alpha",
                "online_external_instances": 1,
                "suspended_external_instances": 1,
                "online_private_instances": 1
            }),
        );
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/seal",
            200,
            json!({
                "workspace_id": "fin-strict",
                "session_id": "sess-alpha",
                "seal_seq": 1,
                "ciphertext_sha256": "a".repeat(64),
                "sealed_at_ns": 123456
            }),
        );

        let seal_resp = private_seal(
            &client,
            &target,
            &PrivateSealOptions {
                workspace_id: "fin-strict".into(),
                session_id: "sess-alpha".into(),
                work_dir: work_dir_1.to_string_lossy().into_owned(),
                seal_seq: None,
                max_sealed_bytes: None,
            },
        )
        .unwrap();
        assert_eq!(seal_resp.seal_seq, 1);
        assert!(
            format_private_seal(&seal_resp, false)
                .unwrap()
                .contains("seal_seq=1")
        );

        let calls_after_seal = client.calls();
        let seal_call = calls_after_seal.last().unwrap();
        assert_eq!(seal_call.method, "POST");
        assert_eq!(
            seal_call.url,
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/seal"
        );
        assert_eq!(seal_call.bearer.as_deref(), Some("adm-secret"));
        assert!(seal_call.used_limits);
        assert!(seal_call.used_bytes_api);
        assert_eq!(seal_call.max_response_bytes, Some(PRIVATE_SEAL_MAX_RESPONSE_BYTES));
        assert_eq!(seal_call.timeout, Some(Duration::from_secs(60)));
        assert_eq!(seal_call.body.as_ref().unwrap()["seal"]["seal_seq"], 1);

        // 2. Default revert (no --local-wipe): posts /private/seal FIRST, then /private/revert
        //    with seal=None and wipe_attestation=None without touching local files.
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/status",
            200,
            json!({
                "workspace_id": "fin-strict",
                "governed": true,
                "mode": "private_active",
                "residency_latch": false,
                "fence_seq": 3,
                "active_session_id": "sess-alpha",
                "latest_seal_seq": 1,
                "online_external_instances": 1,
                "suspended_external_instances": 1,
                "online_private_instances": 0
            }),
        );
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/seal",
            200,
            json!({
                "workspace_id": "fin-strict",
                "session_id": "sess-alpha",
                "seal_seq": 2,
                "ciphertext_sha256": "b".repeat(64),
                "sealed_at_ns": 123457
            }),
        );
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/revert",
            200,
            json!({
                "workspace_id": "fin-strict",
                "session_id": "sess-alpha",
                "mode": "public_active",
                "reverted": true,
                "clean": true,
                "sealed": true,
                "residency_latch": false,
                "fence_seq": 4,
                "seal_seq": 2
            }),
        );

        let revert_default = private_revert(
            &client,
            &target,
            &PrivateRevertOptions {
                workspace_id: "fin-strict".into(),
                session_id: "sess-alpha".into(),
                work_dir: Some(work_dir_1.to_string_lossy().into_owned()),
                no_seal: false,
                local_wipe: false,
                max_sealed_bytes: None,
            },
        )
        .unwrap();
        assert!(revert_default.reverted && revert_default.clean && revert_default.sealed);
        assert!(
            work_dir_1.join("portfolio.csv").exists(),
            "default revert delegates wiping to dbox-server and must not delete local files"
        );
        let calls_after_default_revert = client.calls();
        let default_seal_call = &calls_after_default_revert[calls_after_default_revert.len() - 2];
        let default_revert_call = calls_after_default_revert.last().unwrap();
        assert_eq!(
            default_seal_call.url,
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/seal"
        );
        assert!(default_seal_call.used_bytes_api);
        assert_eq!(
            default_revert_call.url,
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/revert"
        );
        assert!(default_revert_call.used_bytes_api);
        assert!(default_revert_call.body.as_ref().unwrap().get("seal").is_none());
        assert!(
            default_revert_call
                .body
                .as_ref()
                .unwrap()
                .get("wipe_attestation")
                .is_none()
        );

        // 3. Revert with --local-wipe: posts /private/seal, validates private_wipeable via
        //    GET /v1/registry, wipes locally, then posts /private/revert with wipe_attestation.
        let norm_vol_1 = work_dir_1.to_string_lossy().into_owned();
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/registry",
            200,
            registry_json_with_wipeable("fin-strict", &norm_vol_1),
        );
        let revert_resp = private_revert(
            &client,
            &target,
            &PrivateRevertOptions {
                workspace_id: "fin-strict".into(),
                session_id: "sess-alpha".into(),
                work_dir: Some(norm_vol_1),
                no_seal: false,
                local_wipe: true,
                max_sealed_bytes: None,
            },
        )
        .unwrap();
        assert!(revert_resp.reverted && revert_resp.clean && revert_resp.sealed);
        assert_eq!(revert_resp.seal_seq, Some(2));
        assert!(
            fs::read_dir(&work_dir_1).unwrap().next().is_none(),
            "work_dir_1 must be completely wiped after --local-wipe revert"
        );
        assert!(
            format_private_revert(&revert_resp, "Reverted", false)
                .unwrap()
                .contains("seal_seq=2")
        );

        let calls_after_revert = client.calls();
        let len = calls_after_revert.len();
        let seal_step = &calls_after_revert[len - 3];
        let reg_step = &calls_after_revert[len - 2];
        let revert_call = &calls_after_revert[len - 1];
        assert_eq!(
            seal_step.url,
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/seal"
        );
        assert_eq!(reg_step.url, "http://127.0.0.1:8080/v1/registry");
        assert_eq!(revert_call.method, "POST");
        assert_eq!(
            revert_call.url,
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/revert"
        );
        assert_eq!(revert_call.bearer.as_deref(), Some("adm-secret"));
        assert!(revert_call.used_limits);
        assert!(revert_call.used_bytes_api);
        assert_eq!(
            revert_call.max_response_bytes,
            Some(PRIVATE_SEAL_MAX_RESPONSE_BYTES)
        );
        let revert_body = revert_call.body.as_ref().unwrap();
        assert_eq!(revert_body["advance_private_epochs"], true);
        assert!(revert_body.get("seal").is_none());
        assert_eq!(revert_body["wipe_attestation"]["clean"], true);
        assert_eq!(revert_body["wipe_attestation"]["remaining_entries"], 0);
        assert_eq!(revert_body["wipe_attestation"]["private_workers_stopped"], true);
        let submitted_seal = seal_step.body.as_ref().unwrap()["seal"].clone();
        assert_eq!(submitted_seal["seal_seq"], 2);
        let leaked_key = submitted_seal["data_key_b64"].as_str().unwrap().to_string();
        let leaked_ct = submitted_seal["ciphertext_b64"].as_str().unwrap().to_string();

        // 4. Re-enter into a fresh non-existent work_dir_2 with the sealed archive returned as unwrapped_seal.
        let work_dir_2 = tmp.path().join("priv-vol-2");
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/enter",
            200,
            json!({
                "workspace_id": "fin-strict",
                "session_id": "sess-alpha",
                "mode": "private_active",
                "fence_seq": 5,
                "suspended_external_instances": 1,
                "unwrapped_seal": {
                    "session_id": "sess-alpha",
                    "seal_seq": 2,
                    "data_key_b64": submitted_seal["data_key_b64"],
                    "data_nonce_b64": submitted_seal["data_nonce_b64"],
                    "ciphertext_b64": submitted_seal["ciphertext_b64"],
                    "ciphertext_sha256": submitted_seal["ciphertext_sha256"]
                }
            }),
        );

        let enter_resp = private_enter(
            &client,
            &target,
            &PrivateEnterOptions {
                workspace_id: "fin-strict".into(),
                session_id: Some("sess-alpha".into()),
                work_dir: Some(work_dir_2.to_string_lossy().into_owned()),
                suspend_timeout_ms: Some(45_000),
                strict: true,
                max_sealed_bytes: None,
            },
        )
        .unwrap();
        assert_eq!(enter_resp.mode, WorkspacePlaneMode::PrivateActive);
        assert_eq!(
            fs::read_to_string(work_dir_2.join("portfolio.csv")).unwrap(),
            "symbol,qty\nACME,42\n"
        );
        assert_eq!(
            fs::read_to_string(work_dir_2.join("nested/note.txt")).unwrap(),
            "top secret memo"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&work_dir_2)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "restored work_dir must have mode 0700");
        }

        let enter_call = client.calls().last().unwrap().clone();
        assert_eq!(enter_call.method, "POST");
        assert_eq!(
            enter_call.url,
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/enter"
        );
        assert_eq!(enter_call.bearer.as_deref(), Some("adm-secret"));
        assert!(enter_call.used_limits);
        assert_eq!(
            enter_call.max_response_bytes,
            Some(PRIVATE_SEAL_MAX_RESPONSE_BYTES)
        );
        assert_eq!(enter_call.timeout, Some(Duration::from_secs(75)));
        assert_eq!(enter_call.body.as_ref().unwrap()["strict_session"], true);

        let enter_text = format_private_enter(
            &enter_resp,
            Some(&work_dir_2.to_string_lossy()),
            false,
        )
        .unwrap();
        assert!(enter_text.contains("Unwrapped seal seq: 2"));
        assert!(!enter_text.contains(&leaked_key));

        // JSON output after local restore redacts data_key_b64 and ciphertext_b64 while preserving audit metadata.
        let enter_json = format_private_enter(
            &enter_resp,
            Some(&work_dir_2.to_string_lossy()),
            true,
        )
        .unwrap();
        assert!(!enter_json.contains(&leaked_key));
        assert!(!enter_json.contains(&leaked_ct));
        let enter_json_val: Value = serde_json::from_str(&enter_json).unwrap();
        assert_eq!(
            enter_json_val["unwrapped_seal"]["data_key_b64"],
            "[REDACTED]"
        );
        assert_eq!(
            enter_json_val["unwrapped_seal"]["ciphertext_b64"],
            "[RESTORED_TO_WORK_DIR]"
        );
        assert_eq!(enter_json_val["unwrapped_seal"]["seal_seq"], 2);
        assert_eq!(
            enter_json_val["unwrapped_seal"]["ciphertext_sha256"],
            submitted_seal["ciphertext_sha256"]
        );

        // JSON output without local restore keeps raw wire fields intact.
        let enter_json_raw = format_private_enter(&enter_resp, None, true).unwrap();
        assert!(enter_json_raw.contains(&leaked_key));
    }

    fn registry_json_with_wipeable(workspace_id: &str, wipeable_dir: &str) -> Value {
        json!({
            "generation": 1,
            "model_hash": "1111222233334444",
            "registry_hash": "aaaabbbbccccdddd",
            "registry": {
                "roles": { "priv-role": [] },
                "agents": [{
                    "id": "priv-agent",
                    "workspaces": { (workspace_id): ["priv-role"] },
                    "plane": "private",
                    "external_egress": false
                }],
                "resources": [{
                    "id": "priv-vol",
                    "enabled": true,
                    "match": [format!("fs:{wipeable_dir}/**")],
                    "tags": ["res:priv-vol"],
                    "exclusive_private": true,
                    "private_wipeable": true,
                    "workspace": workspace_id
                }]
            },
            "toml": "",
            "effective_roles": {},
            "effective_resources": []
        })
    }

    #[test]
    fn revert_no_seal_sweep_and_close_commands_work() {
        let client = MockPrivateClient::default();
        let target = admin_target();
        let tmp = TempDir::new().unwrap();
        let work_dir = tmp.path().join("wipe-me");
        fs::create_dir(&work_dir).unwrap();
        let norm_dir = work_dir.to_string_lossy().into_owned();
        fs::write(work_dir.join("ephemeral.bin"), "secret").unwrap();

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/registry",
            200,
            registry_json_with_wipeable("ws1", &norm_dir),
        );
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/workspaces/ws1/private/status",
            200,
            json!({
                "workspace_id": "ws1",
                "governed": true,
                "mode": "residency_latched",
                "residency_latch": true,
                "fence_seq": 8,
                "online_external_instances": 0,
                "suspended_external_instances": 0
            }),
        );

        // 1. revert --no-seal --local-wipe validates registry and wipes without sealing.
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/ws1/private/revert",
            200,
            json!({
                "workspace_id": "ws1",
                "session_id": "s1",
                "mode": "public_active",
                "reverted": true,
                "clean": true,
                "sealed": false,
                "residency_latch": false,
                "fence_seq": 8
            }),
        );
        let rev = private_revert(
            &client,
            &target,
            &PrivateRevertOptions {
                workspace_id: "ws1".into(),
                session_id: "s1".into(),
                work_dir: Some(norm_dir.clone()),
                no_seal: true,
                local_wipe: true,
                max_sealed_bytes: None,
            },
        )
        .unwrap();
        assert!(!rev.sealed && rev.clean);
        assert!(fs::read_dir(&work_dir).unwrap().next().is_none());
        let rev_call = client.calls().last().unwrap().clone();
        assert!(rev_call.used_limits);
        assert!(rev_call.used_bytes_api);
        assert!(rev_call.body.as_ref().unwrap().get("seal").is_none());
        assert_eq!(rev_call.body.as_ref().unwrap()["wipe_attestation"]["clean"], true);

        // 2. default sweep leaves local files intact and sends wipe_attestation=None.
        fs::write(work_dir.join("server-managed.tmp"), "owned-by-server").unwrap();
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/ws1/private/sweep",
            200,
            json!({
                "workspace_id": "ws1",
                "mode": "public_active",
                "reverted": true,
                "clean": true,
                "sealed": false,
                "residency_latch": false,
                "fence_seq": 9
            }),
        );
        let swept_default = private_sweep(
            &client,
            &target,
            &PrivateSweepOptions {
                workspace_id: "ws1".into(),
                work_dir: Some(norm_dir.clone()),
                local_wipe: false,
            },
        )
        .unwrap();
        assert!(swept_default.clean && !swept_default.residency_latch);
        assert!(work_dir.join("server-managed.tmp").exists());
        let sweep_default_call = client.calls().last().unwrap().clone();
        assert!(
            sweep_default_call
                .body
                .as_ref()
                .unwrap()
                .get("wipe_attestation")
                .is_none()
        );

        // 3. sweep --local-wipe validates registry + latched status, then wipes locally and attests.
        let swept = private_sweep(
            &client,
            &target,
            &PrivateSweepOptions {
                workspace_id: "ws1".into(),
                work_dir: Some(norm_dir),
                local_wipe: true,
            },
        )
        .unwrap();
        assert!(swept.clean && !swept.residency_latch);
        assert!(fs::read_dir(&work_dir).unwrap().next().is_none());
        let sweep_call = client.calls().last().unwrap().clone();
        assert_eq!(sweep_call.body.as_ref().unwrap()["wipe_attestation"]["clean"], true);
        assert!(
            format_private_revert(&swept, "Swept", false)
                .unwrap()
                .contains("Swept workspace 'ws1'")
        );

        // 4. close with force_wipe.
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/ws1/private/close",
            200,
            json!({
                "workspace_id": "ws1",
                "session_id": "s1",
                "closed": true,
                "session_key_zeroized": true,
                "mode": "public_active",
                "residency_latch": false
            }),
        );
        let closed = private_close(
            &client,
            &target,
            &PrivateCloseOptions {
                workspace_id: "ws1".into(),
                session_id: "s1".into(),
                force_wipe: true,
            },
        )
        .unwrap();
        assert!(closed.closed && closed.session_key_zeroized);
        assert!(
            format_private_close(&closed, false)
                .unwrap()
                .contains("session_key_zeroized=true")
        );
        let close_call = client.calls().last().unwrap().clone();
        assert_eq!(close_call.body.as_ref().unwrap()["force_wipe"], true);
    }

    #[test]
    fn sweep_revert_preserve_local_files_on_server_reject_and_empty_enter_0700_enforced() {
        let client = MockPrivateClient::default();
        let target = admin_target();
        let tmp = TempDir::new().unwrap();

        // sweep --work-dir <vault_ro> when server returns HTTP 400 leaves local file untouched.
        let vault_ro = tmp.path().join("vault_ro");
        fs::create_dir(&vault_ro).unwrap();
        let precious = vault_ro.join("precious.dat");
        fs::write(&precious, b"read-only vault secret").unwrap();
        let vault_ro_str = vault_ro.to_string_lossy().into_owned();
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/sweep",
            400,
            json!({
                "error": {
                    "code": "BAD_REQUEST",
                    "message": "sweep work_dir does not match bound directory"
                }
            }),
        );
        let sweep_reject_err = private_sweep(
            &client,
            &target,
            &PrivateSweepOptions {
                workspace_id: "fin-strict".into(),
                work_dir: Some(vault_ro_str.clone()),
                local_wipe: false,
            },
        )
        .unwrap_err();
        assert!(sweep_reject_err.to_string().contains("400"));
        assert_eq!(fs::read(&precious).unwrap(), b"read-only vault secret");

        // revert --session-id wrong --work-dir <dir> when /private/seal returns HTTP 409
        // must abort immediately without wiping local files or calling /private/revert.
        let priv_vol = tmp.path().join("priv_vol");
        fs::create_dir(&priv_vol).unwrap();
        let valuable = priv_vol.join("valuable.txt");
        fs::write(&valuable, b"unsealed plaintext").unwrap();
        let priv_vol_str = priv_vol.to_string_lossy().into_owned();
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/status",
            200,
            json!({
                "workspace_id": "fin-strict",
                "governed": true,
                "mode": "private_active",
                "residency_latch": false,
                "fence_seq": 3,
                "active_session_id": "sess-real",
                "online_external_instances": 1,
                "suspended_external_instances": 1,
                "online_private_instances": 0
            }),
        );
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/seal",
            409,
            json!({
                "error": {
                    "code": "CONFLICT",
                    "message": "session_id mismatch"
                }
            }),
        );
        let calls_before_mismatch = client.calls().len();
        let mismatch_err = private_revert(
            &client,
            &target,
            &PrivateRevertOptions {
                workspace_id: "fin-strict".into(),
                session_id: "wrong-session-id".into(),
                work_dir: Some(priv_vol_str.clone()),
                no_seal: false,
                local_wipe: true,
                max_sealed_bytes: None,
            },
        )
        .unwrap_err();
        assert!(mismatch_err.to_string().contains("409"));
        assert_eq!(fs::read(&valuable).unwrap(), b"unsealed plaintext");
        assert!(
            client.calls()[calls_before_mismatch..]
                .iter()
                .all(|c| !c.url.ends_with("/private/revert")),
            "revert endpoint must not be called when /private/seal fails"
        );

        // --local-wipe rejects non-private_wipeable directories (both sweep and revert).
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/registry",
            200,
            json!({
                "generation": 1,
                "model_hash": "1111222233334444",
                "registry_hash": "aaaabbbbccccdddd",
                "registry": {
                    "roles": { "priv-role": [] },
                    "agents": [{
                        "id": "priv-agent",
                        "workspaces": { "fin-strict": ["priv-role"] },
                        "plane": "private",
                        "external_egress": false
                    }],
                    "resources": [
                        {
                            "id": "vault-ro",
                            "enabled": true,
                            "match": [format!("fs:{vault_ro_str}/**")],
                            "tags": ["res:vault"],
                            "exclusive_private": true,
                            "private_wipeable": false,
                            "workspace": "fin-strict"
                        },
                        {
                            "id": "priv-vol",
                            "enabled": true,
                            "match": [format!("fs:{priv_vol_str}/**")],
                            "tags": ["res:priv-vol"],
                            "exclusive_private": true,
                            "private_wipeable": true,
                            "workspace": "fin-strict"
                        }
                    ]
                },
                "toml": "",
                "effective_roles": {},
                "effective_resources": []
            }),
        );
        let ro_wipe_err = private_sweep(
            &client,
            &target,
            &PrivateSweepOptions {
                workspace_id: "fin-strict".into(),
                work_dir: Some(vault_ro_str.clone()),
                local_wipe: true,
            },
        )
        .unwrap_err();
        assert!(matches!(ro_wipe_err, CliError::Validation(_)));
        assert_eq!(fs::read(&precious).unwrap(), b"read-only vault secret");

        let ro_revert_err = private_revert(
            &client,
            &target,
            &PrivateRevertOptions {
                workspace_id: "fin-strict".into(),
                session_id: "sess-real".into(),
                work_dir: Some(vault_ro_str),
                no_seal: true,
                local_wipe: true,
                max_sealed_bytes: None,
            },
        )
        .unwrap_err();
        assert!(matches!(ro_revert_err, CliError::Validation(_)));
        assert_eq!(fs::read(&precious).unwrap(), b"read-only vault secret");

        // sweep --local-wipe refuses PublicActive unlatched workspace even on wipeable dir.
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/status",
            200,
            json!({
                "workspace_id": "fin-strict",
                "governed": true,
                "mode": "public_active",
                "residency_latch": false,
                "fence_seq": 4,
                "online_external_instances": 1,
                "suspended_external_instances": 0
            }),
        );
        let public_sweep_err = private_sweep(
            &client,
            &target,
            &PrivateSweepOptions {
                workspace_id: "fin-strict".into(),
                work_dir: Some(priv_vol_str),
                local_wipe: true,
            },
        )
        .unwrap_err();
        assert!(matches!(public_sweep_err, CliError::Validation(_)));
        assert_eq!(fs::read(&valuable).unwrap(), b"unsealed plaintext");

        // --local-wipe without --work-dir is rejected.
        assert!(
            private_revert(
                &client,
                &target,
                &PrivateRevertOptions {
                    workspace_id: "fin-strict".into(),
                    session_id: "sess-real".into(),
                    work_dir: None,
                    no_seal: true,
                    local_wipe: true,
                    max_sealed_bytes: None,
                },
            )
            .is_err()
        );
        assert!(
            private_sweep(
                &client,
                &target,
                &PrivateSweepOptions {
                    workspace_id: "fin-strict".into(),
                    work_dir: None,
                    local_wipe: true,
                },
            )
            .is_err()
        );

        // First-time enter into an empty dir without unwrapped_seal enforces mode 0700.
        let empty_dir = tmp.path().join("first-enter-empty");
        fs::create_dir(&empty_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&empty_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/workspaces/fin-strict/private/enter",
            200,
            json!({
                "workspace_id": "fin-strict",
                "session_id": "sess-first",
                "mode": "private_active",
                "fence_seq": 5,
                "suspended_external_instances": 0
            }),
        );
        let first_enter = private_enter(
            &client,
            &target,
            &PrivateEnterOptions {
                workspace_id: "fin-strict".into(),
                session_id: Some("sess-first".into()),
                work_dir: Some(empty_dir.to_string_lossy().into_owned()),
                suspend_timeout_ms: None,
                strict: false,
                max_sealed_bytes: None,
            },
        )
        .unwrap();
        assert!(first_enter.unwrapped_seal.is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&empty_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "first-time enter must enforce mode 0700");
        }
    }

    #[test]
    fn revert_aborts_before_wipe_when_seal_fails_and_rejects_invalid_inputs() {
        let client = MockPrivateClient::default();
        let target = admin_target();
        let tmp = TempDir::new().unwrap();
        let work_dir = tmp.path().join("protected");
        fs::create_dir(&work_dir).unwrap();
        let important = work_dir.join("data.bin");
        fs::write(&important, vec![0x42u8; 512]).unwrap();

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/workspaces/ws1/private/status",
            200,
            json!({
                "workspace_id": "ws1",
                "governed": true,
                "mode": "private_active",
                "residency_latch": false,
                "fence_seq": 1,
                "online_external_instances": 0,
                "suspended_external_instances": 0
            }),
        );

        // Quota too small causes seal to fail before wiping; data.bin must survive intact.
        let err = private_revert(
            &client,
            &target,
            &PrivateRevertOptions {
                workspace_id: "ws1".into(),
                session_id: "s1".into(),
                work_dir: Some(work_dir.to_string_lossy().into_owned()),
                no_seal: false,
                local_wipe: true,
                max_sealed_bytes: Some(128),
            },
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Validation(_)));
        assert_eq!(fs::read(&important).unwrap().len(), 512);

        // Bounds checks.
        assert!(
            private_enter(
                &client,
                &target,
                &PrivateEnterOptions {
                    workspace_id: "ws1".into(),
                    session_id: None,
                    work_dir: None,
                    suspend_timeout_ms: Some(99),
                    strict: false,
                    max_sealed_bytes: None,
                },
            )
            .is_err()
        );
        assert!(
            private_enter(
                &client,
                &target,
                &PrivateEnterOptions {
                    workspace_id: "ws1".into(),
                    session_id: None,
                    work_dir: None,
                    suspend_timeout_ms: Some(60_001),
                    strict: false,
                    max_sealed_bytes: None,
                },
            )
            .is_err()
        );
        assert!(
            private_seal(
                &client,
                &target,
                &PrivateSealOptions {
                    workspace_id: "ws1".into(),
                    session_id: "s1".into(),
                    work_dir: work_dir.to_string_lossy().into_owned(),
                    seal_seq: Some(0),
                    max_sealed_bytes: None,
                },
            )
            .is_err()
        );
        assert!(private_status(&client, &target, "  ").is_err());

        // Symlinked work_dir is rejected.
        #[cfg(unix)]
        {
            let sym_dir = tmp.path().join("sym-vol");
            std::os::unix::fs::symlink(&work_dir, &sym_dir).unwrap();
            assert!(
                private_sweep(
                    &client,
                    &target,
                    &PrivateSweepOptions {
                        workspace_id: "ws1".into(),
                        work_dir: Some(sym_dir.to_string_lossy().into_owned()),
                        local_wipe: false,
                    },
                )
                .is_err()
            );
            assert!(
                private_seal(
                    &client,
                    &target,
                    &PrivateSealOptions {
                        workspace_id: "ws1".into(),
                        session_id: "s1".into(),
                        work_dir: sym_dir.to_string_lossy().into_owned(),
                        seal_seq: Some(1),
                        max_sealed_bytes: None,
                    },
                )
                .is_err()
            );
            assert!(important.exists());
        }
    }
}
