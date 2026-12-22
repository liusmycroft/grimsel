use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::credentials::{
    ENV_DBOX_ADMIN_TOKEN, ENV_GRIMSEL_ADMIN_KEY, ENV_GRIMSEL_ADMIN_TOKEN, load_admin_key,
};
use crate::embedded::{
    EMBEDDED_RUNTIME_TAR_GZ, extract_tar_gz_bytes, materialize_embedded_paseo_plugin,
};
use crate::error::{CliError, Result};
use crate::http_client::{HttpClient, check_health_once};
use crate::manifest::{ReleaseManifest, current_runtime_platform_key, verify_sha256};
use crate::openhands::{
    DetachOptions, DetachReport, EnsureGrimselConfig, HealthWaitConfig, ensure_grimsel_running,
};
use crate::paths::{HomeLayout, ensure_dir, now_unix_secs, write_atomic};
use crate::state::{GrimselState, OwnershipState, PaseoState};
use crate::sys::{CommandRunner, check_paseo_cli, docker_compose_down, run_checked};

pub const PASEO_PLUGIN_ID: &str = "grimsel";
pub const RUNTIME_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const PAIRING_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone)]
pub struct PaseoInstallOptions {
    pub grimsel_url: Option<String>,
    pub admin_key: Option<String>,
    pub grimsel_port: u16,
    pub gateway_port: u16,
    pub analyzer_port: u16,
    pub runtime_bundle: Option<PathBuf>,
    pub plugin_source: Option<PathBuf>,
    pub manifest: Option<PathBuf>,
    pub local: bool,
    pub dry_run: bool,
    pub health_wait: HealthWaitConfig,
}

impl Default for PaseoInstallOptions {
    fn default() -> Self {
        Self {
            grimsel_url: None,
            admin_key: None,
            grimsel_port: 8080,
            gateway_port: 8000,
            analyzer_port: 8081,
            runtime_bundle: None,
            plugin_source: None,
            manifest: None,
            local: false,
            dry_run: false,
            health_wait: HealthWaitConfig::default(),
        }
    }
}

/// Auto-pairing file written to `~/.grimsel/paseo-pairing.json` with mode `0600`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaseoPairingFile {
    pub schema_version: u32,
    #[serde(rename = "dboxUrl")]
    pub dbox_url: String,
    #[serde(rename = "webConsoleUrl")]
    pub web_console_url: String,
    #[serde(rename = "adminKey", default, skip_serializing_if = "Option::is_none")]
    pub admin_key: Option<String>,
    #[serde(rename = "adminToken")]
    pub admin_token: String,
    #[serde(rename = "runtimeManifestPath")]
    pub runtime_manifest_path: String,
    #[serde(rename = "wrapperPath")]
    pub wrapper_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRuntimeBundle {
    pub version: String,
    pub bundle_dir: PathBuf,
    pub manifest_path: PathBuf,
    pub wrapper_path: PathBuf,
    pub wrapper_rel: String,
}

#[derive(Debug, Clone)]
pub struct PaseoInstallReport {
    pub paseo_version: String,
    pub dbox_url: String,
    pub web_console_url: String,
    pub runtime_version: String,
    pub runtime_dir: PathBuf,
    pub pairing_file: PathBuf,
    pub plugin_installed: bool,
    pub dry_run: bool,
}

/// Validates a staged/installed Grimsel Box Runtime bundle directory.
/// Strictly requires `runtime-manifest.json` with `schema_version == 1`, a valid non-escaping
/// wrapper script path, regular non-symlink binaries, and optional SHA-256 verification.
pub fn validate_runtime_bundle(bundle_dir: &Path) -> Result<ValidatedRuntimeBundle> {
    let manifest_path = bundle_dir.join("runtime-manifest.json");
    if !manifest_path.is_file() {
        return Err(CliError::Validation(format!(
            "runtime bundle missing runtime-manifest.json at {}",
            manifest_path.display()
        )));
    }

    let raw = fs::read_to_string(&manifest_path)?;
    let parsed: Value = serde_json::from_str(&raw).map_err(|err| {
        CliError::Validation(format!(
            "invalid JSON in {}: {err}",
            manifest_path.display()
        ))
    })?;

    let schema_version = parsed
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            CliError::Validation("runtime-manifest.json missing integer `schema_version`".into())
        })?;
    if schema_version != u64::from(RUNTIME_MANIFEST_SCHEMA_VERSION) {
        return Err(CliError::Validation(format!(
            "unsupported runtime-manifest.json schema_version {schema_version} (expected {RUNTIME_MANIFEST_SCHEMA_VERSION})"
        )));
    }

    let version = parsed
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            CliError::Validation("runtime-manifest.json missing non-empty `version`".into())
        })?
        .to_string();

    validate_safe_version_component(&version)?;

    let wrapper_rel = parsed
        .get("paseo_wrapper")
        .and_then(Value::as_str)
        .or_else(|| parsed.get("wrapper").and_then(Value::as_str))
        .or_else(|| parsed.get("wrapper_path").and_then(Value::as_str))
        .or_else(|| parsed.pointer("/paths/wrapper").and_then(Value::as_str))
        .unwrap_or("launchers/run-paseo-in-grimsel-box.sh")
        .trim()
        .to_string();

    let wrapper_path = resolve_bundle_rel_path(bundle_dir, &wrapper_rel)?;
    verify_regular_non_symlink(&wrapper_path, "wrapper script")?;

    // Validate `strands_box_bin` if declared in runtime-manifest.json (emitted by package_runtime.sh).
    if let Some(sb_rel) = parsed
        .get("strands_box_bin")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let sb_path = resolve_bundle_rel_path(bundle_dir, sb_rel)?;
        verify_regular_non_symlink(&sb_path, "strands_box_bin")?;
    }

    // Validate `config_dir` if declared in runtime-manifest.json.
    if let Some(cfg_rel) = parsed
        .get("config_dir")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let cfg_path = resolve_bundle_rel_path(bundle_dir, cfg_rel)?;
        if !cfg_path.is_dir() {
            return Err(CliError::Validation(format!(
                "runtime bundle config_dir missing or not a directory: {}",
                cfg_path.display()
            )));
        }
    }

    // Validate listed binaries (supports array of strings, array of objects with path/sha256,
    // or map of name -> path/object).
    if let Some(bins) = parsed.get("binaries") {
        validate_manifest_file_entries(bundle_dir, bins, true)?;
    } else if parsed.get("strands_box_bin").is_none() {
        // Check default strands-box binary if present.
        let default_bin = bundle_dir.join("bin").join("strands-box");
        if default_bin.exists() || default_bin.symlink_metadata().is_ok() {
            verify_regular_non_symlink(&default_bin, "bin/strands-box")?;
        }
    }

    // Validate optional `checksums` or `files` map (`rel_path -> sha256`).
    if let Some(checksums) = parsed
        .get("checksums")
        .or_else(|| parsed.get("sha256"))
        .and_then(Value::as_object)
    {
        for (rel, hex_val) in checksums {
            if let Some(expected) = hex_val.as_str() {
                let target = resolve_bundle_rel_path(bundle_dir, rel)?;
                verify_regular_non_symlink(&target, rel)?;
                let bytes = fs::read(&target)?;
                verify_sha256(&bytes, expected)?;
            }
        }
    }

    if let Some(files) = parsed.get("files") {
        validate_manifest_file_entries(bundle_dir, files, false)?;
    }

    Ok(ValidatedRuntimeBundle {
        version,
        bundle_dir: bundle_dir.to_path_buf(),
        manifest_path,
        wrapper_path,
        wrapper_rel,
    })
}

fn validate_manifest_file_entries(
    bundle_dir: &Path,
    node: &Value,
    require_non_symlink: bool,
) -> Result<()> {
    match node {
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::String(rel) => {
                        let p = resolve_bundle_rel_path(bundle_dir, rel)?;
                        if require_non_symlink {
                            verify_regular_non_symlink(&p, rel)?;
                        } else if !p.exists() {
                            return Err(CliError::Validation(format!(
                                "runtime bundle file missing: {rel}"
                            )));
                        }
                    }
                    Value::Object(map) => {
                        if let Some(rel) = map.get("path").and_then(Value::as_str) {
                            let p = resolve_bundle_rel_path(bundle_dir, rel)?;
                            verify_regular_non_symlink(&p, rel)?;
                            if let Some(expected) = map
                                .get("sha256")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                            {
                                let bytes = fs::read(&p)?;
                                verify_sha256(&bytes, expected)?;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Value::Object(map) => {
            for (key, val) in map {
                match val {
                    Value::String(val_str) => {
                        // Could be `{ "strands-box": "bin/strands-box" }` or `{ "bin/strands-box": "<64-hex>" }`
                        if val_str.len() == 64 && val_str.bytes().all(|b| b.is_ascii_hexdigit()) {
                            let p = resolve_bundle_rel_path(bundle_dir, key)?;
                            verify_regular_non_symlink(&p, key)?;
                            let bytes = fs::read(&p)?;
                            verify_sha256(&bytes, val_str)?;
                        } else {
                            let p = resolve_bundle_rel_path(bundle_dir, val_str)?;
                            verify_regular_non_symlink(&p, val_str)?;
                        }
                    }
                    Value::Object(inner) => {
                        if let Some(rel) = inner.get("path").and_then(Value::as_str) {
                            let p = resolve_bundle_rel_path(bundle_dir, rel)?;
                            verify_regular_non_symlink(&p, rel)?;
                            if let Some(expected) = inner
                                .get("sha256")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                            {
                                let bytes = fs::read(&p)?;
                                verify_sha256(&bytes, expected)?;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn resolve_bundle_rel_path(bundle_dir: &Path, rel: &str) -> Result<PathBuf> {
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(CliError::Validation(format!(
            "runtime manifest path `{rel}` must be relative to bundle root"
        )));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(CliError::Validation(format!(
                "runtime manifest path `{rel}` contains forbidden traversal component"
            )));
        }
    }
    Ok(bundle_dir.join(p))
}

fn verify_regular_non_symlink(path: &Path, label: &str) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|_| {
        CliError::Validation(format!(
            "runtime bundle missing required {label} at {}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(CliError::Validation(format!(
            "runtime bundle {label} must be a regular file, not a symlink: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(CliError::Validation(format!(
            "runtime bundle {label} is not a regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

fn validate_safe_version_component(version: &str) -> Result<()> {
    if version.is_empty()
        || version.contains('/')
        || version.contains('\\')
        || version.contains("..")
        || version.starts_with('.')
    {
        return Err(CliError::Validation(format!(
            "invalid runtime bundle version `{version}`"
        )));
    }
    Ok(())
}

/// Installs a Grimsel Box Runtime bundle into `~/.grimsel/runtimes/<ver>/`
/// and atomically updates `~/.grimsel/runtimes/current`.
pub fn install_runtime_bundle(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    manifest: &ReleaseManifest,
    bundle_override: Option<&Path>,
) -> Result<ValidatedRuntimeBundle> {
    layout.ensure_root()?;
    let runtimes_dir = layout.runtimes_dir();
    ensure_dir(&runtimes_dir, Some(0o755))?;

    let staging_dir = runtimes_dir.join(format!(
        ".staging-{}-{}",
        std::process::id(),
        now_unix_secs()
    ));
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    ensure_dir(&staging_dir, Some(0o755))?;

    let stage_result: Result<PathBuf> = (|| match bundle_override {
        Some(src) if src.is_dir() => {
            copy_dir_recursive(src, &staging_dir)?;
            Ok(staging_dir.clone())
        }
        Some(src) if src.is_file() => {
            extract_tarball(runner, src, &staging_dir)?;
            Ok(find_bundle_root(&staging_dir))
        }
        Some(src) => Err(CliError::NotFound(format!(
            "runtime bundle path does not exist: {}",
            src.display()
        ))),
        None => {
            if let Some(embedded_bytes) = EMBEDDED_RUNTIME_TAR_GZ {
                let unpack_dir = staging_dir.join("unpacked");
                ensure_dir(&unpack_dir, Some(0o755))?;
                extract_tar_gz_bytes(embedded_bytes, &unpack_dir)?;
                Ok(find_bundle_root(&unpack_dir))
            } else {
                let platform = current_runtime_platform_key()?;
                let artifact = manifest.runtime_for_platform(&platform)?;
                let bytes = client.download_bytes(&artifact.url)?;
                if !artifact.sha256.trim().is_empty() {
                    verify_sha256(&bytes, &artifact.sha256)?;
                }
                let archive_path = staging_dir.join("runtime-bundle.tar.gz");
                fs::write(&archive_path, &bytes)?;
                let unpack_dir = staging_dir.join("unpacked");
                ensure_dir(&unpack_dir, Some(0o755))?;
                extract_tar_gz_bytes(&bytes, &unpack_dir)?;
                Ok(find_bundle_root(&unpack_dir))
            }
        }
    })();

    let staged_root = match stage_result {
        Ok(root) => root,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    let validated = match validate_runtime_bundle(&staged_root) {
        Ok(v) => v,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    let final_dir = layout.runtime_version_dir(&validated.version);
    if final_dir.exists() {
        let backup_old = runtimes_dir.join(format!(
            ".old-{}-{}-{}",
            validated.version,
            std::process::id(),
            now_unix_secs()
        ));
        fs::rename(&final_dir, &backup_old)?;
        if let Err(err) = move_staged_dir(&staged_root, &final_dir) {
            let _ = fs::rename(&backup_old, &final_dir);
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
        let _ = fs::remove_dir_all(&backup_old);
    } else if let Err(err) = move_staged_dir(&staged_root, &final_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let _ = fs::remove_dir_all(&staging_dir);

    // Ensure wrapper script has executable bits on Unix.
    let final_wrapper = final_dir.join(&validated.wrapper_rel);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&final_wrapper) {
            let mode = meta.permissions().mode();
            if mode & 0o111 == 0 {
                let _ =
                    fs::set_permissions(&final_wrapper, fs::Permissions::from_mode(mode | 0o755));
            }
        }
    }

    // Atomically switch `<home>/runtimes/current` -> `<version>`.
    atomic_update_current_symlink(&runtimes_dir, &validated.version)?;

    let canon_dir = fs::canonicalize(&final_dir).unwrap_or(final_dir);
    let canon_manifest = canon_dir.join("runtime-manifest.json");
    let canon_wrapper = canon_dir.join(&validated.wrapper_rel);

    Ok(ValidatedRuntimeBundle {
        version: validated.version,
        bundle_dir: canon_dir,
        manifest_path: canon_manifest,
        wrapper_path: canon_wrapper,
        wrapper_rel: validated.wrapper_rel,
    })
}

pub fn atomic_update_current_symlink(runtimes_dir: &Path, version_target: &str) -> Result<()> {
    validate_safe_version_component(version_target)?;
    let link_path = runtimes_dir.join("current");
    let tmp_link = runtimes_dir.join(format!(
        ".current.tmp.{}.{}",
        std::process::id(),
        now_unix_secs()
    ));
    let _ = fs::remove_file(&tmp_link);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(version_target, &tmp_link)?;
        fs::rename(&tmp_link, &link_path)?;
    }
    #[cfg(not(unix))]
    {
        write_atomic(&link_path, version_target.as_bytes(), Some(0o644))?;
    }
    Ok(())
}

fn extract_tarball(runner: &dyn CommandRunner, archive: &Path, dest: &Path) -> Result<()> {
    let arch_s = archive.to_string_lossy().into_owned();
    let dest_s = dest.to_string_lossy().into_owned();
    run_checked(runner, "tar", &["-xzf", &arch_s, "-C", &dest_s], &[], None)?;
    Ok(())
}

fn find_bundle_root(extract_dir: &Path) -> PathBuf {
    if extract_dir.join("runtime-manifest.json").is_file() {
        return extract_dir.to_path_buf();
    }
    if let Ok(entries) = fs::read_dir(extract_dir) {
        let subdirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_dir())
            .collect();
        if subdirs.len() == 1 && subdirs[0].join("runtime-manifest.json").is_file() {
            return subdirs[0].clone();
        }
    }
    extract_dir.to_path_buf()
}

fn move_staged_dir(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            copy_dir_recursive(src, dst)?;
            Ok(())
        }
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            return Err(CliError::Validation(format!(
                "refusing to copy symlink in runtime bundle: {}",
                src_path.display()
            )));
        }
        if meta.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path)?;
            #[cfg(unix)]
            {
                fs::set_permissions(&dst_path, meta.permissions())?;
            }
        }
    }
    Ok(())
}

/// Writes `~/.grimsel/paseo-pairing.json` atomically with `0600` permissions.
pub fn write_paseo_pairing(layout: &HomeLayout, pairing: &PaseoPairingFile) -> Result<PathBuf> {
    layout.ensure_root()?;
    write_paseo_pairing_at(&layout.paseo_pairing_path(), pairing)
}

/// Writes a Paseo pairing file atomically to `path` with `0600` permissions.
pub fn write_paseo_pairing_at(path: &Path, pairing: &PaseoPairingFile) -> Result<PathBuf> {
    let data = serde_json::to_vec_pretty(pairing)?;
    write_atomic(path, &data, Some(0o600))?;
    Ok(path.to_path_buf())
}

/// Loads an existing Paseo pairing file from `path`, returning `Ok(None)` if absent.
pub fn load_paseo_pairing(path: &Path) -> Result<Option<PaseoPairingFile>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)?;
    let pairing: PaseoPairingFile = serde_json::from_str(&raw).map_err(|err| {
        CliError::Validation(format!(
            "failed to parse Paseo pairing file {}: {err}",
            path.display()
        ))
    })?;
    Ok(Some(pairing))
}

fn resolve_external_admin_key(cli_admin_key: Option<&str>, layout: &HomeLayout) -> Option<String> {
    let clean = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    clean(cli_admin_key)
        .or_else(|| clean(std::env::var(ENV_GRIMSEL_ADMIN_KEY).ok().as_deref()))
        .or_else(|| clean(std::env::var(ENV_GRIMSEL_ADMIN_TOKEN).ok().as_deref()))
        .or_else(|| clean(std::env::var(ENV_DBOX_ADMIN_TOKEN).ok().as_deref()))
        .or_else(|| load_admin_key(layout))
}

/// Turnkey `grimsel paseo` installer.
/// Installs & reloads the Paseo plugin as Optional — NEVER invokes `paseo plugin require`.
pub fn run_paseo_install(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    opts: &PaseoInstallOptions,
) -> Result<PaseoInstallReport> {
    let manifest = ReleaseManifest::load(opts.manifest.as_deref())?;
    let (paseo_version, _semver) = check_paseo_cli(runner)?;

    let mut state = OwnershipState::load(layout)?;
    let (grimsel_state, external_admin_key) = if let Some(ref custom_grimsel_url) = opts.grimsel_url
    {
        let dbox_url = custom_grimsel_url.trim().trim_end_matches('/').to_string();
        let web_console_url = format!("http://127.0.0.1:{}", opts.gateway_port);
        if !opts.dry_run && !check_health_once(client, &format!("{dbox_url}/v1/health")) {
            return Err(CliError::Preflight(format!(
                "specified Grimsel URL {dbox_url}/v1/health is not healthy"
            )));
        }
        // Never fabricate a random admin key for an external Grimsel server; resolve from
        // CLI `--admin-key`, env vars, or an already-existing local credentials file.
        let resolved_key = resolve_external_admin_key(opts.admin_key.as_deref(), layout);
        if !opts.dry_run {
            let Some(ref key) = resolved_key else {
                return Err(CliError::Preflight(format!(
                    "managed pairing against external Grimsel server {dbox_url} requires a valid Admin Key; pass --admin-key <KEY> or set {ENV_GRIMSEL_ADMIN_KEY} (refusing to write a keyless pairing file)"
                )));
            };
            match client.get(&format!("{dbox_url}/v1/keys"), Some(key.as_str())) {
                Ok(resp) if resp.is_success() => {}
                Ok(resp) if matches!(resp.status, 401 | 403) => {
                    return Err(CliError::Preflight(format!(
                        "external Grimsel server at {dbox_url} rejected the supplied Admin Key (HTTP {}); pass a valid --admin-key <KEY> or set {ENV_GRIMSEL_ADMIN_KEY}",
                        resp.status
                    )));
                }
                Ok(resp) => {
                    return Err(CliError::Preflight(format!(
                        "managed pairing preflight against {dbox_url}/v1/keys failed with HTTP {}; refusing to save an unverified pairing file",
                        resp.status
                    )));
                }
                Err(err) => {
                    return Err(CliError::Preflight(format!(
                        "managed pairing preflight against {dbox_url}/v1/keys failed ({err}); refusing to save an unverified pairing file"
                    )));
                }
            }
        }
        let ts = GrimselState {
            managed_by_stack: "external".to_string(),
            compose_file: None,
            project_name: None,
            dbox_url,
            gateway_url: web_console_url,
            analyzer_url: format!("http://127.0.0.1:{}", opts.analyzer_port),
            grimsel_port: opts.grimsel_port,
            gateway_port: opts.gateway_port,
            analyzer_port: opts.analyzer_port,
            local_images: opts.local,
        };
        if state.grimsel.is_none() {
            state.grimsel = Some(ts.clone());
        }
        (ts, resolved_key)
    } else {
        let (ts, creds) = ensure_grimsel_running(
            layout,
            runner,
            client,
            &manifest,
            &mut state,
            &EnsureGrimselConfig {
                grimsel_port: opts.grimsel_port,
                gateway_port: opts.gateway_port,
                analyzer_port: opts.analyzer_port,
                local_images: opts.local,
                dry_run: opts.dry_run,
                health_wait: &opts.health_wait,
            },
        )?;
        (ts, Some(creds.admin_key().to_string()))
    };

    if opts.dry_run {
        return Ok(PaseoInstallReport {
            paseo_version,
            dbox_url: grimsel_state.dbox_url,
            web_console_url: grimsel_state.gateway_url,
            runtime_version: manifest.version.clone(),
            runtime_dir: layout.runtime_version_dir(&manifest.version),
            pairing_file: layout.paseo_pairing_path(),
            plugin_installed: false,
            dry_run: true,
        });
    }

    let runtime = install_runtime_bundle(
        layout,
        runner,
        client,
        &manifest,
        opts.runtime_bundle.as_deref(),
    )?;

    let pairing = PaseoPairingFile {
        schema_version: PAIRING_SCHEMA_VERSION,
        dbox_url: grimsel_state.dbox_url.clone(),
        web_console_url: grimsel_state.gateway_url.clone(),
        admin_key: external_admin_key.clone(),
        admin_token: external_admin_key.unwrap_or_default(),
        runtime_manifest_path: runtime.manifest_path.to_string_lossy().into_owned(),
        wrapper_path: runtime.wrapper_path.to_string_lossy().into_owned(),
    };
    let pairing_file = write_paseo_pairing(layout, &pairing)?;

    // Resolve Paseo plugin source (local override or manifest download).
    let plugin_target = resolve_paseo_plugin_source(
        layout,
        runner,
        client,
        &manifest,
        opts.plugin_source.as_deref(),
    )?;

    // Install & reload Paseo plugin. NEVER invoke `paseo plugin require`!
    run_checked(
        runner,
        "paseo",
        &["plugin", "install", &plugin_target],
        &[],
        None,
    )?;
    let reload_out = runner.run("paseo", &["plugin", "reload"], &[], None)?;
    if !reload_out.success() {
        // Fallback for Paseo versions expecting explicit plugin id on reload.
        let _ = runner.run("paseo", &["plugin", "reload", PASEO_PLUGIN_ID], &[], None);
    }

    state.installed_version = manifest.version.clone();
    state.paseo = Some(PaseoState {
        plugin_id: PASEO_PLUGIN_ID.to_string(),
        pairing_file: pairing_file.clone(),
        runtime_version: runtime.version.clone(),
        runtime_dir: runtime.bundle_dir.clone(),
        runtime_manifest_path: runtime.manifest_path.clone(),
        wrapper_path: runtime.wrapper_path.clone(),
        plugin_source: Some(plugin_target),
        paseo_version: Some(paseo_version.clone()),
        installed_at: now_unix_secs(),
    });
    state.save(layout)?;

    Ok(PaseoInstallReport {
        paseo_version,
        dbox_url: grimsel_state.dbox_url,
        web_console_url: grimsel_state.gateway_url,
        runtime_version: runtime.version,
        runtime_dir: runtime.bundle_dir,
        pairing_file,
        plugin_installed: true,
        dry_run: false,
    })
}

fn resolve_paseo_plugin_source(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    manifest: &ReleaseManifest,
    plugin_override: Option<&Path>,
) -> Result<String> {
    if let Some(src) = plugin_override {
        if !src.exists() {
            return Err(CliError::NotFound(format!(
                "Paseo plugin source does not exist: {}",
                src.display()
            )));
        }
        let canon = fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
        return Ok(canon.to_string_lossy().into_owned());
    }

    if let Some(local_plugin_dir) = materialize_embedded_paseo_plugin(layout)? {
        return Ok(local_plugin_dir.to_string_lossy().into_owned());
    }

    let art = &manifest.plugins.paseo_plugin;
    let bytes = client.download_bytes(&art.url)?;
    if !art.sha256.trim().is_empty() {
        verify_sha256(&bytes, &art.sha256)?;
    }

    let plugin_root = layout.plugins_dir().join("paseo");
    let stage = layout
        .plugins_dir()
        .join(format!(".paseo-stage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage);
    ensure_dir(&stage, Some(0o755))?;
    let archive = stage.join("grimsel-paseo-plugin.tar.gz");
    fs::write(&archive, &bytes)?;
    let unpack = stage.join("unpacked");
    ensure_dir(&unpack, Some(0o755))?;
    extract_tarball(runner, &archive, &unpack)?;

    if plugin_root.exists() {
        let _ = fs::remove_dir_all(&plugin_root);
    }
    ensure_dir(layout.plugins_dir().as_path(), Some(0o755))?;
    let extracted_root = if unpack.join("paseo-plugin.json").is_file() {
        unpack
    } else {
        fs::read_dir(&unpack)?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .find(|p| p.is_dir() && p.join("paseo-plugin.json").is_file())
            .unwrap_or(unpack)
    };
    move_staged_dir(&extracted_root, &plugin_root)?;
    let _ = fs::remove_dir_all(&stage);

    let canon = fs::canonicalize(&plugin_root).unwrap_or(plugin_root);
    Ok(canon.to_string_lossy().into_owned())
}

/// Lossless ownership-tracked detach for Paseo.
/// Removes ONLY Grimsel plugin, pairing file, and Grimsel-owned runtime bundle.
/// Keeps shared Grimsel running while OpenHands is still attached or unless `--remove-grimsel` is passed.
pub fn run_paseo_detach(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    opts: &DetachOptions,
) -> Result<DetachReport> {
    let mut state = OwnershipState::load(layout)?;
    let Some(paseo) = state.paseo.clone() else {
        return Ok(DetachReport {
            host: "paseo".to_string(),
            detached: false,
            grimsel_removed: false,
            grimsel_preserved_reason: state
                .grimsel
                .as_ref()
                .map(|_| "Paseo was not attached".to_string()),
            actions: vec!["No Grimsel Paseo integration recorded in state.json.".into()],
        });
    };

    let other_host_attached = state.openhands.is_some();
    let should_remove_grimsel = !other_host_attached && opts.remove_grimsel;
    let grimsel_preserved_reason = if state.grimsel.is_none() {
        None
    } else if other_host_attached {
        Some("OpenHands integration is still attached and shares Grimsel".to_string())
    } else if !opts.remove_grimsel {
        Some(
            "shared Grimsel preserved by default (pass `--remove-grimsel` to stop Grimsel)"
                .to_string(),
        )
    } else {
        None
    };

    let mut actions = Vec::new();
    let env_file = layout.credentials_path();

    // Remove Paseo plugin (best-effort; tolerates already removed).
    if !opts.dry_run {
        let rm_out = runner.run("paseo", &["plugin", "remove", &paseo.plugin_id], &[], None);
        if !matches!(rm_out, Ok(ref o) if o.success()) {
            let _ = runner.run(
                "paseo",
                &["plugin", "uninstall", &paseo.plugin_id],
                &[],
                None,
            );
        }
        let _ = runner.run("paseo", &["plugin", "reload"], &[], None);
    }
    actions.push(format!("Removed Paseo plugin `{}`.", paseo.plugin_id));

    if paseo.pairing_file.exists() {
        if !opts.dry_run {
            let _ = fs::remove_file(&paseo.pairing_file);
        }
        actions.push(format!(
            "Removed Paseo auto-pairing file {}.",
            paseo.pairing_file.display()
        ));
    }

    let current_link = layout.runtime_current_link();
    if current_link.symlink_metadata().is_ok() {
        if !opts.dry_run {
            let _ = fs::remove_file(&current_link);
        }
        actions.push(format!(
            "Removed runtime `current` symlink at {}.",
            current_link.display()
        ));
    }

    if paseo.runtime_dir.exists() {
        if !opts.dry_run {
            let _ = fs::remove_dir_all(&paseo.runtime_dir);
        }
        actions.push(format!(
            "Removed Grimsel Box runtime directory {}.",
            paseo.runtime_dir.display()
        ));
    }

    let mut grimsel_removed = false;
    if should_remove_grimsel {
        if let Some(ref grimsel) = state.grimsel
            && (grimsel.managed_by_stack == "grimsel" || grimsel.managed_by_stack == "openhands")
            && let (Some(cf), Some(proj)) = (&grimsel.compose_file, &grimsel.project_name)
        {
            if !opts.dry_run {
                docker_compose_down(runner, proj, cf, &env_file)?;
            }
            actions.push(format!("Removed shared Grimsel stack `{proj}`."));
            grimsel_removed = true;
        }
        if !opts.dry_run {
            state.grimsel = None;
        }
    }

    if !opts.dry_run {
        state.paseo = None;
        state.save(layout)?;
    }

    Ok(DetachReport {
        host: "paseo".to_string(),
        detached: true,
        grimsel_removed,
        grimsel_preserved_reason,
        actions,
    })
}

pub fn print_paseo_install_summary(report: &PaseoInstallReport) {
    if report.dry_run {
        println!("[dry-run] Paseo integration preview:");
        println!("  Paseo CLI:        v{}", report.paseo_version);
        println!(
            "  Grimsel:          {} (Console {})",
            report.dbox_url, report.web_console_url
        );
        println!("  Runtime target:   {}", report.runtime_dir.display());
        println!("  Pairing path:     {}", report.pairing_file.display());
        return;
    }

    println!(
        "✓ Grimsel            {} (PDP {})",
        report.web_console_url, report.dbox_url
    );
    println!(
        "✓ Grimsel Runtime    v{} ({})",
        report.runtime_version,
        report.runtime_dir.display()
    );
    println!(
        "✓ Paseo Pairing      {} (mode 0600)",
        report.pairing_file.display()
    );
    println!(
        "✓ Paseo Plugin       {PASEO_PLUGIN_ID} (optional, reloaded on Paseo v{})",
        report.paseo_version
    );
    println!(
        "\nSelect `grimsel-claude`, `grimsel-codex`, or `grimsel-opencode` in Paseo's Provider picker to launch sandboxed agents."
    );
}

#[allow(dead_code)]
pub fn summarize_runtime_files(dir: &Path) -> BTreeMap<String, bool> {
    let mut map = BTreeMap::new();
    map.insert(
        "runtime-manifest.json".to_string(),
        dir.join("runtime-manifest.json").is_file(),
    );
    map
}
