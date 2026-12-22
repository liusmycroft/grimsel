use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::compose::{
    DEFAULT_GRIMSEL_PROJECT, DEFAULT_OPENHANDS_BACKEND_PROJECT, DEFAULT_OPENHANDS_PARALLEL_PROJECT,
    DEFAULT_OPENHANDS_PROJECT, GrimselStackParams, OpenHandsStackParams, render_grimsel_compose,
    render_openhands_compose,
};
use crate::credentials::{Credentials, ensure_credentials};
use crate::embedded::{MaterializedOpenHandsExtension, materialize_embedded_openhands_extension};
use crate::error::{CliError, Result};
use crate::http_client::{HttpClient, check_health_once, wait_for_health};
use crate::k8s::{AdmissionCheckReport, generate_k8s_manifests, verify_k8s_admission};
use crate::manifest::ReleaseManifest;
use crate::paths::{HomeLayout, ensure_dir, now_unix_secs, write_atomic};
use crate::state::{
    BackupKind, BackupSnapshot, GrimselState, InPlaceContainerBackup, OpenHandsAttachMode,
    OpenHandsState, OwnershipState, make_backup_id, save_backup_snapshot, write_backup_at,
};
use crate::sys::{
    CommandRunner, check_docker_compose_v2, check_docker_engine, check_isolation_readiness,
    check_port_available, docker_compose_down, docker_compose_stop_and_rm_services,
    docker_compose_up, find_free_port, open_browser, run_checked,
};

pub const GRIMSEL_SANDBOX_SPEC_ID: &str = "grimsel-box-openhands";
pub const GRIMSEL_EXTENSION_ID: &str = "grimsel";
pub const GRIMSEL_BACKEND_ID: &str = "grimsel-openhands-backend";

#[derive(Debug, Clone)]
pub struct HealthWaitConfig {
    pub timeout: Duration,
    pub poll_interval: Duration,
}

impl Default for HealthWaitConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(90),
            poll_interval: Duration::from_secs(1),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OpenHandsInstallOptions {
    pub port: u16,
    pub grimsel_port: u16,
    pub gateway_port: u16,
    pub analyzer_port: u16,
    pub manifest: Option<PathBuf>,
    pub local: bool,
    pub no_open: bool,
    pub dry_run: bool,
    pub health_wait: HealthWaitConfig,
}

impl Default for OpenHandsInstallOptions {
    fn default() -> Self {
        Self {
            port: 3000,
            grimsel_port: 8080,
            gateway_port: 8000,
            analyzer_port: 8081,
            manifest: None,
            local: false,
            no_open: false,
            dry_run: false,
            health_wait: HealthWaitConfig::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OpenHandsAttachOptions {
    pub url: Option<String>,
    pub sandbox_grimsel_url: Option<String>,
    pub in_place: bool,
    pub kubernetes: bool,
    pub namespace: String,
    pub grimsel_port: u16,
    pub gateway_port: u16,
    pub analyzer_port: u16,
    pub manifest: Option<PathBuf>,
    pub local: bool,
    pub dry_run: bool,
    pub health_wait: HealthWaitConfig,
}

impl Default for OpenHandsAttachOptions {
    fn default() -> Self {
        Self {
            url: None,
            sandbox_grimsel_url: None,
            in_place: false,
            kubernetes: false,
            namespace: "grimsel".to_string(),
            grimsel_port: 8080,
            gateway_port: 8000,
            analyzer_port: 8081,
            manifest: None,
            local: false,
            dry_run: false,
            health_wait: HealthWaitConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DetachOptions {
    pub remove_grimsel: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpenHandsCapabilityLevel {
    /// Profile Sandbox Spec API supported: register spec, profiles, and extension incrementally.
    LevelA,
    /// Multi-Backend Agent Canvas supported: deploy dedicated Grimsel backend + pair.
    LevelB,
    /// Legacy single Docker App with global env: parallel deployment by default, or `--in-place`.
    LevelC,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityProbeResult {
    pub level: OpenHandsCapabilityLevel,
    pub profiles_endpoint: Option<String>,
    pub sandbox_specs_endpoint: Option<String>,
    pub extensions_endpoint: Option<String>,
    pub backends_endpoint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OpenHandsRegistrationSummary {
    pub sandbox_spec_registered: bool,
    pub registered_profiles: Vec<String>,
    pub extension_installed: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct OpenHandsInstallReport {
    pub openhands_url: String,
    pub gateway_url: String,
    pub dbox_url: String,
    pub analyzer_url: String,
    pub compose_file: PathBuf,
    pub box_image: String,
    pub registration: OpenHandsRegistrationSummary,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct OpenHandsAttachReport {
    pub mode: OpenHandsAttachMode,
    pub target_url: String,
    pub grimsel_openhands_url: Option<String>,
    pub gateway_url: Option<String>,
    pub sandbox_pdp_url: Option<String>,
    pub registration: Option<OpenHandsRegistrationSummary>,
    pub pairing_file: Option<PathBuf>,
    pub backup_file: Option<PathBuf>,
    pub k8s_dir: Option<PathBuf>,
    pub admission_report: Option<AdmissionCheckReport>,
    pub sandbox_credentials_pending: bool,
    pub notes: Vec<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct DetachReport {
    pub host: String,
    pub detached: bool,
    pub grimsel_removed: bool,
    pub grimsel_preserved_reason: Option<String>,
    pub actions: Vec<String>,
}

pub struct GrimselProfileDef {
    pub id: &'static str,
    pub name: &'static str,
    pub agent_kind: &'static str,
    pub acp_command: &'static str,
}

pub const GRIMSEL_PROFILES: [GrimselProfileDef; 3] = [
    GrimselProfileDef {
        id: "grimsel-claude",
        name: "Claude Code · Grimsel",
        agent_kind: "claude",
        acp_command: "/usr/local/bin/run-acp-in-grimsel-box.sh claude",
    },
    GrimselProfileDef {
        id: "grimsel-codex",
        name: "Codex · Grimsel",
        agent_kind: "codex",
        acp_command: "/usr/local/bin/run-acp-in-grimsel-box.sh codex",
    },
    GrimselProfileDef {
        id: "grimsel-opencode",
        name: "OpenCode · Grimsel",
        agent_kind: "opencode",
        acp_command: "/usr/local/bin/run-acp-in-grimsel-box.sh opencode",
    },
];

fn normalize_url(raw: &str) -> Result<String> {
    let parsed = url::Url::parse(raw.trim())
        .map_err(|err| CliError::Validation(format!("invalid URL `{raw}`: {err}")))?;
    match parsed.scheme() {
        "http" | "https" => Ok(raw.trim().trim_end_matches('/').to_string()),
        other => Err(CliError::Validation(format!(
            "unsupported URL scheme `{other}` in `{raw}` (expected http or https)"
        ))),
    }
}

#[derive(Debug, Clone)]
pub struct EnsureGrimselConfig<'a> {
    pub grimsel_port: u16,
    pub gateway_port: u16,
    pub analyzer_port: u16,
    pub local_images: bool,
    pub dry_run: bool,
    pub health_wait: &'a HealthWaitConfig,
}

/// Ensures Grimsel control plane (`dbox-server`, `analyzer-service`, `web`, `gateway`) is running.
/// Idempotently reuses an already-healthy Grimsel instance if reachable.
pub fn ensure_grimsel_running(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    manifest: &ReleaseManifest,
    state: &mut OwnershipState,
    cfg: &EnsureGrimselConfig<'_>,
) -> Result<(GrimselState, Credentials)> {
    let creds = ensure_credentials(layout)?;

    // Reuse existing healthy Grimsel if already recorded or listening on target port.
    if let Some(existing) = state.grimsel.clone()
        && check_health_once(client, &format!("{}/v1/health", existing.dbox_url))
    {
        return Ok((existing, creds));
    }

    let dbox_url = format!("http://127.0.0.1:{}", cfg.grimsel_port);
    let gateway_url = format!("http://127.0.0.1:{}", cfg.gateway_port);
    let analyzer_url = format!("http://127.0.0.1:{}", cfg.analyzer_port);

    if check_health_once(client, &format!("{dbox_url}/v1/health")) {
        let grimsel_state = GrimselState {
            managed_by_stack: "external".to_string(),
            compose_file: None,
            project_name: None,
            dbox_url,
            gateway_url,
            analyzer_url,
            grimsel_port: cfg.grimsel_port,
            gateway_port: cfg.gateway_port,
            analyzer_port: cfg.analyzer_port,
            local_images: cfg.local_images,
        };
        state.grimsel = Some(grimsel_state.clone());
        return Ok((grimsel_state, creds));
    }

    layout.ensure_default_configs()?;
    if state.starter_pack.is_none() {
        state.starter_pack = layout.load_starter_pack_metadata().ok().flatten();
    }
    let _ = materialize_embedded_openhands_extension(layout, None)?;
    let compose_path = layout.stack_compose_path("grimsel");
    let compose_yaml = render_grimsel_compose(&GrimselStackParams {
        layout,
        manifest,
        local_images: cfg.local_images,
        grimsel_port: cfg.grimsel_port,
        gateway_port: cfg.gateway_port,
        analyzer_port: cfg.analyzer_port,
    });
    write_atomic(&compose_path, compose_yaml.as_bytes(), Some(0o644))?;

    if !cfg.dry_run {
        check_docker_engine(runner)?;
        check_docker_compose_v2(runner)?;
        docker_compose_up(
            runner,
            DEFAULT_GRIMSEL_PROJECT,
            &compose_path,
            &layout.credentials_path(),
        )?;
        wait_for_health(
            client,
            "Grimsel",
            &format!("{dbox_url}/v1/health"),
            cfg.health_wait.timeout,
            cfg.health_wait.poll_interval,
        )?;
        wait_for_health(
            client,
            "Grimsel Analyzer",
            &format!("{analyzer_url}/v1/analyzer/health"),
            cfg.health_wait.timeout,
            cfg.health_wait.poll_interval,
        )?;
    }

    let grimsel_state = GrimselState {
        managed_by_stack: "grimsel".to_string(),
        compose_file: Some(compose_path),
        project_name: Some(DEFAULT_GRIMSEL_PROJECT.to_string()),
        dbox_url,
        gateway_url,
        analyzer_url,
        grimsel_port: cfg.grimsel_port,
        gateway_port: cfg.gateway_port,
        analyzer_port: cfg.analyzer_port,
        local_images: cfg.local_images,
    };
    state.grimsel = Some(grimsel_state.clone());
    Ok((grimsel_state, creds))
}

/// Probes an existing OpenHands URL to classify it into Level A, Level B, or Level C.
pub fn detect_capabilities(
    client: &dyn HttpClient,
    openhands_url: &str,
) -> Result<CapabilityProbeResult> {
    let base = normalize_url(openhands_url)?;

    let specs_ep = probe_first_ok(
        client,
        &base,
        &["/api/v1/sandbox-specs", "/api/sandbox-specs"],
    );
    let profiles_ep = probe_first_ok(
        client,
        &base,
        &["/api/v1/agent-profiles", "/api/agent-profiles"],
    );
    let extensions_ep = probe_first_ok(
        client,
        &base,
        &["/api/v1/canvas-extensions", "/api/extensions"],
    );

    if specs_ep.is_some() && profiles_ep.is_some() {
        return Ok(CapabilityProbeResult {
            level: OpenHandsCapabilityLevel::LevelA,
            profiles_endpoint: profiles_ep,
            sandbox_specs_endpoint: specs_ep,
            extensions_endpoint: extensions_ep,
            backends_endpoint: None,
        });
    }

    let backends_ep = probe_first_ok(client, &base, &["/api/v1/backends", "/api/canvas/backends"]);
    if backends_ep.is_some() {
        return Ok(CapabilityProbeResult {
            level: OpenHandsCapabilityLevel::LevelB,
            profiles_endpoint: profiles_ep,
            sandbox_specs_endpoint: specs_ep,
            extensions_endpoint: extensions_ep,
            backends_endpoint: backends_ep,
        });
    }

    Ok(CapabilityProbeResult {
        level: OpenHandsCapabilityLevel::LevelC,
        profiles_endpoint: profiles_ep,
        sandbox_specs_endpoint: specs_ep,
        extensions_endpoint: extensions_ep,
        backends_endpoint: None,
    })
}

fn probe_first_ok(client: &dyn HttpClient, base: &str, paths: &[&str]) -> Option<String> {
    for path in paths {
        let url = format!("{base}{path}");
        if let Ok(resp) = client.get(&url, None)
            && resp.is_success()
        {
            return Some((*path).to_string());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub fn register_profiles_and_extension(
    client: &dyn HttpClient,
    openhands_url: &str,
    gateway_url: &str,
    dbox_url: &str,
    manifest: &ReleaseManifest,
    local_images: bool,
    register_sandbox_spec: bool,
    embedded_ext: Option<&MaterializedOpenHandsExtension>,
) -> OpenHandsRegistrationSummary {
    let base = openhands_url.trim_end_matches('/');
    let mut summary = OpenHandsRegistrationSummary {
        sandbox_spec_registered: false,
        registered_profiles: Vec::new(),
        extension_installed: false,
        notes: Vec::new(),
    };

    if register_sandbox_spec {
        if let Some(ep) = probe_first_ok(
            client,
            base,
            &["/api/v1/sandbox-specs", "/api/sandbox-specs"],
        ) {
            let box_image = manifest.images.grimsel_box_openhands.resolved(local_images);
            let spec_body = json!({
                "id": GRIMSEL_SANDBOX_SPEC_ID,
                "name": "Grimsel Box Sandbox",
                "image": box_image,
                "security_opt": ["seccomp=unconfined", "apparmor=unconfined", "systempaths=unconfined"],
                "env": {
                    "GRIMSEL_URL": dbox_url,
                    "GRIMSEL_GROUP_ID": "openhands",
                    "HOME": "/tmp/grimsel-agent-home"
                },
                "managed_by": "grimsel"
            });
            let url = format!("{base}{ep}");
            match upsert_json_resource(client, &url, GRIMSEL_SANDBOX_SPEC_ID, &spec_body) {
                Ok(()) => summary.sandbox_spec_registered = true,
                Err(err) => summary
                    .notes
                    .push(format!("Sandbox Spec registration skipped: {err}")),
            }
        } else {
            summary.notes.push(
                "Target OpenHands does not expose Sandbox Specs API; using Docker proxy sandbox injection."
                    .into(),
            );
        }
    }

    if let Some(ep) = probe_first_ok(
        client,
        base,
        &["/api/v1/agent-profiles", "/api/agent-profiles"],
    ) {
        let url = format!("{base}{ep}");
        for profile in &GRIMSEL_PROFILES {
            let body = json!({
                "id": profile.id,
                "name": profile.name,
                "agent_kind": profile.agent_kind,
                "acp_command": profile.acp_command,
                "sandbox_spec_id": GRIMSEL_SANDBOX_SPEC_ID,
                "managed_by": "grimsel"
            });
            match upsert_json_resource(client, &url, profile.id, &body) {
                Ok(()) => summary.registered_profiles.push(profile.id.to_string()),
                Err(err) => summary.notes.push(format!(
                    "Profile `{}` registration failed: {err}",
                    profile.id
                )),
            }
        }
    } else {
        summary.notes.push(
            "Target OpenHands version does not expose Agent Profiles API; select Grimsel ACP wrappers manually or upgrade OpenHands."
                .into(),
        );
    }

    if let Some(ep) = probe_first_ok(
        client,
        base,
        &["/api/v1/canvas-extensions", "/api/extensions"],
    ) {
        let url = format!("{base}{ep}");
        let (ext_source_url, ext_sha256, ext_local_path) = match embedded_ext {
            Some(ext) => (
                format!(
                    "{}/extensions/grimsel.tar.gz",
                    gateway_url.trim_end_matches('/')
                ),
                ext.archive_sha256.clone(),
                Some(ext.unpacked_dir.to_string_lossy().into_owned()),
            ),
            None => (
                manifest.plugins.openhands_extension.url.clone(),
                manifest.plugins.openhands_extension.sha256.clone(),
                None,
            ),
        };
        let mut ext_body = json!({
            "id": GRIMSEL_EXTENSION_ID,
            "name": "Grimsel",
            "version": manifest.plugins.openhands_extension.version,
            "source_url": ext_source_url,
            "sha256": ext_sha256,
            "settings": {
                "grimselUrl": gateway_url,
                "useMock": false
            },
            "enabled": true,
            "managed_by": "grimsel"
        });
        if let (Some(local_path), Some(obj)) = (ext_local_path, ext_body.as_object_mut()) {
            obj.insert("local_path".to_string(), json!(local_path));
        }
        match upsert_json_resource(client, &url, GRIMSEL_EXTENSION_ID, &ext_body) {
            Ok(()) => {
                // Best-effort explicit enable call for APIs that separate install & enable.
                let enable_url = format!("{url}/{GRIMSEL_EXTENSION_ID}/enable");
                let _ = client.post_json(&enable_url, &json!({ "enabled": true }), None);
                summary.extension_installed = true;
            }
            Err(err) => summary
                .notes
                .push(format!("Canvas Extension install skipped: {err}")),
        }
    } else {
        summary.notes.push(
            "Target OpenHands version does not expose Canvas Extensions API; open Grimsel Console directly at the gateway URL."
                .into(),
        );
    }

    summary
}

fn upsert_json_resource(
    client: &dyn HttpClient,
    collection_url: &str,
    id: &str,
    body: &Value,
) -> Result<()> {
    let resp = client.post_json(collection_url, body, None)?;
    if resp.is_success() {
        return Ok(());
    }
    if resp.status == 409 {
        let item_url = format!("{collection_url}/{id}");
        let put_resp = client.put_json(&item_url, body, None)?;
        if put_resp.is_success() {
            return Ok(());
        }
        return Err(CliError::Http(format!(
            "PUT {item_url} returned HTTP {}",
            put_resp.status
        )));
    }
    Err(CliError::Http(format!(
        "POST {collection_url} returned HTTP {}",
        resp.status
    )))
}

/// Turnkey 1-step `grimsel openhands` command.
pub fn run_openhands_install(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    opts: &OpenHandsInstallOptions,
) -> Result<OpenHandsInstallReport> {
    let manifest = ReleaseManifest::load(opts.manifest.as_deref())?;

    let existing_state = OwnershipState::load(layout).unwrap_or_default();
    let reuse_existing_standalone_grimsel = existing_state.grimsel.as_ref().is_some_and(|t| {
        t.managed_by_stack == "grimsel"
            && t.grimsel_port == opts.grimsel_port
            && check_health_once(client, &format!("{}/v1/health", t.dbox_url))
    });

    if !opts.dry_run {
        check_docker_engine(runner)?;
        check_docker_compose_v2(runner)?;
        let (iso_ok, iso_msg) = check_isolation_readiness();
        if !iso_ok {
            return Err(CliError::Preflight(iso_msg));
        }
        let already_owned_ports: Vec<u16> = [
            existing_state.openhands.as_ref().and_then(|o| o.port),
            existing_state.grimsel.as_ref().map(|t| t.grimsel_port),
            existing_state.grimsel.as_ref().map(|t| t.gateway_port),
            existing_state.grimsel.as_ref().map(|t| t.analyzer_port),
        ]
        .into_iter()
        .flatten()
        .collect();

        for (label, p) in [
            ("OpenHands UI", opts.port),
            ("Grimsel PDP", opts.grimsel_port),
            ("Grimsel Gateway", opts.gateway_port),
            ("Grimsel Analyzer", opts.analyzer_port),
        ] {
            if !already_owned_ports.contains(&p) && !check_port_available(p) {
                return Err(CliError::Preflight(format!(
                    "port {p} ({label}) is already in use on 127.0.0.1; pass a different port flag or use `grimsel openhands attach`"
                )));
            }
        }
    }

    let _creds = ensure_credentials(layout)?;
    layout.ensure_default_configs()?;
    ensure_dir(&layout.openhands_state_dir(), Some(0o755))?;
    let embedded_ext =
        materialize_embedded_openhands_extension(layout, Some(&layout.openhands_state_dir()))?;

    let include_grimsel = !reuse_existing_standalone_grimsel;
    let compose_path = layout.stack_compose_path("openhands");
    let compose_yaml = render_openhands_compose(&OpenHandsStackParams {
        layout,
        manifest: &manifest,
        local_images: opts.local,
        openhands_port: opts.port,
        grimsel_port: opts.grimsel_port,
        gateway_port: opts.gateway_port,
        analyzer_port: opts.analyzer_port,
        include_grimsel,
        openhands_state_dir: None,
        service_suffix: None,
    });
    write_atomic(&compose_path, compose_yaml.as_bytes(), Some(0o644))?;

    let openhands_url = format!("http://127.0.0.1:{}", opts.port);
    let dbox_url = format!("http://127.0.0.1:{}", opts.grimsel_port);
    let gateway_url = format!("http://127.0.0.1:{}", opts.gateway_port);
    let analyzer_url = format!("http://127.0.0.1:{}", opts.analyzer_port);
    let box_image = manifest.images.grimsel_box_openhands.resolved(opts.local);

    if opts.dry_run {
        return Ok(OpenHandsInstallReport {
            openhands_url,
            gateway_url,
            dbox_url,
            analyzer_url,
            compose_file: compose_path,
            box_image,
            registration: OpenHandsRegistrationSummary {
                sandbox_spec_registered: false,
                registered_profiles: Vec::new(),
                extension_installed: false,
                notes: vec![
                    "Dry-run mode: Compose stack materialized without starting containers.".into(),
                ],
            },
            dry_run: true,
        });
    }

    docker_compose_up(
        runner,
        DEFAULT_OPENHANDS_PROJECT,
        &compose_path,
        &layout.credentials_path(),
    )?;

    wait_for_health(
        client,
        "Grimsel",
        &format!("{dbox_url}/v1/health"),
        opts.health_wait.timeout,
        opts.health_wait.poll_interval,
    )?;
    wait_for_health(
        client,
        "Grimsel Analyzer",
        &format!("{analyzer_url}/v1/analyzer/health"),
        opts.health_wait.timeout,
        opts.health_wait.poll_interval,
    )?;
    wait_for_health(
        client,
        "OpenHands",
        &format!("{openhands_url}/health"),
        opts.health_wait.timeout,
        opts.health_wait.poll_interval,
    )?;

    let registration = register_profiles_and_extension(
        client,
        &openhands_url,
        &gateway_url,
        &dbox_url,
        &manifest,
        opts.local,
        false,
        embedded_ext.as_ref(),
    );

    let mut state = OwnershipState::load(layout)?;
    state.installed_version = manifest.version.clone();
    if state.starter_pack.is_none() {
        state.starter_pack = layout.load_starter_pack_metadata().ok().flatten();
    }
    if include_grimsel {
        state.grimsel = Some(GrimselState {
            managed_by_stack: "openhands".to_string(),
            compose_file: Some(compose_path.clone()),
            project_name: Some(DEFAULT_OPENHANDS_PROJECT.to_string()),
            dbox_url: dbox_url.clone(),
            gateway_url: gateway_url.clone(),
            analyzer_url: analyzer_url.clone(),
            grimsel_port: opts.grimsel_port,
            gateway_port: opts.gateway_port,
            analyzer_port: opts.analyzer_port,
            local_images: opts.local,
        });
    }
    state.openhands = Some(OpenHandsState {
        mode: OpenHandsAttachMode::FullStack,
        url: openhands_url.clone(),
        port: Some(opts.port),
        compose_file: Some(compose_path.clone()),
        project_name: Some(DEFAULT_OPENHANDS_PROJECT.to_string()),
        sandbox_spec_id: None,
        profile_ids: registration.registered_profiles.clone(),
        extension_id: registration
            .extension_installed
            .then(|| GRIMSEL_EXTENSION_ID.to_string()),
        backend_id: None,
        pairing_file: None,
        backup_file: None,
        k8s_namespace: None,
        k8s_manifest_dir: None,
        profiles_registered: !registration.registered_profiles.is_empty(),
        extension_installed: registration.extension_installed,
        local_images: opts.local,
        include_grimsel: Some(include_grimsel),
        openhands_state_dir: None,
        sandbox_credentials_pending: false,
        installed_at: now_unix_secs(),
    });
    state.save(layout)?;

    if !opts.no_open {
        let _ = open_browser(runner, &openhands_url);
    }

    Ok(OpenHandsInstallReport {
        openhands_url,
        gateway_url,
        dbox_url,
        analyzer_url,
        compose_file: compose_path,
        box_image,
        registration,
        dry_run: false,
    })
}

/// Attaches Grimsel to an existing OpenHands deployment (Level A / B / C or Kubernetes).
pub fn run_openhands_attach(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    opts: &OpenHandsAttachOptions,
) -> Result<OpenHandsAttachReport> {
    let manifest = ReleaseManifest::load(opts.manifest.as_deref())?;

    if opts.kubernetes {
        return attach_kubernetes(layout, runner, &manifest, opts);
    }

    let target_url = normalize_url(opts.url.as_deref().unwrap_or("http://127.0.0.1:3000"))?;
    let probe = detect_capabilities(client, &target_url)?;
    let mut state = OwnershipState::load(layout)?;

    match probe.level {
        OpenHandsCapabilityLevel::LevelA => attach_level_a(
            layout,
            runner,
            client,
            &manifest,
            &mut state,
            &target_url,
            opts,
        ),
        OpenHandsCapabilityLevel::LevelB => attach_level_b(
            layout,
            runner,
            client,
            &manifest,
            &mut state,
            &target_url,
            probe.backends_endpoint.as_deref(),
            opts,
        ),
        OpenHandsCapabilityLevel::LevelC => {
            if opts.in_place {
                attach_level_c_inplace(
                    layout,
                    runner,
                    client,
                    &manifest,
                    &mut state,
                    &target_url,
                    opts,
                )
            } else {
                attach_level_c_parallel(
                    layout,
                    runner,
                    client,
                    &manifest,
                    &mut state,
                    &target_url,
                    opts,
                )
            }
        }
    }
}

fn attach_kubernetes(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    manifest: &ReleaseManifest,
    opts: &OpenHandsAttachOptions,
) -> Result<OpenHandsAttachReport> {
    let creds = ensure_credentials(layout)?;
    let files = generate_k8s_manifests(layout, &opts.namespace, manifest, opts.local, &creds)?;
    let mut notes = vec![
        format!(
            "Generated Kubernetes manifests in {}",
            files.output_dir.display()
        ),
        format!(
            "Sandbox credential provisioning status: PENDING — populate Secret `grimsel-sandbox` (key `agent-key`) in namespace `{}` with a minted Agent Key (`grimsel key create --agent-id openhands-sandbox --workspace openhands --role coder`) before launching sandbox pods.",
            opts.namespace
        ),
    ];

    let admission_report = if opts.dry_run {
        notes.push(
            "Dry-run mode: skipped `kubectl apply --dry-run=server` cluster admission probe."
                .into(),
        );
        None
    } else {
        let report = verify_k8s_admission(runner, &opts.namespace, &files.admission_probe_yaml)?;
        if !report.passed {
            notes.extend(report.diagnostics.clone());
        }
        Some(report)
    };

    if !opts.dry_run && admission_report.as_ref().is_none_or(|r| r.passed) {
        let mut state = OwnershipState::load(layout)?;
        state.installed_version = manifest.version.clone();
        state.openhands = Some(OpenHandsState {
            mode: OpenHandsAttachMode::Kubernetes,
            url: opts
                .url
                .clone()
                .unwrap_or_else(|| format!("k8s://{}", opts.namespace)),
            port: None,
            compose_file: None,
            project_name: None,
            sandbox_spec_id: Some(GRIMSEL_SANDBOX_SPEC_ID.to_string()),
            profile_ids: Vec::new(),
            extension_id: None,
            backend_id: None,
            pairing_file: None,
            backup_file: None,
            k8s_namespace: Some(opts.namespace.clone()),
            k8s_manifest_dir: Some(files.output_dir.clone()),
            profiles_registered: false,
            extension_installed: false,
            local_images: opts.local,
            include_grimsel: Some(false),
            openhands_state_dir: None,
            sandbox_credentials_pending: true,
            installed_at: now_unix_secs(),
        });
        state.save(layout)?;
    }

    Ok(OpenHandsAttachReport {
        mode: OpenHandsAttachMode::Kubernetes,
        target_url: opts
            .url
            .clone()
            .unwrap_or_else(|| format!("k8s://{}", opts.namespace)),
        grimsel_openhands_url: None,
        gateway_url: None,
        sandbox_pdp_url: Some(format!(
            "http://dbox-server.{}.svc.cluster.local:8080",
            opts.namespace
        )),
        registration: None,
        pairing_file: None,
        backup_file: None,
        k8s_dir: Some(files.output_dir),
        admission_report,
        sandbox_credentials_pending: true,
        notes,
        dry_run: opts.dry_run,
    })
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(host)) => {
            host.eq_ignore_ascii_case("localhost")
                || host.to_ascii_lowercase().ends_with(".localhost")
        }
        Some(url::Host::Ipv4(ip)) => ip.is_loopback() || ip.is_unspecified(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback() || ip.is_unspecified(),
        None => true,
    }
}

/// Resolves the PDP URL injected into a Level A container Sandbox Spec (`GRIMSEL_URL`).
///
/// Refuses to silently forward host loopback (`127.0.0.1`, `localhost`, `::1`) into a separately
/// networked container sandbox where loopback resolves to the sandbox itself.
pub fn resolve_sandbox_pdp_url(
    host_dbox_url: &str,
    explicit_sandbox_url: Option<&str>,
) -> Result<String> {
    if let Some(raw) = explicit_sandbox_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let normalized = normalize_url(raw)?;
        let parsed = url::Url::parse(&normalized).map_err(|err| {
            CliError::Validation(format!("invalid --sandbox-grimsel-url `{raw}`: {err}"))
        })?;
        if is_loopback_host(&parsed) {
            return Err(CliError::Preflight(format!(
                "--sandbox-grimsel-url `{normalized}` points to a loopback address, which resolves to the sandbox container itself; pass a container-reachable PDP URL such as http://dbox-server:8080 or http://host.docker.internal:<port>"
            )));
        }
        return Ok(normalized);
    }

    let normalized_host = normalize_url(host_dbox_url)?;
    let parsed_host = url::Url::parse(&normalized_host).map_err(|err| {
        CliError::Validation(format!("invalid host PDP URL `{host_dbox_url}`: {err}"))
    })?;
    if is_loopback_host(&parsed_host) {
        return Err(CliError::Preflight(format!(
            "Level A attach cannot pass host loopback PDP URL `{normalized_host}` to a separately networked OpenHands sandbox container because container loopback resolves to the sandbox itself; re-run with --sandbox-grimsel-url <container-reachable-pdp-url> (for example http://dbox-server:8080 on a shared Docker network or http://host.docker.internal:<port>)"
        )));
    }
    Ok(normalized_host)
}

fn attach_level_a(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    manifest: &ReleaseManifest,
    state: &mut OwnershipState,
    target_url: &str,
    opts: &OpenHandsAttachOptions,
) -> Result<OpenHandsAttachReport> {
    let (grimsel_state, _creds) = ensure_grimsel_running(
        layout,
        runner,
        client,
        manifest,
        state,
        &EnsureGrimselConfig {
            grimsel_port: opts.grimsel_port,
            gateway_port: opts.gateway_port,
            analyzer_port: opts.analyzer_port,
            local_images: opts.local,
            dry_run: opts.dry_run,
            health_wait: &opts.health_wait,
        },
    )?;

    let sandbox_dbox_url =
        resolve_sandbox_pdp_url(&grimsel_state.dbox_url, opts.sandbox_grimsel_url.as_deref())?;

    if opts.dry_run {
        return Ok(OpenHandsAttachReport {
            mode: OpenHandsAttachMode::AttachLevelA,
            target_url: target_url.to_string(),
            grimsel_openhands_url: Some(target_url.to_string()),
            gateway_url: Some(grimsel_state.gateway_url),
            sandbox_pdp_url: Some(sandbox_dbox_url.clone()),
            registration: None,
            pairing_file: None,
            backup_file: None,
            k8s_dir: None,
            admission_report: None,
            sandbox_credentials_pending: false,
            notes: vec![format!(
                "Detected Level A (Profile Sandbox Spec API). Dry-run skipped remote API mutations (sandbox PDP URL: {sandbox_dbox_url})."
            )],
            dry_run: true,
        });
    }

    let embedded_ext = materialize_embedded_openhands_extension(layout, None)?;
    let reg = register_profiles_and_extension(
        client,
        target_url,
        &grimsel_state.gateway_url,
        &sandbox_dbox_url,
        manifest,
        opts.local,
        true,
        embedded_ext.as_ref(),
    );

    if !reg.sandbox_spec_registered || reg.registered_profiles.is_empty() {
        let details = if reg.notes.is_empty() {
            "no additional diagnostics".to_string()
        } else {
            reg.notes.join("; ")
        };
        return Err(CliError::Preflight(format!(
            "Level A OpenHands attach failed: confirmed sandbox spec={} and registered usable profiles={} (prior attachment state preserved; details: {details})",
            reg.sandbox_spec_registered,
            reg.registered_profiles.len()
        )));
    }

    state.installed_version = manifest.version.clone();
    state.openhands = Some(OpenHandsState {
        mode: OpenHandsAttachMode::AttachLevelA,
        url: target_url.to_string(),
        port: None,
        compose_file: None,
        project_name: None,
        sandbox_spec_id: Some(GRIMSEL_SANDBOX_SPEC_ID.to_string()),
        profile_ids: reg.registered_profiles.clone(),
        extension_id: reg
            .extension_installed
            .then(|| GRIMSEL_EXTENSION_ID.to_string()),
        backend_id: None,
        pairing_file: None,
        backup_file: None,
        k8s_namespace: None,
        k8s_manifest_dir: None,
        profiles_registered: true,
        extension_installed: reg.extension_installed,
        local_images: opts.local,
        include_grimsel: Some(false),
        openhands_state_dir: None,
        sandbox_credentials_pending: false,
        installed_at: now_unix_secs(),
    });
    state.save(layout)?;

    let mut notes = vec![format!(
        "Attached incrementally via Level A Profile Sandbox Spec API ({} profile(s) registered; sandbox PDP URL: {sandbox_dbox_url}).",
        reg.registered_profiles.len()
    )];
    notes.extend(reg.notes.clone());

    Ok(OpenHandsAttachReport {
        mode: OpenHandsAttachMode::AttachLevelA,
        target_url: target_url.to_string(),
        grimsel_openhands_url: Some(target_url.to_string()),
        gateway_url: Some(grimsel_state.gateway_url),
        sandbox_pdp_url: Some(sandbox_dbox_url),
        registration: Some(reg),
        pairing_file: None,
        backup_file: None,
        k8s_dir: None,
        admission_report: None,
        sandbox_credentials_pending: false,
        notes,
        dry_run: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn attach_level_b(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    manifest: &ReleaseManifest,
    state: &mut OwnershipState,
    target_url: &str,
    backends_endpoint: Option<&str>,
    opts: &OpenHandsAttachOptions,
) -> Result<OpenHandsAttachReport> {
    let (grimsel_state, _creds) = ensure_grimsel_running(
        layout,
        runner,
        client,
        manifest,
        state,
        &EnsureGrimselConfig {
            grimsel_port: opts.grimsel_port,
            gateway_port: opts.gateway_port,
            analyzer_port: opts.analyzer_port,
            local_images: opts.local,
            dry_run: opts.dry_run,
            health_wait: &opts.health_wait,
        },
    )?;

    let backend_port = find_free_port(
        3010,
        &[
            grimsel_state.grimsel_port,
            grimsel_state.gateway_port,
            grimsel_state.analyzer_port,
        ],
    )?;
    let backend_url = format!("http://127.0.0.1:{backend_port}");

    let compose_path = layout.stack_compose_path("openhands-backend");
    let backend_state_dir = layout.root().join("data").join("openhands-backend-state");
    ensure_dir(&backend_state_dir, Some(0o755))?;
    let compose_yaml = render_openhands_compose(&OpenHandsStackParams {
        layout,
        manifest,
        local_images: opts.local,
        openhands_port: backend_port,
        grimsel_port: grimsel_state.grimsel_port,
        gateway_port: grimsel_state.gateway_port,
        analyzer_port: grimsel_state.analyzer_port,
        include_grimsel: false,
        openhands_state_dir: Some(backend_state_dir.clone()),
        service_suffix: Some("backend"),
    });
    write_atomic(&compose_path, compose_yaml.as_bytes(), Some(0o644))?;

    let pairing_path = layout.openhands_backend_pairing_path();
    let pairing_descriptor = json!({
        "schema_version": 1,
        "id": GRIMSEL_BACKEND_ID,
        "name": "Grimsel Isolated Backend",
        "backend_url": backend_url,
        "grimsel_url": grimsel_state.dbox_url,
        "gateway_url": grimsel_state.gateway_url,
        "sandbox_image": manifest.images.grimsel_box_openhands.resolved(opts.local),
        "profiles": GRIMSEL_PROFILES.iter().map(|p| json!({
            "id": p.id,
            "name": p.name,
            "acp_command": p.acp_command
        })).collect::<Vec<_>>(),
        "managed_by": "grimsel"
    });
    write_atomic(
        &pairing_path,
        &serde_json::to_vec_pretty(&pairing_descriptor)?,
        Some(0o600),
    )?;

    let mut notes = Vec::new();
    let mut registered_backend_id = None;

    if opts.dry_run {
        notes.push(format!(
            "Detected Level B (Multi-Backend Agent Canvas). Dry-run generated pairing descriptor at {}.",
            pairing_path.display()
        ));
        return Ok(OpenHandsAttachReport {
            mode: OpenHandsAttachMode::AttachLevelB,
            target_url: target_url.to_string(),
            grimsel_openhands_url: Some(backend_url),
            gateway_url: Some(grimsel_state.gateway_url),
            sandbox_pdp_url: Some("http://dbox-server:8080".to_string()),
            registration: None,
            pairing_file: Some(pairing_path),
            backup_file: None,
            k8s_dir: None,
            admission_report: None,
            sandbox_credentials_pending: false,
            notes,
            dry_run: true,
        });
    }

    docker_compose_up(
        runner,
        DEFAULT_OPENHANDS_BACKEND_PROJECT,
        &compose_path,
        &layout.credentials_path(),
    )?;
    wait_for_health(
        client,
        "Grimsel OpenHands Backend",
        &format!("{backend_url}/health"),
        opts.health_wait.timeout,
        opts.health_wait.poll_interval,
    )?;

    if let Some(ep) = backends_endpoint {
        let ep_url = format!("{target_url}{ep}");
        match upsert_json_resource(client, &ep_url, GRIMSEL_BACKEND_ID, &pairing_descriptor) {
            Ok(()) => {
                registered_backend_id = Some(GRIMSEL_BACKEND_ID.to_string());
                notes.push(format!(
                    "Registered dedicated Grimsel backend `{GRIMSEL_BACKEND_ID}` on {target_url} without modifying the original backend."
                ));
            }
            Err(err) => {
                notes.push(format!(
                    "Automatic backend pairing returned ({err}); import {} in Agent Canvas Settings -> Backends.",
                    pairing_path.display()
                ));
            }
        }
    }

    state.installed_version = manifest.version.clone();
    state.openhands = Some(OpenHandsState {
        mode: OpenHandsAttachMode::AttachLevelB,
        url: target_url.to_string(),
        port: Some(backend_port),
        compose_file: Some(compose_path),
        project_name: Some(DEFAULT_OPENHANDS_BACKEND_PROJECT.to_string()),
        sandbox_spec_id: None,
        profile_ids: Vec::new(),
        extension_id: None,
        backend_id: registered_backend_id,
        pairing_file: Some(pairing_path.clone()),
        backup_file: None,
        k8s_namespace: None,
        k8s_manifest_dir: None,
        profiles_registered: false,
        extension_installed: false,
        local_images: opts.local,
        include_grimsel: Some(false),
        openhands_state_dir: Some(backend_state_dir),
        sandbox_credentials_pending: false,
        installed_at: now_unix_secs(),
    });
    state.save(layout)?;

    Ok(OpenHandsAttachReport {
        mode: OpenHandsAttachMode::AttachLevelB,
        target_url: target_url.to_string(),
        grimsel_openhands_url: Some(backend_url),
        gateway_url: Some(grimsel_state.gateway_url),
        sandbox_pdp_url: Some("http://dbox-server:8080".to_string()),
        registration: None,
        pairing_file: Some(pairing_path),
        backup_file: None,
        k8s_dir: None,
        admission_report: None,
        sandbox_credentials_pending: false,
        notes,
        dry_run: false,
    })
}

fn attach_level_c_parallel(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    manifest: &ReleaseManifest,
    state: &mut OwnershipState,
    target_url: &str,
    opts: &OpenHandsAttachOptions,
) -> Result<OpenHandsAttachReport> {
    let (grimsel_state, _creds) = ensure_grimsel_running(
        layout,
        runner,
        client,
        manifest,
        state,
        &EnsureGrimselConfig {
            grimsel_port: opts.grimsel_port,
            gateway_port: opts.gateway_port,
            analyzer_port: opts.analyzer_port,
            local_images: opts.local,
            dry_run: opts.dry_run,
            health_wait: &opts.health_wait,
        },
    )?;

    let parallel_port = find_free_port(
        3001,
        &[
            3000,
            grimsel_state.grimsel_port,
            grimsel_state.gateway_port,
            grimsel_state.analyzer_port,
        ],
    )?;
    let parallel_url = format!("http://127.0.0.1:{parallel_port}");

    let compose_path = layout.stack_compose_path("openhands-parallel");
    let parallel_state_dir = layout.root().join("data").join("openhands-parallel-state");
    ensure_dir(&parallel_state_dir, Some(0o755))?;
    let compose_yaml = render_openhands_compose(&OpenHandsStackParams {
        layout,
        manifest,
        local_images: opts.local,
        openhands_port: parallel_port,
        grimsel_port: grimsel_state.grimsel_port,
        gateway_port: grimsel_state.gateway_port,
        analyzer_port: grimsel_state.analyzer_port,
        include_grimsel: false,
        openhands_state_dir: Some(parallel_state_dir.clone()),
        service_suffix: Some("parallel"),
    });
    write_atomic(&compose_path, compose_yaml.as_bytes(), Some(0o644))?;

    if opts.dry_run {
        return Ok(OpenHandsAttachReport {
            mode: OpenHandsAttachMode::AttachLevelCParallel,
            target_url: target_url.to_string(),
            grimsel_openhands_url: Some(parallel_url.clone()),
            gateway_url: Some(grimsel_state.gateway_url),
            sandbox_pdp_url: Some("http://dbox-server:8080".to_string()),
            registration: None,
            pairing_file: None,
            backup_file: None,
            k8s_dir: None,
            admission_report: None,
            sandbox_credentials_pending: false,
            notes: vec![format!(
                "Detected Level C (legacy single Docker App). Dry-run planned parallel Grimsel OpenHands on {parallel_url} leaving {target_url} untouched."
            )],
            dry_run: true,
        });
    }

    docker_compose_up(
        runner,
        DEFAULT_OPENHANDS_PARALLEL_PROJECT,
        &compose_path,
        &layout.credentials_path(),
    )?;
    wait_for_health(
        client,
        "Parallel Grimsel OpenHands",
        &format!("{parallel_url}/health"),
        opts.health_wait.timeout,
        opts.health_wait.poll_interval,
    )?;

    state.installed_version = manifest.version.clone();
    state.openhands = Some(OpenHandsState {
        mode: OpenHandsAttachMode::AttachLevelCParallel,
        url: parallel_url.clone(),
        port: Some(parallel_port),
        compose_file: Some(compose_path),
        project_name: Some(DEFAULT_OPENHANDS_PARALLEL_PROJECT.to_string()),
        sandbox_spec_id: None,
        profile_ids: Vec::new(),
        extension_id: None,
        backend_id: None,
        pairing_file: None,
        backup_file: None,
        k8s_namespace: None,
        k8s_manifest_dir: None,
        profiles_registered: false,
        extension_installed: false,
        local_images: opts.local,
        include_grimsel: Some(false),
        openhands_state_dir: Some(parallel_state_dir),
        sandbox_credentials_pending: false,
        installed_at: now_unix_secs(),
    });
    state.save(layout)?;

    Ok(OpenHandsAttachReport {
        mode: OpenHandsAttachMode::AttachLevelCParallel,
        target_url: target_url.to_string(),
        grimsel_openhands_url: Some(parallel_url),
        gateway_url: Some(grimsel_state.gateway_url),
        sandbox_pdp_url: Some("http://dbox-server:8080".to_string()),
        registration: None,
        pairing_file: None,
        backup_file: None,
        k8s_dir: None,
        admission_report: None,
        sandbox_credentials_pending: false,
        notes: vec![format!(
            "Existing OpenHands at {target_url} was preserved untouched; parallel Grimsel OpenHands deployed on port {parallel_port}. Pass `--in-place` to switch the original instance with snapshot rollback."
        )],
        dry_run: false,
    })
}

/// Level C explicit `--in-place`: inspect -> save full backup snapshot -> verify Grimsel ->
/// controlled switch -> verify Grimsel OpenHands -> automatic rollback on verification failure.
fn attach_level_c_inplace(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    manifest: &ReleaseManifest,
    state: &mut OwnershipState,
    target_url: &str,
    opts: &OpenHandsAttachOptions,
) -> Result<OpenHandsAttachReport> {
    check_docker_engine(runner)?;
    check_docker_compose_v2(runner)?;

    let parsed_url = url::Url::parse(target_url)
        .map_err(|err| CliError::Validation(format!("invalid target URL `{target_url}`: {err}")))?;
    let target_port = parsed_url.port_or_known_default().unwrap_or(3000);

    let backup_container = inspect_existing_openhands_container(runner, target_port)?;
    let backup_id = make_backup_id("openhands-inplace");
    let mut snapshot = BackupSnapshot {
        id: backup_id.clone(),
        kind: BackupKind::OpenHandsInPlace,
        created_at: now_unix_secs(),
        state_before: state.clone(),
        compose_files: Default::default(),
        runtime_symlink_target: None,
        paseo_pairing_file: None,
        inplace_container: Some(backup_container.clone()),
        rolled_back: false,
    };

    if let Some(ref cfg_files) = backup_container.compose_config_files {
        for cf in cfg_files.split(',') {
            let trimmed = cf.trim();
            if !trimmed.is_empty()
                && let Ok(content) = fs::read_to_string(trimmed)
            {
                snapshot.compose_files.insert(trimmed.to_string(), content);
            }
        }
    }

    let backup_path = save_backup_snapshot(layout, &snapshot)?;

    let preserved_state_dir = extract_openhands_state_bind(&backup_container.binds)
        .unwrap_or_else(|| layout.openhands_state_dir());

    if opts.dry_run {
        return Ok(OpenHandsAttachReport {
            mode: OpenHandsAttachMode::AttachLevelCInPlace,
            target_url: target_url.to_string(),
            grimsel_openhands_url: Some(target_url.to_string()),
            gateway_url: Some(format!("http://127.0.0.1:{}", opts.gateway_port)),
            sandbox_pdp_url: Some("http://dbox-server:8080".to_string()),
            registration: None,
            pairing_file: None,
            backup_file: Some(backup_path.clone()),
            k8s_dir: None,
            admission_report: None,
            sandbox_credentials_pending: false,
            notes: vec![format!(
                "Dry-run saved restorable container snapshot of `{}` to {} without stopping the existing container.",
                backup_container.container_name,
                backup_path.display()
            )],
            dry_run: true,
        });
    }

    let (grimsel_state, _creds) = ensure_grimsel_running(
        layout,
        runner,
        client,
        manifest,
        state,
        &EnsureGrimselConfig {
            grimsel_port: opts.grimsel_port,
            gateway_port: opts.gateway_port,
            analyzer_port: opts.analyzer_port,
            local_images: opts.local,
            dry_run: false,
            health_wait: &opts.health_wait,
        },
    )?;

    let compose_path = layout.stack_compose_path("openhands-inplace");
    let compose_yaml = render_openhands_compose(&OpenHandsStackParams {
        layout,
        manifest,
        local_images: opts.local,
        openhands_port: target_port,
        grimsel_port: grimsel_state.grimsel_port,
        gateway_port: grimsel_state.gateway_port,
        analyzer_port: grimsel_state.analyzer_port,
        include_grimsel: false,
        openhands_state_dir: Some(preserved_state_dir.clone()),
        service_suffix: Some("inplace"),
    });
    write_atomic(&compose_path, compose_yaml.as_bytes(), Some(0o644))?;

    // Controlled switch: stop original container (preserving all data/volumes), launch Grimsel-wired instance.
    run_checked(
        runner,
        "docker",
        &["stop", &backup_container.container_id],
        &[],
        None,
    )?;

    let switch_result: Result<()> = (|| {
        docker_compose_up(
            runner,
            DEFAULT_OPENHANDS_PROJECT,
            &compose_path,
            &layout.credentials_path(),
        )?;
        wait_for_health(
            client,
            "Grimsel",
            &format!("{}/v1/health", grimsel_state.dbox_url),
            opts.health_wait.timeout,
            opts.health_wait.poll_interval,
        )?;
        wait_for_health(
            client,
            "Grimsel OpenHands (in-place)",
            &format!("{target_url}/health"),
            opts.health_wait.timeout,
            opts.health_wait.poll_interval,
        )?;
        Ok(())
    })();

    if let Err(err) = switch_result {
        // Automatic rollback!
        let _ = docker_compose_down(
            runner,
            DEFAULT_OPENHANDS_PROJECT,
            &compose_path,
            &layout.credentials_path(),
        );
        let _ = runner.run(
            "docker",
            &["start", &backup_container.container_id],
            &[],
            None,
        );
        snapshot.rolled_back = true;
        let _ = write_backup_at(&backup_path, &snapshot);
        return Err(CliError::RollbackPerformed {
            cause: format!("in-place OpenHands switch verification failed: {err}"),
            restored_from: backup_path.display().to_string(),
        });
    }

    state.installed_version = manifest.version.clone();
    state.last_backup_id = Some(backup_id);
    state.openhands = Some(OpenHandsState {
        mode: OpenHandsAttachMode::AttachLevelCInPlace,
        url: target_url.to_string(),
        port: Some(target_port),
        compose_file: Some(compose_path),
        project_name: Some(DEFAULT_OPENHANDS_PROJECT.to_string()),
        sandbox_spec_id: None,
        profile_ids: Vec::new(),
        extension_id: None,
        backend_id: None,
        pairing_file: None,
        backup_file: Some(backup_path.clone()),
        k8s_namespace: None,
        k8s_manifest_dir: None,
        profiles_registered: false,
        extension_installed: false,
        local_images: opts.local,
        include_grimsel: Some(false),
        openhands_state_dir: Some(preserved_state_dir),
        sandbox_credentials_pending: false,
        installed_at: now_unix_secs(),
    });
    state.save(layout)?;

    Ok(OpenHandsAttachReport {
        mode: OpenHandsAttachMode::AttachLevelCInPlace,
        target_url: target_url.to_string(),
        grimsel_openhands_url: Some(target_url.to_string()),
        gateway_url: Some(grimsel_state.gateway_url),
        sandbox_pdp_url: Some("http://dbox-server:8080".to_string()),
        registration: None,
        pairing_file: None,
        backup_file: Some(backup_path.clone()),
        k8s_dir: None,
        admission_report: None,
        sandbox_credentials_pending: false,
        notes: vec![format!(
            "In-place switch verified healthy. Restorable backup saved at {}.",
            backup_path.display()
        )],
        dry_run: false,
    })
}

fn inspect_existing_openhands_container(
    runner: &dyn CommandRunner,
    port: u16,
) -> Result<InPlaceContainerBackup> {
    let mut candidate_ref = "openhands-app".to_string();
    let port_filter = format!("publish={port}");
    if let Ok(ps_out) = runner.run("docker", &["ps", "-q", "--filter", &port_filter], &[], None)
        && ps_out.success()
        && let Some(first_id) = ps_out.stdout.lines().map(str::trim).find(|l| !l.is_empty())
    {
        candidate_ref = first_id.to_string();
    }

    let inspect_out = run_checked(runner, "docker", &["inspect", &candidate_ref], &[], None)?;
    let parsed: Value = serde_json::from_str(&inspect_out.stdout).map_err(|err| {
        CliError::Validation(format!(
            "failed to parse `docker inspect {candidate_ref}` JSON: {err}"
        ))
    })?;
    let obj = parsed
        .as_array()
        .and_then(|arr| arr.first())
        .ok_or_else(|| {
            CliError::NotFound(format!(
                "no existing OpenHands container found matching `{candidate_ref}` on port {port}"
            ))
        })?;

    let container_id = obj
        .get("Id")
        .and_then(Value::as_str)
        .unwrap_or(&candidate_ref)
        .to_string();
    let container_name = obj
        .get("Name")
        .and_then(Value::as_str)
        .unwrap_or("openhands-app")
        .trim_start_matches('/')
        .to_string();
    let image = obj
        .pointer("/Config/Image")
        .and_then(Value::as_str)
        .unwrap_or("ghcr.io/openhands/openhands:latest")
        .to_string();
    let env = obj
        .pointer("/Config/Env")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let binds = obj
        .pointer("/HostConfig/Binds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let port_bindings = obj
        .pointer("/HostConfig/PortBindings")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let compose_project_dir = obj
        .pointer("/Config/Labels/com.docker.compose.project.working_dir")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let compose_config_files = obj
        .pointer("/Config/Labels/com.docker.compose.project.config_files")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    Ok(InPlaceContainerBackup {
        container_name,
        container_id,
        image,
        env,
        binds,
        port_bindings,
        compose_project_dir,
        compose_config_files,
        raw_inspect_json: inspect_out.stdout,
    })
}

pub(crate) fn extract_openhands_state_binds(binds: &[String]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for bind in binds {
        let mut parts = bind.split(':');
        let (Some(src), Some(dst)) = (parts.next(), parts.next()) else {
            continue;
        };
        let src = src.trim();
        let dst = dst.trim();
        if !src.is_empty() && (dst == "/.openhands" || dst == "/.openhands-state") {
            let pb = PathBuf::from(src);
            if !found.contains(&pb) {
                found.push(pb);
            }
        }
    }
    found
}

fn extract_openhands_state_bind(binds: &[String]) -> Option<PathBuf> {
    extract_openhands_state_binds(binds).into_iter().next()
}

/// Lossless ownership-tracked detach for OpenHands.
/// Removes ONLY Grimsel-owned artifacts, preserves user data/profiles, and keeps shared
/// Grimsel running while another host integration is attached or unless `--remove-grimsel` is passed.
pub fn run_openhands_detach(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    opts: &DetachOptions,
) -> Result<DetachReport> {
    let mut state = OwnershipState::load(layout)?;
    let Some(oh) = state.openhands.clone() else {
        return Ok(DetachReport {
            host: "openhands".to_string(),
            detached: false,
            grimsel_removed: false,
            grimsel_preserved_reason: state
                .grimsel
                .as_ref()
                .map(|_| "OpenHands was not attached".to_string()),
            actions: vec!["No Grimsel OpenHands integration recorded in state.json.".into()],
        });
    };

    let other_host_attached = state.paseo.is_some();
    let should_remove_grimsel = !other_host_attached && opts.remove_grimsel;
    let grimsel_preserved_reason = if state.grimsel.is_none() {
        None
    } else if other_host_attached {
        Some("Paseo integration is still attached and shares Grimsel".to_string())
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

    match oh.mode {
        OpenHandsAttachMode::FullStack => {
            deregister_owned_api_resources(client, &oh, opts.dry_run, &mut actions);
            if let (Some(compose_file), Some(project)) = (&oh.compose_file, &oh.project_name) {
                if should_remove_grimsel {
                    if !opts.dry_run {
                        docker_compose_down(runner, project, compose_file, &env_file)?;
                    }
                    actions.push(format!(
                        "Stopped and removed full OpenHands + Grimsel Compose stack `{project}`."
                    ));
                } else {
                    if !opts.dry_run {
                        docker_compose_stop_and_rm_services(
                            runner,
                            project,
                            compose_file,
                            &env_file,
                            &["openhands-app", "grimsel-docker-proxy"],
                        )?;
                    }
                    actions.push(
                        "Stopped only `openhands-app` and `grimsel-docker-proxy`; kept shared Grimsel services running."
                            .into(),
                    );
                }
            }
        }
        OpenHandsAttachMode::AttachLevelA => {
            deregister_owned_api_resources(client, &oh, opts.dry_run, &mut actions);
        }
        OpenHandsAttachMode::AttachLevelB => {
            if let Some(ref backend_id) = oh.backend_id {
                let base = oh.url.trim_end_matches('/');
                if !opts.dry_run {
                    let _ = client.delete(&format!("{base}/api/v1/backends/{backend_id}"), None);
                    let _ =
                        client.delete(&format!("{base}/api/canvas/backends/{backend_id}"), None);
                }
                actions.push(format!(
                    "Deregistered Grimsel backend `{backend_id}` from {base}."
                ));
            }
            if let (Some(compose_file), Some(project)) = (&oh.compose_file, &oh.project_name) {
                if !opts.dry_run {
                    docker_compose_down(runner, project, compose_file, &env_file)?;
                }
                actions.push(format!("Removed dedicated backend stack `{project}`."));
            }
            if let Some(ref pairing) = oh.pairing_file
                && pairing.exists()
            {
                if !opts.dry_run {
                    let _ = fs::remove_file(pairing);
                }
                actions.push(format!("Removed pairing file {}.", pairing.display()));
            }
        }
        OpenHandsAttachMode::AttachLevelCParallel => {
            if let (Some(compose_file), Some(project)) = (&oh.compose_file, &oh.project_name) {
                if !opts.dry_run {
                    docker_compose_down(runner, project, compose_file, &env_file)?;
                }
                actions.push(format!(
                    "Removed parallel Grimsel OpenHands stack `{project}` (original OpenHands untouched)."
                ));
            }
        }
        OpenHandsAttachMode::AttachLevelCInPlace => {
            if let (Some(compose_file), Some(project)) = (&oh.compose_file, &oh.project_name) {
                if !opts.dry_run {
                    docker_compose_down(runner, project, compose_file, &env_file)?;
                }
                actions.push(format!(
                    "Stopped Grimsel in-place OpenHands stack `{project}`."
                ));
            }
            if let Some(ref backup_path) = oh.backup_file
                && backup_path.exists()
                && let Ok(raw) = fs::read_to_string(backup_path)
                && let Ok(snap) = serde_json::from_str::<BackupSnapshot>(&raw)
                && let Some(orig) = snap.inplace_container
            {
                if !opts.dry_run {
                    let _ = runner.run("docker", &["start", &orig.container_id], &[], None);
                }
                actions.push(format!(
                    "Restored original OpenHands container `{}` ({}) from backup.",
                    orig.container_name, orig.container_id
                ));
            }
        }
        OpenHandsAttachMode::Kubernetes => {
            if let Some(ref dir) = oh.k8s_manifest_dir {
                if !opts.dry_run && dir.exists() {
                    let _ = fs::remove_dir_all(dir);
                }
                actions.push(format!(
                    "Removed generated Kubernetes manifests at {} (run `kubectl delete -n {}` in cluster if applied).",
                    dir.display(),
                    oh.k8s_namespace.as_deref().unwrap_or("grimsel")
                ));
            }
        }
    }

    let mut grimsel_removed = false;
    if should_remove_grimsel {
        if let Some(ref grimsel) = state.grimsel {
            if grimsel.managed_by_stack == "openhands" {
                // Already torn down above in FullStack branch.
                grimsel_removed = true;
            } else if grimsel.managed_by_stack == "grimsel"
                && let (Some(cf), Some(proj)) = (&grimsel.compose_file, &grimsel.project_name)
            {
                if !opts.dry_run {
                    docker_compose_down(runner, proj, cf, &env_file)?;
                }
                actions.push(format!("Removed shared Grimsel stack `{proj}`."));
                grimsel_removed = true;
            }
        }
        if !opts.dry_run {
            state.grimsel = None;
        }
    }

    if !opts.dry_run {
        state.openhands = None;
        state.save(layout)?;
    }

    Ok(DetachReport {
        host: "openhands".to_string(),
        detached: true,
        grimsel_removed,
        grimsel_preserved_reason,
        actions,
    })
}

fn deregister_owned_api_resources(
    client: &dyn HttpClient,
    oh: &OpenHandsState,
    dry_run: bool,
    actions: &mut Vec<String>,
) {
    let base = oh.url.trim_end_matches('/');
    for pid in &oh.profile_ids {
        if !dry_run {
            let _ = client.delete(&format!("{base}/api/v1/agent-profiles/{pid}"), None);
            let _ = client.delete(&format!("{base}/api/agent-profiles/{pid}"), None);
        }
        actions.push(format!("Removed Grimsel profile `{pid}`."));
    }
    if let Some(ref ext_id) = oh.extension_id {
        if !dry_run {
            let _ = client.delete(&format!("{base}/api/v1/canvas-extensions/{ext_id}"), None);
            let _ = client.delete(&format!("{base}/api/extensions/{ext_id}"), None);
        }
        actions.push(format!("Removed Grimsel Canvas Extension `{ext_id}`."));
    }
    if let Some(ref spec_id) = oh.sandbox_spec_id {
        if !dry_run {
            let _ = client.delete(&format!("{base}/api/v1/sandbox-specs/{spec_id}"), None);
            let _ = client.delete(&format!("{base}/api/sandbox-specs/{spec_id}"), None);
        }
        actions.push(format!("Removed Grimsel Sandbox Spec `{spec_id}`."));
    }
}

pub fn print_openhands_install_summary(report: &OpenHandsInstallReport) {
    if report.dry_run {
        println!("[dry-run] Materialized OpenHands Compose stack:");
        println!("  Compose file:   {}", report.compose_file.display());
        println!("  Sandbox image:  {}", report.box_image);
        println!("  OpenHands URL:  {}", report.openhands_url);
        println!("  Grimsel Console: {}", report.gateway_url);
        return;
    }

    println!(
        "✓ Grimsel            {} (PDP {}, Analyzer {})",
        report.gateway_url, report.dbox_url, report.analyzer_url
    );
    println!(
        "✓ Isolation Runtime  {} (grimsel-docker-proxy)",
        report.box_image
    );
    println!("✓ OpenHands          {}", report.openhands_url);
    if report.registration.extension_installed {
        println!("✓ Security Sidebar   {GRIMSEL_EXTENSION_ID} (enabled)");
    } else {
        println!(
            "! Security Sidebar   standalone console at {}",
            report.gateway_url
        );
    }
    if !report.registration.registered_profiles.is_empty() {
        println!(
            "✓ Profiles           {}",
            report.registration.registered_profiles.join(", ")
        );
    } else {
        println!("! Profiles           manual ACP setup (OpenHands API not detected)");
    }
    for note in &report.registration.notes {
        println!("  note: {note}");
    }
    println!("\nOpen OpenHands at: {}", report.openhands_url);
}

pub fn validate_non_empty_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(CliError::Validation("path must not be empty".into()));
    }
    Ok(())
}
