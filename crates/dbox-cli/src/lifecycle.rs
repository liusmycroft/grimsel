use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use dbox_proto::{PolicyLayer, RegistryConfig};
use serde::{Deserialize, Serialize};

use crate::compose::{
    GrimselStackParams, OpenHandsStackParams, render_grimsel_compose, render_openhands_compose,
};
use crate::credentials::{check_mode_0600, ensure_credentials};
use crate::embedded;
use crate::error::{CliError, Result};
use crate::governance::{
    GovernanceTarget, PolicyPutOptions, policy_get, policy_list, policy_put, registry_get,
    resolve_admin_token,
};
use crate::http_client::{HttpClient, check_health_once, wait_for_health};
use crate::manifest::{ReleaseManifest, compute_sha256_hex, current_runtime_platform_key};
use crate::openhands::{HealthWaitConfig, extract_openhands_state_binds};
use crate::paseo::{
    PAIRING_SCHEMA_VERSION, PASEO_PLUGIN_ID, PaseoPairingFile, atomic_update_current_symlink,
    install_runtime_bundle, load_paseo_pairing, validate_runtime_bundle, write_paseo_pairing,
    write_paseo_pairing_at,
};
use crate::paths::{
    DEFAULT_POLICY_FILES, DEFAULT_REGISTRY_TOML, HomeLayout, STARTER_MODEL_PACK_VERSION,
    current_starter_pack_metadata, write_atomic,
};
use crate::state::{
    BackupKind, BackupSnapshot, OpenHandsAttachMode, OpenHandsState, OwnershipState,
    capture_upgrade_snapshot, load_backup_snapshot,
};
use crate::sys::{
    CommandRunner, check_docker_compose_v2, check_docker_engine, check_isolation_readiness,
    check_paseo_cli, check_port_available, docker_compose_down, docker_compose_up, open_browser,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub home: String,
    pub installed_version: String,
    pub grimsel: GrimselStatus,
    pub openhands: Option<OpenHandsStatus>,
    pub paseo: Option<PaseoStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrimselStatus {
    pub configured: bool,
    pub managed_by_stack: Option<String>,
    pub dbox_url: String,
    pub gateway_url: String,
    pub analyzer_url: String,
    pub grimsel_healthy: bool,
    pub analyzer_healthy: bool,
    pub gateway_healthy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenHandsStatus {
    pub mode: OpenHandsAttachMode,
    pub url: String,
    pub healthy: bool,
    pub profiles_registered: bool,
    pub extension_installed: bool,
    #[serde(default)]
    pub sandbox_credentials_pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaseoStatus {
    pub plugin_id: String,
    pub pairing_present: bool,
    pub pairing_mode_0600: bool,
    pub runtime_version: String,
    pub runtime_valid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, Default)]
pub struct UpgradeOptions {
    pub manifest: Option<PathBuf>,
    pub version: Option<String>,
    pub runtime_bundle: Option<PathBuf>,
    pub local: bool,
    pub upgrade_starter_pack: bool,
    pub dry_run: bool,
    pub health_wait: HealthWaitConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StarterPackUpgradeReport {
    pub pack_version: String,
    #[serde(default)]
    pub installed_pack_version: Option<String>,
    #[serde(default)]
    pub installed_digest: Option<String>,
    pub target_digest: String,
    pub up_to_date: bool,
    pub customized: bool,
    pub migrated: bool,
    #[serde(default)]
    pub live_registry_generation: Option<u64>,
    #[serde(default)]
    pub live_policy_generation: Option<u64>,
    #[serde(default)]
    pub diff_lines: Vec<String>,
    #[serde(default)]
    pub guidance: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpgradeReport {
    pub from_version: String,
    pub to_version: String,
    pub backup_id: String,
    pub updated_stacks: Vec<PathBuf>,
    pub runtime_updated: bool,
    pub starter_pack: StarterPackUpgradeReport,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RollbackOptions {
    pub snapshot: Option<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct RollbackReport {
    pub snapshot_id: String,
    pub kind: BackupKind,
    pub restored_version: String,
    pub actions: Vec<String>,
    pub dry_run: bool,
}

pub fn collect_status(layout: &HomeLayout, client: &dyn HttpClient) -> Result<StatusReport> {
    let state = OwnershipState::load(layout)?;
    let (configured, managed_by_stack, dbox_url, gateway_url, analyzer_url) = match &state.grimsel {
        Some(t) => (
            true,
            Some(t.managed_by_stack.clone()),
            t.dbox_url.clone(),
            t.gateway_url.clone(),
            t.analyzer_url.clone(),
        ),
        None => (
            false,
            None,
            "http://127.0.0.1:8080".to_string(),
            "http://127.0.0.1:8000".to_string(),
            "http://127.0.0.1:8081".to_string(),
        ),
    };

    let grimsel_healthy = check_health_once(client, &format!("{dbox_url}/v1/health"));
    let analyzer_healthy = check_health_once(client, &format!("{analyzer_url}/v1/analyzer/health"));
    let gateway_healthy = check_health_once(client, &format!("{gateway_url}/healthz"));

    let openhands = state.openhands.as_ref().map(|oh| {
        let healthy = if oh.mode == OpenHandsAttachMode::Kubernetes {
            oh.k8s_manifest_dir.as_ref().is_some_and(|d| d.exists())
        } else {
            check_health_once(client, &format!("{}/health", oh.url.trim_end_matches('/')))
        };
        OpenHandsStatus {
            mode: oh.mode,
            url: oh.url.clone(),
            healthy,
            profiles_registered: oh.profiles_registered,
            extension_installed: oh.extension_installed,
            sandbox_credentials_pending: oh.sandbox_credentials_pending,
        }
    });

    let paseo = state.paseo.as_ref().map(|p| {
        let pairing_present = p.pairing_file.is_file();
        let pairing_mode_0600 =
            pairing_present && check_mode_0600(&p.pairing_file).unwrap_or(false);
        let runtime_valid = validate_runtime_bundle(&p.runtime_dir).is_ok();
        PaseoStatus {
            plugin_id: p.plugin_id.clone(),
            pairing_present,
            pairing_mode_0600,
            runtime_version: p.runtime_version.clone(),
            runtime_valid,
        }
    });

    Ok(StatusReport {
        home: layout.root().display().to_string(),
        installed_version: state.installed_version,
        grimsel: GrimselStatus {
            configured,
            managed_by_stack,
            dbox_url,
            gateway_url,
            analyzer_url,
            grimsel_healthy,
            analyzer_healthy,
            gateway_healthy,
        },
        openhands,
        paseo,
    })
}

pub fn print_status(report: &StatusReport, json_output: bool) -> Result<()> {
    if json_output {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    let mark = |ok: bool| if ok { "✓" } else { "✗" };
    println!(
        "Grimsel v{} (state: {})",
        report.installed_version, report.home
    );
    println!(
        "  {} Grimsel PDP      {}",
        mark(report.grimsel.grimsel_healthy),
        report.grimsel.dbox_url
    );
    println!(
        "  {} Analyzer         {}",
        mark(report.grimsel.analyzer_healthy),
        report.grimsel.analyzer_url
    );
    println!(
        "  {} Web Console      {}",
        mark(report.grimsel.gateway_healthy),
        report.grimsel.gateway_url
    );
    match &report.openhands {
        Some(oh) => {
            println!(
                "  {} OpenHands        {} (mode: {:?}, profiles: {}, sidebar: {})",
                mark(oh.healthy),
                oh.url,
                oh.mode,
                if oh.profiles_registered { "yes" } else { "no" },
                if oh.extension_installed { "yes" } else { "no" }
            );
            if oh.sandbox_credentials_pending {
                println!(
                    "    ! sandbox creds:  PENDING (populate Secret `grimsel-sandbox`/`agent-key` before launching sandbox pods)"
                );
            }
        }
        None => println!("  - OpenHands        not attached"),
    }
    match &report.paseo {
        Some(p) => {
            let ok = p.pairing_present && p.pairing_mode_0600 && p.runtime_valid;
            println!(
                "  {} Paseo            plugin {} (runtime v{}, pairing 0600: {})",
                mark(ok),
                p.plugin_id,
                p.runtime_version,
                if p.pairing_mode_0600 { "ok" } else { "no" }
            );
        }
        None => println!("  - Paseo            not attached"),
    }
    Ok(())
}

pub fn run_doctor(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
) -> Result<DoctorReport> {
    let mut checks = Vec::new();
    let state = OwnershipState::load(layout).unwrap_or_default();

    // 1. Docker Engine
    match check_docker_engine(runner) {
        Ok(ver) => checks.push(DoctorCheck {
            name: "docker_engine".into(),
            status: CheckStatus::Ok,
            detail: format!("Docker Engine {ver} reachable"),
            hint: None,
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "docker_engine".into(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
            hint: Some("Install or start Docker Engine / Docker Desktop.".into()),
        }),
    }

    // 2. Docker Compose v2
    match check_docker_compose_v2(runner) {
        Ok(ver) => checks.push(DoctorCheck {
            name: "docker_compose".into(),
            status: CheckStatus::Ok,
            detail: format!("Docker Compose v2 ({ver}) available"),
            hint: None,
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "docker_compose".into(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
            hint: Some("Install Docker Compose v2 plugin (`docker compose`).".into()),
        }),
    }

    // 3. Isolation / userns readiness
    let (iso_ok, iso_msg) = check_isolation_readiness();
    checks.push(DoctorCheck {
        name: "isolation_readiness".into(),
        status: if iso_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Fail
        },
        detail: iso_msg,
        hint: if iso_ok {
            None
        } else {
            Some("Enable unprivileged user namespaces for Grimsel Box containment.".into())
        },
    });

    // 3b. Embedded CLI payloads (plugins & host runtime)
    let inv = embedded::inventory();
    checks.push(DoctorCheck {
        name: "embedded_payloads".into(),
        status: if inv.paseo_plugin.embedded
            && inv.openhands_extension.embedded
            && inv.box_runtime.embedded
        {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        detail: format!(
            "paseo_plugin={} ({} B), openhands_extension={} ({} B), box_runtime={} ({} B, source={})",
            inv.paseo_plugin.embedded,
            inv.paseo_plugin.bytes,
            inv.openhands_extension.embedded,
            inv.openhands_extension.bytes,
            inv.box_runtime.embedded,
            inv.box_runtime.bytes,
            inv.box_runtime_source,
        ),
        hint: if inv.box_runtime.embedded {
            None
        } else {
            Some("Development build without embedded box runtime; pass --runtime-bundle or build with GRIMSEL_REQUIRE_EMBEDDED_ALL=1.".into())
        },
    });

    // 4. Credentials hygiene
    let creds_path = layout.credentials_path();
    if creds_path.is_file() {
        let mode_ok = check_mode_0600(&creds_path).unwrap_or(false);
        checks.push(DoctorCheck {
            name: "credentials".into(),
            status: if mode_ok {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            detail: format!(
                "{} (mode 0600: {})",
                creds_path.display(),
                if mode_ok { "yes" } else { "no" }
            ),
            hint: if mode_ok {
                None
            } else {
                Some(format!("Run `chmod 600 {}`.", creds_path.display()))
            },
        });
    } else {
        checks.push(DoctorCheck {
            name: "credentials".into(),
            status: CheckStatus::Warn,
            detail: "credentials.env not initialized yet".into(),
            hint: Some(
                "Run `grimsel openhands` or `grimsel paseo` to auto-generate credentials.".into(),
            ),
        });
    }

    // 5. Ports & Grimsel Health
    let dbox_url = state
        .grimsel
        .as_ref()
        .map(|t| t.dbox_url.as_str())
        .unwrap_or("http://127.0.0.1:8080");
    let analyzer_url = state
        .grimsel
        .as_ref()
        .map(|t| t.analyzer_url.as_str())
        .unwrap_or("http://127.0.0.1:8081");
    let grimsel_up = check_health_once(client, &format!("{dbox_url}/v1/health"));
    let analyzer_up = check_health_once(client, &format!("{analyzer_url}/v1/analyzer/health"));
    checks.push(DoctorCheck {
        name: "grimsel_health".into(),
        status: if grimsel_up && analyzer_up {
            CheckStatus::Ok
        } else if state.grimsel.is_some() {
            CheckStatus::Fail
        } else {
            CheckStatus::Warn
        },
        detail: format!(
            "PDP ({dbox_url}): {}, Analyzer ({analyzer_url}): {}",
            if grimsel_up { "healthy" } else { "unreachable" },
            if analyzer_up {
                "healthy"
            } else {
                "unreachable"
            }
        ),
        hint: if grimsel_up && analyzer_up {
            None
        } else {
            Some("Start Grimsel with `grimsel openhands` or `grimsel paseo`.".into())
        },
    });

    if state.grimsel.is_none() {
        let mut busy = Vec::new();
        for p in [3000u16, 8000, 8080, 8081] {
            if !check_port_available(p) {
                busy.push(p.to_string());
            }
        }
        checks.push(DoctorCheck {
            name: "ports".into(),
            status: if busy.is_empty() {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            detail: if busy.is_empty() {
                "Default ports (3000, 8000, 8080, 8081) are free".into()
            } else {
                format!("Ports already in use on 127.0.0.1: {}", busy.join(", "))
            },
            hint: if busy.is_empty() {
                None
            } else {
                Some("Pass `--port`/`--grimsel-port`/`--gateway-port` or use `grimsel openhands attach`.".into())
            },
        });
    }

    // 6. Runtime manifest integrity (if installed)
    let current_rt = layout.runtime_current_link();
    if current_rt.exists() {
        match validate_runtime_bundle(&current_rt) {
            Ok(valid) => checks.push(DoctorCheck {
                name: "runtime_manifest".into(),
                status: CheckStatus::Ok,
                detail: format!(
                    "Grimsel Box runtime v{} valid (wrapper: {})",
                    valid.version,
                    valid.wrapper_path.display()
                ),
                hint: None,
            }),
            Err(err) => checks.push(DoctorCheck {
                name: "runtime_manifest".into(),
                status: CheckStatus::Fail,
                detail: err.to_string(),
                hint: Some("Reinstall runtime with `grimsel paseo`.".into()),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            name: "runtime_manifest".into(),
            status: CheckStatus::Warn,
            detail: "No local Grimsel Box runtime installed (only required for Paseo)".into(),
            hint: None,
        });
    }

    // 7. Paseo CLI & plugin presence
    match check_paseo_cli(runner) {
        Ok((ver, _)) => {
            let plugin_listed = runner
                .run("paseo", &["plugin", "list"], &[], None)
                .map(|o| o.success() && o.stdout.contains(PASEO_PLUGIN_ID))
                .unwrap_or(false);
            checks.push(DoctorCheck {
                name: "paseo".into(),
                status: CheckStatus::Ok,
                detail: format!(
                    "Paseo v{ver} available (plugin `{PASEO_PLUGIN_ID}` installed: {})",
                    if plugin_listed { "yes" } else { "no" }
                ),
                hint: if plugin_listed || state.paseo.is_none() {
                    None
                } else {
                    Some("Run `grimsel paseo` to reinstall and reload the plugin.".into())
                },
            });
        }
        Err(err) => checks.push(DoctorCheck {
            name: "paseo".into(),
            status: if state.paseo.is_some() {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            detail: err.to_string(),
            hint: Some("Install Paseo >= 0.21.4 if using Paseo integration.".into()),
        }),
    }

    let healthy = !checks.iter().any(|c| c.status == CheckStatus::Fail);
    Ok(DoctorReport { healthy, checks })
}

pub fn print_doctor(report: &DoctorReport, json_output: bool) -> Result<()> {
    if json_output {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    for check in &report.checks {
        let icon = match check.status {
            CheckStatus::Ok => "✓",
            CheckStatus::Warn => "!",
            CheckStatus::Fail => "✗",
        };
        println!("{icon} {:20} {}", check.name, check.detail);
        if let Some(ref hint) = check.hint {
            println!("  hint: {hint}");
        }
    }
    Ok(())
}

pub fn run_open(layout: &HomeLayout, runner: &dyn CommandRunner, no_open: bool) -> Result<String> {
    let state = OwnershipState::load(layout)?;
    let url = state
        .grimsel
        .as_ref()
        .map(|t| t.gateway_url.clone())
        .unwrap_or_else(|| "http://127.0.0.1:8000".to_string());
    println!("{url}");
    if !no_open {
        open_browser(runner, &url)?;
    }
    Ok(url)
}

pub fn run_upgrade(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    opts: &UpgradeOptions,
) -> Result<UpgradeReport> {
    let mut manifest = ReleaseManifest::load(opts.manifest.as_deref())?;
    if let Some(ref ver) = opts.version {
        manifest = manifest.with_version_override(ver);
    }

    let mut state = OwnershipState::load(layout)?;
    let from_version = state.installed_version.clone();

    // Validate older in-place OpenHands bind recovery BEFORE mutating any files or taking actions,
    // refusing ambiguous migrations and keeping the existing Compose file completely intact.
    let recovered_inplace_state_dir = if let Some(ref oh) = state.openhands
        && oh.mode == OpenHandsAttachMode::AttachLevelCInPlace
        && let Some(ref cf) = oh.compose_file
    {
        Some(recover_inplace_openhands_state_dir(oh, cf)?)
    } else {
        None
    };

    let snapshot = capture_upgrade_snapshot(layout, &state)?;
    let mut updated_stacks = Vec::new();
    let mut runtime_updated = false;

    if opts.dry_run {
        let starter_pack = inspect_starter_pack_upgrade(layout, client, &state)?;
        return Ok(UpgradeReport {
            from_version,
            to_version: manifest.version,
            backup_id: snapshot.id,
            updated_stacks,
            runtime_updated,
            starter_pack,
            dry_run: true,
        });
    }

    let env_file = layout.credentials_path();
    let has_managed_compose = state
        .grimsel
        .as_ref()
        .is_some_and(|g| g.managed_by_stack == "grimsel" && g.compose_file.is_some())
        || state
            .openhands
            .as_ref()
            .is_some_and(|oh| oh.compose_file.is_some());
    if has_managed_compose {
        // Ensure upgraded credentials.env contains non-empty GRIMSEL_ADMIN_KEY and
        // GRIMSEL_ANALYZER_API_TOKEN without rotating existing secrets.
        let _ = ensure_credentials(layout)?;
    }

    let starter_pack = evaluate_and_maybe_migrate_starter_pack(
        layout,
        client,
        &mut state,
        opts.upgrade_starter_pack,
    )?;

    layout.ensure_default_configs()?;

    // Re-render and apply managed stacks.
    if let Some(ref grimsel) = state.grimsel
        && grimsel.managed_by_stack == "grimsel"
        && let (Some(cf), Some(proj)) = (&grimsel.compose_file, &grimsel.project_name)
    {
        let yaml = render_grimsel_compose(&GrimselStackParams {
            layout,
            manifest: &manifest,
            local_images: opts.local || grimsel.local_images,
            grimsel_port: grimsel.grimsel_port,
            gateway_port: grimsel.gateway_port,
            analyzer_port: grimsel.analyzer_port,
        });
        write_atomic(cf, yaml.as_bytes(), Some(0o644))?;
        docker_compose_up(runner, proj, cf, &env_file)?;
        wait_for_health(
            client,
            "Grimsel",
            &format!("{}/v1/health", grimsel.dbox_url),
            opts.health_wait.timeout,
            opts.health_wait.poll_interval,
        )?;
        updated_stacks.push(cf.clone());
    }

    if let Some(ref oh) = state.openhands
        && let (Some(cf), Some(proj)) = (&oh.compose_file, &oh.project_name)
    {
        let include_grimsel = oh.include_grimsel.unwrap_or_else(|| {
            oh.mode == OpenHandsAttachMode::FullStack
                && state
                    .grimsel
                    .as_ref()
                    .map(|g| g.managed_by_stack.as_str())
                    != Some("grimsel")
        });
        let openhands_state_dir = if oh.mode == OpenHandsAttachMode::AttachLevelCInPlace {
            recovered_inplace_state_dir.clone()
        } else {
            oh.openhands_state_dir.clone().or_else(|| match oh.mode {
                OpenHandsAttachMode::AttachLevelB => {
                    Some(layout.root().join("data").join("openhands-backend-state"))
                }
                OpenHandsAttachMode::AttachLevelCParallel => {
                    Some(layout.root().join("data").join("openhands-parallel-state"))
                }
                _ => None,
            })
        };
        let grimsel_port = state
            .grimsel
            .as_ref()
            .map(|t| t.grimsel_port)
            .unwrap_or(8080);
        let gateway_port = state
            .grimsel
            .as_ref()
            .map(|t| t.gateway_port)
            .unwrap_or(8000);
        let analyzer_port = state
            .grimsel
            .as_ref()
            .map(|t| t.analyzer_port)
            .unwrap_or(8081);
        let yaml = render_openhands_compose(&OpenHandsStackParams {
            layout,
            manifest: &manifest,
            local_images: opts.local || oh.local_images,
            openhands_port: oh.port.unwrap_or(3000),
            grimsel_port,
            gateway_port,
            analyzer_port,
            include_grimsel,
            openhands_state_dir: openhands_state_dir.clone(),
            service_suffix: match oh.mode {
                OpenHandsAttachMode::AttachLevelCParallel => Some("parallel"),
                OpenHandsAttachMode::AttachLevelB => Some("backend"),
                OpenHandsAttachMode::AttachLevelCInPlace => Some("inplace"),
                _ => None,
            },
        });
        write_atomic(cf, yaml.as_bytes(), Some(0o644))?;
        docker_compose_up(runner, proj, cf, &env_file)?;
        if include_grimsel && let Some(ref grimsel) = state.grimsel {
            wait_for_health(
                client,
                "Grimsel",
                &format!("{}/v1/health", grimsel.dbox_url),
                opts.health_wait.timeout,
                opts.health_wait.poll_interval,
            )?;
        }
        wait_for_health(
            client,
            "OpenHands",
            &format!("{}/health", oh.url.trim_end_matches('/')),
            opts.health_wait.timeout,
            opts.health_wait.poll_interval,
        )?;
        updated_stacks.push(cf.clone());
    }
    if let Some(recovered_dir) = recovered_inplace_state_dir
        && let Some(ref mut oh) = state.openhands
    {
        oh.openhands_state_dir = Some(recovered_dir);
    }

    // Upgrade Paseo runtime if installed and a new bundle is provided or the platform runtime's
    // version changed in the manifest. Read the saved pairing file directly and update ONLY the
    // two runtime paths so external PDP endpoints and credentials are never overwritten.
    let target_runtime_version = current_runtime_platform_key()
        .ok()
        .and_then(|key| manifest.runtime_for_platform(&key).ok())
        .map(|art| art.version.clone())
        .unwrap_or_else(|| manifest.version.clone());

    let mut pending_pairing_commit: Option<(PathBuf, Option<String>, PaseoPairingFile)> = None;
    if let Some(ref mut paseo) = state.paseo
        && (opts.runtime_bundle.is_some() || paseo.runtime_version != target_runtime_version)
    {
        let rt = install_runtime_bundle(
            layout,
            runner,
            client,
            &manifest,
            opts.runtime_bundle.as_deref(),
        )?;
        paseo.runtime_version = rt.version;
        paseo.runtime_dir = rt.bundle_dir;
        paseo.runtime_manifest_path = rt.manifest_path.clone();
        paseo.wrapper_path = rt.wrapper_path.clone();

        let pairing_path = if paseo.pairing_file.as_os_str().is_empty() {
            layout.paseo_pairing_path()
        } else {
            paseo.pairing_file.clone()
        };
        let prev_pairing_raw = fs::read_to_string(&pairing_path).ok();

        let updated_pairing = if let Some(mut existing) = load_paseo_pairing(&pairing_path)? {
            existing.runtime_manifest_path = rt.manifest_path.to_string_lossy().into_owned();
            existing.wrapper_path = rt.wrapper_path.to_string_lossy().into_owned();
            existing
        } else if let Ok(Some(creds)) = crate::credentials::load_credentials(layout) {
            let dbox_url = state
                .grimsel
                .as_ref()
                .map(|t| t.dbox_url.clone())
                .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
            let web_console_url = state
                .grimsel
                .as_ref()
                .map(|t| t.gateway_url.clone())
                .unwrap_or_else(|| "http://127.0.0.1:8000".to_string());
            PaseoPairingFile {
                schema_version: PAIRING_SCHEMA_VERSION,
                dbox_url,
                web_console_url,
                admin_key: Some(creds.admin_key().to_string()),
                admin_token: creds.admin_token,
                runtime_manifest_path: rt.manifest_path.to_string_lossy().into_owned(),
                wrapper_path: rt.wrapper_path.to_string_lossy().into_owned(),
            }
        } else {
            return Err(CliError::Validation(format!(
                "Paseo pairing file {} is missing and no local credentials exist to reconstruct it; re-run `grimsel paseo` to re-pair",
                pairing_path.display()
            )));
        };

        pending_pairing_commit = Some((pairing_path, prev_pairing_raw, updated_pairing));
        runtime_updated = true;
    }

    state.installed_version = manifest.version.clone();
    state.last_backup_id = Some(snapshot.id.clone());

    if let Some((pairing_path, prev_pairing_raw, updated_pairing)) = pending_pairing_commit {
        write_paseo_pairing_at(&pairing_path, &updated_pairing)?;
        if let Err(err) = state.save(layout) {
            if let Some(prev) = prev_pairing_raw {
                let _ = write_atomic(&pairing_path, prev.as_bytes(), Some(0o600));
            }
            return Err(err);
        }
    } else {
        state.save(layout)?;
    }

    Ok(UpgradeReport {
        from_version,
        to_version: manifest.version,
        backup_id: snapshot.id,
        updated_stacks,
        runtime_updated,
        starter_pack,
        dry_run: false,
    })
}

fn parse_openhands_binds_from_compose_yaml(yaml: &str) -> Vec<PathBuf> {
    let mut raw_specs = Vec::new();
    for line in yaml.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("- ") else {
            continue;
        };
        let mut spec = rest.trim();
        if (spec.starts_with('"') && spec.ends_with('"') && spec.len() >= 2)
            || (spec.starts_with('\'') && spec.ends_with('\'') && spec.len() >= 2)
        {
            spec = &spec[1..spec.len() - 1];
        }
        let unescaped = spec.replace("\\\"", "\"").replace("\\\\", "\\");
        if unescaped.contains(":/.openhands") {
            raw_specs.push(unescaped);
        }
    }
    extract_openhands_state_binds(&raw_specs)
}

fn recover_inplace_openhands_state_dir(
    oh: &OpenHandsState,
    compose_path: &Path,
) -> Result<PathBuf> {
    if let Some(ref dir) = oh.openhands_state_dir
        && !dir.as_os_str().is_empty()
    {
        return Ok(dir.clone());
    }

    if compose_path.is_file() {
        let yaml = fs::read_to_string(compose_path)?;
        let found = parse_openhands_binds_from_compose_yaml(&yaml);
        if found.len() > 1 {
            return Err(CliError::Validation(format!(
                "ambiguous in-place OpenHands upgrade: multiple distinct /.openhands bind mounts found in {}; preserving existing Compose file untouched",
                compose_path.display()
            )));
        }
        if let Some(dir) = found.into_iter().next() {
            return Ok(dir);
        }
    }

    if let Some(ref backup_path) = oh.backup_file
        && backup_path.is_file()
        && let Ok(raw) = fs::read_to_string(backup_path)
        && let Ok(snapshot) = serde_json::from_str::<BackupSnapshot>(&raw)
    {
        if let Some(ref container) = snapshot.inplace_container {
            let found = extract_openhands_state_binds(&container.binds);
            if found.len() > 1 {
                return Err(CliError::Validation(format!(
                    "ambiguous in-place OpenHands upgrade: multiple distinct /.openhands bind mounts recorded in backup {}; preserving existing Compose file untouched",
                    backup_path.display()
                )));
            }
            if let Some(dir) = found.into_iter().next() {
                return Ok(dir);
            }
        }
        let mut snap_found = Vec::new();
        for content in snapshot.compose_files.values() {
            for dir in parse_openhands_binds_from_compose_yaml(content) {
                if !snap_found.contains(&dir) {
                    snap_found.push(dir);
                }
            }
        }
        if snap_found.len() > 1 {
            return Err(CliError::Validation(format!(
                "ambiguous in-place OpenHands upgrade: multiple distinct /.openhands bind mounts recorded in backup Compose snapshots {}; preserving existing Compose file untouched",
                backup_path.display()
            )));
        }
        if let Some(dir) = snap_found.into_iter().next() {
            return Ok(dir);
        }
    }

    Err(CliError::Validation(format!(
        "cannot safely migrate older in-place OpenHands installation without a recorded `openhands_state_dir` or an unambiguous `/.openhands` bind mount in {} or its backup snapshot; existing Compose file was preserved untouched",
        compose_path.display()
    )))
}

fn infer_policy_doc_meta(filename: &str) -> (String, PolicyLayer, i32) {
    let stem = filename.strip_suffix(".dw").unwrap_or(filename).to_string();
    let lower = stem.to_ascii_lowercase();
    let layer = if lower.starts_with("global-") || lower.starts_with("00-global") {
        PolicyLayer::Global
    } else if lower.contains("role-") {
        PolicyLayer::Role
    } else if lower.contains("workspace-") {
        PolicyLayer::Workspace
    } else if lower.contains("resource-") {
        PolicyLayer::Resource
    } else {
        PolicyLayer::Global
    };
    let priority = stem
        .split_once('-')
        .and_then(|(prefix, _)| prefix.parse::<i32>().ok())
        .unwrap_or(0);
    (stem, layer, priority)
}

fn short_hash(hash: &str) -> &str {
    &hash[..hash.len().min(12)]
}

struct LiveStarterInspection {
    target: GovernanceTarget,
    registry_generation: u64,
    policy_generation: u64,
    registry_matches_target: bool,
    policies_match_target: bool,
    has_live_customizations: bool,
    diff_lines: Vec<String>,
}

fn inspect_live_pdp_starter_state(
    layout: &HomeLayout,
    client: &dyn HttpClient,
    state: &OwnershipState,
    recorded: Option<&crate::paths::StarterPackMetadata>,
) -> Option<LiveStarterInspection> {
    let grimsel = state.grimsel.as_ref()?;
    let admin_token = resolve_admin_token(None, layout)?;
    let target = GovernanceTarget {
        base_url: grimsel.dbox_url.trim_end_matches('/').to_string(),
        admin_token: Some(admin_token),
    };

    let live_reg = registry_get(client, &target).ok()?;
    let live_pols = policy_list(client, &target).ok()?;

    let target_reg = RegistryConfig::from_toml_str(DEFAULT_REGISTRY_TOML).ok()?;
    let registry_matches_target = live_reg.registry == target_reg;
    let disk_reg_parsed = fs::read_to_string(layout.registry_path())
        .ok()
        .and_then(|raw| RegistryConfig::from_toml_str(&raw).ok());
    let live_reg_matches_disk = disk_reg_parsed
        .as_ref()
        .is_some_and(|disk_cfg| *disk_cfg == live_reg.registry);

    let mut target_docs: BTreeMap<String, &str> = BTreeMap::new();
    for (name, src) in DEFAULT_POLICY_FILES {
        let (doc_id, _, _) = infer_policy_doc_meta(name);
        target_docs.insert(doc_id, *src);
    }

    let mut live_doc_sources: BTreeMap<String, String> = BTreeMap::new();
    for summary in &live_pols.documents {
        if let Ok(detail) = policy_get(client, &target, &summary.id) {
            live_doc_sources.insert(summary.id.clone(), detail.source);
        }
    }

    let mut policies_match_target = live_doc_sources.len() == target_docs.len();
    let mut has_live_customizations = false;
    let mut diff_lines = Vec::new();

    if !registry_matches_target {
        diff_lines.push(format!(
            "live PDP registry (gen {}): differs from starter pack v{STARTER_MODEL_PACK_VERSION}",
            live_reg.generation
        ));
        if !live_reg_matches_disk {
            has_live_customizations = true;
        }
    }

    for (doc_id, target_src) in &target_docs {
        match live_doc_sources.get(doc_id) {
            None => {
                policies_match_target = false;
                diff_lines.push(format!(
                    "live PDP policy `{doc_id}`: missing (added in starter pack v{STARTER_MODEL_PACK_VERSION})"
                ));
            }
            Some(live_src) => {
                if live_src != target_src {
                    policies_match_target = false;
                    let live_hash = compute_sha256_hex(live_src.as_bytes());
                    let filename = format!("{doc_id}.dw");
                    let matches_recorded = recorded
                        .and_then(|r| r.policies_sha256.get(&filename))
                        .is_some_and(|h| h == &live_hash);
                    let disk_src = fs::read_to_string(layout.policies_dir().join(&filename)).ok();
                    let matches_disk = disk_src.as_deref() == Some(live_src.as_str());
                    if !matches_recorded && !matches_disk {
                        has_live_customizations = true;
                    }
                    diff_lines.push(format!(
                        "live PDP policy `{doc_id}`: differs from starter pack v{STARTER_MODEL_PACK_VERSION} (live {} vs target {})",
                        short_hash(&live_hash),
                        short_hash(&compute_sha256_hex(target_src.as_bytes()))
                    ));
                }
            }
        }
    }

    for live_id in live_doc_sources.keys() {
        if !target_docs.contains_key(live_id) {
            policies_match_target = false;
            let filename = format!("{live_id}.dw");
            let was_stock_old = recorded.is_some_and(|r| r.policies_sha256.contains_key(&filename));
            if !was_stock_old {
                has_live_customizations = true;
                diff_lines.push(format!(
                    "live PDP policy `{live_id}`: custom operator document (preserved)"
                ));
            }
        }
    }

    Some(LiveStarterInspection {
        target,
        registry_generation: live_reg.generation,
        policy_generation: live_pols.generation,
        registry_matches_target,
        policies_match_target,
        has_live_customizations,
        diff_lines,
    })
}

fn inspect_starter_pack_upgrade(
    layout: &HomeLayout,
    client: &dyn HttpClient,
    state: &OwnershipState,
) -> Result<StarterPackUpgradeReport> {
    let target = current_starter_pack_metadata();
    let recorded = state
        .starter_pack
        .clone()
        .or_else(|| layout.load_starter_pack_metadata().ok().flatten());
    let disk = layout.inspect_local_starter_files()?;

    let has_local_files = disk.registry_sha256.is_some() || !disk.policies_sha256.is_empty();
    let disk_matches_target = !has_local_files
        || (disk.registry_sha256.as_deref() == Some(target.registry_sha256.as_str())
            && disk.policies_sha256 == target.policies_sha256);
    let disk_matches_recorded = recorded.as_ref().is_some_and(|rec| {
        disk.registry_sha256.as_deref() == Some(rec.registry_sha256.as_str())
            && disk.policies_sha256 == rec.policies_sha256
    });

    let mut diff_lines = Vec::new();
    if has_local_files {
        match disk.registry_sha256.as_deref() {
            Some(actual) if actual != target.registry_sha256 => {
                diff_lines.push(format!(
                    "config/registry.toml: {} -> {} (starter pack v{})",
                    short_hash(actual),
                    short_hash(&target.registry_sha256),
                    target.pack_version
                ));
            }
            None => {
                diff_lines.push("config/registry.toml: missing on disk".to_string());
            }
            _ => {}
        }
        for (name, target_hash) in &target.policies_sha256 {
            match disk.policies_sha256.get(name) {
                None => {
                    diff_lines.push(format!(
                        "config/policies/{name}: added in starter pack v{}",
                        target.pack_version
                    ));
                }
                Some(actual) if actual != target_hash => {
                    diff_lines.push(format!(
                        "config/policies/{name}: {} -> {}",
                        short_hash(actual),
                        short_hash(target_hash)
                    ));
                }
                _ => {}
            }
        }
        for name in disk.policies_sha256.keys() {
            if !target.policies_sha256.contains_key(name) {
                diff_lines.push(format!(
                    "config/policies/{name}: custom operator policy (preserved)"
                ));
            }
        }
    }

    let live = inspect_live_pdp_starter_state(layout, client, state, recorded.as_ref());
    if let Some(ref live_info) = live {
        diff_lines.extend(live_info.diff_lines.clone());
    }

    let live_matches_target = live
        .as_ref()
        .map(|l| l.registry_matches_target && l.policies_match_target)
        .unwrap_or(true);
    let up_to_date = disk_matches_target && live_matches_target;

    let customized = if up_to_date {
        false
    } else if live.as_ref().is_some_and(|l| l.has_live_customizations) {
        true
    } else if has_local_files {
        if recorded.is_some() {
            !disk_matches_recorded
        } else {
            true
        }
    } else {
        false
    };

    let guidance = if up_to_date {
        None
    } else if customized {
        Some(
            "Operator customizations detected; stock starter model files and live PDP documents were preserved untouched. Review the diff and apply selected changes via `grimsel registry apply` or `grimsel policy put`."
                .to_string(),
        )
    } else {
        Some(
            "Installed starter model pack is outdated; re-run `grimsel upgrade --upgrade-starter-pack` to apply the generation-checked starter pack migration."
                .to_string(),
        )
    };

    Ok(StarterPackUpgradeReport {
        pack_version: target.pack_version,
        installed_pack_version: recorded.as_ref().map(|r| r.pack_version.clone()),
        installed_digest: disk
            .combined_sha256
            .or_else(|| recorded.as_ref().map(|r| r.combined_sha256.clone())),
        target_digest: target.combined_sha256,
        up_to_date,
        customized,
        migrated: false,
        live_registry_generation: live.as_ref().map(|l| l.registry_generation),
        live_policy_generation: live.as_ref().map(|l| l.policy_generation),
        diff_lines,
        guidance,
    })
}

fn evaluate_and_maybe_migrate_starter_pack(
    layout: &HomeLayout,
    client: &dyn HttpClient,
    state: &mut OwnershipState,
    apply_migration: bool,
) -> Result<StarterPackUpgradeReport> {
    let mut report = inspect_starter_pack_upgrade(layout, client, state)?;
    let target_meta = current_starter_pack_metadata();

    if report.up_to_date {
        if state.starter_pack.is_none()
            && layout.registry_path().is_file()
            && layout.policies_dir().is_dir()
        {
            let _ = layout.save_starter_pack_metadata(&target_meta);
            state.starter_pack = Some(target_meta);
        }
        return Ok(report);
    }

    if !apply_migration {
        return Ok(report);
    }

    if report.customized {
        return Err(CliError::Validation(format!(
            "refusing --upgrade-starter-pack because operator customizations were detected; local files and live PDP state were preserved untouched (diff: {})",
            report.diff_lines.join("; ")
        )));
    }

    // Apply generation-checked migration to live PDP first (if reachable) so a competing
    // generation conflict aborts cleanly before rewriting local stock files.
    let recorded = state
        .starter_pack
        .clone()
        .or_else(|| layout.load_starter_pack_metadata().ok().flatten());
    if let Some(live) = inspect_live_pdp_starter_state(layout, client, state, recorded.as_ref()) {
        if !live.registry_matches_target {
            let reg_req = serde_json::json!({
                "toml": DEFAULT_REGISTRY_TOML,
                "expected_generation": live.registry_generation,
                "author": "grimsel-upgrade",
                "comment": format!("upgrade starter model pack to v{STARTER_MODEL_PACK_VERSION}"),
            });
            let reg_url = format!("{}/v1/registry", live.target.base_url);
            let resp = client.put_json(&reg_url, &reg_req, live.target.bearer())?;
            if !resp.is_success() {
                return Err(CliError::Http(format!(
                    "generation-checked registry upgrade failed (HTTP {}, expected_generation={}): {}",
                    resp.status, live.registry_generation, resp.body
                )));
            }
            report.live_registry_generation = Some(live.registry_generation + 1);
        }

        if !live.policies_match_target {
            let mut next_gen = live.policy_generation;
            let tmp_dir = layout.config_dir().join(".starter-upgrade-staging");
            fs::create_dir_all(&tmp_dir)?;
            let migrate_res: Result<()> = (|| {
                for (filename, content) in DEFAULT_POLICY_FILES {
                    let (doc_id, layer, priority) = infer_policy_doc_meta(filename);
                    let staged_file = tmp_dir.join(filename);
                    write_atomic(&staged_file, content.as_bytes(), Some(0o644))?;
                    let put_resp = policy_put(
                        client,
                        &live.target,
                        &PolicyPutOptions {
                            doc_id,
                            file: staged_file,
                            layer,
                            priority,
                            description: None,
                            disabled: false,
                            roles: Vec::new(),
                            workspaces: Vec::new(),
                            resource_tags: Vec::new(),
                            expected_generation: Some(next_gen),
                            author: Some("grimsel-upgrade".to_string()),
                            comment: Some(format!(
                                "upgrade starter model pack to v{STARTER_MODEL_PACK_VERSION}"
                            )),
                        },
                    )?;
                    next_gen = put_resp.generation;
                }
                Ok(())
            })();
            let _ = fs::remove_dir_all(&tmp_dir);
            migrate_res?;
            report.live_policy_generation = Some(next_gen);
        }
    }

    let updated_meta = layout.write_stock_starter_pack()?;
    state.starter_pack = Some(updated_meta.clone());
    report.installed_pack_version = Some(updated_meta.pack_version);
    report.installed_digest = Some(updated_meta.combined_sha256);
    report.migrated = true;
    report.up_to_date = true;
    report.guidance = Some(format!(
        "Starter model pack upgraded cleanly to v{STARTER_MODEL_PACK_VERSION}."
    ));
    Ok(report)
}

pub fn run_rollback(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    opts: &RollbackOptions,
) -> Result<RollbackReport> {
    let (_path, snapshot) = load_backup_snapshot(layout, opts.snapshot.as_deref())?;
    let mut actions = Vec::new();
    let env_file = layout.credentials_path();

    match snapshot.kind {
        BackupKind::Upgrade => {
            for (path_str, content) in &snapshot.compose_files {
                let p = PathBuf::from(path_str);
                if !opts.dry_run {
                    write_atomic(&p, content.as_bytes(), Some(0o644))?;
                }
                actions.push(format!("Restored Compose file {}.", p.display()));
            }
            if let Some(ref target) = snapshot.runtime_symlink_target {
                if !opts.dry_run {
                    atomic_update_current_symlink(&layout.runtimes_dir(), target)?;
                }
                actions.push(format!("Restored runtime `current` symlink -> `{target}`."));
            }
            if !opts.dry_run {
                if let Some(ref grimsel) = snapshot.state_before.grimsel
                    && grimsel.managed_by_stack == "grimsel"
                    && let (Some(cf), Some(proj)) = (&grimsel.compose_file, &grimsel.project_name)
                {
                    docker_compose_up(runner, proj, cf, &env_file)?;
                    actions.push(format!("Restarted Grimsel stack `{proj}`."));
                }
                if let Some(ref oh) = snapshot.state_before.openhands
                    && let (Some(cf), Some(proj)) = (&oh.compose_file, &oh.project_name)
                {
                    docker_compose_up(runner, proj, cf, &env_file)?;
                    actions.push(format!("Restarted OpenHands stack `{proj}`."));
                }
                if let Some((ref pairing_path, ref raw_pairing)) = snapshot.paseo_pairing_file {
                    write_atomic(pairing_path, raw_pairing.as_bytes(), Some(0o600))?;
                    actions.push(format!(
                        "Restored Paseo pairing file {}.",
                        pairing_path.display()
                    ));
                } else if let Some(ref paseo) = snapshot.state_before.paseo
                    && let Ok(Some(creds)) = crate::credentials::load_credentials(layout)
                {
                    let dbox_url = snapshot
                        .state_before
                        .grimsel
                        .as_ref()
                        .map(|t| t.dbox_url.clone())
                        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
                    let web_console_url = snapshot
                        .state_before
                        .grimsel
                        .as_ref()
                        .map(|t| t.gateway_url.clone())
                        .unwrap_or_else(|| "http://127.0.0.1:8000".to_string());
                    let pairing = PaseoPairingFile {
                        schema_version: PAIRING_SCHEMA_VERSION,
                        dbox_url,
                        web_console_url,
                        admin_key: Some(creds.admin_key().to_string()),
                        admin_token: creds.admin_token,
                        runtime_manifest_path: paseo
                            .runtime_manifest_path
                            .to_string_lossy()
                            .into_owned(),
                        wrapper_path: paseo.wrapper_path.to_string_lossy().into_owned(),
                    };
                    write_paseo_pairing(layout, &pairing)?;
                }
                snapshot.state_before.save(layout)?;
            }
        }
        BackupKind::OpenHandsInPlace => {
            let current_state = OwnershipState::load(layout)?;
            if let Some(ref oh) = current_state.openhands
                && let (Some(cf), Some(proj)) = (&oh.compose_file, &oh.project_name)
            {
                if !opts.dry_run {
                    docker_compose_down(runner, proj, cf, &env_file)?;
                }
                actions.push(format!("Stopped Grimsel in-place stack `{proj}`."));
            }
            if let Some(ref orig) = snapshot.inplace_container {
                if !opts.dry_run {
                    let out = runner.run("docker", &["start", &orig.container_id], &[], None)?;
                    if !out.success() {
                        return Err(CliError::CommandFailed {
                            cmd: format!("docker start {}", orig.container_id),
                            code: out.status_code,
                            stderr: out.stderr,
                        });
                    }
                }
                actions.push(format!(
                    "Restarted original container `{}` ({}).",
                    orig.container_name, orig.container_id
                ));
            }
            if !opts.dry_run {
                snapshot.state_before.save(layout)?;
            }
        }
    }

    Ok(RollbackReport {
        snapshot_id: snapshot.id,
        kind: snapshot.kind,
        restored_version: snapshot.state_before.installed_version,
        actions,
        dry_run: opts.dry_run,
    })
}
