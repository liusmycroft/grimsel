use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::compose::{
    GrimselStackParams, OpenHandsStackParams, render_grimsel_compose, render_openhands_compose,
};
use crate::credentials::check_mode_0600;
use crate::embedded;
use crate::error::{CliError, Result};
use crate::http_client::{HttpClient, check_health_once, wait_for_health};
use crate::manifest::ReleaseManifest;
use crate::openhands::HealthWaitConfig;
use crate::paseo::{
    PAIRING_SCHEMA_VERSION, PASEO_PLUGIN_ID, PaseoPairingFile, atomic_update_current_symlink,
    install_runtime_bundle, validate_runtime_bundle, write_paseo_pairing,
};
use crate::paths::{HomeLayout, write_atomic};
use crate::state::{
    BackupKind, OpenHandsAttachMode, OwnershipState, capture_upgrade_snapshot, load_backup_snapshot,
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
    pub dry_run: bool,
    pub health_wait: HealthWaitConfig,
}

#[derive(Debug, Clone)]
pub struct UpgradeReport {
    pub from_version: String,
    pub to_version: String,
    pub backup_id: String,
    pub updated_stacks: Vec<PathBuf>,
    pub runtime_updated: bool,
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
    let snapshot = capture_upgrade_snapshot(layout, &state)?;
    let mut updated_stacks = Vec::new();
    let mut runtime_updated = false;

    if opts.dry_run {
        return Ok(UpgradeReport {
            from_version,
            to_version: manifest.version,
            backup_id: snapshot.id,
            updated_stacks,
            runtime_updated,
            dry_run: true,
        });
    }

    let env_file = layout.credentials_path();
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
        let include_grimsel = oh.mode == OpenHandsAttachMode::FullStack;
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
            openhands_state_dir: None,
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

    // Upgrade Paseo runtime if installed and a new bundle is provided or version changed.
    if let Some(ref mut paseo) = state.paseo
        && (opts.runtime_bundle.is_some() || paseo.runtime_version != manifest.version)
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
        if let Ok(Some(creds)) = crate::credentials::load_credentials(layout) {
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
            let pairing = PaseoPairingFile {
                schema_version: PAIRING_SCHEMA_VERSION,
                dbox_url,
                web_console_url,
                admin_token: creds.admin_token,
                runtime_manifest_path: rt.manifest_path.to_string_lossy().into_owned(),
                wrapper_path: rt.wrapper_path.to_string_lossy().into_owned(),
            };
            write_paseo_pairing(layout, &pairing)?;
        }
        runtime_updated = true;
    }

    state.installed_version = manifest.version.clone();
    state.last_backup_id = Some(snapshot.id.clone());
    state.save(layout)?;

    Ok(UpgradeReport {
        from_version,
        to_version: manifest.version,
        backup_id: snapshot.id,
        updated_stacks,
        runtime_updated,
        dry_run: false,
    })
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
                if let Some(ref paseo) = snapshot.state_before.paseo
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
