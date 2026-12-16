use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use dbox_cli::error::Result;
use dbox_cli::http_client::UreqHttpClient;
use dbox_cli::lifecycle::{
    RollbackOptions, UpgradeOptions, collect_status, print_doctor, print_status, run_doctor,
    run_open, run_rollback, run_upgrade,
};
use dbox_cli::openhands::{
    DetachOptions, HealthWaitConfig, OpenHandsAttachOptions, OpenHandsInstallOptions,
    print_openhands_install_summary, run_openhands_attach, run_openhands_detach,
    run_openhands_install,
};
use dbox_cli::paseo::{
    PaseoInstallOptions, print_paseo_install_summary, run_paseo_detach, run_paseo_install,
};
use dbox_cli::paths::HomeLayout;
use dbox_cli::sys::RealCommandRunner;

#[derive(Debug, Parser)]
#[command(
    name = "grimsel",
    version,
    about = "Unified installer and lifecycle CLI for Grimsel (OpenHands and Paseo)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Install & start turnkey Grimsel + OpenHands stack, or attach/detach existing OpenHands
    Openhands(OpenHandsCommand),

    /// Pair Grimsel + Grimsel Box runtime with Paseo, or detach
    Paseo(PaseoCommand),

    /// Show health and integration status of Grimsel, OpenHands, and Paseo
    Status {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Run diagnostics on Docker, isolation readiness, ports, Grimsel, runtime manifest, and Paseo
    Doctor {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Print and open the Grimsel Web Console URL
    Open {
        /// Print URL without launching a browser
        #[arg(long)]
        no_open: bool,
    },

    /// Manifest-driven upgrade with automatic state snapshot for rollback
    Upgrade {
        /// External release-manifest.json path
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Target release version tag override (e.g. 0.2.0)
        #[arg(long)]
        version: Option<String>,
        /// Optional local Grimsel Box runtime bundle (.tar.gz or directory)
        #[arg(long)]
        runtime_bundle: Option<PathBuf>,
        /// Use local `:local` image tags instead of ghcr.io/liusmycroft/*
        #[arg(long)]
        local: bool,
        /// Preview upgrade and capture snapshot without restarting stacks
        #[arg(long)]
        dry_run: bool,
    },

    /// Restore a previous upgrade or OpenHands --in-place snapshot
    Rollback {
        /// Specific backup snapshot ID (defaults to most recent)
        #[arg(long)]
        snapshot: Option<String>,
        /// Preview rollback actions without modifying state or containers
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
struct OpenHandsCommand {
    #[command(subcommand)]
    action: Option<OpenHandsSubcommand>,

    /// OpenHands UI port on 127.0.0.1
    #[arg(long, default_value_t = 3000)]
    port: u16,

    /// Grimsel PDP (`dbox-server`) port on 127.0.0.1
    #[arg(long, default_value_t = 8080)]
    grimsel_port: u16,

    /// Grimsel Web Console Gateway port on 127.0.0.1
    #[arg(long, default_value_t = 8000)]
    gateway_port: u16,

    /// Grimsel Analyzer port on 127.0.0.1
    #[arg(long, default_value_t = 8081)]
    analyzer_port: u16,

    /// External release-manifest.json path
    #[arg(long)]
    manifest: Option<PathBuf>,

    /// Use local `:local` image tags instead of ghcr.io/liusmycroft/*
    #[arg(long)]
    local: bool,

    /// Do not automatically open OpenHands in the default browser
    #[arg(long)]
    no_open: bool,

    /// Materialize stack files without starting containers
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Subcommand)]
enum OpenHandsSubcommand {
    /// Attach Grimsel to an existing OpenHands instance or Kubernetes cluster
    Attach {
        /// Existing OpenHands base URL (e.g. http://127.0.0.1:3000)
        #[arg(long)]
        url: Option<String>,

        /// Level C only: perform controlled in-place switch with backup and auto-rollback
        #[arg(long)]
        in_place: bool,

        /// Generate Kubernetes manifests and run `kubectl --dry-run=server` admission verification
        #[arg(long)]
        kubernetes: bool,

        /// Target Kubernetes namespace (used with --kubernetes)
        #[arg(long, default_value = "grimsel")]
        namespace: String,

        /// Grimsel PDP port on 127.0.0.1
        #[arg(long, default_value_t = 8080)]
        grimsel_port: u16,

        /// Grimsel Gateway port on 127.0.0.1
        #[arg(long, default_value_t = 8000)]
        gateway_port: u16,

        /// Grimsel Analyzer port on 127.0.0.1
        #[arg(long, default_value_t = 8081)]
        analyzer_port: u16,

        /// External release-manifest.json path
        #[arg(long)]
        manifest: Option<PathBuf>,

        /// Use local `:local` image tags
        #[arg(long)]
        local: bool,

        /// Preview without mutating containers or remote APIs
        #[arg(long)]
        dry_run: bool,
    },

    /// Losslessly remove Grimsel-owned OpenHands artifacts (keeps user data intact)
    Detach {
        /// Also remove shared Grimsel control plane when no other host integration remains attached
        #[arg(long)]
        remove_grimsel: bool,

        /// Preview detach actions without modifying files or containers
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
struct PaseoCommand {
    #[command(subcommand)]
    action: Option<PaseoSubcommand>,

    /// Existing Grimsel PDP URL (defaults to reusing or starting local Grimsel)
    #[arg(long)]
    grimsel_url: Option<String>,

    /// Local Grimsel PDP port if starting Grimsel
    #[arg(long, default_value_t = 8080)]
    grimsel_port: u16,

    /// Local Grimsel Gateway port if starting Grimsel
    #[arg(long, default_value_t = 8000)]
    gateway_port: u16,

    /// Local Grimsel Analyzer port if starting Grimsel
    #[arg(long, default_value_t = 8081)]
    analyzer_port: u16,

    /// Local Grimsel Box runtime bundle (.tar.gz archive or unpacked directory)
    #[arg(long)]
    runtime_bundle: Option<PathBuf>,

    /// Local Paseo plugin directory or archive path
    #[arg(long)]
    plugin_source: Option<PathBuf>,

    /// External release-manifest.json path
    #[arg(long)]
    manifest: Option<PathBuf>,

    /// Use local `:local` image tags if starting Grimsel
    #[arg(long)]
    local: bool,

    /// Preview without installing runtime, writing pairing file, or calling Paseo CLI
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Subcommand)]
enum PaseoSubcommand {
    /// Losslessly remove Grimsel-owned Paseo plugin, pairing file, and runtime bundle
    Detach {
        /// Also remove shared Grimsel control plane when no other host integration remains attached
        #[arg(long)]
        remove_grimsel: bool,

        /// Preview detach actions without modifying files or containers
        #[arg(long)]
        dry_run: bool,
    },
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let layout = HomeLayout::resolve()?;
    let runner = RealCommandRunner;
    let client = UreqHttpClient::new();

    match cli.command {
        Commands::Openhands(cmd) => match cmd.action {
            None => {
                let report = run_openhands_install(
                    &layout,
                    &runner,
                    &client,
                    &OpenHandsInstallOptions {
                        port: cmd.port,
                        grimsel_port: cmd.grimsel_port,
                        gateway_port: cmd.gateway_port,
                        analyzer_port: cmd.analyzer_port,
                        manifest: cmd.manifest,
                        local: cmd.local,
                        no_open: cmd.no_open,
                        dry_run: cmd.dry_run,
                        health_wait: HealthWaitConfig::default(),
                    },
                )?;
                print_openhands_install_summary(&report);
            }
            Some(OpenHandsSubcommand::Attach {
                url,
                in_place,
                kubernetes,
                namespace,
                grimsel_port,
                gateway_port,
                analyzer_port,
                manifest,
                local,
                dry_run,
            }) => {
                let report = run_openhands_attach(
                    &layout,
                    &runner,
                    &client,
                    &OpenHandsAttachOptions {
                        url,
                        in_place,
                        kubernetes,
                        namespace,
                        grimsel_port,
                        gateway_port,
                        analyzer_port,
                        manifest,
                        local,
                        dry_run,
                        health_wait: HealthWaitConfig::default(),
                    },
                )?;
                println!("✓ OpenHands attach mode: {:?}", report.mode);
                if let Some(ref u) = report.grimsel_openhands_url {
                    println!("  Grimsel OpenHands: {u}");
                }
                if let Some(ref gw) = report.gateway_url {
                    println!("  Grimsel Console:   {gw}");
                }
                if let Some(ref pf) = report.pairing_file {
                    println!("  Pairing file:      {}", pf.display());
                }
                if let Some(ref bf) = report.backup_file {
                    println!("  Backup snapshot:   {}", bf.display());
                }
                if let Some(ref kd) = report.k8s_dir {
                    println!("  K8s manifests:     {}", kd.display());
                }
                if let Some(ref adm) = report.admission_report {
                    println!(
                        "  K8s admission:     {} (hostUsers=false: {}, procMount=Unmasked: {}, seccomp=Unconfined: {})",
                        if adm.passed { "PASSED" } else { "FAILED" },
                        adm.host_users_false_ok,
                        adm.proc_mount_unmasked_ok,
                        adm.seccomp_unconfined_ok
                    );
                }
                for note in &report.notes {
                    println!("  note: {note}");
                }
            }
            Some(OpenHandsSubcommand::Detach {
                remove_grimsel,
                dry_run,
            }) => {
                let report = run_openhands_detach(
                    &layout,
                    &runner,
                    &client,
                    &DetachOptions {
                        remove_grimsel,
                        dry_run,
                    },
                )?;
                for action in &report.actions {
                    println!("✓ {action}");
                }
                if let Some(ref reason) = report.grimsel_preserved_reason {
                    println!("  Grimsel preserved: {reason}");
                }
            }
        },
        Commands::Paseo(cmd) => match cmd.action {
            None => {
                let report = run_paseo_install(
                    &layout,
                    &runner,
                    &client,
                    &PaseoInstallOptions {
                        grimsel_url: cmd.grimsel_url,
                        grimsel_port: cmd.grimsel_port,
                        gateway_port: cmd.gateway_port,
                        analyzer_port: cmd.analyzer_port,
                        runtime_bundle: cmd.runtime_bundle,
                        plugin_source: cmd.plugin_source,
                        manifest: cmd.manifest,
                        local: cmd.local,
                        dry_run: cmd.dry_run,
                        health_wait: HealthWaitConfig::default(),
                    },
                )?;
                print_paseo_install_summary(&report);
            }
            Some(PaseoSubcommand::Detach {
                remove_grimsel,
                dry_run,
            }) => {
                let report = run_paseo_detach(
                    &layout,
                    &runner,
                    &DetachOptions {
                        remove_grimsel,
                        dry_run,
                    },
                )?;
                for action in &report.actions {
                    println!("✓ {action}");
                }
                if let Some(ref reason) = report.grimsel_preserved_reason {
                    println!("  Grimsel preserved: {reason}");
                }
            }
        },
        Commands::Status { json } => {
            let report = collect_status(&layout, &client)?;
            print_status(&report, json)?;
        }
        Commands::Doctor { json } => {
            let report = run_doctor(&layout, &runner, &client)?;
            print_doctor(&report, json)?;
            if !report.healthy {
                return Err(dbox_cli::error::CliError::Other(
                    "one or more doctor checks failed".into(),
                ));
            }
        }
        Commands::Open { no_open } => {
            let _ = run_open(&layout, &runner, no_open)?;
        }
        Commands::Upgrade {
            manifest,
            version,
            runtime_bundle,
            local,
            dry_run,
        } => {
            let report = run_upgrade(
                &layout,
                &runner,
                &client,
                &UpgradeOptions {
                    manifest,
                    version,
                    runtime_bundle,
                    local,
                    dry_run,
                    health_wait: HealthWaitConfig::default(),
                },
            )?;
            println!(
                "{}Upgraded Grimsel {} -> {} (snapshot: {})",
                if report.dry_run { "[dry-run] " } else { "✓ " },
                report.from_version,
                report.to_version,
                report.backup_id
            );
        }
        Commands::Rollback { snapshot, dry_run } => {
            let report = run_rollback(&layout, &runner, &RollbackOptions { snapshot, dry_run })?;
            println!(
                "{}Rolled back using snapshot {} (restored v{})",
                if report.dry_run { "[dry-run] " } else { "✓ " },
                report.snapshot_id,
                report.restored_version
            );
            for action in &report.actions {
                println!("  - {action}");
            }
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("grimsel: error: {err}");
            ExitCode::FAILURE
        }
    }
}
