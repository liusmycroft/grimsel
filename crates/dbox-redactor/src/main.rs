//! Standalone CLI entrypoint for `dbox-redactor`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tokio::sync::watch;

use dbox_redactor::{
    check_status, load_config, load_config_with_server_url, resolve_agent_key, run_daemon,
    test_file,
};

#[derive(Debug, Parser)]
#[command(
    name = "dbox-redactor",
    version,
    about = "Read-only auto-review declassification daemon for Grimsel file completion streams"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the continuous backfill + SSE auto-review daemon.
    Start {
        /// Path to redactor.toml configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Optional override for dbox-server base URL (takes precedence over GRIMSEL_SERVER_URL > GRIMSEL_PDP_URL > DBOX_PDP_URL > config.server.url).
        #[arg(long = "server-url", alias = "url")]
        server_url: Option<String>,
    },
    /// Dry-run the configured filter pipeline against a local file without contacting dbox-server.
    Test {
        /// Path to redactor.toml configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Path to the local file to inspect.
        #[arg(long)]
        file: PathBuf,
        /// Print structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Display durable cursor state and check authenticated connectivity to dbox-server.
    Status {
        /// Path to redactor.toml configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Optional override for dbox-server base URL (takes precedence over GRIMSEL_SERVER_URL > GRIMSEL_PDP_URL > DBOX_PDP_URL > config.server.url).
        #[arg(long = "server-url", alias = "url")]
        server_url: Option<String>,
        /// Print structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Start { config, server_url } => {
            let compiled = load_config_with_server_url(&config, server_url.as_deref())?;
            let agent_key = resolve_agent_key(&compiled)?;
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            tokio::spawn(async move {
                wait_for_shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            });

            eprintln!(
                "dbox-redactor: starting for workspace '{}' as agent '{}' against {}",
                compiled.server.workspace, compiled.server.agent_id, compiled.server.url
            );
            run_daemon(compiled, agent_key, shutdown_rx).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Test { config, file, json } => {
            let compiled = load_config(&config)?;
            let outcome = test_file(&compiled, &file).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                println!(
                    "verdict: {}",
                    if outcome.approved {
                        "APPROVED"
                    } else {
                        "REJECTED"
                    }
                );
                println!("sha256:  {}", outcome.sha256);
                println!("bytes:   {}", outcome.bytes_scanned);
                if let Some(ref reason) = outcome.rejection_reason {
                    println!("reason:  {reason}");
                }
                for finding in &outcome.findings {
                    println!(
                        "  [{}] {}: {}",
                        if finding.passed { "PASS" } else { "FAIL" },
                        finding.filter_id,
                        finding.message
                    );
                }
            }
            if outcome.approved {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Commands::Status {
            config,
            server_url,
            json,
        } => {
            let compiled = load_config_with_server_url(&config, server_url.as_deref())?;
            let agent_key = resolve_agent_key(&compiled).ok();
            let status = check_status(&compiled, agent_key.as_deref()).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!("server:            {}", status.server_url);
                println!("workspace:         {}", status.workspace);
                println!("agent_id:          {}", status.agent_id);
                println!(
                    "server_reachable:  {}",
                    if status.server_reachable { "yes" } else { "no" }
                );
                if let Some(ref err) = status.server_error {
                    println!("server_error:      {err}");
                }
                if let Some(latest) = status.latest_completion_id {
                    println!("latest_completion: {latest}");
                }
                if let Some(pending) = status.pending_ready_count {
                    println!("pending_ready:     {pending}");
                }
                println!(
                    "cursor_file:       {}",
                    status
                        .cursor_file
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<in-memory>".to_string())
                );
                println!("last_completion:   {}", status.last_completion_id);
                println!("processed_cached:  {}", status.processed_versions_count);
                if let Some(ref err) = status.cursor_error {
                    println!("cursor_error:      {err}");
                }
                println!(
                    "allowed_classes:   {}",
                    status.allowed_conf_classes.join(", ")
                );
                println!(
                    "filters:           presets=[{}], custom_regex={}, scripts={}",
                    status.active_presets.join(", "),
                    status.custom_regex_count,
                    status.script_filter_count
                );
            }
            if status.server_reachable && status.cursor_error.is_none() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
