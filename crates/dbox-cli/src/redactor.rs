use std::path::Path;

use dbox_redactor::{
    DaemonStatus, FilterOutcome, check_status, load_config, load_config_with_server_url,
    resolve_agent_key, run_daemon, test_file,
};
use tokio::sync::watch;

use crate::error::{CliError, Result};

fn build_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| CliError::Other(format!("failed to start async runtime: {err}")))
}

fn map_redactor_err(err: dbox_redactor::RedactorError) -> CliError {
    match err {
        dbox_redactor::RedactorError::Config(msg) => CliError::Validation(msg),
        dbox_redactor::RedactorError::MissingAgentKey(var) => CliError::Validation(format!(
            "missing or empty agent key in environment variable '{var}'"
        )),
        dbox_redactor::RedactorError::FileRejected(msg) => CliError::Validation(msg),
        dbox_redactor::RedactorError::HttpTransport(msg) => CliError::Http(msg),
        dbox_redactor::RedactorError::HttpStatus { status, message } => {
            CliError::Http(format!("server returned HTTP {status}: {message}"))
        }
        other => CliError::Other(other.to_string()),
    }
}

/// Runs the read-only `dbox-redactor` auto-review daemon until SIGINT/SIGTERM.
pub fn run_redactor_start(config_path: &Path, server_url: Option<&str>) -> Result<()> {
    let compiled =
        load_config_with_server_url(config_path, server_url).map_err(map_redactor_err)?;
    let agent_key = resolve_agent_key(&compiled).map_err(map_redactor_err)?;
    let rt = build_runtime()?;

    rt.block_on(async move {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        });

        eprintln!(
            "grimsel redactor: starting for workspace '{}' as agent '{}' against {}",
            compiled.server.workspace, compiled.server.agent_id, compiled.server.url
        );
        run_daemon(compiled, agent_key, shutdown_rx)
            .await
            .map_err(map_redactor_err)
    })
}

/// Dry-runs the configured filter pipeline against a local file without contacting `dbox-server`.
pub fn run_redactor_test(config_path: &Path, file_path: &Path) -> Result<FilterOutcome> {
    let compiled = load_config(config_path).map_err(map_redactor_err)?;
    let rt = build_runtime()?;
    rt.block_on(async move {
        test_file(&compiled, file_path)
            .await
            .map_err(map_redactor_err)
    })
}

/// Formats the result of `grimsel redactor test`.
pub fn format_redactor_test(outcome: &FilterOutcome, json: bool) -> Result<String> {
    if json {
        let mut s = serde_json::to_string_pretty(outcome)?;
        s.push('\n');
        return Ok(s);
    }

    let mut out = String::new();
    out.push_str(&format!(
        "verdict: {}\n",
        if outcome.approved {
            "APPROVED"
        } else {
            "REJECTED"
        }
    ));
    out.push_str(&format!("sha256:  {}\n", outcome.sha256));
    out.push_str(&format!("bytes:   {}\n", outcome.bytes_scanned));
    if let Some(ref reason) = outcome.rejection_reason {
        out.push_str(&format!("reason:  {reason}\n"));
    }
    for finding in &outcome.findings {
        out.push_str(&format!(
            "  [{}] {}: {}\n",
            if finding.passed { "PASS" } else { "FAIL" },
            finding.filter_id,
            finding.message
        ));
    }
    Ok(out)
}

/// Reads durable cursor state and checks authenticated connectivity to `dbox-server`.
pub fn run_redactor_status(config_path: &Path, server_url: Option<&str>) -> Result<DaemonStatus> {
    let compiled =
        load_config_with_server_url(config_path, server_url).map_err(map_redactor_err)?;
    let agent_key = resolve_agent_key(&compiled).ok();
    let rt = build_runtime()?;
    Ok(rt.block_on(async move { check_status(&compiled, agent_key.as_deref()).await }))
}

/// Formats the result of `grimsel redactor status`.
pub fn format_redactor_status(status: &DaemonStatus, json: bool) -> Result<String> {
    if json {
        let mut s = serde_json::to_string_pretty(status)?;
        s.push('\n');
        return Ok(s);
    }

    let mut out = String::new();
    out.push_str(&format!("server:            {}\n", status.server_url));
    out.push_str(&format!("workspace:         {}\n", status.workspace));
    out.push_str(&format!("agent_id:          {}\n", status.agent_id));
    out.push_str(&format!(
        "server_reachable:  {}\n",
        if status.server_reachable { "yes" } else { "no" }
    ));
    if let Some(ref err) = status.server_error {
        out.push_str(&format!("server_error:      {err}\n"));
    }
    if let Some(latest) = status.latest_completion_id {
        out.push_str(&format!("latest_completion: {latest}\n"));
    }
    if let Some(pending) = status.pending_ready_count {
        out.push_str(&format!("pending_ready:     {pending}\n"));
    }
    out.push_str(&format!(
        "cursor_file:       {}\n",
        status
            .cursor_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<in-memory>".to_string())
    ));
    out.push_str(&format!(
        "last_completion:   {}\n",
        status.last_completion_id
    ));
    out.push_str(&format!(
        "processed_cached:  {}\n",
        status.processed_versions_count
    ));
    if let Some(ref err) = status.cursor_error {
        out.push_str(&format!("cursor_error:      {err}\n"));
    }
    out.push_str(&format!(
        "allowed_classes:   {}\n",
        status.allowed_conf_classes.join(", ")
    ));
    out.push_str(&format!(
        "filters:           presets=[{}], custom_regex={}, scripts={}\n",
        status.active_presets.join(", "),
        status.custom_regex_count,
        status.script_filter_count
    ));
    Ok(out)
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
