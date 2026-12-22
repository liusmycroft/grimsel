use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use dbox_node::{ClientError, DistributedBoxNode, NodeConfig, PdpClient, PdpClientConfig};
use dbox_proto::{DEFAULT_GROUP_ID, EventsQuery};

#[derive(Parser)]
#[command(name = "dbox-node", about = "Grimsel PEP node and CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a command inside a policy-enforced virtual shell.
    Shell {
        /// Base URL of dbox-server (falls back to GRIMSEL_PDP_URL / GRIMSEL_SERVER_URL / DBOX_PDP_URL).
        #[arg(
            long = "pdp",
            alias = "url",
            alias = "server-url",
            alias = "grimsel-url"
        )]
        pdp: Option<String>,
        #[arg(long)]
        agent_id: String,
        /// Workspace scope identifier (compat aliases: --workspace, --group-id, --group).
        #[arg(
            long = "workspace-id",
            alias = "workspace",
            alias = "group-id",
            alias = "group",
            default_value = DEFAULT_GROUP_ID
        )]
        workspace_id: String,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long = "bind", value_name = "HOST:VIRTUAL")]
        binds: Vec<String>,
        #[arg(long)]
        egress: bool,
        /// Optional Bearer Agent Key for PDP authentication (falls back to GRIMSEL_AGENT_KEY).
        #[arg(long = "agent-key", conflicts_with = "token")]
        agent_key: Option<String>,
        /// Deprecated: use --agent-key / GRIMSEL_AGENT_KEY instead (falls back to DBOX_TOKEN).
        #[arg(long)]
        token: Option<String>,
        /// Optional chained-HMAC Delegation Permit (falls back to GRIMSEL_DELEGATION_PERMIT / DBOX_DELEGATION_TOKEN).
        #[arg(long = "delegation-permit", alias = "delegation-token")]
        delegation_permit: Option<String>,
        /// Optional task identifier scoping delegation and IFC taint state (falls back to GRIMSEL_TASK_ID / DBOX_TASK_ID).
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        cmd: String,
    },
    /// Run a local MITM egress proxy backed by the central PDP.
    Egress {
        /// Base URL of dbox-server (falls back to GRIMSEL_PDP_URL / GRIMSEL_SERVER_URL / DBOX_PDP_URL).
        #[arg(
            long = "pdp",
            alias = "url",
            alias = "server-url",
            alias = "grimsel-url"
        )]
        pdp: Option<String>,
        #[arg(long)]
        agent_id: String,
        /// Workspace scope identifier (compat aliases: --workspace, --group-id, --group).
        #[arg(
            long = "workspace-id",
            alias = "workspace",
            alias = "group-id",
            alias = "group",
            default_value = DEFAULT_GROUP_ID
        )]
        workspace_id: String,
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Optional Bearer Agent Key for PDP authentication (falls back to GRIMSEL_AGENT_KEY).
        #[arg(long = "agent-key", conflicts_with = "token")]
        agent_key: Option<String>,
        /// Deprecated: use --agent-key / GRIMSEL_AGENT_KEY instead (falls back to DBOX_TOKEN).
        #[arg(long)]
        token: Option<String>,
        /// Optional chained-HMAC Delegation Permit (falls back to GRIMSEL_DELEGATION_PERMIT / DBOX_DELEGATION_TOKEN).
        #[arg(long = "delegation-permit", alias = "delegation-token")]
        delegation_permit: Option<String>,
        /// Optional task identifier scoping delegation and IFC taint state (falls back to GRIMSEL_TASK_ID / DBOX_TASK_ID).
        #[arg(long)]
        task_id: Option<String>,
    },
    /// Manage policies on the central PDP.
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
    /// Query retained events from the central PDP.
    Events {
        /// Base URL of dbox-server (falls back to GRIMSEL_PDP_URL / GRIMSEL_SERVER_URL / DBOX_PDP_URL).
        #[arg(
            long = "pdp",
            alias = "url",
            alias = "server-url",
            alias = "grimsel-url"
        )]
        pdp: Option<String>,
        /// Optional Bearer Agent or Admin Key for PDP authentication (falls back to GRIMSEL_AGENT_KEY / GRIMSEL_ADMIN_KEY).
        #[arg(long = "agent-key", alias = "admin-key", conflicts_with = "token")]
        agent_key: Option<String>,
        /// Deprecated: use --agent-key / GRIMSEL_AGENT_KEY instead (falls back to DBOX_TOKEN).
        #[arg(long)]
        token: Option<String>,
        /// Optional workspace scope filter (compat aliases: --workspace, --group-id, --group).
        #[arg(
            long = "workspace-id",
            alias = "workspace",
            alias = "group-id",
            alias = "group"
        )]
        workspace_id: Option<String>,
        #[arg(long)]
        agent_id: Option<String>,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        since_offset: Option<u64>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Push a Dogwood policy file to the PDP.
    Push {
        /// Base URL of dbox-server (falls back to GRIMSEL_PDP_URL / GRIMSEL_SERVER_URL / DBOX_PDP_URL).
        #[arg(
            long = "pdp",
            alias = "url",
            alias = "server-url",
            alias = "grimsel-url"
        )]
        pdp: Option<String>,
        #[arg(long)]
        file: PathBuf,
        /// Optional Bearer Admin Key for PDP authentication (falls back to GRIMSEL_ADMIN_KEY / GRIMSEL_AGENT_KEY).
        #[arg(long = "admin-key", alias = "agent-key", conflicts_with = "token")]
        agent_key: Option<String>,
        /// Deprecated: use --admin-key / GRIMSEL_ADMIN_KEY instead (falls back to DBOX_ADMIN_TOKEN / DBOX_TOKEN).
        #[arg(long)]
        token: Option<String>,
    },
    /// Fetch the active policy from the PDP.
    Get {
        /// Base URL of dbox-server (falls back to GRIMSEL_PDP_URL / GRIMSEL_SERVER_URL / DBOX_PDP_URL).
        #[arg(
            long = "pdp",
            alias = "url",
            alias = "server-url",
            alias = "grimsel-url"
        )]
        pdp: Option<String>,
        /// Optional Bearer Agent or Admin Key for PDP authentication (falls back to GRIMSEL_AGENT_KEY / GRIMSEL_ADMIN_KEY).
        #[arg(long = "agent-key", alias = "admin-key", conflicts_with = "token")]
        agent_key: Option<String>,
        /// Deprecated: use --agent-key / GRIMSEL_AGENT_KEY instead (falls back to DBOX_TOKEN).
        #[arg(long)]
        token: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    reject_removed_node_token(&|name| std::env::var(name))?;
    match cli.command {
        Command::Shell {
            pdp,
            agent_id,
            workspace_id,
            home,
            binds,
            egress,
            agent_key,
            token,
            delegation_permit,
            task_id,
            cmd,
        } => {
            let pdp = resolve_pdp_url(pdp, |key| std::env::var(key).ok())?;
            let mut config = NodeConfig::new(pdp, agent_id);
            config.group_id = workspace_id;
            config.home = home;
            let warnings = apply_cli_env_to_node_config(
                &mut config,
                agent_key,
                token,
                delegation_permit,
                task_id,
                |key| std::env::var(key).ok(),
            );
            for warning in warnings {
                eprintln!("dbox-node: warning: {warning}");
            }
            for spec in binds {
                config.binds.push(parse_bind(&spec)?);
            }
            if egress {
                config.egress = Some(egress_gateway::MitmConfig::default());
            }

            let node = DistributedBoxNode::new(config)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let output = rt.block_on(node.run_shell(&cmd))?;
            drop(rt);

            io::stdout().write_all(output.stdout.as_bytes())?;
            io::stdout().flush()?;
            io::stderr().write_all(output.stderr.as_bytes())?;
            io::stderr().flush()?;

            // Drop `node` after the runtime exits so `MitmHandle` stops before `PdpClientInner::drop`
            // performs its single bounded flush of remaining indeterminate events.
            drop(node);
            Ok(status_to_exit_code(output.status))
        }
        Command::Egress {
            pdp,
            agent_id,
            workspace_id,
            listen,
            ca_dir,
            agent_key,
            token,
            delegation_permit,
            task_id,
        } => {
            let mut mitm_cfg = egress_gateway::MitmConfig {
                bind_addr: listen,
                ..Default::default()
            };
            if let Some(dir) = ca_dir {
                std::fs::create_dir_all(&dir)?;
                mitm_cfg.intercept_ca_dir = Some(std::fs::canonicalize(&dir)?);
            }

            let pdp = resolve_pdp_url(pdp, |key| std::env::var(key).ok())?;
            let mut config = NodeConfig::new(pdp, agent_id);
            config.group_id = workspace_id;
            let warnings = apply_cli_env_to_node_config(
                &mut config,
                agent_key,
                token,
                delegation_permit,
                task_id,
                |key| std::env::var(key).ok(),
            );
            for warning in warnings {
                eprintln!("dbox-node: warning: {warning}");
            }
            config.egress = Some(mitm_cfg);

            let node = DistributedBoxNode::new(config)?;
            let handle = node
                .egress_handle()
                .ok_or_else(|| io::Error::other("egress gateway handle missing"))?;
            for line in format_env_exports(&handle.env_vars())? {
                println!("{line}");
            }
            io::stdout().flush()?;

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(shutdown_signal())?;
            drop(rt);
            // Drop `node` outside the Tokio runtime so `MitmHandle` stops in-flight connections
            // before the last `PdpClient` drops and performs its bounded flush.
            drop(node);
            Ok(ExitCode::SUCCESS)
        }
        Command::Policy { action } => match action {
            PolicyCommand::Push {
                pdp,
                file,
                agent_key,
                token,
            } => {
                let pdp = resolve_pdp_url(pdp, |key| std::env::var(key).ok())?;
                let source = std::fs::read_to_string(&file)?;
                let client = build_pdp_client(pdp, agent_key, token, true)?;
                let resp = client.put_policies(source)?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(ExitCode::SUCCESS)
            }
            PolicyCommand::Get {
                pdp,
                agent_key,
                token,
            } => {
                let pdp = resolve_pdp_url(pdp, |key| std::env::var(key).ok())?;
                let client = build_pdp_client(pdp, agent_key, token, false)?;
                let resp = client.get_policies()?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::Events {
            pdp,
            agent_key,
            token,
            workspace_id,
            agent_id,
            action,
            kind,
            since_offset,
            limit,
        } => {
            let pdp = resolve_pdp_url(pdp, |key| std::env::var(key).ok())?;
            let client = build_pdp_client(pdp, agent_key, token, false)?;
            let query = EventsQuery {
                group_id: workspace_id,
                agent_id,
                action,
                kind,
                since_offset,
                limit: Some(limit),
            };
            let resp = client.query_events(&query)?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(ExitCode::SUCCESS)
        }
    }
}

const ENV_GRIMSEL_PDP_URL: &str = "GRIMSEL_PDP_URL";
const ENV_GRIMSEL_SERVER_URL: &str = "GRIMSEL_SERVER_URL";
const ENV_DBOX_PDP_URL: &str = "DBOX_PDP_URL";
const ENV_GRIMSEL_AGENT_KEY: &str = "GRIMSEL_AGENT_KEY";
const ENV_GRIMSEL_ADMIN_KEY: &str = "GRIMSEL_ADMIN_KEY";
const ENV_DBOX_NODE_TOKEN: &str = "DBOX_NODE_TOKEN";
const ENV_DBOX_TOKEN: &str = "DBOX_TOKEN";
const ENV_DBOX_ADMIN_TOKEN: &str = "DBOX_ADMIN_TOKEN";
const ENV_GRIMSEL_DELEGATION_PERMIT: &str = "GRIMSEL_DELEGATION_PERMIT";
const ENV_DBOX_DELEGATION_TOKEN: &str = "DBOX_DELEGATION_TOKEN";
const ENV_GRIMSEL_TASK_ID: &str = "GRIMSEL_TASK_ID";
const ENV_DBOX_TASK_ID: &str = "DBOX_TASK_ID";

fn resolve_pdp_url(
    cli_pdp: Option<String>,
    mut env_lookup: impl FnMut(&str) -> Option<String>,
) -> Result<String, String> {
    if let Some(url) = cli_pdp.filter(|v| !v.trim().is_empty()) {
        return Ok(url);
    }
    for env_name in [
        ENV_GRIMSEL_SERVER_URL,
        ENV_GRIMSEL_PDP_URL,
        ENV_DBOX_PDP_URL,
    ] {
        if let Some(url) = env_lookup(env_name).filter(|v| !v.trim().is_empty()) {
            return Ok(url);
        }
    }
    Err(format!(
        "missing PDP URL: pass --pdp/--url <URL> or set {ENV_GRIMSEL_SERVER_URL} / {ENV_GRIMSEL_PDP_URL}"
    ))
}

fn reject_removed_node_token(
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<(), String> {
    match lookup(ENV_DBOX_NODE_TOKEN) {
        Ok(_) => Err(format!(
            "{ENV_DBOX_NODE_TOKEN} has been removed; shared node tokens are no longer supported. \
             Unset {ENV_DBOX_NODE_TOKEN} and migrate to per-agent Agent Keys (--agent-key / {ENV_GRIMSEL_AGENT_KEY})"
        )),
        Err(std::env::VarError::NotPresent) => Ok(()),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{ENV_DBOX_NODE_TOKEN} has been removed; unset it and migrate to per-agent Agent Keys (--agent-key / {ENV_GRIMSEL_AGENT_KEY})"
        )),
    }
}

fn resolve_auth_key_with(
    agent_key: Option<String>,
    legacy_token: Option<String>,
    prefer_admin: bool,
    mut env_lookup: impl FnMut(&str) -> Option<String>,
) -> (Option<String>, Option<&'static str>) {
    if let Some(key) = agent_key {
        return (Some(key), None);
    }
    if let Some(token) = legacy_token {
        return (
            Some(token),
            Some("--token is deprecated; migrate to --agent-key / GRIMSEL_AGENT_KEY"),
        );
    }
    let primary_envs = if prefer_admin {
        [ENV_GRIMSEL_ADMIN_KEY, ENV_GRIMSEL_AGENT_KEY]
    } else {
        [ENV_GRIMSEL_AGENT_KEY, ENV_GRIMSEL_ADMIN_KEY]
    };
    for key_name in primary_envs {
        if let Some(val) = env_lookup(key_name).filter(|v| !v.is_empty()) {
            return (Some(val), None);
        }
    }
    if prefer_admin && let Some(val) = env_lookup(ENV_DBOX_ADMIN_TOKEN).filter(|v| !v.is_empty()) {
        return (
            Some(val),
            Some("DBOX_ADMIN_TOKEN is deprecated; migrate to GRIMSEL_ADMIN_KEY"),
        );
    }
    if let Some(val) = env_lookup(ENV_DBOX_TOKEN).filter(|v| !v.is_empty()) {
        return (
            Some(val),
            Some("DBOX_TOKEN is deprecated; migrate to GRIMSEL_AGENT_KEY"),
        );
    }
    (None, None)
}

fn resolve_node_auth_key_with(
    agent_key: Option<String>,
    legacy_token: Option<String>,
    mut env_lookup: impl FnMut(&str) -> Option<String>,
) -> (Option<String>, Option<&'static str>) {
    if let Some(key) = agent_key {
        return (Some(key), None);
    }
    if let Some(token) = legacy_token {
        return (
            Some(token),
            Some("--token is deprecated; migrate to --agent-key / GRIMSEL_AGENT_KEY"),
        );
    }
    if let Some(val) = env_lookup(ENV_GRIMSEL_AGENT_KEY).filter(|v| !v.is_empty()) {
        return (Some(val), None);
    }
    if let Some(val) = env_lookup(ENV_DBOX_TOKEN).filter(|v| !v.is_empty()) {
        return (
            Some(val),
            Some("DBOX_TOKEN is deprecated; migrate to GRIMSEL_AGENT_KEY"),
        );
    }
    (None, None)
}

fn resolve_option_with_envs(
    cli_value: Option<String>,
    primary_env: &str,
    legacy_env: &str,
    mut env_lookup: impl FnMut(&str) -> Option<String>,
) -> Option<String> {
    cli_value
        .or_else(|| env_lookup(primary_env).filter(|v| !v.is_empty()))
        .or_else(|| env_lookup(legacy_env).filter(|v| !v.is_empty()))
}

fn apply_cli_env_to_node_config(
    config: &mut NodeConfig,
    agent_key: Option<String>,
    legacy_token: Option<String>,
    delegation_permit: Option<String>,
    task_id: Option<String>,
    mut env_lookup: impl FnMut(&str) -> Option<String>,
) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    let (resolved_key, key_warn) =
        resolve_node_auth_key_with(agent_key, legacy_token, &mut env_lookup);
    config.auth_token = resolved_key;
    if let Some(w) = key_warn {
        warnings.push(w);
    }
    config.delegation_token = resolve_option_with_envs(
        delegation_permit,
        ENV_GRIMSEL_DELEGATION_PERMIT,
        ENV_DBOX_DELEGATION_TOKEN,
        &mut env_lookup,
    );
    config.task_id = resolve_option_with_envs(
        task_id,
        ENV_GRIMSEL_TASK_ID,
        ENV_DBOX_TASK_ID,
        &mut env_lookup,
    );
    warnings
}

fn build_pdp_client(
    pdp: String,
    agent_key: Option<String>,
    legacy_token: Option<String>,
    prefer_admin: bool,
) -> Result<PdpClient, ClientError> {
    let mut cfg = PdpClientConfig::new(pdp);
    let (key, warn) = resolve_auth_key_with(agent_key, legacy_token, prefer_admin, |name| {
        std::env::var(name).ok()
    });
    if let Some(w) = warn {
        eprintln!("dbox-node: warning: {w}");
    }
    cfg.auth_token = key;
    PdpClient::new(cfg)
}

async fn shutdown_signal() -> io::Result<()> {
    let ctrl_c = tokio::signal::ctrl_c();

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                let _ = sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        res = ctrl_c => res,
        () = terminate => Ok(()),
    }
}

fn is_valid_shell_var_name(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn format_env_exports(vars: &[(String, String)]) -> Result<Vec<String>, String> {
    let mut lines = Vec::with_capacity(vars.len());
    for (key, value) in vars {
        if !is_valid_shell_var_name(key) {
            return Err(format!("invalid environment variable name '{key}'"));
        }
        if value.contains('\0') {
            return Err(format!(
                "invalid environment value for '{key}': contains NUL byte"
            ));
        }
        lines.push(format!("export {key}='{}'", value.replace('\'', "'\\''")));
    }
    Ok(lines)
}

fn parse_bind(spec: &str) -> Result<(PathBuf, String), String> {
    let Some((host, visible)) = spec.split_once(':') else {
        return Err(format!(
            "invalid --bind value '{spec}': expected HOST:VIRTUAL"
        ));
    };
    if host.trim().is_empty() || visible.trim().is_empty() {
        return Err(format!(
            "invalid --bind value '{spec}': both HOST and VIRTUAL must be non-empty"
        ));
    }
    if !visible.starts_with('/') {
        return Err(format!(
            "invalid --bind value '{spec}': VIRTUAL path must start with '/'"
        ));
    }
    Ok((PathBuf::from(host), visible.to_string()))
}

fn status_to_exit_code(status: i32) -> ExitCode {
    if status == 0 {
        return ExitCode::SUCCESS;
    }
    let code = (status & 0xff) as u8;
    ExitCode::from(if code == 0 { 1 } else { code })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_env_exports_includes_all_proxy_cases_and_ssl_cert() {
        let vars = vec![
            (
                "HTTP_PROXY".to_string(),
                "http://127.0.0.1:18080".to_string(),
            ),
            (
                "HTTPS_PROXY".to_string(),
                "http://127.0.0.1:18080".to_string(),
            ),
            (
                "http_proxy".to_string(),
                "http://127.0.0.1:18080".to_string(),
            ),
            (
                "https_proxy".to_string(),
                "http://127.0.0.1:18080".to_string(),
            ),
            (
                "SSL_CERT_FILE".to_string(),
                "/tmp/dbox ca/ca.pem".to_string(),
            ),
        ];

        assert_eq!(
            format_env_exports(&vars).unwrap(),
            vec![
                "export HTTP_PROXY='http://127.0.0.1:18080'",
                "export HTTPS_PROXY='http://127.0.0.1:18080'",
                "export http_proxy='http://127.0.0.1:18080'",
                "export https_proxy='http://127.0.0.1:18080'",
                "export SSL_CERT_FILE='/tmp/dbox ca/ca.pem'",
            ]
        );
        assert!(format_env_exports(&[]).unwrap().is_empty());
    }

    #[test]
    fn format_env_exports_rejects_invalid_keys_and_nul_values() {
        for bad_key in ["", "1ABC", "FOO-BAR", "FOO;id", "A=B", "A B"] {
            let vars = vec![(bad_key.to_string(), "ok".to_string())];
            assert!(
                format_env_exports(&vars).is_err(),
                "expected error for invalid key {bad_key:?}"
            );
        }
        let nul_val = vec![("SSL_CERT_FILE".to_string(), "/tmp/a\0b".to_string())];
        assert!(format_env_exports(&nul_val).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn format_env_exports_prevents_shell_injection_under_sh_eval() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("pwned");
        let hostile_value = format!(
            "/tmp/o'reilly \"quoted\" $(touch {}) `id` \\backslash\nline2",
            marker.display()
        );
        let vars = vec![("SSL_CERT_FILE".to_string(), hostile_value.clone())];
        let exports = format_env_exports(&vars).unwrap().join("\n");

        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("eval \"$1\"\nprintf '%s' \"$SSL_CERT_FILE\"")
            .arg("sh")
            .arg(&exports)
            .output()
            .expect("run /bin/sh");
        assert!(
            output.status.success(),
            "sh eval failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, hostile_value.as_bytes());
        assert!(!marker.exists(), "command substitution must not execute");
    }

    #[test]
    fn parse_bind_validates_host_and_virtual_paths() {
        assert_eq!(
            parse_bind("/tmp/host:/work").unwrap(),
            (PathBuf::from("/tmp/host"), "/work".to_string())
        );
        for bad in [
            "no-colon",
            ":/work",
            "   :/work",
            "/tmp/host:",
            "/tmp/host:   ",
            "/tmp/host:relative",
        ] {
            assert!(
                parse_bind(bad).is_err(),
                "expected parse_bind to reject {bad:?}"
            );
        }
    }

    #[test]
    fn cli_parses_agent_key_workspace_id_and_delegation_permit_with_legacy_aliases() {
        let shell_cli = Cli::try_parse_from([
            "dbox-node",
            "shell",
            "--pdp",
            "http://127.0.0.1:8080",
            "--agent-id",
            "agent-a",
            "--workspace-id",
            "prod-service",
            "--agent-key",
            concat!("grk_", "agt_", "deadbeef"),
            "--delegation-permit",
            "deleg-shell",
            "--task-id",
            "task-shell",
            "--cmd",
            "echo ok",
        ])
        .expect("parse shell cli with primary flags");
        match shell_cli.command {
            Command::Shell {
                workspace_id,
                agent_key,
                token,
                delegation_permit,
                task_id,
                ..
            } => {
                assert_eq!(workspace_id, "prod-service");
                assert_eq!(
                    agent_key.as_deref(),
                    Some(concat!("grk_", "agt_", "deadbeef"))
                );
                assert_eq!(token, None);
                assert_eq!(delegation_permit.as_deref(), Some("deleg-shell"));
                assert_eq!(task_id.as_deref(), Some("task-shell"));
            }
            _ => panic!("expected Command::Shell"),
        }

        // Legacy compatibility aliases (--group-id, --token, --delegation-token) remain accepted.
        let shell_legacy = Cli::try_parse_from([
            "dbox-node",
            "shell",
            "--pdp",
            "http://127.0.0.1:8080",
            "--agent-id",
            "agent-a",
            "--group-id",
            "legacy-ws",
            "--token",
            "legacy-tok",
            "--delegation-token",
            "deleg-legacy",
            "--cmd",
            "echo ok",
        ])
        .expect("parse shell cli with legacy aliases");
        match shell_legacy.command {
            Command::Shell {
                workspace_id,
                agent_key,
                token,
                delegation_permit,
                task_id,
                ..
            } => {
                assert_eq!(workspace_id, "legacy-ws");
                assert_eq!(agent_key, None);
                assert_eq!(token.as_deref(), Some("legacy-tok"));
                assert_eq!(delegation_permit.as_deref(), Some("deleg-legacy"));
                assert_eq!(task_id, None);
            }
            _ => panic!("expected Command::Shell"),
        }

        let egress_cli = Cli::try_parse_from([
            "dbox-node",
            "egress",
            "--pdp",
            "http://127.0.0.1:8080",
            "--agent-id",
            "agent-b",
            "--workspace-id",
            "ws-b",
            "--agent-key",
            concat!("grk_", "agt_", "b"),
            "--delegation-permit",
            "deleg-egress",
            "--task-id",
            "task-egress",
        ])
        .expect("parse egress cli with primary flags");
        match egress_cli.command {
            Command::Egress {
                workspace_id,
                agent_key,
                delegation_permit,
                task_id,
                ..
            } => {
                assert_eq!(workspace_id, "ws-b");
                assert_eq!(agent_key.as_deref(), Some(concat!("grk_", "agt_", "b")));
                assert_eq!(delegation_permit.as_deref(), Some("deleg-egress"));
                assert_eq!(task_id.as_deref(), Some("task-egress"));
            }
            _ => panic!("expected Command::Egress"),
        }

        let egress_default = Cli::try_parse_from([
            "dbox-node",
            "egress",
            "--pdp",
            "http://127.0.0.1:8080",
            "--agent-id",
            "agent-b",
        ])
        .expect("parse egress cli without optional flags");
        match egress_default.command {
            Command::Egress {
                workspace_id,
                agent_key,
                token,
                delegation_permit,
                task_id,
                ..
            } => {
                assert_eq!(workspace_id, DEFAULT_GROUP_ID);
                assert_eq!(agent_key, None);
                assert_eq!(token, None);
                assert_eq!(delegation_permit, None);
                assert_eq!(task_id, None);
            }
            _ => panic!("expected Command::Egress"),
        }
    }

    #[test]
    fn agent_key_delegation_permit_and_task_id_resolve_primary_and_warn_on_legacy() {
        let primary_env = |key: &str| match key {
            ENV_GRIMSEL_AGENT_KEY => Some(concat!("grk_", "agt_", "primary").to_string()),
            ENV_DBOX_TOKEN => Some("legacy-dbox-token".to_string()),
            ENV_GRIMSEL_DELEGATION_PERMIT => Some("grimsel-permit".to_string()),
            ENV_DBOX_DELEGATION_TOKEN => Some("legacy-deleg".to_string()),
            ENV_GRIMSEL_TASK_ID => Some("grimsel-task".to_string()),
            ENV_DBOX_TASK_ID => Some("legacy-task".to_string()),
            _ => None,
        };

        // Primary GRIMSEL_* env vars take precedence without deprecation warnings.
        let mut primary_cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        let primary_warnings =
            apply_cli_env_to_node_config(&mut primary_cfg, None, None, None, None, primary_env);
        assert!(primary_warnings.is_empty());
        assert_eq!(
            primary_cfg.auth_token.as_deref(),
            Some(concat!("grk_", "agt_", "primary"))
        );
        assert_eq!(
            primary_cfg.delegation_token.as_deref(),
            Some("grimsel-permit")
        );
        assert_eq!(primary_cfg.task_id.as_deref(), Some("grimsel-task"));

        // Legacy DBOX_* env fallback still works and emits a deprecation warning.
        let legacy_env = |key: &str| match key {
            ENV_DBOX_TOKEN => Some("env-auth".to_string()),
            ENV_DBOX_DELEGATION_TOKEN => Some("env-deleg".to_string()),
            ENV_DBOX_TASK_ID => Some("env-task".to_string()),
            _ => None,
        };
        let mut legacy_cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        let legacy_warnings =
            apply_cli_env_to_node_config(&mut legacy_cfg, None, None, None, None, legacy_env);
        assert_eq!(legacy_warnings.len(), 1);
        assert!(legacy_warnings[0].contains("DBOX_TOKEN"));
        assert_eq!(legacy_cfg.auth_token.as_deref(), Some("env-auth"));
        assert_eq!(legacy_cfg.delegation_token.as_deref(), Some("env-deleg"));
        assert_eq!(legacy_cfg.task_id.as_deref(), Some("env-task"));

        // Explicit --agent-key CLI flag overrides environment variables cleanly with no warning.
        let mut override_cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        let override_warnings = apply_cli_env_to_node_config(
            &mut override_cfg,
            Some("cli-agent-key".to_string()),
            None,
            Some("cli-deleg".to_string()),
            Some("cli-task".to_string()),
            legacy_env,
        );
        assert!(override_warnings.is_empty());
        assert_eq!(override_cfg.auth_token.as_deref(), Some("cli-agent-key"));
        assert_eq!(override_cfg.delegation_token.as_deref(), Some("cli-deleg"));
        assert_eq!(override_cfg.task_id.as_deref(), Some("cli-task"));

        // Explicit deprecated --token CLI flag works and emits a deprecation warning.
        let mut legacy_cli_cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        let legacy_cli_warnings = apply_cli_env_to_node_config(
            &mut legacy_cli_cfg,
            None,
            Some("cli-legacy-token".to_string()),
            None,
            None,
            |_| None,
        );
        assert_eq!(legacy_cli_warnings.len(), 1);
        assert!(legacy_cli_warnings[0].contains("--token"));
        assert_eq!(
            legacy_cli_cfg.auth_token.as_deref(),
            Some("cli-legacy-token")
        );

        // Empty environment values are ignored.
        let mut empty_env_cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        let empty_warnings =
            apply_cli_env_to_node_config(&mut empty_env_cfg, None, None, None, None, |_| {
                Some(String::new())
            });
        assert!(empty_warnings.is_empty());
        assert_eq!(empty_env_cfg.auth_token, None);
        assert_eq!(empty_env_cfg.delegation_token, None);
        assert_eq!(empty_env_cfg.task_id, None);

        // Missing environment variables leave fields unset.
        let mut missing_env_cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        let missing_warnings =
            apply_cli_env_to_node_config(&mut missing_env_cfg, None, None, None, None, |_| None);
        assert!(missing_warnings.is_empty());
        assert_eq!(missing_env_cfg.auth_token, None);
        assert_eq!(missing_env_cfg.delegation_token, None);
        assert_eq!(missing_env_cfg.task_id, None);
    }

    #[test]
    fn removed_node_token_fails_closed_even_when_empty_or_whitespace() {
        assert!(reject_removed_node_token(&|_| Err(std::env::VarError::NotPresent)).is_ok());
        for val in ["legacy-secret", "", "   "] {
            let err = reject_removed_node_token(&|name| {
                if name == ENV_DBOX_NODE_TOKEN {
                    Ok(val.to_string())
                } else {
                    Err(std::env::VarError::NotPresent)
                }
            })
            .unwrap_err();
            assert!(err.contains(ENV_DBOX_NODE_TOKEN), "{err}");
            assert!(err.contains(ENV_GRIMSEL_AGENT_KEY), "{err}");
        }
    }

    #[test]
    fn resolve_pdp_url_and_unified_aliases_work() {
        assert_eq!(
            resolve_pdp_url(Some("http://127.0.0.1:9000".to_string()), |_| Some(
                "http://env:8080".to_string()
            ))
            .unwrap(),
            "http://127.0.0.1:9000"
        );
        assert_eq!(
            resolve_pdp_url(None, |name| match name {
                ENV_GRIMSEL_SERVER_URL => Some("http://srv:8080".to_string()),
                ENV_GRIMSEL_PDP_URL => Some("http://pdp:8080".to_string()),
                ENV_DBOX_PDP_URL => Some("http://legacy:8080".to_string()),
                _ => None,
            })
            .unwrap(),
            "http://srv:8080"
        );
        assert_eq!(
            resolve_pdp_url(None, |name| match name {
                ENV_GRIMSEL_SERVER_URL => Some("   ".to_string()),
                ENV_GRIMSEL_PDP_URL => Some("http://pdp:8080".to_string()),
                ENV_DBOX_PDP_URL => Some("http://legacy:8080".to_string()),
                _ => None,
            })
            .unwrap(),
            "http://pdp:8080"
        );
        assert_eq!(
            resolve_pdp_url(None, |name| (name == ENV_DBOX_PDP_URL)
                .then(|| "http://legacy:8080".to_string()))
            .unwrap(),
            "http://legacy:8080"
        );
        assert!(resolve_pdp_url(None, |_| None).is_err());

        // Verify unified --url and --workspace aliases parse cleanly.
        let cli = Cli::try_parse_from([
            "dbox-node",
            "shell",
            "--url",
            "http://127.0.0.1:8080",
            "--agent-id",
            "a1",
            "--workspace",
            "ws-1",
            "--cmd",
            "echo hi",
        ])
        .expect("--url and --workspace aliases must parse");
        match cli.command {
            Command::Shell {
                pdp, workspace_id, ..
            } => {
                assert_eq!(pdp.as_deref(), Some("http://127.0.0.1:8080"));
                assert_eq!(workspace_id, "ws-1");
            }
            _ => panic!("expected Shell command"),
        }
    }
}
