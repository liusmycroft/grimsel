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
        #[arg(long)]
        pdp: String,
        #[arg(long)]
        agent_id: String,
        #[arg(long, default_value = DEFAULT_GROUP_ID)]
        group_id: String,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long = "bind", value_name = "HOST:VIRTUAL")]
        binds: Vec<String>,
        #[arg(long)]
        egress: bool,
        /// Optional Bearer token for PDP authentication (falls back to DBOX_TOKEN).
        #[arg(long)]
        token: Option<String>,
        /// Optional chained-HMAC delegation token (falls back to DBOX_DELEGATION_TOKEN).
        #[arg(long)]
        delegation_token: Option<String>,
        /// Optional task identifier scoping delegation and IFC taint state (falls back to DBOX_TASK_ID).
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        cmd: String,
    },
    /// Run a local MITM egress proxy backed by the central PDP.
    Egress {
        #[arg(long)]
        pdp: String,
        #[arg(long)]
        agent_id: String,
        #[arg(long, default_value = DEFAULT_GROUP_ID)]
        group_id: String,
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Optional Bearer token for PDP authentication (falls back to DBOX_TOKEN).
        #[arg(long)]
        token: Option<String>,
        /// Optional chained-HMAC delegation token (falls back to DBOX_DELEGATION_TOKEN).
        #[arg(long)]
        delegation_token: Option<String>,
        /// Optional task identifier scoping delegation and IFC taint state (falls back to DBOX_TASK_ID).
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
        #[arg(long)]
        pdp: String,
        /// Optional Bearer token for PDP authentication (falls back to DBOX_TOKEN).
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        group_id: Option<String>,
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
        #[arg(long)]
        pdp: String,
        #[arg(long)]
        file: PathBuf,
        /// Optional Bearer token for PDP authentication (falls back to DBOX_TOKEN).
        #[arg(long)]
        token: Option<String>,
    },
    /// Fetch the active policy from the PDP.
    Get {
        #[arg(long)]
        pdp: String,
        /// Optional Bearer token for PDP authentication (falls back to DBOX_TOKEN).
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
    match cli.command {
        Command::Shell {
            pdp,
            agent_id,
            group_id,
            home,
            binds,
            egress,
            token,
            delegation_token,
            task_id,
            cmd,
        } => {
            let mut config = NodeConfig::new(pdp, agent_id);
            config.group_id = group_id;
            config.home = home;
            apply_cli_env_to_node_config(&mut config, token, delegation_token, task_id, |key| {
                std::env::var(key).ok()
            });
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
            group_id,
            listen,
            ca_dir,
            token,
            delegation_token,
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

            let mut config = NodeConfig::new(pdp, agent_id);
            config.group_id = group_id;
            apply_cli_env_to_node_config(&mut config, token, delegation_token, task_id, |key| {
                std::env::var(key).ok()
            });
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
            PolicyCommand::Push { pdp, file, token } => {
                let source = std::fs::read_to_string(&file)?;
                let client = build_pdp_client(pdp, token)?;
                let resp = client.put_policies(source)?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(ExitCode::SUCCESS)
            }
            PolicyCommand::Get { pdp, token } => {
                let client = build_pdp_client(pdp, token)?;
                let resp = client.get_policies()?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::Events {
            pdp,
            token,
            group_id,
            agent_id,
            action,
            kind,
            since_offset,
            limit,
        } => {
            let client = build_pdp_client(pdp, token)?;
            let query = EventsQuery {
                group_id,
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

const ENV_DBOX_TOKEN: &str = "DBOX_TOKEN";
const ENV_DBOX_DELEGATION_TOKEN: &str = "DBOX_DELEGATION_TOKEN";
const ENV_DBOX_TASK_ID: &str = "DBOX_TASK_ID";

fn resolve_option_with_env(
    cli_value: Option<String>,
    env_key: &str,
    env_lookup: impl FnOnce(&str) -> Option<String>,
) -> Option<String> {
    cli_value.or_else(|| env_lookup(env_key).filter(|v| !v.is_empty()))
}

fn apply_cli_env_to_node_config(
    config: &mut NodeConfig,
    token: Option<String>,
    delegation_token: Option<String>,
    task_id: Option<String>,
    mut env_lookup: impl FnMut(&str) -> Option<String>,
) {
    config.auth_token = resolve_option_with_env(token, ENV_DBOX_TOKEN, &mut env_lookup);
    config.delegation_token =
        resolve_option_with_env(delegation_token, ENV_DBOX_DELEGATION_TOKEN, &mut env_lookup);
    config.task_id = resolve_option_with_env(task_id, ENV_DBOX_TASK_ID, &mut env_lookup);
}

fn resolve_auth_token(cli_token: Option<String>) -> Option<String> {
    resolve_option_with_env(cli_token, ENV_DBOX_TOKEN, |key| std::env::var(key).ok())
}

fn build_pdp_client(pdp: String, token: Option<String>) -> Result<PdpClient, ClientError> {
    let mut cfg = PdpClientConfig::new(pdp);
    cfg.auth_token = resolve_auth_token(token);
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
    fn cli_parses_delegation_token_and_task_id_for_shell_and_egress() {
        let shell_cli = Cli::try_parse_from([
            "dbox-node",
            "shell",
            "--pdp",
            "http://127.0.0.1:8080",
            "--agent-id",
            "agent-a",
            "--delegation-token",
            "deleg-shell",
            "--task-id",
            "task-shell",
            "--cmd",
            "echo ok",
        ])
        .expect("parse shell cli with delegation flags");
        match shell_cli.command {
            Command::Shell {
                delegation_token,
                task_id,
                ..
            } => {
                assert_eq!(delegation_token.as_deref(), Some("deleg-shell"));
                assert_eq!(task_id.as_deref(), Some("task-shell"));
            }
            _ => panic!("expected Command::Shell"),
        }

        let shell_default = Cli::try_parse_from([
            "dbox-node",
            "shell",
            "--pdp",
            "http://127.0.0.1:8080",
            "--agent-id",
            "agent-a",
            "--cmd",
            "echo ok",
        ])
        .expect("parse shell cli without delegation flags");
        match shell_default.command {
            Command::Shell {
                delegation_token,
                task_id,
                ..
            } => {
                assert_eq!(delegation_token, None);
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
            "--delegation-token",
            "deleg-egress",
            "--task-id",
            "task-egress",
        ])
        .expect("parse egress cli with delegation flags");
        match egress_cli.command {
            Command::Egress {
                delegation_token,
                task_id,
                ..
            } => {
                assert_eq!(delegation_token.as_deref(), Some("deleg-egress"));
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
        .expect("parse egress cli without delegation flags");
        match egress_default.command {
            Command::Egress {
                delegation_token,
                task_id,
                ..
            } => {
                assert_eq!(delegation_token, None);
                assert_eq!(task_id, None);
            }
            _ => panic!("expected Command::Egress"),
        }
    }

    #[test]
    fn delegation_token_and_task_id_fall_back_to_env_when_cli_absent() {
        let env_map = |key: &str| match key {
            ENV_DBOX_TOKEN => Some("env-auth".to_string()),
            ENV_DBOX_DELEGATION_TOKEN => Some("env-deleg".to_string()),
            ENV_DBOX_TASK_ID => Some("env-task".to_string()),
            _ => None,
        };

        let mut cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        apply_cli_env_to_node_config(&mut cfg, None, None, None, env_map);
        assert_eq!(cfg.auth_token.as_deref(), Some("env-auth"));
        assert_eq!(cfg.delegation_token.as_deref(), Some("env-deleg"));
        assert_eq!(cfg.task_id.as_deref(), Some("env-task"));

        // Explicit CLI flags override environment variables.
        let mut override_cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        apply_cli_env_to_node_config(
            &mut override_cfg,
            Some("cli-auth".to_string()),
            Some("cli-deleg".to_string()),
            Some("cli-task".to_string()),
            env_map,
        );
        assert_eq!(override_cfg.auth_token.as_deref(), Some("cli-auth"));
        assert_eq!(override_cfg.delegation_token.as_deref(), Some("cli-deleg"));
        assert_eq!(override_cfg.task_id.as_deref(), Some("cli-task"));

        // Empty environment values are ignored.
        let mut empty_env_cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        apply_cli_env_to_node_config(
            &mut empty_env_cfg,
            None,
            None,
            None,
            |_| Some(String::new()),
        );
        assert_eq!(empty_env_cfg.auth_token, None);
        assert_eq!(empty_env_cfg.delegation_token, None);
        assert_eq!(empty_env_cfg.task_id, None);

        // Missing environment variables leave fields unset.
        let mut missing_env_cfg = NodeConfig::new("http://127.0.0.1:8080", "agent-a");
        apply_cli_env_to_node_config(&mut missing_env_cfg, None, None, None, |_| None);
        assert_eq!(missing_env_cfg.auth_token, None);
        assert_eq!(missing_env_cfg.delegation_token, None);
        assert_eq!(missing_env_cfg.task_id, None);
    }
}
