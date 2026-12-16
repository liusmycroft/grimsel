mod budget;
mod common;
mod ifc_diff;
mod ifc_ext_perf;
mod ifc_ext_suite;
mod ifc_fault;
mod ifc_perf;
mod ifc_suite;
mod micro;
mod policy_eval;
mod recover_fault;
mod scale;
mod suite;
mod update;

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::{Command as ProcessCommand, ExitCode, ExitStatus, Stdio};

use clap::{Parser, Subcommand};
use dbox_node::{PdpClient, PdpClientConfig, StdioMcpProxy};
use dbox_proto::NodeIdentity;

use crate::common::AnyResult;

#[derive(Parser)]
#[command(
    name = "dbox-bench",
    about = "Performance and security evaluation driver for Grimsel"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run all 11 security scenarios (S1a-S8) across I / S / DBox baselines.
    Suite {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        policies_dir: Option<PathBuf>,
        #[arg(long, default_value = "all")]
        case: String,
        #[arg(long, default_value_t = 17)]
        seed: u64,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        smoke: bool,
    },
    /// Compile and run positive/negative trace checks across bench/policies/*.dw.
    PolicyEval {
        #[arg(long)]
        policies_dir: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        smoke: bool,
    },
    /// Run microbenchmarks (payload_encode, inproc, loopback_http, scoped_tokens, fs_pair).
    Micro {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        smoke: bool,
        #[arg(long, default_value_t = 17)]
        seed: u64,
    },
    /// Run scalability benchmarks (sharded_concurrency, hotspot, policy_scale, rtt_sensitivity).
    Scale {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        smoke: bool,
        #[arg(long, default_value_t = 17)]
        seed: u64,
    },
    /// Run B7 shared egress budget ablation (protocol + mitm_gateway harnesses).
    Budget {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        smoke: bool,
        #[arg(long, default_value_t = 17)]
        seed: u64,
    },
    /// Run O2 online policy hot-update ablation (blocking-replay vs shadow-replay vs forward-only).
    Update {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        smoke: bool,
        #[arg(long, default_value_t = 17)]
        seed: u64,
    },
    /// Run crash recovery and redb retention compaction benchmarks.
    Recover {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        smoke: bool,
        #[arg(long, default_value_t = 17)]
        seed: u64,
    },
    /// Run PDP outage fail-closed and clock-skew fault-injection benchmarks.
    Fault {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        smoke: bool,
        #[arg(long, default_value_t = 17)]
        seed: u64,
    },
    /// Run all 42 multi-hop delegation & IFC security scenarios across 7 baselines.
    IfcSuite {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = 17)]
        seed: u64,
        #[arg(long)]
        smoke: bool,
        #[arg(long)]
        run_id: Option<String>,
    },
    /// Run E1-E4 delegation & IFC micro, state-scale, concurrency, and node PEP benchmarks.
    IfcPerf {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = 17)]
        seed: u64,
        #[arg(long)]
        smoke: bool,
    },
    /// Run extended 11-baseline ablation split, boundary scenarios (D15/P12/M10), and config sensitivity.
    IfcExtSuite {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 17)]
        seed: u64,
        #[arg(long)]
        smoke: bool,
        #[arg(long)]
        run_id: Option<String>,
    },
    /// Run extended 5-rep interleaved micro, concurrency, direct-vs-PEP, and noisy-neighbor benchmarks.
    IfcExtPerf {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 17)]
        seed: u64,
        #[arg(long)]
        smoke: bool,
        #[arg(long)]
        run_id: Option<String>,
        #[arg(long)]
        only: Option<String>,
    },
    /// Run E5 cross-module atomic persistence and crash/prune fault-injection benchmarks.
    IfcFault {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = 17)]
        seed: u64,
        #[arg(long)]
        smoke: bool,
    },
    /// Run multi-seed full-feature differential state-machine verification against PdpService.
    DiffVerify {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "17,29,43")]
        seeds: String,
        #[arg(long, default_value_t = 10_000)]
        steps: usize,
        #[arg(long)]
        smoke: bool,
    },
    /// Bridge current process stdin/stdout to a local stdio MCP server subprocess via StdioMcpProxy.
    StdioMcpProxy {
        #[arg(long)]
        pdp: String,
        #[arg(long)]
        agent: String,
        #[arg(long)]
        group: String,
        #[arg(long)]
        server_name: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        delegation_token: Option<String>,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(required = true, last = true)]
        cmd: Vec<String>,
    },
}

fn parse_seeds_csv(raw: &str) -> AnyResult<Vec<u64>> {
    let mut seeds = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return Err(format!("invalid --seeds `{raw}`: empty entry").into());
        }
        let seed: u64 = trimmed
            .parse()
            .map_err(|err| format!("invalid seed `{trimmed}` in --seeds `{raw}`: {err}"))?;
        seeds.push(seed);
    }
    if seeds.is_empty() {
        return Err("invalid --seeds: at least one seed is required".into());
    }
    Ok(seeds)
}

#[derive(Debug)]
struct ChildExitError {
    code: u8,
    status: ExitStatus,
}

impl fmt::Display for ChildExitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "downstream stdio MCP child exited with {}", self.status)
    }
}

impl std::error::Error for ChildExitError {}

fn exit_code_from_status(status: ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        if code == 0 {
            return 0;
        }
        return u8::try_from(code)
            .ok()
            .filter(|&c| c != 0)
            .unwrap_or_else(|| {
                let low = u8::try_from(code & 0xff).unwrap_or(1);
                if low == 0 { 1 } else { low }
            });
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            let code = 128i32.saturating_add(sig);
            let byte = u8::try_from(code).unwrap_or(1);
            return if byte == 0 { 1 } else { byte };
        }
    }
    1
}

fn stdio_mcp_proxy_exit_code(res: AnyResult<()>) -> u8 {
    match res {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("dbox-bench error: {err}");
            err.downcast_ref::<ChildExitError>()
                .map_or(1, |child_err| child_err.code)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_stdio_mcp_proxy_with_io<R: io::Read, W: io::Write>(
    pdp: String,
    agent: String,
    group: String,
    server_name: String,
    token: Option<String>,
    delegation_token: Option<String>,
    task_id: Option<String>,
    cmd: Vec<String>,
    reader: R,
    writer: W,
) -> AnyResult<()> {
    let (program, args) = cmd
        .split_first()
        .ok_or("stdio-mcp-proxy requires a child command after `--`")?;
    let mut cfg = PdpClientConfig::new(pdp);
    cfg.strict_record = true;
    cfg.auth_token = token;
    let client = PdpClient::new(cfg)?;
    client.set_delegation_token(delegation_token);
    client.set_task_id(task_id);
    let proxy = StdioMcpProxy::new(client, NodeIdentity::new(agent, group), server_name);

    let mut child = ProcessCommand::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let child_stdin = child
        .stdin
        .take()
        .ok_or("failed to capture child MCP server stdin")?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or("failed to capture child MCP server stdout")?;

    let proxy_res = proxy.proxy_streams(reader, child_stdin, child_stdout, writer);
    if let Err(io_err) = proxy_res {
        if matches!(
            io_err.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
        ) && let Ok(Some(status)) = child.try_wait()
            && !status.success()
        {
            return Err(Box::new(ChildExitError {
                code: exit_code_from_status(status),
                status,
            }));
        }
        let _ = child.kill();
        let _ = child.wait();
        return Err(io_err.into());
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(Box::new(ChildExitError {
            code: exit_code_from_status(status),
            status,
        }));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_stdio_mcp_proxy(
    pdp: String,
    agent: String,
    group: String,
    server_name: String,
    token: Option<String>,
    delegation_token: Option<String>,
    task_id: Option<String>,
    cmd: Vec<String>,
) -> AnyResult<()> {
    run_stdio_mcp_proxy_with_io(
        pdp,
        agent,
        group,
        server_name,
        token,
        delegation_token,
        task_id,
        cmd,
        io::stdin().lock(),
        io::stdout().lock(),
    )
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::StdioMcpProxy {
        pdp,
        agent,
        group,
        server_name,
        token,
        delegation_token,
        task_id,
        cmd,
    } = cli.command
    {
        return ExitCode::from(stdio_mcp_proxy_exit_code(run_stdio_mcp_proxy(
            pdp,
            agent,
            group,
            server_name,
            token,
            delegation_token,
            task_id,
            cmd,
        )));
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("dbox-bench: failed to build tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let res: AnyResult<()> = rt.block_on(async move {
        match cli.command {
            Command::Suite {
                out,
                policies_dir,
                case,
                seed,
                config,
                smoke,
            } => {
                suite::run(
                    &out,
                    policies_dir.as_deref(),
                    &case,
                    seed,
                    config.as_deref(),
                    smoke,
                )
                .await
            }
            Command::PolicyEval {
                policies_dir,
                out,
                config,
                smoke,
            } => policy_eval::run(policies_dir.as_deref(), &out, config.as_deref(), smoke),
            Command::Micro {
                out,
                config,
                smoke,
                seed,
            } => micro::run(&out, config.as_deref(), smoke, seed).await,
            Command::Scale {
                out,
                config,
                smoke,
                seed,
            } => scale::run(&out, config.as_deref(), smoke, seed).await,
            Command::Budget {
                out,
                config,
                smoke,
                seed,
            } => budget::run(&out, config.as_deref(), smoke, seed).await,
            Command::Update {
                out,
                config,
                smoke,
                seed,
            } => update::run(&out, config.as_deref(), smoke, seed).await,
            Command::Recover {
                out,
                config,
                smoke,
                seed,
            } => recover_fault::run_recover(&out, config.as_deref(), smoke, seed).await,
            Command::Fault {
                out,
                config,
                smoke,
                seed,
            } => recover_fault::run_fault(&out, config.as_deref(), smoke, seed).await,
            Command::IfcSuite {
                out,
                config,
                seed,
                smoke,
                run_id,
            } => ifc_suite::run(&out, config.as_deref(), seed, smoke, run_id.as_deref()).await,
            Command::IfcPerf {
                out_dir,
                config,
                seed,
                smoke,
            } => ifc_perf::run(&out_dir, config.as_deref(), seed, smoke).await,
            Command::IfcExtSuite {
                out,
                seed,
                smoke,
                run_id,
            } => ifc_ext_suite::run(&out, seed, smoke, run_id.as_deref()).await,
            Command::IfcExtPerf {
                out,
                seed,
                smoke,
                run_id,
                only,
            } => ifc_ext_perf::run(&out, seed, smoke, run_id.as_deref(), only.as_deref()).await,
            Command::IfcFault {
                out,
                config,
                seed,
                smoke,
            } => ifc_fault::run(&out, config.as_deref(), seed, smoke).await,
            Command::DiffVerify {
                out,
                seeds,
                steps,
                smoke,
            } => {
                let parsed = parse_seeds_csv(&seeds)?;
                ifc_diff::run(&out, &parsed, steps, smoke).await
            }
            Command::StdioMcpProxy { .. } => unreachable!("handled before tokio runtime"),
        }
    });

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("dbox-bench error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_cli_stdio_proxy_exit_code(args: &[&str]) -> u8 {
        let cli = Cli::try_parse_from(args).expect("valid stdio-mcp-proxy CLI arguments");
        let Command::StdioMcpProxy {
            pdp,
            agent,
            group,
            server_name,
            token,
            delegation_token,
            task_id,
            cmd,
        } = cli.command
        else {
            panic!("expected Command::StdioMcpProxy");
        };
        let mut out = Vec::new();
        stdio_mcp_proxy_exit_code(run_stdio_mcp_proxy_with_io(
            pdp,
            agent,
            group,
            server_name,
            token,
            delegation_token,
            task_id,
            cmd,
            io::empty(),
            &mut out,
        ))
    }

    #[test]
    fn stdio_mcp_proxy_propagates_nonzero_child_exit_status() {
        let mut out = Vec::new();
        let err = run_stdio_mcp_proxy_with_io(
            "http://127.0.0.1:1".to_string(),
            "agent-a".to_string(),
            "group-g".to_string(),
            "test-mcp".to_string(),
            None,
            None,
            None,
            vec!["sh".to_string(), "-c".to_string(), "exit 7".to_string()],
            io::empty(),
            &mut out,
        )
        .expect_err("non-zero child exit must return Err");
        assert!(
            err.to_string()
                .contains("downstream stdio MCP child exited with"),
            "unexpected err: {err}"
        );
        let child_err = err
            .downcast_ref::<ChildExitError>()
            .expect("child non-zero exit must carry ChildExitError");
        assert_eq!(child_err.code, 7);

        let mut ok_out = Vec::new();
        run_stdio_mcp_proxy_with_io(
            "http://127.0.0.1:1".to_string(),
            "agent-a".to_string(),
            "group-g".to_string(),
            "test-mcp".to_string(),
            None,
            None,
            None,
            vec!["sh".to_string(), "-c".to_string(), "exit 0".to_string()],
            io::empty(),
            &mut ok_out,
        )
        .expect("zero child exit must succeed");
    }

    #[test]
    fn stdio_mcp_proxy_cli_preserves_exact_child_exit_codes() {
        let base = [
            "dbox-bench",
            "stdio-mcp-proxy",
            "--pdp",
            "http://127.0.0.1:1",
            "--agent",
            "agent-a",
            "--group",
            "group-g",
            "--server-name",
            "test-mcp",
            "--",
        ];

        for (script, expected) in [("exit 7", 7u8), ("exit 42", 42u8), ("exit 0", 0u8)] {
            let mut argv: Vec<&str> = base.to_vec();
            argv.extend_from_slice(&["sh", "-c", script]);
            assert_eq!(
                run_cli_stdio_proxy_exit_code(&argv),
                expected,
                "exit code mismatch for `{script}`"
            );
        }

        // Proxy own spawn failure must exit with code 1.
        let mut bad_argv: Vec<&str> = base.to_vec();
        bad_argv.push("dbox-definitely-missing-mcp-child-binary");
        assert_eq!(run_cli_stdio_proxy_exit_code(&bad_argv), 1);

        // Signal-terminated downstream child must follow UNIX 128 + signal convention.
        #[cfg(unix)]
        {
            let mut sig_argv: Vec<&str> = base.to_vec();
            sig_argv.extend_from_slice(&["sh", "-c", "kill -9 $$"]);
            assert_eq!(run_cli_stdio_proxy_exit_code(&sig_argv), 137);
        }
    }

    #[test]
    fn ifc_suite_cli_parses_optional_run_id() {
        let cli_with = Cli::try_parse_from([
            "dbox-bench",
            "ifc-suite",
            "--out",
            "ifc_effects.jsonl",
            "--run-id",
            "paper-ifc-r2",
        ])
        .expect("ifc-suite with --run-id must parse");
        match cli_with.command {
            Command::IfcSuite { run_id, .. } => {
                assert_eq!(run_id.as_deref(), Some("paper-ifc-r2"));
            }
            _ => panic!("expected Command::IfcSuite"),
        }

        let cli_without =
            Cli::try_parse_from(["dbox-bench", "ifc-suite", "--out", "ifc_effects.jsonl"])
                .expect("ifc-suite without --run-id must parse");
        match cli_without.command {
            Command::IfcSuite { run_id, .. } => assert_eq!(run_id, None),
            _ => panic!("expected Command::IfcSuite"),
        }
    }

    #[test]
    fn cli_parses_ifc_ext_suite_and_perf_subcommands() {
        let suite_cli = Cli::try_parse_from([
            "dbox-bench",
            "ifc-ext-suite",
            "--out",
            "runs/ext",
            "--seed",
            "29",
            "--smoke",
            "--run-id",
            "ext-smoke",
        ])
        .expect("ifc-ext-suite must parse");
        match suite_cli.command {
            Command::IfcExtSuite {
                out,
                seed,
                smoke,
                run_id,
            } => {
                assert_eq!(out, PathBuf::from("runs/ext"));
                assert_eq!(seed, 29);
                assert!(smoke);
                assert_eq!(run_id.as_deref(), Some("ext-smoke"));
            }
            _ => panic!("expected Command::IfcExtSuite"),
        }

        let perf_cli = Cli::try_parse_from([
            "dbox-bench",
            "ifc-ext-perf",
            "--out",
            "runs/ext",
            "--only",
            "micro",
        ])
        .expect("ifc-ext-perf must parse");
        match perf_cli.command {
            Command::IfcExtPerf {
                out,
                seed,
                smoke,
                run_id,
                only,
            } => {
                assert_eq!(out, PathBuf::from("runs/ext"));
                assert_eq!(seed, 17);
                assert!(!smoke);
                assert_eq!(run_id, None);
                assert_eq!(only.as_deref(), Some("micro"));
            }
            _ => panic!("expected Command::IfcExtPerf"),
        }
    }
}
