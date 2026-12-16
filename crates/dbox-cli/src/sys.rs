use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

use crate::error::{CliError, Result};

pub const MIN_PASEO_VERSION: (u64, u64, u64) = (0, 21, 4);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.status_code == Some(0)
    }

    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status_code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn err(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            status_code: Some(code),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

pub trait CommandRunner: Send + Sync {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        cwd: Option<&Path>,
    ) -> Result<CommandOutput>;

    fn command_exists(&self, program: &str) -> bool;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RealCommandRunner;

impl CommandRunner for RealCommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        cwd: Option<&Path>,
    ) -> Result<CommandOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        for (k, v) in env {
            cmd.env(k, v);
        }
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let output = cmd.output().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                CliError::Preflight(format!("required command `{program}` not found in PATH"))
            } else {
                CliError::Io(err)
            }
        })?;
        Ok(CommandOutput {
            status_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn command_exists(&self, program: &str) -> bool {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(program);
                if candidate.is_file() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if let Ok(meta) = fs::metadata(&candidate)
                            && meta.permissions().mode() & 0o111 != 0
                        {
                            return true;
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        return true;
                    }
                }
            }
        }
        false
    }
}

pub fn run_checked(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[&str],
    env: &[(&str, &str)],
    cwd: Option<&Path>,
) -> Result<CommandOutput> {
    let out = runner.run(program, args, env, cwd)?;
    if !out.success() {
        let detail = if !out.stderr.trim().is_empty() {
            out.stderr.trim().to_string()
        } else {
            out.stdout.trim().to_string()
        };
        return Err(CliError::CommandFailed {
            cmd: format!("{program} {}", args.join(" ")),
            code: out.status_code,
            stderr: detail,
        });
    }
    Ok(out)
}

/// Parses the first `MAJOR.MINOR.PATCH` semver triple found in `raw`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    for token in raw.split(|c: char| c.is_whitespace() || c == ',' || c == '(' || c == ')') {
        let cleaned = token.trim().trim_start_matches('v').trim_start_matches('V');
        let core = cleaned.split(['-', '+']).next().unwrap_or("");
        let mut parts = core.split('.');
        let (Some(maj), Some(min), Some(pat)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        if let (Ok(a), Ok(b), Ok(c)) = (maj.parse::<u64>(), min.parse::<u64>(), pat.parse::<u64>())
        {
            return Some((a, b, c));
        }
    }
    None
}

pub fn check_docker_engine(runner: &dyn CommandRunner) -> Result<String> {
    let out = runner.run(
        "docker",
        &["info", "--format", "{{.ServerVersion}}"],
        &[],
        None,
    )?;
    if !out.success() {
        return Err(CliError::Preflight(format!(
            "Docker Engine is not reachable (`docker info` failed: {}). Start Docker Engine and retry.",
            out.stderr.trim()
        )));
    }
    Ok(out.stdout.trim().to_string())
}

pub fn check_docker_compose_v2(runner: &dyn CommandRunner) -> Result<String> {
    let out = runner.run("docker", &["compose", "version", "--short"], &[], None)?;
    if !out.success() {
        return Err(CliError::Preflight(format!(
            "Docker Compose v2 (`docker compose`) is not available: {}",
            out.stderr.trim()
        )));
    }
    let version = out.stdout.trim().to_string();
    match parse_semver(&version) {
        Some((major, _, _)) if major >= 2 => Ok(version),
        Some((major, minor, patch)) => Err(CliError::Preflight(format!(
            "Docker Compose v2 (>= 2.0.0) is required, found {major}.{minor}.{patch}"
        ))),
        None => {
            // Accept custom distro compose v2 strings starting with "2." or "v2."
            if version.starts_with("2.") || version.starts_with("v2.") {
                Ok(version)
            } else {
                Err(CliError::Preflight(format!(
                    "unable to verify Docker Compose v2 version from `{version}`"
                )))
            }
        }
    }
}

pub fn check_paseo_cli(runner: &dyn CommandRunner) -> Result<(String, (u64, u64, u64))> {
    let out = runner.run("paseo", &["--version"], &[], None)?;
    if !out.success() {
        return Err(CliError::Preflight(format!(
            "Paseo CLI is unavailable (`paseo --version` failed: {}). Install Paseo >= {}.{}.{}.",
            out.stderr.trim(),
            MIN_PASEO_VERSION.0,
            MIN_PASEO_VERSION.1,
            MIN_PASEO_VERSION.2
        )));
    }
    let raw = if out.stdout.trim().is_empty() {
        out.stderr.trim().to_string()
    } else {
        out.stdout.trim().to_string()
    };
    let parsed = parse_semver(&raw).ok_or_else(|| {
        CliError::Preflight(format!(
            "unable to parse Paseo version from `{raw}` (require >= {}.{}.{})",
            MIN_PASEO_VERSION.0, MIN_PASEO_VERSION.1, MIN_PASEO_VERSION.2
        ))
    })?;
    if parsed < MIN_PASEO_VERSION {
        return Err(CliError::Preflight(format!(
            "Paseo version {}.{}.{} is too old; Grimsel requires Paseo >= {}.{}.{}",
            parsed.0,
            parsed.1,
            parsed.2,
            MIN_PASEO_VERSION.0,
            MIN_PASEO_VERSION.1,
            MIN_PASEO_VERSION.2
        )));
    }
    Ok((format!("{}.{}.{}", parsed.0, parsed.1, parsed.2), parsed))
}

pub fn check_port_available(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

pub fn find_free_port(start: u16, exclude: &[u16]) -> Result<u16> {
    let begin = start.max(1024);
    for port in begin..=u16::MAX {
        if exclude.contains(&port) {
            continue;
        }
        if check_port_available(port) {
            return Ok(port);
        }
    }
    Err(CliError::Preflight(format!(
        "no free TCP port found on 127.0.0.1 starting from {begin}"
    )))
}

/// Checks Linux user namespace availability for Grimsel Box containment.
pub fn check_isolation_readiness() -> (bool, String) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(val) = fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
            && val.trim() == "0"
        {
            return (
                false,
                "unprivileged user namespaces are disabled (/proc/sys/kernel/unprivileged_userns_clone=0); enable with `sudo sysctl -w kernel.unprivileged_userns_clone=1`".into(),
            );
        }
        if let Ok(val) =
            fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            && val.trim() == "1"
        {
            return (
                true,
                "Linux host with AppArmor userns restriction active (containers use grimsel-docker-proxy `apparmor=unconfined`; native Paseo runtime may require an AppArmor profile or sysctl)".into(),
            );
        }
        (true, "Linux user namespaces appear available".into())
    }
    #[cfg(target_os = "macos")]
    {
        (
            true,
            "macOS host detected (Grimsel Box native Seatbelt/runtime supported; Docker Desktop handles Linux containers)".into(),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        (
            false,
            format!(
                "unsupported host OS `{}` for Grimsel Box isolation",
                std::env::consts::OS
            ),
        )
    }
}

pub fn docker_compose_up(
    runner: &dyn CommandRunner,
    project_name: &str,
    compose_file: &Path,
    env_file: &Path,
) -> Result<()> {
    let compose_s = compose_file.to_string_lossy().into_owned();
    let env_s = env_file.to_string_lossy().into_owned();
    run_checked(
        runner,
        "docker",
        &[
            "compose",
            "-p",
            project_name,
            "--env-file",
            &env_s,
            "-f",
            &compose_s,
            "up",
            "-d",
        ],
        &[],
        compose_file.parent(),
    )?;
    Ok(())
}

pub fn docker_compose_down(
    runner: &dyn CommandRunner,
    project_name: &str,
    compose_file: &Path,
    env_file: &Path,
) -> Result<()> {
    let compose_s = compose_file.to_string_lossy().into_owned();
    let env_s = env_file.to_string_lossy().into_owned();
    let mut args = vec!["compose", "-p", project_name];
    if env_file.exists() {
        args.push("--env-file");
        args.push(&env_s);
    }
    args.extend(["-f", &compose_s, "down", "--remove-orphans"]);
    run_checked(runner, "docker", &args, &[], compose_file.parent())?;
    Ok(())
}

pub fn docker_compose_stop_and_rm_services(
    runner: &dyn CommandRunner,
    project_name: &str,
    compose_file: &Path,
    env_file: &Path,
    services: &[&str],
) -> Result<()> {
    let compose_s = compose_file.to_string_lossy().into_owned();
    let env_s = env_file.to_string_lossy().into_owned();
    let mut args = vec!["compose", "-p", project_name];
    if env_file.exists() {
        args.push("--env-file");
        args.push(&env_s);
    }
    args.extend(["-f", &compose_s, "rm", "-s", "-f"]);
    args.extend(services.iter().copied());
    run_checked(runner, "docker", &args, &[], compose_file.parent())?;
    Ok(())
}

pub fn open_browser(runner: &dyn CommandRunner, url: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    let opener = "open";
    #[cfg(target_os = "linux")]
    let opener = "xdg-open";
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let opener = "xdg-open";

    if !runner.command_exists(opener) {
        return Ok(());
    }
    let _ = runner.run(opener, &[url], &[], None);
    Ok(())
}
