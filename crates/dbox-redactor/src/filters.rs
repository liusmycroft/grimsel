//! Dual-engine fail-closed filter pipeline: linear-time regex engine and isolated external scripts.

use std::collections::HashSet;
use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Notify;

use crate::config::{FiltersConfig, RegexFilterMode, ScriptFilterConfig, is_forbidden_env_var};
use crate::error::RedactorError;

/// Built-in linear-time secret detection preset name.
pub const PRESET_SECRETS_DEFAULT: &str = "secrets-default";

/// Maximum length of a scrubbed reason string emitted to audit or status updates.
const MAX_SCRUBBED_REASON_CHARS: usize = 240;
/// Maximum length of a structured JSON denial reason extracted from an external script.
const MAX_SCRIPT_JSON_REASON_CHARS: usize = 160;

/// Minimal baseline environment variables preserved for external script execution.
const SAFE_BASELINE_ENV_VARS: &[&str] = &["PATH", "LANG", "LC_ALL"];

/// Regex engine type that produced a [`FilterFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterEngine {
    /// Built-in linear-time preset regex rule.
    BuiltinRegex,
    /// User-defined linear-time custom regex rule.
    CustomRegex,
    /// Isolated external script filter.
    Script,
}

/// Outcome of a single filter rule evaluation (never contains matched secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterFinding {
    /// Stable rule identifier.
    pub filter_id: String,
    /// Engine that executed this rule.
    pub engine: FilterEngine,
    /// Whether this rule passed.
    pub passed: bool,
    /// Static or scrubbed human-readable summary.
    pub message: String,
}

/// Aggregate result of running the filter pipeline on a file snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterOutcome {
    /// `true` only when every configured filter passed with zero errors (fail-closed).
    pub approved: bool,
    /// Lowercase hex SHA-256 of the scanned byte snapshot.
    pub sha256: String,
    /// Number of bytes scanned.
    pub bytes_scanned: usize,
    /// Individual filter findings in evaluation order.
    pub findings: Vec<FilterFinding>,
    /// Scrubbed summary reason when `approved == false`.
    pub rejection_reason: Option<String>,
}

/// Safe metadata passed to external script filters via `GRIMSEL_REVIEW_*` environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewContext {
    /// Sandbox path (or local file path in dry-run `test` mode).
    pub path: String,
    /// Workspace identifier.
    pub workspace_id: String,
    /// Typed object reference from the completion record.
    pub object_ref: String,
    /// Monotonic object version bound to this snapshot.
    pub object_version: u64,
    /// Lowercase 64-character hex SHA-256 of the exact snapshot bytes.
    pub content_sha256: String,
}

/// Controls whether pipeline evaluation short-circuits on the first rejection or evaluates all rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvaluateMode {
    /// Stop immediately on the first failed filter (recommended for daemon review).
    FailFast,
    /// Evaluate every configured filter and report all findings (recommended for dry-run `test`).
    EvaluateAll,
}

#[derive(Debug, Clone)]
struct CompiledRegexRule {
    id: String,
    engine: FilterEngine,
    mode: RegexFilterMode,
    regex: Regex,
    message: String,
}

#[derive(Debug, Clone)]
struct CompiledScriptRule {
    id: String,
    command: Vec<String>,
    timeout_secs: u64,
    max_output_bytes: usize,
    pass_stdin: bool,
    json_output: bool,
    env_passthrough: Vec<String>,
}

/// Compiled dual-engine fail-closed filter pipeline.
#[derive(Debug, Clone)]
pub struct FilterPipeline {
    agent_key_env: String,
    active_presets: Vec<String>,
    regex_rules: Vec<CompiledRegexRule>,
    custom_regex_count: usize,
    script_rules: Vec<CompiledScriptRule>,
    scrub_regexes: Vec<Regex>,
}

impl FilterPipeline {
    /// Compiles and validates all presets, custom regex rules, and external script filters.
    pub fn compile(config: &FiltersConfig, agent_key_env: &str) -> Result<Self, RedactorError> {
        let mut active_presets = Vec::new();
        let mut seen_presets = HashSet::new();
        let mut regex_rules = Vec::new();

        // Always compile the built-in secret patterns for output scrubbing even if the preset is not enabled.
        let default_secret_rules = compile_secrets_default_rules()?;
        let mut scrub_regexes: Vec<Regex> = default_secret_rules
            .iter()
            .map(|r| r.regex.clone())
            .collect();

        for preset in &config.builtin_presets {
            let trimmed = preset.trim();
            match trimmed {
                PRESET_SECRETS_DEFAULT => {
                    if seen_presets.insert(trimmed.to_string()) {
                        active_presets.push(trimmed.to_string());
                        regex_rules.extend(default_secret_rules.iter().cloned());
                    }
                }
                other => {
                    return Err(RedactorError::Config(format!(
                        "unknown builtin filter preset '{other}' (supported: '{PRESET_SECRETS_DEFAULT}')"
                    )));
                }
            }
        }

        let mut seen_regex_ids = HashSet::new();
        for rule in &config.regex {
            let id = rule.id.trim();
            if id.is_empty() {
                return Err(RedactorError::Config(
                    "filters.regex rule id must not be empty".to_string(),
                ));
            }
            if !seen_regex_ids.insert(id.to_string()) {
                return Err(RedactorError::Config(format!(
                    "duplicate filters.regex rule id '{id}'"
                )));
            }
            if rule.pattern.is_empty() {
                return Err(RedactorError::Config(format!(
                    "filters.regex rule '{id}' pattern must not be empty"
                )));
            }
            let regex = RegexBuilder::new(&rule.pattern)
                .size_limit(2 * 1024 * 1024)
                .build()
                .map_err(|err| {
                    RedactorError::Config(format!(
                        "invalid regex pattern in filters.regex rule '{id}': {err}"
                    ))
                })?;
            let message = if rule.message.trim().is_empty() {
                match rule.mode {
                    RegexFilterMode::Deny => format!("matched deny regex rule '{id}'"),
                    RegexFilterMode::Allow => format!("did not match required allow rule '{id}'"),
                }
            } else {
                rule.message.trim().to_string()
            };
            if rule.mode == RegexFilterMode::Deny {
                scrub_regexes.push(regex.clone());
            }
            regex_rules.push(CompiledRegexRule {
                id: id.to_string(),
                engine: FilterEngine::CustomRegex,
                mode: rule.mode,
                regex,
                message,
            });
        }

        let mut seen_script_ids = HashSet::new();
        let mut script_rules = Vec::with_capacity(config.script.len());
        for script in &config.script {
            let compiled = compile_script_rule(script, agent_key_env, &mut seen_script_ids)?;
            script_rules.push(compiled);
        }

        if regex_rules.is_empty() && script_rules.is_empty() {
            return Err(RedactorError::Config(
                "at least one filter (builtin_presets, filters.regex, or filters.script) must be configured"
                    .to_string(),
            ));
        }

        Ok(Self {
            agent_key_env: agent_key_env.to_string(),
            active_presets,
            custom_regex_count: config.regex.len(),
            regex_rules,
            script_rules,
            scrub_regexes,
        })
    }

    /// Returns `true` if at least one built-in or custom regex rule is configured.
    pub fn has_regex_filters(&self) -> bool {
        !self.regex_rules.is_empty()
    }

    /// Returns the list of enabled built-in preset names.
    pub fn active_presets(&self) -> &[String] {
        &self.active_presets
    }

    /// Returns the number of configured custom regex rules.
    pub fn custom_regex_count(&self) -> usize {
        self.custom_regex_count
    }

    /// Returns the number of configured external script filters.
    pub fn script_filter_count(&self) -> usize {
        self.script_rules.len()
    }

    /// Scrubs control characters and any secret-matching substrings from a reason or message string,
    /// ensuring sensitive values never leak into logs or status updates.
    pub fn scrub_text(&self, raw: &str) -> String {
        let mut sanitized = raw.to_string();
        for regex in &self.scrub_regexes {
            if regex.is_match(&sanitized) {
                sanitized = regex.replace_all(&sanitized, "[REDACTED]").into_owned();
            }
        }
        let collapsed: String = sanitized
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let normalized = collapsed.split_whitespace().collect::<Vec<_>>().join(" ");
        truncate_chars(&normalized, MAX_SCRUBBED_REASON_CHARS)
    }

    /// Evaluates the exact file snapshot bytes through all configured filters (fail-closed).
    ///
    /// Returns `Err(RedactorError::FileRejected(_))` if text decoding fails when required,
    /// `Err(RedactorError::FilterExecution { .. })` if an external script binary fails to spawn,
    /// or `Ok(FilterOutcome)` with `approved = true` only when every configured filter passes.
    pub async fn evaluate_bytes(
        &self,
        bytes: &[u8],
        sha256: &str,
        reject_binary: bool,
        ctx: &ReviewContext,
        mode: EvaluateMode,
    ) -> Result<FilterOutcome, RedactorError> {
        let maybe_text = validate_text_bytes(bytes, reject_binary, self.has_regex_filters())?;

        let mut findings = Vec::with_capacity(self.regex_rules.len() + self.script_rules.len());
        let mut first_rejection: Option<String> = None;

        if let Some(text) = maybe_text {
            for rule in &self.regex_rules {
                let matched = rule.regex.is_match(text);
                let passed = match rule.mode {
                    RegexFilterMode::Deny => !matched,
                    RegexFilterMode::Allow => matched,
                };
                let message = if passed {
                    "passed".to_string()
                } else {
                    rule.message.clone()
                };
                if !passed && first_rejection.is_none() {
                    first_rejection = Some(format!("{}: {}", rule.id, message));
                }
                findings.push(FilterFinding {
                    filter_id: rule.id.clone(),
                    engine: rule.engine,
                    passed,
                    message,
                });
                if !passed && mode == EvaluateMode::FailFast {
                    return Ok(FilterOutcome {
                        approved: false,
                        sha256: sha256.to_string(),
                        bytes_scanned: bytes.len(),
                        findings,
                        rejection_reason: first_rejection,
                    });
                }
            }
        }

        for script in &self.script_rules {
            let finding = self.run_script_filter(script, bytes, ctx).await?;
            let passed = finding.passed;
            if !passed && first_rejection.is_none() {
                first_rejection =
                    Some(format!("script:{}: {}", finding.filter_id, finding.message));
            }
            findings.push(finding);
            if !passed && mode == EvaluateMode::FailFast {
                return Ok(FilterOutcome {
                    approved: false,
                    sha256: sha256.to_string(),
                    bytes_scanned: bytes.len(),
                    findings,
                    rejection_reason: first_rejection,
                });
            }
        }

        Ok(FilterOutcome {
            approved: first_rejection.is_none(),
            sha256: sha256.to_string(),
            bytes_scanned: bytes.len(),
            findings,
            rejection_reason: first_rejection,
        })
    }

    async fn run_script_filter(
        &self,
        script: &CompiledScriptRule,
        bytes: &[u8],
        ctx: &ReviewContext,
    ) -> Result<FilterFinding, RedactorError> {
        let mut cmd = Command::new(&script.command[0]);
        cmd.args(&script.command[1..]);
        cmd.env_clear();

        for base_var in SAFE_BASELINE_ENV_VARS {
            if let Ok(val) = std::env::var(base_var) {
                cmd.env(base_var, val);
            }
        }
        for allowed_var in &script.env_passthrough {
            // Defense-in-depth re-check before spawning.
            if !is_forbidden_env_var(allowed_var, &self.agent_key_env)
                && let Ok(val) = std::env::var(allowed_var)
            {
                cmd.env(allowed_var, val);
            }
        }

        cmd.env("GRIMSEL_REVIEW_PATH", &ctx.path);
        cmd.env("GRIMSEL_REVIEW_WORKSPACE", &ctx.workspace_id);
        cmd.env("GRIMSEL_REVIEW_OBJECT_REF", &ctx.object_ref);
        cmd.env(
            "GRIMSEL_REVIEW_OBJECT_VERSION",
            ctx.object_version.to_string(),
        );
        cmd.env("GRIMSEL_REVIEW_SHA256", &ctx.content_sha256);

        cmd.stdin(if script.pass_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        cmd.kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = cmd.spawn().map_err(|err| RedactorError::FilterExecution {
            filter_id: script.id.clone(),
            message: self.scrub_text(&format!("failed to spawn script command: {err}")),
        })?;
        #[cfg(unix)]
        let mut pg_guard = ProcessGroupGuard::new(child.id());

        let stdin_handle = child.stdin.take();
        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| RedactorError::FilterExecution {
                filter_id: script.id.clone(),
                message: "failed to capture script stdout".to_string(),
            })?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| RedactorError::FilterExecution {
                filter_id: script.id.clone(),
                message: "failed to capture script stderr".to_string(),
            })?;

        let stdin_task = stdin_handle.map(|mut stdin| {
            let payload = bytes.to_vec();
            tokio::spawn(async move {
                if let Err(err) = stdin.write_all(&payload).await
                    && err.kind() != io::ErrorKind::BrokenPipe
                {
                    return Err(err);
                }
                let _ = stdin.shutdown().await;
                Ok(())
            })
        });

        let budget = Arc::new(AtomicUsize::new(0));
        let limit_exceeded = Arc::new(Notify::new());
        let max_bytes = script.max_output_bytes;

        let stdout_task = tokio::spawn(read_bounded(
            stdout_pipe,
            Arc::clone(&budget),
            max_bytes,
            Arc::clone(&limit_exceeded),
        ));
        let stderr_task = tokio::spawn(read_bounded(
            stderr_pipe,
            Arc::clone(&budget),
            max_bytes,
            Arc::clone(&limit_exceeded),
        ));

        let stdin_abort = stdin_task.as_ref().map(|h| h.abort_handle());
        let stdout_abort = stdout_task.abort_handle();
        let stderr_abort = stderr_task.abort_handle();

        let timeout = Duration::from_secs(script.timeout_secs);
        let wait_result = tokio::time::timeout(timeout, async {
            let status_or_exceeded = tokio::select! {
                biased;
                _ = limit_exceeded.notified() => Err(ScriptAbort::OutputExceeded),
                wait_res = child.wait() => Ok(wait_res),
            };
            match status_or_exceeded {
                Err(abort) => Ok::<_, io::Error>(Err(abort)),
                Ok(wait_res) => {
                    let status = wait_res?;
                    let stdout_res = stdout_task.await.map_err(|err| {
                        io::Error::other(format!("stdout reader join error: {err}"))
                    })??;
                    let stderr_res = stderr_task.await.map_err(|err| {
                        io::Error::other(format!("stderr reader join error: {err}"))
                    })??;
                    if let Some(handle) = stdin_task {
                        let _ = handle.await;
                    }
                    if stdout_res.exceeded || stderr_res.exceeded {
                        Ok(Err(ScriptAbort::OutputExceeded))
                    } else {
                        Ok(Ok((status, stdout_res.bytes, stderr_res.bytes)))
                    }
                }
            }
        })
        .await;

        let (status, stdout_bytes, _stderr_bytes) = match wait_result {
            Err(_elapsed) => {
                if let Some(abort) = stdin_abort {
                    abort.abort();
                }
                stdout_abort.abort();
                stderr_abort.abort();
                #[cfg(unix)]
                pg_guard.kill_group();
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Ok(FilterFinding {
                    filter_id: script.id.clone(),
                    engine: FilterEngine::Script,
                    passed: false,
                    message: format!("script timed out after {}s", script.timeout_secs),
                });
            }
            Ok(Err(io_err)) => {
                if let Some(abort) = stdin_abort {
                    abort.abort();
                }
                stdout_abort.abort();
                stderr_abort.abort();
                #[cfg(unix)]
                pg_guard.kill_group();
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(RedactorError::FilterExecution {
                    filter_id: script.id.clone(),
                    message: self.scrub_text(&format!("script I/O failure: {io_err}")),
                });
            }
            Ok(Ok(Err(ScriptAbort::OutputExceeded))) => {
                if let Some(abort) = stdin_abort {
                    abort.abort();
                }
                stdout_abort.abort();
                stderr_abort.abort();
                #[cfg(unix)]
                pg_guard.kill_group();
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Ok(FilterFinding {
                    filter_id: script.id.clone(),
                    engine: FilterEngine::Script,
                    passed: false,
                    message: format!(
                        "script output exceeded max_output_bytes ({})",
                        script.max_output_bytes
                    ),
                });
            }
            Ok(Ok(Ok(done))) => {
                #[cfg(unix)]
                pg_guard.disarm();
                done
            }
        };

        if !status.success() {
            let status_summary = match status.code() {
                Some(code) => format!("exited with status {code}"),
                None => "terminated by signal".to_string(),
            };
            // Never forward arbitrary raw stderr or non-JSON stdout; only accept a structured
            // `{"allow": false, "reason": "..."}` JSON summary scrubbed and length-capped.
            let structured_reason = extract_structured_json_reason(&stdout_bytes, |s| {
                truncate_chars(&self.scrub_text(s), MAX_SCRIPT_JSON_REASON_CHARS)
            });
            let message = match structured_reason {
                Some(reason) => format!("{status_summary}: {reason}"),
                None => status_summary,
            };
            return Ok(FilterFinding {
                filter_id: script.id.clone(),
                engine: FilterEngine::Script,
                passed: false,
                message,
            });
        }

        if script.json_output {
            let parsed: ScriptJsonDecision = match serde_json::from_slice(&stdout_bytes) {
                Ok(decision) => decision,
                Err(_) => {
                    return Ok(FilterFinding {
                        filter_id: script.id.clone(),
                        engine: FilterEngine::Script,
                        passed: false,
                        message: "script produced invalid JSON output (expected {\"allow\": bool})"
                            .to_string(),
                    });
                }
            };
            if !parsed.allow {
                let reason = parsed
                    .reason
                    .as_deref()
                    .map(|r| truncate_chars(&self.scrub_text(r), MAX_SCRIPT_JSON_REASON_CHARS))
                    .filter(|r| !r.is_empty());
                let message = match reason {
                    Some(r) => format!("script denied: {r}"),
                    None => "script returned allow=false".to_string(),
                };
                return Ok(FilterFinding {
                    filter_id: script.id.clone(),
                    engine: FilterEngine::Script,
                    passed: false,
                    message,
                });
            }
        }

        Ok(FilterFinding {
            filter_id: script.id.clone(),
            engine: FilterEngine::Script,
            passed: true,
            message: "passed".to_string(),
        })
    }
}

enum ScriptAbort {
    OutputExceeded,
}

struct BoundedReadResult {
    bytes: Vec<u8>,
    exceeded: bool,
}

#[derive(Debug, Deserialize)]
struct ScriptJsonDecision {
    allow: bool,
    #[serde(default)]
    reason: Option<String>,
}

async fn read_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    shared_budget: Arc<AtomicUsize>,
    max_bytes: usize,
    limit_exceeded: Arc<Notify>,
) -> io::Result<BoundedReadResult> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Ok(BoundedReadResult {
                bytes: out,
                exceeded: false,
            });
        }
        let prev = shared_budget.fetch_add(n, Ordering::AcqRel);
        if prev.saturating_add(n) > max_bytes {
            let remaining = max_bytes.saturating_sub(prev);
            if remaining > 0 {
                out.extend_from_slice(&chunk[..remaining.min(n)]);
            }
            limit_exceeded.notify_one();
            return Ok(BoundedReadResult {
                bytes: out,
                exceeded: true,
            });
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(unix)]
struct ProcessGroupGuard {
    pgid: Option<libc::pid_t>,
}

#[cfg(unix)]
impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        let pgid = pid
            .and_then(|p| libc::pid_t::try_from(p).ok())
            .filter(|&p| p > 0);
        Self { pgid }
    }

    fn kill_group(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            // SAFETY: pgid > 0 is the dedicated process group created via process_group(0).
            unsafe {
                let _ = libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

#[cfg(unix)]
impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_group();
    }
}

fn extract_structured_json_reason(stdout: &[u8], scrub: impl Fn(&str) -> String) -> Option<String> {
    let parsed: ScriptJsonDecision = serde_json::from_slice(stdout).ok()?;
    if parsed.allow {
        return None;
    }
    parsed
        .reason
        .as_deref()
        .map(scrub)
        .filter(|r| !r.is_empty())
}

fn validate_text_bytes(
    bytes: &[u8],
    reject_binary: bool,
    need_utf8: bool,
) -> Result<Option<&str>, RedactorError> {
    if reject_binary && bytes.contains(&0) {
        return Err(RedactorError::FileRejected(
            "binary file rejected: contains NUL byte".to_string(),
        ));
    }
    if reject_binary || need_utf8 {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            RedactorError::FileRejected("file rejected: content is not valid UTF-8".to_string())
        })?;
        Ok(Some(text))
    } else {
        Ok(None)
    }
}

fn compile_script_rule(
    script: &ScriptFilterConfig,
    agent_key_env: &str,
    seen_ids: &mut HashSet<String>,
) -> Result<CompiledScriptRule, RedactorError> {
    let id = script.id.trim();
    if id.is_empty() {
        return Err(RedactorError::Config(
            "filters.script id must not be empty".to_string(),
        ));
    }
    if !seen_ids.insert(id.to_string()) {
        return Err(RedactorError::Config(format!(
            "duplicate filters.script id '{id}'"
        )));
    }
    if script.command.is_empty() || script.command[0].trim().is_empty() {
        return Err(RedactorError::Config(format!(
            "filters.script '{id}' command must contain a non-empty executable"
        )));
    }
    if script.timeout_secs == 0 {
        return Err(RedactorError::Config(format!(
            "filters.script '{id}' timeout_secs must be >= 1"
        )));
    }
    if script.max_output_bytes == 0 {
        return Err(RedactorError::Config(format!(
            "filters.script '{id}' max_output_bytes must be >= 1"
        )));
    }

    let mut passthrough = Vec::with_capacity(script.env_passthrough.len());
    for var in &script.env_passthrough {
        let trimmed = var.trim();
        if is_forbidden_env_var(trimmed, agent_key_env) {
            return Err(RedactorError::Config(format!(
                "filters.script '{id}' env_passthrough forbids sensitive or reserved variable '{trimmed}'"
            )));
        }
        passthrough.push(trimmed.to_string());
    }

    Ok(CompiledScriptRule {
        id: id.to_string(),
        command: script.command.clone(),
        timeout_secs: script.timeout_secs,
        max_output_bytes: script.max_output_bytes,
        pass_stdin: script.pass_stdin,
        json_output: script.json_output,
        env_passthrough: passthrough,
    })
}

fn compile_secrets_default_rules() -> Result<Vec<CompiledRegexRule>, RedactorError> {
    const SPECS: &[(&str, &str, &str)] = &[
        (
            "secrets-default:aws_access_key",
            r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
            "detected AWS access key ID",
        ),
        (
            "secrets-default:github_pat",
            r"\b(?:(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
            "detected GitHub access token",
        ),
        (
            "secrets-default:anthropic_api_key",
            r"\bsk-ant-[A-Za-z0-9_-]{16,}",
            "detected Anthropic API key",
        ),
        (
            "secrets-default:openai_api_key",
            r"\bsk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,}",
            "detected OpenAI-style API key",
        ),
        (
            "secrets-default:google_api_key",
            r"\bAIza[0-9A-Za-z_-]{28,}",
            "detected Google API key",
        ),
        (
            "secrets-default:pem_private_key",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
            "detected PEM private key material",
        ),
        (
            "secrets-default:jwt_token",
            r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
            "detected JSON Web Token (JWT)",
        ),
        (
            "secrets-default:db_connection_url",
            r"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:\s/@]+:[^@\s/]+@",
            "detected database connection string with embedded credentials",
        ),
        (
            "secrets-default:env_secret_assignment",
            r##"(?i)\b[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN)\s*=\s*['"]?[^\s'"#]{8,}"##,
            "detected secret credential assignment",
        ),
        (
            "secrets-default:grimsel_key",
            r"(?i)\bgrk_(?:adm|agt)_[0-9a-f]{16,}\b",
            "detected Grimsel API key",
        ),
    ];

    let mut rules = Vec::with_capacity(SPECS.len());
    for (id, pattern, message) in SPECS {
        let regex = RegexBuilder::new(pattern)
            .size_limit(2 * 1024 * 1024)
            .build()
            .map_err(|err| {
                RedactorError::Config(format!("failed to compile builtin rule '{id}': {err}"))
            })?;
        rules.push(CompiledRegexRule {
            id: (*id).to_string(),
            engine: FilterEngine::BuiltinRegex,
            mode: RegexFilterMode::Deny,
            regex,
            message: (*message).to_string(),
        });
    }
    Ok(rules)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}
