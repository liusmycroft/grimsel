//! TOML configuration loading, strict fail-closed validation, and compiled config types.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::error::RedactorError;
use crate::filters::FilterPipeline;

/// Default environment variable holding the scoped Agent Key.
pub const DEFAULT_AGENT_KEY_ENV: &str = "GRIMSEL_REDACTOR_KEY";
/// Optional environment variable overriding `[server].url` when set and non-empty.
pub const SERVER_URL_ENV: &str = "GRIMSEL_SERVER_URL";
/// Secondary fallback environment variable overriding `[server].url` when `GRIMSEL_SERVER_URL` is unset.
pub const PDP_URL_ENV: &str = "GRIMSEL_PDP_URL";
/// Legacy fallback environment variable overriding `[server].url` when primary variables are unset.
pub const LEGACY_PDP_URL_ENV: &str = "DBOX_PDP_URL";
/// Default safety poll interval in seconds.
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 10;
/// Default reconnect backoff in milliseconds.
pub const DEFAULT_RECONNECT_BACKOFF_MS: u64 = 1000;
/// Default maximum file size in bytes (2 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Default external script timeout in seconds.
pub const DEFAULT_SCRIPT_TIMEOUT_SECS: u64 = 15;
/// Default external script combined output capture cap in bytes (64 KiB).
pub const DEFAULT_SCRIPT_MAX_OUTPUT_BYTES: usize = 65_536;

/// Top-level `redactor.toml` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactorConfig {
    /// Connection and identity settings for `dbox-server`.
    pub server: ServerConfig,
    /// Path mapping, glob scope, and file safety limits.
    pub watch: WatchConfig,
    /// Confidentiality/integrity review scope policy.
    pub review: ReviewConfig,
    /// Dual-engine filter pipeline configuration.
    pub filters: FiltersConfig,
}

impl RedactorConfig {
    /// Loads and parses a TOML configuration file from disk without compiling it yet,
    /// applying environment variable overrides to `server.url` in precedence order
    /// `GRIMSEL_SERVER_URL` > `GRIMSEL_PDP_URL` > `DBOX_PDP_URL` > `config.server.url`.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, RedactorError> {
        let env_url = resolve_env_server_url();
        Self::from_file_with_server_url_env(path, None, env_url.as_deref())
    }

    /// Loads and parses a TOML configuration file from disk without compiling it yet,
    /// overriding `server.url` with precedence:
    /// `cli_server_url` > non-empty `env_server_url` > `config.server.url`.
    pub fn from_file_with_server_url_env(
        path: impl AsRef<Path>,
        cli_server_url: Option<&str>,
        env_server_url: Option<&str>,
    ) -> Result<Self, RedactorError> {
        let path_ref = path.as_ref();
        let raw = fs::read_to_string(path_ref).map_err(|err| {
            RedactorError::Config(format!(
                "failed to read config file '{}': {err}",
                path_ref.display()
            ))
        })?;
        let mut cfg = Self::from_toml_str(&raw)?;
        cfg.apply_server_url_override(cli_server_url, env_server_url);
        Ok(cfg)
    }

    /// Overrides `server.url` prior to validation using precedence:
    /// `cli_server_url` > non-empty `env_server_url` > existing `self.server.url`.
    pub fn apply_server_url_override(
        &mut self,
        cli_server_url: Option<&str>,
        env_server_url: Option<&str>,
    ) {
        if let Some(url) = cli_server_url {
            self.server.url = url.to_string();
        } else if let Some(url) = env_server_url.filter(|v| !v.trim().is_empty()) {
            self.server.url = url.to_string();
        }
    }

    /// Parses a TOML configuration string without compiling it yet.
    pub fn from_toml_str(raw: &str) -> Result<Self, RedactorError> {
        toml::from_str(raw)
            .map_err(|err| RedactorError::Config(format!("invalid TOML configuration: {err}")))
    }

    /// Eagerly validates every field, compiles all globs and regular expressions,
    /// and returns a ready-to-use [`CompiledConfig`]. Fails closed on any invalid setting.
    pub fn compile(self) -> Result<CompiledConfig, RedactorError> {
        CompiledConfig::from_raw(self)
    }
}

/// `[server]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Base HTTP(S) URL of `dbox-server` (e.g. `http://127.0.0.1:8080`).
    pub url: String,
    /// Agent ID bound to the scoped Agent Key.
    pub agent_id: String,
    /// Workspace ID monitored by this redactor instance.
    pub workspace: String,
    /// Environment variable name from which the bearer Agent Key is read at runtime.
    #[serde(default = "default_agent_key_env")]
    pub agent_key_env: String,
    /// Optional path to durable cursor JSON file.
    #[serde(default)]
    pub cursor_file: Option<PathBuf>,
    /// Periodic safety backfill interval in seconds.
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    /// Delay in milliseconds before reconnecting after an SSE disconnect or transient error.
    #[serde(default = "default_reconnect_backoff_ms")]
    pub reconnect_backoff_ms: u64,
}

/// Mapping from a sandbox path prefix to a local read-only host directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathMapping {
    /// Normalized sandbox prefix (absolute `/...` or home-folded `~` / `~/...`).
    pub sandbox_prefix: String,
    /// Local host directory mounted read-only for that sandbox prefix.
    pub host_dir: PathBuf,
}

/// `[watch]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchConfig {
    /// Sandbox-to-host path prefix mappings.
    pub path_mappings: Vec<PathMapping>,
    /// Glob patterns selecting sandbox paths handled by this daemon.
    pub include_globs: Vec<String>,
    /// Optional glob patterns excluded from automatic review.
    #[serde(default)]
    pub exclude_globs: Vec<String>,
    /// Maximum allowed file size in bytes (default: 2 MiB).
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    /// Whether files containing NUL bytes or non-UTF-8 content are rejected (default: `true`).
    #[serde(default = "default_reject_binary")]
    pub reject_binary: bool,
}

/// `[review]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewConfig {
    /// Non-empty set of confidentiality classes eligible for automatic declassification.
    pub allowed_conf_classes: Vec<String>,
    /// Whether objects carrying integrity defects may be reviewed automatically (default: `false`).
    #[serde(default)]
    pub allow_untrusted_integ: bool,
}

/// `[filters]` configuration section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FiltersConfig {
    /// Built-in linear-time preset names (supports `"secrets-default"`).
    #[serde(default)]
    pub builtin_presets: Vec<String>,
    /// Custom linear-time regex filters.
    #[serde(default)]
    pub regex: Vec<RegexFilterConfig>,
    /// Isolated external script filters.
    #[serde(default)]
    pub script: Vec<ScriptFilterConfig>,
}

/// Matching mode for a custom `[[filters.regex]]` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegexFilterMode {
    /// Reject the file if the regex matches anywhere in the text.
    Deny,
    /// Require the regex to match somewhere in the text (fail-closed if absent).
    Allow,
}

/// Custom linear-time regex rule (`[[filters.regex]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegexFilterConfig {
    /// Unique identifier for this regex rule.
    pub id: String,
    /// Whether matching blocks (`deny`) or is required (`allow`).
    pub mode: RegexFilterMode,
    /// Linear-time regular expression pattern.
    pub pattern: String,
    /// Static human-readable message reported on rejection (never includes matched content).
    #[serde(default)]
    pub message: String,
}

/// Isolated external script filter (`[[filters.script]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptFilterConfig {
    /// Unique identifier for this script filter.
    pub id: String,
    /// Executable and arguments (`command[0]` is executed directly without a shell).
    pub command: Vec<String>,
    /// Hard execution timeout in seconds (default: 15).
    #[serde(default = "default_script_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum combined stdout + stderr bytes captured (default: 65536).
    #[serde(default = "default_script_max_output_bytes")]
    pub max_output_bytes: usize,
    /// Whether to write exact snapshot bytes to child `stdin` (default: `true`).
    #[serde(default = "default_pass_stdin")]
    pub pass_stdin: bool,
    /// Whether stdout must be a JSON object with `{"allow": true}` (default: `false`).
    #[serde(default)]
    pub json_output: bool,
    /// Optional list of non-secret parent environment variables to pass through.
    #[serde(default)]
    pub env_passthrough: Vec<String>,
}

/// Compiled path glob backed by a linear-time [`Regex`].
#[derive(Debug, Clone)]
pub struct GlobPattern {
    raw: String,
    regex: Regex,
}

impl GlobPattern {
    /// Compiles a path glob pattern into an anchored linear-time regular expression.
    pub fn compile(pattern: &str) -> Result<Self, RedactorError> {
        if pattern.is_empty() {
            return Err(RedactorError::Config(
                "glob pattern must not be empty".to_string(),
            ));
        }
        if pattern.contains('\0') {
            return Err(RedactorError::Config(
                "glob pattern must not contain NUL bytes".to_string(),
            ));
        }

        let chars: Vec<char> = pattern.chars().collect();
        let len = chars.len();
        let mut regex_src = String::with_capacity(pattern.len() * 2 + 8);
        regex_src.push_str(r"\A");

        let mut i = 0usize;
        while i < len {
            if chars[i] == '/' && i + 2 < len && chars[i + 1] == '*' && chars[i + 2] == '*' {
                if i + 3 == len {
                    // Trailing `/**`: match any file strictly beneath the directory prefix.
                    regex_src.push_str("/.+");
                    i += 3;
                    continue;
                }
                if chars[i + 3] == '/' {
                    // Middle `/**/`: match zero or more intermediate path segments.
                    regex_src.push_str("/(?:[^/]+/)*");
                    i += 4;
                    continue;
                }
            }

            if i == 0 && len >= 3 && chars[0] == '*' && chars[1] == '*' && chars[2] == '/' {
                // Leading `**/`: match zero or more leading directories (relative or absolute).
                regex_src.push_str("(?:.*/)?");
                i += 3;
                continue;
            }

            if chars[i] == '*' && i + 1 < len && chars[i + 1] == '*' {
                regex_src.push_str(".*");
                i += 2;
                continue;
            }

            match chars[i] {
                '*' => {
                    regex_src.push_str("[^/]*");
                    i += 1;
                }
                '?' => {
                    regex_src.push_str("[^/]");
                    i += 1;
                }
                '[' => {
                    i += 1;
                    if i >= len {
                        return Err(RedactorError::Config(format!(
                            "unclosed character class in glob '{pattern}'"
                        )));
                    }
                    regex_src.push('[');
                    if chars[i] == '!' || chars[i] == '^' {
                        regex_src.push('^');
                        i += 1;
                    }
                    let mut closed = false;
                    let mut count = 0usize;
                    while i < len {
                        let c = chars[i];
                        if c == ']' && count > 0 {
                            regex_src.push(']');
                            i += 1;
                            closed = true;
                            break;
                        }
                        if c == '\\' {
                            regex_src.push_str(r"\\");
                        } else {
                            regex_src.push(c);
                        }
                        count += 1;
                        i += 1;
                    }
                    if !closed {
                        return Err(RedactorError::Config(format!(
                            "unclosed character class in glob '{pattern}'"
                        )));
                    }
                }
                other => {
                    let mut buf = [0u8; 4];
                    let encoded = other.encode_utf8(&mut buf);
                    regex_src.push_str(&regex::escape(encoded));
                    i += 1;
                }
            }
        }

        regex_src.push_str(r"\z");
        let regex = RegexBuilder::new(&regex_src)
            .size_limit(1 << 20)
            .build()
            .map_err(|err| {
                RedactorError::Config(format!("failed to compile glob '{pattern}': {err}"))
            })?;
        Ok(Self {
            raw: pattern.to_string(),
            regex,
        })
    }

    /// Returns the original glob source string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns `true` if `path` matches this glob pattern.
    pub fn is_match(&self, path: &str) -> bool {
        self.regex.is_match(path)
    }
}

/// Validated and compiled watch settings.
#[derive(Debug, Clone)]
pub struct CompiledWatchConfig {
    /// Path mappings sorted by descending `sandbox_prefix` length for longest-prefix matching.
    pub path_mappings: Vec<PathMapping>,
    /// Compiled include globs.
    pub include_globs: Vec<GlobPattern>,
    /// Compiled exclude globs.
    pub exclude_globs: Vec<GlobPattern>,
    /// Maximum allowed file size in bytes.
    pub max_file_bytes: u64,
    /// Reject NUL-containing or non-UTF-8 files.
    pub reject_binary: bool,
}

impl CompiledWatchConfig {
    /// Returns `true` if `sandbox_path` matches at least one include glob and no exclude glob.
    pub fn matches_path(&self, sandbox_path: &str) -> bool {
        self.include_globs.iter().any(|g| g.is_match(sandbox_path))
            && !self.exclude_globs.iter().any(|g| g.is_match(sandbox_path))
    }
}

/// Validated review scope policy.
#[derive(Debug, Clone)]
pub struct CompiledReviewConfig {
    /// Exact set of confidentiality classes eligible for auto-declassification.
    pub allowed_conf_classes: BTreeSet<String>,
    /// Whether objects carrying integrity defects are eligible for auto-review.
    pub allow_untrusted_integ: bool,
}

/// Fully validated and compiled redactor configuration ready for daemon or dry-run execution.
#[derive(Debug, Clone)]
pub struct CompiledConfig {
    /// Validated server settings with normalized base URL (no trailing slash).
    pub server: ServerConfig,
    /// Compiled watch settings and glob matchers.
    pub watch: CompiledWatchConfig,
    /// Validated review eligibility settings.
    pub review: CompiledReviewConfig,
    /// Compiled dual-engine filter pipeline.
    pub filters: FilterPipeline,
}

impl CompiledConfig {
    /// Loads, parses, validates, and compiles configuration from a TOML file on disk,
    /// honoring a non-empty `GRIMSEL_SERVER_URL` environment variable override prior to validation.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, RedactorError> {
        Self::from_file_with_server_url(path, None)
    }

    /// Loads, parses, validates, and compiles configuration from a TOML file on disk,
    /// overriding `server.url` prior to validation with precedence:
    /// `cli_server_url` > `GRIMSEL_SERVER_URL` > `GRIMSEL_PDP_URL` > `DBOX_PDP_URL` > `config.server.url`.
    pub fn from_file_with_server_url(
        path: impl AsRef<Path>,
        cli_server_url: Option<&str>,
    ) -> Result<Self, RedactorError> {
        let env_url = resolve_env_server_url();
        Self::from_file_with_server_url_env(path, cli_server_url, env_url.as_deref())
    }

    /// Loads, parses, validates, and compiles configuration from a TOML file on disk
    /// using an explicit `env_server_url` value instead of reading the process environment.
    pub fn from_file_with_server_url_env(
        path: impl AsRef<Path>,
        cli_server_url: Option<&str>,
        env_server_url: Option<&str>,
    ) -> Result<Self, RedactorError> {
        RedactorConfig::from_file_with_server_url_env(path, cli_server_url, env_server_url)?
            .compile()
    }

    /// Parses, validates, and compiles configuration from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self, RedactorError> {
        RedactorConfig::from_toml_str(raw)?.compile()
    }

    /// Validates and compiles a [`RedactorConfig`].
    pub fn from_raw(raw: RedactorConfig) -> Result<Self, RedactorError> {
        let server = validate_server(raw.server)?;
        let watch = compile_watch(raw.watch)?;
        let review = compile_review(raw.review)?;
        let filters = FilterPipeline::compile(&raw.filters, &server.agent_key_env)?;
        Ok(Self {
            server,
            watch,
            review,
            filters,
        })
    }

    /// Returns `true` if `sandbox_path` falls within `[watch]` include/exclude glob scope.
    pub fn matches_watch_globs(&self, sandbox_path: &str) -> bool {
        self.watch.matches_path(sandbox_path)
    }

    /// Reads the bearer Agent Key from the environment variable specified by `server.agent_key_env`.
    pub fn resolve_agent_key(&self) -> Result<String, RedactorError> {
        let key = std::env::var(&self.server.agent_key_env)
            .map_err(|_| RedactorError::MissingAgentKey(self.server.agent_key_env.clone()))?;
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return Err(RedactorError::MissingAgentKey(
                self.server.agent_key_env.clone(),
            ));
        }
        Ok(trimmed.to_string())
    }
}

fn validate_server(mut server: ServerConfig) -> Result<ServerConfig, RedactorError> {
    let trimmed_url = server.url.trim().trim_end_matches('/');
    if trimmed_url.is_empty()
        || (!trimmed_url.starts_with("http://") && !trimmed_url.starts_with("https://"))
    {
        return Err(RedactorError::Config(
            "server.url must be a non-empty http:// or https:// base URL".to_string(),
        ));
    }
    if trimmed_url.contains('?')
        || trimmed_url.contains('#')
        || trimmed_url.chars().any(char::is_whitespace)
    {
        return Err(RedactorError::Config(
            "server.url must not contain whitespace, query parameters, or fragments".to_string(),
        ));
    }
    let authority = trimmed_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or("");
    if authority.is_empty() || authority.starts_with('/') {
        return Err(RedactorError::Config(
            "server.url must include a valid host".to_string(),
        ));
    }
    server.url = trimmed_url.to_string();

    server.agent_id = server.agent_id.trim().to_string();
    if server.agent_id.is_empty() {
        return Err(RedactorError::Config(
            "server.agent_id must not be empty".to_string(),
        ));
    }

    server.workspace = server.workspace.trim().to_string();
    if server.workspace.is_empty() {
        return Err(RedactorError::Config(
            "server.workspace must not be empty".to_string(),
        ));
    }

    server.agent_key_env = server.agent_key_env.trim().to_string();
    if !is_valid_env_var_name(&server.agent_key_env) {
        return Err(RedactorError::Config(format!(
            "server.agent_key_env '{}' is not a valid environment variable name",
            server.agent_key_env
        )));
    }

    if let Some(ref cursor_file) = server.cursor_file
        && cursor_file.as_os_str().is_empty()
    {
        return Err(RedactorError::Config(
            "server.cursor_file must not be empty when specified".to_string(),
        ));
    }

    if server.poll_interval_secs == 0 {
        return Err(RedactorError::Config(
            "server.poll_interval_secs must be >= 1".to_string(),
        ));
    }

    if server.reconnect_backoff_ms == 0 {
        return Err(RedactorError::Config(
            "server.reconnect_backoff_ms must be >= 1".to_string(),
        ));
    }

    Ok(server)
}

fn compile_watch(watch: WatchConfig) -> Result<CompiledWatchConfig, RedactorError> {
    if watch.path_mappings.is_empty() {
        return Err(RedactorError::Config(
            "watch.path_mappings must contain at least one mapping".to_string(),
        ));
    }
    if watch.include_globs.is_empty() {
        return Err(RedactorError::Config(
            "watch.include_globs must contain at least one glob pattern".to_string(),
        ));
    }
    if watch.max_file_bytes == 0 {
        return Err(RedactorError::Config(
            "watch.max_file_bytes must be >= 1".to_string(),
        ));
    }

    let mut seen_prefixes = HashSet::new();
    let mut normalized_mappings = Vec::with_capacity(watch.path_mappings.len());
    for mapping in watch.path_mappings {
        let prefix = normalize_sandbox_prefix(&mapping.sandbox_prefix)?;
        if mapping.host_dir.as_os_str().is_empty() {
            return Err(RedactorError::Config(format!(
                "watch.path_mappings host_dir for '{}' must not be empty",
                prefix
            )));
        }
        if !seen_prefixes.insert(prefix.clone()) {
            return Err(RedactorError::Config(format!(
                "duplicate watch.path_mappings sandbox_prefix '{}'",
                prefix
            )));
        }
        normalized_mappings.push(PathMapping {
            sandbox_prefix: prefix,
            host_dir: mapping.host_dir,
        });
    }
    // Sort longest prefix first so longest-prefix resolution is deterministic.
    normalized_mappings.sort_by(|a, b| {
        b.sandbox_prefix
            .len()
            .cmp(&a.sandbox_prefix.len())
            .then_with(|| a.sandbox_prefix.cmp(&b.sandbox_prefix))
    });

    let mut include_globs = Vec::with_capacity(watch.include_globs.len());
    for pattern in &watch.include_globs {
        include_globs.push(GlobPattern::compile(pattern)?);
    }

    let mut exclude_globs = Vec::with_capacity(watch.exclude_globs.len());
    for pattern in &watch.exclude_globs {
        exclude_globs.push(GlobPattern::compile(pattern)?);
    }

    Ok(CompiledWatchConfig {
        path_mappings: normalized_mappings,
        include_globs,
        exclude_globs,
        max_file_bytes: watch.max_file_bytes,
        reject_binary: watch.reject_binary,
    })
}

fn compile_review(review: ReviewConfig) -> Result<CompiledReviewConfig, RedactorError> {
    if review.allowed_conf_classes.is_empty() {
        return Err(RedactorError::Config(
            "review.allowed_conf_classes must be a non-empty list".to_string(),
        ));
    }
    let mut allowed = BTreeSet::new();
    for raw_class in review.allowed_conf_classes {
        let trimmed = raw_class.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
            return Err(RedactorError::Config(format!(
                "invalid confidentiality class '{}' in review.allowed_conf_classes",
                raw_class
            )));
        }
        allowed.insert(trimmed.to_string());
    }
    Ok(CompiledReviewConfig {
        allowed_conf_classes: allowed,
        allow_untrusted_integ: review.allow_untrusted_integ,
    })
}

/// Resolves the PDP/server URL override from environment variables using the unified precedence:
/// `GRIMSEL_SERVER_URL` > `GRIMSEL_PDP_URL` > `DBOX_PDP_URL`.
pub fn resolve_env_server_url_with(
    mut env_lookup: impl FnMut(&str) -> Option<String>,
) -> Option<String> {
    for env_name in [SERVER_URL_ENV, PDP_URL_ENV, LEGACY_PDP_URL_ENV] {
        if let Some(val) = env_lookup(env_name).filter(|v| !v.trim().is_empty()) {
            return Some(val);
        }
    }
    None
}

fn resolve_env_server_url() -> Option<String> {
    resolve_env_server_url_with(|name| std::env::var(name).ok())
}

pub(crate) fn normalize_sandbox_prefix(prefix: &str) -> Result<String, RedactorError> {
    if prefix.is_empty() {
        return Err(RedactorError::Config(
            "sandbox_prefix must not be empty".to_string(),
        ));
    }
    if prefix.contains('\0') {
        return Err(RedactorError::Config(
            "sandbox_prefix must not contain NUL bytes".to_string(),
        ));
    }
    if prefix.contains('\\') {
        return Err(RedactorError::Config(format!(
            "sandbox_prefix '{prefix}' must not contain backslashes"
        )));
    }
    if prefix == "/" {
        return Ok("/".to_string());
    }
    if prefix == "~" || prefix == "~/" {
        return Ok("~".to_string());
    }
    if let Some(rest) = prefix.strip_prefix("~/") {
        let trimmed_rest = rest.strip_suffix('/').unwrap_or(rest);
        if trimmed_rest.is_empty() {
            return Err(RedactorError::Config(format!(
                "sandbox_prefix '{prefix}' is not normalized"
            )));
        }
        for segment in trimmed_rest.split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(RedactorError::Config(format!(
                    "sandbox_prefix '{prefix}' must be normalized without empty, '.', or '..' segments"
                )));
            }
        }
        return Ok(format!("~/{trimmed_rest}"));
    }
    if !prefix.starts_with('/') {
        return Err(RedactorError::Config(format!(
            "sandbox_prefix '{prefix}' must be an absolute path starting with '/' or a home-folded path ('~' or '~/...')"
        )));
    }
    let trimmed = prefix.strip_suffix('/').unwrap_or(prefix);
    if trimmed.is_empty() {
        return Err(RedactorError::Config(format!(
            "sandbox_prefix '{prefix}' is not normalized"
        )));
    }
    for segment in trimmed[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(RedactorError::Config(format!(
                "sandbox_prefix '{prefix}' must be normalized without empty, '.', or '..' segments"
            )));
        }
    }
    Ok(trimmed.to_string())
}

pub(crate) fn is_valid_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Returns `true` if passing `var_name` to an external script child process is forbidden.
///
/// Always forbids `agent_key_env`, reserved `GRIMSEL_REVIEW_*` metadata variables, invalid names,
/// and any variable whose name contains secret/credential markers (`KEY`, `TOKEN`, `SECRET`, etc.).
pub(crate) fn is_forbidden_env_var(var_name: &str, agent_key_env: &str) -> bool {
    if !is_valid_env_var_name(var_name) {
        return true;
    }
    if var_name.eq_ignore_ascii_case(agent_key_env) {
        return true;
    }
    let upper = var_name.to_ascii_uppercase();
    if upper.starts_with("GRIMSEL_REVIEW_") {
        return true;
    }
    const FORBIDDEN_SUBSTRINGS: &[&str] = &[
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
        "COOKIE",
        "PRIVATE",
        "BEARER",
    ];
    FORBIDDEN_SUBSTRINGS
        .iter()
        .any(|needle| upper.contains(needle))
}

fn default_agent_key_env() -> String {
    DEFAULT_AGENT_KEY_ENV.to_string()
}

fn default_poll_interval_secs() -> u64 {
    DEFAULT_POLL_INTERVAL_SECS
}

fn default_reconnect_backoff_ms() -> u64 {
    DEFAULT_RECONNECT_BACKOFF_MS
}

fn default_max_file_bytes() -> u64 {
    DEFAULT_MAX_FILE_BYTES
}

fn default_reject_binary() -> bool {
    true
}

fn default_script_timeout_secs() -> u64 {
    DEFAULT_SCRIPT_TIMEOUT_SECS
}

fn default_script_max_output_bytes() -> usize {
    DEFAULT_SCRIPT_MAX_OUTPUT_BYTES
}

fn default_pass_stdin() -> bool {
    true
}
