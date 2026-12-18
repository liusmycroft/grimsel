//! Read-only auto-review declassification daemon (`dbox-redactor`) for Grimsel.
//!
//! `dbox-redactor` consumes the public file completion stream from `dbox-server`
//! (`/v1/operations/completions` and `/v1/operations/completions/stream`) using a scoped
//! Agent Key, reads bounded read-only file snapshots with traversal/symlink protection and
//! single-pass SHA-256 verification, evaluates a dual-engine fail-closed filter pipeline
//! (linear-time regex presets/rules + isolated external scripts), and submits version- and
//! digest-bound `POST /v1/taint/declassify` requests only when every configured filter passes.

pub mod client;
pub mod config;
pub mod cursor;
pub mod daemon;
pub mod error;
pub mod filters;
pub mod fs_safe;
pub mod types;

use std::path::Path;

pub use client::{CompletionSseStream, RedactorClient};
pub use config::{
    CompiledConfig, CompiledReviewConfig, CompiledWatchConfig, FiltersConfig, GlobPattern,
    LEGACY_PDP_URL_ENV, PDP_URL_ENV, PathMapping, RedactorConfig, RegexFilterConfig,
    RegexFilterMode, ReviewConfig, SERVER_URL_ENV, ScriptFilterConfig, ServerConfig, WatchConfig,
    resolve_env_server_url_with,
};
pub use cursor::{CursorState, CursorStore, ProcessedVersion};
pub use daemon::{
    CompletionAction, DEFAULT_APPROVAL_REASON, DaemonStatus, RedactorDaemon, check_status,
    run_daemon, test_file,
};
pub use error::RedactorError;
pub use filters::{
    EvaluateMode, FilterEngine, FilterFinding, FilterOutcome, FilterPipeline,
    PRESET_SECRETS_DEFAULT, ReviewContext,
};
pub use fs_safe::{
    FileSnapshot, read_local_file_snapshot, read_sandbox_snapshot, resolve_sandbox_path,
    sha256_hex, verify_sha256,
};
pub use types::{
    CompletionStreamEvent, CompletionsResponse, DeclassifyOutcome, DeclassifyRequest,
    FileCompletionRecord, FileReviewStatus, LaggedEvent, ReviewStatus, ReviewStatusUpdate,
    StatusUpdateOutcome, TaintLabel, UpdateCompletionStatusRequest, project_label_class,
};

/// Loads, validates, and compiles a `redactor.toml` configuration file,
/// honoring a non-empty `GRIMSEL_SERVER_URL` environment variable override.
pub fn load_config(path: impl AsRef<Path>) -> Result<CompiledConfig, RedactorError> {
    CompiledConfig::from_file(path)
}

/// Loads, validates, and compiles a `redactor.toml` configuration file with an optional
/// CLI `--server-url` override
/// (`--server-url` > `GRIMSEL_SERVER_URL` > `GRIMSEL_PDP_URL` > `DBOX_PDP_URL` > `config.server.url`).
pub fn load_config_with_server_url(
    path: impl AsRef<Path>,
    server_url: Option<&str>,
) -> Result<CompiledConfig, RedactorError> {
    CompiledConfig::from_file_with_server_url(path, server_url)
}

/// Resolves the bearer Agent Key from the environment variable named in `config.server.agent_key_env`.
pub fn resolve_agent_key(config: &CompiledConfig) -> Result<String, RedactorError> {
    config.resolve_agent_key()
}
