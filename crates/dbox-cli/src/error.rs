use thiserror::Error;

pub type Result<T> = std::result::Result<T, CliError>;

#[derive(Debug, Error)]
pub enum CliError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("HTTP error: {0}")]
    Http(String),

    #[error("manifest error: {0}")]
    Manifest(String),

    #[error("pre-flight check failed: {0}")]
    Preflight(String),

    #[error("command `{cmd}` failed (exit {code:?}): {stderr}")]
    CommandFailed {
        cmd: String,
        code: Option<i32>,
        stderr: String,
    },

    #[error("validation error: {0}")]
    Validation(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("{cause}; automatic rollback restored original state from {restored_from}")]
    RollbackPerformed {
        cause: String,
        restored_from: String,
    },

    #[error("{0}")]
    Other(String),
}
