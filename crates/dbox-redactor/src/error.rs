//! Error types for `dbox-redactor`.

use std::path::PathBuf;

/// Errors produced during configuration, file inspection, filtering, persistence, or HTTP communication.
#[derive(Debug, thiserror::Error)]
pub enum RedactorError {
    /// Failed to read or parse configuration, or configuration violated validation rules.
    #[error("configuration error: {0}")]
    Config(String),

    /// Required Agent Key environment variable was missing or empty.
    #[error("missing or empty agent key in environment variable '{0}'")]
    MissingAgentKey(String),

    /// Failed to read or atomically persist the durable cursor file.
    #[error("cursor persistence error at {path}: {message}")]
    Cursor {
        /// Path to the cursor file.
        path: PathBuf,
        /// Human-readable error summary.
        message: String,
    },

    /// A sandbox or local file violated safety constraints (traversal, symlink, size, binary, or digest).
    #[error("file safety check failed: {0}")]
    FileRejected(String),

    /// An unexpected filesystem I/O error prevented inspecting the file.
    #[error("file I/O error: {0}")]
    FileIo(String),

    /// An unexpected error occurred while executing a filter (such as failing to spawn an external binary).
    #[error("filter execution error ({filter_id}): {message}")]
    FilterExecution {
        /// Identifier of the failing filter.
        filter_id: String,
        /// Scrubbed error message.
        message: String,
    },

    /// Transport-level HTTP or SSE streaming error communicating with `dbox-server`.
    #[error("HTTP transport error: {0}")]
    HttpTransport(String),

    /// `dbox-server` returned a non-2xx HTTP response.
    #[error("server returned HTTP {status}: {message}")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Scrubbed error body or status summary.
        message: String,
    },

    /// Failed to decode a JSON or SSE payload returned by `dbox-server`.
    #[error("invalid server response: {0}")]
    InvalidResponse(String),
}

impl RedactorError {
    /// Returns `true` when this error is transient and the daemon should retry without advancing the cursor.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::HttpTransport(_) => true,
            Self::HttpStatus { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }
}
