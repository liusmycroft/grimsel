//! Public wire DTOs re-exported from `dbox-proto` plus redactor-specific client outcome types.

use serde::{Deserialize, Serialize};

pub use dbox_proto::{
    CompletionsResponse, DeclassifyRequest, FileCompletionRecord, FileReviewStatus,
    FileReviewStatus as ReviewStatus, LaggedEvent, TaintLabel, UpdateCompletionStatusRequest,
    project_label_class,
};

/// Allowed review status values reported via `PATCH /v1/operations/completions/{completion_id}/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReviewStatusUpdate {
    /// Object carries neither confidentiality nor integrity taint and needs no review.
    Clean,
    /// Review has started.
    Scanning,
    /// Review rejected the file (fail-closed).
    Rejected,
    /// Review encountered an unexpected I/O or execution error.
    Error,
}

impl From<ReviewStatusUpdate> for FileReviewStatus {
    fn from(value: ReviewStatusUpdate) -> Self {
        match value {
            ReviewStatusUpdate::Clean => FileReviewStatus::Clean,
            ReviewStatusUpdate::Scanning => FileReviewStatus::Scanning,
            ReviewStatusUpdate::Rejected => FileReviewStatus::Rejected,
            ReviewStatusUpdate::Error => FileReviewStatus::Error,
        }
    }
}

/// Decoded event emitted by `GET /v1/operations/completions/stream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionStreamEvent {
    /// A file completion event (`event: completion`).
    Completion {
        /// Optional SSE `id:` parsed as a completion ID.
        id: Option<u64>,
        /// Deserialized completion record.
        record: Box<FileCompletionRecord>,
    },
    /// Broadcast lag signal (`event: lagged`); consumer must backfill immediately via REST.
    Lagged(LaggedEvent),
}

/// Result of submitting `POST /v1/taint/declassify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclassifyOutcome {
    /// Server accepted and committed the declassification.
    Approved,
    /// Server returned HTTP 409 Conflict because a newer version superseded this object.
    Superseded,
}

/// Result of submitting `PATCH /v1/operations/completions/{completion_id}/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusUpdateOutcome {
    /// Server accepted the status transition.
    Updated,
    /// Server returned HTTP 409 Conflict because the completion was already superseded.
    Superseded,
    /// Server returned HTTP 404 Not Found (for example, the completion record was evicted).
    NotFound,
    /// Server returned HTTP 403 Forbidden (policy denied `operation:review_status` for this record).
    Forbidden(String),
}
