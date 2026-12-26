//! HTTP JSON wire DTOs, error codes, and HTTP status mappings for the Grimsel PDP API.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::registry::{
    AgentRegistryEntry, EffectiveResourceSummary, RegistryConfig, ResourceRegistryEntry,
    RuntimeControlsConfig,
};
use crate::taint::{TaintLabel, project_label_class};

/// Machine-readable error code constants returned in [`ErrorBody::code`].
pub mod error_code {
    /// Policy authorizer lock or internal state was poisoned (HTTP 503).
    pub const AUTHORIZER_POISONED: &str = "AUTHORIZER_POISONED";
    /// Dogwood policy source failed to parse (HTTP 400).
    pub const POLICY_PARSE_ERROR: &str = "POLICY_PARSE_ERROR";
    /// Policy rules contained missing, invalid, or duplicate IDs (HTTP 400).
    pub const POLICY_ID_ERROR: &str = "POLICY_ID_ERROR";
    /// Parsed policy AST failed lowering (HTTP 400).
    pub const POLICY_LOWER_ERROR: &str = "POLICY_LOWER_ERROR";
    /// Lowered policy failed schema or semantic validation (HTTP 400).
    pub const POLICY_VALIDATION_ERROR: &str = "POLICY_VALIDATION_ERROR";
    /// Policy engine rejected the compiled policy set (HTTP 400).
    pub const POLICY_ENGINE_REJECTED: &str = "POLICY_ENGINE_REJECTED";
    /// Persistent storage returned an unexpected failure (HTTP 500).
    pub const STORAGE_ERROR: &str = "STORAGE_ERROR";
    /// Persistent storage is temporarily unavailable (HTTP 503).
    pub const STORAGE_UNAVAILABLE: &str = "STORAGE_UNAVAILABLE";
    /// Event JSON payload was malformed or missing required fields (HTTP 400).
    pub const INVALID_EVENT_PAYLOAD: &str = "INVALID_EVENT_PAYLOAD";
    /// Event `kind` was invalid for the target endpoint (HTTP 400).
    pub const INVALID_EVENT_KIND: &str = "INVALID_EVENT_KIND";
    /// Event failed Dogwood schema conformance checks (HTTP 422).
    pub const EVENT_NONCONFORMING: &str = "EVENT_NONCONFORMING";
    /// Query parameters on an audit/events request were invalid (HTTP 400).
    pub const INVALID_QUERY: &str = "INVALID_QUERY";
    /// Request body exceeded the configured size limit (HTTP 413).
    pub const PAYLOAD_TOO_LARGE: &str = "PAYLOAD_TOO_LARGE";
    /// Group retained event or byte capacity limit reached (HTTP 429).
    pub const GROUP_CAPACITY_EXCEEDED: &str = "GROUP_CAPACITY_EXCEEDED";
    /// Policy temporal window exceeds server event retention window (HTTP 400).
    pub const POLICY_RETENTION_TOO_SHORT: &str = "POLICY_RETENTION_TOO_SHORT";
    /// Request `Content-Type` was not supported by the endpoint (HTTP 415).
    pub const UNSUPPORTED_MEDIA_TYPE: &str = "UNSUPPORTED_MEDIA_TYPE";
    /// Request lacked valid authentication credentials (HTTP 401).
    pub const UNAUTHORIZED: &str = "UNAUTHORIZED";
    /// Authenticated caller lacked permission for the requested endpoint (HTTP 403).
    pub const FORBIDDEN: &str = "FORBIDDEN";
    /// Delegation token failed signature, monotonicity, expiry, cycle, or binding checks (HTTP 403).
    pub const DELEGATION_INVALID: &str = "DELEGATION_INVALID";
    /// Delegation token nonce was revoked or its task was already closed (HTTP 403).
    pub const DELEGATION_REVOKED: &str = "DELEGATION_REVOKED";
    /// Delegation per-parent fanout or per-task total derivation limit was exceeded (HTTP 429).
    pub const DELEGATION_FANOUT_EXCEEDED: &str = "DELEGATION_FANOUT_EXCEEDED";
    /// Tracked tainted object capacity limit was reached (HTTP 429).
    pub const TAINT_CAPACITY_EXCEEDED: &str = "TAINT_CAPACITY_EXCEEDED";
    /// Declassification or endorsement failed authority, robustness, or clearance checks (HTTP 403).
    pub const DECLASSIFY_FORBIDDEN: &str = "DECLASSIFY_FORBIDDEN";
    /// Caller-supplied event illegally included server-owned `context.dbox` fields (HTTP 400).
    pub const SELF_REPORTED_CONTEXT_FORBIDDEN: &str = "SELF_REPORTED_CONTEXT_FORBIDDEN";
    /// Policy generation CAS precondition failed (HTTP 409).
    pub const POLICY_GENERATION_CONFLICT: &str = "POLICY_GENERATION_CONFLICT";
    /// Object version or optimistic concurrency check failed (HTTP 409).
    pub const OBJECT_VERSION_CONFLICT: &str = "OBJECT_VERSION_CONFLICT";
    /// Resource state conflict (HTTP 409).
    pub const CONFLICT: &str = "CONFLICT";
    /// Registry configuration failed compile-time validation (HTTP 400).
    pub const REGISTRY_VALIDATION_ERROR: &str = "REGISTRY_VALIDATION_ERROR";
    /// Release approval signing key is not configured on the server (HTTP 503).
    pub const APPROVAL_KEY_NOT_CONFIGURED: &str = "APPROVAL_KEY_NOT_CONFIGURED";
    /// External caller blocked by an active private-plane residency gate or latch (HTTP 403).
    pub const RESIDENCY_GATE_BLOCKED: &str = "RESIDENCY_GATE_BLOCKED";
    /// Caller attempted to access an exclusive private resource or privileged private endpoint (HTTP 403).
    pub const EXCLUSIVE_PRIVATE_ACCESS_DENIED: &str = "EXCLUSIVE_PRIVATE_ACCESS_DENIED";
    /// Entering private mode timed out waiting for external sandbox `suspended` confirmations (HTTP 409).
    pub const SUSPEND_CONFIRMATION_TIMEOUT: &str = "SUSPEND_CONFIRMATION_TIMEOUT";
    /// Revert or sweep failed wipe verification or found live private workers, engaging fail-closed latch (HTTP 409).
    pub const RESIDENCY_LATCH_TRIPPED: &str = "RESIDENCY_LATCH_TRIPPED";
    /// Operation conflicts with an active or latched private-plane session (HTTP 409).
    pub const PRIVATE_SESSION_ACTIVE: &str = "PRIVATE_SESSION_ACTIVE";
    /// Sealed context digest, GCM authentication tag, sequence number, or quota failed validation (HTTP 400).
    pub const SEAL_INTEGRITY_ERROR: &str = "SEAL_INTEGRITY_ERROR";
    /// Requested resource was not found (HTTP 404).
    pub const NOT_FOUND: &str = "NOT_FOUND";
    /// Unclassified internal server failure (HTTP 500).
    pub const INTERNAL_ERROR: &str = "INTERNAL_ERROR";
}

/// Top-level error code for oversized request payloads (HTTP 413).
pub const ERR_PAYLOAD_TOO_LARGE: &str = error_code::PAYLOAD_TOO_LARGE;
/// Top-level error code for unsupported request media types (HTTP 415).
pub const ERR_UNSUPPORTED_MEDIA_TYPE: &str = error_code::UNSUPPORTED_MEDIA_TYPE;
/// Top-level error code for missing or invalid authentication credentials (HTTP 401).
pub const ERR_UNAUTHORIZED: &str = error_code::UNAUTHORIZED;
/// Top-level error code for authenticated requests lacking required privileges (HTTP 403).
pub const ERR_FORBIDDEN: &str = error_code::FORBIDDEN;

/// Structured error payload nested under [`ApiError::error`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Stable machine-readable error code (see [`error_code`]).
    pub code: String,
    /// Human-readable error summary.
    pub message: String,
    /// Optional diagnostic lines describing individual failures.
    #[serde(default)]
    pub details: Vec<String>,
}

/// JSON error envelope returned by `dbox-server` HTTP endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Inner error details.
    pub error: ErrorBody,
}

impl ApiError {
    /// Constructs an [`ApiError`] with an empty `details` list.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::with_details(code, message, Vec::new())
    }

    /// Constructs an [`ApiError`] with explicit diagnostic `details`.
    pub fn with_details(
        code: impl Into<String>,
        message: impl Into<String>,
        details: Vec<String>,
    ) -> Self {
        Self {
            error: ErrorBody {
                code: code.into(),
                message: message.into(),
                details,
            },
        }
    }

    /// Maps [`ErrorBody::code`] to the corresponding HTTP status code.
    pub fn status_code(&self) -> u16 {
        match self.error.code.as_str() {
            error_code::POLICY_PARSE_ERROR
            | error_code::POLICY_ID_ERROR
            | error_code::POLICY_LOWER_ERROR
            | error_code::POLICY_VALIDATION_ERROR
            | error_code::POLICY_ENGINE_REJECTED
            | error_code::POLICY_RETENTION_TOO_SHORT
            | error_code::INVALID_EVENT_PAYLOAD
            | error_code::INVALID_EVENT_KIND
            | error_code::INVALID_QUERY
            | error_code::REGISTRY_VALIDATION_ERROR
            | error_code::SELF_REPORTED_CONTEXT_FORBIDDEN
            | error_code::SEAL_INTEGRITY_ERROR => 400,
            error_code::UNAUTHORIZED => 401,
            error_code::FORBIDDEN
            | error_code::DELEGATION_INVALID
            | error_code::DELEGATION_REVOKED
            | error_code::DECLASSIFY_FORBIDDEN
            | error_code::RESIDENCY_GATE_BLOCKED
            | error_code::EXCLUSIVE_PRIVATE_ACCESS_DENIED => 403,
            error_code::NOT_FOUND => 404,
            error_code::POLICY_GENERATION_CONFLICT
            | error_code::OBJECT_VERSION_CONFLICT
            | error_code::CONFLICT
            | error_code::SUSPEND_CONFIRMATION_TIMEOUT
            | error_code::RESIDENCY_LATCH_TRIPPED
            | error_code::PRIVATE_SESSION_ACTIVE => 409,
            error_code::PAYLOAD_TOO_LARGE => 413,
            error_code::UNSUPPORTED_MEDIA_TYPE => 415,
            error_code::EVENT_NONCONFORMING => 422,
            error_code::GROUP_CAPACITY_EXCEEDED
            | error_code::DELEGATION_FANOUT_EXCEEDED
            | error_code::TAINT_CAPACITY_EXCEEDED => 429,
            error_code::AUTHORIZER_POISONED
            | error_code::STORAGE_UNAVAILABLE
            | error_code::APPROVAL_KEY_NOT_CONFIGURED => 503,
            _ => 500,
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.error.code, self.error.message)
    }
}

impl std::error::Error for ApiError {}

/// Line-number span of a single enabled policy document inside `assembled_source`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentSpan {
    /// Policy document identifier.
    pub id: String,
    /// Display name for the document.
    pub name: String,
    /// 1-indexed inclusive starting line number in `assembled_source`.
    pub start_line: usize,
    /// 1-indexed inclusive ending line number in `assembled_source`.
    pub end_line: usize,
}

/// Response body for `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Service status string (for example `"ok"` or `"poisoned"`).
    pub status: String,
    /// Monotonically increasing active security model generation.
    pub generation: u64,
    /// Cryptographic digest of the active policy source.
    pub policy_hash: String,
    /// Unified cryptographic digest of the active Security Model Bundle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Number of audit events currently retained in memory/storage.
    pub retained_events: usize,
    /// Configured event retention window in seconds.
    pub retention_secs: u64,
    /// Whether the underlying policy authorizer entered a poisoned state.
    pub poisoned: bool,
}

/// Identifier and revision metadata for a single Dogwood policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRuleInfo {
    /// Policy rule identifier.
    pub id: String,
    /// Policy rule revision string.
    pub revision: String,
}

/// Response body for `GET /v1/policies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetPoliciesResponse {
    /// Active Dogwood policy source text.
    pub source: String,
    /// Active security model generation number.
    pub generation: u64,
    /// Cryptographic digest of `source`.
    pub policy_hash: String,
    /// Unified cryptographic digest of the active Security Model Bundle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Server-assembled source across all enabled policy documents.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assembled_source: String,
    /// 1-indexed line spans for each enabled policy document within `assembled_source`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub document_spans: Vec<DocumentSpan>,
    /// Number of compiled rules in the active policy set.
    pub rule_count: usize,
    /// Whether all rules carry explicit stable IDs.
    pub stable_ids: bool,
    /// Metadata for each active policy rule.
    pub rules: Vec<PolicyRuleInfo>,
    /// Multi-policy document summaries comprising the active bundle, when present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub documents: Vec<PolicyDocumentSummary>,
}

/// Request body for `PUT /v1/policies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutPoliciesRequest {
    /// Candidate Dogwood policy source to validate and activate.
    pub source: String,
    /// Optional CAS precondition requiring the active policy generation to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Optional operator identifier recorded in policy version history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment recorded in policy version history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl PutPoliciesRequest {
    /// Constructs a [`PutPoliciesRequest`] with only `source` populated.
    pub fn new(source: impl Into<String>) -> Self {
        Self {
            source: source.into(),
            expected_generation: None,
            author: None,
            comment: None,
        }
    }
}

/// Response body for `PUT /v1/policies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutPoliciesResponse {
    /// Newly activated security model generation number.
    pub generation: u64,
    /// Cryptographic digest of the activated policy source.
    pub policy_hash: String,
    /// Unified cryptographic digest of the activated Security Model Bundle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Number of compiled rules in the activated policy set.
    pub rule_count: usize,
    /// Whether all rules carry explicit stable IDs.
    pub stable_ids: bool,
    /// Number of retained historical events replayed into the new authorizer.
    pub replayed_events: usize,
    /// Non-fatal warnings emitted during compilation or replay.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Host filesystem identity metadata for tracking files across renames and hard links.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileObjectMeta {
    /// Device identifier (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub inode: u64,
    /// Filesystem generation number (`st_gen`, `0` when unavailable).
    #[serde(default, rename = "gen")]
    pub r#gen: u64,
}

impl FileObjectMeta {
    /// Constructs a [`FileObjectMeta`] from `(dev, inode, generation)`.
    pub const fn new(dev: u64, inode: u64, generation: u64) -> Self {
        Self {
            dev,
            inode,
            r#gen: generation,
        }
    }
}

/// Optional protocol envelope carried alongside an event on `POST /v1/decide` and `POST /v1/record`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// URL-safe base64-encoded chained-HMAC Delegation Permit (accepts legacy alias `"delegation"`).
    #[serde(default, alias = "delegation", skip_serializing_if = "Option::is_none")]
    pub delegation_permit: Option<String>,
    /// Explicit task identifier scoping delegation and taint state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Optional parent task identifier linking a subtask to its enclosing parent task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<String>,
    /// Filesystem object identity metadata (`dev`, `inode`, `gen`) for `fs:*` actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_meta: Option<FileObjectMeta>,
    /// Correlation ID linking the source and destination decisions of an `fs:move`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_id: Option<String>,
    /// Source path of an `fs:move` operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_src: Option<String>,
    /// Destination path of an `fs:move` operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_dst: Option<String>,
    /// Lowercase hex SHA-256 digest of message or object content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    /// Declared low-bandwidth typed channel name for bounded confidentiality release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_channel: Option<String>,
    /// Closed-enum cardinality sent over `typed_channel`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_enum_size: Option<u32>,
    /// Closed-enum symbol sent over `typed_channel` (validated against `TypedChannel.enum_values`).
    #[serde(default, alias = "enum_value", skip_serializing_if = "Option::is_none")]
    pub typed_enum_value: Option<String>,
    /// Lowercase hex SHA-256 digest of the real file contents for T4 declassify/endorse binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_content_sha256: Option<String>,
    /// Set to `true` on `fs:read` outcome records when post-read hash drift could not be verified
    /// (for example, a non-snapshot read whose file grew past 4 MiB or became unreadable after
    /// `/v1/decide`), triggering conservative TOCTOU re-tainting.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub file_hash_drift_unverifiable: bool,
    /// Writable mount root paths exposed to a `shell:spawn` subprocess for conservative tagging.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writable_mounts: Option<Vec<String>>,
    /// Read-only mount root paths exposed to a `shell:spawn` subprocess for governed-workspace
    /// isolation checks against `exclusive_private` filesystem resources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readable_mounts: Option<Vec<String>>,
    /// Estimated remaining hard-link count after `fs:delete::response`; only `Some(0)` permits
    /// inode label reclamation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nlink_after_delete: Option<u64>,
}

impl RequestEnvelope {
    /// Returns `true` when every optional sideband field in the envelope is empty/default.
    pub fn is_empty(&self) -> bool {
        let Self {
            delegation_permit,
            task_id,
            parent_task_id,
            file_meta,
            move_id,
            move_src,
            move_dst,
            content_sha256,
            typed_channel,
            typed_enum_size,
            typed_enum_value,
            file_content_sha256,
            file_hash_drift_unverifiable,
            writable_mounts,
            readable_mounts,
            nlink_after_delete,
        } = self;
        delegation_permit.is_none()
            && task_id.is_none()
            && parent_task_id.is_none()
            && file_meta.is_none()
            && move_id.is_none()
            && move_src.is_none()
            && move_dst.is_none()
            && content_sha256.is_none()
            && typed_channel.is_none()
            && typed_enum_size.is_none()
            && typed_enum_value.is_none()
            && file_content_sha256.is_none()
            && !*file_hash_drift_unverifiable
            && writable_mounts.is_none()
            && readable_mounts.is_none()
            && nlink_after_delete.is_none()
    }
}

/// Request body for `POST /v1/decide`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecideRequest {
    /// Serialized Dogwood `"request"` event JSON object.
    pub event: JsonValue,
    /// Optional delegation and IFC sideband metadata envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<RequestEnvelope>,
}

impl DecideRequest {
    /// Creates a [`DecideRequest`] without an optional protocol envelope.
    pub fn new(event: JsonValue) -> Self {
        Self {
            event,
            envelope: None,
        }
    }

    /// Creates a [`DecideRequest`] carrying `envelope`.
    pub fn with_envelope(event: JsonValue, envelope: RequestEnvelope) -> Self {
        Self {
            event,
            envelope: Some(envelope),
        }
    }
}

/// Authorization outcome returned by `POST /v1/decide`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionKind {
    /// The action is permitted by the active policy set.
    Allow,
    /// The action is denied by the active policy set.
    Deny,
}

/// Response body for `POST /v1/decide`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecideResponse {
    /// Final authorization decision.
    pub decision: DecisionKind,
    /// Server-assigned timestamp in Unix nanoseconds.
    pub ts_ns: i64,
    /// Request correlation identifier extracted from the event.
    pub request_id: String,
    /// Policy generation used to evaluate the request.
    pub generation: u64,
    /// Cryptographic digest of the policy used to evaluate the request.
    pub policy_hash: String,
    /// Unified cryptographic digest of the active Security Model Bundle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Rules that determined the outcome.
    #[serde(default)]
    pub determining_policies: Vec<PolicyRuleInfo>,
    /// Evaluation diagnostics or errors reported by the engine.
    #[serde(default)]
    pub errors: Vec<String>,
    /// Principal taint label version observed during evaluation, when IFC tracking is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint_version: Option<u64>,
    /// Delegation task identifier applied to the decision, when evaluated under a delegation context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_task_id: Option<String>,
    /// Whether this decision is a clean, untainted, non-temporal read-only OS runtime library
    /// access eligible for client-side deduplication under the same `(generation, policy_hash)`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ro_runtime_cacheable: bool,
}

/// Request body for `POST /v1/record`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordRequest {
    /// Serialized Dogwood `"response"` or `"error"` event JSON object.
    pub event: JsonValue,
    /// Optional delegation and IFC sideband metadata envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<RequestEnvelope>,
}

impl RecordRequest {
    /// Creates a [`RecordRequest`] without an optional protocol envelope.
    pub fn new(event: JsonValue) -> Self {
        Self {
            event,
            envelope: None,
        }
    }

    /// Creates a [`RecordRequest`] carrying `envelope`.
    pub fn with_envelope(event: JsonValue, envelope: RequestEnvelope) -> Self {
        Self {
            event,
            envelope: Some(envelope),
        }
    }
}

/// Response body for `POST /v1/record`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordResponse {
    /// Whether the event was accepted into the audit log.
    pub recorded: bool,
    /// Server-assigned timestamp in Unix nanoseconds.
    pub ts_ns: i64,
    /// Assigned monotonic audit log offset.
    pub offset: u64,
}

/// Query parameters for `GET /v1/events`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsQuery {
    /// Optional filter on the event resource (`workspace_id` / `group_id`).
    #[serde(
        default,
        alias = "workspace_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub group_id: Option<String>,
    /// Optional filter on the event principal (`agent_id`).
    pub agent_id: Option<String>,
    /// Optional filter on the Dogwood action name.
    pub action: Option<String>,
    /// Optional filter on the event kind (`"request"`, `"response"`, or `"error"`).
    pub kind: Option<String>,
    /// Return only events with log offset greater than or equal to this value.
    pub since_offset: Option<u64>,
    /// Maximum number of events to return.
    pub limit: Option<usize>,
}

/// Single persisted audit event returned by `GET /v1/events`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventRecordItem {
    /// Monotonic audit log offset.
    pub offset: u64,
    /// Server-assigned timestamp in Unix nanoseconds.
    pub ts_ns: i64,
    /// Agent principal ID extracted from the event.
    pub agent_id: String,
    /// Group/resource scope ID extracted from the event.
    pub group_id: String,
    /// Dogwood action name.
    pub action: String,
    /// Event kind (`"request"`, `"response"`, or `"error"`).
    pub kind: String,
    /// Request correlation identifier.
    pub request_id: String,
    /// Full serialized Dogwood event JSON object.
    pub event: JsonValue,
}

/// Response body for `GET /v1/events`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventsResponse {
    /// Matching audit events in ascending offset order.
    pub events: Vec<EventRecordItem>,
    /// Cursor offset for polling subsequent events.
    pub next_offset: u64,
    /// Total number of events currently retained by the server.
    pub total_retained: usize,
}

/// Request body for `POST /v1/delegate/root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueDelegationRequest {
    /// Original initiating subject (user or root agent).
    pub origin: String,
    /// Optional workspace/group identifier of `origin` for non-temporal Cedar re-evaluation.
    #[serde(
        default,
        alias = "origin_workspace",
        skip_serializing_if = "Option::is_none"
    )]
    pub origin_group: Option<String>,
    /// Task identifier binding the delegation chain lifecycle.
    pub task_id: String,
    /// Optional parent task identifier linking this subtask to its enclosing parent task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<String>,
    /// First-hop delegate agent identifier.
    pub to_agent: String,
    /// First-hop delegate workspace/group identifier.
    #[serde(alias = "workspace_id", alias = "to_workspace")]
    pub to_group: String,
    /// Initial scope expressions granted to the first hop.
    pub scopes: Vec<String>,
    /// Maximum allowed delegation chain depth (`>= 1`).
    pub max_hops: u8,
    /// Maximum distinct child caveats derived from any single parent signature.
    pub max_fanout: u32,
    /// Maximum total derived tokens permitted across the task.
    pub max_total: u32,
    /// Root token time-to-live in seconds from issuance.
    pub ttl_secs: u64,
    /// Whether the first-hop agent may re-delegate to downstream agents.
    pub redelegate: bool,
    /// Whether downstream delegation may cross into another group.
    pub cross_group_allowed: bool,
    /// Confidentiality tag patterns the origin is cleared to access.
    #[serde(default)]
    pub clearance: Vec<String>,
}

/// Response body for `POST /v1/delegate/root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueDelegationResponse {
    /// URL-safe base64-encoded Delegation Permit (primary field).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub delegation_permit: String,
    /// Legacy alias field carrying the same encoded Delegation Permit.
    pub token: String,
    /// Task identifier associated with the issued permit.
    pub task_id: String,
    /// Unique hex nonce identifying the root permit for revocation.
    pub nonce: String,
    /// Expiration timestamp of the root permit in Unix nanoseconds.
    pub expires_at_ns: i64,
}

/// Optional request body for `POST /v1/task/{id}/close`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseTaskRequest {
    /// Optional parent task identifier specifying the merge target for active subtask taint labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<String>,
}

/// Response body for `POST /v1/task/{id}/close`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseTaskResponse {
    /// Identifier of the closed task.
    pub task_id: String,
    /// Whether the task is now closed.
    pub closed: bool,
}

/// Request body for `POST /v1/agent/{id}/epoch`.
///
/// Advances the agent's global context epoch across all active tasks (clearing prior-epoch
/// principal taint and typed-channel bit budgets for that agent) and seeds a clean entry for
/// `task_id` (or `"default"` when omitted) in the new epoch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvanceEpochRequest {
    /// Optional task identifier seeded as clean in the agent's new context epoch.
    #[serde(default)]
    pub task_id: Option<String>,
}

/// Response body for `POST /v1/agent/{id}/epoch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvanceEpochResponse {
    /// Agent identifier whose global context epoch was incremented.
    pub agent_id: String,
    /// Task identifier seeded in the agent's new context epoch.
    pub task_id: String,
    /// Newly assigned monotonically increasing context epoch for `agent_id`.
    pub epoch: u64,
}

/// Request body for `POST /v1/taint/declassify`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassifyRequest {
    /// Identifier or typed object reference of the data object to declassify.
    #[serde(alias = "object_ref")]
    pub object_id: String,
    /// Optional optimistic concurrency check on the current object label version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_version: Option<u64>,
    /// Optional workspace scope evaluated by the internal PDP.
    #[serde(default, alias = "group_id", skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Lowercase hex SHA-256 digest binding declassification to exact content.
    pub content_sha256: String,
    /// Expected current taint label of the object.
    pub from_label: TaintLabel,
    /// Target taint label after declassification.
    pub to_label: TaintLabel,
    /// Agent ID requesting the declassification.
    pub requester: String,
    /// Human-readable audit justification.
    pub reason: String,
    /// Optional single-use signed Release Approval (accepts legacy alias `"approval_token"`).
    #[serde(
        default,
        alias = "approval_token",
        skip_serializing_if = "Option::is_none"
    )]
    pub release_approval: Option<String>,
    /// Optional chained-HMAC Delegation Permit required for non-ambient principals
    /// (accepts legacy alias `"delegation"`).
    #[serde(default, alias = "delegation", skip_serializing_if = "Option::is_none")]
    pub delegation_permit: Option<String>,
}

/// Response body for `POST /v1/taint/declassify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassifyResponse {
    /// Identifier of the declassified object.
    pub object_id: String,
    /// Canonical typed object reference.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub object_ref: String,
    /// Monotonic object label version after declassification.
    pub version: u64,
    /// Alias of `version` for version-aware consumers.
    #[serde(default)]
    pub object_version: u64,
    /// Resulting taint label stored on the object.
    pub label: TaintLabel,
    /// Active Security Model Bundle hash under which the transition was authorized.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
}

/// Request body for `POST /v1/taint/endorse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorseRequest {
    /// Identifier or typed object reference of the data object to endorse.
    #[serde(alias = "object_ref")]
    pub object_id: String,
    /// Optional optimistic concurrency check on the current object label version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_version: Option<u64>,
    /// Optional workspace scope evaluated by the internal PDP.
    #[serde(default, alias = "group_id", skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Lowercase hex SHA-256 digest binding endorsement to exact content.
    pub content_sha256: String,
    /// Integrity defect tags to remove from the object label.
    pub remove_defects: Vec<String>,
    /// Agent ID requesting the endorsement.
    pub requester: String,
    /// Human-readable audit justification.
    pub reason: String,
    /// Optional single-use signed Release Approval (accepts legacy alias `"approval_token"`).
    #[serde(
        default,
        alias = "approval_token",
        skip_serializing_if = "Option::is_none"
    )]
    pub release_approval: Option<String>,
    /// Optional chained-HMAC Delegation Permit required for non-ambient principals
    /// (accepts legacy alias `"delegation"`).
    #[serde(default, alias = "delegation", skip_serializing_if = "Option::is_none")]
    pub delegation_permit: Option<String>,
}

/// Response body for `POST /v1/taint/endorse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorseResponse {
    /// Identifier of the endorsed object.
    pub object_id: String,
    /// Canonical typed object reference.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub object_ref: String,
    /// Monotonic object label version after endorsement.
    pub version: u64,
    /// Alias of `version` for version-aware consumers.
    #[serde(default)]
    pub object_version: u64,
    /// Resulting taint label stored on the object.
    pub label: TaintLabel,
    /// Active Security Model Bundle hash under which the transition was authorized.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
}

/// Request body for `POST /v1/approvals` (and legacy `POST /v1/taint/approval`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueApprovalRequest {
    /// Identifier or typed object reference of the object covered by the single-use approval.
    #[serde(alias = "object_ref")]
    pub object_id: String,
    /// Optional transition action (`"taint:declassify"` or `"taint:endorse"`; defaults to `"taint:declassify"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Optional workspace scope bound into the signed approval.
    #[serde(default, alias = "group_id", skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Optional object version bound into the signed approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_version: Option<u64>,
    /// Optional expected source label bound into the signed approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_label: Option<TaintLabel>,
    /// Lowercase hex SHA-256 digest of the approved object content.
    pub content_sha256: String,
    /// Approved target taint label.
    pub to_label: TaintLabel,
    /// Release Approval time-to-live in seconds.
    pub ttl_secs: u64,
    /// Optional agent identifier authorized to redeem the single-use approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<String>,
}

/// Response body for `POST /v1/approvals` and legacy `POST /v1/taint/approval`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueApprovalResponse {
    /// Single-use signed Release Approval (primary field).
    #[serde(default)]
    pub release_approval: String,
    /// Legacy compatibility field carrying the same signed Release Approval.
    pub approval_token: String,
    /// Unique hex nonce recorded upon consumption to prevent replay.
    pub nonce: String,
    /// Expiration timestamp of the approval in Unix nanoseconds.
    pub expires_at_ns: i64,
    /// Action bound to this Release Approval (`"taint:declassify"` or `"taint:endorse"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Workspace scope bound to this Release Approval, when specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Object version bound to this Release Approval, when specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_version: Option<u64>,
}

/// Query parameters for `GET /v1/taint/state`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintStateQuery {
    /// Optional filter on the tracked agent principal ID (`Box::Agent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Optional filter on the task identifier scoping principal taint state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Per-principal taint status entry returned in [`TaintStateResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalTaintSummary {
    /// Agent identifier (`Box::Agent`).
    pub agent_id: String,
    /// Task identifier scoping the principal label.
    pub task_id: String,
    /// Active context epoch of the principal.
    pub epoch: u64,
    /// Monotonic version of the principal taint label.
    pub version: u64,
    /// Current taint label attached to the principal.
    pub label: TaintLabel,
    /// Whether the principal is currently quarantined.
    pub quarantined: bool,
}

/// Structured IFC diagnostic or threshold alert with optional tenant attribution keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintAlert {
    /// Human-readable alert message.
    pub message: String,
    /// Attributed agent principal identifier, when scoped to a specific agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Attributed workspace identifier, when scoped to a specific workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Attributed task identifier, when scoped to a specific task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

impl TaintAlert {
    /// Constructs a structured [`TaintAlert`] with explicit attribution keys.
    pub fn new(
        message: impl Into<String>,
        agent_id: Option<String>,
        workspace_id: Option<String>,
        task_id: Option<String>,
    ) -> Self {
        Self {
            message: message.into(),
            agent_id,
            workspace_id,
            task_id,
        }
    }

    /// Constructs an unscoped or legacy [`TaintAlert`] with no structured attribution keys.
    pub fn legacy(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            agent_id: None,
            workspace_id: None,
            task_id: None,
        }
    }

    /// Returns `true` when at least one structured attribution key is populated.
    pub fn has_structured_scope(&self) -> bool {
        self.agent_id.is_some() || self.workspace_id.is_some() || self.task_id.is_some()
    }
}

/// Response body for `GET /v1/taint/state`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaintStateResponse {
    /// Total number of tracked principals.
    pub principal_count: usize,
    /// Number of tracked principals with a non-empty taint label.
    pub tainted_principal_count: usize,
    /// Total number of tracked data objects.
    pub object_count: usize,
    /// Fraction of tracked principals currently tainted (`0.0..=1.0`).
    pub taint_spread: f64,
    /// Active diagnostic or threshold alerts (human-readable strings for v1 wire compatibility).
    #[serde(default)]
    pub alerts: Vec<String>,
    /// Structured diagnostic and threshold alerts carrying optional attribution keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structured_alerts: Vec<TaintAlert>,
    /// Detailed per-principal taint summaries.
    #[serde(default)]
    pub principals: Vec<PrincipalTaintSummary>,
}

// ---------------------------------------------------------------------------
// Decision audit persistence & SSE streaming DTOs
// ---------------------------------------------------------------------------

/// Delegation context snapshot captured on a [`DecisionAuditRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDelegationInfo {
    /// Original initiating subject (user or root agent).
    pub origin: String,
    /// Delegation chain hops leading to the caller.
    #[serde(default)]
    pub chain: Vec<String>,
    /// Number of delegation hops.
    pub hop_count: i64,
    /// Task identifier bound to the delegation chain.
    pub task_id: String,
    /// Whether the request satisfied the intersected delegation scopes.
    pub in_scope: bool,
}

/// Taint and risk snapshot captured on a [`DecisionAuditRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTaintInfo {
    /// Principal confidentiality tags active at decision time.
    #[serde(default)]
    pub conf: Vec<String>,
    /// Principal integrity defect tags active at decision time.
    #[serde(default)]
    pub integ: Vec<String>,
    /// Normalized 2-segment confidentiality classes for the principal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conf_classes: Vec<String>,
    /// Normalized 2-segment integrity defect classes for the principal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub integ_classes: Vec<String>,
    /// Outbound payload confidentiality tags active at decision time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload_conf: Vec<String>,
    /// Outbound payload integrity defect tags active at decision time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload_integ: Vec<String>,
    /// Normalized 2-segment confidentiality classes for the outbound payload.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload_conf_classes: Vec<String>,
    /// Normalized 2-segment integrity defect classes for the outbound payload.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload_integ_classes: Vec<String>,
    /// Effective risk level evaluated for the request.
    pub risk: u32,
}

/// Durable authorization decision audit record persisted independently of event retention.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionAuditRecord {
    /// Monotonically increasing audit record identifier.
    pub audit_id: u64,
    /// Server-assigned Unix nanosecond timestamp of the decision.
    pub ts_ns: i64,
    /// Request correlation identifier.
    pub request_id: String,
    /// Workspace/group scope identifier.
    #[serde(alias = "workspace_id")]
    pub group_id: String,
    /// Agent principal identifier.
    pub agent_id: String,
    /// Dogwood action name.
    pub action: String,
    /// Request input fields extracted from the Dogwood event.
    pub input: JsonValue,
    /// Final authorization decision (`"allow"` or `"deny"`).
    pub decision: DecisionKind,
    /// Identifiers of policies (or builtin controls) that determined the decision.
    #[serde(default)]
    pub determining_policies: Vec<String>,
    /// Evaluation errors or enforcement denial reasons.
    #[serde(default)]
    pub errors: Vec<String>,
    /// Active Security Model Bundle generation at decision time.
    pub generation: u64,
    /// Cryptographic digest of the active policy at decision time.
    pub policy_hash: String,
    /// Unified Security Model Bundle hash at decision time.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Delegation context observed at decision time, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<AuditDelegationInfo>,
    /// IFC taint and risk state observed at decision time, when active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taints: Option<AuditTaintInfo>,
    /// Effective principal roles resolved at decision time, when non-empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Matched dynamic resource tags injected into `context.dbox.res_tags`, when non-empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_tags: Vec<String>,
}

/// Query parameters for `GET /v1/audit/decisions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDecisionsQuery {
    /// Optional decision filter (`"allow"` or `"deny"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    /// Optional workspace/group scope filter.
    #[serde(
        default,
        alias = "workspace_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub group_id: Option<String>,
    /// Optional agent principal filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Optional Dogwood action filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Optional determining policy identifier filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    /// Return only records with `ts_ns >= since_ts_ns`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ts_ns: Option<i64>,
    /// Return only records with `ts_ns <= until_ts_ns`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ts_ns: Option<i64>,
    /// Cursor pagination boundary (`audit_id` exclusive upper bound for newest-first traversal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<u64>,
    /// Maximum number of records to return (default 50, max 500).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Response body for `GET /v1/audit/decisions`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditDecisionsResponse {
    /// Matching decision audit records (newest-first by `audit_id`).
    pub items: Vec<DecisionAuditRecord>,
    /// Exclusive cursor (`audit_id`) for fetching the next page, if more records exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<u64>,
    /// Total number of records matching the active filters.
    pub total_matched: usize,
}

/// Query parameters for `GET /v1/audit/stream`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditStreamQuery {
    /// Optional decision filter (`"allow"` or `"deny"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    /// Optional workspace/group scope filter.
    #[serde(
        default,
        alias = "workspace_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub group_id: Option<String>,
    /// Optional agent principal filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Optional resume cursor (`audit_id`); replays records with `audit_id > since_audit_id`
    /// when `Last-Event-ID` header is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_audit_id: Option<u64>,
}

// ---------------------------------------------------------------------------
// Agent asset registry, heartbeat, quarantine & dynamic tokens DTOs
// ---------------------------------------------------------------------------

/// Host workload process tree execution state reported by `grimsel-box` and targeted by PDP directives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentExecutionState {
    /// Normal active workload execution.
    Running,
    /// All workload descendants are verified frozen in kernel `TASK_STOPPED` (`'T'`) and in-process IO is drained.
    Suspended,
    /// Clean box shutdown terminal heartbeat immediately removing the instance from active online barriers.
    Terminated,
    /// Host controller failed to freeze or drain workload tasks; triggers fail-closed abort on PDP.
    Error,
}

/// Dual-plane operational state of a governed workspace.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspacePlaneMode {
    /// External plane active; `exclusive_private` resources locked.
    #[default]
    PublicActive,
    /// Control-plane residency gate engaged; waiting for in-flight public drain and external `SIGSTOP` acks.
    EnteringPrivate,
    /// External plane frozen; `Private` principals authorized to access workspace `exclusive_private` resources.
    PrivateActive,
    /// Wrapping sealed context and wiping `private_wipeable` working volume under engaged residency latch.
    Reverting,
    /// Fail-closed latch engaged due to wipe failure, residue > 0, live private worker, or server crash restart.
    ResidencyLatched,
}

/// Execution control directive piggybacked on `POST /v1/agents/heartbeat` responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatControlDirective {
    /// Desired host workload execution state.
    pub desired_execution_state: AgentExecutionState,
    /// Monotonically increasing control fence sequence number.
    pub fence_seq: u64,
    /// Current workspace dual-plane mode.
    pub workspace_mode: WorkspacePlaneMode,
}

/// Request body for `POST /v1/agents/heartbeat`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    /// Agent principal identifier (`Box::Agent`).
    pub agent_id: String,
    /// Workspace/group scope identifier (`Box::Resource`; defaults to `"default"` when empty).
    #[serde(default, alias = "workspace_id")]
    pub group_id: String,
    /// Optional per-process/sandbox instance identifier for multi-instance tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    /// Runtime mode reported by the node (for example `"grimsel-box"` or `"dbox-node"`).
    #[serde(default)]
    pub mode: String,
    /// Optional host or pod identifier running the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Optional process ID of the runtime sandbox or PEP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Optional orchestrator conversation identifier (for example OpenHands `conversation_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    /// Optional workload or CLI agent name (for example `"coding-agent"`, `"review-agent"`, `"shell-agent"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
    /// Optional last observed policy generation at the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_generation: Option<u64>,
    /// Optional arbitrary key-value labels attached by the node.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Host-verified workload execution state reported by the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_state: Option<AgentExecutionState>,
    /// Latest control fence sequence number acknowledged by the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acked_fence_seq: Option<u64>,
}

/// Response body for `POST /v1/agents/heartbeat`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    /// Whether the heartbeat was accepted.
    pub ok: bool,
    /// Server timestamp in Unix nanoseconds when the heartbeat was recorded.
    pub server_ts_ns: i64,
    /// Current active policy generation on the server.
    pub current_generation: u64,
    /// Optional execution control directive emitted only for governed workspaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<HeartbeatControlDirective>,
}

/// Query parameters for `GET /v1/agents`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsQuery {
    /// Optional filter on `workspace_id` / `group_id`.
    #[serde(
        default,
        alias = "workspace_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub group_id: Option<String>,
    /// Optional online status filter (`"online"` or `"offline"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Origin category for an active restriction on an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRestrictionSource {
    /// Manual administrative quarantine.
    Admin,
    /// Automatic quarantine due to an expired open task TTL.
    TaskTtl,
    /// Delegation risk threshold exceeded or elevated risk score.
    DelegationRisk,
    /// Late external connection failed to suspend during an active private-plane session.
    ResidencyViolation,
}

/// Structured active restriction entry attached to an [`AgentSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRestriction {
    /// Source category of this restriction (`"admin"`, `"task_ttl"`, or `"delegation_risk"`).
    pub source: AgentRestrictionSource,
    /// Human-readable reason explaining why this restriction is active.
    pub reason: String,
    /// Optional scope (for example a `task_id` or `workspace_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Optional expiration timestamp in Unix nanoseconds, if time-bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ns: Option<i64>,
}

/// Aggregated runtime view of a managed agent returned by `GET /v1/agents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSummary {
    /// Agent principal identifier.
    pub agent_id: String,
    /// Workspace/group scope identifier.
    pub group_id: String,
    /// Workspace identifier (mirrors `group_id` for unified vocabulary consumers).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workspace_id: String,
    /// Optional per-process/sandbox instance identifier reported via heartbeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    /// Online status (`"online"` or `"offline"`).
    pub status: String,
    /// Runtime mode (`"grimsel-box"`, `"dbox-node"`, or `"unknown"` when passively discovered).
    pub mode: String,
    /// Host or pod name reported via heartbeat, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Process ID reported via heartbeat, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Orchestrator conversation identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    /// Workload identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
    /// Arbitrary metadata labels reported by the node.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// First observed timestamp in Unix nanoseconds.
    pub first_seen_ns: i64,
    /// Last observed heartbeat or request timestamp in Unix nanoseconds.
    pub last_seen_ns: i64,
    /// Policy generation last associated with this agent.
    pub policy_generation: u64,
    /// Aggregated active confidentiality tags across the agent's principals.
    #[serde(default)]
    pub conf: Vec<String>,
    /// Aggregated active integrity defect tags across the agent's principals.
    #[serde(default)]
    pub integ: Vec<String>,
    /// Effective risk score for the agent.
    pub risk: u32,
    /// Whether the agent is currently quarantined.
    pub quarantined: bool,
    /// Structured active restrictions (`admin`, `task_ttl`, `delegation_risk`).
    #[serde(default)]
    pub restrictions: Vec<AgentRestriction>,
    /// Count of denied decisions for this agent within the recent event retention window.
    pub deny_count: usize,
    /// Effective roles assigned to this agent for its active `(agent_id, workspace_id)` scope.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Resolved plane classification (`"public"` or `"private"`; omitted for ungoverned workspaces).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plane: Option<crate::registry::AgentPlane>,
    /// Last host-verified execution state reported via heartbeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_state: Option<AgentExecutionState>,
}

// ---------------------------------------------------------------------------
// Exclusive Private Plane lifecycle DTOs
// ---------------------------------------------------------------------------

/// Encrypted seal payload submitted by a client to `dbox-server`.
///
/// Implements redacted `fmt::Debug` (hiding `data_key_b64` and ciphertext content) and
/// volatile `Drop` zeroization of `data_key_b64`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealSubmissionPayload {
    /// Strictly monotonic seal sequence number.
    pub seal_seq: u64,
    /// URL-safe Base64 encoding of the 32-byte one-time `AES-256-GCM` data key `K_data`.
    pub data_key_b64: String,
    /// URL-safe Base64 encoding of the 12-byte `AES-256-GCM` data nonce.
    pub data_nonce_b64: String,
    /// URL-safe Base64 encoding of the ciphertext plus 16-byte GCM authentication tag.
    pub ciphertext_b64: String,
    /// Lowercase hex SHA-256 digest of the raw decoded ciphertext bytes.
    pub ciphertext_sha256: String,
}

impl fmt::Debug for SealSubmissionPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealSubmissionPayload")
            .field("seal_seq", &self.seal_seq)
            .field("data_key_b64", &"[REDACTED]")
            .field("data_nonce_b64", &self.data_nonce_b64)
            .field("ciphertext_b64_len", &self.ciphertext_b64.len())
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .finish()
    }
}

impl Drop for SealSubmissionPayload {
    fn drop(&mut self) {
        crate::sealing::zeroize_string_in_place(&mut self.data_key_b64);
    }
}

/// Unwrapped seal recovery credential returned by `dbox-server` when re-entering `PrivateActive`.
///
/// Implements redacted `fmt::Debug` (hiding `data_key_b64` and ciphertext content) and
/// volatile `Drop` zeroization of `data_key_b64`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnwrappedSealPayload {
    /// Session identifier bound into the seal AAD.
    pub session_id: String,
    /// Strictly monotonic seal sequence number.
    pub seal_seq: u64,
    /// URL-safe Base64 encoding of the 32-byte `AES-256-GCM` data key `K_data`.
    pub data_key_b64: String,
    /// URL-safe Base64 encoding of the 12-byte `AES-256-GCM` data nonce.
    pub data_nonce_b64: String,
    /// URL-safe Base64 encoding of the ciphertext plus 16-byte GCM authentication tag.
    pub ciphertext_b64: String,
    /// Lowercase hex SHA-256 digest of the raw decoded ciphertext bytes.
    pub ciphertext_sha256: String,
}

impl fmt::Debug for UnwrappedSealPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnwrappedSealPayload")
            .field("session_id", &self.session_id)
            .field("seal_seq", &self.seal_seq)
            .field("data_key_b64", &"[REDACTED]")
            .field("data_nonce_b64", &self.data_nonce_b64)
            .field("ciphertext_b64_len", &self.ciphertext_b64.len())
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .finish()
    }
}

impl Drop for UnwrappedSealPayload {
    fn drop(&mut self) {
        crate::sealing::zeroize_string_in_place(&mut self.data_key_b64);
    }
}

/// Wipe verification report for a private working volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipeAttestation {
    /// `true` iff zero plaintext entries remain in the private working volume.
    pub clean: bool,
    /// Number of remaining entries discovered by recursive post-wipe scanning.
    pub remaining_entries: usize,
    /// `true` iff all private workload instances have terminated cleanly.
    pub private_workers_stopped: bool,
}

/// Response body for `GET /v1/workspaces/{workspace_id}/private/status`.
///
/// For same-workspace `Public` Agent Key callers, `latch_reason`, `active_session_id`,
/// `latest_seal_seq`, `has_ephemeral_session_key`, and `online_private_instances` are omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivatePlaneStatusResponse {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Whether this workspace is governed by exclusive private-plane rules.
    pub governed: bool,
    /// Current operational plane mode.
    pub mode: WorkspacePlaneMode,
    /// Whether the fail-closed residency latch is currently engaged.
    pub residency_latch: bool,
    /// Human-readable latch reason (omitted for `Public` Agent Key callers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latch_reason: Option<String>,
    /// Current monotonic control fence sequence number.
    pub fence_seq: u64,
    /// Active private session ID (omitted for `Public` Agent Key callers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_session_id: Option<String>,
    /// Latest accepted seal sequence number (omitted for `Public` Agent Key callers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_seal_seq: Option<u64>,
    /// Whether an in-memory ephemeral session key exists (omitted for `Public` Agent Key callers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_ephemeral_session_key: Option<bool>,
    /// Count of online external `grimsel-box` instances in the workspace.
    pub online_external_instances: usize,
    /// Count of online external instances verified `Suspended`.
    pub suspended_external_instances: usize,
    /// Count of online private instances (omitted for `Public` Agent Key callers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online_private_instances: Option<usize>,
}

/// Request body for `POST /v1/workspaces/{workspace_id}/private/enter`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterPrivateRequest {
    /// Optional session identifier to resume or create.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional host path to bind as the mutable `private_wipeable` working volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_work_dir: Option<String>,
    /// Optional override for the suspend confirmation barrier timeout (`100..=60_000` ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspend_timeout_ms: Option<u64>,
    /// When `true`, omit exact remaining entry counts from wipe error responses.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict_session: bool,
}

/// Response body for `POST /v1/workspaces/{workspace_id}/private/enter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterPrivateResponse {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Active private session identifier.
    pub session_id: String,
    /// Resulting workspace mode (`PrivateActive` on success).
    pub mode: WorkspacePlaneMode,
    /// Active control fence sequence number after entering private mode.
    pub fence_seq: u64,
    /// Number of online external instances that confirmed `Suspended`.
    pub suspended_external_instances: usize,
    /// Unwrapped recovery payload when resuming a previously sealed session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unwrapped_seal: Option<UnwrappedSealPayload>,
}

/// Request body for `POST /v1/workspaces/{workspace_id}/private/seal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealPrivateContextRequest {
    /// Active private session identifier.
    pub session_id: String,
    /// Client-encrypted archive payload and data key for in-memory wrapping.
    pub seal: SealSubmissionPayload,
}

/// Response body for `POST /v1/workspaces/{workspace_id}/private/seal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealPrivateContextResponse {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Active private session identifier.
    pub session_id: String,
    /// Accepted monotonic seal sequence number.
    pub seal_seq: u64,
    /// Verified lowercase hex SHA-256 digest of raw ciphertext bytes.
    pub ciphertext_sha256: String,
    /// Server timestamp in Unix nanoseconds when the seal was wrapped and stored.
    pub sealed_at_ns: i64,
}

/// Request body for `POST /v1/workspaces/{workspace_id}/private/revert` (`AdminAuth` only).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevertPrivateRequest {
    /// Active private session identifier.
    pub session_id: String,
    /// Optional final encrypted seal snapshot to wrap before wiping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<SealSubmissionPayload>,
    /// Optional wipe attestation for remote deployments without a shared host volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wipe_attestation: Option<WipeAttestation>,
    /// Whether to advance context epochs for all `Private` agents in the workspace (defaults to `true`).
    #[serde(default = "default_true")]
    pub advance_private_epochs: bool,
}

/// Response body for `POST /v1/workspaces/{workspace_id}/private/revert` and `/sweep`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevertPrivateResponse {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Session identifier associated with the revert or sweep, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Resulting workspace mode (`PublicActive` when clean, `ResidencyLatched` otherwise).
    pub mode: WorkspacePlaneMode,
    /// `true` iff the workspace cleanly reverted to `PublicActive`.
    pub reverted: bool,
    /// `true` iff zero plaintext residue remained in the private volume.
    pub clean: bool,
    /// `true` iff a seal snapshot was accepted and wrapped during revert.
    pub sealed: bool,
    /// Whether the fail-closed residency latch remains engaged.
    pub residency_latch: bool,
    /// Updated monotonic control fence sequence number.
    pub fence_seq: u64,
    /// Accepted seal sequence number, if sealed during revert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_seq: Option<u64>,
}

/// Request body for `POST /v1/workspaces/{workspace_id}/private/sweep`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepPrivateVolumeRequest {
    /// Optional volume path (cannot override an already bound `private_work_dir`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_work_dir: Option<String>,
    /// Optional wipe attestation for remote deployments without a shared host volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wipe_attestation: Option<WipeAttestation>,
}

/// Request body for `POST /v1/workspaces/{workspace_id}/private/close`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosePrivateSessionRequest {
    /// Session identifier to close and zeroize.
    pub session_id: String,
    /// When `true`, force-wipe any bound volume before closing and zeroizing the session key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub force_wipe: bool,
}

/// Response body for `POST /v1/workspaces/{workspace_id}/private/close`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosePrivateSessionResponse {
    /// Workspace identifier.
    pub workspace_id: String,
    /// Closed session identifier.
    pub session_id: String,
    /// Whether the session was closed.
    pub closed: bool,
    /// Whether the in-memory ephemeral session key was dropped and zeroized.
    pub session_key_zeroized: bool,
    /// Resulting workspace mode.
    pub mode: WorkspacePlaneMode,
    /// Whether the residency latch remains engaged.
    pub residency_latch: bool,
}

/// Response body for `GET /v1/agents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsResponse {
    /// Matching agent asset summaries.
    pub agents: Vec<AgentSummary>,
    /// Total matching agents.
    pub total: usize,
    /// Number of matching agents currently `"online"`.
    pub online_count: usize,
}

/// Per-group capacity and budget summary returned by `GET /v1/groups` and `GET /v1/metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSummary {
    /// Group/resource scope identifier.
    pub group_id: String,
    /// Number of known agents registered in this group.
    pub active_agents: usize,
    /// Number of currently online agents in this group.
    pub online_agents: usize,
    /// Number of retained events currently stored for this group.
    pub retained_events: usize,
    /// Configured maximum retained events per group.
    pub max_retained_events: usize,
    /// Approximate serialized bytes of retained events for this group.
    pub retained_bytes: usize,
    /// Configured maximum retained bytes per group.
    pub max_retained_bytes: usize,
    /// Used outbound HTTP bytes (completed + reserved) in the current budget window, if enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_budget_used_bytes: Option<u64>,
    /// In-flight reserved outbound HTTP bytes, if egress budgeting is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_budget_reserved_bytes: Option<u64>,
    /// Configured outbound HTTP byte budget limit, if enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_budget_max_bytes: Option<u64>,
}

/// Response body for `GET /v1/groups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupsResponse {
    /// Group summaries sorted by `group_id`.
    pub groups: Vec<GroupSummary>,
}

/// Request body for `POST /v1/agent/{agent_id}/quarantine`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineAgentRequest {
    /// Optional human-readable reason for quarantining the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response body for `POST /v1/agent/{agent_id}/quarantine` and `DELETE /v1/agent/{agent_id}/quarantine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineAgentResponse {
    /// Quarantined agent identifier.
    pub agent_id: String,
    /// Whether the agent is now manually quarantined.
    pub quarantined: bool,
    /// Effective risk score assigned to the agent.
    pub risk: u32,
    /// Recorded quarantine reason, if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response body for `POST /v1/agent/{agent_id}/risk/reset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetAgentRiskResponse {
    /// Agent identifier whose delegation risk score was reset.
    pub agent_id: String,
    /// Previous delegation risk score before reset.
    pub previous_risk: u32,
    /// Effective risk score after reset.
    pub risk: u32,
    /// Whether manual administrative quarantine remains active (untouched by risk reset).
    pub quarantined: bool,
}

fn default_true() -> bool {
    true
}

/// Request body for `POST /v1/keys` (primary Agent Key issuance endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateKeyRequest {
    /// Bound agent principal identifier (`Box::Agent`).
    pub agent_id: String,
    /// Bound workspace/group scope identifier (`Box::Resource`; defaults to `"default"` when empty).
    #[serde(default, alias = "group_id")]
    pub workspace_id: String,
    /// When `true`, workload requests using this key require a valid `Delegation Permit`.
    #[serde(default)]
    pub require_delegation: bool,
    /// Optional legacy compatibility flag (`ambient == Some(false)` sets `require_delegation = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambient: Option<bool>,
    /// Optional key lifetime in seconds from creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// Optional operator note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Optional role IDs narrowing this key's allowed role set.
    #[serde(default)]
    pub roles: Vec<String>,
}

impl CreateKeyRequest {
    /// Computes the effective `require_delegation` flag respecting optional legacy `ambient`.
    pub fn effective_require_delegation(&self) -> bool {
        self.require_delegation || matches!(self.ambient, Some(false))
    }
}

/// Response body for `POST /v1/keys` (plaintext `key` is returned once and never stored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateKeyResponse {
    /// Unique identifier (`key_<hex>`) for managing or revoking the Agent Key.
    pub key_id: String,
    /// Plaintext Agent Key Bearer secret, returned only once at creation time.
    pub key: String,
    /// Bound agent principal identifier.
    pub agent_id: String,
    /// Bound workspace identifier.
    pub workspace_id: String,
    /// Legacy alias mirroring `workspace_id`.
    pub group_id: String,
    /// Role IDs bound to this key, when explicitly narrowed.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Whether workload requests authenticated by this key require a `Delegation Permit`.
    pub require_delegation: bool,
    /// Creation timestamp in Unix nanoseconds.
    pub created_at_ns: i64,
    /// Expiration timestamp in Unix nanoseconds, if `ttl_secs` was set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ns: Option<i64>,
    /// Operator note, if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Non-secret metadata for a dynamically issued Agent Key returned by `GET /v1/keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfo {
    /// Unique key identifier (`key_<hex>`).
    pub key_id: String,
    /// Bound agent principal identifier.
    pub agent_id: String,
    /// Bound workspace identifier.
    pub workspace_id: String,
    /// Legacy alias mirroring `workspace_id`.
    pub group_id: String,
    /// Role IDs bound to this key, when explicitly narrowed.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Whether workload requests authenticated by this key require a `Delegation Permit`.
    pub require_delegation: bool,
    /// Creation timestamp in Unix nanoseconds.
    pub created_at_ns: i64,
    /// Expiration timestamp in Unix nanoseconds, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ns: Option<i64>,
    /// Whether the key has been explicitly revoked.
    pub revoked: bool,
    /// Lifecycle status (`"active"`, `"expired"`, or `"revoked"`).
    pub status: String,
    /// Operator note, if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Response body for `GET /v1/keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListKeysResponse {
    /// Dynamic Agent Keys ordered newest-first.
    pub keys: Vec<KeyInfo>,
}

/// Response body for `DELETE /v1/keys/{key_id}` and `POST /v1/keys/{key_id}/revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeKeyResponse {
    /// Revoked key identifier.
    pub key_id: String,
    /// Whether the key is revoked.
    pub revoked: bool,
}

/// Request body for legacy `POST /v1/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTokenRequest {
    /// Bound agent principal identifier (`Box::Agent`).
    pub agent_id: String,
    /// Bound workspace/group scope identifier (`Box::Resource`; defaults to `"default"` when empty).
    #[serde(default, alias = "workspace_id")]
    pub group_id: String,
    /// Whether the agent may act with ambient authority (`false` enforces Delegation Permits).
    #[serde(default = "default_true")]
    pub ambient: bool,
    /// Optional key-level delegation requirement (`true` overrides `ambient` to non-ambient).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_delegation: Option<bool>,
    /// Optional token lifetime in seconds from creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// Optional operator note (for example conversation or deployment label).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Optional role IDs pinning the token to a fixed least-privilege role set.
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Response body for `POST /v1/tokens` (plaintext `token` is returned once and never stored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTokenResponse {
    /// Unique identifier for managing or revoking the token.
    pub token_id: String,
    /// Plaintext Bearer token secret (returned only once at creation time).
    pub token: String,
    /// Bound agent principal identifier.
    pub agent_id: String,
    /// Bound group scope identifier.
    pub group_id: String,
    /// Whether ambient requests without a delegation token are allowed.
    pub ambient: bool,
    /// Creation timestamp in Unix nanoseconds.
    pub created_at_ns: i64,
    /// Expiration timestamp in Unix nanoseconds, if `ttl_secs` was set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ns: Option<i64>,
    /// Operator note, if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Role IDs bound to this token, when explicitly scoped.
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Non-secret metadata for a dynamically issued token returned by `GET /v1/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenInfo {
    /// Unique token identifier.
    pub token_id: String,
    /// Bound agent principal identifier.
    pub agent_id: String,
    /// Bound group scope identifier.
    pub group_id: String,
    /// Whether ambient requests without a delegation token are allowed.
    pub ambient: bool,
    /// Creation timestamp in Unix nanoseconds.
    pub created_at_ns: i64,
    /// Expiration timestamp in Unix nanoseconds, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ns: Option<i64>,
    /// Whether the token has been explicitly revoked.
    pub revoked: bool,
    /// Lifecycle status (`"active"`, `"expired"`, or `"revoked"`).
    pub status: String,
    /// Operator note, if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Role IDs bound to this token, when explicitly scoped.
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Response body for `GET /v1/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListTokensResponse {
    /// Dynamic tokens ordered newest-first.
    pub tokens: Vec<TokenInfo>,
}

/// Response body for `DELETE /v1/tokens/{token_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeTokenResponse {
    /// Revoked token identifier.
    pub token_id: String,
    /// Whether the token is revoked.
    pub revoked: bool,
}

// ---------------------------------------------------------------------------
// Policy history, rollback & dry-run validation DTOs
// ---------------------------------------------------------------------------

/// Summary metadata for a single archived security model generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyHistorySummary {
    /// Monotonic security model generation number.
    pub generation: u64,
    /// Cryptographic digest of the policy source.
    pub policy_hash: String,
    /// Unified cryptographic digest of the Security Model Bundle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Cryptographic digest of the Registry snapshot in this generation.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub registry_hash: String,
    /// Number of compiled rules in this generation.
    pub rule_count: usize,
    /// Whether all rules carry explicit stable IDs.
    pub stable_ids: bool,
    /// Activation timestamp in Unix nanoseconds.
    pub created_at_ns: i64,
    /// Optional operator identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Source generation restored when created via rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_from: Option<u64>,
}

/// Response body for `GET /v1/policies/history`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyHistoryResponse {
    /// Currently active policy generation.
    pub current_generation: u64,
    /// Archived policy versions ordered newest-first.
    pub items: Vec<PolicyHistorySummary>,
}

/// Response body for `GET /v1/policies/history/{generation}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyHistoryVersionResponse {
    /// Monotonic policy generation number.
    pub generation: u64,
    /// Cryptographic digest of `source`.
    pub policy_hash: String,
    /// Unified cryptographic digest of the Security Model Bundle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Cryptographic digest of the Registry snapshot in this generation.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub registry_hash: String,
    /// Number of compiled rules in this generation.
    pub rule_count: usize,
    /// Whether all rules carry explicit stable IDs.
    pub stable_ids: bool,
    /// Activation timestamp in Unix nanoseconds.
    pub created_at_ns: i64,
    /// Optional operator identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Source generation restored when created via rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_from: Option<u64>,
    /// Full Dogwood `.dw` policy source of this generation.
    pub source: String,
}

/// Request body for `POST /v1/policies/rollback` and `POST /v1/registry/rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPolicyRequest {
    /// Historical generation number whose `(Registry, Policies)` bundle should be restored.
    pub target_generation: u64,
    /// Optional CAS precondition requiring the active generation to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Optional operator identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional rollback comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Response body for `POST /v1/policies/rollback` and `POST /v1/registry/rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPolicyResponse {
    /// Newly activated monotonic generation number.
    pub generation: u64,
    /// Historical generation whose bundle was restored.
    pub restored_from: u64,
    /// Cryptographic digest of the restored policy source.
    pub policy_hash: String,
    /// Cryptographic digest of the restored Registry.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub registry_hash: String,
    /// Unified cryptographic digest of the restored Security Model Bundle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Number of compiled rules in the restored policy set.
    pub rule_count: usize,
    /// Whether all rules carry explicit stable IDs.
    pub stable_ids: bool,
    /// Number of retained historical events replayed into the new authorizer.
    pub replayed_events: usize,
    /// Non-fatal warnings emitted during compilation or replay.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Request body for `POST /v1/policies/validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatePolicyRequest {
    /// Candidate Dogwood policy source to dry-run validate.
    pub source: String,
    /// When `true`, replays retained events on off-lock shadow authorizers to compute decision diffs.
    #[serde(default)]
    pub replay_diff: bool,
    /// Optional workspace/group scope filter for shadow replay diff.
    #[serde(
        default,
        alias = "workspace_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub group_id: Option<String>,
    /// Maximum number of diff samples to return (default 50, max 500).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_samples: Option<usize>,
}

/// Single request whose authorization decision changes under a candidate policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyReplayDiffSample {
    /// Retained log offset of the replayed request event.
    pub offset: u64,
    /// Event timestamp in Unix nanoseconds.
    pub ts_ns: i64,
    /// Group scope identifier.
    pub group_id: String,
    /// Agent principal identifier.
    pub agent_id: String,
    /// Dogwood action name.
    pub action: String,
    /// Request correlation identifier.
    pub request_id: String,
    /// Request input fields.
    pub input: JsonValue,
    /// Decision under the currently active policy.
    pub old_decision: DecisionKind,
    /// Decision under the candidate policy.
    pub new_decision: DecisionKind,
    /// Determining policy IDs under the active policy.
    #[serde(default)]
    pub old_policies: Vec<String>,
    /// Determining policy IDs under the candidate policy.
    #[serde(default)]
    pub new_policies: Vec<String>,
}

/// Shadow replay comparison statistics between active and candidate policies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyReplayDiff {
    /// Total retained `request` events replayed and compared.
    pub evaluated_requests: usize,
    /// Requests that changed from `allow` to `deny`.
    pub newly_denied: usize,
    /// Requests that changed from `deny` to `allow`.
    pub newly_allowed: usize,
    /// Bounded sample of requests with differing decisions.
    #[serde(default)]
    pub samples: Vec<PolicyReplayDiffSample>,
}

/// Response body for `POST /v1/policies/validate` and `POST /v1/policies/documents/validate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidatePolicyResponse {
    /// Whether the candidate policy passed all validation stages.
    pub valid: bool,
    /// Validation or compilation error messages when `valid == false`.
    #[serde(default)]
    pub errors: Vec<String>,
    /// Non-fatal warnings emitted during dry-run validation or replay.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Number of compiled rules when `valid == true`.
    pub rule_count: usize,
    /// Whether all rules carry explicit stable IDs.
    pub stable_ids: bool,
    /// Compiled rule summaries when `valid == true`.
    #[serde(default)]
    pub rules: Vec<PolicyRuleInfo>,
    /// Server-assembled candidate source text when available.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assembled_source: String,
    /// 1-indexed line spans for each enabled document inside `assembled_source`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub document_spans: Vec<DocumentSpan>,
    /// Candidate Security Model Bundle hash when `valid == true`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Optional shadow replay comparison when `replay_diff == true` and `valid == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_diff: Option<PolicyReplayDiff>,
}

// ---------------------------------------------------------------------------
// Metrics & Schema export DTOs
// ---------------------------------------------------------------------------

/// Response body for `GET /v1/metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsResponse {
    /// Total `DurableLog::commit` transactions executed for event appends.
    pub commit_txns: u64,
    /// Total event records appended across all commit transactions.
    pub committed_events: u64,
    /// Largest number of event appends coalesced into a single commit transaction.
    pub max_batch_size: u64,
    /// Cumulative number of retained events replayed across `put_policies` calls.
    pub replayed_events_total: u64,
    /// Total successful standalone metadata transactions.
    pub meta_commit_txns: u64,
    /// Latest total persisted IFC taint metadata size in bytes.
    pub taint_state_bytes: u64,
    /// Cumulative serialized IFC taint metadata bytes written.
    pub taint_meta_written_bytes: u64,
    /// Latest persisted delegation metadata size in bytes.
    pub deleg_state_bytes: u64,
    /// Cumulative count of `TaintManager` state/bucket clones.
    pub taint_clone_count: u64,
    /// Number of active groups.
    pub active_groups: usize,
    /// Number of known registered agents.
    pub registered_agents: usize,
    /// Number of currently online agents.
    pub online_agents: usize,
    /// Total retained decision audit records.
    pub audit_records_total: usize,
    /// Cumulative count of decision audit expiration pruning errors.
    #[serde(default)]
    pub audit_prune_errors: u64,
    /// Active policy generation.
    pub policy_generation: u64,
    /// Per-group capacity and budget watermarks.
    #[serde(default)]
    pub groups: Vec<GroupSummary>,
    /// Cumulative decisions served via the read-only security fast path.
    #[serde(default)]
    pub security_fastpath_decisions: u64,
    /// Cumulative decisions served via the mutating security write path.
    #[serde(default)]
    pub security_mutating_decisions: u64,
    /// Total decision audit database commit transactions executed.
    #[serde(default)]
    pub audit_commit_txns: u64,
    /// Total decision audit records committed across all transactions.
    #[serde(default)]
    pub audit_committed_records: u64,
}

/// Response body for `GET /v1/schema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaResponse {
    /// Active augmented Cedar action schema (`.cedarschema`).
    pub action_schema: String,
    /// Active pinned Dogwood event schema (`.dwschema`).
    pub event_schema: String,
}

// ---------------------------------------------------------------------------
// Three-layer policy documents, roles, and dynamic resource group DTOs
// ---------------------------------------------------------------------------

/// Governance layer assigned to a named Dogwood policy document.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum PolicyLayer {
    /// Mandatory global guardrails compiled first.
    #[default]
    Global,
    /// Reusable role-scoped policy templates.
    Role,
    /// Workspace or group-scoped policy overrides.
    Workspace,
    /// Dynamic resource-tag protection rules.
    Resource,
}

impl PolicyLayer {
    /// Returns the lowercase wire representation of this layer.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Role => "role",
            Self::Workspace => "workspace",
            Self::Resource => "resource",
        }
    }
}

impl fmt::Display for PolicyLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Declarative governance metadata linking a policy document to roles, workspaces, or resource tags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBindings {
    /// Role identifiers associated with this policy document.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Workspace/group identifiers associated with this policy document.
    #[serde(default)]
    pub workspaces: Vec<String>,
    /// Resource tag identifiers associated with this policy document.
    #[serde(default)]
    pub resource_tags: Vec<String>,
}

impl PolicyBindings {
    /// Returns `true` when no roles, workspaces, or resource tags are bound.
    pub fn is_empty(&self) -> bool {
        self.roles.is_empty() && self.workspaces.is_empty() && self.resource_tags.is_empty()
    }
}

/// Summary metadata for a single named Dogwood policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDocumentSummary {
    /// Unique document identifier.
    pub id: String,
    /// Governance layer determining compilation order.
    pub layer: PolicyLayer,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: String,
    /// Whether this document is currently included in the active compiled bundle.
    pub enabled: bool,
    /// Deterministic ordering priority within the same layer (ascending).
    pub priority: i32,
    /// Number of compiled rules defined in this document.
    pub rule_count: usize,
    /// SHA-256 hex digest of this document's `.dw` source.
    pub policy_hash: String,
    /// Monotonic per-document revision counter.
    pub version: u64,
    /// Last modification timestamp in Unix nanoseconds.
    pub updated_at_ns: i64,
    /// Optional operator identifier who last modified this document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment recorded on the last modification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Declarative role, workspace, and resource-tag bindings.
    #[serde(default)]
    pub bindings: PolicyBindings,
}

/// Full details and source text for a single named Dogwood policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDocumentDetail {
    /// Unique document identifier.
    pub id: String,
    /// Governance layer determining compilation order.
    pub layer: PolicyLayer,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: String,
    /// Whether this document is currently included in the active compiled bundle.
    pub enabled: bool,
    /// Deterministic ordering priority within the same layer (ascending).
    pub priority: i32,
    /// Number of compiled rules defined in this document.
    pub rule_count: usize,
    /// SHA-256 hex digest of this document's `.dw` source.
    pub policy_hash: String,
    /// Monotonic per-document revision counter.
    pub version: u64,
    /// Last modification timestamp in Unix nanoseconds.
    pub updated_at_ns: i64,
    /// Optional operator identifier who last modified this document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment recorded on the last modification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Declarative role, workspace, and resource-tag bindings.
    #[serde(default)]
    pub bindings: PolicyBindings,
    /// Raw Dogwood `.dw` policy source text for this document.
    pub source: String,
    /// Compiled rule summaries belonging to this document.
    #[serde(default)]
    pub rules: Vec<PolicyRuleInfo>,
}

/// Response body for `GET /v1/policies/documents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListPolicyDocumentsResponse {
    /// Currently active global security model generation.
    pub generation: u64,
    /// Cryptographic digest of the active assembled policy bundle.
    pub policy_hash: String,
    /// Unified cryptographic digest of the active Security Model Bundle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Server-assembled source across all enabled policy documents.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assembled_source: String,
    /// 1-indexed line spans for each enabled policy document within `assembled_source`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub document_spans: Vec<DocumentSpan>,
    /// Policy document summaries ordered deterministically by `(layer, priority, id)`.
    pub documents: Vec<PolicyDocumentSummary>,
}

/// Request body for `PUT /v1/policies/documents/{doc_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertPolicyDocumentRequest {
    /// Governance layer for the document.
    pub layer: PolicyLayer,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether the document is enabled in the compiled bundle (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Ordering priority within the layer (defaults to `0`).
    #[serde(default)]
    pub priority: i32,
    /// Dogwood `.dw` source text for this document.
    pub source: String,
    /// Declarative role, workspace, and resource-tag bindings.
    #[serde(default)]
    pub bindings: PolicyBindings,
    /// Optional CAS precondition requiring the active policy generation to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Optional operator identifier recorded in policy version history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment recorded in policy version history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Response body for `PUT /v1/policies/documents/{doc_id}` and `PATCH /v1/policies/documents/{doc_id}/enabled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutPolicyDocumentResponse {
    /// Updated policy document detail.
    pub document: PolicyDocumentDetail,
    /// Newly activated global security model generation number.
    pub generation: u64,
    /// Cryptographic digest of the active assembled policy bundle.
    pub policy_hash: String,
    /// Unified cryptographic digest of the active Security Model Bundle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Total compiled rule count across all enabled documents.
    pub total_rule_count: usize,
    /// Whether all rules across the assembled bundle carry explicit stable IDs.
    pub stable_ids: bool,
    /// Number of retained historical events replayed into the updated authorizer.
    pub replayed_events: usize,
    /// Non-fatal warnings emitted during compilation or replay.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Request body for `PATCH /v1/policies/documents/{doc_id}/enabled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TogglePolicyDocumentRequest {
    /// Target enabled state for the document.
    pub enabled: bool,
    /// Optional CAS precondition requiring the active policy generation to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Optional operator identifier recorded in policy version history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment recorded in policy version history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Request body for `POST /v1/policies/documents/validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatePolicyDocumentRequest {
    /// Identifier of the candidate policy document to upsert or remove during dry-run validation.
    pub document_id: String,
    /// Candidate governance layer (defaults to `"global"`).
    #[serde(default)]
    pub layer: PolicyLayer,
    /// Candidate enabled flag (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Candidate ordering priority within the layer (defaults to `0`).
    #[serde(default)]
    pub priority: i32,
    /// Candidate Dogwood `.dw` source text.
    #[serde(default)]
    pub source: String,
    /// Optional candidate governance bindings metadata checked for drift against `source`.
    #[serde(default)]
    pub bindings: PolicyBindings,
    /// When `true`, validates removing `document_id` from the active bundle instead of upserting it.
    #[serde(default)]
    pub delete: bool,
    /// When `true`, replays retained events on off-lock shadow authorizers to compute decision diffs.
    #[serde(default)]
    pub replay_diff: bool,
    /// Optional workspace/group scope filter for shadow replay diff.
    #[serde(
        default,
        alias = "workspace_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub group_id: Option<String>,
    /// Maximum number of diff samples to return (default 50, max 500).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_samples: Option<usize>,
}

/// Response body for `DELETE /v1/policies/documents/{doc_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletePolicyDocumentResponse {
    /// Identifier of the removed policy document.
    pub deleted_id: String,
    /// Newly activated global security model generation number.
    pub generation: u64,
    /// Cryptographic digest of the active assembled policy bundle.
    pub policy_hash: String,
    /// Unified cryptographic digest of the active Security Model Bundle.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Total compiled rule count across remaining enabled documents.
    pub total_rule_count: usize,
    /// Whether all rules across the assembled bundle carry explicit stable IDs.
    pub stable_ids: bool,
    /// Number of retained historical events replayed into the updated authorizer.
    pub replayed_events: usize,
    /// Non-fatal warnings emitted during compilation or replay.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Summary of a server-managed `Box::Role` definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleSummary {
    /// Unique role identifier (`Box::Role::<role_id>`).
    pub role_id: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: String,
    /// Direct parent roles inherited by this role.
    #[serde(default)]
    pub parent_roles: Vec<String>,
    /// Distinct agent identifiers currently assigned this role.
    #[serde(default)]
    pub assigned_agents: Vec<String>,
    /// Creation timestamp in Unix nanoseconds.
    pub created_at_ns: i64,
    /// Last modification timestamp in Unix nanoseconds.
    pub updated_at_ns: i64,
}

/// Binding assigning one or more roles to an agent globally or within a single workspace/group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRoleBinding {
    /// Agent principal identifier (`Box::Agent`).
    pub agent_id: String,
    /// Optional workspace/group scope (`null` applies globally across all workspaces).
    #[serde(default)]
    pub group_id: Option<String>,
    /// Direct role identifiers assigned under this binding.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Last modification timestamp in Unix nanoseconds.
    pub updated_at_ns: i64,
}

/// Response body for `GET /v1/roles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRolesResponse {
    /// Defined roles sorted by `role_id`.
    pub roles: Vec<RoleSummary>,
    /// Active global and workspace-scoped agent role bindings.
    pub bindings: Vec<AgentRoleBinding>,
}

/// Request body for `PUT /v1/roles/{role_id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertRoleRequest {
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Direct parent roles inherited by this role (must exist and remain acyclic).
    #[serde(default)]
    pub parent_roles: Vec<String>,
}

/// Response body for `DELETE /v1/roles/{role_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRoleResponse {
    /// Identifier of the deleted role.
    pub role_id: String,
    /// Whether the role was deleted.
    pub deleted: bool,
    /// Number of agent role bindings from which this role was detached.
    pub detached_bindings: usize,
}

/// Response body for `GET /v1/agents/{agent_id}/roles` and `PUT /v1/agents/{agent_id}/roles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRolesResponse {
    /// Agent principal identifier.
    pub agent_id: String,
    /// Global roles assigned across all workspaces.
    #[serde(default)]
    pub global_roles: Vec<String>,
    /// Additional roles assigned per workspace/group identifier.
    #[serde(default)]
    pub workspace_roles: BTreeMap<String, Vec<String>>,
}

/// Request body for `PUT /v1/agents/{agent_id}/roles`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAgentRolesRequest {
    /// Direct role identifiers to assign (empty clears the binding for `(agent_id, workspace_id)`).
    #[serde(default)]
    pub roles: Vec<String>,
    /// Optional workspace/group scope (`null` targets global roles).
    #[serde(default, alias = "workspace_id")]
    pub group_id: Option<String>,
}

/// Matcher kind classifying how a [`ResourceMatcher`] inspects a Dogwood request event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceMatcherKind {
    /// Glob pattern against normalized filesystem paths (`fs:*`).
    FsPath,
    /// Glob pattern against normalized lowercase target hosts (`http:request`, `net:connect`, `websocket:connect`).
    HttpHost,
    /// Glob pattern against host, optional URL path glob, and optional HTTP method (`http:request`).
    HttpUrl,
    /// Glob pattern against MCP server name and optional MCP tool glob (`mcp:call`).
    McpServer,
}

/// Predicate matching a Dogwood request event to a [`ResourceGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceMatcher {
    /// Resource matcher kind.
    pub kind: ResourceMatcherKind,
    /// Primary glob pattern (filesystem path, lowercase host, or MCP server name).
    pub pattern: String,
    /// Optional MCP tool glob pattern (used when `kind == ResourceMatcherKind::McpServer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_pattern: Option<String>,
    /// Optional case-insensitive HTTP method filter (used when `kind == ResourceMatcherKind::HttpUrl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Optional URL path glob pattern (used when `kind == ResourceMatcherKind::HttpUrl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_path_pattern: Option<String>,
}

/// Dynamic resource group attaching `res_tags` and optional IFC taint tags to matching requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceGroup {
    /// Unique resource group identifier.
    pub id: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: String,
    /// Whether this resource group is actively evaluated on requests.
    pub enabled: bool,
    /// Resource tags injected into `context.dbox.res_tags`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional dynamic confidentiality taint tags bridged into IFC source classification.
    #[serde(default)]
    pub conf_tags: Vec<String>,
    /// Optional dynamic integrity defect tags bridged into IFC source classification.
    #[serde(default)]
    pub integ_tags: Vec<String>,
    /// Matchers selecting events belonging to this resource group.
    #[serde(default)]
    pub matchers: Vec<ResourceMatcher>,
    /// Last modification timestamp in Unix nanoseconds.
    pub updated_at_ns: i64,
}

/// Response body for `GET /v1/resources/groups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListResourceGroupsResponse {
    /// Defined resource groups sorted by `id`.
    pub groups: Vec<ResourceGroup>,
}

/// Request body for `PUT /v1/resources/groups/{group_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertResourceGroupRequest {
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether this resource group is actively evaluated (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Resource tags injected into `context.dbox.res_tags`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional dynamic confidentiality taint tags bridged into IFC source classification.
    #[serde(default)]
    pub conf_tags: Vec<String>,
    /// Optional dynamic integrity defect tags bridged into IFC source classification.
    #[serde(default)]
    pub integ_tags: Vec<String>,
    /// Matchers selecting events belonging to this resource group.
    #[serde(default)]
    pub matchers: Vec<ResourceMatcher>,
}

/// Response body for `DELETE /v1/resources/groups/{group_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteResourceGroupResponse {
    /// Identifier of the deleted resource group.
    pub group_id: String,
    /// Whether the resource group was deleted.
    pub deleted: bool,
}

// ---------------------------------------------------------------------------
// Unified Registry, Verification Bundle & Operation / File Completion DTOs
// ---------------------------------------------------------------------------

/// Response body for `GET /v1/registry`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetRegistryResponse {
    /// Active Security Model Bundle generation.
    pub generation: u64,
    /// Unified cryptographic digest of the active Security Model Bundle.
    pub model_hash: String,
    /// Cryptographic digest of the active Registry.
    pub registry_hash: String,
    /// Canonical two-block Registry configuration.
    pub registry: RegistryConfig,
    /// Pretty-printed `registry.toml` representation.
    pub toml: String,
    /// Transitive effective roles map (`role_id -> sorted effective role IDs`).
    #[serde(default)]
    pub effective_roles: BTreeMap<String, Vec<String>>,
    /// Compiled resource summaries.
    #[serde(default)]
    pub effective_resources: Vec<EffectiveResourceSummary>,
}

/// Request body for `PUT /v1/registry` (accepts either structured `registry` JSON or raw `toml`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PutRegistryRequest {
    /// Structured two-block Registry payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryConfig>,
    /// Raw `registry.toml` source text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toml: Option<String>,
    /// Optional CAS precondition requiring the active generation to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Optional operator identifier recorded in bundle history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment recorded in bundle history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Response body for `PUT /v1/registry` and single-item Registry mutations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PutRegistryResponse {
    /// Newly activated Security Model Bundle generation.
    pub generation: u64,
    /// Unified cryptographic digest of the activated Security Model Bundle.
    pub model_hash: String,
    /// Cryptographic digest of the activated Registry.
    pub registry_hash: String,
    /// Cryptographic digest of the active policy bundle.
    pub policy_hash: String,
    /// Updated canonical two-block Registry configuration.
    pub registry: RegistryConfig,
    /// Non-fatal warnings emitted during validation.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Request body for `PUT /v1/registry/agents/{agent_id}` (or `POST /v1/registry/agents`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertRegistryAgentRequest {
    /// Agent entry fields (`id` defaults to path parameter when omitted).
    #[serde(flatten)]
    pub agent: AgentRegistryEntry,
    /// Optional CAS precondition requiring the active generation to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Optional operator identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Request body for `PUT /v1/registry/resources/{resource_id}` (or `POST /v1/registry/resources`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpsertRegistryResourceRequest {
    /// Resource entry fields (`id` defaults to path parameter when omitted).
    #[serde(flatten)]
    pub resource: ResourceRegistryEntry,
    /// Optional CAS precondition requiring the active generation to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Optional operator identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Request body for `PUT /v1/registry/roles/{role_id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertRegistryRoleRequest {
    /// Direct parent roles inherited by this role.
    #[serde(default)]
    pub parent_roles: Vec<String>,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional CAS precondition requiring the active generation to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Optional operator identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Response body for `PUT /v1/registry/roles/{role_id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PutRegistryRoleResponse {
    /// Updated role summary.
    pub role: RoleSummary,
    /// Newly activated Security Model Bundle and Registry metadata.
    #[serde(flatten)]
    pub bundle: PutRegistryResponse,
}

/// Query parameters for `DELETE /v1/registry/{agents,resources,roles}/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryDeleteQuery {
    /// Optional CAS precondition requiring the active model generation to match (`409 Conflict`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Optional operator identifier recorded in version history (also accepts legacy `author`).
    #[serde(default, alias = "author", skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// Optional change note recorded in version history (also accepts legacy `comment`).
    #[serde(default, alias = "comment", skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Response body for deleting an agent, resource, or role from `/v1/registry/*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRegistryItemResponse {
    /// Deleted identifier.
    pub id: String,
    /// Whether the item was deleted.
    pub deleted: bool,
    /// Newly activated Security Model Bundle generation.
    pub generation: u64,
    /// Unified cryptographic digest of the activated Security Model Bundle.
    pub model_hash: String,
    /// Cryptographic digest of the updated Registry.
    pub registry_hash: String,
}

/// Response body for `GET /v1/verification/bundle` (Admin Key).
///
/// Captures the immutable Security Model Bundle consumed by static analyzers and control planes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationBundleResponse {
    /// Active Security Model Bundle generation.
    pub generation: u64,
    /// Schema contract version (for example `"2.1.0"`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub schema_version: String,
    /// Unified cryptographic digest over `(registry_hash, policy_hash, schema_hash, runtime_controls_hash)`.
    pub model_hash: String,
    /// Cryptographic digest of the active Registry.
    pub registry_hash: String,
    /// Cryptographic digest of the assembled active policy set.
    pub policy_hash: String,
    /// Cryptographic digest of the active Cedar action and Dogwood event schemas.
    pub schema_hash: String,
    /// Server-assembled Dogwood `.dw` source across all enabled policy documents.
    pub assembled_source: String,
    /// Full details of all policy documents in deterministic order.
    pub documents: Vec<PolicyDocumentDetail>,
    /// 1-indexed line spans for each enabled document inside `assembled_source`.
    pub document_spans: Vec<DocumentSpan>,
    /// Active augmented Cedar action schema (`.cedarschema`).
    pub schema_cedar: String,
    /// Active pinned Dogwood event schema (`.dwschema`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_schema: String,
    /// Active two-block Registry configuration.
    pub registry: RegistryConfig,
    /// Transitive effective roles map (`role_id -> sorted effective roles`).
    pub effective_roles: BTreeMap<String, Vec<String>>,
    /// Compiled resource summaries.
    pub effective_resources: Vec<EffectiveResourceSummary>,
    /// Active operational runtime controls.
    pub runtime_controls: RuntimeControlsConfig,
}

/// Six-state lifecycle for a governed operation tracked across decide, record, and release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OperationLifecycleState {
    /// Initial pre-execution authorization request observed.
    Requested,
    /// Request was authorized (`Allow`).
    Authorized,
    /// Node reported successful completion.
    Completed,
    /// Request was denied or node reported execution error.
    Failed,
    /// Node reported an indeterminate execution outcome.
    Indeterminate,
    /// Operation completed and settled (for example approved/declassified or reclaimed).
    Settled,
}

/// Review lifecycle status for a persisted [`FileCompletionRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileReviewStatus {
    /// Write/move is incomplete (`descriptor_issued`, `indeterminate`, `error`, or missing digest).
    Pending,
    /// Stable file completion recorded with `file_meta` + `file_content_sha256` and non-empty
    /// confidentiality or integrity taint; ready for review.
    Ready,
    /// Stable file completion recorded with empty effective confidentiality and integrity labels;
    /// no review or redaction is required.
    Clean,
    /// A reviewer or redactor daemon has claimed the snapshot for scanning.
    Scanning,
    /// Object version was declassified/endorsed via `POST /v1/taint/declassify` or `endorse`.
    Approved,
    /// Automated reviewer rejected the snapshot (manual review or remediation required).
    Rejected,
    /// A newer write/move produced a newer object version for the same `object_ref`.
    Superseded,
    /// Reviewer encountered an internal/fail-closed error while scanning this snapshot.
    Error,
}

impl FileReviewStatus {
    /// Returns the canonical PascalCase wire string for this review status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Ready => "Ready",
            Self::Clean => "Clean",
            Self::Scanning => "Scanning",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Superseded => "Superseded",
            Self::Error => "Error",
        }
    }

    /// Returns `true` when this review status is terminal and will not return to `Ready`.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Clean | Self::Approved | Self::Rejected | Self::Superseded | Self::Error
        )
    }
}

impl fmt::Display for FileReviewStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for FileReviewStatus {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" => Ok(Self::Pending),
            "ready" => Ok(Self::Ready),
            "clean" => Ok(Self::Clean),
            "scanning" => Ok(Self::Scanning),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "superseded" => Ok(Self::Superseded),
            "error" => Ok(Self::Error),
            other => Err(format!(
                "unknown file review status `{other}`; expected Pending, Ready, Clean, Scanning, Approved, Rejected, Superseded, or Error"
            )),
        }
    }
}

/// Durable file completion record persisted atomically inside `POST /v1/record`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCompletionRecord {
    /// Monotonically increasing durable cursor identifier.
    pub completion_id: u64,
    /// Monotonically increasing sequence bumped on creation and every status transition.
    #[serde(default)]
    pub updated_seq: u64,
    /// Correlated request identifier linking decide, record, and release.
    pub request_id: String,
    /// Workspace scope identifier.
    pub workspace_id: String,
    /// Agent principal ID that produced the file write/move.
    pub producer_id: String,
    /// Typed canonical object reference (for example `"inode:1:42:0"` or `"path:/workspace/outbox/a.txt"`).
    pub object_ref: String,
    /// Object label version at the time of completion.
    pub object_version: u64,
    /// Normalized filesystem path written or moved to.
    pub path: String,
    /// Lowercase hex SHA-256 digest of the completed file contents (empty when `Pending` without digest).
    pub content_sha256: String,
    /// Effective confidentiality tags on this object version.
    #[serde(default)]
    pub effective_conf: Vec<String>,
    /// Effective integrity defect tags on this object version.
    #[serde(default)]
    pub effective_integ: Vec<String>,
    /// Normalized 2-segment confidentiality classes for `effective_conf`.
    #[serde(default)]
    pub effective_conf_classes: Vec<String>,
    /// Normalized 2-segment integrity defect classes for `effective_integ`.
    #[serde(default)]
    pub effective_integ_classes: Vec<String>,
    /// Current review lifecycle state.
    pub review_status: FileReviewStatus,
    /// Optional structured reason set by reviewer/redactor on `Rejected` or `Error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_reason: Option<String>,
    /// Principal identifier of the reviewer that scanned/approved/rejected this snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer_id: Option<String>,
    /// Active Security Model Bundle hash at completion time.
    pub model_hash: String,
    /// Creation timestamp in Unix nanoseconds.
    pub created_at_ns: u64,
    /// Last modification timestamp in Unix nanoseconds.
    pub updated_at_ns: u64,
}

impl FileCompletionRecord {
    /// Computes the union of declared `effective_conf_classes` and normalized 2-segment
    /// projections of `effective_conf`.
    pub fn resolved_conf_classes(&self) -> BTreeSet<String> {
        let mut classes = BTreeSet::new();
        for class in &self.effective_conf_classes {
            let trimmed = class.trim();
            if !trimmed.is_empty() {
                classes.insert(trimmed.to_string());
            }
        }
        for label in &self.effective_conf {
            if let Some(projected) = project_label_class(label) {
                classes.insert(projected);
            }
        }
        classes
    }

    /// Returns `true` when this record carries any integrity defect label or class.
    pub fn has_integrity_defects(&self) -> bool {
        self.effective_integ_classes
            .iter()
            .any(|s| !s.trim().is_empty())
            || self.effective_integ.iter().any(|s| !s.trim().is_empty())
    }
}

/// Payload emitted on SSE `event: lagged` notifications when a stream consumer falls behind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaggedEvent {
    /// Number of broadcast events dropped on the live SSE channel (`0` on backfill truncation).
    pub skipped: u64,
    /// Whether the consumer must resync via REST backfill before resuming live streaming.
    #[serde(default)]
    pub resync_required: bool,
    /// Latest completion ID available via REST backfill.
    #[serde(default)]
    pub latest_completion_id: u64,
    /// Last `updated_seq` cursor delivered prior to the lag signal.
    #[serde(default)]
    pub last_updated_seq: u64,
}

/// Query parameters for `GET /v1/operations/completions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionsQuery {
    /// Optional workspace scope filter (enforced against `Agent Key` workspace).
    #[serde(default, alias = "group_id", skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Return only completion records with `completion_id > since_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_id: Option<u64>,
    /// Return only completion records with `updated_seq > since_seq` (captures status transitions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_seq: Option<u64>,
    /// Optional review status filter (for example `"Ready"` or `"Pending"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<FileReviewStatus>,
    /// Maximum number of completion records to return (default 100, max 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Response body for `GET /v1/operations/completions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionsResponse {
    /// Matching file completion records.
    pub completions: Vec<FileCompletionRecord>,
    /// Latest persisted `completion_id` known to the server (`0` if none exist).
    pub latest_completion_id: u64,
    /// Total count of `Ready` completion records across the full store (scoped by
    /// `workspace_id` when filtered or enforced), independent of page limits and cursors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_count: Option<u64>,
}

/// Query parameters for `GET /v1/operations/completions/stream` (SSE).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionsStreamQuery {
    /// Optional workspace scope filter (enforced against `Agent Key` workspace).
    #[serde(default, alias = "group_id", skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Resume cursor; replays persisted records with `completion_id > since_id` before streaming live events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_id: Option<u64>,
    /// Resume cursor on monotonic `updated_seq`; replays persisted records with `updated_seq > since_seq`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_seq: Option<u64>,
}

/// Request body for `PATCH /v1/operations/completions/{completion_id}/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchCompletionStatusRequest {
    /// Target status (`"Clean"`, `"Scanning"`, `"Rejected"`, or `"Error"`).
    pub status: FileReviewStatus,
    /// Optional human-readable reason (recorded on `"Rejected"` or `"Error"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional optimistic concurrency precondition on `object_version` (`409 Conflict` on mismatch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_version: Option<u64>,
    /// Optional optimistic concurrency precondition on `content_sha256` (`409 Conflict` on mismatch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
}

/// Canonical alias for [`PatchCompletionStatusRequest`].
pub type UpdateCompletionStatusRequest = PatchCompletionStatusRequest;

/// Release transition audit item included in [`OperationTraceResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAuditItem {
    /// Transition action (`"taint:declassify"` or `"taint:endorse"`).
    pub action: String,
    /// Object identifier / reference.
    pub object_id: String,
    /// Content SHA-256 digest bound to the transition.
    pub content_sha256: String,
    /// Label before transition.
    pub from: TaintLabel,
    /// Label after transition.
    pub to: TaintLabel,
    /// Approving principal identifier.
    pub approver: String,
    /// Requesting principal identifier.
    pub requester: String,
    /// Human-readable audit reason.
    pub reason: String,
    /// Security Model Bundle hash at commit time.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_hash: String,
    /// Commit timestamp in Unix nanoseconds.
    pub ts_ns: i64,
}

/// Unified operation trace returned by `GET /v1/operations/{request_id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OperationTraceResponse {
    /// Request correlation identifier.
    pub request_id: String,
    /// Current lifecycle state of this operation.
    pub state: OperationLifecycleState,
    /// Workspace scope identifier, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Principal identifier, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Dogwood action name, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Security Model Bundle hash observed for this operation, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_hash: Option<String>,
    /// Persisted decision audit record for this `request_id`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<DecisionAuditRecord>,
    /// Retained event log records (request/response/error) linked to this `request_id`.
    #[serde(default)]
    pub events: Vec<EventRecordItem>,
    /// Persisted file completion records linked to this `request_id`.
    #[serde(default)]
    pub completions: Vec<FileCompletionRecord>,
    /// Release transition audits matching objects produced by this `request_id`.
    #[serde(default)]
    pub release_audits: Vec<ReleaseAuditItem>,
}

/// Persisted or bootstrap MCP Cedar schema fragment for one external MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpSchemaEntry {
    /// Logical MCP server name (for example `"orders-mcp"`).
    pub server: String,
    /// Canonical Cedar namespace declared by `schema_cedar` (for example `"orders_mcp"`).
    pub namespace: String,
    /// Raw Cedar schema fragment declaring the server's per-tool actions.
    pub schema_cedar: String,
}

/// Request body for `PUT /v1/schema/mcp/{server}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutMcpSchemaRequest {
    /// Cedar schema fragment declaring the server's namespace and per-tool actions.
    pub schema_cedar: String,
    /// Optional explicit Cedar namespace override (defaults to the namespace declared in `schema_cedar`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Optional CAS precondition requiring the active policy generation to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
}

/// Response body for `PUT /v1/schema/mcp/{server}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutMcpSchemaResponse {
    /// Registered MCP server name.
    pub server: String,
    /// Canonical Cedar namespace composed into the active schema.
    pub namespace: String,
    /// Newly activated security model generation number.
    pub generation: u64,
    /// Updated SHA-256 hash of the composed `(action_schema, event_schema)`.
    pub schema_hash: String,
    /// Updated unified Security Model Bundle hash.
    pub model_hash: String,
    /// Number of retained historical events replayed into the rebuilt authorizers.
    pub replayed_events: usize,
}

/// Response body for `DELETE /v1/schema/mcp/{server}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteMcpSchemaResponse {
    /// Removed MCP server name.
    pub server: String,
    /// Whether the server schema entry was removed.
    pub deleted: bool,
    /// Newly activated security model generation number.
    pub generation: u64,
    /// Updated SHA-256 hash of the composed `(action_schema, event_schema)`.
    pub schema_hash: String,
    /// Updated unified Security Model Bundle hash.
    pub model_hash: String,
    /// Number of retained historical events replayed into the rebuilt authorizers.
    pub replayed_events: usize,
}

/// Response body for `GET /v1/schema/mcp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMcpSchemasResponse {
    /// Active registered MCP server schema fragments, ordered by `server`.
    #[serde(default)]
    pub schemas: Vec<McpSchemaEntry>,
    /// Current SHA-256 hash of the composed `(action_schema, event_schema)`.
    pub schema_hash: String,
    /// Current unified Security Model Bundle hash.
    pub model_hash: String,
    /// Current security model generation number.
    pub generation: u64,
}

/// One row-level `(target, optional channel)` binding evaluated against structured event
/// input fields inside a [`ScopedSetRule`].
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ScopedPair {
    /// Allowed target identifier for this row.
    pub target: String,
    /// Optional allowed channel identifier paired with `target` on this row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Optional event `input` field name inspected for `target` (defaults to `"target"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_field: Option<String>,
    /// Optional event `input` field name inspected for `channel` (defaults to `"channel"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_field: Option<String>,
}

/// One group-scoped allowlist rule mapping `(scope_key, optional role)` to allowed targets,
/// channels, and optional row-level `(target, channel)` pairs projected into `context.dbox`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedSetRule {
    /// Action or MCP resource scope pattern (for example `"mcp:notify-mcp/send_alert"` or `"*"`).
    pub scope_key: String,
    /// Optional role restricting which principals receive this rule (`None` matches any principal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Allowed target identifiers projected into `context.dbox.scoped_targets`.
    #[serde(default)]
    pub targets: Vec<String>,
    /// Allowed channel identifiers projected into `context.dbox.scoped_channels`.
    #[serde(default)]
    pub channels: Vec<String>,
    /// Optional row-level `(target, channel)` bindings preventing cross-row Cartesian matching.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pairs: Vec<ScopedPair>,
    /// Enables ASCII case-insensitive matching and case-folded projection of matched input values.
    #[serde(default)]
    pub case_insensitive: bool,
}

/// Request body for `PUT /v1/groups/{group_id}/scoped-sets`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutGroupScopedSetsRequest {
    /// Complete list of scoped allowlist rules replacing the group's current entries.
    #[serde(default)]
    pub rules: Vec<ScopedSetRule>,
}

/// Response body for `GET` and `PUT /v1/groups/{group_id}/scoped-sets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupScopedSetsResponse {
    /// Target group/workspace identifier.
    pub group_id: String,
    /// Active scoped allowlist rules for `group_id`.
    #[serde(default)]
    pub rules: Vec<ScopedSetRule>,
}

/// Response body for `DELETE /v1/groups/{group_id}/scoped-sets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteGroupScopedSetsResponse {
    /// Target group/workspace identifier.
    pub group_id: String,
    /// Whether an existing entry for `group_id` was removed.
    pub deleted: bool,
}

// ---------------------------------------------------------------------------
// Atomic Security Model Bundle Apply DTOs (`POST /v1/bundles/apply`)
// ---------------------------------------------------------------------------

/// Merge strategy for atomic bundle application via `POST /v1/bundles/apply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleApplyMode {
    /// Replace the active World Registry and the entire managed policy document set.
    Replace,
    /// Merge registry entries by ID and upsert supplied policy documents, retaining
    /// non-conflicting existing registry entries and policy documents.
    Merge,
}

/// One named layered policy document submitted inside [`ApplyBundleRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyBundlePolicyDocument {
    /// Unique policy document identifier (`1..=128` ASCII `[a-zA-Z0-9._-]`).
    pub doc_id: String,
    /// Governance layer determining deterministic compilation order.
    pub layer: PolicyLayer,
    /// Deterministic ordering priority within `layer` (ascending, defaults to `0`).
    #[serde(default)]
    pub priority: i32,
    /// Whether the document is enabled in the compiled bundle (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Declarative role, workspace, and resource-tag bindings.
    #[serde(default)]
    pub bindings: PolicyBindings,
    /// Raw Dogwood `.dw` policy source text for this document.
    pub source: String,
}

/// Request body for `POST /v1/bundles/apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyBundleRequest {
    /// Apply strategy (`"replace"` or `"merge"`).
    pub mode: BundleApplyMode,
    /// Unified two-block `registry.toml` text (full target in `replace` mode, delta in `merge` mode).
    pub registry_toml: String,
    /// Layered policy documents to install or merge atomically alongside `registry_toml`.
    pub documents: Vec<ApplyBundlePolicyDocument>,
    /// Optional CAS precondition requiring the active model generation to match (`409 Conflict`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Optional operator identifier recorded in policy version history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Optional change comment recorded in policy version history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// Response body for `POST /v1/bundles/apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyBundleResponse {
    /// Newly activated Security Model Bundle generation number.
    pub generation: u64,
    /// Unified cryptographic digest of the activated Security Model Bundle.
    pub model_hash: String,
    /// Cryptographic digest of the active assembled policy bundle.
    pub policy_hash: String,
    /// Cryptographic digest of the activated World Registry.
    pub registry_hash: String,
    /// Total number of managed policy documents in the active bundle after applying.
    pub document_count: usize,
    /// Number of retained historical events replayed into the updated authorizers.
    pub replayed_events: usize,
    /// Non-fatal warnings emitted during validation, compilation, or replay.
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_kind_serializes_lowercase_and_rejects_unknown() {
        assert_eq!(
            serde_json::to_string(&DecisionKind::Allow).unwrap(),
            "\"allow\""
        );
        assert_eq!(
            serde_json::to_string(&DecisionKind::Deny).unwrap(),
            "\"deny\""
        );
        assert!(serde_json::from_str::<DecisionKind>("\"unknown\"").is_err());
    }

    #[test]
    fn api_error_maps_status_codes() {
        assert_eq!(
            ApiError::new(error_code::POLICY_VALIDATION_ERROR, "bad").status_code(),
            400
        );
        assert_eq!(
            ApiError::new(
                error_code::POLICY_RETENTION_TOO_SHORT,
                "retention window too short"
            )
            .status_code(),
            400
        );
        assert_eq!(
            ApiError::new(
                error_code::GROUP_CAPACITY_EXCEEDED,
                "group capacity reached"
            )
            .status_code(),
            429
        );
        assert_eq!(ERR_UNAUTHORIZED, error_code::UNAUTHORIZED);
        assert_eq!(ERR_FORBIDDEN, error_code::FORBIDDEN);
        assert_eq!(ERR_PAYLOAD_TOO_LARGE, error_code::PAYLOAD_TOO_LARGE);
        assert_eq!(
            ERR_UNSUPPORTED_MEDIA_TYPE,
            error_code::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            ApiError::new(ERR_UNAUTHORIZED, "missing credentials").status_code(),
            401
        );
        assert_eq!(
            ApiError::new(ERR_FORBIDDEN, "insufficient permissions").status_code(),
            403
        );
        assert_eq!(
            ApiError::new(ERR_PAYLOAD_TOO_LARGE, "body exceeds limit").status_code(),
            413
        );
        assert_eq!(
            ApiError::new(ERR_UNSUPPORTED_MEDIA_TYPE, "expected application/json").status_code(),
            415
        );
        assert_eq!(
            ApiError::new(error_code::EVENT_NONCONFORMING, "bad").status_code(),
            422
        );
        assert_eq!(
            ApiError::new(error_code::AUTHORIZER_POISONED, "poisoned").status_code(),
            503
        );
        assert_eq!(
            ApiError::new(error_code::STORAGE_UNAVAILABLE, "io").status_code(),
            503
        );
        assert_eq!(
            ApiError::new(error_code::APPROVAL_KEY_NOT_CONFIGURED, "unconfigured").status_code(),
            503
        );
        assert_eq!(
            ApiError::new(error_code::STORAGE_ERROR, "io").status_code(),
            500
        );
        assert_eq!(
            ApiError::new(error_code::DELEGATION_INVALID, "bad token").status_code(),
            403
        );
        assert_eq!(
            ApiError::new(error_code::DELEGATION_REVOKED, "revoked").status_code(),
            403
        );
        assert_eq!(
            ApiError::new(error_code::DELEGATION_FANOUT_EXCEEDED, "fanout").status_code(),
            429
        );
        assert_eq!(
            ApiError::new(error_code::TAINT_CAPACITY_EXCEEDED, "full").status_code(),
            429
        );
        assert_eq!(
            ApiError::new(error_code::DECLASSIFY_FORBIDDEN, "denied").status_code(),
            403
        );
        assert_eq!(
            ApiError::new(error_code::SELF_REPORTED_CONTEXT_FORBIDDEN, "forged").status_code(),
            400
        );
    }

    #[test]
    fn envelope_and_response_extensions_remain_backward_compatible() {
        // Legacy wire payloads without envelope or optional response fields deserialize cleanly.
        let legacy_decide: DecideRequest =
            serde_json::from_str(r#"{"event":{"action":"fs:read"}}"#).unwrap();
        assert_eq!(legacy_decide.envelope, None);
        let serialized = serde_json::to_string(&DecideRequest::new(serde_json::json!({}))).unwrap();
        assert!(!serialized.contains("envelope"));

        let legacy_record: RecordRequest =
            serde_json::from_str(r#"{"event":{"action":"fs:read"}}"#).unwrap();
        assert_eq!(legacy_record.envelope, None);
        let rec_json = serde_json::to_string(&RecordRequest::new(serde_json::json!({}))).unwrap();
        assert!(!rec_json.contains("envelope"));

        let legacy_resp: DecideResponse = serde_json::from_str(
            r#"{"decision":"allow","ts_ns":1,"request_id":"r1","generation":1,"policy_hash":"abc"}"#,
        )
        .unwrap();
        assert_eq!(legacy_resp.taint_version, None);
        assert_eq!(legacy_resp.delegation_task_id, None);
        assert!(!legacy_resp.ro_runtime_cacheable);
        let resp_json = serde_json::to_string(&legacy_resp).unwrap();
        assert!(!resp_json.contains("taint_version"));
        assert!(!resp_json.contains("delegation_task_id"));
        assert!(!resp_json.contains("ro_runtime_cacheable"));

        // Envelope roundtrip preserves FileObjectMeta with JSON key "gen".
        let req = DecideRequest::with_envelope(
            serde_json::json!({"action": "fs:move"}),
            RequestEnvelope {
                delegation_permit: Some("tok".to_string()),
                task_id: Some("t1".to_string()),
                parent_task_id: Some("t-parent".to_string()),
                file_meta: Some(FileObjectMeta::new(1, 2, 3)),
                move_id: Some("m1".to_string()),
                move_src: Some("/a".to_string()),
                move_dst: Some("/b".to_string()),
                content_sha256: Some("deadbeef".to_string()),
                typed_channel: Some("status".to_string()),
                typed_enum_size: Some(4),
                typed_enum_value: Some("ok".to_string()),
                file_content_sha256: Some("cafebabe".to_string()),
                file_hash_drift_unverifiable: true,
                writable_mounts: Some(vec!["/workspace".to_string()]),
                readable_mounts: Some(vec!["/usr/lib".to_string()]),
                nlink_after_delete: Some(0),
            },
        );
        let wire = serde_json::to_string(&req).unwrap();
        assert!(wire.contains(r#""delegation_permit":"tok""#));
        assert!(wire.contains(r#""gen":3"#));
        assert!(wire.contains(r#""file_content_sha256":"cafebabe""#));
        assert!(wire.contains(r#""file_hash_drift_unverifiable":true"#));
        assert!(wire.contains(r#""writable_mounts":["/workspace"]"#));
        assert!(wire.contains(r#""readable_mounts":["/usr/lib"]"#));
        assert!(wire.contains(r#""nlink_after_delete":0"#));
        let decoded: DecideRequest = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded, req);

        // Legacy `delegation` alias in RequestEnvelope deserializes into `delegation_permit`.
        let legacy_env: RequestEnvelope =
            serde_json::from_str(r#"{"delegation":"legacy-tok"}"#).unwrap();
        assert_eq!(legacy_env.delegation_permit.as_deref(), Some("legacy-tok"));

        // Default `file_hash_drift_unverifiable = false` is omitted on the wire and defaults to false.
        let default_env_json = serde_json::to_string(&RequestEnvelope::default()).unwrap();
        assert!(!default_env_json.contains("file_hash_drift_unverifiable"));
        let decoded_legacy_env: RequestEnvelope = serde_json::from_str("{}").unwrap();
        assert!(!decoded_legacy_env.file_hash_drift_unverifiable);
    }

    #[test]
    fn request_envelope_is_empty_accounts_for_all_fields() {
        assert!(RequestEnvelope::default().is_empty());

        let with_file_sha = RequestEnvelope {
            file_content_sha256: Some("abcd".to_string()),
            ..RequestEnvelope::default()
        };
        assert!(!with_file_sha.is_empty());

        let with_drift_unverifiable = RequestEnvelope {
            file_hash_drift_unverifiable: true,
            ..RequestEnvelope::default()
        };
        assert!(!with_drift_unverifiable.is_empty());

        let with_mounts = RequestEnvelope {
            writable_mounts: Some(vec!["/workspace".to_string()]),
            ..RequestEnvelope::default()
        };
        assert!(!with_mounts.is_empty());

        let with_empty_mounts = RequestEnvelope {
            writable_mounts: Some(Vec::new()),
            ..RequestEnvelope::default()
        };
        assert!(!with_empty_mounts.is_empty());

        let with_readable_mounts = RequestEnvelope {
            readable_mounts: Some(vec!["/usr/lib".to_string()]),
            ..RequestEnvelope::default()
        };
        assert!(!with_readable_mounts.is_empty());

        let with_empty_readable_mounts = RequestEnvelope {
            readable_mounts: Some(Vec::new()),
            ..RequestEnvelope::default()
        };
        assert!(!with_empty_readable_mounts.is_empty());

        let with_nlink = RequestEnvelope {
            nlink_after_delete: Some(0),
            ..RequestEnvelope::default()
        };
        assert!(!with_nlink.is_empty());
    }

    #[test]
    fn private_plane_error_codes_and_dtos_roundtrip_and_omit_unset_fields() {
        assert_eq!(
            ApiError::new(error_code::RESIDENCY_GATE_BLOCKED, "blocked").status_code(),
            403
        );
        assert_eq!(
            ApiError::new(error_code::EXCLUSIVE_PRIVATE_ACCESS_DENIED, "denied").status_code(),
            403
        );
        assert_eq!(
            ApiError::new(error_code::SUSPEND_CONFIRMATION_TIMEOUT, "timeout").status_code(),
            409
        );
        assert_eq!(
            ApiError::new(error_code::RESIDENCY_LATCH_TRIPPED, "latched").status_code(),
            409
        );
        assert_eq!(
            ApiError::new(error_code::PRIVATE_SESSION_ACTIVE, "active").status_code(),
            409
        );
        assert_eq!(
            ApiError::new(error_code::SEAL_INTEGRITY_ERROR, "bad seal").status_code(),
            400
        );
        assert_eq!(
            serde_json::to_string(&AgentRestrictionSource::ResidencyViolation).unwrap(),
            r#""residency_violation""#
        );
        assert_eq!(
            serde_json::to_string(&AgentExecutionState::Suspended).unwrap(),
            r#""suspended""#
        );
        assert_eq!(
            serde_json::to_string(&WorkspacePlaneMode::ResidencyLatched).unwrap(),
            r#""residency_latched""#
        );

        let hb_resp = HeartbeatResponse {
            ok: true,
            server_ts_ns: 1,
            current_generation: 2,
            ..Default::default()
        };
        let hb_json = serde_json::to_string(&hb_resp).unwrap();
        assert!(!hb_json.contains("control"));
        assert_eq!(
            serde_json::from_str::<HeartbeatResponse>(&hb_json).unwrap(),
            hb_resp
        );

        let status = PrivatePlaneStatusResponse {
            workspace_id: "fin-strict".to_string(),
            governed: true,
            mode: WorkspacePlaneMode::PrivateActive,
            residency_latch: false,
            latch_reason: None,
            fence_seq: 7,
            active_session_id: None,
            latest_seal_seq: None,
            has_ephemeral_session_key: None,
            online_external_instances: 1,
            suspended_external_instances: 1,
            online_private_instances: None,
        };
        let st_json = serde_json::to_string(&status).unwrap();
        for omitted in [
            "latch_reason",
            "active_session_id",
            "latest_seal_seq",
            "has_ephemeral_session_key",
            "online_private_instances",
        ] {
            assert!(!st_json.contains(omitted), "field {omitted} must be omitted");
        }
        assert_eq!(
            serde_json::from_str::<PrivatePlaneStatusResponse>(&st_json).unwrap(),
            status
        );

        let revert: RevertPrivateRequest =
            serde_json::from_str(r#"{"session_id":"sess-1"}"#).unwrap();
        assert!(revert.advance_private_epochs);
    }

    #[test]
    fn extended_delegation_approval_and_taint_query_dtos_roundtrip() {
        let deleg_legacy: IssueDelegationRequest = serde_json::from_str(
            r#"{
                "origin":"user-a",
                "task_id":"task-1",
                "to_agent":"agent-a",
                "to_group":"group-g",
                "scopes":["fs:read"],
                "max_hops":2,
                "max_fanout":4,
                "max_total":8,
                "ttl_secs":60,
                "redelegate":false,
                "cross_group_allowed":false
            }"#,
        )
        .unwrap();
        assert_eq!(deleg_legacy.origin_group, None);
        assert!(
            !serde_json::to_string(&deleg_legacy)
                .unwrap()
                .contains("origin_group")
        );

        let mut deleg_with_group = deleg_legacy;
        deleg_with_group.origin_group = Some("group-origin".to_string());
        let deleg_json = serde_json::to_string(&deleg_with_group).unwrap();
        assert!(deleg_json.contains(r#""origin_group":"group-origin""#));
        assert_eq!(
            serde_json::from_str::<IssueDelegationRequest>(&deleg_json).unwrap(),
            deleg_with_group
        );

        let approval_legacy: IssueApprovalRequest = serde_json::from_str(
            r#"{
                "object_id":"obj-1",
                "content_sha256":"deadbeef",
                "to_label":{"conf":[],"integ":[]},
                "ttl_secs":60
            }"#,
        )
        .unwrap();
        assert_eq!(approval_legacy.requester, None);
        assert!(
            !serde_json::to_string(&approval_legacy)
                .unwrap()
                .contains("requester")
        );

        let mut approval_bound = approval_legacy;
        approval_bound.requester = Some("agent-a".to_string());
        let approval_json = serde_json::to_string(&approval_bound).unwrap();
        assert!(approval_json.contains(r#""requester":"agent-a""#));
        assert_eq!(
            serde_json::from_str::<IssueApprovalRequest>(&approval_json).unwrap(),
            approval_bound
        );

        let empty_q = TaintStateQuery::default();
        assert_eq!(serde_json::to_string(&empty_q).unwrap(), "{}");
        assert_eq!(
            serde_json::from_str::<TaintStateQuery>("{}").unwrap(),
            empty_q
        );

        let q = TaintStateQuery {
            agent_id: Some("agent-a".to_string()),
            task_id: Some("task-1".to_string()),
        };
        let q_json = serde_json::to_string(&q).unwrap();
        assert_eq!(serde_json::from_str::<TaintStateQuery>(&q_json).unwrap(), q);
    }

    #[test]
    fn management_dtos_roundtrip_json() {
        let label = TaintLabel::from_tags(["secret:env"], ["untrusted:web"]);
        let declass = DeclassifyRequest {
            object_id: "msg-1".to_string(),
            object_version: Some(3),
            workspace_id: Some("ws-1".to_string()),
            content_sha256: "abc123".to_string(),
            from_label: label.clone(),
            to_label: TaintLabel::empty(),
            requester: "agent-a".to_string(),
            reason: "redacted".to_string(),
            release_approval: Some("appr-1".to_string()),
            delegation_permit: Some("deleg-1".to_string()),
        };
        let decoded: DeclassifyRequest =
            serde_json::from_str(&serde_json::to_string(&declass).unwrap()).unwrap();
        assert_eq!(decoded, declass);

        // Legacy aliases (`object_ref`, `group_id`, `approval_token`, `delegation`) deserialize cleanly.
        let legacy_declass: DeclassifyRequest = serde_json::from_str(
            r#"{
                "object_ref": "inode:1:2:0",
                "group_id": "ws-legacy",
                "content_sha256": "abc123",
                "from_label": {"conf":["secret:env"],"integ":[]},
                "to_label": {"conf":[],"integ":[]},
                "requester": "agent-a",
                "reason": "clean",
                "approval_token": "legacy-appr",
                "delegation": "legacy-deleg"
            }"#,
        )
        .unwrap();
        assert_eq!(legacy_declass.object_id, "inode:1:2:0");
        assert_eq!(legacy_declass.workspace_id.as_deref(), Some("ws-legacy"));
        assert_eq!(
            legacy_declass.release_approval.as_deref(),
            Some("legacy-appr")
        );
        assert_eq!(
            legacy_declass.delegation_permit.as_deref(),
            Some("legacy-deleg")
        );

        let state = TaintStateResponse {
            principal_count: 2,
            tainted_principal_count: 1,
            object_count: 3,
            taint_spread: 0.5,
            alerts: vec!["spread threshold reached".to_string()],
            structured_alerts: vec![TaintAlert::new(
                "spread threshold reached",
                Some("agent-a".to_string()),
                Some("ws-1".to_string()),
                Some("task-1".to_string()),
            )],
            principals: vec![PrincipalTaintSummary {
                agent_id: "agent-a".to_string(),
                task_id: "task-1".to_string(),
                epoch: 0,
                version: 2,
                label,
                quarantined: false,
            }],
        };
        let decoded_state: TaintStateResponse =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        assert_eq!(decoded_state, state);

        // Legacy TaintStateResponse without `structured_alerts` deserializes cleanly.
        let legacy_state: TaintStateResponse = serde_json::from_str(
            r#"{"principal_count":1,"tainted_principal_count":0,"object_count":0,"taint_spread":0.0,"alerts":["legacy"],"principals":[]}"#,
        )
        .unwrap();
        assert!(legacy_state.structured_alerts.is_empty());
        assert_eq!(legacy_state.alerts, vec!["legacy".to_string()]);

        // TaintAlert with omitted optional attribution fields defaults to None.
        let legacy_alert: TaintAlert = serde_json::from_str(r#"{"message":"plain"}"#).unwrap();
        assert!(!legacy_alert.has_structured_scope());
        assert_eq!(legacy_alert, TaintAlert::legacy("plain"));
    }

    #[test]
    fn layered_policy_roles_and_resource_group_dtos_roundtrip_and_stay_backward_compatible() {
        assert_eq!(crate::ROLE_TYPE, "Box::Role");
        assert!(PolicyLayer::Global < PolicyLayer::Role);
        assert!(PolicyLayer::Role < PolicyLayer::Workspace);
        assert!(PolicyLayer::Workspace < PolicyLayer::Resource);
        assert_eq!(
            serde_json::to_string(&PolicyLayer::Workspace).unwrap(),
            "\"workspace\""
        );

        // Legacy GetPoliciesResponse without `documents` deserializes cleanly and omits empty vec.
        let legacy_pol: GetPoliciesResponse = serde_json::from_str(
            r#"{"source":"permit(principal,action,resource);","generation":1,"policy_hash":"h","rule_count":1,"stable_ids":true,"rules":[]}"#,
        )
        .unwrap();
        assert!(legacy_pol.documents.is_empty());
        assert!(
            !serde_json::to_string(&legacy_pol)
                .unwrap()
                .contains("documents")
        );

        // Legacy AgentSummary, TokenInfo, CreateTokenRequest, DecisionAuditRecord deserialize cleanly.
        let legacy_tok: CreateTokenRequest =
            serde_json::from_str(r#"{"agent_id":"a1","group_id":"g1"}"#).unwrap();
        assert!(legacy_tok.ambient);
        assert!(legacy_tok.roles.is_empty());

        let legacy_audit: DecisionAuditRecord = serde_json::from_str(
            r#"{"audit_id":1,"ts_ns":10,"request_id":"r1","group_id":"g1","agent_id":"a1","action":"fs:read","input":{},"decision":"allow","generation":0,"policy_hash":"h"}"#,
        )
        .unwrap();
        assert!(legacy_audit.roles.is_empty());
        assert!(legacy_audit.resource_tags.is_empty());
        let audit_wire = serde_json::to_string(&legacy_audit).unwrap();
        assert!(!audit_wire.contains("\"roles\""));
        assert!(!audit_wire.contains("\"resource_tags\""));

        // Policy document DTO defaults & roundtrip.
        let upsert_doc: UpsertPolicyDocumentRequest = serde_json::from_str(
            r#"{"layer":"role","source":"@id(\"r\") permit(principal,action,resource);"}"#,
        )
        .unwrap();
        assert!(upsert_doc.enabled);
        assert_eq!(upsert_doc.priority, 0);
        assert_eq!(upsert_doc.bindings, PolicyBindings::default());
        assert_eq!(upsert_doc.description, None);

        let val_doc: ValidatePolicyDocumentRequest = serde_json::from_str(
            r#"{"document_id":"role-coder","source":"permit(principal,action,resource);"}"#,
        )
        .unwrap();
        assert_eq!(val_doc.layer, PolicyLayer::Global);
        assert!(val_doc.enabled);
        assert_eq!(val_doc.priority, 0);
        assert!(!val_doc.delete);
        assert!(!val_doc.replay_diff);

        // Resource group & matcher DTO roundtrip.
        let rg_req: UpsertResourceGroupRequest = serde_json::from_str(
            r#"{
                "tags": ["res:migrations"],
                "matchers": [{"kind":"fs_path","pattern":"/workspace/migrations/*"}]
            }"#,
        )
        .unwrap();
        assert!(rg_req.enabled);
        assert_eq!(rg_req.matchers[0].kind, ResourceMatcherKind::FsPath);
        let rg_json = serde_json::to_string(&rg_req).unwrap();
        assert_eq!(
            serde_json::from_str::<UpsertResourceGroupRequest>(&rg_json).unwrap(),
            rg_req
        );

        let role_binding = AgentRoleBinding {
            agent_id: "agent-1".to_string(),
            group_id: None,
            roles: vec!["coder".to_string()],
            updated_at_ns: 42,
        };
        let binding_json = serde_json::to_string(&role_binding).unwrap();
        assert!(binding_json.contains(r#""group_id":null"#));
        assert_eq!(
            serde_json::from_str::<AgentRoleBinding>(&binding_json).unwrap(),
            role_binding
        );

        // FileCompletionRecord, PatchCompletionStatusRequest, AgentRestriction, CreateKeyRequest.
        let comp = FileCompletionRecord {
            completion_id: 7,
            updated_seq: 7,
            request_id: "req-7".to_string(),
            workspace_id: "prod".to_string(),
            producer_id: "coder-1".to_string(),
            object_ref: "inode:1:42:0".to_string(),
            object_version: 2,
            path: "/workspace/outbox/report.md".to_string(),
            content_sha256: "deadbeef".to_string(),
            effective_conf: vec!["secret:env:prod".to_string()],
            effective_integ: Vec::new(),
            effective_conf_classes: vec!["secret:env".to_string()],
            effective_integ_classes: Vec::new(),
            review_status: FileReviewStatus::Ready,
            review_reason: None,
            reviewer_id: None,
            model_hash: "mhash".to_string(),
            created_at_ns: 100,
            updated_at_ns: 100,
        };
        let comp_json = serde_json::to_string(&comp).unwrap();
        assert!(comp_json.contains(r#""review_status":"Ready""#));
        assert_eq!(
            serde_json::from_str::<FileCompletionRecord>(&comp_json).unwrap(),
            comp
        );

        let key_req: CreateKeyRequest = serde_json::from_str(
            r#"{"agent_id":"redactor","group_id":"prod","require_delegation":true,"roles":["env-redactor"]}"#,
        )
        .unwrap();
        assert_eq!(key_req.workspace_id, "prod");
        assert!(key_req.effective_require_delegation());

        // FileReviewStatus::Clean wire/Display/FromStr/is_terminal contract.
        assert_eq!(FileReviewStatus::Clean.as_str(), "Clean");
        assert_eq!(FileReviewStatus::Clean.to_string(), "Clean");
        assert!(FileReviewStatus::Clean.is_terminal());
        assert_eq!(
            serde_json::to_string(&FileReviewStatus::Clean).unwrap(),
            r#""Clean""#
        );
        assert_eq!(
            serde_json::from_str::<FileReviewStatus>(r#""Clean""#).unwrap(),
            FileReviewStatus::Clean
        );
        assert_eq!(
            "clean".parse::<FileReviewStatus>().unwrap(),
            FileReviewStatus::Clean
        );
        assert_eq!(
            "Clean".parse::<FileReviewStatus>().unwrap(),
            FileReviewStatus::Clean
        );
        assert!("bogus".parse::<FileReviewStatus>().is_err());

        // CompletionsResponse.ready_count optional wire contract.
        let comps_with_count = CompletionsResponse {
            completions: vec![comp],
            latest_completion_id: 7,
            ready_count: Some(12),
        };
        let comps_wire = serde_json::to_string(&comps_with_count).unwrap();
        assert!(comps_wire.contains(r#""ready_count":12"#));
        assert_eq!(
            serde_json::from_str::<CompletionsResponse>(&comps_wire).unwrap(),
            comps_with_count
        );
        let comps_legacy: CompletionsResponse =
            serde_json::from_str(r#"{"completions":[],"latest_completion_id":3}"#).unwrap();
        assert_eq!(comps_legacy.ready_count, None);

        // RegistryDeleteQuery supports both updated_by/note and legacy author/comment aliases.
        let q_primary: RegistryDeleteQuery = serde_json::from_str(
            r#"{"expected_generation":4,"updated_by":"ops","note":"retire agent"}"#,
        )
        .unwrap();
        assert_eq!(q_primary.expected_generation, Some(4));
        assert_eq!(q_primary.updated_by.as_deref(), Some("ops"));
        assert_eq!(q_primary.note.as_deref(), Some("retire agent"));

        let q_alias: RegistryDeleteQuery = serde_json::from_str(
            r#"{"expected_generation":5,"author":"cli-admin","comment":"cleanup"}"#,
        )
        .unwrap();
        assert_eq!(q_alias.expected_generation, Some(5));
        assert_eq!(q_alias.updated_by.as_deref(), Some("cli-admin"));
        assert_eq!(q_alias.note.as_deref(), Some("cleanup"));

        // New DTOs: CloseTaskRequest, McpSchemaEntry/PutMcpSchemaRequest, ScopedSetRule.
        let close_req: CloseTaskRequest =
            serde_json::from_str(r#"{"parent_task_id":"task-root"}"#).unwrap();
        assert_eq!(close_req.parent_task_id.as_deref(), Some("task-root"));
        assert_eq!(
            serde_json::from_str::<CloseTaskRequest>("{}").unwrap(),
            CloseTaskRequest::default()
        );

        let mcp_req = PutMcpSchemaRequest {
            schema_cedar: "namespace orders_mcp {}".to_string(),
            namespace: Some("orders_mcp".to_string()),
            expected_generation: Some(2),
        };
        let mcp_wire = serde_json::to_string(&mcp_req).unwrap();
        assert_eq!(
            serde_json::from_str::<PutMcpSchemaRequest>(&mcp_wire).unwrap(),
            mcp_req
        );

        let scoped_req = PutGroupScopedSetsRequest {
            rules: vec![ScopedSetRule {
                scope_key: "mcp:notify-mcp/send_alert".to_string(),
                role: Some("notifier".to_string()),
                targets: vec!["alice@acme.example".to_string()],
                channels: vec!["email".to_string()],
                pairs: vec![ScopedPair {
                    target: "alice@acme.example".to_string(),
                    channel: Some("email".to_string()),
                    target_field: Some("recipient".to_string()),
                    channel_field: Some("channel".to_string()),
                }],
                case_insensitive: true,
            }],
        };
        let scoped_wire = serde_json::to_string(&scoped_req).unwrap();
        assert_eq!(
            serde_json::from_str::<PutGroupScopedSetsRequest>(&scoped_wire).unwrap(),
            scoped_req
        );
        // Legacy JSON omitting `pairs` and `case_insensitive` still deserializes cleanly.
        let legacy_rule: ScopedSetRule =
            serde_json::from_str(r#"{"scope_key":"*","targets":["alice"],"channels":["email"]}"#)
                .unwrap();
        assert!(legacy_rule.pairs.is_empty());
        assert!(!legacy_rule.case_insensitive);
    }

    #[test]
    fn bundle_apply_dtos_roundtrip_and_apply_defaults() {
        assert_eq!(
            serde_json::to_string(&BundleApplyMode::Replace).unwrap(),
            r#""replace""#
        );
        assert_eq!(
            serde_json::to_string(&BundleApplyMode::Merge).unwrap(),
            r#""merge""#
        );
        assert!(serde_json::from_str::<BundleApplyMode>(r#""overwrite""#).is_err());

        // Minimal document omits optional priority/enabled/description/bindings.
        let minimal_req: ApplyBundleRequest = serde_json::from_str(
            r#"{
                "mode": "replace",
                "registry_toml": "[roles]\ncoder = []\n",
                "documents": [
                    {
                        "doc_id": "00-global",
                        "layer": "global",
                        "source": "@id(\"r1\") permit(principal, action, resource);"
                    }
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(minimal_req.mode, BundleApplyMode::Replace);
        assert_eq!(minimal_req.expected_generation, None);
        assert_eq!(minimal_req.author, None);
        assert_eq!(minimal_req.comment, None);
        assert_eq!(minimal_req.documents.len(), 1);
        let doc = &minimal_req.documents[0];
        assert_eq!(doc.doc_id, "00-global");
        assert_eq!(doc.layer, PolicyLayer::Global);
        assert_eq!(doc.priority, 0);
        assert!(doc.enabled);
        assert_eq!(doc.description, None);
        assert_eq!(doc.bindings, PolicyBindings::default());

        let full_req = ApplyBundleRequest {
            mode: BundleApplyMode::Merge,
            registry_toml: "[roles]\nops = []\n".to_string(),
            documents: vec![ApplyBundlePolicyDocument {
                doc_id: "10-role-ops".to_string(),
                layer: PolicyLayer::Role,
                priority: 10,
                enabled: false,
                description: Some("ops policy".to_string()),
                bindings: PolicyBindings {
                    roles: vec!["ops".to_string()],
                    workspaces: vec!["prod".to_string()],
                    resource_tags: vec!["res:infra".to_string()],
                },
                source: "@id(\"ops_read\") permit(principal, action, resource);".to_string(),
            }],
            expected_generation: Some(3),
            author: Some("cli".to_string()),
            comment: Some("pack apply".to_string()),
        };
        let req_wire = serde_json::to_string(&full_req).unwrap();
        assert!(req_wire.contains(r#""mode":"merge""#));
        assert_eq!(
            serde_json::from_str::<ApplyBundleRequest>(&req_wire).unwrap(),
            full_req
        );

        let resp = ApplyBundleResponse {
            generation: 4,
            model_hash: "mhash".to_string(),
            policy_hash: "phash".to_string(),
            registry_hash: "rhash".to_string(),
            document_count: 2,
            replayed_events: 5,
            warnings: vec!["w1".to_string()],
        };
        let resp_wire = serde_json::to_string(&resp).unwrap();
        assert_eq!(
            serde_json::from_str::<ApplyBundleResponse>(&resp_wire).unwrap(),
            resp
        );

        // Response without `warnings` deserializes cleanly with empty vec.
        let minimal_resp: ApplyBundleResponse = serde_json::from_str(
            r#"{"generation":1,"model_hash":"m","policy_hash":"p","registry_hash":"r","document_count":1,"replayed_events":0}"#,
        )
        .unwrap();
        assert!(minimal_resp.warnings.is_empty());
    }
}
