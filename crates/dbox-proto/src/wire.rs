//! HTTP JSON wire DTOs, error codes, and HTTP status mappings for the Grimsel PDP API.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::taint::TaintLabel;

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
            | error_code::SELF_REPORTED_CONTEXT_FORBIDDEN => 400,
            error_code::UNAUTHORIZED => 401,
            error_code::FORBIDDEN
            | error_code::DELEGATION_INVALID
            | error_code::DELEGATION_REVOKED
            | error_code::DECLASSIFY_FORBIDDEN => 403,
            error_code::NOT_FOUND => 404,
            error_code::POLICY_GENERATION_CONFLICT => 409,
            error_code::PAYLOAD_TOO_LARGE => 413,
            error_code::UNSUPPORTED_MEDIA_TYPE => 415,
            error_code::EVENT_NONCONFORMING => 422,
            error_code::GROUP_CAPACITY_EXCEEDED
            | error_code::DELEGATION_FANOUT_EXCEEDED
            | error_code::TAINT_CAPACITY_EXCEEDED => 429,
            error_code::AUTHORIZER_POISONED | error_code::STORAGE_UNAVAILABLE => 503,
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

/// Response body for `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Service status string (for example `"ok"` or `"poisoned"`).
    pub status: String,
    /// Monotonically increasing active policy generation.
    pub generation: u64,
    /// Cryptographic digest of the active policy source.
    pub policy_hash: String,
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
    /// Active policy generation number.
    pub generation: u64,
    /// Cryptographic digest of `source`.
    pub policy_hash: String,
    /// Number of compiled rules in the active policy set.
    pub rule_count: usize,
    /// Whether all rules carry explicit stable IDs.
    pub stable_ids: bool,
    /// Metadata for each active policy rule.
    pub rules: Vec<PolicyRuleInfo>,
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
    /// Newly activated policy generation number.
    pub generation: u64,
    /// Cryptographic digest of the activated policy source.
    pub policy_hash: String,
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
    /// URL-safe base64-encoded chained-HMAC delegation token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<String>,
    /// Explicit task identifier scoping delegation and taint state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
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
    /// Estimated remaining hard-link count after `fs:delete::response`; only `Some(0)` permits
    /// inode label reclamation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nlink_after_delete: Option<u64>,
}

impl RequestEnvelope {
    /// Returns `true` when every optional sideband field in the envelope is empty/default.
    pub fn is_empty(&self) -> bool {
        let Self {
            delegation,
            task_id,
            file_meta,
            move_id,
            move_src,
            move_dst,
            content_sha256,
            typed_channel,
            typed_enum_size,
            file_content_sha256,
            file_hash_drift_unverifiable,
            writable_mounts,
            nlink_after_delete,
        } = self;
        delegation.is_none()
            && task_id.is_none()
            && file_meta.is_none()
            && move_id.is_none()
            && move_src.is_none()
            && move_dst.is_none()
            && content_sha256.is_none()
            && typed_channel.is_none()
            && typed_enum_size.is_none()
            && file_content_sha256.is_none()
            && !*file_hash_drift_unverifiable
            && writable_mounts.is_none()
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
    /// Optional filter on the event resource (`group_id`).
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
    /// Optional resource/group identifier of `origin` for non-temporal Cedar re-evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_group: Option<String>,
    /// Task identifier binding the delegation chain lifecycle.
    pub task_id: String,
    /// First-hop delegate agent identifier.
    pub to_agent: String,
    /// First-hop delegate group identifier.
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
    /// URL-safe base64-encoded delegation token.
    pub token: String,
    /// Task identifier associated with the issued token.
    pub task_id: String,
    /// Unique hex nonce identifying the root token for revocation.
    pub nonce: String,
    /// Expiration timestamp of the root token in Unix nanoseconds.
    pub expires_at_ns: i64,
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvanceEpochRequest {
    /// Optional task identifier whose principal context epoch should advance.
    #[serde(default)]
    pub task_id: Option<String>,
}

/// Response body for `POST /v1/agent/{id}/epoch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvanceEpochResponse {
    /// Agent identifier whose context epoch was incremented.
    pub agent_id: String,
    /// Task identifier scoped to the updated epoch.
    pub task_id: String,
    /// Newly assigned monotonically increasing context epoch.
    pub epoch: u64,
}

/// Request body for `POST /v1/taint/declassify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassifyRequest {
    /// Identifier of the data object to declassify.
    pub object_id: String,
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
    /// Optional single-use signed approval token for human-approved declassification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
}

/// Response body for `POST /v1/taint/declassify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassifyResponse {
    /// Identifier of the declassified object.
    pub object_id: String,
    /// Monotonic object label version after declassification.
    pub version: u64,
    /// Resulting taint label stored on the object.
    pub label: TaintLabel,
}

/// Request body for `POST /v1/taint/endorse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorseRequest {
    /// Identifier of the data object to endorse.
    pub object_id: String,
    /// Lowercase hex SHA-256 digest binding endorsement to exact content.
    pub content_sha256: String,
    /// Integrity defect tags to remove from the object label.
    pub remove_defects: Vec<String>,
    /// Agent ID requesting the endorsement.
    pub requester: String,
    /// Human-readable audit justification.
    pub reason: String,
    /// Optional single-use signed approval token for human-approved endorsement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
}

/// Response body for `POST /v1/taint/endorse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorseResponse {
    /// Identifier of the endorsed object.
    pub object_id: String,
    /// Monotonic object label version after endorsement.
    pub version: u64,
    /// Resulting taint label stored on the object.
    pub label: TaintLabel,
}

/// Request body for `POST /v1/taint/approval`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueApprovalRequest {
    /// Identifier of the object covered by the single-use approval.
    pub object_id: String,
    /// Lowercase hex SHA-256 digest of the approved object content.
    pub content_sha256: String,
    /// Approved target taint label.
    pub to_label: TaintLabel,
    /// Approval token time-to-live in seconds.
    pub ttl_secs: u64,
    /// Optional agent identifier authorized to redeem the single-use approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<String>,
}

/// Response body for `POST /v1/taint/approval`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueApprovalResponse {
    /// Single-use signed approval token.
    pub approval_token: String,
    /// Unique hex nonce recorded upon consumption to prevent replay.
    pub nonce: String,
    /// Expiration timestamp of the approval token in Unix nanoseconds.
    pub expires_at_ns: i64,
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
    /// Active diagnostic or threshold alerts.
    #[serde(default)]
    pub alerts: Vec<String>,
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
    /// Whether the flow satisfied target sink clearance and tolerance.
    pub flow_ok: bool,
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
    /// Group/resource scope identifier.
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
    /// Active policy generation at decision time.
    pub generation: u64,
    /// Cryptographic digest of the active policy at decision time.
    pub policy_hash: String,
    /// Delegation context observed at decision time, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<AuditDelegationInfo>,
    /// IFC taint and risk state observed at decision time, when active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taints: Option<AuditTaintInfo>,
}

/// Query parameters for `GET /v1/audit/decisions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDecisionsQuery {
    /// Optional decision filter (`"allow"` or `"deny"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    /// Optional group scope filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    /// Optional group scope filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

/// Request body for `POST /v1/agents/heartbeat`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    /// Agent principal identifier (`Box::Agent`).
    pub agent_id: String,
    /// Group/resource scope identifier (`Box::Resource`; defaults to `"default"` when empty).
    #[serde(default)]
    pub group_id: String,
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
}

/// Response body for `POST /v1/agents/heartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    /// Whether the heartbeat was accepted.
    pub ok: bool,
    /// Server timestamp in Unix nanoseconds when the heartbeat was recorded.
    pub server_ts_ns: i64,
    /// Current active policy generation on the server.
    pub current_generation: u64,
}

/// Query parameters for `GET /v1/agents`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsQuery {
    /// Optional filter on `group_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// Optional online status filter (`"online"` or `"offline"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Aggregated runtime view of a managed agent returned by `GET /v1/agents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSummary {
    /// Agent principal identifier.
    pub agent_id: String,
    /// Group/resource scope identifier.
    pub group_id: String,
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
    /// Count of denied decisions for this agent within the recent event retention window.
    pub deny_count: usize,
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

/// Response body for `POST /v1/agent/{agent_id}/quarantine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineAgentResponse {
    /// Quarantined agent identifier.
    pub agent_id: String,
    /// Whether the agent is now quarantined.
    pub quarantined: bool,
    /// Effective risk score assigned to the quarantined agent.
    pub risk: u32,
    /// Recorded quarantine reason, if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Request body for `POST /v1/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTokenRequest {
    /// Bound agent principal identifier (`Box::Agent`).
    pub agent_id: String,
    /// Bound group/resource scope identifier (`Box::Resource`; defaults to `"default"` when empty).
    #[serde(default)]
    pub group_id: String,
    /// Whether the agent may act with ambient authority (`false` enforces delegation tokens).
    #[serde(default = "default_true")]
    pub ambient: bool,
    /// Optional token lifetime in seconds from creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// Optional operator note (for example conversation or deployment label).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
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

/// Summary metadata for a single archived policy generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyHistorySummary {
    /// Monotonic policy generation number.
    pub generation: u64,
    /// Cryptographic digest of the policy source.
    pub policy_hash: String,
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

/// Request body for `POST /v1/policies/rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPolicyRequest {
    /// Historical generation number whose policy source should be restored.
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

/// Response body for `POST /v1/policies/rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPolicyResponse {
    /// Newly activated monotonic generation number.
    pub generation: u64,
    /// Historical generation whose source was restored.
    pub restored_from: u64,
    /// Cryptographic digest of the restored policy source.
    pub policy_hash: String,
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
    /// Optional group scope filter for shadow replay diff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

/// Response body for `POST /v1/policies/validate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ValidatePolicyResponse {
    /// Whether the candidate policy passed all 5 validation stages.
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
}

/// Response body for `GET /v1/schema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaResponse {
    /// Active augmented Cedar action schema (`.cedarschema`).
    pub action_schema: String,
    /// Active pinned Dogwood event schema (`.dwschema`).
    pub event_schema: String,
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
                delegation: Some("tok".to_string()),
                task_id: Some("t1".to_string()),
                file_meta: Some(FileObjectMeta::new(1, 2, 3)),
                move_id: Some("m1".to_string()),
                move_src: Some("/a".to_string()),
                move_dst: Some("/b".to_string()),
                content_sha256: Some("deadbeef".to_string()),
                typed_channel: Some("status".to_string()),
                typed_enum_size: Some(4),
                file_content_sha256: Some("cafebabe".to_string()),
                file_hash_drift_unverifiable: true,
                writable_mounts: Some(vec!["/workspace".to_string()]),
                nlink_after_delete: Some(0),
            },
        );
        let wire = serde_json::to_string(&req).unwrap();
        assert!(wire.contains(r#""gen":3"#));
        assert!(wire.contains(r#""file_content_sha256":"cafebabe""#));
        assert!(wire.contains(r#""file_hash_drift_unverifiable":true"#));
        assert!(wire.contains(r#""writable_mounts":["/workspace"]"#));
        assert!(wire.contains(r#""nlink_after_delete":0"#));
        let decoded: DecideRequest = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded, req);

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

        let with_nlink = RequestEnvelope {
            nlink_after_delete: Some(0),
            ..RequestEnvelope::default()
        };
        assert!(!with_nlink.is_empty());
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
            content_sha256: "abc123".to_string(),
            from_label: label.clone(),
            to_label: TaintLabel::empty(),
            requester: "agent-a".to_string(),
            reason: "redacted".to_string(),
            approval_token: Some("appr-1".to_string()),
        };
        let decoded: DeclassifyRequest =
            serde_json::from_str(&serde_json::to_string(&declass).unwrap()).unwrap();
        assert_eq!(decoded, declass);

        let state = TaintStateResponse {
            principal_count: 2,
            tainted_principal_count: 1,
            object_count: 3,
            taint_spread: 0.5,
            alerts: vec!["spread threshold reached".to_string()],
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
    }
}
