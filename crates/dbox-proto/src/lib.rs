//! Shared protocol types, Dogwood event helpers, chained-HMAC delegation tokens,
//! and Information Flow Control (IFC) primitives for `grimsel`.
//!
//! This crate defines:
//! - [`wire`]: HTTP JSON wire DTOs, optional sideband request envelopes, management-plane
//!   payloads, and HTTP error code mappings.
//! - [`event`]: Dogwood action/schema constants, [`NodeIdentity`] normalization, path/IP
//!   formatting helpers, and event construction/extraction utilities.
//! - [`delegation`]: Offline-attenuable chained-HMAC delegation tokens, schema-validated
//!   scopes, and cryptographic helpers.
//! - [`taint`]: Dual-component taint lattice `(C, D)`, hierarchical tag matching, and
//!   TOML-backed IFC configuration types.

pub mod delegation;
pub mod event;
pub mod taint;
pub mod wire;

pub use delegation::{
    DelegationCaveat, DelegationScope, DelegationToken, MAX_DELEGATION_TOKEN_BYTES,
    RootDelegationParams, VerifiedDelegation, glob_match, normalize_host, normalize_lexical_path,
    normalize_pattern_path, normalize_url_path, parse_host_port_shorthand, random_nonce_hex,
    sha256_hex,
};
pub use dogwood_language::{Event, Value};
pub use dogwood_local_engine::{event_from_json, event_to_json};
pub use event::{
    ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_OTHER,
    ACTION_FS_READ, ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_NAMESPACE,
    ACTION_NET_CONNECT, ACTION_SHELL_EXEC, ACTION_SHELL_SPAWN, ACTION_TAINT_DECLASSIFY,
    ACTION_TAINT_ENDORSE, ACTION_WEBSOCKET_CONNECT, DEFAULT_GROUP_ID, FS_DELETE_OPERATION_TYPE,
    FS_MOVE_OPERATION_TYPE, FS_OTHER_OPERATION_TYPE, FS_READ_OPERATION_TYPE,
    FS_RESPONSE_RESULT_TYPE, FS_WRITE_OPERATION_TYPE, KIND_ERROR, KIND_REQUEST, KIND_RESPONSE,
    NodeIdentity, PRINCIPAL_TYPE, RESOURCE_TYPE, address_fields, build_event, clamp_len,
    entity_value, extract_entity_id, extract_request_id, reported_path,
};
pub use taint::{
    DEFAULT_MAX_OBJECTS, DEFAULT_MAX_TASK_TTL_SECS, DEFAULT_SPREAD_ALERT_THRESHOLD,
    DeclassifierRule, ExternalStoreRule, IfcConfig, McpServerRule, PeerRule, SinkRule, SourceRule,
    TaintLabel, TypedChannelRule, tag_matches,
};
pub use wire::{
    AdvanceEpochRequest, AdvanceEpochResponse, AgentSummary, AgentsQuery, AgentsResponse, ApiError,
    AuditDecisionsQuery, AuditDecisionsResponse, AuditDelegationInfo, AuditStreamQuery,
    AuditTaintInfo, CloseTaskResponse, CreateTokenRequest, CreateTokenResponse, DecideRequest,
    DecideResponse, DecisionAuditRecord, DecisionKind, DeclassifyRequest, DeclassifyResponse,
    ERR_FORBIDDEN, ERR_PAYLOAD_TOO_LARGE, ERR_UNAUTHORIZED, ERR_UNSUPPORTED_MEDIA_TYPE,
    EndorseRequest, EndorseResponse, ErrorBody, EventRecordItem, EventsQuery, EventsResponse,
    FileObjectMeta, GetPoliciesResponse, GroupSummary, GroupsResponse, HealthResponse,
    HeartbeatRequest, HeartbeatResponse, IssueApprovalRequest, IssueApprovalResponse,
    IssueDelegationRequest, IssueDelegationResponse, ListTokensResponse, MetricsResponse,
    PolicyHistoryResponse, PolicyHistorySummary, PolicyHistoryVersionResponse, PolicyReplayDiff,
    PolicyReplayDiffSample, PolicyRuleInfo, PrincipalTaintSummary, PutPoliciesRequest,
    PutPoliciesResponse, QuarantineAgentRequest, QuarantineAgentResponse, RecordRequest,
    RecordResponse, RequestEnvelope, RevokeTokenResponse, RollbackPolicyRequest,
    RollbackPolicyResponse, SchemaResponse, TaintStateQuery, TaintStateResponse, TokenInfo,
    ValidatePolicyRequest, ValidatePolicyResponse, error_code,
};
