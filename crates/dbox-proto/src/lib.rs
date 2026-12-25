//! Shared protocol types, Dogwood event helpers, chained-HMAC Delegation Permits,
//! unified two-block World Registry, and Information Flow Control (IFC) primitives for `grimsel`.
//!
//! This crate defines:
//! - [`wire`]: HTTP JSON wire DTOs, optional sideband request envelopes, management-plane
//!   payloads, verification bundles, file completion stream DTOs, and HTTP error code mappings.
//! - [`event`]: Dogwood action/schema constants, [`NodeIdentity`] normalization, path/IP
//!   formatting helpers, and event construction/extraction utilities.
//! - [`delegation`]: Offline-attenuable chained-HMAC Delegation Permits, schema-validated
//!   scopes, and cryptographic helpers.
//! - [`taint`]: Dual-component taint lattice `(C, D)`, hierarchical tag matching, and
//!   2-segment label class projection.
//! - [`registry`]: Ultra-minimal two-block `registry.toml` parser, compile-time namespace
//!   validator, strongly typed [`WorldClassifier`], [`RuntimeControlsConfig`], and legacy
//!   `--ifc-config` compatibility converter.

pub mod delegation;
pub mod event;
pub mod registry;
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
    ACTION_NET_CONNECT, ACTION_OPERATION_REVIEW_STATUS, ACTION_SHELL_EXEC, ACTION_SHELL_SPAWN,
    ACTION_TAINT_DECLASSIFY, ACTION_TAINT_ENDORSE, ACTION_WEBSOCKET_CONNECT, DEFAULT_GROUP_ID,
    DEFAULT_TASK_ID, FS_DELETE_OPERATION_TYPE, FS_MOVE_OPERATION_TYPE, FS_OTHER_OPERATION_TYPE,
    FS_READ_OPERATION_TYPE, FS_RESPONSE_RESULT_TYPE, FS_WRITE_OPERATION_TYPE, KIND_ERROR,
    KIND_REQUEST, KIND_RESPONSE, NodeIdentity, PRINCIPAL_TYPE, RESOURCE_TYPE, ROLE_TYPE,
    address_fields, build_event, build_namespaced_event, clamp_len, entity_value,
    extract_entity_id, extract_namespaced_mcp_action, extract_request_id, mcp_action_namespace,
    mcp_action_namespace_pattern, reported_path,
};
pub use registry::{
    AgentRegistryEntry, EffectiveResourceSummary, EndpointSpec, EventClassification, ExternalStore,
    FilesystemSelector, FsMoveClassification, HttpClassification, HttpSelector, LegacyIfcMigration,
    McpSelector, NetworkSelector, PeerEndpoint, Principal, RegistryConfig, RegistryWarning,
    ResolvedRoleSet, ResourceClassification, ResourceRegistryEntry, ResourceTags, RoleGraph,
    RuntimeControlsConfig, StoreOp, TypedChannel, WARN_UNDECLARED_AGENT_ROLE, WorldClassifier,
    is_wildcard_agent_id, parse_and_validate_resource_tags, parse_legacy_ifc_toml,
};
pub use taint::{
    DEFAULT_MAX_OBJECTS, DEFAULT_MAX_TASK_TTL_SECS, DEFAULT_SPREAD_ALERT_THRESHOLD,
    ExternalStoreRule, McpServerRule, PeerRule, SourceRule, TaintLabel, TypedChannelRule,
    project_label_class, project_label_classes, tag_matches,
};
pub use wire::{
    AdvanceEpochRequest, AdvanceEpochResponse, AgentRestriction, AgentRestrictionSource,
    AgentRoleBinding, AgentRolesResponse, AgentSummary, AgentsQuery, AgentsResponse, ApiError,
    ApplyBundlePolicyDocument, ApplyBundleRequest, ApplyBundleResponse, AuditDecisionsQuery,
    AuditDecisionsResponse, AuditDelegationInfo, AuditStreamQuery, AuditTaintInfo, BundleApplyMode,
    CloseTaskRequest, CloseTaskResponse, CompletionsQuery, CompletionsResponse,
    CompletionsStreamQuery, CreateKeyRequest, CreateKeyResponse, CreateTokenRequest,
    CreateTokenResponse, DecideRequest, DecideResponse, DecisionAuditRecord, DecisionKind,
    DeclassifyRequest, DeclassifyResponse, DeleteGroupScopedSetsResponse, DeleteMcpSchemaResponse,
    DeletePolicyDocumentResponse, DeleteRegistryItemResponse, DeleteResourceGroupResponse,
    DeleteRoleResponse, DocumentSpan, ERR_FORBIDDEN, ERR_PAYLOAD_TOO_LARGE, ERR_UNAUTHORIZED,
    ERR_UNSUPPORTED_MEDIA_TYPE, EndorseRequest, EndorseResponse, ErrorBody, EventRecordItem,
    EventsQuery, EventsResponse, FileCompletionRecord, FileObjectMeta, FileReviewStatus,
    GetPoliciesResponse, GetRegistryResponse, GroupScopedSetsResponse, GroupSummary,
    GroupsResponse, HealthResponse, HeartbeatRequest, HeartbeatResponse, IssueApprovalRequest,
    IssueApprovalResponse, IssueDelegationRequest, IssueDelegationResponse, KeyInfo, LaggedEvent,
    ListKeysResponse, ListMcpSchemasResponse, ListPolicyDocumentsResponse,
    ListResourceGroupsResponse, ListRolesResponse, ListTokensResponse, McpSchemaEntry,
    MetricsResponse, OperationLifecycleState, OperationTraceResponse, PatchCompletionStatusRequest,
    PolicyBindings, PolicyDocumentDetail, PolicyDocumentSummary, PolicyHistoryResponse,
    PolicyHistorySummary, PolicyHistoryVersionResponse, PolicyLayer, PolicyReplayDiff,
    PolicyReplayDiffSample, PolicyRuleInfo, PrincipalTaintSummary, PutGroupScopedSetsRequest,
    PutMcpSchemaRequest, PutMcpSchemaResponse, PutPoliciesRequest, PutPoliciesResponse,
    PutPolicyDocumentResponse, PutRegistryRequest, PutRegistryResponse, PutRegistryRoleResponse,
    QuarantineAgentRequest, QuarantineAgentResponse, RecordRequest, RecordResponse,
    RegistryDeleteQuery, ReleaseAuditItem, RequestEnvelope, ResetAgentRiskResponse, ResourceGroup,
    ResourceMatcher, ResourceMatcherKind, RevokeKeyResponse, RevokeTokenResponse, RoleSummary,
    RollbackPolicyRequest, RollbackPolicyResponse, SchemaResponse, ScopedPair, ScopedSetRule,
    SetAgentRolesRequest, TaintAlert, TaintStateQuery, TaintStateResponse,
    TogglePolicyDocumentRequest, TokenInfo, UpdateCompletionStatusRequest,
    UpsertPolicyDocumentRequest, UpsertRegistryAgentRequest, UpsertRegistryResourceRequest,
    UpsertRegistryRoleRequest, UpsertResourceGroupRequest, UpsertRoleRequest,
    ValidatePolicyDocumentRequest, ValidatePolicyRequest, ValidatePolicyResponse,
    VerificationBundleResponse, error_code,
};
