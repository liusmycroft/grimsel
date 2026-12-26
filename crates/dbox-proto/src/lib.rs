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
//! - [`sealing`]: `AES-256-GCM` context archive sealing, in-memory key wrapping, zeroizing
//!   sensitive containers, no-symlink path checks, and hardlink-safe directory wiping.

pub mod delegation;
pub mod event;
pub mod registry;
pub mod sealing;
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
    AgentPlane, AgentRegistryEntry, DEFAULT_MAX_SEALED_CONTEXT_BYTES,
    DEFAULT_PRIVATE_SUSPEND_TIMEOUT_MS, EffectiveAgentPlane, EffectiveResourceSummary,
    EndpointSpec, EventClassification, ExclusiveEventMatch, ExternalStore, FilesystemSelector,
    FsMoveClassification, HttpClassification, HttpSelector, LegacyIfcMigration,
    MAX_PRIVATE_SUSPEND_TIMEOUT_MS, MIN_PRIVATE_SUSPEND_TIMEOUT_MS, McpSelector, NetworkSelector,
    PeerEndpoint, Principal, RegistryConfig, RegistryWarning, ResolvedRoleSet,
    ResourceClassification, ResourceRegistryEntry, ResourceTags, RoleGraph, RuntimeControlsConfig,
    StoreOp, TypedChannel, WARN_EXCLUSIVE_RESOURCE_WITHOUT_PRIVATE_AGENT,
    WARN_UNDECLARED_AGENT_ROLE, WorldClassifier, is_wildcard_agent_id,
    parse_and_validate_resource_tags, parse_legacy_ifc_toml,
};
pub use sealing::{
    PRIVATE_SEAL_BODY_LIMIT_BYTES, SealedArchiveEntry, SealedContextArchiveV1, ServerWrappedSeal,
    WipeDirectoryReport, ZeroizingKey256, encode_seal_data_aad, encode_seal_wrap_aad,
    normalize_and_verify_nofollow_dir, restore_sealed_directory_aes256_gcm,
    seal_directory_aes256_gcm, unwrap_data_key_aes256_gcm, verify_directory_empty,
    wipe_and_verify_directory, wrap_data_key_aes256_gcm,
};
pub use taint::{
    DEFAULT_MAX_OBJECTS, DEFAULT_MAX_TASK_TTL_SECS, DEFAULT_SPREAD_ALERT_THRESHOLD,
    ExternalStoreRule, McpServerRule, PeerRule, SourceRule, TaintLabel, TypedChannelRule,
    project_label_class, project_label_classes, tag_matches,
};
pub use wire::{
    AdvanceEpochRequest, AdvanceEpochResponse, AgentExecutionState, AgentRestriction,
    AgentRestrictionSource, AgentRoleBinding, AgentRolesResponse, AgentSummary, AgentsQuery,
    AgentsResponse, ApiError, ApplyBundlePolicyDocument, ApplyBundleRequest, ApplyBundleResponse,
    AuditDecisionsQuery,
    AuditDecisionsResponse, AuditDelegationInfo, AuditStreamQuery, AuditTaintInfo, BundleApplyMode,
    ClosePrivateSessionRequest, ClosePrivateSessionResponse, CloseTaskRequest, CloseTaskResponse,
    CompletionsQuery, CompletionsResponse, CompletionsStreamQuery, CreateKeyRequest,
    CreateKeyResponse, CreateTokenRequest, CreateTokenResponse, DecideRequest, DecideResponse,
    DecisionAuditRecord, DecisionKind, DeclassifyRequest, DeclassifyResponse,
    DeleteGroupScopedSetsResponse, DeleteMcpSchemaResponse, DeletePolicyDocumentResponse,
    DeleteRegistryItemResponse, DeleteResourceGroupResponse, DeleteRoleResponse, DocumentSpan,
    ERR_FORBIDDEN, ERR_PAYLOAD_TOO_LARGE, ERR_UNAUTHORIZED, ERR_UNSUPPORTED_MEDIA_TYPE,
    EndorseRequest, EndorseResponse, EnterPrivateRequest, EnterPrivateResponse, ErrorBody,
    EventRecordItem, EventsQuery, EventsResponse, FileCompletionRecord, FileObjectMeta,
    FileReviewStatus, GetPoliciesResponse, GetRegistryResponse, GroupScopedSetsResponse,
    GroupSummary, GroupsResponse, HealthResponse, HeartbeatControlDirective, HeartbeatRequest,
    HeartbeatResponse, IssueApprovalRequest, IssueApprovalResponse, IssueDelegationRequest,
    IssueDelegationResponse, KeyInfo, LaggedEvent, ListKeysResponse, ListMcpSchemasResponse,
    ListPolicyDocumentsResponse, ListResourceGroupsResponse, ListRolesResponse, ListTokensResponse,
    McpSchemaEntry, MetricsResponse, OperationLifecycleState, OperationTraceResponse,
    PatchCompletionStatusRequest, PolicyBindings, PolicyDocumentDetail, PolicyDocumentSummary,
    PolicyHistoryResponse, PolicyHistorySummary, PolicyHistoryVersionResponse, PolicyLayer,
    PolicyReplayDiff, PolicyReplayDiffSample, PolicyRuleInfo, PrincipalTaintSummary,
    PrivatePlaneStatusResponse, PutGroupScopedSetsRequest, PutMcpSchemaRequest,
    PutMcpSchemaResponse, PutPoliciesRequest, PutPoliciesResponse, PutPolicyDocumentResponse,
    PutRegistryRequest, PutRegistryResponse, PutRegistryRoleResponse, QuarantineAgentRequest,
    QuarantineAgentResponse, RecordRequest, RecordResponse, RegistryDeleteQuery, ReleaseAuditItem,
    RequestEnvelope, ResetAgentRiskResponse, ResourceGroup, ResourceMatcher, ResourceMatcherKind,
    RevertPrivateRequest, RevertPrivateResponse, RevokeKeyResponse, RevokeTokenResponse,
    RoleSummary, RollbackPolicyRequest, RollbackPolicyResponse, SchemaResponse, ScopedPair,
    ScopedSetRule, SealPrivateContextRequest, SealPrivateContextResponse, SealSubmissionPayload,
    SetAgentRolesRequest, SweepPrivateVolumeRequest, TaintAlert, TaintStateQuery,
    TaintStateResponse, TogglePolicyDocumentRequest, TokenInfo, UnwrappedSealPayload,
    UpdateCompletionStatusRequest, UpsertPolicyDocumentRequest, UpsertRegistryAgentRequest,
    UpsertRegistryResourceRequest, UpsertRegistryRoleRequest, UpsertResourceGroupRequest,
    UpsertRoleRequest, ValidatePolicyDocumentRequest, ValidatePolicyRequest,
    ValidatePolicyResponse, VerificationBundleResponse, WipeAttestation, WorkspacePlaneMode,
    error_code,
};
