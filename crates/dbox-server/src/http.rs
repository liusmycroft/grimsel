use std::collections::{HashSet, VecDeque};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, JsonRejection, PathRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use dbox_proto::{
    AdvanceEpochRequest, AdvanceEpochResponse, AgentRegistryEntry, AgentRolesResponse, AgentsQuery,
    AgentsResponse, ApiError, ApplyBundleRequest, ApplyBundleResponse, AuditDecisionsQuery,
    AuditDecisionsResponse, AuditStreamQuery, ClosePrivateSessionRequest,
    ClosePrivateSessionResponse, CloseTaskRequest, CloseTaskResponse, CompletionsQuery,
    CompletionsResponse, CompletionsStreamQuery, CreateKeyRequest, CreateKeyResponse,
    CreateTokenRequest, CreateTokenResponse, DecideRequest, DecideResponse, DecisionKind,
    DeclassifyRequest, DeclassifyResponse, DeleteGroupScopedSetsResponse, DeleteMcpSchemaResponse,
    DeletePolicyDocumentResponse, DeleteRegistryItemResponse, DeleteResourceGroupResponse,
    DeleteRoleResponse, ERR_FORBIDDEN, ERR_PAYLOAD_TOO_LARGE, ERR_UNAUTHORIZED,
    ERR_UNSUPPORTED_MEDIA_TYPE, EffectiveAgentPlane, EndorseRequest, EndorseResponse,
    EnterPrivateRequest, EnterPrivateResponse, EventsQuery, EventsResponse, FileCompletionRecord,
    GetPoliciesResponse, GetRegistryResponse, GroupScopedSetsResponse, GroupsResponse,
    HealthResponse, HeartbeatRequest, HeartbeatResponse, IssueApprovalRequest,
    IssueApprovalResponse, IssueDelegationRequest, IssueDelegationResponse, LaggedEvent,
    ListKeysResponse, ListMcpSchemasResponse, ListPolicyDocumentsResponse,
    ListResourceGroupsResponse, ListRolesResponse, ListTokensResponse, MetricsResponse,
    NodeIdentity, OperationTraceResponse, PRIVATE_SEAL_BODY_LIMIT_BYTES,
    PatchCompletionStatusRequest, PolicyDocumentDetail, PolicyHistoryResponse,
    PolicyHistoryVersionResponse, PrivatePlaneStatusResponse, PutGroupScopedSetsRequest,
    PutMcpSchemaRequest, PutMcpSchemaResponse, PutPoliciesRequest, PutPoliciesResponse,
    PutPolicyDocumentResponse, PutRegistryRequest, PutRegistryResponse, PutRegistryRoleResponse,
    QuarantineAgentRequest, QuarantineAgentResponse, RecordRequest, RecordResponse,
    RegistryDeleteQuery, ResetAgentRiskResponse, ResourceGroup, ResourceRegistryEntry,
    RevertPrivateRequest, RevertPrivateResponse, RevokeKeyResponse, RevokeTokenResponse,
    RoleSummary, RollbackPolicyRequest, RollbackPolicyResponse, SchemaResponse,
    SealPrivateContextRequest, SealPrivateContextResponse, SetAgentRolesRequest,
    SweepPrivateVolumeRequest, TaintStateQuery, TaintStateResponse, TogglePolicyDocumentRequest,
    UpsertPolicyDocumentRequest, UpsertRegistryAgentRequest, UpsertRegistryResourceRequest,
    UpsertRegistryRoleRequest, UpsertResourceGroupRequest, UpsertRoleRequest,
    ValidatePolicyDocumentRequest, ValidatePolicyRequest, ValidatePolicyResponse,
    VerificationBundleResponse, error_code,
};
use futures_util::stream::{self, Stream};
use tokio::sync::broadcast;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::pdp::PdpService;
use crate::registry::DynamicTokenAuth;

const EVENT_BODY_LIMIT: usize = 64 * 1024;
const POLICY_BODY_LIMIT: usize = 512 * 1024;
const MAX_SSE_BACKFILL_RECORDS: usize = 4096;

/// Identity bound to a scoped node Bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedToken {
    /// Bearer token secret.
    pub token: String,
    /// Bound agent principal ID (`Box::Agent`).
    pub agent_id: String,
    /// Bound group/resource ID (`Box::Resource`).
    pub group_id: String,
}

/// Optional Bearer authentication configuration (`Admin Key` + static per-agent `Agent Key`s).
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    /// Bearer `Admin Key` required for administrative routes (`PUT /v1/policies`, `/v1/registry*`,
    /// `/v1/keys*`, `/v1/approvals`, `/v1/verification/bundle`); also accepted on agent routes.
    pub admin_token: Option<String>,
    /// Static per-agent `Agent Key` entries bound to a fixed `(agent_id, workspace_id)` identity.
    pub scoped_tokens: Vec<ScopedToken>,
}

/// Optional HTTP transport middleware settings (such as CORS allowed origins).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpOptions {
    /// Allowed browser CORS origins (use `["*"]` to allow any origin; empty disables CORS headers).
    pub cors_allow_origins: Vec<String>,
}

impl HttpOptions {
    /// Validates configured CORS origins as syntactically valid HTTP header values (or `"*"`).
    pub fn validate(&self) -> Result<(), String> {
        for origin in &self.cors_allow_origins {
            let trimmed = origin.trim();
            if trimmed.is_empty() {
                return Err("CORS origin must not be empty".to_string());
            }
            if trimmed != "*" && HeaderValue::from_str(trimmed).is_err() {
                return Err(format!("invalid CORS origin `{trimmed}`"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
enum CallerIdentity {
    Unauthenticated,
    Admin,
    Scoped {
        identity: NodeIdentity,
        require_delegation: bool,
        roles: Vec<String>,
    },
}

impl CallerIdentity {
    fn into_bound(self) -> Option<NodeIdentity> {
        match self {
            Self::Unauthenticated | Self::Admin => None,
            Self::Scoped { identity, .. } => Some(identity),
        }
    }

    fn into_bound_and_roles(self) -> (Option<NodeIdentity>, Option<Vec<String>>) {
        match self {
            Self::Unauthenticated | Self::Admin => (None, None),
            Self::Scoped {
                identity, roles, ..
            } => {
                let bound_roles = (!roles.is_empty()).then_some(roles);
                (Some(identity), bound_roles)
            }
        }
    }

    fn is_admin(&self) -> bool {
        matches!(self, Self::Admin)
    }

    fn requires_delegation(&self) -> bool {
        match self {
            Self::Unauthenticated | Self::Admin => false,
            Self::Scoped {
                require_delegation, ..
            } => *require_delegation,
        }
    }

    /// Explicit caller authorization matrix for applying digest-bound `explicitly_declassified`
    /// payload overrides on `agent:message` / `agent:handoff` across both `POST /v1/decide` and
    /// `POST /v1/record`:
    ///
    /// | Caller | Auth Enabled? | `POST /v1/decide` | `POST /v1/record` | Notes |
    /// |---|---|---|---|---|
    /// | `Scoped` (Agent Key) | Yes | Allowed (own bound agent only) | Allowed (own bound agent only) | Cross-agent impersonation is rejected with `403 FORBIDDEN`. |
    /// | `Admin` (Admin Key) | Yes | Allowed | Allowed | Trusted control-plane / proxy identity; still requires a prior T4-verified `ObjectKey::Message(content_sha256)` declassification record. |
    /// | `Unauthenticated` | No (auth disabled) | Allowed | Allowed | Only reachable when zero admin/agent keys exist; when auth is enabled, unauthenticated callers receive `401 UNAUTHORIZED` prior to handler dispatch. |
    ///
    /// In every allowed mode, only confidentiality labels previously removed by a T4-verified
    /// `POST /v1/taint/declassify` for the exact `content_sha256` are overridden; sender integrity
    /// defect labels (`payload_integ`) are always preserved.
    fn allows_message_declass_override(&self) -> bool {
        matches!(
            self,
            Self::Unauthenticated | Self::Admin | Self::Scoped { .. }
        )
    }
}

impl AuthConfig {
    /// Returns `true` when any Bearer key (`Admin Key` or static `Agent Key`) is configured.
    pub fn is_enabled(&self) -> bool {
        self.admin_token.is_some() || !self.scoped_tokens.is_empty()
    }

    /// Validates key secrets (non-empty visible ASCII `0x21..=0x7e`), agent identities,
    /// uniqueness across scopes, and that `admin_token` is set whenever `scoped_tokens` is configured.
    pub fn validate(&self) -> Result<(), String> {
        if self.admin_token.is_none() && !self.scoped_tokens.is_empty() {
            return Err(
                "agent key authentication requires an Admin Key to be configured; \
                 refusing to leave administrative routes unprotected"
                    .to_string(),
            );
        }

        if let Some(admin_token) = self.admin_token.as_deref() {
            validate_token_secret(admin_token, "admin_key")?;
        }

        let mut seen_scoped: HashSet<&str> = HashSet::with_capacity(self.scoped_tokens.len());
        for (idx, scoped) in self.scoped_tokens.iter().enumerate() {
            validate_token_secret(&scoped.token, &format!("agent_keys[{idx}].token"))?;
            validate_identity_field(&scoped.agent_id, &format!("agent_keys[{idx}].agent_id"))?;
            validate_identity_field(&scoped.group_id, &format!("agent_keys[{idx}].workspace_id"))?;

            if self.admin_token.as_deref() == Some(scoped.token.as_str()) {
                return Err(format!(
                    "agent_keys[{idx}] secret must not collide with admin_key"
                ));
            }
            if !seen_scoped.insert(scoped.token.as_str()) {
                return Err(format!("duplicate agent key at agent_keys[{idx}]"));
            }
        }

        Ok(())
    }

    fn authorize_admin(&self, headers: &HeaderMap, service: &PdpService) -> Result<(), HttpError> {
        let Some(expected) = self.admin_token.as_deref() else {
            if !self.scoped_tokens.is_empty() || service.has_dynamic_tokens() {
                return Err(HttpError(ApiError::new(
                    ERR_FORBIDDEN,
                    "admin endpoint disabled: agent keys are configured without an admin key",
                )));
            }
            if headers.contains_key(AUTHORIZATION) {
                eprintln!(
                    "dbox-server: warning: received Authorization header on admin endpoint while authentication is disabled"
                );
            }
            return Ok(());
        };
        let token = extract_bearer_token(headers).ok_or_else(|| {
            HttpError(ApiError::new(
                ERR_UNAUTHORIZED,
                "missing or malformed Bearer token",
            ))
        })?;
        if constant_time_eq(token.as_bytes(), expected.as_bytes()) {
            Ok(())
        } else {
            Err(HttpError(ApiError::new(ERR_FORBIDDEN, "invalid admin key")))
        }
    }

    fn authorize_node(
        &self,
        headers: &HeaderMap,
        service: &PdpService,
    ) -> Result<CallerIdentity, HttpError> {
        let auth_enabled = self.is_enabled() || service.has_dynamic_tokens();
        let has_auth_header = headers.contains_key(AUTHORIZATION);
        if !auth_enabled && !has_auth_header {
            return Ok(CallerIdentity::Unauthenticated);
        }
        let token = extract_bearer_token(headers).ok_or_else(|| {
            HttpError(ApiError::new(
                ERR_UNAUTHORIZED,
                "missing or malformed Bearer token",
            ))
        })?;
        let token_bytes = token.as_bytes();
        let matches_admin = self
            .admin_token
            .as_deref()
            .is_some_and(|admin| constant_time_eq(token_bytes, admin.as_bytes()));

        let mut matched_scoped_idx = None;
        for (idx, scoped) in self.scoped_tokens.iter().enumerate() {
            let matches_scoped = constant_time_eq(token_bytes, scoped.token.as_bytes());
            if matches_scoped && matched_scoped_idx.is_none() {
                matched_scoped_idx = Some(idx);
            }
        }

        if matches_admin {
            Ok(CallerIdentity::Admin)
        } else if let Some(idx) = matched_scoped_idx {
            let scoped = &self.scoped_tokens[idx];
            Ok(CallerIdentity::Scoped {
                identity: NodeIdentity::new(&scoped.agent_id, &scoped.group_id),
                require_delegation: false,
                roles: Vec::new(),
            })
        } else {
            match service.authenticate_dynamic_token(token) {
                DynamicTokenAuth::Valid {
                    identity,
                    require_delegation,
                    roles,
                } => Ok(CallerIdentity::Scoped {
                    identity,
                    require_delegation,
                    roles,
                }),
                DynamicTokenAuth::RevokedOrExpired(reason) => {
                    Err(HttpError(ApiError::new(ERR_UNAUTHORIZED, reason)))
                }
                DynamicTokenAuth::NotFound => Err(HttpError(ApiError::new(
                    ERR_FORBIDDEN,
                    "invalid agent or admin key",
                ))),
            }
        }
    }
}

fn is_valid_token_secret(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn validate_token_secret(token: &str, label: &str) -> Result<(), String> {
    if !is_valid_token_secret(token) {
        return Err(format!(
            "invalid {label}: must be non-empty visible ASCII (0x21..=0x7e)"
        ));
    }
    Ok(())
}

fn validate_identity_field(value: &str, label: &str) -> Result<(), String> {
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "invalid {label}: must be non-empty and must not contain whitespace or control characters"
        ));
    }
    Ok(())
}

#[derive(Clone)]
struct AppState {
    service: Arc<PdpService>,
    auth: Arc<AuthConfig>,
}

struct AdminAuth;
struct NodeAuth(CallerIdentity);

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = HttpError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        state.auth.authorize_admin(&parts.headers, &state.service)?;
        Ok(Self)
    }
}

impl FromRequestParts<AppState> for NodeAuth {
    type Rejection = HttpError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let caller = state.auth.authorize_node(&parts.headers, &state.service)?;
        Ok(Self(caller))
    }
}

/// Builds the PDP HTTP [`Router`] without Bearer authentication.
pub fn build_router(service: Arc<PdpService>) -> Router {
    build_router_with_options(service, AuthConfig::default(), HttpOptions::default())
}

/// Builds the PDP HTTP [`Router`] with Bearer token authentication and per-endpoint body limits.
pub fn build_router_with_auth(service: Arc<PdpService>, auth: AuthConfig) -> Router {
    build_router_with_options(service, auth, HttpOptions::default())
}

/// Builds the PDP HTTP [`Router`] with Bearer authentication, body limits, and optional CORS.
pub fn build_router_with_options(
    service: Arc<PdpService>,
    auth: AuthConfig,
    options: HttpOptions,
) -> Router {
    let state = AppState {
        service,
        auth: Arc::new(auth),
    };
    let router = Router::new()
        .route("/v1/health", get(health_handler))
        .route("/v1/metrics", get(metrics_handler))
        .route("/v1/schema", get(schema_handler))
        .route("/v1/schema/mcp", get(list_mcp_schemas_handler))
        .route(
            "/v1/schema/mcp/{server}",
            put(put_mcp_schema_handler)
                .delete(delete_mcp_schema_handler)
                .layer(DefaultBodyLimit::max(POLICY_BODY_LIMIT)),
        )
        .route("/v1/verification/bundle", get(verification_bundle_handler))
        .route(
            "/v1/bundles/apply",
            post(apply_bundle_handler).layer(DefaultBodyLimit::max(POLICY_BODY_LIMIT)),
        )
        .route(
            "/v1/registry",
            get(get_registry_handler)
                .put(put_registry_handler)
                .layer(DefaultBodyLimit::max(POLICY_BODY_LIMIT)),
        )
        .route(
            "/v1/registry/agents",
            get(list_registry_agents_handler)
                .post(post_registry_agent_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/registry/agents/{id}",
            put(put_registry_agent_handler)
                .delete(delete_registry_agent_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/registry/resources",
            get(list_registry_resources_handler)
                .post(post_registry_resource_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/registry/resources/{id}",
            put(put_registry_resource_handler)
                .delete(delete_registry_resource_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/registry/roles", get(list_roles_handler))
        .route(
            "/v1/registry/roles/{id}",
            put(put_registry_role_handler)
                .delete(delete_registry_role_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/registry/rollback",
            post(rollback_registry_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/operations/completions", get(list_completions_handler))
        .route(
            "/v1/operations/completions/stream",
            get(completions_stream_handler),
        )
        .route(
            "/v1/operations/completions/{completion_id}/status",
            patch(patch_completion_status_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/operations/{request_id}", get(operation_trace_handler))
        .route(
            "/v1/policies",
            get(get_policies_handler)
                .put(put_policies_handler)
                .layer(DefaultBodyLimit::max(POLICY_BODY_LIMIT)),
        )
        .route(
            "/v1/policies/validate",
            post(validate_policies_handler).layer(DefaultBodyLimit::max(POLICY_BODY_LIMIT)),
        )
        .route("/v1/policies/history", get(policy_history_handler))
        .route(
            "/v1/policies/history/{generation}",
            get(policy_history_version_handler),
        )
        .route(
            "/v1/policies/rollback",
            post(rollback_policies_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/policies/documents", get(list_policy_documents_handler))
        .route(
            "/v1/policies/documents/validate",
            post(validate_policy_document_handler).layer(DefaultBodyLimit::max(POLICY_BODY_LIMIT)),
        )
        .route(
            "/v1/policies/documents/{doc_id}",
            get(get_policy_document_handler)
                .put(upsert_policy_document_handler)
                .delete(delete_policy_document_handler)
                .layer(DefaultBodyLimit::max(POLICY_BODY_LIMIT)),
        )
        .route(
            "/v1/policies/documents/{doc_id}/enabled",
            patch(toggle_policy_document_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/roles", get(list_roles_handler))
        .route(
            "/v1/roles/{role_id}",
            put(upsert_role_handler)
                .delete(delete_role_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/agents/{agent_id}/roles",
            get(get_agent_roles_handler)
                .put(set_agent_roles_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/resources/groups", get(list_resource_groups_handler))
        .route(
            "/v1/resources/groups/{group_id}",
            get(get_resource_group_handler)
                .put(upsert_resource_group_handler)
                .delete(delete_resource_group_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/decide",
            post(decide_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/record",
            post(record_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/events", get(events_handler))
        .route("/v1/audit/decisions", get(audit_decisions_handler))
        .route("/v1/audit/stream", get(audit_stream_handler))
        .route(
            "/v1/agents/heartbeat",
            post(heartbeat_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/agents", get(list_agents_handler))
        .route("/v1/groups", get(list_groups_handler))
        .route(
            "/v1/groups/{group_id}/scoped-sets",
            get(get_group_scoped_sets_handler)
                .put(put_group_scoped_sets_handler)
                .delete(delete_group_scoped_sets_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/keys",
            get(list_keys_handler)
                .post(create_key_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/keys/{key_id}", delete(revoke_key_handler))
        .route("/v1/keys/{key_id}/revoke", post(revoke_key_handler))
        .route(
            "/v1/tokens",
            get(list_tokens_handler)
                .post(create_token_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/tokens/{token_id}", delete(revoke_token_handler))
        .route("/v1/tokens/{token_id}/revoke", post(revoke_token_handler))
        .route(
            "/v1/delegate/root",
            post(issue_delegation_root_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/task/{task_id}/close",
            post(close_task_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/agent/{agent_id}/epoch",
            post(advance_epoch_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/agent/{agent_id}/quarantine",
            post(quarantine_agent_handler)
                .delete(unquarantine_agent_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/agent/{agent_id}/risk/reset",
            post(reset_agent_risk_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/approvals",
            post(issue_approval_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/taint/approval",
            post(issue_approval_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/taint/declassify",
            post(declassify_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/taint/endorse",
            post(endorse_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/taint/state", get(taint_state_handler))
        .route(
            "/v1/workspaces/{workspace_id}/private/status",
            get(private_status_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/workspaces/{workspace_id}/private/enter",
            post(private_enter_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/workspaces/{workspace_id}/private/seal",
            post(private_seal_handler)
                .layer(DefaultBodyLimit::max(PRIVATE_SEAL_BODY_LIMIT_BYTES)),
        )
        .route(
            "/v1/workspaces/{workspace_id}/private/revert",
            post(private_revert_handler)
                .layer(DefaultBodyLimit::max(PRIVATE_SEAL_BODY_LIMIT_BYTES)),
        )
        .route(
            "/v1/workspaces/{workspace_id}/private/sweep",
            post(private_sweep_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/workspaces/{workspace_id}/private/close",
            post(private_close_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .with_state(state);

    if let Some(cors) = build_cors_layer(&options.cors_allow_origins) {
        router.layer(cors)
    } else {
        router
    }
}

fn build_cors_layer(origins: &[String]) -> Option<CorsLayer> {
    let cleaned: Vec<&str> = origins
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let allow_origin = if cleaned.contains(&"*") {
        AllowOrigin::any()
    } else {
        let parsed: Vec<HeaderValue> = cleaned
            .into_iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        if parsed.is_empty() {
            return None;
        }
        AllowOrigin::list(parsed)
    };
    Some(
        CorsLayer::new()
            .allow_origin(allow_origin)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers([
                AUTHORIZATION,
                CONTENT_TYPE,
                ACCEPT,
                HeaderName::from_static("last-event-id"),
            ]),
    )
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let raw = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || !is_valid_token_secret(token) {
        return None;
    }
    Some(token)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = usize::from(a.get(i).copied().unwrap_or(0));
        let bb = usize::from(b.get(i).copied().unwrap_or(0));
        diff |= ba ^ bb;
    }
    std::hint::black_box(diff) == 0
}

fn map_json_rejection(err: JsonRejection, default_code: &'static str, label: &str) -> HttpError {
    match err.status() {
        StatusCode::PAYLOAD_TOO_LARGE => HttpError(ApiError::new(
            ERR_PAYLOAD_TOO_LARGE,
            format!("{label} exceeds body size limit: {err}"),
        )),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => HttpError(ApiError::new(
            ERR_UNSUPPORTED_MEDIA_TYPE,
            format!("{label} requires `Content-Type: application/json`: {err}"),
        )),
        _ => HttpError(ApiError::new(
            default_code,
            format!("invalid {label} JSON: {err}"),
        )),
    }
}

fn extract_path_string(
    path: Result<Path<String>, PathRejection>,
    label: &str,
) -> Result<String, HttpError> {
    path.map(|Path(val)| val).map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid {label} path parameter: {err}"),
        ))
    })
}

fn parse_last_event_id(headers: &HeaderMap) -> Result<Option<u64>, HttpError> {
    let Some(raw) = headers.get("last-event-id") else {
        return Ok(None);
    };
    let text = raw.to_str().map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid Last-Event-ID header: {err}"),
        ))
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed.parse::<u64>().map(Some).map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid Last-Event-ID `{trimmed}`: expected unsigned integer ({err})"),
        ))
    })
}

struct HttpError(ApiError);

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self.0)).into_response()
    }
}

async fn run_blocking<T, F>(f: F) -> Result<T, HttpError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| {
            HttpError(ApiError::new(
                error_code::INTERNAL_ERROR,
                format!("blocking task failed: {err}"),
            ))
        })?
        .map_err(HttpError)
}

async fn health_handler(
    State(state): State<AppState>,
) -> Result<(StatusCode, Json<HealthResponse>), HttpError> {
    // unauthenticated health check uses lightweight atomic snapshot without locking shards
    // or triggering synchronous log pruning.
    let (is_ok, resp) = state.service.health_fast();
    let status = if is_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    Ok((status, Json(resp)))
}

async fn get_policies_handler(
    _auth: NodeAuth,
    State(state): State<AppState>,
) -> Result<Json<GetPoliciesResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.get_policies())).await?;
    Ok(Json(resp))
}

async fn put_policies_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<PutPoliciesRequest>, JsonRejection>,
) -> Result<Json<PutPoliciesResponse>, HttpError> {
    let Json(req) = payload
        .map_err(|err| map_json_rejection(err, error_code::POLICY_PARSE_ERROR, "policy request"))?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.put_policies_with_options(req)).await?;
    Ok(Json(resp))
}

async fn validate_policies_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<ValidatePolicyRequest>, JsonRejection>,
) -> Result<Json<ValidatePolicyResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::POLICY_PARSE_ERROR,
            "policy validate request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.validate_policies(req)).await?;
    Ok(Json(resp))
}

async fn policy_history_handler(
    _auth: NodeAuth,
    State(state): State<AppState>,
) -> Result<Json<PolicyHistoryResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.policy_history())).await?;
    Ok(Json(resp))
}

async fn policy_history_version_handler(
    _auth: NodeAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<PolicyHistoryVersionResponse>, HttpError> {
    let raw = extract_path_string(path, "policy generation")?;
    let generation = raw.parse::<u64>().map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid policy generation `{raw}`: expected unsigned integer ({err})"),
        ))
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.policy_history_version(generation)).await?;
    Ok(Json(resp))
}

async fn rollback_policies_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<RollbackPolicyRequest>, JsonRejection>,
) -> Result<Json<RollbackPolicyResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "policy rollback request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.rollback_policies(req)).await?;
    Ok(Json(resp))
}

#[derive(Debug, Default, serde::Deserialize)]
struct DeletePolicyDocumentQuery {
    #[serde(default)]
    expected_generation: Option<u64>,
    #[serde(default)]
    author: Option<String>,
    #[serde(default)]
    comment: Option<String>,
}

async fn list_policy_documents_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<ListPolicyDocumentsResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.list_policy_documents())).await?;
    Ok(Json(resp))
}

async fn get_policy_document_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<PolicyDocumentDetail>, HttpError> {
    let doc_id = extract_path_string(path, "doc_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.get_policy_document(&doc_id)).await?;
    Ok(Json(resp))
}

async fn upsert_policy_document_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<UpsertPolicyDocumentRequest>, JsonRejection>,
) -> Result<Json<PutPolicyDocumentResponse>, HttpError> {
    let doc_id = extract_path_string(path, "doc_id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::POLICY_PARSE_ERROR,
            "policy document request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.upsert_policy_document(&doc_id, req)).await?;
    Ok(Json(resp))
}

async fn toggle_policy_document_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<TogglePolicyDocumentRequest>, JsonRejection>,
) -> Result<Json<PutPolicyDocumentResponse>, HttpError> {
    let doc_id = extract_path_string(path, "doc_id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "toggle policy document request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.toggle_policy_document(&doc_id, req)).await?;
    Ok(Json(resp))
}

async fn delete_policy_document_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<DeletePolicyDocumentQuery>, QueryRejection>,
) -> Result<Json<DeletePolicyDocumentResponse>, HttpError> {
    let doc_id = extract_path_string(path, "doc_id")?;
    let Query(q) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid delete policy document query: {err}"),
        ))
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || {
        service.delete_policy_document(&doc_id, q.expected_generation, q.author, q.comment)
    })
    .await?;
    Ok(Json(resp))
}

async fn validate_policy_document_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<ValidatePolicyDocumentRequest>, JsonRejection>,
) -> Result<Json<ValidatePolicyResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::POLICY_PARSE_ERROR,
            "policy document validate request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.validate_policy_document(req)).await?;
    Ok(Json(resp))
}

async fn list_roles_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<ListRolesResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.list_roles())).await?;
    Ok(Json(resp))
}

async fn upsert_role_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<UpsertRoleRequest>, JsonRejection>,
) -> Result<Json<RoleSummary>, HttpError> {
    let role_id = extract_path_string(path, "role_id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "role upsert request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.upsert_role(&role_id, req)).await?;
    Ok(Json(resp))
}

async fn delete_role_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<DeleteRoleResponse>, HttpError> {
    let role_id = extract_path_string(path, "role_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.delete_role(&role_id)).await?;
    Ok(Json(resp))
}

async fn get_agent_roles_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<AgentRolesResponse>, HttpError> {
    let agent_id = extract_path_string(path, "agent_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.get_agent_roles(&agent_id)).await?;
    Ok(Json(resp))
}

async fn set_agent_roles_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<SetAgentRolesRequest>, JsonRejection>,
) -> Result<Json<AgentRolesResponse>, HttpError> {
    let agent_id = extract_path_string(path, "agent_id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "agent roles update request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.set_agent_roles(&agent_id, req)).await?;
    Ok(Json(resp))
}

async fn list_resource_groups_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<ListResourceGroupsResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.list_resource_groups())).await?;
    Ok(Json(resp))
}

async fn get_resource_group_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<ResourceGroup>, HttpError> {
    let group_id = extract_path_string(path, "group_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.get_resource_group(&group_id)).await?;
    Ok(Json(resp))
}

async fn upsert_resource_group_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<UpsertResourceGroupRequest>, JsonRejection>,
) -> Result<Json<ResourceGroup>, HttpError> {
    let group_id = extract_path_string(path, "group_id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "resource group upsert request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.upsert_resource_group(&group_id, req)).await?;
    Ok(Json(resp))
}

async fn delete_resource_group_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<DeleteResourceGroupResponse>, HttpError> {
    let group_id = extract_path_string(path, "group_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.delete_resource_group(&group_id)).await?;
    Ok(Json(resp))
}

async fn decide_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    payload: Result<Json<DecideRequest>, JsonRejection>,
) -> Result<Json<DecideResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(err, error_code::INVALID_EVENT_PAYLOAD, "decide request")
    })?;
    let service = Arc::clone(&state.service);
    let allow_message_declass_override = caller.allows_message_declass_override();
    let force_non_ambient = caller.requires_delegation();
    let (bound, token_roles) = caller.into_bound_and_roles();
    let resp = run_blocking(move || {
        service.decide_as_with_caller_options(
            req,
            bound.as_ref(),
            allow_message_declass_override,
            force_non_ambient,
            token_roles.as_deref(),
        )
    })
    .await?;
    Ok(Json(resp))
}

async fn record_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    payload: Result<Json<RecordRequest>, JsonRejection>,
) -> Result<Json<RecordResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(err, error_code::INVALID_EVENT_PAYLOAD, "record request")
    })?;
    let service = Arc::clone(&state.service);
    let allow_message_declass_override = caller.allows_message_declass_override();
    let force_non_ambient = caller.requires_delegation();
    let bound = caller.into_bound();
    let resp = run_blocking(move || {
        service.record_as_with_caller_options(
            req,
            bound.as_ref(),
            allow_message_declass_override,
            force_non_ambient,
        )
    })
    .await?;
    Ok(Json(resp))
}

/// Enforces the residency gate for non-private scoped callers in governed workspaces.
/// Returns `Ok(Some(bound))` when the caller must be self-restricted to its own agent records.
fn enforce_public_scoped_gate(
    service: &PdpService,
    caller: &CallerIdentity,
) -> Result<Option<NodeIdentity>, HttpError> {
    let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    else {
        return Ok(None);
    };
    if !service.is_governed_workspace(&bound.group_id) {
        return Ok(None);
    }
    if service.resolve_agent_plane(&bound.agent_id, &bound.group_id)
        == EffectiveAgentPlane::Private
    {
        return Ok(None);
    }
    if service.workspace_is_non_public_or_latched(&bound.group_id) {
        return Err(HttpError(ApiError::new(
            error_code::RESIDENCY_GATE_BLOCKED,
            format!(
                "workspace `{}` is not in PublicActive; NodeAuth access blocked",
                bound.group_id
            ),
        )));
    }
    Ok(Some(bound.clone()))
}

async fn events_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    query: Result<Query<EventsQuery>, QueryRejection>,
) -> Result<Json<EventsResponse>, HttpError> {
    let Query(mut q) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid events query: {err}"),
        ))
    })?;
    let public_scoped = enforce_public_scoped_gate(&state.service, &caller)?;
    if let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    {
        let requested = q.group_id.get_or_insert_with(|| bound.group_id.clone());
        if *requested != bound.group_id {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "Agent Key for workspace `{}` cannot query events for workspace `{requested}`",
                    bound.group_id
                ),
            )));
        }
        if let Some(ref pub_bound) = public_scoped {
            let req_agent = q.agent_id.get_or_insert_with(|| pub_bound.agent_id.clone());
            if *req_agent != pub_bound.agent_id {
                return Err(HttpError(ApiError::new(
                    ERR_FORBIDDEN,
                    format!(
                        "public Agent Key for `{}` cannot query events for agent `{req_agent}`",
                        pub_bound.agent_id
                    ),
                )));
            }
        }
    }
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || {
        let mut r = service.query_events(q)?;
        if public_scoped.is_some() {
            r.events.retain(|ev| !service.event_item_touches_exclusive(ev));
        }
        Ok(r)
    })
    .await?;
    Ok(Json(resp))
}

async fn audit_decisions_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    query: Result<Query<AuditDecisionsQuery>, QueryRejection>,
) -> Result<Json<AuditDecisionsResponse>, HttpError> {
    let Query(mut q) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid audit decisions query: {err}"),
        ))
    })?;
    let public_scoped = enforce_public_scoped_gate(&state.service, &caller)?;
    if let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    {
        let requested = q.group_id.get_or_insert_with(|| bound.group_id.clone());
        if *requested != bound.group_id {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "Agent Key for workspace `{}` cannot query audit decisions for workspace `{requested}`",
                    bound.group_id
                ),
            )));
        }
        if let Some(ref pub_bound) = public_scoped {
            let req_agent = q.agent_id.get_or_insert_with(|| pub_bound.agent_id.clone());
            if *req_agent != pub_bound.agent_id {
                return Err(HttpError(ApiError::new(
                    ERR_FORBIDDEN,
                    format!(
                        "public Agent Key for `{}` cannot query audit decisions for agent `{req_agent}`",
                        pub_bound.agent_id
                    ),
                )));
            }
        }
    }
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || {
        let mut r = service.query_audit_decisions(q)?;
        if public_scoped.is_some() {
            r.items
                .retain(|rec| !service.audit_record_touches_exclusive(rec));
        }
        Ok(r)
    })
    .await?;
    Ok(Json(resp))
}

async fn audit_stream_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<AuditStreamQuery>, QueryRejection>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, HttpError> {
    let Query(mut q) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid audit stream query: {err}"),
        ))
    })?;
    let decision_filter = match q.decision.as_deref() {
        None => None,
        Some("allow") => Some(DecisionKind::Allow),
        Some("deny") => Some(DecisionKind::Deny),
        Some(other) => {
            return Err(HttpError(ApiError::new(
                error_code::INVALID_QUERY,
                format!("invalid decision filter `{other}`; expected `allow` or `deny`"),
            )));
        }
    };
    let public_scoped = enforce_public_scoped_gate(&state.service, &caller)?;
    if let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    {
        let requested = q.group_id.get_or_insert_with(|| bound.group_id.clone());
        if *requested != bound.group_id {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "Agent Key for workspace `{}` cannot stream audit decisions for workspace `{requested}`",
                    bound.group_id
                ),
            )));
        }
        if let Some(ref pub_bound) = public_scoped {
            let req_agent = q.agent_id.get_or_insert_with(|| pub_bound.agent_id.clone());
            if *req_agent != pub_bound.agent_id {
                return Err(HttpError(ApiError::new(
                    ERR_FORBIDDEN,
                    format!(
                        "public Agent Key for `{}` cannot stream audit decisions for agent `{req_agent}`",
                        pub_bound.agent_id
                    ),
                )));
            }
        }
    }
    let header_last_id = parse_last_event_id(&headers)?;
    let resume_after_id = match (header_last_id, q.since_audit_id) {
        (Some(h), Some(q_id)) => Some(h.max(q_id)),
        (Some(h), None) => Some(h),
        (None, Some(q_id)) => Some(q_id),
        (None, None) => None,
    };

    // Subscribe BEFORE reading persisted backfill so records emitted during backfill
    // are never missed; duplicates are deduplicated via `last_sent_id`.
    let rx = state.service.subscribe_audit_stream();
    let group_filter = q.group_id;
    let agent_filter = q.agent_id;
    let public_ws_gate = public_scoped.as_ref().map(|b| b.group_id.clone());
    let (backlog, backfill_truncated, initial_last_id) = if let Some(since_id) = resume_after_id {
        let service = Arc::clone(&state.service);
        let group_for_query = group_filter.clone();
        let agent_for_query = agent_filter.clone();
        let filter_excl = public_ws_gate.is_some();
        let (records, truncated) = run_blocking(move || {
            let (mut recs, trunc) = service.audit_decisions_since(
                since_id,
                decision_filter,
                group_for_query.as_deref(),
                agent_for_query.as_deref(),
                MAX_SSE_BACKFILL_RECORDS,
            )?;
            if filter_excl {
                recs.retain(|rec| !service.audit_record_touches_exclusive(rec));
            }
            Ok((recs, trunc))
        })
        .await?;
        (VecDeque::from(records), truncated, since_id)
    } else {
        (VecDeque::new(), false, 0)
    };

    let svc_for_stream = Arc::clone(&state.service);
    let stream = stream::unfold(
        (false, backlog, backfill_truncated, rx, initial_last_id),
        move |(
            mut sent_preamble,
            mut backlog,
            mut backfill_truncated,
            mut rx,
            mut last_sent_id,
        )| {
            let group_filter = group_filter.clone();
            let agent_filter = agent_filter.clone();
            let public_ws_gate = public_ws_gate.clone();
            let svc = Arc::clone(&svc_for_stream);
            async move {
                if !sent_preamble {
                    sent_preamble = true;
                    return Some((
                        Ok::<SseEvent, Infallible>(SseEvent::default().comment("connected")),
                        (sent_preamble, backlog, backfill_truncated, rx, last_sent_id),
                    ));
                }
                loop {
                    if let Some(rec) = backlog.pop_front() {
                        last_sent_id = last_sent_id.max(rec.audit_id);
                        if public_ws_gate
                            .as_deref()
                            .is_some_and(|ws| svc.workspace_is_non_public_or_latched(ws))
                        {
                            continue;
                        }
                        if let Ok(ev) = SseEvent::default()
                            .event("decision")
                            .id(rec.audit_id.to_string())
                            .json_data(&rec)
                        {
                            return Some((
                                Ok::<SseEvent, Infallible>(ev),
                                (sent_preamble, backlog, backfill_truncated, rx, last_sent_id),
                            ));
                        }
                        continue;
                    }
                    if backfill_truncated {
                        backfill_truncated = false;
                        if public_ws_gate
                            .as_deref()
                            .is_some_and(|ws| svc.workspace_is_non_public_or_latched(ws))
                        {
                            continue;
                        }
                        let payload = serde_json::json!({
                            "skipped": 0,
                            "resync_required": true,
                            "last_audit_id": last_sent_id,
                        });
                        if let Ok(ev) = SseEvent::default().event("lagged").json_data(&payload) {
                            return Some((
                                Ok::<SseEvent, Infallible>(ev),
                                (sent_preamble, backlog, backfill_truncated, rx, last_sent_id),
                            ));
                        }
                    }
                    match rx.recv().await {
                        Ok(rec) => {
                            if rec.audit_id <= last_sent_id {
                                continue;
                            }
                            if decision_filter.is_some_and(|d| rec.decision != d) {
                                continue;
                            }
                            if group_filter.as_deref().is_some_and(|g| rec.group_id != g) {
                                continue;
                            }
                            if agent_filter.as_deref().is_some_and(|a| rec.agent_id != a) {
                                continue;
                            }
                            if let Some(ref ws) = public_ws_gate
                                && (svc.workspace_is_non_public_or_latched(ws)
                                    || svc.audit_record_touches_exclusive(&rec))
                            {
                                continue;
                            }
                            last_sent_id = rec.audit_id;
                            if let Ok(ev) = SseEvent::default()
                                .event("decision")
                                .id(rec.audit_id.to_string())
                                .json_data(&*rec)
                            {
                                return Some((
                                    Ok::<SseEvent, Infallible>(ev),
                                    (sent_preamble, backlog, backfill_truncated, rx, last_sent_id),
                                ));
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            if public_ws_gate
                                .as_deref()
                                .is_some_and(|ws| svc.workspace_is_non_public_or_latched(ws))
                            {
                                continue;
                            }
                            let payload = serde_json::json!({
                                "skipped": skipped,
                                "resync_required": true,
                                "last_audit_id": last_sent_id,
                            });
                            if let Ok(ev) = SseEvent::default().event("lagged").json_data(&payload)
                            {
                                return Some((
                                    Ok::<SseEvent, Infallible>(ev),
                                    (sent_preamble, backlog, backfill_truncated, rx, last_sent_id),
                                ));
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            }
        },
    );

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    ))
}

async fn heartbeat_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    payload: Result<Json<HeartbeatRequest>, JsonRejection>,
) -> Result<Json<HeartbeatResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(err, error_code::INVALID_EVENT_PAYLOAD, "heartbeat request")
    })?;
    let bound = caller.into_bound();
    let service = Arc::clone(&state.service);
    let (resp, late_check) = run_blocking(move || {
        service.record_heartbeat_with_late_check(req, bound.as_ref())
    })
    .await?;
    if let Some(check) = late_check {
        let svc = Arc::clone(&state.service);
        let now_unix_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos().min(i64::MAX as u128) as i64);
        let wait_ns = check.deadline_ns.saturating_sub(now_unix_ns).max(1) as u64;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_nanos(wait_ns)).await;
            let _ = tokio::task::spawn_blocking(move || {
                svc.check_late_external_suspend(check);
            })
            .await;
        });
    }
    Ok(Json(resp))
}

async fn list_agents_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    query: Result<Query<AgentsQuery>, QueryRejection>,
) -> Result<Json<AgentsResponse>, HttpError> {
    let Query(mut q) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid agents query: {err}"),
        ))
    })?;
    let public_scoped = enforce_public_scoped_gate(&state.service, &caller)?;
    if let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    {
        let requested = q.group_id.get_or_insert_with(|| bound.group_id.clone());
        if *requested != bound.group_id {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "Agent Key for workspace `{}` cannot query agents for workspace `{requested}`",
                    bound.group_id
                ),
            )));
        }
    }
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || {
        let mut r = service.list_agents(q)?;
        if let Some(ref pub_bound) = public_scoped {
            r.agents.retain(|a| a.agent_id == pub_bound.agent_id);
            r.online_count = r.agents.iter().filter(|a| a.status == "online").count();
            r.total = r.agents.len();
        }
        Ok(r)
    })
    .await?;
    Ok(Json(resp))
}

async fn list_groups_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<GroupsResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.list_groups())).await?;
    Ok(Json(resp))
}

async fn quarantine_agent_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<QuarantineAgentResponse>, HttpError> {
    let agent_id = extract_path_string(path, "agent_id")?;
    let bytes = body.map_err(|err| match err.status() {
        StatusCode::PAYLOAD_TOO_LARGE => HttpError(ApiError::new(
            ERR_PAYLOAD_TOO_LARGE,
            format!("quarantine request exceeds body size limit: {err}"),
        )),
        _ => HttpError(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid quarantine request body: {err}"),
        )),
    })?;
    let req: QuarantineAgentRequest = if bytes.is_empty() {
        QuarantineAgentRequest::default()
    } else {
        serde_json::from_slice(&bytes).map_err(|err| {
            HttpError(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!("invalid quarantine request JSON: {err}"),
            ))
        })?
    };
    let service = Arc::clone(&state.service);
    let resp =
        run_blocking(move || service.quarantine_agent_with_reason(&agent_id, req.reason)).await?;
    Ok(Json(resp))
}

async fn unquarantine_agent_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<QuarantineAgentResponse>, HttpError> {
    let agent_id = extract_path_string(path, "agent_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.unquarantine_agent(&agent_id)).await?;
    Ok(Json(resp))
}

async fn create_key_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<CreateKeyRequest>, JsonRejection>,
) -> Result<Json<CreateKeyResponse>, HttpError> {
    if state.auth.admin_token.is_none() {
        return Err(HttpError(ApiError::new(
            ERR_FORBIDDEN,
            "creating Agent Keys requires an Admin Key (--admin-key / GRIMSEL_ADMIN_KEY) to be configured",
        )));
    }
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(err, error_code::INVALID_EVENT_PAYLOAD, "create key request")
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.create_key(req)).await?;
    Ok(Json(resp))
}

async fn list_keys_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<ListKeysResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.list_keys())).await?;
    Ok(Json(resp))
}

async fn revoke_key_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<RevokeKeyResponse>, HttpError> {
    let key_id = extract_path_string(path, "key_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.revoke_key(&key_id)).await?;
    Ok(Json(resp))
}

async fn create_token_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<CreateTokenRequest>, JsonRejection>,
) -> Result<Json<CreateTokenResponse>, HttpError> {
    if state.auth.admin_token.is_none() {
        return Err(HttpError(ApiError::new(
            ERR_FORBIDDEN,
            "creating Agent Keys requires an Admin Key (--admin-key / GRIMSEL_ADMIN_KEY) to be configured",
        )));
    }
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "create token request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.create_token(req)).await?;
    Ok(Json(resp))
}

async fn list_tokens_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<ListTokensResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.list_tokens())).await?;
    Ok(Json(resp))
}

async fn revoke_token_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<RevokeTokenResponse>, HttpError> {
    let token_id = extract_path_string(path, "token_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.revoke_token(&token_id)).await?;
    Ok(Json(resp))
}

async fn metrics_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<MetricsResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.metrics_response())).await?;
    Ok(Json(resp))
}

async fn schema_handler(
    _auth: NodeAuth,
    State(state): State<AppState>,
) -> Result<Json<SchemaResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.export_schema())).await?;
    Ok(Json(resp))
}

async fn list_mcp_schemas_handler(
    _auth: NodeAuth,
    State(state): State<AppState>,
) -> Result<Json<ListMcpSchemasResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.list_mcp_schemas())).await?;
    Ok(Json(resp))
}

async fn put_mcp_schema_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<PutMcpSchemaRequest>, JsonRejection>,
) -> Result<Json<PutMcpSchemaResponse>, HttpError> {
    let server = extract_path_string(path, "server")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "put MCP schema request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.put_mcp_schema(&server, req)).await?;
    Ok(Json(resp))
}

#[derive(Debug, Default, serde::Deserialize)]
struct DeleteMcpSchemaQuery {
    #[serde(default)]
    expected_generation: Option<u64>,
}

async fn delete_mcp_schema_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    Query(query): Query<DeleteMcpSchemaQuery>,
) -> Result<Json<DeleteMcpSchemaResponse>, HttpError> {
    let server = extract_path_string(path, "server")?;
    let service = Arc::clone(&state.service);
    let resp =
        run_blocking(move || service.delete_mcp_schema(&server, query.expected_generation)).await?;
    Ok(Json(resp))
}

async fn get_group_scoped_sets_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<GroupScopedSetsResponse>, HttpError> {
    let group_id = extract_path_string(path, "group_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.get_group_scoped_sets(&group_id)).await?;
    Ok(Json(resp))
}

async fn put_group_scoped_sets_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<PutGroupScopedSetsRequest>, JsonRejection>,
) -> Result<Json<GroupScopedSetsResponse>, HttpError> {
    let group_id = extract_path_string(path, "group_id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "put group scoped-sets request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.put_group_scoped_sets(&group_id, req)).await?;
    Ok(Json(resp))
}

async fn delete_group_scoped_sets_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<DeleteGroupScopedSetsResponse>, HttpError> {
    let group_id = extract_path_string(path, "group_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.delete_group_scoped_sets(&group_id)).await?;
    Ok(Json(resp))
}

async fn issue_delegation_root_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<IssueDelegationRequest>, JsonRejection>,
) -> Result<Json<IssueDelegationResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "delegation root request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.issue_delegation_root(req)).await?;
    Ok(Json(resp))
}

async fn close_task_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<CloseTaskResponse>, HttpError> {
    let task_id = extract_path_string(path, "task_id")?;
    let bytes = body.map_err(|err| match err.status() {
        StatusCode::PAYLOAD_TOO_LARGE => HttpError(ApiError::new(
            ERR_PAYLOAD_TOO_LARGE,
            format!("close task request exceeds body size limit: {err}"),
        )),
        _ => HttpError(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid close task request body: {err}"),
        )),
    })?;
    let req: CloseTaskRequest = if bytes.is_empty() {
        CloseTaskRequest::default()
    } else {
        serde_json::from_slice(&bytes).map_err(|err| {
            HttpError(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!("invalid close task request JSON: {err}"),
            ))
        })?
    };
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || {
        service.close_task_with_parent(&task_id, req.parent_task_id.as_deref())
    })
    .await?;
    Ok(Json(resp))
}

async fn advance_epoch_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<AdvanceEpochRequest>, JsonRejection>,
) -> Result<Json<AdvanceEpochResponse>, HttpError> {
    let agent_id = extract_path_string(path, "agent_id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "advance epoch request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.advance_epoch(&agent_id, req)).await?;
    Ok(Json(resp))
}

async fn reset_agent_risk_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<ResetAgentRiskResponse>, HttpError> {
    let agent_id = extract_path_string(path, "agent_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.reset_agent_risk_score_only(&agent_id)).await?;
    Ok(Json(resp))
}

async fn issue_approval_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<IssueApprovalRequest>, JsonRejection>,
) -> Result<Json<IssueApprovalResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(err, error_code::INVALID_EVENT_PAYLOAD, "approval request")
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.issue_approval(req)).await?;
    Ok(Json(resp))
}

async fn declassify_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    payload: Result<Json<DeclassifyRequest>, JsonRejection>,
) -> Result<Json<DeclassifyResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(err, error_code::INVALID_EVENT_PAYLOAD, "declassify request")
    })?;
    let service = Arc::clone(&state.service);
    let is_admin_caller = caller.is_admin();
    let caller_requires_delegation = caller.requires_delegation();
    let (bound, key_roles) = caller.into_bound_and_roles();
    let (caller_agent, caller_ws) = match bound {
        Some(id) => (Some(id.agent_id), Some(id.group_id)),
        None => (None, None),
    };
    let resp = run_blocking(move || {
        service.declassify_with_caller_options(
            caller_agent.as_deref(),
            caller_ws.as_deref(),
            key_roles.as_deref(),
            caller_requires_delegation,
            is_admin_caller,
            req,
        )
    })
    .await?;
    Ok(Json(resp))
}

async fn endorse_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    payload: Result<Json<EndorseRequest>, JsonRejection>,
) -> Result<Json<EndorseResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(err, error_code::INVALID_EVENT_PAYLOAD, "endorse request")
    })?;
    let service = Arc::clone(&state.service);
    let is_admin_caller = caller.is_admin();
    let caller_requires_delegation = caller.requires_delegation();
    let (bound, key_roles) = caller.into_bound_and_roles();
    let (caller_agent, caller_ws) = match bound {
        Some(id) => (Some(id.agent_id), Some(id.group_id)),
        None => (None, None),
    };
    let resp = run_blocking(move || {
        service.endorse_with_caller_options(
            caller_agent.as_deref(),
            caller_ws.as_deref(),
            key_roles.as_deref(),
            caller_requires_delegation,
            is_admin_caller,
            req,
        )
    })
    .await?;
    Ok(Json(resp))
}

async fn verification_bundle_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<VerificationBundleResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.verification_bundle())).await?;
    Ok(Json(resp))
}

async fn apply_bundle_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<ApplyBundleRequest>, JsonRejection>,
) -> Result<Json<ApplyBundleResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "bundle apply request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.apply_bundle(req)).await?;
    Ok(Json(resp))
}

async fn get_registry_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<GetRegistryResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.get_registry())).await?;
    Ok(Json(resp))
}

async fn put_registry_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<PutRegistryRequest>, JsonRejection>,
) -> Result<Json<PutRegistryResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::REGISTRY_VALIDATION_ERROR,
            "registry update request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.put_registry(req)).await?;
    Ok(Json(resp))
}

/// `GET /v1/registry/agents` (v1 wire contract: returns a bare JSON array `AgentRegistryEntry[]`
/// for backward compatibility across existing CLI, plugin, and console consumers).
async fn list_registry_agents_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<Vec<AgentRegistryEntry>>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.list_registry_agents())).await?;
    Ok(Json(resp))
}

async fn post_registry_agent_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<UpsertRegistryAgentRequest>, JsonRejection>,
) -> Result<Json<PutRegistryResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::REGISTRY_VALIDATION_ERROR,
            "registry agent request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.upsert_registry_agent(None, req)).await?;
    Ok(Json(resp))
}

async fn put_registry_agent_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<UpsertRegistryAgentRequest>, JsonRejection>,
) -> Result<Json<PutRegistryResponse>, HttpError> {
    let id = extract_path_string(path, "agent id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::REGISTRY_VALIDATION_ERROR,
            "registry agent request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.upsert_registry_agent(Some(&id), req)).await?;
    Ok(Json(resp))
}

async fn delete_registry_agent_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<RegistryDeleteQuery>, QueryRejection>,
) -> Result<Json<DeleteRegistryItemResponse>, HttpError> {
    let id = extract_path_string(path, "agent id")?;
    let Query(opts) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid registry delete query: {err}"),
        ))
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.delete_registry_agent_with_options(&id, opts)).await?;
    Ok(Json(resp))
}

/// `GET /v1/registry/resources` (v1 wire contract: returns a bare JSON array
/// `ResourceRegistryEntry[]` for backward compatibility across existing consumers).
async fn list_registry_resources_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<Vec<ResourceRegistryEntry>>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.list_registry_resources())).await?;
    Ok(Json(resp))
}

async fn post_registry_resource_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<UpsertRegistryResourceRequest>, JsonRejection>,
) -> Result<Json<PutRegistryResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::REGISTRY_VALIDATION_ERROR,
            "registry resource request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.upsert_registry_resource(None, req)).await?;
    Ok(Json(resp))
}

async fn put_registry_resource_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<UpsertRegistryResourceRequest>, JsonRejection>,
) -> Result<Json<PutRegistryResponse>, HttpError> {
    let id = extract_path_string(path, "resource id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::REGISTRY_VALIDATION_ERROR,
            "registry resource request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.upsert_registry_resource(Some(&id), req)).await?;
    Ok(Json(resp))
}

async fn delete_registry_resource_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<RegistryDeleteQuery>, QueryRejection>,
) -> Result<Json<DeleteRegistryItemResponse>, HttpError> {
    let id = extract_path_string(path, "resource id")?;
    let Query(opts) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid registry delete query: {err}"),
        ))
    })?;
    let service = Arc::clone(&state.service);
    let resp =
        run_blocking(move || service.delete_registry_resource_with_options(&id, opts)).await?;
    Ok(Json(resp))
}

async fn put_registry_role_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<UpsertRegistryRoleRequest>, JsonRejection>,
) -> Result<Json<PutRegistryRoleResponse>, HttpError> {
    let id = extract_path_string(path, "role id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::REGISTRY_VALIDATION_ERROR,
            "registry role request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let (role, bundle) = run_blocking(move || service.upsert_registry_role(&id, req)).await?;
    Ok(Json(PutRegistryRoleResponse { role, bundle }))
}

async fn delete_registry_role_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<RegistryDeleteQuery>, QueryRejection>,
) -> Result<Json<DeleteRegistryItemResponse>, HttpError> {
    let id = extract_path_string(path, "role id")?;
    let Query(opts) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid registry delete query: {err}"),
        ))
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.delete_registry_role_with_options(&id, opts)).await?;
    Ok(Json(resp))
}

async fn rollback_registry_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<RollbackPolicyRequest>, JsonRejection>,
) -> Result<Json<RollbackPolicyResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "registry rollback request",
        )
    })?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.rollback_registry(req)).await?;
    Ok(Json(resp))
}

async fn list_completions_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    query: Result<Query<CompletionsQuery>, QueryRejection>,
) -> Result<Json<CompletionsResponse>, HttpError> {
    let Query(q) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid completions query: {err}"),
        ))
    })?;
    let public_scoped = enforce_public_scoped_gate(&state.service, &caller)?;
    let enforced_agent = public_scoped.as_ref().map(|b| b.agent_id.clone());
    let enforced_ws = caller.into_bound().map(|b| b.group_id);
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || {
        service.query_completions_for_agent(&q, enforced_ws.as_deref(), enforced_agent.as_deref())
    })
    .await?;
    Ok(Json(resp))
}

async fn completions_stream_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<CompletionsStreamQuery>, QueryRejection>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, HttpError> {
    let Query(q) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid completions stream query: {err}"),
        ))
    })?;
    let public_scoped = enforce_public_scoped_gate(&state.service, &caller)?;
    let enforced_agent = public_scoped.as_ref().map(|b| b.agent_id.clone());
    let public_ws_gate = public_scoped.as_ref().map(|b| b.group_id.clone());
    let enforced_ws = caller.into_bound().map(|b| b.group_id);
    let effective_ws = match (enforced_ws.as_deref(), q.workspace_id.as_deref()) {
        (Some(bound), Some(req_ws)) if req_ws != bound => {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "caller in workspace `{bound}` cannot stream completions for workspace `{req_ws}`"
                ),
            )));
        }
        (Some(bound), _) => Some(bound.to_string()),
        (None, req_ws) => req_ws.map(ToString::to_string),
    };

    let header_last_seq = parse_last_event_id(&headers)?;
    let resume_after_seq = match (header_last_seq, q.since_seq) {
        (Some(h), Some(q_seq)) => Some(h.max(q_seq)),
        (Some(h), None) => Some(h),
        (None, Some(q_seq)) => Some(q_seq),
        (None, None) => None,
    };
    let resume_after_id = q.since_id;

    // Subscribe BEFORE reading persisted backfill so no completion or status transition is ever
    // missed; deduplicate live records using monotonic `updated_seq`.
    let rx = state.service.subscribe_completions();
    let (backlog, backfill_truncated, initial_last_seq) =
        if resume_after_seq.is_some() || resume_after_id.is_some() {
            let service = Arc::clone(&state.service);
            let ws_for_q = effective_ws.clone();
            let agent_for_q = enforced_agent.clone();
            let (records, truncated) = run_blocking(move || {
                service.query_completions_stream_backfill(
                    ws_for_q.as_deref(),
                    agent_for_q.as_deref(),
                    resume_after_seq,
                    resume_after_id,
                    MAX_SSE_BACKFILL_RECORDS,
                )
            })
            .await?;
            (
                VecDeque::from(records),
                truncated,
                resume_after_seq.unwrap_or(0),
            )
        } else {
            (VecDeque::new(), false, 0)
        };

    let service_for_lag = Arc::clone(&state.service);
    let stream = stream::unfold(
        (false, backlog, backfill_truncated, rx, initial_last_seq),
        move |(
            mut sent_preamble,
            mut backlog,
            mut backfill_truncated,
            mut rx,
            mut last_sent_seq,
        )| {
            let ws_filter = effective_ws.clone();
            let agent_filter = enforced_agent.clone();
            let public_ws_gate = public_ws_gate.clone();
            let svc = Arc::clone(&service_for_lag);
            async move {
                if !sent_preamble {
                    sent_preamble = true;
                    return Some((
                        Ok::<SseEvent, Infallible>(SseEvent::default().comment("connected")),
                        (
                            sent_preamble,
                            backlog,
                            backfill_truncated,
                            rx,
                            last_sent_seq,
                        ),
                    ));
                }
                loop {
                    if let Some(rec) = backlog.pop_front() {
                        last_sent_seq = last_sent_seq.max(rec.updated_seq);
                        if public_ws_gate
                            .as_deref()
                            .is_some_and(|ws| svc.workspace_is_non_public_or_latched(ws))
                        {
                            continue;
                        }
                        if let Ok(ev) = SseEvent::default()
                            .event("completion")
                            .id(rec.updated_seq.to_string())
                            .json_data(&rec)
                        {
                            return Some((
                                Ok::<SseEvent, Infallible>(ev),
                                (
                                    sent_preamble,
                                    backlog,
                                    backfill_truncated,
                                    rx,
                                    last_sent_seq,
                                ),
                            ));
                        }
                        continue;
                    }
                    if backfill_truncated {
                        backfill_truncated = false;
                        if public_ws_gate
                            .as_deref()
                            .is_some_and(|ws| svc.workspace_is_non_public_or_latched(ws))
                        {
                            continue;
                        }
                        let payload = serde_json::json!({
                            "skipped": 0,
                            "resync_required": true,
                            "latest_completion_id": svc.latest_completion_id_for_workspace(ws_filter.as_deref(), agent_filter.as_deref()),
                            "last_updated_seq": last_sent_seq,
                        });
                        if let Ok(ev) = SseEvent::default().event("lagged").json_data(&payload) {
                            return Some((
                                Ok::<SseEvent, Infallible>(ev),
                                (
                                    sent_preamble,
                                    backlog,
                                    backfill_truncated,
                                    rx,
                                    last_sent_seq,
                                ),
                            ));
                        }
                    }
                    match rx.recv().await {
                        Ok(rec) => {
                            if rec.updated_seq <= last_sent_seq {
                                continue;
                            }
                            if ws_filter
                                .as_deref()
                                .is_some_and(|ws| rec.workspace_id != ws)
                            {
                                continue;
                            }
                            if agent_filter
                                .as_deref()
                                .is_some_and(|a| rec.producer_id != a)
                            {
                                continue;
                            }
                            if public_ws_gate
                                .as_deref()
                                .is_some_and(|ws| svc.workspace_is_non_public_or_latched(ws))
                            {
                                continue;
                            }
                            last_sent_seq = rec.updated_seq;
                            if let Ok(ev) = SseEvent::default()
                                .event("completion")
                                .id(rec.updated_seq.to_string())
                                .json_data(&*rec)
                            {
                                return Some((
                                    Ok::<SseEvent, Infallible>(ev),
                                    (
                                        sent_preamble,
                                        backlog,
                                        backfill_truncated,
                                        rx,
                                        last_sent_seq,
                                    ),
                                ));
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            if public_ws_gate
                                .as_deref()
                                .is_some_and(|ws| svc.workspace_is_non_public_or_latched(ws))
                            {
                                continue;
                            }
                            let payload = LaggedEvent {
                                skipped,
                                latest_completion_id: svc
                                    .latest_completion_id_for_workspace(
                                        ws_filter.as_deref(),
                                        agent_filter.as_deref(),
                                    ),
                                resync_required: true,
                                last_updated_seq: last_sent_seq,
                            };
                            if let Ok(ev) = SseEvent::default().event("lagged").json_data(&payload)
                            {
                                return Some((
                                    Ok::<SseEvent, Infallible>(ev),
                                    (
                                        sent_preamble,
                                        backlog,
                                        backfill_truncated,
                                        rx,
                                        last_sent_seq,
                                    ),
                                ));
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            }
        },
    );

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    ))
}

async fn patch_completion_status_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<PatchCompletionStatusRequest>, JsonRejection>,
) -> Result<Json<FileCompletionRecord>, HttpError> {
    let raw_id = extract_path_string(path, "completion_id")?;
    let completion_id = raw_id.parse::<u64>().map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid completion_id `{raw_id}`: expected unsigned integer ({err})"),
        ))
    })?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "patch completion status request",
        )
    })?;
    let _ = enforce_public_scoped_gate(&state.service, &caller)?;
    let (bound, token_roles) = caller.into_bound_and_roles();
    let (enforced_ws, reviewer_id) = match bound {
        Some(b) => (Some(b.group_id), b.agent_id),
        None => (None, "admin".to_string()),
    };
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || {
        service.patch_completion_status(
            completion_id,
            req,
            enforced_ws.as_deref(),
            &reviewer_id,
            token_roles.as_deref(),
        )
    })
    .await?;
    Ok(Json(resp))
}

async fn operation_trace_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<OperationTraceResponse>, HttpError> {
    let request_id = extract_path_string(path, "request_id")?;
    let public_scoped = enforce_public_scoped_gate(&state.service, &caller)?;
    let enforced_ws = caller.into_bound().map(|b| b.group_id);
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || {
        let trace = service.get_operation_trace(&request_id, enforced_ws.as_deref())?;
        if let Some(ref pub_bound) = public_scoped {
            let owner = trace.agent_id.as_deref().unwrap_or("");
            if owner != pub_bound.agent_id
                || service.resolve_agent_plane(owner, &pub_bound.group_id)
                    == EffectiveAgentPlane::Private
            {
                return Err(ApiError::new(
                    ERR_FORBIDDEN,
                    "public caller cannot inspect operations belonging to another agent or the private plane",
                ));
            }
        }
        Ok(trace)
    })
    .await?;
    Ok(Json(resp))
}

/// Exact-token fallback parser for legacy persisted string alerts lacking structured
/// `(agent_id, workspace_id, task_id)` attribution keys. Never matches task-only alerts across
/// principals.
fn legacy_alert_matches_exact_agent(message: &str, agent_id: &str) -> bool {
    let needle = format!("agent '{agent_id}'");
    let bytes = message.as_bytes();
    let mut search_from = 0;
    while let Some(rel) = message[search_from..].find(&needle) {
        let start = search_from + rel;
        let end = start + needle.len();
        let left_ok = start == 0 || bytes[start - 1] == b' ';
        let right_ok = end == bytes.len() || bytes[end] == b' ';
        if left_ok && right_ok {
            return true;
        }
        search_from = start + 1;
    }
    false
}

async fn taint_state_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    query: Result<Query<TaintStateQuery>, QueryRejection>,
) -> Result<Json<TaintStateResponse>, HttpError> {
    let Query(mut q) = query.map_err(|err| {
        HttpError(ApiError::new(
            error_code::INVALID_QUERY,
            format!("invalid taint state query: {err}"),
        ))
    })?;
    let public_scoped = enforce_public_scoped_gate(&state.service, &caller)?;
    let scoped_identity = match &caller {
        CallerIdentity::Scoped { identity, .. } => Some(identity.clone()),
        CallerIdentity::Unauthenticated | CallerIdentity::Admin => None,
    };
    if let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    {
        let requested = q.agent_id.get_or_insert_with(|| bound.agent_id.clone());
        if *requested != bound.agent_id {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "Agent Key for agent `{}` cannot query taint state for agent `{requested}`",
                    bound.agent_id
                ),
            )));
        }
    }
    let requested_task_id = q.task_id.clone();
    let service = Arc::clone(&state.service);
    let service_for_alert = Arc::clone(&state.service);
    let mut resp =
        run_blocking(move || service.taint_state(q.agent_id.as_deref(), q.task_id.as_deref()))
            .await?;
    if let Some(ref bound) = scoped_identity {
        // Filter strictly on structured `(agent_id, workspace_id, task_id)` keys to prevent
        // cross-tenant leakage even when two principals share a task ID. Fall back to exact
        // legacy agent-token parsing only for legacy persisted records lacking structured keys.
        resp.structured_alerts.retain(|alert| {
            if public_scoped.is_some()
                && service_for_alert.alert_mentions_private_plane(
                    &bound.group_id,
                    alert.agent_id.as_deref(),
                    &alert.message,
                )
            {
                return false;
            }
            if alert.has_structured_scope() {
                let agent_ok = alert.agent_id.as_deref() == Some(bound.agent_id.as_str());
                let ws_ok = alert
                    .workspace_id
                    .as_deref()
                    .is_none_or(|ws| ws == bound.group_id.as_str());
                let task_ok = requested_task_id
                    .as_deref()
                    .is_none_or(|tid| alert.task_id.as_deref() == Some(tid));
                agent_ok && ws_ok && task_ok
            } else {
                legacy_alert_matches_exact_agent(&alert.message, &bound.agent_id)
            }
        });
        resp.alerts = resp
            .structured_alerts
            .iter()
            .map(|a| a.message.clone())
            .collect();
        resp.object_count = 0;
    }
    Ok(Json(resp))
}

async fn private_status_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<PrivatePlaneStatusResponse>, HttpError> {
    let workspace_id = extract_path_string(path, "workspace_id")?;
    let redact_for_public = match caller {
        CallerIdentity::Admin | CallerIdentity::Unauthenticated => false,
        CallerIdentity::Scoped { identity, .. } => {
            if identity.group_id != workspace_id {
                return Err(HttpError(ApiError::new(
                    ERR_FORBIDDEN,
                    format!(
                        "Agent Key for workspace `{}` cannot read private status for workspace `{workspace_id}`",
                        identity.group_id
                    ),
                )));
            }
            if !state.service.is_governed_workspace(&workspace_id) {
                true
            } else {
                state
                    .service
                    .resolve_agent_plane(&identity.agent_id, &workspace_id)
                    != EffectiveAgentPlane::Private
            }
        }
    };
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || Ok(service.private_plane_status(&workspace_id, redact_for_public)))
        .await?;
    Ok(Json(resp))
}

async fn private_enter_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<EnterPrivateResponse>, HttpError> {
    let workspace_id = extract_path_string(path, "workspace_id")?;
    let bytes = body.map_err(|err| match err.status() {
        StatusCode::PAYLOAD_TOO_LARGE => HttpError(ApiError::new(
            ERR_PAYLOAD_TOO_LARGE,
            format!("private enter request exceeds body size limit: {err}"),
        )),
        _ => HttpError(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid private enter request body: {err}"),
        )),
    })?;
    let req: EnterPrivateRequest = if bytes.is_empty() {
        EnterPrivateRequest::default()
    } else {
        serde_json::from_slice(&bytes).map_err(|err| {
            HttpError(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!("invalid private enter request JSON: {err}"),
            ))
        })?
    };
    let resp = state
        .service
        .enter_private_async(&workspace_id, req)
        .await
        .map_err(HttpError)?;
    Ok(Json(resp))
}

async fn private_seal_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<SealPrivateContextRequest>, JsonRejection>,
) -> Result<Json<SealPrivateContextResponse>, HttpError> {
    let workspace_id = extract_path_string(path, "workspace_id")?;
    match &caller {
        CallerIdentity::Admin | CallerIdentity::Unauthenticated => {}
        CallerIdentity::Scoped { identity, .. } => {
            if identity.group_id != workspace_id
                || state
                    .service
                    .resolve_agent_plane(&identity.agent_id, &workspace_id)
                    != EffectiveAgentPlane::Private
            {
                return Err(HttpError(ApiError::new(
                    error_code::EXCLUSIVE_PRIVATE_ACCESS_DENIED,
                    "only AdminAuth or a same-workspace Private Agent Key may call /private/seal",
                )));
            }
        }
    }
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "private seal request",
        )
    })?;
    let resp = state
        .service
        .seal_private_async(&workspace_id, req)
        .await
        .map_err(HttpError)?;
    Ok(Json(resp))
}

async fn private_revert_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<RevertPrivateRequest>, JsonRejection>,
) -> Result<Json<RevertPrivateResponse>, HttpError> {
    let workspace_id = extract_path_string(path, "workspace_id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "private revert request",
        )
    })?;
    let resp = state
        .service
        .revert_private_async(&workspace_id, req)
        .await
        .map_err(HttpError)?;
    Ok(Json(resp))
}

async fn private_sweep_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<RevertPrivateResponse>, HttpError> {
    let workspace_id = extract_path_string(path, "workspace_id")?;
    let bytes = body.map_err(|err| match err.status() {
        StatusCode::PAYLOAD_TOO_LARGE => HttpError(ApiError::new(
            ERR_PAYLOAD_TOO_LARGE,
            format!("private sweep request exceeds body size limit: {err}"),
        )),
        _ => HttpError(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid private sweep request body: {err}"),
        )),
    })?;
    let req: SweepPrivateVolumeRequest = if bytes.is_empty() {
        SweepPrivateVolumeRequest::default()
    } else {
        serde_json::from_slice(&bytes).map_err(|err| {
            HttpError(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!("invalid private sweep request JSON: {err}"),
            ))
        })?
    };
    let resp = state
        .service
        .sweep_private_async(&workspace_id, req)
        .await
        .map_err(HttpError)?;
    Ok(Json(resp))
}

async fn private_close_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<ClosePrivateSessionRequest>, JsonRejection>,
) -> Result<Json<ClosePrivateSessionResponse>, HttpError> {
    let workspace_id = extract_path_string(path, "workspace_id")?;
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(
            err,
            error_code::INVALID_EVENT_PAYLOAD,
            "private close request",
        )
    })?;
    let resp = state
        .service
        .close_private_async(&workspace_id, req)
        .await
        .map_err(HttpError)?;
    Ok(Json(resp))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    use super::*;
    use crate::engine::RetentionConfig;
    use crate::pdp::PdpConfig;
    use crate::test_helpers::{
        TEST_AGENT_KEY_PREFIX, fs_read_event_json, test_admin_key, test_agent_key, test_bearer,
    };
    use dbox_proto::{KIND_REQUEST, KIND_RESPONSE};

    const ALLOW_READ_POLICY: &str = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#;

    async fn spawn_router(router: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener local addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (addr, handle)
    }

    async fn send_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, serde_json::Value) {
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (name, value) in headers {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
        req.push_str("\r\n");
        let mut raw = req.into_bytes();
        raw.extend_from_slice(body);

        tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(addr).expect("connect test router");
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .expect("set write timeout");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set read timeout");
            let _ = stream.write_all(&raw);
            let _ = stream.flush();

            let mut resp = Vec::new();
            let _ = stream.read_to_end(&mut resp);
            let text = String::from_utf8_lossy(&resp);
            let (head, body_str) = text
                .split_once("\r\n\r\n")
                .expect("HTTP response should contain header/body separator");
            let status: u16 = head
                .lines()
                .next()
                .expect("status line")
                .split_whitespace()
                .nth(1)
                .expect("status code")
                .parse()
                .expect("numeric status code");
            let json: serde_json::Value = serde_json::from_str(body_str)
                .unwrap_or_else(|err| panic!("expected JSON response, got `{body_str}`: {err}"));
            (status, json)
        })
        .await
        .expect("http client task")
    }

    fn open_test_service() -> Arc<PdpService> {
        Arc::new(
            PdpService::open(PdpConfig {
                db_path: None,
                initial_policy: Some(ALLOW_READ_POLICY.to_string()),
                override_policy: false,
                retention: RetentionConfig::default(),
                egress_budget: None,
            })
            .expect("open test PDP service"),
        )
    }

    #[test]
    fn constant_time_eq_compares_lengths_and_bytes() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
        assert!(!constant_time_eq(b"secret", b"secret\0"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn routes_preserve_413_415_and_400_statuses() {
        let (addr, handle) = spawn_router(build_router(open_test_service())).await;

        let oversized_event = format!("{{\"event\":\"{}\"}}", "x".repeat(EVENT_BODY_LIMIT + 64));
        let (status, body) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[("Content-Type", "application/json")],
            oversized_event.as_bytes(),
        )
        .await;
        assert_eq!(status, 413);
        assert_eq!(body["error"]["code"], ERR_PAYLOAD_TOO_LARGE);

        let (status, body) = send_http(
            addr,
            "POST",
            "/v1/record",
            &[("Content-Type", "application/json")],
            oversized_event.as_bytes(),
        )
        .await;
        assert_eq!(status, 413);
        assert_eq!(body["error"]["code"], ERR_PAYLOAD_TOO_LARGE);

        let oversized_policy = format!("{{\"source\":\"{}\"}}", "a".repeat(POLICY_BODY_LIMIT + 64));
        let (status, body) = send_http(
            addr,
            "PUT",
            "/v1/policies",
            &[("Content-Type", "application/json")],
            oversized_policy.as_bytes(),
        )
        .await;
        assert_eq!(status, 413);
        assert_eq!(body["error"]["code"], ERR_PAYLOAD_TOO_LARGE);

        let (status, body) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[("Content-Type", "text/plain")],
            b"{}",
        )
        .await;
        assert_eq!(status, 415);
        assert_eq!(body["error"]["code"], ERR_UNSUPPORTED_MEDIA_TYPE);

        let (status, body) = send_http(addr, "PUT", "/v1/policies", &[], b"{}").await;
        assert_eq!(status, 415);
        assert_eq!(body["error"]["code"], ERR_UNSUPPORTED_MEDIA_TYPE);

        let (status, body) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[("Content-Type", "application/json")],
            b"{not-json",
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(body["error"]["code"], error_code::INVALID_EVENT_PAYLOAD);

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bearer_auth_enforces_admin_and_agent_keys_while_health_stays_open() {
        let auth = AuthConfig {
            admin_token: Some("adm-secret".to_string()),
            scoped_tokens: vec![ScopedToken {
                token: "agt-secret".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-1".to_string(),
            }],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(open_test_service(), auth)).await;

        // Health endpoint stays open without credentials.
        let (status, health) = send_http(addr, "GET", "/v1/health", &[], b"").await;
        assert_eq!(status, 200);
        assert_eq!(health["status"], "ok");

        // Admin endpoint: PUT /v1/policies.
        let policy_body = serde_json::to_vec(&PutPoliciesRequest::new(ALLOW_READ_POLICY))
            .expect("serialize policy req");
        let (status, body) = send_http(
            addr,
            "PUT",
            "/v1/policies",
            &[("Content-Type", "application/json")],
            &policy_body,
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(body["error"]["code"], ERR_UNAUTHORIZED);

        let (status, body) = send_http(
            addr,
            "PUT",
            "/v1/policies",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Basic dXNlcjpwYXNz"),
            ],
            &policy_body,
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(body["error"]["code"], ERR_UNAUTHORIZED);

        let (status, body) = send_http(
            addr,
            "PUT",
            "/v1/policies",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer agt-secret"),
            ],
            &policy_body,
        )
        .await;
        assert_eq!(status, 403);
        assert_eq!(body["error"]["code"], ERR_FORBIDDEN);

        let (status, _) = send_http(
            addr,
            "PUT",
            "/v1/policies",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer adm-secret"),
            ],
            &policy_body,
        )
        .await;
        assert_eq!(status, 200);

        // Unauthenticated oversized request to /v1/decide must fail auth (401) before body limit.
        let oversized = format!("{{\"event\":\"{}\"}}", "x".repeat(EVENT_BODY_LIMIT + 64));
        let (status, body) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[("Content-Type", "application/json")],
            oversized.as_bytes(),
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(body["error"]["code"], ERR_UNAUTHORIZED);

        // Agent-scoped endpoints accept both Agent Key and Admin Key, reject missing (401) or wrong (403).
        let decide_body = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-a",
            "group-1",
            KIND_REQUEST,
            "req-1",
            "~/a",
        )))
        .expect("serialize decide req");
        let record_body = serde_json::to_vec(&RecordRequest::new(fs_read_event_json(
            "agent-a",
            "group-1",
            KIND_RESPONSE,
            "req-1",
            "~/a",
        )))
        .expect("serialize record req");

        for (method, path, payload) in [
            ("GET", "/v1/policies", &b""[..]),
            ("GET", "/v1/events", &b""[..]),
            ("POST", "/v1/decide", decide_body.as_slice()),
            ("POST", "/v1/record", record_body.as_slice()),
        ] {
            let (status, body) = send_http(
                addr,
                method,
                path,
                &[("Content-Type", "application/json")],
                payload,
            )
            .await;
            assert_eq!(status, 401, "{method} {path} without token");
            assert_eq!(body["error"]["code"], ERR_UNAUTHORIZED);

            let (status, body) = send_http(
                addr,
                method,
                path,
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer wrong-token"),
                ],
                payload,
            )
            .await;
            assert_eq!(status, 403, "{method} {path} with wrong token");
            assert_eq!(body["error"]["code"], ERR_FORBIDDEN);

            let (status, _) = send_http(
                addr,
                method,
                path,
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer agt-secret"),
                ],
                payload,
            )
            .await;
            assert_eq!(status, 200, "{method} {path} with agent key");

            let (status, _) = send_http(
                addr,
                method,
                path,
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer adm-secret"),
                ],
                payload,
            )
            .await;
            assert_eq!(status, 200, "{method} {path} with admin key");
        }

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admin_token_alone_protects_node_endpoints_while_health_stays_open() {
        let auth = AuthConfig {
            admin_token: Some("adm-only-secret".to_string()),
            scoped_tokens: Vec::new(),
        };
        let (addr, handle) = spawn_router(build_router_with_auth(open_test_service(), auth)).await;

        let (status, health) = send_http(addr, "GET", "/v1/health", &[], b"").await;
        assert_eq!(status, 200);
        assert_eq!(health["status"], "ok");

        let policy_body = serde_json::to_vec(&PutPoliciesRequest::new(ALLOW_READ_POLICY))
            .expect("serialize policy req");
        let decide_body = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-a",
            "group-1",
            KIND_REQUEST,
            "req-1",
            "~/a",
        )))
        .expect("serialize decide req");
        let record_body = serde_json::to_vec(&RecordRequest::new(fs_read_event_json(
            "agent-a",
            "group-1",
            KIND_RESPONSE,
            "req-1",
            "~/a",
        )))
        .expect("serialize record req");

        for (method, path, payload) in [
            ("PUT", "/v1/policies", policy_body.as_slice()),
            ("GET", "/v1/policies", &b""[..]),
            ("GET", "/v1/events", &b""[..]),
            ("POST", "/v1/decide", decide_body.as_slice()),
            ("POST", "/v1/record", record_body.as_slice()),
        ] {
            let (status, body) = send_http(
                addr,
                method,
                path,
                &[("Content-Type", "application/json")],
                payload,
            )
            .await;
            assert_eq!(status, 401, "{method} {path} without token");
            assert_eq!(body["error"]["code"], ERR_UNAUTHORIZED);

            let (status, body) = send_http(
                addr,
                method,
                path,
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer wrong-token"),
                ],
                payload,
            )
            .await;
            assert_eq!(status, 403, "{method} {path} with wrong token");
            assert_eq!(body["error"]["code"], ERR_FORBIDDEN);

            let (status, _) = send_http(
                addr,
                method,
                path,
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer adm-only-secret"),
                ],
                payload,
            )
            .await;
            assert_eq!(status, 200, "{method} {path} with admin token");
        }

        handle.abort();
    }

    #[test]
    fn auth_config_validate_rejects_missing_admin_malformed_and_conflicting_tokens() {
        assert!(AuthConfig::default().validate().is_ok());
        assert!(
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                scoped_tokens: vec![
                    ScopedToken {
                        token: "tok-a".to_string(),
                        agent_id: "agent-a".to_string(),
                        group_id: "group-a".to_string(),
                    },
                    ScopedToken {
                        token: "tok-b".to_string(),
                        agent_id: "agent-b".to_string(),
                        group_id: "group-b".to_string(),
                    },
                ],
            }
            .validate()
            .is_ok()
        );

        let invalid_configs = [
            // Agent keys without an admin key.
            AuthConfig {
                admin_token: None,
                scoped_tokens: vec![ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group-a".to_string(),
                }],
            },
            // Empty or invalid token secrets.
            AuthConfig {
                admin_token: Some(String::new()),
                scoped_tokens: Vec::new(),
            },
            AuthConfig {
                admin_token: Some("adm secret".to_string()),
                scoped_tokens: Vec::new(),
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                scoped_tokens: vec![ScopedToken {
                    token: "tok\tbad".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group-a".to_string(),
                }],
            },
            // Empty or invalid scoped identities.
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                scoped_tokens: vec![ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "   ".to_string(),
                    group_id: "group-a".to_string(),
                }],
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                scoped_tokens: vec![ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: String::new(),
                }],
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                scoped_tokens: vec![ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "agent a".to_string(),
                    group_id: "group-a".to_string(),
                }],
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                scoped_tokens: vec![ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group\x00a".to_string(),
                }],
            },
            // Duplicate or colliding tokens.
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                scoped_tokens: vec![
                    ScopedToken {
                        token: "dup-tok".to_string(),
                        agent_id: "agent-a".to_string(),
                        group_id: "group-a".to_string(),
                    },
                    ScopedToken {
                        token: "dup-tok".to_string(),
                        agent_id: "agent-b".to_string(),
                        group_id: "group-b".to_string(),
                    },
                ],
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                scoped_tokens: vec![ScopedToken {
                    token: "adm-secret".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group-a".to_string(),
                }],
            },
        ];

        for (idx, cfg) in invalid_configs.iter().enumerate() {
            assert!(
                cfg.validate().is_err(),
                "expected invalid_configs[{idx}] to fail validation"
            );
        }
    }

    #[test]
    fn auth_config_validate_rejects_non_ascii_token_secrets() {
        assert!(
            AuthConfig {
                admin_token: Some("!adm~123".to_string()),
                scoped_tokens: vec![ScopedToken {
                    token: "!tok~789".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group-a".to_string(),
                }],
            }
            .validate()
            .is_ok()
        );

        for bad in ["tok-中文", "tok\u{00a0}", "tok-é", "tok\x7f"] {
            let bad_admin = AuthConfig {
                admin_token: Some(bad.to_string()),
                scoped_tokens: Vec::new(),
            };
            assert!(
                bad_admin.validate().is_err(),
                "expected admin_token {bad:?} to fail validation"
            );

            let bad_scoped = AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                scoped_tokens: vec![ScopedToken {
                    token: bad.to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group-a".to_string(),
                }],
            };
            assert!(
                bad_scoped.validate().is_err(),
                "expected scoped_tokens[0].token {bad:?} to fail validation"
            );
        }
    }

    #[test]
    fn extract_bearer_token_accepts_only_visible_ascii_tokens() {
        use axum::http::HeaderValue;

        for (raw, expected) in [
            (b"Bearer !tok~123".as_slice(), Some("!tok~123")),
            (b"bearer tok-ok".as_slice(), Some("tok-ok")),
            (b"Bearer ".as_slice(), None),
            (b"Bearer tok bad".as_slice(), None),
            (b"Bearer tok\tbad".as_slice(), None),
            (b"Bearer tok-\xe4\xb8\xad\xe6\x96\x87".as_slice(), None),
            (b"Bearer tok\xc2\xa0".as_slice(), None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_bytes(raw).expect("valid raw HeaderValue"),
            );
            assert_eq!(extract_bearer_token(&headers), expected);
        }

        let mut dup_headers = HeaderMap::new();
        dup_headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer tok-a"));
        dup_headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer tok-b"));
        assert_eq!(extract_bearer_token(&dup_headers), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_policies_returns_403_when_scoped_tokens_configured_without_admin() {
        let policy_body = serde_json::to_vec(&PutPoliciesRequest::new(
            "@id(\"allow_all\") permit (principal, action, resource);",
        ))
        .expect("serialize policy req");

        let auth = AuthConfig {
            admin_token: None,
            scoped_tokens: vec![ScopedToken {
                token: "scoped-only-secret".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            }],
        };
        assert!(auth.validate().is_err());
        let (addr, handle) = spawn_router(build_router_with_auth(open_test_service(), auth)).await;

        let (status, body) = send_http(
            addr,
            "PUT",
            "/v1/policies",
            &[("Content-Type", "application/json")],
            &policy_body,
        )
        .await;
        assert_eq!(status, 403);
        assert_eq!(body["error"]["code"], ERR_FORBIDDEN);

        let (status, body) = send_http(
            addr,
            "PUT",
            "/v1/policies",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer scoped-only-secret"),
            ],
            &policy_body,
        )
        .await;
        assert_eq!(status, 403);
        assert_eq!(body["error"]["code"], ERR_FORBIDDEN);

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scoped_tokens_bind_identity_on_decide_record_events_and_deny_admin() {
        let auth = AuthConfig {
            admin_token: Some("adm-secret".to_string()),
            scoped_tokens: vec![
                ScopedToken {
                    token: "tok-agent-a".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group-a".to_string(),
                },
                ScopedToken {
                    token: "tok-agent-b".to_string(),
                    agent_id: "agent-b".to_string(),
                    group_id: "group-b".to_string(),
                },
            ],
        };
        assert!(auth.validate().is_ok());

        let (addr, handle) = spawn_router(build_router_with_auth(open_test_service(), auth)).await;

        // agent-a submits matching identity on /v1/decide and /v1/record -> 200.
        let decide_a = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-a",
            "group-a",
            KIND_REQUEST,
            "req-a1",
            "~/a",
        )))
        .expect("serialize decide_a");
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-agent-a"),
            ],
            &decide_a,
        )
        .await;
        assert_eq!(status, 200);

        let record_a = serde_json::to_vec(&RecordRequest::new(fs_read_event_json(
            "agent-a",
            "group-a",
            KIND_RESPONSE,
            "req-a1",
            "~/a",
        )))
        .expect("serialize record_a");
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/record",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-agent-a"),
            ],
            &record_a,
        )
        .await;
        assert_eq!(status, 200);

        // agent-b populates group-b history so events isolation is verified against real events.
        let decide_b = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-b",
            "group-b",
            KIND_REQUEST,
            "req-b1",
            "~/b",
        )))
        .expect("serialize decide_b");
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-agent-b"),
            ],
            &decide_b,
        )
        .await;
        assert_eq!(status, 200);

        let record_b = serde_json::to_vec(&RecordRequest::new(fs_read_event_json(
            "agent-b",
            "group-b",
            KIND_RESPONSE,
            "req-b1",
            "~/b",
        )))
        .expect("serialize record_b");
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/record",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-agent-b"),
            ],
            &record_b,
        )
        .await;
        assert_eq!(status, 200);

        // agent-a forging agent-b@group-a or agent-a@group-b must be rejected with 403.
        for (forged_agent, forged_group, req_id) in [
            ("agent-b", "group-a", "req-forge-agent"),
            ("agent-a", "group-b", "req-forge-group"),
        ] {
            let forged_decide = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
                forged_agent,
                forged_group,
                KIND_REQUEST,
                req_id,
                "~/x",
            )))
            .expect("serialize forged decide");
            let (status, body) = send_http(
                addr,
                "POST",
                "/v1/decide",
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer tok-agent-a"),
                ],
                &forged_decide,
            )
            .await;
            assert_eq!(
                status, 403,
                "decide forgery {forged_agent}@{forged_group} must return 403"
            );
            assert_eq!(body["error"]["code"], ERR_FORBIDDEN);

            let forged_record = serde_json::to_vec(&RecordRequest::new(fs_read_event_json(
                forged_agent,
                forged_group,
                KIND_RESPONSE,
                req_id,
                "~/x",
            )))
            .expect("serialize forged record");
            let (status, body) = send_http(
                addr,
                "POST",
                "/v1/record",
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer tok-agent-a"),
                ],
                &forged_record,
            )
            .await;
            assert_eq!(
                status, 403,
                "record forgery {forged_agent}@{forged_group} must return 403"
            );
            assert_eq!(body["error"]["code"], ERR_FORBIDDEN);
        }

        // agent-a querying group-b events returns 403.
        let (status, body) = send_http(
            addr,
            "GET",
            "/v1/events?group_id=group-b",
            &[("Authorization", "Bearer tok-agent-a")],
            b"",
        )
        .await;
        assert_eq!(status, 403);
        assert_eq!(body["error"]["code"], ERR_FORBIDDEN);

        // agent-a querying /v1/events without group_id only sees group-a events.
        let (status, body) = send_http(
            addr,
            "GET",
            "/v1/events",
            &[("Authorization", "Bearer tok-agent-a")],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let events = body["events"].as_array().expect("events array");
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|item| item["group_id"] == "group-a"));

        // agent-a querying its own group explicitly also succeeds.
        let (status, body) = send_http(
            addr,
            "GET",
            "/v1/events?group_id=group-a",
            &[("Authorization", "Bearer tok-agent-a")],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let events = body["events"].as_array().expect("events array");
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|item| item["group_id"] == "group-a"));

        // Unrestricted admin token still sees events across all groups.
        let (status, body) = send_http(
            addr,
            "GET",
            "/v1/events",
            &[("Authorization", "Bearer adm-secret")],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["events"].as_array().expect("events array").len(), 4);

        // Scoped token can read policies via GET /v1/policies, but PUT /v1/policies returns 403.
        let (status, _) = send_http(
            addr,
            "GET",
            "/v1/policies",
            &[("Authorization", "Bearer tok-agent-a")],
            b"",
        )
        .await;
        assert_eq!(status, 200);

        let policy_body = serde_json::to_vec(&PutPoliciesRequest::new(ALLOW_READ_POLICY))
            .expect("serialize policy req");
        let (status, body) = send_http(
            addr,
            "PUT",
            "/v1/policies",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-agent-a"),
            ],
            &policy_body,
        )
        .await;
        assert_eq!(status, 403);
        assert_eq!(body["error"]["code"], ERR_FORBIDDEN);

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn security_management_endpoints_enforce_auth_and_scoping() {
        let reg_cfg = crate::pdp::parse_registry_config_toml(include_str!(
            "../../../deploy/dbox-server/registry.toml"
        ))
        .expect("parse deploy registry config");
        let deleg_cfg = crate::deleg::DelegationConfig::with_key(
            "k1",
            b"http-test-deleg-key-0123456789".to_vec(),
        )
        .with_non_ambient("redactor");
        let service = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    db_path: None,
                    initial_policy: Some(
                        include_str!("../../../examples/standalone-policy.dw").to_string(),
                    ),
                    override_policy: false,
                    retention: RetentionConfig::default(),
                    egress_budget: None,
                },
                crate::pdp::RuntimeOptions::default(),
                crate::pdp::SecurityConfig {
                    delegation: Some(deleg_cfg),
                    registry: Some(reg_cfg),
                    ifc_enabled: true,
                    ..crate::pdp::SecurityConfig::default()
                },
            )
            .expect("open security PDP"),
        );

        let auth = AuthConfig {
            admin_token: Some("adm-sec".to_string()),
            scoped_tokens: vec![
                ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "g1".to_string(),
                },
                ScopedToken {
                    token: "tok-b".to_string(),
                    agent_id: "agent-b".to_string(),
                    group_id: "g2".to_string(),
                },
                ScopedToken {
                    token: "tok-red".to_string(),
                    agent_id: "redactor".to_string(),
                    group_id: "sys".to_string(),
                },
            ],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(service, auth)).await;

        let root_body = serde_json::to_vec(&IssueDelegationRequest {
            origin: "user-alice".to_string(),
            origin_group: None,
            task_id: "task-http-1".to_string(),
            parent_task_id: None,
            to_agent: "agent-a".to_string(),
            to_group: "g1".to_string(),
            scopes: vec!["fs:read:path=~/proj/*".to_string()],
            max_hops: 2,
            max_fanout: 2,
            max_total: 4,
            ttl_secs: 600,
            redelegate: true,
            cross_group_allowed: true,
            clearance: vec!["secret:env:*".to_string()],
        })
        .unwrap();

        // Admin-only routes reject scoped keys with 403 and accept admin key.
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/delegate/root",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-a"),
            ],
            &root_body,
        )
        .await;
        assert_eq!(status, 403);

        let (status, root_json) = send_http(
            addr,
            "POST",
            "/v1/delegate/root",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer adm-sec"),
            ],
            &root_body,
        )
        .await;
        assert_eq!(status, 200);
        let root_token = root_json["delegation_permit"].as_str().unwrap().to_string();

        // Decide with envelope over HTTP returns taint_version & delegation_task_id.
        let decide_body = serde_json::to_vec(&DecideRequest::with_envelope(
            fs_read_event_json("agent-a", "g1", KIND_REQUEST, "h-1", "~/proj/.env"),
            dbox_proto::RequestEnvelope {
                delegation_permit: Some(root_token),
                task_id: Some("task-http-1".to_string()),
                ..Default::default()
            },
        ))
        .unwrap();
        let (status, decide_json) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-a"),
            ],
            &decide_body,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(decide_json["decision"], "allow");
        assert_eq!(decide_json["taint_version"], 1);
        assert_eq!(decide_json["delegation_task_id"], "task-http-1");

        // GET /v1/taint/state scoping: agent-b cannot query agent-a (403); agent-a sees self only.
        let (status, body) = send_http(
            addr,
            "GET",
            "/v1/taint/state?agent_id=agent-a",
            &[("Authorization", "Bearer tok-b")],
            b"",
        )
        .await;
        assert_eq!(status, 403);
        assert_eq!(body["error"]["code"], ERR_FORBIDDEN);

        let (status, state_a) = send_http(
            addr,
            "GET",
            "/v1/taint/state",
            &[("Authorization", "Bearer tok-a")],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(state_a["principal_count"], 1);
        assert_eq!(state_a["principals"][0]["agent_id"], "agent-a");

        // POST /v1/taint/declassify: direct env-redactor succeeds; self-declassify by agent-a rejected.
        let declass_body = serde_json::to_vec(&DeclassifyRequest {
            object_id: "obj-http".to_string(),
            object_version: None,
            workspace_id: None,
            content_sha256: "0123456789abcdef".to_string(),
            from_label: dbox_proto::TaintLabel::from_tags(["secret:env:prod"], Vec::<&str>::new()),
            to_label: dbox_proto::TaintLabel::empty(),
            requester: "agent-a".to_string(),
            reason: "redacted".to_string(),
            release_approval: None,
            delegation_permit: None,
        })
        .unwrap();
        let (status, body) = send_http(
            addr,
            "POST",
            "/v1/taint/declassify",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-a"),
            ],
            &declass_body,
        )
        .await;
        assert_eq!(status, 403);
        assert_eq!(body["error"]["code"], error_code::DECLASSIFY_FORBIDDEN);

        // Non-ambient `redactor` without a delegation permit MUST fail closed with 403 DELEGATION_INVALID.
        let (status, dec_missing_deleg) = send_http(
            addr,
            "POST",
            "/v1/taint/declassify",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-red"),
            ],
            &declass_body,
        )
        .await;
        assert_eq!(status, 403);
        assert_eq!(
            dec_missing_deleg["error"]["code"],
            error_code::DELEGATION_INVALID
        );

        // Issue a delegation permit for `redactor` covering `taint:declassify` and retry.
        let red_root_body = serde_json::to_vec(&IssueDelegationRequest {
            origin: "redactor".to_string(),
            origin_group: Some("sys".to_string()),
            task_id: "task-red-declass".to_string(),
            parent_task_id: None,
            to_agent: "redactor".to_string(),
            to_group: "sys".to_string(),
            scopes: vec!["taint:declassify".to_string()],
            max_hops: 1,
            max_fanout: 1,
            max_total: 2,
            ttl_secs: 600,
            redelegate: false,
            cross_group_allowed: false,
            clearance: vec!["secret:env:*".to_string()],
        })
        .unwrap();
        let (status, red_root_json) = send_http(
            addr,
            "POST",
            "/v1/delegate/root",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer adm-sec"),
            ],
            &red_root_body,
        )
        .await;
        assert_eq!(status, 200);
        let red_permit = red_root_json["delegation_permit"]
            .as_str()
            .unwrap()
            .to_string();

        let declass_with_permit = serde_json::to_vec(&DeclassifyRequest {
            object_id: "obj-http".to_string(),
            object_version: None,
            workspace_id: None,
            content_sha256: "0123456789abcdef".to_string(),
            from_label: dbox_proto::TaintLabel::from_tags(["secret:env:prod"], Vec::<&str>::new()),
            to_label: dbox_proto::TaintLabel::empty(),
            requester: "agent-a".to_string(),
            reason: "redacted".to_string(),
            release_approval: None,
            delegation_permit: Some(red_permit),
        })
        .unwrap();
        let (status, dec_ok) = send_http(
            addr,
            "POST",
            "/v1/taint/declassify",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-red"),
            ],
            &declass_with_permit,
        )
        .await;
        assert_eq!(status, 200, "env-redactor declassify failed: {dec_ok}");
        assert_eq!(dec_ok["object_id"], "obj-http");

        // POST /v1/approvals (AdminAuth) + compat POST /v1/taint/approval + POST /v1/taint/endorse.
        let appr_body = serde_json::to_vec(&IssueApprovalRequest {
            object_id: "obj-end".to_string(),
            action: Some(dbox_proto::ACTION_TAINT_ENDORSE.to_string()),
            workspace_id: None,
            object_version: None,
            from_label: None,
            content_sha256: "fedcba9876543210".to_string(),
            to_label: dbox_proto::TaintLabel::empty(),
            requester: None,
            ttl_secs: 60,
        })
        .unwrap();
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/approvals",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-red"),
            ],
            &appr_body,
        )
        .await;
        assert_eq!(status, 403);

        let (status, appr_json) = send_http(
            addr,
            "POST",
            "/v1/taint/approval",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer adm-sec"),
            ],
            &appr_body,
        )
        .await;
        assert_eq!(status, 200);
        assert!(appr_json["release_approval"].is_string());
        assert_eq!(appr_json["release_approval"], appr_json["approval_token"]);

        let endorse_body = serde_json::to_vec(&EndorseRequest {
            object_id: "obj-end".to_string(),
            object_version: None,
            workspace_id: None,
            content_sha256: "fedcba9876543210".to_string(),
            remove_defects: vec!["untrusted:web".to_string()],
            requester: "agent-b".to_string(),
            reason: "human verified".to_string(),
            release_approval: Some(appr_json["release_approval"].as_str().unwrap().to_string()),
            delegation_permit: None,
        })
        .unwrap();
        let (status, end_json) = send_http(
            addr,
            "POST",
            "/v1/taint/endorse",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer adm-sec"),
            ],
            &endorse_body,
        )
        .await;
        assert_eq!(status, 200, "endorse failed: {end_json}");
        assert_eq!(end_json["object_id"], "obj-end");

        // POST /v1/agent/{agent_id}/epoch and POST /v1/task/{task_id}/close (AdminAuth).
        let epoch_body = serde_json::to_vec(&AdvanceEpochRequest {
            task_id: Some("task-http-1".to_string()),
        })
        .unwrap();
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/agent/agent-a/epoch",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-a"),
            ],
            &epoch_body,
        )
        .await;
        assert_eq!(status, 403);

        let (status, epoch_json) = send_http(
            addr,
            "POST",
            "/v1/agent/agent-a/epoch",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer adm-sec"),
            ],
            &epoch_body,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(epoch_json["epoch"], 1);

        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/task/task-http-1/close",
            &[("Authorization", "Bearer tok-a")],
            b"{}",
        )
        .await;
        assert_eq!(status, 403);

        let (status, close_json) = send_http(
            addr,
            "POST",
            "/v1/task/task-http-1/close",
            &[("Authorization", "Bearer adm-sec")],
            b"{}",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(close_json["closed"], true);

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_message_declass_override_caller_matrix_across_decide_and_record() {
        let policy = r#"
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);
@id("allow_msg")
permit (principal, action == Box::Action::"agent:message", resource);
@id("forbid_conf_msg")
forbid (principal, action == Box::Action::"agent:message", resource)
when {
    context has dbox &&
    !context.dbox.payload_conf_classes.isEmpty()
};
@id("allow_declass_approval")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean &&
    context.dbox.transition.approval_verified
};
"#;
        let reg = dbox_proto::RegistryConfig::from_toml_str(
            r#"
[[resources]]
id = "env-files"
match = ["fs:**/.env"]
tags = ["secret:env:prod"]
"#,
        )
        .expect("parse test registry");
        let svc = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(policy.to_string()),
                    ..PdpConfig::default()
                },
                crate::pdp::RuntimeOptions::default(),
                crate::pdp::SecurityConfig {
                    delegation: None,
                    registry: Some(reg),
                    ifc_enabled: true,
                    approval_key: Some(b"http-msg-approval-key".to_vec()),
                    ..crate::pdp::SecurityConfig::default()
                },
            )
            .expect("open service"),
        );
        let auth = AuthConfig {
            admin_token: Some("adm-msg".to_string()),
            scoped_tokens: vec![
                ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "g1".to_string(),
                },
                ScopedToken {
                    token: "tok-other".to_string(),
                    agent_id: "agent-other".to_string(),
                    group_id: "g1".to_string(),
                },
            ],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&svc), auth)).await;

        // Taint agent-a with secret:env:prod.
        let read_body = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-a",
            "g1",
            KIND_REQUEST,
            "r-env",
            "/proj/.env",
        )))
        .unwrap();
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-a"),
            ],
            &read_body,
        )
        .await;
        assert_eq!(status, 200);

        // Admin approves message declassification to empty conf.
        let msg_sha = dbox_proto::sha256_hex(b"approved-public-msg");
        let appr = svc
            .issue_approval(IssueApprovalRequest {
                object_id: "msg-http-1".to_string(),
                action: Some(dbox_proto::ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: None,
                object_version: None,
                from_label: None,
                content_sha256: msg_sha.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-a".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        svc.declassify(
            None,
            DeclassifyRequest {
                object_id: "msg-http-1".to_string(),
                object_version: None,
                workspace_id: None,
                content_sha256: msg_sha.clone(),
                from_label: dbox_proto::TaintLabel::from_tags(
                    ["secret:env:prod"],
                    std::iter::empty::<&str>(),
                ),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: "agent-a".to_string(),
                reason: "approved".to_string(),
                release_approval: Some(appr.release_approval),
                delegation_permit: None,
            },
        )
        .unwrap();

        let build_msg_event = |kind: &str, req_id: &str, to_agent: &str, sha: &str| {
            dbox_proto::build_event(
                &NodeIdentity::new("agent-a", "g1"),
                dbox_proto::ACTION_AGENT_MESSAGE,
                kind,
                req_id,
                &[
                    (
                        "from_agent",
                        dogwood_language::Value::String("agent-a".to_string()),
                    ),
                    (
                        "to_agent",
                        dogwood_language::Value::String(to_agent.to_string()),
                    ),
                    (
                        "to_group",
                        dogwood_language::Value::String("g1".to_string()),
                    ),
                    (
                        "task_id",
                        dogwood_language::Value::String("default".to_string()),
                    ),
                    (
                        "message_id",
                        dogwood_language::Value::String("msg-http-1".to_string()),
                    ),
                    (
                        "content_sha256",
                        dogwood_language::Value::String(sha.to_string()),
                    ),
                ],
                None,
            )
        };
        let msg_ev = build_msg_event(KIND_REQUEST, "m-msg-1", "agent-b", &msg_sha);
        let msg_req = DecideRequest::with_envelope(
            dbox_proto::event_to_json(&msg_ev),
            dbox_proto::RequestEnvelope {
                content_sha256: Some(msg_sha.clone()),
                ..Default::default()
            },
        );
        let msg_body = serde_json::to_vec(&msg_req).unwrap();

        let admin_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer adm-msg"),
        ];
        let scoped_a_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer tok-a"),
        ];
        let scoped_other_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer tok-other"),
        ];
        let unauth_hdrs = [("Content-Type", "application/json")];

        // 1. Unauthenticated caller against auth-enabled router is rejected 401 on decide & record.
        let (st, _) = send_http(addr, "POST", "/v1/decide", &unauth_hdrs, &msg_body).await;
        assert_eq!(st, 401);
        let rec_approved_admin = serde_json::to_vec(&RecordRequest::with_envelope(
            dbox_proto::event_to_json(&build_msg_event(
                KIND_RESPONSE,
                "m-rec-admin",
                "agent-b",
                &msg_sha,
            )),
            dbox_proto::RequestEnvelope {
                content_sha256: Some(msg_sha.clone()),
                ..Default::default()
            },
        ))
        .unwrap();
        let (st, _) = send_http(
            addr,
            "POST",
            "/v1/record",
            &unauth_hdrs,
            &rec_approved_admin,
        )
        .await;
        assert_eq!(st, 401);

        // 2. Admin Key applies approved digest override on BOTH /v1/decide and /v1/record,
        //    leaving recipient `agent-b` clean of removed `secret:env:prod`.
        let (status, resp_admin) =
            send_http(addr, "POST", "/v1/decide", &admin_hdrs, &msg_body).await;
        assert_eq!(status, 200);
        assert_eq!(resp_admin["decision"], "allow");
        let (status, _) =
            send_http(addr, "POST", "/v1/record", &admin_hdrs, &rec_approved_admin).await;
        assert_eq!(status, 200);
        let state_b = svc.taint_state(Some("agent-b"), None).unwrap();
        assert!(
            state_b
                .principals
                .iter()
                .all(|p| !p.label.conf.contains("secret:env:prod")),
            "Admin /v1/record of approved message must not taint recipient with removed conf"
        );

        // 3. Scoped key for `agent-a` applies approved digest override on BOTH /v1/decide and
        //    /v1/record, leaving recipient `agent-c` clean; impersonation by `agent-other` is 403.
        let (status, resp_scoped) =
            send_http(addr, "POST", "/v1/decide", &scoped_a_hdrs, &msg_body).await;
        assert_eq!(status, 200);
        assert_eq!(resp_scoped["decision"], "allow");
        let rec_approved_scoped = serde_json::to_vec(&RecordRequest::with_envelope(
            dbox_proto::event_to_json(&build_msg_event(
                KIND_RESPONSE,
                "m-rec-scoped",
                "agent-c",
                &msg_sha,
            )),
            dbox_proto::RequestEnvelope {
                content_sha256: Some(msg_sha.clone()),
                ..Default::default()
            },
        ))
        .unwrap();
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/record",
            &scoped_a_hdrs,
            &rec_approved_scoped,
        )
        .await;
        assert_eq!(status, 200);
        let state_c = svc.taint_state(Some("agent-c"), None).unwrap();
        assert!(
            state_c
                .principals
                .iter()
                .all(|p| !p.label.conf.contains("secret:env:prod")),
            "Scoped /v1/record of approved message must not taint recipient with removed conf"
        );

        let (st_imp_dec, _) =
            send_http(addr, "POST", "/v1/decide", &scoped_other_hdrs, &msg_body).await;
        assert_eq!(st_imp_dec, 403);
        let (st_imp_rec, _) = send_http(
            addr,
            "POST",
            "/v1/record",
            &scoped_other_hdrs,
            &rec_approved_scoped,
        )
        .await;
        assert_eq!(st_imp_rec, 403);

        // 4. Unapproved digest is denied on /v1/decide for BOTH Admin and Scoped callers.
        let unapproved_sha = dbox_proto::sha256_hex(b"unapproved-secret-msg");
        let unapproved_dec = serde_json::to_vec(&DecideRequest::with_envelope(
            dbox_proto::event_to_json(&build_msg_event(
                KIND_REQUEST,
                "m-unappr-dec",
                "agent-d",
                &unapproved_sha,
            )),
            dbox_proto::RequestEnvelope {
                content_sha256: Some(unapproved_sha.clone()),
                ..Default::default()
            },
        ))
        .unwrap();
        let (st, unappr_admin) =
            send_http(addr, "POST", "/v1/decide", &admin_hdrs, &unapproved_dec).await;
        assert_eq!(st, 200);
        assert_eq!(unappr_admin["decision"], "deny");
        let (st, unappr_scoped) =
            send_http(addr, "POST", "/v1/decide", &scoped_a_hdrs, &unapproved_dec).await;
        assert_eq!(st, 200);
        assert_eq!(unappr_scoped["decision"], "deny");

        // 5. Auth-disabled router (`CallerIdentity::Unauthenticated`) allows approved override on
        //    both /v1/decide and /v1/record without tainting recipient `agent-e`.
        let (open_addr, open_handle) = spawn_router(build_router(Arc::clone(&svc))).await;
        let (st, open_dec) =
            send_http(open_addr, "POST", "/v1/decide", &unauth_hdrs, &msg_body).await;
        assert_eq!(st, 200);
        assert_eq!(open_dec["decision"], "allow");
        let open_rec = serde_json::to_vec(&RecordRequest::with_envelope(
            dbox_proto::event_to_json(&build_msg_event(
                KIND_RESPONSE,
                "m-rec-open",
                "agent-e",
                &msg_sha,
            )),
            dbox_proto::RequestEnvelope {
                content_sha256: Some(msg_sha.clone()),
                ..Default::default()
            },
        ))
        .unwrap();
        let (st, _) = send_http(open_addr, "POST", "/v1/record", &unauth_hdrs, &open_rec).await;
        assert_eq!(st, 200);
        let state_e = svc.taint_state(Some("agent-e"), None).unwrap();
        assert!(
            state_e
                .principals
                .iter()
                .all(|p| !p.label.conf.contains("secret:env:prod")),
            "auth-disabled /v1/record of approved message must preserve override semantics"
        );

        // 6. Exercise `/v1/record` propagation directly (`defer_taint_to_record_only = true`) across
        //    Admin, Scoped, and Unauthenticated callers: approved digest stays clean while
        //    unapproved digest propagates sender confidentiality to recipient on `/v1/record`.
        let rec_svc = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(policy.to_string()),
                    ..PdpConfig::default()
                },
                crate::pdp::RuntimeOptions {
                    bench_options: crate::pdp::SecurityBenchOptions {
                        defer_taint_to_record_only: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                crate::pdp::SecurityConfig {
                    delegation: None,
                    registry: Some(
                        dbox_proto::RegistryConfig::from_toml_str(
                            r#"
[[resources]]
id = "env-files"
match = ["fs:**/.env"]
tags = ["secret:env:prod"]
"#,
                        )
                        .unwrap(),
                    ),
                    ifc_enabled: true,
                    approval_key: Some(b"http-msg-approval-key".to_vec()),
                    ..crate::pdp::SecurityConfig::default()
                },
            )
            .expect("open record-mode service"),
        );
        let rec_auth = AuthConfig {
            admin_token: Some("adm-msg".to_string()),
            scoped_tokens: vec![ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "g1".to_string(),
            }],
        };
        let (rec_addr, rec_handle) =
            spawn_router(build_router_with_auth(Arc::clone(&rec_svc), rec_auth)).await;
        let (rec_open_addr, rec_open_handle) =
            spawn_router(build_router(Arc::clone(&rec_svc))).await;

        let read_resp = serde_json::to_vec(&RecordRequest::new(fs_read_event_json(
            "agent-a",
            "g1",
            KIND_RESPONSE,
            "r-env-rec",
            "/proj/.env",
        )))
        .unwrap();
        assert_eq!(
            send_http(rec_addr, "POST", "/v1/record", &scoped_a_hdrs, &read_resp)
                .await
                .0,
            200
        );
        let rec_appr = rec_svc
            .issue_approval(IssueApprovalRequest {
                object_id: "msg-http-1".to_string(),
                action: Some(dbox_proto::ACTION_TAINT_DECLASSIFY.to_string()),
                workspace_id: None,
                object_version: None,
                from_label: None,
                content_sha256: msg_sha.clone(),
                to_label: dbox_proto::TaintLabel::empty(),
                requester: Some("agent-a".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        rec_svc
            .declassify(
                None,
                DeclassifyRequest {
                    object_id: "msg-http-1".to_string(),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: msg_sha.clone(),
                    from_label: dbox_proto::TaintLabel::from_tags(
                        ["secret:env:prod"],
                        std::iter::empty::<&str>(),
                    ),
                    to_label: dbox_proto::TaintLabel::empty(),
                    requester: "agent-a".to_string(),
                    reason: "approved-rec-mode".to_string(),
                    release_approval: Some(rec_appr.release_approval),
                    delegation_permit: None,
                },
            )
            .unwrap();

        for (target_addr, hdrs, req_id, recipient) in [
            (rec_addr, admin_hdrs.as_slice(), "rm-admin", "rec-admin"),
            (
                rec_addr,
                scoped_a_hdrs.as_slice(),
                "rm-scoped",
                "rec-scoped",
            ),
            (rec_open_addr, unauth_hdrs.as_slice(), "rm-open", "rec-open"),
        ] {
            let body = serde_json::to_vec(&RecordRequest::with_envelope(
                dbox_proto::event_to_json(&build_msg_event(
                    KIND_RESPONSE,
                    req_id,
                    recipient,
                    &msg_sha,
                )),
                dbox_proto::RequestEnvelope {
                    content_sha256: Some(msg_sha.clone()),
                    ..Default::default()
                },
            ))
            .unwrap();
            assert_eq!(
                send_http(target_addr, "POST", "/v1/record", hdrs, &body)
                    .await
                    .0,
                200
            );
            let st_rec = rec_svc.taint_state(Some(recipient), None).unwrap();
            assert!(
                st_rec
                    .principals
                    .iter()
                    .all(|p| !p.label.conf.contains("secret:env:prod")),
                "approved digest on /v1/record must keep {recipient} free of removed conf"
            );
        }

        let unapproved_rec = serde_json::to_vec(&RecordRequest::with_envelope(
            dbox_proto::event_to_json(&build_msg_event(
                KIND_RESPONSE,
                "rm-unappr",
                "rec-unappr",
                &unapproved_sha,
            )),
            dbox_proto::RequestEnvelope {
                content_sha256: Some(unapproved_sha),
                ..Default::default()
            },
        ))
        .unwrap();
        assert_eq!(
            send_http(
                rec_addr,
                "POST",
                "/v1/record",
                &scoped_a_hdrs,
                &unapproved_rec
            )
            .await
            .0,
            200
        );
        let state_unappr = rec_svc.taint_state(Some("rec-unappr"), None).unwrap();
        assert!(
            state_unappr
                .principals
                .iter()
                .any(|p| p.label.conf.contains("secret:env:prod")),
            "unapproved digest must still taint recipient on /v1/record"
        );

        rec_open_handle.abort();
        rec_handle.abort();
        open_handle.abort();
        handle.abort();
    }

    #[tokio::test]
    async fn http_reset_agent_risk_requires_admin_auth_and_clears_score() {
        let risk_policy = r#"
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);

@id("deny_risky_http")
@risk("high")
forbid (principal, action == Box::Action::"http:request", resource);

@id("allow_http")
permit (principal, action == Box::Action::"http:request", resource);
"#;
        let deleg_cfg =
            crate::deleg::DelegationConfig::with_key("k1", b"secret-k1-0123456789".to_vec());
        let service = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(risk_policy.to_string()),
                    ..PdpConfig::default()
                },
                crate::pdp::RuntimeOptions::default(),
                crate::pdp::SecurityConfig {
                    delegation: Some(deleg_cfg),
                    ..crate::pdp::SecurityConfig::default()
                },
            )
            .unwrap(),
        );
        let auth = AuthConfig {
            admin_token: Some("adm-risk".to_string()),
            scoped_tokens: vec![ScopedToken {
                token: "tok-risk".to_string(),
                agent_id: "agent-r".to_string(),
                group_id: "g1".to_string(),
            }],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;

        // Trigger an @risk rule hit on agent-r.
        let http_ev = dbox_proto::build_event(
            &NodeIdentity::new("agent-r", "g1"),
            dbox_proto::ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "r-risk-1",
            &[
                (
                    "host",
                    dogwood_language::Value::String("evil.example".into()),
                ),
                ("port", dogwood_language::Value::Int(443)),
                ("method", dogwood_language::Value::String("POST".into())),
                ("path", dogwood_language::Value::String("/".into())),
                ("body_bytes", dogwood_language::Value::Int(8)),
                ("intercepted", dogwood_language::Value::Bool(true)),
            ],
            None,
        );
        let dec = service
            .decide(DecideRequest::new(dbox_proto::event_to_json(&http_ev)))
            .unwrap();
        assert_eq!(dec.decision, dbox_proto::DecisionKind::Deny);
        assert!(
            dec.determining_policies
                .iter()
                .any(|p| p.id == "deny_risky_http"),
            "expected deny_risky_http in determining_policies, got {:?}, errors={:?}",
            dec.determining_policies,
            dec.errors
        );

        // Scoped agent key MUST receive 403 on admin risk reset endpoint.
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/agent/agent-r/risk/reset",
            &[("Authorization", "Bearer tok-risk")],
            b"",
        )
        .await;
        assert_eq!(status, 403, "non-admin key must be forbidden");

        // Admin key clears the accumulated risk score and returns previous_risk=1 -> 0.
        let (status, body1) = send_http(
            addr,
            "POST",
            "/v1/agent/agent-r/risk/reset",
            &[("Authorization", "Bearer adm-risk")],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body1["agent_id"], "agent-r");
        assert_eq!(body1["previous_risk"], 1);
        assert_eq!(body1["risk"], 0);

        let (status, body2) = send_http(
            addr,
            "POST",
            "/v1/agent/agent-r/risk/reset",
            &[("Authorization", "Bearer adm-risk")],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body2["previous_risk"], 0);
        assert_eq!(body2["risk"], 0);

        handle.abort();
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_security_fastpath_and_mutating_counters_with_admin_auth() {
        let reg = dbox_proto::RegistryConfig::from_toml_str(
            r#"
[[resources]]
id = "env-files"
match = ["fs:**/.env"]
tags = ["secret:env:prod"]
"#,
        )
        .expect("parse test registry");
        let service = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    db_path: None,
                    initial_policy: Some(
                        r#"permit (principal, action == Box::Action::"fs:read", resource);"#
                            .to_string(),
                    ),
                    ..PdpConfig::default()
                },
                crate::RuntimeOptions::default(),
                crate::SecurityConfig {
                    delegation: None,
                    registry: Some(reg),
                    ifc_enabled: true,
                    ..crate::SecurityConfig::default()
                },
            )
            .unwrap(),
        );
        let auth = AuthConfig {
            admin_token: Some("adm-metrics".to_string()),
            scoped_tokens: vec![ScopedToken {
                token: "agt-metrics".to_string(),
                agent_id: "agent-m".to_string(),
                group_id: "g1".to_string(),
            }],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;

        // Unauthenticated -> 401; agent key -> 403; admin key -> 200.
        let (st_unauth, _) = send_http(addr, "GET", "/v1/metrics", &[], b"").await;
        assert_eq!(st_unauth, 401);
        let (st_node, _) = send_http(
            addr,
            "GET",
            "/v1/metrics",
            &[("Authorization", "Bearer agt-metrics")],
            b"",
        )
        .await;
        assert_eq!(st_node, 403);

        // One clean read (fastpath) + one secret read (mutating).
        let clean_body = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-m",
            "g1",
            KIND_REQUEST,
            "m-req-1",
            "~/proj/public.txt",
        )))
        .unwrap();
        let (st1, _) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Authorization", "Bearer agt-metrics"),
                ("Content-Type", "application/json"),
            ],
            &clean_body,
        )
        .await;
        assert_eq!(st1, 200);

        let secret_body = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-m",
            "g1",
            KIND_REQUEST,
            "m-req-2",
            "~/proj/.env",
        )))
        .unwrap();
        let (st2, _) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Authorization", "Bearer agt-metrics"),
                ("Content-Type", "application/json"),
            ],
            &secret_body,
        )
        .await;
        assert_eq!(st2, 200);

        let (st_adm, body) = send_http(
            addr,
            "GET",
            "/v1/metrics",
            &[("Authorization", "Bearer adm-metrics")],
            b"",
        )
        .await;
        assert_eq!(st_adm, 200);
        assert_eq!(body["security_fastpath_decisions"], 1);
        assert_eq!(body["security_mutating_decisions"], 1);
        assert_eq!(body["audit_commit_txns"], 2);
        assert_eq!(body["audit_committed_records"], 2);
        assert!(body["commit_txns"].as_u64().unwrap() >= 2);
        assert_eq!(body["committed_events"].as_u64().unwrap(), 2);
        assert!(body["max_batch_size"].as_u64().unwrap() >= 1);
        assert_eq!(body["replayed_events_total"].as_u64().unwrap(), 0);
        assert!(
            body.get("meta_commit_txns")
                .and_then(|v| v.as_u64())
                .is_some()
        );

        // Existing `MetricsResponse` wire type still deserializes cleanly without regression.
        let parsed: MetricsResponse =
            serde_json::from_value(body).expect("MetricsResponse backward compatibility");
        assert_eq!(parsed.committed_events, 2);

        handle.abort();
    }

    #[tokio::test]
    async fn http_decide_and_record_canonicalize_fs_paths_and_block_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let policy = r#"
@id("fs_read")
permit (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "~" ||
    context.input.path == "~/proj" ||
    context.input.path like "~/proj/*" ||
    context.input.path == "/workspace" ||
    context.input.path like "/workspace/*"
};

@id("forbid_env")
forbid (principal, action == Box::Action::"fs:read", resource)
when {
    context.input.path == "/workspace/.env"
};
"#;
        let service = Arc::new(
            PdpService::open(PdpConfig {
                db_path: Some(dir.path().join("http-path-canon.redb")),
                initial_policy: Some(policy.into()),
                ..Default::default()
            })
            .unwrap(),
        );
        let auth = AuthConfig {
            admin_token: Some("adm-path-canon".into()),
            scoped_tokens: vec![ScopedToken {
                token: "nod-path-canon".into(),
                agent_id: "agent-http".into(),
                group_id: "g1".into(),
            }],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;

        for (idx, path) in [
            "/workspace/../etc/passwd",
            "~/proj/../.ssh/id_rsa",
            "/workspace/./../etc/shadow",
            "/workspace/sub/../../etc/passwd",
            "/workspace/./.env",
        ]
        .into_iter()
        .enumerate()
        {
            let body = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
                "agent-http",
                "g1",
                KIND_REQUEST,
                &format!("http-trav-{idx}"),
                path,
            )))
            .unwrap();
            let (status, resp) = send_http(
                addr,
                "POST",
                "/v1/decide",
                &[
                    ("Authorization", "Bearer nod-path-canon"),
                    ("Content-Type", "application/json"),
                ],
                &body,
            )
            .await;
            assert_eq!(status, 200);
            assert_eq!(
                resp["decision"], "deny",
                "HTTP POST /v1/decide must deny `{path}`, got {resp}"
            );
        }

        // Above-root traversal must still return HTTP 400 INVALID_EVENT_PAYLOAD on decide & record.
        let bad_decide = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-http",
            "g1",
            KIND_REQUEST,
            "http-above-root-dec",
            "/workspace/../../etc/passwd",
        )))
        .unwrap();
        let (st_dec, err_dec) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Authorization", "Bearer nod-path-canon"),
                ("Content-Type", "application/json"),
            ],
            &bad_decide,
        )
        .await;
        assert_eq!(st_dec, 400);
        assert_eq!(err_dec["error"]["code"], error_code::INVALID_EVENT_PAYLOAD);

        let bad_record = serde_json::to_vec(&RecordRequest::new(fs_read_event_json(
            "agent-http",
            "g1",
            KIND_RESPONSE,
            "http-above-root-rec",
            "/workspace/../../etc/passwd",
        )))
        .unwrap();
        let (st_rec, err_rec) = send_http(
            addr,
            "POST",
            "/v1/record",
            &[
                ("Authorization", "Bearer nod-path-canon"),
                ("Content-Type", "application/json"),
            ],
            &bad_record,
        )
        .await;
        assert_eq!(st_rec, 400);
        assert_eq!(err_rec["error"]["code"], error_code::INVALID_EVENT_PAYLOAD);

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn layered_policy_roles_and_resource_group_routes_enforce_admin_auth_and_token_roles() {
        let auth = AuthConfig {
            admin_token: Some("adm-layered".to_string()),
            scoped_tokens: vec![ScopedToken {
                token: "agt-layered".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "g1".to_string(),
            }],
        };
        let service = open_test_service();
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;

        // Every admin endpoint must reject unauthenticated (401) and agent-key (403) callers.
        for (method, path) in [
            ("GET", "/v1/policies/documents"),
            ("GET", "/v1/policies/documents/default"),
            ("GET", "/v1/roles"),
            ("GET", "/v1/agents/agent-1/roles"),
            ("GET", "/v1/resources/groups"),
            ("GET", "/v1/resources/groups/missing"),
            ("GET", "/v1/registry"),
            ("GET", "/v1/verification/bundle"),
        ] {
            let (st_no_auth, body_no_auth) = send_http(addr, method, path, &[], b"").await;
            assert_eq!(st_no_auth, 401, "{method} {path} without auth");
            assert_eq!(body_no_auth["error"]["code"], ERR_UNAUTHORIZED);

            let (st_node, body_node) = send_http(
                addr,
                method,
                path,
                &[("Authorization", "Bearer agt-layered")],
                b"",
            )
            .await;
            assert_eq!(st_node, 403, "{method} {path} with agent key");
            assert_eq!(body_node["error"]["code"], ERR_FORBIDDEN);
        }

        let admin_json_headers = [
            ("Authorization", "Bearer adm-layered"),
            ("Content-Type", "application/json"),
        ];

        // Create role hierarchy: coder -> readonly (each bumps bundle generation).
        let (st, _) = send_http(
            addr,
            "PUT",
            "/v1/roles/readonly",
            &admin_json_headers,
            br#"{"description":"Read only","parent_roles":[]}"#,
        )
        .await;
        assert_eq!(st, 200);
        let (st, _) = send_http(
            addr,
            "PUT",
            "/v1/roles/coder",
            &admin_json_headers,
            br#"{"description":"Coder","parent_roles":["readonly"]}"#,
        )
        .await;
        assert_eq!(st, 200);

        // Assign `coder` to `agent-a` globally (generation = 3).
        let (st, roles_resp) = send_http(
            addr,
            "PUT",
            "/v1/agents/agent-a/roles",
            &admin_json_headers,
            br#"{"roles":["coder"],"group_id":null}"#,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(roles_resp["global_roles"], serde_json::json!(["coder"]));

        // Upsert role policy document requiring `Box::Role::"coder"` for shell:exec.
        let doc_payload = serde_json::to_vec(&serde_json::json!({
            "layer": "role",
            "description": "Coder shell",
            "enabled": true,
            "priority": 10,
            "source": "@id(\"coder_shell\")\npermit (principal in Box::Role::\"coder\", action == Box::Action::\"shell:exec\", resource);\n",
            "expected_generation": 3
        }))
        .unwrap();
        let (st, put_doc) = send_http(
            addr,
            "PUT",
            "/v1/policies/documents/role-coder",
            &admin_json_headers,
            &doc_payload,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(put_doc["generation"], 4);
        assert_eq!(put_doc["document"]["id"], "role-coder");

        // Validate disabling the doc via POST /v1/policies/documents/validate.
        let val_payload = serde_json::to_vec(&serde_json::json!({
            "document_id": "role-coder",
            "layer": "role",
            "enabled": false,
            "priority": 10,
            "source": "@id(\"coder_shell\")\npermit (principal in Box::Role::\"coder\", action == Box::Action::\"shell:exec\", resource);\n"
        }))
        .unwrap();
        let (st, val_resp) = send_http(
            addr,
            "POST",
            "/v1/policies/documents/validate",
            &admin_json_headers,
            &val_payload,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(val_resp["valid"], true);
        assert_eq!(val_resp["rule_count"], 1);

        // Issue a dynamic Bearer token for `agent-a@g1` restricted to `roles: ["readonly"]`.
        let tok_payload = serde_json::to_vec(&serde_json::json!({
            "agent_id": "agent-a",
            "group_id": "g1",
            "ambient": true,
            "roles": ["readonly"]
        }))
        .unwrap();
        let (st, tok_resp) = send_http(
            addr,
            "POST",
            "/v1/tokens",
            &admin_json_headers,
            &tok_payload,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(tok_resp["roles"], serde_json::json!(["readonly"]));
        let narrow_token = tok_resp["token"].as_str().unwrap().to_string();

        // With the full agent key, `agent-a` uses Registry (`coder`) -> shell:exec Allowed.
        let shell_req = serde_json::to_vec(&DecideRequest::new(
            crate::test_helpers::shell_exec_event_json("agent-a", "g1", "sh-1"),
        ))
        .unwrap();
        let (st, allow_res) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Authorization", "Bearer agt-layered"),
                ("Content-Type", "application/json"),
            ],
            &shell_req,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(allow_res["decision"], "allow");

        // With the role-narrowed dynamic token (`readonly`), `agent-a` is DENIED shell:exec.
        let shell_req_narrow = serde_json::to_vec(&DecideRequest::new(
            crate::test_helpers::shell_exec_event_json("agent-a", "g1", "sh-2"),
        ))
        .unwrap();
        let bearer = format!("Bearer {narrow_token}");
        let (st, deny_res) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Authorization", bearer.as_str()),
                ("Content-Type", "application/json"),
            ],
            &shell_req_narrow,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(deny_res["decision"], "deny");

        // PATCH /v1/policies/documents/role-coder/enabled -> false, then DELETE.
        let (st, patch_res) = send_http(
            addr,
            "PATCH",
            "/v1/policies/documents/role-coder/enabled",
            &admin_json_headers,
            br#"{"enabled":false,"expected_generation":4}"#,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(patch_res["document"]["enabled"], false);
        assert_eq!(patch_res["generation"], 5);

        let (st, del_res) = send_http(
            addr,
            "DELETE",
            "/v1/policies/documents/role-coder?expected_generation=5",
            &[("Authorization", "Bearer adm-layered")],
            b"",
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(del_res["deleted_id"], "role-coder");
        assert_eq!(del_res["generation"], 6);

        // Resource group CRUD over HTTP.
        let rg_payload = serde_json::to_vec(&serde_json::json!({
            "description": "Protected configs",
            "enabled": true,
            "tags": ["res:config"],
            "matchers": [{ "kind": "fs_path", "pattern": "/workspace/config/*" }]
        }))
        .unwrap();
        let (st, rg_put) = send_http(
            addr,
            "PUT",
            "/v1/resources/groups/configs",
            &admin_json_headers,
            &rg_payload,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(rg_put["id"], "configs");
        let (st, rg_del) = send_http(
            addr,
            "DELETE",
            "/v1/resources/groups/configs",
            &[("Authorization", "Bearer adm-layered")],
            b"",
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(rg_del["deleted"], true);

        handle.abort();
    }

    #[tokio::test]
    async fn completions_lifecycle_sse_stream_operation_trace_and_workspace_isolation() {
        let reg = dbox_proto::RegistryConfig::from_toml_str(
            r#"
[[agents]]
id = "agent-coder"
roles = ["coder"]
workspace = "ws-a"

[[agents]]
id = "env-redactor"
roles = ["env-redactor"]
workspace = "ws-a"

[[agents]]
id = "agent-other"
roles = ["coder"]
workspace = "ws-b"

[[resources]]
id = "env-secrets"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]
"#,
        )
        .unwrap();

        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write", Box::Action::"fs:move"], resource);

@id("allow_redactor_declassify")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean &&
    context.dbox.direct_roles.contains("env-redactor")
};

@id("allow_redactor_review_status")
permit (principal, action == Box::Action::"operation:review_status", resource)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("env-redactor")
};
"#;
        let service = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(policy.to_string()),
                    ..Default::default()
                },
                crate::RuntimeOptions::default(),
                crate::SecurityConfig {
                    registry: Some(reg),
                    ifc_enabled: true,
                    approval_key: Some(b"http-comp-key-0123456789".to_vec()),
                    ..crate::SecurityConfig::default()
                },
            )
            .unwrap(),
        );
        let adm_comp = test_admin_key("comp");
        let agt_coder_a = test_agent_key("coder_a");
        let agt_redactor_a = test_agent_key("redactor_a");
        let agt_other_b = test_agent_key("other_b");
        let auth = AuthConfig {
            admin_token: Some(adm_comp.clone()),
            scoped_tokens: vec![
                ScopedToken {
                    token: agt_coder_a.clone(),
                    agent_id: "agent-coder".to_string(),
                    group_id: "ws-a".to_string(),
                },
                ScopedToken {
                    token: agt_redactor_a.clone(),
                    agent_id: "env-redactor".to_string(),
                    group_id: "ws-a".to_string(),
                },
                ScopedToken {
                    token: agt_other_b.clone(),
                    agent_id: "agent-other".to_string(),
                    group_id: "ws-b".to_string(),
                },
            ],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;

        let coder_bearer = test_bearer(&agt_coder_a);
        let redactor_bearer = test_bearer(&agt_redactor_a);
        let other_bearer = test_bearer(&agt_other_b);
        let admin_bearer = test_bearer(&adm_comp);
        let coder_hdrs = [
            ("Authorization", coder_bearer.as_str()),
            ("Content-Type", "application/json"),
        ];
        let redactor_hdrs = [
            ("Authorization", redactor_bearer.as_str()),
            ("Content-Type", "application/json"),
        ];
        let other_hdrs = [
            ("Authorization", other_bearer.as_str()),
            ("Content-Type", "application/json"),
        ];
        let admin_hdrs = [
            ("Authorization", admin_bearer.as_str()),
            ("Content-Type", "application/json"),
        ];

        // Taint `agent-coder` by reading `/workspace/.env`.
        let read_env = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-coder",
            "ws-a",
            KIND_REQUEST,
            "comp-read-env",
            "/workspace/.env",
        )))
        .unwrap();
        let (st, _) = send_http(addr, "POST", "/v1/decide", &coder_hdrs, &read_env).await;
        assert_eq!(st, 200);

        let meta = dbox_proto::FileObjectMeta::new(7, 701, 1);
        let sha1 = dbox_proto::sha256_hex(b"outbox-file-v1");
        let write_req_ev = |req_id: &str| {
            dbox_proto::event_to_json(&dbox_proto::build_event(
                &dbox_proto::NodeIdentity::new("agent-coder", "ws-a"),
                dbox_proto::ACTION_FS_WRITE,
                KIND_REQUEST,
                req_id,
                &[
                    (
                        "path",
                        dogwood_language::Value::String("/workspace/outbox/a.txt".to_string()),
                    ),
                    (
                        "operation",
                        dbox_proto::entity_value(
                            dbox_proto::FS_WRITE_OPERATION_TYPE,
                            "write_content",
                        ),
                    ),
                ],
                None,
            ))
        };
        let write_resp_ev = |req_id: &str, result: &str| {
            dbox_proto::event_to_json(&dbox_proto::build_event(
                &dbox_proto::NodeIdentity::new("agent-coder", "ws-a"),
                dbox_proto::ACTION_FS_WRITE,
                KIND_RESPONSE,
                req_id,
                &[
                    (
                        "path",
                        dogwood_language::Value::String("/workspace/outbox/a.txt".to_string()),
                    ),
                    (
                        "operation",
                        dbox_proto::entity_value(
                            dbox_proto::FS_WRITE_OPERATION_TYPE,
                            "write_content",
                        ),
                    ),
                ],
                Some(&[(
                    "result",
                    dbox_proto::entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, result),
                )]),
            ))
        };

        // 1. Decide + record `descriptor_issued` -> completion record stays "Pending".
        let dec0 = serde_json::to_vec(&DecideRequest::with_envelope(
            write_req_ev("comp-w0"),
            dbox_proto::RequestEnvelope {
                file_meta: Some(meta),
                ..Default::default()
            },
        ))
        .unwrap();
        let (st, _) = send_http(addr, "POST", "/v1/decide", &coder_hdrs, &dec0).await;
        assert_eq!(st, 200);

        let rec0 = serde_json::to_vec(&dbox_proto::RecordRequest::with_envelope(
            write_resp_ev("comp-w0", "descriptor_issued"),
            dbox_proto::RequestEnvelope {
                file_meta: Some(meta),
                ..Default::default()
            },
        ))
        .unwrap();
        let (st, _) = send_http(addr, "POST", "/v1/record", &coder_hdrs, &rec0).await;
        assert_eq!(st, 200);

        let (st, pending_list) = send_http(
            addr,
            "GET",
            "/v1/operations/completions?workspace_id=ws-a",
            &redactor_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(pending_list["completions"].as_array().unwrap().len(), 1);
        assert_eq!(pending_list["completions"][0]["review_status"], "Pending");

        // Cross-workspace Agent Key MUST get 403!
        let (st, _) = send_http(
            addr,
            "GET",
            "/v1/operations/completions?workspace_id=ws-a",
            &other_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 403);

        // Open SSE stream BEFORE recording the completed write to capture live `event: completion`!
        let sse_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req_str = format!(
            "GET /v1/operations/completions/stream?workspace_id=ws-a&since_id=0 HTTP/1.1\r\nHost: localhost\r\nAuthorization: {redactor_bearer}\r\nAccept: text/event-stream\r\n\r\n"
        );
        let req_bytes = req_str.as_bytes();
        let mut written = 0usize;
        while written < req_bytes.len() {
            sse_stream.writable().await.unwrap();
            match sse_stream.try_write(&req_bytes[written..]) {
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("sse write failed: {e}"),
            }
        }

        // 2. Decide + record `completed` with `file_meta` + `file_content_sha256` -> "Ready"
        //    and supersedes previous Pending record for the same `object_ref`!
        let dec1 = serde_json::to_vec(&DecideRequest::with_envelope(
            write_req_ev("comp-w1"),
            dbox_proto::RequestEnvelope {
                file_meta: Some(meta),
                file_content_sha256: Some(sha1.clone()),
                ..Default::default()
            },
        ))
        .unwrap();
        let (st, _) = send_http(addr, "POST", "/v1/decide", &coder_hdrs, &dec1).await;
        assert_eq!(st, 200);

        let rec1 = serde_json::to_vec(&dbox_proto::RecordRequest::with_envelope(
            write_resp_ev("comp-w1", "completed"),
            dbox_proto::RequestEnvelope {
                file_meta: Some(meta),
                file_content_sha256: Some(sha1.clone()),
                ..Default::default()
            },
        ))
        .unwrap();
        let (st, _) = send_http(addr, "POST", "/v1/record", &coder_hdrs, &rec1).await;
        assert_eq!(st, 200);

        // Read SSE chunk and verify `event: completion` with `id:` and JSON payload.
        let mut sse_buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if tokio::time::timeout(std::time::Duration::from_millis(250), sse_stream.readable())
                .await
                .is_err()
            {
                continue;
            }
            match sse_stream.try_read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    sse_buf.extend_from_slice(&tmp[..n]);
                    let s = String::from_utf8_lossy(&sse_buf);
                    if s.contains("event: completion") && s.contains("comp-w1") {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("sse read failed: {e}"),
            }
        }
        let sse_text = String::from_utf8_lossy(&sse_buf);
        assert!(
            sse_text.contains("event: completion") && sse_text.contains("comp-w1"),
            "SSE stream must emit event: completion for comp-w1, got: {sse_text}"
        );
        drop(sse_stream);

        let (st, ready_list) = send_http(
            addr,
            "GET",
            "/v1/operations/completions?workspace_id=ws-a",
            &admin_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 200);
        let comps = ready_list["completions"].as_array().unwrap();
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0]["review_status"], "Ready");
        assert_eq!(comps[1]["review_status"], "Superseded");
        assert_eq!(comps[0]["content_sha256"], sha1);
        assert_eq!(
            comps[0]["effective_conf_classes"],
            serde_json::json!(["secret:env"])
        );
        let comp_id = comps[0]["completion_id"].as_u64().unwrap();
        let obj_ver = comps[0]["object_version"].as_u64().unwrap();

        // 3. PATCH status -> Scanning (200), mismatched version -> 409 Conflict, cross-ws -> 403.
        let (st, _) = send_http(
            addr,
            "PATCH",
            &format!("/v1/operations/completions/{comp_id}/status"),
            &other_hdrs,
            br#"{"status":"Scanning"}"#,
        )
        .await;
        assert_eq!(st, 403);

        let mismatch_body = serde_json::to_vec(&serde_json::json!({
            "status": "Scanning",
            "object_version": obj_ver + 10
        }))
        .unwrap();
        let (st, _) = send_http(
            addr,
            "PATCH",
            &format!("/v1/operations/completions/{comp_id}/status"),
            &redactor_hdrs,
            &mismatch_body,
        )
        .await;
        assert_eq!(st, 409);

        let scan_body = serde_json::to_vec(&serde_json::json!({
            "status": "Scanning",
            "object_version": obj_ver,
            "content_sha256": sha1
        }))
        .unwrap();
        let (st, scanned) = send_http(
            addr,
            "PATCH",
            &format!("/v1/operations/completions/{comp_id}/status"),
            &redactor_hdrs,
            &scan_body,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(scanned["review_status"], "Scanning");

        // 4. Direct env-redactor calls POST /v1/taint/declassify -> atomically marks Approved!
        let decl_body = serde_json::to_vec(&serde_json::json!({
            "object_id": "/workspace/outbox/a.txt",
            "object_version": obj_ver,
            "workspace_id": "ws-a",
            "content_sha256": sha1,
            "from_label": { "conf": ["secret:env:prod"], "integ": [] },
            "to_label": { "conf": [], "integ": [] },
            "requester": "agent-coder",
            "reason": "redacted-secrets"
        }))
        .unwrap();
        let (st, decl_res) = send_http(
            addr,
            "POST",
            "/v1/taint/declassify",
            &redactor_hdrs,
            &decl_body,
        )
        .await;
        assert_eq!(st, 200, "declassify failed: {decl_res}");
        assert!(decl_res["label"]["conf"].as_array().unwrap().is_empty());

        let (st, approved_list) = send_http(
            addr,
            "GET",
            "/v1/operations/completions?workspace_id=ws-a&status=Approved",
            &redactor_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(approved_list["completions"].as_array().unwrap().len(), 1);
        assert_eq!(
            approved_list["completions"][0]["reviewer_id"],
            "env-redactor"
        );

        // 5. GET /v1/operations/{request_id} returns unified operation trace with model_hash.
        let (st, trace) = send_http(addr, "GET", "/v1/operations/comp-w1", &admin_hdrs, b"").await;
        assert_eq!(st, 200);
        assert_eq!(trace["request_id"], "comp-w1");
        assert!(trace["model_hash"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(trace["completions"].as_array().unwrap().len(), 1);
        assert!(!trace["events"].as_array().unwrap().is_empty());

        handle.abort();
    }

    #[tokio::test]
    async fn verification_bundle_registry_crud_keys_approvals_and_quarantine_vs_risk_endpoints() {
        let reg = dbox_proto::RegistryConfig::from_toml_str(
            r#"
[roles]
coder = ["reviewer"]

[[agents]]
id = "agent-a"
roles = ["coder"]
workspace = "ws-1"

[[resources]]
id = "env-secrets"
match = ["fs:/workspace/.env"]
tags = ["secret:env"]
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);

@id("risky_read")
@risk("true")
forbid (principal, action == Box::Action::"fs:read", resource)
when { context.input.path == "/workspace/risky.txt" };
"#;
        let mut deleg =
            crate::DelegationConfig::with_key("k1", b"http-deleg-key-0123456789".to_vec());
        deleg.risk_threshold = 1;
        let service = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(policy.to_string()),
                    ..Default::default()
                },
                crate::RuntimeOptions::default(),
                crate::SecurityConfig {
                    delegation: Some(deleg),
                    registry: Some(reg),
                    ifc_enabled: true,
                    approval_key: Some(b"http-appr-key-0123456789".to_vec()),
                    ..crate::SecurityConfig::default()
                },
            )
            .unwrap(),
        );
        let adm_test = test_admin_key("test");
        let agt_static = test_agent_key("static");
        let auth = AuthConfig {
            admin_token: Some(adm_test.clone()),
            scoped_tokens: vec![ScopedToken {
                token: agt_static.clone(),
                agent_id: "agent-a".to_string(),
                group_id: "ws-1".to_string(),
            }],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;
        let admin_bearer = test_bearer(&adm_test);
        let agent_bearer = test_bearer(&agt_static);
        let admin_hdrs = [
            ("Authorization", admin_bearer.as_str()),
            ("Content-Type", "application/json"),
        ];
        let agent_hdrs = [
            ("Authorization", agent_bearer.as_str()),
            ("Content-Type", "application/json"),
        ];

        // 1. GET /v1/verification/bundle: Admin 200, Agent 403.
        let (st, _) = send_http(addr, "GET", "/v1/verification/bundle", &agent_hdrs, b"").await;
        assert_eq!(st, 403);
        let (st, bundle) =
            send_http(addr, "GET", "/v1/verification/bundle", &admin_hdrs, b"").await;
        assert_eq!(st, 200);
        assert_eq!(bundle["generation"], 0);
        assert!(bundle["model_hash"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(
            bundle["registry_hash"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert!(
            bundle["policy_hash"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert!(
            bundle["schema_hash"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert!(bundle["document_spans"].is_array());
        assert!(!bundle["schema_cedar"].as_str().unwrap().contains("flow_ok"));
        assert!(bundle["runtime_controls"].is_object());

        // 2. /v1/registry CRUD + rollback.
        let (st, reg_get) = send_http(addr, "GET", "/v1/registry", &admin_hdrs, b"").await;
        assert_eq!(st, 200);
        assert!(reg_get["toml"].as_str().unwrap().contains("agent-a"));

        let res_body = serde_json::to_vec(&serde_json::json!({
            "enabled": true,
            "description": "HR secrets",
            "match": ["fs:/workspace/hr/**"],
            "tags": ["secret:hr"]
        }))
        .unwrap();
        let (st, res_put) = send_http(
            addr,
            "PUT",
            "/v1/registry/resources/hr-secrets",
            &admin_hdrs,
            &res_body,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(res_put["generation"], 1);

        let (st, rb_res) = send_http(
            addr,
            "POST",
            "/v1/registry/rollback",
            &admin_hdrs,
            br#"{"target_generation":0,"comment":"rollback registry"}"#,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(rb_res["restored_from"], 0);

        // 3. Primary /v1/keys + require_delegation_effective AND legacy /v1/tokens compat.
        let key_req = serde_json::to_vec(&serde_json::json!({
            "agent_id": "agent-a",
            "workspace_id": "ws-1",
            "roles": ["coder"],
            "require_delegation": true,
            "ttl_secs": 300
        }))
        .unwrap();
        let (st, issued) = send_http(addr, "POST", "/v1/keys", &admin_hdrs, &key_req).await;
        assert_eq!(st, 200);
        let key_id = issued["key_id"].as_str().unwrap().to_string();
        let key_secret = issued["key"].as_str().unwrap().to_string();
        assert!(key_id.starts_with("key_"));
        assert!(key_secret.starts_with(TEST_AGENT_KEY_PREFIX));
        assert_eq!(issued["require_delegation"], true);

        // Using this key WITHOUT delegation_permit MUST fail closed (require_delegation_effective)!
        let bearer = format!("Bearer {key_secret}");
        let req_no_deleg = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-a",
            "ws-1",
            KIND_REQUEST,
            "no-deleg-1",
            "/workspace/readme.md",
        )))
        .unwrap();
        let (st, err_no_deleg) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Authorization", bearer.as_str()),
                ("Content-Type", "application/json"),
            ],
            &req_no_deleg,
        )
        .await;
        assert_eq!(
            st, 403,
            "require_delegation key must reject missing permit: {err_no_deleg}"
        );

        // Issue delegation permit and verify `delegation` serde alias works in Envelope!
        let root_req = serde_json::to_vec(&serde_json::json!({
            "origin": "user-alice",
            "task_id": "t-req-deleg",
            "to_agent": "agent-a",
            "to_group": "ws-1",
            "scopes": ["fs:read"],
            "max_hops": 2,
            "max_fanout": 2,
            "max_total": 4,
            "ttl_secs": 300,
            "redelegate": false,
            "cross_group_allowed": false
        }))
        .unwrap();
        let (st, deleg_res) =
            send_http(addr, "POST", "/v1/delegate/root", &admin_hdrs, &root_req).await;
        assert_eq!(st, 200);
        let permit = deleg_res["delegation_permit"].as_str().unwrap().to_string();
        assert_eq!(deleg_res["token"], permit);

        let req_with_alias = serde_json::to_vec(&serde_json::json!({
            "event": fs_read_event_json("agent-a", "ws-1", KIND_REQUEST, "with-deleg-1", "/workspace/readme.md"),
            "envelope": {
                "delegation": permit,
                "task_id": "t-req-deleg"
            }
        }))
        .unwrap();
        let (st, ok_deleg) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Authorization", bearer.as_str()),
                ("Content-Type", "application/json"),
            ],
            &req_with_alias,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(ok_deleg["decision"], "allow");

        // List & revoke via /v1/keys AND compat /v1/tokens.
        let (st, keys_list) = send_http(addr, "GET", "/v1/keys", &admin_hdrs, b"").await;
        assert_eq!(st, 200);
        assert_eq!(keys_list["keys"].as_array().unwrap().len(), 1);
        let (st, legacy_tokens) = send_http(addr, "GET", "/v1/tokens", &admin_hdrs, b"").await;
        assert_eq!(st, 200);
        assert_eq!(legacy_tokens["tokens"].as_array().unwrap().len(), 1);
        let (st, del_key) = send_http(
            addr,
            "DELETE",
            &format!("/v1/keys/{key_id}"),
            &admin_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(del_key["revoked"], true);

        // 4. Primary POST /v1/approvals + compat POST /v1/taint/approval.
        let appr_body = serde_json::to_vec(&serde_json::json!({
            "action": "taint:declassify",
            "workspace_id": "ws-1",
            "object_id": "obj-1",
            "content_sha256": dbox_proto::sha256_hex(b"ok"),
            "to_label": { "conf": [], "integ": [] },
            "ttl_secs": 60
        }))
        .unwrap();
        let (st, appr1) = send_http(addr, "POST", "/v1/approvals", &admin_hdrs, &appr_body).await;
        assert_eq!(st, 200);
        assert!(
            appr1["release_approval"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        let (st, appr2) =
            send_http(addr, "POST", "/v1/taint/approval", &admin_hdrs, &appr_body).await;
        assert_eq!(st, 200);
        assert_eq!(appr2["approval_token"], appr2["release_approval"]);

        // 5. Separate DELETE /v1/agent/{id}/quarantine vs POST /v1/agent/{id}/risk/reset.
        let risky = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "agent-a",
            "ws-1",
            KIND_REQUEST,
            "risk-http-1",
            "/workspace/risky.txt",
        )))
        .unwrap();
        let (st, _) = send_http(addr, "POST", "/v1/decide", &agent_hdrs, &risky).await;
        assert_eq!(st, 200);
        let (st, _) = send_http(
            addr,
            "POST",
            "/v1/agent/agent-a/quarantine",
            &admin_hdrs,
            br#"{"reason":"manual-check"}"#,
        )
        .await;
        assert_eq!(st, 200);

        let (st, reset_res) = send_http(
            addr,
            "POST",
            "/v1/agent/agent-a/risk/reset",
            &admin_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(reset_res["previous_risk"], 1);
        assert_eq!(reset_res["risk"], 0);
        assert_eq!(reset_res["quarantined"], true);

        let (st, unq_res) = send_http(
            addr,
            "DELETE",
            "/v1/agent/agent-a/quarantine",
            &admin_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(unq_res["quarantined"], false);

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cross_workspace_operation_trace_completion_isolation_live_sse_and_patch_role_check() {
        use dbox_proto::{build_event, event_to_json};
        use dogwood_language::Value;
        let reg = dbox_proto::RegistryConfig::from_toml_str(
            r#"
[roles]
coder = ["reviewer"]

[[agents]]
id = "coder-a"
roles = ["coder"]

[[agents]]
id = "coder-b"
roles = ["coder"]

[[agents]]
id = "redactor-a"
roles = ["env-redactor"]

[[agents]]
id = "redactor-b"
roles = ["env-redactor"]

[[resources]]
id = "env-secrets"
match = ["fs:/workspace/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "outbox"
match = ["fs:/workspace/outbox/**"]
tags = ["res:outbox"]
"#,
        )
        .unwrap();
        let policy = r#"
@id("allow_fs")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource);

@id("allow_redactor")
permit (principal, action == Box::Action::"taint:declassify", resource)
when {
  context has dbox &&
  context.dbox.direct_roles.contains("env-redactor") &&
  context.dbox has transition &&
  context.dbox.transition.provenance_clean &&
  context.dbox.transition.to_conf.isEmpty() &&
  ["secret:env"].containsAll(context.dbox.transition.from_conf_classes)
};

@id("allow_redactor_review_status")
permit (principal, action == Box::Action::"operation:review_status", resource)
when {
  context has dbox &&
  context.dbox.direct_roles.contains("env-redactor")
};
"#;
        let service = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    db_path: None,
                    initial_policy: Some(policy.to_string()),
                    override_policy: false,
                    retention: RetentionConfig::default(),
                    egress_budget: None,
                },
                crate::pdp::RuntimeOptions::default(),
                crate::pdp::SecurityConfig {
                    registry: Some(reg),
                    ifc_enabled: true,
                    ..crate::pdp::SecurityConfig::default()
                },
            )
            .unwrap(),
        );
        let adm_iso = test_admin_key("iso");
        let agt_coder_a = test_agent_key("coder_a");
        let agt_coder_b = test_agent_key("coder_b");
        let agt_redactor_a = test_agent_key("redactor_a");
        let agt_redactor_b = test_agent_key("redactor_b");
        let auth = AuthConfig {
            admin_token: Some(adm_iso),
            scoped_tokens: vec![
                ScopedToken {
                    token: agt_coder_a.clone(),
                    agent_id: "coder-a".to_string(),
                    group_id: "ws-victim".to_string(),
                },
                ScopedToken {
                    token: agt_coder_b.clone(),
                    agent_id: "coder-b".to_string(),
                    group_id: "ws-attacker".to_string(),
                },
                ScopedToken {
                    token: agt_redactor_a.clone(),
                    agent_id: "redactor-a".to_string(),
                    group_id: "ws-victim".to_string(),
                },
                ScopedToken {
                    token: agt_redactor_b.clone(),
                    agent_id: "redactor-b".to_string(),
                    group_id: "ws-attacker".to_string(),
                },
            ],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(service, auth)).await;
        let coder_a_bearer = test_bearer(&agt_coder_a);
        let coder_b_bearer = test_bearer(&agt_coder_b);
        let redactor_a_bearer = test_bearer(&agt_redactor_a);
        let redactor_b_bearer = test_bearer(&agt_redactor_b);
        let coder_a_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", coder_a_bearer.as_str()),
        ];
        let coder_b_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", coder_b_bearer.as_str()),
        ];
        let redactor_a_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", redactor_a_bearer.as_str()),
        ];
        let redactor_b_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", redactor_b_bearer.as_str()),
        ];

        // Victim reads .env and writes outbox/report.md with shared path + sha.
        let sha = dbox_proto::sha256_hex(b"shared-outbox-content");
        let meta_shared = dbox_proto::FileObjectMeta {
            dev: 1,
            inode: 7001,
            r#gen: 0,
        };
        let read_env = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "coder-a",
            "ws-victim",
            KIND_REQUEST,
            "victim-env",
            "/workspace/.env",
        )))
        .unwrap();
        assert_eq!(
            send_http(addr, "POST", "/v1/decide", &coder_a_hdrs, &read_env)
                .await
                .0,
            200
        );

        let victim_write_req =
            serde_json::to_vec(&DecideRequest::new(event_to_json(&build_event(
                &NodeIdentity::new("coder-a", "ws-victim"),
                dbox_proto::ACTION_FS_WRITE,
                KIND_REQUEST,
                "shared-req-id",
                &[(
                    "path",
                    Value::String("/workspace/outbox/report.md".to_string()),
                )],
                None,
            ))))
            .unwrap();
        assert_eq!(
            send_http(addr, "POST", "/v1/decide", &coder_a_hdrs, &victim_write_req)
                .await
                .0,
            200
        );

        // Open SSE stream for ws-victim BEFORE write + Scanning + Approved + Superseded!
        let sse_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req_str = format!(
            "GET /v1/operations/completions/stream?workspace_id=ws-victim HTTP/1.1\r\nHost: localhost\r\nAuthorization: {redactor_a_bearer}\r\nAccept: text/event-stream\r\n\r\n"
        );
        let req_bytes = req_str.as_bytes();
        let mut written = 0usize;
        while written < req_bytes.len() {
            sse_stream.writable().await.unwrap();
            match sse_stream.try_write(&req_bytes[written..]) {
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("sse write: {e}"),
            }
        }
        // Wait briefly for SSE preamble so live subscription is active.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let victim_write_resp = serde_json::to_vec(&dbox_proto::RecordRequest::with_envelope(
            event_to_json(&build_event(
                &NodeIdentity::new("coder-a", "ws-victim"),
                dbox_proto::ACTION_FS_WRITE,
                KIND_RESPONSE,
                "shared-req-id",
                &[
                    (
                        "path",
                        Value::String("/workspace/outbox/report.md".to_string()),
                    ),
                    (
                        "operation",
                        dbox_proto::entity_value(
                            dbox_proto::FS_WRITE_OPERATION_TYPE,
                            "write_content",
                        ),
                    ),
                ],
                Some(&[(
                    "result",
                    dbox_proto::entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
                )]),
            )),
            dbox_proto::RequestEnvelope {
                file_meta: Some(meta_shared),
                file_content_sha256: Some(sha.clone()),
                ..Default::default()
            },
        ))
        .unwrap();
        assert_eq!(
            send_http(
                addr,
                "POST",
                "/v1/record",
                &coder_a_hdrs,
                &victim_write_resp
            )
            .await
            .0,
            200
        );

        // 1. Cross-workspace GET /v1/operations/{request_id}:
        //    Event-only record in ws-victim MUST NOT be visible to ws-attacker (403, no workspace leak).
        let victim_ev_only = serde_json::to_vec(&dbox_proto::RecordRequest::new(event_to_json(
            &build_event(
                &NodeIdentity::new("coder-a", "ws-victim"),
                dbox_proto::ACTION_FS_READ,
                KIND_RESPONSE,
                "victim-event-only",
                &[
                    ("path", Value::String("/workspace/secret.txt".to_string())),
                    (
                        "operation",
                        dbox_proto::entity_value(
                            dbox_proto::FS_READ_OPERATION_TYPE,
                            "read_content",
                        ),
                    ),
                ],
                Some(&[(
                    "result",
                    dbox_proto::entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
                )]),
            ),
        )))
        .unwrap();
        assert_eq!(
            send_http(addr, "POST", "/v1/record", &coder_a_hdrs, &victim_ev_only)
                .await
                .0,
            200
        );
        let (st, err_ev) = send_http(
            addr,
            "GET",
            "/v1/operations/victim-event-only",
            &coder_b_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 403);
        assert!(
            !err_ev.to_string().contains("ws-victim"),
            "must not leak foreign workspace name: {err_ev}"
        );

        // Attacker submits same `shared-req-id` in ws-attacker -> trace MUST ONLY show ws-attacker's data!
        let attacker_dec = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
            "coder-b",
            "ws-attacker",
            KIND_REQUEST,
            "shared-req-id",
            "/workspace/readme.md",
        )))
        .unwrap();
        assert_eq!(
            send_http(addr, "POST", "/v1/decide", &coder_b_hdrs, &attacker_dec)
                .await
                .0,
            200
        );
        let (st, attacker_trace) = send_http(
            addr,
            "GET",
            "/v1/operations/shared-req-id",
            &coder_b_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(attacker_trace["workspace_id"], "ws-attacker");
        assert!(
            attacker_trace["completions"].as_array().unwrap().is_empty(),
            "attacker trace must not leak victim completions: {attacker_trace}"
        );
        assert!(
            attacker_trace["events"].as_array().unwrap().is_empty(),
            "attacker trace must not leak victim events: {attacker_trace}"
        );

        // 2. Attacker writing identical path+meta+sha in ws-attacker MUST NOT supersede ws-victim!
        let attacker_write_resp = serde_json::to_vec(&dbox_proto::RecordRequest::with_envelope(
            event_to_json(&build_event(
                &NodeIdentity::new("coder-b", "ws-attacker"),
                dbox_proto::ACTION_FS_WRITE,
                KIND_RESPONSE,
                "attacker-w1",
                &[
                    (
                        "path",
                        Value::String("/workspace/outbox/report.md".to_string()),
                    ),
                    (
                        "operation",
                        dbox_proto::entity_value(
                            dbox_proto::FS_WRITE_OPERATION_TYPE,
                            "write_content",
                        ),
                    ),
                ],
                Some(&[(
                    "result",
                    dbox_proto::entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
                )]),
            )),
            dbox_proto::RequestEnvelope {
                file_meta: Some(meta_shared),
                file_content_sha256: Some(sha.clone()),
                ..Default::default()
            },
        ))
        .unwrap();
        assert_eq!(
            send_http(
                addr,
                "POST",
                "/v1/record",
                &coder_b_hdrs,
                &attacker_write_resp
            )
            .await
            .0,
            200
        );

        let (st, victim_comps) = send_http(
            addr,
            "GET",
            "/v1/operations/completions?workspace_id=ws-victim",
            &redactor_a_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 200);
        let v_arr = victim_comps["completions"].as_array().unwrap();
        assert_eq!(v_arr.len(), 1);
        assert_eq!(
            v_arr[0]["review_status"], "Ready",
            "attacker write must not supersede victim completion"
        );
        let victim_comp_id = v_arr[0]["completion_id"].as_u64().unwrap();
        assert_eq!(
            victim_comps["latest_completion_id"].as_u64().unwrap(),
            victim_comp_id,
            "latest_completion_id must be scoped to ws-victim"
        );

        // 3. Ordinary coder key (even inheriting `reviewer`) MUST be rejected on PATCH .../status (403)!
        let (st, _) = send_http(
            addr,
            "PATCH",
            &format!("/v1/operations/completions/{victim_comp_id}/status"),
            &coder_a_hdrs,
            br#"{"status":"Rejected","reason":"unauthorized"}"#,
        )
        .await;
        assert_eq!(
            st, 403,
            "coder with inherited reviewer role must not PATCH completion status"
        );

        // Cross-workspace redactor-b MUST be rejected on PATCH without leaking ws-victim!
        let (st, cross_patch_err) = send_http(
            addr,
            "PATCH",
            &format!("/v1/operations/completions/{victim_comp_id}/status"),
            &redactor_b_hdrs,
            br#"{"status":"Scanning"}"#,
        )
        .await;
        assert_eq!(st, 403);
        assert!(
            !cross_patch_err.to_string().contains("ws-victim"),
            "cross-workspace PATCH error must omit foreign workspace name: {cross_patch_err}"
        );

        // 4. Direct redactor-a transitions Ready -> Scanning -> Approved -> Superseded and SSE receives ALL!
        let (st, scanned) = send_http(
            addr,
            "PATCH",
            &format!("/v1/operations/completions/{victim_comp_id}/status"),
            &redactor_a_hdrs,
            br#"{"status":"Scanning"}"#,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(scanned["review_status"], "Scanning");

        let decl_body = serde_json::to_vec(&serde_json::json!({
            "object_id": "/workspace/outbox/report.md",
            "workspace_id": "ws-victim",
            "content_sha256": sha,
            "from_label": { "conf": ["secret:env:prod"], "integ": [] },
            "to_label": { "conf": [], "integ": [] },
            "requester": "coder-a",
            "reason": "clean-outbox"
        }))
        .unwrap();
        let (st, _) = send_http(
            addr,
            "POST",
            "/v1/taint/declassify",
            &redactor_a_hdrs,
            &decl_body,
        )
        .await;
        assert_eq!(st, 200);

        // Attacker's completion in ws-attacker MUST NOT have been marked Approved by ws-victim's declassify!
        let (st, att_comps) = send_http(
            addr,
            "GET",
            "/v1/operations/completions?workspace_id=ws-attacker",
            &redactor_b_hdrs,
            b"",
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(att_comps["completions"][0]["review_status"], "Ready");

        // Victim writes v2 -> supersedes v1 and broadcasts Superseded + new Ready!
        let sha2 = dbox_proto::sha256_hex(b"second-version-content");
        let victim_w2 = serde_json::to_vec(&dbox_proto::RecordRequest::with_envelope(
            event_to_json(&build_event(
                &NodeIdentity::new("coder-a", "ws-victim"),
                dbox_proto::ACTION_FS_WRITE,
                KIND_RESPONSE,
                "victim-w2",
                &[
                    (
                        "path",
                        Value::String("/workspace/outbox/report.md".to_string()),
                    ),
                    (
                        "operation",
                        dbox_proto::entity_value(
                            dbox_proto::FS_WRITE_OPERATION_TYPE,
                            "write_content",
                        ),
                    ),
                ],
                Some(&[(
                    "result",
                    dbox_proto::entity_value(dbox_proto::FS_RESPONSE_RESULT_TYPE, "completed"),
                )]),
            )),
            dbox_proto::RequestEnvelope {
                file_meta: Some(meta_shared),
                file_content_sha256: Some(sha2),
                ..Default::default()
            },
        ))
        .unwrap();
        assert_eq!(
            send_http(addr, "POST", "/v1/record", &coder_a_hdrs, &victim_w2)
                .await
                .0,
            200
        );

        // Read SSE stream and assert Ready, Scanning, Approved, AND Superseded all arrived live!
        let mut sse_buf = Vec::new();
        let mut tmp = [0u8; 8192];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if tokio::time::timeout(std::time::Duration::from_millis(200), sse_stream.readable())
                .await
                .is_err()
            {
                break;
            }
            match sse_stream.try_read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    sse_buf.extend_from_slice(&tmp[..n]);
                    let s = String::from_utf8_lossy(&sse_buf);
                    if s.contains("\"Ready\"")
                        && s.contains("\"Scanning\"")
                        && s.contains("\"Approved\"")
                        && s.contains("\"Superseded\"")
                        && s.contains("victim-w2")
                    {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("sse read: {e}"),
            }
        }
        let sse_text = String::from_utf8_lossy(&sse_buf);
        for expected in [
            "\"Ready\"",
            "\"Scanning\"",
            "\"Approved\"",
            "\"Superseded\"",
            "victim-w2",
        ] {
            assert!(
                sse_text.contains(expected),
                "live completions SSE stream must emit {expected}, got:\n{sse_text}"
            );
        }

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dynamic_key_auth_fail_closed_and_keys_require_admin_token() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("dyn-auth.redb");
        let policy = r#"
@id("allow_read")
permit (principal, action == Box::Action::"fs:read", resource);
"#;
        // 1. Without admin_token, POST /v1/keys is rejected (403 FORBIDDEN).
        {
            let svc = Arc::new(
                PdpService::open_with_security(
                    PdpConfig {
                        db_path: Some(db_path.clone()),
                        initial_policy: Some(policy.to_string()),
                        ..PdpConfig::default()
                    },
                    crate::pdp::RuntimeOptions::default(),
                    crate::pdp::SecurityConfig::default(),
                )
                .unwrap(),
            );
            let wait_close = svc.debug_storage_close_waiter();
            let (addr, handle) = spawn_router(build_router_with_auth(
                svc,
                AuthConfig {
                    admin_token: None,
                    scoped_tokens: Vec::new(),
                },
            ))
            .await;
            let body = serde_json::to_vec(&serde_json::json!({
                "agent_id": "agent-dyn",
                "group_id": "ws-1"
            }))
            .unwrap();
            let (st, resp) = send_http(
                addr,
                "POST",
                "/v1/keys",
                &[("Content-Type", "application/json")],
                &body,
            )
            .await;
            assert_eq!(
                st, 403,
                "POST /v1/keys must fail closed without admin_token: {resp}"
            );
            handle.abort();
            let _ = handle.await;
            wait_close();
        }

        // 2. Issue a dynamic Agent Key while admin_token is configured.
        let issued_key: String;
        {
            let svc = Arc::new(
                PdpService::open_with_security(
                    PdpConfig {
                        db_path: Some(db_path.clone()),
                        initial_policy: Some(policy.to_string()),
                        ..PdpConfig::default()
                    },
                    crate::pdp::RuntimeOptions::default(),
                    crate::pdp::SecurityConfig::default(),
                )
                .unwrap(),
            );
            let wait_close = svc.debug_storage_close_waiter();
            let (addr, handle) = spawn_router(build_router_with_auth(
                svc,
                AuthConfig {
                    admin_token: Some("adm-dyn".to_string()),
                    scoped_tokens: Vec::new(),
                },
            ))
            .await;
            let body = serde_json::to_vec(&serde_json::json!({
                "agent_id": "agent-dyn",
                "group_id": "ws-1"
            }))
            .unwrap();
            let (st, resp) = send_http(
                addr,
                "POST",
                "/v1/keys",
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer adm-dyn"),
                ],
                &body,
            )
            .await;
            assert_eq!(st, 200, "create dynamic key failed: {resp}");
            issued_key = resp["key"].as_str().unwrap().to_string();
            handle.abort();
            let _ = handle.await;
            wait_close();
        }

        // 3. Reopen with NO static tokens: persisted dynamic keys MUST enable fail-closed auth
        //    so omitting Authorization returns 401 instead of Unrestricted!
        {
            let svc = Arc::new(
                PdpService::open_with_security(
                    PdpConfig {
                        db_path: Some(db_path),
                        initial_policy: Some(policy.to_string()),
                        ..PdpConfig::default()
                    },
                    crate::pdp::RuntimeOptions::default(),
                    crate::pdp::SecurityConfig::default(),
                )
                .unwrap(),
            );
            let (addr, handle) = spawn_router(build_router_with_auth(
                svc,
                AuthConfig {
                    admin_token: None,
                    scoped_tokens: Vec::new(),
                },
            ))
            .await;
            let decide_body = serde_json::to_vec(&DecideRequest::new(fs_read_event_json(
                "agent-dyn",
                "ws-1",
                KIND_REQUEST,
                "dyn-unauth",
                "/workspace/a.txt",
            )))
            .unwrap();
            let (st_unauth, _) = send_http(
                addr,
                "POST",
                "/v1/decide",
                &[("Content-Type", "application/json")],
                &decide_body,
            )
            .await;
            assert_eq!(
                st_unauth, 401,
                "missing Authorization must return 401 when persisted dynamic keys exist"
            );

            let (st_ok, ok_body) = send_http(
                addr,
                "POST",
                "/v1/decide",
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", &format!("Bearer {issued_key}")),
                ],
                &decide_body,
            )
            .await;
            assert_eq!(st_ok, 200, "valid dynamic key must succeed: {ok_body}");
            assert_eq!(ok_body["decision"], "allow");
            handle.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn taint_state_filters_alerts_strictly_by_structured_keys_and_legacy_fallback() {
        // Exact legacy token matcher unit checks: matches exact agent token, rejects prefixes
        // and task-only strings.
        assert!(legacy_alert_matches_exact_agent(
            "fs_read_declass_toctou: agent 'agent-a' task 't1' path '/x' post-read hash drift detected",
            "agent-a"
        ));
        assert!(!legacy_alert_matches_exact_agent(
            "fs_read_declass_toctou: agent 'agent-a-2' task 't1' path '/x' post-read hash drift detected",
            "agent-a"
        ));
        assert!(!legacy_alert_matches_exact_agent(
            "task 't-shared' exceeded max_task_ttl (1s) and entered quarantine",
            "agent-a"
        ));

        let reg = dbox_proto::RegistryConfig::from_toml_str(
            r#"
[[resources]]
id = "env-secret"
match = ["fs:**/.env"]
tags = ["secret:env:prod"]
"#,
        )
        .unwrap();
        let controls = dbox_proto::RuntimeControlsConfig {
            max_task_ttl_secs: 1,
            spread_alert_threshold: 0.25,
            ..Default::default()
        };
        let service = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(ALLOW_READ_POLICY.to_string()),
                    ..PdpConfig::default()
                },
                crate::pdp::RuntimeOptions::default(),
                crate::pdp::SecurityConfig {
                    registry: Some(reg),
                    ifc_enabled: true,
                    runtime_controls: Some(controls),
                    ..crate::pdp::SecurityConfig::default()
                },
            )
            .unwrap(),
        );
        let adm = test_admin_key("alert");
        let tok_a = test_agent_key("alert_a");
        let tok_b = test_agent_key("alert_b");
        let auth = AuthConfig {
            admin_token: Some(adm.clone()),
            scoped_tokens: vec![
                ScopedToken {
                    token: tok_a.clone(),
                    agent_id: "agent-a".to_string(),
                    group_id: "ws-1".to_string(),
                },
                ScopedToken {
                    token: tok_b.clone(),
                    agent_id: "agent-b".to_string(),
                    group_id: "ws-2".to_string(),
                },
            ],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;
        let adm_bearer = test_bearer(&adm);
        let a_bearer = test_bearer(&tok_a);
        let b_bearer = test_bearer(&tok_b);
        let adm_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", adm_bearer.as_str()),
        ];
        let a_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", a_bearer.as_str()),
        ];
        let b_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", b_bearer.as_str()),
        ];

        // Both agent-a (ws-1) and agent-b (ws-2) touch the same shared task name `t-shared`.
        let req_a1 = serde_json::to_vec(&DecideRequest::with_envelope(
            fs_read_event_json("agent-a", "ws-1", KIND_REQUEST, "a-t1", "/work/.env"),
            dbox_proto::RequestEnvelope {
                task_id: Some("t-shared".to_string()),
                ..Default::default()
            },
        ))
        .unwrap();
        assert_eq!(
            send_http(addr, "POST", "/v1/decide", &a_hdrs, &req_a1)
                .await
                .0,
            200
        );

        let req_b1 = serde_json::to_vec(&DecideRequest::with_envelope(
            fs_read_event_json("agent-b", "ws-2", KIND_REQUEST, "b-t1", "/work/plain.txt"),
            dbox_proto::RequestEnvelope {
                task_id: Some("t-shared".to_string()),
                ..Default::default()
            },
        ))
        .unwrap();
        assert_eq!(
            send_http(addr, "POST", "/v1/decide", &b_hdrs, &req_b1)
                .await
                .0,
            200
        );

        // Wait past max_task_ttl_secs (1s) and trigger quarantine on agent-a@ws-1.
        tokio::time::sleep(Duration::from_millis(1_150)).await;
        let req_a2 = serde_json::to_vec(&DecideRequest::with_envelope(
            fs_read_event_json("agent-a", "ws-1", KIND_REQUEST, "a-t2", "/work/plain.txt"),
            dbox_proto::RequestEnvelope {
                task_id: Some("t-shared".to_string()),
                ..Default::default()
            },
        ))
        .unwrap();
        assert_eq!(
            send_http(addr, "POST", "/v1/decide", &a_hdrs, &req_a2)
                .await
                .0,
            200
        );

        // Admin sees both the structured quarantine alert and global spread alert.
        let (st, admin_state) = send_http(addr, "GET", "/v1/taint/state", &adm_hdrs, b"").await;
        assert_eq!(st, 200);
        let admin_decoded: TaintStateResponse = serde_json::from_value(admin_state).unwrap();
        assert!(
            admin_decoded.structured_alerts.iter().any(|a| {
                a.agent_id.as_deref() == Some("agent-a")
                    && a.workspace_id.as_deref() == Some("ws-1")
                    && a.task_id.as_deref() == Some("t-shared")
            }),
            "admin must observe structured quarantine alert keys: {:?}",
            admin_decoded.structured_alerts
        );
        assert!(
            admin_decoded
                .alerts
                .iter()
                .any(|m| m.starts_with("taint_spread ")),
            "admin must observe global taint_spread alert"
        );

        // Scoped agent-a@ws-1 sees ONLY its own structured quarantine alert (no global spread).
        let (st, a_state) = send_http(addr, "GET", "/v1/taint/state", &a_hdrs, b"").await;
        assert_eq!(st, 200);
        let a_decoded: TaintStateResponse = serde_json::from_value(a_state).unwrap();
        assert_eq!(a_decoded.structured_alerts.len(), 1);
        assert_eq!(a_decoded.alerts.len(), 1);
        assert_eq!(
            a_decoded.structured_alerts[0].agent_id.as_deref(),
            Some("agent-a")
        );
        assert_eq!(
            a_decoded.structured_alerts[0].workspace_id.as_deref(),
            Some("ws-1")
        );
        assert_eq!(
            a_decoded.structured_alerts[0].task_id.as_deref(),
            Some("t-shared")
        );

        // Scoped agent-b@ws-2 shares task_id `t-shared` yet MUST NOT see agent-a's alert!
        let (st, b_state) = send_http(addr, "GET", "/v1/taint/state", &b_hdrs, b"").await;
        assert_eq!(st, 200);
        let b_decoded: TaintStateResponse = serde_json::from_value(b_state).unwrap();
        assert!(
            b_decoded.structured_alerts.is_empty() && b_decoded.alerts.is_empty(),
            "agent-b sharing task_id must not receive agent-a's alert: {:?}",
            b_decoded.structured_alerts
        );

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn registry_v1_agents_and_resources_list_array_contract_fixtures() {
        let reg = dbox_proto::RegistryConfig::from_toml_str(
            r#"
[roles]
coder = ["reviewer"]
deliverer = []

[[agents]]
id = "coder-1"
description = "Primary coder"
workspace = "ws-prod"
roles = ["coder"]
endpoint = "coder-1.internal:8443"

[[agents]]
id = "paseo-*"
roles = ["coder"]
require_delegation = false

[[resources]]
id = "env-files"
description = "Dotenv secrets"
match = ["fs:**/.env"]
tags = ["secret:env:prod"]

[[resources]]
id = "status-chan"
match = ["channel:task_status"]
enum_values = ["pending", "done"]
max_bits = 4.0
"#,
        )
        .unwrap();
        let service = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(ALLOW_READ_POLICY.to_string()),
                    ..PdpConfig::default()
                },
                crate::pdp::RuntimeOptions::default(),
                crate::pdp::SecurityConfig {
                    registry: Some(reg),
                    ifc_enabled: true,
                    ..crate::pdp::SecurityConfig::default()
                },
            )
            .unwrap(),
        );
        let adm = test_admin_key("v1arr");
        let agt = test_agent_key("v1arr_agt");
        let auth = AuthConfig {
            admin_token: Some(adm.clone()),
            scoped_tokens: vec![ScopedToken {
                token: agt.clone(),
                agent_id: "coder-1".to_string(),
                group_id: "ws-prod".to_string(),
            }],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;
        let adm_bearer = test_bearer(&adm);
        let agt_bearer = test_bearer(&agt);
        let adm_hdrs = [("Authorization", adm_bearer.as_str())];
        let agt_hdrs = [("Authorization", agt_bearer.as_str())];

        // Non-admin callers are denied.
        assert_eq!(
            send_http(addr, "GET", "/v1/registry/agents", &agt_hdrs, b"")
                .await
                .0,
            403
        );
        assert_eq!(
            send_http(addr, "GET", "/v1/registry/resources", &agt_hdrs, b"")
                .await
                .0,
            403
        );

        // v1 contract: top-level JSON value MUST be a bare array (`[...]`), never `{ "items": [...] }`.
        let (st_a, raw_agents) =
            send_http(addr, "GET", "/v1/registry/agents", &adm_hdrs, b"").await;
        assert_eq!(st_a, 200);
        assert!(
            raw_agents.is_array(),
            "GET /v1/registry/agents v1 contract must return a top-level JSON array, got: {raw_agents}"
        );
        let decoded_agents: Vec<AgentRegistryEntry> = serde_json::from_value(raw_agents).unwrap();
        assert_eq!(decoded_agents.len(), 2);
        assert_eq!(decoded_agents[0].id, "coder-1");
        assert_eq!(decoded_agents[0].workspace.as_deref(), Some("ws-prod"));
        assert_eq!(decoded_agents[1].id, "paseo-*");

        let (st_r, raw_resources) =
            send_http(addr, "GET", "/v1/registry/resources", &adm_hdrs, b"").await;
        assert_eq!(st_r, 200);
        assert!(
            raw_resources.is_array(),
            "GET /v1/registry/resources v1 contract must return a top-level JSON array, got: {raw_resources}"
        );
        let decoded_resources: Vec<ResourceRegistryEntry> =
            serde_json::from_value(raw_resources).unwrap();
        assert_eq!(decoded_resources.len(), 2);
        assert_eq!(decoded_resources[0].id, "env-files");
        assert_eq!(decoded_resources[1].id, "status-chan");
        assert_eq!(
            decoded_resources[1].enum_values,
            vec!["pending".to_string(), "done".to_string()]
        );

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn registry_delete_endpoints_enforce_server_side_cas_and_persist_history_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("reg-delete-cas.redb");
        let reg = dbox_proto::RegistryConfig::from_toml_str(
            r#"
[roles]
coder = ["reviewer"]
reviewer = []
temp-role = []

[[agents]]
id = "agent-keep"
roles = ["coder"]

[[agents]]
id = "agent-del"
roles = ["reviewer"]

[[resources]]
id = "res-del"
match = ["fs:/workspace/tmp/*"]
tags = ["res:tmp"]
"#,
        )
        .unwrap();
        let service = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    db_path: Some(db_path),
                    initial_policy: Some(ALLOW_READ_POLICY.to_string()),
                    ..PdpConfig::default()
                },
                crate::pdp::RuntimeOptions::default(),
                crate::pdp::SecurityConfig {
                    registry: Some(reg),
                    ifc_enabled: true,
                    ..crate::pdp::SecurityConfig::default()
                },
            )
            .unwrap(),
        );
        let adm = test_admin_key("delcas");
        let auth = AuthConfig {
            admin_token: Some(adm.clone()),
            scoped_tokens: Vec::new(),
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;
        let adm_bearer = test_bearer(&adm);
        let adm_hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", adm_bearer.as_str()),
        ];

        // Read initial generation (0).
        let (st, reg_snap) = send_http(addr, "GET", "/v1/registry", &adm_hdrs, b"").await;
        assert_eq!(st, 200);
        assert_eq!(reg_snap["generation"], 0);

        // Invalid query parameter returns 400 INVALID_QUERY.
        let (st_bad, bad_body) = send_http(
            addr,
            "DELETE",
            "/v1/registry/agents/agent-del?expected_generation=notanumber",
            &adm_hdrs,
            b"",
        )
        .await;
        assert_eq!(st_bad, 400);
        assert_eq!(bad_body["error"]["code"], error_code::INVALID_QUERY);

        // Competing update bumps generation 0 -> 1 between caller's read and DELETE.
        let competing_put = serde_json::to_vec(&serde_json::json!({
            "roles": ["coder"],
            "description": "competing edit",
            "expected_generation": 0
        }))
        .unwrap();
        let (st_put, put_resp) = send_http(
            addr,
            "PUT",
            "/v1/registry/agents/agent-keep",
            &adm_hdrs,
            &competing_put,
        )
        .await;
        assert_eq!(st_put, 200);
        assert_eq!(put_resp["generation"], 1);

        // 1. Stale DELETE on agent, resource, and role MUST all return 409 POLICY_GENERATION_CONFLICT.
        for path in [
            "/v1/registry/agents/agent-del?expected_generation=0&updated_by=ops&note=stale",
            "/v1/registry/resources/res-del?expected_generation=0&updated_by=ops&note=stale",
            "/v1/registry/roles/temp-role?expected_generation=0&updated_by=ops&note=stale",
        ] {
            let (st_conf, conf_body) = send_http(addr, "DELETE", path, &adm_hdrs, b"").await;
            assert_eq!(
                st_conf, 409,
                "stale delete {path} must return 409: {conf_body}"
            );
            assert_eq!(
                conf_body["error"]["code"],
                error_code::POLICY_GENERATION_CONFLICT
            );
        }

        // 2. Matching expected_generation + updated_by + note on DELETE agent succeeds (gen 1 -> 2).
        let (st_del_a, del_a) = send_http(
            addr,
            "DELETE",
            "/v1/registry/agents/agent-del?expected_generation=1&updated_by=ops-alice&note=retire-agent",
            &adm_hdrs,
            b"",
        )
        .await;
        assert_eq!(st_del_a, 200, "delete agent failed: {del_a}");
        assert_eq!(del_a["generation"], 2);
        assert_eq!(del_a["deleted"], true);

        // Competing second DELETE with stale expected_generation=1 returns 409 (not 404).
        let (st_race, race_body) = send_http(
            addr,
            "DELETE",
            "/v1/registry/agents/agent-del?expected_generation=1",
            &adm_hdrs,
            b"",
        )
        .await;
        assert_eq!(st_race, 409);
        assert_eq!(
            race_body["error"]["code"],
            error_code::POLICY_GENERATION_CONFLICT
        );

        // 3. Matching expected_generation + updated_by + note on DELETE resource (gen 2 -> 3).
        let (st_del_r, del_r) = send_http(
            addr,
            "DELETE",
            "/v1/registry/resources/res-del?expected_generation=2&updated_by=ops-bob&note=drop-tmp-res",
            &adm_hdrs,
            b"",
        )
        .await;
        assert_eq!(st_del_r, 200, "delete resource failed: {del_r}");
        assert_eq!(del_r["generation"], 3);

        // 4. Matching expected_generation + legacy author/comment aliases on DELETE role (gen 3 -> 4).
        let (st_del_role, del_role) = send_http(
            addr,
            "DELETE",
            "/v1/registry/roles/temp-role?expected_generation=3&author=ops-carol&comment=drop-temp-role",
            &adm_hdrs,
            b"",
        )
        .await;
        assert_eq!(st_del_role, 200, "delete role failed: {del_role}");
        assert_eq!(del_role["generation"], 4);

        // Verify all three deletes persisted `updated_by`/`author` and `note`/`comment` in history.
        let (st_hist, hist_val) =
            send_http(addr, "GET", "/v1/policies/history", &adm_hdrs, b"").await;
        assert_eq!(st_hist, 200);
        let hist: PolicyHistoryResponse = serde_json::from_value(hist_val).unwrap();
        let entry_for = |target_gen: u64| {
            hist.items
                .iter()
                .find(|v| v.generation == target_gen)
                .unwrap_or_else(|| panic!("missing history generation {target_gen}"))
        };
        assert_eq!(entry_for(2).author.as_deref(), Some("ops-alice"));
        assert_eq!(entry_for(2).comment.as_deref(), Some("retire-agent"));
        assert_eq!(entry_for(3).author.as_deref(), Some("ops-bob"));
        assert_eq!(entry_for(3).comment.as_deref(), Some("drop-tmp-res"));
        assert_eq!(entry_for(4).author.as_deref(), Some("ops-carol"));
        assert_eq!(entry_for(4).comment.as_deref(), Some("drop-temp-role"));

        handle.abort();
    }

    #[tokio::test]
    async fn http_mcp_schema_group_scoped_sets_and_close_task_parent_routes_enforce_admin_auth() {
        let reg = dbox_proto::RegistryConfig::from_toml_str(
            r#"
[[resources]]
id = "sub-secret"
match = ["fs:~/proj/sub.txt"]
tags = ["secret:sub"]
"#,
        )
        .expect("parse registry");
        let service = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    db_path: None,
                    initial_policy: Some(
                        r#"@id("allow_read") permit (principal, action == Box::Action::"fs:read", resource);"#
                            .to_string(),
                    ),
                    ..PdpConfig::default()
                },
                crate::RuntimeOptions::default(),
                crate::SecurityConfig {
                    delegation: Some(crate::DelegationConfig::with_key(
                        "k1",
                        b"http-routes-test-key-0123456789".to_vec(),
                    )),
                    registry: Some(reg),
                    ifc_enabled: true,
                    ..crate::SecurityConfig::default()
                },
            )
            .unwrap(),
        );
        let auth = AuthConfig {
            admin_token: Some("adm-routes".to_string()),
            scoped_tokens: vec![ScopedToken {
                token: "agt-routes".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "acme".to_string(),
            }],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;
        let adm_hdrs = [("Authorization", "Bearer adm-routes")];
        let agt_hdrs = [("Authorization", "Bearer agt-routes")];
        let adm_json_hdrs = [
            ("Authorization", "Bearer adm-routes"),
            ("Content-Type", "application/json"),
        ];
        let agt_json_hdrs = [
            ("Authorization", "Bearer agt-routes"),
            ("Content-Type", "application/json"),
        ];

        let schema_body = serde_json::to_vec(&serde_json::json!({
            "schema_cedar": r#"
namespace orders_mcp {
  type PingInput = { message: String };
  action "ping" appliesTo {
    principal: [Box::Agent],
    resource: [Box::Resource],
    context: { input: PingInput }
  };
}
"#
        }))
        .unwrap();

        // Auth boundaries: GET /v1/schema/mcp accepts NodeAuth (scoped agent or admin),
        // while PUT/DELETE /v1/schema/mcp/{server} and /v1/groups/{id}/scoped-sets require AdminAuth.
        let (st_unauth, _) = send_http(addr, "GET", "/v1/schema/mcp", &[], b"").await;
        assert_eq!(st_unauth, 401);
        let (st_agt_get_empty, agt_get_empty_val) =
            send_http(addr, "GET", "/v1/schema/mcp", &agt_hdrs, b"").await;
        assert_eq!(st_agt_get_empty, 200);
        assert_eq!(agt_get_empty_val["schemas"].as_array().unwrap().len(), 0);
        let (st_forbid, _) = send_http(
            addr,
            "PUT",
            "/v1/schema/mcp/orders-mcp",
            &agt_json_hdrs,
            &schema_body,
        )
        .await;
        assert_eq!(st_forbid, 403);

        // PUT / GET / DELETE /v1/schema/mcp/orders-mcp
        let (st_put, put_val) = send_http(
            addr,
            "PUT",
            "/v1/schema/mcp/orders-mcp",
            &adm_json_hdrs,
            &schema_body,
        )
        .await;
        assert_eq!(st_put, 200, "put mcp schema failed: {put_val}");
        assert_eq!(put_val["server"], "orders-mcp");
        assert_eq!(put_val["namespace"], "orders_mcp");

        let (st_get, get_val) = send_http(addr, "GET", "/v1/schema/mcp", &adm_hdrs, b"").await;
        assert_eq!(st_get, 200);
        assert_eq!(get_val["schemas"].as_array().unwrap().len(), 1);

        let (st_agt_get, agt_get_val) =
            send_http(addr, "GET", "/v1/schema/mcp", &agt_hdrs, b"").await;
        assert_eq!(st_agt_get, 200);
        assert_eq!(agt_get_val["schemas"].as_array().unwrap().len(), 1);
        assert_eq!(agt_get_val["schemas"][0]["server"], "orders-mcp");

        let (st_agt_del, _) =
            send_http(addr, "DELETE", "/v1/schema/mcp/orders-mcp", &agt_hdrs, b"").await;
        assert_eq!(st_agt_del, 403);

        // Stale CAS expected_generation on DELETE must return 409 Conflict.
        let put_gen = put_val["generation"].as_u64().unwrap();
        let (st_del_stale, _) = send_http(
            addr,
            "DELETE",
            &format!(
                "/v1/schema/mcp/orders-mcp?expected_generation={}",
                put_gen + 99
            ),
            &adm_hdrs,
            b"",
        )
        .await;
        assert_eq!(st_del_stale, 409);

        let (st_del, del_val) = send_http(
            addr,
            "DELETE",
            &format!("/v1/schema/mcp/orders-mcp?expected_generation={put_gen}"),
            &adm_hdrs,
            b"",
        )
        .await;
        assert_eq!(st_del, 200);
        assert_eq!(del_val["deleted"], true);

        // PUT / GET / DELETE /v1/groups/acme/scoped-sets
        let sets_body = serde_json::to_vec(&serde_json::json!({
            "rules": [{
                "scope_key": "mcp:notify-mcp/send_alert",
                "role": "notifier",
                "targets": ["alice@acme.example"],
                "channels": ["email"]
            }]
        }))
        .unwrap();
        let (st_sets_forbid, _) = send_http(
            addr,
            "PUT",
            "/v1/groups/acme/scoped-sets",
            &agt_json_hdrs,
            &sets_body,
        )
        .await;
        assert_eq!(st_sets_forbid, 403);

        let (st_sets_put, sets_put_val) = send_http(
            addr,
            "PUT",
            "/v1/groups/acme/scoped-sets",
            &adm_json_hdrs,
            &sets_body,
        )
        .await;
        assert_eq!(st_sets_put, 200, "put scoped sets failed: {sets_put_val}");
        assert_eq!(sets_put_val["rules"].as_array().unwrap().len(), 1);

        let (st_sets_get, sets_get_val) =
            send_http(addr, "GET", "/v1/groups/acme/scoped-sets", &adm_hdrs, b"").await;
        assert_eq!(st_sets_get, 200);
        assert_eq!(sets_get_val["group_id"], "acme");
        assert_eq!(sets_get_val["rules"].as_array().unwrap().len(), 1);

        let (st_sets_del, sets_del_val) = send_http(
            addr,
            "DELETE",
            "/v1/groups/acme/scoped-sets",
            &adm_hdrs,
            b"",
        )
        .await;
        assert_eq!(st_sets_del, 200);
        assert_eq!(sets_del_val["deleted"], true);

        // POST /v1/tasks/{task_id}/close with optional parent_task_id JSON body merges taint upward.
        let sub_root = service
            .issue_delegation_root(IssueDelegationRequest {
                origin: "alice".to_string(),
                origin_group: None,
                task_id: "task-http-sub".to_string(),
                parent_task_id: None,
                to_agent: "agent-a".to_string(),
                to_group: "acme".to_string(),
                scopes: vec!["fs:read:path=~/proj/**".to_string()],
                max_hops: 2,
                max_fanout: 2,
                max_total: 4,
                ttl_secs: 600,
                redelegate: false,
                cross_group_allowed: false,
                clearance: vec!["secret:sub".to_string()],
            })
            .unwrap();
        let read_ev = dbox_proto::build_event(
            &dbox_proto::NodeIdentity::new("agent-a", "acme"),
            dbox_proto::ACTION_FS_READ,
            dbox_proto::KIND_REQUEST,
            "r-http-sub",
            &[
                (
                    "path",
                    dogwood_language::Value::String("~/proj/sub.txt".to_string()),
                ),
                (
                    "operation",
                    dbox_proto::entity_value(dbox_proto::FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        );
        let env = dbox_proto::RequestEnvelope {
            delegation_permit: Some(sub_root.delegation_permit),
            task_id: Some("task-http-sub".to_string()),
            ..Default::default()
        };
        assert_eq!(
            service
                .decide_with_envelope(read_ev, Some(&env), None)
                .unwrap()
                .decision,
            dbox_proto::DecisionKind::Allow
        );

        let close_body = serde_json::to_vec(&serde_json::json!({
            "parent_task_id": "task-http-parent"
        }))
        .unwrap();
        let (st_close, close_val) = send_http(
            addr,
            "POST",
            "/v1/task/task-http-sub/close",
            &adm_json_hdrs,
            &close_body,
        )
        .await;
        assert_eq!(st_close, 200, "close task with parent failed: {close_val}");
        assert_eq!(close_val["closed"], true);
        let merged = service
            .taint_state(Some("agent-a"), Some("task-http-parent"))
            .unwrap();
        assert!(
            merged
                .principals
                .iter()
                .any(|p| p.label.conf.contains("secret:sub")),
            "POST /v1/tasks/{{id}}/close with parent_task_id must merge taint upward"
        );

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bundles_apply_http_replace_merge_rollback_cas_auth_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("http-bundles-apply.redb");
        let service = Arc::new(
            PdpService::open(PdpConfig {
                db_path: Some(db_path.clone()),
                initial_policy: Some(ALLOW_READ_POLICY.to_string()),
                override_policy: false,
                retention: RetentionConfig::default(),
                egress_budget: None,
            })
            .expect("open persistent HTTP test PDP"),
        );

        let admin_secret = test_admin_key("bundle-admin-1");
        let agent_secret = test_agent_key("bundle-agent-1");
        let auth = AuthConfig {
            admin_token: Some(admin_secret.clone()),
            scoped_tokens: vec![ScopedToken {
                token: agent_secret.clone(),
                agent_id: "coder-1".to_string(),
                group_id: "ws-prod".to_string(),
            }],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;

        let adm_bearer = test_bearer(&admin_secret);
        let agt_bearer = test_bearer(&agent_secret);
        let bad_bearer = test_bearer("wrong-admin-secret");
        let adm_hdrs = [("Authorization", adm_bearer.as_str())];
        let adm_json_hdrs = [
            ("Authorization", adm_bearer.as_str()),
            ("Content-Type", "application/json"),
        ];
        let agt_json_hdrs = [
            ("Authorization", agt_bearer.as_str()),
            ("Content-Type", "application/json"),
        ];
        let bad_json_hdrs = [
            ("Authorization", bad_bearer.as_str()),
            ("Content-Type", "application/json"),
        ];

        let reg_v1 = r#"
[roles]
readonly = []
coder = ["readonly"]
reviewer = ["readonly"]

[[agents]]
id = "coder-1"
roles = ["coder"]

[[agents]]
id = "reviewer-1"
roles = ["reviewer"]

[[resources]]
id = "prod-secrets"
match = ["fs:/workspace/.env", "fs:/workspace/secrets/**"]
tags = ["res:prod-secrets"]
"#;
        let replace_payload = serde_json::json!({
            "mode": "replace",
            "registry_toml": reg_v1,
            "documents": [
                {
                    "doc_id": "30-res-secrets",
                    "layer": "resource",
                    "priority": 10,
                    "enabled": true,
                    "description": "deny prod secrets",
                    "bindings": { "resource_tags": ["res:prod-secrets"] },
                    "source": "@id(\"deny_prod_secrets\") forbid(principal, action == Box::Action::\"fs:read\", resource) when { context has dbox && context.dbox has res_tags && context.dbox.res_tags.contains(\"res:prod-secrets\") };"
                },
                {
                    "doc_id": "00-global-base",
                    "layer": "global",
                    "priority": 0,
                    "bindings": { "roles": ["readonly"] },
                    "source": "@id(\"readonly_read\") permit(principal in Box::Role::\"readonly\", action == Box::Action::\"fs:read\", resource);"
                },
                {
                    "doc_id": "10-role-coder",
                    "layer": "role",
                    "priority": 5,
                    "bindings": { "roles": ["coder"] },
                    "source": "@id(\"coder_shell\") permit(principal in Box::Role::\"coder\", action == Box::Action::\"shell:exec\", resource);"
                }
            ],
            "expected_generation": 0,
            "author": "ci-bot",
            "comment": "apply initial bundle"
        });
        let replace_bytes = serde_json::to_vec(&replace_payload).unwrap();

        // 1. Auth enforcement: missing Bearer -> 401, wrong token -> 403, Agent Key -> 403.
        let (st_unauth, body_unauth) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &[("Content-Type", "application/json")],
            &replace_bytes,
        )
        .await;
        assert_eq!(st_unauth, 401);
        assert_eq!(body_unauth["error"]["code"], ERR_UNAUTHORIZED);

        let (st_bad_tok, body_bad_tok) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &bad_json_hdrs,
            &replace_bytes,
        )
        .await;
        assert_eq!(st_bad_tok, 403);
        assert_eq!(body_bad_tok["error"]["code"], ERR_FORBIDDEN);

        let (st_agent_tok, body_agent_tok) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &agt_json_hdrs,
            &replace_bytes,
        )
        .await;
        assert_eq!(st_agent_tok, 403);
        assert_eq!(body_agent_tok["error"]["code"], ERR_FORBIDDEN);

        // Wrong Content-Type -> 415; oversized body -> 413.
        let (st_ct, body_ct) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &[
                ("Authorization", adm_bearer.as_str()),
                ("Content-Type", "text/plain"),
            ],
            &replace_bytes,
        )
        .await;
        assert_eq!(st_ct, 415);
        assert_eq!(body_ct["error"]["code"], ERR_UNSUPPORTED_MEDIA_TYPE);

        let oversized = format!(
            "{{\"mode\":\"replace\",\"registry_toml\":\"{}\",\"documents\":[]}}",
            "a".repeat(POLICY_BODY_LIMIT + 64)
        );
        let (st_big, body_big) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            oversized.as_bytes(),
        )
        .await;
        assert_eq!(st_big, 413);
        assert_eq!(body_big["error"]["code"], ERR_PAYLOAD_TOO_LARGE);

        // 2. Replace mode atomic commit: generation jumps 0 -> 1 in a single transaction.
        let (st_rep, rep_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &replace_bytes,
        )
        .await;
        assert_eq!(st_rep, 200, "replace bundle failed: {rep_val}");
        let rep_resp: ApplyBundleResponse = serde_json::from_value(rep_val).unwrap();
        assert_eq!(rep_resp.generation, 1);
        assert_eq!(rep_resp.document_count, 3);
        assert!(!rep_resp.model_hash.is_empty());
        assert!(!rep_resp.policy_hash.is_empty());
        assert!(!rep_resp.registry_hash.is_empty());
        assert!(rep_resp.warnings.is_empty(), "warnings: {:?}", rep_resp.warnings);

        // `/v1/verification/bundle` matches returned hashes and document count immediately.
        let (st_vb, vb_v1) =
            send_http(addr, "GET", "/v1/verification/bundle", &adm_hdrs, b"").await;
        assert_eq!(st_vb, 200);
        assert_eq!(vb_v1["generation"], 1);
        assert_eq!(vb_v1["model_hash"], rep_resp.model_hash);
        assert_eq!(vb_v1["policy_hash"], rep_resp.policy_hash);
        assert_eq!(vb_v1["registry_hash"], rep_resp.registry_hash);
        assert_eq!(vb_v1["documents"].as_array().unwrap().len(), 3);

        // `/v1/decide` immediately enforces the new registry + layered policies.
        let decide_allow_read = serde_json::to_vec(&serde_json::json!({
            "event": fs_read_event_json("coder-1", "ws-prod", KIND_REQUEST, "http-r1", "/workspace/app.rs")
        }))
        .unwrap();
        let (st_d1, d1_val) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &adm_json_hdrs,
            &decide_allow_read,
        )
        .await;
        assert_eq!(st_d1, 200);
        assert_eq!(d1_val["decision"], "allow");
        assert_eq!(d1_val["generation"], 1);

        let decide_deny_env = serde_json::to_vec(&serde_json::json!({
            "event": fs_read_event_json("coder-1", "ws-prod", KIND_REQUEST, "http-r2", "/workspace/.env")
        }))
        .unwrap();
        let (st_d2, d2_val) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &adm_json_hdrs,
            &decide_deny_env,
        )
        .await;
        assert_eq!(st_d2, 200);
        assert_eq!(d2_val["decision"], "deny");

        let decide_coder_shell = serde_json::to_vec(&serde_json::json!({
            "event": crate::test_helpers::shell_exec_event_json("coder-1", "ws-prod", "http-r3")
        }))
        .unwrap();
        let (st_d3, d3_val) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &adm_json_hdrs,
            &decide_coder_shell,
        )
        .await;
        assert_eq!(st_d3, 200);
        assert_eq!(d3_val["decision"], "allow");

        let decide_reviewer_shell = serde_json::to_vec(&serde_json::json!({
            "event": crate::test_helpers::shell_exec_event_json("reviewer-1", "ws-prod", "http-r4")
        }))
        .unwrap();
        let (st_d4, d4_val) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &adm_json_hdrs,
            &decide_reviewer_shell,
        )
        .await;
        assert_eq!(st_d4, 200);
        assert_eq!(d4_val["decision"], "deny");

        // 3. Atomic rollback on valid registry + invalid `.dw`, and invalid registry + valid `.dw`.
        let valid_reg_bad_dw = serde_json::to_vec(&serde_json::json!({
            "mode": "replace",
            "registry_toml": "[roles]\nadmin = []\n\n[[agents]]\nid = \"admin-1\"\nroles = [\"admin\"]\n",
            "documents": [{
                "doc_id": "00-bad",
                "layer": "global",
                "source": "permit (syntax error"
            }],
            "expected_generation": 1
        }))
        .unwrap();
        let (st_bad_dw, bad_dw_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &valid_reg_bad_dw,
        )
        .await;
        assert_eq!(st_bad_dw, 400);
        assert_eq!(bad_dw_val["error"]["code"], error_code::POLICY_PARSE_ERROR);

        let bad_reg_valid_dw = serde_json::to_vec(&serde_json::json!({
            "mode": "replace",
            "registry_toml": "[roles]\nadmin = []\n\n[[agents]]\nid = \"ghost\"\nroles = [\"missing_role\"]\n",
            "documents": [{
                "doc_id": "00-good",
                "layer": "global",
                "source": "@id(\"ok\") permit(principal, action == Box::Action::\"fs:read\", resource);"
            }],
            "expected_generation": 1
        }))
        .unwrap();
        let (st_bad_reg, bad_reg_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &bad_reg_valid_dw,
        )
        .await;
        assert_eq!(st_bad_reg, 400);
        assert_eq!(
            bad_reg_val["error"]["code"],
            error_code::REGISTRY_VALIDATION_ERROR
        );

        // Verify zero mutations occurred after both failed attempts.
        let (st_vb_after_err, vb_after_err) =
            send_http(addr, "GET", "/v1/verification/bundle", &adm_hdrs, b"").await;
        assert_eq!(st_vb_after_err, 200);
        assert_eq!(vb_after_err, vb_v1);

        // 4. Stale expected_generation returns 409 Conflict with zero writes.
        let stale_cas = serde_json::to_vec(&serde_json::json!({
            "mode": "merge",
            "registry_toml": "",
            "documents": [{
                "doc_id": "20-ws",
                "layer": "workspace",
                "source": "@id(\"ws_read\") permit(principal, action == Box::Action::\"fs:read\", resource);"
            }],
            "expected_generation": 0
        }))
        .unwrap();
        let (st_cas, cas_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &stale_cas,
        )
        .await;
        assert_eq!(st_cas, 409);
        assert_eq!(
            cas_val["error"]["code"],
            error_code::POLICY_GENERATION_CONFLICT
        );

        // 5. Duplicate doc_id and invalid doc_id return 400 with zero writes.
        let dup_doc_body = serde_json::to_vec(&serde_json::json!({
            "mode": "replace",
            "registry_toml": reg_v1,
            "documents": [
                {
                    "doc_id": "dup-id",
                    "layer": "global",
                    "source": "@id(\"a\") permit(principal, action == Box::Action::\"fs:read\", resource);"
                },
                {
                    "doc_id": "dup-id",
                    "layer": "role",
                    "source": "@id(\"b\") permit(principal, action == Box::Action::\"fs:read\", resource);"
                }
            ],
            "expected_generation": 1
        }))
        .unwrap();
        let (st_dup, dup_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &dup_doc_body,
        )
        .await;
        assert_eq!(st_dup, 400);
        assert_eq!(dup_val["error"]["code"], error_code::INVALID_EVENT_PAYLOAD);

        let bad_id_body = serde_json::to_vec(&serde_json::json!({
            "mode": "merge",
            "registry_toml": "",
            "documents": [{
                "doc_id": "../bad",
                "layer": "global",
                "source": "@id(\"a\") permit(principal, action == Box::Action::\"fs:read\", resource);"
            }],
            "expected_generation": 1
        }))
        .unwrap();
        let (st_bad_id, bad_id_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &bad_id_body,
        )
        .await;
        assert_eq!(st_bad_id, 400);
        assert_eq!(
            bad_id_val["error"]["code"],
            error_code::INVALID_EVENT_PAYLOAD
        );

        let (st_vb_still_v1, vb_still_v1) =
            send_http(addr, "GET", "/v1/verification/bundle", &adm_hdrs, b"").await;
        assert_eq!(st_vb_still_v1, 200);
        assert_eq!(vb_still_v1, vb_v1);

        // 6. Merge mode: keeps existing `00-global-base`, `30-res-secrets`, `reviewer-1`, `prod-secrets`,
        // updates `10-role-coder` and `coder-1`, and adds `ops` role, `coder-2`, and `31-res-keys`.
        let merge_body = serde_json::to_vec(&serde_json::json!({
            "mode": "merge",
            "registry_toml": "[roles]\nops = [\"coder\"]\n\n[[agents]]\nid = \"coder-1\"\nroles = [\"ops\"]\n\n[[agents]]\nid = \"coder-2\"\nroles = [\"coder\"]\n\n[[resources]]\nid = \"ssh-keys\"\nmatch = [\"fs:/workspace/.ssh/**\"]\ntags = [\"res:ssh-keys\"]\n",
            "documents": [
                {
                    "doc_id": "10-role-coder",
                    "layer": "role",
                    "priority": 5,
                    "bindings": { "roles": ["coder"] },
                    "source": "@id(\"coder_shell\") permit(principal in Box::Role::\"coder\", action == Box::Action::\"shell:exec\", resource);"
                },
                {
                    "doc_id": "31-res-keys",
                    "layer": "resource",
                    "priority": 20,
                    "bindings": { "resource_tags": ["res:ssh-keys"] },
                    "source": "@id(\"deny_ssh_keys\") forbid(principal, action == Box::Action::\"fs:read\", resource) when { context has dbox && context.dbox has res_tags && context.dbox.res_tags.contains(\"res:ssh-keys\") };"
                }
            ],
            "expected_generation": 1,
            "author": "ops-admin",
            "comment": "merge ops role and ssh key block"
        }))
        .unwrap();
        let (st_merge, merge_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &merge_body,
        )
        .await;
        assert_eq!(st_merge, 200, "merge bundle failed: {merge_val}");
        let merge_resp: ApplyBundleResponse = serde_json::from_value(merge_val).unwrap();
        assert_eq!(merge_resp.generation, 2);
        assert_eq!(merge_resp.document_count, 4);
        assert!(merge_resp.replayed_events >= 1);

        let (st_vb2, vb_v2) =
            send_http(addr, "GET", "/v1/verification/bundle", &adm_hdrs, b"").await;
        assert_eq!(st_vb2, 200);
        assert_eq!(vb_v2["generation"], 2);
        assert_eq!(vb_v2["model_hash"], merge_resp.model_hash);
        assert_eq!(vb_v2["policy_hash"], merge_resp.policy_hash);
        assert_eq!(vb_v2["registry_hash"], merge_resp.registry_hash);
        assert_eq!(vb_v2["documents"].as_array().unwrap().len(), 4);

        // Merged `coder-2` is allowed shell:exec and denied both existing `.env` and newly added `.ssh/id_ed25519`.
        let decide_coder2_shell = serde_json::to_vec(&serde_json::json!({
            "event": crate::test_helpers::shell_exec_event_json("coder-2", "ws-prod", "http-m1")
        }))
        .unwrap();
        let (st_m1, m1_val) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &adm_json_hdrs,
            &decide_coder2_shell,
        )
        .await;
        assert_eq!(st_m1, 200);
        assert_eq!(m1_val["decision"], "allow");

        let decide_coder2_ssh = serde_json::to_vec(&serde_json::json!({
            "event": fs_read_event_json("coder-2", "ws-prod", KIND_REQUEST, "http-m2", "/workspace/.ssh/id_ed25519")
        }))
        .unwrap();
        let (st_m2, m2_val) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &adm_json_hdrs,
            &decide_coder2_ssh,
        )
        .await;
        assert_eq!(st_m2, 200);
        assert_eq!(m2_val["decision"], "deny");

        // Retained `reviewer-1` still has readonly fs:read access.
        let decide_reviewer_read = serde_json::to_vec(&serde_json::json!({
            "event": fs_read_event_json("reviewer-1", "ws-prod", KIND_REQUEST, "http-m3", "/workspace/README.md")
        }))
        .unwrap();
        let (st_m3, m3_val) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &adm_json_hdrs,
            &decide_reviewer_read,
        )
        .await;
        assert_eq!(st_m3, 200);
        assert_eq!(m3_val["decision"], "allow");

        handle.abort();
        let wait_close = service.debug_storage_close_waiter();
        drop(service);
        wait_close();

        // Confirm redb persistence after HTTP router teardown matches generation 2 exactly.
        let reopened = PdpService::open(PdpConfig {
            db_path: Some(db_path),
            ..Default::default()
        })
        .expect("reopen persistent PDP after HTTP test");
        let reopened_bundle = reopened.verification_bundle();
        assert_eq!(reopened_bundle.generation, 2);
        assert_eq!(reopened_bundle.model_hash, merge_resp.model_hash);
        assert_eq!(reopened_bundle.policy_hash, merge_resp.policy_hash);
        assert_eq!(reopened_bundle.registry_hash, merge_resp.registry_hash);
        assert_eq!(reopened_bundle.documents.len(), 4);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bundles_apply_http_whitespace_delete_empty_replace_merge_noop_and_post_merge_413() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("http-bundles-review-fixes.redb");
        let service = Arc::new(
            PdpService::open(PdpConfig {
                db_path: Some(db_path.clone()),
                initial_policy: Some(ALLOW_READ_POLICY.to_string()),
                override_policy: false,
                retention: RetentionConfig::default(),
                egress_budget: None,
            })
            .expect("open persistent HTTP test PDP"),
        );

        let admin_secret = test_admin_key("bundle-review-admin");
        let auth = AuthConfig {
            admin_token: Some(admin_secret.clone()),
            scoped_tokens: Vec::new(),
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;

        let adm_bearer = test_bearer(&admin_secret);
        let adm_hdrs = [("Authorization", adm_bearer.as_str())];
        let adm_json_hdrs = [
            ("Authorization", adm_bearer.as_str()),
            ("Content-Type", "application/json"),
        ];

        // 1. Seed whitespace-padded registry entries via PUT /v1/registry, then overwrite via
        // Merge and verify single-item DELETE endpoints succeed cleanly.
        let seed_reg = serde_json::to_vec(&serde_json::json!({
            "toml": "[roles]\nold_parent = []\n\" dev \" = [\"old_parent\"]\n\n[[agents]]\nid = \" dev-1 \"\nroles = [\" dev \"]\n\n[[resources]]\nid = \" cfg-1 \"\nmatch = [\"fs:/workspace/cfg/**\"]\ntags = [\"res:cfg\"]\n",
            "expected_generation": 0
        }))
        .unwrap();
        let (st_seed, _) =
            send_http(addr, "PUT", "/v1/registry", &adm_json_hdrs, &seed_reg).await;
        assert_eq!(st_seed, 200);

        let merge_clean = serde_json::to_vec(&serde_json::json!({
            "mode": "merge",
            "registry_toml": "[roles]\nnew_parent = []\ndev = [\"new_parent\"]\n\n[[agents]]\nid = \"dev-1\"\nroles = [\"dev\"]\n\n[[resources]]\nid = \"cfg-1\"\nmatch = [\"fs:/workspace/cfg-v2/**\"]\ntags = [\"res:cfg\"]\n",
            "documents": [],
            "expected_generation": 1
        }))
        .unwrap();
        let (st_merge, merge_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &merge_clean,
        )
        .await;
        assert_eq!(st_merge, 200, "merge failed: {merge_val}");
        assert_eq!(merge_val["generation"], 2);

        let (st_reg, reg_val) = send_http(addr, "GET", "/v1/registry", &adm_hdrs, b"").await;
        assert_eq!(st_reg, 200);
        let dev_eff = reg_val["effective_roles"]["dev"].as_array().unwrap();
        assert!(dev_eff.iter().any(|v| v == "new_parent"));
        assert!(!dev_eff.iter().any(|v| v == "old_parent"));

        let (st_del_a, _) = send_http(
            addr,
            "DELETE",
            "/v1/registry/agents/dev-1",
            &adm_hdrs,
            b"",
        )
        .await;
        assert_eq!(st_del_a, 200);
        let (st_del_r, _) = send_http(
            addr,
            "DELETE",
            "/v1/registry/resources/cfg-1",
            &adm_hdrs,
            b"",
        )
        .await;
        assert_eq!(st_del_r, 200);
        let (st_del_role, _) =
            send_http(addr, "DELETE", "/v1/registry/roles/dev", &adm_hdrs, b"").await;
        assert_eq!(st_del_role, 200);

        // 2. Duplicate trimmed role keys and invalid role names return 400 REGISTRY_VALIDATION_ERROR.
        let dup_role_req = serde_json::to_vec(&serde_json::json!({
            "mode": "replace",
            "registry_toml": "[roles]\nops = []\n\" ops \" = []\n",
            "documents": [],
            "expected_generation": 5
        }))
        .unwrap();
        let (st_dup_r, dup_r_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &dup_role_req,
        )
        .await;
        assert_eq!(st_dup_r, 400);
        assert_eq!(
            dup_r_val["error"]["code"],
            error_code::REGISTRY_VALIDATION_ERROR
        );

        let bad_role_req = serde_json::to_vec(&serde_json::json!({
            "mode": "replace",
            "registry_toml": "[roles]\n\"ops/admin\" = []\n",
            "documents": [],
            "expected_generation": 5
        }))
        .unwrap();
        let (st_bad_r, bad_r_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &bad_role_req,
        )
        .await;
        assert_eq!(st_bad_r, 400);
        assert_eq!(
            bad_r_val["error"]["code"],
            error_code::REGISTRY_VALIDATION_ERROR
        );

        // 3. Merge no-op (comment only / empty arrays) returns 400; Replace empty baseline returns 200 + warning.
        for noop_toml in ["# comment only\n", "agents = []\nresources = []\n"] {
            let noop_body = serde_json::to_vec(&serde_json::json!({
                "mode": "merge",
                "registry_toml": noop_toml,
                "documents": [],
                "expected_generation": 5
            }))
            .unwrap();
            let (st_noop, noop_val) = send_http(
                addr,
                "POST",
                "/v1/bundles/apply",
                &adm_json_hdrs,
                &noop_body,
            )
            .await;
            assert_eq!(st_noop, 400);
            assert_eq!(
                noop_val["error"]["code"],
                error_code::INVALID_EVENT_PAYLOAD
            );
        }

        let empty_replace = serde_json::to_vec(&serde_json::json!({
            "mode": "replace",
            "registry_toml": "",
            "documents": [],
            "expected_generation": 5
        }))
        .unwrap();
        let (st_empty, empty_val) = send_http(
            addr,
            "POST",
            "/v1/bundles/apply",
            &adm_json_hdrs,
            &empty_replace,
        )
        .await;
        assert_eq!(st_empty, 200, "empty replace failed: {empty_val}");
        assert_eq!(empty_val["generation"], 6);
        assert_eq!(empty_val["document_count"], 0);
        assert!(
            empty_val["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap_or("").contains("no enabled policy documents"))
        );

        // 4. Cumulative Merge exceeding MAX_BUNDLE_BYTES returns 413 PAYLOAD_TOO_LARGE with zero writes.
        let pad_line = format!("// {}\n", "x".repeat(120));
        let make_chunk = |rule_id: &str| {
            let mut s = String::with_capacity(210 * 1024);
            while s.len() < 200 * 1024 {
                s.push_str(&pad_line);
            }
            s.push_str(&format!(
                "@id(\"{rule_id}\")\npermit (principal, action == Box::Action::\"fs:read\", resource);\n"
            ));
            s
        };
        let chunk1 = serde_json::to_vec(&serde_json::json!({
            "mode": "replace",
            "registry_toml": "",
            "documents": [{
                "doc_id": "00-c1",
                "layer": "global",
                "source": make_chunk("http_c1")
            }],
            "expected_generation": 6
        }))
        .unwrap();
        let (st_c1, _) =
            send_http(addr, "POST", "/v1/bundles/apply", &adm_json_hdrs, &chunk1).await;
        assert_eq!(st_c1, 200);

        let chunk2 = serde_json::to_vec(&serde_json::json!({
            "mode": "merge",
            "registry_toml": "",
            "documents": [{
                "doc_id": "01-c2",
                "layer": "global",
                "source": make_chunk("http_c2")
            }],
            "expected_generation": 7
        }))
        .unwrap();
        let (st_c2, _) =
            send_http(addr, "POST", "/v1/bundles/apply", &adm_json_hdrs, &chunk2).await;
        assert_eq!(st_c2, 200);

        let (st_vb_pre, vb_pre) =
            send_http(addr, "GET", "/v1/verification/bundle", &adm_hdrs, b"").await;
        assert_eq!(st_vb_pre, 200);

        let chunk3 = serde_json::to_vec(&serde_json::json!({
            "mode": "merge",
            "registry_toml": "",
            "documents": [{
                "doc_id": "02-c3",
                "layer": "global",
                "source": make_chunk("http_c3")
            }],
            "expected_generation": 8
        }))
        .unwrap();
        let (st_c3, c3_val) =
            send_http(addr, "POST", "/v1/bundles/apply", &adm_json_hdrs, &chunk3).await;
        assert_eq!(st_c3, 413);
        assert_eq!(c3_val["error"]["code"], ERR_PAYLOAD_TOO_LARGE);

        let (st_vb_post, vb_post) =
            send_http(addr, "GET", "/v1/verification/bundle", &adm_hdrs, b"").await;
        assert_eq!(st_vb_post, 200);
        assert_eq!(vb_post, vb_pre);

        handle.abort();
        let wait_close = service.debug_storage_close_waiter();
        drop(service);
        wait_close();

        let reopened = PdpService::open(PdpConfig {
            db_path: Some(db_path),
            ..Default::default()
        })
        .expect("reopen persistent PDP after HTTP 413");
        assert_eq!(reopened.verification_bundle().generation, 8);
        assert_eq!(reopened.verification_bundle().documents.len(), 2);
    }
}
