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
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use dbox_proto::{
    AdvanceEpochRequest, AdvanceEpochResponse, AgentsQuery, AgentsResponse, ApiError,
    AuditDecisionsQuery, AuditDecisionsResponse, AuditStreamQuery, CloseTaskResponse,
    CreateTokenRequest, CreateTokenResponse, DecideRequest, DecideResponse, DecisionKind,
    DeclassifyRequest, DeclassifyResponse, ERR_FORBIDDEN, ERR_PAYLOAD_TOO_LARGE, ERR_UNAUTHORIZED,
    ERR_UNSUPPORTED_MEDIA_TYPE, EndorseRequest, EndorseResponse, EventsQuery, EventsResponse,
    GetPoliciesResponse, GroupsResponse, HealthResponse, HeartbeatRequest, HeartbeatResponse,
    IssueApprovalRequest, IssueApprovalResponse, IssueDelegationRequest, IssueDelegationResponse,
    ListTokensResponse, MetricsResponse, NodeIdentity, PolicyHistoryResponse,
    PolicyHistoryVersionResponse, PutPoliciesRequest, PutPoliciesResponse, QuarantineAgentRequest,
    QuarantineAgentResponse, RecordRequest, RecordResponse, RevokeTokenResponse,
    RollbackPolicyRequest, RollbackPolicyResponse, SchemaResponse, TaintStateQuery,
    TaintStateResponse, ValidatePolicyRequest, ValidatePolicyResponse, error_code,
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

/// Optional Bearer token authentication configuration for the HTTP API.
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    /// Bearer token required for `PUT /v1/policies`; also accepted on node-scoped routes.
    pub admin_token: Option<String>,
    /// Shared Bearer token for node endpoints (only for mutually trusted nodes; falls back to `admin_token` when `None`).
    pub node_token: Option<String>,
    /// Per-node scoped Bearer tokens bound to a fixed `(agent_id, group_id)` identity.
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
    Unrestricted,
    Scoped {
        identity: NodeIdentity,
        ambient: bool,
    },
}

impl CallerIdentity {
    fn into_bound(self) -> Option<NodeIdentity> {
        match self {
            Self::Unrestricted => None,
            Self::Scoped { identity, .. } => Some(identity),
        }
    }

    fn is_scoped(&self) -> bool {
        matches!(self, Self::Scoped { .. })
    }

    fn is_ambient(&self) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Scoped { ambient, .. } => *ambient,
        }
    }
}

impl AuthConfig {
    /// Returns `true` when any Bearer authentication token (admin, node, or scoped) is configured.
    pub fn is_enabled(&self) -> bool {
        self.admin_token.is_some() || self.node_token.is_some() || !self.scoped_tokens.is_empty()
    }

    /// Validates token secrets (non-empty visible ASCII `0x21..=0x7e`), scoped identities,
    /// token uniqueness across scopes, and that `admin_token` is set whenever `node_token`
    /// or `scoped_tokens` is configured.
    pub fn validate(&self) -> Result<(), String> {
        if self.admin_token.is_none()
            && (self.node_token.is_some() || !self.scoped_tokens.is_empty())
        {
            return Err(
                "node authentication requires admin_token to be configured; \
                 refusing to leave PUT /v1/policies unprotected"
                    .to_string(),
            );
        }

        if let Some(admin_token) = self.admin_token.as_deref() {
            validate_token_secret(admin_token, "admin_token")?;
        }
        if let Some(node_token) = self.node_token.as_deref() {
            validate_token_secret(node_token, "node_token")?;
        }

        let mut seen_scoped: HashSet<&str> = HashSet::with_capacity(self.scoped_tokens.len());
        for (idx, scoped) in self.scoped_tokens.iter().enumerate() {
            validate_token_secret(&scoped.token, &format!("scoped_tokens[{idx}].token"))?;
            validate_identity_field(&scoped.agent_id, &format!("scoped_tokens[{idx}].agent_id"))?;
            validate_identity_field(&scoped.group_id, &format!("scoped_tokens[{idx}].group_id"))?;

            if self.admin_token.as_deref() == Some(scoped.token.as_str()) {
                return Err(format!(
                    "scoped_tokens[{idx}] token must not collide with admin_token"
                ));
            }
            if self.node_token.as_deref() == Some(scoped.token.as_str()) {
                return Err(format!(
                    "scoped_tokens[{idx}] token must not collide with node_token"
                ));
            }
            if !seen_scoped.insert(scoped.token.as_str()) {
                return Err(format!("duplicate scoped token at scoped_tokens[{idx}]"));
            }
        }

        Ok(())
    }

    fn authorize_admin(&self, headers: &HeaderMap) -> Result<(), HttpError> {
        let Some(expected) = self.admin_token.as_deref() else {
            if self.node_token.is_some() || !self.scoped_tokens.is_empty() {
                return Err(HttpError(ApiError::new(
                    ERR_FORBIDDEN,
                    "admin endpoint disabled: node authentication is configured without an admin token",
                )));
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
            Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                "invalid admin token",
            )))
        }
    }

    fn authorize_node(
        &self,
        headers: &HeaderMap,
        service: &PdpService,
    ) -> Result<CallerIdentity, HttpError> {
        let static_enabled = self.is_enabled();
        let has_auth_header = headers.contains_key(AUTHORIZATION);
        if !static_enabled && !has_auth_header {
            return Ok(CallerIdentity::Unrestricted);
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
        let matches_node = self
            .node_token
            .as_deref()
            .is_some_and(|node| constant_time_eq(token_bytes, node.as_bytes()));

        let mut matched_scoped_idx = None;
        for (idx, scoped) in self.scoped_tokens.iter().enumerate() {
            let matches_scoped = constant_time_eq(token_bytes, scoped.token.as_bytes());
            if matches_scoped && matched_scoped_idx.is_none() {
                matched_scoped_idx = Some(idx);
            }
        }

        if matches_admin || matches_node {
            Ok(CallerIdentity::Unrestricted)
        } else if let Some(idx) = matched_scoped_idx {
            let scoped = &self.scoped_tokens[idx];
            Ok(CallerIdentity::Scoped {
                identity: NodeIdentity::new(&scoped.agent_id, &scoped.group_id),
                ambient: true,
            })
        } else {
            match service.authenticate_dynamic_token(token) {
                DynamicTokenAuth::Valid { identity, ambient } => {
                    Ok(CallerIdentity::Scoped { identity, ambient })
                }
                DynamicTokenAuth::RevokedOrExpired(reason) => {
                    Err(HttpError(ApiError::new(ERR_UNAUTHORIZED, reason)))
                }
                DynamicTokenAuth::NotFound => Err(HttpError(ApiError::new(
                    ERR_FORBIDDEN,
                    "invalid node or admin token",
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
        state.auth.authorize_admin(&parts.headers)?;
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
            "/v1/tokens",
            get(list_tokens_handler)
                .post(create_token_handler)
                .layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route("/v1/tokens/{token_id}", delete(revoke_token_handler))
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
            post(quarantine_agent_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
        )
        .route(
            "/v1/agent/{agent_id}/risk/reset",
            post(reset_agent_risk_handler).layer(DefaultBodyLimit::max(EVENT_BODY_LIMIT)),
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

async fn decide_handler(
    NodeAuth(caller): NodeAuth,
    State(state): State<AppState>,
    payload: Result<Json<DecideRequest>, JsonRejection>,
) -> Result<Json<DecideResponse>, HttpError> {
    let Json(req) = payload.map_err(|err| {
        map_json_rejection(err, error_code::INVALID_EVENT_PAYLOAD, "decide request")
    })?;
    let service = Arc::clone(&state.service);
    let allow_message_declass_override = !state.auth.is_enabled() || caller.is_scoped();
    let force_non_ambient = !caller.is_ambient();
    let bound = caller.into_bound();
    let resp = run_blocking(move || {
        service.decide_as_with_caller_options(
            req,
            bound.as_ref(),
            allow_message_declass_override,
            force_non_ambient,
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
    let allow_message_declass_override = !state.auth.is_enabled() || caller.is_scoped();
    let bound = caller.into_bound();
    let resp = run_blocking(move || {
        service.record_as_with_options(req, bound.as_ref(), allow_message_declass_override)
    })
    .await?;
    Ok(Json(resp))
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
    if let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    {
        let requested = q.group_id.get_or_insert_with(|| bound.group_id.clone());
        if *requested != bound.group_id {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "scoped token for group `{}` cannot query events for group `{requested}`",
                    bound.group_id
                ),
            )));
        }
    }
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.query_events(q)).await?;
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
    if let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    {
        let requested = q.group_id.get_or_insert_with(|| bound.group_id.clone());
        if *requested != bound.group_id {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "scoped token for group `{}` cannot query audit decisions for group `{requested}`",
                    bound.group_id
                ),
            )));
        }
    }
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.query_audit_decisions(q)).await?;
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
    if let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    {
        let requested = q.group_id.get_or_insert_with(|| bound.group_id.clone());
        if *requested != bound.group_id {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "scoped token for group `{}` cannot stream audit decisions for group `{requested}`",
                    bound.group_id
                ),
            )));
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
    let (backlog, backfill_truncated, initial_last_id) = if let Some(since_id) = resume_after_id {
        let service = Arc::clone(&state.service);
        let group_for_query = group_filter.clone();
        let agent_for_query = agent_filter.clone();
        let (records, truncated) = run_blocking(move || {
            service.audit_decisions_since(
                since_id,
                decision_filter,
                group_for_query.as_deref(),
                agent_for_query.as_deref(),
                MAX_SSE_BACKFILL_RECORDS,
            )
        })
        .await?;
        (VecDeque::from(records), truncated, since_id)
    } else {
        (VecDeque::new(), false, 0)
    };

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
    let resp = run_blocking(move || service.record_heartbeat(req, bound.as_ref())).await?;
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
    if let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    {
        let requested = q.group_id.get_or_insert_with(|| bound.group_id.clone());
        if *requested != bound.group_id {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "scoped token for group `{}` cannot query agents for group `{requested}`",
                    bound.group_id
                ),
            )));
        }
    }
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.list_agents(q)).await?;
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

async fn create_token_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
    payload: Result<Json<CreateTokenRequest>, JsonRejection>,
) -> Result<Json<CreateTokenResponse>, HttpError> {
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

#[derive(serde::Serialize)]
struct MetricsHttpResponse {
    #[serde(flatten)]
    base: MetricsResponse,
    security_fastpath_decisions: u64,
    security_mutating_decisions: u64,
    audit_commit_txns: u64,
    audit_committed_records: u64,
}

async fn metrics_handler(
    _auth: AdminAuth,
    State(state): State<AppState>,
) -> Result<Json<MetricsHttpResponse>, HttpError> {
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || {
        let (base, m) = service.metrics_response_with_counters();
        Ok(MetricsHttpResponse {
            base,
            security_fastpath_decisions: m.security_fastpath_decisions,
            security_mutating_decisions: m.security_mutating_decisions,
            audit_commit_txns: m.audit_commit_txns,
            audit_committed_records: m.audit_committed_records,
        })
    })
    .await?;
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
) -> Result<Json<CloseTaskResponse>, HttpError> {
    let task_id = extract_path_string(path, "task_id")?;
    let service = Arc::clone(&state.service);
    let resp = run_blocking(move || service.close_task(&task_id)).await?;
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
) -> Result<Json<serde_json::Value>, HttpError> {
    let agent_id = extract_path_string(path, "agent_id")?;
    let service = Arc::clone(&state.service);
    let agent_id_ret = agent_id.clone();
    let reset = run_blocking(move || service.reset_agent_risk(&agent_id)).await?;
    Ok(Json(serde_json::json!({
        "agent_id": agent_id_ret,
        "reset": reset,
    })))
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
    let caller_agent = caller.into_bound().map(|b| b.agent_id);
    let resp = run_blocking(move || service.declassify(caller_agent.as_deref(), req)).await?;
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
    let caller_agent = caller.into_bound().map(|b| b.agent_id);
    let resp = run_blocking(move || service.endorse(caller_agent.as_deref(), req)).await?;
    Ok(Json(resp))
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
    let is_scoped = caller.is_scoped();
    if let CallerIdentity::Scoped {
        identity: bound, ..
    } = caller
    {
        let requested = q.agent_id.get_or_insert_with(|| bound.agent_id.clone());
        if *requested != bound.agent_id {
            return Err(HttpError(ApiError::new(
                ERR_FORBIDDEN,
                format!(
                    "scoped token for agent `{}` cannot query taint state for agent `{requested}`",
                    bound.agent_id
                ),
            )));
        }
    }
    let service = Arc::clone(&state.service);
    let mut resp =
        run_blocking(move || service.taint_state(q.agent_id.as_deref(), q.task_id.as_deref()))
            .await?;
    if is_scoped {
        // Prevent cross-tenant leakage of global object counts and unrelated task alerts.
        let own_tasks: HashSet<String> = resp
            .principals
            .iter()
            .map(|p| format!("'{}'", p.task_id))
            .collect();
        resp.alerts
            .retain(|alert| own_tasks.iter().any(|quoted| alert.contains(quoted)));
        resp.object_count = 0;
    }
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
    use crate::test_helpers::fs_read_event_json;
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
    async fn bearer_auth_enforces_admin_and_node_tokens_while_health_stays_open() {
        let auth = AuthConfig {
            admin_token: Some("adm-secret".to_string()),
            node_token: Some("nod-secret".to_string()),
            scoped_tokens: Vec::new(),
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
                ("Authorization", "Bearer nod-secret"),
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

        // Node-scoped endpoints accept both node_token and admin_token, reject missing (401) or wrong (403).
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
                    ("Authorization", "Bearer nod-secret"),
                ],
                payload,
            )
            .await;
            assert_eq!(status, 200, "{method} {path} with node token");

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
            assert_eq!(status, 200, "{method} {path} with admin token");
        }

        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admin_token_alone_protects_node_endpoints_while_health_stays_open() {
        let auth = AuthConfig {
            admin_token: Some("adm-only-secret".to_string()),
            node_token: None,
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
                node_token: Some("nod-secret".to_string()),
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
            // B3: node_token or scoped_tokens without admin_token.
            AuthConfig {
                admin_token: None,
                node_token: Some("nod-secret".to_string()),
                scoped_tokens: Vec::new(),
            },
            AuthConfig {
                admin_token: None,
                node_token: None,
                scoped_tokens: vec![ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group-a".to_string(),
                }],
            },
            // Empty or invalid token secrets.
            AuthConfig {
                admin_token: Some(String::new()),
                node_token: None,
                scoped_tokens: Vec::new(),
            },
            AuthConfig {
                admin_token: Some("adm secret".to_string()),
                node_token: None,
                scoped_tokens: Vec::new(),
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                node_token: Some("nod\nsecret".to_string()),
                scoped_tokens: Vec::new(),
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                node_token: None,
                scoped_tokens: vec![ScopedToken {
                    token: "tok\tbad".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group-a".to_string(),
                }],
            },
            // Empty or invalid scoped identities.
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                node_token: None,
                scoped_tokens: vec![ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "   ".to_string(),
                    group_id: "group-a".to_string(),
                }],
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                node_token: None,
                scoped_tokens: vec![ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: String::new(),
                }],
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                node_token: None,
                scoped_tokens: vec![ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "agent a".to_string(),
                    group_id: "group-a".to_string(),
                }],
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                node_token: None,
                scoped_tokens: vec![ScopedToken {
                    token: "tok-a".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group\x00a".to_string(),
                }],
            },
            // Duplicate or colliding tokens.
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                node_token: None,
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
                node_token: None,
                scoped_tokens: vec![ScopedToken {
                    token: "adm-secret".to_string(),
                    agent_id: "agent-a".to_string(),
                    group_id: "group-a".to_string(),
                }],
            },
            AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                node_token: Some("nod-secret".to_string()),
                scoped_tokens: vec![ScopedToken {
                    token: "nod-secret".to_string(),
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
                node_token: Some("!nod~456".to_string()),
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
                node_token: None,
                scoped_tokens: Vec::new(),
            };
            assert!(
                bad_admin.validate().is_err(),
                "expected admin_token {bad:?} to fail validation"
            );

            let bad_node = AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                node_token: Some(bad.to_string()),
                scoped_tokens: Vec::new(),
            };
            assert!(
                bad_node.validate().is_err(),
                "expected node_token {bad:?} to fail validation"
            );

            let bad_scoped = AuthConfig {
                admin_token: Some("adm-secret".to_string()),
                node_token: None,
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
    async fn put_policies_returns_403_when_node_or_scoped_tokens_configured_without_admin() {
        let policy_body = serde_json::to_vec(&PutPoliciesRequest::new(
            "@id(\"allow_all\") permit (principal, action, resource);",
        ))
        .expect("serialize policy req");

        let cases = [
            (
                AuthConfig {
                    admin_token: None,
                    node_token: Some("nod-only-secret".to_string()),
                    scoped_tokens: Vec::new(),
                },
                "nod-only-secret",
            ),
            (
                AuthConfig {
                    admin_token: None,
                    node_token: None,
                    scoped_tokens: vec![ScopedToken {
                        token: "scoped-only-secret".to_string(),
                        agent_id: "agent-a".to_string(),
                        group_id: "group-a".to_string(),
                    }],
                },
                "scoped-only-secret",
            ),
        ];

        for (auth, token) in cases {
            assert!(auth.validate().is_err());
            let (addr, handle) =
                spawn_router(build_router_with_auth(open_test_service(), auth)).await;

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

            let auth_header = format!("Bearer {token}");
            let (status, body) = send_http(
                addr,
                "PUT",
                "/v1/policies",
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", auth_header.as_str()),
                ],
                &policy_body,
            )
            .await;
            assert_eq!(status, 403);
            assert_eq!(body["error"]["code"], ERR_FORBIDDEN);

            handle.abort();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scoped_tokens_bind_identity_on_decide_record_events_and_deny_admin() {
        let auth = AuthConfig {
            admin_token: Some("adm-secret".to_string()),
            node_token: None,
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
        let ifc_cfg =
            crate::pdp::parse_ifc_config_toml(include_str!("../../../examples/ifc_config.toml"))
                .expect("parse example ifc config");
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
                        include_str!("../../../examples/delegation_and_ifc.dw").to_string(),
                    ),
                    override_policy: false,
                    retention: RetentionConfig::default(),
                    egress_budget: None,
                },
                crate::pdp::RuntimeOptions::default(),
                crate::pdp::SecurityConfig {
                    delegation: Some(deleg_cfg),
                    ifc: Some(ifc_cfg),
                    approval_key: None,
                },
            )
            .expect("open security PDP"),
        );

        let auth = AuthConfig {
            admin_token: Some("adm-sec".to_string()),
            node_token: Some("nod-sec".to_string()),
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

        // Admin-only routes reject node/scoped tokens with 403 and accept admin token.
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
        let root_token = root_json["token"].as_str().unwrap().to_string();

        // Decide with envelope over HTTP returns taint_version & delegation_task_id.
        let decide_body = serde_json::to_vec(&DecideRequest::with_envelope(
            fs_read_event_json("agent-a", "g1", KIND_REQUEST, "h-1", "~/proj/.env"),
            dbox_proto::RequestEnvelope {
                delegation: Some(root_token),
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

        // POST /v1/taint/declassify: scoped redactor succeeds; self-declassify by agent-a rejected.
        let declass_body = serde_json::to_vec(&DeclassifyRequest {
            object_id: "obj-http".to_string(),
            content_sha256: "0123456789abcdef".to_string(),
            from_label: dbox_proto::TaintLabel::from_tags(["secret:env"], Vec::<&str>::new()),
            to_label: dbox_proto::TaintLabel::from_tags(["public"], Vec::<&str>::new()),
            requester: "agent-a".to_string(),
            reason: "redacted".to_string(),
            approval_token: None,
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

        let (status, dec_ok) = send_http(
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
        assert_eq!(status, 200);
        assert_eq!(dec_ok["object_id"], "obj-http");

        // POST /v1/taint/approval (AdminAuth) + POST /v1/taint/endorse (NodeAuth).
        let appr_body = serde_json::to_vec(&IssueApprovalRequest {
            object_id: "obj-end".to_string(),
            content_sha256: "fedcba9876543210".to_string(),
            to_label: dbox_proto::TaintLabel::empty(),
            requester: None,
            ttl_secs: 60,
        })
        .unwrap();
        let (status, _) = send_http(
            addr,
            "POST",
            "/v1/taint/approval",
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

        let endorse_body = serde_json::to_vec(&EndorseRequest {
            object_id: "obj-end".to_string(),
            content_sha256: "fedcba9876543210".to_string(),
            remove_defects: vec!["untrusted:web".to_string()],
            requester: "agent-b".to_string(),
            reason: "human verified".to_string(),
            approval_token: Some(appr_json["approval_token"].as_str().unwrap().to_string()),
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
        assert_eq!(status, 200);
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
            &[("Authorization", "Bearer nod-sec")],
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
    async fn http_unrestricted_node_token_cannot_use_message_declass_override() {
        let policy = r#"
@id("allow_fs")
permit (principal, action == Box::Action::"fs:read", resource);
@id("allow_msg")
permit (principal, action == Box::Action::"agent:message", resource);
"#;
        let ifc = dbox_proto::IfcConfig {
            sources: vec![dbox_proto::SourceRule {
                match_spec: "fs:read:path=**/.env".to_string(),
                conf: vec!["secret:env".to_string()],
                integ: vec![],
                meta_conf: vec![],
            }],
            sinks: vec![dbox_proto::SinkRule {
                match_spec: "agent:message".to_string(),
                clear: vec!["public".to_string()],
                tol: vec![],
            }],
            ..dbox_proto::IfcConfig::default()
        };
        let svc = Arc::new(
            PdpService::open_with_security(
                PdpConfig {
                    initial_policy: Some(policy.to_string()),
                    ..PdpConfig::default()
                },
                crate::pdp::RuntimeOptions::default(),
                crate::pdp::SecurityConfig {
                    delegation: None,
                    ifc: Some(ifc),
                    approval_key: Some(b"http-f09-approval-key".to_vec()),
                },
            )
            .expect("open service"),
        );
        let auth = AuthConfig {
            admin_token: Some("adm-f09".to_string()),
            node_token: Some("nod-f09".to_string()),
            scoped_tokens: vec![ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "g1".to_string(),
            }],
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&svc), auth)).await;

        // Taint agent-a with secret:env.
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

        // Admin approves message declassification to public.
        let msg_sha = dbox_proto::sha256_hex(b"approved-public-msg");
        let appr = svc
            .issue_approval(IssueApprovalRequest {
                object_id: "msg-http-f09".to_string(),
                content_sha256: msg_sha.clone(),
                to_label: dbox_proto::TaintLabel::from_tags(["public"], std::iter::empty::<&str>()),
                requester: Some("agent-a".to_string()),
                ttl_secs: 60,
            })
            .unwrap();
        svc.declassify(
            None,
            DeclassifyRequest {
                object_id: "msg-http-f09".to_string(),
                content_sha256: msg_sha.clone(),
                from_label: dbox_proto::TaintLabel::from_tags(
                    ["secret:env"],
                    std::iter::empty::<&str>(),
                ),
                to_label: dbox_proto::TaintLabel::from_tags(["public"], std::iter::empty::<&str>()),
                requester: "agent-a".to_string(),
                reason: "approved".to_string(),
                approval_token: Some(appr.approval_token),
            },
        )
        .unwrap();

        let msg_ev = dbox_proto::build_event(
            &NodeIdentity::new("agent-a", "g1"),
            dbox_proto::ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "m-f09",
            &[
                (
                    "from_agent",
                    dogwood_language::Value::String("agent-a".to_string()),
                ),
                (
                    "to_agent",
                    dogwood_language::Value::String("agent-b".to_string()),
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
                    dogwood_language::Value::String("msg-http-f09".to_string()),
                ),
                (
                    "content_sha256",
                    dogwood_language::Value::String(msg_sha.clone()),
                ),
            ],
            None,
        );
        let msg_req = DecideRequest::with_envelope(
            dbox_proto::event_to_json(&msg_ev),
            dbox_proto::RequestEnvelope {
                content_sha256: Some(msg_sha),
                ..Default::default()
            },
        );
        let msg_body = serde_json::to_vec(&msg_req).unwrap();

        // 1. Shared node_token (Unrestricted while auth enabled) MUST NOT get message declass conf override!
        let (status, resp_unrestricted) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer nod-f09"),
            ],
            &msg_body,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            resp_unrestricted["decision"], "deny",
            "shared node_token must not apply message declassification conf override"
        );

        // 2. Scoped token for agent-a IS permitted to apply the approved message declassification.
        let (status, resp_scoped) = send_http(
            addr,
            "POST",
            "/v1/decide",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer tok-a"),
            ],
            &msg_body,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            resp_scoped["decision"], "allow",
            "scoped caller must still be allowed to send approved declassified A2A message"
        );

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
                    ifc: None,
                    approval_key: None,
                },
            )
            .unwrap(),
        );
        let auth = AuthConfig {
            admin_token: Some("adm-f11".to_string()),
            node_token: Some("nod-f11".to_string()),
            scoped_tokens: vec![ScopedToken {
                token: "tok-f11".to_string(),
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

        // Node token and scoped token MUST receive 403 on admin risk reset endpoint.
        for tok in ["nod-f11", "tok-f11"] {
            let (status, _) = send_http(
                addr,
                "POST",
                "/v1/agent/agent-r/risk/reset",
                &[("Authorization", &format!("Bearer {tok}"))],
                b"",
            )
            .await;
            assert_eq!(status, 403, "non-admin token {tok} must be forbidden");
        }

        // Admin token clears the accumulated risk score and returns reset=true, then reset=false.
        let (status, body1) = send_http(
            addr,
            "POST",
            "/v1/agent/agent-r/risk/reset",
            &[("Authorization", "Bearer adm-f11")],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body1["agent_id"], "agent-r");
        assert_eq!(body1["reset"], true);

        let (status, body2) = send_http(
            addr,
            "POST",
            "/v1/agent/agent-r/risk/reset",
            &[("Authorization", "Bearer adm-f11")],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body2["reset"], false);

        handle.abort();
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_security_fastpath_and_mutating_counters_with_admin_auth() {
        let ifc = dbox_proto::IfcConfig {
            sources: vec![dbox_proto::SourceRule {
                match_spec: "fs:read:path=**/.env".to_string(),
                conf: vec!["secret:env".to_string()],
                integ: vec![],
                meta_conf: vec![],
            }],
            sinks: vec![],
            ..dbox_proto::IfcConfig::default()
        };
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
                    ifc: Some(ifc),
                    approval_key: None,
                },
            )
            .unwrap(),
        );
        let auth = AuthConfig {
            admin_token: Some("adm-metrics".to_string()),
            node_token: Some("nod-metrics".to_string()),
            scoped_tokens: Vec::new(),
        };
        let (addr, handle) = spawn_router(build_router_with_auth(Arc::clone(&service), auth)).await;

        // Unauthenticated -> 401; node token -> 403; admin token -> 200.
        let (st_unauth, _) = send_http(addr, "GET", "/v1/metrics", &[], b"").await;
        assert_eq!(st_unauth, 401);
        let (st_node, _) = send_http(
            addr,
            "GET",
            "/v1/metrics",
            &[("Authorization", "Bearer nod-metrics")],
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
                ("Authorization", "Bearer nod-metrics"),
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
                ("Authorization", "Bearer nod-metrics"),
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
            node_token: None,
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
}
