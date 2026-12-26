use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::credentials::load_admin_key;
use crate::error::{CliError, Result};
use crate::http_client::{HttpClient, HttpResponse};
use crate::paths::HomeLayout;
use crate::state::OwnershipState;

pub const DEFAULT_PDP_URL: &str = "http://127.0.0.1:8080";
pub const ENV_GRIMSEL_PDP_URL: &str = "GRIMSEL_PDP_URL";
pub const ENV_GRIMSEL_SERVER_URL: &str = "GRIMSEL_SERVER_URL";
pub const ENV_DBOX_PDP_URL: &str = "DBOX_PDP_URL";
pub const ENV_GRIMSEL_ADMIN_KEY: &str = "GRIMSEL_ADMIN_KEY";
pub const ENV_GRIMSEL_AGENT_KEY: &str = "GRIMSEL_AGENT_KEY";
pub const ENV_GRIMSEL_ADMIN_TOKEN: &str = "GRIMSEL_ADMIN_TOKEN";
pub const ENV_DBOX_ADMIN_TOKEN: &str = "DBOX_ADMIN_TOKEN";

/// Resolved PDP connection parameters for governance API calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceTarget {
    pub base_url: String,
    pub admin_token: Option<String>,
}

impl GovernanceTarget {
    pub fn resolve(
        cli_url: Option<&str>,
        cli_token: Option<&str>,
        layout: &HomeLayout,
    ) -> Result<Self> {
        let base_url = resolve_pdp_url(cli_url, layout)?;
        let admin_token = resolve_admin_token(cli_token, layout);
        Ok(Self {
            base_url,
            admin_token,
        })
    }

    /// Resolves target URL and bearer credential for endpoints that accept either an Agent Key
    /// or an Admin Key (falls back to `GRIMSEL_AGENT_KEY` before local credentials when no
    /// explicit Admin Key is provided).
    pub fn resolve_allow_agent_key(
        cli_url: Option<&str>,
        cli_token: Option<&str>,
        layout: &HomeLayout,
    ) -> Result<Self> {
        let base_url = resolve_pdp_url(cli_url, layout)?;
        let admin_token =
            resolve_bearer_token_with_env(cli_token, layout, true, |key| std::env::var(key).ok());
        Ok(Self {
            base_url,
            admin_token,
        })
    }

    pub fn bearer(&self) -> Option<&str> {
        self.admin_token.as_deref()
    }
}

/// Resolves the PDP base URL in priority order:
/// CLI `--url` -> `GRIMSEL_SERVER_URL` -> `GRIMSEL_PDP_URL` -> `DBOX_PDP_URL` -> `state.json` -> `http://127.0.0.1:8080`.
pub fn resolve_pdp_url(cli_url: Option<&str>, layout: &HomeLayout) -> Result<String> {
    resolve_pdp_url_with_env(cli_url, layout, |key| std::env::var(key).ok())
}

pub fn resolve_pdp_url_with_env<F>(
    cli_url: Option<&str>,
    layout: &HomeLayout,
    get_env: F,
) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    let candidate = non_empty_trimmed(cli_url)
        .or_else(|| non_empty_trimmed(get_env(ENV_GRIMSEL_SERVER_URL).as_deref()))
        .or_else(|| non_empty_trimmed(get_env(ENV_GRIMSEL_PDP_URL).as_deref()))
        .or_else(|| non_empty_trimmed(get_env(ENV_DBOX_PDP_URL).as_deref()))
        .or_else(|| resolve_pdp_url_from_state(layout))
        .unwrap_or_else(|| DEFAULT_PDP_URL.to_string());

    normalize_base_url(&candidate)
}

/// Resolves the Admin Key in priority order:
/// CLI `--key`/`--token` -> `GRIMSEL_ADMIN_KEY` -> `GRIMSEL_ADMIN_TOKEN` -> `DBOX_ADMIN_TOKEN` -> local `HomeLayout` credentials.
pub fn resolve_admin_token(cli_token: Option<&str>, layout: &HomeLayout) -> Option<String> {
    resolve_admin_token_with_env(cli_token, layout, |key| std::env::var(key).ok())
}

pub fn resolve_admin_token_with_env<F>(
    cli_token: Option<&str>,
    layout: &HomeLayout,
    get_env: F,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    resolve_bearer_token_with_env(cli_token, layout, false, get_env)
}

pub fn resolve_bearer_token_with_env<F>(
    cli_token: Option<&str>,
    layout: &HomeLayout,
    allow_agent_key_env: bool,
    get_env: F,
) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    non_empty_trimmed(cli_token)
        .or_else(|| {
            if allow_agent_key_env {
                non_empty_trimmed(get_env(ENV_GRIMSEL_AGENT_KEY).as_deref())
            } else {
                None
            }
        })
        .or_else(|| non_empty_trimmed(get_env(ENV_GRIMSEL_ADMIN_KEY).as_deref()))
        .or_else(|| non_empty_trimmed(get_env(ENV_GRIMSEL_ADMIN_TOKEN).as_deref()))
        .or_else(|| non_empty_trimmed(get_env(ENV_DBOX_ADMIN_TOKEN).as_deref()))
        .or_else(|| load_admin_key(layout))
}

fn non_empty_trimmed(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn resolve_pdp_url_from_state(layout: &HomeLayout) -> Option<String> {
    let state = OwnershipState::load(layout).ok()?;
    let grimsel = state.grimsel?;
    let url = grimsel.dbox_url.trim();
    if !url.is_empty() {
        return Some(url.to_string());
    }
    if grimsel.grimsel_port > 0 {
        return Some(format!("http://127.0.0.1:{}", grimsel.grimsel_port));
    }
    None
}

pub(crate) fn normalize_base_url(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw)
        .map_err(|err| CliError::Validation(format!("invalid PDP URL '{raw}': {err}")))?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(CliError::Validation(format!(
                "unsupported PDP URL scheme '{scheme}' in '{raw}' (expected http or https)"
            )));
        }
    }
    if parsed.host_str().is_none() {
        return Err(CliError::Validation(format!(
            "PDP URL '{raw}' must include a host"
        )));
    }
    Ok(raw.trim_end_matches('/').to_string())
}

pub(crate) fn require_non_empty_id(kind: &str, id: &str) -> Result<()> {
    if id.trim().is_empty() {
        return Err(CliError::Validation(format!("{kind} cannot be empty")));
    }
    Ok(())
}

pub(crate) fn build_endpoint_url(
    base_url: &str,
    segments: &[&str],
    query: &[(&str, &str)],
) -> Result<String> {
    let mut url = Url::parse(base_url)
        .map_err(|err| CliError::Validation(format!("invalid PDP URL '{base_url}': {err}")))?;
    {
        let mut path_segments = url
            .path_segments_mut()
            .map_err(|()| CliError::Validation(format!("PDP URL cannot be a base: {base_url}")))?;
        path_segments.pop_if_empty();
        path_segments.extend(segments);
    }
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in query {
            pairs.append_pair(k, v);
        }
    }
    Ok(url.into())
}

// ---------------------------------------------------------------------------
// Canonical Wire DTOs (re-exported directly from dbox-proto)
// ---------------------------------------------------------------------------

pub use dbox_proto::{
    AgentPlane, AgentRegistryEntry, AgentRoleBinding, AgentRolesResponse, ApiError,
    ApplyBundlePolicyDocument,
    ApplyBundleRequest, ApplyBundleResponse, BundleApplyMode, CompletionsResponse,
    CreateKeyRequest, CreateKeyResponse, DecisionKind, DeclassifyRequest, DeclassifyResponse,
    DeletePolicyDocumentResponse, DeleteRegistryItemResponse, DeleteResourceGroupResponse,
    DeleteRoleResponse, DocumentSpan, EndorseRequest, EndorseResponse, EndpointSpec,
    FileCompletionRecord, FileReviewStatus, GetPoliciesResponse, GetRegistryResponse,
    HealthResponse, IssueApprovalRequest, IssueApprovalResponse, IssueDelegationRequest,
    IssueDelegationResponse, KeyInfo, ListKeysResponse, ListPolicyDocumentsResponse,
    ListResourceGroupsResponse, ListRolesResponse, OperationLifecycleState, OperationTraceResponse,
    PatchCompletionStatusRequest, PolicyBindings, PolicyDocumentDetail, PolicyDocumentSummary,
    PolicyHistoryResponse, PolicyHistorySummary, PolicyHistoryVersionResponse, PolicyLayer,
    PolicyReplayDiff, PolicyReplayDiffSample, PolicyRuleInfo, PutPolicyDocumentResponse,
    PutRegistryRequest, PutRegistryResponse, PutRegistryRoleResponse, RegistryConfig,
    ResourceGroup, ResourceMatcher, ResourceMatcherKind, ResourceRegistryEntry, RevokeKeyResponse,
    RoleSummary, RollbackPolicyRequest, RollbackPolicyRequest as RollbackBundleRequest,
    RollbackPolicyResponse, RollbackPolicyResponse as RollbackBundleResponse, SetAgentRolesRequest,
    TaintLabel, TogglePolicyDocumentRequest, UpsertPolicyDocumentRequest,
    UpsertRegistryAgentRequest, UpsertRegistryResourceRequest, UpsertRegistryRoleRequest,
    UpsertResourceGroupRequest, UpsertRoleRequest, ValidatePolicyDocumentRequest,
    ValidatePolicyResponse, VerificationBundleResponse, project_label_class,
};

/// Clap-compatible wrapper for [`PolicyLayer`] CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliPolicyLayer {
    Global,
    Role,
    Workspace,
    Resource,
}

impl From<CliPolicyLayer> for PolicyLayer {
    fn from(value: CliPolicyLayer) -> Self {
        match value {
            CliPolicyLayer::Global => PolicyLayer::Global,
            CliPolicyLayer::Role => PolicyLayer::Role,
            CliPolicyLayer::Workspace => PolicyLayer::Workspace,
            CliPolicyLayer::Resource => PolicyLayer::Resource,
        }
    }
}

/// Clap-compatible wrapper for [`AgentPlane`] CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliAgentPlane {
    Public,
    Private,
}

impl From<CliAgentPlane> for AgentPlane {
    fn from(value: CliAgentPlane) -> Self {
        match value {
            CliAgentPlane::Public => AgentPlane::Public,
            CliAgentPlane::Private => AgentPlane::Private,
        }
    }
}

/// Returns the primary signed Release Approval token from an [`IssueApprovalResponse`].
pub fn effective_approval(resp: &IssueApprovalResponse) -> &str {
    if !resp.release_approval.is_empty() {
        &resp.release_approval
    } else {
        &resp.approval_token
    }
}

/// Returns the primary Delegation Permit token from an [`IssueDelegationResponse`].
pub fn effective_delegation_permit(resp: &IssueDelegationResponse) -> &str {
    if !resp.delegation_permit.is_empty() {
        &resp.delegation_permit
    } else {
        &resp.token
    }
}

/// Parses and validates a completion review status filter string on the client side.
pub fn parse_review_status(raw: &str) -> Result<FileReviewStatus> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pending" => Ok(FileReviewStatus::Pending),
        "ready" => Ok(FileReviewStatus::Ready),
        "clean" => Ok(FileReviewStatus::Clean),
        "scanning" => Ok(FileReviewStatus::Scanning),
        "approved" => Ok(FileReviewStatus::Approved),
        "rejected" => Ok(FileReviewStatus::Rejected),
        "superseded" => Ok(FileReviewStatus::Superseded),
        "error" => Ok(FileReviewStatus::Error),
        other => Err(CliError::Validation(format!(
            "invalid review status '{other}': expected one of Pending, Ready, Clean, Scanning, Approved, Rejected, Superseded, Error"
        ))),
    }
}

/// Parses and validates a target review status for `PATCH /v1/operations/completions/{id}/status`.
pub fn parse_patch_review_status(raw: &str) -> Result<FileReviewStatus> {
    let status = parse_review_status(raw)?;
    match status {
        FileReviewStatus::Clean
        | FileReviewStatus::Scanning
        | FileReviewStatus::Rejected
        | FileReviewStatus::Error => Ok(status),
        other => Err(CliError::Validation(format!(
            "review status '{}' cannot be set via set-status: expected Clean, Scanning, Rejected, or Error",
            other.as_str()
        ))),
    }
}

fn format_resource_matcher_kind(kind: ResourceMatcherKind) -> &'static str {
    match kind {
        ResourceMatcherKind::FsPath => "fs_path",
        ResourceMatcherKind::HttpHost => "http_host",
        ResourceMatcherKind::HttpUrl => "http_url",
        ResourceMatcherKind::McpServer => "mcp_server",
    }
}

fn format_decision_kind(decision: DecisionKind) -> &'static str {
    match decision {
        DecisionKind::Allow => "allow",
        DecisionKind::Deny => "deny",
    }
}

fn format_operation_lifecycle_state(state: OperationLifecycleState) -> &'static str {
    match state {
        OperationLifecycleState::Requested => "Requested",
        OperationLifecycleState::Authorized => "Authorized",
        OperationLifecycleState::Completed => "Completed",
        OperationLifecycleState::Failed => "Failed",
        OperationLifecycleState::Indeterminate => "Indeterminate",
        OperationLifecycleState::Settled => "Settled",
    }
}

// ---------------------------------------------------------------------------
// Request option structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct PolicyPutOptions {
    pub doc_id: String,
    pub file: PathBuf,
    pub layer: PolicyLayer,
    pub priority: i32,
    pub description: Option<String>,
    pub disabled: bool,
    pub roles: Vec<String>,
    pub workspaces: Vec<String>,
    pub resource_tags: Vec<String>,
    pub expected_generation: Option<u64>,
    pub author: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PolicyToggleOptions {
    pub doc_id: String,
    pub enabled: bool,
    pub expected_generation: Option<u64>,
    pub author: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PolicyDeleteOptions {
    pub doc_id: String,
    pub expected_generation: Option<u64>,
    pub author: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PolicyValidateOptions {
    pub doc_id: String,
    pub file: Option<PathBuf>,
    pub layer: PolicyLayer,
    pub priority: i32,
    pub disabled: bool,
    pub roles: Vec<String>,
    pub workspaces: Vec<String>,
    pub resource_tags: Vec<String>,
    pub delete: bool,
    pub replay_diff: bool,
    pub group: Option<String>,
    pub max_samples: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct RolePutOptions {
    pub role_id: String,
    pub description: Option<String>,
    pub parents: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RoleAssignOptions {
    pub agent_id: String,
    pub roles: Vec<String>,
    pub group: Option<String>,
    pub clear: bool,
}

#[derive(Debug, Clone)]
pub struct RegistryApplyOptions {
    pub file: PathBuf,
    pub expected_generation: Option<u64>,
    pub author: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RegistryAgentSetOptions {
    pub agent_id: String,
    pub file: Option<PathBuf>,
    pub description: Option<String>,
    pub roles: Vec<String>,
    pub workspace: Option<String>,
    pub workspace_roles: Vec<String>,
    pub endpoints: Vec<String>,
    pub require_delegation: bool,
    pub plane: Option<AgentPlane>,
    pub external_egress: Option<bool>,
    pub expected_generation: Option<u64>,
    pub author: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RegistryResourceSetOptions {
    pub resource_id: String,
    pub file: Option<PathBuf>,
    pub description: Option<String>,
    pub disabled: bool,
    pub matchers: Vec<String>,
    pub tags: Vec<String>,
    pub shared: bool,
    pub write_methods: Vec<String>,
    pub read_methods: Vec<String>,
    pub enum_values: Vec<String>,
    pub max_enum_size: Option<u32>,
    pub max_bits: Option<f64>,
    pub exclusive_private: bool,
    pub private_wipeable: bool,
    pub private_endpoint: bool,
    pub workspaces: Vec<String>,
    pub expected_generation: Option<u64>,
    pub author: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegistryRoleSetOptions {
    pub role_id: String,
    pub parents: Vec<String>,
    pub description: Option<String>,
    pub expected_generation: Option<u64>,
    pub author: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegistryRollbackOptions {
    pub target_generation: u64,
    pub expected_generation: Option<u64>,
    pub author: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RegistryDeleteOptions {
    pub id: String,
    pub expected_generation: Option<u64>,
    pub author: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DelegateIssueOptions {
    pub origin: String,
    pub origin_group: Option<String>,
    pub task_id: String,
    pub to_agent: String,
    pub to_group: String,
    pub scopes: Vec<String>,
    pub max_hops: u8,
    pub max_fanout: u32,
    pub max_total: u32,
    pub ttl_secs: u64,
    pub redelegate: bool,
    pub cross_group_allowed: bool,
    pub clearance: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ApprovalRedeemOptions {
    pub object_id: String,
    pub content_sha256: String,
    pub action: String,
    pub workspace_id: Option<String>,
    pub object_version: Option<u64>,
    pub from_conf: Vec<String>,
    pub from_integ: Vec<String>,
    pub to_conf: Vec<String>,
    pub to_integ: Vec<String>,
    pub remove_defects: Vec<String>,
    pub requester: String,
    pub reason: String,
    pub release_approval: Option<String>,
    pub delegation_permit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ApprovalRedeemResult {
    Declassify(DeclassifyResponse),
    Endorse(EndorseResponse),
}

#[derive(Debug, Clone)]
pub struct KeyCreateOptions {
    pub agent_id: String,
    pub workspace_id: String,
    pub roles: Vec<String>,
    pub require_delegation: bool,
    pub ttl_secs: Option<u64>,
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApprovalIssueOptions {
    pub object_id: String,
    pub content_sha256: String,
    pub action: Option<String>,
    pub workspace_id: Option<String>,
    pub object_version: Option<u64>,
    pub from_conf: Vec<String>,
    pub from_integ: Vec<String>,
    pub to_conf: Vec<String>,
    pub to_integ: Vec<String>,
    pub ttl_secs: u64,
    pub requester: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CompletionsListOptions {
    pub workspace_id: Option<String>,
    pub since_id: Option<u64>,
    pub status: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct CompletionPatchStatusOptions {
    pub completion_id: u64,
    pub status: String,
    pub reason: Option<String>,
    pub object_version: Option<u64>,
    pub content_sha256: Option<String>,
}

// ---------------------------------------------------------------------------
// HTTP response decoding & error mapping
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthHintKind {
    AdminOnly,
    AdminOrAgent,
}

pub(crate) fn decode_response<T: for<'de> Deserialize<'de>>(
    resp: HttpResponse,
    has_token: bool,
) -> Result<T> {
    decode_response_with_hint(resp, has_token, AuthHintKind::AdminOnly)
}

pub(crate) fn decode_response_with_hint<T: for<'de> Deserialize<'de>>(
    resp: HttpResponse,
    has_token: bool,
    hint: AuthHintKind,
) -> Result<T> {
    if !resp.is_success() {
        return Err(map_http_error(&resp, has_token, hint));
    }
    serde_json::from_str::<T>(&resp.body).map_err(|err| {
        CliError::Http(format!(
            "failed to decode PDP JSON response (HTTP {}): {err}",
            resp.status
        ))
    })
}

fn map_http_error(resp: &HttpResponse, has_token: bool, hint: AuthHintKind) -> CliError {
    let auth_hint = if matches!(resp.status, 401 | 403) && !has_token {
        match hint {
            AuthHintKind::AdminOnly => {
                " (hint: pass --key or set GRIMSEL_ADMIN_KEY / GRIMSEL_ADMIN_TOKEN / DBOX_ADMIN_TOKEN)"
            }
            AuthHintKind::AdminOrAgent => {
                " (hint: pass --key or set GRIMSEL_AGENT_KEY / GRIMSEL_ADMIN_KEY)"
            }
        }
    } else {
        ""
    };

    if let Ok(env) = serde_json::from_str::<ApiError>(&resp.body) {
        let mut msg = format!(
            "HTTP {} ({}): {}",
            resp.status, env.error.code, env.error.message
        );
        if !env.error.details.is_empty() {
            msg.push_str(": ");
            msg.push_str(&env.error.details.join("; "));
        }
        msg.push_str(auth_hint);
        if resp.status == 404 || env.error.code == "NOT_FOUND" {
            return CliError::NotFound(msg);
        }
        return CliError::Http(msg);
    }

    let snippet: String = resp.body.trim().chars().take(240).collect();
    let msg = if snippet.is_empty() {
        format!("HTTP {}{auth_hint}", resp.status)
    } else {
        format!("HTTP {}: {snippet}{auth_hint}", resp.status)
    };
    if resp.status == 404 {
        CliError::NotFound(msg)
    } else {
        CliError::Http(msg)
    }
}

// ---------------------------------------------------------------------------
// Policy API operations
// ---------------------------------------------------------------------------

pub fn policy_list(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<ListPolicyDocumentsResponse> {
    let url = build_endpoint_url(&target.base_url, &["v1", "policies", "documents"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn policy_get(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    doc_id: &str,
) -> Result<PolicyDocumentDetail> {
    require_non_empty_id("document ID", doc_id)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "policies", "documents", doc_id],
        &[],
    )?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

/// Lists all policy documents on the PDP and fetches each document's full source and metadata
/// as [`ApplyBundlePolicyDocument`] entries suitable for atomic baseline restoration.
pub fn policy_list_full_documents(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<Vec<ApplyBundlePolicyDocument>> {
    let listed = policy_list(client, target)?;
    let mut full = Vec::with_capacity(listed.documents.len());
    for summary in listed.documents {
        let detail = policy_get(client, target, &summary.id)?;
        full.push(ApplyBundlePolicyDocument {
            doc_id: detail.id,
            layer: detail.layer,
            priority: detail.priority,
            enabled: detail.enabled,
            description: (!detail.description.is_empty()).then_some(detail.description),
            bindings: detail.bindings,
            source: detail.source,
        });
    }
    Ok(full)
}

/// Fetches PDP health and current active bundle generation (`GET /v1/health`).
pub fn pdp_health(client: &dyn HttpClient, target: &GovernanceTarget) -> Result<HealthResponse> {
    let url = build_endpoint_url(&target.base_url, &["v1", "health"], &[])?;
    let resp = client.get(&url, None)?;
    decode_response(resp, false)
}

/// Atomically applies a World Registry and layered policy document bundle (`POST /v1/bundles/apply`).
///
/// Explicitly rejects HTTP 404/405 responses with a clear upgrade guidance error instead of
/// falling back to non-atomic multi-request writes.
pub fn bundle_apply(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    req: &ApplyBundleRequest,
) -> Result<ApplyBundleResponse> {
    let body = serde_json::to_value(req)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "bundles", "apply"], &[])?;
    let resp = client.post_json(&url, &body, target.bearer())?;
    if matches!(resp.status, 404 | 405) {
        return Err(CliError::Http(format!(
            "PDP server at {} returned HTTP {} for POST /v1/bundles/apply: this dbox-server version does not support atomic bundle apply. Please upgrade dbox-server to a version with POST /v1/bundles/apply support (non-atomic per-document fallback is intentionally disabled).",
            target.base_url, resp.status
        )));
    }
    decode_response(resp, target.admin_token.is_some())
}

pub fn policy_put(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &PolicyPutOptions,
) -> Result<PutPolicyDocumentResponse> {
    require_non_empty_id("document ID", &opts.doc_id)?;
    let source = fs::read_to_string(&opts.file).map_err(|err| {
        CliError::Validation(format!(
            "failed to read policy file '{}': {err}",
            opts.file.display()
        ))
    })?;

    let req = UpsertPolicyDocumentRequest {
        layer: opts.layer,
        description: opts.description.clone(),
        enabled: !opts.disabled,
        priority: opts.priority,
        source,
        bindings: PolicyBindings {
            roles: opts.roles.clone(),
            workspaces: opts.workspaces.clone(),
            resource_tags: opts.resource_tags.clone(),
        },
        expected_generation: opts.expected_generation,
        author: opts.author.clone(),
        comment: opts.comment.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "policies", "documents", &opts.doc_id],
        &[],
    )?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn policy_toggle(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &PolicyToggleOptions,
) -> Result<PutPolicyDocumentResponse> {
    require_non_empty_id("document ID", &opts.doc_id)?;
    let req = TogglePolicyDocumentRequest {
        enabled: opts.enabled,
        expected_generation: opts.expected_generation,
        author: opts.author.clone(),
        comment: opts.comment.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "policies", "documents", &opts.doc_id, "enabled"],
        &[],
    )?;
    let resp = client.patch_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn policy_delete(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &PolicyDeleteOptions,
) -> Result<DeletePolicyDocumentResponse> {
    require_non_empty_id("document ID", &opts.doc_id)?;
    let expected_gen_str = opts.expected_generation.map(|g| g.to_string());
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(ref g) = expected_gen_str {
        query.push(("expected_generation", g.as_str()));
    }
    if let Some(ref author) = opts.author {
        query.push(("author", author.as_str()));
    }
    if let Some(ref comment) = opts.comment {
        query.push(("comment", comment.as_str()));
    }
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "policies", "documents", &opts.doc_id],
        &query,
    )?;
    let resp = client.delete(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn policy_validate(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &PolicyValidateOptions,
) -> Result<ValidatePolicyResponse> {
    require_non_empty_id("document ID", &opts.doc_id)?;
    let source = if opts.delete {
        if opts.file.is_some() {
            return Err(CliError::Validation(
                "cannot combine --delete with --file".into(),
            ));
        }
        String::new()
    } else {
        let file = opts.file.as_ref().ok_or_else(|| {
            CliError::Validation(
                "specify --file <path>, or pass --delete to validate document removal".into(),
            )
        })?;
        fs::read_to_string(file).map_err(|err| {
            CliError::Validation(format!(
                "failed to read policy file '{}': {err}",
                file.display()
            ))
        })?
    };
    let req = ValidatePolicyDocumentRequest {
        document_id: opts.doc_id.clone(),
        layer: opts.layer,
        enabled: !opts.disabled,
        priority: opts.priority,
        source,
        bindings: PolicyBindings {
            roles: opts.roles.clone(),
            workspaces: opts.workspaces.clone(),
            resource_tags: opts.resource_tags.clone(),
        },
        delete: opts.delete,
        replay_diff: opts.replay_diff,
        group_id: opts.group.clone(),
        max_samples: opts.max_samples,
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "policies", "documents", "validate"],
        &[],
    )?;
    let resp = client.post_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn policy_bundle(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<GetPoliciesResponse> {
    let url = build_endpoint_url(&target.base_url, &["v1", "policies"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response_with_hint(
        resp,
        target.admin_token.is_some(),
        AuthHintKind::AdminOrAgent,
    )
}

pub fn policy_history(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<PolicyHistoryResponse> {
    let url = build_endpoint_url(&target.base_url, &["v1", "policies", "history"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response_with_hint(
        resp,
        target.admin_token.is_some(),
        AuthHintKind::AdminOrAgent,
    )
}

pub fn policy_history_version(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    generation: u64,
) -> Result<PolicyHistoryVersionResponse> {
    let gen_str = generation.to_string();
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "policies", "history", &gen_str],
        &[],
    )?;
    let resp = client.get(&url, target.bearer())?;
    decode_response_with_hint(
        resp,
        target.admin_token.is_some(),
        AuthHintKind::AdminOrAgent,
    )
}

pub fn policy_rollback(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RegistryRollbackOptions,
) -> Result<RollbackPolicyResponse> {
    let req = RollbackPolicyRequest {
        target_generation: opts.target_generation,
        expected_generation: opts.expected_generation,
        author: opts.author.clone(),
        comment: opts.comment.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "policies", "rollback"], &[])?;
    let resp = client.post_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

// ---------------------------------------------------------------------------
// Role API operations
// ---------------------------------------------------------------------------

pub fn role_list(client: &dyn HttpClient, target: &GovernanceTarget) -> Result<ListRolesResponse> {
    let url = build_endpoint_url(&target.base_url, &["v1", "roles"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn role_put(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RolePutOptions,
) -> Result<RoleSummary> {
    require_non_empty_id("role ID", &opts.role_id)?;
    let req = UpsertRoleRequest {
        description: opts.description.clone(),
        parent_roles: opts.parents.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "roles", &opts.role_id], &[])?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn role_delete(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    role_id: &str,
) -> Result<DeleteRoleResponse> {
    require_non_empty_id("role ID", role_id)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "roles", role_id], &[])?;
    let resp = client.delete(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn role_assign(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RoleAssignOptions,
) -> Result<AgentRolesResponse> {
    require_non_empty_id("agent ID", &opts.agent_id)?;
    if opts.clear && !opts.roles.is_empty() {
        return Err(CliError::Validation(
            "cannot combine --clear with --role".into(),
        ));
    }
    if !opts.clear && opts.roles.is_empty() {
        return Err(CliError::Validation(
            "specify at least one --role <role_id>, or pass --clear to remove bindings".into(),
        ));
    }
    let req = SetAgentRolesRequest {
        roles: if opts.clear {
            Vec::new()
        } else {
            opts.roles.clone()
        },
        group_id: opts.group.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "agents", &opts.agent_id, "roles"],
        &[],
    )?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn role_inspect(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    agent_id: &str,
) -> Result<AgentRolesResponse> {
    require_non_empty_id("agent ID", agent_id)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "agents", agent_id, "roles"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

// ---------------------------------------------------------------------------
// Resource group API operations
// ---------------------------------------------------------------------------

pub fn load_resource_group_file(path: &Path) -> Result<UpsertResourceGroupRequest> {
    let raw = fs::read_to_string(path).map_err(|err| {
        CliError::Validation(format!(
            "failed to read resource group file '{}': {err}",
            path.display()
        ))
    })?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    match ext.as_deref() {
        Some("toml") => toml::from_str::<UpsertResourceGroupRequest>(&raw).map_err(|err| {
            CliError::Validation(format!(
                "invalid TOML resource group in '{}': {err}",
                path.display()
            ))
        }),
        Some("json") => serde_json::from_str::<UpsertResourceGroupRequest>(&raw).map_err(|err| {
            CliError::Validation(format!(
                "invalid JSON resource group in '{}': {err}",
                path.display()
            ))
        }),
        _ => serde_json::from_str::<UpsertResourceGroupRequest>(&raw).or_else(|json_err| {
            toml::from_str::<UpsertResourceGroupRequest>(&raw).map_err(|toml_err| {
                CliError::Validation(format!(
                    "failed to parse '{}' as JSON ({json_err}) or TOML ({toml_err})",
                    path.display()
                ))
            })
        }),
    }
}

pub fn resource_list(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<ListResourceGroupsResponse> {
    let url = build_endpoint_url(&target.base_url, &["v1", "resources", "groups"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn resource_get(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    group_id: &str,
) -> Result<ResourceGroup> {
    require_non_empty_id("resource group ID", group_id)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "resources", "groups", group_id],
        &[],
    )?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn resource_put(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    group_id: &str,
    file: &Path,
) -> Result<ResourceGroup> {
    require_non_empty_id("resource group ID", group_id)?;
    let req = load_resource_group_file(file)?;
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "resources", "groups", group_id],
        &[],
    )?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn resource_delete(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    group_id: &str,
) -> Result<DeleteResourceGroupResponse> {
    require_non_empty_id("resource group ID", group_id)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "resources", "groups", group_id],
        &[],
    )?;
    let resp = client.delete(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

// ---------------------------------------------------------------------------
// Unified Registry, Verification Bundle, Keys, Approvals & Operations APIs
// ---------------------------------------------------------------------------

pub fn verification_bundle(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<VerificationBundleResponse> {
    let url = build_endpoint_url(&target.base_url, &["v1", "verification", "bundle"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn registry_get(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<GetRegistryResponse> {
    let url = build_endpoint_url(&target.base_url, &["v1", "registry"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn registry_apply(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RegistryApplyOptions,
) -> Result<PutRegistryResponse> {
    let raw = fs::read_to_string(&opts.file).map_err(|err| {
        CliError::Validation(format!(
            "failed to read registry file '{}': {err}",
            opts.file.display()
        ))
    })?;
    let ext = opts
        .file
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    let req = if ext.as_deref() == Some("json") {
        let parsed = serde_json::from_str::<RegistryConfig>(&raw).map_err(|err| {
            CliError::Validation(format!(
                "invalid JSON registry in '{}': {err}",
                opts.file.display()
            ))
        })?;
        PutRegistryRequest {
            registry: Some(parsed),
            toml: None,
            expected_generation: opts.expected_generation,
            author: opts.author.clone(),
            comment: opts.comment.clone(),
        }
    } else {
        // Validate strict schema (including deny_unknown_fields) locally before submitting.
        RegistryConfig::from_toml_str(&raw).map_err(|err| {
            CliError::Validation(format!(
                "invalid TOML registry in '{}': {err}",
                opts.file.display()
            ))
        })?;
        PutRegistryRequest {
            registry: None,
            toml: Some(raw),
            expected_generation: opts.expected_generation,
            author: opts.author.clone(),
            comment: opts.comment.clone(),
        }
    };

    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "registry"], &[])?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn registry_agent_list(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<Vec<AgentRegistryEntry>> {
    let url = build_endpoint_url(&target.base_url, &["v1", "registry", "agents"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

fn parse_workspace_role_spec(spec: &str) -> Result<(String, Vec<String>)> {
    let Some((ws, roles_raw)) = spec.split_once('=') else {
        return Err(CliError::Validation(format!(
            "invalid --workspace-role '{spec}': expected '<workspace>=<role1[,role2,...]>'"
        )));
    };
    let ws = ws.trim();
    if ws.is_empty() {
        return Err(CliError::Validation(format!(
            "invalid --workspace-role '{spec}': workspace name cannot be empty"
        )));
    }
    let roles: Vec<String> = roles_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if roles.is_empty() {
        return Err(CliError::Validation(format!(
            "invalid --workspace-role '{spec}': specify at least one role"
        )));
    }
    Ok((ws.to_string(), roles))
}

fn load_struct_from_file<T: for<'de> Deserialize<'de>>(path: &Path, label: &str) -> Result<T> {
    let raw = fs::read_to_string(path).map_err(|err| {
        CliError::Validation(format!(
            "failed to read {label} file '{}': {err}",
            path.display()
        ))
    })?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("toml") => toml::from_str::<T>(&raw).map_err(|err| {
            CliError::Validation(format!(
                "invalid TOML {label} in '{}': {err}",
                path.display()
            ))
        }),
        Some("json") => serde_json::from_str::<T>(&raw).map_err(|err| {
            CliError::Validation(format!(
                "invalid JSON {label} in '{}': {err}",
                path.display()
            ))
        }),
        _ => serde_json::from_str::<T>(&raw).or_else(|json_err| {
            toml::from_str::<T>(&raw).map_err(|toml_err| {
                CliError::Validation(format!(
                    "failed to parse '{}' as JSON ({json_err}) or TOML ({toml_err})",
                    path.display()
                ))
            })
        }),
    }
}

pub fn registry_agent_set(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RegistryAgentSetOptions,
) -> Result<PutRegistryResponse> {
    require_non_empty_id("agent ID", &opts.agent_id)?;
    let mut agent = if let Some(ref file) = opts.file {
        load_struct_from_file::<AgentRegistryEntry>(file, "registry agent")?
    } else {
        let mut workspaces = BTreeMap::new();
        for spec in &opts.workspace_roles {
            let (ws, roles) = parse_workspace_role_spec(spec)?;
            workspaces.entry(ws).or_insert_with(Vec::new).extend(roles);
        }
        if opts.workspace.is_some() && !workspaces.is_empty() {
            return Err(CliError::Validation(
                "cannot combine --workspace with --workspace-role".into(),
            ));
        }
        let endpoint = match opts.endpoints.len() {
            0 => None,
            1 => Some(EndpointSpec::Single(opts.endpoints[0].clone())),
            _ => Some(EndpointSpec::Multiple(opts.endpoints.clone())),
        };
        #[allow(clippy::needless_update)]
        AgentRegistryEntry {
            id: opts.agent_id.clone(),
            description: opts.description.clone().unwrap_or_default(),
            roles: opts.roles.clone(),
            workspace: opts.workspace.clone(),
            workspaces,
            endpoint,
            require_delegation: opts.require_delegation,
            plane: opts.plane,
            external_egress: opts.external_egress,
            ..Default::default()
        }
    };
    agent.id = opts.agent_id.clone();

    let req = UpsertRegistryAgentRequest {
        agent,
        expected_generation: opts.expected_generation,
        author: opts.author.clone(),
        comment: opts.comment.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "registry", "agents", &opts.agent_id],
        &[],
    )?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

fn delete_registry_item(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    kind_label: &str,
    path_segment: &str,
    opts: &RegistryDeleteOptions,
) -> Result<DeleteRegistryItemResponse> {
    require_non_empty_id(kind_label, &opts.id)?;
    let expected_gen_str = opts.expected_generation.map(|g| g.to_string());
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(ref g) = expected_gen_str {
        query.push(("expected_generation", g.as_str()));
    }
    if let Some(ref author) = opts.author {
        query.push(("updated_by", author.as_str()));
    }
    if let Some(ref comment) = opts.comment {
        query.push(("note", comment.as_str()));
    }
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "registry", path_segment, &opts.id],
        &query,
    )?;
    let resp = client.delete(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn registry_agent_delete(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    agent_id: &str,
) -> Result<DeleteRegistryItemResponse> {
    registry_agent_delete_with_options(
        client,
        target,
        &RegistryDeleteOptions {
            id: agent_id.to_string(),
            ..Default::default()
        },
    )
}

pub fn registry_agent_delete_with_options(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RegistryDeleteOptions,
) -> Result<DeleteRegistryItemResponse> {
    delete_registry_item(client, target, "agent ID", "agents", opts)
}

pub fn registry_resource_list(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<Vec<ResourceRegistryEntry>> {
    let url = build_endpoint_url(&target.base_url, &["v1", "registry", "resources"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn registry_resource_set(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RegistryResourceSetOptions,
) -> Result<PutRegistryResponse> {
    require_non_empty_id("resource ID", &opts.resource_id)?;
    let mut resource = if let Some(ref file) = opts.file {
        load_struct_from_file::<ResourceRegistryEntry>(file, "registry resource")?
    } else {
        if opts.matchers.is_empty() {
            return Err(CliError::Validation(
                "specify at least one --match <pattern>, or pass --file <path>".into(),
            ));
        }
        let (workspace, workspaces) = match opts.workspaces.len() {
            0 => (None, Vec::new()),
            1 => (Some(opts.workspaces[0].clone()), Vec::new()),
            _ => (None, opts.workspaces.clone()),
        };
        #[allow(clippy::needless_update)]
        ResourceRegistryEntry {
            id: opts.resource_id.clone(),
            enabled: !opts.disabled,
            description: opts.description.clone().unwrap_or_default(),
            matchers: opts.matchers.clone(),
            tags: opts.tags.clone(),
            shared: opts.shared,
            write_methods: (!opts.write_methods.is_empty()).then(|| opts.write_methods.clone()),
            read_methods: (!opts.read_methods.is_empty()).then(|| opts.read_methods.clone()),
            enum_values: opts.enum_values.clone(),
            max_enum_size: opts.max_enum_size,
            max_bits: opts.max_bits,
            exclusive_private: opts.exclusive_private,
            private_wipeable: opts.private_wipeable,
            private_endpoint: opts.private_endpoint,
            workspace,
            workspaces,
            ..Default::default()
        }
    };
    resource.id = opts.resource_id.clone();

    let req = UpsertRegistryResourceRequest {
        resource,
        expected_generation: opts.expected_generation,
        author: opts.author.clone(),
        comment: opts.comment.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "registry", "resources", &opts.resource_id],
        &[],
    )?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn registry_resource_delete(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    resource_id: &str,
) -> Result<DeleteRegistryItemResponse> {
    registry_resource_delete_with_options(
        client,
        target,
        &RegistryDeleteOptions {
            id: resource_id.to_string(),
            ..Default::default()
        },
    )
}

pub fn registry_resource_delete_with_options(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RegistryDeleteOptions,
) -> Result<DeleteRegistryItemResponse> {
    delete_registry_item(client, target, "resource ID", "resources", opts)
}

pub fn registry_role_list(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<ListRolesResponse> {
    let url = build_endpoint_url(&target.base_url, &["v1", "registry", "roles"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn registry_role_set(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RegistryRoleSetOptions,
) -> Result<PutRegistryRoleResponse> {
    require_non_empty_id("role ID", &opts.role_id)?;
    let req = UpsertRegistryRoleRequest {
        parent_roles: opts.parents.clone(),
        description: opts.description.clone(),
        expected_generation: opts.expected_generation,
        author: opts.author.clone(),
        comment: opts.comment.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "registry", "roles", &opts.role_id],
        &[],
    )?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn registry_role_delete(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    role_id: &str,
) -> Result<DeleteRegistryItemResponse> {
    registry_role_delete_with_options(
        client,
        target,
        &RegistryDeleteOptions {
            id: role_id.to_string(),
            ..Default::default()
        },
    )
}

pub fn registry_role_delete_with_options(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RegistryDeleteOptions,
) -> Result<DeleteRegistryItemResponse> {
    delete_registry_item(client, target, "role ID", "roles", opts)
}

pub fn registry_rollback(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &RegistryRollbackOptions,
) -> Result<RollbackBundleResponse> {
    let req = RollbackBundleRequest {
        target_generation: opts.target_generation,
        expected_generation: opts.expected_generation,
        author: opts.author.clone(),
        comment: opts.comment.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "registry", "rollback"], &[])?;
    let resp = client.post_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn key_list(client: &dyn HttpClient, target: &GovernanceTarget) -> Result<ListKeysResponse> {
    let url = build_endpoint_url(&target.base_url, &["v1", "keys"], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn key_create(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &KeyCreateOptions,
) -> Result<CreateKeyResponse> {
    require_non_empty_id("agent ID", &opts.agent_id)?;
    let req = CreateKeyRequest {
        agent_id: opts.agent_id.clone(),
        workspace_id: opts.workspace_id.clone(),
        require_delegation: opts.require_delegation,
        ambient: None,
        ttl_secs: opts.ttl_secs,
        note: opts.note.clone(),
        roles: opts.roles.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "keys"], &[])?;
    let resp = client.post_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn key_revoke(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    key_id: &str,
) -> Result<RevokeKeyResponse> {
    require_non_empty_id("key ID", key_id)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "keys", key_id], &[])?;
    let resp = client.delete(&url, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn delegate_issue(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &DelegateIssueOptions,
) -> Result<IssueDelegationResponse> {
    require_non_empty_id("origin", &opts.origin)?;
    require_non_empty_id("task ID", &opts.task_id)?;
    require_non_empty_id("target agent ID", &opts.to_agent)?;
    require_non_empty_id("target workspace ID", &opts.to_group)?;
    if opts.scopes.is_empty() {
        return Err(CliError::Validation(
            "specify at least one --scope <expression>".into(),
        ));
    }
    if opts.max_hops == 0 {
        return Err(CliError::Validation("max_hops must be >= 1".into()));
    }
    let req = IssueDelegationRequest {
        origin: opts.origin.clone(),
        origin_group: opts.origin_group.clone(),
        task_id: opts.task_id.clone(),
        parent_task_id: None,
        to_agent: opts.to_agent.clone(),
        to_group: opts.to_group.clone(),
        scopes: opts.scopes.clone(),
        max_hops: opts.max_hops,
        max_fanout: opts.max_fanout,
        max_total: opts.max_total,
        ttl_secs: opts.ttl_secs,
        redelegate: opts.redelegate,
        cross_group_allowed: opts.cross_group_allowed,
        clearance: opts.clearance.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "delegate", "root"], &[])?;
    let resp = client.post_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn approval_issue(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &ApprovalIssueOptions,
) -> Result<IssueApprovalResponse> {
    require_non_empty_id("object ID", &opts.object_id)?;
    require_non_empty_id("content SHA-256", &opts.content_sha256)?;
    let from_label = if opts.from_conf.is_empty() && opts.from_integ.is_empty() {
        None
    } else {
        Some(TaintLabel::from_tags(
            opts.from_conf.iter().cloned(),
            opts.from_integ.iter().cloned(),
        ))
    };
    let req = IssueApprovalRequest {
        object_id: opts.object_id.clone(),
        action: opts.action.clone(),
        workspace_id: opts.workspace_id.clone(),
        object_version: opts.object_version,
        from_label,
        content_sha256: opts.content_sha256.clone(),
        to_label: TaintLabel::from_tags(
            opts.to_conf.iter().cloned(),
            opts.to_integ.iter().cloned(),
        ),
        ttl_secs: opts.ttl_secs,
        requester: opts.requester.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "approvals"], &[])?;
    let resp = client.post_json(&url, &body, target.bearer())?;
    decode_response(resp, target.admin_token.is_some())
}

pub fn approval_redeem(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &ApprovalRedeemOptions,
) -> Result<ApprovalRedeemResult> {
    require_non_empty_id("object ID", &opts.object_id)?;
    require_non_empty_id("content SHA-256", &opts.content_sha256)?;
    require_non_empty_id("requester", &opts.requester)?;
    require_non_empty_id("reason", &opts.reason)?;

    match opts.action.trim() {
        "taint:declassify" | "declassify" => {
            let req = DeclassifyRequest {
                object_id: opts.object_id.clone(),
                object_version: opts.object_version,
                workspace_id: opts.workspace_id.clone(),
                content_sha256: opts.content_sha256.clone(),
                from_label: TaintLabel::from_tags(
                    opts.from_conf.iter().cloned(),
                    opts.from_integ.iter().cloned(),
                ),
                to_label: TaintLabel::from_tags(
                    opts.to_conf.iter().cloned(),
                    opts.to_integ.iter().cloned(),
                ),
                requester: opts.requester.clone(),
                reason: opts.reason.clone(),
                release_approval: opts.release_approval.clone(),
                delegation_permit: opts.delegation_permit.clone(),
            };
            let body = serde_json::to_value(&req)?;
            let url = build_endpoint_url(&target.base_url, &["v1", "taint", "declassify"], &[])?;
            let resp = client.post_json(&url, &body, target.bearer())?;
            let decoded: DeclassifyResponse = decode_response_with_hint(
                resp,
                target.admin_token.is_some(),
                AuthHintKind::AdminOrAgent,
            )?;
            Ok(ApprovalRedeemResult::Declassify(decoded))
        }
        "taint:endorse" | "endorse" => {
            if opts.remove_defects.is_empty() {
                return Err(CliError::Validation(
                    "specify at least one --remove-defect <tag> for taint:endorse".into(),
                ));
            }
            let req = EndorseRequest {
                object_id: opts.object_id.clone(),
                object_version: opts.object_version,
                workspace_id: opts.workspace_id.clone(),
                content_sha256: opts.content_sha256.clone(),
                remove_defects: opts.remove_defects.clone(),
                requester: opts.requester.clone(),
                reason: opts.reason.clone(),
                release_approval: opts.release_approval.clone(),
                delegation_permit: opts.delegation_permit.clone(),
            };
            let body = serde_json::to_value(&req)?;
            let url = build_endpoint_url(&target.base_url, &["v1", "taint", "endorse"], &[])?;
            let resp = client.post_json(&url, &body, target.bearer())?;
            let decoded: EndorseResponse = decode_response_with_hint(
                resp,
                target.admin_token.is_some(),
                AuthHintKind::AdminOrAgent,
            )?;
            Ok(ApprovalRedeemResult::Endorse(decoded))
        }
        other => Err(CliError::Validation(format!(
            "unsupported transition action '{other}': expected taint:declassify or taint:endorse"
        ))),
    }
}

pub fn completions_list(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &CompletionsListOptions,
) -> Result<CompletionsResponse> {
    let since_str = opts.since_id.map(|v| v.to_string());
    let limit_str = opts.limit.map(|v| v.to_string());
    let validated_status = opts
        .status
        .as_deref()
        .map(parse_review_status)
        .transpose()?;
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(ref ws) = opts.workspace_id {
        query.push(("workspace_id", ws.as_str()));
    }
    if let Some(ref since) = since_str {
        query.push(("since_id", since.as_str()));
    }
    if let Some(status) = validated_status {
        query.push(("status", status.as_str()));
    }
    if let Some(ref limit) = limit_str {
        query.push(("limit", limit.as_str()));
    }
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "operations", "completions"],
        &query,
    )?;
    let resp = client.get(&url, target.bearer())?;
    decode_response_with_hint(
        resp,
        target.admin_token.is_some(),
        AuthHintKind::AdminOrAgent,
    )
}

pub fn completion_patch_status(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    opts: &CompletionPatchStatusOptions,
) -> Result<FileCompletionRecord> {
    let status = parse_patch_review_status(&opts.status)?;
    let id_str = opts.completion_id.to_string();
    let req = PatchCompletionStatusRequest {
        status,
        reason: opts.reason.clone(),
        object_version: opts.object_version,
        content_sha256: opts.content_sha256.clone(),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_endpoint_url(
        &target.base_url,
        &["v1", "operations", "completions", &id_str, "status"],
        &[],
    )?;
    let resp = client.patch_json(&url, &body, target.bearer())?;
    decode_response_with_hint(
        resp,
        target.admin_token.is_some(),
        AuthHintKind::AdminOrAgent,
    )
}

pub fn operation_trace(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    request_id: &str,
) -> Result<OperationTraceResponse> {
    require_non_empty_id("request ID", request_id)?;
    let url = build_endpoint_url(&target.base_url, &["v1", "operations", request_id], &[])?;
    let resp = client.get(&url, target.bearer())?;
    decode_response_with_hint(
        resp,
        target.admin_token.is_some(),
        AuthHintKind::AdminOrAgent,
    )
}

// ---------------------------------------------------------------------------
// Output formatting
// ---------------------------------------------------------------------------

pub(crate) fn format_json<T: Serialize>(value: &T) -> Result<String> {
    let mut s = serde_json::to_string_pretty(value)?;
    s.push('\n');
    Ok(s)
}

pub(crate) fn short_hash(hash: &str) -> String {
    hash.chars().take(12).collect()
}

fn format_bindings_inline(b: &PolicyBindings) -> String {
    let mut parts = Vec::new();
    if !b.roles.is_empty() {
        parts.push(format!("roles=[{}]", b.roles.join(",")));
    }
    if !b.workspaces.is_empty() {
        parts.push(format!("workspaces=[{}]", b.workspaces.join(",")));
    }
    if !b.resource_tags.is_empty() {
        parts.push(format!("resource_tags=[{}]", b.resource_tags.join(",")));
    }
    parts.join(" ")
}

pub fn format_policy_list(resp: &ListPolicyDocumentsResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "Generation: {}  Hash: {}  Documents: {}\n",
        resp.generation,
        short_hash(&resp.policy_hash),
        resp.documents.len()
    );
    if resp.documents.is_empty() {
        out.push_str("  (no policy documents)\n");
        return Ok(out);
    }
    for doc in &resp.documents {
        let state = if doc.enabled { "enabled" } else { "disabled" };
        out.push_str(&format!(
            "  - {}  [{}]  priority={}  {}  rules={}  v{}",
            doc.id, doc.layer, doc.priority, state, doc.rule_count, doc.version
        ));
        if !doc.bindings.is_empty() {
            out.push_str(&format!("  ({})", format_bindings_inline(&doc.bindings)));
        }
        if !doc.description.is_empty() {
            out.push_str(&format!("  — {}", doc.description));
        }
        out.push('\n');
    }
    Ok(out)
}

pub fn format_policy_detail(doc: &PolicyDocumentDetail, json: bool) -> Result<String> {
    if json {
        return format_json(doc);
    }
    let mut out = String::new();
    out.push_str(&format!("ID:          {}\n", doc.id));
    out.push_str(&format!("Layer:       {}\n", doc.layer));
    out.push_str(&format!("Priority:    {}\n", doc.priority));
    out.push_str(&format!("Enabled:     {}\n", doc.enabled));
    out.push_str(&format!("Version:     {}\n", doc.version));
    out.push_str(&format!("Rules:       {}\n", doc.rule_count));
    out.push_str(&format!("Hash:        {}\n", doc.policy_hash));
    if !doc.description.is_empty() {
        out.push_str(&format!("Description: {}\n", doc.description));
    }
    if !doc.bindings.is_empty() {
        out.push_str(&format!(
            "Bindings:    {}\n",
            format_bindings_inline(&doc.bindings)
        ));
    }
    if let Some(ref author) = doc.author {
        out.push_str(&format!("Author:      {author}\n"));
    }
    if let Some(ref comment) = doc.comment {
        out.push_str(&format!("Comment:     {comment}\n"));
    }
    out.push_str("---\n");
    out.push_str(&doc.source);
    if !doc.source.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

pub fn format_policy_put(
    resp: &PutPolicyDocumentResponse,
    verb: &str,
    json: bool,
) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "✓ {} policy document '{}' (layer={}, priority={}, enabled={}, generation={}, total_rules={}, replayed={})\n",
        verb,
        resp.document.id,
        resp.document.layer,
        resp.document.priority,
        resp.document.enabled,
        resp.generation,
        resp.total_rule_count,
        resp.replayed_events
    );
    for warning in &resp.warnings {
        out.push_str(&format!("  warning: {warning}\n"));
    }
    Ok(out)
}

pub fn format_policy_delete(resp: &DeletePolicyDocumentResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "✓ Deleted policy document '{}' (generation={}, total_rules={}, replayed={})\n",
        resp.deleted_id, resp.generation, resp.total_rule_count, resp.replayed_events
    );
    for warning in &resp.warnings {
        out.push_str(&format!("  warning: {warning}\n"));
    }
    Ok(out)
}

pub fn format_policy_validate(resp: &ValidatePolicyResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = String::new();
    if resp.valid {
        out.push_str(&format!(
            "✓ Policy validation passed (rules={}, stable_ids={})\n",
            resp.rule_count, resp.stable_ids
        ));
    } else {
        out.push_str("✗ Policy validation failed\n");
        for err in &resp.errors {
            out.push_str(&format!("  error: {err}\n"));
        }
    }
    for warning in &resp.warnings {
        out.push_str(&format!("  warning: {warning}\n"));
    }
    if let Some(ref diff) = resp.replay_diff {
        out.push_str(&format!(
            "  replay diff: evaluated={}, newly_denied={}, newly_allowed={}\n",
            diff.evaluated_requests, diff.newly_denied, diff.newly_allowed
        ));
        for sample in &diff.samples {
            out.push_str(&format!(
                "    - offset={} group={} agent={} action={} {} -> {}\n",
                sample.offset,
                sample.group_id,
                sample.agent_id,
                sample.action,
                format_decision_kind(sample.old_decision),
                format_decision_kind(sample.new_decision)
            ));
        }
    }
    Ok(out)
}

pub fn format_policy_bundle(resp: &GetPoliciesResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "Generation: {}  Hash: {}  Rules: {}  Stable IDs: {}  Documents: {}",
        resp.generation,
        short_hash(&resp.policy_hash),
        resp.rule_count,
        resp.stable_ids,
        resp.documents.len()
    );
    if !resp.model_hash.is_empty() {
        out.push_str(&format!("  Model: {}", short_hash(&resp.model_hash)));
    }
    out.push_str("\n---\n");
    out.push_str(&resp.source);
    if !resp.source.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

pub fn format_policy_history(resp: &PolicyHistoryResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "Current generation: {}  Archived versions: {}\n",
        resp.current_generation,
        resp.items.len()
    );
    if resp.items.is_empty() {
        out.push_str("  (no history entries)\n");
        return Ok(out);
    }
    for item in &resp.items {
        let marker = if item.generation == resp.current_generation {
            "*"
        } else {
            "-"
        };
        out.push_str(&format!(
            "  {marker} gen={}  policy={}  rules={}",
            item.generation,
            short_hash(&item.policy_hash),
            item.rule_count
        ));
        if !item.model_hash.is_empty() {
            out.push_str(&format!("  model={}", short_hash(&item.model_hash)));
        }
        if !item.registry_hash.is_empty() {
            out.push_str(&format!("  registry={}", short_hash(&item.registry_hash)));
        }
        if let Some(restored) = item.restored_from {
            out.push_str(&format!("  restored_from={restored}"));
        }
        if let Some(ref author) = item.author {
            out.push_str(&format!("  author={author}"));
        }
        if let Some(ref comment) = item.comment {
            out.push_str(&format!("  — {comment}"));
        }
        out.push('\n');
    }
    Ok(out)
}

pub fn format_policy_history_version(
    resp: &PolicyHistoryVersionResponse,
    json: bool,
) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "Generation: {}  Policy: {}  Rules: {}",
        resp.generation,
        short_hash(&resp.policy_hash),
        resp.rule_count
    );
    if !resp.model_hash.is_empty() {
        out.push_str(&format!("  Model: {}", short_hash(&resp.model_hash)));
    }
    if !resp.registry_hash.is_empty() {
        out.push_str(&format!("  Registry: {}", short_hash(&resp.registry_hash)));
    }
    if let Some(restored) = resp.restored_from {
        out.push_str(&format!("  Restored from: {restored}"));
    }
    out.push('\n');
    if let Some(ref author) = resp.author {
        out.push_str(&format!("Author:  {author}\n"));
    }
    if let Some(ref comment) = resp.comment {
        out.push_str(&format!("Comment: {comment}\n"));
    }
    out.push_str("---\n");
    out.push_str(&resp.source);
    if !resp.source.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

pub fn format_role_list(resp: &ListRolesResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!("Roles ({}):\n", resp.roles.len());
    if resp.roles.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for role in &resp.roles {
            out.push_str(&format!("  - {}", role.role_id));
            if !role.parent_roles.is_empty() {
                out.push_str(&format!("  parents=[{}]", role.parent_roles.join(", ")));
            }
            if !role.assigned_agents.is_empty() {
                out.push_str(&format!("  agents=[{}]", role.assigned_agents.join(", ")));
            }
            if !role.description.is_empty() {
                out.push_str(&format!("  — {}", role.description));
            }
            out.push('\n');
        }
    }
    out.push_str(&format!("Bindings ({}):\n", resp.bindings.len()));
    if resp.bindings.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for b in &resp.bindings {
            let scope = match &b.group_id {
                Some(g) => format!("workspace:{g}"),
                None => "global".to_string(),
            };
            out.push_str(&format!(
                "  - {}  [{}]  roles=[{}]\n",
                b.agent_id,
                scope,
                b.roles.join(", ")
            ));
        }
    }
    Ok(out)
}

pub fn format_role_summary(role: &RoleSummary, json: bool) -> Result<String> {
    if json {
        return format_json(role);
    }
    let parents = if role.parent_roles.is_empty() {
        "none".to_string()
    } else {
        role.parent_roles.join(", ")
    };
    let mut out = format!("✓ Saved role '{}' (parents: {parents})", role.role_id);
    if !role.description.is_empty() {
        out.push_str(&format!(" — {}", role.description));
    }
    out.push('\n');
    Ok(out)
}

pub fn format_role_delete(resp: &DeleteRoleResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    Ok(format!(
        "✓ Deleted role '{}' (deleted={}, detached_bindings={})\n",
        resp.role_id, resp.deleted, resp.detached_bindings
    ))
}

pub fn format_agent_roles(resp: &AgentRolesResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let global = if resp.global_roles.is_empty() {
        "(none)".to_string()
    } else {
        resp.global_roles.join(", ")
    };
    let mut out = format!("Agent: {}\n  Global roles: {global}\n", resp.agent_id);
    if resp.workspace_roles.is_empty() {
        out.push_str("  Workspace roles: (none)\n");
    } else {
        out.push_str("  Workspace roles:\n");
        for (ws, roles) in &resp.workspace_roles {
            out.push_str(&format!("    - {ws}: [{}]\n", roles.join(", ")));
        }
    }
    Ok(out)
}

pub fn format_resource_list(resp: &ListResourceGroupsResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!("Resource groups ({}):\n", resp.groups.len());
    if resp.groups.is_empty() {
        out.push_str("  (none)\n");
        return Ok(out);
    }
    for g in &resp.groups {
        let state = if g.enabled { "enabled" } else { "disabled" };
        out.push_str(&format!(
            "  - {}  [{}]  tags=[{}]  matchers={}",
            g.id,
            state,
            g.tags.join(", "),
            g.matchers.len()
        ));
        if !g.description.is_empty() {
            out.push_str(&format!("  — {}", g.description));
        }
        out.push('\n');
    }
    Ok(out)
}

pub fn format_resource_group(g: &ResourceGroup, json: bool) -> Result<String> {
    if json {
        return format_json(g);
    }
    let mut out = String::new();
    out.push_str(&format!("ID:          {}\n", g.id));
    out.push_str(&format!("Enabled:     {}\n", g.enabled));
    if !g.description.is_empty() {
        out.push_str(&format!("Description: {}\n", g.description));
    }
    out.push_str(&format!("Tags:        [{}]\n", g.tags.join(", ")));
    if !g.conf_tags.is_empty() {
        out.push_str(&format!("Conf tags:   [{}]\n", g.conf_tags.join(", ")));
    }
    if !g.integ_tags.is_empty() {
        out.push_str(&format!("Integ tags:  [{}]\n", g.integ_tags.join(", ")));
    }
    out.push_str(&format!("Matchers ({}):\n", g.matchers.len()));
    for m in &g.matchers {
        out.push_str(&format!(
            "  - {} pattern={}",
            format_resource_matcher_kind(m.kind),
            m.pattern
        ));
        if let Some(ref method) = m.method {
            out.push_str(&format!(" method={method}"));
        }
        if let Some(ref url_path) = m.url_path_pattern {
            out.push_str(&format!(" url_path={url_path}"));
        }
        if let Some(ref tool) = m.tool_pattern {
            out.push_str(&format!(" tool={tool}"));
        }
        out.push('\n');
    }
    Ok(out)
}

pub fn format_resource_delete(resp: &DeleteResourceGroupResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    Ok(format!(
        "✓ Deleted resource group '{}' (deleted={})\n",
        resp.group_id, resp.deleted
    ))
}

pub fn format_registry_get(
    resp: &GetRegistryResponse,
    raw_toml: bool,
    json: bool,
) -> Result<String> {
    if json {
        return format_json(resp);
    }
    if raw_toml {
        let mut out = resp.toml.clone();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        return Ok(out);
    }
    let mut out = format!(
        "Generation: {}  Model: {}  Registry: {}  Roles: {}  Agents: {}  Resources: {}\n---\n",
        resp.generation,
        short_hash(&resp.model_hash),
        short_hash(&resp.registry_hash),
        resp.registry.roles.len(),
        resp.registry.agents.len(),
        resp.registry.resources.len(),
    );
    out.push_str(&resp.toml);
    if !resp.toml.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

pub fn format_registry_put(resp: &PutRegistryResponse, verb: &str, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "✓ {} registry (generation={}, model={}, registry={}, agents={}, resources={})\n",
        verb,
        resp.generation,
        short_hash(&resp.model_hash),
        short_hash(&resp.registry_hash),
        resp.registry.agents.len(),
        resp.registry.resources.len(),
    );
    for warning in &resp.warnings {
        out.push_str(&format!("  warning: {warning}\n"));
    }
    Ok(out)
}

pub fn format_registry_role_put(resp: &PutRegistryRoleResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let parents = if resp.role.parent_roles.is_empty() {
        "none".to_string()
    } else {
        resp.role.parent_roles.join(", ")
    };
    let mut out = format!(
        "✓ Saved registry role '{}' (parents: {}, generation={}, model={})\n",
        resp.role.role_id,
        parents,
        resp.bundle.generation,
        short_hash(&resp.bundle.model_hash),
    );
    for warning in &resp.bundle.warnings {
        out.push_str(&format!("  warning: {warning}\n"));
    }
    Ok(out)
}

pub fn format_registry_agents(agents: &[AgentRegistryEntry], json: bool) -> Result<String> {
    if json {
        return format_json(&agents);
    }
    let mut out = format!("Registry agents ({}):\n", agents.len());
    if agents.is_empty() {
        out.push_str("  (none)\n");
        return Ok(out);
    }
    for agent in agents {
        out.push_str(&format!("  - {}", agent.id));
        if !agent.roles.is_empty() {
            out.push_str(&format!("  roles=[{}]", agent.roles.join(", ")));
        }
        if let Some(ref ws) = agent.workspace {
            out.push_str(&format!("  workspace={ws}"));
        }
        if !agent.workspaces.is_empty() {
            let pairs: Vec<String> = agent
                .workspaces
                .iter()
                .map(|(ws, roles)| format!("{ws}=[{}]", roles.join(",")))
                .collect();
            out.push_str(&format!("  workspaces={{{}}}", pairs.join(", ")));
        }
        if let Some(ref ep) = agent.endpoint {
            out.push_str(&format!("  endpoint=[{}]", ep.as_slice_vec().join(", ")));
        }
        if agent.require_delegation {
            out.push_str("  require_delegation=true");
        }
        if let Some(plane) = agent.plane {
            let plane_str = match plane {
                AgentPlane::Public => "public",
                AgentPlane::Private => "private",
            };
            out.push_str(&format!("  plane={plane_str}"));
        }
        if let Some(egress) = agent.external_egress {
            out.push_str(&format!("  external_egress={egress}"));
        }
        out.push('\n');
    }
    Ok(out)
}

pub fn format_registry_resources(
    resources: &[ResourceRegistryEntry],
    json: bool,
) -> Result<String> {
    if json {
        return format_json(&resources);
    }
    let mut out = format!("Registry resources ({}):\n", resources.len());
    if resources.is_empty() {
        out.push_str("  (none)\n");
        return Ok(out);
    }
    for res in resources {
        let state = if res.enabled { "enabled" } else { "disabled" };
        out.push_str(&format!(
            "  - {}  [{}]  match=[{}]  tags=[{}]",
            res.id,
            state,
            res.matchers.join(", "),
            res.tags.join(", ")
        ));
        if res.shared {
            out.push_str("  shared=true");
        }
        if res.exclusive_private {
            out.push_str("  exclusive_private=true");
        }
        if res.private_wipeable {
            out.push_str("  private_wipeable=true");
        }
        if res.private_endpoint {
            out.push_str("  private_endpoint=true");
        }
        if let Some(ref ws) = res.workspace {
            out.push_str(&format!("  workspace={ws}"));
        }
        if !res.workspaces.is_empty() {
            out.push_str(&format!("  workspaces=[{}]", res.workspaces.join(",")));
        }
        if let Some(bits) = res.max_bits {
            out.push_str(&format!("  max_bits={bits}"));
        }
        out.push('\n');
    }
    Ok(out)
}

pub fn format_registry_delete(
    resp: &DeleteRegistryItemResponse,
    kind: &str,
    json: bool,
) -> Result<String> {
    if json {
        return format_json(resp);
    }
    Ok(format!(
        "✓ Deleted registry {kind} '{}' (deleted={}, generation={}, model={})\n",
        resp.id,
        resp.deleted,
        resp.generation,
        short_hash(&resp.model_hash)
    ))
}

pub fn format_registry_rollback(resp: &RollbackBundleResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "✓ Rolled back Security Model Bundle to generation {} (new generation={}, model={}, rules={}, replayed={})\n",
        resp.restored_from,
        resp.generation,
        short_hash(&resp.model_hash),
        resp.rule_count,
        resp.replayed_events,
    );
    for warning in &resp.warnings {
        out.push_str(&format!("  warning: {warning}\n"));
    }
    Ok(out)
}

pub fn format_verification_bundle(resp: &VerificationBundleResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "Generation: {}  Model: {}  Registry: {}  Policy: {}  Schema: {}  Documents: {}  Agents: {}  Resources: {}\n",
        resp.generation,
        short_hash(&resp.model_hash),
        short_hash(&resp.registry_hash),
        short_hash(&resp.policy_hash),
        short_hash(&resp.schema_hash),
        resp.documents.len(),
        resp.registry.agents.len(),
        resp.registry.resources.len(),
    );
    if !resp.document_spans.is_empty() {
        out.push_str("Document spans:\n");
        for span in &resp.document_spans {
            if span.name.is_empty() || span.name == span.id {
                out.push_str(&format!(
                    "  - {}: lines {}-{}\n",
                    span.id, span.start_line, span.end_line
                ));
            } else {
                out.push_str(&format!(
                    "  - {} ({}): lines {}-{}\n",
                    span.id, span.name, span.start_line, span.end_line
                ));
            }
        }
    }
    out.push_str("---\n");
    out.push_str(&resp.assembled_source);
    if !resp.assembled_source.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

pub fn format_key_list(resp: &ListKeysResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!("Agent Keys ({}):\n", resp.keys.len());
    if resp.keys.is_empty() {
        out.push_str("  (none)\n");
        return Ok(out);
    }
    for k in &resp.keys {
        out.push_str(&format!(
            "  - {}  [{}]  agent={}  workspace={}  require_delegation={}",
            k.key_id, k.status, k.agent_id, k.workspace_id, k.require_delegation
        ));
        if !k.roles.is_empty() {
            out.push_str(&format!("  roles=[{}]", k.roles.join(",")));
        }
        if let Some(ref note) = k.note
            && !note.is_empty()
        {
            out.push_str(&format!("  — {note}"));
        }
        out.push('\n');
    }
    Ok(out)
}

pub fn format_key_create(resp: &CreateKeyResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = String::new();
    out.push_str(&format!("✓ Issued Agent Key '{}'\n", resp.key_id));
    out.push_str(&format!("  Agent Key:          {}\n", resp.key));
    out.push_str(&format!("  Agent ID:           {}\n", resp.agent_id));
    out.push_str(&format!("  Workspace:          {}\n", resp.workspace_id));
    if !resp.roles.is_empty() {
        out.push_str(&format!(
            "  Roles:              [{}]\n",
            resp.roles.join(", ")
        ));
    }
    out.push_str(&format!(
        "  Require delegation: {}\n",
        resp.require_delegation
    ));
    if let Some(exp) = resp.expires_at_ns {
        out.push_str(&format!("  Expires at (ns):    {exp}\n"));
    }
    if let Some(ref note) = resp.note {
        out.push_str(&format!("  Note:               {note}\n"));
    }
    Ok(out)
}

pub fn format_key_revoke(resp: &RevokeKeyResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    Ok(format!(
        "✓ Revoked Agent Key '{}' (revoked={})\n",
        resp.key_id, resp.revoked
    ))
}

pub fn format_delegate_issue(resp: &IssueDelegationResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = String::new();
    out.push_str("✓ Issued root Delegation Permit\n");
    out.push_str(&format!(
        "  Delegation Permit: {}\n",
        effective_delegation_permit(resp)
    ));
    out.push_str(&format!("  Task ID:           {}\n", resp.task_id));
    out.push_str(&format!("  Nonce:             {}\n", resp.nonce));
    out.push_str(&format!("  Expires at (ns):   {}\n", resp.expires_at_ns));
    Ok(out)
}

pub fn format_approval_issue(resp: &IssueApprovalResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = String::new();
    out.push_str("✓ Issued one-time Release Approval\n");
    out.push_str(&format!(
        "  Release Approval: {}\n",
        effective_approval(resp)
    ));
    out.push_str(&format!("  Nonce:            {}\n", resp.nonce));
    out.push_str(&format!("  Expires at (ns):  {}\n", resp.expires_at_ns));
    if let Some(ref action) = resp.action {
        out.push_str(&format!("  Action:           {action}\n"));
    }
    if let Some(ref ws) = resp.workspace_id {
        out.push_str(&format!("  Workspace:        {ws}\n"));
    }
    if let Some(ver) = resp.object_version {
        out.push_str(&format!("  Object version:   {ver}\n"));
    }
    Ok(out)
}

pub fn format_approval_redeem(res: &ApprovalRedeemResult, json: bool) -> Result<String> {
    if json {
        return format_json(res);
    }
    match res {
        ApprovalRedeemResult::Declassify(resp) => {
            let conf: Vec<&str> = resp.label.conf.iter().map(String::as_str).collect();
            let integ: Vec<&str> = resp.label.integ.iter().map(String::as_str).collect();
            let obj = if !resp.object_ref.is_empty() {
                &resp.object_ref
            } else {
                &resp.object_id
            };
            Ok(format!(
                "✓ Redeemed declassification for '{obj}' (version={}, conf=[{}], integ=[{}])\n",
                resp.version,
                conf.join(", "),
                integ.join(", ")
            ))
        }
        ApprovalRedeemResult::Endorse(resp) => {
            let conf: Vec<&str> = resp.label.conf.iter().map(String::as_str).collect();
            let integ: Vec<&str> = resp.label.integ.iter().map(String::as_str).collect();
            let obj = if !resp.object_ref.is_empty() {
                &resp.object_ref
            } else {
                &resp.object_id
            };
            Ok(format!(
                "✓ Redeemed endorsement for '{obj}' (version={}, conf=[{}], integ=[{}])\n",
                resp.version,
                conf.join(", "),
                integ.join(", ")
            ))
        }
    }
}

pub fn format_completions_list(resp: &CompletionsResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "File completions ({}, latest_id={}):\n",
        resp.completions.len(),
        resp.latest_completion_id
    );
    if resp.completions.is_empty() {
        out.push_str("  (none)\n");
        return Ok(out);
    }
    for rec in &resp.completions {
        out.push_str(&format!(
            "  - #{} [{}] ws={} agent={} path={} v={} sha={} conf=[{}] integ=[{}]",
            rec.completion_id,
            rec.review_status.as_str(),
            rec.workspace_id,
            rec.producer_id,
            rec.path,
            rec.object_version,
            short_hash(&rec.content_sha256),
            rec.effective_conf.join(","),
            rec.effective_integ.join(","),
        ));
        if let Some(ref reason) = rec.review_reason
            && !reason.is_empty()
        {
            out.push_str(&format!(" — {reason}"));
        }
        out.push('\n');
    }
    Ok(out)
}

pub fn format_completion_record(rec: &FileCompletionRecord, json: bool) -> Result<String> {
    if json {
        return format_json(rec);
    }
    let mut out = format!(
        "✓ Updated completion #{} -> {} (path={}, v={})\n",
        rec.completion_id,
        rec.review_status.as_str(),
        rec.path,
        rec.object_version
    );
    if let Some(ref reason) = rec.review_reason
        && !reason.is_empty()
    {
        out.push_str(&format!("  reason: {reason}\n"));
    }
    Ok(out)
}

pub fn format_operation_trace(resp: &OperationTraceResponse, json: bool) -> Result<String> {
    if json {
        return format_json(resp);
    }
    let mut out = format!(
        "Operation: {}  State: {}\n",
        resp.request_id,
        format_operation_lifecycle_state(resp.state)
    );
    if let Some(ref ws) = resp.workspace_id {
        out.push_str(&format!("  Workspace:  {ws}\n"));
    }
    if let Some(ref agent) = resp.agent_id {
        out.push_str(&format!("  Agent:      {agent}\n"));
    }
    if let Some(ref action) = resp.action {
        out.push_str(&format!("  Action:     {action}\n"));
    }
    if let Some(ref mh) = resp.model_hash
        && !mh.is_empty()
    {
        out.push_str(&format!("  Model hash: {}\n", short_hash(mh)));
    }
    out.push_str(&format!(
        "  Decision: {}  Events: {}  Completions: {}  Release audits: {}\n",
        if resp.decision.is_some() { "yes" } else { "no" },
        resp.events.len(),
        resp.completions.len(),
        resp.release_audits.len()
    ));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap};
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use tempfile::TempDir;

    use crate::state::GrimselState;

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        url: String,
        body: Option<Value>,
        bearer: Option<String>,
    }

    #[derive(Clone, Default)]
    struct MockGovernanceClient {
        routes: Arc<Mutex<HashMap<(String, String), HttpResponse>>>,
        calls: Arc<Mutex<Vec<RecordedRequest>>>,
    }

    impl MockGovernanceClient {
        fn on(&self, method: &str, url: &str, status: u16, body: Value) {
            self.routes.lock().unwrap().insert(
                (method.to_string(), url.to_string()),
                HttpResponse {
                    status,
                    body: body.to_string(),
                },
            );
        }

        fn on_raw(&self, method: &str, url: &str, status: u16, body: impl Into<String>) {
            self.routes.lock().unwrap().insert(
                (method.to_string(), url.to_string()),
                HttpResponse {
                    status,
                    body: body.into(),
                },
            );
        }

        fn calls(&self) -> Vec<RecordedRequest> {
            self.calls.lock().unwrap().clone()
        }

        fn respond(
            &self,
            method: &str,
            url: &str,
            body: Option<Value>,
            bearer: Option<&str>,
        ) -> Result<HttpResponse> {
            self.calls.lock().unwrap().push(RecordedRequest {
                method: method.to_string(),
                url: url.to_string(),
                body,
                bearer: bearer.map(ToString::to_string),
            });
            if let Some(resp) = self
                .routes
                .lock()
                .unwrap()
                .get(&(method.to_string(), url.to_string()))
                .cloned()
            {
                return Ok(resp);
            }
            Ok(HttpResponse {
                status: 404,
                body: json!({
                    "error": {
                        "code": "NOT_FOUND",
                        "message": format!("no route for {method} {url}")
                    }
                })
                .to_string(),
            })
        }
    }

    impl HttpClient for MockGovernanceClient {
        fn get(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse> {
            self.respond("GET", url, None, bearer)
        }

        fn post_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse> {
            self.respond("POST", url, Some(body.clone()), bearer)
        }

        fn put_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse> {
            self.respond("PUT", url, Some(body.clone()), bearer)
        }

        fn patch_json(
            &self,
            url: &str,
            body: &Value,
            bearer: Option<&str>,
        ) -> Result<HttpResponse> {
            self.respond("PATCH", url, Some(body.clone()), bearer)
        }

        fn delete(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse> {
            self.respond("DELETE", url, None, bearer)
        }

        fn download_bytes(&self, url: &str) -> Result<Vec<u8>> {
            Err(CliError::Http(format!("unexpected download: {url}")))
        }
    }

    fn test_target() -> GovernanceTarget {
        GovernanceTarget {
            base_url: "http://127.0.0.1:8080".to_string(),
            admin_token: Some("adm-secret".to_string()),
        }
    }

    fn sample_doc_detail_json(id: &str, enabled: bool) -> Value {
        json!({
            "id": id,
            "layer": "role",
            "description": "Coder role template",
            "enabled": enabled,
            "priority": 10,
            "rule_count": 2,
            "policy_hash": "abcdef0123456789abcdef0123456789",
            "version": 1,
            "updated_at_ns": 1700000000000000000i64,
            "author": "ops",
            "comment": "initial",
            "bindings": {
                "roles": ["coder"],
                "workspaces": [],
                "resource_tags": []
            },
            "source": "@id(\"coder_read\") permit (principal in Box::Role::\"coder\", action == Box::Action::\"fs:read\", resource);",
            "rules": [
                { "id": "coder_read", "revision": "r1" }
            ]
        })
    }

    #[test]
    fn url_resolution_follows_precedence_and_validates_scheme() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path());

        // Fallback when nothing configured
        let url = resolve_pdp_url_with_env(None, &layout, |_| None).unwrap();
        assert_eq!(url, "http://127.0.0.1:8080");

        // Local state.json takes precedence over default
        let state = OwnershipState {
            grimsel: Some(GrimselState {
                managed_by_stack: "grimsel".into(),
                compose_file: None,
                project_name: None,
                dbox_url: "http://127.0.0.1:18080/".into(),
                gateway_url: "http://127.0.0.1:18000".into(),
                analyzer_url: "http://127.0.0.1:18081".into(),
                grimsel_port: 18080,
                gateway_port: 18000,
                analyzer_port: 18081,
                local_images: false,
            }),
            ..OwnershipState::default()
        };
        state.save(&layout).unwrap();
        let url = resolve_pdp_url_with_env(None, &layout, |_| None).unwrap();
        assert_eq!(url, "http://127.0.0.1:18080");

        // DBOX_PDP_URL beats state.json
        let url = resolve_pdp_url_with_env(None, &layout, |k| {
            (k == ENV_DBOX_PDP_URL).then(|| "http://127.0.0.1:9090/".into())
        })
        .unwrap();
        assert_eq!(url, "http://127.0.0.1:9090");

        // GRIMSEL_PDP_URL beats DBOX_PDP_URL
        let url = resolve_pdp_url_with_env(None, &layout, |k| match k {
            ENV_GRIMSEL_PDP_URL => Some("https://pdp.internal/api/dbox/".into()),
            ENV_DBOX_PDP_URL => Some("http://127.0.0.1:9090".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(url, "https://pdp.internal/api/dbox");

        // GRIMSEL_SERVER_URL beats GRIMSEL_PDP_URL and DBOX_PDP_URL when both are set
        let url = resolve_pdp_url_with_env(None, &layout, |k| match k {
            ENV_GRIMSEL_SERVER_URL => Some("https://server.primary/api/dbox/".into()),
            ENV_GRIMSEL_PDP_URL => Some("https://pdp.internal/api/dbox/".into()),
            ENV_DBOX_PDP_URL => Some("http://127.0.0.1:9090".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(url, "https://server.primary/api/dbox");

        // Blank GRIMSEL_SERVER_URL falls back cleanly to GRIMSEL_PDP_URL
        let url = resolve_pdp_url_with_env(None, &layout, |k| match k {
            ENV_GRIMSEL_SERVER_URL => Some("   ".into()),
            ENV_GRIMSEL_PDP_URL => Some("https://pdp.internal/api/dbox/".into()),
            ENV_DBOX_PDP_URL => Some("http://127.0.0.1:9090".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(url, "https://pdp.internal/api/dbox");

        // CLI flag beats everything
        let url = resolve_pdp_url_with_env(Some("http://localhost:7070/"), &layout, |_| {
            Some("https://pdp.internal".into())
        })
        .unwrap();
        assert_eq!(url, "http://localhost:7070");

        // Invalid scheme is rejected
        let err =
            resolve_pdp_url_with_env(Some("ftp://example.com"), &layout, |_| None).unwrap_err();
        assert!(matches!(err, CliError::Validation(_)));
    }

    #[test]
    fn token_resolution_follows_precedence_with_env_and_local_credentials() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path());

        assert_eq!(resolve_admin_token_with_env(None, &layout, |_| None), None);

        // credentials.json fallback works
        fs::write(
            layout.root().join("credentials.json"),
            r#"{"admin_token": "tok-from-json"}"#,
        )
        .unwrap();
        assert_eq!(
            resolve_admin_token_with_env(None, &layout, |_| None).as_deref(),
            Some("tok-from-json")
        );

        // credentials.env takes precedence over credentials.json
        fs::write(
            layout.credentials_path(),
            "DBOX_ADMIN_TOKEN=tok-from-env-file\nDBOX_DELEGATION_KEY=k1=abc\n",
        )
        .unwrap();
        assert_eq!(
            resolve_admin_token_with_env(None, &layout, |_| None).as_deref(),
            Some("tok-from-env-file")
        );

        // DBOX_ADMIN_TOKEN env beats local credentials
        assert_eq!(
            resolve_admin_token_with_env(None, &layout, |k| {
                (k == ENV_DBOX_ADMIN_TOKEN).then(|| "tok-dbox-env".into())
            })
            .as_deref(),
            Some("tok-dbox-env")
        );

        // GRIMSEL_ADMIN_TOKEN env beats DBOX_ADMIN_TOKEN
        assert_eq!(
            resolve_admin_token_with_env(None, &layout, |k| match k {
                ENV_GRIMSEL_ADMIN_TOKEN => Some("tok-grimsel-env".into()),
                ENV_DBOX_ADMIN_TOKEN => Some("tok-dbox-env".into()),
                _ => None,
            })
            .as_deref(),
            Some("tok-grimsel-env")
        );

        // GRIMSEL_ADMIN_KEY env beats GRIMSEL_ADMIN_TOKEN and DBOX_ADMIN_TOKEN
        let dummy_admin_key = concat!("grk_", "adm_", "primary");
        assert_eq!(
            resolve_admin_token_with_env(None, &layout, |k| match k {
                ENV_GRIMSEL_ADMIN_KEY => Some(dummy_admin_key.into()),
                ENV_GRIMSEL_ADMIN_TOKEN => Some("tok-grimsel-env".into()),
                ENV_DBOX_ADMIN_TOKEN => Some("tok-dbox-env".into()),
                _ => None,
            })
            .as_deref(),
            Some(dummy_admin_key)
        );

        // CLI flag beats all
        assert_eq!(
            resolve_admin_token_with_env(Some("tok-cli"), &layout, |_| {
                Some(dummy_admin_key.into())
            })
            .as_deref(),
            Some("tok-cli")
        );
    }

    #[test]
    fn endpoint_url_preserves_gateway_prefix_and_encodes_segments() {
        let url = build_endpoint_url(
            "http://127.0.0.1:8000/api/dbox",
            &["v1", "policies", "documents", "10-role-coder"],
            &[("expected_generation", "5"), ("comment", "drop old rule")],
        )
        .unwrap();
        assert_eq!(
            url,
            "http://127.0.0.1:8000/api/dbox/v1/policies/documents/10-role-coder?expected_generation=5&comment=drop+old+rule"
        );
    }

    #[test]
    fn policy_crud_toggle_validate_and_bundle_requests_and_formatting() {
        let client = MockGovernanceClient::default();
        let target = test_target();
        let dir = TempDir::new().unwrap();
        let policy_file = dir.path().join("coder.dw");
        fs::write(
            &policy_file,
            "@id(\"coder_read\") permit (principal in Box::Role::\"coder\", action == Box::Action::\"fs:read\", resource);\n",
        )
        .unwrap();

        // list
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/policies/documents",
            200,
            json!({
                "generation": 4,
                "policy_hash": "1234567890abcdef1234567890abcdef",
                "documents": [{
                    "id": "10-role-coder",
                    "layer": "role",
                    "description": "Coder template",
                    "enabled": true,
                    "priority": 10,
                    "rule_count": 2,
                    "policy_hash": "abcdef0123456789",
                    "version": 1,
                    "updated_at_ns": 1700000000000000000i64,
                    "bindings": { "roles": ["coder"], "workspaces": [], "resource_tags": [] }
                }]
            }),
        );
        let listed = policy_list(&client, &target).unwrap();
        assert_eq!(listed.generation, 4);
        assert_eq!(listed.documents.len(), 1);
        let text = format_policy_list(&listed, false).unwrap();
        assert!(text.contains("10-role-coder"));
        assert!(text.contains("[role]"));
        assert!(text.contains("roles=[coder]"));
        let json_out = format_policy_list(&listed, true).unwrap();
        assert!(json_out.contains("\"generation\": 4"));

        // get
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/policies/documents/10-role-coder",
            200,
            sample_doc_detail_json("10-role-coder", true),
        );
        let detail = policy_get(&client, &target, "10-role-coder").unwrap();
        assert_eq!(detail.id, "10-role-coder");
        let detail_text = format_policy_detail(&detail, false).unwrap();
        assert!(detail_text.contains("Layer:       role"));
        assert!(detail_text.contains("coder_read"));

        // put
        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/policies/documents/10-role-coder",
            200,
            json!({
                "document": sample_doc_detail_json("10-role-coder", false),
                "generation": 5,
                "policy_hash": "fedcba9876543210",
                "total_rule_count": 8,
                "stable_ids": true,
                "replayed_events": 12,
                "warnings": ["shadow warning"]
            }),
        );
        let put_resp = policy_put(
            &client,
            &target,
            &PolicyPutOptions {
                doc_id: "10-role-coder".into(),
                file: policy_file.clone(),
                layer: PolicyLayer::Role,
                priority: 10,
                description: Some("Coder role template".into()),
                disabled: true,
                roles: vec!["coder".into()],
                workspaces: vec!["pay-service".into()],
                resource_tags: vec!["res:migrations".into()],
                expected_generation: Some(4),
                author: Some("ops".into()),
                comment: Some("add coder policy".into()),
            },
        )
        .unwrap();
        assert_eq!(put_resp.generation, 5);
        assert!(!put_resp.document.enabled);
        let put_text = format_policy_put(&put_resp, "Updated", false).unwrap();
        assert!(put_text.contains("Updated policy document '10-role-coder'"));
        assert!(put_text.contains("warning: shadow warning"));

        // enable (PATCH)
        client.on(
            "PATCH",
            "http://127.0.0.1:8080/v1/policies/documents/10-role-coder/enabled",
            200,
            json!({
                "document": sample_doc_detail_json("10-role-coder", true),
                "generation": 6,
                "policy_hash": "aaaabbbbccccdddd",
                "total_rule_count": 10,
                "stable_ids": true,
                "replayed_events": 12,
                "warnings": []
            }),
        );
        let enabled_resp = policy_toggle(
            &client,
            &target,
            &PolicyToggleOptions {
                doc_id: "10-role-coder".into(),
                enabled: true,
                expected_generation: Some(5),
                author: None,
                comment: Some("re-enable".into()),
            },
        )
        .unwrap();
        assert_eq!(enabled_resp.generation, 6);
        assert!(enabled_resp.document.enabled);

        // disable (PATCH)
        let _ = policy_toggle(
            &client,
            &target,
            &PolicyToggleOptions {
                doc_id: "10-role-coder".into(),
                enabled: false,
                expected_generation: Some(6),
                author: None,
                comment: Some("pause".into()),
            },
        )
        .unwrap();

        // delete (DELETE with query params)
        client.on(
            "DELETE",
            "http://127.0.0.1:8080/v1/policies/documents/10-role-coder?expected_generation=6&comment=cleanup",
            200,
            json!({
                "deleted_id": "10-role-coder",
                "generation": 7,
                "policy_hash": "9999888877776666",
                "total_rule_count": 8,
                "stable_ids": true,
                "replayed_events": 12,
                "warnings": []
            }),
        );
        let del_resp = policy_delete(
            &client,
            &target,
            &PolicyDeleteOptions {
                doc_id: "10-role-coder".into(),
                expected_generation: Some(6),
                author: None,
                comment: Some("cleanup".into()),
            },
        )
        .unwrap();
        assert_eq!(del_resp.deleted_id, "10-role-coder");
        assert!(
            format_policy_delete(&del_resp, false)
                .unwrap()
                .contains("Deleted policy document")
        );

        // validate (POST) with replay diff
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/policies/documents/validate",
            200,
            json!({
                "valid": true,
                "errors": [],
                "warnings": [],
                "rule_count": 10,
                "stable_ids": true,
                "rules": [{ "id": "coder_read", "revision": "1" }],
                "replay_diff": {
                    "evaluated_requests": 20,
                    "newly_denied": 1,
                    "newly_allowed": 0,
                    "samples": [{
                        "offset": 42,
                        "ts_ns": 1700000000000000000i64,
                        "group_id": "prod-service",
                        "agent_id": "agent-1",
                        "action": "fs:write",
                        "request_id": "req-1",
                        "input": { "path": "/workspace/migrations/001.sql" },
                        "old_decision": "allow",
                        "new_decision": "deny",
                        "old_policies": ["fs_write"],
                        "new_policies": ["resource_protected_migrations_forbid_mutations"]
                    }]
                }
            }),
        );
        let val_resp = policy_validate(
            &client,
            &target,
            &PolicyValidateOptions {
                doc_id: "10-role-coder".into(),
                file: Some(policy_file),
                layer: PolicyLayer::Role,
                priority: 10,
                disabled: false,
                roles: vec!["coder".into()],
                workspaces: vec!["prod-service".into()],
                resource_tags: vec!["res:migrations".into()],
                delete: false,
                replay_diff: true,
                group: Some("prod-service".into()),
                max_samples: Some(25),
            },
        )
        .unwrap();
        assert!(val_resp.valid);
        let val_text = format_policy_validate(&val_resp, false).unwrap();
        assert!(val_text.contains("Policy validation passed"));
        assert!(val_text.contains("newly_denied=1"));

        // bundle (GET /v1/policies)
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/policies",
            200,
            json!({
                "source": "// compiled bundle\n@id(\"global_ok\") permit (principal, action, resource);\n",
                "generation": 7,
                "policy_hash": "1111222233334444",
                "rule_count": 1,
                "stable_ids": true,
                "rules": [{ "id": "global_ok", "revision": "1" }],
                "documents": []
            }),
        );
        let bundle = policy_bundle(&client, &target).unwrap();
        assert_eq!(bundle.generation, 7);
        assert!(
            format_policy_bundle(&bundle, false)
                .unwrap()
                .contains("compiled bundle")
        );

        // Inspect recorded HTTP calls, URLs, methods, and request bodies
        let calls = client.calls();
        assert_eq!(calls.len(), 8);
        assert!(
            calls
                .iter()
                .all(|c| c.bearer.as_deref() == Some("adm-secret"))
        );
        assert_eq!(calls[0].url, "http://127.0.0.1:8080/v1/policies/documents");
        assert_eq!(
            calls[1].url,
            "http://127.0.0.1:8080/v1/policies/documents/10-role-coder"
        );

        let put_call = &calls[2];
        assert_eq!(put_call.method, "PUT");
        assert_eq!(
            put_call.url,
            "http://127.0.0.1:8080/v1/policies/documents/10-role-coder"
        );
        let put_body = put_call.body.as_ref().unwrap();
        assert_eq!(put_body["layer"], "role");
        assert_eq!(put_body["enabled"], false);
        assert_eq!(put_body["priority"], 10);
        assert_eq!(put_body["expected_generation"], 4);
        assert_eq!(put_body["bindings"]["roles"], json!(["coder"]));
        assert_eq!(put_body["bindings"]["workspaces"], json!(["pay-service"]));
        assert_eq!(
            put_body["bindings"]["resource_tags"],
            json!(["res:migrations"])
        );

        let enable_call = &calls[3];
        assert_eq!(enable_call.method, "PATCH");
        assert_eq!(
            enable_call.url,
            "http://127.0.0.1:8080/v1/policies/documents/10-role-coder/enabled"
        );
        assert_eq!(enable_call.body.as_ref().unwrap()["enabled"], true);

        let disable_call = &calls[4];
        assert_eq!(disable_call.method, "PATCH");
        assert_eq!(
            disable_call.url,
            "http://127.0.0.1:8080/v1/policies/documents/10-role-coder/enabled"
        );
        assert_eq!(disable_call.body.as_ref().unwrap()["enabled"], false);

        assert_eq!(
            calls[5].url,
            "http://127.0.0.1:8080/v1/policies/documents/10-role-coder?expected_generation=6&comment=cleanup"
        );

        let validate_call = &calls[6];
        assert_eq!(validate_call.method, "POST");
        assert_eq!(
            validate_call.url,
            "http://127.0.0.1:8080/v1/policies/documents/validate"
        );
        let val_body = validate_call.body.as_ref().unwrap();
        assert_eq!(val_body["document_id"], "10-role-coder");
        assert_eq!(val_body["replay_diff"], true);
        assert_eq!(val_body["group_id"], "prod-service");
        assert_eq!(val_body["max_samples"], 25);
        assert_eq!(val_body["delete"], false);
        assert_eq!(calls[7].url, "http://127.0.0.1:8080/v1/policies");

        // Failed validation formatting displays errors and warnings clearly
        let failed_val = ValidatePolicyResponse {
            valid: false,
            errors: vec!["duplicate @id(\"coder_read\")".into()],
            warnings: vec!["unused binding".into()],
            rule_count: 0,
            stable_ids: false,
            rules: Vec::new(),
            assembled_source: String::new(),
            document_spans: Vec::new(),
            model_hash: String::new(),
            replay_diff: None,
        };
        let failed_text = format_policy_validate(&failed_val, false).unwrap();
        assert!(failed_text.contains("Policy validation failed"));
        assert!(failed_text.contains("duplicate @id(\"coder_read\")"));
        assert!(failed_text.contains("warning: unused binding"));
    }

    #[test]
    fn role_crud_assign_clear_and_inspect() {
        let client = MockGovernanceClient::default();
        let target = test_target();

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/roles",
            200,
            json!({
                "roles": [{
                    "role_id": "coder",
                    "description": "Code editing role",
                    "parent_roles": ["reviewer"],
                    "assigned_agents": ["agent-1"],
                    "created_at_ns": 1,
                    "updated_at_ns": 2
                }],
                "bindings": [{
                    "agent_id": "agent-1",
                    "group_id": null,
                    "roles": ["coder"],
                    "updated_at_ns": 2
                }]
            }),
        );
        let listed = role_list(&client, &target).unwrap();
        let list_text = format_role_list(&listed, false).unwrap();
        assert!(list_text.contains("coder"));
        assert!(list_text.contains("parents=[reviewer]"));
        assert!(list_text.contains("[global]"));

        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/roles/coder",
            200,
            json!({
                "role_id": "coder",
                "description": "Code editing role",
                "parent_roles": ["reviewer"],
                "assigned_agents": [],
                "created_at_ns": 1,
                "updated_at_ns": 2
            }),
        );
        let saved = role_put(
            &client,
            &target,
            &RolePutOptions {
                role_id: "coder".into(),
                description: Some("Code editing role".into()),
                parents: vec!["reviewer".into()],
            },
        )
        .unwrap();
        assert_eq!(saved.role_id, "coder");
        assert!(
            format_role_summary(&saved, false)
                .unwrap()
                .contains("parents: reviewer")
        );

        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/agents/agent-1/roles",
            200,
            json!({
                "agent_id": "agent-1",
                "global_roles": ["coder"],
                "workspace_roles": { "prod-service": ["reviewer"] }
            }),
        );
        let assigned = role_assign(
            &client,
            &target,
            &RoleAssignOptions {
                agent_id: "agent-1".into(),
                roles: vec!["reviewer".into()],
                group: Some("prod-service".into()),
                clear: false,
            },
        )
        .unwrap();
        assert_eq!(assigned.global_roles, vec!["coder"]);

        // --clear sends empty roles list
        let _ = role_assign(
            &client,
            &target,
            &RoleAssignOptions {
                agent_id: "agent-1".into(),
                roles: vec![],
                group: Some("prod-service".into()),
                clear: true,
            },
        )
        .unwrap();

        // Invalid assign flag combinations fail locally before HTTP
        assert!(
            role_assign(
                &client,
                &target,
                &RoleAssignOptions {
                    agent_id: "agent-1".into(),
                    roles: vec![],
                    group: None,
                    clear: false,
                },
            )
            .is_err()
        );
        assert!(
            role_assign(
                &client,
                &target,
                &RoleAssignOptions {
                    agent_id: "agent-1".into(),
                    roles: vec!["coder".into()],
                    group: None,
                    clear: true,
                },
            )
            .is_err()
        );

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/agents/agent-1/roles",
            200,
            json!({
                "agent_id": "agent-1",
                "global_roles": ["coder"],
                "workspace_roles": { "prod-service": ["reviewer"] }
            }),
        );
        let inspected = role_inspect(&client, &target, "agent-1").unwrap();
        let inspect_text = format_agent_roles(&inspected, false).unwrap();
        assert!(inspect_text.contains("Global roles: coder"));
        assert!(inspect_text.contains("prod-service: [reviewer]"));

        client.on(
            "DELETE",
            "http://127.0.0.1:8080/v1/roles/coder",
            200,
            json!({
                "role_id": "coder",
                "deleted": true,
                "detached_bindings": 1
            }),
        );
        let deleted = role_delete(&client, &target, "coder").unwrap();
        assert!(deleted.deleted);
        assert_eq!(deleted.detached_bindings, 1);

        let calls = client.calls();
        assert_eq!(
            calls[1].body.as_ref().unwrap()["parent_roles"],
            json!(["reviewer"])
        );
        assert_eq!(calls[2].body.as_ref().unwrap()["group_id"], "prod-service");
        assert_eq!(
            calls[2].body.as_ref().unwrap()["roles"],
            json!(["reviewer"])
        );
        assert_eq!(calls[3].body.as_ref().unwrap()["roles"], json!([]));
    }

    #[test]
    fn resource_crud_supports_json_and_toml_input_files() {
        let client = MockGovernanceClient::default();
        let target = test_target();
        let dir = TempDir::new().unwrap();

        let json_file = dir.path().join("migrations.json");
        fs::write(
            &json_file,
            r#"{
              "description": "Database migration scripts",
              "enabled": true,
              "tags": ["res:migrations"],
              "conf_tags": [],
              "integ_tags": [],
              "matchers": [
                { "kind": "fs_path", "pattern": "/workspace/migrations/*" }
              ]
            }"#,
        )
        .unwrap();

        let toml_file = dir.path().join("restricted-mcp.toml");
        fs::write(
            &toml_file,
            r#"
description = "Restricted MCP servers"
enabled = true
tags = ["res:restricted-mcp"]
integ_tags = ["untrusted:mcp"]

[[matchers]]
kind = "mcp_server"
pattern = "prod-*"
tool_pattern = "delete_*"
"#,
        )
        .unwrap();

        let bad_file = dir.path().join("broken.toml");
        fs::write(&bad_file, "matchers = 'not-a-list'").unwrap();
        assert!(resource_put(&client, &target, "broken", &bad_file).is_err());

        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/resources/groups/prod-migrations",
            200,
            json!({
                "id": "prod-migrations",
                "description": "Database migration scripts",
                "enabled": true,
                "tags": ["res:migrations"],
                "conf_tags": [],
                "integ_tags": [],
                "matchers": [{ "kind": "fs_path", "pattern": "/workspace/migrations/*" }],
                "updated_at_ns": 100
            }),
        );
        let g1 = resource_put(&client, &target, "prod-migrations", &json_file).unwrap();
        assert_eq!(g1.id, "prod-migrations");
        assert!(
            format_resource_group(&g1, false)
                .unwrap()
                .contains("fs_path pattern=/workspace/migrations/*")
        );

        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/resources/groups/restricted-mcp",
            200,
            json!({
                "id": "restricted-mcp",
                "description": "Restricted MCP servers",
                "enabled": true,
                "tags": ["res:restricted-mcp"],
                "conf_tags": [],
                "integ_tags": ["untrusted:mcp"],
                "matchers": [{ "kind": "mcp_server", "pattern": "prod-*", "tool_pattern": "delete_*" }],
                "updated_at_ns": 101
            }),
        );
        let g2 = resource_put(&client, &target, "restricted-mcp", &toml_file).unwrap();
        assert_eq!(g2.id, "restricted-mcp");
        assert!(
            format_resource_group(&g2, false)
                .unwrap()
                .contains("tool=delete_*")
        );

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/resources/groups",
            200,
            json!({ "groups": [g1, g2] }),
        );
        let listed = resource_list(&client, &target).unwrap();
        assert_eq!(listed.groups.len(), 2);
        assert!(
            format_resource_list(&listed, false)
                .unwrap()
                .contains("prod-migrations")
        );

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/resources/groups/prod-migrations",
            200,
            json!({
                "id": "prod-migrations",
                "description": "Database migration scripts",
                "enabled": true,
                "tags": ["res:migrations"],
                "matchers": [{ "kind": "fs_path", "pattern": "/workspace/migrations/*" }],
                "updated_at_ns": 100
            }),
        );
        let fetched = resource_get(&client, &target, "prod-migrations").unwrap();
        assert_eq!(fetched.tags, vec!["res:migrations"]);

        client.on(
            "DELETE",
            "http://127.0.0.1:8080/v1/resources/groups/prod-migrations",
            200,
            json!({ "group_id": "prod-migrations", "deleted": true }),
        );
        let deleted = resource_delete(&client, &target, "prod-migrations").unwrap();
        assert!(deleted.deleted);
        assert!(
            format_resource_delete(&deleted, false)
                .unwrap()
                .contains("prod-migrations")
        );

        let calls = client.calls();
        assert_eq!(
            calls[1].body.as_ref().unwrap()["matchers"][0]["kind"],
            "mcp_server"
        );
        assert_eq!(
            calls[1].body.as_ref().unwrap()["matchers"][0]["tool_pattern"],
            "delete_*"
        );
    }

    #[test]
    fn http_error_mapping_handles_api_errors_auth_hints_and_not_found() {
        let client = MockGovernanceClient::default();

        // 404 maps to CliError::NotFound
        let err = policy_get(&client, &test_target(), "missing").unwrap_err();
        assert!(matches!(err, CliError::NotFound(_)));
        assert!(err.to_string().contains("NOT_FOUND"));

        // 401 without token adds token hint
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/roles",
            401,
            json!({
                "error": {
                    "code": "UNAUTHORIZED",
                    "message": "missing bearer token",
                    "details": []
                }
            }),
        );
        let no_tok_target = GovernanceTarget {
            base_url: "http://127.0.0.1:8080".into(),
            admin_token: None,
        };
        let err = role_list(&client, &no_tok_target).unwrap_err();
        assert!(err.to_string().contains("GRIMSEL_ADMIN_TOKEN"));

        // 400 with details includes diagnostic details
        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/roles/bad",
            400,
            json!({
                "error": {
                    "code": "INVALID_EVENT_PAYLOAD",
                    "message": "cycle detected",
                    "details": ["bad -> coder -> bad"]
                }
            }),
        );
        let err = role_put(
            &client,
            &test_target(),
            &RolePutOptions {
                role_id: "bad".into(),
                description: None,
                parents: vec!["coder".into()],
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("cycle detected"));
        assert!(err.to_string().contains("bad -> coder -> bad"));

        // Non-JSON 500 error still surfaces status + body snippet
        client.on_raw(
            "GET",
            "http://127.0.0.1:8080/v1/policies",
            500,
            "internal panic",
        );
        let err = policy_bundle(&client, &test_target()).unwrap_err();
        assert!(err.to_string().contains("HTTP 500: internal panic"));
    }

    #[test]
    fn bundled_layered_policy_pack_has_unique_ids_and_valid_roles_toml() {
        let policies_dir =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/dbox-server/policies");
        let expected_dw_files = [
            "00-global-guardrails.dw",
            "10-role-coder.dw",
            "11-role-reviewer.dw",
            "12-role-redactor.dw",
            "13-role-deliverer.dw",
            "20-workspace-restricted.dw",
            "30-resource-protected.dw",
        ];

        let mut seen_ids = BTreeSet::new();
        for name in expected_dw_files {
            let path = policies_dir.join(name);
            let content = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            assert!(!content.trim().is_empty(), "{name} must not be empty");
            assert!(
                !content.contains("flow_ok"),
                "{name} must not depend on removed flow_ok attribute"
            );
            let mut file_ids = 0usize;
            for line in content.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("@id(\"")
                    && let Some(end) = rest.find("\")")
                {
                    let id = &rest[..end];
                    assert!(!id.is_empty(), "empty @id in {name}");
                    assert!(
                        seen_ids.insert(id.to_string()),
                        "duplicate @id(\"{id}\") across layered policy pack"
                    );
                    file_ids += 1;
                }
            }
            assert!(file_ids > 0, "{name} must define at least one @id rule");
        }

        // Validate bundled unified two-block registry.toml
        let registry_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/dbox-server/registry.toml");
        let registry_raw = fs::read_to_string(&registry_path).unwrap();
        let registry_cfg: RegistryConfig = toml::from_str(&registry_raw)
            .expect("deploy/dbox-server/registry.toml must deserialize cleanly");
        assert!(registry_cfg.roles.contains_key("coder"));
        assert!(
            registry_cfg
                .agents
                .iter()
                .any(|a| a.roles.iter().any(|r| r == "env-redactor"))
        );
        assert!(
            registry_cfg
                .agents
                .iter()
                .any(|a| a.id == "agent-deliverer-1")
        );
        assert!(registry_cfg.resources.iter().any(|r| r.id == "outbox"));
        assert!(registry_cfg.resources.iter().any(|r| r.id == "vault"));

        // Validate legacy --roles-config bootstrap TOML fixture parses cleanly
        #[derive(Deserialize)]
        struct RolesBootstrapRole {
            role_id: String,
            #[serde(default)]
            description: String,
            #[serde(default)]
            parent_roles: Vec<String>,
        }
        #[derive(Deserialize)]
        struct RolesBootstrapBinding {
            agent_id: String,
            #[serde(default)]
            group_id: Option<String>,
            roles: Vec<String>,
        }
        #[derive(Deserialize)]
        struct RolesBootstrapResourceGroup {
            id: String,
            #[serde(flatten)]
            spec: UpsertResourceGroupRequest,
        }
        #[derive(Deserialize)]
        struct RolesBootstrapConfig {
            roles: Vec<RolesBootstrapRole>,
            agent_roles: Vec<RolesBootstrapBinding>,
            resource_groups: Vec<RolesBootstrapResourceGroup>,
        }

        const LEGACY_ROLES_BOOTSTRAP_FIXTURE: &str = r#"
[[roles]]
role_id = "reviewer"
description = "Read-only code review role"
parent_roles = []

[[roles]]
role_id = "coder"
description = "Code editing, build, and test execution role inheriting reviewer read access"
parent_roles = ["reviewer"]

[[roles]]
role_id = "mcp-admin"
description = "Privileged MCP administration role"
parent_roles = []

[[agent_roles]]
agent_id = "agent-coder-1"
roles = ["coder"]

[[agent_roles]]
agent_id = "agent-reviewer-1"
roles = ["reviewer"]

[[agent_roles]]
agent_id = "agent-prod-auditor"
group_id = "prod-service"
roles = ["reviewer"]

[[resource_groups]]
id = "prod-migrations"
description = "Database migration scripts protected from direct agent edits"
enabled = true
tags = ["res:migrations", "res:db-schema"]
conf_tags = []
integ_tags = []

[[resource_groups.matchers]]
kind = "fs_path"
pattern = "/workspace/migrations/**"

[[resource_groups]]
id = "restricted-mcp"
description = "Production MCP servers and privileged tool invocations"
enabled = true
tags = ["res:restricted-mcp"]
conf_tags = []
integ_tags = ["untrusted:mcp"]

[[resource_groups.matchers]]
kind = "mcp_server"
pattern = "prod-*"
tool_pattern = "*"

[[resource_groups]]
id = "internal-net"
description = "Internal corporate hosts and service APIs"
enabled = true
tags = ["res:internal-net"]
conf_tags = []
integ_tags = []

[[resource_groups.matchers]]
kind = "http_host"
pattern = "*.internal"

[[resource_groups.matchers]]
kind = "http_url"
pattern = "api.internal"
method = "POST"
url_path_pattern = "/v1/**"
"#;
        let parsed: RolesBootstrapConfig = toml::from_str(LEGACY_ROLES_BOOTSTRAP_FIXTURE)
            .expect("legacy roles bootstrap fixture must deserialize cleanly");

        let role_ids: BTreeSet<&str> = parsed.roles.iter().map(|r| r.role_id.as_str()).collect();
        assert!(role_ids.contains("reviewer"));
        assert!(role_ids.contains("coder"));
        assert!(role_ids.contains("mcp-admin"));
        let coder = parsed.roles.iter().find(|r| r.role_id == "coder").unwrap();
        assert_eq!(coder.parent_roles, vec!["reviewer"]);
        assert!(!coder.description.is_empty());

        assert!(!parsed.agent_roles.is_empty());
        for binding in &parsed.agent_roles {
            assert!(!binding.agent_id.is_empty());
            assert!(!binding.roles.is_empty());
            for r in &binding.roles {
                assert!(role_ids.contains(r.as_str()), "unknown bound role {r}");
            }
            let _ = &binding.group_id;
        }

        let group_ids: BTreeSet<&str> = parsed
            .resource_groups
            .iter()
            .map(|g| g.id.as_str())
            .collect();
        assert!(group_ids.contains("prod-migrations"));
        assert!(group_ids.contains("restricted-mcp"));
        assert!(group_ids.contains("internal-net"));
        let migrations = parsed
            .resource_groups
            .iter()
            .find(|g| g.id == "prod-migrations")
            .unwrap();
        assert_eq!(
            migrations.spec.matchers[0].pattern,
            "/workspace/migrations/**"
        );
        let internal_net = parsed
            .resource_groups
            .iter()
            .find(|g| g.id == "internal-net")
            .unwrap();
        assert_eq!(
            internal_net.spec.matchers[1].url_path_pattern.as_deref(),
            Some("/v1/**")
        );
        for group in &parsed.resource_groups {
            assert!(!group.spec.matchers.is_empty());
            assert!(
                !group.spec.tags.is_empty()
                    || !group.spec.conf_tags.is_empty()
                    || !group.spec.integ_tags.is_empty()
            );
        }
    }

    #[test]
    fn policy_validate_delete_flag_and_utf8_safe_short_hash() {
        let client = MockGovernanceClient::default();
        let target = test_target();

        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/policies/documents/validate",
            200,
            json!({
                "valid": true,
                "errors": [],
                "warnings": [],
                "rule_count": 4,
                "stable_ids": true,
                "rules": []
            }),
        );

        let resp = policy_validate(
            &client,
            &target,
            &PolicyValidateOptions {
                doc_id: "10-role-coder".into(),
                file: None,
                layer: PolicyLayer::Role,
                priority: 10,
                disabled: false,
                roles: vec!["coder".into()],
                workspaces: vec!["prod-service".into()],
                resource_tags: vec!["res:outbox".into()],
                delete: true,
                replay_diff: true,
                group: None,
                max_samples: None,
            },
        )
        .unwrap();
        assert!(resp.valid);

        let calls = client.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].method, "POST");
        assert_eq!(
            calls[0].url,
            "http://127.0.0.1:8080/v1/policies/documents/validate"
        );
        let body = calls[0].body.as_ref().unwrap();
        assert_eq!(body["document_id"], "10-role-coder");
        assert_eq!(body["delete"], true);
        assert_eq!(body["source"], "");
        assert_eq!(body["replay_diff"], true);
        assert_eq!(body["bindings"]["roles"], json!(["coder"]));
        assert_eq!(body["bindings"]["workspaces"], json!(["prod-service"]));
        assert_eq!(body["bindings"]["resource_tags"], json!(["res:outbox"]));

        // Combining --delete with --file is rejected
        let err = policy_validate(
            &client,
            &target,
            &PolicyValidateOptions {
                doc_id: "10-role-coder".into(),
                file: Some(PathBuf::from("unused.dw")),
                layer: PolicyLayer::Role,
                priority: 10,
                disabled: false,
                roles: Vec::new(),
                workspaces: Vec::new(),
                resource_tags: Vec::new(),
                delete: true,
                replay_diff: false,
                group: None,
                max_samples: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Validation(_)));

        // Omitting both --delete and --file is rejected
        let err = policy_validate(
            &client,
            &target,
            &PolicyValidateOptions {
                doc_id: "10-role-coder".into(),
                file: None,
                layer: PolicyLayer::Role,
                priority: 10,
                disabled: false,
                roles: Vec::new(),
                workspaces: Vec::new(),
                resource_tags: Vec::new(),
                delete: false,
                replay_diff: false,
                group: None,
                max_samples: None,
            },
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Validation(_)));

        // short_hash handles multibyte UTF-8 characters safely without panicking
        let utf8_hash = "策略哈希摘要值测试长度超过十二个字符";
        assert_eq!(short_hash(utf8_hash).chars().count(), 12);
        assert_eq!(short_hash("abc"), "abc");
    }

    #[test]
    fn registry_key_approval_bundle_and_operations_api_roundtrip() {
        let client = MockGovernanceClient::default();
        let target = test_target();

        // 1. GET /v1/registry & PUT /v1/registry
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/registry",
            200,
            json!({
                "generation": 4,
                "model_hash": "1111222233334444",
                "registry_hash": "aaaabbbbccccdddd",
                "registry": {
                    "roles": { "coder": ["reviewer"] },
                    "agents": [{ "id": "agent-a", "roles": ["coder"], "workspace": "prod-service" }],
                    "resources": [{ "id": "vault", "enabled": true, "match": ["net:vault.internal"], "tags": ["res:vault"] }]
                },
                "toml": "[roles]\ncoder = [\"reviewer\"]\n",
                "effective_roles": { "coder": ["coder", "reviewer"] },
                "effective_resources": []
            }),
        );
        let reg = registry_get(&client, &target).unwrap();
        assert_eq!(reg.generation, 4);
        assert_eq!(reg.registry.agents[0].id, "agent-a");
        assert!(
            format_registry_get(&reg, true, false)
                .unwrap()
                .contains("[roles]")
        );
        assert!(
            format_registry_get(&reg, false, false)
                .unwrap()
                .contains("Model: 111122223333")
        );

        let tmp = TempDir::new().unwrap();
        let reg_file = tmp.path().join("registry.toml");
        fs::write(&reg_file, "[roles]\ncoder = [\"reviewer\"]\n").unwrap();
        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/registry",
            200,
            json!({
                "generation": 5,
                "model_hash": "2222333344445555",
                "registry_hash": "bbbbccccddddeeee",
                "policy_hash": "9999888877776666",
                "registry": { "roles": { "coder": ["reviewer"] }, "agents": [], "resources": [] },
                "warnings": []
            }),
        );
        let applied = registry_apply(
            &client,
            &target,
            &RegistryApplyOptions {
                file: reg_file,
                expected_generation: Some(4),
                author: Some("ops".into()),
                comment: Some("sync".into()),
            },
        )
        .unwrap();
        assert_eq!(applied.generation, 5);
        assert!(
            format_registry_put(&applied, "Applied", false)
                .unwrap()
                .contains("generation=5")
        );

        // 2. Registry agent/resource/role CRUD + rollback
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/registry/agents",
            200,
            json!([{ "id": "redactor", "roles": ["env-redactor"], "workspace": "prod-service", "require_delegation": true }]),
        );
        let agents = registry_agent_list(&client, &target).unwrap();
        assert_eq!(agents.len(), 1);
        assert!(
            format_registry_agents(&agents, false)
                .unwrap()
                .contains("require_delegation=true")
        );

        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/registry/agents/agent-b",
            200,
            json!({
                "generation": 6,
                "model_hash": "3333444455556666",
                "registry_hash": "ccccddddeeeeffff",
                "policy_hash": "9999888877776666",
                "registry": { "roles": {}, "agents": [{ "id": "agent-b", "roles": ["deliverer"] }], "resources": [] },
                "warnings": []
            }),
        );
        let saved_agent = registry_agent_set(
            &client,
            &target,
            &RegistryAgentSetOptions {
                agent_id: "agent-b".into(),
                roles: vec!["deliverer".into()],
                workspace: Some("prod-service".into()),
                endpoints: vec!["agent-b.internal:8443".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(saved_agent.generation, 6);

        client.on(
            "DELETE",
            "http://127.0.0.1:8080/v1/registry/agents/agent-b",
            200,
            json!({
                "id": "agent-b",
                "deleted": true,
                "generation": 7,
                "model_hash": "4444555566667777",
                "registry_hash": "ddddeeeeffff0000"
            }),
        );
        let del_agent = registry_agent_delete(&client, &target, "agent-b").unwrap();
        assert!(del_agent.deleted);
        assert!(
            format_registry_delete(&del_agent, "agent", false)
                .unwrap()
                .contains("agent-b")
        );

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/registry/resources",
            200,
            json!([{ "id": "env-files", "enabled": true, "match": ["fs:/**/.env"], "tags": ["secret:env"] }]),
        );
        let resources = registry_resource_list(&client, &target).unwrap();
        assert_eq!(resources[0].matchers, vec!["fs:/**/.env"]);
        assert!(
            format_registry_resources(&resources, false)
                .unwrap()
                .contains("secret:env")
        );

        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/registry/resources/shared-kv",
            200,
            json!({
                "generation": 8,
                "model_hash": "5555666677778888",
                "registry_hash": "eeeeffff00001111",
                "policy_hash": "9999888877776666",
                "registry": { "roles": {}, "agents": [], "resources": [{ "id": "shared-kv", "enabled": true, "match": ["http:kv.internal/**"], "tags": ["res:shared-store"], "shared": true }] },
                "warnings": []
            }),
        );
        let saved_res = registry_resource_set(
            &client,
            &target,
            &RegistryResourceSetOptions {
                resource_id: "shared-kv".into(),
                matchers: vec!["http:kv.internal/**".into()],
                tags: vec!["res:shared-store".into()],
                shared: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(saved_res.generation, 8);

        client.on(
            "DELETE",
            "http://127.0.0.1:8080/v1/registry/resources/shared-kv",
            200,
            json!({
                "id": "shared-kv",
                "deleted": true,
                "generation": 9,
                "model_hash": "6666777788889999",
                "registry_hash": "ffff000011112222"
            }),
        );
        assert!(
            registry_resource_delete(&client, &target, "shared-kv")
                .unwrap()
                .deleted
        );

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/registry/roles",
            200,
            json!({
                "roles": [{
                    "role_id": "coder",
                    "parent_roles": ["reviewer"],
                    "created_at_ns": 1,
                    "updated_at_ns": 2
                }],
                "bindings": []
            }),
        );
        assert_eq!(registry_role_list(&client, &target).unwrap().roles.len(), 1);

        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/registry/roles/coder",
            200,
            json!({
                "role": {
                    "role_id": "coder",
                    "parent_roles": ["reviewer"],
                    "created_at_ns": 1,
                    "updated_at_ns": 2
                },
                "generation": 10,
                "model_hash": "777788889999aaaa",
                "registry_hash": "0000111122223333",
                "policy_hash": "9999888877776666",
                "registry": { "roles": { "coder": ["reviewer"] }, "agents": [], "resources": [] },
                "warnings": []
            }),
        );
        let saved_role = registry_role_set(
            &client,
            &target,
            &RegistryRoleSetOptions {
                role_id: "coder".into(),
                parents: vec!["reviewer".into()],
                description: Some("Coder".into()),
                expected_generation: None,
                author: None,
                comment: None,
            },
        )
        .unwrap();
        assert!(
            format_registry_role_put(&saved_role, false)
                .unwrap()
                .contains("coder")
        );

        client.on(
            "DELETE",
            "http://127.0.0.1:8080/v1/registry/roles/coder",
            200,
            json!({
                "id": "coder",
                "deleted": true,
                "generation": 11,
                "model_hash": "88889999aaaabbbb",
                "registry_hash": "1111222233334444"
            }),
        );
        assert!(
            registry_role_delete(&client, &target, "coder")
                .unwrap()
                .deleted
        );

        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/registry/rollback",
            200,
            json!({
                "generation": 12,
                "restored_from": 4,
                "policy_hash": "9999888877776666",
                "registry_hash": "aaaabbbbccccdddd",
                "model_hash": "1111222233334444",
                "rule_count": 10,
                "stable_ids": true,
                "replayed_events": 2,
                "warnings": []
            }),
        );
        let rb = registry_rollback(
            &client,
            &target,
            &RegistryRollbackOptions {
                target_generation: 4,
                expected_generation: Some(11),
                author: Some("ops".into()),
                comment: Some("revert".into()),
            },
        )
        .unwrap();
        assert_eq!(rb.restored_from, 4);
        assert!(
            format_registry_rollback(&rb, false)
                .unwrap()
                .contains("generation 4")
        );

        // 3. GET /v1/verification/bundle (using real dbox-server DocumentSpan field names)
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/verification/bundle",
            200,
            json!({
                "generation": 12,
                "model_hash": "1111222233334444",
                "registry_hash": "aaaabbbbccccdddd",
                "policy_hash": "9999888877776666",
                "schema_hash": "fedcba9876543210",
                "schema_version": "2.0.0",
                "assembled_source": "permit(principal, action, resource);\n",
                "documents": [],
                "document_spans": [{ "id": "00-global", "name": "Global Guardrails", "start_line": 1, "end_line": 1 }],
                "schema_cedar": "",
                "registry": { "roles": {}, "agents": [], "resources": [] },
                "effective_roles": {},
                "effective_resources": [],
                "runtime_controls": serde_json::to_value(dbox_proto::RuntimeControlsConfig::default()).unwrap()
            }),
        );
        let bundle = verification_bundle(&client, &target).unwrap();
        assert_eq!(bundle.model_hash, "1111222233334444");
        assert_eq!(bundle.schema_version, "2.0.0");
        assert_eq!(bundle.document_spans.len(), 1);
        assert_eq!(bundle.document_spans[0].id, "00-global");
        assert_eq!(bundle.document_spans[0].name, "Global Guardrails");
        let rendered_bundle = format_verification_bundle(&bundle, false).unwrap();
        assert!(rendered_bundle.contains("00-global"));
        assert!(rendered_bundle.contains("Global Guardrails"));

        // Verify canonical DocumentSpan fields deserialize cleanly.
        let span: DocumentSpan = serde_json::from_value(json!({
            "id": "10-role-coder",
            "name": "Coder Role",
            "start_line": 2,
            "end_line": 10
        }))
        .unwrap();
        assert_eq!(span.id, "10-role-coder");
        assert_eq!(span.name, "Coder Role");

        // 4. /v1/keys*
        let dummy_agent_key = concat!("grk_", "agt_", "deadbeef");
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/keys",
            200,
            json!({
                "key_id": "key_01",
                "key": dummy_agent_key,
                "agent_id": "redactor",
                "workspace_id": "prod-service",
                "group_id": "prod-service",
                "roles": ["env-redactor"],
                "require_delegation": false,
                "created_at_ns": 1000,
                "expires_at_ns": 2000,
                "note": "redactor daemon"
            }),
        );
        let created_key = key_create(
            &client,
            &target,
            &KeyCreateOptions {
                agent_id: "redactor".into(),
                workspace_id: "prod-service".into(),
                roles: vec!["env-redactor".into()],
                require_delegation: false,
                ttl_secs: Some(3600),
                note: Some("redactor daemon".into()),
            },
        )
        .unwrap();
        assert_eq!(created_key.key_id, "key_01");
        assert!(
            format_key_create(&created_key, false)
                .unwrap()
                .contains(dummy_agent_key)
        );

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/keys",
            200,
            json!({
                "keys": [{
                    "key_id": "key_01",
                    "agent_id": "redactor",
                    "workspace_id": "prod-service",
                    "group_id": "prod-service",
                    "roles": ["env-redactor"],
                    "require_delegation": false,
                    "created_at_ns": 1000,
                    "revoked": false,
                    "status": "active"
                }]
            }),
        );
        let keys = key_list(&client, &target).unwrap();
        assert_eq!(keys.keys.len(), 1);
        assert!(format_key_list(&keys, false).unwrap().contains("key_01"));

        client.on(
            "DELETE",
            "http://127.0.0.1:8080/v1/keys/key_01",
            200,
            json!({ "key_id": "key_01", "revoked": true }),
        );
        let revoked = key_revoke(&client, &target, "key_01").unwrap();
        assert!(revoked.revoked);
        assert!(
            format_key_revoke(&revoked, false)
                .unwrap()
                .contains("key_01")
        );

        // 5. POST /v1/approvals
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/approvals",
            200,
            json!({
                "release_approval": "apr_signed_v2",
                "approval_token": "apr_signed_v2",
                "nonce": "deadbeef",
                "expires_at_ns": 999999,
                "action": "taint:declassify",
                "workspace_id": "prod-service",
                "object_version": 3
            }),
        );
        let apr = approval_issue(
            &client,
            &target,
            &ApprovalIssueOptions {
                object_id: "inode:1:42:0".into(),
                content_sha256: "a".repeat(64),
                action: Some("taint:declassify".into()),
                workspace_id: Some("prod-service".into()),
                object_version: Some(3),
                from_conf: vec!["secret:env".into()],
                from_integ: vec![],
                to_conf: vec![],
                to_integ: vec![],
                ttl_secs: 300,
                requester: Some("agent-a".into()),
            },
        )
        .unwrap();
        assert_eq!(effective_approval(&apr), "apr_signed_v2");
        assert!(
            format_approval_issue(&apr, false)
                .unwrap()
                .contains("apr_signed_v2")
        );

        // 6. /v1/operations/completions* & /v1/operations/{request_id}
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/operations/completions?workspace_id=prod-service&since_id=0&status=Ready&limit=10",
            200,
            json!({
                "completions": [{
                    "completion_id": 7,
                    "request_id": "req-7",
                    "workspace_id": "prod-service",
                    "producer_id": "agent-a",
                    "object_ref": "inode:1:42:0",
                    "object_version": 2,
                    "path": "/workspace/outbox/report.txt",
                    "content_sha256": "0123456789abcdef",
                    "effective_conf": ["secret:env:prod"],
                    "effective_integ": [],
                    "effective_conf_classes": ["secret:env"],
                    "effective_integ_classes": [],
                    "review_status": "Ready",
                    "model_hash": "1111222233334444",
                    "created_at_ns": 1000,
                    "updated_at_ns": 1000
                }],
                "latest_completion_id": 7
            }),
        );
        let comps = completions_list(
            &client,
            &target,
            &CompletionsListOptions {
                workspace_id: Some("prod-service".into()),
                since_id: Some(0),
                status: Some("Ready".into()),
                limit: Some(10),
            },
        )
        .unwrap();
        assert_eq!(comps.completions.len(), 1);
        assert!(
            format_completions_list(&comps, false)
                .unwrap()
                .contains("/workspace/outbox/report.txt")
        );

        client.on(
            "PATCH",
            "http://127.0.0.1:8080/v1/operations/completions/7/status",
            200,
            json!({
                "completion_id": 7,
                "request_id": "req-7",
                "workspace_id": "prod-service",
                "producer_id": "agent-a",
                "object_ref": "inode:1:42:0",
                "object_version": 2,
                "path": "/workspace/outbox/report.txt",
                "content_sha256": "0123456789abcdef",
                "review_status": "Rejected",
                "review_reason": "detected secret",
                "model_hash": "1111222233334444",
                "created_at_ns": 1000,
                "updated_at_ns": 2000
            }),
        );
        let patched = completion_patch_status(
            &client,
            &target,
            &CompletionPatchStatusOptions {
                completion_id: 7,
                status: "Rejected".into(),
                reason: Some("detected secret".into()),
                object_version: Some(2),
                content_sha256: Some("0123456789abcdef".into()),
            },
        )
        .unwrap();
        assert_eq!(patched.review_status, FileReviewStatus::Rejected);
        assert!(
            format_completion_record(&patched, false)
                .unwrap()
                .contains("detected secret")
        );

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/operations/req-7",
            200,
            json!({
                "request_id": "req-7",
                "state": "Settled",
                "workspace_id": "prod-service",
                "agent_id": "agent-a",
                "action": "fs:write",
                "model_hash": "1111222233334444",
                "decision": {
                    "audit_id": 1,
                    "ts_ns": 1000,
                    "request_id": "req-7",
                    "group_id": "prod-service",
                    "agent_id": "agent-a",
                    "action": "fs:write",
                    "input": {},
                    "decision": "allow",
                    "determining_policies": ["fs_write"],
                    "errors": [],
                    "generation": 12,
                    "policy_hash": "9999888877776666"
                },
                "events": [],
                "completions": [],
                "release_audits": []
            }),
        );
        let trace = operation_trace(&client, &target, "req-7").unwrap();
        assert_eq!(trace.state, OperationLifecycleState::Settled);
        assert!(
            format_operation_trace(&trace, false)
                .unwrap()
                .contains("Settled")
        );
    }

    #[test]
    fn history_rollback_delegate_redeem_cas_delete_and_validation_work() {
        let client = MockGovernanceClient::default();
        let target = test_target();

        // 1. Policy / Registry history + version + rollback
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/policies/history",
            200,
            json!({
                "current_generation": 3,
                "items": [{
                    "generation": 3,
                    "policy_hash": "aaaa111122223333",
                    "model_hash": "bbbb111122223333",
                    "registry_hash": "cccc111122223333",
                    "rule_count": 5,
                    "stable_ids": true,
                    "created_at_ns": 1000,
                    "author": "ops",
                    "comment": "deploy"
                }]
            }),
        );
        let hist = policy_history(&client, &target).unwrap();
        assert_eq!(hist.current_generation, 3);
        let hist_txt = format_policy_history(&hist, false).unwrap();
        assert!(hist_txt.contains("gen=3"));
        assert!(hist_txt.contains("model=bbbb11112222"));

        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/policies/history/2",
            200,
            json!({
                "generation": 2,
                "policy_hash": "dddd111122223333",
                "model_hash": "eeee111122223333",
                "registry_hash": "ffff111122223333",
                "rule_count": 4,
                "stable_ids": true,
                "created_at_ns": 900,
                "source": "permit(principal, action, resource);\n"
            }),
        );
        let hist_ver = policy_history_version(&client, &target, 2).unwrap();
        assert_eq!(hist_ver.generation, 2);
        assert!(
            format_policy_history_version(&hist_ver, false)
                .unwrap()
                .contains("permit(principal, action, resource);")
        );

        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/policies/rollback",
            200,
            json!({
                "generation": 4,
                "restored_from": 2,
                "policy_hash": "dddd111122223333",
                "registry_hash": "ffff111122223333",
                "model_hash": "eeee111122223333",
                "rule_count": 4,
                "stable_ids": true,
                "replayed_events": 0,
                "warnings": []
            }),
        );
        let rb = policy_rollback(
            &client,
            &target,
            &RegistryRollbackOptions {
                target_generation: 2,
                expected_generation: Some(3),
                author: Some("ops".into()),
                comment: Some("undo".into()),
            },
        )
        .unwrap();
        assert_eq!(rb.restored_from, 2);

        // 2. Delegate issue (`POST /v1/delegate/root`)
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/delegate/root",
            200,
            json!({
                "delegation_permit": "dp_root_abc123",
                "token": "dp_root_abc123",
                "task_id": "task-42",
                "nonce": "n-42",
                "expires_at_ns": 999999
            }),
        );
        let del = delegate_issue(
            &client,
            &target,
            &DelegateIssueOptions {
                origin: "user-alice".into(),
                origin_group: Some("dev".into()),
                task_id: "task-42".into(),
                to_agent: "agent-coder-1".into(),
                to_group: "dev".into(),
                scopes: vec!["fs:read:path=~/proj/**".into()],
                max_hops: 2,
                max_fanout: 4,
                max_total: 16,
                ttl_secs: 600,
                redelegate: true,
                cross_group_allowed: false,
                clearance: vec!["secret:env:*".into()],
            },
        )
        .unwrap();
        assert_eq!(effective_delegation_permit(&del), "dp_root_abc123");
        assert!(
            format_delegate_issue(&del, false)
                .unwrap()
                .contains("dp_root_abc123")
        );

        // 3. Approval redeem (declassify and endorse)
        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/taint/declassify",
            200,
            json!({
                "object_id": "inode:1:42:0",
                "object_ref": "inode:1:42:0",
                "version": 3,
                "object_version": 3,
                "label": { "conf": [], "integ": [] },
                "model_hash": "eeee111122223333"
            }),
        );
        let decl = approval_redeem(
            &client,
            &target,
            &ApprovalRedeemOptions {
                object_id: "inode:1:42:0".into(),
                content_sha256: "a".repeat(64),
                action: "taint:declassify".into(),
                workspace_id: Some("prod-service".into()),
                object_version: Some(2),
                from_conf: vec!["secret:env:prod".into()],
                from_integ: vec![],
                to_conf: vec![],
                to_integ: vec![],
                remove_defects: vec![],
                requester: "agent-coder-1".into(),
                reason: "approved".into(),
                release_approval: Some("apr_tok".into()),
                delegation_permit: None,
            },
        )
        .unwrap();
        assert!(
            format_approval_redeem(&decl, false)
                .unwrap()
                .contains("declassification")
        );

        client.on(
            "POST",
            "http://127.0.0.1:8080/v1/taint/endorse",
            200,
            json!({
                "object_id": "inode:1:42:0",
                "object_ref": "inode:1:42:0",
                "version": 4,
                "object_version": 4,
                "label": { "conf": [], "integ": [] },
                "model_hash": "eeee111122223333"
            }),
        );
        let end = approval_redeem(
            &client,
            &target,
            &ApprovalRedeemOptions {
                object_id: "inode:1:42:0".into(),
                content_sha256: "a".repeat(64),
                action: "taint:endorse".into(),
                workspace_id: Some("prod-service".into()),
                object_version: Some(3),
                from_conf: vec![],
                from_integ: vec![],
                to_conf: vec![],
                to_integ: vec![],
                remove_defects: vec!["untrusted:web".into()],
                requester: "agent-coder-1".into(),
                reason: "verified".into(),
                release_approval: Some("apr_tok2".into()),
                delegation_permit: None,
            },
        )
        .unwrap();
        assert!(
            format_approval_redeem(&end, false)
                .unwrap()
                .contains("endorsement")
        );

        // 4. Client-side review_status validation (including Clean) & strict deny_unknown_fields on registry apply
        assert!(parse_review_status("BogusStatus").is_err());
        assert!(parse_patch_review_status("Approved").is_err());
        assert_eq!(
            parse_review_status("clean").unwrap(),
            FileReviewStatus::Clean
        );
        assert_eq!(
            parse_patch_review_status("Clean").unwrap(),
            FileReviewStatus::Clean
        );
        assert_eq!(
            parse_patch_review_status("rejected").unwrap(),
            FileReviewStatus::Rejected
        );

        let tmp = TempDir::new().unwrap();
        let bad_reg = tmp.path().join("bad-registry.toml");
        fs::write(&bad_reg, "unknown_top_level_key = true\n").unwrap();
        assert!(
            registry_apply(
                &client,
                &target,
                &RegistryApplyOptions {
                    file: bad_reg,
                    expected_generation: None,
                    author: None,
                    comment: None,
                },
            )
            .is_err(),
            "unknown keys in local registry.toml must be rejected client-side"
        );

        // 5. Agent-key-capable endpoint auth hint mentions GRIMSEL_AGENT_KEY
        client.on(
            "GET",
            "http://127.0.0.1:8080/v1/operations/completions",
            401,
            json!({ "error": { "code": "UNAUTHORIZED", "message": "missing key" } }),
        );
        let no_tok = GovernanceTarget {
            base_url: "http://127.0.0.1:8080".into(),
            admin_token: None,
        };
        let err =
            completions_list(&client, &no_tok, &CompletionsListOptions::default()).unwrap_err();
        assert!(err.to_string().contains("GRIMSEL_AGENT_KEY"), "{err}");

        // 6. Server-side CAS check on registry delete sends expected_generation/updated_by/note
        //    and surfaces HTTP 409 Conflict (`POLICY_GENERATION_CONFLICT`) cleanly.
        client.on(
            "DELETE",
            "http://127.0.0.1:8080/v1/registry/agents/agent-b?expected_generation=9&updated_by=ops&note=cleanup",
            409,
            json!({
                "error": {
                    "code": "POLICY_GENERATION_CONFLICT",
                    "message": "registry generation conflict: expected 9, active generation is 10"
                }
            }),
        );
        let cas_err = registry_agent_delete_with_options(
            &client,
            &target,
            &RegistryDeleteOptions {
                id: "agent-b".into(),
                expected_generation: Some(9),
                author: Some("ops".into()),
                comment: Some("cleanup".into()),
            },
        )
        .unwrap_err();
        assert!(
            matches!(cas_err, CliError::Http(_)),
            "expected HTTP 409 conflict error, got: {cas_err}"
        );
        assert!(cas_err.to_string().contains("409"), "{cas_err}");
        assert!(
            cas_err.to_string().contains("POLICY_GENERATION_CONFLICT"),
            "{cas_err}"
        );
    }

    #[test]
    fn registry_agent_and_resource_set_support_private_plane_fields() {
        let client = MockGovernanceClient::default();
        let target = test_target();

        // 1. Agent with plane = private & external_egress = false
        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/registry/agents/priv-analyst-1",
            200,
            json!({
                "generation": 2,
                "model_hash": "1111222233334444",
                "registry_hash": "aaaabbbbccccdddd",
                "policy_hash": "9999888877776666",
                "registry": {
                    "roles": {},
                    "agents": [{
                        "id": "priv-analyst-1",
                        "workspaces": { "fin-strict": ["private-risk"] },
                        "plane": "private",
                        "external_egress": false
                    }],
                    "resources": []
                },
                "warnings": []
            }),
        );
        let agent_resp = registry_agent_set(
            &client,
            &target,
            &RegistryAgentSetOptions {
                agent_id: "priv-analyst-1".into(),
                workspace_roles: vec!["fin-strict=private-risk".into()],
                plane: Some(AgentPlane::Private),
                external_egress: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
        let rendered_agents = format_registry_agents(&agent_resp.registry.agents, false).unwrap();
        assert!(rendered_agents.contains("plane=private"));
        assert!(rendered_agents.contains("external_egress=false"));

        // 2. Resource with single --workspace maps to `workspace` (not `workspaces`)
        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/registry/resources/priv-vol",
            200,
            json!({
                "generation": 3,
                "model_hash": "2222333344445555",
                "registry_hash": "bbbbccccddddeeee",
                "policy_hash": "9999888877776666",
                "registry": {
                    "roles": {},
                    "agents": [],
                    "resources": [{
                        "id": "priv-vol",
                        "enabled": true,
                        "match": ["fs:/srv/work/priv/**"],
                        "tags": ["res:priv-vol"],
                        "exclusive_private": true,
                        "private_wipeable": true,
                        "workspace": "fin-strict"
                    }]
                },
                "warnings": []
            }),
        );
        let vol_resp = registry_resource_set(
            &client,
            &target,
            &RegistryResourceSetOptions {
                resource_id: "priv-vol".into(),
                matchers: vec!["fs:/srv/work/priv/**".into()],
                tags: vec!["res:priv-vol".into()],
                exclusive_private: true,
                private_wipeable: true,
                workspaces: vec!["fin-strict".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let rendered_res = format_registry_resources(&vol_resp.registry.resources, false).unwrap();
        assert!(rendered_res.contains("exclusive_private=true"));
        assert!(rendered_res.contains("private_wipeable=true"));
        assert!(rendered_res.contains("workspace=fin-strict"));

        // 3. Resource with multiple --workspace flags + private_endpoint maps to `workspaces`
        client.on(
            "PUT",
            "http://127.0.0.1:8080/v1/registry/resources/priv-llm",
            200,
            json!({
                "generation": 4,
                "model_hash": "3333444455556666",
                "registry_hash": "ccccddddeeeeffff",
                "policy_hash": "9999888877776666",
                "registry": {
                    "roles": {},
                    "agents": [],
                    "resources": [{
                        "id": "priv-llm",
                        "enabled": true,
                        "match": ["http:llm-priv.internal:8443/v1/**"],
                        "tags": ["res:priv-llm"],
                        "private_endpoint": true,
                        "workspaces": ["fin-strict", "risk-lab"]
                    }]
                },
                "warnings": []
            }),
        );
        let ep_resp = registry_resource_set(
            &client,
            &target,
            &RegistryResourceSetOptions {
                resource_id: "priv-llm".into(),
                matchers: vec!["http:llm-priv.internal:8443/v1/**".into()],
                tags: vec!["res:priv-llm".into()],
                private_endpoint: true,
                workspaces: vec!["fin-strict".into(), "risk-lab".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let rendered_ep = format_registry_resources(&ep_resp.registry.resources, false).unwrap();
        assert!(rendered_ep.contains("private_endpoint=true"));
        assert!(rendered_ep.contains("workspaces=[fin-strict,risk-lab]"));

        // Verify exact serialized request payloads sent over the wire (flattened DTOs).
        let calls = client.calls();
        assert_eq!(calls.len(), 3);
        let agent_json = calls[0].body.as_ref().unwrap();
        assert_eq!(agent_json["plane"], "private");
        assert_eq!(agent_json["external_egress"], false);

        let vol_json = calls[1].body.as_ref().unwrap();
        assert_eq!(vol_json["exclusive_private"], true);
        assert_eq!(vol_json["private_wipeable"], true);
        assert!(vol_json.get("private_endpoint").is_none());
        assert_eq!(vol_json["workspace"], "fin-strict");
        assert!(vol_json.get("workspaces").is_none());

        let ep_json = calls[2].body.as_ref().unwrap();
        assert_eq!(ep_json["private_endpoint"], true);
        assert!(ep_json.get("exclusive_private").is_none());
        assert!(ep_json.get("workspace").is_none());
        assert_eq!(ep_json["workspaces"], json!(["fin-strict", "risk-lab"]));
    }
}
