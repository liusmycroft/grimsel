use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use dbox_proto::{
    AgentRegistryEntry, ApiError, HealthResponse, PolicyBindings, PolicyDocumentDetail,
    PolicyLayer, PutPolicyDocumentResponse, PutRegistryRequest, PutRegistryResponse,
    RegistryConfig, ResourceRegistryEntry, UpsertPolicyDocumentRequest,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::credentials::check_mode_0600;
use crate::error::{CliError, Result};
use crate::governance::{
    DEFAULT_PDP_URL, ENV_DBOX_PDP_URL, ENV_GRIMSEL_PDP_URL, ENV_GRIMSEL_SERVER_URL,
    GovernanceTarget, KeyCreateOptions, PolicyDeleteOptions, PolicyToggleOptions, key_create,
    key_list, key_revoke, policy_delete, policy_get, policy_list, policy_toggle, registry_get,
    resolve_admin_token_with_env,
};
use crate::http_client::{HttpClient, HttpResponse};
use crate::paths::{HomeLayout, ensure_dir, now_unix_secs, write_atomic};
use crate::state::{
    OwnershipState, RsiDirOverrides, RsiKeyMetadata, RsiPdpBaseline, RsiState, RsiWorkspaceState,
};
use crate::sys::CommandRunner;

pub const DEFAULT_RSI_WORKSPACE: &str = "default";
pub const DEFAULT_RSI_TTL_SECS: u64 = 86_400;
pub const ENV_GRIMSEL_URL: &str = "GRIMSEL_URL";

pub const INFERRSI_LIFECYCLE_HOOK_VALUE: &str = "grimsel-inferrsi-hook";
pub const INFERRSI_CONFINEMENT_BACKEND_VALUE: &str = "grimsel-box";

pub const RSI_ENV_FILENAME: &str = "rsi.env";
pub const RSI_OFFLINE_ENV_EXAMPLE_FILENAME: &str = "rsi.env.example";
pub const RSI_MANAGED_MARKER_FILENAME: &str = ".grimsel-rsi-managed";

// Single-source canonical InferRSI templates embedded directly from plugins/inferrsi/templates/.
pub const RSI_REGISTRY_TEMPLATE: &str =
    include_str!("../../../plugins/inferrsi/templates/registry.toml");
pub const RSI_BOX_TEMPLATE: &str =
    include_str!("../../../plugins/inferrsi/templates/box.rsi.toml");
pub const RSI_POLICY_GUARDRAILS_TEMPLATE: &str =
    include_str!("../../../plugins/inferrsi/templates/policies/00-rsi-guardrails.dw");
pub const RSI_POLICY_EVOLVER_TEMPLATE: &str =
    include_str!("../../../plugins/inferrsi/templates/policies/10-role-evolver.dw");
pub const RSI_POLICY_EVALUATOR_TEMPLATE: &str =
    include_str!("../../../plugins/inferrsi/templates/policies/11-role-evaluator.dw");
pub const RSI_POLICY_PROMOTER_TEMPLATE: &str =
    include_str!("../../../plugins/inferrsi/templates/policies/12-role-promoter.dw");

pub const RSI_POLICY_FILENAMES: [&str; 4] = [
    "00-rsi-guardrails.dw",
    "10-role-evolver.dw",
    "11-role-evaluator.dw",
    "12-role-promoter.dw",
];

#[derive(Debug, Clone, Copy)]
pub struct RsiPolicyDocSpec {
    pub filename: &'static str,
    pub doc_id: &'static str,
    pub layer: PolicyLayer,
    pub priority: i32,
    pub description: &'static str,
    pub roles: &'static [&'static str],
}

pub const RSI_POLICY_SPECS: [RsiPolicyDocSpec; 4] = [
    RsiPolicyDocSpec {
        filename: "00-rsi-guardrails.dw",
        doc_id: "rsi-guardrails",
        layer: PolicyLayer::Global,
        priority: 0,
        description: "InferRSI baseline guardrails and frozen evaluation harness locks",
        roles: &[],
    },
    RsiPolicyDocSpec {
        filename: "10-role-evolver.dw",
        doc_id: "rsi-role-evolver",
        layer: PolicyLayer::Role,
        priority: 10,
        description: "InferRSI evolver and sub-evolver permissions and write boundaries",
        roles: &["evolver", "sub-evolver"],
    },
    RsiPolicyDocSpec {
        filename: "11-role-evaluator.dw",
        doc_id: "rsi-role-evaluator",
        layer: PolicyLayer::Role,
        priority: 11,
        description: "InferRSI direct harness-evaluator read, review status, and endorsement permissions",
        roles: &["harness-evaluator"],
    },
    RsiPolicyDocSpec {
        filename: "12-role-promoter.dw",
        doc_id: "rsi-role-promoter",
        layer: PolicyLayer::Role,
        priority: 12,
        description: "InferRSI promoter gate and rsi-redactor confidentiality declassification permissions",
        roles: &["promoter", "rsi-redactor"],
    },
];

#[derive(Debug, Clone, Copy)]
pub struct RsiKeySpec {
    pub env_var: &'static str,
    pub agent_id: &'static str,
    pub role: &'static str,
    pub require_delegation: bool,
}

pub const RSI_KEY_SPECS: [RsiKeySpec; 5] = [
    RsiKeySpec {
        env_var: "GRIMSEL_EVOLVER_KEY",
        agent_id: "rsi-evolver",
        role: "evolver",
        require_delegation: false,
    },
    RsiKeySpec {
        env_var: "GRIMSEL_SUB_EVOLVER_KEY",
        agent_id: "rsi-sub-evolver",
        role: "sub-evolver",
        require_delegation: true,
    },
    RsiKeySpec {
        env_var: "GRIMSEL_EVALUATOR_KEY",
        agent_id: "rsi-evaluator",
        role: "harness-evaluator",
        require_delegation: false,
    },
    RsiKeySpec {
        env_var: "GRIMSEL_PROMOTER_KEY",
        agent_id: "rsi-promoter",
        role: "promoter",
        require_delegation: false,
    },
    RsiKeySpec {
        env_var: "GRIMSEL_REDACTOR_KEY",
        agent_id: "rsi-redactor",
        role: "rsi-redactor",
        require_delegation: false,
    },
];

#[derive(Debug, Clone)]
pub struct RsiInitOptions {
    pub workspace: String,
    pub pdp_url: Option<String>,
    pub admin_key: Option<String>,
    pub output_dir: Option<PathBuf>,
    pub custom_dirs: RsiDirOverrides,
    pub ttl_secs: Option<u64>,
    pub analyzer_bin: Option<PathBuf>,
    pub skip_analyzer: bool,
    pub offline: bool,
    pub force: bool,
    pub replace_model: bool,
}

impl Default for RsiInitOptions {
    fn default() -> Self {
        Self {
            workspace: DEFAULT_RSI_WORKSPACE.to_string(),
            pdp_url: None,
            admin_key: None,
            output_dir: None,
            custom_dirs: RsiDirOverrides::default(),
            ttl_secs: Some(DEFAULT_RSI_TTL_SECS),
            analyzer_bin: None,
            skip_analyzer: false,
            offline: false,
            force: false,
            replace_model: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RsiStatusOptions {
    pub workspace: Option<String>,
    pub pdp_url: Option<String>,
    pub admin_key: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RsiDetachOptions {
    pub workspace: Option<String>,
    pub pdp_url: Option<String>,
    pub admin_key: Option<String>,
    pub keep_files: bool,
    pub skip_revoke: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalyzerPreflightStatus {
    Passed,
    SkippedByFlag,
    SkippedNotFound,
}

impl AnalyzerPreflightStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::SkippedByFlag => "skipped_by_flag",
            Self::SkippedNotFound => "skipped_not_found",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedRsiBundle {
    pub registry_toml: String,
    pub box_toml: String,
    pub guardrails_dw: String,
    pub evolver_dw: String,
    pub evaluator_dw: String,
    pub promoter_dw: String,
    pub custom_dirs: RsiDirOverrides,
}

impl RenderedRsiBundle {
    pub fn policy_entries(&self) -> [(RsiPolicyDocSpec, &str); 4] {
        [
            (RSI_POLICY_SPECS[0], self.guardrails_dw.as_str()),
            (RSI_POLICY_SPECS[1], self.evolver_dw.as_str()),
            (RSI_POLICY_SPECS[2], self.evaluator_dw.as_str()),
            (RSI_POLICY_SPECS[3], self.promoter_dw.as_str()),
        ]
    }

    pub fn assembled_policy_source(&self) -> String {
        let mut out = String::new();
        for (idx, (_, src)) in self.policy_entries().iter().enumerate() {
            if idx > 0 {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push('\n');
            }
            out.push_str(src);
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiInitReport {
    pub workspace_id: String,
    pub pdp_url: String,
    pub offline: bool,
    pub output_dir: PathBuf,
    pub registry_path: PathBuf,
    pub box_template_path: PathBuf,
    pub policy_paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_env_example: Option<PathBuf>,
    pub custom_dirs: RsiDirOverrides,
    pub analyzer_status: AnalyzerPreflightStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_policy_docs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<RsiKeyMetadata>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiLocalFilesStatus {
    pub output_dir: PathBuf,
    pub registry_present: bool,
    pub box_template_present: bool,
    pub policies_present: BTreeMap<String, bool>,
    pub env_file_path: PathBuf,
    pub env_file_present: bool,
    pub env_file_mode_0600: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiKeyStatusEntry {
    pub env_var: String,
    pub key_id: String,
    pub agent_id: String,
    pub role: String,
    pub require_delegation: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiStatusReport {
    pub workspace_id: String,
    pub configured: bool,
    pub offline: bool,
    #[serde(default)]
    pub pending_cleanup: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_cleanup_error: Option<String>,
    pub pdp_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<RsiWorkspaceState>,
    pub files: RsiLocalFilesStatus,
    pub pdp_reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdp_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdp_poisoned: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_model_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_policy_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdp_error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<RsiKeyStatusEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RsiKeyRevokeStatus {
    Revoked,
    AlreadyRevokedOrMissing,
    Skipped,
    SkippedNoAdminKey,
    Failed,
}

impl RsiKeyRevokeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::AlreadyRevokedOrMissing => "already_revoked_or_missing",
            Self::Skipped => "skipped",
            Self::SkippedNoAdminKey => "skipped_no_admin_key",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiKeyRevokeOutcome {
    pub env_var: String,
    pub key_id: String,
    pub agent_id: String,
    pub role: String,
    pub status: RsiKeyRevokeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiDetachReport {
    pub workspace_id: String,
    pub detached: bool,
    #[serde(default)]
    pub partial_cleanup: bool,
    pub pdp_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<PathBuf>,
    pub files_kept: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_revocations: Vec<RsiKeyRevokeOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_policy_docs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reenabled_policy_docs: Vec<String>,
    #[serde(default)]
    pub registry_restored: bool,
    #[serde(default)]
    pub shared_model_updated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remaining_key_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------
// Input validation, path sanitization, and safe template rendering
// ---------------------------------------------------------------------------

pub fn validate_workspace_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Validation("workspace ID cannot be empty".into()));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err(CliError::Validation(format!(
            "workspace ID '{trimmed}' contains forbidden control or path separator characters"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn sanitize_workspace_dir_name(workspace: &str) -> Result<String> {
    let valid = validate_workspace_id(workspace)?;
    let mut sanitized = String::with_capacity(valid.len());
    for ch in valid.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            sanitized.push(ch);
        } else {
            sanitized.push('-');
        }
    }
    let cleaned = sanitized.trim_matches(|c| matches!(c, '.' | '-' | '_'));
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return Err(CliError::Validation(format!(
            "workspace ID '{workspace}' does not produce a valid directory name"
        )));
    }
    Ok(cleaned.to_string())
}

/// Shared POSIX directory validator reused by `grimsel pack` and `grimsel rsi`.
pub(crate) fn validate_posix_dir(raw: &str, name: &str) -> Result<String> {
    validate_rsi_dir(raw, name)
}

/// Validates and lexically normalizes a custom POSIX directory override.
/// Rejects empty strings, control chars (NUL/CR/LF/TAB), backslashes, double quotes,
/// wildcard `*`, `..` traversal, relative paths not starting with `/` or `~/`, and bare `/` or `~/`.
pub fn validate_rsi_dir(raw: &str, flag_name: &str) -> Result<String> {
    if raw.chars().any(char::is_control) {
        return Err(CliError::Validation(format!(
            "{flag_name} contains forbidden control characters"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Validation(format!(
            "{flag_name} must not be empty"
        )));
    }
    if trimmed.contains('\\') {
        return Err(CliError::Validation(format!(
            "{flag_name} must use POSIX forward slashes (backslashes are forbidden)"
        )));
    }
    if trimmed.contains('"') {
        return Err(CliError::Validation(format!(
            "{flag_name} must not contain double quotes"
        )));
    }
    if trimmed.contains('*') {
        return Err(CliError::Validation(format!(
            "{flag_name} must not contain wildcard '*' characters"
        )));
    }

    let (prefix, rest) = if let Some(after) = trimmed.strip_prefix("~/") {
        ("~/", after)
    } else if let Some(after) = trimmed.strip_prefix('/') {
        ("/", after)
    } else {
        return Err(CliError::Validation(format!(
            "{flag_name} must be a POSIX absolute path ('/...') or home-relative path ('~/...'), got '{trimmed}'"
        )));
    };

    let mut segments = Vec::new();
    for part in rest.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(CliError::Validation(format!(
                "{flag_name} must not contain '..' path traversal segments: '{trimmed}'"
            )));
        }
        segments.push(part);
    }

    if segments.is_empty() {
        return Err(CliError::Validation(format!(
            "{flag_name} must point to a concrete subdirectory, not bare '{prefix}'"
        )));
    }

    Ok(format!("{prefix}{}", segments.join("/")))
}

pub fn validate_dir_overrides(overrides: &RsiDirOverrides) -> Result<RsiDirOverrides> {
    Ok(RsiDirOverrides {
        target_dir: overrides
            .target_dir
            .as_deref()
            .map(|v| validate_rsi_dir(v, "--target-dir"))
            .transpose()?,
        candidates_dir: overrides
            .candidates_dir
            .as_deref()
            .map(|v| validate_rsi_dir(v, "--candidates-dir"))
            .transpose()?,
        harness_dir: overrides
            .harness_dir
            .as_deref()
            .map(|v| validate_rsi_dir(v, "--harness-dir"))
            .transpose()?,
        knowledge_dir: overrides
            .knowledge_dir
            .as_deref()
            .map(|v| validate_rsi_dir(v, "--knowledge-dir"))
            .transpose()?,
        delivery_dir: overrides
            .delivery_dir
            .as_deref()
            .map(|v| validate_rsi_dir(v, "--delivery-dir"))
            .transpose()?,
        private_dir: overrides
            .private_dir
            .as_deref()
            .map(|v| validate_rsi_dir(v, "--private-dir"))
            .transpose()?,
    })
}

/// Multi-workspace merged union of validated POSIX custom directory overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RsiMergedDirs {
    target: BTreeSet<String>,
    candidates: BTreeSet<String>,
    harness: BTreeSet<String>,
    knowledge: BTreeSet<String>,
    delivery: BTreeSet<String>,
    private: BTreeSet<String>,
}

impl RsiMergedDirs {
    fn from_single(overrides: &RsiDirOverrides) -> Self {
        let mut merged = Self::default();
        merged.merge_overrides(overrides);
        merged
    }

    fn merge_overrides(&mut self, overrides: &RsiDirOverrides) {
        if let Some(ref d) = overrides.target_dir {
            self.target.insert(d.clone());
        }
        if let Some(ref d) = overrides.candidates_dir {
            self.candidates.insert(d.clone());
        }
        if let Some(ref d) = overrides.harness_dir {
            self.harness.insert(d.clone());
        }
        if let Some(ref d) = overrides.knowledge_dir {
            self.knowledge.insert(d.clone());
        }
        if let Some(ref d) = overrides.delivery_dir {
            self.delivery.insert(d.clone());
        }
        if let Some(ref d) = overrides.private_dir {
            self.private.insert(d.clone());
        }
    }

    fn is_empty(&self) -> bool {
        self.target.is_empty()
            && self.candidates.is_empty()
            && self.harness.is_empty()
            && self.knowledge.is_empty()
            && self.delivery.is_empty()
            && self.private.is_empty()
    }
}

/// Renders `registry.toml` and all 4 layered `.dw` policies from the embedded canonical templates,
/// applying any validated custom directory overrides to both the Global Registry and policy rules.
pub fn render_rsi_bundle(overrides: &RsiDirOverrides) -> Result<RenderedRsiBundle> {
    let custom_dirs = validate_dir_overrides(overrides)?;
    let merged = RsiMergedDirs::from_single(&custom_dirs);
    render_rsi_bundle_from_merged(&merged, custom_dirs)
}

fn render_rsi_bundle_from_merged(
    merged: &RsiMergedDirs,
    custom_dirs: RsiDirOverrides,
) -> Result<RenderedRsiBundle> {
    let registry_toml = render_rsi_registry_multi(merged)?;

    let guardrails_dw = render_rsi_policy_multi(
        RSI_POLICY_GUARDRAILS_TEMPLATE,
        "00-rsi-guardrails.dw",
        &[("harness", &merged.harness)],
    )?;
    let evolver_dw = render_rsi_policy_multi(
        RSI_POLICY_EVOLVER_TEMPLATE,
        "10-role-evolver.dw",
        &[
            ("target", &merged.target),
            ("candidates", &merged.candidates),
            ("knowledge", &merged.knowledge),
            ("delivery", &merged.delivery),
            ("private", &merged.private),
        ],
    )?;
    let evaluator_dw = render_rsi_policy_multi(
        RSI_POLICY_EVALUATOR_TEMPLATE,
        "11-role-evaluator.dw",
        &[
            ("target", &merged.target),
            ("candidates", &merged.candidates),
            ("harness", &merged.harness),
            ("knowledge", &merged.knowledge),
        ],
    )?;
    let promoter_dw = render_rsi_policy_multi(
        RSI_POLICY_PROMOTER_TEMPLATE,
        "12-role-promoter.dw",
        &[
            ("candidates", &merged.candidates),
            ("delivery", &merged.delivery),
            ("knowledge", &merged.knowledge),
        ],
    )?;

    Ok(RenderedRsiBundle {
        registry_toml,
        box_toml: RSI_BOX_TEMPLATE.to_string(),
        guardrails_dw,
        evolver_dw,
        evaluator_dw,
        promoter_dw,
        custom_dirs,
    })
}

fn render_rsi_registry_multi(merged: &RsiMergedDirs) -> Result<String> {
    let mut cfg = RegistryConfig::from_toml_str(RSI_REGISTRY_TEMPLATE).map_err(|err| {
        CliError::Validation(format!("embedded RSI registry template is invalid: {err}"))
    })?;
    if merged.is_empty() {
        return Ok(RSI_REGISTRY_TEMPLATE.to_string());
    }

    let bindings: [(&str, &BTreeSet<String>); 6] = [
        ("rsi-target-repo", &merged.target),
        ("rsi-candidates", &merged.candidates),
        ("rsi-harness-frozen", &merged.harness),
        ("rsi-knowledge", &merged.knowledge),
        ("rsi-delivery", &merged.delivery),
        ("rsi-secrets", &merged.private),
    ];

    for (resource_id, dirs) in bindings {
        if dirs.is_empty() {
            continue;
        }
        let entry = cfg
            .resources
            .iter_mut()
            .find(|r| r.id == resource_id)
            .ok_or_else(|| {
                CliError::Validation(format!(
                    "embedded RSI registry template missing expected resource '{resource_id}'"
                ))
            })?;
        for dir in dirs {
            let matcher = format!("fs:{dir}/**");
            if !entry.matchers.iter().any(|existing| existing == &matcher) {
                entry.matchers.push(matcher);
            }
        }
    }

    cfg.validate_strict().map_err(|err| {
        CliError::Validation(format!(
            "rendered RSI registry failed strict validation: {err}"
        ))
    })?;

    let rendered = cfg.to_toml_string().map_err(|err| {
        CliError::Validation(format!("failed serializing rendered RSI registry: {err}"))
    })?;

    RegistryConfig::from_toml_str(&rendered).map_err(|err| {
        CliError::Validation(format!(
            "rendered RSI registry failed round-trip TOML validation: {err}"
        ))
    })?;

    Ok(rendered)
}

fn render_rsi_policy_multi(
    template: &str,
    template_name: &str,
    dir_specs: &[(&str, &BTreeSet<String>)],
) -> Result<String> {
    let active: Vec<(&str, Vec<String>)> = dir_specs
        .iter()
        .filter_map(|(kind, dirs)| {
            let default_ws = format!("/workspace/{kind}");
            let default_home = format!("~/rsi/{kind}");
            let non_default: Vec<String> = dirs
                .iter()
                .filter(|dir| *dir != &default_ws && *dir != &default_home)
                .cloned()
                .collect();
            if non_default.is_empty() {
                None
            } else {
                Some((*kind, non_default))
            }
        })
        .collect();

    if active.is_empty() {
        return Ok(template.to_string());
    }

    let mut rendered = template.to_string();
    for (kind, custom_dirs) in active {
        let (next, count) = expand_policy_dir_clauses_multi(&rendered, kind, &custom_dirs);
        if count == 0 {
            return Err(CliError::Validation(format!(
                "embedded RSI policy template '{template_name}' missing expected '~/rsi/{kind}' clauses"
            )));
        }
        rendered = next;
    }

    Ok(rendered)
}

/// Appends custom directory clauses after each canonical `~/rsi/<kind>` exact (`==`) and
/// wildcard (`like .../*`) clause for both `context.input.path` and `context.input.cwd`,
/// preserving indentation and trailing `||` / `)` delimiters across one or more directories.
fn expand_policy_dir_clauses_multi(
    source: &str,
    kind: &str,
    custom_dirs: &[String],
) -> (String, usize) {
    if custom_dirs.is_empty() {
        return (source.to_string(), 0);
    }
    let exact_needle = format!("\"~/rsi/{kind}\"");
    let glob_needle = format!("\"~/rsi/{kind}/*\"");

    let mut out = Vec::new();
    let mut insertions = 0usize;

    for line in source.lines() {
        let trimmed = line.trim();
        let is_path_or_cwd =
            trimmed.starts_with("context.input.path ") || trimmed.starts_with("context.input.cwd ");

        if is_path_or_cwd && line.contains(&exact_needle) && trimmed.contains(" == ") {
            out.push(line.to_string());
            for custom_dir in custom_dirs {
                let custom_exact = format!("\"{custom_dir}\"");
                out.push(line.replacen(&exact_needle, &custom_exact, 1));
                insertions += 1;
            }
            continue;
        }

        if is_path_or_cwd && line.contains(&glob_needle) && trimmed.contains(" like ") {
            if let Some(before_close) = line.strip_suffix(')') {
                out.push(format!("{before_close} ||"));
                for (idx, custom_dir) in custom_dirs.iter().enumerate() {
                    let custom_glob = format!("\"{custom_dir}/*\"");
                    if idx + 1 < custom_dirs.len() {
                        out.push(format!(
                            "{} ||",
                            before_close.replacen(&glob_needle, &custom_glob, 1)
                        ));
                    } else {
                        out.push(line.replacen(&glob_needle, &custom_glob, 1));
                    }
                    insertions += 1;
                }
            } else if line.ends_with(" ||") {
                out.push(line.to_string());
                for custom_dir in custom_dirs {
                    let custom_glob = format!("\"{custom_dir}/*\"");
                    out.push(line.replacen(&glob_needle, &custom_glob, 1));
                    insertions += 1;
                }
            } else {
                out.push(format!("{line} ||"));
                for (idx, custom_dir) in custom_dirs.iter().enumerate() {
                    let custom_glob = format!("\"{custom_dir}/*\"");
                    if idx + 1 < custom_dirs.len() {
                        out.push(format!(
                            "{} ||",
                            line.replacen(&glob_needle, &custom_glob, 1)
                        ));
                    } else {
                        out.push(line.replacen(&glob_needle, &custom_glob, 1));
                    }
                    insertions += 1;
                }
            }
            continue;
        }

        out.push(line.to_string());
    }

    let mut joined = out.join("\n");
    if source.ends_with('\n') {
        joined.push('\n');
    }
    (joined, insertions)
}

/// RSI-specific guardrail rule IDs that must not collide with unrelated non-RSI documents.
const RSI_SPECIFIC_GUARDRAIL_RULE_IDS: [&str; 2] = [
    "global_rsi_harness_frozen_write_lock",
    "global_rsi_harness_frozen_read_lock",
];

fn is_rsi_policy_doc_id(doc_id: &str) -> bool {
    RSI_POLICY_SPECS.iter().any(|s| s.doc_id == doc_id)
}

/// Strips `//` line comments and `/* ... */` block comments from Dogwood source while preserving
/// quoted string literals and newline counts.
fn strip_dogwood_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    while i < bytes.len() {
        let ch = source[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        if in_line_comment {
            if ch == '\n' {
                in_line_comment = false;
                out.push('\n');
            }
            i += ch_len;
            continue;
        }
        if in_block_comment {
            if ch == '*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            if ch == '\n' {
                out.push('\n');
            }
            i += ch_len;
            continue;
        }
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            i += ch_len;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            i += ch_len;
            continue;
        }
        if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        out.push(ch);
        i += ch_len;
    }

    out
}

/// Extracts all `@id("...")` rule identifiers declared in Dogwood policy source (ignoring comments
/// and unrelated string literals).
pub fn extract_dogwood_rule_ids(source: &str) -> BTreeSet<String> {
    let stripped = strip_dogwood_comments(source);
    let bytes = stripped.as_bytes();
    let mut ids = BTreeSet::new();
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if stripped[i..].starts_with("@id") {
            let mut j = i + 3;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    j += 1;
                    let start = j;
                    let mut esc = false;
                    while j < bytes.len() {
                        if esc {
                            esc = false;
                        } else if bytes[j] == b'\\' {
                            esc = true;
                        } else if bytes[j] == b'"' {
                            break;
                        }
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'"' {
                        let id = &stripped[start..j];
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if j < bytes.len() && bytes[j] == b')' {
                            if !id.is_empty() {
                                ids.insert(id.to_string());
                            }
                            i = j + 1;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }

    ids
}

/// Splits a Dogwood policy document into top-level rule blocks delimited by top-level `;`,
/// returning `(optional_rule_id, trimmed_rule_block)` for each statement.
fn split_dogwood_top_level_rules(source: &str) -> Vec<(Option<String>, String)> {
    let bytes = source.as_bytes();
    let mut rules = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;

    while i < bytes.len() {
        let ch = source[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        if in_line_comment {
            if ch == '\n' {
                in_line_comment = false;
            }
            i += ch_len;
            continue;
        }
        if in_block_comment {
            if ch == '*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += ch_len;
            continue;
        }
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            i += ch_len;
            continue;
        }
        if ch == '"' {
            in_str = true;
            i += ch_len;
            continue;
        }
        if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }

        match ch {
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            ';' if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 => {
                let raw_chunk = &source[start..=i];
                let cleaned = strip_leading_comments_and_blanks(raw_chunk);
                if !cleaned.is_empty() {
                    let rule_id = extract_dogwood_rule_ids(&cleaned).into_iter().next();
                    rules.push((rule_id, cleaned));
                }
                start = i + 1;
            }
            _ => {}
        }
        i += ch_len;
    }

    rules
}

fn strip_leading_comments_and_blanks(chunk: &str) -> String {
    let mut lines = chunk.lines().peekable();
    while let Some(line) = lines.peek() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            lines.next();
        } else {
            break;
        }
    }
    lines.collect::<Vec<_>>().join("\n").trim().to_string()
}

/// Filters `00-rsi-guardrails.dw` so that baseline rules already defined by enabled non-RSI
/// documents (e.g., stock `00-global-guardrails`) are omitted, while retaining all RSI-specific
/// guardrails and any baseline rule not yet defined on the server.
fn filter_guardrails_excluding_rule_ids(
    guardrails_source: &str,
    existing_non_rsi_rule_ids: &BTreeSet<String>,
) -> Result<(String, Vec<String>)> {
    for rsi_only_id in RSI_SPECIFIC_GUARDRAIL_RULE_IDS {
        if existing_non_rsi_rule_ids.contains(rsi_only_id) {
            return Err(CliError::Validation(format!(
                "policy rule ID conflict: RSI guardrail rule '{rsi_only_id}' is already defined in an unrelated enabled policy document on the PDP; resolve the conflict or pass --replace-model"
            )));
        }
    }

    if existing_non_rsi_rule_ids.is_empty() {
        return Ok((guardrails_source.to_string(), Vec::new()));
    }

    let parsed_rules = split_dogwood_top_level_rules(guardrails_source);
    let mut kept_blocks = Vec::new();
    let mut omitted_ids = Vec::new();

    for (maybe_id, block) in parsed_rules {
        if let Some(id) = maybe_id
            && existing_non_rsi_rule_ids.contains(&id)
        {
            omitted_ids.push(id);
            continue;
        }
        kept_blocks.push(block);
    }

    if omitted_ids.is_empty() {
        return Ok((guardrails_source.to_string(), Vec::new()));
    }

    if kept_blocks.is_empty() {
        return Err(CliError::Validation(
            "filtering 00-rsi-guardrails.dw left zero active rules; pass --replace-model to replace existing global guardrails".into(),
        ));
    }

    let mut out = String::from(
        "// Layer 0 (global): InferRSI-specific guardrails coexisting with existing global guardrails.\n\n",
    );
    out.push_str(&kept_blocks.join("\n\n"));
    out.push('\n');
    Ok((out, omitted_ids))
}

fn normalize_string_vec(items: &[String]) -> Vec<String> {
    let mut v: Vec<String> = items.to_vec();
    v.sort();
    v.dedup();
    v
}

fn normalize_opt_string_vec(items: &Option<Vec<String>>) -> Option<Vec<String>> {
    items.as_ref().map(|v| normalize_string_vec(v))
}

fn agents_semantically_equal(a: &AgentRegistryEntry, b: &AgentRegistryEntry) -> bool {
    let norm_ws = |ws: &BTreeMap<String, Vec<String>>| -> BTreeMap<String, Vec<String>> {
        ws.iter()
            .map(|(k, v)| (k.clone(), normalize_string_vec(v)))
            .collect()
    };
    let norm_ep = |ep: &Option<dbox_proto::EndpointSpec>| -> Vec<String> {
        ep.as_ref()
            .map(|spec| {
                let mut vals: Vec<String> =
                    spec.as_slice_vec().into_iter().map(ToString::to_string).collect();
                vals.sort();
                vals.dedup();
                vals
            })
            .unwrap_or_default()
    };
    a.id == b.id
        && normalize_string_vec(&a.roles) == normalize_string_vec(&b.roles)
        && a.workspace == b.workspace
        && norm_ws(&a.workspaces) == norm_ws(&b.workspaces)
        && norm_ep(&a.endpoint) == norm_ep(&b.endpoint)
        && a.require_delegation == b.require_delegation
}

fn resources_semantically_equal(a: &ResourceRegistryEntry, b: &ResourceRegistryEntry) -> bool {
    a.id == b.id
        && a.enabled == b.enabled
        && normalize_string_vec(&a.matchers) == normalize_string_vec(&b.matchers)
        && normalize_string_vec(&a.tags) == normalize_string_vec(&b.tags)
        && a.shared == b.shared
        && normalize_opt_string_vec(&a.write_methods) == normalize_opt_string_vec(&b.write_methods)
        && normalize_opt_string_vec(&a.read_methods) == normalize_opt_string_vec(&b.read_methods)
        && normalize_string_vec(&a.enum_values) == normalize_string_vec(&b.enum_values)
        && a.max_enum_size == b.max_enum_size
        && a.max_bits == b.max_bits
}

struct PlannedRegistryMerge {
    merged_toml: String,
    owned_role_ids: Vec<String>,
    owned_agent_ids: Vec<String>,
    owned_resource_ids: Vec<String>,
}

fn plan_registry_merge(
    live_reg: &RegistryConfig,
    rsi_reg: &RegistryConfig,
    existing_baseline: Option<&RsiPdpBaseline>,
    replace_model: bool,
) -> Result<PlannedRegistryMerge> {
    rsi_reg.validate_strict().map_err(|err| {
        CliError::Validation(format!("rendered RSI registry failed strict validation: {err}"))
    })?;

    if replace_model {
        let merged_toml = rsi_reg.to_toml_string().map_err(|err| {
            CliError::Validation(format!("failed serializing replacement RSI registry: {err}"))
        })?;
        RegistryConfig::from_toml_str(&merged_toml).map_err(|err| {
            CliError::Validation(format!(
                "replacement RSI registry failed round-trip validation: {err}"
            ))
        })?;
        return Ok(PlannedRegistryMerge {
            merged_toml,
            owned_role_ids: rsi_reg.roles.keys().cloned().collect(),
            owned_agent_ids: rsi_reg.agents.iter().map(|a| a.id.clone()).collect(),
            owned_resource_ids: rsi_reg.resources.iter().map(|r| r.id.clone()).collect(),
        });
    }

    let prev_owned_roles: BTreeSet<&str> = existing_baseline
        .map(|b| b.owned_role_ids.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let prev_owned_agents: BTreeSet<&str> = existing_baseline
        .map(|b| b.owned_agent_ids.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let prev_owned_resources: BTreeSet<&str> = existing_baseline
        .map(|b| b.owned_resource_ids.iter().map(String::as_str).collect())
        .unwrap_or_default();

    let mut merged = live_reg.clone();
    let mut owned_role_ids: BTreeSet<String> =
        prev_owned_roles.iter().map(|s| (*s).to_string()).collect();
    let mut owned_agent_ids: BTreeSet<String> =
        prev_owned_agents.iter().map(|s| (*s).to_string()).collect();
    let mut owned_resource_ids: BTreeSet<String> = prev_owned_resources
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    for (role_id, rsi_parents) in &rsi_reg.roles {
        if let Some(existing_parents) = merged.roles.get(role_id) {
            if prev_owned_roles.contains(role_id.as_str()) {
                merged.roles.insert(role_id.clone(), rsi_parents.clone());
                owned_role_ids.insert(role_id.clone());
            } else if normalize_string_vec(existing_parents) != normalize_string_vec(rsi_parents) {
                return Err(CliError::Validation(format!(
                    "registry conflict: role '{role_id}' already exists on the PDP with different parent roles ({existing_parents:?}) and is not owned by Grimsel RSI; resolve the conflict or pass --replace-model"
                )));
            }
        } else {
            merged.roles.insert(role_id.clone(), rsi_parents.clone());
            owned_role_ids.insert(role_id.clone());
        }
    }

    for rsi_agent in &rsi_reg.agents {
        if let Some(slot) = merged.agents.iter_mut().find(|a| a.id == rsi_agent.id) {
            if prev_owned_agents.contains(rsi_agent.id.as_str()) {
                *slot = rsi_agent.clone();
                owned_agent_ids.insert(rsi_agent.id.clone());
            } else if !agents_semantically_equal(slot, rsi_agent) {
                return Err(CliError::Validation(format!(
                    "registry conflict: agent '{}' already exists on the PDP with a different definition and is not owned by Grimsel RSI; resolve the conflict or pass --replace-model",
                    rsi_agent.id
                )));
            }
        } else {
            merged.agents.push(rsi_agent.clone());
            owned_agent_ids.insert(rsi_agent.id.clone());
        }
    }

    for rsi_res in &rsi_reg.resources {
        if let Some(slot) = merged.resources.iter_mut().find(|r| r.id == rsi_res.id) {
            if prev_owned_resources.contains(rsi_res.id.as_str()) {
                *slot = rsi_res.clone();
                owned_resource_ids.insert(rsi_res.id.clone());
            } else if !resources_semantically_equal(slot, rsi_res) {
                return Err(CliError::Validation(format!(
                    "registry conflict: resource '{}' already exists on the PDP with a different definition and is not owned by Grimsel RSI; resolve the conflict or pass --replace-model",
                    rsi_res.id
                )));
            }
        } else {
            merged.resources.push(rsi_res.clone());
            owned_resource_ids.insert(rsi_res.id.clone());
        }
    }

    merged.compile().map_err(|err| {
        CliError::Validation(format!("merged Global Registry failed validation: {err}"))
    })?;
    let merged_toml = merged.to_toml_string().map_err(|err| {
        CliError::Validation(format!("failed serializing merged Global Registry: {err}"))
    })?;
    RegistryConfig::from_toml_str(&merged_toml).map_err(|err| {
        CliError::Validation(format!(
            "merged Global Registry failed round-trip TOML validation: {err}"
        ))
    })?;

    Ok(PlannedRegistryMerge {
        merged_toml,
        owned_role_ids: owned_role_ids.into_iter().collect(),
        owned_agent_ids: owned_agent_ids.into_iter().collect(),
        owned_resource_ids: owned_resource_ids.into_iter().collect(),
    })
}

fn strip_owned_rsi_from_registry(
    live_reg: &RegistryConfig,
    baseline: &RsiPdpBaseline,
) -> Result<(RegistryConfig, String)> {
    let owned_roles: BTreeSet<&str> = baseline.owned_role_ids.iter().map(String::as_str).collect();
    let owned_agents: BTreeSet<&str> = baseline.owned_agent_ids.iter().map(String::as_str).collect();
    let owned_resources: BTreeSet<&str> = baseline
        .owned_resource_ids
        .iter()
        .map(String::as_str)
        .collect();

    let mut restored = live_reg.clone();
    restored
        .roles
        .retain(|role_id, _| !owned_roles.contains(role_id.as_str()));
    restored
        .agents
        .retain(|agent| !owned_agents.contains(agent.id.as_str()));
    restored
        .resources
        .retain(|res| !owned_resources.contains(res.id.as_str()));

    restored.compile().map_err(|err| {
        CliError::Validation(format!(
            "restored Global Registry after removing RSI entries failed validation: {err}"
        ))
    })?;
    let restored_toml = restored.to_toml_string().map_err(|err| {
        CliError::Validation(format!("failed serializing restored Global Registry: {err}"))
    })?;
    RegistryConfig::from_toml_str(&restored_toml).map_err(|err| {
        CliError::Validation(format!(
            "restored Global Registry failed round-trip TOML validation: {err}"
        ))
    })?;
    Ok((restored, restored_toml))
}

/// Lexically normalizes a path by removing `.` segments and resolving `..` segments without
/// requiring the target path to already exist on disk.
fn lexically_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_)) | None
                ) {
                    out.pop();
                }
            }
            Component::Normal(c) => out.push(c),
        }
    }
    out
}

/// Resolves an output directory path against the current working directory once, normalizes
/// `.` and `..` segments, rejects bare `/` and symlinks, and returns an absolute [`PathBuf`].
pub fn resolve_absolute_output_dir(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(CliError::Validation(
            "--output-dir must not be empty".into(),
        ));
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let normalized = lexically_normalize_path(&abs);
    if normalized == Path::new("/") || normalized.as_os_str().is_empty() {
        return Err(CliError::Validation(
            "refusing to use filesystem root '/' as RSI output directory".into(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(&normalized)
        && meta.file_type().is_symlink()
    {
        return Err(CliError::Validation(format!(
            "refusing to use symlinked path '{}' as RSI output directory",
            normalized.display()
        )));
    }
    Ok(normalized)
}

/// Escapes a value as a POSIX single-quoted string literal (`'...'`), rejecting control newlines/NUL.
pub fn shell_single_quote(value: &str) -> Result<String> {
    if value.contains('\0') || value.contains('\n') || value.contains('\r') {
        return Err(CliError::Validation(
            "environment variable value must not contain NUL or newline characters".into(),
        ));
    }
    Ok(format!("'{}'", value.replace('\'', "'\"'\"'")))
}

pub fn render_rsi_env_file(
    pdp_url: &str,
    workspace_id: &str,
    output_dir: &Path,
    minted_keys: &[(&str, &str)],
    custom_dirs: &RsiDirOverrides,
) -> Result<String> {
    let key_map: BTreeMap<&str, &str> = minted_keys.iter().copied().collect();
    let mut lines = vec![
        "# Generated by `grimsel rsi init`. Keep file permissions at 0600.".to_string(),
        format!("export GRIMSEL_URL={}", shell_single_quote(pdp_url)?),
        format!("export GRIMSEL_PDP_URL={}", shell_single_quote(pdp_url)?),
        format!(
            "export GRIMSEL_WORKSPACE_ID={}",
            shell_single_quote(workspace_id)?
        ),
        format!(
            "export GRIMSEL_GROUP_ID={}",
            shell_single_quote(workspace_id)?
        ),
    ];

    for spec in RSI_KEY_SPECS {
        let secret = key_map.get(spec.env_var).ok_or_else(|| {
            CliError::Validation(format!(
                "missing minted secret for required env var {}",
                spec.env_var
            ))
        })?;
        lines.push(format!(
            "export {}={}",
            spec.env_var,
            shell_single_quote(secret)?
        ));
    }

    lines.push(format!(
        "export INFERRSI_LIFECYCLE_HOOK={}",
        shell_single_quote(INFERRSI_LIFECYCLE_HOOK_VALUE)?
    ));
    lines.push(format!(
        "export INFERRSI_CONFINEMENT_BACKEND={}",
        shell_single_quote(INFERRSI_CONFINEMENT_BACKEND_VALUE)?
    ));
    lines.push(format!(
        "export GRIMSEL_INFERRSI_TEMPLATE_DIR={}",
        shell_single_quote(&output_dir.to_string_lossy())?
    ));
    for (var, val) in custom_dir_env_exports(custom_dirs) {
        lines.push(format!("export {var}={}", shell_single_quote(val)?));
    }
    lines.push(String::new());
    Ok(lines.join("\n"))
}

fn custom_dir_env_exports(custom_dirs: &RsiDirOverrides) -> Vec<(&'static str, &str)> {
    let mut exports = Vec::new();
    if let Some(ref d) = custom_dirs.target_dir {
        exports.push(("GRIMSEL_RSI_TARGET_DIR", d.as_str()));
    }
    if let Some(ref d) = custom_dirs.candidates_dir {
        exports.push(("GRIMSEL_RSI_CANDIDATES_DIR", d.as_str()));
    }
    if let Some(ref d) = custom_dirs.harness_dir {
        exports.push(("GRIMSEL_RSI_HARNESS_DIR", d.as_str()));
    }
    if let Some(ref d) = custom_dirs.knowledge_dir {
        exports.push(("GRIMSEL_RSI_KNOWLEDGE_DIR", d.as_str()));
    }
    if let Some(ref d) = custom_dirs.delivery_dir {
        exports.push(("GRIMSEL_RSI_DELIVERY_DIR", d.as_str()));
    }
    if let Some(ref d) = custom_dirs.private_dir {
        exports.push(("GRIMSEL_RSI_PRIVATE_DIR", d.as_str()));
    }
    exports
}

fn render_offline_env_example(
    pdp_url: &str,
    workspace_id: &str,
    output_dir: &Path,
    custom_dirs: &RsiDirOverrides,
) -> Result<String> {
    let mut lines = vec![
        "# Offline placeholder generated by `grimsel rsi init --offline`.".to_string(),
        "# No live Agent Keys were minted. Re-run `grimsel rsi init --force` against a running".to_string(),
        "# Grimsel PDP to apply policies and generate a 0600 `rsi.env` file with scoped keys.".to_string(),
        format!("# export GRIMSEL_URL={}", shell_single_quote(pdp_url)?),
        format!("# export GRIMSEL_PDP_URL={}", shell_single_quote(pdp_url)?),
        format!(
            "# export GRIMSEL_WORKSPACE_ID={}",
            shell_single_quote(workspace_id)?
        ),
        format!(
            "# export GRIMSEL_GROUP_ID={}",
            shell_single_quote(workspace_id)?
        ),
    ];
    for spec in RSI_KEY_SPECS {
        lines.push(format!(
            "# export {}='<minted-by-grimsel-rsi-init>'",
            spec.env_var
        ));
    }
    lines.push(format!(
        "# export INFERRSI_LIFECYCLE_HOOK={}",
        shell_single_quote(INFERRSI_LIFECYCLE_HOOK_VALUE)?
    ));
    lines.push(format!(
        "# export INFERRSI_CONFINEMENT_BACKEND={}",
        shell_single_quote(INFERRSI_CONFINEMENT_BACKEND_VALUE)?
    ));
    lines.push(format!(
        "# export GRIMSEL_INFERRSI_TEMPLATE_DIR={}",
        shell_single_quote(&output_dir.to_string_lossy())?
    ));
    for (var, val) in custom_dir_env_exports(custom_dirs) {
        lines.push(format!("# export {var}={}", shell_single_quote(val)?));
    }
    lines.push(String::new());
    Ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// PDP URL resolution & HTTP helpers
// ---------------------------------------------------------------------------

pub fn resolve_rsi_pdp_url(
    cli_url: Option<&str>,
    workspace_url: Option<&str>,
    layout: &HomeLayout,
) -> Result<String> {
    resolve_rsi_pdp_url_with_env(cli_url, workspace_url, layout, |k| std::env::var(k).ok())
}

pub fn resolve_rsi_pdp_url_with_env<F>(
    cli_url: Option<&str>,
    workspace_url: Option<&str>,
    layout: &HomeLayout,
    get_env: F,
) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    let clean = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    let state_grimsel_url = OwnershipState::load(layout)
        .ok()
        .and_then(|s| s.grimsel)
        .and_then(|g| {
            let trimmed = g.dbox_url.trim();
            if !trimmed.is_empty() {
                Some(trimmed.to_string())
            } else if g.grimsel_port > 0 {
                Some(format!("http://127.0.0.1:{}", g.grimsel_port))
            } else {
                None
            }
        });

    let candidate = clean(cli_url)
        .or_else(|| clean(get_env(ENV_GRIMSEL_URL).as_deref()))
        .or_else(|| clean(get_env(ENV_GRIMSEL_SERVER_URL).as_deref()))
        .or_else(|| clean(get_env(ENV_GRIMSEL_PDP_URL).as_deref()))
        .or_else(|| clean(get_env(ENV_DBOX_PDP_URL).as_deref()))
        .or_else(|| clean(workspace_url))
        .or(state_grimsel_url)
        .unwrap_or_else(|| DEFAULT_PDP_URL.to_string());

    normalize_pdp_base_url(&candidate)
}

fn normalize_pdp_base_url(raw: &str) -> Result<String> {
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

fn build_pdp_endpoint(base_url: &str, segments: &[&str]) -> Result<String> {
    let mut url = Url::parse(base_url)
        .map_err(|err| CliError::Validation(format!("invalid PDP URL '{base_url}': {err}")))?;
    {
        let mut path_segments = url
            .path_segments_mut()
            .map_err(|()| CliError::Validation(format!("PDP URL cannot be a base: {base_url}")))?;
        path_segments.pop_if_empty();
        path_segments.extend(segments);
    }
    Ok(url.into())
}

fn decode_pdp_json<T: for<'de> Deserialize<'de>>(resp: HttpResponse) -> Result<T> {
    if !resp.is_success() {
        return Err(map_pdp_http_error(&resp));
    }
    serde_json::from_str::<T>(&resp.body).map_err(|err| {
        CliError::Http(format!(
            "failed to decode PDP JSON response (HTTP {}): {err}",
            resp.status
        ))
    })
}

fn map_pdp_http_error(resp: &HttpResponse) -> CliError {
    if let Ok(env) = serde_json::from_str::<ApiError>(&resp.body) {
        let mut msg = format!(
            "HTTP {} ({}): {}",
            resp.status, env.error.code, env.error.message
        );
        if !env.error.details.is_empty() {
            msg.push_str(": ");
            msg.push_str(&env.error.details.join("; "));
        }
        if resp.status == 404 || env.error.code == "NOT_FOUND" {
            return CliError::NotFound(msg);
        }
        return CliError::Http(msg);
    }
    let snippet: String = resp.body.trim().chars().take(240).collect();
    let msg = if snippet.is_empty() {
        format!("HTTP {}", resp.status)
    } else {
        format!("HTTP {}: {snippet}", resp.status)
    };
    if resp.status == 404 {
        CliError::NotFound(msg)
    } else {
        CliError::Http(msg)
    }
}

fn fetch_pdp_health(client: &dyn HttpClient, base_url: &str) -> Result<HealthResponse> {
    let url = build_pdp_endpoint(base_url, &["v1", "health"])?;
    let resp = client.get(&url, None)?;
    decode_pdp_json(resp)
}

fn put_registry_toml(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    registry_toml: &str,
    expected_generation: Option<u64>,
    comment: &str,
) -> Result<PutRegistryResponse> {
    let req = PutRegistryRequest {
        registry: None,
        toml: Some(registry_toml.to_string()),
        expected_generation,
        author: Some("grimsel-rsi".to_string()),
        comment: Some(comment.to_string()),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_pdp_endpoint(&target.base_url, &["v1", "registry"])?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_pdp_json(resp)
}

fn put_policy_document_source(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    spec: RsiPolicyDocSpec,
    source: &str,
    expected_generation: Option<u64>,
    comment: &str,
) -> Result<PutPolicyDocumentResponse> {
    let req = UpsertPolicyDocumentRequest {
        layer: spec.layer,
        description: Some(spec.description.to_string()),
        enabled: true,
        priority: spec.priority,
        source: source.to_string(),
        bindings: PolicyBindings {
            roles: spec.roles.iter().map(|r| (*r).to_string()).collect(),
            workspaces: Vec::new(),
            resource_tags: Vec::new(),
        },
        expected_generation,
        author: Some("grimsel-rsi".to_string()),
        comment: Some(comment.to_string()),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_pdp_endpoint(&target.base_url, &["v1", "policies", "documents", spec.doc_id])?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_pdp_json(resp)
}

// ---------------------------------------------------------------------------
// Optional formal preflight via grimsel-analyzer
// ---------------------------------------------------------------------------

struct TempDirGuard {
    path: PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub(crate) fn resolve_analyzer_binary(
    runner: &dyn CommandRunner,
    explicit: Option<&Path>,
) -> Result<Option<String>> {
    if let Some(bin_path) = explicit {
        let raw = bin_path.to_string_lossy();
        if raw.trim().is_empty() {
            return Err(CliError::Validation(
                "--analyzer-bin path must not be empty".into(),
            ));
        }
        let has_sep = raw.contains('/') || raw.contains('\\');
        if has_sep {
            if !is_executable_file(bin_path) {
                return Err(CliError::Preflight(format!(
                    "specified --analyzer-bin '{}' is missing or not executable",
                    bin_path.display()
                )));
            }
            return Ok(Some(raw.into_owned()));
        }
        if !runner.command_exists(&raw) {
            return Err(CliError::Preflight(format!(
                "specified --analyzer-bin '{raw}' was not found in PATH"
            )));
        }
        return Ok(Some(raw.into_owned()));
    }

    if runner.command_exists("grimsel-analyzer") {
        return Ok(Some("grimsel-analyzer".to_string()));
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("grimsel-analyzer");
        if is_executable_file(&sibling) {
            return Ok(Some(sibling.to_string_lossy().into_owned()));
        }
    }

    Ok(None)
}

fn run_analyzer_preflight_sources(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    registry_toml: &str,
    assembled_policy: &str,
    explicit_bin: Option<&Path>,
    skip_analyzer: bool,
    notes: &mut Vec<String>,
) -> Result<AnalyzerPreflightStatus> {
    if skip_analyzer {
        notes.push("Formal grimsel-analyzer preflight skipped via --skip-analyzer.".to_string());
        return Ok(AnalyzerPreflightStatus::SkippedByFlag);
    }

    let Some(analyzer_bin) = resolve_analyzer_binary(runner, explicit_bin)? else {
        notes.push(
            "grimsel-analyzer was not found in PATH; formal validate and perimeter preflight was skipped (install grimsel-analyzer or pass --analyzer-bin <path> to enable)."
                .to_string(),
        );
        return Ok(AnalyzerPreflightStatus::SkippedNotFound);
    };

    layout.ensure_root()?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stage_dir = layout
        .root()
        .join(format!(".rsi-preflight-{}-{nanos}", std::process::id()));
    ensure_dir(&stage_dir, Some(0o700))?;
    let _guard = TempDirGuard {
        path: stage_dir.clone(),
    };

    let stage_registry = stage_dir.join("registry.toml");
    let stage_policy = stage_dir.join("assembled.dw");
    write_atomic(&stage_registry, registry_toml.as_bytes(), Some(0o600))?;
    write_atomic(&stage_policy, assembled_policy.as_bytes(), Some(0o600))?;

    let reg_s = stage_registry.to_string_lossy().into_owned();
    let pol_s = stage_policy.to_string_lossy().into_owned();

    let validate_args = [
        "validate",
        "--grimsel-schema",
        "--registry",
        reg_s.as_str(),
        "--policy",
        pol_s.as_str(),
    ];
    let val_out = runner.run(&analyzer_bin, &validate_args, &[], None)?;
    if !val_out.success() {
        return Err(CliError::Preflight(format!(
            "grimsel-analyzer validate failed (exit {:?}) before mutating PDP:\nstdout: {}\nstderr: {}",
            val_out.status_code,
            val_out.stdout.trim(),
            val_out.stderr.trim()
        )));
    }

    let perimeter_args = [
        "perimeter",
        "--grimsel-schema",
        "--preset",
        "grimsel-standard",
        "--registry",
        reg_s.as_str(),
        "--policy",
        pol_s.as_str(),
    ];
    let per_out = runner.run(&analyzer_bin, &perimeter_args, &[], None)?;
    if !per_out.success() {
        return Err(CliError::Preflight(format!(
            "grimsel-analyzer perimeter failed (exit {:?}) before mutating PDP:\nstdout: {}\nstderr: {}",
            per_out.status_code,
            per_out.stdout.trim(),
            per_out.stderr.trim()
        )));
    }

    Ok(AnalyzerPreflightStatus::Passed)
}

fn assemble_effective_live_policy_source(
    retained_non_rsi_docs: &[PolicyDocumentDetail],
    planned_rsi_docs: &[(RsiPolicyDocSpec, String)],
) -> String {
    let mut entries: Vec<(PolicyLayer, i32, &str, &str)> = Vec::new();
    for doc in retained_non_rsi_docs {
        entries.push((doc.layer, doc.priority, doc.id.as_str(), doc.source.as_str()));
    }
    for (spec, src) in planned_rsi_docs {
        entries.push((spec.layer, spec.priority, spec.doc_id, src.as_str()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(b.2)));

    let mut out = String::new();
    for (idx, (layer, priority, id, src)) in entries.iter().enumerate() {
        if idx > 0 {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
        out.push_str(&format!(
            "// === policy-document: {id} (layer={}, priority={priority}) ===\n",
            layer.as_str()
        ));
        out.push_str(src);
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------------------
// Managed file materialization & safe cleanup
// ---------------------------------------------------------------------------

fn managed_file_paths(output_dir: &Path) -> Vec<PathBuf> {
    let mut paths = vec![
        output_dir.join("registry.toml"),
        output_dir.join("box.rsi.toml"),
        output_dir.join(RSI_ENV_FILENAME),
        output_dir.join(RSI_OFFLINE_ENV_EXAMPLE_FILENAME),
    ];
    for name in RSI_POLICY_FILENAMES {
        paths.push(output_dir.join("policies").join(name));
    }
    // Keep the managed workspace marker last so partial file deletion never orphans ownership proof.
    paths.push(output_dir.join(RSI_MANAGED_MARKER_FILENAME));
    paths
}

fn check_overwrite_allowed(output_dir: &Path, force: bool) -> Result<()> {
    if force {
        return Ok(());
    }
    let existing: Vec<String> = managed_file_paths(output_dir)
        .into_iter()
        .filter(|p| p.exists() || p.symlink_metadata().is_ok())
        .map(|p| p.display().to_string())
        .collect();
    if !existing.is_empty() {
        return Err(CliError::Validation(format!(
            "RSI files already exist in '{}' ({}); pass --force to overwrite",
            output_dir.display(),
            existing.join(", ")
        )));
    }
    Ok(())
}

fn materialize_templates(
    output_dir: &Path,
    workspace_id: &str,
    rendered: &RenderedRsiBundle,
) -> Result<(PathBuf, PathBuf, Vec<PathBuf>)> {
    ensure_dir(output_dir, Some(0o700))?;
    let policies_dir = output_dir.join("policies");
    ensure_dir(&policies_dir, Some(0o700))?;

    let registry_path = output_dir.join("registry.toml");
    let box_template_path = output_dir.join("box.rsi.toml");
    write_atomic(&registry_path, rendered.registry_toml.as_bytes(), Some(0o644))?;
    write_atomic(&box_template_path, rendered.box_toml.as_bytes(), Some(0o644))?;

    let mut policy_paths = Vec::with_capacity(4);
    for (spec, src) in rendered.policy_entries() {
        let path = policies_dir.join(spec.filename);
        write_atomic(&path, src.as_bytes(), Some(0o644))?;
        policy_paths.push(path);
    }

    let marker_path = output_dir.join(RSI_MANAGED_MARKER_FILENAME);
    let marker_body = format!("workspace={workspace_id}\n");
    write_atomic(&marker_path, marker_body.as_bytes(), Some(0o644))?;

    Ok((registry_path, box_template_path, policy_paths))
}

fn read_managed_marker_workspace(marker_path: &Path) -> std::result::Result<String, String> {
    let meta = fs::symlink_metadata(marker_path).map_err(|err| {
        format!(
            "missing required managed workspace marker '{}': {err}",
            marker_path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing to trust non-regular managed marker '{}'",
            marker_path.display()
        ));
    }
    let raw = fs::read_to_string(marker_path).map_err(|err| {
        format!(
            "failed reading managed workspace marker '{}': {err}",
            marker_path.display()
        )
    })?;
    for line in raw.lines() {
        if let Some(ws) = line.trim().strip_prefix("workspace=") {
            let trimmed = ws.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }
    Err(format!(
        "managed workspace marker '{}' does not contain a valid `workspace=<id>` entry",
        marker_path.display()
    ))
}

fn verify_safe_managed_output_dir(
    layout: &HomeLayout,
    ws: &RsiWorkspaceState,
) -> std::result::Result<(), String> {
    let dir = &ws.output_dir;
    if dir.as_os_str().is_empty() || dir == Path::new("/") {
        return Err(format!(
            "refusing to remove files from unsafe output_dir '{}'",
            dir.display()
        ));
    }
    if dir == layout.root() {
        return Err(format!(
            "refusing to remove files from Grimsel home root '{}'",
            dir.display()
        ));
    }
    let meta = fs::symlink_metadata(dir).map_err(|err| {
        format!(
            "managed output directory '{}' could not be located ({err}); pass --keep-files if those files were already removed manually",
            dir.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to remove files through symlinked output_dir '{}'",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "output_dir '{}' is not a directory",
            dir.display()
        ));
    }

    let custom_paths: [Option<&str>; 6] = [
        ws.custom_dirs.target_dir.as_deref(),
        ws.custom_dirs.candidates_dir.as_deref(),
        ws.custom_dirs.harness_dir.as_deref(),
        ws.custom_dirs.knowledge_dir.as_deref(),
        ws.custom_dirs.delivery_dir.as_deref(),
        ws.custom_dirs.private_dir.as_deref(),
    ];
    let canon_out = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
    for custom in custom_paths.into_iter().flatten() {
        let custom_path = Path::new(custom);
        if custom_path == dir || custom_path == canon_out {
            return Err(format!(
                "refusing to remove files because output_dir '{}' matches user workspace directory '{custom}'",
                dir.display()
            ));
        }
        if let Ok(canon_custom) = fs::canonicalize(custom_path)
            && canon_custom == canon_out
        {
            return Err(format!(
                "refusing to remove files because output_dir '{}' resolves to user workspace directory '{custom}'",
                dir.display()
            ));
        }
    }

    let marker_path = dir.join(RSI_MANAGED_MARKER_FILENAME);
    let marker_ws = read_managed_marker_workspace(&marker_path).map_err(|reason| {
        format!(
            "refusing to remove files from '{}' because ownership could not be verified ({reason}); pass --keep-files to preserve files and clear state",
            dir.display()
        )
    })?;
    if marker_ws != ws.workspace_id {
        return Err(format!(
            "refusing to remove files from '{}' because '{}' belongs to workspace '{marker_ws}', not '{}'",
            dir.display(),
            RSI_MANAGED_MARKER_FILENAME,
            ws.workspace_id
        ));
    }

    Ok(())
}

fn remove_regular_managed_file(path: &Path) -> Result<bool> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(false);
    }
    fs::remove_file(path)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Live policy planning, snapshot fetching, and compensating rollback
// ---------------------------------------------------------------------------

struct LiveServerSnapshot {
    generation: u64,
    registry: RegistryConfig,
    raw_registry_toml: String,
    existing_doc_ids: BTreeSet<String>,
    enabled_non_rsi_docs: Vec<PolicyDocumentDetail>,
    prior_rsi_docs: BTreeMap<String, PolicyDocumentDetail>,
}

fn fetch_live_server_snapshot(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
) -> Result<LiveServerSnapshot> {
    let reg_resp = registry_get(client, target)?;
    let docs_resp = policy_list(client, target)?;
    if reg_resp.generation != docs_resp.generation {
        return Err(CliError::Http(format!(
            "concurrent PDP generation change during snapshot (registry generation {}, policies generation {}); retry `grimsel rsi init`",
            reg_resp.generation, docs_resp.generation
        )));
    }

    let raw_registry_toml = if !reg_resp.toml.trim().is_empty() {
        reg_resp.toml
    } else {
        reg_resp.registry.to_toml_string().map_err(|err| {
            CliError::Validation(format!("failed serializing live server registry snapshot: {err}"))
        })?
    };

    let mut existing_doc_ids = BTreeSet::new();
    let mut enabled_non_rsi_docs = Vec::new();
    let mut prior_rsi_docs = BTreeMap::new();

    for summary in &docs_resp.documents {
        existing_doc_ids.insert(summary.id.clone());
        if is_rsi_policy_doc_id(&summary.id) {
            let detail = policy_get(client, target, &summary.id)?;
            prior_rsi_docs.insert(summary.id.clone(), detail);
        } else if summary.enabled {
            let detail = policy_get(client, target, &summary.id)?;
            enabled_non_rsi_docs.push(detail);
        }
    }

    Ok(LiveServerSnapshot {
        generation: reg_resp.generation,
        registry: reg_resp.registry,
        raw_registry_toml,
        existing_doc_ids,
        enabled_non_rsi_docs,
        prior_rsi_docs,
    })
}

fn collect_rule_ids_for_doc(doc: &PolicyDocumentDetail) -> BTreeSet<String> {
    let mut ids = extract_dogwood_rule_ids(&doc.source);
    for r in &doc.rules {
        if !r.id.is_empty() {
            ids.insert(r.id.clone());
        }
    }
    ids
}

struct PlannedPolicies {
    rsi_docs: Vec<(RsiPolicyDocSpec, String)>,
    docs_to_disable: Vec<String>,
    effective_assembled_source: String,
    omitted_guardrail_ids: Vec<String>,
}

fn plan_live_policy_documents(
    snapshot: &LiveServerSnapshot,
    pdp_bundle: &RenderedRsiBundle,
    existing_baseline: Option<&RsiPdpBaseline>,
    replace_model: bool,
) -> Result<PlannedPolicies> {
    let prev_owned_docs: BTreeSet<&str> = existing_baseline
        .map(|b| b.owned_doc_ids.iter().map(String::as_str).collect())
        .unwrap_or_default();

    if !replace_model {
        for spec in RSI_POLICY_SPECS {
            if snapshot.existing_doc_ids.contains(spec.doc_id)
                && !prev_owned_docs.contains(spec.doc_id)
            {
                return Err(CliError::Validation(format!(
                    "policy document conflict: '{}' already exists on the PDP and is not owned by Grimsel RSI; remove/rename it or pass --replace-model",
                    spec.doc_id
                )));
            }
        }
    }

    let mut existing_non_rsi_rule_ids = BTreeSet::new();
    let mut non_rsi_doc_rules: Vec<(&PolicyDocumentDetail, BTreeSet<String>)> =
        Vec::with_capacity(snapshot.enabled_non_rsi_docs.len());
    for doc in &snapshot.enabled_non_rsi_docs {
        let ids = collect_rule_ids_for_doc(doc);
        existing_non_rsi_rule_ids.extend(ids.iter().cloned());
        non_rsi_doc_rules.push((doc, ids));
    }

    let mut rsi_docs: Vec<(RsiPolicyDocSpec, String)> = Vec::with_capacity(4);
    let mut docs_to_disable: Vec<String> = Vec::new();
    let mut omitted_guardrail_ids: Vec<String> = Vec::new();

    if replace_model {
        let mut all_rsi_rule_ids = BTreeSet::new();
        for (spec, src) in pdp_bundle.policy_entries() {
            all_rsi_rule_ids.extend(extract_dogwood_rule_ids(src));
            rsi_docs.push((spec, src.to_string()));
        }
        for (doc, doc_ids) in &non_rsi_doc_rules {
            if doc_ids.iter().any(|id| all_rsi_rule_ids.contains(id)) {
                docs_to_disable.push(doc.id.clone());
            }
        }
    } else {
        // Check non-guardrail RSI role documents for rule ID collisions before any write.
        for (spec, src) in pdp_bundle.policy_entries().into_iter().skip(1) {
            for rule_id in extract_dogwood_rule_ids(src) {
                if existing_non_rsi_rule_ids.contains(&rule_id) {
                    return Err(CliError::Validation(format!(
                        "policy rule ID conflict: RSI rule '{rule_id}' in '{}' already exists in an unrelated enabled PDP document; resolve the conflict or pass --replace-model",
                        spec.doc_id
                    )));
                }
            }
        }

        let (filtered_guardrails, omitted) = filter_guardrails_excluding_rule_ids(
            &pdp_bundle.guardrails_dw,
            &existing_non_rsi_rule_ids,
        )?;
        omitted_guardrail_ids = omitted;

        rsi_docs.push((RSI_POLICY_SPECS[0], filtered_guardrails));
        for (spec, src) in pdp_bundle.policy_entries().into_iter().skip(1) {
            rsi_docs.push((spec, src.to_string()));
        }
    }

    let disabled_set: BTreeSet<&str> = docs_to_disable.iter().map(String::as_str).collect();
    let retained_non_rsi: Vec<PolicyDocumentDetail> = snapshot
        .enabled_non_rsi_docs
        .iter()
        .filter(|d| !disabled_set.contains(d.id.as_str()))
        .cloned()
        .collect();
    let effective_assembled_source =
        assemble_effective_live_policy_source(&retained_non_rsi, &rsi_docs);

    Ok(PlannedPolicies {
        rsi_docs,
        docs_to_disable,
        effective_assembled_source,
        omitted_guardrail_ids,
    })
}

fn merge_unique_strings(existing: &[String], additional: &[String]) -> Vec<String> {
    let mut set: BTreeSet<String> = existing.iter().cloned().collect();
    set.extend(additional.iter().cloned());
    set.into_iter().collect()
}

struct InitMutationJournal {
    pre_call_registry_toml: String,
    registry_mutated: bool,
    created_doc_ids: Vec<String>,
    updated_prior_docs: Vec<PolicyDocumentDetail>,
    disabled_stock_doc_ids: Vec<String>,
    minted_key_ids: Vec<String>,
    written_env_file: Option<PathBuf>,
    staged_baseline_in_state: bool,
}

fn put_prior_policy_document_detail(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    doc: &PolicyDocumentDetail,
    expected_generation: Option<u64>,
    comment: &str,
) -> Result<PutPolicyDocumentResponse> {
    let req = UpsertPolicyDocumentRequest {
        layer: doc.layer,
        description: (!doc.description.is_empty()).then(|| doc.description.clone()),
        enabled: doc.enabled,
        priority: doc.priority,
        source: doc.source.clone(),
        bindings: doc.bindings.clone(),
        expected_generation,
        author: Some("grimsel-rsi".to_string()),
        comment: Some(comment.to_string()),
    };
    let body = serde_json::to_value(&req)?;
    let url = build_pdp_endpoint(&target.base_url, &["v1", "policies", "documents", &doc.id])?;
    let resp = client.put_json(&url, &body, target.bearer())?;
    decode_pdp_json(resp)
}

fn execute_init_rollback(
    journal: &InitMutationJournal,
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    layout: &HomeLayout,
    prior_state: &OwnershipState,
) -> Vec<String> {
    let mut rollback_errors = Vec::new();

    if let Some(ref env_path) = journal.written_env_file {
        let _ = remove_regular_managed_file(env_path);
    }

    for key_id in journal.minted_key_ids.iter().rev() {
        match key_revoke(client, target, key_id) {
            Ok(_) | Err(CliError::NotFound(_)) => {}
            Err(err) => rollback_errors.push(format!("revoke key '{key_id}': {err}")),
        }
    }

    let needs_model_rollback = journal.registry_mutated
        || !journal.created_doc_ids.is_empty()
        || !journal.updated_prior_docs.is_empty()
        || !journal.disabled_stock_doc_ids.is_empty();

    if needs_model_rollback {
        let mut current_gen = match fetch_pdp_health(client, &target.base_url) {
            Ok(h) => Some(h.generation),
            Err(err) => {
                rollback_errors.push(format!("fetch PDP generation for rollback: {err}"));
                None
            }
        };

        let rb_comment = "rollback failed `grimsel rsi init`";

        // 1. Delete newly created RSI docs first (frees rule IDs before re-enabling stock docs).
        for doc_id in journal.created_doc_ids.iter().rev() {
            match policy_delete(
                client,
                target,
                &PolicyDeleteOptions {
                    doc_id: doc_id.clone(),
                    expected_generation: current_gen,
                    author: Some("grimsel-rsi".to_string()),
                    comment: Some(rb_comment.to_string()),
                },
            ) {
                Ok(resp) => current_gen = Some(resp.generation),
                Err(CliError::NotFound(_)) => {}
                Err(err) => rollback_errors.push(format!("delete policy doc '{doc_id}': {err}")),
            }
        }

        // 2. Restore any previously existing RSI docs to their pre-call versions.
        for prior_doc in journal.updated_prior_docs.iter().rev() {
            match put_prior_policy_document_detail(
                client,
                target,
                prior_doc,
                current_gen,
                rb_comment,
            ) {
                Ok(resp) => current_gen = Some(resp.generation),
                Err(err) => rollback_errors.push(format!(
                    "restore prior policy doc '{}': {err}",
                    prior_doc.id
                )),
            }
        }

        // 3. Re-enable any stock docs disabled during this call.
        for stock_id in journal.disabled_stock_doc_ids.iter().rev() {
            match policy_toggle(
                client,
                target,
                &PolicyToggleOptions {
                    doc_id: stock_id.clone(),
                    enabled: true,
                    expected_generation: current_gen,
                    author: Some("grimsel-rsi".to_string()),
                    comment: Some(rb_comment.to_string()),
                },
            ) {
                Ok(resp) => current_gen = Some(resp.generation),
                Err(CliError::NotFound(_)) => {}
                Err(err) => {
                    rollback_errors.push(format!("re-enable stock policy doc '{stock_id}': {err}"))
                }
            }
        }

        // 4. Restore the pre-call registry snapshot.
        if journal.registry_mutated {
            match put_registry_toml(
                client,
                target,
                &journal.pre_call_registry_toml,
                current_gen,
                rb_comment,
            ) {
                Ok(_) => {}
                Err(err) => rollback_errors.push(format!("restore prior registry: {err}")),
            }
        }
    }

    if journal.staged_baseline_in_state && rollback_errors.is_empty() {
        let _ = prior_state.save(layout);
    }

    rollback_errors
}

// ---------------------------------------------------------------------------
// Core subcommands: init, status, detach
// ---------------------------------------------------------------------------

pub fn run_rsi_init(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    opts: &RsiInitOptions,
) -> Result<RsiInitReport> {
    run_rsi_init_with_env(layout, runner, client, opts, |k| std::env::var(k).ok())
}

pub fn run_rsi_init_with_env<F>(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    opts: &RsiInitOptions,
    get_env: F,
) -> Result<RsiInitReport>
where
    F: Fn(&str) -> Option<String>,
{
    run_rsi_init_with_hooks(layout, runner, client, opts, get_env, |l, s| s.save(l))
}

fn run_rsi_init_with_hooks<F, S>(
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
    opts: &RsiInitOptions,
    get_env: F,
    save_state: S,
) -> Result<RsiInitReport>
where
    F: Fn(&str) -> Option<String>,
    S: Fn(&HomeLayout, &OwnershipState) -> Result<()>,
{
    let workspace_id = validate_workspace_id(&opts.workspace)?;
    let sanitized_ws = sanitize_workspace_dir_name(&workspace_id)?;

    if let Some(0) = opts.ttl_secs {
        return Err(CliError::Validation(
            "--ttl-secs must be greater than 0".into(),
        ));
    }
    let effective_ttl = opts.ttl_secs.or(Some(DEFAULT_RSI_TTL_SECS));

    let local_rendered = render_rsi_bundle(&opts.custom_dirs)?;
    let pdp_url = resolve_rsi_pdp_url_with_env(opts.pdp_url.as_deref(), None, layout, &get_env)?;
    let raw_output_dir = opts
        .output_dir
        .clone()
        .unwrap_or_else(|| layout.rsi_workspace_dir(&sanitized_ws));
    let output_dir = resolve_absolute_output_dir(&raw_output_dir)?;

    let prior_state = OwnershipState::load(layout)?;
    let existing_ws = prior_state
        .rsi
        .as_ref()
        .and_then(|r| r.workspaces.get(&workspace_id))
        .cloned();
    let existing_is_live = existing_ws
        .as_ref()
        .is_some_and(|w| !w.offline || !w.keys.is_empty() || w.pending_cleanup);

    let mut notes = Vec::new();

    if opts.offline {
        if let Some(ref live_ws) = existing_ws
            && existing_is_live
            && output_dir == live_ws.output_dir
        {
            return Err(CliError::Validation(format!(
                "workspace '{workspace_id}' is currently active against live PDP '{}' with {} tracked key(s); refusing to overwrite its live output directory '{}' in --offline mode (run `grimsel rsi detach --workspace {workspace_id}` first, or pass a separate --output-dir to render offline templates without disturbing live tracking state)",
                live_ws.pdp_url,
                live_ws.keys.len(),
                live_ws.output_dir.display()
            )));
        }

        check_overwrite_allowed(&output_dir, opts.force)?;

        let analyzer_status = run_analyzer_preflight_sources(
            layout,
            runner,
            &local_rendered.registry_toml,
            &local_rendered.assembled_policy_source(),
            opts.analyzer_bin.as_deref(),
            opts.skip_analyzer,
            &mut notes,
        )?;

        let (registry_path, box_template_path, policy_paths) =
            materialize_templates(&output_dir, &workspace_id, &local_rendered)?;
        let example_path = output_dir.join(RSI_OFFLINE_ENV_EXAMPLE_FILENAME);
        let example_body = render_offline_env_example(
            &pdp_url,
            &workspace_id,
            &output_dir,
            &local_rendered.custom_dirs,
        )?;
        write_atomic(&example_path, example_body.as_bytes(), Some(0o644))?;

        let mut next_state = prior_state.clone();
        if existing_is_live {
            if let Some(rsi) = next_state.rsi.as_mut()
                && let Some(live_ws) = rsi.workspaces.get_mut(&workspace_id)
            {
                live_ws.last_offline_render_dir = Some(output_dir.clone());
            }
            notes.push(format!(
                "Offline mode: rendered standalone templates into separate directory '{}' while preserving existing live PDP tracking state and Agent Keys for workspace '{workspace_id}'.",
                output_dir.display()
            ));
        } else {
            notes.push(format!(
                "Offline mode: materialized templates in '{}' without contacting dbox-server or minting Agent Keys. Re-run `grimsel rsi init --force` against a running PDP to apply policies and write `{}`.",
                output_dir.display(),
                output_dir.join(RSI_ENV_FILENAME).display()
            ));
            let ws_state = RsiWorkspaceState {
                workspace_id: workspace_id.clone(),
                output_dir: output_dir.clone(),
                pdp_url: pdp_url.clone(),
                offline: true,
                custom_dirs: local_rendered.custom_dirs.clone(),
                generation: None,
                model_hash: None,
                policy_hash: None,
                registry_hash: None,
                policy_doc_ids: Vec::new(),
                keys: Vec::new(),
                env_file: None,
                pending_cleanup: false,
                pending_remote_model_cleanup: false,
                local_files_cleaned: false,
                last_cleanup_error: None,
                last_offline_render_dir: None,
                initialized_at: now_unix_secs(),
            };
            let rsi = next_state.rsi.get_or_insert_with(RsiState::default);
            rsi.active_workspace = Some(workspace_id.clone());
            rsi.workspaces.insert(workspace_id.clone(), ws_state);
        }
        save_state(layout, &next_state)?;

        return Ok(RsiInitReport {
            workspace_id,
            pdp_url,
            offline: true,
            output_dir,
            registry_path,
            box_template_path,
            policy_paths,
            env_file: None,
            offline_env_example: Some(example_path),
            custom_dirs: local_rendered.custom_dirs,
            analyzer_status,
            generation: None,
            model_hash: None,
            policy_hash: None,
            registry_hash: None,
            applied_policy_docs: Vec::new(),
            keys: Vec::new(),
            notes,
        });
    }

    // Live PDP onboarding: validate overwrite and explicit --analyzer-bin before contacting PDP.
    check_overwrite_allowed(&output_dir, opts.force)?;
    if !opts.skip_analyzer {
        let _ = resolve_analyzer_binary(runner, opts.analyzer_bin.as_deref())?;
    }

    let health = fetch_pdp_health(client, &pdp_url)?;
    if health.status != "ok" || health.poisoned {
        return Err(CliError::Preflight(format!(
            "Grimsel PDP at {pdp_url} is not ready (status='{}', poisoned={})",
            health.status, health.poisoned
        )));
    }

    let admin_key = resolve_admin_token_with_env(opts.admin_key.as_deref(), layout, &get_env)
        .ok_or_else(|| {
            CliError::Preflight(
                "live `grimsel rsi init` requires an Admin Key; pass --admin-key, set GRIMSEL_ADMIN_KEY / DBOX_ADMIN_TOKEN, or initialize local Grimsel credentials"
                    .into(),
            )
        })?;
    let target = GovernanceTarget {
        base_url: pdp_url.clone(),
        admin_token: Some(admin_key),
    };

    // Snapshot current live server registry & policies BEFORE any write.
    let snapshot = fetch_live_server_snapshot(client, &target)?;

    let existing_baseline = prior_state
        .rsi
        .as_ref()
        .and_then(|r| r.pdp_baselines.get(&pdp_url))
        .cloned();

    // Compute merged union of custom dirs across all active live workspaces on this PDP + this workspace.
    let mut merged_dirs = RsiMergedDirs::default();
    if let Some(ref rsi) = prior_state.rsi {
        for other_ws in rsi.workspaces.values() {
            if other_ws.workspace_id != workspace_id
                && !other_ws.offline
                && other_ws.pdp_url == pdp_url
            {
                merged_dirs.merge_overrides(&other_ws.custom_dirs);
            }
        }
    }
    merged_dirs.merge_overrides(&local_rendered.custom_dirs);
    let pdp_bundle = render_rsi_bundle_from_merged(&merged_dirs, local_rendered.custom_dirs.clone())?;

    let pdp_rsi_reg = RegistryConfig::from_toml_str(&pdp_bundle.registry_toml).map_err(|err| {
        CliError::Validation(format!("rendered RSI registry is invalid: {err}"))
    })?;

    let reg_plan = plan_registry_merge(
        &snapshot.registry,
        &pdp_rsi_reg,
        existing_baseline.as_ref(),
        opts.replace_model,
    )?;

    let policy_plan = plan_live_policy_documents(
        &snapshot,
        &pdp_bundle,
        existing_baseline.as_ref(),
        opts.replace_model,
    )?;

    if !policy_plan.omitted_guardrail_ids.is_empty() {
        notes.push(format!(
            "Coexisting with existing global guardrails on PDP; uploaded RSI-specific rules in 'rsi-guardrails' (preserved {} overlapping baseline rule(s) already active on the PDP).",
            policy_plan.omitted_guardrail_ids.len()
        ));
    }

    // Run formal grimsel-analyzer preflight against the EFFECTIVE LIVE BUNDLE (retained enabled
    // non-RSI documents + planned RSI documents + merged registry) BEFORE any server mutation.
    let analyzer_status = run_analyzer_preflight_sources(
        layout,
        runner,
        &reg_plan.merged_toml,
        &policy_plan.effective_assembled_source,
        opts.analyzer_bin.as_deref(),
        opts.skip_analyzer,
        &mut notes,
    )?;

    let planned_doc_ids: Vec<String> = policy_plan
        .rsi_docs
        .iter()
        .map(|(spec, _)| spec.doc_id.to_string())
        .collect();

    let updated_baseline = match existing_baseline {
        Some(prev) => RsiPdpBaseline {
            prior_registry_toml: prev.prior_registry_toml,
            prior_generation: prev.prior_generation,
            replace_model: prev.replace_model || opts.replace_model,
            owned_role_ids: merge_unique_strings(&prev.owned_role_ids, &reg_plan.owned_role_ids),
            owned_agent_ids: merge_unique_strings(&prev.owned_agent_ids, &reg_plan.owned_agent_ids),
            owned_resource_ids: merge_unique_strings(
                &prev.owned_resource_ids,
                &reg_plan.owned_resource_ids,
            ),
            owned_doc_ids: merge_unique_strings(&prev.owned_doc_ids, &planned_doc_ids),
            disabled_stock_doc_ids: merge_unique_strings(
                &prev.disabled_stock_doc_ids,
                &policy_plan.docs_to_disable,
            ),
        },
        None => RsiPdpBaseline {
            prior_registry_toml: snapshot.raw_registry_toml.clone(),
            prior_generation: Some(snapshot.generation),
            replace_model: opts.replace_model,
            owned_role_ids: reg_plan.owned_role_ids.clone(),
            owned_agent_ids: reg_plan.owned_agent_ids.clone(),
            owned_resource_ids: reg_plan.owned_resource_ids.clone(),
            owned_doc_ids: planned_doc_ids.clone(),
            disabled_stock_doc_ids: policy_plan.docs_to_disable.clone(),
        },
    };

    let mut journal = InitMutationJournal {
        pre_call_registry_toml: snapshot.raw_registry_toml.clone(),
        registry_mutated: false,
        created_doc_ids: Vec::new(),
        updated_prior_docs: Vec::new(),
        disabled_stock_doc_ids: Vec::new(),
        minted_key_ids: Vec::new(),
        written_env_file: None,
        staged_baseline_in_state: false,
    };

    // Stage the pre-mutation baseline in state.json BEFORE the first remote write so even a hard
    // crash mid-init preserves the pre-RSI snapshot.
    if prior_state
        .rsi
        .as_ref()
        .and_then(|r| r.pdp_baselines.get(&pdp_url))
        != Some(&updated_baseline)
    {
        let mut staged_state = prior_state.clone();
        let rsi = staged_state.rsi.get_or_insert_with(RsiState::default);
        rsi.pdp_baselines
            .insert(pdp_url.clone(), updated_baseline.clone());
        staged_state.save(layout)?;
        journal.staged_baseline_in_state = true;
    }

    let mut current_gen = snapshot.generation;
    let init_comment = format!("initialize InferRSI workspace '{workspace_id}'");
    let mut registry_hash: Option<String> = None;
    let mut model_hash: Option<String> = None;
    let mut policy_hash: Option<String> = None;
    let mut applied_policy_docs = Vec::with_capacity(4);
    let mut minted_meta: Vec<RsiKeyMetadata> = Vec::with_capacity(RSI_KEY_SPECS.len());
    let mut minted_secrets: Vec<(&'static str, String)> = Vec::with_capacity(RSI_KEY_SPECS.len());

    let apply_result: Result<(PathBuf, PathBuf, Vec<PathBuf>, PathBuf)> = (|| {
        // 1. Update Global Registry (additive merge by default, or full replacement with --replace-model).
        let reg_resp = put_registry_toml(
            client,
            &target,
            &reg_plan.merged_toml,
            Some(current_gen),
            &init_comment,
        )?;
        journal.registry_mutated = true;
        current_gen = reg_resp.generation;
        registry_hash = Some(reg_resp.registry_hash);
        if !reg_resp.model_hash.is_empty() {
            model_hash = Some(reg_resp.model_hash);
        }
        if !reg_resp.policy_hash.is_empty() {
            policy_hash = Some(reg_resp.policy_hash);
        }

        // 2. Only when --replace-model was explicitly requested, disable conflicting stock docs first.
        for stock_id in &policy_plan.docs_to_disable {
            let toggle_resp = policy_toggle(
                client,
                &target,
                &PolicyToggleOptions {
                    doc_id: stock_id.clone(),
                    enabled: false,
                    expected_generation: Some(current_gen),
                    author: Some("grimsel-rsi".to_string()),
                    comment: Some(format!(
                        "disable conflicting stock policy '{stock_id}' under --replace-model"
                    )),
                },
            )?;
            journal.disabled_stock_doc_ids.push(stock_id.clone());
            current_gen = toggle_resp.generation;
            notes.push(format!(
                "Disabled conflicting stock policy document '{stock_id}' under --replace-model (recorded for restoration on last detach)."
            ));
        }

        // 3. Upsert the 4 RSI policy documents with chained CAS generations.
        for (spec, src) in &policy_plan.rsi_docs {
            let resp = put_policy_document_source(
                client,
                &target,
                *spec,
                src,
                Some(current_gen),
                &init_comment,
            )?;
            if let Some(prior_doc) = snapshot.prior_rsi_docs.get(spec.doc_id) {
                journal.updated_prior_docs.push(prior_doc.clone());
            } else {
                journal.created_doc_ids.push(spec.doc_id.to_string());
            }
            current_gen = resp.generation;
            if !resp.policy_hash.is_empty() {
                policy_hash = Some(resp.policy_hash);
            }
            if !resp.model_hash.is_empty() {
                model_hash = Some(resp.model_hash);
            }
            applied_policy_docs.push(spec.doc_id.to_string());
        }

        // 4. Mint the 5 scoped role Agent Keys.
        for spec in RSI_KEY_SPECS {
            let created = key_create(
                client,
                &target,
                &KeyCreateOptions {
                    agent_id: spec.agent_id.to_string(),
                    workspace_id: workspace_id.clone(),
                    roles: vec![spec.role.to_string()],
                    require_delegation: spec.require_delegation,
                    ttl_secs: effective_ttl,
                    note: Some(format!("grimsel-rsi:{workspace_id}:{}", spec.role)),
                },
            )?;
            journal.minted_key_ids.push(created.key_id.clone());
            minted_meta.push(RsiKeyMetadata {
                env_var: spec.env_var.to_string(),
                key_id: created.key_id,
                agent_id: created.agent_id,
                role: spec.role.to_string(),
                require_delegation: created.require_delegation,
                expires_at_ns: created.expires_at_ns,
            });
            minted_secrets.push((spec.env_var, created.key));
        }

        // 5. Materialize local templates + 0600 rsi.env with absolute paths and custom dir exports.
        let (registry_path, box_template_path, policy_paths) =
            materialize_templates(&output_dir, &workspace_id, &local_rendered)?;

        let secret_refs: Vec<(&str, &str)> = minted_secrets
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();
        let env_contents = render_rsi_env_file(
            &pdp_url,
            &workspace_id,
            &output_dir,
            &secret_refs,
            &local_rendered.custom_dirs,
        )?;
        let env_path = output_dir.join(RSI_ENV_FILENAME);
        write_atomic(&env_path, env_contents.as_bytes(), Some(0o600))?;
        journal.written_env_file = Some(env_path.clone());

        // Clean up any offline placeholder from a previous `--offline` run.
        let _ = remove_regular_managed_file(&output_dir.join(RSI_OFFLINE_ENV_EXAMPLE_FILENAME));

        // 6. Save final state.json INSIDE the rollback boundary so state persistence failures
        //    also trigger full compensating rollback!
        let ws_state = RsiWorkspaceState {
            workspace_id: workspace_id.clone(),
            output_dir: output_dir.clone(),
            pdp_url: pdp_url.clone(),
            offline: false,
            custom_dirs: local_rendered.custom_dirs.clone(),
            generation: Some(current_gen),
            model_hash: model_hash.clone(),
            policy_hash: policy_hash.clone(),
            registry_hash: registry_hash.clone(),
            policy_doc_ids: applied_policy_docs.clone(),
            keys: minted_meta.clone(),
            env_file: Some(env_path.clone()),
            pending_cleanup: false,
            pending_remote_model_cleanup: false,
            local_files_cleaned: false,
            last_cleanup_error: None,
            last_offline_render_dir: existing_ws
                .as_ref()
                .and_then(|w| w.last_offline_render_dir.clone()),
            initialized_at: now_unix_secs(),
        };

        let mut final_state = prior_state.clone();
        let rsi = final_state.rsi.get_or_insert_with(RsiState::default);
        rsi.active_workspace = Some(workspace_id.clone());
        rsi.workspaces.insert(workspace_id.clone(), ws_state);
        rsi.pdp_baselines
            .insert(pdp_url.clone(), updated_baseline.clone());
        save_state(layout, &final_state)?;

        Ok((registry_path, box_template_path, policy_paths, env_path))
    })();

    let (registry_path, box_template_path, policy_paths, env_path) = match apply_result {
        Ok(paths) => paths,
        Err(err) => {
            let rb_errors =
                execute_init_rollback(&journal, client, &target, layout, &prior_state);
            if rb_errors.is_empty() {
                return Err(err);
            }
            return Err(CliError::Other(format!(
                "{err}; compensating rollback encountered errors: {}",
                rb_errors.join("; ")
            )));
        }
    };

    // If we replaced an earlier live onboarding of the same workspace (--force), best-effort revoke
    // its superseded keys so they are not orphaned on the PDP.
    if let Some(ref prev_ws) = existing_ws
        && !prev_ws.keys.is_empty()
        && prev_ws.pdp_url == pdp_url
    {
        let mut revoked_old = 0usize;
        for old_key in &prev_ws.keys {
            if key_revoke(client, &target, &old_key.key_id).is_ok() {
                revoked_old += 1;
            }
        }
        if revoked_old > 0 {
            notes.push(format!(
                "Revoked {revoked_old} superseded Agent Key(s) from the previous '{workspace_id}' onboarding."
            ));
        }
    }

    Ok(RsiInitReport {
        workspace_id,
        pdp_url,
        offline: false,
        output_dir,
        registry_path,
        box_template_path,
        policy_paths,
        env_file: Some(env_path),
        offline_env_example: None,
        custom_dirs: local_rendered.custom_dirs,
        analyzer_status,
        generation: Some(current_gen),
        model_hash,
        policy_hash,
        registry_hash,
        applied_policy_docs,
        keys: minted_meta,
        notes,
    })
}

fn resolve_target_workspace_id(
    explicit: Option<&str>,
    rsi: Option<&RsiState>,
) -> Result<String> {
    if let Some(ws) = explicit {
        return validate_workspace_id(ws);
    }
    if let Some(state) = rsi {
        if let Some(ref active) = state.active_workspace
            && state.workspaces.contains_key(active)
        {
            return Ok(active.clone());
        }
        if let Some(first) = state.workspaces.keys().next() {
            return Ok(first.clone());
        }
    }
    Ok(DEFAULT_RSI_WORKSPACE.to_string())
}

pub fn run_rsi_status(
    layout: &HomeLayout,
    client: &dyn HttpClient,
    opts: &RsiStatusOptions,
) -> Result<RsiStatusReport> {
    run_rsi_status_with_env(layout, client, opts, |k| std::env::var(k).ok())
}

pub fn run_rsi_status_with_env<F>(
    layout: &HomeLayout,
    client: &dyn HttpClient,
    opts: &RsiStatusOptions,
    get_env: F,
) -> Result<RsiStatusReport>
where
    F: Fn(&str) -> Option<String>,
{
    let state = OwnershipState::load(layout)?;
    let workspace_id = resolve_target_workspace_id(opts.workspace.as_deref(), state.rsi.as_ref())?;
    let ws_state = state
        .rsi
        .as_ref()
        .and_then(|r| r.workspaces.get(&workspace_id))
        .cloned();

    let pdp_url = resolve_rsi_pdp_url_with_env(
        opts.pdp_url.as_deref(),
        ws_state.as_ref().map(|w| w.pdp_url.as_str()),
        layout,
        &get_env,
    )?;

    let sanitized_ws = sanitize_workspace_dir_name(&workspace_id)?;
    let output_dir = ws_state
        .as_ref()
        .map(|w| w.output_dir.clone())
        .unwrap_or_else(|| layout.rsi_workspace_dir(&sanitized_ws));
    let env_file_path = ws_state
        .as_ref()
        .and_then(|w| w.env_file.clone())
        .unwrap_or_else(|| output_dir.join(RSI_ENV_FILENAME));

    let registry_present = output_dir.join("registry.toml").is_file();
    let box_template_present = output_dir.join("box.rsi.toml").is_file();
    let mut policies_present = BTreeMap::new();
    for name in RSI_POLICY_FILENAMES {
        policies_present.insert(
            name.to_string(),
            output_dir.join("policies").join(name).is_file(),
        );
    }
    let env_file_present = env_file_path.is_file();
    let env_file_mode_0600 =
        env_file_present && check_mode_0600(&env_file_path).unwrap_or(false);

    let files = RsiLocalFilesStatus {
        output_dir,
        registry_present,
        box_template_present,
        policies_present,
        env_file_path,
        env_file_present,
        env_file_mode_0600,
    };

    let mut notes = Vec::new();
    if env_file_present && !env_file_mode_0600 {
        notes.push(format!(
            "Permissions on '{}' are not 0600; run `chmod 600 {}`.",
            files.env_file_path.display(),
            files.env_file_path.display()
        ));
    }

    let pending_cleanup = ws_state.as_ref().is_some_and(|w| w.pending_cleanup);
    let last_cleanup_error = ws_state
        .as_ref()
        .and_then(|w| w.last_cleanup_error.clone());
    if let Some(ref ws) = ws_state
        && ws.pending_cleanup
    {
        let mut pending_parts = Vec::new();
        if !ws.keys.is_empty() {
            pending_parts.push(format!("{} unrevoked key(s)", ws.keys.len()));
        }
        if ws.pending_remote_model_cleanup {
            pending_parts.push("remote policy/registry restoration".to_string());
        }
        if !ws.local_files_cleaned {
            pending_parts.push("local managed file removal".to_string());
        }
        let summary = if pending_parts.is_empty() {
            "cleanup incomplete".to_string()
        } else {
            pending_parts.join(", ")
        };
        notes.push(format!(
            "Pending partial detach cleanup ({summary}); retry `grimsel rsi detach --workspace {workspace_id}` once the PDP/output directory is available."
        ));
        if let Some(ref err_msg) = ws.last_cleanup_error {
            notes.push(format!("Last detach error: {err_msg}"));
        }
    }

    let (
        pdp_reachable,
        pdp_status,
        pdp_poisoned,
        live_generation,
        live_model_hash,
        live_policy_hash,
        pdp_error,
    ) = match fetch_pdp_health(client, &pdp_url) {
        Ok(h) => (
            true,
            Some(h.status),
            Some(h.poisoned),
            Some(h.generation),
            (!h.model_hash.is_empty()).then_some(h.model_hash),
            (!h.policy_hash.is_empty()).then_some(h.policy_hash),
            None,
        ),
        Err(err) => (false, None, None, None, None, None, Some(err.to_string())),
    };

    let mut keys = Vec::new();
    if let Some(ref ws) = ws_state
        && !ws.keys.is_empty()
    {
        if !pdp_reachable {
            for k in &ws.keys {
                keys.push(RsiKeyStatusEntry {
                    env_var: k.env_var.clone(),
                    key_id: k.key_id.clone(),
                    agent_id: k.agent_id.clone(),
                    role: k.role.clone(),
                    require_delegation: k.require_delegation,
                    status: "unknown_pdp_unreachable".to_string(),
                });
            }
        } else if let Some(admin_key) =
            resolve_admin_token_with_env(opts.admin_key.as_deref(), layout, &get_env)
        {
            let target = GovernanceTarget {
                base_url: pdp_url.clone(),
                admin_token: Some(admin_key),
            };
            match key_list(client, &target) {
                Ok(list) => {
                    let live_map: BTreeMap<&str, _> = list
                        .keys
                        .iter()
                        .map(|info| (info.key_id.as_str(), info))
                        .collect();
                    for k in &ws.keys {
                        let status = match live_map.get(k.key_id.as_str()) {
                            Some(info) if info.revoked || info.status == "revoked" => {
                                "revoked".to_string()
                            }
                            Some(info) => info.status.clone(),
                            None => "missing".to_string(),
                        };
                        keys.push(RsiKeyStatusEntry {
                            env_var: k.env_var.clone(),
                            key_id: k.key_id.clone(),
                            agent_id: k.agent_id.clone(),
                            role: k.role.clone(),
                            require_delegation: k.require_delegation,
                            status,
                        });
                    }
                }
                Err(err) => {
                    notes.push(format!("Unable to query live key status from PDP: {err}"));
                    for k in &ws.keys {
                        keys.push(RsiKeyStatusEntry {
                            env_var: k.env_var.clone(),
                            key_id: k.key_id.clone(),
                            agent_id: k.agent_id.clone(),
                            role: k.role.clone(),
                            require_delegation: k.require_delegation,
                            status: "unknown_error".to_string(),
                        });
                    }
                }
            }
        } else {
            notes.push(
                "Admin Key unavailable; pass --admin-key or set GRIMSEL_ADMIN_KEY to verify live key status."
                    .to_string(),
            );
            for k in &ws.keys {
                keys.push(RsiKeyStatusEntry {
                    env_var: k.env_var.clone(),
                    key_id: k.key_id.clone(),
                    agent_id: k.agent_id.clone(),
                    role: k.role.clone(),
                    require_delegation: k.require_delegation,
                    status: "unknown_no_admin_key".to_string(),
                });
            }
        }
    }

    Ok(RsiStatusReport {
        workspace_id,
        configured: ws_state.is_some(),
        offline: ws_state.as_ref().is_some_and(|w| w.offline),
        pending_cleanup,
        last_cleanup_error,
        pdp_url,
        state: ws_state,
        files,
        pdp_reachable,
        pdp_status,
        pdp_poisoned,
        live_generation,
        live_model_hash,
        live_policy_hash,
        pdp_error,
        keys,
        notes,
    })
}

pub fn run_rsi_detach(
    layout: &HomeLayout,
    client: &dyn HttpClient,
    opts: &RsiDetachOptions,
) -> Result<RsiDetachReport> {
    run_rsi_detach_with_env(layout, client, opts, |k| std::env::var(k).ok())
}

fn update_shared_model_for_remaining_workspaces(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    detached_workspace: &str,
    remaining_workspaces: &[RsiWorkspaceState],
    baseline: Option<&RsiPdpBaseline>,
) -> Result<bool> {
    let snapshot = fetch_live_server_snapshot(client, target)?;
    let mut merged_dirs = RsiMergedDirs::default();
    for ws in remaining_workspaces {
        merged_dirs.merge_overrides(&ws.custom_dirs);
    }
    let remaining_bundle = render_rsi_bundle_from_merged(&merged_dirs, RsiDirOverrides::default())?;
    let remaining_rsi_reg =
        RegistryConfig::from_toml_str(&remaining_bundle.registry_toml).map_err(|err| {
            CliError::Validation(format!(
                "failed parsing remaining RSI registry during detach: {err}"
            ))
        })?;

    let replace_model = baseline.is_some_and(|b| b.replace_model);
    let reg_plan = plan_registry_merge(
        &snapshot.registry,
        &remaining_rsi_reg,
        baseline,
        replace_model,
    )?;
    let policy_plan = plan_live_policy_documents(
        &snapshot,
        &remaining_bundle,
        baseline,
        replace_model,
    )?;

    let mut current_gen = snapshot.generation;
    let comment = format!(
        "update shared InferRSI model after detaching workspace '{detached_workspace}'"
    );
    let mut changed = false;

    let planned_reg = RegistryConfig::from_toml_str(&reg_plan.merged_toml).map_err(|err| {
        CliError::Validation(format!(
            "failed parsing planned remaining registry during detach: {err}"
        ))
    })?;
    if planned_reg.canonical_hash() != snapshot.registry.canonical_hash() {
        let reg_resp = put_registry_toml(
            client,
            target,
            &reg_plan.merged_toml,
            Some(current_gen),
            &comment,
        )?;
        current_gen = reg_resp.generation;
        changed = true;
    }

    for (spec, src) in &policy_plan.rsi_docs {
        let already_same = snapshot
            .prior_rsi_docs
            .get(spec.doc_id)
            .is_some_and(|d| d.source == *src && d.enabled);
        if already_same {
            continue;
        }
        let resp = put_policy_document_source(
            client,
            target,
            *spec,
            src,
            Some(current_gen),
            &comment,
        )?;
        current_gen = resp.generation;
        changed = true;
    }

    Ok(changed)
}

#[derive(Default)]
struct LastDetachRemoteResult {
    deleted_policy_docs: Vec<String>,
    reenabled_policy_docs: Vec<String>,
    registry_restored: bool,
    remaining_owned_doc_ids: Vec<String>,
    remaining_disabled_stock_doc_ids: Vec<String>,
    errors: Vec<String>,
}

fn restore_pdp_on_last_detach(
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    workspace_id: &str,
    ws: &RsiWorkspaceState,
    baseline: Option<&RsiPdpBaseline>,
) -> LastDetachRemoteResult {
    let mut out = LastDetachRemoteResult::default();
    let comment = format!("detach last InferRSI workspace '{workspace_id}'");

    let doc_ids_to_delete: Vec<String> = match baseline {
        Some(b) => b.owned_doc_ids.clone(),
        None if !ws.policy_doc_ids.is_empty() => ws.policy_doc_ids.clone(),
        None => RSI_POLICY_SPECS
            .iter()
            .map(|s| s.doc_id.to_string())
            .collect(),
    };
    let disabled_stock_ids: Vec<String> = baseline
        .map(|b| b.disabled_stock_doc_ids.clone())
        .unwrap_or_default();

    let mut current_gen = match fetch_pdp_health(client, &target.base_url) {
        Ok(h) => h.generation,
        Err(err) => {
            out.errors
                .push(format!("failed contacting PDP for policy/registry cleanup: {err}"));
            out.remaining_owned_doc_ids = doc_ids_to_delete;
            out.remaining_disabled_stock_doc_ids = disabled_stock_ids;
            return out;
        }
    };

    // 1. Delete all RSI-owned policy documents (reverse order: role docs first, guardrails last).
    for doc_id in doc_ids_to_delete.iter().rev() {
        match policy_delete(
            client,
            target,
            &PolicyDeleteOptions {
                doc_id: doc_id.clone(),
                expected_generation: Some(current_gen),
                author: Some("grimsel-rsi".to_string()),
                comment: Some(comment.clone()),
            },
        ) {
            Ok(resp) => {
                current_gen = resp.generation;
                out.deleted_policy_docs.push(doc_id.clone());
            }
            Err(CliError::NotFound(_)) => {
                // Already deleted; tolerate cleanly.
            }
            Err(err) => {
                out.errors
                    .push(format!("failed deleting RSI policy document '{doc_id}': {err}"));
                out.remaining_owned_doc_ids.push(doc_id.clone());
            }
        }
    }
    out.remaining_owned_doc_ids.reverse();

    // 2. Re-enable any stock policy documents that had been disabled (e.g., under --replace-model).
    if out.remaining_owned_doc_ids.is_empty() {
        for stock_id in &disabled_stock_ids {
            match policy_toggle(
                client,
                target,
                &PolicyToggleOptions {
                    doc_id: stock_id.clone(),
                    enabled: true,
                    expected_generation: Some(current_gen),
                    author: Some("grimsel-rsi".to_string()),
                    comment: Some(format!(
                        "re-enable stock policy '{stock_id}' after detaching InferRSI workspace '{workspace_id}'"
                    )),
                },
            ) {
                Ok(resp) => {
                    current_gen = resp.generation;
                    out.reenabled_policy_docs.push(stock_id.clone());
                }
                Err(CliError::NotFound(_)) => {}
                Err(err) => {
                    out.errors.push(format!(
                        "failed re-enabling stock policy document '{stock_id}': {err}"
                    ));
                    out.remaining_disabled_stock_doc_ids.push(stock_id.clone());
                }
            }
        }
    } else {
        out.remaining_disabled_stock_doc_ids = disabled_stock_ids;
    }

    // 3. Restore the Global Registry.
    let Some(base) = baseline else {
        // Legacy state without a baseline snapshot cannot safely synthesize a prior registry;
        // if policy deletion succeeded, report cleanly without breaking unrelated registry entries.
        out.registry_restored = out.errors.is_empty();
        return out;
    };

    let live_reg_resp = match registry_get(client, target) {
        Ok(resp) => resp,
        Err(err) => {
            out.errors
                .push(format!("failed fetching live registry for restoration: {err}"));
            return out;
        }
    };
    current_gen = live_reg_resp.generation;

    let restored_toml = if base.replace_model {
        match RegistryConfig::from_toml_str(&base.prior_registry_toml) {
            Ok(prior_cfg) => {
                if prior_cfg.canonical_hash() == live_reg_resp.registry.canonical_hash() {
                    out.registry_restored = true;
                    return out;
                }
                base.prior_registry_toml.clone()
            }
            Err(err) => {
                out.errors.push(format!(
                    "stored prior_registry_toml is invalid and cannot be restored: {err}"
                ));
                return out;
            }
        }
    } else {
        match strip_owned_rsi_from_registry(&live_reg_resp.registry, base) {
            Ok((stripped_cfg, stripped_toml)) => {
                if stripped_cfg.canonical_hash() == live_reg_resp.registry.canonical_hash() {
                    out.registry_restored = true;
                    return out;
                }
                stripped_toml
            }
            Err(err) => {
                out.errors.push(format!(
                    "failed computing restored registry without RSI entries: {err}"
                ));
                return out;
            }
        }
    };

    match put_registry_toml(
        client,
        target,
        &restored_toml,
        Some(current_gen),
        &comment,
    ) {
        Ok(_) => {
            out.registry_restored = true;
        }
        Err(err) => {
            out.errors
                .push(format!("failed restoring Global Registry on PDP: {err}"));
        }
    }

    out
}

pub fn run_rsi_detach_with_env<F>(
    layout: &HomeLayout,
    client: &dyn HttpClient,
    opts: &RsiDetachOptions,
    get_env: F,
) -> Result<RsiDetachReport>
where
    F: Fn(&str) -> Option<String>,
{
    let mut state = OwnershipState::load(layout)?;
    let workspace_id = resolve_target_workspace_id(opts.workspace.as_deref(), state.rsi.as_ref())?;
    let ws_state = state
        .rsi
        .as_ref()
        .and_then(|r| r.workspaces.get(&workspace_id))
        .cloned();

    let pdp_url = resolve_rsi_pdp_url_with_env(
        opts.pdp_url.as_deref(),
        ws_state.as_ref().map(|w| w.pdp_url.as_str()),
        layout,
        &get_env,
    )?;

    let Some(mut ws) = ws_state else {
        return Ok(RsiDetachReport {
            workspace_id: workspace_id.clone(),
            detached: false,
            partial_cleanup: false,
            pdp_url,
            output_dir: None,
            files_kept: opts.keep_files,
            removed_files: Vec::new(),
            key_revocations: Vec::new(),
            deleted_policy_docs: Vec::new(),
            reenabled_policy_docs: Vec::new(),
            registry_restored: false,
            shared_model_updated: false,
            remaining_key_ids: Vec::new(),
            errors: Vec::new(),
            notes: vec![format!(
                "No InferRSI workspace '{workspace_id}' is recorded in state.json."
            )],
        });
    };

    let mut notes = Vec::new();
    let mut errors = Vec::new();
    let mut key_revocations = Vec::with_capacity(ws.keys.len());
    let mut remaining_keys: Vec<RsiKeyMetadata> = Vec::new();
    let mut deleted_policy_docs = Vec::new();
    let mut reenabled_policy_docs = Vec::new();
    let mut registry_restored = false;
    let mut shared_model_updated = false;

    let other_live_workspaces: Vec<RsiWorkspaceState> = state
        .rsi
        .as_ref()
        .map(|r| {
            r.workspaces
                .values()
                .filter(|w| {
                    w.workspace_id != workspace_id && !w.offline && w.pdp_url == pdp_url
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let needs_key_revoke = !ws.keys.is_empty() && !opts.skip_revoke;
    let needs_remote_model_work = !ws.offline
        && (ws.pending_remote_model_cleanup
            || !ws.pending_cleanup
            || state
                .rsi
                .as_ref()
                .is_some_and(|r| r.pdp_baselines.contains_key(&pdp_url)));
    let mut remote_model_pending = needs_remote_model_work;

    // 1. Handle explicit --skip-revoke vs live key revocation.
    if !ws.keys.is_empty() && opts.skip_revoke {
        for k in &ws.keys {
            key_revocations.push(RsiKeyRevokeOutcome {
                env_var: k.env_var.clone(),
                key_id: k.key_id.clone(),
                agent_id: k.agent_id.clone(),
                role: k.role.clone(),
                status: RsiKeyRevokeStatus::Skipped,
                detail: Some("skipped via --skip-revoke".to_string()),
            });
        }
        notes.push("Skipped Agent Key revocation on the PDP via --skip-revoke.".to_string());
    }

    let admin_key = if needs_key_revoke || needs_remote_model_work {
        resolve_admin_token_with_env(opts.admin_key.as_deref(), layout, &get_env)
    } else {
        None
    };

    if needs_key_revoke || needs_remote_model_work {
        if let Some(tok) = admin_key {
            let target = GovernanceTarget {
                base_url: pdp_url.clone(),
                admin_token: Some(tok),
            };

            if needs_key_revoke {
                for k in &ws.keys {
                    match key_revoke(client, &target, &k.key_id) {
                        Ok(_) => key_revocations.push(RsiKeyRevokeOutcome {
                            env_var: k.env_var.clone(),
                            key_id: k.key_id.clone(),
                            agent_id: k.agent_id.clone(),
                            role: k.role.clone(),
                            status: RsiKeyRevokeStatus::Revoked,
                            detail: None,
                        }),
                        Err(CliError::NotFound(msg)) => {
                            key_revocations.push(RsiKeyRevokeOutcome {
                                env_var: k.env_var.clone(),
                                key_id: k.key_id.clone(),
                                agent_id: k.agent_id.clone(),
                                role: k.role.clone(),
                                status: RsiKeyRevokeStatus::AlreadyRevokedOrMissing,
                                detail: Some(msg),
                            })
                        }
                        Err(err) => {
                            let detail = err.to_string();
                            errors.push(format!(
                                "failed revoking Agent Key '{}' ({}): {detail}",
                                k.key_id, k.env_var
                            ));
                            remaining_keys.push(k.clone());
                            key_revocations.push(RsiKeyRevokeOutcome {
                                env_var: k.env_var.clone(),
                                key_id: k.key_id.clone(),
                                agent_id: k.agent_id.clone(),
                                role: k.role.clone(),
                                status: RsiKeyRevokeStatus::Failed,
                                detail: Some(detail),
                            });
                        }
                    }
                }
            }

            if needs_remote_model_work {
                let baseline_snapshot = state
                    .rsi
                    .as_ref()
                    .and_then(|r| r.pdp_baselines.get(&pdp_url))
                    .cloned();

                if !other_live_workspaces.is_empty() {
                    match update_shared_model_for_remaining_workspaces(
                        client,
                        &target,
                        &workspace_id,
                        &other_live_workspaces,
                        baseline_snapshot.as_ref(),
                    ) {
                        Ok(updated) => {
                            shared_model_updated = updated;
                            remote_model_pending = false;
                            notes.push(format!(
                                "Retained shared InferRSI policies and registry for {} remaining active workspace(s) on {pdp_url}.",
                                other_live_workspaces.len()
                            ));
                        }
                        Err(err) => {
                            errors.push(format!(
                                "failed updating shared InferRSI model for remaining workspaces: {err}"
                            ));
                            remote_model_pending = true;
                        }
                    }
                } else {
                    let res = restore_pdp_on_last_detach(
                        client,
                        &target,
                        &workspace_id,
                        &ws,
                        baseline_snapshot.as_ref(),
                    );
                    deleted_policy_docs = res.deleted_policy_docs;
                    reenabled_policy_docs = res.reenabled_policy_docs;
                    registry_restored = res.registry_restored;

                    if let Some(ref mut rsi) = state.rsi
                        && let Some(base) = rsi.pdp_baselines.get_mut(&pdp_url)
                    {
                        base.owned_doc_ids = res.remaining_owned_doc_ids;
                        base.disabled_stock_doc_ids = res.remaining_disabled_stock_doc_ids;
                    }

                    if res.errors.is_empty() && registry_restored {
                        remote_model_pending = false;
                    } else {
                        errors.extend(res.errors);
                        remote_model_pending = true;
                    }
                }
            }
        } else {
            let msg = "Admin Key unavailable; pass --admin-key or set GRIMSEL_ADMIN_KEY / DBOX_ADMIN_TOKEN to complete remote detach on the PDP.".to_string();
            errors.push(msg.clone());
            notes.push(msg);
            if needs_key_revoke {
                for k in &ws.keys {
                    remaining_keys.push(k.clone());
                    key_revocations.push(RsiKeyRevokeOutcome {
                        env_var: k.env_var.clone(),
                        key_id: k.key_id.clone(),
                        agent_id: k.agent_id.clone(),
                        role: k.role.clone(),
                        status: RsiKeyRevokeStatus::SkippedNoAdminKey,
                        detail: Some("Admin Key not available".to_string()),
                    });
                }
            }
        }
    }

    let remote_cleanup_complete = remaining_keys.is_empty() && !remote_model_pending;

    // 2. Clean local managed files only after remote cleanup succeeds (or for offline workspaces)
    //    so a retry after transient PDP outage retains `rsi.env` and recovery context.
    let mut removed_files = Vec::new();
    let mut local_cleanup_complete = opts.keep_files || ws.local_files_cleaned;

    if opts.keep_files {
        notes.push(format!(
            "Preserved generated files in '{}' via --keep-files.",
            ws.output_dir.display()
        ));
    } else if !ws.local_files_cleaned && remote_cleanup_complete {
        match verify_safe_managed_output_dir(layout, &ws) {
            Ok(()) => {
                for path in managed_file_paths(&ws.output_dir) {
                    if remove_regular_managed_file(&path)? {
                        removed_files.push(path);
                    }
                }
                // Non-recursive removal preserves any unrelated user files if present.
                let _ = fs::remove_dir(ws.output_dir.join("policies"));
                let _ = fs::remove_dir(&ws.output_dir);
                ws.local_files_cleaned = true;
                local_cleanup_complete = true;
            }
            Err(reason) => {
                errors.push(reason.clone());
                notes.push(reason);
                local_cleanup_complete = false;
            }
        }
    }

    let remaining_key_ids: Vec<String> = remaining_keys.iter().map(|k| k.key_id.clone()).collect();

    if remote_cleanup_complete && local_cleanup_complete && errors.is_empty() {
        if let Some(ref mut rsi) = state.rsi {
            rsi.workspaces.remove(&workspace_id);
            if !ws.offline && other_live_workspaces.is_empty() {
                rsi.pdp_baselines.remove(&pdp_url);
            }
            if rsi.workspaces.is_empty() && rsi.pdp_baselines.is_empty() {
                state.rsi = None;
            } else if rsi.active_workspace.as_deref() == Some(workspace_id.as_str()) {
                rsi.active_workspace = rsi.workspaces.keys().next().cloned();
            }
        }
        state.save(layout)?;

        return Ok(RsiDetachReport {
            workspace_id,
            detached: true,
            partial_cleanup: false,
            pdp_url,
            output_dir: Some(ws.output_dir),
            files_kept: opts.keep_files,
            removed_files,
            key_revocations,
            deleted_policy_docs,
            reenabled_policy_docs,
            registry_restored,
            shared_model_updated,
            remaining_key_ids,
            errors,
            notes,
        });
    }

    // Partial cleanup: retain workspace entry (with remaining unrevoked keys and pending flags)
    // and retain the PDP baseline so the operator can safely retry `grimsel rsi detach`.
    ws.keys = remaining_keys;
    ws.pending_cleanup = true;
    ws.pending_remote_model_cleanup = remote_model_pending;
    ws.last_cleanup_error = errors.first().cloned();
    if let Some(ref mut rsi) = state.rsi {
        if !ws.offline && other_live_workspaces.is_empty() && !remote_model_pending {
            rsi.pdp_baselines.remove(&pdp_url);
        }
        rsi.workspaces.insert(workspace_id.clone(), ws.clone());
    }
    state.save(layout)?;

    notes.push(format!(
        "Retained recovery state for workspace '{workspace_id}' in state.json; retry `grimsel rsi detach --workspace {workspace_id}` once the issue is resolved."
    ));

    Ok(RsiDetachReport {
        workspace_id,
        detached: false,
        partial_cleanup: true,
        pdp_url,
        output_dir: Some(ws.output_dir),
        files_kept: opts.keep_files,
        removed_files,
        key_revocations,
        deleted_policy_docs,
        reenabled_policy_docs,
        registry_restored,
        shared_model_updated,
        remaining_key_ids,
        errors,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Output formatters (human-readable & JSON)
// ---------------------------------------------------------------------------

pub fn format_rsi_init(report: &RsiInitReport, json_output: bool) -> Result<String> {
    if json_output {
        return Ok(format!("{}\n", serde_json::to_string_pretty(report)?));
    }

    let mut out = String::new();
    if report.offline {
        out.push_str(&format!(
            "✓ Initialized InferRSI templates (offline) for workspace '{}'\n",
            report.workspace_id
        ));
    } else {
        out.push_str(&format!(
            "✓ Initialized InferRSI security gateway for workspace '{}'\n",
            report.workspace_id
        ));
    }
    out.push_str(&format!("  PDP URL:        {}\n", report.pdp_url));
    out.push_str(&format!(
        "  Output dir:     {}\n",
        report.output_dir.display()
    ));
    out.push_str(&format!(
        "  Analyzer check: {}\n",
        report.analyzer_status.as_str()
    ));
    if let Some(generation) = report.generation {
        out.push_str(&format!("  Generation:     {generation}\n"));
    }
    if let Some(ref mh) = report.model_hash {
        out.push_str(&format!("  Model hash:     {mh}\n"));
    }
    if !report.applied_policy_docs.is_empty() {
        out.push_str(&format!(
            "  Policies:       {}\n",
            report.applied_policy_docs.join(", ")
        ));
    }
    if let Some(ref env_path) = report.env_file {
        out.push_str(&format!("  Env file:       {} (mode 0600)\n", env_path.display()));
    } else if let Some(ref ex_path) = report.offline_env_example {
        out.push_str(&format!(
            "  Env template:   {} (offline placeholder)\n",
            ex_path.display()
        ));
    }
    if !report.keys.is_empty() {
        out.push_str("  Minted keys (secrets stored in rsi.env only):\n");
        for k in &report.keys {
            out.push_str(&format!(
                "    - {} -> {} (agent={}, role={}, require_delegation={})\n",
                k.env_var, k.key_id, k.agent_id, k.role, k.require_delegation
            ));
        }
    }
    for note in &report.notes {
        out.push_str(&format!("  note: {note}\n"));
    }
    Ok(out)
}

pub fn format_rsi_status(report: &RsiStatusReport, json_output: bool) -> Result<String> {
    if json_output {
        return Ok(format!("{}\n", serde_json::to_string_pretty(report)?));
    }

    let mark = |ok: bool| if ok { "✓" } else { "✗" };
    let mut out = String::new();
    out.push_str(&format!(
        "InferRSI workspace '{}' (configured: {}, offline: {}, pending_cleanup: {})\n",
        report.workspace_id, report.configured, report.offline, report.pending_cleanup
    ));
    if report.pending_cleanup {
        out.push_str(&format!(
            "  ✗ Cleanup state:  PENDING PARTIAL CLEANUP — retry `grimsel rsi detach --workspace {}`\n",
            report.workspace_id
        ));
        if let Some(ref err) = report.last_cleanup_error {
            out.push_str(&format!("    last error: {err}\n"));
        }
    }
    out.push_str(&format!(
        "  Output dir:     {}\n",
        report.files.output_dir.display()
    ));
    out.push_str(&format!(
        "  {} registry.toml   {}\n",
        mark(report.files.registry_present),
        if report.files.registry_present {
            "present"
        } else {
            "missing"
        }
    ));
    out.push_str(&format!(
        "  {} box.rsi.toml    {}\n",
        mark(report.files.box_template_present),
        if report.files.box_template_present {
            "present"
        } else {
            "missing"
        }
    ));
    for (name, present) in &report.files.policies_present {
        out.push_str(&format!(
            "  {} policies/{name} {}\n",
            mark(*present),
            if *present { "present" } else { "missing" }
        ));
    }
    let env_ok = report.files.env_file_present && report.files.env_file_mode_0600;
    out.push_str(&format!(
        "  {} rsi.env         {} (mode 0600: {})\n",
        mark(env_ok),
        if report.files.env_file_present {
            report.files.env_file_path.display().to_string()
        } else {
            "missing".to_string()
        },
        if report.files.env_file_mode_0600 {
            "ok"
        } else {
            "no"
        }
    ));

    if report.pdp_reachable {
        let healthy = report.pdp_status.as_deref() == Some("ok")
            && report.pdp_poisoned != Some(true);
        out.push_str(&format!(
            "  {} Grimsel PDP     {} (status={}, poisoned={})\n",
            mark(healthy),
            report.pdp_url,
            report.pdp_status.as_deref().unwrap_or("unknown"),
            report.pdp_poisoned.unwrap_or(false)
        ));
        if let Some(generation) = report.live_generation {
            out.push_str(&format!("  Live generation: {generation}\n"));
        }
        if let Some(ref mh) = report.live_model_hash {
            out.push_str(&format!("  Live model hash: {mh}\n"));
        }
    } else {
        out.push_str(&format!(
            "  ✗ Grimsel PDP     {} (unreachable: {})\n",
            report.pdp_url,
            report.pdp_error.as_deref().unwrap_or("unavailable")
        ));
    }

    if !report.keys.is_empty() {
        out.push_str("  Agent Keys:\n");
        for k in &report.keys {
            out.push_str(&format!(
                "    - {} ({}, agent={}, role={}): {}\n",
                k.key_id, k.env_var, k.agent_id, k.role, k.status
            ));
        }
    }
    for note in &report.notes {
        out.push_str(&format!("  note: {note}\n"));
    }
    Ok(out)
}

pub fn format_rsi_detach(report: &RsiDetachReport, json_output: bool) -> Result<String> {
    if json_output {
        return Ok(format!("{}\n", serde_json::to_string_pretty(report)?));
    }

    let mut out = String::new();
    if report.partial_cleanup {
        out.push_str(&format!(
            "✗ Partial detach for InferRSI workspace '{}' (recovery state retained for retry)\n",
            report.workspace_id
        ));
    } else if !report.detached {
        out.push_str(&format!(
            "- InferRSI workspace '{}' is not configured\n",
            report.workspace_id
        ));
    } else {
        out.push_str(&format!(
            "✓ Detached InferRSI workspace '{}'\n",
            report.workspace_id
        ));
    }
    if !report.key_revocations.is_empty() {
        out.push_str("  Key revocations:\n");
        for item in &report.key_revocations {
            match &item.detail {
                Some(detail) => out.push_str(&format!(
                    "    - {} ({}): {} ({detail})\n",
                    item.key_id,
                    item.env_var,
                    item.status.as_str()
                )),
                None => out.push_str(&format!(
                    "    - {} ({}): {}\n",
                    item.key_id,
                    item.env_var,
                    item.status.as_str()
                )),
            }
        }
    }
    if !report.deleted_policy_docs.is_empty() {
        out.push_str(&format!(
            "  Deleted docs:   {}\n",
            report.deleted_policy_docs.join(", ")
        ));
    }
    if !report.reenabled_policy_docs.is_empty() {
        out.push_str(&format!(
            "  Re-enabled:     {}\n",
            report.reenabled_policy_docs.join(", ")
        ));
    }
    if report.registry_restored {
        out.push_str("  Registry:       restored\n");
    } else if report.shared_model_updated {
        out.push_str("  Registry:       updated for remaining workspaces\n");
    }
    if !report.removed_files.is_empty() {
        out.push_str(&format!(
            "  Removed files:  {}\n",
            report.removed_files.len()
        ));
    }
    for err in &report.errors {
        out.push_str(&format!("  error: {err}\n"));
    }
    for note in &report.notes {
        out.push_str(&format!("  note: {note}\n"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::*;
    use crate::state::GrimselState;
    use crate::sys::CommandOutput;

    #[derive(Debug, Clone)]
    struct RecordedHttpCall {
        method: String,
        url: String,
        body: Option<Value>,
        bearer: Option<String>,
    }

    type HttpHandler =
        Box<dyn Fn(&str, &str, Option<&Value>, Option<&str>) -> Option<Result<HttpResponse>> + Send + Sync>;

    #[derive(Clone, Default)]
    struct MockRsiHttp {
        calls: Arc<Mutex<Vec<RecordedHttpCall>>>,
        handlers: Arc<Mutex<Vec<HttpHandler>>>,
    }

    impl MockRsiHttp {
        fn push_handler<F>(&self, f: F)
        where
            F: Fn(&str, &str, Option<&Value>, Option<&str>) -> Option<Result<HttpResponse>>
                + Send
                + Sync
                + 'static,
        {
            self.handlers.lock().unwrap().push(Box::new(f));
        }

        fn calls(&self) -> Vec<RecordedHttpCall> {
            self.calls.lock().unwrap().clone()
        }

        fn dispatch(
            &self,
            method: &str,
            url: &str,
            body: Option<&Value>,
            bearer: Option<&str>,
        ) -> Result<HttpResponse> {
            self.calls.lock().unwrap().push(RecordedHttpCall {
                method: method.to_string(),
                url: url.to_string(),
                body: body.cloned(),
                bearer: bearer.map(ToString::to_string),
            });
            let handlers = self.handlers.lock().unwrap();
            for handler in handlers.iter().rev() {
                if let Some(res) = handler(method, url, body, bearer) {
                    return res;
                }
            }
            Ok(HttpResponse {
                status: 404,
                body: json!({ "error": { "code": "NOT_FOUND", "message": format!("unmocked {method} {url}") } }).to_string(),
            })
        }
    }

    impl HttpClient for MockRsiHttp {
        fn get(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse> {
            self.dispatch("GET", url, None, bearer)
        }

        fn post_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse> {
            self.dispatch("POST", url, Some(body), bearer)
        }

        fn put_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse> {
            self.dispatch("PUT", url, Some(body), bearer)
        }

        fn patch_json(&self, url: &str, body: &Value, bearer: Option<&str>) -> Result<HttpResponse> {
            self.dispatch("PATCH", url, Some(body), bearer)
        }

        fn delete(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse> {
            self.dispatch("DELETE", url, None, bearer)
        }

        fn download_bytes(&self, url: &str) -> Result<Vec<u8>> {
            Err(CliError::Http(format!("unexpected download: {url}")))
        }
    }

    #[derive(Debug, Clone)]
    struct RecordedCmd {
        program: String,
        args: Vec<String>,
    }

    type CmdHandler = Box<dyn Fn(&str, &[&str]) -> Option<Result<CommandOutput>> + Send + Sync>;

    #[derive(Clone, Default)]
    struct MockRsiRunner {
        commands: Arc<Mutex<Vec<RecordedCmd>>>,
        existing_commands: Arc<Mutex<HashMap<String, bool>>>,
        handlers: Arc<Mutex<Vec<CmdHandler>>>,
    }

    impl MockRsiRunner {
        fn set_exists(&self, program: &str, exists: bool) {
            self.existing_commands
                .lock()
                .unwrap()
                .insert(program.to_string(), exists);
        }

        fn push_handler<F>(&self, f: F)
        where
            F: Fn(&str, &[&str]) -> Option<Result<CommandOutput>> + Send + Sync + 'static,
        {
            self.handlers.lock().unwrap().push(Box::new(f));
        }

        fn commands(&self) -> Vec<RecordedCmd> {
            self.commands.lock().unwrap().clone()
        }
    }

    impl CommandRunner for MockRsiRunner {
        fn run(
            &self,
            program: &str,
            args: &[&str],
            _env: &[(&str, &str)],
            _cwd: Option<&Path>,
        ) -> Result<CommandOutput> {
            self.commands.lock().unwrap().push(RecordedCmd {
                program: program.to_string(),
                args: args.iter().map(|s| s.to_string()).collect(),
            });
            let handlers = self.handlers.lock().unwrap();
            for h in handlers.iter().rev() {
                if let Some(res) = h(program, args) {
                    return res;
                }
            }
            Ok(CommandOutput::ok("ok\n"))
        }

        fn command_exists(&self, program: &str) -> bool {
            self.existing_commands
                .lock()
                .unwrap()
                .get(program)
                .copied()
                .unwrap_or(false)
        }
    }

    #[derive(Debug, Clone)]
    struct MockPolicyDoc {
        id: String,
        layer: PolicyLayer,
        description: String,
        enabled: bool,
        priority: i32,
        source: String,
        bindings: PolicyBindings,
        version: u64,
    }

    #[derive(Debug, Clone)]
    struct MockKeyRecord {
        key_id: String,
        agent_id: String,
        workspace_id: String,
        roles: Vec<String>,
        require_delegation: bool,
        revoked: bool,
    }

    #[derive(Debug)]
    struct MockPdpState {
        generation: u64,
        registry: RegistryConfig,
        documents: BTreeMap<String, MockPolicyDoc>,
        key_counter: u64,
        keys: BTreeMap<String, MockKeyRecord>,
    }

    impl MockPdpState {
        fn empty() -> Self {
            Self {
                generation: 10,
                registry: RegistryConfig::default(),
                documents: BTreeMap::new(),
                key_counter: 0,
                keys: BTreeMap::new(),
            }
        }

        fn starter() -> Self {
            use crate::paths::{DEFAULT_POLICY_FILES, DEFAULT_REGISTRY_TOML};
            let registry = RegistryConfig::from_toml_str(DEFAULT_REGISTRY_TOML).unwrap();
            let mut documents = BTreeMap::new();
            for (filename, src) in DEFAULT_POLICY_FILES {
                let stem = filename.trim_end_matches(".dw").to_string();
                let (layer, priority) = if stem.starts_with("00-") {
                    (PolicyLayer::Global, 0)
                } else if stem.starts_with("10-") {
                    (PolicyLayer::Role, 10)
                } else if stem.starts_with("11-") {
                    (PolicyLayer::Role, 11)
                } else if stem.starts_with("12-") {
                    (PolicyLayer::Role, 12)
                } else if stem.starts_with("13-") {
                    (PolicyLayer::Role, 13)
                } else if stem.starts_with("20-") {
                    (PolicyLayer::Workspace, 20)
                } else {
                    (PolicyLayer::Resource, 30)
                };
                documents.insert(
                    stem.clone(),
                    MockPolicyDoc {
                        id: stem,
                        layer,
                        description: "starter".to_string(),
                        enabled: true,
                        priority,
                        source: (*src).to_string(),
                        bindings: PolicyBindings::default(),
                        version: 1,
                    },
                );
            }
            Self {
                generation: 0,
                registry,
                documents,
                key_counter: 0,
                keys: BTreeMap::new(),
            }
        }

        fn check_duplicate_rule_ids(&self, candidate_docs: &BTreeMap<String, MockPolicyDoc>) -> Option<String> {
            let mut seen = BTreeSet::new();
            for doc in candidate_docs.values() {
                if !doc.enabled {
                    continue;
                }
                for id in extract_dogwood_rule_ids(&doc.source) {
                    if !seen.insert(id.clone()) {
                        return Some(id);
                    }
                }
            }
            None
        }
    }

    fn setup_stateful_pdp_mock(
        http: &MockRsiHttp,
        base_url: &str,
        initial: MockPdpState,
    ) -> Arc<Mutex<MockPdpState>> {
        let base = base_url.trim_end_matches('/').to_string();
        let state = Arc::new(Mutex::new(initial));
        let state_ref = Arc::clone(&state);

        http.push_handler(move |method, url, body, _bearer| {
            let mut st = state_ref.lock().unwrap();
            let (path_only, query_str) = url.split_once('?').unwrap_or((url, ""));

            if method == "GET" && path_only == format!("{base}/v1/health") {
                return Some(Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "status": "ok",
                        "generation": st.generation,
                        "policy_hash": format!("pol_hash_gen_{}", st.generation),
                        "model_hash": format!("model_hash_gen_{}", st.generation),
                        "retained_events": 0,
                        "retention_secs": 3600,
                        "poisoned": false
                    })
                    .to_string(),
                }));
            }

            if method == "GET" && path_only == format!("{base}/v1/registry") {
                let toml_str = st.registry.to_toml_string().unwrap();
                return Some(Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "generation": st.generation,
                        "model_hash": format!("model_hash_gen_{}", st.generation),
                        "registry_hash": st.registry.canonical_hash(),
                        "registry": st.registry,
                        "toml": toml_str,
                        "effective_roles": {},
                        "effective_resources": []
                    })
                    .to_string(),
                }));
            }

            if method == "PUT" && path_only == format!("{base}/v1/registry") {
                let req = body.expect("PUT /v1/registry body");
                let expected = req.get("expected_generation").and_then(Value::as_u64);
                if let Some(exp) = expected
                    && exp != st.generation
                {
                    return Some(Ok(HttpResponse {
                        status: 409,
                        body: json!({
                            "error": {
                                "code": "POLICY_GENERATION_CONFLICT",
                                "message": format!("expected {}, current {}", exp, st.generation)
                            }
                        })
                        .to_string(),
                    }));
                }
                let toml_str = req
                    .get("toml")
                    .and_then(Value::as_str)
                    .expect("PUT /v1/registry must supply toml");
                let parsed = RegistryConfig::from_toml_str(toml_str)
                    .expect("uploaded registry.toml must be valid");
                st.registry = parsed.clone();
                st.generation += 1;
                return Some(Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "generation": st.generation,
                        "model_hash": format!("model_hash_gen_{}", st.generation),
                        "registry_hash": parsed.canonical_hash(),
                        "policy_hash": format!("pol_hash_gen_{}", st.generation),
                        "registry": parsed,
                        "warnings": []
                    })
                    .to_string(),
                }));
            }

            if method == "GET" && path_only == format!("{base}/v1/policies/documents") {
                let summaries: Vec<Value> = st
                    .documents
                    .values()
                    .map(|d| {
                        json!({
                            "id": d.id,
                            "layer": d.layer,
                            "description": d.description,
                            "enabled": d.enabled,
                            "priority": d.priority,
                            "rule_count": extract_dogwood_rule_ids(&d.source).len(),
                            "policy_hash": format!("doc_hash_{}", d.id),
                            "version": d.version,
                            "updated_at_ns": 1000,
                            "bindings": d.bindings
                        })
                    })
                    .collect();
                return Some(Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "generation": st.generation,
                        "policy_hash": format!("pol_hash_gen_{}", st.generation),
                        "model_hash": format!("model_hash_gen_{}", st.generation),
                        "documents": summaries
                    })
                    .to_string(),
                }));
            }

            let docs_prefix = format!("{base}/v1/policies/documents/");
            if let Some(rest) = path_only.strip_prefix(&docs_prefix) {
                if method == "PATCH"
                    && let Some(doc_id) = rest.strip_suffix("/enabled")
                {
                    let req = body.expect("toggle body");
                    let expected = req.get("expected_generation").and_then(Value::as_u64);
                    if let Some(exp) = expected
                        && exp != st.generation
                    {
                        return Some(Ok(HttpResponse {
                            status: 409,
                            body: json!({
                                "error": {
                                    "code": "POLICY_GENERATION_CONFLICT",
                                    "message": format!("expected {}, current {}", exp, st.generation)
                                }
                            })
                            .to_string(),
                        }));
                    }
                    let enabled = req["enabled"].as_bool().unwrap();
                    let mut candidate = st.documents.clone();
                    let Some(doc) = candidate.get_mut(doc_id) else {
                        return Some(Ok(HttpResponse {
                            status: 404,
                            body: json!({ "error": { "code": "NOT_FOUND", "message": format!("doc {doc_id} not found") } }).to_string(),
                        }));
                    };
                    doc.enabled = enabled;
                    doc.version += 1;
                    if let Some(dup) = st.check_duplicate_rule_ids(&candidate) {
                        return Some(Ok(HttpResponse {
                            status: 400,
                            body: json!({
                                "error": {
                                    "code": "POLICY_ID_ERROR",
                                    "message": format!("duplicate policy id `{dup}`")
                                }
                            })
                            .to_string(),
                        }));
                    }
                    let updated = candidate.get(doc_id).unwrap().clone();
                    st.documents = candidate;
                    st.generation += 1;
                    return Some(Ok(HttpResponse {
                        status: 200,
                        body: json!({
                            "document": {
                                "id": updated.id,
                                "layer": updated.layer,
                                "description": updated.description,
                                "enabled": updated.enabled,
                                "priority": updated.priority,
                                "rule_count": extract_dogwood_rule_ids(&updated.source).len(),
                                "policy_hash": format!("doc_hash_{}", updated.id),
                                "version": updated.version,
                                "updated_at_ns": 1000,
                                "bindings": updated.bindings,
                                "source": updated.source,
                                "rules": []
                            },
                            "generation": st.generation,
                            "policy_hash": format!("pol_hash_gen_{}", st.generation),
                            "model_hash": format!("model_hash_gen_{}", st.generation),
                            "total_rule_count": 20,
                            "stable_ids": true,
                            "replayed_events": 0,
                            "warnings": []
                        })
                        .to_string(),
                    }));
                }

                let doc_id = rest;
                if method == "GET" {
                    let Some(d) = st.documents.get(doc_id) else {
                        return Some(Ok(HttpResponse {
                            status: 404,
                            body: json!({ "error": { "code": "NOT_FOUND", "message": format!("doc {doc_id} not found") } }).to_string(),
                        }));
                    };
                    return Some(Ok(HttpResponse {
                        status: 200,
                        body: json!({
                            "id": d.id,
                            "layer": d.layer,
                            "description": d.description,
                            "enabled": d.enabled,
                            "priority": d.priority,
                            "rule_count": extract_dogwood_rule_ids(&d.source).len(),
                            "policy_hash": format!("doc_hash_{}", d.id),
                            "version": d.version,
                            "updated_at_ns": 1000,
                            "bindings": d.bindings,
                            "source": d.source,
                            "rules": []
                        })
                        .to_string(),
                    }));
                }

                if method == "PUT" {
                    let req = body.expect("policy put body");
                    let expected = req.get("expected_generation").and_then(Value::as_u64);
                    if let Some(exp) = expected
                        && exp != st.generation
                    {
                        return Some(Ok(HttpResponse {
                            status: 409,
                            body: json!({
                                "error": {
                                    "code": "POLICY_GENERATION_CONFLICT",
                                    "message": format!("expected {}, current {}", exp, st.generation)
                                }
                            })
                            .to_string(),
                        }));
                    }
                    let layer: PolicyLayer = serde_json::from_value(
                        req.get("layer").cloned().unwrap_or_else(|| json!("global")),
                    )
                    .unwrap();
                    let bindings: PolicyBindings = serde_json::from_value(
                        req.get("bindings").cloned().unwrap_or_else(|| json!({})),
                    )
                    .unwrap_or_default();
                    let next_ver = st
                        .documents
                        .get(doc_id)
                        .map_or(1, |d| d.version + 1);
                    let new_doc = MockPolicyDoc {
                        id: doc_id.to_string(),
                        layer,
                        description: req
                            .get("description")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        enabled: req.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                        priority: req.get("priority").and_then(Value::as_i64).unwrap_or(0) as i32,
                        source: req
                            .get("source")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        bindings,
                        version: next_ver,
                    };
                    let mut candidate = st.documents.clone();
                    candidate.insert(doc_id.to_string(), new_doc.clone());
                    if let Some(dup) = st.check_duplicate_rule_ids(&candidate) {
                        return Some(Ok(HttpResponse {
                            status: 400,
                            body: json!({
                                "error": {
                                    "code": "POLICY_ID_ERROR",
                                    "message": format!("duplicate policy id `{dup}`")
                                }
                            })
                            .to_string(),
                        }));
                    }
                    st.documents = candidate;
                    st.generation += 1;
                    return Some(Ok(HttpResponse {
                        status: 200,
                        body: json!({
                            "document": {
                                "id": new_doc.id,
                                "layer": new_doc.layer,
                                "description": new_doc.description,
                                "enabled": new_doc.enabled,
                                "priority": new_doc.priority,
                                "rule_count": extract_dogwood_rule_ids(&new_doc.source).len(),
                                "policy_hash": format!("doc_hash_{}", new_doc.id),
                                "version": new_doc.version,
                                "updated_at_ns": 1000,
                                "bindings": new_doc.bindings,
                                "source": new_doc.source,
                                "rules": []
                            },
                            "generation": st.generation,
                            "policy_hash": format!("pol_hash_gen_{}", st.generation),
                            "model_hash": format!("model_hash_gen_{}", st.generation),
                            "total_rule_count": 20,
                            "stable_ids": true,
                            "replayed_events": 0,
                            "warnings": []
                        })
                        .to_string(),
                    }));
                }

                if method == "DELETE" {
                    let expected = query_str.split('&').find_map(|kv| {
                        let (k, v) = kv.split_once('=')?;
                        (k == "expected_generation").then(|| v.parse::<u64>().ok()).flatten()
                    });
                    if let Some(exp) = expected
                        && exp != st.generation
                    {
                        return Some(Ok(HttpResponse {
                            status: 409,
                            body: json!({
                                "error": {
                                    "code": "POLICY_GENERATION_CONFLICT",
                                    "message": format!("expected {}, current {}", exp, st.generation)
                                }
                            })
                            .to_string(),
                        }));
                    }
                    if st.documents.remove(doc_id).is_none() {
                        return Some(Ok(HttpResponse {
                            status: 404,
                            body: json!({ "error": { "code": "NOT_FOUND", "message": format!("doc {doc_id} not found") } }).to_string(),
                        }));
                    }
                    st.generation += 1;
                    return Some(Ok(HttpResponse {
                        status: 200,
                        body: json!({
                            "deleted_id": doc_id,
                            "generation": st.generation,
                            "policy_hash": format!("pol_hash_gen_{}", st.generation),
                            "model_hash": format!("model_hash_gen_{}", st.generation),
                            "total_rule_count": 10,
                            "stable_ids": true,
                            "replayed_events": 0,
                            "warnings": []
                        })
                        .to_string(),
                    }));
                }
            }

            if method == "POST" && path_only == format!("{base}/v1/keys") {
                let req = body.expect("key create body");
                st.key_counter += 1;
                let n = st.key_counter;
                let key_id = format!("key_rsi_{n:02}");
                let agent_id = req["agent_id"].as_str().unwrap_or("unknown").to_string();
                let workspace_id = req["workspace_id"].as_str().unwrap_or("default").to_string();
                let req_deleg = req["require_delegation"].as_bool().unwrap_or(false);
                let roles: Vec<String> = req
                    .get("roles")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                st.keys.insert(
                    key_id.clone(),
                    MockKeyRecord {
                        key_id: key_id.clone(),
                        agent_id: agent_id.clone(),
                        workspace_id: workspace_id.clone(),
                        roles: roles.clone(),
                        require_delegation: req_deleg,
                        revoked: false,
                    },
                );
                return Some(Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "key_id": key_id,
                        "key": format!("{}{agent_id}_secret_{n:02}", concat!("grk_", "agt_")),
                        "agent_id": agent_id,
                        "workspace_id": workspace_id,
                        "group_id": workspace_id,
                        "roles": roles,
                        "require_delegation": req_deleg,
                        "created_at_ns": 1_000_000,
                        "expires_at_ns": 2_000_000,
                        "note": req.get("note").cloned().unwrap_or(Value::Null)
                    })
                    .to_string(),
                }));
            }

            if method == "GET" && path_only == format!("{base}/v1/keys") {
                let items: Vec<Value> = st
                    .keys
                    .values()
                    .map(|k| {
                        json!({
                            "key_id": k.key_id,
                            "agent_id": k.agent_id,
                            "workspace_id": k.workspace_id,
                            "group_id": k.workspace_id,
                            "roles": k.roles,
                            "require_delegation": k.require_delegation,
                            "created_at_ns": 1_000_000,
                            "revoked": k.revoked,
                            "status": if k.revoked { "revoked" } else { "active" }
                        })
                    })
                    .collect();
                return Some(Ok(HttpResponse {
                    status: 200,
                    body: json!({ "keys": items }).to_string(),
                }));
            }

            let keys_prefix = format!("{base}/v1/keys/");
            if method == "DELETE"
                && let Some(key_id) = path_only.strip_prefix(&keys_prefix)
            {
                if let Some(rec) = st.keys.get_mut(key_id) {
                    rec.revoked = true;
                    return Some(Ok(HttpResponse {
                        status: 200,
                        body: json!({ "key_id": key_id, "revoked": true }).to_string(),
                    }));
                }
                return Some(Ok(HttpResponse {
                    status: 404,
                    body: json!({ "error": { "code": "NOT_FOUND", "message": "key not found" } }).to_string(),
                }));
            }

            None
        });

        state
    }

    fn setup_live_pdp_mock(http: &MockRsiHttp, base_url: &str) -> Arc<Mutex<MockPdpState>> {
        setup_stateful_pdp_mock(http, base_url, MockPdpState::empty())
    }

    #[test]
    fn embedded_templates_are_non_empty_and_registry_is_valid_toml() {
        let templates = [
            ("registry.toml", RSI_REGISTRY_TEMPLATE),
            ("box.rsi.toml", RSI_BOX_TEMPLATE),
            ("00-rsi-guardrails.dw", RSI_POLICY_GUARDRAILS_TEMPLATE),
            ("10-role-evolver.dw", RSI_POLICY_EVOLVER_TEMPLATE),
            ("11-role-evaluator.dw", RSI_POLICY_EVALUATOR_TEMPLATE),
            ("12-role-promoter.dw", RSI_POLICY_PROMOTER_TEMPLATE),
        ];
        assert_eq!(templates.len(), 6);
        for (name, content) in templates {
            assert!(
                !content.trim().is_empty(),
                "embedded template {name} must not be empty"
            );
        }

        let reg = RegistryConfig::from_toml_str(RSI_REGISTRY_TEMPLATE)
            .expect("embedded registry.toml must parse and compile");
        reg.validate_strict()
            .expect("embedded registry.toml must pass strict role validation");
        assert!(reg.roles.contains_key("evolver"));
        assert!(reg.roles.contains_key("sub-evolver"));
        assert!(reg.roles.contains_key("harness-evaluator"));
        assert!(reg.roles.contains_key("promoter"));
        assert!(reg.roles.contains_key("rsi-redactor"));
    }

    #[test]
    fn custom_directory_rendering_updates_registry_and_all_policies_and_rejects_injections() {
        for bad in [
            "",
            "   ",
            "relative/path",
            "~/../escape",
            "/workspace/../etc",
            "/data/bad\"quote",
            "/data/bad\nline",
            "/data/bad\rline",
            "/data/bad\0nul",
            "/data/bad\ttab",
            "/data/bad\\slash",
            "/data/wild*",
            "/",
            "~/",
            "~",
            "/./",
        ] {
            assert!(
                validate_rsi_dir(bad, "--target-dir").is_err(),
                "expected invalid directory {bad:?} to be rejected"
            );
        }

        assert_eq!(
            validate_rsi_dir("/srv/rsi//target/", "--target-dir").unwrap(),
            "/srv/rsi/target"
        );
        assert_eq!(
            validate_rsi_dir("~/custom/./harness/", "--harness-dir").unwrap(),
            "~/custom/harness"
        );

        let overrides = RsiDirOverrides {
            target_dir: Some("/srv/infer/target/".into()),
            candidates_dir: Some("/srv/infer/candidates".into()),
            harness_dir: Some("/srv/infer/harness".into()),
            knowledge_dir: Some("~/infer/knowledge".into()),
            delivery_dir: Some("/srv/infer/delivery".into()),
            private_dir: Some("/srv/infer/private".into()),
        };

        let rendered = render_rsi_bundle(&overrides).expect("custom render should succeed");

        let parsed_reg = RegistryConfig::from_toml_str(&rendered.registry_toml)
            .expect("rendered registry.toml must be valid TOML");
        parsed_reg
            .validate_strict()
            .expect("rendered registry.toml must pass strict validation");
        let find_matchers = |id: &str| -> Vec<String> {
            parsed_reg
                .resources
                .iter()
                .find(|r| r.id == id)
                .unwrap()
                .matchers
                .clone()
        };
        assert!(find_matchers("rsi-target-repo").contains(&"fs:/srv/infer/target/**".to_string()));
        assert!(find_matchers("rsi-target-repo").contains(&"fs:/workspace/target/**".to_string()));
        assert!(
            find_matchers("rsi-candidates").contains(&"fs:/srv/infer/candidates/**".to_string())
        );
        assert!(
            find_matchers("rsi-harness-frozen").contains(&"fs:/srv/infer/harness/**".to_string())
        );
        assert!(find_matchers("rsi-knowledge").contains(&"fs:~/infer/knowledge/**".to_string()));
        assert!(find_matchers("rsi-delivery").contains(&"fs:/srv/infer/delivery/**".to_string()));
        assert!(find_matchers("rsi-secrets").contains(&"fs:/srv/infer/private/**".to_string()));

        assert!(
            rendered
                .guardrails_dw
                .contains(r#"context.input.path == "/srv/infer/harness""#)
        );
        assert_eq!(
            rendered
                .guardrails_dw
                .matches(r#"context.input.path like "/srv/infer/harness/*""#)
                .count(),
            2
        );
        assert!(
            rendered
                .evolver_dw
                .contains(r#"context.input.cwd like "/srv/infer/target/*""#)
        );
        assert!(
            rendered
                .evaluator_dw
                .contains(r#"context.input.path == "/srv/infer/harness""#)
        );
        assert_eq!(
            rendered
                .promoter_dw
                .matches(r#"context.input.path like "/srv/infer/candidates/*""#)
                .count(),
            3
        );
        assert_eq!(
            rendered
                .promoter_dw
                .matches(r#"context.input.path like "/srv/infer/delivery/*""#)
                .count(),
            3
        );
        assert_eq!(
            rendered
                .promoter_dw
                .matches(r#"context.input.path like "~/infer/knowledge/*""#)
                .count(),
            3
        );
    }

    #[test]
    fn rsi_init_offline_writes_templates_without_contacting_pdp_and_saves_state() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let http = MockRsiHttp::default();
        let runner = MockRsiRunner::default();

        let report = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "offline-ws".into(),
                offline: true,
                custom_dirs: RsiDirOverrides {
                    target_dir: Some("/opt/repo/target".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            |_| None,
        )
        .expect("offline init should succeed");

        assert!(report.offline);
        assert!(report.output_dir.is_absolute());
        assert_eq!(report.analyzer_status, AnalyzerPreflightStatus::SkippedNotFound);
        assert!(http.calls().is_empty(), "offline mode must not call PDP");
        assert!(report.env_file.is_none());
        let ex_path = report.offline_env_example.as_ref().unwrap();
        assert!(ex_path.is_file());
        let ex_raw = fs::read_to_string(ex_path).unwrap();
        assert!(ex_raw.contains("GRIMSEL_RSI_TARGET_DIR='/opt/repo/target'"));
        assert!(report.registry_path.is_file());
        assert!(report.box_template_path.is_file());
        assert_eq!(report.policy_paths.len(), 4);
        for p in &report.policy_paths {
            assert!(p.is_file(), "policy file {} must exist", p.display());
        }
        assert!(!report.output_dir.join(RSI_ENV_FILENAME).exists());
        assert!(
            fs::read_to_string(&report.registry_path)
                .unwrap()
                .contains("fs:/opt/repo/target/**")
        );

        let state = OwnershipState::load(&layout).unwrap();
        let rsi = state.rsi.expect("rsi state should be recorded");
        assert_eq!(rsi.active_workspace.as_deref(), Some("offline-ws"));
        let ws = rsi.workspaces.get("offline-ws").unwrap();
        assert!(ws.offline);
        assert!(ws.keys.is_empty());
        assert!(ws.output_dir.is_absolute());

        let err = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "offline-ws".into(),
                offline: true,
                force: false,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--force"), "{err}");
    }

    #[test]
    fn rsi_init_live_applies_registry_and_layered_policies_mints_5_keys_writes_0600_env_without_leaking_secrets() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let http = MockRsiHttp::default();
        let pdp_url = "http://127.0.0.1:8080";
        setup_live_pdp_mock(&http, pdp_url);

        let runner = MockRsiRunner::default();
        runner.set_exists("grimsel-analyzer", true);
        let admin_secret = concat!("grk_", "adm_", "liveadmin001");

        let report = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "prod-rsi".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_secret.into()),
                custom_dirs: RsiDirOverrides {
                    target_dir: Some("/data/prod/target".into()),
                    candidates_dir: Some("/data/prod/candidates".into()),
                    harness_dir: Some("/data/prod/harness".into()),
                    knowledge_dir: Some("/data/prod/knowledge".into()),
                    delivery_dir: Some("/data/prod/delivery".into()),
                    private_dir: Some("/data/prod/private".into()),
                },
                ttl_secs: Some(7200),
                ..Default::default()
            },
            |_| None,
        )
        .expect("live rsi init should succeed");

        assert!(!report.offline);
        assert!(report.output_dir.is_absolute());
        assert_eq!(report.analyzer_status, AnalyzerPreflightStatus::Passed);
        assert_eq!(report.generation, Some(15));
        assert_eq!(report.model_hash.as_deref(), Some("model_hash_gen_15"));
        assert_eq!(
            report.applied_policy_docs,
            vec![
                "rsi-guardrails",
                "rsi-role-evolver",
                "rsi-role-evaluator",
                "rsi-role-promoter"
            ]
        );
        assert_eq!(report.keys.len(), 5);

        // Verify grimsel-analyzer ran BOTH validate and perimeter with expected flags.
        let cmds = runner.commands();
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0].program, "grimsel-analyzer");
        assert_eq!(cmds[0].args[0], "validate");
        assert!(cmds[0].args.contains(&"--grimsel-schema".to_string()));
        assert_eq!(cmds[1].program, "grimsel-analyzer");
        assert_eq!(cmds[1].args[0], "perimeter");
        assert!(cmds[1].args.contains(&"--preset".to_string()));
        assert!(cmds[1].args.contains(&"grimsel-standard".to_string()));

        // Verify pre-mutation GET snapshots happened before any PUT/POST calls.
        let calls = http.calls();
        assert_eq!(calls[0].method, "GET");
        assert_eq!(calls[0].url, format!("{pdp_url}/v1/health"));
        assert_eq!(calls[1].method, "GET");
        assert_eq!(calls[1].url, format!("{pdp_url}/v1/registry"));
        assert_eq!(calls[2].method, "GET");
        assert_eq!(calls[2].url, format!("{pdp_url}/v1/policies/documents"));
        assert_eq!(calls[3].method, "PUT");
        assert_eq!(calls[3].url, format!("{pdp_url}/v1/registry"));
        assert_eq!(calls[3].bearer.as_deref(), Some(admin_secret));

        let expected_docs = [
            ("rsi-guardrails", "global", 0i64),
            ("rsi-role-evolver", "role", 10i64),
            ("rsi-role-evaluator", "role", 11i64),
            ("rsi-role-promoter", "role", 12i64),
        ];
        for (i, (doc_id, layer, prio)) in expected_docs.iter().enumerate() {
            let c = &calls[4 + i];
            assert_eq!(c.method, "PUT");
            assert_eq!(c.url, format!("{pdp_url}/v1/policies/documents/{doc_id}"));
            let body = c.body.as_ref().unwrap();
            assert_eq!(body["layer"], *layer);
            assert_eq!(body["priority"], *prio);
            assert_eq!(body["enabled"], true);
        }

        let key_calls: Vec<&RecordedHttpCall> = calls
            .iter()
            .filter(|c| c.method == "POST" && c.url == format!("{pdp_url}/v1/keys"))
            .collect();
        assert_eq!(key_calls.len(), 5);
        for (spec, call) in RSI_KEY_SPECS.iter().zip(key_calls.iter()) {
            let body = call.body.as_ref().unwrap();
            assert_eq!(body["agent_id"], spec.agent_id);
            assert_eq!(body["workspace_id"], "prod-rsi");
            assert_eq!(body["roles"], json!([spec.role]));
            assert_eq!(body["require_delegation"], spec.require_delegation);
            assert_eq!(body["ttl_secs"], 7200);
        }

        // Verify rsi.env permissions (0600), absolute template dir, and all 6 custom dir exports.
        let env_path = report.env_file.as_ref().unwrap();
        assert!(env_path.is_file());
        assert!(check_mode_0600(env_path).unwrap());
        let env_raw = fs::read_to_string(env_path).unwrap();
        let expected_tpl_export = format!(
            "export GRIMSEL_INFERRSI_TEMPLATE_DIR='{}'",
            report.output_dir.display()
        );
        for required_line in [
            "export GRIMSEL_URL='http://127.0.0.1:8080'",
            "export GRIMSEL_PDP_URL='http://127.0.0.1:8080'",
            "export GRIMSEL_WORKSPACE_ID='prod-rsi'",
            "export GRIMSEL_GROUP_ID='prod-rsi'",
            "export GRIMSEL_EVOLVER_KEY='",
            "export GRIMSEL_SUB_EVOLVER_KEY='",
            "export GRIMSEL_EVALUATOR_KEY='",
            "export GRIMSEL_PROMOTER_KEY='",
            "export GRIMSEL_REDACTOR_KEY='",
            "export INFERRSI_LIFECYCLE_HOOK='grimsel-inferrsi-hook'",
            "export INFERRSI_CONFINEMENT_BACKEND='grimsel-box'",
            expected_tpl_export.as_str(),
            "export GRIMSEL_RSI_TARGET_DIR='/data/prod/target'",
            "export GRIMSEL_RSI_CANDIDATES_DIR='/data/prod/candidates'",
            "export GRIMSEL_RSI_HARNESS_DIR='/data/prod/harness'",
            "export GRIMSEL_RSI_KNOWLEDGE_DIR='/data/prod/knowledge'",
            "export GRIMSEL_RSI_DELIVERY_DIR='/data/prod/delivery'",
            "export GRIMSEL_RSI_PRIVATE_DIR='/data/prod/private'",
        ] {
            assert!(
                env_raw.contains(required_line),
                "rsi.env missing expected export `{required_line}`:\n{env_raw}"
            );
        }

        // Verify ZERO plaintext secrets leak into state.json, human output, or JSON output.
        let state_raw = fs::read_to_string(layout.state_path()).unwrap();
        let text_out = format_rsi_init(&report, false).unwrap();
        let json_out = format_rsi_init(&report, true).unwrap();
        let secret_prefix = concat!("grk_", "agt_");
        for (label, content) in [
            ("state.json", state_raw.as_str()),
            ("stdout text", text_out.as_str()),
            ("stdout json", json_out.as_str()),
        ] {
            assert!(!content.contains(secret_prefix), "{label} leaked agent key");
            assert!(!content.contains(admin_secret), "{label} leaked admin key");
            assert!(content.contains("key_rsi_01"), "{label} missing key_id");
        }
    }

    #[test]
    fn rsi_init_analyzer_failure_fails_closed_before_mutating_pdp() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let pdp_url = "http://127.0.0.1:8080";

        // 1. Offline analyzer failure makes zero HTTP calls.
        let http_offline = MockRsiHttp::default();
        let runner = MockRsiRunner::default();
        runner.set_exists("grimsel-analyzer", true);
        runner.push_handler(|prog, args| {
            if prog == "grimsel-analyzer" && args.first() == Some(&"perimeter") {
                return Some(Ok(CommandOutput::err(1, "violation: exfiltration path")));
            }
            None
        });
        let err_off = run_rsi_init_with_env(
            &layout,
            &runner,
            &http_offline,
            &RsiInitOptions {
                offline: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap_err();
        assert!(err_off.to_string().contains("perimeter failed"), "{err_off}");
        assert!(http_offline.calls().is_empty());
        assert!(!layout.state_path().exists());

        // 2. Missing explicit --analyzer-bin fails closed before contacting PDP at all.
        let err_missing = run_rsi_init_with_env(
            &layout,
            &runner,
            &http_offline,
            &RsiInitOptions {
                analyzer_bin: Some(dir.path().join("nonexistent-analyzer")),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(concat!("grk_", "adm_", "failclosed").into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap_err();
        assert!(err_missing.to_string().contains("missing or not executable"));
        assert!(http_offline.calls().is_empty());

        // 3. Live analyzer preflight inspects the EFFECTIVE LIVE BUNDLE (starter + RSI) and
        //    makes ZERO mutating HTTP calls when analyzer fails.
        let http_live = MockRsiHttp::default();
        let _pdp_state = setup_stateful_pdp_mock(&http_live, pdp_url, MockPdpState::starter());
        let seen_effective_policy = Arc::new(Mutex::new(String::new()));
        let seen_effective_reg = Arc::new(Mutex::new(String::new()));
        let pol_ref = Arc::clone(&seen_effective_policy);
        let reg_ref = Arc::clone(&seen_effective_reg);
        let runner_live = MockRsiRunner::default();
        runner_live.set_exists("grimsel-analyzer", true);
        runner_live.push_handler(move |prog, args| {
            if prog == "grimsel-analyzer" && args.first() == Some(&"validate") {
                if let Some(pos) = args.iter().position(|a| *a == "--policy") {
                    *pol_ref.lock().unwrap() = fs::read_to_string(args[pos + 1]).unwrap();
                }
                if let Some(pos) = args.iter().position(|a| *a == "--registry") {
                    *reg_ref.lock().unwrap() = fs::read_to_string(args[pos + 1]).unwrap();
                }
                return Some(Ok(CommandOutput::err(1, "cross-doc defect")));
            }
            None
        });

        let err_live = run_rsi_init_with_env(
            &layout,
            &runner_live,
            &http_live,
            &RsiInitOptions {
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(concat!("grk_", "adm_", "failclosed").into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap_err();
        assert!(err_live.to_string().contains("validate failed"), "{err_live}");
        assert!(
            http_live.calls().iter().all(|c| c.method == "GET"),
            "live analyzer failure must make ZERO mutating HTTP calls"
        );
        let staged_pol = seen_effective_policy.lock().unwrap();
        assert!(staged_pol.contains("00-global-guardrails"));
        assert!(staged_pol.contains("global_rsi_harness_frozen_write_lock"));
        assert!(staged_pol.contains("role_coder_fs_read"));
        assert!(staged_pol.contains("role_evolver_fs_read"));
        let staged_reg = seen_effective_reg.lock().unwrap();
        assert!(staged_reg.contains("paseo-grimsel-*"));
        assert!(staged_reg.contains("rsi-evolver"));
        assert!(!layout.state_path().exists());
    }

    #[test]
    fn rsi_init_additive_merge_preserves_starter_model_and_replace_model_restores_on_detach() {
        let dir = TempDir::new().unwrap();
        let pdp_url = "http://127.0.0.1:8080";
        let admin_key = concat!("grk_", "adm_", "stock01");
        let runner = MockRsiRunner::default();

        // Part A: Default additive merge preserves 00-global-guardrails enabled + all starter roles/agents/resources.
        let layout_add = HomeLayout::from_root(dir.path().join("home-add"));
        let http_add = MockRsiHttp::default();
        let pdp_add = setup_stateful_pdp_mock(&http_add, pdp_url, MockPdpState::starter());
        let orig_starter_hash = pdp_add.lock().unwrap().registry.canonical_hash();
        let orig_doc_ids: BTreeSet<String> = pdp_add.lock().unwrap().documents.keys().cloned().collect();

        let report_add = run_rsi_init_with_env(
            &layout_add,
            &runner,
            &http_add,
            &RsiInitOptions {
                workspace: "coexist-ws".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .expect("default additive init should coexist cleanly with starter model");

        {
            let st = pdp_add.lock().unwrap();
            assert!(
                st.documents["00-global-guardrails"].enabled,
                "default additive init must NOT disable 00-global-guardrails"
            );
            assert_eq!(st.documents.len(), 11);
            assert!(st.documents.values().all(|d| d.enabled));
            let rsi_guard_ids = extract_dogwood_rule_ids(&st.documents["rsi-guardrails"].source);
            assert_eq!(
                rsi_guard_ids,
                BTreeSet::from([
                    "global_rsi_harness_frozen_write_lock".to_string(),
                    "global_rsi_harness_frozen_read_lock".to_string(),
                ])
            );
            assert!(st.registry.roles.contains_key("coder"));
            assert!(st.registry.roles.contains_key("evolver"));
            assert!(st.registry.agents.iter().any(|a| a.id == "paseo-grimsel-*"));
            assert!(st.registry.agents.iter().any(|a| a.id == "rsi-evolver"));
        }
        assert!(report_add.notes.iter().any(|n| n.contains("Coexisting")));

        // Detaching restores exact starter docs & registry!
        let det_add = run_rsi_detach_with_env(
            &layout_add,
            &http_add,
            &RsiDetachOptions {
                workspace: Some("coexist-ws".into()),
                admin_key: Some(admin_key.into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(det_add.detached);
        assert!(det_add.registry_restored);
        assert_eq!(det_add.deleted_policy_docs.len(), 4);
        {
            let st = pdp_add.lock().unwrap();
            let final_doc_ids: BTreeSet<String> = st.documents.keys().cloned().collect();
            assert_eq!(final_doc_ids, orig_doc_ids);
            assert!(st.documents.values().all(|d| d.enabled));
            assert_eq!(st.registry.canonical_hash(), orig_starter_hash);
        }

        // Part B: Explicit --replace-model replaces registry & disables 00-global-guardrails, then restores both on detach.
        let layout_rep = HomeLayout::from_root(dir.path().join("home-rep"));
        let http_rep = MockRsiHttp::default();
        let pdp_rep = setup_stateful_pdp_mock(&http_rep, pdp_url, MockPdpState::starter());

        let report_rep = run_rsi_init_with_env(
            &layout_rep,
            &runner,
            &http_rep,
            &RsiInitOptions {
                workspace: "replace-ws".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                skip_analyzer: true,
                replace_model: true,
                ..Default::default()
            },
            |_| None,
        )
        .expect("--replace-model init should succeed");

        {
            let st = pdp_rep.lock().unwrap();
            assert!(!st.documents["00-global-guardrails"].enabled);
            assert!(!st.registry.roles.contains_key("coder"));
            assert!(st.registry.roles.contains_key("evolver"));
            let rsi_guard_ids = extract_dogwood_rule_ids(&st.documents["rsi-guardrails"].source);
            assert!(rsi_guard_ids.contains("global_allow_system_runtime_read"));
            assert!(rsi_guard_ids.contains("global_rsi_harness_frozen_write_lock"));
        }
        assert!(
            report_rep
                .notes
                .iter()
                .any(|n| n.contains("00-global-guardrails"))
        );

        let det_rep = run_rsi_detach_with_env(
            &layout_rep,
            &http_rep,
            &RsiDetachOptions {
                workspace: Some("replace-ws".into()),
                admin_key: Some(admin_key.into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(det_rep.detached);
        assert!(det_rep.registry_restored);
        assert_eq!(det_rep.reenabled_policy_docs, vec!["00-global-guardrails"]);
        {
            let st = pdp_rep.lock().unwrap();
            let final_doc_ids: BTreeSet<String> = st.documents.keys().cloned().collect();
            assert_eq!(final_doc_ids, orig_doc_ids);
            assert!(st.documents["00-global-guardrails"].enabled);
            assert_eq!(st.registry.canonical_hash(), orig_starter_hash);
        }
    }

    #[test]
    fn rsi_init_conflict_detection_fails_closed_before_mutation_without_replace_model() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let pdp_url = "http://127.0.0.1:8080";
        let admin_key = concat!("grk_", "adm_", "conflict01");
        let runner = MockRsiRunner::default();

        // Pre-existing conflicting non-RSI `evolver` role with different parents.
        let mut initial = MockPdpState::starter();
        initial
            .registry
            .roles
            .insert("evolver".to_string(), vec!["coder".to_string()]);
        let http = MockRsiHttp::default();
        let _pdp = setup_stateful_pdp_mock(&http, pdp_url, initial);

        let err = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "ws-conflict".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("registry conflict"), "{err}");
        assert!(err.to_string().contains("--replace-model"), "{err}");
        assert!(
            http.calls().iter().all(|c| c.method == "GET"),
            "conflict must fail closed before any mutating HTTP call"
        );
    }

    #[test]
    fn rsi_multi_workspace_coexistence_and_preserves_operator_additions_on_last_detach() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let pdp_url = "http://127.0.0.1:8080";
        let admin_key = concat!("grk_", "adm_", "multi01");
        let runner = MockRsiRunner::default();
        let http = MockRsiHttp::default();
        let pdp = setup_stateful_pdp_mock(&http, pdp_url, MockPdpState::starter());

        // Init ws1 with /data/a/target
        let r1 = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "ws1".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                custom_dirs: RsiDirOverrides {
                    target_dir: Some("/data/a/target".into()),
                    harness_dir: Some("/data/a/harness".into()),
                    ..Default::default()
                },
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();

        // Init ws2 with /data/b/target
        let _r2 = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "ws2".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                custom_dirs: RsiDirOverrides {
                    target_dir: Some("/data/b/target".into()),
                    ..Default::default()
                },
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();

        {
            let st = pdp.lock().unwrap();
            let target_res = st
                .registry
                .resources
                .iter()
                .find(|r| r.id == "rsi-target-repo")
                .unwrap();
            assert!(target_res.matchers.contains(&"fs:/data/a/target/**".to_string()));
            assert!(target_res.matchers.contains(&"fs:/data/b/target/**".to_string()));
            let evolver_src = &st.documents["rsi-role-evolver"].source;
            assert!(evolver_src.contains("/data/a/target"));
            assert!(evolver_src.contains("/data/b/target"));
        }

        // Simulate an unrelated operator agent added while RSI was attached.
        {
            let mut st = pdp.lock().unwrap();
            st.registry.agents.push(AgentRegistryEntry {
                id: "operator-custom-agent".to_string(),
                roles: vec!["reviewer".to_string()],
                ..Default::default()
            });
        }

        // Detach ws1 -> /data/a/* removed from shared PDP model, /data/b/target stays, ws2 keys stay active!
        let d1 = run_rsi_detach_with_env(
            &layout,
            &http,
            &RsiDetachOptions {
                workspace: Some("ws1".into()),
                admin_key: Some(admin_key.into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(d1.detached);
        assert!(d1.shared_model_updated);
        assert!(d1.deleted_policy_docs.is_empty());
        assert!(!r1.output_dir.exists());
        {
            let st = pdp.lock().unwrap();
            assert_eq!(st.documents.len(), 11);
            let target_res = st
                .registry
                .resources
                .iter()
                .find(|r| r.id == "rsi-target-repo")
                .unwrap();
            assert!(!target_res.matchers.contains(&"fs:/data/a/target/**".to_string()));
            assert!(target_res.matchers.contains(&"fs:/data/b/target/**".to_string()));
            let evolver_src = &st.documents["rsi-role-evolver"].source;
            assert!(!evolver_src.contains("/data/a/target"));
            assert!(evolver_src.contains("/data/b/target"));
        }

        // Detach ws2 (last active) -> RSI docs & RSI registry entries removed, starter + operator-custom-agent preserved!
        let d2 = run_rsi_detach_with_env(
            &layout,
            &http,
            &RsiDetachOptions {
                workspace: Some("ws2".into()),
                admin_key: Some(admin_key.into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(d2.detached);
        assert!(d2.registry_restored);
        assert_eq!(d2.deleted_policy_docs.len(), 4);
        {
            let st = pdp.lock().unwrap();
            assert_eq!(st.documents.len(), 7);
            assert!(st.documents.values().all(|d| d.enabled));
            assert!(!st.registry.roles.contains_key("evolver"));
            assert!(st.registry.roles.contains_key("coder"));
            assert!(
                st.registry
                    .agents
                    .iter()
                    .any(|a| a.id == "operator-custom-agent"),
                "last detach must preserve unrelated operator additions made while RSI was attached"
            );
            assert!(st.keys.values().all(|k| k.revoked));
        }
        assert!(OwnershipState::load(&layout).unwrap().rsi.is_none());
    }

    #[test]
    fn rsi_init_save_state_failure_triggers_full_compensating_rollback() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let pdp_url = "http://127.0.0.1:8080";
        let admin_key = concat!("grk_", "adm_", "rb01");
        let runner = MockRsiRunner::default();
        let http = MockRsiHttp::default();
        let pdp = setup_stateful_pdp_mock(&http, pdp_url, MockPdpState::starter());
        let orig_hash = pdp.lock().unwrap().registry.canonical_hash();
        let orig_docs: BTreeSet<String> = pdp.lock().unwrap().documents.keys().cloned().collect();

        let err = run_rsi_init_with_hooks(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "rb-ws".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                skip_analyzer: true,
                replace_model: true,
                ..Default::default()
            },
            |_| None,
            |_layout, _state| Err(CliError::Other("simulated state.json write failure".into())),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("simulated state.json write failure"),
            "{err}"
        );

        let st = pdp.lock().unwrap();
        assert_eq!(
            st.keys.len(),
            5,
            "all 5 keys were minted before save_state failed"
        );
        assert!(
            st.keys.values().all(|k| k.revoked),
            "rollback must revoke all 5 minted keys"
        );
        let cur_docs: BTreeSet<String> = st.documents.keys().cloned().collect();
        assert_eq!(
            cur_docs, orig_docs,
            "rollback must delete all newly created RSI policy docs"
        );
        assert!(
            st.documents["00-global-guardrails"].enabled,
            "rollback must re-enable disabled stock 00-global-guardrails"
        );
        assert_eq!(
            st.registry.canonical_hash(),
            orig_hash,
            "rollback must restore exact prior registry"
        );
        assert!(
            !layout
                .rsi_workspace_dir("rb-ws")
                .join(RSI_ENV_FILENAME)
                .exists(),
            "rollback must delete rsi.env containing revoked secrets"
        );
        let persisted = OwnershipState::load(&layout).unwrap();
        assert!(
            persisted.rsi.is_none(),
            "clean rollback must restore prior state.json without dangling baseline"
        );
    }

    #[test]
    fn rsi_init_offline_preserves_live_workspace_recovery_state() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let pdp_url = "http://127.0.0.1:8080";
        let admin_key = concat!("grk_", "adm_", "offkeep01");
        let runner = MockRsiRunner::default();
        let http = MockRsiHttp::default();
        let _pdp = setup_stateful_pdp_mock(&http, pdp_url, MockPdpState::starter());

        let live_rep = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "live-ws".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();

        // 1. Offline re-init targeting the SAME output directory must be rejected even with --force.
        let err_same = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "live-ws".into(),
                offline: true,
                force: true,
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap_err();
        assert!(err_same.to_string().contains("--offline"), "{err_same}");

        // 2. Offline render to a SEPARATE --output-dir succeeds while preserving ALL live keys & baseline!
        let separate_dir = dir.path().join("offline-copy");
        let off_rep = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "live-ws".into(),
                output_dir: Some(separate_dir.clone()),
                offline: true,
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(off_rep.offline);
        assert!(separate_dir.join("registry.toml").is_file());

        let state = OwnershipState::load(&layout).unwrap();
        let rsi = state.rsi.unwrap();
        let ws = rsi.workspaces.get("live-ws").unwrap();
        assert!(!ws.offline, "live workspace must remain live");
        assert_eq!(ws.keys.len(), 5, "live keys must never be erased");
        assert_eq!(ws.output_dir, live_rep.output_dir);
        assert_eq!(ws.last_offline_render_dir.as_deref(), Some(separate_dir.as_path()));
        assert!(rsi.pdp_baselines.contains_key(pdp_url));
    }

    #[test]
    fn rsi_detach_partial_failure_retains_recovery_state_surfaces_in_status_and_retries_cleanly() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let pdp_url = "http://127.0.0.1:8080";
        let admin_key = concat!("grk_", "adm_", "retry01");
        let runner = MockRsiRunner::default();
        let http = MockRsiHttp::default();
        let pdp = setup_stateful_pdp_mock(&http, pdp_url, MockPdpState::starter());
        let orig_hash = pdp.lock().unwrap().registry.canonical_hash();

        let init_rep = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "retry-ws".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();

        // Inject outage on DELETE /v1/keys/key_rsi_03 and DELETE /v1/policies/documents/rsi-guardrails.
        let fail_active = Arc::new(Mutex::new(true));
        let fail_ref = Arc::clone(&fail_active);
        http.push_handler(move |method, url, _body, _bearer| {
            if !*fail_ref.lock().unwrap() {
                return None;
            }
            if method == "DELETE"
                && (url.ends_with("/v1/keys/key_rsi_03")
                    || url.contains("/v1/policies/documents/rsi-guardrails"))
            {
                return Some(Ok(HttpResponse {
                    status: 500,
                    body: json!({ "error": { "code": "INTERNAL_ERROR", "message": "transient outage" } }).to_string(),
                }));
            }
            None
        });

        let partial = run_rsi_detach_with_env(
            &layout,
            &http,
            &RsiDetachOptions {
                workspace: Some("retry-ws".into()),
                admin_key: Some(admin_key.into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(!partial.detached);
        assert!(partial.partial_cleanup);
        assert_eq!(partial.remaining_key_ids, vec!["key_rsi_03"]);
        assert!(!partial.errors.is_empty());
        assert!(
            init_rep.output_dir.join(RSI_ENV_FILENAME).is_file(),
            "local files must remain intact while remote cleanup is incomplete"
        );

        // state.json retains recovery state & baseline, and status surfaces pending_cleanup clearly.
        let mid_state = OwnershipState::load(&layout).unwrap();
        let mid_rsi = mid_state.rsi.as_ref().unwrap();
        let mid_ws = mid_rsi.workspaces.get("retry-ws").unwrap();
        assert!(mid_ws.pending_cleanup);
        assert!(mid_ws.pending_remote_model_cleanup);
        assert_eq!(mid_ws.keys.len(), 1);
        assert_eq!(mid_ws.keys[0].key_id, "key_rsi_03");
        assert!(mid_rsi.pdp_baselines.contains_key(pdp_url));

        let status = run_rsi_status_with_env(
            &layout,
            &http,
            &RsiStatusOptions {
                workspace: Some("retry-ws".into()),
                admin_key: Some(admin_key.into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(status.pending_cleanup);
        assert!(status.last_cleanup_error.is_some());
        let status_txt = format_rsi_status(&status, false).unwrap();
        assert!(status_txt.contains("PENDING PARTIAL CLEANUP"));

        // Clear outage -> retry detach succeeds completely!
        *fail_active.lock().unwrap() = false;
        let retry_rep = run_rsi_detach_with_env(
            &layout,
            &http,
            &RsiDetachOptions {
                workspace: Some("retry-ws".into()),
                admin_key: Some(admin_key.into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(retry_rep.detached);
        assert!(!retry_rep.partial_cleanup);
        assert!(retry_rep.registry_restored);
        assert!(!init_rep.output_dir.exists());
        assert!(OwnershipState::load(&layout).unwrap().rsi.is_none());
        let st = pdp.lock().unwrap();
        assert_eq!(st.documents.len(), 7);
        assert_eq!(st.registry.canonical_hash(), orig_hash);
        assert!(st.keys.values().all(|k| k.revoked));
    }

    #[test]
    fn rsi_detach_requires_matching_managed_marker_and_retains_state_when_dir_missing() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let http = MockRsiHttp::default();
        let runner = MockRsiRunner::default();

        let rep = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "marker-ws".into(),
                offline: true,
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();

        // Tamper marker to belong to a different workspace -> detach must refuse deletion and retain state!
        fs::write(
            rep.output_dir.join(RSI_MANAGED_MARKER_FILENAME),
            "workspace=other-ws\n",
        )
        .unwrap();
        let bad_marker = run_rsi_detach_with_env(
            &layout,
            &http,
            &RsiDetachOptions {
                workspace: Some("marker-ws".into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(!bad_marker.detached);
        assert!(bad_marker.partial_cleanup);
        assert!(rep.registry_path.is_file());
        assert!(OwnershipState::load(&layout).unwrap().rsi.is_some());

        // Delete the output_dir completely -> detach without --keep-files still refuses to silently claim clean removal!
        fs::remove_dir_all(&rep.output_dir).unwrap();
        let missing_dir = run_rsi_detach_with_env(
            &layout,
            &http,
            &RsiDetachOptions {
                workspace: Some("marker-ws".into()),
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(!missing_dir.detached);
        assert!(missing_dir.partial_cleanup);
        assert!(OwnershipState::load(&layout).unwrap().rsi.is_some());

        // Passing --keep-files finishes clearing state cleanly.
        let finished = run_rsi_detach_with_env(
            &layout,
            &http,
            &RsiDetachOptions {
                workspace: Some("marker-ws".into()),
                keep_files: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();
        assert!(finished.detached);
        assert!(!finished.partial_cleanup);
        assert!(OwnershipState::load(&layout).unwrap().rsi.is_none());
    }

    #[test]
    fn rsi_status_verifies_local_files_0600_mode_and_live_health_and_key_status() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let http = MockRsiHttp::default();
        let pdp_url = "http://127.0.0.1:8080";
        let pdp = setup_live_pdp_mock(&http, pdp_url);

        let runner = MockRsiRunner::default();
        let admin_key = concat!("grk_", "adm_", "status01");
        let init_rep = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "eval-ws".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();

        // Mark key 2 revoked and delete key 3 from PDP state to verify all 3 key states.
        {
            let mut st = pdp.lock().unwrap();
            st.keys.get_mut("key_rsi_02").unwrap().revoked = true;
            st.keys.remove("key_rsi_03");
        }

        let status = run_rsi_status_with_env(
            &layout,
            &http,
            &RsiStatusOptions {
                workspace: None,
                pdp_url: None,
                admin_key: Some(admin_key.into()),
            },
            |_| None,
        )
        .unwrap();

        assert_eq!(status.workspace_id, "eval-ws");
        assert!(status.configured);
        assert!(!status.pending_cleanup);
        assert!(status.files.registry_present);
        assert!(status.files.box_template_present);
        assert!(status.files.policies_present.values().all(|v| *v));
        assert!(status.files.env_file_present);
        assert!(status.files.env_file_mode_0600);
        assert!(status.pdp_reachable);
        assert_eq!(status.pdp_status.as_deref(), Some("ok"));
        assert_eq!(status.live_model_hash.as_deref(), Some("model_hash_gen_15"));

        let key_statuses: HashMap<&str, &str> = status
            .keys
            .iter()
            .map(|k| (k.key_id.as_str(), k.status.as_str()))
            .collect();
        assert_eq!(key_statuses.get("key_rsi_01"), Some(&"active"));
        assert_eq!(key_statuses.get("key_rsi_02"), Some(&"revoked"));
        assert_eq!(key_statuses.get("key_rsi_03"), Some(&"missing"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let env_path = init_rep.env_file.as_ref().unwrap();
            fs::set_permissions(env_path, fs::Permissions::from_mode(0o644)).unwrap();
            let loose = run_rsi_status_with_env(
                &layout,
                &http,
                &RsiStatusOptions {
                    admin_key: Some(admin_key.into()),
                    ..Default::default()
                },
                |_| None,
            )
            .unwrap();
            assert!(loose.files.env_file_present);
            assert!(!loose.files.env_file_mode_0600);
            assert!(loose.notes.iter().any(|n| n.contains("0600")));
        }

        let json_str = format_rsi_status(&status, true).unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["workspace_id"], "eval-ws");
    }

    #[test]
    fn rsi_detach_revokes_keys_tolerates_404_cleans_managed_files_and_supports_keep_files() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let http = MockRsiHttp::default();
        let pdp_url = "http://127.0.0.1:8080";
        let pdp = setup_live_pdp_mock(&http, pdp_url);

        let user_target = dir.path().join("user-target-repo");
        fs::create_dir_all(&user_target).unwrap();
        let user_code = user_target.join("engine.rs");
        fs::write(&user_code, "fn main() {}\n").unwrap();

        let runner = MockRsiRunner::default();
        let admin_key = concat!("grk_", "adm_", "detach01");
        let init_rep = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "detach-ws".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                custom_dirs: RsiDirOverrides {
                    target_dir: Some(user_target.to_string_lossy().into_owned()),
                    ..Default::default()
                },
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();

        // Remove key_rsi_02 from PDP so DELETE /v1/keys/key_rsi_02 returns 404.
        pdp.lock().unwrap().keys.remove("key_rsi_02");

        let detach_rep = run_rsi_detach_with_env(
            &layout,
            &http,
            &RsiDetachOptions {
                workspace: Some("detach-ws".into()),
                pdp_url: None,
                admin_key: Some(admin_key.into()),
                keep_files: false,
                skip_revoke: false,
            },
            |_| None,
        )
        .unwrap();

        assert!(detach_rep.detached);
        assert!(!detach_rep.partial_cleanup);
        assert!(detach_rep.registry_restored);
        assert_eq!(detach_rep.deleted_policy_docs.len(), 4);
        assert_eq!(detach_rep.key_revocations.len(), 5);
        assert_eq!(
            detach_rep.key_revocations[0].status,
            RsiKeyRevokeStatus::Revoked
        );
        assert_eq!(
            detach_rep.key_revocations[1].status,
            RsiKeyRevokeStatus::AlreadyRevokedOrMissing
        );
        assert_eq!(
            detach_rep.key_revocations[4].status,
            RsiKeyRevokeStatus::Revoked
        );
        // Managed marker must be removed LAST.
        assert_eq!(
            detach_rep
                .removed_files
                .last()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str()),
            Some(RSI_MANAGED_MARKER_FILENAME)
        );
        assert!(!init_rep.output_dir.join(RSI_ENV_FILENAME).exists());
        assert!(!init_rep.registry_path.exists());
        assert!(
            user_code.is_file(),
            "detach must NEVER touch user target repository files"
        );

        let state = OwnershipState::load(&layout).unwrap();
        assert!(state.rsi.is_none(), "state.rsi must be cleared when empty");

        // Second scenario: --keep-files and --skip-revoke preserve files and skip DELETE /v1/keys/* calls.
        let init_keep = run_rsi_init_with_env(
            &layout,
            &runner,
            &http,
            &RsiInitOptions {
                workspace: "keep-ws".into(),
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(admin_key.into()),
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap();

        let calls_before = http.calls().len();
        let detach_keep = run_rsi_detach_with_env(
            &layout,
            &http,
            &RsiDetachOptions {
                workspace: Some("keep-ws".into()),
                pdp_url: None,
                admin_key: Some(admin_key.into()),
                keep_files: true,
                skip_revoke: true,
            },
            |_| None,
        )
        .unwrap();

        assert!(detach_keep.detached);
        assert!(detach_keep.files_kept);
        assert!(detach_keep.removed_files.is_empty());
        assert!(
            detach_keep
                .key_revocations
                .iter()
                .all(|k| k.status == RsiKeyRevokeStatus::Skipped)
        );
        let new_calls = &http.calls()[calls_before..];
        assert!(
            !new_calls
                .iter()
                .any(|c| c.method == "DELETE" && c.url.contains("/v1/keys/")),
            "--skip-revoke must skip key DELETE calls"
        );
        assert!(init_keep.output_dir.join(RSI_ENV_FILENAME).is_file());
        assert!(init_keep.registry_path.is_file());
        assert!(OwnershipState::load(&layout).unwrap().rsi.is_none());
    }

    #[test]
    fn legacy_state_json_without_rsi_field_deserializes_cleanly() {
        let legacy_json = r#"{
            "schema_version": 1,
            "installed_version": "0.2.0",
            "grimsel": null,
            "openhands": null,
            "paseo": null
        }"#;
        let state: OwnershipState = serde_json::from_str(legacy_json)
            .expect("legacy state.json without rsi field must deserialize");
        assert!(state.rsi.is_none());

        let serialized = serde_json::to_string(&state).unwrap();
        assert!(
            !serialized.contains("\"rsi\""),
            "None rsi field should be omitted from state.json"
        );
    }

    #[test]
    fn shell_single_quote_and_pdp_url_resolution_work_safely() {
        assert_eq!(shell_single_quote("simple").unwrap(), "'simple'");
        assert_eq!(
            shell_single_quote("a'b$HOME`id`").unwrap(),
            "'a'\"'\"'b$HOME`id`'"
        );
        assert!(shell_single_quote("bad\nline").is_err());
        assert!(shell_single_quote("bad\0nul").is_err());

        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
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

        assert_eq!(
            resolve_rsi_pdp_url_with_env(None, None, &layout, |_| None).unwrap(),
            "http://127.0.0.1:18080"
        );
        assert_eq!(
            resolve_rsi_pdp_url_with_env(None, None, &layout, |k| {
                (k == ENV_GRIMSEL_PDP_URL).then(|| "http://127.0.0.1:19090/".into())
            })
            .unwrap(),
            "http://127.0.0.1:19090"
        );
        assert_eq!(
            resolve_rsi_pdp_url_with_env(None, None, &layout, |k| match k {
                ENV_GRIMSEL_URL => Some("http://127.0.0.1:20080/".into()),
                ENV_GRIMSEL_PDP_URL => Some("http://127.0.0.1:19090/".into()),
                _ => None,
            })
            .unwrap(),
            "http://127.0.0.1:20080"
        );
        assert_eq!(
            resolve_rsi_pdp_url_with_env(
                Some("https://pdp.example.test/"),
                None,
                &layout,
                |k| (k == ENV_GRIMSEL_URL).then(|| "http://127.0.0.1:20080".into())
            )
            .unwrap(),
            "https://pdp.example.test"
        );
    }

    #[test]
    fn rsi_init_poisoned_pdp_fails_closed_and_partial_key_mint_rolls_back_all_remote_mutations() {
        let dir = TempDir::new().unwrap();
        let layout = HomeLayout::from_root(dir.path().join("home"));
        let runner = MockRsiRunner::default();
        let pdp_url = "http://127.0.0.1:8080";

        // 1. Poisoned PDP fails closed before applying registry or policies.
        let http_poison = MockRsiHttp::default();
        http_poison.push_handler(move |method, url, _body, _bearer| {
            if method == "GET" && url == format!("{pdp_url}/v1/health") {
                return Some(Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "status": "poisoned",
                        "generation": 1,
                        "policy_hash": "h",
                        "model_hash": "m",
                        "retained_events": 0,
                        "retention_secs": 3600,
                        "poisoned": true
                    })
                    .to_string(),
                }));
            }
            None
        });
        let err = run_rsi_init_with_env(
            &layout,
            &runner,
            &http_poison,
            &RsiInitOptions {
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(concat!("grk_", "adm_", "poison01").into()),
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not ready"), "{err}");
        assert_eq!(http_poison.calls().len(), 1);

        // 2. Failure on 3rd key revokes keys 1 & 2, deletes all 4 RSI docs, AND restores prior starter registry!
        let http_partial = MockRsiHttp::default();
        let pdp_partial = setup_stateful_pdp_mock(&http_partial, pdp_url, MockPdpState::starter());
        let orig_hash = pdp_partial.lock().unwrap().registry.canonical_hash();
        let post_count = Arc::new(Mutex::new(0usize));
        let post_count_ref = Arc::clone(&post_count);
        http_partial.push_handler(move |method, url, _body, _bearer| {
            if method == "POST" && url == format!("{pdp_url}/v1/keys") {
                let mut c = post_count_ref.lock().unwrap();
                *c += 1;
                if *c == 3 {
                    return Some(Ok(HttpResponse {
                        status: 500,
                        body: json!({ "error": { "code": "INTERNAL_ERROR", "message": "key store full" } }).to_string(),
                    }));
                }
            }
            None
        });

        let err_key = run_rsi_init_with_env(
            &layout,
            &runner,
            &http_partial,
            &RsiInitOptions {
                pdp_url: Some(pdp_url.into()),
                admin_key: Some(concat!("grk_", "adm_", "partial01").into()),
                skip_analyzer: true,
                ..Default::default()
            },
            |_| None,
        )
        .unwrap_err();
        assert!(err_key.to_string().contains("key store full"), "{err_key}");
        let revoked_key_urls: Vec<String> = http_partial
            .calls()
            .into_iter()
            .filter(|c| c.method == "DELETE" && c.url.contains("/v1/keys/"))
            .map(|c| c.url)
            .collect();
        assert_eq!(
            revoked_key_urls,
            vec![
                format!("{pdp_url}/v1/keys/key_rsi_02"),
                format!("{pdp_url}/v1/keys/key_rsi_01"),
            ]
        );
        let st = pdp_partial.lock().unwrap();
        assert_eq!(st.documents.len(), 7, "all 4 RSI policy docs must be rolled back");
        assert_eq!(st.registry.canonical_hash(), orig_hash, "prior registry must be restored");
        assert!(OwnershipState::load(&layout).unwrap().rsi.is_none());
    }
}
