//! Three-layer policy governance stores: multi-policy documents, agent role hierarchy,
//! dynamic resource groups, policy directory loader, and bootstrap TOML configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use dbox_proto::{
    AgentRoleBinding, ApiError, DocumentSpan, ListResourceGroupsResponse, ListRolesResponse,
    McpSchemaEntry, PolicyBindings, PolicyDocumentDetail, PolicyDocumentSummary, PolicyLayer,
    PolicyRuleInfo, ResourceGroup, ResourceMatcher, ResourceMatcherKind, RoleSummary,
    ValidatePolicyDocumentRequest, error_code, normalize_host, normalize_pattern_path, sha256_hex,
};
use serde::{Deserialize, Serialize};

/// Durable log metadata key storing persisted multi-policy documents.
pub(crate) const META_POLICY_DOCUMENTS: &str = "dbox.policy.documents.v1";
/// Durable log metadata key storing persisted role definitions and agent role bindings.
pub(crate) const META_ROLES: &str = "dbox.roles.v1";
/// Durable log metadata key storing persisted dynamic resource groups.
pub(crate) const META_RESOURCE_GROUPS: &str = "dbox.resource_groups.v1";
/// Document ID used when syncing legacy single-policy operations into the document store.
pub(crate) const DEFAULT_POLICY_DOC_ID: &str = "default";

const POLICY_DOCUMENTS_VERSION: u8 = 1;
const ROLES_STORE_VERSION: u8 = 1;
const RESOURCE_GROUPS_VERSION: u8 = 1;
const MAX_ID_LEN: usize = 128;
const MAX_POLICY_DIR_DEPTH: usize = 2;

fn read_lock<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|err| err.into_inner())
}

fn write_lock<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|err| err.into_inner())
}

/// Validates a policy document ID (`1..=128` ASCII `[a-zA-Z0-9._-]`, neither `.`, `..`,
/// nor the reserved route name `validate`).
pub(crate) fn validate_doc_id(raw: &str) -> Result<String, ApiError> {
    if raw.eq_ignore_ascii_case("validate") {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid document id `{raw}`: `validate` is reserved"),
        ));
    }
    validate_slug_id(raw, "document id")
}

/// Validates a resource group ID (`1..=128` ASCII `[a-zA-Z0-9._-]`, neither `.` nor `..`).
pub(crate) fn validate_resource_group_id(raw: &str) -> Result<String, ApiError> {
    validate_slug_id(raw, "resource group id")
}

fn validate_slug_id(raw: &str, label: &str) -> Result<String, ApiError> {
    if raw.is_empty()
        || raw.len() > MAX_ID_LEN
        || raw == "."
        || raw == ".."
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!(
                "invalid {label} `{raw}`: must be 1..={MAX_ID_LEN} ASCII [a-zA-Z0-9._-] and not `.` or `..`"
            ),
        ));
    }
    Ok(raw.to_string())
}

/// Validates a role identifier (`1..=128` ASCII `[a-zA-Z0-9._:-]`, neither `.` nor `..`).
pub(crate) fn validate_role_id(raw: &str) -> Result<String, ApiError> {
    if raw.is_empty()
        || raw.len() > MAX_ID_LEN
        || raw == "."
        || raw == ".."
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!(
                "invalid role_id `{raw}`: must be 1..={MAX_ID_LEN} ASCII [a-zA-Z0-9._:-] and not `.` or `..`"
            ),
        ));
    }
    Ok(raw.to_string())
}

fn validate_identity_id(raw: &str, label: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("{label} must be non-empty without whitespace or control characters"),
        ));
    }
    Ok(trimmed.to_string())
}

struct NormalizedLegacyResourceTags {
    tags: Vec<String>,
    conf_tags: Vec<String>,
    integ_tags: Vec<String>,
}

fn normalize_and_validate_legacy_resource_tags(
    resource_id: &str,
    tags: &[String],
    conf_tags: &[String],
    integ_tags: &[String],
) -> Result<NormalizedLegacyResourceTags, ApiError> {
    let mut all_tags = BTreeSet::new();
    for (label, list) in [
        ("tags", tags),
        ("conf_tags", conf_tags),
        ("integ_tags", integ_tags),
    ] {
        for raw in list {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!(
                        "invalid entry `{raw}` in {label}: must be non-empty without whitespace or control characters"
                    ),
                ));
            }
            all_tags.insert(trimmed.to_string());
        }
    }
    let normalized_all: Vec<String> = all_tags.into_iter().collect();
    let parsed = dbox_proto::parse_and_validate_resource_tags(resource_id, &normalized_all)
        .map_err(|err| ApiError::new(error_code::INVALID_EVENT_PAYLOAD, err))?;
    let res_tags: Vec<String> = parsed.res_tags.into_iter().collect();
    let conf_combined: Vec<String> = parsed
        .conf
        .into_iter()
        .chain(parsed.meta_conf)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let integ_only: Vec<String> = parsed.integ.into_iter().collect();
    Ok(NormalizedLegacyResourceTags {
        tags: res_tags,
        conf_tags: conf_combined,
        integ_tags: integ_only,
    })
}

fn normalize_bindings(bindings: PolicyBindings) -> PolicyBindings {
    let clean = |items: Vec<String>| -> Vec<String> {
        items
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    PolicyBindings {
        roles: clean(bindings.roles),
        workspaces: clean(bindings.workspaces),
        resource_tags: clean(bindings.resource_tags),
    }
}

// ---------------------------------------------------------------------------
// Bootstrap Configuration & Policy Directory Loader
// ---------------------------------------------------------------------------

/// Policy document loaded from disk at startup (e.g. via `--policy-dir`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialPolicyDocument {
    /// Document identifier derived 1:1 from the `.dw` filename stem.
    pub id: String,
    /// Inferred governance layer (`global`, `role`, `workspace`, or `resource`).
    pub layer: PolicyLayer,
    /// Human-readable description.
    pub description: String,
    /// Whether the document is initially enabled.
    pub enabled: bool,
    /// Deterministic compilation priority within the layer.
    pub priority: i32,
    /// Raw Dogwood `.dw` policy source.
    pub source: String,
    /// Optional declarative bindings.
    pub bindings: PolicyBindings,
}

/// Optional startup bootstrap configuration for multi-policy documents, roles, and resource groups.
#[derive(Debug, Clone, Default)]
pub struct LayeredBootstrapConfig {
    /// Initial policy documents loaded from `--policy-dir`.
    pub initial_documents: Option<Vec<InitialPolicyDocument>>,
    /// Initial roles, agent role bindings, and dynamic resource groups loaded from `--roles-config`.
    pub roles_config: Option<RolesBootstrapConfig>,
    /// Optional initial per-tool MCP server Cedar schema fragments loaded from `--mcp-schema-dir`.
    pub initial_mcp_schemas: Option<Vec<McpSchemaEntry>>,
}

/// Bootstrap role definition parsed from `--roles-config` TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapRole {
    /// Unique role identifier (`Box::Role::<role_id>`).
    #[serde(alias = "id")]
    pub role_id: String,
    /// Optional description.
    #[serde(default)]
    pub description: String,
    /// Direct parent roles inherited by this role.
    #[serde(default)]
    pub parent_roles: Vec<String>,
}

/// Bootstrap agent-to-role binding parsed from `--roles-config` TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapAgentRole {
    /// Agent principal identifier.
    pub agent_id: String,
    /// Optional workspace/group scope (`None` applies globally).
    #[serde(default)]
    pub group_id: Option<String>,
    /// Direct roles assigned to the agent.
    #[serde(default)]
    pub roles: Vec<String>,
}

fn default_true() -> bool {
    true
}

/// Bootstrap dynamic resource group parsed from `--roles-config` TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapResourceGroup {
    /// Unique resource group identifier.
    pub id: String,
    /// Optional description.
    #[serde(default)]
    pub description: String,
    /// Whether the resource group is enabled (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Resource tags injected into `context.dbox.res_tags`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional dynamic confidentiality taint tags.
    #[serde(default)]
    pub conf_tags: Vec<String>,
    /// Optional dynamic integrity defect tags.
    #[serde(default)]
    pub integ_tags: Vec<String>,
    /// Matchers selecting events for this resource group.
    #[serde(default)]
    pub matchers: Vec<ResourceMatcher>,
}

/// Parsed and validated contents of a `--roles-config` TOML file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolesBootstrapConfig {
    /// Initial `Box::Role` definitions.
    #[serde(default)]
    pub roles: Vec<BootstrapRole>,
    /// Initial global and workspace-scoped agent role bindings.
    #[serde(default)]
    pub agent_roles: Vec<BootstrapAgentRole>,
    /// Initial dynamic resource groups.
    #[serde(default)]
    pub resource_groups: Vec<BootstrapResourceGroup>,
}

/// Parses and validates a `--roles-config` TOML file containing `[[roles]]`, `[[agent_roles]]`,
/// and `[[resource_groups]]`.
pub fn parse_roles_config_toml(raw: &str) -> Result<RolesBootstrapConfig, String> {
    let cfg: RolesBootstrapConfig =
        toml::from_str(raw).map_err(|err| format!("failed to parse roles TOML config: {err}"))?;
    // Dry-run construct both stores to enforce full validation (IDs, cycles, unknown roles, matchers).
    let _ = RoleStore::from_bootstrap(&cfg.roles, &cfg.agent_roles, 0)?;
    let _ = ResourceTagStore::from_bootstrap(&cfg.resource_groups, 0)?;
    Ok(cfg)
}

/// Recursively scans `.dw` files under `dir` (up to depth 2) in deterministic sorted order,
/// inferring layer and optional numeric `NN-` priority from subdirectory and filename stem.
pub fn load_policy_dir(dir: &Path) -> Result<Vec<InitialPolicyDocument>, String> {
    if !dir.exists() {
        return Err(format!(
            "policy directory `{}` does not exist",
            dir.display()
        ));
    }
    if !dir.is_dir() {
        return Err(format!(
            "policy directory `{}` is not a directory",
            dir.display()
        ));
    }

    let mut files = Vec::new();
    collect_dw_files(dir, dir, 0, &mut files)?;
    files.sort();

    let mut seen_ids = BTreeSet::new();
    let mut docs = Vec::with_capacity(files.len());
    for (rel_path, full_path) in files {
        let stem = full_path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                format!(
                    "policy file `{}` has non-UTF-8 or missing filename stem",
                    full_path.display()
                )
            })?;
        let id = validate_doc_id(stem)
            .map_err(|err| format!("invalid policy filename `{}`: {}", rel_path.display(), err))?;
        if !seen_ids.insert(id.clone()) {
            return Err(format!(
                "duplicate policy document id `{id}` in policy directory `{}`",
                dir.display()
            ));
        }
        let source = std::fs::read_to_string(&full_path).map_err(|err| {
            format!(
                "failed to read policy file `{}`: {err}",
                full_path.display()
            )
        })?;
        let layer = infer_layer_from_rel_path(&rel_path, &id);
        let priority = parse_numeric_prefix(&id).unwrap_or(0);
        docs.push(InitialPolicyDocument {
            id,
            layer,
            description: String::new(),
            enabled: true,
            priority,
            source,
            bindings: PolicyBindings::default(),
        });
    }

    docs.sort_by(|a, b| {
        a.layer
            .cmp(&b.layer)
            .then_with(|| a.priority.cmp(&b.priority))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(docs)
}

fn collect_dw_files(
    root: &Path,
    current: &Path,
    depth: usize,
    out: &mut Vec<(std::path::PathBuf, std::path::PathBuf)>,
) -> Result<(), String> {
    let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(current)
        .map_err(|err| format!("failed to read directory `{}`: {err}", current.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            format!(
                "failed to read entry in directory `{}`: {err}",
                current.display()
            )
        })?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    entries.sort();

    for path in entries {
        let meta = std::fs::metadata(&path)
            .map_err(|err| format!("failed to stat `{}`: {err}", path.display()))?;
        if meta.is_dir() {
            if depth < MAX_POLICY_DIR_DEPTH {
                collect_dw_files(root, &path, depth + 1, out)?;
            }
        } else if meta.is_file() && path.extension().and_then(|e| e.to_str()) == Some("dw") {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            out.push((rel, path));
        }
    }
    Ok(())
}

fn infer_layer_from_rel_path(rel_path: &Path, stem: &str) -> PolicyLayer {
    if let Some(parent) = rel_path.parent() {
        for comp in parent.components() {
            if let std::path::Component::Normal(os_name) = comp
                && let Some(name) = os_name.to_str()
            {
                match name.to_ascii_lowercase().as_str() {
                    "global" => return PolicyLayer::Global,
                    "role" | "roles" => return PolicyLayer::Role,
                    "workspace" | "workspaces" => return PolicyLayer::Workspace,
                    "resource" | "resources" => return PolicyLayer::Resource,
                    _ => {}
                }
            }
        }
    }
    let lower = stem.to_ascii_lowercase();
    if lower.starts_with("global-") || lower.starts_with("00-global") {
        PolicyLayer::Global
    } else if lower.contains("role-") {
        PolicyLayer::Role
    } else if lower.contains("workspace-") {
        PolicyLayer::Workspace
    } else if lower.contains("resource-") {
        PolicyLayer::Resource
    } else {
        PolicyLayer::Global
    }
}

fn parse_numeric_prefix(stem: &str) -> Option<i32> {
    let (prefix, _) = stem.split_once('-')?;
    if !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()) {
        prefix.parse::<i32>().ok()
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Multi-Policy Document Store
// ---------------------------------------------------------------------------

/// Persisted representation of a single named Dogwood policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedPolicyDocument {
    pub(crate) id: String,
    pub(crate) layer: PolicyLayer,
    #[serde(default)]
    pub(crate) description: String,
    pub(crate) enabled: bool,
    pub(crate) priority: i32,
    pub(crate) source: String,
    pub(crate) rule_count: usize,
    pub(crate) policy_hash: String,
    #[serde(default)]
    pub(crate) rules: Vec<PolicyRuleInfo>,
    pub(crate) version: u64,
    pub(crate) updated_at_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) comment: Option<String>,
    #[serde(default)]
    pub(crate) bindings: PolicyBindings,
}

impl PersistedPolicyDocument {
    pub(crate) fn from_legacy_single(
        source: String,
        rules: Vec<PolicyRuleInfo>,
        updated_at_ns: i64,
        author: Option<String>,
        comment: Option<String>,
    ) -> Self {
        let policy_hash = sha256_hex(source.as_bytes());
        let rule_count = rules.len();
        Self {
            id: DEFAULT_POLICY_DOC_ID.to_string(),
            layer: PolicyLayer::Global,
            description: String::new(),
            enabled: true,
            priority: 0,
            source,
            rule_count,
            policy_hash,
            rules,
            version: 1,
            updated_at_ns,
            author,
            comment,
            bindings: PolicyBindings::default(),
        }
    }

    pub(crate) fn to_summary(&self) -> PolicyDocumentSummary {
        PolicyDocumentSummary {
            id: self.id.clone(),
            layer: self.layer,
            description: self.description.clone(),
            enabled: self.enabled,
            priority: self.priority,
            rule_count: self.rule_count,
            policy_hash: self.policy_hash.clone(),
            version: self.version,
            updated_at_ns: self.updated_at_ns,
            author: self.author.clone(),
            comment: self.comment.clone(),
            bindings: self.bindings.clone(),
        }
    }

    pub(crate) fn to_detail(&self) -> PolicyDocumentDetail {
        PolicyDocumentDetail {
            id: self.id.clone(),
            layer: self.layer,
            description: self.description.clone(),
            enabled: self.enabled,
            priority: self.priority,
            rule_count: self.rule_count,
            policy_hash: self.policy_hash.clone(),
            version: self.version,
            updated_at_ns: self.updated_at_ns,
            author: self.author.clone(),
            comment: self.comment.clone(),
            bindings: self.bindings.clone(),
            source: self.source.clone(),
            rules: self.rules.clone(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPolicyDocumentStore {
    v: u8,
    #[serde(default)]
    documents: Vec<PersistedPolicyDocument>,
}

/// Sorts policy documents deterministically by `(layer, priority, id)`.
pub(crate) fn sort_policy_documents(docs: &mut [PersistedPolicyDocument]) {
    docs.sort_by(|a, b| {
        a.layer
            .cmp(&b.layer)
            .then_with(|| a.priority.cmp(&b.priority))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Concatenates enabled policy documents in deterministic `(layer, priority, id)` order
/// separated by structured section headers.
pub(crate) fn assemble_policy_documents(docs: &[PersistedPolicyDocument]) -> String {
    assemble_policy_documents_with_spans(docs).0
}

/// Assembles all enabled policy documents deterministically and computes 1-indexed
/// `(start_line, end_line)` [`DocumentSpan`] entries mapping each document into
/// `assembled_source`.
pub(crate) fn assemble_policy_documents_with_spans(
    docs: &[PersistedPolicyDocument],
) -> (String, Vec<DocumentSpan>) {
    let mut enabled: Vec<&PersistedPolicyDocument> = docs.iter().filter(|d| d.enabled).collect();
    enabled.sort_by(|a, b| {
        a.layer
            .cmp(&b.layer)
            .then_with(|| a.priority.cmp(&b.priority))
            .then_with(|| a.id.cmp(&b.id))
    });
    if enabled.is_empty() {
        return (String::new(), Vec::new());
    }
    let mut out = String::new();
    let mut spans = Vec::with_capacity(enabled.len());
    let mut current_line = 1usize;

    for (idx, doc) in enabled.iter().enumerate() {
        if idx > 0 {
            if !out.ends_with('\n') {
                out.push('\n');
                current_line += 1;
            }
            out.push('\n');
            current_line += 1;
        }
        let header = format!(
            "// === policy-document: {} (layer={}, priority={}) ===\n",
            doc.id,
            doc.layer.as_str(),
            doc.priority
        );
        let start_line = current_line;
        out.push_str(&header);
        current_line += 1;

        let src_lines = doc.source.matches('\n').count();
        let has_trailing_text = !doc.source.is_empty() && !doc.source.ends_with('\n');
        out.push_str(&doc.source);
        let end_line = if doc.source.is_empty() {
            start_line
        } else if has_trailing_text {
            current_line + src_lines
        } else {
            current_line + src_lines.saturating_sub(1)
        };
        current_line += src_lines;

        let name = if doc.description.trim().is_empty() {
            doc.id.clone()
        } else {
            doc.description.clone()
        };
        spans.push(DocumentSpan {
            id: doc.id.clone(),
            name,
            start_line,
            end_line,
        });
    }
    (out, spans)
}

/// Checks whether declarative [`PolicyBindings`] governance metadata drifts from roles,
/// workspaces, or resource tags actually referenced in the `.dw` document source.
pub(crate) fn check_policy_bindings_drift(
    doc_id: &str,
    bindings: &PolicyBindings,
    source: &str,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let stripped = strip_dw_line_comments(source);

    let referenced_roles = extract_quoted_after_prefix(&stripped, "Box::Role::\"");
    let referenced_direct_roles = extract_direct_role_literals(&stripped);
    let mut all_referenced_roles = referenced_roles;
    all_referenced_roles.extend(referenced_direct_roles);

    let referenced_workspaces = extract_quoted_after_prefix(&stripped, "Box::Resource::\"");
    let referenced_res_tags = extract_res_tag_literals(&stripped);

    for role in &bindings.roles {
        if !all_referenced_roles.contains(role) {
            warnings.push(format!(
                "policy document `{doc_id}` declares role binding `{role}` not referenced in .dw source"
            ));
        }
    }
    for role in &all_referenced_roles {
        if !bindings.roles.is_empty() && !bindings.roles.contains(role) {
            warnings.push(format!(
                "policy document `{doc_id}` references role `{role}` not declared in bindings.roles"
            ));
        }
    }
    for ws in &bindings.workspaces {
        if !referenced_workspaces.contains(ws) {
            warnings.push(format!(
                "policy document `{doc_id}` declares workspace binding `{ws}` not referenced in .dw source"
            ));
        }
    }
    for ws in &referenced_workspaces {
        if !bindings.workspaces.is_empty() && !bindings.workspaces.contains(ws) {
            warnings.push(format!(
                "policy document `{doc_id}` references workspace `{ws}` not declared in bindings.workspaces"
            ));
        }
    }
    for tag in &bindings.resource_tags {
        if !referenced_res_tags.contains(tag) {
            warnings.push(format!(
                "policy document `{doc_id}` declares resource_tag binding `{tag}` not referenced in .dw source"
            ));
        }
    }
    for tag in &referenced_res_tags {
        if !bindings.resource_tags.is_empty() && !bindings.resource_tags.contains(tag) {
            warnings.push(format!(
                "policy document `{doc_id}` references resource tag `{tag}` not declared in bindings.resource_tags"
            ));
        }
    }
    warnings
}

fn strip_dw_line_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.lines() {
        let mut in_str = false;
        let mut escaped = false;
        let bytes = line.as_bytes();
        let mut cut = line.len();
        let mut i = 0;
        while i < bytes.len() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                } else if bytes[i] == b'"' {
                    in_str = false;
                }
            } else if bytes[i] == b'"' {
                in_str = true;
            } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                cut = i;
                break;
            }
            i += 1;
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

fn extract_quoted_after_prefix(source: &str, prefix: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut rest = source;
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        if let Some(end) = after.find('"') {
            let val = &after[..end];
            if !val.is_empty() {
                found.insert(val.to_string());
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    found
}

fn extract_direct_role_literals(source: &str) -> BTreeSet<String> {
    extract_quoted_after_prefix(source, "direct_roles.contains(\"")
}

fn extract_res_tag_literals(source: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut rest = source;
    while let Some(pos) = rest.find("\"res:") {
        let after = &rest[pos + 1..];
        if let Some(end) = after.find('"') {
            let val = &after[..end];
            if val.starts_with("res:") && val.len() > 4 {
                found.insert(val.to_string());
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    found
}

/// Compiled single policy document staged for atomic bundle application.
pub(crate) struct StagedBundleDocumentInput {
    pub(crate) id: String,
    pub(crate) layer: PolicyLayer,
    pub(crate) priority: i32,
    pub(crate) enabled: bool,
    pub(crate) description: Option<String>,
    pub(crate) bindings: PolicyBindings,
    pub(crate) source: String,
    pub(crate) rules: Vec<PolicyRuleInfo>,
}

/// Durable store of named, layered Dogwood policy documents.
#[derive(Default)]
pub(crate) struct PolicyDocumentStore {
    documents: RwLock<Vec<PersistedPolicyDocument>>,
}

impl PolicyDocumentStore {
    pub(crate) fn from_persisted(bytes: Option<Vec<u8>>) -> Result<Option<Self>, String> {
        let Some(raw) = bytes else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Err(format!(
                "corrupt `{META_POLICY_DOCUMENTS}` metadata: empty payload"
            ));
        }
        let mut persisted: PersistedPolicyDocumentStore = serde_json::from_slice(&raw)
            .map_err(|err| format!("corrupt `{META_POLICY_DOCUMENTS}` metadata: {err}"))?;
        if persisted.v != POLICY_DOCUMENTS_VERSION {
            return Err(format!(
                "unsupported `{META_POLICY_DOCUMENTS}` version {} (expected {POLICY_DOCUMENTS_VERSION})",
                persisted.v
            ));
        }
        let mut seen = BTreeSet::new();
        for doc in &persisted.documents {
            validate_doc_id(&doc.id)
                .map_err(|err| format!("corrupt `{META_POLICY_DOCUMENTS}`: {err}"))?;
            if !seen.insert(doc.id.clone()) {
                return Err(format!(
                    "corrupt `{META_POLICY_DOCUMENTS}`: duplicate document id `{}`",
                    doc.id
                ));
            }
        }
        sort_policy_documents(&mut persisted.documents);
        Ok(Some(Self {
            documents: RwLock::new(persisted.documents),
        }))
    }

    pub(crate) fn from_docs(mut docs: Vec<PersistedPolicyDocument>) -> Self {
        sort_policy_documents(&mut docs);
        Self {
            documents: RwLock::new(docs),
        }
    }

    pub(crate) fn serialize_docs(docs: &[PersistedPolicyDocument]) -> Result<Vec<u8>, String> {
        let mut sorted = docs.to_vec();
        sort_policy_documents(&mut sorted);
        serde_json::to_vec(&PersistedPolicyDocumentStore {
            v: POLICY_DOCUMENTS_VERSION,
            documents: sorted,
        })
        .map_err(|err| format!("failed to serialize `{META_POLICY_DOCUMENTS}`: {err}"))
    }

    pub(crate) fn serialize_current(&self) -> Result<Vec<u8>, String> {
        Self::serialize_docs(&read_lock(&self.documents))
    }

    pub(crate) fn snapshot(&self) -> Vec<PersistedPolicyDocument> {
        read_lock(&self.documents).clone()
    }

    pub(crate) fn list_summaries(&self) -> Vec<PolicyDocumentSummary> {
        read_lock(&self.documents)
            .iter()
            .map(PersistedPolicyDocument::to_summary)
            .collect()
    }

    pub(crate) fn list_details(&self) -> Vec<PolicyDocumentDetail> {
        read_lock(&self.documents)
            .iter()
            .map(PersistedPolicyDocument::to_detail)
            .collect()
    }

    pub(crate) fn assembled_with_spans(&self) -> (String, Vec<DocumentSpan>) {
        assemble_policy_documents_with_spans(&read_lock(&self.documents))
    }

    pub(crate) fn get_detail(&self, doc_id: &str) -> Option<PolicyDocumentDetail> {
        read_lock(&self.documents)
            .iter()
            .find(|d| d.id == doc_id)
            .map(PersistedPolicyDocument::to_detail)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_upsert(
        &self,
        doc_id: String,
        layer: PolicyLayer,
        description: Option<String>,
        enabled: bool,
        priority: i32,
        source: String,
        rules: Vec<PolicyRuleInfo>,
        bindings: PolicyBindings,
        now_ns: i64,
        author: Option<String>,
        comment: Option<String>,
    ) -> (Vec<PersistedPolicyDocument>, PolicyDocumentDetail) {
        let mut next = read_lock(&self.documents).clone();
        let next_version = next
            .iter()
            .find(|d| d.id == doc_id)
            .map_or(1, |d| d.version.saturating_add(1));
        let policy_hash = sha256_hex(source.as_bytes());
        let doc = PersistedPolicyDocument {
            id: doc_id.clone(),
            layer,
            description: description.unwrap_or_default().trim().to_string(),
            enabled,
            priority,
            source,
            rule_count: rules.len(),
            policy_hash,
            rules,
            version: next_version,
            updated_at_ns: now_ns,
            author,
            comment,
            bindings: normalize_bindings(bindings),
        };
        let detail = doc.to_detail();
        if let Some(slot) = next.iter_mut().find(|d| d.id == doc_id) {
            *slot = doc;
        } else {
            next.push(doc);
        }
        sort_policy_documents(&mut next);
        (next, detail)
    }

    pub(crate) fn stage_toggle(
        &self,
        doc_id: &str,
        enabled: bool,
        now_ns: i64,
        author: Option<String>,
        comment: Option<String>,
    ) -> Result<(Vec<PersistedPolicyDocument>, PolicyDocumentDetail), ApiError> {
        let mut next = read_lock(&self.documents).clone();
        let Some(slot) = next.iter_mut().find(|d| d.id == doc_id) else {
            return Err(ApiError::new(
                error_code::NOT_FOUND,
                format!("policy document `{doc_id}` not found"),
            ));
        };
        slot.enabled = enabled;
        slot.version = slot.version.saturating_add(1);
        slot.updated_at_ns = now_ns;
        slot.author = author;
        slot.comment = comment;
        let detail = slot.to_detail();
        sort_policy_documents(&mut next);
        Ok((next, detail))
    }

    pub(crate) fn stage_delete(
        &self,
        doc_id: &str,
    ) -> Result<Vec<PersistedPolicyDocument>, ApiError> {
        let mut next = read_lock(&self.documents).clone();
        let before = next.len();
        next.retain(|d| d.id != doc_id);
        if next.len() == before {
            return Err(ApiError::new(
                error_code::NOT_FOUND,
                format!("policy document `{doc_id}` not found"),
            ));
        }
        sort_policy_documents(&mut next);
        Ok(next)
    }

    pub(crate) fn stage_validate_candidate(
        &self,
        req: &ValidatePolicyDocumentRequest,
    ) -> Result<Vec<PersistedPolicyDocument>, ApiError> {
        let doc_id = validate_doc_id(&req.document_id)?;
        let mut next = read_lock(&self.documents).clone();
        if req.delete {
            let before = next.len();
            next.retain(|d| d.id != doc_id);
            if next.len() == before {
                return Err(ApiError::new(
                    error_code::NOT_FOUND,
                    format!("policy document `{doc_id}` not found"),
                ));
            }
        } else {
            let candidate = PersistedPolicyDocument {
                id: doc_id.clone(),
                layer: req.layer,
                description: String::new(),
                enabled: req.enabled,
                priority: req.priority,
                source: req.source.clone(),
                rule_count: 0,
                policy_hash: sha256_hex(req.source.as_bytes()),
                rules: Vec::new(),
                version: 1,
                updated_at_ns: 0,
                author: None,
                comment: None,
                bindings: req.bindings.clone(),
            };
            if let Some(slot) = next.iter_mut().find(|d| d.id == doc_id) {
                *slot = candidate;
            } else {
                next.push(candidate);
            }
        }
        sort_policy_documents(&mut next);
        Ok(next)
    }

    pub(crate) fn stage_bundle_documents(
        &self,
        replace: bool,
        inputs: Vec<StagedBundleDocumentInput>,
        now_ns: i64,
        author: Option<String>,
        comment: Option<String>,
    ) -> Vec<PersistedPolicyDocument> {
        let existing = read_lock(&self.documents).clone();
        let existing_versions: BTreeMap<String, u64> =
            existing.iter().map(|d| (d.id.clone(), d.version)).collect();
        let mut next = if replace {
            Vec::with_capacity(inputs.len())
        } else {
            existing
        };

        for input in inputs {
            let version = existing_versions
                .get(&input.id)
                .copied()
                .map_or(1, |v| v.saturating_add(1));
            let policy_hash = sha256_hex(input.source.as_bytes());
            let doc = PersistedPolicyDocument {
                id: input.id,
                layer: input.layer,
                description: input.description.unwrap_or_default().trim().to_string(),
                enabled: input.enabled,
                priority: input.priority,
                source: input.source,
                rule_count: input.rules.len(),
                policy_hash,
                rules: input.rules,
                version,
                updated_at_ns: now_ns,
                author: author.clone(),
                comment: comment.clone(),
                bindings: normalize_bindings(input.bindings),
            };
            if let Some(slot) = next.iter_mut().find(|d| d.id == doc.id) {
                *slot = doc;
            } else {
                next.push(doc);
            }
        }
        sort_policy_documents(&mut next);
        next
    }

    pub(crate) fn commit(&self, mut next: Vec<PersistedPolicyDocument>) {
        sort_policy_documents(&mut next);
        *write_lock(&self.documents) = next;
    }
}

// ---------------------------------------------------------------------------
// Agent Role Hierarchy & Bindings Store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedRole {
    role_id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    parent_roles: Vec<String>,
    created_at_ns: i64,
    updated_at_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedRoleBinding {
    agent_id: String,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
    updated_at_ns: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRoleStore {
    v: u8,
    #[serde(default)]
    roles: Vec<PersistedRole>,
    #[serde(default)]
    bindings: Vec<PersistedRoleBinding>,
}

#[derive(Debug, Clone, Default)]
struct RoleStoreState {
    roles: BTreeMap<String, PersistedRole>,
    bindings: BTreeMap<(String, Option<String>), PersistedRoleBinding>,
}

/// Authoritative role hierarchy expansion ready to attach onto a Dogwood [`Event`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ResolvedRoles {
    /// Active direct roles assigned to the principal.
    pub(crate) direct_roles: Vec<String>,
    /// Transitive closure of all effective roles (direct + ancestors), sorted and deduplicated.
    pub(crate) effective_roles: Vec<String>,
    /// Direct parent edges `(role_id, parent_role_ids)` for Cedar `EventBuilder::parents_for`.
    pub(crate) parent_edges: Vec<(String, Vec<String>)>,
}

fn validate_role_graph_acyclic(roles: &BTreeMap<String, PersistedRole>) -> Result<(), String> {
    // 0 = unvisited, 1 = visiting, 2 = done
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    for role_id in roles.keys() {
        if color.get(role_id.as_str()).copied().unwrap_or(0) == 0 {
            dfs_check_cycle(roles, role_id.as_str(), &mut color)?;
        }
    }
    Ok(())
}

fn dfs_check_cycle<'a>(
    roles: &'a BTreeMap<String, PersistedRole>,
    node: &'a str,
    color: &mut BTreeMap<&'a str, u8>,
) -> Result<(), String> {
    color.insert(node, 1);
    if let Some(role) = roles.get(node) {
        for parent in &role.parent_roles {
            if parent == node {
                return Err(format!("role `{node}` cannot inherit from itself"));
            }
            if !roles.contains_key(parent) {
                return Err(format!(
                    "role `{node}` references unknown parent role `{parent}`"
                ));
            }
            match color.get(parent.as_str()).copied().unwrap_or(0) {
                1 => {
                    return Err(format!(
                        "role inheritance cycle detected involving `{node}` -> `{parent}`"
                    ));
                }
                0 => dfs_check_cycle(roles, parent.as_str(), color)?,
                _ => {}
            }
        }
    }
    color.insert(node, 2);
    Ok(())
}

impl RoleStoreState {
    fn assigned_agents_for(&self, role_id: &str) -> Vec<String> {
        let mut agents = BTreeSet::new();
        for binding in self.bindings.values() {
            if binding.roles.iter().any(|r| r == role_id) {
                agents.insert(binding.agent_id.clone());
            }
        }
        agents.into_iter().collect()
    }

    fn role_summary(&self, role: &PersistedRole) -> RoleSummary {
        RoleSummary {
            role_id: role.role_id.clone(),
            description: role.description.clone(),
            parent_roles: role.parent_roles.clone(),
            assigned_agents: self.assigned_agents_for(&role.role_id),
            created_at_ns: role.created_at_ns,
            updated_at_ns: role.updated_at_ns,
        }
    }
}

/// Legacy persisted store of `Box::Role` definitions and agent role bindings used solely for
/// startup migration into `RegistryStore`.
#[derive(Debug, Default)]
pub(crate) struct RoleStore {
    state: RwLock<RoleStoreState>,
}

impl RoleStore {
    pub(crate) fn from_persisted(bytes: Option<Vec<u8>>) -> Result<Option<Self>, String> {
        let Some(raw) = bytes else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Err(format!("corrupt `{META_ROLES}` metadata: empty payload"));
        }
        let persisted: PersistedRoleStore = serde_json::from_slice(&raw)
            .map_err(|err| format!("corrupt `{META_ROLES}` metadata: {err}"))?;
        if persisted.v != ROLES_STORE_VERSION {
            return Err(format!(
                "unsupported `{META_ROLES}` version {} (expected {ROLES_STORE_VERSION})",
                persisted.v
            ));
        }
        let mut state = RoleStoreState::default();
        for role in persisted.roles {
            validate_role_id(&role.role_id)
                .map_err(|err| format!("corrupt `{META_ROLES}`: {err}"))?;
            if state.roles.insert(role.role_id.clone(), role).is_some() {
                return Err(format!("corrupt `{META_ROLES}`: duplicate role_id"));
            }
        }
        validate_role_graph_acyclic(&state.roles)
            .map_err(|err| format!("corrupt `{META_ROLES}`: {err}"))?;
        for binding in persisted.bindings {
            validate_identity_id(&binding.agent_id, "agent_id")
                .map_err(|err| format!("corrupt `{META_ROLES}`: {err}"))?;
            if let Some(ref g) = binding.group_id {
                validate_identity_id(g, "group_id")
                    .map_err(|err| format!("corrupt `{META_ROLES}`: {err}"))?;
            }
            for r in &binding.roles {
                if !state.roles.contains_key(r) {
                    return Err(format!(
                        "corrupt `{META_ROLES}`: binding for `{}` references unknown role `{r}`",
                        binding.agent_id
                    ));
                }
            }
            if !binding.roles.is_empty() {
                state.bindings.insert(
                    (binding.agent_id.clone(), binding.group_id.clone()),
                    binding,
                );
            }
        }
        Ok(Some(Self {
            state: RwLock::new(state),
        }))
    }

    pub(crate) fn from_bootstrap(
        roles: &[BootstrapRole],
        bindings: &[BootstrapAgentRole],
        now_ns: i64,
    ) -> Result<Self, String> {
        let mut state = RoleStoreState::default();
        for raw_role in roles {
            let role_id = validate_role_id(&raw_role.role_id).map_err(|e| e.error.message)?;
            let mut parents = BTreeSet::new();
            for p in &raw_role.parent_roles {
                let valid_p = validate_role_id(p).map_err(|e| e.error.message)?;
                parents.insert(valid_p);
            }
            if state
                .roles
                .insert(
                    role_id.clone(),
                    PersistedRole {
                        role_id: role_id.clone(),
                        description: raw_role.description.trim().to_string(),
                        parent_roles: parents.into_iter().collect(),
                        created_at_ns: now_ns,
                        updated_at_ns: now_ns,
                    },
                )
                .is_some()
            {
                return Err(format!("duplicate role `{role_id}` in roles config"));
            }
        }
        validate_role_graph_acyclic(&state.roles)?;
        for raw_binding in bindings {
            let agent_id = validate_identity_id(&raw_binding.agent_id, "agent_id")
                .map_err(|e| e.error.message)?;
            let group_id = match raw_binding.group_id.as_deref() {
                Some(g) if !g.trim().is_empty() => {
                    Some(validate_identity_id(g, "group_id").map_err(|e| e.error.message)?)
                }
                _ => None,
            };
            let mut role_set = BTreeSet::new();
            for r in &raw_binding.roles {
                let valid_r = validate_role_id(r).map_err(|e| e.error.message)?;
                if !state.roles.contains_key(&valid_r) {
                    return Err(format!(
                        "agent_roles binding for `{agent_id}` references unknown role `{valid_r}`"
                    ));
                }
                role_set.insert(valid_r);
            }
            if !role_set.is_empty() {
                let key = (agent_id.clone(), group_id.clone());
                let entry = state
                    .bindings
                    .entry(key)
                    .or_insert_with(|| PersistedRoleBinding {
                        agent_id,
                        group_id,
                        roles: Vec::new(),
                        updated_at_ns: now_ns,
                    });
                let mut merged: BTreeSet<String> = entry.roles.iter().cloned().collect();
                merged.extend(role_set);
                entry.roles = merged.into_iter().collect();
                entry.updated_at_ns = now_ns;
            }
        }
        Ok(Self {
            state: RwLock::new(state),
        })
    }

    pub(crate) fn list(&self) -> ListRolesResponse {
        let state = read_lock(&self.state);
        let roles = state
            .roles
            .values()
            .map(|r| state.role_summary(r))
            .collect();
        let bindings = state
            .bindings
            .values()
            .map(|b| AgentRoleBinding {
                agent_id: b.agent_id.clone(),
                group_id: b.group_id.clone(),
                roles: b.roles.clone(),
                updated_at_ns: b.updated_at_ns,
            })
            .collect();
        ListRolesResponse { roles, bindings }
    }
}

// ---------------------------------------------------------------------------
// Legacy Resource Groups Store (Startup Migration Only)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedResourceGroupStore {
    v: u8,
    #[serde(default)]
    groups: Vec<ResourceGroup>,
}

fn validate_and_normalize_matcher(matcher: ResourceMatcher) -> Result<ResourceMatcher, ApiError> {
    let raw_pattern = matcher.pattern.trim();
    if raw_pattern.is_empty() {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            "resource matcher pattern must not be empty",
        ));
    }
    let pattern = match matcher.kind {
        ResourceMatcherKind::FsPath => {
            let norm = normalize_pattern_path(raw_pattern).map_err(|err| {
                ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!("invalid fs_path matcher pattern `{raw_pattern}`: {err}"),
                )
            })?;
            if !(norm.starts_with('/')
                || norm == "~"
                || norm.starts_with("~/")
                || norm.starts_with('*'))
            {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!(
                        "invalid fs_path matcher pattern `{raw_pattern}`: must start with `/`, `~`, or `*`"
                    ),
                ));
            }
            norm
        }
        ResourceMatcherKind::HttpHost | ResourceMatcherKind::HttpUrl => {
            let norm = normalize_host(raw_pattern);
            if norm.is_empty() || norm.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!("invalid host matcher pattern `{raw_pattern}`"),
                ));
            }
            norm
        }
        ResourceMatcherKind::McpServer => {
            if raw_pattern.chars().any(char::is_control) {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!("invalid mcp_server matcher pattern `{raw_pattern}`"),
                ));
            }
            raw_pattern.to_string()
        }
    };

    let tool_pattern = matcher
        .tool_pattern
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref tp) = tool_pattern
        && tp.chars().any(char::is_control)
    {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid tool_pattern `{tp}`"),
        ));
    }

    let method = matcher
        .method
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    if let Some(ref m) = method
        && !m
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid HTTP method matcher `{m}`: wildcard `*` is not permitted"),
        ));
    }

    let url_path_pattern = match matcher.url_path_pattern.as_deref().map(str::trim) {
        Some(p) if !p.is_empty() => {
            let norm = normalize_pattern_path(p).map_err(|err| {
                ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!("invalid url_path_pattern `{p}`: {err}"),
                )
            })?;
            if matcher.kind == ResourceMatcherKind::HttpUrl
                && !(norm.starts_with('/') || norm.starts_with('*'))
            {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!("invalid url_path_pattern `{p}`: must start with `/` or `*`"),
                ));
            }
            Some(norm)
        }
        _ => None,
    };

    Ok(ResourceMatcher {
        kind: matcher.kind,
        pattern,
        tool_pattern,
        method,
        url_path_pattern,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_validated_resource_group(
    id: &str,
    description: Option<String>,
    enabled: bool,
    tags: &[String],
    conf_tags: &[String],
    integ_tags: &[String],
    matchers: Vec<ResourceMatcher>,
    now_ns: i64,
) -> Result<ResourceGroup, ApiError> {
    let id = validate_resource_group_id(id)?;
    if matchers.is_empty() {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("resource group `{id}` must specify at least one matcher"),
        ));
    }
    let NormalizedLegacyResourceTags {
        tags,
        conf_tags,
        integ_tags,
    } = normalize_and_validate_legacy_resource_tags(&id, tags, conf_tags, integ_tags)?;
    if tags.is_empty() && conf_tags.is_empty() && integ_tags.is_empty() {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!(
                "resource group `{id}` must specify at least one tag across tags, conf_tags, or integ_tags"
            ),
        ));
    }
    let mut normalized_matchers = Vec::with_capacity(matchers.len());
    for m in matchers {
        normalized_matchers.push(validate_and_normalize_matcher(m)?);
    }
    Ok(ResourceGroup {
        id,
        description: description.unwrap_or_default().trim().to_string(),
        enabled,
        tags,
        conf_tags,
        integ_tags,
        matchers: normalized_matchers,
        updated_at_ns: now_ns,
    })
}

/// Legacy persisted store of [`ResourceGroup`] definitions used solely for startup migration
/// into `RegistryStore`.
#[derive(Default)]
pub(crate) struct ResourceTagStore {
    groups: RwLock<BTreeMap<String, ResourceGroup>>,
}

impl ResourceTagStore {
    pub(crate) fn from_persisted(bytes: Option<Vec<u8>>) -> Result<Option<Self>, String> {
        let Some(raw) = bytes else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Err(format!(
                "corrupt `{META_RESOURCE_GROUPS}` metadata: empty payload"
            ));
        }
        let persisted: PersistedResourceGroupStore = serde_json::from_slice(&raw)
            .map_err(|err| format!("corrupt `{META_RESOURCE_GROUPS}` metadata: {err}"))?;
        if persisted.v != RESOURCE_GROUPS_VERSION {
            return Err(format!(
                "unsupported `{META_RESOURCE_GROUPS}` version {} (expected {RESOURCE_GROUPS_VERSION})",
                persisted.v
            ));
        }
        let mut map = BTreeMap::new();
        for g in persisted.groups {
            let validated = build_validated_resource_group(
                &g.id,
                Some(g.description),
                g.enabled,
                &g.tags,
                &g.conf_tags,
                &g.integ_tags,
                g.matchers,
                g.updated_at_ns,
            )
            .map_err(|err| format!("corrupt `{META_RESOURCE_GROUPS}`: {err}"))?;
            if map.insert(validated.id.clone(), validated).is_some() {
                return Err(format!(
                    "corrupt `{META_RESOURCE_GROUPS}`: duplicate resource group id"
                ));
            }
        }
        Ok(Some(Self {
            groups: RwLock::new(map),
        }))
    }

    pub(crate) fn from_bootstrap(
        groups: &[BootstrapResourceGroup],
        now_ns: i64,
    ) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for g in groups {
            let validated = build_validated_resource_group(
                &g.id,
                Some(g.description.clone()),
                g.enabled,
                &g.tags,
                &g.conf_tags,
                &g.integ_tags,
                g.matchers.clone(),
                now_ns,
            )
            .map_err(|err| err.error.message)?;
            if map.insert(validated.id.clone(), validated).is_some() {
                return Err(format!(
                    "duplicate resource group `{}` in roles config",
                    g.id
                ));
            }
        }
        Ok(Self {
            groups: RwLock::new(map),
        })
    }

    pub(crate) fn list(&self) -> ListResourceGroupsResponse {
        let guard = read_lock(&self.groups);
        ListResourceGroupsResponse {
            groups: guard.values().cloned().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doc_id_validation_and_deterministic_bundle_assembly() {
        assert!(validate_doc_id("00-global-guardrails").is_ok());
        assert!(validate_doc_id("role_coder.v1").is_ok());
        for bad in ["", ".", "..", "a/b", "a b", "doc:1", &"a".repeat(129)] {
            assert!(validate_doc_id(bad).is_err(), "expected error for {bad:?}");
        }

        let store = PolicyDocumentStore::default();
        let (next, _) = store.stage_upsert(
            "res-mig".to_string(),
            PolicyLayer::Resource,
            None,
            true,
            5,
            "// resource rule".to_string(),
            Vec::new(),
            PolicyBindings::default(),
            10,
            None,
            None,
        );
        store.commit(next);
        let (next, _) = store.stage_upsert(
            "role-b".to_string(),
            PolicyLayer::Role,
            None,
            true,
            20,
            "// role b".to_string(),
            Vec::new(),
            PolicyBindings::default(),
            11,
            None,
            None,
        );
        store.commit(next);
        let (next, _) = store.stage_upsert(
            "role-a".to_string(),
            PolicyLayer::Role,
            None,
            true,
            10,
            "// role a".to_string(),
            Vec::new(),
            PolicyBindings::default(),
            12,
            None,
            None,
        );
        store.commit(next);
        let (next, _) = store.stage_upsert(
            "global-base".to_string(),
            PolicyLayer::Global,
            None,
            true,
            0,
            "// global".to_string(),
            Vec::new(),
            PolicyBindings::default(),
            13,
            None,
            None,
        );
        store.commit(next);
        let (next, _) = store.stage_upsert(
            "ws-disabled".to_string(),
            PolicyLayer::Workspace,
            None,
            false,
            0,
            "// disabled".to_string(),
            Vec::new(),
            PolicyBindings::default(),
            14,
            None,
            None,
        );
        store.commit(next);

        let assembled = assemble_policy_documents(&store.snapshot());
        let g_idx = assembled.find("policy-document: global-base").unwrap();
        let ra_idx = assembled.find("policy-document: role-a").unwrap();
        let rb_idx = assembled.find("policy-document: role-b").unwrap();
        let rm_idx = assembled.find("policy-document: res-mig").unwrap();
        assert!(g_idx < ra_idx && ra_idx < rb_idx && rb_idx < rm_idx);
        assert!(!assembled.contains("ws-disabled"));
    }

    #[test]
    fn load_policy_dir_infers_layers_priorities_and_rejects_duplicates() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("roles")).unwrap();
        std::fs::create_dir_all(dir.path().join("workspaces")).unwrap();
        std::fs::create_dir_all(dir.path().join("resources")).unwrap();
        std::fs::write(dir.path().join("00-global-base.dw"), "// g").unwrap();
        std::fs::write(dir.path().join("roles/10-coder.dw"), "// coder").unwrap();
        std::fs::write(dir.path().join("workspaces/20-pay.dw"), "// pay").unwrap();
        std::fs::write(dir.path().join("resources/30-mig.dw"), "// mig").unwrap();
        std::fs::write(dir.path().join("5-role-extra.dw"), "// role-extra").unwrap();
        std::fs::write(dir.path().join("README.txt"), "ignored").unwrap();

        let docs = load_policy_dir(dir.path()).expect("load_policy_dir");
        let summary: Vec<(&str, PolicyLayer, i32)> = docs
            .iter()
            .map(|d| (d.id.as_str(), d.layer, d.priority))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("00-global-base", PolicyLayer::Global, 0),
                ("5-role-extra", PolicyLayer::Role, 5),
                ("10-coder", PolicyLayer::Role, 10),
                ("20-pay", PolicyLayer::Workspace, 20),
                ("30-mig", PolicyLayer::Resource, 30),
            ]
        );

        // Duplicate filename stem across subdirectories fails loudly.
        std::fs::write(dir.path().join("10-coder.dw"), "// dup").unwrap();
        let err = load_policy_dir(dir.path()).expect_err("duplicate doc_id must fail");
        assert!(err.contains("duplicate policy document id"));
    }

    #[test]
    fn legacy_bootstrap_roles_validate_acyclic_hierarchy_and_bindings() {
        // Unknown parent rejected.
        let err = RoleStore::from_bootstrap(
            &[BootstrapRole {
                role_id: "coder".to_string(),
                description: "coder".to_string(),
                parent_roles: vec!["missing".to_string()],
            }],
            &[],
            1,
        )
        .unwrap_err();
        assert!(err.contains("unknown parent role"));

        // Cycle rejected.
        let cycle_err = RoleStore::from_bootstrap(
            &[
                BootstrapRole {
                    role_id: "a".to_string(),
                    description: String::new(),
                    parent_roles: vec!["b".to_string()],
                },
                BootstrapRole {
                    role_id: "b".to_string(),
                    description: String::new(),
                    parent_roles: vec!["a".to_string()],
                },
            ],
            &[],
            1,
        )
        .unwrap_err();
        assert!(cycle_err.contains("cycle"));

        // Valid DAG + global and workspace bindings list cleanly for migration.
        let store = RoleStore::from_bootstrap(
            &[
                BootstrapRole {
                    role_id: "readonly".to_string(),
                    description: String::new(),
                    parent_roles: Vec::new(),
                },
                BootstrapRole {
                    role_id: "coder".to_string(),
                    description: "code".to_string(),
                    parent_roles: vec!["readonly".to_string()],
                },
            ],
            &[
                BootstrapAgentRole {
                    agent_id: "agent-1".to_string(),
                    group_id: None,
                    roles: vec!["readonly".to_string()],
                },
                BootstrapAgentRole {
                    agent_id: "agent-1".to_string(),
                    group_id: Some("pay".to_string()),
                    roles: vec!["coder".to_string()],
                },
            ],
            5,
        )
        .unwrap();
        let listed = store.list();
        assert_eq!(listed.roles.len(), 2);
        assert_eq!(listed.bindings.len(), 2);
    }

    #[test]
    fn legacy_roles_config_toml_validates_all_four_matcher_kinds() {
        let toml_src = r#"
[[roles]]
role_id = "reviewer"
description = "Read-only"

[[roles]]
role_id = "coder"
description = "Coder"
parent_roles = ["reviewer"]

[[agent_roles]]
agent_id = "agent-1"
roles = ["coder"]

[[resource_groups]]
id = "prod-migrations"
description = "DB migrations"
tags = ["res:migrations"]
conf_tags = ["secret:schema"]
[[resource_groups.matchers]]
kind = "fs_path"
pattern = "/workspace/migrations/*"

[[resource_groups]]
id = "prod-api"
tags = ["res:prod-api"]
[[resource_groups.matchers]]
kind = "http_host"
pattern = "*.prod.internal"

[[resource_groups]]
id = "payments-write"
tags = ["res:payments-write"]
[[resource_groups.matchers]]
kind = "http_url"
pattern = "api.stripe.com"
method = "POST"
url_path_pattern = "/v1/charges/*"

[[resource_groups]]
id = "mcp-admin"
tags = ["res:mcp-admin"]
integ_tags = ["untrusted:mcp"]
[[resource_groups.matchers]]
kind = "mcp_server"
pattern = "db-mcp"
tool_pattern = "drop_*"
"#;
        let cfg = parse_roles_config_toml(toml_src).expect("parse bootstrap TOML");
        let store = ResourceTagStore::from_bootstrap(&cfg.resource_groups, 1).unwrap();
        let listed = store.list();
        assert_eq!(listed.groups.len(), 4);

        // Wildcard HTTP method `*` is rejected to align with WorldClassifier::compile.
        let bad_method = validate_and_normalize_matcher(ResourceMatcher {
            kind: ResourceMatcherKind::HttpUrl,
            pattern: "api.example.com".to_string(),
            tool_pattern: None,
            method: Some("*".to_string()),
            url_path_pattern: Some("/v1/*".to_string()),
        });
        assert!(bad_method.is_err());
    }

    #[test]
    fn validation_rejects_reserved_doc_id_dot_roles_and_relative_matchers() {
        for reserved in ["validate", "VALIDATE", "Validate"] {
            let err = validate_doc_id(reserved).expect_err("reserved doc_id must be rejected");
            assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
        }
        assert!(validate_doc_id("validate-rules").is_ok());

        for bad_role in [".", "..", "", "bad role"] {
            let err = validate_role_id(bad_role).expect_err("invalid role_id must be rejected");
            assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
        }
        assert!(validate_role_id("team:coder.v1").is_ok());

        for bad_fs in ["migrations/*", "relative/path.sql", "~user/secret"] {
            let err = validate_and_normalize_matcher(ResourceMatcher {
                kind: ResourceMatcherKind::FsPath,
                pattern: bad_fs.to_string(),
                tool_pattern: None,
                method: None,
                url_path_pattern: None,
            })
            .expect_err("relative fs_path matcher must be rejected");
            assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
        }
        for ok_fs in [
            "/workspace/migrations/*",
            "~/proj/*",
            "~",
            "*.env",
            "**/*.sql",
        ] {
            assert!(
                validate_and_normalize_matcher(ResourceMatcher {
                    kind: ResourceMatcherKind::FsPath,
                    pattern: ok_fs.to_string(),
                    tool_pattern: None,
                    method: None,
                    url_path_pattern: None,
                })
                .is_ok(),
                "expected fs_path `{ok_fs}` to be accepted"
            );
        }

        let bad_url = validate_and_normalize_matcher(ResourceMatcher {
            kind: ResourceMatcherKind::HttpUrl,
            pattern: "api.example.com".to_string(),
            tool_pattern: None,
            method: Some("POST".to_string()),
            url_path_pattern: Some("v1/payments/*".to_string()),
        })
        .expect_err("relative url_path_pattern must be rejected");
        assert_eq!(bad_url.error.code, error_code::INVALID_EVENT_PAYLOAD);

        for ok_url_path in ["/v1/payments/*", "*/payments/*"] {
            assert!(
                validate_and_normalize_matcher(ResourceMatcher {
                    kind: ResourceMatcherKind::HttpUrl,
                    pattern: "api.example.com".to_string(),
                    tool_pattern: None,
                    method: Some("POST".to_string()),
                    url_path_pattern: Some(ok_url_path.to_string()),
                })
                .is_ok(),
                "expected url_path_pattern `{ok_url_path}` to be accepted"
            );
        }
    }

    #[test]
    fn legacy_resource_group_tags_use_canonical_namespace_validator() {
        let valid_matcher = vec![ResourceMatcher {
            kind: ResourceMatcherKind::FsPath,
            pattern: "/workspace/secrets/*".to_string(),
            tool_pattern: None,
            method: None,
            url_path_pattern: None,
        }];

        // Reject unqualified bare tag, empty segments, and unknown namespaces at reader time
        // so migration cannot accept a resource group that would fail WorldClassifier::compile.
        for bad_tag in [
            "prod",
            "secret:",
            ":env",
            "secret::prod",
            "res:vault:",
            "untrusted:",
            "meta:",
            "custom:namespace",
            "secret:bad tag",
        ] {
            let err = build_validated_resource_group(
                "bad-group",
                None,
                true,
                &[bad_tag.to_string()],
                &[],
                &[],
                valid_matcher.clone(),
                1,
            )
            .expect_err(&format!(
                "legacy resource group tag `{bad_tag}` must be rejected"
            ));
            assert_eq!(err.error.code, error_code::INVALID_EVENT_PAYLOAD);
        }

        // Accept every canonical namespace (`secret:*`, `untrusted:*`, `meta:*`, `res:*`) and
        // normalize legacy tag groups cleanly once before partitioning.
        let ok = build_validated_resource_group(
            "all-namespaces",
            Some("valid namespaces".to_string()),
            true,
            &[
                " res:vault ".to_string(),
                "secret:env:prod".to_string(),
                "res:vault".to_string(),
            ],
            &["meta:path:env".to_string()],
            &["untrusted:mcp:github".to_string()],
            valid_matcher,
            42,
        )
        .expect("all valid canonical namespaces must be accepted");
        assert_eq!(ok.tags, vec!["res:vault".to_string()]);
        assert_eq!(
            ok.conf_tags,
            vec!["meta:path:env".to_string(), "secret:env:prod".to_string()]
        );
        assert_eq!(ok.integ_tags, vec!["untrusted:mcp:github".to_string()]);

        // Verify the normalized tags compile cleanly through `RegistryConfig::compile`.
        let mut combined_tags = Vec::new();
        combined_tags.extend(ok.tags);
        combined_tags.extend(ok.conf_tags);
        combined_tags.extend(ok.integ_tags);
        let reg = dbox_proto::RegistryConfig {
            roles: BTreeMap::new(),
            agents: Vec::new(),
            resources: vec![dbox_proto::ResourceRegistryEntry {
                id: ok.id,
                enabled: ok.enabled,
                description: ok.description,
                matchers: vec!["fs:/workspace/secrets/*".to_string()],
                tags: combined_tags,
                shared: false,
                write_methods: None,
                read_methods: None,
                enum_values: Vec::new(),
                max_enum_size: None,
                max_bits: None,
            }],
        };
        let compiled = reg
            .compile()
            .expect("migrated resource must compile cleanly");
        let cls = compiled.classify_fs_path("/workspace/secrets/a.env");
        assert!(cls.tags.conf.contains("secret:env:prod"));
        assert!(cls.tags.meta_conf.contains("meta:path:env"));
        assert!(cls.tags.integ.contains("untrusted:mcp:github"));
        assert!(cls.tags.res_tags.contains("res:vault"));
    }
}
