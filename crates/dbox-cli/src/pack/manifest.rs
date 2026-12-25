//! Strongly typed `pack.toml` manifest schema and structural validator.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path};

use clap::ValueEnum;
use dbox_proto::{BundleApplyMode, PolicyLayer};
use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};

/// Catalog shelf classification for a Grimsel Policy Pack.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum PackShelf {
    Quickstart,
    Compliance,
    Scenario,
    Workload,
}

impl PackShelf {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quickstart => "quickstart",
            Self::Compliance => "compliance",
            Self::Scenario => "scenario",
            Self::Workload => "workload",
        }
    }
}

impl fmt::Display for PackShelf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported parameter types declared in `[[params]]`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PackParamType {
    PosixDir,
    HostAllowlist,
    Integer,
    WorkspaceId,
    WorkspaceList,
}

impl PackParamType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PosixDir => "posix_dir",
            Self::HostAllowlist => "host_allowlist",
            Self::Integer => "integer",
            Self::WorkspaceId => "workspace_id",
            Self::WorkspaceList => "workspace_list",
        }
    }
}

impl fmt::Display for PackParamType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Top-level `[pack]` metadata table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackMetadata {
    pub id: String,
    pub name: String,
    pub version: String,
    pub schema_version: String,
    pub shelf: PackShelf,
    pub maturity_tier: String,
    pub default_apply_mode: BundleApplyMode,
    pub description: String,
}

/// Optional `[compliance]` benchmark mappings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackCompliance {
    #[serde(default)]
    pub aws_packs: Vec<String>,
    #[serde(default)]
    pub aliyun_packs: Vec<String>,
    #[serde(default)]
    pub control_ids: Vec<String>,
}

/// Formal analyzer configuration (`[analyzer]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackAnalyzer {
    pub perimeter_file: String,
    #[serde(default)]
    pub compatible_builtin_presets: Vec<String>,
}

/// Optional `[runtime_controls]` recommendations and parameter bindings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackRuntimeControls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_budget_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_budget_max_bytes_param: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_budget_window_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_single_request_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_single_request_max_bytes_param: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delegation_hops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delegation_hops_param: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_threshold: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_retention_days: Option<u64>,
}

/// Default sandbox mount isolation contract (`[sandbox_mounts.defaults]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackSandboxMountDefaults {
    #[serde(default)]
    pub per_session_tmpdir: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmpdir_mode: Option<String>,
    #[serde(default)]
    pub forbid_shared_tmp: bool,
}

/// Role-scoped host filesystem mount restriction entry (`[sandbox_mounts.<role>]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackRoleSandboxMounts {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_write: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmpdir_sandbox_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmpdir_mode: Option<String>,
}

/// Optional host-level Grimsel Box filesystem mount isolation contract (`[sandbox_mounts]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackSandboxMounts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defaults: Option<PackSandboxMountDefaults>,
    #[serde(flatten)]
    pub roles: BTreeMap<String, PackRoleSandboxMounts>,
}

/// Optional `[redactor]` daemon config mapping.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackRedactor {
    pub config_file: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub regional_configs: BTreeMap<String, String>,
}

impl PackRedactor {
    /// Returns all unique declared redactor config relative paths in deterministic order.
    pub fn all_config_files(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        set.insert(self.config_file.clone());
        for file in self.regional_configs.values() {
            set.insert(file.clone());
        }
        set.into_iter().collect()
    }
}

/// Parameter declaration (`[[params]]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackParamSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub param_type: PackParamType,
    pub default: toml::Value,
    pub description: String,
}

/// Layered Dogwood policy document entry (`[[policies]]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackPolicySpec {
    pub file: String,
    pub doc_id: String,
    pub layer: PolicyLayer,
    pub priority: i32,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_tags: Vec<String>,
}

/// Scoped Agent Key issuance entry (`[[keys]]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackKeySpec {
    pub agent_id: String,
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    pub env_var: String,
    #[serde(default)]
    pub require_delegation: bool,
}

/// Parsed and validated `pack.toml` manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackManifest {
    pub pack: PackMetadata,
    #[serde(default)]
    pub compliance: PackCompliance,
    pub analyzer: PackAnalyzer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_controls: Option<PackRuntimeControls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_mounts: Option<PackSandboxMounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redactor: Option<PackRedactor>,
    #[serde(default)]
    pub params: Vec<PackParamSpec>,
    #[serde(default)]
    pub policies: Vec<PackPolicySpec>,
    #[serde(default)]
    pub keys: Vec<PackKeySpec>,
}

impl PackManifest {
    /// Parses a `pack.toml` document directly via `toml::from_str` and runs structural validation.
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let manifest: Self = toml::from_str(raw)
            .map_err(|err| CliError::Validation(format!("invalid pack.toml: {err}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Looks up a declared parameter specification by name.
    pub fn param_spec(&self, name: &str) -> Option<&PackParamSpec> {
        self.params.iter().find(|p| p.name == name)
    }

    /// Returns all unique declared redactor config relative paths in deterministic order.
    pub fn redactor_files(&self) -> Vec<String> {
        self.redactor
            .as_ref()
            .map(PackRedactor::all_config_files)
            .unwrap_or_default()
    }

    /// Validates manifest invariants: identifiers, relative paths, parameter declarations,
    /// policy document uniqueness, runtime control bindings, and non-empty key roles.
    pub fn validate(&self) -> Result<()> {
        validate_slug_id(&self.pack.id, "pack.id")?;
        if self.pack.name.trim().is_empty() {
            return Err(CliError::Validation("pack.name must not be empty".into()));
        }
        if self.pack.version.trim().is_empty() {
            return Err(CliError::Validation(
                "pack.version must not be empty".into(),
            ));
        }
        if self.pack.schema_version.trim().is_empty() {
            return Err(CliError::Validation(
                "pack.schema_version must not be empty".into(),
            ));
        }
        if self.pack.maturity_tier.trim().is_empty() {
            return Err(CliError::Validation(
                "pack.maturity_tier must not be empty".into(),
            ));
        }

        validate_safe_relative_path(&self.analyzer.perimeter_file, "analyzer.perimeter_file")?;

        if let Some(ref redactor) = self.redactor {
            validate_safe_relative_path(&redactor.config_file, "redactor.config_file")?;
            for (region, file) in &redactor.regional_configs {
                if region.trim().is_empty() {
                    return Err(CliError::Validation(
                        "redactor.regional_configs contains an empty region key".into(),
                    ));
                }
                validate_safe_relative_path(
                    file,
                    &format!("redactor.regional_configs['{region}']"),
                )?;
            }
        }

        // Validate [[params]] uniqueness and default value types.
        let mut param_types: BTreeMap<&str, PackParamType> = BTreeMap::new();
        for param in &self.params {
            validate_param_name(&param.name)?;
            if param_types
                .insert(param.name.as_str(), param.param_type)
                .is_some()
            {
                return Err(CliError::Validation(format!(
                    "duplicate parameter '{}' in pack '{}'",
                    param.name, self.pack.id
                )));
            }
            validate_value_matches_type(&param.name, param.param_type, &param.default)?;
        }

        // Validate [runtime_controls] *_param references.
        if let Some(ref rc) = self.runtime_controls {
            for (field, bound_param) in [
                (
                    "runtime_controls.egress_budget_max_bytes_param",
                    rc.egress_budget_max_bytes_param.as_deref(),
                ),
                (
                    "runtime_controls.http_single_request_max_bytes_param",
                    rc.http_single_request_max_bytes_param.as_deref(),
                ),
                (
                    "runtime_controls.max_delegation_hops_param",
                    rc.max_delegation_hops_param.as_deref(),
                ),
            ] {
                if let Some(param_name) = bound_param {
                    match param_types.get(param_name) {
                        Some(PackParamType::Integer) => {}
                        Some(other) => {
                            return Err(CliError::Validation(format!(
                                "{field} references parameter '{param_name}' of type '{other}', expected 'integer'"
                            )));
                        }
                        None => {
                            return Err(CliError::Validation(format!(
                                "{field} references undeclared parameter '{param_name}'"
                            )));
                        }
                    }
                }
            }
        }

        // Validate [[policies]]: non-empty, unique doc_id, safe relative paths.
        if self.policies.is_empty() {
            return Err(CliError::Validation(format!(
                "pack '{}' must declare at least one [[policies]] entry",
                self.pack.id
            )));
        }
        let mut seen_doc_ids = BTreeSet::new();
        let mut seen_policy_files = BTreeSet::new();
        for pol in &self.policies {
            validate_doc_id(&pol.doc_id)?;
            if !seen_doc_ids.insert(pol.doc_id.as_str()) {
                return Err(CliError::Validation(format!(
                    "duplicate policy doc_id '{}' in pack '{}'",
                    pol.doc_id, self.pack.id
                )));
            }
            validate_safe_relative_path(&pol.file, &format!("policies[{}].file", pol.doc_id))?;
            if !seen_policy_files.insert(pol.file.as_str()) {
                return Err(CliError::Validation(format!(
                    "duplicate policy file '{}' in pack '{}'",
                    pol.file, self.pack.id
                )));
            }
        }

        // Validate [[keys]]: non-empty roles array, non-empty agent_id/env_var, unique env_var.
        let mut seen_env_vars = BTreeSet::new();
        for (idx, key) in self.keys.iter().enumerate() {
            if key.agent_id.trim().is_empty()
                || key
                    .agent_id
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(CliError::Validation(format!(
                    "keys[{idx}].agent_id '{}' is invalid",
                    key.agent_id
                )));
            }
            if key.roles.is_empty() {
                return Err(CliError::Validation(format!(
                    "keys[{idx}] (agent '{}') must specify a non-empty roles array",
                    key.agent_id
                )));
            }
            for role in &key.roles {
                if role.trim().is_empty()
                    || role.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(CliError::Validation(format!(
                        "keys[{idx}] (agent '{}') contains invalid role '{role}'",
                        key.agent_id
                    )));
                }
            }
            if key.env_var.trim().is_empty()
                || !key
                    .env_var
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || key
                    .env_var
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_digit())
            {
                return Err(CliError::Validation(format!(
                    "keys[{idx}].env_var '{}' must be a valid POSIX shell variable name",
                    key.env_var
                )));
            }
            if !seen_env_vars.insert(key.env_var.as_str()) {
                return Err(CliError::Validation(format!(
                    "duplicate keys[].env_var '{}' in pack '{}'",
                    key.env_var, self.pack.id
                )));
            }
        }

        Ok(())
    }
}

/// Validates that a manifest-declared relative file path cannot escape the pack directory.
pub fn validate_safe_relative_path(raw: &str, field: &str) -> Result<()> {
    if raw.is_empty() {
        return Err(CliError::Validation(format!("{field} must not be empty")));
    }
    if raw.chars().any(char::is_control) {
        return Err(CliError::Validation(format!(
            "{field} contains forbidden control characters"
        )));
    }
    if raw.contains('\\') {
        return Err(CliError::Validation(format!(
            "{field} '{raw}' must use forward slashes (backslashes are forbidden)"
        )));
    }
    if raw.starts_with('/') || raw.starts_with("~/") || raw == "~" {
        return Err(CliError::Validation(format!(
            "{field} '{raw}' must be a relative path inside the pack directory"
        )));
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return Err(CliError::Validation(format!(
            "{field} '{raw}' must not be an absolute path"
        )));
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err(CliError::Validation(format!(
                        "{field} '{raw}' contains an empty path segment"
                    )));
                }
                has_normal = true;
            }
            Component::ParentDir => {
                return Err(CliError::Validation(format!(
                    "{field} '{raw}' must not contain '..' path traversal"
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CliError::Validation(format!(
                    "{field} '{raw}' must be a relative path inside the pack directory"
                )));
            }
            Component::CurDir => {
                return Err(CliError::Validation(format!(
                    "{field} '{raw}' must not contain redundant '.' segments"
                )));
            }
        }
    }
    if !has_normal {
        return Err(CliError::Validation(format!(
            "{field} '{raw}' does not reference a file"
        )));
    }
    Ok(())
}

/// Validates that a `toml::Value` matches the declared [`PackParamType`].
pub fn validate_value_matches_type(
    name: &str,
    param_type: PackParamType,
    value: &toml::Value,
) -> Result<()> {
    match (param_type, value) {
        (PackParamType::PosixDir | PackParamType::WorkspaceId, toml::Value::String(_)) => Ok(()),
        (PackParamType::Integer, toml::Value::Integer(_)) => Ok(()),
        (PackParamType::HostAllowlist | PackParamType::WorkspaceList, toml::Value::Array(arr)) => {
            if arr.iter().all(|v| v.is_str()) {
                Ok(())
            } else {
                Err(CliError::Validation(format!(
                    "parameter '{name}' ({param_type}) must be an array of strings"
                )))
            }
        }
        _ => Err(CliError::Validation(format!(
            "parameter '{name}' expects type '{param_type}', got {}",
            value.type_str()
        ))),
    }
}

fn validate_slug_id(raw: &str, field: &str) -> Result<()> {
    if raw.is_empty()
        || raw.len() > 128
        || raw == "."
        || raw == ".."
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CliError::Validation(format!(
            "invalid {field} '{raw}': expected 1..=128 ASCII [A-Za-z0-9._-] and neither '.' nor '..'"
        )));
    }
    Ok(())
}

fn validate_doc_id(raw: &str) -> Result<()> {
    if raw.eq_ignore_ascii_case("validate") {
        return Err(CliError::Validation(format!(
            "invalid policy doc_id '{raw}': 'validate' is reserved"
        )));
    }
    validate_slug_id(raw, "policies[].doc_id")
}

fn validate_param_name(raw: &str) -> Result<()> {
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || raw.bytes().next().is_some_and(|b| b.is_ascii_digit())
    {
        return Err(CliError::Validation(format!(
            "invalid parameter name '{raw}': expected ASCII identifier [A-Za-z_][A-Za-z0-9_]*"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::catalog::{BUILTIN_PACK_IDS, load_builtin_pack};

    #[test]
    fn all_six_embedded_manifests_parse_and_validate() {
        for id in BUILTIN_PACK_IDS {
            let loaded = load_builtin_pack(id).unwrap_or_else(|e| panic!("failed loading {id}: {e}"));
            let m = &loaded.manifest;
            assert_eq!(m.pack.id, id);
            assert!(!m.policies.is_empty());
            assert!(!m.keys.is_empty());
            for key in &m.keys {
                assert!(!key.roles.is_empty(), "{id} key {} has empty roles", key.agent_id);
            }
        }

        // Verify cloud-devsecops-genai multi-role key.
        let cloud = load_builtin_pack("cloud-devsecops-genai").unwrap();
        let infra = cloud
            .manifest
            .keys
            .iter()
            .find(|k| k.agent_id == "infra-admin-1")
            .expect("infra-admin-1 key present");
        assert_eq!(infra.roles, vec!["infra-admin", "mcp-admin"]);

        // Verify strict-airgap-research sandbox_mounts and http_single_request_max_bytes_param.
        let airgap = load_builtin_pack("strict-airgap-research").unwrap();
        let rc = airgap
            .manifest
            .runtime_controls
            .as_ref()
            .expect("airgap runtime_controls");
        assert_eq!(rc.http_single_request_max_bytes, Some(262_144));
        assert_eq!(
            rc.http_single_request_max_bytes_param.as_deref(),
            Some("http_single_request_max_bytes")
        );
        let mounts = airgap
            .manifest
            .sandbox_mounts
            .as_ref()
            .expect("airgap sandbox_mounts");
        assert!(mounts.defaults.as_ref().unwrap().per_session_tmpdir);
        assert!(mounts.defaults.as_ref().unwrap().forbid_shared_tmp);
        assert!(mounts.roles.contains_key("evolver"));
        assert!(mounts.roles.contains_key("sub-evolver"));
        assert!(mounts.roles.contains_key("test-runner"));

        // Verify regional_configs on multi-region packs.
        let saas = load_builtin_pack("saas-privacy-residency").unwrap();
        let saas_red = saas.manifest.redactor.as_ref().unwrap();
        assert_eq!(saas_red.all_config_files(), vec!["redactor-cn.toml", "redactor.toml"]);

        let multi = load_builtin_pack("multi-agent-enterprise").unwrap();
        let multi_red = multi.manifest.redactor.as_ref().unwrap();
        assert_eq!(
            multi_red.all_config_files(),
            vec!["redactor-bu-analytics.toml", "redactor.toml"]
        );
    }

    #[test]
    fn manifest_rejects_duplicate_param_doc_id_empty_roles_and_path_traversal() {
        let base = r#"
[pack]
id = "test-pack"
name = "Test"
version = "1.0.0"
schema_version = "2.1.0"
shelf = "quickstart"
maturity_tier = "L1-starter"
default_apply_mode = "replace"
description = "desc"

[analyzer]
perimeter_file = "perimeter.json"

[[params]]
name = "ws"
type = "workspace_id"
default = "prod"
description = "ws"

[[policies]]
file = "policies/00.dw"
doc_id = "doc-0"
layer = "global"
priority = 0
description = "d"

[[keys]]
agent_id = "agent-1"
roles = ["coder"]
env_var = "GRIMSEL_AGENT_1_KEY"
require_delegation = false
"#;
        assert!(PackManifest::from_toml_str(base).is_ok());

        // Duplicate param name.
        let dup_param = format!(
            "{base}\n[[params]]\nname = \"ws\"\ntype = \"workspace_id\"\ndefault = \"dev\"\ndescription = \"dup\"\n"
        );
        assert!(PackManifest::from_toml_str(&dup_param).is_err());

        // Duplicate doc_id.
        let dup_doc = format!(
            "{base}\n[[policies]]\nfile = \"policies/01.dw\"\ndoc_id = \"doc-0\"\nlayer = \"role\"\npriority = 10\ndescription = \"dup\"\n"
        );
        assert!(PackManifest::from_toml_str(&dup_doc).is_err());

        // Empty key roles array.
        let empty_roles = base.replace("roles = [\"coder\"]", "roles = []");
        assert!(PackManifest::from_toml_str(&empty_roles).is_err());

        // Path traversal in policy file and perimeter file.
        let traversal_pol = base.replace("policies/00.dw", "../escape.dw");
        assert!(PackManifest::from_toml_str(&traversal_pol).is_err());

        let abs_perim = base.replace("perimeter.json", "/etc/passwd");
        assert!(PackManifest::from_toml_str(&abs_perim).is_err());

        let backslash_path = base.replace("policies/00.dw", "policies\\00.dw");
        assert!(PackManifest::from_toml_str(&backslash_path).is_err());
    }
}
