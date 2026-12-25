//! `pack-values.toml` persistence, CLI `--param` parsing, and parameter override merging.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use dbox_proto::BundleApplyMode;
use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};
use crate::pack::manifest::{PackManifest, PackParamType, validate_value_matches_type};
use crate::paths::write_atomic;

pub const PACK_VALUES_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_PACK_KEY_TTL_SECS: u64 = 86_400;

/// Origin tag recorded in `pack-values.toml` (`"scan"` is reserved for future automated discovery).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PackValuesSource {
    Wizard,
    Manual,
    Scan,
}

impl PackValuesSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wizard => "wizard",
            Self::Manual => "manual",
            Self::Scan => "scan",
        }
    }
}

fn default_apply_mode() -> BundleApplyMode {
    BundleApplyMode::Replace
}

fn default_true() -> bool {
    true
}

fn default_key_ttl_secs() -> u64 {
    DEFAULT_PACK_KEY_TTL_SECS
}

/// Deployment preferences stored under `[deploy]` in `pack-values.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackDeploySettings {
    #[serde(default = "default_apply_mode")]
    pub apply_mode: BundleApplyMode,
    #[serde(default)]
    pub offline: bool,
    #[serde(default = "default_true")]
    pub issue_keys: bool,
    #[serde(default = "default_key_ttl_secs")]
    pub key_ttl_secs: u64,
}

impl Default for PackDeploySettings {
    fn default() -> Self {
        Self {
            apply_mode: BundleApplyMode::Replace,
            offline: false,
            issue_keys: true,
            key_ttl_secs: DEFAULT_PACK_KEY_TTL_SECS,
        }
    }
}

/// Versioned, non-secret parameter manifest shared between `init`, `verify`, `apply`, and `export`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackValuesFile {
    pub schema_version: u32,
    pub pack_id: String,
    pub pack_version: String,
    pub source: PackValuesSource,
    #[serde(default)]
    pub params: BTreeMap<String, toml::Value>,
    #[serde(default)]
    pub deploy: PackDeploySettings,
}

impl PackValuesFile {
    /// Creates a new values file populated from a manifest and resolved parameter values.
    pub fn from_manifest(
        manifest: &PackManifest,
        source: PackValuesSource,
        params: BTreeMap<String, toml::Value>,
    ) -> Self {
        Self {
            schema_version: PACK_VALUES_SCHEMA_VERSION,
            pack_id: manifest.pack.id.clone(),
            pack_version: manifest.pack.version.clone(),
            source,
            params,
            deploy: PackDeploySettings {
                apply_mode: manifest.pack.default_apply_mode,
                ..PackDeploySettings::default()
            },
        }
    }

    /// Parses and validates a `pack-values.toml` string.
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let parsed: Self = toml::from_str(raw)
            .map_err(|err| CliError::Validation(format!("invalid pack-values.toml: {err}")))?;
        if parsed.schema_version != PACK_VALUES_SCHEMA_VERSION {
            return Err(CliError::Validation(format!(
                "unsupported pack-values.toml schema_version {} (expected {})",
                parsed.schema_version, PACK_VALUES_SCHEMA_VERSION
            )));
        }
        if parsed.pack_id.trim().is_empty() {
            return Err(CliError::Validation(
                "pack-values.toml pack_id must not be empty".into(),
            ));
        }
        if parsed.pack_version.trim().is_empty() {
            return Err(CliError::Validation(
                "pack-values.toml pack_version must not be empty".into(),
            ));
        }
        if parsed.deploy.key_ttl_secs == 0 {
            return Err(CliError::Validation(
                "pack-values.toml deploy.key_ttl_secs must be >= 1".into(),
            ));
        }
        Ok(parsed)
    }

    /// Loads and parses a `pack-values.toml` file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|err| {
            CliError::Validation(format!(
                "failed to read values file '{}': {err}",
                path.display()
            ))
        })?;
        Self::from_toml_str(&raw)
    }

    /// Serializes this values file to canonical pretty TOML.
    pub fn to_toml_string(&self) -> Result<String> {
        let body = toml::to_string_pretty(self).map_err(|err| {
            CliError::Validation(format!("failed to serialize pack-values.toml: {err}"))
        })?;
        Ok(format!(
            "# Grimsel Policy Pack parameter values (non-secret; safe for version control)\n{body}"
        ))
    }

    /// Atomically writes `pack-values.toml` to `path` (refusing to overwrite unless `force` is true).
    pub fn save(&self, path: &Path, force: bool) -> Result<()> {
        if !force && (path.exists() || path.symlink_metadata().is_ok()) {
            return Err(CliError::Validation(format!(
                "values file '{}' already exists; pass --force to overwrite",
                path.display()
            )));
        }
        let content = self.to_toml_string()?;
        write_atomic(path, content.as_bytes(), Some(0o644))
    }
}

/// Parses `--param key=value` CLI arguments, grouping repeated keys in appearance order.
pub fn parse_cli_param_overrides(raw_overrides: &[String]) -> Result<BTreeMap<String, Vec<String>>> {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for raw in raw_overrides {
        let Some((key, val)) = raw.split_once('=') else {
            return Err(CliError::Validation(format!(
                "invalid --param '{raw}': expected 'key=value'"
            )));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(CliError::Validation(format!(
                "invalid --param '{raw}': parameter name before '=' cannot be empty"
            )));
        }
        grouped
            .entry(key.to_string())
            .or_default()
            .push(val.to_string());
    }
    Ok(grouped)
}

/// Parses one or more raw CLI/prompt string entries into a typed `toml::Value` according to `param_type`.
pub fn parse_param_strings(
    name: &str,
    param_type: PackParamType,
    raw_values: &[String],
) -> Result<toml::Value> {
    if raw_values.is_empty() {
        return Err(CliError::Validation(format!(
            "parameter '{name}' requires a value"
        )));
    }
    match param_type {
        PackParamType::PosixDir | PackParamType::WorkspaceId => {
            let last = raw_values.last().expect("checked non-empty");
            Ok(toml::Value::String(last.clone()))
        }
        PackParamType::Integer => {
            let last = raw_values.last().expect("checked non-empty").trim();
            let parsed = last.parse::<i64>().map_err(|_| {
                CliError::Validation(format!(
                    "parameter '{name}' expects an integer, got '{last}'"
                ))
            })?;
            Ok(toml::Value::Integer(parsed))
        }
        PackParamType::HostAllowlist | PackParamType::WorkspaceList => {
            let mut items = Vec::new();
            for entry in raw_values {
                for part in entry.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        items.push(toml::Value::String(trimmed.to_string()));
                    }
                }
            }
            if items.is_empty() {
                return Err(CliError::Validation(format!(
                    "list parameter '{name}' ({param_type}) must not be empty"
                )));
            }
            Ok(toml::Value::Array(items))
        }
    }
}

/// Formats a `toml::Value` into a human-friendly single-line display string (for prompts and inspect).
pub fn format_param_value_display(value: &toml::Value) -> String {
    match value {
        toml::Value::String(s) => s.clone(),
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Boolean(b) => b.to_string(),
        toml::Value::Float(f) => f.to_string(),
        toml::Value::Array(arr) => arr
            .iter()
            .map(|v| match v {
                toml::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(","),
        other => other.to_string(),
    }
}

/// Merges parameter values with precedence: `--param key=value` > `--values pack-values.toml` > `pack.toml` defaults.
///
/// Rejects pack ID mismatches, unknown parameter names in either `--values` or `--param`, and type mismatches.
pub fn resolve_params(
    manifest: &PackManifest,
    values_file: Option<&PackValuesFile>,
    cli_overrides: &[String],
) -> Result<BTreeMap<String, toml::Value>> {
    // 1. Seed defaults from pack.toml.
    let mut resolved = BTreeMap::new();
    for spec in &manifest.params {
        resolved.insert(spec.name.clone(), spec.default.clone());
    }

    // 2. Overlay pack-values.toml.
    if let Some(vf) = values_file {
        if vf.pack_id != manifest.pack.id {
            return Err(CliError::Validation(format!(
                "values file is for pack '{}', which does not match target pack '{}'",
                vf.pack_id, manifest.pack.id
            )));
        }
        for (name, val) in &vf.params {
            let Some(spec) = manifest.param_spec(name) else {
                return Err(CliError::Validation(format!(
                    "unknown parameter '{name}' in values file for pack '{}'",
                    manifest.pack.id
                )));
            };
            validate_value_matches_type(name, spec.param_type, val)?;
            resolved.insert(name.clone(), val.clone());
        }
    }

    // 3. Overlay CLI --param overrides.
    let grouped_cli = parse_cli_param_overrides(cli_overrides)?;
    for (name, raw_vals) in grouped_cli {
        let Some(spec) = manifest.param_spec(&name) else {
            return Err(CliError::Validation(format!(
                "unknown parameter '{name}' for pack '{}' (declared params: {})",
                manifest.pack.id,
                manifest
                    .params
                    .iter()
                    .map(|p| p.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        };
        let typed = parse_param_strings(&name, spec.param_type, &raw_vals)?;
        resolved.insert(name, typed);
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::catalog::load_builtin_pack;

    #[test]
    fn pack_values_file_roundtrips_and_accepts_scan_source() {
        let loaded = load_builtin_pack("finance-mlps3-zero-exfil").unwrap();
        let defaults = resolve_params(&loaded.manifest, None, &[]).unwrap();
        let vf = PackValuesFile::from_manifest(&loaded.manifest, PackValuesSource::Wizard, defaults);

        let serialized = vf.to_toml_string().unwrap();
        let parsed = PackValuesFile::from_toml_str(&serialized).unwrap();
        assert_eq!(parsed, vf);
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.source, PackValuesSource::Wizard);

        // Reserved "scan" source for future automated discovery must deserialize cleanly.
        let scan_toml = serialized.replace("source = \"wizard\"", "source = \"scan\"");
        let parsed_scan = PackValuesFile::from_toml_str(&scan_toml).unwrap();
        assert_eq!(parsed_scan.source, PackValuesSource::Scan);
    }

    #[test]
    fn pack_values_file_roundtrips_for_all_six_builtin_packs() {
        use crate::pack::catalog::BUILTIN_PACK_IDS;

        let tmp = tempfile::tempdir().unwrap();
        for (idx, id) in BUILTIN_PACK_IDS.iter().enumerate() {
            let loaded = load_builtin_pack(id).unwrap();
            let defaults = resolve_params(&loaded.manifest, None, &[]).unwrap();
            let source = match idx % 3 {
                0 => PackValuesSource::Wizard,
                1 => PackValuesSource::Manual,
                _ => PackValuesSource::Scan,
            };
            let vf = PackValuesFile::from_manifest(&loaded.manifest, source, defaults);
            let path = tmp.path().join(format!("{id}-values.toml"));
            vf.save(&path, false).unwrap();

            let reloaded = PackValuesFile::load(&path).unwrap();
            assert_eq!(reloaded, vf, "pack-values.toml roundtrip mismatch for {id}");
            assert_eq!(reloaded.pack_id, *id);
            assert!(!reloaded.deploy.offline);
        }
    }

    #[test]
    fn param_precedence_and_list_override_behaviors() {
        let loaded = load_builtin_pack("starter-dev").unwrap();
        let mut vf = PackValuesFile::from_manifest(
            &loaded.manifest,
            PackValuesSource::Manual,
            BTreeMap::from([
                (
                    "workspace_root".to_string(),
                    toml::Value::String("/opt/from-values".to_string()),
                ),
                (
                    "allowed_llm_hosts".to_string(),
                    toml::Value::Array(vec![toml::Value::String("from-values.example.com".into())]),
                ),
                ("max_delegation_hops".to_string(), toml::Value::Integer(2)),
            ]),
        );
        vf.deploy.key_ttl_secs = 3600;

        // --param overrides --values; comma-separated + repeated flags combine into a list.
        let merged = resolve_params(
            &loaded.manifest,
            Some(&vf),
            &[
                "allowed_llm_hosts=a.example.com,b.example.com".to_string(),
                "allowed_llm_hosts=c.example.com".to_string(),
            ],
        )
        .unwrap();

        assert_eq!(
            merged.get("workspace_root"),
            Some(&toml::Value::String("/opt/from-values".to_string()))
        );
        assert_eq!(
            merged.get("max_delegation_hops"),
            Some(&toml::Value::Integer(2))
        );
        assert_eq!(
            merged.get("allowed_llm_hosts"),
            Some(&toml::Value::Array(vec![
                toml::Value::String("a.example.com".into()),
                toml::Value::String("b.example.com".into()),
                toml::Value::String("c.example.com".into()),
            ]))
        );

        // Unknown param name fails immediately.
        assert!(resolve_params(&loaded.manifest, None, &["nonexistent=1".to_string()]).is_err());

        // Mismatched pack_id in values file fails immediately.
        let mut wrong_vf = vf.clone();
        wrong_vf.pack_id = "strict-airgap-research".to_string();
        assert!(resolve_params(&loaded.manifest, Some(&wrong_vf), &[]).is_err());
    }
}
