//! Built-in single-source policy pack catalog (`include_str!` of all 61 files under `packs/`)
//! and path-traversal-safe local directory loader.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::error::{CliError, Result};
use crate::pack::manifest::{PackManifest, validate_safe_relative_path};

/// Canonical display order of all 6 built-in Grimsel Policy Packs.
pub const BUILTIN_PACK_IDS: [&str; 6] = [
    "starter-dev",
    "finance-mlps3-zero-exfil",
    "saas-privacy-residency",
    "cloud-devsecops-genai",
    "multi-agent-enterprise",
    "strict-airgap-research",
];

struct BuiltinPackFiles {
    id: &'static str,
    pack_toml: &'static str,
    registry_toml: &'static str,
    perimeter_json: &'static str,
    policies: &'static [(&'static str, &'static str)],
    redactors: &'static [(&'static str, &'static str)],
}

// Single-source embedded assets for all 6 packs (61 files total).
const BUILTIN_PACKS: &[BuiltinPackFiles] = &[
    // 1. starter-dev (9 files)
    BuiltinPackFiles {
        id: "starter-dev",
        pack_toml: include_str!("../../../../packs/starter-dev/pack.toml"),
        registry_toml: include_str!("../../../../packs/starter-dev/registry.toml"),
        perimeter_json: include_str!("../../../../packs/starter-dev/perimeter.json"),
        policies: &[
            (
                "policies/00-global-guardrails.dw",
                include_str!("../../../../packs/starter-dev/policies/00-global-guardrails.dw"),
            ),
            (
                "policies/10-role-coder.dw",
                include_str!("../../../../packs/starter-dev/policies/10-role-coder.dw"),
            ),
            (
                "policies/11-role-reviewer.dw",
                include_str!("../../../../packs/starter-dev/policies/11-role-reviewer.dw"),
            ),
            (
                "policies/12-role-redactor-deliverer.dw",
                include_str!("../../../../packs/starter-dev/policies/12-role-redactor-deliverer.dw"),
            ),
            (
                "policies/20-workspace-prod-release.dw",
                include_str!("../../../../packs/starter-dev/policies/20-workspace-prod-release.dw"),
            ),
            (
                "policies/30-resource-protected.dw",
                include_str!("../../../../packs/starter-dev/policies/30-resource-protected.dw"),
            ),
        ],
        redactors: &[],
    },
    // 2. finance-mlps3-zero-exfil (10 files)
    BuiltinPackFiles {
        id: "finance-mlps3-zero-exfil",
        pack_toml: include_str!("../../../../packs/finance-mlps3-zero-exfil/pack.toml"),
        registry_toml: include_str!("../../../../packs/finance-mlps3-zero-exfil/registry.toml"),
        perimeter_json: include_str!("../../../../packs/finance-mlps3-zero-exfil/perimeter.json"),
        policies: &[
            (
                "policies/00-global-guardrails.dw",
                include_str!(
                    "../../../../packs/finance-mlps3-zero-exfil/policies/00-global-guardrails.dw"
                ),
            ),
            (
                "policies/10-role-analyst.dw",
                include_str!(
                    "../../../../packs/finance-mlps3-zero-exfil/policies/10-role-analyst.dw"
                ),
            ),
            (
                "policies/11-role-auditor-verifier.dw",
                include_str!(
                    "../../../../packs/finance-mlps3-zero-exfil/policies/11-role-auditor-verifier.dw"
                ),
            ),
            (
                "policies/12-role-reporter-redactor-deliverer.dw",
                include_str!(
                    "../../../../packs/finance-mlps3-zero-exfil/policies/12-role-reporter-redactor-deliverer.dw"
                ),
            ),
            (
                "policies/20-workspace-fin-core-prod.dw",
                include_str!(
                    "../../../../packs/finance-mlps3-zero-exfil/policies/20-workspace-fin-core-prod.dw"
                ),
            ),
            (
                "policies/30-resource-protected.dw",
                include_str!(
                    "../../../../packs/finance-mlps3-zero-exfil/policies/30-resource-protected.dw"
                ),
            ),
        ],
        redactors: &[(
            "redactor.toml",
            include_str!("../../../../packs/finance-mlps3-zero-exfil/redactor.toml"),
        )],
    },
    // 3. saas-privacy-residency (11 files, including redactor-cn.toml)
    BuiltinPackFiles {
        id: "saas-privacy-residency",
        pack_toml: include_str!("../../../../packs/saas-privacy-residency/pack.toml"),
        registry_toml: include_str!("../../../../packs/saas-privacy-residency/registry.toml"),
        perimeter_json: include_str!("../../../../packs/saas-privacy-residency/perimeter.json"),
        policies: &[
            (
                "policies/00-global-guardrails.dw",
                include_str!(
                    "../../../../packs/saas-privacy-residency/policies/00-global-guardrails.dw"
                ),
            ),
            (
                "policies/10-role-saas-coder.dw",
                include_str!(
                    "../../../../packs/saas-privacy-residency/policies/10-role-saas-coder.dw"
                ),
            ),
            (
                "policies/11-role-privacy-analyst-auditor.dw",
                include_str!(
                    "../../../../packs/saas-privacy-residency/policies/11-role-privacy-analyst-auditor.dw"
                ),
            ),
            (
                "policies/12-role-pii-redactor-deliverer.dw",
                include_str!(
                    "../../../../packs/saas-privacy-residency/policies/12-role-pii-redactor-deliverer.dw"
                ),
            ),
            (
                "policies/20-workspace-residency.dw",
                include_str!(
                    "../../../../packs/saas-privacy-residency/policies/20-workspace-residency.dw"
                ),
            ),
            (
                "policies/30-resource-protected.dw",
                include_str!(
                    "../../../../packs/saas-privacy-residency/policies/30-resource-protected.dw"
                ),
            ),
        ],
        redactors: &[
            (
                "redactor.toml",
                include_str!("../../../../packs/saas-privacy-residency/redactor.toml"),
            ),
            (
                "redactor-cn.toml",
                include_str!("../../../../packs/saas-privacy-residency/redactor-cn.toml"),
            ),
        ],
    },
    // 4. cloud-devsecops-genai (10 files)
    BuiltinPackFiles {
        id: "cloud-devsecops-genai",
        pack_toml: include_str!("../../../../packs/cloud-devsecops-genai/pack.toml"),
        registry_toml: include_str!("../../../../packs/cloud-devsecops-genai/registry.toml"),
        perimeter_json: include_str!("../../../../packs/cloud-devsecops-genai/perimeter.json"),
        policies: &[
            (
                "policies/00-global-guardrails.dw",
                include_str!(
                    "../../../../packs/cloud-devsecops-genai/policies/00-global-guardrails.dw"
                ),
            ),
            (
                "policies/10-role-devops-coder.dw",
                include_str!(
                    "../../../../packs/cloud-devsecops-genai/policies/10-role-devops-coder.dw"
                ),
            ),
            (
                "policies/11-role-infra-admin-auditor.dw",
                include_str!(
                    "../../../../packs/cloud-devsecops-genai/policies/11-role-infra-admin-auditor.dw"
                ),
            ),
            (
                "policies/12-role-sanitizer-redactor.dw",
                include_str!(
                    "../../../../packs/cloud-devsecops-genai/policies/12-role-sanitizer-redactor.dw"
                ),
            ),
            (
                "policies/20-workspace-prod-cluster.dw",
                include_str!(
                    "../../../../packs/cloud-devsecops-genai/policies/20-workspace-prod-cluster.dw"
                ),
            ),
            (
                "policies/30-resource-protected.dw",
                include_str!(
                    "../../../../packs/cloud-devsecops-genai/policies/30-resource-protected.dw"
                ),
            ),
        ],
        redactors: &[(
            "redactor.toml",
            include_str!("../../../../packs/cloud-devsecops-genai/redactor.toml"),
        )],
    },
    // 5. multi-agent-enterprise (11 files, including redactor-bu-analytics.toml)
    BuiltinPackFiles {
        id: "multi-agent-enterprise",
        pack_toml: include_str!("../../../../packs/multi-agent-enterprise/pack.toml"),
        registry_toml: include_str!("../../../../packs/multi-agent-enterprise/registry.toml"),
        perimeter_json: include_str!("../../../../packs/multi-agent-enterprise/perimeter.json"),
        policies: &[
            (
                "policies/00-global-guardrails.dw",
                include_str!(
                    "../../../../packs/multi-agent-enterprise/policies/00-global-guardrails.dw"
                ),
            ),
            (
                "policies/10-role-bu-orchestrator-worker.dw",
                include_str!(
                    "../../../../packs/multi-agent-enterprise/policies/10-role-bu-orchestrator-worker.dw"
                ),
            ),
            (
                "policies/11-role-contractor-auditor.dw",
                include_str!(
                    "../../../../packs/multi-agent-enterprise/policies/11-role-contractor-auditor.dw"
                ),
            ),
            (
                "policies/12-role-corp-redactor-deliverer.dw",
                include_str!(
                    "../../../../packs/multi-agent-enterprise/policies/12-role-corp-redactor-deliverer.dw"
                ),
            ),
            (
                "policies/20-workspace-bu-isolation.dw",
                include_str!(
                    "../../../../packs/multi-agent-enterprise/policies/20-workspace-bu-isolation.dw"
                ),
            ),
            (
                "policies/30-resource-protected.dw",
                include_str!(
                    "../../../../packs/multi-agent-enterprise/policies/30-resource-protected.dw"
                ),
            ),
        ],
        redactors: &[
            (
                "redactor.toml",
                include_str!("../../../../packs/multi-agent-enterprise/redactor.toml"),
            ),
            (
                "redactor-bu-analytics.toml",
                include_str!(
                    "../../../../packs/multi-agent-enterprise/redactor-bu-analytics.toml"
                ),
            ),
        ],
    },
    // 6. strict-airgap-research (10 files)
    BuiltinPackFiles {
        id: "strict-airgap-research",
        pack_toml: include_str!("../../../../packs/strict-airgap-research/pack.toml"),
        registry_toml: include_str!("../../../../packs/strict-airgap-research/registry.toml"),
        perimeter_json: include_str!("../../../../packs/strict-airgap-research/perimeter.json"),
        policies: &[
            (
                "policies/00-global-guardrails.dw",
                include_str!(
                    "../../../../packs/strict-airgap-research/policies/00-global-guardrails.dw"
                ),
            ),
            (
                "policies/10-role-intake-evolver.dw",
                include_str!(
                    "../../../../packs/strict-airgap-research/policies/10-role-intake-evolver.dw"
                ),
            ),
            (
                "policies/11-role-verification-evaluator.dw",
                include_str!(
                    "../../../../packs/strict-airgap-research/policies/11-role-verification-evaluator.dw"
                ),
            ),
            (
                "policies/12-role-reporter-redactor-promoter.dw",
                include_str!(
                    "../../../../packs/strict-airgap-research/policies/12-role-reporter-redactor-promoter.dw"
                ),
            ),
            (
                "policies/20-workspace-airgap-sealed.dw",
                include_str!(
                    "../../../../packs/strict-airgap-research/policies/20-workspace-airgap-sealed.dw"
                ),
            ),
            (
                "policies/30-resource-protected.dw",
                include_str!(
                    "../../../../packs/strict-airgap-research/policies/30-resource-protected.dw"
                ),
            ),
        ],
        redactors: &[(
            "redactor.toml",
            include_str!("../../../../packs/strict-airgap-research/redactor.toml"),
        )],
    },
];

/// Origin from which a policy pack was loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackSource {
    Builtin(String),
    Directory(PathBuf),
}

impl PackSource {
    pub fn display_label(&self) -> String {
        match self {
            Self::Builtin(id) => format!("builtin:{id}"),
            Self::Directory(path) => path.display().to_string(),
        }
    }
}

/// Complete unrendered policy pack loaded either from the embedded catalog or a local directory.
#[derive(Debug, Clone)]
pub struct LoadedPack {
    pub source: PackSource,
    pub manifest: PackManifest,
    pub raw_pack_toml: String,
    pub raw_registry_toml: String,
    pub raw_perimeter_json: String,
    pub raw_policies: BTreeMap<String, String>,
    pub raw_redactors: BTreeMap<String, String>,
}

impl LoadedPack {
    /// Returns `true` if any rendered artifact template (`registry.toml`, `perimeter.json`,
    /// `policies/*.dw`, or `redactor*.toml`) contains `{{` template placeholders.
    pub fn has_template_placeholders(&self) -> bool {
        self.raw_registry_toml.contains("{{")
            || self.raw_perimeter_json.contains("{{")
            || self.raw_policies.values().any(|s| s.contains("{{"))
            || self.raw_redactors.values().any(|s| s.contains("{{"))
    }
}

/// Returns total number of embedded files across all 6 built-in policy packs.
pub fn embedded_file_count() -> usize {
    BUILTIN_PACKS
        .iter()
        .map(|p| 3 + p.policies.len() + p.redactors.len())
        .sum()
}

/// Lists parsed manifests of all 6 built-in policy packs in canonical catalog order.
pub fn list_builtin_packs() -> Result<Vec<PackManifest>> {
    BUILTIN_PACK_IDS
        .iter()
        .map(|id| load_builtin_pack(id).map(|loaded| loaded.manifest))
        .collect()
}

/// Loads one of the 6 embedded built-in policy packs by ID.
pub fn load_builtin_pack(id: &str) -> Result<LoadedPack> {
    let entry = BUILTIN_PACKS
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| {
            CliError::NotFound(format!(
                "unknown built-in policy pack '{id}'; available packs: {}",
                BUILTIN_PACK_IDS.join(", ")
            ))
        })?;

    let manifest = PackManifest::from_toml_str(entry.pack_toml)?;
    if manifest.pack.id != entry.id {
        return Err(CliError::Validation(format!(
            "embedded pack.toml id '{}' does not match catalog id '{}'",
            manifest.pack.id, entry.id
        )));
    }

    let mut raw_policies = BTreeMap::new();
    for (file, content) in entry.policies {
        raw_policies.insert((*file).to_string(), (*content).to_string());
    }
    for pol in &manifest.policies {
        if !raw_policies.contains_key(&pol.file) {
            return Err(CliError::Validation(format!(
                "built-in pack '{}' missing declared policy file '{}'",
                entry.id, pol.file
            )));
        }
    }

    let mut raw_redactors = BTreeMap::new();
    for (file, content) in entry.redactors {
        raw_redactors.insert((*file).to_string(), (*content).to_string());
    }
    for red_file in manifest.redactor_files() {
        if !raw_redactors.contains_key(&red_file) {
            return Err(CliError::Validation(format!(
                "built-in pack '{}' missing declared redactor file '{}'",
                entry.id, red_file
            )));
        }
    }

    Ok(LoadedPack {
        source: PackSource::Builtin(entry.id.to_string()),
        manifest,
        raw_pack_toml: entry.pack_toml.to_string(),
        raw_registry_toml: entry.registry_toml.to_string(),
        raw_perimeter_json: entry.perimeter_json.to_string(),
        raw_policies,
        raw_redactors,
    })
}

/// Loads a policy pack from either a built-in pack ID or a local filesystem directory path.
pub fn load_pack(spec: &str) -> Result<LoadedPack> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(CliError::Validation(
            "pack identifier or directory path must not be empty".into(),
        ));
    }

    // Prefer built-in catalog when the exact built-in pack ID is given without path separators.
    if !trimmed.contains('/')
        && !trimmed.contains('\\')
        && BUILTIN_PACK_IDS.contains(&trimmed)
    {
        return load_builtin_pack(trimmed);
    }

    let path = Path::new(trimmed);
    if path.exists() {
        return load_pack_from_dir(path);
    }

    Err(CliError::NotFound(format!(
        "policy pack '{trimmed}' not found as a built-in ID ({}) or existing local directory",
        BUILTIN_PACK_IDS.join(", ")
    )))
}

/// Loads a policy pack from a local directory, strictly rejecting symlinks and path traversal
/// outside the pack directory root.
pub fn load_pack_from_dir(dir: &Path) -> Result<LoadedPack> {
    let root_meta = fs::symlink_metadata(dir).map_err(|err| {
        CliError::NotFound(format!(
            "policy pack directory '{}' is not accessible: {err}",
            dir.display()
        ))
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(CliError::Validation(format!(
            "refusing to load policy pack from symlinked root directory '{}'",
            dir.display()
        )));
    }
    if !root_meta.is_dir() {
        return Err(CliError::Validation(format!(
            "policy pack path '{}' is not a directory",
            dir.display()
        )));
    }
    let root_canon = fs::canonicalize(dir)?;

    let raw_pack_toml = read_confined_file(&root_canon, "pack.toml")?;
    let manifest = PackManifest::from_toml_str(&raw_pack_toml)?;

    let raw_registry_toml = read_confined_file(&root_canon, "registry.toml")?;
    let raw_perimeter_json = read_confined_file(&root_canon, &manifest.analyzer.perimeter_file)?;

    let mut raw_policies = BTreeMap::new();
    for pol in &manifest.policies {
        let content = read_confined_file(&root_canon, &pol.file)?;
        raw_policies.insert(pol.file.clone(), content);
    }

    let mut raw_redactors = BTreeMap::new();
    for red_file in manifest.redactor_files() {
        let content = read_confined_file(&root_canon, &red_file)?;
        raw_redactors.insert(red_file, content);
    }

    Ok(LoadedPack {
        source: PackSource::Directory(root_canon),
        manifest,
        raw_pack_toml,
        raw_registry_toml,
        raw_perimeter_json,
        raw_policies,
        raw_redactors,
    })
}

/// Reads a regular file strictly confined inside `root_canon`.
/// Rejects `..`, absolute paths, symlinks on any path component, and any canonical target
/// outside `root_canon`.
fn read_confined_file(root_canon: &Path, rel: &str) -> Result<String> {
    validate_safe_relative_path(rel, "pack file path")?;

    let mut cursor = root_canon.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => {
                cursor.push(seg);
                let meta = fs::symlink_metadata(&cursor).map_err(|err| {
                    CliError::NotFound(format!(
                        "required pack file '{rel}' not found under '{}': {err}",
                        root_canon.display()
                    ))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(CliError::Validation(format!(
                        "refusing to read symlink '{}' while loading pack file '{rel}'",
                        cursor.display()
                    )));
                }
            }
            _ => {
                return Err(CliError::Validation(format!(
                    "invalid relative pack file path '{rel}'"
                )));
            }
        }
    }

    let final_meta = fs::symlink_metadata(&cursor)?;
    if !final_meta.is_file() {
        return Err(CliError::Validation(format!(
            "pack entry '{rel}' under '{}' is not a regular file",
            root_canon.display()
        )));
    }

    let canon_file = fs::canonicalize(&cursor)?;
    if !canon_file.starts_with(root_canon) {
        return Err(CliError::Validation(format!(
            "pack file '{rel}' resolves outside pack root '{}'",
            root_canon.display()
        )));
    }

    fs::read_to_string(&canon_file).map_err(|err| {
        CliError::Validation(format!(
            "failed to read pack file '{}' as UTF-8: {err}",
            canon_file.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::apply::{PackExportOptions, run_pack_export};

    #[test]
    fn embedded_catalog_contains_all_61_files_across_6_packs() {
        assert_eq!(BUILTIN_PACK_IDS.len(), 6);
        assert_eq!(embedded_file_count(), 61);
        let list = list_builtin_packs().unwrap();
        assert_eq!(list.len(), 6);

        let saas = load_pack("saas-privacy-residency").unwrap();
        assert!(saas.raw_redactors.contains_key("redactor.toml"));
        assert!(saas.raw_redactors.contains_key("redactor-cn.toml"));

        let multi = load_pack("multi-agent-enterprise").unwrap();
        assert!(multi.raw_redactors.contains_key("redactor.toml"));
        assert!(multi.raw_redactors.contains_key("redactor-bu-analytics.toml"));
    }

    #[test]
    fn directory_loader_accepts_exported_pack_and_rejects_symlink_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let export_dir = tmp.path().join("exported-starter");

        run_pack_export(&PackExportOptions {
            pack: "starter-dev".to_string(),
            out: export_dir.clone(),
            values: None,
            params: vec![],
            force: false,
        })
        .unwrap();

        let loaded = load_pack(&export_dir.display().to_string()).unwrap();
        assert_eq!(loaded.manifest.pack.id, "starter-dev");
        assert_eq!(loaded.raw_policies.len(), 6);

        // Replacing registry.toml with a symlink to an outside file must be rejected.
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside-secret.toml");
            fs::write(&outside, "[roles]\n").unwrap();
            let reg_path = export_dir.join("registry.toml");
            fs::remove_file(&reg_path).unwrap();
            std::os::unix::fs::symlink(&outside, &reg_path).unwrap();

            let err = load_pack_from_dir(&export_dir).unwrap_err();
            assert!(
                err.to_string().contains("symlink"),
                "expected symlink rejection, got: {err}"
            );
        }
    }
}
