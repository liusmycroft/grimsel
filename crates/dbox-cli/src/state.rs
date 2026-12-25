use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use dbox_proto::{ApplyBundlePolicyDocument, BundleApplyMode};
use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};
use crate::paths::{HomeLayout, StarterPackMetadata, ensure_dir, now_unix_secs, write_atomic};

pub const STATE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnershipState {
    pub schema_version: u32,
    pub installed_version: String,
    #[serde(default)]
    pub grimsel: Option<GrimselState>,
    #[serde(default)]
    pub openhands: Option<OpenHandsState>,
    #[serde(default)]
    pub paseo: Option<PaseoState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi: Option<RsiState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PackState>,
    #[serde(default)]
    pub starter_pack: Option<StarterPackMetadata>,
    #[serde(default)]
    pub last_backup_id: Option<String>,
}

impl Default for OwnershipState {
    fn default() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            installed_version: env!("CARGO_PKG_VERSION").to_string(),
            grimsel: None,
            openhands: None,
            paseo: None,
            rsi: None,
            pack: None,
            starter_pack: None,
            last_backup_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrimselState {
    /// Stack managing Grimsel: `"openhands"`, `"grimsel"`, or `"external"`.
    pub managed_by_stack: String,
    #[serde(default)]
    pub compose_file: Option<PathBuf>,
    #[serde(default)]
    pub project_name: Option<String>,
    pub dbox_url: String,
    pub gateway_url: String,
    pub analyzer_url: String,
    pub grimsel_port: u16,
    pub gateway_port: u16,
    pub analyzer_port: u16,
    #[serde(default)]
    pub local_images: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum OpenHandsAttachMode {
    FullStack,
    AttachLevelA,
    AttachLevelB,
    AttachLevelCParallel,
    AttachLevelCInPlace,
    Kubernetes,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenHandsState {
    pub mode: OpenHandsAttachMode,
    pub url: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub compose_file: Option<PathBuf>,
    #[serde(default)]
    pub project_name: Option<String>,
    #[serde(default)]
    pub sandbox_spec_id: Option<String>,
    #[serde(default)]
    pub profile_ids: Vec<String>,
    #[serde(default)]
    pub extension_id: Option<String>,
    #[serde(default)]
    pub backend_id: Option<String>,
    #[serde(default)]
    pub pairing_file: Option<PathBuf>,
    #[serde(default)]
    pub backup_file: Option<PathBuf>,
    #[serde(default)]
    pub k8s_namespace: Option<String>,
    #[serde(default)]
    pub k8s_manifest_dir: Option<PathBuf>,
    #[serde(default)]
    pub profiles_registered: bool,
    #[serde(default)]
    pub extension_installed: bool,
    #[serde(default)]
    pub local_images: bool,
    #[serde(default)]
    pub include_grimsel: Option<bool>,
    #[serde(default)]
    pub openhands_state_dir: Option<PathBuf>,
    #[serde(default)]
    pub sandbox_credentials_pending: bool,
    pub installed_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaseoState {
    pub plugin_id: String,
    pub pairing_file: PathBuf,
    pub runtime_version: String,
    pub runtime_dir: PathBuf,
    pub runtime_manifest_path: PathBuf,
    pub wrapper_path: PathBuf,
    #[serde(default)]
    pub plugin_source: Option<String>,
    #[serde(default)]
    pub paseo_version: Option<String>,
    pub installed_at: u64,
}

/// Optional custom POSIX directory overrides for an InferRSI workspace.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RsiDirOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub knowledge_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_dir: Option<String>,
}

impl RsiDirOverrides {
    pub fn is_empty(&self) -> bool {
        self.target_dir.is_none()
            && self.candidates_dir.is_none()
            && self.harness_dir.is_none()
            && self.knowledge_dir.is_none()
            && self.delivery_dir.is_none()
            && self.private_dir.is_none()
    }
}

/// Non-secret metadata for a minted InferRSI Agent Key (never stores raw key secrets).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RsiKeyMetadata {
    pub env_var: String,
    pub key_id: String,
    pub agent_id: String,
    pub role: String,
    pub require_delegation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ns: Option<i64>,
}

/// Non-secret metadata for a single initialized InferRSI workspace.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RsiWorkspaceState {
    pub workspace_id: String,
    pub output_dir: PathBuf,
    pub pdp_url: String,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub custom_dirs: RsiDirOverrides,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_doc_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<RsiKeyMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_cleanup: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_remote_model_cleanup: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_files_cleaned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_cleanup_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_offline_render_dir: Option<PathBuf>,
    pub initialized_at: u64,
}

/// Non-secret pre-RSI snapshot for a specific Grimsel PDP URL, used for compensating
/// rollback and clean restoration when the last active RSI workspace detaches.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RsiPdpBaseline {
    pub prior_registry_toml: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_generation: Option<u64>,
    #[serde(default)]
    pub replace_model: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owned_role_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owned_agent_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owned_resource_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owned_doc_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_stock_doc_ids: Vec<String>,
}

/// Persisted InferRSI integration state under `OwnershipState.rsi` (non-secret metadata only).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RsiState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_workspace: Option<String>,
    #[serde(default)]
    pub workspaces: BTreeMap<String, RsiWorkspaceState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pdp_baselines: BTreeMap<String, RsiPdpBaseline>,
}

/// Non-secret metadata for a minted Policy Pack Agent Key (never stores raw key secrets).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackKeyMetadata {
    pub env_var: String,
    pub key_id: String,
    pub agent_id: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    pub require_delegation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ns: Option<i64>,
}

/// Pre-pack PDP snapshot captured prior to `grimsel pack apply` so `grimsel pack detach`
/// can atomically restore the original World Registry and policy documents (including Day-0 empty baselines).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackPdpBaseline {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_generation: Option<u64>,
    pub registry_toml: String,
    #[serde(default)]
    pub documents: Vec<ApplyBundlePolicyDocument>,
}

/// Persisted Policy Pack deployment state under `OwnershipState.pack` (non-secret metadata only).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackState {
    pub pack_id: String,
    pub pack_version: String,
    pub apply_mode: BundleApplyMode,
    pub pdp_url: String,
    pub output_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doc_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redactor_configs: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<PackKeyMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<PackPdpBaseline>,
    pub applied_at: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum BackupKind {
    Upgrade,
    OpenHandsInPlace,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InPlaceContainerBackup {
    pub container_name: String,
    pub container_id: String,
    pub image: String,
    pub env: Vec<String>,
    pub binds: Vec<String>,
    pub port_bindings: Vec<String>,
    #[serde(default)]
    pub compose_project_dir: Option<String>,
    #[serde(default)]
    pub compose_config_files: Option<String>,
    pub raw_inspect_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupSnapshot {
    pub id: String,
    pub kind: BackupKind,
    pub created_at: u64,
    pub state_before: OwnershipState,
    #[serde(default)]
    pub compose_files: BTreeMap<String, String>,
    #[serde(default)]
    pub runtime_symlink_target: Option<String>,
    #[serde(default)]
    pub paseo_pairing_file: Option<(PathBuf, String)>,
    #[serde(default)]
    pub inplace_container: Option<InPlaceContainerBackup>,
    #[serde(default)]
    pub rolled_back: bool,
}

impl OwnershipState {
    pub fn load(layout: &HomeLayout) -> Result<Self> {
        let path = layout.state_path();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)?;
        let state: Self = serde_json::from_str(&raw)?;
        if state.schema_version != STATE_SCHEMA_VERSION {
            return Err(CliError::Validation(format!(
                "unsupported state.json schema_version {} (expected {})",
                state.schema_version, STATE_SCHEMA_VERSION
            )));
        }
        Ok(state)
    }

    pub fn save(&self, layout: &HomeLayout) -> Result<()> {
        layout.ensure_root()?;
        let data = serde_json::to_vec_pretty(self)?;
        write_atomic(&layout.state_path(), &data, Some(0o600))
    }

    pub fn has_any_host_attached(&self) -> bool {
        self.openhands.is_some() || self.paseo.is_some()
    }
}

pub fn save_backup_snapshot(layout: &HomeLayout, snapshot: &BackupSnapshot) -> Result<PathBuf> {
    layout.ensure_root()?;
    ensure_dir(&layout.backups_dir(), Some(0o700))?;
    let path = layout.backups_dir().join(format!("{}.json", snapshot.id));
    let data = serde_json::to_vec_pretty(snapshot)?;
    write_atomic(&path, &data, Some(0o600))?;
    Ok(path)
}

pub fn load_backup_snapshot(
    layout: &HomeLayout,
    snapshot_id: Option<&str>,
) -> Result<(PathBuf, BackupSnapshot)> {
    let dir = layout.backups_dir();
    if let Some(id) = snapshot_id {
        let file = if id.ends_with(".json") {
            dir.join(id)
        } else {
            dir.join(format!("{id}.json"))
        };
        if !file.exists() {
            return Err(CliError::NotFound(format!(
                "backup snapshot not found: {}",
                file.display()
            )));
        }
        let raw = fs::read_to_string(&file)?;
        let snap: BackupSnapshot = serde_json::from_str(&raw)?;
        return Ok((file, snap));
    }

    if !dir.exists() {
        return Err(CliError::NotFound(
            "no backup snapshots exist under ~/.grimsel/backups".into(),
        ));
    }

    let mut latest: Option<(u64, PathBuf, BackupSnapshot)> = None;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(snap) = serde_json::from_str::<BackupSnapshot>(&raw)
        {
            match &latest {
                Some((ts, _, _)) if snap.created_at <= *ts => {}
                _ => latest = Some((snap.created_at, path, snap)),
            }
        }
    }

    latest
        .map(|(_, p, s)| (p, s))
        .ok_or_else(|| CliError::NotFound("no valid backup snapshots found".into()))
}

pub fn capture_upgrade_snapshot(
    layout: &HomeLayout,
    state: &OwnershipState,
) -> Result<BackupSnapshot> {
    let ts = now_unix_secs();
    let id = format!("upgrade-{ts}-{}", std::process::id());
    let mut compose_files = BTreeMap::new();

    for stack_name in [
        "openhands",
        "grimsel",
        "openhands-parallel",
        "openhands-backend",
        "openhands-inplace",
    ] {
        let p = layout.stack_compose_path(stack_name);
        if p.exists()
            && let Ok(content) = fs::read_to_string(&p)
        {
            compose_files.insert(p.to_string_lossy().to_string(), content);
        }
    }

    let runtime_symlink_target = fs::read_link(layout.runtime_current_link())
        .ok()
        .map(|p| p.to_string_lossy().to_string());

    let paseo_pairing_file = state.paseo.as_ref().and_then(|p| {
        let path = if p.pairing_file.as_os_str().is_empty() {
            layout.paseo_pairing_path()
        } else {
            p.pairing_file.clone()
        };
        fs::read_to_string(&path).ok().map(|raw| (path, raw))
    });

    let snapshot = BackupSnapshot {
        id,
        kind: BackupKind::Upgrade,
        created_at: ts,
        state_before: state.clone(),
        compose_files,
        runtime_symlink_target,
        paseo_pairing_file,
        inplace_container: None,
        rolled_back: false,
    };
    save_backup_snapshot(layout, &snapshot)?;
    Ok(snapshot)
}

pub fn make_backup_id(prefix: &str) -> String {
    format!("{prefix}-{}-{}", now_unix_secs(), std::process::id())
}

pub fn write_backup_at(path: &Path, snapshot: &BackupSnapshot) -> Result<()> {
    let data = serde_json::to_vec_pretty(snapshot)?;
    write_atomic(path, &data, Some(0o600))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dbox_proto::{PolicyBindings, PolicyLayer};

    #[test]
    fn legacy_state_json_without_pack_field_deserializes_cleanly() {
        let legacy_json = r#"{
            "schema_version": 1,
            "installed_version": "0.1.0",
            "grimsel": null,
            "openhands": null,
            "paseo": null,
            "starter_pack": null,
            "last_backup_id": null
        }"#;
        let state: OwnershipState =
            serde_json::from_str(legacy_json).expect("legacy state.json must deserialize");
        assert_eq!(state.schema_version, 1);
        assert!(state.pack.is_none());
        assert!(state.rsi.is_none());
        // Serializing with pack == None omits the field for backwards compatibility.
        let wire = serde_json::to_string(&state).unwrap();
        assert!(!wire.contains("\"pack\""));
    }

    #[test]
    fn pack_state_roundtrips_with_multi_role_keys_and_baseline() {
        let state = OwnershipState {
            pack: Some(PackState {
                pack_id: "cloud-devsecops-genai".to_string(),
                pack_version: "1.2.0".to_string(),
                apply_mode: BundleApplyMode::Replace,
                pdp_url: "http://127.0.0.1:8080".to_string(),
                output_dir: PathBuf::from("/tmp/packs/cloud-devsecops-genai"),
                values_file: Some(PathBuf::from(
                    "/tmp/packs/cloud-devsecops-genai/pack-values.toml",
                )),
                env_file: Some(PathBuf::from("/tmp/packs/cloud-devsecops-genai/pack.env")),
                generation: Some(2),
                model_hash: Some("mhash123".to_string()),
                policy_hash: Some("phash123".to_string()),
                registry_hash: Some("rhash123".to_string()),
                doc_ids: vec!["devops-genai-global-guardrails".to_string()],
                redactor_configs: vec![PathBuf::from(
                    "/tmp/packs/cloud-devsecops-genai/redactor.toml",
                )],
                keys: vec![PackKeyMetadata {
                    env_var: "GRIMSEL_INFRA_ADMIN_KEY".to_string(),
                    key_id: "key_abcd1234".to_string(),
                    agent_id: "infra-admin-1".to_string(),
                    roles: vec!["infra-admin".to_string(), "mcp-admin".to_string()],
                    workspace: None,
                    require_delegation: false,
                    expires_at_ns: Some(123_456_789),
                }],
                baseline: Some(PackPdpBaseline {
                    prior_generation: Some(1),
                    registry_toml: "[roles]\ncoder = []\n".to_string(),
                    documents: vec![ApplyBundlePolicyDocument {
                        doc_id: "00-stock".to_string(),
                        layer: PolicyLayer::Global,
                        priority: 0,
                        enabled: true,
                        description: Some("stock".to_string()),
                        bindings: PolicyBindings::default(),
                        source: "@id(\"r1\") permit(principal, action, resource);".to_string(),
                    }],
                }),
                applied_at: 1_700_000_000,
            }),
            ..OwnershipState::default()
        };

        let wire = serde_json::to_string_pretty(&state).unwrap();
        let parsed: OwnershipState = serde_json::from_str(&wire).unwrap();
        assert_eq!(parsed, state);
        let pack = parsed.pack.unwrap();
        assert_eq!(
            pack.keys[0].roles,
            vec!["infra-admin".to_string(), "mcp-admin".to_string()]
        );
    }
}
