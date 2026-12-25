use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};
use crate::manifest::compute_sha256_hex;

pub const ENV_GRIMSEL_HOME: &str = "GRIMSEL_HOME";
pub const STARTER_MODEL_PACK_VERSION: &str = "2";

/// Versioned digest snapshot of the stock starter World Registry and Dogwood policy pack.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StarterPackMetadata {
    pub pack_version: String,
    pub combined_sha256: String,
    pub registry_sha256: String,
    pub policies_sha256: BTreeMap<String, String>,
}

/// Computes the deterministic SHA-256 digest metadata of the currently embedded starter model pack.
pub fn current_starter_pack_metadata() -> StarterPackMetadata {
    let registry_sha256 = compute_sha256_hex(DEFAULT_REGISTRY_TOML.as_bytes());
    let mut policies_sha256 = BTreeMap::new();
    for (name, content) in DEFAULT_POLICY_FILES {
        policies_sha256.insert((*name).to_string(), compute_sha256_hex(content.as_bytes()));
    }
    let combined_sha256 = compute_starter_pack_combined_sha256(&registry_sha256, &policies_sha256);
    StarterPackMetadata {
        pack_version: STARTER_MODEL_PACK_VERSION.to_string(),
        combined_sha256,
        registry_sha256,
        policies_sha256,
    }
}

pub fn compute_starter_pack_combined_sha256(
    registry_sha256: &str,
    policies_sha256: &BTreeMap<String, String>,
) -> String {
    let mut material = format!("registry.toml:{registry_sha256}\n");
    for (name, hash) in policies_sha256 {
        material.push_str(&format!("policies/{name}:{hash}\n"));
    }
    compute_sha256_hex(material.as_bytes())
}

/// Snapshot of the local `$GRIMSEL_HOME/config/{registry.toml,policies/*.dw}` files on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalStarterPackDiskSnapshot {
    pub registry_sha256: Option<String>,
    pub policies_sha256: BTreeMap<String, String>,
    pub combined_sha256: Option<String>,
}

pub const DEFAULT_REGISTRY_TOML: &str = include_str!("../../../deploy/dbox-server/registry.toml");
pub const DEFAULT_REDACTOR_EXAMPLE_TOML: &str =
    include_str!("../../../deploy/dbox-server/redactor.example.toml");
pub const DEFAULT_POLICY_FILES: &[(&str, &str)] = &[
    (
        "00-global-guardrails.dw",
        include_str!("../../../deploy/dbox-server/policies/00-global-guardrails.dw"),
    ),
    (
        "10-role-coder.dw",
        include_str!("../../../deploy/dbox-server/policies/10-role-coder.dw"),
    ),
    (
        "11-role-reviewer.dw",
        include_str!("../../../deploy/dbox-server/policies/11-role-reviewer.dw"),
    ),
    (
        "12-role-redactor.dw",
        include_str!("../../../deploy/dbox-server/policies/12-role-redactor.dw"),
    ),
    (
        "13-role-deliverer.dw",
        include_str!("../../../deploy/dbox-server/policies/13-role-deliverer.dw"),
    ),
    (
        "20-workspace-restricted.dw",
        include_str!("../../../deploy/dbox-server/policies/20-workspace-restricted.dw"),
    ),
    (
        "30-resource-protected.dw",
        include_str!("../../../deploy/dbox-server/policies/30-resource-protected.dw"),
    ),
];
pub const DEFAULT_NGINX_CONF: &str = include_str!("../../../deploy/gateway/nginx.conf");

/// Directory layout under `~/.grimsel/` (or `$GRIMSEL_HOME`).
#[derive(Debug, Clone)]
pub struct HomeLayout {
    root: PathBuf,
}

impl HomeLayout {
    pub fn resolve() -> Result<Self> {
        if let Ok(raw) = std::env::var(ENV_GRIMSEL_HOME) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Self {
                    root: PathBuf::from(trimmed),
                });
            }
        }
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .map_err(|_| {
                CliError::Preflight(
                    "unable to determine home directory; set HOME or GRIMSEL_HOME".into(),
                )
            })?;
        Ok(Self {
            root: PathBuf::from(home).join(".grimsel"),
        })
    }

    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn credentials_path(&self) -> PathBuf {
        self.root.join("credentials.env")
    }

    pub fn state_path(&self) -> PathBuf {
        self.root.join("state.json")
    }

    pub fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }

    pub fn registry_path(&self) -> PathBuf {
        self.config_dir().join("registry.toml")
    }

    pub fn policies_dir(&self) -> PathBuf {
        self.config_dir().join("policies")
    }

    pub fn starter_pack_meta_path(&self) -> PathBuf {
        self.config_dir().join("starter-pack.json")
    }

    pub fn load_starter_pack_metadata(&self) -> Result<Option<StarterPackMetadata>> {
        let path = self.starter_pack_meta_path();
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)?;
        let meta: StarterPackMetadata = serde_json::from_str(&raw)?;
        Ok(Some(meta))
    }

    pub fn save_starter_pack_metadata(&self, meta: &StarterPackMetadata) -> Result<()> {
        let data = serde_json::to_vec_pretty(meta)?;
        write_atomic(&self.starter_pack_meta_path(), &data, Some(0o644))
    }

    pub fn inspect_local_starter_files(&self) -> Result<LocalStarterPackDiskSnapshot> {
        let registry_sha256 = if self.registry_path().is_file() {
            let bytes = fs::read(self.registry_path())?;
            Some(compute_sha256_hex(&bytes))
        } else {
            None
        };
        let mut policies_sha256 = BTreeMap::new();
        let policies_dir = self.policies_dir();
        if policies_dir.is_dir() {
            for entry in fs::read_dir(&policies_dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_file()
                    && path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("dw"))
                    && let Some(name) = path.file_name().and_then(|n| n.to_str())
                {
                    let bytes = fs::read(&path)?;
                    policies_sha256.insert(name.to_string(), compute_sha256_hex(&bytes));
                }
            }
        }
        let combined_sha256 = registry_sha256
            .as_deref()
            .map(|r| compute_starter_pack_combined_sha256(r, &policies_sha256));
        Ok(LocalStarterPackDiskSnapshot {
            registry_sha256,
            policies_sha256,
            combined_sha256,
        })
    }

    /// Overwrites local stock starter `registry.toml`, `policies/*.dw`, and `starter-pack.json`
    /// with the current embedded starter model pack (only call after verifying no local
    /// customizations will be clobbered).
    pub fn write_stock_starter_pack(&self) -> Result<StarterPackMetadata> {
        self.ensure_root()?;
        ensure_dir(&self.config_dir(), Some(0o755))?;
        write_atomic(
            &self.registry_path(),
            DEFAULT_REGISTRY_TOML.as_bytes(),
            Some(0o644),
        )?;
        let policies_dir = self.policies_dir();
        ensure_dir(&policies_dir, Some(0o755))?;
        for (name, content) in DEFAULT_POLICY_FILES {
            write_atomic(&policies_dir.join(name), content.as_bytes(), Some(0o644))?;
        }
        let meta = current_starter_pack_metadata();
        self.save_starter_pack_metadata(&meta)?;
        Ok(meta)
    }

    pub fn redactor_config_path(&self) -> PathBuf {
        self.config_dir().join("redactor.example.toml")
    }

    /// Resolves the default redactor config under `$GRIMSEL_HOME/config/`:
    /// prefers `redactor.toml` when present, otherwise falls back to `redactor.example.toml`.
    pub fn resolve_redactor_config_path(&self) -> PathBuf {
        let user_cfg = self.config_dir().join("redactor.toml");
        if user_cfg.is_file() {
            user_cfg
        } else {
            self.redactor_config_path()
        }
    }

    pub fn nginx_conf_path(&self) -> PathBuf {
        self.config_dir().join("nginx.conf")
    }

    pub fn stacks_dir(&self) -> PathBuf {
        self.root.join("stacks")
    }

    pub fn stack_dir(&self, name: &str) -> PathBuf {
        self.stacks_dir().join(name)
    }

    pub fn stack_compose_path(&self, name: &str) -> PathBuf {
        self.stack_dir(name).join("docker-compose.yml")
    }

    pub fn openhands_state_dir(&self) -> PathBuf {
        self.root.join("data").join("openhands-state")
    }

    pub fn runtimes_dir(&self) -> PathBuf {
        self.root.join("runtimes")
    }

    pub fn runtime_version_dir(&self, version: &str) -> PathBuf {
        self.runtimes_dir().join(version)
    }

    pub fn runtime_current_link(&self) -> PathBuf {
        self.runtimes_dir().join("current")
    }

    pub fn paseo_pairing_path(&self) -> PathBuf {
        self.root.join("paseo-pairing.json")
    }

    pub fn openhands_backend_pairing_path(&self) -> PathBuf {
        self.root.join("openhands-backend-pairing.json")
    }

    pub fn plugins_dir(&self) -> PathBuf {
        self.root.join("plugins")
    }

    pub fn openhands_extensions_serve_dir(&self) -> PathBuf {
        self.plugins_dir().join("openhands-serve")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.root.join("backups")
    }

    pub fn k8s_dir(&self, namespace: &str) -> PathBuf {
        self.root.join("k8s").join(namespace)
    }

    pub fn rsi_root_dir(&self) -> PathBuf {
        self.root.join("rsi")
    }

    pub fn rsi_workspace_dir(&self, sanitized_workspace: &str) -> PathBuf {
        self.rsi_root_dir().join(sanitized_workspace)
    }

    pub fn packs_dir(&self) -> PathBuf {
        self.root.join("packs")
    }

    pub fn pack_dir(&self, pack_id: &str) -> PathBuf {
        self.packs_dir().join(pack_id)
    }

    pub fn ensure_root(&self) -> Result<()> {
        ensure_dir(&self.root, Some(0o700))
    }

    /// Materializes default `registry.toml`, layered `policies/*.dw`, `redactor.example.toml`,
    /// and `nginx.conf` if not already present (preserves existing user customizations).
    pub fn ensure_default_configs(&self) -> Result<()> {
        self.ensure_root()?;
        ensure_dir(&self.config_dir(), Some(0o755))?;
        let mut seeded_registry = false;
        if !self.registry_path().exists() {
            write_atomic(
                &self.registry_path(),
                DEFAULT_REGISTRY_TOML.as_bytes(),
                Some(0o644),
            )?;
            seeded_registry = true;
        }
        let policies_dir = self.policies_dir();
        let needs_seed_policies = !policies_dir.exists()
            || fs::read_dir(&policies_dir)
                .map(|mut entries| {
                    !entries.any(|e| {
                        e.ok()
                            .and_then(|entry| {
                                entry
                                    .path()
                                    .extension()
                                    .and_then(|ext| ext.to_str())
                                    .map(|ext| ext.eq_ignore_ascii_case("dw"))
                            })
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(true);
        if needs_seed_policies {
            ensure_dir(&policies_dir, Some(0o755))?;
            for (name, content) in DEFAULT_POLICY_FILES {
                let target = policies_dir.join(name);
                if !target.exists() {
                    write_atomic(&target, content.as_bytes(), Some(0o644))?;
                }
            }
        }
        if !self.starter_pack_meta_path().exists() && (seeded_registry && needs_seed_policies) {
            let meta = current_starter_pack_metadata();
            self.save_starter_pack_metadata(&meta)?;
        }
        if !self.redactor_config_path().exists() {
            write_atomic(
                &self.redactor_config_path(),
                DEFAULT_REDACTOR_EXAMPLE_TOML.as_bytes(),
                Some(0o644),
            )?;
        }
        if !self.nginx_conf_path().exists() {
            write_atomic(
                &self.nginx_conf_path(),
                DEFAULT_NGINX_CONF.as_bytes(),
                Some(0o644),
            )?;
        }
        ensure_dir(&self.openhands_extensions_serve_dir(), Some(0o755))?;
        Ok(())
    }
}

pub fn ensure_dir(path: &Path, mode: Option<u32>) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(m))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Atomically writes `data` to `path` via a temp file in the same directory and `rename`.
pub fn write_atomic(path: &Path, data: &[u8], mode: Option<u32>) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        CliError::Validation(format!("path has no parent directory: {}", path.display()))
    })?;
    fs::create_dir_all(parent)?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmpfile");
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{nanos}.tmp"));

    let write_result = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(m);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(m))?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
