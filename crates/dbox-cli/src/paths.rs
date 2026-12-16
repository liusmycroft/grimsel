use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{CliError, Result};

pub const ENV_GRIMSEL_HOME: &str = "GRIMSEL_HOME";

pub const DEFAULT_POLICY_DW: &str = include_str!("../../../deploy/dbox-server/policy.dw");
pub const DEFAULT_IFC_CONFIG_TOML: &str =
    include_str!("../../../deploy/dbox-server/ifc_config.toml");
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

    pub fn policy_path(&self) -> PathBuf {
        self.config_dir().join("policy.dw")
    }

    pub fn ifc_config_path(&self) -> PathBuf {
        self.config_dir().join("ifc_config.toml")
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

    pub fn ensure_root(&self) -> Result<()> {
        ensure_dir(&self.root, Some(0o700))
    }

    /// Materializes default `policy.dw`, `ifc_config.toml`, and `nginx.conf`
    /// if not already present (preserves existing user customizations).
    pub fn ensure_default_configs(&self) -> Result<()> {
        self.ensure_root()?;
        ensure_dir(&self.config_dir(), Some(0o755))?;
        if !self.policy_path().exists() {
            write_atomic(
                &self.policy_path(),
                DEFAULT_POLICY_DW.as_bytes(),
                Some(0o644),
            )?;
        }
        if !self.ifc_config_path().exists() {
            write_atomic(
                &self.ifc_config_path(),
                DEFAULT_IFC_CONFIG_TOML.as_bytes(),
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
