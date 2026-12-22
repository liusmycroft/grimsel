use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};

pub const EMBEDDED_RELEASE_MANIFEST_JSON: &str =
    include_str!("../../../deploy/release-manifest.json");

pub const EXPECTED_MANIFEST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub version: String,
    pub registry: String,
    pub compatibility: Compatibility,
    pub images: ManifestImages,
    pub cli: CliArtifacts,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bundles: BTreeMap<String, DownloadArtifact>,
    pub plugins: PluginArtifacts,
    pub runtimes: RuntimeArtifacts,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Compatibility {
    pub paseo: String,
    pub openhands: String,
    pub docker_compose: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestImages {
    pub grimsel_server: ImageRef,
    pub grimsel_web: ImageRef,
    pub grimsel_analyzer_service: ImageRef,
    pub grimsel_docker_proxy: ImageRef,
    pub grimsel_box_openhands: ImageRef,
    pub openhands_app: ImageRef,
    pub nginx_gateway: ImageRef,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageRef {
    pub repository: String,
    pub tag: String,
    #[serde(default)]
    pub digest: Option<String>,
    pub local_ref: String,
}

impl ImageRef {
    /// Resolves the image reference for Compose / K8s manifests.
    pub fn resolved(&self, local: bool) -> String {
        if local {
            return self.local_ref.clone();
        }
        match self
            .digest
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
        {
            Some(digest) => format!("{}:{}@{}", self.repository, self.tag, digest),
            None => format!("{}:{}", self.repository, self.tag),
        }
    }

    /// Returns `(repository, tag)` split for OpenHands `AGENT_SERVER_IMAGE_REPOSITORY`
    /// / `AGENT_SERVER_IMAGE_TAG` and `grimsel-docker-proxy` `TARGET_IMAGES`.
    pub fn repo_and_tag(&self, local: bool) -> (String, String) {
        if local {
            if let Some((repo, tag)) = self.local_ref.rsplit_once(':') {
                return (repo.to_string(), tag.to_string());
            }
            return (self.local_ref.clone(), "local".to_string());
        }
        (self.repository.clone(), self.tag.clone())
    }

    /// Returns `repository:tag` (without `@digest`) for Docker image matching.
    pub fn repo_colon_tag(&self, local: bool) -> String {
        let (repo, tag) = self.repo_and_tag(local);
        format!("{repo}:{tag}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CliArtifacts {
    pub version: String,
    pub binaries: BTreeMap<String, DownloadArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginArtifacts {
    pub openhands_extension: VersionedArtifact,
    pub paseo_plugin: VersionedArtifact,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeArtifacts {
    pub grimsel_box: BTreeMap<String, VersionedArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DownloadArtifact {
    pub url: String,
    #[serde(default)]
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionedArtifact {
    pub version: String,
    pub url: String,
    #[serde(default)]
    pub sha256: String,
}

impl ReleaseManifest {
    pub fn load_embedded() -> Result<Self> {
        Self::parse_str(EMBEDDED_RELEASE_MANIFEST_JSON)
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|err| {
            CliError::Manifest(format!("failed to read manifest {}: {err}", path.display()))
        })?;
        Self::parse_str(&raw)
    }

    pub fn load(override_path: Option<&Path>) -> Result<Self> {
        match override_path {
            Some(path) => Self::load_from_path(path),
            None => Self::load_embedded(),
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self> {
        let manifest: Self = serde_json::from_str(raw)
            .map_err(|err| CliError::Manifest(format!("invalid release manifest JSON: {err}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != EXPECTED_MANIFEST_SCHEMA_VERSION {
            return Err(CliError::Manifest(format!(
                "unsupported release manifest schema_version {} (expected {})",
                self.schema_version, EXPECTED_MANIFEST_SCHEMA_VERSION
            )));
        }
        if self.version.trim().is_empty() {
            return Err(CliError::Manifest(
                "release manifest version must not be empty".into(),
            ));
        }
        if self.registry.trim().is_empty() {
            return Err(CliError::Manifest(
                "release manifest registry must not be empty".into(),
            ));
        }

        let grimsel_images = [
            ("grimsel_server", &self.images.grimsel_server),
            ("grimsel_web", &self.images.grimsel_web),
            (
                "grimsel_analyzer_service",
                &self.images.grimsel_analyzer_service,
            ),
            ("grimsel_docker_proxy", &self.images.grimsel_docker_proxy),
            ("grimsel_box_openhands", &self.images.grimsel_box_openhands),
        ];
        for (name, img) in grimsel_images {
            validate_image_ref(name, img)?;
        }
        validate_image_ref("openhands_app", &self.images.openhands_app)?;
        validate_image_ref("nginx_gateway", &self.images.nginx_gateway)?;

        for (platform, bin) in &self.cli.binaries {
            validate_optional_sha256(&format!("cli.binaries.{platform}"), &bin.sha256)?;
        }
        for (platform, bundle) in &self.bundles {
            validate_optional_sha256(&format!("bundles.{platform}"), &bundle.sha256)?;
        }
        validate_optional_sha256(
            "plugins.openhands_extension",
            &self.plugins.openhands_extension.sha256,
        )?;
        validate_optional_sha256("plugins.paseo_plugin", &self.plugins.paseo_plugin.sha256)?;
        for (platform, rt) in &self.runtimes.grimsel_box {
            validate_optional_sha256(&format!("runtimes.grimsel_box.{platform}"), &rt.sha256)?;
        }

        Ok(())
    }

    /// Returns a cloned manifest targeting `target_version`.
    ///
    /// When `target_version` already matches `self.version`, returns an exact clone preserving
    /// every image tag and pinned digest. When overriding to a different release version, updates
    /// Grimsel-tracked images while preserving independently versioned external images (such as
    /// `grimsel_analyzer_service` and `grimsel_box_openhands` carrying their own tags and digests)
    /// and clears a digest only on images whose tag actually changed.
    pub fn with_version_override(&self, target_version: &str) -> Self {
        let ver = target_version.trim().trim_start_matches('v').to_string();
        let prev_ver = self.version.trim().trim_start_matches('v');
        if ver.is_empty() || ver == prev_ver {
            return self.clone();
        }
        let mut next = self.clone();
        next.version = ver.clone();
        next.cli.version = ver.clone();

        // Core Grimsel repo images always track the Grimsel release version.
        for img in [
            &mut next.images.grimsel_server,
            &mut next.images.grimsel_web,
            &mut next.images.grimsel_docker_proxy,
        ] {
            if img.tag != ver {
                img.tag = ver.clone();
                img.digest = None;
            }
        }

        // Independently versioned external repo images (`grimsel-analyzer`, `grimsel-box`)
        // keep their separate tags and pinned digests; only retag if they previously tracked
        // the old Grimsel version without an independent tag or pinned digest.
        for img in [
            &mut next.images.grimsel_analyzer_service,
            &mut next.images.grimsel_box_openhands,
        ] {
            let has_independent_tag = img.tag != prev_ver;
            let has_pinned_digest = img.digest.as_deref().is_some_and(|d| !d.trim().is_empty());
            if !has_independent_tag && !has_pinned_digest && img.tag != ver {
                img.tag = ver.clone();
            }
        }
        next
    }

    pub fn runtime_for_platform(&self, platform_key: &str) -> Result<&VersionedArtifact> {
        if let Some(art) = self.runtimes.grimsel_box.get(platform_key) {
            return Ok(art);
        }
        // Accept darwin-* alias for macos-*.
        if let Some(rest) = platform_key.strip_prefix("darwin-") {
            let alt = format!("macos-{rest}");
            if let Some(art) = self.runtimes.grimsel_box.get(&alt) {
                return Ok(art);
            }
        }
        Err(CliError::Manifest(format!(
            "no Grimsel Box runtime bundle defined for platform `{platform_key}`"
        )))
    }
}

fn validate_image_ref(name: &str, img: &ImageRef) -> Result<()> {
    if img.repository.trim().is_empty() {
        return Err(CliError::Manifest(format!(
            "image `{name}` repository must not be empty"
        )));
    }
    if img.tag.trim().is_empty() {
        return Err(CliError::Manifest(format!(
            "image `{name}` tag must not be empty"
        )));
    }
    if img.local_ref.trim().is_empty() {
        return Err(CliError::Manifest(format!(
            "image `{name}` local_ref must not be empty"
        )));
    }
    if let Some(digest) = img
        .digest
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        let Some(hex_part) = digest.strip_prefix("sha256:") else {
            return Err(CliError::Manifest(format!(
                "image `{name}` digest must start with `sha256:`: `{digest}`"
            )));
        };
        if !is_valid_sha256_hex(hex_part) {
            return Err(CliError::Manifest(format!(
                "image `{name}` digest must be 64 hex chars: `{digest}`"
            )));
        }
    }
    Ok(())
}

fn validate_optional_sha256(field: &str, value: &str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if !is_valid_sha256_hex(trimmed) {
        return Err(CliError::Manifest(format!(
            "{field}.sha256 must be 64 hex chars, got `{trimmed}`"
        )));
    }
    Ok(())
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn compute_sha256_hex(data: &[u8]) -> String {
    let mut ctx = Context::new(&SHA256);
    ctx.update(data);
    hex::encode(ctx.finish().as_ref())
}

pub fn verify_sha256(data: &[u8], expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&expected) {
        return Err(CliError::Validation(format!(
            "invalid expected SHA-256 hex digest: `{expected_hex}`"
        )));
    }
    let actual = compute_sha256_hex(data);
    if actual != expected {
        return Err(CliError::Validation(format!(
            "SHA-256 verification failed: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

pub fn current_runtime_platform_key() -> Result<String> {
    let os = match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "macos",
        other => {
            return Err(CliError::Preflight(format!(
                "unsupported operating system for Grimsel Box runtime: {other}"
            )));
        }
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => {
            return Err(CliError::Preflight(format!(
                "unsupported architecture for Grimsel Box runtime: {other}"
            )));
        }
    };
    Ok(format!("{os}-{arch}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_version_override_preserves_finalized_digests_and_separate_external_image_tags() {
        let mut manifest = ReleaseManifest::load_embedded().unwrap();
        let d_srv = format!("sha256:{}", "1".repeat(64));
        let d_web = format!("sha256:{}", "2".repeat(64));
        let d_an = format!("sha256:{}", "3".repeat(64));
        let d_px = format!("sha256:{}", "4".repeat(64));
        let d_box = format!("sha256:{}", "5".repeat(64));

        manifest.version = "0.2.0".into();
        manifest.cli.version = "0.2.0".into();
        manifest.images.grimsel_server.tag = "0.2.0".into();
        manifest.images.grimsel_server.digest = Some(d_srv.clone());
        manifest.images.grimsel_web.tag = "0.2.0".into();
        manifest.images.grimsel_web.digest = Some(d_web.clone());
        manifest.images.grimsel_docker_proxy.tag = "0.2.0".into();
        manifest.images.grimsel_docker_proxy.digest = Some(d_px.clone());
        manifest.images.grimsel_analyzer_service.tag = "0.5.1".into();
        manifest.images.grimsel_analyzer_service.digest = Some(d_an.clone());
        manifest.images.grimsel_box_openhands.tag = "0.4.2".into();
        manifest.images.grimsel_box_openhands.digest = Some(d_box.clone());

        // Selecting the exact finalized version preserves ALL tags and ALL 5 digests untouched.
        let same = manifest.with_version_override("v0.2.0");
        assert_eq!(same, manifest);
        assert_eq!(
            same.images.grimsel_server.digest.as_deref(),
            Some(d_srv.as_str())
        );
        assert_eq!(same.images.grimsel_analyzer_service.tag, "0.5.1");
        assert_eq!(
            same.images.grimsel_analyzer_service.digest.as_deref(),
            Some(d_an.as_str())
        );
        assert_eq!(same.images.grimsel_box_openhands.tag, "0.4.2");
        assert_eq!(
            same.images.grimsel_box_openhands.digest.as_deref(),
            Some(d_box.as_str())
        );

        // Overriding to a different version updates core Grimsel images while preserving
        // independently versioned external tags + pinned digests.
        let bumped = manifest.with_version_override("0.3.0");
        assert_eq!(bumped.version, "0.3.0");
        assert_eq!(bumped.images.grimsel_server.tag, "0.3.0");
        assert_eq!(bumped.images.grimsel_server.digest, None);
        assert_eq!(bumped.images.grimsel_web.tag, "0.3.0");
        assert_eq!(bumped.images.grimsel_web.digest, None);
        assert_eq!(bumped.images.grimsel_docker_proxy.tag, "0.3.0");
        assert_eq!(bumped.images.grimsel_docker_proxy.digest, None);
        assert_eq!(bumped.images.grimsel_analyzer_service.tag, "0.5.1");
        assert_eq!(
            bumped.images.grimsel_analyzer_service.digest.as_deref(),
            Some(d_an.as_str())
        );
        assert_eq!(bumped.images.grimsel_box_openhands.tag, "0.4.2");
        assert_eq!(
            bumped.images.grimsel_box_openhands.digest.as_deref(),
            Some(d_box.as_str())
        );
    }
}
