use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use serde::Serialize;

use crate::error::{CliError, Result};
use crate::manifest::compute_sha256_hex as sha256_hex;
use crate::paths::{HomeLayout, ensure_dir, now_unix_secs, write_atomic};

include!(concat!(env!("OUT_DIR"), "/embedded_bundles.rs"));

#[derive(Debug, Clone, Serialize)]
pub struct EmbeddedPayloadInfo {
    pub embedded: bool,
    pub bytes: usize,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmbeddedInventory {
    pub paseo_plugin: EmbeddedPayloadInfo,
    pub openhands_extension: EmbeddedPayloadInfo,
    pub box_runtime: EmbeddedPayloadInfo,
    pub box_runtime_source: String,
}

#[derive(Debug, Clone)]
pub struct MaterializedOpenHandsExtension {
    pub unpacked_dir: PathBuf,
    pub serve_root: PathBuf,
    pub archive_path: PathBuf,
    pub archive_sha256: String,
}

pub fn inventory() -> EmbeddedInventory {
    EmbeddedInventory {
        paseo_plugin: payload_info(EMBEDDED_PASEO_PLUGIN_TAR_GZ),
        openhands_extension: payload_info(EMBEDDED_OPENHANDS_EXT_TAR_GZ),
        box_runtime: payload_info(EMBEDDED_RUNTIME_TAR_GZ),
        box_runtime_source: EMBEDDED_RUNTIME_SOURCE.to_string(),
    }
}

fn payload_info(data: Option<&[u8]>) -> EmbeddedPayloadInfo {
    match data {
        Some(bytes) => EmbeddedPayloadInfo {
            embedded: true,
            bytes: bytes.len(),
            sha256: Some(sha256_hex(bytes)),
        },
        None => EmbeddedPayloadInfo {
            embedded: false,
            bytes: 0,
            sha256: None,
        },
    }
}

/// Safely extracts a gzip-compressed USTAR archive in pure Rust.
/// Strictly rejects symlinks, hardlinks, device nodes, absolute paths, and `..` traversal.
pub fn extract_tar_gz_bytes(archive_bytes: &[u8], dest_dir: &Path) -> Result<Vec<PathBuf>> {
    ensure_dir(dest_dir, Some(0o755))?;
    let mut decoder = GzDecoder::new(archive_bytes);
    let mut raw = Vec::new();
    decoder
        .read_to_end(&mut raw)
        .map_err(|err| CliError::Validation(format!("invalid embedded gzip archive: {err}")))?;

    extract_tar_bytes(&raw, dest_dir)
}

fn extract_tar_bytes(raw: &[u8], dest_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut offset = 0usize;
    let mut pending_long_name: Option<String> = None;
    let mut extracted = Vec::new();

    while offset + 512 <= raw.len() {
        let header = &raw[offset..offset + 512];
        offset += 512;

        if header.iter().all(|&b| b == 0) {
            break;
        }

        verify_tar_checksum(header)?;

        let typeflag = header[156];
        let mode = parse_octal(&header[100..108])? as u32;
        let size = parse_octal(&header[124..136])? as usize;

        let padded_size = size
            .checked_add(511)
            .map(|v| (v / 512) * 512)
            .ok_or_else(|| CliError::Validation("tar entry size overflow".into()))?;
        if offset
            .checked_add(padded_size)
            .is_none_or(|end| end > raw.len())
        {
            return Err(CliError::Validation(
                "truncated tar archive entry payload".into(),
            ));
        }

        let payload = &raw[offset..offset + size];
        offset += padded_size;

        match typeflag {
            b'L' => {
                let s = std::str::from_utf8(payload)
                    .map_err(|_| CliError::Validation("non-UTF-8 GNU longname in tar".into()))?;
                pending_long_name = Some(s.trim_end_matches('\0').to_string());
                continue;
            }
            b'x' | b'g' => {
                // Ignore PAX extended metadata headers cleanly.
                continue;
            }
            b'0' | 0 => {
                let rel = match pending_long_name.take() {
                    Some(long) => long,
                    None => read_ustar_path(header)?,
                };
                let target = resolve_safe_extract_path(dest_dir, &rel)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let file_mode = if (mode & 0o111) != 0 { 0o755 } else { 0o644 };
                write_atomic(&target, payload, Some(file_mode))?;
                extracted.push(target);
            }
            b'5' => {
                let rel = match pending_long_name.take() {
                    Some(long) => long,
                    None => read_ustar_path(header)?,
                };
                if !rel.trim().is_empty() && rel != "." && rel != "./" {
                    let target = resolve_safe_extract_path(dest_dir, &rel)?;
                    ensure_dir(&target, Some(0o755))?;
                }
            }
            other => {
                return Err(CliError::Validation(format!(
                    "refusing unsafe tar entry typeflag 0x{other:02x} (symlinks/hardlinks/devices are forbidden)"
                )));
            }
        }
    }

    Ok(extracted)
}

fn verify_tar_checksum(header: &[u8]) -> Result<()> {
    let expected = parse_octal(&header[148..156])?;
    let mut sum = 0u64;
    for (i, &b) in header.iter().enumerate() {
        if (148..156).contains(&i) {
            sum += u64::from(b' ');
        } else {
            sum += u64::from(b);
        }
    }
    if sum != expected {
        return Err(CliError::Validation(format!(
            "tar header checksum mismatch (expected {expected}, got {sum})"
        )));
    }
    Ok(())
}

fn parse_octal(field: &[u8]) -> Result<u64> {
    let s = std::str::from_utf8(field)
        .map_err(|_| CliError::Validation("invalid UTF-8 in tar octal field".into()))?;
    let trimmed = s.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8)
        .map_err(|err| CliError::Validation(format!("invalid octal value `{trimmed}`: {err}")))
}

fn read_ustar_path(header: &[u8]) -> Result<String> {
    let name = read_cstr(&header[0..100])?;
    let prefix = read_cstr(&header[345..500])?;
    if prefix.is_empty() {
        Ok(name)
    } else {
        Ok(format!("{prefix}/{name}"))
    }
}

fn read_cstr(bytes: &[u8]) -> Result<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let s = std::str::from_utf8(&bytes[..end])
        .map_err(|_| CliError::Validation("invalid UTF-8 in tar path".into()))?;
    Ok(s.to_string())
}

fn resolve_safe_extract_path(dest_dir: &Path, raw_rel: &str) -> Result<PathBuf> {
    let cleaned = raw_rel.trim_start_matches("./");
    if cleaned.is_empty() {
        return Err(CliError::Validation("empty path in tar archive".into()));
    }
    let p = Path::new(cleaned);
    if p.is_absolute() {
        return Err(CliError::Validation(format!(
            "refusing absolute tar entry path `{raw_rel}`"
        )));
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CliError::Validation(format!(
                    "refusing tar path traversal `{raw_rel}`"
                )));
            }
        }
    }
    Ok(dest_dir.join(p))
}

/// Atomically extracts the embedded Paseo plugin into `~/.grimsel/plugins/paseo/`.
pub fn materialize_embedded_paseo_plugin(layout: &HomeLayout) -> Result<Option<PathBuf>> {
    let Some(bytes) = EMBEDDED_PASEO_PLUGIN_TAR_GZ else {
        return Ok(None);
    };
    layout.ensure_root()?;
    let plugins_dir = layout.plugins_dir();
    ensure_dir(&plugins_dir, Some(0o755))?;
    let stage = plugins_dir.join(format!(
        ".paseo-embed-{}-{}",
        std::process::id(),
        now_unix_secs()
    ));
    let _ = fs::remove_dir_all(&stage);
    if let Err(err) = extract_tar_gz_bytes(bytes, &stage) {
        let _ = fs::remove_dir_all(&stage);
        return Err(err);
    }
    if !stage.join("paseo-plugin.json").is_file() {
        let _ = fs::remove_dir_all(&stage);
        return Err(CliError::Validation(
            "embedded Paseo plugin archive is missing paseo-plugin.json".into(),
        ));
    }

    let final_dir = plugins_dir.join("paseo");
    if final_dir.exists() {
        let _ = fs::remove_dir_all(&final_dir);
    }
    fs::rename(&stage, &final_dir)?;
    let canon = fs::canonicalize(&final_dir).unwrap_or(final_dir);
    Ok(Some(canon))
}

/// Materializes the embedded OpenHands Canvas Extension locally into:
/// - `~/.grimsel/plugins/openhands/`
/// - `~/.grimsel/plugins/openhands-serve/grimsel/`
/// - `~/.grimsel/plugins/openhands-serve/grimsel.tar.gz` (served by local gateway `/extensions/`)
///
/// Optionally also populates `<openhands_state_dir>/canvas-apps/grimsel/` when provided.
pub fn materialize_embedded_openhands_extension(
    layout: &HomeLayout,
    openhands_state_dir: Option<&Path>,
) -> Result<Option<MaterializedOpenHandsExtension>> {
    let Some(bytes) = EMBEDDED_OPENHANDS_EXT_TAR_GZ else {
        return Ok(None);
    };
    layout.ensure_root()?;
    let plugins_dir = layout.plugins_dir();
    ensure_dir(&plugins_dir, Some(0o755))?;

    let unpacked_dir = plugins_dir.join("openhands");
    replace_extracted_dir(bytes, &unpacked_dir, "canvas-extension.json")?;

    let serve_root = layout.openhands_extensions_serve_dir();
    ensure_dir(&serve_root, Some(0o755))?;
    let serve_ext_dir = serve_root.join("grimsel");
    replace_extracted_dir(bytes, &serve_ext_dir, "canvas-extension.json")?;

    let archive_path = serve_root.join("grimsel.tar.gz");
    write_atomic(&archive_path, bytes, Some(0o644))?;

    if let Some(state_dir) = openhands_state_dir {
        let canvas_app_dir = state_dir.join("canvas-apps").join("grimsel");
        replace_extracted_dir(bytes, &canvas_app_dir, "canvas-extension.json")?;
    }

    Ok(Some(MaterializedOpenHandsExtension {
        unpacked_dir,
        serve_root,
        archive_path,
        archive_sha256: sha256_hex(bytes),
    }))
}

fn replace_extracted_dir(archive_bytes: &[u8], dest: &Path, required_file: &str) -> Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| CliError::Validation(format!("invalid destination {}", dest.display())))?;
    ensure_dir(parent, Some(0o755))?;
    let stage = parent.join(format!(
        ".stage-{}-{}-{}",
        dest.file_name().and_then(|n| n.to_str()).unwrap_or("ext"),
        std::process::id(),
        now_unix_secs()
    ));
    let _ = fs::remove_dir_all(&stage);
    if let Err(err) = extract_tar_gz_bytes(archive_bytes, &stage) {
        let _ = fs::remove_dir_all(&stage);
        return Err(err);
    }
    if !stage.join(required_file).is_file() {
        let _ = fs::remove_dir_all(&stage);
        return Err(CliError::Validation(format!(
            "embedded archive missing required `{required_file}`"
        )));
    }
    if dest.exists() {
        let _ = fs::remove_dir_all(dest);
    }
    fs::rename(&stage, dest)?;
    Ok(())
}
