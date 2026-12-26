//! AES-256-GCM encrypted context sealing, in-memory key wrapping, zeroizing DTOs,
//! no-symlink path verification, and hardlink-safe directory wiping for the
//! optional Exclusive Private Plane.
//!
//! Uses only crates already present in `dbox-proto` (`ring`, `base64`, `hex`, `serde`,
//! and `serde_json`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::delegation::sha256_hex;
use crate::registry::is_reserved_system_dir;
use crate::wire::{SealSubmissionPayload, UnwrappedSealPayload};

/// Maximum HTTP request/response body limit for `/private/seal` and `/private/revert` (96 MiB).
///
/// Accommodates a 64 MiB raw ciphertext archive after outer Base64 expansion (~85.33 MiB)
/// plus JSON envelope overhead with over 10 MiB of headroom.
pub const PRIVATE_SEAL_BODY_LIMIT_BYTES: usize = 96 * 1024 * 1024;

const SEAL_DATA_AAD_TAG: &[u8] = b"grimsel-seal-data-v1";
const SEAL_WRAP_AAD_TAG: &[u8] = b"grimsel-seal-wrap-v1";
const GCM_TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const WIPE_CHUNK_LEN: usize = 64 * 1024;
const ARCHIVE_VERSION_V1: u8 = 1;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const O_DIRECTORY_FLAG: i32 = 0o40000;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const O_DIRECTORY_FLAG: i32 = 0o200000;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const O_DIRECTORY_FLAG: i32 = 0x100000;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const O_NOFOLLOW_FLAG: i32 = 0o100000;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const O_NOFOLLOW_FLAG: i32 = 0o400000;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const O_NOFOLLOW_FLAG: i32 = 0x0100;

/// Zeroizes a byte slice with volatile writes and a `SeqCst` compiler fence.
pub(crate) fn zeroize_bytes_in_place(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively borrowed mutable reference.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zeroizes a heap-allocated `String`'s UTF-8 buffer with volatile writes and a `SeqCst` fence.
pub(crate) fn zeroize_string_in_place(s: &mut String) {
    // SAFETY: Writing 0x00 (valid ASCII NUL UTF-8 bytes) followed immediately by `clear()`
    // preserves `String`'s UTF-8 invariant and prevents dead-store elimination.
    unsafe {
        zeroize_bytes_in_place(s.as_bytes_mut());
    }
    s.clear();
}

fn zeroize_json_value_in_place(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => zeroize_string_in_place(s),
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                zeroize_json_value_in_place(item);
            }
            items.clear();
        }
        serde_json::Value::Object(map) => {
            for value in map.values_mut() {
                zeroize_json_value_in_place(value);
            }
            map.clear();
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Fixed 256-bit symmetric key container that prohibits serialization and plaintext `Debug`,
/// and performs volatile zeroization with a `SeqCst` compiler fence on `Drop`.
pub struct ZeroizingKey256([u8; KEY_LEN]);

impl ZeroizingKey256 {
    /// Generates a fresh cryptographically random 256-bit key using `ring::rand::SystemRandom`.
    pub fn generate() -> Result<Self, String> {
        let mut bytes = [0u8; KEY_LEN];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| "system CSPRNG failed to generate 256-bit key".to_string())?;
        Ok(Self(bytes))
    }

    /// Wraps an existing 32-byte key buffer so it is zeroized on drop, clearing the local copy.
    pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Self {
        Self::take_bytes(&mut bytes)
    }

    /// Moves key material out of `bytes` and immediately zeroizes `bytes` in place.
    pub fn take_bytes(bytes: &mut [u8; KEY_LEN]) -> Self {
        let key = Self(*bytes);
        zeroize_bytes_in_place(bytes);
        key
    }

    /// Decodes a URL-safe unpadded Base64 32-byte key, zeroizing the temporary decode buffer
    /// and stack key array.
    pub fn from_b64_url_no_pad(encoded: &str) -> Result<Self, String> {
        let mut decoded = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|err| format!("invalid base64 key material: {err}"))?;
        if decoded.len() != KEY_LEN {
            zeroize_bytes_in_place(&mut decoded);
            return Err(format!(
                "invalid AES-256 key length: expected {KEY_LEN} bytes, got {}",
                decoded.len()
            ));
        }
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(&decoded);
        zeroize_bytes_in_place(&mut decoded);
        Ok(Self::take_bytes(&mut bytes))
    }

    /// Encodes the raw key bytes using URL-safe unpadded Base64.
    pub fn to_b64_url_no_pad(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// Borrows the raw 32-byte key material.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for ZeroizingKey256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingKey256([REDACTED])")
    }
}

impl Drop for ZeroizingKey256 {
    fn drop(&mut self) {
        zeroize_bytes_in_place(&mut self.0);
    }
}

/// Single regular file entry inside [`SealedContextArchiveV1`].
///
/// Implements redacted `fmt::Debug` and volatile `Drop` zeroization of `content_b64`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedArchiveEntry {
    /// Normalized relative POSIX path (no leading `/`, no `..`, no empty segments).
    pub rel_path: String,
    /// File mode bits masked to owner-only permissions (`mode & 0o700`).
    pub mode: u32,
    /// URL-safe unpadded Base64 encoding of the raw file bytes (zeroized on drop).
    pub content_b64: String,
}

impl fmt::Debug for SealedArchiveEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedArchiveEntry")
            .field("rel_path", &self.rel_path)
            .field("mode", &self.mode)
            .field("content_b64_len", &self.content_b64.len())
            .finish()
    }
}

impl Drop for SealedArchiveEntry {
    fn drop(&mut self) {
        zeroize_string_in_place(&mut self.content_b64);
    }
}

/// Version 1 encrypted context archive payload stored inside `AES-256-GCM` ciphertext.
///
/// Implements redacted `fmt::Debug` and volatile `Drop` zeroization of all file contents
/// and record string values.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedContextArchiveV1 {
    /// Archive schema version (fixed at `1`).
    pub version: u8,
    /// Workspace identifier bound into data-layer AAD.
    pub workspace_id: String,
    /// Private session identifier bound into data-layer AAD.
    pub session_id: String,
    /// Monotonically increasing seal sequence number bound into data-layer AAD.
    pub seal_seq: u64,
    /// Regular files captured from the private working directory.
    pub entries: Vec<SealedArchiveEntry>,
    /// Optional structured session state records stored alongside the files.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub records: BTreeMap<String, serde_json::Value>,
}

impl fmt::Debug for SealedContextArchiveV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let record_keys: Vec<&String> = self.records.keys().collect();
        f.debug_struct("SealedContextArchiveV1")
            .field("version", &self.version)
            .field("workspace_id", &self.workspace_id)
            .field("session_id", &self.session_id)
            .field("seal_seq", &self.seal_seq)
            .field("entries_len", &self.entries.len())
            .field("record_keys", &record_keys)
            .finish()
    }
}

impl Drop for SealedContextArchiveV1 {
    fn drop(&mut self) {
        for value in self.records.values_mut() {
            zeroize_json_value_in_place(value);
        }
        self.records.clear();
        self.entries.clear();
    }
}

/// Server-held envelope containing a session-key-wrapped data key and opaque ciphertext.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerWrappedSeal {
    /// Private session identifier bound into the wrap AAD.
    pub session_id: String,
    /// Strictly monotonic seal sequence number bound into the wrap AAD.
    pub seal_seq: u64,
    /// URL-safe unpadded Base64 encoding of the 12-byte wrap nonce.
    pub wrap_nonce_b64: String,
    /// URL-safe unpadded Base64 encoding of the 48-byte wrapped `K_data` (32 B key + 16 B tag).
    pub wrapped_data_key_b64: String,
    /// URL-safe unpadded Base64 encoding of the 12-byte data nonce.
    pub data_nonce_b64: String,
    /// URL-safe unpadded Base64 encoding of the encrypted archive ciphertext + 16 B GCM tag.
    pub ciphertext_b64: String,
    /// Lowercase hex SHA-256 digest of the raw decoded ciphertext bytes.
    pub ciphertext_sha256: String,
    /// Server timestamp in Unix nanoseconds when this seal was accepted.
    pub sealed_at_ns: i64,
}

impl fmt::Debug for ServerWrappedSeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerWrappedSeal")
            .field("session_id", &self.session_id)
            .field("seal_seq", &self.seal_seq)
            .field("wrap_nonce_b64", &self.wrap_nonce_b64)
            .field("wrapped_data_key_b64_len", &self.wrapped_data_key_b64.len())
            .field("data_nonce_b64", &self.data_nonce_b64)
            .field("ciphertext_b64_len", &self.ciphertext_b64.len())
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("sealed_at_ns", &self.sealed_at_ns)
            .finish()
    }
}

/// Summary produced by [`wipe_and_verify_directory`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipeDirectoryReport {
    /// Remaining directory entries observed by the independent post-wipe recursive scan.
    pub remaining_entries: usize,
    /// Number of single-link regular files overwritten with zeros, synced, and unlinked.
    pub wiped_files: usize,
    /// Total directory entries removed (files, links, special nodes, subdirectories).
    pub removed_entries: usize,
    /// Paths of regular files with `nlink > 1` that were unlinked without overwriting to
    /// protect external hardlink targets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlinked_hardlinks: Vec<String>,
}

/// Encodes unambiguous length-prefixed big-endian AAD for data-layer `AES-256-GCM`.
pub fn encode_seal_data_aad(workspace_id: &str, session_id: &str, seal_seq: u64) -> Vec<u8> {
    let ws_len = u32::try_from(workspace_id.len()).expect("workspace_id exceeds u32::MAX");
    let sess_len = u32::try_from(session_id.len()).expect("session_id exceeds u32::MAX");
    let mut out =
        Vec::with_capacity(SEAL_DATA_AAD_TAG.len() + 4 + workspace_id.len() + 4 + session_id.len() + 8);
    out.extend_from_slice(SEAL_DATA_AAD_TAG);
    out.extend_from_slice(&ws_len.to_be_bytes());
    out.extend_from_slice(workspace_id.as_bytes());
    out.extend_from_slice(&sess_len.to_be_bytes());
    out.extend_from_slice(session_id.as_bytes());
    out.extend_from_slice(&seal_seq.to_be_bytes());
    out
}

/// Encodes unambiguous length-prefixed big-endian AAD for server key-wrap `AES-256-GCM`.
pub fn encode_seal_wrap_aad(
    workspace_id: &str,
    session_id: &str,
    seal_seq: u64,
    ciphertext_sha256: &str,
) -> Vec<u8> {
    let ws_len = u32::try_from(workspace_id.len()).expect("workspace_id exceeds u32::MAX");
    let sess_len = u32::try_from(session_id.len()).expect("session_id exceeds u32::MAX");
    let sha_len = u32::try_from(ciphertext_sha256.len()).expect("ciphertext_sha256 exceeds u32::MAX");
    let mut out = Vec::with_capacity(
        SEAL_WRAP_AAD_TAG.len()
            + 4
            + workspace_id.len()
            + 4
            + session_id.len()
            + 8
            + 4
            + ciphertext_sha256.len(),
    );
    out.extend_from_slice(SEAL_WRAP_AAD_TAG);
    out.extend_from_slice(&ws_len.to_be_bytes());
    out.extend_from_slice(workspace_id.as_bytes());
    out.extend_from_slice(&sess_len.to_be_bytes());
    out.extend_from_slice(session_id.as_bytes());
    out.extend_from_slice(&seal_seq.to_be_bytes());
    out.extend_from_slice(&sha_len.to_be_bytes());
    out.extend_from_slice(ciphertext_sha256.as_bytes());
    out
}

/// Lexically validates an absolute POSIX directory path (rejecting empty strings, surrounding
/// whitespace, NUL, `.`, `..`, and reserved system top-level directories), then walks from `/`
/// calling `fs::symlink_metadata` on every component to reject symlinks and non-directories.
pub fn normalize_and_verify_nofollow_dir(raw_dir: &str) -> Result<PathBuf, String> {
    if raw_dir.is_empty() || raw_dir != raw_dir.trim() {
        return Err("private directory must be non-empty without surrounding whitespace".to_string());
    }
    if raw_dir.contains('\0') {
        return Err("private directory must not contain NUL bytes".to_string());
    }
    if !raw_dir.starts_with('/') {
        return Err(format!(
            "private directory '{raw_dir}' must be an absolute path starting with '/'"
        ));
    }

    let mut segments = Vec::new();
    for seg in raw_dir.split('/') {
        match seg {
            "" => continue,
            "." | ".." => {
                return Err(format!(
                    "private directory '{raw_dir}' must not contain '.' or '..' segments"
                ));
            }
            normal => segments.push(normal),
        }
    }

    let norm = if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    };
    if is_reserved_system_dir(&norm) {
        return Err(format!(
            "private directory '{norm}' must not be root or a reserved system top-level directory"
        ));
    }

    let mut current = PathBuf::from("/");
    for seg in segments {
        current.push(seg);
        let meta = fs::symlink_metadata(&current).map_err(|err| {
            format!(
                "failed to inspect path component '{}': {err}",
                current.display()
            )
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(format!(
                "path component '{}' is a symlink; symlinks are forbidden in private directories",
                current.display()
            ));
        }
        if !ft.is_dir() {
            return Err(format!(
                "path component '{}' is not a directory",
                current.display()
            ));
        }
    }

    Ok(current)
}

/// Encrypts all regular files inside `dir` (and optional `records`) into a
/// [`SealSubmissionPayload`] using a fresh random 256-bit `AES-256-GCM` data key.
///
/// Rejects symlinks, FIFOs, sockets, and device nodes; performs pre-read encoded size checks
/// and `file.take(...)` streaming caps to prevent OOM; and zeroizes plaintext buffers.
pub fn seal_directory_aes256_gcm(
    dir: &Path,
    workspace_id: &str,
    session_id: &str,
    seal_seq: u64,
    records: BTreeMap<String, serde_json::Value>,
    max_bytes: usize,
) -> Result<SealSubmissionPayload, String> {
    if max_bytes <= GCM_TAG_LEN {
        return Err(format!(
            "max_sealed_context_bytes ({max_bytes}) must exceed GCM tag size ({GCM_TAG_LEN})"
        ));
    }
    let dir_str = dir
        .to_str()
        .ok_or_else(|| "private directory path is not valid UTF-8".to_string())?;
    let verified_dir = normalize_and_verify_nofollow_dir(dir_str)?;
    let payload_budget = max_bytes - GCM_TAG_LEN;

    let mut records_est_buf = serde_json::to_vec(&records)
        .map_err(|err| format!("failed to estimate seal records size: {err}"))?;
    let records_est_len = records_est_buf.len();
    zeroize_bytes_in_place(&mut records_est_buf);

    let mut estimated_total = (workspace_id.len() as u128)
        .saturating_add(session_id.len() as u128)
        .saturating_add(records_est_len as u128)
        .saturating_add(128);
    if estimated_total > payload_budget as u128 {
        return Err(format!(
            "sealed context metadata exceeds max_sealed_context_bytes quota ({max_bytes} bytes)"
        ));
    }

    let mut entries = Vec::new();
    collect_directory_entries(
        &verified_dir,
        "",
        payload_budget,
        max_bytes,
        &mut estimated_total,
        &mut entries,
    )?;

    let archive = SealedContextArchiveV1 {
        version: ARCHIVE_VERSION_V1,
        workspace_id: workspace_id.to_string(),
        session_id: session_id.to_string(),
        seal_seq,
        entries,
        records,
    };

    let mut plaintext = serde_json::to_vec(&archive)
        .map_err(|err| format!("failed to serialize sealed context archive: {err}"))?;
    drop(archive);

    if plaintext.len().saturating_add(GCM_TAG_LEN) > max_bytes {
        let actual = plaintext.len().saturating_add(GCM_TAG_LEN);
        zeroize_bytes_in_place(&mut plaintext);
        return Err(format!(
            "sealed context ciphertext size ({actual} bytes) exceeds max_sealed_context_bytes ({max_bytes} bytes)"
        ));
    }

    let data_key = ZeroizingKey256::generate()?;
    let data_nonce = random_nonce()?;
    let aad = encode_seal_data_aad(workspace_id, session_id, seal_seq);
    let aead = make_aes256_gcm_key(&data_key)?;

    if aead
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(data_nonce),
            Aad::from(&aad),
            &mut plaintext,
        )
        .is_err()
    {
        zeroize_bytes_in_place(&mut plaintext);
        return Err("AES-256-GCM encryption failed for sealed context archive".to_string());
    }

    let ciphertext_sha256 = sha256_hex(&plaintext);
    let ciphertext_b64 = URL_SAFE_NO_PAD.encode(&plaintext);
    zeroize_bytes_in_place(&mut plaintext);

    Ok(SealSubmissionPayload {
        seal_seq,
        data_key_b64: data_key.to_b64_url_no_pad(),
        data_nonce_b64: URL_SAFE_NO_PAD.encode(data_nonce),
        ciphertext_b64,
        ciphertext_sha256,
    })
}

/// Verifies integrity, decrypts `unwrapped`, validates all archive relative paths, and restores
/// files into `dir` with owner-only permissions (`0600`/`0700`).
///
/// Returns the restored `records` map stored inside [`SealedContextArchiveV1`].
pub fn restore_sealed_directory_aes256_gcm(
    dir: &Path,
    workspace_id: &str,
    unwrapped: &UnwrappedSealPayload,
    max_bytes: usize,
) -> Result<BTreeMap<String, serde_json::Value>, String> {
    let dir_str = dir
        .to_str()
        .ok_or_else(|| "private directory path is not valid UTF-8".to_string())?;
    let verified_dir = normalize_and_verify_nofollow_dir(dir_str)?;
    validate_sha256_hex(&unwrapped.ciphertext_sha256)?;

    let data_key = ZeroizingKey256::from_b64_url_no_pad(&unwrapped.data_key_b64)?;
    let data_nonce = decode_nonce_b64(&unwrapped.data_nonce_b64)?;

    let ct_b64_len = unwrapped.ciphertext_b64.len();
    let max_possible_b64_chars = (max_bytes / 3)
        .saturating_mul(4)
        .saturating_add(match max_bytes % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        });
    if ct_b64_len > max_possible_b64_chars {
        return Err(format!(
            "sealed ciphertext base64 length ({ct_b64_len}) exceeds maximum allowed for max_sealed_context_bytes ({max_bytes} bytes)"
        ));
    }
    let min_possible_b64_chars = (GCM_TAG_LEN / 3).saturating_mul(4).saturating_add(2);
    if ct_b64_len < min_possible_b64_chars {
        return Err("sealed ciphertext is shorter than AES-256-GCM authentication tag".to_string());
    }

    let mut buffer = URL_SAFE_NO_PAD
        .decode(unwrapped.ciphertext_b64.as_bytes())
        .map_err(|err| format!("invalid base64 ciphertext: {err}"))?;

    if buffer.len() < GCM_TAG_LEN {
        zeroize_bytes_in_place(&mut buffer);
        return Err("sealed ciphertext is shorter than AES-256-GCM authentication tag".to_string());
    }
    if buffer.len() > max_bytes {
        let actual = buffer.len();
        zeroize_bytes_in_place(&mut buffer);
        return Err(format!(
            "sealed ciphertext ({actual} bytes) exceeds max_sealed_context_bytes ({max_bytes} bytes)"
        ));
    }
    if sha256_hex(&buffer) != unwrapped.ciphertext_sha256 {
        zeroize_bytes_in_place(&mut buffer);
        return Err("sealed ciphertext SHA-256 digest mismatch".to_string());
    }

    let aad = encode_seal_data_aad(workspace_id, &unwrapped.session_id, unwrapped.seal_seq);
    let aead = make_aes256_gcm_key(&data_key)?;
    let plaintext_len = match aead.open_in_place(
        Nonce::assume_unique_for_key(data_nonce),
        Aad::from(&aad),
        &mut buffer,
    ) {
        Ok(plain) => plain.len(),
        Err(_) => {
            zeroize_bytes_in_place(&mut buffer);
            return Err(
                "AES-256-GCM authentication failed while decrypting sealed context".to_string(),
            );
        }
    };

    let parsed: Result<SealedContextArchiveV1, _> =
        serde_json::from_slice(&buffer[..plaintext_len]);
    zeroize_bytes_in_place(&mut buffer);
    let mut archive =
        parsed.map_err(|err| format!("failed to parse decrypted sealed archive: {err}"))?;

    if archive.version != ARCHIVE_VERSION_V1 {
        return Err(format!(
            "unsupported sealed archive version {}",
            archive.version
        ));
    }
    if archive.workspace_id != workspace_id
        || archive.session_id != unwrapped.session_id
        || archive.seal_seq != unwrapped.seal_seq
    {
        return Err("sealed archive metadata does not match authenticated AAD binding".to_string());
    }

    // Validate every relative path before creating or modifying anything on disk.
    let mut seen_paths = BTreeSet::new();
    for entry in &archive.entries {
        validate_relative_archive_path(&entry.rel_path)?;
        if !seen_paths.insert(entry.rel_path.as_str()) {
            return Err(format!(
                "sealed archive contains duplicate path '{}'",
                entry.rel_path
            ));
        }
    }

    for entry in &archive.entries {
        let target = ensure_safe_parent_dirs(&verified_dir, &entry.rel_path)?;
        let existed = match fs::symlink_metadata(&target) {
            Ok(existing_meta) => {
                let ft = existing_meta.file_type();
                if ft.is_symlink() {
                    return Err(format!(
                        "refusing to overwrite symlink '{}' during seal restore",
                        target.display()
                    ));
                }
                if !ft.is_file() {
                    return Err(format!(
                        "refusing to overwrite non-regular file '{}' during seal restore",
                        target.display()
                    ));
                }
                if file_nlink(&existing_meta) > 1 {
                    return Err(format!(
                        "refusing to overwrite hardlinked file '{}' (nlink={}) during seal restore",
                        target.display(),
                        file_nlink(&existing_meta)
                    ));
                }
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(format!(
                    "failed to inspect restore target '{}': {err}",
                    target.display()
                ));
            }
        };

        let mut file_bytes = URL_SAFE_NO_PAD
            .decode(entry.content_b64.as_bytes())
            .map_err(|err| {
                format!(
                    "invalid base64 content for archive entry '{}': {err}",
                    entry.rel_path
                )
            })?;

        let mut file = if existed {
            let f = open_write_nofollow(&target).map_err(|err| {
                zeroize_bytes_in_place(&mut file_bytes);
                format!(
                    "failed to open '{}' for seal restore: {err}",
                    target.display()
                )
            })?;
            let fmeta = f.metadata().map_err(|err| {
                zeroize_bytes_in_place(&mut file_bytes);
                format!("failed to stat open restore target '{}': {err}", target.display())
            })?;
            if !fmeta.file_type().is_file() || file_nlink(&fmeta) > 1 {
                zeroize_bytes_in_place(&mut file_bytes);
                return Err(format!(
                    "refusing to overwrite non-regular or hardlinked target '{}' during seal restore",
                    target.display()
                ));
            }
            if let Err(err) = f.set_len(0) {
                zeroize_bytes_in_place(&mut file_bytes);
                return Err(format!(
                    "failed to truncate '{}' for seal restore: {err}",
                    target.display()
                ));
            }
            f
        } else {
            open_create_new_nofollow(&target).map_err(|err| {
                zeroize_bytes_in_place(&mut file_bytes);
                format!(
                    "failed to create '{}' for seal restore: {err}",
                    target.display()
                )
            })?
        };

        if let Err(err) = file.write_all(&file_bytes).and_then(|()| file.sync_data()) {
            zeroize_bytes_in_place(&mut file_bytes);
            return Err(format!(
                "failed to write restored file '{}': {err}",
                target.display()
            ));
        }
        zeroize_bytes_in_place(&mut file_bytes);
        drop(file);

        let owner_mode = (entry.mode & 0o777) & 0o700;
        set_owner_only_file_mode(&target, owner_mode)?;
    }

    let records = std::mem::take(&mut archive.records);
    Ok(records)
}

/// Wraps a 256-bit `data_key` under the in-memory `session_key` using `AES-256-GCM`
/// and [`encode_seal_wrap_aad`].
///
/// Returns `(wrap_nonce_b64, wrapped_data_key_b64)` encoded with URL-safe unpadded Base64.
pub fn wrap_data_key_aes256_gcm(
    session_key: &ZeroizingKey256,
    workspace_id: &str,
    session_id: &str,
    seal_seq: u64,
    ciphertext_sha256: &str,
    data_key: &ZeroizingKey256,
) -> Result<(String, String), String> {
    validate_sha256_hex(ciphertext_sha256)?;
    let wrap_nonce = random_nonce()?;
    let aad = encode_seal_wrap_aad(workspace_id, session_id, seal_seq, ciphertext_sha256);
    let aead = make_aes256_gcm_key(session_key)?;

    let mut wrapped = Vec::with_capacity(KEY_LEN + GCM_TAG_LEN);
    wrapped.extend_from_slice(data_key.as_bytes());
    if aead
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(wrap_nonce),
            Aad::from(&aad),
            &mut wrapped,
        )
        .is_err()
    {
        zeroize_bytes_in_place(&mut wrapped);
        return Err("AES-256-GCM key wrapping failed".to_string());
    }

    Ok((
        URL_SAFE_NO_PAD.encode(wrap_nonce),
        URL_SAFE_NO_PAD.encode(&wrapped),
    ))
}

/// Authenticates and unwraps a previously wrapped 256-bit `K_data` using `session_key`
/// and [`encode_seal_wrap_aad`].
pub fn unwrap_data_key_aes256_gcm(
    session_key: &ZeroizingKey256,
    workspace_id: &str,
    session_id: &str,
    seal_seq: u64,
    ciphertext_sha256: &str,
    wrap_nonce_b64: &str,
    wrapped_data_key_b64: &str,
) -> Result<ZeroizingKey256, String> {
    validate_sha256_hex(ciphertext_sha256)?;
    let wrap_nonce = decode_nonce_b64(wrap_nonce_b64)?;
    let mut wrapped = URL_SAFE_NO_PAD
        .decode(wrapped_data_key_b64.as_bytes())
        .map_err(|err| format!("invalid base64 wrapped data key: {err}"))?;
    if wrapped.len() != KEY_LEN + GCM_TAG_LEN {
        zeroize_bytes_in_place(&mut wrapped);
        return Err(format!(
            "invalid wrapped data key length: expected {} bytes, got {}",
            KEY_LEN + GCM_TAG_LEN,
            wrapped.len()
        ));
    }

    let aad = encode_seal_wrap_aad(workspace_id, session_id, seal_seq, ciphertext_sha256);
    let aead = make_aes256_gcm_key(session_key)?;
    let plain_len = match aead.open_in_place(
        Nonce::assume_unique_for_key(wrap_nonce),
        Aad::from(&aad),
        &mut wrapped,
    ) {
        Ok(plain) => plain.len(),
        Err(_) => {
            zeroize_bytes_in_place(&mut wrapped);
            return Err("AES-256-GCM authentication failed while unwrapping data key".to_string());
        }
    };
    if plain_len != KEY_LEN {
        zeroize_bytes_in_place(&mut wrapped);
        return Err(format!(
            "unexpected unwrapped key length: expected {KEY_LEN} bytes, got {plain_len}"
        ));
    }
    let mut raw_key = [0u8; KEY_LEN];
    raw_key.copy_from_slice(&wrapped[..KEY_LEN]);
    zeroize_bytes_in_place(&mut wrapped);
    Ok(ZeroizingKey256::take_bytes(&mut raw_key))
}

/// Recursively wipes all contents inside `dir` (leaving `dir` itself intact) and runs an
/// independent post-wipe scan via [`verify_directory_empty`].
///
/// Security invariants:
/// - Walks from `/` via [`normalize_and_verify_nofollow_dir`] to reject symlinks and system dirs.
/// - On Unix, regular files with `nlink > 1` are **never** opened or overwritten; they are
///   immediately unlinked via `fs::remove_file` and recorded in
///   [`WipeDirectoryReport::unlinked_hardlinks`] to protect external hardlink targets.
/// - Single-link regular files are opened with `O_NOFOLLOW`, re-verified for `nlink == 1`,
///   overwritten in 64 KiB zero chunks, synced via `sync_data()`, and removed.
pub fn wipe_and_verify_directory(dir: &Path) -> Result<WipeDirectoryReport, String> {
    let dir_str = dir
        .to_str()
        .ok_or_else(|| "private directory path is not valid UTF-8".to_string())?;
    let verified_dir = normalize_and_verify_nofollow_dir(dir_str)?;
    let mut report = WipeDirectoryReport::default();
    wipe_dir_contents(&verified_dir, &mut report)?;
    report.remaining_entries = verify_directory_empty(&verified_dir)?;
    Ok(report)
}

/// Recursively scans `dir` without following symlinks and returns the count of all remaining
/// entries inside `dir` (`0` means clean and empty).
pub fn verify_directory_empty(dir: &Path) -> Result<usize, String> {
    let dir_str = dir
        .to_str()
        .ok_or_else(|| "private directory path is not valid UTF-8".to_string())?;
    let verified_dir = normalize_and_verify_nofollow_dir(dir_str)?;
    let mut count = 0usize;
    count_dir_entries(&verified_dir, &mut count)?;
    Ok(count)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn make_aes256_gcm_key(key: &ZeroizingKey256) -> Result<LessSafeKey, String> {
    let unbound = UnboundKey::new(&AES_256_GCM, key.as_bytes())
        .map_err(|_| "invalid AES-256-GCM key bytes".to_string())?;
    Ok(LessSafeKey::new(unbound))
}

fn random_nonce() -> Result<[u8; NONCE_LEN], String> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "system CSPRNG failed to generate AES-GCM nonce".to_string())?;
    Ok(nonce)
}

fn decode_nonce_b64(encoded: &str) -> Result<[u8; NONCE_LEN], String> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|err| format!("invalid base64 nonce: {err}"))?;
    if decoded.len() != NONCE_LEN {
        return Err(format!(
            "invalid AES-256-GCM nonce length: expected {NONCE_LEN} bytes, got {}",
            decoded.len()
        ));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&decoded);
    Ok(nonce)
}

fn validate_sha256_hex(hex_str: &str) -> Result<(), String> {
    if hex_str.len() != 64
        || !hex_str
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("ciphertext_sha256 must be a 64-character lowercase hex digest".to_string());
    }
    Ok(())
}

fn validate_relative_archive_path(rel_path: &str) -> Result<(), String> {
    if rel_path.is_empty() || rel_path != rel_path.trim() {
        return Err("archive entry rel_path must be non-empty without surrounding whitespace".to_string());
    }
    if rel_path.contains('\0') || rel_path.contains('\\') {
        return Err(format!(
            "archive entry rel_path '{rel_path}' must not contain NUL or backslash"
        ));
    }
    if rel_path.starts_with('/') || rel_path.ends_with('/') {
        return Err(format!(
            "archive entry rel_path '{rel_path}' must be relative without leading or trailing '/'"
        ));
    }
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "archive entry rel_path '{rel_path}' contains invalid segment '{seg}'"
            ));
        }
    }
    for comp in Path::new(rel_path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!(
                "archive entry rel_path '{rel_path}' must contain only normal path components"
            ));
        }
    }
    Ok(())
}

fn collect_directory_entries(
    dir: &Path,
    rel_prefix: &str,
    payload_budget: usize,
    max_bytes: usize,
    estimated_total: &mut u128,
    out: &mut Vec<SealedArchiveEntry>,
) -> Result<(), String> {
    let mut children = Vec::new();
    let rd = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory '{}': {err}", dir.display()))?;
    for item in rd {
        let entry = item
            .map_err(|err| format!("failed to read entry in '{}': {err}", dir.display()))?;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed to stat '{}': {err}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(format!(
                "refusing to seal symlink '{}'",
                path.display()
            ));
        }
        if !ft.is_file() && !ft.is_dir() {
            return Err(format!(
                "refusing to seal non-regular filesystem node '{}'",
                path.display()
            ));
        }

        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("entry name '{}' is not valid UTF-8", path.display()))?;
        let rel_path = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        validate_relative_archive_path(&rel_path)?;

        if ft.is_dir() {
            collect_directory_entries(
                &path,
                &rel_path,
                payload_budget,
                max_bytes,
                estimated_total,
                out,
            )?;
            continue;
        }

        let est_overhead = (rel_path.len() as u128).saturating_add(64);
        let raw_len = meta.len() as u128;
        let est_b64_len = raw_len.saturating_mul(4).div_ceil(3);
        let est_entry = est_b64_len.saturating_add(est_overhead);
        if estimated_total.saturating_add(est_entry) > payload_budget as u128 {
            return Err(format!(
                "sealed context archive exceeds max_sealed_context_bytes quota ({max_bytes} bytes) before reading '{}'",
                rel_path
            ));
        }

        let mut file = open_read_nofollow(&path)
            .map_err(|err| format!("failed to open '{}' with O_NOFOLLOW: {err}", path.display()))?;
        let fmeta = file
            .metadata()
            .map_err(|err| format!("failed to stat open file '{}': {err}", path.display()))?;
        if !fmeta.file_type().is_file() {
            return Err(format!(
                "refusing to seal non-regular open file '{}'",
                path.display()
            ));
        }

        let rem_for_b64_u128 = (payload_budget as u128)
            .saturating_sub(*estimated_total)
            .saturating_sub(est_overhead);
        let rem_for_b64 = usize::try_from(rem_for_b64_u128).unwrap_or(usize::MAX);
        // Maximum raw byte length whose URL-safe unpadded Base64 encoding fits in `rem_for_b64`.
        let max_raw_bytes = (rem_for_b64 / 4).saturating_mul(3).saturating_add(match rem_for_b64 % 4 {
            2 => 1,
            3 => 2,
            _ => 0,
        });
        let take_limit = (max_raw_bytes as u64).saturating_add(1);
        let mut raw_buf = Vec::new();
        let read_res = Read::by_ref(&mut file)
            .take(take_limit)
            .read_to_end(&mut raw_buf);
        if let Err(err) = read_res {
            zeroize_bytes_in_place(&mut raw_buf);
            return Err(format!("failed to read '{}': {err}", path.display()));
        }
        if raw_buf.len() > max_raw_bytes {
            zeroize_bytes_in_place(&mut raw_buf);
            return Err(format!(
                "sealed context archive exceeds max_sealed_context_bytes quota ({max_bytes} bytes) while reading '{}'",
                rel_path
            ));
        }

        let content_b64 = URL_SAFE_NO_PAD.encode(&raw_buf);
        zeroize_bytes_in_place(&mut raw_buf);

        let actual_entry = (content_b64.len() as u128).saturating_add(est_overhead);
        *estimated_total = estimated_total.saturating_add(actual_entry);
        if *estimated_total > payload_budget as u128 {
            let mut drop_b64 = content_b64;
            zeroize_string_in_place(&mut drop_b64);
            return Err(format!(
                "sealed context archive exceeds max_sealed_context_bytes quota ({max_bytes} bytes)"
            ));
        }

        out.push(SealedArchiveEntry {
            rel_path,
            mode: file_mode_owner_only(&fmeta),
            content_b64,
        });
    }

    Ok(())
}

fn ensure_safe_parent_dirs(base_dir: &Path, rel_path: &str) -> Result<PathBuf, String> {
    let parts: Vec<&str> = rel_path.split('/').collect();
    let mut current = base_dir.to_path_buf();
    for seg in &parts[..parts.len() - 1] {
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return Err(format!(
                        "parent directory '{}' is a symlink; refusing seal restore",
                        current.display()
                    ));
                }
                if !ft.is_dir() {
                    return Err(format!(
                        "parent path '{}' exists and is not a directory",
                        current.display()
                    ));
                }
                ensure_dir_mode_0700_nofollow(&current)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                create_dir_owner_only(&current)?;
            }
            Err(err) => {
                return Err(format!(
                    "failed to inspect parent directory '{}': {err}",
                    current.display()
                ));
            }
        }
    }
    current.push(parts[parts.len() - 1]);
    Ok(current)
}

fn wipe_dir_contents(dir: &Path, report: &mut WipeDirectoryReport) -> Result<(), String> {
    let mut children = Vec::new();
    let rd = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory '{}': {err}", dir.display()))?;
    for item in rd {
        let entry = item
            .map_err(|err| format!("failed to read entry in '{}': {err}", dir.display()))?;
        children.push(entry.path());
    }
    children.sort();

    let zero_chunk = [0u8; WIPE_CHUNK_LEN];
    for path in children {
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed to stat '{}': {err}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() || (!ft.is_file() && !ft.is_dir()) {
            fs::remove_file(&path)
                .map_err(|err| format!("failed to remove '{}': {err}", path.display()))?;
            report.removed_entries += 1;
            continue;
        }
        if ft.is_dir() {
            ensure_dir_mode_0700_nofollow(&path)?;
            wipe_dir_contents(&path, report)?;
            fs::remove_dir(&path)
                .map_err(|err| format!("failed to remove directory '{}': {err}", path.display()))?;
            report.removed_entries += 1;
            continue;
        }

        // Regular file: never open or overwrite when nlink > 1.
        if file_nlink(&meta) > 1 {
            fs::remove_file(&path)
                .map_err(|err| format!("failed to unlink hardlink '{}': {err}", path.display()))?;
            report.unlinked_hardlinks.push(path.display().to_string());
            report.removed_entries += 1;
            continue;
        }

        if let Some(outcome) = ensure_single_link_file_writable_nofollow(&path, &meta)? {
            fs::remove_file(&path)
                .map_err(|err| format!("failed to unlink '{}': {err}", path.display()))?;
            if outcome == SingleLinkOutcome::UnlinkedHardlink {
                report.unlinked_hardlinks.push(path.display().to_string());
            }
            report.removed_entries += 1;
            continue;
        }

        let mut file = open_write_nofollow(&path).map_err(|err| {
            format!(
                "failed to open '{}' with O_NOFOLLOW for wiping: {err}",
                path.display()
            )
        })?;
        let fmeta = file
            .metadata()
            .map_err(|err| format!("failed to stat open file '{}': {err}", path.display()))?;
        if !fmeta.file_type().is_file() || file_nlink(&fmeta) > 1 {
            drop(file);
            fs::remove_file(&path)
                .map_err(|err| format!("failed to unlink '{}': {err}", path.display()))?;
            if file_nlink(&fmeta) > 1 {
                report.unlinked_hardlinks.push(path.display().to_string());
            }
            report.removed_entries += 1;
            continue;
        }

        let mut remaining = fmeta.len();
        while remaining > 0 {
            let chunk_len = usize::try_from(remaining.min(WIPE_CHUNK_LEN as u64))
                .unwrap_or(WIPE_CHUNK_LEN);
            file.write_all(&zero_chunk[..chunk_len]).map_err(|err| {
                format!("failed to zero-overwrite '{}': {err}", path.display())
            })?;
            remaining -= chunk_len as u64;
        }
        file.sync_data()
            .map_err(|err| format!("failed to sync wiped file '{}': {err}", path.display()))?;
        drop(file);

        fs::remove_file(&path)
            .map_err(|err| format!("failed to remove wiped file '{}': {err}", path.display()))?;
        report.wiped_files += 1;
        report.removed_entries += 1;
    }

    Ok(())
}

fn count_dir_entries(dir: &Path, count: &mut usize) -> Result<(), String> {
    let rd = fs::read_dir(dir)
        .map_err(|err| format!("failed to scan directory '{}': {err}", dir.display()))?;
    for item in rd {
        let entry = item
            .map_err(|err| format!("failed to read entry in '{}': {err}", dir.display()))?;
        *count += 1;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed to stat '{}': {err}", path.display()))?;
        if meta.file_type().is_dir() {
            count_dir_entries(&path, count)?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SingleLinkOutcome {
    UnlinkedHardlink,
    NonRegular,
}

#[cfg(unix)]
fn ensure_single_link_file_writable_nofollow(
    path: &Path,
    meta: &fs::Metadata,
) -> Result<Option<SingleLinkOutcome>, String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o200 != 0 {
        return Ok(None);
    }
    let file = open_read_nofollow(path).map_err(|err| {
        format!(
            "failed to open read-only file '{}' with O_NOFOLLOW to restore owner write permission: {err}",
            path.display()
        )
    })?;
    let fmeta = file
        .metadata()
        .map_err(|err| format!("failed to fstat file '{}': {err}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Ok(Some(SingleLinkOutcome::NonRegular));
    }
    if file_nlink(&fmeta) > 1 {
        return Ok(Some(SingleLinkOutcome::UnlinkedHardlink));
    }
    let fmode = fmeta.permissions().mode() & 0o777;
    if fmode & 0o200 == 0 {
        file.set_permissions(fs::Permissions::from_mode(fmode | 0o200))
            .map_err(|err| {
                format!(
                    "failed to fchmod read-only file '{}' for wiping: {err}",
                    path.display()
                )
            })?;
    }
    Ok(None)
}

#[cfg(not(unix))]
fn ensure_single_link_file_writable_nofollow(
    _path: &Path,
    _meta: &fs::Metadata,
) -> Result<Option<SingleLinkOutcome>, String> {
    Ok(None)
}

#[cfg(unix)]
fn ensure_dir_mode_0700_nofollow(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(O_DIRECTORY_FLAG | O_NOFOLLOW_FLAG)
        .open(path)
        .map_err(|err| {
            format!(
                "failed to open directory '{}' with O_DIRECTORY | O_NOFOLLOW: {err}",
                path.display()
            )
        })?;
    let fmeta = dir_file
        .metadata()
        .map_err(|err| format!("failed to fstat directory '{}': {err}", path.display()))?;
    if !fmeta.file_type().is_dir() {
        return Err(format!(
            "refusing to chmod non-directory '{}'",
            path.display()
        ));
    }
    if fmeta.permissions().mode() & 0o777 != 0o700 {
        dir_file
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|err| {
                format!(
                    "failed to fchmod directory '{}' to 0700: {err}",
                    path.display()
                )
            })?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_dir_mode_0700_nofollow(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn open_read_nofollow(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_FLAG)
        .open(path)
}

#[cfg(not(unix))]
fn open_read_nofollow(path: &Path) -> std::io::Result<fs::File> {
    fs::File::open(path)
}

#[cfg(unix)]
fn open_write_nofollow(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .custom_flags(O_NOFOLLOW_FLAG)
        .open(path)
}

#[cfg(not(unix))]
fn open_write_nofollow(path: &Path) -> std::io::Result<fs::File> {
    OpenOptions::new().write(true).open(path)
}

#[cfg(unix)]
fn open_create_new_nofollow(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_FLAG)
        .open(path)
}

#[cfg(not(unix))]
fn open_create_new_nofollow(path: &Path) -> std::io::Result<fs::File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn create_dir_owner_only(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|err| format!("failed to create directory '{}': {err}", path.display()))
}

#[cfg(not(unix))]
fn create_dir_owner_only(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .create(path)
        .map_err(|err| format!("failed to create directory '{}': {err}", path.display()))
}

#[cfg(unix)]
fn set_owner_only_file_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| format!("failed to set mode on '{}': {err}", path.display()))
}

#[cfg(not(unix))]
fn set_owner_only_file_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn file_mode_owner_only(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o700
}

#[cfg(not(unix))]
fn file_mode_owner_only(_meta: &fs::Metadata) -> u32 {
    0o600
}

#[cfg(unix)]
fn file_nlink(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.nlink()
}

#[cfg(not(unix))]
fn file_nlink(_meta: &fs::Metadata) -> u64 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "dbox-proto-seal-test-{}-{}",
                std::process::id(),
                crate::delegation::random_nonce_hex()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sensitive_types_redact_debug_and_zeroize() {
        let key = ZeroizingKey256::from_bytes([0xAB; 32]);
        assert_eq!(format!("{key:?}"), "ZeroizingKey256([REDACTED])");

        let secret_key_b64 = key.to_b64_url_no_pad();
        let entry = SealedArchiveEntry {
            rel_path: "secret.txt".to_string(),
            mode: 0o600,
            content_b64: "c2VjcmV0LXBheWxvYWQ".to_string(),
        };
        let entry_dbg = format!("{entry:?}");
        assert!(!entry_dbg.contains("c2VjcmV0LXBheWxvYWQ"));
        assert!(entry_dbg.contains("content_b64_len"));

        let archive = SealedContextArchiveV1 {
            version: 1,
            workspace_id: "fin-strict".to_string(),
            session_id: "sess-1".to_string(),
            seal_seq: 1,
            entries: vec![entry],
            records: BTreeMap::from([(
                "note".to_string(),
                serde_json::Value::String("top-secret-value".to_string()),
            )]),
        };
        let archive_dbg = format!("{archive:?}");
        assert!(!archive_dbg.contains("top-secret-value"));
        assert!(!archive_dbg.contains("c2VjcmV0LXBheWxvYWQ"));
        assert!(archive_dbg.contains("entries_len"));
        assert!(archive_dbg.contains("note"));

        let submission = SealSubmissionPayload {
            seal_seq: 1,
            data_key_b64: secret_key_b64.clone(),
            data_nonce_b64: "AAAAAAAAAAAAAAAA".to_string(),
            ciphertext_b64: "Y2lwaGVydGV4dA".to_string(),
            ciphertext_sha256: "a".repeat(64),
        };
        let sub_dbg = format!("{submission:?}");
        assert!(!sub_dbg.contains(&secret_key_b64));
        assert!(sub_dbg.contains("[REDACTED]"));
        assert!(!sub_dbg.contains("Y2lwaGVydGV4dA"));
        assert!(sub_dbg.contains("ciphertext_b64_len"));

        let unwrapped = UnwrappedSealPayload {
            session_id: "sess-1".to_string(),
            seal_seq: 1,
            data_key_b64: secret_key_b64.clone(),
            data_nonce_b64: "AAAAAAAAAAAAAAAA".to_string(),
            ciphertext_b64: "Y2lwaGVydGV4dA".to_string(),
            ciphertext_sha256: "a".repeat(64),
        };
        let unw_dbg = format!("{unwrapped:?}");
        assert!(!unw_dbg.contains(&secret_key_b64));
        assert!(unw_dbg.contains("[REDACTED]"));
        assert!(!unw_dbg.contains("Y2lwaGVydGV4dA"));
        assert!(unw_dbg.contains("ciphertext_b64_len"));

        let mut s = "sensitive-secret".to_string();
        zeroize_string_in_place(&mut s);
        assert!(s.is_empty());
    }

    #[test]
    fn nofollow_dir_rejects_system_dirs_traversal_and_ancestor_symlinks() {
        for bad in ["/", "/tmp", "/etc", "/usr", "/var", "/home", "relative/dir", "/tmp/../etc"] {
            assert!(
                normalize_and_verify_nofollow_dir(bad).is_err(),
                "expected rejection for '{bad}'"
            );
        }

        let tmp = TestTempDir::new();
        let real = tmp.path().join("real");
        let link = tmp.path().join("link");
        fs::create_dir_all(real.join("nested")).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let ok = normalize_and_verify_nofollow_dir(real.join("nested").to_str().unwrap()).unwrap();
        assert_eq!(ok, real.join("nested"));

        assert!(normalize_and_verify_nofollow_dir(link.to_str().unwrap()).is_err());
        assert!(
            normalize_and_verify_nofollow_dir(link.join("nested").to_str().unwrap()).is_err(),
            "ancestor symlink must be rejected"
        );
    }

    #[test]
    fn aad_encoding_is_length_prefixed_and_collision_free() {
        let a = encode_seal_data_aad("ab", "c", 1);
        let b = encode_seal_data_aad("a", "bc", 1);
        assert_ne!(a, b);

        let wa = encode_seal_wrap_aad("ab", "c", 1, &"0".repeat(64));
        let wb = encode_seal_wrap_aad("a", "bc", 1, &"0".repeat(64));
        assert_ne!(wa, wb);
        assert_ne!(a, wa);
    }

    #[test]
    fn seal_wrap_unwrap_and_restore_roundtrip_and_reject_tampering() {
        let src_dir = TestTempDir::new();
        let vol = src_dir.path().join("vol");
        fs::create_dir_all(vol.join("sub")).unwrap();
        fs::write(vol.join("ledger.txt"), b"positions=AAPL:100").unwrap();
        fs::set_permissions(vol.join("ledger.txt"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(vol.join("sub/run.sh"), b"echo ok").unwrap();
        fs::set_permissions(vol.join("sub/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();

        let records = BTreeMap::from([("phase".to_string(), serde_json::json!("checkpoint-1"))]);
        let sealed = seal_directory_aes256_gcm(
            &vol,
            "fin-strict",
            "sess-42",
            1,
            records.clone(),
            1024 * 1024,
        )
        .unwrap();

        let session_key = ZeroizingKey256::generate().unwrap();
        let data_key = ZeroizingKey256::from_b64_url_no_pad(&sealed.data_key_b64).unwrap();
        let (wrap_nonce_b64, wrapped_key_b64) = wrap_data_key_aes256_gcm(
            &session_key,
            "fin-strict",
            "sess-42",
            1,
            &sealed.ciphertext_sha256,
            &data_key,
        )
        .unwrap();

        // Cross-workspace, cross-session, wrong sequence, and tampered digest must fail auth.
        assert!(
            unwrap_data_key_aes256_gcm(
                &session_key,
                "other-ws",
                "sess-42",
                1,
                &sealed.ciphertext_sha256,
                &wrap_nonce_b64,
                &wrapped_key_b64,
            )
            .is_err()
        );
        assert!(
            unwrap_data_key_aes256_gcm(
                &session_key,
                "fin-strict",
                "other-sess",
                1,
                &sealed.ciphertext_sha256,
                &wrap_nonce_b64,
                &wrapped_key_b64,
            )
            .is_err()
        );
        assert!(
            unwrap_data_key_aes256_gcm(
                &session_key,
                "fin-strict",
                "sess-42",
                2,
                &sealed.ciphertext_sha256,
                &wrap_nonce_b64,
                &wrapped_key_b64,
            )
            .is_err()
        );
        let mut wrong_sha = sealed.ciphertext_sha256.clone();
        wrong_sha.replace_range(0..1, if wrong_sha.starts_with('0') { "1" } else { "0" });
        assert!(
            unwrap_data_key_aes256_gcm(
                &session_key,
                "fin-strict",
                "sess-42",
                1,
                &wrong_sha,
                &wrap_nonce_b64,
                &wrapped_key_b64,
            )
            .is_err()
        );

        let recovered_key = unwrap_data_key_aes256_gcm(
            &session_key,
            "fin-strict",
            "sess-42",
            1,
            &sealed.ciphertext_sha256,
            &wrap_nonce_b64,
            &wrapped_key_b64,
        )
        .unwrap();

        let wipe_report = wipe_and_verify_directory(&vol).unwrap();
        assert_eq!(wipe_report.remaining_entries, 0);
        assert_eq!(wipe_report.wiped_files, 2);
        assert!(wipe_report.unlinked_hardlinks.is_empty());

        let unwrapped = UnwrappedSealPayload {
            session_id: "sess-42".to_string(),
            seal_seq: 1,
            data_key_b64: recovered_key.to_b64_url_no_pad(),
            data_nonce_b64: sealed.data_nonce_b64.clone(),
            ciphertext_b64: sealed.ciphertext_b64.clone(),
            ciphertext_sha256: sealed.ciphertext_sha256.clone(),
        };

        // Cross-workspace restore must fail GCM authentication.
        assert!(
            restore_sealed_directory_aes256_gcm(&vol, "other-ws", &unwrapped, 1024 * 1024).is_err()
        );

        // Tampered ciphertext byte must fail digest and auth.
        let mut ct_bytes = URL_SAFE_NO_PAD
            .decode(unwrapped.ciphertext_b64.as_bytes())
            .unwrap();
        ct_bytes[0] ^= 0x01;
        let tampered_unwrapped = UnwrappedSealPayload {
            session_id: unwrapped.session_id.clone(),
            seal_seq: unwrapped.seal_seq,
            data_key_b64: unwrapped.data_key_b64.clone(),
            data_nonce_b64: unwrapped.data_nonce_b64.clone(),
            ciphertext_b64: URL_SAFE_NO_PAD.encode(&ct_bytes),
            ciphertext_sha256: sha256_hex(&ct_bytes),
        };
        assert!(
            restore_sealed_directory_aes256_gcm(
                &vol,
                "fin-strict",
                &tampered_unwrapped,
                1024 * 1024
            )
            .is_err()
        );

        let restored_records =
            restore_sealed_directory_aes256_gcm(&vol, "fin-strict", &unwrapped, 1024 * 1024)
                .unwrap();
        assert_eq!(restored_records, records);
        assert_eq!(fs::read(vol.join("ledger.txt")).unwrap(), b"positions=AAPL:100");
        assert_eq!(
            fs::symlink_metadata(vol.join("ledger.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(vol.join("sub/run.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(vol.join("sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn seal_enforces_streaming_quota_and_rejects_symlinks() {
        let tmp = TestTempDir::new();
        let vol = tmp.path().join("vol");
        fs::create_dir_all(&vol).unwrap();
        fs::write(vol.join("big.bin"), vec![0x42u8; 4096]).unwrap();

        let err = seal_directory_aes256_gcm(&vol, "ws", "sess", 1, BTreeMap::new(), 512)
            .expect_err("oversized file must be rejected before reading full content");
        assert!(err.contains("max_sealed_context_bytes"), "unexpected error: {err}");

        fs::remove_file(vol.join("big.bin")).unwrap();
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, vol.join("evil-link")).unwrap();
        let link_err = seal_directory_aes256_gcm(&vol, "ws", "sess", 1, BTreeMap::new(), 65536)
            .expect_err("symlink inside volume must be rejected");
        assert!(link_err.contains("symlink"), "unexpected error: {link_err}");
    }

    #[test]
    fn wipe_unlinks_hardlinks_without_overwriting_external_target() {
        let tmp = TestTempDir::new();
        let outside_dir = tmp.path().join("vault");
        let vol = tmp.path().join("private-vol");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::create_dir_all(vol.join("nested")).unwrap();

        let outside_file = outside_dir.join("readonly-ledger.dat");
        let original = b"CRITICAL-READONLY-VAULT-DATA";
        fs::write(&outside_file, original).unwrap();

        let link_inside = vol.join("nested/linked-ledger.dat");
        fs::hard_link(&outside_file, &link_inside).unwrap();
        let normal_inside = vol.join("scratch.txt");
        fs::write(&normal_inside, b"ephemeral-scratch").unwrap();

        let report = wipe_and_verify_directory(&vol).unwrap();
        assert_eq!(report.remaining_entries, 0);
        assert_eq!(verify_directory_empty(&vol).unwrap(), 0);
        assert_eq!(report.wiped_files, 1);
        assert_eq!(report.unlinked_hardlinks.len(), 1);
        assert!(!link_inside.exists());
        assert_eq!(
            fs::read(&outside_file).unwrap(),
            original,
            "external hardlink target must remain completely intact"
        );
    }

    #[test]
    fn restore_rejects_traversal_and_absolute_archive_paths() {
        let tmp = TestTempDir::new();
        let vol = tmp.path().join("vol");
        fs::create_dir_all(&vol).unwrap();

        for bad_rel in ["../escape.txt", "/etc/passwd", "sub//dup.txt", "sub/./a.txt", "sub/"] {
            let archive = SealedContextArchiveV1 {
                version: 1,
                workspace_id: "fin-strict".to_string(),
                session_id: "sess-bad".to_string(),
                seal_seq: 1,
                entries: vec![SealedArchiveEntry {
                    rel_path: bad_rel.to_string(),
                    mode: 0o600,
                    content_b64: URL_SAFE_NO_PAD.encode(b"x"),
                }],
                records: BTreeMap::new(),
            };
            let mut buf = serde_json::to_vec(&archive).unwrap();
            let key = ZeroizingKey256::generate().unwrap();
            let nonce = random_nonce().unwrap();
            let aad = encode_seal_data_aad("fin-strict", "sess-bad", 1);
            make_aes256_gcm_key(&key)
                .unwrap()
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&aad),
                    &mut buf,
                )
                .unwrap();
            let unwrapped = UnwrappedSealPayload {
                session_id: "sess-bad".to_string(),
                seal_seq: 1,
                data_key_b64: key.to_b64_url_no_pad(),
                data_nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
                ciphertext_b64: URL_SAFE_NO_PAD.encode(&buf),
                ciphertext_sha256: sha256_hex(&buf),
            };
            assert!(
                restore_sealed_directory_aes256_gcm(&vol, "fin-strict", &unwrapped, 65536).is_err(),
                "expected restore rejection for rel_path '{bad_rel}'"
            );
        }
        assert_eq!(verify_directory_empty(&vol).unwrap(), 0);
    }

    #[test]
    fn seal_rejects_cumulative_multi_file_quota_overflow() {
        let tmp = TestTempDir::new();
        let vol = tmp.path().join("vol");
        fs::create_dir_all(&vol).unwrap();
        fs::write(vol.join("a.bin"), vec![0x11u8; 200]).unwrap();
        fs::write(vol.join("b.bin"), vec![0x22u8; 200]).unwrap();

        let err = seal_directory_aes256_gcm(&vol, "ws", "sess", 1, BTreeMap::new(), 650)
            .expect_err("cumulative multi-file quota overflow must fail");
        assert!(err.contains("max_sealed_context_bytes"), "unexpected error: {err}");
    }

    #[test]
    fn wipe_handles_readonly_files_and_dirs_and_restore_rejects_existing_hardlink() {
        let tmp = TestTempDir::new();
        let outside = tmp.path().join("outside-vault");
        let vol = tmp.path().join("priv-vol");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(vol.join("ro-sub")).unwrap();

        // 0400 and 0444 single-link files inside a 0500 directory.
        let key_file = vol.join("id_rsa");
        fs::write(&key_file, b"PRIVATE-KEY-DATA").unwrap();
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o400)).unwrap();

        let git_obj = vol.join("ro-sub/obj");
        fs::write(&git_obj, b"READONLY-GIT-OBJECT").unwrap();
        fs::set_permissions(&git_obj, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(vol.join("ro-sub"), fs::Permissions::from_mode(0o500)).unwrap();

        // Seal (while readable), then wipe must succeed with 0 remaining entries.
        let sealed =
            seal_directory_aes256_gcm(&vol, "fin-strict", "sess-ro", 1, BTreeMap::new(), 65536)
                .unwrap();
        let report = wipe_and_verify_directory(&vol).unwrap();
        assert_eq!(report.remaining_entries, 0);
        assert_eq!(verify_directory_empty(&vol).unwrap(), 0);
        assert_eq!(report.wiped_files, 2);

        // Pre-create an existing intermediate directory with overly permissive 0755 mode
        // and verify restore normalizes it to 0700.
        fs::create_dir_all(vol.join("ro-sub")).unwrap();
        fs::set_permissions(vol.join("ro-sub"), fs::Permissions::from_mode(0o755)).unwrap();

        let unwrapped = UnwrappedSealPayload {
            session_id: "sess-ro".to_string(),
            seal_seq: 1,
            data_key_b64: sealed.data_key_b64.clone(),
            data_nonce_b64: sealed.data_nonce_b64.clone(),
            ciphertext_b64: sealed.ciphertext_b64.clone(),
            ciphertext_sha256: sealed.ciphertext_sha256.clone(),
        };
        restore_sealed_directory_aes256_gcm(&vol, "fin-strict", &unwrapped, 65536).unwrap();
        assert_eq!(
            fs::symlink_metadata(vol.join("ro-sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "existing intermediate parent directory must be tightened to 0700"
        );
        // Second wipe after restoring the 0400 file must also succeed cleanly.
        assert_eq!(wipe_and_verify_directory(&vol).unwrap().remaining_entries, 0);

        // Pre-existing hardlink target in restore path must be rejected without damaging outside file.
        let precious = outside.join("precious.dat");
        let original = b"EXTERNAL-PRECIOUS-CONTENT";
        fs::write(&precious, original).unwrap();
        fs::hard_link(&precious, vol.join("id_rsa")).unwrap();

        let hl_err = restore_sealed_directory_aes256_gcm(&vol, "fin-strict", &unwrapped, 65536)
            .expect_err("restore must refuse overwriting existing hardlink");
        assert!(hl_err.contains("hardlink"), "unexpected error: {hl_err}");
        assert_eq!(fs::read(&precious).unwrap(), original);
    }

    #[test]
    fn take_bytes_zeroizes_source_and_restore_rejects_oversized_base64_before_decode() {
        let mut raw = [0x5Au8; KEY_LEN];
        let key = ZeroizingKey256::take_bytes(&mut raw);
        assert_eq!(raw, [0u8; KEY_LEN]);
        assert_eq!(key.as_bytes(), &[0x5Au8; KEY_LEN]);

        let tmp = TestTempDir::new();
        let vol = tmp.path().join("vol");
        fs::create_dir_all(&vol).unwrap();

        // Base64 length exceeds maximum possible encoded size for max_bytes = 64
        // (max_possible_b64_chars = 86). Use invalid base64 characters (`!`) so a
        // post-decode error would differ from the pre-decode quota error.
        let huge_invalid_b64 = "!".repeat(200);
        let unwrapped = UnwrappedSealPayload {
            session_id: "sess-1".to_string(),
            seal_seq: 1,
            data_key_b64: key.to_b64_url_no_pad(),
            data_nonce_b64: URL_SAFE_NO_PAD.encode([0u8; NONCE_LEN]),
            ciphertext_b64: huge_invalid_b64,
            ciphertext_sha256: "0".repeat(64),
        };
        let err = restore_sealed_directory_aes256_gcm(&vol, "ws", &unwrapped, 64)
            .expect_err("oversized base64 must be rejected prior to decoding");
        assert!(
            err.contains("base64 length") && err.contains("max_sealed_context_bytes"),
            "expected pre-decode quota error, got: {err}"
        );
    }
}
