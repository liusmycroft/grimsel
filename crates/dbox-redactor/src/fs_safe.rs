//! Safe read-only file snapshot reader with directory-fd `openat` traversal, non-blocking FIFO
//! defenses, bounded reads, and constant-time SHA-256 verification.

#[cfg(unix)]
use std::ffi::CString;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use ring::digest;

use crate::config::CompiledWatchConfig;
use crate::error::RedactorError;

/// In-memory read-only snapshot of a regular file together with its verified SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSnapshot {
    /// Canonical host path from which the snapshot was read.
    pub host_path: PathBuf,
    /// Exact byte contents read from the file in a single pass.
    pub bytes: Vec<u8>,
    /// Lowercase 64-character hex SHA-256 digest computed over `bytes`.
    pub sha256: String,
}

/// Computes the lowercase 64-character hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let sum = digest::digest(&digest::SHA256, bytes);
    hex::encode(sum.as_ref())
}

/// Verifies that `actual_sha256` matches `expected_sha256` (case-insensitive 64-char hex)
/// using a constant-time comparison.
pub fn verify_sha256(actual_sha256: &str, expected_sha256: &str) -> Result<(), RedactorError> {
    let actual_norm = actual_sha256.trim().to_ascii_lowercase();
    let expected_norm = expected_sha256.trim().to_ascii_lowercase();
    if actual_norm.len() != 64
        || !actual_norm.bytes().all(|b| b.is_ascii_hexdigit())
        || expected_norm.len() != 64
        || !expected_norm.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(RedactorError::FileRejected(
            "content sha256 mismatch".to_string(),
        ));
    }
    let mut diff = 0u8;
    for (&a, &b) in actual_norm.as_bytes().iter().zip(expected_norm.as_bytes()) {
        diff |= std::hint::black_box(a ^ b);
    }
    if std::hint::black_box(diff) != 0 {
        return Err(RedactorError::FileRejected(
            "content sha256 mismatch".to_string(),
        ));
    }
    Ok(())
}

/// Validates and maps a normalized sandbox path to its host path inside the longest matching
/// `host_dir`, rejecting path traversal (`..`), NUL bytes, non-normalized paths, symlinks along
/// any relative component, and non-regular files.
pub fn resolve_sandbox_path(
    watch: &CompiledWatchConfig,
    sandbox_path: &str,
) -> Result<(PathBuf, Metadata), RedactorError> {
    #[cfg(unix)]
    {
        let (host_path, _file, meta) = open_sandbox_regular_file_unix(watch, sandbox_path)?;
        Ok((host_path, meta))
    }

    #[cfg(not(unix))]
    {
        resolve_sandbox_path_fallback(watch, sandbox_path)
    }
}

/// Safely reads a sandbox file snapshot through `[watch]` path mappings in a single pass,
/// using component-by-component `openat(..., O_NOFOLLOW)` traversal on Unix to prevent
/// intermediate-directory symlink TOCTOU and `O_NONBLOCK` + `fstat` to reject FIFOs/special
/// files without blocking. Enforces `max_file_bytes` before buffering the entire file.
pub fn read_sandbox_snapshot(
    watch: &CompiledWatchConfig,
    sandbox_path: &str,
) -> Result<FileSnapshot, RedactorError> {
    #[cfg(unix)]
    {
        let (host_path, file, open_meta) = open_sandbox_regular_file_unix(watch, sandbox_path)?;
        read_open_regular_file_bounded(host_path, file, &open_meta, watch.max_file_bytes)
    }

    #[cfg(not(unix))]
    {
        let (host_path, _lstat) = resolve_sandbox_path_fallback(watch, sandbox_path)?;
        let file = OpenOptions::new()
            .read(true)
            .open(&host_path)
            .map_err(|err| {
                RedactorError::FileIo(format!("failed to open file read-only: {err}"))
            })?;
        let open_meta = file.metadata().map_err(|err| {
            RedactorError::FileIo(format!("failed to stat open file handle: {err}"))
        })?;
        if !open_meta.file_type().is_file() {
            return Err(RedactorError::FileRejected(
                "opened handle is not a regular file".to_string(),
            ));
        }
        read_open_regular_file_bounded(host_path, file, &open_meta, watch.max_file_bytes)
    }
}

/// Safely reads a local host file snapshot (for dry-run `test` commands), rejecting symlinks,
/// FIFOs/non-regular files without blocking, and files exceeding `max_file_bytes`.
pub fn read_local_file_snapshot(
    path: impl AsRef<Path>,
    max_file_bytes: u64,
) -> Result<FileSnapshot, RedactorError> {
    let path_ref = path.as_ref();

    #[cfg(unix)]
    {
        let c_path = path_to_cstring(path_ref).map_err(|_| {
            RedactorError::FileRejected(format!("path contains NUL byte: '{}'", path_ref.display()))
        })?;
        let fd = retry_eintr(|| {
            // SAFETY: c_path is a valid NUL-terminated path pointer.
            unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            }
        })
        .map_err(|err| classify_leaf_openat_error(err, &path_ref.display().to_string()))?;

        let file = File::from(fd);
        let open_meta = file.metadata().map_err(|err| {
            RedactorError::FileIo(format!(
                "failed to stat local file '{}': {err}",
                path_ref.display()
            ))
        })?;
        if !open_meta.file_type().is_file() {
            return Err(RedactorError::FileRejected(format!(
                "path is not a regular file: '{}'",
                path_ref.display()
            )));
        }
        let canonical = fs::canonicalize(path_ref).unwrap_or_else(|_| path_ref.to_path_buf());
        read_open_regular_file_bounded(canonical, file, &open_meta, max_file_bytes)
    }

    #[cfg(not(unix))]
    {
        let lstat = fs::symlink_metadata(path_ref).map_err(|err| {
            RedactorError::FileIo(format!(
                "failed to inspect local file '{}': {err}",
                path_ref.display()
            ))
        })?;
        if lstat.file_type().is_symlink() {
            return Err(RedactorError::FileRejected(format!(
                "symlink file rejected: '{}'",
                path_ref.display()
            )));
        }
        if !lstat.file_type().is_file() {
            return Err(RedactorError::FileRejected(format!(
                "path is not a regular file: '{}'",
                path_ref.display()
            )));
        }
        let canonical = fs::canonicalize(path_ref).unwrap_or_else(|_| path_ref.to_path_buf());
        let file = OpenOptions::new()
            .read(true)
            .open(&canonical)
            .map_err(|err| {
                RedactorError::FileIo(format!("failed to open file read-only: {err}"))
            })?;
        let open_meta = file.metadata().map_err(|err| {
            RedactorError::FileIo(format!("failed to stat open file handle: {err}"))
        })?;
        if !open_meta.file_type().is_file() {
            return Err(RedactorError::FileRejected(format!(
                "path is not a regular file: '{}'",
                path_ref.display()
            )));
        }
        read_open_regular_file_bounded(canonical, file, &open_meta, max_file_bytes)
    }
}

#[cfg(unix)]
fn open_sandbox_regular_file_unix(
    watch: &CompiledWatchConfig,
    sandbox_path: &str,
) -> Result<(PathBuf, File, Metadata), RedactorError> {
    let _all_segments = validate_sandbox_path(sandbox_path)?;

    let (mapping, rel_slice) = find_longest_mapping(watch, sandbox_path).ok_or_else(|| {
        RedactorError::FileRejected(format!(
            "sandbox path '{sandbox_path}' does not match any configured watch.path_mappings"
        ))
    })?;

    let rel_segments: Vec<&str> = rel_slice.split('/').collect();
    if rel_segments.is_empty() || rel_segments.iter().any(|s| s.is_empty()) {
        return Err(RedactorError::FileRejected(format!(
            "sandbox path '{sandbox_path}' does not reference a file beneath '{}'",
            mapping.sandbox_prefix
        )));
    }

    let canonical_host_dir = fs::canonicalize(&mapping.host_dir).map_err(|err| {
        RedactorError::FileIo(format!(
            "mapped host_dir '{}' is unavailable: {err}",
            mapping.host_dir.display()
        ))
    })?;

    let host_dir_cstr = path_to_cstring(&canonical_host_dir).map_err(|err| {
        RedactorError::FileIo(format!(
            "mapped host_dir '{}' contains NUL byte: {err}",
            canonical_host_dir.display()
        ))
    })?;

    let mut dir_fd = retry_eintr(|| {
        // SAFETY: host_dir_cstr is a valid NUL-terminated path pointer.
        unsafe {
            libc::open(
                host_dir_cstr.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        }
    })
    .map_err(|err| {
        RedactorError::FileIo(format!(
            "mapped host_dir '{}' is not an accessible directory: {err}",
            canonical_host_dir.display()
        ))
    })?;

    let mut resolved_host_path = canonical_host_dir;
    let last_index = rel_segments.len() - 1;

    // Traverse each intermediate directory component relative to the open directory fd with
    // O_NOFOLLOW | O_DIRECTORY so concurrent symlink swaps cannot escape host_dir.
    for seg in &rel_segments[..last_index] {
        let c_seg = segment_to_cstring(seg, sandbox_path)?;
        let next_dir = retry_eintr(|| {
            // SAFETY: dir_fd is an open directory fd and c_seg is a NUL-terminated single segment.
            unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            }
        })
        .map_err(|err| classify_intermediate_openat_error(err, sandbox_path))?;
        dir_fd = next_dir;
        resolved_host_path.push(seg);
    }

    // Open the leaf component with O_NOFOLLOW | O_NONBLOCK so symlinks fail immediately and
    // FIFOs / special device nodes never block on open.
    let leaf = rel_segments[last_index];
    let c_leaf = segment_to_cstring(leaf, sandbox_path)?;
    let leaf_fd = retry_eintr(|| {
        // SAFETY: dir_fd is an open directory fd and c_leaf is a NUL-terminated single filename.
        unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        }
    })
    .map_err(|err| classify_leaf_openat_error(err, sandbox_path))?;
    drop(dir_fd);
    resolved_host_path.push(leaf);

    let file = File::from(leaf_fd);
    let open_meta = file.metadata().map_err(|err| {
        RedactorError::FileIo(format!(
            "failed to stat open file handle for '{sandbox_path}': {err}"
        ))
    })?;
    if !open_meta.file_type().is_file() {
        return Err(RedactorError::FileRejected(format!(
            "target '{sandbox_path}' is not a regular file"
        )));
    }

    Ok((resolved_host_path, file, open_meta))
}

#[cfg(not(unix))]
fn resolve_sandbox_path_fallback(
    watch: &CompiledWatchConfig,
    sandbox_path: &str,
) -> Result<(PathBuf, Metadata), RedactorError> {
    let _all_segments = validate_sandbox_path(sandbox_path)?;

    let (mapping, rel_slice) = find_longest_mapping(watch, sandbox_path).ok_or_else(|| {
        RedactorError::FileRejected(format!(
            "sandbox path '{sandbox_path}' does not match any configured watch.path_mappings"
        ))
    })?;

    let rel_segments: Vec<&str> = rel_slice.split('/').collect();
    if rel_segments.is_empty() || rel_segments.iter().any(|s| s.is_empty()) {
        return Err(RedactorError::FileRejected(format!(
            "sandbox path '{sandbox_path}' does not reference a file beneath '{}'",
            mapping.sandbox_prefix
        )));
    }

    let canonical_host_dir = fs::canonicalize(&mapping.host_dir).map_err(|err| {
        RedactorError::FileIo(format!(
            "mapped host_dir '{}' is unavailable: {err}",
            mapping.host_dir.display()
        ))
    })?;
    let host_dir_meta = fs::metadata(&canonical_host_dir).map_err(|err| {
        RedactorError::FileIo(format!(
            "failed to stat mapped host_dir '{}': {err}",
            canonical_host_dir.display()
        ))
    })?;
    if !host_dir_meta.is_dir() {
        return Err(RedactorError::FileIo(format!(
            "mapped host_dir '{}' is not a directory",
            canonical_host_dir.display()
        )));
    }

    let mut current = canonical_host_dir.clone();
    let last_index = rel_segments.len() - 1;
    let mut final_lstat: Option<Metadata> = None;

    for (idx, segment) in rel_segments.iter().enumerate() {
        current.push(segment);
        let lstat = fs::symlink_metadata(&current).map_err(|err| {
            RedactorError::FileIo(format!(
                "failed to inspect path component for '{sandbox_path}': {err}"
            ))
        })?;
        let file_type = lstat.file_type();
        if file_type.is_symlink() {
            return Err(RedactorError::FileRejected(format!(
                "symlink component rejected while resolving '{sandbox_path}'"
            )));
        }
        if idx < last_index {
            if !file_type.is_dir() {
                return Err(RedactorError::FileRejected(format!(
                    "non-directory intermediate component while resolving '{sandbox_path}'"
                )));
            }
        } else {
            if !file_type.is_file() {
                return Err(RedactorError::FileRejected(format!(
                    "target '{sandbox_path}' is not a regular file"
                )));
            }
            final_lstat = Some(lstat);
        }
    }

    let canonical_final = fs::canonicalize(&current).map_err(|err| {
        RedactorError::FileIo(format!(
            "failed to canonicalize resolved path for '{sandbox_path}': {err}"
        ))
    })?;
    if !canonical_final.starts_with(&canonical_host_dir) || canonical_final == canonical_host_dir {
        return Err(RedactorError::FileRejected(format!(
            "resolved path for '{sandbox_path}' escapes configured host_dir"
        )));
    }

    let lstat = final_lstat.ok_or_else(|| {
        RedactorError::FileRejected(format!(
            "failed to resolve file metadata for '{sandbox_path}'"
        ))
    })?;
    Ok((canonical_final, lstat))
}

fn read_open_regular_file_bounded(
    host_path: PathBuf,
    file: File,
    open_meta: &Metadata,
    max_file_bytes: u64,
) -> Result<FileSnapshot, RedactorError> {
    if !open_meta.file_type().is_file() {
        return Err(RedactorError::FileRejected(
            "opened handle is not a regular file".to_string(),
        ));
    }

    if open_meta.len() > max_file_bytes {
        return Err(RedactorError::FileRejected(format!(
            "file size ({} bytes) exceeds max_file_bytes ({max_file_bytes})",
            open_meta.len()
        )));
    }

    // Read at most max_file_bytes + 1 bytes so concurrent growth cannot cause unbounded allocation.
    let cap = usize::try_from(open_meta.len().min(max_file_bytes)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap.min(256 * 1024));
    let limit = max_file_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|err| RedactorError::FileIo(format!("failed to read file snapshot: {err}")))?;

    if (bytes.len() as u64) > max_file_bytes {
        return Err(RedactorError::FileRejected(format!(
            "file size exceeds max_file_bytes ({max_file_bytes})"
        )));
    }

    let sha256 = sha256_hex(&bytes);
    Ok(FileSnapshot {
        host_path,
        bytes,
        sha256,
    })
}

/// Pre-flight path mapping check result used before claiming a completion as `Scanning`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SandboxMappingCheck {
    /// Path is syntactically valid and maps beneath a configured `watch.path_mappings` entry.
    Mapped,
    /// Path is syntactically valid but outside every configured `watch.path_mappings` entry.
    Unmapped,
    /// Path violates normalization or traversal safety checks and must fail closed.
    InvalidPath(String),
}

/// Validates `sandbox_path` and checks whether it maps beneath any configured `watch.path_mappings`
/// without touching the host filesystem or claiming `Scanning`.
pub(crate) fn check_sandbox_mapping(
    watch: &CompiledWatchConfig,
    sandbox_path: &str,
) -> SandboxMappingCheck {
    match validate_sandbox_path(sandbox_path) {
        Err(RedactorError::FileRejected(reason)) => SandboxMappingCheck::InvalidPath(reason),
        Err(err) => SandboxMappingCheck::InvalidPath(err.to_string()),
        Ok(_) => match find_longest_mapping(watch, sandbox_path) {
            Some(_) => SandboxMappingCheck::Mapped,
            None => SandboxMappingCheck::Unmapped,
        },
    }
}

fn validate_sandbox_path(sandbox_path: &str) -> Result<Vec<&str>, RedactorError> {
    if sandbox_path.is_empty() {
        return Err(RedactorError::FileRejected(
            "sandbox path must not be empty".to_string(),
        ));
    }
    if sandbox_path.contains('\0') {
        return Err(RedactorError::FileRejected(
            "sandbox path contains NUL byte".to_string(),
        ));
    }
    if sandbox_path.ends_with('/') {
        return Err(RedactorError::FileRejected(format!(
            "sandbox path '{sandbox_path}' must reference a file without trailing '/'"
        )));
    }
    if sandbox_path.contains('\\') {
        return Err(RedactorError::FileRejected(format!(
            "sandbox path '{sandbox_path}' contains disallowed backslash"
        )));
    }

    let rest = if let Some(after_tilde) = sandbox_path.strip_prefix("~/") {
        after_tilde
    } else if let Some(after_root) = sandbox_path.strip_prefix('/') {
        after_root
    } else {
        return Err(RedactorError::FileRejected(format!(
            "sandbox path '{sandbox_path}' must be absolute ('/...') or home-folded ('~/...')"
        )));
    };

    let mut segments = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() {
            return Err(RedactorError::FileRejected(format!(
                "sandbox path '{sandbox_path}' is not normalized (empty segment)"
            )));
        }
        if seg == "." || seg == ".." {
            return Err(RedactorError::FileRejected(format!(
                "sandbox path '{sandbox_path}' contains disallowed traversal segment '{seg}'"
            )));
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err(RedactorError::FileRejected(
            "sandbox path must reference a file".to_string(),
        ));
    }
    Ok(segments)
}

fn find_longest_mapping<'a>(
    watch: &'a CompiledWatchConfig,
    sandbox_path: &'a str,
) -> Option<(&'a crate::config::PathMapping, &'a str)> {
    // watch.path_mappings is sorted longest sandbox_prefix first during compilation.
    for mapping in &watch.path_mappings {
        if mapping.sandbox_prefix == "/" {
            if let Some(relative) = sandbox_path.strip_prefix('/')
                && !relative.is_empty()
            {
                return Some((mapping, relative));
            }
            continue;
        }
        if let Some(rest) = sandbox_path.strip_prefix(&mapping.sandbox_prefix)
            && let Some(relative) = rest.strip_prefix('/')
            && !relative.is_empty()
        {
            return Some((mapping, relative));
        }
    }
    None
}

#[cfg(unix)]
fn retry_eintr(mut op: impl FnMut() -> libc::c_int) -> io::Result<OwnedFd> {
    loop {
        let fd = op();
        if fd >= 0 {
            // SAFETY: fd >= 0 returned by open/openat is a freshly opened, owned descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(unix)]
fn path_to_cstring(path: &Path) -> Result<CString, std::ffi::NulError> {
    CString::new(path.as_os_str().as_bytes())
}

#[cfg(unix)]
fn segment_to_cstring(seg: &str, sandbox_path: &str) -> Result<CString, RedactorError> {
    CString::new(seg.as_bytes()).map_err(|_| {
        RedactorError::FileRejected(format!("sandbox path '{sandbox_path}' contains NUL byte"))
    })
}

#[cfg(unix)]
fn classify_intermediate_openat_error(err: io::Error, target: &str) -> RedactorError {
    match err.raw_os_error() {
        Some(code) if code == libc::ELOOP => RedactorError::FileRejected(format!(
            "symlink component rejected while resolving '{target}'"
        )),
        Some(code) if code == libc::ENOTDIR => RedactorError::FileRejected(format!(
            "non-directory or symlink intermediate component while resolving '{target}'"
        )),
        _ => RedactorError::FileIo(format!(
            "failed to traverse directory component for '{target}': {err}"
        )),
    }
}

#[cfg(unix)]
fn classify_leaf_openat_error(err: io::Error, target: &str) -> RedactorError {
    match err.raw_os_error() {
        Some(code) if code == libc::ELOOP => RedactorError::FileRejected(format!(
            "symlink component rejected while opening '{target}'"
        )),
        Some(code) if code == libc::ENOTDIR || code == libc::ENXIO || code == libc::EOPNOTSUPP => {
            RedactorError::FileRejected(format!("target '{target}' is not a regular file"))
        }
        _ => RedactorError::FileIo(format!("failed to open '{target}' read-only: {err}")),
    }
}
