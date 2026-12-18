//! Durable cursor persistence and bounded `(object_ref, object_version)` deduplication state.

use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use serde::{Deserialize, Serialize};

use crate::error::RedactorError;

/// Default maximum number of `(object_ref, object_version)` entries retained for deduplication.
pub const DEFAULT_MAX_PROCESSED_VERSIONS: usize = 4096;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Identifies a single reviewed object version.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessedVersion {
    /// Typed object identity (for example, `inode:123:456`).
    pub object_ref: String,
    /// Monotonic object version.
    pub object_version: u64,
}

/// Serializable cursor state stored in `server.cursor_file`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorState {
    /// Highest processed completion ID.
    #[serde(default)]
    pub last_completion_id: u64,
    /// Bounded FIFO list of already-processed `(object_ref, object_version)` pairs.
    #[serde(default)]
    pub processed_versions: Vec<ProcessedVersion>,
}

/// In-memory cursor store backed by optional atomic JSON file persistence.
#[derive(Debug, Clone)]
pub struct CursorStore {
    cursor_file: Option<PathBuf>,
    max_processed_versions: usize,
    last_completion_id: u64,
    order: VecDeque<ProcessedVersion>,
    index: HashSet<ProcessedVersion>,
}

impl CursorStore {
    /// Loads durable cursor state from `cursor_file` if it exists, or initializes an empty store.
    pub fn load_or_default(cursor_file: Option<PathBuf>) -> Result<Self, RedactorError> {
        Self::load_with_capacity(cursor_file, DEFAULT_MAX_PROCESSED_VERSIONS)
    }

    /// Loads durable cursor state with a custom maximum deduplication capacity.
    pub fn load_with_capacity(
        cursor_file: Option<PathBuf>,
        max_processed_versions: usize,
    ) -> Result<Self, RedactorError> {
        let cap = max_processed_versions.max(1);
        let state = match &cursor_file {
            Some(path) => read_cursor_file(path)?,
            None => CursorState::default(),
        };
        let mut store = Self {
            cursor_file,
            max_processed_versions: cap,
            last_completion_id: state.last_completion_id,
            order: VecDeque::with_capacity(state.processed_versions.len().min(cap)),
            index: HashSet::with_capacity(state.processed_versions.len().min(cap)),
        };
        for item in state.processed_versions {
            store.insert_processed_in_memory(item);
        }
        Ok(store)
    }

    /// Reads cursor state without creating or modifying files (for `status` inspection).
    pub fn read_snapshot(cursor_file: Option<&Path>) -> Result<CursorState, RedactorError> {
        match cursor_file {
            Some(path) => read_cursor_file(path),
            None => Ok(CursorState::default()),
        }
    }

    /// Returns the configured cursor file path, if any.
    pub fn cursor_file(&self) -> Option<&Path> {
        self.cursor_file.as_deref()
    }

    /// Returns the highest persisted completion ID.
    pub fn last_completion_id(&self) -> u64 {
        self.last_completion_id
    }

    /// Returns the number of tracked `(object_ref, object_version)` entries.
    pub fn processed_count(&self) -> usize {
        self.order.len()
    }

    /// Returns `true` if `(object_ref, object_version)` has already been processed.
    pub fn is_processed(&self, object_ref: &str, object_version: u64) -> bool {
        let probe = ProcessedVersion {
            object_ref: object_ref.to_string(),
            object_version,
        };
        self.index.contains(&probe)
    }

    /// Advances `last_completion_id` monotonically without recording an object version.
    pub fn advance_completion_id(&mut self, completion_id: u64) {
        if completion_id > self.last_completion_id {
            self.last_completion_id = completion_id;
        }
    }

    /// Records `(object_ref, object_version)` as processed and advances `last_completion_id`.
    pub fn mark_processed(
        &mut self,
        completion_id: u64,
        object_ref: impl Into<String>,
        object_version: u64,
    ) {
        self.advance_completion_id(completion_id);
        self.insert_processed_in_memory(ProcessedVersion {
            object_ref: object_ref.into(),
            object_version,
        });
    }

    /// Returns a serializable snapshot of current cursor state.
    pub fn snapshot(&self) -> CursorState {
        CursorState {
            last_completion_id: self.last_completion_id,
            processed_versions: self.order.iter().cloned().collect(),
        }
    }

    /// Atomically persists the current cursor state to `cursor_file` (temp file + `sync_all` + rename).
    /// No-op when `cursor_file` is `None`.
    pub fn persist(&self) -> Result<(), RedactorError> {
        let Some(ref target_path) = self.cursor_file else {
            return Ok(());
        };
        let parent = target_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|err| RedactorError::Cursor {
            path: target_path.clone(),
            message: format!(
                "failed to create cursor directory '{}': {err}",
                parent.display()
            ),
        })?;

        let serialized = serde_json::to_vec_pretty(&self.snapshot()).map_err(|err| {
            RedactorError::Cursor {
                path: target_path.clone(),
                message: format!("failed to serialize cursor state: {err}"),
            }
        })?;

        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = target_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("redactor-cursor.json");
        let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

        let write_result = (|| -> Result<(), std::io::Error> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600);

            let mut file = opts.open(&tmp_path)?;
            file.write_all(&serialized)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, target_path)?;
            sync_parent_dir(parent)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(RedactorError::Cursor {
                path: target_path.clone(),
                message: format!("failed to persist cursor file atomically: {err}"),
            });
        }

        Ok(())
    }

    fn insert_processed_in_memory(&mut self, item: ProcessedVersion) {
        if self.index.contains(&item) {
            return;
        }
        while self.order.len() >= self.max_processed_versions {
            if let Some(evicted) = self.order.pop_front() {
                self.index.remove(&evicted);
            }
        }
        self.index.insert(item.clone());
        self.order.push_back(item);
    }
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> std::io::Result<()> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)?;
    dir.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) -> std::io::Result<()> {
    Ok(())
}

fn read_cursor_file(path: &Path) -> Result<CursorState, RedactorError> {
    match fs::read_to_string(path) {
        Ok(contents) => serde_json::from_str(&contents).map_err(|err| RedactorError::Cursor {
            path: path.to_path_buf(),
            message: format!("corrupted cursor JSON: {err}"),
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(CursorState::default()),
        Err(err) => Err(RedactorError::Cursor {
            path: path.to_path_buf(),
            message: format!("failed to read cursor file: {err}"),
        }),
    }
}
