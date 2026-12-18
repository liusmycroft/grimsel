use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::symlink;
#[cfg(unix)]
use std::os::unix::net::UnixListener;

use dbox_redactor::{
    CompiledConfig, CursorStore, EvaluateMode, RedactorError, ReviewContext,
    read_local_file_snapshot, read_sandbox_snapshot, resolve_sandbox_path, sha256_hex,
    verify_sha256,
};
use tempfile::TempDir;

fn config_for_dir(host_dir: &Path, max_file_bytes: u64, reject_binary: bool) -> CompiledConfig {
    let toml = format!(
        r#"
[server]
url = "http://127.0.0.1:8080"
agent_id = "redactor"
workspace = "prod-service"

[watch]
path_mappings = [
  {{ sandbox_prefix = "/workspace/outbox", host_dir = "{}" }},
  {{ sandbox_prefix = "/workspace/outbox/special", host_dir = "{}" }}
]
include_globs = ["/workspace/outbox/**"]
max_file_bytes = {max_file_bytes}
reject_binary = {reject_binary}

[review]
allowed_conf_classes = ["secret:env"]

[filters]
builtin_presets = ["secrets-default"]
"#,
        host_dir.join("main").display(),
        host_dir.join("special").display()
    );
    CompiledConfig::from_toml_str(&toml).unwrap()
}

#[test]
fn longest_prefix_mapping_and_boundary_safety() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("main")).unwrap();
    fs::create_dir_all(dir.path().join("special")).unwrap();
    fs::write(dir.path().join("main/a.md"), b"main content").unwrap();
    fs::write(dir.path().join("special/b.md"), b"special content").unwrap();

    let cfg = config_for_dir(dir.path(), 1024, true);

    let snap_main = read_sandbox_snapshot(&cfg.watch, "/workspace/outbox/a.md").unwrap();
    assert_eq!(snap_main.bytes, b"main content");
    assert_eq!(snap_main.sha256, sha256_hex(b"main content"));

    let snap_special =
        read_sandbox_snapshot(&cfg.watch, "/workspace/outbox/special/b.md").unwrap();
    assert_eq!(snap_special.bytes, b"special content");

    // Prefix sibling `/workspace/outbox2` must NOT match `/workspace/outbox`.
    let sibling_err = read_sandbox_snapshot(&cfg.watch, "/workspace/outbox2/a.md")
        .expect_err("prefix boundary must be enforced");
    assert!(matches!(sibling_err, RedactorError::FileRejected(_)));
}

#[test]
fn rejects_path_traversal_and_non_normalized_paths() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("main")).unwrap();
    fs::write(dir.path().join("outside.txt"), b"outside").unwrap();

    let cfg = config_for_dir(dir.path(), 1024, true);

    let bad_paths = [
        "/workspace/outbox/../outside.txt",
        "/workspace/outbox/sub/../../outside.txt",
        "/workspace/outbox/./a.md",
        "/workspace/outbox//a.md",
        "/workspace/outbox/",
        "/workspace/outbox/bad\0file.md",
        "workspace/outbox/a.md",
        r"/workspace/outbox\..\outside.txt",
    ];
    for bad in bad_paths {
        let err = read_sandbox_snapshot(&cfg.watch, bad)
            .expect_err(&format!("must reject path '{bad}'"));
        assert!(
            matches!(err, RedactorError::FileRejected(_)),
            "expected FileRejected for '{bad}', got {err:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn rejects_symlink_file_and_intermediate_directory_escape() {
    let dir = TempDir::new().unwrap();
    let main_dir = dir.path().join("main");
    fs::create_dir_all(&main_dir).unwrap();
    fs::create_dir_all(dir.path().join("special")).unwrap();

    let outside_secret = dir.path().join("host_secret.txt");
    fs::write(&outside_secret, b"top secret outside host_dir").unwrap();

    let inside_target = main_dir.join("real.md");
    fs::write(&inside_target, b"real file inside").unwrap();

    // Symlink escaping outside host_dir
    symlink(&outside_secret, main_dir.join("escape_link.md")).unwrap();
    // Symlink staying inside host_dir (still rejected)
    symlink(&inside_target, main_dir.join("internal_link.md")).unwrap();
    // Intermediate directory symlink escaping outside host_dir
    let outside_dir = dir.path().join("outside_dir");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("leak.md"), b"leaked").unwrap();
    symlink(&outside_dir, main_dir.join("dir_link")).unwrap();

    // Nested intermediate directory symlink inside a real subdirectory (both outside and inside targets)
    let nested_parent = main_dir.join("real_sub");
    let nested_inside_target = main_dir.join("inside_target_dir");
    fs::create_dir_all(&nested_parent).unwrap();
    fs::create_dir_all(&nested_inside_target).unwrap();
    fs::write(nested_inside_target.join("nested.md"), b"inside nested").unwrap();
    symlink(&outside_dir, nested_parent.join("escape_nested")).unwrap();
    symlink(&nested_inside_target, nested_parent.join("internal_nested")).unwrap();

    // Legitimate nested file for positive control via multi-hop openat traversal
    let real_deep = nested_parent.join("deep");
    fs::create_dir_all(&real_deep).unwrap();
    fs::write(real_deep.join("ok.md"), b"nested regular file").unwrap();

    let cfg = config_for_dir(dir.path(), 1024, true);

    let ok_snap = read_sandbox_snapshot(&cfg.watch, "/workspace/outbox/real_sub/deep/ok.md")
        .expect("multi-hop regular directory openat traversal must succeed");
    assert_eq!(ok_snap.bytes, b"nested regular file");

    for path in [
        "/workspace/outbox/escape_link.md",
        "/workspace/outbox/internal_link.md",
        "/workspace/outbox/dir_link/leak.md",
        "/workspace/outbox/real_sub/escape_nested/leak.md",
        "/workspace/outbox/real_sub/internal_nested/nested.md",
        "/workspace/outbox/real.md/child.md",
        "/workspace/outbox/real_sub",
    ] {
        let err = read_sandbox_snapshot(&cfg.watch, path)
            .expect_err(&format!("must reject path '{path}'"));
        assert!(
            matches!(err, RedactorError::FileRejected(_)),
            "expected FileRejected for '{path}', got {err:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn rejects_fifo_named_pipe_and_unix_socket_without_blocking() {
    let dir = TempDir::new().unwrap();
    let main_dir = dir.path().join("main");
    fs::create_dir_all(&main_dir).unwrap();
    fs::create_dir_all(dir.path().join("special")).unwrap();

    // Create a real POSIX FIFO with NO writer attached; blocking open() would hang indefinitely.
    let fifo_path = main_dir.join("blocked.fifo");
    let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    // SAFETY: c_fifo is a valid NUL-terminated path for mkfifo.
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(
        rc,
        0,
        "mkfifo failed: {}",
        std::io::Error::last_os_error()
    );

    // Also create a Unix domain socket inside host_dir.
    let sock_path = main_dir.join("control.sock");
    let _listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let cfg = config_for_dir(dir.path(), 1024, true);

    let start = Instant::now();
    let fifo_err = read_sandbox_snapshot(&cfg.watch, "/workspace/outbox/blocked.fifo")
        .expect_err("FIFO must be rejected without blocking");
    let elapsed = start.elapsed();
    assert!(
        matches!(fifo_err, RedactorError::FileRejected(_)),
        "expected FileRejected for FIFO, got {fifo_err:?}"
    );
    assert!(
        elapsed < Duration::from_millis(100),
        "FIFO rejection took {elapsed:?}, expected < 100ms"
    );

    let start_resolve = Instant::now();
    let resolve_err = resolve_sandbox_path(&cfg.watch, "/workspace/outbox/blocked.fifo")
        .expect_err("resolve_sandbox_path must reject FIFO without blocking");
    assert!(matches!(resolve_err, RedactorError::FileRejected(_)));
    assert!(start_resolve.elapsed() < Duration::from_millis(100));

    let start_local = Instant::now();
    let local_err = read_local_file_snapshot(&fifo_path, 1024)
        .expect_err("read_local_file_snapshot must reject FIFO without blocking");
    assert!(matches!(local_err, RedactorError::FileRejected(_)));
    assert!(start_local.elapsed() < Duration::from_millis(100));

    let sock_err = read_sandbox_snapshot(&cfg.watch, "/workspace/outbox/control.sock")
        .expect_err("Unix socket must be rejected");
    assert!(
        matches!(sock_err, RedactorError::FileRejected(_)),
        "expected FileRejected for socket, got {sock_err:?}"
    );
}

#[test]
fn enforces_max_file_bytes_limit_and_sha256_verification() {
    let dir = TempDir::new().unwrap();
    let main_dir = dir.path().join("main");
    fs::create_dir_all(&main_dir).unwrap();
    fs::create_dir_all(dir.path().join("special")).unwrap();

    fs::write(main_dir.join("exact.txt"), vec![b'x'; 64]).unwrap();
    fs::write(main_dir.join("oversized.txt"), vec![b'x'; 65]).unwrap();

    let cfg = config_for_dir(dir.path(), 64, true);

    let exact = read_sandbox_snapshot(&cfg.watch, "/workspace/outbox/exact.txt").unwrap();
    assert_eq!(exact.bytes.len(), 64);
    verify_sha256(&exact.sha256, &exact.sha256.to_uppercase()).unwrap();

    let mismatch = verify_sha256(&exact.sha256, &"0".repeat(64))
        .expect_err("wrong sha256 must fail closed");
    assert!(matches!(mismatch, RedactorError::FileRejected(ref m) if m == "content sha256 mismatch"));

    let oversize = read_sandbox_snapshot(&cfg.watch, "/workspace/outbox/oversized.txt")
        .expect_err("file > max_file_bytes must fail closed");
    assert!(matches!(oversize, RedactorError::FileRejected(_)));
}

#[tokio::test]
async fn rejects_binary_nul_and_non_utf8_files_when_scanning_text() {
    let dir = TempDir::new().unwrap();
    let main_dir = dir.path().join("main");
    fs::create_dir_all(&main_dir).unwrap();
    fs::create_dir_all(dir.path().join("special")).unwrap();

    let cfg = config_for_dir(dir.path(), 1024, true);

    let bin_bytes = b"hello\0world";
    let ctx = ReviewContext {
        path: "/workspace/outbox/blob.bin".to_string(),
        workspace_id: "prod-service".to_string(),
        object_ref: "inode:1:1".to_string(),
        object_version: 1,
        content_sha256: sha256_hex(bin_bytes),
    };
    let nul_err = cfg
        .filters
        .evaluate_bytes(
            bin_bytes,
            &ctx.content_sha256,
            cfg.watch.reject_binary,
            &ctx,
            EvaluateMode::FailFast,
        )
        .await
        .expect_err("NUL bytes must be rejected when reject_binary=true");
    assert!(matches!(nul_err, RedactorError::FileRejected(_)));

    let invalid_utf8 = &[0xff, 0xfe, 0xfd];
    let ctx2 = ReviewContext {
        content_sha256: sha256_hex(invalid_utf8),
        ..ctx
    };
    let utf8_err = cfg
        .filters
        .evaluate_bytes(
            invalid_utf8,
            &ctx2.content_sha256,
            cfg.watch.reject_binary,
            &ctx2,
            EvaluateMode::FailFast,
        )
        .await
        .expect_err("invalid UTF-8 must be rejected");
    assert!(matches!(utf8_err, RedactorError::FileRejected(_)));
}

#[test]
fn cursor_store_persists_atomically_reloads_and_bounds_history() {
    let dir = TempDir::new().unwrap();
    let cursor_path = dir.path().join("nested/cursor.json");

    let mut store = CursorStore::load_with_capacity(Some(cursor_path.clone()), 3).unwrap();
    assert_eq!(store.last_completion_id(), 0);
    assert_eq!(store.processed_count(), 0);

    store.mark_processed(1, "inode:1:1", 1);
    store.mark_processed(2, "inode:1:2", 1);
    store.mark_processed(3, "inode:1:3", 1);
    store.mark_processed(4, "inode:1:1", 2); // evicts (inode:1:1, 1)
    store.persist().unwrap();

    // Reload from disk.
    let reloaded = CursorStore::load_with_capacity(Some(cursor_path.clone()), 3).unwrap();
    assert_eq!(reloaded.last_completion_id(), 4);
    assert_eq!(reloaded.processed_count(), 3);
    assert!(!reloaded.is_processed("inode:1:1", 1));
    assert!(reloaded.is_processed("inode:1:2", 1));
    assert!(reloaded.is_processed("inode:1:3", 1));
    assert!(reloaded.is_processed("inode:1:1", 2));

    // Corrupted cursor JSON fails closed.
    fs::write(&cursor_path, "{corrupt json").unwrap();
    assert!(matches!(
        CursorStore::load_or_default(Some(cursor_path)),
        Err(RedactorError::Cursor { .. })
    ));
}

#[test]
fn home_folded_prefix_mapping_isolation_and_traversal_defense() {
    let dir = TempDir::new().unwrap();
    let home_root = dir.path().join("home");
    let proj_outbox = dir.path().join("proj_outbox");
    let abs_root = dir.path().join("abs_root");
    fs::create_dir_all(&home_root).unwrap();
    fs::create_dir_all(&proj_outbox).unwrap();
    fs::create_dir_all(&abs_root).unwrap();

    fs::write(home_root.join("top.txt"), b"from home root").unwrap();
    fs::write(proj_outbox.join("report.md"), b"from proj outbox").unwrap();
    fs::write(abs_root.join("abs.txt"), b"from abs root").unwrap();

    let toml = format!(
        r#"
[server]
url = "http://127.0.0.1:8080"
agent_id = "redactor"
workspace = "prod-service"

[watch]
path_mappings = [
  {{ sandbox_prefix = "/", host_dir = "{}" }},
  {{ sandbox_prefix = "~", host_dir = "{}" }},
  {{ sandbox_prefix = "~/proj/outbox/", host_dir = "{}" }}
]
include_globs = ["~/**", "/**"]
max_file_bytes = 1024
reject_binary = true

[review]
allowed_conf_classes = ["secret:env"]

[filters]
builtin_presets = ["secrets-default"]
"#,
        abs_root.display(),
        home_root.display(),
        proj_outbox.display()
    );
    let cfg = CompiledConfig::from_toml_str(&toml).unwrap();

    // Longest-prefix match hits `~/proj/outbox` before `~`.
    let snap_proj = read_sandbox_snapshot(&cfg.watch, "~/proj/outbox/report.md").unwrap();
    assert_eq!(snap_proj.bytes, b"from proj outbox");

    // `~` mapping matches `~/top.txt` and never crosses into `/`.
    let snap_home = read_sandbox_snapshot(&cfg.watch, "~/top.txt").unwrap();
    assert_eq!(snap_home.bytes, b"from home root");

    // `/` mapping matches `/abs.txt` and never crosses into `~/`.
    let snap_abs = read_sandbox_snapshot(&cfg.watch, "/abs.txt").unwrap();
    assert_eq!(snap_abs.bytes, b"from abs root");

    // Invalid home-folded paths and traversals remain strictly rejected.
    for bad in [
        "~",
        "~/",
        "~alice/outbox/report.md",
        "~/proj/outbox/../top.txt",
        "~/proj/outbox/./report.md",
        "~/proj/outbox//report.md",
        "~/proj/outbox/",
        r"~/proj/outbox\report.md",
    ] {
        let err = read_sandbox_snapshot(&cfg.watch, bad)
            .expect_err(&format!("must reject invalid home-folded path '{bad}'"));
        assert!(matches!(err, RedactorError::FileRejected(_)));
    }

    // Invalid home-folded sandbox_prefix configs are rejected at compile time.
    for bad_prefix in ["~alice/outbox", "~/proj/../outbox", "~//proj", "~/proj/."] {
        let bad_toml = format!(
            r#"
[server]
url = "http://127.0.0.1:8080"
agent_id = "redactor"
workspace = "prod-service"
[watch]
path_mappings = [{{ sandbox_prefix = "{bad_prefix}", host_dir = "{}" }}]
include_globs = ["~/**"]
[review]
allowed_conf_classes = ["secret:env"]
[filters]
builtin_presets = ["secrets-default"]
"#,
            proj_outbox.display()
        );
        assert!(
            matches!(
                CompiledConfig::from_toml_str(&bad_toml),
                Err(RedactorError::Config(_))
            ),
            "expected config rejection for sandbox_prefix '{bad_prefix}'"
        );
    }
}
