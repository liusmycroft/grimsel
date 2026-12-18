use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;

struct TarEntry {
    rel_path: String,
    data: Vec<u8>,
    mode: u32,
}

fn main() {
    println!("cargo:rerun-if-env-changed=GRIMSEL_EMBED_PASEO_PLUGIN_DIR");
    println!("cargo:rerun-if-env-changed=GRIMSEL_EMBED_OPENHANDS_EXT_DIR");
    println!("cargo:rerun-if-env-changed=GRIMSEL_EMBED_RUNTIME_DIR");
    println!("cargo:rerun-if-env-changed=GRIMSEL_EMBED_RUNTIME_TARBALL");
    println!("cargo:rerun-if-env-changed=GRIMSEL_REQUIRE_EMBEDDED_ALL");
    println!("cargo:rerun-if-env-changed=GRIMSEL_REQUIRE_EMBEDDED_RUNTIME");
    println!("cargo:rerun-if-env-changed=GRIMSEL_SKIP_EMBED_RUNTIME");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("grimsel root")
        .to_path_buf();
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));

    // Watch default deployment assets embedded by src/paths.rs.
    let deploy_server_dir = repo_root.join("deploy").join("dbox-server");
    for rel in ["registry.toml", "redactor.example.toml", "policies"] {
        let p = deploy_server_dir.join(rel);
        if p.exists() {
            println!("cargo:rerun-if-changed={}", p.display());
        }
    }

    let require_all = env_flag("GRIMSEL_REQUIRE_EMBEDDED_ALL");
    let require_runtime = require_all || env_flag("GRIMSEL_REQUIRE_EMBEDDED_RUNTIME");

    // 1. Embed Paseo plugin (always from plugins/paseo/ or override).
    let paseo_dir = env::var_os("GRIMSEL_EMBED_PASEO_PLUGIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("plugins").join("paseo"));
    let paseo_out = out_dir.join("embedded-paseo-plugin.tar.gz");
    let has_paseo = build_paseo_plugin_archive(&paseo_dir, &paseo_out);
    if require_all && !has_paseo {
        panic!(
            "GRIMSEL_REQUIRE_EMBEDDED_ALL=1 but Paseo plugin directory is missing required files at {}",
            paseo_dir.display()
        );
    }

    // 2. Embed OpenHands Canvas Extension (from plugins/openhands/dist/ or override).
    let oh_ext_dir = env::var_os("GRIMSEL_EMBED_OPENHANDS_EXT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("plugins").join("openhands").join("dist"));
    let oh_out = out_dir.join("embedded-openhands-extension.tar.gz");
    let has_oh = build_openhands_ext_archive(&oh_ext_dir, &oh_out);
    if require_all && !has_oh {
        panic!(
            "GRIMSEL_REQUIRE_EMBEDDED_ALL=1 but OpenHands Canvas Extension dist is missing at {} (run `npm run build` in plugins/openhands)",
            oh_ext_dir.display()
        );
    }

    // 3. Embed same-platform Grimsel Box Runtime bundle.
    let runtime_out = out_dir.join("embedded-box-runtime.tar.gz");
    let (has_runtime, runtime_source) = build_box_runtime_archive(&repo_root, &runtime_out);
    if require_runtime && !has_runtime {
        panic!(
            "GRIMSEL_REQUIRE_EMBEDDED_RUNTIME=1 (or GRIMSEL_REQUIRE_EMBEDDED_ALL=1) but no Grimsel Box Runtime bundle was found. Build `grimsel-box` release binaries or set GRIMSEL_EMBED_RUNTIME_DIR / GRIMSEL_EMBED_RUNTIME_TARBALL."
        );
    }

    let mut code = String::new();
    if has_paseo {
        code.push_str(
            "pub const EMBEDDED_PASEO_PLUGIN_TAR_GZ: Option<&[u8]> = Some(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/embedded-paseo-plugin.tar.gz\")));\n",
        );
    } else {
        code.push_str("pub const EMBEDDED_PASEO_PLUGIN_TAR_GZ: Option<&[u8]> = None;\n");
    }

    if has_oh {
        code.push_str(
            "pub const EMBEDDED_OPENHANDS_EXT_TAR_GZ: Option<&[u8]> = Some(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/embedded-openhands-extension.tar.gz\")));\n",
        );
    } else {
        code.push_str("pub const EMBEDDED_OPENHANDS_EXT_TAR_GZ: Option<&[u8]> = None;\n");
    }

    if has_runtime {
        code.push_str(
            "pub const EMBEDDED_RUNTIME_TAR_GZ: Option<&[u8]> = Some(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/embedded-box-runtime.tar.gz\")));\n",
        );
    } else {
        code.push_str("pub const EMBEDDED_RUNTIME_TAR_GZ: Option<&[u8]> = None;\n");
    }
    code.push_str(&format!(
        "pub const EMBEDDED_RUNTIME_SOURCE: &str = {:?};\n",
        runtime_source
    ));

    fs::write(out_dir.join("embedded_bundles.rs"), code).expect("write embedded_bundles.rs");
}

fn env_flag(name: &str) -> bool {
    matches!(
        env::var(name).ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

fn build_paseo_plugin_archive(paseo_dir: &Path, out_path: &Path) -> bool {
    println!("cargo:rerun-if-changed={}", paseo_dir.display());
    if !paseo_dir.join("paseo-plugin.json").is_file() {
        return false;
    }

    let mut entries = Vec::new();
    for top_file in [
        "paseo-plugin.json",
        "package.json",
        "shield.svg",
        "OVERVIEW.md",
        "index.client.tsx",
        "index.server.ts",
    ] {
        let p = paseo_dir.join(top_file);
        if p.is_file() {
            println!("cargo:rerun-if-changed={}", p.display());
            entries.push(read_tar_entry(&p, top_file, false));
        }
    }

    for sub in ["client", "server", "shared"] {
        let sub_dir = paseo_dir.join(sub);
        if sub_dir.is_dir() {
            collect_dir_entries(paseo_dir, &sub_dir, &mut entries, true);
        }
    }

    if entries.is_empty() {
        return false;
    }
    write_tar_gz(out_path, &mut entries);
    true
}

fn build_openhands_ext_archive(dist_dir: &Path, out_path: &Path) -> bool {
    println!("cargo:rerun-if-changed={}", dist_dir.display());
    if !dist_dir.join("canvas-extension.json").is_file()
        || !dist_dir.join("extension.js").is_file()
        || !dist_dir.join("icon.svg").is_file()
    {
        return false;
    }

    let mut entries = Vec::new();
    collect_dir_entries(dist_dir, dist_dir, &mut entries, false);
    if entries.is_empty() {
        return false;
    }
    write_tar_gz(out_path, &mut entries);
    true
}

fn build_box_runtime_archive(repo_root: &Path, out_path: &Path) -> (bool, String) {
    if env_flag("GRIMSEL_SKIP_EMBED_RUNTIME") {
        return (false, "skipped".to_string());
    }

    // Priority 1: explicit pre-packaged tarball
    if let Some(tb) = env::var_os("GRIMSEL_EMBED_RUNTIME_TARBALL") {
        let p = PathBuf::from(tb);
        println!("cargo:rerun-if-changed={}", p.display());
        if p.is_file() {
            fs::copy(&p, out_path).expect("copy GRIMSEL_EMBED_RUNTIME_TARBALL");
            return (true, "tarball-env".to_string());
        }
        panic!(
            "GRIMSEL_EMBED_RUNTIME_TARBALL does not exist: {}",
            p.display()
        );
    }

    // Priority 2: explicit pre-staged runtime directory (from package_runtime.sh)
    if let Some(dir) = env::var_os("GRIMSEL_EMBED_RUNTIME_DIR") {
        let p = PathBuf::from(dir);
        println!("cargo:rerun-if-changed={}", p.display());
        if !p.join("runtime-manifest.json").is_file() || !p.join("bin/strands-box").is_file() {
            panic!(
                "GRIMSEL_EMBED_RUNTIME_DIR missing runtime-manifest.json or bin/strands-box: {}",
                p.display()
            );
        }
        let mut entries = Vec::new();
        collect_dir_entries(&p, &p, &mut entries, false);
        write_tar_gz(out_path, &mut entries);
        return (true, "dir-env".to_string());
    }

    // Priority 3: auto-discover sibling ../grimsel-box compiled binaries (matching target OS/arch)
    let Some(parent) = repo_root.parent() else {
        return (false, "none".to_string());
    };
    let box_root = parent.join("grimsel-box");
    let paseo_deploy = box_root.join("deploy").join("paseo");
    let wrapper_src = paseo_deploy
        .join("wrappers")
        .join("run-paseo-in-grimsel-box.sh");
    let configs_src = paseo_deploy.join("configs");

    // Only auto-embed host-compiled sibling binaries when target matches host (not cross-compiling).
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let host_triple = env::var("HOST").unwrap_or_default();
    let target_triple = env::var("TARGET").unwrap_or_default();
    let is_native_build = host_triple == target_triple;

    let release_bin_dir = box_root.join("target").join("release");
    println!(
        "cargo:rerun-if-changed={}",
        release_bin_dir.join("strands-box").display()
    );
    println!("cargo:rerun-if-changed={}", wrapper_src.display());
    println!("cargo:rerun-if-changed={}", configs_src.display());

    // Never auto-embed unstripped `target/debug/strands-box` (~900 MB with DWARF info);
    // auto-discover only stripped/optimized `target/release` or explicit GRIMSEL_EMBED_RUNTIME_* env vars.
    if !is_native_build
        || !wrapper_src.is_file()
        || !configs_src.is_dir()
        || !release_bin_dir.join("strands-box").is_file()
    {
        return (false, "none".to_string());
    }
    let (bin_dir, source_label) = (release_bin_dir, "sibling-release");

    let mut entries = Vec::new();
    let sb = bin_dir.join("strands-box");
    println!("cargo:rerun-if-changed={}", sb.display());
    entries.push(read_tar_entry(&sb, "bin/strands-box", true));

    for helper in ["strands-box-contain-trampoline", "strands-box-sock-alias"] {
        let hp = bin_dir.join(helper);
        if hp.is_file() {
            println!("cargo:rerun-if-changed={}", hp.display());
            entries.push(read_tar_entry(&hp, &format!("bin/{helper}"), true));
        }
    }

    entries.push(read_tar_entry(
        &wrapper_src,
        "launchers/run-paseo-in-grimsel-box.sh",
        true,
    ));

    let mut config_files: Vec<PathBuf> = fs::read_dir(&configs_src)
        .expect("read grimsel-box/deploy/paseo/configs")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    config_files.sort();
    for cfg in config_files {
        println!("cargo:rerun-if-changed={}", cfg.display());
        let name = cfg
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 config name");
        entries.push(read_tar_entry(&cfg, &format!("configs/{name}"), false));
    }

    let manifest_os = match target_os.as_str() {
        "macos" => "darwin",
        other => other,
    };
    let manifest_arch = match target_arch.as_str() {
        "aarch64" => "arm64",
        other => other,
    };
    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let manifest_json = format!(
        r#"{{
  "schema_version": 1,
  "version": "{version}",
  "os": "{manifest_os}",
  "arch": "{manifest_arch}",
  "strands_box_bin": "bin/strands-box",
  "paseo_wrapper": "launchers/run-paseo-in-grimsel-box.sh",
  "config_dir": "configs",
  "provider_template_map": {{
    "grimsel-claude": "claude",
    "grimsel-codex": "codex",
    "grimsel-opencode": "opencode",
    "claude": "claude",
    "codex": "codex",
    "opencode": "opencode",
    "pi": "pi"
  }}
}}
"#
    );
    entries.push(TarEntry {
        rel_path: "runtime-manifest.json".to_string(),
        data: manifest_json.into_bytes(),
        mode: 0o644,
    });

    write_tar_gz(out_path, &mut entries);
    (true, source_label.to_string())
}

fn collect_dir_entries(base_dir: &Path, dir: &Path, out: &mut Vec<TarEntry>, skip_tests: bool) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut children: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    children.sort();

    for path in children {
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if matches!(name, "node_modules" | ".git" | ".DS_Store" | "target") {
            continue;
        }
        if skip_tests && (name == "__tests__" || name.contains(".test.")) {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_dir_entries(base_dir, &path, out, skip_tests);
        } else if meta.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            let rel = path
                .strip_prefix(base_dir)
                .expect("strip_prefix")
                .to_string_lossy()
                .replace('\\', "/");
            let is_exec = is_executable_file(&path, &meta);
            out.push(read_tar_entry(&path, &rel, is_exec));
        }
    }
}

fn is_executable_file(path: &Path, meta: &fs::Metadata) -> bool {
    if path.extension().and_then(|e| e.to_str()) == Some("sh") {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

fn read_tar_entry(path: &Path, rel_path: &str, force_exec: bool) -> TarEntry {
    let data = fs::read(path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let mode = if force_exec { 0o755 } else { 0o644 };
    TarEntry {
        rel_path: rel_path.to_string(),
        data,
        mode,
    }
}

fn write_tar_gz(out_path: &Path, entries: &mut [TarEntry]) {
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let file = fs::File::create(out_path)
        .unwrap_or_else(|e| panic!("failed to create {}: {e}", out_path.display()));
    let level = if env::var("PROFILE").as_deref() == Ok("release") {
        Compression::default()
    } else {
        Compression::fast()
    };
    let mut gz = GzEncoder::new(file, level);

    for entry in entries.iter() {
        write_ustar_entry(&mut gz, &entry.rel_path, &entry.data, entry.mode);
    }
    // Standard tar EOF: two 512-byte zero blocks.
    gz.write_all(&[0u8; 1024]).expect("write tar EOF");
    gz.finish().expect("finish gzip stream");
}

fn write_ustar_entry<W: Write>(w: &mut W, rel_path: &str, data: &[u8], mode: u32) {
    let path_bytes = rel_path.as_bytes();
    let (prefix, name) = match split_ustar_path(rel_path) {
        Some(pair) => pair,
        None => {
            // Emit GNU LongName ('L') header for paths > USTAR limits.
            let mut long_bytes = path_bytes.to_vec();
            long_bytes.push(0);
            let long_hdr = build_header("././@LongLink", "", b'L', 0o644, long_bytes.len() as u64);
            w.write_all(&long_hdr).expect("write longname header");
            w.write_all(&long_bytes).expect("write longname data");
            pad_512(w, long_bytes.len());
            let trunc = &rel_path[..rel_path.len().min(99)];
            ("", trunc)
        }
    };

    let hdr = build_header(name, prefix, b'0', mode, data.len() as u64);
    w.write_all(&hdr).expect("write tar header");
    w.write_all(data).expect("write tar file bytes");
    pad_512(w, data.len());
}

fn split_ustar_path(path: &str) -> Option<(&str, &str)> {
    if path.len() <= 100 {
        return Some(("", path));
    }
    for (idx, ch) in path.char_indices() {
        if ch == '/' && idx > 0 && idx <= 155 {
            let name = &path[idx + 1..];
            if !name.is_empty() && name.len() <= 100 {
                return Some((&path[..idx], name));
            }
        }
    }
    None
}

fn build_header(name: &str, prefix: &str, typeflag: u8, mode: u32, size: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    copy_str(&mut h[0..100], name);
    write_octal(&mut h[100..108], mode as u64);
    write_octal(&mut h[108..116], 0);
    write_octal(&mut h[116..124], 0);
    write_octal(&mut h[124..136], size);
    write_octal(&mut h[136..148], 0);
    // Checksum field filled with ASCII spaces during calculation.
    h[148..156].fill(b' ');
    h[156] = typeflag;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    copy_str(&mut h[345..500], prefix);

    let checksum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    let chk = format!("{checksum:06o}\0 ");
    h[148..156].copy_from_slice(chk.as_bytes());
    h
}

fn copy_str(dst: &mut [u8], s: &str) {
    let bytes = s.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
}

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let formatted = format!("{val:0width$o}", width = width);
    let bytes = formatted.as_bytes();
    let start = bytes.len().saturating_sub(width);
    let slice = &bytes[start..];
    dst[..slice.len()].copy_from_slice(slice);
    dst[dst.len() - 1] = 0;
}

fn pad_512<W: Write>(w: &mut W, len: usize) {
    let rem = len % 512;
    if rem != 0 {
        let pad = [0u8; 512];
        w.write_all(&pad[..512 - rem]).expect("write tar padding");
    }
}
