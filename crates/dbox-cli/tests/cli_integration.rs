use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::TempDir;

use dbox_cli::compose::{OpenHandsStackParams, render_openhands_compose};
use dbox_cli::credentials::{check_mode_0600, ensure_credentials};
use dbox_cli::error::{CliError, Result};
use dbox_cli::http_client::{HttpClient, HttpResponse, UreqHttpClient};
use dbox_cli::k8s::{generate_k8s_manifests, verify_k8s_admission};
use dbox_cli::lifecycle::{
    RollbackOptions, UpgradeOptions, collect_status, run_doctor, run_rollback, run_upgrade,
};
use dbox_cli::manifest::{ReleaseManifest, compute_sha256_hex};
use dbox_cli::openhands::{
    DetachOptions, GRIMSEL_EXTENSION_ID, GRIMSEL_SANDBOX_SPEC_ID, HealthWaitConfig,
    OpenHandsAttachOptions, OpenHandsCapabilityLevel, OpenHandsInstallOptions, detect_capabilities,
    run_openhands_attach, run_openhands_detach, run_openhands_install,
};
use dbox_cli::paseo::{
    PASEO_PLUGIN_ID, PaseoInstallOptions, PaseoPairingFile, install_runtime_bundle,
    run_paseo_detach, run_paseo_install, validate_runtime_bundle,
};
use dbox_cli::paths::HomeLayout;
use dbox_cli::state::{BackupSnapshot, OpenHandsAttachMode, OwnershipState};
use dbox_cli::sys::{CommandOutput, CommandRunner, RealCommandRunner, parse_semver};

fn fast_health() -> HealthWaitConfig {
    HealthWaitConfig {
        timeout: Duration::from_millis(250),
        poll_interval: Duration::from_millis(10),
    }
}

#[derive(Debug, Clone)]
struct RecordedCommand {
    program: String,
    args: Vec<String>,
}

type CmdHandler = Box<dyn Fn(&str, &[&str]) -> Option<Result<CommandOutput>> + Send + Sync>;

#[derive(Clone, Default)]
struct MockRunner {
    recorded: Arc<Mutex<Vec<RecordedCommand>>>,
    handlers: Arc<Mutex<Vec<CmdHandler>>>,
    delegate_tar: bool,
}

impl MockRunner {
    fn new() -> Self {
        Self {
            recorded: Arc::new(Mutex::new(Vec::new())),
            handlers: Arc::new(Mutex::new(Vec::new())),
            delegate_tar: true,
        }
    }

    fn push_handler<F>(&self, f: F)
    where
        F: Fn(&str, &[&str]) -> Option<Result<CommandOutput>> + Send + Sync + 'static,
    {
        self.handlers.lock().unwrap().push(Box::new(f));
    }

    fn commands(&self) -> Vec<RecordedCommand> {
        self.recorded.lock().unwrap().clone()
    }
}

impl CommandRunner for MockRunner {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        cwd: Option<&Path>,
    ) -> Result<CommandOutput> {
        self.recorded.lock().unwrap().push(RecordedCommand {
            program: program.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
        });

        // Delegate real `tar` operations so tarball extraction tests actually unpack archives.
        if self.delegate_tar && program == "tar" {
            return RealCommandRunner.run(program, args, env, cwd);
        }

        let handlers = self.handlers.lock().unwrap();
        for handler in handlers.iter().rev() {
            if let Some(res) = handler(program, args) {
                return res;
            }
        }

        match (program, args) {
            ("docker", ["info", ..]) => Ok(CommandOutput::ok("27.4.1\n")),
            ("docker", ["compose", "version", ..]) => Ok(CommandOutput::ok("2.31.0\n")),
            ("docker", ["compose", ..]) => Ok(CommandOutput::ok("ok\n")),
            ("docker", ["stop", ..]) => Ok(CommandOutput::ok("stopped\n")),
            ("docker", ["start", ..]) => Ok(CommandOutput::ok("started\n")),
            ("paseo", ["--version"]) => Ok(CommandOutput::ok("paseo 0.21.4\n")),
            ("paseo", ["plugin", "list"]) => Ok(CommandOutput::ok("grimsel\n")),
            ("paseo", ["plugin", ..]) => Ok(CommandOutput::ok("ok\n")),
            _ => Ok(CommandOutput::ok("")),
        }
    }

    fn command_exists(&self, _program: &str) -> bool {
        true
    }
}

type HttpCallLog = Arc<Mutex<Vec<(String, String, Option<Value>)>>>;

#[derive(Clone, Default)]
struct MockHttpClient {
    routes: Arc<Mutex<HashMap<(String, String), HttpResponse>>>,
    calls: HttpCallLog,
}

impl MockHttpClient {
    fn set(&self, method: &str, url: &str, status: u16, body: impl Into<String>) {
        self.routes.lock().unwrap().insert(
            (method.to_string(), url.to_string()),
            HttpResponse {
                status,
                body: body.into(),
            },
        );
    }

    fn calls(&self) -> Vec<(String, String, Option<Value>)> {
        self.calls.lock().unwrap().clone()
    }
}

impl HttpClient for MockHttpClient {
    fn get(&self, url: &str, _bearer: Option<&str>) -> Result<HttpResponse> {
        self.calls
            .lock()
            .unwrap()
            .push(("GET".into(), url.to_string(), None));
        if let Some(resp) = self
            .routes
            .lock()
            .unwrap()
            .get(&("GET".into(), url.to_string()))
            .cloned()
        {
            return Ok(resp);
        }
        Ok(HttpResponse {
            status: 404,
            body: "not found".into(),
        })
    }

    fn post_json(&self, url: &str, body: &Value, _bearer: Option<&str>) -> Result<HttpResponse> {
        self.calls
            .lock()
            .unwrap()
            .push(("POST".into(), url.to_string(), Some(body.clone())));
        if let Some(resp) = self
            .routes
            .lock()
            .unwrap()
            .get(&("POST".into(), url.to_string()))
            .cloned()
        {
            return Ok(resp);
        }
        Ok(HttpResponse {
            status: 201,
            body: "{}".into(),
        })
    }

    fn put_json(&self, url: &str, body: &Value, _bearer: Option<&str>) -> Result<HttpResponse> {
        self.calls
            .lock()
            .unwrap()
            .push(("PUT".into(), url.to_string(), Some(body.clone())));
        Ok(HttpResponse {
            status: 200,
            body: "{}".into(),
        })
    }

    fn delete(&self, url: &str, _bearer: Option<&str>) -> Result<HttpResponse> {
        self.calls
            .lock()
            .unwrap()
            .push(("DELETE".into(), url.to_string(), None));
        Ok(HttpResponse {
            status: 204,
            body: String::new(),
        })
    }

    fn download_bytes(&self, url: &str) -> Result<Vec<u8>> {
        Err(CliError::Http(format!(
            "unexpected download in mock: {url}"
        )))
    }
}

/// Real local HTTP/1.1 test server using `std::net::TcpListener` to exercise `UreqHttpClient`.
struct TinyHttpServer {
    base_url: String,
    requests: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl TinyHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str, &str) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let req_clone = Arc::clone(&requests);
        let handler = Arc::new(handler);

        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
                    continue;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();

                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err()
                        || line == "\r\n"
                        || line == "\n"
                        || line.is_empty()
                    {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                let mut body_buf = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body_buf);
                }
                let body_str = String::from_utf8_lossy(&body_buf).into_owned();
                req_clone
                    .lock()
                    .unwrap()
                    .push((method.clone(), path.clone(), body_str.clone()));

                let (status, resp_body) = handler(&method, &path, &body_str);
                let reason = match status {
                    200 => "OK",
                    201 => "Created",
                    204 => "No Content",
                    404 => "Not Found",
                    _ => "Status",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        Self {
            base_url: format!("http://127.0.0.1:{port}"),
            requests,
        }
    }

    fn requests(&self) -> Vec<(String, String, String)> {
        self.requests.lock().unwrap().clone()
    }
}

/// Helper to create a valid Grimsel Box runtime tarball matching `package_runtime.sh` layout
/// (`runtime-manifest.json` with `schema_version == 1`, `paseo_wrapper`, `strands_box_bin`, `config_dir`).
fn create_runtime_tarball(tmp: &Path, version: &str, schema_version: u32) -> PathBuf {
    let stage = tmp.join(format!("rt-src-{version}"));
    let launchers = stage.join("launchers");
    let bin_dir = stage.join("bin");
    let configs_dir = stage.join("configs");
    fs::create_dir_all(&launchers).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&configs_dir).unwrap();

    let wrapper_bytes = b"#!/usr/bin/env bash\nexec strands-box \"$@\"\n";
    let bin_bytes = b"#!/bin/sh\necho strands-box\n";
    fs::write(launchers.join("run-paseo-in-grimsel-box.sh"), wrapper_bytes).unwrap();
    fs::write(bin_dir.join("strands-box"), bin_bytes).unwrap();
    fs::write(configs_dir.join("claude.toml"), b"name = \"claude\"\n").unwrap();

    let manifest = json!({
        "schema_version": schema_version,
        "version": version,
        "os": "linux",
        "arch": "x86_64",
        "strands_box_bin": "bin/strands-box",
        "paseo_wrapper": "launchers/run-paseo-in-grimsel-box.sh",
        "config_dir": "configs",
        "provider_template_map": {
            "grimsel-claude": "claude",
            "grimsel-codex": "codex",
            "grimsel-opencode": "opencode"
        },
        "checksums": {
            "bin/strands-box": compute_sha256_hex(bin_bytes),
            "launchers/run-paseo-in-grimsel-box.sh": compute_sha256_hex(wrapper_bytes)
        }
    });
    fs::write(
        stage.join("runtime-manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let tarball = tmp.join(format!("grimsel-box-runtime-{version}.tar.gz"));
    let out = RealCommandRunner
        .run(
            "tar",
            &[
                "-czf",
                tarball.to_str().unwrap(),
                "-C",
                stage.to_str().unwrap(),
                ".",
            ],
            &[],
            None,
        )
        .unwrap();
    assert!(out.success(), "tar create failed: {}", out.stderr);
    tarball
}

// ---------------------------------------------------------------------------
// 1. Credentials generation & idempotent reuse (0600 perms, 64-hex randomness)
// ---------------------------------------------------------------------------

#[test]
fn credentials_generated_with_0600_and_idempotent_reuse() {
    let dir1 = TempDir::new().unwrap();
    let dir2 = TempDir::new().unwrap();
    let layout1 = HomeLayout::from_root(dir1.path());
    let layout2 = HomeLayout::from_root(dir2.path());

    let c1 = ensure_credentials(&layout1).unwrap();
    assert_eq!(c1.admin_token.len(), 64);
    assert!(c1.admin_token.bytes().all(|b| b.is_ascii_hexdigit()));
    let deleg_hex = c1
        .delegation_key
        .strip_prefix("k1=")
        .expect("delegation key must start with k1=");
    assert_eq!(deleg_hex.len(), 64);
    assert!(deleg_hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(check_mode_0600(&layout1.credentials_path()).unwrap());

    // Widen permissions artificially, then re-run ensure_credentials: must keep SAME secrets
    // and tighten permissions back to 0600!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            layout1.credentials_path(),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
    }
    let c1_again = ensure_credentials(&layout1).unwrap();
    assert_eq!(
        c1, c1_again,
        "existing credentials must never be overwritten"
    );
    assert!(check_mode_0600(&layout1.credentials_path()).unwrap());

    // Distinct home generates independent cryptographic tokens.
    let c2 = ensure_credentials(&layout2).unwrap();
    assert_ne!(c1.admin_token, c2.admin_token);
    assert_ne!(c1.delegation_key, c2.delegation_key);
}

// ---------------------------------------------------------------------------
// 2. Release manifest parsing & validation (including embedded manifest)
// ---------------------------------------------------------------------------

#[test]
fn embedded_release_manifest_validates_and_resolves_images() {
    let manifest = ReleaseManifest::load_embedded().unwrap();
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.registry, "ghcr.io/liusmycroft");
    assert_eq!(manifest.compatibility.paseo, ">=0.21.4");

    assert!(
        manifest
            .images
            .grimsel_server
            .resolved(false)
            .starts_with("ghcr.io/liusmycroft/grimsel-server:")
    );
    assert!(
        manifest
            .images
            .grimsel_web
            .resolved(false)
            .starts_with("ghcr.io/liusmycroft/grimsel-web:")
    );
    assert!(
        manifest
            .images
            .grimsel_analyzer_service
            .resolved(false)
            .starts_with("ghcr.io/liusmycroft/grimsel-analyzer-service:")
    );
    assert!(
        manifest
            .images
            .grimsel_docker_proxy
            .resolved(false)
            .starts_with("ghcr.io/liusmycroft/grimsel-docker-proxy:")
    );
    assert!(
        manifest
            .images
            .grimsel_box_openhands
            .resolved(false)
            .starts_with("ghcr.io/liusmycroft/grimsel-box-openhands:")
    );

    assert_eq!(
        manifest.images.grimsel_box_openhands.resolved(true),
        "grimsel-box-openhands:local"
    );

    let upgraded = manifest.with_version_override("v0.2.0");
    assert_eq!(upgraded.version, "0.2.0");
    assert_eq!(
        upgraded.images.grimsel_server.resolved(false),
        "ghcr.io/liusmycroft/grimsel-server:0.2.0"
    );

    // Reject unsupported schema_version.
    let mut bad_val: Value = serde_json::to_value(&manifest).unwrap();
    bad_val["schema_version"] = json!(99);
    let err = ReleaseManifest::parse_str(&bad_val.to_string()).unwrap_err();
    assert!(err.to_string().contains("schema_version"));

    // Reject malformed image digest.
    let mut bad_digest: Value = serde_json::to_value(&manifest).unwrap();
    bad_digest["images"]["grimsel_server"]["digest"] = json!("md5:notsha256");
    let err = ReleaseManifest::parse_str(&bad_digest.to_string()).unwrap_err();
    assert!(err.to_string().contains("sha256:"));
}

// ---------------------------------------------------------------------------
// 3. OpenHands Compose generation (no hardcoded tokens, STATE_FILE, ghcr, --local)
// ---------------------------------------------------------------------------

#[test]
fn openhands_compose_has_no_hardcoded_secrets_persistent_state_file_and_local_mode() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path());
    let creds = ensure_credentials(&layout).unwrap();
    layout.ensure_default_configs().unwrap();
    let manifest = ReleaseManifest::load_embedded().unwrap();

    let prod_yaml = render_openhands_compose(&OpenHandsStackParams {
        layout: &layout,
        manifest: &manifest,
        local_images: false,
        openhands_port: 3000,
        grimsel_port: 8080,
        gateway_port: 8000,
        analyzer_port: 8081,
        include_grimsel: true,
        openhands_state_dir: None,
        service_suffix: None,
    });

    // Zero hardcoded dev tokens OR literal secrets in YAML!
    assert!(!prod_yaml.contains("grimsel-dev-admin"));
    assert!(!prod_yaml.contains("grimsel-dev-delegation-key"));
    assert!(!prod_yaml.contains(&creds.admin_token));
    assert!(!prod_yaml.contains(&creds.delegation_key));
    assert!(prod_yaml.contains("../../credentials.env"));
    assert!(prod_yaml.contains("${DBOX_ADMIN_TOKEN:?Set DBOX_ADMIN_TOKEN in credentials.env}"));

    // Persistent proxy STATE_FILE + named volume!
    assert!(prod_yaml.contains("STATE_FILE: \"/var/lib/grimsel-docker-proxy/tokens.json\""));
    assert!(prod_yaml.contains("grimsel-docker-proxy-state:/var/lib/grimsel-docker-proxy"));
    assert!(prod_yaml.contains("grimsel-docker-proxy-state:"));

    // All 5 ghcr.io/liusmycroft/* images present!
    for img in [
        "ghcr.io/liusmycroft/grimsel-server:",
        "ghcr.io/liusmycroft/grimsel-web:",
        "ghcr.io/liusmycroft/grimsel-analyzer-service:",
        "ghcr.io/liusmycroft/grimsel-docker-proxy:",
        "ghcr.io/liusmycroft/grimsel-box-openhands",
    ] {
        assert!(
            prod_yaml.contains(img),
            "missing image {img} in compose YAML"
        );
    }
    assert!(prod_yaml.contains("grimsel-net:"));

    // `--local` tag mode switches all Grimsel images to `:local`.
    let local_yaml = render_openhands_compose(&OpenHandsStackParams {
        layout: &layout,
        manifest: &manifest,
        local_images: true,
        openhands_port: 3000,
        grimsel_port: 8080,
        gateway_port: 8000,
        analyzer_port: 8081,
        include_grimsel: true,
        openhands_state_dir: None,
        service_suffix: None,
    });
    assert!(local_yaml.contains("grimsel-server:local"));
    assert!(local_yaml.contains("grimsel-docker-proxy:local"));
    assert!(local_yaml.contains("AGENT_SERVER_IMAGE_REPOSITORY: \"grimsel-box-openhands\""));
    assert!(local_yaml.contains("AGENT_SERVER_IMAGE_TAG: \"local\""));
    assert!(!local_yaml.contains("ghcr.io/liusmycroft/"));
}

// ---------------------------------------------------------------------------
// 4. OpenHands capability detection (real mock HTTP servers for Levels A/B/C)
//    + Level A attach/detach + Level B + Level C parallel + --in-place backup/rollback
// ---------------------------------------------------------------------------

#[test]
fn openhands_attach_level_a_real_http_server_incremental_and_lossless_detach() {
    let srv = TinyHttpServer::start(|method, path, _body| match (method, path) {
        ("GET", "/v1/health") => (200, r#"{"ok":true}"#.into()),
        ("GET", "/v1/analyzer/health") => (200, r#"{"ok":true}"#.into()),
        ("GET", "/api/v1/sandbox-specs") => (200, r#"[]"#.into()),
        ("GET", "/api/v1/agent-profiles") => (200, r#"[{"id":"user-existing-profile"}]"#.into()),
        ("GET", "/api/v1/canvas-extensions") => (200, r#"[]"#.into()),
        ("POST", "/api/v1/sandbox-specs") => (201, r#"{"id":"grimsel-box-openhands"}"#.into()),
        ("POST", "/api/v1/agent-profiles") => (201, r#"{"ok":true}"#.into()),
        ("POST", "/api/v1/canvas-extensions") => (201, r#"{"ok":true}"#.into()),
        ("POST", p) if p.ends_with("/enable") => (200, r#"{"enabled":true}"#.into()),
        ("DELETE", _) => (204, String::new()),
        _ => (404, r#"{"error":"not found"}"#.into()),
    });

    let client = UreqHttpClient::new();
    let probe = detect_capabilities(&client, &srv.base_url).unwrap();
    assert_eq!(probe.level, OpenHandsCapabilityLevel::LevelA);

    // Run full Level A attach using the real HTTP server for OpenHands & a mock runner for Docker.
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path());
    let runner = MockRunner::new();
    let grimsel_port: u16 = srv.base_url.rsplit(':').next().unwrap().parse().unwrap();

    let report = run_openhands_attach(
        &layout,
        &runner,
        &client,
        &OpenHandsAttachOptions {
            url: Some(srv.base_url.clone()),
            grimsel_port,
            gateway_port: grimsel_port,
            analyzer_port: grimsel_port,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(report.mode, OpenHandsAttachMode::AttachLevelA);
    let reg = report.registration.unwrap();
    assert!(reg.sandbox_spec_registered);
    assert!(reg.extension_installed);
    assert_eq!(
        reg.registered_profiles,
        vec!["grimsel-claude", "grimsel-codex", "grimsel-opencode"]
    );

    // Verify state recorded exact Grimsel-owned IDs.
    let state = OwnershipState::load(&layout).unwrap();
    let oh = state.openhands.unwrap();
    assert_eq!(oh.sandbox_spec_id.as_deref(), Some(GRIMSEL_SANDBOX_SPEC_ID));
    assert_eq!(oh.extension_id.as_deref(), Some(GRIMSEL_EXTENSION_ID));
    assert_eq!(oh.profile_ids.len(), 3);

    // Detach removes ONLY Grimsel-owned resources (never `user-existing-profile`!).
    let detach = run_openhands_detach(
        &layout,
        &runner,
        &client,
        &DetachOptions {
            remove_grimsel: false,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(detach.detached);

    let deletes: Vec<String> = srv
        .requests()
        .into_iter()
        .filter(|(m, _, _)| m == "DELETE")
        .map(|(_, p, _)| p)
        .collect();
    assert!(deletes.iter().any(|p| p.ends_with("/grimsel-claude")));
    assert!(deletes.iter().any(|p| p.ends_with("/grimsel-codex")));
    assert!(deletes.iter().any(|p| p.ends_with("/grimsel-opencode")));
    assert!(deletes.iter().any(|p| p.ends_with("/grimsel")));
    assert!(
        deletes
            .iter()
            .any(|p| p.ends_with("/grimsel-box-openhands"))
    );
    assert!(!deletes.iter().any(|p| p.contains("user-existing-profile")));
}

#[test]
fn openhands_attach_level_b_and_level_c_detection_real_http_servers() {
    let srv_b = TinyHttpServer::start(|method, path, _body| match (method, path) {
        ("GET", "/api/v1/backends") => (200, r#"[{"id":"primary"}]"#.into()),
        _ => (404, r#"{}"#.into()),
    });
    let srv_c = TinyHttpServer::start(|method, path, _body| match (method, path) {
        ("GET", "/health") => (200, r#"{"status":"ok"}"#.into()),
        _ => (404, r#"{}"#.into()),
    });

    let client = UreqHttpClient::new();
    let probe_b = detect_capabilities(&client, &srv_b.base_url).unwrap();
    assert_eq!(probe_b.level, OpenHandsCapabilityLevel::LevelB);
    assert_eq!(
        probe_b.backends_endpoint.as_deref(),
        Some("/api/v1/backends")
    );

    let probe_c = detect_capabilities(&client, &srv_c.base_url).unwrap();
    assert_eq!(probe_c.level, OpenHandsCapabilityLevel::LevelC);
}

#[test]
fn openhands_attach_level_c_default_parallel_preserves_existing_instance() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path());
    let runner = MockRunner::new();
    let http = MockHttpClient::default();

    // Existing legacy OpenHands on :3000 (404 on capability APIs) + healthy Grimsel on :8080.
    http.set("GET", "http://127.0.0.1:8080/v1/health", 200, "ok");
    http.set("GET", "http://127.0.0.1:8081/v1/analyzer/health", 200, "ok");
    http.set("GET", "http://127.0.0.1:3000/health", 200, "ok");
    // Pre-populate health OK for parallel candidate ports.
    for p in 3001..3025 {
        http.set("GET", &format!("http://127.0.0.1:{p}/health"), 200, "ok");
    }

    let report = run_openhands_attach(
        &layout,
        &runner,
        &http,
        &OpenHandsAttachOptions {
            url: Some("http://127.0.0.1:3000".into()),
            in_place: false,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(report.mode, OpenHandsAttachMode::AttachLevelCParallel);
    assert_ne!(
        report.grimsel_openhands_url.as_deref(),
        Some("http://127.0.0.1:3000")
    );
    // Original container MUST NEVER be stopped in default parallel mode.
    assert!(
        !runner
            .commands()
            .iter()
            .any(|c| c.program == "docker" && c.args.first().map(String::as_str) == Some("stop"))
    );
}

#[test]
fn openhands_attach_level_c_inplace_backup_and_automatic_rollback_on_verification_failure() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path());
    let runner = MockRunner::new();
    let http = MockHttpClient::default();

    let inspect_json = json!([{
        "Id": "orig-oh-container-id-1234",
        "Name": "/openhands-app",
        "Config": {
            "Image": "ghcr.io/openhands/openhands:0.35.0",
            "Env": ["SANDBOX_USER_ID=0"],
            "Labels": {}
        },
        "HostConfig": {
            "Binds": ["/var/tmp/user-openhands-state:/.openhands"],
            "PortBindings": {"3000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "3000"}]}
        }
    }])
    .to_string();

    let inspect_clone = inspect_json.clone();
    runner.push_handler(move |prog, args| match (prog, args) {
        ("docker", ["ps", "-q", "--filter", _]) => {
            Some(Ok(CommandOutput::ok("orig-oh-container-id-1234\n")))
        }
        ("docker", ["inspect", _]) => Some(Ok(CommandOutput::ok(inspect_clone.clone()))),
        _ => None,
    });

    // Grimsel is healthy, BUT switched OpenHands `/health` fails -> MUST trigger automatic rollback!
    http.set("GET", "http://127.0.0.1:8080/v1/health", 200, "ok");
    http.set("GET", "http://127.0.0.1:8081/v1/analyzer/health", 200, "ok");
    http.set("GET", "http://127.0.0.1:3000/health", 503, "unhealthy");

    let err = run_openhands_attach(
        &layout,
        &runner,
        &http,
        &OpenHandsAttachOptions {
            url: Some("http://127.0.0.1:3000".into()),
            in_place: true,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap_err();

    match err {
        CliError::RollbackPerformed { restored_from, .. } => {
            let snap_raw = fs::read_to_string(&restored_from).unwrap();
            let snap: BackupSnapshot = serde_json::from_str(&snap_raw).unwrap();
            assert!(
                snap.rolled_back,
                "backup snapshot must record rolled_back=true"
            );
            assert_eq!(
                snap.inplace_container.as_ref().unwrap().container_id,
                "orig-oh-container-id-1234"
            );
            assert!(check_mode_0600(Path::new(&restored_from)).unwrap());
        }
        other => panic!("expected RollbackPerformed, got {other:?}"),
    }

    let cmds = runner.commands();
    // Must have stopped original, brought down failed Grimsel stack, and started original back!
    assert!(
        cmds.iter().any(|c| {
            c.program == "docker" && c.args == vec!["stop", "orig-oh-container-id-1234"]
        })
    );
    assert!(
        cmds.iter()
            .any(|c| { c.program == "docker" && c.args.iter().any(|a| a == "down") })
    );
    assert!(cmds.iter().any(|c| {
        c.program == "docker" && c.args == vec!["start", "orig-oh-container-id-1234"]
    }));

    // Now test happy path when `/health` succeeds -> preserves user state bind mount & records backup.
    http.set("GET", "http://127.0.0.1:3000/health", 200, "ok");
    let ok_report = run_openhands_attach(
        &layout,
        &runner,
        &http,
        &OpenHandsAttachOptions {
            url: Some("http://127.0.0.1:3000".into()),
            in_place: true,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ok_report.mode, OpenHandsAttachMode::AttachLevelCInPlace);
    assert!(ok_report.backup_file.unwrap().is_file());
    let compose_rendered =
        fs::read_to_string(layout.stack_compose_path("openhands-inplace")).unwrap();
    assert!(compose_rendered.contains("/var/tmp/user-openhands-state:/.openhands"));
}

#[test]
fn openhands_attach_kubernetes_generates_manifests_and_verifies_admission() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path());
    let creds = ensure_credentials(&layout).unwrap();
    let manifest = ReleaseManifest::load_embedded().unwrap();

    let files = generate_k8s_manifests(&layout, "grimsel-test", &manifest, false, &creds).unwrap();
    assert!(check_mode_0600(&files.secret_yaml).unwrap());
    let spec_yaml = fs::read_to_string(&files.sandbox_spec_yaml).unwrap();
    assert!(spec_yaml.contains("hostUsers: false"));
    assert!(spec_yaml.contains("procMount: Unmasked"));
    assert!(spec_yaml.contains("type: Unconfined"));
    assert!(spec_yaml.contains("ghcr.io/liusmycroft/grimsel-box-openhands:"));

    // Passing admission dry-run.
    let runner_ok = MockRunner::new();
    runner_ok.push_handler(|prog, args| {
        if prog == "kubectl" && args.contains(&"--dry-run=server") {
            let pod = json!({
                "spec": {
                    "hostUsers": false,
                    "containers": [{
                        "securityContext": {
                            "procMount": "Unmasked",
                            "seccompProfile": { "type": "Unconfined" }
                        }
                    }]
                }
            });
            return Some(Ok(CommandOutput::ok(pod.to_string())));
        }
        None
    });
    let report_ok =
        verify_k8s_admission(&runner_ok, "grimsel-test", &files.admission_probe_yaml).unwrap();
    assert!(report_ok.passed);
    assert!(report_ok.host_users_false_ok);
    assert!(report_ok.proc_mount_unmasked_ok);
    assert!(report_ok.seccomp_unconfined_ok);

    // Mutating webhook silently overriding seccompProfile to RuntimeDefault & dropping hostUsers.
    let runner_mutated = MockRunner::new();
    runner_mutated.push_handler(|prog, args| {
        if prog == "kubectl" && args.contains(&"--dry-run=server") {
            let pod = json!({
                "spec": {
                    "containers": [{
                        "securityContext": {
                            "procMount": "Default",
                            "seccompProfile": { "type": "RuntimeDefault" }
                        }
                    }]
                }
            });
            return Some(Ok(CommandOutput::ok(pod.to_string())));
        }
        None
    });
    let report_bad =
        verify_k8s_admission(&runner_mutated, "grimsel-test", &files.admission_probe_yaml).unwrap();
    assert!(!report_bad.passed);
    assert!(!report_bad.host_users_false_ok);
    assert!(!report_bad.proc_mount_unmasked_ok);
    assert!(!report_bad.seccomp_unconfined_ok);
    assert_eq!(report_bad.diagnostics.len(), 3);
}

// ---------------------------------------------------------------------------
// 5. Paseo runtime bundle extraction, runtime-manifest validation, atomic symlink,
//    paseo-pairing.json (0600), and NEVER invoking `paseo plugin require`
// ---------------------------------------------------------------------------

#[test]
fn paseo_install_extracts_runtime_switches_symlink_writes_0600_pairing_and_never_calls_require() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path().join("home"));
    let bundle_v1 = create_runtime_tarball(dir.path(), "0.1.0", 1);
    let bundle_v2 = create_runtime_tarball(dir.path(), "0.2.0", 1);
    let bad_schema_bundle = create_runtime_tarball(dir.path(), "0.9.0", 2);

    // Prepare fake local Paseo plugin directory.
    let plugin_dir = dir.path().join("paseo-plugin");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(plugin_dir.join("paseo-plugin.json"), r#"{"id":"grimsel"}"#).unwrap();

    let runner = MockRunner::new();
    let http = MockHttpClient::default();
    http.set("GET", "http://127.0.0.1:8080/v1/health", 200, "ok");
    http.set("GET", "http://127.0.0.1:8081/v1/analyzer/health", 200, "ok");

    // Reject outdated Paseo version < 0.21.4.
    let old_paseo_runner = MockRunner::new();
    old_paseo_runner.push_handler(|prog, args| {
        if prog == "paseo" && args == ["--version"] {
            return Some(Ok(CommandOutput::ok("paseo 0.21.3\n")));
        }
        None
    });
    let err = run_paseo_install(
        &layout,
        &old_paseo_runner,
        &http,
        &PaseoInstallOptions {
            runtime_bundle: Some(bundle_v1.clone()),
            plugin_source: Some(plugin_dir.clone()),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("0.21.4"));

    // Reject runtime bundle with invalid schema_version != 1.
    let manifest = ReleaseManifest::load_embedded().unwrap();
    let bad_err =
        install_runtime_bundle(&layout, &runner, &http, &manifest, Some(&bad_schema_bundle))
            .unwrap_err();
    assert!(bad_err.to_string().contains("schema_version"));

    // Happy path `grimsel paseo`.
    let report = run_paseo_install(
        &layout,
        &runner,
        &http,
        &PaseoInstallOptions {
            runtime_bundle: Some(bundle_v1),
            plugin_source: Some(plugin_dir),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(report.runtime_version, "0.1.0");
    assert_eq!(report.paseo_version, "0.21.4");
    assert!(report.plugin_installed);

    // Verify atomic `current` symlink points to `0.1.0`.
    let link_target = fs::read_link(layout.runtime_current_link()).unwrap();
    assert_eq!(link_target, PathBuf::from("0.1.0"));
    assert!(validate_runtime_bundle(&layout.runtime_current_link()).is_ok());

    // Verify `paseo-pairing.json` has mode 0600 and exact schema fields.
    assert!(check_mode_0600(&layout.paseo_pairing_path()).unwrap());
    let pairing_raw = fs::read_to_string(layout.paseo_pairing_path()).unwrap();
    let pairing: PaseoPairingFile = serde_json::from_str(&pairing_raw).unwrap();
    assert_eq!(pairing.schema_version, 1);
    assert_eq!(pairing.dbox_url, "http://127.0.0.1:8080");
    assert_eq!(pairing.web_console_url, "http://127.0.0.1:8000");
    assert_eq!(pairing.admin_token.len(), 64);
    assert!(Path::new(&pairing.runtime_manifest_path).is_file());
    assert!(Path::new(&pairing.wrapper_path).is_file());

    // Verify exact JSON field names expected by Paseo plugin auto-pairing.
    let pairing_json: Value = serde_json::from_str(&pairing_raw).unwrap();
    for key in [
        "schema_version",
        "dboxUrl",
        "webConsoleUrl",
        "adminToken",
        "runtimeManifestPath",
        "wrapperPath",
    ] {
        assert!(
            pairing_json.get(key).is_some(),
            "missing key `{key}` in paseo-pairing.json"
        );
    }

    // CRITICAL INVARIANT: `paseo plugin require` must NEVER be called!
    let cmds = runner.commands();
    assert!(
        cmds.iter().any(|c| {
            c.program == "paseo"
                && c.args.len() >= 2
                && c.args[0] == "plugin"
                && c.args[1] == "install"
        }),
        "expected `paseo plugin install`"
    );
    assert!(
        cmds.iter().any(|c| {
            c.program == "paseo"
                && c.args.len() >= 2
                && c.args[0] == "plugin"
                && c.args[1] == "reload"
        }),
        "expected `paseo plugin reload`"
    );
    assert!(
        !cmds
            .iter()
            .any(|c| c.program == "paseo" && c.args.iter().any(|a| a == "require")),
        "FORBIDDEN: `paseo plugin require` must NEVER be invoked!"
    );

    // Atomic symlink switch to v2.
    let rt2 = install_runtime_bundle(&layout, &runner, &http, &manifest, Some(&bundle_v2)).unwrap();
    assert_eq!(rt2.version, "0.2.0");
    assert_eq!(
        fs::read_link(layout.runtime_current_link()).unwrap(),
        PathBuf::from("0.2.0")
    );
}

// ---------------------------------------------------------------------------
// 6. Shared Grimsel state tracking, lossless detach, upgrade & rollback, status & doctor
// ---------------------------------------------------------------------------

#[test]
fn shared_grimsel_preserved_until_last_host_detached_with_remove_grimsel() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path().join("home"));
    let bundle = create_runtime_tarball(dir.path(), "0.1.0", 1);
    let plugin_dir = dir.path().join("paseo-plugin");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(plugin_dir.join("paseo-plugin.json"), r#"{"id":"grimsel"}"#).unwrap();

    let runner = MockRunner::new();
    let http = MockHttpClient::default();

    // Pick unused high ports so real port availability checks in `run_openhands_install` succeed.
    let p_oh = dbox_cli::sys::find_free_port(41000, &[]).unwrap();
    let p_grimsel = dbox_cli::sys::find_free_port(p_oh + 1, &[p_oh]).unwrap();
    let p_gw = dbox_cli::sys::find_free_port(p_grimsel + 1, &[p_oh, p_grimsel]).unwrap();
    let p_an = dbox_cli::sys::find_free_port(p_gw + 1, &[p_oh, p_grimsel, p_gw]).unwrap();

    http.set(
        "GET",
        &format!("http://127.0.0.1:{p_grimsel}/v1/health"),
        200,
        "ok",
    );
    http.set(
        "GET",
        &format!("http://127.0.0.1:{p_an}/v1/analyzer/health"),
        200,
        "ok",
    );
    http.set(
        "GET",
        &format!("http://127.0.0.1:{p_gw}/healthz"),
        200,
        "ok",
    );
    http.set("GET", &format!("http://127.0.0.1:{p_oh}/health"), 200, "ok");
    http.set(
        "GET",
        &format!("http://127.0.0.1:{p_oh}/api/v1/agent-profiles"),
        200,
        "[]",
    );
    http.set(
        "GET",
        &format!("http://127.0.0.1:{p_oh}/api/v1/canvas-extensions"),
        200,
        "[]",
    );

    // Step 1: Install turnkey OpenHands + Grimsel stack.
    let oh_report = run_openhands_install(
        &layout,
        &runner,
        &http,
        &OpenHandsInstallOptions {
            port: p_oh,
            grimsel_port: p_grimsel,
            gateway_port: p_gw,
            analyzer_port: p_an,
            no_open: true,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(oh_report.registration.registered_profiles.len(), 3);
    assert!(oh_report.registration.extension_installed);

    // Step 2: Install Paseo — reuses already-running Grimsel!
    let paseo_report = run_paseo_install(
        &layout,
        &runner,
        &http,
        &PaseoInstallOptions {
            grimsel_port: p_grimsel,
            gateway_port: p_gw,
            analyzer_port: p_an,
            runtime_bundle: Some(bundle.clone()),
            plugin_source: Some(plugin_dir.clone()),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        paseo_report.dbox_url,
        format!("http://127.0.0.1:{p_grimsel}")
    );

    // Verify status & doctor report both hosts healthy.
    let status = collect_status(&layout, &http).unwrap();
    assert!(status.grimsel.grimsel_healthy);
    assert!(status.openhands.as_ref().unwrap().healthy);
    assert!(status.paseo.as_ref().unwrap().runtime_valid);
    let doctor = run_doctor(&layout, &runner, &http).unwrap();
    assert!(doctor.healthy);

    // Step 3: Detach OpenHands while Paseo is still attached (even if --remove-grimsel is passed!).
    let oh_detach = run_openhands_detach(
        &layout,
        &runner,
        &http,
        &DetachOptions {
            remove_grimsel: true,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(oh_detach.detached);
    assert!(
        !oh_detach.grimsel_removed,
        "shared Grimsel MUST be preserved while Paseo is still attached"
    );
    assert!(oh_detach.grimsel_preserved_reason.is_some());

    let state_after_oh_detach = OwnershipState::load(&layout).unwrap();
    assert!(state_after_oh_detach.openhands.is_none());
    assert!(state_after_oh_detach.paseo.is_some());
    assert!(state_after_oh_detach.grimsel.is_some());

    // Step 4: Detach Paseo (now last host) WITHOUT --remove-grimsel -> Grimsel still preserved.
    let paseo_detach_keep = run_paseo_detach(
        &layout,
        &runner,
        &DetachOptions {
            remove_grimsel: false,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(paseo_detach_keep.detached);
    assert!(!paseo_detach_keep.grimsel_removed);
    assert!(!layout.paseo_pairing_path().exists());
    assert!(OwnershipState::load(&layout).unwrap().grimsel.is_some());

    // Step 5: Re-attach Paseo and detach WITH --remove-grimsel -> last host + --remove-grimsel tears down Grimsel!
    run_paseo_install(
        &layout,
        &runner,
        &http,
        &PaseoInstallOptions {
            grimsel_port: p_grimsel,
            gateway_port: p_gw,
            analyzer_port: p_an,
            runtime_bundle: Some(bundle),
            plugin_source: Some(plugin_dir),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();

    let paseo_detach_remove = run_paseo_detach(
        &layout,
        &runner,
        &DetachOptions {
            remove_grimsel: true,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(paseo_detach_remove.detached);
    assert!(
        paseo_detach_remove.grimsel_removed,
        "shared Grimsel must be removed when last host detaches with --remove-grimsel"
    );
    let final_state = OwnershipState::load(&layout).unwrap();
    assert!(final_state.grimsel.is_none());
    assert!(final_state.paseo.is_none());
    assert!(final_state.openhands.is_none());

    // Ensure `paseo plugin require` was NEVER invoked across the entire lifecycle.
    assert!(
        !runner
            .commands()
            .iter()
            .any(|c| c.program == "paseo" && c.args.iter().any(|a| a == "require"))
    );
    assert_eq!(PASEO_PLUGIN_ID, "grimsel");
    assert_eq!(parse_semver("v0.21.4-rc1"), Some((0, 21, 4)));
}

#[test]
fn upgrade_and_rollback_restore_version_compose_and_runtime_symlink() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path().join("home"));
    let bundle_v1 = create_runtime_tarball(dir.path(), "0.1.0", 1);
    let bundle_v2 = create_runtime_tarball(dir.path(), "0.2.0", 1);
    let plugin_dir = dir.path().join("paseo-plugin");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(plugin_dir.join("paseo-plugin.json"), r#"{"id":"grimsel"}"#).unwrap();

    let runner = MockRunner::new();
    let http = MockHttpClient::default();

    let p_grimsel = dbox_cli::sys::find_free_port(42000, &[]).unwrap();
    let p_gw = dbox_cli::sys::find_free_port(p_grimsel + 1, &[p_grimsel]).unwrap();
    let p_an = dbox_cli::sys::find_free_port(p_gw + 1, &[p_grimsel, p_gw]).unwrap();

    let p_oh = dbox_cli::sys::find_free_port(p_an + 1, &[p_grimsel, p_gw, p_an]).unwrap();
    http.set(
        "GET",
        &format!("http://127.0.0.1:{p_grimsel}/v1/health"),
        200,
        "ok",
    );
    http.set(
        "GET",
        &format!("http://127.0.0.1:{p_an}/v1/analyzer/health"),
        200,
        "ok",
    );
    http.set("GET", &format!("http://127.0.0.1:{p_oh}/health"), 200, "ok");

    run_openhands_install(
        &layout,
        &runner,
        &http,
        &OpenHandsInstallOptions {
            port: p_oh,
            grimsel_port: p_grimsel,
            gateway_port: p_gw,
            analyzer_port: p_an,
            no_open: true,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    run_paseo_install(
        &layout,
        &runner,
        &http,
        &PaseoInstallOptions {
            grimsel_port: p_grimsel,
            gateway_port: p_gw,
            analyzer_port: p_an,
            runtime_bundle: Some(bundle_v1),
            plugin_source: Some(plugin_dir),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();

    // Upgrade to 0.2.0.
    let up = run_upgrade(
        &layout,
        &runner,
        &http,
        &UpgradeOptions {
            version: Some("0.2.0".into()),
            runtime_bundle: Some(bundle_v2),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(up.from_version, "0.1.0");
    assert_eq!(up.to_version, "0.2.0");
    assert!(up.runtime_updated);
    assert_eq!(
        fs::read_link(layout.runtime_current_link()).unwrap(),
        PathBuf::from("0.2.0")
    );
    let upgraded_compose = fs::read_to_string(layout.stack_compose_path("openhands")).unwrap();
    assert!(upgraded_compose.contains("ghcr.io/liusmycroft/grimsel-server:0.2.0"));

    // Rollback to snapshot -> restores 0.1.0 compose & `current` symlink!
    let rb = run_rollback(
        &layout,
        &runner,
        &RollbackOptions {
            snapshot: Some(up.backup_id),
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(rb.restored_version, "0.1.0");
    assert_eq!(
        fs::read_link(layout.runtime_current_link()).unwrap(),
        PathBuf::from("0.1.0")
    );
    let restored_compose = fs::read_to_string(layout.stack_compose_path("openhands")).unwrap();
    assert!(restored_compose.contains("ghcr.io/liusmycroft/grimsel-server:0.1.0"));
}

#[test]
fn runtime_bundle_validation_rejects_symlinks_traversal_and_checksum_mismatch() {
    let dir = TempDir::new().unwrap();

    // 1. Path traversal in wrapper path.
    let bad_trav = dir.path().join("trav");
    fs::create_dir_all(&bad_trav).unwrap();
    fs::write(
        bad_trav.join("runtime-manifest.json"),
        json!({
            "schema_version": 1,
            "version": "0.1.0",
            "wrapper": "../escape.sh"
        })
        .to_string(),
    )
    .unwrap();
    let err = validate_runtime_bundle(&bad_trav).unwrap_err();
    assert!(err.to_string().contains("traversal"));

    // 2. Checksum mismatch.
    let bad_hash = dir.path().join("hash");
    fs::create_dir_all(bad_hash.join("wrappers")).unwrap();
    fs::write(
        bad_hash.join("wrappers/run-paseo-in-grimsel-box.sh"),
        b"#!/bin/sh\necho hi\n",
    )
    .unwrap();
    fs::write(
        bad_hash.join("runtime-manifest.json"),
        json!({
            "schema_version": 1,
            "version": "0.1.0",
            "wrapper": "wrappers/run-paseo-in-grimsel-box.sh",
            "checksums": {
                "wrappers/run-paseo-in-grimsel-box.sh": "0000000000000000000000000000000000000000000000000000000000000000"
            }
        })
        .to_string(),
    )
    .unwrap();
    let err = validate_runtime_bundle(&bad_hash).unwrap_err();
    assert!(err.to_string().contains("SHA-256"));

    // 3. Symlink binary rejected on Unix.
    #[cfg(unix)]
    {
        let bad_sym = dir.path().join("sym");
        fs::create_dir_all(bad_sym.join("wrappers")).unwrap();
        fs::create_dir_all(bad_sym.join("bin")).unwrap();
        fs::write(
            bad_sym.join("wrappers/run-paseo-in-grimsel-box.sh"),
            b"#!/bin/sh\n",
        )
        .unwrap();
        fs::write(bad_sym.join("bin/real"), b"#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink("real", bad_sym.join("bin/strands-box")).unwrap();
        fs::write(
            bad_sym.join("runtime-manifest.json"),
            json!({
                "schema_version": 1,
                "version": "0.1.0",
                "wrapper": "wrappers/run-paseo-in-grimsel-box.sh",
                "binaries": ["bin/strands-box"]
            })
            .to_string(),
        )
        .unwrap();
        let err = validate_runtime_bundle(&bad_sym).unwrap_err();
        assert!(err.to_string().contains("symlink"));
    }
}

#[test]
fn openhands_attach_level_b_creates_pairing_and_cleans_up_on_detach() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path());
    let runner = MockRunner::new();
    let http = MockHttpClient::default();

    http.set("GET", "http://127.0.0.1:8080/v1/health", 200, "ok");
    http.set("GET", "http://127.0.0.1:8081/v1/analyzer/health", 200, "ok");
    http.set("GET", "http://127.0.0.1:3000/api/v1/backends", 200, "[]");
    http.set(
        "POST",
        "http://127.0.0.1:3000/api/v1/backends",
        201,
        r#"{"ok":true}"#,
    );
    for p in 3010..3040 {
        http.set("GET", &format!("http://127.0.0.1:{p}/health"), 200, "ok");
    }

    let report = run_openhands_attach(
        &layout,
        &runner,
        &http,
        &OpenHandsAttachOptions {
            url: Some("http://127.0.0.1:3000".into()),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.mode, OpenHandsAttachMode::AttachLevelB);
    let pairing_path = report.pairing_file.unwrap();
    assert!(pairing_path.is_file());
    assert!(check_mode_0600(&pairing_path).unwrap());

    let detach = run_openhands_detach(
        &layout,
        &runner,
        &http,
        &DetachOptions {
            remove_grimsel: false,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(detach.detached);
    assert!(!pairing_path.exists());
    assert!(
        http.calls()
            .iter()
            .any(|(m, u, _)| m == "DELETE" && u.contains("/api/v1/backends/"))
    );
}

#[test]
fn binary_cli_smoke_dry_run_status_and_open_with_env_home_override() {
    let bin = env!("CARGO_BIN_EXE_grimsel");
    let dir = TempDir::new().unwrap();

    let out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .args(["openhands", "--local", "--dry-run", "--no-open"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "openhands --dry-run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.path().join("credentials.env").is_file());
    assert!(
        dir.path()
            .join("stacks/openhands/docker-compose.yml")
            .is_file()
    );

    let status_out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(
        status_json["home"].as_str(),
        Some(dir.path().to_str().unwrap())
    );

    let open_out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .args(["open", "--no-open"])
        .output()
        .unwrap();
    assert!(open_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&open_out.stdout).trim(),
        "http://127.0.0.1:8000"
    );
}

#[test]
fn embedded_plugins_materialize_without_any_network_download() {
    let inv = dbox_cli::embedded::inventory();
    assert!(
        inv.paseo_plugin.embedded && inv.paseo_plugin.bytes > 0,
        "Paseo plugin must be embedded in dbox-cli"
    );
    assert!(
        inv.openhands_extension.embedded && inv.openhands_extension.bytes > 0,
        "OpenHands Canvas Extension must be embedded in dbox-cli"
    );

    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path().join("home"));

    // 1. Embedded Paseo plugin materializes cleanly with zero HTTP calls.
    let paseo_dir = dbox_cli::embedded::materialize_embedded_paseo_plugin(&layout)
        .unwrap()
        .expect("embedded paseo plugin");
    assert!(paseo_dir.join("paseo-plugin.json").is_file());
    assert!(paseo_dir.join("shield.svg").is_file());
    assert!(paseo_dir.join("server/providers.ts").is_file());
    assert!(
        !paseo_dir.join("server/__tests__").exists(),
        "tests must be excluded from embedded plugin bundle"
    );

    // 2. Embedded OpenHands Canvas Extension materializes locally & serves via gateway.
    let oh_state = layout.openhands_state_dir();
    let ext =
        dbox_cli::embedded::materialize_embedded_openhands_extension(&layout, Some(&oh_state))
            .unwrap()
            .expect("embedded openhands extension");
    assert!(ext.unpacked_dir.join("canvas-extension.json").is_file());
    assert!(ext.unpacked_dir.join("extension.js").is_file());
    assert!(ext.unpacked_dir.join("icon.svg").is_file());
    assert!(ext.archive_path.is_file());
    assert!(
        oh_state
            .join("canvas-apps/grimsel/canvas-extension.json")
            .is_file()
    );
    assert_eq!(ext.archive_sha256.len(), 64);

    // 3. `run_paseo_install` with `plugin_source: None` installs the embedded plugin with ZERO HTTP downloads.
    let bundle = create_runtime_tarball(dir.path(), "0.1.0", 1);
    let runner = MockRunner::new();
    let http = MockHttpClient::default();
    http.set("GET", "http://127.0.0.1:8080/v1/health", 200, "ok");
    http.set("GET", "http://127.0.0.1:8081/v1/analyzer/health", 200, "ok");

    let report = run_paseo_install(
        &layout,
        &runner,
        &http,
        &PaseoInstallOptions {
            runtime_bundle: Some(bundle),
            plugin_source: None,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report.plugin_installed);
    assert!(
        !http.calls().iter().any(|(m, _, _)| m == "DOWNLOAD"),
        "Paseo plugin must be materialized from embedded bytes without network download"
    );

    // 4. When compiled with embedded Box runtime (`GRIMSEL_REQUIRE_EMBEDDED_ALL=1` or sibling build),
    //    `run_paseo_install` with BOTH `runtime_bundle: None` AND `plugin_source: None` succeeds with ZERO downloads!
    if dbox_cli::embedded::EMBEDDED_RUNTIME_TAR_GZ.is_some() {
        let dir2 = TempDir::new().unwrap();
        let layout2 = HomeLayout::from_root(dir2.path().join("home"));
        let runner2 = MockRunner::new();
        let http2 = MockHttpClient::default();
        http2.set("GET", "http://127.0.0.1:8080/v1/health", 200, "ok");
        http2.set("GET", "http://127.0.0.1:8081/v1/analyzer/health", 200, "ok");

        let report2 = run_paseo_install(
            &layout2,
            &runner2,
            &http2,
            &PaseoInstallOptions {
                runtime_bundle: None,
                plugin_source: None,
                health_wait: fast_health(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(report2.plugin_installed);
        assert!(report2.runtime_dir.join("runtime-manifest.json").is_file());
        assert!(report2.runtime_dir.join("bin/strands-box").is_file());
        assert!(
            report2
                .runtime_dir
                .join("launchers/run-paseo-in-grimsel-box.sh")
                .is_file()
        );
        assert!(
            !http2.calls().iter().any(|(m, _, _)| m == "DOWNLOAD"),
            "Self-contained CLI must perform ZERO downloads when installing Paseo"
        );
    }
}

#[test]
fn embedded_tar_extractor_rejects_symlinks_and_path_traversal() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn make_single_entry_tar_gz(name: &str, typeflag: u8, data: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        let sz = format!("{:011o}\0", data.len());
        h[124..136].copy_from_slice(sz.as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].fill(b' ');
        h[156] = typeflag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(chk.as_bytes());

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&h).unwrap();
        enc.write_all(data).unwrap();
        if !data.is_empty() && !data.len().is_multiple_of(512) {
            enc.write_all(&vec![0u8; 512 - (data.len() % 512)]).unwrap();
        }
        enc.write_all(&[0u8; 1024]).unwrap();
        enc.finish().unwrap()
    }

    let dir = TempDir::new().unwrap();
    let symlink_tar = make_single_entry_tar_gz("evil-link", b'2', b"");
    assert!(dbox_cli::embedded::extract_tar_gz_bytes(&symlink_tar, dir.path()).is_err());

    let traversal_tar = make_single_entry_tar_gz("../escape.txt", b'0', b"nope");
    assert!(dbox_cli::embedded::extract_tar_gz_bytes(&traversal_tar, dir.path()).is_err());
}

#[test]
fn openhands_level_a_uses_local_gateway_extension_url_when_embedded() {
    let srv = TinyHttpServer::start(|method, path, _body| match (method, path) {
        ("GET", "/v1/health") | ("GET", "/v1/analyzer/health") => (200, "ok".into()),
        ("GET", "/api/v1/agent-profiles")
        | ("GET", "/api/v1/sandbox-specs")
        | ("GET", "/api/v1/canvas-extensions") => (200, "[]".into()),
        ("POST", _) => (201, r#"{"ok":true}"#.into()),
        _ => (404, r#"{}"#.into()),
    });

    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path());
    let runner = MockRunner::new();
    let client = UreqHttpClient::new();
    let manifest = ReleaseManifest::load_embedded().unwrap();
    let ext = dbox_cli::embedded::materialize_embedded_openhands_extension(&layout, None)
        .unwrap()
        .expect("embedded openhands ext");

    let summary = dbox_cli::openhands::register_profiles_and_extension(
        &client,
        &srv.base_url,
        "http://127.0.0.1:8000",
        "http://127.0.0.1:8080",
        &manifest,
        false,
        true,
        Some(&ext),
    );
    assert!(summary.extension_installed);

    let ext_post = srv
        .requests()
        .into_iter()
        .find(|(m, p, _)| m == "POST" && p == "/api/v1/canvas-extensions")
        .expect("POST /api/v1/canvas-extensions");
    let body: Value = serde_json::from_str(&ext_post.2).unwrap();
    assert_eq!(
        body["source_url"].as_str(),
        Some("http://127.0.0.1:8000/extensions/grimsel.tar.gz")
    );
    assert_eq!(body["sha256"].as_str(), Some(ext.archive_sha256.as_str()));
    assert!(body["local_path"].as_str().is_some());
    let _ = runner;
}
