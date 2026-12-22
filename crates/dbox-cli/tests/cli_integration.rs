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

use dbox_cli::compose::{OpenHandsStackParams, render_grimsel_compose, render_openhands_compose};
use dbox_cli::credentials::{ADMIN_KEY_PREFIX, check_mode_0600, ensure_credentials};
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
use dbox_cli::paths::{
    DEFAULT_POLICY_FILES, DEFAULT_REGISTRY_TOML, HomeLayout, StarterPackMetadata,
    compute_starter_pack_combined_sha256,
};
use dbox_cli::state::{
    BackupSnapshot, GrimselState, OpenHandsAttachMode, OpenHandsState, OwnershipState, PaseoState,
};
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
        if let Some(resp) = self
            .routes
            .lock()
            .unwrap()
            .get(&("PUT".into(), url.to_string()))
            .cloned()
        {
            return Ok(resp);
        }
        Ok(HttpResponse {
            status: 200,
            body: "{}".into(),
        })
    }

    fn patch_json(&self, url: &str, body: &Value, _bearer: Option<&str>) -> Result<HttpResponse> {
        self.calls
            .lock()
            .unwrap()
            .push(("PATCH".into(), url.to_string(), Some(body.clone())));
        if let Some(resp) = self
            .routes
            .lock()
            .unwrap()
            .get(&("PATCH".into(), url.to_string()))
            .cloned()
        {
            return Ok(resp);
        }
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
        Self::start_with_auth(move |method, path, _auth, body| handler(method, path, body))
    }

    fn start_with_auth<F>(handler: F) -> Self
    where
        F: Fn(&str, &str, Option<&str>, &str) -> (u16, String) + Send + Sync + 'static,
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
                let mut auth_header: Option<String> = None;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err()
                        || line == "\r\n"
                        || line == "\n"
                        || line.is_empty()
                    {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("authorization") {
                            auth_header = Some(v.trim().to_string());
                        }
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

                let (status, resp_body) =
                    handler(&method, &path, auth_header.as_deref(), &body_str);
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
    let admin_hex = c1
        .admin_token
        .strip_prefix(ADMIN_KEY_PREFIX)
        .expect("admin key must start with ADMIN_KEY_PREFIX");
    assert_eq!(admin_hex.len(), 64);
    assert!(admin_hex.bytes().all(|b| b.is_ascii_hexdigit()));
    let env_raw = fs::read_to_string(layout1.credentials_path()).unwrap();
    assert!(env_raw.contains(&format!("GRIMSEL_ADMIN_KEY={ADMIN_KEY_PREFIX}")));
    assert!(env_raw.contains(&format!(
        "GRIMSEL_ANALYZER_API_TOKEN={}",
        c1.effective_analyzer_api_token()
    )));
    assert!(!env_raw.contains("DBOX_NODE_TOKEN"));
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
    assert!(prod_yaml.contains("GRIMSEL_ADMIN_KEY"));
    assert!(prod_yaml.contains("--registry"));
    assert!(prod_yaml.contains("/etc/dbox/registry.toml"));
    assert!(prod_yaml.contains("--policy-dir"));
    assert!(prod_yaml.contains("/etc/dbox/policies"));
    assert!(!prod_yaml.contains("--grimsel-key"));
    assert!(prod_yaml.contains("GRIMSEL_ANALYZER_API_TOKEN"));
    assert!(prod_yaml.contains("container_name: \"grimsel-docker-proxy\""));
    assert!(prod_yaml.contains("GRIMSEL_ADMIN_URL: \"http://dbox-server:8080\""));
    assert!(prod_yaml.contains("GRIMSEL_AGENT_URL: \"http://dbox-server:8080\""));
    assert!(!prod_yaml.contains("host.docker.internal"));
    assert!(!prod_yaml.contains("DBOX_NODE_TOKEN"));
    assert!(!prod_yaml.contains("--node-token"));
    assert!(!prod_yaml.contains("--ifc-config"));
    assert!(layout.registry_path().is_file());
    assert!(
        layout
            .policies_dir()
            .join("00-global-guardrails.dw")
            .is_file()
    );
    assert!(layout.policies_dir().join("12-role-redactor.dw").is_file());
    assert!(layout.policies_dir().join("13-role-deliverer.dw").is_file());
    assert!(layout.redactor_config_path().is_file());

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

    // Loopback host PDP URL without explicit --sandbox-grimsel-url must fail closed so a
    // separately networked Level A sandbox never silently receives `127.0.0.1`.
    let loopback_err = run_openhands_attach(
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
    .unwrap_err();
    assert!(
        loopback_err.to_string().contains("--sandbox-grimsel-url"),
        "expected container reachability error, got: {loopback_err}"
    );

    let report = run_openhands_attach(
        &layout,
        &runner,
        &client,
        &OpenHandsAttachOptions {
            url: Some(srv.base_url.clone()),
            sandbox_grimsel_url: Some("http://dbox-server:8080".into()),
            grimsel_port,
            gateway_port: grimsel_port,
            analyzer_port: grimsel_port,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(report.mode, OpenHandsAttachMode::AttachLevelA);
    assert_eq!(
        report.sandbox_pdp_url.as_deref(),
        Some("http://dbox-server:8080")
    );
    // Verify the Sandbox Spec received the container-reachable URL, NOT host loopback!
    let spec_post = srv
        .requests
        .lock()
        .unwrap()
        .iter()
        .find(|(m, p, _)| m == "POST" && p == "/api/v1/sandbox-specs")
        .map(|(_, _, b)| b.clone())
        .expect("sandbox spec POST must have been sent");
    let spec_json: Value = serde_json::from_str(&spec_post).unwrap();
    assert_eq!(spec_json["env"]["GRIMSEL_URL"], "http://dbox-server:8080");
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
    let secret_yaml = fs::read_to_string(&files.secret_yaml).unwrap();
    assert!(secret_yaml.contains("GRIMSEL_ADMIN_KEY:"));
    assert!(secret_yaml.contains("GRIMSEL_ANALYZER_API_TOKEN:"));
    assert!(secret_yaml.contains("agent-key: \"\""));
    assert!(!secret_yaml.contains("REPLACE_WITH_MINTED_AGENT_KEY"));
    assert!(!secret_yaml.contains("DBOX_NODE_TOKEN"));
    let grimsel_yaml = fs::read_to_string(&files.grimsel_yaml).unwrap();
    assert!(grimsel_yaml.contains("--registry"));
    assert!(grimsel_yaml.contains("/etc/dbox/registry.toml"));
    assert!(grimsel_yaml.contains("--policy-dir"));
    assert!(grimsel_yaml.contains("/etc/dbox/policies"));
    assert!(!grimsel_yaml.contains("--grimsel-key"));
    assert!(grimsel_yaml.contains("kind: PersistentVolumeClaim"));
    assert!(grimsel_yaml.contains("name: grimsel-data-pvc"));
    assert!(grimsel_yaml.contains("name: analyzer-data-pvc"));
    assert!(grimsel_yaml.contains("name: grimsel-gateway"));
    assert!(grimsel_yaml.contains("name: grimsel-gateway-nginx"));
    assert!(grimsel_yaml.contains("GRIMSEL_CORS_ALLOW_ORIGINS"));
    assert!(!grimsel_yaml.contains("emptyDir: {}"));
    assert!(!grimsel_yaml.contains("DBOX_NODE_TOKEN"));
    let spec_yaml = fs::read_to_string(&files.sandbox_spec_yaml).unwrap();
    assert!(spec_yaml.contains("GRIMSEL_AGENT_KEY"));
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
    assert!(pairing.admin_token.starts_with(ADMIN_KEY_PREFIX));
    assert_eq!(
        pairing.admin_key.as_deref(),
        Some(pairing.admin_token.as_str())
    );
    assert!(Path::new(&pairing.runtime_manifest_path).is_file());
    assert!(Path::new(&pairing.wrapper_path).is_file());

    // Verify exact JSON field names expected by Paseo plugin auto-pairing.
    let pairing_json: Value = serde_json::from_str(&pairing_raw).unwrap();
    for key in [
        "schema_version",
        "dboxUrl",
        "webConsoleUrl",
        "adminKey",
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

#[test]
fn ureq_http_client_patch_json_and_governance_toggle_over_real_tcp() {
    let srv = TinyHttpServer::start(|method, path, body| match (method, path) {
        ("PATCH", "/v1/policies/documents/10-role-coder/enabled") => {
            let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let enabled = parsed["enabled"].as_bool().unwrap_or(false);
            (
                200,
                serde_json::json!({
                    "document": {
                        "id": "10-role-coder",
                        "layer": "role",
                        "description": "Coder policy",
                        "enabled": enabled,
                        "priority": 10,
                        "rule_count": 1,
                        "policy_hash": "abcd1234",
                        "version": 2,
                        "updated_at_ns": 1700000000000000000i64,
                        "bindings": { "roles": ["coder"], "workspaces": [], "resource_tags": [] },
                        "source": "@id(\"coder_ok\") permit (principal, action, resource);",
                        "rules": [{ "id": "coder_ok", "revision": "1" }]
                    },
                    "generation": 9,
                    "policy_hash": "abcd1234",
                    "total_rule_count": 4,
                    "stable_ids": true,
                    "replayed_events": 0,
                    "warnings": []
                })
                .to_string(),
            )
        }
        _ => (
            404,
            r#"{"error":{"code":"NOT_FOUND","message":"missing"}}"#.into(),
        ),
    });

    let client = UreqHttpClient::new();
    let target = dbox_cli::governance::GovernanceTarget {
        base_url: srv.base_url.clone(),
        admin_token: Some("test-admin-tok".into()),
    };

    let resp = dbox_cli::governance::policy_toggle(
        &client,
        &target,
        &dbox_cli::governance::PolicyToggleOptions {
            doc_id: "10-role-coder".into(),
            enabled: false,
            expected_generation: Some(8),
            author: Some("ops".into()),
            comment: Some("pause".into()),
        },
    )
    .expect("PATCH toggle over real HTTP should succeed");
    assert_eq!(resp.generation, 9);
    assert!(!resp.document.enabled);

    let reqs = srv.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].0, "PATCH");
    assert_eq!(reqs[0].1, "/v1/policies/documents/10-role-coder/enabled");
    let req_body: Value = serde_json::from_str(&reqs[0].2).unwrap();
    assert_eq!(req_body["enabled"], false);
    assert_eq!(req_body["expected_generation"], 8);
    assert_eq!(req_body["comment"], "pause");
}

#[test]
fn legacy_credentials_env_migrates_cleanly_without_losing_keys_or_generating_node_token() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path());
    layout.ensure_root().unwrap();

    // Seed legacy credentials.env containing DBOX_ADMIN_TOKEN + DBOX_DELEGATION_KEY.
    fs::write(
        layout.credentials_path(),
        "DBOX_ADMIN_TOKEN=legacy-admin-secret\nDBOX_DELEGATION_KEY=k1=legacy-deleg-secret\n",
    )
    .unwrap();

    let loaded = ensure_credentials(&layout).unwrap();
    assert_eq!(loaded.admin_key(), "legacy-admin-secret");
    assert_eq!(loaded.delegation_key, "k1=legacy-deleg-secret");
    assert_eq!(
        dbox_cli::credentials::load_admin_key(&layout).as_deref(),
        Some("legacy-admin-secret")
    );
    assert!(check_mode_0600(&layout.credentials_path()).unwrap());

    // Partial legacy file (missing delegation key) preserves admin key and writes GRIMSEL_ADMIN_KEY.
    let dir2 = TempDir::new().unwrap();
    let layout2 = HomeLayout::from_root(dir2.path());
    layout2.ensure_root().unwrap();
    fs::write(
        layout2.credentials_path(),
        "DBOX_ADMIN_TOKEN=legacy-keep-me\n",
    )
    .unwrap();
    let upgraded = ensure_credentials(&layout2).unwrap();
    assert_eq!(upgraded.admin_key(), "legacy-keep-me");
    assert!(upgraded.delegation_key.starts_with("k1="));
    let raw = fs::read_to_string(layout2.credentials_path()).unwrap();
    assert!(raw.contains("GRIMSEL_ADMIN_KEY=legacy-keep-me"));
    assert!(!raw.contains("DBOX_NODE_TOKEN"));
}

#[test]
fn binary_cli_registry_key_approval_and_operations_roundtrip_over_real_tcp() {
    let bin = env!("CARGO_BIN_EXE_grimsel");
    let dir = TempDir::new().unwrap();

    let srv = TinyHttpServer::start(|method, path, _body| {
        match (method, path) {
        ("GET", "/v1/registry") => (
            200,
            json!({
                "generation": 2,
                "model_hash": "11112222333344445555666677778888",
                "registry_hash": "aaaabbbbccccddddeeeeffff00001111",
                "registry": {
                    "roles": { "coder": ["reviewer"] },
                    "agents": [{ "id": "agent-a", "roles": ["coder"], "workspace": "prod-service" }],
                    "resources": [{ "id": "vault", "enabled": true, "match": ["net:vault.internal"], "tags": ["res:vault"] }]
                },
                "toml": "[roles]\ncoder = [\"reviewer\"]\n",
                "effective_roles": { "coder": ["coder", "reviewer"] },
                "effective_resources": []
            })
            .to_string(),
        ),
        ("PUT", "/v1/registry") => (
            200,
            json!({
                "generation": 3,
                "model_hash": "22223333444455556666777788889999",
                "registry_hash": "bbbbccccddddeeeeffff000011112222",
                "policy_hash": "99998888777766665555444433332222",
                "registry": { "roles": {}, "agents": [], "resources": [] },
                "warnings": []
            })
            .to_string(),
        ),
        ("POST", "/v1/keys") => (
            200,
            json!({
                "key_id": "key_deadbeef",
                "key": concat!("grk_", "agt_", "0123456789abcdef"),
                "agent_id": "env-redactor",
                "workspace_id": "prod-service",
                "group_id": "prod-service",
                "roles": ["env-redactor"],
                "require_delegation": false,
                "created_at_ns": 1000,
                "expires_at_ns": 4600,
                "note": "cli test"
            })
            .to_string(),
        ),
        ("GET", "/v1/keys") => (
            200,
            json!({
                "keys": [{
                    "key_id": "key_deadbeef",
                    "agent_id": "env-redactor",
                    "workspace_id": "prod-service",
                    "group_id": "prod-service",
                    "roles": ["env-redactor"],
                    "require_delegation": false,
                    "created_at_ns": 1000,
                    "revoked": false,
                    "status": "active"
                }]
            })
            .to_string(),
        ),
        ("DELETE", "/v1/keys/key_deadbeef") => (
            200,
            json!({ "key_id": "key_deadbeef", "revoked": true }).to_string(),
        ),
        ("POST", "/v1/approvals") => (
            200,
            json!({
                "release_approval": "apr_one_time_sig",
                "approval_token": "apr_one_time_sig",
                "nonce": "abcdef01",
                "expires_at_ns": 999999,
                "action": "taint:declassify",
                "workspace_id": "prod-service",
                "object_version": 2
            })
            .to_string(),
        ),
        ("GET", "/v1/verification/bundle") => (
            200,
            json!({
                "generation": 3,
                "model_hash": "22223333444455556666777788889999",
                "registry_hash": "bbbbccccddddeeeeffff000011112222",
                "policy_hash": "99998888777766665555444433332222",
                "schema_hash": "fedcba9876543210",
                "schema_version": "2.0.0",
                "assembled_source": "permit(principal, action, resource);\n",
                "documents": [],
                "document_spans": [
                    {
                        "id": "00-global-guardrails",
                        "name": "Global Guardrails",
                        "start_line": 1,
                        "end_line": 1
                    }
                ],
                "schema_cedar": "",
                "registry": { "roles": {}, "agents": [], "resources": [] },
                "effective_roles": {},
                "effective_resources": [],
                "runtime_controls": serde_json::to_value(dbox_proto::RuntimeControlsConfig::default()).unwrap()
            })
            .to_string(),
        ),
        _ => (404, r#"{"error":{"code":"NOT_FOUND","message":"missing"}}"#.into()),
    }
    });

    // 1. grimsel registry get --json
    let test_adm_key = concat!("grk_", "adm_", "test");
    let out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .env("GRIMSEL_ADMIN_KEY", test_adm_key)
        .args(["registry", "get", "--url", &srv.base_url, "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "registry get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reg_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(reg_json["generation"], 2);

    // 2. grimsel registry apply --file <registry.toml>
    let reg_file = dir.path().join("registry.toml");
    fs::write(&reg_file, "[roles]\ncoder = [\"reviewer\"]\n").unwrap();
    let out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .env("GRIMSEL_ADMIN_KEY", test_adm_key)
        .args([
            "registry",
            "apply",
            "--file",
            reg_file.to_str().unwrap(),
            "--url",
            &srv.base_url,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "registry apply failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("generation=3"));

    // 3. grimsel key create + legacy `token list` alias + key revoke
    let out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .env("GRIMSEL_ADMIN_KEY", test_adm_key)
        .args([
            "key",
            "create",
            "--agent-id",
            "env-redactor",
            "--workspace",
            "prod-service",
            "--role",
            "env-redactor",
            "--url",
            &srv.base_url,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let key_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(key_json["key"], concat!("grk_", "agt_", "0123456789abcdef"));

    let out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .env("GRIMSEL_ADMIN_KEY", test_adm_key)
        .args(["token", "list", "--url", &srv.base_url])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("key_deadbeef"));

    let out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .env("GRIMSEL_ADMIN_KEY", test_adm_key)
        .args(["key", "revoke", "key_deadbeef", "--url", &srv.base_url])
        .output()
        .unwrap();
    assert!(out.status.success());

    // 4. grimsel approval issue
    let out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .env("GRIMSEL_ADMIN_KEY", test_adm_key)
        .args([
            "approval",
            "issue",
            "--object-id",
            "inode:1:42:0",
            "--sha256",
            &"a".repeat(64),
            "--workspace",
            "prod-service",
            "--object-version",
            "2",
            "--url",
            &srv.base_url,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let apr_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(apr_json["release_approval"], "apr_one_time_sig");

    // 5. grimsel policy bundle --verification (--json and human-readable text)
    let out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .env("GRIMSEL_ADMIN_KEY", test_adm_key)
        .args([
            "policy",
            "bundle",
            "--verification",
            "--url",
            &srv.base_url,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let bundle_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        bundle_json["model_hash"],
        "22223333444455556666777788889999"
    );
    assert_eq!(bundle_json["schema_version"], "2.0.0");
    assert_eq!(
        bundle_json["document_spans"][0]["id"],
        "00-global-guardrails"
    );
    assert_eq!(
        bundle_json["document_spans"][0]["name"],
        "Global Guardrails"
    );

    let out_text = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path())
        .env("GRIMSEL_ADMIN_KEY", test_adm_key)
        .args(["registry", "bundle", "--url", &srv.base_url])
        .output()
        .unwrap();
    assert!(
        out_text.status.success(),
        "registry bundle failed: {}",
        String::from_utf8_lossy(&out_text.stderr)
    );
    let bundle_stdout = String::from_utf8_lossy(&out_text.stdout);
    assert!(bundle_stdout.contains("00-global-guardrails"));
    assert!(bundle_stdout.contains("Global Guardrails"));
}

#[test]
fn binary_cli_redactor_test_and_status() {
    let bin = env!("CARGO_BIN_EXE_grimsel");
    let dir = TempDir::new().unwrap();
    let outbox_dir = dir.path().join("outbox");
    fs::create_dir_all(&outbox_dir).unwrap();

    let srv = TinyHttpServer::start(|method, path, _body| {
        if method == "GET" && path.starts_with("/v1/operations/completions") {
            (
                200,
                json!({
                    "completions": [],
                    "latest_completion_id": 12
                })
                .to_string(),
            )
        } else {
            (
                404,
                r#"{"error":{"code":"NOT_FOUND","message":"missing"}}"#.into(),
            )
        }
    });

    let cfg_path = dir.path().join("redactor.toml");
    let cursor_path = dir.path().join("cursor.json");
    let cfg_toml = format!(
        r#"[server]
url = "{url}"
agent_id = "env-redactor"
workspace = "prod-service"
agent_key_env = "GRIMSEL_REDACTOR_TEST_KEY"
cursor_file = "{cursor}"

[watch]
path_mappings = [
  {{ sandbox_prefix = "/workspace/outbox", host_dir = "{outbox}" }},
]
include_globs = ["/workspace/outbox/**"]
max_file_bytes = 2097152
reject_binary = true

[review]
allowed_conf_classes = ["secret:env"]

[filters]
builtin_presets = ["secrets-default"]
"#,
        url = srv.base_url,
        cursor = cursor_path.display(),
        outbox = outbox_dir.display(),
    );
    fs::write(&cfg_path, &cfg_toml).unwrap();

    // 1. Clean file passes `grimsel redactor test`
    let clean_file = outbox_dir.join("summary.txt");
    fs::write(&clean_file, "Release summary: all unit checks passed.\n").unwrap();
    let ok_out = std::process::Command::new(bin)
        .args([
            "redactor",
            "test",
            "--config",
            cfg_path.to_str().unwrap(),
            "--file",
            clean_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "clean file should pass redactor test: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["approved"], true);

    // 2. File containing a leaked GitHub PAT fails closed (non-zero exit, approved=false)
    let leaky_file = outbox_dir.join("leaked.txt");
    fs::write(
        &leaky_file,
        concat!("token=", "ghp", "_1234567890abcdef1234567890abcdef1234\n"),
    )
    .unwrap();
    let deny_out = std::process::Command::new(bin)
        .args([
            "redactor",
            "test",
            "--config",
            cfg_path.to_str().unwrap(),
            "--file",
            leaky_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !deny_out.status.success(),
        "file with secret must be rejected by redactor test"
    );
    assert!(
        deny_out.stderr.is_empty(),
        "structured --json non-zero exit must keep stderr empty, got: {}",
        String::from_utf8_lossy(&deny_out.stderr)
    );
    let deny_json: Value = serde_json::from_slice(&deny_out.stdout).unwrap();
    assert_eq!(deny_json["approved"], false);

    // 3. `grimsel redactor status` succeeds against live mock completion server
    let test_redactor_key = concat!("grk_", "agt_", "redactor_test");
    let status_out = std::process::Command::new(bin)
        .env("GRIMSEL_REDACTOR_TEST_KEY", test_redactor_key)
        .args([
            "redactor",
            "status",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "redactor status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["server_reachable"], true);
    assert_eq!(status_json["latest_completion_id"], 12);

    // 4. `GRIMSEL_SERVER_URL` and `--server-url` override `[server].url` with precedence
    //    `--server-url` > `GRIMSEL_SERVER_URL` > `config.server.url`.
    let unreachable_cfg_path = dir.path().join("redactor-unreachable.toml");
    let unreachable_cfg = cfg_toml.replace(&srv.base_url, "http://127.0.0.1:1");
    fs::write(&unreachable_cfg_path, unreachable_cfg).unwrap();

    let env_override_out = std::process::Command::new(bin)
        .env("GRIMSEL_REDACTOR_TEST_KEY", test_redactor_key)
        .env("GRIMSEL_SERVER_URL", &srv.base_url)
        .args([
            "redactor",
            "status",
            "--config",
            unreachable_cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        env_override_out.status.success(),
        "GRIMSEL_SERVER_URL override failed: {}",
        String::from_utf8_lossy(&env_override_out.stderr)
    );
    let env_override_json: Value = serde_json::from_slice(&env_override_out.stdout).unwrap();
    assert_eq!(env_override_json["server_reachable"], true);
    assert_eq!(env_override_json["server_url"], srv.base_url);

    let cli_override_out = std::process::Command::new(bin)
        .env("GRIMSEL_REDACTOR_TEST_KEY", test_redactor_key)
        .env("GRIMSEL_SERVER_URL", "http://127.0.0.1:1")
        .args([
            "redactor",
            "status",
            "--config",
            unreachable_cfg_path.to_str().unwrap(),
            "--server-url",
            &srv.base_url,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cli_override_out.status.success(),
        "--server-url override failed: {}",
        String::from_utf8_lossy(&cli_override_out.stderr)
    );
    let cli_override_json: Value = serde_json::from_slice(&cli_override_out.stdout).unwrap();
    assert_eq!(cli_override_json["server_reachable"], true);
    assert_eq!(cli_override_json["server_url"], srv.base_url);
}

#[test]
fn release_manifest_bundles_field_parses_and_validates_sha256() {
    let manifest = ReleaseManifest::load_embedded().unwrap();
    assert!(manifest.bundles.contains_key("linux-x86_64"));
    assert!(manifest.bundles.contains_key("darwin-aarch64"));

    let mut bad_bundle: Value = serde_json::to_value(&manifest).unwrap();
    bad_bundle["bundles"]["linux-x86_64"]["sha256"] = json!("not-a-sha256");
    let err = ReleaseManifest::parse_str(&bad_bundle.to_string()).unwrap_err();
    assert!(err.to_string().contains("bundles.linux-x86_64"));
}

#[test]
fn upgrade_preserves_hybrid_paseo_openhands_topology_and_custom_state_dir() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path().join("home"));
    let bundle_v1 = create_runtime_tarball(dir.path(), "0.1.0", 1);
    let plugin_dir = dir.path().join("paseo-plugin");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(plugin_dir.join("paseo-plugin.json"), r#"{"id":"grimsel"}"#).unwrap();

    let runner = MockRunner::new();
    let p_grimsel = dbox_cli::sys::find_free_port(43000, &[]).unwrap();
    let p_gw = dbox_cli::sys::find_free_port(p_grimsel + 1, &[p_grimsel]).unwrap();
    let p_an = dbox_cli::sys::find_free_port(p_gw + 1, &[p_grimsel, p_gw]).unwrap();
    let p_oh = dbox_cli::sys::find_free_port(p_an + 1, &[p_grimsel, p_gw, p_an]).unwrap();

    // First pre-start health check returns 404 (not running yet) so Paseo deploys the
    // standalone `grimsel` stack; once `docker compose up` runs, health checks return 200.
    let grimsel_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started_flag = std::sync::Arc::clone(&grimsel_started);
    runner.push_handler(move |prog, args| {
        if prog == "docker" && args.contains(&"up") {
            started_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        None
    });

    struct DynamicHealthHttp {
        started: std::sync::Arc<std::sync::atomic::AtomicBool>,
        grimsel_port: u16,
        analyzer_port: u16,
        openhands_port: u16,
    }
    impl HttpClient for DynamicHealthHttp {
        fn get(&self, url: &str, _bearer: Option<&str>) -> dbox_cli::error::Result<HttpResponse> {
            let up = self.started.load(std::sync::atomic::Ordering::SeqCst);
            if up
                && (url == format!("http://127.0.0.1:{}/v1/health", self.grimsel_port)
                    || url == format!("http://127.0.0.1:{}/v1/analyzer/health", self.analyzer_port)
                    || url == format!("http://127.0.0.1:{}/health", self.openhands_port))
            {
                return Ok(HttpResponse {
                    status: 200,
                    body: "ok".into(),
                });
            }
            Ok(HttpResponse {
                status: 404,
                body: String::new(),
            })
        }
        fn post_json(
            &self,
            _: &str,
            _: &Value,
            _: Option<&str>,
        ) -> dbox_cli::error::Result<HttpResponse> {
            Ok(HttpResponse {
                status: 404,
                body: String::new(),
            })
        }
        fn put_json(
            &self,
            _: &str,
            _: &Value,
            _: Option<&str>,
        ) -> dbox_cli::error::Result<HttpResponse> {
            Ok(HttpResponse {
                status: 404,
                body: String::new(),
            })
        }
        fn patch_json(
            &self,
            _: &str,
            _: &Value,
            _: Option<&str>,
        ) -> dbox_cli::error::Result<HttpResponse> {
            Ok(HttpResponse {
                status: 404,
                body: String::new(),
            })
        }
        fn delete(&self, _: &str, _: Option<&str>) -> dbox_cli::error::Result<HttpResponse> {
            Ok(HttpResponse {
                status: 404,
                body: String::new(),
            })
        }
        fn download_bytes(&self, _: &str) -> dbox_cli::error::Result<Vec<u8>> {
            Ok(Vec::new())
        }
    }
    let http = DynamicHealthHttp {
        started: grimsel_started,
        grimsel_port: p_grimsel,
        analyzer_port: p_an,
        openhands_port: p_oh,
    };

    // 1. Install Paseo first (standalone `grimsel` stack owns Grimsel control plane).
    run_paseo_install(
        &layout,
        &runner,
        &http,
        &PaseoInstallOptions {
            grimsel_port: p_grimsel,
            gateway_port: p_gw,
            analyzer_port: p_an,
            runtime_bundle: Some(bundle_v1.clone()),
            plugin_source: Some(plugin_dir),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();

    // 2. Install OpenHands on top of standalone Grimsel -> must reuse standalone Grimsel (`include_grimsel = false`).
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

    let state = OwnershipState::load(&layout).unwrap();
    assert_eq!(state.grimsel.as_ref().unwrap().managed_by_stack, "grimsel");
    assert_eq!(
        state.openhands.as_ref().unwrap().include_grimsel,
        Some(false)
    );

    // 3. Run `grimsel upgrade` -> must keep OpenHands compose free of duplicate Grimsel services.
    let bundle_v2 = create_runtime_tarball(dir.path(), "0.2.0", 1);
    run_upgrade(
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

    let upgraded_grimsel = fs::read_to_string(layout.stack_compose_path("grimsel")).unwrap();
    assert!(upgraded_grimsel.contains("dbox-server:"));
    assert!(upgraded_grimsel.contains("ghcr.io/liusmycroft/grimsel-server:0.2.0"));

    let upgraded_oh = fs::read_to_string(layout.stack_compose_path("openhands")).unwrap();
    assert!(
        !upgraded_oh.contains("dbox-server:\n"),
        "hybrid OpenHands stack must not spawn a duplicate dbox-server during upgrade"
    );
    assert!(upgraded_oh.contains("external: true"));

    // 4. Verify custom `openhands_state_dir` survives `grimsel upgrade` AND legacy state.json
    //    omitting `include_grimsel` still infers `false` when `managed_by_stack == "grimsel"`.
    let custom_dir = dir.path().join("custom-oh-state");
    fs::create_dir_all(&custom_dir).unwrap();
    let mut legacy_state = OwnershipState::load(&layout).unwrap();
    legacy_state.openhands.as_mut().unwrap().include_grimsel = None;
    legacy_state.openhands.as_mut().unwrap().openhands_state_dir = Some(custom_dir.clone());
    legacy_state.save(&layout).unwrap();

    let bundle_v3 = create_runtime_tarball(dir.path(), "0.3.0", 1);
    run_upgrade(
        &layout,
        &runner,
        &http,
        &UpgradeOptions {
            version: Some("0.3.0".into()),
            runtime_bundle: Some(bundle_v3),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();

    let upgraded_oh_v3 = fs::read_to_string(layout.stack_compose_path("openhands")).unwrap();
    assert!(!upgraded_oh_v3.contains("dbox-server:\n"));
    assert!(
        upgraded_oh_v3.contains(&format!("{}:/.openhands", custom_dir.display())),
        "custom openhands_state_dir must be preserved across upgrade"
    );
}

#[test]
fn paseo_external_grimsel_url_uses_supplied_admin_key_and_fails_closed_without_auth() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path().join("home"));
    let bundle = create_runtime_tarball(dir.path(), "0.1.0", 1);
    let plugin_dir = dir.path().join("paseo-plugin");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(plugin_dir.join("paseo-plugin.json"), r#"{"id":"grimsel"}"#).unwrap();

    let runner = MockRunner::new();
    let expected_external_key = concat!("grk_", "adm_", "external_supplied");
    let expected_auth = format!("Bearer {expected_external_key}");
    let srv =
        TinyHttpServer::start_with_auth(move |method, path, auth, _body| match (method, path) {
            ("GET", "/v1/health") => (200, r#"{"ok":true}"#.into()),
            ("GET", "/v1/keys") if auth == Some(expected_auth.as_str()) => {
                (200, r#"{"keys":[]}"#.into())
            }
            ("GET", "/v1/keys") => (
                401,
                r#"{"error":{"code":"UNAUTHORIZED","message":"missing or invalid admin key"}}"#
                    .into(),
            ),
            _ => (404, r#"{"error":"not found"}"#.into()),
        });
    let client = UreqHttpClient::new();

    // 1. Without --admin-key on a fresh host, connecting to an external Grimsel server
    //    must fail closed and MUST NOT create a random local credentials.env or keyless pairing!
    let err = run_paseo_install(
        &layout,
        &runner,
        &client,
        &PaseoInstallOptions {
            grimsel_url: Some(srv.base_url.clone()),
            admin_key: None,
            runtime_bundle: Some(bundle.clone()),
            plugin_source: Some(plugin_dir.clone()),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("--admin-key"));
    assert!(
        !layout.credentials_path().exists(),
        "external --grimsel-url must not fabricate a random local credentials.env"
    );
    assert!(
        !layout.paseo_pairing_path().exists(),
        "failed preflight must not write a keyless pairing file"
    );

    // 2. With a wrong --admin-key (rejected with 401 on /v1/keys), preflight fails closed
    //    and writes NO pairing file.
    let bad_key_err = run_paseo_install(
        &layout,
        &runner,
        &client,
        &PaseoInstallOptions {
            grimsel_url: Some(srv.base_url.clone()),
            admin_key: Some(concat!("grk_", "adm_", "wrong_key").into()),
            runtime_bundle: Some(bundle.clone()),
            plugin_source: Some(plugin_dir.clone()),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(bad_key_err.to_string().contains("rejected"));
    assert!(!layout.paseo_pairing_path().exists());

    // 3. Even when an external server's /v1/keys probe is inconclusive (HTTP 500), pairing
    //    must fail closed and refuse to save an unverified pairing file.
    let inconclusive_srv = TinyHttpServer::start(|method, path, _body| match (method, path) {
        ("GET", "/v1/health") => (200, r#"{"ok":true}"#.into()),
        ("GET", "/v1/keys") => (500, r#"{"error":"upstream probe error"}"#.into()),
        _ => (404, r#"{"error":"not found"}"#.into()),
    });
    let inconclusive_err = run_paseo_install(
        &layout,
        &runner,
        &client,
        &PaseoInstallOptions {
            grimsel_url: Some(inconclusive_srv.base_url.clone()),
            admin_key: Some(expected_external_key.into()),
            runtime_bundle: Some(bundle.clone()),
            plugin_source: Some(plugin_dir.clone()),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(inconclusive_err.to_string().contains("preflight"));
    assert!(!layout.paseo_pairing_path().exists());

    // 4. With valid --admin-key verified via preflight, writes exact supplied key to pairing file
    //    without fabricating credentials.env.
    let report = run_paseo_install(
        &layout,
        &runner,
        &client,
        &PaseoInstallOptions {
            grimsel_url: Some(srv.base_url.clone()),
            admin_key: Some(expected_external_key.into()),
            runtime_bundle: Some(bundle),
            plugin_source: Some(plugin_dir),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!layout.credentials_path().exists());
    let pairing_raw = fs::read_to_string(&report.pairing_file).unwrap();
    let pairing: Value = serde_json::from_str(&pairing_raw).unwrap();
    assert_eq!(pairing["adminKey"], expected_external_key);
    assert_eq!(pairing["dboxUrl"], srv.base_url);
}

#[test]
fn openhands_attach_kubernetes_exits_nonzero_when_admission_fails() {
    let bin = env!("CARGO_BIN_EXE_grimsel");
    let dir = TempDir::new().unwrap();
    let fake_bin_dir = dir.path().join("bin");
    fs::create_dir_all(&fake_bin_dir).unwrap();

    // Fake `kubectl` returning a mutated Pod without `hostUsers: false` and with `RuntimeDefault`.
    let fake_kubectl = fake_bin_dir.join("kubectl");
    fs::write(
        &fake_kubectl,
        "#!/bin/sh\necho '{\"spec\":{\"containers\":[{\"securityContext\":{\"procMount\":\"Default\",\"seccompProfile\":{\"type\":\"RuntimeDefault\"}}}]}}'\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_kubectl, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let path_env = format!("{}:{orig_path}", fake_bin_dir.display());
    let out = std::process::Command::new(bin)
        .env("GRIMSEL_HOME", dir.path().join("home"))
        .env("PATH", path_env)
        .args([
            "openhands",
            "attach",
            "--kubernetes",
            "--namespace",
            "grimsel-bad",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "kubernetes attach must exit non-zero when admission fails; stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("K8s admission:     FAILED"));
    assert!(stdout.contains("Sandbox creds:     PENDING"));
}

#[test]
fn level_a_attach_fails_and_preserves_prior_state_when_profile_or_spec_writes_fail() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path());
    let runner = MockRunner::new();

    // Seed a prior good OpenHands attachment state that must remain untouched if re-attach fails.
    let prior_oh = OpenHandsState {
        mode: OpenHandsAttachMode::AttachLevelA,
        url: "http://127.0.0.1:3999".into(),
        port: None,
        compose_file: None,
        project_name: None,
        sandbox_spec_id: Some(GRIMSEL_SANDBOX_SPEC_ID.into()),
        profile_ids: vec!["grimsel-claude".into()],
        extension_id: Some(GRIMSEL_EXTENSION_ID.into()),
        backend_id: None,
        pairing_file: None,
        backup_file: None,
        k8s_namespace: None,
        k8s_manifest_dir: None,
        profiles_registered: true,
        extension_installed: true,
        local_images: false,
        include_grimsel: Some(false),
        openhands_state_dir: None,
        sandbox_credentials_pending: false,
        installed_at: 12345,
    };
    let initial_state = OwnershipState {
        openhands: Some(prior_oh.clone()),
        ..OwnershipState::default()
    };
    initial_state.save(&layout).unwrap();

    // Discovery succeeds (GET /api/v1/sandbox-specs + GET /api/v1/agent-profiles -> 200),
    // sandbox spec write succeeds (201), but ALL profile writes fail (500)!
    let srv_profile_fail = TinyHttpServer::start(|method, path, _body| match (method, path) {
        ("GET", "/v1/health") => (200, r#"{"ok":true}"#.into()),
        ("GET", "/v1/analyzer/health") => (200, r#"{"ok":true}"#.into()),
        ("GET", "/api/v1/sandbox-specs") => (200, r#"[]"#.into()),
        ("GET", "/api/v1/agent-profiles") => (200, r#"[]"#.into()),
        ("GET", "/api/v1/canvas-extensions") => (200, r#"[]"#.into()),
        ("POST", "/api/v1/sandbox-specs") => (201, r#"{"id":"grimsel-box-openhands"}"#.into()),
        ("POST", "/api/v1/agent-profiles") | ("PUT", _) => {
            (500, r#"{"error":"profile store down"}"#.into())
        }
        _ => (404, r#"{"error":"not found"}"#.into()),
    });
    let client = UreqHttpClient::new();
    let port: u16 = srv_profile_fail
        .base_url
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();

    let err = run_openhands_attach(
        &layout,
        &runner,
        &client,
        &OpenHandsAttachOptions {
            url: Some(srv_profile_fail.base_url.clone()),
            sandbox_grimsel_url: Some("http://dbox-server:8080".into()),
            grimsel_port: port,
            gateway_port: port,
            analyzer_port: port,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("registered usable profiles=0"),
        "expected nested profile failure error, got: {err}"
    );
    assert!(err.to_string().contains("grimsel-claude"), "{err}");

    // Prior good OpenHands attachment state must be preserved completely intact.
    let loaded = OwnershipState::load(&layout).unwrap();
    assert_eq!(loaded.openhands.as_ref(), Some(&prior_oh));

    // Also verify sandbox-spec write failure fails closed even when profile writes succeed.
    let srv_spec_fail = TinyHttpServer::start(|method, path, _body| match (method, path) {
        ("GET", "/v1/health") => (200, r#"{"ok":true}"#.into()),
        ("GET", "/v1/analyzer/health") => (200, r#"{"ok":true}"#.into()),
        ("GET", "/api/v1/sandbox-specs") => (200, r#"[]"#.into()),
        ("GET", "/api/v1/agent-profiles") => (200, r#"[]"#.into()),
        ("POST", "/api/v1/sandbox-specs")
        | ("PUT", "/api/v1/sandbox-specs/grimsel-box-openhands") => {
            (403, r#"{"error":"spec forbidden"}"#.into())
        }
        ("POST", "/api/v1/agent-profiles") => (201, r#"{"ok":true}"#.into()),
        _ => (404, r#"{"error":"not found"}"#.into()),
    });
    let port2: u16 = srv_spec_fail
        .base_url
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let err2 = run_openhands_attach(
        &layout,
        &runner,
        &client,
        &OpenHandsAttachOptions {
            url: Some(srv_spec_fail.base_url.clone()),
            sandbox_grimsel_url: Some("http://dbox-server:8080".into()),
            grimsel_port: port2,
            gateway_port: port2,
            analyzer_port: port2,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        err2.to_string().contains("confirmed sandbox spec=false"),
        "expected sandbox spec failure, got: {err2}"
    );
    assert_eq!(
        OwnershipState::load(&layout).unwrap().openhands.as_ref(),
        Some(&prior_oh)
    );
}

#[test]
fn upgrade_recovers_older_inplace_custom_bind_and_refuses_ambiguous_migration() {
    let dir = TempDir::new().unwrap();
    let layout = HomeLayout::from_root(dir.path().join("home"));
    let _creds = ensure_credentials(&layout).unwrap();
    layout.ensure_default_configs().unwrap();

    let custom_bind_dir = dir.path().join("legacy-custom-oh-state");
    fs::create_dir_all(&custom_bind_dir).unwrap();
    let compose_path = layout.stack_compose_path("openhands-inplace");
    fs::create_dir_all(compose_path.parent().unwrap()).unwrap();
    let legacy_compose = format!(
        "services:\n  openhands-app:\n    volumes:\n      - \"{}:/.openhands\"\n",
        custom_bind_dir.display()
    );
    fs::write(&compose_path, &legacy_compose).unwrap();

    // Older state JSON explicitly omitting `openhands_state_dir`.
    let old_state_json = json!({
        "schema_version": 1,
        "installed_version": "0.1.0",
        "grimsel": {
            "managed_by_stack": "external",
            "dbox_url": "http://127.0.0.1:8080",
            "gateway_url": "http://127.0.0.1:8000",
            "analyzer_url": "http://127.0.0.1:8081",
            "grimsel_port": 8080,
            "gateway_port": 8000,
            "analyzer_port": 8081
        },
        "openhands": {
            "mode": "attach-level-c-in-place",
            "url": "http://127.0.0.1:3000",
            "port": 3000,
            "compose_file": compose_path,
            "project_name": "grimsel-openhands",
            "installed_at": 100
        }
    });
    fs::write(
        layout.state_path(),
        serde_json::to_vec_pretty(&old_state_json).unwrap(),
    )
    .unwrap();

    let runner = MockRunner::new();
    let http = MockHttpClient::default();
    http.set("GET", "http://127.0.0.1:3000/health", 200, r#"{"ok":true}"#);

    run_upgrade(
        &layout,
        &runner,
        &http,
        &UpgradeOptions {
            version: Some("0.2.0".into()),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();

    let regenerated = fs::read_to_string(&compose_path).unwrap();
    assert!(
        regenerated.contains(&format!("{}:/.openhands", custom_bind_dir.display())),
        "upgrade must recover and preserve custom /.openhands bind mount: {regenerated}"
    );
    let updated_state = OwnershipState::load(&layout).unwrap();
    assert_eq!(
        updated_state
            .openhands
            .unwrap()
            .openhands_state_dir
            .as_deref(),
        Some(custom_bind_dir.as_path())
    );

    // Ambiguous case: older in-place state with missing openhands_state_dir AND Compose file
    // having no recoverable /.openhands bind -> must refuse migration and leave Compose intact!
    let dir_amb = TempDir::new().unwrap();
    let layout_amb = HomeLayout::from_root(dir_amb.path().join("home"));
    let _ = ensure_credentials(&layout_amb).unwrap();
    let amb_compose = layout_amb.stack_compose_path("openhands-inplace");
    fs::create_dir_all(amb_compose.parent().unwrap()).unwrap();
    let original_amb_yaml = "# operator customized compose without /.openhands bind\nservices:\n  openhands-app:\n    image: custom:1\n";
    fs::write(&amb_compose, original_amb_yaml).unwrap();
    let amb_state_json = json!({
        "schema_version": 1,
        "installed_version": "0.1.0",
        "openhands": {
            "mode": "attach-level-c-in-place",
            "url": "http://127.0.0.1:3000",
            "port": 3000,
            "compose_file": amb_compose,
            "project_name": "grimsel-openhands",
            "installed_at": 100
        }
    });
    fs::write(
        layout_amb.state_path(),
        serde_json::to_vec_pretty(&amb_state_json).unwrap(),
    )
    .unwrap();

    let amb_err = run_upgrade(
        &layout_amb,
        &runner,
        &http,
        &UpgradeOptions {
            version: Some("0.2.0".into()),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        amb_err.to_string().contains("/.openhands"),
        "expected ambiguous in-place migration refusal, got: {amb_err}"
    );
    assert_eq!(
        fs::read_to_string(&amb_compose).unwrap(),
        original_amb_yaml,
        "ambiguous in-place migration must preserve existing Compose file untouched"
    );
}

#[test]
fn upgrade_preserves_external_paseo_pairing_for_external_only_and_mixed_topologies() {
    let external_url = "https://remote-pdp.corp.example:8443";
    let external_console = "https://remote-console.corp.example";
    let external_key = concat!("grk_", "adm_", "remote_corp_key_999");

    // --- Topology 1: External-only Paseo installation (NO local credentials.env) ---
    let dir_ext = TempDir::new().unwrap();
    let layout_ext = HomeLayout::from_root(dir_ext.path().join("home"));
    layout_ext.ensure_root().unwrap();
    let bundle_v1 = create_runtime_tarball(dir_ext.path(), "0.1.0", 1);
    let bundle_v2 = create_runtime_tarball(dir_ext.path(), "0.2.0", 1);
    let runner = MockRunner::new();
    let http = MockHttpClient::default();
    let manifest_v1 = ReleaseManifest::load_embedded().unwrap();
    let rt_v1 = install_runtime_bundle(&layout_ext, &runner, &http, &manifest_v1, Some(&bundle_v1))
        .unwrap();

    let ext_pairing_path = layout_ext.paseo_pairing_path();
    let ext_pairing_before = PaseoPairingFile {
        schema_version: 1,
        dbox_url: external_url.into(),
        web_console_url: external_console.into(),
        admin_key: Some(external_key.into()),
        admin_token: external_key.into(),
        runtime_manifest_path: rt_v1.manifest_path.to_string_lossy().into_owned(),
        wrapper_path: rt_v1.wrapper_path.to_string_lossy().into_owned(),
    };
    fs::write(
        &ext_pairing_path,
        serde_json::to_vec_pretty(&ext_pairing_before).unwrap(),
    )
    .unwrap();

    let ext_state = OwnershipState {
        installed_version: "0.1.0".into(),
        grimsel: Some(GrimselState {
            managed_by_stack: "external".into(),
            compose_file: None,
            project_name: None,
            dbox_url: external_url.into(),
            gateway_url: external_console.into(),
            analyzer_url: "http://127.0.0.1:8081".into(),
            grimsel_port: 8080,
            gateway_port: 8000,
            analyzer_port: 8081,
            local_images: false,
        }),
        paseo: Some(PaseoState {
            plugin_id: PASEO_PLUGIN_ID.into(),
            pairing_file: ext_pairing_path.clone(),
            runtime_version: "0.1.0".into(),
            runtime_dir: rt_v1.bundle_dir.clone(),
            runtime_manifest_path: rt_v1.manifest_path.clone(),
            wrapper_path: rt_v1.wrapper_path.clone(),
            plugin_source: None,
            paseo_version: Some("0.21.4".into()),
            installed_at: 100,
        }),
        ..OwnershipState::default()
    };
    ext_state.save(&layout_ext).unwrap();
    assert!(!layout_ext.credentials_path().exists());

    let up_ext = run_upgrade(
        &layout_ext,
        &runner,
        &http,
        &UpgradeOptions {
            version: Some("0.2.0".into()),
            runtime_bundle: Some(bundle_v2.clone()),
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(up_ext.runtime_updated);
    assert!(
        !layout_ext.credentials_path().exists(),
        "external-only Paseo upgrade must not fabricate local credentials.env"
    );

    let ext_pairing_after: PaseoPairingFile =
        serde_json::from_str(&fs::read_to_string(&ext_pairing_path).unwrap()).unwrap();
    assert_eq!(ext_pairing_after.dbox_url, external_url);
    assert_eq!(ext_pairing_after.web_console_url, external_console);
    assert_eq!(ext_pairing_after.admin_key.as_deref(), Some(external_key));
    assert_eq!(ext_pairing_after.admin_token, external_key);
    assert!(
        ext_pairing_after.runtime_manifest_path.contains("0.2.0"),
        "external-only pairing must update runtimeManifestPath: {}",
        ext_pairing_after.runtime_manifest_path
    );
    assert!(
        ext_pairing_after.wrapper_path.contains("0.2.0"),
        "external-only pairing must update wrapperPath: {}",
        ext_pairing_after.wrapper_path
    );

    // --- Topology 2: Mixed local Grimsel stack + external Paseo pairing ---
    let dir_mix = TempDir::new().unwrap();
    let layout_mix = HomeLayout::from_root(dir_mix.path().join("home"));
    let local_creds = ensure_credentials(&layout_mix).unwrap();
    layout_mix.ensure_default_configs().unwrap();
    let local_compose = layout_mix.stack_compose_path("grimsel");
    fs::create_dir_all(local_compose.parent().unwrap()).unwrap();
    let local_yaml = render_grimsel_compose(&dbox_cli::compose::GrimselStackParams {
        layout: &layout_mix,
        manifest: &manifest_v1,
        local_images: false,
        grimsel_port: 8080,
        gateway_port: 8000,
        analyzer_port: 8081,
    });
    assert!(local_yaml.contains("GRIMSEL_ANALYZER_API_TOKEN:?"));
    fs::write(&local_compose, local_yaml).unwrap();

    let mix_rt_v1 =
        install_runtime_bundle(&layout_mix, &runner, &http, &manifest_v1, Some(&bundle_v1))
            .unwrap();
    let mix_pairing_path = layout_mix.paseo_pairing_path();
    let mix_pairing_before = PaseoPairingFile {
        schema_version: 1,
        dbox_url: external_url.into(),
        web_console_url: external_console.into(),
        admin_key: Some(external_key.into()),
        admin_token: external_key.into(),
        runtime_manifest_path: mix_rt_v1.manifest_path.to_string_lossy().into_owned(),
        wrapper_path: mix_rt_v1.wrapper_path.to_string_lossy().into_owned(),
    };
    fs::write(
        &mix_pairing_path,
        serde_json::to_vec_pretty(&mix_pairing_before).unwrap(),
    )
    .unwrap();

    let mix_state = OwnershipState {
        installed_version: "0.1.0".into(),
        grimsel: Some(GrimselState {
            managed_by_stack: "grimsel".into(),
            compose_file: Some(local_compose.clone()),
            project_name: Some("grimsel".into()),
            dbox_url: "http://127.0.0.1:8080".into(),
            gateway_url: "http://127.0.0.1:8000".into(),
            analyzer_url: "http://127.0.0.1:8081".into(),
            grimsel_port: 8080,
            gateway_port: 8000,
            analyzer_port: 8081,
            local_images: false,
        }),
        paseo: Some(PaseoState {
            plugin_id: PASEO_PLUGIN_ID.into(),
            pairing_file: mix_pairing_path.clone(),
            runtime_version: "0.1.0".into(),
            runtime_dir: mix_rt_v1.bundle_dir.clone(),
            runtime_manifest_path: mix_rt_v1.manifest_path.clone(),
            wrapper_path: mix_rt_v1.wrapper_path.clone(),
            plugin_source: None,
            paseo_version: Some("0.21.4".into()),
            installed_at: 100,
        }),
        ..OwnershipState::default()
    };
    mix_state.save(&layout_mix).unwrap();

    http.set(
        "GET",
        "http://127.0.0.1:8080/v1/health",
        200,
        r#"{"ok":true}"#,
    );
    let up_mix = run_upgrade(
        &layout_mix,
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
    assert!(up_mix.runtime_updated);
    assert_eq!(up_mix.updated_stacks, vec![local_compose]);

    let mix_pairing_after: PaseoPairingFile =
        serde_json::from_str(&fs::read_to_string(&mix_pairing_path).unwrap()).unwrap();
    assert_eq!(
        mix_pairing_after.dbox_url, external_url,
        "mixed upgrade must NOT overwrite external Paseo PDP URL with local stack"
    );
    assert_eq!(mix_pairing_after.web_console_url, external_console);
    assert_eq!(mix_pairing_after.admin_key.as_deref(), Some(external_key));
    assert_ne!(mix_pairing_after.admin_token, local_creds.admin_token);
    assert!(mix_pairing_after.runtime_manifest_path.contains("0.2.0"));
    assert!(mix_pairing_after.wrapper_path.contains("0.2.0"));

    // Rollback must also restore the exact external pairing file with v0.1.0 runtime paths.
    run_rollback(
        &layout_mix,
        &runner,
        &RollbackOptions {
            snapshot: Some(up_mix.backup_id),
            dry_run: false,
        },
    )
    .unwrap();
    let mix_pairing_restored: PaseoPairingFile =
        serde_json::from_str(&fs::read_to_string(&mix_pairing_path).unwrap()).unwrap();
    assert_eq!(mix_pairing_restored, mix_pairing_before);
}

#[test]
fn upgrade_starter_pack_diff_migrates_stock_and_preserves_customizations() {
    let runner = MockRunner::new();
    let http = MockHttpClient::default();

    // --- Case 1: Stock older starter model pack (recorded metadata matches older stock files) ---
    let dir_stock = TempDir::new().unwrap();
    let layout_stock = HomeLayout::from_root(dir_stock.path().join("home"));
    layout_stock.ensure_default_configs().unwrap();

    let old_registry =
        "[roles]\ncoder = []\n\n[[agents]]\nid = \"agent-coder-1\"\nroles = [\"coder\"]\n";
    let old_coder_dw = "permit(principal in Box::Role::\"coder\", action == Box::Action::\"fs:read\", resource);\n";
    fs::write(layout_stock.registry_path(), old_registry).unwrap();
    fs::write(
        layout_stock.policies_dir().join("10-role-coder.dw"),
        old_coder_dw,
    )
    .unwrap();
    let old_disk = layout_stock.inspect_local_starter_files().unwrap();
    let old_meta = StarterPackMetadata {
        pack_version: "1".into(),
        combined_sha256: compute_starter_pack_combined_sha256(
            old_disk.registry_sha256.as_deref().unwrap(),
            &old_disk.policies_sha256,
        ),
        registry_sha256: old_disk.registry_sha256.clone().unwrap(),
        policies_sha256: old_disk.policies_sha256.clone(),
    };
    layout_stock.save_starter_pack_metadata(&old_meta).unwrap();
    let stock_state = OwnershipState {
        installed_version: "0.1.0".into(),
        starter_pack: Some(old_meta.clone()),
        ..OwnershipState::default()
    };
    stock_state.save(&layout_stock).unwrap();

    // Regular upgrade reports diff & guidance WITHOUT overwriting stock files yet.
    let report_check = run_upgrade(
        &layout_stock,
        &runner,
        &http,
        &UpgradeOptions {
            version: Some("0.2.0".into()),
            upgrade_starter_pack: false,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!report_check.starter_pack.up_to_date);
    assert!(!report_check.starter_pack.customized);
    assert!(!report_check.starter_pack.migrated);
    assert!(!report_check.starter_pack.diff_lines.is_empty());
    assert!(
        report_check
            .starter_pack
            .guidance
            .as_deref()
            .unwrap_or("")
            .contains("--upgrade-starter-pack")
    );
    assert_eq!(
        fs::read_to_string(layout_stock.registry_path()).unwrap(),
        old_registry
    );

    // Explicit `--upgrade-starter-pack` upgrades stock files cleanly and updates metadata.
    let report_migrated = run_upgrade(
        &layout_stock,
        &runner,
        &http,
        &UpgradeOptions {
            version: Some("0.2.0".into()),
            upgrade_starter_pack: true,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report_migrated.starter_pack.migrated);
    assert!(report_migrated.starter_pack.up_to_date);
    assert!(!report_migrated.starter_pack.customized);
    assert_eq!(
        fs::read_to_string(layout_stock.registry_path()).unwrap(),
        DEFAULT_REGISTRY_TOML
    );
    assert_eq!(
        fs::read_to_string(layout_stock.policies_dir().join("10-role-coder.dw")).unwrap(),
        DEFAULT_POLICY_FILES
            .iter()
            .find(|(n, _)| *n == "10-role-coder.dw")
            .unwrap()
            .1
    );

    // --- Case 2: Customized installation (operator added a custom rule/agent) ---
    let dir_custom = TempDir::new().unwrap();
    let layout_custom = HomeLayout::from_root(dir_custom.path().join("home"));
    layout_custom.ensure_default_configs().unwrap();
    let custom_policy_path = layout_custom.policies_dir().join("90-custom-org.dw");
    let custom_policy_body = "forbid(principal, action == Box::Action::\"http:request\", resource) when { context.input.host == \"blocked.corp\" };\n";
    fs::write(&custom_policy_path, custom_policy_body).unwrap();
    let custom_state = OwnershipState {
        installed_version: "0.1.0".into(),
        starter_pack: Some(old_meta),
        ..OwnershipState::default()
    };
    custom_state.save(&layout_custom).unwrap();

    // Regular upgrade detects customization and preserves operator files untouched.
    let custom_report = run_upgrade(
        &layout_custom,
        &runner,
        &http,
        &UpgradeOptions {
            version: Some("0.2.0".into()),
            upgrade_starter_pack: false,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(custom_report.starter_pack.customized);
    assert!(!custom_report.starter_pack.migrated);
    assert_eq!(
        fs::read_to_string(&custom_policy_path).unwrap(),
        custom_policy_body
    );

    // Explicit `--upgrade-starter-pack` REFUSES to overwrite a customized installation!
    let custom_err = run_upgrade(
        &layout_custom,
        &runner,
        &http,
        &UpgradeOptions {
            version: Some("0.2.0".into()),
            upgrade_starter_pack: true,
            health_wait: fast_health(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        custom_err.to_string().contains("customizations"),
        "expected customization protection error, got: {custom_err}"
    );
    assert_eq!(
        fs::read_to_string(&custom_policy_path).unwrap(),
        custom_policy_body
    );
}
