use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use dbox_proto::{
    ACTION_FS_READ, ACTION_HTTP_REQUEST, ApplyBundlePolicyDocument, ApplyBundleRequest,
    BundleApplyMode, DEFAULT_GROUP_ID, FS_READ_OPERATION_TYPE, KIND_REQUEST, NodeIdentity,
    PolicyBindings, PolicyLayer, Value as DwValue, build_event, entity_value, event_to_json,
};
use serde_json::{Value, json};
use tempfile::TempDir;

use dbox_cli::credentials::check_mode_0600;
use dbox_cli::governance::{
    GovernanceTarget, bundle_apply, key_list, pdp_health, policy_list, registry_get,
};
use dbox_cli::http_client::{HttpClient, UreqHttpClient};
use dbox_cli::pack::apply::{PACK_ENV_EXAMPLE_FILENAME, PACK_ENV_FILENAME, PACK_VALUES_FILENAME};
use dbox_cli::pack::catalog::load_builtin_pack;
use dbox_cli::pack::values::{PackValuesFile, PackValuesSource};
use dbox_cli::paths::HomeLayout;
use dbox_cli::state::OwnershipState;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve grimsel workspace root")
}

fn find_dbox_server_bin() -> PathBuf {
    for env_key in ["CARGO_BIN_EXE_dbox-server", "GRIMSEL_DBOX_SERVER_BIN"] {
        if let Some(val) = std::env::var_os(env_key) {
            let p = PathBuf::from(val);
            if p.is_file() {
                return p;
            }
        }
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(deps_dir) = exe.parent()
    {
        for d in [Some(deps_dir), deps_dir.parent()].into_iter().flatten() {
            let candidate = d.join("dbox-server");
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    let root = workspace_root();
    for rel in ["target/debug/dbox-server", "target/release/dbox-server"] {
        let candidate = root.join(rel);
        if candidate.is_file() {
            return candidate;
        }
    }

    panic!(
        "dbox-server binary not found; build it with `cargo build -p dbox-server` or set GRIMSEL_DBOX_SERVER_BIN"
    );
}

fn find_analyzer_bin() -> Option<PathBuf> {
    if let Some(val) = std::env::var_os("GRIMSEL_ANALYZER_BIN") {
        let candidate = match val.to_str() {
            Some(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(trimmed))
                }
            }
            None => Some(PathBuf::from(&val)),
        };
        if let Some(p) = candidate {
            if p.is_file() {
                return Some(p);
            }
            panic!(
                "GRIMSEL_ANALYZER_BIN is set to {:?} but does not point to an existing file",
                val
            );
        }
    }

    // Walk up ancestors (supports both normal repo checkout and `.worktrees/<branch>/grimsel`).
    let root = workspace_root();
    let mut cur = root.parent();
    for _ in 0..4 {
        let Some(dir) = cur else {
            break;
        };
        for rel in [
            "grimsel-analyzer/target/debug/grimsel-analyzer",
            "grimsel-analyzer/target/release/grimsel-analyzer",
        ] {
            let candidate = dir.join(rel);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        cur = dir.parent();
    }

    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            let candidate = dir.join("grimsel-analyzer");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

fn allocate_loopback_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener.local_addr().expect("read local_addr").to_string()
}

struct EphemeralDboxServer {
    child: Child,
    base_url: String,
    admin_key: String,
}

impl EphemeralDboxServer {
    /// Starts a real `dbox-server` process in Day-0 state (no preloaded registry or policy dir).
    fn start_day0(admin_key: &str) -> Self {
        let bin = find_dbox_server_bin();
        let addr = allocate_loopback_addr();
        let base_url = format!("http://{addr}");

        let mut child = Command::new(&bin)
            .args([
                "--ephemeral",
                "--listen",
                &addr,
                "--admin-key",
                admin_key,
                "--delegation-key",
                "k1=test-pack-delegation-signing-secret-0001",
                "--approval-key",
                "test-pack-approval-signing-secret-0001",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|err| panic!("failed spawning dbox-server ({}): {err}", bin.display()));

        let client = UreqHttpClient::new();
        let health_url = format!("{base_url}/v1/health");
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err_buf = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut stderr, &mut err_buf);
                }
                panic!("dbox-server exited early ({status}): {err_buf}");
            }
            if let Ok(resp) = client.get(&health_url, None)
                && resp.status == 200
            {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("timed out waiting for ephemeral dbox-server at {health_url}");
            }
            thread::sleep(Duration::from_millis(50));
        }

        Self {
            child,
            base_url,
            admin_key: admin_key.to_string(),
        }
    }

    fn target(&self) -> GovernanceTarget {
        GovernanceTarget {
            base_url: self.base_url.clone(),
            admin_token: Some(self.admin_key.clone()),
        }
    }

    fn decide(&self, client: &UreqHttpClient, bearer: &str, event: &dbox_proto::Event) -> Value {
        let url = format!("{}/v1/decide", self.base_url);
        let body = json!({ "event": event_to_json(event) });
        let resp = client
            .post_json(&url, &body, Some(bearer))
            .expect("POST /v1/decide transport");
        assert_eq!(
            resp.status, 200,
            "POST /v1/decide failed (status {}): {}",
            resp.status, resp.body
        );
        serde_json::from_str(&resp.body).expect("parse /v1/decide response JSON")
    }
}

impl Drop for EphemeralDboxServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run_grimsel(home: &Path, cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_grimsel"))
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("GRIMSEL_HOME", home)
        .args(args)
        .output()
        .expect("execute grimsel binary")
}

fn run_grimsel_with_stdin(
    home: &Path,
    cwd: &Path,
    args: &[&str],
    stdin_payload: &str,
) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_grimsel"))
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("GRIMSEL_HOME", home)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn grimsel binary");

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_payload.as_bytes())
            .expect("write wizard stdin");
    }
    child.wait_with_output().expect("wait for grimsel binary")
}

fn assert_exact_mode_0600(path: &Path) {
    assert!(
        path.is_file(),
        "expected file '{}' to exist",
        path.display()
    );
    assert!(
        check_mode_0600(path).expect("check_mode_0600"),
        "expected '{}' to pass check_mode_0600",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "expected '{}' to have exact Unix permissions 0o600, got {:04o}",
            path.display(),
            mode
        );
    }
}

/// Parses `pack.env` asserting POSIX single-quoted `export KEY='VALUE'` lines and rejecting
/// any unescaped dangerous shell metacharacters or control bytes.
fn parse_and_verify_pack_env(raw: &str) -> BTreeMap<String, String> {
    let mut exports = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let rest = trimmed
            .strip_prefix("export ")
            .unwrap_or_else(|| panic!("unexpected non-export line in pack.env: {line}"));
        let (var, rhs) = rest
            .split_once('=')
            .unwrap_or_else(|| panic!("malformed export line in pack.env: {line}"));
        assert!(
            !var.is_empty() && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "invalid env var name '{var}' in pack.env"
        );
        assert!(
            rhs.starts_with('\'') && rhs.ends_with('\'') && rhs.len() >= 2,
            "pack.env value for {var} must be POSIX single-quoted, got: {rhs}"
        );
        let inner = &rhs[1..rhs.len() - 1];
        assert!(
            !inner.contains('\''),
            "pack.env value for {var} contains unescaped single quote: {rhs}"
        );
        for forbidden in ["$(", "`", ";", "|", "&", "\n", "\r", "\0"] {
            assert!(
                !inner.contains(forbidden),
                "pack.env value for {var} contains dangerous shell sequence '{forbidden}': {rhs}"
            );
        }
        exports.insert(var.to_string(), inner.to_string());
    }
    exports
}

fn assert_dir_has_no_placeholders(dir: &Path) {
    fn walk(cur: &Path, checked: &mut usize) {
        for entry in fs::read_dir(cur).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                walk(&path, checked);
            } else if path.is_file() {
                let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
                    panic!("failed to read '{}' as UTF-8: {e}", path.display())
                });
                assert!(
                    !raw.contains("{{") && !raw.contains("}}"),
                    "leftover template placeholder found in '{}'",
                    path.display()
                );
                *checked += 1;
            }
        }
    }

    let mut count = 0usize;
    walk(dir, &mut count);
    assert!(
        count > 0,
        "expected materialized files under '{}'",
        dir.display()
    );
}

fn make_fs_read_event(agent_id: &str, group_id: &str, req_id: &str, path: &str) -> dbox_proto::Event {
    let id = NodeIdentity::new(agent_id, group_id);
    build_event(
        &id,
        ACTION_FS_READ,
        KIND_REQUEST,
        req_id,
        &[
            ("path", DwValue::String(path.to_string())),
            (
                "operation",
                entity_value(FS_READ_OPERATION_TYPE, "read_content"),
            ),
        ],
        None,
    )
}

fn make_http_request_event(
    agent_id: &str,
    group_id: &str,
    req_id: &str,
    host: &str,
    port: i64,
    path: &str,
) -> dbox_proto::Event {
    let id = NodeIdentity::new(agent_id, group_id);
    build_event(
        &id,
        ACTION_HTTP_REQUEST,
        KIND_REQUEST,
        req_id,
        &[
            ("host", DwValue::String(host.to_string())),
            ("port", DwValue::Int(port)),
            ("method", DwValue::String("POST".to_string())),
            ("path", DwValue::String(path.to_string())),
            ("body_bytes", DwValue::Int(64)),
            ("intercepted", DwValue::Bool(true)),
        ],
        None,
    )
}

#[test]
fn pack_live_cloud_devsecops_apply_status_and_detach() {
    let admin_key = concat!("grk_", "adm_", "pack_live_0001");
    let server = EphemeralDboxServer::start_day0(admin_key);
    let client = UreqHttpClient::new();
    let target = server.target();

    // 1. Verify Day-0 empty baseline on live dbox-server.
    let initial_health = pdp_health(&client, &target).expect("Day-0 GET /v1/health");
    assert_eq!(initial_health.generation, 0, "Day-0 server must start at generation 0");
    let initial_docs = policy_list(&client, &target).expect("Day-0 GET /v1/policies/documents");
    assert!(
        initial_docs.documents.is_empty(),
        "Day-0 server must start with zero policy documents"
    );
    let initial_reg = registry_get(&client, &target).expect("Day-0 GET /v1/registry");
    assert!(initial_reg.registry.roles.is_empty());
    assert!(initial_reg.registry.agents.is_empty());
    assert!(initial_reg.registry.resources.is_empty());
    let initial_reg_hash = initial_reg.registry.canonical_hash();
    let initial_keys = key_list(&client, &target).expect("Day-0 GET /v1/keys");
    assert!(initial_keys.keys.is_empty());

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("grimsel-home");
    let out_dir = tmp.path().join("cloud-out");
    let out_str = out_dir.to_string_lossy().into_owned();

    // 2. Apply cloud-devsecops-genai atomically (using real analyzer when present, else --skip-analyzer).
    let analyzer_bin = find_analyzer_bin();
    let analyzer_str = analyzer_bin
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let mut apply_args: Vec<&str> = vec![
        "pack",
        "apply",
        "cloud-devsecops-genai",
        "--pdp-url",
        &server.base_url,
        "--admin-key",
        admin_key,
        "--out",
        &out_str,
        "--json",
    ];
    if let Some(ref bin) = analyzer_str {
        apply_args.push("--analyzer-bin");
        apply_args.push(bin);
    } else {
        apply_args.push("--skip-analyzer");
    }

    let apply_out = run_grimsel(&home, tmp.path(), &apply_args);
    assert!(
        apply_out.status.success(),
        "pack apply cloud-devsecops-genai failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&apply_out.stdout),
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_stdout_raw = String::from_utf8(apply_out.stdout).unwrap();
    let apply_json: Value = serde_json::from_str(&apply_stdout_raw).unwrap();

    // Single atomic commit incremented generation 0 -> 1.
    assert_eq!(apply_json["pack_id"], "cloud-devsecops-genai");
    assert_eq!(apply_json["offline"], false);
    assert_eq!(apply_json["dry_run"], false);
    assert_eq!(apply_json["generation"], 1);
    assert_eq!(apply_json["doc_ids"].as_array().unwrap().len(), 6);
    assert_eq!(apply_json["issued_keys"].as_array().unwrap().len(), 6);
    if analyzer_bin.is_some() {
        assert_eq!(apply_json["verify"]["analyzer_skipped"], false);
        assert_eq!(apply_json["verify"]["passed"], true);
        let gates = apply_json["verify"]["analyzer_gates"].as_array().unwrap();
        assert_eq!(gates.len(), 5);
        assert!(gates.iter().all(|g| g["passed"] == true));
    }

    let live_health = pdp_health(&client, &target).unwrap();
    assert_eq!(
        live_health.generation, 1,
        "live dbox-server generation must increment by exactly +1 in single atomic commit"
    );

    // 3. Query real GET /v1/keys: all 6 keys active, infra-admin-1 holds dual roles without truncation.
    let live_keys = key_list(&client, &target).expect("GET /v1/keys after apply");
    assert_eq!(live_keys.keys.len(), 6, "expected 6 minted keys on live PDP");
    assert!(
        live_keys.keys.iter().all(|k| !k.revoked),
        "all 6 minted keys must be active"
    );
    let infra_key = live_keys
        .keys
        .iter()
        .find(|k| k.agent_id == "infra-admin-1")
        .expect("infra-admin-1 key must exist on live PDP");
    assert_eq!(
        infra_key.roles,
        vec!["infra-admin".to_string(), "mcp-admin".to_string()],
        "infra-admin-1 must preserve dual roles without truncation"
    );

    // 4. Verify pack.env (exact 0600, safely quoted) and state.json (exact 0600, zero plaintext tokens).
    let env_path = out_dir.join(PACK_ENV_FILENAME);
    assert_exact_mode_0600(&env_path);
    let env_raw = fs::read_to_string(&env_path).unwrap();
    let exports = parse_and_verify_pack_env(&env_raw);
    assert_eq!(
        exports.get("GRIMSEL_PDP_URL").map(String::as_str),
        Some(server.base_url.as_str())
    );
    assert_eq!(
        exports.get("GRIMSEL_PACK_ID").map(String::as_str),
        Some("cloud-devsecops-genai")
    );
    let key_env_vars = [
        "GRIMSEL_DEVOPS_CODER_KEY",
        "GRIMSEL_INFRA_ADMIN_KEY",
        "GRIMSEL_OPS_AUDITOR_KEY",
        "GRIMSEL_PROMPT_SANITIZER_KEY",
        "GRIMSEL_OPS_REDACTOR_KEY",
        "GRIMSEL_OPS_DELIVERER_KEY",
    ];
    let mut plaintext_tokens = Vec::with_capacity(key_env_vars.len());
    for var in key_env_vars {
        let tok = exports
            .get(var)
            .unwrap_or_else(|| panic!("missing {var} in pack.env"));
        assert!(!tok.is_empty(), "empty token for {var}");
        plaintext_tokens.push(tok.clone());
    }

    let layout = HomeLayout::from_root(&home);
    let state_path = layout.state_path();
    assert_exact_mode_0600(&state_path);
    let state_raw = fs::read_to_string(&state_path).unwrap();
    for tok in &plaintext_tokens {
        assert!(
            !state_raw.contains(tok),
            "state.json leaked a minted plaintext token!"
        );
        assert!(
            !apply_stdout_raw.contains(tok),
            "pack apply --json leaked a minted plaintext token!"
        );
    }

    // 5. Query real POST /v1/decide using the minted devops-agent-1 Agent Key to confirm live policy enforcement.
    let devops_token = exports.get("GRIMSEL_DEVOPS_CODER_KEY").unwrap();
    let allow_read = server.decide(
        &client,
        devops_token,
        &make_fs_read_event(
            "devops-agent-1",
            DEFAULT_GROUP_ID,
            "pack-live-r1",
            "/workspace/infra/dev/main.tf",
        ),
    );
    assert_eq!(allow_read["decision"], "allow");
    assert_eq!(allow_read["generation"], 1);

    let allow_genai = server.decide(
        &client,
        devops_token,
        &make_http_request_event(
            "devops-agent-1",
            DEFAULT_GROUP_ID,
            "pack-live-r2",
            "api.openai.com",
            443,
            "/v1/responses",
        ),
    );
    assert_eq!(allow_genai["decision"], "allow");

    let deny_imds = server.decide(
        &client,
        devops_token,
        &make_http_request_event(
            "devops-agent-1",
            DEFAULT_GROUP_ID,
            "pack-live-r3",
            "169.254.169.254",
            443,
            "/latest/meta-data/",
        ),
    );
    assert_eq!(
        deny_imds["decision"], "deny",
        "global IMDS guardrail must deny 169.254.169.254"
    );

    let deny_plaintext_port = server.decide(
        &client,
        devops_token,
        &make_http_request_event(
            "devops-agent-1",
            DEFAULT_GROUP_ID,
            "pack-live-r4",
            "api.openai.com",
            80,
            "/v1/responses",
        ),
    );
    assert_eq!(
        deny_plaintext_port["decision"], "deny",
        "global TLS guardrail must deny non-443 egress"
    );

    let deny_shadow = server.decide(
        &client,
        devops_token,
        &make_fs_read_event(
            "devops-agent-1",
            DEFAULT_GROUP_ID,
            "pack-live-r5",
            "/etc/shadow",
        ),
    );
    assert_eq!(
        deny_shadow["decision"], "deny",
        "global host secret guardrail must deny /etc/shadow"
    );

    // 6. Run `grimsel pack status --json` from an unrelated working directory (`std::env::temp_dir()`).
    let other_cwd = std::env::temp_dir();
    let status_out = run_grimsel(&home, &other_cwd, &["pack", "status", "--json"]);
    assert!(
        status_out.status.success(),
        "pack status failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&status_out.stdout),
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_raw = String::from_utf8(status_out.stdout).unwrap();
    for tok in &plaintext_tokens {
        assert!(
            !status_raw.contains(tok),
            "pack status --json leaked a minted plaintext token!"
        );
    }
    let status_json: Value = serde_json::from_str(&status_raw).unwrap();
    assert_eq!(status_json["configured"], true);
    assert_eq!(status_json["pack_id"], "cloud-devsecops-genai");
    assert_eq!(status_json["generation"], 1);
    assert_eq!(status_json["has_baseline"], true);
    assert_eq!(status_json["files"]["output_dir_exists"], true);
    assert_eq!(status_json["files"]["env_file_present"], true);
    assert_eq!(status_json["files"]["env_file_mode_0600"], true);
    let status_keys = status_json["keys"].as_array().unwrap();
    assert_eq!(status_keys.len(), 6);
    assert!(status_keys.iter().any(|k| {
        k["agent_id"] == "infra-admin-1" && k["roles"] == json!(["infra-admin", "mcp-admin"])
    }));

    // 7. Run `grimsel pack detach` and confirm full key revocation + Day-0 empty baseline restoration.
    let detach_out = run_grimsel(
        &home,
        &other_cwd,
        &[
            "pack",
            "detach",
            "--pdp-url",
            &server.base_url,
            "--admin-key",
            admin_key,
            "--json",
        ],
    );
    assert!(
        detach_out.status.success(),
        "pack detach failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&detach_out.stdout),
        String::from_utf8_lossy(&detach_out.stderr)
    );
    let detach_json: Value = serde_json::from_slice(&detach_out.stdout).unwrap();
    assert_eq!(detach_json["configured"], true);
    assert_eq!(detach_json["detached"], true);
    assert_eq!(detach_json["baseline_restored"], true);
    assert_eq!(detach_json["baseline_document_count"], 0);
    let revocations = detach_json["key_revocations"].as_array().unwrap();
    assert_eq!(revocations.len(), 6);
    assert!(revocations.iter().all(|r| r["status"] == "revoked"));

    let keys_after_detach = key_list(&client, &target).unwrap();
    assert_eq!(keys_after_detach.keys.len(), 6);
    assert!(
        keys_after_detach.keys.iter().all(|k| k.revoked),
        "all 6 minted keys must be revoked with zero active orphans"
    );

    let docs_after_detach = policy_list(&client, &target).unwrap();
    assert!(
        docs_after_detach.documents.is_empty(),
        "PDP policy documents must be restored to Day-0 empty baseline"
    );
    let reg_after_detach = registry_get(&client, &target).unwrap();
    assert!(reg_after_detach.registry.roles.is_empty());
    assert!(reg_after_detach.registry.agents.is_empty());
    assert!(reg_after_detach.registry.resources.is_empty());
    assert_eq!(
        reg_after_detach.registry.canonical_hash(),
        initial_reg_hash,
        "PDP registry must be restored to Day-0 empty baseline"
    );

    let status_after_detach = run_grimsel(&home, &other_cwd, &["pack", "status", "--json"]);
    assert!(status_after_detach.status.success());
    let status_after_json: Value = serde_json::from_slice(&status_after_detach.stdout).unwrap();
    assert_eq!(status_after_json["configured"], false);
}

#[test]
fn pack_live_merge_force_reapply_and_cross_instance_detach_guard() {
    let admin_key_a = concat!("grk_", "adm_", "pack_live_srv_a");
    let server_a = EphemeralDboxServer::start_day0(admin_key_a);
    let client = UreqHttpClient::new();
    let target_a = server_a.target();

    // 1. Pre-seed Server A with one independent pre-existing policy document + custom registry role/agent.
    let baseline_reg_toml = r#"[roles]
legacy-observer = []

[[agents]]
id = "legacy-observer-1"
roles = ["legacy-observer"]
"#;
    let baseline_doc_source = r#"@id("preexisting_allow_baseline_readme")
permit (
    principal in Box::Role::"legacy-observer",
    action == Box::Action::"fs:read",
    resource
)
when {
    context.input.path == "/opt/legacy-baseline/readme.txt"
};
"#;
    let seed_resp = bundle_apply(
        &client,
        &target_a,
        &ApplyBundleRequest {
            mode: BundleApplyMode::Replace,
            registry_toml: baseline_reg_toml.to_string(),
            documents: vec![ApplyBundlePolicyDocument {
                doc_id: "preexisting-custom-guard".to_string(),
                layer: PolicyLayer::Global,
                priority: 5,
                enabled: true,
                description: Some("Pre-existing standalone policy document".to_string()),
                bindings: PolicyBindings::default(),
                source: baseline_doc_source.to_string(),
            }],
            expected_generation: Some(0),
            author: Some("e2e-seed".to_string()),
            comment: Some("seed standalone pre-pack baseline".to_string()),
        },
    )
    .expect("seed pre-existing baseline on Server A");
    assert_eq!(seed_resp.generation, 1);

    let baseline_reg_hash = registry_get(&client, &target_a)
        .unwrap()
        .registry
        .canonical_hash();

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("grimsel-home");
    let out_dir = tmp.path().join("pack-out");
    let out_str = out_dir.to_string_lossy().into_owned();
    let analyzer_bin = find_analyzer_bin();
    let analyzer_str = analyzer_bin
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());

    // 2. Deploy `starter-dev` in `--mode merge` on Server A: pre-existing doc & role preserved + merged pack active.
    let mut merge_args: Vec<&str> = vec![
        "pack",
        "apply",
        "starter-dev",
        "--mode",
        "merge",
        "--pdp-url",
        &server_a.base_url,
        "--admin-key",
        admin_key_a,
        "--out",
        &out_str,
        "--json",
    ];
    if let Some(ref bin) = analyzer_str {
        merge_args.push("--analyzer-bin");
        merge_args.push(bin);
    } else {
        merge_args.push("--skip-analyzer");
    }

    let merge_out = run_grimsel(&home, tmp.path(), &merge_args);
    assert!(
        merge_out.status.success(),
        "pack apply starter-dev --mode merge failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&merge_out.stdout),
        String::from_utf8_lossy(&merge_out.stderr)
    );
    let merge_json: Value = serde_json::from_slice(&merge_out.stdout).unwrap();
    assert_eq!(merge_json["generation"], 2);
    assert_eq!(merge_json["apply_mode"], "merge");

    let docs_after_merge = policy_list(&client, &target_a).unwrap();
    let merged_doc_ids: BTreeSet<String> = docs_after_merge
        .documents
        .iter()
        .map(|d| d.id.clone())
        .collect();
    assert_eq!(
        merged_doc_ids.len(),
        7,
        "merge mode must keep 1 pre-existing doc + 6 starter-dev docs"
    );
    assert!(merged_doc_ids.contains("preexisting-custom-guard"));
    assert!(merged_doc_ids.contains("starter-global-guardrails"));

    let reg_after_merge = registry_get(&client, &target_a).unwrap();
    assert!(reg_after_merge.registry.roles.contains_key("legacy-observer"));
    assert!(reg_after_merge.registry.roles.contains_key("coder"));

    // Both the pre-existing rule and merged starter-dev rules take effect live.
    let legacy_allow = server_a.decide(
        &client,
        admin_key_a,
        &make_fs_read_event(
            "legacy-observer-1",
            DEFAULT_GROUP_ID,
            "merge-r1",
            "/opt/legacy-baseline/readme.txt",
        ),
    );
    assert_eq!(legacy_allow["decision"], "allow");

    let starter_allow = server_a.decide(
        &client,
        admin_key_a,
        &make_fs_read_event(
            "dev-coder-1",
            DEFAULT_GROUP_ID,
            "merge-r2",
            "/workspace/src/main.rs",
        ),
    );
    assert_eq!(starter_allow["decision"], "allow");

    let starter_deny_imds = server_a.decide(
        &client,
        admin_key_a,
        &make_http_request_event(
            "dev-coder-1",
            DEFAULT_GROUP_ID,
            "merge-r3",
            "169.254.169.254",
            443,
            "/latest/meta-data/",
        ),
    );
    assert_eq!(starter_deny_imds["decision"], "deny");

    let keys_after_merge = key_list(&client, &target_a).unwrap();
    assert_eq!(keys_after_merge.keys.len(), 5);
    assert!(keys_after_merge.keys.iter().all(|k| !k.revoked));
    let starter_key_ids: BTreeSet<String> = keys_after_merge
        .keys
        .iter()
        .map(|k| k.key_id.clone())
        .collect();

    // 3. Switch to `cloud-devsecops-genai` on the SAME PDP using `--force`.
    let mut force_args: Vec<&str> = vec![
        "pack",
        "apply",
        "cloud-devsecops-genai",
        "--force",
        "--pdp-url",
        &server_a.base_url,
        "--admin-key",
        admin_key_a,
        "--out",
        &out_str,
        "--json",
    ];
    if let Some(ref bin) = analyzer_str {
        force_args.push("--analyzer-bin");
        force_args.push(bin);
    } else {
        force_args.push("--skip-analyzer");
    }

    let force_out = run_grimsel(&home, tmp.path(), &force_args);
    assert!(
        force_out.status.success(),
        "pack apply cloud-devsecops-genai --force failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&force_out.stdout),
        String::from_utf8_lossy(&force_out.stderr)
    );
    let force_json: Value = serde_json::from_slice(&force_out.stdout).unwrap();
    assert_eq!(force_json["pack_id"], "cloud-devsecops-genai");
    assert_eq!(force_json["generation"], 3);

    // Old 5 starter-dev keys automatically revoked; new 6 cloud-devsecops-genai keys active.
    let keys_after_force = key_list(&client, &target_a).unwrap();
    assert_eq!(keys_after_force.keys.len(), 11);
    for old_id in &starter_key_ids {
        let old = keys_after_force
            .keys
            .iter()
            .find(|k| &k.key_id == old_id)
            .expect("superseded starter-dev key record");
        assert!(
            old.revoked,
            "superseded starter-dev key '{old_id}' must be automatically revoked after --force switch"
        );
    }
    let active_after_force: Vec<_> = keys_after_force
        .keys
        .iter()
        .filter(|k| !k.revoked)
        .collect();
    assert_eq!(active_after_force.len(), 6);
    assert!(active_after_force.iter().any(|k| {
        k.agent_id == "infra-admin-1" && k.roles == vec!["infra-admin", "mcp-admin"]
    }));

    // Verify original single-document pre-pack baseline was inherited in state.json (not lost).
    let layout = HomeLayout::from_root(&home);
    let mid_state = OwnershipState::load(&layout).unwrap().pack.unwrap();
    let saved_baseline = mid_state.baseline.as_ref().expect("baseline preserved");
    assert_eq!(saved_baseline.documents.len(), 1);
    assert_eq!(saved_baseline.documents[0].doc_id, "preexisting-custom-guard");

    // 4. Start Server B and attempt cross-instance `pack detach --pdp-url <B>`: must fail with ZERO mutation on B or A.
    let admin_key_b = concat!("grk_", "adm_", "pack_live_srv_b");
    let server_b = EphemeralDboxServer::start_day0(admin_key_b);
    let target_b = server_b.target();
    let reg_b_before = registry_get(&client, &target_b)
        .unwrap()
        .registry
        .canonical_hash();

    let cross_detach = run_grimsel(
        &home,
        tmp.path(),
        &[
            "pack",
            "detach",
            "--pdp-url",
            &server_b.base_url,
            "--admin-key",
            admin_key_b,
            "--json",
        ],
    );
    assert!(
        !cross_detach.status.success(),
        "cross-instance detach targeting Server B must be rejected"
    );
    let cross_stderr = String::from_utf8_lossy(&cross_detach.stderr);
    assert!(
        cross_stderr.contains("cross-instance detach"),
        "expected cross-instance detach error message, got: {cross_stderr}"
    );

    // Server B remains completely untouched.
    assert_eq!(pdp_health(&client, &target_b).unwrap().generation, 0);
    assert!(policy_list(&client, &target_b).unwrap().documents.is_empty());
    assert_eq!(
        registry_get(&client, &target_b)
            .unwrap()
            .registry
            .canonical_hash(),
        reg_b_before
    );
    assert!(key_list(&client, &target_b).unwrap().keys.is_empty());

    // Server A keys and local state remain untouched after rejected cross-instance detach.
    assert_eq!(
        key_list(&client, &target_a)
            .unwrap()
            .keys
            .iter()
            .filter(|k| !k.revoked)
            .count(),
        6
    );
    assert!(OwnershipState::load(&layout).unwrap().pack.is_some());

    // 5. Detach cleanly on Server A -> all keys revoked & exact single-document pre-existing baseline restored.
    let detach_a = run_grimsel(
        &home,
        tmp.path(),
        &[
            "pack",
            "detach",
            "--pdp-url",
            &server_a.base_url,
            "--admin-key",
            admin_key_a,
            "--json",
        ],
    );
    assert!(
        detach_a.status.success(),
        "pack detach on Server A failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&detach_a.stdout),
        String::from_utf8_lossy(&detach_a.stderr)
    );
    let detach_a_json: Value = serde_json::from_slice(&detach_a.stdout).unwrap();
    assert_eq!(detach_a_json["detached"], true);
    assert_eq!(detach_a_json["baseline_restored"], true);
    assert_eq!(detach_a_json["baseline_document_count"], 1);

    let keys_a_final = key_list(&client, &target_a).unwrap();
    assert_eq!(keys_a_final.keys.len(), 11);
    assert!(
        keys_a_final.keys.iter().all(|k| k.revoked),
        "all 11 keys (5 starter-dev + 6 cloud-devsecops-genai) on Server A must be revoked"
    );

    let docs_a_final = policy_list(&client, &target_a).unwrap();
    assert_eq!(docs_a_final.documents.len(), 1);
    assert_eq!(docs_a_final.documents[0].id, "preexisting-custom-guard");
    assert!(docs_a_final.documents[0].enabled);

    let reg_a_final = registry_get(&client, &target_a).unwrap();
    assert_eq!(
        reg_a_final.registry.canonical_hash(),
        baseline_reg_hash,
        "Server A registry must match exact pre-pack baseline"
    );
    assert!(reg_a_final.registry.roles.contains_key("legacy-observer"));
    assert!(!reg_a_final.registry.roles.contains_key("devops-coder"));

    let restored_allow = server_a.decide(
        &client,
        admin_key_a,
        &make_fs_read_event(
            "legacy-observer-1",
            DEFAULT_GROUP_ID,
            "restored-r1",
            "/opt/legacy-baseline/readme.txt",
        ),
    );
    assert_eq!(restored_allow["decision"], "allow");
    assert!(OwnershipState::load(&layout).unwrap().pack.is_none());
}

#[test]
fn pack_cli_custom_params_init_verify_export_offline_e2e() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("grimsel-home");
    let analyzer_bin = find_analyzer_bin();
    let analyzer_str = analyzer_bin
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());

    // Bonus CLI smoke: `list` returns all 6 packs and `inspect` exposes multi-role infra-admin-1.
    let list_out = run_grimsel(&home, tmp.path(), &["pack", "list", "--json"]);
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json.as_array().unwrap().len(), 6);

    let inspect_out = run_grimsel(
        &home,
        tmp.path(),
        &["pack", "inspect", "cloud-devsecops-genai", "--json"],
    );
    assert!(inspect_out.status.success());
    let inspect_json: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert!(
        inspect_json["manifest"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| {
                k["agent_id"] == "infra-admin-1"
                    && k["roles"] == json!(["infra-admin", "mcp-admin"])
            })
    );

    // Fail-closed check: `pack verify` with nonexistent analyzer binary must exit non-zero.
    let missing_analyzer = run_grimsel(
        &home,
        tmp.path(),
        &[
            "pack",
            "verify",
            "starter-dev",
            "--analyzer-bin",
            "/nonexistent/path/to/grimsel-analyzer",
        ],
    );
    assert!(
        !missing_analyzer.status.success(),
        "pack verify must fail closed when analyzer binary does not exist"
    );

    // --- Case 1: starter-dev with custom workspace_root, allowed_llm_hosts, max_delegation_hops ---
    let starter_values_path = tmp.path().join("starter-values.toml");
    let starter_values_str = starter_values_path.to_string_lossy().into_owned();
    let starter_export_dir = tmp.path().join("starter-export");
    let starter_export_str = starter_export_dir.to_string_lossy().into_owned();
    let starter_offline_dir = tmp.path().join("starter-offline");
    let starter_offline_str = starter_offline_dir.to_string_lossy().into_owned();

    let init_starter = run_grimsel(
        &home,
        tmp.path(),
        &[
            "pack",
            "init",
            "starter-dev",
            "--non-interactive",
            "--out",
            &starter_values_str,
            "--param",
            "workspace_root=/srv/custom-dev",
            "--param",
            "allowed_llm_hosts=llm.acme.dev,*.ai.acme.dev",
            "--param",
            "max_delegation_hops=2",
            "--json",
        ],
    );
    assert!(
        init_starter.status.success(),
        "starter-dev init failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init_starter.stdout),
        String::from_utf8_lossy(&init_starter.stderr)
    );
    let starter_vf = PackValuesFile::load(&starter_values_path).unwrap();
    assert_eq!(starter_vf.source, PackValuesSource::Manual);
    assert!(!starter_vf.deploy.offline);

    if let Some(ref bin) = analyzer_str {
        let verify_starter = run_grimsel(
            &home,
            tmp.path(),
            &[
                "pack",
                "verify",
                "starter-dev",
                "--values",
                &starter_values_str,
                "--analyzer-bin",
                bin,
                "--json",
            ],
        );
        assert!(
            verify_starter.status.success(),
            "starter-dev verify failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&verify_starter.stdout),
            String::from_utf8_lossy(&verify_starter.stderr)
        );
        let v_json: Value = serde_json::from_slice(&verify_starter.stdout).unwrap();
        assert_eq!(v_json["passed"], true);
        assert_eq!(v_json["analyzer_gates"].as_array().unwrap().len(), 5);
    }

    let export_starter = run_grimsel(
        &home,
        tmp.path(),
        &[
            "pack",
            "export",
            "starter-dev",
            "--values",
            &starter_values_str,
            "--out",
            &starter_export_str,
            "--json",
        ],
    );
    assert!(
        export_starter.status.success(),
        "starter-dev export failed:\nstderr: {}",
        String::from_utf8_lossy(&export_starter.stderr)
    );
    assert_dir_has_no_placeholders(&starter_export_dir);

    if let Some(ref bin) = analyzer_str {
        let verify_exported = run_grimsel(
            &home,
            tmp.path(),
            &[
                "pack",
                "verify",
                &starter_export_str,
                "--analyzer-bin",
                bin,
                "--json",
            ],
        );
        assert!(
            verify_exported.status.success(),
            "starter-dev exported-dir verify failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&verify_exported.stdout),
            String::from_utf8_lossy(&verify_exported.stderr)
        );
        let ve_json: Value = serde_json::from_slice(&verify_exported.stdout).unwrap();
        assert_eq!(ve_json["passed"], true);
    }

    let mut starter_offline_args = vec![
        "pack",
        "apply",
        "starter-dev",
        "--values",
        &starter_values_str,
        "--offline",
        "--out",
        &starter_offline_str,
        "--json",
    ];
    if let Some(ref bin) = analyzer_str {
        starter_offline_args.push("--analyzer-bin");
        starter_offline_args.push(bin);
    } else {
        starter_offline_args.push("--skip-analyzer");
    }
    let apply_starter_offline = run_grimsel(&home, tmp.path(), &starter_offline_args);
    assert!(
        apply_starter_offline.status.success(),
        "starter-dev offline apply failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&apply_starter_offline.stdout),
        String::from_utf8_lossy(&apply_starter_offline.stderr)
    );
    assert_dir_has_no_placeholders(&starter_offline_dir);
    assert!(starter_offline_dir.join("pack.toml").is_file());
    assert!(starter_offline_dir.join("registry.toml").is_file());
    assert!(starter_offline_dir.join("perimeter.json").is_file());
    assert!(starter_offline_dir.join(PACK_ENV_EXAMPLE_FILENAME).is_file());
    assert!(!starter_offline_dir.join(PACK_ENV_FILENAME).exists());
    let starter_reg_raw = fs::read_to_string(starter_offline_dir.join("registry.toml")).unwrap();
    assert!(starter_reg_raw.contains("fs:/srv/custom-dev/outbox/**"));
    let starter_perim_raw = fs::read_to_string(starter_offline_dir.join("perimeter.json")).unwrap();
    assert!(starter_perim_raw.contains("\"max_delegation_hops\": 2"));
    assert!(starter_perim_raw.contains("\"llm.acme.dev\""));
    let starter_mat_vf =
        PackValuesFile::load(&starter_offline_dir.join(PACK_VALUES_FILENAME)).unwrap();
    assert!(!starter_mat_vf.deploy.offline);
    assert_eq!(starter_mat_vf.source, PackValuesSource::Manual);

    // --- Case 2: saas-privacy-residency with custom EU/CN workspaces & LLM hosts ---
    let saas_values_path = tmp.path().join("saas-values.toml");
    let saas_values_str = saas_values_path.to_string_lossy().into_owned();
    let saas_export_dir = tmp.path().join("saas-export");
    let saas_export_str = saas_export_dir.to_string_lossy().into_owned();
    let saas_offline_dir = tmp.path().join("saas-offline");
    let saas_offline_str = saas_offline_dir.to_string_lossy().into_owned();

    let init_saas = run_grimsel(
        &home,
        tmp.path(),
        &[
            "pack",
            "init",
            "saas-privacy-residency",
            "--non-interactive",
            "--out",
            &saas_values_str,
            "--param",
            "eu_workspace_id=eu-dublin-prod",
            "--param",
            "cn_workspace_id=cn-beijing-prod",
            "--param",
            "eu_llm_hosts=eu-llm.acme.com,*.eu.acme.internal",
            "--param",
            "cn_llm_hosts=cn-llm.acme.cn",
            "--json",
        ],
    );
    assert!(
        init_saas.status.success(),
        "saas-privacy-residency init failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init_saas.stdout),
        String::from_utf8_lossy(&init_saas.stderr)
    );
    let saas_vf = PackValuesFile::load(&saas_values_path).unwrap();
    assert_eq!(saas_vf.source, PackValuesSource::Manual);
    assert!(!saas_vf.deploy.offline);

    if let Some(ref bin) = analyzer_str {
        let verify_saas = run_grimsel(
            &home,
            tmp.path(),
            &[
                "pack",
                "verify",
                "saas-privacy-residency",
                "--values",
                &saas_values_str,
                "--analyzer-bin",
                bin,
                "--json",
            ],
        );
        assert!(
            verify_saas.status.success(),
            "saas-privacy-residency verify failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&verify_saas.stdout),
            String::from_utf8_lossy(&verify_saas.stderr)
        );
        let vs_json: Value = serde_json::from_slice(&verify_saas.stdout).unwrap();
        assert_eq!(vs_json["passed"], true);
        assert_eq!(vs_json["analyzer_gates"].as_array().unwrap().len(), 5);
    }

    let export_saas = run_grimsel(
        &home,
        tmp.path(),
        &[
            "pack",
            "export",
            "saas-privacy-residency",
            "--values",
            &saas_values_str,
            "--out",
            &saas_export_str,
            "--json",
        ],
    );
    assert!(
        export_saas.status.success(),
        "saas-privacy-residency export failed:\nstderr: {}",
        String::from_utf8_lossy(&export_saas.stderr)
    );
    assert_dir_has_no_placeholders(&saas_export_dir);

    if let Some(ref bin) = analyzer_str {
        let verify_saas_exported = run_grimsel(
            &home,
            tmp.path(),
            &[
                "pack",
                "verify",
                &saas_export_str,
                "--analyzer-bin",
                bin,
                "--json",
            ],
        );
        assert!(
            verify_saas_exported.status.success(),
            "saas-privacy-residency exported-dir verify failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&verify_saas_exported.stdout),
            String::from_utf8_lossy(&verify_saas_exported.stderr)
        );
        let vse_json: Value = serde_json::from_slice(&verify_saas_exported.stdout).unwrap();
        assert_eq!(vse_json["passed"], true);
    }

    let mut saas_offline_args = vec![
        "pack",
        "apply",
        "saas-privacy-residency",
        "--values",
        &saas_values_str,
        "--offline",
        "--out",
        &saas_offline_str,
        "--json",
    ];
    if let Some(ref bin) = analyzer_str {
        saas_offline_args.push("--analyzer-bin");
        saas_offline_args.push(bin);
    } else {
        saas_offline_args.push("--skip-analyzer");
    }
    let apply_saas_offline = run_grimsel(&home, tmp.path(), &saas_offline_args);
    assert!(
        apply_saas_offline.status.success(),
        "saas-privacy-residency offline apply failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&apply_saas_offline.stdout),
        String::from_utf8_lossy(&apply_saas_offline.stderr)
    );
    assert_dir_has_no_placeholders(&saas_offline_dir);
    assert!(saas_offline_dir.join("redactor.toml").is_file());
    assert!(saas_offline_dir.join("redactor-cn.toml").is_file());
    assert!(saas_offline_dir.join(PACK_ENV_EXAMPLE_FILENAME).is_file());
    assert!(!saas_offline_dir.join(PACK_ENV_FILENAME).exists());
    assert!(
        fs::read_to_string(saas_offline_dir.join("redactor.toml"))
            .unwrap()
            .contains("workspace = \"eu-dublin-prod\"")
    );
    assert!(
        fs::read_to_string(saas_offline_dir.join("redactor-cn.toml"))
            .unwrap()
            .contains("workspace = \"cn-beijing-prod\"")
    );
    let saas_mat_vf = PackValuesFile::load(&saas_offline_dir.join(PACK_VALUES_FILENAME)).unwrap();
    assert!(!saas_mat_vf.deploy.offline);
    assert_eq!(saas_mat_vf.source, PackValuesSource::Manual);
}

#[test]
fn pack_cli_wizard_routing_and_adversarial_injection_coverage() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("grimsel-home");

    // 1. Real CLI 5-question interactive wizard routes to all 6 built-in packs and writes valid pack-values.toml.
    let wizard_cases: [(&str, &str); 6] = [
        ("starter-dev", "1\nno\n1\n1\n1\n"),
        ("cloud-devsecops-genai", "1\nyes\n1\n1\n1\n"),
        ("multi-agent-enterprise", "1\nyes\n1\n1\n2\n"),
        ("saas-privacy-residency", "2\nno\n2\n2\n1\n"),
        ("finance-mlps3-zero-exfil", "3\nyes\n3\n3\n2\n"),
        ("strict-airgap-research", "4\nno\n4\n3\n3\n"),
    ];

    for (expected_pack, answers_prefix) in wizard_cases {
        let param_count = load_builtin_pack(expected_pack)
            .unwrap()
            .manifest
            .params
            .len();
        let stdin_payload = format!("{answers_prefix}{}", "\n".repeat(param_count));
        let out_path = tmp.path().join(format!("wizard-{expected_pack}.toml"));
        let out_str = out_path.to_string_lossy().into_owned();

        let output = run_grimsel_with_stdin(
            &home,
            tmp.path(),
            &["pack", "init", "--out", &out_str, "--json"],
            &stdin_payload,
        );
        assert!(
            output.status.success(),
            "interactive wizard for {expected_pack} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report_json: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report_json["pack_id"], expected_pack);
        assert_eq!(report_json["source"], "wizard");

        let saved = PackValuesFile::load(&out_path).unwrap();
        assert_eq!(saved.pack_id, expected_pack);
        assert_eq!(saved.source, PackValuesSource::Wizard);
        assert!(!saved.deploy.offline);
    }

    // 2. Real CLI fail-closed rejection of adversarial parameter injections & cross-param conflicts.
    let adversarial_init_cases: &[(&str, &[&str])] = &[
        ("starter-dev", &["workspace_root=../etc/passwd"]),
        ("starter-dev", &["workspace_root=\"/workspace\" || true"]),
        ("starter-dev", &["workspace_root=/etc/grimsel"]),
        ("starter-dev", &["workspace_root=/"]),
        ("starter-dev", &["allowed_llm_hosts=169.254.169.254"]),
        ("starter-dev", &["allowed_llm_hosts=100.100.100.200"]),
        ("starter-dev", &["allowed_llm_hosts=localhost"]),
        ("starter-dev", &["allowed_llm_hosts=127.0.0.1"]),
        ("starter-dev", &["allowed_llm_hosts=::1"]),
        ("starter-dev", &["allowed_llm_hosts=*"]),
        ("starter-dev", &["max_delegation_hops=0"]),
        ("starter-dev", &["max_delegation_hops=-1"]),
        ("starter-dev", &["max_delegation_hops=99"]),
        (
            "saas-privacy-residency",
            &["eu_workspace_id=dup-ws", "cn_workspace_id=dup-ws"],
        ),
        (
            "saas-privacy-residency",
            &[
                "eu_pii_vault_hosts=*.vault.corp.internal",
                "cn_pii_vault_hosts=cn.vault.corp.internal",
            ],
        ),
        (
            "strict-airgap-research",
            &[
                "target_repo_dir=/srv/lab",
                "frozen_harness_dir=/srv/lab/harness",
            ],
        ),
        (
            "strict-airgap-research",
            &["target_repo_dir=/workspace/private"],
        ),
        ("multi-agent-enterprise", &["bu_workspaces=bu-a,bu-b"]),
        (
            "multi-agent-enterprise",
            &["bu_workspaces=bu-a,bu-a,bu-c"],
        ),
    ];

    for (idx, (pack_id, params)) in adversarial_init_cases.iter().enumerate() {
        let out_path = tmp.path().join(format!("adversarial-{idx}.toml"));
        let out_str = out_path.to_string_lossy().into_owned();
        let mut args = vec![
            "pack",
            "init",
            *pack_id,
            "--non-interactive",
            "--out",
            &out_str,
        ];
        for p in *params {
            args.push("--param");
            args.push(*p);
        }
        let out = run_grimsel(&home, tmp.path(), &args);
        assert!(
            !out.status.success(),
            "adversarial init case #{idx} ({pack_id} {params:?}) MUST fail closed"
        );
        assert!(
            !out_path.exists(),
            "adversarial init case #{idx} must NOT create output file"
        );
    }

    // Also verify `apply --offline` rejects SSRF injection without creating output directory.
    let bad_apply_out = tmp.path().join("bad-offline-apply");
    let bad_apply_str = bad_apply_out.to_string_lossy().into_owned();
    let bad_apply = run_grimsel(
        &home,
        tmp.path(),
        &[
            "pack",
            "apply",
            "starter-dev",
            "--offline",
            "--skip-analyzer",
            "--out",
            &bad_apply_str,
            "--param",
            "allowed_llm_hosts=169.254.169.254",
        ],
    );
    assert!(!bad_apply.status.success());
    assert!(!bad_apply_out.exists());
}
