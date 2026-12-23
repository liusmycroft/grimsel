use std::collections::BTreeSet;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

use dbox_cli::credentials::check_mode_0600;
use dbox_cli::governance::{GovernanceTarget, key_list, policy_get, policy_list, registry_get};
use dbox_cli::http_client::{HttpClient, UreqHttpClient};
use dbox_cli::rsi::{RSI_ENV_FILENAME, RSI_MANAGED_MARKER_FILENAME};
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
    fn start(admin_key: &str) -> Self {
        let bin = find_dbox_server_bin();
        let root = workspace_root();
        let registry = root.join("deploy/dbox-server/registry.toml");
        let policy_dir = root.join("deploy/dbox-server/policies");
        let addr = allocate_loopback_addr();
        let base_url = format!("http://{addr}");

        let mut child = Command::new(&bin)
            .args([
                "--ephemeral",
                "--listen",
                &addr,
                "--registry",
                registry.to_str().expect("utf8 registry path"),
                "--policy-dir",
                policy_dir.to_str().expect("utf8 policy_dir path"),
                "--admin-key",
                admin_key,
                "--delegation-key",
                "k1=test-rsi-delegation-signing-secret-0001",
                "--approval-key",
                "test-rsi-approval-signing-secret-0001",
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

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for EphemeralDboxServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run_grimsel(
    home: &Path,
    cwd: &Path,
    pdp_url: &str,
    admin_key: &str,
    args: &[&str],
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_grimsel"))
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GRIMSEL_HOME", home)
        .env("GRIMSEL_URL", pdp_url)
        .env("GRIMSEL_ADMIN_KEY", admin_key)
        .args(args)
        .output()
        .expect("execute grimsel binary")
}

#[test]
fn rsi_live_ephemeral_server_additive_multi_workspace_cwd_independence_and_exact_restore() {
    let admin_key = concat!("grk_", "adm_", "live_e2e_0001");
    let server = EphemeralDboxServer::start(admin_key);
    let client = UreqHttpClient::new();
    let target = server.target();

    // 1. Snapshot exact initial starter documents and registry.
    let initial_docs = policy_list(&client, &target).expect("initial GET /v1/policies/documents");
    let initial_reg = registry_get(&client, &target).expect("initial GET /v1/registry");
    assert_eq!(
        initial_docs.documents.len(),
        7,
        "stock starter server should start with 7 documents"
    );
    assert!(
        initial_docs.documents.iter().all(|d| d.enabled),
        "all 7 starter documents must initially be enabled"
    );
    let initial_doc_ids: BTreeSet<String> = initial_docs
        .documents
        .iter()
        .map(|d| d.id.clone())
        .collect();
    let initial_reg_hash = initial_reg.registry.canonical_hash();
    let initial_roles = initial_reg.registry.roles.clone();
    let initial_agent_ids: BTreeSet<String> = initial_reg
        .registry
        .agents
        .iter()
        .map(|a| a.id.clone())
        .collect();
    let initial_resource_ids: BTreeSet<String> = initial_reg
        .registry
        .resources
        .iter()
        .map(|r| r.id.clone())
        .collect();

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("grimsel-home");
    let subdir_a = tmp.path().join("subdir-a");
    let subdir_b = tmp.path().join("subdir-b");
    fs::create_dir_all(&subdir_a).unwrap();
    fs::create_dir_all(&subdir_b).unwrap();

    // 2. Run `grimsel rsi init --workspace rsi-prod` with all 6 custom dirs & relative `--output-dir out-prod` from subdir_a.
    let init_prod = run_grimsel(
        &home,
        &subdir_a,
        &server.base_url,
        admin_key,
        &[
            "rsi",
            "init",
            "--workspace",
            "rsi-prod",
            "--output-dir",
            "out-prod",
            "--target-dir",
            "/data/a/target",
            "--candidates-dir",
            "/data/a/candidates",
            "--harness-dir",
            "/data/a/harness",
            "--knowledge-dir",
            "/data/a/knowledge",
            "--delivery-dir",
            "/data/a/delivery",
            "--private-dir",
            "/data/a/private",
            "--skip-analyzer",
            "--json",
        ],
    );
    assert!(
        init_prod.status.success(),
        "rsi init rsi-prod failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init_prod.stdout),
        String::from_utf8_lossy(&init_prod.stderr)
    );
    let init_prod_json: Value = serde_json::from_slice(&init_prod.stdout).unwrap();
    let expected_prod_out = subdir_a.join("out-prod");
    assert_eq!(
        PathBuf::from(init_prod_json["output_dir"].as_str().unwrap()),
        expected_prod_out
    );

    // Verify 00-global-guardrails stayed enabled, starter roles/agents intact, 5 keys active, 0600 rsi.env with abs path & custom dirs.
    let docs_after_prod = policy_list(&client, &target).unwrap();
    assert_eq!(docs_after_prod.documents.len(), 11);
    assert!(
        docs_after_prod
            .documents
            .iter()
            .any(|d| d.id == "00-global-guardrails" && d.enabled),
        "00-global-guardrails must remain enabled in default additive merge mode"
    );
    assert!(docs_after_prod.documents.iter().all(|d| d.enabled));

    let reg_after_prod = registry_get(&client, &target).unwrap();
    for starter_role in initial_roles.keys() {
        assert!(
            reg_after_prod.registry.roles.contains_key(starter_role),
            "starter role '{starter_role}' must be preserved"
        );
    }
    for starter_agent in &initial_agent_ids {
        assert!(
            reg_after_prod
                .registry
                .agents
                .iter()
                .any(|a| &a.id == starter_agent),
            "starter agent '{starter_agent}' must be preserved"
        );
    }
    assert!(reg_after_prod.registry.roles.contains_key("evolver"));
    assert!(
        reg_after_prod
            .registry
            .agents
            .iter()
            .any(|a| a.id == "rsi-evolver")
    );

    let keys_after_prod = key_list(&client, &target).unwrap();
    let active_prod_keys: Vec<_> = keys_after_prod
        .keys
        .iter()
        .filter(|k| !k.revoked && k.workspace_id == "rsi-prod")
        .collect();
    assert_eq!(active_prod_keys.len(), 5);

    let env_prod = expected_prod_out.join(RSI_ENV_FILENAME);
    assert!(env_prod.is_file());
    assert!(check_mode_0600(&env_prod).unwrap());
    let env_prod_raw = fs::read_to_string(&env_prod).unwrap();
    assert!(env_prod_raw.contains(&format!(
        "export GRIMSEL_INFERRSI_TEMPLATE_DIR='{}'",
        expected_prod_out.display()
    )));
    for export_line in [
        "export GRIMSEL_RSI_TARGET_DIR='/data/a/target'",
        "export GRIMSEL_RSI_CANDIDATES_DIR='/data/a/candidates'",
        "export GRIMSEL_RSI_HARNESS_DIR='/data/a/harness'",
        "export GRIMSEL_RSI_KNOWLEDGE_DIR='/data/a/knowledge'",
        "export GRIMSEL_RSI_DELIVERY_DIR='/data/a/delivery'",
        "export GRIMSEL_RSI_PRIVATE_DIR='/data/a/private'",
    ] {
        assert!(
            env_prod_raw.contains(export_line),
            "rsi.env missing {export_line}:\n{env_prod_raw}"
        );
    }
    let marker_raw = fs::read_to_string(expected_prod_out.join(RSI_MANAGED_MARKER_FILENAME)).unwrap();
    assert_eq!(marker_raw.trim(), "workspace=rsi-prod");

    // 3. Run `grimsel rsi status` from a DIFFERENT cwd (subdir_b) -> all files found & healthy!
    let status_prod = run_grimsel(
        &home,
        &subdir_b,
        &server.base_url,
        admin_key,
        &["rsi", "status", "--workspace", "rsi-prod", "--json"],
    );
    assert!(
        status_prod.status.success(),
        "rsi status failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&status_prod.stdout),
        String::from_utf8_lossy(&status_prod.stderr)
    );
    let status_prod_json: Value = serde_json::from_slice(&status_prod.stdout).unwrap();
    assert_eq!(status_prod_json["configured"], true);
    assert_eq!(status_prod_json["pending_cleanup"], false);
    assert_eq!(status_prod_json["files"]["registry_present"], true);
    assert_eq!(status_prod_json["files"]["box_template_present"], true);
    assert_eq!(status_prod_json["files"]["env_file_present"], true);
    assert_eq!(status_prod_json["files"]["env_file_mode_0600"], true);
    let policies_map = status_prod_json["files"]["policies_present"]
        .as_object()
        .unwrap();
    assert_eq!(policies_map.len(), 4);
    assert!(policies_map.values().all(|v| v.as_bool() == Some(true)));
    let status_keys = status_prod_json["keys"].as_array().unwrap();
    assert_eq!(status_keys.len(), 5);
    assert!(status_keys.iter().all(|k| k["status"] == "active"));

    // 4. Run `grimsel rsi init --workspace rsi-dev --target-dir /data/b/target` -> BOTH coexist cleanly!
    let init_dev = run_grimsel(
        &home,
        &subdir_b,
        &server.base_url,
        admin_key,
        &[
            "rsi",
            "init",
            "--workspace",
            "rsi-dev",
            "--target-dir",
            "/data/b/target",
            "--skip-analyzer",
            "--json",
        ],
    );
    assert!(
        init_dev.status.success(),
        "rsi init rsi-dev failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init_dev.stdout),
        String::from_utf8_lossy(&init_dev.stderr)
    );

    let reg_both = registry_get(&client, &target).unwrap();
    let target_res = reg_both
        .registry
        .resources
        .iter()
        .find(|r| r.id == "rsi-target-repo")
        .unwrap();
    assert!(target_res.matchers.contains(&"fs:/data/a/target/**".to_string()));
    assert!(target_res.matchers.contains(&"fs:/data/b/target/**".to_string()));

    let evolver_both = policy_get(&client, &target, "rsi-role-evolver").unwrap();
    assert!(evolver_both.source.contains("/data/a/target"));
    assert!(evolver_both.source.contains("/data/b/target"));

    let keys_both = key_list(&client, &target).unwrap();
    assert_eq!(
        keys_both.keys.iter().filter(|k| !k.revoked).count(),
        10,
        "both rsi-prod and rsi-dev should have 5 active keys each"
    );

    // 5. Run `grimsel rsi detach --workspace rsi-prod` from subdir_b -> rsi-prod cleaned, rsi-dev remains healthy!
    let detach_prod = run_grimsel(
        &home,
        &subdir_b,
        &server.base_url,
        admin_key,
        &["rsi", "detach", "--workspace", "rsi-prod", "--json"],
    );
    assert!(
        detach_prod.status.success(),
        "rsi detach rsi-prod failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&detach_prod.stdout),
        String::from_utf8_lossy(&detach_prod.stderr)
    );
    let detach_prod_json: Value = serde_json::from_slice(&detach_prod.stdout).unwrap();
    assert_eq!(detach_prod_json["detached"], true);
    assert_eq!(detach_prod_json["partial_cleanup"], false);
    assert!(
        !expected_prod_out.exists(),
        "subdir_a/out-prod must be cleaned even when detach is invoked from subdir_b"
    );

    let reg_after_det_prod = registry_get(&client, &target).unwrap();
    let target_res_dev_only = reg_after_det_prod
        .registry
        .resources
        .iter()
        .find(|r| r.id == "rsi-target-repo")
        .unwrap();
    assert!(
        !target_res_dev_only
            .matchers
            .contains(&"fs:/data/a/target/**".to_string()),
        "detached rsi-prod custom dir must be removed from live server registry"
    );
    assert!(
        target_res_dev_only
            .matchers
            .contains(&"fs:/data/b/target/**".to_string()),
        "remaining rsi-dev custom dir must stay in live server registry"
    );
    let evolver_dev_only = policy_get(&client, &target, "rsi-role-evolver").unwrap();
    assert!(!evolver_dev_only.source.contains("/data/a/target"));
    assert!(evolver_dev_only.source.contains("/data/b/target"));

    let keys_after_det_prod = key_list(&client, &target).unwrap();
    assert_eq!(
        keys_after_det_prod
            .keys
            .iter()
            .filter(|k| !k.revoked && k.workspace_id == "rsi-prod")
            .count(),
        0
    );
    assert_eq!(
        keys_after_det_prod
            .keys
            .iter()
            .filter(|k| !k.revoked && k.workspace_id == "rsi-dev")
            .count(),
        5
    );

    // Verify rsi-dev status is still completely healthy.
    let status_dev = run_grimsel(
        &home,
        &subdir_a,
        &server.base_url,
        admin_key,
        &["rsi", "status", "--workspace", "rsi-dev", "--json"],
    );
    assert!(status_dev.status.success());
    let status_dev_json: Value = serde_json::from_slice(&status_dev.stdout).unwrap();
    assert_eq!(status_dev_json["configured"], true);
    assert!(
        status_dev_json["keys"]
            .as_array()
            .unwrap()
            .iter()
            .all(|k| k["status"] == "active")
    );

    // 6. Run `grimsel rsi detach --workspace rsi-dev` (last active) -> exact original starter docs & registry restored!
    let detach_dev = run_grimsel(
        &home,
        &subdir_a,
        &server.base_url,
        admin_key,
        &["rsi", "detach", "--workspace", "rsi-dev", "--json"],
    );
    assert!(
        detach_dev.status.success(),
        "rsi detach rsi-dev failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&detach_dev.stdout),
        String::from_utf8_lossy(&detach_dev.stderr)
    );
    let detach_dev_json: Value = serde_json::from_slice(&detach_dev.stdout).unwrap();
    assert_eq!(detach_dev_json["detached"], true);
    assert_eq!(detach_dev_json["partial_cleanup"], false);
    assert_eq!(detach_dev_json["registry_restored"], true);
    assert_eq!(
        detach_dev_json["deleted_policy_docs"]
            .as_array()
            .unwrap()
            .len(),
        4
    );

    let final_docs = policy_list(&client, &target).unwrap();
    let final_doc_ids: BTreeSet<String> = final_docs
        .documents
        .iter()
        .map(|d| d.id.clone())
        .collect();
    assert_eq!(
        final_doc_ids, initial_doc_ids,
        "all 4 owned RSI docs must be deleted leaving exact 7 starter docs"
    );
    assert!(
        final_docs.documents.iter().all(|d| d.enabled),
        "all 7 original starter documents must remain enabled"
    );

    let final_reg = registry_get(&client, &target).unwrap();
    assert_eq!(final_reg.registry.roles, initial_roles);
    let final_agent_ids: BTreeSet<String> = final_reg
        .registry
        .agents
        .iter()
        .map(|a| a.id.clone())
        .collect();
    let final_resource_ids: BTreeSet<String> = final_reg
        .registry
        .resources
        .iter()
        .map(|r| r.id.clone())
        .collect();
    assert_eq!(final_agent_ids, initial_agent_ids);
    assert_eq!(final_resource_ids, initial_resource_ids);
    assert_eq!(
        final_reg.registry.canonical_hash(),
        initial_reg_hash,
        "live registry after last detach must exactly match initial starter registry"
    );

    let final_keys = key_list(&client, &target).unwrap();
    assert!(
        final_keys.keys.iter().all(|k| k.revoked),
        "all 10 RSI agent keys must be revoked"
    );

    let state = OwnershipState::load(&dbox_cli::paths::HomeLayout::from_root(&home)).unwrap();
    assert!(state.rsi.is_none());
}

#[test]
fn rsi_live_ephemeral_server_replace_model_restores_and_unreachable_detach_exits_nonzero() {
    let admin_key = concat!("grk_", "adm_", "live_e2e_0002");
    let server = EphemeralDboxServer::start(admin_key);
    let client = UreqHttpClient::new();
    let target = server.target();

    let initial_reg_hash = registry_get(&client, &target)
        .unwrap()
        .registry
        .canonical_hash();
    let initial_doc_ids: BTreeSet<String> = policy_list(&client, &target)
        .unwrap()
        .documents
        .iter()
        .map(|d| d.id.clone())
        .collect();

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("grimsel-home");
    let cwd = tmp.path();

    // 1. Explicit --replace-model replaces registry & disables 00-global-guardrails, then detach restores both.
    let init_rep = run_grimsel(
        &home,
        cwd,
        &server.base_url,
        admin_key,
        &[
            "rsi",
            "init",
            "--workspace",
            "replace-ws",
            "--replace-model",
            "--skip-analyzer",
            "--json",
        ],
    );
    assert!(
        init_rep.status.success(),
        "replace-model init failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init_rep.stdout),
        String::from_utf8_lossy(&init_rep.stderr)
    );
    let mid_docs = policy_list(&client, &target).unwrap();
    assert!(
        mid_docs
            .documents
            .iter()
            .any(|d| d.id == "00-global-guardrails" && !d.enabled)
    );
    assert!(
        !registry_get(&client, &target)
            .unwrap()
            .registry
            .roles
            .contains_key("coder")
    );

    let detach_rep = run_grimsel(
        &home,
        cwd,
        &server.base_url,
        admin_key,
        &["rsi", "detach", "--workspace", "replace-ws", "--json"],
    );
    assert!(detach_rep.status.success());
    let detach_rep_json: Value = serde_json::from_slice(&detach_rep.stdout).unwrap();
    assert_eq!(detach_rep_json["detached"], true);
    assert_eq!(detach_rep_json["registry_restored"], true);
    assert_eq!(
        detach_rep_json["reenabled_policy_docs"],
        serde_json::json!(["00-global-guardrails"])
    );
    let restored_docs = policy_list(&client, &target).unwrap();
    assert_eq!(
        restored_docs
            .documents
            .iter()
            .map(|d| d.id.clone())
            .collect::<BTreeSet<_>>(),
        initial_doc_ids
    );
    assert!(restored_docs.documents.iter().all(|d| d.enabled));
    assert_eq!(
        registry_get(&client, &target)
            .unwrap()
            .registry
            .canonical_hash(),
        initial_reg_hash
    );

    // 2. Partial detach when PDP goes unreachable must exit non-zero and retain recovery state!
    let init_down = run_grimsel(
        &home,
        cwd,
        &server.base_url,
        admin_key,
        &[
            "rsi",
            "init",
            "--workspace",
            "outage-ws",
            "--skip-analyzer",
            "--json",
        ],
    );
    assert!(init_down.status.success());

    let pdp_url = server.base_url.clone();
    server.stop();

    let failed_detach = run_grimsel(
        &home,
        cwd,
        &pdp_url,
        admin_key,
        &["rsi", "detach", "--workspace", "outage-ws", "--json"],
    );
    assert!(
        !failed_detach.status.success(),
        "detach against unreachable PDP must exit with non-zero status"
    );
    let failed_json: Value = serde_json::from_slice(&failed_detach.stdout).unwrap();
    assert_eq!(failed_json["detached"], false);
    assert_eq!(failed_json["partial_cleanup"], true);
    assert_eq!(
        failed_json["remaining_key_ids"].as_array().unwrap().len(),
        5
    );

    // Verify status surfaces pending_cleanup cleanly and state.json retains all 5 keys + baseline.
    let status_out = run_grimsel(
        &home,
        cwd,
        &pdp_url,
        admin_key,
        &["rsi", "status", "--workspace", "outage-ws", "--json"],
    );
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["pending_cleanup"], true);
    assert_eq!(status_json["pdp_reachable"], false);

    let state = OwnershipState::load(&dbox_cli::paths::HomeLayout::from_root(&home)).unwrap();
    let rsi = state.rsi.expect("recovery state must be retained");
    assert_eq!(rsi.workspaces["outage-ws"].keys.len(), 5);
    assert!(rsi.pdp_baselines.contains_key(&pdp_url));
}
