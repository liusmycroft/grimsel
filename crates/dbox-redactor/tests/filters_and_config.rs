use std::fs;
use std::path::PathBuf;
use std::process::Command;

use dbox_redactor::{
    CompiledConfig, EvaluateMode, FilterEngine, GlobPattern, PRESET_SECRETS_DEFAULT,
    RedactorConfig, RedactorError, ReviewContext, sha256_hex, test_file,
};
use tempfile::TempDir;

fn base_config_toml(filters_section: &str) -> String {
    format!(
        r#"
[server]
url = "http://127.0.0.1:8080"
agent_id = "redactor"
workspace = "prod-service"
agent_key_env = "GRIMSEL_REDACTOR_KEY"

[watch]
path_mappings = [
  {{ sandbox_prefix = "/workspace/outbox", host_dir = "/tmp/outbox" }}
]
include_globs = ["/workspace/outbox/**"]
exclude_globs = ["/workspace/outbox/**/*.tmp"]
max_file_bytes = 2097152
reject_binary = true

[review]
allowed_conf_classes = ["secret:env"]
allow_untrusted_integ = false

{filters_section}
"#
    )
}

fn sample_ctx(bytes: &[u8]) -> ReviewContext {
    ReviewContext {
        path: "/workspace/outbox/handoff.md".to_string(),
        workspace_id: "prod-service".to_string(),
        object_ref: "inode:1:42".to_string(),
        object_version: 3,
        content_sha256: sha256_hex(bytes),
    }
}

#[test]
fn example_toml_parses_and_compiles_cleanly() {
    let example_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/dbox-server/redactor.example.toml");
    let compiled = CompiledConfig::from_file(&example_path)
        .expect("deploy/dbox-server/redactor.example.toml must compile cleanly");
    assert_eq!(compiled.server.agent_id, "redactor");
    assert_eq!(compiled.server.workspace, "prod-service");
    assert_eq!(compiled.server.agent_key_env, "GRIMSEL_REDACTOR_KEY");
    assert_eq!(compiled.watch.max_file_bytes, 2_097_152);
    assert!(compiled.watch.reject_binary);
    assert!(!compiled.review.allow_untrusted_integ);
    assert!(compiled.review.allowed_conf_classes.contains("secret:env"));
    assert_eq!(
        compiled.filters.active_presets(),
        &[PRESET_SECRETS_DEFAULT.to_string()]
    );
    assert_eq!(compiled.filters.custom_regex_count(), 1);
}

#[test]
fn config_validation_fails_closed_on_invalid_inputs() {
    // Unknown builtin preset
    let bad_preset = base_config_toml(
        r#"
[filters]
builtin_presets = ["nonexistent-preset"]
"#,
    );
    assert!(matches!(
        CompiledConfig::from_toml_str(&bad_preset),
        Err(RedactorError::Config(_))
    ));

    // Zero filters configured
    let zero_filters = base_config_toml(
        r#"
[filters]
builtin_presets = []
"#,
    );
    assert!(matches!(
        CompiledConfig::from_toml_str(&zero_filters),
        Err(RedactorError::Config(_))
    ));

    // Invalid regex pattern
    let bad_regex = base_config_toml(
        r#"
[filters]
[[filters.regex]]
id = "broken"
mode = "deny"
pattern = "(unclosed"
"#,
    );
    assert!(matches!(
        CompiledConfig::from_toml_str(&bad_regex),
        Err(RedactorError::Config(_))
    ));

    // Empty allowed_conf_classes
    let empty_classes = r#"
[server]
url = "http://127.0.0.1:8080"
agent_id = "redactor"
workspace = "prod-service"

[watch]
path_mappings = [{ sandbox_prefix = "/workspace/outbox", host_dir = "/tmp" }]
include_globs = ["/workspace/outbox/**"]

[review]
allowed_conf_classes = []

[filters]
builtin_presets = ["secrets-default"]
"#;
    assert!(matches!(
        CompiledConfig::from_toml_str(empty_classes),
        Err(RedactorError::Config(_))
    ));

    // Invalid glob with unclosed character class
    assert!(matches!(
        GlobPattern::compile("/workspace/[unclosed"),
        Err(RedactorError::Config(_))
    ));

    // Unknown TOML field rejected fail-closed
    let typo_field = r#"
[server]
url = "http://127.0.0.1:8080"
agent_id = "redactor"
workspace = "prod-service"

[watch]
path_mappings = [{ sandbox_prefix = "/workspace/outbox", host_dir = "/tmp" }]
include_globs = ["/workspace/outbox/**"]

[review]
allowed_conf_classes = ["secret:env"]
allow_untrusted_integrity = true

[filters]
builtin_presets = ["secrets-default"]
"#;
    assert!(matches!(
        RedactorConfig::from_toml_str(typo_field),
        Err(RedactorError::Config(_))
    ));
}

#[test]
fn config_forbids_sensitive_env_passthrough_in_scripts() {
    let forbidden_vars = [
        "GRIMSEL_REDACTOR_KEY",
        "grimsel_redactor_key",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "MY_API_KEY",
        "DB_PASSWORD",
        "GRIMSEL_REVIEW_PATH",
    ];
    for var in forbidden_vars {
        let toml = base_config_toml(&format!(
            r#"
[filters]
[[filters.script]]
id = "check"
command = ["python3", "-c", "pass"]
env_passthrough = ["{var}"]
"#
        ));
        let err = CompiledConfig::from_toml_str(&toml)
            .expect_err(&format!("env_passthrough must forbid {var}"));
        assert!(matches!(err, RedactorError::Config(_)));
    }

    // Also forbid custom agent_key_env even if its name lacks KEY/TOKEN/SECRET.
    let custom_env_toml = r#"
[server]
url = "http://127.0.0.1:8080"
agent_id = "redactor"
workspace = "prod-service"
agent_key_env = "MY_CUSTOM_CRED_HOLDER"

[watch]
path_mappings = [{ sandbox_prefix = "/workspace/outbox", host_dir = "/tmp" }]
include_globs = ["/workspace/outbox/**"]

[review]
allowed_conf_classes = ["secret:env"]

[filters]
[[filters.script]]
id = "check"
command = ["python3", "-c", "pass"]
env_passthrough = ["MY_CUSTOM_CRED_HOLDER"]
"#;
    assert!(matches!(
        CompiledConfig::from_toml_str(custom_env_toml),
        Err(RedactorError::Config(_))
    ));

    // Safe non-secret env variable is accepted.
    let safe_toml = base_config_toml(
        r#"
[filters]
[[filters.script]]
id = "check"
command = ["python3", "-c", "pass"]
env_passthrough = ["CUSTOM_POLICY_PROFILE"]
"#,
    );
    assert!(CompiledConfig::from_toml_str(&safe_toml).is_ok());
}

#[test]
fn glob_patterns_match_and_exclude_accurately() {
    let toml = base_config_toml(
        r#"
[filters]
builtin_presets = ["secrets-default"]
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&toml).unwrap();
    assert!(compiled.matches_watch_globs("/workspace/outbox/handoff.md"));
    assert!(compiled.matches_watch_globs("/workspace/outbox/nested/report.md"));
    assert!(!compiled.matches_watch_globs("/workspace/outbox/scratch.tmp"));
    assert!(!compiled.matches_watch_globs("/workspace/outbox/nested/scratch.tmp"));
    assert!(!compiled.matches_watch_globs("/workspace/outbox-other/handoff.md"));
    assert!(!compiled.matches_watch_globs("/workspace/private/notes.md"));

    let single = GlobPattern::compile("/workspace/outbox/*.md").unwrap();
    assert!(single.is_match("/workspace/outbox/a.md"));
    assert!(!single.is_match("/workspace/outbox/sub/a.md"));
}

#[tokio::test]
async fn secrets_default_detects_all_secret_classes_and_passes_clean_markdown() {
    let toml = base_config_toml(
        r#"
[filters]
builtin_presets = ["secrets-default"]
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&toml).unwrap();

    let clean_handoff = b"# Handoff Summary\n\n\
        Completed the database migration plan and verified 42 unit tests.\n\
        Endpoint reference: postgres://db.internal:5432/app (no credentials included).\n\
        Remember to rotate service tokens on the weekly schedule.\n";
    let clean_ctx = sample_ctx(clean_handoff);
    let clean_res = compiled
        .filters
        .evaluate_bytes(
            clean_handoff,
            &clean_ctx.content_sha256,
            true,
            &clean_ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(
        clean_res.approved,
        "clean handoff must pass, got: {:?}",
        clean_res.rejection_reason
    );

    let secret_cases: &[(&str, &str, &str)] = &[
        (
            "aws",
            concat!("AKIA", "IOSFODNN7EXAMPLE"),
            "secrets-default:aws_access_key",
        ),
        (
            "github_classic",
            concat!("ghp", "_1234567890abcdef1234567890abcdef1234"),
            "secrets-default:github_pat",
        ),
        (
            "github_fine_grained",
            concat!("github_pat", "_11ABCDEF0123456789_abcdef0123456789ABCDEF"),
            "secrets-default:github_pat",
        ),
        (
            "github_oauth",
            concat!("gho", "_abcdef1234567890abcdef1234567890abcd"),
            "secrets-default:github_pat",
        ),
        (
            "github_install",
            concat!("ghs", "_abcdef1234567890abcdef1234567890abcd"),
            "secrets-default:github_pat",
        ),
        (
            "openai",
            concat!("sk-", "proj-abcdefghijklmnopqrstuvwxyz0123456789"),
            "secrets-default:openai_api_key",
        ),
        (
            "anthropic",
            concat!("sk-", "ant-api03-abcdefghijklmnopqrstuvwxyz012345"),
            "secrets-default:anthropic_api_key",
        ),
        (
            "google",
            concat!("AIza", "SyDummyKeyValue1234567890abcdefghijk"),
            "secrets-default:google_api_key",
        ),
        (
            "pem",
            concat!("-----BEGIN ", "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQE"),
            "secrets-default:pem_private_key",
        ),
        (
            "jwt",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "secrets-default:jwt_token",
        ),
        (
            "postgres_url",
            "postgresql://appuser:sup3rs3cr3t@db.internal:5432/prod",
            "secrets-default:db_connection_url",
        ),
        (
            "redis_url",
            "redis://default:r3d1spass@cache.internal:6379/0",
            "secrets-default:db_connection_url",
        ),
        (
            "env_secret",
            "SERVICE_API_KEY=\"my_live_secret_value_999\"",
            "secrets-default:env_secret_assignment",
        ),
        (
            "grimsel_agent_key",
            concat!("grk_", "agt_", "0123456789abcdef0123456789abcdef"),
            "secrets-default:grimsel_key",
        ),
        (
            "grimsel_admin_key",
            concat!("grk_", "adm_", "fedcba9876543210fedcba9876543210"),
            "secrets-default:grimsel_key",
        ),
    ];

    for (label, secret_value, expected_rule) in secret_cases {
        let doc = format!("# Report\n\nLeaked item: {secret_value}\n");
        let ctx = sample_ctx(doc.as_bytes());
        let outcome = compiled
            .filters
            .evaluate_bytes(
                doc.as_bytes(),
                &ctx.content_sha256,
                true,
                &ctx,
                EvaluateMode::EvaluateAll,
            )
            .await
            .unwrap();
        assert!(!outcome.approved, "case '{label}' must be rejected");
        assert!(
            outcome
                .findings
                .iter()
                .any(|f| !f.passed && f.filter_id == *expected_rule),
            "case '{label}' expected rule '{expected_rule}', findings: {:?}",
            outcome.findings
        );
        // Never leak the matched secret value into rejection reason or findings.
        let serialized = serde_json::to_string(&outcome).unwrap();
        assert!(
            !serialized.contains(secret_value),
            "case '{label}' leaked secret material into FilterOutcome"
        );
    }
}

#[tokio::test]
async fn custom_regex_deny_and_allow_rules() {
    let toml = base_config_toml(
        r#"
[filters]
[[filters.regex]]
id = "require_header"
mode = "allow"
pattern = "(?m)^# Handoff Summary$"
message = "handoff must include '# Handoff Summary' heading"

[[filters.regex]]
id = "require_status"
mode = "allow"
pattern = "(?m)^Status: Ready$"
message = "handoff must include 'Status: Ready'"

[[filters.regex]]
id = "deny_internal_token"
mode = "deny"
pattern = '(?i)corp_token\s*=\s*\S+'
message = "detected corporate token assignment"
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&toml).unwrap();

    // Passes when all allow rules match and no deny rule matches.
    let good = b"# Handoff Summary\nStatus: Ready\nAll checks clean.\n";
    let ctx = sample_ctx(good);
    let res = compiled
        .filters
        .evaluate_bytes(
            good,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(res.approved);

    // Fails when one of the allow rules is missing.
    let missing_status = b"# Handoff Summary\nAll checks clean.\n";
    let ctx2 = sample_ctx(missing_status);
    let res2 = compiled
        .filters
        .evaluate_bytes(
            missing_status,
            &ctx2.content_sha256,
            true,
            &ctx2,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!res2.approved);
    assert!(
        res2.rejection_reason
            .as_deref()
            .unwrap()
            .contains("require_status")
    );

    // Fails when deny rule matches even if all allow rules match.
    let denied = b"# Handoff Summary\nStatus: Ready\ncorp_token = topsecret99\n";
    let ctx3 = sample_ctx(denied);
    let res3 = compiled
        .filters
        .evaluate_bytes(
            denied,
            &ctx3.content_sha256,
            true,
            &ctx3,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!res3.approved);
    assert!(
        res3.rejection_reason
            .as_deref()
            .unwrap()
            .contains("deny_internal_token")
    );
    assert!(!res3.rejection_reason.unwrap().contains("topsecret99"));
}

#[tokio::test]
async fn script_filter_exit_codes_json_timeout_output_cap_and_env_isolation() {
    // 1. Exit 0 pass + stdin verification + metadata env vars
    let pass_toml = base_config_toml(
        r#"
[filters]
[[filters.script]]
id = "py_pass"
command = [
  "python3", "-c",
  "import os, sys; data = sys.stdin.read(); assert 'clean payload' in data; assert os.environ['GRIMSEL_REVIEW_WORKSPACE'] == 'prod-service'; assert os.environ['GRIMSEL_REVIEW_OBJECT_VERSION'] == '3'; assert len(os.environ['GRIMSEL_REVIEW_SHA256']) == 64"
]
pass_stdin = true
json_output = false
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&pass_toml).unwrap();
    let payload = b"clean payload for script check\n";
    let ctx = sample_ctx(payload);
    let outcome = compiled
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(outcome.approved, "expected pass, got {:?}", outcome);
    assert_eq!(outcome.findings[0].engine, FilterEngine::Script);

    // 2. Exit 1 fail: raw arbitrary stderr is NEVER forwarded into rejection_reason
    let synthetic_aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
    let fail_toml = base_config_toml(&format!(
        r#"
[filters]
[[filters.script]]
id = "py_fail"
command = [
  "python3", "-c",
  "import sys; sys.stderr.write('INTERNAL_UNPATTERNED_LINE_42 blocked key {synthetic_aws} in output'); sys.exit(1)"
]
"#
    ));
    let compiled = CompiledConfig::from_toml_str(&fail_toml).unwrap();
    let outcome = compiled
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!outcome.approved);
    let reason = outcome.rejection_reason.unwrap();
    assert_eq!(reason, "script:py_fail: exited with status 1");
    assert!(
        !reason.contains(synthetic_aws),
        "secret must never leak from script stderr"
    );
    assert!(
        !reason.contains("INTERNAL_UNPATTERNED_LINE_42"),
        "raw arbitrary stderr must never be forwarded into review_reason"
    );

    // 2b. Structured JSON denial reason IS extracted, scrubbed of secrets, and length-capped.
    let long_reason = format!("blocked {synthetic_aws} {}", "x".repeat(400));
    let json_scrub_toml = base_config_toml(&format!(
        r#"
[filters]
[[filters.script]]
id = "py_json_scrub"
command = [
  "python3", "-c",
  "import json, sys; print(json.dumps({{'allow': False, 'reason': '{long_reason}'}})); sys.exit(1)"
]
"#
    ));
    let compiled = CompiledConfig::from_toml_str(&json_scrub_toml).unwrap();
    let scrubbed = compiled
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!scrubbed.approved);
    let scrubbed_reason = scrubbed.rejection_reason.unwrap();
    assert!(
        scrubbed_reason.starts_with("script:py_json_scrub: exited with status 1: "),
        "unexpected structured reason: {scrubbed_reason}"
    );
    assert!(scrubbed_reason.contains("[REDACTED]"));
    assert!(!scrubbed_reason.contains(synthetic_aws));
    assert!(
        scrubbed_reason.len() < 260,
        "structured reason must be length-capped, got len={}",
        scrubbed_reason.len()
    );

    // 3. json_output = true: allow, deny, malformed, missing allow
    let json_allow_toml = base_config_toml(
        r#"
[filters]
[[filters.script]]
id = "py_json_allow"
command = ["python3", "-c", "print('{\"allow\": true, \"reason\": \"looks clean\"}')"]
json_output = true
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&json_allow_toml).unwrap();
    assert!(
        compiled
            .filters
            .evaluate_bytes(
                payload,
                &ctx.content_sha256,
                true,
                &ctx,
                EvaluateMode::EvaluateAll
            )
            .await
            .unwrap()
            .approved
    );

    let json_deny_toml = base_config_toml(
        r#"
[filters]
[[filters.script]]
id = "py_json_deny"
command = ["python3", "-c", "print('{\"allow\": false, \"reason\": \"policy rejected\"}')"]
json_output = true
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&json_deny_toml).unwrap();
    let denied = compiled
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!denied.approved);
    assert!(
        denied
            .rejection_reason
            .as_deref()
            .unwrap()
            .contains("policy rejected")
    );

    let json_malformed_toml = base_config_toml(
        r#"
[filters]
[[filters.script]]
id = "py_json_bad"
command = ["python3", "-c", "print('not valid json')"]
json_output = true
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&json_malformed_toml).unwrap();
    let malformed = compiled
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!malformed.approved);
    assert!(
        malformed
            .rejection_reason
            .as_deref()
            .unwrap()
            .contains("invalid JSON")
    );

    let json_missing_allow_toml = base_config_toml(
        r#"
[filters]
[[filters.script]]
id = "py_json_missing"
command = ["python3", "-c", "print('{\"reason\": \"missing allow\"}')"]
json_output = true
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&json_missing_allow_toml).unwrap();
    let missing_allow = compiled
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!missing_allow.approved);

    // 4. Hard timeout kill fail-closed
    let timeout_toml = base_config_toml(
        r#"
[filters]
[[filters.script]]
id = "py_timeout"
command = ["python3", "-c", "import time; time.sleep(10)"]
timeout_secs = 1
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&timeout_toml).unwrap();
    let started = std::time::Instant::now();
    let timed_out = compiled
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!timed_out.approved);
    assert!(
        timed_out
            .rejection_reason
            .as_deref()
            .unwrap()
            .contains("timed out")
    );
    assert!(
        started.elapsed().as_secs() < 5,
        "timed-out child must be killed promptly"
    );

    // 5. Output size cap fail-closed
    let cap_toml = base_config_toml(
        r#"
[filters]
[[filters.script]]
id = "py_noisy"
command = ["python3", "-c", "import sys; sys.stdout.write('A' * 100000); sys.stdout.flush()"]
max_output_bytes = 256
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&cap_toml).unwrap();
    let capped = compiled
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!capped.approved);
    assert!(
        capped
            .rejection_reason
            .as_deref()
            .unwrap()
            .contains("max_output_bytes")
    );

    // 6. Missing executable returns FilterExecution error
    let missing_bin_toml = base_config_toml(
        r#"
[filters]
[[filters.script]]
id = "missing_bin"
command = ["definitely_nonexistent_redactor_filter_binary_xyz"]
"#,
    );
    let compiled = CompiledConfig::from_toml_str(&missing_bin_toml).unwrap();
    let err = compiled
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .expect_err("missing script binary must return FilterExecution error");
    assert!(matches!(err, RedactorError::FilterExecution { .. }));
}

#[tokio::test]
async fn script_child_process_never_sees_redactor_key_or_parent_secrets() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("redactor.toml");
    let sample_file = dir.path().join("handoff.md");
    fs::write(&sample_file, "Clean handoff note without secrets.\n").unwrap();

    // Script explicitly verifies GRIMSEL_REDACTOR_KEY and OTHER_SECRET_TOKEN are absent,
    // while explicitly whitelisted SAFE_PROFILE_NAME and GRIMSEL_REVIEW_* are present.
    let toml = format!(
        r#"
[server]
url = "http://127.0.0.1:8080"
agent_id = "redactor"
workspace = "prod-service"
agent_key_env = "GRIMSEL_REDACTOR_KEY"

[watch]
path_mappings = [{{ sandbox_prefix = "/workspace/outbox", host_dir = "{}" }}]
include_globs = ["/workspace/outbox/**"]

[review]
allowed_conf_classes = ["secret:env"]

[filters]
builtin_presets = ["secrets-default"]

[[filters.script]]
id = "env_audit"
command = [
  "python3", "-c",
  "import json, os, sys; forbidden = [k for k in os.environ if k in ('GRIMSEL_REDACTOR_KEY', 'OTHER_SECRET_TOKEN', 'AWS_SECRET_ACCESS_KEY')]; ok = (len(forbidden) == 0 and os.environ.get('SAFE_PROFILE_NAME') == 'strict' and os.environ.get('GRIMSEL_REVIEW_WORKSPACE') == 'prod-service'); print(json.dumps({{'allow': ok, 'reason': 'forbidden=' + ','.join(forbidden)}}))"
]
json_output = true
env_passthrough = ["SAFE_PROFILE_NAME"]
"#,
        dir.path().display()
    );
    fs::write(&config_path, &toml).unwrap();

    // Run real dbox-redactor CLI binary with secret environment variables set in parent process.
    let output = Command::new(env!("CARGO_BIN_EXE_dbox-redactor"))
        .args([
            "test",
            "--config",
            config_path.to_str().unwrap(),
            "--file",
            sample_file.to_str().unwrap(),
            "--json",
        ])
        .env(
            "GRIMSEL_REDACTOR_KEY",
            concat!("grk_", "agt_", "0123456789abcdef0123456789abcdef"),
        )
        .env(
            "OTHER_SECRET_TOKEN",
            concat!("ghp", "_1234567890abcdef1234567890abcdef1234"),
        )
        .env("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCY")
        .env("SAFE_PROFILE_NAME", "strict")
        .output()
        .expect("dbox-redactor test binary must execute");

    assert!(
        output.status.success(),
        "expected exit 0, stderr={}, stdout={}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(parsed["approved"], serde_json::json!(true));

    // Also test library dry-run helper directly on a secret-containing file.
    let dirty_file = dir.path().join("dirty.md");
    fs::write(
        &dirty_file,
        concat!("token: ", "ghp", "_1234567890abcdef1234567890abcdef1234\n"),
    )
    .unwrap();
    let compiled = CompiledConfig::from_file(&config_path).unwrap();
    let outcome = test_file(&compiled, &dirty_file).await.unwrap();
    assert!(!outcome.approved);
}

#[cfg(unix)]
fn is_process_alive(pid: i32) -> bool {
    // SAFETY: signal 0 checks process existence without delivering a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc != 0 {
        return false;
    }
    // On Linux, a zombie awaiting reaping by PID 1 still responds to kill(pid, 0); treat 'Z' as dead.
    #[cfg(target_os = "linux")]
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
        && let Some((_, rest)) = stat.rsplit_once(") ")
        && rest.starts_with('Z')
    {
        return false;
    }
    true
}

#[cfg(unix)]
#[tokio::test]
async fn script_timeout_and_output_cap_kill_grandchild_process_group() {
    let dir = TempDir::new().unwrap();
    let pid_file = dir.path().join("grandchild_timeout.pid");
    let payload = b"clean payload\n";
    let ctx = sample_ctx(payload);

    // 1. Timeout: child spawns a long-lived grandchild (`sleep 60`), records grandchild PID, then waits.
    let timeout_toml = base_config_toml(&format!(
        r#"
[filters]
[[filters.script]]
id = "pg_timeout"
command = [
  "python3", "-c",
  "import subprocess, pathlib, time; p = subprocess.Popen(['sleep', '60']); pathlib.Path(r'{}').write_text(str(p.pid)); time.sleep(60)"
]
timeout_secs = 1
"#,
        pid_file.display()
    ));
    let compiled = CompiledConfig::from_toml_str(&timeout_toml).unwrap();
    let outcome = compiled
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!outcome.approved);
    assert!(
        outcome
            .rejection_reason
            .as_deref()
            .unwrap_or("")
            .contains("timed out")
    );

    let grandchild_pid: i32 = fs::read_to_string(&pid_file)
        .expect("script must have recorded grandchild pid before timeout")
        .trim()
        .parse()
        .expect("valid grandchild pid");
    assert!(grandchild_pid > 0);

    // Confirm the grandchild was terminated by killpg(SIGKILL) shortly after timeout.
    let mut terminated = false;
    for _ in 0..40 {
        if !is_process_alive(grandchild_pid) {
            terminated = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    if !terminated {
        // Best-effort cleanup if the test assertion is about to fail.
        unsafe {
            let _ = libc::kill(grandchild_pid, libc::SIGKILL);
        }
    }
    assert!(
        terminated,
        "grandchild process {grandchild_pid} survived script timeout"
    );

    // 2. Output-cap abort: child spawns grandchild, writes PID, then floods stdout past max_output_bytes.
    let pid_file_cap = dir.path().join("grandchild_cap.pid");
    let cap_toml = base_config_toml(&format!(
        r#"
[filters]
[[filters.script]]
id = "pg_cap"
command = [
  "python3", "-c",
  "import subprocess, pathlib, sys, time; p = subprocess.Popen(['sleep', '60']); pathlib.Path(r'{}').write_text(str(p.pid)); sys.stdout.write('A' * 100000); sys.stdout.flush(); time.sleep(60)"
]
max_output_bytes = 256
timeout_secs = 5
"#,
        pid_file_cap.display()
    ));
    let compiled_cap = CompiledConfig::from_toml_str(&cap_toml).unwrap();
    let cap_outcome = compiled_cap
        .filters
        .evaluate_bytes(
            payload,
            &ctx.content_sha256,
            true,
            &ctx,
            EvaluateMode::EvaluateAll,
        )
        .await
        .unwrap();
    assert!(!cap_outcome.approved);
    assert!(
        cap_outcome
            .rejection_reason
            .as_deref()
            .unwrap_or("")
            .contains("max_output_bytes")
    );

    let grandchild_cap_pid: i32 = fs::read_to_string(&pid_file_cap)
        .expect("script must have recorded grandchild pid before output cap")
        .trim()
        .parse()
        .expect("valid grandchild pid");
    assert!(grandchild_cap_pid > 0);

    let mut cap_terminated = false;
    for _ in 0..40 {
        if !is_process_alive(grandchild_cap_pid) {
            cap_terminated = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    if !cap_terminated {
        unsafe {
            let _ = libc::kill(grandchild_cap_pid, libc::SIGKILL);
        }
    }
    assert!(
        cap_terminated,
        "grandchild process {grandchild_cap_pid} survived output-cap abort"
    );
}

#[test]
fn server_url_override_precedence_and_validation() {
    let example_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/dbox-server/redactor.example.toml");

    // 1. Default config URL from redactor.example.toml when env/CLI overrides are absent.
    let base = CompiledConfig::from_file_with_server_url_env(&example_path, None, None)
        .expect("example config must compile");
    assert_eq!(base.server.url, "http://127.0.0.1:8080");

    // 2. Non-empty GRIMSEL_SERVER_URL overrides redactor.example.toml prior to validate_server.
    let env_overridden = CompiledConfig::from_file_with_server_url_env(
        &example_path,
        None,
        Some("http://dbox-server:8080/"),
    )
    .expect("GRIMSEL_SERVER_URL must override redactor.example.toml");
    assert_eq!(env_overridden.server.url, "http://dbox-server:8080");

    // 3. Empty or whitespace-only GRIMSEL_SERVER_URL falls back to config.server.url.
    let empty_env = CompiledConfig::from_file_with_server_url_env(&example_path, None, Some("   "))
        .expect("blank GRIMSEL_SERVER_URL must fall back to config.server.url");
    assert_eq!(empty_env.server.url, "http://127.0.0.1:8080");

    // 4. Explicit --server-url beats GRIMSEL_SERVER_URL and config.server.url.
    let cli_overridden = CompiledConfig::from_file_with_server_url_env(
        &example_path,
        Some("https://pdp.internal:8443/"),
        Some("http://dbox-server:8080"),
    )
    .expect("--server-url must take precedence over GRIMSEL_SERVER_URL");
    assert_eq!(cli_overridden.server.url, "https://pdp.internal:8443");

    // 5. Invalid schemes or malformed URLs in GRIMSEL_SERVER_URL or --server-url still fail closed.
    for bad_url in [
        "ftp://dbox-server:8080",
        "file:///etc/passwd",
        "http://dbox-server:8080?x=1",
        "http://dbox server:8080",
    ] {
        assert!(
            matches!(
                CompiledConfig::from_file_with_server_url_env(&example_path, None, Some(bad_url)),
                Err(RedactorError::Config(_))
            ),
            "GRIMSEL_SERVER_URL='{bad_url}' must be rejected by validate_server"
        );
        assert!(
            matches!(
                CompiledConfig::from_file_with_server_url_env(&example_path, Some(bad_url), None),
                Err(RedactorError::Config(_))
            ),
            "--server-url='{bad_url}' must be rejected by validate_server"
        );
    }
    assert!(matches!(
        CompiledConfig::from_file_with_server_url_env(&example_path, Some(""), None),
        Err(RedactorError::Config(_))
    ));

    // 6. Real binary subprocess exercises live GRIMSEL_SERVER_URL env var and --server-url flag.
    let bin = env!("CARGO_BIN_EXE_dbox-redactor");
    let unused_port_a = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let unused_port_b = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let env_url = format!("http://127.0.0.1:{unused_port_a}");
    let cli_url = format!("http://127.0.0.1:{unused_port_b}");

    let env_status = Command::new(bin)
        .env("GRIMSEL_SERVER_URL", format!("{env_url}/"))
        .env_remove("GRIMSEL_REDACTOR_KEY")
        .args([
            "status",
            "--config",
            example_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("spawn dbox-redactor status with GRIMSEL_SERVER_URL");
    let env_json: serde_json::Value =
        serde_json::from_slice(&env_status.stdout).expect("status --json must emit valid JSON");
    assert_eq!(env_json["server_url"], env_url);

    let cli_status = Command::new(bin)
        .env("GRIMSEL_SERVER_URL", &env_url)
        .env_remove("GRIMSEL_REDACTOR_KEY")
        .args([
            "status",
            "--config",
            example_path.to_str().unwrap(),
            "--server-url",
            &format!("{cli_url}/"),
            "--json",
        ])
        .output()
        .expect("spawn dbox-redactor status with --server-url");
    let cli_json: serde_json::Value = serde_json::from_slice(&cli_status.stdout)
        .expect("status --json with --server-url must emit valid JSON");
    assert_eq!(cli_json["server_url"], cli_url);

    let bad_scheme_status = Command::new(bin)
        .env("GRIMSEL_SERVER_URL", "ftp://dbox-server:8080")
        .args([
            "status",
            "--config",
            example_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("spawn dbox-redactor status with invalid GRIMSEL_SERVER_URL");
    assert!(!bad_scheme_status.status.success());
    let stderr = String::from_utf8_lossy(&bad_scheme_status.stderr);
    assert!(
        stderr.contains("http://") || stderr.contains("https://"),
        "expected scheme validation error on stderr, got: {stderr}"
    );
}

#[test]
fn env_url_precedence_prefers_grimsel_server_url_over_pdp_and_legacy() {
    use dbox_redactor::{
        LEGACY_PDP_URL_ENV, PDP_URL_ENV, SERVER_URL_ENV, resolve_env_server_url_with,
    };

    // Both GRIMSEL_SERVER_URL and GRIMSEL_PDP_URL set -> GRIMSEL_SERVER_URL wins.
    assert_eq!(
        resolve_env_server_url_with(|k| match k {
            SERVER_URL_ENV => Some("http://server.primary:8080".to_string()),
            PDP_URL_ENV => Some("http://pdp.secondary:8080".to_string()),
            LEGACY_PDP_URL_ENV => Some("http://legacy.tertiary:8080".to_string()),
            _ => None,
        })
        .as_deref(),
        Some("http://server.primary:8080")
    );

    // Blank GRIMSEL_SERVER_URL falls back to GRIMSEL_PDP_URL over DBOX_PDP_URL.
    assert_eq!(
        resolve_env_server_url_with(|k| match k {
            SERVER_URL_ENV => Some("   ".to_string()),
            PDP_URL_ENV => Some("http://pdp.secondary:8080".to_string()),
            LEGACY_PDP_URL_ENV => Some("http://legacy.tertiary:8080".to_string()),
            _ => None,
        })
        .as_deref(),
        Some("http://pdp.secondary:8080")
    );

    // Legacy DBOX_PDP_URL fallback still resolves when primary env vars are unset.
    assert_eq!(
        resolve_env_server_url_with(
            |k| (k == LEGACY_PDP_URL_ENV).then(|| "http://legacy.tertiary:8080".to_string())
        )
        .as_deref(),
        Some("http://legacy.tertiary:8080")
    );
    assert_eq!(resolve_env_server_url_with(|_| None), None);
}
