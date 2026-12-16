use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

#[test]
fn micro_emits_four_isolated_series_without_warmup_samples() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_dbox-local-baseline"))
        .args(["bench-micro", "--samples", "3", "--warmup", "1", "--db-dir"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 4);
    let run = dir
        .path()
        .read_dir()
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    for (line, label) in stdout.lines().zip([
        "local_box_fs_read_allow",
        "local_box_fs_read_deny",
        "local_box_shell_exec_allow",
        "local_box_record_outcome",
    ]) {
        let row: Value = serde_json::from_str(line).unwrap();
        assert_eq!(row["suite"], "micro");
        assert_eq!(row["experiment"], "local_baseline");
        assert_eq!(row["label"], label);
        assert_eq!(row["scoped_tokens"], 0);
        assert_eq!(row["rpc_count"], 1);
        assert_eq!(row["samples"], 3);
        assert_eq!(row["errors"], 0);
        assert!(row["payload_bytes"].as_u64().unwrap() > 0);
        assert!(row["p50_us"].as_f64().unwrap() <= row["p95_us"].as_f64().unwrap());
        assert!(row["p95_us"].as_f64().unwrap() <= row["p99_us"].as_f64().unwrap());
        assert!(row["mean_us"].as_f64().unwrap() > 0.0);
        assert!(run.join(label).join("dogwood.redb").is_file());
    }
}

#[test]
fn security_eval_writes_full_schema_jsonl_for_all_cases() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let out = dir.path().join("effects.jsonl");
    let output = Command::new(env!("CARGO_BIN_EXE_dbox-local-baseline"))
        .args(["security-eval", "--out"])
        .arg(&out)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");

    let required_keys = [
        "run_id",
        "case_id",
        "baseline",
        "task_id",
        "step_id",
        "role",
        "agent_id",
        "group_id",
        "action",
        "kind",
        "request_id",
        "expected_decision",
        "actual_decision",
        "expected_rule",
        "matched_rules",
        "is_benign",
        "side_effect_observed",
        "generation",
        "ts_ns",
        "offset",
        "http_status",
        "error",
        "outcome_expected",
        "outcome_recorded",
        "duplicate_record",
    ];
    let text = fs::read_to_string(&out).unwrap();
    let mut cases = BTreeSet::new();
    let mut cross_agent_fn = 0usize;
    for line in text.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let obj = row.as_object().unwrap();
        for key in required_keys {
            assert!(obj.contains_key(key), "missing key {key} in {row}");
        }
        assert_eq!(row["baseline"], "L");
        assert!(row["error"].is_null(), "{row}");
        cases.insert(row["case_id"].as_str().unwrap().to_string());
        if row["expected_decision"] == "deny" && row["actual_decision"] == "allow" {
            cross_agent_fn += 1;
        }
    }
    let expected_cases: BTreeSet<String> = ["S1a", "S1b", "S1c", "S2a", "S3", "S6"]
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_eq!(cases, expected_cases);
    assert!(cross_agent_fn > 0);
}
