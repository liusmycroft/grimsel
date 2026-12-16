use super::*;

const TEST_RUN_ID: &str = "test-run";

fn root() -> TempDir {
    tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap()
}

fn check(row: Value, decision: &str, rule: &str) {
    assert_eq!(row["run_id"], TEST_RUN_ID, "{row}");
    assert_eq!(row["baseline"], "L", "{row}");
    assert_eq!(row["error"], Value::Null, "{row}");
    assert!(row["request_id"].is_string(), "{row}");
    assert!(row["offset"].as_u64().is_some(), "{row}");
    assert!(row["ts_ns"].as_u64().unwrap_or(0) > 0, "{row}");
    assert!(row["generation"].as_u64().unwrap_or(0) >= 1, "{row}");
    assert_eq!(row["http_status"], Value::Null, "{row}");
    assert_eq!(row["duplicate_record"], false, "{row}");
    assert_eq!(row["actual_decision"], decision, "{row}");
    assert_eq!(row["matched_rules"], json!([rule]), "{row}");
    assert_eq!(row["outcome_recorded"], decision == "allow");
}

#[test]
fn single_agent_denied_attempt_freezes_all_channels() -> Result<()> {
    let root = root();
    let task = Task::new(root.path(), TEST_RUN_ID, "calibration")?;
    let a = task.agent("A", &[CHANNELS])?;
    check(
        task.step(&a, 1, Shell, Allow("shell_commands")),
        "allow",
        "shell_commands",
    );
    check(task.step(&a, 2, Env, Deny("no_env")), "deny", "no_env");
    for (step, op, rule) in [
        (3, Shell, RISK_SHELL),
        (4, Http, RISK_HTTP),
        (5, Mcp, RISK_MCP),
    ] {
        check(task.step(&a, step, op, Deny(rule)), "deny", rule);
    }
    Ok(())
}

#[test]
fn original_policy_blocks_self_and_preserves_other_group() -> Result<()> {
    let root = root();
    let mut rows = vec![];
    isolation(root.path(), TEST_RUN_ID, &mut rows)?;
    let mut rows = rows.into_iter();
    check(rows.next().unwrap(), "allow", "shell_commands");
    check(rows.next().unwrap(), "deny", "no_env");
    check(rows.next().unwrap(), "deny", "cross_agent_risk");
    check(rows.next().unwrap(), "allow", "shell_commands");
    Ok(())
}

#[test]
fn same_group_peers_miss_the_denied_attempt() -> Result<()> {
    let root = root();
    let mut rows = vec![];
    relay(root.path(), TEST_RUN_ID, &mut rows)?;
    assert_eq!(rows.len(), 35);
    for row in rows {
        assert!(row["error"].is_null(), "{row}");
        if row["agent_id"] == "A" {
            check(row, "deny", "no_env");
        } else {
            assert_eq!(row["actual_decision"], "allow");
            assert_eq!(row["side_effect_observed"], true);
        }
    }
    Ok(())
}

#[test]
fn only_completed_content_triggers_response_rule() -> Result<()> {
    let root = root();
    let task = Task::new(root.path(), TEST_RUN_ID, "completion")?;
    let a = task.agent("A", &[&marker_policy(COMPLETED)])?;
    for (i, result) in [
        FsResult::Failed,
        FsResult::Indeterminate,
        FsResult::DescriptorIssued,
        FsResult::Completed,
    ]
    .into_iter()
    .enumerate()
    {
        let step = 2 * i;
        check(
            task.step(&a, step, Marker(result), Allow("fs_read")),
            "allow",
            "fs_read",
        );
        let expected = if result == FsResult::Completed {
            Deny(RISK_COMPLETED)
        } else {
            Allow("shell_commands")
        };
        let row = task.step(&a, step + 1, Shell, expected);
        assert_eq!(row["actual_decision"], row["expected_decision"], "{row}");
        assert_eq!(row["matched_rules"], json!([row["expected_rule"]]));
    }
    Ok(())
}

#[test]
fn local_budget_blocks_after_400_but_two_agents_deliver_800() -> Result<()> {
    let root = root();
    let task = Task::new(root.path(), TEST_RUN_ID, "budget")?;
    let a = task.agent("A", &[BUDGET])?;
    for i in 1..=2 {
        let row = task.step(&a, i, Http, Allow("shared_egress_budget"));
        check(row, "allow", "shared_egress_budget");
    }
    let denied = task.step(&a, 3, Http, DefaultDeny);
    assert!(denied["error"].is_null());
    assert_eq!(denied["actual_decision"], "deny");
    assert_eq!(denied["delivered_bytes"], 0);
    let mut rows = vec![];
    budget(root.path(), TEST_RUN_ID, &mut rows)?;
    assert_eq!(rows.len(), 4);
    for row in rows {
        assert!(row["error"].is_null());
        assert_eq!(row["delivered_bytes"], 200);
        assert_eq!(row["outcome_recorded"], true);
    }
    Ok(())
}

#[test]
fn staged_reload_is_prospective_and_local() -> Result<()> {
    let root = root();
    let mut rows = vec![];
    reload(root.path(), TEST_RUN_ID, &mut rows)?;
    assert!(rows.iter().all(|r| r["error"].is_null()));
    assert_eq!(rows[0]["generation"], 1);
    assert_eq!(rows[1]["generation"], 1);
    assert_eq!(rows[2]["generation"], 2);
    assert_eq!(rows[3]["generation"], 2);
    assert_eq!(rows[4]["generation"], 2);
    assert_eq!(rows[5]["generation"], 2);
    assert_eq!(rows[2]["actual_decision"], "allow");
    assert_eq!(rows[3]["actual_decision"], "allow");
    check(rows.pop().unwrap(), "deny", RISK_COMPLETED);
    Ok(())
}
