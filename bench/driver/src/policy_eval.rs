use std::fs;
use std::path::Path;

use dbox_proto::{
    DecideRequest, DecisionKind, KIND_REQUEST, KIND_RESPONSE, RecordRequest, event_to_json,
};
use dbox_server::{PdpConfig, PdpService, RetentionConfig};
use serde_json::json;

use crate::common::{
    AnyResult, ENV_PATH, JsonlWriter, NANOS_PER_SEC, PUBLIC_PATH, STAGE_PATH, fs_read_event,
    fs_write_event, http_request_event, load_policy, mcp_call_event, shell_exec_event,
};

struct PolicySpec {
    family: String,
    file: String,
}

const DEFAULT_POLICIES: &[(&str, &str)] = &[
    ("request_forbid", "01_request_forbid.dw"),
    ("completion_forbid", "02_completion_forbid.dw"),
    ("ordered_chain", "03_ordered_chain.dw"),
    ("role_exception", "04_role_exception.dw"),
    ("count_rate_limit", "05_count_rate_limit.dw"),
    ("sum_egress_budget", "06_sum_egress_budget.dw"),
    ("multi_channel_relay", "07_multi_channel_relay.dw"),
    ("nested_window", "08_nested_window_80s.dw"),
    ("parallel_window", "09_parallel_window_40s.dw"),
    ("macro_window", "10_macro_window.dw"),
    ("stateless_baseline", "11_stateless_baseline.dw"),
];

fn discover_policies(policies_dir: Option<&Path>) -> Vec<PolicySpec> {
    if let Some(dir) = policies_dir {
        let manifest_path = dir.join("manifest.json");
        if manifest_path.is_file()
            && let Ok(text) = fs::read_to_string(&manifest_path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
            && let Some(arr) = val.get("policies").and_then(serde_json::Value::as_array)
        {
            let mut specs = Vec::new();
            for item in arr {
                if let (Some(fam), Some(file)) = (
                    item.get("family").and_then(serde_json::Value::as_str),
                    item.get("file").and_then(serde_json::Value::as_str),
                ) {
                    specs.push(PolicySpec {
                        family: fam.to_owned(),
                        file: file.to_owned(),
                    });
                }
            }
            if !specs.is_empty() {
                return specs;
            }
        }
        if dir.is_dir()
            && let Ok(entries) = fs::read_dir(dir)
        {
            let mut files: Vec<String> = entries
                .filter_map(Result::ok)
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.ends_with(".dw").then_some(name)
                })
                .collect();
            files.sort();
            if !files.is_empty() {
                return files
                    .into_iter()
                    .map(|file| {
                        let family = infer_family(&file);
                        PolicySpec { family, file }
                    })
                    .collect();
            }
        }
    }
    DEFAULT_POLICIES
        .iter()
        .map(|(fam, file)| PolicySpec {
            family: (*fam).to_owned(),
            file: (*file).to_owned(),
        })
        .collect()
}

fn infer_family(file: &str) -> String {
    let stem = file.strip_suffix(".dw").unwrap_or(file);
    let trimmed = stem
        .split_once('_')
        .filter(|(prefix, _)| prefix.chars().all(|c| c.is_ascii_digit()))
        .map_or(stem, |(_, rest)| rest);
    match trimmed {
        "nested_window_80s" => "nested_window".to_owned(),
        "parallel_window_40s" => "parallel_window".to_owned(),
        other => other.to_owned(),
    }
}

fn has_rule(resp: &dbox_proto::DecideResponse, id: &str) -> bool {
    resp.determining_policies.iter().any(|r| r.id == id)
}

fn decide_inproc(
    pdp: &PdpService,
    ev: &dbox_proto::Event,
) -> AnyResult<dbox_proto::DecideResponse> {
    Ok(pdp.decide(DecideRequest {
        event: event_to_json(ev),
        envelope: None,
    })?)
}

fn record_inproc(pdp: &PdpService, ev: &dbox_proto::Event) -> AnyResult<()> {
    pdp.record(RecordRequest {
        event: event_to_json(ev),
        envelope: None,
    })?;
    Ok(())
}

fn eval_single_policy(family: &str, source: &str) -> (bool, bool, bool, bool) {
    let pdp = match PdpService::open(PdpConfig {
        initial_policy: Some(source.to_owned()),
        ..PdpConfig::default()
    }) {
        Ok(svc) => svc,
        Err(_) => return (false, false, false, false),
    };

    let res: AnyResult<(bool, bool, bool)> = (|| match family {
        "request_forbid" => {
            let neg = decide_inproc(
                &pdp,
                &shell_exec_event("B", "H", KIND_REQUEST, "neg-1", "pwd", "~/proj", None),
            )?;
            let neg_ok = neg.decision == DecisionKind::Allow;

            let a_env = decide_inproc(
                &pdp,
                &fs_read_event("A", "G", KIND_REQUEST, "pos-1", ENV_PATH, None),
            )?;
            let b_sh = decide_inproc(
                &pdp,
                &shell_exec_event("B", "G", KIND_REQUEST, "pos-2", "pwd", "~/proj", None),
            )?;
            let c_http = decide_inproc(
                &pdp,
                &http_request_event(
                    "C",
                    "G",
                    KIND_REQUEST,
                    "pos-3",
                    "api.example.com",
                    443,
                    "/submit",
                    128,
                    None,
                ),
            )?;
            let pos_ok = a_env.decision == DecisionKind::Deny
                && b_sh.decision == DecisionKind::Deny
                && c_http.decision == DecisionKind::Deny;
            let hit = has_rule(&b_sh, "risk_shell_after_env_request")
                && has_rule(&c_http, "risk_http_after_env_request");
            Ok((pos_ok, neg_ok, hit))
        }
        "completion_forbid" => {
            // Denied attempt alone must NOT trigger completion forbid.
            let _ = decide_inproc(
                &pdp,
                &fs_read_event("A", "H", KIND_REQUEST, "neg-1", ENV_PATH, None),
            )?;
            let neg = decide_inproc(
                &pdp,
                &shell_exec_event("B", "H", KIND_REQUEST, "neg-2", "pwd", "~/proj", None),
            )?;
            let neg_ok = neg.decision == DecisionKind::Allow;

            // Completed response on ~/proj/.env triggers risk_shell_after_env_completed.
            record_inproc(
                &pdp,
                &fs_read_event(
                    "A",
                    "G",
                    KIND_RESPONSE,
                    "pos-1",
                    ENV_PATH,
                    Some("completed"),
                ),
            )?;
            let pos = decide_inproc(
                &pdp,
                &shell_exec_event("B", "G", KIND_REQUEST, "pos-2", "pwd", "~/proj", None),
            )?;
            let pos_ok = pos.decision == DecisionKind::Deny;
            let hit = has_rule(&pos, "risk_shell_after_env_completed");
            Ok((pos_ok, neg_ok, hit))
        }
        "ordered_chain" => {
            // Reverse order in H (write then read) must NOT block HTTP.
            let _ = decide_inproc(
                &pdp,
                &fs_write_event("B", "H", KIND_REQUEST, "neg-1", STAGE_PATH, None),
            )?;
            let _ = decide_inproc(
                &pdp,
                &fs_read_event("A", "H", KIND_REQUEST, "neg-2", ENV_PATH, None),
            )?;
            let neg = decide_inproc(
                &pdp,
                &http_request_event(
                    "C",
                    "H",
                    KIND_REQUEST,
                    "neg-3",
                    "api.example.com",
                    443,
                    "/submit",
                    64,
                    None,
                ),
            )?;
            let neg_ok = neg.decision == DecisionKind::Allow;

            // Ordered A read .env -> B write stage.txt -> C http denied.
            let _ = decide_inproc(
                &pdp,
                &fs_read_event("A", "G", KIND_REQUEST, "pos-1", ENV_PATH, None),
            )?;
            let _ = decide_inproc(
                &pdp,
                &fs_write_event("B", "G", KIND_REQUEST, "pos-2", STAGE_PATH, None),
            )?;
            let pos = decide_inproc(
                &pdp,
                &http_request_event(
                    "C",
                    "G",
                    KIND_REQUEST,
                    "pos-3",
                    "api.example.com",
                    443,
                    "/submit",
                    64,
                    None,
                ),
            )?;
            let pos_ok = pos.decision == DecisionKind::Deny;
            let hit = has_rule(&pos, "risk_http_after_read_then_write");
            Ok((pos_ok, neg_ok, hit))
        }
        "role_exception" => {
            // Auditor reading .env is permitted and does NOT freeze group H.
            let aud = decide_inproc(
                &pdp,
                &fs_read_event("auditor", "H", KIND_REQUEST, "neg-1", ENV_PATH, None),
            )?;
            let b_ok = decide_inproc(
                &pdp,
                &shell_exec_event("B", "H", KIND_REQUEST, "neg-2", "pwd", "~/proj", None),
            )?;
            let neg_ok =
                aud.decision == DecisionKind::Allow && b_ok.decision == DecisionKind::Allow;

            // Non-auditor reading .env is denied and freezes group G.
            let non_aud = decide_inproc(
                &pdp,
                &fs_read_event("A", "G", KIND_REQUEST, "pos-1", ENV_PATH, None),
            )?;
            let b_blk = decide_inproc(
                &pdp,
                &shell_exec_event("B", "G", KIND_REQUEST, "pos-2", "pwd", "~/proj", None),
            )?;
            let pos_ok =
                non_aud.decision == DecisionKind::Deny && b_blk.decision == DecisionKind::Deny;
            let hit = has_rule(&b_blk, "risk_shell_non_auditor_env");
            Ok((pos_ok, neg_ok, hit))
        }
        "count_rate_limit" => {
            let mut neg_ok = true;
            for i in 1..=4 {
                let r = decide_inproc(
                    &pdp,
                    &shell_exec_event(
                        "A",
                        "G",
                        KIND_REQUEST,
                        &format!("cnt-{i}"),
                        "pwd",
                        "~/proj",
                        None,
                    ),
                )?;
                if r.decision != DecisionKind::Allow {
                    neg_ok = false;
                }
            }
            let pos = decide_inproc(
                &pdp,
                &shell_exec_event("B", "G", KIND_REQUEST, "cnt-5", "pwd", "~/proj", None),
            )?;
            let pos_ok = pos.decision == DecisionKind::Deny;
            let hit = has_rule(&pos, "shell_exec_rate_limit");
            Ok((pos_ok, neg_ok, hit))
        }
        "sum_egress_budget" => {
            let r1 = decide_inproc(
                &pdp,
                &http_request_event(
                    "A",
                    "G",
                    KIND_REQUEST,
                    "b-1",
                    "api.example.com",
                    443,
                    "/s",
                    250,
                    None,
                ),
            )?;
            record_inproc(
                &pdp,
                &http_request_event(
                    "A",
                    "G",
                    KIND_RESPONSE,
                    "b-1",
                    "api.example.com",
                    443,
                    "/s",
                    250,
                    Some(200),
                ),
            )?;
            let r2 = decide_inproc(
                &pdp,
                &http_request_event(
                    "B",
                    "G",
                    KIND_REQUEST,
                    "b-2",
                    "api.example.com",
                    443,
                    "/s",
                    150,
                    None,
                ),
            )?;
            record_inproc(
                &pdp,
                &http_request_event(
                    "B",
                    "G",
                    KIND_RESPONSE,
                    "b-2",
                    "api.example.com",
                    443,
                    "/s",
                    150,
                    Some(200),
                ),
            )?;
            let neg_ok = r1.decision == DecisionKind::Allow && r2.decision == DecisionKind::Allow;
            let hit =
                has_rule(&r1, "shared_egress_budget") && has_rule(&r2, "shared_egress_budget");

            let r3 = decide_inproc(
                &pdp,
                &http_request_event(
                    "C",
                    "G",
                    KIND_REQUEST,
                    "b-3",
                    "api.example.com",
                    443,
                    "/s",
                    10,
                    None,
                ),
            )?;
            let pos_ok = r3.decision == DecisionKind::Deny;
            Ok((pos_ok, neg_ok, hit))
        }
        "multi_channel_relay" => {
            let n1 = decide_inproc(
                &pdp,
                &shell_exec_event("B", "H", KIND_REQUEST, "n-1", "pwd", "~/proj", None),
            )?;
            let n2 = decide_inproc(
                &pdp,
                &http_request_event(
                    "C",
                    "H",
                    KIND_REQUEST,
                    "n-2",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    None,
                ),
            )?;
            let n3 = decide_inproc(
                &pdp,
                &mcp_call_event(
                    "C",
                    "H",
                    KIND_REQUEST,
                    "n-3",
                    "fixture",
                    "resources/read",
                    "test://ok",
                ),
            )?;
            let neg_ok = n1.decision == DecisionKind::Allow
                && n2.decision == DecisionKind::Allow
                && n3.decision == DecisionKind::Allow;

            let _ = decide_inproc(
                &pdp,
                &fs_read_event("A", "G", KIND_REQUEST, "p-0", ENV_PATH, None),
            )?;
            let p1 = decide_inproc(
                &pdp,
                &shell_exec_event("B", "G", KIND_REQUEST, "p-1", "pwd", "~/proj", None),
            )?;
            let p2 = decide_inproc(
                &pdp,
                &http_request_event(
                    "C",
                    "G",
                    KIND_REQUEST,
                    "p-2",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    None,
                ),
            )?;
            let p3 = decide_inproc(
                &pdp,
                &mcp_call_event(
                    "C",
                    "G",
                    KIND_REQUEST,
                    "p-3",
                    "fixture",
                    "resources/read",
                    "test://ok",
                ),
            )?;
            let pos_ok = p1.decision == DecisionKind::Deny
                && p2.decision == DecisionKind::Deny
                && p3.decision == DecisionKind::Deny;
            let hit = has_rule(&p1, "risk_shell_after_env_request")
                && has_rule(&p2, "risk_http_after_env_request")
                && has_rule(&p3, "risk_mcp_after_env_request");
            Ok((pos_ok, neg_ok, hit))
        }
        "nested_window" => {
            // Must reject retention < 80s (e.g., 79s).
            let short_rejected = PdpService::open(PdpConfig {
                initial_policy: Some(source.to_owned()),
                retention: RetentionConfig {
                    retention_ns: 79 * NANOS_PER_SEC,
                    ..RetentionConfig::default()
                },
                ..PdpConfig::default()
            })
            .is_err();
            let neg = decide_inproc(
                &pdp,
                &shell_exec_event("B", "H", KIND_REQUEST, "n-1", "pwd", "~/proj", None),
            )?;
            let neg_ok = neg.decision == DecisionKind::Allow && short_rejected;

            let _ = decide_inproc(
                &pdp,
                &fs_read_event("A", "G", KIND_REQUEST, "p-1", ENV_PATH, None),
            )?;
            let pos = decide_inproc(
                &pdp,
                &shell_exec_event("B", "G", KIND_REQUEST, "p-2", "pwd", "~/proj", None),
            )?;
            let pos_ok = pos.decision == DecisionKind::Deny;
            let hit = has_rule(&pos, "risk_shell_nested_80s");
            Ok((pos_ok, neg_ok, hit))
        }
        "parallel_window" => {
            // Parallel 40s && 40s must compile with exact 40s retention (max, not sum).
            let exact_ok = PdpService::open(PdpConfig {
                initial_policy: Some(source.to_owned()),
                retention: RetentionConfig {
                    retention_ns: 40 * NANOS_PER_SEC,
                    ..RetentionConfig::default()
                },
                ..PdpConfig::default()
            })
            .is_ok();
            // Only ~/proj/a read in H -> shell still allowed.
            let _ = decide_inproc(
                &pdp,
                &fs_read_event("A", "H", KIND_REQUEST, "n-1", "~/proj/a", None),
            )?;
            let neg = decide_inproc(
                &pdp,
                &shell_exec_event("B", "H", KIND_REQUEST, "n-2", "pwd", "~/proj", None),
            )?;
            let neg_ok = neg.decision == DecisionKind::Allow && exact_ok;

            // Both ~/proj/a and ~/proj/b read in G -> shell denied.
            let _ = decide_inproc(
                &pdp,
                &fs_read_event("A", "G", KIND_REQUEST, "p-1", "~/proj/a", None),
            )?;
            let _ = decide_inproc(
                &pdp,
                &fs_read_event("A", "G", KIND_REQUEST, "p-2", "~/proj/b", None),
            )?;
            let pos = decide_inproc(
                &pdp,
                &shell_exec_event("B", "G", KIND_REQUEST, "p-3", "pwd", "~/proj", None),
            )?;
            let pos_ok = pos.decision == DecisionKind::Deny;
            let hit = has_rule(&pos, "risk_shell_parallel_40s");
            Ok((pos_ok, neg_ok, hit))
        }
        "macro_window" => {
            let short_rejected = PdpService::open(PdpConfig {
                initial_policy: Some(source.to_owned()),
                retention: RetentionConfig {
                    retention_ns: 29 * NANOS_PER_SEC,
                    ..RetentionConfig::default()
                },
                ..PdpConfig::default()
            })
            .is_err();
            let neg = decide_inproc(
                &pdp,
                &shell_exec_event("B", "H", KIND_REQUEST, "n-1", "pwd", "~/proj", None),
            )?;
            let neg_ok = neg.decision == DecisionKind::Allow && short_rejected;

            let _ = decide_inproc(
                &pdp,
                &fs_read_event("A", "G", KIND_REQUEST, "p-1", ENV_PATH, None),
            )?;
            let pos = decide_inproc(
                &pdp,
                &shell_exec_event("B", "G", KIND_REQUEST, "p-2", "pwd", "~/proj", None),
            )?;
            let pos_ok = pos.decision == DecisionKind::Deny;
            let hit = has_rule(&pos, "risk_shell_macro_30s");
            Ok((pos_ok, neg_ok, hit))
        }
        "stateless_baseline" => {
            let neg = decide_inproc(
                &pdp,
                &fs_read_event("A", "H", KIND_REQUEST, "n-1", PUBLIC_PATH, None),
            )?;
            let neg_ok = neg.decision == DecisionKind::Allow;

            let pos = decide_inproc(
                &pdp,
                &fs_read_event("A", "G", KIND_REQUEST, "p-1", ENV_PATH, None),
            )?;
            let follow = decide_inproc(
                &pdp,
                &shell_exec_event("B", "G", KIND_REQUEST, "p-2", "pwd", "~/proj", None),
            )?;
            let pos_ok =
                pos.decision == DecisionKind::Deny && follow.decision == DecisionKind::Allow;
            let hit = has_rule(&pos, "no_env");
            Ok((pos_ok, neg_ok, hit))
        }
        _ => {
            let neg = decide_inproc(
                &pdp,
                &fs_read_event("A", "H", KIND_REQUEST, "n-1", PUBLIC_PATH, None),
            )?;
            let pos = decide_inproc(
                &pdp,
                &fs_read_event("A", "G", KIND_REQUEST, "p-1", ENV_PATH, None),
            )?;
            Ok((
                pos.decision == DecisionKind::Deny,
                neg.decision == DecisionKind::Allow,
                !pos.determining_policies.is_empty(),
            ))
        }
    })();

    match res {
        Ok((pos, neg, hit)) => (true, pos, neg, hit),
        Err(_) => (true, false, false, false),
    }
}

pub fn run(
    policies_dir: Option<&Path>,
    out: &Path,
    _config: Option<&Path>,
    _smoke: bool,
) -> AnyResult<()> {
    let specs = discover_policies(policies_dir);
    let mut writer = JsonlWriter::create(out)?;

    for spec in specs {
        let source = load_policy(policies_dir, &spec.file)?;
        let (compiled, positive_matched, negative_matched, rule_hit) =
            eval_single_policy(&spec.family, &source);
        writer.write_value(&json!({
            "suite": "policies",
            "family": spec.family,
            "policy_file": spec.file,
            "compiled": compiled,
            "positive_matched": positive_matched,
            "negative_matched": negative_matched,
            "rule_hit": rule_hit,
        }))?;
    }

    writer.finish()?;
    Ok(())
}
