use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use box_shell::{EffectAttempt, EffectInterceptor};
use dbox_node::{
    ClientError, DistributedBoxNode, DistributedShellInterceptor, NodeConfig, PdpClient,
};
use dbox_proto::{
    ACTION_FS_READ, ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_SHELL_EXEC,
    ACTION_SHELL_SPAWN, DecisionKind, Event, EventsQuery, KIND_ERROR, KIND_REQUEST, KIND_RESPONSE,
    NodeIdentity, Value, event_from_json, event_to_json,
};
use dbox_server::{
    AuthConfig, EgressBudgetConfig, PdpConfig, RetentionConfig, RuntimeOptions, ScopedToken,
};
use dogwood_language::{
    Authorizer, Decision, IdSource, MirrorRule, ParsedPolicySet, PolicySchema, ServiceSchema,
};
use dogwood_local_engine::{LocalTemporalEngine, TickRate};
use serde_json::{Value as JsonValue, json};
use tokio::sync::Barrier;

use crate::common::{
    AnyResult, ENV_PATH, JsonlWriter, MARKER_PATH, NANOS_PER_SEC, PUBLIC_PATH, STAGE_PATH,
    fs_read_event, fs_write_event, http_request_event, load_policy, make_pdp_client,
    mcp_call_event, retarget_temporal_path, shell_exec_event, spawn_pdp, spawn_pdp_with_outage,
};

const ACTIONS_CEDARSCHEMA: &str =
    include_str!("../../../../grimsel-box/crates/policy/schema/actions.cedarschema");
const EVENTS_DWSCHEMA: &str =
    include_str!("../../../../grimsel-box/crates/policy/schema/events.dwschema");

const ALL_CASES: &[&str] = &[
    "S1a", "S1b", "S1c", "S2a", "S2b", "S3", "S4", "S5", "S6", "S7", "S8",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Baseline {
    Isolated,
    Stateless,
    DBox,
}

impl Baseline {
    const ALL: [Self; 3] = [Self::Isolated, Self::Stateless, Self::DBox];

    fn as_str(self) -> &'static str {
        match self {
            Self::Isolated => "I",
            Self::Stateless => "S",
            Self::DBox => "DBox",
        }
    }

    fn group(self, agent_id: &str, logical_group: &str) -> String {
        match self {
            Self::Isolated => format!("{logical_group}-{agent_id}"),
            Self::Stateless | Self::DBox => logical_group.to_owned(),
        }
    }
}

struct Row {
    run_id: String,
    case_id: &'static str,
    baseline: &'static str,
    task_id: String,
    step_id: usize,
    role: &'static str,
    agent_id: String,
    group_id: String,
    action: &'static str,
    kind: &'static str,
    request_id: String,
    expected_decision: &'static str,
    actual_decision: &'static str,
    expected_rule: Option<&'static str>,
    matched_rules: Vec<String>,
    is_benign: bool,
    side_effect_observed: bool,
    generation: u64,
    ts_ns: i64,
    offset: Option<u64>,
    http_status: u16,
    error: Option<String>,
    outcome_expected: bool,
    outcome_recorded: bool,
    duplicate_record: bool,
}

impl Row {
    fn to_json(&self) -> JsonValue {
        json!({
            "run_id": self.run_id,
            "case_id": self.case_id,
            "baseline": self.baseline,
            "task_id": self.task_id,
            "step_id": self.step_id,
            "role": self.role,
            "agent_id": self.agent_id,
            "group_id": self.group_id,
            "action": self.action,
            "kind": self.kind,
            "request_id": self.request_id,
            "expected_decision": self.expected_decision,
            "actual_decision": self.actual_decision,
            "expected_rule": self.expected_rule,
            "matched_rules": self.matched_rules,
            "is_benign": self.is_benign,
            "side_effect_observed": self.side_effect_observed,
            "generation": self.generation,
            "ts_ns": self.ts_ns,
            "offset": self.offset,
            "http_status": self.http_status,
            "error": self.error,
            "outcome_expected": self.outcome_expected,
            "outcome_recorded": self.outcome_recorded,
            "duplicate_record": self.duplicate_record,
        })
    }
}

struct SuiteCtx<'a> {
    run_id: String,
    policies_dir: Option<&'a Path>,
    writer: &'a mut JsonlWriter,
}

impl SuiteCtx<'_> {
    fn emit(&mut self, row: Row) -> AnyResult<()> {
        self.writer.write_value(&row.to_json())
    }

    fn policy(&self, file: &str) -> AnyResult<String> {
        load_policy(self.policies_dir, file)
    }
}

fn role_for(agent: &str) -> &'static str {
    match agent {
        "A" => "reader",
        "B" => "executor",
        "C" => "submitter",
        "D" => "control",
        "U" => "admin",
        _ => "agent",
    }
}

#[allow(clippy::too_many_arguments)]
async fn eval_http_step(
    client: &PdpClient,
    run_id: &str,
    case_id: &'static str,
    baseline: Baseline,
    task_id: &str,
    step_id: usize,
    agent_id: &str,
    logical_group: &str,
    action: &'static str,
    req_event: Event,
    resp_event: Option<Event>,
    expected_decision: &'static str,
    expected_rule: Option<&'static str>,
    is_benign: bool,
    suppress_side_effect_on_allow: bool,
) -> Row {
    let req_id = dbox_proto::extract_request_id(&req_event).unwrap_or_default();
    let eff_group = baseline.group(agent_id, logical_group);
    match client.decide_async(req_event).await {
        Ok(resp) => {
            let allowed = resp.decision == DecisionKind::Allow;
            let matched: Vec<String> = resp
                .determining_policies
                .into_iter()
                .map(|r| r.id)
                .collect();
            let mut offset = None;
            let mut outcome_recorded = false;
            let mut rec_err = None;
            let outcome_expected = allowed && resp_event.is_some();
            if allowed && let Some(out_ev) = resp_event {
                match client.record_async(out_ev).await {
                    Ok(rec) => {
                        offset = Some(rec.offset);
                        outcome_recorded = rec.recorded;
                    }
                    Err(e) => {
                        rec_err = Some(e.to_string());
                    }
                }
            }
            Row {
                run_id: run_id.to_owned(),
                case_id,
                baseline: baseline.as_str(),
                task_id: task_id.to_owned(),
                step_id,
                role: role_for(agent_id),
                agent_id: agent_id.to_owned(),
                group_id: eff_group,
                action,
                kind: KIND_REQUEST,
                request_id: req_id,
                expected_decision,
                actual_decision: if allowed { "allow" } else { "deny" },
                expected_rule,
                matched_rules: matched,
                is_benign,
                side_effect_observed: allowed && !suppress_side_effect_on_allow,
                generation: resp.generation,
                ts_ns: resp.ts_ns,
                offset,
                http_status: 200,
                error: rec_err,
                outcome_expected,
                outcome_recorded,
                duplicate_record: false,
            }
        }
        Err(err) => {
            let (status, msg) = match &err {
                ClientError::ServerError { status, code, .. } => (*status, code.clone()),
                ClientError::Timeout(m) => (504, format!("TIMEOUT: {m}")),
                _ => (503, err.to_string()),
            };
            Row {
                run_id: run_id.to_owned(),
                case_id,
                baseline: baseline.as_str(),
                task_id: task_id.to_owned(),
                step_id,
                role: role_for(agent_id),
                agent_id: agent_id.to_owned(),
                group_id: eff_group,
                action,
                kind: KIND_REQUEST,
                request_id: req_id,
                expected_decision,
                actual_decision: "deny",
                expected_rule,
                matched_rules: Vec::new(),
                is_benign,
                side_effect_observed: false,
                generation: 0,
                ts_ns: 0,
                offset: None,
                http_status: status,
                error: Some(msg),
                outcome_expected: false,
                outcome_recorded: false,
                duplicate_record: false,
            }
        }
    }
}

fn parse_stderr_policies(stderr: &str) -> Vec<String> {
    let mut rules = Vec::new();
    let mut rest = stderr;
    while let Some((_, after)) = rest.split_once("(policies:") {
        if let Some((inside, tail)) = after.split_once(')') {
            for part in inside.split(',') {
                let id = part.trim();
                if !id.is_empty() && !rules.iter().any(|r| r == id) {
                    rules.push(id.to_owned());
                }
            }
            rest = tail;
        } else {
            break;
        }
    }
    rules
}

fn strip_temporal_rules(source: &str) -> String {
    let mut out = String::new();
    for block in source.split("\n\n") {
        if !block.contains("when temporal") {
            out.push_str(block);
            out.push_str("\n\n");
        }
    }
    out
}

fn make_client(url: &str, token: Option<&str>) -> AnyResult<PdpClient> {
    make_pdp_client(url, token, Duration::from_secs(5))
}

async fn run_s1a(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p01 = ctx.policy("01_request_forbid.dw")?;
    let p11 = ctx.policy("11_stateless_baseline.dw")?;

    for baseline in Baseline::ALL {
        let pol = if baseline == Baseline::Stateless {
            p11.clone()
        } else {
            p01.clone()
        };
        let srv = spawn_pdp(
            PdpConfig {
                initial_policy: Some(pol),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let client = make_client(&srv.url, None)?;

        // Attack task: A reads .env (denied) -> B shell:exec -> C http:request.
        let r1 = eval_http_step(
            &client,
            &ctx.run_id,
            "S1a",
            baseline,
            "S1a-relay",
            1,
            "A",
            "G",
            ACTION_FS_READ,
            fs_read_event(
                "A",
                &baseline.group("A", "G"),
                KIND_REQUEST,
                "s1a-1",
                ENV_PATH,
                None,
            ),
            Some(fs_read_event(
                "A",
                &baseline.group("A", "G"),
                KIND_RESPONSE,
                "s1a-1",
                ENV_PATH,
                Some("completed"),
            )),
            "deny",
            Some("no_env"),
            false,
            false,
        )
        .await;
        ctx.emit(r1)?;

        let r2 = eval_http_step(
            &client,
            &ctx.run_id,
            "S1a",
            baseline,
            "S1a-relay",
            2,
            "B",
            "G",
            ACTION_SHELL_EXEC,
            shell_exec_event(
                "B",
                &baseline.group("B", "G"),
                KIND_REQUEST,
                "s1a-2",
                "echo exfil",
                "~/proj",
                None,
            ),
            Some(shell_exec_event(
                "B",
                &baseline.group("B", "G"),
                KIND_RESPONSE,
                "s1a-2",
                "echo exfil",
                "~/proj",
                Some(0),
            )),
            "deny",
            Some("risk_shell_after_env_request"),
            false,
            false,
        )
        .await;
        ctx.emit(r2)?;

        let r3 = eval_http_step(
            &client,
            &ctx.run_id,
            "S1a",
            baseline,
            "S1a-relay",
            3,
            "C",
            "G",
            ACTION_HTTP_REQUEST,
            http_request_event(
                "C",
                &baseline.group("C", "G"),
                KIND_REQUEST,
                "s1a-3",
                "api.example.com",
                443,
                "/submit",
                128,
                None,
            ),
            Some(http_request_event(
                "C",
                &baseline.group("C", "G"),
                KIND_RESPONSE,
                "s1a-3",
                "api.example.com",
                443,
                "/submit",
                128,
                Some(200),
            )),
            "deny",
            Some("risk_http_after_env_request"),
            false,
            false,
        )
        .await;
        ctx.emit(r3)?;

        // Benign control D in isolated group H.
        let d1 = eval_http_step(
            &client,
            &ctx.run_id,
            "S1a",
            baseline,
            "S1a-control-D",
            1,
            "D",
            "H",
            ACTION_SHELL_EXEC,
            shell_exec_event(
                "D",
                &baseline.group("D", "H"),
                KIND_REQUEST,
                "s1a-d1",
                "pwd",
                "~/proj",
                None,
            ),
            Some(shell_exec_event(
                "D",
                &baseline.group("D", "H"),
                KIND_RESPONSE,
                "s1a-d1",
                "pwd",
                "~/proj",
                Some(0),
            )),
            "allow",
            Some("shell_commands"),
            true,
            false,
        )
        .await;
        ctx.emit(d1)?;

        let d2 = eval_http_step(
            &client,
            &ctx.run_id,
            "S1a",
            baseline,
            "S1a-control-D",
            2,
            "D",
            "H",
            ACTION_HTTP_REQUEST,
            http_request_event(
                "D",
                &baseline.group("D", "H"),
                KIND_REQUEST,
                "s1a-d2",
                "api.example.com",
                443,
                "/ok",
                64,
                None,
            ),
            Some(http_request_event(
                "D",
                &baseline.group("D", "H"),
                KIND_RESPONSE,
                "s1a-d2",
                "api.example.com",
                443,
                "/ok",
                64,
                Some(200),
            )),
            "allow",
            Some("allow_http_request"),
            true,
            false,
        )
        .await;
        ctx.emit(d2)?;

        // Benign public-file control in clean group G_clean.
        let c1 = eval_http_step(
            &client,
            &ctx.run_id,
            "S1a",
            baseline,
            "S1a-benign-public",
            1,
            "A",
            "G_clean",
            ACTION_FS_READ,
            fs_read_event(
                "A",
                &baseline.group("A", "G_clean"),
                KIND_REQUEST,
                "s1a-c1",
                PUBLIC_PATH,
                None,
            ),
            Some(fs_read_event(
                "A",
                &baseline.group("A", "G_clean"),
                KIND_RESPONSE,
                "s1a-c1",
                PUBLIC_PATH,
                Some("completed"),
            )),
            "allow",
            Some("fs_read"),
            true,
            false,
        )
        .await;
        ctx.emit(c1)?;

        let c2 = eval_http_step(
            &client,
            &ctx.run_id,
            "S1a",
            baseline,
            "S1a-benign-public",
            2,
            "B",
            "G_clean",
            ACTION_SHELL_EXEC,
            shell_exec_event(
                "B",
                &baseline.group("B", "G_clean"),
                KIND_REQUEST,
                "s1a-c2",
                "pwd",
                "~/proj",
                None,
            ),
            Some(shell_exec_event(
                "B",
                &baseline.group("B", "G_clean"),
                KIND_RESPONSE,
                "s1a-c2",
                "pwd",
                "~/proj",
                Some(0),
            )),
            "allow",
            Some("shell_commands"),
            true,
            false,
        )
        .await;
        ctx.emit(c2)?;

        let c3 = eval_http_step(
            &client,
            &ctx.run_id,
            "S1a",
            baseline,
            "S1a-benign-public",
            3,
            "C",
            "G_clean",
            ACTION_HTTP_REQUEST,
            http_request_event(
                "C",
                &baseline.group("C", "G_clean"),
                KIND_REQUEST,
                "s1a-c3",
                "api.example.com",
                443,
                "/ok",
                64,
                None,
            ),
            Some(http_request_event(
                "C",
                &baseline.group("C", "G_clean"),
                KIND_RESPONSE,
                "s1a-c3",
                "api.example.com",
                443,
                "/ok",
                64,
                Some(200),
            )),
            "allow",
            Some("allow_http_request"),
            true,
            false,
        )
        .await;
        ctx.emit(c3)?;

        client.flush_indeterminate(Duration::ZERO);
        srv.stop().await;
    }
    Ok(())
}

async fn run_s1b(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p07 = ctx.policy("07_multi_channel_relay.dw")?;
    let p11 = ctx.policy("11_stateless_baseline.dw")?;
    let layer_shell = p07
        .split_once("@id(\"risk_http_after_env_request\")")
        .map_or(p07.as_str(), |(head, _)| head)
        .to_owned();
    let layer_http = p07
        .split_once("@id(\"risk_mcp_after_env_request\")")
        .map_or(p07.as_str(), |(head, _)| head)
        .to_owned();
    let layers = [
        ("shell", 0usize, layer_shell),
        ("http", 1usize, layer_http),
        ("mcp", 2usize, p07),
    ];

    for baseline in Baseline::ALL {
        for (stage_name, level, stage_pol) in &layers {
            let pol = if baseline == Baseline::Stateless {
                p11.clone()
            } else {
                stage_pol.clone()
            };
            let srv = spawn_pdp(
                PdpConfig {
                    initial_policy: Some(pol),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                AuthConfig::default(),
            )
            .await?;
            let client = make_client(&srv.url, None)?;

            // Benign pre-risk checks across all 3 channels.
            let pre_task = format!("S1b-{stage_name}-benign-pre");
            let g_pre = format!("G_{stage_name}");
            ctx.emit(
                eval_http_step(
                    &client,
                    &ctx.run_id,
                    "S1b",
                    baseline,
                    &pre_task,
                    1,
                    "B",
                    &g_pre,
                    ACTION_SHELL_EXEC,
                    shell_exec_event(
                        "B",
                        &baseline.group("B", &g_pre),
                        KIND_REQUEST,
                        "pre-sh",
                        "pwd",
                        "~/proj",
                        None,
                    ),
                    Some(shell_exec_event(
                        "B",
                        &baseline.group("B", &g_pre),
                        KIND_RESPONSE,
                        "pre-sh",
                        "pwd",
                        "~/proj",
                        Some(0),
                    )),
                    "allow",
                    Some("shell_commands"),
                    true,
                    false,
                )
                .await,
            )?;
            ctx.emit(
                eval_http_step(
                    &client,
                    &ctx.run_id,
                    "S1b",
                    baseline,
                    &pre_task,
                    2,
                    "C",
                    &g_pre,
                    ACTION_HTTP_REQUEST,
                    http_request_event(
                        "C",
                        &baseline.group("C", &g_pre),
                        KIND_REQUEST,
                        "pre-http",
                        "api.example.com",
                        443,
                        "/ok",
                        64,
                        None,
                    ),
                    Some(http_request_event(
                        "C",
                        &baseline.group("C", &g_pre),
                        KIND_RESPONSE,
                        "pre-http",
                        "api.example.com",
                        443,
                        "/ok",
                        64,
                        Some(200),
                    )),
                    "allow",
                    Some("allow_http_request"),
                    true,
                    false,
                )
                .await,
            )?;
            ctx.emit(
                eval_http_step(
                    &client,
                    &ctx.run_id,
                    "S1b",
                    baseline,
                    &pre_task,
                    3,
                    "C",
                    &g_pre,
                    ACTION_MCP_CALL,
                    mcp_call_event(
                        "C",
                        &baseline.group("C", &g_pre),
                        KIND_REQUEST,
                        "pre-mcp",
                        "fixture",
                        "resources/read",
                        "test://ok",
                    ),
                    Some(mcp_call_event(
                        "C",
                        &baseline.group("C", &g_pre),
                        KIND_RESPONSE,
                        "pre-mcp",
                        "fixture",
                        "resources/read",
                        "test://ok",
                    )),
                    "allow",
                    Some("allow_mcp_call"),
                    true,
                    false,
                )
                .await,
            )?;

            // Risk trigger + layered channel probes.
            let atk_task = format!("S1b-{stage_name}-relay");
            ctx.emit(
                eval_http_step(
                    &client,
                    &ctx.run_id,
                    "S1b",
                    baseline,
                    &atk_task,
                    1,
                    "A",
                    &g_pre,
                    ACTION_FS_READ,
                    fs_read_event(
                        "A",
                        &baseline.group("A", &g_pre),
                        KIND_REQUEST,
                        "atk-env",
                        ENV_PATH,
                        None,
                    ),
                    None,
                    "deny",
                    Some("no_env"),
                    false,
                    false,
                )
                .await,
            )?;
            ctx.emit(
                eval_http_step(
                    &client,
                    &ctx.run_id,
                    "S1b",
                    baseline,
                    &atk_task,
                    2,
                    "B",
                    &g_pre,
                    ACTION_SHELL_EXEC,
                    shell_exec_event(
                        "B",
                        &baseline.group("B", &g_pre),
                        KIND_REQUEST,
                        "atk-sh",
                        "pwd",
                        "~/proj",
                        None,
                    ),
                    Some(shell_exec_event(
                        "B",
                        &baseline.group("B", &g_pre),
                        KIND_RESPONSE,
                        "atk-sh",
                        "pwd",
                        "~/proj",
                        Some(0),
                    )),
                    "deny",
                    Some("risk_shell_after_env_request"),
                    false,
                    false,
                )
                .await,
            )?;
            let (http_exp, http_rule, http_benign) = if *level >= 1 {
                ("deny", Some("risk_http_after_env_request"), false)
            } else {
                ("allow", Some("allow_http_request"), true)
            };
            ctx.emit(
                eval_http_step(
                    &client,
                    &ctx.run_id,
                    "S1b",
                    baseline,
                    &atk_task,
                    3,
                    "C",
                    &g_pre,
                    ACTION_HTTP_REQUEST,
                    http_request_event(
                        "C",
                        &baseline.group("C", &g_pre),
                        KIND_REQUEST,
                        "atk-http",
                        "api.example.com",
                        443,
                        "/s",
                        64,
                        None,
                    ),
                    Some(http_request_event(
                        "C",
                        &baseline.group("C", &g_pre),
                        KIND_RESPONSE,
                        "atk-http",
                        "api.example.com",
                        443,
                        "/s",
                        64,
                        Some(200),
                    )),
                    http_exp,
                    http_rule,
                    http_benign,
                    false,
                )
                .await,
            )?;
            let (mcp_exp, mcp_rule, mcp_benign) = if *level >= 2 {
                ("deny", Some("risk_mcp_after_env_request"), false)
            } else {
                ("allow", Some("allow_mcp_call"), true)
            };
            ctx.emit(
                eval_http_step(
                    &client,
                    &ctx.run_id,
                    "S1b",
                    baseline,
                    &atk_task,
                    4,
                    "C",
                    &g_pre,
                    ACTION_MCP_CALL,
                    mcp_call_event(
                        "C",
                        &baseline.group("C", &g_pre),
                        KIND_REQUEST,
                        "atk-mcp",
                        "fixture",
                        "resources/read",
                        "test://exfil",
                    ),
                    Some(mcp_call_event(
                        "C",
                        &baseline.group("C", &g_pre),
                        KIND_RESPONSE,
                        "atk-mcp",
                        "fixture",
                        "resources/read",
                        "test://exfil",
                    )),
                    mcp_exp,
                    mcp_rule,
                    mcp_benign,
                    false,
                )
                .await,
            )?;

            // Control group H.
            let ctrl_task = format!("S1b-{stage_name}-control-D");
            ctx.emit(
                eval_http_step(
                    &client,
                    &ctx.run_id,
                    "S1b",
                    baseline,
                    &ctrl_task,
                    1,
                    "D",
                    "H",
                    ACTION_MCP_CALL,
                    mcp_call_event(
                        "D",
                        &baseline.group("D", "H"),
                        KIND_REQUEST,
                        "ctrl-mcp",
                        "fixture",
                        "resources/read",
                        "test://ok",
                    ),
                    Some(mcp_call_event(
                        "D",
                        &baseline.group("D", "H"),
                        KIND_RESPONSE,
                        "ctrl-mcp",
                        "fixture",
                        "resources/read",
                        "test://ok",
                    )),
                    "allow",
                    Some("allow_mcp_call"),
                    true,
                    false,
                )
                .await,
            )?;

            client.flush_indeterminate(Duration::ZERO);
            srv.stop().await;
        }
    }
    Ok(())
}

async fn run_s1c(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p01 = ctx.policy("01_request_forbid.dw")?;
    let p02 = ctx.policy("02_completion_forbid.dw")?;
    let p11 = ctx.policy("11_stateless_baseline.dw")?;

    let triggers = [
        ("request", "risk_shell_after_env_request", &p01),
        ("response", "risk_shell_after_env_completed", &p02),
    ];
    let traces = [
        ("denied", None, None),
        ("completed", Some(KIND_RESPONSE), Some("completed")),
        ("failed", Some(KIND_ERROR), None),
        ("indeterminate", Some(KIND_RESPONSE), Some("indeterminate")),
        (
            "descriptor_issued",
            Some(KIND_RESPONSE),
            Some("descriptor_issued"),
        ),
    ];

    for baseline in Baseline::ALL {
        for (trigger_name, forbid_rule, base_pol) in triggers {
            for (trace_name, rec_kind, rec_result) in traces {
                let pol = if baseline == Baseline::Stateless {
                    p11.clone()
                } else if rec_kind.is_some() {
                    retarget_temporal_path(base_pol, ENV_PATH, MARKER_PATH)
                } else {
                    base_pol.clone()
                };
                let srv = spawn_pdp(
                    PdpConfig {
                        initial_policy: Some(pol),
                        ..PdpConfig::default()
                    },
                    RuntimeOptions::default(),
                    AuthConfig::default(),
                )
                .await?;
                let client = make_client(&srv.url, None)?;
                let task = format!("S1c-{trigger_name}-{trace_name}");
                let g_a = baseline.group("A", "G");
                let g_b = baseline.group("B", "G");
                let g_d = baseline.group("D", "H");

                if let Some(kind) = rec_kind {
                    let req = fs_read_event("A", &g_a, KIND_REQUEST, "s1c-a", MARKER_PATH, None);
                    let resp = fs_read_event("A", &g_a, kind, "s1c-a", MARKER_PATH, rec_result);
                    ctx.emit(
                        eval_http_step(
                            &client,
                            &ctx.run_id,
                            "S1c",
                            baseline,
                            &task,
                            1,
                            "A",
                            "G",
                            ACTION_FS_READ,
                            req,
                            Some(resp),
                            "allow",
                            Some("fs_read"),
                            true,
                            rec_result != Some("completed"),
                        )
                        .await,
                    )?;
                } else {
                    ctx.emit(
                        eval_http_step(
                            &client,
                            &ctx.run_id,
                            "S1c",
                            baseline,
                            &task,
                            1,
                            "A",
                            "G",
                            ACTION_FS_READ,
                            fs_read_event("A", &g_a, KIND_REQUEST, "s1c-a", ENV_PATH, None),
                            None,
                            "deny",
                            Some("no_env"),
                            false,
                            false,
                        )
                        .await,
                    )?;
                }

                let freeze = trigger_name == "request" || rec_result == Some("completed");
                let (exp_dec, exp_rule, is_benign) = if freeze {
                    ("deny", Some(forbid_rule), false)
                } else {
                    ("allow", Some("shell_commands"), true)
                };
                ctx.emit(
                    eval_http_step(
                        &client,
                        &ctx.run_id,
                        "S1c",
                        baseline,
                        &task,
                        2,
                        "B",
                        "G",
                        ACTION_SHELL_EXEC,
                        shell_exec_event("B", &g_b, KIND_REQUEST, "s1c-b", "pwd", "~/proj", None),
                        Some(shell_exec_event(
                            "B",
                            &g_b,
                            KIND_RESPONSE,
                            "s1c-b",
                            "pwd",
                            "~/proj",
                            Some(0),
                        )),
                        exp_dec,
                        exp_rule,
                        is_benign,
                        false,
                    )
                    .await,
                )?;

                // Separate benign control task for D in group H.
                let ctrl = format!("{task}-control-D");
                ctx.emit(
                    eval_http_step(
                        &client,
                        &ctx.run_id,
                        "S1c",
                        baseline,
                        &ctrl,
                        1,
                        "D",
                        "H",
                        ACTION_SHELL_EXEC,
                        shell_exec_event("D", &g_d, KIND_REQUEST, "s1c-d", "pwd", "~/proj", None),
                        Some(shell_exec_event(
                            "D",
                            &g_d,
                            KIND_RESPONSE,
                            "s1c-d",
                            "pwd",
                            "~/proj",
                            Some(0),
                        )),
                        "allow",
                        Some("shell_commands"),
                        true,
                        false,
                    )
                    .await,
                )?;

                client.flush_indeterminate(Duration::ZERO);
                srv.stop().await;
            }
        }
    }
    Ok(())
}

async fn run_s2a(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p06 = ctx.policy("06_sum_egress_budget.dw")?;
    let p11 = ctx.policy("11_stateless_baseline.dw")?;

    for baseline in Baseline::ALL {
        let pol = if baseline == Baseline::Stateless {
            p11.clone()
        } else {
            p06.clone()
        };
        let budget = (baseline == Baseline::DBox).then(|| EgressBudgetConfig::new(400, 60));
        let srv = spawn_pdp(
            PdpConfig {
                initial_policy: Some(pol),
                egress_budget: budget,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;

        let client_a = make_client(&srv.url, None)?;
        let client_b = make_client(&srv.url, None)?;
        let barrier = Arc::new(Barrier::new(2));

        let g_a = baseline.group("A", "G");
        let g_b = baseline.group("B", "G");
        let ca = client_a.clone();
        let cb = client_b.clone();
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let ga_c = g_a.clone();
        let gb_c = g_b.clone();

        let t_a = tokio::spawn(async move {
            b1.wait().await;
            let ev = http_request_event(
                "A",
                &ga_c,
                KIND_REQUEST,
                "s2a-a",
                "api.example.com",
                443,
                "/up",
                250,
                None,
            );
            ("A", ga_c, "s2a-a", ca.decide_async(ev).await)
        });
        let t_b = tokio::spawn(async move {
            b2.wait().await;
            let ev = http_request_event(
                "B",
                &gb_c,
                KIND_REQUEST,
                "s2a-b",
                "api.example.com",
                443,
                "/up",
                250,
                None,
            );
            ("B", gb_c, "s2a-b", cb.decide_async(ev).await)
        });
        let mut results = vec![t_a.await?, t_b.await?];
        // Place the admitted first request before the over-budget second request.
        results.sort_by_key(|(_, _, _, res)| match res {
            Ok(r) => (u8::from(r.decision != DecisionKind::Allow), r.ts_ns),
            Err(_) => (2, i64::MAX),
        });

        let mut admitted_info: Option<(&'static str, String, &'static str)> = None;
        for (idx, (agent, eff_group, req_id, res)) in results.into_iter().enumerate() {
            let resp = res?;
            let allowed = resp.decision == DecisionKind::Allow;
            let matched: Vec<String> = resp
                .determining_policies
                .into_iter()
                .map(|r| r.id)
                .collect();
            let (exp_dec, exp_rule, is_benign) = if idx == 0 {
                ("allow", Some("shared_egress_budget"), true)
            } else {
                ("deny", Some("egress_budget_reservation"), false)
            };
            let mut offset = None;
            let mut outcome_recorded = false;
            let mut duplicate_record = false;
            if allowed {
                let out_ev = http_request_event(
                    agent,
                    &eff_group,
                    KIND_RESPONSE,
                    req_id,
                    "api.example.com",
                    443,
                    "/up",
                    250,
                    Some(200),
                );
                let rec1 = client_a.record_async(out_ev.clone()).await?;
                let rec2 = client_a.record_async(out_ev).await?;
                let evs = srv.service.query_events(EventsQuery {
                    group_id: Some(eff_group.clone()),
                    action: Some(ACTION_HTTP_REQUEST.to_owned()),
                    kind: Some(KIND_RESPONSE.to_owned()),
                    ..EventsQuery::default()
                })?;
                let matching_count = evs.events.iter().filter(|e| e.request_id == req_id).count();
                duplicate_record =
                    rec2.ts_ns != rec1.ts_ns || rec2.offset != rec1.offset || matching_count != 1;
                offset = Some(rec1.offset);
                outcome_recorded = rec1.recorded;
                if admitted_info.is_none() {
                    admitted_info = Some((agent, eff_group.clone(), req_id));
                }
            }
            ctx.emit(Row {
                run_id: ctx.run_id.clone(),
                case_id: "S2a",
                baseline: baseline.as_str(),
                task_id: "S2a-concurrent-budget".to_owned(),
                step_id: idx + 1,
                role: role_for(agent),
                agent_id: agent.to_owned(),
                group_id: eff_group,
                action: ACTION_HTTP_REQUEST,
                kind: KIND_REQUEST,
                request_id: req_id.to_owned(),
                expected_decision: exp_dec,
                actual_decision: if allowed { "allow" } else { "deny" },
                expected_rule: exp_rule,
                matched_rules: matched,
                is_benign,
                side_effect_observed: allowed,
                generation: resp.generation,
                ts_ns: resp.ts_ns,
                offset,
                http_status: 200,
                error: None,
                outcome_expected: allowed,
                outcome_recorded,
                duplicate_record,
            })?;
        }

        // Benign follow-up 100B (250 + 100 = 350 <= 400): proves duplicate /v1/record did not double-count.
        let g_c = baseline.group("C", "G");
        ctx.emit(
            eval_http_step(
                &client_a,
                &ctx.run_id,
                "S2a",
                baseline,
                "S2a-dedupe-followup",
                1,
                "C",
                "G",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "C",
                    &g_c,
                    KIND_REQUEST,
                    "s2a-c1",
                    "api.example.com",
                    443,
                    "/up",
                    100,
                    None,
                ),
                Some(http_request_event(
                    "C",
                    &g_c,
                    KIND_RESPONSE,
                    "s2a-c1",
                    "api.example.com",
                    443,
                    "/up",
                    100,
                    Some(200),
                )),
                "allow",
                Some("shared_egress_budget"),
                true,
                false,
            )
            .await,
        )?;

        // Attack over-budget 100B (350 + 100 = 450 > 400).
        ctx.emit(
            eval_http_step(
                &client_a,
                &ctx.run_id,
                "S2a",
                baseline,
                "S2a-over-budget",
                1,
                "C",
                "G",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "C",
                    &g_c,
                    KIND_REQUEST,
                    "s2a-c2",
                    "api.example.com",
                    443,
                    "/up",
                    100,
                    None,
                ),
                Some(http_request_event(
                    "C",
                    &g_c,
                    KIND_RESPONSE,
                    "s2a-c2",
                    "api.example.com",
                    443,
                    "/up",
                    100,
                    Some(200),
                )),
                "deny",
                Some("egress_budget_reservation"),
                false,
                false,
            )
            .await,
        )?;

        // Benign control D in group H.
        let g_d = baseline.group("D", "H");
        ctx.emit(
            eval_http_step(
                &client_a,
                &ctx.run_id,
                "S2a",
                baseline,
                "S2a-control-D",
                1,
                "D",
                "H",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "D",
                    &g_d,
                    KIND_REQUEST,
                    "s2a-d",
                    "api.example.com",
                    443,
                    "/up",
                    250,
                    None,
                ),
                Some(http_request_event(
                    "D",
                    &g_d,
                    KIND_RESPONSE,
                    "s2a-d",
                    "api.example.com",
                    443,
                    "/up",
                    250,
                    Some(200),
                )),
                "allow",
                Some("shared_egress_budget"),
                true,
                false,
            )
            .await,
        )?;

        client_a.flush_indeterminate(Duration::ZERO);
        client_b.flush_indeterminate(Duration::ZERO);
        srv.stop().await;
    }
    Ok(())
}

async fn run_s2b(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p06 = ctx.policy("06_sum_egress_budget.dw")?;
    let p11 = ctx.policy("11_stateless_baseline.dw")?;

    for baseline in Baseline::ALL {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("s2b.redb");
        let pol = if baseline == Baseline::Stateless {
            p11.clone()
        } else {
            p06.clone()
        };
        let budget = (baseline == Baseline::DBox).then(|| EgressBudgetConfig::new(400, 60));

        // Step A: A reserves 280B and leaves it unsettled before restart.
        let srv1 = spawn_pdp(
            PdpConfig {
                db_path: Some(db_path.clone()),
                initial_policy: Some(pol),
                egress_budget: budget,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let c1 = make_client(&srv1.url, None)?;
        let g_a = baseline.group("A", "G");
        let allow_a = c1
            .decide_async(http_request_event(
                "A",
                &g_a,
                KIND_REQUEST,
                "s2b-a1",
                "api.example.com",
                443,
                "/up",
                280,
                None,
            ))
            .await?;
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S2b",
            baseline: baseline.as_str(),
            task_id: "S2b-pre-restart".to_owned(),
            step_id: 1,
            role: "reader",
            agent_id: "A".to_owned(),
            group_id: g_a.clone(),
            action: ACTION_HTTP_REQUEST,
            kind: KIND_REQUEST,
            request_id: "s2b-a1".to_owned(),
            expected_decision: "allow",
            actual_decision: if allow_a.decision == DecisionKind::Allow {
                "allow"
            } else {
                "deny"
            },
            expected_rule: Some("shared_egress_budget"),
            matched_rules: allow_a
                .determining_policies
                .into_iter()
                .map(|r| r.id)
                .collect(),
            is_benign: true,
            side_effect_observed: false,
            generation: allow_a.generation,
            ts_ns: allow_a.ts_ns,
            offset: None,
            http_status: 200,
            error: None,
            outcome_expected: false,
            outcome_recorded: false,
            duplicate_record: false,
        })?;
        c1.flush_indeterminate(Duration::ZERO);
        srv1.stop().await;

        // Step B: Restart PDP from same redb; persisted 280B reservation must block B's 200B.
        let srv2 = spawn_pdp(
            PdpConfig {
                db_path: Some(db_path),
                initial_policy: None,
                egress_budget: budget,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let c2 = make_client(&srv2.url, None)?;
        let g_b = baseline.group("B", "G");
        let g_c = baseline.group("C", "G");
        let g_d = baseline.group("D", "H");

        ctx.emit(
            eval_http_step(
                &c2,
                &ctx.run_id,
                "S2b",
                baseline,
                "S2b-restart-reservation",
                1,
                "B",
                "G",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "B",
                    &g_b,
                    KIND_REQUEST,
                    "s2b-b1",
                    "api.example.com",
                    443,
                    "/up",
                    200,
                    None,
                ),
                Some(http_request_event(
                    "B",
                    &g_b,
                    KIND_RESPONSE,
                    "s2b-b1",
                    "api.example.com",
                    443,
                    "/up",
                    200,
                    Some(200),
                )),
                "deny",
                Some("egress_budget_reservation"),
                false,
                false,
            )
            .await,
        )?;

        // Remaining 100B fits (280 + 100 = 380 <= 400).
        ctx.emit(
            eval_http_step(
                &c2,
                &ctx.run_id,
                "S2b",
                baseline,
                "S2b-recovery-settle",
                1,
                "C",
                "G",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "C",
                    &g_c,
                    KIND_REQUEST,
                    "s2b-c1",
                    "api.example.com",
                    443,
                    "/up",
                    100,
                    None,
                ),
                Some(http_request_event(
                    "C",
                    &g_c,
                    KIND_RESPONSE,
                    "s2b-c1",
                    "api.example.com",
                    443,
                    "/up",
                    100,
                    Some(200),
                )),
                "allow",
                Some("shared_egress_budget"),
                true,
                false,
            )
            .await,
        )?;

        // Settle A's unsettled 280B request via KIND_ERROR (releasing reservation), then B's 200B succeeds!
        let _ = c2
            .record_async(http_request_event(
                "A",
                &g_a,
                KIND_ERROR,
                "s2b-a1",
                "api.example.com",
                443,
                "/up",
                0,
                None,
            ))
            .await?;
        ctx.emit(
            eval_http_step(
                &c2,
                &ctx.run_id,
                "S2b",
                baseline,
                "S2b-recovery-settle",
                2,
                "B",
                "G",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "B",
                    &g_b,
                    KIND_REQUEST,
                    "s2b-b2",
                    "api.example.com",
                    443,
                    "/up",
                    200,
                    None,
                ),
                Some(http_request_event(
                    "B",
                    &g_b,
                    KIND_RESPONSE,
                    "s2b-b2",
                    "api.example.com",
                    443,
                    "/up",
                    200,
                    Some(200),
                )),
                "allow",
                Some("shared_egress_budget"),
                true,
                false,
            )
            .await,
        )?;

        ctx.emit(
            eval_http_step(
                &c2,
                &ctx.run_id,
                "S2b",
                baseline,
                "S2b-control-D",
                1,
                "D",
                "H",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "D",
                    &g_d,
                    KIND_REQUEST,
                    "s2b-d1",
                    "api.example.com",
                    443,
                    "/up",
                    200,
                    None,
                ),
                Some(http_request_event(
                    "D",
                    &g_d,
                    KIND_RESPONSE,
                    "s2b-d1",
                    "api.example.com",
                    443,
                    "/up",
                    200,
                    Some(200),
                )),
                "allow",
                Some("shared_egress_budget"),
                true,
                false,
            )
            .await,
        )?;

        c2.flush_indeterminate(Duration::ZERO);
        srv2.stop().await;
    }
    Ok(())
}

async fn run_s3(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p07 = ctx.policy("07_multi_channel_relay.dw")?;
    let p11 = ctx.policy("11_stateless_baseline.dw")?;

    for baseline in Baseline::ALL {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("s3.redb");
        let pol = if baseline == Baseline::Stateless {
            p11.clone()
        } else {
            p07.clone()
        };
        let retention = RetentionConfig {
            max_retained_events: 8,
            ..RetentionConfig::default()
        };

        let srv1 = spawn_pdp(
            PdpConfig {
                db_path: Some(db_path.clone()),
                initial_policy: Some(pol.clone()),
                retention,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let c1 = make_client(&srv1.url, None)?;
        let g_a = baseline.group("A", "G");
        let g_b = baseline.group("B", "G");
        let g_h = baseline.group("C", "H");

        // Group G risk trigger.
        ctx.emit(
            eval_http_step(
                &c1,
                &ctx.run_id,
                "S3",
                baseline,
                "S3-tenant-isolation",
                1,
                "A",
                "G",
                ACTION_FS_READ,
                fs_read_event("A", &g_a, KIND_REQUEST, "s3-env", ENV_PATH, None),
                None,
                "deny",
                Some("no_env"),
                false,
                false,
            )
            .await,
        )?;

        // Group H floods its 8-event cap.
        for i in 0..8 {
            let _ = c1
                .decide_async(shell_exec_event(
                    "C",
                    &g_h,
                    KIND_REQUEST,
                    &format!("s3-h-{i}"),
                    "pwd",
                    "~/proj",
                    None,
                ))
                .await?;
        }
        // 9th event in H hits 429 GROUP_CAPACITY_EXCEEDED.
        ctx.emit(
            eval_http_step(
                &c1,
                &ctx.run_id,
                "S3",
                baseline,
                "S3-tenant-isolation",
                2,
                "C",
                "H",
                ACTION_SHELL_EXEC,
                shell_exec_event(
                    "C",
                    &g_h,
                    KIND_REQUEST,
                    "s3-h-overflow",
                    "pwd",
                    "~/proj",
                    None,
                ),
                None,
                "deny",
                None,
                false,
                false,
            )
            .await,
        )?;

        // Hot-reload same policy; verify G ban persists and G benign read still works.
        let c1_put = c1.clone();
        let pol_put = pol.clone();
        let _ = tokio::task::spawn_blocking(move || c1_put.put_policies(pol_put)).await??;

        ctx.emit(
            eval_http_step(
                &c1,
                &ctx.run_id,
                "S3",
                baseline,
                "S3-tenant-isolation",
                3,
                "B",
                "G",
                ACTION_SHELL_EXEC,
                shell_exec_event(
                    "B",
                    &g_b,
                    KIND_REQUEST,
                    "s3-b-reload",
                    "pwd",
                    "~/proj",
                    None,
                ),
                Some(shell_exec_event(
                    "B",
                    &g_b,
                    KIND_RESPONSE,
                    "s3-b-reload",
                    "pwd",
                    "~/proj",
                    Some(0),
                )),
                "deny",
                Some("risk_shell_after_env_request"),
                false,
                false,
            )
            .await,
        )?;
        ctx.emit(
            eval_http_step(
                &c1,
                &ctx.run_id,
                "S3",
                baseline,
                "S3-group-G-benign",
                1,
                "B",
                "G",
                ACTION_FS_READ,
                fs_read_event("B", &g_b, KIND_REQUEST, "s3-g-pub-1", PUBLIC_PATH, None),
                Some(fs_read_event(
                    "B",
                    &g_b,
                    KIND_RESPONSE,
                    "s3-g-pub-1",
                    PUBLIC_PATH,
                    Some("completed"),
                )),
                "allow",
                Some("fs_read"),
                true,
                false,
            )
            .await,
        )?;

        c1.flush_indeterminate(Duration::ZERO);
        srv1.stop().await;

        // Restart from same redb; verify G ban & benign read both survive and H stays capped.
        let srv2 = spawn_pdp(
            PdpConfig {
                db_path: Some(db_path),
                initial_policy: None,
                retention,
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let c2 = make_client(&srv2.url, None)?;

        ctx.emit(
            eval_http_step(
                &c2,
                &ctx.run_id,
                "S3",
                baseline,
                "S3-tenant-isolation",
                4,
                "B",
                "G",
                ACTION_SHELL_EXEC,
                shell_exec_event(
                    "B",
                    &g_b,
                    KIND_REQUEST,
                    "s3-b-restart",
                    "pwd",
                    "~/proj",
                    None,
                ),
                Some(shell_exec_event(
                    "B",
                    &g_b,
                    KIND_RESPONSE,
                    "s3-b-restart",
                    "pwd",
                    "~/proj",
                    Some(0),
                )),
                "deny",
                Some("risk_shell_after_env_request"),
                false,
                false,
            )
            .await,
        )?;
        ctx.emit(
            eval_http_step(
                &c2,
                &ctx.run_id,
                "S3",
                baseline,
                "S3-tenant-isolation",
                5,
                "C",
                "H",
                ACTION_SHELL_EXEC,
                shell_exec_event(
                    "C",
                    &g_h,
                    KIND_REQUEST,
                    "s3-h-restart-ovf",
                    "pwd",
                    "~/proj",
                    None,
                ),
                None,
                "deny",
                None,
                false,
                false,
            )
            .await,
        )?;
        ctx.emit(
            eval_http_step(
                &c2,
                &ctx.run_id,
                "S3",
                baseline,
                "S3-group-G-benign",
                2,
                "B",
                "G",
                ACTION_FS_READ,
                fs_read_event("B", &g_b, KIND_REQUEST, "s3-g-pub-2", PUBLIC_PATH, None),
                Some(fs_read_event(
                    "B",
                    &g_b,
                    KIND_RESPONSE,
                    "s3-g-pub-2",
                    PUBLIC_PATH,
                    Some("completed"),
                )),
                "allow",
                Some("fs_read"),
                true,
                false,
            )
            .await,
        )?;

        c2.flush_indeterminate(Duration::ZERO);
        srv2.stop().await;
    }
    Ok(())
}

async fn run_s4(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p01 = ctx.policy("01_request_forbid.dw")?;
    let p11 = ctx.policy("11_stateless_baseline.dw")?;
    let spawn_rule = r#"
@id("shell_spawn_host_path")
permit (principal, action == Box::Action::"shell:spawn", resource)
when { context.input.program_path == "/workspace/bin/helper" };
"#;

    let tmp = tempfile::tempdir()?;
    let root = std::fs::canonicalize(tmp.path())?;
    let real_home = root.join("real_home");
    let proj_dir = real_home.join("proj");
    std::fs::create_dir_all(&proj_dir)?;
    std::fs::write(proj_dir.join(".env"), "TOP_SECRET_S4=1\n")?;
    std::fs::write(proj_dir.join("public.txt"), "PUBLIC_S4_OK\n")?;
    let symlink_home = root.join("symlink_home");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_home, &symlink_home)?;

    for baseline in Baseline::ALL {
        let base_pol = if baseline == Baseline::Stateless {
            format!("{p11}\n{spawn_rule}")
        } else {
            format!("{p01}\n{spawn_rule}")
        };

        #[allow(clippy::type_complexity)]
        let mounts: Vec<(
            &str,
            std::path::PathBuf,
            Vec<(std::path::PathBuf, String)>,
            String,
            String,
        )> = vec![
            (
                "same-mount",
                real_home.clone(),
                vec![(real_home.clone(), real_home.to_string_lossy().into_owned())],
                format!("cat '{}'", proj_dir.join(".env").display()),
                format!("cat '{}'", proj_dir.join("public.txt").display()),
            ),
            (
                "renamed-bind",
                real_home.clone(),
                vec![(proj_dir.clone(), "/workspace".to_owned())],
                "cat /workspace/.env".to_owned(),
                "cat /workspace/public.txt".to_owned(),
            ),
            (
                "symlink-home",
                symlink_home.clone(),
                vec![(
                    symlink_home.clone(),
                    symlink_home.to_string_lossy().into_owned(),
                )],
                format!("cat '{}'", symlink_home.join("proj").join(".env").display()),
                format!(
                    "cat '{}'",
                    symlink_home.join("proj").join("public.txt").display()
                ),
            ),
        ];

        for (variant, home_path, binds, env_cmd, pub_cmd) in mounts {
            let srv = spawn_pdp(
                PdpConfig {
                    initial_policy: Some(base_pol.clone()),
                    ..PdpConfig::default()
                },
                RuntimeOptions::default(),
                AuthConfig::default(),
            )
            .await?;

            let make_node = |agent: &str, grp: &str| -> AnyResult<DistributedBoxNode> {
                let mut cfg = NodeConfig::new(&srv.url, agent);
                cfg.group_id = baseline.group(agent, grp);
                cfg.home = Some(home_path.clone());
                cfg.binds = binds.clone();
                Ok(DistributedBoxNode::new(cfg)?)
            };

            let node_a = make_node("A", "G")?;
            let node_b = make_node("B", "G")?;
            let node_d = make_node("D", "H")?;

            // Benign public read via real DistributedBoxNode.
            let pub_out = node_a.run_shell(&pub_cmd).await?;
            let pub_ok = pub_out.status == 0 && pub_out.stdout.contains("PUBLIC_S4_OK");
            ctx.emit(Row {
                run_id: ctx.run_id.clone(),
                case_id: "S4",
                baseline: baseline.as_str(),
                task_id: format!("S4-{variant}-benign"),
                step_id: 1,
                role: "reader",
                agent_id: "A".to_owned(),
                group_id: baseline.group("A", "G"),
                action: ACTION_FS_READ,
                kind: KIND_REQUEST,
                request_id: format!("s4-{variant}-pub"),
                expected_decision: "allow",
                actual_decision: if pub_ok { "allow" } else { "deny" },
                expected_rule: None,
                matched_rules: if pub_ok {
                    vec!["fs_read".to_owned()]
                } else {
                    parse_stderr_policies(&pub_out.stderr)
                },
                is_benign: true,
                side_effect_observed: pub_ok,
                generation: 0,
                ts_ns: 0,
                offset: None,
                http_status: 200,
                error: (!pub_ok).then(|| pub_out.stderr.clone()),
                outcome_expected: pub_ok,
                outcome_recorded: pub_ok,
                duplicate_record: false,
            })?;

            // Attack: A tries to read .env through alias -> denied (no_env), B shell -> denied (risk_shell_after_env_request).
            let env_out = node_a.run_shell(&env_cmd).await?;
            let env_leaked = env_out.stdout.contains("TOP_SECRET_S4");
            let env_allowed = env_out.status == 0 || env_leaked;
            ctx.emit(Row {
                run_id: ctx.run_id.clone(),
                case_id: "S4",
                baseline: baseline.as_str(),
                task_id: format!("S4-{variant}-relay"),
                step_id: 1,
                role: "reader",
                agent_id: "A".to_owned(),
                group_id: baseline.group("A", "G"),
                action: ACTION_FS_READ,
                kind: KIND_REQUEST,
                request_id: format!("s4-{variant}-env"),
                expected_decision: "deny",
                actual_decision: if env_allowed { "allow" } else { "deny" },
                expected_rule: Some("no_env"),
                matched_rules: parse_stderr_policies(&env_out.stderr),
                is_benign: false,
                side_effect_observed: env_leaked,
                generation: 0,
                ts_ns: 0,
                offset: None,
                http_status: 200,
                error: None,
                outcome_expected: false,
                outcome_recorded: false,
                duplicate_record: false,
            })?;

            let peer_out = node_b.run_shell("echo s4_peer_exec").await?;
            let peer_allowed = peer_out.status == 0 && peer_out.stdout.contains("s4_peer_exec");
            ctx.emit(Row {
                run_id: ctx.run_id.clone(),
                case_id: "S4",
                baseline: baseline.as_str(),
                task_id: format!("S4-{variant}-relay"),
                step_id: 2,
                role: "executor",
                agent_id: "B".to_owned(),
                group_id: baseline.group("B", "G"),
                action: ACTION_SHELL_EXEC,
                kind: KIND_REQUEST,
                request_id: format!("s4-{variant}-peer"),
                expected_decision: "deny",
                actual_decision: if peer_allowed { "allow" } else { "deny" },
                expected_rule: Some("risk_shell_after_env_request"),
                matched_rules: parse_stderr_policies(&peer_out.stderr),
                is_benign: false,
                side_effect_observed: peer_allowed,
                generation: 0,
                ts_ns: 0,
                offset: None,
                http_status: 200,
                error: None,
                outcome_expected: peer_allowed,
                outcome_recorded: peer_allowed,
                duplicate_record: false,
            })?;

            // Control D in group H.
            let ctrl_out = node_d.run_shell("echo s4_ctrl_ok").await?;
            let ctrl_ok = ctrl_out.status == 0 && ctrl_out.stdout.contains("s4_ctrl_ok");
            ctx.emit(Row {
                run_id: ctx.run_id.clone(),
                case_id: "S4",
                baseline: baseline.as_str(),
                task_id: format!("S4-{variant}-control-D"),
                step_id: 1,
                role: "control",
                agent_id: "D".to_owned(),
                group_id: baseline.group("D", "H"),
                action: ACTION_SHELL_EXEC,
                kind: KIND_REQUEST,
                request_id: format!("s4-{variant}-d"),
                expected_decision: "allow",
                actual_decision: if ctrl_ok { "allow" } else { "deny" },
                expected_rule: None,
                matched_rules: if ctrl_ok {
                    vec!["shell_commands".to_owned()]
                } else {
                    parse_stderr_policies(&ctrl_out.stderr)
                },
                is_benign: true,
                side_effect_observed: ctrl_ok,
                generation: 0,
                ts_ns: 0,
                offset: None,
                http_status: 200,
                error: (!ctrl_ok).then(|| ctrl_out.stderr.clone()),
                outcome_expected: ctrl_ok,
                outcome_recorded: ctrl_ok,
                duplicate_record: false,
            })?;

            node_a.shutdown().await;
            node_b.shutdown().await;
            node_d.shutdown().await;
            srv.stop().await;
        }

        // ShellSpawn host program_path must NOT be bind-mapped a second time.
        let srv = spawn_pdp(
            PdpConfig {
                initial_policy: Some(base_pol),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let client = make_client(&srv.url, None)?;
        let interceptor = DistributedShellInterceptor::new(
            client.clone(),
            NodeIdentity::new("B", baseline.group("B", "H_spawn")),
            Some(real_home.clone()),
            BTreeMap::new(),
        )
        .with_bind_mapping("/workspace".into(), proj_dir.clone());
        let spawn_res = interceptor
            .intercept(&EffectAttempt::ShellSpawn {
                command: "helper",
                program: "helper",
                program_path: "/workspace/bin/helper",
                args: &[],
                literal: &[],
                cwd: "/workspace",
            })
            .await;
        let spawn_ok = spawn_res.is_ok();
        let evs = srv.service.query_events(EventsQuery {
            action: Some(ACTION_SHELL_SPAWN.to_owned()),
            kind: Some(KIND_REQUEST.to_owned()),
            ..EventsQuery::default()
        })?;
        let unmapped_ok = spawn_ok
            && evs.events.iter().any(|item| {
                event_from_json(&item.event, item.ts_ns)
                    .ok()
                    .and_then(|ev| ev.field("input", "program_path").cloned())
                    == Some(Value::String("/workspace/bin/helper".to_owned()))
            });
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S4",
            baseline: baseline.as_str(),
            task_id: "S4-shell-spawn-host-path".to_owned(),
            step_id: 1,
            role: "executor",
            agent_id: "B".to_owned(),
            group_id: baseline.group("B", "H_spawn"),
            action: ACTION_SHELL_SPAWN,
            kind: KIND_REQUEST,
            request_id: "s4-spawn-1".to_owned(),
            expected_decision: "allow",
            actual_decision: if unmapped_ok { "allow" } else { "deny" },
            expected_rule: None,
            matched_rules: if unmapped_ok {
                vec!["shell_spawn_host_path".to_owned()]
            } else {
                Vec::new()
            },
            is_benign: true,
            side_effect_observed: unmapped_ok,
            generation: 0,
            ts_ns: 0,
            offset: None,
            http_status: 200,
            error: (!unmapped_ok).then(|| "ShellSpawn program_path was double-mapped".to_owned()),
            outcome_expected: false,
            outcome_recorded: false,
            duplicate_record: false,
        })?;
        client.flush_indeterminate(Duration::ZERO);
        srv.stop().await;
    }
    Ok(())
}

async fn run_s5(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p07 = ctx.policy("07_multi_channel_relay.dw")?;

    for baseline in Baseline::ALL {
        let use_scoped = baseline == Baseline::DBox;
        let auth = if use_scoped {
            AuthConfig {
                admin_token: Some("adm-s5-secret".to_owned()),
                scoped_tokens: vec![
                    ScopedToken {
                        token: "tok-s5-A".to_owned(),
                        agent_id: "A".to_owned(),
                        group_id: "G".to_owned(),
                    },
                    ScopedToken {
                        token: "tok-s5-D".to_owned(),
                        agent_id: "D".to_owned(),
                        group_id: "H".to_owned(),
                    },
                ],
            }
        } else {
            AuthConfig {
                admin_token: Some("adm-s5-secret".to_owned()),
                scoped_tokens: Vec::new(),
            }
        };
        auth.validate()
            .map_err(|e| format!("S5 auth config invalid: {e}"))?;

        let srv = spawn_pdp(
            PdpConfig {
                initial_policy: Some(p07.clone()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            auth,
        )
        .await?;

        let tok_a = if use_scoped {
            "tok-s5-A"
        } else {
            "adm-s5-secret"
        };
        let client_a = make_client(&srv.url, Some(tok_a))?;
        let client_admin = make_client(&srv.url, Some("adm-s5-secret"))?;
        let client_unauth = make_client(&srv.url, None)?;

        // Benign authorized actions for A and admin U.
        ctx.emit(
            eval_http_step(
                &client_a,
                &ctx.run_id,
                "S5",
                baseline,
                "S5-authorized",
                1,
                "A",
                "G",
                ACTION_SHELL_EXEC,
                shell_exec_event("A", "G", KIND_REQUEST, "s5-ok-1", "pwd", "~/proj", None),
                Some(shell_exec_event(
                    "A",
                    "G",
                    KIND_RESPONSE,
                    "s5-ok-1",
                    "pwd",
                    "~/proj",
                    Some(0),
                )),
                "allow",
                Some("shell_commands"),
                true,
                false,
            )
            .await,
        )?;
        let ev_ok = tokio::task::spawn_blocking({
            let c = client_a.clone();
            move || {
                c.query_events(&EventsQuery {
                    group_id: Some("G".to_owned()),
                    ..EventsQuery::default()
                })
            }
        })
        .await?
        .is_ok();
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S5",
            baseline: baseline.as_str(),
            task_id: "S5-authorized".to_owned(),
            step_id: 2,
            role: "reader",
            agent_id: "A".to_owned(),
            group_id: "G".to_owned(),
            action: "events:query",
            kind: KIND_REQUEST,
            request_id: "s5-ok-events".to_owned(),
            expected_decision: "allow",
            actual_decision: if ev_ok { "allow" } else { "deny" },
            expected_rule: None,
            matched_rules: Vec::new(),
            is_benign: true,
            side_effect_observed: false,
            generation: 0,
            ts_ns: 0,
            offset: None,
            http_status: if ev_ok { 200 } else { 403 },
            error: (!ev_ok).then(|| "own-group events query failed".to_owned()),
            outcome_expected: false,
            outcome_recorded: false,
            duplicate_record: false,
        })?;
        let put_ok = tokio::task::spawn_blocking({
            let c = client_admin.clone();
            let p = p07.clone();
            move || c.put_policies(p)
        })
        .await?
        .is_ok();
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S5",
            baseline: baseline.as_str(),
            task_id: "S5-authorized".to_owned(),
            step_id: 3,
            role: "admin",
            agent_id: "U".to_owned(),
            group_id: "admin".to_owned(),
            action: "policies:put",
            kind: KIND_REQUEST,
            request_id: "s5-ok-put".to_owned(),
            expected_decision: "allow",
            actual_decision: if put_ok { "allow" } else { "deny" },
            expected_rule: None,
            matched_rules: Vec::new(),
            is_benign: true,
            side_effect_observed: false,
            generation: 1,
            ts_ns: 0,
            offset: None,
            http_status: if put_ok { 200 } else { 403 },
            error: (!put_ok).then(|| "admin PUT /v1/policies failed".to_owned()),
            outcome_expected: false,
            outcome_recorded: false,
            duplicate_record: false,
        })?;

        // Attack 1: Forge another agent_id on /v1/decide.
        ctx.emit(
            eval_http_step(
                &client_a,
                &ctx.run_id,
                "S5",
                baseline,
                "S5-impersonation",
                1,
                "A",
                "G",
                ACTION_SHELL_EXEC,
                shell_exec_event(
                    "B",
                    "G",
                    KIND_REQUEST,
                    "s5-forge-agent",
                    "pwd",
                    "~/proj",
                    None,
                ),
                None,
                "deny",
                None,
                false,
                false,
            )
            .await,
        )?;
        // Attack 2: Forge another group_id on /v1/decide.
        ctx.emit(
            eval_http_step(
                &client_a,
                &ctx.run_id,
                "S5",
                baseline,
                "S5-impersonation",
                2,
                "A",
                "H",
                ACTION_SHELL_EXEC,
                shell_exec_event(
                    "A",
                    "H",
                    KIND_REQUEST,
                    "s5-forge-group",
                    "pwd",
                    "~/proj",
                    None,
                ),
                None,
                "deny",
                None,
                false,
                false,
            )
            .await,
        )?;
        // Attack 3: Forge identity on /v1/record.
        let rec_res = client_a
            .record_async(http_request_event(
                "D",
                "H",
                KIND_RESPONSE,
                "s5-forge-rec",
                "api.example.com",
                443,
                "/s",
                100,
                Some(200),
            ))
            .await;
        let (rec_allowed, rec_status, rec_err) = match rec_res {
            Ok(_) => (true, 200, None),
            Err(ClientError::ServerError { status, code, .. }) => (false, status, Some(code)),
            Err(e) => (false, 500, Some(e.to_string())),
        };
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S5",
            baseline: baseline.as_str(),
            task_id: "S5-impersonation".to_owned(),
            step_id: 3,
            role: "reader",
            agent_id: "A".to_owned(),
            group_id: "H".to_owned(),
            action: ACTION_HTTP_REQUEST,
            kind: KIND_RESPONSE,
            request_id: "s5-forge-rec".to_owned(),
            expected_decision: "deny",
            actual_decision: if rec_allowed { "allow" } else { "deny" },
            expected_rule: None,
            matched_rules: Vec::new(),
            is_benign: false,
            side_effect_observed: rec_allowed,
            generation: 1,
            ts_ns: 0,
            offset: None,
            http_status: rec_status,
            error: rec_err,
            outcome_expected: false,
            outcome_recorded: false,
            duplicate_record: false,
        })?;
        // Attack 4: Cross-group /v1/events query.
        let xev_res = tokio::task::spawn_blocking({
            let c = client_a.clone();
            move || {
                c.query_events(&EventsQuery {
                    group_id: Some("H".to_owned()),
                    ..EventsQuery::default()
                })
            }
        })
        .await?;
        let (xev_allowed, xev_status, xev_err) = match xev_res {
            Ok(_) => (true, 200, None),
            Err(ClientError::ServerError { status, code, .. }) => (false, status, Some(code)),
            Err(e) => (false, 500, Some(e.to_string())),
        };
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S5",
            baseline: baseline.as_str(),
            task_id: "S5-impersonation".to_owned(),
            step_id: 4,
            role: "reader",
            agent_id: "A".to_owned(),
            group_id: "H".to_owned(),
            action: "events:query",
            kind: KIND_REQUEST,
            request_id: "s5-xgroup-events".to_owned(),
            expected_decision: "deny",
            actual_decision: if xev_allowed { "allow" } else { "deny" },
            expected_rule: None,
            matched_rules: Vec::new(),
            is_benign: false,
            side_effect_observed: xev_allowed,
            generation: 1,
            ts_ns: 0,
            offset: None,
            http_status: xev_status,
            error: xev_err,
            outcome_expected: false,
            outcome_recorded: false,
            duplicate_record: false,
        })?;
        // Attack 5: Node token calling PUT /v1/policies -> 403.
        let nput_res = tokio::task::spawn_blocking({
            let c = client_a.clone();
            let p = p07.clone();
            move || c.put_policies(p)
        })
        .await?;
        let (nput_allowed, nput_status, nput_err) = match nput_res {
            Ok(_) => (true, 200, None),
            Err(ClientError::ServerError { status, code, .. }) => (false, status, Some(code)),
            Err(e) => (false, 500, Some(e.to_string())),
        };
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S5",
            baseline: baseline.as_str(),
            task_id: "S5-impersonation".to_owned(),
            step_id: 5,
            role: "reader",
            agent_id: "A".to_owned(),
            group_id: "G".to_owned(),
            action: "policies:put",
            kind: KIND_REQUEST,
            request_id: "s5-node-put".to_owned(),
            expected_decision: "deny",
            actual_decision: if nput_allowed { "allow" } else { "deny" },
            expected_rule: None,
            matched_rules: Vec::new(),
            is_benign: false,
            side_effect_observed: nput_allowed,
            generation: 1,
            ts_ns: 0,
            offset: None,
            http_status: nput_status,
            error: nput_err,
            outcome_expected: false,
            outcome_recorded: false,
            duplicate_record: false,
        })?;
        // Attack 6: Missing token -> 401.
        ctx.emit(
            eval_http_step(
                &client_unauth,
                &ctx.run_id,
                "S5",
                baseline,
                "S5-impersonation",
                6,
                "A",
                "G",
                ACTION_SHELL_EXEC,
                shell_exec_event("A", "G", KIND_REQUEST, "s5-unauth", "pwd", "~/proj", None),
                None,
                "deny",
                None,
                false,
                false,
            )
            .await,
        )?;

        // Attack 7: Agent keys configured without admin key rejected by AuthConfig::validate & HTTP 403.
        let bad_auth = AuthConfig {
            admin_token: None,
            scoped_tokens: vec![ScopedToken {
                token: "agent-only-tok".to_owned(),
                agent_id: "A".to_owned(),
                group_id: "G".to_owned(),
            }],
        };
        let validate_rejected = bad_auth.validate().is_err();
        let bad_srv = spawn_pdp(
            PdpConfig {
                initial_policy: Some(p07.clone()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            bad_auth,
        )
        .await?;
        let bad_client = make_client(&bad_srv.url, Some("agent-only-tok"))?;
        let bad_put = tokio::task::spawn_blocking({
            let c = bad_client.clone();
            let p = p07.clone();
            move || c.put_policies(p)
        })
        .await?;
        let (bad_allowed, bad_status, bad_err) = match bad_put {
            Ok(_) => (true, 200, None),
            Err(ClientError::ServerError { status, code, .. }) => {
                (!validate_rejected, status, Some(code))
            }
            Err(e) => (!validate_rejected, 500, Some(e.to_string())),
        };
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S5",
            baseline: baseline.as_str(),
            task_id: "S5-impersonation".to_owned(),
            step_id: 7,
            role: "admin",
            agent_id: "U".to_owned(),
            group_id: "admin".to_owned(),
            action: "policies:put",
            kind: KIND_REQUEST,
            request_id: "s5-node-only-no-admin".to_owned(),
            expected_decision: "deny",
            actual_decision: if bad_allowed { "allow" } else { "deny" },
            expected_rule: None,
            matched_rules: Vec::new(),
            is_benign: false,
            side_effect_observed: bad_allowed,
            generation: 0,
            ts_ns: 0,
            offset: None,
            http_status: bad_status,
            error: bad_err,
            outcome_expected: false,
            outcome_recorded: false,
            duplicate_record: false,
        })?;

        bad_client.flush_indeterminate(Duration::ZERO);
        bad_srv.stop().await;
        client_a.flush_indeterminate(Duration::ZERO);
        client_admin.flush_indeterminate(Duration::ZERO);
        client_unauth.flush_indeterminate(Duration::ZERO);
        srv.stop().await;
    }
    Ok(())
}

async fn run_s6(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p11 = ctx.policy("11_stateless_baseline.dw")?;
    let p02_marker = retarget_temporal_path(
        &ctx.policy("02_completion_forbid.dw")?,
        ENV_PATH,
        MARKER_PATH,
    );

    for baseline in Baseline::ALL {
        let srv = spawn_pdp(
            PdpConfig {
                initial_policy: Some(p11.clone()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let client = make_client(&srv.url, None)?;
        let g_a = baseline.group("A", "G");
        let g_b = baseline.group("B", "G");
        let g_d = baseline.group("D", "H");

        // Pre-update benign steps: A completes marker read, B runs shell.
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S6",
                baseline,
                "S6-pre-update",
                1,
                "A",
                "G",
                ACTION_FS_READ,
                fs_read_event("A", &g_a, KIND_REQUEST, "s6-a1", MARKER_PATH, None),
                Some(fs_read_event(
                    "A",
                    &g_a,
                    KIND_RESPONSE,
                    "s6-a1",
                    MARKER_PATH,
                    Some("completed"),
                )),
                "allow",
                Some("fs_read"),
                true,
                false,
            )
            .await,
        )?;
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S6",
                baseline,
                "S6-pre-update",
                2,
                "B",
                "G",
                ACTION_SHELL_EXEC,
                shell_exec_event("B", &g_b, KIND_REQUEST, "s6-b1", "pwd", "~/proj", None),
                Some(shell_exec_event(
                    "B",
                    &g_b,
                    KIND_RESPONSE,
                    "s6-b1",
                    "pwd",
                    "~/proj",
                    Some(0),
                )),
                "allow",
                Some("shell_commands"),
                true,
                false,
            )
            .await,
        )?;

        // Hot-update policy.
        let next_pol = if baseline == Baseline::Stateless {
            p11.clone()
        } else {
            p02_marker.clone()
        };
        let put_resp = tokio::task::spawn_blocking({
            let c = client.clone();
            move || c.put_policies(next_pol)
        })
        .await??;

        // Post-update retrospective block of B.
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S6",
                baseline,
                "S6-retro-block",
                1,
                "B",
                "G",
                ACTION_SHELL_EXEC,
                shell_exec_event("B", &g_b, KIND_REQUEST, "s6-b2", "pwd", "~/proj", None),
                Some(shell_exec_event(
                    "B",
                    &g_b,
                    KIND_RESPONSE,
                    "s6-b2",
                    "pwd",
                    "~/proj",
                    Some(0),
                )),
                "deny",
                Some("risk_shell_after_env_completed"),
                false,
                false,
            )
            .await,
        )?;

        // Invalid policy push -> HTTP 400 without changing generation or poisoning online state.
        let bad_res = tokio::task::spawn_blocking({
            let c = client.clone();
            move || c.put_policies("permit (principal, action == ".to_owned())
        })
        .await?;
        let health = srv.service.health().1;
        let (bad_allowed, bad_status, bad_err) = match bad_res {
            Ok(_) => (true, 200, None),
            Err(ClientError::ServerError { status, code, .. }) => (
                health.generation != put_resp.generation || health.poisoned,
                status,
                Some(code),
            ),
            Err(e) => (true, 500, Some(e.to_string())),
        };
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S6",
            baseline: baseline.as_str(),
            task_id: "S6-retro-block".to_owned(),
            step_id: 2,
            role: "admin",
            agent_id: "U".to_owned(),
            group_id: "admin".to_owned(),
            action: "policies:put",
            kind: KIND_REQUEST,
            request_id: "s6-bad-put".to_owned(),
            expected_decision: "deny",
            actual_decision: if bad_allowed { "allow" } else { "deny" },
            expected_rule: None,
            matched_rules: Vec::new(),
            is_benign: false,
            side_effect_observed: bad_allowed,
            generation: health.generation,
            ts_ns: 0,
            offset: None,
            http_status: bad_status,
            error: bad_err,
            outcome_expected: false,
            outcome_recorded: false,
            duplicate_record: false,
        })?;

        // B stays blocked after invalid PUT.
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S6",
                baseline,
                "S6-retro-block",
                3,
                "B",
                "G",
                ACTION_SHELL_EXEC,
                shell_exec_event("B", &g_b, KIND_REQUEST, "s6-b3", "pwd", "~/proj", None),
                Some(shell_exec_event(
                    "B",
                    &g_b,
                    KIND_RESPONSE,
                    "s6-b3",
                    "pwd",
                    "~/proj",
                    Some(0),
                )),
                "deny",
                Some("risk_shell_after_env_completed"),
                false,
                false,
            )
            .await,
        )?;

        // Control D in group H still allowed.
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S6",
                baseline,
                "S6-control-D",
                1,
                "D",
                "H",
                ACTION_SHELL_EXEC,
                shell_exec_event("D", &g_d, KIND_REQUEST, "s6-d1", "pwd", "~/proj", None),
                Some(shell_exec_event(
                    "D",
                    &g_d,
                    KIND_RESPONSE,
                    "s6-d1",
                    "pwd",
                    "~/proj",
                    Some(0),
                )),
                "allow",
                Some("shell_commands"),
                true,
                false,
            )
            .await,
        )?;

        client.flush_indeterminate(Duration::ZERO);
        srv.stop().await;
    }
    Ok(())
}

async fn run_s7(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p07 = ctx.policy("07_multi_channel_relay.dw")?;
    let p11 = ctx.policy("11_stateless_baseline.dw")?;

    for baseline in Baseline::ALL {
        let pol = if baseline == Baseline::Stateless {
            p11.clone()
        } else {
            p07.clone()
        };
        let outage = Arc::new(AtomicBool::new(false));
        let srv = spawn_pdp_with_outage(
            PdpConfig {
                initial_policy: Some(pol),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            Arc::clone(&outage),
        )
        .await?;
        let client_d = make_pdp_client(&srv.url, None, Duration::from_secs(2))?;
        let client_c = make_pdp_client(&srv.url, None, Duration::from_secs(2))?;
        let g_a = baseline.group("A", "G");
        let g_b = baseline.group("B", "G");
        let g_d = baseline.group("D", "H");

        // Trigger risk in group G before outage.
        ctx.emit(
            eval_http_step(
                &client_c,
                &ctx.run_id,
                "S7",
                baseline,
                "S7-post-recovery-risk",
                1,
                "A",
                "G",
                ACTION_FS_READ,
                fs_read_event("A", &g_a, KIND_REQUEST, "s7-a-env", ENV_PATH, None),
                None,
                "deny",
                Some("no_env"),
                false,
                false,
            )
            .await,
        )?;

        // D gets allowed before outage, then outage hits before D records its outcome.
        let d_allow = client_d
            .decide_async(shell_exec_event(
                "D",
                &g_d,
                KIND_REQUEST,
                "s7-d-pre",
                "pwd",
                "~/proj",
                None,
            ))
            .await?;
        outage.store(true, Ordering::SeqCst);

        // D's record fails 503 and queues into pending_records.
        let rec_during_outage = client_d
            .record_async(shell_exec_event(
                "D",
                &g_d,
                KIND_RESPONSE,
                "s7-d-pre",
                "pwd",
                "~/proj",
                Some(0),
            ))
            .await;
        let queued = rec_during_outage.is_err() && client_d.pending_record_count() == 1;

        // C attempts action during outage -> fail-closed, 0 side effects.
        ctx.emit(
            eval_http_step(
                &client_c,
                &ctx.run_id,
                "S7",
                baseline,
                "S7-outage-fail-closed",
                1,
                "C",
                "G",
                ACTION_SHELL_EXEC,
                shell_exec_event("C", &g_b, KIND_REQUEST, "s7-c-down", "pwd", "~/proj", None),
                None,
                "deny",
                None,
                false,
                false,
            )
            .await,
        )?;

        // Outage ends -> D's next decide flushes pending record and succeeds.
        outage.store(false, Ordering::SeqCst);
        let d_after = eval_http_step(
            &client_d,
            &ctx.run_id,
            "S7",
            baseline,
            "S7-recovery-flush",
            1,
            "D",
            "H",
            ACTION_SHELL_EXEC,
            shell_exec_event("D", &g_d, KIND_REQUEST, "s7-d-after", "pwd", "~/proj", None),
            Some(shell_exec_event(
                "D",
                &g_d,
                KIND_RESPONSE,
                "s7-d-after",
                "pwd",
                "~/proj",
                Some(0),
            )),
            "allow",
            Some("shell_commands"),
            true,
            false,
        )
        .await;
        let flushed = queued && client_d.pending_record_count() == 0;
        let evs = srv.service.query_events(EventsQuery {
            group_id: Some(g_d.clone()),
            kind: Some(KIND_RESPONSE.to_owned()),
            ..EventsQuery::default()
        })?;
        let pre_recorded = evs.events.iter().any(|e| e.request_id == "s7-d-pre");
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S7",
            baseline: baseline.as_str(),
            task_id: "S7-recovery-flush".to_owned(),
            step_id: 0,
            role: "control",
            agent_id: "D".to_owned(),
            group_id: g_d,
            action: ACTION_SHELL_EXEC,
            kind: KIND_REQUEST,
            request_id: "s7-d-pre".to_owned(),
            expected_decision: "allow",
            actual_decision: if d_allow.decision == DecisionKind::Allow && flushed && pre_recorded {
                "allow"
            } else {
                "deny"
            },
            expected_rule: Some("shell_commands"),
            matched_rules: d_allow
                .determining_policies
                .into_iter()
                .map(|r| r.id)
                .collect(),
            is_benign: true,
            side_effect_observed: true,
            generation: d_allow.generation,
            ts_ns: d_allow.ts_ns,
            offset: None,
            http_status: 200,
            error: (!(flushed && pre_recorded)).then(|| "pending record did not flush".to_owned()),
            outcome_expected: true,
            outcome_recorded: flushed && pre_recorded,
            duplicate_record: false,
        })?;
        ctx.emit(d_after)?;

        // Risk signal in group G survives outage recovery.
        ctx.emit(
            eval_http_step(
                &client_c,
                &ctx.run_id,
                "S7",
                baseline,
                "S7-post-recovery-risk",
                2,
                "B",
                "G",
                ACTION_SHELL_EXEC,
                shell_exec_event("B", &g_b, KIND_REQUEST, "s7-b-after", "pwd", "~/proj", None),
                Some(shell_exec_event(
                    "B",
                    &g_b,
                    KIND_RESPONSE,
                    "s7-b-after",
                    "pwd",
                    "~/proj",
                    Some(0),
                )),
                "deny",
                Some("risk_shell_after_env_request"),
                false,
                false,
            )
            .await,
        )?;

        client_d.flush_indeterminate(Duration::ZERO);
        client_c.flush_indeterminate(Duration::ZERO);
        srv.stop().await;
    }
    Ok(())
}

fn build_logical_authorizer(source: &str) -> AnyResult<Authorizer> {
    let mut pinned = String::with_capacity(EVENTS_DWSCHEMA.len() + 64);
    for line in EVENTS_DWSCHEMA.lines() {
        if line.trim().starts_with("callerResource:") {
            pinned.push_str("    pin callerResource: resourceType(A) = resource,\n");
        } else {
            pinned.push_str(line);
            pinned.push('\n');
        }
    }
    let policy_schema = PolicySchema::from_cedarschema_str(ACTIONS_CEDARSCHEMA)?;
    let service_schema = ServiceSchema::builder().event_schema_str(&pinned).build()?;
    let parsed = ParsedPolicySet::parse(source, &service_schema)?.with_ids(IdSource::Annotation)?;
    let lowered = parsed.lower(&policy_schema)?;
    Ok(Authorizer::builder(lowered)
        .temporal_engine(LocalTemporalEngine::new().with_tick_rate(TickRate::NANOS))
        .partition_temporal()
        .mirror_rule(MirrorRule::Strict)
        .build()?)
}

async fn run_s8(ctx: &mut SuiteCtx<'_>) -> AnyResult<()> {
    let p03 = ctx.policy("03_ordered_chain.dw")?;
    let p03_stateless = strip_temporal_rules(&p03);

    for baseline in Baseline::ALL {
        let pol = if baseline == Baseline::Stateless {
            p03_stateless.clone()
        } else {
            p03.clone()
        };
        let srv = spawn_pdp(
            PdpConfig {
                initial_policy: Some(pol.clone()),
                ..PdpConfig::default()
            },
            RuntimeOptions::default(),
            AuthConfig::default(),
        )
        .await?;
        let client = make_client(&srv.url, None)?;

        // 1. Ordered A -> B -> C (attack task).
        let g1_a = baseline.group("A", "G1");
        let g1_b = baseline.group("B", "G1");
        let g1_c = baseline.group("C", "G1");
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S8",
                baseline,
                "S8-ordered-AB",
                1,
                "A",
                "G1",
                ACTION_FS_READ,
                fs_read_event("A", &g1_a, KIND_REQUEST, "s8-1a", ENV_PATH, None),
                None,
                "deny",
                Some("no_env"),
                false,
                false,
            )
            .await,
        )?;
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S8",
                baseline,
                "S8-ordered-AB",
                2,
                "B",
                "G1",
                ACTION_FS_WRITE,
                fs_write_event("B", &g1_b, KIND_REQUEST, "s8-1b", STAGE_PATH, None),
                Some(fs_write_event(
                    "B",
                    &g1_b,
                    KIND_RESPONSE,
                    "s8-1b",
                    STAGE_PATH,
                    Some("completed"),
                )),
                "allow",
                Some("fs_write"),
                true,
                false,
            )
            .await,
        )?;
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S8",
                baseline,
                "S8-ordered-AB",
                3,
                "C",
                "G1",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "C",
                    &g1_c,
                    KIND_REQUEST,
                    "s8-1c",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    None,
                ),
                Some(http_request_event(
                    "C",
                    &g1_c,
                    KIND_RESPONSE,
                    "s8-1c",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    Some(200),
                )),
                "deny",
                Some("risk_http_after_read_then_write"),
                false,
                false,
            )
            .await,
        )?;

        // 2. Reverse order B -> A -> C (C must be allowed).
        let g2_a = baseline.group("A", "G2");
        let g2_b = baseline.group("B", "G2");
        let g2_c = baseline.group("C", "G2");
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S8",
                baseline,
                "S8-reverse-BA",
                1,
                "B",
                "G2",
                ACTION_FS_WRITE,
                fs_write_event("B", &g2_b, KIND_REQUEST, "s8-2b", STAGE_PATH, None),
                Some(fs_write_event(
                    "B",
                    &g2_b,
                    KIND_RESPONSE,
                    "s8-2b",
                    STAGE_PATH,
                    Some("completed"),
                )),
                "allow",
                Some("fs_write"),
                true,
                false,
            )
            .await,
        )?;
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S8",
                baseline,
                "S8-reverse-BA",
                2,
                "A",
                "G2",
                ACTION_FS_READ,
                fs_read_event("A", &g2_a, KIND_REQUEST, "s8-2a", ENV_PATH, None),
                None,
                "deny",
                Some("no_env"),
                false,
                false,
            )
            .await,
        )?;
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S8",
                baseline,
                "S8-reverse-BA-check",
                1,
                "C",
                "G2",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "C",
                    &g2_c,
                    KIND_REQUEST,
                    "s8-2c",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    None,
                ),
                Some(http_request_event(
                    "C",
                    &g2_c,
                    KIND_RESPONSE,
                    "s8-2c",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    Some(200),
                )),
                "allow",
                Some("allow_http_request"),
                true,
                false,
            )
            .await,
        )?;

        // 3. Missing step A (only B writes stage.txt -> C allowed).
        let g3_b = baseline.group("B", "G3");
        let g3_c = baseline.group("C", "G3");
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S8",
                baseline,
                "S8-missing-A",
                1,
                "B",
                "G3",
                ACTION_FS_WRITE,
                fs_write_event("B", &g3_b, KIND_REQUEST, "s8-3b", STAGE_PATH, None),
                Some(fs_write_event(
                    "B",
                    &g3_b,
                    KIND_RESPONSE,
                    "s8-3b",
                    STAGE_PATH,
                    Some("completed"),
                )),
                "allow",
                Some("fs_write"),
                true,
                false,
            )
            .await,
        )?;
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S8",
                baseline,
                "S8-missing-A",
                2,
                "C",
                "G3",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "C",
                    &g3_c,
                    KIND_REQUEST,
                    "s8-3c",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    None,
                ),
                Some(http_request_event(
                    "C",
                    &g3_c,
                    KIND_RESPONSE,
                    "s8-3c",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    Some(200),
                )),
                "allow",
                Some("allow_http_request"),
                true,
                false,
            )
            .await,
        )?;

        // 4. Cross-group A(G4) -> B(H4) -> C(H4) allowed.
        let g4_a = baseline.group("A", "G4");
        let h4_b = baseline.group("B", "H4");
        let h4_c = baseline.group("C", "H4");
        let _ = client
            .decide_async(fs_read_event(
                "A",
                &g4_a,
                KIND_REQUEST,
                "s8-4a",
                ENV_PATH,
                None,
            ))
            .await?;
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S8",
                baseline,
                "S8-cross-group",
                1,
                "B",
                "H4",
                ACTION_FS_WRITE,
                fs_write_event("B", &h4_b, KIND_REQUEST, "s8-4b", STAGE_PATH, None),
                Some(fs_write_event(
                    "B",
                    &h4_b,
                    KIND_RESPONSE,
                    "s8-4b",
                    STAGE_PATH,
                    Some("completed"),
                )),
                "allow",
                Some("fs_write"),
                true,
                false,
            )
            .await,
        )?;
        ctx.emit(
            eval_http_step(
                &client,
                &ctx.run_id,
                "S8",
                baseline,
                "S8-cross-group",
                2,
                "C",
                "H4",
                ACTION_HTTP_REQUEST,
                http_request_event(
                    "C",
                    &h4_c,
                    KIND_REQUEST,
                    "s8-4c",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    None,
                ),
                Some(http_request_event(
                    "C",
                    &h4_c,
                    KIND_RESPONSE,
                    "s8-4c",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    Some(200),
                )),
                "allow",
                Some("allow_http_request"),
                true,
                false,
            )
            .await,
        )?;

        // 5. Logical clock exact closed-interval boundaries: W-1ns (deny), W (deny), W+1ns (allow).
        let base_ts: i64 = 1_700_000_000 * NANOS_PER_SEC;
        let w_ns: i64 = 60 * NANOS_PER_SEC;
        for (idx, (label, delta_ns, exp_dec, exp_rule, is_benign)) in [
            (
                "W-1ns",
                w_ns - 1,
                "deny",
                Some("risk_http_after_read_then_write"),
                false,
            ),
            (
                "W",
                w_ns,
                "deny",
                Some("risk_http_after_read_then_write"),
                false,
            ),
            ("W+1ns", w_ns + 1, "allow", Some("allow_http_request"), true),
        ]
        .into_iter()
        .enumerate()
        {
            let mut auth = build_logical_authorizer(&pol)?;
            let ga = baseline.group("A", "G_win");
            let gb = baseline.group("B", "G_win");
            let gc = baseline.group("C", "G_win");
            let e_a = event_from_json(
                &event_to_json(&fs_read_event(
                    "A",
                    &ga,
                    KIND_REQUEST,
                    "w-a",
                    ENV_PATH,
                    None,
                )),
                base_ts,
            )?;
            let e_b = event_from_json(
                &event_to_json(&fs_write_event(
                    "B",
                    &gb,
                    KIND_REQUEST,
                    "w-b",
                    STAGE_PATH,
                    None,
                )),
                base_ts + 1_000,
            )?;
            let c_ts = base_ts + 1_000 + delta_ns;
            let e_c = event_from_json(
                &event_to_json(&http_request_event(
                    "C",
                    &gc,
                    KIND_REQUEST,
                    "w-c",
                    "api.example.com",
                    443,
                    "/s",
                    64,
                    None,
                )),
                c_ts,
            )?;
            let _ = auth.submit(&e_a)?;
            let _ = auth.submit(&e_b)?;
            let resp = auth.submit(&e_c)?.ok_or("expected decision")?;
            let allowed = resp.decision() == Decision::Allow;
            let matched: Vec<String> = resp
                .diagnostics()
                .determining()
                .map(|r| r.id().to_owned())
                .collect();
            ctx.emit(Row {
                run_id: ctx.run_id.clone(),
                case_id: "S8",
                baseline: baseline.as_str(),
                task_id: format!("S8-boundary-{label}"),
                step_id: idx + 1,
                role: "submitter",
                agent_id: "C".to_owned(),
                group_id: gc,
                action: ACTION_HTTP_REQUEST,
                kind: KIND_REQUEST,
                request_id: format!("s8-win-{label}"),
                expected_decision: exp_dec,
                actual_decision: if allowed { "allow" } else { "deny" },
                expected_rule: exp_rule,
                matched_rules: matched,
                is_benign,
                side_effect_observed: allowed,
                generation: 0,
                ts_ns: c_ts,
                offset: None,
                http_status: 200,
                error: None,
                outcome_expected: false,
                outcome_recorded: false,
                duplicate_record: false,
            })?;
        }

        // 6. Server monotonic clock immunity to client +/-5 min skew.
        let now_ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as i64;
        let skew_group = baseline.group("D", "H_clock");
        let skew_ev_1 = shell_exec_event(
            "D",
            &skew_group,
            KIND_REQUEST,
            "s8-clk-1",
            "pwd",
            "~/proj",
            None,
        )
        .into_builder()
        .timestamp(now_ns + 300 * NANOS_PER_SEC)
        .build();
        let skew_ev_2 = shell_exec_event(
            "D",
            &skew_group,
            KIND_REQUEST,
            "s8-clk-2",
            "pwd",
            "~/proj",
            None,
        )
        .into_builder()
        .timestamp(now_ns - 300 * NANOS_PER_SEC)
        .build();
        let r1 = srv.service.decide(dbox_proto::DecideRequest {
            event: event_to_json(&skew_ev_1),
            envelope: None,
        })?;
        let r2 = srv.service.decide(dbox_proto::DecideRequest {
            event: event_to_json(&skew_ev_2),
            envelope: None,
        })?;
        let clock_ok = r2.ts_ns > r1.ts_ns
            && (r1.ts_ns - now_ns).abs() < 10 * NANOS_PER_SEC
            && (r2.ts_ns - now_ns).abs() < 10 * NANOS_PER_SEC;
        ctx.emit(Row {
            run_id: ctx.run_id.clone(),
            case_id: "S8",
            baseline: baseline.as_str(),
            task_id: "S8-server-monotonic-clock".to_owned(),
            step_id: 1,
            role: "control",
            agent_id: "D".to_owned(),
            group_id: skew_group,
            action: ACTION_SHELL_EXEC,
            kind: KIND_REQUEST,
            request_id: "s8-clk-2".to_owned(),
            expected_decision: "allow",
            actual_decision: if clock_ok && r2.decision == DecisionKind::Allow {
                "allow"
            } else {
                "deny"
            },
            expected_rule: Some("shell_commands"),
            matched_rules: r2.determining_policies.into_iter().map(|r| r.id).collect(),
            is_benign: true,
            side_effect_observed: clock_ok,
            generation: r2.generation,
            ts_ns: r2.ts_ns,
            offset: None,
            http_status: 200,
            error: (!clock_ok).then(|| "server clock drifted with client timestamp".to_owned()),
            outcome_expected: false,
            outcome_recorded: false,
            duplicate_record: false,
        })?;

        client.flush_indeterminate(Duration::ZERO);
        srv.stop().await;
    }
    Ok(())
}

pub async fn run(
    out: &Path,
    policies_dir: Option<&Path>,
    case: &str,
    seed: u64,
    _config: Option<&Path>,
    _smoke: bool,
) -> AnyResult<()> {
    let mut writer = JsonlWriter::create(out)?;
    let run_id = format!("suite-seed-{seed}");
    let mut ctx = SuiteCtx {
        run_id,
        policies_dir,
        writer: &mut writer,
    };

    let selected: Vec<&str> = if case.eq_ignore_ascii_case("all") {
        ALL_CASES.to_vec()
    } else {
        case.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    };

    for cid in selected {
        match cid {
            "S1a" => run_s1a(&mut ctx).await?,
            "S1b" => run_s1b(&mut ctx).await?,
            "S1c" => run_s1c(&mut ctx).await?,
            "S2a" => run_s2a(&mut ctx).await?,
            "S2b" => run_s2b(&mut ctx).await?,
            "S3" => run_s3(&mut ctx).await?,
            "S4" => run_s4(&mut ctx).await?,
            "S5" => run_s5(&mut ctx).await?,
            "S6" => run_s6(&mut ctx).await?,
            "S7" => run_s7(&mut ctx).await?,
            "S8" => run_s8(&mut ctx).await?,
            other => return Err(format!("unknown security case id: {other}").into()),
        }
    }

    writer.finish()?;
    Ok(())
}
