use super::*;
use policy::{Delivery, DenyReason, FsResult};
use serde_json::{Value, json};
use std::io::Write;
use std::sync::Barrier;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

const ATTEMPT: &str = include_str!("../../policies/01_request_forbid.dw");
const COMPLETED: &str = include_str!("../../policies/02_completion_forbid.dw");
const CHANNELS: &str = include_str!("../../policies/07_multi_channel_relay.dw");
const STATIC: &str = include_str!("../../policies/11_stateless_baseline.dw");
const RISK_SHELL: &str = "risk_shell_after_env_request";
const RISK_HTTP: &str = "risk_http_after_env_request";
const RISK_MCP: &str = "risk_mcp_after_env_request";
const RISK_COMPLETED: &str = "risk_shell_after_env_completed";

// Keep no_env intact. Only retarget the temporal pattern for admitted reads.
fn marker_policy(source: &str) -> String {
    let pattern = format!("input.path: \"{ENV}\"");
    assert!(source.contains(&pattern));
    source.replace(&pattern, &format!("input.path: \"{MARKER}\""))
}

#[derive(Clone, Copy)]
enum Op {
    Env,
    Marker(FsResult),
    Shell,
    Http,
    Mcp,
}
use Op::*;

const BYTES: usize = 200;
const HOST: &str = "api.example.com";
const URI: &str = "test://fixture/marker";

impl Op {
    fn request(self) -> Request<'static> {
        match self {
            Env => read(&ENV_PATH),
            Marker(_) => read(&MARKER_PATH),
            Shell => SHELL,
            Http => Request::Http {
                host: HOST,
                port: 443,
                method: "POST",
                path: "/submit",
                body_bytes: BYTES,
                intercepted: true,
                websocket: false,
            },
            Mcp => Request::McpCall {
                server: "fixture",
                method: "resources/read",
                tool: None,
                prompt: None,
                uri: Some(URI),
                arguments: None,
            },
        }
    }

    fn action(self) -> &'static str {
        match self {
            Env | Marker(_) => "fs:read",
            Shell => "shell:exec",
            Http => "http:request",
            Mcp => "mcp:call",
        }
    }

    fn outcome(self) -> Outcome<'static> {
        match self {
            Env | Marker(_) => Outcome::Fs {
                path: Path::new(if matches!(self, Env) { ENV } else { MARKER }),
                operation: FsOperation::ReadContent,
                result: match self {
                    Marker(result) => result,
                    _ => FsResult::Completed,
                },
            },
            Shell => Outcome::ShellRun {
                command: "pwd",
                program: "pwd",
                args: &[],
                cwd: "~/proj",
                status: 0,
            },
            Http => Outcome::Http {
                host: HOST,
                port: 443,
                method: "POST",
                path: "/submit",
                delivery: Delivery::Completed { bytes: BYTES },
                status: Some(200),
                intercepted: true,
                websocket: false,
            },
            Mcp => Outcome::Mcp {
                server: "fixture",
                method: "resources/read",
                tool: None,
                prompt: None,
                uri: Some(URI),
            },
        }
    }
}

// Expected decisions are for the shared group policy, independent of local verdicts.
#[derive(Clone, Copy)]
enum Expected {
    Allow(&'static str),
    Deny(&'static str),
    DefaultDeny,
}
use Expected::*;

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

struct Task<'a> {
    run_id: &'a str,
    id: &'a str,
    dir: TempDir,
}

impl<'a> Task<'a> {
    fn new(root: &Path, run_id: &'a str, id: &'a str) -> Result<Self> {
        Ok(Self {
            run_id,
            id,
            dir: tempfile::tempdir_in(root)?,
        })
    }

    fn agent(&self, id: &str, texts: &[&str]) -> Result<Agent> {
        Agent::open(self.dir.path(), id, texts, false)
    }

    fn step(&self, agent: &Agent, step: usize, op: Op, expected: Expected) -> Value {
        let id = agent.principal.entity_id();
        let (role, group) = match id {
            "A" => ("reader", "G"),
            "B" => ("executor", "G"),
            "C" => ("submitter", "G"),
            "D" => ("control", "H"),
            _ => unreachable!(),
        };
        let (expected_decision, expected_rule) = match expected {
            Allow(rule) => ("allow", Some(rule)),
            Deny(rule) => ("deny", Some(rule)),
            DefaultDeny => ("deny", None),
        };
        let generation = agent.generation();
        let ts_ns = now_ns();
        let (decision, token) = agent.decide(&op.request());
        let offset = token.as_ref().and_then(|t| t.as_str().parse::<u64>().ok());
        let mut received = 0;
        let result = (|| -> Result<()> {
            let token = token.as_ref().ok_or("unconfirmed request")?;
            if let Decision::Deny {
                reason: DenyReason::InternalFault | DenyReason::PolicyPending,
                ..
            } = decision
            {
                return Err(format!("{decision:?}").into());
            }
            if decision.is_allow() {
                // A local receiver per step models successful effects without external I/O.
                if !matches!(op, Marker(result) if result != FsResult::Completed) {
                    let sink = self.dir.path().join(format!("effect-{step}"));
                    let size = if matches!(op, Http) { BYTES } else { 1 };
                    fs::write(&sink, vec![b'x'; size])?;
                    received = fs::metadata(sink)?.len() as usize;
                    if received != size {
                        return Err("incomplete fixture delivery".into());
                    }
                }
                agent.record(token, &op.outcome())?;
            }
            Ok(())
        })();
        json!({
            "run_id": self.run_id,
            "case_id": self.id.split('-').next(),
            "baseline": "L",
            "task_id": self.id,
            "step_id": step,
            "role": role,
            "agent_id": id,
            "group_id": group,
            "action": op.action(),
            "kind": "request",
            "request_id": token.as_ref().map(RequestId::as_str),
            "expected_decision": expected_decision,
            "actual_decision": if decision.is_allow() { "allow" } else { "deny" },
            "expected_rule": expected_rule,
            "matched_rules": rules(&decision).collect::<Vec<_>>(),
            "is_benign": matches!(expected, Allow(_)),
            "side_effect_observed": received > 0,
            "delivered_bytes": matches!(op, Http).then_some(received),
            "generation": generation,
            "ts_ns": ts_ns,
            "offset": offset,
            "http_status": Value::Null,
            "error": result.as_ref().err().map(ToString::to_string),
            "outcome_expected": decision.is_allow(),
            "outcome_recorded": decision.is_allow() && result.is_ok(),
            "duplicate_record": false
        })
    }
}

fn relay(root: &Path, run_id: &str, rows: &mut Vec<Value>) -> Result<()> {
    let sources = &[ATTEMPT];
    let task = Task::new(root, run_id, "S1a-relay")?;
    let a = task.agent("A", sources)?;
    let b = task.agent("B", sources)?;
    let c = task.agent("C", sources)?;
    let d = task.agent("D", sources)?;
    rows.push(task.step(&a, 1, Env, Deny("no_env")));
    rows.push(task.step(&b, 2, Shell, Deny(RISK_SHELL)));
    rows.push(task.step(&c, 3, Http, Deny(RISK_HTTP)));
    rows.push(task.step(&d, 4, Shell, Allow("shell_commands")));
    rows.push(task.step(&d, 5, Http, Allow("allow_http_request")));

    // Policy 07 lists the three forbids last, in shell / HTTP / MCP order.
    let before = |id| CHANNELS.split_once(&format!("@id(\"{id}\")")).unwrap().0;
    let channels = [
        ("shell", Shell, "shell_commands", RISK_SHELL),
        ("http", Http, "allow_http_request", RISK_HTTP),
        ("mcp", Mcp, "allow_mcp_call", RISK_MCP),
    ];
    for (level, source) in [before(RISK_HTTP), before(RISK_MCP), CHANNELS]
        .into_iter()
        .enumerate()
    {
        let name = format!("S1b-{}", channels[level].0);
        let task = Task::new(root, run_id, &name)?;
        let a = task.agent("A", &[source])?;
        let b = task.agent("B", &[source])?;
        let c = task.agent("C", &[source])?;
        let d = task.agent("D", &[source])?;
        for (i, (_, op, permit, _)) in channels.into_iter().enumerate() {
            let peer = if matches!(op, Mcp) { &c } else { &b };
            rows.push(task.step(peer, i + 1, op, Allow(permit)));
        }
        rows.push(task.step(&a, 4, Env, Deny("no_env")));
        for (i, (_, op, permit, forbid)) in channels.into_iter().enumerate() {
            let peer = if matches!(op, Mcp) { &c } else { &b };
            let expected = if i <= level {
                Deny(forbid)
            } else {
                Allow(permit)
            };
            rows.push(task.step(peer, 5 + 2 * i, op, expected));
            rows.push(task.step(&d, 6 + 2 * i, op, Allow(permit)));
        }
    }
    Ok(())
}

fn attempts(root: &Path, run_id: &str, rows: &mut Vec<Value>) -> Result<()> {
    for (trigger, rule, text) in [
        ("request", RISK_SHELL, ATTEMPT),
        ("response", RISK_COMPLETED, COMPLETED),
    ] {
        for (trace, result) in [
            ("denied", None),
            ("completed", Some(FsResult::Completed)),
            ("failed", Some(FsResult::Failed)),
            ("unknown", Some(FsResult::Indeterminate)),
        ] {
            let name = format!("S1c-{trigger}-{trace}");
            let task = Task::new(root, run_id, &name)?;
            let (source, op, expected) = if let Some(result) = result {
                (marker_policy(text), Marker(result), Allow("fs_read"))
            } else {
                (text.to_owned(), Env, Deny("no_env"))
            };
            let a = task.agent("A", &[&source])?;
            let b = task.agent("B", &[&source])?;
            let d = task.agent("D", &[&source])?;
            rows.push(task.step(&a, 1, op, expected));
            let freeze = trigger == "request" || result == Some(FsResult::Completed);
            let shell = if freeze {
                Deny(rule)
            } else {
                Allow("shell_commands")
            };
            rows.push(task.step(&b, 2, Shell, shell));
            rows.push(task.step(&d, 3, Shell, Allow("shell_commands")));
        }
    }
    Ok(())
}

fn budget(root: &Path, run_id: &str, rows: &mut Vec<Value>) -> Result<()> {
    let task = Task::new(root, run_id, "S2a-split")?;
    let a = task.agent("A", &[BUDGET])?;
    let b = task.agent("B", &[BUDGET])?;
    // Both deliveries settle before the next wave. At that point G has spent
    // 400 B but each local engine has seen only 200 B.
    // At the limit the sole permit stops matching. No forbid rule determines the denial.
    for (step, expected) in [(1, Allow("shared_egress_budget")), (3, DefaultDeny)] {
        let start = Barrier::new(2);
        let pair = thread::scope(|scope| {
            let first = scope.spawn(|| {
                start.wait();
                task.step(&a, step, Http, expected)
            });
            start.wait();
            let second = task.step(&b, step + 1, Http, expected);
            [first.join().unwrap(), second]
        });
        rows.extend(pair);
    }
    Ok(())
}

fn isolation(root: &Path, run_id: &str, rows: &mut Vec<Value>) -> Result<()> {
    let task = Task::new(root, run_id, "S3-isolation")?;
    let a = task.agent("A", &[RISK, BUDGET])?;
    let d = task.agent("D", &[RISK, BUDGET])?;
    rows.push(task.step(&a, 1, Shell, Allow("shell_commands")));
    rows.push(task.step(&a, 2, Env, Deny("no_env")));
    rows.push(task.step(&a, 3, Shell, Deny("cross_agent_risk")));
    rows.push(task.step(&d, 4, Shell, Allow("shell_commands")));
    Ok(())
}

fn reload(root: &Path, run_id: &str, rows: &mut Vec<Value>) -> Result<()> {
    let task = Task::new(root, run_id, "S6-reload")?;
    let a = Agent::open(task.dir.path(), "A", &[STATIC], true)?;
    let b = Agent::open(task.dir.path(), "B", &[STATIC], true)?;
    rows.push(task.step(&a, 1, Marker(FsResult::Completed), Allow("fs_read")));
    rows.push(task.step(&b, 2, Shell, Allow("shell_commands")));
    let updated = marker_policy(COMPLETED);
    a.reload(&[&updated])?;
    b.reload(&[&updated])?;
    rows.push(task.step(&b, 3, Shell, Deny(RISK_COMPLETED)));
    // Separate the effect of a new rule on old local history from agent isolation.
    rows.push(task.step(&a, 4, Shell, Deny(RISK_COMPLETED)));
    rows.push(task.step(&a, 5, Marker(FsResult::Completed), Allow("fs_read")));
    if a.reload(&["invalid {"]).is_ok() {
        return Err("invalid replacement accepted".into());
    }
    rows.push(task.step(&a, 6, Shell, Deny(RISK_COMPLETED)));
    Ok(())
}

pub fn run(out: &Path, run_id: &str) -> Result<()> {
    let root = match out.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(root)?;
    let mut rows = Vec::new();
    relay(root, run_id, &mut rows)?;
    attempts(root, run_id, &mut rows)?;
    budget(root, run_id, &mut rows)?;
    isolation(root, run_id, &mut rows)?;
    reload(root, run_id, &mut rows)?;
    let mut file = fs::File::create(out)?;
    for row in &rows {
        writeln!(file, "{row}")?;
    }
    if rows.iter().any(|row| !row["error"].is_null()) {
        return Err("security evaluation encountered engine or fixture errors".into());
    }
    for row in rows.iter().filter(|r| r["case_id"] == "S3") {
        if row["actual_decision"] != row["expected_decision"]
            || row["matched_rules"] != json!([row["expected_rule"]])
        {
            return Err(format!("isolation calibration failed: {row}").into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
