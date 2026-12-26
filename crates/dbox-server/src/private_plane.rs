//! Exclusive Private Plane state machine, generation/drain barrier, crash-latch persistence,
//! in-memory session-key wrapping, and late-external-instance residency violation tracking.
//!
//! Strict lock order relative to `PdpService`:
//! `global_gate < update_lock < policy_swap < security_eval_lock < persist_mutex < workspaces < residency_violations < AgentRegistry < BatchLog`.
//! `op_mutex` is a per-workspace `tokio::sync::Mutex<()>` acquired **only** by async lifecycle
//! endpoints (`enter`, `seal`, `revert`, `sweep`, `close`). Synchronous paths never touch
//! `op_mutex`. Neither `workspaces` nor `residency_violations` is ever held across calls to
//! `AgentRegistry` or `BatchLog`; `persist_mutex` serializes all reads-of-snapshot + writes to
//! `META_PRIVATE_PLANE_STATE` without holding `workspaces` or `residency_violations` during I/O.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dbox_proto::{
    AgentExecutionState, ApiError, ClosePrivateSessionRequest, ClosePrivateSessionResponse,
    DEFAULT_MAX_SEALED_CONTEXT_BYTES, EffectiveAgentPlane,
    EnterPrivateRequest, EnterPrivateResponse, HeartbeatControlDirective,
    MAX_PRIVATE_SUSPEND_TIMEOUT_MS, MIN_PRIVATE_SUSPEND_TIMEOUT_MS, PrivatePlaneStatusResponse,
    RevertPrivateRequest, RevertPrivateResponse, SealPrivateContextRequest,
    SealPrivateContextResponse, SealSubmissionPayload, ServerWrappedSeal,
    SweepPrivateVolumeRequest, UnwrappedSealPayload, WipeAttestation, WorldClassifier,
    WorkspacePlaneMode, ZeroizingKey256, error_code, normalize_and_verify_nofollow_dir,
    random_nonce_hex, sha256_hex, unwrap_data_key_aes256_gcm, wipe_and_verify_directory,
    wrap_data_key_aes256_gcm,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::engine::{BatchLog, META_PRIVATE_PLANE_STATE};
use crate::registry::AgentRegistry;

const PRIVATE_PLANE_STORE_VERSION: u8 = 1;
const LATE_EXTERNAL_SUSPEND_GRACE_MS: u64 = 2_000;
const NANOS_PER_MS: i64 = 1_000_000;
const GCM_TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;

fn lock_mutex<T>(mu: &Mutex<T>) -> MutexGuard<'_, T> {
    mu.lock().unwrap_or_else(|err| err.into_inner())
}

fn read_lock<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|err| err.into_inner())
}

fn write_lock<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|err| err.into_inner())
}

/// Non-secret external `grimsel-box` heartbeat record persisted so server restarts do not lose
/// visibility into active external sandboxes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedExternalInstance {
    pub(crate) agent_id: String,
    pub(crate) instance_id: String,
    pub(crate) last_seen_ns: i64,
}

/// Non-secret per-workspace control/latch state persisted in `META_PRIVATE_PLANE_STATE`.
///
/// Never stores `session_key`, `data_key`, wrapped keys, or sealed ciphertexts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PersistedWorkspacePlaneState {
    pub(crate) workspace_id: String,
    pub(crate) mode: WorkspacePlaneMode,
    pub(crate) residency_latch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) latch_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) active_session_id: Option<String>,
    #[serde(default)]
    pub(crate) session_key_orphaned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) private_work_dir: Option<String>,
    pub(crate) fence_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) known_external_instances: Vec<PersistedExternalInstance>,
    pub(crate) updated_at_ns: i64,
}

impl PersistedWorkspacePlaneState {
    fn new_public(workspace_id: &str, now_ns: i64) -> Self {
        Self {
            workspace_id: workspace_id.to_string(),
            mode: WorkspacePlaneMode::PublicActive,
            residency_latch: false,
            latch_reason: None,
            active_session_id: None,
            session_key_orphaned: false,
            private_work_dir: None,
            fence_seq: 0,
            known_external_instances: Vec::new(),
            updated_at_ns: now_ns,
        }
    }

    fn is_non_public_or_latched(&self) -> bool {
        self.mode != WorkspacePlaneMode::PublicActive || self.residency_latch
    }
}

/// Persisted record of a late-arriving external instance quarantined for failing to suspend
/// during `PrivateActive`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ResidencyViolationEntry {
    pub(crate) agent_id: String,
    pub(crate) workspace_id: String,
    pub(crate) reason: String,
    pub(crate) violated_at_ns: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPrivatePlaneStore {
    v: u8,
    #[serde(default)]
    workspaces: BTreeMap<String, PersistedWorkspacePlaneState>,
    #[serde(default)]
    residency_violations: BTreeMap<String, ResidencyViolationEntry>,
}

/// In-memory private session holding the ephemeral `ZeroizingKey256` session key and the latest
/// wrapped seal envelope. Dropped and zeroized on `/private/close` or server termination.
struct PrivateSession {
    session_id: String,
    session_key: ZeroizingKey256,
    private_work_dir: Option<String>,
    strict_session: bool,
    last_seal_seq: u64,
    latest_seal: Option<ServerWrappedSeal>,
}

struct WorkspacePlaneRuntime {
    persisted: PersistedWorkspacePlaneState,
    session: Option<PrivateSession>,
    pending_restart_agents: BTreeSet<String>,
    restart_grace_until_ns: i64,
    late_external_deadlines: BTreeMap<(String, String), i64>,
    strict_session_hint: bool,
}

impl WorkspacePlaneRuntime {
    fn from_persisted(persisted: PersistedWorkspacePlaneState) -> Self {
        Self {
            persisted,
            session: None,
            pending_restart_agents: BTreeSet::new(),
            restart_grace_until_ns: 0,
            late_external_deadlines: BTreeMap::new(),
            strict_session_hint: false,
        }
    }

    fn effective_strict_session(&self) -> bool {
        self.session
            .as_ref()
            .map_or(self.strict_session_hint, |s| s.strict_session)
    }
}

/// Lock-free atomic fence/drain slot and async lifecycle mutex allocated per governed workspace.
pub(crate) struct WorkspaceRuntimeSlot {
    plane_epoch: AtomicU64,
    in_flight_public_decides: AtomicUsize,
    drain_notify: Notify,
    state_notify: Notify,
    op_mutex: Arc<tokio::sync::Mutex<()>>,
}

impl Default for WorkspaceRuntimeSlot {
    fn default() -> Self {
        Self {
            plane_epoch: AtomicU64::new(0),
            in_flight_public_decides: AtomicUsize::new(0),
            drain_notify: Notify::new(),
            state_notify: Notify::new(),
            op_mutex: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

/// Recovered external instance tuple returned during startup before seeding `AgentRegistry`.
pub(crate) type RecoveredExternalInstance = (String, String, String, i64);

/// Deferred check scheduled when a late external instance connects during `PrivateActive`.
#[derive(Debug, Clone)]
pub(crate) struct LateExternalCheck {
    pub(crate) workspace_id: String,
    pub(crate) agent_id: String,
    pub(crate) instance_id: String,
    pub(crate) deadline_ns: i64,
}

/// Output returned by [`PrivatePlaneManager::on_heartbeat_observed`].
#[derive(Debug, Clone, Default)]
pub(crate) struct HeartbeatObservationResult {
    pub(crate) control: Option<HeartbeatControlDirective>,
    pub(crate) late_check: Option<LateExternalCheck>,
}

/// Guard token proving exclusive ownership of `persist_mutex` across a batched
/// `META_PRIVATE_PLANE_STATE` commit (e.g., `unquarantine_agent`).
pub(crate) struct PrivatePlanePersistGuard<'a> {
    _guard: MutexGuard<'a, ()>,
}

/// Staged removal of a `residency_violations` entry for atomic commit inside `unquarantine_agent`.
pub(crate) struct StagedResidencyViolationRemoval {
    pub(crate) agent_id: String,
    pub(crate) meta_bytes: Vec<u8>,
}

/// RAII guard tracking an in-flight public decision in a governed workspace.
///
/// Constructed *before* reading `(mode, residency_latch, plane_epoch)` with `SeqCst` ordering so
/// `/private/enter` cannot race past an in-flight public decision.
pub(crate) struct PublicDecideFlightGuard<'a> {
    manager: &'a PrivatePlaneManager,
    workspace_id: String,
    slot: Arc<WorkspaceRuntimeSlot>,
    epoch_at_entry: u64,
}

impl<'a> PublicDecideFlightGuard<'a> {
    /// Returns `true` iff the workspace stayed at the same `plane_epoch` in `PublicActive`
    /// without an engaged residency latch.
    pub(crate) fn verify_unchanged(&self) -> bool {
        if self.slot.plane_epoch.load(Ordering::SeqCst) != self.epoch_at_entry {
            return false;
        }
        let (mode, latched) = self.manager.workspace_mode_and_latch(&self.workspace_id);
        mode == WorkspacePlaneMode::PublicActive && !latched
    }
}

impl Drop for PublicDecideFlightGuard<'_> {
    fn drop(&mut self) {
        if self
            .slot
            .in_flight_public_decides
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            self.slot.drain_notify.notify_waiters();
        }
    }
}

/// Central controller for the optional Exclusive Private Plane across all workspaces.
pub(crate) struct PrivatePlaneManager {
    persist_mutex: Mutex<()>,
    workspaces: RwLock<BTreeMap<String, WorkspacePlaneRuntime>>,
    residency_violations: RwLock<BTreeMap<String, ResidencyViolationEntry>>,
    slots: RwLock<HashMap<String, Arc<WorkspaceRuntimeSlot>>>,
}

impl Default for PrivatePlaneManager {
    fn default() -> Self {
        Self {
            persist_mutex: Mutex::new(()),
            workspaces: RwLock::new(BTreeMap::new()),
            residency_violations: RwLock::new(BTreeMap::new()),
            slots: RwLock::new(HashMap::new()),
        }
    }
}

impl PrivatePlaneManager {
    /// Restores persisted state from `META_PRIVATE_PLANE_STATE`.
    ///
    /// Any workspace left in `EnteringPrivate`, `PrivateActive`, `Reverting`, or with
    /// `residency_latch == true` is forced into `ResidencyLatched` with `fence_seq += 1` and
    /// `session_key_orphaned = true`. Returns `(manager, recovered_external_instances, needs_persist)`.
    pub(crate) fn from_persisted(
        raw: Option<Vec<u8>>,
        boot_ts_ns: i64,
    ) -> Result<(Self, Vec<RecoveredExternalInstance>, bool), String> {
        let Some(bytes) = raw else {
            return Ok((Self::default(), Vec::new(), false));
        };
        if bytes.is_empty() {
            return Err(format!(
                "corrupt `{META_PRIVATE_PLANE_STATE}` metadata: empty payload"
            ));
        }
        let persisted: PersistedPrivatePlaneStore = serde_json::from_slice(&bytes)
            .map_err(|err| format!("corrupt `{META_PRIVATE_PLANE_STATE}` metadata: {err}"))?;
        if persisted.v != PRIVATE_PLANE_STORE_VERSION {
            return Err(format!(
                "unsupported `{META_PRIVATE_PLANE_STATE}` version {} (expected {PRIVATE_PLANE_STORE_VERSION})",
                persisted.v
            ));
        }

        let mut needs_persist = false;
        let mut runtimes = BTreeMap::new();
        let mut recovered_instances = Vec::new();
        let mut slots = HashMap::new();

        for (ws_id, mut ws) in persisted.workspaces {
            if ws.mode != WorkspacePlaneMode::PublicActive || ws.residency_latch {
                ws.mode = WorkspacePlaneMode::ResidencyLatched;
                ws.residency_latch = true;
                ws.session_key_orphaned = true;
                ws.latch_reason = Some(
                    "server restarted while private mode or revert was incomplete; sweep verification required"
                        .to_string(),
                );
                ws.fence_seq = ws.fence_seq.saturating_add(1).max(1);
                ws.updated_at_ns = boot_ts_ns;
                needs_persist = true;
            }
            for inst in &ws.known_external_instances {
                recovered_instances.push((
                    ws_id.clone(),
                    inst.agent_id.clone(),
                    inst.instance_id.clone(),
                    inst.last_seen_ns,
                ));
            }
            slots.insert(ws_id.clone(), Arc::new(WorkspaceRuntimeSlot::default()));
            runtimes.insert(ws_id, WorkspacePlaneRuntime::from_persisted(ws));
        }

        Ok((
            Self {
                persist_mutex: Mutex::new(()),
                workspaces: RwLock::new(runtimes),
                residency_violations: RwLock::new(persisted.residency_violations),
                slots: RwLock::new(slots),
            },
            recovered_instances,
            needs_persist,
        ))
    }

    /// Serializes current non-secret control state and residency violations for persistence.
    pub(crate) fn serialize_current(&self) -> Result<Vec<u8>, String> {
        let ws_guard = read_lock(&self.workspaces);
        let rv_guard = read_lock(&self.residency_violations);
        let workspaces = ws_guard
            .iter()
            .map(|(k, v)| (k.clone(), v.persisted.clone()))
            .collect();
        let violations = rv_guard.clone();
        drop(rv_guard);
        drop(ws_guard);
        Self::encode_store(workspaces, violations)
    }

    /// Records previously observed public agents that lacked a recovered heartbeat instance after
    /// restart, engaging the bounded restart grace window.
    pub(crate) fn seed_pending_restart_agents(
        &self,
        workspace_id: &str,
        agents: BTreeSet<String>,
        grace_until_ns: i64,
        boot_ts_ns: i64,
    ) {
        if agents.is_empty() {
            return;
        }
        let mut ws_guard = write_lock(&self.workspaces);
        let entry = ws_guard
            .entry(workspace_id.to_string())
            .or_insert_with(|| {
                WorkspacePlaneRuntime::from_persisted(PersistedWorkspacePlaneState::new_public(
                    workspace_id,
                    boot_ts_ns,
                ))
            });
        entry.pending_restart_agents.extend(agents);
        entry.restart_grace_until_ns = entry.restart_grace_until_ns.max(grace_until_ns);
    }

    fn slot_for(&self, workspace_id: &str) -> Arc<WorkspaceRuntimeSlot> {
        if let Some(existing) = read_lock(&self.slots).get(workspace_id) {
            return Arc::clone(existing);
        }
        let mut slots = write_lock(&self.slots);
        Arc::clone(
            slots
                .entry(workspace_id.to_string())
                .or_insert_with(|| Arc::new(WorkspaceRuntimeSlot::default())),
        )
    }

    /// Returns `(mode, residency_latch)` for `workspace_id` (`(PublicActive, false)` if absent).
    pub(crate) fn workspace_mode_and_latch(&self, workspace_id: &str) -> (WorkspacePlaneMode, bool) {
        let guard = read_lock(&self.workspaces);
        match guard.get(workspace_id) {
            Some(rt) => (rt.persisted.mode, rt.persisted.residency_latch),
            None => (WorkspacePlaneMode::PublicActive, false),
        }
    }

    /// Returns `true` when `workspace_id` is in any non-`PublicActive` mode or has its residency
    /// latch engaged.
    pub(crate) fn is_non_public_or_latched(&self, workspace_id: &str) -> bool {
        let (mode, latched) = self.workspace_mode_and_latch(workspace_id);
        mode != WorkspacePlaneMode::PublicActive || latched
    }

    /// Returns all workspaces currently in a non-`PublicActive` mode or with an engaged latch.
    pub(crate) fn non_public_or_latched_workspaces(&self) -> BTreeSet<String> {
        read_lock(&self.workspaces)
            .iter()
            .filter(|(_, rt)| rt.persisted.is_non_public_or_latched())
            .map(|(ws, _)| ws.clone())
            .collect()
    }

    /// Returns the persisted residency violation record for `agent_id`, if any.
    pub(crate) fn residency_violation(&self, agent_id: &str) -> Option<ResidencyViolationEntry> {
        read_lock(&self.residency_violations).get(agent_id).cloned()
    }

    /// Acquires `persist_mutex` so cross-key atomic commits (such as `unquarantine_agent`)
    /// serialize `META_PRIVATE_PLANE_STATE` snapshots without losing concurrent updates.
    pub(crate) fn lock_persist(&self) -> PrivatePlanePersistGuard<'_> {
        PrivatePlanePersistGuard {
            _guard: lock_mutex(&self.persist_mutex),
        }
    }

    /// Snapshots the latest `workspaces` and `residency_violations` tables while `persist_mutex`
    /// is already held.
    fn encode_current_locked(&self) -> Result<Vec<u8>, String> {
        let ws_guard = read_lock(&self.workspaces);
        let rv_guard = read_lock(&self.residency_violations);
        let workspaces = ws_guard
            .iter()
            .map(|(k, v)| (k.clone(), v.persisted.clone()))
            .collect();
        let violations = rv_guard.clone();
        drop(rv_guard);
        drop(ws_guard);
        Self::encode_store(workspaces, violations)
    }

    /// Stages removing `agent_id` from `residency_violations` for atomic commit inside
    /// `PdpService::unquarantine_agent` (holding `security_eval_lock.write()` and `persist_mutex`).
    /// Does not replace the whole table on commit.
    pub(crate) fn stage_clear_residency_violation(
        &self,
        _persist_guard: &PrivatePlanePersistGuard<'_>,
        agent_id: &str,
    ) -> Result<Option<StagedResidencyViolationRemoval>, String> {
        let (ws_snapshot, mut next_violations) = {
            let ws_guard = read_lock(&self.workspaces);
            let rv_guard = read_lock(&self.residency_violations);
            if !rv_guard.contains_key(agent_id) {
                return Ok(None);
            }
            let ws_snap: BTreeMap<String, PersistedWorkspacePlaneState> = ws_guard
                .iter()
                .map(|(k, v)| (k.clone(), v.persisted.clone()))
                .collect();
            (ws_snap, rv_guard.clone())
        };
        next_violations.remove(agent_id);
        let meta_bytes = Self::encode_store(ws_snapshot, next_violations)?;
        Ok(Some(StagedResidencyViolationRemoval {
            agent_id: agent_id.to_string(),
            meta_bytes,
        }))
    }

    /// Commits a previously staged `residency_violations` removal by deleting only `agent_id`
    /// while `persist_mutex` is still held, preventing full-table overwrites.
    pub(crate) fn commit_clear_residency_violation(
        &self,
        _persist_guard: &PrivatePlanePersistGuard<'_>,
        staged: StagedResidencyViolationRemoval,
    ) {
        write_lock(&self.residency_violations).remove(&staged.agent_id);
    }

    /// Enters an in-flight public decision barrier for `workspace_id`.
    pub(crate) fn begin_public_decide(
        &self,
        workspace_id: &str,
    ) -> (PublicDecideFlightGuard<'_>, WorkspacePlaneMode, bool, u64) {
        let slot = self.slot_for(workspace_id);
        slot.in_flight_public_decides.fetch_add(1, Ordering::SeqCst);
        let epoch = slot.plane_epoch.load(Ordering::SeqCst);
        let (mode, latched) = self.workspace_mode_and_latch(workspace_id);
        let guard = PublicDecideFlightGuard {
            manager: self,
            workspace_id: workspace_id.to_string(),
            slot,
            epoch_at_entry: epoch,
        };
        (guard, mode, latched, epoch)
    }

    /// Processes a heartbeat strictly after `AgentRegistry` has released its write lock.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_heartbeat_observed(
        &self,
        agent_id: &str,
        workspace_id: &str,
        instance_id: &str,
        plane: EffectiveAgentPlane,
        execution_state: Option<AgentExecutionState>,
        acked_fence_seq: Option<u64>,
        server_ts_ns: i64,
        is_governed: bool,
        batch_log: &BatchLog,
    ) -> HeartbeatObservationResult {
        if !is_governed {
            return HeartbeatObservationResult::default();
        }
        let slot = self.slot_for(workspace_id);
        if plane == EffectiveAgentPlane::Private {
            if execution_state == Some(AgentExecutionState::Terminated) {
                slot.state_notify.notify_waiters();
            }
            return HeartbeatObservationResult::default();
        }

        let is_terminated = execution_state == Some(AgentExecutionState::Terminated);
        let persist_guard = is_terminated.then(|| lock_mutex(&self.persist_mutex));
        let mut out = HeartbeatObservationResult::default();
        let mut pruned_known = false;
        let mut ws_guard = write_lock(&self.workspaces);
        if let Some(rt) = ws_guard.get_mut(workspace_id) {
            let current_fence = rt.persisted.fence_seq;
            let acked_current = acked_fence_seq.is_some_and(|ack| ack >= current_fence);
            if is_terminated {
                let before = rt.persisted.known_external_instances.len();
                rt.persisted
                    .known_external_instances
                    .retain(|inst| !(inst.agent_id == agent_id && inst.instance_id == instance_id));
                if rt.persisted.known_external_instances.len() != before {
                    rt.persisted.updated_at_ns = server_ts_ns;
                    pruned_known = true;
                }
            }
            if is_terminated
                || (execution_state == Some(AgentExecutionState::Suspended) && acked_current)
            {
                rt.pending_restart_agents.remove(agent_id);
                rt.late_external_deadlines
                    .remove(&(agent_id.to_string(), instance_id.to_string()));
            }

            if rt.persisted.is_non_public_or_latched() {
                out.control = Some(HeartbeatControlDirective {
                    desired_execution_state: AgentExecutionState::Suspended,
                    fence_seq: current_fence,
                    workspace_mode: rt.persisted.mode,
                });
                if rt.persisted.mode == WorkspacePlaneMode::PrivateActive
                    && !is_terminated
                    && !(execution_state == Some(AgentExecutionState::Suspended) && acked_current)
                {
                    let key = (agent_id.to_string(), instance_id.to_string());
                    let deadline_ns = *rt.late_external_deadlines.entry(key).or_insert_with(|| {
                        server_ts_ns
                            .saturating_add(LATE_EXTERNAL_SUSPEND_GRACE_MS as i64 * NANOS_PER_MS)
                    });
                    out.late_check = Some(LateExternalCheck {
                        workspace_id: workspace_id.to_string(),
                        agent_id: agent_id.to_string(),
                        instance_id: instance_id.to_string(),
                        deadline_ns,
                    });
                }
            } else {
                out.control = Some(HeartbeatControlDirective {
                    desired_execution_state: AgentExecutionState::Running,
                    fence_seq: current_fence,
                    workspace_mode: WorkspacePlaneMode::PublicActive,
                });
            }
        } else {
            out.control = Some(HeartbeatControlDirective {
                desired_execution_state: AgentExecutionState::Running,
                fence_seq: 0,
                workspace_mode: WorkspacePlaneMode::PublicActive,
            });
        }
        drop(ws_guard);
        if pruned_known
            && let Some(_pg) = persist_guard
            && let Ok(bytes) = self.encode_current_locked()
        {
            let _ = batch_log.set_meta(META_PRIVATE_PLANE_STATE.to_string(), bytes);
        }
        slot.state_notify.notify_waiters();
        out
    }

    /// Checks whether a late-arriving external instance missed its `2_000 ms` suspend grace
    /// deadline while the workspace remained in `PrivateActive`, persisting a `ResidencyViolation`.
    pub(crate) fn enforce_late_external_deadline(
        &self,
        workspace_id: &str,
        agent_id: &str,
        instance_id: &str,
        deadline_ns: i64,
        now_ns: i64,
        batch_log: &BatchLog,
    ) {
        if now_ns < deadline_ns {
            return;
        }
        let _persist_guard = lock_mutex(&self.persist_mutex);
        let encoded = {
            let mut ws_guard = write_lock(&self.workspaces);
            let Some(rt) = ws_guard.get_mut(workspace_id) else {
                return;
            };
            if rt.persisted.mode != WorkspacePlaneMode::PrivateActive {
                rt.late_external_deadlines.clear();
                return;
            }
            let key = (agent_id.to_string(), instance_id.to_string());
            let Some(&recorded_deadline) = rt.late_external_deadlines.get(&key) else {
                return;
            };
            if recorded_deadline != deadline_ns {
                return;
            }
            rt.late_external_deadlines.remove(&key);
            let mut rv_guard = write_lock(&self.residency_violations);
            rv_guard.insert(
                agent_id.to_string(),
                ResidencyViolationEntry {
                    agent_id: agent_id.to_string(),
                    workspace_id: workspace_id.to_string(),
                    reason: format!(
                        "late external instance `{instance_id}` failed to confirm suspended within {LATE_EXTERNAL_SUSPEND_GRACE_MS}ms during PrivateActive"
                    ),
                    violated_at_ns: now_ns,
                },
            );
            drop(rv_guard);
            drop(ws_guard);
            self.encode_current_locked().ok()
        };
        if let Some(bytes) = encoded {
            let _ = batch_log.set_meta(META_PRIVATE_PLANE_STATE.to_string(), bytes);
        }
    }

    /// Returns workspace plane status, redacting sensitive fields when `redact_for_public == true`.
    pub(crate) fn status(
        &self,
        workspace_id: &str,
        classifier: &WorldClassifier,
        registry: &AgentRegistry,
        now_ns: i64,
        heartbeat_ttl_ns: i64,
        redact_for_public: bool,
    ) -> PrivatePlaneStatusResponse {
        let governed = classifier.is_private_plane_governed_workspace(workspace_id);
        let online = registry.online_instances_in_workspace(workspace_id, now_ns, heartbeat_ttl_ns);
        let mut online_external = 0usize;
        let mut suspended_external = 0usize;
        let mut online_private = 0usize;

        let (mode, residency_latch, latch_reason, fence_seq, active_session_id, latest_seal_seq, has_key) = {
            let guard = read_lock(&self.workspaces);
            if let Some(rt) = guard.get(workspace_id) {
                (
                    rt.persisted.mode,
                    rt.persisted.residency_latch,
                    rt.persisted.latch_reason.clone(),
                    rt.persisted.fence_seq,
                    rt.persisted.active_session_id.clone(),
                    rt.session
                        .as_ref()
                        .and_then(|s| s.latest_seal.as_ref().map(|w| w.seal_seq)),
                    rt.session.is_some(),
                )
            } else {
                (
                    WorkspacePlaneMode::PublicActive,
                    false,
                    None,
                    0,
                    None,
                    None,
                    false,
                )
            }
        };

        for inst in &online {
            if classifier.resolve_agent_plane(&inst.agent_id, workspace_id)
                == EffectiveAgentPlane::Private
            {
                online_private += 1;
            } else {
                online_external += 1;
                if inst.execution_state == Some(AgentExecutionState::Suspended)
                    && inst.acked_fence_seq.is_some_and(|ack| ack >= fence_seq)
                {
                    suspended_external += 1;
                }
            }
        }

        if redact_for_public {
            PrivatePlaneStatusResponse {
                workspace_id: workspace_id.to_string(),
                governed,
                mode,
                residency_latch,
                latch_reason: None,
                fence_seq,
                active_session_id: None,
                latest_seal_seq: None,
                has_ephemeral_session_key: None,
                online_external_instances: online_external,
                suspended_external_instances: suspended_external,
                online_private_instances: None,
            }
        } else {
            PrivatePlaneStatusResponse {
                workspace_id: workspace_id.to_string(),
                governed,
                mode,
                residency_latch,
                latch_reason,
                fence_seq,
                active_session_id,
                latest_seal_seq,
                has_ephemeral_session_key: Some(has_key),
                online_external_instances: online_external,
                suspended_external_instances: suspended_external,
                online_private_instances: Some(online_private),
            }
        }
    }

    /// Transitions a governed workspace from `PublicActive` to `PrivateActive` after draining
    /// in-flight public decisions and confirming `Suspended` from all online external instances.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn enter_private_async(
        &self,
        workspace_id: &str,
        req: EnterPrivateRequest,
        classifier: &WorldClassifier,
        registry: &AgentRegistry,
        batch_log: &BatchLog,
        default_suspend_timeout_ms: u64,
        heartbeat_ttl_ns: i64,
        now_fn: impl Fn() -> i64,
    ) -> Result<EnterPrivateResponse, ApiError> {
        let workspace_id = workspace_id.trim();
        if !classifier.is_private_plane_governed_workspace(workspace_id) {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!("workspace `{workspace_id}` is not governed by exclusive private-plane rules"),
            ));
        }

        let suspend_timeout_ms = req.suspend_timeout_ms.unwrap_or(default_suspend_timeout_ms);
        if !(MIN_PRIVATE_SUSPEND_TIMEOUT_MS..=MAX_PRIVATE_SUSPEND_TIMEOUT_MS)
            .contains(&suspend_timeout_ms)
        {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!(
                    "suspend_timeout_ms ({suspend_timeout_ms}) must be within {MIN_PRIVATE_SUSPEND_TIMEOUT_MS}..={MAX_PRIVATE_SUSPEND_TIMEOUT_MS}"
                ),
            ));
        }

        let validated_work_dir = match req.private_work_dir.as_deref() {
            Some(raw) => {
                let norm = normalize_and_verify_nofollow_dir(raw).map_err(|err| {
                    ApiError::new(error_code::INVALID_EVENT_PAYLOAD, err)
                })?;
                let norm_str = norm.to_str().ok_or_else(|| {
                    ApiError::new(
                        error_code::INVALID_EVENT_PAYLOAD,
                        "private_work_dir is not valid UTF-8",
                    )
                })?;
                classifier
                    .validate_private_wipeable_dir(workspace_id, norm_str)
                    .map_err(|err| ApiError::new(error_code::INVALID_EVENT_PAYLOAD, err))?;
                Some(norm_str.to_string())
            }
            None => None,
        };

        let slot = self.slot_for(workspace_id);
        let _op_guard = Arc::clone(&slot.op_mutex).lock_owned().await;

        let now_ns = now_fn();
        let snapshot_ext: Vec<PersistedExternalInstance> = registry
            .online_instances_in_workspace(workspace_id, now_ns, heartbeat_ttl_ns)
            .into_iter()
            .filter(|r| {
                classifier.resolve_agent_plane(&r.agent_id, workspace_id)
                    != EffectiveAgentPlane::Private
            })
            .map(|r| PersistedExternalInstance {
                agent_id: r.agent_id,
                instance_id: r.instance_id,
                last_seen_ns: r.last_seen_ns,
            })
            .collect();

        // Step 0: Validate transition preconditions and stage `EnteringPrivate` under `persist_mutex`.
        let (target_fence, session_id, effective_work_dir, prev_persisted) = {
            let _persist_guard = lock_mutex(&self.persist_mutex);
            let (next_fence, session_id, effective_work_dir, prev_persisted, prev_strict_hint, prev_sess_strict, prev_sess_dir, bytes_entering) = {
                let mut ws_guard = write_lock(&self.workspaces);
                let rt = ws_guard
                    .entry(workspace_id.to_string())
                    .or_insert_with(|| {
                        WorkspacePlaneRuntime::from_persisted(
                            PersistedWorkspacePlaneState::new_public(workspace_id, now_ns),
                        )
                    });
                if rt.persisted.residency_latch
                    || rt.persisted.mode == WorkspacePlaneMode::ResidencyLatched
                {
                    return Err(ApiError::new(
                        error_code::RESIDENCY_LATCH_TRIPPED,
                        rt.persisted.latch_reason.clone().unwrap_or_else(|| {
                            format!("workspace `{workspace_id}` is residency-latched; run /private/sweep first")
                        }),
                    ));
                }
                if rt.persisted.mode != WorkspacePlaneMode::PublicActive {
                    return Err(ApiError::new(
                        error_code::PRIVATE_SESSION_ACTIVE,
                        format!(
                            "workspace `{workspace_id}` cannot enter private mode while in `{:?}`",
                            rt.persisted.mode
                        ),
                    ));
                }

                let req_session = req
                    .session_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                if rt.persisted.session_key_orphaned {
                    return Err(ApiError::new(
                        error_code::RESIDENCY_LATCH_TRIPPED,
                        format!(
                            "workspace `{workspace_id}` has an orphaned session key; run /private/sweep first"
                        ),
                    ));
                }

                let session_id = match (rt.session.as_ref(), req_session) {
                    (Some(existing), Some(req_id)) if existing.session_id != req_id => {
                        return Err(ApiError::new(
                            error_code::PRIVATE_SESSION_ACTIVE,
                            format!(
                                "workspace `{workspace_id}` already has unclosed session `{}`; close it before starting `{req_id}`",
                                existing.session_id
                            ),
                        ));
                    }
                    (Some(existing), _) => existing.session_id.clone(),
                    (None, Some(req_id)) => req_id.to_string(),
                    (None, None) => format!("priv-{}", random_nonce_hex()),
                };

                let effective_work_dir = match (
                    rt.persisted.private_work_dir.as_deref(),
                    validated_work_dir.as_deref(),
                ) {
                    (Some(bound), Some(given)) if bound != given => {
                        return Err(ApiError::new(
                            error_code::INVALID_EVENT_PAYLOAD,
                            format!(
                                "workspace `{workspace_id}` is already bound to private_work_dir `{bound}`; cannot rebind to `{given}`"
                            ),
                        ));
                    }
                    (Some(bound), _) => Some(bound.to_string()),
                    (None, given) => given.map(ToString::to_string),
                };

                let prev = rt.persisted.clone();
                let prev_strict_hint = rt.strict_session_hint;
                let prev_sess_strict = rt.session.as_ref().map(|s| s.strict_session);
                let prev_sess_dir = rt.session.as_ref().and_then(|s| s.private_work_dir.clone());
                let next_fence = rt.persisted.fence_seq.saturating_add(1).max(1);
                rt.persisted.mode = WorkspacePlaneMode::EnteringPrivate;
                rt.persisted.fence_seq = next_fence;
                rt.persisted.active_session_id = Some(session_id.clone());
                rt.persisted.private_work_dir = effective_work_dir.clone();
                rt.persisted.known_external_instances = snapshot_ext;
                rt.persisted.updated_at_ns = now_ns;
                rt.strict_session_hint = req.strict_session;
                if let Some(s) = rt.session.as_mut() {
                    s.strict_session = req.strict_session;
                    if s.private_work_dir.is_none() {
                        s.private_work_dir = effective_work_dir.clone();
                    }
                }
                slot.plane_epoch.fetch_add(1, Ordering::SeqCst);
                drop(ws_guard);

                let bytes = match self.encode_current_locked() {
                    Ok(b) => b,
                    Err(err) => {
                        let mut ws_guard = write_lock(&self.workspaces);
                        if let Some(rt) = ws_guard.get_mut(workspace_id) {
                            rt.persisted = prev;
                            rt.strict_session_hint = prev_strict_hint;
                            if let (Some(s), Some(ps)) = (rt.session.as_mut(), prev_sess_strict) {
                                s.strict_session = ps;
                                s.private_work_dir = prev_sess_dir;
                            }
                            slot.plane_epoch.fetch_add(1, Ordering::SeqCst);
                        }
                        return Err(ApiError::new(error_code::STORAGE_UNAVAILABLE, err));
                    }
                };
                (
                    next_fence,
                    session_id,
                    effective_work_dir,
                    prev,
                    prev_strict_hint,
                    prev_sess_strict,
                    prev_sess_dir,
                    bytes,
                )
            };

            if let Err(err) = batch_log.set_meta(META_PRIVATE_PLANE_STATE.to_string(), bytes_entering)
            {
                let mut ws_guard = write_lock(&self.workspaces);
                if let Some(rt) = ws_guard.get_mut(workspace_id) {
                    rt.persisted = prev_persisted;
                    rt.strict_session_hint = prev_strict_hint;
                    if let (Some(s), Some(ps)) = (rt.session.as_mut(), prev_sess_strict) {
                        s.strict_session = ps;
                        s.private_work_dir = prev_sess_dir;
                    }
                    slot.plane_epoch.fetch_add(1, Ordering::SeqCst);
                }
                drop(ws_guard);
                slot.state_notify.notify_waiters();
                return Err(ApiError::new(error_code::STORAGE_UNAVAILABLE, err));
            }
            (next_fence, session_id, effective_work_dir, prev_persisted)
        };
        slot.state_notify.notify_waiters();

        // Drain in-flight public decides and wait on the suspend barrier with restart grace.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(suspend_timeout_ms);
        let suspended_count = loop {
            let drain_notified = slot.drain_notify.notified();
            let state_notified = slot.state_notify.notified();
            tokio::pin!(drain_notified);
            tokio::pin!(state_notified);
            // Register both notifications before inspecting live state to avoid lost wakeups.
            drain_notified.as_mut().enable();
            state_notified.as_mut().enable();

            let check_now_ns = now_fn();
            let in_flight = slot.in_flight_public_decides.load(Ordering::SeqCst);
            let online = registry.online_instances_in_workspace(
                workspace_id,
                check_now_ns,
                heartbeat_ttl_ns,
            );
            let mut errored_instances = Vec::new();
            let mut unacked_instances = Vec::new();
            let mut confirmed_suspended = 0usize;

            for inst in &online {
                if classifier.resolve_agent_plane(&inst.agent_id, workspace_id)
                    == EffectiveAgentPlane::Private
                {
                    continue;
                }
                let acked = inst.acked_fence_seq.is_some_and(|ack| ack >= target_fence);
                if acked && inst.execution_state == Some(AgentExecutionState::Error) {
                    errored_instances.push(format!("{}:{}", inst.agent_id, inst.instance_id));
                } else if acked && inst.execution_state == Some(AgentExecutionState::Suspended) {
                    confirmed_suspended += 1;
                } else {
                    unacked_instances.push(format!("{}:{}", inst.agent_id, inst.instance_id));
                }
            }

            if !errored_instances.is_empty() {
                self.abort_enter_to_public(
                    workspace_id,
                    &slot,
                    &prev_persisted,
                    check_now_ns,
                    batch_log,
                );
                return Err(ApiError::new(
                    error_code::SUSPEND_CONFIRMATION_TIMEOUT,
                    format!(
                        "external instances reported execution error during suspend at fence {target_fence}: {}",
                        errored_instances.join(", ")
                    ),
                ));
            }

            let (pending_agents, grace_until_ns) = {
                let ws_guard = read_lock(&self.workspaces);
                match ws_guard.get(workspace_id) {
                    Some(rt) => (
                        rt.pending_restart_agents.clone(),
                        rt.restart_grace_until_ns,
                    ),
                    None => (BTreeSet::new(), 0),
                }
            };
            let grace_active = !pending_agents.is_empty() && check_now_ns < grace_until_ns;

            if in_flight == 0 && unacked_instances.is_empty() && !grace_active {
                break confirmed_suspended;
            }

            let remaining_budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining_budget.is_zero() {
                self.abort_enter_to_public(
                    workspace_id,
                    &slot,
                    &prev_persisted,
                    check_now_ns,
                    batch_log,
                );
                let mut detail_parts = Vec::new();
                if in_flight > 0 {
                    detail_parts.push(format!("in_flight_public_decides={in_flight}"));
                }
                if !unacked_instances.is_empty() {
                    detail_parts.push(format!(
                        "unconfirmed_instances=[{}]",
                        unacked_instances.join(", ")
                    ));
                }
                if grace_active {
                    let agents: Vec<&str> = pending_agents.iter().map(String::as_str).collect();
                    detail_parts.push(format!(
                        "pending_restart_agents=[{}]",
                        agents.join(", ")
                    ));
                }
                return Err(ApiError::new(
                    error_code::SUSPEND_CONFIRMATION_TIMEOUT,
                    format!(
                        "timed out after {suspend_timeout_ms}ms waiting for suspend barrier at fence {target_fence} ({})",
                        detail_parts.join("; ")
                    ),
                ));
            }

            let step_timeout = if grace_active {
                let grace_ns = (grace_until_ns - check_now_ns).max(1) as u64;
                remaining_budget.min(Duration::from_nanos(grace_ns))
            } else {
                remaining_budget
            };

            let _ = tokio::time::timeout(step_timeout, async {
                tokio::select! {
                    () = drain_notified => {}
                    () = state_notified => {}
                }
            })
            .await;
        };

        // Commit `PrivateActive`, allocate ephemeral session key if new, unwrap prior seal.
        let commit_ts_ns = now_fn();
        let snapshot_ext_final: Vec<PersistedExternalInstance> = registry
            .online_instances_in_workspace(workspace_id, commit_ts_ns, heartbeat_ttl_ns)
            .into_iter()
            .filter(|r| {
                classifier.resolve_agent_plane(&r.agent_id, workspace_id)
                    != EffectiveAgentPlane::Private
            })
            .map(|r| PersistedExternalInstance {
                agent_id: r.agent_id,
                instance_id: r.instance_id,
                last_seen_ns: r.last_seen_ns,
            })
            .collect();

        let unwrapped_seal = {
            let _persist_guard = lock_mutex(&self.persist_mutex);
            let step = {
                let mut ws_guard = write_lock(&self.workspaces);
                let rt = ws_guard
                    .get_mut(workspace_id)
                    .expect("workspace slot staged prior to commit");
                let allocated_new_session = rt.session.is_none();

                let unwrapped_res = if let Some(ref existing) = rt.session {
                    if let Some(ref wrapped) = existing.latest_seal {
                        unwrap_data_key_aes256_gcm(
                            &existing.session_key,
                            workspace_id,
                            &existing.session_id,
                            wrapped.seal_seq,
                            &wrapped.ciphertext_sha256,
                            &wrapped.wrap_nonce_b64,
                            &wrapped.wrapped_data_key_b64,
                        )
                        .map(|dk| {
                            let payload = UnwrappedSealPayload {
                                session_id: wrapped.session_id.clone(),
                                seal_seq: wrapped.seal_seq,
                                data_key_b64: dk.to_b64_url_no_pad(),
                                data_nonce_b64: wrapped.data_nonce_b64.clone(),
                                ciphertext_b64: wrapped.ciphertext_b64.clone(),
                                ciphertext_sha256: wrapped.ciphertext_sha256.clone(),
                            };
                            drop(dk);
                            Some(payload)
                        })
                        .map_err(|err| {
                            ApiError::new(
                                error_code::SEAL_INTEGRITY_ERROR,
                                format!("failed to unwrap stored session seal: {err}"),
                            )
                        })
                    } else {
                        Ok(None)
                    }
                } else {
                    ZeroizingKey256::generate()
                        .map_err(|err| ApiError::new(error_code::INTERNAL_ERROR, err))
                        .map(|session_key| {
                            rt.session = Some(PrivateSession {
                                session_id: session_id.clone(),
                                session_key,
                                private_work_dir: effective_work_dir.clone(),
                                strict_session: req.strict_session,
                                last_seal_seq: 0,
                                latest_seal: None,
                            });
                            None
                        })
                };

                match unwrapped_res {
                    Err(err) => Err((err, allocated_new_session)),
                    Ok(unwrapped) => {
                        rt.persisted.mode = WorkspacePlaneMode::PrivateActive;
                        rt.persisted.active_session_id = Some(session_id.clone());
                        rt.persisted.private_work_dir = effective_work_dir;
                        rt.persisted.known_external_instances = snapshot_ext_final;
                        rt.persisted.updated_at_ns = commit_ts_ns;
                        rt.late_external_deadlines.clear();
                        slot.plane_epoch.fetch_add(1, Ordering::SeqCst);
                        Ok((unwrapped, allocated_new_session))
                    }
                }
            };

            let (unwrapped, allocated_new_session) = match step {
                Ok(v) => v,
                Err((err, drop_new)) => {
                    self.abort_enter_locked(
                        workspace_id,
                        &slot,
                        &prev_persisted,
                        drop_new,
                        commit_ts_ns,
                        batch_log,
                    );
                    drop(_persist_guard);
                    slot.state_notify.notify_waiters();
                    return Err(err);
                }
            };

            let persist_res = self
                .encode_current_locked()
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))
                .and_then(|bytes_active| {
                    batch_log
                        .set_meta(META_PRIVATE_PLANE_STATE.to_string(), bytes_active)
                        .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))
                });
            if let Err(err) = persist_res {
                self.abort_enter_locked(
                    workspace_id,
                    &slot,
                    &prev_persisted,
                    allocated_new_session,
                    commit_ts_ns,
                    batch_log,
                );
                drop(_persist_guard);
                slot.state_notify.notify_waiters();
                return Err(err);
            }
            unwrapped
        };
        slot.state_notify.notify_waiters();

        Ok(EnterPrivateResponse {
            workspace_id: workspace_id.to_string(),
            session_id,
            mode: WorkspacePlaneMode::PrivateActive,
            fence_seq: target_fence,
            suspended_external_instances: suspended_count,
            unwrapped_seal,
        })
    }

    fn abort_enter_to_public(
        &self,
        workspace_id: &str,
        slot: &WorkspaceRuntimeSlot,
        prev_persisted: &PersistedWorkspacePlaneState,
        now_ns: i64,
        batch_log: &BatchLog,
    ) {
        let _persist_guard = lock_mutex(&self.persist_mutex);
        self.abort_enter_locked(
            workspace_id,
            slot,
            prev_persisted,
            false,
            now_ns,
            batch_log,
        );
        drop(_persist_guard);
        slot.state_notify.notify_waiters();
    }

    fn abort_enter_locked(
        &self,
        workspace_id: &str,
        slot: &WorkspaceRuntimeSlot,
        prev_persisted: &PersistedWorkspacePlaneState,
        drop_new_session: bool,
        now_ns: i64,
        batch_log: &BatchLog,
    ) {
        let bytes = {
            let mut ws_guard = write_lock(&self.workspaces);
            if let Some(rt) = ws_guard.get_mut(workspace_id) {
                let next_fence = rt.persisted.fence_seq.saturating_add(1).max(1);
                rt.persisted.mode = WorkspacePlaneMode::PublicActive;
                rt.persisted.residency_latch = false;
                rt.persisted.latch_reason = None;
                rt.persisted.fence_seq = next_fence;
                rt.persisted.active_session_id = prev_persisted.active_session_id.clone();
                rt.persisted.private_work_dir = prev_persisted.private_work_dir.clone();
                rt.persisted.known_external_instances =
                    prev_persisted.known_external_instances.clone();
                rt.persisted.updated_at_ns = now_ns;
                rt.late_external_deadlines.clear();
                if drop_new_session {
                    rt.session = None;
                }
                slot.plane_epoch.fetch_add(1, Ordering::SeqCst);
            }
            drop(ws_guard);
            self.encode_current_locked().ok()
        };
        if let Some(b) = bytes {
            let _ = batch_log.set_meta(META_PRIVATE_PLANE_STATE.to_string(), b);
        }
    }

    /// Validates and wraps a client-encrypted context seal using the in-memory `session_key`.
    pub(crate) async fn seal_private_async(
        &self,
        workspace_id: &str,
        req: SealPrivateContextRequest,
        max_sealed_context_bytes: usize,
        now_ns: i64,
    ) -> Result<SealPrivateContextResponse, ApiError> {
        let workspace_id = workspace_id.trim();
        let slot = self.slot_for(workspace_id);
        let _op_guard = Arc::clone(&slot.op_mutex).lock_owned().await;

        let mut ws_guard = write_lock(&self.workspaces);
        let Some(rt) = ws_guard.get_mut(workspace_id) else {
            return Err(ApiError::new(
                error_code::PRIVATE_SESSION_ACTIVE,
                format!("workspace `{workspace_id}` has no active private session"),
            ));
        };
        if rt.persisted.mode != WorkspacePlaneMode::PrivateActive || rt.persisted.residency_latch {
            return Err(ApiError::new(
                error_code::PRIVATE_SESSION_ACTIVE,
                format!(
                    "workspace `{workspace_id}` is not in PrivateActive mode (current: {:?})",
                    rt.persisted.mode
                ),
            ));
        }
        let Some(session) = rt.session.as_mut() else {
            return Err(ApiError::new(
                error_code::RESIDENCY_LATCH_TRIPPED,
                format!("workspace `{workspace_id}` has no in-memory session key"),
            ));
        };
        if session.session_id != req.session_id {
            return Err(ApiError::new(
                error_code::PRIVATE_SESSION_ACTIVE,
                format!(
                    "session_id mismatch: expected `{}`, got `{}`",
                    session.session_id, req.session_id
                ),
            ));
        }

        let wrapped = wrap_submitted_seal(
            workspace_id,
            session,
            &req.seal,
            max_sealed_context_bytes,
            now_ns,
        )?;
        let resp = SealPrivateContextResponse {
            workspace_id: workspace_id.to_string(),
            session_id: wrapped.session_id.clone(),
            seal_seq: wrapped.seal_seq,
            ciphertext_sha256: wrapped.ciphertext_sha256.clone(),
            sealed_at_ns: wrapped.sealed_at_ns,
        };
        session.last_seal_seq = wrapped.seal_seq;
        session.latest_seal = Some(wrapped);
        Ok(resp)
    }

    /// Reverts a `PrivateActive` workspace back to `PublicActive` (`AdminAuth` only).
    ///
    /// When `private_work_dir` is bound on the host, the server **ignores** any client
    /// `wipe_attestation.clean = true` claim and executes `wipe_and_verify_directory` directly.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn revert_private_async(
        &self,
        workspace_id: &str,
        req: RevertPrivateRequest,
        classifier: &WorldClassifier,
        registry: &AgentRegistry,
        batch_log: &BatchLog,
        max_sealed_context_bytes: usize,
        heartbeat_ttl_ns: i64,
        now_ns: i64,
        advance_private_epochs_fn: impl FnOnce(Vec<String>),
    ) -> Result<RevertPrivateResponse, ApiError> {
        let workspace_id = workspace_id.trim();
        let slot = self.slot_for(workspace_id);
        let _op_guard = Arc::clone(&slot.op_mutex).lock_owned().await;

        // Stage `Reverting` + engaged latch durably BEFORE touching seals or filesystem.
        let (bound_dir, strict_session, revert_fence) = {
            let _persist_guard = lock_mutex(&self.persist_mutex);
            let (bound_dir, strict, next_fence, bytes_reverting) = {
                let mut ws_guard = write_lock(&self.workspaces);
                let Some(rt) = ws_guard.get_mut(workspace_id) else {
                    return Err(ApiError::new(
                        error_code::PRIVATE_SESSION_ACTIVE,
                        format!("workspace `{workspace_id}` has no active private session"),
                    ));
                };
                if rt.persisted.residency_latch
                    || rt.persisted.mode == WorkspacePlaneMode::ResidencyLatched
                {
                    return Err(ApiError::new(
                        error_code::RESIDENCY_LATCH_TRIPPED,
                        rt.persisted.latch_reason.clone().unwrap_or_else(|| {
                            format!("workspace `{workspace_id}` is already residency-latched; run /private/sweep")
                        }),
                    ));
                }
                if rt.persisted.mode != WorkspacePlaneMode::PrivateActive {
                    return Err(ApiError::new(
                        error_code::PRIVATE_SESSION_ACTIVE,
                        format!(
                            "workspace `{workspace_id}` cannot revert from mode `{:?}`",
                            rt.persisted.mode
                        ),
                    ));
                }
                let Some(ref session) = rt.session else {
                    return Err(ApiError::new(
                        error_code::RESIDENCY_LATCH_TRIPPED,
                        format!("workspace `{workspace_id}` is missing its in-memory session key"),
                    ));
                };
                if session.session_id != req.session_id {
                    return Err(ApiError::new(
                        error_code::PRIVATE_SESSION_ACTIVE,
                        format!(
                            "session_id mismatch: expected `{}`, got `{}`",
                            session.session_id, req.session_id
                        ),
                    ));
                }

                let next_fence = rt.persisted.fence_seq.saturating_add(1).max(1);
                rt.persisted.mode = WorkspacePlaneMode::Reverting;
                rt.persisted.residency_latch = true;
                rt.persisted.fence_seq = next_fence;
                rt.persisted.updated_at_ns = now_ns;
                rt.late_external_deadlines.clear();
                slot.plane_epoch.fetch_add(1, Ordering::SeqCst);

                let bound_dir = rt.persisted.private_work_dir.clone();
                let strict = rt.effective_strict_session();
                drop(ws_guard);
                let bytes = self
                    .encode_current_locked()
                    .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
                (bound_dir, strict, next_fence, bytes)
            };
            batch_log
                .set_meta(META_PRIVATE_PLANE_STATE.to_string(), bytes_reverting)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            (bound_dir, strict, next_fence)
        };
        slot.state_notify.notify_waiters();

        // Step 1: Optional final seal wrapping; if omitted, report any seal already stored via
        // prior `POST /private/seal` for two-phase seal -> revert callers.
        let (sealed, seal_seq) = if let Some(ref seal_payload) = req.seal {
            let wrap_res = {
                let mut ws_guard = write_lock(&self.workspaces);
                let rt = ws_guard
                    .get_mut(workspace_id)
                    .expect("workspace exists during revert");
                let session = rt.session.as_mut().expect("session exists during revert");
                match wrap_submitted_seal(
                    workspace_id,
                    session,
                    seal_payload,
                    max_sealed_context_bytes,
                    now_ns,
                ) {
                    Ok(wrapped) => {
                        let seq = wrapped.seal_seq;
                        session.last_seal_seq = seq;
                        session.latest_seal = Some(wrapped);
                        Ok(seq)
                    }
                    Err(err) => Err(err),
                }
            };
            match wrap_res {
                Ok(seq) => (true, Some(seq)),
                Err(err) => {
                    self.engage_latch(
                        workspace_id,
                        &slot,
                        format!("seal validation failed during revert: {}", err.error.message),
                        now_ns,
                        batch_log,
                    );
                    return Err(err);
                }
            }
        } else {
            let existing_seq = read_lock(&self.workspaces)
                .get(workspace_id)
                .and_then(|rt| rt.session.as_ref())
                .and_then(|s| s.latest_seal.as_ref().map(|w| w.seal_seq));
            (existing_seq.is_some(), existing_seq)
        };

        // Step 2: Authoritative wipe & zero-private-instance check.
        let online_private = count_online_private_instances(
            workspace_id,
            classifier,
            registry,
            now_ns,
            heartbeat_ttl_ns,
        );
        let verification = verify_wipe_and_workers(
            bound_dir.as_deref(),
            req.wipe_attestation.as_ref(),
            online_private,
            strict_session,
        );
        if let Err(reason) = verification {
            self.engage_latch(workspace_id, &slot, reason.clone(), now_ns, batch_log);
            return Err(ApiError::new(
                error_code::RESIDENCY_LATCH_TRIPPED,
                format!("revert latched workspace `{workspace_id}`: {reason}"),
            ));
        }

        // Step 3: Optionally advance private agent taint epochs before releasing external plane.
        if req.advance_private_epochs {
            let priv_agents = collect_private_agents_for_workspace(workspace_id, classifier, registry, now_ns, heartbeat_ttl_ns);
            if !priv_agents.is_empty() {
                advance_private_epochs_fn(priv_agents);
            }
        }

        // Step 4: Prune `known_external_instances` to live online external instances, disengage
        // latch, and return to `PublicActive` with incremented fence_seq under `persist_mutex`.
        let online_ext_now: Vec<PersistedExternalInstance> = registry
            .online_instances_in_workspace(workspace_id, now_ns, heartbeat_ttl_ns)
            .into_iter()
            .filter(|r| {
                classifier.resolve_agent_plane(&r.agent_id, workspace_id)
                    != EffectiveAgentPlane::Private
            })
            .map(|r| PersistedExternalInstance {
                agent_id: r.agent_id,
                instance_id: r.instance_id,
                last_seen_ns: r.last_seen_ns,
            })
            .collect();
        let final_fence = {
            let _persist_guard = lock_mutex(&self.persist_mutex);
            let (next_fence, bytes_public) = {
                let mut ws_guard = write_lock(&self.workspaces);
                let rt = ws_guard
                    .get_mut(workspace_id)
                    .expect("workspace exists during revert completion");
                let next_fence = rt
                    .persisted
                    .fence_seq
                    .max(revert_fence)
                    .saturating_add(1)
                    .max(1);
                rt.persisted.mode = WorkspacePlaneMode::PublicActive;
                rt.persisted.residency_latch = false;
                rt.persisted.latch_reason = None;
                rt.persisted.fence_seq = next_fence;
                rt.persisted.known_external_instances = online_ext_now;
                rt.persisted.updated_at_ns = now_ns;
                rt.late_external_deadlines.clear();
                slot.plane_epoch.fetch_add(1, Ordering::SeqCst);
                drop(ws_guard);
                let bytes = self
                    .encode_current_locked()
                    .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
                (next_fence, bytes)
            };
            batch_log
                .set_meta(META_PRIVATE_PLANE_STATE.to_string(), bytes_public)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            next_fence
        };
        slot.state_notify.notify_waiters();

        Ok(RevertPrivateResponse {
            workspace_id: workspace_id.to_string(),
            session_id: Some(req.session_id),
            mode: WorkspacePlaneMode::PublicActive,
            reverted: true,
            clean: true,
            sealed,
            residency_latch: false,
            fence_seq: final_fence,
            seal_seq,
        })
    }

    /// Re-verifies volume wiping and clears a residency latch (`AdminAuth` only).
    ///
    /// Refuses overriding an already bound `private_work_dir`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn sweep_private_async(
        &self,
        workspace_id: &str,
        req: SweepPrivateVolumeRequest,
        classifier: &WorldClassifier,
        registry: &AgentRegistry,
        batch_log: &BatchLog,
        heartbeat_ttl_ns: i64,
        now_ns: i64,
    ) -> Result<RevertPrivateResponse, ApiError> {
        let workspace_id = workspace_id.trim();
        let slot = self.slot_for(workspace_id);
        let _op_guard = Arc::clone(&slot.op_mutex).lock_owned().await;

        let req_norm_dir = match req.private_work_dir.as_deref() {
            Some(raw) => {
                let norm = normalize_and_verify_nofollow_dir(raw)
                    .map_err(|err| ApiError::new(error_code::INVALID_EVENT_PAYLOAD, err))?;
                let norm_str = norm.to_str().ok_or_else(|| {
                    ApiError::new(
                        error_code::INVALID_EVENT_PAYLOAD,
                        "private_work_dir is not valid UTF-8",
                    )
                })?;
                Some(norm_str.to_string())
            }
            None => None,
        };

        let (effective_dir, strict_session, prev_session_id) = {
            let ws_guard = read_lock(&self.workspaces);
            let Some(rt) = ws_guard.get(workspace_id) else {
                return Ok(RevertPrivateResponse {
                    workspace_id: workspace_id.to_string(),
                    session_id: None,
                    mode: WorkspacePlaneMode::PublicActive,
                    reverted: true,
                    clean: true,
                    sealed: false,
                    residency_latch: false,
                    fence_seq: 0,
                    seal_seq: None,
                });
            };
            let effective_dir = match (rt.persisted.private_work_dir.as_deref(), req_norm_dir.as_deref()) {
                (Some(bound), Some(given)) if bound != given => {
                    return Err(ApiError::new(
                        error_code::INVALID_EVENT_PAYLOAD,
                        format!(
                            "sweep cannot override bound private_work_dir `{bound}` with `{given}`"
                        ),
                    ));
                }
                (Some(bound), _) => Some(bound.to_string()),
                (None, Some(given)) => {
                    classifier
                        .validate_private_wipeable_dir(workspace_id, given)
                        .map_err(|err| ApiError::new(error_code::INVALID_EVENT_PAYLOAD, err))?;
                    Some(given.to_string())
                }
                (None, None) => None,
            };
            (
                effective_dir,
                rt.effective_strict_session(),
                rt.persisted.active_session_id.clone(),
            )
        };

        let online_private = count_online_private_instances(
            workspace_id,
            classifier,
            registry,
            now_ns,
            heartbeat_ttl_ns,
        );
        if let Err(reason) = verify_wipe_and_workers(
            effective_dir.as_deref(),
            req.wipe_attestation.as_ref(),
            online_private,
            strict_session,
        ) {
            self.engage_latch(workspace_id, &slot, reason.clone(), now_ns, batch_log);
            return Err(ApiError::new(
                error_code::RESIDENCY_LATCH_TRIPPED,
                format!("sweep failed for workspace `{workspace_id}`: {reason}"),
            ));
        }

        let online_ext_now: Vec<PersistedExternalInstance> = registry
            .online_instances_in_workspace(workspace_id, now_ns, heartbeat_ttl_ns)
            .into_iter()
            .filter(|r| {
                classifier.resolve_agent_plane(&r.agent_id, workspace_id)
                    != EffectiveAgentPlane::Private
            })
            .map(|r| PersistedExternalInstance {
                agent_id: r.agent_id,
                instance_id: r.instance_id,
                last_seen_ns: r.last_seen_ns,
            })
            .collect();
        let (final_fence, remaining_session_id) = {
            let _persist_guard = lock_mutex(&self.persist_mutex);
            let (next_fence, remaining_session, bytes_clean) = {
                let mut ws_guard = write_lock(&self.workspaces);
                let rt = ws_guard
                    .get_mut(workspace_id)
                    .expect("workspace exists during sweep");
                let next_fence = rt.persisted.fence_seq.saturating_add(1).max(1);
                rt.persisted.mode = WorkspacePlaneMode::PublicActive;
                rt.persisted.residency_latch = false;
                rt.persisted.latch_reason = None;
                rt.persisted.fence_seq = next_fence;
                rt.persisted.known_external_instances = online_ext_now;
                rt.persisted.updated_at_ns = now_ns;
                rt.late_external_deadlines.clear();
                // Clear orphaned session reference and drop any stale in-memory session key.
                if rt.persisted.session_key_orphaned || rt.session.is_none() {
                    rt.persisted.active_session_id = None;
                    rt.persisted.session_key_orphaned = false;
                    rt.persisted.private_work_dir = None;
                    rt.session = None;
                }
                let remaining_session = rt.persisted.active_session_id.clone().or(prev_session_id);
                slot.plane_epoch.fetch_add(1, Ordering::SeqCst);
                drop(ws_guard);
                let bytes = self
                    .encode_current_locked()
                    .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
                (next_fence, remaining_session, bytes)
            };
            batch_log
                .set_meta(META_PRIVATE_PLANE_STATE.to_string(), bytes_clean)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            (next_fence, remaining_session)
        };
        slot.state_notify.notify_waiters();

        Ok(RevertPrivateResponse {
            workspace_id: workspace_id.to_string(),
            session_id: remaining_session_id,
            mode: WorkspacePlaneMode::PublicActive,
            reverted: true,
            clean: true,
            sealed: false,
            residency_latch: false,
            fence_seq: final_fence,
            seal_seq: None,
        })
    }

    /// Closes a private session and drops/zeroizes the in-memory `ZeroizingKey256` session key.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn close_private_async(
        &self,
        workspace_id: &str,
        req: ClosePrivateSessionRequest,
        classifier: &WorldClassifier,
        registry: &AgentRegistry,
        batch_log: &BatchLog,
        heartbeat_ttl_ns: i64,
        now_ns: i64,
    ) -> Result<ClosePrivateSessionResponse, ApiError> {
        let workspace_id = workspace_id.trim();
        let slot = self.slot_for(workspace_id);
        let _op_guard = Arc::clone(&slot.op_mutex).lock_owned().await;

        let (mode, latched, bound_dir, strict_session) = {
            let ws_guard = read_lock(&self.workspaces);
            let Some(rt) = ws_guard.get(workspace_id) else {
                return Err(ApiError::new(
                    error_code::NOT_FOUND,
                    format!("workspace `{workspace_id}` has no private session"),
                ));
            };
            let matches_id = rt.persisted.active_session_id.as_deref() == Some(req.session_id.as_str())
                || rt.session.as_ref().is_some_and(|s| s.session_id == req.session_id);
            if !matches_id {
                return Err(ApiError::new(
                    error_code::PRIVATE_SESSION_ACTIVE,
                    format!("session_id `{}` does not match workspace `{workspace_id}`", req.session_id),
                ));
            }
            (
                rt.persisted.mode,
                rt.persisted.residency_latch,
                rt.persisted.private_work_dir.clone(),
                rt.effective_strict_session(),
            )
        };

        if (mode != WorkspacePlaneMode::PublicActive || latched) && !req.force_wipe {
            return Err(ApiError::new(
                error_code::PRIVATE_SESSION_ACTIVE,
                format!(
                    "workspace `{workspace_id}` is in `{mode:?}` (latched={latched}); revert cleanly or pass force_wipe=true"
                ),
            ));
        }

        if req.force_wipe {
            let online_private = count_online_private_instances(
                workspace_id,
                classifier,
                registry,
                now_ns,
                heartbeat_ttl_ns,
            );
            if let Some(ref dir) = bound_dir {
                match wipe_and_verify_directory(Path::new(dir)) {
                    Ok(report) if report.remaining_entries == 0 && online_private == 0 => {}
                    Ok(report) => {
                        let reason = format_wipe_failure(
                            report.remaining_entries,
                            online_private,
                            strict_session,
                        );
                        self.engage_latch(workspace_id, &slot, reason.clone(), now_ns, batch_log);
                        return Err(ApiError::new(
                            error_code::RESIDENCY_LATCH_TRIPPED,
                            format!("force_wipe latched workspace `{workspace_id}`: {reason}"),
                        ));
                    }
                    Err(err) => {
                        let reason = format!("directory wipe failed: {err}");
                        self.engage_latch(workspace_id, &slot, reason.clone(), now_ns, batch_log);
                        return Err(ApiError::new(
                            error_code::RESIDENCY_LATCH_TRIPPED,
                            format!("force_wipe latched workspace `{workspace_id}`: {reason}"),
                        ));
                    }
                }
            } else if mode != WorkspacePlaneMode::PublicActive || latched {
                return Err(ApiError::new(
                    error_code::RESIDENCY_LATCH_TRIPPED,
                    format!(
                        "force_wipe cannot clear non-public or latched workspace `{workspace_id}` without a bound host private_work_dir; call /private/sweep with wipe_attestation first"
                    ),
                ));
            } else if online_private > 0 {
                let reason = format!(
                    "{online_private} private worker instance(s) still online during force_wipe"
                );
                self.engage_latch(workspace_id, &slot, reason.clone(), now_ns, batch_log);
                return Err(ApiError::new(
                    error_code::RESIDENCY_LATCH_TRIPPED,
                    format!("force_wipe latched workspace `{workspace_id}`: {reason}"),
                ));
            }
        }

        let online_ext_now: Vec<PersistedExternalInstance> = registry
            .online_instances_in_workspace(workspace_id, now_ns, heartbeat_ttl_ns)
            .into_iter()
            .filter(|r| {
                classifier.resolve_agent_plane(&r.agent_id, workspace_id)
                    != EffectiveAgentPlane::Private
            })
            .map(|r| PersistedExternalInstance {
                agent_id: r.agent_id,
                instance_id: r.instance_id,
                last_seen_ns: r.last_seen_ns,
            })
            .collect();
        let key_zeroized = {
            let _persist_guard = lock_mutex(&self.persist_mutex);
            let (had_key, bytes_closed) = {
                let mut ws_guard = write_lock(&self.workspaces);
                let rt = ws_guard
                    .get_mut(workspace_id)
                    .expect("workspace exists during close");
                let had_key = rt.session.take().is_some(); // Drops `ZeroizingKey256` in place.
                rt.persisted.mode = WorkspacePlaneMode::PublicActive;
                rt.persisted.residency_latch = false;
                rt.persisted.latch_reason = None;
                rt.persisted.active_session_id = None;
                rt.persisted.session_key_orphaned = false;
                rt.persisted.private_work_dir = None;
                rt.persisted.known_external_instances = online_ext_now;
                rt.persisted.fence_seq = rt.persisted.fence_seq.saturating_add(1).max(1);
                rt.persisted.updated_at_ns = now_ns;
                rt.late_external_deadlines.clear();
                slot.plane_epoch.fetch_add(1, Ordering::SeqCst);
                drop(ws_guard);
                let bytes = self
                    .encode_current_locked()
                    .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
                (had_key, bytes)
            };
            batch_log
                .set_meta(META_PRIVATE_PLANE_STATE.to_string(), bytes_closed)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            had_key
        };
        slot.state_notify.notify_waiters();

        Ok(ClosePrivateSessionResponse {
            workspace_id: workspace_id.to_string(),
            session_id: req.session_id,
            closed: true,
            session_key_zeroized: key_zeroized,
            mode: WorkspacePlaneMode::PublicActive,
            residency_latch: false,
        })
    }

    fn engage_latch(
        &self,
        workspace_id: &str,
        slot: &WorkspaceRuntimeSlot,
        reason: String,
        now_ns: i64,
        batch_log: &BatchLog,
    ) {
        let _persist_guard = lock_mutex(&self.persist_mutex);
        let bytes = {
            let mut ws_guard = write_lock(&self.workspaces);
            if let Some(rt) = ws_guard.get_mut(workspace_id) {
                rt.persisted.mode = WorkspacePlaneMode::ResidencyLatched;
                rt.persisted.residency_latch = true;
                rt.persisted.latch_reason = Some(reason);
                rt.persisted.fence_seq = rt.persisted.fence_seq.saturating_add(1).max(1);
                rt.persisted.updated_at_ns = now_ns;
                slot.plane_epoch.fetch_add(1, Ordering::SeqCst);
            }
            drop(ws_guard);
            self.encode_current_locked().ok()
        };
        if let Some(b) = bytes {
            let _ = batch_log.set_meta(META_PRIVATE_PLANE_STATE.to_string(), b);
        }
        slot.state_notify.notify_waiters();
    }

    fn encode_store(
        workspaces: BTreeMap<String, PersistedWorkspacePlaneState>,
        residency_violations: BTreeMap<String, ResidencyViolationEntry>,
    ) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&PersistedPrivatePlaneStore {
            v: PRIVATE_PLANE_STORE_VERSION,
            workspaces,
            residency_violations,
        })
        .map_err(|err| format!("failed to serialize `{META_PRIVATE_PLANE_STATE}`: {err}"))
    }
}

fn wrap_submitted_seal(
    workspace_id: &str,
    session: &PrivateSession,
    seal: &SealSubmissionPayload,
    max_sealed_context_bytes: usize,
    now_ns: i64,
) -> Result<ServerWrappedSeal, ApiError> {
    let expected_seq = session.last_seal_seq.saturating_add(1);
    if seal.seal_seq != expected_seq {
        return Err(ApiError::new(
            error_code::SEAL_INTEGRITY_ERROR,
            format!(
                "seal_seq must be strictly monotonic: expected {expected_seq}, got {}",
                seal.seal_seq
            ),
        ));
    }

    let max_bytes = max_sealed_context_bytes.clamp(GCM_TAG_LEN + 1, DEFAULT_MAX_SEALED_CONTEXT_BYTES);
    let ciphertext = URL_SAFE_NO_PAD
        .decode(seal.ciphertext_b64.as_bytes())
        .map_err(|err| {
            ApiError::new(
                error_code::SEAL_INTEGRITY_ERROR,
                format!("invalid base64 ciphertext_b64: {err}"),
            )
        })?;
    if ciphertext.len() < GCM_TAG_LEN {
        return Err(ApiError::new(
            error_code::SEAL_INTEGRITY_ERROR,
            "sealed ciphertext is shorter than 16-byte AES-256-GCM tag",
        ));
    }
    if ciphertext.len() > max_bytes {
        return Err(ApiError::new(
            error_code::SEAL_INTEGRITY_ERROR,
            format!(
                "sealed ciphertext ({} bytes) exceeds max_sealed_context_bytes ({max_bytes})",
                ciphertext.len()
            ),
        ));
    }
    let computed_sha = sha256_hex(&ciphertext);
    if computed_sha != seal.ciphertext_sha256 {
        return Err(ApiError::new(
            error_code::SEAL_INTEGRITY_ERROR,
            "ciphertext_sha256 mismatch",
        ));
    }

    let nonce_bytes = URL_SAFE_NO_PAD
        .decode(seal.data_nonce_b64.as_bytes())
        .map_err(|err| {
            ApiError::new(
                error_code::SEAL_INTEGRITY_ERROR,
                format!("invalid base64 data_nonce_b64: {err}"),
            )
        })?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(ApiError::new(
            error_code::SEAL_INTEGRITY_ERROR,
            format!(
                "data_nonce_b64 must decode to {NONCE_LEN} bytes, got {}",
                nonce_bytes.len()
            ),
        ));
    }

    let data_key = ZeroizingKey256::from_b64_url_no_pad(&seal.data_key_b64).map_err(|err| {
        ApiError::new(
            error_code::SEAL_INTEGRITY_ERROR,
            format!("invalid data_key_b64: {err}"),
        )
    })?;
    let (wrap_nonce_b64, wrapped_data_key_b64) = wrap_data_key_aes256_gcm(
        &session.session_key,
        workspace_id,
        &session.session_id,
        seal.seal_seq,
        &seal.ciphertext_sha256,
        &data_key,
    )
    .map_err(|err| ApiError::new(error_code::SEAL_INTEGRITY_ERROR, err))?;
    drop(data_key);

    Ok(ServerWrappedSeal {
        session_id: session.session_id.clone(),
        seal_seq: seal.seal_seq,
        wrap_nonce_b64,
        wrapped_data_key_b64,
        data_nonce_b64: seal.data_nonce_b64.clone(),
        ciphertext_b64: seal.ciphertext_b64.clone(),
        ciphertext_sha256: seal.ciphertext_sha256.clone(),
        sealed_at_ns: now_ns,
    })
}

fn count_online_private_instances(
    workspace_id: &str,
    classifier: &WorldClassifier,
    registry: &AgentRegistry,
    now_ns: i64,
    heartbeat_ttl_ns: i64,
) -> usize {
    registry
        .online_instances_in_workspace(workspace_id, now_ns, heartbeat_ttl_ns)
        .into_iter()
        .filter(|r| {
            classifier.resolve_agent_plane(&r.agent_id, workspace_id)
                == EffectiveAgentPlane::Private
        })
        .count()
}

fn collect_private_agents_for_workspace(
    workspace_id: &str,
    classifier: &WorldClassifier,
    registry: &AgentRegistry,
    now_ns: i64,
    heartbeat_ttl_ns: i64,
) -> Vec<String> {
    let mut agents = BTreeSet::new();
    for rec in registry.snapshot() {
        if rec.group_id == workspace_id
            && classifier.resolve_agent_plane(&rec.agent_id, workspace_id)
                == EffectiveAgentPlane::Private
        {
            agents.insert(rec.agent_id);
        }
    }
    for inst in registry.online_instances_in_workspace(workspace_id, now_ns, heartbeat_ttl_ns) {
        if classifier.resolve_agent_plane(&inst.agent_id, workspace_id)
            == EffectiveAgentPlane::Private
        {
            agents.insert(inst.agent_id);
        }
    }
    agents.into_iter().collect()
}

fn format_wipe_failure(
    remaining_entries: usize,
    online_private: usize,
    strict_session: bool,
) -> String {
    let mut parts = Vec::new();
    if remaining_entries > 0 {
        if strict_session {
            parts.push("private working volume is not clean".to_string());
        } else {
            parts.push(format!(
                "private working volume has {remaining_entries} remaining entries"
            ));
        }
    }
    if online_private > 0 {
        parts.push(format!(
            "{online_private} private worker instance(s) still online"
        ));
    }
    parts.join("; ")
}

fn verify_wipe_and_workers(
    bound_dir: Option<&str>,
    client_att: Option<&WipeAttestation>,
    online_private: usize,
    strict_session: bool,
) -> Result<(), String> {
    if let Some(dir) = bound_dir {
        if let Some(att) = client_att
            && (!att.clean || att.remaining_entries > 0 || !att.private_workers_stopped)
        {
            return Err(format_wipe_failure(
                att.remaining_entries.max(usize::from(!att.clean)),
                online_private.max(usize::from(!att.private_workers_stopped)),
                strict_session,
            ));
        }
        let report = wipe_and_verify_directory(Path::new(dir))
            .map_err(|err| format!("server wipe failed: {err}"))?;
        if report.remaining_entries > 0 || online_private > 0 {
            return Err(format_wipe_failure(
                report.remaining_entries,
                online_private,
                strict_session,
            ));
        }
        return Ok(());
    }

    let Some(att) = client_att else {
        return Err("missing wipe_attestation for workspace without bound host volume".to_string());
    };
    if !att.clean || att.remaining_entries > 0 || !att.private_workers_stopped || online_private > 0
    {
        return Err(format_wipe_failure(
            att.remaining_entries.max(usize::from(!att.clean)),
            online_private.max(usize::from(!att.private_workers_stopped)),
            strict_session,
        ));
    }
    Ok(())
}

/// Helper used by `apply_bundle_update_locked_with_schema` to decide whether a staged registry
/// mutation touches global entries, the role graph, or any non-public/latched workspace.
pub(crate) fn registry_change_touches_non_public_workspaces(
    prev: &dbox_proto::RegistryConfig,
    next: &dbox_proto::RegistryConfig,
    non_public_ws: &BTreeSet<String>,
) -> bool {
    if non_public_ws.is_empty() {
        return false;
    }
    if prev.roles != next.roles {
        return true;
    }
    let prev_agents: BTreeMap<&str, &dbox_proto::AgentRegistryEntry> =
        prev.agents.iter().map(|a| (a.id.as_str(), a)).collect();
    let next_agents: BTreeMap<&str, &dbox_proto::AgentRegistryEntry> =
        next.agents.iter().map(|a| (a.id.as_str(), a)).collect();
    for (id, entry) in &prev_agents {
        if !next_agents.contains_key(id) && agent_touches_non_public(entry, non_public_ws) {
            return true;
        }
    }
    for (id, entry) in &next_agents {
        if !prev_agents.contains_key(id) && agent_touches_non_public(entry, non_public_ws) {
            return true;
        }
    }
    for (id, p_entry) in &prev_agents {
        if let Some(n_entry) = next_agents.get(id)
            && p_entry != n_entry
            && (agent_touches_non_public(p_entry, non_public_ws)
                || agent_touches_non_public(n_entry, non_public_ws))
        {
            return true;
        }
    }

    let prev_res: BTreeMap<&str, &dbox_proto::ResourceRegistryEntry> =
        prev.resources.iter().map(|r| (r.id.as_str(), r)).collect();
    let next_res: BTreeMap<&str, &dbox_proto::ResourceRegistryEntry> =
        next.resources.iter().map(|r| (r.id.as_str(), r)).collect();
    for (id, entry) in &prev_res {
        if !next_res.contains_key(id) && resource_touches_non_public(entry, non_public_ws) {
            return true;
        }
    }
    for (id, entry) in &next_res {
        if !prev_res.contains_key(id) && resource_touches_non_public(entry, non_public_ws) {
            return true;
        }
    }
    for (id, p_entry) in &prev_res {
        if let Some(n_entry) = next_res.get(id)
            && p_entry != n_entry
            && (resource_touches_non_public(p_entry, non_public_ws)
                || resource_touches_non_public(n_entry, non_public_ws))
        {
            return true;
        }
    }
    false
}

fn agent_touches_non_public(
    entry: &dbox_proto::AgentRegistryEntry,
    non_public_ws: &BTreeSet<String>,
) -> bool {
    if entry.workspace.is_none() && (entry.workspaces.is_empty() || !entry.roles.is_empty()) {
        return true;
    }
    if entry.id.contains('*') {
        return true;
    }
    if entry
        .workspace
        .as_deref()
        .is_some_and(|ws| non_public_ws.contains(ws))
    {
        return true;
    }
    entry.workspaces.keys().any(|ws| non_public_ws.contains(ws))
}

fn resource_touches_non_public(
    entry: &dbox_proto::ResourceRegistryEntry,
    non_public_ws: &BTreeSet<String>,
) -> bool {
    if entry.workspace.is_none() && entry.workspaces.is_empty() {
        return true;
    }
    if entry
        .workspace
        .as_deref()
        .is_some_and(|ws| non_public_ws.contains(ws))
    {
        return true;
    }
    entry.workspaces.iter().any(|ws| non_public_ws.contains(ws))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::RetentionConfig;
    use dbox_proto::{AgentRegistryEntry, RegistryConfig, ResourceRegistryEntry};
    use dogwood_local_engine::DurableLog;

    fn test_batch_log(dir: &tempfile::TempDir) -> Arc<BatchLog> {
        let path = dir.path().join("pp.redb");
        let log = Arc::new(DurableLog::open(&path).expect("open redb"));
        let recovered =
            crate::engine::recover_from_log_at(&log, Some(&path), 0, RetentionConfig::default())
                .expect("recover empty log");
        Arc::new(BatchLog::start(log, &recovered, 16).expect("start batch log"))
    }

    fn test_classifier(ws_id: &str) -> WorldClassifier {
        let reg = RegistryConfig {
            agents: vec![
                AgentRegistryEntry {
                    id: "pub-a".to_string(),
                    workspaces: BTreeMap::from([(ws_id.to_string(), Vec::new())]),
                    plane: Some(dbox_proto::AgentPlane::Public),
                    external_egress: Some(true),
                    ..Default::default()
                },
                AgentRegistryEntry {
                    id: "priv-a".to_string(),
                    workspaces: BTreeMap::from([(ws_id.to_string(), Vec::new())]),
                    plane: Some(dbox_proto::AgentPlane::Private),
                    external_egress: Some(false),
                    ..Default::default()
                },
            ],
            resources: vec![ResourceRegistryEntry {
                id: "secret-a".to_string(),
                enabled: true,
                matchers: vec![format!("fs:/srv/{ws_id}/**")],
                exclusive_private: true,
                workspace: Some(ws_id.to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        reg.compile().expect("compile test registry")
    }

    #[tokio::test]
    async fn commit_persist_failure_restores_prev_persisted_and_drops_new_session() {
        let dir = tempfile::tempdir().unwrap();
        let batch_log = test_batch_log(&dir);
        let mgr = PrivatePlaneManager::default();
        let cls = test_classifier("ws-1");
        let reg = AgentRegistry::default();

        // Fail specifically the commit `set_meta` write (staging is write #1, commit is write #2).
        batch_log.fail_meta_on_nth.store(2, Ordering::SeqCst);

        let err = mgr
            .enter_private_async(
                "ws-1",
                EnterPrivateRequest {
                    session_id: Some("sess-fail-commit".to_string()),
                    ..Default::default()
                },
                &cls,
                &reg,
                &batch_log,
                1_000,
                60_000_000_000,
                || 100,
            )
            .await
            .expect_err("commit persist failure must fail");
        assert_eq!(err.error.code, error_code::STORAGE_UNAVAILABLE);

        let ws_guard = read_lock(&mgr.workspaces);
        let rt = ws_guard.get("ws-1").unwrap();
        assert_eq!(rt.persisted.mode, WorkspacePlaneMode::PublicActive);
        assert!(rt.persisted.active_session_id.is_none());
        assert!(rt.persisted.private_work_dir.is_none());
        assert!(rt.session.is_none(), "newly allocated session must be dropped");
    }

    #[test]
    fn terminated_heartbeat_prunes_known_external_instances_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let batch_log = test_batch_log(&dir);
        let mgr = PrivatePlaneManager::default();
        {
            let mut ws_guard = write_lock(&mgr.workspaces);
            let mut persisted = PersistedWorkspacePlaneState::new_public("ws-1", 10);
            persisted.known_external_instances = vec![
                PersistedExternalInstance {
                    agent_id: "pub-a".to_string(),
                    instance_id: "inst-1".to_string(),
                    last_seen_ns: 10,
                },
                PersistedExternalInstance {
                    agent_id: "pub-a".to_string(),
                    instance_id: "inst-2".to_string(),
                    last_seen_ns: 10,
                },
            ];
            ws_guard.insert("ws-1".to_string(), WorkspacePlaneRuntime::from_persisted(persisted));
        }

        let _ = mgr.on_heartbeat_observed(
            "pub-a",
            "ws-1",
            "inst-1",
            EffectiveAgentPlane::Public,
            Some(AgentExecutionState::Terminated),
            None,
            20,
            true,
            &batch_log,
        );

        let raw = batch_log
            .log
            .get_meta(META_PRIVATE_PLANE_STATE)
            .unwrap()
            .expect("persisted state");
        let decoded: PersistedPrivatePlaneStore = serde_json::from_slice(&raw).unwrap();
        let remaining = &decoded.workspaces["ws-1"].known_external_instances;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].instance_id, "inst-2");
    }

    #[test]
    fn commit_clear_residency_violation_preserves_concurrent_entries() {
        let mgr = PrivatePlaneManager::default();
        {
            let mut rv = write_lock(&mgr.residency_violations);
            rv.insert(
                "agent-1".to_string(),
                ResidencyViolationEntry {
                    agent_id: "agent-1".to_string(),
                    workspace_id: "ws-1".to_string(),
                    reason: "late 1".to_string(),
                    violated_at_ns: 1,
                },
            );
        }

        let pg = mgr.lock_persist();
        let staged = mgr
            .stage_clear_residency_violation(&pg, "agent-1")
            .unwrap()
            .expect("staged removal");
        // Simulate another violation already present before commit.
        write_lock(&mgr.residency_violations).insert(
            "agent-2".to_string(),
            ResidencyViolationEntry {
                agent_id: "agent-2".to_string(),
                workspace_id: "ws-2".to_string(),
                reason: "late 2".to_string(),
                violated_at_ns: 2,
            },
        );
        mgr.commit_clear_residency_violation(&pg, staged);
        drop(pg);

        assert!(mgr.residency_violation("agent-1").is_none());
        assert!(mgr.residency_violation("agent-2").is_some());
    }

    #[test]
    fn agent_touches_non_public_catches_global_roles_with_workspace_map() {
        let mut reg1 = RegistryConfig::default();
        reg1.agents.push(AgentRegistryEntry {
            id: "global-role-agent".to_string(),
            roles: vec!["reader".to_string()],
            workspace: None,
            workspaces: BTreeMap::from([("ws-other".to_string(), vec!["extra".to_string()])]),
            ..Default::default()
        });
        let mut reg2 = reg1.clone();
        reg2.agents[0].roles.push("writer".to_string());
        let non_public = BTreeSet::from(["ws-private".to_string()]);
        assert!(registry_change_touches_non_public_workspaces(
            &reg1,
            &reg2,
            &non_public
        ));
    }

    #[tokio::test]
    async fn concurrent_multi_workspace_transitions_never_lose_persisted_state() {
        let dir = tempfile::tempdir().unwrap();
        let batch_log = test_batch_log(&dir);
        let mgr = Arc::new(PrivatePlaneManager::default());
        let cls1 = Arc::new(test_classifier("ws-1"));
        let cls2 = Arc::new(test_classifier("ws-2"));
        let reg = Arc::new(AgentRegistry::default());

        let m1 = Arc::clone(&mgr);
        let b1 = Arc::clone(&batch_log);
        let r1 = Arc::clone(&reg);
        let c1 = Arc::clone(&cls1);
        let t1 = tokio::spawn(async move {
            m1.enter_private_async(
                "ws-1",
                EnterPrivateRequest {
                    session_id: Some("s1".to_string()),
                    ..Default::default()
                },
                &c1,
                &r1,
                &b1,
                1_000,
                60_000_000_000,
                || 100,
            )
            .await
            .unwrap();
        });

        let m2 = Arc::clone(&mgr);
        let b2 = Arc::clone(&batch_log);
        let r2 = Arc::clone(&reg);
        let c2 = Arc::clone(&cls2);
        let t2 = tokio::spawn(async move {
            m2.enter_private_async(
                "ws-2",
                EnterPrivateRequest {
                    session_id: Some("s2".to_string()),
                    ..Default::default()
                },
                &c2,
                &r2,
                &b2,
                1_000,
                60_000_000_000,
                || 100,
            )
            .await
            .unwrap();
        });

        t1.await.unwrap();
        t2.await.unwrap();

        let raw = batch_log
            .log
            .get_meta(META_PRIVATE_PLANE_STATE)
            .unwrap()
            .expect("persisted store");
        let decoded: PersistedPrivatePlaneStore = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            decoded.workspaces.get("ws-1").map(|w| w.mode),
            Some(WorkspacePlaneMode::PrivateActive)
        );
        assert_eq!(
            decoded.workspaces.get("ws-2").map(|w| w.mode),
            Some(WorkspacePlaneMode::PrivateActive)
        );
    }
}
