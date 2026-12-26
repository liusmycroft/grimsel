//! Multi-workspace agent asset registry, heartbeat liveness tracking, persistent quarantine state,
//! dynamic Agent Keys (SHA-256 hashed at rest), and unified
//! Security Model Bundle version history.

use std::collections::{BTreeMap, HashMap};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use dbox_proto::{
    AgentExecutionState, ApiError, CreateKeyRequest, CreateKeyResponse, CreateTokenRequest,
    CreateTokenResponse, DEFAULT_GROUP_ID, HeartbeatRequest, HeartbeatResponse, KeyInfo,
    ListKeysResponse, ListTokensResponse, NodeIdentity, PolicyHistoryResponse,
    PolicyHistorySummary, PolicyHistoryVersionResponse, RegistryConfig, RevokeKeyResponse,
    RevokeTokenResponse, TokenInfo, error_code, random_nonce_hex, sha256_hex,
};
use serde::{Deserialize, Serialize};

use crate::NANOS_PER_SEC;
use crate::engine::{BatchLog, META_DYNAMIC_TOKENS, META_QUARANTINED_AGENTS};
use crate::layered::PersistedPolicyDocument;

/// Canonical wire prefix prepended to newly minted dynamic Agent Key plaintext secrets.
pub(crate) const AGENT_KEY_PREFIX: &str = concat!("grk", "_agt_");

const QUARANTINE_STORE_VERSION: u8 = 1;
const DYNAMIC_TOKEN_STORE_VERSION: u8 = 1;
const POLICY_HISTORY_VERSION: u8 = 1;

fn read_lock<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|err| err.into_inner())
}

fn write_lock<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|err| err.into_inner())
}

fn validate_non_empty_id(value: &str, field: &str) -> Result<String, ApiError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("{field} must be non-empty without whitespace or control characters"),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_workspace_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_GROUP_ID.to_string());
    }
    validate_non_empty_id(trimmed, "workspace_id")
}

// ---------------------------------------------------------------------------
// Multi-Workspace Agent Asset Registry & Heartbeat
// ---------------------------------------------------------------------------

/// Runtime metadata aggregated per `(agent_id, workspace_id)` membership for `/v1/agents`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentRecord {
    pub(crate) agent_id: String,
    pub(crate) group_id: String,
    pub(crate) instance_id: Option<String>,
    pub(crate) mode: String,
    pub(crate) host: Option<String>,
    pub(crate) pid: Option<u32>,
    pub(crate) conversation_id: Option<String>,
    pub(crate) workload: Option<String>,
    pub(crate) labels: BTreeMap<String, String>,
    pub(crate) first_seen_ns: i64,
    pub(crate) last_seen_ns: i64,
    pub(crate) policy_generation: u64,
    pub(crate) execution_state: Option<AgentExecutionState>,
    pub(crate) force_offline: bool,
}

/// Active heartbeat-registered instance keyed by `(agent_id, workspace_id, instance_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeartbeatInstanceRecord {
    pub(crate) agent_id: String,
    pub(crate) group_id: String,
    pub(crate) instance_id: String,
    pub(crate) mode: String,
    pub(crate) host: Option<String>,
    pub(crate) pid: Option<u32>,
    pub(crate) conversation_id: Option<String>,
    pub(crate) workload: Option<String>,
    pub(crate) labels: BTreeMap<String, String>,
    pub(crate) first_seen_ns: i64,
    pub(crate) last_seen_ns: i64,
    pub(crate) policy_generation: u64,
    pub(crate) execution_state: Option<AgentExecutionState>,
    pub(crate) acked_fence_seq: Option<u64>,
}

/// Passive observation metadata updated solely by `/v1/decide`, `/v1/record`, or terminal cleanup.
/// Never participates in active heartbeat suspend/revert barriers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PassiveObservationRecord {
    pub(crate) agent_id: String,
    pub(crate) group_id: String,
    pub(crate) first_seen_ns: i64,
    pub(crate) last_seen_ns: i64,
    pub(crate) policy_generation: u64,
    pub(crate) last_execution_state: Option<AgentExecutionState>,
    pub(crate) terminated_only: bool,
}

/// Return value emitted by [`AgentRegistry::record_heartbeat`] strictly after releasing its lock.
#[derive(Debug, Clone)]
pub(crate) struct HeartbeatRecordOutcome {
    pub(crate) response: HeartbeatResponse,
    pub(crate) agent_id: String,
    pub(crate) workspace_id: String,
    pub(crate) instance_id: String,
    pub(crate) execution_state: Option<AgentExecutionState>,
    pub(crate) acked_fence_seq: Option<u64>,
    pub(crate) server_ts_ns: i64,
}

#[derive(Default)]
struct AgentRegistryInner {
    heartbeat_instances: HashMap<(String, String, String), HeartbeatInstanceRecord>,
    passive_observations: HashMap<(String, String), PassiveObservationRecord>,
}

/// In-memory multi-workspace registry physically separating active heartbeat instances
/// (`(agent_id, workspace_id, instance_id)`) from passive traffic observations
/// (`(agent_id, workspace_id)`).
#[derive(Default)]
pub(crate) struct AgentRegistry {
    agents: RwLock<AgentRegistryInner>,
}

impl AgentRegistry {
    /// Records an explicit node heartbeat from `POST /v1/agents/heartbeat`.
    ///
    /// Releases the `agents` write lock before returning so callers can invoke
    /// `PrivatePlaneManager` without violating the global acyclic lock order.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_heartbeat(
        &self,
        req: HeartbeatRequest,
        bound: Option<&NodeIdentity>,
        server_ts_ns: i64,
        current_generation: u64,
        require_grimsel_box: bool,
    ) -> Result<HeartbeatRecordOutcome, ApiError> {
        let agent_id = validate_non_empty_id(&req.agent_id, "agent_id")?;
        let workspace_id = normalize_workspace_id(&req.group_id)?;
        if let Some(expected) = bound
            && (agent_id != expected.agent_id || workspace_id != expected.group_id)
        {
            return Err(ApiError::new(
                error_code::FORBIDDEN,
                format!(
                    "agent key for `{}@{}` cannot send heartbeat for `{agent_id}@{workspace_id}`",
                    expected.agent_id, expected.group_id
                ),
            ));
        }

        let mode_trimmed = req.mode.trim().to_string();
        let raw_instance_id = req
            .instance_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if require_grimsel_box && (mode_trimmed != "grimsel-box" || raw_instance_id.is_none()) {
            return Err(ApiError::new(
                error_code::RESIDENCY_GATE_BLOCKED,
                "external agent in governed workspace requires mode \"grimsel-box\" and non-empty instance_id",
            ));
        }

        let instance_id =
            raw_instance_id.unwrap_or_else(|| format!("hb-pid-{}", req.pid.unwrap_or(0)));
        let policy_generation = req.policy_generation.unwrap_or(current_generation);
        let execution_state = req.execution_state;
        let acked_fence_seq = req.acked_fence_seq;

        let mut inner = write_lock(&self.agents);
        if execution_state == Some(AgentExecutionState::Terminated) {
            inner
                .heartbeat_instances
                .remove(&(agent_id.clone(), workspace_id.clone(), instance_id.clone()));
            let has_other_live_instance = inner
                .heartbeat_instances
                .keys()
                .any(|(a, w, _)| a == &agent_id && w == &workspace_id);
            inner
                .passive_observations
                .entry((agent_id.clone(), workspace_id.clone()))
                .and_modify(|obs| {
                    obs.last_seen_ns = obs.last_seen_ns.max(server_ts_ns);
                    obs.policy_generation = policy_generation;
                    obs.last_execution_state = Some(AgentExecutionState::Terminated);
                    obs.terminated_only = !has_other_live_instance;
                })
                .or_insert_with(|| PassiveObservationRecord {
                    agent_id: agent_id.clone(),
                    group_id: workspace_id.clone(),
                    first_seen_ns: server_ts_ns,
                    last_seen_ns: server_ts_ns,
                    policy_generation,
                    last_execution_state: Some(AgentExecutionState::Terminated),
                    terminated_only: !has_other_live_instance,
                });
        } else {
            let mode_effective = if mode_trimmed.is_empty() {
                "unknown".to_string()
            } else {
                mode_trimmed
            };
            inner
                .heartbeat_instances
                .entry((agent_id.clone(), workspace_id.clone(), instance_id.clone()))
                .and_modify(|rec| {
                    rec.mode = mode_effective.clone();
                    if req.host.is_some() {
                        rec.host = req.host.clone();
                    }
                    if req.pid.is_some() {
                        rec.pid = req.pid;
                    }
                    if req.conversation_id.is_some() {
                        rec.conversation_id = req.conversation_id.clone();
                    }
                    if req.workload.is_some() {
                        rec.workload = req.workload.clone();
                    }
                    if !req.labels.is_empty() {
                        rec.labels = req.labels.clone();
                    }
                    rec.last_seen_ns = rec.last_seen_ns.max(server_ts_ns);
                    rec.policy_generation = policy_generation;
                    if execution_state.is_some() {
                        rec.execution_state = execution_state;
                    }
                    if acked_fence_seq.is_some() {
                        rec.acked_fence_seq = acked_fence_seq;
                    }
                })
                .or_insert_with(|| HeartbeatInstanceRecord {
                    agent_id: agent_id.clone(),
                    group_id: workspace_id.clone(),
                    instance_id: instance_id.clone(),
                    mode: mode_effective,
                    host: req.host,
                    pid: req.pid,
                    conversation_id: req.conversation_id,
                    workload: req.workload,
                    labels: req.labels,
                    first_seen_ns: server_ts_ns,
                    last_seen_ns: server_ts_ns,
                    policy_generation,
                    execution_state,
                    acked_fence_seq,
                });
            inner
                .passive_observations
                .entry((agent_id.clone(), workspace_id.clone()))
                .and_modify(|obs| {
                    obs.last_seen_ns = obs.last_seen_ns.max(server_ts_ns);
                    obs.policy_generation = policy_generation;
                    obs.terminated_only = false;
                    if execution_state.is_some() {
                        obs.last_execution_state = execution_state;
                    }
                })
                .or_insert_with(|| PassiveObservationRecord {
                    agent_id: agent_id.clone(),
                    group_id: workspace_id.clone(),
                    first_seen_ns: server_ts_ns,
                    last_seen_ns: server_ts_ns,
                    policy_generation,
                    last_execution_state: execution_state,
                    terminated_only: false,
                });
        }
        drop(inner);

        Ok(HeartbeatRecordOutcome {
            response: HeartbeatResponse {
                ok: true,
                server_ts_ns,
                current_generation,
                control: None,
            },
            agent_id,
            workspace_id,
            instance_id,
            execution_state,
            acked_fence_seq,
            server_ts_ns,
        })
    }

    /// Passively discovers or refreshes an `(agent_id, workspace_id)` membership observed on
    /// `/v1/decide` or `/v1/record`. Never inserts into `heartbeat_instances`.
    pub(crate) fn touch_passive(
        &self,
        agent_id: &str,
        workspace_id: &str,
        ts_ns: i64,
        policy_generation: u64,
    ) {
        let mut inner = write_lock(&self.agents);
        inner
            .passive_observations
            .entry((agent_id.to_string(), workspace_id.to_string()))
            .and_modify(|rec| {
                rec.last_seen_ns = rec.last_seen_ns.max(ts_ns);
                rec.policy_generation = policy_generation;
            })
            .or_insert_with(|| PassiveObservationRecord {
                agent_id: agent_id.to_string(),
                group_id: workspace_id.to_string(),
                first_seen_ns: ts_ns,
                last_seen_ns: ts_ns,
                policy_generation,
                last_execution_state: None,
                terminated_only: false,
            });
    }

    /// Restores a previously persisted external `grimsel-box` heartbeat instance after restart
    /// with unconfirmed execution state and fence sequence.
    pub(crate) fn seed_recovered_external_instance(
        &self,
        agent_id: &str,
        workspace_id: &str,
        instance_id: &str,
        last_seen_ns: i64,
        policy_generation: u64,
    ) {
        let mut inner = write_lock(&self.agents);
        inner
            .heartbeat_instances
            .entry((
                agent_id.to_string(),
                workspace_id.to_string(),
                instance_id.to_string(),
            ))
            .or_insert_with(|| HeartbeatInstanceRecord {
                agent_id: agent_id.to_string(),
                group_id: workspace_id.to_string(),
                instance_id: instance_id.to_string(),
                mode: "grimsel-box".to_string(),
                host: None,
                pid: None,
                conversation_id: None,
                workload: None,
                labels: BTreeMap::new(),
                first_seen_ns: last_seen_ns,
                last_seen_ns,
                policy_generation,
                execution_state: None,
                acked_fence_seq: None,
            });
    }

    /// Returns `true` when `(agent_id, workspace_id)` has at least one online `grimsel-box`
    /// heartbeat instance.
    pub(crate) fn has_active_grimsel_box_heartbeat(
        &self,
        agent_id: &str,
        workspace_id: &str,
        now_ns: i64,
        heartbeat_ttl_ns: i64,
    ) -> bool {
        let inner = read_lock(&self.agents);
        inner.heartbeat_instances.values().any(|rec| {
            rec.agent_id == agent_id
                && rec.group_id == workspace_id
                && rec.mode == "grimsel-box"
                && Self::is_online(rec.last_seen_ns, now_ns, heartbeat_ttl_ns)
        })
    }

    /// Returns all online heartbeat instances belonging to `workspace_id`.
    pub(crate) fn online_instances_in_workspace(
        &self,
        workspace_id: &str,
        now_ns: i64,
        heartbeat_ttl_ns: i64,
    ) -> Vec<HeartbeatInstanceRecord> {
        let inner = read_lock(&self.agents);
        inner
            .heartbeat_instances
            .values()
            .filter(|rec| {
                rec.group_id == workspace_id
                    && Self::is_online(rec.last_seen_ns, now_ns, heartbeat_ttl_ns)
            })
            .cloned()
            .collect()
    }

    /// Returns a cloned aggregated snapshot of all known `(agent_id, workspace_id)` records.
    pub(crate) fn snapshot(&self) -> Vec<AgentRecord> {
        let inner = read_lock(&self.agents);
        let mut by_key: HashMap<(String, String), AgentRecord> = HashMap::new();

        for obs in inner.passive_observations.values() {
            by_key.insert(
                (obs.agent_id.clone(), obs.group_id.clone()),
                AgentRecord {
                    agent_id: obs.agent_id.clone(),
                    group_id: obs.group_id.clone(),
                    instance_id: None,
                    mode: "unknown".to_string(),
                    host: None,
                    pid: None,
                    conversation_id: None,
                    workload: None,
                    labels: BTreeMap::new(),
                    first_seen_ns: obs.first_seen_ns,
                    last_seen_ns: obs.last_seen_ns,
                    policy_generation: obs.policy_generation,
                    execution_state: obs.last_execution_state,
                    force_offline: obs.terminated_only,
                },
            );
        }

        // Overlay active heartbeat instances (preferring the newest instance per agent/workspace).
        let mut hb_records: Vec<&HeartbeatInstanceRecord> =
            inner.heartbeat_instances.values().collect();
        hb_records.sort_by_key(|r| (r.last_seen_ns, &r.instance_id));
        for hb in hb_records {
            let key = (hb.agent_id.clone(), hb.group_id.clone());
            by_key
                .entry(key)
                .and_modify(|rec| {
                    rec.instance_id = Some(hb.instance_id.clone());
                    rec.mode = hb.mode.clone();
                    rec.host = hb.host.clone();
                    rec.pid = hb.pid;
                    rec.conversation_id = hb.conversation_id.clone();
                    rec.workload = hb.workload.clone();
                    rec.labels = hb.labels.clone();
                    rec.first_seen_ns = rec.first_seen_ns.min(hb.first_seen_ns);
                    rec.last_seen_ns = rec.last_seen_ns.max(hb.last_seen_ns);
                    rec.policy_generation = hb.policy_generation;
                    rec.execution_state = hb.execution_state;
                    rec.force_offline = false;
                })
                .or_insert_with(|| AgentRecord {
                    agent_id: hb.agent_id.clone(),
                    group_id: hb.group_id.clone(),
                    instance_id: Some(hb.instance_id.clone()),
                    mode: hb.mode.clone(),
                    host: hb.host.clone(),
                    pid: hb.pid,
                    conversation_id: hb.conversation_id.clone(),
                    workload: hb.workload.clone(),
                    labels: hb.labels.clone(),
                    first_seen_ns: hb.first_seen_ns,
                    last_seen_ns: hb.last_seen_ns,
                    policy_generation: hb.policy_generation,
                    execution_state: hb.execution_state,
                    force_offline: false,
                });
        }

        by_key.into_values().collect()
    }

    /// Returns whether a record with `last_seen_ns` is online under `heartbeat_ttl_ns`.
    pub(crate) fn is_online(last_seen_ns: i64, now_ns: i64, heartbeat_ttl_ns: i64) -> bool {
        now_ns.saturating_sub(last_seen_ns) <= heartbeat_ttl_ns
    }
}

// ---------------------------------------------------------------------------
// Persistent Admin Quarantine Store
// ---------------------------------------------------------------------------

/// Persisted manual quarantine entry for an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct QuarantineEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    pub(crate) quarantined_at_ns: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedQuarantineStore {
    v: u8,
    #[serde(default)]
    entries: BTreeMap<String, QuarantineEntry>,
}

pub(crate) type StagedQuarantine = (BTreeMap<String, QuarantineEntry>, Vec<u8>);

/// Durable store of explicitly quarantined agents (works with or without delegation enabled).
#[derive(Default)]
pub(crate) struct QuarantineStore {
    entries: RwLock<BTreeMap<String, QuarantineEntry>>,
}

impl QuarantineStore {
    pub(crate) fn from_persisted(bytes: Option<Vec<u8>>) -> Result<Self, String> {
        let Some(raw) = bytes else {
            return Ok(Self::default());
        };
        if raw.is_empty() {
            return Err(format!(
                "corrupt `{META_QUARANTINED_AGENTS}` metadata: empty payload"
            ));
        }
        let persisted: PersistedQuarantineStore = serde_json::from_slice(&raw)
            .map_err(|err| format!("corrupt `{META_QUARANTINED_AGENTS}` metadata: {err}"))?;
        if persisted.v != QUARANTINE_STORE_VERSION {
            return Err(format!(
                "unsupported `{META_QUARANTINED_AGENTS}` version {} (expected {QUARANTINE_STORE_VERSION})",
                persisted.v
            ));
        }
        Ok(Self {
            entries: RwLock::new(persisted.entries),
        })
    }

    pub(crate) fn is_quarantined(&self, agent_id: &str) -> bool {
        read_lock(&self.entries).contains_key(agent_id)
    }

    pub(crate) fn quarantined_agents(&self) -> std::collections::BTreeSet<String> {
        read_lock(&self.entries).keys().cloned().collect()
    }

    pub(crate) fn entry(&self, agent_id: &str) -> Option<QuarantineEntry> {
        read_lock(&self.entries).get(agent_id).cloned()
    }

    pub(crate) fn reason(&self, agent_id: &str) -> Option<String> {
        read_lock(&self.entries)
            .get(agent_id)
            .and_then(|e| e.reason.clone())
    }

    pub(crate) fn stage_insert(
        &self,
        agent_id: &str,
        reason: Option<String>,
        now_ns: i64,
    ) -> Result<(BTreeMap<String, QuarantineEntry>, Vec<u8>), String> {
        let mut next = read_lock(&self.entries).clone();
        next.insert(
            agent_id.to_string(),
            QuarantineEntry {
                reason,
                quarantined_at_ns: now_ns,
            },
        );
        let bytes = Self::serialize(&next)?;
        Ok((next, bytes))
    }

    pub(crate) fn stage_remove(&self, agent_id: &str) -> Result<Option<StagedQuarantine>, String> {
        let current = read_lock(&self.entries);
        if !current.contains_key(agent_id) {
            return Ok(None);
        }
        let mut next = current.clone();
        drop(current);
        next.remove(agent_id);
        let bytes = Self::serialize(&next)?;
        Ok(Some((next, bytes)))
    }

    pub(crate) fn commit(&self, next: BTreeMap<String, QuarantineEntry>) {
        *write_lock(&self.entries) = next;
    }

    fn serialize(entries: &BTreeMap<String, QuarantineEntry>) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&PersistedQuarantineStore {
            v: QUARANTINE_STORE_VERSION,
            entries: entries.clone(),
        })
        .map_err(|err| format!("failed to serialize `{META_QUARANTINED_AGENTS}`: {err}"))
    }
}

// ---------------------------------------------------------------------------
// Dynamic Agent Key Store (SHA-256 hashed at rest; /v1/keys + /v1/tokens compat)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedDynamicToken {
    token_id: String,
    token_sha256: String,
    agent_id: String,
    group_id: String,
    ambient: bool,
    created_at_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at_ns: Option<i64>,
    #[serde(default)]
    revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedDynamicTokenStore {
    v: u8,
    #[serde(default)]
    tokens: Vec<PersistedDynamicToken>,
}

#[derive(Default)]
struct DynamicTokenState {
    tokens: Vec<PersistedDynamicToken>,
    by_hash: HashMap<String, usize>,
    by_id: HashMap<String, usize>,
}

impl DynamicTokenState {
    fn from_tokens(tokens: Vec<PersistedDynamicToken>) -> Self {
        let mut by_hash = HashMap::with_capacity(tokens.len());
        let mut by_id = HashMap::with_capacity(tokens.len());
        for (idx, tok) in tokens.iter().enumerate() {
            by_hash.insert(tok.token_sha256.clone(), idx);
            by_id.insert(tok.token_id.clone(), idx);
        }
        Self {
            tokens,
            by_hash,
            by_id,
        }
    }
}

/// Result of authenticating a Bearer secret against the dynamic Agent Key store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DynamicTokenAuth {
    /// Bearer secret does not match any dynamically issued Agent Key.
    NotFound,
    /// Bearer secret matched an active, unexpired Agent Key.
    Valid {
        identity: NodeIdentity,
        require_delegation: bool,
        roles: Vec<String>,
    },
    /// Bearer secret matched a revoked or expired Agent Key.
    RevokedOrExpired(&'static str),
}

/// Durable store of dynamically issued Agent Keys, persisting only SHA-256 digests in `META`.
#[derive(Default)]
pub(crate) struct DynamicTokenStore {
    state: RwLock<DynamicTokenState>,
}

impl DynamicTokenStore {
    pub(crate) fn from_persisted(bytes: Option<Vec<u8>>) -> Result<Self, String> {
        let Some(raw) = bytes else {
            return Ok(Self::default());
        };
        if raw.is_empty() {
            return Err(format!(
                "corrupt `{META_DYNAMIC_TOKENS}` metadata: empty payload"
            ));
        }
        let persisted: PersistedDynamicTokenStore = serde_json::from_slice(&raw)
            .map_err(|err| format!("corrupt `{META_DYNAMIC_TOKENS}` metadata: {err}"))?;
        if persisted.v != DYNAMIC_TOKEN_STORE_VERSION {
            return Err(format!(
                "unsupported `{META_DYNAMIC_TOKENS}` version {} (expected {DYNAMIC_TOKEN_STORE_VERSION})",
                persisted.v
            ));
        }
        Ok(Self {
            state: RwLock::new(DynamicTokenState::from_tokens(persisted.tokens)),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_internal(
        &self,
        agent_id_raw: &str,
        workspace_id_raw: &str,
        require_delegation: bool,
        ttl_secs: Option<u64>,
        note_raw: Option<String>,
        validated_roles: Vec<String>,
        now_ns: i64,
        log: &BatchLog,
    ) -> Result<(PersistedDynamicToken, String), ApiError> {
        let agent_id = validate_non_empty_id(agent_id_raw, "agent_id")?;
        let workspace_id = normalize_workspace_id(workspace_id_raw)?;
        let expires_at_ns = match ttl_secs {
            Some(0) => {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    "ttl_secs must be greater than 0",
                ));
            }
            Some(secs) => {
                let delta = i64::try_from(secs)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(NANOS_PER_SEC);
                Some(now_ns.saturating_add(delta))
            }
            None => None,
        };

        let key_id = format!("key_{}", random_nonce_hex());
        let plaintext = format!(
            "{AGENT_KEY_PREFIX}{}{}",
            random_nonce_hex(),
            random_nonce_hex()
        );
        let token_sha256 = sha256_hex(plaintext.as_bytes());
        let note = note_raw
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty());

        let record = PersistedDynamicToken {
            token_id: key_id,
            token_sha256,
            agent_id,
            group_id: workspace_id,
            ambient: !require_delegation,
            created_at_ns: now_ns,
            expires_at_ns,
            revoked: false,
            note,
            roles: validated_roles,
        };

        let mut guard = write_lock(&self.state);
        let mut next_tokens = guard.tokens.clone();
        next_tokens.push(record.clone());
        let bytes = Self::serialize(&next_tokens)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        log.set_meta(META_DYNAMIC_TOKENS.to_string(), bytes)
            .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
        *guard = DynamicTokenState::from_tokens(next_tokens);
        drop(guard);

        Ok((record, plaintext))
    }

    /// Primary `/v1/keys` creation handler issuing prefixed dynamic Agent Keys.
    pub(crate) fn create_key(
        &self,
        req: CreateKeyRequest,
        validated_roles: Vec<String>,
        now_ns: i64,
        log: &BatchLog,
    ) -> Result<CreateKeyResponse, ApiError> {
        let require_delegation = req.effective_require_delegation();
        let (rec, plaintext) = self.issue_internal(
            &req.agent_id,
            &req.workspace_id,
            require_delegation,
            req.ttl_secs,
            req.note,
            validated_roles,
            now_ns,
            log,
        )?;
        Ok(CreateKeyResponse {
            key_id: rec.token_id,
            key: plaintext,
            agent_id: rec.agent_id,
            workspace_id: rec.group_id.clone(),
            group_id: rec.group_id,
            roles: rec.roles,
            require_delegation: !rec.ambient,
            created_at_ns: rec.created_at_ns,
            expires_at_ns: rec.expires_at_ns,
            note: rec.note,
        })
    }

    /// Returns `true` when at least one dynamic key record exists (active, expired, or revoked).
    pub(crate) fn has_any_tokens(&self) -> bool {
        !read_lock(&self.state).tokens.is_empty()
    }

    /// Primary `/v1/keys` list handler.
    pub(crate) fn list_keys(&self, now_ns: i64) -> ListKeysResponse {
        let guard = read_lock(&self.state);
        let keys = guard
            .tokens
            .iter()
            .rev()
            .map(|rec| KeyInfo {
                key_id: rec.token_id.clone(),
                agent_id: rec.agent_id.clone(),
                workspace_id: rec.group_id.clone(),
                group_id: rec.group_id.clone(),
                roles: rec.roles.clone(),
                require_delegation: !rec.ambient,
                created_at_ns: rec.created_at_ns,
                expires_at_ns: rec.expires_at_ns,
                revoked: rec.revoked,
                status: token_lifecycle_status(rec, now_ns).to_string(),
                note: rec.note.clone(),
            })
            .collect();
        ListKeysResponse { keys }
    }

    /// Primary `/v1/keys/{key_id}` revocation handler.
    pub(crate) fn revoke_key(
        &self,
        key_id: &str,
        log: &BatchLog,
    ) -> Result<RevokeKeyResponse, ApiError> {
        let rev = self.revoke_token(key_id, log)?;
        Ok(RevokeKeyResponse {
            key_id: rev.token_id,
            revoked: rev.revoked,
        })
    }

    /// Legacy `/v1/tokens` creation compatibility handler.
    pub(crate) fn create_token(
        &self,
        req: CreateTokenRequest,
        validated_roles: Vec<String>,
        now_ns: i64,
        log: &BatchLog,
    ) -> Result<CreateTokenResponse, ApiError> {
        let require_delegation = req.require_delegation.unwrap_or(false) || !req.ambient;
        let (rec, plaintext) = self.issue_internal(
            &req.agent_id,
            &req.group_id,
            require_delegation,
            req.ttl_secs,
            req.note,
            validated_roles,
            now_ns,
            log,
        )?;
        Ok(CreateTokenResponse {
            token_id: rec.token_id,
            token: plaintext,
            agent_id: rec.agent_id,
            group_id: rec.group_id,
            ambient: rec.ambient,
            created_at_ns: rec.created_at_ns,
            expires_at_ns: rec.expires_at_ns,
            note: rec.note,
            roles: rec.roles,
        })
    }

    /// Legacy `/v1/tokens` list compatibility handler.
    pub(crate) fn list_tokens(&self, now_ns: i64) -> ListTokensResponse {
        let guard = read_lock(&self.state);
        let tokens = guard
            .tokens
            .iter()
            .rev()
            .map(|rec| TokenInfo {
                token_id: rec.token_id.clone(),
                agent_id: rec.agent_id.clone(),
                group_id: rec.group_id.clone(),
                ambient: rec.ambient,
                created_at_ns: rec.created_at_ns,
                expires_at_ns: rec.expires_at_ns,
                revoked: rec.revoked,
                status: token_lifecycle_status(rec, now_ns).to_string(),
                note: rec.note.clone(),
                roles: rec.roles.clone(),
            })
            .collect();
        ListTokensResponse { tokens }
    }

    /// Legacy `/v1/tokens/{token_id}` revocation compatibility handler.
    pub(crate) fn revoke_token(
        &self,
        token_id: &str,
        log: &BatchLog,
    ) -> Result<RevokeTokenResponse, ApiError> {
        let token_id = token_id.trim();
        let mut guard = write_lock(&self.state);
        let Some(&idx) = guard.by_id.get(token_id) else {
            return Err(ApiError::new(
                error_code::NOT_FOUND,
                format!("unknown key_id `{token_id}`"),
            ));
        };
        if !guard.tokens[idx].revoked {
            let mut next_tokens = guard.tokens.clone();
            next_tokens[idx].revoked = true;
            let bytes = Self::serialize(&next_tokens)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            log.set_meta(META_DYNAMIC_TOKENS.to_string(), bytes)
                .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
            *guard = DynamicTokenState::from_tokens(next_tokens);
        }
        Ok(RevokeTokenResponse {
            token_id: token_id.to_string(),
            revoked: true,
        })
    }

    pub(crate) fn authenticate(&self, bearer_token: &str, now_ns: i64) -> DynamicTokenAuth {
        let digest = sha256_hex(bearer_token.as_bytes());
        let guard = read_lock(&self.state);
        let Some(&idx) = guard.by_hash.get(&digest) else {
            return DynamicTokenAuth::NotFound;
        };
        let rec = &guard.tokens[idx];
        if rec.revoked {
            return DynamicTokenAuth::RevokedOrExpired("agent key has been revoked");
        }
        if rec.expires_at_ns.is_some_and(|exp| now_ns >= exp) {
            return DynamicTokenAuth::RevokedOrExpired("agent key has expired");
        }
        DynamicTokenAuth::Valid {
            identity: NodeIdentity::new(&rec.agent_id, &rec.group_id),
            require_delegation: !rec.ambient,
            roles: rec.roles.clone(),
        }
    }

    fn serialize(tokens: &[PersistedDynamicToken]) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&PersistedDynamicTokenStore {
            v: DYNAMIC_TOKEN_STORE_VERSION,
            tokens: tokens.to_vec(),
        })
        .map_err(|err| format!("failed to serialize `{META_DYNAMIC_TOKENS}`: {err}"))
    }
}

fn token_lifecycle_status(rec: &PersistedDynamicToken, now_ns: i64) -> &'static str {
    if rec.revoked {
        "revoked"
    } else if rec.expires_at_ns.is_some_and(|exp| now_ns >= exp) {
        "expired"
    } else {
        "active"
    }
}

// ---------------------------------------------------------------------------
// Unified Security Model Bundle Version History Store
// ---------------------------------------------------------------------------

/// Archived `(Registry, Policies)` Security Model Bundle snapshot persisted in `META`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct PolicyHistoryEntry {
    pub(crate) generation: u64,
    pub(crate) policy_hash: String,
    #[serde(default)]
    pub(crate) registry_hash: String,
    #[serde(default)]
    pub(crate) model_hash: String,
    pub(crate) rule_count: usize,
    pub(crate) stable_ids: bool,
    pub(crate) created_at_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) comment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) restored_from: Option<u64>,
    pub(crate) source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) documents: Option<Vec<PersistedPolicyDocument>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) registry: Option<RegistryConfig>,
}

impl PolicyHistoryEntry {
    fn to_summary(&self) -> PolicyHistorySummary {
        PolicyHistorySummary {
            generation: self.generation,
            policy_hash: self.policy_hash.clone(),
            model_hash: self.model_hash.clone(),
            registry_hash: self.registry_hash.clone(),
            rule_count: self.rule_count,
            stable_ids: self.stable_ids,
            created_at_ns: self.created_at_ns,
            author: self.author.clone(),
            comment: self.comment.clone(),
            restored_from: self.restored_from,
        }
    }

    fn to_version_response(&self) -> PolicyHistoryVersionResponse {
        PolicyHistoryVersionResponse {
            generation: self.generation,
            policy_hash: self.policy_hash.clone(),
            model_hash: self.model_hash.clone(),
            registry_hash: self.registry_hash.clone(),
            rule_count: self.rule_count,
            stable_ids: self.stable_ids,
            created_at_ns: self.created_at_ns,
            author: self.author.clone(),
            comment: self.comment.clone(),
            restored_from: self.restored_from,
            source: self.source.clone(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPolicyHistory {
    v: u8,
    #[serde(default)]
    entries: Vec<PolicyHistoryEntry>,
}

/// Bounded durable archive of historical Security Model Bundle generations (default 50 versions).
pub(crate) struct PolicyHistoryStore {
    entries: RwLock<Vec<PolicyHistoryEntry>>,
    max_versions: usize,
}

impl PolicyHistoryStore {
    pub(crate) fn from_persisted(
        bytes: Option<Vec<u8>>,
        max_versions: usize,
    ) -> Result<Self, String> {
        let max_versions = max_versions.max(1);
        let Some(raw) = bytes else {
            return Ok(Self {
                entries: RwLock::new(Vec::new()),
                max_versions,
            });
        };
        if raw.is_empty() {
            return Err("corrupt `dbox.policy.history` metadata: empty payload".to_string());
        }
        let mut persisted: PersistedPolicyHistory = serde_json::from_slice(&raw)
            .map_err(|err| format!("corrupt `dbox.policy.history` metadata: {err}"))?;
        if persisted.v != POLICY_HISTORY_VERSION {
            return Err(format!(
                "unsupported `dbox.policy.history` version {} (expected {POLICY_HISTORY_VERSION})",
                persisted.v
            ));
        }
        persisted.entries.sort_by_key(|e| e.generation);
        if persisted.entries.len() > max_versions {
            let drop_count = persisted.entries.len() - max_versions;
            persisted.entries.drain(0..drop_count);
        }
        Ok(Self {
            entries: RwLock::new(persisted.entries),
            max_versions,
        })
    }

    /// Returns a cloned archived entry for `generation`, if present.
    pub(crate) fn find_entry(&self, generation: u64) -> Option<PolicyHistoryEntry> {
        read_lock(&self.entries)
            .iter()
            .find(|e| e.generation == generation)
            .cloned()
    }

    /// Stages recording an initial bundle entry (generation 0) when initializing an empty database.
    pub(crate) fn stage_initial(
        &self,
        entry: PolicyHistoryEntry,
    ) -> Result<(Vec<PolicyHistoryEntry>, Vec<u8>), String> {
        let mut list = read_lock(&self.entries).clone();
        if let Some(slot) = list.iter_mut().find(|e| e.generation == entry.generation) {
            *slot = entry;
        } else {
            list.push(entry);
        }
        list.sort_by_key(|e| e.generation);
        if list.len() > self.max_versions {
            let drop_count = list.len() - self.max_versions;
            list.drain(0..drop_count);
        }
        let bytes = Self::serialize(&list)?;
        Ok((list, bytes))
    }

    /// Stages archiving `previous` (if not yet recorded) and appending `next`, returning both the
    /// updated entry list and its serialized `META` bytes without mutating in-memory state yet.
    pub(crate) fn stage_transition(
        &self,
        previous: PolicyHistoryEntry,
        next: PolicyHistoryEntry,
    ) -> Result<(Vec<PolicyHistoryEntry>, Vec<u8>), String> {
        let mut list = read_lock(&self.entries).clone();
        if !list.iter().any(|e| e.generation == previous.generation) {
            list.push(previous);
        }
        if let Some(slot) = list.iter_mut().find(|e| e.generation == next.generation) {
            *slot = next;
        } else {
            list.push(next);
        }
        list.sort_by_key(|e| e.generation);
        if list.len() > self.max_versions {
            let drop_count = list.len() - self.max_versions;
            list.drain(0..drop_count);
        }
        let bytes = Self::serialize(&list)?;
        Ok((list, bytes))
    }

    pub(crate) fn serialize_current(&self) -> Result<Vec<u8>, String> {
        Self::serialize(&read_lock(&self.entries))
    }

    pub(crate) fn commit(&self, next: Vec<PolicyHistoryEntry>) {
        *write_lock(&self.entries) = next;
    }

    pub(crate) fn list(&self, active: &PolicyHistoryEntry) -> PolicyHistoryResponse {
        let guard = read_lock(&self.entries);
        let mut items: Vec<PolicyHistorySummary> = guard
            .iter()
            .rev()
            .map(PolicyHistoryEntry::to_summary)
            .collect();
        if !items.iter().any(|i| i.generation == active.generation) {
            items.insert(0, active.to_summary());
            if items.len() > self.max_versions {
                items.truncate(self.max_versions);
            }
        }
        PolicyHistoryResponse {
            current_generation: active.generation,
            items,
        }
    }

    pub(crate) fn get(
        &self,
        generation: u64,
        active: &PolicyHistoryEntry,
    ) -> Option<PolicyHistoryVersionResponse> {
        if let Some(found) = read_lock(&self.entries)
            .iter()
            .find(|e| e.generation == generation)
        {
            return Some(found.to_version_response());
        }
        if active.generation == generation {
            return Some(active.to_version_response());
        }
        None
    }

    fn serialize(entries: &[PolicyHistoryEntry]) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&PersistedPolicyHistory {
            v: POLICY_HISTORY_VERSION,
            entries: entries.to_vec(),
        })
        .map_err(|err| format!("failed to serialize `dbox.policy.history`: {err}"))
    }
}
