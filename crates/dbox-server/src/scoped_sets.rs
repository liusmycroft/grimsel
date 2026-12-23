//! Group-isolated 64-shard allowlist store projecting `(scope_key, optional role)` rules,
//! row-level `(target, channel)` pairs, and optional ASCII case-folding into
//! `context.dbox.scoped_targets`, `context.dbox.scoped_channels`, and
//! `context.dbox.scoped_pair_matched`, with durable `redb` persistence.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

use dbox_proto::{ApiError, ScopedPair, ScopedSetRule, error_code, glob_match};
use dogwood_language::{Event, Value};
use serde::{Deserialize, Serialize};

const SCOPED_SET_SHARDS: usize = 64;
const SCOPED_SETS_PERSIST_VERSION: u8 = 1;
const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ScopedSetValue {
    targets: BTreeSet<String>,
    channels: BTreeSet<String>,
    pairs: BTreeSet<ScopedPair>,
}

#[derive(Debug, Clone, Default)]
struct GroupScopedSets {
    /// Keyed by `(scope_key, role, case_insensitive)` so rules with distinct folding semantics
    /// remain strictly separated.
    entries: BTreeMap<(String, Option<String>, bool), ScopedSetValue>,
}

/// Projected scoped allowlist result attached to `context.dbox`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ScopedSetProjection {
    pub(crate) targets: BTreeSet<String>,
    pub(crate) channels: BTreeSet<String>,
    pub(crate) pair_matched: bool,
}

/// Staged durable update to [`ScopedSetStore`] ready for atomic persistence in `META_SCOPED_SETS`.
pub(crate) struct StagedScopedSetsCommit {
    group_id: String,
    next_group: Option<GroupScopedSets>,
    next_snapshot: BTreeMap<String, Vec<ScopedSetRule>>,
    meta_bytes: Vec<u8>,
}

impl StagedScopedSetsCommit {
    pub(crate) fn meta_bytes(&self) -> &[u8] {
        &self.meta_bytes
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedScopedSetsEnvelope {
    v: u8,
    #[serde(default)]
    groups: BTreeMap<String, Vec<ScopedSetRule>>,
}

/// 64-shard `RwLock`-backed store of per-group scoped target/channel allowlists and row-level
/// `(target, channel)` pairs, backed by durable `META_SCOPED_SETS` persistence.
///
/// Rules are isolated by `group_id` and keyed by `(scope_key, optional role, case_insensitive)`.
/// Unregistered groups and unmatched scopes project empty sets (`[]`) and
/// `scoped_pair_matched = false`, enforcing fail-closed behavior in policies.
pub(crate) struct ScopedSetStore {
    shards: [RwLock<HashMap<String, GroupScopedSets>>; SCOPED_SET_SHARDS],
    /// Serializes durable snapshot construction and commits so `META_SCOPED_SETS` never races.
    snapshot: Mutex<BTreeMap<String, Vec<ScopedSetRule>>>,
}

impl Default for ScopedSetStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopedSetStore {
    /// Creates an empty 64-shard [`ScopedSetStore`].
    pub(crate) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            snapshot: Mutex::new(BTreeMap::new()),
        }
    }

    /// Restores a [`ScopedSetStore`] from persisted `META_SCOPED_SETS` bytes, failing closed on
    /// corrupt or unsupported versions.
    pub(crate) fn open_recovered(bytes: Option<Vec<u8>>) -> Result<Self, String> {
        let store = Self::new();
        let Some(raw) = bytes else {
            return Ok(store);
        };
        if raw.is_empty() {
            return Err("corrupt persisted scoped sets: empty payload".to_string());
        }
        let env: PersistedScopedSetsEnvelope = serde_json::from_slice(&raw)
            .map_err(|err| format!("corrupt persisted scoped sets: {err}"))?;
        if env.v != SCOPED_SETS_PERSIST_VERSION {
            return Err(format!(
                "unsupported persisted scoped sets version {} (expected {SCOPED_SETS_PERSIST_VERSION})",
                env.v
            ));
        }
        let mut snap = store.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        for (group_id, rules) in env.groups {
            let group_id = validate_group_id(&group_id).map_err(|e| e.error.message)?;
            let entries = canonicalize_rules(rules).map_err(|e| e.error.message)?;
            if !entries.is_empty() {
                let canonical = to_wire_rules(&entries);
                let idx = shard_index(&group_id);
                write_lock(&store.shards[idx])
                    .insert(group_id.clone(), GroupScopedSets { entries });
                snap.insert(group_id, canonical);
            }
        }
        drop(snap);
        Ok(store)
    }

    /// Stages replacing the scoped allowlist rules for `group_id` without publishing in memory.
    pub(crate) fn stage_put(
        &self,
        group_id: &str,
        rules: Vec<ScopedSetRule>,
    ) -> Result<(Vec<ScopedSetRule>, StagedScopedSetsCommit), ApiError> {
        let group_id = validate_group_id(group_id)?;
        let entries = canonicalize_rules(rules)?;
        let canonical = to_wire_rules(&entries);

        let snap = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        let mut next_snapshot = snap.clone();
        let next_group = if entries.is_empty() {
            next_snapshot.remove(&group_id);
            None
        } else {
            next_snapshot.insert(group_id.clone(), canonical.clone());
            Some(GroupScopedSets { entries })
        };
        let meta_bytes = encode_snapshot(&next_snapshot)?;
        Ok((
            canonical,
            StagedScopedSetsCommit {
                group_id,
                next_group,
                next_snapshot,
                meta_bytes,
            },
        ))
    }

    /// Stages deleting all scoped allowlist rules for `group_id`.
    pub(crate) fn stage_delete(
        &self,
        group_id: &str,
    ) -> Result<(bool, Option<StagedScopedSetsCommit>), ApiError> {
        let group_id = validate_group_id(group_id)?;
        let snap = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        if !snap.contains_key(&group_id) {
            return Ok((false, None));
        }
        let mut next_snapshot = snap.clone();
        next_snapshot.remove(&group_id);
        let meta_bytes = encode_snapshot(&next_snapshot)?;
        Ok((
            true,
            Some(StagedScopedSetsCommit {
                group_id,
                next_group: None,
                next_snapshot,
                meta_bytes,
            }),
        ))
    }

    /// Publishes a previously durably persisted [`StagedScopedSetsCommit`] to memory.
    pub(crate) fn commit_staged(&self, staged: StagedScopedSetsCommit) {
        let mut snap = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        let idx = shard_index(&staged.group_id);
        let mut shard = write_lock(&self.shards[idx]);
        match staged.next_group {
            Some(group) => {
                shard.insert(staged.group_id, group);
            }
            None => {
                shard.remove(&staged.group_id);
            }
        }
        *snap = staged.next_snapshot;
    }

    /// Convenience in-memory replacement for unit tests.
    #[cfg(test)]
    pub(crate) fn put(
        &self,
        group_id: &str,
        rules: Vec<ScopedSetRule>,
    ) -> Result<Vec<ScopedSetRule>, ApiError> {
        let (canonical, staged) = self.stage_put(group_id, rules)?;
        self.commit_staged(staged);
        Ok(canonical)
    }

    /// Returns the active canonicalized rules for `group_id` (empty when unregistered).
    pub(crate) fn get(&self, group_id: &str) -> Result<Vec<ScopedSetRule>, ApiError> {
        let group_id = validate_group_id(group_id)?;
        let idx = shard_index(&group_id);
        let shard = read_lock(&self.shards[idx]);
        Ok(shard
            .get(&group_id)
            .map(|group| to_wire_rules(&group.entries))
            .unwrap_or_default())
    }

    /// Convenience in-memory deletion for unit tests.
    #[cfg(test)]
    pub(crate) fn delete(&self, group_id: &str) -> Result<bool, ApiError> {
        let (deleted, staged) = self.stage_delete(group_id)?;
        if let Some(s) = staged {
            self.commit_staged(s);
        }
        Ok(deleted)
    }

    /// Returns `true` when `group_id` currently has any registered scoped-set rules.
    pub(crate) fn has_group(&self, group_id: &str) -> bool {
        let idx = shard_index(group_id);
        read_lock(&self.shards[idx]).contains_key(group_id)
    }

    /// Projects `(scoped_targets, scoped_channels, scoped_pair_matched)` for `(group_id,
    /// scope_keys, principal_roles)` evaluated against `event`'s structured `input` fields.
    ///
    /// - When a matching rule declares `pairs`, each row is checked atomically against
    ///   `event`'s `(target_field, channel_field)` (respecting `case_insensitive`). Only when a
    ///   single row matches both `target` and `channel` (or `target` when `channel` is `None`)
    ///   is `pair_matched` set to `true` and the matched raw input case-form inserted into
    ///   `targets` / `channels`.
    /// - When a matching rule declares `targets` / `channels` without `pairs` and sets
    ///   `case_insensitive = true`, any matching top-level string or 1-D string-array `input`
    ///   element is case-folded into `targets` / `channels` while `pair_matched` remains `false`.
    pub(crate) fn project_for_event(
        &self,
        group_id: &str,
        scope_keys: &[String],
        principal_roles: &BTreeSet<String>,
        event: &Event,
    ) -> ScopedSetProjection {
        let idx = shard_index(group_id);
        let shard = read_lock(&self.shards[idx]);
        let Some(group) = shard.get(group_id) else {
            return ScopedSetProjection::default();
        };

        let mut projection = ScopedSetProjection::default();
        let mut raw_input_strings: Option<Vec<String>> = None;

        for ((rule_scope, rule_role, case_insensitive), val) in &group.entries {
            if let Some(required_role) = rule_role
                && !principal_roles.contains(required_role)
            {
                continue;
            }
            let scope_matched = rule_scope == "*"
                || scope_keys
                    .iter()
                    .any(|candidate| glob_match(rule_scope, candidate));
            if !scope_matched {
                continue;
            }

            projection.targets.extend(val.targets.iter().cloned());
            projection.channels.extend(val.channels.iter().cloned());

            if *case_insensitive && val.pairs.is_empty() {
                let inputs =
                    raw_input_strings.get_or_insert_with(|| collect_event_input_strings(event));
                for raw_val in inputs.iter() {
                    if val
                        .targets
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(raw_val))
                    {
                        projection.targets.insert(raw_val.clone());
                    }
                    if val
                        .channels
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(raw_val))
                    {
                        projection.channels.insert(raw_val.clone());
                    }
                }
            }

            if !val.pairs.is_empty() {
                for pair in &val.pairs {
                    let target_field = pair.target_field.as_deref().unwrap_or("target");
                    let Some(ev_target) = event_input_string(event, target_field) else {
                        continue;
                    };
                    if !str_matches(&pair.target, ev_target, *case_insensitive) {
                        continue;
                    }
                    if let Some(ref req_channel) = pair.channel {
                        let channel_field = pair.channel_field.as_deref().unwrap_or("channel");
                        let Some(ev_channel) = event_input_string(event, channel_field) else {
                            continue;
                        };
                        if !str_matches(req_channel, ev_channel, *case_insensitive) {
                            continue;
                        }
                        projection.pair_matched = true;
                        projection.targets.insert(ev_target.to_string());
                        projection.channels.insert(ev_channel.to_string());
                    } else {
                        projection.pair_matched = true;
                        projection.targets.insert(ev_target.to_string());
                    }
                }
            }
        }
        projection
    }
}

fn str_matches(expected: &str, actual: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        expected.eq_ignore_ascii_case(actual)
    } else {
        expected == actual
    }
}

fn event_input_string<'a>(event: &'a Event, field_name: &str) -> Option<&'a str> {
    let val = event
        .field("input", field_name)
        .or_else(|| event.request_context_path(&["input".to_string(), field_name.to_string()]));
    match val {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn collect_event_input_strings(event: &Event) -> Vec<String> {
    let key = ["input".to_string()];
    let mut out = Vec::new();
    let input_val = event
        .field_path(&key)
        .or_else(|| event.request_context_path(&key));
    if let Some(Value::Object(map)) = input_val {
        for v in map.values() {
            match v {
                Value::String(s) => out.push(s.clone()),
                Value::Array(items) => {
                    for item in items {
                        if let Value::String(s) = item {
                            out.push(s.clone());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

type ScopedRuleKey = (String, Option<String>, bool);
type ScopedRuleMap = BTreeMap<ScopedRuleKey, ScopedSetValue>;

fn canonicalize_rules(rules: Vec<ScopedSetRule>) -> Result<ScopedRuleMap, ApiError> {
    let mut entries: ScopedRuleMap = BTreeMap::new();
    for rule in rules {
        let scope_key = validate_scope_key(&rule.scope_key)?;
        let role = match rule.role {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
                        return Err(ApiError::new(
                            error_code::INVALID_EVENT_PAYLOAD,
                            format!(
                                "invalid scoped-set role `{trimmed}`: must not contain whitespace or control characters"
                            ),
                        ));
                    }
                    Some(trimmed.to_string())
                }
            }
            None => None,
        };

        let val = entries
            .entry((scope_key, role, rule.case_insensitive))
            .or_default();
        for raw_target in rule.targets {
            let target = validate_member_value(&raw_target, "target")?;
            val.targets.insert(target);
        }
        for raw_channel in rule.channels {
            let channel = validate_member_value(&raw_channel, "channel")?;
            val.channels.insert(channel);
        }
        for raw_pair in rule.pairs {
            let target = validate_member_value(&raw_pair.target, "pair.target")?;
            let channel = match raw_pair.channel {
                Some(raw_c) if !raw_c.trim().is_empty() => {
                    Some(validate_member_value(&raw_c, "pair.channel")?)
                }
                _ => None,
            };
            let target_field = match raw_pair.target_field {
                Some(raw_tf) if !raw_tf.trim().is_empty() => {
                    Some(validate_field_name(&raw_tf, "pair.target_field")?)
                }
                _ => None,
            };
            let channel_field = match raw_pair.channel_field {
                Some(raw_cf) if !raw_cf.trim().is_empty() => {
                    Some(validate_field_name(&raw_cf, "pair.channel_field")?)
                }
                _ => None,
            };
            val.pairs.insert(ScopedPair {
                target,
                channel,
                target_field,
                channel_field,
            });
        }
    }
    Ok(entries)
}

fn encode_snapshot(groups: &BTreeMap<String, Vec<ScopedSetRule>>) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(&PersistedScopedSetsEnvelope {
        v: SCOPED_SETS_PERSIST_VERSION,
        groups: groups.clone(),
    })
    .map_err(|err| {
        ApiError::new(
            error_code::STORAGE_UNAVAILABLE,
            format!("failed to encode scoped sets state: {err}"),
        )
    })
}

fn to_wire_rules(
    entries: &BTreeMap<(String, Option<String>, bool), ScopedSetValue>,
) -> Vec<ScopedSetRule> {
    entries
        .iter()
        .map(|((scope_key, role, case_insensitive), val)| ScopedSetRule {
            scope_key: scope_key.clone(),
            role: role.clone(),
            targets: val.targets.iter().cloned().collect(),
            channels: val.channels.iter().cloned().collect(),
            pairs: val.pairs.iter().cloned().collect(),
            case_insensitive: *case_insensitive,
        })
        .collect()
}

fn validate_group_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            "group_id must be non-empty without whitespace or control characters",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_scope_key(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            "scoped-set scope_key must be non-empty without control characters",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_member_value(raw: &str, label: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("scoped-set {label} must be non-empty without control characters"),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_field_name(raw: &str, label: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            format!("invalid scoped-set {label} `{trimmed}`: expected ASCII identifier"),
        ));
    }
    Ok(trimmed.to_string())
}

fn shard_index(group_id: &str) -> usize {
    let mut hash = FNV1A_OFFSET_BASIS;
    for &b in group_id.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    (hash as usize) & (SCOPED_SET_SHARDS - 1)
}

fn read_lock<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|err| err.into_inner())
}

fn write_lock<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|err| err.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dbox_proto::{KIND_REQUEST, NodeIdentity, build_namespaced_event};

    fn make_alert_event(target: &str, channel: &str) -> Event {
        let mut map = BTreeMap::new();
        map.insert("target".to_string(), Value::String(target.to_string()));
        map.insert("channel".to_string(), Value::String(channel.to_string()));
        build_namespaced_event(
            &NodeIdentity::new("agent-a", "acme"),
            &["notify_mcp", "Action"],
            "send_alert",
            KIND_REQUEST,
            "req-1",
            Value::Object(map),
            None,
        )
    }

    #[test]
    fn group_isolation_role_filtering_and_wildcard_projection() {
        let store = ScopedSetStore::new();
        store
            .put(
                "acme",
                vec![
                    ScopedSetRule {
                        scope_key: "mcp:notify-mcp/send_alert".to_string(),
                        role: Some("notifier".to_string()),
                        targets: vec!["alice@acme.example".to_string()],
                        channels: vec!["email".to_string()],
                        pairs: Vec::new(),
                        case_insensitive: false,
                    },
                    ScopedSetRule {
                        scope_key: "*".to_string(),
                        role: None,
                        targets: vec!["ops@acme.example".to_string()],
                        channels: vec!["audit".to_string()],
                        pairs: Vec::new(),
                        case_insensitive: false,
                    },
                ],
            )
            .expect("put acme scoped sets");

        let ev = make_alert_event("alice@acme.example", "email");
        let notifier_roles = BTreeSet::from(["notifier".to_string()]);
        let scope = vec!["mcp:notify-mcp/send_alert".to_string()];
        let proj = store.project_for_event("acme", &scope, &notifier_roles, &ev);
        assert_eq!(
            proj.targets,
            BTreeSet::from([
                "alice@acme.example".to_string(),
                "ops@acme.example".to_string()
            ])
        );
        assert_eq!(
            proj.channels,
            BTreeSet::from(["audit".to_string(), "email".to_string()])
        );
        assert!(!proj.pair_matched);

        // Role mismatch excludes role-bound rule while retaining global wildcard rule.
        let reader_roles = BTreeSet::from(["reader".to_string()]);
        let proj_reader = store.project_for_event("acme", &scope, &reader_roles, &ev);
        assert_eq!(
            proj_reader.targets,
            BTreeSet::from(["ops@acme.example".to_string()])
        );
        assert_eq!(proj_reader.channels, BTreeSet::from(["audit".to_string()]));

        // Different group is strictly isolated and projects empty sets (fail-closed).
        let other = store.project_for_event("other-org", &scope, &notifier_roles, &ev);
        assert!(other.targets.is_empty());
        assert!(other.channels.is_empty());
        assert!(!other.pair_matched);

        assert!(store.delete("acme").expect("delete acme"));
        assert!(!store.delete("acme").expect("second delete returns false"));
        let after = store.project_for_event("acme", &scope, &notifier_roles, &ev);
        assert!(after.targets.is_empty());
        assert!(after.channels.is_empty());
    }

    #[test]
    fn row_level_pairs_prevent_cartesian_cross_product_and_fold_case_and_persist() {
        let store = ScopedSetStore::new();
        let (_, staged) = store
            .stage_put(
                "acme",
                vec![ScopedSetRule {
                    scope_key: "mcp:notify-mcp/send_alert".to_string(),
                    role: None,
                    targets: Vec::new(),
                    channels: Vec::new(),
                    pairs: vec![
                        ScopedPair {
                            target: "s1@acme.example".to_string(),
                            channel: Some("email".to_string()),
                            target_field: Some("target".to_string()),
                            channel_field: Some("channel".to_string()),
                        },
                        ScopedPair {
                            target: "s2@acme.example".to_string(),
                            channel: Some("sms".to_string()),
                            target_field: Some("target".to_string()),
                            channel_field: Some("channel".to_string()),
                        },
                    ],
                    case_insensitive: true,
                }],
            )
            .expect("stage pairs");
        let persisted_bytes = staged.meta_bytes().to_vec();
        store.commit_staged(staged);

        // Reload from persisted bytes and verify exact round-trip.
        let reloaded = ScopedSetStore::open_recovered(Some(persisted_bytes)).expect("reload");
        let scope = vec!["mcp:notify-mcp/send_alert".to_string()];
        let roles = BTreeSet::new();

        // Cross-row combination (s1, sms) MUST NOT match!
        let cross = reloaded.project_for_event(
            "acme",
            &scope,
            &roles,
            &make_alert_event("s1@acme.example", "sms"),
        );
        assert!(!cross.pair_matched);
        assert!(cross.targets.is_empty());
        assert!(cross.channels.is_empty());

        // Same-row match with different ASCII case ("S2@ACME.EXAMPLE", "SMS") MUST match
        // and project raw input case-forms!
        let matched = reloaded.project_for_event(
            "acme",
            &scope,
            &roles,
            &make_alert_event("S2@ACME.EXAMPLE", "SMS"),
        );
        assert!(matched.pair_matched);
        assert!(matched.targets.contains("S2@ACME.EXAMPLE"));
        assert!(matched.channels.contains("SMS"));

        // Corrupt persisted payload fails closed.
        assert!(ScopedSetStore::open_recovered(Some(b"{bad".to_vec())).is_err());
    }

    #[test]
    fn case_insensitive_set_input_projects_raw_case_for_contains_all() {
        use dbox_proto::McpSchemaEntry;
        use dogwood_language::{
            Authorizer, Decision, IdSource, MirrorRule, ParsedPolicySet, Validator,
        };

        use crate::schema::{
            DboxContextInput, build_dbox_context_value, compose_box_and_mcp_schemas,
        };

        let make_batch_event = |req_id: &str, recipients: &[&str]| {
            let mut map = BTreeMap::new();
            map.insert(
                "recipients".to_string(),
                Value::Array(
                    recipients
                        .iter()
                        .map(|r| Value::String((*r).to_string()))
                        .collect(),
                ),
            );
            build_namespaced_event(
                &NodeIdentity::new("agent-a", "acme"),
                &["notify_mcp", "Action"],
                "send_batch",
                KIND_REQUEST,
                req_id,
                Value::Object(map),
                None,
            )
        };

        let notify_frag = r#"
namespace notify_mcp {
  type SendBatchInput = {
    recipients: Set<String>
  };
  action "send_batch" appliesTo {
    principal: [Box::Agent],
    resource: [Box::Resource],
    context: { input: SendBatchInput }
  };
}
"#;
        let schemas = compose_box_and_mcp_schemas(&[McpSchemaEntry {
            server: "notify-mcp".to_string(),
            namespace: "notify_mcp".to_string(),
            schema_cedar: notify_frag.to_string(),
        }])
        .expect("compose notify schema");
        let policy_src = r#"
@id("permit_send_batch_when_all_recipients_allowed")
permit (
    principal,
    action == notify_mcp::Action::"send_batch",
    resource
)
when {
    context has dbox &&
    context.dbox.scoped_targets.containsAll(context.input.recipients)
};
"#;
        let parsed = ParsedPolicySet::parse(policy_src, &schemas.service)
            .expect("parse policy")
            .with_ids(IdSource::Annotation)
            .expect("assign ids");
        let lowered = parsed.lower(&schemas.policy).expect("lower policy");
        assert!(Validator::new().validate(&lowered).validation_passed());
        let mut authorizer = Authorizer::builder(lowered)
            .mirror_rule(MirrorRule::Strict)
            .build()
            .expect("build authorizer");

        let eval_with_proj = |auth: &mut Authorizer, ev: Event, proj: &ScopedSetProjection| {
            let empty = BTreeSet::new();
            let enriched = ev
                .into_builder()
                .request_context_field(
                    "dbox",
                    build_dbox_context_value(&DboxContextInput {
                        delegation: None,
                        direct_roles: &empty,
                        conf: &empty,
                        integ: &empty,
                        payload_conf: &empty,
                        payload_integ: &empty,
                        res_conf: None,
                        res_integ: None,
                        res_tags: None,
                        scoped_targets: Some(&proj.targets),
                        scoped_channels: Some(&proj.channels),
                        scoped_pair_matched: proj.pair_matched,
                        transition: None,
                        risk: 0,
                    }),
                )
                .build();
            auth.submit(&enriched).unwrap().unwrap().decision()
        };

        let scope = vec!["mcp:notify-mcp/send_batch".to_string()];
        let roles = BTreeSet::new();

        // 1. `case_insensitive: true`: mixed-case 1-D array elements matching registered targets
        // are projected in their raw input case so Cedar `containsAll` allows the call.
        let store_ci = ScopedSetStore::new();
        store_ci
            .put(
                "acme",
                vec![ScopedSetRule {
                    scope_key: "mcp:notify-mcp/send_batch".to_string(),
                    role: None,
                    targets: vec![
                        "alice@example.com".to_string(),
                        "bob@example.com".to_string(),
                    ],
                    channels: Vec::new(),
                    pairs: Vec::new(),
                    case_insensitive: true,
                }],
            )
            .expect("put ci rule");

        let ev_mixed = make_batch_event("req-ci-allow", &["Alice@Example.com", "BOB@EXAMPLE.COM"]);
        let proj_mixed = store_ci.project_for_event("acme", &scope, &roles, &ev_mixed);
        assert!(proj_mixed.targets.contains("Alice@Example.com"));
        assert!(proj_mixed.targets.contains("BOB@EXAMPLE.COM"));
        assert!(!proj_mixed.pair_matched);
        assert_eq!(
            eval_with_proj(&mut authorizer, ev_mixed, &proj_mixed),
            Decision::Allow
        );

        // 2. Unregistered values are never back-filled and fail closed (`Decision::Deny`).
        let ev_unreg = make_batch_event("req-ci-unreg", &["Eve@Example.com"]);
        let proj_unreg = store_ci.project_for_event("acme", &scope, &roles, &ev_unreg);
        assert!(!proj_unreg.targets.contains("Eve@Example.com"));
        assert_eq!(
            eval_with_proj(&mut authorizer, ev_unreg, &proj_unreg),
            Decision::Deny
        );

        let ev_partial =
            make_batch_event("req-ci-partial", &["Alice@Example.com", "Eve@Example.com"]);
        let proj_partial = store_ci.project_for_event("acme", &scope, &roles, &ev_partial);
        assert!(proj_partial.targets.contains("Alice@Example.com"));
        assert!(!proj_partial.targets.contains("Eve@Example.com"));
        assert_eq!(
            eval_with_proj(&mut authorizer, ev_partial, &proj_partial),
            Decision::Deny
        );

        // 3. Nested arrays are ignored (bounded to top-level scalar String and 1-D Array<String>).
        let mut nested_map = BTreeMap::new();
        nested_map.insert(
            "nested".to_string(),
            Value::Array(vec![Value::Array(vec![Value::String(
                "Alice@Example.com".to_string(),
            )])]),
        );
        let ev_nested = build_namespaced_event(
            &NodeIdentity::new("agent-a", "acme"),
            &["notify_mcp", "Action"],
            "send_batch",
            KIND_REQUEST,
            "req-ci-nested",
            Value::Object(nested_map),
            None,
        );
        let proj_nested = store_ci.project_for_event("acme", &scope, &roles, &ev_nested);
        assert!(!proj_nested.targets.contains("Alice@Example.com"));

        // 4. `case_insensitive: false`: exact case matching is strictly preserved.
        let store_cs = ScopedSetStore::new();
        store_cs
            .put(
                "acme",
                vec![ScopedSetRule {
                    scope_key: "mcp:notify-mcp/send_batch".to_string(),
                    role: None,
                    targets: vec![
                        "alice@example.com".to_string(),
                        "bob@example.com".to_string(),
                    ],
                    channels: Vec::new(),
                    pairs: Vec::new(),
                    case_insensitive: false,
                }],
            )
            .expect("put cs rule");

        let ev_cs_mixed =
            make_batch_event("req-cs-deny", &["Alice@Example.com", "BOB@EXAMPLE.COM"]);
        let proj_cs_mixed = store_cs.project_for_event("acme", &scope, &roles, &ev_cs_mixed);
        assert!(!proj_cs_mixed.targets.contains("Alice@Example.com"));
        assert!(!proj_cs_mixed.targets.contains("BOB@EXAMPLE.COM"));
        assert_eq!(
            eval_with_proj(&mut authorizer, ev_cs_mixed, &proj_cs_mixed),
            Decision::Deny
        );

        let ev_cs_exact =
            make_batch_event("req-cs-allow", &["alice@example.com", "bob@example.com"]);
        let proj_cs_exact = store_cs.project_for_event("acme", &scope, &roles, &ev_cs_exact);
        assert_eq!(
            eval_with_proj(&mut authorizer, ev_cs_exact, &proj_cs_exact),
            Decision::Allow
        );
    }

    #[test]
    fn rejects_invalid_inputs() {
        let store = ScopedSetStore::new();
        assert!(store.put("   ", vec![]).is_err());
        assert!(
            store
                .put(
                    "acme",
                    vec![ScopedSetRule {
                        scope_key: "  ".to_string(),
                        role: None,
                        targets: vec!["bob".to_string()],
                        channels: vec![],
                        pairs: Vec::new(),
                        case_insensitive: false,
                    }]
                )
                .is_err()
        );
        assert!(
            store
                .put(
                    "acme",
                    vec![ScopedSetRule {
                        scope_key: "*".to_string(),
                        role: Some("bad role".to_string()),
                        targets: vec!["bob".to_string()],
                        channels: vec![],
                        pairs: Vec::new(),
                        case_insensitive: false,
                    }]
                )
                .is_err()
        );
        assert!(
            store
                .put(
                    "acme",
                    vec![ScopedSetRule {
                        scope_key: "*".to_string(),
                        role: None,
                        targets: vec!["bad\ntarget".to_string()],
                        channels: vec![],
                        pairs: Vec::new(),
                        case_insensitive: false,
                    }]
                )
                .is_err()
        );
    }
}
