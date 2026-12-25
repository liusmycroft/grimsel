//! Unified World Registry store (`RegistryStore`) and Security Model Bundle digest helpers.
//!
//! Consolidates `[[agents]]`, `[[resources]]`, and optional `[roles]` into one durable store
//! persisted under [`crate::engine::META_REGISTRY`], exposing a lock-free-cloned
//! [`Arc<WorldClassifier>`] for runtime classification, role resolution, and legacy
//! `/v1/roles*` / `/v1/resources/groups*` compatibility.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use dbox_proto::{
    AgentRegistryEntry, AgentRoleBinding, AgentRolesResponse, ApiError,
    DeleteResourceGroupResponse, DeleteRoleResponse, EffectiveResourceSummary,
    ListResourceGroupsResponse, ListRolesResponse, RegistryConfig, ResourceGroup, ResourceMatcher,
    ResourceMatcherKind, ResourceRegistryEntry, RoleSummary, SetAgentRolesRequest, SourceRule,
    UpsertResourceGroupRequest, UpsertRoleRequest, WorldClassifier, error_code, sha256_hex,
};
use serde::{Deserialize, Serialize};

use crate::engine::META_REGISTRY;
use crate::layered::{
    ResourceTagStore, RoleStore, RolesBootstrapConfig, validate_resource_group_id, validate_role_id,
};

const REGISTRY_STORE_VERSION: u8 = 1;

fn read_lock<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|err| err.into_inner())
}

fn write_lock<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|err| err.into_inner())
}

/// Computes the unified Security Model Bundle hash (`model_hash`) binding Registry, Policies,
/// Schemas, and RuntimeControls into a single cryptographic digest.
pub(crate) fn compute_model_hash(
    registry_hash: &str,
    policy_hash: &str,
    schema_hash: &str,
    runtime_controls_hash: &str,
) -> String {
    let payload = format!(
        "grimsel-model-v1:{registry_hash}:{policy_hash}:{schema_hash}:{runtime_controls_hash}"
    );
    sha256_hex(payload.as_bytes())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RegistryMetaExt {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    role_descriptions: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    role_created_ns: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    role_updated_ns: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    resource_updated_ns: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    agent_updated_ns: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    legacy_sources: Vec<SourceRule>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedRegistryStore {
    v: u8,
    registry: RegistryConfig,
    #[serde(default)]
    meta: RegistryMetaExt,
}

#[derive(Clone)]
struct RegistryInner {
    config: RegistryConfig,
    meta: RegistryMetaExt,
    classifier: Arc<WorldClassifier>,
}

/// Staged, validated Registry mutation ready to be persisted atomically inside `BatchLog`
/// before committing to in-memory state.
pub(crate) struct StagedRegistryCommit {
    inner: RegistryInner,
    pub(crate) meta_bytes: Vec<u8>,
}

impl StagedRegistryCommit {
    pub(crate) fn registry_hash(&self) -> &str {
        &self.inner.classifier.registry_hash
    }

    pub(crate) fn config(&self) -> &RegistryConfig {
        &self.inner.config
    }

    pub(crate) fn classifier(&self) -> &WorldClassifier {
        &self.inner.classifier
    }

    pub(crate) fn warning_messages(&self) -> Vec<String> {
        self.inner.classifier.warning_messages()
    }
}

/// Unified durable World Registry store backing `/v1/registry*`, `/v1/verification/bundle`,
/// legacy `/v1/roles*` and `/v1/resources/groups*`, and runtime [`WorldClassifier`] queries.
pub(crate) struct RegistryStore {
    inner: RwLock<RegistryInner>,
}

impl RegistryStore {
    /// Decodes a persisted `META_REGISTRY` snapshot into `(RegistryConfig, registry_hash)`
    /// without mutating active state (used for startup `--override-policy --registry` archiving).
    pub(crate) fn decode_persisted_snapshot(
        raw: &[u8],
    ) -> Result<(RegistryConfig, String), String> {
        if raw.is_empty() {
            return Err(format!("corrupt `{META_REGISTRY}` metadata: empty payload"));
        }
        let persisted: PersistedRegistryStore = serde_json::from_slice(raw)
            .map_err(|err| format!("corrupt `{META_REGISTRY}` metadata: {err}"))?;
        if persisted.v != REGISTRY_STORE_VERSION {
            return Err(format!(
                "unsupported `{META_REGISTRY}` version {} (expected {REGISTRY_STORE_VERSION})",
                persisted.v
            ));
        }
        let hash = persisted
            .registry
            .canonical_hash_with_legacy_sources(&persisted.meta.legacy_sources);
        Ok((persisted.registry, hash))
    }

    /// Loads a persisted `META_REGISTRY` payload if present, or constructs a migrated initial
    /// registry from startup inputs (unified `--registry`, legacy `META_ROLES` /
    /// `META_RESOURCE_GROUPS`, `--roles-config`, `--ifc-config`, `--non-ambient-agent`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn recover_or_bootstrap(
        persisted_registry: Option<Vec<u8>>,
        persisted_legacy_roles: Option<Vec<u8>>,
        persisted_legacy_groups: Option<Vec<u8>>,
        initial_registry: Option<RegistryConfig>,
        initial_legacy_sources: Vec<SourceRule>,
        roles_bootstrap: Option<&RolesBootstrapConfig>,
        non_ambient_agents: &BTreeSet<String>,
        now_ns: i64,
    ) -> Result<(Self, bool), String> {
        if let Some(raw) = persisted_registry {
            if raw.is_empty() {
                return Err(format!("corrupt `{META_REGISTRY}` metadata: empty payload"));
            }
            let persisted: PersistedRegistryStore = serde_json::from_slice(&raw)
                .map_err(|err| format!("corrupt `{META_REGISTRY}` metadata: {err}"))?;
            if persisted.v != REGISTRY_STORE_VERSION {
                return Err(format!(
                    "unsupported `{META_REGISTRY}` version {} (expected {REGISTRY_STORE_VERSION})",
                    persisted.v
                ));
            }
            let classifier = Arc::new(
                persisted
                    .registry
                    .compile_with_legacy_sources(persisted.meta.legacy_sources.clone())?,
            );
            return Ok((
                Self {
                    inner: RwLock::new(RegistryInner {
                        config: persisted.registry,
                        meta: persisted.meta,
                        classifier,
                    }),
                },
                false,
            ));
        }

        let mut config = initial_registry.unwrap_or_default();
        let mut meta = RegistryMetaExt {
            legacy_sources: initial_legacy_sources,
            ..RegistryMetaExt::default()
        };
        let mut needs_persist = !config.roles.is_empty()
            || !config.agents.is_empty()
            || !config.resources.is_empty()
            || !meta.legacy_sources.is_empty();

        // Migrate any persisted legacy META_ROLES / META_RESOURCE_GROUPS on first upgrade.
        if persisted_legacy_roles.is_some() || persisted_legacy_groups.is_some() {
            let legacy_roles =
                RoleStore::from_persisted(persisted_legacy_roles)?.unwrap_or_default();
            let legacy_groups =
                ResourceTagStore::from_persisted(persisted_legacy_groups)?.unwrap_or_default();
            merge_legacy_stores(&mut config, &mut meta, &legacy_roles, &legacy_groups)?;
            needs_persist = true;
        } else if let Some(boot) = roles_bootstrap {
            let legacy_roles = RoleStore::from_bootstrap(&boot.roles, &boot.agent_roles, now_ns)?;
            let legacy_groups = ResourceTagStore::from_bootstrap(&boot.resource_groups, now_ns)?;
            merge_legacy_stores(&mut config, &mut meta, &legacy_roles, &legacy_groups)?;
            needs_persist = true;
        }

        // Merge CLI `--non-ambient-agent` entries into `[[agents]]` (`require_delegation = true`).
        for agent_id in non_ambient_agents {
            let trimmed = agent_id.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(existing) = config.agents.iter_mut().find(|a| a.id == trimmed) {
                existing.require_delegation = true;
            } else {
                config.agents.push(AgentRegistryEntry {
                    id: trimmed.to_string(),
                    require_delegation: true,
                    ..AgentRegistryEntry::default()
                });
            }
            needs_persist = true;
        }

        let classifier = Arc::new(config.compile_with_legacy_sources(meta.legacy_sources.clone())?);
        Ok((
            Self {
                inner: RwLock::new(RegistryInner {
                    config,
                    meta,
                    classifier,
                }),
            },
            needs_persist,
        ))
    }

    /// Returns a cheap `Arc` handle to the active compiled [`WorldClassifier`].
    pub(crate) fn classifier(&self) -> Arc<WorldClassifier> {
        Arc::clone(&read_lock(&self.inner).classifier)
    }

    /// Returns a cloned copy of the active canonical [`RegistryConfig`].
    pub(crate) fn config(&self) -> RegistryConfig {
        read_lock(&self.inner).config.clone()
    }

    /// Returns the active canonical `registry_hash`.
    pub(crate) fn registry_hash(&self) -> String {
        read_lock(&self.inner).classifier.registry_hash.clone()
    }

    /// Serializes the active registry store for `META_REGISTRY`.
    pub(crate) fn serialize_current(&self) -> Result<Vec<u8>, String> {
        let guard = read_lock(&self.inner);
        serialize_inner(&guard.config, &guard.meta)
    }

    /// Stages replacing the entire [`RegistryConfig`] (used by `PUT /v1/registry` and rollback).
    pub(crate) fn stage_replace(
        &self,
        next_config: RegistryConfig,
        now_ns: i64,
        clear_legacy_sources: bool,
    ) -> Result<StagedRegistryCommit, ApiError> {
        let guard = read_lock(&self.inner);
        let mut next_meta = guard.meta.clone();
        drop(guard);
        if clear_legacy_sources {
            next_meta.legacy_sources.clear();
        }
        for res in &next_config.resources {
            next_meta.resource_updated_ns.insert(res.id.clone(), now_ns);
        }
        for agent in &next_config.agents {
            next_meta.agent_updated_ns.insert(agent.id.clone(), now_ns);
        }
        for role in next_config.roles.keys() {
            next_meta
                .role_created_ns
                .entry(role.clone())
                .or_insert(now_ns);
            next_meta.role_updated_ns.insert(role.clone(), now_ns);
        }
        compile_staged(next_config, next_meta)
    }

    /// Stages upserting a single `[[agents]]` entry.
    pub(crate) fn stage_upsert_agent(
        &self,
        mut entry: AgentRegistryEntry,
        now_ns: i64,
    ) -> Result<StagedRegistryCommit, ApiError> {
        entry.id = entry.id.trim().to_string();
        let guard = read_lock(&self.inner);
        let mut next_cfg = guard.config.clone();
        let mut next_meta = guard.meta.clone();
        drop(guard);

        if let Some(slot) = next_cfg.agents.iter_mut().find(|a| a.id == entry.id) {
            *slot = entry.clone();
        } else {
            next_cfg.agents.push(entry.clone());
        }
        next_meta.agent_updated_ns.insert(entry.id, now_ns);
        compile_staged(next_cfg, next_meta)
    }

    /// Stages deleting a single `[[agents]]` entry by ID.
    pub(crate) fn stage_delete_agent(
        &self,
        agent_id: &str,
    ) -> Result<StagedRegistryCommit, ApiError> {
        let id = agent_id.trim();
        let guard = read_lock(&self.inner);
        let mut next_cfg = guard.config.clone();
        let mut next_meta = guard.meta.clone();
        drop(guard);

        let before = next_cfg.agents.len();
        next_cfg.agents.retain(|a| a.id != id);
        if next_cfg.agents.len() == before {
            return Err(ApiError::new(
                error_code::NOT_FOUND,
                format!("unknown registry agent `{id}`"),
            ));
        }
        next_meta.agent_updated_ns.remove(id);
        compile_staged(next_cfg, next_meta)
    }

    /// Stages upserting a single `[[resources]]` entry.
    pub(crate) fn stage_upsert_resource(
        &self,
        mut entry: ResourceRegistryEntry,
        now_ns: i64,
    ) -> Result<StagedRegistryCommit, ApiError> {
        entry.id = entry.id.trim().to_string();
        let guard = read_lock(&self.inner);
        let mut next_cfg = guard.config.clone();
        let mut next_meta = guard.meta.clone();
        drop(guard);

        if let Some(slot) = next_cfg.resources.iter_mut().find(|r| r.id == entry.id) {
            *slot = entry.clone();
        } else {
            next_cfg.resources.push(entry.clone());
        }
        next_meta.resource_updated_ns.insert(entry.id, now_ns);
        compile_staged(next_cfg, next_meta)
    }

    /// Stages deleting a single `[[resources]]` entry by ID.
    pub(crate) fn stage_delete_resource(
        &self,
        resource_id: &str,
    ) -> Result<StagedRegistryCommit, ApiError> {
        let id = resource_id.trim();
        let guard = read_lock(&self.inner);
        let mut next_cfg = guard.config.clone();
        let mut next_meta = guard.meta.clone();
        drop(guard);

        let before = next_cfg.resources.len();
        next_cfg.resources.retain(|r| r.id != id);
        if next_cfg.resources.len() == before {
            return Err(ApiError::new(
                error_code::NOT_FOUND,
                format!("unknown registry resource `{id}`"),
            ));
        }
        next_meta.resource_updated_ns.remove(id);
        compile_staged(next_cfg, next_meta)
    }

    /// Commits a previously staged & durably persisted Registry update into memory.
    pub(crate) fn commit(&self, staged: StagedRegistryCommit) {
        *write_lock(&self.inner) = staged.inner;
    }

    // -----------------------------------------------------------------------
    // Role APIs (serving BOTH `/v1/registry/roles*` and legacy `/v1/roles*`)
    // -----------------------------------------------------------------------

    /// Validates that every role in `roles` exists in the active Registry role graph.
    pub(crate) fn validate_roles_exist(&self, roles: &[String]) -> Result<Vec<String>, ApiError> {
        let guard = read_lock(&self.inner);
        let mut out = BTreeSet::new();
        for raw in roles {
            let role = validate_role_id(raw.trim())?;
            if !guard.classifier.role_graph.contains(&role) {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!("unknown role `{role}`"),
                ));
            }
            out.insert(role);
        }
        Ok(out.into_iter().collect())
    }

    /// Returns transitive effective roles map (`role_id -> sorted effective roles`).
    pub(crate) fn effective_roles_map(&self) -> BTreeMap<String, Vec<String>> {
        read_lock(&self.inner)
            .classifier
            .role_graph
            .effective_roles_map()
    }

    /// Returns compiled resource summaries.
    pub(crate) fn effective_resources(&self) -> Vec<EffectiveResourceSummary> {
        read_lock(&self.inner)
            .classifier
            .effective_resources
            .clone()
    }

    /// Lists roles and agent role bindings (serves `GET /v1/roles` and `GET /v1/registry/roles`).
    pub(crate) fn list_roles(&self) -> ListRolesResponse {
        let guard = read_lock(&self.inner);
        let mut assigned_by_role: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut bindings = Vec::new();

        for (agent_id, principal) in guard.classifier.principals.iter().chain(
            guard
                .classifier
                .wildcard_principals
                .iter()
                .map(|p| (&p.id, p)),
        ) {
            let updated_at_ns = guard
                .meta
                .agent_updated_ns
                .get(agent_id)
                .copied()
                .unwrap_or(0);
            if !principal.global_roles.is_empty() {
                for r in &principal.global_roles {
                    assigned_by_role
                        .entry(r.clone())
                        .or_default()
                        .insert(agent_id.clone());
                }
                bindings.push(AgentRoleBinding {
                    agent_id: agent_id.clone(),
                    group_id: None,
                    roles: principal.global_roles.iter().cloned().collect(),
                    updated_at_ns,
                });
            }
            for (ws, ws_roles) in &principal.workspace_roles {
                if ws_roles.is_empty() {
                    continue;
                }
                for r in ws_roles {
                    assigned_by_role
                        .entry(r.clone())
                        .or_default()
                        .insert(agent_id.clone());
                }
                bindings.push(AgentRoleBinding {
                    agent_id: agent_id.clone(),
                    group_id: Some(ws.clone()),
                    roles: ws_roles.iter().cloned().collect(),
                    updated_at_ns,
                });
            }
        }

        let roles = guard
            .classifier
            .role_graph
            .parents
            .iter()
            .map(|(role_id, parents)| RoleSummary {
                role_id: role_id.clone(),
                description: guard
                    .meta
                    .role_descriptions
                    .get(role_id)
                    .cloned()
                    .unwrap_or_default(),
                parent_roles: parents.iter().cloned().collect(),
                assigned_agents: assigned_by_role
                    .remove(role_id)
                    .map(|s| s.into_iter().collect())
                    .unwrap_or_default(),
                created_at_ns: guard
                    .meta
                    .role_created_ns
                    .get(role_id)
                    .copied()
                    .unwrap_or(0),
                updated_at_ns: guard
                    .meta
                    .role_updated_ns
                    .get(role_id)
                    .copied()
                    .unwrap_or(0),
            })
            .collect();

        ListRolesResponse { roles, bindings }
    }

    /// Stages upserting a role (serves `PUT /v1/roles/{role_id}` and `PUT /v1/registry/roles/{role_id}`).
    pub(crate) fn stage_upsert_role(
        &self,
        role_id: &str,
        req: UpsertRoleRequest,
        require_existing_parents: bool,
        now_ns: i64,
    ) -> Result<(StagedRegistryCommit, RoleSummary), ApiError> {
        let role_id = validate_role_id(role_id)?;
        let mut parent_roles = BTreeSet::new();
        for raw_parent in &req.parent_roles {
            let parent = validate_role_id(raw_parent.trim())?;
            if parent == role_id {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!("role `{role_id}` cannot inherit from itself"),
                ));
            }
            parent_roles.insert(parent);
        }

        let guard = read_lock(&self.inner);
        if require_existing_parents {
            for parent in &parent_roles {
                if !guard.classifier.role_graph.contains(parent) {
                    return Err(ApiError::new(
                        error_code::INVALID_EVENT_PAYLOAD,
                        format!("unknown parent role `{parent}`"),
                    ));
                }
            }
        }
        let mut next_cfg = guard.config.clone();
        let mut next_meta = guard.meta.clone();
        drop(guard);

        let parents_vec: Vec<String> = parent_roles.into_iter().collect();
        next_cfg.roles.insert(role_id.clone(), parents_vec.clone());
        if let Some(desc) = req.description {
            let trimmed = desc.trim().to_string();
            if trimmed.is_empty() {
                next_meta.role_descriptions.remove(&role_id);
            } else {
                next_meta.role_descriptions.insert(role_id.clone(), trimmed);
            }
        }
        let created_at_ns = *next_meta
            .role_created_ns
            .entry(role_id.clone())
            .or_insert(now_ns);
        next_meta.role_updated_ns.insert(role_id.clone(), now_ns);

        let staged = compile_staged(next_cfg, next_meta)?;
        let assigned_agents: Vec<String> = staged
            .inner
            .classifier
            .principals
            .iter()
            .chain(
                staged
                    .inner
                    .classifier
                    .wildcard_principals
                    .iter()
                    .map(|p| (&p.id, p)),
            )
            .filter(|(_, p)| {
                p.global_roles.contains(&role_id)
                    || p.workspace_roles.values().any(|s| s.contains(&role_id))
            })
            .map(|(aid, _)| aid.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let summary = RoleSummary {
            role_id: role_id.clone(),
            description: staged
                .inner
                .meta
                .role_descriptions
                .get(&role_id)
                .cloned()
                .unwrap_or_default(),
            parent_roles: parents_vec,
            assigned_agents,
            created_at_ns,
            updated_at_ns: now_ns,
        };
        Ok((staged, summary))
    }

    /// Stages deleting a role (serves `DELETE /v1/roles/{role_id}` and `DELETE /v1/registry/roles/{role_id}`).
    pub(crate) fn stage_delete_role(
        &self,
        role_id: &str,
        now_ns: i64,
    ) -> Result<(StagedRegistryCommit, DeleteRoleResponse), ApiError> {
        let role_id = validate_role_id(role_id)?;
        let guard = read_lock(&self.inner);
        if !guard.classifier.role_graph.contains(&role_id) {
            return Err(ApiError::new(
                error_code::NOT_FOUND,
                format!("unknown role `{role_id}`"),
            ));
        }
        // Reject deleting a role that is still inherited by another role.
        for (child, parents) in &guard.classifier.role_graph.parents {
            if child != &role_id && parents.contains(&role_id) {
                return Err(ApiError::new(
                    error_code::INVALID_EVENT_PAYLOAD,
                    format!(
                        "cannot delete role `{role_id}`: still inherited by child role `{child}`"
                    ),
                ));
            }
        }
        let mut next_cfg = guard.config.clone();
        let mut next_meta = guard.meta.clone();
        drop(guard);

        next_cfg.roles.remove(&role_id);
        let mut detached_bindings = 0usize;
        for agent in &mut next_cfg.agents {
            let before_g = agent.roles.len();
            agent.roles.retain(|r| r != &role_id);
            if agent.roles.len() != before_g {
                detached_bindings += 1;
                next_meta.agent_updated_ns.insert(agent.id.clone(), now_ns);
            }
            for ws_roles in agent.workspaces.values_mut() {
                let before_w = ws_roles.len();
                ws_roles.retain(|r| r != &role_id);
                if ws_roles.len() != before_w {
                    detached_bindings += 1;
                    next_meta.agent_updated_ns.insert(agent.id.clone(), now_ns);
                }
            }
            agent.workspaces.retain(|_, ws_roles| !ws_roles.is_empty());
        }
        next_meta.role_descriptions.remove(&role_id);
        next_meta.role_created_ns.remove(&role_id);
        next_meta.role_updated_ns.remove(&role_id);

        let staged = compile_staged(next_cfg, next_meta)?;
        let resp = DeleteRoleResponse {
            role_id,
            deleted: true,
            detached_bindings,
        };
        Ok((staged, resp))
    }

    /// Returns global and per-workspace direct roles for `agent_id` (`GET /v1/agents/{id}/roles`).
    pub(crate) fn get_agent_roles(&self, agent_id: &str) -> Result<AgentRolesResponse, ApiError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "agent_id must not be empty",
            ));
        }
        let guard = read_lock(&self.inner);
        let principal = guard.classifier.principals.get(agent_id).or_else(|| {
            guard
                .classifier
                .wildcard_principals
                .iter()
                .find(|p| p.id == agent_id)
        });
        let (global_roles, workspace_roles) = match principal {
            Some(p) => (
                p.global_roles.iter().cloned().collect(),
                p.workspace_roles
                    .iter()
                    .filter(|(_, s)| !s.is_empty())
                    .map(|(ws, s)| (ws.clone(), s.iter().cloned().collect()))
                    .collect(),
            ),
            None => (Vec::new(), BTreeMap::new()),
        };
        Ok(AgentRolesResponse {
            agent_id: agent_id.to_string(),
            global_roles,
            workspace_roles,
        })
    }

    /// Stages updating an agent's global or workspace-scoped roles (`PUT /v1/agents/{id}/roles`).
    pub(crate) fn stage_set_agent_roles(
        &self,
        agent_id: &str,
        req: SetAgentRolesRequest,
        now_ns: i64,
    ) -> Result<(StagedRegistryCommit, AgentRolesResponse), ApiError> {
        let agent_id = agent_id.trim();
        if agent_id.is_empty()
            || agent_id
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                "agent_id must be non-empty without whitespace or control characters",
            ));
        }
        let validated_roles = self.validate_roles_exist(&req.roles)?;
        let workspace_scope = match req.group_id {
            Some(ws) => {
                let trimmed = ws.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => None,
        };

        let guard = read_lock(&self.inner);
        let mut next_cfg = guard.config.clone();
        let mut next_meta = guard.meta.clone();
        drop(guard);

        let entry = match next_cfg.agents.iter_mut().find(|a| a.id == agent_id) {
            Some(existing) => existing,
            None => {
                next_cfg.agents.push(AgentRegistryEntry {
                    id: agent_id.to_string(),
                    ..AgentRegistryEntry::default()
                });
                next_cfg.agents.last_mut().expect("just pushed")
            }
        };

        // Preserve single-workspace representation when an agent carries a peer endpoint binding.
        if let Some(ref single_ws) = entry.workspace {
            match workspace_scope.as_deref() {
                Some(ws) if ws == single_ws => {
                    entry.roles = validated_roles;
                }
                Some(other_ws) if entry.endpoint.is_some() => {
                    return Err(ApiError::new(
                        error_code::INVALID_EVENT_PAYLOAD,
                        format!(
                            "agent `{agent_id}` has a peer endpoint bound to workspace `{single_ws}` and cannot be assigned roles in workspace `{other_ws}`"
                        ),
                    ));
                }
                Some(other_ws) => {
                    let prev_ws = entry.workspace.take().expect("checked Some");
                    let old_roles = std::mem::take(&mut entry.roles);
                    if !old_roles.is_empty() {
                        entry.workspaces.insert(prev_ws, old_roles);
                    }
                    if validated_roles.is_empty() {
                        entry.workspaces.remove(other_ws);
                    } else {
                        entry
                            .workspaces
                            .insert(other_ws.to_string(), validated_roles);
                    }
                }
                None => {
                    let prev_ws = entry.workspace.take().expect("checked Some");
                    let old_roles = std::mem::take(&mut entry.roles);
                    if !old_roles.is_empty() || entry.endpoint.is_some() {
                        entry.workspaces.insert(prev_ws, old_roles);
                    }
                    entry.roles = validated_roles;
                }
            }
        } else {
            match workspace_scope {
                None => {
                    entry.roles = validated_roles;
                }
                Some(ws) => {
                    if entry.endpoint.is_some()
                        && !entry.workspaces.is_empty()
                        && !entry.workspaces.contains_key(&ws)
                        && !validated_roles.is_empty()
                    {
                        return Err(ApiError::new(
                            error_code::INVALID_EVENT_PAYLOAD,
                            format!(
                                "agent `{agent_id}` has a peer endpoint bound to a single workspace and cannot span multiple workspaces (`{ws}`)"
                            ),
                        ));
                    }
                    if validated_roles.is_empty() {
                        if entry.endpoint.is_some()
                            && entry.workspaces.len() == 1
                            && entry.workspaces.contains_key(&ws)
                        {
                            entry.workspaces.insert(ws, Vec::new());
                        } else {
                            entry.workspaces.remove(&ws);
                        }
                    } else {
                        entry.workspaces.insert(ws, validated_roles);
                    }
                }
            }
        }

        next_meta
            .agent_updated_ns
            .insert(agent_id.to_string(), now_ns);
        let staged = compile_staged(next_cfg, next_meta)?;

        let principal = staged
            .inner
            .classifier
            .principals
            .get(agent_id)
            .or_else(|| {
                staged
                    .inner
                    .classifier
                    .wildcard_principals
                    .iter()
                    .find(|p| p.id == agent_id)
            });
        let (global_roles, workspace_roles) = match principal {
            Some(p) => (
                p.global_roles.iter().cloned().collect(),
                p.workspace_roles
                    .iter()
                    .filter(|(_, s)| !s.is_empty())
                    .map(|(ws, s)| (ws.clone(), s.iter().cloned().collect()))
                    .collect(),
            ),
            None => (Vec::new(), BTreeMap::new()),
        };
        let resp = AgentRolesResponse {
            agent_id: agent_id.to_string(),
            global_roles,
            workspace_roles,
        };
        Ok((staged, resp))
    }

    // -----------------------------------------------------------------------
    // Legacy ResourceGroup Compatibility APIs (`/v1/resources/groups*`)
    // -----------------------------------------------------------------------

    /// Lists all resources projected as legacy [`ResourceGroup`] records (`GET /v1/resources/groups`).
    pub(crate) fn list_resource_groups(&self) -> ListResourceGroupsResponse {
        let guard = read_lock(&self.inner);
        let mut groups: Vec<ResourceGroup> = guard
            .config
            .resources
            .iter()
            .filter_map(|r| resource_entry_to_legacy_group(r, &guard.meta))
            .collect();
        groups.sort_by(|a, b| a.id.cmp(&b.id));
        ListResourceGroupsResponse { groups }
    }

    /// Returns a single resource projected as a legacy [`ResourceGroup`] (`GET /v1/resources/groups/{id}`).
    pub(crate) fn get_resource_group(&self, group_id: &str) -> Result<ResourceGroup, ApiError> {
        let id = validate_resource_group_id(group_id)?;
        let guard = read_lock(&self.inner);
        guard
            .config
            .resources
            .iter()
            .find(|r| r.id == id)
            .and_then(|r| resource_entry_to_legacy_group(r, &guard.meta))
            .ok_or_else(|| {
                ApiError::new(
                    error_code::NOT_FOUND,
                    format!("unknown resource group `{id}`"),
                )
            })
    }

    /// Stages creating or updating a resource via legacy `PUT /v1/resources/groups/{id}`.
    pub(crate) fn stage_upsert_resource_group(
        &self,
        group_id: &str,
        req: UpsertResourceGroupRequest,
        now_ns: i64,
    ) -> Result<(StagedRegistryCommit, ResourceGroup), ApiError> {
        let id = validate_resource_group_id(group_id)?;
        if req.matchers.is_empty() {
            return Err(ApiError::new(
                error_code::INVALID_EVENT_PAYLOAD,
                format!("resource group `{id}` must contain at least one matcher"),
            ));
        }
        let mut matchers = Vec::with_capacity(req.matchers.len());
        for m in &req.matchers {
            matchers.push(legacy_matcher_to_shorthand(m)?);
        }
        let mut tags = Vec::new();
        for t in req
            .tags
            .iter()
            .chain(req.conf_tags.iter())
            .chain(req.integ_tags.iter())
        {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                tags.push(trimmed.to_string());
            }
        }
        let entry = ResourceRegistryEntry {
            id: id.clone(),
            enabled: req.enabled,
            description: req.description.unwrap_or_default().trim().to_string(),
            matchers,
            tags,
            shared: false,
            write_methods: None,
            read_methods: None,
            enum_values: Vec::new(),
            max_enum_size: None,
            max_bits: None,
        };
        let staged = self.stage_upsert_resource(entry.clone(), now_ns)?;
        let group = resource_entry_to_legacy_group(&entry, &staged.inner.meta)
            .expect("valid resource converts to ResourceGroup");
        Ok((staged, group))
    }

    /// Stages deleting a resource via legacy `DELETE /v1/resources/groups/{id}`.
    pub(crate) fn stage_delete_resource_group(
        &self,
        group_id: &str,
    ) -> Result<(StagedRegistryCommit, DeleteResourceGroupResponse), ApiError> {
        let id = validate_resource_group_id(group_id)?;
        let staged = self.stage_delete_resource(&id)?;
        Ok((
            staged,
            DeleteResourceGroupResponse {
                group_id: id,
                deleted: true,
            },
        ))
    }
}

fn compile_staged(
    config: RegistryConfig,
    meta: RegistryMetaExt,
) -> Result<StagedRegistryCommit, ApiError> {
    let classifier = Arc::new(
        config
            .compile_with_legacy_sources(meta.legacy_sources.clone())
            .map_err(|err| ApiError::new(error_code::REGISTRY_VALIDATION_ERROR, err))?,
    );
    let meta_bytes = serialize_inner(&config, &meta)
        .map_err(|err| ApiError::new(error_code::STORAGE_UNAVAILABLE, err))?;
    Ok(StagedRegistryCommit {
        inner: RegistryInner {
            config,
            meta,
            classifier,
        },
        meta_bytes,
    })
}

fn serialize_inner(config: &RegistryConfig, meta: &RegistryMetaExt) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&PersistedRegistryStore {
        v: REGISTRY_STORE_VERSION,
        registry: config.clone(),
        meta: meta.clone(),
    })
    .map_err(|err| format!("failed to serialize `{META_REGISTRY}`: {err}"))
}

fn legacy_matcher_to_shorthand(m: &ResourceMatcher) -> Result<String, ApiError> {
    let pat = m.pattern.trim();
    if pat.is_empty() {
        return Err(ApiError::new(
            error_code::INVALID_EVENT_PAYLOAD,
            "resource matcher pattern must not be empty",
        ));
    }
    match m.kind {
        ResourceMatcherKind::FsPath => Ok(format!("fs:{pat}")),
        ResourceMatcherKind::HttpHost => Ok(format!("net:{pat}")),
        ResourceMatcherKind::HttpUrl => {
            let path_part = match m.url_path_pattern.as_deref().map(str::trim) {
                Some(p) if !p.is_empty() => {
                    if p.starts_with('/') {
                        p.to_string()
                    } else {
                        format!("/{p}")
                    }
                }
                _ => String::new(),
            };
            match m.method.as_deref().map(str::trim) {
                Some(method) if !method.is_empty() => Ok(format!(
                    "http:{} {}{}",
                    method.to_ascii_uppercase(),
                    pat,
                    path_part
                )),
                _ => Ok(format!("http:{pat}{path_part}")),
            }
        }
        ResourceMatcherKind::McpServer => match m.tool_pattern.as_deref().map(str::trim) {
            Some(tool) if !tool.is_empty() => Ok(format!("mcp:{pat}/{tool}")),
            _ => Ok(format!("mcp:{pat}")),
        },
    }
}

fn shorthand_to_legacy_matcher(raw: &str) -> Option<ResourceMatcher> {
    let (prefix, body) = raw.trim().split_once(':')?;
    let body = body.trim();
    match prefix {
        "fs" => Some(ResourceMatcher {
            kind: ResourceMatcherKind::FsPath,
            pattern: body.to_string(),
            tool_pattern: None,
            method: None,
            url_path_pattern: None,
        }),
        "net" => Some(ResourceMatcher {
            kind: ResourceMatcherKind::HttpHost,
            pattern: body.to_string(),
            tool_pattern: None,
            method: None,
            url_path_pattern: None,
        }),
        "http" => {
            let (method, rest) = match body.split_once(' ') {
                Some((m, r)) => (Some(m.trim().to_ascii_uppercase()), r.trim()),
                None => (None, body),
            };
            let (host, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], Some(rest[idx..].to_string())),
                None => (rest, None),
            };
            Some(ResourceMatcher {
                kind: ResourceMatcherKind::HttpUrl,
                pattern: host.to_string(),
                tool_pattern: None,
                method,
                url_path_pattern: path,
            })
        }
        "mcp" => {
            let (srv, tool) = match body.split_once('/') {
                Some((s, t)) => (s.to_string(), Some(t.to_string())),
                None => (body.to_string(), None),
            };
            Some(ResourceMatcher {
                kind: ResourceMatcherKind::McpServer,
                pattern: srv,
                tool_pattern: tool,
                method: None,
                url_path_pattern: None,
            })
        }
        _ => None,
    }
}

fn resource_entry_to_legacy_group(
    res: &ResourceRegistryEntry,
    meta: &RegistryMetaExt,
) -> Option<ResourceGroup> {
    let matchers: Vec<ResourceMatcher> = res
        .matchers
        .iter()
        .filter_map(|m| shorthand_to_legacy_matcher(m))
        .collect();
    if matchers.is_empty() && res.matchers.iter().any(|m| m.starts_with("channel:")) {
        return None;
    }
    let mut tags = Vec::new();
    let mut conf_tags = Vec::new();
    let mut integ_tags = Vec::new();
    for t in &res.tags {
        if t.starts_with("res:") {
            tags.push(t.clone());
        } else if t.starts_with("secret:") || t.starts_with("meta:") {
            conf_tags.push(t.clone());
        } else if t.starts_with("untrusted:") {
            integ_tags.push(t.clone());
        }
    }
    Some(ResourceGroup {
        id: res.id.clone(),
        description: res.description.clone(),
        enabled: res.enabled,
        tags,
        conf_tags,
        integ_tags,
        matchers,
        updated_at_ns: meta.resource_updated_ns.get(&res.id).copied().unwrap_or(0),
    })
}

fn merge_legacy_stores(
    config: &mut RegistryConfig,
    meta: &mut RegistryMetaExt,
    legacy_roles: &RoleStore,
    legacy_groups: &ResourceTagStore,
) -> Result<(), String> {
    let listed_roles = legacy_roles.list();
    for role in listed_roles.roles {
        config
            .roles
            .entry(role.role_id.clone())
            .or_default()
            .extend(role.parent_roles);
        if !role.description.is_empty() {
            meta.role_descriptions
                .insert(role.role_id.clone(), role.description);
        }
        meta.role_created_ns
            .insert(role.role_id.clone(), role.created_at_ns);
        meta.role_updated_ns
            .insert(role.role_id, role.updated_at_ns);
    }

    for binding in listed_roles.bindings {
        let entry = match config.agents.iter_mut().find(|a| a.id == binding.agent_id) {
            Some(existing) => existing,
            None => {
                config.agents.push(AgentRegistryEntry {
                    id: binding.agent_id.clone(),
                    ..AgentRegistryEntry::default()
                });
                config.agents.last_mut().expect("just pushed")
            }
        };
        if let Some(single_ws) = entry.workspace.take() {
            let old = std::mem::take(&mut entry.roles);
            if !old.is_empty() {
                entry.workspaces.insert(single_ws, old);
            }
        }
        match binding.group_id {
            None => {
                for r in binding.roles {
                    if !entry.roles.contains(&r) {
                        entry.roles.push(r);
                    }
                }
            }
            Some(ws) => {
                let list = entry.workspaces.entry(ws).or_default();
                for r in binding.roles {
                    if !list.contains(&r) {
                        list.push(r);
                    }
                }
            }
        }
        meta.agent_updated_ns
            .insert(binding.agent_id, binding.updated_at_ns);
    }

    let listed_groups = legacy_groups.list();
    for group in listed_groups.groups {
        if config.resources.iter().any(|r| r.id == group.id) {
            continue;
        }
        let mut matchers = Vec::with_capacity(group.matchers.len());
        for m in &group.matchers {
            matchers.push(legacy_matcher_to_shorthand(m).map_err(|e| e.error.message)?);
        }
        let mut tags = Vec::new();
        tags.extend(group.tags);
        tags.extend(group.conf_tags);
        tags.extend(group.integ_tags);
        meta.resource_updated_ns
            .insert(group.id.clone(), group.updated_at_ns);
        config.resources.push(ResourceRegistryEntry {
            id: group.id,
            enabled: group.enabled,
            description: group.description,
            matchers,
            tags,
            shared: false,
            write_methods: None,
            read_methods: None,
            enum_values: Vec::new(),
            max_enum_size: None,
            max_bits: None,
        });
    }
    Ok(())
}
