//! Unified two-block world registry (`[[agents]]`, `[[resources]]`, optional `[roles]`),
//! compile-time validator, strongly typed [`WorldClassifier`], [`RuntimeControlsConfig`],
//! and legacy `--ifc-config` migration loader.

use std::collections::{BTreeMap, BTreeSet};

use dogwood_language::{Event, Value};
use serde::{Deserialize, Serialize};

use crate::delegation::{
    DelegationScope, glob_match, normalize_host, normalize_lexical_path, normalize_pattern_path,
    normalize_url_path, parse_host_port_shorthand, sha256_hex,
};
use crate::event::{
    ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_OTHER,
    ACTION_FS_READ, ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_NET_CONNECT,
    ACTION_SHELL_EXEC, ACTION_SHELL_SPAWN, ACTION_WEBSOCKET_CONNECT, FS_READ_OPERATION_TYPE,
    extract_namespaced_mcp_action, mcp_action_namespace_pattern,
};
use crate::taint::{
    DEFAULT_MAX_OBJECTS, DEFAULT_MAX_TASK_TTL_SECS, DEFAULT_SPREAD_ALERT_THRESHOLD, SourceRule,
    TaintLabel, default_read_methods, default_write_methods, normalize_tag,
};
use crate::wire::RequestEnvelope;

fn default_true() -> bool {
    true
}

/// Minimum allowed `runtime_controls.private_suspend_timeout_ms`.
pub const MIN_PRIVATE_SUSPEND_TIMEOUT_MS: u64 = 100;
/// Default `runtime_controls.private_suspend_timeout_ms` when omitted.
pub const DEFAULT_PRIVATE_SUSPEND_TIMEOUT_MS: u64 = 5_000;
/// Maximum allowed `runtime_controls.private_suspend_timeout_ms`.
pub const MAX_PRIVATE_SUSPEND_TIMEOUT_MS: u64 = 60_000;
/// Default and maximum allowed `runtime_controls.max_sealed_context_bytes` (64 MiB).
pub const DEFAULT_MAX_SEALED_CONTEXT_BYTES: usize = 64 * 1024 * 1024;

pub(crate) const RESERVED_SYSTEM_DIRS: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin",
    "/sys", "/tmp", "/usr", "/var",
];

/// Returns `true` when `norm_abs_dir` is `/` or one of the reserved system top-level directories.
pub(crate) fn is_reserved_system_dir(norm_abs_dir: &str) -> bool {
    norm_abs_dir == "/" || RESERVED_SYSTEM_DIRS.contains(&norm_abs_dir)
}

/// Explicit dual-plane classification declared on an `[[agents]]` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentPlane {
    /// External/public plane agent capable of outbound connectivity (`external_egress = true`).
    Public,
    /// Isolated private plane agent without external egress (`external_egress = false`).
    Private,
}

/// Effective runtime plane resolved for an `(agent_id, workspace_id)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveAgentPlane {
    /// Workspace has no exclusive private-plane governance rules (zero-overhead compatibility path).
    Ungoverned,
    /// Public/egress-capable agent inside a governed workspace (includes undeclared and wildcard agents).
    Public,
    /// Exact-ID private agent explicitly bound to the governed workspace.
    Private,
    /// Unregistered principal or out-of-scope private agent inside a governed workspace (fail-closed deny).
    UnknownDenied,
}

/// Optional endpoint declaration on an [`AgentRegistryEntry`]: either a single
/// `host[:port]` string or a list of endpoints (supporting bracketed IPv6 `[::1]:443`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EndpointSpec {
    /// Single endpoint string (for example `"agent-b.internal:8443"` or `"[::1]:443"`).
    Single(String),
    /// Multiple endpoint strings owned by the same agent.
    Multiple(Vec<String>),
}

impl EndpointSpec {
    /// Returns all endpoint strings declared by this spec.
    pub fn as_slice_vec(&self) -> Vec<&str> {
        match self {
            Self::Single(s) => vec![s.as_str()],
            Self::Multiple(v) => v.iter().map(String::as_str).collect(),
        }
    }
}

/// Principal declaration in the `[[agents]]` block of `registry.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRegistryEntry {
    /// Stable agent principal identifier (`Box::Agent`).
    #[serde(default)]
    pub id: String,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Direct role bindings (global if neither `workspace` nor `workspaces` is set,
    /// or scoped to `workspace` when `workspace` is set).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Single workspace scope for this agent's `roles` (mutually exclusive with `workspaces`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// Per-workspace direct role map (`workspace_id -> Vec<role>`), mutually exclusive with `workspace`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workspaces: BTreeMap<String, Vec<String>>,
    /// Optional network endpoint(s) identifying this agent as a peer target for A2A-over-HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<EndpointSpec>,
    /// When `true`, workload actions by this agent require a valid `Delegation Permit`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_delegation: bool,
    /// Optional explicit execution plane (`"public"` or `"private"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plane: Option<AgentPlane>,
    /// Optional explicit outbound egress capability (`true` = `Public`, `false` = `Private`).
    /// Must agree with `plane` when both are specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_egress: Option<bool>,
}

/// Resource declaration in the `[[resources]]` block of `registry.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRegistryEntry {
    /// Unique resource identifier.
    #[serde(default)]
    pub id: String,
    /// Whether this resource entry is active (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Shorthand matchers (`fs:`, `net:`, `http:`, `mcp:`, `channel:`).
    #[serde(default, rename = "match", alias = "matches")]
    pub matchers: Vec<String>,
    /// Strictly namespaced tags (`secret:*`, `meta:*`, `untrusted:*`, `res:*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// When `true`, marks this HTTP/network resource as a shared external store.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
    /// Optional HTTP write methods override for `shared = true` (default: `PUT`, `POST`, `PATCH`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_methods: Option<Vec<String>>,
    /// Optional HTTP read methods override for `shared = true` (default: `GET`, `HEAD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_methods: Option<Vec<String>>,
    /// Closed enum values for `channel:*` resources (cardinality >= 2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
    /// Optional maximum enum cardinality for `channel:*` resources when `enum_values` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_enum_size: Option<u32>,
    /// Cumulative confidentiality release budget in bits per `(agent, epoch, channel)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bits: Option<f64>,
    /// Marks this resource as accessible only to `Private` principals in `PrivateActive` mode.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exclusive_private: bool,
    /// Marks an `exclusive_private` absolute `fs:/.../**` resource as a wipeable session volume.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_wipeable: bool,
    /// Marks an `http:`, `net:`, or `mcp:` resource as dedicated to the `Private` plane.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_endpoint: bool,
    /// Optional single workspace scope binding (mutually exclusive with `workspaces`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// Optional multi-workspace scope binding (mutually exclusive with `workspace`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspaces: Vec<String>,
}

impl Default for ResourceRegistryEntry {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            description: String::new(),
            matchers: Vec::new(),
            tags: Vec::new(),
            shared: false,
            write_methods: None,
            read_methods: None,
            enum_values: Vec::new(),
            max_enum_size: None,
            max_bits: None,
            exclusive_private: false,
            private_wipeable: false,
            private_endpoint: false,
            workspace: None,
            workspaces: Vec::new(),
        }
    }
}

/// Top-level unified two-block world registry (`registry.toml`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryConfig {
    /// Optional flat role inheritance map (`child_role = ["parent_role", ...]`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub roles: BTreeMap<String, Vec<String>>,
    /// Principal declarations (`[[agents]]`).
    #[serde(default)]
    pub agents: Vec<AgentRegistryEntry>,
    /// Resource declarations (`[[resources]]`).
    #[serde(default)]
    pub resources: Vec<ResourceRegistryEntry>,
}

impl RegistryConfig {
    /// Parses a `registry.toml` string and runs strict compile-time validation.
    pub fn from_toml_str(src: &str) -> Result<Self, String> {
        let cfg: Self =
            toml::from_str(src).map_err(|err| format!("failed to parse registry.toml: {err}"))?;
        let _ = cfg.compile()?;
        Ok(cfg)
    }

    /// Serializes this registry cleanly to TOML text.
    pub fn to_toml_string(&self) -> Result<String, String> {
        toml::to_string_pretty(self)
            .map_err(|err| format!("failed to serialize registry.toml: {err}"))
    }

    /// Compiles and validates this registry into strongly typed runtime structures.
    pub fn compile(&self) -> Result<WorldClassifier, String> {
        self.compile_with_legacy_sources(Vec::new())
    }

    /// Compiles this registry along with any migrated action-scoped legacy source rules.
    pub fn compile_with_legacy_sources(
        &self,
        legacy_sources: Vec<SourceRule>,
    ) -> Result<WorldClassifier, String> {
        WorldClassifier::compile(self, legacy_sources)
    }

    /// Compiles and validates this registry in strict mode, rejecting any agent role assignment
    /// not declared under `[roles]`.
    pub fn compile_strict(&self) -> Result<WorldClassifier, String> {
        WorldClassifier::compile_strict(self, Vec::new())
    }

    /// Validates this registry in strict mode, rejecting any agent role assignment not declared
    /// under `[roles]`.
    pub fn validate_strict(&self) -> Result<(), String> {
        self.compile_strict().map(|_| ())
    }

    /// Compiles this registry and returns any structured non-fatal compilation warnings
    /// (such as agent assignments referencing roles not declared under `[roles]`).
    pub fn validate_warnings(&self) -> Result<Vec<RegistryWarning>, String> {
        Ok(self.compile()?.warnings)
    }

    /// Computes a deterministic canonical SHA-256 hex digest over this registry.
    pub fn canonical_hash(&self) -> String {
        self.canonical_hash_with_legacy_sources(&[])
    }

    /// Computes a deterministic canonical SHA-256 hex digest over this registry
    /// and any migrated action-scoped legacy source rules.
    pub fn canonical_hash_with_legacy_sources(&self, legacy_sources: &[SourceRule]) -> String {
        let mut canonical = self.clone();
        for parents in canonical.roles.values_mut() {
            parents.sort();
            parents.dedup();
        }
        canonical.agents.sort_by(|a, b| a.id.cmp(&b.id));
        for agent in &mut canonical.agents {
            agent.roles.sort();
            agent.roles.dedup();
            for ws_roles in agent.workspaces.values_mut() {
                ws_roles.sort();
                ws_roles.dedup();
            }
        }
        canonical.resources.sort_by(|a, b| a.id.cmp(&b.id));
        for res in &mut canonical.resources {
            res.tags.sort();
            res.tags.dedup();
            res.workspaces.sort();
            res.workspaces.dedup();
        }
        if legacy_sources.is_empty() {
            let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
            return sha256_hex(&bytes);
        }
        let mut canon_legacy: Vec<SourceRule> = legacy_sources
            .iter()
            .cloned()
            .map(|mut src| {
                src.conf.sort();
                src.conf.dedup();
                src.integ.sort();
                src.integ.dedup();
                src.meta_conf.sort();
                src.meta_conf.dedup();
                src
            })
            .collect();
        canon_legacy.sort_by(|a, b| {
            (&a.match_spec, &a.conf, &a.integ, &a.meta_conf).cmp(&(
                &b.match_spec,
                &b.conf,
                &b.integ,
                &b.meta_conf,
            ))
        });
        #[derive(Serialize)]
        struct CanonicalRegistryWithLegacy<'a> {
            registry: &'a RegistryConfig,
            legacy_sources: &'a [SourceRule],
        }
        let bytes = serde_json::to_vec(&CanonicalRegistryWithLegacy {
            registry: &canonical,
            legacy_sources: &canon_legacy,
        })
        .unwrap_or_default();
        sha256_hex(&bytes)
    }
}

// ---------------------------------------------------------------------------
// Strongly typed compiled world structures
// ---------------------------------------------------------------------------

/// Typed separation of resource tags after compile-time namespace validation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceTags {
    /// Content confidentiality tags (`secret:*`).
    pub conf: BTreeSet<String>,
    /// Metadata confidentiality tags (`meta:*`).
    pub meta_conf: BTreeSet<String>,
    /// Integrity defect tags (`untrusted:*`).
    pub integ: BTreeSet<String>,
    /// Static business resource tags (`res:*`), projected to `context.dbox.res_tags`.
    pub res_tags: BTreeSet<String>,
}

impl ResourceTags {
    /// Returns `true` when every tag set is empty.
    pub fn is_empty(&self) -> bool {
        self.conf.is_empty()
            && self.meta_conf.is_empty()
            && self.integ.is_empty()
            && self.res_tags.is_empty()
    }

    /// Returns `true` when any IFC taint tag (`secret:*`, `meta:*`, `untrusted:*`) is present.
    pub fn has_taint_tags(&self) -> bool {
        !self.conf.is_empty() || !self.meta_conf.is_empty() || !self.integ.is_empty()
    }

    /// Merges `other` into `self`.
    pub fn extend_from(&mut self, other: &Self) {
        self.conf.extend(other.conf.iter().cloned());
        self.meta_conf.extend(other.meta_conf.iter().cloned());
        self.integ.extend(other.integ.iter().cloned());
        self.res_tags.extend(other.res_tags.iter().cloned());
    }
}

/// Compiled principal metadata from `[[agents]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Stable agent identifier.
    pub id: String,
    /// Optional human-readable description.
    pub description: String,
    /// Global direct roles (applies across all workspaces when `single_workspace` is `None`).
    pub global_roles: BTreeSet<String>,
    /// Per-workspace direct roles (`workspace_id -> set of direct role IDs`).
    pub workspace_roles: BTreeMap<String, BTreeSet<String>>,
    /// If `Some(ws)`, this agent was declared with `workspace = "<ws>"`.
    pub single_workspace: Option<String>,
    /// Whether this agent requires a `Delegation Permit` on workload actions.
    pub require_delegation: bool,
    /// Optional explicit execution plane declared on this agent.
    pub plane: Option<AgentPlane>,
    /// Compiled peer endpoints owned by this agent.
    pub endpoints: Vec<PeerEndpoint>,
}

impl Principal {
    /// Returns the agent's direct (non-inherited) roles in `workspace_id`.
    pub fn direct_roles_in_workspace(&self, workspace_id: &str) -> BTreeSet<String> {
        let mut out = self.global_roles.clone();
        if let Some(ws_roles) = self.workspace_roles.get(workspace_id) {
            out.extend(ws_roles.iter().cloned());
        }
        out
    }

    /// Returns `true` when this principal's declared workspace scope covers `workspace_id`.
    pub fn covers_workspace(&self, workspace_id: &str) -> bool {
        if let Some(ref ws) = self.single_workspace {
            return ws == workspace_id;
        }
        if !self.workspace_roles.is_empty() {
            return self.workspace_roles.contains_key(workspace_id)
                || !self.global_roles.is_empty();
        }
        true
    }

    /// Returns the default peer workspace if unambiguously bound to a single workspace.
    pub fn default_workspace(&self) -> Option<&str> {
        if let Some(ref ws) = self.single_workspace {
            return Some(ws.as_str());
        }
        if self.workspace_roles.len() == 1 {
            return self.workspace_roles.keys().next().map(String::as_str);
        }
        None
    }
}

/// Compiled acyclic role inheritance graph (`Box::Role` DAG).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleGraph {
    /// Every registered role mapped to its direct parent roles.
    pub parents: BTreeMap<String, BTreeSet<String>>,
}

impl RoleGraph {
    /// Returns `true` if `role_id` exists in the role graph.
    pub fn contains(&self, role_id: &str) -> bool {
        self.parents.contains_key(role_id)
    }

    /// Returns the transitive closure (including the seed roles themselves) in deterministic order.
    pub fn expand<'a, I>(&self, seeds: I) -> BTreeSet<String>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut visited = BTreeSet::new();
        let mut stack: Vec<String> = seeds
            .into_iter()
            .filter(|r| !r.is_empty())
            .map(ToString::to_string)
            .collect();
        while let Some(role) = stack.pop() {
            if visited.insert(role.clone())
                && let Some(parents) = self.parents.get(&role)
            {
                for parent in parents {
                    if !visited.contains(parent) {
                        stack.push(parent.clone());
                    }
                }
            }
        }
        visited
    }

    /// Returns `(direct_parents_of_agent, role_parent_edges)` for Cedar entity injection.
    pub fn role_edges_for(&self, effective_roles: &BTreeSet<String>) -> Vec<(String, Vec<String>)> {
        let mut edges = Vec::new();
        for role in effective_roles {
            let direct_parents: Vec<String> = self
                .parents
                .get(role)
                .map(|ps| {
                    ps.iter()
                        .filter(|p| effective_roles.contains(*p))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            edges.push((role.clone(), direct_parents));
        }
        edges
    }

    /// Returns a map from every role ID to its sorted transitive effective roles (including itself).
    pub fn effective_roles_map(&self) -> BTreeMap<String, Vec<String>> {
        self.parents
            .keys()
            .map(|role| {
                let expanded: Vec<String> = self
                    .expand(std::iter::once(role.as_str()))
                    .into_iter()
                    .collect();
                (role.clone(), expanded)
            })
            .collect()
    }
}

/// Compiled peer agent network endpoint from `[[agents]].endpoint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEndpoint {
    /// Normalized lowercase hostname or canonical IPv6 literal.
    pub host: String,
    /// Optional TCP port (`None` matches any port).
    pub port: Option<u16>,
    /// Owning peer agent ID (`Box::Agent`).
    pub agent_id: String,
    /// Optional peer workspace ID (`Box::Resource`).
    pub workspace_id: Option<String>,
}

impl PeerEndpoint {
    /// Returns `true` if `(host, port)` matches this peer endpoint.
    pub fn matches(&self, host: &str, port: Option<u16>) -> bool {
        let req_host = normalize_host(host);
        !self.host.is_empty() && self.host == req_host && (self.port.is_none() || self.port == port)
    }
}

/// Compiled `fs:<glob>` selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesystemSelector {
    /// Owning resource ID.
    pub resource_id: String,
    /// Normalized path glob pattern.
    pub pattern: String,
    /// Typed tags attached when matched.
    pub tags: ResourceTags,
}

impl FilesystemSelector {
    /// Returns `true` when normalized `path` matches this selector.
    pub fn matches(&self, path: &str) -> bool {
        normalize_lexical_path(path).is_ok_and(|norm| glob_match(&self.pattern, &norm))
    }
}

/// Compiled `net:<host[:port]>` selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSelector {
    /// Owning resource ID.
    pub resource_id: String,
    /// Normalized lowercase host/IPv6 pattern.
    pub host_pattern: String,
    /// Optional TCP port filter.
    pub port: Option<u16>,
    /// Typed tags attached when matched.
    pub tags: ResourceTags,
}

impl NetworkSelector {
    /// Returns `true` when `(host, port)` matches this selector.
    pub fn matches(&self, host: &str, port: Option<u16>) -> bool {
        let req_host = normalize_host(host);
        !req_host.is_empty()
            && glob_match(&self.host_pattern, &req_host)
            && (self.port.is_none() || self.port == port)
    }
}

/// Compiled `http:[METHOD ]<host[:port]>[/<path_glob>]` selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpSelector {
    /// Owning resource ID.
    pub resource_id: String,
    /// Optional uppercase HTTP method filter.
    pub method: Option<String>,
    /// Normalized lowercase host/IPv6 pattern.
    pub host_pattern: String,
    /// Optional TCP port filter.
    pub port: Option<u16>,
    /// Optional normalized URL path glob pattern.
    pub path_pattern: Option<String>,
    /// Typed tags attached when matched.
    pub tags: ResourceTags,
}

impl HttpSelector {
    /// Returns `true` when `(method, host, port, path)` matches this selector.
    pub fn matches(
        &self,
        method: Option<&str>,
        host: &str,
        port: Option<u16>,
        path: Option<&str>,
    ) -> bool {
        if let Some(ref req_m) = self.method {
            let Some(m) = method else {
                return false;
            };
            if !m.trim().eq_ignore_ascii_case(req_m) {
                return false;
            }
        }
        let req_host = normalize_host(host);
        if req_host.is_empty() || !glob_match(&self.host_pattern, &req_host) {
            return false;
        }
        if self.port.is_some() && self.port != port {
            return false;
        }
        if let Some(ref pat) = self.path_pattern {
            let Some(raw_path) = path else {
                return false;
            };
            if !normalize_url_path(raw_path).is_ok_and(|norm| glob_match(pat, &norm)) {
                return false;
            }
        }
        true
    }
}

/// Compiled `mcp:<server>[/<tool_glob>]` selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSelector {
    /// Owning resource ID.
    pub resource_id: String,
    /// MCP server glob pattern.
    pub server_pattern: String,
    /// Optional MCP tool glob pattern.
    pub tool_pattern: Option<String>,
    /// Typed tags attached when matched.
    pub tags: ResourceTags,
}

impl McpSelector {
    /// Returns `true` when `(server, tool)` matches this selector.
    pub fn matches(&self, server: &str, tool: Option<&str>) -> bool {
        if !glob_match(&self.server_pattern, server) {
            return false;
        }
        match self.tool_pattern.as_deref() {
            None => true,
            Some(pat) => tool.is_some_and(|t| glob_match(pat, t)),
        }
    }

    /// Returns `true` when a normalized Cedar namespace `server_ns` (or an optional mapped
    /// raw server name `server_alias`) and `tool` match this selector.
    pub fn matches_namespaced(
        &self,
        server_ns: &str,
        server_alias: Option<&str>,
        tool: Option<&str>,
    ) -> bool {
        let server_matches = server_alias.is_some_and(|s| glob_match(&self.server_pattern, s))
            || glob_match(&self.server_pattern, server_ns)
            || glob_match(
                &mcp_action_namespace_pattern(&self.server_pattern),
                server_ns,
            );
        if !server_matches {
            return false;
        }
        match self.tool_pattern.as_deref() {
            None => true,
            Some(pat) => tool.is_some_and(|t| glob_match(pat, t)),
        }
    }
}

/// Operation direction against a shared [`ExternalStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreOp {
    /// HTTP write propagating principal taint into the shared store object.
    Write,
    /// HTTP read propagating stored object taint back into the reading principal.
    Read,
    /// Method matching neither configured write nor read methods.
    Other,
}

/// Compiled shared external storage resource (`shared = true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalStore {
    /// Owning resource ID.
    pub resource_id: String,
    /// Normalized lowercase host/IPv6 pattern.
    pub host_pattern: String,
    /// Optional TCP port filter.
    pub port: Option<u16>,
    /// Optional normalized URL path glob pattern.
    pub path_pattern: Option<String>,
    /// Uppercase HTTP methods treated as writes.
    pub write_methods: Vec<String>,
    /// Uppercase HTTP methods treated as reads.
    pub read_methods: Vec<String>,
}

impl ExternalStore {
    /// Returns `true` if `(host, port, path)` matches this shared external store.
    pub fn matches(&self, host: &str, port: Option<u16>, path: &str) -> bool {
        let req_host = normalize_host(host);
        if req_host.is_empty() || !glob_match(&self.host_pattern, &req_host) {
            return false;
        }
        if self.port.is_some() && self.port != port {
            return false;
        }
        match self.path_pattern.as_deref() {
            None => true,
            Some(pat) => normalize_url_path(path).is_ok_and(|norm| glob_match(pat, &norm)),
        }
    }

    /// Classifies an HTTP method as [`StoreOp::Write`], [`StoreOp::Read`], or [`StoreOp::Other`].
    pub fn classify_method(&self, method: &str) -> StoreOp {
        let upper = method.trim().to_ascii_uppercase();
        if self.write_methods.iter().any(|m| m == &upper) {
            StoreOp::Write
        } else if self.read_methods.iter().any(|m| m == &upper) {
            StoreOp::Read
        } else {
            StoreOp::Other
        }
    }
}

/// Compiled low-bandwidth typed A2A channel (`match = ["channel:<name>"]`).
#[derive(Debug, Clone, PartialEq)]
pub struct TypedChannel {
    /// Owning resource ID.
    pub resource_id: String,
    /// Unique channel name referenced by `envelope.typed_channel`.
    pub name: String,
    /// Closed enum values declared in `registry.toml` (empty when migrated from `max_enum_size`).
    pub enum_values: Vec<String>,
    /// Effective maximum closed-enum cardinality (`>= 2`).
    pub max_enum_size: u32,
    /// Cumulative confidentiality release budget in bits per `(agent, epoch, channel)`.
    pub max_bits: f64,
}

/// Summary of a compiled resource exposed via `/v1/registry` and `/v1/verification/bundle`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectiveResourceSummary {
    /// Resource identifier.
    pub id: String,
    /// Whether the resource is active.
    pub enabled: bool,
    /// Configured shorthand matchers.
    #[serde(default)]
    pub matchers: Vec<String>,
    /// Compiled content confidentiality tags (`secret:*`).
    #[serde(default)]
    pub conf_tags: Vec<String>,
    /// Compiled metadata confidentiality tags (`meta:*`).
    #[serde(default)]
    pub meta_conf_tags: Vec<String>,
    /// Compiled integrity defect tags (`untrusted:*`).
    #[serde(default)]
    pub integ_tags: Vec<String>,
    /// Compiled static business resource tags (`res:*`).
    #[serde(default)]
    pub res_tags: Vec<String>,
    /// Whether this resource is a shared external store.
    #[serde(default)]
    pub shared: bool,
    /// Configured write methods when `shared == true`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_methods: Vec<String>,
    /// Configured read methods when `shared == true`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_methods: Vec<String>,
    /// Channel name when this resource declares a typed channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_name: Option<String>,
    /// Declared enum values when this resource declares a typed channel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
    /// Effective max enum size when this resource declares a typed channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_enum_size: Option<u32>,
    /// Configured bit budget when this resource declares a typed channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bits: Option<f64>,
    /// Whether this resource is restricted to the exclusive private plane.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exclusive_private: bool,
    /// Whether this exclusive filesystem resource is a wipeable session volume.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_wipeable: bool,
    /// Whether this network/HTTP/MCP resource is dedicated to the private plane.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_endpoint: bool,
    /// Workspace scope list bound to this resource (empty means global).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspaces: Vec<String>,
}

impl Default for EffectiveResourceSummary {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            matchers: Vec::new(),
            conf_tags: Vec::new(),
            meta_conf_tags: Vec::new(),
            integ_tags: Vec::new(),
            res_tags: Vec::new(),
            shared: false,
            write_methods: Vec::new(),
            read_methods: Vec::new(),
            channel_name: None,
            enum_values: Vec::new(),
            max_enum_size: None,
            max_bits: None,
            exclusive_private: false,
            private_wipeable: false,
            private_endpoint: false,
            workspaces: Vec::new(),
        }
    }
}

/// Classification output for a single target resource path, endpoint, or MCP tool.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceClassification {
    /// Typed tag sets matched across all enabled selectors.
    pub tags: ResourceTags,
    /// Matching resource IDs in deterministic sorted order.
    pub matched_resource_ids: BTreeSet<String>,
}

impl ResourceClassification {
    /// Builds the full-content [`TaintLabel`] (`conf ∪ meta_conf`, `integ`).
    pub fn content_label(&self) -> TaintLabel {
        TaintLabel::from_tags(
            self.tags
                .conf
                .iter()
                .chain(self.tags.meta_conf.iter())
                .cloned(),
            self.tags.integ.iter().cloned(),
        )
    }

    /// Builds the metadata-only [`TaintLabel`] (`meta_conf`, `∅`).
    pub fn metadata_label(&self) -> TaintLabel {
        TaintLabel::from_tags(
            self.tags.meta_conf.iter().cloned(),
            std::iter::empty::<String>(),
        )
    }

    /// Returns `true` when no resource matched.
    pub fn is_empty(&self) -> bool {
        self.matched_resource_ids.is_empty() && self.tags.is_empty()
    }
}

/// Separate classification results for source and destination paths of `fs:move`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsMoveClassification {
    /// Classification of `move_src` (or event `path` when `move_src` is absent).
    pub src: ResourceClassification,
    /// Classification of `move_dst` when present.
    pub dst: ResourceClassification,
}

impl FsMoveClassification {
    /// Returns combined `res_tags` across both source and destination.
    pub fn combined_res_tags(&self) -> BTreeSet<String> {
        let mut out = self.src.tags.res_tags.clone();
        out.extend(self.dst.tags.res_tags.iter().cloned());
        out
    }
}

/// Classification output for an `http:request` combining network/HTTP selectors, peers,
/// and shared external stores.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpClassification {
    /// Combined tag classification from matching `net:` and `http:` selectors.
    pub resource: ResourceClassification,
    /// Matched peer endpoint if targeting another registered agent.
    pub peer: Option<PeerEndpoint>,
    /// Matched shared external store and operation direction, if any.
    pub external_store: Option<(ExternalStore, StoreOp)>,
}

/// Resolved direct and transitive roles for a principal in a workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedRoleSet {
    /// Direct roles bound to `(agent_id, workspace_id)` intersected with Agent Key allowed roles
    /// (never expanded through DAG inheritance). Projected to `context.dbox.direct_roles`.
    pub direct_roles: BTreeSet<String>,
    /// Effective transitive roles attached as `Box::Role` parents for Cedar `principal in Box::Role::"..."`.
    pub effective_roles: BTreeSet<String>,
    /// Parent role edges for every role in `effective_roles`.
    pub role_edges: Vec<(String, Vec<String>)>,
}

impl ResolvedRoleSet {
    /// Returns `true` when both `direct_roles` and `effective_roles` are empty.
    pub fn is_empty(&self) -> bool {
        self.direct_roles.is_empty() && self.effective_roles.is_empty()
    }
}

/// Unified classification output for an entire Dogwood event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventClassification {
    /// Content taint label (`secret:* ∪ meta:*`, `untrusted:*`) for full content reads / inputs.
    pub content_label: TaintLabel,
    /// Metadata-only taint label (`meta:*`, `∅`) for metadata-only filesystem reads.
    pub metadata_label: TaintLabel,
    /// Static `res:*` tags projected to `context.dbox.res_tags`.
    pub res_tags: BTreeSet<String>,
    /// Separate source/destination classifications when `action == "fs:move"`.
    pub fs_move: Option<FsMoveClassification>,
    /// Matched peer endpoint for `http:request`, if any.
    pub peer: Option<PeerEndpoint>,
    /// Matched shared external store and operation direction for `http:request`, if any.
    pub external_store: Option<(ExternalStore, StoreOp)>,
}

/// Classification output identifying whether an event touches any `exclusive_private`
/// or `private_endpoint` resource, or targets a `Private`-plane principal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExclusiveEventMatch {
    /// Matched `exclusive_private = true` resource IDs mapped to their allowed workspace scopes
    /// (an empty set indicates `AllWorkspaces`).
    pub exclusive_private_resources: BTreeMap<String, BTreeSet<String>>,
    /// Matched `private_endpoint = true` resource IDs mapped to their allowed workspace scopes
    /// (an empty set indicates `AllWorkspaces`).
    pub private_endpoint_resources: BTreeMap<String, BTreeSet<String>>,
    /// Matched `Private`-plane target agent ID for `agent:message`, `agent:handoff`, or peer `http:request`.
    pub targets_private_agent: Option<String>,
    /// Target workspace identifier for `agent:message` or `agent:handoff`, when present.
    pub target_workspace: Option<String>,
    /// Whether the event is an outbound network/tool egress action (`http:request`, `net:connect`,
    /// `websocket:connect`, `mcp:call`, or namespaced MCP invocation).
    pub is_egress_action: bool,
    /// For `net:connect`, `true` iff at least one host/IP field was present and every present
    /// target matched an enabled `private_endpoint = true` resource.
    pub all_net_targets_private_endpoint: bool,
    /// Whether a `shell:spawn` request omitted `readable_mounts` or `writable_mounts`.
    pub shell_spawn_missing_mounts: bool,
    /// `true` when any `exclusive_private` resource matched (or `shell:spawn` lacked mounts while
    /// at least one `exclusive_private` `fs:` resource is enabled).
    pub matched_exclusive_private: bool,
    /// `true` when any `private_endpoint` resource matched.
    pub matched_private_endpoint: bool,
}

impl ExclusiveEventMatch {
    /// Returns `true` when no exclusive resource, private endpoint, or private-agent target matched.
    pub fn is_empty(&self) -> bool {
        !self.matched_exclusive_private
            && !self.matched_private_endpoint
            && self.targets_private_agent.is_none()
    }

    /// Returns `true` when any `exclusive_private` or `private_endpoint` resource matched.
    pub fn any_exclusive_or_endpoint(&self) -> bool {
        self.matched_exclusive_private || self.matched_private_endpoint
    }

    /// Returns `true` when every matched `exclusive_private` and `private_endpoint` resource
    /// covers `workspace_id`.
    pub fn allowed_in_workspace(&self, workspace_id: &str) -> bool {
        let excl_ok = self
            .exclusive_private_resources
            .values()
            .all(|ws| ws.is_empty() || ws.contains(workspace_id));
        let ep_ok = self
            .private_endpoint_resources
            .values()
            .all(|ws| ws.is_empty() || ws.contains(workspace_id));
        excl_ok && ep_ok
    }
}

/// Stable warning code emitted when an `[[agents]]` entry assigns a role not declared under `[roles]`.
pub const WARN_UNDECLARED_AGENT_ROLE: &str = "UNDECLARED_AGENT_ROLE";
/// Stable warning code emitted when a workspace enables `exclusive_private` resources without any `Private` exact-ID agent covering it.
pub const WARN_EXCLUSIVE_RESOURCE_WITHOUT_PRIVATE_AGENT: &str =
    "EXCLUSIVE_RESOURCE_WITHOUT_PRIVATE_AGENT";

/// Structured non-fatal warning emitted during World Registry compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryWarning {
    /// Stable machine-readable warning code (for example [`WARN_UNDECLARED_AGENT_ROLE`]).
    pub code: String,
    /// Human-readable diagnostic message naming the affected entity and role.
    pub message: String,
    /// Agent principal identifier associated with this warning, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Role identifier associated with this warning, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Workspace identifier associated with this warning, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
}

impl std::fmt::Display for RegistryWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Returns `true` when an `[[agents]].id` value is a wildcard glob fallback pattern.
pub fn is_wildcard_agent_id(id: &str) -> bool {
    id.contains('*')
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExclusiveScope {
    AllWorkspaces,
    Workspaces(BTreeSet<String>),
}

impl ExclusiveScope {
    fn covers(&self, workspace_id: &str) -> bool {
        match self {
            Self::AllWorkspaces => true,
            Self::Workspaces(set) => set.contains(workspace_id),
        }
    }

    fn as_set(&self) -> BTreeSet<String> {
        match self {
            Self::AllWorkspaces => BTreeSet::new(),
            Self::Workspaces(set) => set.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExclusiveResourceMeta {
    resource_id: String,
    exclusive_private: bool,
    private_wipeable: bool,
    private_endpoint: bool,
    scope: ExclusiveScope,
    wipeable_dir_prefixes: Vec<String>,
    fs_patterns: Vec<String>,
}

/// Compiled, immutable world classifier used uniformly across every kernel and PDP path.
#[derive(Debug, Clone, Default)]
pub struct WorldClassifier {
    /// Compiled role DAG.
    pub role_graph: RoleGraph,
    /// Compiled exact-ID principals indexed by `agent_id`.
    pub principals: BTreeMap<String, Principal>,
    /// Compiled wildcard fallback principals (`[[agents]].id` containing `*`), used only when
    /// no exact-ID principal matches; never grant `direct_roles`.
    pub wildcard_principals: Vec<Principal>,
    /// Compiled peer endpoints across all agents.
    pub peers: Vec<PeerEndpoint>,
    /// Compiled enabled filesystem selectors.
    pub fs_selectors: Vec<FilesystemSelector>,
    /// Compiled enabled network selectors.
    pub net_selectors: Vec<NetworkSelector>,
    /// Compiled enabled HTTP selectors.
    pub http_selectors: Vec<HttpSelector>,
    /// Compiled enabled MCP selectors.
    pub mcp_selectors: Vec<McpSelector>,
    /// Compiled enabled shared external stores.
    pub external_stores: Vec<ExternalStore>,
    /// Compiled enabled typed channels keyed by channel name.
    pub typed_channels: BTreeMap<String, TypedChannel>,
    /// Optional legacy action-scoped source rules preserved for `--ifc-config` compatibility.
    pub legacy_sources: Vec<SourceRule>,
    /// Effective resource summaries for inspection and verification bundles.
    pub effective_resources: Vec<EffectiveResourceSummary>,
    /// Structured non-fatal warnings emitted during compilation (for example undeclared agent roles).
    pub warnings: Vec<RegistryWarning>,
    /// Canonical SHA-256 hex digest of the source [`RegistryConfig`].
    pub registry_hash: String,
    /// Precomputed fast-path flag indicating whether any private-plane declaration exists.
    has_private_plane_rules: bool,
    /// `true` when at least one enabled `exclusive_private` resource applies to all workspaces.
    all_workspaces_governed: bool,
    /// Governed workspace IDs explicitly scoped by enabled `exclusive_private` resources.
    governed_workspaces: BTreeSet<String>,
    /// Compiled metadata for enabled `exclusive_private` / `private_endpoint` resources.
    exclusive_resources: BTreeMap<String, ExclusiveResourceMeta>,
    /// `true` when at least one enabled `exclusive_private` resource contains an `fs:` selector.
    has_exclusive_fs_resources: bool,
    /// Enabled `fs:` patterns from resources where `private_wipeable == false`.
    non_wipeable_fs_patterns: Vec<(String, String)>,
}

impl WorldClassifier {
    /// Compiles and validates a [`RegistryConfig`] plus optional legacy source rules in
    /// migration-compatible mode, emitting structured [`RegistryWarning`] entries for any
    /// agent-assigned role not declared under `[roles]`.
    pub fn compile(
        config: &RegistryConfig,
        legacy_sources: Vec<SourceRule>,
    ) -> Result<Self, String> {
        Self::compile_with_mode(config, legacy_sources, false)
    }

    /// Compiles and validates a [`RegistryConfig`] plus optional legacy source rules in strict
    /// mode, rejecting any agent role assignment not declared under `[roles]`.
    pub fn compile_strict(
        config: &RegistryConfig,
        legacy_sources: Vec<SourceRule>,
    ) -> Result<Self, String> {
        Self::compile_with_mode(config, legacy_sources, true)
    }

    /// Returns human-readable warning messages emitted during compilation.
    pub fn warning_messages(&self) -> Vec<String> {
        self.warnings.iter().map(|w| w.message.clone()).collect()
    }

    fn compile_with_mode(
        config: &RegistryConfig,
        legacy_sources: Vec<SourceRule>,
        strict_roles: bool,
    ) -> Result<Self, String> {
        let mut role_graph = RoleGraph::default();
        let mut seen_role_keys = BTreeSet::new();
        for (raw_role, raw_parents) in &config.roles {
            let role = validate_identifier(raw_role, "role id")?;
            if !seen_role_keys.insert(role.clone()) {
                return Err(format!("duplicate role id '{role}' in [roles]"));
            }
            let mut validated_parents = Vec::with_capacity(raw_parents.len());
            for raw_parent in raw_parents {
                validated_parents.push(validate_identifier(raw_parent, "parent role id")?);
            }
            role_graph.parents.entry(role.clone()).or_default();
            for parent in validated_parents {
                role_graph
                    .parents
                    .entry(role.clone())
                    .or_default()
                    .insert(parent.clone());
                role_graph.parents.entry(parent).or_default();
            }
        }
        // Snapshot roles declared under `[roles]` (including explicit leaves and parent-only
        // references) before inspecting agent assignments so implicit agent-only roles can be
        // flagged or rejected cleanly.
        let declared_roles: BTreeSet<String> = role_graph.parents.keys().cloned().collect();
        let mut warnings: Vec<RegistryWarning> = Vec::new();
        let mut record_assigned_role = |agent_id: &str,
                                        workspace: Option<&str>,
                                        role: &str,
                                        graph: &mut RoleGraph|
         -> Result<(), String> {
            if !declared_roles.contains(role) {
                let message = match workspace {
                    Some(ws) => format!(
                        "agent '{agent_id}' assigns undeclared role '{role}' in workspace '{ws}' (not declared under [roles])"
                    ),
                    None => format!(
                        "agent '{agent_id}' assigns undeclared role '{role}' (not declared under [roles])"
                    ),
                };
                if strict_roles {
                    return Err(message);
                }
                warnings.push(RegistryWarning {
                    code: WARN_UNDECLARED_AGENT_ROLE.to_string(),
                    message,
                    agent_id: Some(agent_id.to_string()),
                    role: Some(role.to_string()),
                    workspace: workspace.map(ToString::to_string),
                });
            }
            graph.parents.entry(role.to_string()).or_default();
            Ok(())
        };

        let mut principals = BTreeMap::new();
        let mut wildcard_principals = Vec::new();
        let mut seen_agent_ids = BTreeSet::new();
        let mut peers: Vec<PeerEndpoint> = Vec::new();
        let mut has_private_plane_rules = false;

        for (idx, agent) in config.agents.iter().enumerate() {
            let id = validate_identifier(&agent.id, &format!("agents[{idx}].id"))?;
            if !seen_agent_ids.insert(id.clone()) {
                return Err(format!("duplicate agent id '{id}' in [[agents]]"));
            }
            if agent.plane.is_some() || agent.external_egress.is_some() {
                has_private_plane_rules = true;
            }
            let declared_plane = resolve_declared_plane(&id, agent.plane, agent.external_egress)?;
            let is_wildcard = is_wildcard_agent_id(&id);
            if is_wildcard && declared_plane == Some(AgentPlane::Private) {
                return Err(format!(
                    "wildcard agent '{id}' cannot declare `plane = \"private\"` or `external_egress = false`"
                ));
            }
            if is_wildcard && agent.endpoint.is_some() {
                return Err(format!("wildcard agent '{id}' cannot declare `endpoint`"));
            }
            if agent.workspace.is_some() && !agent.workspaces.is_empty() {
                return Err(format!(
                    "agent '{id}' cannot specify both `workspace` and `workspaces`"
                ));
            }

            let mut global_roles = BTreeSet::new();
            let mut workspace_roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let single_workspace = match agent.workspace.as_deref() {
                Some(ws) => Some(validate_identifier(
                    ws,
                    &format!("agents[{idx}].workspace"),
                )?),
                None => None,
            };

            if let Some(ref ws) = single_workspace {
                let ws_set = workspace_roles.entry(ws.clone()).or_default();
                for raw_role in &agent.roles {
                    let role = validate_identifier(raw_role, &format!("agents[{idx}].roles"))?;
                    record_assigned_role(&id, Some(ws.as_str()), &role, &mut role_graph)?;
                    ws_set.insert(role);
                }
            } else {
                for raw_role in &agent.roles {
                    let role = validate_identifier(raw_role, &format!("agents[{idx}].roles"))?;
                    record_assigned_role(&id, None, &role, &mut role_graph)?;
                    global_roles.insert(role);
                }
                for (raw_ws, raw_roles) in &agent.workspaces {
                    let ws = validate_identifier(raw_ws, &format!("agents[{idx}].workspaces key"))?;
                    let ws_set = workspace_roles.entry(ws.clone()).or_default();
                    for raw_role in raw_roles {
                        let role = validate_identifier(
                            raw_role,
                            &format!("agents[{idx}].workspaces[{raw_ws}]"),
                        )?;
                        record_assigned_role(&id, Some(ws.as_str()), &role, &mut role_graph)?;
                        ws_set.insert(role);
                    }
                }
            }

            let mut principal_workspace = single_workspace.clone();
            if principal_workspace.is_none() && workspace_roles.len() == 1 {
                principal_workspace = workspace_roles.keys().next().cloned();
            }

            let mut agent_endpoints = Vec::new();
            if let Some(ref spec) = agent.endpoint {
                let raw_eps = spec.as_slice_vec();
                if raw_eps.is_empty() {
                    return Err(format!("agent '{id}' endpoint list must not be empty"));
                }
                for raw_ep in raw_eps {
                    let (host, port) = parse_host_port_shorthand(raw_ep).map_err(|err| {
                        format!("agent '{id}' invalid endpoint '{raw_ep}': {err}")
                    })?;
                    if host.contains('/') {
                        return Err(format!(
                            "agent '{id}' invalid endpoint '{raw_ep}': host must not contain '/'"
                        ));
                    }
                    // Reject duplicate or overlapping endpoint ownership across distinct agents.
                    for existing in &peers {
                        if existing.agent_id != id
                            && existing.host == host
                            && (existing.port.is_none() || port.is_none() || existing.port == port)
                        {
                            return Err(format!(
                                "duplicate endpoint ownership: endpoint '{raw_ep}' conflicts with agent '{}'",
                                existing.agent_id
                            ));
                        }
                    }
                    let ep = PeerEndpoint {
                        host,
                        port,
                        agent_id: id.clone(),
                        workspace_id: principal_workspace.clone(),
                    };
                    if !agent_endpoints.contains(&ep) {
                        agent_endpoints.push(ep.clone());
                        peers.push(ep);
                    }
                }
            }

            let compiled_principal = Principal {
                id: id.clone(),
                description: agent.description.trim().to_string(),
                global_roles,
                workspace_roles,
                single_workspace,
                require_delegation: agent.require_delegation,
                plane: declared_plane,
                endpoints: agent_endpoints,
            };
            if is_wildcard {
                wildcard_principals.push(compiled_principal);
            } else {
                principals.insert(id, compiled_principal);
            }
        }

        validate_role_graph_acyclic(&role_graph)?;

        let mut seen_res_ids = BTreeSet::new();
        let mut fs_selectors = Vec::new();
        let mut net_selectors = Vec::new();
        let mut http_selectors = Vec::new();
        let mut mcp_selectors = Vec::new();
        let mut external_stores = Vec::new();
        let mut typed_channels: BTreeMap<String, TypedChannel> = BTreeMap::new();
        let mut effective_resources = Vec::new();
        let mut all_workspaces_governed = false;
        let mut governed_workspaces = BTreeSet::new();
        let mut exclusive_resources: BTreeMap<String, ExclusiveResourceMeta> = BTreeMap::new();
        let mut has_exclusive_fs_resources = false;
        let mut enabled_wipeable_entries: Vec<(String, Vec<String>)> = Vec::new();
        let mut non_wipeable_fs_patterns: Vec<(String, String)> = Vec::new();
        let mut exclusive_check_scopes: Vec<ExclusiveScope> = Vec::new();

        for (idx, res) in config.resources.iter().enumerate() {
            let id = validate_identifier(&res.id, &format!("resources[{idx}].id"))?;
            if !seen_res_ids.insert(id.clone()) {
                return Err(format!("duplicate resource id '{id}' in [[resources]]"));
            }
            if res.matchers.is_empty() {
                return Err(format!(
                    "resource '{id}' must declare at least one `match` expression"
                ));
            }
            if res.workspace.is_some() && !res.workspaces.is_empty() {
                return Err(format!(
                    "resource '{id}' cannot specify both `workspace` and `workspaces`"
                ));
            }
            let scope = if let Some(ref raw_ws) = res.workspace {
                let ws = validate_identifier(raw_ws, &format!("resources[{idx}].workspace"))?;
                ExclusiveScope::Workspaces(BTreeSet::from([ws]))
            } else if !res.workspaces.is_empty() {
                let mut set = BTreeSet::new();
                for (widx, raw_ws) in res.workspaces.iter().enumerate() {
                    let ws = validate_identifier(
                        raw_ws,
                        &format!("resources[{idx}].workspaces[{widx}]"),
                    )?;
                    set.insert(ws);
                }
                ExclusiveScope::Workspaces(set)
            } else {
                ExclusiveScope::AllWorkspaces
            };

            let tags = parse_and_validate_resource_tags(&id, &res.tags)?;

            let mut parsed_fs = Vec::new();
            let mut parsed_net = Vec::new();
            let mut parsed_http = Vec::new();
            let mut parsed_mcp = Vec::new();
            let mut parsed_channels = Vec::new();

            for raw_matcher in &res.matchers {
                match parse_resource_matcher(&id, raw_matcher, &tags)? {
                    ParsedMatcher::Fs(s) => parsed_fs.push(s),
                    ParsedMatcher::Net(s) => parsed_net.push(s),
                    ParsedMatcher::Http(s) => parsed_http.push(s),
                    ParsedMatcher::Mcp(s) => parsed_mcp.push(s),
                    ParsedMatcher::Channel(name) => parsed_channels.push(name),
                }
            }

            if res.exclusive_private {
                if res.shared {
                    return Err(format!(
                        "resource '{id}' cannot set both `exclusive_private = true` and `shared = true`"
                    ));
                }
                if !parsed_channels.is_empty() {
                    return Err(format!(
                        "resource '{id}' cannot set `exclusive_private = true` on a `channel:` matcher"
                    ));
                }
            }

            let mut wipeable_dir_prefixes = Vec::new();
            if res.private_wipeable {
                if !res.exclusive_private {
                    return Err(format!(
                        "resource '{id}' sets `private_wipeable = true` without `exclusive_private = true`"
                    ));
                }
                if parsed_fs.is_empty()
                    || !parsed_net.is_empty()
                    || !parsed_http.is_empty()
                    || !parsed_mcp.is_empty()
                    || !parsed_channels.is_empty()
                {
                    return Err(format!(
                        "resource '{id}' sets `private_wipeable = true` and must contain only `fs:` matchers"
                    ));
                }
                for raw_matcher in &res.matchers {
                    let prefix = parse_private_wipeable_dir_prefix(&id, raw_matcher)?;
                    wipeable_dir_prefixes.push(prefix);
                }
            }

            if res.private_endpoint {
                if res.shared {
                    return Err(format!(
                        "resource '{id}' cannot set both `private_endpoint = true` and `shared = true`"
                    ));
                }
                if res.private_wipeable {
                    return Err(format!(
                        "resource '{id}' cannot set both `private_endpoint = true` and `private_wipeable = true`"
                    ));
                }
                if !parsed_fs.is_empty() || !parsed_channels.is_empty() {
                    return Err(format!(
                        "resource '{id}' sets `private_endpoint = true`, which is only valid for `http:`, `net:`, and `mcp:` matchers"
                    ));
                }
                if parsed_http.is_empty() && parsed_net.is_empty() && parsed_mcp.is_empty() {
                    return Err(format!(
                        "resource '{id}' sets `private_endpoint = true` but has no `http:`, `net:`, or `mcp:` matcher"
                    ));
                }
                if !tags.integ.is_empty() {
                    return Err(format!(
                        "resource '{id}' sets `private_endpoint = true` and cannot carry `untrusted:*` tags"
                    ));
                }
            }

            let mut resolved_write_methods = Vec::new();
            let mut resolved_read_methods = Vec::new();
            let mut parsed_stores = Vec::new();
            if res.shared {
                if parsed_http.is_empty() && parsed_net.is_empty() {
                    return Err(format!(
                        "resource '{id}' sets `shared = true` but has no `http:` or `net:` matcher"
                    ));
                }
                if let Some(method_sel) = parsed_http.iter().find(|h| h.method.is_some()) {
                    return Err(format!(
                        "resource '{id}' sets `shared = true` and cannot use explicit HTTP method filter `{}` in `http:` matcher; configure `write_methods` and `read_methods` instead",
                        method_sel.method.as_deref().unwrap_or("")
                    ));
                }
                resolved_write_methods = normalize_http_methods(
                    res.write_methods
                        .as_deref()
                        .unwrap_or(&default_write_methods()),
                    &id,
                    "write_methods",
                )?;
                resolved_read_methods = normalize_http_methods(
                    res.read_methods
                        .as_deref()
                        .unwrap_or(&default_read_methods()),
                    &id,
                    "read_methods",
                )?;
                for h in &parsed_http {
                    parsed_stores.push(ExternalStore {
                        resource_id: id.clone(),
                        host_pattern: h.host_pattern.clone(),
                        port: h.port,
                        path_pattern: h.path_pattern.clone(),
                        write_methods: resolved_write_methods.clone(),
                        read_methods: resolved_read_methods.clone(),
                    });
                }
                for n in &parsed_net {
                    parsed_stores.push(ExternalStore {
                        resource_id: id.clone(),
                        host_pattern: n.host_pattern.clone(),
                        port: n.port,
                        path_pattern: None,
                        write_methods: resolved_write_methods.clone(),
                        read_methods: resolved_read_methods.clone(),
                    });
                }
            } else if res.write_methods.is_some() || res.read_methods.is_some() {
                return Err(format!(
                    "resource '{id}' specifies `write_methods`/`read_methods` without `shared = true`"
                ));
            }

            let mut channel_summary: Option<(String, Vec<String>, u32, f64)> = None;
            if !parsed_channels.is_empty() {
                if parsed_channels.len() > 1 {
                    return Err(format!(
                        "resource '{id}' may declare at most one `channel:` matcher"
                    ));
                }
                let ch_name = parsed_channels.remove(0);
                let enum_values: Vec<String> = res
                    .enum_values
                    .iter()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .collect();
                let effective_enum_size = if !enum_values.is_empty() {
                    let unique: BTreeSet<&str> = enum_values.iter().map(String::as_str).collect();
                    if unique.len() != enum_values.len() {
                        return Err(format!(
                            "resource '{id}' channel '{ch_name}' has duplicate `enum_values`"
                        ));
                    }
                    if enum_values.len() < 2 {
                        return Err(format!(
                            "resource '{id}' channel '{ch_name}' must declare at least 2 `enum_values`"
                        ));
                    }
                    u32::try_from(enum_values.len()).map_err(|_| {
                        format!("resource '{id}' channel '{ch_name}' has too many enum_values")
                    })?
                } else if let Some(sz) = res.max_enum_size {
                    if sz < 2 {
                        return Err(format!(
                            "resource '{id}' channel '{ch_name}' `max_enum_size` must be at least 2"
                        ));
                    }
                    sz
                } else {
                    return Err(format!(
                        "resource '{id}' channel '{ch_name}' must declare `enum_values` (at least 2 values)"
                    ));
                };
                let max_bits = res.max_bits.ok_or_else(|| {
                    format!("resource '{id}' channel '{ch_name}' must specify `max_bits`")
                })?;
                if !max_bits.is_finite() || max_bits < 0.0 {
                    return Err(format!(
                        "resource '{id}' channel '{ch_name}' `max_bits` must be finite and non-negative"
                    ));
                }
                channel_summary = Some((
                    ch_name.clone(),
                    enum_values.clone(),
                    effective_enum_size,
                    max_bits,
                ));
                if res.enabled {
                    if typed_channels.contains_key(&ch_name) {
                        return Err(format!(
                            "duplicate typed channel name '{ch_name}' across enabled resources"
                        ));
                    }
                    typed_channels.insert(
                        ch_name.clone(),
                        TypedChannel {
                            resource_id: id.clone(),
                            name: ch_name,
                            enum_values,
                            max_enum_size: effective_enum_size,
                            max_bits,
                        },
                    );
                }
            } else if !res.enum_values.is_empty()
                || res.max_enum_size.is_some()
                || res.max_bits.is_some()
            {
                return Err(format!(
                    "resource '{id}' specifies channel fields (`enum_values`/`max_bits`) without a `channel:` matcher"
                ));
            }

            if res.enabled {
                if res.exclusive_private || res.private_wipeable || res.private_endpoint {
                    has_private_plane_rules = true;
                }
                if res.exclusive_private {
                    match &scope {
                        ExclusiveScope::AllWorkspaces => {
                            all_workspaces_governed = true;
                        }
                        ExclusiveScope::Workspaces(ws_set) => {
                            governed_workspaces.extend(ws_set.iter().cloned());
                        }
                    }
                    exclusive_check_scopes.push(scope.clone());
                    if !parsed_fs.is_empty() {
                        has_exclusive_fs_resources = true;
                    }
                }
                if res.private_wipeable {
                    enabled_wipeable_entries.push((id.clone(), wipeable_dir_prefixes.clone()));
                } else {
                    for sel in &parsed_fs {
                        non_wipeable_fs_patterns.push((id.clone(), sel.pattern.clone()));
                    }
                }
                if res.exclusive_private || res.private_endpoint {
                    exclusive_resources.insert(
                        id.clone(),
                        ExclusiveResourceMeta {
                            resource_id: id.clone(),
                            exclusive_private: res.exclusive_private,
                            private_wipeable: res.private_wipeable,
                            private_endpoint: res.private_endpoint,
                            scope: scope.clone(),
                            wipeable_dir_prefixes,
                            fs_patterns: parsed_fs.iter().map(|s| s.pattern.clone()).collect(),
                        },
                    );
                }
                fs_selectors.extend(parsed_fs);
                net_selectors.extend(parsed_net);
                http_selectors.extend(parsed_http);
                mcp_selectors.extend(parsed_mcp);
                external_stores.extend(parsed_stores);
            }

            let summary_workspaces: Vec<String> = scope.as_set().into_iter().collect();
            let (channel_name, enum_values, max_enum_size, max_bits) = match channel_summary {
                Some((n, ev, sz, mb)) => (Some(n), ev, Some(sz), Some(mb)),
                None => (None, Vec::new(), None, None),
            };
            effective_resources.push(EffectiveResourceSummary {
                id,
                enabled: res.enabled,
                matchers: res.matchers.clone(),
                conf_tags: tags.conf.into_iter().collect(),
                meta_conf_tags: tags.meta_conf.into_iter().collect(),
                integ_tags: tags.integ.into_iter().collect(),
                res_tags: tags.res_tags.into_iter().collect(),
                shared: res.shared,
                write_methods: resolved_write_methods,
                read_methods: resolved_read_methods,
                channel_name,
                enum_values,
                max_enum_size,
                max_bits,
                exclusive_private: res.exclusive_private,
                private_wipeable: res.private_wipeable,
                private_endpoint: res.private_endpoint,
                workspaces: summary_workspaces,
            });
        }

        // Verify every enabled `private_wipeable` directory prefix is strictly disjoint from
        // every enabled `private_wipeable == false` `fs:` resource pattern.
        for (wipe_id, prefixes) in &enabled_wipeable_entries {
            for prefix in prefixes {
                for (other_id, other_pat) in &non_wipeable_fs_patterns {
                    if wipe_dir_overlaps_fs_pattern(prefix, other_pat, false) {
                        return Err(format!(
                            "private_wipeable resource '{wipe_id}' directory '{prefix}' overlaps non-wipeable fs resource '{other_id}' pattern '{other_pat}'"
                        ));
                    }
                }
            }
        }

        // Emit structured warnings for governed workspaces lacking any covering `Private` exact-ID agent.
        let mut warned_missing_private_all = false;
        let mut warned_missing_private_ws = BTreeSet::new();
        for scope in &exclusive_check_scopes {
            match scope {
                ExclusiveScope::AllWorkspaces => {
                    let has_private = principals
                        .values()
                        .any(|p| p.plane == Some(AgentPlane::Private));
                    if !has_private && !warned_missing_private_all {
                        warned_missing_private_all = true;
                        warnings.push(RegistryWarning {
                            code: WARN_EXCLUSIVE_RESOURCE_WITHOUT_PRIVATE_AGENT.to_string(),
                            message: "registry enables global exclusive_private resource without any exact-ID plane = \"private\" agent".to_string(),
                            agent_id: None,
                            role: None,
                            workspace: None,
                        });
                    }
                }
                ExclusiveScope::Workspaces(ws_set) => {
                    for ws in ws_set {
                        let has_private = principals.values().any(|p| {
                            p.plane == Some(AgentPlane::Private) && p.covers_workspace(ws)
                        });
                        if !has_private && warned_missing_private_ws.insert(ws.clone()) {
                            warnings.push(RegistryWarning {
                                code: WARN_EXCLUSIVE_RESOURCE_WITHOUT_PRIVATE_AGENT.to_string(),
                                message: format!(
                                    "workspace '{ws}' enables exclusive_private resource without any covering exact-ID plane = \"private\" agent"
                                ),
                                agent_id: None,
                                role: None,
                                workspace: Some(ws.clone()),
                            });
                        }
                    }
                }
            }
        }

        for (idx, src) in legacy_sources.iter().enumerate() {
            src.parsed_scope().map_err(|err| {
                format!(
                    "invalid legacy source[{idx}] match '{}': {err}",
                    src.match_spec
                )
            })?;
        }

        effective_resources.sort_by(|a, b| a.id.cmp(&b.id));

        let registry_hash = config.canonical_hash_with_legacy_sources(&legacy_sources);
        Ok(Self {
            role_graph,
            principals,
            wildcard_principals,
            peers,
            fs_selectors,
            net_selectors,
            http_selectors,
            mcp_selectors,
            external_stores,
            typed_channels,
            legacy_sources,
            effective_resources,
            warnings,
            registry_hash,
            has_private_plane_rules,
            all_workspaces_governed,
            governed_workspaces,
            exclusive_resources,
            has_exclusive_fs_resources,
            non_wipeable_fs_patterns,
        })
    }

    /// Returns `true` when any agent declares `plane`/`external_egress` or any enabled resource
    /// declares `exclusive_private`, `private_wipeable`, or `private_endpoint`.
    pub fn has_private_plane_rules(&self) -> bool {
        self.has_private_plane_rules
    }

    /// Returns `true` when `workspace_id` is governed by at least one enabled `exclusive_private`
    /// resource (including global `AllWorkspaces` resources).
    pub fn is_private_plane_governed_workspace(&self, workspace_id: &str) -> bool {
        self.all_workspaces_governed || self.governed_workspaces.contains(workspace_id)
    }

    /// Returns the set of workspace IDs explicitly scoped by enabled `exclusive_private` resources.
    pub fn all_private_plane_governed_workspaces(&self) -> &BTreeSet<String> {
        &self.governed_workspaces
    }

    /// Resolves the effective dual-plane category for `(agent_id, workspace_id)`.
    pub fn resolve_agent_plane(&self, agent_id: &str, workspace_id: &str) -> EffectiveAgentPlane {
        if !self.is_private_plane_governed_workspace(workspace_id) {
            return EffectiveAgentPlane::Ungoverned;
        }
        if let Some(exact) = self.principals.get(agent_id) {
            if exact.plane == Some(AgentPlane::Private) {
                return if exact.covers_workspace(workspace_id) {
                    EffectiveAgentPlane::Private
                } else {
                    EffectiveAgentPlane::UnknownDenied
                };
            }
            return EffectiveAgentPlane::Public;
        }
        if self
            .wildcard_principals
            .iter()
            .any(|wc| glob_match(&wc.id, agent_id))
        {
            return EffectiveAgentPlane::Public;
        }
        EffectiveAgentPlane::UnknownDenied
    }

    /// Validates that `normalized_abs_dir` falls within an enabled `exclusive_private &&
    /// private_wipeable` resource covering `workspace_id` and does not overlap any enabled
    /// non-wipeable `fs:` resource. Returns the matching resource ID.
    pub fn validate_private_wipeable_dir(
        &self,
        workspace_id: &str,
        normalized_abs_dir: &str,
    ) -> Result<String, String> {
        if !normalized_abs_dir.starts_with('/') {
            return Err(format!(
                "private work dir '{normalized_abs_dir}' must be an absolute path"
            ));
        }
        let lex = normalize_lexical_path(normalized_abs_dir)?;
        if lex != normalized_abs_dir {
            return Err(format!(
                "private work dir '{normalized_abs_dir}' must already be lexically normalized (expected '{lex}')"
            ));
        }
        if is_reserved_system_dir(normalized_abs_dir) {
            return Err(format!(
                "private work dir '{normalized_abs_dir}' must not be root or a reserved system directory"
            ));
        }

        let matched = self.exclusive_resources.values().find(|meta| {
            meta.exclusive_private
                && meta.private_wipeable
                && meta.scope.covers(workspace_id)
                && meta
                    .wipeable_dir_prefixes
                    .iter()
                    .any(|prefix| path_is_same_or_descendant(normalized_abs_dir, prefix))
        });
        let Some(meta) = matched else {
            return Err(format!(
                "private work dir '{normalized_abs_dir}' is not covered by any enabled exclusive_private && private_wipeable resource for workspace '{workspace_id}'"
            ));
        };

        for (other_id, other_pat) in &self.non_wipeable_fs_patterns {
            if wipe_dir_overlaps_fs_pattern(normalized_abs_dir, other_pat, false) {
                return Err(format!(
                    "private work dir '{normalized_abs_dir}' overlaps non-wipeable fs resource '{other_id}' pattern '{other_pat}'"
                ));
            }
        }

        Ok(meta.resource_id.clone())
    }

    /// Classifies whether `event` (and optional `envelope`) matches any enabled
    /// `exclusive_private` or `private_endpoint` resource or targets a `Private` principal.
    pub fn classify_exclusive_event(
        &self,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        mcp_ns_map: Option<&BTreeMap<String, String>>,
    ) -> ExclusiveEventMatch {
        let mut out = ExclusiveEventMatch::default();
        if !self.has_private_plane_rules {
            return out;
        }

        let record_resource_ids = |res_ids: &BTreeSet<String>, out: &mut ExclusiveEventMatch| {
            for res_id in res_ids {
                if let Some(meta) = self.exclusive_resources.get(res_id) {
                    if meta.exclusive_private {
                        out.matched_exclusive_private = true;
                        out.exclusive_private_resources
                            .entry(res_id.clone())
                            .or_insert_with(|| meta.scope.as_set());
                    }
                    if meta.private_endpoint {
                        out.matched_private_endpoint = true;
                        out.private_endpoint_resources
                            .entry(res_id.clone())
                            .or_insert_with(|| meta.scope.as_set());
                    }
                }
            }
        };

        let mark_all_exclusive_fs = |out: &mut ExclusiveEventMatch| {
            for meta in self.exclusive_resources.values() {
                if meta.exclusive_private && !meta.fs_patterns.is_empty() {
                    out.matched_exclusive_private = true;
                    out.exclusive_private_resources
                        .entry(meta.resource_id.clone())
                        .or_insert_with(|| meta.scope.as_set());
                }
            }
        };

        let check_mounts = |mounts: Option<&[String]>, out: &mut ExclusiveEventMatch| match mounts {
            None => {
                out.shell_spawn_missing_mounts = true;
                if self.has_exclusive_fs_resources {
                    mark_all_exclusive_fs(out);
                }
            }
            Some(list) => {
                for raw_mount in list {
                    let Ok(norm_mount) = normalize_lexical_path(raw_mount) else {
                        if self.has_exclusive_fs_resources {
                            mark_all_exclusive_fs(out);
                        }
                        continue;
                    };
                    if !norm_mount.starts_with('/') {
                        if self.has_exclusive_fs_resources {
                            mark_all_exclusive_fs(out);
                        }
                        continue;
                    }
                    for meta in self.exclusive_resources.values() {
                        if meta.exclusive_private
                            && meta
                                .fs_patterns
                                .iter()
                                .any(|pat| wipe_dir_overlaps_fs_pattern(&norm_mount, pat, true))
                        {
                            out.matched_exclusive_private = true;
                            out.exclusive_private_resources
                                .entry(meta.resource_id.clone())
                                .or_insert_with(|| meta.scope.as_set());
                        }
                    }
                }
            }
        };

        match action {
            ACTION_FS_READ | ACTION_FS_WRITE | ACTION_FS_DELETE | ACTION_FS_OTHER => {
                if let Some(path) = input_str(event, "path") {
                    let cls = self.classify_fs_path(path);
                    record_resource_ids(&cls.matched_resource_ids, &mut out);
                }
            }
            ACTION_FS_MOVE => {
                let src = envelope
                    .and_then(|e| e.move_src.as_deref())
                    .or_else(|| input_str(event, "path"));
                let dst = envelope.and_then(|e| e.move_dst.as_deref());
                let mv = self.classify_fs_move(src, dst);
                record_resource_ids(&mv.src.matched_resource_ids, &mut out);
                record_resource_ids(&mv.dst.matched_resource_ids, &mut out);
            }
            ACTION_SHELL_EXEC => {
                if let Some(cwd) = input_str(event, "cwd") {
                    let cls = self.classify_fs_path(cwd);
                    record_resource_ids(&cls.matched_resource_ids, &mut out);
                }
            }
            ACTION_SHELL_SPAWN => {
                if let Some(prog) = input_str(event, "program_path") {
                    let cls = self.classify_fs_path(prog);
                    record_resource_ids(&cls.matched_resource_ids, &mut out);
                }
                if let Some(cwd) = input_str(event, "cwd") {
                    let cls = self.classify_fs_path(cwd);
                    record_resource_ids(&cls.matched_resource_ids, &mut out);
                }
                check_mounts(
                    envelope.and_then(|e| e.writable_mounts.as_deref()),
                    &mut out,
                );
                check_mounts(
                    envelope.and_then(|e| e.readable_mounts.as_deref()),
                    &mut out,
                );
            }
            ACTION_HTTP_REQUEST => {
                out.is_egress_action = true;
                if let Some(host) = input_str(event, "host") {
                    let port = input_port(event);
                    let method = input_str(event, "method");
                    let path = input_str(event, "path");
                    let http = self.classify_http(method, host, port, path);
                    record_resource_ids(&http.resource.matched_resource_ids, &mut out);
                    if let Some(peer) = http.peer
                        && self
                            .principals
                            .get(&peer.agent_id)
                            .is_some_and(|p| p.plane == Some(AgentPlane::Private))
                    {
                        out.targets_private_agent = Some(peer.agent_id);
                        out.target_workspace = peer.workspace_id;
                    }
                }
            }
            ACTION_NET_CONNECT => {
                out.is_egress_action = true;
                let port = input_port(event);
                let hosts = net_hosts(event);
                let mut all_ep = !hosts.is_empty();
                for host in hosts {
                    let cls = self.classify_net(host, port);
                    record_resource_ids(&cls.matched_resource_ids, &mut out);
                    let host_matches_ep = cls.matched_resource_ids.iter().any(|res_id| {
                        self.exclusive_resources
                            .get(res_id)
                            .is_some_and(|m| m.private_endpoint)
                    });
                    if !host_matches_ep {
                        all_ep = false;
                    }
                }
                out.all_net_targets_private_endpoint = all_ep;
            }
            ACTION_WEBSOCKET_CONNECT => {
                out.is_egress_action = true;
                if let Some(host) = input_str(event, "host") {
                    let port = input_port(event);
                    let path = input_str(event, "path");
                    let cls = self.classify_websocket(host, port, path);
                    record_resource_ids(&cls.matched_resource_ids, &mut out);
                }
            }
            ACTION_MCP_CALL => {
                out.is_egress_action = true;
                if let Some(server) = input_str(event, "server") {
                    let tool = input_str(event, "tool");
                    let cls = self.classify_mcp(server, tool);
                    record_resource_ids(&cls.matched_resource_ids, &mut out);
                }
            }
            ACTION_AGENT_MESSAGE | ACTION_AGENT_HANDOFF => {
                out.target_workspace = input_str(event, "to_group").map(ToString::to_string);
                if let Some(target_agent) = input_str(event, "to_agent")
                    && self
                        .principals
                        .get(target_agent)
                        .is_some_and(|p| p.plane == Some(AgentPlane::Private))
                {
                    out.targets_private_agent = Some(target_agent.to_string());
                }
            }
            _ => {
                if let Some((server_ns, tool)) = extract_namespaced_mcp_action(event) {
                    out.is_egress_action = true;
                    let server_alias = mcp_ns_map
                        .and_then(|map| map.get(server_ns))
                        .map(String::as_str);
                    let cls = self.classify_mcp_namespaced(server_ns, server_alias, Some(tool));
                    record_resource_ids(&cls.matched_resource_ids, &mut out);
                }
            }
        }

        out
    }

    /// Returns whether `agent_id` requires a `Delegation Permit` per `[[agents]]`
    /// (exact-ID entries take precedence over wildcard fallback patterns).
    pub fn agent_requires_delegation(&self, agent_id: &str) -> bool {
        if let Some(exact) = self.principals.get(agent_id) {
            return exact.require_delegation;
        }
        self.wildcard_principals
            .iter()
            .filter(|p| glob_match(&p.id, agent_id))
            .any(|p| p.require_delegation)
    }

    /// Returns direct and effective transitive roles for `(agent_id, workspace_id)`,
    /// intersected with optional `Agent Key` allowed roles (`key_roles`).
    ///
    /// - Exact-ID `[[agents]]` entries take precedence over wildcard fallback entries.
    /// - `direct_roles` is STRICTLY exact-ID only: the intersection of exact-match Registry
    ///   direct roles and `key_roles` (never expanded via DAG inheritance and never granted by
    ///   wildcard fallback patterns).
    /// - `effective_roles` is the transitive expansion of matched Registry roles (exact-ID, or
    ///   matching wildcard fallbacks when no exact-ID entry exists) intersected with the
    ///   transitive expansion of `key_roles` when `key_roles` is non-empty.
    pub fn resolve_roles(
        &self,
        agent_id: &str,
        workspace_id: &str,
        key_roles: Option<&[String]>,
    ) -> ResolvedRoleSet {
        let (reg_direct, reg_effective) = if let Some(exact) = self.principals.get(agent_id) {
            let direct = exact.direct_roles_in_workspace(workspace_id);
            let effective = self.role_graph.expand(direct.iter().map(String::as_str));
            (direct, effective)
        } else {
            let mut fallback_roles = BTreeSet::new();
            for wc in &self.wildcard_principals {
                if glob_match(&wc.id, agent_id) {
                    fallback_roles.extend(wc.direct_roles_in_workspace(workspace_id));
                }
            }
            let effective = self
                .role_graph
                .expand(fallback_roles.iter().map(String::as_str));
            // Security invariant: wildcard fallback entries NEVER grant `direct_roles`.
            (BTreeSet::new(), effective)
        };

        let (direct_roles, effective_roles) = match key_roles {
            Some(bound) if !bound.is_empty() => {
                let bound_set: BTreeSet<String> = bound
                    .iter()
                    .map(|r| r.trim().to_string())
                    .filter(|r| !r.is_empty())
                    .collect();
                let direct: BTreeSet<String> =
                    reg_direct.intersection(&bound_set).cloned().collect();
                let key_effective = self.role_graph.expand(bound_set.iter().map(String::as_str));
                let effective: BTreeSet<String> = reg_effective
                    .intersection(&key_effective)
                    .cloned()
                    .collect();
                (direct, effective)
            }
            _ => (reg_direct, reg_effective),
        };

        let role_edges = self.role_graph.role_edges_for(&effective_roles);
        ResolvedRoleSet {
            direct_roles,
            effective_roles,
            role_edges,
        }
    }

    /// Classifies a single filesystem path uniformly across `fs:read`, `fs:write`, `fs:move`,
    /// `fs:delete`, and `fs:other`.
    pub fn classify_fs_path(&self, path: &str) -> ResourceClassification {
        let mut out = ResourceClassification::default();
        for sel in &self.fs_selectors {
            if sel.matches(path) {
                out.tags.extend_from(&sel.tags);
                out.matched_resource_ids.insert(sel.resource_id.clone());
            }
        }
        out
    }

    /// Returns `true` if any enabled `fs:` selector or legacy `fs:` source matches `path`.
    pub fn is_dynamic_fs_path(&self, path: &str) -> bool {
        if self.fs_selectors.iter().any(|sel| sel.matches(path)) {
            return true;
        }
        let Ok(norm) = normalize_lexical_path(path) else {
            return true;
        };
        for src in &self.legacy_sources {
            if let Ok(scope) = src.parsed_scope()
                && scope.action.starts_with("fs:")
            {
                if scope.selectors.is_empty() {
                    return true;
                }
                for (k, v) in &scope.selectors {
                    if k == "path"
                        && normalize_pattern_path(v).is_ok_and(|pat| glob_match(&pat, &norm))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Separately classifies `move_src` and `move_dst` for `fs:move` using the exact same
    /// filesystem selectors as `fs:read` and `fs:write`.
    pub fn classify_fs_move(
        &self,
        src_path: Option<&str>,
        dst_path: Option<&str>,
    ) -> FsMoveClassification {
        FsMoveClassification {
            src: src_path
                .map(|p| self.classify_fs_path(p))
                .unwrap_or_default(),
            dst: dst_path
                .map(|p| self.classify_fs_path(p))
                .unwrap_or_default(),
        }
    }

    /// Classifies an L4 network target `(host, port)`.
    pub fn classify_net(&self, host: &str, port: Option<u16>) -> ResourceClassification {
        let mut out = ResourceClassification::default();
        for sel in &self.net_selectors {
            if sel.matches(host, port) {
                out.tags.extend_from(&sel.tags);
                out.matched_resource_ids.insert(sel.resource_id.clone());
            }
        }
        out
    }

    /// Classifies an `http:request` across `net:` selectors, `http:` selectors, peers,
    /// and shared external stores.
    pub fn classify_http(
        &self,
        method: Option<&str>,
        host: &str,
        port: Option<u16>,
        path: Option<&str>,
    ) -> HttpClassification {
        let mut resource = self.classify_net(host, port);
        for sel in &self.http_selectors {
            if sel.matches(method, host, port, path) {
                resource.tags.extend_from(&sel.tags);
                resource
                    .matched_resource_ids
                    .insert(sel.resource_id.clone());
            }
        }
        let peer = self.find_peer(host, port).cloned();
        let store_path = path.unwrap_or("/");
        let external_store = self
            .find_external_store(host, port, store_path)
            .map(|store| {
                let op = method
                    .map(|m| store.classify_method(m))
                    .unwrap_or(StoreOp::Other);
                (store.clone(), op)
            });
        HttpClassification {
            resource,
            peer,
            external_store,
        }
    }

    /// Classifies a `websocket:connect` target across `net:` and `http:` selectors.
    pub fn classify_websocket(
        &self,
        host: &str,
        port: Option<u16>,
        path: Option<&str>,
    ) -> ResourceClassification {
        let mut out = self.classify_net(host, port);
        for sel in &self.http_selectors {
            if sel.matches(Some("GET"), host, port, path) {
                out.tags.extend_from(&sel.tags);
                out.matched_resource_ids.insert(sel.resource_id.clone());
            }
        }
        out
    }

    /// Classifies an `mcp:call` invocation by `(server, tool)`.
    pub fn classify_mcp(&self, server: &str, tool: Option<&str>) -> ResourceClassification {
        let mut out = ResourceClassification::default();
        for sel in &self.mcp_selectors {
            if sel.matches(server, tool) {
                out.tags.extend_from(&sel.tags);
                out.matched_resource_ids.insert(sel.resource_id.clone());
            }
        }
        out
    }

    /// Classifies a per-tool namespaced MCP invocation (`<ServerNs>::Action::"<tool>"`)
    /// using an optional registered `server_alias` mapping and normalized namespace matching.
    pub fn classify_mcp_namespaced(
        &self,
        server_ns: &str,
        server_alias: Option<&str>,
        tool: Option<&str>,
    ) -> ResourceClassification {
        let mut out = ResourceClassification::default();
        for sel in &self.mcp_selectors {
            if sel.matches_namespaced(server_ns, server_alias, tool) {
                out.tags.extend_from(&sel.tags);
                out.matched_resource_ids.insert(sel.resource_id.clone());
            }
        }
        out
    }

    /// Finds the peer endpoint owning `(host, port)`, if any.
    pub fn find_peer(&self, host: &str, port: Option<u16>) -> Option<&PeerEndpoint> {
        self.peers.iter().find(|p| p.matches(host, port))
    }

    /// Finds the first matching shared external store for `(host, port, path)`.
    pub fn find_external_store(
        &self,
        host: &str,
        port: Option<u16>,
        path: &str,
    ) -> Option<&ExternalStore> {
        self.external_stores
            .iter()
            .find(|s| s.matches(host, port, path))
    }

    /// Finds a configured typed channel by name.
    pub fn find_typed_channel(&self, name: &str) -> Option<&TypedChannel> {
        self.typed_channels.get(name.trim())
    }

    /// Returns `true` if the registry contains any taint-producing resources, peers,
    /// shared external stores, typed channels, or legacy sources.
    pub fn has_ifc_rules(&self) -> bool {
        self.fs_selectors.iter().any(|s| s.tags.has_taint_tags())
            || self.net_selectors.iter().any(|s| s.tags.has_taint_tags())
            || self.http_selectors.iter().any(|s| s.tags.has_taint_tags())
            || self.mcp_selectors.iter().any(|s| s.tags.has_taint_tags())
            || !self.peers.is_empty()
            || !self.external_stores.is_empty()
            || !self.typed_channels.is_empty()
            || !self.legacy_sources.is_empty()
    }

    /// Uniformly classifies any Dogwood event (and optional envelope) through the compiled
    /// selectors and any migrated legacy source rules.
    pub fn classify_event(
        &self,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) -> EventClassification {
        self.classify_event_with_mcp_servers(action, event, envelope, None)
    }

    /// Uniformly classifies any Dogwood event with an optional `namespace -> server` lookup
    /// table for per-tool namespaced MCP actions (`<ServerNs>::Action::"<tool>"`).
    pub fn classify_event_with_mcp_servers(
        &self,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        mcp_namespace_to_server: Option<&BTreeMap<String, String>>,
    ) -> EventClassification {
        let mut out = EventClassification::default();

        match action {
            ACTION_FS_READ | ACTION_FS_WRITE | ACTION_FS_DELETE | ACTION_FS_OTHER => {
                if let Some(path) = input_str(event, "path") {
                    let cls = self.classify_fs_path(path);
                    out.content_label.join_in_place(&cls.content_label());
                    out.metadata_label.join_in_place(&cls.metadata_label());
                    out.res_tags.extend(cls.tags.res_tags);
                }
            }
            ACTION_FS_MOVE => {
                let src = envelope
                    .and_then(|e| e.move_src.as_deref())
                    .or_else(|| input_str(event, "path"));
                let dst = envelope.and_then(|e| e.move_dst.as_deref());
                let mv = self.classify_fs_move(src, dst);
                out.content_label.join_in_place(&mv.src.content_label());
                out.metadata_label.join_in_place(&mv.src.metadata_label());
                out.res_tags = mv.combined_res_tags();
                out.fs_move = Some(mv);
            }
            ACTION_NET_CONNECT => {
                let port = input_port(event);
                for host in net_hosts(event) {
                    let cls = self.classify_net(host, port);
                    out.content_label.join_in_place(&cls.content_label());
                    out.metadata_label.join_in_place(&cls.metadata_label());
                    out.res_tags.extend(cls.tags.res_tags);
                }
            }
            ACTION_HTTP_REQUEST => {
                if let Some(host) = input_str(event, "host") {
                    let port = input_port(event);
                    let method = input_str(event, "method");
                    let path = input_str(event, "path");
                    let http = self.classify_http(method, host, port, path);
                    out.content_label
                        .join_in_place(&http.resource.content_label());
                    out.metadata_label
                        .join_in_place(&http.resource.metadata_label());
                    out.res_tags.extend(http.resource.tags.res_tags);
                    out.peer = http.peer;
                    out.external_store = http.external_store;
                }
            }
            ACTION_WEBSOCKET_CONNECT => {
                if let Some(host) = input_str(event, "host") {
                    let port = input_port(event);
                    let path = input_str(event, "path");
                    let cls = self.classify_websocket(host, port, path);
                    out.content_label.join_in_place(&cls.content_label());
                    out.metadata_label.join_in_place(&cls.metadata_label());
                    out.res_tags.extend(cls.tags.res_tags);
                }
            }
            ACTION_MCP_CALL => {
                if let Some(server) = input_str(event, "server") {
                    let tool = input_str(event, "tool");
                    let cls = self.classify_mcp(server, tool);
                    out.content_label.join_in_place(&cls.content_label());
                    out.metadata_label.join_in_place(&cls.metadata_label());
                    out.res_tags.extend(cls.tags.res_tags);
                }
            }
            _ => {
                if let Some((server_ns, tool)) = extract_namespaced_mcp_action(event) {
                    let server_alias = mcp_namespace_to_server
                        .and_then(|map| map.get(server_ns))
                        .map(String::as_str);
                    let cls = self.classify_mcp_namespaced(server_ns, server_alias, Some(tool));
                    out.content_label.join_in_place(&cls.content_label());
                    out.metadata_label.join_in_place(&cls.metadata_label());
                    out.res_tags.extend(cls.tags.res_tags);
                }
            }
        }

        for src in &self.legacy_sources {
            if src.matches(action, event) {
                out.content_label.join_in_place(&src.content_label());
                out.metadata_label.join_in_place(&src.metadata_label());
            }
        }

        out
    }

    /// Convenience helper returning whether an `fs:read` event is a metadata-only operation.
    pub fn is_metadata_only_fs_read(event: &Event) -> bool {
        let Some(Value::Entity { ty, id }) = input_value(event, "operation") else {
            return false;
        };
        ty == FS_READ_OPERATION_TYPE
            && matches!(
                id.as_str(),
                "read_metadata" | "enumerate" | "change_dir" | "read_link"
            )
    }
}

// ---------------------------------------------------------------------------
// RuntimeControlsConfig (strictly separate from registry.toml)
// ---------------------------------------------------------------------------

/// Operational bounds and control-plane parameters managed separately from `registry.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeControlsConfig {
    /// Hard cap on tracked tainted objects before fail-closed rejection.
    pub max_objects: usize,
    /// Maximum open task lifetime in seconds before principals enter quarantine.
    pub max_task_ttl_secs: u64,
    /// Fraction of tainted principals triggering a diagnostic spread alert (`0.0..=1.0`).
    pub spread_alert_threshold: f64,
    /// Risk score threshold for delegation risk restrictions.
    pub risk_threshold: u32,
    /// Sliding window in seconds for risk score accumulation.
    pub risk_window_secs: u64,
    /// Optional per-workspace outbound HTTP byte budget limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_budget_max_bytes: Option<u64>,
    /// Optional sliding window in seconds for outbound HTTP byte budgeting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_budget_window_secs: Option<u64>,
    /// Event log retention window in seconds.
    pub retention_secs: u64,
    /// Maximum retained events per workspace shard.
    pub max_retained_events: usize,
    /// Maximum retained serialized bytes per workspace shard.
    pub max_retained_bytes: usize,
    /// Path prefixes eligible for read-only runtime library deduplication.
    #[serde(default)]
    pub ro_runtime_prefixes: Vec<String>,
    /// Decision audit persistence retention window in days (`0` disables pruning).
    pub audit_retention_days: u64,
    /// Agent heartbeat liveness TTL in seconds.
    pub heartbeat_ttl_secs: u64,
    /// Maximum historical bundle versions retained for rollback.
    pub policy_history_limit: usize,
    /// Timeout in milliseconds waiting for online external instances to acknowledge `suspended`
    /// before entering `PrivateActive` (allowed range `100..=60_000`, defaults to `5_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_suspend_timeout_ms: Option<u64>,
    /// Maximum raw ciphertext archive bytes accepted per private context seal
    /// (allowed range `1..=67_108_864`, defaults to 64 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sealed_context_bytes: Option<usize>,
}

impl Default for RuntimeControlsConfig {
    fn default() -> Self {
        Self {
            max_objects: DEFAULT_MAX_OBJECTS,
            max_task_ttl_secs: DEFAULT_MAX_TASK_TTL_SECS,
            spread_alert_threshold: DEFAULT_SPREAD_ALERT_THRESHOLD,
            risk_threshold: 3,
            risk_window_secs: 3_600,
            egress_budget_max_bytes: None,
            egress_budget_window_secs: None,
            retention_secs: 3_600,
            max_retained_events: 100_000,
            max_retained_bytes: 64 * 1024 * 1024,
            ro_runtime_prefixes: Vec::new(),
            audit_retention_days: 30,
            heartbeat_ttl_secs: 60,
            policy_history_limit: 50,
            private_suspend_timeout_ms: None,
            max_sealed_context_bytes: None,
        }
    }
}

impl RuntimeControlsConfig {
    /// Cross-validates runtime controls at startup (fail closed on inconsistent bounds).
    pub fn validate(&self) -> Result<(), String> {
        if self.max_objects == 0 {
            return Err("runtime_controls.max_objects must be greater than 0".to_string());
        }
        if self.max_task_ttl_secs == 0 {
            return Err("runtime_controls.max_task_ttl_secs must be greater than 0".to_string());
        }
        if !self.spread_alert_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.spread_alert_threshold)
        {
            return Err(
                "runtime_controls.spread_alert_threshold must be within 0.0..=1.0".to_string(),
            );
        }
        if self.risk_threshold == 0 {
            return Err("runtime_controls.risk_threshold must be greater than 0".to_string());
        }
        // `risk_window_secs == 0` disables time-based risk decay cleanly.
        if self.retention_secs == 0 {
            return Err("runtime_controls.retention_secs must be greater than 0".to_string());
        }
        if self.max_retained_events == 0 {
            return Err("runtime_controls.max_retained_events must be greater than 0".to_string());
        }
        if self.max_retained_bytes == 0 {
            return Err("runtime_controls.max_retained_bytes must be greater than 0".to_string());
        }
        if self.heartbeat_ttl_secs == 0 {
            return Err("runtime_controls.heartbeat_ttl_secs must be greater than 0".to_string());
        }
        if self.policy_history_limit == 0 {
            return Err("runtime_controls.policy_history_limit must be greater than 0".to_string());
        }
        match (self.egress_budget_max_bytes, self.egress_budget_window_secs) {
            (Some(_), Some(budget_win)) => {
                if budget_win == 0 {
                    return Err(
                        "runtime_controls.egress_budget_window_secs must be greater than 0"
                            .to_string(),
                    );
                }
                if self.retention_secs < budget_win {
                    return Err(format!(
                        "event retention window ({}s) must be >= egress budget window ({}s)",
                        self.retention_secs, budget_win
                    ));
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(
                    "runtime_controls.egress_budget_max_bytes and egress_budget_window_secs must both be set or both be omitted"
                        .to_string(),
                );
            }
            (None, None) => {}
        }
        if let Some(ms) = self.private_suspend_timeout_ms
            && !(MIN_PRIVATE_SUSPEND_TIMEOUT_MS..=MAX_PRIVATE_SUSPEND_TIMEOUT_MS).contains(&ms)
        {
            return Err(format!(
                "runtime_controls.private_suspend_timeout_ms must be within {MIN_PRIVATE_SUSPEND_TIMEOUT_MS}..={MAX_PRIVATE_SUSPEND_TIMEOUT_MS}"
            ));
        }
        if let Some(sz) = self.max_sealed_context_bytes
            && !(1..=DEFAULT_MAX_SEALED_CONTEXT_BYTES).contains(&sz)
        {
            return Err(format!(
                "runtime_controls.max_sealed_context_bytes must be within 1..={DEFAULT_MAX_SEALED_CONTEXT_BYTES}"
            ));
        }
        Ok(())
    }

    /// Computes a deterministic SHA-256 digest of these runtime controls.
    pub fn canonical_hash(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        sha256_hex(&bytes)
    }
}

// ---------------------------------------------------------------------------
// Legacy `--ifc-config` TOML migration loader
// ---------------------------------------------------------------------------

/// Output of converting a legacy `ifc_config.toml` file into the unified registry model.
#[derive(Debug, Clone, Default)]
pub struct LegacyIfcMigration {
    /// Migrated two-block registry entries (`[[agents]]` peers + `[[resources]]`).
    pub registry: RegistryConfig,
    /// Migrated runtime control overrides (`max_objects`, `max_task_ttl_secs`, `spread_alert_threshold`).
    pub runtime_controls: RuntimeControlsConfig,
    /// Legacy action-scoped source rules that cannot be expressed in shorthand syntax.
    pub legacy_sources: Vec<SourceRule>,
    /// Deprecation and migration warnings to log at startup.
    pub warnings: Vec<String>,
}

/// Parses a legacy `ifc_config.toml` file, dropping deprecated `[[sinks]]`/`[[declassifiers]]`
/// with warnings, stripping `"public"`, and converting all objective world facts into
/// [`RegistryConfig`] + [`RuntimeControlsConfig`].
pub fn parse_legacy_ifc_toml(toml_src: &str) -> Result<LegacyIfcMigration, String> {
    let raw: toml::Value = toml::from_str(toml_src)
        .map_err(|err| format!("failed to parse legacy IFC TOML config: {err}"))?;
    let Some(table) = raw.as_table() else {
        return Err("legacy IFC TOML root must be a table".to_string());
    };

    let mut out = LegacyIfcMigration::default();
    out.warnings.push(
        "DEPRECATION: --ifc-config / ifc_config.toml is deprecated; migrate to unified --registry registry.toml".to_string(),
    );

    if let Some(v) = table.get("max_objects") {
        let n = v
            .as_integer()
            .and_then(|i| usize::try_from(i).ok())
            .ok_or_else(|| {
                "legacy IFC config `max_objects` must be a positive integer".to_string()
            })?;
        out.runtime_controls.max_objects = n;
    }
    if let Some(v) = table.get("max_task_ttl_secs") {
        let n = v
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| {
                "legacy IFC config `max_task_ttl_secs` must be a positive integer".to_string()
            })?;
        out.runtime_controls.max_task_ttl_secs = n;
    }
    if let Some(v) = table.get("spread_alert_threshold") {
        let f = v
            .as_float()
            .or_else(|| v.as_integer().map(|i| i as f64))
            .ok_or_else(|| {
                "legacy IFC config `spread_alert_threshold` must be a number".to_string()
            })?;
        out.runtime_controls.spread_alert_threshold = f;
    }

    if has_non_empty_array(table, "sinks") || has_non_empty_array(table, "sink") {
        out.warnings.push(
            "DEPRECATION: [[sinks]] in legacy IFC config is ignored; enforce sink egress rules declaratively in .dw policies using containsAll".to_string(),
        );
    }
    if has_non_empty_array(table, "declassifiers") || has_non_empty_array(table, "declassifier") {
        out.warnings.push(
            "DEPRECATION: [[declassifiers]] in legacy IFC config is ignored; authorize taint:declassify/taint:endorse in .dw policies using direct_roles or approval_verified".to_string(),
        );
    }

    // Migrate [[peers]] / [[peer]] -> [[agents]]
    let mut agent_map: BTreeMap<String, AgentRegistryEntry> = BTreeMap::new();
    for peer_val in collect_array_entries(table, &["peers", "peer"]) {
        let peer: crate::taint::PeerRule = peer_val
            .clone()
            .try_into()
            .map_err(|err| format!("invalid legacy [[peers]] entry: {err}"))?;
        let agent_id = peer.agent_id.trim().to_string();
        if agent_id.is_empty() {
            return Err("legacy [[peers]] entry must have non-empty agent_id".to_string());
        }
        let (host, shorthand_port) = crate::parse_host_port_shorthand(&peer.host)
            .map_err(|err| format!("invalid legacy [[peers]] host '{}': {err}", peer.host))?;
        if shorthand_port.is_some() && peer.port.is_some() {
            return Err(format!(
                "invalid legacy [[peers]] host '{}': port specified in both host and port fields",
                peer.host
            ));
        }
        let port = shorthand_port.or(peer.port);
        if port == Some(0) {
            return Err(format!(
                "invalid legacy [[peers]] host '{}': port must be non-zero",
                peer.host
            ));
        }
        let ep_str = format_endpoint_shorthand(&host, port);
        let entry = agent_map
            .entry(agent_id.clone())
            .or_insert_with(|| AgentRegistryEntry {
                id: agent_id,
                workspace: peer
                    .group_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
                ..AgentRegistryEntry::default()
            });
        match &mut entry.endpoint {
            None => entry.endpoint = Some(EndpointSpec::Single(ep_str)),
            Some(EndpointSpec::Single(first)) => {
                if first != &ep_str {
                    let prev = first.clone();
                    entry.endpoint = Some(EndpointSpec::Multiple(vec![prev, ep_str]));
                }
            }
            Some(EndpointSpec::Multiple(list)) => {
                if !list.contains(&ep_str) {
                    list.push(ep_str);
                }
            }
        }
    }
    out.registry.agents.extend(agent_map.into_values());

    // Migrate [[sources]] / [[source]] -> [[resources]] (or legacy_sources fallback)
    for (idx, src_val) in collect_array_entries(table, &["sources", "source"])
        .into_iter()
        .enumerate()
    {
        let mut src: SourceRule = src_val
            .clone()
            .try_into()
            .map_err(|err| format!("invalid legacy [[sources]][{idx}] entry: {err}"))?;
        let scope = src.parsed_scope().map_err(|err| {
            format!(
                "invalid legacy [[sources]][{idx}].match '{}': {err}",
                src.match_spec
            )
        })?;
        let cleaned_conf = strip_public_tags(&src.conf, &mut out.warnings);
        let cleaned_meta = strip_public_tags(&src.meta_conf, &mut out.warnings);
        src.conf = cleaned_conf;
        src.meta_conf = cleaned_meta;

        if let Some(shorthand) = try_scope_to_shorthand(&scope) {
            let mut tags = Vec::new();
            let mut all_namespaced = true;
            for t in &src.conf {
                if let Some(norm) = normalize_legacy_conf_tag(t) {
                    tags.push(norm);
                } else {
                    all_namespaced = false;
                }
            }
            for t in &src.meta_conf {
                if let Some(norm) = normalize_legacy_meta_tag(t) {
                    tags.push(norm);
                } else {
                    all_namespaced = false;
                }
            }
            for t in &src.integ {
                if let Some(norm) = normalize_legacy_integ_tag(t) {
                    tags.push(norm);
                } else {
                    all_namespaced = false;
                }
            }
            if all_namespaced {
                out.registry.resources.push(ResourceRegistryEntry {
                    id: format!("legacy-source-{idx}"),
                    enabled: true,
                    description: format!("Migrated from legacy source {}", src.match_spec),
                    matchers: vec![shorthand],
                    tags,
                    ..Default::default()
                });
                continue;
            }
        }
        out.legacy_sources.push(src);
    }

    // Migrate [[mcp_servers]] / [[mcp_server]] -> [[resources]]
    for (idx, mcp_val) in collect_array_entries(table, &["mcp_servers", "mcp_server"])
        .into_iter()
        .enumerate()
    {
        let mcp: crate::taint::McpServerRule = mcp_val
            .clone()
            .try_into()
            .map_err(|err| format!("invalid legacy [[mcp_servers]][{idx}] entry: {err}"))?;
        let server = mcp.server.trim();
        if server.is_empty() {
            return Err(format!(
                "legacy [[mcp_servers]][{idx}].server must not be empty"
            ));
        }
        let conf = strip_public_tags(&mcp.result_conf, &mut out.warnings);
        let mut tags = Vec::new();
        let mut all_valid = true;
        for t in &conf {
            if let Some(norm) = normalize_legacy_conf_tag(t) {
                tags.push(norm);
            } else {
                all_valid = false;
            }
        }
        for t in &mcp.result_integ {
            if let Some(norm) = normalize_legacy_integ_tag(t) {
                tags.push(norm);
            } else {
                all_valid = false;
            }
        }
        if all_valid {
            out.registry.resources.push(ResourceRegistryEntry {
                id: format!("legacy-mcp-{idx}-{}", sanitize_id_fragment(server)),
                enabled: true,
                description: format!("Migrated from legacy mcp_servers entry '{server}'"),
                matchers: vec![format!("mcp:{server}")],
                tags,
                ..Default::default()
            });
        } else {
            out.legacy_sources.push(SourceRule {
                match_spec: format!("mcp:call:server={server}"),
                conf,
                integ: mcp.result_integ,
                meta_conf: Vec::new(),
            });
        }
    }

    // Migrate [[external_stores]] / [[external_store]] -> [[resources]] (shared = true)
    for (idx, store_val) in collect_array_entries(table, &["external_stores", "external_store"])
        .into_iter()
        .enumerate()
    {
        let store: crate::taint::ExternalStoreRule = store_val
            .clone()
            .try_into()
            .map_err(|err| format!("invalid legacy [[external_stores]][{idx}] entry: {err}"))?;
        store
            .validate()
            .map_err(|err| format!("legacy [[external_stores]][{idx}]: {err}"))?;
        let host = normalize_host(&store.host);
        let host_fmt = format_endpoint_shorthand(&host, None);
        let matcher = match store.path_pattern.as_deref() {
            Some(pat) => {
                let norm = normalize_pattern_path(pat)?;
                let with_slash = if norm.starts_with('/') {
                    norm
                } else {
                    format!("/{norm}")
                };
                format!("http:{host_fmt}{with_slash}")
            }
            None => format!("http:{host_fmt}"),
        };
        out.registry.resources.push(ResourceRegistryEntry {
            id: format!("legacy-store-{idx}"),
            enabled: true,
            description: format!("Migrated from legacy external_stores '{}'", store.host),
            matchers: vec![matcher],
            shared: true,
            write_methods: Some(store.write_methods),
            read_methods: Some(store.read_methods),
            ..Default::default()
        });
    }

    // Migrate [[typed_channels]] / [[typed_channel]] -> [[resources]] (channel:*)
    for (idx, ch_val) in collect_array_entries(table, &["typed_channels", "typed_channel"])
        .into_iter()
        .enumerate()
    {
        let ch: crate::taint::TypedChannelRule = ch_val
            .clone()
            .try_into()
            .map_err(|err| format!("invalid legacy [[typed_channels]][{idx}] entry: {err}"))?;
        let name = ch.name.trim();
        if name.is_empty() {
            return Err(format!(
                "legacy [[typed_channels]][{idx}].name must not be empty"
            ));
        }
        out.registry.resources.push(ResourceRegistryEntry {
            id: format!("legacy-channel-{idx}-{}", sanitize_id_fragment(name)),
            enabled: true,
            description: format!("Migrated from legacy typed_channels '{name}'"),
            matchers: vec![format!("channel:{name}")],
            max_enum_size: Some(ch.max_enum_size),
            max_bits: Some(ch.max_bits),
            ..Default::default()
        });
    }

    out.runtime_controls.validate()?;
    let _ = out
        .registry
        .compile_with_legacy_sources(out.legacy_sources.clone())?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Internal parsing & validation helpers
// ---------------------------------------------------------------------------

enum ParsedMatcher {
    Fs(FilesystemSelector),
    Net(NetworkSelector),
    Http(HttpSelector),
    Mcp(McpSelector),
    Channel(String),
}

fn resolve_declared_plane(
    agent_id: &str,
    plane: Option<AgentPlane>,
    external_egress: Option<bool>,
) -> Result<Option<AgentPlane>, String> {
    match (plane, external_egress) {
        (Some(AgentPlane::Public), None | Some(true)) | (None, Some(true)) => {
            Ok(Some(AgentPlane::Public))
        }
        (Some(AgentPlane::Private), None | Some(false)) | (None, Some(false)) => {
            Ok(Some(AgentPlane::Private))
        }
        (None, None) => Ok(None),
        (Some(AgentPlane::Private), Some(true)) | (Some(AgentPlane::Public), Some(false)) => {
            Err(format!(
                "agent '{agent_id}' declares conflicting `plane` ({plane:?}) and `external_egress` ({external_egress:?})"
            ))
        }
    }
}

fn parse_private_wipeable_dir_prefix(resource_id: &str, raw_matcher: &str) -> Result<String, String> {
    let trimmed = raw_matcher.trim();
    let Some(body) = trimmed.strip_prefix("fs:") else {
        return Err(format!(
            "private_wipeable resource '{resource_id}' matcher '{raw_matcher}' must use `fs:` scheme"
        ));
    };
    if body.contains('\0') || !body.starts_with('/') {
        return Err(format!(
            "private_wipeable resource '{resource_id}' matcher '{raw_matcher}' must be a normalized absolute directory subtree `fs:/<segments>/**`"
        ));
    }
    let Some(prefix) = body.strip_suffix("/**") else {
        return Err(format!(
            "private_wipeable resource '{resource_id}' matcher '{raw_matcher}' must end with `/**`"
        ));
    };
    if prefix.is_empty() || prefix == "/" {
        return Err(format!(
            "private_wipeable resource '{resource_id}' matcher '{raw_matcher}' must not target root '/'"
        ));
    }
    let segments: Vec<&str> = prefix[1..].split('/').collect();
    if segments.is_empty() {
        return Err(format!(
            "private_wipeable resource '{resource_id}' matcher '{raw_matcher}' must contain non-empty directory segments"
        ));
    }
    for seg in &segments {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(format!(
                "private_wipeable resource '{resource_id}' matcher '{raw_matcher}' must not contain empty, '.', or '..' segments"
            ));
        }
        if seg.contains('*') || seg.contains('?') {
            return Err(format!(
                "private_wipeable resource '{resource_id}' matcher '{raw_matcher}' must not contain wildcards in directory prefix segment '{seg}'"
            ));
        }
    }
    if is_reserved_system_dir(prefix) {
        return Err(format!(
            "private_wipeable resource '{resource_id}' directory '{prefix}' must not be root or a reserved system top-level directory"
        ));
    }
    Ok(prefix.to_string())
}

fn path_is_same_or_descendant(candidate: &str, ancestor: &str) -> bool {
    if ancestor == "/" {
        return candidate.starts_with('/');
    }
    candidate == ancestor
        || candidate
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn wipe_dir_overlaps_fs_pattern(
    dir_prefix: &str,
    other_pattern: &str,
    conservative_leading_glob: bool,
) -> bool {
    if other_pattern == "/**" || other_pattern == "/" {
        return true;
    }
    if dir_prefix == "/" && other_pattern.starts_with('/') {
        return true;
    }
    if other_pattern == "~" || other_pattern.starts_with("~/") {
        return conservative_leading_glob;
    }
    if glob_match(other_pattern, dir_prefix) {
        return true;
    }
    let is_subtree = other_pattern.ends_with("/**");
    let other_base = other_pattern.strip_suffix("/**").unwrap_or(other_pattern);
    if !other_base.starts_with('/') {
        return conservative_leading_glob && other_base.starts_with("**/");
    }
    if !other_base.contains('*') && !other_base.contains('?') {
        return path_is_same_or_descendant(dir_prefix, other_base)
            || path_is_same_or_descendant(other_base, dir_prefix);
    }
    if other_base.starts_with("/**/") {
        return conservative_leading_glob || is_subtree;
    }
    if let Some((head, _tail)) = other_base.split_once("/**/") {
        if head.is_empty() || head == "/" {
            return conservative_leading_glob;
        }
        return segments_overlap(dir_prefix, head);
    }
    // Single-segment wildcard(s) anchored at `/` without internal `/**/`: compare segments.
    segments_overlap(dir_prefix, other_base)
}

fn segments_overlap(dir_prefix: &str, anchored_pat: &str) -> bool {
    if dir_prefix == "/" {
        return anchored_pat.starts_with('/');
    }
    let dir_segs: Vec<&str> = dir_prefix[1..].split('/').collect();
    let pat_segs: Vec<&str> = anchored_pat[1..].split('/').collect();
    let min_len = dir_segs.len().min(pat_segs.len());
    for i in 0..min_len {
        if !glob_match(pat_segs[i], dir_segs[i]) {
            return false;
        }
    }
    true
}

fn validate_identifier(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!(
            "{label} '{trimmed}' must not contain control characters"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_role_graph_acyclic(graph: &RoleGraph) -> Result<(), String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        White,
        Gray,
        Black,
    }

    fn dfs(
        node: &str,
        graph: &RoleGraph,
        colors: &mut BTreeMap<String, Color>,
    ) -> Result<(), String> {
        colors.insert(node.to_string(), Color::Gray);
        if let Some(parents) = graph.parents.get(node) {
            for parent in parents {
                match colors.get(parent).copied().unwrap_or(Color::White) {
                    Color::Gray => {
                        return Err(format!(
                            "cycle detected in [roles] inheritance involving '{node}' -> '{parent}'"
                        ));
                    }
                    Color::White => dfs(parent, graph, colors)?,
                    Color::Black => {}
                }
            }
        }
        colors.insert(node.to_string(), Color::Black);
        Ok(())
    }

    let mut colors = BTreeMap::new();
    for role in graph.parents.keys() {
        if colors.get(role).copied().unwrap_or(Color::White) == Color::White {
            dfs(role, graph, &mut colors)?;
        }
    }
    Ok(())
}

/// Validates that every tag strictly starts with `secret:`, `meta:`, `untrusted:`, or `res:`
/// with non-empty segments and partitions them into [`ResourceTags`].
pub fn parse_and_validate_resource_tags(
    resource_id: &str,
    raw_tags: &[String],
) -> Result<ResourceTags, String> {
    let mut out = ResourceTags::default();
    for raw in raw_tags {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!("resource '{resource_id}' contains an empty tag"));
        }
        if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "resource '{resource_id}' tag '{trimmed}' must not contain whitespace or control characters"
            ));
        }
        let segments: Vec<&str> = trimmed.split(':').collect();
        if segments.len() < 2 || segments.iter().any(|seg| seg.is_empty()) {
            return Err(format!(
                "resource '{resource_id}' tag '{trimmed}' must use a declared namespace prefix (secret:*, meta:*, untrusted:*, res:*)"
            ));
        }
        match segments[0] {
            "secret" => {
                out.conf.insert(trimmed.to_string());
            }
            "meta" => {
                out.meta_conf.insert(trimmed.to_string());
            }
            "untrusted" => {
                out.integ.insert(trimmed.to_string());
            }
            "res" => {
                out.res_tags.insert(trimmed.to_string());
            }
            other => {
                return Err(format!(
                    "resource '{resource_id}' tag '{trimmed}' uses unknown namespace '{other}:'; only secret:*, meta:*, untrusted:*, and res:* are allowed"
                ));
            }
        }
    }
    Ok(out)
}

fn parse_resource_matcher(
    resource_id: &str,
    raw: &str,
    tags: &ResourceTags,
) -> Result<ParsedMatcher, String> {
    let trimmed = raw.trim();
    let Some((prefix, body)) = trimmed.split_once(':') else {
        return Err(format!(
            "resource '{resource_id}' invalid matcher '{raw}': expected <fs|net|http|mcp|channel>:<pattern>"
        ));
    };
    let body = body.trim();
    if body.is_empty() {
        return Err(format!(
            "resource '{resource_id}' invalid matcher '{raw}': pattern after '{prefix}:' must not be empty"
        ));
    }

    match prefix {
        "fs" => {
            let norm = normalize_pattern_path(body).map_err(|err| {
                format!("resource '{resource_id}' invalid fs matcher '{raw}': {err}")
            })?;
            if !(norm.starts_with('/')
                || norm == "~"
                || norm.starts_with("~/")
                || norm.starts_with("**/"))
            {
                return Err(format!(
                    "resource '{resource_id}' fs matcher '{raw}' must be absolute ('/'), home-anchored ('~/'), or recursive ('**/')"
                ));
            }
            Ok(ParsedMatcher::Fs(FilesystemSelector {
                resource_id: resource_id.to_string(),
                pattern: norm,
                tags: tags.clone(),
            }))
        }
        "net" => {
            if body.contains('/') {
                return Err(format!(
                    "resource '{resource_id}' net matcher '{raw}' must not contain '/'; use http: for path matching"
                ));
            }
            let (host_pattern, port) = parse_host_port_shorthand(body).map_err(|err| {
                format!("resource '{resource_id}' invalid net matcher '{raw}': {err}")
            })?;
            Ok(ParsedMatcher::Net(NetworkSelector {
                resource_id: resource_id.to_string(),
                host_pattern,
                port,
                tags: tags.clone(),
            }))
        }
        "http" => {
            let (method, target) = if let Some((maybe_method, rest)) = body.split_once(' ') {
                let m = maybe_method.trim();
                let r = rest.trim();
                if m.is_empty()
                    || !m.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-')
                    || r.is_empty()
                {
                    return Err(format!(
                        "resource '{resource_id}' invalid http matcher '{raw}': malformed method prefix"
                    ));
                }
                (Some(m.to_ascii_uppercase()), r)
            } else {
                (None, body)
            };

            let (host_port_part, path_part) = split_http_host_and_path(target);
            let (host_pattern, port) =
                parse_host_port_shorthand(host_port_part).map_err(|err| {
                    format!("resource '{resource_id}' invalid http matcher '{raw}': {err}")
                })?;
            let path_pattern = match path_part {
                Some(p) => {
                    let norm = normalize_pattern_path(p).map_err(|err| {
                        format!(
                            "resource '{resource_id}' invalid http path in matcher '{raw}': {err}"
                        )
                    })?;
                    Some(norm)
                }
                None => None,
            };

            Ok(ParsedMatcher::Http(HttpSelector {
                resource_id: resource_id.to_string(),
                method,
                host_pattern,
                port,
                path_pattern,
                tags: tags.clone(),
            }))
        }
        "mcp" => {
            if body.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(format!(
                    "resource '{resource_id}' invalid mcp matcher '{raw}': must not contain whitespace"
                ));
            }
            let (server_pattern, tool_pattern) = match body.split_once('/') {
                Some((srv, tool)) => {
                    if srv.is_empty() || tool.is_empty() {
                        return Err(format!(
                            "resource '{resource_id}' invalid mcp matcher '{raw}': server and tool must be non-empty"
                        ));
                    }
                    (srv.to_string(), Some(tool.to_string()))
                }
                None => (body.to_string(), None),
            };
            Ok(ParsedMatcher::Mcp(McpSelector {
                resource_id: resource_id.to_string(),
                server_pattern,
                tool_pattern,
                tags: tags.clone(),
            }))
        }
        "channel" => {
            if body.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(format!(
                    "resource '{resource_id}' invalid channel matcher '{raw}': channel name must not contain whitespace"
                ));
            }
            Ok(ParsedMatcher::Channel(body.to_string()))
        }
        other => Err(format!(
            "resource '{resource_id}' invalid matcher '{raw}': unsupported scheme '{other}:'; expected fs:, net:, http:, mcp:, or channel:"
        )),
    }
}

fn split_http_host_and_path(target: &str) -> (&str, Option<&str>) {
    if let Some(close_bracket) = target.find(']')
        && target.starts_with('[')
    {
        if let Some(rel_slash) = target[close_bracket + 1..].find('/') {
            let split_at = close_bracket + 1 + rel_slash;
            return (&target[..split_at], Some(&target[split_at..]));
        }
        return (target, None);
    }
    match target.find('/') {
        Some(idx) => (&target[..idx], Some(&target[idx..])),
        None => (target, None),
    }
}

fn normalize_http_methods(
    methods: &[String],
    resource_id: &str,
    field_name: &str,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in methods {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(format!(
                "resource '{resource_id}' invalid HTTP method '{raw}' in `{field_name}`"
            ));
        }
        let upper = trimmed.to_ascii_uppercase();
        if !out.contains(&upper) {
            out.push(upper);
        }
    }
    Ok(out)
}

fn input_value<'a>(event: &'a Event, field: &str) -> Option<&'a Value> {
    event
        .field("input", field)
        .or_else(|| event.request_context_path(&["input".to_string(), field.to_string()]))
}

fn input_str<'a>(event: &'a Event, field: &str) -> Option<&'a str> {
    match input_value(event, field) {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn input_port(event: &Event) -> Option<u16> {
    match input_value(event, "port") {
        Some(Value::Int(p)) => u16::try_from(*p).ok(),
        _ => None,
    }
}

fn net_hosts(event: &Event) -> Vec<&str> {
    let mut hosts = Vec::new();
    for field in ["host", "ip4", "ip6"] {
        if let Some(s) = input_str(event, field)
            && !s.trim().is_empty()
        {
            hosts.push(s);
        }
    }
    hosts
}

fn has_non_empty_array(table: &toml::map::Map<String, toml::Value>, key: &str) -> bool {
    table
        .get(key)
        .and_then(|v| v.as_array())
        .is_some_and(|arr| !arr.is_empty())
}

fn collect_array_entries<'a>(
    table: &'a toml::map::Map<String, toml::Value>,
    keys: &[&str],
) -> Vec<&'a toml::Value> {
    let mut out = Vec::new();
    for key in keys {
        if let Some(arr) = table.get(*key).and_then(|v| v.as_array()) {
            out.extend(arr.iter());
        }
    }
    out
}

fn strip_public_tags(tags: &[String], warnings: &mut Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for raw in tags {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("public") {
            warnings.push(
                "DEPRECATION: converted legacy confidentiality tag 'public' to empty tag set"
                    .to_string(),
            );
        } else if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn normalize_legacy_conf_tag(raw: &str) -> Option<String> {
    let norm = normalize_tag(raw)?;
    if (norm.starts_with("secret:") && norm.len() > "secret:".len())
        || (norm.starts_with("meta:") && norm.len() > "meta:".len())
    {
        Some(norm)
    } else {
        None
    }
}

fn normalize_legacy_meta_tag(raw: &str) -> Option<String> {
    let norm = normalize_tag(raw)?;
    if norm.starts_with("meta:") && norm.len() > "meta:".len() {
        Some(norm)
    } else {
        None
    }
}

fn normalize_legacy_integ_tag(raw: &str) -> Option<String> {
    let norm = normalize_tag(raw)?;
    if norm.starts_with("untrusted:") && norm.len() > "untrusted:".len() {
        Some(norm)
    } else {
        None
    }
}

fn format_endpoint_shorthand(host: &str, port: Option<u16>) -> String {
    let is_v6 = host.contains(':');
    match (is_v6, port) {
        (true, Some(p)) => format!("[{host}]:{p}"),
        (true, None) => format!("[{host}]"),
        (false, Some(p)) => format!("{host}:{p}"),
        (false, None) => host.to_string(),
    }
}

fn try_scope_to_shorthand(scope: &DelegationScope) -> Option<String> {
    let get_sel = |key: &str| -> Option<&str> {
        scope
            .selectors
            .iter()
            .find(|(k, _)| k.as_str() == key)
            .map(|(_, v)| v.as_str())
    };
    let all_keys_in = |allowed: &[&str]| -> bool {
        scope
            .selectors
            .iter()
            .all(|(k, _)| allowed.contains(&k.as_str()))
    };

    match scope.action.as_str() {
        ACTION_FS_READ | ACTION_FS_WRITE | ACTION_FS_MOVE | ACTION_FS_DELETE | ACTION_FS_OTHER => {
            if scope.selectors.len() == 1
                && let Some(path) = get_sel("path")
            {
                let norm = normalize_pattern_path(path).ok()?;
                if norm.starts_with('/')
                    || norm == "~"
                    || norm.starts_with("~/")
                    || norm.starts_with("**/")
                {
                    return Some(format!("fs:{norm}"));
                }
            }
            None
        }
        ACTION_NET_CONNECT => {
            let host = get_sel("host")?;
            if !all_keys_in(&["host", "port"]) {
                return None;
            }
            let port = match get_sel("port") {
                Some(p) => Some(p.parse::<u16>().ok()?),
                None => None,
            };
            let norm_host = normalize_host(host);
            Some(format!(
                "net:{}",
                format_endpoint_shorthand(&norm_host, port)
            ))
        }
        ACTION_HTTP_REQUEST => {
            let host = get_sel("host")?;
            if !all_keys_in(&["host", "port", "method", "path"]) {
                return None;
            }
            let port = match get_sel("port") {
                Some(p) => Some(p.parse::<u16>().ok()?),
                None => None,
            };
            let norm_host = normalize_host(host);
            let host_fmt = format_endpoint_shorthand(&norm_host, port);
            let path_suffix = match get_sel("path") {
                Some(p) => {
                    let norm = normalize_pattern_path(p).ok()?;
                    if norm.starts_with('/') {
                        norm
                    } else {
                        format!("/{norm}")
                    }
                }
                None => String::new(),
            };
            match get_sel("method") {
                Some(m) => Some(format!(
                    "http:{} {}{}",
                    m.trim().to_ascii_uppercase(),
                    host_fmt,
                    path_suffix
                )),
                None => Some(format!("http:{host_fmt}{path_suffix}")),
            }
        }
        ACTION_MCP_CALL => {
            let server = get_sel("server")?;
            if !all_keys_in(&["server", "tool"]) {
                return None;
            }
            match get_sel("tool") {
                Some(tool) => Some(format!("mcp:{server}/{tool}")),
                None => Some(format!("mcp:{server}")),
            }
        }
        _ => None,
    }
}

fn sanitize_id_fragment(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{KIND_REQUEST, NodeIdentity, build_event};

    #[test]
    fn two_block_registry_compiles_and_classifies_uniformly() {
        let toml_src = r#"
[roles]
coder = ["reviewer"]

[[agents]]
id = "agent-a"
roles = ["coder"]
workspace = "prod-service"

[[agents]]
id = "agent-b"
roles = ["deliverer"]
workspaces = { "prod-service" = ["deliverer"], "dev" = ["coder"] }
endpoint = ["agent-b.internal:8443", "[::1]:9443"]

[[agents]]
id = "redactor"
roles = ["env-redactor"]
workspace = "prod-service"
require_delegation = true

[[resources]]
id = "env-files"
match = ["fs:/**/.env", "fs:~/proj/.env"]
tags = ["secret:env", "meta:private"]

[[resources]]
id = "issues-mcp"
match = ["mcp:issues-mcp", "mcp:github-mcp/delete_*"]
tags = ["untrusted:mcp", "res:external-mcp"]

[[resources]]
id = "internal-vault"
match = ["net:vault.internal", "net:[::1]:443"]
tags = ["res:vault"]

[[resources]]
id = "shared-kv"
match = ["http:kv.internal/**"]
tags = ["res:shared-store"]
shared = true

[[resources]]
id = "task-status"
match = ["channel:task-status"]
enum_values = ["pending", "success", "failed"]
max_bits = 8
"#;
        let reg = RegistryConfig::from_toml_str(toml_src).expect("valid registry.toml");
        let wc = reg.compile().expect("registry compiles");

        // Role resolution: direct_roles vs DAG effective_roles
        let a_prod = wc.resolve_roles("agent-a", "prod-service", None);
        assert_eq!(a_prod.direct_roles, BTreeSet::from(["coder".to_string()]));
        assert_eq!(
            a_prod.effective_roles,
            BTreeSet::from(["coder".to_string(), "reviewer".to_string()])
        );
        // Agent Key narrowing to inherited role `reviewer`: effective_roles has reviewer,
        // direct_roles is EMPTY because `reviewer` is not a direct role of agent-a!
        let narrowed = wc.resolve_roles("agent-a", "prod-service", Some(&["reviewer".to_string()]));
        assert!(narrowed.direct_roles.is_empty());
        assert_eq!(
            narrowed.effective_roles,
            BTreeSet::from(["reviewer".to_string()])
        );
        // Workspace isolation: agent-a has no roles in `dev`
        let a_dev = wc.resolve_roles("agent-a", "dev", None);
        assert!(a_dev.is_empty());

        // Peer lookup (host:port and IPv6)
        assert_eq!(
            wc.find_peer("AGENT-B.INTERNAL.", Some(8443))
                .unwrap()
                .agent_id,
            "agent-b"
        );
        assert_eq!(wc.find_peer("::1", Some(9443)).unwrap().agent_id, "agent-b");
        assert!(wc.agent_requires_delegation("redactor"));
        assert!(!wc.agent_requires_delegation("agent-a"));

        // FS read & FS move parity
        let fs_cls = wc.classify_fs_path("/workspace/app/../.env");
        assert!(fs_cls.content_label().conf.contains("secret:env"));
        assert!(fs_cls.content_label().conf.contains("meta:private"));
        assert!(fs_cls.metadata_label().conf.contains("meta:private"));
        assert!(!fs_cls.metadata_label().conf.contains("secret:env"));

        let mv = wc.classify_fs_move(Some("/workspace/.env"), Some("/workspace/outbox/clean.txt"));
        assert!(mv.src.content_label().conf.contains("secret:env"));
        assert!(mv.dst.is_empty());

        // HTTP & Net & Shared external store
        let vault_net = wc.classify_net("vault.internal", Some(443));
        assert!(vault_net.tags.res_tags.contains("res:vault"));
        let vault_v6 = wc.classify_net("[0:0:0:0:0:0:0:1]", Some(443));
        assert!(vault_v6.tags.res_tags.contains("res:vault"));

        let kv_put = wc.classify_http(Some("PUT"), "kv.internal", None, Some("/items/1"));
        assert!(kv_put.resource.tags.res_tags.contains("res:shared-store"));
        assert_eq!(kv_put.external_store.unwrap().1, StoreOp::Write);

        let kv_get = wc.classify_http(Some("GET"), "kv.internal", None, Some("/items/1"));
        assert_eq!(kv_get.external_store.unwrap().1, StoreOp::Read);

        // MCP with and without tool glob
        let mcp_issues = wc.classify_mcp("issues-mcp", Some("list_issues"));
        assert!(mcp_issues.content_label().integ.contains("untrusted:mcp"));
        let mcp_gh_del = wc.classify_mcp("github-mcp", Some("delete_repo"));
        assert!(mcp_gh_del.tags.res_tags.contains("res:external-mcp"));
        let mcp_gh_read = wc.classify_mcp("github-mcp", Some("get_repo"));
        assert!(mcp_gh_read.is_empty());

        // Typed channel
        let ch = wc.find_typed_channel("task-status").unwrap();
        assert_eq!(ch.max_enum_size, 3);
        assert_eq!(ch.max_bits, 8.0);
    }

    #[test]
    fn registry_rejects_unknown_tag_prefixes_duplicate_endpoints_and_role_cycles() {
        // Unknown tag prefix fails closed
        let bad_tag = r#"
[[resources]]
id = "bad"
match = ["fs:/workspace/**"]
tags = ["custom:foo"]
"#;
        assert!(RegistryConfig::from_toml_str(bad_tag).is_err());

        // Legacy "public" tag rejected in native registry.toml
        let public_tag = r#"
[[resources]]
id = "pub"
match = ["fs:/workspace/**"]
tags = ["public"]
"#;
        assert!(RegistryConfig::from_toml_str(public_tag).is_err());

        // Duplicate endpoint across distinct agents (including canonicalized IPv6) rejected
        let dup_ep = r#"
[[agents]]
id = "agent-1"
endpoint = "[::1]:443"

[[agents]]
id = "agent-2"
endpoint = "[0:0:0:0:0:0:0:1]:443"
"#;
        assert!(RegistryConfig::from_toml_str(dup_ep).is_err());

        // Overlapping wildcard-port endpoint across distinct agents rejected
        let overlap_ep = r#"
[[agents]]
id = "agent-1"
endpoint = "peer.internal"

[[agents]]
id = "agent-2"
endpoint = "peer.internal:8443"
"#;
        assert!(RegistryConfig::from_toml_str(overlap_ep).is_err());

        // Role cycle rejected
        let cycle = r#"
[roles]
a = ["b"]
b = ["a"]
"#;
        assert!(RegistryConfig::from_toml_str(cycle).is_err());

        // Combining `workspace` and `workspaces` rejected
        let both_ws = r#"
[[agents]]
id = "agent-1"
workspace = "ws1"
workspaces = { "ws2" = ["coder"] }
"#;
        assert!(RegistryConfig::from_toml_str(both_ws).is_err());
    }

    #[test]
    fn runtime_controls_cross_validates_retention_against_egress_window() {
        let mut ctrl = RuntimeControlsConfig {
            retention_secs: 300,
            egress_budget_max_bytes: Some(1024),
            egress_budget_window_secs: Some(600),
            ..Default::default()
        };
        assert!(ctrl.validate().is_err());

        ctrl.retention_secs = 600;
        assert!(ctrl.validate().is_ok());
    }

    #[test]
    fn legacy_ifc_toml_migrates_cleanly_with_warnings_and_drops_sinks_and_public() {
        let legacy = r#"
max_objects = 2000
max_task_ttl_secs = 900

[[sources]]
match = "fs:read:path=/**/.env"
conf = ["secret:env", "public"]
meta_conf = ["meta:env"]

[[sinks]]
match = "http:request"
clear = ["public"]
tol = []

[[declassifiers]]
agent_id = "old-redactor"
from_conf = ["secret:env"]
to_conf = ["public"]

[[peers]]
host = "peer.internal"
port = 8080
agent_id = "agent-b"
group_id = "ws1"

[[mcp_servers]]
server = "issues-mcp"
result_integ = ["untrusted:mcp:issues"]

[[external_stores]]
host = "s3.internal"
path_pattern = "/shared/**"

[[typed_channels]]
name = "status"
max_enum_size = 4
max_bits = 8.0
"#;
        let migrated = parse_legacy_ifc_toml(legacy).expect("legacy config migrates");
        assert_eq!(migrated.runtime_controls.max_objects, 2000);
        assert_eq!(migrated.runtime_controls.max_task_ttl_secs, 900);
        assert!(migrated.warnings.iter().any(|w| w.contains("[[sinks]]")));
        assert!(
            migrated
                .warnings
                .iter()
                .any(|w| w.contains("[[declassifiers]]"))
        );
        assert!(migrated.warnings.iter().any(|w| w.contains("public")));

        let wc = migrated
            .registry
            .compile_with_legacy_sources(migrated.legacy_sources)
            .unwrap();
        let id = NodeIdentity::new("agent-a", "ws1");
        let ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "r1",
            &[("path", Value::String("/app/.env".to_string()))],
            None,
        );
        let cls = wc.classify_event(ACTION_FS_READ, &ev, None);
        assert!(cls.content_label.conf.contains("secret:env"));
        assert!(cls.content_label.conf.contains("meta:env"));
        assert!(!cls.content_label.conf.contains("public"));
        assert_eq!(
            wc.find_peer("peer.internal", Some(8080)).unwrap().agent_id,
            "agent-b"
        );
        assert!(wc.find_typed_channel("status").is_some());
    }

    #[test]
    fn registry_denies_unknown_fields_and_legacy_blocks() {
        for bad in [
            r#"
[[sinks]]
match = "http:request"
clear = ["secret:env"]
"#,
            r#"
[[declassifiers]]
agent_id = "redactor"
"#,
            r#"
[[agents]]
id = "a1"
require_delgation = true
"#,
            r#"
[[resources]]
id = "kv"
match = ["http:kv.internal/**"]
share = true
"#,
        ] {
            assert!(
                RegistryConfig::from_toml_str(bad).is_err(),
                "must reject unknown field/block:\n{bad}"
            );
        }
    }

    #[test]
    fn classify_http_defaults_missing_path_to_root_for_external_store() {
        let cfg = RegistryConfig::from_toml_str(
            r#"
[[resources]]
id = "shared-kv"
match = ["http:kv.internal/**"]
tags = ["res:shared-store"]
shared = true
"#,
        )
        .unwrap();
        let wc = cfg.compile().unwrap();
        let cls = wc.classify_http(Some("PUT"), "kv.internal", Some(443), None);
        assert!(
            cls.external_store.is_some(),
            "missing HTTP path must default to `/` and match shared store"
        );
        assert_eq!(cls.external_store.unwrap().1, StoreOp::Write);
    }

    #[test]
    fn runtime_controls_validate_bounds_and_legacy_sources_fold_into_registry_hash() {
        let ok_no_decay = RuntimeControlsConfig {
            risk_window_secs: 0,
            ..Default::default()
        };
        assert!(ok_no_decay.validate().is_ok());

        let zero_budget = RuntimeControlsConfig {
            egress_budget_max_bytes: Some(0),
            egress_budget_window_secs: Some(60),
            ..Default::default()
        };
        assert!(zero_budget.validate().is_ok());

        let bad_ret = RuntimeControlsConfig {
            retention_secs: 0,
            ..Default::default()
        };
        assert!(bad_ret.validate().is_err());

        let bad_unpaired_bytes = RuntimeControlsConfig {
            egress_budget_max_bytes: Some(1024),
            egress_budget_window_secs: None,
            ..Default::default()
        };
        assert!(bad_unpaired_bytes.validate().is_err());

        let bad_unpaired_win = RuntimeControlsConfig {
            egress_budget_max_bytes: None,
            egress_budget_window_secs: Some(60),
            ..Default::default()
        };
        assert!(bad_unpaired_win.validate().is_err());

        let base = RegistryConfig::default();
        let h_empty = base.compile().unwrap().registry_hash;
        let h_legacy = base
            .compile_with_legacy_sources(vec![SourceRule {
                match_spec: "fs:read:path=/secret/**".to_string(),
                conf: vec!["secret:env".to_string()],
                integ: Vec::new(),
                meta_conf: Vec::new(),
            }])
            .unwrap()
            .registry_hash;
        assert_ne!(
            h_empty, h_legacy,
            "legacy_sources must fold into compiled registry_hash"
        );
    }

    #[test]
    fn deploy_registry_mcp_matchers_cover_non_tool_methods() {
        let deploy_toml = include_str!("../../../deploy/dbox-server/registry.toml");
        let cfg = RegistryConfig::from_toml_str(deploy_toml).expect("parse deploy registry");
        let wc = cfg.compile().unwrap();
        let id = NodeIdentity::new("agent-coder-1", "prod-service");
        for method in ["resources/read", "prompts/get", "tools/list"] {
            let pay_ev = build_event(
                &id,
                ACTION_MCP_CALL,
                KIND_REQUEST,
                "mcp-non-tool",
                &[
                    ("server", Value::String("prod-pay".to_string())),
                    ("method", Value::String(method.to_string())),
                ],
                None,
            );
            let pay_cls = wc.classify_event(ACTION_MCP_CALL, &pay_ev, None);
            assert!(
                pay_cls.res_tags.contains("res:restricted-mcp"),
                "prod-pay {method} must attach res:restricted-mcp"
            );
            assert!(
                pay_cls
                    .content_label
                    .integ
                    .contains("untrusted:mcp:prod-pay"),
                "prod-pay {method} must attach untrusted:mcp:prod-pay"
            );

            let issues_ev = build_event(
                &id,
                ACTION_MCP_CALL,
                KIND_REQUEST,
                "mcp-issues",
                &[
                    ("server", Value::String("issues-mcp".to_string())),
                    ("method", Value::String(method.to_string())),
                ],
                None,
            );
            let issues_cls = wc.classify_event(ACTION_MCP_CALL, &issues_ev, None);
            assert!(
                issues_cls
                    .content_label
                    .integ
                    .contains("untrusted:mcp:issues"),
                "issues-mcp {method} must attach untrusted:mcp:issues"
            );
        }
    }

    #[test]
    fn wildcard_agent_fallback_grants_effective_roles_only_and_rejects_endpoints() {
        let toml_src = r#"
[roles]
coder = ["reviewer"]

[[agents]]
id = "oh-agent-server-*"
roles = ["coder"]
require_delegation = true

[[agents]]
id = "paseo-grimsel-*"
workspaces = { "dev" = ["coder"] }

[[agents]]
id = "oh-agent-server-pinned"
roles = ["reviewer"]
require_delegation = false
"#;
        let wc = RegistryConfig::from_toml_str(toml_src)
            .expect("valid wildcard registry")
            .compile()
            .expect("compile wildcard registry");

        // Dynamic OpenHands agent falls back to wildcard: gets effective_roles (including
        // inherited `reviewer`), NEVER direct_roles, and inherits require_delegation = true.
        let dyn_oh = wc.resolve_roles("oh-agent-server-abc123", "default", None);
        assert!(
            dyn_oh.direct_roles.is_empty(),
            "wildcard fallback must NEVER grant direct_roles"
        );
        assert_eq!(
            dyn_oh.effective_roles,
            BTreeSet::from(["coder".to_string(), "reviewer".to_string()])
        );
        assert!(wc.agent_requires_delegation("oh-agent-server-abc123"));

        // Literal wildcard ID cannot spoof direct_roles either.
        let spoof = wc.resolve_roles("oh-agent-server-*", "default", None);
        assert!(spoof.direct_roles.is_empty());

        // Exact-ID agent takes precedence over wildcard fallback.
        let pinned = wc.resolve_roles("oh-agent-server-pinned", "default", None);
        assert_eq!(
            pinned.direct_roles,
            BTreeSet::from(["reviewer".to_string()])
        );
        assert_eq!(
            pinned.effective_roles,
            BTreeSet::from(["reviewer".to_string()])
        );
        assert!(!wc.agent_requires_delegation("oh-agent-server-pinned"));

        // Workspace-scoped wildcard fallback honors workspace isolation and Agent Key attenuation.
        let paseo_dev = wc.resolve_roles(
            "paseo-grimsel-agent-1",
            "dev",
            Some(&["reviewer".to_string()]),
        );
        assert!(paseo_dev.direct_roles.is_empty());
        assert_eq!(
            paseo_dev.effective_roles,
            BTreeSet::from(["reviewer".to_string()])
        );
        assert!(
            wc.resolve_roles("paseo-grimsel-agent-1", "prod", None)
                .is_empty()
        );

        // Wildcard agent with `endpoint` must fail closed at compile time.
        let bad_ep = r#"
[[agents]]
id = "oh-agent-server-*"
roles = ["coder"]
endpoint = "oh.internal:8443"
"#;
        let err = RegistryConfig::from_toml_str(bad_ep).unwrap_err();
        assert!(
            err.contains("endpoint"),
            "expected endpoint rejection error, got: {err}"
        );
    }

    #[test]
    fn home_folded_recursive_globs_match_env_files_and_variants() {
        let toml_src = r#"
[[resources]]
id = "home-env-secrets"
match = ["fs:~/**/.env", "fs:~/**/.env.*"]
tags = ["secret:env:prod"]
"#;
        let wc = RegistryConfig::from_toml_str(toml_src)
            .expect("valid home-folded registry")
            .compile()
            .expect("compile home-folded registry");

        for matched in [
            "~/.env",
            "~/.env.local",
            "~/proj/.env",
            "~/proj/.env.local",
            "~/proj/api/.env",
            "~/proj/api/.env.prod",
        ] {
            let cls = wc.classify_fs_path(matched);
            assert!(
                cls.content_label().conf.contains("secret:env:prod"),
                "expected `{matched}` to match home-folded env glob"
            );
        }

        for unmatched in [
            "/workspace/.env",
            "/workspace/proj/.env.local",
            "~/proj/readme.md",
            "~/proj/not.env",
            "~/proj/.env/subfile",
        ] {
            let cls = wc.classify_fs_path(unmatched);
            assert!(
                cls.is_empty(),
                "expected `{unmatched}` NOT to match home-folded env glob, got {:?}",
                cls.tags
            );
        }
    }

    #[test]
    fn shared_store_validation_rejects_invalid_method_combinations() {
        let shared_with_method = r#"
[[resources]]
id = "bad-shared"
match = ["http:POST kv.internal/**"]
shared = true
"#;
        assert!(RegistryConfig::from_toml_str(shared_with_method).is_err());

        let non_shared_write_methods = r#"
[[resources]]
id = "bad-non-shared-w"
match = ["http:api.internal/**"]
write_methods = ["POST"]
"#;
        assert!(RegistryConfig::from_toml_str(non_shared_write_methods).is_err());

        let non_shared_read_methods = r#"
[[resources]]
id = "bad-non-shared-r"
match = ["http:api.internal/**"]
read_methods = ["GET"]
"#;
        assert!(RegistryConfig::from_toml_str(non_shared_read_methods).is_err());

        let defaults = RuntimeControlsConfig::default();
        assert_eq!(defaults.risk_threshold, 3);
        assert_eq!(defaults.risk_window_secs, 3_600);
    }

    #[test]
    fn undeclared_role_warnings_parent_references_explicit_leaves_and_strict_mode() {
        // 1. Parent-only references (`reviewer` declared only as a parent of `coder`) and
        //    explicit leaves (`deliverer = []`, `env-redactor = []`) compile cleanly with zero
        //    warnings and pass opt-in strict validation.
        let clean_toml = r#"
[roles]
coder = ["reviewer"]
deliverer = []
env-redactor = []

[[agents]]
id = "agent-coder"
roles = ["coder"]

[[agents]]
id = "agent-reviewer"
roles = ["reviewer"]

[[agents]]
id = "agent-deliverer"
workspace = "prod"
roles = ["deliverer"]

[[agents]]
id = "agent-redactor"
workspaces = { "prod" = ["env-redactor"], "staging" = ["reviewer"] }
"#;
        let clean_cfg = RegistryConfig::from_toml_str(clean_toml).expect("valid clean registry");
        let clean_wc = clean_cfg.compile().expect("permissive compile succeeds");
        assert!(
            clean_wc.warnings.is_empty(),
            "parent-only references and explicit leaves must produce zero warnings, got {:?}",
            clean_wc.warnings
        );
        assert!(clean_cfg.validate_warnings().unwrap().is_empty());
        assert!(clean_cfg.validate_strict().is_ok());
        let strict_wc = clean_cfg.compile_strict().expect("strict compile succeeds");
        assert!(strict_wc.warnings.is_empty());
        assert!(
            strict_wc
                .role_graph
                .effective_roles_map()
                .get("coder")
                .is_some_and(|roles| roles.iter().any(|r| r == "reviewer"))
        );

        // 2. Typo / undeclared role in global and workspace assignments emits structured warnings
        //    naming both agent ID and role, while opt-in strict validation rejects them.
        let typo_toml = r#"
[roles]
coder = ["reviewer"]
deliverer = []

[[agents]]
id = "agent-typo-global"
roles = ["codre"]

[[agents]]
id = "agent-typo-ws"
workspaces = { "prod-svc" = ["reveiwer"] }
"#;
        let typo_cfg = RegistryConfig::from_toml_str(typo_toml)
            .expect("permissive parse retains migration compatibility");
        let warnings = typo_cfg.validate_warnings().expect("warnings extracted");
        assert_eq!(warnings.len(), 2);

        let global_warn = warnings
            .iter()
            .find(|w| w.agent_id.as_deref() == Some("agent-typo-global"))
            .expect("global typo warning present");
        assert_eq!(global_warn.code, WARN_UNDECLARED_AGENT_ROLE);
        assert_eq!(global_warn.role.as_deref(), Some("codre"));
        assert_eq!(global_warn.workspace, None);
        assert!(global_warn.message.contains("agent-typo-global"));
        assert!(global_warn.message.contains("codre"));

        let ws_warn = warnings
            .iter()
            .find(|w| w.agent_id.as_deref() == Some("agent-typo-ws"))
            .expect("workspace typo warning present");
        assert_eq!(ws_warn.code, WARN_UNDECLARED_AGENT_ROLE);
        assert_eq!(ws_warn.role.as_deref(), Some("reveiwer"));
        assert_eq!(ws_warn.workspace.as_deref(), Some("prod-svc"));
        assert!(ws_warn.message.contains("agent-typo-ws"));
        assert!(ws_warn.message.contains("reveiwer"));
        assert!(ws_warn.message.contains("prod-svc"));

        let strict_err = typo_cfg
            .validate_strict()
            .expect_err("strict validation must reject undeclared roles");
        assert!(
            strict_err.contains("agent-typo-global") && strict_err.contains("codre"),
            "strict error must name agent and role, got: {strict_err}"
        );
        assert!(typo_cfg.compile_strict().is_err());
    }

    #[test]
    fn classify_event_maps_namespaced_mcp_actions_to_registry_selectors() {
        let cfg = RegistryConfig::from_toml_str(
            r#"
[[resources]]
id = "orders-write"
match = ["mcp:orders-mcp/create_order"]
tags = ["res:order_sink", "secret:billing"]

[[resources]]
id = "external-feed"
match = ["mcp:notify-mcp/fetch_*"]
tags = ["untrusted:external_feed", "res:feed_source"]
"#,
        )
        .unwrap();
        let classifier = cfg.compile().unwrap();
        let id = crate::event::NodeIdentity::new("alice", "acme");

        let create_ev = crate::event::build_namespaced_event(
            &id,
            &["orders_mcp", "Action"],
            "create_order",
            crate::event::KIND_REQUEST,
            "req-cls-1",
            Value::Object(BTreeMap::new()),
            None,
        );
        let cls = classifier.classify_event("create_order", &create_ev, None);
        assert!(cls.res_tags.contains("res:order_sink"));
        assert!(cls.content_label.conf.contains("secret:billing"));

        let feed_ev = crate::event::build_namespaced_event(
            &id,
            &["notify_mcp", "Action"],
            "fetch_digest",
            crate::event::KIND_REQUEST,
            "req-cls-2",
            Value::Object(BTreeMap::new()),
            None,
        );
        let feed_cls = classifier.classify_event("fetch_digest", &feed_ev, None);
        assert!(feed_cls.res_tags.contains("res:feed_source"));
        assert!(
            feed_cls
                .content_label
                .integ
                .contains("untrusted:external_feed")
        );

        let mut ns_map = BTreeMap::new();
        ns_map.insert("custom_ns".to_string(), "orders-mcp".to_string());
        let mapped_ev = crate::event::build_namespaced_event(
            &id,
            &["custom_ns", "Action"],
            "create_order",
            crate::event::KIND_REQUEST,
            "req-cls-3",
            Value::Object(BTreeMap::new()),
            None,
        );
        let mapped_cls = classifier.classify_event_with_mcp_servers(
            "create_order",
            &mapped_ev,
            None,
            Some(&ns_map),
        );
        assert!(mapped_cls.res_tags.contains("res:order_sink"));
        assert!(mapped_cls.content_label.conf.contains("secret:billing"));
    }

    #[test]
    fn registry_rejects_duplicate_trimmed_role_keys() {
        let err = RegistryConfig::from_toml_str(
            r#"
[roles]
readonly = []
coder = ["readonly"]
" coder " = []
"#,
        )
        .expect_err("duplicate role keys after trimming must fail compilation");
        assert!(
            err.contains("duplicate role id 'coder'"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn builtin_packs_canonical_hash_zero_regression_and_workspaces_sorted() {
        let cases: &[(&str, &str, &str)] = &[
            (
                "starter-dev",
                include_str!("../../../packs/starter-dev/registry.toml"),
                "926827af6912ab6cedd83ada182e914c7af3db22f0cb51ebed22a9dbd0463a26",
            ),
            (
                "finance-mlps3-zero-exfil",
                include_str!("../../../packs/finance-mlps3-zero-exfil/registry.toml"),
                "8b47b96c2eadd197f3dac1a2adbe2e01c73f97123fab2d0fe88fe83b441e0ae9",
            ),
            (
                "saas-privacy-residency",
                include_str!("../../../packs/saas-privacy-residency/registry.toml"),
                "82916c460ed33ada277ff44f8182fa9b6e9d1729f9c3edf0ba956e7a036a3312",
            ),
            (
                "cloud-devsecops-genai",
                include_str!("../../../packs/cloud-devsecops-genai/registry.toml"),
                "e213debb11b2c41ee0ab855725b74043f7e93d4cd21486b30908bbdc58cf661d",
            ),
            (
                "multi-agent-enterprise",
                include_str!("../../../packs/multi-agent-enterprise/registry.toml"),
                "7813fa509c2bca30749d96c499c898056ed9605ada1e25cef6fc0b769937f417",
            ),
            (
                "strict-airgap-research",
                include_str!("../../../packs/strict-airgap-research/registry.toml"),
                "9ba764df4a15a4a69da8e932f9b3c01afd8763386841e6a49f9280b7293cfa9b",
            ),
        ];
        let subs: &[(&str, &str)] = &[
            ("{{workspace_root}}", "/workspace"),
            (
                "{{corp_internal_domain:toml_http_net_matchers}}",
                "\"http:corp.internal/**\", \"net:corp.internal\"",
            ),
            ("{{eu_workspace_id}}", "eu-prod"),
            ("{{cn_workspace_id}}", "cn-prod"),
            (
                "{{eu_vault_hosts:toml_http_net_matchers}}",
                "\"http:eu-vault.internal/**\", \"net:eu-vault.internal\"",
            ),
            (
                "{{cn_vault_hosts:toml_http_net_matchers}}",
                "\"http:cn-vault.internal/**\", \"net:cn-vault.internal\"",
            ),
            (
                "{{eu_pii_vault_hosts:toml_http_net_matchers}}",
                "\"http:eu-pii-vault.internal/**\", \"net:eu-pii-vault.internal\"",
            ),
            (
                "{{cn_pii_vault_hosts:toml_http_net_matchers}}",
                "\"http:cn-pii-vault.internal/**\", \"net:cn-pii-vault.internal\"",
            ),
            (
                "{{ops_vault_hosts:toml_http_net_matchers}}",
                "\"http:ops-vault.internal/**\", \"net:ops-vault.internal\"",
            ),
            (
                "{{ops_registry_hosts:toml_http_net_matchers}}",
                "\"http:ops-reg.internal/**\", \"net:ops-reg.internal\"",
            ),
            (
                "{{ops_shared_kv_hosts:toml_http_net_matchers}}",
                "\"http:ops-kv.internal/**\", \"net:ops-kv.internal\"",
            ),
            ("{{bu_workspaces[0]}}", "bu-a-prod"),
            ("{{bu_workspaces[1]}}", "bu-b-prod"),
            ("{{bu_workspaces[2]}}", "contractor-ws"),
            (
                "{{corp_vault_hosts:toml_http_net_matchers}}",
                "\"http:corp-vault.internal/**\", \"net:corp-vault.internal\"",
            ),
            (
                "{{bu_a_vault_hosts:toml_http_net_matchers}}",
                "\"http:bu-a-vault.internal/**\", \"net:bu-a-vault.internal\"",
            ),
            (
                "{{bu_b_vault_hosts:toml_http_net_matchers}}",
                "\"http:bu-b-vault.internal/**\", \"net:bu-b-vault.internal\"",
            ),
            (
                "{{corp_bus_hosts:toml_http_net_matchers}}",
                "\"http:corp-bus.internal/**\", \"net:corp-bus.internal\"",
            ),
            ("{{target_repo_dir}}", "/workspace/repo"),
            ("{{candidates_dir}}", "/workspace/candidates"),
            ("{{frozen_harness_dir}}", "/workspace/harness"),
            ("{{delivery_dir}}", "/workspace/delivery"),
            (
                "{{local_inference_host:toml_http_net_matchers}}",
                "\"http:llm.internal/**\", \"net:llm.internal\"",
            ),
        ];

        for (name, template, expected_hash) in cases {
            let mut rendered = (*template).to_string();
            for (k, v) in subs {
                rendered = rendered.replace(k, v);
            }
            let cfg = RegistryConfig::from_toml_str(&rendered)
                .unwrap_or_else(|e| panic!("pack '{name}' failed to parse: {e}"));
            let wc = cfg.compile().unwrap();
            assert!(!wc.has_private_plane_rules());
            assert_eq!(wc.resolve_agent_plane("any", "default"), EffectiveAgentPlane::Ungoverned);
            assert_eq!(
                cfg.canonical_hash(),
                *expected_hash,
                "pack '{name}' canonical_hash drifted"
            );
            let serialized = serde_json::to_string(&cfg).unwrap();
            for forbidden_key in [
                "\"plane\"",
                "\"external_egress\"",
                "\"exclusive_private\"",
                "\"private_wipeable\"",
                "\"private_endpoint\"",
            ] {
                assert!(
                    !serialized.contains(forbidden_key),
                    "pack '{name}' unexpectedly emitted {forbidden_key}"
                );
            }
        }

        let reg_a = RegistryConfig {
            resources: vec![ResourceRegistryEntry {
                id: "r1".to_string(),
                matchers: vec!["fs:/workspace/vol/**".to_string()],
                exclusive_private: true,
                workspaces: vec!["ws-b".to_string(), "ws-a".to_string(), "ws-b".to_string()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let reg_b = RegistryConfig {
            resources: vec![ResourceRegistryEntry {
                id: "r1".to_string(),
                matchers: vec!["fs:/workspace/vol/**".to_string()],
                exclusive_private: true,
                workspaces: vec!["ws-a".to_string(), "ws-b".to_string()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(reg_a.canonical_hash(), reg_b.canonical_hash());
    }

    #[test]
    fn exclusive_private_plane_compile_validation_and_warnings() {
        // Contradictory plane + external_egress rejected.
        assert!(
            RegistryConfig::from_toml_str(
                r#"
[[agents]]
id = "bad"
plane = "private"
external_egress = true
"#
            )
            .is_err()
        );
        assert!(
            RegistryConfig::from_toml_str(
                r#"
[[agents]]
id = "bad"
plane = "public"
external_egress = false
"#
            )
            .is_err()
        );

        // Wildcard agent cannot be Private.
        assert!(
            RegistryConfig::from_toml_str(
                r#"
[[agents]]
id = "oh-sb-*"
plane = "private"
"#
            )
            .is_err()
        );
        assert!(
            RegistryConfig::from_toml_str(
                r#"
[[agents]]
id = "oh-sb-*"
external_egress = false
"#
            )
            .is_err()
        );

        // exclusive_private rejects shared and channel:.
        assert!(
            RegistryConfig::from_toml_str(
                r#"
[[resources]]
id = "bad-shared"
match = ["http:a.internal/**"]
shared = true
exclusive_private = true
"#
            )
            .is_err()
        );
        assert!(
            RegistryConfig::from_toml_str(
                r#"
[[resources]]
id = "bad-ch"
match = ["channel:status"]
enum_values = ["a", "b"]
max_bits = 4
exclusive_private = true
"#
            )
            .is_err()
        );

        // private_endpoint rejects shared, fs:, channel:, private_wipeable, untrusted:*.
        for bad in [
            r#"
[[resources]]
id = "pe1"
match = ["http:a.internal/**"]
private_endpoint = true
shared = true
"#,
            r#"
[[resources]]
id = "pe2"
match = ["fs:/srv/a/**"]
private_endpoint = true
"#,
            r#"
[[resources]]
id = "pe3"
match = ["http:a.internal/**"]
private_endpoint = true
tags = ["untrusted:web"]
"#,
            r#"
[[resources]]
id = "pe4"
match = ["http:a.internal/**"]
exclusive_private = true
private_wipeable = true
private_endpoint = true
"#,
        ] {
            assert!(RegistryConfig::from_toml_str(bad).is_err(), "expected err: {bad}");
        }

        // private_wipeable four hard checks:
        for bad in [
            // Missing exclusive_private
            r#"
[[resources]]
id = "w1"
match = ["fs:/workspace/vol/**"]
private_wipeable = true
"#,
            // Non-fs matcher
            r#"
[[resources]]
id = "w2"
match = ["http:a.internal/**"]
exclusive_private = true
private_wipeable = true
"#,
            // System dir
            r#"
[[resources]]
id = "w3"
match = ["fs:/etc/**"]
exclusive_private = true
private_wipeable = true
"#,
            // Root dir
            r#"
[[resources]]
id = "w4"
match = ["fs:/**"]
exclusive_private = true
private_wipeable = true
"#,
            // Traversal / empty segment / wildcard prefix
            r#"
[[resources]]
id = "w5"
match = ["fs:/workspace/*/vol/**"]
exclusive_private = true
private_wipeable = true
"#,
            r#"
[[resources]]
id = "w6"
match = ["fs:/workspace//vol/**"]
exclusive_private = true
private_wipeable = true
"#,
            r#"
[[resources]]
id = "w7"
match = ["fs:/workspace/a/../vol/**"]
exclusive_private = true
private_wipeable = true
"#,
            // Overlap with non-wipeable read-only vault (equal / ancestor / descendant)
            r#"
[[resources]]
id = "ro"
match = ["fs:/srv/vault/portfolio/**"]
exclusive_private = true

[[resources]]
id = "rw"
match = ["fs:/srv/vault/**"]
exclusive_private = true
private_wipeable = true
"#,
            r#"
[[resources]]
id = "ro"
match = ["fs:/srv/vault/**"]
exclusive_private = true

[[resources]]
id = "rw"
match = ["fs:/srv/vault/sub/**"]
exclusive_private = true
private_wipeable = true
"#,
            // Both workspace and workspaces set
            r#"
[[resources]]
id = "ws-dup"
match = ["fs:/srv/vault/**"]
exclusive_private = true
workspace = "w1"
workspaces = ["w2"]
"#,
        ] {
            assert!(RegistryConfig::from_toml_str(bad).is_err(), "expected err: {bad}");
        }

        // Warning emitted when governed workspace lacks Private agent.
        let warn_cfg = RegistryConfig::from_toml_str(
            r#"
[[agents]]
id = "pub-1"
workspaces = { "fin-strict" = [] }
plane = "public"

[[resources]]
id = "vault"
match = ["fs:/srv/vault/**"]
exclusive_private = true
workspace = "fin-strict"
"#,
        )
        .unwrap();
        let warnings = warn_cfg.validate_warnings().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.code == WARN_EXCLUSIVE_RESOURCE_WITHOUT_PRIVATE_AGENT
                    && w.workspace.as_deref() == Some("fin-strict"))
        );

        // RuntimeControlsConfig boundary validation.
        assert!(
            RuntimeControlsConfig {
                private_suspend_timeout_ms: Some(99),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            RuntimeControlsConfig {
                private_suspend_timeout_ms: Some(60_001),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            RuntimeControlsConfig {
                private_suspend_timeout_ms: Some(100),
                max_sealed_context_bytes: Some(DEFAULT_MAX_SEALED_CONTEXT_BYTES),
                ..Default::default()
            }
            .validate()
            .is_ok()
        );
        assert!(
            RuntimeControlsConfig {
                max_sealed_context_bytes: Some(0),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            RuntimeControlsConfig {
                max_sealed_context_bytes: Some(DEFAULT_MAX_SEALED_CONTEXT_BYTES + 1),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn world_classifier_plane_resolution_wipeable_dir_and_exclusive_event_matching() {
        let cfg = RegistryConfig::from_toml_str(
            r#"
[roles]
pub-role = []
priv-role = []

[[agents]]
id = "pub-1"
workspaces = { "fin-strict" = ["pub-role"] }
plane = "public"
external_egress = true

[[agents]]
id = "priv-1"
workspaces = { "fin-strict" = ["priv-role"] }
plane = "private"
external_egress = false

[[agents]]
id = "oh-sb-*"
workspaces = { "fin-strict" = ["pub-role"] }

[[resources]]
id = "env-secrets"
match = ["fs:/**/.env"]
tags = ["secret:env:dev"]

[[resources]]
id = "portfolio-ro"
match = ["fs:/srv/vault/portfolio/**"]
tags = ["res:top-secret"]
exclusive_private = true
workspace = "fin-strict"

[[resources]]
id = "private-vol"
match = ["fs:/workspace/fin-strict/.private-vol/**"]
exclusive_private = true
private_wipeable = true
workspace = "fin-strict"

[[resources]]
id = "priv-llm"
match = ["http:llm-priv.internal:8443/v1/**", "net:llm-priv.internal:8443", "mcp:priv-mcp/query"]
private_endpoint = true
workspace = "fin-strict"
"#,
        )
        .unwrap();
        let wc = cfg.compile().unwrap();
        assert!(wc.has_private_plane_rules());
        assert!(wc.is_private_plane_governed_workspace("fin-strict"));
        assert!(!wc.is_private_plane_governed_workspace("public-ws"));
        assert!(wc.warnings.is_empty());

        // Agent plane resolution truth table.
        assert_eq!(wc.resolve_agent_plane("priv-1", "fin-strict"), EffectiveAgentPlane::Private);
        assert_eq!(wc.resolve_agent_plane("pub-1", "fin-strict"), EffectiveAgentPlane::Public);
        assert_eq!(wc.resolve_agent_plane("oh-sb-99", "fin-strict"), EffectiveAgentPlane::Public);
        assert_eq!(wc.resolve_agent_plane("ghost", "fin-strict"), EffectiveAgentPlane::UnknownDenied);
        assert_eq!(wc.resolve_agent_plane("priv-1", "public-ws"), EffectiveAgentPlane::Ungoverned);

        // validate_private_wipeable_dir.
        assert_eq!(
            wc.validate_private_wipeable_dir("fin-strict", "/workspace/fin-strict/.private-vol")
                .unwrap(),
            "private-vol"
        );
        assert_eq!(
            wc.validate_private_wipeable_dir(
                "fin-strict",
                "/workspace/fin-strict/.private-vol/s1"
            )
            .unwrap(),
            "private-vol"
        );
        assert!(wc.validate_private_wipeable_dir("fin-strict", "/srv/vault/portfolio").is_err());
        assert!(
            wc.validate_private_wipeable_dir("other-ws", "/workspace/fin-strict/.private-vol")
                .is_err()
        );

        let id = NodeIdentity::new("pub-1", "fin-strict");
        // fs:move checking move_src and move_dst.
        let mv_ev = build_event(
            &id,
            ACTION_FS_MOVE,
            KIND_REQUEST,
            "m1",
            &[("path", Value::String("/workspace/tmp/a".to_string()))],
            None,
        );
        let mv_env = RequestEnvelope {
            move_src: Some("/workspace/tmp/a".to_string()),
            move_dst: Some("/srv/vault/portfolio/b".to_string()),
            ..Default::default()
        };
        let mv_cls = wc.classify_exclusive_event(ACTION_FS_MOVE, &mv_ev, Some(&mv_env), None);
        assert!(mv_cls.matched_exclusive_private);
        assert!(mv_cls.exclusive_private_resources.contains_key("portfolio-ro"));

        // shell:spawn checking readable_mounts and missing mounts.
        let sp_ev = build_event(
            &id,
            ACTION_SHELL_SPAWN,
            KIND_REQUEST,
            "s1",
            &[
                ("program_path", Value::String("/bin/ls".to_string())),
                ("cwd", Value::String("/workspace/public".to_string())),
            ],
            None,
        );
        let sp_missing = wc.classify_exclusive_event(ACTION_SHELL_SPAWN, &sp_ev, None, None);
        assert!(sp_missing.shell_spawn_missing_mounts);
        assert!(sp_missing.matched_exclusive_private);

        let sp_ro_env = RequestEnvelope {
            writable_mounts: Some(vec!["/workspace/public".to_string()]),
            readable_mounts: Some(vec!["/srv/vault".to_string()]),
            ..Default::default()
        };
        let sp_ro = wc.classify_exclusive_event(ACTION_SHELL_SPAWN, &sp_ev, Some(&sp_ro_env), None);
        assert!(sp_ro.matched_exclusive_private);
        assert!(sp_ro.exclusive_private_resources.contains_key("portfolio-ro"));

        let sp_clean_env = RequestEnvelope {
            writable_mounts: Some(vec!["/workspace/public".to_string()]),
            readable_mounts: Some(vec!["/usr/lib".to_string()]),
            ..Default::default()
        };
        let sp_clean =
            wc.classify_exclusive_event(ACTION_SHELL_SPAWN, &sp_ev, Some(&sp_clean_env), None);
        assert!(!sp_clean.matched_exclusive_private);

        // http:request, net:connect, websocket:connect, mcp:call & namespaced MCP.
        let http_ev = build_event(
            &id,
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "h1",
            &[
                ("method", Value::String("POST".to_string())),
                ("host", Value::String("llm-priv.internal".to_string())),
                ("port", Value::Int(8443)),
                ("path", Value::String("/v1/chat".to_string())),
            ],
            None,
        );
        let http_cls = wc.classify_exclusive_event(ACTION_HTTP_REQUEST, &http_ev, None, None);
        assert!(http_cls.is_egress_action);
        assert!(http_cls.matched_private_endpoint);
        assert!(http_cls.private_endpoint_resources.contains_key("priv-llm"));

        let net_ev_mixed = build_event(
            &id,
            ACTION_NET_CONNECT,
            KIND_REQUEST,
            "n1",
            &[
                ("host", Value::String("llm-priv.internal".to_string())),
                ("ip4", Value::String("1.2.3.4".to_string())),
                ("port", Value::Int(8443)),
            ],
            None,
        );
        let net_cls = wc.classify_exclusive_event(ACTION_NET_CONNECT, &net_ev_mixed, None, None);
        assert!(net_cls.is_egress_action);
        assert!(net_cls.matched_private_endpoint);
        assert!(!net_cls.all_net_targets_private_endpoint);

        let ws_ev = build_event(
            &id,
            ACTION_WEBSOCKET_CONNECT,
            KIND_REQUEST,
            "w1",
            &[
                ("host", Value::String("llm-priv.internal".to_string())),
                ("port", Value::Int(8443)),
                ("path", Value::String("/v1/ws".to_string())),
            ],
            None,
        );
        assert!(
            wc.classify_exclusive_event(ACTION_WEBSOCKET_CONNECT, &ws_ev, None, None)
                .matched_private_endpoint
        );

        let mcp_ev = build_event(
            &id,
            ACTION_MCP_CALL,
            KIND_REQUEST,
            "mc1",
            &[
                ("server", Value::String("priv-mcp".to_string())),
                ("tool", Value::String("query".to_string())),
            ],
            None,
        );
        assert!(
            wc.classify_exclusive_event(ACTION_MCP_CALL, &mcp_ev, None, None)
                .matched_private_endpoint
        );

        let ns_ev = crate::event::build_namespaced_event(
            &id,
            &["priv_mcp", "Action"],
            "query",
            KIND_REQUEST,
            "mc2",
            Value::Object(BTreeMap::new()),
            None,
        );
        let ns_cls = wc.classify_exclusive_event("query", &ns_ev, None, None);
        assert!(ns_cls.is_egress_action);
        assert!(ns_cls.matched_private_endpoint);

        // agent:message & agent:handoff targeting private agent.
        let a2a_ev = build_event(
            &id,
            ACTION_AGENT_MESSAGE,
            KIND_REQUEST,
            "a1",
            &[
                ("to_agent", Value::String("priv-1".to_string())),
                ("to_group", Value::String("fin-strict".to_string())),
            ],
            None,
        );
        let a2a_cls = wc.classify_exclusive_event(ACTION_AGENT_MESSAGE, &a2a_ev, None, None);
        assert_eq!(a2a_cls.targets_private_agent.as_deref(), Some("priv-1"));
        assert_eq!(a2a_cls.target_workspace.as_deref(), Some("fin-strict"));

        let ho_ev = build_event(
            &id,
            ACTION_AGENT_HANDOFF,
            KIND_REQUEST,
            "a2",
            &[
                ("to_agent", Value::String("priv-1".to_string())),
                ("to_group", Value::String("fin-strict".to_string())),
            ],
            None,
        );
        let ho_cls = wc.classify_exclusive_event(ACTION_AGENT_HANDOFF, &ho_ev, None, None);
        assert_eq!(ho_cls.targets_private_agent.as_deref(), Some("priv-1"));
        assert_eq!(ho_cls.target_workspace.as_deref(), Some("fin-strict"));
    }

    #[test]
    fn wipe_dir_overlap_catches_root_mounts_home_patterns_and_interior_double_star() {
        // 1. Global fs:/**/.env must NOT falsely conflict with private_wipeable at compile time.
        let ok_cfg = RegistryConfig::from_toml_str(
            r#"
[[agents]]
id = "priv-1"
workspaces = { "fin-strict" = [] }
plane = "private"

[[resources]]
id = "global-env"
match = ["fs:/**/.env"]
tags = ["secret:env:dev"]

[[resources]]
id = "private-vol"
match = ["fs:/workspace/fin-strict/.private-vol/**"]
exclusive_private = true
private_wipeable = true
workspace = "fin-strict"
"#,
        )
        .expect("global fs:/**/.env must not trigger false compile-time overlap");
        assert!(ok_cfg.compile().is_ok());

        // 2. Non-subtree fs:/srv/vault/**/positions.dat MUST fail compile-time disjointness with fs:/srv/vault/**.
        assert!(
            RegistryConfig::from_toml_str(
                r#"
[[resources]]
id = "vault-positions"
match = ["fs:/srv/vault/**/positions.dat"]
exclusive_private = true

[[resources]]
id = "vault-wipe"
match = ["fs:/srv/vault/**"]
exclusive_private = true
private_wipeable = true
"#,
            )
            .is_err(),
            "fs:/srv/vault/**/positions.dat must overlap fs:/srv/vault/**"
        );

        // 3. Nested wipeable dir under head prefix /srv/vault MUST also fail compile-time disjointness.
        assert!(
            RegistryConfig::from_toml_str(
                r#"
[[resources]]
id = "vault-positions"
match = ["fs:/srv/vault/**/positions.dat"]
exclusive_private = true

[[resources]]
id = "vault-wipe-sub"
match = ["fs:/srv/vault/session-1/**"]
exclusive_private = true
private_wipeable = true
"#,
            )
            .is_err()
        );

        // 4. shell:spawn mounting `/` MUST hit single-wildcard exclusive_private path patterns.
        let star_cfg = RegistryConfig::from_toml_str(
            r#"
[[agents]]
id = "pub-1"
workspaces = { "ws" = [] }
plane = "public"

[[resources]]
id = "vault-star"
match = ["fs:/srv/vault/*.dat", "fs:/srv/*/portfolio/**"]
exclusive_private = true
workspace = "ws"
"#,
        )
        .unwrap();
        let star_wc = star_cfg.compile().unwrap();
        let id = NodeIdentity::new("pub-1", "ws");
        let sp_ev = build_event(
            &id,
            ACTION_SHELL_SPAWN,
            KIND_REQUEST,
            "sp-root",
            &[
                ("program_path", Value::String("/bin/cat".to_string())),
                ("cwd", Value::String("/workspace".to_string())),
            ],
            None,
        );
        let root_ro = RequestEnvelope {
            readable_mounts: Some(vec!["/".to_string()]),
            writable_mounts: Some(vec!["/workspace".to_string()]),
            ..Default::default()
        };
        let cls_ro = star_wc.classify_exclusive_event(ACTION_SHELL_SPAWN, &sp_ev, Some(&root_ro), None);
        assert!(cls_ro.matched_exclusive_private);
        assert!(cls_ro.exclusive_private_resources.contains_key("vault-star"));

        let root_rw = RequestEnvelope {
            readable_mounts: Some(vec!["/usr/lib".to_string()]),
            writable_mounts: Some(vec!["/".to_string()]),
            ..Default::default()
        };
        let cls_rw = star_wc.classify_exclusive_event(ACTION_SHELL_SPAWN, &sp_ev, Some(&root_rw), None);
        assert!(cls_rw.matched_exclusive_private);
        assert!(cls_rw.exclusive_private_resources.contains_key("vault-star"));

        // 5. Home-anchored `~/` exclusive_private rules MUST conservatively match runtime shell:spawn mounts.
        let home_cfg = RegistryConfig::from_toml_str(
            r#"
[[agents]]
id = "pub-1"
workspaces = { "ws" = [] }
plane = "public"

[[resources]]
id = "home-vault"
match = ["fs:~/vault/**"]
exclusive_private = true
workspace = "ws"
"#,
        )
        .unwrap();
        let home_wc = home_cfg.compile().unwrap();
        let home_env = RequestEnvelope {
            readable_mounts: Some(vec!["/home".to_string()]),
            writable_mounts: Some(vec!["/workspace".to_string()]),
            ..Default::default()
        };
        let cls_home =
            home_wc.classify_exclusive_event(ACTION_SHELL_SPAWN, &sp_ev, Some(&home_env), None);
        assert!(cls_home.matched_exclusive_private);
        assert!(cls_home.exclusive_private_resources.contains_key("home-vault"));
    }
}
