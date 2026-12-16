//! Dual-component taint lattice (`(C, D)`), hierarchical tag matching, and
//! TOML-backed Information Flow Control (IFC) configuration types.

use std::collections::BTreeSet;

use dogwood_language::Event;
use serde::{Deserialize, Serialize};

use crate::delegation::{
    DelegationScope, glob_match, normalize_host, normalize_pattern_path, normalize_url_path,
};
use crate::event::ACTION_HTTP_REQUEST;

/// Default maximum number of tracked tainted data objects before fail-closed rejection.
pub const DEFAULT_MAX_OBJECTS: usize = 50_000;
/// Default maximum task TTL in seconds before principals enter quarantine.
pub const DEFAULT_MAX_TASK_TTL_SECS: u64 = 3_600;
/// Default fraction of tainted principals that triggers a spread alert.
pub const DEFAULT_SPREAD_ALERT_THRESHOLD: f64 = 0.5;

/// Dual-component taint lattice element `(conf, integ)`.
///
/// - `conf`: confidentiality tags (for example `"secret:env:aws"`, `"secret:pii"`).
/// - `integ`: integrity defect tags (for example `"untrusted:web"`, `"untrusted:mcp:issues"`).
///
/// Both components combine via set union ([`TaintLabel::join`]) and are ordered by
/// component-wise subset inclusion ([`TaintLabel::leq`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TaintLabel {
    /// Confidentiality tags attached to a principal or object.
    #[serde(default)]
    pub conf: BTreeSet<String>,
    /// Integrity defect tags attached to a principal or object.
    #[serde(default)]
    pub integ: BTreeSet<String>,
}

impl TaintLabel {
    /// Returns the bottom lattice element `(∅, ∅)`.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Constructs a normalized [`TaintLabel`] from iterators of confidentiality and
    /// integrity defect tags.
    pub fn from_tags<I1, S1, I2, S2>(conf: I1, integ: I2) -> Self
    where
        I1: IntoIterator<Item = S1>,
        S1: Into<String>,
        I2: IntoIterator<Item = S2>,
        S2: Into<String>,
    {
        let mut label = Self {
            conf: conf.into_iter().map(Into::into).collect(),
            integ: integ.into_iter().map(Into::into).collect(),
        };
        label.normalize();
        label
    }

    /// Returns `true` when both `conf` and `integ` sets are empty.
    pub fn is_empty(&self) -> bool {
        self.conf.is_empty() && self.integ.is_empty()
    }

    /// Computes the lattice join `(C1 ∪ C2, D1 ∪ D2)` without mutating either operand.
    pub fn join(&self, other: &Self) -> Self {
        let mut merged = self.clone();
        merged.join_in_place(other);
        merged
    }

    /// Joins `other` into `self` in place (`self := self ⊔ other`).
    pub fn join_in_place(&mut self, other: &Self) {
        self.conf.extend(other.conf.iter().cloned());
        self.integ.extend(other.integ.iter().cloned());
    }

    /// Checks the lattice partial order `self ⊑ other` (`C1 ⊆ C2 ∧ D1 ⊆ D2`).
    pub fn leq(&self, other: &Self) -> bool {
        self.conf.is_subset(&other.conf) && self.integ.is_subset(&other.integ)
    }

    /// Trims whitespace, collapses empty colon segments, drops blank entries, and
    /// deduplicates tags in place.
    pub fn normalize(&mut self) {
        self.conf = normalize_tag_set(&self.conf);
        self.integ = normalize_tag_set(&self.integ);
    }

    /// Returns `true` if every confidentiality tag in `self.conf` matches at least one
    /// pattern in `clear`.
    pub fn conf_covered_by(&self, clear: &[String]) -> bool {
        self.conf
            .iter()
            .all(|tag| clear.iter().any(|pat| tag_matches(pat, tag)))
    }

    /// Returns `true` if every integrity defect tag in `self.integ` matches at least one
    /// pattern in `tol`.
    pub fn integ_tolerated_by(&self, tol: &[String]) -> bool {
        self.integ
            .iter()
            .all(|tag| tol.iter().any(|pat| tag_matches(pat, tag)))
    }

    /// Returns `true` if data with this label may legally flow into a sink declaring
    /// confidentiality clearance `clear` and integrity defect tolerance `tol`.
    pub fn flow_ok(&self, clear: &[String], tol: &[String]) -> bool {
        self.conf_covered_by(clear) && self.integ_tolerated_by(tol)
    }
}

fn normalize_tag(raw: &str) -> Option<String> {
    let mut parts = raw
        .split(':')
        .map(str::trim)
        .filter(|part| !part.is_empty());
    let first = parts.next()?;
    let mut out = String::from(first);
    for part in parts {
        out.push(':');
        out.push_str(part);
    }
    Some(out)
}

fn normalize_tag_set(set: &BTreeSet<String>) -> BTreeSet<String> {
    set.iter().filter_map(|t| normalize_tag(t)).collect()
}

/// Evaluates hierarchical tag matching between `pattern` and `tag`.
///
/// Matching rules:
/// - `"*"` matches every non-empty tag.
/// - `"prefix:*"` matches `"prefix"` itself and any hierarchical descendant `"prefix:..."`.
/// - All other patterns require exact string equality.
pub fn tag_matches(pattern: &str, tag: &str) -> bool {
    let pattern = pattern.trim();
    let tag = tag.trim();
    if pattern.is_empty() || tag.is_empty() {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(":*") {
        return !prefix.is_empty()
            && (tag == prefix
                || (tag.starts_with(prefix) && tag.as_bytes().get(prefix.len()) == Some(&b':')));
    }
    pattern == tag
}

/// Rule assigning taint labels when an event matches [`SourceRule::match_spec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRule {
    /// Scope expression (`action[:k=v,...]`) selecting matching source events.
    #[serde(rename = "match", alias = "match_spec")]
    pub match_spec: String,
    /// Confidentiality tags applied to content reads or matched events.
    #[serde(default)]
    pub conf: Vec<String>,
    /// Integrity defect tags applied when this source is read.
    #[serde(default)]
    pub integ: Vec<String>,
    /// Confidentiality tags applied to metadata-only filesystem reads (`read_metadata`, etc.).
    #[serde(default)]
    pub meta_conf: Vec<String>,
}

impl SourceRule {
    /// Parses [`SourceRule::match_spec`] into a schema-validated [`DelegationScope`].
    pub fn parsed_scope(&self) -> Result<DelegationScope, String> {
        DelegationScope::parse(&self.match_spec)
    }

    /// Returns `true` if `(action, event)` matches this source rule using path/host
    /// normalization and existential (`.any()`) matching on array-valued fields.
    pub fn matches(&self, action: &str, event: &Event) -> bool {
        self.parsed_scope()
            .is_ok_and(|scope| scope.matches_event_any(action, event))
    }

    /// Builds the content [`TaintLabel`] configured by this source rule.
    pub fn content_label(&self) -> TaintLabel {
        TaintLabel::from_tags(self.conf.iter().cloned(), self.integ.iter().cloned())
    }

    /// Builds the metadata-only [`TaintLabel`] configured by this source rule.
    pub fn metadata_label(&self) -> TaintLabel {
        TaintLabel::from_tags(self.meta_conf.iter().cloned(), std::iter::empty::<String>())
    }
}

/// Rule defining the confidentiality clearance (`clear`) and integrity defect tolerance
/// (`tol`) of an outbound or destructive sink.
///
/// Sink rules in [`IfcConfig::sinks`] are evaluated in **first-match** order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkRule {
    /// Scope expression (`action[:k=v,...]`) selecting matching sink events.
    #[serde(rename = "match", alias = "match_spec")]
    pub match_spec: String,
    /// Confidentiality tag patterns permitted to flow into this sink.
    #[serde(default)]
    pub clear: Vec<String>,
    /// Integrity defect tag patterns tolerated by this sink.
    #[serde(default)]
    pub tol: Vec<String>,
}

impl SinkRule {
    /// Parses [`SinkRule::match_spec`] into a schema-validated [`DelegationScope`].
    pub fn parsed_scope(&self) -> Result<DelegationScope, String> {
        DelegationScope::parse(&self.match_spec)
    }

    /// Returns `true` if `(action, event)` matches this sink rule using path/host
    /// normalization and existential (`.any()`) matching on array-valued fields.
    ///
    /// Sink rules in [`IfcConfig::sinks`] are evaluated in **first-match** order by
    /// [`IfcConfig::matching_sink`].
    pub fn matches(&self, action: &str, event: &Event) -> bool {
        self.parsed_scope()
            .is_ok_and(|scope| scope.matches_event_any(action, event))
    }

    /// Returns the parsed scope action name (for example `"http:request"`, `"net:connect"`,
    /// or `"*"`), or `""` if [`SinkRule::match_spec`] fails scope validation.
    pub fn action_name(&self) -> &str {
        match self.parsed_scope() {
            Ok(scope) => self.match_spec.get(..scope.action.len()).unwrap_or(""),
            Err(_) => "",
        }
    }

    /// Returns `true` when [`SinkRule::match_spec`] parses as a valid [`DelegationScope`]
    /// carrying L7 selectors outside `(host, port)` (such as `path`, `method`, or `scheme`).
    pub fn has_l7_http_selectors(&self) -> bool {
        self.parsed_scope()
            .is_ok_and(|scope| scope.has_l7_http_selectors())
    }

    /// Returns `true` only when this sink rule's action is `http:request` or `*` and its L4
    /// selectors (`host`, `port`) match `event` (a `net:connect` event), ignoring L7 selectors.
    pub fn matches_l4_projection(&self, event: &Event) -> bool {
        self.parsed_scope().is_ok_and(|scope| {
            matches!(scope.action.as_str(), ACTION_HTTP_REQUEST | "*")
                && scope.matches_l4_projection(event)
        })
    }
}

/// Mapping from an HTTP endpoint (`host`, optional `port`) to a peer agent identity for
/// A2A-over-HTTP taint propagation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRule {
    /// Target hostname matched against outbound `http:request` events.
    pub host: String,
    /// Optional TCP port filter; matches any port when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Peer agent identifier (`Box::Agent`).
    pub agent_id: String,
    /// Optional peer group identifier (`Box::Resource`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
}

impl PeerRule {
    /// Returns `true` if `(host, port)` matches this peer rule after normalizing hostnames
    /// (ASCII lowercase, trailing FQDN dots stripped).
    pub fn matches(&self, host: &str, port: Option<u16>) -> bool {
        let rule_host = normalize_host(&self.host);
        let req_host = normalize_host(host);
        !rule_host.is_empty() && rule_host == req_host && (self.port.is_none() || self.port == port)
    }
}

/// Taint labels attached to responses and tool metadata from a configured MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerRule {
    /// Configured MCP server name (matched against `McpCallInput.server`).
    pub server: String,
    /// Confidentiality tags applied to results returned by this server.
    #[serde(default)]
    pub result_conf: Vec<String>,
    /// Integrity defect tags applied to results and `tools/list` responses from this server.
    #[serde(default)]
    pub result_integ: Vec<String>,
}

fn default_write_methods() -> Vec<String> {
    vec!["PUT".to_string(), "POST".to_string(), "PATCH".to_string()]
}

fn default_read_methods() -> Vec<String> {
    vec!["GET".to_string(), "HEAD".to_string()]
}

/// Configuration for a shared external storage endpoint (such as S3, Git remote, or KV)
/// where writes by one agent can be read back by another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalStoreRule {
    /// Hostname or glob pattern identifying the shared external store.
    pub host: String,
    /// Optional URL path glob pattern scoped within `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    /// HTTP methods treated as writes into the shared store.
    #[serde(default = "default_write_methods")]
    pub write_methods: Vec<String>,
    /// HTTP methods treated as reads from the shared store.
    #[serde(default = "default_read_methods")]
    pub read_methods: Vec<String>,
}

impl ExternalStoreRule {
    /// Validates that [`ExternalStoreRule::host`] is non-empty after normalization and that
    /// any configured [`ExternalStoreRule::path_pattern`] passes [`normalize_pattern_path`].
    pub fn validate(&self) -> Result<(), String> {
        if normalize_host(&self.host).is_empty() {
            return Err("host must not be empty".to_string());
        }
        if let Some(ref pat) = self.path_pattern {
            normalize_pattern_path(pat).map_err(|err| format!("invalid path_pattern: {err}"))?;
        }
        Ok(())
    }

    /// Returns `true` if `(host, path)` matches this external store rule after normalizing
    /// `host` via [`normalize_host`], normalizing [`ExternalStoreRule::path_pattern`] via
    /// [`normalize_pattern_path`], and normalizing `path` via [`normalize_url_path`].
    pub fn matches(&self, host: &str, path: &str) -> bool {
        let pat_host = normalize_host(&self.host);
        let req_host = normalize_host(host);
        if pat_host.is_empty() || !glob_match(&pat_host, &req_host) {
            return false;
        }
        match self.path_pattern.as_deref() {
            None => true,
            Some(pat) => normalize_pattern_path(pat).is_ok_and(|norm_pat| {
                normalize_url_path(path).is_ok_and(|norm| glob_match(&norm_pat, &norm))
            }),
        }
    }
}

/// Authorization rule for a deterministic declassifier or endorser agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassifierRule {
    /// Agent identifier of the trusted declassifier or endorser component.
    pub agent_id: String,
    /// Confidentiality tag patterns permitted to be stripped during declassification.
    #[serde(default)]
    pub from_conf: Vec<String>,
    /// Confidentiality tag patterns permitted in the resulting declassified label.
    #[serde(default)]
    pub to_conf: Vec<String>,
    /// Integrity defect tag patterns this component is permitted to endorse away.
    #[serde(default)]
    pub endorse_defects: Vec<String>,
    /// Confidentiality clearance patterns required for transparent endorsement.
    #[serde(default)]
    pub clearance: Vec<String>,
}

/// Configuration for a low-bandwidth typed A2A channel with a bounded per-task bit budget.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypedChannelRule {
    /// Unique channel name referenced by [`crate::RequestEnvelope::typed_channel`].
    pub name: String,
    /// Maximum closed-enum cardinality permitted on this channel (must be `>= 2`).
    pub max_enum_size: u32,
    /// Cumulative confidentiality release budget in bits per task.
    pub max_bits: f64,
}

fn default_max_objects() -> usize {
    DEFAULT_MAX_OBJECTS
}

fn default_max_task_ttl_secs() -> u64 {
    DEFAULT_MAX_TASK_TTL_SECS
}

fn default_spread_alert_threshold() -> f64 {
    DEFAULT_SPREAD_ALERT_THRESHOLD
}

/// Complete Information Flow Control (IFC) configuration loaded from TOML or constructed
/// programmatically.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IfcConfig {
    /// Source rules tagging sensitive or untrusted inputs.
    #[serde(default, alias = "source")]
    pub sources: Vec<SourceRule>,
    /// Sink rules defining clearance and defect tolerance in first-match order.
    #[serde(default, alias = "sink")]
    pub sinks: Vec<SinkRule>,
    /// Peer mappings for A2A-over-HTTP detection.
    #[serde(default, alias = "peer")]
    pub peers: Vec<PeerRule>,
    /// Per-server MCP result taint rules.
    #[serde(default, alias = "mcp_server")]
    pub mcp_servers: Vec<McpServerRule>,
    /// Shared external storage endpoints supporting read-back relay tracking.
    #[serde(default, alias = "external_store")]
    pub external_stores: Vec<ExternalStoreRule>,
    /// Authorized declassifier and endorser components.
    #[serde(default, alias = "declassifier")]
    pub declassifiers: Vec<DeclassifierRule>,
    /// Bounded low-bandwidth typed A2A channels.
    #[serde(default, alias = "typed_channel")]
    pub typed_channels: Vec<TypedChannelRule>,
    /// Hard cap on tracked tainted objects (default: `50_000`).
    #[serde(default = "default_max_objects")]
    pub max_objects: usize,
    /// Maximum open task lifetime in seconds before principals enter quarantine (default: `3600`).
    #[serde(default = "default_max_task_ttl_secs")]
    pub max_task_ttl_secs: u64,
    /// Fraction of tainted principals triggering a diagnostic alert (default: `0.5`).
    #[serde(default = "default_spread_alert_threshold")]
    pub spread_alert_threshold: f64,
}

impl Default for IfcConfig {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            sinks: Vec::new(),
            peers: Vec::new(),
            mcp_servers: Vec::new(),
            external_stores: Vec::new(),
            declassifiers: Vec::new(),
            typed_channels: Vec::new(),
            max_objects: DEFAULT_MAX_OBJECTS,
            max_task_ttl_secs: DEFAULT_MAX_TASK_TTL_SECS,
            spread_alert_threshold: DEFAULT_SPREAD_ALERT_THRESHOLD,
        }
    }
}

impl IfcConfig {
    /// Parses an [`IfcConfig`] from TOML text and validates every `match_spec` and limit.
    pub fn from_toml_str(s: &str) -> Result<Self, String> {
        let cfg: Self =
            toml::from_str(s).map_err(|err| format!("failed to parse IFC TOML config: {err}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all `match_spec` expressions, rule identifiers, and numeric bounds.
    pub fn validate(&self) -> Result<(), String> {
        for (idx, src) in self.sources.iter().enumerate() {
            src.parsed_scope().map_err(|err| {
                format!("invalid sources[{idx}].match '{}': {err}", src.match_spec)
            })?;
        }
        for (idx, sink) in self.sinks.iter().enumerate() {
            sink.parsed_scope().map_err(|err| {
                format!("invalid sinks[{idx}].match '{}': {err}", sink.match_spec)
            })?;
        }
        for (idx, peer) in self.peers.iter().enumerate() {
            if normalize_host(&peer.host).is_empty() || peer.agent_id.trim().is_empty() {
                return Err(format!(
                    "peers[{idx}] must have non-empty host and agent_id"
                ));
            }
        }
        for (idx, mcp) in self.mcp_servers.iter().enumerate() {
            if mcp.server.trim().is_empty() {
                return Err(format!("mcp_servers[{idx}].server must not be empty"));
            }
        }
        for (idx, store) in self.external_stores.iter().enumerate() {
            store
                .validate()
                .map_err(|err| format!("external_stores[{idx}]: {err}"))?;
        }
        for (idx, dec) in self.declassifiers.iter().enumerate() {
            if dec.agent_id.trim().is_empty() {
                return Err(format!("declassifiers[{idx}].agent_id must not be empty"));
            }
        }
        for (idx, ch) in self.typed_channels.iter().enumerate() {
            if ch.name.trim().is_empty() {
                return Err(format!("typed_channels[{idx}].name must not be empty"));
            }
            if ch.max_enum_size < 2 {
                return Err(format!(
                    "typed_channels[{idx}].max_enum_size must be at least 2"
                ));
            }
            if !ch.max_bits.is_finite() || ch.max_bits < 0.0 {
                return Err(format!(
                    "typed_channels[{idx}].max_bits must be finite and non-negative"
                ));
            }
        }
        if self.max_objects == 0 {
            return Err("max_objects must be greater than 0".to_string());
        }
        if self.max_task_ttl_secs == 0 {
            return Err("max_task_ttl_secs must be greater than 0".to_string());
        }
        if !self.spread_alert_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.spread_alert_threshold)
        {
            return Err("spread_alert_threshold must be within 0.0..=1.0".to_string());
        }
        Ok(())
    }

    /// Returns all configured [`SourceRule`] entries matching `(action, event)`.
    ///
    /// Uses [`SourceRule::matches`] (path/host normalization + existential `.any()` matching
    /// on array-valued fields).
    pub fn matching_sources(&self, action: &str, event: &Event) -> Vec<&SourceRule> {
        self.sources
            .iter()
            .filter(|rule| rule.matches(action, event))
            .collect()
    }

    /// Returns the first configured [`SinkRule`] matching `(action, event)` in **first-match**
    /// order.
    ///
    /// Rules are evaluated sequentially in [`IfcConfig::sinks`] order using
    /// [`SinkRule::matches`] (with path/host normalization); the first matching rule wins.
    pub fn matching_sink(&self, action: &str, event: &Event) -> Option<&SinkRule> {
        self.sinks.iter().find(|rule| rule.matches(action, event))
    }

    /// Finds the first configured [`PeerRule`] matching `host` and optional `port` after
    /// hostname normalization (case-insensitive, trailing FQDN dots stripped).
    pub fn find_peer(&self, host: &str, port: Option<u16>) -> Option<&PeerRule> {
        self.peers.iter().find(|peer| peer.matches(host, port))
    }

    /// Finds the [`McpServerRule`] matching `server`.
    pub fn find_mcp_server(&self, server: &str) -> Option<&McpServerRule> {
        self.mcp_servers.iter().find(|rule| rule.server == server)
    }

    /// Finds the first [`ExternalStoreRule`] matching `host` and `path` after host and URL
    /// path normalization.
    pub fn find_external_store(&self, host: &str, path: &str) -> Option<&ExternalStoreRule> {
        self.external_stores
            .iter()
            .find(|store| store.matches(host, path))
    }

    /// Finds the [`DeclassifierRule`] configured for `agent_id`.
    pub fn find_declassifier(&self, agent_id: &str) -> Option<&DeclassifierRule> {
        self.declassifiers
            .iter()
            .find(|rule| rule.agent_id == agent_id)
    }

    /// Finds the [`TypedChannelRule`] configured for `name`.
    pub fn find_typed_channel(&self, name: &str) -> Option<&TypedChannelRule> {
        self.typed_channels.iter().find(|rule| rule.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{
        ACTION_FS_READ, ACTION_HTTP_REQUEST, ACTION_NET_CONNECT, ACTION_SHELL_SPAWN, KIND_REQUEST,
        NodeIdentity, build_event,
    };
    use dogwood_language::Value;

    #[test]
    fn taint_lattice_laws_and_normalization() {
        let a = TaintLabel::from_tags([" secret:env:aws ", "secret::env:"], [" untrusted:web "]);
        assert!(a.conf.contains("secret:env:aws"));
        assert!(a.conf.contains("secret:env"));
        assert!(a.integ.contains("untrusted:web"));

        let b = TaintLabel::from_tags(["secret:pii"], ["untrusted:mcp:issues"]);
        let c = TaintLabel::from_tags(["internal"], ["untrusted:web"]);

        // Commutativity, associativity, idempotency.
        assert_eq!(a.join(&b), b.join(&a));
        assert_eq!(a.join(&b).join(&c), a.join(&b.join(&c)));
        assert_eq!(a.join(&a), a);

        // Partial order.
        let ab = a.join(&b);
        assert!(TaintLabel::empty().leq(&a));
        assert!(a.leq(&ab));
        assert!(b.leq(&ab));
        assert!(!ab.leq(&a));

        let mut in_place = a.clone();
        in_place.join_in_place(&b);
        assert_eq!(in_place, ab);
    }

    #[test]
    fn hierarchical_tag_matching_and_flow_ok() {
        assert!(tag_matches("*", "secret:env:aws"));
        assert!(!tag_matches("*", ""));
        assert!(tag_matches("secret:env:*", "secret:env"));
        assert!(tag_matches("secret:env:*", "secret:env:aws"));
        assert!(tag_matches("secret:env:*", "secret:env:aws:prod"));
        assert!(!tag_matches("secret:env:*", "secret:env2"));
        assert!(!tag_matches("secret:env:*", "secret:pii"));
        assert!(tag_matches("secret:env", "secret:env"));
        assert!(!tag_matches("secret:env", "secret:env:aws"));

        let secret = TaintLabel::from_tags(["secret:env:aws"], Vec::<&str>::new());
        let vault_clear = vec!["secret:env:*".to_string()];
        let public_clear = vec!["public".to_string()];
        let untrusted_tol = vec!["untrusted:*".to_string()];

        assert!(secret.flow_ok(&vault_clear, &[]));
        assert!(!secret.flow_ok(&public_clear, &untrusted_tol));

        let injected = TaintLabel::from_tags(Vec::<&str>::new(), ["untrusted:web"]);
        assert!(injected.flow_ok(&public_clear, &untrusted_tol));
        assert!(!injected.flow_ok(&["*".to_string()], &[]));
    }

    #[test]
    fn ifc_config_parses_toml_and_validates_match_specs() {
        let toml_src = r#"
max_objects = 10000
max_task_ttl_secs = 1800
spread_alert_threshold = 0.6

[[sources]]
match = "fs:read:path=**/.env"
conf = ["secret:env"]
meta_conf = ["meta:env"]

[[sink]]
match = "http:request:host=vault.internal"
clear = ["secret:env:*"]
tol = []

[[sink]]
match = "http:request"
clear = ["public"]
tol = ["untrusted:*"]

[[peers]]
host = "agent-b.internal"
port = 8080
agent_id = "agent-b"
group_id = "group-h"

[[mcp_servers]]
server = "issues-mcp"
result_integ = ["untrusted:mcp:issues"]

[[external_stores]]
host = "s3.internal"
path_pattern = "/shared/**"

[[declassifiers]]
agent_id = "redactor-svc"
from_conf = ["secret:pii:*"]
to_conf = ["public"]

[[typed_channels]]
name = "task-status"
max_enum_size = 4
max_bits = 8.0
"#;
        let cfg = IfcConfig::from_toml_str(toml_src).expect("valid TOML config should parse");
        assert_eq!(cfg.max_objects, 10_000);
        assert_eq!(cfg.max_task_ttl_secs, 1_800);
        assert_eq!(cfg.sources.len(), 1);
        assert_eq!(cfg.sinks.len(), 2);
        assert_eq!(
            cfg.find_peer("agent-b.internal", Some(8080))
                .unwrap()
                .agent_id,
            "agent-b"
        );
        assert!(cfg.find_mcp_server("issues-mcp").is_some());
        assert!(
            cfg.find_external_store("s3.internal", "/shared/report.txt")
                .is_some()
        );
        assert!(cfg.find_declassifier("redactor-svc").is_some());
        assert!(cfg.find_typed_channel("task-status").is_some());

        let id = NodeIdentity::new("agent-a", "group-g");
        let vault_ev = build_event(
            &id,
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "req-1",
            &[("host", Value::String("vault.internal".to_string()))],
            None,
        );
        let matched = cfg.matching_sink(ACTION_HTTP_REQUEST, &vault_ev).unwrap();
        assert_eq!(matched.match_spec, "http:request:host=vault.internal");

        // Invalid match_spec must fail validation.
        let bad_toml = r#"
[[sinks]]
match = "fs:read:unknown_field=foo"
clear = []
tol = []
"#;
        assert!(IfcConfig::from_toml_str(bad_toml).is_err());

        // Empty config uses defaults.
        let empty = IfcConfig::from_toml_str("").unwrap();
        assert_eq!(empty.max_objects, DEFAULT_MAX_OBJECTS);
        assert_eq!(empty.max_task_ttl_secs, DEFAULT_MAX_TASK_TTL_SECS);
        assert_eq!(empty.spread_alert_threshold, DEFAULT_SPREAD_ALERT_THRESHOLD);
    }

    #[test]
    fn ifc_rules_normalize_paths_hosts_and_use_existential_array_matching() {
        let cfg = IfcConfig::from_toml_str(
            r#"
[[sources]]
match = "fs:read:path=**/.env"
conf = ["secret:env"]

[[sources]]
match = "shell:spawn:credential_reads=prod_*"
conf = ["secret:prod"]

[[sinks]]
match = "http:request:host=VAULT.INTERNAL."
clear = ["secret:env:*"]
tol = []

[[sinks]]
match = "http:request"
clear = ["public"]
tol = ["untrusted:*"]

[[peers]]
host = "Agent-B.Internal."
port = 8080
agent_id = "agent-b"

[[external_stores]]
host = "S3.INTERNAL."
path_pattern = "/shared/**"
"#,
        )
        .expect("valid IFC config should parse");

        let id = NodeIdentity::new("agent-a", "group-g");

        // SourceRule normalizes traversal path before matching.
        let trav_ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-src-trav",
            &[("path", Value::String("~/proj/public/../.env".to_string()))],
            None,
        );
        assert!(cfg.sources[0].matches(ACTION_FS_READ, &trav_ev));
        assert_eq!(cfg.matching_sources(ACTION_FS_READ, &trav_ev).len(), 1);

        // SourceRule matches_event_any triggers if ANY credential_reads element matches.
        let spawn_ev = build_event(
            &id,
            ACTION_SHELL_SPAWN,
            KIND_REQUEST,
            "req-src-spawn",
            &[(
                "credential_reads",
                Value::Array(vec![
                    Value::String("benign".to_string()),
                    Value::String("prod_db_key".to_string()),
                ]),
            )],
            None,
        );
        assert!(cfg.sources[1].matches(ACTION_SHELL_SPAWN, &spawn_ev));
        assert_eq!(cfg.matching_sources(ACTION_SHELL_SPAWN, &spawn_ev).len(), 1);

        let spawn_empty = build_event(
            &id,
            ACTION_SHELL_SPAWN,
            KIND_REQUEST,
            "req-src-empty",
            &[("credential_reads", Value::Array(Vec::new()))],
            None,
        );
        assert!(!cfg.sources[1].matches(ACTION_SHELL_SPAWN, &spawn_empty));

        // SinkRule normalizes host (case + trailing dot) and respects first-match order.
        let vault_ev = build_event(
            &id,
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "req-sink-vault",
            &[("host", Value::String("vault.internal.".to_string()))],
            None,
        );
        assert!(cfg.sinks[0].matches(ACTION_HTTP_REQUEST, &vault_ev));
        let first_sink = cfg.matching_sink(ACTION_HTTP_REQUEST, &vault_ev).unwrap();
        assert_eq!(first_sink.match_spec, "http:request:host=VAULT.INTERNAL.");

        // PeerRule matches case-insensitively and ignores trailing FQDN dots.
        assert_eq!(
            cfg.find_peer("AGENT-B.INTERNAL", Some(8080))
                .unwrap()
                .agent_id,
            "agent-b"
        );
        assert_eq!(
            cfg.find_peer("agent-b.internal..", Some(8080))
                .unwrap()
                .agent_id,
            "agent-b"
        );

        // ExternalStoreRule normalizes host and strips `?query` / `#frag` + resolves `..`.
        assert!(
            cfg.find_external_store("s3.internal", "/shared/report.txt?token=1#sec")
                .is_some()
        );
        assert!(
            cfg.find_external_store("S3.INTERNAL..", "/shared/sub/../report.txt?v=2")
                .is_some()
        );
        assert!(
            cfg.find_external_store("s3.internal", "/shared/../private/report.txt?v=2")
                .is_none()
        );
        assert!(
            cfg.find_external_store("s3.internal", "/../etc/passwd?v=2")
                .is_none()
        );

        // Validation rejects dot-only hosts and `.`/`..` path_pattern segments.
        assert!(
            IfcConfig::from_toml_str(
                r#"
[[peers]]
host = "..."
agent_id = "agent-b"
"#
            )
            .is_err()
        );
        assert!(
            IfcConfig::from_toml_str(
                r#"
[[external_stores]]
host = "s3.internal"
path_pattern = "/shared/../secret"
"#
            )
            .is_err()
        );
    }

    #[test]
    fn external_store_and_peer_normalize_pattern_paths_and_ipv6() {
        let store_double = ExternalStoreRule {
            host: "[::1]".to_string(),
            path_pattern: Some("/a//b".to_string()),
            write_methods: vec!["PUT".to_string()],
            read_methods: vec!["GET".to_string()],
        };
        let store_trailing = ExternalStoreRule {
            host: "::1".to_string(),
            path_pattern: Some("/a/b/".to_string()),
            write_methods: vec!["PUT".to_string()],
            read_methods: vec!["GET".to_string()],
        };
        assert!(store_double.validate().is_ok());
        assert!(store_trailing.validate().is_ok());
        assert!(store_double.matches("::1", "/a/b"));
        assert!(store_double.matches("[::1]", "/a/b?k=v"));
        assert!(store_trailing.matches("::1", "/a/b"));
        assert!(store_trailing.matches("[0:0:0:0:0:0:0:1]", "/a//b/"));

        let bad_store = ExternalStoreRule {
            host: "s3.internal".to_string(),
            path_pattern: Some("/a/./b".to_string()),
            write_methods: vec![],
            read_methods: vec![],
        };
        assert!(bad_store.validate().is_err());
        assert!(!bad_store.matches("s3.internal", "/a/b"));

        let peer = PeerRule {
            host: "[2001:DB8::1]".to_string(),
            port: Some(8443),
            agent_id: "agent-v6".to_string(),
            group_id: None,
        };
        assert!(peer.matches("2001:db8::1", Some(8443)));
        assert!(peer.matches("[2001:0db8:0:0::1]", Some(8443)));
        assert!(!peer.matches("2001:db8::2", Some(8443)));
    }

    #[test]
    fn sink_rule_action_name_l7_selectors_and_l4_projection() {
        let http_l7 = SinkRule {
            match_spec: "http:request:host=VAULT.INTERNAL.,path=/v1/**".to_string(),
            clear: vec!["secret:env:*".to_string()],
            tol: vec![],
        };
        let http_l4 = SinkRule {
            match_spec: "http:request:host=[::1],port=8443".to_string(),
            clear: vec!["secret:env:*".to_string()],
            tol: vec![],
        };
        let wildcard = SinkRule {
            match_spec: "*".to_string(),
            clear: vec!["public".to_string()],
            tol: vec![],
        };
        let net_rule = SinkRule {
            match_spec: "net:connect:host=vault.internal".to_string(),
            clear: vec!["public".to_string()],
            tol: vec![],
        };
        let fs_rule = SinkRule {
            match_spec: "fs:write:path=/tmp/**".to_string(),
            clear: vec![],
            tol: vec![],
        };
        let invalid_rule = SinkRule {
            match_spec: "invalid:action".to_string(),
            clear: vec![],
            tol: vec![],
        };

        assert_eq!(http_l7.action_name(), "http:request");
        assert!(http_l7.has_l7_http_selectors());

        assert_eq!(http_l4.action_name(), "http:request");
        assert!(!http_l4.has_l7_http_selectors());

        assert_eq!(wildcard.action_name(), "*");
        assert!(!wildcard.has_l7_http_selectors());

        assert_eq!(net_rule.action_name(), "net:connect");
        assert!(!net_rule.has_l7_http_selectors());

        assert_eq!(fs_rule.action_name(), "fs:write");
        assert_eq!(invalid_rule.action_name(), "");
        assert!(!invalid_rule.has_l7_http_selectors());

        let id = NodeIdentity::new("agent-a", "group-g");
        let net_vault = build_event(
            &id,
            ACTION_NET_CONNECT,
            KIND_REQUEST,
            "req-l4-vault",
            &[
                ("host", Value::String("vault.internal".to_string())),
                ("port", Value::Int(443)),
            ],
            None,
        );
        let net_v6_ok = build_event(
            &id,
            ACTION_NET_CONNECT,
            KIND_REQUEST,
            "req-l4-v6-ok",
            &[
                ("host", Value::String("::1".to_string())),
                ("port", Value::Int(8443)),
            ],
            None,
        );
        let net_v6_wrong_port = build_event(
            &id,
            ACTION_NET_CONNECT,
            KIND_REQUEST,
            "req-l4-v6-bad",
            &[
                ("host", Value::String("::1".to_string())),
                ("port", Value::Int(443)),
            ],
            None,
        );

        assert!(http_l7.matches_l4_projection(&net_vault));
        assert!(!http_l7.matches_l4_projection(&net_v6_ok));
        assert!(http_l4.matches_l4_projection(&net_v6_ok));
        assert!(!http_l4.matches_l4_projection(&net_v6_wrong_port));
        assert!(wildcard.matches_l4_projection(&net_vault));
        assert!(!net_rule.matches_l4_projection(&net_vault));
        assert!(!fs_rule.matches_l4_projection(&net_vault));
        assert!(!invalid_rule.matches_l4_projection(&net_vault));
    }
}
