//! Dual-component taint lattice (`(C, D)`), hierarchical tag matching, label class
//! projection, and legacy IFC source/rule types.

use std::collections::BTreeSet;

use dogwood_language::Event;
use serde::{Deserialize, Serialize};

use crate::delegation::{
    DelegationScope, glob_match, normalize_host, normalize_pattern_path, normalize_url_path,
};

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

    /// Projects `self.conf` onto normalized 2-segment label classes.
    pub fn conf_classes(&self) -> BTreeSet<String> {
        project_label_classes(&self.conf)
    }

    /// Projects `self.integ` onto normalized 2-segment label classes.
    pub fn integ_classes(&self) -> BTreeSet<String> {
        project_label_classes(&self.integ)
    }
}

pub(crate) fn normalize_tag(raw: &str) -> Option<String> {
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

/// Projects a hierarchical tag onto its normalized 2-segment class identifier.
///
/// Examples:
/// - `"secret:env:prod"` -> `Some("secret:env")`
/// - `"secret:cred:github"` -> `Some("secret:cred")`
/// - `"untrusted:mcp:issues"` -> `Some("untrusted:mcp")`
/// - `"meta:private"` -> `Some("meta:private")`
/// - `"secret"` -> `Some("secret")`
pub fn project_label_class(tag: &str) -> Option<String> {
    let mut parts = tag
        .split(':')
        .map(str::trim)
        .filter(|part| !part.is_empty());
    let first = parts.next()?;
    match parts.next() {
        Some(second) => Some(format!("{first}:{second}")),
        None => Some(first.to_string()),
    }
}

/// Projects an iterator of hierarchical tags onto their normalized 2-segment class set.
pub fn project_label_classes<I, S>(tags: I) -> BTreeSet<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    tags.into_iter()
        .filter_map(|t| project_label_class(t.as_ref()))
        .collect()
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
///
/// Used by the legacy `--ifc-config` compatibility loader for action-scoped source matchers
/// that do not map onto the 2-block registry shorthand syntax.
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

    /// Builds the content [`TaintLabel`] configured by this source rule (combining `conf`
    /// and `meta_conf` into confidentiality, and `integ` into integrity defects).
    pub fn content_label(&self) -> TaintLabel {
        TaintLabel::from_tags(
            self.conf.iter().chain(self.meta_conf.iter()).cloned(),
            self.integ.iter().cloned(),
        )
    }

    /// Builds the metadata-only [`TaintLabel`] configured by this source rule.
    pub fn metadata_label(&self) -> TaintLabel {
        TaintLabel::from_tags(self.meta_conf.iter().cloned(), std::iter::empty::<String>())
    }
}

/// Legacy mapping from an HTTP endpoint (`host`, optional `port`) to a peer agent identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRule {
    /// Target hostname matched against outbound `http:request` events.
    pub host: String,
    /// Optional TCP port filter; matches any port when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Peer agent identifier (`Box::Agent`).
    pub agent_id: String,
    /// Optional peer workspace identifier (`Box::Resource`).
    #[serde(
        default,
        alias = "workspace_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub group_id: Option<String>,
}

impl PeerRule {
    /// Returns `true` if `(host, port)` matches this peer rule after normalizing hostnames.
    pub fn matches(&self, host: &str, port: Option<u16>) -> bool {
        let rule_host = normalize_host(&self.host);
        let req_host = normalize_host(host);
        !rule_host.is_empty() && rule_host == req_host && (self.port.is_none() || self.port == port)
    }
}

/// Legacy MCP server result taint rule.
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

pub(crate) fn default_write_methods() -> Vec<String> {
    vec!["PUT".to_string(), "POST".to_string(), "PATCH".to_string()]
}

pub(crate) fn default_read_methods() -> Vec<String> {
    vec!["GET".to_string(), "HEAD".to_string()]
}

/// Legacy configuration for a shared external storage endpoint.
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
    /// Validates `host` and optional `path_pattern`.
    pub fn validate(&self) -> Result<(), String> {
        if normalize_host(&self.host).is_empty() {
            return Err("host must not be empty".to_string());
        }
        if let Some(ref pat) = self.path_pattern {
            normalize_pattern_path(pat).map_err(|err| format!("invalid path_pattern: {err}"))?;
        }
        Ok(())
    }

    /// Returns `true` if `(host, path)` matches this external store rule.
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

/// Legacy configuration for a low-bandwidth typed A2A channel with a bounded per-epoch bit budget.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypedChannelRule {
    /// Unique channel name referenced by [`crate::RequestEnvelope::typed_channel`].
    pub name: String,
    /// Maximum closed-enum cardinality permitted on this channel (must be `>= 2`).
    pub max_enum_size: u32,
    /// Cumulative confidentiality release budget in bits per epoch.
    pub max_bits: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taint_lattice_laws_and_normalization() {
        let a = TaintLabel::from_tags([" secret:env:aws ", "secret::env:"], [" untrusted:web "]);
        assert!(a.conf.contains("secret:env:aws"));
        assert!(a.conf.contains("secret:env"));
        assert!(a.integ.contains("untrusted:web"));

        let b = TaintLabel::from_tags(["secret:pii"], ["untrusted:mcp:issues"]);
        let c = TaintLabel::from_tags(["secret:internal"], ["untrusted:web"]);

        assert_eq!(a.join(&b), b.join(&a));
        assert_eq!(a.join(&b).join(&c), a.join(&b.join(&c)));
        assert_eq!(a.join(&a), a);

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
    fn label_class_projection_normalizes_to_two_segments() {
        assert_eq!(
            project_label_class("secret:env:prod").as_deref(),
            Some("secret:env")
        );
        assert_eq!(
            project_label_class("secret:cred:github").as_deref(),
            Some("secret:cred")
        );
        assert_eq!(
            project_label_class("untrusted:mcp:issues").as_deref(),
            Some("untrusted:mcp")
        );
        assert_eq!(
            project_label_class("meta:private").as_deref(),
            Some("meta:private")
        );
        assert_eq!(project_label_class("secret").as_deref(), Some("secret"));
        assert_eq!(
            project_label_class("  secret : env : prod : us-east  ").as_deref(),
            Some("secret:env")
        );
        assert_eq!(project_label_class("   "), None);

        let label = TaintLabel::from_tags(
            ["secret:env:prod", "secret:cred:github", "meta:private"],
            ["untrusted:mcp:issues", "untrusted:web"],
        );
        assert_eq!(
            label.conf_classes(),
            ["meta:private", "secret:cred", "secret:env"]
                .into_iter()
                .map(String::from)
                .collect()
        );
        assert_eq!(
            label.integ_classes(),
            ["untrusted:mcp", "untrusted:web"]
                .into_iter()
                .map(String::from)
                .collect()
        );
    }

    #[test]
    fn hierarchical_tag_matching_works() {
        assert!(tag_matches("*", "secret:env:aws"));
        assert!(!tag_matches("*", ""));
        assert!(tag_matches("secret:env:*", "secret:env"));
        assert!(tag_matches("secret:env:*", "secret:env:aws"));
        assert!(tag_matches("secret:env:*", "secret:env:aws:prod"));
        assert!(!tag_matches("secret:env:*", "secret:env2"));
        assert!(!tag_matches("secret:env:*", "secret:pii"));
        assert!(tag_matches("secret:env", "secret:env"));
        assert!(!tag_matches("secret:env", "secret:env:aws"));
    }
}
