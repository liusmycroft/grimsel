//! Fail-closed parameter validators and deterministic multi-file template renderer for Policy Packs.
//!
//! # Template Placeholder & Modifier Contract
//!
//! All 6 embedded policy packs under `packs/` use strictly double-braced placeholders validated
//! prior to substitution:
//!
//! 1. **Scalar interpolation** (`{{name}}`):
//!    Substitutes a validated `posix_dir`, `workspace_id`, or `integer` parameter verbatim.
//! 2. **Indexed workspace list interpolation** (`{{name[0]}}`, `{{name[1]}}`, `{{name[2]}}`):
//!    Substitutes element `k` of a validated `workspace_list` parameter. For `bu_workspaces` (or
//!    any parameter referenced via `[0]`/`[1]`/`[2]` indices), the list must contain **strictly 3
//!    distinct workspace IDs**.
//! 3. **Cedar/Dogwood host match modifiers** (`host_allowlist` parameters only):
//!    - `{{name:cedar_host_or}}`: disjunction of exact (`context.input.host == "h"`) and
//!      single-level wildcard (`context.input.host like "*.d"`) clauses joined by ` || `.
//!      When the host list has more than 1 entry, the entire disjunction is wrapped in outer
//!      parentheses `(...)` to prevent operator-precedence bugs.
//!    - `{{name:cedar_host_not_and}}`: conjunction of negated exact (`context.input.host != "h"`)
//!      and negated wildcard (`!(context.input.host like "*.d")`) clauses joined by ` && `.
//!      When the host list has more than 1 entry, the entire conjunction is wrapped in outer
//!      parentheses `(...)`.
//! 4. **Structured list modifiers** (`host_allowlist` parameters only):
//!    - `{{name:json_items}}`: comma-separated JSON-encoded string literals suitable for insertion
//!      inside a JSON array (`"h1", "h2"`).
//!    - `{{name:toml_http_net_matchers}}`: comma-separated TOML string literals emitting paired
//!      `http:` and `net:` matchers for each host (`"http:h/**", "net:h"`), suitable for insertion
//!      inside a TOML `match = [...]` array in `registry.toml`.
//!
//! After rendering all files (`pack.toml`, `registry.toml`, `perimeter.json`, `policies/*.dw`,
//! `redactor*.toml`) and synchronizing `[runtime_controls]` `*_param` integer fields, every
//! rendered text artifact is scanned for leftover `{{` or `}}` tokens and rejected fail-closed if
//! any remain.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use dbox_proto::{ApplyBundlePolicyDocument, PolicyBindings, PolicyLayer};

use crate::error::{CliError, Result};
use crate::pack::catalog::{LoadedPack, PackSource};
use crate::pack::manifest::{PackManifest, PackParamSpec, PackParamType, PackRuntimeControls};
use crate::rsi::validate_posix_dir;

/// Validated, normalized parameter value ready for deterministic template rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedParamValue {
    PosixDir(String),
    HostAllowlist(Vec<String>),
    Integer(u64),
    WorkspaceId(String),
    WorkspaceList(Vec<String>),
}

impl ValidatedParamValue {
    pub fn to_toml_value(&self) -> toml::Value {
        match self {
            Self::PosixDir(s) | Self::WorkspaceId(s) => toml::Value::String(s.clone()),
            Self::Integer(n) => toml::Value::Integer(i64::try_from(*n).unwrap_or(i64::MAX)),
            Self::HostAllowlist(list) | Self::WorkspaceList(list) => {
                toml::Value::Array(list.iter().cloned().map(toml::Value::String).collect())
            }
        }
    }
}

/// Single rendered policy document along with its manifest metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedPolicyDocument {
    pub file: String,
    pub doc_id: String,
    pub layer: PolicyLayer,
    pub priority: i32,
    pub description: String,
    pub bindings: PolicyBindings,
    pub source: String,
}

impl RenderedPolicyDocument {
    pub fn to_apply_bundle_doc(&self) -> ApplyBundlePolicyDocument {
        ApplyBundlePolicyDocument {
            doc_id: self.doc_id.clone(),
            layer: self.layer,
            priority: self.priority,
            enabled: true,
            description: (!self.description.is_empty()).then_some(self.description.clone()),
            bindings: self.bindings.clone(),
            source: self.source.clone(),
        }
    }
}

/// Fully validated, rendered, and placeholder-free Policy Pack artifacts.
#[derive(Debug, Clone)]
pub struct RenderedPack {
    pub source: PackSource,
    /// Manifest re-parsed from the rendered `pack.toml` (with placeholders resolved and
    /// `[runtime_controls]` `*_param` integer fields synchronized).
    pub manifest: PackManifest,
    pub validated_params: BTreeMap<String, ValidatedParamValue>,
    pub pack_toml: String,
    pub registry_toml: String,
    pub perimeter_json: String,
    /// Rendered policy documents sorted in deterministic `(layer, priority, doc_id)` order.
    pub policies: Vec<RenderedPolicyDocument>,
    /// Map from relative redactor config filename (e.g. `redactor.toml`, `redactor-cn.toml`)
    /// to rendered TOML content.
    pub redactors: BTreeMap<String, String>,
    /// Deterministic concatenated Dogwood policy source matching `dbox-server/src/layered.rs`.
    pub assembled_policy: String,
}

impl RenderedPack {
    /// Returns validated parameters converted back to `toml::Value` for `pack-values.toml`.
    pub fn resolved_toml_params(&self) -> BTreeMap<String, toml::Value> {
        self.validated_params
            .iter()
            .map(|(k, v)| (k.clone(), v.to_toml_value()))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Five fail-closed parameter validators
// ---------------------------------------------------------------------------

/// Validates a single `workspace_id` parameter (`1..=128` ASCII `[A-Za-z0-9._-]`, no `..` or `/`).
pub fn validate_workspace_id_param(raw: &str, param_name: &str) -> Result<String> {
    if raw.chars().any(char::is_control) {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' contains forbidden control characters"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' (workspace_id) must not be empty"
        )));
    }
    if trimmed.len() > 128 {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' (workspace_id) exceeds 128 characters"
        )));
    }
    if trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' (workspace_id) '{trimmed}' contains forbidden path traversal or separator characters"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' (workspace_id) '{trimmed}' may only contain ASCII [A-Za-z0-9._-]"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates a `workspace_list` parameter. When `require_exact_three` is true (e.g. `bu_workspaces`
/// or any parameter indexed via `[0]`/`[1]`/`[2]`), strictly requires 3 distinct workspace IDs.
pub fn validate_workspace_list_param(
    items: &[String],
    param_name: &str,
    require_exact_three: bool,
) -> Result<Vec<String>> {
    if items.is_empty() {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' (workspace_list) must not be empty"
        )));
    }
    let mut validated = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for item in items {
        let ws = validate_workspace_id_param(item, param_name)?;
        if !seen.insert(ws.clone()) {
            return Err(CliError::Validation(format!(
                "parameter '{param_name}' (workspace_list) contains duplicate workspace ID '{ws}'"
            )));
        }
        validated.push(ws);
    }
    if require_exact_three && validated.len() != 3 {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' (workspace_list) must contain strictly 3 distinct workspace IDs, got {}",
            validated.len()
        )));
    }
    Ok(validated)
}

/// Validates a `host_allowlist` parameter with strict ASCII domain/single-prefix-wildcard grammar
/// and fail-closed SSRF / cloud IMDS / loopback / link-local blocklists.
pub fn validate_host_allowlist_param(items: &[String], param_name: &str) -> Result<Vec<String>> {
    if items.is_empty() {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' (host_allowlist) must not be empty"
        )));
    }
    let mut validated = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for raw in items {
        let host = validate_single_allowlist_host(raw, param_name)?;
        if seen.insert(host.clone()) {
            validated.push(host);
        }
    }
    if validated.is_empty() {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' (host_allowlist) must contain at least one valid host"
        )));
    }
    Ok(validated)
}

fn validate_single_allowlist_host(raw: &str, param_name: &str) -> Result<String> {
    if raw.chars().any(char::is_control) {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' contains forbidden control characters"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' contains an empty host entry"
        )));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' host '{trimmed}' must not contain whitespace"
        )));
    }
    if trimmed.contains('"')
        || trimmed.contains('\'')
        || trimmed.contains('\\')
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains("://")
    {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' host '{trimmed}' contains forbidden characters (quotes, backslash, scheme, path, or query)"
        )));
    }

    // Fail-closed SSRF / IMDS / loopback / link-local / unspecified blocklist
    // (case-insensitive, stripping trailing dots and IPv6 brackets).
    if is_blocked_ssrf_or_imds_host(trimmed) {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' host '{trimmed}' is blocked by SSRF/IMDS/loopback security policy"
        )));
    }

    // Reject ports and IPv6 literals after checking the explicit SSRF blocklist.
    if trimmed.contains(':') || trimmed.contains('[') || trimmed.contains(']') {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' host '{trimmed}' must be a hostname without port or IPv6 literal"
        )));
    }

    // Reject bare '*', multiple '*', or wildcard anywhere other than leading '*.'
    let star_count = trimmed.matches('*').count();
    if star_count > 1 {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' host '{trimmed}' must not contain multiple '*' wildcards"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    let (is_wildcard, domain) = if star_count == 1 {
        let Some(rest) = lower.strip_prefix("*.") else {
            return Err(CliError::Validation(format!(
                "parameter '{param_name}' host '{trimmed}' only permits a single leading wildcard prefix '*.example.com'"
            )));
        };
        (true, rest)
    } else {
        (false, lower.as_str())
    };

    if domain.is_empty() || domain.len() > 253 {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' host '{trimmed}' has invalid domain length"
        )));
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' host '{trimmed}' has invalid dot placement"
        )));
    }

    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' host '{trimmed}' must be a qualified domain with at least two labels"
        )));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(CliError::Validation(format!(
                "parameter '{param_name}' host '{trimmed}' contains invalid DNS label '{label}'"
            )));
        }
    }
    // RFC 1123 / RFC 3696 TLD validation: final label must be 2..=63 pure ASCII letters
    // or a valid Punycode TLD (`xn--...`). This blocks decimal, hex, and octal/mixed IPv4
    // literals (e.g. `0xa9.0xfe.0xa9.0xfe`, `0251.0376.0251.0xfe`, `0x7f.0x1`, `0x0.0x0`).
    let tld = labels.last().copied().unwrap_or_default();
    let valid_alpha_tld = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic());
    let valid_punycode_tld = tld.starts_with("xn--")
        && tld.len() > 4
        && tld[4..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !tld.ends_with('-');
    if !valid_alpha_tld && !valid_punycode_tld {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' host '{trimmed}' has invalid top-level domain label '{tld}': must be 2..=63 ASCII letters or valid 'xn--' Punycode"
        )));
    }

    // Re-check stripped domain against SSRF blocklist (e.g. '*.metadata.google.internal').
    if is_blocked_ssrf_or_imds_host(domain) {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' host '{trimmed}' is blocked by SSRF/IMDS/loopback security policy"
        )));
    }

    if is_wildcard {
        Ok(format!("*.{domain}"))
    } else {
        Ok(domain.to_string())
    }
}

/// Checks whether `raw` matches any SSRF, cloud IMDS, loopback, link-local, or unspecified host.
fn is_blocked_ssrf_or_imds_host(raw: &str) -> bool {
    let stripped_brackets = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    let norm = stripped_brackets.trim_end_matches('.').to_ascii_lowercase();
    let base = norm.strip_prefix("*.").unwrap_or(&norm);

    if matches!(
        base,
        "localhost"
            | "metadata.google.internal"
            | "metadata.goog"
            | "169.254.169.254"
            | "169.254.*"
            | "100.100.100.200"
            | "fd00:ec2::254"
            | "127.*"
            | "0.0.0.0"
            | "::1"
            | "::"
    ) {
        return true;
    }

    if base.ends_with(".localhost")
        || base.ends_with(".metadata.google.internal")
        || base.ends_with(".metadata.goog")
        || base.starts_with("169.254.")
        || base.starts_with("127.")
        || base.starts_with("fe80:")
    {
        return true;
    }

    // Handle IPv6 zone-index suffix (e.g. fe80::1%eth0).
    let ip_candidate = base.split('%').next().unwrap_or(base);
    if let Ok(ip) = IpAddr::from_str(ip_candidate) {
        return is_blocked_ip(ip);
    }

    false
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return true;
            }
            // Link-local fe80::/10
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // AWS IPv6 IMDS fd00:ec2::254
            if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return true;
            }
            // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
            if let Some(mapped_v4) = v6.to_ipv4_mapped()
                && is_blocked_ipv4(mapped_v4)
            {
                return true;
            }
            false
        }
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.octets() == [100, 100, 100, 200]
}

/// Validates an `integer` parameter against strict domain bounds.
pub fn validate_integer_param(raw: i64, param_name: &str) -> Result<u64> {
    if raw < 0 {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' (integer) must be positive, got {raw}"
        )));
    }
    let val = raw as u64;
    let (min, max) = integer_bounds_for_param(param_name);
    if val < min || val > max {
        return Err(CliError::Validation(format!(
            "parameter '{param_name}' (integer) must be in range {min}..={max}, got {val}"
        )));
    }
    Ok(val)
}

/// Returns the inclusive `(min, max)` bounds for a declared integer parameter name.
pub fn integer_bounds_for_param(param_name: &str) -> (u64, u64) {
    if param_name == "max_delegation_hops" {
        (1, 3)
    } else if param_name.contains("_rate_limit_") || param_name == "handoff_fanout_limit_60s" {
        (1, 10_000)
    } else if param_name.ends_with("_freeze_secs") {
        (10, 86_400)
    } else if param_name == "egress_budget_bytes_60s"
        || param_name == "http_single_request_max_bytes"
    {
        (1024, 104_857_600)
    } else {
        (1, i64::MAX as u64)
    }
}

/// Validates a single parameter `toml::Value` against its `PackParamSpec`.
pub fn validate_single_param(
    spec: &PackParamSpec,
    value: &toml::Value,
    require_exact_three: bool,
) -> Result<ValidatedParamValue> {
    match (spec.param_type, value) {
        (PackParamType::PosixDir, toml::Value::String(s)) => {
            let norm = validate_posix_dir(s, &spec.name)?;
            Ok(ValidatedParamValue::PosixDir(norm))
        }
        (PackParamType::WorkspaceId, toml::Value::String(s)) => {
            let norm = validate_workspace_id_param(s, &spec.name)?;
            Ok(ValidatedParamValue::WorkspaceId(norm))
        }
        (PackParamType::Integer, toml::Value::Integer(i)) => {
            let norm = validate_integer_param(*i, &spec.name)?;
            Ok(ValidatedParamValue::Integer(norm))
        }
        (PackParamType::HostAllowlist, toml::Value::Array(arr)) => {
            let strings = extract_string_array(&spec.name, arr)?;
            let norm = validate_host_allowlist_param(&strings, &spec.name)?;
            Ok(ValidatedParamValue::HostAllowlist(norm))
        }
        (PackParamType::WorkspaceList, toml::Value::Array(arr)) => {
            let strings = extract_string_array(&spec.name, arr)?;
            let exact_three = require_exact_three || spec.name == "bu_workspaces";
            let norm = validate_workspace_list_param(&strings, &spec.name, exact_three)?;
            Ok(ValidatedParamValue::WorkspaceList(norm))
        }
        _ => Err(CliError::Validation(format!(
            "parameter '{}' expects type '{}', got {}",
            spec.name,
            spec.param_type,
            value.type_str()
        ))),
    }
}

fn extract_string_array(param_name: &str, arr: &[toml::Value]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(CliError::Validation(format!(
                "parameter '{param_name}' array elements must all be strings"
            )));
        };
        out.push(s.to_string());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Cross-parameter safety invariants
// ---------------------------------------------------------------------------

const FORBIDDEN_SYSTEM_DIRS: &[&str] = &[
    "/etc", "/var", "/tmp", "/usr", "/lib", "/lib64", "/proc", "/dev", "/sys", "/root", "/bin",
    "/sbin", "/boot", "/run",
];

const AIRGAP_RESERVED_DIRS: &[&str] = &[
    "/workspace/private",
    "/workspace/intake",
    "/workspace/approved",
    "/workspace/eval-scratch",
    "/workspace/knowledge",
    "/workspace/outbox",
    "/workspace/audit",
    "/workspace/policy",
];

/// Returns `true` if two normalized POSIX directory paths are equal or either is a directory
/// prefix of the other.
fn is_same_or_prefix(a: &str, b: &str) -> bool {
    a == b
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
        || a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
}

/// Returns `true` if two normalized lowercase allowlist host entries are equal or a single-level
/// wildcard pattern on one side covers the host/pattern on the other side.
fn hosts_overlap(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if let Some(suffix) = a.strip_prefix("*.") {
        let dot_suffix = format!(".{suffix}");
        let b_bare = b.strip_prefix("*.").unwrap_or(b);
        if b_bare == suffix || b_bare.ends_with(&dot_suffix) {
            return true;
        }
    }
    if let Some(suffix) = b.strip_prefix("*.") {
        let dot_suffix = format!(".{suffix}");
        let a_bare = a.strip_prefix("*.").unwrap_or(a);
        if a_bare == suffix || a_bare.ends_with(&dot_suffix) {
            return true;
        }
    }
    false
}

/// Enforces cross-parameter security invariants across validated parameters:
/// 1. No `posix_dir` parameter may equal, contain, or reside inside OS system directories.
/// 2. Multiple `posix_dir` parameters in a pack must be pairwise disjoint (no equality or
///    parent/child prefix overlap); for `strict-airgap-research`, all 4 directory parameters
///    must also be disjoint from the pack's hardcoded reserved workspace directories.
/// 3. Multiple `workspace_id` parameters in a pack must be distinct.
/// 4. Segregated vault host allowlists (`saas-privacy-residency` EU vs CN vaults/PII vaults,
///    `multi-agent-enterprise` BU-A vs BU-B vaults) must be mutually disjoint (including wildcard
///    coverage).
pub fn validate_cross_param_invariants(
    pack_id: &str,
    validated: &BTreeMap<String, ValidatedParamValue>,
) -> Result<()> {
    // 1 & 2. POSIX directory invariants.
    let posix_dirs: Vec<(&str, &str)> = validated
        .iter()
        .filter_map(|(k, v)| match v {
            ValidatedParamValue::PosixDir(dir) => Some((k.as_str(), dir.as_str())),
            _ => None,
        })
        .collect();

    for &(name, dir) in &posix_dirs {
        for &sys_dir in FORBIDDEN_SYSTEM_DIRS {
            if is_same_or_prefix(dir, sys_dir) {
                return Err(CliError::Validation(format!(
                    "parameter '{name}' directory '{dir}' overlaps reserved system directory '{sys_dir}'"
                )));
            }
        }
    }

    for i in 0..posix_dirs.len() {
        for j in (i + 1)..posix_dirs.len() {
            let (name_a, dir_a) = posix_dirs[i];
            let (name_b, dir_b) = posix_dirs[j];
            if is_same_or_prefix(dir_a, dir_b) {
                return Err(CliError::Validation(format!(
                    "directory parameters '{name_a}' ('{dir_a}') and '{name_b}' ('{dir_b}') must be disjoint without parent/child overlap"
                )));
            }
        }
    }

    if pack_id == "strict-airgap-research" {
        for &(name, dir) in &posix_dirs {
            for &reserved in AIRGAP_RESERVED_DIRS {
                if is_same_or_prefix(dir, reserved) {
                    return Err(CliError::Validation(format!(
                        "strict-airgap-research parameter '{name}' ('{dir}') must not equal, contain, or reside inside reserved directory '{reserved}'"
                    )));
                }
            }
        }
    }

    // 3. Distinct workspace_id parameters.
    let workspace_ids: Vec<(&str, &str)> = validated
        .iter()
        .filter_map(|(k, v)| match v {
            ValidatedParamValue::WorkspaceId(ws) => Some((k.as_str(), ws.as_str())),
            _ => None,
        })
        .collect();
    for i in 0..workspace_ids.len() {
        for j in (i + 1)..workspace_ids.len() {
            let (name_a, ws_a) = workspace_ids[i];
            let (name_b, ws_b) = workspace_ids[j];
            if ws_a == ws_b {
                return Err(CliError::Validation(format!(
                    "workspace parameters '{name_a}' and '{name_b}' must be distinct, both are '{ws_a}'"
                )));
            }
        }
    }

    // 4. Segregated vault host allowlist disjointness.
    let disjoint_host_pairs: &[(&str, &str)] = match pack_id {
        "saas-privacy-residency" => &[
            ("eu_pii_vault_hosts", "cn_pii_vault_hosts"),
            ("eu_vault_hosts", "cn_vault_hosts"),
        ],
        "multi-agent-enterprise" => &[("bu_a_vault_hosts", "bu_b_vault_hosts")],
        _ => &[],
    };

    for &(param_a, param_b) in disjoint_host_pairs {
        if let (
            Some(ValidatedParamValue::HostAllowlist(hosts_a)),
            Some(ValidatedParamValue::HostAllowlist(hosts_b)),
        ) = (validated.get(param_a), validated.get(param_b))
        {
            for ha in hosts_a {
                for hb in hosts_b {
                    if hosts_overlap(ha, hb) {
                        return Err(CliError::Validation(format!(
                            "segregated vault host allowlists '{param_a}' ('{ha}') and '{param_b}' ('{hb}') must be mutually disjoint"
                        )));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Validates that overriding parameters on an already-rendered static local pack directory
/// (containing no `{{` placeholders in `registry.toml`, `perimeter.json`, `policies/*.dw`, or
/// `redactor*.toml`) does not silently diverge from the directory's baseline parameter values.
pub fn ensure_no_conflicting_static_dir_overrides(
    loaded: &LoadedPack,
    resolved_params: &BTreeMap<String, toml::Value>,
    has_external_override: bool,
) -> Result<()> {
    if !has_external_override || loaded.has_template_placeholders() {
        return Ok(());
    }
    let PackSource::Directory(ref dir) = loaded.source else {
        return Ok(());
    };

    let dir_values = {
        let candidate = dir.join("pack-values.toml");
        if candidate.is_file() {
            Some(crate::pack::values::PackValuesFile::load(&candidate)?)
        } else {
            None
        }
    };
    let baseline_raw =
        crate::pack::values::resolve_params(&loaded.manifest, dir_values.as_ref(), &[])?;

    let indexed_ws = find_indexed_workspace_params(loaded);
    let mut conflicts = Vec::new();
    for spec in &loaded.manifest.params {
        let require_three = spec.name == "bu_workspaces" || indexed_ws.contains(&spec.name);
        let base_val = baseline_raw.get(&spec.name).unwrap_or(&spec.default);
        let eff_val = resolved_params.get(&spec.name).unwrap_or(&spec.default);
        let norm_base = validate_single_param(spec, base_val, require_three)?;
        let norm_eff = validate_single_param(spec, eff_val, require_three)?;
        if norm_base != norm_eff {
            conflicts.push(spec.name.clone());
        }
    }

    if !conflicts.is_empty() {
        return Err(CliError::Validation(format!(
            "cannot apply conflicting parameter override(s) [{}] to already-rendered static pack directory '{}'; re-run `grimsel pack export {}` with the desired parameters or edit the exported files directly",
            conflicts.join(", "),
            dir.display(),
            loaded.manifest.pack.id
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Modifier formatters
// ---------------------------------------------------------------------------

fn render_cedar_host_or(hosts: &[String]) -> String {
    let clauses: Vec<String> = hosts
        .iter()
        .map(|h| {
            if h.starts_with("*.") {
                format!("context.input.host like \"{h}\"")
            } else {
                format!("context.input.host == \"{h}\"")
            }
        })
        .collect();
    if clauses.len() > 1 {
        format!("({})", clauses.join(" || "))
    } else {
        clauses.into_iter().next().unwrap_or_default()
    }
}

fn render_cedar_host_not_and(hosts: &[String]) -> String {
    let clauses: Vec<String> = hosts
        .iter()
        .map(|h| {
            if h.starts_with("*.") {
                format!("!(context.input.host like \"{h}\")")
            } else {
                format!("context.input.host != \"{h}\"")
            }
        })
        .collect();
    if clauses.len() > 1 {
        format!("({})", clauses.join(" && "))
    } else {
        clauses.into_iter().next().unwrap_or_default()
    }
}

fn render_json_items(hosts: &[String]) -> Result<String> {
    let mut encoded = Vec::with_capacity(hosts.len());
    for h in hosts {
        encoded.push(serde_json::to_string(h)?);
    }
    Ok(encoded.join(", "))
}

fn render_toml_http_net_matchers(hosts: &[String]) -> String {
    let mut items = Vec::with_capacity(hosts.len() * 2);
    for h in hosts {
        items.push(format!("\"http:{h}/**\""));
        items.push(format!("\"net:{h}\""));
    }
    items.join(", ")
}

// ---------------------------------------------------------------------------
// Pack-wide validation & synchronized rendering
// ---------------------------------------------------------------------------

/// Scans all raw templates in `loaded` to discover which `workspace_list` parameters use `[0]`/`[1]`/`[2]` indexing.
pub fn find_indexed_workspace_params(loaded: &LoadedPack) -> BTreeSet<String> {
    let mut indexed = BTreeSet::new();
    let mut all_texts: Vec<&str> = Vec::new();
    all_texts.push(&loaded.raw_pack_toml);
    all_texts.push(&loaded.raw_registry_toml);
    all_texts.push(&loaded.raw_perimeter_json);
    for content in loaded.raw_policies.values() {
        all_texts.push(content);
    }
    for content in loaded.raw_redactors.values() {
        all_texts.push(content);
    }

    for text in all_texts {
        let mut rest = text;
        while let Some(start) = rest.find("{{") {
            let after = &rest[start + 2..];
            let Some(end) = after.find("}}") else {
                break;
            };
            let expr = after[..end].trim();
            if let Some((base, idx_part)) = expr.split_once('[')
                && let Some(idx_str) = idx_part.strip_suffix(']')
                && matches!(idx_str, "0" | "1" | "2")
            {
                indexed.insert(base.to_string());
            }
            rest = &after[end + 2..];
        }
    }
    indexed
}

/// Validates all parameters and synchronously renders every artifact in `loaded`.
pub fn render_pack(
    loaded: &LoadedPack,
    raw_params: &BTreeMap<String, toml::Value>,
) -> Result<RenderedPack> {
    let indexed_ws_params = find_indexed_workspace_params(loaded);

    // 1. Validate every declared parameter fail-closed before touching templates.
    let mut validated_params = BTreeMap::new();
    for spec in &loaded.manifest.params {
        let val = raw_params.get(&spec.name).unwrap_or(&spec.default);
        let require_three =
            spec.name == "bu_workspaces" || indexed_ws_params.contains(&spec.name);
        let validated = validate_single_param(spec, val, require_three)?;
        validated_params.insert(spec.name.clone(), validated);
    }
    for key in raw_params.keys() {
        if !validated_params.contains_key(key) {
            return Err(CliError::Validation(format!(
                "unknown parameter '{key}' for pack '{}'",
                loaded.manifest.pack.id
            )));
        }
    }

    // 1b. Enforce cross-parameter invariants (system dir bans, directory disjointness,
    //     distinct workspace IDs, and segregated vault host disjointness).
    validate_cross_param_invariants(&loaded.manifest.pack.id, &validated_params)?;

    // 2. Render pack.toml and synchronize [runtime_controls] *_param integer bindings.
    let mut rendered_pack_toml = render_template_text(
        &loaded.raw_pack_toml,
        "pack.toml",
        &validated_params,
    )?;
    if let Some(ref rc) = loaded.manifest.runtime_controls {
        rendered_pack_toml =
            sync_runtime_controls_toml(&rendered_pack_toml, rc, &validated_params)?;
    }
    assert_no_leftover_placeholders(&rendered_pack_toml, "pack.toml")?;
    let rendered_manifest = PackManifest::from_toml_str(&rendered_pack_toml)?;

    // 3. Render registry.toml.
    let rendered_registry_toml = render_template_text(
        &loaded.raw_registry_toml,
        "registry.toml",
        &validated_params,
    )?;
    assert_no_leftover_placeholders(&rendered_registry_toml, "registry.toml")?;

    // 4. Render perimeter.json and confirm valid JSON syntax.
    let rendered_perimeter_json = render_template_text(
        &loaded.raw_perimeter_json,
        &loaded.manifest.analyzer.perimeter_file,
        &validated_params,
    )?;
    assert_no_leftover_placeholders(
        &rendered_perimeter_json,
        &loaded.manifest.analyzer.perimeter_file,
    )?;
    serde_json::from_str::<serde_json::Value>(&rendered_perimeter_json).map_err(|err| {
        CliError::Validation(format!(
            "rendered {} is not valid JSON: {err}",
            loaded.manifest.analyzer.perimeter_file
        ))
    })?;

    // 5. Render all policy documents and sort deterministically by (layer, priority, doc_id).
    let mut rendered_policies = Vec::with_capacity(rendered_manifest.policies.len());
    for pol_spec in &rendered_manifest.policies {
        let raw_src = loaded.raw_policies.get(&pol_spec.file).ok_or_else(|| {
            CliError::Validation(format!(
                "missing policy template '{}' declared in pack '{}'",
                pol_spec.file, rendered_manifest.pack.id
            ))
        })?;
        let rendered_src = render_template_text(raw_src, &pol_spec.file, &validated_params)?;
        assert_no_leftover_placeholders(&rendered_src, &pol_spec.file)?;
        rendered_policies.push(RenderedPolicyDocument {
            file: pol_spec.file.clone(),
            doc_id: pol_spec.doc_id.clone(),
            layer: pol_spec.layer,
            priority: pol_spec.priority,
            description: pol_spec.description.clone(),
            bindings: PolicyBindings {
                roles: pol_spec.roles.clone(),
                workspaces: pol_spec.workspaces.clone(),
                resource_tags: pol_spec.resource_tags.clone(),
            },
            source: rendered_src,
        });
    }
    rendered_policies.sort_by(|a, b| {
        a.layer
            .cmp(&b.layer)
            .then_with(|| a.priority.cmp(&b.priority))
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });

    // 6. Render all redactor*.toml files (including regional_configs mappings).
    let mut rendered_redactors = BTreeMap::new();
    for (file, raw_redactor) in &loaded.raw_redactors {
        let rendered_red = render_template_text(raw_redactor, file, &validated_params)?;
        assert_no_leftover_placeholders(&rendered_red, file)?;
        rendered_redactors.insert(file.clone(), rendered_red);
    }

    // 7. Deterministically assemble policies matching dbox-server/src/layered.rs.
    let assembled_policy = assemble_rendered_policies(&rendered_policies);
    assert_no_leftover_placeholders(&assembled_policy, "assembled.dw")?;

    Ok(RenderedPack {
        source: loaded.source.clone(),
        manifest: rendered_manifest,
        validated_params,
        pack_toml: rendered_pack_toml,
        registry_toml: rendered_registry_toml,
        perimeter_json: rendered_perimeter_json,
        policies: rendered_policies,
        redactors: rendered_redactors,
        assembled_policy,
    })
}

/// Concatenates rendered policy documents in deterministic `(layer, priority, doc_id)` order
/// using the exact section header format of `dbox-server/src/layered.rs`.
pub fn assemble_rendered_policies(docs: &[RenderedPolicyDocument]) -> String {
    let mut sorted: Vec<&RenderedPolicyDocument> = docs.iter().collect();
    sorted.sort_by(|a, b| {
        a.layer
            .cmp(&b.layer)
            .then_with(|| a.priority.cmp(&b.priority))
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });
    if sorted.is_empty() {
        return String::new();
    }

    let mut out = String::new();
    for (idx, doc) in sorted.iter().enumerate() {
        if idx > 0 {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
        out.push_str(&format!(
            "// === policy-document: {} (layer={}, priority={}) ===\n",
            doc.doc_id,
            doc.layer.as_str(),
            doc.priority
        ));
        out.push_str(&doc.source);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn render_template_text(
    template: &str,
    artifact_name: &str,
    params: &BTreeMap<String, ValidatedParamValue>,
) -> Result<String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;

    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(CliError::Validation(format!(
                "unclosed template placeholder '{{{{' in '{artifact_name}'"
            )));
        };
        let expr = after[..end].trim();
        let replacement = evaluate_placeholder(expr, artifact_name, params)?;
        out.push_str(&replacement);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn evaluate_placeholder(
    expr: &str,
    artifact_name: &str,
    params: &BTreeMap<String, ValidatedParamValue>,
) -> Result<String> {
    if expr.is_empty() {
        return Err(CliError::Validation(format!(
            "empty placeholder '{{{{}}}}' in '{artifact_name}'"
        )));
    }

    // Case 1: Modifier syntax `name:modifier`
    if let Some((name, modifier)) = expr.split_once(':') {
        let Some(val) = params.get(name) else {
            return Err(CliError::Validation(format!(
                "unknown placeholder parameter '{name}' in '{artifact_name}'"
            )));
        };
        let ValidatedParamValue::HostAllowlist(hosts) = val else {
            return Err(CliError::Validation(format!(
                "modifier ':{modifier}' in '{artifact_name}' is only supported for host_allowlist parameter '{name}'"
            )));
        };
        return match modifier {
            "cedar_host_or" => Ok(render_cedar_host_or(hosts)),
            "cedar_host_not_and" => Ok(render_cedar_host_not_and(hosts)),
            "json_items" => render_json_items(hosts),
            "toml_http_net_matchers" => Ok(render_toml_http_net_matchers(hosts)),
            other => Err(CliError::Validation(format!(
                "unsupported template modifier ':{other}' in '{artifact_name}'"
            ))),
        };
    }

    // Case 2: Indexed workspace list `name[k]`
    if let Some((name, idx_part)) = expr.split_once('[') {
        let Some(idx_str) = idx_part.strip_suffix(']') else {
            return Err(CliError::Validation(format!(
                "malformed indexed placeholder '{{{{{expr}}}}}' in '{artifact_name}'"
            )));
        };
        let idx = idx_str.parse::<usize>().map_err(|_| {
            CliError::Validation(format!(
                "invalid array index '{idx_str}' in placeholder '{{{{{expr}}}}}' in '{artifact_name}'"
            ))
        })?;
        let Some(val) = params.get(name) else {
            return Err(CliError::Validation(format!(
                "unknown placeholder parameter '{name}' in '{artifact_name}'"
            )));
        };
        let ValidatedParamValue::WorkspaceList(list) = val else {
            return Err(CliError::Validation(format!(
                "indexed placeholder '{{{{{expr}}}}}' in '{artifact_name}' requires a workspace_list parameter"
            )));
        };
        return list.get(idx).cloned().ok_or_else(|| {
            CliError::Validation(format!(
                "index {idx} out of bounds for workspace_list '{name}' (len {}) in '{artifact_name}'",
                list.len()
            ))
        });
    }

    // Case 3: Plain scalar `name`
    let Some(val) = params.get(expr) else {
        return Err(CliError::Validation(format!(
            "unknown placeholder parameter '{expr}' in '{artifact_name}'"
        )));
    };
    match val {
        ValidatedParamValue::PosixDir(s) | ValidatedParamValue::WorkspaceId(s) => Ok(s.clone()),
        ValidatedParamValue::Integer(n) => Ok(n.to_string()),
        ValidatedParamValue::HostAllowlist(_) | ValidatedParamValue::WorkspaceList(_) => {
            Err(CliError::Validation(format!(
                "list parameter '{expr}' in '{artifact_name}' requires an explicit modifier or index"
            )))
        }
    }
}

/// Scans rendered text for any stray `{{` or `}}` delimiters and fails closed if found.
pub fn assert_no_leftover_placeholders(text: &str, artifact_name: &str) -> Result<()> {
    if text.contains("{{") || text.contains("}}") {
        return Err(CliError::Validation(format!(
            "unresolved template placeholder delimiters ('{{{{' or '}}}}') remain in rendered '{artifact_name}'"
        )));
    }
    Ok(())
}

/// Synchronizes `[runtime_controls]` integer fields bound via `*_param` keys into the rendered
/// `pack.toml` text while preserving surrounding comments and formatting.
fn sync_runtime_controls_toml(
    pack_toml: &str,
    rc: &PackRuntimeControls,
    params: &BTreeMap<String, ValidatedParamValue>,
) -> Result<String> {
    let mut updates: BTreeMap<&'static str, u64> = BTreeMap::new();

    for (target_key, param_opt) in [
        (
            "egress_budget_max_bytes",
            rc.egress_budget_max_bytes_param.as_deref(),
        ),
        (
            "http_single_request_max_bytes",
            rc.http_single_request_max_bytes_param.as_deref(),
        ),
        (
            "max_delegation_hops",
            rc.max_delegation_hops_param.as_deref(),
        ),
    ] {
        if let Some(param_name) = param_opt {
            match params.get(param_name) {
                Some(ValidatedParamValue::Integer(v)) => {
                    updates.insert(target_key, *v);
                }
                _ => {
                    return Err(CliError::Validation(format!(
                        "runtime_controls binding '{target_key}_param = \"{param_name}\"' did not resolve to an integer"
                    )));
                }
            }
        }
    }

    if updates.is_empty() {
        return Ok(pack_toml.to_string());
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut in_runtime_controls = false;
    let mut updated_keys: BTreeSet<&'static str> = BTreeSet::new();

    for line in pack_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && !trimmed.starts_with("[[") || trimmed.starts_with("[[") {
            if in_runtime_controls {
                for (&k, &v) in &updates {
                    if !updated_keys.contains(k) {
                        out_lines.push(format!("{k} = {v}"));
                        updated_keys.insert(k);
                    }
                }
            }
            in_runtime_controls = trimmed == "[runtime_controls]";
            out_lines.push(line.to_string());
            continue;
        }

        if in_runtime_controls
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && let Some((lhs, _)) = trimmed.split_once('=')
        {
            let key = lhs.trim();
            if let Some((&canonical_key, &new_val)) = updates.get_key_value(key) {
                let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
                out_lines.push(format!("{indent}{canonical_key} = {new_val}"));
                updated_keys.insert(canonical_key);
                continue;
            }
        }

        out_lines.push(line.to_string());
    }

    if in_runtime_controls {
        for (&k, &v) in &updates {
            if !updated_keys.contains(k) {
                out_lines.push(format!("{k} = {v}"));
                updated_keys.insert(k);
            }
        }
    }

    let mut rendered = out_lines.join("\n");
    if pack_toml.ends_with('\n') {
        rendered.push('\n');
    }
    Ok(rendered)
}

/// Checks whether a `PackPolicySpec` layer/priority/doc_id pair sorts identically to `dbox-server`.
#[allow(dead_code)]
pub(crate) fn policy_sort_key(layer: PolicyLayer, priority: i32, doc_id: &str) -> (PolicyLayer, i32, &str) {
    (layer, priority, doc_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::catalog::{BUILTIN_PACK_IDS, load_builtin_pack};
    use crate::pack::values::resolve_params;
    use crate::pack::verify::validate_rendered_native_configs;

    #[test]
    fn all_six_packs_render_defaults_cleanly_and_pass_native_validators() {
        for id in BUILTIN_PACK_IDS {
            let loaded = load_builtin_pack(id).unwrap();
            let params = resolve_params(&loaded.manifest, None, &[]).unwrap();
            let rendered = render_pack(&loaded, &params)
                .unwrap_or_else(|e| panic!("default render failed for {id}: {e}"));

            assert!(!rendered.pack_toml.contains("{{"));
            assert!(!rendered.pack_toml.contains("}}"));
            assert!(!rendered.registry_toml.contains("{{"));
            assert!(!rendered.perimeter_json.contains("{{"));
            assert!(!rendered.assembled_policy.contains("{{"));
            assert!(rendered.policies.len() == loaded.manifest.policies.len());

            let (roles, agents, resources, redactors) =
                validate_rendered_native_configs(&rendered)
                    .unwrap_or_else(|e| panic!("native validation failed for {id}: {e}"));
            assert!(roles > 0, "{id} should define roles");
            assert!(agents > 0, "{id} should define agents");
            assert!(resources > 0, "{id} should define resources");
            assert_eq!(redactors.len(), loaded.raw_redactors.len());
        }
    }

    #[test]
    fn all_six_packs_render_non_default_custom_params_and_sync_runtime_controls() {
        // 1. starter-dev
        {
            let loaded = load_builtin_pack("starter-dev").unwrap();
            let params = resolve_params(
                &loaded.manifest,
                None,
                &[
                    "workspace_root=/srv/code/".to_string(),
                    "allowed_llm_hosts=llm.acme.dev,*.ai.acme.dev".to_string(),
                    "allowed_registry_hosts=pkg.acme.dev".to_string(),
                    "max_delegation_hops=2".to_string(),
                ],
            )
            .unwrap();
            let rendered = render_pack(&loaded, &params).unwrap();
            assert!(rendered.registry_toml.contains("fs:/srv/code/outbox/**"));
            assert!(
                rendered.assembled_policy.contains(
                    "(context.input.host == \"llm.acme.dev\" || context.input.host like \"*.ai.acme.dev\")"
                )
            );
            assert!(rendered.perimeter_json.contains("\"max_delegation_hops\": 2"));
            validate_rendered_native_configs(&rendered).unwrap();
        }

        // 2. finance-mlps3-zero-exfil (syncs egress_budget_max_bytes_param)
        {
            let loaded = load_builtin_pack("finance-mlps3-zero-exfil").unwrap();
            let params = resolve_params(
                &loaded.manifest,
                None,
                &[
                    "corp_internal_domain=*.bank.internal,gw.bank.internal".to_string(),
                    "deliver_target_hosts=outbox.bank.internal".to_string(),
                    "max_delegation_hops=1".to_string(),
                    "egress_budget_bytes_60s=262144".to_string(),
                    "ledger_freeze_secs=600".to_string(),
                ],
            )
            .unwrap();
            let rendered = render_pack(&loaded, &params).unwrap();
            assert_eq!(
                rendered
                    .manifest
                    .runtime_controls
                    .as_ref()
                    .unwrap()
                    .egress_budget_max_bytes,
                Some(262_144)
            );
            assert!(rendered.pack_toml.contains("egress_budget_max_bytes = 262144"));
            assert!(rendered.registry_toml.contains("\"http:*.bank.internal/**\", \"net:*.bank.internal\""));
            assert!(rendered.assembled_policy.contains("262144"));
            validate_rendered_native_configs(&rendered).unwrap();
        }

        // 3. saas-privacy-residency (regional_configs & cedar_host_not_and parenthesization)
        {
            let loaded = load_builtin_pack("saas-privacy-residency").unwrap();
            let params = resolve_params(
                &loaded.manifest,
                None,
                &[
                    "eu_workspace_id=eu-dublin-prod".to_string(),
                    "cn_workspace_id=cn-beijing-prod".to_string(),
                    "eu_llm_hosts=eu-llm.acme.com,*.eu.acme.internal".to_string(),
                    "cn_llm_hosts=cn-llm.acme.cn".to_string(),
                    "http_rate_limit_60s=50".to_string(),
                ],
            )
            .unwrap();
            let rendered = render_pack(&loaded, &params).unwrap();
            let red_cfg = rendered.manifest.redactor.as_ref().unwrap();
            assert_eq!(
                red_cfg.regional_configs.get("eu-dublin-prod").map(String::as_str),
                Some("redactor.toml")
            );
            assert_eq!(
                red_cfg.regional_configs.get("cn-beijing-prod").map(String::as_str),
                Some("redactor-cn.toml")
            );
            assert!(rendered.redactors["redactor.toml"].contains("workspace = \"eu-dublin-prod\""));
            assert!(rendered.redactors["redactor-cn.toml"].contains("workspace = \"cn-beijing-prod\""));
            assert!(
                rendered.assembled_policy.contains(
                    "(context.input.host != \"eu-llm.acme.com\" && !(context.input.host like \"*.eu.acme.internal\"))"
                )
            );
            validate_rendered_native_configs(&rendered).unwrap();
        }

        // 4. cloud-devsecops-genai
        {
            let loaded = load_builtin_pack("cloud-devsecops-genai").unwrap();
            let params = resolve_params(
                &loaded.manifest,
                None,
                &[
                    "ops_internal_domain=*.infra.acme.internal".to_string(),
                    "mcp_rate_limit_60s=45".to_string(),
                    "shell_rate_limit_60s=20".to_string(),
                    "egress_budget_bytes_60s=524288".to_string(),
                ],
            )
            .unwrap();
            let rendered = render_pack(&loaded, &params).unwrap();
            assert_eq!(
                rendered
                    .manifest
                    .runtime_controls
                    .as_ref()
                    .unwrap()
                    .egress_budget_max_bytes,
                Some(524_288)
            );
            validate_rendered_native_configs(&rendered).unwrap();
        }

        // 5. multi-agent-enterprise (bu_workspaces[0]/[1]/[2])
        {
            let loaded = load_builtin_pack("multi-agent-enterprise").unwrap();
            let params = resolve_params(
                &loaded.manifest,
                None,
                &[
                    "bu_workspaces=bu-core,bu-data,ext-vendor".to_string(),
                    "egress_budget_bytes_60s=524288".to_string(),
                    "handoff_fanout_limit_60s=25".to_string(),
                ],
            )
            .unwrap();
            let rendered = render_pack(&loaded, &params).unwrap();
            assert!(rendered.redactors["redactor.toml"].contains("workspace = \"bu-core\""));
            assert!(
                rendered.redactors["redactor-bu-analytics.toml"]
                    .contains("workspace = \"bu-data\"")
            );
            assert!(rendered.registry_toml.contains("\"ext-vendor\""));
            assert_eq!(
                rendered
                    .manifest
                    .runtime_controls
                    .as_ref()
                    .unwrap()
                    .egress_budget_max_bytes,
                Some(524_288)
            );
            validate_rendered_native_configs(&rendered).unwrap();
        }

        // 6. strict-airgap-research (http_single_request_max_bytes_param + sandbox_mounts)
        {
            let loaded = load_builtin_pack("strict-airgap-research").unwrap();
            let params = resolve_params(
                &loaded.manifest,
                None,
                &[
                    "target_repo_dir=/srv/airgap/repo".to_string(),
                    "frozen_harness_dir=/srv/airgap/harness".to_string(),
                    "candidates_dir=/srv/airgap/candidates".to_string(),
                    "delivery_dir=/srv/airgap/delivery".to_string(),
                    "local_inference_host=vllm.lab.local".to_string(),
                    "http_single_request_max_bytes=131072".to_string(),
                ],
            )
            .unwrap();
            let rendered = render_pack(&loaded, &params).unwrap();
            assert_eq!(
                rendered
                    .manifest
                    .runtime_controls
                    .as_ref()
                    .unwrap()
                    .http_single_request_max_bytes,
                Some(131_072)
            );
            assert!(rendered.pack_toml.contains("http_single_request_max_bytes = 131072"));
            let evolver_mounts = &rendered.manifest.sandbox_mounts.as_ref().unwrap().roles["evolver"];
            assert!(evolver_mounts.deny.contains(&"/srv/airgap/harness".to_string()));
            assert!(
                evolver_mounts
                    .deny_write
                    .contains(&"/srv/airgap/delivery".to_string())
            );
            validate_rendered_native_configs(&rendered).unwrap();
        }
    }

    #[test]
    fn host_allowlist_blocks_all_ssrf_imds_loopback_and_injection_payloads() {
        let forbidden = [
            "169.254.169.254",
            "169.254.*",
            "169.254.10.20",
            "100.100.100.200",
            "metadata.google.internal",
            "METADATA.GOOGLE.INTERNAL.",
            "sub.metadata.google.internal",
            "metadata.goog",
            "fd00:ec2::254",
            "[fd00:ec2::254]",
            "fe80::1",
            "fe80:*",
            "[fe80::1]",
            "localhost",
            "LOCALHOST.",
            "api.localhost",
            "*.localhost",
            "127.0.0.1",
            "127.1.2.3",
            "127.*",
            "0.0.0.0",
            "::1",
            "[::1]",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "*",
            "*.*.example.com",
            "api.*.example.com",
            "https://api.openai.com",
            "api.openai.com/v1",
            "api.openai.com:443",
            "api.openai.com\" || true",
            "api.openai.com\\evil",
            "api.openai.com\nforbid",
            "singlelabel",
            "*.com",
            "10.0.0.1",
            // Hex, octal, and mixed inet_aton IPv4 literals
            "0xa9.0xfe.0xa9.0xfe",
            "0251.0376.0251.0xfe",
            "0x64.0x64.0x64.0xc8",
            "0x7f.0x1",
            "0177.0x1",
            "0x0.0x0",
            "foo.a",
            "foo.xn--",
            "foo.xn--bad-",
            "169.254.169.254.",
            "*.169.254.169.254",
            "*.metadata.google.internal",
            "api.openai.com evil.com",
        ];

        for bad in forbidden {
            assert!(
                validate_host_allowlist_param(&[bad.to_string()], "hosts").is_err(),
                "host '{bad}' MUST be rejected"
            );
        }
        assert!(validate_host_allowlist_param(&[], "hosts").is_err());

        // Valid hosts pass (including RFC 3696 alpha TLDs and valid Punycode TLDs) and normalize to lowercase.
        let ok = validate_host_allowlist_param(
            &[
                "API.OpenAI.com".to_string(),
                "*.Corp.Internal".to_string(),
                "api.example.xn--fiqs8s".to_string(),
            ],
            "hosts",
        )
        .unwrap();
        assert_eq!(
            ok,
            vec!["api.openai.com", "*.corp.internal", "api.example.xn--fiqs8s"]
        );
    }

    #[test]
    fn cross_param_invariants_block_system_dirs_overlaps_duplicate_ws_and_vault_collisions() {
        // 1. System directories rejected for any pack.
        let starter = load_builtin_pack("starter-dev").unwrap();
        for sys_dir in [
            "/etc",
            "/etc/grimsel",
            "/tmp/agent-work",
            "/var/lib/grimsel",
            "/usr/local/app",
            "/root/repo",
            "/proc/self",
            "/dev/shm",
            "/sys/kernel",
            "/bin/sub",
            "/sbin/sub",
            "/boot/efi",
            "/run/lock",
            "/lib/x",
            "/lib64/x",
        ] {
            let params = resolve_params(
                &starter.manifest,
                None,
                &[format!("workspace_root={sys_dir}")],
            )
            .unwrap();
            assert!(
                render_pack(&starter, &params).is_err(),
                "system dir '{sys_dir}' MUST be rejected"
            );
        }
        // starter-dev default /workspace continues to pass.
        let starter_defaults = resolve_params(&starter.manifest, None, &[]).unwrap();
        assert!(render_pack(&starter, &starter_defaults).is_ok());

        // 2. strict-airgap-research: pairwise directory overlap & reserved directory overlap.
        let airgap = load_builtin_pack("strict-airgap-research").unwrap();
        for bad_overrides in [
            // Equal directories
            vec![
                "target_repo_dir=/srv/same".to_string(),
                "frozen_harness_dir=/srv/same".to_string(),
            ],
            // Parent/child overlap between two params
            vec![
                "target_repo_dir=/srv/lab".to_string(),
                "frozen_harness_dir=/srv/lab/harness".to_string(),
            ],
            // Child/parent overlap between two params
            vec![
                "target_repo_dir=/srv/lab/repo".to_string(),
                "candidates_dir=/srv/lab".to_string(),
            ],
            // Collides with hardcoded reserved /workspace/private
            vec!["target_repo_dir=/workspace/private".to_string()],
            // Inside hardcoded reserved /workspace/audit
            vec!["delivery_dir=/workspace/audit/out".to_string()],
            // Swallows all hardcoded /workspace/* reserved dirs
            vec!["target_repo_dir=/workspace".to_string()],
        ] {
            let params = resolve_params(&airgap.manifest, None, &bad_overrides).unwrap();
            assert!(
                render_pack(&airgap, &params).is_err(),
                "airgap overrides {bad_overrides:?} MUST be rejected"
            );
        }

        // 3. saas-privacy-residency: identical EU/CN workspace IDs and overlapping vaults.
        let saas = load_builtin_pack("saas-privacy-residency").unwrap();
        let dup_ws = resolve_params(
            &saas.manifest,
            None,
            &[
                "eu_workspace_id=shared-prod".to_string(),
                "cn_workspace_id=shared-prod".to_string(),
            ],
        )
        .unwrap();
        assert!(render_pack(&saas, &dup_ws).is_err());

        // Exact vault overlap.
        let dup_pii_vault = resolve_params(
            &saas.manifest,
            None,
            &[
                "eu_pii_vault_hosts=vault.corp.internal".to_string(),
                "cn_pii_vault_hosts=vault.corp.internal".to_string(),
            ],
        )
        .unwrap();
        assert!(render_pack(&saas, &dup_pii_vault).is_err());

        // Wildcard on one side covering exact host on the other side.
        let wildcard_vault = resolve_params(
            &saas.manifest,
            None,
            &[
                "eu_vault_hosts=*.corp.internal".to_string(),
                "cn_vault_hosts=vault.corp.internal".to_string(),
            ],
        )
        .unwrap();
        assert!(render_pack(&saas, &wildcard_vault).is_err());

        // 4. multi-agent-enterprise: BU-A and BU-B vaults overlap via wildcard.
        let multi = load_builtin_pack("multi-agent-enterprise").unwrap();
        let bu_vault_overlap = resolve_params(
            &multi.manifest,
            None,
            &[
                "bu_a_vault_hosts=vault.bu.internal".to_string(),
                "bu_b_vault_hosts=*.bu.internal".to_string(),
            ],
        )
        .unwrap();
        assert!(render_pack(&multi, &bu_vault_overlap).is_err());
    }

    #[test]
    fn posix_dir_integer_and_workspace_validators_enforce_fail_closed_bounds() {
        // posix_dir injection / traversal / root rejections.
        for bad in [
            "../etc/passwd",
            "/workspace/../etc",
            "\"/workspace\" || true",
            "/workspace/*",
            "/workspace\\sub",
            "/workspace\nfoo",
            "relative/dir",
            "/",
            "~/",
            "",
        ] {
            assert!(
                validate_posix_dir(bad, "workspace_root").is_err(),
                "posix_dir '{bad}' MUST be rejected"
            );
        }
        assert_eq!(
            validate_posix_dir("/workspace/sub/", "workspace_root").unwrap(),
            "/workspace/sub"
        );

        // integer bounds.
        assert!(validate_integer_param(0, "max_delegation_hops").is_err());
        assert!(validate_integer_param(-1, "max_delegation_hops").is_err());
        assert!(validate_integer_param(4, "max_delegation_hops").is_err());
        assert_eq!(validate_integer_param(3, "max_delegation_hops").unwrap(), 3);

        assert!(validate_integer_param(0, "mcp_rate_limit_60s").is_err());
        assert!(validate_integer_param(10_001, "mcp_rate_limit_60s").is_err());
        assert!(validate_integer_param(10_001, "handoff_fanout_limit_60s").is_err());
        assert_eq!(validate_integer_param(10_000, "mcp_rate_limit_60s").unwrap(), 10_000);

        assert!(validate_integer_param(9, "ledger_freeze_secs").is_err());
        assert!(validate_integer_param(86_401, "ledger_freeze_secs").is_err());
        assert_eq!(validate_integer_param(300, "ledger_freeze_secs").unwrap(), 300);

        assert!(validate_integer_param(1023, "egress_budget_bytes_60s").is_err());
        assert!(validate_integer_param(104_857_601, "egress_budget_bytes_60s").is_err());
        assert!(validate_integer_param(512, "http_single_request_max_bytes").is_err());
        assert_eq!(
            validate_integer_param(262_144, "http_single_request_max_bytes").unwrap(),
            262_144
        );

        // workspace_id & workspace_list.
        for bad_ws in ["", "..", "a..b", "a/b", "a\\b", "ws name", "ws\n1"] {
            assert!(validate_workspace_id_param(bad_ws, "ws").is_err());
        }
        assert!(
            validate_workspace_list_param(
                &["bu-a".into(), "bu-b".into()],
                "bu_workspaces",
                true
            )
            .is_err()
        );
        assert!(
            validate_workspace_list_param(
                &["bu-a".into(), "bu-b".into(), "bu-c".into(), "bu-d".into()],
                "bu_workspaces",
                true
            )
            .is_err()
        );
        assert!(
            validate_workspace_list_param(
                &["bu-a".into(), "bu-a".into(), "bu-c".into()],
                "bu_workspaces",
                true
            )
            .is_err()
        );
        assert_eq!(
            validate_workspace_list_param(
                &["bu-a".into(), "bu-b".into(), "bu-c".into()],
                "bu_workspaces",
                true
            )
            .unwrap(),
            vec!["bu-a", "bu-b", "bu-c"]
        );
    }

    #[test]
    fn cedar_host_modifiers_parenthesize_multi_host_expressions() {
        assert_eq!(
            render_cedar_host_or(&["api.openai.com".into()]),
            "context.input.host == \"api.openai.com\""
        );
        assert_eq!(
            render_cedar_host_or(&["*.corp.internal".into()]),
            "context.input.host like \"*.corp.internal\""
        );
        assert_eq!(
            render_cedar_host_or(&["api.openai.com".into(), "*.corp.internal".into()]),
            "(context.input.host == \"api.openai.com\" || context.input.host like \"*.corp.internal\")"
        );
        assert_eq!(
            render_cedar_host_not_and(&["*.corp.internal".into()]),
            "!(context.input.host like \"*.corp.internal\")"
        );
        assert_eq!(
            render_cedar_host_not_and(&["api.openai.com".into(), "*.corp.internal".into()]),
            "(context.input.host != \"api.openai.com\" && !(context.input.host like \"*.corp.internal\"))"
        );
    }
}
