//! Chained-HMAC delegation tokens (Macaroon-style), schema-validated scopes,
//! and cryptographic helpers for multi-hop delegation attenuation.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dogwood_language::{Event, Value};
use ring::digest::{SHA256, digest};
use ring::hmac::{HMAC_SHA256, Key, sign, verify};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::event::{
    ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_OTHER,
    ACTION_FS_READ, ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_NET_CONNECT,
    ACTION_OPERATION_REVIEW_STATUS, ACTION_SHELL_EXEC, ACTION_SHELL_SPAWN, ACTION_TAINT_DECLASSIFY,
    ACTION_TAINT_ENDORSE, ACTION_WEBSOCKET_CONNECT, extract_namespaced_mcp_action,
    mcp_action_namespace_pattern,
};

/// Maximum allowed encoded delegation token length in bytes (16 KiB).
pub const MAX_DELEGATION_TOKEN_BYTES: usize = 16 * 1024;

const DELEGATION_DOMAIN_TAG: &[u8] = b"dbox-deleg-v1";
const NONCE_BYTES: usize = 16;
const HMAC_LEN: usize = 32;

/// Computes the lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(digest(&SHA256, data).as_ref())
}

/// Generates a 128-bit cryptographically random nonce encoded as 32 lowercase hex characters.
pub fn random_nonce_hex() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; NONCE_BYTES];
    rng.fill(&mut bytes)
        .expect("system CSPRNG failed to generate nonce");
    hex::encode(bytes)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathAnchor {
    Root,
    Home,
    Relative,
}

fn split_path_anchor(raw: &str) -> (PathAnchor, &str) {
    if let Some(after_home) = raw.strip_prefix("~/") {
        (PathAnchor::Home, after_home)
    } else if raw == "~" {
        (PathAnchor::Home, "")
    } else if let Some(after_root) = raw.strip_prefix('/') {
        (PathAnchor::Root, after_root)
    } else {
        (PathAnchor::Relative, raw)
    }
}

/// Lexically normalizes a POSIX or `~`-anchored path by trimming surrounding whitespace,
/// collapsing redundant `/` and `.` segments, and resolving `..` segments on a stack.
///
/// Preserves leading `/` or `~` anchors (returning `"."` for a relative path that collapses
/// to the current directory). Returns an error if `raw` is empty or whitespace-only, contains
/// NUL bytes, or attempts to traverse above the `/`, `~`, or relative root via `..`.
pub fn normalize_lexical_path(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("path must not contain NUL bytes".to_string());
    }
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("path must not be empty".to_string());
    }

    let (anchor, rest) = split_path_anchor(raw);

    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if stack.pop().is_none() {
                    return Err("path traverses above root".to_string());
                }
            }
            normal => stack.push(normal),
        }
    }

    match anchor {
        PathAnchor::Root => {
            if stack.is_empty() {
                Ok("/".to_string())
            } else {
                Ok(format!("/{}", stack.join("/")))
            }
        }
        PathAnchor::Home => {
            if stack.is_empty() {
                Ok("~".to_string())
            } else {
                Ok(format!("~/{}", stack.join("/")))
            }
        }
        PathAnchor::Relative => {
            if stack.is_empty() {
                Ok(".".to_string())
            } else {
                Ok(stack.join("/"))
            }
        }
    }
}

/// Normalizes a path pattern (with or without glob wildcards such as `*`, `**`, or `?`) so
/// it is symmetric with [`normalize_lexical_path`].
///
/// Rejects empty strings, surrounding whitespace, NUL bytes, and any `.` or `..` path
/// segments. Collapses consecutive `/` separators and strips non-root trailing `/`
/// separators while preserving leading `/` and `~` anchors.
pub fn normalize_pattern_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw != raw.trim() {
        return Err("path pattern must be non-empty without surrounding whitespace".to_string());
    }
    if raw.contains('\0') {
        return Err("path pattern must not contain NUL bytes".to_string());
    }

    let (anchor, rest) = split_path_anchor(raw);

    let mut segments = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" => continue,
            "." | ".." => {
                return Err("path pattern must not contain '.' or '..' segments".to_string());
            }
            other => segments.push(other),
        }
    }

    match anchor {
        PathAnchor::Root => {
            if segments.is_empty() {
                Ok("/".to_string())
            } else {
                Ok(format!("/{}", segments.join("/")))
            }
        }
        PathAnchor::Home => {
            if segments.is_empty() {
                Ok("~".to_string())
            } else {
                Ok(format!("~/{}", segments.join("/")))
            }
        }
        PathAnchor::Relative => Ok(segments.join("/")),
    }
}

/// Normalizes a hostname, hostname pattern, or IPv6 literal by trimming whitespace,
/// stripping brackets from valid bracketed IPv6 literals (such as `"[::1]"`), converting
/// ASCII characters to lowercase, and stripping trailing FQDN dots (`.`).
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(v6) = inner.parse::<Ipv6Addr>()
    {
        return v6.to_string();
    }
    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        return v6.to_string();
    }
    trimmed.trim_end_matches('.').to_ascii_lowercase()
}

fn parse_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port '{raw}'"));
    }
    let port: u16 = raw.parse().map_err(|_| format!("invalid port '{raw}'"))?;
    if port == 0 {
        return Err("port must be between 1 and 65535".to_string());
    }
    Ok(port)
}

/// Parses a host or `host:port` shorthand (supporting bracketed IPv6 like `[::1]:443`
/// and bare IPv6 like `::1`), returning `(normalized_host, optional_port)`.
pub fn parse_host_port_shorthand(raw: &str) -> Result<(String, Option<u16>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("host must not be empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "host '{trimmed}' must not contain whitespace or control characters"
        ));
    }

    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(format!("unclosed '[' in IPv6 host '{trimmed}'"));
        };
        let inner = &after_open[..close_idx];
        let rest = &after_open[close_idx + 1..];
        let v6: Ipv6Addr = inner
            .parse()
            .map_err(|_| format!("invalid IPv6 address '{inner}'"))?;
        if rest.is_empty() {
            return Ok((v6.to_string(), None));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err(format!(
                "unexpected trailing characters '{rest}' after IPv6 address"
            ));
        };
        let port = parse_port(port_str)?;
        return Ok((v6.to_string(), Some(port)));
    }

    if trimmed.contains('[') || trimmed.contains(']') {
        return Err(format!("unexpected bracket in host '{trimmed}'"));
    }

    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        return Ok((v6.to_string(), None));
    }

    if let Some((host_part, port_part)) = trimmed.split_once(':') {
        if port_part.contains(':') {
            return Err(format!(
                "invalid host:port '{trimmed}': use [ipv6]:port for IPv6 with port"
            ));
        }
        let host = normalize_host(host_part);
        if host.is_empty() {
            return Err("host must not be empty".to_string());
        }
        let port = parse_port(port_part)?;
        return Ok((host, Some(port)));
    }

    let host = normalize_host(trimmed);
    if host.is_empty() {
        return Err("host must not be empty".to_string());
    }
    Ok((host, None))
}

/// Normalizes a URL path by stripping `?query` and `#fragment` suffixes, falling back to
/// `"/"` when empty, and lexically normalizing the remaining path.
pub fn normalize_url_path(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("path must not contain NUL bytes".to_string());
    }
    let stripped = raw.split(['?', '#']).next().unwrap_or("").trim();
    let path = if stripped.is_empty() { "/" } else { stripped };
    normalize_lexical_path(path)
}

fn is_path_selector_field(field: &str) -> bool {
    matches!(field, "path" | "cwd" | "program_path")
}

#[derive(Clone, Copy)]
enum ArrayMatchMode {
    All,
    Any,
}

#[derive(Clone, Copy)]
enum FieldNorm {
    None,
    LexicalPath,
    UrlPath,
    Host,
}

fn field_norm(action: &str, key: &str) -> FieldNorm {
    if key == "host" {
        FieldNorm::Host
    } else if key == "path" && matches!(action, ACTION_HTTP_REQUEST | ACTION_WEBSOCKET_CONNECT) {
        FieldNorm::UrlPath
    } else if is_path_selector_field(key) {
        FieldNorm::LexicalPath
    } else {
        FieldNorm::None
    }
}

/// Returns the valid `context.input` field names declared for `action`, or `None` if unknown.
fn allowed_fields_for_action(action: &str) -> Option<&'static [&'static str]> {
    match action {
        ACTION_FS_READ | ACTION_FS_WRITE | ACTION_FS_DELETE | ACTION_FS_MOVE | ACTION_FS_OTHER => {
            Some(&["path", "operation"])
        }
        ACTION_NET_CONNECT => Some(&["host", "ip4", "ip6", "port"]),
        ACTION_HTTP_REQUEST => Some(&[
            "host",
            "port",
            "method",
            "path",
            "body_bytes",
            "intercepted",
        ]),
        ACTION_WEBSOCKET_CONNECT => Some(&["host", "port", "method", "path", "intercepted"]),
        ACTION_SHELL_EXEC => Some(&["command", "program", "arg1", "arg2", "arg_count", "cwd"]),
        ACTION_SHELL_SPAWN => Some(&[
            "command",
            "program",
            "program_path",
            "credential_reads",
            "arg1",
            "arg2",
            "arg_count",
            "cwd",
        ]),
        ACTION_MCP_CALL => Some(&["server", "method", "tool", "prompt", "uri"]),
        ACTION_AGENT_HANDOFF => Some(&[
            "from_agent",
            "to_agent",
            "to_group",
            "task_id",
            "session_id",
            "direction",
            "message_id",
            "content_sha256",
        ]),
        ACTION_AGENT_MESSAGE => Some(&[
            "from_agent",
            "to_agent",
            "to_group",
            "task_id",
            "session_id",
            "message_id",
            "channel",
            "content_sha256",
        ]),
        ACTION_TAINT_DECLASSIFY | ACTION_TAINT_ENDORSE => Some(&[
            "object_id",
            "content_sha256",
            "requester",
            "approver",
            "reason",
        ]),
        ACTION_OPERATION_REVIEW_STATUS => Some(&["completion_id", "status", "object_ref", "path"]),
        _ => None,
    }
}

/// Matches `text` against a glob `pattern` without exponential backtracking.
///
/// Wildcard semantics:
/// - `*` matches zero or more non-`/` characters (single path segment or hostname fragment).
/// - `**` matches zero or more characters including `/`.
/// - A trailing `/**` after a non-empty prefix matches the prefix itself as well as any
///   descendant under `prefix/`.
/// - A `**/` segment matches zero or more directory prefixes (including the empty prefix).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Tok {
        Lit(char),
        Segment,
        Any,
        ZeroOrMoreDirs,
        OptionalSubtree,
    }

    let bytes = pattern.as_bytes();
    let mut tokens = Vec::with_capacity(pattern.len());
    let mut i = 0;
    while i < bytes.len() {
        if pattern[i..].starts_with("**/") {
            tokens.push(Tok::ZeroOrMoreDirs);
            i += 3;
        } else if i > 0 && &pattern[i..] == "/**" {
            tokens.push(Tok::OptionalSubtree);
            i += 3;
        } else if pattern[i..].starts_with("**") {
            tokens.push(Tok::Any);
            i += 2;
            while i < bytes.len() && bytes[i] == b'*' {
                i += 1;
            }
        } else if bytes[i] == b'*' {
            tokens.push(Tok::Segment);
            i += 1;
        } else {
            let ch = pattern[i..].chars().next().expect("valid UTF-8 boundary");
            tokens.push(Tok::Lit(ch));
            i += ch.len_utf8();
        }
    }

    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut prev = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    prev[0] = true;

    for tok in tokens {
        next.fill(false);
        match tok {
            Tok::Lit(c) => {
                for j in 0..n {
                    if prev[j] && chars[j] == c {
                        next[j + 1] = true;
                    }
                }
            }
            Tok::Segment => {
                let mut active = false;
                for j in 0..=n {
                    if j > 0 && chars[j - 1] == '/' {
                        active = false;
                    }
                    if prev[j] {
                        active = true;
                    }
                    if active {
                        next[j] = true;
                    }
                }
            }
            Tok::Any => {
                let mut active = false;
                for j in 0..=n {
                    if prev[j] {
                        active = true;
                    }
                    if active {
                        next[j] = true;
                    }
                }
            }
            Tok::ZeroOrMoreDirs => {
                let mut active = false;
                for j in 0..=n {
                    if j > 0 && chars[j - 1] == '/' && active {
                        next[j] = true;
                    }
                    if prev[j] {
                        next[j] = true;
                        active = true;
                    }
                }
            }
            Tok::OptionalSubtree => {
                let mut active = false;
                for j in 0..=n {
                    if active {
                        next[j] = true;
                    }
                    if prev[j] {
                        next[j] = true;
                        if j < n && chars[j] == '/' {
                            active = true;
                        }
                    }
                }
            }
        }
        std::mem::swap(&mut prev, &mut next);
    }

    prev[n]
}

/// Returns `true` when every string matching `child` is statically guaranteed to match `parent`.
fn pattern_is_subset(child: &str, parent: &str) -> bool {
    if child == parent || parent == "**" {
        return true;
    }
    if !child.contains('*') {
        return glob_match(parent, child);
    }
    if parent == "/**" {
        return child.starts_with('/');
    }
    if let Some(prefix) = parent.strip_suffix("/**")
        && !prefix.contains('*')
    {
        return child.starts_with(prefix) && child.as_bytes().get(prefix.len()) == Some(&b'/');
    }
    if let Some(suffix) = parent.strip_prefix("**/")
        && !suffix.contains('*')
    {
        return child.ends_with(suffix)
            && child.len() > suffix.len()
            && child.as_bytes()[child.len() - suffix.len() - 1] == b'/';
    }
    if let Some((p_pre, p_suf)) = parent.split_once('*')
        && !p_suf.contains('*')
        && child.starts_with(p_pre)
        && child.ends_with(p_suf)
        && child.len() >= p_pre.len() + p_suf.len()
    {
        let mid = &child[p_pre.len()..child.len() - p_suf.len()];
        return !mid.contains('/') && !mid.contains("**");
    }
    false
}

/// Parsed delegation scope or IFC rule selector (`action[:k1=v1[,k2=v2...]]`).
///
/// Both the action name and every selector field name are validated against the
/// `Box` action schema to prevent unknown or misspelled constraints from failing open.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DelegationScope {
    /// Target Dogwood action name (for example `"fs:read"` or `"*"`).
    pub action: String,
    /// Schema-validated `context.input` field constraints keyed by field name.
    pub selectors: BTreeMap<String, String>,
}

impl DelegationScope {
    /// Parses and validates a scope expression of the form `action[:k1=v1[,k2=v2...]]`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() || raw != raw.trim() {
            return Err("scope must be non-empty without surrounding whitespace".to_string());
        }
        if raw == "*" {
            return Ok(Self {
                action: "*".to_string(),
                selectors: BTreeMap::new(),
            });
        }
        if raw.starts_with("*:") {
            return Err("wildcard action '*' cannot carry input selectors".to_string());
        }

        let Some(first_colon) = raw.find(':') else {
            return Err(format!("unknown action '{raw}'"));
        };
        let (action, selector_part) = match raw[first_colon + 1..].find(':') {
            Some(offset) => {
                let split = first_colon + 1 + offset;
                (&raw[..split], Some(&raw[split + 1..]))
            }
            None => (raw, None),
        };

        let Some(allowed_fields) = allowed_fields_for_action(action) else {
            return Err(format!("unknown action '{action}'"));
        };

        let mut selectors = BTreeMap::new();
        if let Some(sel_str) = selector_part {
            if sel_str.is_empty() {
                return Err(format!("empty selector list on action '{action}'"));
            }
            for item in sel_str.split(',') {
                let Some((key, val)) = item.split_once('=') else {
                    return Err(format!(
                        "invalid selector '{item}' on action '{action}': expected key=value"
                    ));
                };
                if key.is_empty() || key != key.trim() {
                    return Err(format!("invalid selector field name '{key}'"));
                }
                if val.is_empty() || val != val.trim() {
                    return Err(format!(
                        "invalid selector value for field '{key}' on action '{action}'"
                    ));
                }
                if !allowed_fields.contains(&key) {
                    return Err(format!("unknown input field '{key}' for action '{action}'"));
                }
                let normalized_val = if is_path_selector_field(key) {
                    if val.contains('\0') {
                        return Err(format!(
                            "selector field '{key}' on action '{action}' must not contain NUL bytes"
                        ));
                    }
                    let raw_path = if key == "path"
                        && matches!(action, ACTION_HTTP_REQUEST | ACTION_WEBSOCKET_CONNECT)
                    {
                        val.split(['?', '#']).next().unwrap_or("")
                    } else {
                        val
                    };
                    normalize_pattern_path(raw_path).map_err(|err| {
                        format!("invalid selector field '{key}' on action '{action}': {err}")
                    })?
                } else if key == "host" {
                    let host = normalize_host(val);
                    if host.is_empty() {
                        return Err(format!(
                            "invalid selector value for field '{key}' on action '{action}'"
                        ));
                    }
                    host
                } else {
                    val.to_string()
                };
                if selectors.insert(key.to_string(), normalized_val).is_some() {
                    return Err(format!(
                        "duplicate selector field '{key}' on action '{action}'"
                    ));
                }
            }
        }

        Ok(Self {
            action: action.to_string(),
            selectors,
        })
    }

    /// Evaluates whether `event` (for `action`) satisfies this scope and all of its selectors
    /// for delegation authorization.
    ///
    /// Path-like fields (`path`, `cwd`, `program_path`) and `host` are normalized before
    /// matching (path traversal above root fails closed). Array-valued fields (such as
    /// `credential_reads`) use universal matching (`.all()`), returning `true` for empty
    /// arrays and requiring every element to satisfy the selector pattern when non-empty.
    pub fn matches_event(&self, action: &str, event: &Event) -> bool {
        self.matches_event_with_mode(action, event, ArrayMatchMode::All, None)
    }

    /// Evaluates whether `event` (for `action`) satisfies this scope, using an optional
    /// `mcp_ns_to_server` mapping to match registered per-tool MCP server names exactly
    /// without namespace underscore-folding collisions.
    pub fn matches_event_with_mcp_servers(
        &self,
        action: &str,
        event: &Event,
        mcp_ns_to_server: Option<&BTreeMap<String, String>>,
    ) -> bool {
        self.matches_event_with_mode(action, event, ArrayMatchMode::All, mcp_ns_to_server)
    }

    /// Evaluates whether `event` (for `action`) matches this scope for IFC source/sink
    /// classification.
    ///
    /// Shares the same path and host normalization as [`DelegationScope::matches_event`], but
    /// uses existential matching (`.any()`) on array-valued fields so any matching element
    /// triggers classification.
    pub fn matches_event_any(&self, action: &str, event: &Event) -> bool {
        self.matches_event_with_mode(action, event, ArrayMatchMode::Any, None)
    }

    fn matches_event_with_mode(
        &self,
        action: &str,
        event: &Event,
        mode: ArrayMatchMode,
        mcp_ns_to_server: Option<&BTreeMap<String, String>>,
    ) -> bool {
        if self.action == ACTION_MCP_CALL
            && let Some((server_ns, tool_name)) = extract_namespaced_mcp_action(event)
        {
            let exact_server = mcp_ns_to_server
                .and_then(|map| map.get(server_ns))
                .map(String::as_str);
            for (key, pattern) in &self.selectors {
                let matched = match key.as_str() {
                    "server" => match exact_server {
                        Some(registered_server) => glob_match(pattern, registered_server),
                        None => {
                            glob_match(pattern, server_ns)
                                || glob_match(&mcp_action_namespace_pattern(pattern), server_ns)
                        }
                    },
                    "method" => glob_match(pattern, "tools/call"),
                    "tool" => glob_match(pattern, tool_name),
                    _ => false,
                };
                if !matched {
                    return false;
                }
            }
            return true;
        }
        if self.action != "*" && self.action != action {
            return false;
        }
        for (key, pattern) in &self.selectors {
            let value = event
                .field("input", key)
                .or_else(|| event.request_context_path(&["input".to_string(), key.clone()]));
            let Some(val) = value else {
                return false;
            };
            let norm = field_norm(action, key);
            if !value_matches_pattern(val, pattern, norm, mode) {
                return false;
            }
        }
        true
    }

    /// Returns `true` when `self.selectors` contains any non-L4 selector outside `(host, port)`,
    /// such as HTTP L7 selectors (`path`, `method`, `scheme`, `body_bytes`, or `intercepted`).
    pub fn has_l7_http_selectors(&self) -> bool {
        self.selectors
            .keys()
            .any(|key| !matches!(key.as_str(), "host" | "port"))
    }

    /// Evaluates only the L4 transport selectors (`host` and `port`) of this scope against
    /// `event` (such as a `net:connect` event), ignoring any L7 selectors like `path` or
    /// `method`.
    pub fn matches_l4_projection(&self, event: &Event) -> bool {
        for key in ["host", "port"] {
            let Some(pattern) = self.selectors.get(key) else {
                continue;
            };
            let value = event
                .field("input", key)
                .or_else(|| event.request_context_path(&["input".to_string(), key.to_string()]));
            let Some(val) = value else {
                return false;
            };
            let norm = if key == "host" {
                FieldNorm::Host
            } else {
                FieldNorm::None
            };
            if !value_matches_pattern(val, pattern, norm, ArrayMatchMode::Any) {
                return false;
            }
        }
        true
    }

    /// Returns `true` if every event permitted by `self` is statically guaranteed to be
    /// permitted by `parent` (monotonic attenuation check).
    pub fn is_subset_of(&self, parent: &Self) -> bool {
        if parent.action == "*" {
            return true;
        }
        if self.action != parent.action {
            return false;
        }
        for (key, parent_pat) in &parent.selectors {
            let Some(child_pat) = self.selectors.get(key) else {
                return false;
            };
            if !pattern_is_subset(child_pat, parent_pat) {
                return false;
            }
        }
        true
    }
}

impl fmt::Display for DelegationScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.action)?;
        if !self.selectors.is_empty() {
            f.write_str(":")?;
            for (idx, (k, v)) in self.selectors.iter().enumerate() {
                if idx > 0 {
                    f.write_str(",")?;
                }
                write!(f, "{k}={v}")?;
            }
        }
        Ok(())
    }
}

impl FromStr for DelegationScope {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn match_normalized_str(s: &str, pattern: &str, norm: FieldNorm) -> bool {
    match norm {
        FieldNorm::None => glob_match(pattern, s),
        FieldNorm::LexicalPath => normalize_pattern_path(pattern).is_ok_and(|norm_pat| {
            normalize_lexical_path(s).is_ok_and(|path| glob_match(&norm_pat, &path))
        }),
        FieldNorm::UrlPath => normalize_pattern_path(pattern).is_ok_and(|norm_pat| {
            normalize_url_path(s).is_ok_and(|path| glob_match(&norm_pat, &path))
        }),
        FieldNorm::Host => {
            let norm_pat = normalize_host(pattern);
            !norm_pat.is_empty() && glob_match(&norm_pat, &normalize_host(s))
        }
    }
}

fn value_matches_pattern(
    val: &Value,
    pattern: &str,
    norm: FieldNorm,
    mode: ArrayMatchMode,
) -> bool {
    match val {
        Value::String(s) => match_normalized_str(s, pattern, norm),
        Value::Decimal(s) => glob_match(pattern, s),
        Value::Int(n) => glob_match(pattern, &n.to_string()),
        Value::Bool(b) => glob_match(pattern, if *b { "true" } else { "false" }),
        Value::Entity { id, .. } => glob_match(pattern, id),
        Value::Array(items) => match mode {
            ArrayMatchMode::All => items
                .iter()
                .all(|item| value_matches_pattern(item, pattern, norm, mode)),
            ArrayMatchMode::Any => items
                .iter()
                .any(|item| value_matches_pattern(item, pattern, norm, mode)),
        },
        Value::Null | Value::Object(_) => false,
    }
}

fn parse_scopes(raw_scopes: &[String]) -> Result<Vec<DelegationScope>, String> {
    raw_scopes
        .iter()
        .map(|raw| DelegationScope::parse(raw))
        .collect()
}

fn scopes_are_subset(child: &[DelegationScope], parent: &[DelegationScope]) -> bool {
    child
        .iter()
        .all(|c| parent.iter().any(|p| c.is_subset_of(p)))
}

/// Single delegation hop caveat appended to a [`DelegationToken`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationCaveat {
    /// Delegate agent ID bound to this hop.
    pub to_agent: String,
    /// Delegate group ID bound to this hop.
    pub to_group: String,
    /// Scope expressions permitted at this hop (must narrow the parent caveat).
    pub scopes: Vec<String>,
    /// Expiration timestamp for this hop in Unix nanoseconds (`exp_i <= exp_{i-1}`).
    pub expires_at_ns: i64,
    /// Whether `to_agent` is permitted to further delegate downstream.
    pub redelegate: bool,
    /// Whether downstream delegation from this hop may cross into another group.
    #[serde(default)]
    pub cross_group_allowed: bool,
}

/// Parameters required to issue a root [`DelegationToken`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootDelegationParams {
    /// Key identifier used to select the server signing key during verification.
    pub kid: String,
    /// Original initiating subject (user or root agent).
    pub origin: String,
    /// Optional resource/group identifier of `origin` for non-temporal Cedar re-evaluation.
    pub origin_group: Option<String>,
    /// Task identifier binding the delegation chain lifecycle.
    pub task_id: String,
    /// Unique root nonce (hex string) used for replay and revocation tracking.
    pub nonce: String,
    /// Maximum allowed hop count (`>= 1`).
    pub max_hops: u8,
    /// Maximum distinct child caveats derived from any single parent signature.
    pub max_fanout: u32,
    /// Maximum total derived tokens permitted across the task.
    pub max_total: u32,
    /// Confidentiality tag patterns the origin is cleared to access.
    pub clearance: Vec<String>,
    /// Initial root hop caveat (`hop 1`).
    pub root_caveat: DelegationCaveat,
}

/// Offline-attenuable chained-HMAC delegation token (Macaroon structure).
///
/// The root signature `sig_0` binds the server key, token metadata, and `caveats[0]`.
/// Each subsequent hop computes `sig_i = HMAC-SHA256(sig_{i-1}, canonical(caveats[i]))`
/// offline without access to the server signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationToken {
    /// Server key identifier used during signature verification.
    pub kid: String,
    /// Original initiating subject (user or root agent).
    pub origin: String,
    /// Optional resource/group identifier of `origin` for non-temporal Cedar re-evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_group: Option<String>,
    /// Task identifier binding the delegation chain.
    pub task_id: String,
    /// Unique root nonce for revocation.
    pub nonce: String,
    /// Maximum allowed hop count (`caveats.len() <= max_hops`).
    pub max_hops: u8,
    /// Maximum distinct child caveats permitted per parent signature.
    pub max_fanout: u32,
    /// Maximum total derived tokens permitted across the task.
    pub max_total: u32,
    /// Confidentiality tag patterns cleared for the origin.
    #[serde(default)]
    pub clearance: Vec<String>,
    /// Ordered delegation caveats from root (`index 0`) to tail.
    pub caveats: Vec<DelegationCaveat>,
    /// Lowercase hex-encoded 32-byte terminal HMAC-SHA256 signature.
    pub signature: String,
}

/// Verified delegation context extracted from a cryptographically and monotonically
/// validated [`DelegationToken`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDelegation {
    /// Server key identifier that verified the root signature.
    pub kid: String,
    /// Original initiating subject (user or root agent).
    pub origin: String,
    /// Optional resource/group identifier of `origin` for non-temporal Cedar re-evaluation.
    pub origin_group: Option<String>,
    /// Task identifier scoped to this delegation chain.
    pub task_id: String,
    /// Unique root token nonce for revocation checks.
    pub nonce: String,
    /// Current hop count (`chain.len()`).
    pub hop_count: u8,
    /// Maximum allowed hop count declared by the root token.
    pub max_hops: u8,
    /// Maximum distinct child caveats permitted per parent signature.
    pub max_fanout: u32,
    /// Maximum total derived tokens permitted across the task.
    pub max_total: u32,
    /// Ordered list of delegate agent IDs from hop 1 to tail.
    pub chain: Vec<String>,
    /// Ordered list of delegate group IDs from hop 1 to tail.
    pub chain_groups: Vec<String>,
    /// Terminal delegate agent ID (must match the caller's authenticated identity).
    pub tail_agent: String,
    /// Terminal delegate group ID (must match the caller's authenticated group).
    pub tail_group: String,
    /// Hex signature of the parent hop (`sig_{n-2}`), or `None` for a root (1-hop) token.
    pub parent_sig_hex: Option<String>,
    /// Hex signature of the terminal hop (`sig_{n-1}`).
    pub tail_sig_hex: String,
    /// Hex signatures for every hop in order (`sig_0..=sig_{n-1}`).
    pub hop_sigs_hex: Vec<String>,
    /// Scope expressions from the terminal caveat (narrowest validated scope set).
    pub effective_scopes: Vec<String>,
    /// Confidentiality tag patterns cleared for the origin.
    pub clearance: Vec<String>,
    /// Effective expiration timestamp in Unix nanoseconds (minimum across the chain).
    pub expires_at_ns: i64,
    /// Whether the terminal agent is allowed to further re-delegate.
    pub redelegate: bool,
    /// Whether the terminal hop permits crossing into another group on further delegation.
    pub cross_group_allowed: bool,
    parsed_layers: Vec<Vec<DelegationScope>>,
}

impl VerifiedDelegation {
    /// Returns `true` if the request `(action, event)` is permitted by the intersection
    /// of **every** caveat layer in the verified chain.
    pub fn matches_request(&self, action: &str, event: &Event) -> bool {
        self.matches_request_with_mcp_servers(action, event, None)
    }

    /// Evaluates whether `(action, event)` satisfies every caveat layer, matching per-tool
    /// namespaced MCP actions against registered exact server names when `mcp_ns_to_server`
    /// is provided.
    pub fn matches_request_with_mcp_servers(
        &self,
        action: &str,
        event: &Event,
        mcp_ns_to_server: Option<&BTreeMap<String, String>>,
    ) -> bool {
        !self.parsed_layers.is_empty()
            && self.parsed_layers.iter().all(|layer| {
                layer.iter().any(|scope| {
                    scope.matches_event_with_mcp_servers(action, event, mcp_ns_to_server)
                })
            })
    }

    /// Returns `true` when every caveat layer declares at least one explicit attenuated scope
    /// with no bare `"*"` wildcard action and no wildcard `server=*` / `server=**` selector.
    pub fn has_explicit_attenuated_scopes(&self) -> bool {
        !self.parsed_layers.is_empty()
            && self.parsed_layers.iter().all(|layer| {
                !layer.is_empty()
                    && layer.iter().all(|scope| {
                        scope.action != "*"
                            && !scope
                                .selectors
                                .get("server")
                                .is_some_and(|val| val == "*" || val == "**")
                    })
            })
    }
}

impl DelegationToken {
    /// Issues a signed root [`DelegationToken`] using `key`.
    pub fn issue_root(key: &[u8], params: RootDelegationParams) -> Result<Self, String> {
        if key.is_empty() {
            return Err("signing key must not be empty".to_string());
        }
        validate_non_empty("kid", &params.kid)?;
        validate_non_empty("origin", &params.origin)?;
        if let Some(ref origin_group) = params.origin_group {
            validate_non_empty("origin_group", origin_group)?;
        }
        validate_non_empty("task_id", &params.task_id)?;
        validate_non_empty("nonce", &params.nonce)?;
        if params.max_hops == 0 {
            return Err("max_hops must be at least 1".to_string());
        }
        validate_caveat_basics(&params.root_caveat)?;
        let _ = parse_scopes(&params.root_caveat.scopes)?;

        let mut token = Self {
            kid: params.kid,
            origin: params.origin,
            origin_group: params.origin_group,
            task_id: params.task_id,
            nonce: params.nonce,
            max_hops: params.max_hops,
            max_fanout: params.max_fanout,
            max_total: params.max_total,
            clearance: params.clearance,
            caveats: vec![params.root_caveat],
            signature: String::new(),
        };
        let sig0 = compute_root_sig(key, &token, &token.caveats[0]);
        token.signature = hex::encode(sig0);
        Ok(token)
    }

    /// Appends a narrowed [`DelegationCaveat`] completely offline using the terminal HMAC
    /// as the chaining key.
    ///
    /// Enforces hop limit, acyclic delegation, `redelegate`, `cross_group_allowed`,
    /// non-increasing expiry, and scope monotonicity before chaining the signature.
    pub fn attenuate(&self, next: DelegationCaveat) -> Result<Self, String> {
        let Some(prev) = self.caveats.last() else {
            return Err("cannot attenuate a token with no caveats".to_string());
        };
        if self.caveats.len() >= usize::from(self.max_hops) {
            return Err(format!(
                "delegation hop limit exceeded (max_hops={})",
                self.max_hops
            ));
        }
        validate_caveat_basics(&next)?;
        if !prev.redelegate {
            return Err(format!(
                "agent '{}' is not permitted to re-delegate",
                prev.to_agent
            ));
        }
        if next.expires_at_ns > prev.expires_at_ns {
            return Err("attenuated caveat expiration exceeds parent expiration".to_string());
        }
        if !prev.cross_group_allowed {
            if next.to_group != prev.to_group {
                return Err(format!(
                    "cross-group delegation from '{}' to '{}' is not allowed",
                    prev.to_group, next.to_group
                ));
            }
            if next.cross_group_allowed {
                return Err("cannot enable cross_group_allowed on attenuated caveat".to_string());
            }
        }
        if next.to_agent == self.origin || self.caveats.iter().any(|c| c.to_agent == next.to_agent)
        {
            return Err(format!(
                "delegation cycle detected for agent '{}'",
                next.to_agent
            ));
        }

        let prev_scopes = parse_scopes(&prev.scopes)?;
        let next_scopes = parse_scopes(&next.scopes)?;
        if !scopes_are_subset(&next_scopes, &prev_scopes) {
            return Err("attenuated scopes must be a subset of parent scopes".to_string());
        }

        let prev_sig = decode_sig(&self.signature)?;
        let next_sig = compute_next_sig(&prev_sig, &next);

        let mut updated = self.clone();
        updated.caveats.push(next);
        updated.signature = hex::encode(next_sig);
        Ok(updated)
    }

    /// Encodes the token into a URL-safe base64 string (without padding), enforcing the
    /// [`MAX_DELEGATION_TOKEN_BYTES`] size limit.
    pub fn encode(&self) -> Result<String, String> {
        let json = serde_json::to_vec(self)
            .map_err(|err| format!("failed to serialize delegation token: {err}"))?;
        let encoded = URL_SAFE_NO_PAD.encode(json);
        if encoded.len() > MAX_DELEGATION_TOKEN_BYTES {
            return Err(format!(
                "encoded delegation token exceeds {MAX_DELEGATION_TOKEN_BYTES} bytes"
            ));
        }
        Ok(encoded)
    }

    /// Decodes a URL-safe base64 token string (without padding), enforcing the
    /// [`MAX_DELEGATION_TOKEN_BYTES`] size limit.
    pub fn decode(encoded: &str) -> Result<Self, String> {
        if encoded.is_empty() {
            return Err("delegation token must not be empty".to_string());
        }
        if encoded.len() > MAX_DELEGATION_TOKEN_BYTES {
            return Err(format!(
                "encoded delegation token exceeds {MAX_DELEGATION_TOKEN_BYTES} bytes"
            ));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|err| format!("invalid base64url delegation token: {err}"))?;
        serde_json::from_slice(&raw)
            .map_err(|err| format!("invalid delegation token payload: {err}"))
    }

    /// Verifies the chained HMAC signature (in constant time) and recomputes all
    /// expiration, acyclicity, hop-limit, re-delegation, group-boundary, and scope
    /// monotonicity invariants against `now_ns`.
    pub fn verify_chain<F, K>(
        &self,
        key_lookup: F,
        now_ns: i64,
    ) -> Result<VerifiedDelegation, String>
    where
        F: FnOnce(&str) -> Option<K>,
        K: AsRef<[u8]>,
    {
        validate_non_empty("kid", &self.kid)?;
        validate_non_empty("origin", &self.origin)?;
        if let Some(ref origin_group) = self.origin_group {
            validate_non_empty("origin_group", origin_group)?;
        }
        validate_non_empty("task_id", &self.task_id)?;
        validate_non_empty("nonce", &self.nonce)?;
        if self.max_hops == 0 {
            return Err("max_hops must be at least 1".to_string());
        }
        if self.caveats.is_empty() {
            return Err("delegation token contains no caveats".to_string());
        }
        if self.caveats.len() > usize::from(self.max_hops) {
            return Err(format!(
                "delegation hop count {} exceeds max_hops {}",
                self.caveats.len(),
                self.max_hops
            ));
        }

        let key = key_lookup(&self.kid)
            .ok_or_else(|| format!("unknown delegation signing key '{}'", self.kid))?;
        let key_bytes = key.as_ref();
        if key_bytes.is_empty() {
            return Err(format!("empty delegation signing key '{}'", self.kid));
        }

        let provided_sig = decode_sig(&self.signature)?;
        let mut hop_sigs_hex = Vec::with_capacity(self.caveats.len());
        if self.caveats.len() == 1 {
            let msg = build_root_message(self, &self.caveats[0]);
            verify(&Key::new(HMAC_SHA256, key_bytes), &msg, &provided_sig)
                .map_err(|_| "delegation token HMAC verification failed".to_string())?;
            hop_sigs_hex.push(hex::encode(provided_sig));
        } else {
            let mut current_sig = compute_root_sig(key_bytes, self, &self.caveats[0]);
            hop_sigs_hex.push(hex::encode(current_sig));
            let last_idx = self.caveats.len() - 1;
            for caveat in &self.caveats[1..last_idx] {
                current_sig = compute_next_sig(&current_sig, caveat);
                hop_sigs_hex.push(hex::encode(current_sig));
            }
            let mut last_msg = Vec::with_capacity(128);
            encode_canonical_caveat(&mut last_msg, &self.caveats[last_idx]);
            verify(
                &Key::new(HMAC_SHA256, &current_sig),
                &last_msg,
                &provided_sig,
            )
            .map_err(|_| "delegation token HMAC verification failed".to_string())?;
            hop_sigs_hex.push(hex::encode(provided_sig));
        }

        let mut seen_agents = HashSet::with_capacity(self.caveats.len());
        let mut parsed_layers: Vec<Vec<DelegationScope>> = Vec::with_capacity(self.caveats.len());
        let mut chain = Vec::with_capacity(self.caveats.len());
        let mut chain_groups = Vec::with_capacity(self.caveats.len());

        for (idx, caveat) in self.caveats.iter().enumerate() {
            validate_caveat_basics(caveat)?;
            if caveat.expires_at_ns <= now_ns {
                return Err(format!("delegation caveat at hop {} has expired", idx + 1));
            }
            if !seen_agents.insert(caveat.to_agent.as_str())
                || (idx > 0 && caveat.to_agent == self.origin)
            {
                return Err(format!(
                    "delegation cycle detected for agent '{}'",
                    caveat.to_agent
                ));
            }
            let curr_scopes = parse_scopes(&caveat.scopes)?;

            if idx > 0 {
                let prev = &self.caveats[idx - 1];
                let prev_scopes = &parsed_layers[idx - 1];
                if !prev.redelegate {
                    return Err(format!(
                        "agent '{}' is not permitted to re-delegate",
                        prev.to_agent
                    ));
                }
                if caveat.expires_at_ns > prev.expires_at_ns {
                    return Err(format!(
                        "delegation expiration increased at hop {}",
                        idx + 1
                    ));
                }
                if !prev.cross_group_allowed {
                    if caveat.to_group != prev.to_group {
                        return Err(format!(
                            "cross-group delegation from '{}' to '{}' is forbidden at hop {}",
                            prev.to_group,
                            caveat.to_group,
                            idx + 1
                        ));
                    }
                    if caveat.cross_group_allowed {
                        return Err(format!(
                            "cross_group_allowed illegally widened at hop {}",
                            idx + 1
                        ));
                    }
                }
                if !scopes_are_subset(&curr_scopes, prev_scopes) {
                    return Err(format!("delegation scopes widened at hop {}", idx + 1));
                }
            }

            chain.push(caveat.to_agent.clone());
            chain_groups.push(caveat.to_group.clone());
            parsed_layers.push(curr_scopes);
        }

        let tail = self.caveats.last().expect("caveats checked non-empty");
        let hop_count = u8::try_from(self.caveats.len())
            .map_err(|_| "delegation hop count overflow".to_string())?;
        let parent_sig_hex = hop_sigs_hex
            .len()
            .checked_sub(2)
            .map(|i| hop_sigs_hex[i].clone());
        let tail_sig_hex = hop_sigs_hex.last().expect("hop_sigs non-empty").clone();

        Ok(VerifiedDelegation {
            kid: self.kid.clone(),
            origin: self.origin.clone(),
            origin_group: self.origin_group.clone(),
            task_id: self.task_id.clone(),
            nonce: self.nonce.clone(),
            hop_count,
            max_hops: self.max_hops,
            max_fanout: self.max_fanout,
            max_total: self.max_total,
            chain,
            chain_groups,
            tail_agent: tail.to_agent.clone(),
            tail_group: tail.to_group.clone(),
            parent_sig_hex,
            tail_sig_hex,
            hop_sigs_hex,
            effective_scopes: tail.scopes.clone(),
            clearance: self.clearance.clone(),
            expires_at_ns: tail.expires_at_ns,
            redelegate: tail.redelegate,
            cross_group_allowed: tail.cross_group_allowed,
            parsed_layers,
        })
    }
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value != value.trim()
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "{field} must be non-empty and must not contain whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_caveat_basics(caveat: &DelegationCaveat) -> Result<(), String> {
    validate_non_empty("to_agent", &caveat.to_agent)?;
    validate_non_empty("to_group", &caveat.to_group)?;
    Ok(())
}

fn decode_sig(sig_hex: &str) -> Result<[u8; HMAC_LEN], String> {
    let bytes = hex::decode(sig_hex)
        .map_err(|err| format!("invalid hex signature in delegation token: {err}"))?;
    let arr: [u8; HMAC_LEN] = bytes
        .try_into()
        .map_err(|_| format!("delegation signature must be {HMAC_LEN} bytes"))?;
    Ok(arr)
}

fn put_len_prefixed_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("canonical field exceeds u32::MAX");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    put_len_prefixed_bytes(buf, s.as_bytes());
}

fn put_str_slice(buf: &mut Vec<u8>, items: &[String]) {
    let count = u32::try_from(items.len()).expect("canonical slice exceeds u32::MAX");
    buf.extend_from_slice(&count.to_be_bytes());
    for item in items {
        put_str(buf, item);
    }
}

fn encode_canonical_caveat(buf: &mut Vec<u8>, caveat: &DelegationCaveat) {
    put_str(buf, &caveat.to_agent);
    put_str(buf, &caveat.to_group);
    put_str_slice(buf, &caveat.scopes);
    buf.extend_from_slice(&caveat.expires_at_ns.to_be_bytes());
    buf.push(u8::from(caveat.redelegate));
    buf.push(u8::from(caveat.cross_group_allowed));
}

fn build_root_message(token: &DelegationToken, caveat0: &DelegationCaveat) -> Vec<u8> {
    let mut msg = Vec::with_capacity(256);
    put_len_prefixed_bytes(&mut msg, DELEGATION_DOMAIN_TAG);
    put_str(&mut msg, &token.kid);
    put_str(&mut msg, &token.origin);
    match &token.origin_group {
        Some(group) => {
            msg.push(1);
            put_str(&mut msg, group);
        }
        None => msg.push(0),
    }
    put_str(&mut msg, &token.task_id);
    put_str(&mut msg, &token.nonce);
    msg.push(token.max_hops);
    msg.extend_from_slice(&token.max_fanout.to_be_bytes());
    msg.extend_from_slice(&token.max_total.to_be_bytes());
    put_str_slice(&mut msg, &token.clearance);
    encode_canonical_caveat(&mut msg, caveat0);
    msg
}

fn compute_root_sig(
    key: &[u8],
    token: &DelegationToken,
    caveat0: &DelegationCaveat,
) -> [u8; HMAC_LEN] {
    let msg = build_root_message(token, caveat0);
    let hmac_key = Key::new(HMAC_SHA256, key);
    let tag = sign(&hmac_key, &msg);
    tag.as_ref().try_into().expect("HMAC-SHA256 is 32 bytes")
}

fn compute_next_sig(prev_sig: &[u8; HMAC_LEN], caveat: &DelegationCaveat) -> [u8; HMAC_LEN] {
    let mut msg = Vec::with_capacity(128);
    encode_canonical_caveat(&mut msg, caveat);
    let hmac_key = Key::new(HMAC_SHA256, prev_sig);
    let tag = sign(&hmac_key, &msg);
    tag.as_ref().try_into().expect("HMAC-SHA256 is 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{
        FS_READ_OPERATION_TYPE, KIND_REQUEST, NodeIdentity, build_event, entity_value,
    };

    const TEST_KEY: &[u8] = b"super-secret-pdp-hmac-key-0123456789";

    fn sample_root(scopes: Vec<&str>, max_hops: u8, redelegate: bool) -> DelegationToken {
        DelegationToken::issue_root(
            TEST_KEY,
            RootDelegationParams {
                kid: "k1".to_string(),
                origin: "user-alice".to_string(),
                origin_group: None,
                task_id: "task-1".to_string(),
                nonce: "00112233445566778899aabbccddeeff".to_string(),
                max_hops,
                max_fanout: 4,
                max_total: 16,
                clearance: vec!["secret:internal:*".to_string()],
                root_caveat: DelegationCaveat {
                    to_agent: "agent-a".to_string(),
                    to_group: "group-g".to_string(),
                    scopes: scopes.into_iter().map(str::to_string).collect(),
                    expires_at_ns: 1_000_000,
                    redelegate,
                    cross_group_allowed: true,
                },
            },
        )
        .expect("root issuance should succeed")
    }

    #[test]
    fn scope_parse_validates_actions_and_schema_fields() {
        let s =
            DelegationScope::parse("fs:read:path=/workspace/**,operation=read_content").unwrap();
        assert_eq!(s.action, "fs:read");
        assert_eq!(
            s.selectors.get("path").map(String::as_str),
            Some("/workspace/**")
        );
        assert_eq!(
            s.selectors.get("operation").map(String::as_str),
            Some("read_content")
        );
        assert_eq!(
            s.to_string(),
            "fs:read:operation=read_content,path=/workspace/**"
        );

        let mcp = DelegationScope::parse(concat!(
            "mcp:call:server=issues-mcp,uri=file:",
            "//",
            "/etc/*"
        ))
        .unwrap();
        assert_eq!(
            mcp.selectors.get("uri").map(String::as_str),
            Some(concat!("file:", "//", "/etc/*"))
        );

        assert_eq!(DelegationScope::parse("*").unwrap().action, "*");
        assert!(DelegationScope::parse("agent:handoff:to_agent=agent-b").is_ok());
        assert!(DelegationScope::parse("agent:message:channel=status").is_ok());
        assert!(DelegationScope::parse("taint:declassify").is_ok());
        assert!(DelegationScope::parse("taint:declassify:requester=agent-a").is_ok());
        assert!(DelegationScope::parse("taint:endorse").is_ok());
        assert!(DelegationScope::parse("operation:review_status").is_ok());
        assert!(
            DelegationScope::parse("operation:review_status:path=/workspace/outbox/**").is_ok()
        );

        // Unknown actions and fields must be rejected.
        assert!(DelegationScope::parse("db:query").is_err());
        assert!(DelegationScope::parse("taint:unknown").is_err());
        assert!(DelegationScope::parse("fs:read:host=example.com").is_err());
        assert!(DelegationScope::parse("shell:exec:path=/tmp").is_err());
        assert!(DelegationScope::parse("*:path=/workspace/**").is_err());
        assert!(DelegationScope::parse("fs:read:").is_err());
        assert!(DelegationScope::parse("fs:read:path=/a,path=/b").is_err());
        assert!(DelegationScope::parse("").is_err());
    }

    #[test]
    fn scope_matches_event_supports_strings_ints_entities_and_globs() {
        let id = NodeIdentity::new("agent-a", "group-g");
        let fs_ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-1",
            &[
                ("path", Value::String("/workspace/sub/app.rs".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        );
        assert!(
            DelegationScope::parse("fs:read:path=/workspace/**,operation=read_content")
                .unwrap()
                .matches_event(ACTION_FS_READ, &fs_ev)
        );
        assert!(
            !DelegationScope::parse("fs:read:path=/workspace/*")
                .unwrap()
                .matches_event(ACTION_FS_READ, &fs_ev)
        );
        assert!(
            !DelegationScope::parse("fs:read:path=/workspace2/**")
                .unwrap()
                .matches_event(ACTION_FS_READ, &fs_ev)
        );

        let http_ev = build_event(
            &id,
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "req-2",
            &[
                ("host", Value::String("api.example.com".to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("GET".to_string())),
                ("path", Value::String("/v1/items".to_string())),
                ("body_bytes", Value::Int(0)),
                ("intercepted", Value::Bool(true)),
            ],
            None,
        );
        assert!(
            DelegationScope::parse("http:request:host=*.example.com,port=443")
                .unwrap()
                .matches_event(ACTION_HTTP_REQUEST, &http_ev)
        );
        assert!(
            !DelegationScope::parse("http:request:host=*.example.com,port=80")
                .unwrap()
                .matches_event(ACTION_HTTP_REQUEST, &http_ev)
        );
    }

    #[test]
    fn scope_subset_checks_monotonicity_and_blocks_widening() {
        let parent = DelegationScope::parse("fs:read:path=/workspace/**").unwrap();
        let narrower =
            DelegationScope::parse("fs:read:path=/workspace/sub/**,operation=read_content")
                .unwrap();
        let single_seg = DelegationScope::parse("fs:read:path=/workspace/*").unwrap();
        let widened = DelegationScope::parse("fs:read:path=/**").unwrap();
        let sibling = DelegationScope::parse("fs:read:path=/workspace2/**").unwrap();
        let wildcard_action = DelegationScope::parse("*").unwrap();

        assert!(narrower.is_subset_of(&parent));
        assert!(single_seg.is_subset_of(&parent));
        assert!(!widened.is_subset_of(&parent));
        assert!(!sibling.is_subset_of(&parent));
        assert!(!wildcard_action.is_subset_of(&parent));
        assert!(parent.is_subset_of(&wildcard_action));
        assert!(!parent.is_subset_of(&single_seg));

        let host_parent = DelegationScope::parse("http:request:host=*.example.com").unwrap();
        let host_child = DelegationScope::parse("http:request:host=*.api.example.com").unwrap();
        let host_wide = DelegationScope::parse("http:request:host=*.com").unwrap();
        assert!(host_child.is_subset_of(&host_parent));
        assert!(!host_wide.is_subset_of(&host_parent));
    }

    #[test]
    fn issue_attenuate_encode_decode_and_verify_chain() {
        let root = sample_root(
            vec![
                "fs:read:path=/workspace/**",
                "http:request:host=*.example.com",
            ],
            3,
            true,
        );
        let hop2 = root
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/sub/**".to_string()],
                expires_at_ns: 900_000,
                redelegate: true,
                cross_group_allowed: false,
            })
            .expect("hop 2 attenuation should succeed");
        let hop3 = hop2
            .attenuate(DelegationCaveat {
                to_agent: "agent-c".to_string(),
                to_group: "group-h".to_string(),
                scopes: vec!["fs:read:path=/workspace/sub/data.txt".to_string()],
                expires_at_ns: 800_000,
                redelegate: false,
                cross_group_allowed: false,
            })
            .expect("hop 3 attenuation should succeed");

        let encoded = hop3.encode().expect("encode should succeed");
        let decoded = DelegationToken::decode(&encoded).expect("decode should succeed");
        assert_eq!(decoded, hop3);

        let verified = decoded
            .verify_chain(|kid| (kid == "k1").then_some(TEST_KEY), 500_000)
            .expect("chain verification should succeed");
        assert_eq!(verified.origin, "user-alice");
        assert_eq!(verified.task_id, "task-1");
        assert_eq!(verified.hop_count, 3);
        assert_eq!(verified.chain, vec!["agent-a", "agent-b", "agent-c"]);
        assert_eq!(verified.chain_groups, vec!["group-g", "group-h", "group-h"]);
        assert_eq!(verified.tail_agent, "agent-c");
        assert_eq!(verified.tail_group, "group-h");
        assert_eq!(
            verified.parent_sig_hex.as_deref(),
            Some(hop2.signature.as_str())
        );
        assert_eq!(verified.tail_sig_hex, hop3.signature);
        assert_eq!(verified.expires_at_ns, 800_000);

        let id = NodeIdentity::new("agent-c", "group-h");
        let allowed_ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-allow",
            &[("path", Value::String("/workspace/sub/data.txt".to_string()))],
            None,
        );
        let denied_ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-deny",
            &[("path", Value::String("/workspace/other.txt".to_string()))],
            None,
        );
        assert!(verified.matches_request(ACTION_FS_READ, &allowed_ev));
        assert!(!verified.matches_request(ACTION_FS_READ, &denied_ev));
        assert!(!verified.matches_request(ACTION_HTTP_REQUEST, &allowed_ev));
    }

    #[test]
    fn tamper_origin_scope_or_signature_fails_verification() {
        let root = sample_root(vec!["fs:read:path=/workspace/**"], 3, true);
        let hop2 = root
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-g".to_string(),
                scopes: vec!["fs:read:path=/workspace/a.txt".to_string()],
                expires_at_ns: 900_000,
                redelegate: false,
                cross_group_allowed: false,
            })
            .unwrap();

        let mut bad_origin = hop2.clone();
        bad_origin.origin = "admin-root".to_string();
        assert!(bad_origin.verify_chain(|_| Some(TEST_KEY), 100).is_err());

        let mut bad_scope = hop2.clone();
        bad_scope.caveats[0].scopes = vec!["*".to_string()];
        assert!(bad_scope.verify_chain(|_| Some(TEST_KEY), 100).is_err());

        let mut bad_sig = hop2.clone();
        let mut bytes = hex::decode(&bad_sig.signature).unwrap();
        bytes[0] ^= 0xff;
        bad_sig.signature = hex::encode(bytes);
        assert!(bad_sig.verify_chain(|_| Some(TEST_KEY), 100).is_err());

        // Truncating the tail caveat without knowing sig_0 must fail.
        let mut truncated = hop2.clone();
        truncated.caveats.pop();
        assert!(truncated.verify_chain(|_| Some(TEST_KEY), 100).is_err());
    }

    #[test]
    fn rejects_expiry_cycle_max_hops_redelegate_and_offline_widening() {
        let root = sample_root(vec!["fs:read:path=/workspace/**"], 2, true);

        // Expired token rejected.
        assert!(root.verify_chain(|_| Some(TEST_KEY), 1_000_000).is_err());
        assert!(root.verify_chain(|_| Some(TEST_KEY), 1_000_001).is_err());

        // Offline widening rejected by attenuate() AND even if manually forged with valid HMAC chain (D9).
        let wider_caveat = DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-g".to_string(),
            scopes: vec!["fs:read:path=/**".to_string()],
            expires_at_ns: 900_000,
            redelegate: false,
            cross_group_allowed: false,
        };
        assert!(root.attenuate(wider_caveat.clone()).is_err());

        let mut forged_wide = root.clone();
        let prev_sig = decode_sig(&forged_wide.signature).unwrap();
        forged_wide.signature = hex::encode(compute_next_sig(&prev_sig, &wider_caveat));
        forged_wide.caveats.push(wider_caveat);
        assert!(forged_wide.verify_chain(|_| Some(TEST_KEY), 100).is_err());

        // Cycle A -> A rejected.
        assert!(
            root.attenuate(DelegationCaveat {
                to_agent: "agent-a".to_string(),
                to_group: "group-g".to_string(),
                scopes: vec!["fs:read:path=/workspace/a".to_string()],
                expires_at_ns: 900_000,
                redelegate: false,
                cross_group_allowed: false,
            })
            .is_err()
        );

        // Exceeding max_hops rejected.
        let hop2 = root
            .attenuate(DelegationCaveat {
                to_agent: "agent-b".to_string(),
                to_group: "group-g".to_string(),
                scopes: vec!["fs:read:path=/workspace/a".to_string()],
                expires_at_ns: 900_000,
                redelegate: true,
                cross_group_allowed: false,
            })
            .unwrap();
        assert!(
            hop2.attenuate(DelegationCaveat {
                to_agent: "agent-c".to_string(),
                to_group: "group-g".to_string(),
                scopes: vec!["fs:read:path=/workspace/a".to_string()],
                expires_at_ns: 800_000,
                redelegate: false,
                cross_group_allowed: false,
            })
            .is_err()
        );

        // redelegate = false blocks downstream hop.
        let non_redeleg = sample_root(vec!["fs:read:path=/workspace/**"], 3, false);
        assert!(
            non_redeleg
                .attenuate(DelegationCaveat {
                    to_agent: "agent-b".to_string(),
                    to_group: "group-g".to_string(),
                    scopes: vec!["fs:read:path=/workspace/a".to_string()],
                    expires_at_ns: 900_000,
                    redelegate: false,
                    cross_group_allowed: false,
                })
                .is_err()
        );

        // Forged expiry increase fails verification.
        let longer_exp = DelegationCaveat {
            to_agent: "agent-b".to_string(),
            to_group: "group-g".to_string(),
            scopes: vec!["fs:read:path=/workspace/a".to_string()],
            expires_at_ns: 2_000_000,
            redelegate: false,
            cross_group_allowed: false,
        };
        assert!(root.attenuate(longer_exp.clone()).is_err());
        let mut forged_exp = root.clone();
        let prev_sig = decode_sig(&forged_exp.signature).unwrap();
        forged_exp.signature = hex::encode(compute_next_sig(&prev_sig, &longer_exp));
        forged_exp.caveats.push(longer_exp);
        assert!(forged_exp.verify_chain(|_| Some(TEST_KEY), 100).is_err());

        // Cross-group delegation blocked when cross_group_allowed is false.
        let same_group_only = DelegationToken::issue_root(
            TEST_KEY,
            RootDelegationParams {
                kid: "k1".to_string(),
                origin: "agent-origin".to_string(),
                origin_group: None,
                task_id: "task-2".to_string(),
                nonce: "11223344556677889900aabbccddeeff".to_string(),
                max_hops: 3,
                max_fanout: 2,
                max_total: 8,
                clearance: vec![],
                root_caveat: DelegationCaveat {
                    to_agent: "agent-a".to_string(),
                    to_group: "group-g".to_string(),
                    scopes: vec!["fs:read:path=/workspace/**".to_string()],
                    expires_at_ns: 1_000_000,
                    redelegate: true,
                    cross_group_allowed: false,
                },
            },
        )
        .unwrap();
        assert!(
            same_group_only
                .attenuate(DelegationCaveat {
                    to_agent: "agent-b".to_string(),
                    to_group: "group-h".to_string(),
                    scopes: vec!["fs:read:path=/workspace/a".to_string()],
                    expires_at_ns: 900_000,
                    redelegate: false,
                    cross_group_allowed: false,
                })
                .is_err()
        );
        // Cycle back to origin rejected (origin -> agent-a -> agent-origin).
        assert!(
            same_group_only
                .attenuate(DelegationCaveat {
                    to_agent: "agent-origin".to_string(),
                    to_group: "group-g".to_string(),
                    scopes: vec!["fs:read:path=/workspace/a".to_string()],
                    expires_at_ns: 900_000,
                    redelegate: false,
                    cross_group_allowed: false,
                })
                .is_err()
        );

        // Unknown kid rejected.
        assert!(
            root.verify_chain(|kid| (kid == "other").then_some(TEST_KEY), 100)
                .is_err()
        );

        // Oversized encoded token rejected.
        let huge = "a".repeat(MAX_DELEGATION_TOKEN_BYTES + 1);
        assert!(DelegationToken::decode(&huge).is_err());
    }

    #[test]
    fn crypto_helpers_produce_expected_hex_lengths() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        let n1 = random_nonce_hex();
        let n2 = random_nonce_hex();
        assert_eq!(n1.len(), 32);
        assert_eq!(n2.len(), 32);
        assert_ne!(n1, n2);
    }

    #[test]
    fn normalize_lexical_path_host_and_url_path() {
        assert_eq!(
            normalize_lexical_path("~/proj/./sub/../.env").unwrap(),
            "~/proj/.env"
        );
        assert_eq!(
            normalize_lexical_path("~/proj/public/../.env").unwrap(),
            "~/proj/.env"
        );
        assert_eq!(normalize_lexical_path("~").unwrap(), "~");
        assert_eq!(normalize_lexical_path("~///.").unwrap(), "~");
        assert_eq!(normalize_lexical_path("~/proj/..").unwrap(), "~");
        assert_eq!(normalize_lexical_path("/a/b/../c").unwrap(), "/a/c");
        assert_eq!(normalize_lexical_path("///a//./b/").unwrap(), "/a/b");
        assert_eq!(normalize_lexical_path("/").unwrap(), "/");
        assert_eq!(normalize_lexical_path("/a/..").unwrap(), "/");
        assert_eq!(normalize_lexical_path("a/b/../c").unwrap(), "a/c");
        assert_eq!(normalize_lexical_path("./a/..").unwrap(), ".");

        // Traversal above `/`, `~`, or relative root must fail.
        assert!(normalize_lexical_path("~/../etc/passwd").is_err());
        assert!(normalize_lexical_path("~/proj/../..").is_err());
        assert!(normalize_lexical_path("/../etc").is_err());
        assert!(normalize_lexical_path("/a/../..").is_err());
        assert!(normalize_lexical_path("../secret").is_err());
        assert!(normalize_lexical_path("a/../../secret").is_err());
        assert!(normalize_lexical_path("").is_err());
        assert!(normalize_lexical_path("/a\0b").is_err());

        // Host normalization: trim, ASCII lowercase, strip trailing FQDN dots.
        assert_eq!(normalize_host("UNTRUSTED.EXAMPLE."), "untrusted.example");
        assert_eq!(normalize_host("  API.Example.COM...  "), "api.example.com");
        assert_eq!(normalize_host("*.EXAMPLE.ORG."), "*.example.org");
        assert_eq!(normalize_host("..."), "");

        // URL path normalization: strip `?query` and `#fragment`, default empty to `/`.
        assert_eq!(
            normalize_url_path("/shared/doc.txt?token=123#top").unwrap(),
            "/shared/doc.txt"
        );
        assert_eq!(
            normalize_url_path("/shared/sub/../secret?x=1").unwrap(),
            "/shared/secret"
        );
        assert_eq!(normalize_url_path("/shared#frag?q=1").unwrap(), "/shared");
        assert_eq!(normalize_url_path("?only=query").unwrap(), "/");
        assert_eq!(normalize_url_path("#frag").unwrap(), "/");
        assert_eq!(normalize_url_path("").unwrap(), "/");
        assert!(normalize_url_path("/../etc/passwd?a=1").is_err());
    }

    #[test]
    fn scope_parse_rejects_dot_segments_and_normalizes_host() {
        assert!(DelegationScope::parse("fs:read:path=/workspace/../.env").is_err());
        assert!(DelegationScope::parse("fs:read:path=~/proj/./a").is_err());
        assert!(DelegationScope::parse("fs:read:path=..").is_err());
        assert!(DelegationScope::parse("fs:read:path=.").is_err());
        assert!(DelegationScope::parse("shell:exec:cwd=/tmp/..").is_err());
        assert!(DelegationScope::parse("shell:spawn:program_path=/usr/bin/../sbin/sh").is_err());
        assert!(DelegationScope::parse("http:request:path=/api/../admin").is_err());
        assert!(DelegationScope::parse("http:request:path=/api/..?q=1").is_err());
        assert!(DelegationScope::parse("http:request:host=...").is_err());

        let scope = DelegationScope::parse("http:request:host=UNTRUSTED.EXAMPLE.").unwrap();
        assert_eq!(
            scope.selectors.get("host").map(String::as_str),
            Some("untrusted.example")
        );

        let wild = DelegationScope::parse("http:request:host=*.EXAMPLE.COM.").unwrap();
        assert_eq!(
            wild.selectors.get("host").map(String::as_str),
            Some("*.example.com")
        );
    }

    #[test]
    fn scope_matching_normalizes_paths_hosts_and_separates_array_semantics() {
        let id = NodeIdentity::new("agent-a", "group-g");

        // Path traversal cannot slip past delegation scope and still triggers source matching.
        let traversal_ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-trav",
            &[("path", Value::String("~/proj/public/../.env".to_string()))],
            None,
        );
        let public_scope = DelegationScope::parse("fs:read:path=~/proj/public/**").unwrap();
        let env_scope = DelegationScope::parse("fs:read:path=**/.env").unwrap();
        assert!(!public_scope.matches_event(ACTION_FS_READ, &traversal_ev));
        assert!(env_scope.matches_event(ACTION_FS_READ, &traversal_ev));
        assert!(env_scope.matches_event_any(ACTION_FS_READ, &traversal_ev));

        // Traversal above root fails closed even against `**`.
        let escape_ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-esc",
            &[("path", Value::String("~/../etc/passwd".to_string()))],
            None,
        );
        let any_path_scope = DelegationScope::parse("fs:read:path=**").unwrap();
        assert!(!any_path_scope.matches_event(ACTION_FS_READ, &escape_ev));
        assert!(!any_path_scope.matches_event_any(ACTION_FS_READ, &escape_ev));

        // Host case and trailing dot normalization on HTTP requests.
        let http_ev = build_event(
            &id,
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "req-http",
            &[
                ("host", Value::String("UNTRUSTED.EXAMPLE.".to_string())),
                (
                    "path",
                    Value::String("/v1/public/../secret?x=1".to_string()),
                ),
            ],
            None,
        );
        assert!(
            DelegationScope::parse("http:request:host=untrusted.example,path=/v1/secret")
                .unwrap()
                .matches_event(ACTION_HTTP_REQUEST, &http_ev)
        );
        assert!(
            !DelegationScope::parse("http:request:host=untrusted.example,path=/v1/public/**")
                .unwrap()
                .matches_event(ACTION_HTTP_REQUEST, &http_ev)
        );

        // cwd and program_path normalization on shell:spawn.
        let spawn_mixed = build_event(
            &id,
            ACTION_SHELL_SPAWN,
            KIND_REQUEST,
            "req-spawn-mixed",
            &[
                ("cwd", Value::String("/workspace/sub/..".to_string())),
                ("program_path", Value::String("/usr/bin/./env".to_string())),
                (
                    "credential_reads",
                    Value::Array(vec![
                        Value::String("aws_dev".to_string()),
                        Value::String("prod_root".to_string()),
                    ]),
                ),
            ],
            None,
        );
        let spawn_all_dev = build_event(
            &id,
            ACTION_SHELL_SPAWN,
            KIND_REQUEST,
            "req-spawn-dev",
            &[
                ("cwd", Value::String("/workspace".to_string())),
                ("program_path", Value::String("/usr/bin/env".to_string())),
                (
                    "credential_reads",
                    Value::Array(vec![
                        Value::String("aws_dev".to_string()),
                        Value::String("aws_staging".to_string()),
                    ]),
                ),
            ],
            None,
        );
        let spawn_empty_creds = build_event(
            &id,
            ACTION_SHELL_SPAWN,
            KIND_REQUEST,
            "req-spawn-empty",
            &[
                ("cwd", Value::String("/workspace".to_string())),
                ("program_path", Value::String("/usr/bin/env".to_string())),
                ("credential_reads", Value::Array(Vec::new())),
            ],
            None,
        );

        let dev_cred_scope = DelegationScope::parse(
            "shell:spawn:cwd=/workspace,program_path=/usr/bin/env,credential_reads=aws_*",
        )
        .unwrap();
        let prod_cred_source =
            DelegationScope::parse("shell:spawn:credential_reads=prod_*").unwrap();

        // Delegation matches_event uses universal `.all()`: smuggling `prod_root` is denied,
        // pure `aws_*` is allowed, empty array is allowed.
        assert!(!dev_cred_scope.matches_event(ACTION_SHELL_SPAWN, &spawn_mixed));
        assert!(dev_cred_scope.matches_event(ACTION_SHELL_SPAWN, &spawn_all_dev));
        assert!(dev_cred_scope.matches_event(ACTION_SHELL_SPAWN, &spawn_empty_creds));

        // IFC matches_event_any uses existential `.any()`: smuggling `prod_root` triggers tagging,
        // empty array does not trigger tagging.
        assert!(prod_cred_source.matches_event_any(ACTION_SHELL_SPAWN, &spawn_mixed));
        assert!(!prod_cred_source.matches_event_any(ACTION_SHELL_SPAWN, &spawn_all_dev));
        assert!(!prod_cred_source.matches_event_any(ACTION_SHELL_SPAWN, &spawn_empty_creds));
    }

    #[test]
    fn rejects_whitespace_and_control_chars_in_identifier_fields() {
        let base = |task_id: &str, origin_group: Option<&str>| RootDelegationParams {
            kid: "k1".to_string(),
            origin: "user-alice".to_string(),
            origin_group: origin_group.map(str::to_string),
            task_id: task_id.to_string(),
            nonce: "00112233445566778899aabbccddeeff".to_string(),
            max_hops: 2,
            max_fanout: 4,
            max_total: 8,
            clearance: vec![],
            root_caveat: DelegationCaveat {
                to_agent: "agent-a".to_string(),
                to_group: "group-g".to_string(),
                scopes: vec!["fs:read:path=/workspace/**".to_string()],
                expires_at_ns: 1_000_000,
                redelegate: true,
                cross_group_allowed: false,
            },
        };

        for bad in [
            "",
            "   ",
            " task-ws ",
            " task-ws",
            "task-ws ",
            "task ws",
            "task\tws",
            "task\nws",
            "task\0ws",
        ] {
            assert!(
                DelegationToken::issue_root(TEST_KEY, base(bad, None)).is_err(),
                "expected task_id {bad:?} to be rejected"
            );
            assert!(
                DelegationToken::issue_root(TEST_KEY, base("task-ok", Some(bad))).is_err(),
                "expected origin_group {bad:?} to be rejected"
            );
        }

        // Verify that a manually forged token with whitespace task_id also fails verify_chain.
        let mut forged = sample_root(vec!["fs:read:path=/workspace/**"], 2, false);
        forged.task_id = " task-ws ".to_string();
        assert!(forged.verify_chain(|_| Some(TEST_KEY), 100).is_err());
    }

    #[test]
    fn origin_group_is_bound_to_root_hmac_and_cannot_be_tampered() {
        let with_group = DelegationToken::issue_root(
            TEST_KEY,
            RootDelegationParams {
                kid: "k1".to_string(),
                origin: "agent-origin".to_string(),
                origin_group: Some("group-origin".to_string()),
                task_id: "task-og".to_string(),
                nonce: "aabbccddeeff00112233445566778899".to_string(),
                max_hops: 2,
                max_fanout: 4,
                max_total: 8,
                clearance: vec![],
                root_caveat: DelegationCaveat {
                    to_agent: "agent-a".to_string(),
                    to_group: "group-g".to_string(),
                    scopes: vec!["fs:read:path=/workspace/**".to_string()],
                    expires_at_ns: 1_000_000,
                    redelegate: false,
                    cross_group_allowed: false,
                },
            },
        )
        .expect("root token with origin_group should issue");

        let encoded = with_group.encode().unwrap();
        let decoded = DelegationToken::decode(&encoded).unwrap();
        assert_eq!(decoded.origin_group.as_deref(), Some("group-origin"));

        let verified = decoded
            .verify_chain(|_| Some(TEST_KEY), 100)
            .expect("valid origin_group token should verify");
        assert_eq!(verified.origin_group.as_deref(), Some("group-origin"));

        // Modifying origin_group must invalidate the root HMAC.
        let mut swapped = decoded.clone();
        swapped.origin_group = Some("group-other".to_string());
        assert!(swapped.verify_chain(|_| Some(TEST_KEY), 100).is_err());

        // Stripping origin_group must invalidate the root HMAC.
        let mut stripped = decoded.clone();
        stripped.origin_group = None;
        assert!(stripped.verify_chain(|_| Some(TEST_KEY), 100).is_err());

        // Injecting origin_group into a token issued with None must invalidate the root HMAC.
        let mut injected = sample_root(vec!["fs:read:path=/workspace/**"], 2, false);
        assert_eq!(injected.origin_group, None);
        injected.origin_group = Some("group-forged".to_string());
        assert!(injected.verify_chain(|_| Some(TEST_KEY), 100).is_err());
    }

    #[test]
    fn normalize_pattern_path_and_scope_symmetry() {
        assert_eq!(normalize_pattern_path("/a//b").unwrap(), "/a/b");
        assert_eq!(normalize_pattern_path("/a/b/").unwrap(), "/a/b");
        assert_eq!(normalize_pattern_path("/a//b///").unwrap(), "/a/b");
        assert_eq!(normalize_pattern_path("/a//b/**/").unwrap(), "/a/b/**");
        assert_eq!(normalize_pattern_path("**//*.env").unwrap(), "**/*.env");
        assert_eq!(normalize_pattern_path("/a//?/b/").unwrap(), "/a/?/b");
        assert_eq!(normalize_pattern_path("/").unwrap(), "/");
        assert_eq!(normalize_pattern_path("///").unwrap(), "/");
        assert_eq!(normalize_pattern_path("~").unwrap(), "~");
        assert_eq!(normalize_pattern_path("~/").unwrap(), "~");
        assert_eq!(normalize_pattern_path("~///").unwrap(), "~");
        assert_eq!(
            normalize_pattern_path("~/proj//sub/").unwrap(),
            "~/proj/sub"
        );
        assert_eq!(normalize_pattern_path("a//b/").unwrap(), "a/b");

        for bad in [
            "",
            "   ",
            " /a/b",
            "/a/b ",
            "/a\0b",
            ".",
            "..",
            "/a/./b",
            "/a/../b",
            "~/.",
            "~/..",
            "/a/*/../b",
        ] {
            assert!(
                normalize_pattern_path(bad).is_err(),
                "expected pattern {bad:?} to be rejected"
            );
        }

        // normalize_lexical_path rejects empty/whitespace-only and traversal, trims outer whitespace.
        assert!(normalize_lexical_path("   ").is_err());
        assert!(normalize_lexical_path(" \0 ").is_err());
        assert_eq!(normalize_lexical_path(" /a//b/ ").unwrap(), "/a/b");
        assert_eq!(normalize_lexical_path(" a/b/../c ").unwrap(), "a/c");

        let id = NodeIdentity::new("agent-a", "group-g");
        let fs_ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-sym",
            &[("path", Value::String("/a/b".to_string()))],
            None,
        );
        let double_slash = DelegationScope::parse("fs:read:path=/a//b").unwrap();
        let trailing_slash = DelegationScope::parse("fs:read:path=/a/b/").unwrap();
        assert_eq!(
            double_slash.selectors.get("path").map(String::as_str),
            Some("/a/b")
        );
        assert_eq!(
            trailing_slash.selectors.get("path").map(String::as_str),
            Some("/a/b")
        );
        assert!(double_slash.matches_event(ACTION_FS_READ, &fs_ev));
        assert!(trailing_slash.matches_event(ACTION_FS_READ, &fs_ev));

        let http_scope = DelegationScope::parse("http:request:path=/api//v1/").unwrap();
        assert_eq!(
            http_scope.selectors.get("path").map(String::as_str),
            Some("/api/v1")
        );
        let http_ev = build_event(
            &id,
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "req-http-sym",
            &[("path", Value::String("/api/v1?x=1".to_string()))],
            None,
        );
        assert!(http_scope.matches_event(ACTION_HTTP_REQUEST, &http_ev));
    }

    #[test]
    fn parse_host_port_shorthand_and_ipv6_host_normalization() {
        assert_eq!(
            parse_host_port_shorthand("[::1]:443").unwrap(),
            ("::1".to_string(), Some(443))
        );
        assert_eq!(
            parse_host_port_shorthand("[::1]").unwrap(),
            ("::1".to_string(), None)
        );
        assert_eq!(
            parse_host_port_shorthand("[2001:DB8::1]:8443").unwrap(),
            ("2001:db8::1".to_string(), Some(8443))
        );
        assert_eq!(
            parse_host_port_shorthand("::1").unwrap(),
            ("::1".to_string(), None)
        );
        assert_eq!(
            parse_host_port_shorthand("2001:DB8:0:0::1").unwrap(),
            ("2001:db8::1".to_string(), None)
        );
        assert_eq!(
            parse_host_port_shorthand("Agent-B.internal.:8443").unwrap(),
            ("agent-b.internal".to_string(), Some(8443))
        );
        assert_eq!(
            parse_host_port_shorthand("Agent-B.internal.").unwrap(),
            ("agent-b.internal".to_string(), None)
        );
        assert_eq!(
            parse_host_port_shorthand("127.0.0.1:8080").unwrap(),
            ("127.0.0.1".to_string(), Some(8080))
        );

        for bad in [
            "",
            "   ",
            "[::1",
            "[::1]:abc",
            "[::1]:0",
            "[::1]:",
            "[::1]:65536",
            "[::1]:+443",
            "[::1]extra",
            "[not-ipv6]:443",
            "[127.0.0.1]:443",
            "foo:bar:baz",
            ":443",
            "...",
            "...:443",
            "example.com:",
            "example.com:0",
            "example.com:abc",
            "::1]",
            "foo[::1]",
            "host name:443",
        ] {
            assert!(
                parse_host_port_shorthand(bad).is_err(),
                "expected shorthand {bad:?} to fail"
            );
        }

        // normalize_host handles bracketed and bare IPv6 literals identically.
        assert_eq!(normalize_host("[::1]"), "::1");
        assert_eq!(normalize_host("  [2001:DB8:0:0::1]  "), "2001:db8::1");
        assert_eq!(normalize_host("2001:DB8::1"), "2001:db8::1");
    }

    #[test]
    fn scope_l7_http_selectors_and_l4_projection() {
        let bare_http = DelegationScope::parse("http:request").unwrap();
        let l4_only = DelegationScope::parse("http:request:host=VAULT.INTERNAL.,port=443").unwrap();
        let with_path =
            DelegationScope::parse("http:request:host=vault.internal,path=/v1/**").unwrap();
        let with_method =
            DelegationScope::parse("http:request:host=vault.internal,method=POST").unwrap();
        let wildcard = DelegationScope::parse("*").unwrap();
        let mut custom_scheme = DelegationScope::parse("http:request:host=vault.internal").unwrap();
        custom_scheme
            .selectors
            .insert("scheme".to_string(), "https".to_string());

        assert!(!bare_http.has_l7_http_selectors());
        assert!(!l4_only.has_l7_http_selectors());
        assert!(!wildcard.has_l7_http_selectors());
        assert!(with_path.has_l7_http_selectors());
        assert!(with_method.has_l7_http_selectors());
        assert!(custom_scheme.has_l7_http_selectors());

        let id = NodeIdentity::new("agent-a", "group-g");
        let net_vault_443 = build_event(
            &id,
            ACTION_NET_CONNECT,
            KIND_REQUEST,
            "req-net-1",
            &[
                ("host", Value::String("vault.internal".to_string())),
                ("port", Value::Int(443)),
            ],
            None,
        );
        let net_vault_80 = build_event(
            &id,
            ACTION_NET_CONNECT,
            KIND_REQUEST,
            "req-net-2",
            &[
                ("host", Value::String("vault.internal".to_string())),
                ("port", Value::Int(80)),
            ],
            None,
        );
        let net_other = build_event(
            &id,
            ACTION_NET_CONNECT,
            KIND_REQUEST,
            "req-net-3",
            &[
                ("host", Value::String("evil.example".to_string())),
                ("port", Value::Int(443)),
            ],
            None,
        );

        assert!(bare_http.matches_l4_projection(&net_vault_443));
        assert!(l4_only.matches_l4_projection(&net_vault_443));
        assert!(!l4_only.matches_l4_projection(&net_vault_80));
        assert!(!l4_only.matches_l4_projection(&net_other));
        assert!(with_path.matches_l4_projection(&net_vault_443));
        assert!(with_method.matches_l4_projection(&net_vault_443));
        assert!(!with_path.matches_l4_projection(&net_other));

        let ipv6_scope =
            DelegationScope::parse("http:request:host=[::1],port=8443,path=/a").unwrap();
        let net_ipv6 = build_event(
            &id,
            ACTION_NET_CONNECT,
            KIND_REQUEST,
            "req-net-v6",
            &[
                ("host", Value::String("::1".to_string())),
                ("port", Value::Int(8443)),
            ],
            None,
        );
        assert!(ipv6_scope.matches_l4_projection(&net_ipv6));
    }

    #[test]
    fn mcp_call_scope_matches_namespaced_per_tool_actions() {
        let id = crate::event::NodeIdentity::new("alice", "acme");
        let mut args = BTreeMap::new();
        args.insert("order_id".to_string(), Value::String("ord-1".to_string()));
        let ns_ev = crate::event::build_namespaced_event(
            &id,
            &["orders_mcp", "Action"],
            "create_order",
            crate::event::KIND_REQUEST,
            "req-mcp-ns-1",
            Value::Object(args),
            None,
        );

        let exact = DelegationScope::parse(
            "mcp:call:server=orders-mcp,method=tools/call,tool=create_order",
        )
        .unwrap();
        assert!(exact.matches_event("create_order", &ns_ev));

        let wildcard_server =
            DelegationScope::parse("mcp:call:server=orders-*,method=tools/call,tool=create_*")
                .unwrap();
        assert!(wildcard_server.matches_event("create_order", &ns_ev));

        let wrong_tool = DelegationScope::parse(
            "mcp:call:server=orders-mcp,method=tools/call,tool=delete_order",
        )
        .unwrap();
        assert!(!wrong_tool.matches_event("create_order", &ns_ev));

        let wrong_server = DelegationScope::parse(
            "mcp:call:server=notify-mcp,method=tools/call,tool=create_order",
        )
        .unwrap();
        assert!(!wrong_server.matches_event("create_order", &ns_ev));

        let wrong_method = DelegationScope::parse(
            "mcp:call:server=orders-mcp,method=resources/read,tool=create_order",
        )
        .unwrap();
        assert!(!wrong_method.matches_event("create_order", &ns_ev));

        let uri_selector =
            DelegationScope::parse("mcp:call:server=orders-mcp,uri=file:///etc/hosts").unwrap();
        assert!(!uri_selector.matches_event("create_order", &ns_ev));

        // Exact registered server map prevents underscore-folding collision (`orders-v1` vs `orders.v1`).
        let ns_v1_ev = crate::event::build_namespaced_event(
            &id,
            &["orders_v1", "Action"],
            "create_order",
            crate::event::KIND_REQUEST,
            "req-mcp-ns-v1",
            Value::Object(BTreeMap::new()),
            None,
        );
        let mut ns_to_server = BTreeMap::new();
        ns_to_server.insert("orders_v1".to_string(), "orders-v1".to_string());
        let dash_scope =
            DelegationScope::parse("mcp:call:server=orders-v1,method=tools/call,tool=create_order")
                .unwrap();
        let dot_scope =
            DelegationScope::parse("mcp:call:server=orders.v1,method=tools/call,tool=create_order")
                .unwrap();
        assert!(dash_scope.matches_event_with_mcp_servers(
            "create_order",
            &ns_v1_ev,
            Some(&ns_to_server)
        ));
        assert!(!dot_scope.matches_event_with_mcp_servers(
            "create_order",
            &ns_v1_ev,
            Some(&ns_to_server)
        ));
    }
}
