//! Dogwood event schema constants, node identity normalization, path/IP formatting helpers,
//! and Dogwood event construction/extraction utilities.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

use dogwood_language::{Event, Value};

// ---------------------------------------------------------------------------
// Scope and identity schema constants
// ---------------------------------------------------------------------------

/// Dogwood action namespace (`Box::Action`).
pub const ACTION_NAMESPACE: &[&str] = &["Box", "Action"];
/// Dogwood principal entity type (`Box::Agent`).
pub const PRINCIPAL_TYPE: &str = "Box::Agent";
/// Dogwood role entity type (`Box::Role`).
pub const ROLE_TYPE: &str = "Box::Role";
/// Dogwood resource entity type (`Box::Resource`).
pub const RESOURCE_TYPE: &str = "Box::Resource";
/// Default workspace/group resource scope used when no non-empty workspace ID is provided.
pub const DEFAULT_GROUP_ID: &str = "default";
/// Default task identifier used when no explicit `task_id` is supplied.
pub const DEFAULT_TASK_ID: &str = "default";

// ---------------------------------------------------------------------------
// Event kind constants
// ---------------------------------------------------------------------------

/// Event kind for pre-execution authorization requests.
pub const KIND_REQUEST: &str = "request";
/// Event kind for post-execution responses recorded into audit history.
pub const KIND_RESPONSE: &str = "response";
/// Event kind for execution errors recorded into audit history.
pub const KIND_ERROR: &str = "error";

// ---------------------------------------------------------------------------
// Action name constants
// ---------------------------------------------------------------------------

/// Filesystem read action (`fs:read`).
pub const ACTION_FS_READ: &str = "fs:read";
/// Filesystem write action (`fs:write`).
pub const ACTION_FS_WRITE: &str = "fs:write";
/// Filesystem delete action (`fs:delete`).
pub const ACTION_FS_DELETE: &str = "fs:delete";
/// Filesystem move/rename action (`fs:move`).
pub const ACTION_FS_MOVE: &str = "fs:move";
/// Other filesystem operation action (`fs:other`).
pub const ACTION_FS_OTHER: &str = "fs:other";
/// Synchronous shell command execution action (`shell:exec`).
pub const ACTION_SHELL_EXEC: &str = "shell:exec";
/// Shell subprocess spawn action (`shell:spawn`).
pub const ACTION_SHELL_SPAWN: &str = "shell:spawn";
/// Raw TCP/UDP network connect action (`net:connect`).
pub const ACTION_NET_CONNECT: &str = "net:connect";
/// Outbound HTTP request action (`http:request`).
pub const ACTION_HTTP_REQUEST: &str = "http:request";
/// Outbound WebSocket connect action (`websocket:connect`).
pub const ACTION_WEBSOCKET_CONNECT: &str = "websocket:connect";
/// MCP tool invocation action (`mcp:call`).
pub const ACTION_MCP_CALL: &str = "mcp:call";
/// Agent-to-agent task handoff action (`agent:handoff`).
pub const ACTION_AGENT_HANDOFF: &str = "agent:handoff";
/// Agent-to-agent message delivery action (`agent:message`).
pub const ACTION_AGENT_MESSAGE: &str = "agent:message";
/// Controlled data object declassification action (`taint:declassify`).
pub const ACTION_TAINT_DECLASSIFY: &str = "taint:declassify";
/// Controlled data object integrity endorsement action (`taint:endorse`).
pub const ACTION_TAINT_ENDORSE: &str = "taint:endorse";
/// File completion review status update action (`operation:review_status`).
pub const ACTION_OPERATION_REVIEW_STATUS: &str = "operation:review_status";

// ---------------------------------------------------------------------------
// Filesystem operation and response entity types
// ---------------------------------------------------------------------------

/// Entity type for `fs:read` operations (`Box::FsReadOperation`).
pub const FS_READ_OPERATION_TYPE: &str = "Box::FsReadOperation";
/// Entity type for `fs:write` operations (`Box::FsWriteOperation`).
pub const FS_WRITE_OPERATION_TYPE: &str = "Box::FsWriteOperation";
/// Entity type for `fs:delete` operations (`Box::FsDeleteOperation`).
pub const FS_DELETE_OPERATION_TYPE: &str = "Box::FsDeleteOperation";
/// Entity type for `fs:move` operations (`Box::FsMoveOperation`).
pub const FS_MOVE_OPERATION_TYPE: &str = "Box::FsMoveOperation";
/// Entity type for `fs:other` operations (`Box::FsOtherOperation`).
pub const FS_OTHER_OPERATION_TYPE: &str = "Box::FsOtherOperation";
/// Entity type for filesystem response outcomes (`Box::FsResponseResult`).
pub const FS_RESPONSE_RESULT_TYPE: &str = "Box::FsResponseResult";

const DATA_VOLUME_FIRMLINK: &str = "/System/Volumes/Data";
const MACOS_PRIVATE_ROOTS: [&str; 3] = ["/var", "/tmp", "/etc"];

/// Normalized node identity attached to every emitted Dogwood event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeIdentity {
    /// Agent principal identifier (`Box::Agent`).
    pub agent_id: String,
    /// Shared policy group/resource identifier (`Box::Resource`).
    pub group_id: String,
}

impl NodeIdentity {
    /// Creates a [`NodeIdentity`] with surrounding whitespace trimmed from both fields.
    ///
    /// If `group_id` is empty or whitespace-only, it is normalized to [`DEFAULT_GROUP_ID`]
    /// (`"default"`). Call [`NodeIdentity::validate`] to reject blank `agent_id` values.
    pub fn new(agent_id: impl Into<String>, group_id: impl Into<String>) -> Self {
        let agent_id = agent_id.into().trim().to_string();
        let group_id = group_id.into();
        let trimmed_group = group_id.trim();
        let group_id = if trimmed_group.is_empty() {
            DEFAULT_GROUP_ID.to_string()
        } else {
            trimmed_group.to_string()
        };
        Self { agent_id, group_id }
    }

    /// Validates that both `agent_id` and `group_id` are non-empty after trimming whitespace.
    pub fn validate(&self) -> Result<(), String> {
        if self.agent_id.trim().is_empty() {
            return Err("agent_id must not be empty or whitespace".to_string());
        }
        if self.group_id.trim().is_empty() {
            return Err("group_id must not be empty or whitespace".to_string());
        }
        Ok(())
    }
}

/// Builds a Dogwood [`Value::Entity`] from an entity type name and identifier.
pub fn entity_value(ty: &str, id: &str) -> Value {
    Value::Entity {
        ty: ty.to_string(),
        id: id.to_string(),
    }
}

/// Converts a `usize` length to `i64`, saturating at [`i64::MAX`].
pub fn clamp_len(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Formats `path` for policy evaluation and audit logs, folding `home` prefixes into `~`.
///
/// Absolute paths are lexically normalized before `home` prefix matching and formatting.
/// If `home` is `None`, empty, or lexically equivalent to root `/` (including
/// `/System/Volumes/Data` on macOS), `~` folding is disabled.
/// On macOS, matching accounts for bidirectional `/System/Volumes/Data` firmlinks and
/// `/private/{var,tmp,etc}` aliases.
pub fn reported_path(path: &Path, home: Option<&Path>) -> String {
    reported_path_with(path, home, cfg!(target_os = "macos"))
}

fn reported_path_with(path: &Path, home: Option<&Path>, macos_aliases: bool) -> String {
    let normalized = path.is_absolute().then(|| normalize_lexical(path));
    let path = normalized.as_deref().unwrap_or(path);
    if let Some(home) = home
        && let Some(relative) = home_candidates(home, macos_aliases)
            .iter()
            .find_map(|candidate| path.strip_prefix(candidate).ok())
    {
        return if relative.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~/{}", relative.to_string_lossy())
        };
    }
    path.to_string_lossy().into_owned()
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    let mut is_absolute = false;
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => {
                is_absolute = true;
                normalized.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                );
                if can_pop {
                    normalized.pop();
                } else if !is_absolute {
                    normalized.push(component.as_os_str());
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

fn is_root_or_empty(path: &Path) -> bool {
    let mut components = path.components();
    match components.next() {
        None => true,
        Some(Component::RootDir) => components.next().is_none(),
        Some(Component::Prefix(_)) => {
            matches!(components.next(), None | Some(Component::RootDir))
                && components.next().is_none()
        }
        _ => false,
    }
}

fn home_candidates(home: &Path, macos_aliases: bool) -> Vec<PathBuf> {
    let normalized = normalize_lexical(home);
    if is_root_or_empty(&normalized) {
        return Vec::new();
    }

    if !macos_aliases {
        return vec![normalized];
    }

    // Strip the macOS data-volume firmlink first so `/private/{var,tmp,etc}`
    // aliases also apply to firmlink-prefixed homes.
    let canonical = if let Ok(rest) = normalized.strip_prefix(DATA_VOLUME_FIRMLINK) {
        let unlinked = Path::new("/").join(rest);
        if is_root_or_empty(&unlinked) {
            return Vec::new();
        }
        unlinked
    } else {
        normalized
    };

    let mut bases = vec![canonical.clone()];
    if let Ok(rest) = canonical.strip_prefix("/private") {
        let unprefixed = Path::new("/").join(rest);
        if MACOS_PRIVATE_ROOTS
            .iter()
            .any(|root| unprefixed.starts_with(root))
        {
            bases.push(unprefixed);
        }
    } else if MACOS_PRIVATE_ROOTS
        .iter()
        .any(|root| canonical.starts_with(root))
        && let Ok(rest) = canonical.strip_prefix("/")
    {
        bases.push(Path::new("/private").join(rest));
    }

    let mut expanded = Vec::with_capacity(bases.len() * 2);
    for base in bases {
        if let Ok(relative) = base.strip_prefix("/") {
            let firmlink = Path::new(DATA_VOLUME_FIRMLINK).join(relative);
            expanded.push(base);
            expanded.push(firmlink);
        } else {
            expanded.push(base);
        }
    }
    expanded
}

/// Splits an [`IpAddr`] into `(ipv4, ipv6)` event fields.
///
/// For IPv6 addresses carrying an embedded IPv4 address (IPv4-mapped, IPv4-compatible,
/// NAT64 `64:ff9b::/96`, IPv4-translated `::ffff:0:0:0/96`, 6to4 `2002::/16`, or Teredo
/// `2001::/32`), both `ipv4` and `ipv6` fields are populated.
pub fn address_fields(ip: IpAddr) -> (Option<String>, Option<String>) {
    match ip {
        IpAddr::V4(v4) => (Some(v4.to_string()), None),
        IpAddr::V6(v6) => (
            embedded_v4(v6).map(|v4| v4.to_string()),
            Some(v6.to_string()),
        ),
    }
}

fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let segments = v6.segments();
    let octets = v6.octets();
    let last_four = |mask: u8| {
        Ipv4Addr::new(
            octets[12] ^ mask,
            octets[13] ^ mask,
            octets[14] ^ mask,
            octets[15] ^ mask,
        )
    };
    // IPv4-compatible (`::` and `::1` are unspecified and loopback, not IPv4).
    if segments[..6] == [0, 0, 0, 0, 0, 0] && (segments[6] != 0 || segments[7] > 1) {
        return Some(last_four(0x00));
    }
    // NAT64 well-known prefix `64:ff9b::/96`.
    if segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(last_four(0x00));
    }
    // IPv4-translated `::ffff:0:0:0/96`.
    if segments[..6] == [0, 0, 0, 0, 0xffff, 0] {
        return Some(last_four(0x00));
    }
    // 6to4 `2002::/16`.
    if segments[0] == 0x2002 {
        let [a, b] = segments[1].to_be_bytes();
        let [c, d] = segments[2].to_be_bytes();
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    // Teredo `2001:0000::/32` (last 32 bits inverted).
    if segments[0] == 0x2001 && segments[1] == 0x0000 {
        return Some(last_four(0xff));
    }
    None
}

/// Constructs a Dogwood [`Event`] scoped to `identity` (`Box::Agent` / `Box::Resource`).
///
/// Field placement follows the Dogwood local-engine schema contract:
/// - `requestId` is written **only** to `logged` fields (never to `request_context`).
/// - Each `(name, value)` in `inputs` is written to **both** `logged` (`input.<name>`) and
///   `request_context` (`input.<name>`).
/// - `outputs` entries are written (to both `logged` and `request_context` under
///   `output.<name>`) **only** when `kind == "response"` ([`KIND_RESPONSE`]); they are
///   ignored for `"request"` and `"error"` events.
pub fn build_event(
    identity: &NodeIdentity,
    action: &str,
    kind: &str,
    request_id: &str,
    inputs: &[(&str, Value)],
    outputs: Option<&[(&str, Value)]>,
) -> Event {
    let mut builder = Event::builder_for(ACTION_NAMESPACE, action, kind)
        .principal_for(PRINCIPAL_TYPE, &identity.agent_id)
        .resource_for(RESOURCE_TYPE, &identity.group_id)
        .logged_field("requestId", Value::String(request_id.to_string()));

    for (name, value) in inputs {
        builder = builder.field("input", name, value.clone()).request_context(
            "input",
            name,
            value.clone(),
        );
    }

    if kind == KIND_RESPONSE
        && let Some(outs) = outputs
    {
        for (name, value) in outs {
            builder = builder
                .field("output", name, value.clone())
                .request_context("output", name, value.clone());
        }
    }

    builder.build()
}

/// Normalizes an MCP server name into its canonical Cedar namespace identifier.
///
/// Preserves ASCII alphanumeric characters and `_`, replacing all other characters with `_`.
/// Prepends `_` if empty or starting with an ASCII digit, and appends `_` for Cedar keywords.
pub fn mcp_action_namespace(server: &str) -> String {
    let mut identifier = String::with_capacity(server.len() + 1);
    for ch in server.chars() {
        identifier.push(if ch.is_ascii_alphanumeric() || ch == '_' {
            ch
        } else {
            '_'
        });
    }
    if identifier.as_bytes().first().is_none_or(u8::is_ascii_digit) {
        identifier.insert(0, '_');
    }
    if matches!(
        identifier.as_str(),
        "true" | "false" | "if" | "then" | "else" | "in" | "is" | "like" | "has" | "__cedar"
    ) {
        identifier.push('_');
    }
    identifier
}

/// Normalizes an MCP server glob pattern into a pattern suitable for matching Cedar namespaces,
/// preserving `*` wildcard characters while mapping non-identifier literals to `_`.
pub fn mcp_action_namespace_pattern(pattern: &str) -> String {
    if pattern == "*" || pattern == "**" {
        return pattern.to_string();
    }
    let mut out = String::with_capacity(pattern.len() + 1);
    for ch in pattern.chars() {
        out.push(if ch.is_ascii_alphanumeric() || ch == '_' || ch == '*' {
            ch
        } else {
            '_'
        });
    }
    if out.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        out.insert(0, '_');
    }
    if matches!(
        out.as_str(),
        "true" | "false" | "if" | "then" | "else" | "in" | "is" | "like" | "has" | "__cedar"
    ) {
        out.push('_');
    }
    out
}

/// Extracts `(server_namespace, tool_name)` when `event` is a per-tool namespaced MCP action
/// (`<ServerNs>::Action::"<tool>"` with `<ServerNs> != "Box"`).
pub fn extract_namespaced_mcp_action(event: &Event) -> Option<(&str, &str)> {
    let ns = event.namespace();
    if ns.len() == 2 && ns[1] == "Action" && !ns[0].is_empty() && ns[0] != "Box" {
        Some((ns[0].as_str(), event.action()))
    } else {
        None
    }
}

/// Constructs a Dogwood [`Event`] under a custom action `namespace` (for example
/// `&["orders_mcp", "Action"]`) with structured [`Value`] inputs and optional outputs.
///
/// - `requestId` is written only to `logged` fields (never to `request_context`).
/// - When `inputs` is [`Value::Object`], each entry is written to both `logged` (`input.<k>`)
///   and `request_context` (`input.<k>`). Empty objects still populate `input = {}`.
/// - When `kind == "response"` ([`KIND_RESPONSE`]) and `outputs` is `Some(Value::Object(_))`,
///   each entry is written to both `logged` (`output.<k>`) and `request_context` (`output.<k>`).
pub fn build_namespaced_event(
    identity: &NodeIdentity,
    namespace: &[&str],
    action: &str,
    kind: &str,
    request_id: &str,
    inputs: Value,
    outputs: Option<Value>,
) -> Event {
    let mut builder = Event::builder_for(namespace, action, kind)
        .principal_for(PRINCIPAL_TYPE, &identity.agent_id)
        .resource_for(RESOURCE_TYPE, &identity.group_id)
        .logged_field("requestId", Value::String(request_id.to_string()));

    match inputs {
        Value::Object(map) if map.is_empty() => {
            builder = builder
                .logged_field("input", Value::Object(std::collections::BTreeMap::new()))
                .request_context_field("input", Value::Object(std::collections::BTreeMap::new()));
        }
        Value::Object(map) => {
            for (name, value) in map {
                builder = builder
                    .field("input", &name, value.clone())
                    .request_context("input", &name, value);
            }
        }
        other => {
            builder = builder
                .logged_field("input", other.clone())
                .request_context_field("input", other);
        }
    }

    if kind == KIND_RESPONSE
        && let Some(out_val) = outputs
    {
        match out_val {
            Value::Object(map) if map.is_empty() => {
                builder = builder
                    .logged_field("output", Value::Object(std::collections::BTreeMap::new()))
                    .request_context_field(
                        "output",
                        Value::Object(std::collections::BTreeMap::new()),
                    );
            }
            Value::Object(map) => {
                for (name, value) in map {
                    builder = builder
                        .field("output", &name, value.clone())
                        .request_context("output", &name, value);
                }
            }
            other => {
                builder = builder
                    .logged_field("output", other.clone())
                    .request_context_field("output", other);
            }
        }
    }

    builder.build()
}

/// Extracts the entity ID from a top-level event scope attribute (e.g. `"principal"` or `"resource"`).
pub fn extract_entity_id(event: &Event, scope_attr_name: &str) -> Option<String> {
    match event.scope_attr(scope_attr_name, &[]) {
        Some(Value::Entity { id, .. }) => Some(id),
        _ => None,
    }
}

/// Extracts the logged `requestId` string from a Dogwood [`Event`].
pub fn extract_request_id(event: &Event) -> Option<String> {
    match event.field_path(&["requestId".to_string()]) {
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{event_from_json, event_to_json};

    #[test]
    fn reported_path_handles_home_firmlink_and_private_aliases() {
        let home = Some(Path::new("/workspace/me"));
        assert_eq!(
            reported_path_with(Path::new("/workspace/me"), home, true),
            "~"
        );
        assert_eq!(
            reported_path_with(Path::new("/workspace/me/proj/.env"), home, true),
            "~/proj/.env"
        );
        assert_eq!(
            reported_path_with(Path::new("/workspace/meow/.env"), home, true),
            "/workspace/meow/.env"
        );
        assert_eq!(
            reported_path_with(
                Path::new("/System/Volumes/Data/workspace/me/proj/.env"),
                home,
                true
            ),
            "~/proj/.env"
        );
        assert_eq!(
            reported_path_with(
                Path::new("/System/Volumes/Data/workspace/me/proj/.env"),
                home,
                false
            ),
            "/System/Volumes/Data/workspace/me/proj/.env"
        );
        assert_eq!(
            reported_path_with(
                Path::new("/System/Volumes/Data/workspace/meow/x"),
                home,
                true
            ),
            "/System/Volumes/Data/workspace/meow/x"
        );

        let firmlink_home = Some(Path::new("/System/Volumes/Data/workspace/me"));
        assert_eq!(
            reported_path_with(Path::new("/workspace/me/proj/.env"), firmlink_home, true),
            "~/proj/.env"
        );
        assert_eq!(
            reported_path_with(Path::new("/workspace/me"), firmlink_home, true),
            "~"
        );
        assert_eq!(
            reported_path_with(
                Path::new("/System/Volumes/Data/workspace/me/proj/.env"),
                firmlink_home,
                true
            ),
            "~/proj/.env"
        );
        assert_eq!(
            reported_path_with(Path::new("/workspace/me/proj/.env"), firmlink_home, false),
            "/workspace/me/proj/.env"
        );

        let var_home = Some(Path::new("/var/folders/tmp1"));
        assert_eq!(
            reported_path_with(
                Path::new("/private/var/folders/tmp1/proj/.env"),
                var_home,
                true
            ),
            "~/proj/.env"
        );
        assert_eq!(
            reported_path_with(
                Path::new("/System/Volumes/Data/private/var/folders/tmp1/proj/.env"),
                var_home,
                true
            ),
            "~/proj/.env"
        );

        let private_home = Some(Path::new("/private/var/folders/tmp1"));
        assert_eq!(
            reported_path_with(Path::new("/var/folders/tmp1/proj/.env"), private_home, true),
            "~/proj/.env"
        );

        let firmlink_private_home =
            Some(Path::new("/System/Volumes/Data/private/var/folders/tmp1"));
        assert_eq!(
            reported_path_with(
                Path::new("/var/folders/tmp1/proj/.env"),
                firmlink_private_home,
                true
            ),
            "~/proj/.env"
        );
        assert_eq!(
            reported_path_with(
                Path::new("/System/Volumes/Data/var/folders/tmp1/proj/.env"),
                firmlink_private_home,
                true
            ),
            "~/proj/.env"
        );

        let firmlink_var_home = Some(Path::new("/System/Volumes/Data/var/folders/tmp1"));
        assert_eq!(
            reported_path_with(
                Path::new("/private/var/folders/tmp1/proj/.env"),
                firmlink_var_home,
                true
            ),
            "~/proj/.env"
        );

        assert_eq!(
            reported_path_with(Path::new("/etc/hosts"), None, true),
            "/etc/hosts"
        );
    }

    #[test]
    fn reported_path_lexically_normalizes_absolute_paths() {
        let home = Some(Path::new("/workspace/me"));
        assert_eq!(
            reported_path(Path::new("/workspace/me/proj/../../../../etc/passwd"), home),
            "/etc/passwd"
        );
        assert_eq!(
            reported_path(Path::new("/workspace/me/proj/sub/../.env"), home),
            "~/proj/.env"
        );
        assert_eq!(
            reported_path(Path::new("/workspace/me/proj/./sub/../.env"), None),
            "/workspace/me/proj/.env"
        );
        assert_eq!(
            reported_path(Path::new("/a/b/../../../../etc/passwd"), None),
            "/etc/passwd"
        );
        assert_eq!(reported_path(Path::new("/workspace/me/proj/.."), home), "~");
        assert_eq!(
            reported_path_with(
                Path::new("/System/Volumes/Data/workspace/me/proj/../../../etc/passwd"),
                home,
                true
            ),
            "/System/Volumes/Data/etc/passwd"
        );
    }

    #[test]
    fn reported_path_never_folds_root_or_empty_home() {
        assert_eq!(
            reported_path(Path::new("/etc/passwd"), Some(Path::new("/"))),
            "/etc/passwd"
        );
        assert_eq!(reported_path(Path::new("/"), Some(Path::new("/"))), "/");
        for root_like in [
            Path::new("/"),
            Path::new("///"),
            Path::new("/."),
            Path::new("/.."),
            Path::new("/tmp/.."),
            Path::new(""),
            Path::new("."),
        ] {
            assert_eq!(
                reported_path_with(Path::new("/etc/passwd"), Some(root_like), true),
                "/etc/passwd",
                "{root_like:?}"
            );
            assert_eq!(
                reported_path_with(Path::new("/etc/passwd"), Some(root_like), false),
                "/etc/passwd",
                "{root_like:?}"
            );
        }
        assert_eq!(
            reported_path_with(
                Path::new("/etc/passwd"),
                Some(Path::new("/System/Volumes/Data")),
                true
            ),
            "/etc/passwd"
        );
        assert_eq!(
            reported_path_with(
                Path::new("/System/Volumes/Data/etc/passwd"),
                Some(Path::new("/System/Volumes/Data/")),
                true
            ),
            "/System/Volumes/Data/etc/passwd"
        );
    }

    #[test]
    fn node_identity_trims_normalizes_and_validates() {
        let defaulted = NodeIdentity::new("agent-a", "   ");
        assert_eq!(defaulted.agent_id, "agent-a");
        assert_eq!(defaulted.group_id, DEFAULT_GROUP_ID);
        assert!(defaulted.validate().is_ok());

        let trimmed = NodeIdentity::new("  agent-b\t", "\n team-alpha  ");
        assert_eq!(trimmed.agent_id, "agent-b");
        assert_eq!(trimmed.group_id, "team-alpha");
        assert!(trimmed.validate().is_ok());

        let empty_agent = NodeIdentity::new("", "team-alpha");
        assert_eq!(empty_agent.agent_id, "");
        assert!(empty_agent.validate().is_err());

        let blank_agent = NodeIdentity::new("   \t\n ", "team-alpha");
        assert_eq!(blank_agent.agent_id, "");
        assert!(blank_agent.validate().is_err());

        let manual_blank_group = NodeIdentity {
            agent_id: "agent-a".to_string(),
            group_id: "   ".to_string(),
        };
        assert!(manual_blank_group.validate().is_err());
    }

    #[test]
    fn address_fields_matches_box_address_rules() {
        let parse = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            address_fields(parse("169.254.169.254")),
            (Some("169.254.169.254".to_string()), None)
        );
        for (literal, wire) in [
            ("::ffff:169.254.169.254", "::ffff:169.254.169.254"),
            ("::ffff:a9fe:a9fe", "::ffff:169.254.169.254"),
            ("::169.254.169.254", "::a9fe:a9fe"),
            ("64:ff9b::169.254.169.254", "64:ff9b::a9fe:a9fe"),
            ("::ffff:0:169.254.169.254", "::ffff:0:a9fe:a9fe"),
            ("2002:a9fe:a9fe::", "2002:a9fe:a9fe::"),
            ("2001:0:0:0:0:0:5601:5601", "2001::5601:5601"),
        ] {
            assert_eq!(
                address_fields(parse(literal)),
                (Some("169.254.169.254".to_string()), Some(wire.to_string())),
                "{literal}"
            );
        }
        assert_eq!(
            address_fields(parse("FD00:00EC:0000:0000:0000:0000:0000:0254")),
            (None, Some("fd00:ec::254".to_string()))
        );
        assert_eq!(address_fields(parse("::")), (None, Some("::".to_string())));
        assert_eq!(
            address_fields(parse("::1")),
            (None, Some("::1".to_string()))
        );
    }

    #[test]
    fn build_event_roundtrips_json_and_extracts_scope_entities() {
        let id = NodeIdentity::new("agent-\"a\"\\1", "team-alpha");
        let req = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-1",
            &[
                ("path", Value::String("~/proj/.env".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            // Must be ignored for non-response events.
            Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );

        assert_eq!(req.action(), ACTION_FS_READ);
        assert_eq!(req.kind(), KIND_REQUEST);
        assert_eq!(req.field("output", "result"), None);
        assert_eq!(
            req.request_context_path(&["output".into(), "result".into()]),
            None
        );
        assert_eq!(req.request_context_path(&["requestId".into()]), None);
        assert_eq!(extract_request_id(&req).as_deref(), Some("req-1"));
        assert_eq!(
            extract_entity_id(&req, "principal").as_deref(),
            Some("agent-\"a\"\\1")
        );
        assert_eq!(
            extract_entity_id(&req, "resource").as_deref(),
            Some("team-alpha")
        );

        let json = event_to_json(&req);
        let decoded = event_from_json(&json, 123_456_789).unwrap();
        assert_eq!(decoded.timestamp(), 123_456_789);
        assert_eq!(decoded.action(), ACTION_FS_READ);
        assert_eq!(decoded.kind(), KIND_REQUEST);
        assert_eq!(
            extract_entity_id(&decoded, "principal").as_deref(),
            Some("agent-\"a\"\\1")
        );
        assert_eq!(
            extract_entity_id(&decoded, "resource").as_deref(),
            Some("team-alpha")
        );
        assert_eq!(extract_request_id(&decoded).as_deref(), Some("req-1"));
        assert_eq!(
            decoded.field("input", "path"),
            Some(&Value::String("~/proj/.env".to_string()))
        );
        assert_eq!(
            decoded.request_context_path(&["input".into(), "path".into()]),
            Some(&Value::String("~/proj/.env".to_string()))
        );

        let resp = build_event(
            &id,
            ACTION_FS_READ,
            KIND_RESPONSE,
            "req-1",
            &[
                ("path", Value::String("~/proj/.env".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        let resp_decoded = event_from_json(&event_to_json(&resp), 123_456_790).unwrap();
        assert_eq!(
            resp_decoded.field("output", "result"),
            Some(&entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))
        );
        assert_eq!(
            resp_decoded.request_context_path(&["output".into(), "result".into()]),
            Some(&entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))
        );

        let err = build_event(
            &id,
            ACTION_FS_READ,
            KIND_ERROR,
            "req-1",
            &[("path", Value::String("~/proj/.env".to_string()))],
            Some(&[("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))]),
        );
        assert_eq!(err.field("output", "result"), None);
    }

    #[test]
    fn clamp_len_saturates_to_i64_max() {
        assert_eq!(clamp_len(0), 0);
        assert_eq!(clamp_len(42), 42);
        assert_eq!(clamp_len(usize::MAX), i64::MAX);
    }

    #[test]
    fn build_namespaced_event_roundtrips_structured_inputs_and_outputs() {
        assert_eq!(mcp_action_namespace("orders-mcp"), "orders_mcp");
        assert_eq!(mcp_action_namespace("99-notify"), "_99_notify");
        assert_eq!(mcp_action_namespace("if"), "if_");
        assert_eq!(mcp_action_namespace_pattern("orders-*"), "orders_*");
        assert_eq!(mcp_action_namespace_pattern("*"), "*");

        let id = NodeIdentity::new("alice", "acme");
        let mut inputs = std::collections::BTreeMap::new();
        inputs.insert("order_id".to_string(), Value::String("ord-42".to_string()));
        inputs.insert("amount".to_string(), Value::Int(150));

        let mut outputs = std::collections::BTreeMap::new();
        outputs.insert("outcome".to_string(), Value::String("approved".to_string()));
        outputs.insert(
            "content_sha256".to_string(),
            Value::String("deadbeef".to_string()),
        );

        let req = build_namespaced_event(
            &id,
            &["orders_mcp", "Action"],
            "create_order",
            KIND_REQUEST,
            "req-ns-1",
            Value::Object(inputs.clone()),
            Some(Value::Object(outputs.clone())),
        );
        assert_eq!(req.namespace(), &["orders_mcp", "Action"]);
        assert_eq!(req.action(), "create_order");
        assert_eq!(
            extract_namespaced_mcp_action(&req),
            Some(("orders_mcp", "create_order"))
        );
        assert_eq!(
            req.field("input", "order_id"),
            Some(&Value::String("ord-42".to_string()))
        );
        assert_eq!(req.field("output", "outcome"), None);

        let req_rt = event_from_json(&event_to_json(&req), 1_000).unwrap();
        assert_eq!(
            extract_namespaced_mcp_action(&req_rt),
            Some(("orders_mcp", "create_order"))
        );
        assert_eq!(req_rt.field("input", "amount"), Some(&Value::Int(150)));
        assert_eq!(extract_request_id(&req_rt).as_deref(), Some("req-ns-1"));

        let resp = build_namespaced_event(
            &id,
            &["orders_mcp", "Action"],
            "create_order",
            KIND_RESPONSE,
            "req-ns-1",
            Value::Object(inputs),
            Some(Value::Object(outputs)),
        );
        let resp_rt = event_from_json(&event_to_json(&resp), 1_001).unwrap();
        assert_eq!(
            resp_rt.field("output", "outcome"),
            Some(&Value::String("approved".to_string()))
        );
        assert_eq!(
            resp_rt.request_context_path(&["output".into(), "content_sha256".into()]),
            Some(&Value::String("deadbeef".to_string()))
        );

        let box_ev = build_event(&id, ACTION_MCP_CALL, KIND_REQUEST, "req-box", &[], None);
        assert_eq!(extract_namespaced_mcp_action(&box_ev), None);
    }
}
