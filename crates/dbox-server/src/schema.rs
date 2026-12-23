use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use dbox_proto::{McpSchemaEntry, mcp_action_namespace, project_label_classes, sha256_hex};
use dogwood_language::{PolicySchema, ServiceSchema, Value};

const ACTIONS_CEDARSCHEMA: &str =
    include_str!("../../../../grimsel-box/crates/policy/schema/actions.cedarschema");
const EVENTS_DWSCHEMA: &str =
    include_str!("../../../../grimsel-box/crates/policy/schema/events.dwschema");

/// Semantic version tag for the Grimsel Cedar/Dogwood schema contract.
pub(crate) const GRIMSEL_SCHEMA_VERSION: &str = "2.1.0";

const EXPECTED_CALLER_RESOURCE_DECLS: usize = 3;
const EXPECTED_CONTEXT_DECLS: usize = 11;
const EXPECTED_AGENT_ENTITY_DECLS: usize = 1;

const MCP_CALL_OUTPUT_EXTENSION: &str = r#"
type McpCallOutput = {
  outcome?: String,
  content_sha256?: String,
  scope?: String
};
"#;

// Note on schema stability: `AgentHandoffInput.to_group` and `AgentMessageInput.to_group`
// carry the target workspace/group identifier and keep the field name `to_group` for
// Cedar schema backward compatibility across existing `.dw` policies.
const DBOX_SCHEMA_EXTENSION: &str = r#"
type DboxDelegation = {
  origin: String,
  chain: Set<String>,
  hop_count: Long,
  scopes: Set<String>,
  task_id: String,
  in_scope: Bool,
  clearance?: Set<String>
};
type DboxTransition = {
  object_version: Long,
  from_conf: Set<String>,
  to_conf: Set<String>,
  removed_conf: Set<String>,
  from_conf_classes: Set<String>,
  removed_conf_classes: Set<String>,
  from_integ: Set<String>,
  to_integ: Set<String>,
  removed_integ: Set<String>,
  from_integ_classes: Set<String>,
  removed_integ_classes: Set<String>,
  provenance_clean: Bool,
  approval_verified: Bool,
  submitter: String,
  requester: String,
  approver: String
};
type DboxCtx = {
  delegation?: DboxDelegation,
  direct_roles: Set<String>,
  conf: Set<String>,
  integ: Set<String>,
  conf_classes: Set<String>,
  integ_classes: Set<String>,
  payload_conf: Set<String>,
  payload_integ: Set<String>,
  payload_conf_classes: Set<String>,
  payload_integ_classes: Set<String>,
  res_conf?: Set<String>,
  res_integ?: Set<String>,
  res_tags?: Set<String>,
  scoped_targets: Set<String>,
  scoped_channels: Set<String>,
  scoped_pair_matched: Bool,
  transition?: DboxTransition,
  risk: Long
};
type AgentHandoffInput = {
  from_agent: String,
  to_agent: String,
  to_group: String,
  task_id: String,
  session_id?: String,
  direction?: String,
  message_id?: String,
  content_sha256?: String
};
type AgentMessageInput = {
  from_agent: String,
  to_agent: String,
  to_group: String,
  task_id: String,
  channel?: String,
  session_id?: String,
  message_id?: String,
  content_sha256?: String
};
type TaintDeclassifyInput = {
  object_id: String,
  content_sha256: String,
  requester: String,
  approver: String,
  reason: String
};
type TaintEndorseInput = {
  object_id: String,
  content_sha256: String,
  requester: String,
  approver: String,
  reason: String
};
action "agent:handoff" appliesTo {
  principal: Agent,
  resource: Resource,
  context: { input: AgentHandoffInput, dbox?: DboxCtx }
};
action "agent:message" appliesTo {
  principal: Agent,
  resource: Resource,
  context: { input: AgentMessageInput, dbox?: DboxCtx }
};
action "taint:declassify" appliesTo {
  principal: Agent,
  resource: Resource,
  context: { input: TaintDeclassifyInput, dbox?: DboxCtx }
};
action "taint:endorse" appliesTo {
  principal: Agent,
  resource: Resource,
  context: { input: TaintEndorseInput, dbox?: DboxCtx }
};
action "operation:review_status" appliesTo {
  principal: [Agent],
  resource: [Resource],
  context: {
    input: {
      completion_id: Long,
      status: String,
      object_ref: String,
      path: String
    },
    dbox?: DboxCtx
  }
};
"#;

/// Loaded and augmented Dogwood service and Cedar action schemas for `grimsel`.
#[derive(Debug, Clone)]
pub(crate) struct BoxSchemas {
    pub(crate) service: ServiceSchema,
    pub(crate) policy: PolicySchema,
    pub(crate) action_schema: String,
    pub(crate) event_schema: String,
    pub(crate) schema_hash: String,
    pub(crate) mcp_fragments: Vec<McpSchemaEntry>,
    pub(crate) mcp_namespace_to_server: BTreeMap<String, String>,
}

/// Verified delegation context injected into `context.dbox.delegation` during authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DboxDelegationCtx {
    pub(crate) origin: String,
    pub(crate) chain: Vec<String>,
    pub(crate) hop_count: i64,
    pub(crate) scopes: Vec<String>,
    pub(crate) task_id: String,
    pub(crate) in_scope: bool,
    pub(crate) clearance: Vec<String>,
}

/// Kernel-verified label transition facts injected into `context.dbox.transition` during
/// internal PDP evaluation of `taint:declassify` and `taint:endorse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DboxTransitionCtx {
    pub(crate) object_version: i64,
    pub(crate) from_conf: BTreeSet<String>,
    pub(crate) to_conf: BTreeSet<String>,
    pub(crate) removed_conf: BTreeSet<String>,
    pub(crate) from_integ: BTreeSet<String>,
    pub(crate) to_integ: BTreeSet<String>,
    pub(crate) removed_integ: BTreeSet<String>,
    pub(crate) provenance_clean: bool,
    pub(crate) approval_verified: bool,
    pub(crate) submitter: String,
    pub(crate) requester: String,
    pub(crate) approver: String,
}

/// Unified trusted input to [`build_dbox_context_value`], shared across all authorization
/// paths (normal decide, RO fast path, safe write path, upstream `Cedar_nt`, internal
/// `taint:declassify`/`endorse`, and shadow replay).
#[derive(Debug, Clone)]
pub(crate) struct DboxContextInput<'a> {
    pub(crate) delegation: Option<&'a DboxDelegationCtx>,
    pub(crate) direct_roles: &'a BTreeSet<String>,
    pub(crate) conf: &'a BTreeSet<String>,
    pub(crate) integ: &'a BTreeSet<String>,
    pub(crate) payload_conf: &'a BTreeSet<String>,
    pub(crate) payload_integ: &'a BTreeSet<String>,
    pub(crate) res_conf: Option<&'a BTreeSet<String>>,
    pub(crate) res_integ: Option<&'a BTreeSet<String>>,
    pub(crate) res_tags: Option<&'a BTreeSet<String>>,
    pub(crate) scoped_targets: Option<&'a BTreeSet<String>>,
    pub(crate) scoped_channels: Option<&'a BTreeSet<String>>,
    pub(crate) scoped_pair_matched: bool,
    pub(crate) transition: Option<&'a DboxTransitionCtx>,
    pub(crate) risk: i64,
}

fn str_set_value(set: &BTreeSet<String>) -> Value {
    Value::Array(set.iter().cloned().map(Value::String).collect())
}

/// Builds a Cedar-compatible [`Value`] matching the `Box::DboxCtx` schema record.
///
/// Every evaluation path MUST construct `context.dbox` through this single helper so
/// label class projections (`conf_classes`, `integ_classes`, `payload_*_classes`,
/// `from_conf_classes`, `removed_conf_classes`, `from_integ_classes`,
/// `removed_integ_classes`) and always-populated `res_tags` remain 100% consistent.
pub(crate) fn build_dbox_context_value(input: &DboxContextInput<'_>) -> Value {
    let mut ctx = BTreeMap::new();
    if let Some(deleg) = input.delegation {
        let mut deleg_map = BTreeMap::new();
        deleg_map.insert("origin".to_string(), Value::String(deleg.origin.clone()));
        deleg_map.insert(
            "chain".to_string(),
            Value::Array(deleg.chain.iter().cloned().map(Value::String).collect()),
        );
        deleg_map.insert("hop_count".to_string(), Value::Int(deleg.hop_count));
        deleg_map.insert(
            "scopes".to_string(),
            Value::Array(deleg.scopes.iter().cloned().map(Value::String).collect()),
        );
        deleg_map.insert("task_id".to_string(), Value::String(deleg.task_id.clone()));
        deleg_map.insert("in_scope".to_string(), Value::Bool(deleg.in_scope));
        if !deleg.clearance.is_empty() {
            deleg_map.insert(
                "clearance".to_string(),
                Value::Array(deleg.clearance.iter().cloned().map(Value::String).collect()),
            );
        }
        ctx.insert("delegation".to_string(), Value::Object(deleg_map));
    }

    let conf_classes = project_label_classes(input.conf);
    let integ_classes = project_label_classes(input.integ);
    let payload_conf_classes = project_label_classes(input.payload_conf);
    let payload_integ_classes = project_label_classes(input.payload_integ);

    ctx.insert(
        "direct_roles".to_string(),
        str_set_value(input.direct_roles),
    );
    ctx.insert("conf".to_string(), str_set_value(input.conf));
    ctx.insert("integ".to_string(), str_set_value(input.integ));
    ctx.insert("conf_classes".to_string(), str_set_value(&conf_classes));
    ctx.insert("integ_classes".to_string(), str_set_value(&integ_classes));
    ctx.insert(
        "payload_conf".to_string(),
        str_set_value(input.payload_conf),
    );
    ctx.insert(
        "payload_integ".to_string(),
        str_set_value(input.payload_integ),
    );
    ctx.insert(
        "payload_conf_classes".to_string(),
        str_set_value(&payload_conf_classes),
    );
    ctx.insert(
        "payload_integ_classes".to_string(),
        str_set_value(&payload_integ_classes),
    );

    if let Some(rc) = input.res_conf {
        ctx.insert("res_conf".to_string(), str_set_value(rc));
    }
    if let Some(ri) = input.res_integ {
        ctx.insert("res_integ".to_string(), str_set_value(ri));
    }
    // Always populate `res_tags`, `scoped_targets`, and `scoped_channels` (empty sets when
    // unmatched) so policy checks never trigger missing-attribute runtime errors and fail closed.
    let empty_set = BTreeSet::new();
    ctx.insert(
        "res_tags".to_string(),
        str_set_value(input.res_tags.unwrap_or(&empty_set)),
    );
    ctx.insert(
        "scoped_targets".to_string(),
        str_set_value(input.scoped_targets.unwrap_or(&empty_set)),
    );
    ctx.insert(
        "scoped_channels".to_string(),
        str_set_value(input.scoped_channels.unwrap_or(&empty_set)),
    );
    ctx.insert(
        "scoped_pair_matched".to_string(),
        Value::Bool(input.scoped_pair_matched),
    );
    if let Some(tx) = input.transition {
        let from_conf_classes = project_label_classes(&tx.from_conf);
        let removed_conf_classes = project_label_classes(&tx.removed_conf);
        let from_integ_classes = project_label_classes(&tx.from_integ);
        let removed_integ_classes = project_label_classes(&tx.removed_integ);
        let mut tx_map = BTreeMap::new();
        tx_map.insert("object_version".to_string(), Value::Int(tx.object_version));
        tx_map.insert("from_conf".to_string(), str_set_value(&tx.from_conf));
        tx_map.insert("to_conf".to_string(), str_set_value(&tx.to_conf));
        tx_map.insert("removed_conf".to_string(), str_set_value(&tx.removed_conf));
        tx_map.insert(
            "from_conf_classes".to_string(),
            str_set_value(&from_conf_classes),
        );
        tx_map.insert(
            "removed_conf_classes".to_string(),
            str_set_value(&removed_conf_classes),
        );
        tx_map.insert("from_integ".to_string(), str_set_value(&tx.from_integ));
        tx_map.insert("to_integ".to_string(), str_set_value(&tx.to_integ));
        tx_map.insert(
            "removed_integ".to_string(),
            str_set_value(&tx.removed_integ),
        );
        tx_map.insert(
            "from_integ_classes".to_string(),
            str_set_value(&from_integ_classes),
        );
        tx_map.insert(
            "removed_integ_classes".to_string(),
            str_set_value(&removed_integ_classes),
        );
        tx_map.insert(
            "provenance_clean".to_string(),
            Value::Bool(tx.provenance_clean),
        );
        tx_map.insert(
            "approval_verified".to_string(),
            Value::Bool(tx.approval_verified),
        );
        tx_map.insert("submitter".to_string(), Value::String(tx.submitter.clone()));
        tx_map.insert("requester".to_string(), Value::String(tx.requester.clone()));
        tx_map.insert("approver".to_string(), Value::String(tx.approver.clone()));
        ctx.insert("transition".to_string(), Value::Object(tx_map));
    }
    ctx.insert("risk".to_string(), Value::Int(input.risk));
    Value::Object(ctx)
}

fn source_declares_type(source: &str, type_name: &str) -> bool {
    source.lines().any(|line| {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("type") else {
            return false;
        };
        if !rest.starts_with(char::is_whitespace) {
            return false;
        }
        let after_ws = rest.trim_start();
        let Some(tail) = after_ws.strip_prefix(type_name) else {
            return false;
        };
        tail.is_empty()
            || tail.starts_with(char::is_whitespace)
            || tail.starts_with('=')
            || tail.starts_with('{')
    })
}

/// Scans Cedar schema text respecting `//` line comments and `"..."` string literals,
/// returning `(open_brace_byte_idx, close_brace_byte_idx)` for the matching `{ ... }` block
/// starting at `open_idx`.
fn find_matching_brace(source: &str, open_idx: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    if bytes.get(open_idx) != Some(&b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// Extracts all top-level `namespace <Name> { ... }` blocks from `source` as
/// `(namespace_name, open_brace_idx, close_brace_idx)`.
/// Finds all top-level `namespace <Name> { ... }` blocks, returning
/// `(name, ns_keyword_start, open_brace_idx, close_brace_idx)`.
fn find_namespace_blocks(source: &str) -> Result<Vec<(String, usize, usize, usize)>, String> {
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut blocks = Vec::new();
    while i < bytes.len() {
        // Skip whitespace, line comments, and string literals.
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if source[i..].starts_with("namespace")
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            && bytes
                .get(i + "namespace".len())
                .is_some_and(|b| b.is_ascii_whitespace())
        {
            let ns_start = i;
            let mut j = i + "namespace".len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let name_start = j;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b':')
            {
                j += 1;
            }
            let ns_name = source[name_start..j].trim().to_string();
            if ns_name.is_empty() {
                return Err("missing namespace name after `namespace` keyword".to_string());
            }
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) != Some(&b'{') {
                return Err(format!("expected '{{' after `namespace {ns_name}`"));
            }
            let close_idx = find_matching_brace(source, j)
                .ok_or_else(|| format!("unclosed brace in `namespace {ns_name}`"))?;
            blocks.push((ns_name, ns_start, j, close_idx));
            i = close_idx + 1;
            continue;
        }
        i += 1;
    }
    Ok(blocks)
}

fn has_non_comment_tokens(slice: &str) -> bool {
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else {
            return true;
        }
    }
    false
}

/// Extracts the single non-`Box` Cedar namespace declared in an MCP schema fragment,
/// rejecting any top-level declarations outside that single namespace block.
pub(crate) fn extract_mcp_fragment_namespace(schema_cedar: &str) -> Result<String, String> {
    let blocks = find_namespace_blocks(schema_cedar)?;
    if blocks.len() != 1 {
        return Err(format!(
            "MCP schema fragment must declare exactly one `namespace <Name> {{ ... }}` block, found {}",
            blocks.len()
        ));
    }
    let (ref ns, ns_start, _, close_idx) = blocks[0];
    if has_non_comment_tokens(&schema_cedar[..ns_start])
        || has_non_comment_tokens(&schema_cedar[close_idx + 1..])
    {
        return Err(
            "MCP schema fragment must not contain top-level declarations outside its single namespace block"
                .to_string(),
        );
    }
    if ns == "Box" || ns.starts_with("Box::") {
        return Err("MCP schema fragment must not declare reserved namespace `Box`".to_string());
    }
    if ns.contains("::") || !is_valid_cedar_ident(ns) {
        return Err(format!(
            "MCP schema fragment namespace `{ns}` must be a single valid Cedar identifier"
        ));
    }
    Ok(ns.clone())
}

fn is_valid_cedar_ident(ident: &str) -> bool {
    let mut chars = ident.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn starts_with_field_colon(rest: &str) -> bool {
    (rest.starts_with(':') && !rest.starts_with("::"))
        || (rest.starts_with("?:") && !rest.starts_with("?::"))
}

/// Checks whether a Cedar record body `{ ... }` (excluding its outer braces) declares a
/// top-level attribute named `attr` (at brace depth 0).
fn record_body_has_top_level_field(body: &str, attr: &str) -> bool {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        let end = i;
                        i += 1;
                        if depth == 0 && &body[start..end] == attr {
                            let rest = body[i..].trim_start();
                            if starts_with_field_colon(rest) {
                                return true;
                            }
                        }
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b if depth == 0 && (b.is_ascii_alphabetic() || b == b'_') => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if &body[start..i] == attr {
                    let rest = body[i..].trim_start();
                    if starts_with_field_colon(rest) {
                        return true;
                    }
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Computes the separator prefix to prepend when inserting a new field at the end of a Cedar
/// record or `appliesTo` body, ignoring trailing `//` line comments so trailing commas or
/// comment-only bodies do not receive extraneous commas.
fn record_body_insertion_prefix(body: &str) -> &'static str {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut last_code_byte: Option<u8> = None;
    let mut ended_in_comment = false;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                if i >= bytes.len() {
                    ended_in_comment = true;
                }
            }
            b'"' => {
                last_code_byte = Some(b'"');
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b if b.is_ascii_whitespace() => {
                i += 1;
            }
            b => {
                last_code_byte = Some(b);
                i += 1;
            }
        }
    }
    match (last_code_byte, ended_in_comment) {
        (None, true) | (Some(b','), true) => "\n",
        (None, false) | (Some(b','), false) => " ",
        (Some(_), true) => "\n, ",
        (Some(_), false) => ", ",
    }
}

/// Finds the byte range `(open_brace, close_brace)` of a top-level attribute whose type is an
/// inline record (`<attr>: { ... }` or `<attr>?: { ... }`) inside a Cedar record or `appliesTo`
/// body (excluding outer braces).
fn find_top_level_record_field(body: &str, attr: &str) -> Option<(usize, usize)> {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                let mut end = None;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        end = Some(i);
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if depth == 0
                    && let Some(end_idx) = end
                    && &body[start..end_idx] == attr
                    && let Some(range) = parse_field_inline_record(body, i)
                {
                    return Some(range);
                }
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b if depth == 0 && (b.is_ascii_alphabetic() || b == b'_') => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if &body[start..i] == attr
                    && let Some(range) = parse_field_inline_record(body, i)
                {
                    return Some(range);
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn parse_field_inline_record(body: &str, after_name: usize) -> Option<(usize, usize)> {
    let bytes = body.as_bytes();
    let mut j = after_name;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if bytes.get(j) == Some(&b'?') {
        j += 1;
    }
    if bytes.get(j) != Some(&b':') {
        return None;
    }
    j += 1;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if bytes.get(j) == Some(&b'{') {
        find_matching_brace(body, j).map(|close| (j, close))
    } else {
        None
    }
}

/// Finds the byte range `(open_brace, close_brace)` of a top-level `type <type_name> = { ... }`
/// declaration inside `source` (at brace depth 0).
fn find_type_record_body(source: &str, type_name: &str) -> Option<(usize, usize)> {
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b if depth == 0 && (b.is_ascii_alphabetic() || b == b'_') => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if &source[start..i] == "type" {
                    let mut j = i;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    let name_start = j;
                    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_')
                    {
                        j += 1;
                    }
                    if &source[name_start..j] == type_name {
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if bytes.get(j) == Some(&b'=') {
                            j += 1;
                            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                                j += 1;
                            }
                            if bytes.get(j) == Some(&b'{')
                                && let Some(close) = find_matching_brace(source, j)
                            {
                                return Some((j, close));
                            }
                        }
                    }
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// Idempotently ensures that a `type <type_name> = { ... }` declaration inside `source`
/// includes `field_name` (inserting `field_decl` when absent).
fn ensure_type_record_field(
    source: &str,
    type_name: &str,
    field_name: &str,
    field_decl: &str,
) -> String {
    let Some((open, close)) = find_type_record_body(source, type_name) else {
        return source.to_string();
    };
    let rec_body = &source[open + 1..close];
    if record_body_has_top_level_field(rec_body, field_name) {
        return source.to_string();
    }
    let trimmed = rec_body.trim_end();
    let mut out = String::with_capacity(source.len() + field_decl.len() + 16);
    if trimmed.is_empty() {
        out.push_str(&source[..close]);
        out.push_str("  ");
        out.push_str(field_decl);
        out.push('\n');
        out.push_str(&source[close..]);
    } else if trimmed.ends_with(',') {
        out.push_str(&source[..close]);
        if !rec_body.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("  ");
        out.push_str(field_decl);
        out.push('\n');
        out.push_str(&source[close..]);
    } else {
        let last_line = trimmed.rsplit('\n').next().unwrap_or(trimmed);
        if last_line.contains("//") {
            out.push_str(&source[..close]);
            if !rec_body.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(",\n  ");
            out.push_str(field_decl);
            out.push('\n');
            out.push_str(&source[close..]);
        } else {
            let insert_at = open + 1 + trimmed.len();
            out.push_str(&source[..insert_at]);
            out.push_str(",\n  ");
            out.push_str(field_decl);
            out.push_str(&source[insert_at..]);
        }
    }
    out
}

/// Injects `output?: Box::McpCallOutput` (when absent), `scope?: String` into inline
/// `output?: { ... }` records (when absent), and `dbox?: Box::DboxCtx` into every
/// `action ... appliesTo { ... }` declaration inside an MCP server schema fragment.
fn augment_mcp_fragment_actions(fragment: &str) -> Result<String, String> {
    let bytes = fragment.as_bytes();
    let mut insertions: Vec<(usize, String)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if &fragment[start..i] == "appliesTo" {
                    let mut j = i;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if bytes.get(j) == Some(&b'{') {
                        let close = find_matching_brace(fragment, j)
                            .ok_or_else(|| "unclosed brace in `appliesTo` block".to_string())?;
                        let inner = &fragment[j + 1..close];
                        if let Some((ctx_open_rel, ctx_close_rel)) =
                            find_top_level_record_field(inner, "context")
                        {
                            let ctx_body = &inner[ctx_open_rel + 1..ctx_close_rel];
                            let has_output = record_body_has_top_level_field(ctx_body, "output");
                            let has_dbox = record_body_has_top_level_field(ctx_body, "dbox");
                            if has_dbox {
                                return Err(
                                    "MCP schema fragment must not declare reserved context attribute `dbox`"
                                        .to_string(),
                                );
                            }
                            if has_output
                                && let Some((out_open_rel, out_close_rel)) =
                                    find_top_level_record_field(ctx_body, "output")
                            {
                                let out_body = &ctx_body[out_open_rel + 1..out_close_rel];
                                if !record_body_has_top_level_field(out_body, "scope") {
                                    let out_prefix = record_body_insertion_prefix(out_body);
                                    let out_insert_pos = j + 1 + ctx_open_rel + 1 + out_close_rel;
                                    insertions.push((
                                        out_insert_pos,
                                        format!("{out_prefix}scope?: __cedar::String "),
                                    ));
                                }
                            }
                            let mut parts = Vec::new();
                            if !has_output {
                                parts.push("output?: Box::McpCallOutput");
                            }
                            parts.push("dbox?: Box::DboxCtx");
                            if !parts.is_empty() {
                                let prefix = record_body_insertion_prefix(ctx_body);
                                let insert_pos = j + 1 + ctx_close_rel;
                                insertions
                                    .push((insert_pos, format!("{prefix}{} ", parts.join(", "))));
                            }
                        } else {
                            let prefix = record_body_insertion_prefix(inner);
                            insertions.push((
                                close,
                                format!(
                                    "{prefix}context: {{ output?: Box::McpCallOutput, dbox?: Box::DboxCtx }} "
                                ),
                            ));
                        }
                        i = close + 1;
                    }
                }
            }
            _ => i += 1,
        }
    }

    let mut out = fragment.to_string();
    insertions.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (pos, text) in insertions {
        out.insert_str(pos, &text);
    }
    Ok(out)
}

fn augment_actions_cedarschema(source: &str) -> Result<String, String> {
    let blocks = find_namespace_blocks(source)?;
    let (_, box_open, box_close) = blocks
        .iter()
        .find(|(ns, _, _, _)| ns == "Box")
        .map(|(ns, _, open, close)| (ns.as_str(), *open, *close))
        .ok_or_else(|| "missing `namespace Box { ... }` in actions.cedarschema".to_string())?;

    let prefix = &source[..box_open + 1];
    let box_body = &source[box_open + 1..box_close];
    let suffix = &source[box_close..];

    let has_mcp_call_output = source_declares_type(box_body, "McpCallOutput");
    let mut context_replaced = 0usize;
    let mut agent_entity_replaced = 0usize;
    let mut in_mcp_call_action = false;
    let mut augmented_body =
        String::with_capacity(box_body.len() + DBOX_SCHEMA_EXTENSION.len() + 256);

    for line in box_body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(r#"action "mcp:call""#) {
            in_mcp_call_action = true;
        }
        if trimmed == "entity Agent;" {
            let indent = &line[..line.len() - line.trim_start().len()];
            augmented_body.push_str(indent);
            augmented_body.push_str("entity Role in [Role];\n");
            augmented_body.push_str(indent);
            augmented_body.push_str("entity Agent in [Role];\n");
            agent_entity_replaced += 1;
        } else if trimmed.starts_with("context: {") && trimmed.ends_with('}') {
            let close_idx = line.rfind('}').expect("trimmed line ends with '}'");
            let before_close = line[..close_idx].trim_end();
            augmented_body.push_str(before_close);
            if in_mcp_call_action
                && !before_close.contains("output?:")
                && !before_close.contains("output:")
            {
                augmented_body.push_str(", output?: McpCallOutput");
            }
            if !before_close.contains("dbox?:") && !before_close.contains("dbox:") {
                augmented_body.push_str(", dbox?: DboxCtx");
            }
            augmented_body.push_str(" }\n");
            context_replaced += 1;
        } else {
            augmented_body.push_str(line);
            augmented_body.push('\n');
        }
        if in_mcp_call_action && trimmed.ends_with(';') {
            in_mcp_call_action = false;
        }
    }
    if context_replaced != EXPECTED_CONTEXT_DECLS {
        return Err(format!(
            "expected exactly {EXPECTED_CONTEXT_DECLS} context declarations in actions.cedarschema, found {context_replaced}"
        ));
    }
    if agent_entity_replaced != EXPECTED_AGENT_ENTITY_DECLS {
        return Err(format!(
            "expected exactly {EXPECTED_AGENT_ENTITY_DECLS} `entity Agent;` declaration in actions.cedarschema, found {agent_entity_replaced}"
        ));
    }

    if has_mcp_call_output {
        augmented_body =
            ensure_type_record_field(&augmented_body, "McpCallOutput", "scope", "scope?: String");
    }

    let mut augmented = String::with_capacity(
        prefix.len()
            + augmented_body.len()
            + MCP_CALL_OUTPUT_EXTENSION.len()
            + DBOX_SCHEMA_EXTENSION.len()
            + suffix.len()
            + 16,
    );
    augmented.push_str(prefix);
    augmented.push_str(&augmented_body);
    if !has_mcp_call_output {
        augmented.push_str(MCP_CALL_OUTPUT_EXTENSION);
    }
    augmented.push_str(DBOX_SCHEMA_EXTENSION);
    augmented.push_str(suffix);
    if !augmented.ends_with('\n') {
        augmented.push('\n');
    }
    Ok(augmented)
}

/// Returns the augmented Cedar action schema (`.cedarschema`) including `DboxCtx`,
/// `DboxTransition`, `McpCallOutput`, and `dbox` actions (without `flow_ok`).
pub fn augmented_action_schema() -> Result<String, String> {
    augment_actions_cedarschema(ACTIONS_CEDARSCHEMA)
}

/// Returns the Dogwood event schema (`.dwschema`) with `callerResource` pinned for group sharding.
pub fn pinned_event_schema() -> Result<String, String> {
    let mut replaced = 0usize;
    let mut pinned = String::with_capacity(EVENTS_DWSCHEMA.len() + 64);
    for line in EVENTS_DWSCHEMA.lines() {
        if line.trim().starts_with("callerResource:") {
            replaced += 1;
            pinned.push_str("    pin callerResource: resourceType(A) = resource,\n");
        } else {
            pinned.push_str(line);
            pinned.push('\n');
        }
    }
    if replaced != EXPECTED_CALLER_RESOURCE_DECLS {
        return Err(format!(
            "expected exactly {EXPECTED_CALLER_RESOURCE_DECLS} callerResource declarations in events.dwschema, found {replaced}"
        ));
    }
    Ok(pinned)
}

/// Returns `(action_schema, event_schema)` ready for external validation tools such as `grimsel-analyzer`.
pub fn export_schemas() -> Result<(String, String), String> {
    Ok((augmented_action_schema()?, pinned_event_schema()?))
}

/// Computes the canonical SHA-256 hex digest over `(action_schema, event_schema)`.
pub fn compute_schema_hash(action_schema: &str, event_schema: &str) -> String {
    let mut bytes = Vec::with_capacity(action_schema.len() + event_schema.len() + 1);
    bytes.extend_from_slice(action_schema.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(event_schema.as_bytes());
    sha256_hex(&bytes)
}

/// Composes the base augmented `Box` schema with zero or more external per-tool MCP server
/// Cedar schema fragments (`namespace <ServerNs> { ... action "<tool>" appliesTo { ... } }`),
/// injecting `, output?: Box::McpCallOutput` (when absent) and `, dbox?: Box::DboxCtx` into
/// every tool action context and folding all fragments into `schema_hash`.
pub(crate) fn compose_box_and_mcp_schemas(
    mcp_fragments: &[McpSchemaEntry],
) -> Result<BoxSchemas, String> {
    let event_schema = pinned_event_schema()?;
    let base_action_schema = augment_actions_cedarschema(ACTIONS_CEDARSCHEMA)?;

    let mut canonical_fragments: Vec<McpSchemaEntry> = Vec::with_capacity(mcp_fragments.len());
    let mut seen_servers = BTreeSet::new();
    let mut ns_to_server: BTreeMap<String, String> = BTreeMap::new();

    for entry in mcp_fragments {
        let server = entry.server.trim();
        if server.is_empty() || server.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "invalid MCP server name `{}`: must be non-empty without whitespace or control characters",
                entry.server
            ));
        }
        if !seen_servers.insert(server.to_string()) {
            return Err(format!("duplicate MCP schema server `{server}`"));
        }
        let declared_ns = extract_mcp_fragment_namespace(&entry.schema_cedar)?;
        let effective_ns = if entry.namespace.trim().is_empty() {
            declared_ns.clone()
        } else {
            let trimmed_ns = entry.namespace.trim();
            if trimmed_ns != declared_ns {
                return Err(format!(
                    "MCP schema namespace mismatch for server `{server}`: declared `{declared_ns}`, expected `{trimmed_ns}`"
                ));
            }
            declared_ns
        };
        if let Some(existing_server) = ns_to_server.insert(effective_ns.clone(), server.to_string())
        {
            return Err(format!(
                "MCP namespace collision on `{effective_ns}` between servers `{existing_server}` and `{server}`"
            ));
        }
        canonical_fragments.push(McpSchemaEntry {
            server: server.to_string(),
            namespace: effective_ns,
            schema_cedar: entry.schema_cedar.clone(),
        });
    }
    canonical_fragments.sort_by(|a, b| a.server.cmp(&b.server));

    let mut action_schema = base_action_schema;
    for entry in &canonical_fragments {
        let transformed = augment_mcp_fragment_actions(&entry.schema_cedar)?;
        if !action_schema.ends_with('\n') {
            action_schema.push('\n');
        }
        action_schema.push('\n');
        action_schema.push_str(transformed.trim());
        action_schema.push('\n');
    }

    let schema_hash = compute_schema_hash(&action_schema, &event_schema);
    let policy = PolicySchema::from_cedarschema_str(&action_schema)
        .map_err(|err| format!("failed to load composed actions.cedarschema: {err}"))?;
    let service = ServiceSchema::builder()
        .event_schema_str(&event_schema)
        .build()
        .map_err(|err| format!("failed to load pinned events.dwschema: {err}"))?;

    Ok(BoxSchemas {
        service,
        policy,
        action_schema,
        event_schema,
        schema_hash,
        mcp_fragments: canonical_fragments,
        mcp_namespace_to_server: ns_to_server,
    })
}

/// Loads all `*.cedarschema` MCP server schema fragments from `dir` (sorted by filename).
///
/// The server name is derived from each file's stem (for example `orders-mcp.cedarschema`
/// registers server `"orders-mcp"`), and the Cedar namespace is extracted from the file's
/// `namespace <Name> { ... }` declaration.
pub fn load_mcp_schema_dir(dir: &Path) -> Result<Vec<McpSchemaEntry>, String> {
    let entries = std::fs::read_dir(dir).map_err(|err| {
        format!(
            "failed to read MCP schema directory `{}`: {err}",
            dir.display()
        )
    })?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "failed to enumerate MCP schema directory `{}`: {err}",
                dir.display()
            )
        })?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("cedarschema") {
            paths.push(path);
        }
    }
    paths.sort();

    let mut fragments = Vec::with_capacity(paths.len());
    for path in paths {
        let server = path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "MCP schema file `{}` has an invalid server stem",
                    path.display()
                )
            })?
            .to_string();
        let schema_cedar = std::fs::read_to_string(&path)
            .map_err(|err| format!("failed to read MCP schema file `{}`: {err}", path.display()))?;
        let namespace = extract_mcp_fragment_namespace(&schema_cedar).map_err(|err| {
            format!(
                "invalid MCP schema file `{}` (expected namespace like `{}`): {err}",
                path.display(),
                mcp_action_namespace(&server)
            )
        })?;
        fragments.push(McpSchemaEntry {
            server,
            namespace,
            schema_cedar,
        });
    }
    // Validate full composition up front so startup fails closed on invalid schemas.
    let _ = compose_box_and_mcp_schemas(&fragments)?;
    Ok(fragments)
}

/// Loads `box` schemas and deterministically overlays `callerResource` pinning and `dbox` extensions.
#[cfg(test)]
pub(crate) fn load_box_schemas() -> Result<BoxSchemas, String> {
    compose_box_and_mcp_schemas(&[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use dbox_proto::{
        ACTION_AGENT_HANDOFF, ACTION_FS_READ, ACTION_FS_WRITE, ACTION_HTTP_REQUEST,
        ACTION_OPERATION_REVIEW_STATUS, ACTION_TAINT_DECLASSIFY, ACTION_TAINT_ENDORSE,
        FS_READ_OPERATION_TYPE, FS_WRITE_OPERATION_TYPE, KIND_REQUEST, NodeIdentity,
        PRINCIPAL_TYPE, ROLE_TYPE, build_event, entity_value,
    };
    use dogwood_language::{
        Authorizer, Decision, IdSource, MirrorRule, ParsedPolicySet, Validator,
    };

    #[test]
    fn load_box_schemas_parses_without_flow_ok_and_pins_caller_resource() {
        let schemas = load_box_schemas().expect("box schemas should load");
        assert!(
            !schemas.action_schema.contains("flow_ok"),
            "augmented schema must not contain flow_ok"
        );
        assert!(schemas.action_schema.contains("type DboxTransition"));
        assert!(schemas.action_schema.contains("payload_conf_classes"));
        assert!(schemas.action_schema.contains("direct_roles"));

        let parsed = ParsedPolicySet::parse(
            r#"@id("allow_exec") permit (principal, action == Box::Action::"shell:exec", resource);"#,
            &schemas.service,
        )
        .expect("policy should parse");
        let lowered = parsed.lower(&schemas.policy).expect("policy should lower");
        assert_eq!(lowered.policy_refs().count(), 1);
        Authorizer::builder(lowered)
            .partition_temporal()
            .build()
            .expect("partition_temporal should succeed with pinned callerResource");
    }

    #[test]
    fn augment_actions_cedarschema_rejects_mismatched_context_count() {
        let err = augment_actions_cedarschema("namespace Box {\n}\n")
            .expect_err("schema without 11 context lines must fail");
        assert!(err.contains("expected exactly 11 context declarations"));
    }

    #[test]
    fn positive_contains_all_egress_guard_and_transition_validate_and_evaluate() {
        let schemas = load_box_schemas().expect("augmented box schemas should load");
        let policy_src = r#"
@id("permit_actions")
permit (
    principal,
    action in [
        Box::Action::"http:request",
        Box::Action::"agent:handoff",
        Box::Action::"agent:message"
    ],
    resource
);

@id("forbid_out_of_scope")
forbid (principal, action, resource)
when {
    context has dbox &&
    context.dbox has delegation &&
    !context.dbox.delegation.in_scope
};

@id("global_ifc_conf_egress_guard")
forbid (
    principal,
    action == Box::Action::"http:request",
    resource
)
when {
    context has dbox &&
    !context.dbox.payload_conf_classes.isEmpty()
}
unless {
    context.dbox has res_tags &&
    context.dbox.res_tags.contains("res:vault") &&
    ["secret:env"].containsAll(context.dbox.payload_conf_classes) &&
    context.dbox.payload_integ_classes.isEmpty()
};

@id("role_env_redactor_declassify")
permit (
    principal,
    action == Box::Action::"taint:declassify",
    resource
)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("env-redactor") &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean &&
    !context.dbox.transition.from_conf_classes.isEmpty() &&
    ["secret:env"].containsAll(context.dbox.transition.from_conf_classes) &&
    context.dbox.transition.to_conf.isEmpty()
};

@id("forbid_blocked_handoff")
forbid (principal, action == Box::Action::"agent:handoff", resource)
when {
    context.input.to_agent == "agent-blocked"
};
"#;
        let parsed = ParsedPolicySet::parse(policy_src, &schemas.service)
            .expect("dbox policy should parse")
            .with_ids(IdSource::Annotation)
            .expect("stable ids should assign");
        let lowered = parsed
            .lower(&schemas.policy)
            .expect("dbox policy should lower");
        let validation = Validator::new().validate(&lowered);
        assert!(
            validation.validation_passed(),
            "validation errors: {:?}",
            validation
                .validation_errors()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );

        let mut authorizer = Authorizer::builder(lowered)
            .partition_temporal()
            .mirror_rule(MirrorRule::Strict)
            .build()
            .expect("authorizer should build");

        let id = NodeIdentity::new("agent-b", "group-h");
        let base_http = |req_id: &str| {
            build_event(
                &id,
                ACTION_HTTP_REQUEST,
                KIND_REQUEST,
                req_id,
                &[
                    ("host", Value::String("vault.internal".to_string())),
                    ("port", Value::Int(443)),
                    ("method", Value::String("POST".to_string())),
                    ("path", Value::String("/upload".to_string())),
                    ("body_bytes", Value::Int(128)),
                    ("intercepted", Value::Bool(true)),
                ],
                None,
            )
        };

        let in_scope_deleg = DboxDelegationCtx {
            origin: "user-alice".to_string(),
            chain: vec!["agent-a".to_string(), "agent-b".to_string()],
            hop_count: 2,
            scopes: vec!["http:request:host=vault.internal".to_string()],
            task_id: "task-1".to_string(),
            in_scope: true,
            clearance: vec!["secret:env".to_string()],
        };
        let empty = BTreeSet::new();
        let vault_tags = BTreeSet::from(["res:vault".to_string()]);
        let env_prod = BTreeSet::from(["secret:env:prod".to_string()]);
        let env_and_hr = BTreeSet::from(["secret:env:prod".to_string(), "secret:hr".to_string()]);

        // 1. Hierarchical secret:env:prod projects to secret:env -> allowed to res:vault.
        let allow_vault = base_http("req-allow-vault")
            .into_builder()
            .request_context_field(
                "dbox",
                build_dbox_context_value(&DboxContextInput {
                    delegation: Some(&in_scope_deleg),
                    direct_roles: &empty,
                    conf: &env_prod,
                    integ: &empty,
                    payload_conf: &env_prod,
                    payload_integ: &empty,
                    res_conf: None,
                    res_integ: None,
                    res_tags: Some(&vault_tags),
                    scoped_targets: None,
                    scoped_channels: None,
                    scoped_pair_matched: false,
                    transition: None,
                    risk: 0,
                }),
            )
            .build();
        let resp = authorizer
            .submit(&allow_vault)
            .expect("submit should succeed")
            .expect("decision response expected");
        assert_eq!(resp.decision(), Decision::Allow);
        assert_eq!(resp.diagnostics().errors().count(), 0);

        // 2. Adding an unauthorized label class `secret:hr` fails closed even to res:vault!
        let deny_hr = base_http("req-deny-hr")
            .into_builder()
            .request_context_field(
                "dbox",
                build_dbox_context_value(&DboxContextInput {
                    delegation: Some(&in_scope_deleg),
                    direct_roles: &empty,
                    conf: &env_and_hr,
                    integ: &empty,
                    payload_conf: &env_and_hr,
                    payload_integ: &empty,
                    res_conf: None,
                    res_integ: None,
                    res_tags: Some(&vault_tags),
                    scoped_targets: None,
                    scoped_channels: None,
                    scoped_pair_matched: false,
                    transition: None,
                    risk: 0,
                }),
            )
            .build();
        let resp = authorizer
            .submit(&deny_hr)
            .expect("submit should succeed")
            .expect("decision response expected");
        assert_eq!(resp.decision(), Decision::Deny);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "global_ifc_conf_egress_guard")
        );

        // 3. Direct env-redactor role + clean transition permits taint:declassify.
        let redactor_roles = BTreeSet::from(["env-redactor".to_string()]);
        let tx = DboxTransitionCtx {
            object_version: 2,
            from_conf: env_prod.clone(),
            to_conf: BTreeSet::new(),
            removed_conf: env_prod.clone(),
            from_integ: BTreeSet::new(),
            to_integ: BTreeSet::new(),
            removed_integ: BTreeSet::new(),
            provenance_clean: true,
            approval_verified: false,
            submitter: "redactor".to_string(),
            requester: "coder-1".to_string(),
            approver: "redactor".to_string(),
        };
        let declass_ev = build_event(
            &NodeIdentity::new("redactor", "group-h"),
            ACTION_TAINT_DECLASSIFY,
            KIND_REQUEST,
            "req-declass",
            &[
                ("object_id", Value::String("inode:1:2:0".to_string())),
                ("content_sha256", Value::String("deadbeef".to_string())),
                ("requester", Value::String("coder-1".to_string())),
                ("approver", Value::String("redactor".to_string())),
                ("reason", Value::String("redacted".to_string())),
            ],
            None,
        )
        .into_builder()
        .request_context_field(
            "dbox",
            build_dbox_context_value(&DboxContextInput {
                delegation: None,
                direct_roles: &redactor_roles,
                conf: &empty,
                integ: &empty,
                payload_conf: &empty,
                payload_integ: &empty,
                res_conf: Some(&env_prod),
                res_integ: Some(&empty),
                res_tags: None,
                scoped_targets: None,
                scoped_channels: None,
                scoped_pair_matched: false,
                transition: Some(&tx),
                risk: 0,
            }),
        )
        .build();
        let resp = authorizer
            .submit(&declass_ev)
            .expect("declassify submit should succeed")
            .expect("decision response expected");
        assert_eq!(resp.decision(), Decision::Allow);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "role_env_redactor_declassify")
        );

        // 4. Out-of-scope delegation & blocked handoff still trigger forbid rules.
        let mut oos_deleg = in_scope_deleg.clone();
        oos_deleg.in_scope = false;
        let oos_ev = base_http("req-oos")
            .into_builder()
            .request_context_field(
                "dbox",
                build_dbox_context_value(&DboxContextInput {
                    delegation: Some(&oos_deleg),
                    direct_roles: &empty,
                    conf: &empty,
                    integ: &empty,
                    payload_conf: &empty,
                    payload_integ: &empty,
                    res_conf: None,
                    res_integ: None,
                    res_tags: None,
                    scoped_targets: None,
                    scoped_channels: None,
                    scoped_pair_matched: false,
                    transition: None,
                    risk: 0,
                }),
            )
            .build();
        let resp = authorizer.submit(&oos_ev).unwrap().unwrap();
        assert_eq!(resp.decision(), Decision::Deny);

        let handoff_blocked = build_event(
            &id,
            ACTION_AGENT_HANDOFF,
            KIND_REQUEST,
            "req-handoff-deny",
            &[
                ("from_agent", Value::String("agent-b".to_string())),
                ("to_agent", Value::String("agent-blocked".to_string())),
                ("to_group", Value::String("group-h".to_string())),
                ("task_id", Value::String("task-1".to_string())),
            ],
            None,
        );
        let resp = authorizer.submit(&handoff_blocked).unwrap().unwrap();
        assert_eq!(resp.decision(), Decision::Deny);
    }

    #[test]
    fn augment_actions_cedarschema_rejects_mismatched_agent_entity_count() {
        let no_agent = ACTIONS_CEDARSCHEMA.replace("entity Agent;", "// removed");
        let err = augment_actions_cedarschema(&no_agent)
            .expect_err("schema missing entity Agent; must fail");
        assert!(err.contains("expected exactly 1 `entity Agent;`"));

        let dup_agent =
            ACTIONS_CEDARSCHEMA.replace("entity Agent;", "entity Agent;\nentity Agent;");
        let err = augment_actions_cedarschema(&dup_agent)
            .expect_err("schema with duplicate entity Agent; must fail");
        assert!(err.contains("expected exactly 1 `entity Agent;`"));
    }

    #[test]
    fn role_hierarchy_and_res_tags_validate_and_evaluate() {
        let schemas = load_box_schemas().expect("augmented box schemas should load");
        let policy_src = r#"
@id("readonly_can_read")
permit (
    principal in Box::Role::"readonly",
    action == Box::Action::"fs:read",
    resource
);

@id("coder_can_write")
permit (
    principal in Box::Role::"coder",
    action == Box::Action::"fs:write",
    resource
);

@id("forbid_migrations_write")
forbid (
    principal,
    action == Box::Action::"fs:write",
    resource
)
when {
    context has dbox &&
    context.dbox has res_tags &&
    context.dbox.res_tags.contains("res:migrations")
};
"#;
        let parsed = ParsedPolicySet::parse(policy_src, &schemas.service)
            .expect("role + res_tags policy should parse")
            .with_ids(IdSource::Annotation)
            .expect("stable ids should assign");
        let lowered = parsed
            .lower(&schemas.policy)
            .expect("role + res_tags policy should lower");
        let validation = Validator::new().validate(&lowered);
        assert!(validation.validation_passed());

        let mut authorizer = Authorizer::builder(lowered)
            .partition_temporal()
            .mirror_rule(MirrorRule::Strict)
            .build()
            .expect("authorizer should build");

        let id = NodeIdentity::new("agent-coder", "pay-service");
        let empty = BTreeSet::new();

        let read_ev = build_event(
            &id,
            ACTION_FS_READ,
            KIND_REQUEST,
            "req-role-read",
            &[
                ("path", Value::String("/workspace/src/lib.rs".to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            None,
        )
        .into_builder()
        .parents_for(PRINCIPAL_TYPE, "agent-coder", [(ROLE_TYPE, "coder")])
        .parents_for(ROLE_TYPE, "coder", [(ROLE_TYPE, "reviewer")])
        .parents_for(ROLE_TYPE, "reviewer", [(ROLE_TYPE, "readonly")])
        .build();
        let resp = authorizer.submit(&read_ev).unwrap().unwrap();
        assert_eq!(resp.decision(), Decision::Allow);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "readonly_can_read")
        );

        let migration_tags = BTreeSet::from(["res:migrations".to_string()]);
        let write_mig = build_event(
            &id,
            ACTION_FS_WRITE,
            KIND_REQUEST,
            "req-write-mig",
            &[
                (
                    "path",
                    Value::String("/workspace/migrations/001.sql".to_string()),
                ),
                (
                    "operation",
                    entity_value(FS_WRITE_OPERATION_TYPE, "write_content"),
                ),
            ],
            None,
        )
        .into_builder()
        .parents_for(PRINCIPAL_TYPE, "agent-coder", [(ROLE_TYPE, "coder")])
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
                res_tags: Some(&migration_tags),
                scoped_targets: None,
                scoped_channels: None,
                scoped_pair_matched: false,
                transition: None,
                risk: 0,
            }),
        )
        .build();
        let resp = authorizer.submit(&write_mig).unwrap().unwrap();
        assert_eq!(resp.decision(), Decision::Deny);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "forbid_migrations_write")
        );
    }

    #[test]
    fn schema_v2_1_supports_integ_classes_clearance_always_res_tags_and_review_status() {
        assert_eq!(GRIMSEL_SCHEMA_VERSION, "2.1.0");
        let schemas = load_box_schemas().expect("v2.1.0 schema loads");
        assert!(
            schemas
                .action_schema
                .contains("from_integ_classes: Set<String>")
        );
        assert!(
            schemas
                .action_schema
                .contains("removed_integ_classes: Set<String>")
        );
        assert!(schemas.action_schema.contains("clearance?: Set<String>"));
        assert!(
            schemas
                .action_schema
                .contains("action \"operation:review_status\"")
        );

        let policy_src = r#"
@id("permit_http")
permit (principal, action == Box::Action::"http:request", resource);

@id("forbid_non_vault_with_always_populated_res_tags")
forbid (principal, action == Box::Action::"http:request", resource)
when {
    context has dbox &&
    context.dbox has res_tags &&
    !context.dbox.res_tags.contains("res:vault")
};

@id("endorse_mcp_class")
permit (principal, action == Box::Action::"taint:endorse", resource)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("env-redactor") &&
    context.dbox has transition &&
    context.dbox.transition.provenance_clean &&
    !context.dbox.transition.from_integ_classes.isEmpty() &&
    ["untrusted:mcp"].containsAll(context.dbox.transition.from_integ_classes) &&
    ["untrusted:mcp"].containsAll(context.dbox.transition.removed_integ_classes) &&
    context.dbox.transition.to_integ.isEmpty()
};

@id("review_status_permit")
permit (principal, action == Box::Action::"operation:review_status", resource)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("dlp-sanitizer") &&
    context.input.completion_id > 0 &&
    context.input.path like "/workspace/outbox/*"
};
"#;
        let parsed = ParsedPolicySet::parse(policy_src, &schemas.service)
            .expect("v2.1.0 policy parses")
            .with_ids(IdSource::Annotation)
            .expect("ids assign");
        let lowered = parsed.lower(&schemas.policy).expect("v2.1.0 policy lowers");
        let validation = Validator::new().validate(&lowered);
        assert!(
            validation.validation_passed(),
            "validation errors: {:?}",
            validation
                .validation_errors()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );

        let mut authorizer = Authorizer::builder(lowered)
            .partition_temporal()
            .mirror_rule(MirrorRule::Strict)
            .build()
            .expect("authorizer builds");

        // 1. Always-populated res_tags prevents forbid fail-open when res_tags is None.
        let empty = BTreeSet::new();
        let http_ev = build_event(
            &NodeIdentity::new("agent-a", "ws-1"),
            ACTION_HTTP_REQUEST,
            KIND_REQUEST,
            "req-res-tags-none",
            &[
                ("host", Value::String("example.com".to_string())),
                ("port", Value::Int(443)),
                ("method", Value::String("GET".to_string())),
                ("path", Value::String("/".to_string())),
                ("body_bytes", Value::Int(0)),
                ("intercepted", Value::Bool(true)),
            ],
            None,
        )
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
                scoped_targets: None,
                scoped_channels: None,
                scoped_pair_matched: false,
                transition: None,
                risk: 0,
            }),
        )
        .build();
        let resp = authorizer.submit(&http_ev).unwrap().unwrap();
        assert_eq!(resp.decision(), Decision::Deny);
        assert_eq!(resp.diagnostics().errors().count(), 0);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "forbid_non_vault_with_always_populated_res_tags")
        );

        // 2. taint:endorse using from_integ_classes / removed_integ_classes matches 3-segment tags.
        let redactor_roles = BTreeSet::from(["env-redactor".to_string()]);
        let mcp_issues = BTreeSet::from(["untrusted:mcp:issues".to_string()]);
        let endorse_tx = DboxTransitionCtx {
            object_version: 1,
            from_conf: BTreeSet::new(),
            to_conf: BTreeSet::new(),
            removed_conf: BTreeSet::new(),
            from_integ: mcp_issues.clone(),
            to_integ: BTreeSet::new(),
            removed_integ: mcp_issues.clone(),
            provenance_clean: true,
            approval_verified: false,
            submitter: "redactor".to_string(),
            requester: "agent-coder-1".to_string(),
            approver: "redactor".to_string(),
        };
        let endorse_ev = build_event(
            &NodeIdentity::new("redactor", "ws-1"),
            ACTION_TAINT_ENDORSE,
            KIND_REQUEST,
            "req-endorse-classes",
            &[
                (
                    "object_id",
                    Value::String("path:/workspace/outbox/a.md".to_string()),
                ),
                ("content_sha256", Value::String("deadbeef".to_string())),
                ("requester", Value::String("agent-coder-1".to_string())),
                ("approver", Value::String("redactor".to_string())),
                ("reason", Value::String("verified".to_string())),
            ],
            None,
        )
        .into_builder()
        .request_context_field(
            "dbox",
            build_dbox_context_value(&DboxContextInput {
                delegation: None,
                direct_roles: &redactor_roles,
                conf: &empty,
                integ: &empty,
                payload_conf: &empty,
                payload_integ: &empty,
                res_conf: Some(&empty),
                res_integ: Some(&mcp_issues),
                res_tags: None,
                scoped_targets: None,
                scoped_channels: None,
                scoped_pair_matched: false,
                transition: Some(&endorse_tx),
                risk: 0,
            }),
        )
        .build();
        let resp = authorizer.submit(&endorse_ev).unwrap().unwrap();
        assert_eq!(resp.decision(), Decision::Allow);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "endorse_mcp_class")
        );

        // 3. operation:review_status evaluates cleanly with custom role `dlp-sanitizer`.
        let custom_roles = BTreeSet::from(["dlp-sanitizer".to_string()]);
        let review_ev = build_event(
            &NodeIdentity::new("sanitizer-1", "ws-1"),
            ACTION_OPERATION_REVIEW_STATUS,
            KIND_REQUEST,
            "req-review-status",
            &[
                ("completion_id", Value::Int(7)),
                ("status", Value::String("Scanning".to_string())),
                ("object_ref", Value::String("inode:1:42:0".to_string())),
                (
                    "path",
                    Value::String("/workspace/outbox/report.md".to_string()),
                ),
            ],
            None,
        )
        .into_builder()
        .request_context_field(
            "dbox",
            build_dbox_context_value(&DboxContextInput {
                delegation: None,
                direct_roles: &custom_roles,
                conf: &empty,
                integ: &empty,
                payload_conf: &empty,
                payload_integ: &empty,
                res_conf: None,
                res_integ: None,
                res_tags: None,
                scoped_targets: None,
                scoped_channels: None,
                scoped_pair_matched: false,
                transition: None,
                risk: 0,
            }),
        )
        .build();
        let resp = authorizer.submit(&review_ev).unwrap().unwrap();
        assert_eq!(resp.decision(), Decision::Allow);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "review_status_permit")
        );
    }

    #[test]
    fn mcp_call_output_and_dynamic_per_tool_schema_composition_and_dir_load() {
        let base = load_box_schemas().expect("base schemas should load");
        assert!(base.action_schema.contains("type McpCallOutput"));
        assert!(base.action_schema.contains("outcome?: String"));
        assert!(base.action_schema.contains("content_sha256?: String"));
        assert!(base.action_schema.contains("scope?: String"));
        assert!(base.action_schema.contains("scoped_targets: Set<String>"));
        assert!(base.action_schema.contains("scoped_channels: Set<String>"));

        // Upstream schema that already declares `type McpCallOutput` (with or without
        // `scope?: String`) remains idempotent and exposes `scope?: String` exactly once.
        let aug_existing =
            augment_actions_cedarschema(ACTIONS_CEDARSCHEMA).expect("idempotent McpCallOutput");
        assert_eq!(aug_existing.matches("type McpCallOutput").count(), 1);
        assert_eq!(aug_existing.matches("scope?: String").count(), 1);

        let legacy_two_field = ACTIONS_CEDARSCHEMA.replace(
            "type McpCallOutput = {\n  outcome?: String,\n  content_sha256?: String,\n  scope?: String\n};",
            "type McpCallOutput = {\n  outcome?: String,\n  content_sha256?: String\n};",
        );
        assert!(!legacy_two_field.contains("scope?: String"));
        let aug_legacy_two_field = augment_actions_cedarschema(&legacy_two_field)
            .expect("inject scope into legacy McpCallOutput");
        assert_eq!(
            aug_legacy_two_field.matches("type McpCallOutput").count(),
            1
        );
        assert_eq!(aug_legacy_two_field.matches("scope?: String").count(), 1);

        // Older upstream schema omitting `type McpCallOutput` and `output?: McpCallOutput`
        // receives both safely without conflict (including `scope?: String`).
        let without_mcp_output = legacy_two_field
            .replace(
                "type McpCallOutput = {\n  outcome?: String,\n  content_sha256?: String\n};\n",
                "",
            )
            .replace(
                "context: { input: McpCallInput, output?: McpCallOutput }",
                "context: { input: McpCallInput }",
            );
        assert!(!without_mcp_output.contains("McpCallOutput"));
        let aug_injected =
            augment_actions_cedarschema(&without_mcp_output).expect("inject McpCallOutput");
        assert_eq!(aug_injected.matches("type McpCallOutput").count(), 1);
        assert_eq!(aug_injected.matches("scope?: String").count(), 1);
        assert!(aug_injected.contains("output?: McpCallOutput"));

        // Compose two external MCP server fragments (orders-mcp and notify-mcp).
        let orders_frag = r#"
namespace orders_mcp {
  type CreateOrderInput = {
    order_id: String,
    amount: Long
  };
  action "create_order" appliesTo {
    principal: [Box::Agent],
    resource: [Box::Resource],
    context: {
      input: CreateOrderInput
    }
  };
}
"#;
        let notify_frag = r#"
namespace notify_mcp {
  type SendAlertInput = {
    target: String,
    channel: String,
    body: String
  };
  action "send_alert" appliesTo {
    principal: [Box::Agent],
    resource: [Box::Resource],
    context: { input: SendAlertInput }
  };
}
"#;
        let entries = vec![
            McpSchemaEntry {
                server: "orders-mcp".to_string(),
                namespace: "orders_mcp".to_string(),
                schema_cedar: orders_frag.to_string(),
            },
            McpSchemaEntry {
                server: "notify-mcp".to_string(),
                namespace: "notify_mcp".to_string(),
                schema_cedar: notify_frag.to_string(),
            },
        ];
        let composed = compose_box_and_mcp_schemas(&entries).expect("compose MCP schemas");
        assert_ne!(composed.schema_hash, base.schema_hash);
        assert_eq!(
            composed
                .mcp_namespace_to_server
                .get("orders_mcp")
                .map(String::as_str),
            Some("orders-mcp")
        );
        assert!(composed.action_schema.contains("dbox?: Box::DboxCtx"));
        assert!(
            composed
                .action_schema
                .contains("output?: Box::McpCallOutput")
        );

        // Verify policies referencing per-tool MCP actions, McpCallOutput, and scoped_targets/channels
        // parse, lower, validate, and evaluate cleanly.
        let policy_src = r#"
@id("permit_send_alert_when_scoped")
permit (
    principal,
    action == notify_mcp::Action::"send_alert",
    resource
)
when {
    context has dbox &&
    context.dbox.scoped_targets.contains(context.input.target) &&
    context.dbox.scoped_channels.contains(context.input.channel)
};

@id("permit_create_order_after_approved_call")
permit (
    principal,
    action == orders_mcp::Action::"create_order",
    resource
)
when {
    context.input.amount > 0
}
when temporal {
    formerly within 5m Box::Action::"mcp:call"::response{
        input.server: "orders-mcp",
        input.tool: "check_credit",
        output.outcome: "approved"
    }
};
"#;
        let parsed = ParsedPolicySet::parse(policy_src, &composed.service)
            .expect("per-tool MCP policy parses")
            .with_ids(IdSource::Annotation)
            .expect("ids assign");
        let lowered = parsed
            .lower(&composed.policy)
            .expect("per-tool policy lowers");
        let validation = Validator::new().validate(&lowered);
        assert!(
            validation.validation_passed(),
            "validation errors: {:?}",
            validation
                .validation_errors()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );

        let mut authorizer = Authorizer::builder(lowered)
            .partition_temporal()
            .mirror_rule(MirrorRule::Strict)
            .build()
            .expect("authorizer builds");

        let id = NodeIdentity::new("alice", "acme");
        let empty = BTreeSet::new();
        let allowed_targets = BTreeSet::from(["bob@acme.example".to_string()]);
        let allowed_channels = BTreeSet::from(["email".to_string()]);

        let mut alert_in = BTreeMap::new();
        alert_in.insert(
            "target".to_string(),
            Value::String("bob@acme.example".to_string()),
        );
        alert_in.insert("channel".to_string(), Value::String("email".to_string()));
        alert_in.insert(
            "body".to_string(),
            Value::String("Order shipped".to_string()),
        );
        let alert_ev = dbox_proto::build_namespaced_event(
            &id,
            &["notify_mcp", "Action"],
            "send_alert",
            KIND_REQUEST,
            "req-alert-1",
            Value::Object(alert_in.clone()),
            None,
        )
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
                scoped_targets: Some(&allowed_targets),
                scoped_channels: Some(&allowed_channels),
                scoped_pair_matched: false,
                transition: None,
                risk: 0,
            }),
        )
        .build();
        assert_eq!(
            authorizer.submit(&alert_ev).unwrap().unwrap().decision(),
            Decision::Allow
        );

        // Missing scoped sets -> empty sets -> fail closed!
        let alert_denied = dbox_proto::build_namespaced_event(
            &id,
            &["notify_mcp", "Action"],
            "send_alert",
            KIND_REQUEST,
            "req-alert-2",
            Value::Object(alert_in),
            None,
        )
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
                scoped_targets: None,
                scoped_channels: None,
                scoped_pair_matched: false,
                transition: None,
                risk: 0,
            }),
        )
        .build();
        assert_eq!(
            authorizer
                .submit(&alert_denied)
                .unwrap()
                .unwrap()
                .decision(),
            Decision::Deny
        );

        // Directory loader roundtrip.
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("orders-mcp.cedarschema"), orders_frag).unwrap();
        std::fs::write(dir.path().join("notify-mcp.cedarschema"), notify_frag).unwrap();
        let loaded = load_mcp_schema_dir(dir.path()).expect("load_mcp_schema_dir");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].server, "notify-mcp");
        assert_eq!(loaded[1].server, "orders-mcp");

        // Reject fragments with top-level declarations outside the single target namespace.
        let top_level_frag = r#"
type LeakedTopLevel = { x: String };
namespace extra_mcp {
  action "ping" appliesTo {
    principal: [Box::Agent],
    resource: [Box::Resource],
    context: { input: { ok: Bool } }
  };
}
"#;
        let top_err = compose_box_and_mcp_schemas(&[McpSchemaEntry {
            server: "extra-mcp".to_string(),
            namespace: "extra_mcp".to_string(),
            schema_cedar: top_level_frag.to_string(),
        }])
        .unwrap_err();
        assert!(
            top_err.contains("top-level declarations outside"),
            "unexpected error: {top_err}"
        );

        // Reject fragments whose action context shadows reserved `dbox`.
        let shadow_frag = r#"
namespace shadow_mcp {
  action "ping" appliesTo {
    principal: [Box::Agent],
    resource: [Box::Resource],
    context: { input: { ok: Bool }, dbox: { fake: Bool } }
  };
}
"#;
        let shadow_err = compose_box_and_mcp_schemas(&[McpSchemaEntry {
            server: "shadow-mcp".to_string(),
            namespace: "shadow_mcp".to_string(),
            schema_cedar: shadow_frag.to_string(),
        }])
        .unwrap_err();
        assert!(
            shadow_err.contains("reserved context attribute `dbox`"),
            "unexpected error: {shadow_err}"
        );
    }

    #[test]
    fn mcp_fragment_lexical_edges_qualifiers_trailing_comments_and_string_shadowing() {
        // 1. Namespace qualifiers (`dbox::`, `output::`, `scope::`) must not be misclassified as
        // top-level attributes by `record_body_has_top_level_field`.
        assert!(!record_body_has_top_level_field(
            "input: dbox::ToolInput, extra: output::ToolInput",
            "dbox"
        ));
        assert!(!record_body_has_top_level_field(
            "input: output::ToolInput",
            "output"
        ));
        assert!(!record_body_has_top_level_field(
            "reply: String, meta: scope::Meta",
            "scope"
        ));
        assert!(record_body_has_top_level_field(
            "input: dbox::ToolInput, dbox?: Box::DboxCtx",
            "dbox"
        ));

        // 2. Trailing line comments after a comma or inside a comment-only record body must not
        // produce duplicate or leading commas during augmentation.
        let commented_frag = r#"
namespace comment_mcp {
  type PingInput = {
    target: String
  };
  action "ping_comma_comment" appliesTo {
    principal: [Box::Agent],
    resource: [Box::Resource],
    context: {
      input: PingInput,
      output?: {
        reply: String, // trailing comment after comma
      }, // trailing comment after output
    }
  };
  action "ping_comment_only_output" appliesTo {
    principal: [Box::Agent],
    resource: [Box::Resource],
    context: {
      input: PingInput,
      output?: {
        // comment-only output record
      }
    }
  };
}
"#;
        let composed_comment = compose_box_and_mcp_schemas(&[McpSchemaEntry {
            server: "comment-mcp".to_string(),
            namespace: "comment_mcp".to_string(),
            schema_cedar: commented_frag.to_string(),
        }])
        .expect(
            "fragments with trailing line comments and comment-only records must compose cleanly",
        );
        assert!(
            composed_comment
                .action_schema
                .contains("scope?: __cedar::String")
        );
        assert_eq!(record_body_insertion_prefix("// only comment"), "\n");
        assert_eq!(record_body_insertion_prefix("reply: String, // note"), "\n");
        assert_eq!(
            record_body_insertion_prefix("reply: String // note"),
            "\n, "
        );

        // 3. Injected inline `scope?: __cedar::String` uses the fully qualified Cedar primitive
        // type and validates end-to-end against temporal policies matching `output.scope`.
        let qualified_frag = r#"
namespace custom_types_mcp {
  type CheckInput = {
    code: Long
  };
  action "check" appliesTo {
    principal: [Box::Agent],
    resource: [Box::Resource],
    context: {
      input: CheckInput,
      output?: {
        reply: __cedar::String
      }
    }
  };
}
"#;
        let composed_qualified = compose_box_and_mcp_schemas(&[McpSchemaEntry {
            server: "custom-types-mcp".to_string(),
            namespace: "custom_types_mcp".to_string(),
            schema_cedar: qualified_frag.to_string(),
        }])
        .expect("fragment with inline output must compose with __cedar::String");
        assert!(
            composed_qualified
                .action_schema
                .contains("scope?: __cedar::String")
        );
        let policy_src = r#"
@id("permit_after_check_scope")
permit (
    principal,
    action == custom_types_mcp::Action::"check",
    resource
)
when temporal {
    formerly within 5m custom_types_mcp::Action::"check"::response{
        output.reply: "result",
        output.scope: "tier_b"
    }
};
"#;
        let parsed = ParsedPolicySet::parse(policy_src, &composed_qualified.service)
            .expect("policy referencing __cedar::String output.scope parses")
            .with_ids(IdSource::Annotation)
            .expect("ids assign");
        let lowered = parsed
            .lower(&composed_qualified.policy)
            .expect("policy lowers against __cedar::String scope");
        let validation = Validator::new().validate(&lowered);
        assert!(
            validation.validation_passed(),
            "validation errors: {:?}",
            validation
                .validation_errors()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );
    }
}
