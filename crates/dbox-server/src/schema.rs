use std::collections::{BTreeMap, BTreeSet};

use dbox_proto::{project_label_classes, sha256_hex};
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

    ctx.insert("direct_roles".to_string(), str_set_value(input.direct_roles));
    ctx.insert("conf".to_string(), str_set_value(input.conf));
    ctx.insert("integ".to_string(), str_set_value(input.integ));
    ctx.insert("conf_classes".to_string(), str_set_value(&conf_classes));
    ctx.insert("integ_classes".to_string(), str_set_value(&integ_classes));
    ctx.insert("payload_conf".to_string(), str_set_value(input.payload_conf));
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
    // Always populate `res_tags` (empty set when no tags matched) so `!context.dbox.res_tags.contains(...)`
    // in `forbid` rules can never trigger a Cedar missing-attribute runtime error and fail open.
    let empty_res_tags = BTreeSet::new();
    ctx.insert(
        "res_tags".to_string(),
        str_set_value(input.res_tags.unwrap_or(&empty_res_tags)),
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

fn augment_actions_cedarschema(source: &str) -> Result<String, String> {
    let mut context_replaced = 0usize;
    let mut agent_entity_replaced = 0usize;
    let mut augmented = String::with_capacity(source.len() + DBOX_SCHEMA_EXTENSION.len() + 256);
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed == "entity Agent;" {
            let indent = &line[..line.len() - line.trim_start().len()];
            augmented.push_str(indent);
            augmented.push_str("entity Role in [Role];\n");
            augmented.push_str(indent);
            augmented.push_str("entity Agent in [Role];\n");
            agent_entity_replaced += 1;
        } else if trimmed.starts_with("context: {") && trimmed.ends_with('}') {
            let close_idx = line.rfind('}').expect("trimmed line ends with '}'");
            augmented.push_str(line[..close_idx].trim_end());
            augmented.push_str(", dbox?: DboxCtx }\n");
            context_replaced += 1;
        } else {
            augmented.push_str(line);
            augmented.push('\n');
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
    let close_pos = augmented
        .rfind('}')
        .ok_or_else(|| "missing closing '}' in actions.cedarschema".to_string())?;
    augmented.insert_str(close_pos, DBOX_SCHEMA_EXTENSION);
    Ok(augmented)
}

/// Returns the augmented Cedar action schema (`.cedarschema`) including `DboxCtx`,
/// `DboxTransition`, and `dbox` actions (without `flow_ok`).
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

/// Loads `box` schemas and deterministically overlays `callerResource` pinning and `dbox` extensions.
pub(crate) fn load_box_schemas() -> Result<BoxSchemas, String> {
    let event_schema = pinned_event_schema()?;
    let action_schema = augmented_action_schema()?;
    let schema_hash = compute_schema_hash(&action_schema, &event_schema);
    let policy = PolicySchema::from_cedarschema_str(&action_schema)
        .map_err(|err| format!("failed to load augmented actions.cedarschema: {err}"))?;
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
    })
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

        let dup_agent = ACTIONS_CEDARSCHEMA.replace("entity Agent;", "entity Agent;\nentity Agent;");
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
        assert!(schemas.action_schema.contains("from_integ_classes: Set<String>"));
        assert!(schemas.action_schema.contains("removed_integ_classes: Set<String>"));
        assert!(schemas.action_schema.contains("clearance?: Set<String>"));
        assert!(schemas.action_schema.contains("action \"operation:review_status\""));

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
                ("object_id", Value::String("path:/workspace/outbox/a.md".to_string())),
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
                ("path", Value::String("/workspace/outbox/report.md".to_string())),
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
}
