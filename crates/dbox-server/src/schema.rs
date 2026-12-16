use std::collections::{BTreeMap, BTreeSet};

use dogwood_language::{PolicySchema, ServiceSchema, Value};

const ACTIONS_CEDARSCHEMA: &str =
    include_str!("../../../../grimsel-box/crates/policy/schema/actions.cedarschema");
const EVENTS_DWSCHEMA: &str =
    include_str!("../../../../grimsel-box/crates/policy/schema/events.dwschema");

const EXPECTED_CALLER_RESOURCE_DECLS: usize = 3;
const EXPECTED_CONTEXT_DECLS: usize = 11;

const DBOX_SCHEMA_EXTENSION: &str = r#"
type DboxDelegation = {
  origin: String,
  chain: Set<String>,
  hop_count: Long,
  scopes: Set<String>,
  task_id: String,
  in_scope: Bool
};
type DboxCtx = {
  delegation?: DboxDelegation,
  conf: Set<String>,
  integ: Set<String>,
  res_conf?: Set<String>,
  risk: Long,
  flow_ok: Bool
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
"#;

/// Loaded and augmented Dogwood service and Cedar action schemas for `grimsel`.
#[derive(Debug, Clone)]
pub(crate) struct BoxSchemas {
    pub(crate) service: ServiceSchema,
    pub(crate) policy: PolicySchema,
    pub(crate) action_schema: String,
    pub(crate) event_schema: String,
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
}

/// Builds a Cedar-compatible [`Value`] matching the `Box::DboxCtx` schema record.
pub(crate) fn build_dbox_context_value(
    delegation: Option<&DboxDelegationCtx>,
    conf: &BTreeSet<String>,
    integ: &BTreeSet<String>,
    res_conf: Option<&BTreeSet<String>>,
    risk: i64,
    flow_ok: bool,
) -> Value {
    let mut ctx = BTreeMap::new();
    if let Some(deleg) = delegation {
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
        ctx.insert("delegation".to_string(), Value::Object(deleg_map));
    }
    ctx.insert(
        "conf".to_string(),
        Value::Array(conf.iter().cloned().map(Value::String).collect()),
    );
    ctx.insert(
        "integ".to_string(),
        Value::Array(integ.iter().cloned().map(Value::String).collect()),
    );
    if let Some(rc) = res_conf {
        ctx.insert(
            "res_conf".to_string(),
            Value::Array(rc.iter().cloned().map(Value::String).collect()),
        );
    }
    ctx.insert("risk".to_string(), Value::Int(risk));
    ctx.insert("flow_ok".to_string(), Value::Bool(flow_ok));
    Value::Object(ctx)
}

fn augment_actions_cedarschema(source: &str) -> Result<String, String> {
    let mut context_replaced = 0usize;
    let mut augmented = String::with_capacity(source.len() + DBOX_SCHEMA_EXTENSION.len() + 256);
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("context: {") && trimmed.ends_with('}') {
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
    let close_pos = augmented
        .rfind('}')
        .ok_or_else(|| "missing closing '}' in actions.cedarschema".to_string())?;
    augmented.insert_str(close_pos, DBOX_SCHEMA_EXTENSION);
    Ok(augmented)
}

/// Returns the augmented Cedar action schema (`.cedarschema`) including `DboxCtx` and `dbox` actions.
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

/// Loads `box` schemas and deterministically overlays `callerResource` pinning and `dbox` extensions.
pub(crate) fn load_box_schemas() -> Result<BoxSchemas, String> {
    let event_schema = pinned_event_schema()?;
    let action_schema = augmented_action_schema()?;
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dbox_proto::{
        ACTION_AGENT_HANDOFF, ACTION_HTTP_REQUEST, KIND_REQUEST, NodeIdentity, build_event,
    };
    use dogwood_language::{
        Authorizer, Decision, IdSource, MirrorRule, ParsedPolicySet, Validator,
    };

    #[test]
    fn load_box_schemas_parses_and_pins_caller_resource() {
        let schemas = load_box_schemas().expect("box schemas should load");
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
    fn dbox_context_and_new_actions_validate_and_evaluate_forbid_and_allow() {
        let schemas = load_box_schemas().expect("augmented box schemas should load");
        let policy_src = r#"
@id("permit_actions")
permit (
    principal,
    action in [
        Box::Action::"http:request",
        Box::Action::"agent:handoff",
        Box::Action::"agent:message",
        Box::Action::"taint:declassify",
        Box::Action::"taint:endorse"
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

@id("forbid_secret_env")
forbid (principal, action == Box::Action::"http:request", resource)
when {
    context has dbox &&
    context.dbox.conf.contains("secret:env")
};

@id("forbid_flow_violation")
forbid (principal, action, resource)
when {
    context has dbox &&
    !context.dbox.flow_ok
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
                    ("host", Value::String("api.example.com".to_string())),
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
            scopes: vec!["http:request:host=api.example.com".to_string()],
            task_id: "task-1".to_string(),
            in_scope: true,
        };
        let empty = BTreeSet::new();

        // 1. Clean in-scope request is allowed with zero evaluation errors.
        let allow_ev = base_http("req-allow")
            .into_builder()
            .request_context_field(
                "dbox",
                build_dbox_context_value(Some(&in_scope_deleg), &empty, &empty, None, 0, true),
            )
            .build();
        let resp = authorizer
            .submit(&allow_ev)
            .expect("submit should succeed")
            .expect("decision response expected");
        assert_eq!(resp.decision(), Decision::Allow);
        assert_eq!(resp.diagnostics().errors().count(), 0);

        // 2. Out-of-scope delegation triggers forbid_out_of_scope.
        let mut oos_deleg = in_scope_deleg.clone();
        oos_deleg.in_scope = false;
        let oos_ev = base_http("req-oos")
            .into_builder()
            .request_context_field(
                "dbox",
                build_dbox_context_value(Some(&oos_deleg), &empty, &empty, None, 0, true),
            )
            .build();
        let resp = authorizer
            .submit(&oos_ev)
            .expect("submit should succeed")
            .expect("decision response expected");
        assert_eq!(resp.decision(), Decision::Deny);
        assert_eq!(resp.diagnostics().errors().count(), 0);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "forbid_out_of_scope")
        );

        // 3. Confidentiality tag "secret:env" triggers forbid_secret_env.
        let secret_conf = BTreeSet::from(["secret:env".to_string()]);
        let secret_ev = base_http("req-secret")
            .into_builder()
            .request_context_field(
                "dbox",
                build_dbox_context_value(None, &secret_conf, &empty, None, 0, true),
            )
            .build();
        let resp = authorizer
            .submit(&secret_ev)
            .expect("submit should succeed")
            .expect("decision response expected");
        assert_eq!(resp.decision(), Decision::Deny);
        assert_eq!(resp.diagnostics().errors().count(), 0);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "forbid_secret_env")
        );

        // 4. flow_ok == false triggers forbid_flow_violation.
        let flow_ev = base_http("req-flow")
            .into_builder()
            .request_context_field(
                "dbox",
                build_dbox_context_value(None, &empty, &empty, Some(&secret_conf), 0, false),
            )
            .build();
        let resp = authorizer
            .submit(&flow_ev)
            .expect("submit should succeed")
            .expect("decision response expected");
        assert_eq!(resp.decision(), Decision::Deny);
        assert_eq!(resp.diagnostics().errors().count(), 0);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "forbid_flow_violation")
        );

        // 5. New Box::Action::"agent:handoff" action evaluates both allow and forbid.
        let handoff_ok = build_event(
            &id,
            ACTION_AGENT_HANDOFF,
            KIND_REQUEST,
            "req-handoff-ok",
            &[
                ("from_agent", Value::String("agent-b".to_string())),
                ("to_agent", Value::String("agent-c".to_string())),
                ("to_group", Value::String("group-h".to_string())),
                ("task_id", Value::String("task-1".to_string())),
            ],
            None,
        )
        .into_builder()
        .request_context_field(
            "dbox",
            build_dbox_context_value(Some(&in_scope_deleg), &empty, &empty, None, 0, true),
        )
        .build();
        let resp = authorizer
            .submit(&handoff_ok)
            .expect("handoff submit should succeed")
            .expect("decision response expected");
        assert_eq!(resp.decision(), Decision::Allow);
        assert_eq!(resp.diagnostics().errors().count(), 0);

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
        let resp = authorizer
            .submit(&handoff_blocked)
            .expect("blocked handoff submit should succeed")
            .expect("decision response expected");
        assert_eq!(resp.decision(), Decision::Deny);
        assert_eq!(resp.diagnostics().errors().count(), 0);
        assert!(
            resp.diagnostics()
                .determining()
                .any(|r| r.id() == "forbid_blocked_handoff")
        );
    }
}
