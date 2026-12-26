//! Centralized Dogwood policy decision point (PDP) server for `grimsel`.
//!
//! Exposes [`PdpService`] for durable, retrospective temporal policy evaluation and
//! [`build_router`] / [`build_router_with_auth`] to serve the PDP over HTTP with
//! optional Bearer token authentication ([`AuthConfig`]) and per-endpoint body limits.

mod completions;
mod deleg;
mod engine;
mod http;
mod layered;
mod pdp;
mod private_plane;
mod registry;
mod schema;
mod scoped_sets;
mod taint;
mod world;

pub use dbox_proto::{LegacyIfcMigration, RegistryConfig, RuntimeControlsConfig};
pub use deleg::DelegationConfig;
pub use engine::{DEFAULT_MAX_RETAINED_BYTES, DEFAULT_MAX_RETAINED_EVENTS, RetentionConfig};
pub use http::{
    AuthConfig, HttpOptions, ScopedToken, build_router, build_router_with_auth,
    build_router_with_options,
};
pub use layered::{
    BootstrapAgentRole, BootstrapResourceGroup, BootstrapRole, InitialPolicyDocument,
    LayeredBootstrapConfig, RolesBootstrapConfig, load_policy_dir, parse_roles_config_toml,
};
pub use pdp::{
    ControlPlaneConfig, DEFAULT_AUDIT_RETENTION_DAYS, DEFAULT_HEARTBEAT_TTL_SECS,
    DEFAULT_POLICY_HISTORY_LIMIT, DEFAULT_RO_RUNTIME_PREFIXES, EgressBudgetConfig, ObjectSnapshot,
    ObligationSnapshot, PdpConfig, PdpError, PdpMetrics, PdpService, RoRuntimeCacheConfig,
    RuntimeOptions, SecurityBenchOptions, SecurityConfig, SecuritySnapshot,
    parse_legacy_ifc_config_toml, parse_registry_config_toml,
};
pub use schema::{
    augmented_action_schema, export_schemas, load_mcp_schema_dir, pinned_event_schema,
};

/// Number of nanoseconds in one second.
pub(crate) const NANOS_PER_SEC: i64 = 1_000_000_000;

/// Shared server test fixtures.
#[cfg(test)]
pub(crate) mod test_helpers {
    use dbox_proto::{
        ACTION_FS_READ, ACTION_SHELL_EXEC, FS_READ_OPERATION_TYPE, FS_RESPONSE_RESULT_TYPE,
        KIND_REQUEST, KIND_RESPONSE, NodeIdentity, build_event, entity_value, event_from_json,
        event_to_json,
    };
    use dogwood_language::{Event, Value};

    /// Synthetic admin-key prefix used solely in unit-test fixtures.
    pub(crate) const TEST_ADMIN_KEY_PREFIX: &str = concat!("grk", "_adm_");
    /// Synthetic agent-key prefix matching [`crate::registry::AGENT_KEY_PREFIX`] for test fixtures.
    pub(crate) const TEST_AGENT_KEY_PREFIX: &str = crate::registry::AGENT_KEY_PREFIX;

    /// Builds a synthetic admin key fixture string (`<admin-prefix><suffix>`).
    pub(crate) fn test_admin_key(suffix: &str) -> String {
        format!("{TEST_ADMIN_KEY_PREFIX}{suffix}")
    }

    /// Builds a synthetic agent key fixture string (`<agent-prefix><suffix>`).
    pub(crate) fn test_agent_key(suffix: &str) -> String {
        format!("{TEST_AGENT_KEY_PREFIX}{suffix}")
    }

    /// Formats a `Bearer <secret>` Authorization header value for test fixtures.
    pub(crate) fn test_bearer(secret: &str) -> String {
        format!("Bearer {secret}")
    }

    /// Builds a serialized file read event.
    pub(crate) fn fs_read_event_json(
        agent_id: &str,
        group_id: &str,
        kind: &str,
        req_id: &str,
        path: &str,
    ) -> serde_json::Value {
        let id = NodeIdentity::new(agent_id, group_id);
        let outputs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
        let event = build_event(
            &id,
            ACTION_FS_READ,
            kind,
            req_id,
            &[
                ("path", Value::String(path.to_string())),
                (
                    "operation",
                    entity_value(FS_READ_OPERATION_TYPE, "read_content"),
                ),
            ],
            (kind == KIND_RESPONSE).then_some(outputs.as_slice()),
        );
        event_to_json(&event)
    }

    /// Builds a timestamped file read event.
    pub(crate) fn make_fs_read_event(
        agent_id: &str,
        group_id: &str,
        kind: &str,
        req_id: &str,
        path: &str,
        ts_ns: i64,
    ) -> Event {
        let json = fs_read_event_json(agent_id, group_id, kind, req_id, path);
        event_from_json(&json, ts_ns).expect("roundtrip fs:read event")
    }

    /// Builds a serialized shell request.
    pub(crate) fn shell_exec_event_json(
        agent_id: &str,
        group_id: &str,
        req_id: &str,
    ) -> serde_json::Value {
        let id = NodeIdentity::new(agent_id, group_id);
        let event = build_event(
            &id,
            ACTION_SHELL_EXEC,
            KIND_REQUEST,
            req_id,
            &[
                ("command", Value::String("echo hi".to_string())),
                ("program", Value::String("echo".to_string())),
                ("arg1", Value::String("hi".to_string())),
                ("arg_count", Value::Int(1)),
                ("cwd", Value::String("/work".to_string())),
            ],
            None,
        );
        event_to_json(&event)
    }

    /// Builds a timestamped shell request.
    pub(crate) fn make_shell_exec_event(
        agent_id: &str,
        group_id: &str,
        req_id: &str,
        ts_ns: i64,
    ) -> Event {
        let json = shell_exec_event_json(agent_id, group_id, req_id);
        event_from_json(&json, ts_ns).expect("roundtrip shell:exec event")
    }
}
