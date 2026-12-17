//! Grimsel Policy Enforcement Point (PEP) node library.
//!
//! Wires a policy-governed virtual shell (`box-shell`), optional MITM egress proxy
//! (`egress-gateway`), and stdio MCP JSON-RPC 2.0 proxy ([`StdioMcpProxy`]) to a remote
//! `dbox-server` Dogwood Policy Decision Point (PDP) via [`PdpClient`].

pub mod client;
pub mod egress;
pub mod mcp_stdio;
pub mod node;
pub mod shell;

pub use client::{
    ClientError, PdpClient, PdpClientConfig, compute_payload_sha256, verify_payload_sha256,
};
pub use egress::DistributedEgressInterceptor;
pub use mcp_stdio::{StdioMcpError, StdioMcpPermit, StdioMcpProxy};
pub use node::{DistributedBoxNode, NodeConfig, NodeError, ShellRunOutput};
pub use shell::DistributedShellInterceptor;

/// Formats a human-readable denial reason preserving all matched policy IDs and errors.
pub(crate) fn format_denial(action: &str, resp: &dbox_proto::DecideResponse) -> String {
    let mut msg = format!("policy denied {action}");
    if !resp.determining_policies.is_empty() {
        let ids: Vec<&str> = resp
            .determining_policies
            .iter()
            .map(|rule| rule.id.as_str())
            .collect();
        msg.push_str(&format!(" (policies: {})", ids.join(", ")));
    }
    if !resp.errors.is_empty() {
        msg.push_str(&format!(" (errors: {})", resp.errors.join("; ")));
    }
    msg
}

#[cfg(test)]
mod tests {
    use dbox_proto::{DecideResponse, DecisionKind, PolicyRuleInfo};

    use super::format_denial;

    fn deny_response(policies: Vec<&str>, errors: Vec<&str>) -> DecideResponse {
        DecideResponse {
            decision: DecisionKind::Deny,
            ts_ns: 0,
            request_id: "req-1".to_string(),
            generation: 1,
            policy_hash: "hash".to_string(),
            determining_policies: policies
                .into_iter()
                .map(|id| PolicyRuleInfo {
                    id: id.to_string(),
                    revision: "1".to_string(),
                })
                .collect(),
            errors: errors.into_iter().map(str::to_string).collect(),
            taint_version: None,
            delegation_task_id: None,
            ro_runtime_cacheable: false,
        }
    }

    #[test]
    fn format_denial_preserves_both_policies_and_errors() {
        let both = deny_response(vec!["rule-a", "rule-b"], vec!["err-1", "err-2"]);
        assert_eq!(
            format_denial("fs:read", &both),
            "policy denied fs:read (policies: rule-a, rule-b) (errors: err-1; err-2)"
        );

        let only_policies = deny_response(vec!["rule-a"], vec![]);
        assert_eq!(
            format_denial("net:connect", &only_policies),
            "policy denied net:connect (policies: rule-a)"
        );

        let only_errors = deny_response(vec![], vec!["eval failed"]);
        assert_eq!(
            format_denial("shell:exec", &only_errors),
            "policy denied shell:exec (errors: eval failed)"
        );

        let bare = deny_response(vec![], vec![]);
        assert_eq!(
            format_denial("http:request", &bare),
            "policy denied http:request"
        );
    }
}
