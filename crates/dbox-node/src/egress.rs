//! Policy interceptor bridging `egress-gateway` network/HTTP/MCP effects to the remote PDP.
//!
//! [`DistributedEgressInterceptor`] authorizes outbound connections (`net:connect`), HTTP and
//! WebSocket requests (`http:request`, `websocket:connect`), and MCP calls (`mcp:call`), and
//! records completion or indeterminate outcomes to the central PDP.

use std::io;
use std::net::{IpAddr, SocketAddr};

use dbox_proto::{
    ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_NET_CONNECT, ACTION_WEBSOCKET_CONNECT,
    DecisionKind, KIND_ERROR, KIND_REQUEST, KIND_RESPONSE, NodeIdentity, address_fields,
    build_event, clamp_len,
};
use dogwood_language::{Event, Value};
use egress_gateway::{EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, McpFrame};

use crate::client::{ClientError, PdpClient};
use crate::format_denial;

/// `egress-gateway` [`EffectInterceptor`] that evaluates egress actions against a remote PDP.
pub struct DistributedEgressInterceptor {
    client: PdpClient,
    identity: NodeIdentity,
    strict_record: bool,
}

impl DistributedEgressInterceptor {
    /// Creates an interceptor that propagates outcome recording errors by default.
    pub fn new(client: PdpClient, identity: NodeIdentity) -> Self {
        Self {
            client,
            identity,
            strict_record: true,
        }
    }

    /// Sets whether egress permits propagate outcome recording errors.
    ///
    /// Passing `false` allows warning-only reporting unless the client requires strict
    /// recording. Pending outcomes still block decisions until replay succeeds.
    #[must_use]
    pub fn with_strict_record(mut self, strict: bool) -> Self {
        self.strict_record = strict;
        self
    }

    fn permit(&self, state: PermitState) -> Box<dyn EffectPermit> {
        Box::new(DistributedEgressPermit {
            client: self.client.clone(),
            identity: self.identity.clone(),
            strict_record: self.strict_record || self.client.strict_record(),
            state,
        })
    }

    fn decide(&self, action: &str, inputs: &[(&str, Value)]) -> io::Result<String> {
        let request_id = self.client.next_request_id(&self.identity.agent_id);
        let event = build_event(
            &self.identity,
            action,
            KIND_REQUEST,
            &request_id,
            inputs,
            None,
        );
        let resp = self
            .client
            .decide_sync(&event)
            .map_err(client_error_to_io)?;
        match resp.decision {
            DecisionKind::Allow => Ok(request_id),
            DecisionKind::Deny => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format_denial(action, &resp),
            )),
        }
    }
}

impl EffectInterceptor for DistributedEgressInterceptor {
    fn intercept(&self, effect: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        match effect {
            EffectAttempt::Resolve { host, port } => {
                let inputs = connect_inputs(host, *port, None);
                self.decide(ACTION_NET_CONNECT, &inputs)?;
                Ok(Box::new(NoopPermit))
            }
            EffectAttempt::Connect {
                host,
                port,
                address,
                ..
            } => {
                let inputs = connect_inputs(host, *port, Some(address.ip()));
                let request_id = self.decide(ACTION_NET_CONNECT, &inputs)?;
                Ok(self.permit(PermitState::Connect {
                    request_id,
                    host: (*host).to_string(),
                    port: *port,
                    address: *address,
                }))
            }
            EffectAttempt::HttpRequest {
                host,
                port,
                method,
                path,
                body_bytes,
                intercepted,
                mcp,
                mcp_source: _,
                websocket,
            } => {
                let action = if *websocket {
                    ACTION_WEBSOCKET_CONNECT
                } else {
                    ACTION_HTTP_REQUEST
                };
                let inputs = http_inputs(
                    host,
                    *port,
                    method,
                    path,
                    (!*websocket).then(|| clamp_len(*body_bytes)),
                    *intercepted,
                );
                let request_id = self.decide(action, &inputs)?;

                let mcp_state = if let Some(frame) = mcp {
                    let mcp_fields = mcp_inputs(frame);
                    let mcp_request_id = match self.decide(ACTION_MCP_CALL, &mcp_fields) {
                        Ok(id) => id,
                        Err(err) => {
                            let release_inputs = http_inputs(
                                host,
                                *port,
                                method,
                                path,
                                (!*websocket).then_some(0),
                                *intercepted,
                            );
                            let http_err_ev = build_event(
                                &self.identity,
                                action,
                                KIND_ERROR,
                                &request_id,
                                &release_inputs,
                                None,
                            );
                            let _ = record_event(&self.client, &http_err_ev, false);
                            return Err(err);
                        }
                    };
                    // Record `mcp:call::response` for `McpFrame::List` as well so PDP
                    // `mcp_servers` taint rules tag `tools/list` / `prompts/list` /
                    // `resources/list` responses against description-injection attacks.
                    Some(McpOutcomeState {
                        request_id: mcp_request_id,
                        inputs: mcp_fields,
                    })
                } else {
                    None
                };

                Ok(self.permit(PermitState::Http {
                    request_id,
                    host: (*host).to_string(),
                    port: *port,
                    method: (*method).to_string(),
                    path: (*path).to_string(),
                    intercepted: *intercepted,
                    websocket: *websocket,
                    mcp: mcp_state,
                }))
            }
            EffectAttempt::ResponseRelease { .. } => Ok(Box::new(NoopPermit)),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsupported egress effect",
            )),
        }
    }
}

struct NoopPermit;

impl EffectPermit for NoopPermit {
    fn record_outcome(self: Box<Self>, _outcome: EffectOutcome) -> io::Result<()> {
        Ok(())
    }

    fn mark_indeterminate(self: Box<Self>) {}
}

struct McpOutcomeState {
    request_id: String,
    inputs: Vec<(&'static str, Value)>,
}

enum PermitState {
    Connect {
        request_id: String,
        host: String,
        port: u16,
        address: SocketAddr,
    },
    Http {
        request_id: String,
        host: String,
        port: u16,
        method: String,
        path: String,
        intercepted: bool,
        websocket: bool,
        mcp: Option<McpOutcomeState>,
    },
}

struct DistributedEgressPermit {
    client: PdpClient,
    identity: NodeIdentity,
    strict_record: bool,
    state: PermitState,
}

impl EffectPermit for DistributedEgressPermit {
    fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()> {
        let this = *self;
        let events = build_egress_outcome_events(&this.identity, this.state, Some(outcome));
        let mut first_error = None;
        for event in events {
            if let Err(err) = record_event(&this.client, &event, this.strict_record)
                && first_error.is_none()
            {
                first_error = Some(err);
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn mark_indeterminate(self: Box<Self>) {
        let this = *self;
        for event in build_egress_outcome_events(&this.identity, this.state, None) {
            this.client.enqueue_indeterminate(event);
        }
    }
}

fn build_egress_outcome_events(
    identity: &NodeIdentity,
    state: PermitState,
    outcome: Option<EffectOutcome>,
) -> Vec<Event> {
    match state {
        PermitState::Connect {
            request_id,
            host,
            port,
            address,
        } => {
            let kind = if matches!(outcome, Some(EffectOutcome::ConnectFailed(_))) {
                KIND_ERROR
            } else {
                KIND_RESPONSE
            };
            let inputs = connect_inputs(&host, port, Some(address.ip()));
            vec![build_event(
                identity,
                ACTION_NET_CONNECT,
                kind,
                &request_id,
                &inputs,
                None,
            )]
        }
        PermitState::Http {
            request_id,
            host,
            port,
            method,
            path,
            intercepted,
            websocket,
            mcp,
        } => {
            let spec = match outcome {
                Some(outcome) => match http_outcome_spec(outcome) {
                    Some(spec) => spec,
                    None => return Vec::new(),
                },
                None => HttpOutcomeSpec {
                    kind: KIND_RESPONSE,
                    delivered_bytes: 0,
                    status: None,
                    is_failed: false,
                },
            };
            let action = if websocket {
                ACTION_WEBSOCKET_CONNECT
            } else {
                ACTION_HTTP_REQUEST
            };
            let inputs = http_inputs(
                &host,
                port,
                &method,
                &path,
                (!websocket).then(|| clamp_len(spec.delivered_bytes)),
                intercepted,
            );
            let output_fields = spec
                .status
                .map(|status| [("status", Value::Int(i64::from(status)))]);
            let outputs = output_fields.as_ref().map(|fields| fields.as_slice());

            let mut events = Vec::with_capacity(2);
            events.push(build_event(
                identity,
                action,
                spec.kind,
                &request_id,
                &inputs,
                outputs,
            ));
            if let Some(mcp_state) = mcp
                && !spec.is_failed
            {
                events.push(build_event(
                    identity,
                    ACTION_MCP_CALL,
                    KIND_RESPONSE,
                    &mcp_state.request_id,
                    &mcp_state.inputs,
                    None,
                ));
            }
            events
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HttpOutcomeSpec {
    kind: &'static str,
    delivered_bytes: usize,
    status: Option<u16>,
    is_failed: bool,
}

fn http_outcome_spec(outcome: EffectOutcome) -> Option<HttpOutcomeSpec> {
    match outcome {
        EffectOutcome::Replied {
            accepted_bytes,
            status,
        } => Some(HttpOutcomeSpec {
            kind: KIND_RESPONSE,
            delivered_bytes: accepted_bytes,
            status: Some(status),
            is_failed: false,
        }),
        EffectOutcome::Completed(bytes) => Some(HttpOutcomeSpec {
            kind: KIND_RESPONSE,
            delivered_bytes: bytes,
            status: None,
            is_failed: false,
        }),
        EffectOutcome::Partial { accepted_bytes, .. }
        | EffectOutcome::Indeterminate { accepted_bytes } => Some(HttpOutcomeSpec {
            kind: KIND_RESPONSE,
            delivered_bytes: accepted_bytes,
            status: None,
            is_failed: false,
        }),
        EffectOutcome::Failed { .. } => Some(HttpOutcomeSpec {
            kind: KIND_ERROR,
            delivered_bytes: 0,
            status: None,
            is_failed: true,
        }),
        EffectOutcome::Connected(_) | EffectOutcome::ConnectFailed(_) => None,
        _ => Some(HttpOutcomeSpec {
            kind: KIND_RESPONSE,
            delivered_bytes: 0,
            status: None,
            is_failed: false,
        }),
    }
}

fn connect_inputs(host: &str, port: u16, ip: Option<IpAddr>) -> Vec<(&'static str, Value)> {
    let mut fields = vec![
        ("host", Value::String(host.to_string())),
        ("port", Value::Int(i64::from(port))),
    ];
    if let Some(ip) = ip {
        let (ip4, ip6) = address_fields(ip);
        if let Some(v4) = ip4 {
            fields.push(("ip4", Value::String(v4)));
        }
        if let Some(v6) = ip6 {
            fields.push(("ip6", Value::String(v6)));
        }
    }
    fields
}

fn http_inputs(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    body_bytes: Option<i64>,
    intercepted: bool,
) -> Vec<(&'static str, Value)> {
    let mut fields = vec![
        ("host", Value::String(host.to_string())),
        ("port", Value::Int(i64::from(port))),
        ("method", Value::String(method.to_string())),
        ("path", Value::String(path.to_string())),
    ];
    if let Some(bytes) = body_bytes {
        fields.push(("body_bytes", Value::Int(bytes)));
    }
    fields.push(("intercepted", Value::Bool(intercepted)));
    fields
}

fn mcp_inputs(frame: &McpFrame<'_>) -> Vec<(&'static str, Value)> {
    let mut fields = vec![
        ("server", Value::String(frame.server().to_string())),
        ("method", Value::String(frame.method().to_string())),
    ];
    match frame {
        McpFrame::ToolCall { tool, .. } => {
            fields.push(("tool", Value::String((*tool).to_string())));
        }
        McpFrame::PromptGet { prompt, .. } => {
            fields.push(("prompt", Value::String((*prompt).to_string())));
        }
        McpFrame::ResourceRead { uri, .. } => {
            fields.push(("uri", Value::String((*uri).to_string())));
        }
        McpFrame::List { .. } => {}
    }
    fields
}

fn client_error_to_io(err: ClientError) -> io::Error {
    match err {
        ClientError::Timeout(msg) => io::Error::new(io::ErrorKind::TimedOut, msg),
        ClientError::Transport(msg) => io::Error::new(io::ErrorKind::ConnectionRefused, msg),
        ClientError::InvalidConfig(_)
        | ClientError::ServerError { .. }
        | ClientError::InvalidResponse(_) => io::Error::other(err.to_string()),
    }
}

fn record_event(client: &PdpClient, event: &Event, strict_record: bool) -> io::Result<()> {
    match client.record_sync(event) {
        Ok(_) => Ok(()),
        Err(err) if strict_record => Err(client_error_to_io(err)),
        Err(err) => {
            eprintln!(
                "dbox-node: warning: failed to record {}::{}: {err}",
                event.action(),
                event.kind()
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use dbox_proto::{DecideRequest, RecordRequest, event_from_json, extract_request_id};

    use super::*;
    use crate::client::PdpClientConfig;
    use crate::client::tests::{
        ALLOW, DENY, RECORDED, spawn_mock_server, spawn_mock_server_capture,
    };

    #[test]
    fn egress_recording_is_strict_by_default_and_respects_client_requirement() {
        for (client_strict, opt_out, expect_error) in [
            (false, false, true),
            (false, true, false),
            (true, true, true),
        ] {
            let (base_url, server) =
                spawn_mock_server(vec![(200, ALLOW.into()), (503, "busy".into())]);
            let client = PdpClient::new(PdpClientConfig {
                base_url,
                strict_record: client_strict,
                ..Default::default()
            })
            .unwrap();
            let mut interceptor = DistributedEgressInterceptor::new(
                client.clone(),
                NodeIdentity::new("agent-a", "default"),
            );
            assert!(interceptor.strict_record);
            if opt_out {
                interceptor = interceptor.with_strict_record(false);
            }
            let permit = interceptor
                .intercept(&EffectAttempt::HttpRequest {
                    host: "example.com",
                    port: 443,
                    method: "POST",
                    path: "/",
                    body_bytes: 250,
                    intercepted: true,
                    mcp: None,
                    mcp_source: None,
                    websocket: false,
                })
                .unwrap();
            let result = permit.record_outcome(EffectOutcome::Completed(250));
            assert_eq!(result.is_err(), expect_error);
            assert_eq!(client.pending_record_count(), 1);
            let lines = server.join().unwrap();
            assert!(lines[0].starts_with("POST /v1/decide "));
            assert!(lines[1].starts_with("POST /v1/record "));
            client.flush_indeterminate(std::time::Duration::ZERO);
        }
    }

    #[test]
    fn client_error_maps_to_expected_io_error_kind() {
        assert_eq!(
            client_error_to_io(ClientError::InvalidConfig("bad url".into())).kind(),
            io::ErrorKind::Other
        );
        assert_eq!(
            client_error_to_io(ClientError::Timeout("timeout".into())).kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            client_error_to_io(ClientError::Transport("refused".into())).kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert_eq!(
            client_error_to_io(ClientError::ServerError {
                status: 503,
                code: "STORAGE_UNAVAILABLE".into(),
                message: "down".into(),
                details: Vec::new(),
            })
            .kind(),
            io::ErrorKind::Other
        );
        assert_eq!(
            client_error_to_io(ClientError::InvalidResponse("bad json".into())).kind(),
            io::ErrorKind::Other
        );
    }

    #[test]
    fn websocket_inputs_omit_body_bytes() {
        let http = http_inputs("example.com", 443, "POST", "/api", Some(42), true);
        assert!(
            http.iter()
                .any(|(k, v)| *k == "body_bytes" && *v == Value::Int(42))
        );

        let ws = http_inputs("example.com", 443, "GET", "/ws", None, true);
        assert!(!ws.iter().any(|(k, _)| *k == "body_bytes"));
    }

    #[test]
    fn connect_and_mcp_inputs_match_schema() {
        let resolve = connect_inputs("example.com", 443, None);
        assert!(!resolve.iter().any(|(k, _)| *k == "ip4" || *k == "ip6"));

        let mapped = connect_inputs(
            "example.com",
            443,
            Some("::ffff:169.254.169.254".parse().unwrap()),
        );
        assert!(
            mapped
                .iter()
                .any(|(k, v)| *k == "ip4" && *v == Value::String("169.254.169.254".into()))
        );
        assert!(mapped.iter().any(|(k, _)| *k == "ip6"));

        let tool = mcp_inputs(&McpFrame::ToolCall {
            server: "srv",
            tool: "run",
            arguments: "{}",
        });
        assert!(
            tool.iter()
                .any(|(k, v)| *k == "tool" && *v == Value::String("run".into()))
        );
        assert!(!tool.iter().any(|(k, _)| *k == "prompt" || *k == "uri"));

        let list = mcp_inputs(&McpFrame::List {
            server: "srv",
            method: "tools/list",
        });
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn http_outcome_spec_maps_all_variants() {
        assert_eq!(
            http_outcome_spec(EffectOutcome::Replied {
                accepted_bytes: 120,
                status: 200,
            }),
            Some(HttpOutcomeSpec {
                kind: KIND_RESPONSE,
                delivered_bytes: 120,
                status: Some(200),
                is_failed: false,
            })
        );
        assert_eq!(
            http_outcome_spec(EffectOutcome::Failed {
                accepted_bytes: 0,
                error_kind: io::ErrorKind::BrokenPipe,
            }),
            Some(HttpOutcomeSpec {
                kind: KIND_ERROR,
                delivered_bytes: 0,
                status: None,
                is_failed: true,
            })
        );
        assert_eq!(
            http_outcome_spec(EffectOutcome::ConnectFailed(
                io::ErrorKind::ConnectionRefused
            )),
            None
        );
    }

    #[test]
    fn build_egress_outcome_events_covers_connect_http_and_indeterminate() {
        let id = NodeIdentity::new("agent-a", "default");
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        let connect_err = build_egress_outcome_events(
            &id,
            PermitState::Connect {
                request_id: "c1".to_string(),
                host: "example.com".to_string(),
                port: 443,
                address: addr,
            },
            Some(EffectOutcome::ConnectFailed(
                io::ErrorKind::ConnectionRefused,
            )),
        );
        assert_eq!(connect_err.len(), 1);
        assert_eq!(connect_err[0].action(), ACTION_NET_CONNECT);
        assert_eq!(connect_err[0].kind(), KIND_ERROR);

        let connect_indet = build_egress_outcome_events(
            &id,
            PermitState::Connect {
                request_id: "c2".to_string(),
                host: "example.com".to_string(),
                port: 443,
                address: addr,
            },
            None,
        );
        assert_eq!(connect_indet.len(), 1);
        assert_eq!(connect_indet[0].kind(), KIND_RESPONSE);

        let make_http_state = || PermitState::Http {
            request_id: "h1".to_string(),
            host: "mcp.test".to_string(),
            port: 443,
            method: "POST".to_string(),
            path: "/rpc".to_string(),
            intercepted: true,
            websocket: false,
            mcp: Some(McpOutcomeState {
                request_id: "m1".to_string(),
                inputs: vec![
                    ("server", Value::String("srv".to_string())),
                    ("method", Value::String("tools/call".to_string())),
                ],
            }),
        };

        let replied = build_egress_outcome_events(
            &id,
            make_http_state(),
            Some(EffectOutcome::Replied {
                accepted_bytes: 64,
                status: 201,
            }),
        );
        assert_eq!(replied.len(), 2);
        assert_eq!(replied[0].action(), ACTION_HTTP_REQUEST);
        assert_eq!(
            replied[0].field("input", "body_bytes"),
            Some(&Value::Int(64))
        );
        assert_eq!(replied[0].field("output", "status"), Some(&Value::Int(201)));
        assert_eq!(replied[1].action(), ACTION_MCP_CALL);
        assert_eq!(extract_request_id(&replied[1]).as_deref(), Some("m1"));

        let failed = build_egress_outcome_events(
            &id,
            make_http_state(),
            Some(EffectOutcome::Failed {
                accepted_bytes: 0,
                error_kind: io::ErrorKind::BrokenPipe,
            }),
        );
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].kind(), KIND_ERROR);

        let indet = build_egress_outcome_events(&id, make_http_state(), None);
        assert_eq!(indet.len(), 2);
        assert_eq!(indet[0].kind(), KIND_RESPONSE);
        assert_eq!(indet[0].field("input", "body_bytes"), Some(&Value::Int(0)));
        assert_eq!(indet[1].action(), ACTION_MCP_CALL);
    }

    #[test]
    fn mcp_list_frame_records_mcp_call_response_and_inherits_default_envelope() {
        let (base_url, server) = spawn_mock_server_capture(vec![
            (200, ALLOW.into()),
            (200, ALLOW.into()),
            (200, RECORDED.into()),
            (200, RECORDED.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        client.set_delegation_token(Some("deleg-egress".to_string()));
        client.set_task_id(Some("task-egress".to_string()));

        let interceptor = DistributedEgressInterceptor::new(
            client.clone(),
            NodeIdentity::new("agent-a", "group-g"),
        );
        let permit = interceptor
            .intercept(&EffectAttempt::HttpRequest {
                host: "mcp.example.com",
                port: 443,
                method: "POST",
                path: "/mcp",
                body_bytes: 64,
                intercepted: true,
                mcp: Some(McpFrame::List {
                    server: "issues-mcp",
                    method: "tools/list",
                }),
                mcp_source: None,
                websocket: false,
            })
            .unwrap();
        permit
            .record_outcome(EffectOutcome::Replied {
                accepted_bytes: 64,
                status: 200,
            })
            .unwrap();

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 4);
        assert!(captured[0].0.starts_with("POST /v1/decide "));
        assert!(captured[1].0.starts_with("POST /v1/decide "));
        assert!(captured[2].0.starts_with("POST /v1/record "));
        assert!(captured[3].0.starts_with("POST /v1/record "));

        let mcp_decide: DecideRequest = serde_json::from_str(&captured[1].1).unwrap();
        let decide_env = mcp_decide
            .envelope
            .expect("mcp decide should inherit default envelope");
        assert_eq!(
            decide_env.delegation_permit.as_deref(),
            Some("deleg-egress")
        );
        assert_eq!(decide_env.task_id.as_deref(), Some("task-egress"));
        let mcp_decide_ev = event_from_json(&mcp_decide.event, 1).unwrap();
        assert_eq!(mcp_decide_ev.action(), ACTION_MCP_CALL);
        assert_eq!(mcp_decide_ev.kind(), KIND_REQUEST);
        assert_eq!(
            mcp_decide_ev.field("input", "server"),
            Some(&Value::String("issues-mcp".to_string()))
        );
        assert_eq!(
            mcp_decide_ev.field("input", "method"),
            Some(&Value::String("tools/list".to_string()))
        );

        let mcp_record: RecordRequest = serde_json::from_str(&captured[3].1).unwrap();
        let record_env = mcp_record
            .envelope
            .expect("mcp record should inherit default envelope");
        assert_eq!(
            record_env.delegation_permit.as_deref(),
            Some("deleg-egress")
        );
        assert_eq!(record_env.task_id.as_deref(), Some("task-egress"));
        let mcp_record_ev = event_from_json(&mcp_record.event, 2).unwrap();
        assert_eq!(mcp_record_ev.action(), ACTION_MCP_CALL);
        assert_eq!(mcp_record_ev.kind(), KIND_RESPONSE);
        assert_eq!(
            mcp_record_ev.field("input", "server"),
            Some(&Value::String("issues-mcp".to_string()))
        );
        assert_eq!(
            mcp_record_ev.field("input", "method"),
            Some(&Value::String("tools/list".to_string()))
        );
        assert_eq!(
            extract_request_id(&mcp_decide_ev),
            extract_request_id(&mcp_record_ev)
        );
        client.flush_indeterminate(std::time::Duration::ZERO);
    }

    #[test]
    fn mcp_second_gate_denial_releases_http_budget_reservation() {
        let (base_url, server) = spawn_mock_server_capture(vec![
            (200, ALLOW.into()),
            (200, DENY.into()),
            (200, RECORDED.into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        let interceptor = DistributedEgressInterceptor::new(
            client.clone(),
            NodeIdentity::new("agent-a", "group-g"),
        );

        let err = interceptor
            .intercept(&EffectAttempt::HttpRequest {
                host: "mcp.example.com",
                port: 443,
                method: "POST",
                path: "/mcp",
                body_bytes: 512,
                intercepted: true,
                mcp: Some(McpFrame::ToolCall {
                    server: "db-mcp",
                    tool: "drop_table",
                    arguments: "{}",
                }),
                mcp_source: None,
                websocket: false,
            })
            .err()
            .expect("denied mcp:call must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("mcp:call"), "got: {err}");
        assert_eq!(client.pending_record_count(), 0);

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 3);
        assert!(captured[0].0.starts_with("POST /v1/decide "));
        assert!(captured[1].0.starts_with("POST /v1/decide "));
        assert!(captured[2].0.starts_with("POST /v1/record "));

        let http_decide: DecideRequest = serde_json::from_str(&captured[0].1).unwrap();
        let http_decide_ev = event_from_json(&http_decide.event, 1).unwrap();
        assert_eq!(http_decide_ev.action(), ACTION_HTTP_REQUEST);
        assert_eq!(
            http_decide_ev.field("input", "body_bytes"),
            Some(&Value::Int(512))
        );

        let mcp_decide: DecideRequest = serde_json::from_str(&captured[1].1).unwrap();
        let mcp_decide_ev = event_from_json(&mcp_decide.event, 2).unwrap();
        assert_eq!(mcp_decide_ev.action(), ACTION_MCP_CALL);

        let release_rec: RecordRequest = serde_json::from_str(&captured[2].1).unwrap();
        let release_ev = event_from_json(&release_rec.event, 3).unwrap();
        assert_eq!(release_ev.action(), ACTION_HTTP_REQUEST);
        assert_eq!(release_ev.kind(), KIND_ERROR);
        assert_eq!(
            release_ev.field("input", "body_bytes"),
            Some(&Value::Int(0))
        );
        assert_eq!(
            extract_request_id(&release_ev),
            extract_request_id(&http_decide_ev),
            "release error event must correlate with the first-gate HTTP request_id"
        );
        client.flush_indeterminate(std::time::Duration::ZERO);
    }

    #[test]
    fn mcp_second_gate_denial_buffers_release_on_transient_record_failure() {
        let (base_url, server) = spawn_mock_server_capture(vec![
            (200, ALLOW.into()),
            (200, DENY.into()),
            (503, "busy".into()),
        ]);
        let client = PdpClient::new(PdpClientConfig::new(base_url)).unwrap();
        let interceptor = DistributedEgressInterceptor::new(
            client.clone(),
            NodeIdentity::new("agent-a", "group-g"),
        );

        let err = interceptor
            .intercept(&EffectAttempt::HttpRequest {
                host: "mcp.example.com",
                port: 443,
                method: "POST",
                path: "/mcp",
                body_bytes: 256,
                intercepted: true,
                mcp: Some(McpFrame::ToolCall {
                    server: "db-mcp",
                    tool: "drop_table",
                    arguments: "{}",
                }),
                mcp_source: None,
                websocket: false,
            })
            .err()
            .expect("denied mcp:call must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            client.pending_record_count(),
            1,
            "failed budget-release record must be buffered for replay before next decision"
        );

        let captured = server.join().unwrap();
        assert_eq!(captured.len(), 3);
        client.flush_indeterminate(std::time::Duration::ZERO);
    }
}
