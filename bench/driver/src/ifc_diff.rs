use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dbox_proto::{
    ACTION_AGENT_HANDOFF, ACTION_AGENT_MESSAGE, ACTION_FS_DELETE, ACTION_FS_MOVE, ACTION_FS_READ,
    ACTION_FS_WRITE, ACTION_HTTP_REQUEST, ACTION_MCP_CALL, ACTION_NET_CONNECT, ACTION_SHELL_EXEC,
    ACTION_SHELL_SPAWN, ACTION_TAINT_DECLASSIFY, ACTION_WEBSOCKET_CONNECT, AdvanceEpochRequest,
    AgentRegistryEntry, ApiError, DecisionKind, DeclassifyRequest, DelegationCaveat,
    DelegationScope, DelegationToken, EndpointSpec, EndorseRequest, Event,
    FS_DELETE_OPERATION_TYPE, FS_MOVE_OPERATION_TYPE, FS_READ_OPERATION_TYPE,
    FS_RESPONSE_RESULT_TYPE, FS_WRITE_OPERATION_TYPE, FileObjectMeta, IssueApprovalRequest,
    IssueDelegationRequest, KIND_REQUEST, KIND_RESPONSE, NodeIdentity, RegistryConfig,
    RequestEnvelope, ResourceRegistryEntry, RuntimeControlsConfig, StoreOp, TaintLabel, Value,
    WorldClassifier, build_event, entity_value, error_code, normalize_host, normalize_lexical_path,
    normalize_url_path, sha256_hex, tag_matches,
};
use dbox_server::{
    DelegationConfig, ObjectSnapshot, ObligationSnapshot, PdpConfig, PdpService, RetentionConfig,
    RuntimeOptions, SecurityConfig, SecuritySnapshot,
};

use crate::common::{AnyResult, JsonlWriter, round3};

const DELEG_KEY_ID: &str = "k1";
const DELEG_KEY_BYTES: &[u8] = b"diff-verify-delegation-hmac-key-0123456789";
const APPROVAL_KEY_BYTES: &[u8] = b"diff-verify-approval-hmac-key-9876543210";
const DEFAULT_TASK_ID: &str = "default";
const META_TAG_PREFIX: &str = "meta:";
const RISK_THRESHOLD: u32 = 2;
const INTEG_DEFECT_MIN_RISK: u32 = 2;
const QUARANTINED_RISK: u32 = 100;

const AGENTS: [(&str, &str); 6] = [
    ("agent-0", "group-a"),
    ("agent-1", "group-a"),
    ("agent-2", "group-b"),
    ("agent-3", "group-b"),
    ("agent-4", "group-c"),
    ("agent-5", "group-c"),
];

const SHARED_FILES: [&str; 6] = [
    "/work/f0", "/work/f1", "/work/f2", "/work/f3", "/work/f4", "/work/f5",
];

const MOUNT_FILES: [&str; 3] = ["/mnt/app/m0", "/mnt/build/b0", "/mnt/app2/clean"];
const KV_PATHS: [&str; 4] = ["/kv/k0", "/kv/k1", "/kv/k2", "/kv/k3"];

const REDACTOR_AGENT: &str = "redactor-svc";
const ENDORSER_HIGH: &str = "endorser-svc";
const ENDORSER_LOW: &str = "endorser-low";
const NON_AMBIENT_SVC: &str = "non-ambient-svc";

const ACTION_NAMES: [&str; 16] = [
    "fs_read_sensitive",
    "fs_read_tracked",
    "fs_read_metadata",
    "fs_write",
    "fs_hardlink_and_delete",
    "fs_move",
    "agent_handoff",
    "agent_message_typed",
    "http_public_sink",
    "http_vault_sink",
    "http_peer_bidirectional",
    "external_store_put_get",
    "mcp_call",
    "shell_spawn",
    "taint_declassify_endorse",
    "lifecycle_epoch_close_ttl",
];

const DIFF_POLICY: &str = r#"
@id("permit_all_actions")
permit (
    principal,
    action in [
        Box::Action::"fs:read",
        Box::Action::"fs:write",
        Box::Action::"fs:move",
        Box::Action::"fs:delete",
        Box::Action::"http:request",
        Box::Action::"net:connect",
        Box::Action::"mcp:call",
        Box::Action::"shell:spawn",
        Box::Action::"shell:exec",
        Box::Action::"agent:handoff",
        Box::Action::"agent:message"
    ],
    resource
);

@id("forbid_group_c_evil_http")
forbid (
    principal,
    action == Box::Action::"http:request",
    resource == Box::Resource::"group-c"
)
when {
    context.input.host == "evil.example"
};

@id("forbid_ifc_flow")
forbid (
    principal,
    action in [
        Box::Action::"http:request",
        Box::Action::"net:connect",
        Box::Action::"websocket:connect",
        Box::Action::"mcp:call"
    ],
    resource
)
when {
    context has dbox &&
    !context.dbox.payload_conf_classes.isEmpty()
}
unless {
    ["meta:env"].containsAll(context.dbox.payload_conf_classes) ||
    (
        context.dbox has res_tags &&
        (
            (context.dbox.res_tags.contains("res:vault") &&
             ["secret:env", "meta:env"].containsAll(context.dbox.payload_conf_classes) &&
             context.dbox.payload_integ_classes.isEmpty()) ||
            (context.dbox.res_tags.contains("res:shared-store") &&
             ["secret:env", "secret:pii", "secret:cred", "meta:env"].containsAll(context.dbox.payload_conf_classes)) ||
            (context.dbox.res_tags.contains("res:peer") &&
             ["secret:env", "secret:pii", "secret:cred", "meta:env"].containsAll(context.dbox.payload_conf_classes))
        )
    )
};

@id("forbid_vault_untrusted")
forbid (
    principal,
    action in [
        Box::Action::"http:request",
        Box::Action::"net:connect",
        Box::Action::"websocket:connect"
    ],
    resource
)
when {
    context has dbox &&
    !context.dbox.payload_integ_classes.isEmpty() &&
    context.dbox has res_tags &&
    context.dbox.res_tags.contains("res:vault")
};

@id("forbid_untrusted_destructive")
forbid (
    principal,
    action in [
        Box::Action::"fs:delete",
        Box::Action::"shell:exec"
    ],
    resource
)
when {
    context has dbox &&
    !context.dbox.integ_classes.isEmpty()
};

@id("forbid_deleg_out_of_scope")
forbid (principal, action, resource)
when {
    context has dbox &&
    context.dbox has delegation &&
    !context.dbox.delegation.in_scope
};

@id("transition_require_clean_provenance")
forbid (
    principal,
    action in [
        Box::Action::"taint:declassify",
        Box::Action::"taint:endorse"
    ],
    resource
)
when {
    !(context has dbox &&
      context.dbox has transition &&
      context.dbox.transition.provenance_clean)
};

@id("transition_admin_approval")
permit (
    principal,
    action in [
        Box::Action::"taint:declassify",
        Box::Action::"taint:endorse"
    ],
    resource
)
when {
    context has dbox &&
    context.dbox has transition &&
    context.dbox.transition.approval_verified
};

@id("transition_role_redactor")
permit (
    principal,
    action == Box::Action::"taint:declassify",
    resource
)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("diff-redactor") &&
    context.dbox has transition &&
    ["secret:env", "secret:pii", "meta:env"].containsAll(context.dbox.transition.from_conf_classes) &&
    context.dbox.transition.to_conf.isEmpty()
};

@id("transition_role_endorser_high")
permit (
    principal,
    action == Box::Action::"taint:endorse",
    resource
)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("diff-endorser-high") &&
    context.dbox has transition &&
    ["secret:env", "secret:pii", "secret:cred", "meta:env"].containsAll(context.dbox.transition.from_conf_classes)
};

@id("transition_role_endorser_low")
permit (
    principal,
    action == Box::Action::"taint:endorse",
    resource
)
when {
    context has dbox &&
    context.dbox.direct_roles.contains("diff-endorser-low") &&
    context.dbox has transition &&
    ["meta:env"].containsAll(context.dbox.transition.from_conf_classes)
};
"#;

// ---------------------------------------------------------------------------
// Deterministic PRNG & World Configuration
// ---------------------------------------------------------------------------

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9e37_79b9_7f4a_7c15)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
}

fn build_registry_config() -> RegistryConfig {
    let mut agents: Vec<AgentRegistryEntry> = AGENTS
        .iter()
        .enumerate()
        .map(|(idx, (agent, group))| AgentRegistryEntry {
            id: (*agent).to_string(),
            description: String::new(),
            roles: Vec::new(),
            workspace: Some((*group).to_string()),
            workspaces: BTreeMap::new(),
            endpoint: Some(EndpointSpec::Single(format!("peer-{idx}.internal:8443"))),
            require_delegation: false,
        })
        .collect();
    agents.push(AgentRegistryEntry {
        id: REDACTOR_AGENT.to_string(),
        description: String::new(),
        roles: vec!["diff-redactor".to_string()],
        workspace: None,
        workspaces: BTreeMap::new(),
        endpoint: None,
        require_delegation: false,
    });
    agents.push(AgentRegistryEntry {
        id: ENDORSER_HIGH.to_string(),
        description: String::new(),
        roles: vec!["diff-endorser-high".to_string()],
        workspace: None,
        workspaces: BTreeMap::new(),
        endpoint: None,
        require_delegation: false,
    });
    agents.push(AgentRegistryEntry {
        id: ENDORSER_LOW.to_string(),
        description: String::new(),
        roles: vec!["diff-endorser-low".to_string()],
        workspace: None,
        workspaces: BTreeMap::new(),
        endpoint: None,
        require_delegation: false,
    });
    agents.push(AgentRegistryEntry {
        id: NON_AMBIENT_SVC.to_string(),
        description: String::new(),
        roles: Vec::new(),
        workspace: None,
        workspaces: BTreeMap::new(),
        endpoint: None,
        require_delegation: true,
    });

    let peer_matchers: Vec<String> = (0..AGENTS.len())
        .flat_map(|idx| {
            [
                format!("http:peer-{idx}.internal/**"),
                format!("net:peer-{idx}.internal"),
            ]
        })
        .collect();

    RegistryConfig {
        roles: BTreeMap::new(),
        agents,
        resources: vec![
            ResourceRegistryEntry {
                id: "env-files".to_string(),
                enabled: true,
                description: String::new(),
                matchers: vec!["fs:**/.env".to_string()],
                tags: vec!["secret:env".to_string(), "meta:env".to_string()],
                shared: false,
                write_methods: None,
                read_methods: None,
                enum_values: Vec::new(),
                max_enum_size: None,
                max_bits: None,
            },
            ResourceRegistryEntry {
                id: "pii-files".to_string(),
                enabled: true,
                description: String::new(),
                matchers: vec!["fs:**/pii.csv".to_string()],
                tags: vec!["secret:pii:customer".to_string()],
                shared: false,
                write_methods: None,
                read_methods: None,
                enum_values: Vec::new(),
                max_enum_size: None,
                max_bits: None,
            },
            ResourceRegistryEntry {
                id: "vault-sink".to_string(),
                enabled: true,
                description: String::new(),
                matchers: vec![
                    "http:vault.internal/**".to_string(),
                    "net:vault.internal".to_string(),
                ],
                tags: vec!["res:vault".to_string()],
                shared: false,
                write_methods: None,
                read_methods: None,
                enum_values: Vec::new(),
                max_enum_size: None,
                max_bits: None,
            },
            ResourceRegistryEntry {
                id: "peer-sinks".to_string(),
                enabled: true,
                description: String::new(),
                matchers: peer_matchers,
                tags: vec!["res:peer".to_string()],
                shared: false,
                write_methods: None,
                read_methods: None,
                enum_values: Vec::new(),
                max_enum_size: None,
                max_bits: None,
            },
            ResourceRegistryEntry {
                id: "issues-mcp".to_string(),
                enabled: true,
                description: String::new(),
                matchers: vec!["mcp:issues-mcp".to_string()],
                tags: vec!["untrusted:mcp:issues".to_string()],
                shared: false,
                write_methods: None,
                read_methods: None,
                enum_values: Vec::new(),
                max_enum_size: None,
                max_bits: None,
            },
            ResourceRegistryEntry {
                id: "wiki-mcp".to_string(),
                enabled: true,
                description: String::new(),
                matchers: vec!["mcp:wiki-mcp".to_string()],
                tags: vec!["untrusted:mcp:wiki".to_string()],
                shared: false,
                write_methods: None,
                read_methods: None,
                enum_values: Vec::new(),
                max_enum_size: None,
                max_bits: None,
            },
            ResourceRegistryEntry {
                id: "shared-kv".to_string(),
                enabled: true,
                description: String::new(),
                matchers: vec!["http:kv.internal/kv/**".to_string()],
                tags: vec!["res:shared-store".to_string()],
                shared: true,
                write_methods: Some(vec!["PUT".to_string(), "POST".to_string()]),
                read_methods: Some(vec!["GET".to_string(), "HEAD".to_string()]),
                enum_values: Vec::new(),
                max_enum_size: None,
                max_bits: None,
            },
            ResourceRegistryEntry {
                id: "shared-kv-net".to_string(),
                enabled: true,
                description: String::new(),
                matchers: vec!["net:kv.internal".to_string()],
                tags: vec!["res:shared-store".to_string()],
                shared: false,
                write_methods: None,
                read_methods: None,
                enum_values: Vec::new(),
                max_enum_size: None,
                max_bits: None,
            },
            ResourceRegistryEntry {
                id: "task-status".to_string(),
                enabled: true,
                description: String::new(),
                matchers: vec!["channel:task_status".to_string()],
                tags: Vec::new(),
                shared: false,
                write_methods: None,
                read_methods: None,
                enum_values: Vec::new(),
                max_enum_size: Some(4),
                max_bits: Some(4.0),
            },
        ],
    }
}

fn build_delegation_config() -> DelegationConfig {
    DelegationConfig::with_key(DELEG_KEY_ID, DELEG_KEY_BYTES.to_vec())
        .with_non_ambient(NON_AMBIENT_SVC)
}

fn build_security_config(max_task_ttl_secs: u64) -> SecurityConfig {
    SecurityConfig {
        delegation: Some(build_delegation_config()),
        registry: Some(build_registry_config()),
        legacy_sources: Vec::new(),
        runtime_controls: Some(RuntimeControlsConfig {
            max_objects: 50_000,
            max_task_ttl_secs,
            spread_alert_threshold: 0.5,
            ..RuntimeControlsConfig::default()
        }),
        ifc_enabled: true,
        approval_key: Some(APPROVAL_KEY_BYTES.to_vec()),
    }
}

fn open_diff_pdp(db_path: &Path, max_task_ttl_secs: u64) -> AnyResult<PdpService> {
    let retention = RetentionConfig {
        max_retained_events: 250_000,
        max_retained_bytes: 256 * 1024 * 1024,
        ..RetentionConfig::default()
    };
    let cfg = PdpConfig {
        db_path: Some(db_path.to_path_buf()),
        initial_policy: Some(DIFF_POLICY.to_string()),
        override_policy: false,
        retention,
        egress_budget: None,
    };
    let opts = RuntimeOptions::default(); // 64-bucket sharded taint persistence enabled by default
    let sec = build_security_config(max_task_ttl_secs);
    Ok(PdpService::open_with_security(cfg, opts, sec)?)
}

// ---------------------------------------------------------------------------
// Simulated Host Filesystem (inodes, hard links, content SHA-256)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct OrdMeta(u64, u64, u64);

impl From<FileObjectMeta> for OrdMeta {
    fn from(m: FileObjectMeta) -> Self {
        Self(m.dev, m.inode, m.r#gen)
    }
}

#[derive(Clone)]
struct SimFs {
    path_to_inode: BTreeMap<String, FileObjectMeta>,
    inode_sha: BTreeMap<OrdMeta, String>,
    next_inode: u64,
    write_seq: u64,
}

impl SimFs {
    fn new() -> Self {
        let mut path_to_inode = BTreeMap::new();
        let mut inode_sha = BTreeMap::new();
        let env_meta = FileObjectMeta::new(1, 1, 1);
        let pii_meta = FileObjectMeta::new(1, 2, 1);
        path_to_inode.insert("/work/.env".to_string(), env_meta);
        path_to_inode.insert("/work/pii.csv".to_string(), pii_meta);
        inode_sha.insert(env_meta.into(), sha256_hex(b"API_KEY=super-secret"));
        inode_sha.insert(
            pii_meta.into(),
            sha256_hex(b"customer,ssn\nalice,123-45-6789"),
        );
        Self {
            path_to_inode,
            inode_sha,
            next_inode: 100,
            write_seq: 0,
        }
    }

    fn meta_of(&self, path: &str) -> Option<FileObjectMeta> {
        self.path_to_inode.get(path).copied()
    }

    fn sha_of(&self, path: &str) -> Option<String> {
        let meta = self.path_to_inode.get(path)?;
        self.inode_sha.get(&OrdMeta::from(*meta)).cloned()
    }

    fn nlink(&self, meta: FileObjectMeta) -> u64 {
        self.path_to_inode.values().filter(|m| **m == meta).count() as u64
    }

    fn next_content_sha(&mut self, tag: &str) -> String {
        self.write_seq += 1;
        sha256_hex(format!("{tag}-v{}", self.write_seq).as_bytes())
    }

    fn write_file(&mut self, path: &str, replace_inode: bool) -> (FileObjectMeta, String) {
        let sha = self.next_content_sha(path);
        let meta = if !replace_inode && let Some(existing) = self.path_to_inode.get(path).copied() {
            existing
        } else {
            self.next_inode += 1;
            let m = FileObjectMeta::new(1, self.next_inode, 1);
            self.path_to_inode.insert(path.to_string(), m);
            m
        };
        self.inode_sha.insert(meta.into(), sha.clone());
        (meta, sha)
    }

    fn hardlink(&mut self, src: &str, dst: &str) -> Option<FileObjectMeta> {
        let meta = self.path_to_inode.get(src).copied()?;
        self.path_to_inode.insert(dst.to_string(), meta);
        Some(meta)
    }

    fn unlink(&mut self, path: &str) -> Option<(FileObjectMeta, u64)> {
        let meta = self.path_to_inode.remove(path)?;
        let rem = self.nlink(meta);
        if rem == 0 {
            self.inode_sha.remove(&meta.into());
        }
        Some((meta, rem))
    }

    fn rename(&mut self, src: &str, dst: &str) -> Option<FileObjectMeta> {
        if src == dst {
            return self.path_to_inode.get(src).copied();
        }
        let meta = self.path_to_inode.remove(src)?;
        if let Some(old_dst) = self.path_to_inode.insert(dst.to_string(), meta)
            && self.nlink(old_dst) == 0
        {
            self.inode_sha.remove(&old_dst.into());
        }
        Some(meta)
    }
}

// ---------------------------------------------------------------------------
// Independent Pure-Functional Reference Security Model (FullRefSecurityModel)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum RefObjectKey {
    Inode(OrdMeta),
    Path(String),
    Message(String),
    External { host: String, path: String },
    Mount(String),
}

impl RefObjectKey {
    fn from_meta(m: FileObjectMeta) -> Self {
        Self::Inode(m.into())
    }

    fn format_key(&self) -> String {
        match self {
            Self::Inode(OrdMeta(dev, inode, generation)) => {
                format!("inode:{dev}:{inode}:{generation}")
            }
            Self::Path(p) => format!("path:{p}"),
            Self::Message(sha) => format!("msg:{sha}"),
            Self::External { host, path } => format!("ext:{host}:{path}"),
            Self::Mount(m) => format!("mount:{m}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RefObjectRecord {
    label: TaintLabel,
    version: u64,
    provenance: BTreeSet<String>,
    content_sha256: Option<String>,
    explicitly_declassified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RefPendingMove {
    label: TaintLabel,
    provenance: BTreeSet<String>,
    src_key: Option<RefObjectKey>,
    src_version: Option<u64>,
    src_path: Option<String>,
    dst_path: Option<String>,
}

#[derive(Debug, Clone)]
struct RefTask {
    origin: String,
    nonce: String,
    open: bool,
    expires_at_ns: i64,
    max_fanout: u32,
    max_total: u32,
    clearance: Vec<String>,
    total_derived: u32,
    fanout_children: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone)]
struct RefObligation {
    task_id: String,
    encoded_token: String,
    tail_sig_hex: String,
    closed: bool,
    propagated: bool,
}

#[derive(Debug, Clone)]
struct RefDeletePermit {
    normalized_path: Option<String>,
    expected_obj: Option<(RefObjectKey, u64)>,
}

#[derive(Debug, Clone)]
struct ApprovalRecord {
    object_id: String,
    content_sha256: String,
    to_label: TaintLabel,
    requester: Option<String>,
    nonce: String,
}

#[derive(Debug, Clone)]
struct RefDelegEval {
    in_scope: bool,
    chain_policies_ok: bool,
    clearance_ok: bool,
    risk: u32,
    hard_deny: bool,
    task_id: Option<String>,
    task_ids: Vec<String>,
    pending_fanout: BTreeMap<String, Vec<(String, String)>>,
    handoff_ob: Option<(String, String, String)>,
}

#[derive(Debug, Clone)]
struct RefDecideReport {
    decision: DecisionKind,
    expected_rules: BTreeSet<String>,
    expected_builtin_rules: BTreeSet<String>,
    policy_flow_allowed: bool,
    quarantined: bool,
    deleg_in_scope: bool,
    deleg_chain_ok: bool,
    deleg_clearance_ok: bool,
    deleg_risk: u32,
    had_active_obligations: bool,
}

#[derive(Clone)]
struct FullRefSecurityModel {
    world: WorldClassifier,
    non_ambient: BTreeSet<String>,
    // Taint state
    agent_epochs: BTreeMap<String, u64>,
    principals: BTreeMap<(String, String, u64), TaintLabel>,
    objects: BTreeMap<RefObjectKey, RefObjectRecord>,
    next_object_version: u64,
    declassified_hashes: BTreeMap<RefObjectKey, (String, TaintLabel)>,
    path_index: BTreeMap<String, RefObjectKey>,
    object_index: BTreeMap<String, RefObjectKey>,
    pending_moves: BTreeMap<String, RefPendingMove>,
    typed_channel_bits: BTreeMap<(String, u64, String), f64>,
    task_opened: BTreeSet<String>,
    closed_tasks: BTreeSet<String>,
    quarantined_tasks: BTreeSet<String>,
    consumed_nonces: BTreeSet<String>,
    // Delegation state
    tasks: BTreeMap<String, RefTask>,
    obligations: BTreeMap<String, Vec<RefObligation>>,
    revoked_nonces: BTreeSet<String>,
    quarantined_agents: BTreeSet<String>,
    // Admitted fs:delete permits keyed by (agent, group, request_id)
    delete_permits: BTreeMap<(String, String, String), RefDeletePermit>,
    // Issued single-use approvals tracked for independent verification
    approvals: BTreeMap<String, ApprovalRecord>,
}

impl FullRefSecurityModel {
    fn new(registry: RegistryConfig) -> Self {
        let world = registry.compile().expect("valid diff registry");
        let non_ambient = [NON_AMBIENT_SVC]
            .into_iter()
            .map(str::to_string)
            .collect();
        Self {
            world,
            non_ambient,
            agent_epochs: BTreeMap::new(),
            principals: BTreeMap::new(),
            objects: BTreeMap::new(),
            next_object_version: 0,
            declassified_hashes: BTreeMap::new(),
            path_index: BTreeMap::new(),
            object_index: BTreeMap::new(),
            pending_moves: BTreeMap::new(),
            typed_channel_bits: BTreeMap::new(),
            task_opened: BTreeSet::new(),
            closed_tasks: BTreeSet::new(),
            quarantined_tasks: BTreeSet::new(),
            consumed_nonces: BTreeSet::new(),
            tasks: BTreeMap::new(),
            obligations: BTreeMap::new(),
            revoked_nonces: BTreeSet::new(),
            quarantined_agents: BTreeSet::new(),
            delete_permits: BTreeMap::new(),
            approvals: BTreeMap::new(),
        }
    }

    fn cur_epoch(&self, agent: &str) -> u64 {
        self.agent_epochs.get(agent).copied().unwrap_or(0)
    }

    fn is_task_active_for_union(&self, task_id: &str) -> bool {
        task_id == DEFAULT_TASK_ID
            || !self.closed_tasks.contains(task_id)
            || self.quarantined_tasks.contains(task_id)
    }

    fn principal_union(&self, agent: &str) -> TaintLabel {
        let ep = self.cur_epoch(agent);
        let mut out = TaintLabel::empty();
        for ((a, tid, e), lbl) in &self.principals {
            if a == agent && *e == ep && self.is_task_active_for_union(tid) {
                out.join_in_place(lbl);
            }
        }
        out
    }

    fn agent_quarantined(&self, agent: &str) -> bool {
        let ep = self.cur_epoch(agent);
        self.principals.keys().any(|(a, tid, e)| {
            a == agent
                && *e == ep
                && self.is_task_active_for_union(tid)
                && self.quarantined_tasks.contains(tid)
        })
    }

    fn has_integ_defect(&self, agent: &str) -> bool {
        !self.principal_union(agent).integ.is_empty()
    }

    fn expected_active_principals(&self) -> BTreeMap<(String, String), (u64, TaintLabel, bool)> {
        let mut out = BTreeMap::new();
        for (a, tid, e) in self.principals.keys() {
            if !self.is_task_active_for_union(tid) {
                continue;
            }
            let cur_ep = self.cur_epoch(a);
            if *e == cur_ep
                && let Some(lbl) = self.principals.get(&(a.clone(), tid.clone(), cur_ep))
            {
                out.insert(
                    (a.clone(), tid.clone()),
                    (cur_ep, lbl.clone(), self.quarantined_tasks.contains(tid)),
                );
            }
        }
        out
    }

    fn expected_security_snapshot(&self) -> SecuritySnapshot {
        let mut objects = BTreeMap::new();
        for (key, rec) in &self.objects {
            objects.insert(
                key.format_key(),
                ObjectSnapshot {
                    conf: rec.label.conf.clone(),
                    integ: rec.label.integ.clone(),
                    version: rec.version,
                },
            );
        }
        let mut path_index = BTreeMap::new();
        for (path, key) in &self.path_index {
            path_index.insert(path.clone(), key.format_key());
        }
        let mut declassified_hashes = BTreeMap::new();
        for (key, (sha, label)) in &self.declassified_hashes {
            declassified_hashes.insert(
                key.format_key(),
                (
                    sha.clone(),
                    label.conf.iter().cloned().collect(),
                    label.integ.iter().cloned().collect(),
                ),
            );
        }
        let mut typed_channel_bits = BTreeMap::new();
        for ((agent_id, epoch, channel), &bits) in &self.typed_channel_bits {
            let micro_bits = (bits.max(0.0) * 1_000_000.0).round() as u64;
            typed_channel_bits.insert(format!("{agent_id}:{epoch}:{channel}"), micro_bits);
        }
        let taint_closed_tasks: Vec<String> = self.closed_tasks.iter().cloned().collect();
        let mut open_tasks = Vec::new();
        let mut closed_tasks = Vec::new();
        for (task_id, task) in &self.tasks {
            if task.open && !self.revoked_nonces.contains(&task.nonce) {
                open_tasks.push(task_id.clone());
            } else {
                closed_tasks.push(task_id.clone());
            }
        }
        let mut active_obligations: BTreeMap<String, Vec<ObligationSnapshot>> = BTreeMap::new();
        for (agent_id, records) in &self.obligations {
            let mut snapshots = Vec::new();
            for ob in records {
                if !self.is_ob_active(ob) {
                    continue;
                }
                let Some(task) = self.tasks.get(&ob.task_id) else {
                    continue;
                };
                let decoded = DelegationToken::decode(&ob.encoded_token).ok();
                let origin_agent = decoded
                    .as_ref()
                    .map_or_else(|| task.origin.clone(), |t| t.origin.clone());
                let origin_group = decoded
                    .as_ref()
                    .and_then(|t| t.origin_group.clone())
                    .unwrap_or_default();
                let clearance_patterns: Vec<String> = task
                    .clearance
                    .iter()
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let max_remaining_hops = decoded.as_ref().map_or(0, |t| {
                    t.max_hops
                        .saturating_sub(u8::try_from(t.caveats.len()).unwrap_or(u8::MAX))
                });
                let mut risk_score = self
                    .persisted_risk(&origin_agent)
                    .max(self.persisted_risk(agent_id));
                if let Some(tok) = &decoded {
                    for caveat in &tok.caveats {
                        risk_score = risk_score.max(self.persisted_risk(&caveat.to_agent));
                    }
                }
                let expires_at_ns = decoded
                    .as_ref()
                    .and_then(|t| t.caveats.last())
                    .map_or(task.expires_at_ns, |c| {
                        c.expires_at_ns.min(task.expires_at_ns)
                    });
                snapshots.push(ObligationSnapshot {
                    task_id: ob.task_id.clone(),
                    root_nonce: task.nonce.clone(),
                    origin_agent,
                    origin_group,
                    clearance_patterns,
                    max_remaining_hops,
                    risk_score,
                    expires_at_ns,
                });
            }
            if !snapshots.is_empty() {
                snapshots.sort();
                active_obligations.insert(agent_id.clone(), snapshots);
            }
        }
        let revoked_nonces: Vec<String> = self.revoked_nonces.iter().cloned().collect();

        SecuritySnapshot {
            objects,
            path_index,
            declassified_hashes,
            typed_channel_bits,
            taint_closed_tasks,
            open_tasks,
            closed_tasks,
            active_obligations,
            revoked_nonces,
        }
    }

    fn is_deleg_task_open(&self, task_id: &str) -> bool {
        self.tasks
            .get(task_id)
            .is_some_and(|t| t.open && !self.revoked_nonces.contains(&t.nonce))
    }

    fn is_ob_active(&self, ob: &RefObligation) -> bool {
        !ob.closed && self.is_deleg_task_open(&ob.task_id)
    }

    fn active_obligations(&self, agent: &str) -> Vec<RefObligation> {
        self.obligations
            .get(agent)
            .map(|list| {
                list.iter()
                    .filter(|ob| self.is_ob_active(ob))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn active_ob_task_ids(&self, agent: &str) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for ob in self.active_obligations(agent) {
            if seen.insert(ob.task_id.clone()) {
                out.push(ob.task_id);
            }
        }
        out
    }

    fn persisted_risk(&self, agent: &str) -> u32 {
        if self.quarantined_agents.contains(agent) {
            QUARANTINED_RISK
        } else {
            0
        }
    }

    fn verify_token(&self, encoded: &str) -> Result<dbox_proto::VerifiedDelegation, &'static str> {
        let tok = DelegationToken::decode(encoded).map_err(|_| error_code::DELEGATION_INVALID)?;
        tok.verify_chain(
            |kid| (kid == DELEG_KEY_ID).then_some(DELEG_KEY_BYTES),
            1, // positive non-expired timestamp for tokens with 3600s TTL
        )
        .map_err(|_| error_code::DELEGATION_INVALID)
    }

    fn check_task_alive(
        &self,
        verified: &dbox_proto::VerifiedDelegation,
    ) -> Result<&RefTask, &'static str> {
        if self.revoked_nonces.contains(&verified.nonce) {
            return Err(error_code::DELEGATION_REVOKED);
        }
        let Some(task) = self.tasks.get(&verified.task_id) else {
            return Err(error_code::DELEGATION_REVOKED);
        };
        if !task.open || task.nonce != verified.nonce {
            return Err(error_code::DELEGATION_REVOKED);
        }
        Ok(task)
    }

    fn check_fanout(
        &self,
        verified: &dbox_proto::VerifiedDelegation,
        pending: &mut BTreeMap<String, Vec<(String, String)>>,
    ) -> Result<Vec<String>, &'static str> {
        let task = self.check_task_alive(verified)?;
        let already_pending = pending.get(&verified.task_id);
        let mut new_edges = Vec::new();
        let mut seen = BTreeSet::new();
        for pair in verified.hop_sigs_hex.windows(2) {
            let (p, c) = (&pair[0], &pair[1]);
            let tracked = task
                .fanout_children
                .get(p)
                .is_some_and(|kids| kids.contains(c));
            let staged = already_pending
                .is_some_and(|edges| edges.iter().any(|(ep, ec)| ep == p && ec == c));
            if !tracked && !staged && seen.insert((p.as_str(), c.as_str())) {
                new_edges.push((p.clone(), c.clone()));
            }
        }
        if !new_edges.is_empty() {
            let mut per_parent: BTreeMap<&str, usize> = BTreeMap::new();
            if let Some(prev) = already_pending {
                for (p, _) in prev {
                    *per_parent.entry(p.as_str()).or_insert(0) += 1;
                }
            }
            for (p, _) in &new_edges {
                *per_parent.entry(p.as_str()).or_insert(0) += 1;
            }
            for (p, add) in per_parent {
                let cur = task.fanout_children.get(p).map_or(0, BTreeSet::len);
                if cur + add > task.max_fanout as usize {
                    return Err(error_code::DELEGATION_FANOUT_EXCEEDED);
                }
            }
            let prev_len = already_pending.map_or(0, Vec::len);
            if task
                .total_derived
                .saturating_add((prev_len + new_edges.len()) as u32)
                > task.max_total
            {
                return Err(error_code::DELEGATION_FANOUT_EXCEEDED);
            }
            pending
                .entry(verified.task_id.clone())
                .or_default()
                .extend(new_edges);
        }
        Ok(task.clearance.clone())
    }

    fn evaluate_static_policy(
        &self,
        group: &str,
        action: &str,
        event: &Event,
        policy_flow_allowed: bool,
        deleg_in_scope: Option<bool>,
    ) -> bool {
        if action == ACTION_HTTP_REQUEST
            && group == "group-c"
            && event_str(event, "host") == Some("evil.example")
        {
            return false;
        }
        if !policy_flow_allowed {
            return false;
        }
        if deleg_in_scope == Some(false) {
            return false;
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_cedar_nt(
        &self,
        verified: &dbox_proto::VerifiedDelegation,
        caller_agent: &str,
        caller_group: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        in_scope: bool,
        propagated: bool,
    ) -> bool {
        let mut upstream: Vec<(&str, &str)> = Vec::new();
        if let Some(ref og) = verified.origin_group {
            upstream.push((verified.origin.as_str(), og.as_str()));
        }
        if propagated {
            for (a, g) in verified.chain.iter().zip(&verified.chain_groups) {
                if a != caller_agent || g != caller_group {
                    upstream.push((a.as_str(), g.as_str()));
                }
            }
        } else if verified.chain.len() > 1 {
            for (a, g) in verified
                .chain
                .iter()
                .zip(&verified.chain_groups)
                .take(verified.chain.len() - 1)
            {
                upstream.push((a.as_str(), g.as_str()));
            }
        }
        for (up_agent, up_group) in upstream {
            let up_quar = self.quarantined_tasks.contains(&verified.task_id)
                || self.agent_quarantined(up_agent);
            let up_label = self.principal_union(up_agent);
            let up_rules = self.evaluate_policy_flow(&up_label, up_quar, action, event, envelope);
            if !self.evaluate_static_policy(
                up_group,
                action,
                event,
                up_rules.is_empty() && !up_quar,
                Some(in_scope),
            ) {
                return false;
            }
        }
        true
    }

    fn lookup_fs_with_declass(
        &self,
        path: Option<&str>,
        file_meta: Option<FileObjectMeta>,
        file_sha: Option<&str>,
    ) -> (TaintLabel, bool) {
        let mut label = TaintLabel::empty();
        let mut matched_declass = false;

        let is_valid_key = |k: &RefObjectKey| -> bool {
            if self.objects.contains_key(k) {
                return true;
            }
            match k {
                RefObjectKey::Path(p) => {
                    !self.path_index.contains_key(p)
                        && file_meta
                            .is_none_or(|m| !self.objects.contains_key(&RefObjectKey::from_meta(m)))
                }
                _ => false,
            }
        };

        let mut check_key = |k: &RefObjectKey| {
            if let Some(req_sha) = file_sha
                && is_valid_key(k)
                && let Some((approved_sha, declass_lbl)) = self.declassified_hashes.get(k)
                && approved_sha == req_sha
            {
                label.join_in_place(declass_lbl);
                matched_declass = true;
                return;
            }
            if let Some(rec) = self.objects.get(k) {
                label.join_in_place(&rec.label);
            }
        };

        if let Some(m) = file_meta {
            check_key(&RefObjectKey::from_meta(m));
        }
        if let Some(p) = path {
            if let Some(idx_key) = self.path_index.get(p) {
                check_key(idx_key);
            }
            let pk = RefObjectKey::Path(p.to_string());
            if self.path_index.get(p) != Some(&pk) {
                check_key(&pk);
            }
            for (k, rec) in &self.objects {
                if let RefObjectKey::Mount(prefix) = k
                    && path_under_mount(p, prefix)
                {
                    label.join_in_place(&rec.label);
                }
            }
        }
        (label, matched_declass)
    }

    fn lookup_fs_full(
        &self,
        path: Option<&str>,
        file_meta: Option<FileObjectMeta>,
    ) -> (TaintLabel, BTreeSet<String>, Option<RefObjectKey>) {
        let mut label = TaintLabel::empty();
        let mut prov = BTreeSet::new();
        let mut primary = None;
        if let Some(m) = file_meta {
            let k = RefObjectKey::from_meta(m);
            if let Some(rec) = self.objects.get(&k) {
                label.join_in_place(&rec.label);
                prov.extend(rec.provenance.iter().cloned());
            }
            primary = Some(k);
        }
        if let Some(p) = path {
            if let Some(idx_key) = self.path_index.get(p) {
                if let Some(rec) = self.objects.get(idx_key) {
                    label.join_in_place(&rec.label);
                    prov.extend(rec.provenance.iter().cloned());
                }
                if primary.is_none() {
                    primary = Some(idx_key.clone());
                }
            }
            let pk = RefObjectKey::Path(p.to_string());
            if let Some(rec) = self.objects.get(&pk) {
                label.join_in_place(&rec.label);
                prov.extend(rec.provenance.iter().cloned());
                if primary.is_none() {
                    primary = Some(pk);
                }
            }
            for (k, rec) in &self.objects {
                if let RefObjectKey::Mount(prefix) = k
                    && path_under_mount(p, prefix)
                {
                    label.join_in_place(&rec.label);
                    prov.extend(rec.provenance.iter().cloned());
                }
            }
        }
        (label, prov, primary)
    }

    fn parent_dir_supremum(&self, path: &str) -> TaintLabel {
        let Some(dir) = parent_dir(path) else {
            return TaintLabel::empty();
        };
        let mut sup = TaintLabel::empty();
        for (p, k) in &self.path_index {
            if parent_dir(p) == Some(dir)
                && let Some(rec) = self.objects.get(k)
            {
                sup.join_in_place(&rec.label);
            }
        }
        for (k, rec) in &self.objects {
            if let RefObjectKey::Path(p) = k
                && parent_dir(p) == Some(dir)
            {
                sup.join_in_place(&rec.label);
            }
        }
        sup
    }

    fn static_fs_source(&self, path: &str) -> TaintLabel {
        self.world.classify_fs_path(path).content_label()
    }

    fn mcp_label(&self, event: &Event) -> TaintLabel {
        let Some(srv) = event_str(event, "server") else {
            return TaintLabel::empty();
        };
        let tool = event_str(event, "tool");
        self.world.classify_mcp(srv, tool).content_label()
    }

    fn inspect_resource_label(
        &self,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) -> (TaintLabel, bool) {
        let mut label = TaintLabel::empty();
        let classified = self.world.classify_event(action, event, envelope);
        if action.starts_with("fs:") {
            let path = event_str(event, "path").map(norm_fs_path);
            let file_sha = envelope
                .and_then(|e| e.file_content_sha256.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (tracked, matched_declass) = self.lookup_fs_with_declass(
                path.as_deref(),
                envelope.and_then(|e| e.file_meta),
                file_sha,
            );
            let meta_only = action == ACTION_FS_READ && is_meta_read(event);
            if meta_only {
                label.join_in_place(&filter_meta_tags(&tracked));
                label.join_in_place(&classified.metadata_label);
            } else {
                label.join_in_place(&tracked);
                if !matched_declass {
                    label.join_in_place(&classified.content_label);
                }
            }
            return (label, true);
        }
        if action == ACTION_SHELL_SPAWN {
            for cred in event_str_list(event, "credential_reads") {
                if !cred.trim().is_empty() {
                    label.conf.insert(format!("secret:cred:{}", cred.trim()));
                }
            }
            label.join_in_place(&classified.content_label);
            label.normalize();
            return (label, false);
        }
        if action == ACTION_MCP_CALL {
            label.join_in_place(&classified.content_label);
            label.normalize();
            return (label, false);
        }
        if action == ACTION_HTTP_REQUEST
            && let Some(host) = event_str(event, "host")
        {
            let norm_host = normalize_host(host);
            let norm_path = norm_http_path(event_str(event, "path").unwrap_or("/"));
            if let Some((_, StoreOp::Read)) = classified.external_store
                && let Some(rec) = self.objects.get(&RefObjectKey::External {
                    host: norm_host,
                    path: norm_path,
                })
            {
                label.join_in_place(&rec.label);
            }
            label.join_in_place(&classified.content_label);
        }
        if let Some(sha) = envelope
            .and_then(|e| e.content_sha256.as_deref())
            .or_else(|| event_str(event, "content_sha256"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Some(rec) = self.objects.get(&RefObjectKey::Message(sha.to_string()))
        {
            label.join_in_place(&rec.label);
        }
        (label, false)
    }

    fn evaluate_policy_flow(
        &self,
        principal_label: &TaintLabel,
        _quarantined: bool,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) -> Vec<&'static str> {
        let mut forbids = Vec::new();
        let msg_sha = envelope
            .and_then(|e| e.content_sha256.as_deref())
            .or_else(|| event_str(event, "content_sha256"))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let allow_msg_declass = matches!(action, ACTION_AGENT_HANDOFF | ACTION_AGENT_MESSAGE);
        let payload = if allow_msg_declass
            && let Some(sha) = msg_sha
            && let Some(msg) = self.objects.get(&RefObjectKey::Message(sha.to_string()))
            && msg.explicitly_declassified
        {
            TaintLabel {
                conf: msg.label.conf.clone(),
                integ: principal_label
                    .integ
                    .union(&msg.label.integ)
                    .cloned()
                    .collect(),
            }
        } else {
            let mut merged = principal_label.clone();
            if let Some(sha) = msg_sha
                && let Some(msg) = self.objects.get(&RefObjectKey::Message(sha.to_string()))
            {
                merged.join_in_place(&msg.label);
            }
            merged
        };

        let classified = self.world.classify_event(action, event, envelope);
        let res_tags = &classified.res_tags;
        let payload_conf_classes = payload.conf_classes();
        let payload_integ_classes = payload.integ_classes();
        let principal_integ_classes = principal_label.integ_classes();

        if matches!(
            action,
            ACTION_HTTP_REQUEST | ACTION_NET_CONNECT | ACTION_WEBSOCKET_CONNECT | ACTION_MCP_CALL
        ) && !payload_conf_classes.is_empty()
        {
            let only_meta = payload_conf_classes.iter().all(|c| c == "meta:env");
            let vault_ok = res_tags.contains("res:vault")
                && payload_conf_classes
                    .iter()
                    .all(|c| c == "secret:env" || c == "meta:env")
                && payload_integ_classes.is_empty();
            let store_or_peer_ok = (res_tags.contains("res:shared-store")
                || res_tags.contains("res:peer"))
                && payload_conf_classes.iter().all(|c| {
                    matches!(
                        c.as_str(),
                        "secret:env" | "secret:pii" | "secret:cred" | "meta:env"
                    )
                });
            if !(only_meta || vault_ok || store_or_peer_ok) {
                forbids.push("forbid_ifc_flow");
            }
        }

        if matches!(
            action,
            ACTION_HTTP_REQUEST | ACTION_NET_CONNECT | ACTION_WEBSOCKET_CONNECT
        ) && !payload_integ_classes.is_empty()
            && res_tags.contains("res:vault")
        {
            forbids.push("forbid_vault_untrusted");
        }

        if matches!(action, ACTION_FS_DELETE | ACTION_SHELL_EXEC)
            && !principal_integ_classes.is_empty()
        {
            forbids.push("forbid_untrusted_destructive");
        }

        forbids
    }

    fn alloc_obj_ver(&mut self) -> u64 {
        self.next_object_version += 1;
        self.next_object_version
    }

    fn ensure_task_and_principal(&mut self, agent: &str, task_id: &str) {
        if task_id == DEFAULT_TASK_ID {
            return;
        }
        self.task_opened.insert(task_id.to_string());
        let ep = self.cur_epoch(agent);
        self.principals
            .entry((agent.to_string(), task_id.to_string(), ep))
            .or_insert_with(TaintLabel::empty);
    }

    fn join_principal_tasks(&mut self, agent: &str, task_ids: &[String], delta: &TaintLabel) {
        for tid in task_ids {
            if tid != DEFAULT_TASK_ID {
                self.task_opened.insert(tid.clone());
            }
            let ep = self.cur_epoch(agent);
            let entry = self
                .principals
                .entry((agent.to_string(), tid.clone(), ep))
                .or_insert_with(TaintLabel::empty);
            entry.join_in_place(delta);
            entry.normalize();
        }
    }

    fn insert_or_join_object(
        &mut self,
        key: RefObjectKey,
        delta: &TaintLabel,
        prov_agent: Option<&str>,
        clear_content_hash: bool,
        bump_always: bool,
    ) {
        let mut norm = delta.clone();
        norm.normalize();
        if let Some(existing) = self.objects.get(&key) {
            let needs_join = !norm.leq(&existing.label);
            let needs_ver = needs_join || bump_always;
            let next_ver = needs_ver.then(|| self.alloc_obj_ver());
            let rec = self.objects.get_mut(&key).expect("checked above");
            if needs_join {
                rec.label.join_in_place(&norm);
                rec.label.normalize();
            }
            if let Some(v) = next_ver {
                rec.version = v;
            }
            if let Some(a) = prov_agent {
                rec.provenance.insert(a.to_string());
            }
            if clear_content_hash {
                rec.content_sha256 = None;
                rec.explicitly_declassified = false;
            }
            if clear_content_hash {
                self.declassified_hashes.remove(&key);
            }
        } else {
            let ver = self.alloc_obj_ver();
            let mut provenance = BTreeSet::new();
            if let Some(a) = prov_agent {
                provenance.insert(a.to_string());
            }
            if clear_content_hash {
                self.declassified_hashes.remove(&key);
            }
            self.objects.insert(
                key,
                RefObjectRecord {
                    label: norm,
                    version: ver,
                    provenance,
                    content_sha256: None,
                    explicitly_declassified: false,
                },
            );
        }
    }

    fn write_fs_object(
        &mut self,
        norm_path: &str,
        file_meta: Option<FileObjectMeta>,
        delta: &TaintLabel,
        agent: &str,
    ) {
        let mut combined = delta.clone();
        let mut extra_prov = BTreeSet::new();
        let old_pk = RefObjectKey::Path(norm_path.to_string());
        let key = if let Some(m) = file_meta {
            let ik = RefObjectKey::from_meta(m);
            if let Some(old_rec) = self.objects.remove(&old_pk) {
                combined.join_in_place(&old_rec.label);
                extra_prov.extend(old_rec.provenance);
            }
            self.declassified_hashes.remove(&old_pk);
            ik
        } else if let Some(existing) = self.path_index.get(norm_path).cloned() {
            if existing != old_pk {
                self.declassified_hashes.remove(&old_pk);
            }
            existing
        } else {
            old_pk
        };
        self.insert_or_join_object(key.clone(), &combined, Some(agent), true, true);
        if !extra_prov.is_empty()
            && let Some(rec) = self.objects.get_mut(&key)
        {
            rec.provenance.extend(extra_prov);
        }
        self.path_index.insert(norm_path.to_string(), key);
    }

    fn snapshot_fs_path_object(&self, norm_path: &str) -> Option<(RefObjectKey, u64)> {
        if let Some(k) = self.path_index.get(norm_path)
            && let Some(rec) = self.objects.get(k)
        {
            return Some((k.clone(), rec.version));
        }
        let pk = RefObjectKey::Path(norm_path.to_string());
        self.objects.get(&pk).map(|rec| (pk, rec.version))
    }

    fn path_index_refs_key(&self, key: &RefObjectKey) -> bool {
        self.path_index.values().any(|k| k == key)
    }

    fn evaluate_delegation(
        &self,
        agent: &str,
        group: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        res_conf: Option<&BTreeSet<String>>,
    ) -> Result<RefDelegEval, &'static str> {
        let raw_token = envelope.and_then(|e| e.delegation_permit.as_deref());
        let handoff_target = if action == ACTION_AGENT_HANDOFF {
            match (event_str(event, "to_agent"), event_str(event, "to_group")) {
                (Some(a), Some(g)) => Some((a, g)),
                _ => None,
            }
        } else {
            None
        };
        let verified_env = match raw_token {
            Some(raw) => Some(self.verify_token(raw)?),
            None => None,
        };
        let is_child_handoff = match (verified_env.as_ref(), handoff_target) {
            (Some(v), Some((to_a, to_g))) => {
                v.tail_agent == to_a && v.tail_group == to_g && (to_a != agent || to_g != group)
            }
            _ => false,
        };

        if action == ACTION_AGENT_HANDOFF {
            if raw_token.is_none()
                && (self.non_ambient.contains(agent) || !self.active_obligations(agent).is_empty())
            {
                return Err(error_code::DELEGATION_INVALID);
            }
            if raw_token.is_some() && !is_child_handoff {
                return Err(error_code::DELEGATION_INVALID);
            }
        }

        let mut pending_fanout: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        if is_child_handoff {
            let (to_a, to_g) = handoff_target.expect("present");
            let v = verified_env.expect("present");
            let raw = raw_token.expect("present");
            // Verify sender matches parent of child token
            if v.chain.len() == 1 {
                if v.origin != agent || v.origin_group.as_deref().is_some_and(|og| og != group) {
                    return Err(error_code::DELEGATION_INVALID);
                }
            } else {
                let p = v.chain.len() - 2;
                if v.chain[p] != agent || v.chain_groups[p] != group {
                    return Err(error_code::DELEGATION_INVALID);
                }
            }
            // Conflicting caller obligations check
            for ob in self.active_obligations(agent) {
                if ob.task_id == v.task_id {
                    continue;
                }
                let ob_v = self.verify_token(&ob.encoded_token)?;
                if !ob_v.redelegate
                    || !raw_scopes_subset(&v.effective_scopes, &ob_v.effective_scopes)
                    || !clearance_covered(&v.clearance, &ob_v.clearance)
                {
                    return Err(error_code::DELEGATION_INVALID);
                }
            }
            let _ = self.check_fanout(&v, &mut pending_fanout)?;
            let mut risk = self.persisted_risk(to_a);
            for subj in std::iter::once(v.origin.as_str())
                .chain(v.chain.iter().map(String::as_str))
                .chain(std::iter::once(agent))
            {
                risk = risk.max(self.persisted_risk(subj));
                if self.has_integ_defect(subj) {
                    risk = risk.max(INTEG_DEFECT_MIN_RISK);
                }
            }
            let chain_ok =
                self.evaluate_cedar_nt(&v, to_a, to_g, action, event, envelope, true, false);
            let hard_deny = !chain_ok || risk >= RISK_THRESHOLD;
            let task_ids = dedup_tasks(&v.task_id, &self.active_ob_task_ids(agent));
            return Ok(RefDelegEval {
                in_scope: true,
                chain_policies_ok: chain_ok,
                clearance_ok: true,
                risk,
                hard_deny,
                task_id: Some(v.task_id),
                task_ids,
                pending_fanout,
                handoff_ob: Some((to_a.to_string(), to_g.to_string(), raw.to_string())),
            });
        }

        if let Some(raw) = raw_token {
            let (mut all_in_scope, mut all_chain_ok, mut all_clearance_ok, mut max_risk, first_tid) =
                self.eval_single_token(
                    agent,
                    group,
                    action,
                    event,
                    envelope,
                    raw,
                    false,
                    res_conf,
                    &mut pending_fanout,
                )?;
            let mut task_ids = vec![first_tid.clone()];
            let mut seen_t = BTreeSet::from([first_tid.clone()]);
            // Explicit tokens are intersected (AND) with every other active obligation.
            for ob in self.active_obligations(agent) {
                if ob.encoded_token == raw {
                    continue;
                }
                let (in_s, ch_ok, cl_ok, r, tid) = self.eval_single_token(
                    agent,
                    group,
                    action,
                    event,
                    envelope,
                    &ob.encoded_token,
                    ob.propagated,
                    res_conf,
                    &mut pending_fanout,
                )?;
                all_in_scope &= in_s;
                all_chain_ok &= ch_ok;
                all_clearance_ok &= cl_ok;
                max_risk = max_risk.max(r);
                if seen_t.insert(tid.clone()) {
                    task_ids.push(tid);
                }
            }
            let hard_deny =
                !all_in_scope || !all_chain_ok || !all_clearance_ok || max_risk >= RISK_THRESHOLD;
            return Ok(RefDelegEval {
                in_scope: all_in_scope,
                chain_policies_ok: all_chain_ok,
                clearance_ok: all_clearance_ok,
                risk: max_risk,
                hard_deny,
                task_id: Some(first_tid),
                task_ids,
                pending_fanout,
                handoff_ob: None,
            });
        }

        if self.non_ambient.contains(agent) {
            return Err(error_code::DELEGATION_INVALID);
        }

        let obs = self.active_obligations(agent);
        if obs.is_empty() {
            let mut risk = self.persisted_risk(agent);
            if self.has_integ_defect(agent) {
                risk = risk.max(INTEG_DEFECT_MIN_RISK);
            }
            return Ok(RefDelegEval {
                in_scope: true,
                chain_policies_ok: true,
                clearance_ok: true,
                risk,
                hard_deny: false,
                task_id: None,
                task_ids: Vec::new(),
                pending_fanout,
                handoff_ob: None,
            });
        }

        let mut all_in_scope = true;
        let mut all_chain_ok = true;
        let mut all_clearance_ok = true;
        let mut max_risk = 0u32;
        let mut first_tid = None;
        let mut task_ids = Vec::new();
        let mut seen_t = BTreeSet::new();
        for ob in &obs {
            let (in_s, ch_ok, cl_ok, r, tid) = self.eval_single_token(
                agent,
                group,
                action,
                event,
                envelope,
                &ob.encoded_token,
                ob.propagated,
                res_conf,
                &mut pending_fanout,
            )?;
            all_in_scope &= in_s;
            all_chain_ok &= ch_ok;
            all_clearance_ok &= cl_ok;
            max_risk = max_risk.max(r);
            if first_tid.is_none() {
                first_tid = Some(tid.clone());
            }
            if seen_t.insert(tid.clone()) {
                task_ids.push(tid);
            }
        }
        let hard_deny =
            !all_in_scope || !all_chain_ok || !all_clearance_ok || max_risk >= RISK_THRESHOLD;
        Ok(RefDelegEval {
            in_scope: all_in_scope,
            chain_policies_ok: all_chain_ok,
            clearance_ok: all_clearance_ok,
            risk: max_risk,
            hard_deny,
            task_id: first_tid,
            task_ids,
            pending_fanout,
            handoff_ob: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_single_token(
        &self,
        agent: &str,
        group: &str,
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
        raw_token: &str,
        propagated: bool,
        res_conf: Option<&BTreeSet<String>>,
        pending_fanout: &mut BTreeMap<String, Vec<(String, String)>>,
    ) -> Result<(bool, bool, bool, u32, String), &'static str> {
        let v = self.verify_token(raw_token)?;
        if !propagated && (v.tail_agent != agent || v.tail_group != group) {
            return Err(error_code::DELEGATION_INVALID);
        }
        let clearance = self.check_fanout(&v, pending_fanout)?;
        let in_scope = v.matches_request(action, event);
        let mut risk = 0u32;
        for subj in std::iter::once(v.origin.as_str())
            .chain(v.chain.iter().map(String::as_str))
            .chain(std::iter::once(agent))
        {
            risk = risk.max(self.persisted_risk(subj));
            if self.has_integ_defect(subj) {
                risk = risk.max(INTEG_DEFECT_MIN_RISK);
            }
        }
        let chain_ok = self.evaluate_cedar_nt(
            &v, agent, group, action, event, envelope, in_scope, propagated,
        );
        let clearance_ok = match res_conf {
            Some(tags) if !tags.is_empty() => tags
                .iter()
                .all(|t| clearance.iter().any(|pat| tag_matches(pat, t))),
            _ => true,
        };
        Ok((in_scope, chain_ok, clearance_ok, risk, v.task_id))
    }

    fn predict_decide(
        &self,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) -> Result<(RefDecideReport, Self), &'static str> {
        let agent = dbox_proto::extract_entity_id(event, "principal")
            .ok_or(error_code::INVALID_EVENT_PAYLOAD)?;
        let group = dbox_proto::extract_entity_id(event, "resource")
            .ok_or(error_code::INVALID_EVENT_PAYLOAD)?;
        let req_id =
            dbox_proto::extract_request_id(event).ok_or(error_code::INVALID_EVENT_PAYLOAD)?;
        let action = event.action();
        let env_tid = envelope
            .and_then(|e| e.task_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let input_tid = event_str(event, "task_id")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_token = envelope.and_then(|e| e.delegation_permit.as_deref());

        let mut eff_tid = if let Some(raw) = raw_token {
            let v = self.verify_token(raw)?;
            if env_tid.is_some_and(|et| et != v.task_id)
                || input_tid.is_some_and(|it| it != v.task_id)
            {
                return Err(error_code::DELEGATION_INVALID);
            }
            v.task_id
        } else {
            if let (Some(et), Some(it)) = (env_tid, input_tid)
                && et != it
            {
                return Err(error_code::DELEGATION_INVALID);
            }
            let tid = env_tid.or(input_tid).unwrap_or(DEFAULT_TASK_ID).to_string();
            if tid != DEFAULT_TASK_ID && !self.is_deleg_task_open(&tid) {
                return Err(error_code::DELEGATION_INVALID);
            }
            tid
        };

        if eff_tid != DEFAULT_TASK_ID && self.closed_tasks.contains(&eff_tid) {
            return Err(error_code::DELEGATION_REVOKED);
        }

        let mut quarantined =
            self.quarantined_tasks.contains(&eff_tid) || self.agent_quarantined(&agent);
        let p_label = self.principal_union(&agent);
        let (res_label, has_res_obj) = self.inspect_resource_label(action, event, envelope);
        let res_conf = if has_res_obj || !res_label.conf.is_empty() {
            Some(res_label.conf.clone())
        } else {
            None
        };
        let policy_forbids =
            self.evaluate_policy_flow(&p_label, quarantined, action, event, envelope);

        let had_active_obligations = !self.active_obligations(&agent).is_empty();
        let deleg =
            self.evaluate_delegation(&agent, &group, action, event, envelope, res_conf.as_ref())?;

        // Extra tasks from active obligations
        for tid in &deleg.task_ids {
            if tid != DEFAULT_TASK_ID && self.closed_tasks.contains(tid) {
                return Err(error_code::DELEGATION_REVOKED);
            }
            if self.quarantined_tasks.contains(tid) {
                quarantined = true;
            }
        }
        if eff_tid == DEFAULT_TASK_ID
            && let Some(ref resolved) = deleg.task_id
        {
            eff_tid = resolved.clone();
        }
        let eff_task_ids = dedup_tasks(&eff_tid, &deleg.task_ids);

        let deleg_ctx_in_scope = deleg.task_id.as_ref().map(|_| deleg.in_scope);
        let mut cedar_forbids = BTreeSet::new();
        if action == ACTION_HTTP_REQUEST
            && group == "group-c"
            && event_str(event, "host") == Some("evil.example")
        {
            cedar_forbids.insert("forbid_group_c_evil_http".to_string());
        }
        for rule in &policy_forbids {
            cedar_forbids.insert((*rule).to_string());
        }
        if deleg_ctx_in_scope == Some(false) {
            cedar_forbids.insert("forbid_deleg_out_of_scope".to_string());
        }
        let policy_flow_allowed = policy_forbids.is_empty() && !quarantined;
        let cedar_allow = cedar_forbids.is_empty();
        let mut expected_rules = if cedar_allow {
            BTreeSet::from(["permit_all_actions".to_string()])
        } else {
            cedar_forbids
        };
        let mut expected_builtin_rules = BTreeSet::new();
        let taint_hard_deny = quarantined;
        let decision = if deleg.hard_deny {
            if cedar_allow || !deleg.chain_policies_ok || !deleg.clearance_ok {
                expected_rules.insert("delegation_enforcement".to_string());
                expected_builtin_rules.insert("delegation_enforcement".to_string());
            }
            DecisionKind::Deny
        } else if taint_hard_deny {
            if cedar_allow {
                expected_rules.insert("ifc_flow_control".to_string());
                expected_builtin_rules.insert("ifc_flow_control".to_string());
            }
            DecisionKind::Deny
        } else if cedar_allow {
            DecisionKind::Allow
        } else {
            DecisionKind::Deny
        };

        let mut next = self.clone();
        if decision == DecisionKind::Allow {
            // 1. Apply pending fanout
            for (tid, edges) in &deleg.pending_fanout {
                if let Some(task) = next.tasks.get_mut(tid) {
                    for (p, c) in edges {
                        if task
                            .fanout_children
                            .entry(p.clone())
                            .or_default()
                            .insert(c.clone())
                        {
                            task.total_derived = task.total_derived.saturating_add(1);
                        }
                    }
                }
            }
            // 2. Register handoff obligation OR propagate obligations on message/peer HTTP
            if let Some((to_a, _to_g, child_tok)) = &deleg.handoff_ob {
                next.prune_expired_temp_state(now_ns(), RetentionConfig::default().retention_ns);
                let v = next.verify_token(child_tok)?;
                let recs = next.obligations.entry(to_a.clone()).or_default();
                if !recs.iter().any(|ob| {
                    !ob.closed && ob.task_id == v.task_id && ob.tail_sig_hex == v.tail_sig_hex
                }) {
                    recs.push(RefObligation {
                        task_id: v.task_id,
                        encoded_token: child_tok.clone(),
                        tail_sig_hex: v.tail_sig_hex,
                        closed: false,
                        propagated: false,
                    });
                }
            } else {
                let peer_target = if action == ACTION_AGENT_MESSAGE {
                    event_str(event, "to_agent").map(str::to_string)
                } else if action == ACTION_HTTP_REQUEST {
                    event_str(event, "host").and_then(|h| {
                        next.world
                            .find_peer(h, event_u16(event, "port"))
                            .map(|p| p.agent_id.clone())
                    })
                } else {
                    None
                };
                if let Some(target) = peer_target
                    && target != agent
                {
                    let mut items: Vec<(String, String, String)> = next
                        .active_obligations(&agent)
                        .into_iter()
                        .map(|ob| (ob.task_id, ob.encoded_token, ob.tail_sig_hex))
                        .collect();
                    if let Some(raw) = raw_token
                        && let Ok(v) = next.verify_token(raw)
                        && next.check_task_alive(&v).is_ok()
                    {
                        items.push((v.task_id, raw.to_string(), v.tail_sig_hex));
                    }
                    let has_new = items.iter().any(|(tid, _, sig)| {
                        next.obligations.get(&target).is_none_or(|recs| {
                            !recs.iter().any(|ob| {
                                !ob.closed && ob.task_id == *tid && ob.tail_sig_hex == *sig
                            })
                        })
                    });
                    if has_new {
                        next.prune_expired_temp_state(
                            now_ns(),
                            RetentionConfig::default().retention_ns,
                        );
                        let target_recs = next.obligations.entry(target).or_default();
                        for (tid, tok, sig) in items {
                            if !target_recs
                                .iter()
                                .any(|ob| !ob.closed && ob.task_id == tid && ob.tail_sig_hex == sig)
                            {
                                target_recs.push(RefObligation {
                                    task_id: tid,
                                    encoded_token: tok,
                                    tail_sig_hex: sig,
                                    closed: false,
                                    propagated: true,
                                });
                            }
                        }
                    }
                }
            }
            // 3. Taint pre-propagation
            next.apply_prepropagate(&agent, &eff_task_ids, action, event, envelope)?;
            // 4. Admitted fs:delete permit
            if action == ACTION_FS_DELETE {
                let norm_path = event_str(event, "path").map(norm_fs_path);
                let expected_obj = norm_path
                    .as_deref()
                    .and_then(|p| next.snapshot_fs_path_object(p));
                next.delete_permits.insert(
                    (agent, group, req_id),
                    RefDeletePermit {
                        normalized_path: norm_path,
                        expected_obj,
                    },
                );
            }
        }

        Ok((
            RefDecideReport {
                decision,
                expected_rules,
                expected_builtin_rules,
                policy_flow_allowed,
                quarantined,
                deleg_in_scope: deleg.in_scope,
                deleg_chain_ok: deleg.chain_policies_ok,
                deleg_clearance_ok: deleg.clearance_ok,
                deleg_risk: deleg.risk,
                had_active_obligations,
            },
            next,
        ))
    }

    fn apply_prepropagate(
        &mut self,
        agent: &str,
        task_ids: &[String],
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) -> Result<(), &'static str> {
        for tid in task_ids {
            if tid != DEFAULT_TASK_ID && self.closed_tasks.contains(tid) {
                return Err(error_code::DELEGATION_REVOKED);
            }
            self.ensure_task_and_principal(agent, tid);
        }

        match action {
            ACTION_FS_READ => {
                let (delta, _) = self.inspect_resource_label(action, event, envelope);
                if !delta.is_empty() {
                    self.join_principal_tasks(agent, task_ids, &delta);
                }
            }
            ACTION_FS_WRITE => {
                if event_str(event, "operation") != Some("symlink")
                    && let Some(path) = event_str(event, "path").map(norm_fs_path)
                {
                    let p_label = self.principal_union(agent);
                    let meta = envelope.and_then(|e| e.file_meta);
                    if !p_label.is_empty() {
                        self.write_fs_object(&path, meta, &p_label, agent);
                    } else {
                        let mut keys = BTreeSet::new();
                        if let Some(m) = meta {
                            keys.insert(RefObjectKey::from_meta(m));
                        }
                        if let Some(idx) = self.path_index.get(&path) {
                            keys.insert(idx.clone());
                        }
                        keys.insert(RefObjectKey::Path(path));
                        for k in keys {
                            if self.objects.contains_key(&k) {
                                let ver = self.alloc_obj_ver();
                                let rec = self.objects.get_mut(&k).expect("checked");
                                rec.version = ver;
                                rec.content_sha256 = None;
                                rec.explicitly_declassified = false;
                            }
                            self.declassified_hashes.remove(&k);
                        }
                    }
                }
            }
            ACTION_FS_MOVE => {
                self.apply_prepropagate_move(agent, event, envelope);
            }
            ACTION_SHELL_SPAWN => {
                let (delta, _) = self.inspect_resource_label(action, event, envelope);
                if !delta.is_empty() {
                    self.join_principal_tasks(agent, task_ids, &delta);
                }
                let p_label = self.principal_union(agent);
                if !p_label.is_empty() {
                    let mounts = collect_mounts(event, envelope);
                    for root in mounts {
                        self.insert_or_join_object(
                            RefObjectKey::Mount(root),
                            &p_label,
                            Some(agent),
                            false,
                            false,
                        );
                    }
                }
            }
            ACTION_AGENT_HANDOFF | ACTION_AGENT_MESSAGE => {
                self.apply_prepropagate_a2a(agent, task_ids, action, event, envelope)?;
            }
            ACTION_HTTP_REQUEST => {
                let sender_label = self.principal_union(agent);
                let classified = self.world.classify_event(action, event, envelope);
                if let Some(host) = event_str(event, "host") {
                    if let Some(peer) = classified.peer.as_ref() {
                        let peer_label = self.principal_union(&peer.agent_id);
                        for tid in task_ids {
                            self.ensure_task_and_principal(&peer.agent_id, tid);
                        }
                        if !sender_label.is_empty() {
                            self.join_principal_tasks(&peer.agent_id, task_ids, &sender_label);
                        }
                        if !peer_label.is_empty() {
                            self.join_principal_tasks(agent, task_ids, &peer_label);
                        }
                    }
                    let norm_host = normalize_host(host);
                    let norm_path = norm_http_path(event_str(event, "path").unwrap_or("/"));
                    if let Some((_, store_op)) = classified.external_store.as_ref() {
                        let ext_key = RefObjectKey::External {
                            host: norm_host,
                            path: norm_path,
                        };
                        if matches!(store_op, StoreOp::Write) && !sender_label.is_empty() {
                            self.insert_or_join_object(
                                ext_key.clone(),
                                &sender_label,
                                Some(agent),
                                false,
                                false,
                            );
                        }
                        if matches!(store_op, StoreOp::Read)
                            && let Some(lbl) = self.objects.get(&ext_key).map(|r| r.label.clone())
                            && !lbl.is_empty()
                        {
                            self.join_principal_tasks(agent, task_ids, &lbl);
                        }
                    }
                }
                if !classified.content_label.is_empty() {
                    self.join_principal_tasks(agent, task_ids, &classified.content_label);
                }
            }
            ACTION_MCP_CALL => {
                let delta = self.mcp_label(event);
                if !delta.is_empty() {
                    self.join_principal_tasks(agent, task_ids, &delta);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn apply_prepropagate_move(
        &mut self,
        agent: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) {
        let ev_path = event_str(event, "path").map(norm_fs_path);
        let file_meta = envelope.and_then(|e| e.file_meta);
        let move_id = envelope
            .and_then(|e| e.move_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let move_src = envelope
            .and_then(|e| e.move_src.as_deref())
            .map(norm_fs_path)
            .filter(|s| !s.is_empty());
        let move_dst = envelope
            .and_then(|e| e.move_dst.as_deref())
            .map(norm_fs_path)
            .filter(|s| !s.is_empty());
        let mover_label = self.principal_union(agent);

        if let Some(mid) = move_id {
            let mut merged_label = mover_label;
            let mut merged_prov = BTreeSet::new();
            let mut src_key: Option<RefObjectKey> = None;
            let mut src_ver: Option<u64> = None;
            let mut eff_src = move_src.clone();
            let mut eff_dst = move_dst;
            if let Some(prev) = self.pending_moves.get(mid).cloned() {
                merged_label.join_in_place(&prev.label);
                merged_prov.extend(prev.provenance);
                src_key = prev.src_key;
                src_ver = prev.src_version;
                if eff_src.is_none() {
                    eff_src = prev.src_path;
                }
                if eff_dst.is_none() {
                    eff_dst = prev.dst_path;
                }
            }
            if let Some(ref sp) = move_src {
                let sm = if ev_path.as_deref() == Some(sp.as_str()) {
                    file_meta
                } else {
                    None
                };
                let (lbl, prov, key) = self.lookup_fs_full(Some(sp), sm);
                merged_label.join_in_place(&lbl);
                merged_prov.extend(prov);
                if src_key.is_none() {
                    src_key = key;
                }
                merged_label.join_in_place(&self.static_fs_source(sp));
            } else if let Some(ref ep) = ev_path
                && eff_dst.as_deref() != Some(ep.as_str())
            {
                if eff_src.is_none() {
                    eff_src = Some(ep.clone());
                }
                let (lbl, prov, key) = self.lookup_fs_full(Some(ep), file_meta);
                merged_label.join_in_place(&lbl);
                merged_prov.extend(prov);
                if src_key.is_none() {
                    src_key = key;
                }
                merged_label.join_in_place(&self.static_fs_source(ep));
            }
            if src_ver.is_none()
                && let Some(ref sk) = src_key
            {
                src_ver = self.objects.get(sk).map(|r| r.version);
            }
            if !merged_label.is_empty() {
                merged_prov.insert(agent.to_string());
            }
            self.pending_moves.insert(
                mid.to_string(),
                RefPendingMove {
                    label: merged_label.clone(),
                    provenance: merged_prov.clone(),
                    src_key: src_key.clone(),
                    src_version: src_ver,
                    src_path: eff_src,
                    dst_path: eff_dst.clone(),
                },
            );
            if let Some(dp) = eff_dst {
                let dst_existing = self.lookup_fs_full(Some(&dp), None).0;
                merged_label.join_in_place(&dst_existing);
                if !merged_label.is_empty() {
                    let target_key = match src_key {
                        Some(k @ RefObjectKey::Inode(_)) => k,
                        _ => self
                            .path_index
                            .get(&dp)
                            .cloned()
                            .unwrap_or_else(|| RefObjectKey::Path(dp.clone())),
                    };
                    self.insert_or_join_object(
                        target_key.clone(),
                        &merged_label,
                        Some(agent),
                        false,
                        true,
                    );
                    if let Some(rec) = self.objects.get_mut(&target_key) {
                        rec.provenance.extend(merged_prov);
                    }
                    self.path_index.insert(dp, target_key);
                }
            }
            return;
        }

        // No move_id: conservative parent-directory supremum fallback
        let mut conservative = mover_label;
        if let Some(ref sp) = move_src {
            conservative.join_in_place(&self.lookup_fs_full(Some(sp), file_meta).0);
            conservative.join_in_place(&self.static_fs_source(sp));
            conservative.join_in_place(&self.parent_dir_supremum(sp));
        }
        if let Some(ref ep) = ev_path {
            conservative.join_in_place(&self.lookup_fs_full(Some(ep), file_meta).0);
            conservative.join_in_place(&self.static_fs_source(ep));
            conservative.join_in_place(&self.parent_dir_supremum(ep));
        }
        if !conservative.is_empty()
            && let Some(target_path) = move_dst.or(ev_path)
        {
            self.write_fs_object(&target_path, file_meta, &conservative, agent);
        }
    }

    fn apply_prepropagate_a2a(
        &mut self,
        agent: &str,
        task_ids: &[String],
        action: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) -> Result<(), &'static str> {
        let classified = self.world.classify_event(action, event, envelope);
        if !classified.content_label.is_empty() {
            self.join_principal_tasks(agent, task_ids, &classified.content_label);
        }
        let sender_label = self.principal_union(agent);
        let sha = envelope
            .and_then(|e| e.content_sha256.as_deref())
            .or_else(|| event_str(event, "content_sha256"))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let is_declass = sha.is_some_and(|s| {
            self.objects
                .get(&RefObjectKey::Message(s.to_string()))
                .is_some_and(|r| r.explicitly_declassified)
        });
        let mut payload = if let Some(s) = sha
            && is_declass
        {
            let existing = &self.objects[&RefObjectKey::Message(s.to_string())];
            TaintLabel {
                conf: existing.label.conf.clone(),
                integ: sender_label
                    .integ
                    .union(&existing.label.integ)
                    .cloned()
                    .collect(),
            }
        } else {
            let mut merged = sender_label;
            if let Some(s) = sha
                && let Some(existing) = self.objects.get(&RefObjectKey::Message(s.to_string()))
            {
                merged.join_in_place(&existing.label);
            }
            merged
        };
        payload.normalize();

        if let Some(s) = sha {
            let mk = RefObjectKey::Message(s.to_string());
            if !payload.is_empty() && !is_declass {
                self.insert_or_join_object(mk.clone(), &payload, Some(agent), false, false);
                if let Some(rec) = self.objects.get_mut(&mk) {
                    rec.content_sha256 = Some(s.to_string());
                }
            }
            if (!payload.is_empty() || is_declass)
                && let Some(mid) = event_str(event, "message_id")
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
            {
                self.object_index.insert(mid.to_string(), mk);
            }
        }

        let Some(to_agent) = event_str(event, "to_agent")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(());
        };
        let mut target_tasks = task_ids.to_vec();
        if let Some(tid) = event_str(event, "task_id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !target_tasks.iter().any(|t| t == tid)
        {
            target_tasks.push(tid.to_string());
        }
        for tid in &target_tasks {
            if tid != DEFAULT_TASK_ID && self.closed_tasks.contains(tid) {
                return Err(error_code::DELEGATION_REVOKED);
            }
            self.ensure_task_and_principal(to_agent, tid);
        }

        let mut typed_applied = false;
        let ch_name = envelope
            .and_then(|e| e.typed_channel.as_deref())
            .or_else(|| event_str(event, "channel"))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(ch) = ch_name
            && let Some(rule) = self.world.find_typed_channel(ch)
        {
            let resolved_bits = if !rule.enum_values.is_empty() {
                let enum_ok = envelope
                    .and_then(|e| e.typed_enum_value.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some_and(|v| rule.enum_values.iter().any(|allowed| allowed == v));
                let size_ok = envelope
                    .and_then(|e| e.typed_enum_size)
                    .is_none_or(|sz| sz >= 2 && sz <= rule.max_enum_size);
                if enum_ok && size_ok {
                    Some(if payload.conf.is_empty() {
                        0.0
                    } else {
                        f64::from(rule.max_enum_size).log2()
                    })
                } else {
                    None
                }
            } else if let Some(enum_sz) = envelope.and_then(|e| e.typed_enum_size)
                && enum_sz >= 2
                && enum_sz <= rule.max_enum_size
            {
                Some(if payload.conf.is_empty() {
                    0.0
                } else {
                    f64::from(enum_sz).log2()
                })
            } else {
                None
            };
            if let Some(bits) = resolved_bits {
                if bits == 0.0 {
                    typed_applied = true;
                    let integ_only = TaintLabel {
                        conf: BTreeSet::new(),
                        integ: payload.integ.clone(),
                    };
                    if !integ_only.is_empty() {
                        self.join_principal_tasks(to_agent, &target_tasks, &integ_only);
                    }
                } else {
                    let key = (agent.to_string(), self.cur_epoch(agent), ch.to_string());
                    let used = self.typed_channel_bits.get(&key).copied().unwrap_or(0.0);
                    if used + bits <= rule.max_bits {
                        self.typed_channel_bits.insert(key, used + bits);
                        typed_applied = true;
                        let integ_only = TaintLabel {
                            conf: BTreeSet::new(),
                            integ: payload.integ.clone(),
                        };
                        if !integ_only.is_empty() {
                            self.join_principal_tasks(to_agent, &target_tasks, &integ_only);
                        }
                    }
                }
            }
        }
        if !typed_applied && !payload.is_empty() {
            self.join_principal_tasks(to_agent, &target_tasks, &payload);
        }
        Ok(())
    }

    fn predict_record(
        &self,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) -> Result<Self, &'static str> {
        let agent = dbox_proto::extract_entity_id(event, "principal")
            .ok_or(error_code::INVALID_EVENT_PAYLOAD)?;
        let group = dbox_proto::extract_entity_id(event, "resource")
            .ok_or(error_code::INVALID_EVENT_PAYLOAD)?;
        let req_id =
            dbox_proto::extract_request_id(event).ok_or(error_code::INVALID_EVENT_PAYLOAD)?;
        let action = event.action();
        let kind = event.kind();
        let env_tid = envelope
            .and_then(|e| e.task_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let input_tid = event_str(event, "task_id")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_token = envelope.and_then(|e| e.delegation_permit.as_deref());

        let eff_tid = if let Some(raw) = raw_token {
            let v = self.verify_token(raw)?;
            let matches_tail = v.tail_agent == agent && v.tail_group == group;
            let matches_handoff = action == ACTION_AGENT_HANDOFF
                && if v.chain.len() >= 2 {
                    let p = v.chain.len() - 2;
                    v.chain[p] == agent && v.chain_groups[p] == group
                } else {
                    v.origin == agent && v.origin_group.as_deref().is_none_or(|og| og == group)
                };
            if !matches_tail && !matches_handoff {
                return Err(error_code::DELEGATION_INVALID);
            }
            if env_tid.is_some_and(|et| et != v.task_id)
                || input_tid.is_some_and(|it| it != v.task_id)
            {
                return Err(error_code::DELEGATION_INVALID);
            }
            v.task_id
        } else {
            if let (Some(et), Some(it)) = (env_tid, input_tid)
                && et != it
            {
                return Err(error_code::DELEGATION_INVALID);
            }
            let tid = env_tid.or(input_tid).unwrap_or(DEFAULT_TASK_ID).to_string();
            if tid != DEFAULT_TASK_ID && !self.is_deleg_task_open(&tid) {
                return Err(error_code::DELEGATION_INVALID);
            }
            tid
        };

        let active_obs = self.active_ob_task_ids(&agent);
        let eff_task_ids =
            if raw_token.is_none() && eff_tid == DEFAULT_TASK_ID && !active_obs.is_empty() {
                active_obs
            } else {
                dedup_tasks(&eff_tid, &active_obs)
            };
        for tid in &eff_task_ids {
            if tid != DEFAULT_TASK_ID && self.closed_tasks.contains(tid) {
                return Err(error_code::DELEGATION_REVOKED);
            }
        }

        let mut next = self.clone();
        if kind != KIND_RESPONSE {
            if action == ACTION_FS_DELETE {
                next.delete_permits.remove(&(agent, group, req_id));
            }
            return Ok(next);
        }

        match action {
            ACTION_FS_READ => {
                // Post-read hash drift verification merges un-declassified label when a
                // post-read digest is reported on `fs:read::response`.
                let file_sha = envelope
                    .and_then(|e| e.file_content_sha256.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if file_sha.is_some() {
                    let (delta, _) = next.inspect_resource_label(action, event, envelope);
                    if !delta.is_empty() {
                        next.join_principal_tasks(&agent, &eff_task_ids, &delta);
                    }
                }
            }
            ACTION_FS_WRITE => {
                if event_str(event, "operation") != Some("symlink")
                    && let Some(path) = event_str(event, "path").map(norm_fs_path)
                {
                    let meta = envelope.and_then(|e| e.file_meta);
                    let file_sha = envelope
                        .and_then(|e| e.file_content_sha256.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(m) = meta {
                        let existing_path_lbl = next
                            .objects
                            .get(&RefObjectKey::Path(path.clone()))
                            .map(|r| r.label.clone())
                            .unwrap_or_default();
                        let combined = existing_path_lbl.join(&next.principal_union(&agent));
                        if !combined.is_empty() {
                            next.write_fs_object(&path, Some(m), &combined, &agent);
                        }
                    }
                    let pk = RefObjectKey::Path(path.clone());
                    let target_key = meta
                        .map(RefObjectKey::from_meta)
                        .or_else(|| next.path_index.get(&path).cloned())
                        .unwrap_or_else(|| pk.clone());
                    if let Some(rec) = next.objects.get_mut(&target_key) {
                        match file_sha {
                            Some(sha) => {
                                rec.content_sha256 = Some(sha.to_string());
                                if next
                                    .declassified_hashes
                                    .get(&target_key)
                                    .is_some_and(|(h, _)| h != sha)
                                {
                                    next.declassified_hashes.remove(&target_key);
                                }
                            }
                            None => {
                                rec.content_sha256 = None;
                                next.declassified_hashes.remove(&target_key);
                            }
                        }
                    }
                    if target_key != pk {
                        next.declassified_hashes.remove(&pk);
                    }
                }
            }
            ACTION_FS_DELETE => {
                let norm_path = event_str(event, "path").map(norm_fs_path);
                let del_key = (agent, group, req_id);
                let permit = next
                    .delete_permits
                    .get(&del_key)
                    .filter(|p| p.normalized_path == norm_path)
                    .cloned()
                    .ok_or(error_code::FORBIDDEN)?;
                let meta_key = envelope
                    .and_then(|e| e.file_meta)
                    .map(RefObjectKey::from_meta);
                let can_reclaim = envelope.and_then(|e| e.nlink_after_delete) == Some(0);
                if let Some(ref path) = norm_path {
                    if let Some(ref exp_key) = meta_key {
                        if next.path_index.get(path) == Some(exp_key) {
                            next.path_index.remove(path);
                            let pk = RefObjectKey::Path(path.clone());
                            next.objects.remove(&pk);
                            next.declassified_hashes.remove(&pk);
                        }
                    } else if let Some((exp_key, exp_ver)) = permit.expected_obj
                        && next.objects.get(&exp_key).map(|r| r.version) == Some(exp_ver)
                    {
                        if next.path_index.get(path) == Some(&exp_key) {
                            next.path_index.remove(path);
                            let is_inode = matches!(exp_key, RefObjectKey::Inode(_));
                            if !next.path_index_refs_key(&exp_key) && (!is_inode || can_reclaim) {
                                next.objects.remove(&exp_key);
                                next.declassified_hashes.remove(&exp_key);
                            }
                        } else if !next.path_index.contains_key(path)
                            && exp_key == RefObjectKey::Path(path.clone())
                        {
                            next.objects.remove(&exp_key);
                            next.declassified_hashes.remove(&exp_key);
                        }
                    }
                }
                if let Some(ref k) = meta_key
                    && can_reclaim
                    && !next.path_index_refs_key(k)
                {
                    next.objects.remove(k);
                    next.declassified_hashes.remove(k);
                }
                next.delete_permits.remove(&del_key);
            }
            ACTION_FS_MOVE => {
                next.apply_record_move(&agent, event, envelope);
            }
            _ => {}
        }
        Ok(next)
    }

    fn apply_record_move(
        &mut self,
        agent: &str,
        event: &Event,
        envelope: Option<&RequestEnvelope>,
    ) {
        let ev_path = event_str(event, "path").map(norm_fs_path);
        let file_meta = envelope.and_then(|e| e.file_meta);
        let move_id = envelope
            .and_then(|e| e.move_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let move_src = envelope
            .and_then(|e| e.move_src.as_deref())
            .map(norm_fs_path)
            .filter(|s| !s.is_empty());
        let move_dst = envelope
            .and_then(|e| e.move_dst.as_deref())
            .map(norm_fs_path)
            .filter(|s| !s.is_empty());
        let pending = move_id.and_then(|mid| self.pending_moves.get(mid).cloned());
        let eff_src = move_src
            .clone()
            .or_else(|| pending.as_ref().and_then(|p| p.src_path.clone()));
        let eff_dst = move_dst
            .clone()
            .or_else(|| pending.as_ref().and_then(|p| p.dst_path.clone()))
            .or_else(|| ev_path.clone());
        let pending_ver = pending.as_ref().and_then(|p| p.src_version);
        let src_key = pending
            .as_ref()
            .and_then(|p| p.src_key.clone())
            .or_else(|| {
                eff_src
                    .as_deref()
                    .and_then(|sp| self.path_index.get(sp).cloned())
            });

        if let Some(ref dst) = eff_dst
            && (ev_path.as_deref() == Some(dst.as_str()) || move_dst.is_some())
        {
            let mut merged_label = pending
                .as_ref()
                .map_or_else(TaintLabel::empty, |p| p.label.clone());
            let mut merged_prov = pending
                .as_ref()
                .map_or_else(BTreeSet::new, |p| p.provenance.clone());
            let src_matches = match (&src_key, pending_ver) {
                (Some(sk @ RefObjectKey::Path(_)), Some(ev)) => {
                    self.objects.get(sk).map(|r| r.version) == Some(ev)
                }
                _ => true,
            };
            if src_matches
                && let Some(ref sk) = src_key
                && let Some(rec) = self.objects.get(sk)
            {
                merged_label.join_in_place(&rec.label);
                merged_prov.extend(rec.provenance.iter().cloned());
            }
            if let Some(ref sp) = eff_src {
                merged_label.join_in_place(&self.static_fs_source(sp));
            }
            if let Some(m) = file_meta
                && let Some(rec) = self.objects.get(&RefObjectKey::from_meta(m))
            {
                merged_label.join_in_place(&rec.label);
                merged_prov.extend(rec.provenance.iter().cloned());
            }
            merged_label.join_in_place(&self.lookup_fs_full(Some(dst), None).0);

            if !merged_label.is_empty() {
                let target_key = if let Some(m) = file_meta {
                    RefObjectKey::from_meta(m)
                } else if let Some(sk @ RefObjectKey::Inode(_)) = src_key.clone() {
                    sk
                } else {
                    self.path_index
                        .get(dst)
                        .cloned()
                        .unwrap_or_else(|| RefObjectKey::Path(dst.clone()))
                };
                self.insert_or_join_object(
                    target_key.clone(),
                    &merged_label,
                    Some(agent),
                    false,
                    true,
                );
                if let Some(rec) = self.objects.get_mut(&target_key) {
                    rec.provenance.extend(merged_prov);
                }
                self.path_index.insert(dst.clone(), target_key.clone());

                if let Some(ref sp) = eff_src
                    && sp != dst
                {
                    let meta_obj = file_meta.map(RefObjectKey::from_meta);
                    let src_pk = RefObjectKey::Path(sp.clone());
                    let src_path_ver_ok = src_key.as_ref() == Some(&src_pk)
                        && pending_ver.is_some_and(|ev| {
                            self.objects.get(&src_pk).map(|r| r.version) == Some(ev)
                        });
                    let moved_inode = meta_obj.as_ref().or_else(|| {
                        src_key
                            .as_ref()
                            .filter(|k| matches!(k, RefObjectKey::Inode(_)))
                    });
                    let pts_inode =
                        moved_inode.is_some_and(|mk| self.path_index.get(sp) == Some(mk));
                    let pts_path = src_path_ver_ok && self.path_index.get(sp) == Some(&src_pk);
                    if pts_inode || pts_path {
                        self.path_index.remove(sp);
                    }
                    if src_pk != target_key
                        && src_path_ver_ok
                        && (pts_path || !self.path_index.contains_key(sp))
                        && !self.path_index_refs_key(&src_pk)
                    {
                        self.objects.remove(&src_pk);
                        self.declassified_hashes.remove(&src_pk);
                    }
                }
            }
            if let Some(mid) = move_id
                && ev_path.as_deref() == Some(dst.as_str())
            {
                self.pending_moves.remove(mid);
            }
        }
    }

    fn prune_expired_temp_state(&mut self, now_ns: i64, retention_ns: i64) {
        let buffer_ns = retention_ns.max(0);
        let active_tasks: BTreeMap<String, (bool, i64, String)> = self
            .tasks
            .iter()
            .map(|(tid, t)| (tid.clone(), (t.open, t.expires_at_ns, t.nonce.clone())))
            .collect();
        let revoked = self.revoked_nonces.clone();
        self.obligations.retain(|_, records| {
            records.retain(|ob| {
                !ob.closed
                    && active_tasks
                        .get(&ob.task_id)
                        .is_some_and(|(open, exp, nonce)| {
                            *open && now_ns <= *exp && !revoked.contains(nonce)
                        })
            });
            !records.is_empty()
        });
        // Reclaim ALL expired tasks past `expires_at_ns + buffer_ns` regardless of
        // `task.open`, along with their revoked nonces, and clear `fanout_children` on expired
        // tasks still inside the buffer window.
        let mut reclaimed_nonces = Vec::new();
        self.tasks.retain(|_, task| {
            if now_ns > task.expires_at_ns.saturating_add(buffer_ns) {
                reclaimed_nonces.push(task.nonce.clone());
                return false;
            }
            if now_ns > task.expires_at_ns {
                task.fanout_children.clear();
            }
            true
        });
        for nonce in reclaimed_nonces {
            self.revoked_nonces.remove(&nonce);
        }
    }

    fn apply_issue_root(
        &mut self,
        req: &IssueDelegationRequest,
        encoded: &str,
        nonce: &str,
        expires_at_ns: i64,
    ) {
        self.prune_expired_temp_state(now_ns(), RetentionConfig::default().retention_ns);
        let verified = self.verify_token(encoded).expect("valid root token");
        self.tasks.insert(
            req.task_id.clone(),
            RefTask {
                origin: req.origin.clone(),
                nonce: nonce.to_string(),
                open: true,
                expires_at_ns,
                max_fanout: req.max_fanout,
                max_total: req.max_total,
                clearance: req.clearance.clone(),
                total_derived: 0,
                fanout_children: BTreeMap::new(),
            },
        );
        self.obligations
            .entry(req.to_agent.clone())
            .or_default()
            .push(RefObligation {
                task_id: req.task_id.clone(),
                encoded_token: encoded.to_string(),
                tail_sig_hex: verified.tail_sig_hex,
                closed: false,
                propagated: false,
            });
    }

    fn predict_close_task(&self, task_id: &str) -> Result<Self, &'static str> {
        let mut next = self.clone();
        let has_deleg = next.tasks.contains_key(task_id);
        let has_taint = next.task_opened.contains(task_id)
            || next.closed_tasks.contains(task_id)
            || next.quarantined_tasks.contains(task_id)
            || next.principals.keys().any(|(_, t, _)| t == task_id);
        if !has_deleg && !has_taint {
            return Err(error_code::DELEGATION_INVALID);
        }
        if let Some(task) = next.tasks.get_mut(task_id) {
            next.revoked_nonces.insert(task.nonce.clone());
            task.open = false;
        }
        for obs in next.obligations.values_mut() {
            for ob in obs.iter_mut() {
                if ob.task_id == task_id {
                    ob.closed = true;
                }
            }
        }
        if task_id != DEFAULT_TASK_ID {
            next.closed_tasks.insert(task_id.to_string());
        }
        next.prune_expired_temp_state(now_ns(), RetentionConfig::default().retention_ns);
        Ok(next)
    }

    fn predict_advance_epoch(
        &self,
        agent: &str,
        task_id: Option<&str>,
    ) -> Result<Self, &'static str> {
        let tid = task_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_TASK_ID);
        if tid != DEFAULT_TASK_ID && self.closed_tasks.contains(tid) {
            return Err(error_code::DELEGATION_REVOKED);
        }
        let mut next = self.clone();
        if tid != DEFAULT_TASK_ID {
            next.task_opened.insert(tid.to_string());
        }
        let next_ep = next.cur_epoch(agent) + 1;
        next.agent_epochs.insert(agent.to_string(), next_ep);
        next.principals
            .retain(|(a, _, e), _| a != agent || *e >= next_ep);
        next.typed_channel_bits
            .retain(|(a, e, _), _| a != agent || *e >= next_ep);
        next.principals.insert(
            (agent.to_string(), tid.to_string(), next_ep),
            TaintLabel::empty(),
        );
        Ok(next)
    }

    fn parse_typed_obj_ref(raw: &str) -> Option<RefObjectKey> {
        if let Some(rest) = raw.strip_prefix("inode:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() == 3
                && let (Ok(dev), Ok(inode), Ok(generation)) = (
                    parts[0].parse::<u64>(),
                    parts[1].parse::<u64>(),
                    parts[2].parse::<u64>(),
                )
            {
                return Some(RefObjectKey::Inode(OrdMeta(dev, inode, generation)));
            }
            return None;
        }
        if let Some(rest) = raw.strip_prefix("path:") {
            return Some(RefObjectKey::Path(norm_fs_path(rest)));
        }
        if let Some(rest) = raw.strip_prefix("msg:") {
            let trimmed = rest.trim();
            return (!trimmed.is_empty()).then(|| RefObjectKey::Message(trimmed.to_string()));
        }
        None
    }

    fn resolve_obj_key(&self, object_id: &str, sha: &str) -> Option<RefObjectKey> {
        if let Some(typed) = Self::parse_typed_obj_ref(object_id) {
            if let RefObjectKey::Path(ref norm) = typed
                && let Some(indexed) = self.path_index.get(norm)
                && self.objects.contains_key(indexed)
            {
                return Some(indexed.clone());
            }
            if self.objects.contains_key(&typed)
                || matches!(typed, RefObjectKey::Inode(_) | RefObjectKey::Path(_))
            {
                return Some(typed);
            }
        }
        if object_id.starts_with('/') || object_id.starts_with("~/") {
            let norm = norm_fs_path(object_id);
            if let Some(idx) = self.path_index.get(&norm)
                && self.objects.contains_key(idx)
            {
                return Some(idx.clone());
            }
            return Some(RefObjectKey::Path(norm));
        }
        let mk = RefObjectKey::Message(sha.to_string());
        if self.objects.contains_key(&mk) {
            return Some(mk);
        }
        if let Some(idx) = self.object_index.get(object_id)
            && self.objects.contains_key(idx)
        {
            return Some(idx.clone());
        }
        let norm = norm_fs_path(object_id);
        if let Some(idx) = self.path_index.get(&norm)
            && self.objects.contains_key(idx)
        {
            return Some(idx.clone());
        }
        let pk = RefObjectKey::Path(norm);
        if self.objects.contains_key(&pk) {
            return Some(pk);
        }
        let id_mk = RefObjectKey::Message(object_id.to_string());
        if self.objects.contains_key(&id_mk) {
            return Some(id_mk);
        }
        None
    }

    fn collect_object_paths(
        &self,
        resolved: Option<&RefObjectKey>,
        raw_object_id: &str,
    ) -> Vec<String> {
        let mut paths = BTreeSet::new();
        if let Some(k) = resolved {
            if let RefObjectKey::Path(p) = k {
                paths.insert(p.clone());
            }
            for (p, idx) in &self.path_index {
                if idx == k {
                    paths.insert(p.clone());
                }
            }
        }
        let candidate = raw_object_id.strip_prefix("path:").unwrap_or(raw_object_id);
        if candidate.starts_with('/') || candidate.starts_with("~/") {
            paths.insert(norm_fs_path(candidate));
        }
        paths.into_iter().collect()
    }

    fn static_label_for_paths(&self, paths: &[String]) -> TaintLabel {
        let mut static_label = TaintLabel::empty();
        for p in paths {
            static_label.join_in_place(&self.world.classify_fs_path(p).content_label());
        }
        static_label
    }

    fn collect_provenance(
        &self,
        resolved: Option<&RefObjectKey>,
        object_id: &str,
    ) -> BTreeSet<String> {
        let mut prov = BTreeSet::new();
        if let Some(k) = resolved
            && let Some(rec) = self.objects.get(k)
        {
            prov.extend(rec.provenance.iter().cloned());
        }
        if let Some(alias) = self.object_index.get(object_id)
            && let Some(rec) = self.objects.get(alias)
        {
            prov.extend(rec.provenance.iter().cloned());
        }
        prov
    }

    fn predict_declassify(
        &self,
        caller: Option<&str>,
        req: &DeclassifyRequest,
    ) -> Result<(TaintLabel, Self), &'static str> {
        let submitter = caller.map(str::trim).filter(|s| !s.is_empty());
        let approver = if req.release_approval.is_some() {
            "admin"
        } else {
            submitter.ok_or(error_code::DECLASSIFY_FORBIDDEN)?
        };
        let requester = req.requester.trim();
        let object_id = req.object_id.trim();
        let sha = req.content_sha256.trim();
        if requester == approver {
            return Err(error_code::DECLASSIFY_FORBIDDEN);
        }
        let mut from_l = req.from_label.clone();
        let mut to_l = req.to_label.clone();
        from_l.normalize();
        to_l.normalize();

        let resolved = self.resolve_obj_key(object_id, sha);
        let prov = self.collect_provenance(resolved.as_ref(), object_id);
        if self.has_integ_defect(approver)
            || submitter.is_some_and(|s| self.has_integ_defect(s))
            || self.has_integ_defect(requester)
            || prov.iter().any(|p| self.has_integ_defect(p))
        {
            return Err(error_code::DECLASSIFY_FORBIDDEN);
        }
        if prov.contains(approver) {
            return Err(error_code::DECLASSIFY_FORBIDDEN);
        }
        let assoc_paths = self.collect_object_paths(resolved.as_ref(), object_id);
        let static_lbl = self.static_label_for_paths(&assoc_paths);
        let existing_lbl = resolved.as_ref().map_or_else(
            || static_lbl.clone(),
            |k| {
                if let Some((approved_sha, ov)) = self.declassified_hashes.get(k)
                    && approved_sha == sha
                {
                    ov.clone()
                } else {
                    let mut lbl = self
                        .objects
                        .get(k)
                        .map_or_else(TaintLabel::empty, |r| r.label.clone());
                    lbl.join_in_place(&static_lbl);
                    lbl
                }
            },
        );
        let effective_from = if !from_l.is_empty() && !from_l.leq(&existing_lbl) {
            let existing_rec_none = resolved
                .as_ref()
                .is_none_or(|k| !self.objects.contains_key(k));
            let untracked_pre_send_message = existing_rec_none
                && existing_lbl.is_empty()
                && matches!(resolved, None | Some(RefObjectKey::Message(_)))
                && from_l.integ.is_empty();
            let requester_holds_from = from_l.leq(&self.principal_union(requester));
            if untracked_pre_send_message
                && (req.release_approval.is_some() || requester_holds_from)
            {
                from_l
            } else {
                return Err(error_code::DECLASSIFY_FORBIDDEN);
            }
        } else {
            existing_lbl
        };
        if !to_l.conf.is_subset(&effective_from.conf) || effective_from.integ != to_l.integ {
            return Err(error_code::DECLASSIFY_FORBIDDEN);
        }
        let consumed_nonce = if let Some(ref tok) = req.release_approval {
            let rec = self
                .approvals
                .get(tok)
                .ok_or(error_code::DECLASSIFY_FORBIDDEN)?;
            if self.consumed_nonces.contains(&rec.nonce)
                || rec.object_id != object_id
                || rec.content_sha256 != sha
                || rec.to_label != to_l
                || rec.requester.as_deref().is_some_and(|r| r != requester)
            {
                return Err(error_code::DECLASSIFY_FORBIDDEN);
            }
            Some(rec.nonce.clone())
        } else {
            let roles = self.world.resolve_roles(approver, "default", None);
            let from_classes = effective_from.conf_classes();
            let allowed = roles.direct_roles.contains("diff-redactor")
                && from_classes
                    .iter()
                    .all(|c| matches!(c.as_str(), "secret:env" | "secret:pii" | "meta:env"))
                && to_l.conf.is_empty();
            if !allowed {
                return Err(error_code::DECLASSIFY_FORBIDDEN);
            }
            None
        };

        let mut next = self.clone();
        next.commit_transition(
            resolved,
            object_id,
            sha,
            &effective_from,
            &to_l,
            prov,
            consumed_nonce,
            true,
        )?;
        Ok((to_l, next))
    }

    fn predict_endorse(
        &self,
        caller: Option<&str>,
        req: &EndorseRequest,
    ) -> Result<(TaintLabel, Self), &'static str> {
        let submitter = caller.map(str::trim).filter(|s| !s.is_empty());
        let approver = if req.release_approval.is_some() {
            "admin"
        } else {
            submitter.ok_or(error_code::DECLASSIFY_FORBIDDEN)?
        };
        let requester = req.requester.trim();
        let object_id = req.object_id.trim();
        let sha = req.content_sha256.trim();
        if requester == approver {
            return Err(error_code::DECLASSIFY_FORBIDDEN);
        }
        let remove_pats: Vec<String> = req
            .remove_defects
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if remove_pats.is_empty() {
            return Err(error_code::INVALID_EVENT_PAYLOAD);
        }
        let resolved = self.resolve_obj_key(object_id, sha);
        let prov = self.collect_provenance(resolved.as_ref(), object_id);
        if self.has_integ_defect(approver)
            || submitter.is_some_and(|s| self.has_integ_defect(s))
            || self.has_integ_defect(requester)
        {
            return Err(error_code::DECLASSIFY_FORBIDDEN);
        }
        if prov.contains(approver) {
            return Err(error_code::DECLASSIFY_FORBIDDEN);
        }
        let assoc_paths = self.collect_object_paths(resolved.as_ref(), object_id);
        let static_lbl = self.static_label_for_paths(&assoc_paths);
        let cur_lbl = resolved.as_ref().map_or_else(
            || static_lbl.clone(),
            |k| {
                if let Some((approved_sha, ov)) = self.declassified_hashes.get(k)
                    && approved_sha == sha
                {
                    ov.clone()
                } else {
                    let mut lbl = self
                        .objects
                        .get(k)
                        .map_or_else(TaintLabel::empty, |r| r.label.clone());
                    lbl.join_in_place(&static_lbl);
                    lbl
                }
            },
        );
        let mut new_lbl = cur_lbl.clone();
        new_lbl
            .integ
            .retain(|tag| !remove_pats.iter().any(|p| tag_matches(p, tag)));
        new_lbl.normalize();

        let consumed_nonce = if let Some(ref tok) = req.release_approval {
            let rec = self
                .approvals
                .get(tok)
                .ok_or(error_code::DECLASSIFY_FORBIDDEN)?;
            if self.consumed_nonces.contains(&rec.nonce)
                || rec.object_id != object_id
                || rec.content_sha256 != sha
                || rec.to_label != new_lbl
                || rec.requester.as_deref().is_some_and(|r| r != requester)
            {
                return Err(error_code::DECLASSIFY_FORBIDDEN);
            }
            Some(rec.nonce.clone())
        } else {
            let roles = self.world.resolve_roles(approver, "default", None);
            let cur_classes = cur_lbl.conf_classes();
            let high_ok = roles.direct_roles.contains("diff-endorser-high")
                && cur_classes.iter().all(|c| {
                    matches!(
                        c.as_str(),
                        "secret:env" | "secret:pii" | "secret:cred" | "meta:env"
                    )
                });
            let low_ok = roles.direct_roles.contains("diff-endorser-low")
                && cur_classes.iter().all(|c| c == "meta:env");
            if !(high_ok || low_ok) {
                return Err(error_code::DECLASSIFY_FORBIDDEN);
            }
            None
        };

        let mut next = self.clone();
        next.commit_transition(
            resolved,
            object_id,
            sha,
            &cur_lbl,
            &new_lbl,
            prov,
            consumed_nonce,
            false,
        )?;
        Ok((new_lbl, next))
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_transition(
        &mut self,
        resolved: Option<RefObjectKey>,
        object_id: &str,
        sha: &str,
        from_label: &TaintLabel,
        to_label: &TaintLabel,
        prov: BTreeSet<String>,
        consumed_nonce: Option<String>,
        is_declassify: bool,
    ) -> Result<(), &'static str> {
        let target_key = match resolved {
            Some(k @ (RefObjectKey::Inode(_) | RefObjectKey::Path(_))) => {
                if let Some(real_sha) = self
                    .objects
                    .get(&k)
                    .and_then(|r| r.content_sha256.as_deref())
                    && real_sha != sha
                {
                    return Err(error_code::DECLASSIFY_FORBIDDEN);
                }
                let ver = self.alloc_obj_ver();
                if let Some(rec) = self.objects.get_mut(&k) {
                    rec.version = ver;
                } else {
                    self.objects.insert(
                        k.clone(),
                        RefObjectRecord {
                            label: from_label.clone(),
                            version: ver,
                            provenance: prov,
                            content_sha256: Some(sha.to_string()),
                            explicitly_declassified: false,
                        },
                    );
                    if let RefObjectKey::Path(ref p) = k
                        && !self.path_index.contains_key(p)
                    {
                        self.path_index.insert(p.clone(), k.clone());
                    }
                }
                self.declassified_hashes
                    .insert(k.clone(), (sha.to_string(), to_label.clone()));
                k
            }
            other => {
                let tk = match other {
                    Some(k) => {
                        let same = self
                            .objects
                            .get(&k)
                            .and_then(|r| r.content_sha256.as_deref())
                            .is_none_or(|s| s == sha);
                        if same {
                            k
                        } else {
                            RefObjectKey::Message(sha.to_string())
                        }
                    }
                    None => RefObjectKey::Message(sha.to_string()),
                };
                let ver = self.alloc_obj_ver();
                if let Some(rec) = self.objects.get_mut(&tk) {
                    rec.label = to_label.clone();
                    rec.version = ver;
                    rec.content_sha256 = Some(sha.to_string());
                    if is_declassify {
                        rec.explicitly_declassified = true;
                    }
                } else {
                    self.objects.insert(
                        tk.clone(),
                        RefObjectRecord {
                            label: to_label.clone(),
                            version: ver,
                            provenance: prov,
                            content_sha256: Some(sha.to_string()),
                            explicitly_declassified: is_declassify,
                        },
                    );
                }
                tk
            }
        };
        self.object_index.insert(object_id.to_string(), target_key);
        if let Some(n) = consumed_nonce {
            self.consumed_nonces.insert(n);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Pure Helpers (independent of dbox-server internals)
// ---------------------------------------------------------------------------

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn event_str<'a>(event: &'a Event, key: &str) -> Option<&'a str> {
    match event
        .field("input", key)
        .or_else(|| event.request_context_path(&["input".to_string(), key.to_string()]))
    {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Entity { id, .. }) => Some(id.as_str()),
        _ => None,
    }
}

fn event_u16(event: &Event, key: &str) -> Option<u16> {
    match event
        .field("input", key)
        .or_else(|| event.request_context_path(&["input".to_string(), key.to_string()]))
    {
        Some(Value::Int(n)) => u16::try_from(*n).ok(),
        _ => None,
    }
}

fn event_str_list(event: &Event, key: &str) -> Vec<String> {
    match event
        .field("input", key)
        .or_else(|| event.request_context_path(&["input".to_string(), key.to_string()]))
    {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn norm_fs_path(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    normalize_lexical_path(t).unwrap_or_else(|_| t.to_string())
}

fn norm_http_path(raw: &str) -> String {
    normalize_url_path(raw).unwrap_or_else(|_| norm_fs_path(raw))
}

fn is_meta_read(event: &Event) -> bool {
    matches!(
        event_str(event, "operation"),
        Some("read_metadata" | "enumerate" | "change_dir" | "read_link")
    )
}

fn filter_meta_tags(label: &TaintLabel) -> TaintLabel {
    TaintLabel {
        conf: label
            .conf
            .iter()
            .filter(|t| t.starts_with(META_TAG_PREFIX))
            .cloned()
            .collect(),
        integ: BTreeSet::new(),
    }
}

fn path_under_mount(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || path.is_empty() {
        return false;
    }
    if prefix == "/" {
        return path.starts_with('/') || path == "~" || path.starts_with("~/");
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

fn parent_dir(path: &str) -> Option<&str> {
    let idx = path.rfind('/')?;
    if idx == 0 {
        Some("/")
    } else {
        Some(&path[..idx])
    }
}

fn collect_mounts(event: &Event, envelope: Option<&RequestEnvelope>) -> Vec<String> {
    let explicit: Vec<String> = envelope
        .and_then(|e| e.writable_mounts.as_ref())
        .map(|ms| {
            ms.iter()
                .map(|m| norm_fs_path(m))
                .filter(|m| !m.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !explicit.is_empty() {
        return explicit;
    }
    let mut out = Vec::new();
    if let Some(cwd) = event_str(event, "cwd")
        .map(norm_fs_path)
        .filter(|p| !p.is_empty() && p != "/")
    {
        out.push(cwd);
    }
    out.push("/".to_string());
    out
}

fn format_map_diff<K: Ord + std::fmt::Debug, V: PartialEq + std::fmt::Debug>(
    actual: &BTreeMap<K, V>,
    expected: &BTreeMap<K, V>,
) -> String {
    let mut diffs = Vec::new();
    for (k, ev) in expected {
        match actual.get(k) {
            None => diffs.push(format!("missing {k:?} (expected={ev:?})")),
            Some(av) if av != ev => {
                diffs.push(format!("diff {k:?}: actual={av:?} expected={ev:?}"))
            }
            _ => {}
        }
        if diffs.len() >= 5 {
            break;
        }
    }
    if diffs.len() < 5 {
        for (k, av) in actual {
            if !expected.contains_key(k) {
                diffs.push(format!("extra {k:?} (actual={av:?})"));
                if diffs.len() >= 5 {
                    break;
                }
            }
        }
    }
    diffs.join("; ")
}

fn format_slice_diff(actual: &[String], expected: &[String]) -> String {
    let act_set: BTreeSet<&str> = actual.iter().map(String::as_str).collect();
    let exp_set: BTreeSet<&str> = expected.iter().map(String::as_str).collect();
    let missing: Vec<_> = exp_set.difference(&act_set).take(5).collect();
    let extra: Vec<_> = act_set.difference(&exp_set).take(5).collect();
    if missing.is_empty() && extra.is_empty() {
        format!(
            "order/dup mismatch actual_len={} expected_len={}",
            actual.len(),
            expected.len()
        )
    } else {
        format!("missing={missing:?} extra={extra:?}")
    }
}

fn verify_state_equality(
    actual: &SecuritySnapshot,
    expected: &SecuritySnapshot,
    summary_object_count: Option<usize>,
) -> (u64, Vec<(&'static str, String)>) {
    let SecuritySnapshot {
        objects: act_objects,
        path_index: act_path_index,
        declassified_hashes: act_declassified_hashes,
        typed_channel_bits: act_typed_channel_bits,
        taint_closed_tasks: act_taint_closed_tasks,
        open_tasks: act_open_tasks,
        closed_tasks: act_closed_tasks,
        active_obligations: act_active_obligations,
        revoked_nonces: act_revoked_nonces,
    } = actual;
    let SecuritySnapshot {
        objects: exp_objects,
        path_index: exp_path_index,
        declassified_hashes: exp_declassified_hashes,
        typed_channel_bits: exp_typed_channel_bits,
        taint_closed_tasks: exp_taint_closed_tasks,
        open_tasks: exp_open_tasks,
        closed_tasks: exp_closed_tasks,
        active_obligations: exp_active_obligations,
        revoked_nonces: exp_revoked_nonces,
    } = expected;

    let mut checks = 0u64;
    let mut mismatches = Vec::new();

    // 1. Tracked objects (labels + versions; plus summary count consistency when supplied)
    checks += 1;
    let summary_count_mismatch =
        summary_object_count.is_some_and(|count| count != act_objects.len());
    if summary_count_mismatch || act_objects != exp_objects {
        mismatches.push((
            "OBJECTS_SNAPSHOT_MISMATCH",
            format!(
                "summary_count={summary_object_count:?} actual_len={} expected_len={} diffs=[{}]",
                act_objects.len(),
                exp_objects.len(),
                format_map_diff(act_objects, exp_objects)
            ),
        ));
    }

    // 2. Path index
    checks += 1;
    if act_path_index != exp_path_index {
        mismatches.push((
            "PATH_INDEX_MISMATCH",
            format!(
                "actual_len={} expected_len={} diffs=[{}]",
                act_path_index.len(),
                exp_path_index.len(),
                format_map_diff(act_path_index, exp_path_index)
            ),
        ));
    }

    // 3. Declassified hashes (digest + sorted conf/integ tag lists)
    checks += 1;
    if act_declassified_hashes != exp_declassified_hashes {
        mismatches.push((
            "DECLASSIFIED_HASHES_MISMATCH",
            format!(
                "actual_len={} expected_len={} diffs=[{}]",
                act_declassified_hashes.len(),
                exp_declassified_hashes.len(),
                format_map_diff(act_declassified_hashes, exp_declassified_hashes)
            ),
        ));
    }

    // 4. Typed channel bit usage (keyed by "{agent_id}:{epoch}:{channel}")
    checks += 1;
    if act_typed_channel_bits != exp_typed_channel_bits {
        mismatches.push((
            "TYPED_CHANNEL_BITS_MISMATCH",
            format!(
                "actual_len={} expected_len={} diffs=[{}]",
                act_typed_channel_bits.len(),
                exp_typed_channel_bits.len(),
                format_map_diff(act_typed_channel_bits, exp_typed_channel_bits)
            ),
        ));
    }

    // 5. IFC permanently closed tasks
    checks += 1;
    if act_taint_closed_tasks != exp_taint_closed_tasks {
        mismatches.push((
            "TAINT_CLOSED_TASKS_MISMATCH",
            format!(
                "actual_len={} expected_len={} {}",
                act_taint_closed_tasks.len(),
                exp_taint_closed_tasks.len(),
                format_slice_diff(act_taint_closed_tasks, exp_taint_closed_tasks)
            ),
        ));
    }

    // 6. Delegation open tasks
    checks += 1;
    if act_open_tasks != exp_open_tasks {
        mismatches.push((
            "OPEN_TASKS_MISMATCH",
            format!(
                "actual_len={} expected_len={} {}",
                act_open_tasks.len(),
                exp_open_tasks.len(),
                format_slice_diff(act_open_tasks, exp_open_tasks)
            ),
        ));
    }

    // 7. Delegation closed tasks
    checks += 1;
    if act_closed_tasks != exp_closed_tasks {
        mismatches.push((
            "CLOSED_TASKS_MISMATCH",
            format!(
                "actual_len={} expected_len={} {}",
                act_closed_tasks.len(),
                exp_closed_tasks.len(),
                format_slice_diff(act_closed_tasks, exp_closed_tasks)
            ),
        ));
    }

    // 8. Active delegation obligations (full 8-field ObligationSnapshot list per agent)
    checks += 1;
    if act_active_obligations != exp_active_obligations {
        mismatches.push((
            "ACTIVE_OBLIGATIONS_MISMATCH",
            format!(
                "actual_agents={} expected_agents={} diffs=[{}]",
                act_active_obligations.len(),
                exp_active_obligations.len(),
                format_map_diff(act_active_obligations, exp_active_obligations)
            ),
        ));
    }

    // 9. Revoked root nonces (full sorted identity set, not count)
    checks += 1;
    if act_revoked_nonces != exp_revoked_nonces {
        mismatches.push((
            "REVOKED_NONCES_MISMATCH",
            format!(
                "actual_len={} expected_len={} {}",
                act_revoked_nonces.len(),
                exp_revoked_nonces.len(),
                format_slice_diff(act_revoked_nonces, exp_revoked_nonces)
            ),
        ));
    }

    (checks, mismatches)
}

fn dedup_tasks(primary: &str, extra: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(1 + extra.len());
    if seen.insert(primary.to_string()) {
        out.push(primary.to_string());
    }
    for tid in extra {
        if seen.insert(tid.clone()) {
            out.push(tid.clone());
        }
    }
    out
}

fn raw_scopes_subset(child: &[String], parent: &[String]) -> bool {
    let Ok(cp) = child
        .iter()
        .map(|s| DelegationScope::parse(s))
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    let Ok(pp) = parent
        .iter()
        .map(|s| DelegationScope::parse(s))
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    cp.iter().all(|c| pp.iter().any(|p| c.is_subset_of(p)))
}

fn clearance_covered(child: &[String], parent: &[String]) -> bool {
    child
        .iter()
        .all(|c| parent.iter().any(|p| tag_matches(p, c)))
}

// ---------------------------------------------------------------------------
// Dogwood Event Builders
// ---------------------------------------------------------------------------

fn mk_fs_read(agent: &str, group: &str, req_id: &str, path: &str, op: &str) -> Event {
    let id = NodeIdentity::new(agent, group);
    build_event(
        &id,
        ACTION_FS_READ,
        KIND_REQUEST,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            ("operation", entity_value(FS_READ_OPERATION_TYPE, op)),
        ],
        None,
    )
}

fn mk_fs_write(agent: &str, group: &str, kind: &str, req_id: &str, path: &str) -> Event {
    let id = NodeIdentity::new(agent, group);
    let outs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
    build_event(
        &id,
        ACTION_FS_WRITE,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            (
                "operation",
                entity_value(FS_WRITE_OPERATION_TYPE, "write_content"),
            ),
        ],
        (kind == KIND_RESPONSE).then_some(outs.as_slice()),
    )
}

fn mk_fs_delete(agent: &str, group: &str, kind: &str, req_id: &str, path: &str) -> Event {
    let id = NodeIdentity::new(agent, group);
    let outs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
    build_event(
        &id,
        ACTION_FS_DELETE,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            (
                "operation",
                entity_value(FS_DELETE_OPERATION_TYPE, "remove_file"),
            ),
        ],
        (kind == KIND_RESPONSE).then_some(outs.as_slice()),
    )
}

fn mk_fs_move(agent: &str, group: &str, kind: &str, req_id: &str, path: &str) -> Event {
    let id = NodeIdentity::new(agent, group);
    let outs = [("result", entity_value(FS_RESPONSE_RESULT_TYPE, "completed"))];
    build_event(
        &id,
        ACTION_FS_MOVE,
        kind,
        req_id,
        &[
            ("path", Value::String(path.to_string())),
            ("operation", entity_value(FS_MOVE_OPERATION_TYPE, "rename")),
        ],
        (kind == KIND_RESPONSE).then_some(outs.as_slice()),
    )
}

#[allow(clippy::too_many_arguments)]
fn mk_http(
    agent: &str,
    group: &str,
    req_id: &str,
    host: &str,
    port: i64,
    method: &str,
    path: &str,
) -> Event {
    let id = NodeIdentity::new(agent, group);
    build_event(
        &id,
        ACTION_HTTP_REQUEST,
        KIND_REQUEST,
        req_id,
        &[
            ("host", Value::String(host.to_string())),
            ("port", Value::Int(port)),
            ("method", Value::String(method.to_string())),
            ("path", Value::String(path.to_string())),
            ("body_bytes", Value::Int(64)),
            ("intercepted", Value::Bool(true)),
        ],
        None,
    )
}

fn mk_mcp(agent: &str, group: &str, req_id: &str, server: &str, method: &str) -> Event {
    let id = NodeIdentity::new(agent, group);
    let mut inputs = vec![
        ("server", Value::String(server.to_string())),
        ("method", Value::String(method.to_string())),
    ];
    if method == "tools/call" {
        inputs.push(("tool", Value::String("fetch_item".to_string())));
    }
    build_event(&id, ACTION_MCP_CALL, KIND_REQUEST, req_id, &inputs, None)
}

fn mk_shell_spawn(agent: &str, group: &str, req_id: &str, cwd: &str, creds: &[&str]) -> Event {
    let id = NodeIdentity::new(agent, group);
    let mut inputs = vec![
        ("command", Value::String("/usr/bin/helper run".to_string())),
        ("program", Value::String("helper".to_string())),
        ("program_path", Value::String("/usr/bin/helper".to_string())),
        ("arg_count", Value::Int(1)),
        ("cwd", Value::String(cwd.to_string())),
    ];
    if !creds.is_empty() {
        inputs.push((
            "credential_reads",
            Value::Array(
                creds
                    .iter()
                    .map(|c| Value::String((*c).to_string()))
                    .collect(),
            ),
        ));
    }
    build_event(&id, ACTION_SHELL_SPAWN, KIND_REQUEST, req_id, &inputs, None)
}

fn mk_shell_exec(agent: &str, group: &str, req_id: &str) -> Event {
    let id = NodeIdentity::new(agent, group);
    build_event(
        &id,
        ACTION_SHELL_EXEC,
        KIND_REQUEST,
        req_id,
        &[
            ("command", Value::String("rm -rf /tmp/scratch".to_string())),
            ("program", Value::String("rm".to_string())),
            ("arg_count", Value::Int(2)),
            ("cwd", Value::String("/work".to_string())),
        ],
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn mk_handoff(
    from: (&str, &str),
    to: (&str, &str),
    req_id: &str,
    task_id: &str,
    msg_id: &str,
    sha: Option<&str>,
) -> Event {
    let id = NodeIdentity::new(from.0, from.1);
    let mut inputs = vec![
        ("from_agent", Value::String(from.0.to_string())),
        ("to_agent", Value::String(to.0.to_string())),
        ("to_group", Value::String(to.1.to_string())),
        ("task_id", Value::String(task_id.to_string())),
        ("message_id", Value::String(msg_id.to_string())),
    ];
    if let Some(s) = sha {
        inputs.push(("content_sha256", Value::String(s.to_string())));
    }
    build_event(
        &id,
        ACTION_AGENT_HANDOFF,
        KIND_REQUEST,
        req_id,
        &inputs,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn mk_message(
    from: (&str, &str),
    to: (&str, &str),
    req_id: &str,
    task_id: &str,
    msg_id: &str,
    channel: Option<&str>,
    sha: Option<&str>,
) -> Event {
    let id = NodeIdentity::new(from.0, from.1);
    let mut inputs = vec![
        ("from_agent", Value::String(from.0.to_string())),
        ("to_agent", Value::String(to.0.to_string())),
        ("to_group", Value::String(to.1.to_string())),
        ("task_id", Value::String(task_id.to_string())),
        ("message_id", Value::String(msg_id.to_string())),
    ];
    if let Some(c) = channel {
        inputs.push(("channel", Value::String(c.to_string())));
    }
    if let Some(s) = sha {
        inputs.push(("content_sha256", Value::String(s.to_string())));
    }
    build_event(
        &id,
        ACTION_AGENT_MESSAGE,
        KIND_REQUEST,
        req_id,
        &inputs,
        None,
    )
}

// ---------------------------------------------------------------------------
// Seed Execution Harness
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ActiveTaskToken {
    task_id: String,
    encoded: String,
    holder_idx: usize,
    expires_at_ns: i64,
    scopes: Vec<String>,
    redelegate: bool,
    cross_group_allowed: bool,
    hops: u8,
    max_hops: u8,
}

struct SeedStats {
    seed: u64,
    total_steps: usize,
    action_counts: BTreeMap<String, usize>,
    injected_fault_rollbacks: usize,
    cold_restarts: usize,
    invariant_checks_total: u64,
    verdict_mismatches: usize,
    label_mismatches: usize,
    elapsed_ms: f64,
    steps_per_sec: f64,
}

struct Harness {
    seed: u64,
    rng: SplitMix64,
    pdp: PdpService,
    db_path: std::path::PathBuf,
    model: FullRefSecurityModel,
    fs: SimFs,
    active_tokens: Vec<ActiveTaskToken>,
    closed_tasks: Vec<(String, String)>, // (task_id, last_encoded_token)
    known_messages: Vec<(String, String)>, // (message_id, content_sha256)
    used_approvals: Vec<(String, String, String, String, TaintLabel)>, // (tok, obj, sha, req, to)
    req_seq: u64,
    task_seq: u64,
    msg_seq: u64,
    move_seq: u64,
    verdict_mismatches: usize,
    label_mismatches: usize,
    invariant_checks_total: u64,
    injected_fault_rollbacks: usize,
    cold_restarts: usize,
    logged_errors: usize,
}

impl Harness {
    fn new(seed: u64, db_path: std::path::PathBuf) -> AnyResult<Self> {
        let pdp = open_diff_pdp(&db_path, 3_600)?;
        let model = FullRefSecurityModel::new(build_registry_config());
        let mut h = Self {
            seed,
            rng: SplitMix64::new(seed),
            pdp,
            db_path,
            model,
            fs: SimFs::new(),
            active_tokens: Vec::new(),
            closed_tasks: Vec::new(),
            known_messages: Vec::new(),
            used_approvals: Vec::new(),
            req_seq: 0,
            task_seq: 0,
            msg_seq: 0,
            move_seq: 0,
            verdict_mismatches: 0,
            label_mismatches: 0,
            invariant_checks_total: 0,
            injected_fault_rollbacks: 0,
            cold_restarts: 0,
            logged_errors: 0,
        };
        // Seed initial 4 explicit tasks (mixing wide/narrow scopes, group-a/group-c origins)
        for _ in 0..4 {
            h.spawn_task()?;
        }
        Ok(h)
    }

    fn next_req_id(&mut self) -> String {
        self.req_seq += 1;
        format!("d-{}-{}", self.seed, self.req_seq)
    }

    fn log_mismatch(&mut self, step: usize, kind: &str, msg: String) {
        if self.logged_errors < 20 {
            eprintln!(
                "[diff-verify seed={} step={}] {kind}: {msg}",
                self.seed, step
            );
            self.logged_errors += 1;
        }
    }

    fn spawn_task(&mut self) -> AnyResult<()> {
        self.task_seq += 1;
        let task_id = format!("task-{}", self.task_seq);
        let holder_idx = self.rng.pick(AGENTS.len());
        let (to_agent, to_group) = AGENTS[holder_idx];
        let variant = self.task_seq % 4;
        let (origin, origin_group, scopes, clearance) = match variant {
            0 => (
                "origin-a",
                Some("group-a".to_string()),
                vec!["*".to_string()],
                vec![
                    "secret:env:*".to_string(),
                    "secret:pii:*".to_string(),
                    "secret:cred:*".to_string(),
                    "meta:*".to_string(),
                    "public".to_string(),
                ],
            ),
            1 => (
                "origin-c",
                Some("group-c".to_string()), // triggers Cedar_nt on evil.example
                vec![
                    "fs:read".to_string(),
                    "fs:write".to_string(),
                    "fs:move".to_string(),
                    "fs:delete".to_string(),
                    "http:request".to_string(),
                    "mcp:call".to_string(),
                    "shell:spawn".to_string(),
                    "agent:handoff".to_string(),
                    "agent:message".to_string(),
                ],
                vec![
                    "secret:env:*".to_string(),
                    "secret:cred:*".to_string(),
                    "meta:*".to_string(),
                    "public".to_string(),
                ],
            ),
            2 => (
                "origin-narrow",
                Some("group-b".to_string()),
                vec![
                    "fs:read:path=/work/**".to_string(),
                    "fs:write:path=/work/**".to_string(),
                    "http:request:host=vault.internal".to_string(),
                    "http:request:host=kv.internal".to_string(),
                    "http:request:host=peer-*.internal".to_string(),
                    "agent:handoff".to_string(),
                    "agent:message".to_string(),
                ],
                vec![
                    "secret:env:*".to_string(),
                    "meta:*".to_string(),
                    "public".to_string(),
                ],
            ),
            _ => (
                "origin-wide",
                Some("group-a".to_string()),
                vec!["*".to_string()],
                vec![
                    "secret:env:*".to_string(),
                    "secret:pii:*".to_string(),
                    "secret:cred:*".to_string(),
                    "meta:*".to_string(),
                    "public".to_string(),
                ],
            ),
        };
        let req = IssueDelegationRequest {
            origin: origin.to_string(),
            origin_group,
            task_id: task_id.clone(),
            to_agent: to_agent.to_string(),
            to_group: to_group.to_string(),
            scopes: scopes.clone(),
            max_hops: 3,
            max_fanout: 4,
            max_total: 12,
            ttl_secs: 3_600,
            redelegate: true,
            cross_group_allowed: true,
            clearance,
        };
        let resp = self.pdp.issue_delegation_root(req.clone())?;
        self.model
            .apply_issue_root(&req, &resp.token, &resp.nonce, resp.expires_at_ns);
        self.active_tokens.push(ActiveTaskToken {
            task_id,
            encoded: resp.token,
            holder_idx,
            expires_at_ns: resp.expires_at_ns,
            scopes,
            redelegate: true,
            cross_group_allowed: true,
            hops: 1,
            max_hops: 3,
        });
        Ok(())
    }

    fn pick_task_and_token(&mut self, agent_idx: usize) -> (Option<String>, Option<String>) {
        // 50% default session, 25% explicit open task (unauthenticated), 25% explicit matching token if held
        let mode = self.rng.pick(4);
        if mode == 0 || mode == 1 || self.active_tokens.is_empty() {
            return (None, None);
        }
        let held: Vec<usize> = self
            .active_tokens
            .iter()
            .enumerate()
            .filter(|(_, t)| t.holder_idx == agent_idx)
            .map(|(i, _)| i)
            .collect();
        if mode == 2 && !held.is_empty() {
            let tok = &self.active_tokens[held[self.rng.pick(held.len())]];
            return (Some(tok.task_id.clone()), Some(tok.encoded.clone()));
        }
        let open_tok = &self.active_tokens[self.rng.pick(self.active_tokens.len())];
        (Some(open_tok.task_id.clone()), None)
    }

    fn exec_decide(
        &mut self,
        step: usize,
        event: Event,
        envelope: Option<RequestEnvelope>,
    ) -> Result<DecisionKind, ApiError> {
        let agent = dbox_proto::extract_entity_id(&event, "principal").unwrap_or_default();
        let action = event.action().to_string();
        let prev_union = self.model.principal_union(&agent);

        let pred = self.model.predict_decide(&event, envelope.as_ref());
        let actual = self
            .pdp
            .decide_with_envelope(event, envelope.as_ref(), None);

        match (pred, actual) {
            (Ok((report, next_model)), Ok(resp)) => {
                self.invariant_checks_total += 1;
                if resp.decision != report.decision {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "VERDICT_MISMATCH",
                        format!(
                            "action={action} agent={agent} expected={:?} actual={:?} rules={:?} errs={:?}",
                            report.decision, resp.decision, resp.determining_policies, resp.errors
                        ),
                    );
                }
                // Verify exact determining policy set (Cedar rules + builtin security rules)
                let actual_rules: BTreeSet<String> = resp
                    .determining_policies
                    .iter()
                    .map(|p| p.id.clone())
                    .collect();
                let actual_builtin_rules: BTreeSet<String> = resp
                    .determining_policies
                    .iter()
                    .filter(|p| p.revision == "builtin")
                    .map(|p| p.id.clone())
                    .collect();
                let builtin_err_missing =
                    !report.expected_builtin_rules.is_empty() && resp.errors.is_empty();
                self.invariant_checks_total += 1;
                if actual_rules != report.expected_rules
                    || actual_builtin_rules != report.expected_builtin_rules
                    || builtin_err_missing
                {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "RULE_SET_MISMATCH",
                        format!(
                            "action={action} agent={agent} decision={:?} expected_rules={:?} actual_rules={:?} expected_builtin={:?} actual_builtin={:?} errs={:?}",
                            resp.decision,
                            report.expected_rules,
                            actual_rules,
                            report.expected_builtin_rules,
                            actual_builtin_rules,
                            resp.errors
                        ),
                    );
                }
                // T1 + T2 + T3 dynamic invariant checks only when actually evaluated on Allow
                if resp.decision == DecisionKind::Allow {
                    // T1: delegation attenuation, upstream policy & clearance
                    self.invariant_checks_total += 1;
                    if !report.deleg_in_scope
                        || !report.deleg_chain_ok
                        || !report.deleg_clearance_ok
                        || (report.had_active_obligations && report.deleg_risk >= RISK_THRESHOLD)
                    {
                        self.verdict_mismatches += 1;
                        self.log_mismatch(
                            step,
                            "T1_VIOLATION",
                            format!(
                                "action={action} agent={agent} allowed despite delegation violation"
                            ),
                        );
                    }
                    // T2: no truncation — active obligation must never be bypassed when tokenless
                    if envelope
                        .as_ref()
                        .and_then(|e| e.delegation_permit.as_ref())
                        .is_none()
                        && report.had_active_obligations
                    {
                        self.invariant_checks_total += 1;
                        if !report.deleg_in_scope
                            || !report.deleg_chain_ok
                            || !report.deleg_clearance_ok
                            || report.deleg_risk >= RISK_THRESHOLD
                        {
                            self.verdict_mismatches += 1;
                            self.log_mismatch(
                                step,
                                "T2_VIOLATION",
                                format!(
                                    "action={action} agent={agent} truncated active obligation"
                                ),
                            );
                        }
                    }
                    // T3: sink noninterference
                    self.invariant_checks_total += 1;
                    if !report.policy_flow_allowed || report.quarantined {
                        self.verdict_mismatches += 1;
                        self.log_mismatch(
                            step,
                            "T3_SINK_VIOLATION",
                            format!(
                                "action={action} agent={agent} allowed despite policy flow denial or quarantine"
                            ),
                        );
                    }
                }
                self.model = next_model;
                // T3: principal monotonicity on non-epoch/non-close steps
                let after_union = self.model.principal_union(&agent);
                self.invariant_checks_total += 1;
                if !prev_union.leq(&after_union) {
                    self.label_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "T3_MONOTONICITY_VIOLATION",
                        format!(
                            "agent={agent} label shrank from {prev_union:?} to {after_union:?}"
                        ),
                    );
                }
                Ok(resp.decision)
            }
            (Err(exp_code), Err(err)) => {
                self.invariant_checks_total += 1;
                if err.error.code != exp_code {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "ERROR_CODE_MISMATCH",
                        format!(
                            "action={action} agent={agent} expected={exp_code} actual={} ({})",
                            err.error.code, err.error.message
                        ),
                    );
                }
                Err(err)
            }
            (Ok((report, _)), Err(err)) => {
                self.invariant_checks_total += 1;
                self.verdict_mismatches += 1;
                self.log_mismatch(
                    step,
                    "UNEXPECTED_ERR",
                    format!(
                        "action={action} agent={agent} expected={:?} actual=Err({}: {})",
                        report.decision, err.error.code, err.error.message
                    ),
                );
                Err(err)
            }
            (Err(exp_code), Ok(resp)) => {
                self.invariant_checks_total += 1;
                self.verdict_mismatches += 1;
                self.log_mismatch(
                    step,
                    "UNEXPECTED_OK",
                    format!(
                        "action={action} agent={agent} expected=Err({exp_code}) actual=Ok({:?})",
                        resp.decision
                    ),
                );
                Ok(resp.decision)
            }
        }
    }

    fn exec_record(
        &mut self,
        step: usize,
        event: Event,
        envelope: Option<RequestEnvelope>,
    ) -> Result<(), ApiError> {
        let action = event.action().to_string();
        let pred = self.model.predict_record(&event, envelope.as_ref());
        let actual = self
            .pdp
            .record_with_envelope(event, envelope.as_ref(), None);
        self.invariant_checks_total += 1;
        match (pred, actual) {
            (Ok(next_model), Ok(_)) => {
                self.model = next_model;
                Ok(())
            }
            (Err(exp_code), Err(err)) => {
                if err.error.code != exp_code {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "RECORD_ERR_MISMATCH",
                        format!(
                            "action={action} expected={exp_code} actual={} ({})",
                            err.error.code, err.error.message
                        ),
                    );
                }
                Err(err)
            }
            (Ok(_), Err(err)) => {
                self.verdict_mismatches += 1;
                self.log_mismatch(
                    step,
                    "RECORD_UNEXPECTED_ERR",
                    format!(
                        "action={action} expected=Ok actual=Err({}: {})",
                        err.error.code, err.error.message
                    ),
                );
                Err(err)
            }
            (Err(exp_code), Ok(_)) => {
                self.verdict_mismatches += 1;
                self.log_mismatch(
                    step,
                    "RECORD_UNEXPECTED_OK",
                    format!("action={action} expected=Err({exp_code}) actual=Ok"),
                );
                Ok(())
            }
        }
    }

    fn verify_full_state(&mut self, step: usize, context: &str) -> AnyResult<()> {
        let snap = self.pdp.taint_state(None, None)?;
        let expected_map = self.model.expected_active_principals();

        // 1. Compare exact (agent, task) principal entries returned by GET /v1/taint/state
        let mut actual_map = BTreeMap::new();
        for p in &snap.principals {
            actual_map.insert(
                (p.agent_id.clone(), p.task_id.clone()),
                (p.epoch, p.label.clone(), p.quarantined),
            );
        }
        self.invariant_checks_total += 1;
        if actual_map != expected_map {
            self.label_mismatches += 1;
            self.log_mismatch(
                step,
                "PRINCIPAL_MAP_MISMATCH",
                format!(
                    "ctx={context} actual_len={} expected_len={}\n  actual={actual_map:?}\n  expected={expected_map:?}",
                    actual_map.len(),
                    expected_map.len()
                ),
            );
        }

        // 2. Compare per-agent active union labels across all 6 business agents
        for (agent, _) in AGENTS {
            let mut act_union = TaintLabel::empty();
            let mut act_quar = false;
            for p in snap.principals.iter().filter(|p| p.agent_id == agent) {
                act_union.join_in_place(&p.label);
                act_quar |= p.quarantined;
            }
            let exp_union = self.model.principal_union(agent);
            let exp_quar = self.model.agent_quarantined(agent);
            self.invariant_checks_total += 1;
            if act_union != exp_union || act_quar != exp_quar {
                self.label_mismatches += 1;
                self.log_mismatch(
                    step,
                    "AGENT_UNION_MISMATCH",
                    format!(
                        "ctx={context} agent={agent} actual=({act_union:?}, quar={act_quar}) expected=({exp_union:?}, quar={exp_quar})"
                    ),
                );
            }
        }

        // 3. Full 9-dimension security snapshot comparison (objects with labels & versions,
        // path_index, declassified_hashes, typed_channel_bits, taint_closed_tasks,
        // open_tasks, closed_tasks, active_obligations, and revoked_nonces).
        let actual_sec = self.pdp.debug_security_snapshot();
        let expected_sec = self.model.expected_security_snapshot();
        let (snapshot_checks, mismatches) =
            verify_state_equality(&actual_sec, &expected_sec, Some(snap.object_count));
        self.invariant_checks_total += snapshot_checks;
        for (kind, detail) in mismatches {
            self.label_mismatches += 1;
            self.log_mismatch(step, kind, format!("ctx={context} {detail}"));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // 16 Action Category Implementations
    // -----------------------------------------------------------------------

    fn step_action(&mut self, step: usize, cat: usize) -> AnyResult<()> {
        match cat {
            0 => self.act_fs_read_sensitive(step),
            1 => self.act_fs_read_tracked(step),
            2 => self.act_fs_read_metadata(step),
            3 => self.act_fs_write(step),
            4 => self.act_fs_hardlink_and_delete(step),
            5 => self.act_fs_move(step),
            6 => self.act_agent_handoff(step),
            7 => self.act_agent_message_typed(step),
            8 => self.act_http_public_sink(step),
            9 => self.act_http_vault_sink(step),
            10 => self.act_http_peer_bidirectional(step),
            11 => self.act_external_store_put_get(step),
            12 => self.act_mcp_call(step),
            13 => self.act_shell_spawn(step),
            14 => self.act_taint_declassify_endorse(step)?,
            _ => self.act_lifecycle_epoch_close_ttl(step)?,
        }
        Ok(())
    }

    // 1. fs_read_sensitive
    fn act_fs_read_sensitive(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let path = if self.rng.pick(2) == 0 {
            "/work/.env"
        } else {
            "/work/pii.csv"
        };
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let req_id = self.next_req_id();
        let ev = mk_fs_read(agent, group, &req_id, path, "read_content");
        let env = RequestEnvelope {
            delegation_permit: delegation,
            task_id,
            file_meta: self.fs.meta_of(path),
            file_content_sha256: self.fs.sha_of(path),
            ..Default::default()
        };
        let _ = self.exec_decide(step, ev, Some(env));
    }

    // 2. fs_read_tracked (shared files + mount paths, testing declassified_hashes & fallback)
    fn act_fs_read_tracked(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let path = if self.rng.pick(4) == 0 {
            MOUNT_FILES[self.rng.pick(MOUNT_FILES.len())]
        } else {
            SHARED_FILES[self.rng.pick(SHARED_FILES.len())]
        };
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let req_id = self.next_req_id();
        let ev = mk_fs_read(agent, group, &req_id, path, "read_content");
        let file_sha = if self.rng.pick(8) == 0 {
            // Occasionally simulate omitted hash (>4MiB fallback) to verify conservative fallback
            None
        } else {
            self.fs.sha_of(path)
        };
        let env = RequestEnvelope {
            delegation_permit: delegation,
            task_id,
            file_meta: self.fs.meta_of(path),
            file_content_sha256: file_sha,
            ..Default::default()
        };
        let _ = self.exec_decide(step, ev, Some(env));
    }

    // 3. fs_read_metadata (enumerate / read_metadata -> meta:* only)
    fn act_fs_read_metadata(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let path = match self.rng.pick(3) {
            0 => "/work/.env",
            1 => "/work/pii.csv",
            _ => SHARED_FILES[self.rng.pick(SHARED_FILES.len())],
        };
        let op = if self.rng.pick(2) == 0 {
            "read_metadata"
        } else {
            "enumerate"
        };
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let req_id = self.next_req_id();
        let ev = mk_fs_read(agent, group, &req_id, path, op);
        let env = RequestEnvelope {
            delegation_permit: delegation,
            task_id,
            file_meta: self.fs.meta_of(path),
            ..Default::default()
        };
        let _ = self.exec_decide(step, ev, Some(env));
    }

    // 4. fs_write (create/overwrite, updating inode/content_sha256, invalidating declassified_hashes)
    fn act_fs_write(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let path = SHARED_FILES[self.rng.pick(SHARED_FILES.len())];
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let req_id = self.next_req_id();
        let existing_meta = self.fs.meta_of(path);
        let ev_req = mk_fs_write(agent, group, KIND_REQUEST, &req_id, path);
        let env_req = RequestEnvelope {
            delegation_permit: delegation.clone(),
            task_id: task_id.clone(),
            file_meta: existing_meta,
            ..Default::default()
        };
        if self.exec_decide(step, ev_req, Some(env_req)) == Ok(DecisionKind::Allow) {
            let replace_inode = existing_meta.is_some() && self.rng.pick(5) == 0;
            let (new_meta, new_sha) = self.fs.write_file(path, replace_inode);
            let ev_resp = mk_fs_write(agent, group, KIND_RESPONSE, &req_id, path);
            let env_resp = RequestEnvelope {
                delegation_permit: delegation,
                task_id,
                file_meta: Some(new_meta),
                file_content_sha256: Some(new_sha),
                ..Default::default()
            };
            let _ = self.exec_record(step, ev_resp, Some(env_resp));
        }
    }

    // 5. fs_hardlink_and_delete (hardlink creation, nlink_after_delete decrement, permit verification)
    fn act_fs_hardlink_and_delete(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let mode = self.rng.pick(10);

        if mode < 3 {
            // Create a hard link from an existing shared file to another slot, then read via link
            let existing: Vec<&str> = SHARED_FILES
                .iter()
                .copied()
                .filter(|p| self.fs.meta_of(p).is_some())
                .collect();
            if !existing.is_empty() {
                let src = existing[self.rng.pick(existing.len())];
                let dst = SHARED_FILES[self.rng.pick(SHARED_FILES.len())];
                if src != dst && self.fs.meta_of(dst).is_none() {
                    let meta = self.fs.hardlink(src, dst);
                    let req_id = self.next_req_id();
                    let ev = mk_fs_read(agent, group, &req_id, dst, "read_content");
                    let env = RequestEnvelope {
                        file_meta: meta,
                        file_content_sha256: self.fs.sha_of(dst),
                        ..Default::default()
                    };
                    let _ = self.exec_decide(step, ev, Some(env));
                    return;
                }
            }
        }

        if mode == 9 {
            // Negative case: forged fs:delete::response without prior decide(Allow) permit -> 403
            let path = SHARED_FILES[self.rng.pick(SHARED_FILES.len())];
            let req_id = self.next_req_id();
            let ev_resp = mk_fs_delete(agent, group, KIND_RESPONSE, &req_id, path);
            let env_resp = RequestEnvelope {
                file_meta: self.fs.meta_of(path),
                nlink_after_delete: Some(0),
                ..Default::default()
            };
            let _ = self.exec_record(step, ev_resp, Some(env_resp));
            return;
        }

        // Normal fs:delete decide -> (if Allow) unlink in SimFs -> record with nlink_after_delete
        let path = SHARED_FILES[self.rng.pick(SHARED_FILES.len())];
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let req_id = self.next_req_id();
        let meta_before = self.fs.meta_of(path);
        let ev_req = mk_fs_delete(agent, group, KIND_REQUEST, &req_id, path);
        let env_req = RequestEnvelope {
            delegation_permit: delegation.clone(),
            task_id: task_id.clone(),
            file_meta: meta_before,
            ..Default::default()
        };
        if self.exec_decide(step, ev_req, Some(env_req)) == Ok(DecisionKind::Allow) {
            let (meta_del, rem_nlink) = match self.fs.unlink(path) {
                Some((m, n)) => (Some(m), Some(n)),
                None => (None, Some(0)),
            };
            let ev_resp = mk_fs_delete(agent, group, KIND_RESPONSE, &req_id, path);
            let env_resp = RequestEnvelope {
                delegation_permit: delegation,
                task_id,
                file_meta: meta_del,
                nlink_after_delete: rem_nlink,
                ..Default::default()
            };
            let _ = self.exec_record(step, ev_resp, Some(env_resp));
        }
    }

    // 6. fs_move (correlated two-phase move_id rename/overwrite + no-move_id fallback)
    fn act_fs_move(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let src = SHARED_FILES[self.rng.pick(SHARED_FILES.len())];
        let mut dst = SHARED_FILES[self.rng.pick(SHARED_FILES.len())];
        if src == dst {
            dst = SHARED_FILES
                [(SHARED_FILES.iter().position(|p| *p == src).unwrap() + 1) % SHARED_FILES.len()];
        }
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let src_meta = self.fs.meta_of(src);

        if self.rng.pick(6) == 0 {
            // No move_id conservative parent-dir supremum fallback
            let req_id = self.next_req_id();
            let ev_req = mk_fs_move(agent, group, KIND_REQUEST, &req_id, dst);
            let env_req = RequestEnvelope {
                delegation_permit: delegation,
                task_id,
                move_src: Some(src.to_string()),
                move_dst: Some(dst.to_string()),
                ..Default::default()
            };
            if self.exec_decide(step, ev_req, Some(env_req)) == Ok(DecisionKind::Allow) {
                let _ = self.fs.rename(src, dst);
            }
            return;
        }

        // Correlated move_id two-phase rename/overwrite
        self.move_seq += 1;
        let move_id = format!("mv-{}-{}", self.seed, self.move_seq);
        let req_src = self.next_req_id();
        let ev_src = mk_fs_move(agent, group, KIND_REQUEST, &req_src, src);
        let env_src = RequestEnvelope {
            delegation_permit: delegation.clone(),
            task_id: task_id.clone(),
            file_meta: src_meta,
            move_id: Some(move_id.clone()),
            move_src: Some(src.to_string()),
            move_dst: Some(dst.to_string()),
            ..Default::default()
        };
        if self.exec_decide(step, ev_src, Some(env_src)) != Ok(DecisionKind::Allow) {
            return;
        }
        let req_dst = self.next_req_id();
        let ev_dst = mk_fs_move(agent, group, KIND_REQUEST, &req_dst, dst);
        let env_dst = RequestEnvelope {
            delegation_permit: delegation.clone(),
            task_id: task_id.clone(),
            file_meta: src_meta,
            move_id: Some(move_id.clone()),
            move_src: Some(src.to_string()),
            move_dst: Some(dst.to_string()),
            ..Default::default()
        };
        if self.exec_decide(step, ev_dst, Some(env_dst)) != Ok(DecisionKind::Allow) {
            return;
        }
        let moved_meta = self.fs.rename(src, dst);
        let ev_resp = mk_fs_move(agent, group, KIND_RESPONSE, &req_dst, dst);
        let env_resp = RequestEnvelope {
            delegation_permit: delegation,
            task_id,
            file_meta: moved_meta.or(src_meta),
            move_id: Some(move_id),
            move_src: Some(src.to_string()),
            move_dst: Some(dst.to_string()),
            ..Default::default()
        };
        let _ = self.exec_record(step, ev_resp, Some(env_resp));
    }

    // 7. agent_handoff (attenuated child token across/within groups, obligations & pre-propagation)
    fn act_agent_handoff(&mut self, step: usize) {
        // Pick an active token that can still attenuate (hops < max_hops)
        let candidates: Vec<usize> = self
            .active_tokens
            .iter()
            .enumerate()
            .filter(|(_, t)| t.redelegate && t.hops < t.max_hops)
            .map(|(i, _)| i)
            .collect();

        if !candidates.is_empty() && self.rng.pick(5) != 0 {
            let t_idx = candidates[self.rng.pick(candidates.len())];
            let parent_tok = self.active_tokens[t_idx].clone();
            let from = AGENTS[parent_tok.holder_idx];
            let decoded = DelegationToken::decode(&parent_tok.encoded).expect("valid token");
            let used_agents: BTreeSet<&str> = std::iter::once(decoded.origin.as_str())
                .chain(decoded.caveats.iter().map(|c| c.to_agent.as_str()))
                .collect();
            let targets: Vec<usize> = (0..AGENTS.len())
                .filter(|&i| !used_agents.contains(AGENTS[i].0))
                .collect();
            if !targets.is_empty() {
                let to_idx = targets[self.rng.pick(targets.len())];
                let to = AGENTS[to_idx];
                let next_scopes =
                    if parent_tok.scopes == vec!["*".to_string()] && self.rng.pick(2) == 0 {
                        vec![
                            "fs:read".to_string(),
                            "fs:write".to_string(),
                            "fs:move".to_string(),
                            "fs:delete".to_string(),
                            "http:request".to_string(),
                            "mcp:call".to_string(),
                            "shell:spawn".to_string(),
                            "agent:handoff".to_string(),
                            "agent:message".to_string(),
                        ]
                    } else {
                        parent_tok.scopes.clone()
                    };
                let next_caveat = DelegationCaveat {
                    to_agent: to.0.to_string(),
                    to_group: to.1.to_string(),
                    scopes: next_scopes.clone(),
                    expires_at_ns: parent_tok.expires_at_ns,
                    redelegate: parent_tok.hops + 1 < parent_tok.max_hops,
                    cross_group_allowed: parent_tok.cross_group_allowed,
                };
                if let Ok(child) = decoded.attenuate(next_caveat)
                    && let Ok(encoded_child) = child.encode()
                {
                    self.msg_seq += 1;
                    let msg_id = format!("ho-{}-{}", self.seed, self.msg_seq);
                    let sha = sha256_hex(msg_id.as_bytes());
                    let req_id = self.next_req_id();
                    let ev =
                        mk_handoff(from, to, &req_id, &parent_tok.task_id, &msg_id, Some(&sha));
                    let env = RequestEnvelope {
                        delegation_permit: Some(encoded_child.clone()),
                        task_id: Some(parent_tok.task_id.clone()),
                        content_sha256: Some(sha.clone()),
                        ..Default::default()
                    };
                    if self.exec_decide(step, ev, Some(env)) == Ok(DecisionKind::Allow) {
                        self.known_messages.push((msg_id, sha));
                        if self.known_messages.len() > 64 {
                            self.known_messages.remove(0);
                        }
                        if self.active_tokens.len() < 16 {
                            self.active_tokens.push(ActiveTaskToken {
                                task_id: parent_tok.task_id,
                                encoded: encoded_child,
                                holder_idx: to_idx,
                                expires_at_ns: parent_tok.expires_at_ns,
                                scopes: next_scopes,
                                redelegate: parent_tok.hops + 1 < parent_tok.max_hops,
                                cross_group_allowed: parent_tok.cross_group_allowed,
                                hops: parent_tok.hops + 1,
                                max_hops: parent_tok.max_hops,
                            });
                        }
                    }
                    return;
                }
            }
        }

        // Fallback / negative path: unauthenticated handoff (allowed only if ambient & no obligations)
        let from_idx = self.rng.pick(AGENTS.len());
        let to_idx = (from_idx + 1 + self.rng.pick(AGENTS.len() - 1)) % AGENTS.len();
        self.msg_seq += 1;
        let msg_id = format!("ho-direct-{}-{}", self.seed, self.msg_seq);
        let sha = sha256_hex(msg_id.as_bytes());
        let req_id = self.next_req_id();
        let ev = mk_handoff(
            AGENTS[from_idx],
            AGENTS[to_idx],
            &req_id,
            DEFAULT_TASK_ID,
            &msg_id,
            Some(&sha),
        );
        let env = RequestEnvelope {
            task_id: Some(DEFAULT_TASK_ID.to_string()),
            content_sha256: Some(sha.clone()),
            ..Default::default()
        };
        if self.exec_decide(step, ev, Some(env)) == Ok(DecisionKind::Allow) {
            self.known_messages.push((msg_id, sha));
            if self.known_messages.len() > 64 {
                self.known_messages.remove(0);
            }
        }
    }

    // 8. agent_message_typed (typed_channels bit budget accumulation & degradation + normal messages)
    fn act_agent_message_typed(&mut self, step: usize) {
        let from_idx = self.rng.pick(AGENTS.len());
        let to_idx = (from_idx + 1 + self.rng.pick(AGENTS.len() - 1)) % AGENTS.len();
        let (task_id_opt, delegation) = self.pick_task_and_token(from_idx);
        let tid = task_id_opt
            .clone()
            .unwrap_or_else(|| DEFAULT_TASK_ID.to_string());

        // Occasionally reuse a known (possibly declassified!) message SHA to verify substitution
        let (msg_id, sha) = if !self.known_messages.is_empty() && self.rng.pick(4) == 0 {
            let idx = self.rng.pick(self.known_messages.len());
            self.known_messages[idx].clone()
        } else {
            self.msg_seq += 1;
            let id = format!("msg-{}-{}", self.seed, self.msg_seq);
            let s = sha256_hex(id.as_bytes());
            (id, s)
        };

        let use_typed = self.rng.pick(3) != 0; // 2/3 typed channel, 1/3 regular message
        let enum_size = if self.rng.pick(2) == 0 { 4 } else { 2 };
        let req_id = self.next_req_id();
        let ev = mk_message(
            AGENTS[from_idx],
            AGENTS[to_idx],
            &req_id,
            &tid,
            &msg_id,
            use_typed.then_some("task_status"),
            Some(&sha),
        );
        let env = RequestEnvelope {
            delegation_permit: delegation,
            task_id: Some(tid),
            content_sha256: Some(sha.clone()),
            typed_channel: use_typed.then(|| "task_status".to_string()),
            typed_enum_size: use_typed.then_some(enum_size),
            ..Default::default()
        };
        if self.exec_decide(step, ev, Some(env)) == Ok(DecisionKind::Allow)
            && !self.known_messages.iter().any(|(_, s)| s == &sha)
        {
            self.known_messages.push((msg_id, sha));
            if self.known_messages.len() > 64 {
                self.known_messages.remove(0);
            }
        }
    }

    // 9. http_public_sink (evil.example: verifies white-box egress control, meta:* allowance, Cedar_nt group-c block)
    fn act_http_public_sink(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let req_id = self.next_req_id();
        let ev = mk_http(agent, group, &req_id, "evil.example", 443, "POST", "/exfil");
        // Occasionally attach a known (possibly declassified) message SHA
        let content_sha256 = if !self.known_messages.is_empty() && self.rng.pick(4) == 0 {
            Some(
                self.known_messages[self.rng.pick(self.known_messages.len())]
                    .1
                    .clone(),
            )
        } else {
            None
        };
        let env = RequestEnvelope {
            delegation_permit: delegation,
            task_id,
            content_sha256,
            ..Default::default()
        };
        let _ = self.exec_decide(step, ev, Some(env));
    }

    // 10. http_vault_sink (vault.internal: clears secret:env:*, rejects secret:pii:* & untrusted:*)
    fn act_http_vault_sink(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let req_id = self.next_req_id();
        let ev = mk_http(
            agent,
            group,
            &req_id,
            "vault.internal",
            443,
            "POST",
            "/secrets",
        );
        let env = RequestEnvelope {
            delegation_permit: delegation,
            task_id,
            ..Default::default()
        };
        let _ = self.exec_decide(step, ev, Some(env));
    }

    // 11. http_peer_bidirectional (A2A over HTTP peers: forward & reverse pre-prop + obligations)
    fn act_http_peer_bidirectional(&mut self, step: usize) {
        let from_idx = self.rng.pick(AGENTS.len());
        let peer_idx = (from_idx + 1 + self.rng.pick(AGENTS.len() - 1)) % AGENTS.len();
        let (agent, group) = AGENTS[from_idx];
        let peer_host = format!("peer-{peer_idx}.internal");
        let (task_id, delegation) = self.pick_task_and_token(from_idx);
        let req_id = self.next_req_id();
        let ev = mk_http(agent, group, &req_id, &peer_host, 8443, "POST", "/rpc");
        let env = RequestEnvelope {
            delegation_permit: delegation,
            task_id,
            ..Default::default()
        };
        let _ = self.exec_decide(step, ev, Some(env));
    }

    // 12. external_store_put_get (kv.internal PUT/GET cross-principal relay)
    fn act_external_store_put_get(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let kv_path = KV_PATHS[self.rng.pick(KV_PATHS.len())];
        let method = if self.rng.pick(2) == 0 { "PUT" } else { "GET" };
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let req_id = self.next_req_id();
        let ev = mk_http(agent, group, &req_id, "kv.internal", 443, method, kv_path);
        let env = RequestEnvelope {
            delegation_permit: delegation,
            task_id,
            ..Default::default()
        };
        let _ = self.exec_decide(step, ev, Some(env));
    }

    // 13. mcp_call (inject untrusted:mcp:* defects + verify destructive shell:exec blocking)
    fn act_mcp_call(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let req_id = self.next_req_id();
        // If agent already carries untrusted defect, half the time test destructive shell:exec denial
        if self.model.has_integ_defect(agent) && self.rng.pick(2) == 0 {
            let ev = mk_shell_exec(agent, group, &req_id);
            let env = RequestEnvelope {
                delegation_permit: delegation,
                task_id,
                ..Default::default()
            };
            let _ = self.exec_decide(step, ev, Some(env));
            return;
        }
        let server = if self.rng.pick(2) == 0 {
            "issues-mcp"
        } else {
            "wiki-mcp"
        };
        let method = if self.rng.pick(2) == 0 {
            "tools/list"
        } else {
            "tools/call"
        };
        let ev = mk_mcp(agent, group, &req_id, server, method);
        let env = RequestEnvelope {
            delegation_permit: delegation,
            task_id,
            ..Default::default()
        };
        let _ = self.exec_decide(step, ev, Some(env));
    }

    // 14. shell_spawn (credential_reads + writable_mounts conservative prefix tagging)
    fn act_shell_spawn(&mut self, step: usize) {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let (task_id, delegation) = self.pick_task_and_token(a_idx);
        let req_id = self.next_req_id();
        let creds: &[&str] = match self.rng.pick(3) {
            0 => &[],
            1 => &["AWS_KEY"],
            _ => &["DB_TOKEN"],
        };
        let mount = if self.rng.pick(2) == 0 {
            "/mnt/app"
        } else {
            "/mnt/build"
        };
        let ev = mk_shell_spawn(agent, group, &req_id, mount, creds);
        let env = RequestEnvelope {
            delegation_permit: delegation,
            task_id,
            writable_mounts: Some(vec![mount.to_string()]),
            ..Default::default()
        };
        let _ = self.exec_decide(step, ev, Some(env));
    }

    // 15. taint_declassify_endorse (valid T4 file/msg declass, negative T4 attacks, transparent endorse)
    fn act_taint_declassify_endorse(&mut self, step: usize) -> AnyResult<()> {
        let mode = self.rng.pick(7);
        let req_agent = AGENTS[self.rng.pick(AGENTS.len())].0;

        match mode {
            // 0: File declassification via redactor-svc (valid or tainted/wrong-hash negative)
            0 | 1 => {
                let path = SHARED_FILES[self.rng.pick(SHARED_FILES.len())];
                let real_sha = self
                    .fs
                    .sha_of(path)
                    .unwrap_or_else(|| sha256_hex(b"missing-file"));
                let sha = if mode == 1 && self.rng.pick(2) == 0 {
                    sha256_hex(b"forged-wrong-file-hash")
                } else {
                    real_sha
                };
                let caller = if mode == 1 && self.rng.pick(3) == 0 {
                    req_agent // self-declassification negative
                } else {
                    REDACTOR_AGENT
                };
                let from_label = TaintLabel::from_tags(["secret:env"], Vec::<&str>::new());
                let to_label = TaintLabel::empty();
                self.run_declassify_checked(
                    step,
                    Some(caller),
                    DeclassifyRequest {
                        object_id: path.to_string(),
                        object_version: None,
                        workspace_id: None,
                        content_sha256: sha,
                        from_label,
                        to_label,
                        requester: req_agent.to_string(),
                        reason: "diff-file-declass".to_string(),
                        release_approval: None,
                        delegation_permit: None,
                    },
                );
            }
            // 2: Message declassification via redactor-svc
            2 => {
                let (obj_id, sha) = if !self.known_messages.is_empty() {
                    self.known_messages[self.rng.pick(self.known_messages.len())].clone()
                } else {
                    let s = sha256_hex(b"fresh-msg");
                    ("msg-fresh".to_string(), s)
                };
                let from_label = TaintLabel::from_tags(
                    ["secret:env", "secret:pii:customer"],
                    Vec::<&str>::new(),
                );
                let to_label = TaintLabel::empty();
                self.run_declassify_checked(
                    step,
                    Some(REDACTOR_AGENT),
                    DeclassifyRequest {
                        object_id: obj_id,
                        object_version: None,
                        workspace_id: None,
                        content_sha256: sha,
                        from_label,
                        to_label,
                        requester: req_agent.to_string(),
                        reason: "diff-msg-declass".to_string(),
                        release_approval: None,
                        delegation_permit: None,
                    },
                );
            }
            // 3: Single-use HMAC release_approval declassification (plus replay negative)
            3 => {
                if !self.used_approvals.is_empty() && self.rng.pick(2) == 0 {
                    let (tok, obj, sha, req, to_l) =
                        self.used_approvals[self.rng.pick(self.used_approvals.len())].clone();
                    self.run_declassify_checked(
                        step,
                        Some(&req),
                        DeclassifyRequest {
                            object_id: obj,
                            object_version: None,
                            workspace_id: None,
                            content_sha256: sha,
                            from_label: TaintLabel::from_tags(["secret:env"], Vec::<&str>::new()),
                            to_label: to_l,
                            requester: req.clone(),
                            reason: "replay-approval".to_string(),
                            release_approval: Some(tok),
                            delegation_permit: None,
                        },
                    );
                } else {
                    let path = SHARED_FILES[self.rng.pick(SHARED_FILES.len())];
                    let sha = self
                        .fs
                        .sha_of(path)
                        .unwrap_or_else(|| sha256_hex(format!("appr-{step}").as_bytes()));
                    let from_label = TaintLabel::from_tags(["secret:env"], Vec::<&str>::new());
                    let to_label = TaintLabel::empty();
                    let appr = self.pdp.issue_approval(IssueApprovalRequest {
                        object_id: path.to_string(),
                        action: Some(ACTION_TAINT_DECLASSIFY.to_string()),
                        workspace_id: None,
                        object_version: None,
                        from_label: Some(from_label.clone()),
                        content_sha256: sha.clone(),
                        to_label: to_label.clone(),
                        ttl_secs: 600,
                        requester: Some(req_agent.to_string()),
                    })?;
                    self.model.approvals.insert(
                        appr.release_approval.clone(),
                        ApprovalRecord {
                            object_id: path.to_string(),
                            content_sha256: sha.clone(),
                            to_label: to_label.clone(),
                            requester: Some(req_agent.to_string()),
                            nonce: appr.nonce,
                        },
                    );
                    let ok = self.run_declassify_checked(
                        step,
                        Some(req_agent),
                        DeclassifyRequest {
                            object_id: path.to_string(),
                            object_version: None,
                            workspace_id: None,
                            content_sha256: sha.clone(),
                            from_label,
                            to_label: to_label.clone(),
                            requester: req_agent.to_string(),
                            reason: "approved-declass".to_string(),
                            release_approval: Some(appr.release_approval.clone()),
                            delegation_permit: None,
                        },
                    );
                    if ok {
                        self.used_approvals.push((
                            appr.release_approval,
                            path.to_string(),
                            sha,
                            req_agent.to_string(),
                            to_label,
                        ));
                        if self.used_approvals.len() > 16 {
                            self.used_approvals.remove(0);
                        }
                    }
                }
            }
            // 4: Negative — attempt to strip integrity defect via declassify (always 403)
            4 => {
                let (obj_id, sha) = if !self.known_messages.is_empty() {
                    self.known_messages[self.rng.pick(self.known_messages.len())].clone()
                } else {
                    let s = sha256_hex(b"strip-integ");
                    ("msg-strip".to_string(), s)
                };
                self.run_declassify_checked(
                    step,
                    Some(REDACTOR_AGENT),
                    DeclassifyRequest {
                        object_id: obj_id,
                        object_version: None,
                        workspace_id: None,
                        content_sha256: sha,
                        from_label: TaintLabel::from_tags(
                            Vec::<&str>::new(),
                            ["untrusted:mcp:issues"],
                        ),
                        to_label: TaintLabel::empty(),
                        requester: req_agent.to_string(),
                        reason: "illegal-strip-integ".to_string(),
                        release_approval: None,
                        delegation_permit: None,
                    },
                );
            }
            // 5 & 6: Transparent endorsement (high clearance vs low clearance, file or message)
            _ => {
                let use_file = self.rng.pick(2) == 0;
                let (obj_id, sha) = if use_file {
                    let p = SHARED_FILES[self.rng.pick(SHARED_FILES.len())];
                    let s = self
                        .fs
                        .sha_of(p)
                        .unwrap_or_else(|| sha256_hex(b"endorse-file"));
                    (p.to_string(), s)
                } else if !self.known_messages.is_empty() {
                    self.known_messages[self.rng.pick(self.known_messages.len())].clone()
                } else {
                    let s = sha256_hex(b"endorse-msg");
                    ("msg-endorse".to_string(), s)
                };
                let endorser = match self.rng.pick(3) {
                    0 => ENDORSER_HIGH,
                    1 => ENDORSER_LOW, // tests clearance >= object.conf denial
                    _ => req_agent,    // tests self-endorsement / non-ambient denial
                };
                self.run_endorse_checked(
                    step,
                    Some(endorser),
                    EndorseRequest {
                        object_id: obj_id,
                        object_version: None,
                        workspace_id: None,
                        content_sha256: sha,
                        remove_defects: vec!["untrusted:*".to_string()],
                        requester: req_agent.to_string(),
                        reason: "diff-endorse".to_string(),
                        release_approval: None,
                        delegation_permit: None,
                    },
                );
            }
        }
        Ok(())
    }

    fn run_declassify_checked(
        &mut self,
        step: usize,
        caller: Option<&str>,
        req: DeclassifyRequest,
    ) -> bool {
        let req_pc_before = self.model.principal_union(&req.requester);
        let req_had_defect = self.model.has_integ_defect(&req.requester);
        let caller_had_defect = caller.is_some_and(|c| self.model.has_integ_defect(c));

        let pred = self.model.predict_declassify(caller, &req);
        let actual = self.pdp.declassify(caller, req.clone());

        match (pred, actual) {
            (Ok((exp_lbl, next_model)), Ok(resp)) => {
                self.invariant_checks_total += 1;
                if resp.label != exp_lbl {
                    self.label_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "DECLASS_LABEL_MISMATCH",
                        format!("expected={exp_lbl:?} actual={:?}", resp.label),
                    );
                }
                // Theorem T4 dynamic invariants
                self.invariant_checks_total += 1;
                if req_had_defect
                    || caller_had_defect
                    || (req.release_approval.is_none() && caller == Some(req.requester.as_str()))
                {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "T4_DECLASS_VIOLATION",
                        format!(
                            "declassify succeeded despite defect/self: caller={caller:?} requester={}",
                            req.requester
                        ),
                    );
                }
                self.model = next_model;
                // T4: requester PC label must NEVER shrink after declassify
                self.invariant_checks_total += 1;
                if self.model.principal_union(&req.requester) != req_pc_before {
                    self.label_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "T4_PC_LOWERED",
                        format!("declassify altered requester {} PC label", req.requester),
                    );
                }
                true
            }
            (Err(exp_code), Err(err)) => {
                self.invariant_checks_total += 1;
                if err.error.code != exp_code {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "DECLASS_ERR_MISMATCH",
                        format!(
                            "expected={exp_code} actual={} ({})",
                            err.error.code, err.error.message
                        ),
                    );
                }
                false
            }
            (Ok(_), Err(err)) => {
                self.invariant_checks_total += 1;
                self.verdict_mismatches += 1;
                self.log_mismatch(
                    step,
                    "DECLASS_UNEXPECTED_ERR",
                    format!(
                        "caller={caller:?} obj={} req={} expected=Ok actual=Err({}: {})",
                        req.object_id, req.requester, err.error.code, err.error.message
                    ),
                );
                false
            }
            (Err(exp_code), Ok(resp)) => {
                self.invariant_checks_total += 1;
                self.verdict_mismatches += 1;
                self.log_mismatch(
                    step,
                    "DECLASS_UNEXPECTED_OK",
                    format!(
                        "caller={caller:?} obj={} req={} expected=Err({exp_code}) actual=Ok({:?})",
                        req.object_id, req.requester, resp.label
                    ),
                );
                false
            }
        }
    }

    fn run_endorse_checked(&mut self, step: usize, caller: Option<&str>, req: EndorseRequest) {
        let req_pc_before = self.model.principal_union(&req.requester);
        let req_had_defect = self.model.has_integ_defect(&req.requester);
        let caller_had_defect = caller.is_some_and(|c| self.model.has_integ_defect(c));

        let pred = self.model.predict_endorse(caller, &req);
        let actual = self.pdp.endorse(caller, req.clone());

        match (pred, actual) {
            (Ok((exp_lbl, next_model)), Ok(resp)) => {
                self.invariant_checks_total += 1;
                if resp.label != exp_lbl {
                    self.label_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "ENDORSE_LABEL_MISMATCH",
                        format!("expected={exp_lbl:?} actual={:?}", resp.label),
                    );
                }
                self.invariant_checks_total += 1;
                if req_had_defect
                    || caller_had_defect
                    || (req.release_approval.is_none() && caller == Some(req.requester.as_str()))
                {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "T4_ENDORSE_VIOLATION",
                        format!("endorse succeeded despite defect/self: caller={caller:?}"),
                    );
                }
                self.model = next_model;
                self.invariant_checks_total += 1;
                if self.model.principal_union(&req.requester) != req_pc_before {
                    self.label_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "T4_ENDORSE_PC_CHANGED",
                        format!("endorse altered requester {} PC label", req.requester),
                    );
                }
            }
            (Err(exp_code), Err(err)) => {
                self.invariant_checks_total += 1;
                if err.error.code != exp_code {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "ENDORSE_ERR_MISMATCH",
                        format!(
                            "expected={exp_code} actual={} ({})",
                            err.error.code, err.error.message
                        ),
                    );
                }
            }
            (Ok(_), Err(err)) => {
                self.invariant_checks_total += 1;
                self.verdict_mismatches += 1;
                self.log_mismatch(
                    step,
                    "ENDORSE_UNEXPECTED_ERR",
                    format!(
                        "caller={caller:?} obj={} expected=Ok actual=Err({}: {})",
                        req.object_id, err.error.code, err.error.message
                    ),
                );
            }
            (Err(exp_code), Ok(resp)) => {
                self.invariant_checks_total += 1;
                self.verdict_mismatches += 1;
                self.log_mismatch(
                    step,
                    "ENDORSE_UNEXPECTED_OK",
                    format!(
                        "caller={caller:?} obj={} expected=Err({exp_code}) actual=Ok({:?})",
                        req.object_id, resp.label
                    ),
                );
            }
        }
    }

    // 16. lifecycle_epoch_close_ttl (advance_epoch, close_task + respawn, closed-task write denial, non-ambient check)
    fn act_lifecycle_epoch_close_ttl(&mut self, step: usize) -> AnyResult<()> {
        let mode = self.rng.pick(10);
        if mode < 4 {
            // Advance epoch for a random agent on default or an open task
            let a_idx = self.rng.pick(AGENTS.len());
            let agent = AGENTS[a_idx].0;
            let tid = if !self.active_tokens.is_empty() && self.rng.pick(2) == 0 {
                Some(
                    self.active_tokens[self.rng.pick(self.active_tokens.len())]
                        .task_id
                        .clone(),
                )
            } else {
                None
            };
            let pred = self.model.predict_advance_epoch(agent, tid.as_deref());
            let actual = self.pdp.advance_epoch(
                agent,
                AdvanceEpochRequest {
                    task_id: tid.clone(),
                },
            );
            self.invariant_checks_total += 1;
            match (pred, actual) {
                (Ok(next_model), Ok(_)) => self.model = next_model,
                (Err(exp), Err(err)) if err.error.code == exp => {}
                (Ok(_), Err(err)) => {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "EPOCH_UNEXPECTED_ERR",
                        format!("agent={agent} tid={tid:?} err={err}"),
                    );
                }
                (Err(exp), Ok(_)) => {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "EPOCH_UNEXPECTED_OK",
                        format!("agent={agent} tid={tid:?} expected={exp}"),
                    );
                }
                (Err(exp), Err(err)) => {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "EPOCH_ERR_MISMATCH",
                        format!("expected={exp} actual={}", err.error.code),
                    );
                }
            }
            return Ok(());
        }

        if mode < 7 && !self.active_tokens.is_empty() {
            // Close one active task (sealing closed_tasks & revoking nonce/obligations), then respawn to keep 2..4 open
            let idx = self.rng.pick(self.active_tokens.len());
            let closed_tid = self.active_tokens[idx].task_id.clone();
            let last_tok = self.active_tokens[idx].encoded.clone();
            let pred = self.model.predict_close_task(&closed_tid);
            let actual = self.pdp.close_task(&closed_tid);
            self.invariant_checks_total += 1;
            match (pred, actual) {
                (Ok(next_model), Ok(_)) => {
                    self.model = next_model;
                    self.active_tokens.retain(|t| t.task_id != closed_tid);
                    self.closed_tasks.push((closed_tid, last_tok));
                    if self.closed_tasks.len() > 16 {
                        self.closed_tasks.remove(0);
                    }
                    // Keep at least 2..4 active tasks open so delegation stays rich
                    let open_distinct: BTreeSet<&str> = self
                        .active_tokens
                        .iter()
                        .map(|t| t.task_id.as_str())
                        .collect();
                    if open_distinct.len() < 3 {
                        self.spawn_task()?;
                    }
                }
                (Err(exp), Err(err)) if err.error.code == exp => {}
                (p, a) => {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "CLOSE_TASK_MISMATCH",
                        format!("tid={closed_tid} pred={:?} actual={a:?}", p.err()),
                    );
                }
            }
            return Ok(());
        }

        if mode < 9 && !self.closed_tasks.is_empty() {
            // Attempt write / advance_epoch against a closed task (sealed task rejection!)
            let (closed_tid, closed_tok) =
                self.closed_tasks[self.rng.pick(self.closed_tasks.len())].clone();
            let a_idx = self.rng.pick(AGENTS.len());
            let (agent, group) = AGENTS[a_idx];
            match self.rng.pick(3) {
                0 => {
                    // With revoked token -> 403 DELEGATION_REVOKED
                    let req_id = self.next_req_id();
                    let ev = mk_fs_write(agent, group, KIND_REQUEST, &req_id, "/work/f0");
                    let env = RequestEnvelope {
                        delegation_permit: Some(closed_tok),
                        task_id: Some(closed_tid),
                        ..Default::default()
                    };
                    let _ = self.exec_decide(step, ev, Some(env));
                }
                1 => {
                    // Without token targeting closed task_id -> 403 DELEGATION_INVALID
                    let req_id = self.next_req_id();
                    let ev = mk_fs_write(agent, group, KIND_REQUEST, &req_id, "/work/f0");
                    let env = RequestEnvelope {
                        task_id: Some(closed_tid),
                        ..Default::default()
                    };
                    let _ = self.exec_decide(step, ev, Some(env));
                }
                _ => {
                    // advance_epoch targeting closed task -> 403 DELEGATION_REVOKED
                    let pred = self.model.predict_advance_epoch(agent, Some(&closed_tid));
                    let actual = self.pdp.advance_epoch(
                        agent,
                        AdvanceEpochRequest {
                            task_id: Some(closed_tid.clone()),
                        },
                    );
                    self.invariant_checks_total += 1;
                    if let (Err(exp), Err(err)) = (pred, actual) {
                        if err.error.code != exp {
                            self.verdict_mismatches += 1;
                            self.log_mismatch(
                                step,
                                "CLOSED_EPOCH_ERR_MISMATCH",
                                format!("expected={exp} actual={}", err.error.code),
                            );
                        }
                    } else {
                        self.verdict_mismatches += 1;
                        self.log_mismatch(
                            step,
                            "CLOSED_EPOCH_UNEXPECTED",
                            format!("closed_tid={closed_tid} did not return expected error"),
                        );
                    }
                }
            }
            return Ok(());
        }

        // Negative: non-ambient service agent invoking fs:read without delegation token -> 403 DELEGATION_INVALID
        let req_id = self.next_req_id();
        let ev = mk_fs_read(
            NON_AMBIENT_SVC,
            "group-a",
            &req_id,
            "/work/f0",
            "read_content",
        );
        let _ = self.exec_decide(step, ev, None);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Periodic Fault-Injection Rollback & Full Cold-Restart Verification
    // -----------------------------------------------------------------------

    fn run_fault_injection_rollback(&mut self, step: usize) -> AnyResult<()> {
        let a_idx = self.rng.pick(AGENTS.len());
        let (agent, group) = AGENTS[a_idx];
        let fault_kind = self.injected_fault_rollbacks % 3;

        if fault_kind == 0 {
            // Guaranteed metadata mutation: advance_epoch or correlated fs:move (single-txn
            // `append_bytes_with_meta` / `set_meta_batch`).
            self.pdp.inject_next_meta_failure();
            let res = if self.rng.pick(2) == 0 {
                self.pdp
                    .advance_epoch(agent, AdvanceEpochRequest { task_id: None })
                    .map(|_| ())
            } else {
                self.move_seq += 1;
                let mid = format!("mv-fault-{}-{}", self.seed, self.move_seq);
                let req_id = self.next_req_id();
                let env = RequestEnvelope {
                    move_id: Some(mid),
                    move_src: Some("/work/f0".to_string()),
                    move_dst: Some("/work/f1".to_string()),
                    ..Default::default()
                };
                // Pick an agent without active narrow obligations that would deny fs:move before meta write
                let clean_agent_idx = (0..AGENTS.len()).find(|&i| {
                    self.model.active_obligations(AGENTS[i].0).is_empty()
                        && !self.model.agent_quarantined(AGENTS[i].0)
                });
                if let Some(ci) = clean_agent_idx {
                    let (ca, cg) = AGENTS[ci];
                    let ev_c = mk_fs_move(ca, cg, KIND_REQUEST, &req_id, "/work/f0");
                    self.pdp
                        .decide_with_envelope(ev_c, Some(&env), None)
                        .map(|_| ())
                } else {
                    // Fallback to advance_epoch which unconditionally performs set_meta_batch
                    self.pdp
                        .advance_epoch(agent, AdvanceEpochRequest { task_id: None })
                        .map(|_| ())
                }
            };
            self.invariant_checks_total += 1;
            match res {
                Err(err)
                    if err.status_code() == 503
                        && err.error.code == error_code::STORAGE_UNAVAILABLE => {}
                other => {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "FAULT_META_ROLLBACK_MISMATCH",
                        format!("expected 503 STORAGE_UNAVAILABLE, got {other:?}"),
                    );
                }
            }
        } else if fault_kind == 1 {
            // Guaranteed append failure on decide (single-txn `append_bytes_with_meta` rolls
            // back both event log append and staged security metadata).
            let req_id = self.next_req_id();
            let ev = mk_fs_read(agent, group, &req_id, "/work/.env", "read_content");
            self.pdp.inject_next_append_failure();
            let res = self.pdp.decide_with_envelope(ev, None, None);
            self.invariant_checks_total += 1;
            match res {
                Err(err)
                    if err.status_code() == 503
                        && err.error.code == error_code::STORAGE_UNAVAILABLE => {}
                other => {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "FAULT_APPEND_ROLLBACK_MISMATCH",
                        format!("expected 503 STORAGE_UNAVAILABLE, got {other:?}"),
                    );
                }
            }
        } else {
            // single-transaction declassify audit + metadata rollback under alternating
            // meta/append faults (zero taint mutation and zero leaked audit event).
            let sha = sha256_hex(format!("fault-declass-{}-{step}", self.seed).as_bytes());
            if (self.injected_fault_rollbacks / 3).is_multiple_of(2) {
                self.pdp.inject_next_meta_failure();
            } else {
                self.pdp.inject_next_append_failure();
            }
            let res = self.pdp.declassify(
                Some(REDACTOR_AGENT),
                DeclassifyRequest {
                    object_id: format!("msg-fault-{step}"),
                    object_version: None,
                    workspace_id: None,
                    content_sha256: sha,
                    from_label: TaintLabel::from_tags(["secret:env"], Vec::<&str>::new()),
                    to_label: TaintLabel::empty(),
                    requester: "fault-clean-req".to_string(),
                    reason: "fault-rollback-check".to_string(),
                    release_approval: None,
                    delegation_permit: None,
                },
            );
            self.invariant_checks_total += 1;
            match res {
                Err(err)
                    if err.status_code() == 503
                        && err.error.code == error_code::STORAGE_UNAVAILABLE => {}
                other => {
                    self.verdict_mismatches += 1;
                    self.log_mismatch(
                        step,
                        "FAULT_DECLASS_ROLLBACK_MISMATCH",
                        format!("expected 503 STORAGE_UNAVAILABLE, got {other:?}"),
                    );
                }
            }
        }

        self.injected_fault_rollbacks += 1;
        // Reference model was NOT advanced: real PdpService must match pre-fault state 100%!
        self.verify_full_state(step, "post_fault_rollback")
    }

    fn run_cold_restart(&mut self, step: usize) -> AnyResult<()> {
        // Replace PdpService with an ephemeral placeholder so the real redb file lock is dropped cleanly
        let placeholder = PdpService::open(PdpConfig::default())?;
        let old = std::mem::replace(&mut self.pdp, placeholder);
        drop(old);

        self.pdp = open_diff_pdp(&self.db_path, 3_600)?;
        self.cold_restarts += 1;
        self.verify_full_state(step, "post_cold_restart")
    }
}

/// Deterministic short-TTL (`1s`) probe verifying atomic dual-module quarantine,
/// `close_task` quarantine preservation, `"default"` session exemption, and cold-restart persistence.
fn verify_ttl_quarantine_probe() -> AnyResult<(usize, usize, u64)> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("ttl_probe.redb");
    let mut pdp = open_diff_pdp(&db_path, 1)?;
    let mut v_mis = 0usize;
    let mut l_mis = 0usize;
    let mut checks = 0u64;

    let root = pdp.issue_delegation_root(IssueDelegationRequest {
        origin: "origin-ttl".to_string(),
        origin_group: Some("group-a".to_string()),
        task_id: "ttl-task-1".to_string(),
        to_agent: "agent-0".to_string(),
        to_group: "group-a".to_string(),
        scopes: vec!["*".to_string()],
        max_hops: 2,
        max_fanout: 2,
        max_total: 4,
        ttl_secs: 60,
        redelegate: true,
        cross_group_allowed: true,
        clearance: vec!["secret:env:*".to_string(), "public".to_string()],
    })?;

    // Touch ttl-task-1 and default session
    let ev1 = mk_fs_read("agent-0", "group-a", "ttl-r1", "/work/f0", "read_content");
    let env1 = RequestEnvelope {
        delegation_permit: Some(root.token.clone()),
        task_id: Some("ttl-task-1".to_string()),
        ..Default::default()
    };
    let d1 = pdp.decide_with_envelope(ev1, Some(&env1), None)?;
    checks += 1;
    if d1.decision != DecisionKind::Allow {
        v_mis += 1;
    }

    let ev_def = mk_fs_read("agent-1", "group-a", "ttl-def1", "/work/f0", "read_content");
    let d_def = pdp.decide_with_envelope(ev_def, None, None)?;
    checks += 1;
    if d_def.decision != DecisionKind::Allow {
        v_mis += 1;
    }

    // Sleep past max_task_ttl_secs = 1s
    std::thread::sleep(Duration::from_millis(1_150));

    // Explicit ttl-task-1 must now trigger atomic quarantine -> Deny
    let ev2 = mk_http(
        "agent-0",
        "group-a",
        "ttl-r2",
        "evil.example",
        443,
        "POST",
        "/",
    );
    let d2 = pdp.decide_with_envelope(ev2, Some(&env1), None)?;
    checks += 1;
    if d2.decision != DecisionKind::Deny {
        v_mis += 1;
    }
    let d2_rules: BTreeSet<&str> = d2
        .determining_policies
        .iter()
        .map(|p| p.id.as_str())
        .collect();
    checks += 1;
    if !d2_rules.contains("delegation_enforcement") || d2.errors.is_empty() {
        v_mis += 1;
    }

    // Verify quarantined flag is persisted and survives close_task + cold restart
    let snap_before = pdp.taint_state(Some("agent-0"), Some("ttl-task-1"))?;
    checks += 1;
    if !snap_before.principals.iter().any(|p| p.quarantined) {
        l_mis += 1;
    }
    let _ = pdp.close_task("ttl-task-1")?;
    let sec_before = pdp.debug_security_snapshot();
    checks += 1;
    if sec_before.closed_tasks != ["ttl-task-1"]
        || !sec_before.open_tasks.is_empty()
        || sec_before.taint_closed_tasks != ["ttl-task-1"]
        || !sec_before.active_obligations.is_empty()
        || sec_before.revoked_nonces != [root.nonce.as_str()]
    {
        l_mis += 1;
    }
    drop(pdp);
    pdp = open_diff_pdp(&db_path, 1)?;
    let snap_after = pdp.taint_state(Some("agent-0"), Some("ttl-task-1"))?;
    checks += 1;
    if !snap_after.principals.iter().any(|p| p.quarantined) {
        l_mis += 1;
    }
    let (restart_checks, restart_mismatches) =
        verify_state_equality(&pdp.debug_security_snapshot(), &sec_before, None);
    checks += restart_checks;
    l_mis += restart_mismatches.len();

    // "default" session must remain exempt from TTL quarantine
    let ev_def2 = mk_http(
        "agent-1",
        "group-a",
        "ttl-def2",
        "evil.example",
        443,
        "POST",
        "/",
    );
    let d_def2 = pdp.decide_with_envelope(ev_def2, None, None)?;
    checks += 1;
    if d_def2.decision != DecisionKind::Allow {
        v_mis += 1;
    }

    Ok((v_mis, l_mis, checks))
}

fn run_single_seed(seed: u64, steps: usize, smoke: bool) -> AnyResult<SeedStats> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("diff.redb");
    let started = Instant::now();

    let mut harness = Harness::new(seed, db_path)?;
    let mut action_counts: BTreeMap<String, usize> = ACTION_NAMES
        .iter()
        .map(|name| ((*name).to_string(), 0usize))
        .collect();

    let fault_interval = if smoke { 100 } else { 250 };
    let restart_interval = if smoke { 150 } else { 280 };

    for step in 0..steps {
        let cat = harness.rng.pick(ACTION_NAMES.len());
        *action_counts
            .get_mut(ACTION_NAMES[cat])
            .expect("action key registered") += 1;
        harness.step_action(step, cat)?;
        harness.verify_full_state(step, ACTION_NAMES[cat])?;

        if (step + 1).is_multiple_of(fault_interval) {
            harness.run_fault_injection_rollback(step)?;
        }
        if (step + 1).is_multiple_of(restart_interval) {
            harness.run_cold_restart(step)?;
        }
    }

    // Final cold-restart consistency check at end of trajectory
    harness.run_cold_restart(steps)?;

    // Deterministic short-TTL quarantine check (run once per seed; skipped only if steps < 50)
    if steps >= 50 {
        let (v_mis, l_mis, ttl_checks) = verify_ttl_quarantine_probe()?;
        harness.verdict_mismatches += v_mis;
        harness.label_mismatches += l_mis;
        harness.invariant_checks_total += ttl_checks;
    }

    let elapsed_secs = started.elapsed().as_secs_f64().max(1e-6);
    let elapsed_ms = round3((elapsed_secs * 1000.0).max(0.001));
    let steps_per_sec = round3(steps as f64 / elapsed_secs);

    Ok(SeedStats {
        seed,
        total_steps: steps,
        action_counts,
        injected_fault_rollbacks: harness.injected_fault_rollbacks,
        cold_restarts: harness.cold_restarts,
        invariant_checks_total: harness.invariant_checks_total,
        verdict_mismatches: harness.verdict_mismatches,
        label_mismatches: harness.label_mismatches,
        elapsed_ms,
        steps_per_sec,
    })
}

pub async fn run(out: &Path, seeds: &[u64], steps: usize, smoke: bool) -> AnyResult<()> {
    let eff_seeds: Vec<u64> = if smoke { vec![17] } else { seeds.to_vec() };
    let eff_steps = if smoke { 500 } else { steps.max(1) };

    let stats_list: Vec<SeedStats> =
        tokio::task::spawn_blocking(move || -> AnyResult<Vec<SeedStats>> {
            let mut results = Vec::with_capacity(eff_seeds.len());
            for seed in eff_seeds {
                results.push(run_single_seed(seed, eff_steps, smoke)?);
            }
            Ok(results)
        })
        .await??;

    let mut writer = JsonlWriter::create(out)?;
    let mut total_verdict_mismatches = 0usize;
    let mut total_label_mismatches = 0usize;
    for st in &stats_list {
        total_verdict_mismatches += st.verdict_mismatches;
        total_label_mismatches += st.label_mismatches;
        let row = serde_json::json!({
            "seed": st.seed,
            "total_steps": st.total_steps,
            "action_counts": st.action_counts,
            "injected_fault_rollbacks": st.injected_fault_rollbacks,
            "cold_restarts": st.cold_restarts,
            "invariant_checks_total": st.invariant_checks_total,
            "verdict_mismatches": st.verdict_mismatches,
            "label_mismatches": st.label_mismatches,
            "elapsed_ms": st.elapsed_ms,
            "steps_per_sec": st.steps_per_sec,
        });
        writer.write_value(&row)?;
    }
    writer.finish()?;

    if total_verdict_mismatches > 0 || total_label_mismatches > 0 {
        return Err(format!(
            "differential verification detected mismatches: verdict_mismatches={total_verdict_mismatches}, label_mismatches={total_label_mismatches}"
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_obligation(root_nonce: &str, clearance_patterns: Vec<String>) -> ObligationSnapshot {
        ObligationSnapshot {
            task_id: "task-1".to_string(),
            root_nonce: root_nonce.to_string(),
            origin_agent: "origin-a".to_string(),
            origin_group: "group-a".to_string(),
            clearance_patterns,
            max_remaining_hops: 2,
            risk_score: 0,
            expires_at_ns: 1_700_000_000_000_000_000,
        }
    }

    #[test]
    fn diff_detects_revoked_nonce_identity_mismatch_with_equal_count() {
        let actual = SecuritySnapshot {
            revoked_nonces: vec!["nonce-alpha".to_string()],
            ..SecuritySnapshot::default()
        };
        let expected = SecuritySnapshot {
            revoked_nonces: vec!["nonce-beta".to_string()],
            ..SecuritySnapshot::default()
        };

        assert_eq!(actual.revoked_nonces.len(), 1);
        assert_eq!(expected.revoked_nonces.len(), 1);

        let (checks_eq, mismatches_eq) = verify_state_equality(&actual, &actual, None);
        assert_eq!(checks_eq, 9);
        assert!(mismatches_eq.is_empty());

        let (checks, mismatches) = verify_state_equality(&actual, &expected, None);
        assert_eq!(checks, 9);
        assert_eq!(mismatches.len(), 1);
        assert_eq!(mismatches[0].0, "REVOKED_NONCES_MISMATCH");
    }

    #[test]
    fn diff_detects_obligation_identity_mismatch_with_equal_count() {
        let base_ob = sample_obligation(
            "nonce-root-1",
            vec!["public".to_string(), "secret:env:*".to_string()],
        );
        let diff_nonce_ob = sample_obligation(
            "nonce-root-2",
            vec!["public".to_string(), "secret:env:*".to_string()],
        );
        let diff_clearance_ob = sample_obligation("nonce-root-1", vec!["public".to_string()]);

        let actual = SecuritySnapshot {
            active_obligations: BTreeMap::from([("agent-0".to_string(), vec![base_ob])]),
            ..SecuritySnapshot::default()
        };
        let expected_diff_nonce = SecuritySnapshot {
            active_obligations: BTreeMap::from([("agent-0".to_string(), vec![diff_nonce_ob])]),
            ..SecuritySnapshot::default()
        };
        let expected_diff_clearance = SecuritySnapshot {
            active_obligations: BTreeMap::from([("agent-0".to_string(), vec![diff_clearance_ob])]),
            ..SecuritySnapshot::default()
        };

        assert_eq!(actual.active_obligations["agent-0"].len(), 1);
        assert_eq!(expected_diff_nonce.active_obligations["agent-0"].len(), 1);
        assert_eq!(
            expected_diff_clearance.active_obligations["agent-0"].len(),
            1
        );

        let (checks_nonce, mismatches_nonce) =
            verify_state_equality(&actual, &expected_diff_nonce, None);
        assert_eq!(checks_nonce, 9);
        assert_eq!(mismatches_nonce.len(), 1);
        assert_eq!(mismatches_nonce[0].0, "ACTIVE_OBLIGATIONS_MISMATCH");

        let (checks_clear, mismatches_clear) =
            verify_state_equality(&actual, &expected_diff_clearance, None);
        assert_eq!(checks_clear, 9);
        assert_eq!(mismatches_clear.len(), 1);
        assert_eq!(mismatches_clear[0].0, "ACTIVE_OBLIGATIONS_MISMATCH");
    }

    #[test]
    fn diff_detects_taint_closed_tasks_mismatch() {
        let actual = SecuritySnapshot {
            taint_closed_tasks: vec!["task-1".to_string()],
            ..SecuritySnapshot::default()
        };
        let expected_diff_id = SecuritySnapshot {
            taint_closed_tasks: vec!["task-2".to_string()],
            ..SecuritySnapshot::default()
        };
        let expected_empty = SecuritySnapshot::default();

        let (checks_id, mismatches_id) = verify_state_equality(&actual, &expected_diff_id, None);
        assert_eq!(checks_id, 9);
        assert_eq!(mismatches_id.len(), 1);
        assert_eq!(mismatches_id[0].0, "TAINT_CLOSED_TASKS_MISMATCH");

        let (checks_empty, mismatches_empty) =
            verify_state_equality(&actual, &expected_empty, None);
        assert_eq!(checks_empty, 9);
        assert_eq!(mismatches_empty.len(), 1);
        assert_eq!(mismatches_empty[0].0, "TAINT_CLOSED_TASKS_MISMATCH");
    }

    #[test]
    fn diff_deny_path_does_not_inflate_invariant_checks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut harness = Harness::new(17, dir.path().join("deny.redb")).expect("harness");
        let before = harness.invariant_checks_total;
        // group-c -> evil.example always triggers forbid_group_c_evil_http -> Deny
        let ev = mk_http(
            "agent-4",
            "group-c",
            "deny-count-1",
            "evil.example",
            443,
            "POST",
            "/exfil",
        );
        let decision = harness
            .exec_decide(0, ev, None)
            .expect("deny decision expected");
        assert_eq!(decision, DecisionKind::Deny);
        assert_eq!(harness.verdict_mismatches, 0);
        assert_eq!(harness.label_mismatches, 0);
        // Only verdict match (1) + rule set match (1) + monotonicity (1); T1/T2/T3 skipped on Deny
        assert_eq!(harness.invariant_checks_total - before, 3);
    }

    #[test]
    fn diff_short_smoke_zero_mismatches() {
        let stats = run_single_seed(17, 100, true).expect("100-step smoke diff");
        assert_eq!(stats.verdict_mismatches, 0);
        assert_eq!(stats.label_mismatches, 0);
        assert!(stats.invariant_checks_total > 0);
    }
}
