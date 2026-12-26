use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use dbox_cli::error::Result;
use dbox_cli::governance::{
    ApprovalIssueOptions, ApprovalRedeemOptions, CliAgentPlane, CliPolicyLayer,
    CompletionPatchStatusOptions,
    CompletionsListOptions, DelegateIssueOptions, GovernanceTarget, KeyCreateOptions,
    PolicyDeleteOptions, PolicyPutOptions, PolicyToggleOptions, PolicyValidateOptions,
    RegistryAgentSetOptions, RegistryApplyOptions, RegistryDeleteOptions,
    RegistryResourceSetOptions, RegistryRoleSetOptions, RegistryRollbackOptions, RoleAssignOptions,
    RolePutOptions, approval_issue, approval_redeem, completion_patch_status, completions_list,
    delegate_issue, format_agent_roles, format_approval_issue, format_approval_redeem,
    format_completion_record, format_completions_list, format_delegate_issue, format_key_create,
    format_key_list, format_key_revoke, format_operation_trace, format_policy_bundle,
    format_policy_delete, format_policy_detail, format_policy_history,
    format_policy_history_version, format_policy_list, format_policy_put, format_policy_validate,
    format_registry_agents, format_registry_delete, format_registry_get, format_registry_put,
    format_registry_resources, format_registry_role_put, format_registry_rollback,
    format_resource_delete, format_resource_group, format_resource_list, format_role_delete,
    format_role_list, format_role_summary, format_verification_bundle, key_create, key_list,
    key_revoke, operation_trace, policy_bundle, policy_delete, policy_get, policy_history,
    policy_history_version, policy_list, policy_put, policy_rollback, policy_toggle,
    policy_validate, registry_agent_delete_with_options, registry_agent_list, registry_agent_set,
    registry_apply, registry_get, registry_resource_delete_with_options, registry_resource_list,
    registry_resource_set, registry_role_delete_with_options, registry_role_list,
    registry_role_set, registry_rollback, resource_delete, resource_get, resource_list,
    resource_put, role_assign, role_delete, role_inspect, role_list, role_put, verification_bundle,
};
use dbox_cli::http_client::UreqHttpClient;
use dbox_cli::lifecycle::{
    RollbackOptions, UpgradeOptions, collect_status, print_doctor, print_status, run_doctor,
    run_open, run_rollback, run_upgrade,
};
use dbox_cli::openhands::{
    DetachOptions, HealthWaitConfig, OpenHandsAttachOptions, OpenHandsInstallOptions,
    print_openhands_install_summary, run_openhands_attach, run_openhands_detach,
    run_openhands_install,
};
use dbox_cli::pack::{PackCommand, dispatch_pack_command};
use dbox_cli::paseo::{
    PaseoInstallOptions, print_paseo_install_summary, run_paseo_detach, run_paseo_install,
};
use dbox_cli::paths::HomeLayout;
use dbox_cli::private_plane::{
    PrivateCloseOptions, PrivateEnterOptions, PrivateRevertOptions, PrivateSealOptions,
    PrivateSweepOptions, format_private_close, format_private_enter, format_private_revert,
    format_private_seal, format_private_status, private_close, private_enter, private_revert,
    private_seal, private_status, private_sweep,
};
use dbox_cli::redactor::{
    format_redactor_status, format_redactor_test, run_redactor_start, run_redactor_status,
    run_redactor_test,
};
use dbox_cli::rsi::{
    DEFAULT_RSI_WORKSPACE, RsiDetachOptions, RsiInitOptions, RsiStatusOptions, format_rsi_detach,
    format_rsi_init, format_rsi_status, run_rsi_detach, run_rsi_init, run_rsi_status,
};
use dbox_cli::state::RsiDirOverrides;
use dbox_cli::sys::RealCommandRunner;

#[derive(Debug, Parser)]
#[command(
    name = "grimsel",
    version,
    about = "Unified installer and lifecycle CLI for Grimsel (OpenHands and Paseo)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Install & start turnkey Grimsel + OpenHands stack, or attach/detach existing OpenHands
    Openhands(OpenHandsCommand),

    /// Pair Grimsel + Grimsel Box runtime with Paseo, or detach
    Paseo(PaseoCommand),

    /// Initialize, inspect, or detach InferRSI security gateway workflows
    Rsi(RsiCommand),

    /// Browse, initialize, verify, apply, export, and detach Grimsel Policy Packs
    Pack(PackCommand),

    /// Show health and integration status of Grimsel, OpenHands, and Paseo
    Status {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Run diagnostics on Docker, isolation readiness, ports, Grimsel, runtime manifest, and Paseo
    Doctor {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Print and open the Grimsel Web Console URL
    Open {
        /// Print URL without launching a browser
        #[arg(long)]
        no_open: bool,
    },

    /// Manifest-driven upgrade with automatic state snapshot for rollback
    Upgrade {
        /// External release-manifest.json path
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Target release version tag override (e.g. 0.2.0)
        #[arg(long)]
        version: Option<String>,
        /// Optional local Grimsel Box runtime bundle (.tar.gz or directory)
        #[arg(long)]
        runtime_bundle: Option<PathBuf>,
        /// Use local `:local` image tags instead of ghcr.io/liusmycroft/*
        #[arg(long)]
        local: bool,
        /// Apply generation-checked migration for outdated stock starter registry/policies
        #[arg(long)]
        upgrade_starter_pack: bool,
        /// Preview upgrade and capture snapshot without restarting stacks
        #[arg(long)]
        dry_run: bool,
    },

    /// Restore a previous upgrade or OpenHands --in-place snapshot
    Rollback {
        /// Specific backup snapshot ID (defaults to most recent)
        #[arg(long)]
        snapshot: Option<String>,
        /// Preview rollback actions without modifying state or containers
        #[arg(long)]
        dry_run: bool,
    },

    /// Manage unified World Registry (agents, resources, roles, rollback) on the Grimsel PDP
    Registry(RegistryCommand),

    /// Manage scoped Agent Keys on the Grimsel PDP (legacy alias: `token`)
    #[command(visible_alias = "token")]
    Key(KeyCommand),

    /// Issue single-use Release Approvals or redeem declassify/endorse transitions on the Grimsel PDP
    Approval(ApprovalCommand),

    /// Issue chained-HMAC root Delegation Permits on the Grimsel PDP
    Delegate(DelegateCommand),

    /// Inspect governed operations and durable file completion records
    Operation(OperationCommand),

    /// Run or test the built-in read-only auto-review daemon (dbox-redactor)
    Redactor(RedactorCommand),

    /// Manage layered Dogwood policy documents on the Grimsel PDP
    Policy(PolicyCommand),

    /// Manage agent roles and role-to-agent bindings on the Grimsel PDP
    Role(RoleCommand),

    /// Manage dynamic resource groups and tags on the Grimsel PDP
    Resource(ResourceCommand),

    /// Manage Exclusive Private Plane lifecycle and sealed context volumes
    Private(PrivateCommand),
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
struct OpenHandsCommand {
    #[command(subcommand)]
    action: Option<OpenHandsSubcommand>,

    /// OpenHands UI port on 127.0.0.1
    #[arg(long, default_value_t = 3000)]
    port: u16,

    /// Grimsel PDP (`dbox-server`) port on 127.0.0.1
    #[arg(long, default_value_t = 8080)]
    grimsel_port: u16,

    /// Grimsel Web Console Gateway port on 127.0.0.1
    #[arg(long, default_value_t = 8000)]
    gateway_port: u16,

    /// Grimsel Analyzer port on 127.0.0.1
    #[arg(long, default_value_t = 8081)]
    analyzer_port: u16,

    /// External release-manifest.json path
    #[arg(long)]
    manifest: Option<PathBuf>,

    /// Use local `:local` image tags instead of ghcr.io/liusmycroft/*
    #[arg(long)]
    local: bool,

    /// Do not automatically open OpenHands in the default browser
    #[arg(long)]
    no_open: bool,

    /// Materialize stack files without starting containers
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Subcommand)]
enum OpenHandsSubcommand {
    /// Attach Grimsel to an existing OpenHands instance or Kubernetes cluster
    Attach {
        /// Existing OpenHands base URL (e.g. http://127.0.0.1:3000)
        #[arg(long)]
        url: Option<String>,

        /// Container-reachable Grimsel PDP URL injected into Level A Sandbox Specs (e.g. http://dbox-server:8080)
        #[arg(long)]
        sandbox_grimsel_url: Option<String>,

        /// Level C only: perform controlled in-place switch with backup and auto-rollback
        #[arg(long)]
        in_place: bool,

        /// Generate Kubernetes manifests and run `kubectl --dry-run=server` admission verification
        #[arg(long)]
        kubernetes: bool,

        /// Target Kubernetes namespace (used with --kubernetes)
        #[arg(long, default_value = "grimsel")]
        namespace: String,

        /// Grimsel PDP port on 127.0.0.1
        #[arg(long, default_value_t = 8080)]
        grimsel_port: u16,

        /// Grimsel Gateway port on 127.0.0.1
        #[arg(long, default_value_t = 8000)]
        gateway_port: u16,

        /// Grimsel Analyzer port on 127.0.0.1
        #[arg(long, default_value_t = 8081)]
        analyzer_port: u16,

        /// External release-manifest.json path
        #[arg(long)]
        manifest: Option<PathBuf>,

        /// Use local `:local` image tags
        #[arg(long)]
        local: bool,

        /// Preview without mutating containers or remote APIs
        #[arg(long)]
        dry_run: bool,
    },

    /// Losslessly remove Grimsel-owned OpenHands artifacts (keeps user data intact)
    Detach {
        /// Also remove shared Grimsel control plane when no other host integration remains attached
        #[arg(long)]
        remove_grimsel: bool,

        /// Preview detach actions without modifying files or containers
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
struct PaseoCommand {
    #[command(subcommand)]
    action: Option<PaseoSubcommand>,

    /// Existing Grimsel PDP URL (defaults to reusing or starting local Grimsel)
    #[arg(long, alias = "url", alias = "server-url", alias = "pdp")]
    grimsel_url: Option<String>,

    /// Admin Key for an existing external Grimsel server (used with --grimsel-url; falls back to GRIMSEL_ADMIN_KEY)
    #[arg(long = "admin-key", visible_alias = "key")]
    admin_key: Option<String>,

    /// Local Grimsel PDP port if starting Grimsel
    #[arg(long, default_value_t = 8080)]
    grimsel_port: u16,

    /// Local Grimsel Gateway port if starting Grimsel
    #[arg(long, default_value_t = 8000)]
    gateway_port: u16,

    /// Local Grimsel Analyzer port if starting Grimsel
    #[arg(long, default_value_t = 8081)]
    analyzer_port: u16,

    /// Local Grimsel Box runtime bundle (.tar.gz archive or unpacked directory)
    #[arg(long)]
    runtime_bundle: Option<PathBuf>,

    /// Local Paseo plugin directory or archive path
    #[arg(long)]
    plugin_source: Option<PathBuf>,

    /// External release-manifest.json path
    #[arg(long)]
    manifest: Option<PathBuf>,

    /// Use local `:local` image tags if starting Grimsel
    #[arg(long)]
    local: bool,

    /// Preview without installing runtime, writing pairing file, or calling Paseo CLI
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Subcommand)]
enum PaseoSubcommand {
    /// Losslessly remove Grimsel-owned Paseo plugin, pairing file, and runtime bundle
    Detach {
        /// Also remove shared Grimsel control plane when no other host integration remains attached
        #[arg(long)]
        remove_grimsel: bool,

        /// Preview detach actions without modifying files or containers
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Args)]
struct RsiCommand {
    #[command(subcommand)]
    action: RsiSubcommand,
}

#[derive(Debug, Args)]
struct RsiInitArgs {
    /// Target InferRSI workspace / group identifier
    #[arg(
        long,
        visible_alias = "group",
        alias = "workspace-id",
        alias = "group-id",
        default_value = DEFAULT_RSI_WORKSPACE
    )]
    workspace: String,

    /// Grimsel PDP base URL (defaults to GRIMSEL_URL, GRIMSEL_PDP_URL, state.json, or http://127.0.0.1:8080)
    #[arg(
        long = "pdp-url",
        alias = "url",
        alias = "server-url",
        alias = "grimsel-url",
        alias = "pdp"
    )]
    pdp_url: Option<String>,

    /// Grimsel Admin Key (defaults to GRIMSEL_ADMIN_KEY, DBOX_ADMIN_TOKEN, or local credentials)
    #[arg(long = "admin-key", alias = "key", alias = "token")]
    admin_key: Option<String>,

    /// Output directory for rendered templates and rsi.env (defaults to $GRIMSEL_HOME/rsi/<workspace>)
    #[arg(long)]
    output_dir: Option<PathBuf>,

    /// Custom POSIX directory for the mutable target repository
    #[arg(long)]
    target_dir: Option<String>,

    /// Custom POSIX directory for untrusted candidate artifacts
    #[arg(long)]
    candidates_dir: Option<String>,

    /// Custom POSIX directory for the frozen evaluation harness
    #[arg(long)]
    harness_dir: Option<String>,

    /// Custom POSIX directory for curated optimization knowledge
    #[arg(long)]
    knowledge_dir: Option<String>,

    /// Custom POSIX directory for promoted delivery artifacts
    #[arg(long)]
    delivery_dir: Option<String>,

    /// Custom POSIX directory for private credentials and weights
    #[arg(long)]
    private_dir: Option<String>,

    /// Lifetime in seconds for minted RSI role Agent Keys (default: 86400)
    #[arg(long = "ttl-secs", visible_alias = "ttl")]
    ttl_secs: Option<u64>,

    /// Optional explicit path to grimsel-analyzer binary for formal preflight
    #[arg(long)]
    analyzer_bin: Option<PathBuf>,

    /// Skip grimsel-analyzer formal validation and perimeter preflight
    #[arg(long)]
    skip_analyzer: bool,

    /// Materialize rendered templates locally without contacting dbox-server or minting keys
    #[arg(long)]
    offline: bool,

    /// Overwrite existing rendered files in the output directory
    #[arg(long)]
    force: bool,

    /// Replace the server's entire Global Registry and disable conflicting stock guardrails instead of merging additively
    #[arg(long)]
    replace_model: bool,

    /// Emit machine-readable JSON output
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum RsiSubcommand {
    /// Render InferRSI templates, run formal preflight, apply policies, and mint scoped Agent Keys
    Init(Box<RsiInitArgs>),

    /// Inspect local InferRSI files, 0600 env permissions, and live PDP health and key status
    Status {
        /// Target InferRSI workspace identifier (defaults to configured workspace or "default")
        #[arg(
            long,
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace: Option<String>,

        /// Grimsel PDP base URL override
        #[arg(
            long = "pdp-url",
            alias = "url",
            alias = "server-url",
            alias = "grimsel-url",
            alias = "pdp"
        )]
        pdp_url: Option<String>,

        /// Grimsel Admin Key override for querying live key status
        #[arg(long = "admin-key", alias = "key", alias = "token")]
        admin_key: Option<String>,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Revoke recorded InferRSI Agent Keys, clean managed files, and clear workspace state
    Detach {
        /// Target InferRSI workspace identifier (defaults to configured workspace or "default")
        #[arg(
            long,
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace: Option<String>,

        /// Grimsel PDP base URL override
        #[arg(
            long = "pdp-url",
            alias = "url",
            alias = "server-url",
            alias = "grimsel-url",
            alias = "pdp"
        )]
        pdp_url: Option<String>,

        /// Grimsel Admin Key override for key revocation
        #[arg(long = "admin-key", alias = "key", alias = "token")]
        admin_key: Option<String>,

        /// Keep generated template and env files in the output directory
        #[arg(long)]
        keep_files: bool,

        /// Skip revoking recorded Agent Keys on dbox-server
        #[arg(long)]
        skip_revoke: bool,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args, Clone)]
struct GovernanceTargetArgs {
    /// Grimsel PDP base URL (falls back to GRIMSEL_SERVER_URL, GRIMSEL_PDP_URL, DBOX_PDP_URL, state.json, or http://127.0.0.1:8080)
    #[arg(
        long,
        alias = "server-url",
        alias = "pdp",
        alias = "grimsel-url",
        global = true
    )]
    url: Option<String>,

    /// Bearer Admin or Agent Key (falls back to GRIMSEL_ADMIN_KEY / GRIMSEL_AGENT_KEY or local credentials)
    #[arg(
        long = "key",
        visible_alias = "token",
        alias = "admin-key",
        global = true
    )]
    token: Option<String>,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Debug, Args)]
struct PolicyCommand {
    #[command(flatten)]
    target: GovernanceTargetArgs,

    #[command(subcommand)]
    action: PolicySubcommand,
}

#[derive(Debug, Subcommand)]
enum PolicySubcommand {
    /// List all stored policy documents
    List,

    /// Fetch a single policy document including source and compiled rules
    Get {
        /// Policy document identifier
        doc_id: String,
    },

    /// Create or update a layered policy document from a .dw file
    Put {
        /// Policy document identifier
        doc_id: String,

        /// Path to the Dogwood (.dw) policy source file
        #[arg(long)]
        file: PathBuf,

        /// Policy layer for deterministic compilation order
        #[arg(long, value_enum, default_value_t = CliPolicyLayer::Global)]
        layer: CliPolicyLayer,

        /// Ordering priority within the layer (ascending)
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        priority: i32,

        /// Optional human-readable description
        #[arg(long)]
        description: Option<String>,

        /// Store the document in disabled state
        #[arg(long)]
        disabled: bool,

        /// Associated role IDs (repeatable)
        #[arg(long = "role")]
        roles: Vec<String>,

        /// Associated workspace/group IDs (repeatable)
        #[arg(long = "workspace")]
        workspaces: Vec<String>,

        /// Associated resource tags (repeatable)
        #[arg(long = "resource-tag")]
        resource_tags: Vec<String>,

        /// Optimistic concurrency guard matching the current policy generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier recorded in policy history
        #[arg(long)]
        author: Option<String>,

        /// Change comment recorded in policy history
        #[arg(long)]
        comment: Option<String>,
    },

    /// Enable an existing policy document
    Enable {
        /// Policy document identifier
        doc_id: String,

        /// Optimistic concurrency guard matching the current policy generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier recorded in policy history
        #[arg(long)]
        author: Option<String>,

        /// Change comment recorded in policy history
        #[arg(long)]
        comment: Option<String>,
    },

    /// Disable an existing policy document
    Disable {
        /// Policy document identifier
        doc_id: String,

        /// Optimistic concurrency guard matching the current policy generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier recorded in policy history
        #[arg(long)]
        author: Option<String>,

        /// Change comment recorded in policy history
        #[arg(long)]
        comment: Option<String>,
    },

    /// Delete a policy document
    Delete {
        /// Policy document identifier
        doc_id: String,

        /// Optimistic concurrency guard matching the current policy generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier recorded in policy history
        #[arg(long)]
        author: Option<String>,

        /// Change comment recorded in policy history
        #[arg(long)]
        comment: Option<String>,
    },

    /// Dry-run validate a candidate policy document against the full assembled bundle
    Validate {
        /// Candidate policy document identifier
        doc_id: String,

        /// Path to the Dogwood (.dw) policy source file (required unless --delete is set)
        #[arg(long, required_unless_present = "delete", conflicts_with = "delete")]
        file: Option<PathBuf>,

        /// Candidate policy layer
        #[arg(long, value_enum, default_value_t = CliPolicyLayer::Global)]
        layer: CliPolicyLayer,

        /// Candidate ordering priority within the layer
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        priority: i32,

        /// Validate the document as disabled
        #[arg(long)]
        disabled: bool,

        /// Associated role IDs (repeatable, checked for bindings drift warnings)
        #[arg(long = "role")]
        roles: Vec<String>,

        /// Associated workspace/group IDs (repeatable, checked for bindings drift warnings)
        #[arg(long = "workspace")]
        workspaces: Vec<String>,

        /// Associated resource tags (repeatable, checked for bindings drift warnings)
        #[arg(long = "resource-tag")]
        resource_tags: Vec<String>,

        /// Validate removing the document from the active bundle instead of upserting it
        #[arg(long)]
        delete: bool,

        /// Run shadow replay diff against retained audit events
        #[arg(long)]
        replay_diff: bool,

        /// Optional workspace scope filter for replay diff
        #[arg(
            long = "workspace-filter",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        group: Option<String>,

        /// Optional maximum number of replay diff samples to return
        #[arg(long)]
        max_samples: Option<usize>,
    },

    /// Display the compiled active policy bundle served by the PDP
    Bundle {
        /// Fetch the complete Security Model Verification Bundle (/v1/verification/bundle)
        #[arg(long)]
        verification: bool,
    },

    /// List archived policy/bundle generations or inspect a specific generation (`GET /v1/policies/history`)
    History {
        /// Optional generation number to inspect full archived policy source
        #[arg(long)]
        generation: Option<u64>,
    },

    /// Roll back policies (and paired Security Model Bundle) to a prior generation (`POST /v1/policies/rollback`)
    Rollback {
        /// Historical generation number to restore
        #[arg(long = "to", visible_alias = "target-generation")]
        target_generation: u64,

        /// Optimistic concurrency guard matching active generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier recorded in bundle history
        #[arg(long)]
        author: Option<String>,

        /// Rollback comment recorded in bundle history
        #[arg(long)]
        comment: Option<String>,
    },
}

#[derive(Debug, Args)]
struct RoleCommand {
    #[command(flatten)]
    target: GovernanceTargetArgs,

    #[command(subcommand)]
    action: RoleSubcommand,
}

#[derive(Debug, Subcommand)]
enum RoleSubcommand {
    /// List defined roles and agent role bindings
    List,

    /// Create or update a role definition
    Put {
        /// Role identifier
        role_id: String,

        /// Human-readable description
        #[arg(long)]
        description: Option<String>,

        /// Parent role IDs for acyclic inheritance (repeatable)
        #[arg(long = "parent")]
        parents: Vec<String>,
    },

    /// Delete a role and detach it from child roles and agent bindings
    Delete {
        /// Role identifier
        role_id: String,
    },

    /// Assign or clear role bindings for an agent (globally or within a workspace group)
    Assign {
        /// Agent identifier
        agent_id: String,

        /// Role IDs to bind (repeatable)
        #[arg(long = "role")]
        roles: Vec<String>,

        /// Optional workspace scope (omit for global binding)
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        group: Option<String>,

        /// Clear existing role bindings for the specified scope
        #[arg(long)]
        clear: bool,
    },

    /// Inspect global and workspace-scoped roles bound to an agent
    Inspect {
        /// Agent identifier
        agent_id: String,
    },
}

#[derive(Debug, Args)]
struct ResourceCommand {
    #[command(flatten)]
    target: GovernanceTargetArgs,

    #[command(subcommand)]
    action: ResourceSubcommand,
}

#[derive(Debug, Subcommand)]
enum ResourceSubcommand {
    /// List dynamic resource groups
    List,

    /// Fetch a single dynamic resource group definition
    Get {
        /// Resource group identifier
        group_id: String,
    },

    /// Create or update a dynamic resource group from a JSON or TOML file
    Put {
        /// Resource group identifier
        group_id: String,

        /// Path to a JSON or TOML resource group specification file
        #[arg(long)]
        file: PathBuf,
    },

    /// Delete a dynamic resource group
    Delete {
        /// Resource group identifier
        group_id: String,
    },
}

#[derive(Debug, Args)]
struct RegistryCommand {
    #[command(flatten)]
    target: GovernanceTargetArgs,

    #[command(subcommand)]
    action: RegistrySubcommand,
}

#[derive(Debug, Subcommand)]
enum RegistrySubcommand {
    /// Fetch the active unified World Registry snapshot
    Get {
        /// Output raw registry.toml without summary header
        #[arg(long)]
        toml: bool,
    },

    /// Apply a complete registry.toml (or JSON) snapshot atomically
    Apply {
        /// Path to registry.toml or JSON registry specification
        #[arg(long)]
        file: PathBuf,

        /// Optimistic concurrency guard matching active generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier recorded in bundle history
        #[arg(long)]
        author: Option<String>,

        /// Change comment recorded in bundle history
        #[arg(long)]
        comment: Option<String>,
    },

    /// Manage [[agents]] declarations in the World Registry
    Agent(RegistryAgentCommand),

    /// Manage [[resources]] declarations in the World Registry
    Resource(RegistryResourceCommand),

    /// Manage [roles] hierarchy declarations in the World Registry
    Role(RegistryRoleCommand),

    /// List archived Security Model Bundle generations (`GET /v1/policies/history`)
    History {
        /// Optional generation number to inspect full archived policy source
        #[arg(long)]
        generation: Option<u64>,
    },

    /// Roll back the Security Model Bundle (Registry + Policies) to a prior generation
    Rollback {
        /// Historical generation number to restore
        #[arg(long = "to", visible_alias = "target-generation")]
        target_generation: u64,

        /// Optimistic concurrency guard matching active generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier recorded in bundle history
        #[arg(long)]
        author: Option<String>,

        /// Rollback comment recorded in bundle history
        #[arg(long)]
        comment: Option<String>,
    },

    /// Fetch the immutable Security Model Verification Bundle (/v1/verification/bundle)
    Bundle,
}

#[derive(Debug, Args)]
struct RegistryAgentCommand {
    #[command(subcommand)]
    action: RegistryAgentSubcommand,
}

#[derive(Debug, Args)]
struct RegistryAgentSetArgs {
    /// Agent principal identifier
    id: String,

    /// Optional JSON or TOML file defining the agent entry
    #[arg(long)]
    file: Option<PathBuf>,

    /// Optional human-readable description
    #[arg(long, conflicts_with = "file")]
    description: Option<String>,

    /// Direct role bindings (repeatable)
    #[arg(long = "role", conflicts_with = "file")]
    roles: Vec<String>,

    /// Single workspace scope for direct roles
    #[arg(long, conflicts_with = "file")]
    workspace: Option<String>,

    /// Multi-workspace role binding formatted as `<workspace>=<role1[,role2,...]>` (repeatable)
    #[arg(long = "workspace-role", conflicts_with = "file")]
    workspace_roles: Vec<String>,

    /// Peer endpoint host[:port] (repeatable)
    #[arg(long = "endpoint", conflicts_with = "file")]
    endpoints: Vec<String>,

    /// Require a Delegation Permit for workload actions by this agent
    #[arg(long, conflicts_with = "file")]
    require_delegation: bool,

    /// Explicit dual-plane classification (`public` or `private`)
    #[arg(long, value_enum, conflicts_with = "file")]
    plane: Option<CliAgentPlane>,

    /// Explicit outbound egress capability (`true` or `false`)
    #[arg(
        long,
        action = clap::ArgAction::Set,
        value_name = "BOOL",
        conflicts_with = "file"
    )]
    external_egress: Option<bool>,

    /// Optimistic concurrency guard matching active generation
    #[arg(long)]
    expected_generation: Option<u64>,

    /// Operator identifier
    #[arg(long)]
    author: Option<String>,

    /// Change comment
    #[arg(long)]
    comment: Option<String>,
}

#[derive(Debug, Subcommand)]
enum RegistryAgentSubcommand {
    /// List registered agents in [[agents]]
    List,

    /// Create or update an agent entry in [[agents]]
    Set(Box<RegistryAgentSetArgs>),

    /// Delete an agent entry from [[agents]]
    Delete {
        /// Agent principal identifier
        id: String,

        /// Optimistic concurrency guard matching active generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier
        #[arg(long)]
        author: Option<String>,

        /// Change comment
        #[arg(long)]
        comment: Option<String>,
    },
}

#[derive(Debug, Args)]
struct RegistryResourceCommand {
    #[command(subcommand)]
    action: RegistryResourceSubcommand,
}

#[derive(Debug, Args)]
struct RegistryResourceSetArgs {
    /// Resource identifier
    id: String,

    /// Optional JSON or TOML file defining the resource entry
    #[arg(long)]
    file: Option<PathBuf>,

    /// Optional human-readable description
    #[arg(long, conflicts_with = "file")]
    description: Option<String>,

    /// Store the resource in disabled state
    #[arg(long, conflicts_with = "file")]
    disabled: bool,

    /// Shorthand matchers (fs:, net:, http:, mcp:, channel:; repeatable)
    #[arg(long = "match", conflicts_with = "file")]
    matchers: Vec<String>,

    /// Namespaced tags (secret:*, meta:*, untrusted:*, res:*; repeatable)
    #[arg(long = "tag", conflicts_with = "file")]
    tags: Vec<String>,

    /// Mark HTTP/network resource as a shared external store
    #[arg(long, conflicts_with = "file")]
    shared: bool,

    /// Override HTTP write methods for shared stores (repeatable)
    #[arg(long = "write-method", conflicts_with = "file")]
    write_methods: Vec<String>,

    /// Override HTTP read methods for shared stores (repeatable)
    #[arg(long = "read-method", conflicts_with = "file")]
    read_methods: Vec<String>,

    /// Closed enum values for channel:* resources (repeatable)
    #[arg(long = "enum-value", conflicts_with = "file")]
    enum_values: Vec<String>,

    /// Optional maximum enum cardinality for channel:* resources
    #[arg(long, conflicts_with = "file")]
    max_enum_size: Option<u32>,

    /// Cumulative confidentiality release budget in bits per (agent, epoch, channel)
    #[arg(long, conflicts_with = "file")]
    max_bits: Option<f64>,

    /// Mark this resource as exclusively accessible by Private principals in PrivateActive mode
    #[arg(long, conflicts_with = "file")]
    exclusive_private: bool,

    /// Mark an exclusive_private absolute fs:/.../** resource as a wipeable session volume
    #[arg(long, conflicts_with = "file")]
    private_wipeable: bool,

    /// Mark an http:/net:/mcp: resource as dedicated to the Private plane
    #[arg(long, conflicts_with = "file")]
    private_endpoint: bool,

    /// Workspace scope binding(s) for exclusive/private resources (repeatable)
    #[arg(long = "workspace", conflicts_with = "file")]
    workspaces: Vec<String>,

    /// Optimistic concurrency guard matching active generation
    #[arg(long)]
    expected_generation: Option<u64>,

    /// Operator identifier
    #[arg(long)]
    author: Option<String>,

    /// Change comment
    #[arg(long)]
    comment: Option<String>,
}

#[derive(Debug, Subcommand)]
enum RegistryResourceSubcommand {
    /// List registered resources in [[resources]]
    List,

    /// Create or update a resource entry in [[resources]]
    Set(Box<RegistryResourceSetArgs>),

    /// Delete a resource entry from [[resources]]
    Delete {
        /// Resource identifier
        id: String,

        /// Optimistic concurrency guard matching active generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier
        #[arg(long)]
        author: Option<String>,

        /// Change comment
        #[arg(long)]
        comment: Option<String>,
    },
}

#[derive(Debug, Args)]
struct RegistryRoleCommand {
    #[command(subcommand)]
    action: RegistryRoleSubcommand,
}

#[derive(Debug, Subcommand)]
enum RegistryRoleSubcommand {
    /// List role hierarchy definitions
    List,

    /// Create or update a role inheritance entry in [roles]
    Set {
        /// Role identifier
        id: String,

        /// Parent role IDs for acyclic inheritance (repeatable)
        #[arg(long = "parent")]
        parents: Vec<String>,

        /// Optional human-readable description
        #[arg(long)]
        description: Option<String>,

        /// Optimistic concurrency guard matching active generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier
        #[arg(long)]
        author: Option<String>,

        /// Change comment
        #[arg(long)]
        comment: Option<String>,
    },

    /// Delete a role from [roles]
    Delete {
        /// Role identifier
        id: String,

        /// Optimistic concurrency guard matching active generation
        #[arg(long)]
        expected_generation: Option<u64>,

        /// Operator identifier
        #[arg(long)]
        author: Option<String>,

        /// Change comment
        #[arg(long)]
        comment: Option<String>,
    },
}

#[derive(Debug, Args)]
struct KeyCommand {
    #[command(flatten)]
    target: GovernanceTargetArgs,

    #[command(subcommand)]
    action: KeySubcommand,
}

#[derive(Debug, Subcommand)]
enum KeySubcommand {
    /// List dynamically issued Agent Keys
    List,

    /// Issue a new scoped Agent Key (`POST /v1/keys`)
    Create {
        /// Bound agent principal ID
        #[arg(long = "agent-id", visible_alias = "agent")]
        agent_id: String,

        /// Bound workspace scope ID
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id",
            default_value = "default"
        )]
        workspace_id: String,

        /// Optional role IDs narrowing this key's allowed role set (repeatable)
        #[arg(long = "role")]
        roles: Vec<String>,

        /// Require a valid Delegation Permit on workload requests using this key
        #[arg(long)]
        require_delegation: bool,

        /// Optional key lifetime in seconds
        #[arg(long = "ttl-secs", visible_alias = "ttl")]
        ttl_secs: Option<u64>,

        /// Optional operator note
        #[arg(long)]
        note: Option<String>,
    },

    /// Revoke an active Agent Key (`DELETE /v1/keys/{key_id}`)
    Revoke {
        /// Key identifier (e.g. key_<hex>)
        key_id: String,
    },
}

#[derive(Debug, Args)]
struct ApprovalCommand {
    #[command(flatten)]
    target: GovernanceTargetArgs,

    #[command(subcommand)]
    action: ApprovalSubcommand,
}

#[derive(Debug, Subcommand)]
enum ApprovalSubcommand {
    /// Issue a single-use Release Approval (`POST /v1/approvals`)
    Issue {
        /// Target object identifier or typed object reference (e.g. inode:1:42:0 or path:/workspace/outbox/a.txt)
        #[arg(long = "object-id", visible_alias = "object-ref")]
        object_id: String,

        /// Lowercase hex SHA-256 digest of the approved object content
        #[arg(long = "sha256", visible_alias = "content-sha256")]
        content_sha256: String,

        /// Optional transition action (`taint:declassify` or `taint:endorse`)
        #[arg(long)]
        action: Option<String>,

        /// Optional workspace scope bound into the approval
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace_id: Option<String>,

        /// Optional object version bound into the approval
        #[arg(long)]
        object_version: Option<u64>,

        /// Optional expected source confidentiality labels (repeatable)
        #[arg(long = "from-conf")]
        from_conf: Vec<String>,

        /// Optional expected source integrity defect labels (repeatable)
        #[arg(long = "from-integ")]
        from_integ: Vec<String>,

        /// Target confidentiality labels after transition (repeatable; omit to clear)
        #[arg(long = "to-conf")]
        to_conf: Vec<String>,

        /// Target integrity defect labels after transition (repeatable; omit to clear)
        #[arg(long = "to-integ")]
        to_integ: Vec<String>,

        /// Approval time-to-live in seconds
        #[arg(long = "ttl-secs", visible_alias = "ttl", default_value_t = 300)]
        ttl_secs: u64,

        /// Optional agent identifier authorized to redeem the approval
        #[arg(long)]
        requester: Option<String>,
    },

    /// Redeem a Release Approval (or direct reviewer role) via `POST /v1/taint/declassify` or `POST /v1/taint/endorse`
    Redeem {
        /// Target object identifier or typed object reference (e.g. inode:1:42:0 or path:/workspace/outbox/a.txt)
        #[arg(long = "object-id", visible_alias = "object-ref")]
        object_id: String,

        /// Lowercase hex SHA-256 digest of the exact reviewed object content
        #[arg(long = "sha256", visible_alias = "content-sha256")]
        content_sha256: String,

        /// Transition action (`taint:declassify` or `taint:endorse`)
        #[arg(long, default_value = "taint:declassify")]
        action: String,

        /// Optional workspace scope evaluated by the internal PDP
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace_id: Option<String>,

        /// Optional optimistic concurrency check on object_version
        #[arg(long)]
        object_version: Option<u64>,

        /// Expected current confidentiality labels (declassify; repeatable)
        #[arg(long = "from-conf")]
        from_conf: Vec<String>,

        /// Expected current integrity defect labels (declassify; repeatable)
        #[arg(long = "from-integ")]
        from_integ: Vec<String>,

        /// Target confidentiality labels after transition (declassify; repeatable)
        #[arg(long = "to-conf")]
        to_conf: Vec<String>,

        /// Target integrity defect labels after transition (declassify; repeatable)
        #[arg(long = "to-integ")]
        to_integ: Vec<String>,

        /// Integrity defect tags to remove (endorse; repeatable)
        #[arg(long = "remove-defect")]
        remove_defects: Vec<String>,

        /// Requesting/producing agent ID (must match the Release Approval requester)
        #[arg(long)]
        requester: String,

        /// Human-readable audit justification
        #[arg(
            long,
            default_value = "manual release approval redeemed via grimsel CLI"
        )]
        reason: String,

        /// Single-use signed Release Approval token
        #[arg(
            long = "approval",
            visible_alias = "release-approval",
            alias = "approval-token"
        )]
        release_approval: Option<String>,

        /// Optional chained-HMAC Delegation Permit for non-ambient principals
        #[arg(long = "delegation-permit", visible_alias = "delegation")]
        delegation_permit: Option<String>,
    },
}

#[derive(Debug, Args)]
struct DelegateCommand {
    #[command(flatten)]
    target: GovernanceTargetArgs,

    #[command(subcommand)]
    action: DelegateSubcommand,
}

#[derive(Debug, Subcommand)]
enum DelegateSubcommand {
    /// Issue a root chained-HMAC Delegation Permit (`POST /v1/delegate/root`)
    Issue {
        /// Original initiating subject (user or root agent)
        #[arg(long)]
        origin: String,

        /// Optional workspace scope of origin for upstream non-temporal re-evaluation
        #[arg(long = "origin-workspace", visible_alias = "origin-group")]
        origin_group: Option<String>,

        /// Task identifier binding the delegation chain lifecycle
        #[arg(long = "task-id", visible_alias = "task")]
        task_id: String,

        /// First-hop delegate agent ID
        #[arg(long = "to-agent", visible_alias = "agent")]
        to_agent: String,

        /// First-hop delegate workspace scope
        #[arg(
            long = "to-workspace",
            visible_alias = "workspace",
            alias = "to-group",
            alias = "group",
            default_value = "default"
        )]
        to_group: String,

        /// Scope expressions granted to the first hop (repeatable, e.g. `fs:read:path=~/proj/**`)
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,

        /// Maximum delegation chain depth (>= 1)
        #[arg(long, default_value_t = 2)]
        max_hops: u8,

        /// Maximum child derivations per parent signature
        #[arg(long, default_value_t = 4)]
        max_fanout: u32,

        /// Maximum total derived permits across the task
        #[arg(long, default_value_t = 16)]
        max_total: u32,

        /// Root permit time-to-live in seconds
        #[arg(long = "ttl-secs", visible_alias = "ttl", default_value_t = 600)]
        ttl_secs: u64,

        /// Allow the first-hop agent to derive downstream permits
        #[arg(long)]
        redelegate: bool,

        /// Allow downstream delegation across workspace boundaries
        #[arg(long = "cross-workspace", visible_alias = "cross-group")]
        cross_group_allowed: bool,

        /// Confidentiality tag patterns the origin is cleared to access (repeatable)
        #[arg(long = "clearance")]
        clearance: Vec<String>,
    },
}

#[derive(Debug, Args)]
struct OperationCommand {
    #[command(flatten)]
    target: GovernanceTargetArgs,

    #[command(subcommand)]
    action: OperationSubcommand,
}

#[derive(Debug, Subcommand)]
enum OperationSubcommand {
    /// List persisted file completion records (`GET /v1/operations/completions`)
    Completions {
        /// Optional workspace scope filter
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace_id: Option<String>,

        /// Return only completions with completion_id > since_id
        #[arg(long)]
        since_id: Option<u64>,

        /// Optional review status filter (Pending, Ready, Scanning, Approved, Rejected, Superseded, Error)
        #[arg(long)]
        status: Option<String>,

        /// Maximum number of completion records to return
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Update review status for a file completion record (`PATCH /v1/operations/completions/{id}/status`)
    SetStatus {
        /// File completion record ID
        completion_id: u64,

        /// Target review status (Scanning, Rejected, Error)
        #[arg(long)]
        status: String,

        /// Optional review reason
        #[arg(long)]
        reason: Option<String>,

        /// Optional optimistic concurrency check on object_version
        #[arg(long)]
        object_version: Option<u64>,

        /// Optional optimistic concurrency check on content_sha256
        #[arg(long = "sha256", visible_alias = "content-sha256")]
        content_sha256: Option<String>,
    },

    /// Inspect unified trace for a request ID (`GET /v1/operations/{request_id}`)
    Trace {
        /// Correlated request identifier
        request_id: String,
    },
}

#[derive(Debug, Args)]
struct RedactorCommand {
    #[command(subcommand)]
    action: RedactorSubcommand,
}

#[derive(Debug, Subcommand)]
enum RedactorSubcommand {
    /// Start the continuous backfill + SSE auto-review daemon
    Start {
        /// Path to redactor.toml configuration file (defaults to $GRIMSEL_HOME/config/redactor.toml or redactor.example.toml)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional override for dbox-server base URL (takes precedence over GRIMSEL_SERVER_URL / GRIMSEL_PDP_URL and config.server.url)
        #[arg(
            long = "server-url",
            alias = "url",
            alias = "pdp",
            alias = "grimsel-url"
        )]
        server_url: Option<String>,
    },

    /// Dry-run the configured filter pipeline against a local file without contacting dbox-server
    Test {
        /// Path to redactor.toml configuration file (defaults to $GRIMSEL_HOME/config/redactor.toml or redactor.example.toml)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Path to the local file to inspect
        #[arg(long)]
        file: PathBuf,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Display durable cursor state and check authenticated connectivity to dbox-server
    Status {
        /// Path to redactor.toml configuration file (defaults to $GRIMSEL_HOME/config/redactor.toml or redactor.example.toml)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Optional override for dbox-server base URL (takes precedence over GRIMSEL_SERVER_URL / GRIMSEL_PDP_URL and config.server.url)
        #[arg(
            long = "server-url",
            alias = "url",
            alias = "pdp",
            alias = "grimsel-url"
        )]
        server_url: Option<String>,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct PrivateCommand {
    #[command(flatten)]
    target: GovernanceTargetArgs,

    #[command(subcommand)]
    action: PrivateSubcommand,
}

#[derive(Debug, Subcommand)]
enum PrivateSubcommand {
    /// Query Exclusive Private Plane status for a workspace
    Status {
        /// Target workspace identifier
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace: String,
    },

    /// Suspend external agents and enter PrivateActive mode (Admin Key only)
    Enter {
        /// Target workspace identifier
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace: String,

        /// Optional session identifier to create or resume
        #[arg(long)]
        session_id: Option<String>,

        /// Optional absolute host path to bind (and restore historical seal into at mode 0700)
        #[arg(long = "work-dir")]
        work_dir: Option<String>,

        /// Optional suspend confirmation barrier timeout in milliseconds (100..=60000)
        #[arg(long)]
        suspend_timeout_ms: Option<u64>,

        /// Hide exact remaining entry counts in wipe error responses
        #[arg(long)]
        strict: bool,
    },

    /// Locally encrypt a private working directory and submit it to /private/seal
    Seal {
        /// Target workspace identifier
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace: String,

        /// Active private session identifier
        #[arg(long)]
        session_id: String,

        /// Absolute private working directory to seal
        #[arg(long = "work-dir")]
        work_dir: String,

        /// Optional strictly monotonic seal sequence number (defaults to latest + 1)
        #[arg(long)]
        seal_seq: Option<u64>,
    },

    /// Optionally seal, wipe locally, and revert a workspace to PublicActive (Admin Key only)
    Revert {
        /// Target workspace identifier
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace: String,

        /// Active private session identifier
        #[arg(long)]
        session_id: String,

        /// Optional absolute private working directory to seal and wipe before reverting
        #[arg(long = "work-dir")]
        work_dir: Option<String>,

        /// Skip sealing before reverting (or wiping when --local-wipe is set)
        #[arg(long)]
        no_seal: bool,

        /// Perform local directory wipe after /private/seal and registry validation (remote deployments only)
        #[arg(long = "local-wipe", requires = "work_dir")]
        local_wipe: bool,
    },

    /// Verify and sweep a private working directory (Admin Key only)
    Sweep {
        /// Target workspace identifier
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace: String,

        /// Optional absolute private working directory to sweep and verify empty
        #[arg(long = "work-dir")]
        work_dir: Option<String>,

        /// Perform local directory wipe after registry and status validation (remote deployments only)
        #[arg(long = "local-wipe", requires = "work_dir")]
        local_wipe: bool,
    },

    /// Close a private session and zeroize its in-memory session key (Admin Key only)
    Close {
        /// Target workspace identifier
        #[arg(
            long = "workspace",
            visible_alias = "group",
            alias = "workspace-id",
            alias = "group-id"
        )]
        workspace: String,

        /// Session identifier to close
        #[arg(long)]
        session_id: String,

        /// Force-wipe any server-bound volume before closing
        #[arg(long)]
        force_wipe: bool,
    },
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let layout = HomeLayout::resolve()?;
    let runner = RealCommandRunner;
    let client = UreqHttpClient::new();

    match cli.command {
        Commands::Openhands(cmd) => match cmd.action {
            None => {
                let report = run_openhands_install(
                    &layout,
                    &runner,
                    &client,
                    &OpenHandsInstallOptions {
                        port: cmd.port,
                        grimsel_port: cmd.grimsel_port,
                        gateway_port: cmd.gateway_port,
                        analyzer_port: cmd.analyzer_port,
                        manifest: cmd.manifest,
                        local: cmd.local,
                        no_open: cmd.no_open,
                        dry_run: cmd.dry_run,
                        health_wait: HealthWaitConfig::default(),
                    },
                )?;
                print_openhands_install_summary(&report);
            }
            Some(OpenHandsSubcommand::Attach {
                url,
                sandbox_grimsel_url,
                in_place,
                kubernetes,
                namespace,
                grimsel_port,
                gateway_port,
                analyzer_port,
                manifest,
                local,
                dry_run,
            }) => {
                let report = run_openhands_attach(
                    &layout,
                    &runner,
                    &client,
                    &OpenHandsAttachOptions {
                        url,
                        sandbox_grimsel_url,
                        in_place,
                        kubernetes,
                        namespace,
                        grimsel_port,
                        gateway_port,
                        analyzer_port,
                        manifest,
                        local,
                        dry_run,
                        health_wait: HealthWaitConfig::default(),
                    },
                )?;
                println!("✓ OpenHands attach mode: {:?}", report.mode);
                if let Some(ref u) = report.grimsel_openhands_url {
                    println!("  Grimsel OpenHands: {u}");
                }
                if let Some(ref gw) = report.gateway_url {
                    println!("  Grimsel Console:   {gw}");
                }
                if let Some(ref spdp) = report.sandbox_pdp_url {
                    println!("  Sandbox PDP URL:   {spdp}");
                }
                if let Some(ref reg) = report.registration {
                    println!(
                        "  Registration:      spec={}, profiles={}, extension={}",
                        reg.sandbox_spec_registered,
                        reg.registered_profiles.join(", "),
                        reg.extension_installed
                    );
                }
                if let Some(ref pf) = report.pairing_file {
                    println!("  Pairing file:      {}", pf.display());
                }
                if let Some(ref bf) = report.backup_file {
                    println!("  Backup snapshot:   {}", bf.display());
                }
                if let Some(ref kd) = report.k8s_dir {
                    println!("  K8s manifests:     {}", kd.display());
                }
                if report.sandbox_credentials_pending {
                    println!(
                        "  Sandbox creds:     PENDING (provision Secret `grimsel-sandbox`/`agent-key` before launching sandbox pods)"
                    );
                }
                if let Some(ref adm) = report.admission_report {
                    println!(
                        "  K8s admission:     {} (hostUsers=false: {}, procMount=Unmasked: {}, seccomp=Unconfined: {})",
                        if adm.passed { "PASSED" } else { "FAILED" },
                        adm.host_users_false_ok,
                        adm.proc_mount_unmasked_ok,
                        adm.seccomp_unconfined_ok
                    );
                }
                for note in &report.notes {
                    println!("  note: {note}");
                }
                if report
                    .admission_report
                    .as_ref()
                    .is_some_and(|adm| !adm.passed)
                {
                    return Err(dbox_cli::error::CliError::Preflight(
                        "Kubernetes cluster admission check failed for Grimsel sandbox PodSpec"
                            .into(),
                    ));
                }
            }
            Some(OpenHandsSubcommand::Detach {
                remove_grimsel,
                dry_run,
            }) => {
                let report = run_openhands_detach(
                    &layout,
                    &runner,
                    &client,
                    &DetachOptions {
                        remove_grimsel,
                        dry_run,
                    },
                )?;
                for action in &report.actions {
                    println!("✓ {action}");
                }
                if let Some(ref reason) = report.grimsel_preserved_reason {
                    println!("  Grimsel preserved: {reason}");
                }
            }
        },
        Commands::Paseo(cmd) => match cmd.action {
            None => {
                let report = run_paseo_install(
                    &layout,
                    &runner,
                    &client,
                    &PaseoInstallOptions {
                        grimsel_url: cmd.grimsel_url,
                        admin_key: cmd.admin_key,
                        grimsel_port: cmd.grimsel_port,
                        gateway_port: cmd.gateway_port,
                        analyzer_port: cmd.analyzer_port,
                        runtime_bundle: cmd.runtime_bundle,
                        plugin_source: cmd.plugin_source,
                        manifest: cmd.manifest,
                        local: cmd.local,
                        dry_run: cmd.dry_run,
                        health_wait: HealthWaitConfig::default(),
                    },
                )?;
                print_paseo_install_summary(&report);
            }
            Some(PaseoSubcommand::Detach {
                remove_grimsel,
                dry_run,
            }) => {
                let report = run_paseo_detach(
                    &layout,
                    &runner,
                    &DetachOptions {
                        remove_grimsel,
                        dry_run,
                    },
                )?;
                for action in &report.actions {
                    println!("✓ {action}");
                }
                if let Some(ref reason) = report.grimsel_preserved_reason {
                    println!("  Grimsel preserved: {reason}");
                }
            }
        },
        Commands::Rsi(cmd) => match cmd.action {
            RsiSubcommand::Init(args) => {
                let json = args.json;
                let report = run_rsi_init(
                    &layout,
                    &runner,
                    &client,
                    &RsiInitOptions {
                        workspace: args.workspace,
                        pdp_url: args.pdp_url,
                        admin_key: args.admin_key,
                        output_dir: args.output_dir,
                        custom_dirs: RsiDirOverrides {
                            target_dir: args.target_dir,
                            candidates_dir: args.candidates_dir,
                            harness_dir: args.harness_dir,
                            knowledge_dir: args.knowledge_dir,
                            delivery_dir: args.delivery_dir,
                            private_dir: args.private_dir,
                        },
                        ttl_secs: args.ttl_secs,
                        analyzer_bin: args.analyzer_bin,
                        skip_analyzer: args.skip_analyzer,
                        offline: args.offline,
                        force: args.force,
                        replace_model: args.replace_model,
                    },
                )?;
                print!("{}", format_rsi_init(&report, json)?);
            }
            RsiSubcommand::Status {
                workspace,
                pdp_url,
                admin_key,
                json,
            } => {
                let report = run_rsi_status(
                    &layout,
                    &client,
                    &RsiStatusOptions {
                        workspace,
                        pdp_url,
                        admin_key,
                    },
                )?;
                print!("{}", format_rsi_status(&report, json)?);
            }
            RsiSubcommand::Detach {
                workspace,
                pdp_url,
                admin_key,
                keep_files,
                skip_revoke,
                json,
            } => {
                let report = run_rsi_detach(
                    &layout,
                    &client,
                    &RsiDetachOptions {
                        workspace,
                        pdp_url,
                        admin_key,
                        keep_files,
                        skip_revoke,
                    },
                )?;
                print!("{}", format_rsi_detach(&report, json)?);
                if report.partial_cleanup {
                    return Ok(ExitCode::FAILURE);
                }
            }
        },
        Commands::Pack(cmd) => {
            return dispatch_pack_command(cmd, &layout, &runner, &client);
        }
        Commands::Status { json } => {
            let report = collect_status(&layout, &client)?;
            print_status(&report, json)?;
        }
        Commands::Doctor { json } => {
            let report = run_doctor(&layout, &runner, &client)?;
            print_doctor(&report, json)?;
            if !report.healthy {
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Open { no_open } => {
            let _ = run_open(&layout, &runner, no_open)?;
        }
        Commands::Upgrade {
            manifest,
            version,
            runtime_bundle,
            local,
            upgrade_starter_pack,
            dry_run,
        } => {
            let report = run_upgrade(
                &layout,
                &runner,
                &client,
                &UpgradeOptions {
                    manifest,
                    version,
                    runtime_bundle,
                    local,
                    upgrade_starter_pack,
                    dry_run,
                    health_wait: HealthWaitConfig::default(),
                },
            )?;
            println!(
                "{}Upgraded Grimsel {} -> {} (snapshot: {})",
                if report.dry_run { "[dry-run] " } else { "✓ " },
                report.from_version,
                report.to_version,
                report.backup_id
            );
            if !report.starter_pack.diff_lines.is_empty() {
                println!(
                    "  Starter model pack v{} (customized: {}, migrated: {}):",
                    report.starter_pack.pack_version,
                    report.starter_pack.customized,
                    report.starter_pack.migrated
                );
                for line in &report.starter_pack.diff_lines {
                    println!("    - {line}");
                }
            }
            if let Some(ref guidance) = report.starter_pack.guidance {
                println!("  note: {guidance}");
            }
        }
        Commands::Rollback { snapshot, dry_run } => {
            let report = run_rollback(&layout, &runner, &RollbackOptions { snapshot, dry_run })?;
            println!(
                "{}Rolled back using snapshot {} (restored v{})",
                if report.dry_run { "[dry-run] " } else { "✓ " },
                report.snapshot_id,
                report.restored_version
            );
            for action in &report.actions {
                println!("  - {action}");
            }
        }
        Commands::Policy(cmd) => {
            let target = GovernanceTarget::resolve(
                cmd.target.url.as_deref(),
                cmd.target.token.as_deref(),
                &layout,
            )?;
            let json = cmd.target.json;
            match cmd.action {
                PolicySubcommand::List => {
                    let resp = policy_list(&client, &target)?;
                    print!("{}", format_policy_list(&resp, json)?);
                }
                PolicySubcommand::Get { doc_id } => {
                    let resp = policy_get(&client, &target, &doc_id)?;
                    print!("{}", format_policy_detail(&resp, json)?);
                }
                PolicySubcommand::Put {
                    doc_id,
                    file,
                    layer,
                    priority,
                    description,
                    disabled,
                    roles,
                    workspaces,
                    resource_tags,
                    expected_generation,
                    author,
                    comment,
                } => {
                    let resp = policy_put(
                        &client,
                        &target,
                        &PolicyPutOptions {
                            doc_id,
                            file,
                            layer: layer.into(),
                            priority,
                            description,
                            disabled,
                            roles,
                            workspaces,
                            resource_tags,
                            expected_generation,
                            author,
                            comment,
                        },
                    )?;
                    print!("{}", format_policy_put(&resp, "Saved", json)?);
                }
                PolicySubcommand::Enable {
                    doc_id,
                    expected_generation,
                    author,
                    comment,
                } => {
                    let resp = policy_toggle(
                        &client,
                        &target,
                        &PolicyToggleOptions {
                            doc_id,
                            enabled: true,
                            expected_generation,
                            author,
                            comment,
                        },
                    )?;
                    print!("{}", format_policy_put(&resp, "Enabled", json)?);
                }
                PolicySubcommand::Disable {
                    doc_id,
                    expected_generation,
                    author,
                    comment,
                } => {
                    let resp = policy_toggle(
                        &client,
                        &target,
                        &PolicyToggleOptions {
                            doc_id,
                            enabled: false,
                            expected_generation,
                            author,
                            comment,
                        },
                    )?;
                    print!("{}", format_policy_put(&resp, "Disabled", json)?);
                }
                PolicySubcommand::Delete {
                    doc_id,
                    expected_generation,
                    author,
                    comment,
                } => {
                    let resp = policy_delete(
                        &client,
                        &target,
                        &PolicyDeleteOptions {
                            doc_id,
                            expected_generation,
                            author,
                            comment,
                        },
                    )?;
                    print!("{}", format_policy_delete(&resp, json)?);
                }
                PolicySubcommand::Validate {
                    doc_id,
                    file,
                    layer,
                    priority,
                    disabled,
                    roles,
                    workspaces,
                    resource_tags,
                    delete,
                    replay_diff,
                    group,
                    max_samples,
                } => {
                    let resp = policy_validate(
                        &client,
                        &target,
                        &PolicyValidateOptions {
                            doc_id,
                            file,
                            layer: layer.into(),
                            priority,
                            disabled,
                            roles,
                            workspaces,
                            resource_tags,
                            delete,
                            replay_diff,
                            group,
                            max_samples,
                        },
                    )?;
                    print!("{}", format_policy_validate(&resp, json)?);
                    if !resp.valid {
                        return Ok(ExitCode::FAILURE);
                    }
                }
                PolicySubcommand::Bundle { verification } => {
                    if verification {
                        let resp = verification_bundle(&client, &target)?;
                        print!("{}", format_verification_bundle(&resp, json)?);
                    } else {
                        let resp = policy_bundle(&client, &target)?;
                        print!("{}", format_policy_bundle(&resp, json)?);
                    }
                }
                PolicySubcommand::History { generation } => {
                    if let Some(gen_id) = generation {
                        let resp = policy_history_version(&client, &target, gen_id)?;
                        print!("{}", format_policy_history_version(&resp, json)?);
                    } else {
                        let resp = policy_history(&client, &target)?;
                        print!("{}", format_policy_history(&resp, json)?);
                    }
                }
                PolicySubcommand::Rollback {
                    target_generation,
                    expected_generation,
                    author,
                    comment,
                } => {
                    let resp = policy_rollback(
                        &client,
                        &target,
                        &RegistryRollbackOptions {
                            target_generation,
                            expected_generation,
                            author,
                            comment,
                        },
                    )?;
                    print!("{}", format_registry_rollback(&resp, json)?);
                }
            }
        }
        Commands::Registry(cmd) => {
            let target = GovernanceTarget::resolve(
                cmd.target.url.as_deref(),
                cmd.target.token.as_deref(),
                &layout,
            )?;
            let json = cmd.target.json;
            match cmd.action {
                RegistrySubcommand::Get { toml } => {
                    let resp = registry_get(&client, &target)?;
                    print!("{}", format_registry_get(&resp, toml, json)?);
                }
                RegistrySubcommand::Apply {
                    file,
                    expected_generation,
                    author,
                    comment,
                } => {
                    let resp = registry_apply(
                        &client,
                        &target,
                        &RegistryApplyOptions {
                            file,
                            expected_generation,
                            author,
                            comment,
                        },
                    )?;
                    print!("{}", format_registry_put(&resp, "Applied", json)?);
                }
                RegistrySubcommand::Agent(agent_cmd) => match agent_cmd.action {
                    RegistryAgentSubcommand::List => {
                        let resp = registry_agent_list(&client, &target)?;
                        print!("{}", format_registry_agents(&resp, json)?);
                    }
                    RegistryAgentSubcommand::Set(args) => {
                        let RegistryAgentSetArgs {
                            id,
                            file,
                            description,
                            roles,
                            workspace,
                            workspace_roles,
                            endpoints,
                            require_delegation,
                            plane,
                            external_egress,
                            expected_generation,
                            author,
                            comment,
                        } = *args;
                        let resp = registry_agent_set(
                            &client,
                            &target,
                            &RegistryAgentSetOptions {
                                agent_id: id,
                                file,
                                description,
                                roles,
                                workspace,
                                workspace_roles,
                                endpoints,
                                require_delegation,
                                plane: plane.map(Into::into),
                                external_egress,
                                expected_generation,
                                author,
                                comment,
                            },
                        )?;
                        print!("{}", format_registry_put(&resp, "Updated agent in", json)?);
                    }
                    RegistryAgentSubcommand::Delete {
                        id,
                        expected_generation,
                        author,
                        comment,
                    } => {
                        let resp = registry_agent_delete_with_options(
                            &client,
                            &target,
                            &RegistryDeleteOptions {
                                id,
                                expected_generation,
                                author,
                                comment,
                            },
                        )?;
                        print!("{}", format_registry_delete(&resp, "agent", json)?);
                    }
                },
                RegistrySubcommand::Resource(res_cmd) => match res_cmd.action {
                    RegistryResourceSubcommand::List => {
                        let resp = registry_resource_list(&client, &target)?;
                        print!("{}", format_registry_resources(&resp, json)?);
                    }
                    RegistryResourceSubcommand::Set(args) => {
                        let RegistryResourceSetArgs {
                            id,
                            file,
                            description,
                            disabled,
                            matchers,
                            tags,
                            shared,
                            write_methods,
                            read_methods,
                            enum_values,
                            max_enum_size,
                            max_bits,
                            exclusive_private,
                            private_wipeable,
                            private_endpoint,
                            workspaces,
                            expected_generation,
                            author,
                            comment,
                        } = *args;
                        let resp = registry_resource_set(
                            &client,
                            &target,
                            &RegistryResourceSetOptions {
                                resource_id: id,
                                file,
                                description,
                                disabled,
                                matchers,
                                tags,
                                shared,
                                write_methods,
                                read_methods,
                                enum_values,
                                max_enum_size,
                                max_bits,
                                exclusive_private,
                                private_wipeable,
                                private_endpoint,
                                workspaces,
                                expected_generation,
                                author,
                                comment,
                            },
                        )?;
                        print!(
                            "{}",
                            format_registry_put(&resp, "Updated resource in", json)?
                        );
                    }
                    RegistryResourceSubcommand::Delete {
                        id,
                        expected_generation,
                        author,
                        comment,
                    } => {
                        let resp = registry_resource_delete_with_options(
                            &client,
                            &target,
                            &RegistryDeleteOptions {
                                id,
                                expected_generation,
                                author,
                                comment,
                            },
                        )?;
                        print!("{}", format_registry_delete(&resp, "resource", json)?);
                    }
                },
                RegistrySubcommand::Role(role_cmd) => match role_cmd.action {
                    RegistryRoleSubcommand::List => {
                        let resp = registry_role_list(&client, &target)?;
                        print!("{}", format_role_list(&resp, json)?);
                    }
                    RegistryRoleSubcommand::Set {
                        id,
                        parents,
                        description,
                        expected_generation,
                        author,
                        comment,
                    } => {
                        let resp = registry_role_set(
                            &client,
                            &target,
                            &RegistryRoleSetOptions {
                                role_id: id,
                                parents,
                                description,
                                expected_generation,
                                author,
                                comment,
                            },
                        )?;
                        print!("{}", format_registry_role_put(&resp, json)?);
                    }
                    RegistryRoleSubcommand::Delete {
                        id,
                        expected_generation,
                        author,
                        comment,
                    } => {
                        let resp = registry_role_delete_with_options(
                            &client,
                            &target,
                            &RegistryDeleteOptions {
                                id,
                                expected_generation,
                                author,
                                comment,
                            },
                        )?;
                        print!("{}", format_registry_delete(&resp, "role", json)?);
                    }
                },
                RegistrySubcommand::History { generation } => {
                    if let Some(gen_id) = generation {
                        let resp = policy_history_version(&client, &target, gen_id)?;
                        print!("{}", format_policy_history_version(&resp, json)?);
                    } else {
                        let resp = policy_history(&client, &target)?;
                        print!("{}", format_policy_history(&resp, json)?);
                    }
                }
                RegistrySubcommand::Rollback {
                    target_generation,
                    expected_generation,
                    author,
                    comment,
                } => {
                    let resp = registry_rollback(
                        &client,
                        &target,
                        &RegistryRollbackOptions {
                            target_generation,
                            expected_generation,
                            author,
                            comment,
                        },
                    )?;
                    print!("{}", format_registry_rollback(&resp, json)?);
                }
                RegistrySubcommand::Bundle => {
                    let resp = verification_bundle(&client, &target)?;
                    print!("{}", format_verification_bundle(&resp, json)?);
                }
            }
        }
        Commands::Key(cmd) => {
            let target = GovernanceTarget::resolve(
                cmd.target.url.as_deref(),
                cmd.target.token.as_deref(),
                &layout,
            )?;
            let json = cmd.target.json;
            match cmd.action {
                KeySubcommand::List => {
                    let resp = key_list(&client, &target)?;
                    print!("{}", format_key_list(&resp, json)?);
                }
                KeySubcommand::Create {
                    agent_id,
                    workspace_id,
                    roles,
                    require_delegation,
                    ttl_secs,
                    note,
                } => {
                    let resp = key_create(
                        &client,
                        &target,
                        &KeyCreateOptions {
                            agent_id,
                            workspace_id,
                            roles,
                            require_delegation,
                            ttl_secs,
                            note,
                        },
                    )?;
                    print!("{}", format_key_create(&resp, json)?);
                }
                KeySubcommand::Revoke { key_id } => {
                    let resp = key_revoke(&client, &target, &key_id)?;
                    print!("{}", format_key_revoke(&resp, json)?);
                }
            }
        }
        Commands::Approval(cmd) => {
            let json = cmd.target.json;
            match cmd.action {
                ApprovalSubcommand::Issue {
                    object_id,
                    content_sha256,
                    action,
                    workspace_id,
                    object_version,
                    from_conf,
                    from_integ,
                    to_conf,
                    to_integ,
                    ttl_secs,
                    requester,
                } => {
                    let target = GovernanceTarget::resolve(
                        cmd.target.url.as_deref(),
                        cmd.target.token.as_deref(),
                        &layout,
                    )?;
                    let resp = approval_issue(
                        &client,
                        &target,
                        &ApprovalIssueOptions {
                            object_id,
                            content_sha256,
                            action,
                            workspace_id,
                            object_version,
                            from_conf,
                            from_integ,
                            to_conf,
                            to_integ,
                            ttl_secs,
                            requester,
                        },
                    )?;
                    print!("{}", format_approval_issue(&resp, json)?);
                }
                ApprovalSubcommand::Redeem {
                    object_id,
                    content_sha256,
                    action,
                    workspace_id,
                    object_version,
                    from_conf,
                    from_integ,
                    to_conf,
                    to_integ,
                    remove_defects,
                    requester,
                    reason,
                    release_approval,
                    delegation_permit,
                } => {
                    let target = GovernanceTarget::resolve_allow_agent_key(
                        cmd.target.url.as_deref(),
                        cmd.target.token.as_deref(),
                        &layout,
                    )?;
                    let resp = approval_redeem(
                        &client,
                        &target,
                        &ApprovalRedeemOptions {
                            object_id,
                            content_sha256,
                            action,
                            workspace_id,
                            object_version,
                            from_conf,
                            from_integ,
                            to_conf,
                            to_integ,
                            remove_defects,
                            requester,
                            reason,
                            release_approval,
                            delegation_permit,
                        },
                    )?;
                    print!("{}", format_approval_redeem(&resp, json)?);
                }
            }
        }
        Commands::Delegate(cmd) => {
            let target = GovernanceTarget::resolve(
                cmd.target.url.as_deref(),
                cmd.target.token.as_deref(),
                &layout,
            )?;
            let json = cmd.target.json;
            match cmd.action {
                DelegateSubcommand::Issue {
                    origin,
                    origin_group,
                    task_id,
                    to_agent,
                    to_group,
                    scopes,
                    max_hops,
                    max_fanout,
                    max_total,
                    ttl_secs,
                    redelegate,
                    cross_group_allowed,
                    clearance,
                } => {
                    let resp = delegate_issue(
                        &client,
                        &target,
                        &DelegateIssueOptions {
                            origin,
                            origin_group,
                            task_id,
                            to_agent,
                            to_group,
                            scopes,
                            max_hops,
                            max_fanout,
                            max_total,
                            ttl_secs,
                            redelegate,
                            cross_group_allowed,
                            clearance,
                        },
                    )?;
                    print!("{}", format_delegate_issue(&resp, json)?);
                }
            }
        }
        Commands::Operation(cmd) => {
            let target = GovernanceTarget::resolve_allow_agent_key(
                cmd.target.url.as_deref(),
                cmd.target.token.as_deref(),
                &layout,
            )?;
            let json = cmd.target.json;
            match cmd.action {
                OperationSubcommand::Completions {
                    workspace_id,
                    since_id,
                    status,
                    limit,
                } => {
                    let resp = completions_list(
                        &client,
                        &target,
                        &CompletionsListOptions {
                            workspace_id,
                            since_id,
                            status,
                            limit,
                        },
                    )?;
                    print!("{}", format_completions_list(&resp, json)?);
                }
                OperationSubcommand::SetStatus {
                    completion_id,
                    status,
                    reason,
                    object_version,
                    content_sha256,
                } => {
                    let resp = completion_patch_status(
                        &client,
                        &target,
                        &CompletionPatchStatusOptions {
                            completion_id,
                            status,
                            reason,
                            object_version,
                            content_sha256,
                        },
                    )?;
                    print!("{}", format_completion_record(&resp, json)?);
                }
                OperationSubcommand::Trace { request_id } => {
                    let resp = operation_trace(&client, &target, &request_id)?;
                    print!("{}", format_operation_trace(&resp, json)?);
                }
            }
        }
        Commands::Redactor(cmd) => match cmd.action {
            RedactorSubcommand::Start { config, server_url } => {
                let config_path = config.unwrap_or_else(|| layout.resolve_redactor_config_path());
                run_redactor_start(&config_path, server_url.as_deref())?;
            }
            RedactorSubcommand::Test { config, file, json } => {
                let config_path = config.unwrap_or_else(|| layout.resolve_redactor_config_path());
                let outcome = run_redactor_test(&config_path, &file)?;
                print!("{}", format_redactor_test(&outcome, json)?);
                if !outcome.approved {
                    return Ok(ExitCode::FAILURE);
                }
            }
            RedactorSubcommand::Status {
                config,
                server_url,
                json,
            } => {
                let config_path = config.unwrap_or_else(|| layout.resolve_redactor_config_path());
                let status = run_redactor_status(&config_path, server_url.as_deref())?;
                print!("{}", format_redactor_status(&status, json)?);
                if !status.server_reachable || status.cursor_error.is_some() {
                    return Ok(ExitCode::FAILURE);
                }
            }
        },
        Commands::Role(cmd) => {
            let target = GovernanceTarget::resolve(
                cmd.target.url.as_deref(),
                cmd.target.token.as_deref(),
                &layout,
            )?;
            let json = cmd.target.json;
            match cmd.action {
                RoleSubcommand::List => {
                    let resp = role_list(&client, &target)?;
                    print!("{}", format_role_list(&resp, json)?);
                }
                RoleSubcommand::Put {
                    role_id,
                    description,
                    parents,
                } => {
                    let resp = role_put(
                        &client,
                        &target,
                        &RolePutOptions {
                            role_id,
                            description,
                            parents,
                        },
                    )?;
                    print!("{}", format_role_summary(&resp, json)?);
                }
                RoleSubcommand::Delete { role_id } => {
                    let resp = role_delete(&client, &target, &role_id)?;
                    print!("{}", format_role_delete(&resp, json)?);
                }
                RoleSubcommand::Assign {
                    agent_id,
                    roles,
                    group,
                    clear,
                } => {
                    let resp = role_assign(
                        &client,
                        &target,
                        &RoleAssignOptions {
                            agent_id,
                            roles,
                            group,
                            clear,
                        },
                    )?;
                    print!("{}", format_agent_roles(&resp, json)?);
                }
                RoleSubcommand::Inspect { agent_id } => {
                    let resp = role_inspect(&client, &target, &agent_id)?;
                    print!("{}", format_agent_roles(&resp, json)?);
                }
            }
        }
        Commands::Resource(cmd) => {
            let target = GovernanceTarget::resolve(
                cmd.target.url.as_deref(),
                cmd.target.token.as_deref(),
                &layout,
            )?;
            let json = cmd.target.json;
            match cmd.action {
                ResourceSubcommand::List => {
                    let resp = resource_list(&client, &target)?;
                    print!("{}", format_resource_list(&resp, json)?);
                }
                ResourceSubcommand::Get { group_id } => {
                    let resp = resource_get(&client, &target, &group_id)?;
                    print!("{}", format_resource_group(&resp, json)?);
                }
                ResourceSubcommand::Put { group_id, file } => {
                    let resp = resource_put(&client, &target, &group_id, &file)?;
                    print!("{}", format_resource_group(&resp, json)?);
                }
                ResourceSubcommand::Delete { group_id } => {
                    let resp = resource_delete(&client, &target, &group_id)?;
                    print!("{}", format_resource_delete(&resp, json)?);
                }
            }
        }
        Commands::Private(cmd) => {
            let json = cmd.target.json;
            match cmd.action {
                PrivateSubcommand::Status { workspace } => {
                    let target = GovernanceTarget::resolve_allow_agent_key(
                        cmd.target.url.as_deref(),
                        cmd.target.token.as_deref(),
                        &layout,
                    )?;
                    let resp = private_status(&client, &target, &workspace)?;
                    print!("{}", format_private_status(&resp, json)?);
                }
                PrivateSubcommand::Enter {
                    workspace,
                    session_id,
                    work_dir,
                    suspend_timeout_ms,
                    strict,
                } => {
                    let target = GovernanceTarget::resolve(
                        cmd.target.url.as_deref(),
                        cmd.target.token.as_deref(),
                        &layout,
                    )?;
                    let resp = private_enter(
                        &client,
                        &target,
                        &PrivateEnterOptions {
                            workspace_id: workspace,
                            session_id,
                            work_dir: work_dir.clone(),
                            suspend_timeout_ms,
                            strict,
                            max_sealed_bytes: None,
                        },
                    )?;
                    print!(
                        "{}",
                        format_private_enter(&resp, work_dir.as_deref(), json)?
                    );
                }
                PrivateSubcommand::Seal {
                    workspace,
                    session_id,
                    work_dir,
                    seal_seq,
                } => {
                    let target = GovernanceTarget::resolve_allow_agent_key(
                        cmd.target.url.as_deref(),
                        cmd.target.token.as_deref(),
                        &layout,
                    )?;
                    let resp = private_seal(
                        &client,
                        &target,
                        &PrivateSealOptions {
                            workspace_id: workspace,
                            session_id,
                            work_dir,
                            seal_seq,
                            max_sealed_bytes: None,
                        },
                    )?;
                    print!("{}", format_private_seal(&resp, json)?);
                }
                PrivateSubcommand::Revert {
                    workspace,
                    session_id,
                    work_dir,
                    no_seal,
                    local_wipe,
                } => {
                    let target = GovernanceTarget::resolve(
                        cmd.target.url.as_deref(),
                        cmd.target.token.as_deref(),
                        &layout,
                    )?;
                    let resp = private_revert(
                        &client,
                        &target,
                        &PrivateRevertOptions {
                            workspace_id: workspace,
                            session_id,
                            work_dir,
                            no_seal,
                            local_wipe,
                            max_sealed_bytes: None,
                        },
                    )?;
                    print!("{}", format_private_revert(&resp, "Reverted", json)?);
                }
                PrivateSubcommand::Sweep {
                    workspace,
                    work_dir,
                    local_wipe,
                } => {
                    let target = GovernanceTarget::resolve(
                        cmd.target.url.as_deref(),
                        cmd.target.token.as_deref(),
                        &layout,
                    )?;
                    let resp = private_sweep(
                        &client,
                        &target,
                        &PrivateSweepOptions {
                            workspace_id: workspace,
                            work_dir,
                            local_wipe,
                        },
                    )?;
                    print!("{}", format_private_revert(&resp, "Swept", json)?);
                }
                PrivateSubcommand::Close {
                    workspace,
                    session_id,
                    force_wipe,
                } => {
                    let target = GovernanceTarget::resolve(
                        cmd.target.url.as_deref(),
                        cmd.target.token.as_deref(),
                        &layout,
                    )?;
                    let resp = private_close(
                        &client,
                        &target,
                        &PrivateCloseOptions {
                            workspace_id: workspace,
                            session_id,
                            force_wipe,
                        },
                    )?;
                    print!("{}", format_private_close(&resp, json)?);
                }
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("grimsel: error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_policy_subcommands_with_global_and_leaf_flags() {
        let cli = Cli::try_parse_from([
            "grimsel",
            "policy",
            "put",
            "10-role-coder",
            "--file",
            "coder.dw",
            "--layer",
            "role",
            "--priority",
            "-5",
            "--description",
            "Coder template",
            "--disabled",
            "--role",
            "coder",
            "--role",
            "reviewer",
            "--workspace",
            "pay-service",
            "--resource-tag",
            "res:migrations",
            "--expected-generation",
            "3",
            "--author",
            "ops",
            "--comment",
            "rollout",
            "--url",
            "http://127.0.0.1:8080",
            "--token",
            "secret",
            "--json",
        ])
        .expect("policy put should parse");

        match cli.command {
            Commands::Policy(cmd) => {
                assert_eq!(cmd.target.url.as_deref(), Some("http://127.0.0.1:8080"));
                assert_eq!(cmd.target.token.as_deref(), Some("secret"));
                assert!(cmd.target.json);
                match cmd.action {
                    PolicySubcommand::Put {
                        doc_id,
                        layer,
                        priority,
                        disabled,
                        roles,
                        workspaces,
                        resource_tags,
                        expected_generation,
                        ..
                    } => {
                        assert_eq!(doc_id, "10-role-coder");
                        assert_eq!(layer, CliPolicyLayer::Role);
                        assert_eq!(priority, -5);
                        assert!(disabled);
                        assert_eq!(roles, vec!["coder", "reviewer"]);
                        assert_eq!(workspaces, vec!["pay-service"]);
                        assert_eq!(resource_tags, vec!["res:migrations"]);
                        assert_eq!(expected_generation, Some(3));
                    }
                    other => panic!("unexpected action: {other:?}"),
                }
            }
            other => panic!("unexpected command: {other:?}"),
        }

        for argv in [
            vec!["grimsel", "policy", "list", "--json"],
            vec!["grimsel", "policy", "get", "00-global-guardrails"],
            vec![
                "grimsel",
                "policy",
                "enable",
                "10-role-coder",
                "--expected-generation",
                "2",
                "--comment",
                "enable",
            ],
            vec![
                "grimsel",
                "policy",
                "disable",
                "10-role-coder",
                "--comment",
                "pause",
            ],
            vec![
                "grimsel",
                "policy",
                "delete",
                "old-doc",
                "--expected-generation",
                "4",
                "--comment",
                "cleanup",
            ],
            vec![
                "grimsel",
                "policy",
                "validate",
                "10-role-coder",
                "--file",
                "coder.dw",
                "--layer",
                "role",
                "--priority",
                "10",
                "--disabled",
                "--replay-diff",
                "--group",
                "prod-service",
                "--json",
            ],
            vec![
                "grimsel",
                "policy",
                "validate",
                "10-role-coder",
                "--delete",
                "--replay-diff",
            ],
            vec![
                "grimsel",
                "policy",
                "bundle",
                "--url",
                "http://127.0.0.1:8080",
            ],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
        }

        // Combining --delete with --file, or omitting both, must fail CLI parsing
        assert!(
            Cli::try_parse_from([
                "grimsel",
                "policy",
                "validate",
                "10-role-coder",
                "--file",
                "coder.dw",
                "--delete",
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["grimsel", "policy", "validate", "10-role-coder"]).is_err());
    }

    #[test]
    fn parse_role_and_resource_subcommands() {
        for argv in [
            vec!["grimsel", "role", "list", "--json"],
            vec![
                "grimsel",
                "role",
                "put",
                "coder",
                "--description",
                "Coder role",
                "--parent",
                "reviewer",
                "--token",
                "tok",
            ],
            vec!["grimsel", "role", "delete", "coder"],
            vec![
                "grimsel",
                "role",
                "assign",
                "agent-1",
                "--role",
                "coder",
                "--role",
                "reviewer",
                "--group",
                "prod-service",
            ],
            vec!["grimsel", "role", "assign", "agent-1", "--clear"],
            vec!["grimsel", "role", "inspect", "agent-1", "--json"],
            vec!["grimsel", "resource", "list", "--json"],
            vec!["grimsel", "resource", "get", "prod-migrations"],
            vec![
                "grimsel",
                "resource",
                "put",
                "prod-migrations",
                "--file",
                "migrations.toml",
                "--url",
                "http://127.0.0.1:8080",
            ],
            vec!["grimsel", "resource", "delete", "prod-migrations"],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
        }
    }

    #[test]
    fn parse_registry_key_approval_operation_and_redactor_subcommands() {
        for argv in [
            vec!["grimsel", "registry", "get", "--toml"],
            vec![
                "grimsel",
                "registry",
                "apply",
                "--file",
                "registry.toml",
                "--expected-generation",
                "2",
                "--author",
                "ops",
                "--comment",
                "sync",
                "--key",
                concat!("grk_", "adm_", "1234"),
            ],
            vec!["grimsel", "registry", "agent", "list", "--json"],
            vec![
                "grimsel",
                "registry",
                "agent",
                "set",
                "redactor",
                "--role",
                "env-redactor",
                "--workspace",
                "prod-service",
                "--require-delegation",
                "--endpoint",
                "redactor.internal:8443",
            ],
            vec![
                "grimsel",
                "registry",
                "agent",
                "set",
                "multi-ws",
                "--workspace-role",
                "prod=reviewer",
                "--workspace-role",
                "dev=coder,reviewer",
            ],
            vec!["grimsel", "registry", "agent", "delete", "redactor"],
            vec!["grimsel", "registry", "resource", "list"],
            vec![
                "grimsel",
                "registry",
                "resource",
                "set",
                "shared-kv",
                "--match",
                "http:kv.internal/**",
                "--tag",
                "res:shared-store",
                "--shared",
            ],
            vec![
                "grimsel",
                "registry",
                "resource",
                "set",
                "task-status",
                "--match",
                "channel:task-status",
                "--enum-value",
                "pending",
                "--enum-value",
                "success",
                "--max-bits",
                "8",
            ],
            vec!["grimsel", "registry", "resource", "delete", "shared-kv"],
            vec!["grimsel", "registry", "role", "list"],
            vec![
                "grimsel",
                "registry",
                "role",
                "set",
                "coder",
                "--parent",
                "reviewer",
                "--description",
                "Coder role",
            ],
            vec!["grimsel", "registry", "role", "delete", "coder"],
            vec![
                "grimsel",
                "registry",
                "rollback",
                "--to",
                "3",
                "--comment",
                "revert",
            ],
            vec!["grimsel", "registry", "bundle", "--json"],
            vec!["grimsel", "policy", "bundle", "--verification", "--json"],
            vec![
                "grimsel",
                "policy",
                "validate",
                "10-role-coder",
                "--file",
                "policy.dw",
                "--layer",
                "role",
                "--role",
                "coder",
                "--workspace",
                "prod-service",
                "--resource-tag",
                "res:outbox",
            ],
            vec!["grimsel", "key", "list", "--json"],
            vec![
                "grimsel",
                "key",
                "create",
                "--agent-id",
                "redactor",
                "--workspace",
                "prod-service",
                "--role",
                "env-redactor",
                "--require-delegation",
                "--ttl-secs",
                "3600",
                "--note",
                "daemon",
            ],
            vec!["grimsel", "key", "revoke", "key_abcd"],
            // Legacy `token` alias for `key`
            vec!["grimsel", "token", "list"],
            vec![
                "grimsel", "token", "create", "--agent", "agent-1", "--group", "default",
            ],
            vec!["grimsel", "token", "revoke", "key_abcd"],
            vec![
                "grimsel",
                "approval",
                "issue",
                "--object-id",
                "inode:1:42:0",
                "--sha256",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--action",
                "taint:declassify",
                "--workspace",
                "prod-service",
                "--object-version",
                "2",
                "--from-conf",
                "secret:env",
                "--ttl-secs",
                "300",
                "--requester",
                "agent-a",
            ],
            vec![
                "grimsel",
                "operation",
                "completions",
                "--workspace",
                "prod-service",
                "--status",
                "Ready",
                "--since-id",
                "0",
                "--limit",
                "25",
            ],
            vec![
                "grimsel",
                "operation",
                "set-status",
                "42",
                "--status",
                "Rejected",
                "--reason",
                "manual review required",
            ],
            vec!["grimsel", "operation", "trace", "req-42", "--json"],
            vec!["grimsel", "redactor", "start", "--config", "redactor.toml"],
            vec![
                "grimsel",
                "redactor",
                "start",
                "--config",
                "redactor.toml",
                "--server-url",
                "http://dbox-server:8080",
            ],
            vec![
                "grimsel",
                "redactor",
                "test",
                "--config",
                "redactor.toml",
                "--file",
                "sample.txt",
                "--json",
            ],
            vec![
                "grimsel",
                "redactor",
                "status",
                "--config",
                "redactor.toml",
                "--server-url",
                "http://dbox-server:8080",
                "--json",
            ],
            // Default $GRIMSEL_HOME redactor config path (no --config) + unified --url alias
            vec![
                "grimsel",
                "redactor",
                "status",
                "--url",
                "http://127.0.0.1:8080",
            ],
            vec!["grimsel", "policy", "history", "--json"],
            vec!["grimsel", "policy", "history", "--generation", "2"],
            vec![
                "grimsel",
                "policy",
                "rollback",
                "--to",
                "2",
                "--expected-generation",
                "3",
            ],
            vec!["grimsel", "registry", "history"],
            vec![
                "grimsel",
                "registry",
                "agent",
                "delete",
                "redactor",
                "--expected-generation",
                "5",
                "--author",
                "ops",
            ],
            vec![
                "grimsel",
                "delegate",
                "issue",
                "--origin",
                "user-alice",
                "--task-id",
                "task-1",
                "--to-agent",
                "agent-coder-1",
                "--to-workspace",
                "dev",
                "--scope",
                "fs:read:path=~/proj/**",
                "--redelegate",
                "--clearance",
                "secret:env:*",
            ],
            vec![
                "grimsel",
                "approval",
                "redeem",
                "--object-id",
                "inode:1:42:0",
                "--sha256",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--action",
                "taint:declassify",
                "--requester",
                "agent-coder-1",
                "--from-conf",
                "secret:env:prod",
                "--approval",
                "apr_tok",
            ],
            vec![
                "grimsel",
                "paseo",
                "--grimsel-url",
                "http://127.0.0.1:8080",
                "--admin-key",
                concat!("grk_", "adm_", "remote"),
                "--dry-run",
            ],
            // Exact documented README `grimsel delegate issue` command:
            vec![
                "grimsel",
                "delegate",
                "issue",
                "--task-id",
                "task-42",
                "--origin",
                "paseo-grimsel-orch",
                "--to-agent",
                "agent-coder-1",
                "--to-workspace",
                "prod-service",
                "--scope",
                "fs:read:path=/workspace/**",
                "--scope",
                "fs:write:path=/workspace/outbox/**",
                "--ttl",
                "600",
            ],
            vec![
                "grimsel",
                "openhands",
                "attach",
                "--url",
                "http://127.0.0.1:3000",
                "--sandbox-grimsel-url",
                "http://dbox-server:8080",
                "--dry-run",
            ],
            vec!["grimsel", "upgrade", "--upgrade-starter-pack", "--dry-run"],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
        }

        // Inline flags conflict with --file on `registry agent set` and `registry resource set`.
        assert!(
            Cli::try_parse_from([
                "grimsel",
                "registry",
                "agent",
                "set",
                "a1",
                "--file",
                "agent.toml",
                "--role",
                "coder",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "grimsel",
                "registry",
                "resource",
                "set",
                "r1",
                "--file",
                "res.toml",
                "--match",
                "fs:/workspace/**",
            ])
            .is_err()
        );
    }

    #[test]
    fn parse_rsi_subcommands() {
        let cli = Cli::try_parse_from([
            "grimsel",
            "rsi",
            "init",
            "--workspace",
            "infer-opt",
            "--pdp-url",
            "http://127.0.0.1:8080",
            "--admin-key",
            concat!("grk_", "adm_", "testkey"),
            "--output-dir",
            "/tmp/rsi-out",
            "--target-dir",
            "/data/target",
            "--candidates-dir",
            "/data/candidates",
            "--harness-dir",
            "/data/harness",
            "--knowledge-dir",
            "/data/knowledge",
            "--delivery-dir",
            "/data/delivery",
            "--private-dir",
            "/data/private",
            "--ttl-secs",
            "43200",
            "--analyzer-bin",
            "/usr/local/bin/grimsel-analyzer",
            "--skip-analyzer",
            "--offline",
            "--force",
            "--replace-model",
            "--json",
        ])
        .expect("rsi init should parse");

        match cli.command {
            Commands::Rsi(cmd) => match cmd.action {
                RsiSubcommand::Init(args) => {
                    assert_eq!(args.workspace, "infer-opt");
                    assert_eq!(args.pdp_url.as_deref(), Some("http://127.0.0.1:8080"));
                    assert_eq!(args.ttl_secs, Some(43200));
                    assert_eq!(args.target_dir.as_deref(), Some("/data/target"));
                    assert_eq!(args.candidates_dir.as_deref(), Some("/data/candidates"));
                    assert_eq!(args.harness_dir.as_deref(), Some("/data/harness"));
                    assert_eq!(args.knowledge_dir.as_deref(), Some("/data/knowledge"));
                    assert_eq!(args.delivery_dir.as_deref(), Some("/data/delivery"));
                    assert_eq!(args.private_dir.as_deref(), Some("/data/private"));
                    assert!(args.skip_analyzer);
                    assert!(args.offline);
                    assert!(args.force);
                    assert!(args.replace_model);
                    assert!(args.json);
                }
                other => panic!("unexpected rsi action: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }

        for argv in [
            vec!["grimsel", "rsi", "init"],
            vec!["grimsel", "rsi", "status"],
            vec![
                "grimsel",
                "rsi",
                "status",
                "--workspace",
                "infer-opt",
                "--pdp-url",
                "http://127.0.0.1:8080",
                "--admin-key",
                concat!("grk_", "adm_", "testkey"),
                "--json",
            ],
            vec!["grimsel", "rsi", "detach"],
            vec![
                "grimsel",
                "rsi",
                "detach",
                "--workspace",
                "infer-opt",
                "--pdp-url",
                "http://127.0.0.1:8080",
                "--admin-key",
                concat!("grk_", "adm_", "testkey"),
                "--keep-files",
                "--skip-revoke",
                "--json",
            ],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
        }
    }

    #[test]
    fn parse_pack_subcommands_and_reject_scan() {
        for argv in [
            vec!["grimsel", "pack", "list"],
            vec!["grimsel", "pack", "list", "--shelf", "compliance", "--json"],
            vec!["grimsel", "pack", "inspect", "starter-dev", "--json"],
            vec!["grimsel", "pack", "init", "--non-interactive", "--json"],
            vec![
                "grimsel",
                "pack",
                "init",
                "cloud-devsecops-genai",
                "--out",
                "/tmp/vals.toml",
                "--param",
                "mcp_rate_limit_60s=50",
                "--non-interactive",
                "--force",
                "--json",
            ],
            vec![
                "grimsel",
                "pack",
                "verify",
                "starter-dev",
                "--values",
                "/tmp/vals.toml",
                "--param",
                "max_delegation_hops=2",
                "--analyzer-bin",
                "/usr/local/bin/grimsel-analyzer",
                "--json",
            ],
            vec![
                "grimsel",
                "pack",
                "apply",
                "cloud-devsecops-genai",
                "--values",
                "/tmp/vals.toml",
                "--param",
                "egress_budget_bytes_60s=524288",
                "--pdp-url",
                "http://127.0.0.1:8080",
                "--admin-key",
                concat!("grk_", "adm_", "testkey"),
                "--mode",
                "replace",
                "--out",
                "/tmp/out",
                "--offline",
                "--dry-run",
                "--skip-analyzer",
                "--analyzer-bin",
                "/usr/local/bin/grimsel-analyzer",
                "--no-keys",
                "--ttl-secs",
                "3600",
                "--force",
                "--json",
            ],
            vec![
                "grimsel",
                "pack",
                "apply",
                "cloud-devsecops-genai",
                "--online",
                "--issue-keys",
                "--json",
            ],
            vec![
                "grimsel",
                "pack",
                "export",
                "starter-dev",
                "--out",
                "/tmp/export",
                "--values",
                "/tmp/vals.toml",
                "--param",
                "workspace_root=/srv/app",
                "--force",
                "--json",
            ],
            vec!["grimsel", "pack", "status", "--json"],
            vec![
                "grimsel",
                "pack",
                "detach",
                "--pdp-url",
                "http://127.0.0.1:8080",
                "--admin-key",
                concat!("grk_", "adm_", "testkey"),
                "--dry-run",
                "--json",
            ],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
        }

        // Unsupported subcommand `grimsel pack scan` must be rejected.
        assert!(Cli::try_parse_from(["grimsel", "pack", "scan"]).is_err());

        // Conflicting deploy override flags must be rejected by clap.
        assert!(
            Cli::try_parse_from(["grimsel", "pack", "apply", "starter-dev", "--offline", "--online"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "grimsel",
                "pack",
                "apply",
                "starter-dev",
                "--no-keys",
                "--issue-keys"
            ])
            .is_err()
        );
    }

    #[test]
    fn parse_registry_private_plane_flags_and_private_subcommands() {
        let agent_cli = Cli::try_parse_from([
            "grimsel",
            "registry",
            "agent",
            "set",
            "priv-analyst-1",
            "--workspace-role",
            "fin-strict=private-risk-analyst",
            "--plane",
            "private",
            "--external-egress",
            "false",
        ])
        .expect("registry agent set private flags should parse");
        match agent_cli.command {
            Commands::Registry(cmd) => match cmd.action {
                RegistrySubcommand::Agent(a) => match a.action {
                    RegistryAgentSubcommand::Set(args) => {
                        assert_eq!(args.plane, Some(CliAgentPlane::Private));
                        assert_eq!(args.external_egress, Some(false));
                    }
                    other => panic!("unexpected agent action: {other:?}"),
                },
                other => panic!("unexpected registry action: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }

        let res_cli = Cli::try_parse_from([
            "grimsel",
            "registry",
            "resource",
            "set",
            "private-vol",
            "--match",
            "fs:/srv/work/priv/**",
            "--tag",
            "res:priv-vol",
            "--exclusive-private",
            "--private-wipeable",
            "--workspace",
            "fin-strict",
            "--workspace",
            "risk-lab",
        ])
        .expect("registry resource set private flags should parse");
        match res_cli.command {
            Commands::Registry(cmd) => match cmd.action {
                RegistrySubcommand::Resource(r) => match r.action {
                    RegistryResourceSubcommand::Set(args) => {
                        assert!(args.exclusive_private);
                        assert!(args.private_wipeable);
                        assert!(!args.private_endpoint);
                        assert_eq!(args.workspaces, vec!["fin-strict", "risk-lab"]);
                    }
                    other => panic!("unexpected resource action: {other:?}"),
                },
                other => panic!("unexpected registry action: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }

        let ep_cli = Cli::try_parse_from([
            "grimsel",
            "registry",
            "resource",
            "set",
            "airgap-llm",
            "--match",
            "http:llm-priv.internal:8443/v1/**",
            "--private-endpoint",
            "--workspace",
            "fin-strict",
        ])
        .expect("registry resource set private-endpoint should parse");
        match ep_cli.command {
            Commands::Registry(cmd) => match cmd.action {
                RegistrySubcommand::Resource(r) => match r.action {
                    RegistryResourceSubcommand::Set(args) => {
                        assert!(args.private_endpoint);
                        assert_eq!(args.workspaces, vec!["fin-strict"]);
                    }
                    other => panic!("unexpected resource action: {other:?}"),
                },
                other => panic!("unexpected registry action: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }

        for argv in [
            vec![
                "grimsel",
                "private",
                "status",
                "--workspace",
                "fin-strict",
                "--json",
            ],
            vec![
                "grimsel",
                "private",
                "enter",
                "--workspace",
                "fin-strict",
                "--session-id",
                "sess-1",
                "--work-dir",
                "/srv/work/priv",
                "--suspend-timeout-ms",
                "10000",
                "--strict",
                "--json",
            ],
            vec![
                "grimsel",
                "private",
                "seal",
                "--workspace",
                "fin-strict",
                "--session-id",
                "sess-1",
                "--work-dir",
                "/srv/work/priv",
                "--seal-seq",
                "2",
                "--json",
            ],
            vec![
                "grimsel",
                "private",
                "revert",
                "--workspace",
                "fin-strict",
                "--session-id",
                "sess-1",
                "--work-dir",
                "/srv/work/priv",
                "--no-seal",
                "--local-wipe",
                "--json",
            ],
            vec![
                "grimsel",
                "private",
                "sweep",
                "--workspace",
                "fin-strict",
                "--work-dir",
                "/srv/work/priv",
                "--local-wipe",
                "--json",
            ],
            vec![
                "grimsel",
                "private",
                "close",
                "--workspace",
                "fin-strict",
                "--session-id",
                "sess-1",
                "--force-wipe",
                "--json",
            ],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
        }

        // Conflicts with --file and invalid plane/missing required flags must fail parsing.
        assert!(
            Cli::try_parse_from([
                "grimsel",
                "registry",
                "agent",
                "set",
                "a1",
                "--file",
                "a.toml",
                "--plane",
                "private",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "grimsel",
                "registry",
                "agent",
                "set",
                "a1",
                "--plane",
                "secret",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "grimsel",
                "registry",
                "resource",
                "set",
                "r1",
                "--file",
                "r.toml",
                "--private-wipeable",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "grimsel",
                "private",
                "seal",
                "--workspace",
                "fin-strict",
                "--session-id",
                "sess-1",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "grimsel",
                "private",
                "revert",
                "--workspace",
                "fin-strict",
                "--session-id",
                "sess-1",
                "--local-wipe",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "grimsel",
                "private",
                "sweep",
                "--workspace",
                "fin-strict",
                "--local-wipe",
            ])
            .is_err()
        );
    }
}
