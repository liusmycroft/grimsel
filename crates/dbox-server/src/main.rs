use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use dbox_server::{
    AuthConfig, ControlPlaneConfig, DEFAULT_AUDIT_RETENTION_DAYS, DEFAULT_HEARTBEAT_TTL_SECS,
    DEFAULT_MAX_RETAINED_BYTES, DEFAULT_MAX_RETAINED_EVENTS, DEFAULT_POLICY_HISTORY_LIMIT,
    DelegationConfig, EgressBudgetConfig, HttpOptions, LayeredBootstrapConfig, LegacyIfcMigration,
    PdpConfig, PdpService, RegistryConfig, RetentionConfig, RoRuntimeCacheConfig,
    RolesBootstrapConfig, RuntimeControlsConfig, RuntimeOptions, ScopedToken, SecurityBenchOptions,
    SecurityConfig, build_router_with_options, load_mcp_schema_dir, load_policy_dir,
    parse_legacy_ifc_config_toml, parse_registry_config_toml, parse_roles_config_toml,
};

const ENV_LISTEN: &str = "GRIMSEL_LISTEN";
const ENV_DB: &str = "GRIMSEL_DB";
const ENV_POLICY: &str = "GRIMSEL_POLICY";
const ENV_ADMIN_KEY: &str = "GRIMSEL_ADMIN_KEY";
const ENV_ADMIN_TOKEN: &str = "DBOX_ADMIN_TOKEN";
const ENV_NODE_TOKEN: &str = "DBOX_NODE_TOKEN";
const ENV_AGENT_KEYS: &str = "GRIMSEL_AGENT_KEYS";
const ENV_SCOPED_TOKENS: &str = "DBOX_SCOPED_TOKENS";
const ENV_REGISTRY: &str = "GRIMSEL_REGISTRY";
const ENV_RUNTIME_CONTROLS: &str = "GRIMSEL_RUNTIME_CONTROLS";
const ENV_GRIMSEL_DELEGATION_KEY: &str = "GRIMSEL_DELEGATION_KEY";
const ENV_DELEGATION_KEY: &str = "DBOX_DELEGATION_KEY";
const ENV_GRIMSEL_IFC_CONFIG: &str = "GRIMSEL_IFC_CONFIG";
const ENV_IFC_CONFIG: &str = "DBOX_IFC_CONFIG";
const ENV_GRIMSEL_POLICY_DIR: &str = "GRIMSEL_POLICY_DIR";
const ENV_POLICY_DIR: &str = "DBOX_POLICY_DIR";
const ENV_GRIMSEL_MCP_SCHEMA_DIR: &str = "GRIMSEL_MCP_SCHEMA_DIR";
const ENV_GRIMSEL_ROLES_CONFIG: &str = "GRIMSEL_ROLES_CONFIG";
const ENV_ROLES_CONFIG: &str = "DBOX_ROLES_CONFIG";
const ENV_GRIMSEL_APPROVAL_KEY: &str = "GRIMSEL_APPROVAL_KEY";
const ENV_APPROVAL_KEY: &str = "DBOX_APPROVAL_KEY";
const ENV_GRIMSEL_CORS_ALLOW_ORIGINS: &str = "GRIMSEL_CORS_ALLOW_ORIGINS";
const ENV_CORS_ALLOW_ORIGINS: &str = "DBOX_CORS_ALLOW_ORIGINS";
const ENV_GRIMSEL_AUDIT_RETENTION_DAYS: &str = "GRIMSEL_AUDIT_RETENTION_DAYS";
const ENV_AUDIT_RETENTION_DAYS: &str = "DBOX_AUDIT_RETENTION_DAYS";
const ENV_GRIMSEL_HEARTBEAT_TTL_SECS: &str = "GRIMSEL_HEARTBEAT_TTL_SECS";
const ENV_HEARTBEAT_TTL_SECS: &str = "DBOX_HEARTBEAT_TTL_SECS";
const ENV_GRIMSEL_POLICY_HISTORY_LIMIT: &str = "GRIMSEL_POLICY_HISTORY_LIMIT";
const ENV_POLICY_HISTORY_LIMIT: &str = "DBOX_POLICY_HISTORY_LIMIT";
const ENV_GRIMSEL_MAX_RETAINED_EVENTS: &str = "GRIMSEL_MAX_RETAINED_EVENTS";
const ENV_MAX_RETAINED_EVENTS: &str = "DBOX_MAX_RETAINED_EVENTS";
const ENV_GRIMSEL_MAX_RETAINED_BYTES: &str = "GRIMSEL_MAX_RETAINED_BYTES";
const ENV_MAX_RETAINED_BYTES: &str = "DBOX_MAX_RETAINED_BYTES";
const ENV_GRIMSEL_RO_RUNTIME_PREFIXES: &str = "GRIMSEL_RO_RUNTIME_PREFIXES";
const ENV_RO_RUNTIME_PREFIXES: &str = "DBOX_RO_RUNTIME_PREFIXES";
const DEFAULT_DELEGATION_KID: &str = "k1";
const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_DB_PATH: &str = "./dbox-pdp.redb";
const DEFAULT_RETENTION_SECS: u64 = 3_600;
const DEFAULT_EGRESS_BUDGET_WINDOW_SECS: u64 = 60;

#[derive(Debug, Parser)]
#[command(name = "dbox-server", about = "Grimsel centralized Dogwood PDP server")]
struct Cli {
    /// Listen address (host:port; falls back to GRIMSEL_LISTEN; default 127.0.0.1:8080)
    #[arg(long)]
    listen: Option<String>,

    /// Path to persistent redb DurableLog file (falls back to GRIMSEL_DB; default ./dbox-pdp.redb)
    #[arg(long)]
    db: Option<PathBuf>,

    /// Run with an in-memory ephemeral DurableLog instead of a disk file
    #[arg(long)]
    ephemeral: bool,

    /// Optional initial Dogwood (.dw) policy file (mutually exclusive with --policy-dir; falls back to GRIMSEL_POLICY)
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Optional directory of layered Dogwood (.dw) policy documents (mutually exclusive with --policy; falls back to GRIMSEL_POLICY_DIR / DBOX_POLICY_DIR)
    #[arg(long = "policy-dir", value_name = "DIR")]
    policy_dir: Option<PathBuf>,

    /// Optional directory of per-tool MCP Cedar schema fragments (*.cedarschema; falls back to GRIMSEL_MCP_SCHEMA_DIR)
    #[arg(long = "mcp-schema-dir", value_name = "DIR")]
    mcp_schema_dir: Option<PathBuf>,

    /// Path to unified 2-block World Registry TOML file (falls back to GRIMSEL_REGISTRY)
    #[arg(long = "registry", value_name = "PATH")]
    registry: Option<PathBuf>,

    /// Path to optional operational runtime controls TOML file (falls back to GRIMSEL_RUNTIME_CONTROLS)
    #[arg(long = "runtime-controls", value_name = "PATH")]
    runtime_controls: Option<PathBuf>,

    /// Deprecated: legacy roles TOML file (use --registry / GRIMSEL_REGISTRY instead; falls back to GRIMSEL_ROLES_CONFIG / DBOX_ROLES_CONFIG)
    #[arg(long = "roles-config", value_name = "PATH")]
    roles_config: Option<PathBuf>,

    /// Override persisted policy/registry in the database with --policy, --policy-dir, --registry, or --roles-config
    #[arg(long)]
    override_policy: bool,

    /// Event retention window in seconds for retrospective policy updates (default 3600)
    #[arg(long)]
    retention_secs: Option<u64>,

    /// Per-group retained event admission limit; new events fail closed when reached (falls back to GRIMSEL_MAX_RETAINED_EVENTS / DBOX_MAX_RETAINED_EVENTS; default 100000)
    #[arg(long = "max-retained-events")]
    max_retained_events: Option<usize>,

    /// Per-group retained serialized byte admission limit; new events fail closed when reached (falls back to GRIMSEL_MAX_RETAINED_BYTES / DBOX_MAX_RETAINED_BYTES; default 67108864)
    #[arg(long = "max-retained-bytes")]
    max_retained_bytes: Option<usize>,

    /// Immutable read-only OS runtime path prefix (`/dir/`) or exact file eligible for ro_runtime_cacheable decisions (repeatable; replaces the defaults; falls back to comma-separated GRIMSEL_RO_RUNTIME_PREFIXES / DBOX_RO_RUNTIME_PREFIXES)
    #[arg(long = "ro-runtime-prefix", value_name = "PATH")]
    ro_runtime_prefixes: Vec<String>,

    /// Never issue ro_runtime_cacheable decisions
    #[arg(long = "disable-ro-runtime-cache", default_value_t = false)]
    disable_ro_runtime_cache: bool,

    /// Retention window in days for independent decision audit storage (0 disables pruning; falls back to GRIMSEL_AUDIT_RETENTION_DAYS / DBOX_AUDIT_RETENTION_DAYS)
    #[arg(long = "audit-retention-days")]
    audit_retention_days: Option<u64>,

    /// Agent heartbeat liveness TTL in seconds for online status (falls back to GRIMSEL_HEARTBEAT_TTL_SECS / DBOX_HEARTBEAT_TTL_SECS)
    #[arg(long = "heartbeat-ttl-secs")]
    heartbeat_ttl_secs: Option<u64>,

    /// Maximum number of policy history versions archived in META (falls back to GRIMSEL_POLICY_HISTORY_LIMIT / DBOX_POLICY_HISTORY_LIMIT)
    #[arg(long = "policy-history-limit")]
    policy_history_limit: Option<usize>,

    /// Allowed CORS origins (comma-separated or repeatable; use '*' for any origin; falls back to GRIMSEL_CORS_ALLOW_ORIGINS / DBOX_CORS_ALLOW_ORIGINS)
    #[arg(
        long = "cors-allow-origins",
        value_name = "ORIGINS",
        value_delimiter = ','
    )]
    cors_allow_origins: Vec<String>,

    /// Bearer Admin Key for administrative routes (falls back to GRIMSEL_ADMIN_KEY; compat alias --admin-token / DBOX_ADMIN_TOKEN)
    #[arg(long = "admin-key", alias = "admin-token", value_name = "KEY")]
    admin_key: Option<String>,

    /// Removed shared node token (supplying this flag fails closed with a migration error)
    #[arg(long = "node-token", hide = true)]
    node_token: Option<String>,

    /// Per-agent Bearer Agent Key bound to agent@workspace (repeatable; merged with GRIMSEL_AGENT_KEYS; compat alias --scoped-token / DBOX_SCOPED_TOKENS)
    #[arg(
        long = "agent-key",
        alias = "scoped-token",
        value_name = "KEY=AGENT@WORKSPACE"
    )]
    agent_keys: Vec<String>,

    /// Enable per-group concurrency-safe hard egress byte budget cap
    #[arg(long)]
    egress_budget_bytes: Option<u64>,

    /// Rolling window in seconds for the hard egress byte budget (must be > 0; default 60)
    #[arg(long)]
    egress_budget_window_secs: Option<u64>,

    /// Fixed per-request header overhead bytes reserved for each http:request under the egress budget
    #[arg(long, default_value_t = 0)]
    egress_budget_overhead_bytes: u64,

    /// Allow binding a non-loopback address without --admin-key
    #[arg(long, default_value_t = false)]
    allow_unauthenticated: bool,

    /// Delegation HMAC signing key as [KID=]SECRET (repeatable; first is active_kid, subsequent are verify-only; falls back to GRIMSEL_DELEGATION_KEY / DBOX_DELEGATION_KEY)
    #[arg(long = "delegation-key", value_name = "KEY")]
    delegation_keys: Vec<String>,

    /// Deprecated: legacy IFC TOML configuration file (use --registry / GRIMSEL_REGISTRY instead; falls back to GRIMSEL_IFC_CONFIG / DBOX_IFC_CONFIG)
    #[arg(long = "ifc-config", value_name = "PATH")]
    ifc_config: Option<PathBuf>,

    /// Deprecated: mark an agent ID as requiring delegation (prefer [[agents]].require_delegation in registry.toml)
    #[arg(long = "non-ambient-agent", value_name = "AGENT_ID")]
    non_ambient_agents: Vec<String>,

    /// HMAC key for single-use admin release approvals (falls back to GRIMSEL_APPROVAL_KEY / DBOX_APPROVAL_KEY, or delegation active key when omitted)
    #[arg(long = "approval-key", value_name = "KEY")]
    approval_key: Option<String>,

    /// Benchmark-only ablation preset (none|no-obligation|no-cedar-nt|post-record|post-allow-only|ephemeral-taint|naive-taint|no-declassify|no-precision-escapes|monolithic-taint|fail-closed-integ)
    #[arg(long, hide = true)]
    bench_ablation: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("dbox-server: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    // Shared node_token has been removed; fail closed with a clear migration error.
    reject_removed_node_token(cli.node_token.as_deref(), &env_lookup)?;

    let listen = resolve_string_with(cli.listen, ENV_LISTEN, DEFAULT_LISTEN_ADDR, &env_lookup)?;
    let db_path = resolve_optional_path_with(cli.db, ENV_DB, &env_lookup)?
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DB_PATH));
    let policy_path = resolve_optional_path_with(cli.policy, ENV_POLICY, &env_lookup)?;
    let policy_dir = resolve_optional_path_pair_with(
        cli.policy_dir,
        ENV_GRIMSEL_POLICY_DIR,
        ENV_POLICY_DIR,
        &env_lookup,
    )?;
    let mcp_schema_dir =
        resolve_optional_path_with(cli.mcp_schema_dir, ENV_GRIMSEL_MCP_SCHEMA_DIR, &env_lookup)?;
    let registry_path = resolve_optional_path_with(cli.registry, ENV_REGISTRY, &env_lookup)?;
    let runtime_controls_path =
        resolve_optional_path_with(cli.runtime_controls, ENV_RUNTIME_CONTROLS, &env_lookup)?;
    let rc_overrides = match runtime_controls_path.as_deref() {
        Some(path) => Some(load_runtime_controls_overrides(path)?),
        None => None,
    };
    let roles_config_path = resolve_optional_path_pair_with(
        cli.roles_config,
        ENV_GRIMSEL_ROLES_CONFIG,
        ENV_ROLES_CONFIG,
        &env_lookup,
    )?;
    if roles_config_path.is_some() {
        eprintln!(
            "dbox-server: warning: --roles-config / {ENV_GRIMSEL_ROLES_CONFIG} is deprecated; migrate to --registry / {ENV_REGISTRY}"
        );
    }

    validate_policy_flags(
        cli.override_policy,
        policy_path.as_deref(),
        policy_dir.as_deref(),
        registry_path.as_deref(),
        roles_config_path.as_deref(),
    )?;
    let retention_secs = cli
        .retention_secs
        .or_else(|| rc_overrides.as_ref().and_then(|o| o.retention_secs))
        .unwrap_or(DEFAULT_RETENTION_SECS);
    let egress_budget_bytes = cli.egress_budget_bytes.or_else(|| {
        rc_overrides
            .as_ref()
            .and_then(|o| o.egress_budget_max_bytes)
    });
    let egress_budget_window_secs = cli
        .egress_budget_window_secs
        .or_else(|| {
            rc_overrides
                .as_ref()
                .and_then(|o| o.egress_budget_window_secs)
        })
        .unwrap_or(DEFAULT_EGRESS_BUDGET_WINDOW_SECS);
    let egress_budget = resolve_egress_budget(
        egress_budget_bytes,
        egress_budget_window_secs,
        cli.egress_budget_overhead_bytes,
        retention_secs,
    )?;

    let auth = AuthConfig {
        admin_token: resolve_admin_key_with(cli.admin_key, &env_lookup)?,
        scoped_tokens: resolve_agent_keys_with(cli.agent_keys, &env_lookup)?,
    };
    auth.validate()?;
    check_listen_auth(&listen, &auth, cli.allow_unauthenticated)?;

    let initial_policy = match &policy_path {
        Some(path) => Some(
            std::fs::read_to_string(path)
                .map_err(|err| format!("failed to read policy file `{}`: {err}", path.display()))?,
        ),
        None => None,
    };
    let initial_documents = match &policy_dir {
        Some(dir) => Some(load_policy_dir(dir)?),
        None => None,
    };
    let initial_mcp_schemas = match &mcp_schema_dir {
        Some(dir) => Some(load_mcp_schema_dir(dir)?),
        None => None,
    };
    let roles_config = load_roles_config_from_path(roles_config_path.as_deref())?;
    let layered = LayeredBootstrapConfig {
        initial_documents,
        roles_config,
        initial_mcp_schemas,
    };

    if !cli.non_ambient_agents.is_empty() {
        eprintln!(
            "dbox-server: warning: --non-ambient-agent is deprecated; set require_delegation = true in registry.toml [[agents]]"
        );
    }
    let security = resolve_security_config_with(
        cli.delegation_keys,
        registry_path,
        runtime_controls_path,
        cli.ifc_config,
        cli.non_ambient_agents,
        cli.approval_key,
        &env_lookup,
    )?;
    let bench_options = parse_bench_ablation(cli.bench_ablation.as_deref())?;
    let control_plane = ControlPlaneConfig {
        audit_retention_days: resolve_non_negative_u64_pair_with(
            cli.audit_retention_days,
            "--audit-retention-days",
            ENV_GRIMSEL_AUDIT_RETENTION_DAYS,
            ENV_AUDIT_RETENTION_DAYS,
            rc_overrides
                .as_ref()
                .and_then(|o| o.audit_retention_days)
                .unwrap_or(DEFAULT_AUDIT_RETENTION_DAYS),
            &env_lookup,
        )?,
        heartbeat_ttl_secs: resolve_positive_u64_pair_with(
            cli.heartbeat_ttl_secs,
            "--heartbeat-ttl-secs",
            ENV_GRIMSEL_HEARTBEAT_TTL_SECS,
            ENV_HEARTBEAT_TTL_SECS,
            rc_overrides
                .as_ref()
                .and_then(|o| o.heartbeat_ttl_secs)
                .unwrap_or(DEFAULT_HEARTBEAT_TTL_SECS),
            &env_lookup,
        )?,
        policy_history_limit: resolve_positive_usize_pair_with(
            cli.policy_history_limit,
            "--policy-history-limit",
            ENV_GRIMSEL_POLICY_HISTORY_LIMIT,
            ENV_POLICY_HISTORY_LIMIT,
            rc_overrides
                .as_ref()
                .and_then(|o| o.policy_history_limit)
                .unwrap_or(DEFAULT_POLICY_HISTORY_LIMIT),
            &env_lookup,
        )?,
        ..ControlPlaneConfig::default()
    };
    let http_options = HttpOptions {
        cors_allow_origins: resolve_cors_origins_pair_with(
            cli.cors_allow_origins,
            ENV_GRIMSEL_CORS_ALLOW_ORIGINS,
            ENV_CORS_ALLOW_ORIGINS,
            &env_lookup,
        )?,
    };
    http_options.validate()?;

    let retention = resolve_retention_config_with_defaults(
        retention_secs,
        cli.max_retained_events,
        cli.max_retained_bytes,
        rc_overrides
            .as_ref()
            .and_then(|o| o.max_retained_events)
            .unwrap_or(DEFAULT_MAX_RETAINED_EVENTS),
        rc_overrides
            .as_ref()
            .and_then(|o| o.max_retained_bytes)
            .unwrap_or(DEFAULT_MAX_RETAINED_BYTES),
        &env_lookup,
    )?;
    let ro_runtime = resolve_ro_runtime_config_with_fallback(
        cli.ro_runtime_prefixes,
        cli.disable_ro_runtime_cache,
        rc_overrides
            .as_ref()
            .and_then(|o| o.ro_runtime_prefixes.as_deref()),
        &env_lookup,
    )?;
    let config = PdpConfig {
        db_path: if cli.ephemeral { None } else { Some(db_path) },
        initial_policy,
        override_policy: cli.override_policy,
        retention,
        egress_budget,
    };

    let service = Arc::new(PdpService::open_with_layered_config(
        config,
        RuntimeOptions {
            bench_options,
            ..RuntimeOptions::default()
        },
        security,
        control_plane,
        ro_runtime.clone(),
        layered,
    )?);
    let (_, health) = service.health();
    let has_admin_auth = auth.admin_token.is_some();
    let router = build_router_with_options(Arc::clone(&service), auth, http_options);

    let listener = tokio::net::TcpListener::bind(&listen).await?;
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() && !has_admin_auth && !cli.allow_unauthenticated {
        return Err(non_loopback_auth_error(addr).into());
    }

    eprintln!(
        "dbox-server listening on http://{addr} (generation={}, retained_events={}, retention_secs={}, max_retained_events={}, max_retained_bytes={}, ro_runtime_prefixes={})",
        health.generation,
        health.retained_events,
        health.retention_secs,
        retention.max_retained_events,
        retention.max_retained_bytes,
        ro_runtime.prefixes.join(",")
    );

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

fn is_valid_delegation_kid(kid: &str) -> bool {
    !kid.is_empty()
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn looks_like_padded_base64(spec: &str) -> bool {
    spec.len() >= 16 && spec.len().is_multiple_of(4) && spec.ends_with('=') && {
        let body = spec.trim_end_matches('=');
        let pad = spec.len() - body.len();
        (pad == 1 || pad == 2)
            && body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
    }
}

fn parse_delegation_key_spec(spec: &str) -> Result<(String, Vec<u8>), String> {
    if spec.is_empty() {
        return Err("delegation key must not be empty".to_string());
    }
    if looks_like_padded_base64(spec) {
        return Ok((DEFAULT_DELEGATION_KID.to_string(), spec.as_bytes().to_vec()));
    }
    if let Some((kid, secret)) = spec.split_once('=') {
        if kid.is_empty() {
            return Err("invalid delegation key id ``: must be non-empty".to_string());
        }
        if is_valid_delegation_kid(kid) {
            if secret.is_empty() {
                return Err(format!(
                    "invalid delegation key `{kid}`: secret must not be empty"
                ));
            }
            return Ok((kid.to_string(), secret.as_bytes().to_vec()));
        }
        if spec.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "invalid delegation key id `{kid}`: must match [A-Za-z0-9_-]+"
            ));
        }
        Ok((DEFAULT_DELEGATION_KID.to_string(), spec.as_bytes().to_vec()))
    } else {
        Ok((DEFAULT_DELEGATION_KID.to_string(), spec.as_bytes().to_vec()))
    }
}

fn parse_delegation_keys_csv(raw: &str, source: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    raw.split(',')
        .map(|entry| {
            parse_delegation_key_spec(entry.trim()).map_err(|err| format!("{source}: {err}"))
        })
        .collect()
}

fn build_delegation_config(
    key_entries: Vec<(String, Vec<u8>)>,
    non_ambient_agents: Vec<String>,
) -> Result<Option<DelegationConfig>, String> {
    let mut non_ambient = BTreeSet::new();
    for agent in non_ambient_agents {
        let trimmed = agent.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "invalid --non-ambient-agent `{agent}`: must be non-empty without whitespace or control characters"
            ));
        }
        non_ambient.insert(trimmed.to_string());
    }

    if key_entries.is_empty() && non_ambient.is_empty() {
        return Ok(None);
    }

    let mut active_kid = DEFAULT_DELEGATION_KID.to_string();
    let mut keys = BTreeMap::new();
    for (idx, (kid, secret)) in key_entries.into_iter().enumerate() {
        if idx == 0 {
            active_kid = kid.clone();
        }
        if keys.insert(kid.clone(), secret).is_some() {
            return Err(format!("duplicate delegation key id `{kid}`"));
        }
    }

    Ok(Some(DelegationConfig {
        active_kid,
        keys,
        non_ambient_agents: non_ambient,
        ..DelegationConfig::default()
    }))
}

fn lookup_env_pair(
    primary: &'static str,
    legacy: &'static str,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Option<(&'static str, String)>, String> {
    match lookup(primary) {
        Ok(raw) => Ok(Some((primary, raw))),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("invalid {primary}: value is not valid UTF-8"))
        }
        Err(std::env::VarError::NotPresent) => match lookup(legacy) {
            Ok(raw) => {
                if !raw.trim().is_empty() {
                    eprintln!("dbox-server: warning: {legacy} is deprecated; migrate to {primary}");
                }
                Ok(Some((legacy, raw)))
            }
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(format!("invalid {legacy}: value is not valid UTF-8"))
            }
        },
    }
}

fn resolve_delegation_keys_pair_with(
    cli_values: Vec<String>,
    primary_env: &'static str,
    legacy_env: &'static str,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    if !cli_values.is_empty() {
        return cli_values
            .into_iter()
            .map(|spec| {
                parse_delegation_key_spec(&spec).map_err(|err| format!("--delegation-key: {err}"))
            })
            .collect();
    }
    match lookup_env_pair(primary_env, legacy_env, lookup)? {
        Some((source, raw)) => parse_delegation_keys_csv(&raw, source),
        None => Ok(Vec::new()),
    }
}

fn reject_removed_node_token(
    cli_node_token: Option<&str>,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<(), String> {
    if cli_node_token.is_some() {
        return Err(
            "--node-token has been removed; shared node tokens are no longer supported. \
             Migrate to per-agent Agent Keys via POST /v1/keys, --agent-key, or GRIMSEL_AGENT_KEYS"
                .to_string(),
        );
    }
    match lookup(ENV_NODE_TOKEN) {
        Ok(_) => Err(format!(
            "{ENV_NODE_TOKEN} has been removed; shared node tokens are no longer supported. \
             Unset {ENV_NODE_TOKEN} and migrate to per-agent Agent Keys via POST /v1/keys, --agent-key, or {ENV_AGENT_KEYS}"
        )),
        Err(std::env::VarError::NotPresent) => Ok(()),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{ENV_NODE_TOKEN} has been removed; unset it and migrate to per-agent Agent Keys ({ENV_AGENT_KEYS})"
        )),
    }
}

fn load_registry_config(path: &Path) -> Result<RegistryConfig, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|err| format!("failed to read registry file `{}`: {err}", path.display()))?;
    parse_registry_config_toml(&raw)
}

fn resolve_legacy_ifc_config_pair_with(
    cli_path: Option<PathBuf>,
    primary_env: &'static str,
    legacy_env: &'static str,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Option<LegacyIfcMigration>, String> {
    let path = resolve_optional_path_pair_with(cli_path, primary_env, legacy_env, lookup)?;
    let Some(path) = path else {
        return Ok(None);
    };
    eprintln!(
        "dbox-server: warning: --ifc-config / {primary_env} (`{}`) is deprecated; migrate to unified --registry / {ENV_REGISTRY}",
        path.display()
    );
    let raw = std::fs::read_to_string(&path)
        .map_err(|err| format!("failed to read IFC config file `{}`: {err}", path.display()))?;
    let migrated = parse_legacy_ifc_config_toml(&raw)?;
    for warn in &migrated.warnings {
        eprintln!("dbox-server: warning: {warn}");
    }
    Ok(Some(migrated))
}

fn resolve_approval_key_pair_with(
    cli_value: Option<String>,
    primary_env: &'static str,
    legacy_env: &'static str,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Option<Vec<u8>>, String> {
    let (source, secret) = match cli_value {
        Some(v) => ("--approval-key", v),
        None => match lookup_env_pair(primary_env, legacy_env, lookup)? {
            Some((source, v)) => (source, v),
            None => return Ok(None),
        },
    };
    if secret.is_empty() {
        return Err(format!("invalid {source}: approval key must not be empty"));
    }
    Ok(Some(secret.into_bytes()))
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeControlsOverrides {
    max_objects: Option<usize>,
    max_task_ttl_secs: Option<u64>,
    spread_alert_threshold: Option<f64>,
    risk_threshold: Option<u32>,
    risk_window_secs: Option<u64>,
    egress_budget_max_bytes: Option<u64>,
    egress_budget_window_secs: Option<u64>,
    retention_secs: Option<u64>,
    max_retained_events: Option<usize>,
    max_retained_bytes: Option<usize>,
    ro_runtime_prefixes: Option<Vec<String>>,
    audit_retention_days: Option<u64>,
    heartbeat_ttl_secs: Option<u64>,
    policy_history_limit: Option<usize>,
    private_suspend_timeout_ms: Option<u64>,
    max_sealed_context_bytes: Option<usize>,
}

fn load_runtime_controls_overrides(path: &Path) -> Result<RuntimeControlsOverrides, String> {
    let raw = std::fs::read_to_string(path).map_err(|err| {
        format!(
            "failed to read runtime controls file `{}`: {err}",
            path.display()
        )
    })?;
    toml::from_str::<RuntimeControlsOverrides>(&raw).map_err(|err| {
        format!(
            "failed to parse runtime controls file `{}`: {err}",
            path.display()
        )
    })
}

fn apply_runtime_controls_overrides(
    controls: &mut RuntimeControlsConfig,
    delegation: &mut Option<DelegationConfig>,
    overrides: &RuntimeControlsOverrides,
) -> Result<(), String> {
    if let Some(max_objects) = overrides.max_objects {
        controls.max_objects = max_objects;
    }
    if let Some(max_task_ttl_secs) = overrides.max_task_ttl_secs {
        controls.max_task_ttl_secs = max_task_ttl_secs;
    }
    if let Some(spread_alert_threshold) = overrides.spread_alert_threshold {
        controls.spread_alert_threshold = spread_alert_threshold;
    }
    if let Some(risk_threshold) = overrides.risk_threshold {
        controls.risk_threshold = risk_threshold;
        if let Some(deleg) = delegation.as_mut() {
            deleg.risk_threshold = risk_threshold;
        }
    }
    if let Some(risk_window_secs) = overrides.risk_window_secs {
        controls.risk_window_secs = risk_window_secs;
        if let Some(deleg) = delegation.as_mut() {
            deleg.risk_window_ns = i64::try_from(risk_window_secs)
                .ok()
                .and_then(|s| s.checked_mul(1_000_000_000))
                .ok_or_else(|| {
                    "runtime_controls.risk_window_secs overflows nanosecond range".to_string()
                })?;
        }
    }
    if let Some(v) = overrides.egress_budget_max_bytes {
        controls.egress_budget_max_bytes = Some(v);
    }
    if let Some(v) = overrides.egress_budget_window_secs {
        controls.egress_budget_window_secs = Some(v);
    }
    if let Some(v) = overrides.retention_secs {
        controls.retention_secs = v;
    }
    if let Some(v) = overrides.max_retained_events {
        controls.max_retained_events = v;
    }
    if let Some(v) = overrides.max_retained_bytes {
        controls.max_retained_bytes = v;
    }
    if let Some(ref prefixes) = overrides.ro_runtime_prefixes {
        controls.ro_runtime_prefixes = prefixes.clone();
    }
    if let Some(v) = overrides.audit_retention_days {
        controls.audit_retention_days = v;
    }
    if let Some(v) = overrides.heartbeat_ttl_secs {
        controls.heartbeat_ttl_secs = v;
    }
    if let Some(v) = overrides.policy_history_limit {
        controls.policy_history_limit = v;
    }
    if let Some(v) = overrides.private_suspend_timeout_ms {
        controls.private_suspend_timeout_ms = Some(v);
    }
    if let Some(v) = overrides.max_sealed_context_bytes {
        controls.max_sealed_context_bytes = Some(v);
    }
    controls.validate()
}

#[cfg(test)]
fn resolve_security_config(
    delegation_keys: Vec<String>,
    registry_path: Option<PathBuf>,
    runtime_controls_path: Option<PathBuf>,
    ifc_config: Option<PathBuf>,
    non_ambient_agents: Vec<String>,
    approval_key: Option<String>,
) -> Result<SecurityConfig, String> {
    resolve_security_config_with(
        delegation_keys,
        registry_path,
        runtime_controls_path,
        ifc_config,
        non_ambient_agents,
        approval_key,
        &env_lookup,
    )
}

fn resolve_security_config_with(
    delegation_keys: Vec<String>,
    registry_path: Option<PathBuf>,
    runtime_controls_path: Option<PathBuf>,
    ifc_config: Option<PathBuf>,
    non_ambient_agents: Vec<String>,
    approval_key: Option<String>,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<SecurityConfig, String> {
    let key_entries = resolve_delegation_keys_pair_with(
        delegation_keys,
        ENV_GRIMSEL_DELEGATION_KEY,
        ENV_DELEGATION_KEY,
        lookup,
    )?;
    let mut delegation = build_delegation_config(key_entries, non_ambient_agents)?;
    let legacy_ifc = resolve_legacy_ifc_config_pair_with(
        ifc_config,
        ENV_GRIMSEL_IFC_CONFIG,
        ENV_IFC_CONFIG,
        lookup,
    )?;
    if registry_path.is_some() && legacy_ifc.is_some() {
        return Err(
            "--registry (or GRIMSEL_REGISTRY) and deprecated --ifc-config (or GRIMSEL_IFC_CONFIG / DBOX_IFC_CONFIG) are mutually exclusive"
                .to_string(),
        );
    }
    let (registry, legacy_sources, mut runtime_controls, ifc_enabled) =
        match (registry_path, legacy_ifc) {
            (Some(path), None) => (
                Some(load_registry_config(&path)?),
                Vec::new(),
                Some(RuntimeControlsConfig::default()),
                true,
            ),
            (None, Some(migrated)) => (
                Some(migrated.registry),
                migrated.legacy_sources,
                Some(migrated.runtime_controls),
                true,
            ),
            (None, None) => (None, Vec::new(), None, false),
            (Some(_), Some(_)) => unreachable!("checked above"),
        };
    if let Some(rc_path) = runtime_controls_path {
        let overrides = load_runtime_controls_overrides(&rc_path)?;
        let controls = runtime_controls.get_or_insert_with(RuntimeControlsConfig::default);
        apply_runtime_controls_overrides(controls, &mut delegation, &overrides)?;
    }
    let approval_key = resolve_approval_key_pair_with(
        approval_key,
        ENV_GRIMSEL_APPROVAL_KEY,
        ENV_APPROVAL_KEY,
        lookup,
    )?;
    Ok(SecurityConfig {
        delegation,
        registry,
        legacy_sources,
        runtime_controls,
        ifc_enabled,
        approval_key,
    })
}

fn parse_bench_ablation(mode: Option<&str>) -> Result<SecurityBenchOptions, String> {
    let Some(raw) = mode else {
        return Ok(SecurityBenchOptions::default());
    };
    match raw.trim() {
        "none" => Ok(SecurityBenchOptions::default()),
        "no-obligation" => Ok(SecurityBenchOptions {
            disable_obligations: true,
            ..SecurityBenchOptions::default()
        }),
        "no-cedar-nt" => Ok(SecurityBenchOptions {
            disable_cedar_nt: true,
            ..SecurityBenchOptions::default()
        }),
        "post-record" => Ok(SecurityBenchOptions {
            post_record_propagation: true,
            ..SecurityBenchOptions::default()
        }),
        "post-allow-only" => Ok(SecurityBenchOptions {
            defer_taint_to_record_only: true,
            ..SecurityBenchOptions::default()
        }),
        "ephemeral-taint" => Ok(SecurityBenchOptions {
            ephemeral_taint_only: true,
            ..SecurityBenchOptions::default()
        }),
        "naive-taint" => Ok(SecurityBenchOptions {
            disable_boundary_controls: true,
            ..SecurityBenchOptions::default()
        }),
        "no-declassify" => Ok(SecurityBenchOptions {
            disable_declassify_only: true,
            ..SecurityBenchOptions::default()
        }),
        "no-precision-escapes" => Ok(SecurityBenchOptions {
            disable_precision_escapes_only: true,
            ..SecurityBenchOptions::default()
        }),
        "monolithic-taint" => Ok(SecurityBenchOptions {
            monolithic_taint_meta: true,
            ..SecurityBenchOptions::default()
        }),
        "fail-closed-integ" => Ok(SecurityBenchOptions {
            fail_closed_unmatched_integ: true,
            ..SecurityBenchOptions::default()
        }),
        other => Err(format!(
            "invalid --bench-ablation `{other}`: expected one of none, no-obligation, no-cedar-nt, post-record, post-allow-only, ephemeral-taint, naive-taint, no-declassify, no-precision-escapes, monolithic-taint, fail-closed-integ"
        )),
    }
}

fn resolve_string_with(
    cli_value: Option<String>,
    env_key: &str,
    default: &str,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<String, String> {
    match cli_value {
        Some(v) => Ok(v),
        None => match lookup(env_key) {
            Ok(raw) if raw.trim().is_empty() => Ok(default.to_string()),
            Ok(raw) => Ok(raw.trim().to_string()),
            Err(std::env::VarError::NotPresent) => Ok(default.to_string()),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(format!("invalid {env_key}: value is not valid UTF-8"))
            }
        },
    }
}

fn resolve_optional_path_with(
    cli_path: Option<PathBuf>,
    env_key: &str,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Option<PathBuf>, String> {
    match cli_path {
        Some(p) => Ok(Some(p)),
        None => match lookup(env_key) {
            Ok(raw) if raw.trim().is_empty() => Ok(None),
            Ok(raw) => Ok(Some(PathBuf::from(raw.trim()))),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(format!("invalid {env_key}: value is not valid UTF-8"))
            }
        },
    }
}

fn resolve_optional_path_pair_with(
    cli_path: Option<PathBuf>,
    primary_env: &'static str,
    legacy_env: &'static str,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Option<PathBuf>, String> {
    if let Some(p) = cli_path {
        return Ok(Some(p));
    }
    match lookup_env_pair(primary_env, legacy_env, lookup)? {
        Some((_, raw)) if !raw.trim().is_empty() => Ok(Some(PathBuf::from(raw.trim()))),
        _ => Ok(None),
    }
}

fn load_roles_config_from_path(
    path: Option<&Path>,
) -> Result<Option<RolesBootstrapConfig>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    let raw = std::fs::read_to_string(path).map_err(|err| {
        format!(
            "failed to read roles config file `{}`: {err}",
            path.display()
        )
    })?;
    parse_roles_config_toml(&raw).map(Some)
}

fn validate_policy_flags(
    override_policy: bool,
    policy: Option<&Path>,
    policy_dir: Option<&Path>,
    registry: Option<&Path>,
    roles_config: Option<&Path>,
) -> Result<(), String> {
    if policy.is_some() && policy_dir.is_some() {
        return Err(
            "--policy and --policy-dir (or GRIMSEL_POLICY_DIR / DBOX_POLICY_DIR) are mutually exclusive"
                .to_string(),
        );
    }
    if override_policy
        && policy.is_none()
        && policy_dir.is_none()
        && registry.is_none()
        && roles_config.is_none()
    {
        return Err(
            "--override-policy requires --policy <path>, --policy-dir <dir>, --registry <path>, or --roles-config <path>"
                .to_string(),
        );
    }
    Ok(())
}

fn resolve_non_negative_u64_pair_with(
    cli_value: Option<u64>,
    _flag: &str,
    primary_env: &'static str,
    legacy_env: &'static str,
    default: u64,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<u64, String> {
    match cli_value {
        Some(v) => Ok(v),
        None => match lookup_env_pair(primary_env, legacy_env, lookup)? {
            Some((_, raw)) if raw.trim().is_empty() => Ok(default),
            Some((source, raw)) => raw
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid {source}: `{raw}` is not an integer")),
            None => Ok(default),
        },
    }
}

fn resolve_positive_u64_pair_with(
    cli_value: Option<u64>,
    flag: &str,
    primary_env: &'static str,
    legacy_env: &'static str,
    default: u64,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<u64, String> {
    let (source, val) = match cli_value {
        Some(v) => (flag, v),
        None => match lookup_env_pair(primary_env, legacy_env, lookup)? {
            Some((_, raw)) if raw.trim().is_empty() => return Ok(default),
            Some((source, raw)) => {
                let parsed = raw
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid {source}: `{raw}` is not an integer"))?;
                (source, parsed)
            }
            None => return Ok(default),
        },
    };
    if val == 0 {
        return Err(format!("{source} must be greater than 0"));
    }
    Ok(val)
}

/// Process-environment lookup used by production flag resolution.
fn env_lookup(key: &str) -> Result<String, std::env::VarError> {
    std::env::var(key)
}

/// Resolves a positive `usize` from the CLI flag, then `primary_env` / `legacy_env` via `lookup`,
/// then `default`.
fn resolve_positive_usize_pair_with(
    cli_value: Option<usize>,
    flag: &str,
    primary_env: &'static str,
    legacy_env: &'static str,
    default: usize,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<usize, String> {
    let (source, val) = match cli_value {
        Some(v) => (flag, v),
        None => match lookup_env_pair(primary_env, legacy_env, lookup)? {
            Some((_, raw)) if raw.trim().is_empty() => return Ok(default),
            Some((source, raw)) => {
                let parsed = raw
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid {source}: `{raw}` is not an integer"))?;
                (source, parsed)
            }
            None => return Ok(default),
        },
    };
    if val == 0 {
        return Err(format!("{source} must be greater than 0"));
    }
    Ok(val)
}

/// Builds [`RetentionConfig`] from `--retention-secs` and per-group admission limits
/// (`--max-retained-events` / `GRIMSEL_MAX_RETAINED_EVENTS` / `DBOX_MAX_RETAINED_EVENTS`,
/// `--max-retained-bytes` / `GRIMSEL_MAX_RETAINED_BYTES` / `DBOX_MAX_RETAINED_BYTES`).
#[cfg(test)]
fn resolve_retention_config(
    retention_secs: u64,
    max_retained_events: Option<usize>,
    max_retained_bytes: Option<usize>,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<RetentionConfig, String> {
    resolve_retention_config_with_defaults(
        retention_secs,
        max_retained_events,
        max_retained_bytes,
        DEFAULT_MAX_RETAINED_EVENTS,
        DEFAULT_MAX_RETAINED_BYTES,
        lookup,
    )
}

fn resolve_retention_config_with_defaults(
    retention_secs: u64,
    max_retained_events: Option<usize>,
    max_retained_bytes: Option<usize>,
    default_max_events: usize,
    default_max_bytes: usize,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<RetentionConfig, String> {
    Ok(RetentionConfig {
        retention_ns: retention_secs_to_ns(retention_secs),
        max_retained_events: resolve_positive_usize_pair_with(
            max_retained_events,
            "--max-retained-events",
            ENV_GRIMSEL_MAX_RETAINED_EVENTS,
            ENV_MAX_RETAINED_EVENTS,
            default_max_events,
            lookup,
        )?,
        max_retained_bytes: resolve_positive_usize_pair_with(
            max_retained_bytes,
            "--max-retained-bytes",
            ENV_GRIMSEL_MAX_RETAINED_BYTES,
            ENV_MAX_RETAINED_BYTES,
            default_max_bytes,
            lookup,
        )?,
        ..RetentionConfig::default()
    })
}

/// Builds [`RoRuntimeCacheConfig`] from repeatable `--ro-runtime-prefix` values (replacing the
/// defaults), else comma-separated `GRIMSEL_RO_RUNTIME_PREFIXES` / `DBOX_RO_RUNTIME_PREFIXES`,
/// else optional `--runtime-controls` prefixes, else the defaults; `--disable-ro-runtime-cache`
/// yields an empty list. Every prefix is validated.
#[cfg(test)]
fn resolve_ro_runtime_config(
    cli_prefixes: Vec<String>,
    disable: bool,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<RoRuntimeCacheConfig, String> {
    resolve_ro_runtime_config_with_fallback(cli_prefixes, disable, None, lookup)
}

fn resolve_ro_runtime_config_with_fallback(
    cli_prefixes: Vec<String>,
    disable: bool,
    rc_prefixes: Option<&[String]>,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<RoRuntimeCacheConfig, String> {
    if disable {
        return Ok(RoRuntimeCacheConfig::disabled());
    }
    let (source, prefixes) = if cli_prefixes.is_empty() {
        match lookup_env_pair(
            ENV_GRIMSEL_RO_RUNTIME_PREFIXES,
            ENV_RO_RUNTIME_PREFIXES,
            lookup,
        )? {
            Some((_, raw)) if raw.trim().is_empty() => match rc_prefixes {
                Some(p) => ("--runtime-controls", p.to_vec()),
                None => return Ok(RoRuntimeCacheConfig::default()),
            },
            Some((source, raw)) => (
                source,
                raw.split(',')
                    .map(|p| p.trim().to_string())
                    .collect::<Vec<_>>(),
            ),
            None => match rc_prefixes {
                Some(p) => ("--runtime-controls", p.to_vec()),
                None => return Ok(RoRuntimeCacheConfig::default()),
            },
        }
    } else {
        ("--ro-runtime-prefix", cli_prefixes)
    };
    let config = RoRuntimeCacheConfig { prefixes };
    config
        .validate()
        .map_err(|err| format!("{source}: {err}"))?;
    Ok(config)
}

fn resolve_cors_origins_pair_with(
    cli_values: Vec<String>,
    primary_env: &'static str,
    legacy_env: &'static str,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Vec<String>, String> {
    let mut origins = Vec::new();
    if !cli_values.is_empty() {
        for raw in cli_values {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                origins.push(trimmed.to_string());
            }
        }
        return Ok(origins);
    }
    if let Some((_, raw)) = lookup_env_pair(primary_env, legacy_env, lookup)? {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                origins.push(trimmed.to_string());
            }
        }
    }
    Ok(origins)
}

fn retention_secs_to_ns(retention_secs: u64) -> i64 {
    i64::try_from(Duration::from_secs(retention_secs).as_nanos()).unwrap_or(i64::MAX)
}

fn validate_egress_budget_retention(
    retention_secs: u64,
    window_secs: u64,
    budget: &EgressBudgetConfig,
) -> Result<(), String> {
    if retention_secs < window_secs {
        return Err(format!(
            "--retention-secs ({retention_secs}) must be >= --egress-budget-window-secs ({window_secs})"
        ));
    }
    let retention_ns = retention_secs_to_ns(retention_secs);
    let required_ns = budget.window_ns.max(budget.reservation_ttl_ns);
    if retention_ns < required_ns {
        return Err(format!(
            "--retention-secs ({retention_secs}, {retention_ns}ns) must cover egress budget window and reservation TTL (>= {required_ns}ns)"
        ));
    }
    Ok(())
}

fn resolve_egress_budget(
    max_bytes: Option<u64>,
    window_secs: u64,
    overhead_bytes: u64,
    retention_secs: u64,
) -> Result<Option<EgressBudgetConfig>, String> {
    let Some(max_bytes) = max_bytes else {
        return Ok(None);
    };
    if window_secs == 0 {
        return Err("--egress-budget-window-secs must be greater than 0".to_string());
    }
    let budget =
        EgressBudgetConfig::new(max_bytes, window_secs).with_header_overhead(overhead_bytes);
    validate_egress_budget_retention(retention_secs, window_secs, &budget)?;
    Ok(Some(budget))
}

fn is_valid_token_secret(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn parse_scoped_token(spec: &str) -> Result<ScopedToken, String> {
    let Some((token, identity)) = spec.split_once('=') else {
        return Err("invalid scoped token: expected format TOKEN=AGENT@GROUP".to_string());
    };
    if identity.contains('=') {
        return Err(
            "invalid scoped token: identity segment must not contain '=' (expected TOKEN=AGENT@GROUP)"
                .to_string(),
        );
    }
    let Some((agent_id, group_id)) = identity.split_once('@') else {
        return Err("invalid scoped token: expected format TOKEN=AGENT@GROUP".to_string());
    };
    if group_id.contains('@') {
        return Err(
            "invalid scoped token: group_id must not contain '@' (expected TOKEN=AGENT@GROUP)"
                .to_string(),
        );
    }
    if !is_valid_token_secret(token) {
        return Err(
            "invalid scoped token: token secret must be non-empty visible ASCII (0x21..=0x7e)"
                .to_string(),
        );
    }
    if agent_id.is_empty()
        || agent_id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(
            "invalid scoped token: agent_id must be non-empty and must not contain whitespace or control characters"
                .to_string(),
        );
    }
    if group_id.is_empty()
        || group_id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(
            "invalid scoped token: group_id must be non-empty and must not contain whitespace or control characters"
                .to_string(),
        );
    }
    Ok(ScopedToken {
        token: token.to_string(),
        agent_id: agent_id.to_string(),
        group_id: group_id.to_string(),
    })
}

fn parse_scoped_tokens_csv(raw: &str, source: &str) -> Result<Vec<ScopedToken>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    raw.split(',')
        .map(|entry| parse_scoped_token(entry.trim()).map_err(|err| format!("{source}: {err}")))
        .collect()
}

fn resolve_agent_keys_with(
    cli_values: Vec<String>,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Vec<ScopedToken>, String> {
    let mut tokens = match lookup(ENV_AGENT_KEYS) {
        Ok(raw) => parse_scoped_tokens_csv(&raw, ENV_AGENT_KEYS)?,
        Err(std::env::VarError::NotPresent) => Vec::new(),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!(
                "invalid {ENV_AGENT_KEYS}: value is not valid UTF-8"
            ));
        }
    };
    match lookup(ENV_SCOPED_TOKENS) {
        Ok(raw) if !raw.trim().is_empty() => {
            eprintln!(
                "dbox-server: warning: {ENV_SCOPED_TOKENS} is deprecated; migrate to {ENV_AGENT_KEYS}"
            );
            tokens.extend(parse_scoped_tokens_csv(&raw, ENV_SCOPED_TOKENS)?);
        }
        Ok(_) | Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!(
                "invalid {ENV_SCOPED_TOKENS}: value is not valid UTF-8"
            ));
        }
    }
    for spec in cli_values {
        tokens.push(parse_scoped_token(&spec).map_err(|err| format!("--agent-key: {err}"))?);
    }
    Ok(tokens)
}

fn resolve_admin_key_with(
    cli_value: Option<String>,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Option<String>, String> {
    let (source, token) = match cli_value {
        Some(value) => ("--admin-key", value),
        None => match lookup(ENV_ADMIN_KEY) {
            Ok(value) => (ENV_ADMIN_KEY, value),
            Err(std::env::VarError::NotPresent) => match lookup(ENV_ADMIN_TOKEN) {
                Ok(value) => {
                    eprintln!(
                        "dbox-server: warning: {ENV_ADMIN_TOKEN} is deprecated; migrate to {ENV_ADMIN_KEY}"
                    );
                    (ENV_ADMIN_TOKEN, value)
                }
                Err(std::env::VarError::NotPresent) => return Ok(None),
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(format!(
                        "invalid key in {ENV_ADMIN_TOKEN}: value is not valid UTF-8"
                    ));
                }
            },
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!(
                    "invalid key in {ENV_ADMIN_KEY}: value is not valid UTF-8"
                ));
            }
        },
    };
    if !is_valid_token_secret(&token) {
        return Err(format!(
            "invalid key for {source}: must be non-empty visible ASCII (0x21..=0x7e)"
        ));
    }
    Ok(Some(token))
}

#[cfg(test)]
fn resolve_token(
    cli_value: Option<String>,
    cli_flag: &str,
    env_key: &str,
) -> Result<Option<String>, String> {
    let (source, token) = match cli_value {
        Some(value) => (cli_flag, value),
        None => match std::env::var(env_key) {
            Ok(value) => (env_key, value),
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!(
                    "invalid token in {env_key}: value is not valid UTF-8"
                ));
            }
        },
    };
    if !is_valid_token_secret(&token) {
        return Err(format!(
            "invalid token for {source}: must be non-empty visible ASCII (0x21..=0x7e)"
        ));
    }
    Ok(Some(token))
}

fn check_listen_auth(
    listen: &str,
    auth: &AuthConfig,
    allow_unauthenticated: bool,
) -> Result<(), String> {
    auth.validate()?;
    if auth.admin_token.is_some() || allow_unauthenticated {
        return Ok(());
    }
    if let Ok(addr) = listen.parse::<SocketAddr>() {
        if !addr.ip().is_loopback() {
            return Err(non_loopback_auth_error(addr));
        }
        return Ok(());
    }
    if let Ok(addrs) = listen.to_socket_addrs() {
        for addr in addrs {
            if !addr.ip().is_loopback() {
                return Err(non_loopback_auth_error(addr));
            }
        }
    }
    Ok(())
}

fn non_loopback_auth_error(addr: SocketAddr) -> String {
    format!(
        "refusing to bind non-loopback address {addr} without authentication: \
         configure --admin-key (or {ENV_ADMIN_KEY}), or pass --allow-unauthenticated to explicitly opt out"
    )
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_loopback_listen_requires_admin_key_or_explicit_opt_out() {
        let no_auth = AuthConfig::default();
        let with_admin = AuthConfig {
            admin_token: Some("adm".to_string()),
            scoped_tokens: Vec::new(),
        };
        let scoped_only = AuthConfig {
            admin_token: None,
            scoped_tokens: vec![ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            }],
        };

        assert!(check_listen_auth("127.0.0.1:8080", &no_auth, false).is_ok());
        assert!(check_listen_auth("[::1]:8080", &no_auth, false).is_ok());
        // Agent keys without an admin key must fail even on loopback.
        assert!(check_listen_auth("127.0.0.1:8080", &scoped_only, false).is_err());
        assert!(check_listen_auth("127.0.0.1:8080", &scoped_only, true).is_err());

        for addr in ["0.0.0.0:8080", "[::]:8080", "192.168.1.10:8080"] {
            assert!(check_listen_auth(addr, &no_auth, false).is_err());
            assert!(check_listen_auth(addr, &scoped_only, false).is_err());
            assert!(check_listen_auth(addr, &with_admin, false).is_ok());
            assert!(check_listen_auth(addr, &no_auth, true).is_ok());
        }
    }

    #[test]
    fn removed_node_token_fails_closed_for_cli_and_env() {
        let empty_env = fake_env(&[]);
        assert!(reject_removed_node_token(None, &empty_env).is_ok());

        let cli_err = reject_removed_node_token(Some("shared-secret"), &empty_env).unwrap_err();
        assert!(cli_err.contains("--node-token"), "{cli_err}");
        assert!(cli_err.contains("GRIMSEL_AGENT_KEYS"), "{cli_err}");

        let env_set = fake_env(&[(ENV_NODE_TOKEN, "shared-env-secret")]);
        let env_err = reject_removed_node_token(None, &env_set).unwrap_err();
        assert!(env_err.contains(ENV_NODE_TOKEN), "{env_err}");
        assert!(env_err.contains("POST /v1/keys"), "{env_err}");

        let cli = Cli::try_parse_from(["dbox-server", "--node-token", "legacy-shared"])
            .expect("hidden --node-token flag parses so startup can emit migration error");
        assert!(reject_removed_node_token(cli.node_token.as_deref(), &empty_env).is_err());
    }

    #[test]
    fn admin_key_and_agent_keys_resolve_primary_and_legacy_env_vars() {
        const PRIMARY_ADMIN: &str = concat!("grk", "_adm_", "primary");
        const PRIMARY_AGENT_ENTRY: &str = concat!("grk", "_agt_", "1=coder@ws-1");
        let primary_env = fake_env(&[
            (ENV_ADMIN_KEY, PRIMARY_ADMIN),
            (ENV_AGENT_KEYS, PRIMARY_AGENT_ENTRY),
        ]);
        assert_eq!(
            resolve_admin_key_with(None, &primary_env).unwrap(),
            Some(PRIMARY_ADMIN.to_string())
        );
        let keys = resolve_agent_keys_with(Vec::new(), &primary_env).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].agent_id, "coder");

        let legacy_env = fake_env(&[
            (ENV_ADMIN_TOKEN, "legacy-adm"),
            (ENV_SCOPED_TOKENS, "legacy-tok=worker@ws-2"),
        ]);
        assert_eq!(
            resolve_admin_key_with(None, &legacy_env).unwrap(),
            Some("legacy-adm".to_string())
        );
        let compat_keys = resolve_agent_keys_with(Vec::new(), &legacy_env).unwrap();
        assert_eq!(compat_keys.len(), 1);
        assert_eq!(compat_keys[0].agent_id, "worker");
    }

    #[test]
    fn resolve_token_accepts_valid_and_absent_tokens() {
        assert_eq!(
            resolve_token(
                Some("cli-tok".to_string()),
                "--admin-token",
                "DBOX_NONEXISTENT_TEST_TOKEN",
            ),
            Ok(Some("cli-tok".to_string()))
        );
        assert_eq!(
            resolve_token(None, "--admin-token", "DBOX_NONEXISTENT_TEST_TOKEN"),
            Ok(None)
        );
    }

    #[test]
    fn resolve_token_rejects_empty_whitespace_and_control_chars() {
        for bad in [
            "",
            "   ",
            "abc def",
            "secret\n",
            "secret\r",
            "secret\t",
            "secret\0",
            "secret\x7f",
        ] {
            assert!(
                resolve_token(
                    Some(bad.to_string()),
                    "--admin-token",
                    "DBOX_NONEXISTENT_TEST_TOKEN",
                )
                .is_err(),
                "expected resolve_token to reject {bad:?}"
            );
        }
    }

    #[test]
    fn parse_scoped_token_accepts_valid_and_rejects_malformed_specs() {
        assert_eq!(
            parse_scoped_token("tok-1.abc_XYZ=agent-a@group-a"),
            Ok(ScopedToken {
                token: "tok-1.abc_XYZ".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            })
        );

        for bad in [
            "",
            "tok-only",
            "=agent-a@group-a",
            "tok=",
            "tok=agent-a",
            "tok=@group-a",
            "tok=agent-a@",
            "tok=agent-a@group-a@extra",
            "tok=a=b@group-a",
            "tok=agent-a@group=b",
            "tok 1=agent-a@group-a",
            "tok=agent a@group-a",
            "tok=agent-a@group a",
            " tok=agent-a@group-a",
            "tok=agent-a@group-a ",
            "tok\n=agent-a@group-a",
            "tok=agent\x00a@group-a",
            "tok=agent-a@group\r",
        ] {
            assert!(
                parse_scoped_token(bad).is_err(),
                "expected parse_scoped_token to reject {bad:?}"
            );
        }
    }

    #[test]
    fn parse_scoped_tokens_csv_parses_lists_and_rejects_empty_entries() {
        assert_eq!(
            parse_scoped_tokens_csv("", ENV_SCOPED_TOKENS),
            Ok(Vec::new())
        );
        assert_eq!(
            parse_scoped_tokens_csv("   ", ENV_SCOPED_TOKENS),
            Ok(Vec::new())
        );
        assert_eq!(
            parse_scoped_tokens_csv("t1=a1@g1, t2=a2@g2", ENV_SCOPED_TOKENS),
            Ok(vec![
                ScopedToken {
                    token: "t1".to_string(),
                    agent_id: "a1".to_string(),
                    group_id: "g1".to_string(),
                },
                ScopedToken {
                    token: "t2".to_string(),
                    agent_id: "a2".to_string(),
                    group_id: "g2".to_string(),
                },
            ])
        );
        assert!(parse_scoped_tokens_csv("t1=a1@g1,", ENV_SCOPED_TOKENS).is_err());
        assert!(parse_scoped_tokens_csv("t1=a1@g1,,t2=a2@g2", ENV_SCOPED_TOKENS).is_err());
        assert!(parse_scoped_tokens_csv("bad-spec", ENV_SCOPED_TOKENS).is_err());
    }

    #[test]
    fn auth_config_validate_rejects_missing_admin_key() {
        let scoped_without_admin = AuthConfig {
            admin_token: None,
            scoped_tokens: vec![parse_scoped_token("tok=a@g").expect("valid scoped token")],
        };
        assert!(scoped_without_admin.validate().is_err());

        let valid = AuthConfig {
            admin_token: Some("adm".to_string()),
            scoped_tokens: vec![parse_scoped_token("tok=a@g").expect("valid scoped token")],
        };
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn validate_policy_flags_enforces_mutual_exclusion_and_override_sources() {
        assert!(validate_policy_flags(false, None, None, None, None).is_ok());
        assert!(
            validate_policy_flags(false, Some(Path::new("policy.dw")), None, None, None).is_ok()
        );
        assert!(
            validate_policy_flags(true, Some(Path::new("policy.dw")), None, None, None).is_ok()
        );
        assert!(
            validate_policy_flags(true, None, Some(Path::new("policies/")), None, None).is_ok()
        );
        assert!(
            validate_policy_flags(true, None, None, Some(Path::new("registry.toml")), None).is_ok()
        );
        assert!(
            validate_policy_flags(true, None, None, None, Some(Path::new("roles.toml"))).is_ok()
        );
        assert!(
            validate_policy_flags(
                false,
                Some(Path::new("policy.dw")),
                Some(Path::new("policies/")),
                None,
                None,
            )
            .is_err()
        );
        assert!(validate_policy_flags(true, None, None, None, None).is_err());
    }

    #[test]
    fn cli_parses_policy_dir_and_roles_config_with_env_fallback() {
        let cli = Cli::try_parse_from([
            "dbox-server",
            "--policy-dir",
            "./policies",
            "--roles-config",
            "./roles.toml",
            "--override-policy",
        ])
        .expect("parse layered policy flags");
        assert_eq!(cli.policy_dir.as_deref(), Some(Path::new("./policies")));
        assert_eq!(cli.roles_config.as_deref(), Some(Path::new("./roles.toml")));
        assert!(cli.override_policy);

        let env = fake_env(&[
            (ENV_POLICY_DIR, " /etc/grimsel/policies "),
            (ENV_ROLES_CONFIG, "/etc/grimsel/roles.toml"),
        ]);
        assert_eq!(
            resolve_optional_path_with(None, ENV_POLICY_DIR, &env).unwrap(),
            Some(PathBuf::from("/etc/grimsel/policies"))
        );
        assert_eq!(
            resolve_optional_path_with(None, ENV_ROLES_CONFIG, &env).unwrap(),
            Some(PathBuf::from("/etc/grimsel/roles.toml"))
        );
        assert_eq!(
            resolve_optional_path_with(Some(PathBuf::from("cli-dir")), ENV_POLICY_DIR, &env)
                .unwrap(),
            Some(PathBuf::from("cli-dir"))
        );
        let blank = fake_env(&[(ENV_POLICY_DIR, "  ")]);
        assert_eq!(
            resolve_optional_path_with(None, ENV_POLICY_DIR, &blank).unwrap(),
            None
        );
    }

    #[test]
    fn token_parsers_reject_non_ascii_secrets() {
        assert_eq!(
            resolve_token(
                Some("!tok~123".to_string()),
                "--admin-token",
                "DBOX_NONEXISTENT_TEST_TOKEN",
            ),
            Ok(Some("!tok~123".to_string()))
        );
        assert_eq!(
            parse_scoped_token("!tok~123=agent-a@group-a"),
            Ok(ScopedToken {
                token: "!tok~123".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            })
        );

        for bad in ["tok-中文", "tok\u{00a0}", "tok-é"] {
            assert!(
                resolve_token(
                    Some(bad.to_string()),
                    "--admin-token",
                    "DBOX_NONEXISTENT_TEST_TOKEN",
                )
                .is_err(),
                "expected resolve_token to reject non-ASCII token {bad:?}"
            );
            assert!(
                parse_scoped_token(&format!("{bad}=agent-a@group-a")).is_err(),
                "expected parse_scoped_token to reject non-ASCII token {bad:?}"
            );
        }
    }

    #[test]
    fn resolve_egress_budget_validates_window_retention_overhead_and_cli_flags() {
        assert_eq!(resolve_egress_budget(None, 60, 0, 3600), Ok(None));
        assert_eq!(resolve_egress_budget(None, 0, 128, 10), Ok(None));
        assert_eq!(
            resolve_egress_budget(Some(1024), 60, 0, 3600),
            Ok(Some(
                EgressBudgetConfig::new(1024, 60).with_header_overhead(0)
            ))
        );
        assert_eq!(
            resolve_egress_budget(Some(1024), 60, 256, 3600),
            Ok(Some(
                EgressBudgetConfig::new(1024, 60).with_header_overhead(256)
            ))
        );
        assert_eq!(
            resolve_egress_budget(Some(0), 60, 0, 60),
            Ok(Some(EgressBudgetConfig::new(0, 60).with_header_overhead(0)))
        );
        assert!(resolve_egress_budget(Some(1024), 0, 0, 3600).is_err());
        assert!(resolve_egress_budget(Some(1024), 120, 0, 60).is_err());
        assert!(resolve_egress_budget(Some(1024), 60, 0, 0).is_err());

        let mut ttl_exceeds_retention = EgressBudgetConfig::new(1024, 10);
        ttl_exceeds_retention.reservation_ttl_ns = 60 * 1_000_000_000;
        assert!(validate_egress_budget_retention(30, 10, &ttl_exceeds_retention).is_err());

        let default_cli = Cli::try_parse_from(["dbox-server"]).expect("parse default cli");
        assert_eq!(default_cli.egress_budget_overhead_bytes, 0);

        let cli = Cli::try_parse_from([
            "dbox-server",
            "--admin-token",
            "adm",
            "--scoped-token",
            "t1=a1@g1",
            "--scoped-token",
            "t2=a2@g2",
            "--retention-secs",
            "120",
            "--egress-budget-bytes",
            "4096",
            "--egress-budget-window-secs",
            "30",
            "--egress-budget-overhead-bytes",
            "256",
        ])
        .expect("parse cli flags");
        assert_eq!(cli.agent_keys, vec!["t1=a1@g1", "t2=a2@g2"]);
        assert_eq!(cli.retention_secs, Some(120));
        assert_eq!(cli.egress_budget_bytes, Some(4096));
        assert_eq!(cli.egress_budget_window_secs, Some(30));
        assert_eq!(cli.egress_budget_overhead_bytes, 256);
        assert_eq!(
            resolve_egress_budget(
                cli.egress_budget_bytes,
                cli.egress_budget_window_secs
                    .unwrap_or(DEFAULT_EGRESS_BUDGET_WINDOW_SECS),
                cli.egress_budget_overhead_bytes,
                cli.retention_secs.unwrap_or(DEFAULT_RETENTION_SECS),
            ),
            Ok(Some(
                EgressBudgetConfig::new(4096, 30).with_header_overhead(256)
            ))
        );
    }

    #[test]
    fn cli_parses_delegation_keys_ifc_config_non_ambient_and_approval_key() {
        let example_ifc_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/ifc_config.toml");
        let cli = Cli::try_parse_from([
            "dbox-server",
            "--delegation-key",
            "k2=new-secret",
            "--delegation-key",
            "k1=old-secret",
            "--non-ambient-agent",
            "redactor",
            "--non-ambient-agent",
            "svc-tool",
            "--ifc-config",
            example_ifc_path.to_str().expect("utf-8 path"),
            "--approval-key",
            "appr-secret",
        ])
        .expect("parse security CLI flags");

        assert_eq!(cli.delegation_keys, vec!["k2=new-secret", "k1=old-secret"]);
        assert_eq!(cli.non_ambient_agents, vec!["redactor", "svc-tool"]);
        assert_eq!(cli.approval_key.as_deref(), Some("appr-secret"));

        let key_entries = cli
            .delegation_keys
            .iter()
            .map(|s| parse_delegation_key_spec(s))
            .collect::<Result<Vec<_>, _>>()
            .expect("parse delegation keys");
        let deleg = build_delegation_config(key_entries, cli.non_ambient_agents)
            .expect("build delegation config")
            .expect("delegation config present");
        assert_eq!(deleg.active_kid, "k2");
        assert_eq!(
            deleg.keys.get("k2").map(Vec::as_slice),
            Some(&b"new-secret"[..])
        );
        assert_eq!(
            deleg.keys.get("k1").map(Vec::as_slice),
            Some(&b"old-secret"[..])
        );
        assert!(deleg.non_ambient_agents.contains("redactor"));
        assert!(deleg.non_ambient_agents.contains("svc-tool"));

        let migrated = resolve_legacy_ifc_config_pair_with(
            cli.ifc_config,
            "GRIMSEL_NONEXISTENT_IFC_CONFIG",
            "DBOX_NONEXISTENT_IFC_CONFIG",
            &env_lookup,
        )
        .expect("load example legacy ifc config")
        .expect("migrated ifc config present");
        assert!(!migrated.registry.resources.is_empty());
        assert!(!migrated.warnings.is_empty());

        // Bare key defaults to kid "k1".
        assert_eq!(
            parse_delegation_key_spec("bare-secret"),
            Ok(("k1".to_string(), b"bare-secret".to_vec()))
        );
        // Reject malformed or duplicate delegation keys.
        assert!(parse_delegation_key_spec("").is_err());
        assert!(parse_delegation_key_spec("=secret").is_err());
        assert!(parse_delegation_key_spec("k1=").is_err());
        assert!(
            build_delegation_config(
                vec![
                    ("k1".to_string(), b"a".to_vec()),
                    ("k1".to_string(), b"b".to_vec()),
                ],
                Vec::new(),
            )
            .is_err()
        );
        // Non-ambient agents alone (without keys) still populate DelegationConfig.
        let non_ambient_only = build_delegation_config(Vec::new(), vec!["redactor".to_string()])
            .expect("valid non-ambient only")
            .expect("config present");
        assert!(non_ambient_only.keys.is_empty());
        assert!(non_ambient_only.non_ambient_agents.contains("redactor"));
    }

    #[test]
    fn cli_parses_hidden_bench_ablation_modes() {
        let default_cli = Cli::try_parse_from(["dbox-server"]).expect("parse default");
        assert_eq!(default_cli.bench_ablation, None);
        assert_eq!(
            parse_bench_ablation(default_cli.bench_ablation.as_deref()),
            Ok(SecurityBenchOptions::default())
        );
        // Dead user-facing `--fail-closed-unmatched-integ` flag has been removed.
        assert!(Cli::try_parse_from(["dbox-server", "--fail-closed-unmatched-integ"]).is_err());

        let cases = [
            ("none", SecurityBenchOptions::default()),
            (
                "no-obligation",
                SecurityBenchOptions {
                    disable_obligations: true,
                    ..SecurityBenchOptions::default()
                },
            ),
            (
                "no-cedar-nt",
                SecurityBenchOptions {
                    disable_cedar_nt: true,
                    ..SecurityBenchOptions::default()
                },
            ),
            (
                "post-record",
                SecurityBenchOptions {
                    post_record_propagation: true,
                    ..SecurityBenchOptions::default()
                },
            ),
            (
                "post-allow-only",
                SecurityBenchOptions {
                    defer_taint_to_record_only: true,
                    ..SecurityBenchOptions::default()
                },
            ),
            (
                "ephemeral-taint",
                SecurityBenchOptions {
                    ephemeral_taint_only: true,
                    ..SecurityBenchOptions::default()
                },
            ),
            (
                "naive-taint",
                SecurityBenchOptions {
                    disable_boundary_controls: true,
                    ..SecurityBenchOptions::default()
                },
            ),
            (
                "no-declassify",
                SecurityBenchOptions {
                    disable_declassify_only: true,
                    ..SecurityBenchOptions::default()
                },
            ),
            (
                "no-precision-escapes",
                SecurityBenchOptions {
                    disable_precision_escapes_only: true,
                    ..SecurityBenchOptions::default()
                },
            ),
            (
                "monolithic-taint",
                SecurityBenchOptions {
                    monolithic_taint_meta: true,
                    ..SecurityBenchOptions::default()
                },
            ),
            (
                "fail-closed-integ",
                SecurityBenchOptions {
                    fail_closed_unmatched_integ: true,
                    ..SecurityBenchOptions::default()
                },
            ),
        ];

        for (flag, expected) in cases {
            let cli = Cli::try_parse_from(["dbox-server", "--bench-ablation", flag])
                .expect("parse hidden ablation flag");
            assert_eq!(cli.bench_ablation.as_deref(), Some(flag));
            assert_eq!(
                parse_bench_ablation(cli.bench_ablation.as_deref()),
                Ok(expected)
            );
        }

        assert!(parse_bench_ablation(Some("unknown-mode")).is_err());
    }

    fn fake_env(
        vars: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&str) -> Result<String, std::env::VarError> {
        move |key| {
            vars.iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_string())
                .ok_or(std::env::VarError::NotPresent)
        }
    }

    #[test]
    fn retention_config_resolves_cli_env_defaults_and_rejects_zero() {
        let none = fake_env(&[]);
        let defaults = resolve_retention_config(3600, None, None, &none).expect("defaults");
        assert_eq!(defaults.max_retained_events, 100_000);
        assert_eq!(defaults.max_retained_bytes, 64 * 1024 * 1024);
        assert_eq!(defaults.retention_ns, retention_secs_to_ns(3600));
        assert_eq!(defaults.prune_batch, RetentionConfig::default().prune_batch);

        let env = fake_env(&[
            (ENV_MAX_RETAINED_EVENTS, " 250000 "),
            (ENV_MAX_RETAINED_BYTES, "268435456"),
        ]);
        let from_env = resolve_retention_config(120, None, None, &env).expect("env values");
        assert_eq!(from_env.max_retained_events, 250_000);
        assert_eq!(from_env.max_retained_bytes, 268_435_456);
        assert_eq!(from_env.retention_ns, retention_secs_to_ns(120));

        let cli = resolve_retention_config(120, Some(7), Some(4096), &env).expect("cli wins");
        assert_eq!(cli.max_retained_events, 7);
        assert_eq!(cli.max_retained_bytes, 4096);

        let blank = fake_env(&[
            (ENV_MAX_RETAINED_EVENTS, "  "),
            (ENV_MAX_RETAINED_BYTES, ""),
        ]);
        assert_eq!(
            resolve_retention_config(3600, None, None, &blank).unwrap(),
            defaults
        );

        let err = resolve_retention_config(3600, Some(0), None, &none).unwrap_err();
        assert!(
            err.contains("--max-retained-events must be greater than 0"),
            "{err}"
        );
        let err = resolve_retention_config(3600, None, Some(0), &none).unwrap_err();
        assert!(
            err.contains("--max-retained-bytes must be greater than 0"),
            "{err}"
        );
        let zero_env = fake_env(&[(ENV_MAX_RETAINED_EVENTS, "0")]);
        let err = resolve_retention_config(3600, None, None, &zero_env).unwrap_err();
        assert!(
            err.contains("DBOX_MAX_RETAINED_EVENTS must be greater than 0"),
            "{err}"
        );
        let zero_bytes_env = fake_env(&[(ENV_MAX_RETAINED_BYTES, "0")]);
        let err = resolve_retention_config(3600, None, None, &zero_bytes_env).unwrap_err();
        assert!(
            err.contains("DBOX_MAX_RETAINED_BYTES must be greater than 0"),
            "{err}"
        );
        let bad_env = fake_env(&[(ENV_MAX_RETAINED_BYTES, "64MiB")]);
        let err = resolve_retention_config(3600, None, None, &bad_env).unwrap_err();
        assert!(err.contains("is not an integer"), "{err}");
        let negative_env = fake_env(&[(ENV_MAX_RETAINED_EVENTS, "-1")]);
        assert!(resolve_retention_config(3600, None, None, &negative_env).is_err());
    }

    #[test]
    fn cli_parses_retention_limits_and_ro_runtime_flags() {
        let default_cli = Cli::try_parse_from(["dbox-server"]).expect("parse default");
        assert_eq!(default_cli.max_retained_events, None);
        assert_eq!(default_cli.max_retained_bytes, None);
        assert!(default_cli.ro_runtime_prefixes.is_empty());
        assert!(!default_cli.disable_ro_runtime_cache);

        let cli = Cli::try_parse_from([
            "dbox-server",
            "--retention-secs",
            "600",
            "--max-retained-events",
            "500000",
            "--max-retained-bytes",
            "536870912",
            "--ro-runtime-prefix",
            "/usr/lib/",
            "--ro-runtime-prefix",
            "/etc/ld.so.cache",
        ])
        .expect("parse retention flags");
        assert_eq!(cli.max_retained_events, Some(500_000));
        assert_eq!(cli.max_retained_bytes, Some(536_870_912));
        let none = fake_env(&[]);
        let retention = resolve_retention_config(
            cli.retention_secs.unwrap_or(DEFAULT_RETENTION_SECS),
            cli.max_retained_events,
            cli.max_retained_bytes,
            &none,
        )
        .expect("resolve parsed flags");
        assert_eq!(retention.max_retained_events, 500_000);
        assert_eq!(retention.max_retained_bytes, 536_870_912);
        assert_eq!(retention.retention_ns, retention_secs_to_ns(600));
        let ro = resolve_ro_runtime_config(cli.ro_runtime_prefixes, false, &none).unwrap();
        assert_eq!(ro.prefixes, vec!["/usr/lib/", "/etc/ld.so.cache"]);

        assert!(Cli::try_parse_from(["dbox-server", "--max-retained-events", "-5"]).is_err());
        assert!(Cli::try_parse_from(["dbox-server", "--max-retained-bytes", "abc"]).is_err());
        let zero = Cli::try_parse_from(["dbox-server", "--max-retained-events", "0"]).unwrap();
        assert!(resolve_retention_config(3600, zero.max_retained_events, None, &none).is_err());
    }

    #[test]
    fn ro_runtime_config_resolves_cli_env_disable_and_validates() {
        let none = fake_env(&[]);
        assert_eq!(
            resolve_ro_runtime_config(Vec::new(), false, &none).unwrap(),
            RoRuntimeCacheConfig::default()
        );
        assert!(
            resolve_ro_runtime_config(vec!["/usr/lib/".to_string()], true, &none)
                .unwrap()
                .prefixes
                .is_empty()
        );
        let env = fake_env(&[(ENV_RO_RUNTIME_PREFIXES, "/usr/lib/, /opt/py/lib/")]);
        assert_eq!(
            resolve_ro_runtime_config(Vec::new(), false, &env)
                .unwrap()
                .prefixes,
            vec!["/usr/lib/", "/opt/py/lib/"]
        );
        assert_eq!(
            resolve_ro_runtime_config(vec!["/lib/".to_string()], false, &env)
                .unwrap()
                .prefixes,
            vec!["/lib/"]
        );
        let blank = fake_env(&[(ENV_RO_RUNTIME_PREFIXES, " ")]);
        assert_eq!(
            resolve_ro_runtime_config(Vec::new(), false, &blank).unwrap(),
            RoRuntimeCacheConfig::default()
        );
        for bad in [
            "/",
            "/etc/",
            "/workspace/",
            "/tmp/",
            "relative/",
            "/usr/lib/../",
        ] {
            let err = resolve_ro_runtime_config(vec![bad.to_string()], false, &none).unwrap_err();
            assert!(err.starts_with("--ro-runtime-prefix:"), "{err}");
        }
        let bad_env = fake_env(&[(ENV_RO_RUNTIME_PREFIXES, "/usr/lib/,/home/")]);
        let err = resolve_ro_runtime_config(Vec::new(), false, &bad_env).unwrap_err();
        assert!(err.starts_with("DBOX_RO_RUNTIME_PREFIXES:"), "{err}");
        let empty_entry = fake_env(&[(ENV_RO_RUNTIME_PREFIXES, "/usr/lib/,,")]);
        assert!(resolve_ro_runtime_config(Vec::new(), false, &empty_entry).is_err());
    }

    #[test]
    fn removed_node_token_rejects_empty_and_whitespace_env_and_runtime_controls_merges() {
        for pairs in [
            &[(ENV_NODE_TOKEN, "")][..],
            &[(ENV_NODE_TOKEN, "   ")][..],
            &[(ENV_NODE_TOKEN, "\t\n")][..],
        ] {
            let env = fake_env(pairs);
            assert!(
                reject_removed_node_token(None, &env).is_err(),
                "DBOX_NODE_TOKEN={:?} must fail closed",
                pairs[0].1
            );
        }

        let tmp = tempfile::tempdir().unwrap();
        let rc_path = tmp.path().join("runtime-controls.toml");
        std::fs::write(
            &rc_path,
            r#"
max_objects = 2500
max_task_ttl_secs = 900
spread_alert_threshold = 0.25
risk_threshold = 3
risk_window_secs = 0
"#,
        )
        .unwrap();
        let reg_path = tmp.path().join("registry.toml");
        std::fs::write(
            &reg_path,
            r#"
[[agents]]
id = "agent-a"
roles = ["coder"]
"#,
        )
        .unwrap();

        let cli = Cli::try_parse_from([
            "dbox-server",
            "--registry",
            reg_path.to_str().unwrap(),
            "--runtime-controls",
            rc_path.to_str().unwrap(),
            "--delegation-key",
            "k1=secret-key-0123456789",
        ])
        .unwrap();
        let sec = resolve_security_config(
            cli.delegation_keys,
            cli.registry,
            cli.runtime_controls,
            cli.ifc_config,
            cli.non_ambient_agents,
            cli.approval_key,
        )
        .unwrap();
        let rc = sec.runtime_controls.expect("runtime_controls merged");
        assert_eq!(rc.max_objects, 2500);
        assert_eq!(rc.max_task_ttl_secs, 900);
        assert_eq!(rc.spread_alert_threshold, 0.25);
        assert_eq!(rc.risk_threshold, 3);
        assert_eq!(rc.risk_window_secs, 0);
        let deleg = sec.delegation.expect("delegation configured");
        assert_eq!(deleg.risk_threshold, 3);
        assert_eq!(deleg.risk_window_ns, 0);

        let bad_rc = tmp.path().join("bad-controls.toml");
        std::fs::write(&bad_rc, "unknown_knob = 42\n").unwrap();
        assert!(load_runtime_controls_overrides(&bad_rc).is_err());

        // Full 14-field RuntimeControlsConfig export round-trips cleanly through --runtime-controls.
        let full_rc = tmp.path().join("full-controls.toml");
        let exported = toml::to_string(&RuntimeControlsConfig::default()).unwrap();
        std::fs::write(&full_rc, &exported).unwrap();
        let parsed_full = load_runtime_controls_overrides(&full_rc)
            .expect("14-field RuntimeControlsConfig export must be accepted by --runtime-controls");
        assert_eq!(parsed_full.risk_threshold, Some(3));
        assert_eq!(parsed_full.risk_window_secs, Some(3_600));
        assert_eq!(parsed_full.audit_retention_days, Some(30));

        // Base64 delegation secrets containing `=` / `==` are preserved intact without KID corruption.
        let b64_pad2 = "YWJjZGVmZ2hpamtsbW5vcA==";
        assert_eq!(
            parse_delegation_key_spec(b64_pad2),
            Ok(("k1".to_string(), b64_pad2.as_bytes().to_vec()))
        );
        let b64_pad1 = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=";
        assert_eq!(
            parse_delegation_key_spec(b64_pad1),
            Ok(("k1".to_string(), b64_pad1.as_bytes().to_vec()))
        );
        assert_eq!(
            parse_delegation_key_spec(&format!("prod_v2={b64_pad2}")),
            Ok(("prod_v2".to_string(), b64_pad2.as_bytes().to_vec()))
        );

        // --audit-retention-days 0 is permitted via both CLI and GRIMSEL_* / DBOX_* env vars.
        let zero_audit_env = fake_env(&[(ENV_GRIMSEL_AUDIT_RETENTION_DAYS, "0")]);
        assert_eq!(
            resolve_non_negative_u64_pair_with(
                None,
                "--audit-retention-days",
                ENV_GRIMSEL_AUDIT_RETENTION_DAYS,
                ENV_AUDIT_RETENTION_DAYS,
                30,
                &zero_audit_env,
            ),
            Ok(0)
        );
        assert_eq!(
            resolve_non_negative_u64_pair_with(
                Some(0),
                "--audit-retention-days",
                ENV_GRIMSEL_AUDIT_RETENTION_DAYS,
                ENV_AUDIT_RETENTION_DAYS,
                30,
                &fake_env(&[]),
            ),
            Ok(0)
        );

        // GRIMSEL_* primary env vars take precedence over legacy DBOX_* env vars.
        let both_env = fake_env(&[
            (ENV_GRIMSEL_DELEGATION_KEY, "k2=primary-secret"),
            (ENV_DELEGATION_KEY, "k1=legacy-secret"),
            (ENV_GRIMSEL_APPROVAL_KEY, "primary-appr"),
            (ENV_APPROVAL_KEY, "legacy-appr"),
            (ENV_GRIMSEL_CORS_ALLOW_ORIGINS, "https://ui.example"),
            (ENV_CORS_ALLOW_ORIGINS, "https://old.example"),
        ]);
        let keys = resolve_delegation_keys_pair_with(
            Vec::new(),
            ENV_GRIMSEL_DELEGATION_KEY,
            ENV_DELEGATION_KEY,
            &both_env,
        )
        .unwrap();
        assert_eq!(keys, vec![("k2".to_string(), b"primary-secret".to_vec())]);
        // Explicit CLI --delegation-key overrides env cleanly without duplicate k1 error.
        let cli_override = resolve_delegation_keys_pair_with(
            vec!["k1=cli-secret".to_string()],
            ENV_GRIMSEL_DELEGATION_KEY,
            ENV_DELEGATION_KEY,
            &fake_env(&[(ENV_GRIMSEL_DELEGATION_KEY, "k1=env-secret")]),
        )
        .unwrap();
        assert_eq!(
            cli_override,
            vec![("k1".to_string(), b"cli-secret".to_vec())]
        );
        assert_eq!(
            resolve_approval_key_pair_with(
                None,
                ENV_GRIMSEL_APPROVAL_KEY,
                ENV_APPROVAL_KEY,
                &both_env,
            )
            .unwrap(),
            Some(b"primary-appr".to_vec())
        );
        assert_eq!(
            resolve_cors_origins_pair_with(
                Vec::new(),
                ENV_GRIMSEL_CORS_ALLOW_ORIGINS,
                ENV_CORS_ALLOW_ORIGINS,
                &both_env,
            )
            .unwrap(),
            vec!["https://ui.example".to_string()]
        );
    }
}
