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
    DelegationConfig, EgressBudgetConfig, HttpOptions, IfcConfig, PdpConfig, PdpService,
    RetentionConfig, RoRuntimeCacheConfig, RuntimeOptions, ScopedToken, SecurityBenchOptions,
    SecurityConfig, build_router_with_options, parse_ifc_config_toml,
};

const ENV_ADMIN_TOKEN: &str = "DBOX_ADMIN_TOKEN";
const ENV_NODE_TOKEN: &str = "DBOX_NODE_TOKEN";
const ENV_SCOPED_TOKENS: &str = "DBOX_SCOPED_TOKENS";
const ENV_DELEGATION_KEY: &str = "DBOX_DELEGATION_KEY";
const ENV_IFC_CONFIG: &str = "DBOX_IFC_CONFIG";
const ENV_APPROVAL_KEY: &str = "DBOX_APPROVAL_KEY";
const ENV_CORS_ALLOW_ORIGINS: &str = "DBOX_CORS_ALLOW_ORIGINS";
const ENV_AUDIT_RETENTION_DAYS: &str = "DBOX_AUDIT_RETENTION_DAYS";
const ENV_HEARTBEAT_TTL_SECS: &str = "DBOX_HEARTBEAT_TTL_SECS";
const ENV_POLICY_HISTORY_LIMIT: &str = "DBOX_POLICY_HISTORY_LIMIT";
const ENV_MAX_RETAINED_EVENTS: &str = "DBOX_MAX_RETAINED_EVENTS";
const ENV_MAX_RETAINED_BYTES: &str = "DBOX_MAX_RETAINED_BYTES";
const ENV_RO_RUNTIME_PREFIXES: &str = "DBOX_RO_RUNTIME_PREFIXES";
const DEFAULT_DELEGATION_KID: &str = "k1";

#[derive(Debug, Parser)]
#[command(name = "dbox-server", about = "Grimsel centralized Dogwood PDP server")]
struct Cli {
    /// Listen address (host:port)
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,

    /// Path to persistent redb DurableLog file
    #[arg(long, default_value = "./dbox-pdp.redb")]
    db: PathBuf,

    /// Run with an in-memory ephemeral DurableLog instead of a disk file
    #[arg(long)]
    ephemeral: bool,

    /// Optional initial Dogwood (.dw) policy file
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Override persisted policy in the database with --policy (requires --policy)
    #[arg(long)]
    override_policy: bool,

    /// Event retention window in seconds for retrospective policy updates
    #[arg(long, default_value_t = 3600)]
    retention_secs: u64,

    /// Per-group retained event admission limit; new events fail closed when reached (falls back to DBOX_MAX_RETAINED_EVENTS; default 100000)
    #[arg(long = "max-retained-events")]
    max_retained_events: Option<usize>,

    /// Per-group retained serialized byte admission limit; new events fail closed when reached (falls back to DBOX_MAX_RETAINED_BYTES; default 67108864)
    #[arg(long = "max-retained-bytes")]
    max_retained_bytes: Option<usize>,

    /// Immutable read-only OS runtime path prefix (`/dir/`) or exact file eligible for ro_runtime_cacheable decisions (repeatable; replaces the defaults; falls back to comma-separated DBOX_RO_RUNTIME_PREFIXES)
    #[arg(long = "ro-runtime-prefix", value_name = "PATH")]
    ro_runtime_prefixes: Vec<String>,

    /// Never issue ro_runtime_cacheable decisions
    #[arg(long = "disable-ro-runtime-cache", default_value_t = false)]
    disable_ro_runtime_cache: bool,

    /// Retention window in days for independent decision audit storage (falls back to DBOX_AUDIT_RETENTION_DAYS)
    #[arg(long = "audit-retention-days")]
    audit_retention_days: Option<u64>,

    /// Agent heartbeat liveness TTL in seconds for online status (falls back to DBOX_HEARTBEAT_TTL_SECS)
    #[arg(long = "heartbeat-ttl-secs")]
    heartbeat_ttl_secs: Option<u64>,

    /// Maximum number of policy history versions archived in META (falls back to DBOX_POLICY_HISTORY_LIMIT)
    #[arg(long = "policy-history-limit")]
    policy_history_limit: Option<usize>,

    /// Allowed CORS origins (comma-separated or repeatable; use '*' for any origin; falls back to DBOX_CORS_ALLOW_ORIGINS)
    #[arg(
        long = "cors-allow-origins",
        value_name = "ORIGINS",
        value_delimiter = ','
    )]
    cors_allow_origins: Vec<String>,

    /// Bearer token for admin policy updates (falls back to DBOX_ADMIN_TOKEN)
    #[arg(long)]
    admin_token: Option<String>,

    /// Shared Bearer token for mutually trusted node endpoints (falls back to DBOX_NODE_TOKEN, or --admin-token when unset; requires --admin-token)
    #[arg(long)]
    node_token: Option<String>,

    /// Per-node scoped Bearer token bound to a fixed agent@group identity (repeatable; merged with DBOX_SCOPED_TOKENS; requires --admin-token)
    #[arg(long = "scoped-token", value_name = "TOKEN=AGENT@GROUP")]
    scoped_tokens: Vec<String>,

    /// Enable per-group concurrency-safe hard egress byte budget cap
    #[arg(long)]
    egress_budget_bytes: Option<u64>,

    /// Rolling window in seconds for the hard egress byte budget (must be > 0)
    #[arg(long, default_value_t = 60)]
    egress_budget_window_secs: u64,

    /// Fixed per-request header overhead bytes reserved for each http:request under the egress budget
    #[arg(long, default_value_t = 0)]
    egress_budget_overhead_bytes: u64,

    /// Allow binding a non-loopback address without --admin-token
    #[arg(long, default_value_t = false)]
    allow_unauthenticated: bool,

    /// Delegation HMAC signing key as [KID=]SECRET (repeatable; first is active_kid, subsequent are verify-only; falls back to DBOX_DELEGATION_KEY)
    #[arg(long = "delegation-key", value_name = "KEY")]
    delegation_keys: Vec<String>,

    /// Path to IFC TOML configuration file (falls back to DBOX_IFC_CONFIG)
    #[arg(long = "ifc-config", value_name = "PATH")]
    ifc_config: Option<PathBuf>,

    /// Mark an agent ID as non-ambient (ambient=false; repeatable)
    #[arg(long = "non-ambient-agent", value_name = "AGENT_ID")]
    non_ambient_agents: Vec<String>,

    /// HMAC key for single-use admin approval tokens (falls back to DBOX_APPROVAL_KEY, or delegation active key when omitted)
    #[arg(long = "approval-key", value_name = "KEY")]
    approval_key: Option<String>,

    /// Benchmark-only ablation preset (none|no-obligation|no-cedar-nt|post-record|post-allow-only|ephemeral-taint|naive-taint|no-declassify|no-precision-escapes|monolithic-taint|fail-closed-integ)
    #[arg(long, hide = true)]
    bench_ablation: Option<String>,

    /// Fail closed on integrity defects for outbound actions matching no configured IFC sink rule
    #[arg(long = "fail-closed-unmatched-integ", default_value_t = false)]
    fail_closed_unmatched_integ: bool,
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

    validate_policy_flags(cli.override_policy, cli.policy.as_deref())?;
    let egress_budget = resolve_egress_budget(
        cli.egress_budget_bytes,
        cli.egress_budget_window_secs,
        cli.egress_budget_overhead_bytes,
        cli.retention_secs,
    )?;

    let auth = AuthConfig {
        admin_token: resolve_token(cli.admin_token, "--admin-token", ENV_ADMIN_TOKEN)?,
        node_token: resolve_token(cli.node_token, "--node-token", ENV_NODE_TOKEN)?,
        scoped_tokens: resolve_scoped_tokens(cli.scoped_tokens, ENV_SCOPED_TOKENS)?,
    };
    auth.validate()?;
    check_listen_auth(&cli.listen, &auth, cli.allow_unauthenticated)?;

    let initial_policy = match &cli.policy {
        Some(path) => Some(
            std::fs::read_to_string(path)
                .map_err(|err| format!("failed to read policy file `{}`: {err}", path.display()))?,
        ),
        None => None,
    };

    let security = resolve_security_config(
        cli.delegation_keys,
        cli.ifc_config,
        cli.non_ambient_agents,
        cli.approval_key,
    )?;
    let bench_options = resolve_bench_options(
        cli.bench_ablation.as_deref(),
        cli.fail_closed_unmatched_integ,
    )?;
    let control_plane = ControlPlaneConfig {
        audit_retention_days: resolve_positive_u64(
            cli.audit_retention_days,
            "--audit-retention-days",
            ENV_AUDIT_RETENTION_DAYS,
            DEFAULT_AUDIT_RETENTION_DAYS,
        )?,
        heartbeat_ttl_secs: resolve_positive_u64(
            cli.heartbeat_ttl_secs,
            "--heartbeat-ttl-secs",
            ENV_HEARTBEAT_TTL_SECS,
            DEFAULT_HEARTBEAT_TTL_SECS,
        )?,
        policy_history_limit: resolve_positive_usize(
            cli.policy_history_limit,
            "--policy-history-limit",
            ENV_POLICY_HISTORY_LIMIT,
            DEFAULT_POLICY_HISTORY_LIMIT,
        )?,
        ..ControlPlaneConfig::default()
    };
    let http_options = HttpOptions {
        cors_allow_origins: resolve_cors_origins(cli.cors_allow_origins, ENV_CORS_ALLOW_ORIGINS)?,
    };
    http_options.validate()?;

    let retention = resolve_retention_config(
        cli.retention_secs,
        cli.max_retained_events,
        cli.max_retained_bytes,
        &env_lookup,
    )?;
    let ro_runtime = resolve_ro_runtime_config(
        cli.ro_runtime_prefixes,
        cli.disable_ro_runtime_cache,
        &env_lookup,
    )?;
    let config = PdpConfig {
        db_path: if cli.ephemeral { None } else { Some(cli.db) },
        initial_policy,
        override_policy: cli.override_policy,
        retention,
        egress_budget,
    };

    let service = Arc::new(PdpService::open_with_ro_runtime_cache(
        config,
        RuntimeOptions {
            bench_options,
            ..RuntimeOptions::default()
        },
        security,
        control_plane,
        ro_runtime.clone(),
    )?);
    let (_, health) = service.health();
    let has_admin_auth = auth.admin_token.is_some();
    let router = build_router_with_options(Arc::clone(&service), auth, http_options);

    let listener = tokio::net::TcpListener::bind(&cli.listen).await?;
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

fn parse_delegation_key_spec(spec: &str) -> Result<(String, Vec<u8>), String> {
    if spec.is_empty() {
        return Err("delegation key must not be empty".to_string());
    }
    if let Some((kid, secret)) = spec.split_once('=') {
        let kid = kid.trim();
        if kid.is_empty() || kid.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "invalid delegation key id `{kid}`: must be non-empty without whitespace or control characters"
            ));
        }
        if secret.is_empty() {
            return Err(format!(
                "invalid delegation key `{kid}`: secret must not be empty"
            ));
        }
        Ok((kid.to_string(), secret.as_bytes().to_vec()))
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

fn resolve_delegation_keys(
    cli_values: Vec<String>,
    env_key: &str,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut entries = Vec::new();
    for spec in cli_values {
        entries.push(
            parse_delegation_key_spec(&spec).map_err(|err| format!("--delegation-key: {err}"))?,
        );
    }
    match std::env::var(env_key) {
        Ok(raw) => entries.extend(parse_delegation_keys_csv(&raw, env_key)?),
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("invalid {env_key}: value is not valid UTF-8"));
        }
    }
    Ok(entries)
}

fn resolve_ifc_config(
    cli_path: Option<PathBuf>,
    env_key: &str,
) -> Result<Option<IfcConfig>, String> {
    let path = match cli_path {
        Some(p) => Some(p),
        None => match std::env::var(env_key) {
            Ok(raw) if raw.trim().is_empty() => None,
            Ok(raw) => Some(PathBuf::from(raw)),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("invalid {env_key}: value is not valid UTF-8"));
            }
        },
    };
    let Some(path) = path else {
        return Ok(None);
    };
    let raw = std::fs::read_to_string(&path)
        .map_err(|err| format!("failed to read IFC config file `{}`: {err}", path.display()))?;
    parse_ifc_config_toml(&raw).map(Some)
}

fn resolve_approval_key(
    cli_value: Option<String>,
    env_key: &str,
) -> Result<Option<Vec<u8>>, String> {
    let (source, secret) = match cli_value {
        Some(v) => ("--approval-key", v),
        None => match std::env::var(env_key) {
            Ok(v) => (env_key, v),
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("invalid {env_key}: value is not valid UTF-8"));
            }
        },
    };
    if secret.is_empty() {
        return Err(format!("invalid {source}: approval key must not be empty"));
    }
    Ok(Some(secret.into_bytes()))
}

fn resolve_security_config(
    delegation_keys: Vec<String>,
    ifc_config: Option<PathBuf>,
    non_ambient_agents: Vec<String>,
    approval_key: Option<String>,
) -> Result<SecurityConfig, String> {
    let key_entries = resolve_delegation_keys(delegation_keys, ENV_DELEGATION_KEY)?;
    let delegation = build_delegation_config(key_entries, non_ambient_agents)?;
    let ifc = resolve_ifc_config(ifc_config, ENV_IFC_CONFIG)?;
    let approval_key = resolve_approval_key(approval_key, ENV_APPROVAL_KEY)?;
    Ok(SecurityConfig {
        delegation,
        ifc,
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

fn resolve_bench_options(
    mode: Option<&str>,
    fail_closed_unmatched_integ: bool,
) -> Result<SecurityBenchOptions, String> {
    let mut opts = parse_bench_ablation(mode)?;
    if fail_closed_unmatched_integ {
        opts.fail_closed_unmatched_integ = true;
    }
    Ok(opts)
}

fn validate_policy_flags(override_policy: bool, policy: Option<&Path>) -> Result<(), String> {
    if override_policy && policy.is_none() {
        return Err("--override-policy requires --policy <path>".to_string());
    }
    Ok(())
}

fn resolve_positive_u64(
    cli_value: Option<u64>,
    flag: &str,
    env_key: &str,
    default: u64,
) -> Result<u64, String> {
    let (source, val) = match cli_value {
        Some(v) => (flag, v),
        None => match std::env::var(env_key) {
            Ok(raw) if raw.trim().is_empty() => return Ok(default),
            Ok(raw) => {
                let parsed = raw
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid {env_key}: `{raw}` is not an integer"))?;
                (env_key, parsed)
            }
            Err(std::env::VarError::NotPresent) => return Ok(default),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("invalid {env_key}: value is not valid UTF-8"));
            }
        },
    };
    if val == 0 {
        return Err(format!("{source} must be greater than 0"));
    }
    Ok(val)
}

fn resolve_positive_usize(
    cli_value: Option<usize>,
    flag: &str,
    env_key: &str,
    default: usize,
) -> Result<usize, String> {
    resolve_positive_usize_with(cli_value, flag, env_key, default, &env_lookup)
}

/// Process-environment lookup used by production flag resolution.
fn env_lookup(key: &str) -> Result<String, std::env::VarError> {
    std::env::var(key)
}

/// Resolves a positive `usize` from the CLI flag, then `env_key` via `lookup`, then `default`.
fn resolve_positive_usize_with(
    cli_value: Option<usize>,
    flag: &str,
    env_key: &str,
    default: usize,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<usize, String> {
    let (source, val) = match cli_value {
        Some(v) => (flag, v),
        None => match lookup(env_key) {
            Ok(raw) if raw.trim().is_empty() => return Ok(default),
            Ok(raw) => {
                let parsed = raw
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid {env_key}: `{raw}` is not an integer"))?;
                (env_key, parsed)
            }
            Err(std::env::VarError::NotPresent) => return Ok(default),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!("invalid {env_key}: value is not valid UTF-8"));
            }
        },
    };
    if val == 0 {
        return Err(format!("{source} must be greater than 0"));
    }
    Ok(val)
}

/// Builds [`RetentionConfig`] from `--retention-secs` and the per-group admission limits
/// (`--max-retained-events` / `DBOX_MAX_RETAINED_EVENTS`, `--max-retained-bytes` /
/// `DBOX_MAX_RETAINED_BYTES`), rejecting zero limits.
fn resolve_retention_config(
    retention_secs: u64,
    max_retained_events: Option<usize>,
    max_retained_bytes: Option<usize>,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<RetentionConfig, String> {
    Ok(RetentionConfig {
        retention_ns: retention_secs_to_ns(retention_secs),
        max_retained_events: resolve_positive_usize_with(
            max_retained_events,
            "--max-retained-events",
            ENV_MAX_RETAINED_EVENTS,
            DEFAULT_MAX_RETAINED_EVENTS,
            lookup,
        )?,
        max_retained_bytes: resolve_positive_usize_with(
            max_retained_bytes,
            "--max-retained-bytes",
            ENV_MAX_RETAINED_BYTES,
            DEFAULT_MAX_RETAINED_BYTES,
            lookup,
        )?,
        ..RetentionConfig::default()
    })
}

/// Builds [`RoRuntimeCacheConfig`] from repeatable `--ro-runtime-prefix` values (replacing the
/// defaults), else comma-separated `DBOX_RO_RUNTIME_PREFIXES`, else the defaults;
/// `--disable-ro-runtime-cache` yields an empty list. Every prefix is validated.
fn resolve_ro_runtime_config(
    cli_prefixes: Vec<String>,
    disable: bool,
    lookup: &dyn Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<RoRuntimeCacheConfig, String> {
    if disable {
        return Ok(RoRuntimeCacheConfig::disabled());
    }
    let (source, prefixes) = if cli_prefixes.is_empty() {
        match lookup(ENV_RO_RUNTIME_PREFIXES) {
            Ok(raw) if raw.trim().is_empty() => return Ok(RoRuntimeCacheConfig::default()),
            Ok(raw) => (
                ENV_RO_RUNTIME_PREFIXES,
                raw.split(',')
                    .map(|p| p.trim().to_string())
                    .collect::<Vec<_>>(),
            ),
            Err(std::env::VarError::NotPresent) => return Ok(RoRuntimeCacheConfig::default()),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(format!(
                    "invalid {ENV_RO_RUNTIME_PREFIXES}: value is not valid UTF-8"
                ));
            }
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

fn resolve_cors_origins(cli_values: Vec<String>, env_key: &str) -> Result<Vec<String>, String> {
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
    match std::env::var(env_key) {
        Ok(raw) => {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    origins.push(trimmed.to_string());
                }
            }
            Ok(origins)
        }
        Err(std::env::VarError::NotPresent) => Ok(origins),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("invalid {env_key}: value is not valid UTF-8"))
        }
    }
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

fn resolve_scoped_tokens(
    cli_values: Vec<String>,
    env_key: &str,
) -> Result<Vec<ScopedToken>, String> {
    let mut tokens = match std::env::var(env_key) {
        Ok(raw) => parse_scoped_tokens_csv(&raw, env_key)?,
        Err(std::env::VarError::NotPresent) => Vec::new(),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("invalid {env_key}: value is not valid UTF-8"));
        }
    };
    for spec in cli_values {
        tokens.push(parse_scoped_token(&spec).map_err(|err| format!("--scoped-token: {err}"))?);
    }
    Ok(tokens)
}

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
         configure --admin-token (or {ENV_ADMIN_TOKEN}), or pass --allow-unauthenticated to explicitly opt out"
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
    fn non_loopback_listen_requires_admin_token_or_explicit_opt_out() {
        let no_auth = AuthConfig::default();
        let with_admin = AuthConfig {
            admin_token: Some("adm".to_string()),
            node_token: None,
            scoped_tokens: Vec::new(),
        };
        let node_only = AuthConfig {
            admin_token: None,
            node_token: Some("nod".to_string()),
            scoped_tokens: Vec::new(),
        };
        let scoped_only = AuthConfig {
            admin_token: None,
            node_token: None,
            scoped_tokens: vec![ScopedToken {
                token: "tok-a".to_string(),
                agent_id: "agent-a".to_string(),
                group_id: "group-a".to_string(),
            }],
        };

        assert!(check_listen_auth("127.0.0.1:8080", &no_auth, false).is_ok());
        assert!(check_listen_auth("[::1]:8080", &no_auth, false).is_ok());
        // B3: node_token or scoped_tokens without admin_token must fail even on loopback.
        assert!(check_listen_auth("127.0.0.1:8080", &node_only, false).is_err());
        assert!(check_listen_auth("127.0.0.1:8080", &node_only, true).is_err());
        assert!(check_listen_auth("127.0.0.1:8080", &scoped_only, false).is_err());
        assert!(check_listen_auth("127.0.0.1:8080", &scoped_only, true).is_err());

        for addr in ["0.0.0.0:8080", "[::]:8080", "192.168.1.10:8080"] {
            assert!(check_listen_auth(addr, &no_auth, false).is_err());
            assert!(check_listen_auth(addr, &node_only, false).is_err());
            assert!(check_listen_auth(addr, &scoped_only, false).is_err());
            assert!(check_listen_auth(addr, &with_admin, false).is_ok());
            assert!(check_listen_auth(addr, &no_auth, true).is_ok());
        }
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
    fn auth_config_validate_rejects_b3_missing_admin_token() {
        let node_without_admin = AuthConfig {
            admin_token: None,
            node_token: Some("nod".to_string()),
            scoped_tokens: Vec::new(),
        };
        assert!(node_without_admin.validate().is_err());

        let scoped_without_admin = AuthConfig {
            admin_token: None,
            node_token: None,
            scoped_tokens: vec![parse_scoped_token("tok=a@g").expect("valid scoped token")],
        };
        assert!(scoped_without_admin.validate().is_err());

        let valid = AuthConfig {
            admin_token: Some("adm".to_string()),
            node_token: None,
            scoped_tokens: vec![parse_scoped_token("tok=a@g").expect("valid scoped token")],
        };
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn validate_policy_flags_rejects_override_without_policy() {
        assert!(validate_policy_flags(false, None).is_ok());
        assert!(validate_policy_flags(false, Some(Path::new("policy.dw"))).is_ok());
        assert!(validate_policy_flags(true, Some(Path::new("policy.dw"))).is_ok());
        assert_eq!(
            validate_policy_flags(true, None),
            Err("--override-policy requires --policy <path>".to_string())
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
        assert_eq!(cli.scoped_tokens, vec!["t1=a1@g1", "t2=a2@g2"]);
        assert_eq!(cli.retention_secs, 120);
        assert_eq!(cli.egress_budget_bytes, Some(4096));
        assert_eq!(cli.egress_budget_window_secs, 30);
        assert_eq!(cli.egress_budget_overhead_bytes, 256);
        assert_eq!(
            resolve_egress_budget(
                cli.egress_budget_bytes,
                cli.egress_budget_window_secs,
                cli.egress_budget_overhead_bytes,
                cli.retention_secs,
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

        let ifc = resolve_ifc_config(cli.ifc_config, "DBOX_NONEXISTENT_IFC_CONFIG")
            .expect("load example ifc config")
            .expect("ifc config present");
        assert_eq!(ifc.sources.len(), 3);
        assert_eq!(ifc.sinks.len(), 4);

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
        assert!(!default_cli.fail_closed_unmatched_integ);
        assert_eq!(
            resolve_bench_options(
                default_cli.bench_ablation.as_deref(),
                default_cli.fail_closed_unmatched_integ,
            ),
            Ok(SecurityBenchOptions::default())
        );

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
            assert!(!cli.fail_closed_unmatched_integ);
            assert_eq!(
                parse_bench_ablation(cli.bench_ablation.as_deref()),
                Ok(expected)
            );
            assert_eq!(
                resolve_bench_options(
                    cli.bench_ablation.as_deref(),
                    cli.fail_closed_unmatched_integ,
                ),
                Ok(expected)
            );
        }

        // Composable `--fail-closed-unmatched-integ` standalone and combined with `--bench-ablation`.
        let standalone =
            Cli::try_parse_from(["dbox-server", "--fail-closed-unmatched-integ"]).unwrap();
        assert!(standalone.fail_closed_unmatched_integ);
        assert_eq!(
            resolve_bench_options(
                standalone.bench_ablation.as_deref(),
                standalone.fail_closed_unmatched_integ,
            ),
            Ok(SecurityBenchOptions {
                fail_closed_unmatched_integ: true,
                ..SecurityBenchOptions::default()
            })
        );

        let combined = Cli::try_parse_from([
            "dbox-server",
            "--bench-ablation",
            "no-declassify",
            "--fail-closed-unmatched-integ",
        ])
        .unwrap();
        assert_eq!(
            resolve_bench_options(
                combined.bench_ablation.as_deref(),
                combined.fail_closed_unmatched_integ,
            ),
            Ok(SecurityBenchOptions {
                disable_declassify_only: true,
                fail_closed_unmatched_integ: true,
                ..SecurityBenchOptions::default()
            })
        );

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
            cli.retention_secs,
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
}
