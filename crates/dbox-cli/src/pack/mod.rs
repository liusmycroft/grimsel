//! Generic Policy Pack engine and `grimsel pack` CLI subcommand group.
//!
//! Supported subcommands: `list`, `inspect`, `init`, `verify`, `apply`, `export`, `status`, `detach`.

pub mod apply;
pub mod catalog;
pub mod manifest;
pub mod render;
pub mod values;
pub mod verify;
pub mod wizard;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand, ValueEnum};
use dbox_proto::BundleApplyMode;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::http_client::HttpClient;
use crate::pack::apply::{
    PackApplyOptions, PackDetachOptions, PackExportOptions, build_runtime_control_hints,
    build_sandbox_mount_hints, format_pack_apply, format_pack_detach, format_pack_export,
    format_pack_status, run_pack_apply, run_pack_detach, run_pack_export, run_pack_status,
};
use crate::pack::catalog::{list_builtin_packs, load_pack};
use crate::pack::manifest::{PackManifest, PackShelf};
use crate::pack::values::format_param_value_display;
use crate::pack::verify::{PackVerifyOptions, format_pack_verify, run_pack_verify};
use crate::pack::wizard::{PackInitOptions, format_pack_init, run_pack_init};
use crate::paths::HomeLayout;
use crate::sys::CommandRunner;

/// Clap-compatible wrapper for [`BundleApplyMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliBundleApplyMode {
    Replace,
    Merge,
}

impl From<CliBundleApplyMode> for BundleApplyMode {
    fn from(value: CliBundleApplyMode) -> Self {
        match value {
            CliBundleApplyMode::Replace => BundleApplyMode::Replace,
            CliBundleApplyMode::Merge => BundleApplyMode::Merge,
        }
    }
}

/// Top-level `grimsel pack` command.
#[derive(Debug, Args)]
pub struct PackCommand {
    #[command(subcommand)]
    pub action: PackSubcommand,
}

/// Arguments for `grimsel pack apply`.
#[derive(Debug, Args)]
pub struct PackApplyArgs {
    /// Built-in pack ID or local policy pack directory path
    pub pack: String,

    /// Path to a pack-values.toml parameter file
    #[arg(long)]
    pub values: Option<PathBuf>,

    /// Parameter override in `key=value` format (repeatable; list params accept comma-separated or repeated flags)
    #[arg(long = "param")]
    pub params: Vec<String>,

    /// Grimsel PDP base URL (falls back to GRIMSEL_SERVER_URL, GRIMSEL_PDP_URL, DBOX_PDP_URL, state.json, or http://127.0.0.1:8080)
    #[arg(
        long = "pdp-url",
        alias = "url",
        alias = "server-url",
        alias = "grimsel-url",
        alias = "pdp"
    )]
    pub pdp_url: Option<String>,

    /// Grimsel Admin Key (falls back to GRIMSEL_ADMIN_KEY, GRIMSEL_ADMIN_TOKEN, DBOX_ADMIN_TOKEN, or local credentials)
    #[arg(long = "admin-key", alias = "key", alias = "token")]
    pub admin_key: Option<String>,

    /// Bundle apply mode (`replace` or `merge`; defaults to pack-values.toml or pack.toml default_apply_mode)
    #[arg(long, value_enum)]
    pub mode: Option<CliBundleApplyMode>,

    /// Local directory for materialized pack artifacts and pack.env
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Render, verify, and write full local artifacts without contacting dbox-server
    #[arg(long, conflicts_with = "online")]
    pub offline: bool,

    /// Force online deployment to dbox-server (overrides `deploy.offline = true` in pack-values.toml)
    #[arg(long, conflicts_with = "offline")]
    pub online: bool,

    /// Run validation, rendering, and preflight and print the deployment plan without writing files or mutating PDP
    #[arg(long)]
    pub dry_run: bool,

    /// Skip grimsel-analyzer 5-gate formal preflight
    #[arg(long)]
    pub skip_analyzer: bool,

    /// Explicit path to grimsel-analyzer binary
    #[arg(long)]
    pub analyzer_bin: Option<PathBuf>,

    /// Skip minting Agent Keys declared in [[keys]]
    #[arg(long, conflicts_with = "issue_keys")]
    pub no_keys: bool,

    /// Force minting Agent Keys declared in [[keys]] (overrides `deploy.issue_keys = false` in pack-values.toml)
    #[arg(long, conflicts_with = "no_keys")]
    pub issue_keys: bool,

    /// Lifetime in seconds for minted Agent Keys (default: 86400)
    #[arg(long = "ttl-secs", visible_alias = "ttl")]
    pub ttl_secs: Option<u64>,

    /// Overwrite existing materialized pack files in the output directory
    #[arg(long)]
    pub force: bool,

    /// Emit machine-readable JSON output
    #[arg(long)]
    pub json: bool,
}

/// Supported `grimsel pack` subcommands.
#[derive(Debug, Subcommand)]
pub enum PackSubcommand {
    /// List all built-in Grimsel Policy Packs
    List {
        /// Filter packs by catalog shelf
        #[arg(long, value_enum)]
        shelf: Option<PackShelf>,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Inspect metadata, compliance mappings, parameters, policies, keys, and runtime controls of a pack
    Inspect {
        /// Built-in pack ID or local policy pack directory path
        pack: String,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Run the 5-question pack selection wizard and generate a pack-values.toml file
    Init {
        /// Optional built-in pack ID or local directory (omit to launch the 5-question selection wizard)
        pack: Option<String>,

        /// Output path for pack-values.toml (default: ./pack-values.toml)
        #[arg(long)]
        out: Option<PathBuf>,

        /// Pre-filled parameter override in `key=value` format (repeatable)
        #[arg(long = "param")]
        params: Vec<String>,

        /// Do not read stdin; defaults to starter-dev when pack is omitted and uses manifest defaults
        #[arg(long)]
        non_interactive: bool,

        /// Overwrite existing output file
        #[arg(long)]
        force: bool,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Render a policy pack and run native Registry/Redactor validators plus all 5 grimsel-analyzer formal gates
    Verify {
        /// Built-in pack ID or local policy pack directory path
        pack: String,

        /// Path to a pack-values.toml parameter file
        #[arg(long)]
        values: Option<PathBuf>,

        /// Parameter override in `key=value` format (repeatable)
        #[arg(long = "param")]
        params: Vec<String>,

        /// Explicit path to grimsel-analyzer binary
        #[arg(long)]
        analyzer_bin: Option<PathBuf>,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Verify and atomically deploy a policy pack to dbox-server (or materialize offline / preview dry-run)
    Apply(Box<PackApplyArgs>),

    /// Render and export a standalone local policy pack directory ready for customization, verify, and apply
    Export {
        /// Built-in pack ID or local policy pack directory path
        pack: String,

        /// Destination directory for the exported policy pack
        #[arg(long)]
        out: PathBuf,

        /// Path to a pack-values.toml parameter file
        #[arg(long)]
        values: Option<PathBuf>,

        /// Parameter override in `key=value` format (repeatable)
        #[arg(long = "param")]
        params: Vec<String>,

        /// Overwrite existing files in the destination directory
        #[arg(long)]
        force: bool,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Show the currently deployed policy pack metadata, local artifacts, and minted key metadata
    Status {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Revoke minted pack Agent Keys and atomically restore the pre-pack PDP baseline
    Detach {
        /// Grimsel PDP base URL override (defaults to the URL recorded in state.json)
        #[arg(
            long = "pdp-url",
            alias = "url",
            alias = "server-url",
            alias = "grimsel-url",
            alias = "pdp"
        )]
        pdp_url: Option<String>,

        /// Grimsel Admin Key override
        #[arg(long = "admin-key", alias = "key", alias = "token")]
        admin_key: Option<String>,

        /// Preview key revocations and baseline restoration without mutating PDP or state.json
        #[arg(long)]
        dry_run: bool,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

/// Summary row returned by `grimsel pack list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackListEntry {
    pub id: String,
    pub shelf: PackShelf,
    pub maturity_tier: String,
    pub version: String,
    pub name: String,
    pub description: String,
}

/// Detailed view returned by `grimsel pack inspect`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackInspectReport {
    pub source: String,
    pub manifest: PackManifest,
    pub compliance_control_count: usize,
    pub runtime_control_hints: Vec<String>,
    pub sandbox_mount_hints: Vec<String>,
}

/// Builds the list of built-in packs optionally filtered by shelf.
pub fn run_pack_list(shelf: Option<PackShelf>) -> Result<Vec<PackListEntry>> {
    let manifests = list_builtin_packs()?;
    Ok(manifests
        .into_iter()
        .filter(|m| shelf.is_none_or(|s| m.pack.shelf == s))
        .map(|m| PackListEntry {
            id: m.pack.id,
            shelf: m.pack.shelf,
            maturity_tier: m.pack.maturity_tier,
            version: m.pack.version,
            name: m.pack.name,
            description: m.pack.description,
        })
        .collect())
}

pub fn format_pack_list(entries: &[PackListEntry], json: bool) -> Result<String> {
    if json {
        let mut s = serde_json::to_string_pretty(entries)?;
        s.push('\n');
        return Ok(s);
    }

    if entries.is_empty() {
        return Ok("No policy packs matched the filter.\n".to_string());
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{:<26} {:<11} {:<17} {:<8} {}\n",
        "ID", "SHELF", "TIER", "VERSION", "NAME"
    ));
    for e in entries {
        out.push_str(&format!(
            "{:<26} {:<11} {:<17} {:<8} {}\n",
            e.id,
            e.shelf.as_str(),
            e.maturity_tier,
            e.version,
            e.name
        ));
    }
    Ok(out)
}

/// Loads and inspects a built-in or local directory policy pack.
pub fn run_pack_inspect(spec: &str) -> Result<PackInspectReport> {
    let loaded = load_pack(spec)?;
    let compliance_control_count = loaded.manifest.compliance.control_ids.len();
    let runtime_control_hints =
        build_runtime_control_hints(loaded.manifest.runtime_controls.as_ref());
    let sandbox_mount_hints = build_sandbox_mount_hints(loaded.manifest.sandbox_mounts.as_ref());
    Ok(PackInspectReport {
        source: loaded.source.display_label(),
        manifest: loaded.manifest,
        compliance_control_count,
        runtime_control_hints,
        sandbox_mount_hints,
    })
}

pub fn format_pack_inspect(report: &PackInspectReport, json: bool) -> Result<String> {
    if json {
        let mut s = serde_json::to_string_pretty(report)?;
        s.push('\n');
        return Ok(s);
    }

    let m = &report.manifest;
    let mut out = String::new();
    out.push_str(&format!(
        "Policy Pack: {} v{} ({})\n",
        m.pack.id, m.pack.version, m.pack.name
    ));
    out.push_str(&format!("  source:         {}\n", report.source));
    out.push_str(&format!("  shelf:          {}\n", m.pack.shelf));
    out.push_str(&format!("  maturity_tier:  {}\n", m.pack.maturity_tier));
    out.push_str(&format!("  schema_version: {}\n", m.pack.schema_version));
    out.push_str(&format!(
        "  apply_mode:     {}\n",
        match m.pack.default_apply_mode {
            BundleApplyMode::Replace => "replace",
            BundleApplyMode::Merge => "merge",
        }
    ));
    out.push_str(&format!("  description:    {}\n", m.pack.description));

    out.push_str(&format!(
        "\nCompliance ({} control IDs):\n",
        report.compliance_control_count
    ));
    if !m.compliance.aws_packs.is_empty() {
        out.push_str(&format!(
            "  AWS packs:    {}\n",
            m.compliance.aws_packs.join("; ")
        ));
    }
    if !m.compliance.aliyun_packs.is_empty() {
        out.push_str(&format!(
            "  Aliyun packs: {}\n",
            m.compliance.aliyun_packs.join("; ")
        ));
    }

    out.push_str(&format!("\nParameters ({}):\n", m.params.len()));
    for p in &m.params {
        out.push_str(&format!(
            "  - {} ({}) default={}\n    {}\n",
            p.name,
            p.param_type,
            format_param_value_display(&p.default),
            p.description
        ));
    }

    out.push_str(&format!("\nPolicy Documents ({}):\n", m.policies.len()));
    for pol in &m.policies {
        out.push_str(&format!(
            "  - [{} / prio={}] {} ({})\n",
            pol.layer.as_str(),
            pol.priority,
            pol.doc_id,
            pol.file
        ));
    }

    out.push_str(&format!("\nAgent Keys ({}):\n", m.keys.len()));
    for k in &m.keys {
        out.push_str(&format!(
            "  - {} -> agent={} roles=[{}] workspace={} require_delegation={}\n",
            k.env_var,
            k.agent_id,
            k.roles.join(", "),
            k.workspace.as_deref().unwrap_or("default"),
            k.require_delegation
        ));
    }

    if let Some(ref red) = m.redactor {
        out.push_str(&format!("\nRedactor:\n  default: {}\n", red.config_file));
        for (region, cfg) in &red.regional_configs {
            out.push_str(&format!("  region[{region}]: {cfg}\n"));
        }
    }

    if !report.runtime_control_hints.is_empty() {
        out.push_str("\nRuntime Controls:\n");
        for hint in &report.runtime_control_hints {
            out.push_str(&format!("  - {hint}\n"));
        }
    }

    if !report.sandbox_mount_hints.is_empty() {
        out.push_str("\nSandbox Mounts:\n");
        for hint in &report.sandbox_mount_hints {
            out.push_str(&format!("  - {hint}\n"));
        }
    }

    Ok(out)
}

/// Top-level dispatcher invoked by `main.rs` for `Commands::Pack`.
pub fn dispatch_pack_command(
    cmd: PackCommand,
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
) -> Result<ExitCode> {
    match cmd.action {
        PackSubcommand::List { shelf, json } => {
            let entries = run_pack_list(shelf)?;
            print!("{}", format_pack_list(&entries, json)?);
            Ok(ExitCode::SUCCESS)
        }
        PackSubcommand::Inspect { pack, json } => {
            let report = run_pack_inspect(&pack)?;
            print!("{}", format_pack_inspect(&report, json)?);
            Ok(ExitCode::SUCCESS)
        }
        PackSubcommand::Init {
            pack,
            out,
            params,
            non_interactive,
            force,
            json,
        } => {
            let report = run_pack_init(&PackInitOptions {
                pack,
                out,
                params,
                non_interactive,
                force,
                json,
            })?;
            print!("{}", format_pack_init(&report, json)?);
            Ok(ExitCode::SUCCESS)
        }
        PackSubcommand::Verify {
            pack,
            values,
            params,
            analyzer_bin,
            json,
        } => {
            let report = run_pack_verify(
                &PackVerifyOptions {
                    pack,
                    values,
                    params,
                    analyzer_bin,
                },
                runner,
            )?;
            print!("{}", format_pack_verify(&report, json)?);
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        PackSubcommand::Apply(args) => {
            let json = args.json;
            let report = run_pack_apply(
                &PackApplyOptions {
                    pack: args.pack,
                    values: args.values,
                    params: args.params,
                    pdp_url: args.pdp_url,
                    admin_key: args.admin_key,
                    mode: args.mode.map(Into::into),
                    out: args.out,
                    offline: args.offline,
                    online: args.online,
                    dry_run: args.dry_run,
                    skip_analyzer: args.skip_analyzer,
                    analyzer_bin: args.analyzer_bin,
                    no_keys: args.no_keys,
                    issue_keys: args.issue_keys,
                    ttl_secs: args.ttl_secs,
                    force: args.force,
                },
                layout,
                runner,
                client,
            )?;
            print!("{}", format_pack_apply(&report, json)?);
            Ok(ExitCode::SUCCESS)
        }
        PackSubcommand::Export {
            pack,
            out,
            values,
            params,
            force,
            json,
        } => {
            let report = run_pack_export(&PackExportOptions {
                pack,
                out,
                values,
                params,
                force,
            })?;
            print!("{}", format_pack_export(&report, json)?);
            Ok(ExitCode::SUCCESS)
        }
        PackSubcommand::Status { json } => {
            let report = run_pack_status(layout)?;
            print!("{}", format_pack_status(&report, json)?);
            Ok(ExitCode::SUCCESS)
        }
        PackSubcommand::Detach {
            pdp_url,
            admin_key,
            dry_run,
            json,
        } => {
            let report = run_pack_detach(
                &PackDetachOptions {
                    pdp_url,
                    admin_key,
                    dry_run,
                },
                layout,
                client,
            )?;
            print!("{}", format_pack_detach(&report, json)?);
            Ok(ExitCode::SUCCESS)
        }
    }
}
