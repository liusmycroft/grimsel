//! `grimsel pack` lifecycle commands: `apply` (online atomic / offline / dry-run),
//! `export`, `status`, and `detach`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use dbox_proto::{ApplyBundleRequest, BundleApplyMode, DEFAULT_GROUP_ID};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::credentials::check_mode_0600;
use crate::error::{CliError, Result};
use crate::governance::{
    GovernanceTarget, KeyCreateOptions, bundle_apply, key_create, key_revoke, normalize_base_url,
    pdp_health, policy_list_full_documents, registry_get,
};
use crate::http_client::HttpClient;
use crate::pack::catalog::{PackSource, load_pack};
use crate::pack::manifest::{PackManifest, PackRuntimeControls, PackSandboxMounts};
use crate::pack::render::{
    RenderedPack, ensure_no_conflicting_static_dir_overrides, render_pack,
};
use crate::pack::values::{
    DEFAULT_PACK_KEY_TTL_SECS, PackValuesFile, PackValuesSource, resolve_params,
};
use crate::pack::verify::{PackVerifyReport, verify_rendered_pack};
use crate::paths::{HomeLayout, ensure_dir, now_unix_secs, write_atomic};
use crate::rsi::{resolve_absolute_output_dir, shell_single_quote};
use crate::state::{OwnershipState, PackKeyMetadata, PackPdpBaseline, PackState};
use crate::sys::CommandRunner;

pub const PACK_ENV_FILENAME: &str = "pack.env";
pub const PACK_ENV_EXAMPLE_FILENAME: &str = "pack.env.example";
pub const PACK_VALUES_FILENAME: &str = "pack-values.toml";

/// Options for `grimsel pack apply`.
#[derive(Debug, Clone)]
pub struct PackApplyOptions {
    pub pack: String,
    pub values: Option<PathBuf>,
    pub params: Vec<String>,
    pub pdp_url: Option<String>,
    pub admin_key: Option<String>,
    pub mode: Option<BundleApplyMode>,
    pub out: Option<PathBuf>,
    pub offline: bool,
    pub online: bool,
    pub dry_run: bool,
    pub skip_analyzer: bool,
    pub analyzer_bin: Option<PathBuf>,
    pub no_keys: bool,
    pub issue_keys: bool,
    pub ttl_secs: Option<u64>,
    pub force: bool,
}

/// Planned key issuance summary (used in `--dry-run` / `--offline` output, zero secrets).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlannedKeySpec {
    pub env_var: String,
    pub agent_id: String,
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    pub require_delegation: bool,
}

/// Structured output emitted by `grimsel pack apply`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackApplyReport {
    pub pack_id: String,
    pub pack_version: String,
    pub source: String,
    pub apply_mode: BundleApplyMode,
    pub offline: bool,
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdp_url: Option<String>,
    pub output_dir: PathBuf,
    pub verify: PackVerifyReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doc_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub planned_keys: Vec<PlannedKeySpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issued_keys: Vec<PackKeyMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_example_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub written_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redactor_start_commands: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_control_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_mount_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Options for `grimsel pack export`.
#[derive(Debug, Clone)]
pub struct PackExportOptions {
    pub pack: String,
    pub out: PathBuf,
    pub values: Option<PathBuf>,
    pub params: Vec<String>,
    pub force: bool,
}

/// Structured output emitted by `grimsel pack export`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackExportReport {
    pub pack_id: String,
    pub pack_version: String,
    pub source: String,
    pub output_dir: PathBuf,
    pub written_files: Vec<PathBuf>,
    pub next_verify_cmd: String,
    pub next_apply_cmd: String,
}

/// Local filesystem status summary for `grimsel pack status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackLocalFilesStatus {
    pub output_dir: PathBuf,
    pub output_dir_exists: bool,
    pub pack_toml_present: bool,
    pub registry_toml_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<PathBuf>,
    pub env_file_present: bool,
    pub env_file_mode_0600: bool,
    pub redactor_configs: BTreeMap<String, bool>,
}

/// Structured output emitted by `grimsel pack status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackStatusReport {
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_mode: Option<BundleApplyMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdp_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doc_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<PackKeyMetadata>,
    pub has_baseline: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<PackLocalFilesStatus>,
}

/// Options for `grimsel pack detach`.
#[derive(Debug, Clone, Default)]
pub struct PackDetachOptions {
    pub pdp_url: Option<String>,
    pub admin_key: Option<String>,
    pub dry_run: bool,
}

/// Revocation result for a single pack-managed Agent Key during `grimsel pack detach`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackKeyRevokeEntry {
    pub env_var: String,
    pub key_id: String,
    pub agent_id: String,
    pub roles: Vec<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Structured output emitted by `grimsel pack detach`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackDetachReport {
    pub configured: bool,
    pub detached: bool,
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdp_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_revocations: Vec<PackKeyRevokeEntry>,
    pub baseline_restored: bool,
    pub baseline_document_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_model_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Produces a canonical PDP URL comparison key (lowercase scheme/host, explicit effective port,
/// trimmed trailing slashes).
fn canonical_pdp_url_key(raw: &str) -> Result<String> {
    let normalized = normalize_base_url(raw)?;
    let parsed = Url::parse(&normalized)
        .map_err(|err| CliError::Validation(format!("invalid PDP URL '{raw}': {err}")))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed
        .host_str()
        .ok_or_else(|| CliError::Validation(format!("PDP URL '{raw}' must include a host")))?
        .to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let path = parsed.path().trim_end_matches('/');
    Ok(format!("{scheme}://{host}:{port}{path}"))
}

fn merge_keys_by_id(
    primary: &[PackKeyMetadata],
    secondary: &[PackKeyMetadata],
) -> Vec<PackKeyMetadata> {
    let mut seen = BTreeSet::new();
    let mut merged = Vec::with_capacity(primary.len() + secondary.len());
    for k in primary.iter().chain(secondary.iter()) {
        if seen.insert(k.key_id.clone()) {
            merged.push(k.clone());
        }
    }
    merged
}

// ---------------------------------------------------------------------------
// grimsel pack apply
// ---------------------------------------------------------------------------

pub fn run_pack_apply(
    opts: &PackApplyOptions,
    layout: &HomeLayout,
    runner: &dyn CommandRunner,
    client: &dyn HttpClient,
) -> Result<PackApplyReport> {
    // 0. Reject mutually contradictory CLI flags up front.
    if opts.offline && opts.online {
        return Err(CliError::Validation(
            "cannot combine --offline with --online".into(),
        ));
    }
    if opts.no_keys && opts.issue_keys {
        return Err(CliError::Validation(
            "cannot combine --no-keys with --issue-keys".into(),
        ));
    }
    if opts.offline && (opts.pdp_url.is_some() || opts.admin_key.is_some()) {
        return Err(CliError::Validation(
            "cannot combine --offline with --pdp-url or --admin-key (use --online to override deploy.offline in pack-values.toml)".into(),
        ));
    }

    // 1. Load pack, merge parameters, reject static-dir override drift, validate fail-closed, render.
    let loaded = load_pack(&opts.pack)?;
    let values_file = match opts.values.as_deref() {
        Some(path) => Some(PackValuesFile::load(path)?),
        None => match &loaded.source {
            PackSource::Directory(dir) => {
                let candidate = dir.join(PACK_VALUES_FILENAME);
                if candidate.is_file() {
                    Some(PackValuesFile::load(&candidate)?)
                } else {
                    None
                }
            }
            PackSource::Builtin(_) => None,
        },
    };
    let resolved_params = resolve_params(&loaded.manifest, values_file.as_ref(), &opts.params)?;
    let has_external_override = opts.values.is_some() || !opts.params.is_empty();
    ensure_no_conflicting_static_dir_overrides(&loaded, &resolved_params, has_external_override)?;
    let rendered = render_pack(&loaded, &resolved_params)?;

    let effective_mode = opts
        .mode
        .or_else(|| values_file.as_ref().map(|v| v.deploy.apply_mode))
        .unwrap_or(rendered.manifest.pack.default_apply_mode);
    let effective_offline = if opts.offline {
        true
    } else if opts.online {
        false
    } else {
        values_file.as_ref().is_some_and(|v| v.deploy.offline)
    };
    let effective_issue_keys = if opts.no_keys {
        false
    } else if opts.issue_keys {
        true
    } else {
        values_file
            .as_ref()
            .map(|v| v.deploy.issue_keys)
            .unwrap_or(true)
    };
    let effective_ttl_secs = opts
        .ttl_secs
        .or_else(|| values_file.as_ref().map(|v| v.deploy.key_ttl_secs))
        .unwrap_or(DEFAULT_PACK_KEY_TTL_SECS);
    if effective_ttl_secs == 0 {
        return Err(CliError::Validation(
            "--ttl-secs must be greater than 0".into(),
        ));
    }

    let raw_output_dir = opts.out.clone().unwrap_or_else(|| {
        if effective_offline {
            PathBuf::from(format!("./grimsel-pack-{}", rendered.manifest.pack.id))
        } else {
            layout.pack_dir(&rendered.manifest.pack.id)
        }
    });
    let output_dir = resolve_absolute_output_dir(&raw_output_dir)?;

    // 2. Run native validators + grimsel-analyzer 5-gate preflight (unless --skip-analyzer).
    let verify_report = match verify_rendered_pack(
        &rendered,
        runner,
        opts.analyzer_bin.as_deref(),
        opts.skip_analyzer,
    ) {
        Ok(report) => {
            if !report.passed {
                return Err(CliError::Preflight(format!(
                    "grimsel-analyzer preflight failed for pack '{}': {}",
                    rendered.manifest.pack.id,
                    report.errors.join(" | ")
                )));
            }
            report
        }
        Err(CliError::Preflight(msg)) if !opts.skip_analyzer => {
            return Err(CliError::Preflight(format!(
                "{msg} (pass --analyzer-bin <path> or --skip-analyzer to bypass formal preflight)"
            )));
        }
        Err(err) => return Err(err),
    };

    let doc_ids: Vec<String> = rendered.policies.iter().map(|p| p.doc_id.clone()).collect();
    let planned_keys: Vec<PlannedKeySpec> = rendered
        .manifest
        .keys
        .iter()
        .map(|k| PlannedKeySpec {
            env_var: k.env_var.clone(),
            agent_id: k.agent_id.clone(),
            roles: k.roles.clone(),
            workspace: k.workspace.clone(),
            require_delegation: k.require_delegation,
        })
        .collect();

    let redactor_start_commands = build_redactor_start_commands(&output_dir, &rendered);
    let runtime_control_hints =
        build_runtime_control_hints(rendered.manifest.runtime_controls.as_ref());
    let sandbox_mount_hints = build_sandbox_mount_hints(rendered.manifest.sandbox_mounts.as_ref());

    // Never persist a one-off CLI `--offline` flag as `deploy.offline = true` in materialized
    // `pack-values.toml`, so staged offline directories can be applied online later without friction.
    let mut rendered_values = PackValuesFile::from_manifest(
        &rendered.manifest,
        values_file
            .as_ref()
            .map(|v| v.source)
            .unwrap_or(PackValuesSource::Manual),
        rendered.resolved_toml_params(),
    );
    rendered_values.deploy.apply_mode = effective_mode;
    rendered_values.deploy.offline = values_file
        .as_ref()
        .map(|v| v.deploy.offline)
        .unwrap_or(false);
    rendered_values.deploy.issue_keys = if effective_offline {
        values_file
            .as_ref()
            .map(|v| v.deploy.issue_keys)
            .unwrap_or(true)
    } else {
        effective_issue_keys
    };
    rendered_values.deploy.key_ttl_secs = effective_ttl_secs;

    // 3. Dry-run: zero disk writes and zero remote PDP mutations.
    if opts.dry_run {
        let pdp_url = if effective_offline {
            None
        } else {
            GovernanceTarget::resolve(opts.pdp_url.as_deref(), opts.admin_key.as_deref(), layout)
                .ok()
                .map(|t| t.base_url)
        };
        return Ok(PackApplyReport {
            pack_id: rendered.manifest.pack.id.clone(),
            pack_version: rendered.manifest.pack.version.clone(),
            source: rendered.source.display_label(),
            apply_mode: effective_mode,
            offline: effective_offline,
            dry_run: true,
            pdp_url,
            output_dir,
            verify: verify_report,
            generation: None,
            model_hash: None,
            policy_hash: None,
            registry_hash: None,
            doc_ids,
            planned_keys: if effective_issue_keys {
                planned_keys
            } else {
                Vec::new()
            },
            issued_keys: Vec::new(),
            env_file: None,
            env_example_file: None,
            written_files: Vec::new(),
            redactor_start_commands,
            runtime_control_hints,
            sandbox_mount_hints,
            warnings: Vec::new(),
        });
    }

    // Check overwrite guard before mutating disk or PDP.
    check_pack_output_overwrite(
        &output_dir,
        &rendered,
        !effective_offline && effective_issue_keys,
        effective_offline || !effective_issue_keys,
        opts.force,
    )?;

    // 4. Offline mode: materialize full runnable bundle + pack.env.example atomically.
    if effective_offline {
        let mut written = write_rendered_pack_files(&output_dir, &rendered, &rendered_values)?;
        let example_path = output_dir.join(PACK_ENV_EXAMPLE_FILENAME);
        let example_content =
            render_pack_env_example(&rendered.manifest, "http://127.0.0.1:8080");
        write_atomic(&example_path, example_content.as_bytes(), Some(0o644))?;
        written.push(example_path.clone());

        return Ok(PackApplyReport {
            pack_id: rendered.manifest.pack.id.clone(),
            pack_version: rendered.manifest.pack.version.clone(),
            source: rendered.source.display_label(),
            apply_mode: effective_mode,
            offline: true,
            dry_run: false,
            pdp_url: None,
            output_dir,
            verify: verify_report,
            generation: None,
            model_hash: None,
            policy_hash: None,
            registry_hash: None,
            doc_ids,
            planned_keys,
            issued_keys: Vec::new(),
            env_file: None,
            env_example_file: Some(example_path),
            written_files: written,
            redactor_start_commands,
            runtime_control_hints,
            sandbox_mount_hints,
            warnings: Vec::new(),
        });
    }

    // 5. Online mode:
    //    pre-flight admin key & cross-instance state guard -> health & baseline snapshot ->
    //    WAL persist baseline -> atomic POST /v1/bundles/apply -> unified rollback boundary for
    //    key minting + disk writes + state.json commit -> revoke superseded --force keys.
    let target =
        GovernanceTarget::resolve(opts.pdp_url.as_deref(), opts.admin_key.as_deref(), layout)?;

    if effective_issue_keys && target.admin_token.is_none() {
        return Err(CliError::Validation(
            "online pack apply with key issuance requires an Admin Key (pass --admin-key, set GRIMSEL_ADMIN_KEY / GRIMSEL_ADMIN_TOKEN / DBOX_ADMIN_TOKEN, or pass --no-keys)"
                .into(),
        ));
    }

    let existing_state = OwnershipState::load(layout)?;
    let (previous_pack_state, previous_keys, inherited_baseline) =
        if let Some(ref existing_pack) = existing_state.pack {
            let existing_key = canonical_pdp_url_key(&existing_pack.pdp_url)?;
            let target_key = canonical_pdp_url_key(&target.base_url)?;
            if existing_key != target_key {
                return Err(CliError::Validation(format!(
                    "policy pack '{}' is already deployed on a different PDP instance ({}); run `grimsel pack detach` before applying to {}",
                    existing_pack.pack_id, existing_pack.pdp_url, target.base_url
                )));
            }
            (
                Some(existing_pack.clone()),
                existing_pack.keys.clone(),
                existing_pack.baseline.clone(),
            )
        } else {
            (None, Vec::new(), None)
        };

    let health = pdp_health(client, &target)?;
    if health.poisoned {
        return Err(CliError::Preflight(format!(
            "PDP server at {} reported poisoned state (status '{}'); aborting pack apply",
            target.base_url, health.status
        )));
    }

    let prior_reg = registry_get(client, &target)?;
    let prior_registry_toml = if !prior_reg.toml.trim().is_empty() {
        prior_reg.toml
    } else {
        prior_reg.registry.to_toml_string().map_err(|err| {
            CliError::Validation(format!(
                "failed to serialize pre-apply PDP registry baseline: {err}"
            ))
        })?
    };
    let prior_docs = policy_list_full_documents(client, &target)?;
    let pre_apply_snapshot = PackPdpBaseline {
        prior_generation: Some(health.generation),
        registry_toml: prior_registry_toml,
        documents: prior_docs,
    };
    let final_baseline = inherited_baseline.unwrap_or_else(|| pre_apply_snapshot.clone());

    // WAL pre-persist baseline + any previous keys before mutating the remote PDP so even an
    // abrupt crash leaves full recovery metadata for `grimsel pack detach`.
    let mut wal_state = existing_state.clone();
    wal_state.pack = Some(match previous_pack_state.as_ref() {
        Some(prev) => {
            let mut cloned = prev.clone();
            cloned.baseline = Some(final_baseline.clone());
            cloned
        }
        None => PackState {
            pack_id: rendered.manifest.pack.id.clone(),
            pack_version: rendered.manifest.pack.version.clone(),
            apply_mode: effective_mode,
            pdp_url: target.base_url.clone(),
            output_dir: output_dir.clone(),
            values_file: None,
            env_file: None,
            generation: None,
            model_hash: None,
            policy_hash: None,
            registry_hash: None,
            doc_ids: Vec::new(),
            redactor_configs: Vec::new(),
            keys: Vec::new(),
            baseline: Some(final_baseline.clone()),
            applied_at: now_unix_secs(),
        },
    });
    wal_state.save(layout)?;

    let apply_req = ApplyBundleRequest {
        mode: effective_mode,
        registry_toml: rendered.registry_toml.clone(),
        documents: rendered
            .policies
            .iter()
            .map(|p| p.to_apply_bundle_doc())
            .collect(),
        expected_generation: Some(health.generation),
        author: Some("grimsel-pack".to_string()),
        comment: Some(format!(
            "apply policy pack {}@{}",
            rendered.manifest.pack.id, rendered.manifest.pack.version
        )),
    };
    let apply_resp = match bundle_apply(client, &target, &apply_req) {
        Ok(resp) => resp,
        Err(err) => {
            // Remote PDP was untouched; restore pre-WAL state.json cleanly.
            let _ = existing_state.save(layout);
            return Err(err);
        }
    };

    // Unified post-bundle transactional boundary: key minting + disk writes + state.json commit.
    let mut issued_keys: Vec<PackKeyMetadata> = Vec::new();
    let mut minted_secrets: Vec<(String, String)> = Vec::new();
    let redactor_config_paths: Vec<PathBuf> = rendered
        .redactors
        .keys()
        .map(|rel| output_dir.join(rel))
        .collect();

    struct PostApplyCommit {
        written_files: Vec<PathBuf>,
        env_file: Option<PathBuf>,
        env_example_file: Option<PathBuf>,
        committed_state: OwnershipState,
    }

    let post_apply_res: Result<PostApplyCommit> = (|| {
            if effective_issue_keys {
                for key_spec in &rendered.manifest.keys {
                    let ws = key_spec
                        .workspace
                        .clone()
                        .unwrap_or_else(|| DEFAULT_GROUP_ID.to_string());
                    let created = key_create(
                        client,
                        &target,
                        &KeyCreateOptions {
                            agent_id: key_spec.agent_id.clone(),
                            workspace_id: ws,
                            roles: key_spec.roles.clone(),
                            require_delegation: key_spec.require_delegation,
                            ttl_secs: Some(effective_ttl_secs),
                            note: Some(format!(
                                "grimsel-pack:{}:{}",
                                rendered.manifest.pack.id, key_spec.agent_id
                            )),
                        },
                    )
                    .map_err(|err| {
                        CliError::Http(format!(
                            "failed to mint Agent Key '{}' for agent '{}': {err}",
                            key_spec.env_var, key_spec.agent_id
                        ))
                    })?;

                    minted_secrets.push((key_spec.env_var.clone(), created.key));
                    issued_keys.push(PackKeyMetadata {
                        env_var: key_spec.env_var.clone(),
                        key_id: created.key_id,
                        agent_id: created.agent_id,
                        roles: if created.roles.is_empty() {
                            key_spec.roles.clone()
                        } else {
                            created.roles
                        },
                        workspace: key_spec.workspace.clone(),
                        require_delegation: created.require_delegation,
                        expires_at_ns: created.expires_at_ns,
                    });
                }
            }

            let env_body_opt = if effective_issue_keys {
                Some(render_pack_env_file(
                    &rendered.manifest,
                    &target.base_url,
                    &minted_secrets,
                )?)
            } else {
                None
            };

            let mut written_files =
                write_rendered_pack_files(&output_dir, &rendered, &rendered_values)?;
            let (env_file, env_example_file) = if let Some(env_body) = env_body_opt {
                let env_path = output_dir.join(PACK_ENV_FILENAME);
                write_atomic(&env_path, env_body.as_bytes(), Some(0o600))?;
                written_files.push(env_path.clone());
                (Some(env_path), None)
            } else {
                let example_path = output_dir.join(PACK_ENV_EXAMPLE_FILENAME);
                let example_body = render_pack_env_example(&rendered.manifest, &target.base_url);
                write_atomic(&example_path, example_body.as_bytes(), Some(0o644))?;
                written_files.push(example_path.clone());
                (None, Some(example_path))
            };

            // Commit state.json containing both new keys and any not-yet-revoked superseded keys
            // plus the original Day-0 baseline before revoking superseded keys.
            let mut committed_state = existing_state.clone();
            committed_state.pack = Some(PackState {
                pack_id: rendered.manifest.pack.id.clone(),
                pack_version: rendered.manifest.pack.version.clone(),
                apply_mode: effective_mode,
                pdp_url: target.base_url.clone(),
                output_dir: output_dir.clone(),
                values_file: Some(output_dir.join(PACK_VALUES_FILENAME)),
                env_file: env_file.clone(),
                generation: Some(apply_resp.generation),
                model_hash: Some(apply_resp.model_hash.clone()),
                policy_hash: Some(apply_resp.policy_hash.clone()),
                registry_hash: Some(apply_resp.registry_hash.clone()),
                doc_ids: doc_ids.clone(),
                redactor_configs: redactor_config_paths.clone(),
                keys: merge_keys_by_id(&issued_keys, &previous_keys),
                baseline: Some(final_baseline.clone()),
                applied_at: now_unix_secs(),
            });
            committed_state.save(layout)?;

            Ok(PostApplyCommit {
                written_files,
                env_file,
                env_example_file,
                committed_state,
            })
        })();

    let PostApplyCommit {
        written_files,
        env_file,
        env_example_file,
        mut committed_state,
    } = match post_apply_res {
        Ok(ok) => ok,
        Err(cause) => {
            return Err(rollback_failed_pack_apply(
                cause,
                client,
                &target,
                layout,
                &existing_state,
                previous_pack_state.as_ref(),
                &previous_keys,
                &issued_keys,
                &pre_apply_snapshot,
                &final_baseline,
                &rendered.manifest,
                effective_mode,
                &output_dir,
            ));
        }
    };

    // After new deployment and state commit succeed, revoke superseded keys from a `--force`
    // re-apply on the same PDP. Any key that fails revocation (non-404) stays tracked in
    // `state.pack.keys` so `grimsel pack detach` can still revoke it later.
    let mut warnings = apply_resp.warnings;
    if !previous_keys.is_empty() {
        let mut retained_old_keys = Vec::new();
        for old_key in &previous_keys {
            match key_revoke(client, &target, &old_key.key_id) {
                Ok(_) | Err(CliError::NotFound(_)) => {}
                Err(err) => {
                    warnings.push(format!(
                        "failed to revoke superseded key '{}' ({}) after --force reapply: {err}; retained in state.json for `grimsel pack detach`",
                        old_key.key_id, old_key.env_var
                    ));
                    retained_old_keys.push(old_key.clone());
                }
            }
        }
        if let Some(ref mut pack_state) = committed_state.pack {
            pack_state.keys = merge_keys_by_id(&issued_keys, &retained_old_keys);
        }
        if let Err(err) = committed_state.save(layout) {
            warnings.push(format!(
                "deployment succeeded and superseded keys were processed, but refreshing state.json failed: {err}"
            ));
        }
    }

    Ok(PackApplyReport {
        pack_id: rendered.manifest.pack.id.clone(),
        pack_version: rendered.manifest.pack.version.clone(),
        source: rendered.source.display_label(),
        apply_mode: effective_mode,
        offline: false,
        dry_run: false,
        pdp_url: Some(target.base_url),
        output_dir,
        verify: verify_report,
        generation: Some(apply_resp.generation),
        model_hash: Some(apply_resp.model_hash),
        policy_hash: Some(apply_resp.policy_hash),
        registry_hash: Some(apply_resp.registry_hash),
        doc_ids,
        planned_keys: Vec::new(),
        issued_keys,
        env_file,
        env_example_file,
        written_files,
        redactor_start_commands,
        runtime_control_hints,
        sandbox_mount_hints,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn rollback_failed_pack_apply(
    cause: CliError,
    client: &dyn HttpClient,
    target: &GovernanceTarget,
    layout: &HomeLayout,
    existing_state: &OwnershipState,
    previous_pack_state: Option<&PackState>,
    previous_keys: &[PackKeyMetadata],
    issued_keys: &[PackKeyMetadata],
    pre_apply_snapshot: &PackPdpBaseline,
    final_baseline: &PackPdpBaseline,
    manifest: &PackManifest,
    effective_mode: BundleApplyMode,
    output_dir: &Path,
) -> CliError {
    let mut rollback_errors: Vec<String> = Vec::new();
    let mut unrevoked_new_keys: Vec<PackKeyMetadata> = Vec::new();

    // 1. Revoke newly minted keys in reverse order without swallowing errors.
    for key in issued_keys.iter().rev() {
        match key_revoke(client, target, &key.key_id) {
            Ok(_) | Err(CliError::NotFound(_)) => {}
            Err(err) => {
                rollback_errors.push(format!(
                    "failed revoking new key '{}' ({}): {err}",
                    key.key_id, key.env_var
                ));
                unrevoked_new_keys.push(key.clone());
            }
        }
    }
    unrevoked_new_keys.reverse();

    // 2. Restore PDP to the pre-apply snapshot via atomic Replace.
    let pdp_restore_res = pdp_health(client, target).and_then(|health| {
        bundle_apply(
            client,
            target,
            &ApplyBundleRequest {
                mode: BundleApplyMode::Replace,
                registry_toml: pre_apply_snapshot.registry_toml.clone(),
                documents: pre_apply_snapshot.documents.clone(),
                expected_generation: Some(health.generation),
                author: Some("grimsel-pack".to_string()),
                comment: Some(format!(
                    "automatic rollback after failed apply of policy pack {}",
                    manifest.pack.id
                )),
            },
        )
    });
    let pdp_restored = match pdp_restore_res {
        Ok(_) => true,
        Err(err) => {
            rollback_errors.push(format!("failed restoring pre-apply PDP bundle: {err}"));
            false
        }
    };

    // 3. Reconcile state.json: if rollback was 100% clean, restore pre-apply OwnershipState;
    //    otherwise persist all surviving keys (old + unrevoked new) and the original baseline
    //    so `grimsel pack detach` can complete cleanup deterministically.
    if unrevoked_new_keys.is_empty() && pdp_restored {
        if let Err(save_err) = existing_state.save(layout) {
            return CliError::Http(format!(
                "{cause}; PDP and newly minted keys were rolled back cleanly, but restoring state.json failed: {save_err}"
            ));
        }
        return CliError::RollbackPerformed {
            cause: cause.to_string(),
            restored_from: format!(
                "pre-apply PDP snapshot (generation {})",
                pre_apply_snapshot.prior_generation.unwrap_or(0)
            ),
        };
    }

    let retained_keys = merge_keys_by_id(previous_keys, &unrevoked_new_keys);
    let mut recovery_state = existing_state.clone();
    recovery_state.pack = Some(match previous_pack_state {
        Some(prev) => {
            let mut next = prev.clone();
            next.keys = retained_keys;
            next.baseline = Some(final_baseline.clone());
            next
        }
        None => PackState {
            pack_id: manifest.pack.id.clone(),
            pack_version: manifest.pack.version.clone(),
            apply_mode: effective_mode,
            pdp_url: target.base_url.clone(),
            output_dir: output_dir.to_path_buf(),
            values_file: None,
            env_file: None,
            generation: None,
            model_hash: None,
            policy_hash: None,
            registry_hash: None,
            doc_ids: Vec::new(),
            redactor_configs: Vec::new(),
            keys: retained_keys,
            baseline: Some(final_baseline.clone()),
            applied_at: now_unix_secs(),
        },
    });
    if let Err(save_err) = recovery_state.save(layout) {
        rollback_errors.push(format!("failed persisting recovery state.json: {save_err}"));
    }

    CliError::Http(format!(
        "{cause}; automatic rollback encountered partial failures ({}) — surviving key metadata and baseline were retained in state.json; run `grimsel pack detach` to finish cleanup",
        rollback_errors.join("; ")
    ))
}

pub fn format_pack_apply(report: &PackApplyReport, json: bool) -> Result<String> {
    if json {
        let mut s = serde_json::to_string_pretty(report)?;
        s.push('\n');
        return Ok(s);
    }

    let mut out = String::new();
    let mode_tag = if report.dry_run {
        "[dry-run] "
    } else if report.offline {
        "[offline] "
    } else {
        ""
    };
    out.push_str(&format!(
        "{mode_tag}Policy Pack Applied: {} v{}\n",
        report.pack_id, report.pack_version
    ));
    out.push_str(&format!(
        "  mode:        {}\n",
        bundle_mode_str(report.apply_mode)
    ));
    if let Some(ref pdp) = report.pdp_url {
        out.push_str(&format!("  pdp_url:     {pdp}\n"));
    }
    if let Some(generation) = report.generation {
        out.push_str(&format!("  generation:  {generation}\n"));
    }
    if let Some(ref mh) = report.model_hash {
        out.push_str(&format!("  model_hash:  {mh}\n"));
    }
    out.push_str(&format!("  output_dir:  {}\n", report.output_dir.display()));
    out.push_str(&format!(
        "  documents:   {} ({})\n",
        report.doc_ids.len(),
        report.doc_ids.join(", ")
    ));
    if let Some(ref env_path) = report.env_file {
        out.push_str(&format!(
            "  pack_env:    {} (mode 0600, {} keys minted)\n",
            env_path.display(),
            report.issued_keys.len()
        ));
    } else if let Some(ref ex_path) = report.env_example_file {
        out.push_str(&format!(
            "  pack_env:    {} (example template, no secrets)\n",
            ex_path.display()
        ));
    } else if report.dry_run {
        out.push_str(&format!(
            "  keys_plan:   {} Agent Keys\n",
            report.planned_keys.len()
        ));
        for k in &report.planned_keys {
            out.push_str(&format!(
                "    - {} -> agent={} roles=[{}] workspace={} require_delegation={}\n",
                k.env_var,
                k.agent_id,
                k.roles.join(", "),
                k.workspace.as_deref().unwrap_or(DEFAULT_GROUP_ID),
                k.require_delegation
            ));
        }
    }

    if !report.redactor_start_commands.is_empty() {
        out.push_str("\nRedactor daemon startup commands:\n");
        for cmd in &report.redactor_start_commands {
            out.push_str(&format!("  {cmd}\n"));
        }
    }

    if !report.runtime_control_hints.is_empty() {
        out.push_str("\nRuntime control recommendations:\n");
        for hint in &report.runtime_control_hints {
            out.push_str(&format!("  - {hint}\n"));
        }
    }

    if !report.sandbox_mount_hints.is_empty() {
        out.push_str("\nHost sandbox mount isolation contract:\n");
        for hint in &report.sandbox_mount_hints {
            out.push_str(&format!("  - {hint}\n"));
        }
    }

    if !report.warnings.is_empty() {
        out.push_str("\nWarnings:\n");
        for w in &report.warnings {
            out.push_str(&format!("  ! {w}\n"));
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// grimsel pack export
// ---------------------------------------------------------------------------

pub fn run_pack_export(opts: &PackExportOptions) -> Result<PackExportReport> {
    let loaded = load_pack(&opts.pack)?;
    let values_file = opts
        .values
        .as_deref()
        .map(PackValuesFile::load)
        .transpose()?;
    let resolved_params = resolve_params(&loaded.manifest, values_file.as_ref(), &opts.params)?;
    let has_external_override = opts.values.is_some() || !opts.params.is_empty();
    ensure_no_conflicting_static_dir_overrides(&loaded, &resolved_params, has_external_override)?;
    let rendered = render_pack(&loaded, &resolved_params)?;

    let output_dir = resolve_absolute_output_dir(&opts.out)?;
    check_pack_output_overwrite(&output_dir, &rendered, false, false, opts.force)?;

    let mut rendered_values = PackValuesFile::from_manifest(
        &rendered.manifest,
        values_file
            .as_ref()
            .map(|v| v.source)
            .unwrap_or(PackValuesSource::Manual),
        rendered.resolved_toml_params(),
    );
    if let Some(ref vf) = values_file {
        rendered_values.deploy = vf.deploy.clone();
    }

    let written_files = write_rendered_pack_files(&output_dir, &rendered, &rendered_values)?;
    let out_s = output_dir.display().to_string();

    Ok(PackExportReport {
        pack_id: rendered.manifest.pack.id,
        pack_version: rendered.manifest.pack.version,
        source: rendered.source.display_label(),
        output_dir,
        written_files,
        next_verify_cmd: format!("grimsel pack verify {out_s}"),
        next_apply_cmd: format!("grimsel pack apply {out_s}"),
    })
}

pub fn format_pack_export(report: &PackExportReport, json: bool) -> Result<String> {
    if json {
        let mut s = serde_json::to_string_pretty(report)?;
        s.push('\n');
        return Ok(s);
    }

    let mut out = String::new();
    out.push_str(&format!(
        "Exported policy pack {} v{} to {}\n",
        report.pack_id,
        report.pack_version,
        report.output_dir.display()
    ));
    out.push_str(&format!("  files:  {}\n", report.written_files.len()));
    out.push_str(&format!("  verify: {}\n", report.next_verify_cmd));
    out.push_str(&format!("  apply:  {}\n", report.next_apply_cmd));
    Ok(out)
}

// ---------------------------------------------------------------------------
// grimsel pack status
// ---------------------------------------------------------------------------

pub fn run_pack_status(layout: &HomeLayout) -> Result<PackStatusReport> {
    let state = OwnershipState::load(layout)?;
    let Some(pack) = state.pack else {
        return Ok(PackStatusReport {
            configured: false,
            pack_id: None,
            pack_version: None,
            apply_mode: None,
            pdp_url: None,
            generation: None,
            model_hash: None,
            policy_hash: None,
            registry_hash: None,
            doc_ids: Vec::new(),
            keys: Vec::new(),
            has_baseline: false,
            applied_at: None,
            files: None,
        });
    };

    let output_dir_exists = pack.output_dir.is_dir();
    let pack_toml_present = pack.output_dir.join("pack.toml").is_file();
    let registry_toml_present = pack.output_dir.join("registry.toml").is_file();
    let env_file_present = pack.env_file.as_ref().is_some_and(|p| p.is_file());
    let env_file_mode_0600 = pack
        .env_file
        .as_ref()
        .filter(|p| p.is_file())
        .and_then(|p| check_mode_0600(p).ok())
        .unwrap_or(false);
    let mut redactor_configs = BTreeMap::new();
    for path in &pack.redactor_configs {
        redactor_configs.insert(path.display().to_string(), path.is_file());
    }

    Ok(PackStatusReport {
        configured: true,
        pack_id: Some(pack.pack_id),
        pack_version: Some(pack.pack_version),
        apply_mode: Some(pack.apply_mode),
        pdp_url: Some(pack.pdp_url),
        generation: pack.generation,
        model_hash: pack.model_hash,
        policy_hash: pack.policy_hash,
        registry_hash: pack.registry_hash,
        doc_ids: pack.doc_ids,
        keys: pack.keys,
        has_baseline: pack.baseline.is_some(),
        applied_at: Some(pack.applied_at),
        files: Some(PackLocalFilesStatus {
            output_dir: pack.output_dir,
            output_dir_exists,
            pack_toml_present,
            registry_toml_present,
            env_file: pack.env_file,
            env_file_present,
            env_file_mode_0600,
            redactor_configs,
        }),
    })
}

pub fn format_pack_status(report: &PackStatusReport, json: bool) -> Result<String> {
    if json {
        let mut s = serde_json::to_string_pretty(report)?;
        s.push('\n');
        return Ok(s);
    }

    if !report.configured {
        return Ok("No policy pack is currently deployed in local Grimsel state.\n".to_string());
    }

    let mut out = String::new();
    out.push_str(&format!(
        "Deployed Policy Pack: {} v{}\n",
        report.pack_id.as_deref().unwrap_or("<unknown>"),
        report.pack_version.as_deref().unwrap_or("<unknown>")
    ));
    if let Some(mode) = report.apply_mode {
        out.push_str(&format!("  apply_mode:   {}\n", bundle_mode_str(mode)));
    }
    if let Some(ref pdp) = report.pdp_url {
        out.push_str(&format!("  pdp_url:      {pdp}\n"));
    }
    if let Some(generation) = report.generation {
        out.push_str(&format!("  generation:   {generation}\n"));
    }
    if let Some(ref mh) = report.model_hash {
        out.push_str(&format!("  model_hash:   {mh}\n"));
    }
    out.push_str(&format!(
        "  documents:    {} ({})\n",
        report.doc_ids.len(),
        report.doc_ids.join(", ")
    ));
    out.push_str(&format!(
        "  baseline:     {}\n",
        if report.has_baseline {
            "recorded (detach can restore pre-pack PDP state)"
        } else {
            "not recorded"
        }
    ));
    if let Some(ref files) = report.files {
        out.push_str(&format!(
            "  output_dir:   {} (exists={}, pack.toml={}, registry.toml={})\n",
            files.output_dir.display(),
            files.output_dir_exists,
            files.pack_toml_present,
            files.registry_toml_present
        ));
        if let Some(ref env_path) = files.env_file {
            out.push_str(&format!(
                "  pack_env:     {} (present={}, mode_0600={})\n",
                env_path.display(),
                files.env_file_present,
                files.env_file_mode_0600
            ));
        }
        for (path, present) in &files.redactor_configs {
            out.push_str(&format!("  redactor:     {path} (present={present})\n"));
        }
    }
    if report.keys.is_empty() {
        out.push_str("  keys:         none\n");
    } else {
        out.push_str(&format!("  keys ({}):\n", report.keys.len()));
        for k in &report.keys {
            out.push_str(&format!(
                "    - {} (key_id={}, agent={}, roles=[{}], workspace={}, require_delegation={})\n",
                k.env_var,
                k.key_id,
                k.agent_id,
                k.roles.join(", "),
                k.workspace.as_deref().unwrap_or(DEFAULT_GROUP_ID),
                k.require_delegation
            ));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// grimsel pack detach
// ---------------------------------------------------------------------------

pub fn run_pack_detach(
    opts: &PackDetachOptions,
    layout: &HomeLayout,
    client: &dyn HttpClient,
) -> Result<PackDetachReport> {
    let mut state = OwnershipState::load(layout)?;
    let Some(mut pack_state) = state.pack.clone() else {
        return Ok(PackDetachReport {
            configured: false,
            detached: false,
            dry_run: opts.dry_run,
            pack_id: None,
            pdp_url: None,
            key_revocations: Vec::new(),
            baseline_restored: false,
            baseline_document_count: 0,
            restored_generation: None,
            restored_model_hash: None,
            warnings: Vec::new(),
        });
    };

    // Enforce strict PDP URL match when --pdp-url is supplied to prevent cross-instance detach.
    if let Some(ref cli_url) = opts.pdp_url {
        let cli_norm = canonical_pdp_url_key(cli_url)?;
        let state_norm = canonical_pdp_url_key(&pack_state.pdp_url)?;
        if cli_norm != state_norm {
            return Err(CliError::Validation(format!(
                "refusing cross-instance detach: --pdp-url '{}' does not match deployed pack PDP URL '{}'",
                normalize_base_url(cli_url)?,
                pack_state.pdp_url
            )));
        }
    }

    let target = GovernanceTarget::resolve(
        Some(pack_state.pdp_url.as_str()),
        opts.admin_key.as_deref(),
        layout,
    )?;
    let baseline_doc_count = pack_state
        .baseline
        .as_ref()
        .map(|b| b.documents.len())
        .unwrap_or(0);

    if opts.dry_run {
        let planned_revocations = pack_state
            .keys
            .iter()
            .map(|k| PackKeyRevokeEntry {
                env_var: k.env_var.clone(),
                key_id: k.key_id.clone(),
                agent_id: k.agent_id.clone(),
                roles: k.roles.clone(),
                status: "planned_revoke".to_string(),
                detail: None,
            })
            .collect();
        return Ok(PackDetachReport {
            configured: true,
            detached: false,
            dry_run: true,
            pack_id: Some(pack_state.pack_id),
            pdp_url: Some(target.base_url),
            key_revocations: planned_revocations,
            baseline_restored: false,
            baseline_document_count: baseline_doc_count,
            restored_generation: None,
            restored_model_hash: None,
            warnings: Vec::new(),
        });
    }

    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let mut key_revocations = Vec::with_capacity(pack_state.keys.len());
    let mut remaining_keys: Vec<PackKeyMetadata> = Vec::new();

    // 1. Revoke all recorded Agent Keys: remove only revoked or 404 keys; retain failed keys.
    for k in &pack_state.keys {
        match key_revoke(client, &target, &k.key_id) {
            Ok(_) => {
                key_revocations.push(PackKeyRevokeEntry {
                    env_var: k.env_var.clone(),
                    key_id: k.key_id.clone(),
                    agent_id: k.agent_id.clone(),
                    roles: k.roles.clone(),
                    status: "revoked".to_string(),
                    detail: None,
                });
            }
            Err(CliError::NotFound(detail)) => {
                warnings.push(format!(
                    "key '{}' ({}) was already revoked or missing on PDP: {detail}",
                    k.key_id, k.env_var
                ));
                key_revocations.push(PackKeyRevokeEntry {
                    env_var: k.env_var.clone(),
                    key_id: k.key_id.clone(),
                    agent_id: k.agent_id.clone(),
                    roles: k.roles.clone(),
                    status: "already_revoked_or_missing".to_string(),
                    detail: Some(detail),
                });
            }
            Err(err) => {
                let detail = err.to_string();
                errors.push(format!(
                    "failed to revoke key '{}' ({}): {detail}",
                    k.key_id, k.env_var
                ));
                remaining_keys.push(k.clone());
                key_revocations.push(PackKeyRevokeEntry {
                    env_var: k.env_var.clone(),
                    key_id: k.key_id.clone(),
                    agent_id: k.agent_id.clone(),
                    roles: k.roles.clone(),
                    status: "failed".to_string(),
                    detail: Some(detail),
                });
            }
        }
    }

    // 2. Atomically restore pre-pack PackPdpBaseline (including Day-0 empty document baselines).
    let mut baseline_restored = false;
    let mut restored_generation = None;
    let mut restored_model_hash = None;
    let mut baseline_failed = false;

    if let Some(ref baseline) = pack_state.baseline {
        let restore_res = pdp_health(client, &target).and_then(|health| {
            let req = ApplyBundleRequest {
                mode: BundleApplyMode::Replace,
                registry_toml: baseline.registry_toml.clone(),
                documents: baseline.documents.clone(),
                expected_generation: Some(health.generation),
                author: Some("grimsel-pack".to_string()),
                comment: Some(format!(
                    "detach policy pack {} and restore pre-pack baseline",
                    pack_state.pack_id
                )),
            };
            bundle_apply(client, &target, &req)
        });
        match restore_res {
            Ok(resp) => {
                baseline_restored = true;
                restored_generation = Some(resp.generation);
                restored_model_hash = Some(resp.model_hash);
                warnings.extend(resp.warnings);
            }
            Err(err) => {
                baseline_failed = true;
                errors.push(format!("failed to restore pre-pack PDP baseline: {err}"));
            }
        }
    } else {
        warnings.push(
            "no pre-pack PDP baseline was recorded in state.json; skipped PDP bundle restoration"
                .to_string(),
        );
    }

    // 3. Only clear OwnershipState.pack when every key was revoked (or 404) AND baseline
    //    restoration succeeded. Otherwise persist the remaining keys/baseline and return Err.
    if !remaining_keys.is_empty() || baseline_failed {
        pack_state.keys = remaining_keys;
        if baseline_restored {
            pack_state.baseline = None;
        }
        state.pack = Some(pack_state);
        state.save(layout)?;
        return Err(CliError::Http(format!(
            "pack detach incomplete ({}); remaining unrevoked keys/baseline were preserved in state.json — re-run `grimsel pack detach` once the PDP issue is resolved",
            errors.join("; ")
        )));
    }

    state.pack = None;
    state.save(layout)?;

    Ok(PackDetachReport {
        configured: true,
        detached: true,
        dry_run: false,
        pack_id: Some(pack_state.pack_id),
        pdp_url: Some(target.base_url),
        key_revocations,
        baseline_restored,
        baseline_document_count: baseline_doc_count,
        restored_generation,
        restored_model_hash,
        warnings,
    })
}

pub fn format_pack_detach(report: &PackDetachReport, json: bool) -> Result<String> {
    if json {
        let mut s = serde_json::to_string_pretty(report)?;
        s.push('\n');
        return Ok(s);
    }

    if !report.configured {
        return Ok("No deployed policy pack found in local Grimsel state.\n".to_string());
    }

    let mut out = String::new();
    let prefix = if report.dry_run { "[dry-run] " } else { "" };
    out.push_str(&format!(
        "{prefix}Policy Pack Detach: {}\n",
        report.pack_id.as_deref().unwrap_or("<unknown>")
    ));
    if let Some(ref pdp) = report.pdp_url {
        out.push_str(&format!("  pdp_url:          {pdp}\n"));
    }
    out.push_str(&format!(
        "  baseline_restore: {} ({} policy documents)\n",
        if report.dry_run {
            "planned"
        } else if report.baseline_restored {
            "restored"
        } else {
            "skipped"
        },
        report.baseline_document_count
    ));
    if let Some(generation) = report.restored_generation {
        out.push_str(&format!("  generation:       {generation}\n"));
    }
    if let Some(ref mh) = report.restored_model_hash {
        out.push_str(&format!("  model_hash:       {mh}\n"));
    }
    if !report.key_revocations.is_empty() {
        out.push_str(&format!("  keys ({}):\n", report.key_revocations.len()));
        for k in &report.key_revocations {
            out.push_str(&format!(
                "    - {} ({}) -> {}\n",
                k.env_var, k.key_id, k.status
            ));
        }
    }
    for w in &report.warnings {
        out.push_str(&format!("  warning: {w}\n"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// File materialization & deployment guidance helpers
// ---------------------------------------------------------------------------

fn planned_output_paths(
    out_dir: &Path,
    rendered: &RenderedPack,
    include_env: bool,
    include_env_example: bool,
) -> Vec<PathBuf> {
    let mut paths = vec![
        out_dir.join("pack.toml"),
        out_dir.join(PACK_VALUES_FILENAME),
        out_dir.join("registry.toml"),
        out_dir.join(&rendered.manifest.analyzer.perimeter_file),
    ];
    for pol in &rendered.policies {
        paths.push(out_dir.join(&pol.file));
    }
    for rel in rendered.redactors.keys() {
        paths.push(out_dir.join(rel));
    }
    if include_env {
        paths.push(out_dir.join(PACK_ENV_FILENAME));
    }
    if include_env_example {
        paths.push(out_dir.join(PACK_ENV_EXAMPLE_FILENAME));
    }
    paths
}

fn check_pack_output_overwrite(
    out_dir: &Path,
    rendered: &RenderedPack,
    include_env: bool,
    include_env_example: bool,
    force: bool,
) -> Result<()> {
    if force {
        return Ok(());
    }
    let existing: Vec<String> =
        planned_output_paths(out_dir, rendered, include_env, include_env_example)
            .into_iter()
            .filter(|p| p.exists() || p.symlink_metadata().is_ok())
            .map(|p| p.display().to_string())
            .collect();
    if !existing.is_empty() {
        return Err(CliError::Validation(format!(
            "pack files already exist in '{}' ({}); pass --force to overwrite",
            out_dir.display(),
            existing.join(", ")
        )));
    }
    Ok(())
}

fn write_rendered_pack_files(
    out_dir: &Path,
    rendered: &RenderedPack,
    values_file: &PackValuesFile,
) -> Result<Vec<PathBuf>> {
    ensure_dir(out_dir, Some(0o755))?;
    let mut written = Vec::new();

    let pack_toml_path = out_dir.join("pack.toml");
    write_atomic(&pack_toml_path, rendered.pack_toml.as_bytes(), Some(0o644))?;
    written.push(pack_toml_path);

    let values_path = out_dir.join(PACK_VALUES_FILENAME);
    let values_toml = values_file.to_toml_string()?;
    write_atomic(&values_path, values_toml.as_bytes(), Some(0o644))?;
    written.push(values_path);

    let reg_path = out_dir.join("registry.toml");
    write_atomic(&reg_path, rendered.registry_toml.as_bytes(), Some(0o644))?;
    written.push(reg_path);

    let perim_path = out_dir.join(&rendered.manifest.analyzer.perimeter_file);
    write_atomic(
        &perim_path,
        rendered.perimeter_json.as_bytes(),
        Some(0o644),
    )?;
    written.push(perim_path);

    for pol in &rendered.policies {
        let pol_path = out_dir.join(&pol.file);
        write_atomic(&pol_path, pol.source.as_bytes(), Some(0o644))?;
        written.push(pol_path);
    }

    for (rel, content) in &rendered.redactors {
        let red_path = out_dir.join(rel);
        write_atomic(&red_path, content.as_bytes(), Some(0o644))?;
        written.push(red_path);
    }

    Ok(written)
}

/// Renders `pack.env` using POSIX single-quoted values (`shell_single_quote`) and rejecting
/// any control or whitespace characters in minted secret keys.
pub(crate) fn render_pack_env_file(
    manifest: &PackManifest,
    pdp_url: &str,
    secrets: &[(String, String)],
) -> Result<String> {
    if pdp_url.chars().any(char::is_control) {
        return Err(CliError::Validation(
            "GRIMSEL_PDP_URL contains forbidden control characters".into(),
        ));
    }
    let mut out = String::new();
    out.push_str(&format!(
        "# Auto-generated by `grimsel pack apply {}` (v{}). Keep permissions at 0600.\n",
        manifest.pack.id, manifest.pack.version
    ));
    out.push_str(&format!(
        "export GRIMSEL_PDP_URL={}\n",
        shell_single_quote(pdp_url)?
    ));
    out.push_str(&format!(
        "export GRIMSEL_PACK_ID={}\n",
        shell_single_quote(&manifest.pack.id)?
    ));
    for (env_var, secret) in secrets {
        if secret.is_empty() || secret.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(CliError::Validation(format!(
                "minted secret for '{env_var}' is empty or contains forbidden control/whitespace characters"
            )));
        }
        out.push_str(&format!(
            "export {env_var}={}\n",
            shell_single_quote(secret)?
        ));
    }
    Ok(out)
}

fn render_pack_env_example(manifest: &PackManifest, pdp_url: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Example environment variables for policy pack {} (v{}) — contains NO live secrets.\n",
        manifest.pack.id, manifest.pack.version
    ));
    out.push_str(&format!("GRIMSEL_PDP_URL={pdp_url}\n"));
    out.push_str(&format!("GRIMSEL_PACK_ID={}\n", manifest.pack.id));
    for key in &manifest.keys {
        let ws = key.workspace.as_deref().unwrap_or(DEFAULT_GROUP_ID);
        out.push_str(&format!(
            "# agent={} roles=[{}] workspace={} require_delegation={}\n",
            key.agent_id,
            key.roles.join(", "),
            ws,
            key.require_delegation
        ));
        out.push_str(&format!("{}=<mint-via-grimsel-key-create>\n", key.env_var));
    }
    out
}

fn build_redactor_start_commands(out_dir: &Path, rendered: &RenderedPack) -> Vec<String> {
    rendered
        .redactors
        .keys()
        .map(|rel| {
            format!(
                "grimsel redactor start --config {}",
                out_dir.join(rel).display()
            )
        })
        .collect()
}

pub(crate) fn build_runtime_control_hints(rc: Option<&PackRuntimeControls>) -> Vec<String> {
    let Some(rc) = rc else {
        return Vec::new();
    };
    let mut hints = Vec::new();
    if let Some(bytes) = rc.egress_budget_max_bytes {
        let window_note = rc
            .egress_budget_window_secs
            .map(|s| format!(" (window={s}s)"))
            .unwrap_or_default();
        hints.push(format!(
            "dbox-server --egress-budget-bytes {bytes} --egress-budget-overhead-bytes 512{window_note}"
        ));
    }
    if let Some(max_req) = rc.http_single_request_max_bytes {
        hints.push(format!(
            "Static single-request HTTP payload cap enforced in policy: {max_req} bytes"
        ));
    }
    if let Some(retention) = rc.retention_secs {
        hints.push(format!("dbox-server --retention-secs {retention}"));
    }
    if let Some(risk) = rc.risk_threshold {
        hints.push(format!(
            "Recommended risk quarantine threshold: risk_threshold={risk}"
        ));
    }
    if let Some(days) = rc.audit_retention_days {
        hints.push(format!(
            "Recommended external audit log retention: {days} days"
        ));
    }
    hints
}

pub(crate) fn build_sandbox_mount_hints(mounts: Option<&PackSandboxMounts>) -> Vec<String> {
    let Some(mounts) = mounts else {
        return Vec::new();
    };
    let mut hints = Vec::new();
    if let Some(ref d) = mounts.defaults {
        hints.push(format!(
            "defaults: per_session_tmpdir={}, forbid_shared_tmp={}, tmpdir_mode={}",
            d.per_session_tmpdir,
            d.forbid_shared_tmp,
            d.tmpdir_mode.as_deref().unwrap_or("0700")
        ));
    }
    for (role, spec) in &mounts.roles {
        let mut parts = Vec::new();
        if !spec.deny.is_empty() {
            parts.push(format!("deny=[{}]", spec.deny.join(", ")));
        }
        if !spec.deny_write.is_empty() {
            parts.push(format!("deny_write=[{}]", spec.deny_write.join(", ")));
        }
        if let Some(ref tmp) = spec.tmpdir_sandbox_path {
            parts.push(format!(
                "tmpdir={tmp} (mode {})",
                spec.tmpdir_mode.as_deref().unwrap_or("0700")
            ));
        }
        hints.push(format!("role '{role}': {}", parts.join("; ")));
    }
    hints
}

fn bundle_mode_str(mode: BundleApplyMode) -> &'static str {
    match mode {
        BundleApplyMode::Replace => "replace",
        BundleApplyMode::Merge => "merge",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;

    use serde_json::{Value, json};

    use crate::http_client::HttpResponse;
    use crate::pack::catalog::load_builtin_pack;
    use crate::sys::CommandOutput;

    struct PassRunner;
    impl CommandRunner for PassRunner {
        fn run(
            &self,
            _program: &str,
            _args: &[&str],
            _env: &[(&str, &str)],
            _cwd: Option<&Path>,
        ) -> Result<CommandOutput> {
            Ok(CommandOutput::ok("PASS"))
        }

        fn command_exists(&self, _program: &str) -> bool {
            true
        }
    }

    struct MockPdpHttp {
        bundle_status: u16,
        fail_bundle_on_call: Option<usize>,
        fail_key_create_on_call: Option<u64>,
        revoke_404_key_ids: Vec<String>,
        revoke_500_key_ids: Vec<String>,
        requests: Mutex<Vec<(String, String, Option<Value>)>>,
        bundle_calls: Mutex<usize>,
        key_counter: Mutex<u64>,
        generation: Mutex<u64>,
        active_registry_toml: Mutex<String>,
        active_docs: Mutex<Vec<Value>>,
    }

    impl MockPdpHttp {
        fn new(bundle_status: u16) -> Self {
            Self {
                bundle_status,
                fail_bundle_on_call: None,
                fail_key_create_on_call: None,
                revoke_404_key_ids: Vec::new(),
                revoke_500_key_ids: Vec::new(),
                requests: Mutex::new(Vec::new()),
                bundle_calls: Mutex::new(0),
                key_counter: Mutex::new(0),
                generation: Mutex::new(1),
                active_registry_toml: Mutex::new(String::new()),
                active_docs: Mutex::new(Vec::new()),
            }
        }
    }

    impl HttpClient for MockPdpHttp {
        fn get(&self, url: &str, _bearer: Option<&str>) -> Result<HttpResponse> {
            self.requests
                .lock()
                .unwrap()
                .push(("GET".to_string(), url.to_string(), None));
            let current_gen = *self.generation.lock().unwrap();
            if url.ends_with("/v1/health") {
                return Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "status": "ok",
                        "generation": current_gen,
                        "policy_hash": format!("ph{current_gen}"),
                        "model_hash": format!("mh{current_gen}"),
                        "retained_events": 0,
                        "retention_secs": 3600,
                        "poisoned": false
                    })
                    .to_string(),
                });
            }
            if url.ends_with("/v1/registry") {
                let toml = self.active_registry_toml.lock().unwrap().clone();
                return Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "generation": current_gen,
                        "registry_hash": format!("rh{current_gen}"),
                        "model_hash": format!("mh{current_gen}"),
                        "toml": toml,
                        "registry": { "roles": {}, "agents": [], "resources": [] }
                    })
                    .to_string(),
                });
            }
            if url.ends_with("/v1/policies/documents") {
                let docs = self.active_docs.lock().unwrap();
                let summaries: Vec<Value> = docs
                    .iter()
                    .map(|d| {
                        json!({
                            "id": d["doc_id"],
                            "layer": d["layer"],
                            "description": d["description"].as_str().unwrap_or(""),
                            "enabled": d["enabled"].as_bool().unwrap_or(true),
                            "priority": d["priority"].as_i64().unwrap_or(0),
                            "rule_count": 1,
                            "policy_hash": "ph",
                            "version": 1,
                            "updated_at_ns": 1000,
                            "bindings": d["bindings"]
                        })
                    })
                    .collect();
                return Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "generation": current_gen,
                        "policy_hash": format!("ph{current_gen}"),
                        "documents": summaries
                    })
                    .to_string(),
                });
            }
            if let Some(doc_id) = url.rsplit("/v1/policies/documents/").next()
                && url.contains("/v1/policies/documents/")
            {
                let docs = self.active_docs.lock().unwrap();
                if let Some(d) = docs
                    .iter()
                    .find(|d| d["doc_id"].as_str() == Some(doc_id))
                {
                    return Ok(HttpResponse {
                        status: 200,
                        body: json!({
                            "id": d["doc_id"],
                            "layer": d["layer"],
                            "description": d["description"].as_str().unwrap_or(""),
                            "enabled": d["enabled"].as_bool().unwrap_or(true),
                            "priority": d["priority"].as_i64().unwrap_or(0),
                            "rule_count": 1,
                            "policy_hash": "ph",
                            "version": 1,
                            "updated_at_ns": 1000,
                            "bindings": d["bindings"],
                            "source": d["source"],
                            "rules": []
                        })
                        .to_string(),
                    });
                }
            }
            Ok(HttpResponse {
                status: 404,
                body: json!({"error":{"code":"NOT_FOUND","message":"not found","details":[]}})
                    .to_string(),
            })
        }

        fn post_json(
            &self,
            url: &str,
            body: &Value,
            _bearer: Option<&str>,
        ) -> Result<HttpResponse> {
            self.requests
                .lock()
                .unwrap()
                .push(("POST".to_string(), url.to_string(), Some(body.clone())));
            if url.ends_with("/v1/bundles/apply") {
                let mut calls = self.bundle_calls.lock().unwrap();
                *calls += 1;
                if self.bundle_status != 200 {
                    return Ok(HttpResponse {
                        status: self.bundle_status,
                        body: "Not Found".to_string(),
                    });
                }
                if self.fail_bundle_on_call == Some(*calls) {
                    return Ok(HttpResponse {
                        status: 500,
                        body: json!({"error":{"code":"INTERNAL_ERROR","message":"simulated bundle failure","details":[]}}).to_string(),
                    });
                }
                let mut g = self.generation.lock().unwrap();
                *g += 1;
                if let Some(reg) = body.get("registry_toml").and_then(|v| v.as_str()) {
                    *self.active_registry_toml.lock().unwrap() = reg.to_string();
                }
                let docs_arr = body
                    .get("documents")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let docs_len = docs_arr.len();
                *self.active_docs.lock().unwrap() = docs_arr;
                return Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "generation": *g,
                        "model_hash": format!("mh{}", *g),
                        "policy_hash": format!("ph{}", *g),
                        "registry_hash": format!("rh{}", *g),
                        "document_count": docs_len,
                        "replayed_events": 0,
                        "warnings": []
                    })
                    .to_string(),
                });
            }
            if url.ends_with("/v1/keys") {
                let mut cnt = self.key_counter.lock().unwrap();
                *cnt += 1;
                if self.fail_key_create_on_call == Some(*cnt) {
                    return Ok(HttpResponse {
                        status: 500,
                        body: json!({"error":{"code":"INTERNAL_ERROR","message":"simulated key mint failure","details":[]}}).to_string(),
                    });
                }
                let key_id = format!("key_mock_{}", *cnt);
                let agent_id = body["agent_id"].as_str().unwrap().to_string();
                let workspace_id = body["workspace_id"].as_str().unwrap().to_string();
                let roles = body["roles"].clone();
                let require_delegation = body["require_delegation"].as_bool().unwrap_or(false);
                return Ok(HttpResponse {
                    status: 200,
                    body: json!({
                        "key_id": key_id,
                        "key": format!("grk_agt_secret_{}", *cnt),
                        "agent_id": agent_id,
                        "workspace_id": workspace_id,
                        "group_id": workspace_id,
                        "roles": roles,
                        "require_delegation": require_delegation,
                        "created_at_ns": 1000,
                        "expires_at_ns": 2000,
                        "note": body["note"]
                    })
                    .to_string(),
                });
            }
            Ok(HttpResponse {
                status: 404,
                body: String::new(),
            })
        }

        fn put_json(
            &self,
            url: &str,
            body: &Value,
            _bearer: Option<&str>,
        ) -> Result<HttpResponse> {
            self.requests
                .lock()
                .unwrap()
                .push(("PUT".to_string(), url.to_string(), Some(body.clone())));
            Ok(HttpResponse {
                status: 500,
                body: "unexpected PUT".to_string(),
            })
        }

        fn patch_json(
            &self,
            url: &str,
            body: &Value,
            _bearer: Option<&str>,
        ) -> Result<HttpResponse> {
            self.requests
                .lock()
                .unwrap()
                .push(("PATCH".to_string(), url.to_string(), Some(body.clone())));
            Ok(HttpResponse {
                status: 500,
                body: "unexpected PATCH".to_string(),
            })
        }

        fn delete(&self, url: &str, _bearer: Option<&str>) -> Result<HttpResponse> {
            self.requests
                .lock()
                .unwrap()
                .push(("DELETE".to_string(), url.to_string(), None));
            let key_id = url.rsplit('/').next().unwrap_or("unknown");
            if self.revoke_500_key_ids.iter().any(|k| k == key_id) {
                return Ok(HttpResponse {
                    status: 500,
                    body: json!({"error":{"code":"INTERNAL_ERROR","message":"simulated revoke failure","details":[]}})
                        .to_string(),
                });
            }
            if self.revoke_404_key_ids.iter().any(|k| k == key_id) {
                return Ok(HttpResponse {
                    status: 404,
                    body: json!({"error":{"code":"NOT_FOUND","message":"already revoked","details":[]}})
                        .to_string(),
                });
            }
            Ok(HttpResponse {
                status: 200,
                body: json!({
                    "key_id": key_id,
                    "revoked": true
                })
                .to_string(),
            })
        }

        fn download_bytes(&self, _url: &str) -> Result<Vec<u8>> {
            Err(CliError::Other("not implemented".into()))
        }
    }

    fn base_apply_opts(pack: &str, out: Option<PathBuf>) -> PackApplyOptions {
        PackApplyOptions {
            pack: pack.to_string(),
            values: None,
            params: vec![],
            pdp_url: Some("http://127.0.0.1:8080".to_string()),
            admin_key: Some("grk_adm_test".to_string()),
            mode: None,
            out,
            offline: false,
            online: false,
            dry_run: false,
            skip_analyzer: true,
            analyzer_bin: None,
            no_keys: false,
            issue_keys: false,
            ttl_secs: Some(3600),
            force: false,
        }
    }

    #[test]
    fn apply_dry_run_makes_zero_disk_writes_and_zero_http_calls() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = HomeLayout::from_root(tmp.path().join("home"));
        let out_dir = tmp.path().join("dry-run-out");
        let http = MockPdpHttp::new(200);

        let mut opts = base_apply_opts("cloud-devsecops-genai", Some(out_dir.clone()));
        opts.dry_run = true;
        let report = run_pack_apply(&opts, &layout, &PassRunner, &http).unwrap();

        assert!(report.dry_run);
        assert!(!out_dir.exists());
        assert!(http.requests.lock().unwrap().is_empty());
        assert_eq!(report.doc_ids.len(), 6);
        assert!(
            report
                .planned_keys
                .iter()
                .any(|k| k.agent_id == "infra-admin-1" && k.roles == vec!["infra-admin", "mcp-admin"])
        );
    }

    #[test]
    fn apply_offline_materializes_files_without_baking_offline_true_and_supports_online_followup() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = HomeLayout::from_root(tmp.path().join("home"));
        let staged_dir = tmp.path().join("offline-saas");
        let http = MockPdpHttp::new(200);

        let mut offline_opts = base_apply_opts("saas-privacy-residency", Some(staged_dir.clone()));
        offline_opts.params = vec!["eu_workspace_id=eu-dublin-prod".to_string()];
        offline_opts.pdp_url = None;
        offline_opts.admin_key = None;
        offline_opts.offline = true;

        let report = run_pack_apply(&offline_opts, &layout, &PassRunner, &http).unwrap();
        assert!(report.offline);
        assert!(http.requests.lock().unwrap().is_empty());
        assert!(staged_dir.join("redactor.toml").is_file());
        assert!(staged_dir.join("redactor-cn.toml").is_file());
        assert!(staged_dir.join("pack.env.example").is_file());
        assert!(!staged_dir.join("pack.env").exists());
        assert_eq!(report.redactor_start_commands.len(), 2);

        // Staged pack-values.toml must NOT persist deploy.offline = true.
        let staged_values = PackValuesFile::load(&staged_dir.join(PACK_VALUES_FILENAME)).unwrap();
        assert!(!staged_values.deploy.offline);

        // Applying the offline-staged directory online directly succeeds without passing --online.
        let online_out = tmp.path().join("live-saas");
        let mut online_opts =
            base_apply_opts(&staged_dir.display().to_string(), Some(online_out.clone()));
        online_opts.force = false;
        let live_report = run_pack_apply(&online_opts, &layout, &PassRunner, &http).unwrap();
        assert!(!live_report.offline);
        assert_eq!(live_report.generation, Some(2));
        assert!(online_out.join("pack.env").is_file());
    }

    #[test]
    fn apply_supports_online_and_issue_keys_reverse_overrides_and_rejects_offline_pdp_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = HomeLayout::from_root(tmp.path().join("home"));
        let http = MockPdpHttp::new(200);

        // --offline combined with --pdp-url or --admin-key must fail validation.
        let mut bad_offline = base_apply_opts("starter-dev", Some(tmp.path().join("bad")));
        bad_offline.offline = true;
        let err = run_pack_apply(&bad_offline, &layout, &PassRunner, &http).unwrap_err();
        assert!(err.to_string().contains("cannot combine --offline"));

        // Values file with deploy.offline = true and deploy.issue_keys = false can be overridden
        // via --online and --issue-keys.
        let loaded = load_builtin_pack("starter-dev").unwrap();
        let defaults = resolve_params(&loaded.manifest, None, &[]).unwrap();
        let mut vf = PackValuesFile::from_manifest(&loaded.manifest, PackValuesSource::Manual, defaults);
        vf.deploy.offline = true;
        vf.deploy.issue_keys = false;
        let vf_path = tmp.path().join("offline-no-keys.toml");
        vf.save(&vf_path, false).unwrap();

        let live_out = tmp.path().join("override-live");
        let mut override_opts = base_apply_opts("starter-dev", Some(live_out.clone()));
        override_opts.values = Some(vf_path);
        override_opts.online = true;
        override_opts.issue_keys = true;

        let report = run_pack_apply(&override_opts, &layout, &PassRunner, &http).unwrap();
        assert!(!report.offline);
        assert_eq!(report.issued_keys.len(), 5);
        assert!(live_out.join("pack.env").is_file());
    }

    #[test]
    fn apply_online_requires_admin_key_before_mutating_pdp_when_issuing_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = HomeLayout::from_root(tmp.path().join("home-no-creds"));
        let http = MockPdpHttp::new(200);

        // Ensure environment admin keys do not mask this test by verifying when no local/CLI token exists.
        // If the host happens not to export GRIMSEL_ADMIN_KEY/DBOX_ADMIN_TOKEN, this exercises the exact path.
        if std::env::var("GRIMSEL_ADMIN_KEY").is_err()
            && std::env::var("GRIMSEL_ADMIN_TOKEN").is_err()
            && std::env::var("DBOX_ADMIN_TOKEN").is_err()
        {
            let mut opts = base_apply_opts("starter-dev", Some(tmp.path().join("out")));
            opts.admin_key = None;
            let err = run_pack_apply(&opts, &layout, &PassRunner, &http).unwrap_err();
            assert!(err.to_string().contains("requires an Admin Key"));
            assert!(
                http.requests.lock().unwrap().is_empty(),
                "must NOT touch remote PDP before checking Admin Key"
            );
        }
    }

    #[test]
    fn apply_online_404_or_405_returns_upgrade_error_without_non_atomic_fallback() {
        for status in [404u16, 405u16] {
            let tmp = tempfile::tempdir().unwrap();
            let layout = HomeLayout::from_root(tmp.path().join("home"));
            let http = MockPdpHttp::new(status);

            let opts = base_apply_opts("starter-dev", Some(tmp.path().join("out")));
            let err = run_pack_apply(&opts, &layout, &PassRunner, &http).unwrap_err();

            let msg = err.to_string();
            assert!(msg.contains("upgrade dbox-server"), "unexpected err: {msg}");
            let reqs = http.requests.lock().unwrap();
            assert!(reqs.iter().all(|(m, _, _)| m != "PUT"));
            // Pre-WAL state.json must be cleanly rolled back to pack == None.
            assert!(OwnershipState::load(&layout).unwrap().pack.is_none());
        }
    }

    #[test]
    fn apply_online_rolls_back_keys_and_pdp_on_midway_key_mint_failure_and_retains_unrevoked_state() {
        // Case A: Full clean rollback (all previously minted keys revoke cleanly + PDP restores).
        {
            let tmp = tempfile::tempdir().unwrap();
            let layout = HomeLayout::from_root(tmp.path().join("home-clean-rb"));
            let mut http = MockPdpHttp::new(200);
            http.fail_key_create_on_call = Some(3);

            let opts = base_apply_opts("starter-dev", Some(tmp.path().join("out")));
            let err = run_pack_apply(&opts, &layout, &PassRunner, &http).unwrap_err();
            assert!(
                matches!(err, CliError::RollbackPerformed { .. }),
                "expected clean RollbackPerformed, got: {err}"
            );
            // Newly minted keys key_mock_2 and key_mock_1 must have been revoked in reverse order.
            let deletes: Vec<String> = http
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|(m, _, _)| m == "DELETE")
                .map(|(_, u, _)| u.rsplit('/').next().unwrap().to_string())
                .collect();
            assert_eq!(deletes, vec!["key_mock_2", "key_mock_1"]);
            // PDP restored to empty Day-0 snapshot.
            assert!(http.active_docs.lock().unwrap().is_empty());
            // State restored cleanly to None.
            assert!(OwnershipState::load(&layout).unwrap().pack.is_none());
        }

        // Case B: Partial rollback failure (key_mock_1 revoke returns 500):
        // must NOT swallow error and MUST persist unrevoked key + Day-0 baseline in state.json.
        {
            let tmp = tempfile::tempdir().unwrap();
            let layout = HomeLayout::from_root(tmp.path().join("home-partial-rb"));
            let mut http = MockPdpHttp::new(200);
            http.fail_key_create_on_call = Some(3);
            http.revoke_500_key_ids = vec!["key_mock_1".to_string()];

            let opts = base_apply_opts("starter-dev", Some(tmp.path().join("out")));
            let err = run_pack_apply(&opts, &layout, &PassRunner, &http).unwrap_err();
            assert!(err.to_string().contains("key_mock_1"));
            let saved = OwnershipState::load(&layout).unwrap().pack.expect("recovery pack state retained");
            assert_eq!(saved.keys.len(), 1);
            assert_eq!(saved.keys[0].key_id, "key_mock_1");
            assert!(saved.baseline.is_some());
        }
    }

    #[test]
    fn apply_force_inherits_day0_baseline_revokes_old_keys_and_blocks_cross_pdp_reapply() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = HomeLayout::from_root(tmp.path().join("home"));
        let out_dir = tmp.path().join("applied");
        let mut http = MockPdpHttp::new(200);
        // Simulate pre-existing Day-0 stock registry content on PDP.
        *http.active_registry_toml.lock().unwrap() = "[roles]\nstock = []\n".to_string();

        // 1. First apply on 127.0.0.1:8080 (mints key_mock_1..5).
        let opts1 = base_apply_opts("starter-dev", Some(out_dir.clone()));
        run_pack_apply(&opts1, &layout, &PassRunner, &http).unwrap();
        let state1 = OwnershipState::load(&layout).unwrap().pack.unwrap();
        assert_eq!(state1.keys.len(), 5);
        assert_eq!(
            state1.baseline.as_ref().unwrap().registry_toml,
            "[roles]\nstock = []\n"
        );

        // 2. Attempting --force apply against a DIFFERENT PDP URL must be rejected.
        let mut cross_opts = base_apply_opts("starter-dev", Some(out_dir.clone()));
        cross_opts.pdp_url = Some("http://127.0.0.1:9999".to_string());
        cross_opts.force = true;
        let cross_err = run_pack_apply(&cross_opts, &layout, &PassRunner, &http).unwrap_err();
        assert!(cross_err.to_string().contains("different PDP instance"));

        // 3. --force reapply on SAME PDP revokes superseded old keys (retain key_mock_1 if 500)
        //    and preserves original Day-0 baseline (NOT intermediate starter-dev registry!).
        http.revoke_500_key_ids = vec!["key_mock_1".to_string()];
        let mut opts2 = base_apply_opts("cloud-devsecops-genai", Some(out_dir.clone()));
        opts2.force = true;
        let report2 = run_pack_apply(&opts2, &layout, &PassRunner, &http).unwrap();
        assert!(
            report2
                .warnings
                .iter()
                .any(|w| w.contains("key_mock_1"))
        );

        let state2 = OwnershipState::load(&layout).unwrap().pack.unwrap();
        assert_eq!(
            state2.baseline.as_ref().unwrap().registry_toml,
            "[roles]\nstock = []\n",
            "Day-0 baseline must be inherited across --force reapplies"
        );
        // New 6 keys + 1 unrevoked old key_mock_1 retained for detach.
        assert_eq!(state2.keys.len(), 7);
        assert!(state2.keys.iter().any(|k| k.key_id == "key_mock_1"));
    }

    #[test]
    fn apply_online_status_and_detach_enforce_url_match_and_retain_state_on_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = HomeLayout::from_root(tmp.path().join("home"));
        let out_dir = tmp.path().join("applied-cloud");
        let mut http = MockPdpHttp::new(200);
        http.revoke_404_key_ids = vec!["key_mock_2".to_string()];

        // 1. Apply cloud-devsecops-genai online.
        let mut apply_opts = base_apply_opts("cloud-devsecops-genai", Some(out_dir.clone()));
        apply_opts.params = vec!["egress_budget_bytes_60s=524288".to_string()];
        let apply_report = run_pack_apply(&apply_opts, &layout, &PassRunner, &http).unwrap();

        assert_eq!(apply_report.generation, Some(2));
        assert_eq!(apply_report.issued_keys.len(), 6);
        let infra_meta = apply_report
            .issued_keys
            .iter()
            .find(|k| k.agent_id == "infra-admin-1")
            .unwrap();
        assert_eq!(infra_meta.roles, vec!["infra-admin", "mcp-admin"]);

        // Verify pack.env is 0600, POSIX single-quoted, and state.json has zero secrets.
        let env_path = out_dir.join("pack.env");
        assert!(check_mode_0600(&env_path).unwrap());
        let env_raw = fs::read_to_string(&env_path).unwrap();
        assert!(env_raw.contains("export GRIMSEL_PDP_URL='http://127.0.0.1:8080'"));
        assert!(env_raw.contains("export GRIMSEL_INFRA_ADMIN_KEY='grk_agt_secret_"));

        let state_raw = fs::read_to_string(layout.state_path()).unwrap();
        assert!(!state_raw.contains("grk_agt_secret_"));

        // 2. Detach with mismatched --pdp-url must fail without touching PDP or state.
        let req_count_before = http.requests.lock().unwrap().len();
        let mismatch_err = run_pack_detach(
            &PackDetachOptions {
                pdp_url: Some("http://127.0.0.1:9090".to_string()),
                admin_key: Some("grk_adm_test".to_string()),
                dry_run: false,
            },
            &layout,
            &http,
        )
        .unwrap_err();
        assert!(mismatch_err.to_string().contains("cross-instance detach"));
        assert_eq!(http.requests.lock().unwrap().len(), req_count_before);
        assert!(OwnershipState::load(&layout).unwrap().pack.is_some());

        // 3. Detach when key_mock_3 returns 500 must retain key_mock_3 in state.json
        //    and return Err (never clear state.pack while keys remain unrevoked).
        http.revoke_500_key_ids = vec!["key_mock_3".to_string()];
        let partial_err = run_pack_detach(
            &PackDetachOptions {
                pdp_url: Some("http://127.0.0.1:8080/".to_string()),
                admin_key: Some("grk_adm_test".to_string()),
                dry_run: false,
            },
            &layout,
            &http,
        )
        .unwrap_err();
        assert!(partial_err.to_string().contains("key_mock_3"));
        let retained = OwnershipState::load(&layout)
            .unwrap()
            .pack
            .expect("state.pack must remain when key revocation fails");
        assert_eq!(retained.keys.len(), 1);
        assert_eq!(retained.keys[0].key_id, "key_mock_3");
        // Baseline was already restored cleanly so baseline is cleared while key_mock_3 awaits retry.
        assert!(retained.baseline.is_none());

        // 4. Retry detach once key_mock_3 revocation succeeds: finishes cleanly and clears state.pack.
        http.revoke_500_key_ids.clear();
        let retry_detach = run_pack_detach(
            &PackDetachOptions {
                pdp_url: None,
                admin_key: Some("grk_adm_test".to_string()),
                dry_run: false,
            },
            &layout,
            &http,
        )
        .unwrap();
        assert!(retry_detach.detached);
        assert_eq!(retry_detach.key_revocations.len(), 1);
        assert_eq!(retry_detach.key_revocations[0].status, "revoked");
        assert!(OwnershipState::load(&layout).unwrap().pack.is_none());

        // 5. Detach when bundle_apply baseline restore fails retains baseline
        //    and already-cleared keys state so idempotent retry completes cleanly.
        let mut http2 = MockPdpHttp::new(200);
        let out_dir2 = tmp.path().join("applied-starter-2");
        let opts_apply2 = base_apply_opts("starter-dev", Some(out_dir2));
        run_pack_apply(&opts_apply2, &layout, &PassRunner, &http2).unwrap();
        // Second bundle_apply call is the detach baseline restore; make it return 500.
        http2.fail_bundle_on_call = Some(2);
        let base_fail = run_pack_detach(
            &PackDetachOptions {
                pdp_url: None,
                admin_key: Some("grk_adm_test".to_string()),
                dry_run: false,
            },
            &layout,
            &http2,
        )
        .unwrap_err();
        assert!(base_fail.to_string().contains("restore pre-pack PDP baseline"));
        let retained_for_base = OwnershipState::load(&layout)
            .unwrap()
            .pack
            .expect("baseline must be retained on restore failure");
        assert!(retained_for_base.keys.is_empty());
        assert!(retained_for_base.baseline.is_some());

        http2.fail_bundle_on_call = None;
        let retry_base = run_pack_detach(
            &PackDetachOptions {
                pdp_url: None,
                admin_key: Some("grk_adm_test".to_string()),
                dry_run: false,
            },
            &layout,
            &http2,
        )
        .unwrap();
        assert!(retry_base.detached);
        assert!(retry_base.baseline_restored);
        assert!(OwnershipState::load(&layout).unwrap().pack.is_none());
    }

    #[test]
    fn pack_env_quotes_special_shell_chars_and_rejects_control_or_whitespace_secrets() {
        let loaded = load_builtin_pack("starter-dev").unwrap();
        let rendered = render_pack_env_file(
            &loaded.manifest,
            "http://127.0.0.1:8080/$HOME'$(id)`uname`",
            &[("GRIMSEL_TEST_KEY".to_string(), "grk_agt_abc'def".to_string())],
        )
        .unwrap();
        assert!(rendered.contains(
            "export GRIMSEL_PDP_URL='http://127.0.0.1:8080/$HOME'\"'\"'$(id)`uname`'"
        ));
        assert!(rendered.contains("export GRIMSEL_TEST_KEY='grk_agt_abc'\"'\"'def'"));

        // Control / newline / whitespace secrets must be rejected.
        for bad_secret in ["secret\ninjected=1", "secret\0nul", "secret with space", ""] {
            assert!(
                render_pack_env_file(
                    &loaded.manifest,
                    "http://127.0.0.1:8080",
                    &[("GRIMSEL_TEST_KEY".to_string(), bad_secret.to_string())],
                )
                .is_err(),
                "bad secret '{bad_secret:?}' MUST be rejected"
            );
        }
        assert!(
            render_pack_env_file(&loaded.manifest, "http://127.0.0.1:8080\nevil=1", &[]).is_err()
        );
    }

    #[test]
    fn apply_rejects_conflicting_param_on_static_exported_dir_and_normalizes_relative_out() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = HomeLayout::from_root(tmp.path().join("home"));
        let export_dir = tmp.path().join("exported");
        let http = MockPdpHttp::new(200);

        run_pack_export(&PackExportOptions {
            pack: "starter-dev".to_string(),
            out: export_dir.clone(),
            values: None,
            params: vec!["workspace_root=/srv/exported".to_string()],
            force: false,
        })
        .unwrap();

        // Conflicting --param on static exported dir rejected by apply.
        let mut conflict_opts =
            base_apply_opts(&export_dir.display().to_string(), Some(tmp.path().join("out")));
        conflict_opts.params = vec!["workspace_root=/srv/other".to_string()];
        let err = run_pack_apply(&conflict_opts, &layout, &PassRunner, &http).unwrap_err();
        assert!(
            err.to_string()
                .contains("already-rendered static pack directory")
        );

        // Relative --out is normalized to an absolute path in report and state.json.
        let rel_out = PathBuf::from("target/pack-rel-out-test-dir");
        let _ = fs::remove_dir_all(&rel_out);
        let mut rel_opts = base_apply_opts("starter-dev", Some(rel_out.clone()));
        rel_opts.dry_run = true;
        let rel_report = run_pack_apply(&rel_opts, &layout, &PassRunner, &http).unwrap();
        assert!(
            rel_report.output_dir.is_absolute(),
            "output_dir must be normalized to absolute path, got {}",
            rel_report.output_dir.display()
        );
        assert!(rel_report.output_dir.ends_with(&rel_out));
    }
}
