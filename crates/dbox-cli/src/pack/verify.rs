//! Policy Pack verification pipeline:
//! 1. Parameter validation & placeholder-free rendering
//! 2. Native `dbox_proto::RegistryConfig` strict + zero-warning validation
//! 3. Native `dbox_redactor::CompiledConfig` validation for every `redactor*.toml`
//! 4. All 5 `grimsel-analyzer --grimsel-schema` formal gates in a `0700` temp staging dir.

use std::path::{Path, PathBuf};

use dbox_proto::RegistryConfig;
use dbox_redactor::CompiledConfig;
use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};
use crate::pack::catalog::{PackSource, load_pack};
use crate::pack::render::{
    RenderedPack, assert_no_leftover_placeholders, ensure_no_conflicting_static_dir_overrides,
    render_pack,
};
use crate::pack::values::{PackValuesFile, resolve_params};
use crate::paths::write_atomic;
use crate::rsi::resolve_analyzer_binary;
use crate::sys::CommandRunner;

pub const ENV_GRIMSEL_ANALYZER_BIN: &str = "GRIMSEL_ANALYZER_BIN";

/// Options for `grimsel pack verify`.
#[derive(Debug, Clone)]
pub struct PackVerifyOptions {
    pub pack: String,
    pub values: Option<PathBuf>,
    pub params: Vec<String>,
    pub analyzer_bin: Option<PathBuf>,
}

/// Outcome of a single `grimsel-analyzer` formal verification gate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnalyzerGateResult {
    pub name: String,
    pub command: Vec<String>,
    pub passed: bool,
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_summary: Option<String>,
}

/// Structured report emitted by `grimsel pack verify`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackVerifyReport {
    pub pack_id: String,
    pub pack_version: String,
    pub source: String,
    pub passed: bool,
    pub registry_roles: usize,
    pub registry_agents: usize,
    pub registry_resources: usize,
    pub registry_warnings: Vec<String>,
    pub policy_documents: usize,
    pub redactor_files_checked: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyzer_bin: Option<String>,
    pub analyzer_skipped: bool,
    pub analyzer_gates: Vec<AnalyzerGateResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Resolves the `grimsel-analyzer` binary in strict priority order:
/// `--analyzer-bin` -> `GRIMSEL_ANALYZER_BIN` -> `PATH` -> sibling next to current executable.
///
/// Fails closed if the binary cannot be found (never silently skips verification).
pub fn resolve_pack_analyzer_binary(
    runner: &dyn CommandRunner,
    explicit_bin: Option<&Path>,
) -> Result<String> {
    if let Some(explicit) = explicit_bin {
        return resolve_analyzer_binary(runner, Some(explicit))?.ok_or_else(|| {
            CliError::Preflight(format!(
                "specified --analyzer-bin '{}' was not found or is not executable",
                explicit.display()
            ))
        });
    }

    if let Ok(env_val) = std::env::var(ENV_GRIMSEL_ANALYZER_BIN) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            let env_path = PathBuf::from(trimmed);
            return resolve_analyzer_binary(runner, Some(&env_path))?.ok_or_else(|| {
                CliError::Preflight(format!(
                    "{ENV_GRIMSEL_ANALYZER_BIN}='{trimmed}' was not found or is not executable"
                ))
            });
        }
    }

    resolve_analyzer_binary(runner, None)?.ok_or_else(|| {
        CliError::Preflight(format!(
            "grimsel-analyzer binary not found in PATH or beside grimsel executable. Install grimsel-analyzer, set {ENV_GRIMSEL_ANALYZER_BIN}, or pass --analyzer-bin <path>."
        ))
    })
}

/// Validates rendered `registry.toml` (strict + zero warnings) and every rendered `redactor*.toml`.
pub fn validate_rendered_native_configs(
    rendered: &RenderedPack,
) -> Result<(usize, usize, usize, Vec<String>)> {
    assert_no_leftover_placeholders(&rendered.pack_toml, "pack.toml")?;
    assert_no_leftover_placeholders(&rendered.registry_toml, "registry.toml")?;
    assert_no_leftover_placeholders(
        &rendered.perimeter_json,
        &rendered.manifest.analyzer.perimeter_file,
    )?;
    for pol in &rendered.policies {
        assert_no_leftover_placeholders(&pol.source, &pol.file)?;
    }
    for (file, content) in &rendered.redactors {
        assert_no_leftover_placeholders(content, file)?;
    }

    // 1. Native World Registry validation (zero errors and zero warnings).
    let reg = RegistryConfig::from_toml_str(&rendered.registry_toml).map_err(|err| {
        CliError::Validation(format!(
            "rendered registry.toml failed TOML parsing/validation: {err}"
        ))
    })?;
    reg.validate_strict().map_err(|err| {
        CliError::Validation(format!(
            "rendered registry.toml failed strict validation: {err}"
        ))
    })?;
    let warnings = reg.validate_warnings().map_err(|err| {
        CliError::Validation(format!(
            "rendered registry.toml warning check failed: {err}"
        ))
    })?;
    if !warnings.is_empty() {
        let formatted: Vec<String> = warnings
            .iter()
            .map(|w| format!("[{}] {}", w.code, w.message))
            .collect();
        return Err(CliError::Validation(format!(
            "rendered registry.toml produced {} warning(s) (zero warnings required): {}",
            formatted.len(),
            formatted.join("; ")
        )));
    }

    // 2. Native dbox-redactor validation for every declared redactor*.toml.
    let mut redactor_files_checked = Vec::with_capacity(rendered.redactors.len());
    for (file, content) in &rendered.redactors {
        CompiledConfig::from_toml_str(content).map_err(|err| {
            CliError::Validation(format!(
                "rendered redactor config '{file}' failed validation: {err}"
            ))
        })?;
        redactor_files_checked.push(file.clone());
    }

    Ok((
        reg.roles.len(),
        reg.agents.len(),
        reg.resources.len(),
        redactor_files_checked,
    ))
}

/// Executes all 5 `grimsel-analyzer --grimsel-schema` formal verification gates inside an
/// exclusive atomic `0700` temporary staging directory. Returns `(analyzer_bin, gate_results)`.
pub fn run_analyzer_five_gates(
    rendered: &RenderedPack,
    runner: &dyn CommandRunner,
    explicit_bin: Option<&Path>,
) -> Result<(String, Vec<AnalyzerGateResult>)> {
    let analyzer_bin = resolve_pack_analyzer_binary(runner, explicit_bin)?;

    let prefix = format!("grimsel-pack-verify-{}-", rendered.manifest.pack.id);
    let mut builder = tempfile::Builder::new();
    builder.prefix(&prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let stage_dir_guard = builder.tempdir().map_err(|err| {
        CliError::Preflight(format!(
            "failed to create exclusive 0700 temp staging directory: {err}"
        ))
    })?;
    let stage_dir = stage_dir_guard.path();

    let stage_registry = stage_dir.join("registry.toml");
    let stage_policy = stage_dir.join("assembled.dw");
    let stage_perimeter = stage_dir.join("perimeter.json");

    write_atomic(
        &stage_registry,
        rendered.registry_toml.as_bytes(),
        Some(0o600),
    )?;
    write_atomic(
        &stage_policy,
        rendered.assembled_policy.as_bytes(),
        Some(0o600),
    )?;
    write_atomic(
        &stage_perimeter,
        rendered.perimeter_json.as_bytes(),
        Some(0o600),
    )?;

    let reg_s = stage_registry.to_string_lossy().into_owned();
    let pol_s = stage_policy.to_string_lossy().into_owned();
    let per_s = stage_perimeter.to_string_lossy().into_owned();

    let gates: [(&str, Vec<&str>); 5] = [
        (
            "validate",
            vec![
                "--grimsel-schema",
                "validate",
                "--registry",
                reg_s.as_str(),
                "--policy",
                pol_s.as_str(),
            ],
        ),
        (
            "validate_perimeter",
            vec![
                "--grimsel-schema",
                "validate",
                "--perimeter",
                per_s.as_str(),
                "--registry",
                reg_s.as_str(),
                "--policy",
                pol_s.as_str(),
            ],
        ),
        (
            "perimeter_pack",
            vec![
                "--grimsel-schema",
                "perimeter",
                "--perimeter",
                per_s.as_str(),
                "--registry",
                reg_s.as_str(),
                "--policy",
                pol_s.as_str(),
            ],
        ),
        (
            "perimeter_grimsel_standard",
            vec![
                "--grimsel-schema",
                "perimeter",
                "--preset",
                "grimsel-standard",
                "--registry",
                reg_s.as_str(),
                "--policy",
                pol_s.as_str(),
            ],
        ),
        (
            "perimeter_grimsel_delegation_guard",
            vec![
                "--grimsel-schema",
                "perimeter",
                "--preset",
                "grimsel-delegation-guard",
                "--registry",
                reg_s.as_str(),
                "--policy",
                pol_s.as_str(),
            ],
        ),
    ];

    let mut results = Vec::with_capacity(gates.len());
    for (name, args) in gates {
        let out = runner.run(&analyzer_bin, &args, &[], None)?;
        let passed = out.success();
        let stderr_summary = if passed {
            None
        } else {
            let combined = if !out.stderr.trim().is_empty() {
                out.stderr.trim().to_string()
            } else {
                out.stdout.trim().to_string()
            };
            Some(combined.chars().take(600).collect())
        };
        results.push(AnalyzerGateResult {
            name: name.to_string(),
            command: std::iter::once(analyzer_bin.clone())
                .chain(args.into_iter().map(ToString::to_string))
                .collect(),
            passed,
            exit_code: out.status_code,
            stderr_summary,
        });
    }

    Ok((analyzer_bin, results))
}

/// Verifies a rendered pack through native validators and optional `grimsel-analyzer` gates.
pub fn verify_rendered_pack(
    rendered: &RenderedPack,
    runner: &dyn CommandRunner,
    explicit_bin: Option<&Path>,
    skip_analyzer: bool,
) -> Result<PackVerifyReport> {
    let (roles, agents, resources, redactor_files_checked) =
        validate_rendered_native_configs(rendered)?;

    let (analyzer_bin, analyzer_gates, errors) = if skip_analyzer {
        (None, Vec::new(), Vec::new())
    } else {
        let (bin, gates) = run_analyzer_five_gates(rendered, runner, explicit_bin)?;
        let errs: Vec<String> = gates
            .iter()
            .filter(|g| !g.passed)
            .map(|g| {
                format!(
                    "grimsel-analyzer gate '{}' failed (exit {:?}): {}",
                    g.name,
                    g.exit_code,
                    g.stderr_summary.as_deref().unwrap_or("<no output>")
                )
            })
            .collect();
        (Some(bin), gates, errs)
    };

    let passed = errors.is_empty();
    Ok(PackVerifyReport {
        pack_id: rendered.manifest.pack.id.clone(),
        pack_version: rendered.manifest.pack.version.clone(),
        source: rendered.source.display_label(),
        passed,
        registry_roles: roles,
        registry_agents: agents,
        registry_resources: resources,
        registry_warnings: Vec::new(),
        policy_documents: rendered.policies.len(),
        redactor_files_checked,
        analyzer_bin,
        analyzer_skipped: skip_analyzer,
        analyzer_gates,
        errors,
    })
}

/// Entrypoint for `grimsel pack verify <pack-id|dir>`.
/// Always runs all 5 `grimsel-analyzer` gates and fails closed if the binary is missing.
pub fn run_pack_verify(
    opts: &PackVerifyOptions,
    runner: &dyn CommandRunner,
) -> Result<PackVerifyReport> {
    let loaded = load_pack(&opts.pack)?;
    let values_file = match opts.values.as_deref() {
        Some(path) => Some(PackValuesFile::load(path)?),
        None => match &loaded.source {
            PackSource::Directory(dir) => {
                let candidate = dir.join("pack-values.toml");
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
    verify_rendered_pack(&rendered, runner, opts.analyzer_bin.as_deref(), false)
}

/// Formats `PackVerifyReport` as JSON or concise human-readable text.
pub fn format_pack_verify(report: &PackVerifyReport, json: bool) -> Result<String> {
    if json {
        let mut s = serde_json::to_string_pretty(report)?;
        s.push('\n');
        return Ok(s);
    }

    let mut out = String::new();
    out.push_str(&format!(
        "Policy Pack Verification: {} v{} ({})\n",
        report.pack_id,
        report.pack_version,
        if report.passed { "PASS" } else { "FAIL" }
    ));
    out.push_str(&format!("  source:    {}\n", report.source));
    out.push_str(&format!(
        "  registry:  {} roles, {} agents, {} resources (0 warnings)\n",
        report.registry_roles, report.registry_agents, report.registry_resources
    ));
    out.push_str(&format!("  policies:  {} documents\n", report.policy_documents));
    if report.redactor_files_checked.is_empty() {
        out.push_str("  redactor:  none\n");
    } else {
        out.push_str(&format!(
            "  redactor:  {} validated ({})\n",
            report.redactor_files_checked.len(),
            report.redactor_files_checked.join(", ")
        ));
    }
    if let Some(ref bin) = report.analyzer_bin {
        out.push_str(&format!("  analyzer:  {bin}\n"));
    }
    for gate in &report.analyzer_gates {
        out.push_str(&format!(
            "    [{}] {} (exit {:?})\n",
            if gate.passed { "PASS" } else { "FAIL" },
            gate.name,
            gate.exit_code
        ));
        if let Some(ref summary) = gate.stderr_summary {
            out.push_str(&format!("           {summary}\n"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use crate::sys::CommandOutput;

    struct FakeAnalyzerRunner {
        exists: bool,
        fail_gate_index: Option<usize>,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl CommandRunner for FakeAnalyzerRunner {
        fn run(
            &self,
            program: &str,
            args: &[&str],
            _env: &[(&str, &str)],
            _cwd: Option<&Path>,
        ) -> Result<CommandOutput> {
            let mut guard = self.calls.lock().unwrap();
            let idx = guard.len();
            let mut full = vec![program.to_string()];
            full.extend(args.iter().map(|s| (*s).to_string()));
            guard.push(full);
            if self.fail_gate_index == Some(idx) {
                Ok(CommandOutput::err(2, "simulated perimeter counterexample"))
            } else {
                Ok(CommandOutput::ok("PASS"))
            }
        }

        fn command_exists(&self, _program: &str) -> bool {
            self.exists
        }
    }

    #[test]
    fn verify_fails_closed_when_analyzer_binary_is_missing() {
        let runner = FakeAnalyzerRunner {
            exists: false,
            fail_gate_index: None,
            calls: Mutex::new(Vec::new()),
        };
        let err = run_pack_verify(
            &PackVerifyOptions {
                pack: "starter-dev".to_string(),
                values: None,
                params: vec![],
                analyzer_bin: Some(PathBuf::from("/nonexistent/grimsel-analyzer-missing")),
            },
            &runner,
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::Preflight(_)),
            "missing analyzer must return Preflight error, got: {err}"
        );
    }

    #[test]
    fn verify_invokes_all_five_analyzer_gates_and_reports_failures() {
        let runner = FakeAnalyzerRunner {
            exists: true,
            fail_gate_index: None,
            calls: Mutex::new(Vec::new()),
        };
        let report = run_pack_verify(
            &PackVerifyOptions {
                pack: "starter-dev".to_string(),
                values: None,
                params: vec![],
                analyzer_bin: Some(PathBuf::from("grimsel-analyzer")),
            },
            &runner,
        )
        .unwrap();
        assert!(report.passed);
        assert_eq!(report.analyzer_gates.len(), 5);
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 5);
        assert!(calls[0].contains(&"validate".to_string()));
        assert!(calls[1].contains(&"--perimeter".to_string()));
        assert!(calls[2].contains(&"perimeter".to_string()));
        assert!(calls[3].contains(&"grimsel-standard".to_string()));
        assert!(calls[4].contains(&"grimsel-delegation-guard".to_string()));

        // When gate 3 fails, verify reports passed == false with error details.
        let failing_runner = FakeAnalyzerRunner {
            exists: true,
            fail_gate_index: Some(2),
            calls: Mutex::new(Vec::new()),
        };
        let fail_report = run_pack_verify(
            &PackVerifyOptions {
                pack: "starter-dev".to_string(),
                values: None,
                params: vec![],
                analyzer_bin: Some(PathBuf::from("grimsel-analyzer")),
            },
            &failing_runner,
        )
        .unwrap();
        assert!(!fail_report.passed);
        assert_eq!(fail_report.errors.len(), 1);
        assert!(fail_report.errors[0].contains("perimeter_pack"));
    }

    #[test]
    fn verify_rejects_conflicting_param_overrides_on_static_exported_dir_and_uses_0700_tempdir() {
        use crate::pack::apply::{PackExportOptions, run_pack_export};

        struct ModeInspectingRunner {
            observed_stage_dir: Mutex<Option<PathBuf>>,
            observed_mode_0700: Mutex<bool>,
        }

        impl CommandRunner for ModeInspectingRunner {
            fn run(
                &self,
                _program: &str,
                args: &[&str],
                _env: &[(&str, &str)],
                _cwd: Option<&Path>,
            ) -> Result<CommandOutput> {
                if let Some(pos) = args.iter().position(|a| *a == "--registry")
                    && let Some(reg_path) = args.get(pos + 1)
                    && let Some(dir) = Path::new(reg_path).parent()
                {
                    *self.observed_stage_dir.lock().unwrap() = Some(dir.to_path_buf());
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
                        *self.observed_mode_0700.lock().unwrap() = mode == 0o700;
                    }
                    #[cfg(not(unix))]
                    {
                        *self.observed_mode_0700.lock().unwrap() = true;
                    }
                }
                Ok(CommandOutput::ok("PASS"))
            }

            fn command_exists(&self, _program: &str) -> bool {
                true
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let export_dir = tmp.path().join("exported-starter");
        run_pack_export(&PackExportOptions {
            pack: "starter-dev".to_string(),
            out: export_dir.clone(),
            values: None,
            params: vec!["workspace_root=/srv/exported".to_string()],
            force: false,
        })
        .unwrap();

        let runner = ModeInspectingRunner {
            observed_stage_dir: Mutex::new(None),
            observed_mode_0700: Mutex::new(false),
        };

        // Direct verification of exported dir passes and uses an exclusive 0700 tempdir cleaned on drop.
        let ok_report = run_pack_verify(
            &PackVerifyOptions {
                pack: export_dir.display().to_string(),
                values: None,
                params: vec![],
                analyzer_bin: Some(PathBuf::from("grimsel-analyzer")),
            },
            &runner,
        )
        .unwrap();
        assert!(ok_report.passed);
        assert!(*runner.observed_mode_0700.lock().unwrap());
        let stage_dir = runner.observed_stage_dir.lock().unwrap().clone().unwrap();
        assert!(
            !stage_dir.exists(),
            "exclusive staging tempdir must be removed on drop"
        );

        // Conflicting --param override on static exported dir must be rejected.
        let conflict_err = run_pack_verify(
            &PackVerifyOptions {
                pack: export_dir.display().to_string(),
                values: None,
                params: vec!["workspace_root=/srv/different".to_string()],
                analyzer_bin: Some(PathBuf::from("grimsel-analyzer")),
            },
            &runner,
        )
        .unwrap_err();
        assert!(
            conflict_err
                .to_string()
                .contains("already-rendered static pack directory"),
            "unexpected err: {conflict_err}"
        );
    }
}
