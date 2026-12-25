//! Deterministic 5-question policy pack selection wizard and `grimsel pack init` runner.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};
use crate::pack::catalog::load_pack;
use crate::pack::render::{
    find_indexed_workspace_params, validate_cross_param_invariants, validate_single_param,
};
use crate::pack::values::{
    PackValuesFile, PackValuesSource, format_param_value_display, parse_param_strings,
    resolve_params,
};

pub const DEFAULT_INIT_PACK_ID: &str = "starter-dev";
pub const DEFAULT_VALUES_FILENAME: &str = "pack-values.toml";

/// Q1: Core regulatory / compliance posture.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceRequirement {
    /// 1: No external certification; low-friction default engineering baseline.
    NoneLowFriction,
    /// 2: SOC 2 / ISO 27001 / GDPR / PIPL cross-border privacy residency.
    PrivacyResidency,
    /// 3: Financial MLPS 3.0 / PCI DSS v4 / zero-exfiltration high audit.
    FinanceMlps3ZeroExfil,
    /// 4: Air-gapped classified R&D / model training / recursive self-improvement pipeline.
    AirgapClassifiedRd,
}

/// Q3: External network egress topology.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkEgressProfile {
    /// 1: Public package registries and major LLM APIs allowed.
    PublicRegistriesAndLlm,
    /// 2: Jurisdiction-pinned regional endpoints (EU / CN).
    JurisdictionPinned,
    /// 3: Corporate intranet domains only (`*.corp.internal`).
    CorpInternalOnly,
    /// 4: Pinned local inference gateway only or zero public internet.
    LocalOrAirgap,
}

/// Q4: Sensitive data handling & exfiltration tolerance.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DataSensitivityLevel {
    /// 1: Development `.env` secrets only.
    DevEnvSecretsOnly,
    /// 2: Customer PII requiring jurisdiction-scoped redaction before release.
    CustomerPiiRegionalRedaction,
    /// 3: Zero confidential exfiltration (strict vault / SoD release chain).
    ZeroConfidentialExfil,
}

/// Q5: Organization & multi-agent delegation topology.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OrgTopology {
    /// 1: Single team standard collaboration.
    SingleTeam,
    /// 2: Multi-BU / outsourced multi-hop delegation (Landing Zone).
    MultiBuOutsourcedDelegation,
    /// 3: Isolated coding / evaluation / promotion pipeline.
    IsolatedCodingEvalPromotion,
}

/// Structured answers to the 5-question Day-0 pack selection wizard.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct WizardAnswers {
    pub compliance: ComplianceRequirement,
    pub uses_cloud_iac_or_risky_mcp: bool,
    pub network_egress: NetworkEgressProfile,
    pub data_sensitivity: DataSensitivityLevel,
    pub org_topology: OrgTopology,
}

/// Deterministic recommendation emitted by [`recommend_pack`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WizardRecommendation {
    pub pack_id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Pure deterministic 5-question pack router with secondary-signal notes.
///
/// Priority order:
/// 1. Q1=4 (airgap R&D) or Q3=4 (local/airgap) -> `strict-airgap-research`
/// 2. Q1=3 (finance/MLPS3) or Q4=3 (zero confidential exfil) -> `finance-mlps3-zero-exfil`
/// 3. Q1=2 (privacy/residency) or Q3=2 (jurisdiction-pinned) or Q4=2 (customer PII) -> `saas-privacy-residency`
/// 4. Q5=2 (multi-BU / outsourced delegation) -> `multi-agent-enterprise`
/// 5. Q2=yes (cloud IaC CLI / high-risk MCP/browser/RAG) -> `cloud-devsecops-genai`
/// 6. Otherwise -> `starter-dev`
pub fn recommend_pack(answers: &WizardAnswers) -> WizardRecommendation {
    let (pack_id, reason) = if answers.compliance == ComplianceRequirement::AirgapClassifiedRd
        || answers.network_egress == NetworkEgressProfile::LocalOrAirgap
    {
        (
            "strict-airgap-research",
            "Selected strict air-gapped R&D / self-improvement pack for zero-internet or local-gateway-only isolation.",
        )
    } else if answers.compliance == ComplianceRequirement::FinanceMlps3ZeroExfil
        || answers.data_sensitivity == DataSensitivityLevel::ZeroConfidentialExfil
    {
        (
            "finance-mlps3-zero-exfil",
            "Selected financial MLPS 3.0 / PCI DSS v4 zero-exfiltration pack for high-audit confidential workloads.",
        )
    } else if answers.compliance == ComplianceRequirement::PrivacyResidency
        || answers.network_egress == NetworkEgressProfile::JurisdictionPinned
        || answers.data_sensitivity == DataSensitivityLevel::CustomerPiiRegionalRedaction
    {
        (
            "saas-privacy-residency",
            "Selected cross-border SaaS privacy & data residency pack for GDPR/PIPL/SOC 2 jurisdiction-pinned PII governance.",
        )
    } else if answers.org_topology == OrgTopology::MultiBuOutsourcedDelegation {
        (
            "multi-agent-enterprise",
            "Selected multi-BU enterprise Landing Zone pack for multi-department isolation and outsourced multi-hop delegation.",
        )
    } else if answers.uses_cloud_iac_or_risky_mcp {
        (
            "cloud-devsecops-genai",
            "Selected Cloud DevSecOps & GenAI/MCP defense-in-depth pack for IaC CLI and high-risk MCP/browser/RAG tool isolation.",
        )
    } else {
        (
            "starter-dev",
            "Selected low-friction starter-dev coding agent baseline with credential, SSRF, and privilege-escalation guardrails.",
        )
    };

    let mut notes = Vec::new();

    if pack_id != "cloud-devsecops-genai" && answers.uses_cloud_iac_or_risky_mcp {
        notes.push(
            "Secondary signal (Q2=yes): cloud/IaC CLI or high-risk MCP/browser/RAG tools are enabled; review MCP resource tags and consider layering destructive CLI guards from cloud-devsecops-genai."
                .to_string(),
        );
    }

    if pack_id != "multi-agent-enterprise"
        && answers.org_topology == OrgTopology::MultiBuOutsourcedDelegation
    {
        notes.push(
            "Secondary signal (Q5=multi-BU/outsourced): consider tightening max_delegation_hops and enforcing require_delegation on contractor/worker keys (see multi-agent-enterprise)."
                .to_string(),
        );
    }

    if pack_id != "strict-airgap-research"
        && answers.org_topology == OrgTopology::IsolatedCodingEvalPromotion
    {
        notes.push(
            "Secondary signal (Q5=coding/eval/promotion pipeline): for strict frozen evaluation harness and promoter gates, review strict-airgap-research."
                .to_string(),
        );
    }

    if matches!(pack_id, "starter-dev" | "cloud-devsecops-genai" | "saas-privacy-residency")
        && answers.network_egress == NetworkEgressProfile::CorpInternalOnly
    {
        notes.push(
            "Secondary signal (Q3=corp-internal only): narrow allowed host parameters to your corporate intranet domains (e.g. *.corp.internal) before applying."
                .to_string(),
        );
    }

    if pack_id == "strict-airgap-research"
        && (answers.compliance == ComplianceRequirement::FinanceMlps3ZeroExfil
            || answers.data_sensitivity == DataSensitivityLevel::ZeroConfidentialExfil)
    {
        notes.push(
            "Secondary signal (Q1/Q4=financial zero-exfil): verify 180-day audit retention and add financial PAN/ledger regex filters from finance-mlps3-zero-exfil if handling payment data."
                .to_string(),
        );
    }

    if matches!(pack_id, "strict-airgap-research" | "finance-mlps3-zero-exfil")
        && (answers.compliance == ComplianceRequirement::PrivacyResidency
            || answers.network_egress == NetworkEgressProfile::JurisdictionPinned
            || answers.data_sensitivity == DataSensitivityLevel::CustomerPiiRegionalRedaction)
    {
        notes.push(
            "Secondary signal (Q1/Q3/Q4=privacy residency): if serving multiple legal jurisdictions (e.g. EU + CN), also review saas-privacy-residency for regional workspace and redactor separation."
                .to_string(),
        );
    }

    WizardRecommendation {
        pack_id: pack_id.to_string(),
        reason: reason.to_string(),
        notes,
    }
}

/// Options for `grimsel pack init`.
#[derive(Debug, Clone)]
pub struct PackInitOptions {
    pub pack: Option<String>,
    pub out: Option<PathBuf>,
    pub params: Vec<String>,
    pub non_interactive: bool,
    pub force: bool,
    pub json: bool,
}

/// Structured output returned by `grimsel pack init`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackInitReport {
    pub pack_id: String,
    pub pack_version: String,
    pub source: PackValuesSource,
    pub values_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<WizardRecommendation>,
    pub params: BTreeMap<String, toml::Value>,
    pub next_verify_cmd: String,
    pub next_apply_cmd: String,
}

/// Runs `grimsel pack init` using standard terminal I/O (or no I/O when `--non-interactive`).
pub fn run_pack_init(opts: &PackInitOptions) -> Result<PackInitReport> {
    if opts.non_interactive {
        let mut empty_in: &[u8] = &[];
        let mut sink = io::sink();
        return run_pack_init_with_io(opts, &mut empty_in, &mut sink);
    }

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    if opts.json {
        let stderr = io::stderr();
        let mut writer = stderr.lock();
        run_pack_init_with_io(opts, &mut reader, &mut writer)
    } else {
        let stdout = io::stdout();
        let mut writer = stdout.lock();
        run_pack_init_with_io(opts, &mut reader, &mut writer)
    }
}

/// Testable core for `grimsel pack init` accepting injected reader/writer streams.
pub fn run_pack_init_with_io<R: BufRead, W: Write>(
    opts: &PackInitOptions,
    reader: &mut R,
    writer: &mut W,
) -> Result<PackInitReport> {
    let out_path = opts
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_VALUES_FILENAME));

    if !opts.force && (out_path.exists() || out_path.symlink_metadata().is_ok()) {
        return Err(CliError::Validation(format!(
            "values file '{}' already exists; pass --force to overwrite",
            out_path.display()
        )));
    }

    let (pack_spec, source, recommendation) = if opts.non_interactive {
        let spec = opts
            .pack
            .clone()
            .unwrap_or_else(|| DEFAULT_INIT_PACK_ID.to_string());
        (spec, PackValuesSource::Manual, None)
    } else if let Some(ref spec) = opts.pack {
        (spec.clone(), PackValuesSource::Manual, None)
    } else {
        let answers = prompt_wizard_answers(reader, writer)?;
        let rec = recommend_pack(&answers);
        writeln!(writer, "\nRecommended policy pack: {}", rec.pack_id)?;
        writeln!(writer, "  Reason: {}", rec.reason)?;
        for note in &rec.notes {
            writeln!(writer, "  Note:   {note}")?;
        }
        writeln!(writer)?;
        (rec.pack_id.clone(), PackValuesSource::Wizard, Some(rec))
    };

    let loaded = load_pack(&pack_spec)?;
    let indexed_ws = find_indexed_workspace_params(&loaded);

    // Resolve defaults + CLI --param overrides first.
    let mut params = resolve_params(&loaded.manifest, None, &opts.params)?;

    if opts.non_interactive {
        // Validate every resolved parameter and cross-parameter invariants fail-closed before saving pack-values.toml.
        let mut validated_map = BTreeMap::new();
        let mut normalized = BTreeMap::new();
        for spec in &loaded.manifest.params {
            let val = params.get(&spec.name).unwrap_or(&spec.default);
            let require_three = spec.name == "bu_workspaces" || indexed_ws.contains(&spec.name);
            let validated = validate_single_param(spec, val, require_three)?;
            normalized.insert(spec.name.clone(), validated.to_toml_value());
            validated_map.insert(spec.name.clone(), validated);
        }
        validate_cross_param_invariants(&loaded.manifest.pack.id, &validated_map)?;
        params = normalized;
    } else {
        writeln!(
            writer,
            "Configuring parameters for {} v{} (press Enter to accept default):",
            loaded.manifest.pack.id, loaded.manifest.pack.version
        )?;
        let mut validated_map = BTreeMap::new();
        let mut normalized = BTreeMap::new();
        for spec in &loaded.manifest.params {
            let current = params.get(&spec.name).unwrap_or(&spec.default);
            let require_three = spec.name == "bu_workspaces" || indexed_ws.contains(&spec.name);
            let display_default = format_param_value_display(current);
            loop {
                writeln!(writer, "\n  {} ({})", spec.name, spec.param_type)?;
                writeln!(writer, "    {}", spec.description)?;
                write!(writer, "    [default: {display_default}]: ")?;
                writer.flush()?;

                let line = read_prompt_line(reader, &spec.name)?;
                let trimmed = line.trim();
                let candidate = if trimmed.is_empty() {
                    current.clone()
                } else {
                    match parse_param_strings(&spec.name, spec.param_type, &[trimmed.to_string()]) {
                        Ok(v) => v,
                        Err(err) => {
                            writeln!(writer, "    Invalid value: {err}. Please try again.")?;
                            continue;
                        }
                    }
                };
                match validate_single_param(spec, &candidate, require_three) {
                    Ok(valid) => {
                        validated_map.insert(spec.name.clone(), valid.clone());
                        if let Err(err) =
                            validate_cross_param_invariants(&loaded.manifest.pack.id, &validated_map)
                        {
                            validated_map.remove(&spec.name);
                            writeln!(writer, "    Validation failed: {err}. Please try again.")?;
                            continue;
                        }
                        normalized.insert(spec.name.clone(), valid.to_toml_value());
                        break;
                    }
                    Err(err) => {
                        writeln!(writer, "    Validation failed: {err}. Please try again.")?;
                    }
                }
            }
        }
        validate_cross_param_invariants(&loaded.manifest.pack.id, &validated_map)?;
        params = normalized;
    }

    let values_file = PackValuesFile::from_manifest(&loaded.manifest, source, params.clone());
    values_file.save(&out_path, opts.force)?;

    let pack_arg = match loaded.source {
        crate::pack::catalog::PackSource::Builtin(ref id) => id.clone(),
        crate::pack::catalog::PackSource::Directory(ref dir) => dir.display().to_string(),
    };
    let out_display = out_path.display().to_string();
    let next_verify_cmd = format!("grimsel pack verify {pack_arg} --values {out_display}");
    let next_apply_cmd = format!("grimsel pack apply {pack_arg} --values {out_display}");

    Ok(PackInitReport {
        pack_id: loaded.manifest.pack.id,
        pack_version: loaded.manifest.pack.version,
        source,
        values_path: out_path,
        recommendation,
        params,
        next_verify_cmd,
        next_apply_cmd,
    })
}

/// Formats `PackInitReport` for CLI output (JSON or human-readable).
pub fn format_pack_init(report: &PackInitReport, json: bool) -> Result<String> {
    if json {
        let mut s = serde_json::to_string_pretty(report)?;
        s.push('\n');
        return Ok(s);
    }

    let mut out = String::new();
    out.push_str(&format!(
        "Initialized policy pack values for {} v{}\n",
        report.pack_id, report.pack_version
    ));
    out.push_str(&format!("  values_file: {}\n", report.values_path.display()));
    out.push_str(&format!("  source:      {}\n", report.source.as_str()));
    if let Some(ref rec) = report.recommendation {
        out.push_str(&format!("  reason:      {}\n", rec.reason));
        for note in &rec.notes {
            out.push_str(&format!("  note:        {note}\n"));
        }
    }
    out.push_str("\nNext steps:\n");
    out.push_str(&format!("  1. Verify: {}\n", report.next_verify_cmd));
    out.push_str(&format!("  2. Apply:  {}\n", report.next_apply_cmd));
    Ok(out)
}

fn prompt_wizard_answers<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<WizardAnswers> {
    writeln!(
        writer,
        "Grimsel Policy Pack Selection Wizard (5 quick questions)\n"
    )?;

    let compliance = prompt_choice(
        reader,
        writer,
        "Q1. Core compliance & regulatory posture:",
        &[
            "1) No specific external certification — low-friction engineering baseline",
            "2) SOC 2 / ISO 27001 / GDPR / PIPL cross-border privacy residency",
            "3) Financial MLPS 3.0 / PCI DSS v4 / zero-exfiltration high-audit",
            "4) Air-gapped classified R&D / model training / self-improvement pipeline",
        ],
        1,
        |choice| match choice {
            1 => Some(ComplianceRequirement::NoneLowFriction),
            2 => Some(ComplianceRequirement::PrivacyResidency),
            3 => Some(ComplianceRequirement::FinanceMlps3ZeroExfil),
            4 => Some(ComplianceRequirement::AirgapClassifiedRd),
            _ => None,
        },
    )?;

    let uses_cloud_iac_or_risky_mcp = prompt_yes_no(
        reader,
        writer,
        "Q2. Will agents invoke cloud/IaC CLIs (Terraform/K8s/AWS/Aliyun) or high-risk MCP/browser/RAG tools? [y/N]: ",
        false,
    )?;

    let network_egress = prompt_choice(
        reader,
        writer,
        "Q3. External network egress topology:",
        &[
            "1) Allow public package registries and major LLM APIs",
            "2) Jurisdiction-pinned regional endpoints (EU / CN)",
            "3) Corporate intranet domains only (*.corp.internal)",
            "4) Pinned local inference gateway only or zero public internet",
        ],
        1,
        |choice| match choice {
            1 => Some(NetworkEgressProfile::PublicRegistriesAndLlm),
            2 => Some(NetworkEgressProfile::JurisdictionPinned),
            3 => Some(NetworkEgressProfile::CorpInternalOnly),
            4 => Some(NetworkEgressProfile::LocalOrAirgap),
            _ => None,
        },
    )?;

    let data_sensitivity = prompt_choice(
        reader,
        writer,
        "Q4. Sensitive data & exfiltration protection level:",
        &[
            "1) Development .env secrets only",
            "2) Customer PII requiring regional redaction before release",
            "3) Strictly zero confidential exfiltration (vault + SoD release chain)",
        ],
        1,
        |choice| match choice {
            1 => Some(DataSensitivityLevel::DevEnvSecretsOnly),
            2 => Some(DataSensitivityLevel::CustomerPiiRegionalRedaction),
            3 => Some(DataSensitivityLevel::ZeroConfidentialExfil),
            _ => None,
        },
    )?;

    let org_topology = prompt_choice(
        reader,
        writer,
        "Q5. Organization & multi-agent collaboration topology:",
        &[
            "1) Single team standard collaboration",
            "2) Multi-BU / outsourced multi-hop delegation (Landing Zone)",
            "3) Isolated coding / evaluation / promotion pipeline",
        ],
        1,
        |choice| match choice {
            1 => Some(OrgTopology::SingleTeam),
            2 => Some(OrgTopology::MultiBuOutsourcedDelegation),
            3 => Some(OrgTopology::IsolatedCodingEvalPromotion),
            _ => None,
        },
    )?;

    Ok(WizardAnswers {
        compliance,
        uses_cloud_iac_or_risky_mcp,
        network_egress,
        data_sensitivity,
        org_topology,
    })
}

fn prompt_choice<T, R: BufRead, W: Write, F>(
    reader: &mut R,
    writer: &mut W,
    header: &str,
    options: &[&str],
    default_num: usize,
    mapper: F,
) -> Result<T>
where
    F: Fn(usize) -> Option<T>,
{
    loop {
        writeln!(writer, "{header}")?;
        for opt in options {
            writeln!(writer, "  {opt}")?;
        }
        write!(
            writer,
            "Select [1-{}] (default {default_num}): ",
            options.len()
        )?;
        writer.flush()?;

        let line = read_prompt_line(reader, header)?;
        let trimmed = line.trim();
        let choice = if trimmed.is_empty() {
            default_num
        } else {
            match trimmed.parse::<usize>() {
                Ok(n) => n,
                Err(_) => {
                    writeln!(writer, "Invalid selection '{trimmed}'. Enter a number.\n")?;
                    continue;
                }
            }
        };
        if let Some(mapped) = mapper(choice) {
            writeln!(writer)?;
            return Ok(mapped);
        }
        writeln!(
            writer,
            "Selection '{choice}' is out of range (expected 1..={}).\n",
            options.len()
        )?;
    }
}

fn prompt_yes_no<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
    default_yes: bool,
) -> Result<bool> {
    loop {
        write!(writer, "{prompt}")?;
        writer.flush()?;
        let line = read_prompt_line(reader, prompt)?;
        let trimmed = line.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            writeln!(writer)?;
            return Ok(default_yes);
        }
        match trimmed.as_str() {
            "y" | "yes" | "true" | "1" => {
                writeln!(writer)?;
                return Ok(true);
            }
            "n" | "no" | "false" | "0" => {
                writeln!(writer)?;
                return Ok(false);
            }
            _ => {
                writeln!(writer, "Invalid answer '{trimmed}'; enter 'yes' or 'no'.")?;
            }
        }
    }
}

fn read_prompt_line<R: BufRead>(reader: &mut R, context: &str) -> Result<String> {
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Err(CliError::Validation(format!(
            "unexpected EOF while reading interactive input for '{context}' (use --non-interactive in scripts/CI)"
        )));
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn baseline_answers() -> WizardAnswers {
        WizardAnswers {
            compliance: ComplianceRequirement::NoneLowFriction,
            uses_cloud_iac_or_risky_mcp: false,
            network_egress: NetworkEgressProfile::PublicRegistriesAndLlm,
            data_sensitivity: DataSensitivityLevel::DevEnvSecretsOnly,
            org_topology: OrgTopology::SingleTeam,
        }
    }

    #[test]
    fn wizard_router_covers_all_six_packs_and_secondary_signal_notes() {
        // 1. Default -> starter-dev
        let r1 = recommend_pack(&baseline_answers());
        assert_eq!(r1.pack_id, "starter-dev");
        assert!(r1.notes.is_empty());

        // 2. Q2=yes -> cloud-devsecops-genai
        let mut a2 = baseline_answers();
        a2.uses_cloud_iac_or_risky_mcp = true;
        let r2 = recommend_pack(&a2);
        assert_eq!(r2.pack_id, "cloud-devsecops-genai");

        // 3. Q5=multi-BU -> multi-agent-enterprise (precedes Q2=yes, emits Q2 note)
        let mut a3 = baseline_answers();
        a3.org_topology = OrgTopology::MultiBuOutsourcedDelegation;
        a3.uses_cloud_iac_or_risky_mcp = true;
        let r3 = recommend_pack(&a3);
        assert_eq!(r3.pack_id, "multi-agent-enterprise");
        assert!(r3.notes.iter().any(|n| n.contains("Q2=yes")));

        // 4. Q1=2 / Q3=2 / Q4=2 -> saas-privacy-residency
        for mutator in [
            |a: &mut WizardAnswers| a.compliance = ComplianceRequirement::PrivacyResidency,
            |a: &mut WizardAnswers| a.network_egress = NetworkEgressProfile::JurisdictionPinned,
            |a: &mut WizardAnswers| {
                a.data_sensitivity = DataSensitivityLevel::CustomerPiiRegionalRedaction
            },
        ] {
            let mut a = baseline_answers();
            mutator(&mut a);
            assert_eq!(recommend_pack(&a).pack_id, "saas-privacy-residency");
        }

        // 5. Q1=3 / Q4=3 -> finance-mlps3-zero-exfil (with Q2 + Q5 secondary notes)
        let mut a5 = baseline_answers();
        a5.compliance = ComplianceRequirement::FinanceMlps3ZeroExfil;
        a5.uses_cloud_iac_or_risky_mcp = true;
        a5.org_topology = OrgTopology::MultiBuOutsourcedDelegation;
        let r5 = recommend_pack(&a5);
        assert_eq!(r5.pack_id, "finance-mlps3-zero-exfil");
        assert!(r5.notes.iter().any(|n| n.contains("Q2=yes")));
        assert!(r5.notes.iter().any(|n| n.contains("multi-BU")));

        let mut a5b = baseline_answers();
        a5b.data_sensitivity = DataSensitivityLevel::ZeroConfidentialExfil;
        assert_eq!(recommend_pack(&a5b).pack_id, "finance-mlps3-zero-exfil");

        // 6. Q1=4 / Q3=4 -> strict-airgap-research (highest priority)
        let mut a6 = baseline_answers();
        a6.compliance = ComplianceRequirement::AirgapClassifiedRd;
        a6.data_sensitivity = DataSensitivityLevel::ZeroConfidentialExfil;
        let r6 = recommend_pack(&a6);
        assert_eq!(r6.pack_id, "strict-airgap-research");
        assert!(r6.notes.iter().any(|n| n.contains("financial")));

        let mut a6b = baseline_answers();
        a6b.network_egress = NetworkEgressProfile::LocalOrAirgap;
        assert_eq!(recommend_pack(&a6b).pack_id, "strict-airgap-research");
    }

    #[test]
    fn wizard_router_covers_all_secondary_signal_notes_and_precedence_matrix() {
        // Secondary note 3: IsolatedCodingEvalPromotion on non-airgap packs.
        let mut a_iso_starter = baseline_answers();
        a_iso_starter.org_topology = OrgTopology::IsolatedCodingEvalPromotion;
        let r_iso_starter = recommend_pack(&a_iso_starter);
        assert_eq!(r_iso_starter.pack_id, "starter-dev");
        assert!(
            r_iso_starter
                .notes
                .iter()
                .any(|n| n.contains("coding/eval/promotion"))
        );

        // Secondary note 4: CorpInternalOnly on starter-dev, cloud-devsecops-genai, and saas-privacy-residency.
        let mut a_corp_starter = baseline_answers();
        a_corp_starter.network_egress = NetworkEgressProfile::CorpInternalOnly;
        let r_corp_starter = recommend_pack(&a_corp_starter);
        assert_eq!(r_corp_starter.pack_id, "starter-dev");
        assert!(
            r_corp_starter
                .notes
                .iter()
                .any(|n| n.contains("corp-internal only"))
        );

        let mut a_corp_cloud = baseline_answers();
        a_corp_cloud.uses_cloud_iac_or_risky_mcp = true;
        a_corp_cloud.network_egress = NetworkEgressProfile::CorpInternalOnly;
        a_corp_cloud.org_topology = OrgTopology::IsolatedCodingEvalPromotion;
        let r_corp_cloud = recommend_pack(&a_corp_cloud);
        assert_eq!(r_corp_cloud.pack_id, "cloud-devsecops-genai");
        assert!(
            r_corp_cloud
                .notes
                .iter()
                .any(|n| n.contains("corp-internal only"))
        );
        assert!(
            r_corp_cloud
                .notes
                .iter()
                .any(|n| n.contains("coding/eval/promotion"))
        );

        let mut a_corp_saas = baseline_answers();
        a_corp_saas.compliance = ComplianceRequirement::PrivacyResidency;
        a_corp_saas.uses_cloud_iac_or_risky_mcp = true;
        a_corp_saas.network_egress = NetworkEgressProfile::CorpInternalOnly;
        a_corp_saas.org_topology = OrgTopology::MultiBuOutsourcedDelegation;
        let r_corp_saas = recommend_pack(&a_corp_saas);
        assert_eq!(r_corp_saas.pack_id, "saas-privacy-residency");
        assert!(r_corp_saas.notes.iter().any(|n| n.contains("Q2=yes")));
        assert!(r_corp_saas.notes.iter().any(|n| n.contains("multi-BU")));
        assert!(
            r_corp_saas
                .notes
                .iter()
                .any(|n| n.contains("corp-internal only"))
        );

        // Secondary note 6: privacy residency note on both finance-mlps3-zero-exfil and strict-airgap-research.
        let mut a_fin_priv = baseline_answers();
        a_fin_priv.compliance = ComplianceRequirement::FinanceMlps3ZeroExfil;
        a_fin_priv.network_egress = NetworkEgressProfile::JurisdictionPinned;
        a_fin_priv.org_topology = OrgTopology::IsolatedCodingEvalPromotion;
        let r_fin_priv = recommend_pack(&a_fin_priv);
        assert_eq!(r_fin_priv.pack_id, "finance-mlps3-zero-exfil");
        assert!(
            r_fin_priv
                .notes
                .iter()
                .any(|n| n.contains("privacy residency"))
        );
        assert!(
            r_fin_priv
                .notes
                .iter()
                .any(|n| n.contains("coding/eval/promotion"))
        );

        // Precedence: Q3=LocalOrAirgap overrides Q1=FinanceMlps3ZeroExfil and emits financial + Q2 + Q5 notes.
        let a_airgap_all = WizardAnswers {
            compliance: ComplianceRequirement::FinanceMlps3ZeroExfil,
            uses_cloud_iac_or_risky_mcp: true,
            network_egress: NetworkEgressProfile::LocalOrAirgap,
            data_sensitivity: DataSensitivityLevel::CustomerPiiRegionalRedaction,
            org_topology: OrgTopology::MultiBuOutsourcedDelegation,
        };
        let r_airgap_all = recommend_pack(&a_airgap_all);
        assert_eq!(r_airgap_all.pack_id, "strict-airgap-research");
        assert!(r_airgap_all.notes.iter().any(|n| n.contains("Q2=yes")));
        assert!(r_airgap_all.notes.iter().any(|n| n.contains("multi-BU")));
        assert!(r_airgap_all.notes.iter().any(|n| n.contains("financial")));
        assert!(
            r_airgap_all
                .notes
                .iter()
                .any(|n| n.contains("privacy residency"))
        );
    }

    #[test]
    fn non_interactive_init_defaults_to_starter_dev_and_enforces_force_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("pack-values.toml");

        let report = run_pack_init(&PackInitOptions {
            pack: None,
            out: Some(out.clone()),
            params: vec!["workspace_root=/srv/proj".to_string()],
            non_interactive: true,
            force: false,
            json: false,
        })
        .unwrap();

        assert_eq!(report.pack_id, "starter-dev");
        assert_eq!(report.source, PackValuesSource::Manual);
        assert!(out.is_file());

        let loaded = PackValuesFile::load(&out).unwrap();
        assert_eq!(loaded.pack_id, "starter-dev");
        assert_eq!(
            loaded.params.get("workspace_root"),
            Some(&toml::Value::String("/srv/proj".to_string()))
        );

        // Second run without --force fails.
        assert!(
            run_pack_init(&PackInitOptions {
                pack: Some("starter-dev".to_string()),
                out: Some(out.clone()),
                params: vec![],
                non_interactive: true,
                force: false,
                json: false,
            })
            .is_err()
        );

        // With --force succeeds.
        assert!(
            run_pack_init(&PackInitOptions {
                pack: Some("starter-dev".to_string()),
                out: Some(out),
                params: vec![],
                non_interactive: true,
                force: true,
                json: false,
            })
            .is_ok()
        );
    }

    #[test]
    fn interactive_wizard_reprompts_on_invalid_input_and_writes_values_file() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("wizard-values.toml");

        // Q1: bad choice "9", then "1"
        // Q2: bad "maybe", then "yes"  -> routes to cloud-devsecops-genai
        // Q3: "1", Q4: "1", Q5: "1"
        // Params for cloud-devsecops-genai (8 params):
        //   ops_internal_domain: invalid "169.254.169.254", then "*.ops.acme.internal"
        //   remaining 7 params: Enter to accept defaults
        let input = "9\n1\nmaybe\nyes\n1\n1\n1\n169.254.169.254\n*.ops.acme.internal\n\n\n\n\n\n\n\n";
        let mut reader = Cursor::new(input.as_bytes());
        let mut output = Vec::new();

        let report = run_pack_init_with_io(
            &PackInitOptions {
                pack: None,
                out: Some(out.clone()),
                params: vec![],
                non_interactive: false,
                force: false,
                json: false,
            },
            &mut reader,
            &mut output,
        )
        .unwrap();

        assert_eq!(report.pack_id, "cloud-devsecops-genai");
        assert_eq!(report.source, PackValuesSource::Wizard);
        let prompt_log = String::from_utf8(output).unwrap();
        assert!(prompt_log.contains("Validation failed"));
        let saved = PackValuesFile::load(&out).unwrap();
        assert_eq!(saved.source, PackValuesSource::Wizard);
        assert_eq!(
            saved.params.get("ops_internal_domain"),
            Some(&toml::Value::Array(vec![toml::Value::String(
                "*.ops.acme.internal".to_string()
            )]))
        );
    }

    #[test]
    fn pack_init_blocks_cross_param_violations_in_non_interactive_and_interactive_modes() {
        let tmp = tempfile::tempdir().unwrap();

        // Non-interactive: identical EU/CN workspace IDs rejected before writing pack-values.toml.
        let out_saas = tmp.path().join("saas-bad.toml");
        let err = run_pack_init(&PackInitOptions {
            pack: Some("saas-privacy-residency".to_string()),
            out: Some(out_saas.clone()),
            params: vec![
                "eu_workspace_id=same-ws".to_string(),
                "cn_workspace_id=same-ws".to_string(),
            ],
            non_interactive: true,
            force: false,
            json: false,
        })
        .unwrap_err();
        assert!(err.to_string().contains("must be distinct"));
        assert!(!out_saas.exists());

        // Non-interactive: airgap directory overlap & reserved directory rejected before writing.
        let out_airgap = tmp.path().join("airgap-bad.toml");
        let err = run_pack_init(&PackInitOptions {
            pack: Some("strict-airgap-research".to_string()),
            out: Some(out_airgap.clone()),
            params: vec!["target_repo_dir=/workspace".to_string()],
            non_interactive: true,
            force: false,
            json: false,
        })
        .unwrap_err();
        assert!(err.to_string().contains("must be disjoint"));
        assert!(!out_airgap.exists());

        let err_reserved = run_pack_init(&PackInitOptions {
            pack: Some("strict-airgap-research".to_string()),
            out: Some(out_airgap.clone()),
            params: vec!["target_repo_dir=/workspace/private".to_string()],
            non_interactive: true,
            force: false,
            json: false,
        })
        .unwrap_err();
        assert!(err_reserved.to_string().contains("reserved directory"));
        assert!(!out_airgap.exists());

        // Interactive: prompts for strict-airgap-research reprompt immediately on directory overlap.
        let out_interactive = tmp.path().join("airgap-ok.toml");
        // target_repo_dir: /srv/lab
        // frozen_harness_dir: /srv/lab/harness (rejected as child overlap!), then /srv/harness
        // candidates_dir, delivery_dir, local_inference_host, http_single_request_max_bytes: Enter
        let input = "/srv/lab\n/srv/lab/harness\n/srv/harness\n\n\n\n\n";
        let mut reader = Cursor::new(input.as_bytes());
        let mut output = Vec::new();
        let report = run_pack_init_with_io(
            &PackInitOptions {
                pack: Some("strict-airgap-research".to_string()),
                out: Some(out_interactive.clone()),
                params: vec![],
                non_interactive: false,
                force: false,
                json: false,
            },
            &mut reader,
            &mut output,
        )
        .unwrap();
        assert_eq!(report.pack_id, "strict-airgap-research");
        let log = String::from_utf8(output).unwrap();
        assert!(log.contains("must be disjoint"));
        let saved = PackValuesFile::load(&out_interactive).unwrap();
        assert_eq!(
            saved.params.get("frozen_harness_dir"),
            Some(&toml::Value::String("/srv/harness".to_string()))
        );
    }
}
