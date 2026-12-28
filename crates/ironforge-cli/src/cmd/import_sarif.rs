//! `ironforge import-sarif` - Native bi-directional OASIS SARIF 2.1.0 ingestion for
//! `SHEARWALL`, `METAMORPH`, `BORESIGHT`, Semgrep, and CodeQL into IRONFORGE's Datalog SBM
//! and build-gate pipeline.

use std::path::PathBuf;
use std::time::Instant;

use anyhow::{bail, Context as _, Result};
use clap::{Args, ValueEnum};
use ironforge_protocol::{
    ingest_sarif_json, merge_ingested_sarif_reports, IngestedSarifReport, IngestedSarifSeverity,
    SarifIngestPolicy, SarifPolicyEvaluation, SarifRunBuilder, SarifSeverity,
};
use serde::Serialize;

use crate::config::load_ironforge_config;
use crate::keys;
use crate::sarif::{write_sarif_file, OutputFormat};
use crate::theme;

/// Fail-closed severity threshold for `ironforge import-sarif --fail-on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SarifFailOn {
    /// Fail closed on any `CRITICAL` finding or CISA KEV (default).
    Critical,
    /// Fail closed on `HIGH` or `CRITICAL` findings or CISA KEV.
    High,
    /// Fail closed on `MEDIUM`, `HIGH`, or `CRITICAL` findings or CISA KEV.
    Medium,
    /// Fail closed strictly on CISA KEV findings.
    Kev,
    /// Report findings without failing on severity thresholds (still fails on invalid SARIF).
    None,
}

/// CLI arguments for `ironforge import-sarif`.
#[derive(Debug, Args)]
pub struct ImportSarifArgs {
    /// One or more OASIS SARIF 2.1.0 JSON file paths to ingest.
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,

    /// Optional explicit path to `ironforge.toml` declarative configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Severity gate threshold (`critical`, `high`, `medium`, `kev`, or `none`).
    #[arg(long, value_enum, default_value_t = SarifFailOn::Critical)]
    pub fail_on: SarifFailOn,

    /// Also fail closed on SARIF `kind == "review"` (`ManualVerify`) entries matching `--fail-on`
    /// (by default, `review` entries are advisory/informational and do not block CI or SBM).
    #[arg(long, alias = "include-review", default_value_t = false)]
    pub fail_on_review: bool,

    /// Optional minimum `SHEARWALL` posture score in basis points (`0..=10000`).
    #[arg(long)]
    pub min_posture_score_bps: Option<u32>,

    /// Optional output path to emit a Gate 2 `SBM/v1` manifest projecting blocking findings for Datalog.
    #[arg(long)]
    pub out_sbm: Option<PathBuf>,

    /// Commit SHA stamped into `--out-sbm` (defaults to detected HEAD or synthetic digest).
    #[arg(long)]
    pub commit_sha: Option<String>,

    /// Output format on stdout (`human`, `json`, or `sarif`).
    #[arg(long, value_enum)]
    pub format: Option<OutputFormat>,

    /// Write normalized IRONFORGE SARIF 2.1.0 output to this file path.
    #[arg(long)]
    pub sarif: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct ImportSarifOutputJson {
    passed: bool,
    files_ingested: usize,
    out_sbm: Option<String>,
    elapsed_ms: u128,
    report: IngestedSarifReport,
    policy_evaluation: SarifPolicyEvaluation,
}

/// Loads, validates, and merges one or more external OASIS SARIF 2.1.0 JSON files using
/// symlink-refusing, regular-file, bounded I/O.
pub fn load_and_merge_sarif_files(paths: &[PathBuf]) -> Result<Option<IngestedSarifReport>> {
    if paths.is_empty() {
        return Ok(None);
    }
    let mut reports = Vec::with_capacity(paths.len());
    for p in paths {
        let raw = keys::read_regular_file_to_string_no_symlink_bounded(p, "SARIF 2.1.0 file")?;
        let parsed = ingest_sarif_json(&raw)
            .with_context(|| format!("failed to ingest SARIF 2.1.0 `{}`", p.display()))?;
        reports.push(parsed);
    }
    if reports.len() == 1 {
        Ok(reports.into_iter().next())
    } else {
        Ok(Some(merge_ingested_sarif_reports(&reports)))
    }
}

/// Appends blocking ingested SARIF findings into an outgoing [`SarifRunBuilder`].
pub fn append_ingested_sarif_findings(
    builder: &mut SarifRunBuilder,
    report: &IngestedSarifReport,
    eval: &SarifPolicyEvaluation,
) {
    for f in &eval.blocking_findings {
        let rule_id = if f.cisa_kev {
            "SARIF_INGEST_CISA_KEV_FINDING"
        } else {
            "SARIF_INGEST_CRITICAL_FINDING"
        };
        let sev = match f.severity {
            IngestedSarifSeverity::Critical => SarifSeverity::Critical,
            IngestedSarifSeverity::High => SarifSeverity::High,
            IngestedSarifSeverity::Medium => SarifSeverity::Medium,
            IngestedSarifSeverity::Low => SarifSeverity::Low,
            IngestedSarifSeverity::Info => SarifSeverity::Info,
        };
        let mut props = std::collections::BTreeMap::new();
        props.insert(
            "sourceTool".to_string(),
            serde_json::Value::String(f.source_tool.clone()),
        );
        props.insert(
            "sourceRuleId".to_string(),
            serde_json::Value::String(f.rule_id.clone()),
        );
        props.insert("cisaKev".to_string(), serde_json::Value::Bool(f.cisa_kev));
        if !f.cves.is_empty() {
            props.insert(
                "cves".to_string(),
                serde_json::Value::Array(
                    f.cves
                        .iter()
                        .map(|c| serde_json::Value::String(c.clone()))
                        .collect(),
                ),
            );
        }
        if let Some(score) = f.security_severity_score {
            props.insert(
                "security-severity".to_string(),
                serde_json::Value::String(format!("{score:.1}")),
            );
        }
        let msg = format!("[{} / {}] {}", f.source_tool, f.rule_id, f.message);
        builder.add_finding_with_properties(
            rule_id,
            Some(sev),
            msg,
            f.file.as_deref(),
            f.line,
            f.column,
            &f.finding_digest,
            props,
        );
    }

    for reason in &eval.blocking_reasons {
        if reason.contains("SHEARWALL posture score") {
            builder.add_finding(
                "SARIF_INGEST_SHEARWALL_POSTURE_BELOW_THRESHOLD",
                Some(SarifSeverity::High),
                reason.clone(),
                None,
                None,
                None,
                &report.input_blake3,
            );
        }
    }
}

/// Executes `ironforge import-sarif` and returns exit code `0` on pass, `1` on policy block.
pub fn run(args: &ImportSarifArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let out_fmt = OutputFormat::resolve(args.format, json_mode);
    let loaded_cfg = load_ironforge_config(std::path::Path::new("."), args.config.as_deref())?;
    let sw_cfg = &loaded_cfg.config.shearwall;

    let Some(report) = load_and_merge_sarif_files(&args.paths)? else {
        bail!("at least one SARIF 2.1.0 file path is required");
    };

    let fail_on_review = args.fail_on_review || sw_cfg.fail_on_review;
    let policy = match args.fail_on {
        SarifFailOn::Critical => SarifIngestPolicy {
            block_critical: sw_cfg.block_critical_sarif,
            block_high: false,
            block_medium: false,
            block_cisa_kev: sw_cfg.block_cisa_kev,
            fail_on_review,
            min_posture_score_bps: args.min_posture_score_bps.or(sw_cfg.min_posture_score_bps),
        },
        SarifFailOn::High => SarifIngestPolicy {
            block_critical: true,
            block_high: true,
            block_medium: false,
            block_cisa_kev: true,
            fail_on_review,
            min_posture_score_bps: args.min_posture_score_bps.or(sw_cfg.min_posture_score_bps),
        },
        SarifFailOn::Medium => SarifIngestPolicy {
            block_critical: true,
            block_high: true,
            block_medium: true,
            block_cisa_kev: true,
            fail_on_review,
            min_posture_score_bps: args.min_posture_score_bps.or(sw_cfg.min_posture_score_bps),
        },
        SarifFailOn::Kev => SarifIngestPolicy {
            block_critical: false,
            block_high: false,
            block_medium: false,
            block_cisa_kev: true,
            fail_on_review,
            min_posture_score_bps: args.min_posture_score_bps.or(sw_cfg.min_posture_score_bps),
        },
        SarifFailOn::None => SarifIngestPolicy {
            block_critical: false,
            block_high: false,
            block_medium: false,
            block_cisa_kev: false,
            fail_on_review: false,
            min_posture_score_bps: args.min_posture_score_bps,
        },
    };

    let eval = report.evaluate_policy(&policy);

    let mut written_sbm = None;
    if let Some(ref out_sbm_path) = args.out_sbm {
        let sha = keys::resolve_commit_sha(std::path::Path::new("."), args.commit_sha.as_deref());
        let sbm = report.to_external_sbm(&sha, &policy);
        sbm.validate()
            .context("projected SBM/v1 manifest failed validation")?;
        let body = format!("{}\n", serde_json::to_string_pretty(&sbm)?);
        keys::write_regular_file_no_symlink(out_sbm_path, body.as_bytes(), "SBM/v1 manifest")?;
        written_sbm = Some(out_sbm_path.display().to_string());
    }

    let sarif_log = if out_fmt == OutputFormat::Sarif || args.sarif.is_some() {
        let mut builder = SarifRunBuilder::new("sarif-ingest")
            .with_version(env!("CARGO_PKG_VERSION"))
            .with_manifest_digest(report.input_blake3.clone());
        append_ingested_sarif_findings(&mut builder, &report, &eval);
        Some(builder.build_log())
    } else {
        None
    };
    if let (Some(ref path), Some(ref log)) = (&args.sarif, &sarif_log) {
        write_sarif_file(path, log)?;
    }

    let elapsed_ms = start.elapsed().as_millis();
    let passed = eval.passed;
    let out = ImportSarifOutputJson {
        passed,
        files_ingested: args.paths.len(),
        out_sbm: written_sbm,
        elapsed_ms,
        report,
        policy_evaluation: eval,
    };

    match out_fmt {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&out)?),
        OutputFormat::Sarif => {
            if let Some(ref log) = sarif_log {
                println!("{}", log.to_json_pretty()?);
            }
        }
        OutputFormat::Markdown => {
            println!("{}", crate::markdown::IRONFORGE_PR_SUMMARY_MARKER);
            println!(
                "## IRONFORGE SARIF 2.1.0 Ingestion - **{}**",
                if out.passed { "PASS" } else { "BLOCKED" }
            );
            println!();
            println!(
                "- **Producers:** `{}`",
                crate::markdown::escape_markdown_cell(&out.report.source_tools.join(", "))
            );
            println!(
                "- **Findings:** {} ({} CRITICAL, {} HIGH, {} CISA KEV, {} advisory review, {} unique CVEs)",
                out.report.total_findings,
                out.report.critical_count,
                out.report.high_count,
                out.report.kev_count,
                out.policy_evaluation.advisory_review_count,
                out.report.unique_cves.len()
            );
        }
        OutputFormat::Human => {
            theme::print_banner(
                "OASIS SARIF 2.1.0 BI-DIRECTIONAL INGESTION",
                "SHEARWALL / METAMORPH / BORESIGHT / Semgrep / CodeQL -> IRONFORGE Datalog Gate",
            );
            theme::print_kv(
                "Producers",
                &theme::white_bold(&out.report.source_tools.join(", ")),
            );
            theme::print_kv("Input BLAKE3", &theme::steel_blue(&out.report.input_blake3));
            if let Some(ref sw) = out.report.shearwall_posture {
                let score = sw
                    .overall_score_bps
                    .map(|b| format!("{:.2}% ({b} bps)", f64::from(b) / 100.0))
                    .unwrap_or_else(|| "n/a".to_string());
                theme::print_kv(
                    "SHEARWALL Posture",
                    &theme::amber_bold(&format!(
                        "Grade {} | Score {}",
                        sw.posture_grade.as_deref().unwrap_or("n/a"),
                        score
                    )),
                );
            }
            theme::print_kv(
                "Summary",
                &theme::steel(&format!(
                    "total: {} | critical: {} | high: {} | medium: {} | kev: {} | review(advisory): {} | cves: {} ({} ms)",
                    out.report.total_findings,
                    out.report.critical_count,
                    out.report.high_count,
                    out.report.medium_count,
                    out.report.kev_count,
                    out.policy_evaluation.advisory_review_count,
                    out.report.unique_cves.len(),
                    out.elapsed_ms
                )),
            );
            if let Some(ref sbm_path) = out.out_sbm {
                theme::print_kv("SBM/v1 Export", &theme::emerald_bold(sbm_path));
            }
            theme::print_kv(
                "Build Gate",
                &if out.passed {
                    theme::badge_pass("PASS")
                } else {
                    theme::badge_fail("BLOCKED")
                },
            );
            for reason in &out.policy_evaluation.blocking_reasons {
                println!("  {} {}", theme::crimson_bold("BLOCK:"), reason);
            }
        }
    }

    Ok(i32::from(!out.passed))
}
