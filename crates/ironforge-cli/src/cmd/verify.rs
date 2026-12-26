//! `ironforge verify` — Unified Gate 1 Cleanroom + Gate 2 Security-Boundary verification.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context as _, Result};
use clap::Args;
use ironforge_cleanroom::{load_pkggate_metadata_file, run_doctor, DoctorOptions, PkgGateOptions};
use ironforge_ledger::{
    probe_all_extracted_barriers, reevaluate_with_compromised_barriers, scan_repository,
    BarrierProbeReport,
};
use serde::Serialize;

use crate::config::load_ironforge_config;
use crate::keys;
use crate::sarif::{verify_to_sarif, write_sarif_file, OutputFormat};
use crate::theme;

/// CLI arguments for `ironforge verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Repository path to verify across Gate 1 and Gate 2.
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Optional explicit path to `ironforge.toml` declarative configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Fail on `MEDIUM` Gate 1 findings in addition to `HIGH`/`CRITICAL`.
    #[arg(long)]
    pub strict: bool,

    /// Output format on stdout (`human`, `json`, or `sarif`).
    #[arg(long, value_enum)]
    pub format: Option<OutputFormat>,

    /// Write OASIS SARIF 2.1.0 JSON report to this file path (in addition to stdout rendering).
    #[arg(long)]
    pub sarif: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct VerifySummaryJson {
    repo_path: String,
    passed: bool,
    gate1_passed: bool,
    gate1_findings: usize,
    gate2_passed: bool,
    gate2_unguarded_tier0: usize,
    gate2_clone_drift: usize,
    gate2_failed_barrier_probes: usize,
    gate2_manifest_digest: String,
    barrier_probes: Vec<BarrierProbeReport>,
    elapsed_ms: u128,
}

/// Runs Gate 1 (`run_doctor`, including unpinned MCP checks) and Gate 2 (`scan_repository` plus
/// 6-principal behavioral barrier probes and incremental compromised-barrier Datalog re-evaluation).
pub fn run(args: &VerifyArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let out_fmt = OutputFormat::resolve(args.format, json_mode);
    let loaded_cfg = load_ironforge_config(&args.path, args.config.as_deref())?;
    let cfg = &loaded_cfg.config;

    let mut pkggate_opts = PkgGateOptions::default();
    if loaded_cfg.source_path.is_some() {
        pkggate_opts.policy.per_version_min_age_days = cfg.pkggate.per_version_min_age_days;
        pkggate_opts.policy.require_trusted_publisher = cfg.pkggate.require_trusted_publisher;
        pkggate_opts.policy.alert_on_maintainer_drift = cfg.pkggate.alert_on_maintainer_drift;
        pkggate_opts =
            pkggate_opts.with_allowlisted_packages(cfg.pkggate.allowlisted_packages.clone());
        if let Some(ref rel_meta) = cfg.pkggate.metadata_path {
            let meta_records = load_pkggate_metadata_file(&args.path, Path::new(rel_meta))
                .with_context(|| {
                    format!("failed to load pkggate.metadata_path `{rel_meta}` from ironforge.toml")
                })?;
            pkggate_opts.registry_metadata.extend(meta_records);
        }
    }

    let doc_opts = DoctorOptions {
        strict: args.strict || (loaded_cfg.source_path.is_some() && cfg.cleanroom.strict),
        require_context_lock: loaded_cfg.source_path.is_some()
            && cfg.cleanroom.require_context_lock,
        pkggate: pkggate_opts,
        ..DoctorOptions::default()
    }
    .with_extra_rules_paths(cfg.cleanroom.extra_rules_paths.iter().map(PathBuf::from));

    let g1 = run_doctor(&args.path, &doc_opts)
        .with_context(|| format!("Gate 1 verification failed on `{}`", args.path.display()))?;

    let sha = keys::resolve_commit_sha(&args.path, None);
    let scan_opts = loaded_cfg.to_ledger_scan_options(Vec::new());
    let mut g2 = scan_repository(&args.path, &sha, &scan_opts)
        .with_context(|| format!("Gate 2 verification failed on `{}`", args.path.display()))?;

    // Run 6-principal behavioral boundary probes over all extracted auth barriers.
    let probe_reports = probe_all_extracted_barriers(&g2.graph);

    let compromised: Vec<String> = probe_reports
        .iter()
        .filter(|p| !p.passed && p.privilege_escalation_count > 0)
        .map(|p| p.barrier_id.clone())
        .collect();
    if !compromised.is_empty() {
        let mut rerun_opts = scan_opts;
        rerun_opts.compromised_barriers = compromised;
        g2 = reevaluate_with_compromised_barriers(&g2, &sha, &rerun_opts)
            .context("Gate 2 incremental re-evaluation with compromised barriers failed")?;
    }

    let sink_tiers: BTreeMap<&str, ironforge_protocol::SinkTier> = g2
        .manifest
        .sinks
        .iter()
        .map(|s| (s.id.as_str(), s.tier))
        .collect();
    let unguarded_t0 = g2
        .manifest
        .unguarded_flows
        .iter()
        .filter(|u| {
            sink_tiers
                .get(u.sink_id.as_str())
                .is_some_and(|t| t.is_tier0())
        })
        .count();
    let failed_probes = probe_reports.iter().filter(|p| !p.passed).count();
    let gate2_passed = unguarded_t0 == 0
        && g2.clone_analysis.drift_findings.is_empty()
        && g2.manifest.opaque_escapes.is_empty()
        && failed_probes == 0;
    let passed = g1.passed && gate2_passed;
    let elapsed_ms = start.elapsed().as_millis();

    let sarif_log = if out_fmt == OutputFormat::Sarif || args.sarif.is_some() {
        Some(verify_to_sarif(
            &g1,
            &g2.manifest_digest,
            &g2.manifest,
            &g2.graph.barriers,
            &g2.clone_analysis.drift_findings,
            &probe_reports,
            cfg.sarif.include_passing_probes,
        ))
    } else {
        None
    };
    if let (Some(ref path), Some(ref log)) = (&args.sarif, &sarif_log) {
        write_sarif_file(path, log)?;
    }

    let out = VerifySummaryJson {
        repo_path: args.path.display().to_string(),
        passed,
        gate1_passed: g1.passed,
        gate1_findings: g1.findings.len(),
        gate2_passed,
        gate2_unguarded_tier0: unguarded_t0,
        gate2_clone_drift: g2.clone_analysis.drift_findings.len(),
        gate2_failed_barrier_probes: failed_probes,
        gate2_manifest_digest: g2.manifest_digest,
        barrier_probes: probe_reports,
        elapsed_ms,
    };

    match out_fmt {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        OutputFormat::Sarif => {
            if let Some(ref log) = sarif_log {
                println!("{}", log.to_json_pretty()?);
            }
        }
        OutputFormat::Human => {
            theme::print_banner(
                "UNIFIED DETERMINISTIC VERIFICATION (GATES 1 + 2)",
                "Hermetic Cleanroom + Cumulative N-PR Security-Boundary Ledger + 6-Principal Probes",
            );
            theme::print_kv("Repository", &theme::white_bold(&out.repo_path));
            theme::print_kv(
                "Gate 1 · Cleanroom",
                &if out.gate1_passed {
                    theme::emerald_bold(&format!("PASS ({} findings)", out.gate1_findings))
                } else {
                    theme::crimson_bold(&format!("FAIL ({} findings)", out.gate1_findings))
                },
            );
            theme::print_kv(
                "Gate 2 · SBM Ledger",
                &if out.gate2_passed {
                    theme::emerald_bold(&format!(
                        "PASS (0 unguarded Tier-0 · 0 clone AuthZ drift · {} barrier probe(s) PASS)",
                        out.barrier_probes.len()
                    ))
                } else {
                    theme::crimson_bold(&format!(
                        "FAIL ({} unguarded Tier-0 · {} clone AuthZ drift · {} failed barrier probe(s))",
                        out.gate2_unguarded_tier0,
                        out.gate2_clone_drift,
                        out.gate2_failed_barrier_probes
                    ))
                },
            );
            theme::print_kv(
                "SBM/v1 Digest",
                &theme::steel_blue(&out.gate2_manifest_digest),
            );
            theme::print_kv(
                "Overall",
                &format!(
                    "{}  {}",
                    if out.passed {
                        theme::badge_pass("VERIFIED")
                    } else {
                        theme::badge_fail("BLOCKED")
                    },
                    theme::steel(&format!("({} ms)", out.elapsed_ms))
                ),
            );
        }
    }

    Ok(i32::from(!out.passed))
}
