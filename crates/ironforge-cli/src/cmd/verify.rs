//! `ironforge verify` — Unified Gate 1 Cleanroom + Gate 2 Security-Boundary verification.

use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context as _, Result};
use clap::Args;
use ironforge_cleanroom::{run_doctor, DoctorOptions};
use ironforge_ledger::{
    extract_predicate_from_barrier_source, run_boundary_probes, scan_repository,
    BarrierProbeReport, LedgerScanOptions, RouteProbeSpec,
};
use serde::Serialize;

use crate::keys;
use crate::theme;

/// CLI arguments for `ironforge verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Repository path to verify across Gate 1 and Gate 2.
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Fail on `MEDIUM` Gate 1 findings in addition to `HIGH`/`CRITICAL`.
    #[arg(long)]
    pub strict: bool,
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
/// 6-principal behavioral barrier probes and compromised-barrier Datalog re-evaluation).
pub fn run(args: &VerifyArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let doc_opts = DoctorOptions {
        strict: args.strict,
        ..DoctorOptions::default()
    };
    let g1 = run_doctor(&args.path, &doc_opts)
        .with_context(|| format!("Gate 1 verification failed on `{}`", args.path.display()))?;

    let sha = keys::resolve_commit_sha(&args.path, None);
    let mut g2 = scan_repository(&args.path, &sha, &LedgerScanOptions::default())
        .with_context(|| format!("Gate 2 verification failed on `{}`", args.path.display()))?;

    // Run 6-principal behavioral boundary probes over all extracted auth barriers.
    let mut probe_reports = Vec::new();
    for b in &g2.graph.barriers {
        if let Ok(pred) = extract_predicate_from_barrier_source(&b.raw_body) {
            let spec = RouteProbeSpec::strict_tier0_admin(
                b.barrier.id.clone(),
                format!("barrier:{}", b.name),
            );
            probe_reports.push(run_boundary_probes(
                &spec,
                &pred,
                Some(pred.source().to_string()),
            ));
        }
    }

    let compromised: Vec<String> = probe_reports
        .iter()
        .filter(|p| !p.passed && p.privilege_escalation_count > 0)
        .map(|p| p.barrier_id.clone())
        .collect();
    if !compromised.is_empty() {
        let rerun_opts = LedgerScanOptions {
            compromised_barriers: compromised,
            ..LedgerScanOptions::default()
        };
        g2 = scan_repository(&args.path, &sha, &rerun_opts)
            .context("Gate 2 re-evaluation with compromised barriers failed")?;
    }

    let unguarded_t0 = g2
        .manifest
        .unguarded_flows
        .iter()
        .filter(|u| {
            g2.manifest
                .sinks
                .iter()
                .any(|s| s.id == u.sink_id && s.tier.is_tier0())
        })
        .count();
    let failed_probes = probe_reports.iter().filter(|p| !p.passed).count();
    let gate2_passed = unguarded_t0 == 0
        && g2.clone_analysis.drift_findings.is_empty()
        && g2.manifest.opaque_escapes.is_empty()
        && failed_probes == 0;
    let passed = g1.passed && gate2_passed;
    let elapsed_ms = start.elapsed().as_millis();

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

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(i32::from(!out.passed));
    }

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
                out.gate2_unguarded_tier0, out.gate2_clone_drift, out.gate2_failed_barrier_probes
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
    Ok(i32::from(!out.passed))
}
