//! `ironforge scan` — Gate 2 Brownfield Polyglot `SBM/v1` + Cumulative N-PR Datalog Ledger.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context as _, Result};
use clap::Args;
use intentseal_verify::IntentSealV1;
use ironforge_ledger::{
    apply_waiver_and_advance_anchor, auto_probe_mutated_barriers, evaluate_cumulative_delta,
    extract_predicate_from_barrier_source, extract_repository, run_boundary_probes,
    scan_repository, AnchorState, BarrierProbeReport, CumulativeDeltaReport, DeltaPolicy,
    DeltaVerdict, ExtractOptions, LedgerScanOptions, RouteProbeSpec, WaiverVerifyOptions,
};
use ironforge_protocol::{parse_observed_edges, SbmManifestV1};
use serde::Serialize;

use crate::keys;
use crate::theme;

/// CLI arguments for `ironforge scan`.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Repository path to scan.
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Baseline anchor `SBM/v1` manifest (or `AnchorState`) JSON for cumulative N-PR delta evaluation.
    #[arg(long)]
    pub anchor: Option<PathBuf>,

    /// Optional anchor repository checkout enabling differential anchor-vs-candidate barrier probes.
    #[arg(long)]
    pub anchor_repo: Option<PathBuf>,

    /// Path to `BULKHEAD` `ObservedEdgeV1` NDJSON (or JSON array) telemetry to stitch into Datalog.
    #[arg(long)]
    pub observed_edges: Option<PathBuf>,

    /// Path to an out-of-band `IntentSeal/v1` JSON waiver (`IRONFORGE_BOUNDARY_WAIVER`).
    #[arg(long)]
    pub waiver: Option<PathBuf>,

    /// Public key (64-char hex, hex file, or `ironforge seal init` keyset JSON) verifying `--waiver`.
    #[arg(long)]
    pub waiver_pubkey: Option<String>,

    /// Optional expected `target.relying_party_origin` bound into `--waiver`.
    #[arg(long)]
    pub waiver_origin: Option<String>,

    /// Skip wall-clock `iat`/`exp` timestamp freshness checks on `--waiver`.
    #[arg(long)]
    pub ignore_expiry: bool,

    /// Export the equivalent Soufflé `.dl` program and 15 `.facts` tables into this directory.
    #[arg(long)]
    pub export_souffle: Option<PathBuf>,

    /// Write the materialized canonical `SBM/v1` manifest JSON to this path.
    #[arg(long)]
    pub out_sbm: Option<PathBuf>,

    /// Explicit candidate commit SHA (auto-detected from git HEAD when omitted).
    #[arg(long)]
    pub commit_sha: Option<String>,

    /// Optional canonical repository URI (`git+https://...`) for waiver binding.
    #[arg(long)]
    pub repo_uri: Option<String>,

    /// Rolling lookback label for diagnostic reporting.
    #[arg(long, default_value = "30d")]
    pub window: String,
}

#[derive(Debug, Serialize)]
struct WaiverSummaryJson {
    seal_id: String,
    scheme: String,
    verified_signers: Vec<String>,
    previous_anchor_sha: String,
    new_anchor_sha: String,
    signing_payload_digest: String,
}

#[derive(Debug, Serialize)]
struct ScanOutputJson {
    repo_path: String,
    commit_sha: String,
    window: String,
    passed: bool,
    manifest_digest: String,
    files_scanned: usize,
    entries: usize,
    barriers: usize,
    sinks: usize,
    guarded_flows: usize,
    unguarded_flows: usize,
    unguarded_tier0_flows: usize,
    clone_authz_drift_count: usize,
    opaque_escapes: usize,
    observed_edges_stitched: usize,
    fixpoint_iterations: usize,
    elapsed_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    souffle_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    out_sbm: Option<String>,
    barrier_probes: Vec<BarrierProbeReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cumulative_delta: Option<CumulativeDeltaReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    waiver_applied: Option<WaiverSummaryJson>,
    clone_drift_findings: Vec<ironforge_ledger::CloneDriftFinding>,
    manifest: SbmManifestV1,
}

/// Executes `ironforge scan` and returns exit code (`0` on pass/waived, `1` on violation).
pub fn run(args: &ScanArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let commit_sha = keys::resolve_commit_sha(&args.path, args.commit_sha.as_deref());

    // 1. Optional BULKHEAD ObservedEdgeV1 NDJSON / JSON array ingestion (bounded read).
    let observed_edges = if let Some(ref edge_path) = args.observed_edges {
        let raw = keys::read_to_string_bounded(edge_path).with_context(|| {
            format!(
                "failed to read BULKHEAD observed edges file `{}`",
                edge_path.display()
            )
        })?;
        parse_observed_edges(&raw).with_context(|| {
            format!(
                "failed to parse BULKHEAD ObservedEdgeV1 from `{}`",
                edge_path.display()
            )
        })?
    } else {
        Vec::new()
    };
    let observed_count = observed_edges.len();

    // 2. Run Gate 2 polyglot extraction + clone fingerprinting + fixed-point Datalog evaluation.
    let scan_opts = LedgerScanOptions {
        observed_edges,
        ..LedgerScanOptions::default()
    };
    let mut report = scan_repository(&args.path, &commit_sha, &scan_opts)
        .with_context(|| format!("Gate 2 SBM/v1 scan failed on `{}`", args.path.display()))?;

    // 3. Run behavioral boundary probes (differential against anchor or standalone on barriers).
    let anchor_state = if let Some(ref anchor_path) = args.anchor {
        Some(load_anchor_state(anchor_path, args.repo_uri.clone())?)
    } else {
        None
    };

    let probe_reports = if let Some(ref anchor) = anchor_state {
        if let Some(ref anchor_repo) = args.anchor_repo {
            let anchor_graph = extract_repository(
                anchor_repo,
                anchor.anchor_commit_sha.clone(),
                &ExtractOptions::default(),
            )
            .with_context(|| {
                format!(
                    "failed to extract anchor repository `{}` for differential probes",
                    anchor_repo.display()
                )
            })?;
            auto_probe_mutated_barriers(&anchor_graph, &report.graph)
        } else {
            probe_mutated_barriers_vs_anchor(anchor, &report.graph)
        }
    } else {
        probe_all_extracted_barriers(&report.graph)
    };

    // If any probed barrier failed with privilege-escalation regression, mark it compromised
    // and re-run Datalog if needed so unguarded flows accurately reflect the broken barrier.
    let compromised: Vec<String> = probe_reports
        .iter()
        .filter(|p| !p.passed && p.privilege_escalation_count > 0)
        .map(|p| p.barrier_id.clone())
        .collect();
    if !compromised.is_empty() {
        let mut rerun_opts = scan_opts;
        rerun_opts.compromised_barriers = compromised;
        report = scan_repository(&args.path, &commit_sha, &rerun_opts)
            .context("Gate 2 re-evaluation with compromised barriers failed")?;
    }

    // 4. Optional Soufflé .dl + .facts export and SBM/v1 JSON output.
    if let Some(ref souffle_dir) = args.export_souffle {
        report
            .souffle_export
            .write_to_dir(souffle_dir)
            .with_context(|| {
                format!(
                    "failed to export Soufflé program & facts to `{}`",
                    souffle_dir.display()
                )
            })?;
    }
    if let Some(ref out_sbm) = args.out_sbm {
        if let Some(parent) = out_sbm.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let sbm_json = serde_json::to_string_pretty(&report.manifest)?;
        fs::write(out_sbm, format!("{sbm_json}\n")).with_context(|| {
            format!("failed to write SBM/v1 manifest to `{}`", out_sbm.display())
        })?;
    }

    // 5. Optional cumulative N-PR delta evaluation + IntentSeal/v1 FROST waiver advancement.
    let mut delta_report: Option<CumulativeDeltaReport> = None;
    let mut waiver_summary: Option<WaiverSummaryJson> = None;

    if let Some(ref anchor) = anchor_state {
        let delta = evaluate_cumulative_delta(
            anchor,
            &report.manifest,
            &DeltaPolicy::default(),
            &probe_reports,
        )
        .context("cumulative N-PR delta evaluation failed")?;

        if let Some(ref waiver_path) = args.waiver {
            let pubkey_spec = args.waiver_pubkey.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "`--waiver` requires `--waiver-pubkey <hex|path>` to cryptographically verify the IntentSeal/v1 quorum"
                )
            })?;
            let seal_raw = keys::read_to_string_bounded(waiver_path).with_context(|| {
                format!(
                    "failed to read IntentSeal waiver `{}`",
                    waiver_path.display()
                )
            })?;
            let waiver_seal: IntentSealV1 = serde_json::from_str(&seal_raw).with_context(|| {
                format!(
                    "failed to parse IntentSeal/v1 JSON `{}`",
                    waiver_path.display()
                )
            })?;
            let resolver = keys::build_intentseal_resolver(pubkey_spec, &waiver_seal)?;
            let now_unix_sec = if args.ignore_expiry {
                None
            } else {
                Some(keys::now_unix_sec()?)
            };
            let verify_opts = WaiverVerifyOptions {
                now_unix_sec,
                expected_relying_party_origin: args.waiver_origin.clone(),
                expected_repo_uri: args.repo_uri.clone(),
                ..WaiverVerifyOptions::default()
            };
            let advanced = apply_waiver_and_advance_anchor(
                anchor,
                &report.manifest,
                &delta,
                &waiver_seal,
                &resolver,
                &verify_opts,
            )
            .context("IntentSeal/v1 boundary waiver verification rejected")?;

            waiver_summary = Some(WaiverSummaryJson {
                seal_id: advanced.verified_seal.seal_id.clone(),
                scheme: format!("{:?}", advanced.verified_seal.scheme),
                verified_signers: advanced.verified_seal.verified_signers.clone(),
                previous_anchor_sha: anchor.anchor_commit_sha.clone(),
                new_anchor_sha: advanced.new_anchor.anchor_commit_sha.clone(),
                signing_payload_digest: advanced.verified_seal.signing_payload_digest.clone(),
            });
            delta_report = Some(advanced.waived_report);
        } else {
            delta_report = Some(delta);
        }
    } else if args.waiver.is_some() {
        bail!("`--waiver` requires `--anchor <sbm.json>` to evaluate and advance C_anchor");
    }

    let sink_tiers: BTreeMap<&str, ironforge_protocol::SinkTier> = report
        .manifest
        .sinks
        .iter()
        .map(|s| (s.id.as_str(), s.tier))
        .collect();
    let unguarded_tier0_count = report
        .manifest
        .unguarded_flows
        .iter()
        .filter(|f| {
            sink_tiers
                .get(f.sink_id.as_str())
                .is_some_and(|t| t.is_tier0())
        })
        .count();
    let failed_probes = probe_reports.iter().filter(|p| !p.passed).count();

    let passed = if let Some(ref d) = delta_report {
        d.passed()
    } else {
        unguarded_tier0_count == 0
            && report.clone_analysis.drift_findings.is_empty()
            && report.manifest.opaque_escapes.is_empty()
            && failed_probes == 0
    };

    let elapsed_ms = start.elapsed().as_millis();

    let output_json = ScanOutputJson {
        repo_path: args.path.display().to_string(),
        commit_sha,
        window: args.window.clone(),
        passed,
        manifest_digest: report.manifest_digest.clone(),
        files_scanned: report.graph.files_scanned,
        entries: report.manifest.entries.len(),
        barriers: report.manifest.barriers.len(),
        sinks: report.manifest.sinks.len(),
        guarded_flows: report.manifest.guarded_flows.len(),
        unguarded_flows: report.manifest.unguarded_flows.len(),
        unguarded_tier0_flows: unguarded_tier0_count,
        clone_authz_drift_count: report.clone_analysis.drift_findings.len(),
        opaque_escapes: report.manifest.opaque_escapes.len(),
        observed_edges_stitched: observed_count,
        fixpoint_iterations: report.datalog.fixpoint_iterations,
        elapsed_ms,
        souffle_dir: args
            .export_souffle
            .as_ref()
            .map(|p| p.display().to_string()),
        out_sbm: args.out_sbm.as_ref().map(|p| p.display().to_string()),
        barrier_probes: probe_reports,
        cumulative_delta: delta_report,
        waiver_applied: waiver_summary,
        clone_drift_findings: report.clone_analysis.drift_findings,
        manifest: report.manifest,
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&output_json)?);
        return Ok(i32::from(!output_json.passed));
    }

    render_human(&output_json);
    Ok(i32::from(!output_json.passed))
}

fn load_anchor_state(path: &Path, repo_uri: Option<String>) -> Result<AnchorState> {
    let raw = keys::read_to_string_bounded(path)
        .with_context(|| format!("failed to read anchor file `{}`", path.display()))?;
    if let Ok(state) = serde_json::from_str::<AnchorState>(&raw) {
        return Ok(state);
    }
    let manifest: SbmManifestV1 = serde_json::from_str(&raw).with_context(|| {
        format!(
            "anchor file `{}` is neither an AnchorState nor an SBM/v1 manifest JSON",
            path.display()
        )
    })?;
    AnchorState::from_manifest(manifest, repo_uri)
        .context("failed to construct AnchorState from SBM/v1 manifest")
}

fn probe_mutated_barriers_vs_anchor(
    anchor: &AnchorState,
    candidate_graph: &ironforge_ledger::ExtractedGraph,
) -> Vec<BarrierProbeReport> {
    let anchor_barriers: BTreeMap<&str, &str> = anchor
        .baseline_manifest
        .barriers
        .iter()
        .map(|b| (b.id.as_str(), b.ast_digest.as_str()))
        .collect();
    let mut reports = Vec::new();
    for cb in &candidate_graph.barriers {
        let mutated = anchor_barriers
            .get(cb.barrier.id.as_str())
            .is_some_and(|orig_dig| *orig_dig != cb.barrier.ast_digest.as_str());
        if !mutated {
            continue;
        }
        if let Ok(pred) = extract_predicate_from_barrier_source(&cb.raw_body) {
            let spec = RouteProbeSpec::strict_tier0_admin(
                cb.barrier.id.clone(),
                format!("barrier:{}", cb.name),
            );
            reports.push(run_boundary_probes(
                &spec,
                &pred,
                Some(pred.source().to_string()),
            ));
        }
    }
    reports
}

fn probe_all_extracted_barriers(
    graph: &ironforge_ledger::ExtractedGraph,
) -> Vec<BarrierProbeReport> {
    let mut reports = Vec::new();
    for b in &graph.barriers {
        if let Ok(pred) = extract_predicate_from_barrier_source(&b.raw_body) {
            let spec = RouteProbeSpec::strict_tier0_admin(
                b.barrier.id.clone(),
                format!("barrier:{}", b.name),
            );
            reports.push(run_boundary_probes(
                &spec,
                &pred,
                Some(pred.source().to_string()),
            ));
        }
    }
    reports
}

fn render_human(out: &ScanOutputJson) {
    theme::print_banner(
        "GATE 2 · CUMULATIVE N-PR SECURITY-BOUNDARY LEDGER",
        "Polyglot SBM/v1 Extractor · Pure-Rust Fixed-Point Datalog · Clone AuthZ Drift · Probes",
    );

    let verdict_badge = match out.cumulative_delta.as_ref().map(|d| d.verdict) {
        Some(DeltaVerdict::MonotonicPass) => theme::badge_pass("MONOTONIC PASS"),
        Some(DeltaVerdict::WaivedAndAdvanced) => theme::badge_pass("WAIVED & ADVANCED"),
        Some(DeltaVerdict::BlockedRequiresWaiver) => theme::badge_fail("BLOCKED · WAIVER REQ"),
        Some(DeltaVerdict::BlockedHardFailure) => theme::badge_fail("BLOCKED · HARD FAIL"),
        None if out.passed => theme::badge_pass("BOUNDARY CLEAN"),
        None => theme::badge_fail("BOUNDARY VIOLATION"),
    };

    theme::print_kv("Repository", &theme::white_bold(&out.repo_path));
    theme::print_kv("Commit SHA", &theme::steel_blue(&out.commit_sha));
    theme::print_kv("SBM/v1 Digest", &theme::steel_blue(&out.manifest_digest));
    theme::print_kv(
        "Verdict",
        &format!(
            "{verdict_badge}  {}",
            theme::steel(&format!(
                "(files: {} · fixpoint: {} iters · {} ms)",
                out.files_scanned, out.fixpoint_iterations, out.elapsed_ms
            ))
        ),
    );
    theme::print_kv(
        "Boundary Graph",
        &theme::steel(&format!(
            "entries: {} · barriers: {} · sinks: {} · guarded: {} · unguarded T0: {} · observed edges: {}",
            out.entries,
            out.barriers,
            out.sinks,
            out.guarded_flows,
            out.unguarded_tier0_flows,
            out.observed_edges_stitched
        )),
    );

    if let Some(ref p) = out.out_sbm {
        theme::print_kv("SBM/v1 Written", &theme::emerald_bold(p));
    }
    if let Some(ref d) = out.souffle_dir {
        theme::print_kv("Soufflé Export", &theme::emerald_bold(d));
    }

    // Unguarded flows table
    if !out.manifest.unguarded_flows.is_empty() {
        println!();
        println!("  {}", theme::crimson_bold("Unguarded Flows Detected:"));
        let entry_map: BTreeMap<&str, &str> = out
            .manifest
            .entries
            .iter()
            .map(|e| (e.id.as_str(), e.route.as_str()))
            .collect();
        let sink_map: BTreeMap<&str, (&str, &str)> = out
            .manifest
            .sinks
            .iter()
            .map(|s| {
                (
                    s.id.as_str(),
                    (s.tier.as_datalog_symbol(), s.resource.as_str()),
                )
            })
            .collect();
        let rows: Vec<Vec<(String, String)>> = out
            .manifest
            .unguarded_flows
            .iter()
            .map(|f| {
                let route = entry_map
                    .get(f.entry_id.as_str())
                    .copied()
                    .unwrap_or(&f.entry_id);
                let (tier, res) = sink_map
                    .get(f.sink_id.as_str())
                    .copied()
                    .unwrap_or(("UNKNOWN", &f.sink_id));
                let src = format!("{:?}", f.source_kind);
                vec![
                    (tier.to_string(), theme::crimson_bold(tier)),
                    (route.to_string(), theme::white_bold(route)),
                    (res.to_string(), theme::amber_bold(res)),
                    (src.clone(), theme::steel_blue(&src)),
                ]
            })
            .collect();
        theme::print_table(
            &["SINK TIER", "ENTRY ROUTE", "SINK RESOURCE", "PROVENANCE"],
            &rows,
        );
    }

    // Clone AuthZ drift table
    if !out.clone_drift_findings.is_empty() {
        println!();
        println!(
            "  {}",
            theme::molten_bold("Clone-Family AuthZ Drift (AI Copy-Paste Omission):")
        );
        let rows: Vec<Vec<(String, String)>> = out
            .clone_drift_findings
            .iter()
            .map(|c| {
                let ratio = format!(
                    "{}/{} ({}%)",
                    c.guarded_siblings.len(),
                    c.total_siblings,
                    c.guarded_pct
                );
                let sim = format!("{:.2}", c.max_jaccard_similarity);
                vec![
                    (
                        c.fn_missing_barrier.clone(),
                        theme::crimson_bold(&c.fn_missing_barrier),
                    ),
                    (ratio.clone(), theme::amber_bold(&ratio)),
                    (sim.clone(), theme::steel_blue(&sim)),
                    (
                        format!("{}:{}", c.file, c.line),
                        theme::white_bold(&format!("{}:{}", c.file, c.line)),
                    ),
                ]
            })
            .collect();
        theme::print_table(
            &["UNGUARDED CLONE", "GUARDED SIBLINGS", "JACCARD", "LOCATION"],
            &rows,
        );
    }

    // Behavioral barrier probes
    if !out.barrier_probes.is_empty() {
        println!();
        println!(
            "  {}",
            theme::steel_blue("Behavioral Boundary Probes (6-Principal Matrix):")
        );
        let rows: Vec<Vec<(String, String)>> = out
            .barrier_probes
            .iter()
            .map(|p| {
                let st_plain = if p.passed { "PASS" } else { "FAIL" };
                let st_col = if p.passed {
                    theme::emerald_bold("PASS")
                } else {
                    theme::crimson_bold("FAIL")
                };
                let pe = format!("{}", p.privilege_escalation_count);
                vec![
                    (st_plain.to_string(), st_col),
                    (p.barrier_id.clone(), theme::white_bold(&p.barrier_id)),
                    (
                        format!("{}", p.cases.len()),
                        theme::steel(&format!("{}", p.cases.len())),
                    ),
                    (
                        pe.clone(),
                        if p.privilege_escalation_count > 0 {
                            theme::crimson_bold(&pe)
                        } else {
                            theme::emerald_bold(&pe)
                        },
                    ),
                ]
            })
            .collect();
        theme::print_table(&["STATUS", "BARRIER ID", "PRINCIPALS", "PRIV-ESC"], &rows);
    }

    // Cumulative delta & waiver section
    if let Some(ref d) = out.cumulative_delta {
        println!();
        theme::print_kv("Anchor C_anchor", &theme::steel_blue(&d.anchor_commit_sha));
        theme::print_kv("EU CRA Delta", &theme::amber_bold(&d.eu_cra_delta_status));
        theme::print_kv(
            "WYSIWYS Delta",
            &theme::white_bold(&d.wysiwys_delta_summary),
        );
    }
    if let Some(ref w) = out.waiver_applied {
        println!();
        println!(
            "  {} Verified {} waiver `{}` ({}) -> advanced C_anchor to {}",
            theme::badge_pass("INTENTSEAL"),
            theme::molten_bold(&w.scheme),
            theme::steel_blue(&w.seal_id),
            w.verified_signers.join(", "),
            theme::emerald_bold(&w.new_anchor_sha)
        );
    }
}
