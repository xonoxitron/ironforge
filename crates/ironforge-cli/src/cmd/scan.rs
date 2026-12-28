//! `ironforge scan` - Gate 2 Brownfield Polyglot `SBM/v1` + Cumulative N-PR Datalog Ledger.
//!
//! Supports direct repository scanning, explicit `--anchor` / `--anchor-repo` delta checks,
//! live Git-history multi-commit window reconstruction (`--git-window <base>..HEAD`,
//! `--git-anchor-days <days>`, `--git-blame-commits`), declarative `ironforge.toml`, and
//! OASIS SARIF 2.1.0 export (`--format sarif` / `--sarif <path>`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context as _, Result};
use clap::Args;
use intentseal_verify::IntentSealV1;
use ironforge_ledger::{
    apply_waiver_and_advance_anchor, auto_probe_mutated_barriers, evaluate_cumulative_delta,
    extract_predicate_from_barrier_source, extract_repository, probe_all_extracted_barriers,
    reevaluate_with_compromised_barriers, resolve_git_anchor_days, run_boundary_probes,
    scan_git_window, scan_git_window_with_waiver, scan_repository_cached, AnchorState,
    BarrierProbeReport, CacheStats, CommitBlameAttribution, CumulativeDeltaReport, DeltaVerdict,
    GitWindowOptions, RouteProbeSpec, SkippedFileKind, SkippedFileRecord, WaiverVerifyOptions,
};
use ironforge_protocol::{
    parse_observed_edges, IngestedSarifReport, SarifIngestPolicy, SarifPolicyEvaluation,
    SbmManifestV1,
};
use serde::Serialize;

use crate::cmd::import_sarif::load_and_merge_sarif_files;
use crate::config::load_ironforge_config;
use crate::keys;
use crate::markdown::{render_pr_markdown, write_markdown_file, PrMarkdownContext};
use crate::sarif::{scan_to_sarif, write_sarif_file, OutputFormat};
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

    /// Live Git commit range `<base_ref>..<head_ref>` (e.g. `main..HEAD`, `HEAD~5..HEAD`) reconstructing
    /// $C_{\text{anchor}}$ in memory via `git ls-tree` + `cat-file --batch` (zero temp files).
    #[arg(long, conflicts_with_all = ["anchor", "anchor_repo", "git_anchor_days"])]
    pub git_window: Option<String>,

    /// Convenience lookback window in days resolving `base_ref = git rev-list -n 1 --before="<N> days ago" HEAD`.
    #[arg(long, conflicts_with_all = ["anchor", "anchor_repo", "git_window"])]
    pub git_anchor_days: Option<u32>,

    /// When scanning `--git-window <base>..HEAD` (or `--git-anchor-days`), scan the live working tree
    /// instead of the committed `HEAD` snapshot.
    #[arg(long)]
    pub git_window_worktree: bool,

    /// When a cumulative violation is detected in `--git-window` / `--git-anchor-days`, walk up to 64
    /// commits to attribute which commit introduced dormant Tier-0 sinks vs stitched the final flow.
    #[arg(long)]
    pub git_blame_commits: bool,

    /// Optional explicit path to `ironforge.toml` declarative configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Path to `BULKHEAD` `ObservedEdgeV1` NDJSON (or JSON array) telemetry to stitch into Datalog.
    #[arg(long)]
    pub observed_edges: Option<PathBuf>,

    /// Optional external `SBM/v1` manifest JSON file(s) (e.g., `CAISSON` AST-extracted C/C++
    /// manifests) folded deterministically into Gate 2 Datalog & JCS digest.
    #[arg(long = "extra-sbm")]
    pub extra_sbms: Vec<PathBuf>,

    /// Optional external OASIS SARIF 2.1.0 report(s) (`SHEARWALL`, `METAMORPH`, `BORESIGHT`,
    /// Semgrep, CodeQL) folded into Gate 2 Datalog & fail-closed policy evaluation.
    #[arg(long = "import-sarif", alias = "sarif-in", alias = "ingest-sarif")]
    pub import_sarif: Vec<PathBuf>,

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

    /// Output format on stdout (`human`, `json`, `sarif`, or `markdown`).
    #[arg(long, value_enum)]
    pub format: Option<OutputFormat>,

    /// Write OASIS SARIF 2.1.0 JSON report to this file path (in addition to stdout rendering).
    #[arg(long)]
    pub sarif: Option<PathBuf>,

    /// Write deterministic GitHub-Flavored Markdown PR summary to this file path.
    #[arg(long)]
    pub markdown_out: Option<PathBuf>,

    /// Directory for incremental BLAKE3 extraction & scan cache (defaults to `<repo>/.ironforge/cache`).
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,

    /// Disable the incremental BLAKE3 extraction & scan cache (force cold scan).
    #[arg(long)]
    pub no_cache: bool,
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
struct GitWindowSummaryJson {
    range_spec: String,
    base_commit_sha: String,
    head_commit_sha: String,
    scanned_worktree: bool,
    blame_commits_inspected: usize,
    blame_truncated: bool,
    commit_attributions: Vec<CommitBlameAttribution>,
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
    #[serde(skip_serializing_if = "is_zero_usize")]
    skipped_files_count: usize,
    observed_edges_stitched: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    extra_sbms_merged: usize,
    fixpoint_iterations: usize,
    elapsed_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    souffle_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    out_sbm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_stats: Option<CacheStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    git_window: Option<GitWindowSummaryJson>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skipped_files: Vec<SkippedFileRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_sarif: Option<IngestedSarifReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_sarif_eval: Option<SarifPolicyEvaluation>,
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
    let out_fmt = OutputFormat::resolve(args.format, json_mode);
    let loaded_cfg = load_ironforge_config(&args.path, args.config.as_deref())?;
    let effective_repo_uri = args
        .repo_uri
        .clone()
        .or_else(|| loaded_cfg.config.repo.uri.clone());
    let delta_policy = loaded_cfg.to_delta_policy();
    let include_passing_probes = loaded_cfg.config.sarif.include_passing_probes;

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
    let imported_sarif = load_and_merge_sarif_files(&args.import_sarif)?;
    let sw_cfg = &loaded_cfg.config.shearwall;
    let sarif_policy = SarifIngestPolicy {
        block_critical: sw_cfg.block_critical_sarif,
        block_high: false,
        block_medium: false,
        block_cisa_kev: sw_cfg.block_cisa_kev,
        fail_on_review: sw_cfg.fail_on_review,
        min_posture_score_bps: sw_cfg.min_posture_score_bps,
    };
    let imported_sarif_eval = imported_sarif
        .as_ref()
        .map(|r| r.evaluate_policy(&sarif_policy));

    let mut extra_sbms = keys::load_extra_sbm_manifests(&args.extra_sbms)?;
    if let Some(ref sarif_rep) = imported_sarif {
        let head_sha = keys::resolve_commit_sha(&args.path, args.commit_sha.as_deref());
        let sarif_sbm = sarif_rep.to_external_sbm(&head_sha, &sarif_policy);
        if !sarif_sbm.unguarded_flows.is_empty() {
            extra_sbms.push(sarif_sbm);
        }
    }
    let extra_sbms_count = extra_sbms.len();
    let mut scan_opts = loaded_cfg.to_ledger_scan_options(observed_edges);
    scan_opts.extra_sbms = extra_sbms;
    if !args.no_cache {
        scan_opts.extract.cache_dir = Some(
            args.cache_dir
                .clone()
                .unwrap_or_else(|| args.path.join(".ironforge/cache")),
        );
    }

    // 2. Branch: Live Git-History Multi-Commit Window Scanner vs standard disk scan.
    let git_range_spec = if let Some(ref spec) = args.git_window {
        Some(spec.clone())
    } else if let Some(days) = args.git_anchor_days {
        let base_sha = resolve_git_anchor_days(&args.path, days).with_context(|| {
            format!(
                "failed to resolve --git-anchor-days {days} in `{}`",
                args.path.display()
            )
        })?;
        Some(format!("{base_sha}..HEAD"))
    } else {
        None
    };

    let (
        commit_sha,
        window_label,
        report,
        probe_reports,
        delta_report,
        waiver_summary,
        git_window_summary,
        cache_stats,
    ) = if let Some(range_spec) = git_range_spec {
        let gw_opts = GitWindowOptions {
            scan: scan_opts,
            delta_policy,
            repo_uri: effective_repo_uri.clone(),
            use_worktree: args.git_window_worktree,
            blame_commits: args.git_blame_commits,
        };

        let gw_report = if let Some(ref waiver_path) = args.waiver {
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
                expected_repo_uri: effective_repo_uri.clone(),
                ..WaiverVerifyOptions::default()
            };
            scan_git_window_with_waiver(
                &args.path,
                &range_spec,
                &gw_opts,
                Some((&waiver_seal, &resolver, &verify_opts)),
            )
            .with_context(|| {
                format!(
                    "Gate 2 git-window scan (`{range_spec}`) failed on `{}`",
                    args.path.display()
                )
            })?
        } else {
            scan_git_window(&args.path, &range_spec, &gw_opts).with_context(|| {
                format!(
                    "Gate 2 git-window scan (`{range_spec}`) failed on `{}`",
                    args.path.display()
                )
            })?
        };

        let waiver_sum = gw_report.applied_waiver.map(|w| WaiverSummaryJson {
            seal_id: w.seal_id,
            scheme: format!("{:?}", w.scheme),
            verified_signers: w.verified_signers,
            previous_anchor_sha: w.previous_anchor_sha,
            new_anchor_sha: w.new_anchor_sha,
            signing_payload_digest: w.signing_payload_digest,
        });
        let gw_sum = GitWindowSummaryJson {
            range_spec: gw_report.range_spec.clone(),
            base_commit_sha: gw_report.base_commit_sha.clone(),
            head_commit_sha: gw_report.head_commit_sha.clone(),
            scanned_worktree: gw_report.scanned_worktree,
            blame_commits_inspected: gw_report.blame_commits_inspected,
            blame_truncated: gw_report.blame_truncated,
            commit_attributions: gw_report.commit_attributions,
        };
        let label = if let Some(days) = args.git_anchor_days {
            format!("{days}d ({range_spec})")
        } else {
            range_spec
        };
        (
            gw_report.head_commit_sha,
            label,
            gw_report.candidate_report,
            gw_report.barrier_probes,
            Some(gw_report.delta),
            waiver_sum,
            Some(gw_sum),
            None,
        )
    } else {
        let commit_sha = keys::resolve_commit_sha(&args.path, args.commit_sha.as_deref());
        let (mut report, stats) = scan_repository_cached(&args.path, &commit_sha, &scan_opts)
            .with_context(|| format!("Gate 2 SBM/v1 scan failed on `{}`", args.path.display()))?;

        let anchor_state = if let Some(ref anchor_path) = args.anchor {
            Some(load_anchor_state(anchor_path, effective_repo_uri.clone())?)
        } else {
            None
        };

        let probe_reports = if let Some(ref anchor) = anchor_state {
            if let Some(ref anchor_repo) = args.anchor_repo {
                let anchor_graph = extract_repository(
                    anchor_repo,
                    anchor.anchor_commit_sha.clone(),
                    &scan_opts.extract,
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

        // Incremental compromised-barrier Datalog re-evaluation (no disk re-walk!).
        let compromised: Vec<String> = probe_reports
            .iter()
            .filter(|p| !p.passed && p.privilege_escalation_count > 0)
            .map(|p| p.barrier_id.clone())
            .collect();
        if !compromised.is_empty() {
            let mut rerun_opts = scan_opts;
            rerun_opts.compromised_barriers = compromised;
            report = reevaluate_with_compromised_barriers(&report, &commit_sha, &rerun_opts)
                .context("Gate 2 incremental re-evaluation with compromised barriers failed")?;
        }

        let mut delta_report: Option<CumulativeDeltaReport> = None;
        let mut waiver_summary: Option<WaiverSummaryJson> = None;

        if let Some(ref anchor) = anchor_state {
            let delta =
                evaluate_cumulative_delta(anchor, &report.manifest, &delta_policy, &probe_reports)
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
                let waiver_seal: IntentSealV1 =
                    serde_json::from_str(&seal_raw).with_context(|| {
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
                    expected_repo_uri: effective_repo_uri.clone(),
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
            bail!(
                "`--waiver` requires `--anchor <sbm.json>` or `--git-window <base>..HEAD` to evaluate and advance C_anchor"
            );
        }

        (
            commit_sha,
            args.window.clone(),
            report,
            probe_reports,
            delta_report,
            waiver_summary,
            None,
            if args.no_cache { None } else { Some(stats) },
        )
    };

    // 3. Optional Soufflé .dl + .facts export and SBM/v1 JSON output.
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
    let blocking_skipped = report
        .graph
        .skipped_files
        .iter()
        .filter(|s| s.kind == SkippedFileKind::NonUtf8Source || s.has_bidi_or_tag_bytes)
        .count();
    let sarif_ok = imported_sarif_eval.as_ref().is_none_or(|e| e.passed);

    let passed = if let Some(ref d) = delta_report {
        d.passed() && blocking_skipped == 0 && sarif_ok
    } else {
        unguarded_tier0_count == 0
            && report.clone_analysis.drift_findings.is_empty()
            && report.manifest.opaque_escapes.is_empty()
            && failed_probes == 0
            && blocking_skipped == 0
            && sarif_ok
    };

    let elapsed_ms = start.elapsed().as_millis();

    let sarif_log = if out_fmt == OutputFormat::Sarif || args.sarif.is_some() {
        let imported_pair = match (&imported_sarif, &imported_sarif_eval) {
            (Some(r), Some(e)) => Some((r, e)),
            _ => None,
        };
        Some(scan_to_sarif(
            &report.manifest_digest,
            &report.manifest,
            &report.graph.barriers,
            &report.clone_analysis.drift_findings,
            &probe_reports,
            &report.graph.skipped_files,
            delta_report.as_ref(),
            imported_pair,
            include_passing_probes,
        ))
    } else {
        None
    };
    if let (Some(ref path), Some(ref log)) = (&args.sarif, &sarif_log) {
        write_sarif_file(path, log)?;
    }

    let markdown_body = if out_fmt == OutputFormat::Markdown || args.markdown_out.is_some() {
        let repo_str = args.path.display().to_string();
        let diff_label = git_window_summary.as_ref().map(|g| g.range_spec.as_str());
        let md_ctx = PrMarkdownContext {
            repo_path: &repo_str,
            commit_sha: &commit_sha,
            diff_base: diff_label,
            changed_files: &[],
            passed,
            gate1: None,
            gate1_build_mutations: &[],
            gate2_passed: passed,
            manifest_digest: &report.manifest_digest,
            manifest: &report.manifest,
            barriers_detail: &report.graph.barriers,
            clone_drift: &report.clone_analysis.drift_findings,
            barrier_probes: &probe_reports,
            cumulative_delta: delta_report.as_ref(),
            sbom_ref: None,
            elapsed_ms,
        };
        Some(render_pr_markdown(&md_ctx))
    } else {
        None
    };
    if let (Some(ref path), Some(ref body)) = (&args.markdown_out, &markdown_body) {
        write_markdown_file(path, body)?;
    }

    let output_json = ScanOutputJson {
        repo_path: args.path.display().to_string(),
        commit_sha,
        window: window_label,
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
        skipped_files_count: report.graph.skipped_files.len(),
        observed_edges_stitched: observed_count,
        extra_sbms_merged: extra_sbms_count,
        fixpoint_iterations: report.datalog.fixpoint_iterations,
        elapsed_ms,
        souffle_dir: args
            .export_souffle
            .as_ref()
            .map(|p| p.display().to_string()),
        out_sbm: args.out_sbm.as_ref().map(|p| p.display().to_string()),
        cache_stats,
        git_window: git_window_summary,
        skipped_files: report.graph.skipped_files,
        imported_sarif,
        imported_sarif_eval,
        barrier_probes: probe_reports,
        cumulative_delta: delta_report,
        waiver_applied: waiver_summary,
        clone_drift_findings: report.clone_analysis.drift_findings,
        manifest: report.manifest,
    };

    match out_fmt {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&output_json)?);
        }
        OutputFormat::Sarif => {
            if let Some(ref log) = sarif_log {
                println!("{}", log.to_json_pretty()?);
            }
        }
        OutputFormat::Markdown => {
            if let Some(ref body) = markdown_body {
                print!("{body}");
            }
        }
        OutputFormat::Human => {
            render_human(&output_json);
        }
    }

    Ok(i32::from(!output_json.passed))
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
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

fn render_human(out: &ScanOutputJson) {
    theme::print_banner(
        "GATE 2 · CUMULATIVE N-PR SECURITY-BOUNDARY LEDGER",
        "Polyglot SBM/v1 Extractor · Interned CSR Datalog · Clone AuthZ Drift · Probes",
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
    if let Some(ref gw) = out.git_window {
        theme::print_kv(
            "Git Window",
            &theme::amber_bold(&format!(
                "{} ({} -> {})",
                gw.range_spec,
                &gw.base_commit_sha[..gw.base_commit_sha.len().min(12)],
                &gw.head_commit_sha[..gw.head_commit_sha.len().min(12)]
            )),
        );
    }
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

    // Multi-commit git blame attribution
    if let Some(ref gw) = out.git_window {
        if !gw.commit_attributions.is_empty() {
            println!();
            println!(
                "  {}",
                theme::molten_bold("Multi-Commit Window Attribution (Split-Backdoor Timeline):")
            );
            let rows: Vec<Vec<(String, String)>> = gw
                .commit_attributions
                .iter()
                .map(|a| {
                    let short_sha: String = a.commit_sha.chars().take(10).collect();
                    let subj = theme::truncate_chars(&a.commit_subject, 42);
                    let mut events = Vec::new();
                    if !a.introduced_tier0_sinks.is_empty() {
                        events.push(format!("+{} T0 sink(s)", a.introduced_tier0_sinks.len()));
                    }
                    if !a.stitched_unguarded_tier0_flows.is_empty() {
                        events.push(format!(
                            "STITCHED {} T0 flow(s)",
                            a.stitched_unguarded_tier0_flows.len()
                        ));
                    }
                    if !a.mutated_or_weakened_barriers.is_empty() {
                        events.push(format!(
                            "mutated {} barrier(s)",
                            a.mutated_or_weakened_barriers.len()
                        ));
                    }
                    let ev = events.join(", ");
                    vec![
                        (short_sha.clone(), theme::steel_blue(&short_sha)),
                        (subj.clone(), theme::white_bold(&subj)),
                        (ev.clone(), theme::crimson_bold(&ev)),
                    ]
                })
                .collect();
            theme::print_table(&["COMMIT", "SUBJECT", "BOUNDARY EVENT"], &rows);
        }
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
