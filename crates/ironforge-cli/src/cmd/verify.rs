//! `ironforge verify` - Unified Gate 1 Cleanroom + Gate 2 Security-Boundary verification.
//!
//! Supports full repository verification, diff-aware incremental CI (`--diff-base <GIT_REF>`),
//! incremental BLAKE3 extraction caching (`--cache-dir` / `--no-cache`), deterministic CycloneDX
//! 1.6 SBOM emission (`--sbom-out <PATH>`), OASIS SARIF 2.1.0 (`--sarif`), and GitHub-Flavored
//! Markdown PR summaries (`--format markdown` / `--markdown-out <PATH>`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{bail, Context as _, Result};
use clap::Args;
use intentseal_verify::{IntentSealV1, StaticKeyResolver, VerifyOptions};
use ironforge_cleanroom::{
    load_context_lock, load_pkggate_metadata_file, run_doctor, verify_build_file_mutations,
    CleanroomError, DoctorOptions, PkgGateOptions, CONTEXT_LOCK_FILENAME,
};
use ironforge_ledger::{
    probe_all_extracted_barriers, reevaluate_with_compromised_barriers, scan_git_window,
    scan_git_window_with_waiver, scan_repository_cached, BarrierProbeReport, CacheStats,
    CommitBlameAttribution, CumulativeDeltaReport, GitWindowOptions, SkippedFileKind,
    SkippedFileRecord, WaiverVerifyOptions,
};
use ironforge_protocol::{
    IngestedSarifReport, SarifIngestPolicy, SarifPolicyEvaluation, DEFAULT_BUILD_CONTROL_GLOBS,
};
use serde::Serialize;

use crate::cmd::import_sarif::load_and_merge_sarif_files;
use crate::cmd::sbom::{build_repo_cyclonedx_sbom, write_sbom_file};
use crate::config::load_ironforge_config;
use crate::html::{render_build_trust_html, write_html_file, HtmlReportContext};
use crate::keys;
use crate::markdown::{render_pr_markdown, write_markdown_file, PrMarkdownContext};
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

    /// Diff-aware incremental CI base Git reference (e.g., `main`, `HEAD~1`, commit SHA).
    /// Evaluates Gate 1 build-control file mutations on changed paths and Gate 2 cumulative delta
    /// over `<diff-base>..HEAD` so legacy debt in untouched files never blocks a clean PR.
    #[arg(long)]
    pub diff_base: Option<String>,

    /// When `--diff-base` is active, inspect the live working tree instead of committed `HEAD`.
    #[arg(long)]
    pub worktree: bool,

    /// Path to an out-of-band `IntentSeal/v1` JSON waiver (`IRONFORGE_BOUNDARY_WAIVER`) for `--diff-base`.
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

    /// Attribute introducing vs stitching commits on cumulative `--diff-base` violations.
    #[arg(long)]
    pub git_blame_commits: bool,

    /// Directory for incremental BLAKE3 extraction & scan cache (defaults to `<repo>/.ironforge/cache`).
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,

    /// Disable the incremental BLAKE3 extraction & scan cache (force cold scan).
    #[arg(long)]
    pub no_cache: bool,

    /// Optional external `SBM/v1` manifest JSON file(s) (e.g., `CAISSON` AST-extracted C/C++
    /// manifests) folded deterministically into Gate 2 Datalog & JCS digest.
    #[arg(long = "extra-sbm")]
    pub extra_sbms: Vec<PathBuf>,

    /// Optional external OASIS SARIF 2.1.0 report(s) (`SHEARWALL`, `METAMORPH`, `BORESIGHT`,
    /// Semgrep, CodeQL) ingested directly into Gate 2 Datalog & fail-closed build-gate policy.
    #[arg(long = "import-sarif", alias = "sarif-in", alias = "ingest-sarif")]
    pub import_sarif: Vec<PathBuf>,

    /// Emit a deterministic CycloneDX 1.6 SBOM JSON file alongside verification.
    #[arg(long)]
    pub sbom_out: Option<PathBuf>,

    /// Output format on stdout (`human`, `json`, `sarif`, or `markdown`).
    #[arg(long, value_enum)]
    pub format: Option<OutputFormat>,

    /// Write OASIS SARIF 2.1.0 JSON report to this file path (in addition to stdout rendering).
    #[arg(long, alias = "sarif-out")]
    pub sarif: Option<PathBuf>,

    /// Write deterministic GitHub-Flavored Markdown PR summary to this file path.
    #[arg(long)]
    pub markdown_out: Option<PathBuf>,

    /// Write self-contained zero-JS Dark/Light HTML+SVG Build-Trust & SBM Report to this file path.
    #[arg(long)]
    pub html_out: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct VerifySummaryJson {
    repo_path: String,
    commit_sha: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    diff_base: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diff_base_sha: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    changed_files: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unsealed_build_mutations: Vec<String>,
    passed: bool,
    gate1_passed: bool,
    gate1_findings: usize,
    gate2_passed: bool,
    gate2_unguarded_tier0: usize,
    gate2_clone_drift: usize,
    gate2_failed_barrier_probes: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    gate2_skipped_files: usize,
    gate2_manifest_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sarif_ingest_passed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_sarif: Option<IngestedSarifReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_sarif_eval: Option<SarifPolicyEvaluation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sbom_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sbom_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    html_out: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_stats: Option<CacheStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cumulative_delta: Option<CumulativeDeltaReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    commit_attributions: Vec<CommitBlameAttribution>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skipped_files: Vec<SkippedFileRecord>,
    barrier_probes: Vec<BarrierProbeReport>,
    elapsed_ms: u128,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Runs Gate 1 (`run_doctor`, plus diff-aware build-control mutation enforcement when `--diff-base`
/// is set) and Gate 2 (`scan_repository_cached` or cumulative `scan_git_window` plus 6-principal
/// behavioral barrier probes).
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

    let imported_sarif = load_and_merge_sarif_files(&args.import_sarif)?;
    let sarif_policy = SarifIngestPolicy {
        block_critical: cfg.shearwall.block_critical_sarif,
        block_high: false,
        block_medium: false,
        block_cisa_kev: cfg.shearwall.block_cisa_kev,
        fail_on_review: cfg.shearwall.fail_on_review,
        min_posture_score_bps: cfg.shearwall.min_posture_score_bps,
    };
    let imported_sarif_eval = imported_sarif
        .as_ref()
        .map(|r| r.evaluate_policy(&sarif_policy));

    let mut extra_sbms = keys::load_extra_sbm_manifests(&args.extra_sbms)?;
    if let Some(ref sarif_rep) = imported_sarif {
        let head_sha = keys::resolve_commit_sha(&args.path, None);
        let sarif_sbm = sarif_rep.to_external_sbm(&head_sha, &sarif_policy);
        if !sarif_sbm.unguarded_flows.is_empty() {
            extra_sbms.push(sarif_sbm);
        }
    }
    let mut scan_opts = loaded_cfg.to_ledger_scan_options(Vec::new());
    scan_opts.extra_sbms = extra_sbms;
    if !args.no_cache {
        scan_opts.extract.cache_dir = Some(
            args.cache_dir
                .clone()
                .unwrap_or_else(|| args.path.join(".ironforge/cache")),
        );
    }

    let (
        sha,
        diff_base_label,
        diff_base_sha,
        changed_files,
        unsealed_build_mutations,
        g2,
        probe_reports,
        cumulative_delta,
        commit_attributions,
        cache_stats,
    ) = if let Some(ref diff_ref) = args.diff_base {
        let (base_sha, changed) =
            resolve_diff_base_and_changed_files(&args.path, diff_ref, args.worktree)?;
        let head_sha = keys::resolve_commit_sha(&args.path, None);
        let build_mutations = check_diff_build_control_mutations(
            &args.path,
            &changed,
            cfg.cleanroom.extra_build_control_globs.as_slice(),
            cfg.repo.uri.as_deref().unwrap_or("git+local://repo"),
            &head_sha,
            &base_sha,
        )?;

        let range_spec = format!("{base_sha}..HEAD");
        let gw_opts = GitWindowOptions {
            scan: scan_opts,
            delta_policy: loaded_cfg.to_delta_policy(),
            repo_uri: cfg.repo.uri.clone(),
            use_worktree: args.worktree,
            blame_commits: args.git_blame_commits,
        };

        let gw_report = if let Some(ref waiver_path) = args.waiver {
            let pubkey_spec = args.waiver_pubkey.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "`--waiver` requires `--waiver-pubkey <hex|path>` to verify the IntentSeal/v1 quorum"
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
                expected_repo_uri: cfg.repo.uri.clone(),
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
                    "Gate 2 diff-aware verification (`{diff_ref}..HEAD`) failed on `{}`",
                    args.path.display()
                )
            })?
        } else {
            scan_git_window(&args.path, &range_spec, &gw_opts).with_context(|| {
                format!(
                    "Gate 2 diff-aware verification (`{diff_ref}..HEAD`) failed on `{}`",
                    args.path.display()
                )
            })?
        };

        let label = format!("{diff_ref}..HEAD");
        (
            gw_report.head_commit_sha,
            Some(label),
            Some(base_sha),
            changed,
            build_mutations,
            gw_report.candidate_report,
            gw_report.barrier_probes,
            Some(gw_report.delta),
            gw_report.commit_attributions,
            None,
        )
    } else {
        if args.waiver.is_some() {
            bail!("`--waiver` on `ironforge verify` requires `--diff-base <GIT_REF>`");
        }
        let sha = keys::resolve_commit_sha(&args.path, None);
        let (mut g2, stats) = scan_repository_cached(&args.path, &sha, &scan_opts)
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

        (
            sha,
            None,
            None,
            Vec::new(),
            Vec::new(),
            g2,
            probe_reports,
            None,
            Vec::new(),
            if args.no_cache { None } else { Some(stats) },
        )
    };

    // Optional deterministic CycloneDX 1.6 SBOM generation.
    let (sbom_ref, sbom_digest) = if let Some(ref sbom_out_path) = args.sbom_out {
        let built = build_repo_cyclonedx_sbom(&args.path, None, None, None, true, true)?;
        write_sbom_file(sbom_out_path, &built.sbom)?;
        (Some(built.sbom_ref), Some(built.sbom_digest))
    } else {
        (None, None)
    };

    let sink_tiers: BTreeMap<&str, ironforge_protocol::SinkTier> = g2
        .manifest
        .sinks
        .iter()
        .map(|s| (s.id.as_str(), s.tier))
        .collect();
    let unguarded_t0 = if let Some(ref delta) = cumulative_delta {
        delta.new_unguarded_tier0_flows.len()
    } else {
        g2.manifest
            .unguarded_flows
            .iter()
            .filter(|u| {
                sink_tiers
                    .get(u.sink_id.as_str())
                    .is_some_and(|t| t.is_tier0())
            })
            .count()
    };
    let failed_probes = probe_reports.iter().filter(|p| !p.passed).count();
    let blocking_skipped_files = g2
        .graph
        .skipped_files
        .iter()
        .filter(|s| s.kind == SkippedFileKind::NonUtf8Source || s.has_bidi_or_tag_bytes)
        .count();
    let sarif_ingest_passed = imported_sarif_eval.as_ref().map(|e| e.passed);
    let gate1_passed = g1.passed && unsealed_build_mutations.is_empty();
    let gate2_passed = if let Some(ref delta) = cumulative_delta {
        delta.passed() && failed_probes == 0 && blocking_skipped_files == 0
    } else {
        unguarded_t0 == 0
            && g2.clone_analysis.drift_findings.is_empty()
            && g2.manifest.opaque_escapes.is_empty()
            && failed_probes == 0
            && blocking_skipped_files == 0
    };
    let passed = gate1_passed && gate2_passed && sarif_ingest_passed.unwrap_or(true);
    let elapsed_ms = start.elapsed().as_millis();

    let sarif_log = if out_fmt == OutputFormat::Sarif || args.sarif.is_some() {
        let imported_pair = match (&imported_sarif, &imported_sarif_eval) {
            (Some(r), Some(e)) => Some((r, e)),
            _ => None,
        };
        Some(verify_to_sarif(
            &g1,
            &unsealed_build_mutations,
            &g2.manifest_digest,
            &g2.manifest,
            &g2.graph.barriers,
            &g2.clone_analysis.drift_findings,
            &probe_reports,
            &g2.graph.skipped_files,
            cumulative_delta.as_ref(),
            imported_pair,
            cfg.sarif.include_passing_probes,
        ))
    } else {
        None
    };
    if let (Some(ref path), Some(ref log)) = (&args.sarif, &sarif_log) {
        write_sarif_file(path, log)?;
    }

    if let Some(ref html_path) = args.html_out {
        let repo_str = args.path.display().to_string();
        let html_ctx = HtmlReportContext {
            repo_path: &repo_str,
            commit_sha: &sha,
            passed,
            gate1: Some(&g1),
            unsealed_build_mutations: &unsealed_build_mutations,
            gate2_passed,
            manifest_digest: &g2.manifest_digest,
            manifest: &g2.manifest,
            clone_drift: &g2.clone_analysis.drift_findings,
            barrier_probes: &probe_reports,
            skipped_files: &g2.graph.skipped_files,
            cumulative_delta: cumulative_delta.as_ref(),
            imported_sarif: imported_sarif.as_ref(),
            imported_sarif_eval: imported_sarif_eval.as_ref(),
            eu_cra: None,
            sbom_ref: sbom_ref.as_deref(),
            elapsed_ms,
        };
        let html_body = render_build_trust_html(&html_ctx);
        write_html_file(html_path, &html_body)?;
    }

    let markdown_body = if out_fmt == OutputFormat::Markdown || args.markdown_out.is_some() {
        let repo_str = args.path.display().to_string();
        let md_ctx = PrMarkdownContext {
            repo_path: &repo_str,
            commit_sha: &sha,
            diff_base: diff_base_label.as_deref(),
            changed_files: &changed_files,
            passed,
            gate1: Some(&g1),
            gate1_build_mutations: &unsealed_build_mutations,
            gate2_passed,
            manifest_digest: &g2.manifest_digest,
            manifest: &g2.manifest,
            barriers_detail: &g2.graph.barriers,
            clone_drift: &g2.clone_analysis.drift_findings,
            barrier_probes: &probe_reports,
            cumulative_delta: cumulative_delta.as_ref(),
            sbom_ref: sbom_ref.as_deref(),
            elapsed_ms,
        };
        Some(render_pr_markdown(&md_ctx))
    } else {
        None
    };
    if let (Some(ref path), Some(ref body)) = (&args.markdown_out, &markdown_body) {
        write_markdown_file(path, body)?;
    }

    let out = VerifySummaryJson {
        repo_path: args.path.display().to_string(),
        commit_sha: sha,
        diff_base: diff_base_label,
        diff_base_sha,
        changed_files,
        unsealed_build_mutations,
        passed,
        gate1_passed,
        gate1_findings: g1.findings.len(),
        gate2_passed,
        gate2_unguarded_tier0: unguarded_t0,
        gate2_clone_drift: g2.clone_analysis.drift_findings.len(),
        gate2_failed_barrier_probes: failed_probes,
        gate2_skipped_files: g2.graph.skipped_files.len(),
        gate2_manifest_digest: g2.manifest_digest,
        sarif_ingest_passed,
        imported_sarif,
        imported_sarif_eval,
        sbom_ref,
        sbom_digest,
        html_out: args.html_out.as_ref().map(|p| p.display().to_string()),
        cache_stats,
        cumulative_delta,
        commit_attributions,
        skipped_files: g2.graph.skipped_files,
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
        OutputFormat::Markdown => {
            if let Some(ref body) = markdown_body {
                print!("{body}");
            }
        }
        OutputFormat::Human => {
            theme::print_banner(
                "UNIFIED DETERMINISTIC VERIFICATION (GATES 1 + 2)",
                "Hermetic Cleanroom + Cumulative N-PR Security-Boundary Ledger + 6-Principal Probes",
            );
            theme::print_kv("Repository", &theme::white_bold(&out.repo_path));
            if let Some(ref diff_lbl) = out.diff_base {
                theme::print_kv(
                    "Diff Base",
                    &theme::amber_bold(&format!(
                        "{diff_lbl} ({} changed file(s))",
                        out.changed_files.len()
                    )),
                );
            }
            theme::print_kv(
                "Gate 1 · Cleanroom",
                &if out.gate1_passed {
                    theme::emerald_bold(&format!("PASS ({} findings)", out.gate1_findings))
                } else {
                    theme::crimson_bold(&format!(
                        "FAIL ({} findings · {} unsealed build mutations)",
                        out.gate1_findings,
                        out.unsealed_build_mutations.len()
                    ))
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
            if let Some(ref sr) = out.sbom_ref {
                theme::print_kv("CycloneDX SBOM", &theme::steel_blue(sr));
            }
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

fn validate_git_ref_arg(raw: &str) -> Result<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--diff-base must not be empty");
    }
    if trimmed.starts_with('-') {
        bail!("--diff-base `{trimmed}` must not start with `-` (flag injection rejected)");
    }
    if trimmed.contains("..") {
        bail!("--diff-base `{trimmed}` must be a single Git ref, not a range");
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || b == b'\\')
    {
        bail!("--diff-base `{trimmed}` contains invalid whitespace or control characters");
    }
    Ok(trimmed)
}

fn is_shallow_git_repo(repo: &Path) -> bool {
    if repo.join(".git/shallow").exists() {
        return true;
    }
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .is_some_and(|s| s.trim() == "true")
}

fn resolve_diff_base_and_changed_files(
    repo: &Path,
    diff_base_ref: &str,
    include_worktree: bool,
) -> Result<(String, Vec<String>)> {
    let clean_ref = validate_git_ref_arg(diff_base_ref)?;
    let rev_spec = format!("{clean_ref}^{{commit}}");
    let rev_out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--verify", "--end-of-options", &rev_spec])
        .output()
        .with_context(|| format!("failed to invoke `git rev-parse` in `{}`", repo.display()))?;
    if !rev_out.status.success() {
        let stderr = String::from_utf8_lossy(&rev_out.stderr).trim().to_string();
        if is_shallow_git_repo(repo) {
            bail!(
                "failed to resolve --diff-base `{clean_ref}` in shallow clone (.git/shallow detected); \
                 configure actions/checkout with `fetch-depth: 0` or supply an explicit `--anchor <sbm.json>` (git: {stderr})"
            );
        }
        bail!(
            "failed to resolve --diff-base `{clean_ref}` in `{}`: {stderr}",
            repo.display()
        );
    }
    let base_sha = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();

    let mut changed: BTreeSet<String> = BTreeSet::new();
    let range = format!("{base_sha}..HEAD");
    let diff_out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["diff", "--name-only", "-z", &range, "--"])
        .output()
        .with_context(|| format!("failed to invoke `git diff` in `{}`", repo.display()))?;
    if !diff_out.status.success() {
        bail!(
            "git diff `{range}` failed: {}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        );
    }
    for entry in diff_out.stdout.split(|&b| b == 0) {
        if !entry.is_empty() {
            changed.insert(String::from_utf8_lossy(entry).into_owned());
        }
    }

    if include_worktree {
        let st_out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["status", "--porcelain", "-z"])
            .output()
            .with_context(|| format!("failed to invoke `git status` in `{}`", repo.display()))?;
        if st_out.status.success() {
            let mut parts = st_out.stdout.split(|&b| b == 0);
            while let Some(rec) = parts.next() {
                if rec.len() >= 4 {
                    let xy = &rec[..2];
                    let path_str = String::from_utf8_lossy(&rec[3..]).into_owned();
                    if !path_str.is_empty() {
                        changed.insert(path_str);
                    }
                    // Porcelain v1 -z emits an extra NUL-terminated original path for renames/copies.
                    if xy.contains(&b'R') || xy.contains(&b'C') {
                        if let Some(orig) = parts.next() {
                            if !orig.is_empty() {
                                changed.insert(String::from_utf8_lossy(orig).into_owned());
                            }
                        }
                    }
                }
            }
        }
    }

    Ok((base_sha, changed.into_iter().collect()))
}

fn check_diff_build_control_mutations(
    repo: &Path,
    changed_files: &[String],
    extra_globs: &[String],
    repo_uri: &str,
    head_sha: &str,
    base_sha: &str,
) -> Result<Vec<String>> {
    if changed_files.is_empty() {
        return Ok(Vec::new());
    }
    let default_lock_path = repo.join(CONTEXT_LOCK_FILENAME);
    let mut globs: Vec<String> = if fs::symlink_metadata(&default_lock_path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        match load_context_lock(&default_lock_path) {
            Ok(lock) => lock.build_control_files.globs,
            Err(_) => DEFAULT_BUILD_CONTROL_GLOBS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    } else {
        DEFAULT_BUILD_CONTROL_GLOBS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    };
    for g in extra_globs {
        if !globs.iter().any(|x| x == g) {
            globs.push(g.clone());
        }
    }

    let empty_resolver = StaticKeyResolver::new();
    match verify_build_file_mutations(
        changed_files,
        &globs,
        repo_uri,
        head_sha,
        Some(base_sha),
        None,
        &empty_resolver,
        &VerifyOptions::default(),
        None,
    ) {
        Ok(_) => Ok(Vec::new()),
        Err(CleanroomError::BuildFileMutationUnsealed { changed_files, .. }) => Ok(changed_files),
        Err(err) => Err(err).context("build-control mutation check failed"),
    }
}
