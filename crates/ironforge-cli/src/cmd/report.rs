//! `ironforge report` - Self-contained Dark/Light HTML+SVG Build-Trust & SBM Report generator.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context as _, Result};
use clap::Args;
use ironforge_cleanroom::{load_pkggate_metadata_file, run_doctor, DoctorOptions, PkgGateOptions};
use ironforge_ledger::{
    probe_all_extracted_barriers, reevaluate_with_compromised_barriers, scan_repository_cached,
    SkippedFileKind,
};
use ironforge_protocol::{
    evaluate_eu_cra_compliance, verify_bundle_dsse, DsseEnvelope, SarifIngestPolicy,
    StaticDsseKeyResolver,
};
use serde::Serialize;

use crate::cmd::import_sarif::load_and_merge_sarif_files;
use crate::cmd::sbom::build_repo_cyclonedx_sbom;
use crate::config::load_ironforge_config;
use crate::html::{render_build_trust_html, write_html_file, HtmlReportContext};
use crate::keys;
use crate::theme;

/// CLI arguments for `ironforge report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Repository path to inspect (defaults to `.`).
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Output path for the self-contained Dark/Light HTML+SVG Build-Trust & SBM Report.
    #[arg(long)]
    pub html: PathBuf,

    /// Optional explicit path to `ironforge.toml` declarative configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Fail on `MEDIUM` Gate 1 findings (including missing PkgGate metadata) and non-UTF-8 source files.
    #[arg(long)]
    pub strict: bool,

    /// Disable the incremental BLAKE3 extraction & scan cache.
    #[arg(long)]
    pub no_cache: bool,

    /// Optional external `SBM/v1` manifest JSON file(s) folded into Gate 2 Datalog.
    #[arg(long = "extra-sbm")]
    pub extra_sbms: Vec<PathBuf>,

    /// Optional external OASIS SARIF 2.1.0 report(s) (`SHEARWALL`/`METAMORPH`/`BORESIGHT`/Semgrep/CodeQL).
    #[arg(long = "import-sarif", alias = "sarif-in")]
    pub import_sarif: Vec<PathBuf>,

    /// Optional signed DSSE `BuildTrustBundle/v1` JSON to verify and include EU CRA 2027 Annex I checks.
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// Plane-B Ed25519 verifying key (64-char hex, hex file, or keyset JSON) verifying `--bundle`.
    #[arg(long)]
    pub pubkey: Option<String>,
}

#[derive(Debug, Serialize)]
struct ReportOutputJson {
    repo_path: String,
    commit_sha: String,
    html_out: String,
    html_bytes: usize,
    passed: bool,
    gate1_passed: bool,
    gate2_passed: bool,
    sarif_passed: bool,
    skipped_files: usize,
    eu_cra_ce_marking_ready: Option<bool>,
    elapsed_ms: u128,
}

/// Executes `ironforge report --html <PATH>` and returns `0` when all gates pass, `1` when blocked.
pub fn run(args: &ReportArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let loaded_cfg = load_ironforge_config(&args.path, args.config.as_deref())?;
    let cfg = &loaded_cfg.config;
    let strict_mode = args.strict || (loaded_cfg.source_path.is_some() && cfg.cleanroom.strict);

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
        strict: strict_mode,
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

    let sha = keys::resolve_commit_sha(&args.path, None);
    let mut extra_sbms = keys::load_extra_sbm_manifests(&args.extra_sbms)?;
    if let Some(ref sarif_rep) = imported_sarif {
        let sarif_sbm = sarif_rep.to_external_sbm(&sha, &sarif_policy);
        if !sarif_sbm.unguarded_flows.is_empty() {
            extra_sbms.push(sarif_sbm);
        }
    }

    let mut scan_opts = loaded_cfg.to_ledger_scan_options(Vec::new());
    scan_opts.extra_sbms = extra_sbms;
    if !args.no_cache {
        scan_opts.extract.cache_dir = Some(args.path.join(".ironforge/cache"));
    }

    let (mut g2, _stats) = scan_repository_cached(&args.path, &sha, &scan_opts)
        .with_context(|| format!("Gate 2 scan failed on `{}`", args.path.display()))?;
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
            .context("Gate 2 incremental re-evaluation failed")?;
    }

    // Optional DSSE BuildTrustBundle/v1 verification for EU CRA 2027 section.
    let eu_cra = if let Some(ref bundle_path) = args.bundle {
        let pubkey_spec = args.pubkey.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "`--bundle` requires `--pubkey <hex|path|keyset>` for DSSE verification"
            )
        })?;
        let raw = keys::read_regular_file_to_string_no_symlink_bounded(
            bundle_path,
            "DSSE BuildTrustBundle/v1",
        )?;
        let env: DsseEnvelope = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse DSSE bundle `{}`", bundle_path.display()))?;
        let pk = keys::load_verifying_key(pubkey_spec)?;
        let mut resolver = StaticDsseKeyResolver::new();
        resolver.insert_verifying_key(pk);
        let verified = verify_bundle_dsse(&env, &resolver)
            .context("DSSE BuildTrustBundle/v1 signature verification failed")?;
        Some(evaluate_eu_cra_compliance(&verified.statement)?)
    } else {
        None
    };

    let sbom_ref = build_repo_cyclonedx_sbom(&args.path, None, None, None, true, true)
        .ok()
        .map(|b| b.sbom_ref);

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
    let blocking_skipped = g2
        .graph
        .skipped_files
        .iter()
        .filter(|s| s.kind == SkippedFileKind::NonUtf8Source || s.has_bidi_or_tag_bytes)
        .count();

    let gate1_passed = g1.passed;
    let gate2_passed = unguarded_t0 == 0
        && g2.clone_analysis.drift_findings.is_empty()
        && g2.manifest.opaque_escapes.is_empty()
        && failed_probes == 0
        && blocking_skipped == 0;
    let sarif_passed = imported_sarif_eval.as_ref().is_none_or(|e| e.passed);
    let passed = gate1_passed && gate2_passed && sarif_passed;
    let elapsed_ms = start.elapsed().as_millis();

    let repo_label = args.path.display().to_string();
    let html_ctx = HtmlReportContext {
        repo_path: &repo_label,
        commit_sha: &sha,
        passed,
        gate1: Some(&g1),
        unsealed_build_mutations: &[],
        gate2_passed,
        manifest_digest: &g2.manifest_digest,
        manifest: &g2.manifest,
        clone_drift: &g2.clone_analysis.drift_findings,
        barrier_probes: &probe_reports,
        skipped_files: &g2.graph.skipped_files,
        cumulative_delta: None,
        imported_sarif: imported_sarif.as_ref(),
        imported_sarif_eval: imported_sarif_eval.as_ref(),
        eu_cra: eu_cra.as_ref(),
        sbom_ref: sbom_ref.as_deref(),
        elapsed_ms,
    };

    let html_body = render_build_trust_html(&html_ctx);
    if args.html.as_os_str().is_empty() {
        bail!("--html output path must not be empty");
    }
    write_html_file(&args.html, &html_body)?;

    let out = ReportOutputJson {
        repo_path: repo_label,
        commit_sha: sha,
        html_out: args.html.display().to_string(),
        html_bytes: html_body.len(),
        passed,
        gate1_passed,
        gate2_passed,
        sarif_passed,
        skipped_files: g2.graph.skipped_files.len(),
        eu_cra_ce_marking_ready: eu_cra.map(|c| c.ce_marking_ready),
        elapsed_ms,
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(i32::from(!out.passed));
    }

    theme::print_banner(
        "BUILD-TRUST & SBM HTML REPORT GENERATED",
        "Zero-JS, Zero-CDN Dark/Light HTML5 + Inline SVG Security-Boundary Dossier",
    );
    theme::print_kv("Repository", &theme::white_bold(&out.repo_path));
    theme::print_kv("HTML Written", &theme::emerald_bold(&out.html_out));
    theme::print_kv(
        "Report Size",
        &theme::steel(&format!("{} bytes", out.html_bytes)),
    );
    theme::print_kv(
        "Verdict",
        &if out.passed {
            theme::badge_pass("VERIFIED")
        } else {
            theme::badge_fail("BLOCKED")
        },
    );
    theme::print_kv("Elapsed", &theme::steel(&format!("{} ms", out.elapsed_ms)));
    Ok(i32::from(!out.passed))
}
