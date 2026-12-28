//! `ironforge cra-report` - CycloneDX-1.6 SBOM + SPDX-3.0-AI AIBOM + EU CRA 2027 Annex I Report.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context as _, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use clap::Args;
use ironforge_protocol::{
    evaluate_eu_cra_compliance, verify_bundle_dsse, BuildTrustBundleStatement, CycloneDx16Sbom,
    DsseEnvelope, EuCraComplianceReport, Spdx30AiBom, StaticDsseKeyResolver,
    CONTINUOUS_BOUNDARY_DELTA_MONOTONIC,
};
use serde::Serialize;

use crate::cmd::bundle::assemble_bundle_from_repo;
use crate::keys;
use crate::theme;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// CLI arguments for `ironforge cra-report`.
#[derive(Debug, Args)]
pub struct CraReportArgs {
    /// Repository root to generate CycloneDX 1.6 SBOM & SPDX 3.0 AI-BOM from.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,

    /// Optional signed DSSE `BuildTrustBundle/v1` (or raw statement JSON) to evaluate against EU CRA Annex I.
    #[arg(long)]
    pub bundle: Option<PathBuf>,

    /// Plane-B Ed25519 verifying key (64-char hex, hex file, or keyset JSON) to strictly verify
    /// a DSSE `--bundle` envelope before trusting its EU CRA compliance claims.
    #[arg(long)]
    pub pubkey: Option<String>,

    /// Explicitly opt into inspecting an unverified DSSE/statement bundle without cryptographic
    /// signature verification (for offline debugging only).
    #[arg(long)]
    pub allow_unverified_bundle: bool,

    /// Optional output directory where `sbom.cyclonedx-1.6.json`, `aibom.spdx-3.0-ai.json`, and
    /// `eu-cra-2027-report.json` will be written.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Optional external OASIS SARIF 2.1.0 report(s) (`SHEARWALL`/`METAMORPH`/`BORESIGHT`/Semgrep/CodeQL)
    /// folded into the EU CRA compliance dossier.
    #[arg(long = "import-sarif", alias = "sarif-in")]
    pub import_sarif: Vec<PathBuf>,

    /// Optional output path for a self-contained Dark/Light HTML+SVG EU CRA 2027 dossier.
    #[arg(long)]
    pub html_out: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct CraReportJson {
    repo_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_path: Option<String>,
    bundle_signature_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    out_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    html_out: Option<String>,
    sbom_ref: String,
    aibom_ref: String,
    sbom_components: usize,
    aibom_ai_packages: usize,
    aibom_mcp_tools: usize,
    ce_marking_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_sarif: Option<ironforge_protocol::IngestedSarifReport>,
    elapsed_ms: u128,
    eu_cra_report: EuCraComplianceReport,
    sbom: CycloneDx16Sbom,
    aibom: Spdx30AiBom,
}

/// Executes `ironforge cra-report` and returns exit code (`0` on report emitted).
pub fn run(args: &CraReportArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let repo_name = args
        .repo
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != ".")
        .unwrap_or("service");
    let subject_uri = format!(
        "oci://registry.local/{repo_name}:v{}",
        env!("CARGO_PKG_VERSION")
    );

    let assembled = assemble_bundle_from_repo(
        &args.repo,
        &subject_uri,
        EMPTY_SHA256,
        None,
        None,
        None,
        &[],
        &[],
        concat!(
            "https://github.com/xonoxitron/ironforge/plane-b-runner@v",
            env!("CARGO_PKG_VERSION")
        ),
        None,
        false,
        &[],
        CONTINUOUS_BOUNDARY_DELTA_MONOTONIC,
        None,
        None,
        false,
        &[],
    )?;

    let imported_sarif = crate::cmd::import_sarif::load_and_merge_sarif_files(&args.import_sarif)?;
    let imported_sarif_eval = imported_sarif
        .as_ref()
        .map(|r| r.evaluate_policy(&ironforge_protocol::SarifIngestPolicy::default()));

    let (eu_cra_report, bundle_signature_verified) = if let Some(ref bundle_path) = args.bundle {
        let (statement, sig_verified) = load_statement_from_file(
            bundle_path,
            args.pubkey.as_deref(),
            args.allow_unverified_bundle,
        )?;
        (evaluate_eu_cra_compliance(&statement)?, sig_verified)
    } else {
        (assembled.eu_cra_report, false)
    };

    let sbom_ref = assembled.sbom.sbom_ref()?;
    let aibom_ref = assembled.aibom.aibom_ref()?;

    if let Some(ref out_dir) = args.out {
        fs::create_dir_all(out_dir).with_context(|| {
            format!("failed to create output directory `{}`", out_dir.display())
        })?;
        fs::write(
            out_dir.join("sbom.cyclonedx-1.6.json"),
            format!("{}\n", serde_json::to_string_pretty(&assembled.sbom)?),
        )?;
        fs::write(
            out_dir.join("aibom.spdx-3.0-ai.json"),
            format!("{}\n", serde_json::to_string_pretty(&assembled.aibom)?),
        )?;
        fs::write(
            out_dir.join("eu-cra-2027-report.json"),
            format!("{}\n", serde_json::to_string_pretty(&eu_cra_report)?),
        )?;
    }

    let elapsed_ms = start.elapsed().as_millis();

    if let Some(ref html_path) = args.html_out {
        let sha = keys::resolve_commit_sha(&args.repo, None);
        let empty_sbm = ironforge_protocol::SbmManifestV1::new(&sha);
        let sbm_digest = empty_sbm.compute_digest()?;
        let repo_label = args.repo.display().to_string();
        let html_ctx = crate::html::HtmlReportContext {
            repo_path: &repo_label,
            commit_sha: &sha,
            passed: eu_cra_report.ce_marking_ready
                && imported_sarif_eval.as_ref().is_none_or(|e| e.passed),
            gate1: None,
            unsealed_build_mutations: &[],
            gate2_passed: true,
            manifest_digest: &sbm_digest,
            manifest: &empty_sbm,
            clone_drift: &[],
            barrier_probes: &[],
            skipped_files: &[],
            cumulative_delta: None,
            imported_sarif: imported_sarif.as_ref(),
            imported_sarif_eval: imported_sarif_eval.as_ref(),
            eu_cra: Some(&eu_cra_report),
            sbom_ref: Some(&sbom_ref),
            elapsed_ms,
        };
        let html_body = crate::html::render_build_trust_html(&html_ctx);
        crate::html::write_html_file(html_path, &html_body)?;
    }

    let out_json = CraReportJson {
        repo_path: args.repo.display().to_string(),
        bundle_path: args.bundle.as_ref().map(|p| p.display().to_string()),
        bundle_signature_verified,
        out_dir: args.out.as_ref().map(|p| p.display().to_string()),
        html_out: args.html_out.as_ref().map(|p| p.display().to_string()),
        sbom_ref,
        aibom_ref,
        sbom_components: assembled.sbom.components.len(),
        aibom_ai_packages: assembled.aibom.ai_packages.len(),
        aibom_mcp_tools: assembled.aibom.mcp_tools.len(),
        ce_marking_ready: eu_cra_report.ce_marking_ready,
        imported_sarif,
        elapsed_ms,
        eu_cra_report,
        sbom: assembled.sbom,
        aibom: assembled.aibom,
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&out_json)?);
        return Ok(0);
    }

    render_human(&out_json);
    Ok(0)
}

fn load_statement_from_file(
    path: &Path,
    pubkey: Option<&str>,
    allow_unverified: bool,
) -> Result<(BuildTrustBundleStatement, bool)> {
    let raw = keys::read_to_string_bounded(path)
        .with_context(|| format!("failed to read bundle `{}`", path.display()))?;
    if let Ok(env) = serde_json::from_str::<DsseEnvelope>(&raw) {
        if let Some(pk_spec) = pubkey {
            let pk_bytes = keys::load_verifying_key(pk_spec)?;
            let mut resolver = StaticDsseKeyResolver::new();
            resolver.insert_verifying_key(pk_bytes);
            let verified = verify_bundle_dsse(&env, &resolver)
                .context("DSSE BuildTrustBundle/v1 signature verification failed")?;
            return Ok((verified.statement, true));
        }
        if !allow_unverified {
            bail!(
                "refusing to trust unverified DSSE envelope `{}`: supply `--pubkey <hex|path|keyset>` (or `--allow-unverified-bundle` for offline debugging)",
                path.display()
            );
        }
        let decoded = STANDARD
            .decode(env.payload.as_bytes())
            .context("failed to base64-decode DSSE envelope payload")?;
        let stmt: BuildTrustBundleStatement = serde_json::from_slice(&decoded)
            .context("failed to parse BuildTrustBundle/v1 statement inside DSSE payload")?;
        return Ok((stmt, false));
    }
    let stmt = serde_json::from_str::<BuildTrustBundleStatement>(&raw).with_context(|| {
        format!(
            "file `{}` is neither a DSSE envelope nor a BuildTrustBundle/v1 statement",
            path.display()
        )
    })?;
    if !allow_unverified {
        bail!(
            "unsigned BuildTrustBundle/v1 statement `{}` requires `--allow-unverified-bundle` to evaluate without a DSSE signature",
            path.display()
        );
    }
    Ok((stmt, false))
}

fn render_human(out: &CraReportJson) {
    theme::print_banner(
        "EU CRA 2027 · REGULATION (EU) 2024/2847 READINESS DOSSIER",
        "CycloneDX 1.6 SBOM · SPDX 3.0 AI-BOM · Annex I & Article 13 Deterministic Compliance",
    );

    let passed_count = out.eu_cra_report.checks.iter().filter(|c| c.passed).count();
    let total_count = out.eu_cra_report.checks.len();
    let badge = if out.ce_marking_ready {
        theme::badge_pass("CE-MARKING READY")
    } else {
        theme::badge_warn("ACTION REQUIRED")
    };

    theme::print_kv(
        "Regulation",
        &theme::molten_bold(&out.eu_cra_report.regulation),
    );
    theme::print_kv(
        "Subject",
        &theme::white_bold(&out.eu_cra_report.subject_name),
    );
    if out.bundle_path.is_some() {
        theme::print_kv(
            "Bundle Signature",
            &if out.bundle_signature_verified {
                theme::emerald_bold("DSSE ED25519 VERIFIED")
            } else {
                theme::amber_bold("UNVERIFIED (--allow-unverified-bundle)")
            },
        );
    }
    theme::print_kv(
        "Readiness",
        &format!(
            "{badge}  {}",
            theme::steel(&format!(
                "({passed_count}/{total_count} Annex I checks PASS · {} ms)",
                out.elapsed_ms
            ))
        ),
    );
    theme::print_kv("CycloneDX 1.6 SBOM", &theme::steel_blue(&out.sbom_ref));
    theme::print_kv("SPDX 3.0 AI-BOM", &theme::steel_blue(&out.aibom_ref));
    theme::print_kv(
        "Inventory",
        &theme::steel(&format!(
            "SBOM components: {} · AI model packages: {} · Pinned MCP tools: {}",
            out.sbom_components, out.aibom_ai_packages, out.aibom_mcp_tools
        )),
    );
    if let Some(ref dir) = out.out_dir {
        theme::print_kv(
            "Artifacts Written",
            &theme::emerald_bold(&format!(
                "{dir}/{{sbom.cyclonedx-1.6.json, aibom.spdx-3.0-ai.json, eu-cra-2027-report.json}}"
            )),
        );
    }

    println!();
    let rows: Vec<Vec<(String, String)>> = out
        .eu_cra_report
        .checks
        .iter()
        .map(|c| {
            let st_plain = if c.passed { "PASS" } else { "FAIL" };
            let st_col = if c.passed {
                theme::emerald_bold("PASS")
            } else {
                theme::crimson_bold("FAIL")
            };
            let req = theme::truncate_chars(&c.requirement, 46);
            let ev = theme::truncate_chars(&c.evidence, 40);
            vec![
                (st_plain.to_string(), st_col),
                (c.clause.clone(), theme::amber_bold(&c.clause)),
                (req.clone(), theme::white_bold(&req)),
                (ev.clone(), theme::steel(&ev)),
            ]
        })
        .collect();
    theme::print_table(
        &["STAT", "EU CRA CLAUSE", "STATUTORY REQUIREMENT", "EVIDENCE"],
        &rows,
    );
}
