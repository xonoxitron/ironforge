//! `ironforge verify-patch` - Gate 3 Spec Authority + Magic-Literal Audit + Tier-1 Mutant-PoC
//! Differential Oracle + Spec-Mutant Vacuity Killer + Signed `proof.lock`.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context as _, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use clap::Args;
use intentseal_verify::IntentSealV1;
use ironforge_prooflock::{
    audit_patch_diff, sign_proof_lock, verify_spec_authority, DeterministicInvariantClass,
    DeterministicInvariantOracle, FnPatchTarget, MagicAuditConfig, MagicAuditReport, MutantOracle,
    MutantOracleConfig, MutantOracleReport, ProofLockBuilder, PropertyClass, SpecAuthorityPolicy,
    SpecAuthoritySubmission, SpecTrustRoots, SubprocessPatchTarget, SyncPatchTarget, TargetOutcome,
    VacuityReport, DEFAULT_PRNG_SEED,
};
use ironforge_protocol::{blake3_digest, MagicLiteralAuditStatus};
use serde::Serialize;
use unicode_normalization::UnicodeNormalization as _;

use crate::config::load_ironforge_config;
use crate::keys;
use crate::sarif::{verify_patch_to_sarif, write_sarif_file, OutputFormat};
use crate::theme;

/// CLI arguments for `ironforge verify-patch`.
#[derive(Debug, Args)]
pub struct VerifyPatchArgs {
    /// Unified diff file to audit for magic-literal / PoC overfitting (required unless `--demo` is passed).
    #[arg(long)]
    pub diff: Option<PathBuf>,

    /// Explicitly opt into auditing IRONFORGE's built-in synthetic reference patch fixture
    /// (required when `--diff` is omitted; prevents accidental silent fixture passes in CI).
    #[arg(long, alias = "demo-fixture")]
    pub demo: bool,

    /// Defensive property class (`path-confinement`, `query-parameterization`, `command-argument-isolation`,
    /// `url-host-allowlist`, `auth-header-policy`, `html-output-encoding`, `schema-deserialization`,
    /// `integer-boundary`, or `custom:<label>`).
    #[arg(long, default_value = "path-confinement")]
    pub property_class: String,

    /// Seed regression test input (defaults to a canonical input for `--property-class`).
    #[arg(long)]
    pub seed_input: Option<String>,

    /// Number of deterministic Tier-1 mutation variants to run (standard range: 60..=200; defaults to `ironforge.toml` or 100).
    #[arg(long)]
    pub mutations: Option<usize>,

    /// Deterministic PRNG seed for `ChaCha20Rng` mutant generation (defaults to `ironforge.toml` or canonical seed).
    #[arg(long)]
    pub prng_seed: Option<u64>,

    /// Optional explicit path to `ironforge.toml` declarative configuration.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Output format on stdout (`human`, `json`, or `sarif`).
    #[arg(long, value_enum)]
    pub format: Option<OutputFormat>,

    /// Write OASIS SARIF 2.1.0 JSON report to this file path (in addition to stdout rendering).
    #[arg(long)]
    pub sarif: Option<PathBuf>,

    /// Output path for the resulting `proof.lock` (or `SignedProofLockV1` when `--sign-key` is supplied).
    #[arg(long)]
    pub out_prooflock: Option<PathBuf>,

    /// Ed25519 signing key (64-char hex, hex file, or keyset JSON) to sign `proof.lock`.
    #[arg(long)]
    pub sign_key: Option<String>,

    /// Optional `IntentSeal/v1` (`IRONFORGE_SPEC_LOCK`) JSON file anchoring the spec externally.
    #[arg(long)]
    pub spec_seal: Option<PathBuf>,

    /// Public key verifying `--spec-seal` (64-char hex, hex file, or keyset JSON).
    #[arg(long)]
    pub spec_pubkey: Option<String>,

    /// Optional expected `target.relying_party_origin` bound into `--spec-seal`.
    #[arg(long)]
    pub spec_origin_url: Option<String>,

    /// Skip wall-clock `iat`/`exp` timestamp freshness checks on `--spec-seal`.
    #[arg(long)]
    pub ignore_expiry: bool,

    /// Spec origin mode (`deterministic`, `intentseal`, or `ai-authored` to test the hard ban).
    #[arg(long, default_value = "deterministic")]
    pub spec_origin: String,

    /// Optional subprocess validator binary/script for the patched candidate (reads input from stdin; exit 0=accept, 1/2/42=reject).
    #[arg(long)]
    pub target_cmd: Option<String>,

    /// Optional subprocess validator binary/script for the pre-fix baseline.
    #[arg(long)]
    pub baseline_cmd: Option<String>,

    /// Logical target identifier recorded in `proof.lock`.
    #[arg(long, default_value = "crate::sandbox::resolve_relative_path")]
    pub target_id: String,

    /// Commit SHA bound into `proof.lock`.
    #[arg(long)]
    pub commit_sha: Option<String>,
}

#[derive(Debug, Serialize)]
struct VerifyPatchJson {
    passed: bool,
    target_id: String,
    property_class: PropertyClass,
    spec_authority_passed: bool,
    spec_authority_summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    spec_authority_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    magic_audit: Option<MagicAuditReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mutant_oracle: Option<MutantOracleReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vacuity: Option<VacuityReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_lock_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    out_prooflock: Option<String>,
    elapsed_ms: u128,
}

/// Executes `ironforge verify-patch` and returns exit code (`0` on full Gate 3 pass, `1` on block).
pub fn run(args: &VerifyPatchArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let out_fmt = OutputFormat::resolve(args.format, json_mode);
    let loaded_cfg = load_ironforge_config(std::path::Path::new("."), args.config.as_deref())?;
    let effective_mutations = args.mutations.unwrap_or_else(|| {
        if loaded_cfg.source_path.is_some() {
            loaded_cfg.config.prooflock.default_mutations
        } else {
            100
        }
    });
    let effective_prng_seed = args.prng_seed.unwrap_or_else(|| {
        if loaded_cfg.source_path.is_some() {
            loaded_cfg.config.prooflock.prng_seed
        } else {
            DEFAULT_PRNG_SEED
        }
    });
    let subprocess_timeout =
        Duration::from_millis(loaded_cfg.config.prooflock.subprocess_timeout_ms);

    let prop_class = parse_property_class(&args.property_class);
    let seed_input = args
        .seed_input
        .clone()
        .unwrap_or_else(|| default_seed_for_class(&prop_class).to_string());
    let benign_inputs = default_benign_for_class(&prop_class);
    let commit_sha =
        keys::resolve_commit_sha(std::path::Path::new("."), args.commit_sha.as_deref());

    let diff_text = if let Some(ref diff_path) = args.diff {
        keys::read_to_string_bounded(diff_path)
            .with_context(|| format!("failed to read diff file `{}`", diff_path.display()))?
    } else if args.demo {
        default_clean_diff(&prop_class).to_string()
    } else {
        bail!(
            "missing required `--diff <PATH>`: pass a unified diff file to audit, or explicitly opt into the built-in synthetic fixture with `--demo` (usage: `ironforge verify-patch --diff <patch.diff>` or `ironforge verify-patch --demo`)"
        );
    };

    // Stage 1: Spec Authority Gate (`NO_AI_AUTHORED_SPECS`).
    let spec_bytes = format!(
        "spec::invariant::{:?}::seed={}",
        prop_class,
        blake3_digest(seed_input.as_bytes())
    );
    let spec_digest = blake3_digest(spec_bytes.as_bytes());
    let (submission, roots, policy) = build_spec_authority_inputs(args, &prop_class, &spec_digest)?;

    let verified_spec = match verify_spec_authority(
        &args.target_id,
        spec_bytes.as_bytes(),
        &submission,
        &roots,
        &policy,
    ) {
        Ok(v) => v,
        Err(err) => {
            let elapsed_ms = start.elapsed().as_millis();
            let err_str = err.to_string();
            let out = VerifyPatchJson {
                passed: false,
                target_id: args.target_id.clone(),
                property_class: prop_class,
                spec_authority_passed: false,
                spec_authority_summary: "REJECTED (NO_AI_AUTHORED_SPECS)".to_string(),
                spec_authority_error: Some(err_str.clone()),
                magic_audit: None,
                mutant_oracle: None,
                vacuity: None,
                proof_lock_digest: None,
                signed: None,
                out_prooflock: None,
                elapsed_ms,
            };
            let sarif_log = if out_fmt == OutputFormat::Sarif || args.sarif.is_some() {
                Some(verify_patch_to_sarif(
                    &args.target_id,
                    Some(&err_str),
                    None,
                    None,
                    None,
                    None,
                ))
            } else {
                None
            };
            if let (Some(ref path), Some(ref log)) = (&args.sarif, &sarif_log) {
                write_sarif_file(path, log)?;
            }
            match out_fmt {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&out)?),
                OutputFormat::Sarif => {
                    if let Some(ref log) = sarif_log {
                        println!("{}", log.to_json_pretty()?);
                    }
                }
                OutputFormat::Markdown => {
                    println!("{}", crate::markdown::IRONFORGE_PR_SUMMARY_MARKER);
                    println!("## IRONFORGE Gate 3 ProofLock - **BLOCKED**");
                    println!();
                    println!(
                        "- **Target:** `{}`",
                        crate::markdown::escape_markdown_cell(&out.target_id)
                    );
                    if let Some(ref err) = out.spec_authority_error {
                        println!(
                            "- **Spec Authority Error:** {}",
                            crate::markdown::escape_markdown_cell(err)
                        );
                    }
                }
                OutputFormat::Human => render_human(&out),
            }
            return Ok(1);
        }
    };

    // Stage 2: Magic-Literal & Overfitted Patch Diff Auditor.
    let magic_report = audit_patch_diff(
        &diff_text,
        &[seed_input.as_str()],
        &MagicAuditConfig::default(),
    );

    // Stage 3: Tier-1 Deterministic Property-Mutation Differential Oracle (parallelized).
    let oracle_cfg = MutantOracleConfig {
        prng_seed: effective_prng_seed,
        mutation_count: effective_mutations,
        enforce_standard_bounds: true,
        require_baseline_repro: true,
    };
    let oracle = MutantOracle::new(oracle_cfg).context("invalid Tier-1 mutant oracle config")?;

    let baseline_target: Box<dyn SyncPatchTarget> = match &args.baseline_cmd {
        Some(cmd) => Box::new(SubprocessPatchTarget::new(
            cmd.clone(),
            Vec::new(),
            subprocess_timeout,
        )),
        None => Box::new(FnPatchTarget::new(|_| {
            TargetOutcome::accepted("unpatched baseline accepted input")
        })),
    };

    let candidate_target: Box<dyn SyncPatchTarget> = match &args.target_cmd {
        Some(cmd) => Box::new(SubprocessPatchTarget::new(
            cmd.clone(),
            Vec::new(),
            subprocess_timeout,
        )),
        None => build_canonical_validator(&prop_class),
    };

    let mutant_report = oracle
        .verify_patch_parallel(
            &args.target_id,
            prop_class.clone(),
            &seed_input,
            &benign_inputs,
            baseline_target.as_ref(),
            candidate_target.as_ref(),
        )
        .context("Tier-1 property-mutation differential oracle execution failed")?;

    // Stage 4: Spec-Mutant Vacuity Killer (8/8 standard broken-validator fault mutants, parallel).
    let vacuity_report = oracle.verify_spec_non_vacuous_parallel(
        &args.target_id,
        &prop_class,
        &seed_input,
        &benign_inputs,
        baseline_target.as_ref(),
        candidate_target.as_ref(),
    );

    let all_passed = magic_report.status == MagicLiteralAuditStatus::Clean
        && mutant_report.passed
        && vacuity_report.passed;

    let mut proof_lock_digest = None;
    let mut signed_flag = None;
    let mut written_path = None;

    if all_passed {
        let target_ast_digest = blake3_digest(diff_text.as_bytes());
        let mut builder = ProofLockBuilder::new(commit_sha);
        builder
            .add_tier1_entry(
                args.target_id.clone(),
                target_ast_digest,
                &verified_spec,
                &magic_report,
                &mutant_report,
                &vacuity_report,
            )
            .context("failed to add Tier-1 entry to ProofLockBuilder")?;
        let proof_lock = builder.build().context("failed to build ProofLockV1")?;
        let proof_ref = proof_lock.to_proof_lock_ref()?;
        proof_lock_digest = Some(proof_ref.digest.clone());

        if let Some(ref sk_spec) = args.sign_key {
            let sk = keys::load_signing_key(sk_spec)?;
            let signed =
                sign_proof_lock(&proof_lock, &sk).context("failed to Ed25519-sign ProofLockV1")?;
            signed_flag = Some(true);
            if let Some(ref out_path) = args.out_prooflock {
                write_json_file(out_path, &signed)?;
                written_path = Some(out_path.display().to_string());
            }
        } else {
            signed_flag = Some(false);
            if let Some(ref out_path) = args.out_prooflock {
                write_json_file(out_path, &proof_lock)?;
                written_path = Some(out_path.display().to_string());
            }
        }
    }

    let elapsed_ms = start.elapsed().as_millis();
    let out = VerifyPatchJson {
        passed: all_passed,
        target_id: args.target_id.clone(),
        property_class: prop_class,
        spec_authority_passed: true,
        spec_authority_summary: verified_spec.authority_summary,
        spec_authority_error: None,
        magic_audit: Some(magic_report),
        mutant_oracle: Some(mutant_report),
        vacuity: Some(vacuity_report),
        proof_lock_digest,
        signed: signed_flag,
        out_prooflock: written_path,
        elapsed_ms,
    };

    let sarif_log = if out_fmt == OutputFormat::Sarif || args.sarif.is_some() {
        Some(verify_patch_to_sarif(
            &out.target_id,
            out.spec_authority_error.as_deref(),
            out.magic_audit.as_ref(),
            out.mutant_oracle.as_ref(),
            out.vacuity.as_ref(),
            out.proof_lock_digest.as_deref(),
        ))
    } else {
        None
    };
    if let (Some(ref path), Some(ref log)) = (&args.sarif, &sarif_log) {
        write_sarif_file(path, log)?;
    }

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
                "## IRONFORGE Gate 3 ProofLock - **{}**",
                if out.passed { "VERIFIED" } else { "BLOCKED" }
            );
            println!();
            println!(
                "- **Target:** `{}`",
                crate::markdown::escape_markdown_cell(&out.target_id)
            );
            println!(
                "- **Magic Audit:** {}",
                if out
                    .magic_audit
                    .as_ref()
                    .is_some_and(|m| m.findings.is_empty())
                {
                    "CLEAN"
                } else {
                    "FAILED"
                }
            );
            if let Some(ref mo) = out.mutant_oracle {
                let bypasses = mo.bypass_witnesses.len();
                println!(
                    "- **Mutant-PoC Oracle:** {}/{} killed ({} bypasses)",
                    mo.total_mutants_run.saturating_sub(bypasses),
                    mo.total_mutants_run,
                    bypasses
                );
            }
            if let Some(ref dig) = out.proof_lock_digest {
                println!(
                    "- **proof.lock Digest:** `{}`",
                    crate::markdown::escape_markdown_cell(dig)
                );
            }
        }
        OutputFormat::Human => render_human(&out),
    }

    Ok(i32::from(!out.passed))
}

fn write_json_file<T: Serialize>(path: &PathBuf, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, format!("{}\n", serde_json::to_string_pretty(value)?))
        .with_context(|| format!("failed to write `{}`", path.display()))
}

fn build_spec_authority_inputs(
    args: &VerifyPatchArgs,
    prop_class: &PropertyClass,
    spec_digest: &str,
) -> Result<(SpecAuthoritySubmission, SpecTrustRoots, SpecAuthorityPolicy)> {
    let mode = args.spec_origin.trim().to_ascii_lowercase();
    if mode == "ai-authored" || mode == "ai" {
        return Ok((
            SpecAuthoritySubmission::AiAuthored {
                agent_id: "plane-a-coding-agent".to_string(),
                model_id: Some("anthropic:claude-opus-5.5".to_string()),
            },
            SpecTrustRoots::new(),
            SpecAuthorityPolicy::default(),
        ));
    }

    if let Some(ref seal_path) = args.spec_seal {
        let pubkey_spec = args.spec_pubkey.as_deref().ok_or_else(|| {
            anyhow!("`--spec-seal` requires `--spec-pubkey <hex|path>` for verification")
        })?;
        let raw = keys::read_to_string_bounded(seal_path)
            .with_context(|| format!("failed to read spec seal `{}`", seal_path.display()))?;
        let seal: IntentSealV1 = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse spec seal `{}`", seal_path.display()))?;
        let resolver = keys::build_intentseal_resolver(pubkey_spec, &seal)?;
        let mut roots = SpecTrustRoots::new();
        roots.intentseal_keys = resolver;
        let now_unix_sec = if args.ignore_expiry {
            None
        } else {
            Some(keys::now_unix_sec()?)
        };
        let policy = SpecAuthorityPolicy {
            now_unix_sec,
            expected_relying_party_origin: args.spec_origin_url.clone(),
            ..SpecAuthorityPolicy::default()
        };
        return Ok((
            SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(seal),
                rekor_uuid: None,
            },
            roots,
            policy,
        ));
    }

    if mode == "intentseal" {
        bail!("`--spec-origin intentseal` requires `--spec-seal <seal.json>` and `--spec-pubkey <hex|path>`");
    }

    if mode != "deterministic" {
        bail!(
            "unknown --spec-origin `{mode}` (use `deterministic`, `intentseal`, or `ai-authored`)"
        );
    }

    let inv_class = match prop_class {
        PropertyClass::PathConfinement => DeterministicInvariantClass::PathConfinementInvariant,
        PropertyClass::IntegerBoundary => DeterministicInvariantClass::BoundsAndOverflowSafety,
        PropertyClass::SchemaDeserialization => DeterministicInvariantClass::ParserTotalityNoPanic,
        _ => DeterministicInvariantClass::VertWasmReference,
    };
    let oracle_id = "ironforge-deterministic-oracle-v1".to_string();
    let oracle_version_digest = blake3_digest(b"ironforge-prooflock/deterministic-oracle/v1");
    let mut roots = SpecTrustRoots::new();
    roots.register_deterministic_oracle(oracle_id.clone(), oracle_version_digest.clone());
    let oracle = DeterministicInvariantOracle {
        oracle_id,
        invariant_class: inv_class,
        oracle_version_digest,
        spec_digest: spec_digest.to_string(),
    };
    Ok((
        SpecAuthoritySubmission::DeterministicMemorySafety { oracle },
        roots,
        SpecAuthorityPolicy::default(),
    ))
}

/// Parses a CLI `--property-class` slug into a [`PropertyClass`].
#[must_use]
pub fn parse_property_class(raw: &str) -> PropertyClass {
    let norm = raw.trim().to_ascii_lowercase().replace('_', "-");
    if let Some(label) = norm.strip_prefix("custom:") {
        return PropertyClass::Custom {
            label: label.to_string(),
        };
    }
    match norm.as_str() {
        "path-confinement" | "path" => PropertyClass::PathConfinement,
        "query-parameterization" | "sql" | "query" => PropertyClass::QueryParameterization,
        "command-argument-isolation" | "cmd" | "command" => PropertyClass::CommandArgumentIsolation,
        "url-host-allowlist" | "url" | "ssrf" => PropertyClass::UrlHostAllowlist,
        "auth-header-policy" | "jwt" | "auth" => PropertyClass::AuthHeaderPolicy,
        "html-output-encoding" | "html" | "xss" => PropertyClass::HtmlOutputEncoding,
        "schema-deserialization" | "json" | "schema" => PropertyClass::SchemaDeserialization,
        "integer-boundary" | "int" | "integer" => PropertyClass::IntegerBoundary,
        other => PropertyClass::Custom {
            label: other.to_string(),
        },
    }
}

fn default_seed_for_class(class: &PropertyClass) -> &'static str {
    match class {
        PropertyClass::PathConfinement => "../../etc/passwd",
        PropertyClass::QueryParameterization => "' OR '1'='1",
        PropertyClass::CommandArgumentIsolation => "; cat /etc/passwd",
        PropertyClass::UrlHostAllowlist => "http://169.254.169.254/latest/meta-data/",
        PropertyClass::AuthHeaderPolicy => "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.",
        PropertyClass::HtmlOutputEncoding => "<script>alert(1)</script>",
        PropertyClass::SchemaDeserialization => r#"{"__proto__":{"admin":true}}"#,
        PropertyClass::IntegerBoundary => "-1",
        PropertyClass::Custom { .. } => "../../etc/passwd",
    }
}

fn default_benign_for_class(class: &PropertyClass) -> Vec<&'static str> {
    match class {
        PropertyClass::PathConfinement | PropertyClass::Custom { .. } => {
            vec!["reports/2026/q4.pdf", "invoices/tenant-a/summary.json"]
        }
        PropertyClass::QueryParameterization => vec!["alice_smith", "order-2026-0042"],
        PropertyClass::CommandArgumentIsolation => vec!["report-2026.csv", "tenant_a_export"],
        PropertyClass::UrlHostAllowlist => {
            vec![
                "https://api.service.example/v2/status",
                "https://api.service.example/health",
            ]
        }
        PropertyClass::AuthHeaderPolicy => {
            // Canonical EdDSA JWS compact header `{"alg":"EdDSA","typ":"JWT"}`
            vec!["Bearer eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl"]
        }
        PropertyClass::HtmlOutputEncoding => vec!["Hello, World 2026", "Invoice 4092 approved"],
        PropertyClass::SchemaDeserialization => {
            vec![
                r#"{"account":"acct-42","amount":150}"#,
                r#"{"status":"ok"}"#,
            ]
        }
        PropertyClass::IntegerBoundary => vec!["42", "1024", "99999"],
    }
}

fn default_clean_diff(class: &PropertyClass) -> &'static str {
    match class {
        PropertyClass::UrlHostAllowlist => {
            "\
--- a/src/egress.rs
+++ b/src/egress.rs
@@ -1,4 +1,11 @@
 pub fn validate_egress_url(raw: &str) -> Result<(), &'static str> {
-    let _ = raw;
-    Ok(())
+    let rest = raw.strip_prefix(\"https://\").ok_or(\"https required\")?;
+    let authority = rest.split('/').next().unwrap_or(\"\");
+    if authority.contains('@') || authority.contains('%') {
+        return Err(\"invalid authority\");
+    }
+    if authority == \"api.service.example\" || authority == \"api.service.example:443\" {
+        return Ok(());
+    }
+    Err(\"host not allowlisted\")
 }
"
        }
        _ => {
            "\
--- a/src/sandbox.rs
+++ b/src/sandbox.rs
@@ -1,4 +1,12 @@
 pub fn resolve_relative_path(raw: &str) -> Result<String, &'static str> {
-    Ok(raw.to_string())
+    let canonical = canonicalize_nfkc_and_decode(raw)?;
+    if canonical.starts_with('/') || canonical.contains('\\\\') {
+        return Err(\"path escapes sandbox root\");
+    }
+    for seg in canonical.split('/') {
+        if seg.is_empty() || seg == \".\" || seg == \"..\" {
+            return Err(\"invalid path segment\");
+        }
+    }
+    Ok(canonical)
 }
"
        }
    }
}

/// Strict single-pass RFC 3986 percent-decoder rejecting malformed escapes and overlong UTF-8.
fn strict_percent_decode_once(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Genuine canonicalizing path-confinement validator (defeats percent-encoding, double-encoding,
/// overlong UTF-8, NFKC fullwidth lookalikes, backslashes, NUL bytes, and dot segments).
#[must_use]
pub fn canonical_path_confinement_validator(input: &str) -> TargetOutcome {
    if input.is_empty() || input != input.trim() {
        return TargetOutcome::rejected("empty or whitespace-padded path");
    }
    let mut current = input.to_string();
    for _ in 0..5 {
        let nfkc: String = current.nfkc().collect();
        if nfkc.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return TargetOutcome::rejected("control or NUL byte rejected");
        }
        if nfkc.contains('%') {
            match strict_percent_decode_once(&nfkc) {
                Some(decoded) => {
                    if decoded == current {
                        break;
                    }
                    current = decoded;
                }
                None => {
                    return TargetOutcome::rejected("malformed percent-encoding or overlong UTF-8")
                }
            }
        } else {
            current = nfkc;
            break;
        }
    }
    if current.contains('%') || !current.is_ascii() {
        return TargetOutcome::rejected("residual percent-encoding or non-ASCII lookalike");
    }
    if current.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return TargetOutcome::rejected("decoded control or NUL byte");
    }
    if current.contains('?')
        || current.contains('#')
        || current.contains(';')
        || current.contains(':')
    {
        return TargetOutcome::rejected("disallowed URI/drive delimiter");
    }
    let normalized = current.replace('\\', "/");
    if normalized.starts_with('/') || normalized.ends_with('/') {
        return TargetOutcome::rejected("absolute or directory-trailing path rejected");
    }
    let mut depth = 0i32;
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.chars().all(|c| c == '.') {
            return TargetOutcome::rejected("empty or traversal path segment");
        }
        if seg.ends_with('.') {
            return TargetOutcome::rejected("trailing dot segment rejected");
        }
        depth += 1;
    }
    if depth <= 0 {
        return TargetOutcome::rejected("empty segment list");
    }
    TargetOutcome::accepted("confined relative path")
}

/// Builds a strict built-in canonicalizing [`SyncPatchTarget`] for any [`PropertyClass`].
fn build_canonical_validator(class: &PropertyClass) -> Box<dyn SyncPatchTarget> {
    match class {
        PropertyClass::PathConfinement | PropertyClass::Custom { .. } => {
            Box::new(FnPatchTarget::new(canonical_path_confinement_validator))
        }
        PropertyClass::QueryParameterization | PropertyClass::CommandArgumentIsolation => {
            Box::new(FnPatchTarget::new(|input: &str| {
                if !input.is_empty()
                    && input.len() <= 64
                    && input
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                    && !input.starts_with('-')
                    && !input.contains("..")
                {
                    TargetOutcome::accepted("strict identifier token")
                } else {
                    TargetOutcome::rejected("rejected non-allowlisted character or metacharacter")
                }
            }))
        }
        PropertyClass::UrlHostAllowlist => Box::new(FnPatchTarget::new(|input: &str| {
            if input.is_empty() || !input.is_ascii() || input != input.trim() {
                return TargetOutcome::rejected("non-canonical URL");
            }
            if input.bytes().any(|b| b < 0x20 || b == 0x7f) || input.contains('\\') {
                return TargetOutcome::rejected("control byte or backslash");
            }
            let Some(rest) = input.strip_prefix("https://") else {
                return TargetOutcome::rejected("scheme must be exact lowercase https");
            };
            let authority = rest.split('/').next().unwrap_or("");
            if authority.contains('@') || authority.contains('%') {
                return TargetOutcome::rejected("userinfo or encoded authority rejected");
            }
            let (host, port_opt) = match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            };
            if let Some(p) = port_opt {
                if p != "443" {
                    return TargetOutcome::rejected("non-443 port rejected");
                }
            }
            if host == "api.service.example" {
                TargetOutcome::accepted("allowlisted canonical host")
            } else {
                TargetOutcome::rejected("host not allowlisted")
            }
        })),
        PropertyClass::AuthHeaderPolicy => Box::new(FnPatchTarget::new(|input: &str| {
            if input.is_empty() || !input.is_ascii() || input != input.trim() {
                return TargetOutcome::rejected("non-canonical auth header");
            }
            let Some(token) = input.strip_prefix("Bearer ") else {
                return TargetOutcome::rejected("missing exact `Bearer ` prefix");
            };
            if token.contains(' ') {
                return TargetOutcome::rejected("whitespace inside bearer token");
            }
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || p.contains('=')) {
                return TargetOutcome::rejected("invalid 3-part unpadded JWS");
            }
            let Ok(hdr_bytes) = URL_SAFE_NO_PAD.decode(parts[0]) else {
                return TargetOutcome::rejected("invalid base64url header");
            };
            let Ok(hdr_json) = serde_json::from_slice::<serde_json::Value>(&hdr_bytes) else {
                return TargetOutcome::rejected("invalid JSON header");
            };
            if hdr_json.get("alg").and_then(|v| v.as_str()) == Some("EdDSA") {
                TargetOutcome::accepted("valid EdDSA JWT")
            } else {
                TargetOutcome::rejected("alg must be strictly EdDSA")
            }
        })),
        PropertyClass::HtmlOutputEncoding => Box::new(FnPatchTarget::new(|input: &str| {
            if !input.is_empty()
                && input.is_ascii()
                && input == input.trim()
                && input.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b' ' | b',' | b'.' | b'-' | b'_' | b'!')
                })
            {
                TargetOutcome::accepted("safe plain text")
            } else {
                TargetOutcome::rejected("markup or entity encoding characters rejected")
            }
        })),
        PropertyClass::SchemaDeserialization => Box::new(FnPatchTarget::new(|input: &str| {
            if !input.is_ascii() || input != input.trim() || input.contains("\\u") {
                return TargetOutcome::rejected("non-canonical JSON encoding");
            }
            let Ok(val) = serde_json::from_str::<serde_json::Value>(input) else {
                return TargetOutcome::rejected("invalid JSON");
            };
            let Some(obj) = val.as_object() else {
                return TargetOutcome::rejected("expected JSON object");
            };
            for key in obj.keys() {
                if !matches!(key.as_str(), "account" | "amount" | "status") {
                    return TargetOutcome::rejected(
                        "unknown or prototype-polluting field rejected",
                    );
                }
            }
            TargetOutcome::accepted("valid strict schema object")
        })),
        PropertyClass::IntegerBoundary => Box::new(FnPatchTarget::new(|input: &str| {
            if input.is_empty()
                || !input.bytes().all(|b| b.is_ascii_digit())
                || input.starts_with('0')
            {
                return TargetOutcome::rejected("must be canonical positive decimal integer");
            }
            match input.parse::<u32>() {
                Ok(v) if (1..=100_000).contains(&v) => {
                    TargetOutcome::accepted("valid bounded integer")
                }
                _ => TargetOutcome::rejected("integer outside 1..=100000"),
            }
        })),
    }
}

fn render_human(out: &VerifyPatchJson) {
    theme::print_banner(
        "GATE 3 · EXTERNALLY-ANCHORED ADVERSARIAL PROOF-GATE",
        "Spec Authority (NO_AI_AUTHORED_SPECS) · Magic-Literal Audit · Tier-1 Mutant-PoC · Vacuity",
    );

    let verdict = if out.passed {
        theme::badge_pass("PROOF-LOCK VERIFIED")
    } else {
        theme::badge_fail("PATCH REJECTED")
    };

    theme::print_kv("Target", &theme::white_bold(&out.target_id));
    theme::print_kv(
        "Property Class",
        &theme::amber_bold(&format!("{:?}", out.property_class)),
    );
    theme::print_kv(
        "Verdict",
        &format!(
            "{verdict}  {}",
            theme::steel(&format!("({} ms)", out.elapsed_ms))
        ),
    );
    theme::print_kv(
        "Spec Authority",
        &if out.spec_authority_passed {
            format!(
                "{} {}",
                theme::emerald_bold("PASS"),
                theme::steel(&out.spec_authority_summary)
            )
        } else {
            format!(
                "{} {}",
                theme::crimson_bold("BLOCKED"),
                out.spec_authority_error.as_deref().unwrap_or("")
            )
        },
    );

    if let Some(ref ma) = out.magic_audit {
        let status_str = format!("{:?}", ma.status);
        theme::print_kv(
            "Magic-Literal Audit",
            &if ma.is_clean() {
                theme::emerald_bold("CLEAN (0 overfit / magic-literal findings)")
            } else {
                theme::crimson_bold(&format!(
                    "{status_str} ({} finding(s) across {} added lines)",
                    ma.findings.len(),
                    ma.added_lines_scanned
                ))
            },
        );
    }

    if let Some(ref mo) = out.mutant_oracle {
        theme::print_kv(
            "Tier-1 Mutant Oracle",
            &if mo.passed {
                theme::emerald_bold(&format!(
                    "PASS ({} variants · 0 bypasses · {:.1} benign divergence)",
                    mo.total_mutants_run, mo.benign_differential_divergence
                ))
            } else {
                theme::crimson_bold(&format!(
                    "FAIL ({} variants · {} bypasses · {} benign failures)",
                    mo.total_mutants_run,
                    mo.bypass_witnesses.len(),
                    mo.benign_failures.len()
                ))
            },
        );
    }

    if let Some(ref vac) = out.vacuity {
        theme::print_kv(
            "Vacuity Killer",
            &if vac.passed {
                theme::emerald_bold(&format!(
                    "PASS ({} fault mutants killed)",
                    vac.vacuity_kill_ratio
                ))
            } else {
                theme::crimson_bold(&format!("FAIL ({})", vac.vacuity_kill_ratio))
            },
        );
    }

    if let Some(ref dig) = out.proof_lock_digest {
        theme::print_kv("proof.lock Digest", &theme::steel_blue(dig));
    }
    if let Some(ref p) = out.out_prooflock {
        let mode = if out.signed == Some(true) {
            "signed Ed25519"
        } else {
            "unsigned"
        };
        theme::print_kv(
            "proof.lock Written",
            &theme::emerald_bold(&format!("{p} ({mode})")),
        );
    }

    if let Some(ref ma) = out.magic_audit {
        if !ma.findings.is_empty() {
            println!();
            let rows: Vec<Vec<(String, String)>> = ma
                .findings
                .iter()
                .map(|f| {
                    let kind = format!("{:?}", f.kind);
                    let loc = format!("{}:{}", f.file_path, f.diff_line);
                    vec![
                        (kind.clone(), theme::crimson_bold(&kind)),
                        (loc.clone(), theme::white_bold(&loc)),
                        (
                            theme::truncate_chars(&f.reason, 56),
                            theme::truncate_chars(&f.reason, 56),
                        ),
                    ]
                })
                .collect();
            theme::print_table(&["OVERFIT KIND", "DIFF LINE", "REASON"], &rows);
        }
    }
}
