//! `ironforge bundle create|verify` - Signed `in-toto` DSSE v1.0 `BuildTrustBundle/v1` CLI.
//!
//! Emits bundles directly consumable by `CAPLOCK` and `BULKHEAD` in Phase 4 live interop.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{anyhow, bail, Context as _, Result};
use clap::{Args, Subcommand};
use ironforge_cleanroom::{
    audit_repo_packages, generate_context_lock, load_context_lock, scan_repo_rules,
    ContextLockOptions, PkgGateOptions, CONTEXT_LOCK_FILENAME,
};
use ironforge_ledger::{scan_repository, LedgerScanOptions};
use ironforge_prooflock::{
    verify_proof_lock, verify_signed_proof_lock, SignedProofLockV1, TrustedKeyStore,
};
use ironforge_protocol::{
    blake3_digest, blake3_merkle_root, build_eu_cra_dossier, compute_agent_checksum,
    compute_bundle_digest, compute_keyid, compute_mcp_root, evaluate_eu_cra_compliance,
    is_valid_lowercase_hex, sign_bundle_dsse, verify_bundle_dsse, BuildTrustBundlePredicate,
    BuildTrustBundleStatement, BulkheadHandoff, CaplockHandoff, CognitiveSlsa, CycloneDx16Sbom,
    DsseEnvelope, EuCraComplianceReport, ExpectedServiceEdge, KevSymbolEntry, ProofLockRef,
    ProofLockV1, SbmManifestV1, SharedDaemonProfile, Spdx30AiBom, Spdx30AiBomBuilder,
    StaticDsseKeyResolver, Subject, BUILD_TRUST_BUNDLE_PREDICATE_V1,
    CAISSON_DECLASSIFIER_URI_PREFIX, CONTINUOUS_BOUNDARY_DELTA_MONOTONIC, IN_TOTO_STATEMENT_V1,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::cmd::sbom::{build_cyclonedx_from_dependencies, write_sbom_file};
use crate::keys;
use crate::theme;

const DEFAULT_FALLBACK_MODEL_DIGEST: &str =
    "ironforge:plane-b-zero-llm@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// CLI arguments for `ironforge bundle`.
#[derive(Debug, Args)]
pub struct BundleArgs {
    /// Bundle operation (`create` or `verify`).
    #[command(subcommand)]
    pub command: BundleCommand,
}

/// `ironforge bundle` subcommands.
#[derive(Debug, Subcommand)]
pub enum BundleCommand {
    /// Build and Ed25519-sign an `in-toto` DSSE v1.0 `BuildTrustBundle/v1` envelope.
    Create(Box<BundleCreateArgs>),
    /// Strictly verify a DSSE `BuildTrustBundle/v1` envelope and print `bundle_digest`, `mcp_root`, and `agent_checksum`.
    Verify(BundleVerifyArgs),
}

/// Arguments for `ironforge bundle create`.
#[derive(Debug, Args)]
pub struct BundleCreateArgs {
    /// Repository root to attest.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,

    /// OCI image or artifact subject URI (e.g., `oci://registry.acme/payments-api:v4.12.0`).
    #[arg(long)]
    pub subject: String,

    /// Subject SHA-256 hex digest (64 lowercase hex chars; optional `sha256:` prefix accepted).
    #[arg(long)]
    pub subject_sha256: String,

    /// Plane-B Ed25519 signing key (64-char hex seed, hex file, or `ED25519_SINGLE` keyset JSON).
    #[arg(long)]
    pub sign_key: String,

    /// Optional explicit path to `context.lock` (defaults to `<repo>/context.lock` or auto-generated).
    #[arg(long)]
    pub context_lock: Option<PathBuf>,

    /// Optional explicit path to a Gate 2 `SBM/v1` manifest JSON (auto-scanned when omitted).
    #[arg(long)]
    pub sbm: Option<PathBuf>,

    /// Optional path to a Gate 3 `proof.lock` or `SignedProofLockV1` JSON file.
    #[arg(long)]
    pub proof_lock: Option<PathBuf>,

    /// Optional Ed25519 verifying key (64-char hex, hex file, or keyset JSON) for verifying a
    /// `SignedProofLockV1` passed via `--proof-lock` (defaults to `--sign-key`'s verifying key).
    #[arg(long)]
    pub proof_lock_pubkey: Option<String>,

    /// Output path for the signed DSSE v1.0 `BuildTrustBundle/v1` envelope JSON.
    #[arg(long, default_value = "build-trust-bundle.dsse.json")]
    pub out: PathBuf,

    /// Optional output path to write the exact CycloneDX 1.6 SBOM whose BLAKE3 digest is sealed
    /// in `predicate.eu_cra_2027_dossier.sbom_ref` / `sbom_digest`.
    #[arg(long)]
    pub sbom_out: Option<PathBuf>,

    /// Optional coding model digest(s) to record in `cognitive_slsa.allowed_model_digests`.
    #[arg(long = "model-digest")]
    pub model_digests: Vec<String>,

    /// Optional `IntentSeal/v1` transparency log reference(s) for `caplock_handoff.intentseal_refs`.
    #[arg(long = "intentseal-ref")]
    pub intentseal_refs: Vec<String>,

    /// Optional `CAISSON` C7 WASI declassifier pin(s) (`<ID=blake3:64-hex>`) inserted into
    /// `caplock_handoff.pinned_mcp_manifests` as `caisson://declassifier/<ID>`.
    #[arg(long = "caisson-declassifier")]
    pub caisson_declassifiers: Vec<String>,

    /// Optional path(s) to `CaissonDeclassifierManifest/v1` JSON file(s) whose `declassifier_id`
    /// and `wasm_blake3` are pinned into `caplock_handoff.pinned_mcp_manifests`.
    #[arg(long = "caisson-manifest")]
    pub caisson_manifests: Vec<PathBuf>,

    /// Optional Plane-B builder URI.
    #[arg(
        long,
        default_value = concat!(
            "https://github.com/xonoxitron/ironforge/plane-b-runner@v",
            env!("CARGO_PKG_VERSION")
        )
    )]
    pub builder_id: String,

    /// Optional external OASIS SARIF 2.1.0 report(s) (`SHEARWALL`/`METAMORPH`/`BORESIGHT`/Semgrep/CodeQL)
    /// enforced fail-closed prior to signing `BuildTrustBundle/v1`.
    #[arg(long = "import-sarif", alias = "sarif-in")]
    pub import_sarif: Vec<PathBuf>,

    /// Optional target process path recorded in `bulkhead_handoff.expected_service_edges`.
    #[arg(long)]
    pub proc: Option<String>,

    /// Mark workload as multi-tenant in `bulkhead_handoff.shared_daemon_profile`.
    #[arg(long)]
    pub multitenant: bool,

    /// Immutable connection pool URI(s) exempt from process-level min-cut in `BULKHEAD`.
    #[arg(long = "immutable-pool")]
    pub immutable_pools: Vec<String>,

    /// Continuous boundary delta status string (defaults to `MONOTONIC_ZERO_UNRATIFIED_EXPANSION`).
    #[arg(long, default_value = CONTINUOUS_BOUNDARY_DELTA_MONOTONIC)]
    pub delta_status: String,

    /// Optional Rekor transparency log UUID.
    #[arg(long)]
    pub rekor_uuid: Option<String>,
}

/// Arguments for `ironforge bundle verify`.
#[derive(Debug, Args)]
pub struct BundleVerifyArgs {
    /// Path to the signed DSSE `BuildTrustBundle/v1` envelope JSON file.
    pub bundle_path: PathBuf,

    /// Plane-B Ed25519 verifying key (64-char hex, hex file, or JSON keyset).
    #[arg(long)]
    pub pubkey: String,

    /// Optional coding model digest override for `agent_checksum` derivation (defaults to first allowlisted model).
    #[arg(long)]
    pub model: Option<String>,
}

/// Assembled bundle statement + accompanying EU CRA 2027 CycloneDX & SPDX artifacts.
pub struct AssembledBundleArtifacts {
    /// Complete canonical `BuildTrustBundle/v1` statement.
    pub statement: BuildTrustBundleStatement,
    /// Generated CycloneDX 1.6 SBOM.
    pub sbom: CycloneDx16Sbom,
    /// Generated SPDX 3.0 AI-BOM.
    pub aibom: Spdx30AiBom,
    /// Deterministic EU CRA 2027 Annex I compliance evaluation.
    pub eu_cra_report: EuCraComplianceReport,
}

#[derive(Debug, Serialize)]
struct BundleCreateJson {
    out_path: String,
    subject: String,
    keyid: String,
    verifying_key_hex: String,
    bundle_digest: String,
    mcp_root: String,
    agent_checksum: String,
    model_id_used: String,
    sbom_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sbom_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sbom_out: Option<String>,
    aibom_ref: String,
    eu_cra_ce_marking_ready: bool,
    elapsed_ms: u128,
    eu_cra_report: EuCraComplianceReport,
}

#[derive(Debug, Serialize)]
struct BundleVerifyJson {
    verified: bool,
    bundle_path: String,
    subject: String,
    bundle_digest: String,
    mcp_root: String,
    agent_checksum: String,
    model_id_used: String,
    verified_keyids: Vec<String>,
    pinned_mcp_count: usize,
    tier0_ebdp_sinks_count: usize,
    expected_service_edges_count: usize,
    eu_cra_ce_marking_ready: bool,
    elapsed_ms: u128,
    eu_cra_report: EuCraComplianceReport,
    statement: BuildTrustBundleStatement,
}

/// Dispatches `ironforge bundle create|verify`.
pub fn run(args: &BundleArgs, json_mode: bool) -> Result<i32> {
    match &args.command {
        BundleCommand::Create(a) => run_create(a, json_mode),
        BundleCommand::Verify(a) => run_verify(a, json_mode),
    }
}

/// Assembles a complete [`BuildTrustBundleStatement`], CycloneDX 1.6 SBOM, SPDX 3.0 AI-BOM,
/// and EU CRA compliance report from live Gate 1/2/3 inputs for `repo_path`.
#[allow(clippy::too_many_arguments)]
pub fn assemble_bundle_from_repo(
    repo_path: &Path,
    subject_name: &str,
    subject_sha256_raw: &str,
    context_lock_path: Option<&Path>,
    sbm_path: Option<&Path>,
    proof_lock_path: Option<&Path>,
    explicit_models: &[String],
    intentseal_refs: &[String],
    builder_id: &str,
    proc_override: Option<&str>,
    is_multitenant: bool,
    immutable_pools: &[String],
    delta_status: &str,
    rekor_uuid_override: Option<&str>,
    proof_lock_verifying_key: Option<[u8; 32]>,
    reject_tr39_violations: bool,
    caisson_declassifiers: &[(String, String)],
) -> Result<AssembledBundleArtifacts> {
    let clean_sha256 = normalize_sha256_hex(subject_sha256_raw)?;

    // 1. Load or generate `context.lock`.
    let default_lock_path = repo_path.join(CONTEXT_LOCK_FILENAME);
    let context_lock = if let Some(explicit_path) = context_lock_path {
        load_context_lock(explicit_path)
            .with_context(|| format!("failed to load context.lock `{}`", explicit_path.display()))?
    } else if fs::symlink_metadata(&default_lock_path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        load_context_lock(&default_lock_path).with_context(|| {
            format!(
                "failed to load context.lock `{}`",
                default_lock_path.display()
            )
        })?
    } else {
        let gen_opts = ContextLockOptions {
            reject_tr39_violations,
            ..ContextLockOptions::default()
        };
        generate_context_lock(repo_path, &gen_opts)
            .with_context(|| {
                format!(
                    "failed to derive cleanroom context.lock for `{}`",
                    repo_path.display()
                )
            })?
            .lock
    };

    // 2. Compute TR39 sanitized rules Merkle digest and PkgGate dependency lock digest.
    let tr39 = scan_repo_rules(repo_path, &[])
        .with_context(|| format!("TR39 scan failed on `{}`", repo_path.display()))?;
    if reject_tr39_violations && !tr39.clean {
        bail!(
            "TR39 hostile Unicode violations detected ({} finding(s)) - refusing to attest dirty rules",
            tr39.findings.len()
        );
    }
    let tr39_leaves: Vec<String> = tr39
        .file_results
        .iter()
        .map(|r| format!("{}:{}", r.file, r.sanitized_digest))
        .collect();
    let tr39_refs: Vec<&str> = tr39_leaves.iter().map(String::as_str).collect();
    let tr39_prompt_digest = blake3_merkle_root(&tr39_refs);

    let pkggate = audit_repo_packages(repo_path, &PkgGateOptions::default())
        .with_context(|| format!("PkgGate audit failed on `{}`", repo_path.display()))?;

    // 3. Load or scan Gate 2 `SBM/v1`.
    let commit_sha = keys::resolve_commit_sha(repo_path, None);
    let sbm: SbmManifestV1 = if let Some(sp) = sbm_path {
        let raw = keys::read_to_string_bounded(sp)
            .with_context(|| format!("failed to read SBM/v1 manifest `{}`", sp.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse SBM/v1 manifest `{}`", sp.display()))?
    } else {
        scan_repository(repo_path, &commit_sha, &LedgerScanOptions::default())
            .with_context(|| format!("Gate 2 SBM/v1 scan failed on `{}`", repo_path.display()))?
            .manifest
    };

    // 4. Optional Gate 3 `proof.lock` (strictly verifies Ed25519 signature on `SignedProofLockV1`!).
    let proof_lock_ref: Option<ProofLockRef> = if let Some(pp) = proof_lock_path {
        let raw = keys::read_to_string_bounded(pp)
            .with_context(|| format!("failed to read proof.lock `{}`", pp.display()))?;
        if let Ok(signed) = serde_json::from_str::<SignedProofLockV1>(&raw) {
            let pk = proof_lock_verifying_key.ok_or_else(|| {
                anyhow!(
                    "SignedProofLockV1 `{}` requires `--proof-lock-pubkey` (or `--sign-key`) for Ed25519 signature verification",
                    pp.display()
                )
            })?;
            let mut key_store = TrustedKeyStore::new();
            key_store.insert_verifying_key(pk);
            let verified = verify_signed_proof_lock(&signed, &key_store)
                .context("SignedProofLockV1 cryptographic Ed25519 verification failed")?;
            Some(verified.proof_lock_ref)
        } else {
            let unsigned: ProofLockV1 = serde_json::from_str(&raw)
                .with_context(|| format!("failed to parse proof.lock JSON `{}`", pp.display()))?;
            Some(verify_proof_lock(&unsigned).context("proof.lock failed verification")?)
        }
    } else {
        None
    };

    // 5. Build deterministic CycloneDX 1.6 SBOM + SPDX 3.0 AI-BOM + EU CRA 2027 dossier.
    let now_rfc3339 = Timestamp::now().to_string();
    let product_name = derive_product_name(subject_name, repo_path);
    let product_version = derive_product_version(subject_name);

    let built_sbom = build_cyclonedx_from_dependencies(
        &product_name,
        &product_version,
        &now_rfc3339,
        true,
        true,
        &pkggate.dependencies,
        &pkggate.pkggate_lock_digest,
    )?;
    let mut kev_symbol_map = Vec::new();
    for comp in &built_sbom.sbom.components {
        if kev_symbol_map.len() < 16 {
            if let Some(ref purl) = comp.purl {
                kev_symbol_map.push(KevSymbolEntry {
                    purl: purl.clone(),
                    entry_symbols: vec![format!(
                        "{}_entry",
                        comp.name.replace(['-', '@', '/'], "_")
                    )],
                });
            }
        }
    }
    let sbom = built_sbom.sbom;

    let aibom = Spdx30AiBomBuilder::from_context_lock(
        format!("{product_name}-aibom"),
        format!("https://ironforge.dev/spdx/{product_name}/{product_version}"),
        now_rfc3339,
        &context_lock,
        tr39_prompt_digest.clone(),
    )
    .build();

    let rekor_uuid = rekor_uuid_override.map(str::to_string).unwrap_or_else(|| {
        let seed = format!(
            "{}:{}:{}",
            clean_sha256, context_lock.repo_root_digest, pkggate.pkggate_lock_digest
        );
        let h = blake3_digest(seed.as_bytes());
        h.strip_prefix("blake3:").unwrap_or(&h).to_string()
    });

    let eu_cra_2027_dossier = build_eu_cra_dossier(&sbom, &aibom, delta_status, rekor_uuid)?;

    // 6. Populate CAPLOCK & BULKHEAD handoffs directly from Gate 1 + Gate 2 artifacts.
    let mut allowed_model_digests: Vec<String> = if !explicit_models.is_empty() {
        explicit_models.to_vec()
    } else {
        context_lock
            .coding_models
            .iter()
            .map(|m| m.model_id.clone())
            .collect()
    };
    if allowed_model_digests.is_empty() {
        allowed_model_digests.push(DEFAULT_FALLBACK_MODEL_DIGEST.to_string());
    }

    let mut tier0_sinks_set: BTreeSet<String> = BTreeSet::new();
    for s in &sbm.sinks {
        if s.tier.is_tier0() {
            tier0_sinks_set.insert(s.resource.clone());
        }
    }
    for e in &sbm.entries {
        if sbm.guarded_flows.iter().any(|g| g.entry_id == e.id)
            || sbm.unguarded_flows.iter().any(|u| u.entry_id == e.id)
        {
            tier0_sinks_set.insert(e.route.clone());
        }
    }
    let tier0_ebdp_sinks: Vec<String> = tier0_sinks_set.into_iter().collect();

    let mut allow_sinks_set: BTreeSet<String> = BTreeSet::new();
    for s in &sbm.sinks {
        allow_sinks_set.insert(s.resource.clone());
    }
    if allow_sinks_set.is_empty() {
        allow_sinks_set.insert("file:/etc/ssl/certs/ca-certificates.crt".to_string());
    }
    let proc_path = proc_override
        .map(str::to_string)
        .unwrap_or_else(|| format!("/app/{product_name}"));
    let expected_service_edges = vec![ExpectedServiceEdge {
        proc: proc_path,
        allow_sinks: allow_sinks_set.into_iter().collect(),
    }];

    let elf_build_id: String = clean_sha256.chars().take(40).collect();

    let mut subject_digest = BTreeMap::new();
    subject_digest.insert("sha256".to_string(), clean_sha256);

    let plane_a_diff_digest = sbm.compute_digest()?;

    let mut caplock_handoff = CaplockHandoff {
        pinned_mcp_manifests: context_lock.pinned_mcp_manifests_map(),
        tier0_ebdp_sinks,
        intentseal_refs: intentseal_refs.to_vec(),
    };
    for (declassifier_id, wasm_blake3) in caisson_declassifiers {
        let candidate_uri = format!(
            "{CAISSON_DECLASSIFIER_URI_PREFIX}{}",
            declassifier_id.trim()
        );
        if let Some(existing) = caplock_handoff.pinned_mcp_manifests.get(&candidate_uri) {
            if existing != wasm_blake3.trim() {
                bail!(
                    "conflicting BLAKE3 digests for `{candidate_uri}`: existing `{existing}` vs `{}`",
                    wasm_blake3.trim()
                );
            }
        }
        caplock_handoff
            .insert_caisson_declassifier_pin(declassifier_id, wasm_blake3)
            .with_context(|| {
                format!("invalid CAISSON declassifier pin `{declassifier_id}={wasm_blake3}`")
            })?;
    }

    let statement = BuildTrustBundleStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_string(),
        predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_string(),
        subject: vec![Subject {
            name: subject_name.to_string(),
            digest: subject_digest,
        }],
        predicate: BuildTrustBundlePredicate {
            cognitive_slsa: CognitiveSlsa {
                plane_a_diff_digest,
                context_lock_root: context_lock.repo_root_digest.clone(),
                tr39_prompt_digest,
                pkggate_lock_digest: pkggate.pkggate_lock_digest,
                allowed_model_digests,
                plane_b_builder_id: builder_id.to_string(),
            },
            caplock_handoff,
            bulkhead_handoff: BulkheadHandoff {
                elf_build_ids: vec![elf_build_id],
                shared_daemon_profile: SharedDaemonProfile {
                    is_multitenant,
                    immutable_pools: immutable_pools.to_vec(),
                },
                expected_service_edges,
                kev_symbol_map,
                symbol_digest_map_oci: Some(format!("{subject_name}.symbols.zst")),
            },
            proof_lock: proof_lock_ref,
            eu_cra_2027_dossier,
        },
    };

    let eu_cra_report = evaluate_eu_cra_compliance(&statement)?;

    Ok(AssembledBundleArtifacts {
        statement,
        sbom,
        aibom,
        eu_cra_report,
    })
}

fn run_create(args: &BundleCreateArgs, json_mode: bool) -> Result<i32> {
    if args.subject.trim().is_empty() {
        bail!("--subject must not be empty");
    }
    let start = Instant::now();
    let signing_key = keys::load_signing_key(&args.sign_key)?;
    let verifying_key = signing_key.verifying_key();
    let keyid = compute_keyid(&verifying_key);
    let verifying_key_hex = hex::encode(verifying_key.to_bytes());

    let proof_lock_vk = match &args.proof_lock_pubkey {
        Some(spec) => keys::load_verifying_key(spec)?,
        None => verifying_key.to_bytes(),
    };

    let caisson_pins =
        parse_caisson_declassifier_args(&args.caisson_declassifiers, &args.caisson_manifests)?;

    if let Some(sarif_rep) =
        crate::cmd::import_sarif::load_and_merge_sarif_files(&args.import_sarif)?
    {
        let sarif_eval =
            sarif_rep.evaluate_policy(&ironforge_protocol::SarifIngestPolicy::default());
        if !sarif_eval.passed {
            bail!(
                "refusing to seal BuildTrustBundle/v1: ingested SARIF 2.1.0 policy failed ({})",
                sarif_eval.blocking_reasons.join("; ")
            );
        }
    }

    let assembled = assemble_bundle_from_repo(
        &args.repo,
        &args.subject,
        &args.subject_sha256,
        args.context_lock.as_deref(),
        args.sbm.as_deref(),
        args.proof_lock.as_deref(),
        &args.model_digests,
        &args.intentseal_refs,
        &args.builder_id,
        args.proc.as_deref(),
        args.multitenant,
        &args.immutable_pools,
        &args.delta_status,
        args.rekor_uuid.as_deref(),
        Some(proof_lock_vk),
        true,
        &caisson_pins,
    )?;

    let envelope = sign_bundle_dsse(&assembled.statement, &signing_key)
        .context("failed to sign BuildTrustBundle/v1 DSSE envelope")?;
    let bundle_digest = compute_bundle_digest(&assembled.statement)?;
    let mcp_root = compute_mcp_root(
        &assembled
            .statement
            .predicate
            .caplock_handoff
            .pinned_mcp_manifests,
    )?;
    let model_id = assembled
        .statement
        .predicate
        .cognitive_slsa
        .allowed_model_digests
        .first()
        .map(String::as_str)
        .unwrap_or(DEFAULT_FALLBACK_MODEL_DIGEST);
    let agent_checksum = compute_agent_checksum(&assembled.statement, model_id)?;

    if let Some(parent) = args.out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(
        &args.out,
        format!("{}\n", serde_json::to_string_pretty(&envelope)?),
    )
    .with_context(|| format!("failed to write DSSE bundle to `{}`", args.out.display()))?;

    if let Some(ref sbom_out_path) = args.sbom_out {
        write_sbom_file(sbom_out_path, &assembled.sbom)?;
    }

    let elapsed_ms = start.elapsed().as_millis();
    let out_json = BundleCreateJson {
        out_path: args.out.display().to_string(),
        subject: args.subject.clone(),
        keyid,
        verifying_key_hex,
        bundle_digest,
        mcp_root,
        agent_checksum,
        model_id_used: model_id.to_string(),
        sbom_ref: assembled.statement.predicate.eu_cra_2027_dossier.sbom_ref,
        sbom_digest: assembled
            .statement
            .predicate
            .eu_cra_2027_dossier
            .sbom_digest,
        sbom_out: args.sbom_out.as_ref().map(|p| p.display().to_string()),
        aibom_ref: assembled.statement.predicate.eu_cra_2027_dossier.aibom_ref,
        eu_cra_ce_marking_ready: assembled.eu_cra_report.ce_marking_ready,
        elapsed_ms,
        eu_cra_report: assembled.eu_cra_report,
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&out_json)?);
        return Ok(0);
    }

    theme::print_banner(
        "PLANE B · BUILDTRUSTBUNDLE/V1 DSSE SIGNED",
        "in-toto Statement v1 · DSSE v1.0 · CAPLOCK + BULKHEAD Handoffs · EU CRA 2027 Dossier",
    );
    theme::print_kv("Bundle Written", &theme::emerald_bold(&out_json.out_path));
    theme::print_kv("Subject", &theme::white_bold(&out_json.subject));
    theme::print_kv("bundle_digest", &theme::steel_blue(&out_json.bundle_digest));
    theme::print_kv("mcp_root", &theme::steel_blue(&out_json.mcp_root));
    theme::print_kv(
        "agent_checksum",
        &theme::amber_bold(&out_json.agent_checksum),
    );
    theme::print_kv("Plane-B keyid", &theme::steel_blue(&out_json.keyid));
    theme::print_kv("Verifying Key", &theme::steel(&out_json.verifying_key_hex));
    theme::print_kv(
        "EU CRA 2027",
        &if out_json.eu_cra_ce_marking_ready {
            theme::badge_pass("CE-MARKING READY (6/6)")
        } else {
            theme::badge_warn("PARTIAL (attach --proof-lock for 6/6)")
        },
    );
    theme::print_kv(
        "Elapsed",
        &theme::steel(&format!("{} ms", out_json.elapsed_ms)),
    );
    Ok(0)
}

fn run_verify(args: &BundleVerifyArgs, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let raw = keys::read_to_string_bounded(&args.bundle_path).with_context(|| {
        format!(
            "failed to read DSSE bundle `{}`",
            args.bundle_path.display()
        )
    })?;
    let envelope: DsseEnvelope = serde_json::from_str(&raw).with_context(|| {
        format!(
            "failed to parse DSSE envelope `{}`",
            args.bundle_path.display()
        )
    })?;

    let pk_bytes = keys::load_verifying_key(&args.pubkey)?;
    let mut resolver = StaticDsseKeyResolver::new();
    resolver.insert_verifying_key(pk_bytes);

    match verify_bundle_dsse(&envelope, &resolver) {
        Ok(verified) => {
            let mcp_root = compute_mcp_root(
                &verified
                    .statement
                    .predicate
                    .caplock_handoff
                    .pinned_mcp_manifests,
            )?;
            let model_id = args
                .model
                .as_deref()
                .or_else(|| {
                    verified
                        .statement
                        .predicate
                        .cognitive_slsa
                        .allowed_model_digests
                        .first()
                        .map(String::as_str)
                })
                .ok_or_else(|| anyhow!("bundle has no allowed_model_digests; pass `--model`"))?;
            let agent_checksum = compute_agent_checksum(&verified.statement, model_id)?;
            let eu_cra_report = evaluate_eu_cra_compliance(&verified.statement)?;
            let subject_name = verified
                .statement
                .subject
                .first()
                .map_or_else(String::new, |s| s.name.clone());
            let elapsed_ms = start.elapsed().as_millis();

            let out_json = BundleVerifyJson {
                verified: true,
                bundle_path: args.bundle_path.display().to_string(),
                subject: subject_name,
                bundle_digest: verified.bundle_digest,
                mcp_root,
                agent_checksum,
                model_id_used: model_id.to_string(),
                verified_keyids: verified.verified_keyids,
                pinned_mcp_count: verified
                    .statement
                    .predicate
                    .caplock_handoff
                    .pinned_mcp_manifests
                    .len(),
                tier0_ebdp_sinks_count: verified
                    .statement
                    .predicate
                    .caplock_handoff
                    .tier0_ebdp_sinks
                    .len(),
                expected_service_edges_count: verified
                    .statement
                    .predicate
                    .bulkhead_handoff
                    .expected_service_edges
                    .len(),
                eu_cra_ce_marking_ready: eu_cra_report.ce_marking_ready,
                elapsed_ms,
                eu_cra_report,
                statement: verified.statement,
            };

            if json_mode {
                println!("{}", serde_json::to_string_pretty(&out_json)?);
                return Ok(0);
            }

            theme::print_banner(
                "PLANE B · BUILDTRUSTBUNDLE/V1 DSSE VERIFICATION",
                "Strict Ed25519 PAE Verification · CAPLOCK agent_checksum · BULKHEAD Handoff",
            );
            theme::print_kv("Status", &theme::badge_pass("DSSE VERIFIED"));
            theme::print_kv("Subject", &theme::white_bold(&out_json.subject));
            theme::print_kv("bundle_digest", &theme::steel_blue(&out_json.bundle_digest));
            theme::print_kv("mcp_root", &theme::steel_blue(&out_json.mcp_root));
            theme::print_kv(
                "agent_checksum",
                &theme::amber_bold(&out_json.agent_checksum),
            );
            theme::print_kv(
                "Verified KeyID",
                &theme::steel_blue(&out_json.verified_keyids.join(", ")),
            );
            theme::print_kv(
                "Handoff Summary",
                &theme::steel(&format!(
                    "MCP pins: {} · Tier-0 EBDP sinks: {} · BULKHEAD edges: {} · {} ms",
                    out_json.pinned_mcp_count,
                    out_json.tier0_ebdp_sinks_count,
                    out_json.expected_service_edges_count,
                    out_json.elapsed_ms
                )),
            );
            theme::print_kv(
                "EU CRA 2027",
                &if out_json.eu_cra_ce_marking_ready {
                    theme::emerald_bold("CE-MARKING READY (6/6 Annex I checks PASS)")
                } else {
                    theme::amber_bold("INCOMPLETE (check `ironforge cra-report`)")
                },
            );
            Ok(0)
        }
        Err(err) => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "verified": false,
                        "bundle_path": args.bundle_path.display().to_string(),
                        "error": err.to_string(),
                    }))?
                );
                return Ok(1);
            }
            theme::print_banner(
                "PLANE B · BUILDTRUSTBUNDLE/V1 DSSE VERIFICATION",
                "Strict Ed25519 PAE Verification · CAPLOCK agent_checksum · BULKHEAD Handoff",
            );
            theme::print_kv("Status", &theme::badge_fail("DSSE REJECTED"));
            theme::print_kv("Reason", &theme::crimson_bold(&err.to_string()));
            Ok(1)
        }
    }
}

const CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1: &str = "caisson.declassifier.manifest/v1";

#[derive(Debug, Deserialize)]
struct CaissonDeclassifierManifestSnippet {
    schema: String,
    declassifier_id: String,
    wasm_blake3: String,
    #[serde(default)]
    pin_uri: Option<String>,
}

fn parse_caisson_declassifier_args(
    inline_specs: &[String],
    manifest_paths: &[PathBuf],
) -> Result<Vec<(String, String)>> {
    let mut pins: BTreeMap<String, String> = BTreeMap::new();

    for spec in inline_specs {
        let Some((raw_id, raw_digest)) = spec.split_once('=') else {
            bail!(
                "invalid --caisson-declassifier `{spec}`: expected `<declassifier_id>=blake3:<64-hex>`"
            );
        };
        let id = raw_id.trim();
        let digest = raw_digest.trim();
        let mut probe = CaplockHandoff {
            pinned_mcp_manifests: BTreeMap::new(),
            tier0_ebdp_sinks: Vec::new(),
            intentseal_refs: Vec::new(),
        };
        probe
            .insert_caisson_declassifier_pin(id, digest)
            .with_context(|| format!("invalid --caisson-declassifier `{spec}`"))?;
        if let Some(prev) = pins.get(id) {
            if prev != digest {
                bail!(
                    "conflicting --caisson-declassifier digests for `{id}`: `{prev}` vs `{digest}`"
                );
            }
        }
        pins.insert(id.to_string(), digest.to_string());
    }

    for path in manifest_paths {
        let raw = keys::read_regular_file_to_string_no_symlink_bounded(
            path,
            "CAISSON declassifier manifest",
        )?;
        let parsed: CaissonDeclassifierManifestSnippet =
            serde_json::from_str(&raw).with_context(|| {
                format!(
                    "failed to parse CaissonDeclassifierManifest/v1 `{}`",
                    path.display()
                )
            })?;
        if parsed.schema != CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1 {
            bail!(
                "invalid CAISSON manifest `{}` schema: expected `{CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1}`, got `{}`",
                path.display(),
                parsed.schema
            );
        }
        let id = parsed.declassifier_id.trim();
        let digest = parsed.wasm_blake3.trim();
        let expected_uri = format!("{CAISSON_DECLASSIFIER_URI_PREFIX}{id}");
        if let Some(ref uri) = parsed.pin_uri {
            if uri.trim() != expected_uri {
                bail!(
                    "CAISSON manifest `{}` pin_uri `{}` does not match `{expected_uri}`",
                    path.display(),
                    uri
                );
            }
        }
        let mut probe = CaplockHandoff {
            pinned_mcp_manifests: BTreeMap::new(),
            tier0_ebdp_sinks: Vec::new(),
            intentseal_refs: Vec::new(),
        };
        probe
            .insert_caisson_declassifier_pin(id, digest)
            .with_context(|| {
                format!(
                    "invalid CAISSON manifest `{}` declassifier pin",
                    path.display()
                )
            })?;
        if let Some(prev) = pins.get(id) {
            if prev != digest {
                bail!(
                    "conflicting CAISSON declassifier digests for `{id}`: `{prev}` vs `{digest}`"
                );
            }
        }
        pins.insert(id.to_string(), digest.to_string());
    }

    Ok(pins.into_iter().collect())
}

fn normalize_sha256_hex(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("sha256:")
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if !is_valid_lowercase_hex(&body, 64) {
        bail!("--subject-sha256 must be 64 hex characters (got `{raw}`)");
    }
    Ok(body)
}

fn derive_product_name(subject: &str, repo_path: &Path) -> String {
    let last = subject.rsplit('/').next().unwrap_or(subject);
    let base = last.split(':').next().unwrap_or(last);
    if !base.is_empty() && base != "." {
        return base.to_string();
    }
    repo_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ironforge-service")
        .to_string()
}

fn derive_product_version(subject: &str) -> String {
    let last = subject.rsplit('/').next().unwrap_or(subject);
    if let Some((_, tag)) = last.split_once(':') {
        let ver = tag.strip_prefix('v').unwrap_or(tag);
        if !ver.is_empty() {
            return ver.to_string();
        }
    }
    "0.1.0".to_string()
}
