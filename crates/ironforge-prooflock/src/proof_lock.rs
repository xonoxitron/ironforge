//! Extensible Tier-2/3 `proof.lock` Offline Certificate Verifier & Signed Manifest Manager.
//!
//! Generates, signs, and deterministically verifies [`ProofLockV1`] manifests combining:
//! - **Tier-1** Mutant-PoC differential receipts + Magic-Literal Audit + Spec-Mutant Vacuity ratios
//! - **Optional Tier-2/3** offline formal verification certificates (AutoVerus, VERT Wasm BMC,
//!   Alethe/Carcara, Lean 4, or `CAISSON` dual-lineage FTLC+Clang-WASI proof hashes pinned to
//!   verifier version digests and Spec Authority roots)
//!
//! Outputs a verified [`ProofLockRef`] ready for [`ironforge_protocol::BuildTrustBundlePredicate::proof_lock`].

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use ironforge_protocol::{
    blake3_digest, canonicalize_jcs, canonicalize_jcs_without_keys, compute_keyid,
    is_valid_prefixed_digest, MagicLiteralAuditStatus, ProofLockEntry, ProofLockRef, ProofLockV1,
    ProofTier, SpecOrigin, SpecOriginKind, BLAKE3_PREFIX, PROOF_LOCK_SCHEMA_V1,
    SPEC_AUTHORITY_POLICY_NO_AI,
};
use serde::{Deserialize, Serialize};

use crate::crypto::{
    decode_ed25519_sig, sign_domain_jcs, sign_ed25519_bytes, verify_domain_jcs,
    verify_ed25519_sig_bytes, TrustedKeyStore,
};
use crate::error::ProofLockError;
use crate::magic_audit::MagicAuditReport;
use crate::mutant_oracle::{MutantOracleReport, VacuityReport};
use crate::spec_authority::VerifiedSpecAuthority;

/// Schema identifier for detached Tier-2/3 offline formal verification certificates.
pub const FORMAL_CERT_SCHEMA_V1: &str = "ironforge.formal-cert/v1";

/// Domain separator prepended before signing `JCS(ProofLockV1)`.
pub const PROOF_LOCK_SIGNING_DOMAIN_SEP: &[u8] = b"ironforge-prooflock/v1\0";

/// Domain separator prepended before signing `JCS(FormalCertificateV1 without sig)`.
pub const FORMAL_CERT_SIGNING_DOMAIN_SEP: &[u8] = b"ironforge-proof-cert/v1\0";

/// Canonical allowlisted Tier-2/3 offline formal certificate formats.
pub const ALLOWED_FORMAL_CERT_FORMATS: &[&str] = &[
    "alethe-carcara-v1",
    "autoverus-v1",
    "vert-wasm-bmc-v1",
    "lean4-export-v1",
    "caisson-dual-lineage-v1",
];

/// Detached Tier-2/3 offline formal verification certificate (AutoVerus / VERT Wasm BMC /
/// Carcara-Alethe / Lean 4) binding a proof hash, offline verifier binary digest, and
/// externally anchored [`SpecOrigin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalCertificateV1 {
    /// Must equal [`FORMAL_CERT_SCHEMA_V1`] (`"ironforge.formal-cert/v1"`).
    pub schema: String,
    /// Stable target symbol identifier (e.g., `"crate::tier0_http_parser::parse_frame"`).
    pub target_id: String,
    /// `"blake3:<64-hex>"` digest of the verified target AST.
    pub target_ast_digest: String,
    /// Must be [`ProofTier::Tier2OptionalPluginAutoverus`] or [`ProofTier::Tier3OptionalPluginLean4`].
    pub tier: ProofTier,
    /// Canonical offline certificate format (must be in [`ALLOWED_FORMAL_CERT_FORMATS`]).
    pub certificate_format: String,
    /// `"blake3:<64-hex>"` hash of the raw offline proof artifact (e.g., Alethe/Lean export bytes).
    pub proof_hash: String,
    /// Offline proof checker name (e.g., `"carcara"`, `"autoverus"`, `"vert-bmc"`, `"lean4"`).
    pub verifier_name: String,
    /// `"blake3:<64-hex>"` digest pinning the exact offline proof checker binary/version.
    pub verifier_version_digest: String,
    /// Externally anchored specification origin (AI-authored specs are unconditionally forbidden).
    pub spec_origin: SpecOrigin,
    /// Whether runtime precondition shims were emitted at unverified polyglot FFI callers.
    pub precondition_shims_emitted: bool,
    /// Offline certificate verification latency in milliseconds.
    pub offline_check_ms: u64,
    /// Optional verifier runner Ed25519 key ID (`"blake3:<64-hex>"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_key_id: Option<String>,
    /// Optional detached Ed25519 signature (`"ed25519:base64url:<86-char>"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

impl FormalCertificateV1 {
    /// Computes the deterministic `"blake3:<64-hex>"` digest over canonical RFC 8785 JCS of this
    /// certificate (excluding the detached `"sig"` field so the digest is invariant to signing).
    pub fn compute_certificate_digest(&self) -> Result<String, ProofLockError> {
        let jcs = canonicalize_jcs_without_keys(self, &["sig"])?;
        Ok(blake3_digest(jcs.as_bytes()))
    }

    /// Signs this certificate with `signing_key`, populating `verifier_key_id` and `sig`.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<String, ProofLockError> {
        self.verifier_key_id = Some(compute_keyid(&signing_key.verifying_key()));
        let sig = sign_domain_jcs(FORMAL_CERT_SIGNING_DOMAIN_SEP, self, &["sig"], signing_key)?;
        self.sig = Some(sig.clone());
        Ok(sig)
    }

    /// Deterministically verifies all schema, Spec Authority, digest, allowlist, pinned verifier
    /// version, and optional Ed25519 signature invariants on this offline certificate.
    pub fn verify(
        &self,
        trusted_keys: Option<&TrustedKeyStore>,
        trusted_verifier_digests: Option<&BTreeSet<String>>,
    ) -> Result<String, ProofLockError> {
        if self.schema != FORMAL_CERT_SCHEMA_V1 {
            return Err(ProofLockError::InvalidFormalCertificate {
                target_id: self.target_id.clone(),
                reason: format!(
                    "invalid schema: expected `{FORMAL_CERT_SCHEMA_V1}`, got `{}`",
                    self.schema
                ),
            });
        }
        if self.target_id.trim().is_empty() {
            return Err(ProofLockError::InvalidFormalCertificate {
                target_id: self.target_id.clone(),
                reason: "target_id must not be empty".to_string(),
            });
        }
        if !matches!(
            self.tier,
            ProofTier::Tier2OptionalPluginAutoverus | ProofTier::Tier3OptionalPluginLean4
        ) {
            return Err(ProofLockError::InvalidFormalCertificate {
                target_id: self.target_id.clone(),
                reason: "formal certificate tier must be Tier-2 or Tier-3".to_string(),
            });
        }
        if self.spec_origin.kind == SpecOriginKind::AiAuthored {
            return Err(ProofLockError::ForbiddenAiAuthoredSpec {
                target_id: self.target_id.clone(),
                reason: "Tier-2/3 formal certificate cannot rely on an AI-authored spec"
                    .to_string(),
            });
        }
        if !ALLOWED_FORMAL_CERT_FORMATS.contains(&self.certificate_format.as_str()) {
            return Err(ProofLockError::InvalidFormalCertificate {
                target_id: self.target_id.clone(),
                reason: format!(
                    "unsupported offline certificate_format `{}`",
                    self.certificate_format
                ),
            });
        }
        if self.verifier_name.trim().is_empty() {
            return Err(ProofLockError::InvalidFormalCertificate {
                target_id: self.target_id.clone(),
                reason: "verifier_name must not be empty".to_string(),
            });
        }
        for (field, value) in [
            ("target_ast_digest", self.target_ast_digest.as_str()),
            ("proof_hash", self.proof_hash.as_str()),
            (
                "verifier_version_digest",
                self.verifier_version_digest.as_str(),
            ),
            (
                "spec_origin.spec_digest",
                self.spec_origin.spec_digest.as_str(),
            ),
        ] {
            if !is_valid_prefixed_digest(value, BLAKE3_PREFIX) {
                return Err(ProofLockError::InvalidFormalCertificate {
                    target_id: self.target_id.clone(),
                    reason: format!("invalid `{field}` digest format: `{value}`"),
                });
            }
        }

        if let Some(rekor) = self.spec_origin.intentseal_rekor_uuid.as_deref() {
            if rekor.trim().is_empty() {
                return Err(ProofLockError::InvalidFormalCertificate {
                    target_id: self.target_id.clone(),
                    reason: "spec_origin.intentseal_rekor_uuid must not be empty when present"
                        .to_string(),
                });
            }
        }

        if self.verifier_key_id.is_some() != self.sig.is_some() {
            return Err(ProofLockError::InvalidFormalCertificate {
                target_id: self.target_id.clone(),
                reason: "verifier_key_id and sig must either both be present or both be absent"
                    .to_string(),
            });
        }
        if let Some(kid) = self.verifier_key_id.as_deref() {
            if !is_valid_prefixed_digest(kid, BLAKE3_PREFIX) {
                return Err(ProofLockError::InvalidFormalCertificate {
                    target_id: self.target_id.clone(),
                    reason: format!("invalid `verifier_key_id` digest format: `{kid}`"),
                });
            }
        }
        if let Some(sig) = self.sig.as_deref() {
            let _ = decode_ed25519_sig(sig)?;
        }

        if let Some(allowed_digests) = trusted_verifier_digests {
            if !allowed_digests.contains(&self.verifier_version_digest) {
                return Err(ProofLockError::InvalidFormalCertificate {
                    target_id: self.target_id.clone(),
                    reason: format!(
                        "unpinned offline verifier version digest `{}`",
                        self.verifier_version_digest
                    ),
                });
            }
        }

        if let Some(store) = trusted_keys {
            let key_id = self.verifier_key_id.as_deref().ok_or_else(|| {
                ProofLockError::InvalidFormalCertificate {
                    target_id: self.target_id.clone(),
                    reason:
                        "missing verifier_key_id on certificate requiring signature verification"
                            .to_string(),
                }
            })?;
            let sig =
                self.sig
                    .as_deref()
                    .ok_or_else(|| ProofLockError::InvalidFormalCertificate {
                        target_id: self.target_id.clone(),
                        reason: "missing Ed25519 signature on formal certificate".to_string(),
                    })?;
            let pk = store.resolve_verified(key_id)?;
            verify_domain_jcs(
                FORMAL_CERT_SIGNING_DOMAIN_SEP,
                self,
                &["sig"],
                sig,
                &pk,
                "FormalCertificateV1",
            )?;
        }

        self.compute_certificate_digest()
    }

    /// Converts this verified offline certificate into a [`ProofLockEntry`] bound by its canonical
    /// `certificate_digest`.
    pub fn to_proof_lock_entry(&self) -> Result<ProofLockEntry, ProofLockError> {
        let cert_digest = self.compute_certificate_digest()?;
        Ok(ProofLockEntry {
            target_id: self.target_id.clone(),
            target_ast_digest: self.target_ast_digest.clone(),
            tier: self.tier,
            spec_origin: self.spec_origin.clone(),
            vacuity_kill_ratio: None,
            magic_literal_audit: None,
            mutant_poc_runs: None,
            mutant_bypass_count: None,
            benign_differential_divergence: None,
            certificate_format: Some(self.certificate_format.clone()),
            certificate_digest: Some(cert_digest),
            precondition_shims_emitted: Some(self.precondition_shims_emitted),
            offline_check_ms: Some(self.offline_check_ms),
        })
    }
}

/// Signed envelope wrapping a canonical [`ProofLockV1`] manifest for tamper-evident transport.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedProofLockV1 {
    /// Complete canonical `ironforge.proof.lock/v1` manifest.
    pub proof_lock: ProofLockV1,
    /// `"blake3:<64-hex>"` digest of `JCS(proof_lock)`.
    pub manifest_digest: String,
    /// Signing Plane-B / Gate-3 key ID (`"blake3:<hex(verifying_key)>"`).
    pub signer_key_id: String,
    /// Ed25519 signature over `PROOF_LOCK_SIGNING_DOMAIN_SEP || JCS(proof_lock)`.
    pub sig: String,
}

/// Audited result returned by [`verify_signed_proof_lock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedProofLock {
    /// Ready-to-embed [`ProofLockRef`] for `BuildTrustBundle/v1`.
    pub proof_lock_ref: ProofLockRef,
    /// Verified signer key ID (`"blake3:<64-hex>"`).
    pub signer_key_id: String,
    /// Number of verified Tier-1 Mutant-PoC entries.
    pub tier1_entry_count: usize,
    /// Number of verified Tier-2 AutoVerus / VERT Wasm BMC entries.
    pub tier2_entry_count: usize,
    /// Number of verified Tier-3 Lean 4 / Carcara entries.
    pub tier3_entry_count: usize,
}

/// Deterministic builder assembling a validated [`ProofLockV1`] manifest from verified
/// Gate-3 Tier-1 receipts and optional Tier-2/3 offline formal certificates.
#[derive(Debug, Clone)]
pub struct ProofLockBuilder {
    commit_sha: String,
    entries: Vec<ProofLockEntry>,
}

impl ProofLockBuilder {
    /// Starts a new [`ProofLockBuilder`] bound to `commit_sha`.
    #[must_use]
    pub fn new(commit_sha: impl Into<String>) -> Self {
        Self {
            commit_sha: commit_sha.into(),
            entries: Vec::new(),
        }
    }

    /// Validates and appends a Tier-1 entry built directly from verified Spec Authority,
    /// Magic-Literal Audit, Mutant-PoC Differential Oracle, and Spec-Mutant Vacuity receipts.
    pub fn add_tier1_entry(
        &mut self,
        target_id: impl Into<String>,
        target_ast_digest: impl Into<String>,
        spec_authority: &VerifiedSpecAuthority,
        magic_audit: &MagicAuditReport,
        mutant_report: &MutantOracleReport,
        vacuity_report: &VacuityReport,
    ) -> Result<&mut Self, ProofLockError> {
        let target_id = target_id.into();
        let target_ast_digest = target_ast_digest.into();

        if target_id.trim().is_empty() {
            return Err(ProofLockError::ProofLockVerificationFailed {
                target_id,
                reason: "target_id must not be empty".to_string(),
            });
        }
        if spec_authority.spec_origin.kind == SpecOriginKind::AiAuthored {
            return Err(ProofLockError::ForbiddenAiAuthoredSpec {
                target_id,
                reason: "Tier-1 entry cannot use an AI-authored specification".to_string(),
            });
        }
        if spec_authority.target_id != target_id {
            return Err(ProofLockError::ProofLockVerificationFailed {
                target_id,
                reason: format!(
                    "spec authority receipt is bound to `{}`, not this target",
                    spec_authority.target_id
                ),
            });
        }
        if mutant_report.target_id != target_id {
            return Err(ProofLockError::ProofLockVerificationFailed {
                target_id,
                reason: format!(
                    "mutant-PoC oracle report is bound to `{}`, not this target",
                    mutant_report.target_id
                ),
            });
        }
        if !is_valid_prefixed_digest(&target_ast_digest, BLAKE3_PREFIX) {
            return Err(ProofLockError::ProofLockVerificationFailed {
                target_id,
                reason: format!("invalid target_ast_digest format: `{target_ast_digest}`"),
            });
        }
        if !is_valid_prefixed_digest(&spec_authority.spec_origin.spec_digest, BLAKE3_PREFIX) {
            return Err(ProofLockError::ProofLockVerificationFailed {
                target_id,
                reason: format!(
                    "invalid spec_origin.spec_digest format: `{}`",
                    spec_authority.spec_origin.spec_digest
                ),
            });
        }
        if magic_audit.status != MagicLiteralAuditStatus::Clean {
            return Err(ProofLockError::ProofLockVerificationFailed {
                target_id,
                reason: format!(
                    "magic-literal audit not CLEAN ({:?}, {} finding(s))",
                    magic_audit.status,
                    magic_audit.findings.len()
                ),
            });
        }
        if !mutant_report.passed
            || !mutant_report.bypass_witnesses.is_empty()
            || !mutant_report.benign_failures.is_empty()
            || !mutant_report.benign_differential_divergence.is_finite()
            || mutant_report.benign_differential_divergence != 0.0
            || mutant_report.total_mutants_run == 0
        {
            return Err(ProofLockError::ProofLockVerificationFailed {
                target_id,
                reason: format!(
                    "mutant-PoC oracle failed ({} runs, {} bypass(es), {} benign failure(s))",
                    mutant_report.total_mutants_run,
                    mutant_report.bypass_witnesses.len(),
                    mutant_report.benign_failures.len()
                ),
            });
        }
        if !vacuity_report.passed || !is_perfect_vacuity_ratio(&vacuity_report.vacuity_kill_ratio) {
            return Err(ProofLockError::ProofLockVerificationFailed {
                target_id,
                reason: format!(
                    "spec-mutant vacuity check failed ({})",
                    vacuity_report.vacuity_kill_ratio
                ),
            });
        }

        let runs_u32 = u32::try_from(mutant_report.total_mutants_run).unwrap_or(u32::MAX);
        let bypass_u32 = u32::try_from(mutant_report.bypass_witnesses.len()).unwrap_or(u32::MAX);

        self.entries.push(ProofLockEntry {
            target_id,
            target_ast_digest,
            tier: ProofTier::Tier1BehavioralAndMutantPoc,
            spec_origin: spec_authority.spec_origin.clone(),
            vacuity_kill_ratio: Some(vacuity_report.vacuity_kill_ratio.clone()),
            magic_literal_audit: Some(magic_audit.status),
            mutant_poc_runs: Some(runs_u32),
            mutant_bypass_count: Some(bypass_u32),
            benign_differential_divergence: Some(mutant_report.benign_differential_divergence),
            certificate_format: None,
            certificate_digest: None,
            precondition_shims_emitted: None,
            offline_check_ms: None,
        });
        Ok(self)
    }

    /// Verifies an offline Tier-2/3 [`FormalCertificateV1`] and appends its corresponding entry.
    pub fn add_formal_certificate(
        &mut self,
        cert: &FormalCertificateV1,
        trusted_keys: Option<&TrustedKeyStore>,
        trusted_verifier_digests: Option<&BTreeSet<String>>,
    ) -> Result<&mut Self, ProofLockError> {
        let _digest = cert.verify(trusted_keys, trusted_verifier_digests)?;
        let entry = cert.to_proof_lock_entry()?;
        self.entries.push(entry);
        Ok(self)
    }

    /// Appends a pre-built [`ProofLockEntry`] (still strictly validated during [`Self::build`]).
    pub fn add_raw_entry(&mut self, entry: ProofLockEntry) -> &mut Self {
        self.entries.push(entry);
        self
    }

    /// Builds and strictly validates the resulting [`ProofLockV1`] manifest.
    pub fn build(self) -> Result<ProofLockV1, ProofLockError> {
        if self.commit_sha.trim().is_empty() {
            return Err(ProofLockError::EmptyProofLock {
                reason: "commit_sha must not be empty",
            });
        }
        if self.entries.is_empty() {
            return Err(ProofLockError::EmptyProofLock {
                reason: "proof.lock must contain at least one verified entry",
            });
        }
        let manifest = ProofLockV1 {
            schema: PROOF_LOCK_SCHEMA_V1.to_string(),
            commit_sha: self.commit_sha,
            spec_authority_policy: SPEC_AUTHORITY_POLICY_NO_AI.to_string(),
            entries: self.entries,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

/// Deterministically verifies an unsigned [`ProofLockV1`] manifest offline and returns a
/// [`ProofLockRef`] ready for `BuildTrustBundle/v1`.
pub fn verify_proof_lock(proof_lock: &ProofLockV1) -> Result<ProofLockRef, ProofLockError> {
    if proof_lock.commit_sha.trim().is_empty() {
        return Err(ProofLockError::EmptyProofLock {
            reason: "commit_sha must not be empty",
        });
    }
    if proof_lock.entries.is_empty() {
        return Err(ProofLockError::EmptyProofLock {
            reason: "proof.lock must contain at least one entry",
        });
    }
    proof_lock.validate()?;

    // Additional Gate-3 strict checks beyond basic protocol validation.
    let mut seen_target_tiers: BTreeSet<(&str, u8)> = BTreeSet::new();
    let mut target_ast_digests: BTreeMap<&str, &str> = BTreeMap::new();

    for entry in &proof_lock.entries {
        if entry.target_id.trim().is_empty() {
            return Err(ProofLockError::ProofLockVerificationFailed {
                target_id: entry.target_id.clone(),
                reason: "proof.lock entry target_id must not be empty".to_string(),
            });
        }
        let tier_key = match entry.tier {
            ProofTier::Tier1BehavioralAndMutantPoc => 1,
            ProofTier::Tier2OptionalPluginAutoverus => 2,
            ProofTier::Tier3OptionalPluginLean4 => 3,
        };
        if !seen_target_tiers.insert((entry.target_id.as_str(), tier_key)) {
            return Err(ProofLockError::ProofLockVerificationFailed {
                target_id: entry.target_id.clone(),
                reason: format!(
                    "duplicate proof.lock entry for target `{}` at tier {:?}",
                    entry.target_id, entry.tier
                ),
            });
        }
        if let Some(prev_ast) =
            target_ast_digests.insert(entry.target_id.as_str(), entry.target_ast_digest.as_str())
        {
            if prev_ast != entry.target_ast_digest {
                return Err(ProofLockError::ProofLockVerificationFailed {
                    target_id: entry.target_id.clone(),
                    reason: format!(
                        "conflicting target_ast_digest across tiers for `{}` (`{prev_ast}` vs `{}`)",
                        entry.target_id, entry.target_ast_digest
                    ),
                });
            }
        }
        if let Some(rekor) = entry.spec_origin.intentseal_rekor_uuid.as_deref() {
            if rekor.trim().is_empty() {
                return Err(ProofLockError::ProofLockVerificationFailed {
                    target_id: entry.target_id.clone(),
                    reason: "spec_origin.intentseal_rekor_uuid must not be empty when present"
                        .to_string(),
                });
            }
        }

        if entry.tier == ProofTier::Tier1BehavioralAndMutantPoc {
            let ratio = entry.vacuity_kill_ratio.as_deref().unwrap_or("");
            if !is_perfect_vacuity_ratio(ratio) {
                return Err(ProofLockError::ProofLockVerificationFailed {
                    target_id: entry.target_id.clone(),
                    reason: format!(
                        "Tier-1 entry requires 100% vacuity kill ratio (got `{ratio}`)"
                    ),
                });
            }
        } else if let Some(fmt) = entry.certificate_format.as_deref() {
            if !ALLOWED_FORMAL_CERT_FORMATS.contains(&fmt) {
                return Err(ProofLockError::InvalidFormalCertificate {
                    target_id: entry.target_id.clone(),
                    reason: format!("unsupported offline certificate_format `{fmt}`"),
                });
            }
        }
    }

    let proof_ref = proof_lock.to_proof_lock_ref()?;
    if !proof_ref.verified {
        return Err(ProofLockError::ProofLockVerificationFailed {
            target_id: "<manifest>".to_string(),
            reason: "proof.lock ref did not verify".to_string(),
        });
    }
    Ok(proof_ref)
}

/// Deterministically verifies a [`ProofLockV1`] manifest alongside detached Tier-2/3
/// [`FormalCertificateV1`] artifacts, ensuring every Tier-2/3 entry binds cryptographically
/// to a valid offline certificate.
pub fn verify_proof_lock_with_certificates(
    proof_lock: &ProofLockV1,
    certificates: &[FormalCertificateV1],
    trusted_cert_keys: Option<&TrustedKeyStore>,
    trusted_verifier_digests: Option<&BTreeSet<String>>,
) -> Result<ProofLockRef, ProofLockError> {
    let proof_ref = verify_proof_lock(proof_lock)?;

    let mut seen_cert_keys: BTreeSet<(&str, u8)> = BTreeSet::new();
    for cert in certificates {
        let tier_key = match cert.tier {
            ProofTier::Tier1BehavioralAndMutantPoc => 1,
            ProofTier::Tier2OptionalPluginAutoverus => 2,
            ProofTier::Tier3OptionalPluginLean4 => 3,
        };
        if !seen_cert_keys.insert((cert.target_id.as_str(), tier_key)) {
            return Err(ProofLockError::InvalidFormalCertificate {
                target_id: cert.target_id.clone(),
                reason: format!(
                    "duplicate detached FormalCertificateV1 for target `{}` at tier {:?}",
                    cert.target_id, cert.tier
                ),
            });
        }
    }

    for entry in &proof_lock.entries {
        if matches!(
            entry.tier,
            ProofTier::Tier2OptionalPluginAutoverus | ProofTier::Tier3OptionalPluginLean4
        ) {
            let matching_cert = certificates
                .iter()
                .find(|c| c.target_id == entry.target_id && c.tier == entry.tier)
                .ok_or_else(|| ProofLockError::InvalidFormalCertificate {
                    target_id: entry.target_id.clone(),
                    reason: "missing detached FormalCertificateV1 for Tier-2/3 proof.lock entry"
                        .to_string(),
                })?;

            let computed_cert_digest =
                matching_cert.verify(trusted_cert_keys, trusted_verifier_digests)?;
            let expected_cert_digest = entry.certificate_digest.as_deref().unwrap_or("");
            if computed_cert_digest != expected_cert_digest {
                return Err(ProofLockError::InvalidFormalCertificate {
                    target_id: entry.target_id.clone(),
                    reason: format!(
                        "certificate_digest mismatch: expected `{expected_cert_digest}`, computed `{computed_cert_digest}`"
                    ),
                });
            }
            if entry.certificate_format.as_deref()
                != Some(matching_cert.certificate_format.as_str())
            {
                return Err(ProofLockError::InvalidFormalCertificate {
                    target_id: entry.target_id.clone(),
                    reason: format!(
                        "formal certificate format `{}` does not match proof.lock entry `{}`",
                        matching_cert.certificate_format,
                        entry.certificate_format.as_deref().unwrap_or("<missing>")
                    ),
                });
            }
            if matching_cert.target_ast_digest != entry.target_ast_digest {
                return Err(ProofLockError::InvalidFormalCertificate {
                    target_id: entry.target_id.clone(),
                    reason: "formal certificate target_ast_digest does not match proof.lock entry"
                        .to_string(),
                });
            }
            if matching_cert.spec_origin != entry.spec_origin {
                return Err(ProofLockError::InvalidFormalCertificate {
                    target_id: entry.target_id.clone(),
                    reason: "formal certificate spec_origin does not match proof.lock entry"
                        .to_string(),
                });
            }
            if let Some(shims) = entry.precondition_shims_emitted {
                if shims != matching_cert.precondition_shims_emitted {
                    return Err(ProofLockError::InvalidFormalCertificate {
                        target_id: entry.target_id.clone(),
                        reason: "formal certificate precondition_shims_emitted does not match proof.lock entry"
                            .to_string(),
                    });
                }
            }
            if let Some(ms) = entry.offline_check_ms {
                if ms != matching_cert.offline_check_ms {
                    return Err(ProofLockError::InvalidFormalCertificate {
                        target_id: entry.target_id.clone(),
                        reason:
                            "formal certificate offline_check_ms does not match proof.lock entry"
                                .to_string(),
                    });
                }
            }
        }
    }

    Ok(proof_ref)
}

/// Validates and signs a [`ProofLockV1`] manifest with Ed25519 over
/// `PROOF_LOCK_SIGNING_DOMAIN_SEP || JCS(proof_lock)`.
pub fn sign_proof_lock(
    proof_lock: &ProofLockV1,
    signing_key: &SigningKey,
) -> Result<SignedProofLockV1, ProofLockError> {
    let proof_ref = verify_proof_lock(proof_lock)?;
    let jcs = canonicalize_jcs(proof_lock)?;
    let mut payload = Vec::with_capacity(PROOF_LOCK_SIGNING_DOMAIN_SEP.len() + jcs.len());
    payload.extend_from_slice(PROOF_LOCK_SIGNING_DOMAIN_SEP);
    payload.extend_from_slice(jcs.as_bytes());

    let sig = sign_ed25519_bytes(&payload, signing_key);
    let signer_key_id = compute_keyid(&signing_key.verifying_key());

    Ok(SignedProofLockV1 {
        proof_lock: proof_lock.clone(),
        manifest_digest: proof_ref.digest,
        signer_key_id,
        sig,
    })
}

/// Verifies a [`SignedProofLockV1`] envelope offline against `trusted_keys`, enforcing strict
/// Ed25519 verification, canonical JCS digest equality, and all `ProofLockV1` invariants.
pub fn verify_signed_proof_lock(
    signed: &SignedProofLockV1,
    trusted_keys: &TrustedKeyStore,
) -> Result<VerifiedProofLock, ProofLockError> {
    let pk = trusted_keys.resolve_verified(&signed.signer_key_id)?;
    let jcs = canonicalize_jcs(&signed.proof_lock)?;
    let computed_digest = blake3_digest(jcs.as_bytes());
    if computed_digest != signed.manifest_digest {
        return Err(ProofLockError::ProofLockDigestMismatch {
            expected: computed_digest,
            actual: signed.manifest_digest.clone(),
        });
    }

    let mut payload = Vec::with_capacity(PROOF_LOCK_SIGNING_DOMAIN_SEP.len() + jcs.len());
    payload.extend_from_slice(PROOF_LOCK_SIGNING_DOMAIN_SEP);
    payload.extend_from_slice(jcs.as_bytes());
    verify_ed25519_sig_bytes(&payload, &signed.sig, &pk, "SignedProofLockV1")?;

    let proof_lock_ref = verify_proof_lock(&signed.proof_lock)?;

    let mut tier1_entry_count = 0usize;
    let mut tier2_entry_count = 0usize;
    let mut tier3_entry_count = 0usize;
    for entry in &signed.proof_lock.entries {
        match entry.tier {
            ProofTier::Tier1BehavioralAndMutantPoc => tier1_entry_count += 1,
            ProofTier::Tier2OptionalPluginAutoverus => tier2_entry_count += 1,
            ProofTier::Tier3OptionalPluginLean4 => tier3_entry_count += 1,
        }
    }

    Ok(VerifiedProofLock {
        proof_lock_ref,
        signer_key_id: signed.signer_key_id.clone(),
        tier1_entry_count,
        tier2_entry_count,
        tier3_entry_count,
    })
}

fn is_perfect_vacuity_ratio(ratio: &str) -> bool {
    let mut parts = ratio.split_whitespace();
    let Some(first_token) = parts.next() else {
        return false;
    };
    if let Some(pct_token) = parts.next() {
        if pct_token != "(100.0%)" && pct_token != "(100%)" {
            return false;
        }
        if parts.next().is_some() {
            return false;
        }
    }
    let Some((killed_str, total_str)) = first_token.split_once('/') else {
        return false;
    };
    if killed_str.is_empty()
        || total_str.is_empty()
        || !killed_str.bytes().all(|b| b.is_ascii_digit())
        || !total_str.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let Ok(killed) = killed_str.parse::<u64>() else {
        return false;
    };
    let Ok(total) = total_str.parse::<u64>() else {
        return false;
    };
    total > 0 && killed == total
}
