//! Canonical `proof.lock` (`ironforge.proof.lock/v1`) schema for IRONFORGE Gate 3.
//!
//! Enforces the hard ban on AI-authored acceptance specifications (`NO_AI_AUTHORED_SPECS`),
//! binding Tier-1 Mutant-PoC differential results and optional Tier-2/3 offline proof certificates
//! to exact target AST digests.

use intentseal_verify::canonicalize_jcs;
use serde::{Deserialize, Serialize};

use crate::bundle::ProofLockRef;
use crate::digest::{blake3_digest, is_valid_prefixed_digest, BLAKE3_PREFIX};
use crate::error::ProtocolError;

/// Canonical schema identifier for `proof.lock`.
pub const PROOF_LOCK_SCHEMA_V1: &str = "ironforge.proof.lock/v1";

/// Immutable spec authority policy enforced by Gate 3 (bans AI-authored specs).
pub const SPEC_AUTHORITY_POLICY_NO_AI: &str = "NO_AI_AUTHORED_SPECS";

/// Verification tier recorded for a `proof.lock` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofTier {
    /// Tier-1 zero-LLM behavioral barrier probes and 60–200× Mutant-PoC differential oracle.
    #[serde(rename = "TIER1_BEHAVIORAL_AND_MUTANT_POC")]
    Tier1BehavioralAndMutantPoc,
    /// Optional Tier-2 AutoVerus / VERT Wasm bounded model checking plugin with offline certificate.
    #[serde(rename = "TIER2_OPTIONAL_PLUGIN_AUTOVERUS")]
    Tier2OptionalPluginAutoverus,
    /// Optional Tier-3 Lean 4 / Carcara offline proof kernel certificate.
    #[serde(rename = "TIER3_OPTIONAL_PLUGIN_LEAN4")]
    Tier3OptionalPluginLean4,
}

/// Trust root class of an acceptance specification evaluated by the Spec Authority Gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpecOriginKind {
    /// Human-authored security spec signed out-of-band via `IntentSeal/v1`.
    #[serde(rename = "INTENTSEAL_HUMAN_SPEC")]
    IntentSealHumanSpec,
    /// Signed open CTI Property Pack (executable mutant-PoC harness).
    #[serde(rename = "SIGNED_CTI_PROPERTY_PACK")]
    SignedCtiPropertyPack,
    /// Deterministic reference oracle (e.g., VERT Wasm reference specification).
    #[serde(rename = "VERT_WASM_REFERENCE_ORACLE")]
    VertWasmReferenceOracle,
    /// Explicitly forbidden AI-authored acceptance spec (always rejected by [`ProofLockV1::validate`]).
    #[serde(rename = "AI_AUTHORED")]
    AiAuthored,
}

/// Provenance root of the externally anchored security specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecOrigin {
    /// Specification trust-root category (`AiAuthored` is unconditionally rejected).
    pub kind: SpecOriginKind,
    /// `"blake3:<64-hex>"` digest of the canonical specification artifact.
    pub spec_digest: String,
    /// Optional Rekor transparency log UUID for `IntentSeal/v1`-signed human specs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intentseal_rekor_uuid: Option<String>,
}

/// Outcome of the Spec-Mutant Vacuity & Magic-Literal symbolic audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MagicLiteralAuditStatus {
    /// No collusive magic literals or rare-branch escape hatches detected.
    #[serde(rename = "CLEAN")]
    Clean,
    /// Suspicious rare-branch literal or overfitted disjunction detected.
    #[serde(rename = "SUSPICIOUS_MAGIC_LITERAL")]
    SuspiciousMagicLiteral,
    /// Audit failed outright.
    #[serde(rename = "FAILED")]
    Failed,
}

/// Single target verification entry inside [`ProofLockV1`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofLockEntry {
    /// Stable symbol or barrier target identifier (e.g., `"barrier::authz::verify_tenant_scope"`).
    pub target_id: String,
    /// `"blake3:<64-hex>"` digest of the verified target AST.
    pub target_ast_digest: String,
    /// Proof verification tier.
    pub tier: ProofTier,
    /// Externally anchored specification origin.
    pub spec_origin: SpecOrigin,

    // --- Tier-1 Mutant-PoC & Vacuity fields ---
    /// Spec-mutant vacuity kill summary (e.g., `"44/44 (100.0%)"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vacuity_kill_ratio: Option<String>,
    /// Magic-literal collusive spec audit status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub magic_literal_audit: Option<MagicLiteralAuditStatus>,
    /// Total number of adversarial PoC mutations executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutant_poc_runs: Option<u32>,
    /// Number of mutant exploits that bypassed the candidate fix (must be `0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutant_bypass_count: Option<u32>,
    /// Benign traffic differential divergence ratio (must be `0.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub benign_differential_divergence: Option<f64>,

    // --- Optional Tier-2/3 Offline Proof Certificate fields ---
    /// Compact offline certificate format (e.g., `"alethe-carcara-v1"`, `"lean4-export-v1"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_format: Option<String>,
    /// `"blake3:<64-hex>"` digest of the offline proof certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_digest: Option<String>,
    /// Whether runtime precondition shims were emitted at unverified polyglot FFI boundaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precondition_shims_emitted: Option<bool>,
    /// Offline certificate verification latency in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_check_ms: Option<u64>,
}

/// Complete `ironforge.proof.lock/v1` adversarial proof manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofLockV1 {
    /// Must equal [`PROOF_LOCK_SCHEMA_V1`] (`"ironforge.proof.lock/v1"`).
    pub schema: String,
    /// Git commit SHA whose targets are bound in `entries`.
    pub commit_sha: String,
    /// Must equal [`SPEC_AUTHORITY_POLICY_NO_AI`] (`"NO_AI_AUTHORED_SPECS"`).
    pub spec_authority_policy: String,
    /// Verified target proof entries.
    pub entries: Vec<ProofLockEntry>,
}

impl ProofLockV1 {
    /// Serializes this `proof.lock` manifest into canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }

    /// Computes `"blake3:<64-hex>"` over the canonical RFC 8785 JCS representation.
    pub fn compute_digest(&self) -> Result<String, ProtocolError> {
        let jcs = self.to_canonical_jcs()?;
        Ok(blake3_digest(jcs.as_bytes()))
    }

    /// Validates all Spec Authority Gate and Tier-1/Tier-2/Tier-3 invariants.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema != PROOF_LOCK_SCHEMA_V1 {
            return Err(ProtocolError::InvalidSchema {
                expected: PROOF_LOCK_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        if self.spec_authority_policy != SPEC_AUTHORITY_POLICY_NO_AI {
            return Err(ProtocolError::InvalidSchema {
                expected: SPEC_AUTHORITY_POLICY_NO_AI,
                actual: self.spec_authority_policy.clone(),
            });
        }
        if self.commit_sha.trim().is_empty() {
            return Err(ProtocolError::InvalidProofLockEntry {
                target_id: "<manifest>".to_string(),
                reason: "commit_sha must not be empty",
            });
        }
        for entry in &self.entries {
            if entry.target_id.trim().is_empty() {
                return Err(ProtocolError::InvalidProofLockEntry {
                    target_id: entry.target_id.clone(),
                    reason: "target_id must not be empty",
                });
            }
            if entry.spec_origin.kind == SpecOriginKind::AiAuthored {
                return Err(ProtocolError::ForbiddenAiAuthoredSpec {
                    target_id: entry.target_id.clone(),
                });
            }
            if !is_valid_prefixed_digest(&entry.target_ast_digest, BLAKE3_PREFIX) {
                return Err(ProtocolError::InvalidDigestFormat {
                    field: "entries[].target_ast_digest",
                    value: entry.target_ast_digest.clone(),
                });
            }
            if !is_valid_prefixed_digest(&entry.spec_origin.spec_digest, BLAKE3_PREFIX) {
                return Err(ProtocolError::InvalidDigestFormat {
                    field: "entries[].spec_origin.spec_digest",
                    value: entry.spec_origin.spec_digest.clone(),
                });
            }
            match entry.tier {
                ProofTier::Tier1BehavioralAndMutantPoc => {
                    if entry.magic_literal_audit != Some(MagicLiteralAuditStatus::Clean) {
                        return Err(ProtocolError::InvalidProofLockEntry {
                            target_id: entry.target_id.clone(),
                            reason: "Tier-1 entry requires magic_literal_audit == CLEAN",
                        });
                    }
                    if entry.mutant_bypass_count != Some(0) {
                        return Err(ProtocolError::InvalidProofLockEntry {
                            target_id: entry.target_id.clone(),
                            reason: "Tier-1 entry requires mutant_bypass_count == 0",
                        });
                    }
                    if entry.mutant_poc_runs.unwrap_or(0) == 0 {
                        return Err(ProtocolError::InvalidProofLockEntry {
                            target_id: entry.target_id.clone(),
                            reason: "Tier-1 entry requires mutant_poc_runs >= 1",
                        });
                    }
                    let divergence = entry.benign_differential_divergence.unwrap_or(f64::NAN);
                    if !divergence.is_finite() || divergence != 0.0 {
                        return Err(ProtocolError::InvalidProofLockEntry {
                            target_id: entry.target_id.clone(),
                            reason: "Tier-1 entry requires benign_differential_divergence == 0.0",
                        });
                    }
                }
                ProofTier::Tier2OptionalPluginAutoverus | ProofTier::Tier3OptionalPluginLean4 => {
                    if entry.certificate_format.as_deref().unwrap_or("").is_empty() {
                        return Err(ProtocolError::InvalidProofLockEntry {
                            target_id: entry.target_id.clone(),
                            reason: "Tier-2/3 entry requires non-empty certificate_format",
                        });
                    }
                    let cert_digest = entry.certificate_digest.as_deref().unwrap_or("");
                    if !is_valid_prefixed_digest(cert_digest, BLAKE3_PREFIX) {
                        return Err(ProtocolError::InvalidDigestFormat {
                            field: "entries[].certificate_digest",
                            value: cert_digest.to_string(),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Validates this `proof.lock` document and produces a [`ProofLockRef`] for
    /// [`crate::BuildTrustBundlePredicate::proof_lock`].
    pub fn to_proof_lock_ref(&self) -> Result<ProofLockRef, ProtocolError> {
        let digest = self.compute_digest()?;
        let verified = self.validate().is_ok() && !self.entries.is_empty();
        Ok(ProofLockRef { digest, verified })
    }
}
