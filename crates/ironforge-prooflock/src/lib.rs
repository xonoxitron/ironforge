//! # `ironforge-prooflock` (Gate 3)
//!
//! Externally-Anchored Defensive Proof-Gate & Offline `proof.lock` Verifier.
//! Eliminates PoC-only overfitted patches and agent-verifier collusion without introducing
//! runtime LLMs into the Trusted Computing Base.
//!
//! ## Modules
//! - [`spec_authority`] - **Spec Authority Gate (`NO_AI_AUTHORED_SPECS`)** & locked-spec diff
//!   tamper guard. Bans AI-authored specifications unconditionally and anchors every security
//!   invariant to one of four roots: out-of-band human / FROST quorum `IntentSeal/v1`
//!   (`IRONFORGE_SPEC_LOCK`), signed external CTI Property Packs, verified `BULKHEAD` sanitized
//!   reproducers, or deterministic memory-safety reference oracles.
//! - [`magic_audit`] - **Magic-Literal & Overfitted Patch Auditor**. Deterministic diff analyzer
//!   rejecting hardcoded seed literals, single-input equality guards, narrow exact-match regexes,
//!   disabled security assertions, and collusive rare-branch disjunctions.
//! - [`mutant_oracle`] - **Tier-1 Deterministic Property-Mutation Differential Oracle &
//!   Spec-Mutant Vacuity Killer**. Generates 60–200 encoding, canonicalization, parser-differential,
//!   and numeric-boundary variants via seeded `ChaCha20Rng`, evaluates pre-fix baseline and patched
//!   targets via [`PatchTarget`] (in-process closures or timeout-bounded subprocesses), and proves
//!   non-vacuity with [`verify_spec_non_vacuous`].
//! - [`proof_lock`] - **Signed `ProofLockV1` & Offline Tier-2/3 Formal Certificate Verifier**.
//!   Builds, Ed25519-signs, and verifies `ironforge.proof.lock/v1` manifests and detached
//!   AutoVerus/VERT/Carcara/Lean 4/`CAISSON` dual-lineage offline certificates, outputting a
//!   [`ironforge_protocol::ProofLockRef`].
//! - [`crypto`] - Strict Ed25519 (`verify_strict`) + RFC 8785 JCS signing and [`TrustedKeyStore`].
//! - [`error`] - Unified deterministic [`ProofLockError`] enum.

#![forbid(unsafe_code)]

pub mod crypto;
pub(crate) mod diff_util;
pub mod error;
pub mod magic_audit;
pub mod mutant_oracle;
pub mod proof_lock;
pub mod spec_authority;

pub use crate::crypto::TrustedKeyStore;
pub use crate::error::ProofLockError;
pub use crate::magic_audit::{
    audit_patch_diff, audit_patch_diff_bytes, MagicAuditConfig, MagicAuditFinding,
    MagicAuditFindingKind, MagicAuditReport, MagicAuditSeverity,
};
pub use crate::mutant_oracle::{
    standard_fault_mutants, verify_mutant_oracle_non_vacuous, verify_spec_non_vacuous,
    BenignFailure, BypassWitness, FaultMutant, FnPatchTarget, MutantCase, MutantGenerator,
    MutantOracle, MutantOracleConfig, MutantOracleReport, MutationStrategy, PatchTarget,
    PersistentSubprocessPatchTarget, PropertyClass, SubprocessPatchTarget, SyncPatchTarget,
    TargetOutcome, VacuityReport, DEFAULT_MUTATION_COUNT, DEFAULT_PRNG_SEED,
    MAX_PERSISTENT_WORKERS, MAX_STANDARD_MUTATIONS, MAX_UNBOUNDED_MUTATIONS,
    MIN_STANDARD_MUTATIONS,
};
pub use crate::proof_lock::{
    sign_proof_lock, verify_proof_lock, verify_proof_lock_with_certificates,
    verify_signed_proof_lock, FormalCertificateV1, ProofLockBuilder, SignedProofLockV1,
    VerifiedProofLock, ALLOWED_FORMAL_CERT_FORMATS, FORMAL_CERT_SCHEMA_V1,
    FORMAL_CERT_SIGNING_DOMAIN_SEP, PROOF_LOCK_SIGNING_DOMAIN_SEP,
};
pub use crate::spec_authority::{
    audit_spec_diff, enforce_spec_diff_integrity, verify_spec_authority, AuthorizedSpecRootKind,
    BulkheadReproducerEnvelope, CtiCorpusKind, DeterministicInvariantClass,
    DeterministicInvariantOracle, SignedCtiPack, SpecAuthorityPolicy, SpecAuthoritySubmission,
    SpecDiffAuditReport, SpecTamperKind, SpecTamperViolation, SpecTrustRoots,
    VerifiedSpecAuthority, BULKHEAD_REPRODUCER_DOMAIN_SEP, CTI_PACK_DOMAIN_SEP,
    DEFAULT_MAX_BULKHEAD_REPRODUCER_AGE_SEC, DEFAULT_MAX_CTI_PACK_AGE_SEC,
};

/// Gate 3 identifier.
pub const GATE_NAME: &str = "ironforge-prooflock";

/// Immutable spec authority policy enforced by Gate 3.
pub const SPEC_AUTHORITY_POLICY: &str = "NO_AI_AUTHORED_SPECS";

/// Returns the canonical `proof.lock` schema version emitted by Gate 3.
#[must_use]
pub const fn proof_lock_schema() -> &'static str {
    ironforge_protocol::PROOF_LOCK_SCHEMA_V1
}

/// Returns the canonical `BuildTrustBundle/v1` predicateType URI.
#[must_use]
pub const fn build_trust_bundle_predicate() -> &'static str {
    ironforge_protocol::BUILD_TRUST_BUNDLE_PREDICATE_V1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prooflock_constants_enforce_spec_ban() {
        assert_eq!(GATE_NAME, "ironforge-prooflock");
        assert_eq!(SPEC_AUTHORITY_POLICY, "NO_AI_AUTHORED_SPECS");
        assert_eq!(proof_lock_schema(), "ironforge.proof.lock/v1");
        assert_eq!(
            build_trust_bundle_predicate(),
            "https://ironforge.dev/BuildTrustBundle/v1"
        );
    }
}
