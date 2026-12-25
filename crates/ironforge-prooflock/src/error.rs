//! Unified deterministic error types for `ironforge-prooflock` (Gate 3).

use thiserror::Error;

/// Errors returned by `ironforge-prooflock` spec authority checks, diff audits,
/// mutant-PoC oracle execution, and `proof.lock` verification.
#[derive(Debug, Error)]
pub enum ProofLockError {
    /// Underlying `ironforge-protocol` schema or digest error.
    #[error("protocol error: {0}")]
    Protocol(#[from] ironforge_protocol::ProtocolError),

    /// Underlying `IntentSeal/v1` verification or signing error.
    #[error("IntentSeal/v1 error: {0}")]
    IntentSeal(#[from] intentseal_verify::IntentSealError),

    /// RFC 8785 JCS canonicalization failed.
    #[error("RFC 8785 JCS canonicalization error: {0}")]
    Jcs(#[from] intentseal_verify::JcsError),

    /// JSON serialization or deserialization failed.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Hard ban triggered: an AI-authored acceptance specification was submitted.
    #[error("forbidden AI-authored acceptance spec rejected for `{target_id}`: {reason}")]
    ForbiddenAiAuthoredSpec {
        /// Target symbol or rule identifier.
        target_id: String,
        /// Specific policy rule that rejected the spec.
        reason: String,
    },

    /// Specification provenance or metadata failed deterministic validation.
    #[error("invalid specification origin: {reason}")]
    InvalidSpecOrigin {
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Claimed `"blake3:<64-hex>"` digest does not match the hashed specification bytes.
    #[error("specification digest mismatch: expected `{expected}`, got `{actual}`")]
    SpecDigestMismatch {
        /// Recomputed canonical BLAKE3 digest.
        expected: String,
        /// Claimed digest supplied in the envelope.
        actual: String,
    },

    /// `IntentSealV1` carried an action type other than `IRONFORGE_SPEC_LOCK`.
    #[error("invalid IntentSeal action_type: expected `{expected}`, got `{actual}`")]
    InvalidSealActionType {
        /// Required action type.
        expected: &'static str,
        /// Action type present on the envelope.
        actual: String,
    },

    /// `IntentSealV1` did not meet the required out-of-band / quorum tier policy.
    #[error("IntentSeal tier policy violation: {reason}")]
    SealTierPolicyViolation {
        /// Policy requirement that failed.
        reason: &'static str,
    },

    /// `IntentSealV1` target did not cryptographically bind the verified spec digest.
    #[error("IntentSeal does not bind specification digest `{spec_digest}`")]
    SpecNotBoundToSeal {
        /// Canonical BLAKE3 digest of the specification.
        spec_digest: String,
    },

    /// Trusted Ed25519 key could not be resolved for the given key identifier.
    #[error("unknown trusted verifying key `{key_id}`")]
    UnknownTrustedKey {
        /// Key identifier that failed lookup.
        key_id: String,
    },

    /// Claimed key identifier does not match `blake3:<hex(verifying_key)>`.
    #[error("key identifier mismatch: claimed `{claimed}`, expected `{expected}`")]
    KeyIdMismatch {
        /// Key ID declared in the signed artifact.
        claimed: String,
        /// Key ID derived from the resolved 32-byte Ed25519 public key.
        expected: String,
    },

    /// Signature wire string failed strict format or Base64url validation.
    #[error("invalid signature format: {0}")]
    InvalidSignatureFormat(&'static str),

    /// 32-byte public key could not be parsed as a valid Ed25519 point.
    #[error("invalid Ed25519 verifying key bytes")]
    InvalidPublicKey,

    /// Strict Ed25519 signature verification failed.
    #[error("Ed25519 strict signature verification failed for {context}")]
    SignatureVerificationFailed {
        /// Artifact kind whose signature failed verification.
        context: &'static str,
    },

    /// Existing locked security specification was weakened, deleted, or made vacuous.
    #[error(
        "locked security specification tamper detected ({violation_count} violation(s)): {summary}"
    )]
    SpecTamperDetected {
        /// Total number of violations found in the spec diff.
        violation_count: usize,
        /// Short summary of the detected violations.
        summary: String,
    },

    /// Mutant-PoC oracle configuration was out of bounds or invalid.
    #[error("invalid mutant oracle configuration: {reason}")]
    InvalidMutationConfig {
        /// Description of the invalid setting.
        reason: &'static str,
    },

    /// Seed PoC failed to reproduce against the unpatched baseline target.
    #[error("seed PoC did not reproduce on unpatched baseline for `{target_id}`")]
    BaselinePocNotReproduced {
        /// Target identifier under verification.
        target_id: String,
    },

    /// Pluggable subprocess harness failed to spawn or execute cleanly.
    #[error("subprocess patch target error: {detail}")]
    SubprocessError {
        /// Human-readable error context.
        detail: String,
    },

    /// Tier-2/3 offline formal verification certificate failed deterministic validation.
    #[error("invalid formal verification certificate for `{target_id}`: {reason}")]
    InvalidFormalCertificate {
        /// Target symbol identifier.
        target_id: String,
        /// Failure reason.
        reason: String,
    },

    /// `ProofLockV1` manifest contained no entries or invalid top-level fields.
    #[error("proof.lock manifest is empty or missing required metadata: {reason}")]
    EmptyProofLock {
        /// Specific missing metadata description.
        reason: &'static str,
    },

    /// Signed `ProofLockV1` manifest digest did not match recomputed canonical JCS BLAKE3.
    #[error("proof.lock manifest digest mismatch: expected `{expected}`, got `{actual}`")]
    ProofLockDigestMismatch {
        /// Recomputed BLAKE3 digest of `JCS(proof_lock)`.
        expected: String,
        /// Digest recorded in the signed envelope.
        actual: String,
    },

    /// A `ProofLockV1` entry failed end-to-end verification or failed to meet gate thresholds.
    #[error("proof.lock verification failed for `{target_id}`: {reason}")]
    ProofLockVerificationFailed {
        /// Target identifier.
        target_id: String,
        /// Human-readable reason.
        reason: String,
    },
}
