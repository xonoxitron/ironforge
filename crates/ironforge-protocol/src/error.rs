//! Error types for `ironforge-protocol` wire schemas, DSSE signing/verification, and builders.

use thiserror::Error;

/// Errors produced by `ironforge-protocol` validation, hashing, and DSSE operations.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// RFC 8785 JCS canonicalization failed.
    #[error("RFC 8785 JCS canonicalization error: {0}")]
    Jcs(#[from] intentseal_verify::JcsError),

    /// JSON serialization or deserialization failed.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Underlying `IntentSeal/v1` verification error.
    #[error("IntentSeal/v1 error: {0}")]
    IntentSeal(#[from] intentseal_verify::IntentSealError),

    /// Document schema, `_type`, or `predicateType` does not match the canonical URI.
    #[error("invalid schema/type identifier: expected `{expected}`, got `{actual}`")]
    InvalidSchema {
        /// Expected canonical schema string or URI.
        expected: &'static str,
        /// Actual value encountered.
        actual: String,
    },

    /// DSSE envelope `payloadType` is not `"application/vnd.in-toto+json"`.
    #[error("invalid DSSE payloadType: expected `{expected}`, got `{actual}`")]
    InvalidPayloadType {
        /// Expected DSSE payload type.
        expected: &'static str,
        /// Actual DSSE payload type.
        actual: String,
    },

    /// Standard Base64 decoding failed on a DSSE field.
    #[error("invalid standard Base64 encoding: {0}")]
    InvalidBase64(&'static str),

    /// Prefixed cryptographic digest string failed format validation.
    #[error("invalid digest format for `{field}`: `{value}`")]
    InvalidDigestFormat {
        /// Name of the field carrying the digest.
        field: &'static str,
        /// Offending digest string.
        value: String,
    },

    /// Fixed-length lowercase hexadecimal string failed validation.
    #[error("invalid lowercase hex for `{field}` (expected {expected_len} chars): `{actual}`")]
    InvalidHexField {
        /// Name of the field.
        field: &'static str,
        /// Expected ASCII character length.
        expected_len: usize,
        /// Offending string value.
        actual: String,
    },

    /// `BuildTrustBundleStatement.subject` is empty.
    #[error("BuildTrustBundleStatement must contain at least one subject")]
    EmptySubjects,

    /// Required subject digest algorithm is missing.
    #[error("subject[0] is missing required `{0}` digest entry")]
    MissingSubjectDigest(&'static str),

    /// DSSE envelope contains zero signatures.
    #[error("DSSE envelope contains no signatures")]
    EmptySignatures,

    /// No signature in the DSSE envelope resolved to a trusted key.
    #[error("DSSE envelope contains no signature from a trusted keyid")]
    NoTrustedSignature,

    /// Claimed DSSE `keyid` does not equal `blake3:<hex(verifying_key)>`.
    #[error("DSSE keyid mismatch: claimed `{claimed}`, expected `{expected}`")]
    KeyIdMismatch {
        /// Key ID claimed in the DSSE signature entry.
        claimed: String,
        /// Expected key ID derived from the resolved 32-byte public key.
        expected: String,
    },

    /// Resolved 32-byte verifying key is not a valid Ed25519 curve point.
    #[error("resolved public key bytes do not form a valid Ed25519 verifying key")]
    InvalidPublicKey,

    /// Strict Ed25519 verification (`verify_strict`) failed on a DSSE signature.
    #[error("DSSE Ed25519 strict signature verification failed")]
    SignatureVerificationFailed,

    /// Hard ban triggered: an AI-authored acceptance spec was supplied to `proof.lock`.
    #[error("forbidden AI-authored acceptance spec rejected for target `{target_id}`")]
    ForbiddenAiAuthoredSpec {
        /// Target identifier whose spec origin was forbidden.
        target_id: String,
    },

    /// `ProofLockV1` entry failed deterministic completeness or invariant validation.
    #[error("invalid proof.lock entry for `{target_id}`: {reason}")]
    InvalidProofLockEntry {
        /// Target identifier that failed validation.
        target_id: String,
        /// Human-readable reason for rejection.
        reason: &'static str,
    },

    /// `ObservedEdge` record failed schema or field validation.
    #[error("invalid ObservedEdge record: {0}")]
    InvalidObservedEdge(&'static str),

    /// `ContextLockV1` failed schema or policy validation.
    #[error("invalid context.lock document: {0}")]
    InvalidContextLock(&'static str),

    /// `ironforge.toml` declarative configuration failed schema or guardrail validation.
    #[error("invalid ironforge.toml configuration: {0}")]
    InvalidConfig(String),

    /// CycloneDX 1.6 SBOM failed deterministic schema or referential-integrity validation.
    #[error("invalid CycloneDX 1.6 SBOM: {0}")]
    InvalidSbom(String),

    /// `SBM/v1` manifest failed schema or field validation.
    #[error("invalid SBM/v1 manifest: {0}")]
    InvalidSbm(&'static str),

    /// `CAISSON` C7 declassifier identifier failed safe ASCII identifier validation.
    #[error("invalid CAISSON declassifier identifier `{declassifier_id}` (must be 1..=128 chars of [A-Za-z0-9._-] without `..`)")]
    InvalidCaissonDeclassifierId {
        /// Offending declassifier identifier.
        declassifier_id: String,
    },

    /// Ingested OASIS SARIF 2.1.0 document failed schema or size validation.
    #[error("invalid OASIS SARIF 2.1.0 document: {0}")]
    InvalidSarif(String),
}
