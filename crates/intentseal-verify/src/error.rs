//! Error types for `IntentSeal/v1` verification and signing (`#![no_std]` + `alloc`).

use alloc::string::String;
use thiserror::Error;

use crate::jcs::JcsError;

/// Errors returned when validating, verifying, or signing an [`crate::IntentSealV1`].
#[derive(Debug, Clone, PartialEq, Error)]
pub enum IntentSealError {
    /// RFC 8785 JCS canonicalization failed.
    #[error("RFC 8785 JCS canonicalization error: {0}")]
    Jcs(#[from] JcsError),

    /// Envelope `schema` does not match `"intentseal/v1"`.
    #[error("invalid IntentSeal schema: expected `{expected}`, got `{actual}`")]
    InvalidSchema {
        /// Expected canonical schema string.
        expected: &'static str,
        /// Actual schema string in the envelope.
        actual: String,
    },

    /// `exp` must be strictly greater than `iat`.
    #[error("invalid seal validity window: exp ({exp}) must be greater than iat ({iat})")]
    InvalidValidityWindow {
        /// Issued-at Unix timestamp (seconds).
        iat: u64,
        /// Expiration Unix timestamp (seconds).
        exp: u64,
    },

    /// Seal is not yet valid at `now` given `max_clock_skew_sec`.
    #[error(
        "seal is not yet valid: now ({now}) < iat ({iat}) - max_clock_skew_sec ({max_clock_skew_sec})"
    )]
    NotYetValid {
        /// Current Unix timestamp (seconds).
        now: u64,
        /// Issued-at Unix timestamp (seconds).
        iat: u64,
        /// Allowed clock skew (seconds).
        max_clock_skew_sec: u64,
    },

    /// Seal has expired (`now > exp`).
    #[error("seal has expired: now ({now}) > exp ({exp})")]
    Expired {
        /// Current Unix timestamp (seconds).
        now: u64,
        /// Expiration Unix timestamp (seconds).
        exp: u64,
    },

    /// Nonce is missing the `"base64url:"` prefix, uses non-canonical encoding, or is `< 16` bytes.
    #[error("invalid nonce: {0}")]
    InvalidNonce(&'static str),

    /// `constraints.max_spend_usd` is NaN, infinite, or negative.
    #[error("invalid constraints.max_spend_usd: {0} (must be finite and >= 0.0)")]
    InvalidMaxSpendUsd(f64),

    /// `target.constraint_digest` does not match `BLAKE3(JCS(constraints))`.
    #[error("constraint_digest mismatch: expected `{expected}`, got `{actual}`")]
    ConstraintDigestMismatch {
        /// Computed canonical constraint digest.
        expected: String,
        /// Digest claimed in `target.constraint_digest`.
        actual: String,
    },

    /// `target.relying_party_origin` does not match the caller's expected relying party.
    #[error("relying_party_origin mismatch: expected `{expected}`, got `{actual}`")]
    RelyingPartyOriginMismatch {
        /// Expected relying party origin.
        expected: String,
        /// Actual origin in `target.relying_party_origin`.
        actual: String,
    },

    /// Quorum parameters violate `1 <= threshold_m <= signers.len() <= participants_n`.
    #[error(
        "invalid quorum bounds: threshold_m={threshold_m}, participants_n={participants_n}, signers={signer_count}"
    )]
    InvalidQuorumBounds {
        /// Required quorum threshold `m`.
        threshold_m: u16,
        /// Total quorum participants `n`.
        participants_n: u16,
        /// Number of signers listed in `quorum.signers`.
        signer_count: usize,
    },

    /// `quorum.signers` contains a duplicate signer DID.
    #[error("duplicate signer DID in quorum.signers: `{0}`")]
    DuplicateSigner(String),

    /// Two distinct signer DIDs in `ED25519_THRESHOLD_MULTISIG` resolved to the same public key.
    #[error("duplicate resolved Ed25519 public key in quorum.signers for DID `{0}`")]
    DuplicateSignerKey(String),

    /// `quorum.signers` contains an empty signer DID.
    #[error("empty signer DID in quorum.signers")]
    EmptySigner,

    /// Action tier policy invariant failed (e.g., missing `oob_verified`, or `TIER_0_QUORUM` with `threshold_m < 2`).
    #[error("action tier policy violation: {0}")]
    TierPolicyViolation(&'static str),

    /// Signature wire format failed strict prefix, character-set, or 64-byte length validation.
    #[error("invalid signature wire format: {0}")]
    InvalidSignatureFormat(&'static str),

    /// Multisig signature count does not match `quorum.signers.len()`.
    #[error("multisig signature count mismatch: expected {expected}, got {actual}")]
    SignatureCountMismatch {
        /// Expected number of signatures (`quorum.signers.len()`).
        expected: usize,
        /// Actual number of signatures present in `sig`.
        actual: usize,
    },

    /// Key resolver could not locate a verifying key for a signer DID.
    #[error("unknown signer verifying key for DID `{0}`")]
    UnknownSignerKey(String),

    /// Key resolver could not locate a FROST group verifying key for this seal.
    #[error("unknown FROST group verifying key for quorum")]
    UnknownFrostGroupKey,

    /// Resolved 32-byte public key is not a valid Ed25519 verifying key.
    #[error("resolved public key bytes do not form a valid Ed25519 verifying key")]
    InvalidPublicKey,

    /// Strict Ed25519 verification (`verify_strict`) rejected the signature.
    #[error("Ed25519 strict signature verification failed")]
    SignatureVerificationFailed,

    /// Signing helper encountered an invalid input or FROST protocol error.
    #[error("IntentSeal signing failed: {0}")]
    SigningFailed(String),
}
