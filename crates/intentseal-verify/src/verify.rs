//! Deterministic `#![no_std]` + `alloc` verifier for `IntentSeal/v1` envelopes.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::error::IntentSealError;
use crate::jcs::{canonicalize_jcs, canonicalize_jcs_without_keys};
use crate::types::{
    ActionTier, Constraints, IntentSealV1, QuorumScheme, VerifiedSeal, DEFAULT_MAX_CLOCK_SKEW_SEC,
    INTENTSEAL_DOMAIN_SEP, INTENTSEAL_SCHEMA_V1, MIN_NONCE_BYTES,
};

const NONCE_PREFIX: &str = "base64url:";
const SIG_PREFIX_SINGLE: &str = "ed25519:base64url:";
const SIG_PREFIX_FROST: &str = "frost-ed25519:base64url:";
const SIG_PREFIX_MULTISIG: &str = "ed25519-multisig:";
const SIG_PART_PREFIX: &str = "base64url:";
const B64URL_64B_LEN: usize = 86;

/// Trait resolving trusted 32-byte Ed25519 verifying keys for individual signers and FROST groups.
pub trait KeyResolver {
    /// Resolve individual 32-byte Ed25519 verifying key for a signer DID.
    fn resolve_signer_key(&self, signer_did: &str) -> Option<[u8; 32]>;

    /// Resolve 32-byte FROST group verifying key for a quorum
    /// (may inspect `relying_party_origin`, `resource_uri`, and `quorum.signers`).
    fn resolve_frost_group_key(&self, seal: &IntentSealV1) -> Option<[u8; 32]>;
}

/// Deterministic in-memory [`KeyResolver`] backed by [`BTreeMap`] (works in `#![no_std]` + `alloc`).
#[derive(Debug, Clone, Default)]
pub struct StaticKeyResolver {
    signer_keys: BTreeMap<String, [u8; 32]>,
    default_frost_group_key: Option<[u8; 32]>,
    frost_group_keys_by_origin: BTreeMap<String, [u8; 32]>,
}

impl StaticKeyResolver {
    /// Creates an empty [`StaticKeyResolver`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a 32-byte Ed25519 verifying key for a signer DID.
    pub fn insert_signer_key(&mut self, signer_did: impl Into<String>, public_key: [u8; 32]) {
        self.signer_keys.insert(signer_did.into(), public_key);
    }

    /// Registers the default 32-byte FROST group verifying key.
    pub fn set_default_frost_group_key(&mut self, group_public_key: [u8; 32]) {
        self.default_frost_group_key = Some(group_public_key);
    }

    /// Registers a 32-byte FROST group verifying key scoped to a specific `relying_party_origin`.
    pub fn insert_frost_group_key_for_origin(
        &mut self,
        relying_party_origin: impl Into<String>,
        group_public_key: [u8; 32],
    ) {
        self.frost_group_keys_by_origin
            .insert(relying_party_origin.into(), group_public_key);
    }
}

impl KeyResolver for StaticKeyResolver {
    fn resolve_signer_key(&self, signer_did: &str) -> Option<[u8; 32]> {
        self.signer_keys.get(signer_did).copied()
    }

    fn resolve_frost_group_key(&self, seal: &IntentSealV1) -> Option<[u8; 32]> {
        self.frost_group_keys_by_origin
            .get(&seal.target.relying_party_origin)
            .copied()
            .or(self.default_frost_group_key)
    }
}

/// Verification policy parameters for [`verify_intent_seal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Current Unix timestamp in seconds; when `Some`, enforces `iat - max_clock_skew_sec <= now <= exp`.
    pub now_unix_sec: Option<u64>,
    /// Maximum permitted clock skew in seconds when validating `iat` (defaults to `30`).
    pub max_clock_skew_sec: u64,
    /// Optional expected `target.relying_party_origin` to bind the seal to this relying party.
    pub expected_relying_party_origin: Option<&'static str>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            now_unix_sec: None,
            max_clock_skew_sec: DEFAULT_MAX_CLOCK_SKEW_SEC,
            expected_relying_party_origin: None,
        }
    }
}

/// Computes the canonical `"blake3:<64-lowercase-hex>"` digest over `JCS(constraints)`.
pub fn compute_constraint_digest(constraints: &Constraints) -> Result<String, IntentSealError> {
    if !constraints.max_spend_usd.is_finite() || constraints.max_spend_usd < 0.0 {
        return Err(IntentSealError::InvalidMaxSpendUsd(
            constraints.max_spend_usd,
        ));
    }
    let jcs = canonicalize_jcs(constraints)?;
    let hash = blake3::hash(jcs.as_bytes());
    Ok(format!("blake3:{}", hex::encode(hash.as_bytes())))
}

/// Produces the canonical RFC 8785 JCS JSON string of `seal` with `"sig"` and `"rekor_log_index"` removed.
pub fn signing_jcs(seal: &IntentSealV1) -> Result<String, IntentSealError> {
    if !seal.constraints.max_spend_usd.is_finite() || seal.constraints.max_spend_usd < 0.0 {
        return Err(IntentSealError::InvalidMaxSpendUsd(
            seal.constraints.max_spend_usd,
        ));
    }
    Ok(canonicalize_jcs_without_keys(
        seal,
        &["sig", "rekor_log_index"],
    )?)
}

/// Constructs the exact domain-separated signing payload: `b"intentseal/v1\0" || JCS(seal)`.
pub fn signing_payload(seal: &IntentSealV1) -> Result<Vec<u8>, IntentSealError> {
    let jcs = signing_jcs(seal)?;
    let mut payload = Vec::with_capacity(INTENTSEAL_DOMAIN_SEP.len() + jcs.len());
    payload.extend_from_slice(INTENTSEAL_DOMAIN_SEP);
    payload.extend_from_slice(jcs.as_bytes());
    Ok(payload)
}

/// Verifies an [`IntentSealV1`] envelope against all schema, policy, digest, and Ed25519/FROST
/// cryptographic invariants using [`VerifyingKey::verify_strict`].
pub fn verify_intent_seal(
    seal: &IntentSealV1,
    resolver: &dyn KeyResolver,
    opts: &VerifyOptions,
) -> Result<VerifiedSeal, IntentSealError> {
    verify_intent_seal_with_origin(
        seal,
        resolver,
        opts.now_unix_sec,
        opts.max_clock_skew_sec,
        opts.expected_relying_party_origin,
    )
}

/// Variant of [`verify_intent_seal`] accepting a runtime `&str` for `expected_relying_party_origin`.
pub fn verify_intent_seal_with_origin(
    seal: &IntentSealV1,
    resolver: &dyn KeyResolver,
    now_unix_sec: Option<u64>,
    max_clock_skew_sec: u64,
    expected_relying_party_origin: Option<&str>,
) -> Result<VerifiedSeal, IntentSealError> {
    // 1. Schema version check.
    if seal.schema != INTENTSEAL_SCHEMA_V1 {
        return Err(IntentSealError::InvalidSchema {
            expected: INTENTSEAL_SCHEMA_V1,
            actual: seal.schema.clone(),
        });
    }

    // 2. Validity window & optional wall-clock freshness check.
    if seal.exp <= seal.iat {
        return Err(IntentSealError::InvalidValidityWindow {
            iat: seal.iat,
            exp: seal.exp,
        });
    }
    if let Some(now) = now_unix_sec {
        let earliest_valid = seal.iat.saturating_sub(max_clock_skew_sec);
        if now < earliest_valid {
            return Err(IntentSealError::NotYetValid {
                now,
                iat: seal.iat,
                max_clock_skew_sec,
            });
        }
        if now > seal.exp {
            return Err(IntentSealError::Expired { now, exp: seal.exp });
        }
    }

    // 3. Nonce format and minimum entropy check (>= 16 decoded bytes, strict unpadded base64url).
    validate_nonce(&seal.nonce)?;

    // 4. Quantitative constraint sanity & canonical constraint_digest binding.
    let computed_digest = compute_constraint_digest(&seal.constraints)?;
    if seal.target.constraint_digest != computed_digest {
        return Err(IntentSealError::ConstraintDigestMismatch {
            expected: computed_digest,
            actual: seal.target.constraint_digest.clone(),
        });
    }

    // 5. Relying-party origin binding.
    if let Some(expected_origin) = expected_relying_party_origin {
        if seal.target.relying_party_origin != expected_origin {
            return Err(IntentSealError::RelyingPartyOriginMismatch {
                expected: expected_origin.to_string(),
                actual: seal.target.relying_party_origin.clone(),
            });
        }
    }

    // 6. Quorum bounds and signer uniqueness.
    let threshold_m = seal.quorum.threshold_m;
    let participants_n = seal.quorum.participants_n;
    let signer_count = seal.quorum.signers.len();
    if threshold_m < 1
        || threshold_m > participants_n
        || signer_count < usize::from(threshold_m)
        || signer_count > usize::from(participants_n)
    {
        return Err(IntentSealError::InvalidQuorumBounds {
            threshold_m,
            participants_n,
            signer_count,
        });
    }
    let mut seen_signers = BTreeSet::new();
    for signer in &seal.quorum.signers {
        if signer.is_empty() {
            return Err(IntentSealError::EmptySigner);
        }
        if !seen_signers.insert(signer.as_str()) {
            return Err(IntentSealError::DuplicateSigner(signer.clone()));
        }
    }

    // 7. Action-tier policy enforcement.
    match seal.action_tier {
        ActionTier::Tier0Quorum => {
            if !seal.quorum.oob_verified {
                return Err(IntentSealError::TierPolicyViolation(
                    "TIER_0_QUORUM requires quorum.oob_verified == true",
                ));
            }
            if threshold_m < 2 {
                return Err(IntentSealError::TierPolicyViolation(
                    "TIER_0_QUORUM requires quorum.threshold_m >= 2",
                ));
            }
            if seal.quorum.scheme == QuorumScheme::Ed25519Single {
                return Err(IntentSealError::TierPolicyViolation(
                    "TIER_0_QUORUM forbids ED25519_SINGLE scheme",
                ));
            }
        }
        ActionTier::Tier0SingleOob => {
            if !seal.quorum.oob_verified {
                return Err(IntentSealError::TierPolicyViolation(
                    "TIER_0_SINGLE_OOB requires quorum.oob_verified == true",
                ));
            }
        }
        ActionTier::Tier1Standard => {}
    }

    // 8. Canonical signing payload construction & strict Ed25519 verification.
    let payload = signing_payload(seal)?;
    match seal.quorum.scheme {
        QuorumScheme::Ed25519Single => {
            if threshold_m != 1 || signer_count != 1 {
                return Err(IntentSealError::InvalidQuorumBounds {
                    threshold_m,
                    participants_n,
                    signer_count,
                });
            }
            let encoded_sig = seal.sig.strip_prefix(SIG_PREFIX_SINGLE).ok_or(
                IntentSealError::InvalidSignatureFormat("expected `ed25519:base64url:` prefix"),
            )?;
            let sig = decode_b64url_ed25519_sig(encoded_sig)?;
            let signer_did = &seal.quorum.signers[0];
            let pk_bytes = resolver
                .resolve_signer_key(signer_did)
                .ok_or_else(|| IntentSealError::UnknownSignerKey(signer_did.clone()))?;
            verify_ed25519_strict(&pk_bytes, &payload, &sig)?;
        }
        QuorumScheme::FrostEd25519Sha512 => {
            let encoded_sig = seal.sig.strip_prefix(SIG_PREFIX_FROST).ok_or(
                IntentSealError::InvalidSignatureFormat(
                    "expected `frost-ed25519:base64url:` prefix",
                ),
            )?;
            let sig = decode_b64url_ed25519_sig(encoded_sig)?;
            let group_pk_bytes = resolver
                .resolve_frost_group_key(seal)
                .ok_or(IntentSealError::UnknownFrostGroupKey)?;
            verify_ed25519_strict(&group_pk_bytes, &payload, &sig)?;
        }
        QuorumScheme::Ed25519ThresholdMultisig => {
            let body = seal.sig.strip_prefix(SIG_PREFIX_MULTISIG).ok_or(
                IntentSealError::InvalidSignatureFormat("expected `ed25519-multisig:` prefix"),
            )?;
            let parts: Vec<&str> = if body.is_empty() {
                Vec::new()
            } else {
                body.split(',').collect()
            };
            if parts.len() != signer_count {
                return Err(IntentSealError::SignatureCountMismatch {
                    expected: signer_count,
                    actual: parts.len(),
                });
            }
            let mut seen_pubkeys: BTreeSet<[u8; 32]> = BTreeSet::new();
            for (part, signer_did) in parts.iter().zip(seal.quorum.signers.iter()) {
                let encoded_sig = part.strip_prefix(SIG_PART_PREFIX).ok_or(
                    IntentSealError::InvalidSignatureFormat(
                        "each multisig entry must start with `base64url:`",
                    ),
                )?;
                let sig = decode_b64url_ed25519_sig(encoded_sig)?;
                let pk_bytes = resolver
                    .resolve_signer_key(signer_did)
                    .ok_or_else(|| IntentSealError::UnknownSignerKey(signer_did.clone()))?;
                if !seen_pubkeys.insert(pk_bytes) {
                    return Err(IntentSealError::DuplicateSignerKey(signer_did.clone()));
                }
                verify_ed25519_strict(&pk_bytes, &payload, &sig)?;
            }
        }
    }

    let payload_digest = format!("blake3:{}", hex::encode(blake3::hash(&payload).as_bytes()));
    Ok(VerifiedSeal {
        seal_id: seal.seal_id.clone(),
        action_tier: seal.action_tier,
        action_type: seal.action_type,
        scheme: seal.quorum.scheme,
        verified_signers: seal.quorum.signers.clone(),
        constraint_digest: computed_digest,
        signing_payload_digest: payload_digest,
        relying_party_origin: seal.target.relying_party_origin.clone(),
        resource_uri: seal.target.resource_uri.clone(),
        iat: seal.iat,
        exp: seal.exp,
        rekor_log_index: seal.rekor_log_index,
    })
}

fn validate_nonce(nonce: &str) -> Result<(), IntentSealError> {
    let encoded = nonce
        .strip_prefix(NONCE_PREFIX)
        .ok_or(IntentSealError::InvalidNonce(
            "nonce must start with `base64url:`",
        ))?;
    if !is_strict_b64url_chars(encoded) {
        return Err(IntentSealError::InvalidNonce(
            "nonce must use unpadded RFC 4648 §5 base64url characters only",
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| IntentSealError::InvalidNonce("nonce failed base64url decoding"))?;
    if decoded.len() < MIN_NONCE_BYTES {
        return Err(IntentSealError::InvalidNonce(
            "decoded nonce must be at least 16 bytes",
        ));
    }
    Ok(())
}

fn decode_b64url_ed25519_sig(encoded: &str) -> Result<Signature, IntentSealError> {
    if encoded.len() != B64URL_64B_LEN || !is_strict_b64url_chars(encoded) {
        return Err(IntentSealError::InvalidSignatureFormat(
            "Ed25519 signature must be exactly 86 unpadded base64url characters",
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| IntentSealError::InvalidSignatureFormat("invalid base64url encoding"))?;
    let raw: [u8; 64] = decoded.try_into().map_err(|_| {
        IntentSealError::InvalidSignatureFormat("decoded Ed25519 signature must be 64 bytes")
    })?;
    Ok(Signature::from_bytes(&raw))
}

fn is_strict_b64url_chars(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn verify_ed25519_strict(
    pk_bytes: &[u8; 32],
    payload: &[u8],
    sig: &Signature,
) -> Result<(), IntentSealError> {
    let vk = VerifyingKey::from_bytes(pk_bytes).map_err(|_| IntentSealError::InvalidPublicKey)?;
    vk.verify_strict(payload, sig)
        .map_err(|_| IntentSealError::SignatureVerificationFailed)
}
