//! Internal deterministic Ed25519 + RFC 8785 JCS cryptographic helpers.
//!
//! All signatures use domain-separated `domain_sep || JCS(payload)` verified strictly
//! with [`VerifyingKey::verify_strict`] (rejecting malleable or small-order points).

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use ironforge_protocol::{canonicalize_jcs_without_keys, compute_keyid_from_bytes};
use serde::Serialize;

use crate::error::ProofLockError;

/// Canonical wire prefix for single Ed25519 signatures.
pub(crate) const ED25519_SIG_PREFIX: &str = "ed25519:base64url:";

/// Exact length of an unpadded Base64url-encoded 64-byte Ed25519 signature.
const B64URL_64B_LEN: usize = 86;

/// Deterministic in-memory Ed25519 verifying-key registry indexed by `blake3:<hex(vk)>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedKeyStore {
    keys: BTreeMap<String, [u8; 32]>,
}

impl TrustedKeyStore {
    /// Creates an empty [`TrustedKeyStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a 32-byte Ed25519 verifying key under its canonical `blake3:<hex(vk)>` key ID
    /// and returns that key ID.
    pub fn insert_verifying_key(&mut self, public_key: [u8; 32]) -> String {
        let key_id = compute_keyid_from_bytes(&public_key);
        self.keys.insert(key_id.clone(), public_key);
        key_id
    }

    /// Registers a 32-byte Ed25519 verifying key under an explicit key ID (verification will
    /// still enforce that `key_id == compute_keyid_from_bytes(&public_key)`).
    pub fn insert_with_key_id(&mut self, key_id: impl Into<String>, public_key: [u8; 32]) {
        self.keys.insert(key_id.into(), public_key);
    }

    /// Looks up a trusted 32-byte Ed25519 verifying key by key ID and validates its key-ID binding.
    pub fn resolve_verified(&self, key_id: &str) -> Result<[u8; 32], ProofLockError> {
        let pk =
            self.keys
                .get(key_id)
                .copied()
                .ok_or_else(|| ProofLockError::UnknownTrustedKey {
                    key_id: key_id.to_string(),
                })?;
        let expected = compute_keyid_from_bytes(&pk);
        if expected != key_id {
            return Err(ProofLockError::KeyIdMismatch {
                claimed: key_id.to_string(),
                expected,
            });
        }
        Ok(pk)
    }

    /// Returns `true` if no trusted keys are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Returns the number of registered keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }
}

/// Signs `domain_sep || JCS(value without skip_keys)` with Ed25519 and encodes the result as
/// `"ed25519:base64url:<86-char>"`.
pub(crate) fn sign_domain_jcs<T: Serialize>(
    domain_sep: &[u8],
    value: &T,
    skip_keys: &[&str],
    signing_key: &SigningKey,
) -> Result<String, ProofLockError> {
    let payload = build_domain_jcs_payload(domain_sep, value, skip_keys)?;
    let sig = signing_key.sign(&payload);
    Ok(format!(
        "{ED25519_SIG_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    ))
}

/// Verifies `"ed25519:base64url:<86-char>"` strictly against `domain_sep || JCS(value without skip_keys)`.
pub(crate) fn verify_domain_jcs<T: Serialize>(
    domain_sep: &[u8],
    value: &T,
    skip_keys: &[&str],
    sig_str: &str,
    pk_bytes: &[u8; 32],
    context: &'static str,
) -> Result<(), ProofLockError> {
    let payload = build_domain_jcs_payload(domain_sep, value, skip_keys)?;
    verify_ed25519_sig_bytes(&payload, sig_str, pk_bytes, context)
}

/// Signs raw payload bytes with Ed25519 and formats as `"ed25519:base64url:<86-char>"`.
pub(crate) fn sign_ed25519_bytes(payload: &[u8], signing_key: &SigningKey) -> String {
    let sig = signing_key.sign(payload);
    format!(
        "{ED25519_SIG_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    )
}

/// Validates and decodes an `"ed25519:base64url:<86-char>"` wire signature without verifying it.
pub(crate) fn decode_ed25519_sig(sig_str: &str) -> Result<Signature, ProofLockError> {
    let encoded =
        sig_str
            .strip_prefix(ED25519_SIG_PREFIX)
            .ok_or(ProofLockError::InvalidSignatureFormat(
                "expected `ed25519:base64url:` prefix",
            ))?;
    if encoded.len() != B64URL_64B_LEN
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ProofLockError::InvalidSignatureFormat(
            "Ed25519 signature must be exactly 86 unpadded base64url characters",
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ProofLockError::InvalidSignatureFormat("invalid base64url encoding"))?;
    let raw: [u8; 64] = decoded.try_into().map_err(|_| {
        ProofLockError::InvalidSignatureFormat("decoded Ed25519 signature must be 64 bytes")
    })?;
    Ok(Signature::from_bytes(&raw))
}

/// Verifies `"ed25519:base64url:<86-char>"` strictly over arbitrary payload bytes.
pub(crate) fn verify_ed25519_sig_bytes(
    payload: &[u8],
    sig_str: &str,
    pk_bytes: &[u8; 32],
    context: &'static str,
) -> Result<(), ProofLockError> {
    let sig = decode_ed25519_sig(sig_str)?;
    let vk = VerifyingKey::from_bytes(pk_bytes).map_err(|_| ProofLockError::InvalidPublicKey)?;
    if vk.is_weak() {
        return Err(ProofLockError::InvalidPublicKey);
    }
    vk.verify_strict(payload, &sig)
        .map_err(|_| ProofLockError::SignatureVerificationFailed { context })
}

fn build_domain_jcs_payload<T: Serialize>(
    domain_sep: &[u8],
    value: &T,
    skip_keys: &[&str],
) -> Result<Vec<u8>, ProofLockError> {
    let jcs = canonicalize_jcs_without_keys(value, skip_keys)?;
    let mut payload = Vec::with_capacity(domain_sep.len() + jcs.len());
    payload.extend_from_slice(domain_sep);
    payload.extend_from_slice(jcs.as_bytes());
    Ok(payload)
}
