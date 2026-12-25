//! Signing helpers for `IntentSeal/v1` (single Ed25519, threshold multisig, and real RFC 9591
//! FROST Ed25519-SHA512 $M$-of-$N$ quorum signing).
//!
//! Gated behind `#[cfg(feature = "signing")]` (automatically enabled by the `std` feature) so
//! minimal `#![no_std]` verifiers pay zero dependency cost for signing or FROST dealers.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use frost_ed25519 as frost;
use rand_core::{CryptoRng, RngCore};

use crate::error::IntentSealError;
use crate::types::{IntentSealV1, QuorumScheme, MIN_NONCE_BYTES};
use crate::verify::signing_payload;

/// Output of trusted-dealer FROST Ed25519-SHA512 $M$-of-$N$ key generation.
#[derive(Debug, Clone)]
pub struct FrostKeySet {
    /// Per-participant secret key packages indexed by participant [`frost::Identifier`].
    pub key_packages: BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    /// Public key package containing participant shares and the group verifying key.
    pub public_key_package: frost::keys::PublicKeyPackage,
    /// Canonical 32-byte RFC 8032 Ed25519 group verifying key.
    pub group_verifying_key: [u8; 32],
}

/// Encodes raw nonce bytes (`>= 16` bytes) into canonical `"base64url:<unpadded>"` wire format.
pub fn encode_nonce(raw_nonce: &[u8]) -> Result<String, IntentSealError> {
    if raw_nonce.len() < MIN_NONCE_BYTES {
        return Err(IntentSealError::InvalidNonce(
            "raw nonce must be at least 16 bytes",
        ));
    }
    Ok(format!("base64url:{}", URL_SAFE_NO_PAD.encode(raw_nonce)))
}

/// Signs an [`IntentSealV1`] using [`QuorumScheme::Ed25519Single`], populates `seal.sig`, and
/// returns the formatted `"ed25519:base64url:<86-char>"` signature string.
pub fn sign_ed25519_single(
    seal: &mut IntentSealV1,
    signing_key: &SigningKey,
) -> Result<String, IntentSealError> {
    if seal.quorum.scheme != QuorumScheme::Ed25519Single {
        return Err(IntentSealError::SigningFailed(
            "seal.quorum.scheme must be ED25519_SINGLE".to_string(),
        ));
    }
    let payload = signing_payload(seal)?;
    let sig = signing_key.sign(&payload);
    let formatted = format!(
        "ed25519:base64url:{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    );
    seal.sig = formatted.clone();
    Ok(formatted)
}

/// Signs an [`IntentSealV1`] using [`QuorumScheme::Ed25519ThresholdMultisig`], populates
/// `seal.sig`, and returns the formatted `"ed25519-multisig:base64url:..."` signature string.
///
/// The order of `signing_keys` MUST match `seal.quorum.signers`.
pub fn sign_ed25519_multisig(
    seal: &mut IntentSealV1,
    signing_keys: &[&SigningKey],
) -> Result<String, IntentSealError> {
    if seal.quorum.scheme != QuorumScheme::Ed25519ThresholdMultisig {
        return Err(IntentSealError::SigningFailed(
            "seal.quorum.scheme must be ED25519_THRESHOLD_MULTISIG".to_string(),
        ));
    }
    if signing_keys.len() != seal.quorum.signers.len() {
        return Err(IntentSealError::SignatureCountMismatch {
            expected: seal.quorum.signers.len(),
            actual: signing_keys.len(),
        });
    }
    let payload = signing_payload(seal)?;
    let mut parts = Vec::with_capacity(signing_keys.len());
    for key in signing_keys {
        let sig = key.sign(&payload);
        parts.push(format!(
            "base64url:{}",
            URL_SAFE_NO_PAD.encode(sig.to_bytes())
        ));
    }
    let formatted = format!("ed25519-multisig:{}", parts.join(","));
    seal.sig = formatted.clone();
    Ok(formatted)
}

/// Generates a real RFC 9591 FROST Ed25519-SHA512 $M$-of-$N$ key set using trusted-dealer keygen.
pub fn frost_generate_dealer_keys<R: RngCore + CryptoRng>(
    max_signers: u16,
    min_signers: u16,
    rng: &mut R,
) -> Result<FrostKeySet, IntentSealError> {
    let (shares, public_key_package) = frost::keys::generate_with_dealer(
        max_signers,
        min_signers,
        frost::keys::IdentifierList::Default,
        rng,
    )
    .map_err(|e| IntentSealError::SigningFailed(format!("FROST keygen failed: {e}")))?;

    let mut key_packages = BTreeMap::new();
    for (identifier, secret_share) in shares {
        let key_package = frost::keys::KeyPackage::try_from(secret_share)
            .map_err(|e| IntentSealError::SigningFailed(format!("FROST share invalid: {e}")))?;
        key_packages.insert(identifier, key_package);
    }

    let vk_bytes_vec = public_key_package
        .verifying_key()
        .serialize()
        .map_err(|e| IntentSealError::SigningFailed(format!("FROST VK serialize failed: {e}")))?;
    let group_verifying_key: [u8; 32] = vk_bytes_vec
        .try_into()
        .map_err(|_| IntentSealError::SigningFailed("FROST VK was not 32 bytes".to_string()))?;

    Ok(FrostKeySet {
        key_packages,
        public_key_package,
        group_verifying_key,
    })
}

/// Runs a full RFC 9591 FROST Ed25519-SHA512 two-round threshold signing ceremony (Round 1 commit,
/// Round 2 signature shares, and coordinator aggregation) over `seal`, populates `seal.sig`, and
/// returns `"frost-ed25519:base64url:<86-char>"`.
///
/// The resulting 64-byte signature verifies natively under `ed25519-dalek` `verify_strict` using
/// the 32-byte group verifying key.
pub fn sign_frost_ed25519<R: RngCore + CryptoRng>(
    seal: &mut IntentSealV1,
    participant_packages: &[&frost::keys::KeyPackage],
    public_key_package: &frost::keys::PublicKeyPackage,
    rng: &mut R,
) -> Result<String, IntentSealError> {
    if seal.quorum.scheme != QuorumScheme::FrostEd25519Sha512 {
        return Err(IntentSealError::SigningFailed(
            "seal.quorum.scheme must be FROST_ED25519_SHA512".to_string(),
        ));
    }
    if participant_packages.len() < usize::from(seal.quorum.threshold_m) {
        return Err(IntentSealError::InvalidQuorumBounds {
            threshold_m: seal.quorum.threshold_m,
            participants_n: seal.quorum.participants_n,
            signer_count: participant_packages.len(),
        });
    }

    let payload = signing_payload(seal)?;

    // Round 1: each participating signer generates nonces and commitments.
    let mut nonces_map = BTreeMap::new();
    let mut commitments_map = BTreeMap::new();
    for pkg in participant_packages {
        let (nonces, commitments) = frost::round1::commit(pkg.signing_share(), rng);
        nonces_map.insert(*pkg.identifier(), nonces);
        commitments_map.insert(*pkg.identifier(), commitments);
    }

    let signing_package = frost::SigningPackage::new(commitments_map, &payload);

    // Round 2: each participant produces a signature share.
    let mut signature_shares = BTreeMap::new();
    for pkg in participant_packages {
        let nonces = nonces_map.get(pkg.identifier()).ok_or_else(|| {
            IntentSealError::SigningFailed("missing FROST round-1 nonces".to_string())
        })?;
        let share = frost::round2::sign(&signing_package, nonces, pkg).map_err(|e| {
            IntentSealError::SigningFailed(format!("FROST round-2 sign failed: {e}"))
        })?;
        signature_shares.insert(*pkg.identifier(), share);
    }

    // Coordinator aggregates signature shares into a standard 64-byte RFC 8032 Ed25519 signature.
    let group_signature = frost::aggregate(&signing_package, &signature_shares, public_key_package)
        .map_err(|e| IntentSealError::SigningFailed(format!("FROST aggregate failed: {e}")))?;

    let sig_bytes_vec = group_signature.serialize().map_err(|e| {
        IntentSealError::SigningFailed(format!("FROST signature serialize failed: {e}"))
    })?;
    let sig_bytes: [u8; 64] = sig_bytes_vec.try_into().map_err(|_| {
        IntentSealError::SigningFailed("FROST signature was not 64 bytes".to_string())
    })?;

    let formatted = format!(
        "frost-ed25519:base64url:{}",
        URL_SAFE_NO_PAD.encode(sig_bytes)
    );
    seal.sig = formatted.clone();
    Ok(formatted)
}
