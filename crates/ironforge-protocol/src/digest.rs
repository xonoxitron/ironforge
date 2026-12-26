//! Canonical BLAKE3, SHA-256, and Merkle digest helpers obeying IRONFORGE wire invariants.

use intentseal_verify::canonicalize_jcs;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::error::ProtocolError;

/// Prefix for canonical 71-byte BLAKE3 digest strings (`"blake3:<64-lowercase-hex>"`).
pub const BLAKE3_PREFIX: &str = "blake3:";

/// Prefix for canonical 71-byte SHA-256 digest strings (`"sha256:<64-lowercase-hex>"`).
pub const SHA256_PREFIX: &str = "sha256:";

/// Minimum buffer size (128 KiB) at which [`blake3_digest`] switches to `blake3/rayon`
/// multi-threaded SIMD chunk hashing (inheriting any active Rayon thread pool).
const BLAKE3_RAYON_THRESHOLD_BYTES: usize = 128 * 1024;

/// Computes `"blake3:<64-lowercase-hex>"` over arbitrary bytes.
///
/// Uses native SIMD BLAKE3 and automatically parallelizes inputs `>= 128 KiB` via
/// `blake3::Hasher::update_rayon` (bit-identical to single-threaded BLAKE3).
#[must_use]
pub fn blake3_digest(bytes: &[u8]) -> String {
    let hash = if bytes.len() >= BLAKE3_RAYON_THRESHOLD_BYTES {
        let mut hasher = blake3::Hasher::new();
        hasher.update_rayon(bytes);
        hasher.finalize()
    } else {
        blake3::hash(bytes)
    };
    format!("{BLAKE3_PREFIX}{}", hex::encode(hash.as_bytes()))
}

/// Computes `"sha256:<64-lowercase-hex>"` over arbitrary bytes.
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    format!("{SHA256_PREFIX}{}", hex::encode(hash))
}

/// Computes `"blake3:<64-lowercase-hex>"` over the RFC 8785 JCS representation of `value`.
pub fn jcs_blake3_digest<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    let jcs = canonicalize_jcs(value)?;
    Ok(blake3_digest(jcs.as_bytes()))
}

/// Computes a deterministic domain-separated BLAKE3 Merkle root (`"blake3:<64-lowercase-hex>"`)
/// over an ordered or unordered slice of leaf items.
///
/// Leaves are sorted lexicographically by UTF-8 bytes before hashing with domain prefixes
/// (`0x00` for leaves, `0x01` for internal nodes) to prevent second-preimage attacks.
#[must_use]
pub fn blake3_merkle_root(leaves: &[&str]) -> String {
    if leaves.is_empty() {
        let mut h = blake3::Hasher::new();
        h.update(b"ironforge.merkle.empty.v1\0");
        return format!("{BLAKE3_PREFIX}{}", hex::encode(h.finalize().as_bytes()));
    }

    let mut sorted: Vec<&str> = leaves.to_vec();
    sorted.sort_unstable();

    let mut level: Vec<[u8; 32]> = sorted
        .into_iter()
        .map(|leaf| {
            let mut h = blake3::Hasher::new();
            h.update(&[0x00]);
            h.update(leaf.as_bytes());
            *h.finalize().as_bytes()
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            let mut h = blake3::Hasher::new();
            h.update(&[0x01]);
            h.update(&chunk[0]);
            if chunk.len() == 2 {
                h.update(&chunk[1]);
            } else {
                h.update(&chunk[0]);
            }
            next.push(*h.finalize().as_bytes());
        }
        level = next;
    }

    format!("{BLAKE3_PREFIX}{}", hex::encode(level[0]))
}

/// Returns `true` if `value` has exact format `<prefix><64-lowercase-hex>`.
#[must_use]
pub fn is_valid_prefixed_digest(value: &str, prefix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .is_some_and(|rest| is_valid_lowercase_hex(rest, 64))
}

/// Returns `true` if `value` is strictly `expected_len` lowercase hexadecimal ASCII characters.
#[must_use]
pub fn is_valid_lowercase_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
