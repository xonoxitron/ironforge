//! Protocol #2: `BuildTrustBundle/v1` (`in-toto` Statement v1 + DSSE v1.0 Envelope).
//!
//! Produced by `IRONFORGE` Plane B and consumed by `CAPLOCK`, `BULKHEAD`, and EU CRA 2027
//! compliance verification portals.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use intentseal_verify::canonicalize_jcs;
use serde::{Deserialize, Serialize};

use crate::digest::{
    blake3_digest, is_valid_lowercase_hex, is_valid_prefixed_digest, BLAKE3_PREFIX,
};
use crate::error::ProtocolError;

/// Canonical `in-toto` Statement v1 `_type` URI.
pub const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";

/// Canonical `in-toto` `predicateType` URI for `BuildTrustBundle/v1`.
pub const BUILD_TRUST_BUNDLE_PREDICATE_V1: &str = "https://ironforge.dev/BuildTrustBundle/v1";

/// Canonical DSSE v1.0 `payloadType` for `in-toto` statements.
pub const DSSE_IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// NUL-terminated domain separator used to derive deterministic `CAPLOCK` `agent_checksum`.
pub const AGENT_CHECKSUM_DOMAIN_SEP: &[u8] = b"caplock.checksum.v1\0";

/// Canonical URI prefix for `CAISSON`-compiled C7 zero-import WASI declassifiers pinned inside
/// [`CaplockHandoff::pinned_mcp_manifests`] (rolls seamlessly into `mcp_root` and `agent_checksum`).
pub const CAISSON_DECLASSIFIER_URI_PREFIX: &str = "caisson://declassifier/";

/// Top-level `in-toto` Statement v1 envelope for `BuildTrustBundle/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTrustBundleStatement {
    /// Statement schema URI (must equal [`IN_TOTO_STATEMENT_V1`]).
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Predicate type URI (must equal [`BUILD_TRUST_BUNDLE_PREDICATE_V1`]).
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Attested release artifacts (e.g., OCI image references with `sha256` digests).
    pub subject: Vec<Subject>,
    /// Unified Cognitive-SLSA, `CAPLOCK`, `BULKHEAD`, `proof.lock`, and EU CRA 2027 predicate.
    pub predicate: BuildTrustBundlePredicate,
}

/// `in-toto` subject artifact descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// Artifact name or OCI URI.
    pub name: String,
    /// Map of hash algorithm (`"sha256"`, `"blake3"`, etc.) to lowercase hex digest.
    pub digest: BTreeMap<String, String>,
}

/// Structured predicate payload carried inside [`BuildTrustBundleStatement`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTrustBundlePredicate {
    /// Plane-A/Plane-B Cognitive-SLSA build provenance.
    pub cognitive_slsa: CognitiveSlsa,
    /// Cryptographic handoff consumed by `CAPLOCK` (L7 proxy/token plane).
    pub caplock_handoff: CaplockHandoff,
    /// Cryptographic handoff consumed by `BULKHEAD` (host/kernel containment plane).
    pub bulkhead_handoff: BulkheadHandoff,
    /// Optional externally anchored `proof.lock` digest and verification status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_lock: Option<ProofLockRef>,
    /// EU Cyber Resilience Act (Regulation EU 2024/2847) compliance dossier.
    pub eu_cra_2027_dossier: EuCra2027Dossier,
}

/// Cognitive-SLSA build provenance pinned across Plane A and Plane B.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CognitiveSlsa {
    /// `"blake3:<64-hex>"` digest of the pure unified diff exiting Plane A.
    pub plane_a_diff_digest: String,
    /// `"blake3:<64-hex>"` root digest of `context.lock`.
    pub context_lock_root: String,
    /// `"blake3:<64-hex>"` digest of TR39-sanitized rules/prompt files.
    pub tr39_prompt_digest: String,
    /// `"blake3:<64-hex>"` digest of the `PkgGate` dependency lockfile.
    pub pkggate_lock_digest: String,
    /// Allowlisted coding model digest strings (OpenSSF Model Signing / SHA-256).
    pub allowed_model_digests: Vec<String>,
    /// Immutable identifier of the privileged Plane-B builder runner.
    pub plane_b_builder_id: String,
}

/// `IRONFORGE` → `CAPLOCK` handoff pinning MCP manifests, Tier-0 sinks, and `IntentSeal` refs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaplockHandoff {
    /// Deterministic map of MCP server URI (or `caisson://declassifier/<id>`) to BLAKE3 digest.
    pub pinned_mcp_manifests: BTreeMap<String, String>,
    /// Tier-0 mutating sinks requiring single-use `EBDP/v1` permits.
    pub tier0_ebdp_sinks: Vec<String>,
    /// Transparency log references (e.g., `"rekor://491827341"`) for ratified `IntentSeal/v1` waivers.
    pub intentseal_refs: Vec<String>,
}

impl CaplockHandoff {
    /// Validates and pins a `CAISSON`-compiled C7 WASI declassifier `.wasm` BLAKE3 digest under
    /// `"caisson://declassifier/<declassifier_id>"` inside [`Self::pinned_mcp_manifests`].
    ///
    /// Because `pinned_mcp_manifests` commits directly into [`compute_mcp_root`] and
    /// [`compute_agent_checksum`], pinning a C7 declassifier cryptographically binds it inside
    /// `BuildTrustBundle/v1` without altering the wire schema or existing golden vectors when
    /// omitted.
    pub fn insert_caisson_declassifier_pin(
        &mut self,
        declassifier_id: &str,
        wasm_blake3: &str,
    ) -> Result<String, ProtocolError> {
        let id = declassifier_id.trim();
        if id.is_empty()
            || id.len() > 128
            || id == "."
            || id == ".."
            || id.contains("..")
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(ProtocolError::InvalidCaissonDeclassifierId {
                declassifier_id: declassifier_id.to_string(),
            });
        }
        let digest = wasm_blake3.trim();
        if !is_valid_prefixed_digest(digest, BLAKE3_PREFIX) {
            return Err(ProtocolError::InvalidDigestFormat {
                field: "caplock_handoff.pinned_mcp_manifests[caisson://declassifier/<id>]",
                value: wasm_blake3.to_string(),
            });
        }
        let uri = format!("{CAISSON_DECLASSIFIER_URI_PREFIX}{id}");
        self.pinned_mcp_manifests
            .insert(uri.clone(), digest.to_string());
        Ok(uri)
    }

    /// Iterates over all `CAISSON` C7 declassifier `(declassifier_id, wasm_blake3)` entries
    /// pinned inside [`Self::pinned_mcp_manifests`].
    pub fn caisson_declassifier_pins(&self) -> impl Iterator<Item = (&str, &str)> {
        self.pinned_mcp_manifests.iter().filter_map(|(k, v)| {
            k.strip_prefix(CAISSON_DECLASSIFIER_URI_PREFIX)
                .map(|id| (id, v.as_str()))
        })
    }
}

/// Multi-tenant shared daemon profile preventing collateral min-cut self-DoS inside `BULKHEAD`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedDaemonProfile {
    /// Whether this workload hosts shared multi-tenant connection pools or workers.
    pub is_multitenant: bool,
    /// Connection pools or upstream sockets exempt from process-level min-cut termination.
    pub immutable_pools: Vec<String>,
}

/// Expected benign process-to-sink edge exported to `BULKHEAD`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedServiceEdge {
    /// Executable path or process identifier.
    pub proc: String,
    /// Expected benign sink URIs (`tls://...`, `file:...`, etc.).
    pub allow_sinks: Vec<String>,
}

/// Mapping from Package URL (`purl`) to live RAM-reachable entry symbols for KEV triage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevSymbolEntry {
    /// Package URL (e.g., `"pkg:deb/debian/openssl@3.0.11"`).
    pub purl: String,
    /// ELF/runtime entry symbols exported or reached by this workload.
    pub entry_symbols: Vec<String>,
}

/// `IRONFORGE` → `BULKHEAD` handoff seeding expected runtime edges and RAM-KEV symbol maps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkheadHandoff {
    /// GNU ELF build IDs of binaries produced by Plane B.
    pub elf_build_ids: Vec<String>,
    /// Shared-daemon isolation profile for collateral-capped Airlock min-cut.
    pub shared_daemon_profile: SharedDaemonProfile,
    /// Expected benign process-to-sink edges derived from Gate 2 (`SBM/v1`).
    pub expected_service_edges: Vec<ExpectedServiceEdge>,
    /// Package-to-symbol map supporting live RAM-KEV reachability profiling.
    pub kev_symbol_map: Vec<KevSymbolEntry>,
    /// Optional OCI artifact URI storing the compressed full symbol digest map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_digest_map_oci: Option<String>,
}

/// Reference to Gate 3's externally anchored `proof.lock` verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofLockRef {
    /// `"blake3:<64-hex>"` digest of `JCS(proof.lock)`.
    pub digest: String,
    /// Whether all required proof entries verified cleanly with zero bypasses.
    pub verified: bool,
}

/// EU Cyber Resilience Act (Regulation EU 2024/2847) compliance evidence block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EuCra2027Dossier {
    /// Statutory regulation identifier (canonical: `"EU-2024-2847"`).
    pub regulation: String,
    /// Content-addressed CycloneDX 1.6 SBOM reference (`"cyclonedx-1.6://blake3:<64-hex>"`).
    pub sbom_ref: String,
    /// Optional raw `"blake3:<64-hex>"` digest of the canonical CycloneDX 1.6 SBOM
    /// (mirrors the digest suffix of [`Self::sbom_ref`]).
    ///
    /// Additive in `v0.3.0`: omitted when `None` so `v0.1.0`/`v0.2.0` `BuildTrustBundle/v1`
    /// golden payloads remain 100% byte-for-byte identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_digest: Option<String>,
    /// Content-addressed SPDX 3.0 AI-BOM reference (`"spdx-3.0-ai://blake3:<64-hex>"`).
    pub aibom_ref: String,
    /// Continuous $N$-PR boundary-delta verdict (e.g., `"MONOTONIC_ZERO_UNRATIFIED_EXPANSION"`).
    pub continuous_boundary_delta: String,
    /// Rekor transparency log entry UUID anchoring this release dossier.
    pub rekor_uuid: String,
}

/// Standard `in-toto` DSSE v1.0 cryptographic envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    /// MIME media type of the encoded payload (must be `"application/vnd.in-toto+json"`).
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// Standard padded Base64 (RFC 4648 §4) of RFC 8785 JCS bytes of [`BuildTrustBundleStatement`].
    pub payload: String,
    /// One or more Ed25519 signatures computed over [`dsse_pae`].
    pub signatures: Vec<DsseSignature>,
}

/// Single signature entry inside a [`DsseEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    /// Key identifier: `"blake3:<64-hex-of-32B-ed25519-verifying-key>"`.
    pub keyid: String,
    /// Standard padded Base64 (RFC 4648 §4) of the 64-byte Ed25519 signature over DSSE PAE.
    pub sig: String,
}

/// Verified statement and metadata returned by [`verify_bundle_dsse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundle {
    /// Parsed and schema-validated `BuildTrustBundle/v1` statement.
    pub statement: BuildTrustBundleStatement,
    /// `"blake3:<64-hex>"` digest of the raw canonical payload bytes.
    pub bundle_digest: String,
    /// Trusted `keyid` values whose signatures passed `verify_strict`.
    pub verified_keyids: Vec<String>,
    /// Exact decoded UTF-8 payload bytes signed inside the DSSE envelope.
    pub raw_payload: Vec<u8>,
}

/// Resolver returning trusted 32-byte Ed25519 verifying keys keyed by DSSE `keyid`.
pub trait DsseKeyResolver {
    /// Look up a trusted 32-byte Ed25519 verifying key by its `"blake3:<64-hex>"` `keyid`.
    fn resolve_verifying_key(&self, keyid: &str) -> Option<[u8; 32]>;
}

/// Deterministic in-memory [`DsseKeyResolver`] backed by a [`BTreeMap`].
#[derive(Debug, Clone, Default)]
pub struct StaticDsseKeyResolver {
    keys: BTreeMap<String, [u8; 32]>,
}

impl StaticDsseKeyResolver {
    /// Creates an empty [`StaticDsseKeyResolver`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a trusted 32-byte Ed25519 verifying key under its derived `"blake3:<64-hex>"` `keyid`
    /// and returns that `keyid`.
    pub fn insert_verifying_key(&mut self, public_key: [u8; 32]) -> String {
        let keyid = compute_keyid_from_bytes(&public_key);
        self.keys.insert(keyid.clone(), public_key);
        keyid
    }

    /// Inserts a trusted key under an explicit `keyid` (useful for negative mismatch tests).
    pub fn insert_key_with_id(&mut self, keyid: impl Into<String>, public_key: [u8; 32]) {
        self.keys.insert(keyid.into(), public_key);
    }
}

impl DsseKeyResolver for StaticDsseKeyResolver {
    fn resolve_verifying_key(&self, keyid: &str) -> Option<[u8; 32]> {
        self.keys.get(keyid).copied()
    }
}

/// Computes the exact DSSE v1.0 Pre-Authentication Encoding (PAE) byte vector:
/// `"DSSEv1 " || len(payload_type) || " " || payload_type || " " || len(raw_payload) || " " || raw_payload`.
#[must_use]
pub fn dsse_pae(payload_type: &str, raw_payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        raw_payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + raw_payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(raw_payload);
    out
}

/// Computes the canonical DSSE `keyid` (`"blake3:<64-hex>"`) for an Ed25519 verifying key.
#[must_use]
pub fn compute_keyid(verifying_key: &VerifyingKey) -> String {
    compute_keyid_from_bytes(&verifying_key.to_bytes())
}

/// Computes the canonical DSSE `keyid` (`"blake3:<64-hex>"`) from raw 32-byte Ed25519 public key bytes.
#[must_use]
pub fn compute_keyid_from_bytes(public_key_bytes: &[u8; 32]) -> String {
    blake3_digest(public_key_bytes)
}

/// Validates required `in-toto` Statement v1 and `BuildTrustBundle/v1` invariants.
pub fn validate_statement(statement: &BuildTrustBundleStatement) -> Result<(), ProtocolError> {
    if statement.statement_type != IN_TOTO_STATEMENT_V1 {
        return Err(ProtocolError::InvalidSchema {
            expected: IN_TOTO_STATEMENT_V1,
            actual: statement.statement_type.clone(),
        });
    }
    if statement.predicate_type != BUILD_TRUST_BUNDLE_PREDICATE_V1 {
        return Err(ProtocolError::InvalidSchema {
            expected: BUILD_TRUST_BUNDLE_PREDICATE_V1,
            actual: statement.predicate_type.clone(),
        });
    }
    if statement.subject.is_empty() {
        return Err(ProtocolError::EmptySubjects);
    }
    if let Some(ref sbom_digest) = statement.predicate.eu_cra_2027_dossier.sbom_digest {
        if !is_valid_prefixed_digest(sbom_digest, BLAKE3_PREFIX) {
            return Err(ProtocolError::InvalidDigestFormat {
                field: "predicate.eu_cra_2027_dossier.sbom_digest",
                value: sbom_digest.clone(),
            });
        }
        let expected_ref = format!("cyclonedx-1.6://{sbom_digest}");
        if statement.predicate.eu_cra_2027_dossier.sbom_ref != expected_ref {
            return Err(ProtocolError::InvalidDigestFormat {
                field: "predicate.eu_cra_2027_dossier.sbom_ref",
                value: statement.predicate.eu_cra_2027_dossier.sbom_ref.clone(),
            });
        }
    }
    Ok(())
}

/// Computes `build_trust_bundle_digest = "blake3:<64-hex>"` over RFC 8785 JCS bytes of `statement`.
pub fn compute_bundle_digest(
    statement: &BuildTrustBundleStatement,
) -> Result<String, ProtocolError> {
    let raw_jcs = canonicalize_jcs(statement)?;
    Ok(blake3_digest(raw_jcs.as_bytes()))
}

/// Computes `mcp_root = "blake3:<64-hex>"` over RFC 8785 JCS bytes of `pinned_mcp_manifests`.
pub fn compute_mcp_root(
    pinned_mcp_manifests: &BTreeMap<String, String>,
) -> Result<String, ProtocolError> {
    let jcs = canonicalize_jcs(pinned_mcp_manifests)?;
    Ok(blake3_digest(jcs.as_bytes()))
}

/// Deterministically derives `CAPLOCK`'s `agent_checksum` from a [`BuildTrustBundleStatement`] and
/// the selected `model_id_digest` (e.g., `"anthropic:claude-opus-5.5@sha256:..."`).
pub fn compute_agent_checksum(
    statement: &BuildTrustBundleStatement,
    model_id_digest: &str,
) -> Result<String, ProtocolError> {
    validate_statement(statement)?;
    let raw_sha256 = statement.subject[0]
        .digest
        .get("sha256")
        .ok_or(ProtocolError::MissingSubjectDigest("sha256"))?;
    let artifact_digest = if let Some(hex_part) = raw_sha256.strip_prefix("sha256:") {
        if !is_valid_lowercase_hex(hex_part, 64) {
            return Err(ProtocolError::InvalidDigestFormat {
                field: "subject[0].digest.sha256",
                value: raw_sha256.clone(),
            });
        }
        raw_sha256.clone()
    } else {
        if !is_valid_lowercase_hex(raw_sha256, 64) {
            return Err(ProtocolError::InvalidDigestFormat {
                field: "subject[0].digest.sha256",
                value: raw_sha256.clone(),
            });
        }
        format!("sha256:{raw_sha256}")
    };

    let mcp_root = compute_mcp_root(&statement.predicate.caplock_handoff.pinned_mcp_manifests)?;
    Ok(compute_agent_checksum_from_parts(
        &statement.predicate.cognitive_slsa.tr39_prompt_digest,
        &mcp_root,
        model_id_digest,
        &artifact_digest,
    ))
}

/// Derives `agent_checksum` directly from its four canonical NUL-delimited input strings.
#[must_use]
pub fn compute_agent_checksum_from_parts(
    tr39_prompt_digest: &str,
    mcp_root: &str,
    model_id_digest: &str,
    artifact_digest: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AGENT_CHECKSUM_DOMAIN_SEP);
    hasher.update(tr39_prompt_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(mcp_root.as_bytes());
    hasher.update(b"\0");
    hasher.update(model_id_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(artifact_digest.as_bytes());
    format!("blake3:{}", hex::encode(hasher.finalize().as_bytes()))
}

/// Canonicalizes `statement` via RFC 8785 JCS and wraps it in a signed DSSE v1.0 envelope.
pub fn sign_bundle_dsse(
    statement: &BuildTrustBundleStatement,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, ProtocolError> {
    validate_statement(statement)?;
    let raw_payload = canonicalize_jcs(statement)?.into_bytes();
    let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, &raw_payload);
    let signature = signing_key.sign(&pae);
    let keyid = compute_keyid(&signing_key.verifying_key());

    Ok(DsseEnvelope {
        payload_type: DSSE_IN_TOTO_PAYLOAD_TYPE.to_string(),
        payload: STANDARD.encode(&raw_payload),
        signatures: vec![DsseSignature {
            keyid,
            sig: STANDARD.encode(signature.to_bytes()),
        }],
    })
}

/// Appends an additional Ed25519 DSSE signature to an existing [`DsseEnvelope`].
pub fn add_dsse_signature(
    envelope: &mut DsseEnvelope,
    signing_key: &SigningKey,
) -> Result<(), ProtocolError> {
    if envelope.payload_type != DSSE_IN_TOTO_PAYLOAD_TYPE {
        return Err(ProtocolError::InvalidPayloadType {
            expected: DSSE_IN_TOTO_PAYLOAD_TYPE,
            actual: envelope.payload_type.clone(),
        });
    }
    let raw_payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|_| ProtocolError::InvalidBase64("DSSE payload failed standard Base64 decode"))?;
    let pae = dsse_pae(&envelope.payload_type, &raw_payload);
    let signature = signing_key.sign(&pae);
    envelope.signatures.push(DsseSignature {
        keyid: compute_keyid(&signing_key.verifying_key()),
        sig: STANDARD.encode(signature.to_bytes()),
    });
    Ok(())
}

/// Verifies a DSSE v1.0 [`DsseEnvelope`] carrying a [`BuildTrustBundleStatement`] using strict
/// Ed25519 verification (`verify_strict`), returning the verified statement and BLAKE3 digest.
pub fn verify_bundle_dsse(
    envelope: &DsseEnvelope,
    resolver: &dyn DsseKeyResolver,
) -> Result<VerifiedBundle, ProtocolError> {
    if envelope.payload_type != DSSE_IN_TOTO_PAYLOAD_TYPE {
        return Err(ProtocolError::InvalidPayloadType {
            expected: DSSE_IN_TOTO_PAYLOAD_TYPE,
            actual: envelope.payload_type.clone(),
        });
    }
    if envelope.signatures.is_empty() {
        return Err(ProtocolError::EmptySignatures);
    }

    let raw_payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|_| ProtocolError::InvalidBase64("DSSE payload failed standard Base64 decode"))?;
    let pae = dsse_pae(&envelope.payload_type, &raw_payload);

    let mut verified_keyids = Vec::new();
    let mut last_sig_err: Option<ProtocolError> = None;
    for entry in &envelope.signatures {
        let Some(pk_bytes) = resolver.resolve_verifying_key(&entry.keyid) else {
            continue;
        };

        let expected_keyid = compute_keyid_from_bytes(&pk_bytes);
        if entry.keyid != expected_keyid {
            return Err(ProtocolError::KeyIdMismatch {
                claimed: entry.keyid.clone(),
                expected: expected_keyid,
            });
        }

        let sig_vec = match STANDARD.decode(&entry.sig) {
            Ok(v) => v,
            Err(_) => {
                last_sig_err = Some(ProtocolError::InvalidBase64(
                    "DSSE signature failed standard Base64 decode",
                ));
                continue;
            }
        };
        let sig_bytes: [u8; 64] = match sig_vec.try_into() {
            Ok(arr) => arr,
            Err(_) => {
                last_sig_err = Some(ProtocolError::InvalidBase64(
                    "DSSE signature must decode to 64 bytes",
                ));
                continue;
            }
        };
        let sig = Signature::from_bytes(&sig_bytes);
        let vk = match VerifyingKey::from_bytes(&pk_bytes) {
            Ok(v) => v,
            Err(_) => {
                last_sig_err = Some(ProtocolError::InvalidPublicKey);
                continue;
            }
        };
        if vk.verify_strict(&pae, &sig).is_err() {
            last_sig_err = Some(ProtocolError::SignatureVerificationFailed);
            continue;
        }
        if !verified_keyids.contains(&entry.keyid) {
            verified_keyids.push(entry.keyid.clone());
        }
    }

    if verified_keyids.is_empty() {
        return Err(last_sig_err.unwrap_or(ProtocolError::NoTrustedSignature));
    }

    let statement: BuildTrustBundleStatement = serde_json::from_slice(&raw_payload)?;
    validate_statement(&statement)?;

    let bundle_digest = blake3_digest(&raw_payload);
    Ok(VerifiedBundle {
        statement,
        bundle_digest,
        verified_keyids,
        raw_payload,
    })
}
