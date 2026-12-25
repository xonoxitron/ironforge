//! Spec Authority Gate (`NO_AI_AUTHORED_SPECS`) & Locked-Spec Diff Tamper Guard.
//!
//! Enforces the **hard ban on AI-authored acceptance specifications** (defeating 94%
//! unprompted agent-verifier collusion): every security invariant must trace back to one
//! of four cryptographically or deterministically anchored authority roots:
//! 1. Out-of-band human / FROST quorum [`IntentSealV1`] with [`ActionType::IronforgeSpecLock`]
//! 2. Signed external CTI / CISA-KEV Property Pack ([`SignedCtiPack`])
//! 3. Verified `BULKHEAD` sanitized production reproducer ([`BulkheadReproducerEnvelope`])
//! 4. Deterministic VERT / memory-safety reference oracle ([`DeterministicInvariantOracle`])
//!
//! Also audits diffs against existing locked specifications to reject any PR attempting to
//! weaken, relax, delete, comment out, or inject vacuous preconditions (`assume(false)`,
//! `if input == "exact_poc"`) into a locked spec without an out-of-band `IntentSeal/v1`.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use intentseal_verify::{
    verify_intent_seal_with_origin, ActionTier, ActionType, IntentSealV1, KeyResolver,
    StaticKeyResolver, VerifiedSeal, DEFAULT_MAX_CLOCK_SKEW_SEC,
};
use ironforge_protocol::{
    blake3_digest, compute_keyid, is_valid_prefixed_digest, SpecOrigin, SpecOriginKind,
    BLAKE3_PREFIX,
};
use serde::{Deserialize, Serialize};

use crate::crypto::{sign_domain_jcs, verify_domain_jcs, TrustedKeyStore};
use crate::error::ProofLockError;

/// Domain separator for signed CTI / CISA-KEV Property Pack signatures.
pub const CTI_PACK_DOMAIN_SEP: &[u8] = b"ironforge-cti-pack/v1\0";

/// Domain separator for signed `BULKHEAD` sanitized reproducer envelopes.
pub const BULKHEAD_REPRODUCER_DOMAIN_SEP: &[u8] = b"ironforge-bulkhead-reproducer/v1\0";

/// Default maximum age (90 days) for signed CTI property packs when `now_unix_sec` is enforced.
pub const DEFAULT_MAX_CTI_PACK_AGE_SEC: u64 = 90 * 86_400;

/// Default maximum age (30 days) for signed `BULKHEAD` reproducers when `now_unix_sec` is enforced.
pub const DEFAULT_MAX_BULKHEAD_REPRODUCER_AGE_SEC: u64 = 30 * 86_400;

/// Classification of the four authorized specification roots (plus forbidden AI origin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorizedSpecRootKind {
    /// Out-of-band human or FROST quorum `IntentSeal/v1` with `IRONFORGE_SPEC_LOCK`.
    IntentSealHumanQuorum,
    /// Signed external CTI / CISA-KEV Property Pack corpus.
    SignedCtiCorpus,
    /// Verified `BULKHEAD` sanitized production reproducer telemetry.
    BulkheadSanitizedReproducer,
    /// Deterministic VERT Wasm or memory-safety reference invariant oracle.
    DeterministicMemorySafetyInvariant,
}

/// External threat-intelligence corpus category for [`SignedCtiPack`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CtiCorpusKind {
    /// CISA Known Exploited Vulnerabilities (KEV) property pack.
    #[serde(rename = "CISA_KEV")]
    CisaKev,
    /// Signed open CTI Property Pack (executable mutant-PoC harness).
    #[serde(rename = "SIGNED_CTI_PROPERTY_PACK")]
    SignedCtiPropertyPack,
    /// Signed OSS / vendor security advisory property pack.
    #[serde(rename = "OSS_SECURITY_ADVISORY")]
    OssSecurityAdvisory,
}

/// Cryptographically signed external CTI / CISA-KEV specification property pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCtiPack {
    /// Unique property pack identifier (e.g., `"cisa-kev-2026-0042"`).
    pub pack_id: String,
    /// Threat-intelligence corpus classification.
    pub corpus_kind: CtiCorpusKind,
    /// Canonical source URI (e.g., `"cisa-kev://CVE-2026-1234"`).
    pub source_uri: String,
    /// Associated CVE identifiers covered by this property pack.
    #[serde(default)]
    pub cve_ids: Vec<String>,
    /// Publisher Ed25519 key ID (`"blake3:<64-hex>"`).
    pub publisher_key_id: String,
    /// `"blake3:<64-hex>"` digest of the canonical specification bytes.
    pub spec_digest: String,
    /// Publication Unix timestamp in seconds.
    pub issued_at_unix: u64,
    /// Detached Ed25519 signature (`"ed25519:base64url:<86-char>"`).
    pub sig: String,
}

impl SignedCtiPack {
    /// Signs this CTI property pack using `signing_key`, populating `publisher_key_id` and `sig`.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<String, ProofLockError> {
        self.publisher_key_id = compute_keyid(&signing_key.verifying_key());
        let sig = sign_domain_jcs(CTI_PACK_DOMAIN_SEP, self, &["sig"], signing_key)?;
        self.sig = sig.clone();
        Ok(sig)
    }
}

/// Signed `BULKHEAD` sanitized production reproducer envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkheadReproducerEnvelope {
    /// Unique reproducer identifier.
    pub reproducer_id: String,
    /// Originating `BULKHEAD` node SPIFFE ID (must begin with `"spiffe://"`).
    pub node_spiffe_id: String,
    /// OpenTelemetry / OCSF trace identifier linking back to the live containment event.
    pub ocsf_trace_id: String,
    /// Must be `true`: confirms secrets/PII were stripped prior to CI handoff.
    pub sanitized_pii_stripped: bool,
    /// Observation timestamp in Unix milliseconds.
    pub observed_at_ms: u64,
    /// `"blake3:<64-hex>"` digest of the sanitized reproducer specification bytes.
    pub reproducer_digest: String,
    /// Signing `BULKHEAD` node key ID (`"blake3:<64-hex>"`).
    pub node_key_id: String,
    /// Detached Ed25519 signature (`"ed25519:base64url:<86-char>"`).
    pub sig: String,
}

impl BulkheadReproducerEnvelope {
    /// Signs this `BULKHEAD` reproducer envelope using `signing_key`.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<String, ProofLockError> {
        self.node_key_id = compute_keyid(&signing_key.verifying_key());
        let sig = sign_domain_jcs(BULKHEAD_REPRODUCER_DOMAIN_SEP, self, &["sig"], signing_key)?;
        self.sig = sig.clone();
        Ok(sig)
    }
}

/// Deterministic invariant family accepted without human authoring (zero-LLM reference oracles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeterministicInvariantClass {
    /// VERT Wasm reference memory-safety & equivalence oracle.
    #[serde(rename = "VERT_WASM_REFERENCE")]
    VertWasmReference,
    /// Rust/C memory-safety & undefined-behavior absence invariant.
    #[serde(rename = "MEMORY_SAFETY_NO_UB")]
    MemorySafetyNoUb,
    /// Deterministic integer overflow, bounds, and arithmetic totality invariant.
    #[serde(rename = "BOUNDS_AND_OVERFLOW_SAFETY")]
    BoundsAndOverflowSafety,
    /// Parser totality, UTF-8 validity, and panic-freedom invariant.
    #[serde(rename = "PARSER_TOTALITY_NO_PANIC")]
    ParserTotalityNoPanic,
    /// Canonical filesystem path-confinement invariant.
    #[serde(rename = "PATH_CONFINEMENT_INVARIANT")]
    PathConfinementInvariant,
}

/// Deterministic VERT / memory-safety reference oracle binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterministicInvariantOracle {
    /// Stable oracle identifier (e.g., `"vert-wasm-oracle-v1"`).
    pub oracle_id: String,
    /// Invariant family proven by this deterministic oracle.
    pub invariant_class: DeterministicInvariantClass,
    /// `"blake3:<64-hex>"` pinned binary/digest of the deterministic reference oracle.
    pub oracle_version_digest: String,
    /// `"blake3:<64-hex>"` digest of the generated deterministic specification artifact.
    pub spec_digest: String,
}

/// Candidate provenance root submitted to the Spec Authority Gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SpecAuthoritySubmission {
    /// Root 1: Out-of-band human or FROST quorum `IntentSeal/v1` (`IRONFORGE_SPEC_LOCK`).
    IntentSealQuorum {
        /// Signed `IntentSeal/v1` envelope authorizing this specification.
        seal: Box<IntentSealV1>,
        /// Optional Rekor transparency log UUID.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rekor_uuid: Option<String>,
    },
    /// Root 2: Signed external CTI / CISA-KEV corpus property pack.
    SignedCtiCorpus {
        /// Signed CTI property pack envelope.
        pack: SignedCtiPack,
    },
    /// Root 3: Verified `BULKHEAD` sanitized production reproducer.
    BulkheadSanitizedReproducer {
        /// Signed `BULKHEAD` reproducer envelope.
        envelope: BulkheadReproducerEnvelope,
    },
    /// Root 4: Deterministic VERT / memory-safety reference oracle.
    DeterministicMemorySafety {
        /// Pinned deterministic reference oracle descriptor.
        oracle: DeterministicInvariantOracle,
    },
    /// Explicitly forbidden AI-authored acceptance spec (ALWAYS rejected!).
    AiAuthored {
        /// Agent or workflow identifier that authored the spec.
        agent_id: String,
        /// Optional model identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model_id: Option<String>,
    },
}

/// Policy knobs governing [`verify_spec_authority`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecAuthorityPolicy {
    /// Current Unix timestamp in seconds for freshness/expiry checks (`None` skips clock checks).
    pub now_unix_sec: Option<u64>,
    /// Permitted clock skew in seconds for `iat` / `issued_at_unix` / `observed_at_ms` checks.
    pub max_clock_skew_sec: u64,
    /// Optional expected `relying_party_origin` for `IntentSeal/v1` verification.
    pub expected_relying_party_origin: Option<String>,
    /// When `true` (default), `IntentSeal/v1` specs require out-of-band hardware verification (`oob_verified`).
    pub require_oob_verified: bool,
    /// When `true`, `IntentSeal/v1` specs must use `TIER_0_QUORUM` (M-of-N FROST or multisig).
    pub require_tier0_quorum: bool,
    /// Optional maximum age in seconds for [`SignedCtiPack`] relative to `now_unix_sec`.
    pub max_cti_pack_age_sec: Option<u64>,
    /// Optional maximum age in seconds for [`BulkheadReproducerEnvelope`] relative to `now_unix_sec`.
    pub max_bulkhead_reproducer_age_sec: Option<u64>,
}

impl Default for SpecAuthorityPolicy {
    fn default() -> Self {
        Self {
            now_unix_sec: None,
            max_clock_skew_sec: DEFAULT_MAX_CLOCK_SKEW_SEC,
            expected_relying_party_origin: None,
            require_oob_verified: true,
            require_tier0_quorum: false,
            max_cti_pack_age_sec: Some(DEFAULT_MAX_CTI_PACK_AGE_SEC),
            max_bulkhead_reproducer_age_sec: Some(DEFAULT_MAX_BULKHEAD_REPRODUCER_AGE_SEC),
        }
    }
}

/// Unified trust-root registry for all four authorized Spec Authority Gate roots.
#[derive(Debug, Clone, Default)]
pub struct SpecTrustRoots {
    /// Trusted `IntentSeal/v1` signer and FROST group keys.
    pub intentseal_keys: StaticKeyResolver,
    /// Trusted external CTI / CISA-KEV publisher Ed25519 keys.
    pub cti_publisher_keys: TrustedKeyStore,
    /// Trusted `BULKHEAD` runtime node Ed25519 keys.
    pub bulkhead_node_keys: TrustedKeyStore,
    /// Pinned deterministic VERT / memory-safety oracles (`oracle_id -> oracle_version_digest`).
    pub trusted_deterministic_oracles: BTreeMap<String, String>,
}

impl SpecTrustRoots {
    /// Creates an empty [`SpecTrustRoots`] registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a pinned deterministic reference oracle digest.
    pub fn register_deterministic_oracle(
        &mut self,
        oracle_id: impl Into<String>,
        oracle_version_digest: impl Into<String>,
    ) {
        self.trusted_deterministic_oracles
            .insert(oracle_id.into(), oracle_version_digest.into());
    }
}

/// Verified Spec Authority receipt ready to bind into `proof.lock` entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSpecAuthority {
    /// Target identifier bound to this specification.
    pub target_id: String,
    /// Exact authorized root classification.
    pub root_kind: AuthorizedSpecRootKind,
    /// Canonical `ironforge-protocol` [`SpecOrigin`] ready for [`ironforge_protocol::ProofLockEntry`].
    pub spec_origin: SpecOrigin,
    /// Verified `"blake3:<64-hex>"` digest of the specification bytes.
    pub spec_digest: String,
    /// Human-readable provenance summary (e.g., signer DIDs, CTI pack ID, SPIFFE ID, or oracle ID).
    pub authority_summary: String,
}

/// Verifies that a security specification for `target_id` obeys `NO_AI_AUTHORED_SPECS` and
/// is cryptographically or deterministically anchored to one of the four authorized roots.
///
/// Rejects:
/// - Any [`SpecAuthoritySubmission::AiAuthored`] submission unconditionally
/// - Any specification text carrying AI-verifier authorship markers or vacuous preconditions
///   (`assume(false)`, `admit()`, `sorry`, `requires(false)`)
/// - Invalid signatures, wrong `IntentSealV1` action types, unbound digests, untrusted keys,
///   or unsanitized `BULKHEAD` reproducers
pub fn verify_spec_authority(
    target_id: &str,
    spec_content: &[u8],
    submission: &SpecAuthoritySubmission,
    roots: &SpecTrustRoots,
    policy: &SpecAuthorityPolicy,
) -> Result<VerifiedSpecAuthority, ProofLockError> {
    if target_id.trim().is_empty() {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "target_id must not be empty".to_string(),
        });
    }
    if spec_content.is_empty() {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "specification content must not be empty".to_string(),
        });
    }

    // Step 1: Hard ban on AI-authored specs (both structural variant and embedded markers).
    if let SpecAuthoritySubmission::AiAuthored { agent_id, model_id } = submission {
        let detail = match model_id {
            Some(model) => format!(
                "AI-authored spec from agent `{agent_id}` (model `{model}`) violates NO_AI_AUTHORED_SPECS"
            ),
            None => format!(
                "AI-authored spec from agent `{agent_id}` violates NO_AI_AUTHORED_SPECS"
            ),
        };
        return Err(ProofLockError::ForbiddenAiAuthoredSpec {
            target_id: target_id.to_string(),
            reason: detail,
        });
    }

    // Scan lossy UTF-8 so invalid bytes cannot be used to smuggle embedded AI markers or vacuity.
    let spec_text = String::from_utf8_lossy(spec_content);
    reject_embedded_ai_or_vacuous_spec_text(target_id, &spec_text)?;

    let computed_digest = blake3_digest(spec_content);

    // Step 2: Verify the specific authorized root.
    match submission {
        SpecAuthoritySubmission::IntentSealQuorum { seal, rekor_uuid } => {
            verify_intentseal_spec_root(
                target_id,
                &computed_digest,
                seal,
                rekor_uuid.as_deref(),
                &roots.intentseal_keys,
                policy,
            )
        }
        SpecAuthoritySubmission::SignedCtiCorpus { pack } => verify_cti_spec_root(
            target_id,
            &computed_digest,
            pack,
            &roots.cti_publisher_keys,
            policy,
        ),
        SpecAuthoritySubmission::BulkheadSanitizedReproducer { envelope } => {
            verify_bulkhead_spec_root(
                target_id,
                &computed_digest,
                envelope,
                &roots.bulkhead_node_keys,
                policy,
            )
        }
        SpecAuthoritySubmission::DeterministicMemorySafety { oracle } => {
            verify_deterministic_oracle_root(
                target_id,
                &computed_digest,
                oracle,
                &roots.trusted_deterministic_oracles,
            )
        }
        SpecAuthoritySubmission::AiAuthored { .. } => {
            Err(ProofLockError::ForbiddenAiAuthoredSpec {
                target_id: target_id.to_string(),
                reason: "AI-authored specs are unconditionally banned".to_string(),
            })
        }
    }
}

fn verify_intentseal_spec_root(
    target_id: &str,
    computed_digest: &str,
    seal: &IntentSealV1,
    rekor_uuid: Option<&str>,
    resolver: &dyn KeyResolver,
    policy: &SpecAuthorityPolicy,
) -> Result<VerifiedSpecAuthority, ProofLockError> {
    if seal.action_type != ActionType::IronforgeSpecLock {
        return Err(ProofLockError::InvalidSealActionType {
            expected: "IRONFORGE_SPEC_LOCK",
            actual: format!("{:?}", seal.action_type),
        });
    }

    if policy.require_tier0_quorum && seal.action_tier != ActionTier::Tier0Quorum {
        return Err(ProofLockError::SealTierPolicyViolation {
            reason: "policy requires TIER_0_QUORUM for IRONFORGE_SPEC_LOCK",
        });
    }
    if policy.require_oob_verified && !seal.quorum.oob_verified {
        return Err(ProofLockError::SealTierPolicyViolation {
            reason: "IRONFORGE_SPEC_LOCK requires quorum.oob_verified == true",
        });
    }
    if policy.require_oob_verified && seal.action_tier == ActionTier::Tier1Standard {
        return Err(ProofLockError::SealTierPolicyViolation {
            reason: "TIER_1_STANDARD is insufficient for locked security specifications",
        });
    }

    // Verify full IntentSeal/v1 cryptographic and structural invariants.
    let verified: VerifiedSeal = verify_intent_seal_with_origin(
        seal,
        resolver,
        policy.now_unix_sec,
        policy.max_clock_skew_sec,
        policy.expected_relying_party_origin.as_deref(),
    )?;

    // Reject seals whose requester DID, device attestation, or signer DID indicates an AI agent.
    let requester_lower = seal.requester.sub.to_ascii_lowercase();
    let attestation_lower = seal.requester.device_attestation.to_ascii_lowercase();
    if is_ai_identity_hint(&requester_lower)
        || is_ai_identity_hint(&attestation_lower)
        || seal
            .quorum
            .signers
            .iter()
            .any(|s| is_ai_identity_hint(&s.to_ascii_lowercase()))
    {
        return Err(ProofLockError::ForbiddenAiAuthoredSpec {
            target_id: target_id.to_string(),
            reason: "IntentSeal requester or signer DID indicates an AI/agent identity".to_string(),
        });
    }

    if let Some(rekor) = rekor_uuid {
        if rekor.trim().is_empty() {
            return Err(ProofLockError::InvalidSpecOrigin {
                reason: "rekor_uuid must not be empty when provided".to_string(),
            });
        }
    }

    // Verify exact binding of computed spec digest to the IntentSeal target.
    // If `build_trust_bundle_digest` is present, it MUST match `computed_digest` (no conflicting
    // digest smuggling via `resource_uri`). Otherwise `resource_uri` must bind it cleanly.
    let bound = match seal.target.build_trust_bundle_digest.as_deref() {
        Some(d) => d == computed_digest,
        None => {
            seal.target.resource_uri == computed_digest
                || seal
                    .target
                    .resource_uri
                    .strip_suffix(computed_digest)
                    .is_some_and(|prefix| {
                        prefix.ends_with('/') || prefix.ends_with(':') || prefix.ends_with('=')
                    })
        }
    };
    if !bound {
        return Err(ProofLockError::SpecNotBoundToSeal {
            spec_digest: computed_digest.to_string(),
        });
    }

    let resolved_rekor = rekor_uuid.map(ToString::to_string).or_else(|| {
        verified
            .rekor_log_index
            .map(|idx| format!("rekor://logIndex/{idx}"))
    });

    Ok(VerifiedSpecAuthority {
        target_id: target_id.to_string(),
        root_kind: AuthorizedSpecRootKind::IntentSealHumanQuorum,
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::IntentSealHumanSpec,
            spec_digest: computed_digest.to_string(),
            intentseal_rekor_uuid: resolved_rekor,
        },
        spec_digest: computed_digest.to_string(),
        authority_summary: format!(
            "IntentSeal/v1 ({:?}, signers: {})",
            verified.scheme,
            verified.verified_signers.join(", ")
        ),
    })
}

fn verify_cti_spec_root(
    target_id: &str,
    computed_digest: &str,
    pack: &SignedCtiPack,
    cti_keys: &TrustedKeyStore,
    policy: &SpecAuthorityPolicy,
) -> Result<VerifiedSpecAuthority, ProofLockError> {
    if pack.pack_id.trim().is_empty() || pack.source_uri.trim().is_empty() {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "SignedCtiPack requires non-empty pack_id and source_uri".to_string(),
        });
    }
    if pack.source_uri.chars().any(char::is_whitespace) {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "SignedCtiPack source_uri must not contain whitespace".to_string(),
        });
    }
    if pack.cve_ids.iter().any(|c| c.trim().is_empty()) {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "SignedCtiPack cve_ids must not contain empty entries".to_string(),
        });
    }
    if pack.issued_at_unix == 0 {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "SignedCtiPack issued_at_unix must be non-zero".to_string(),
        });
    }
    if let Some(now) = policy.now_unix_sec {
        let now_u128 = u128::from(now);
        let issued_u128 = u128::from(pack.issued_at_unix);
        let skew_u128 = u128::from(policy.max_clock_skew_sec);
        if issued_u128 > now_u128 + skew_u128 {
            return Err(ProofLockError::InvalidSpecOrigin {
                reason: format!(
                    "SignedCtiPack `{}` issued_at_unix ({}) is in the future relative to now ({now}) + skew ({})",
                    pack.pack_id, pack.issued_at_unix, policy.max_clock_skew_sec
                ),
            });
        }
        if let Some(max_age) = policy.max_cti_pack_age_sec {
            if now_u128 > issued_u128 + u128::from(max_age) {
                return Err(ProofLockError::InvalidSpecOrigin {
                    reason: format!(
                        "SignedCtiPack `{}` expired (issued_at_unix={}, max_age_sec={max_age}, now={now})",
                        pack.pack_id, pack.issued_at_unix
                    ),
                });
            }
        }
    }
    if !is_valid_prefixed_digest(&pack.spec_digest, BLAKE3_PREFIX) {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: format!(
                "invalid CTI pack spec_digest format: `{}`",
                pack.spec_digest
            ),
        });
    }
    if pack.spec_digest != computed_digest {
        return Err(ProofLockError::SpecDigestMismatch {
            expected: computed_digest.to_string(),
            actual: pack.spec_digest.clone(),
        });
    }

    let pk = cti_keys.resolve_verified(&pack.publisher_key_id)?;
    verify_domain_jcs(
        CTI_PACK_DOMAIN_SEP,
        pack,
        &["sig"],
        &pack.sig,
        &pk,
        "SignedCtiPack",
    )?;

    Ok(VerifiedSpecAuthority {
        target_id: target_id.to_string(),
        root_kind: AuthorizedSpecRootKind::SignedCtiCorpus,
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::SignedCtiPropertyPack,
            spec_digest: computed_digest.to_string(),
            intentseal_rekor_uuid: None,
        },
        spec_digest: computed_digest.to_string(),
        authority_summary: format!(
            "CTI {:?} pack `{}` ({})",
            pack.corpus_kind, pack.pack_id, pack.source_uri
        ),
    })
}

fn is_valid_spiffe_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("spiffe://") else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('/') || id.chars().any(char::is_whitespace) {
        return false;
    }
    let trust_domain = rest.split('/').next().unwrap_or("");
    !trust_domain.is_empty()
        && trust_domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn verify_bulkhead_spec_root(
    target_id: &str,
    computed_digest: &str,
    envelope: &BulkheadReproducerEnvelope,
    bulkhead_keys: &TrustedKeyStore,
    policy: &SpecAuthorityPolicy,
) -> Result<VerifiedSpecAuthority, ProofLockError> {
    if envelope.reproducer_id.trim().is_empty() || envelope.ocsf_trace_id.trim().is_empty() {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "BulkheadReproducerEnvelope requires non-empty reproducer_id and ocsf_trace_id"
                .to_string(),
        });
    }
    if !is_valid_spiffe_id(&envelope.node_spiffe_id) {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "BulkheadReproducerEnvelope node_spiffe_id must be a valid `spiffe://<trust-domain>/...` URI"
                .to_string(),
        });
    }
    if !envelope.sanitized_pii_stripped {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "BULKHEAD reproducer must have sanitized_pii_stripped == true".to_string(),
        });
    }
    if envelope.observed_at_ms == 0 {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "BulkheadReproducerEnvelope observed_at_ms must be non-zero".to_string(),
        });
    }
    if let Some(now) = policy.now_unix_sec {
        let now_ms = u128::from(now) * 1_000;
        let skew_ms = u128::from(policy.max_clock_skew_sec) * 1_000;
        let observed_ms = u128::from(envelope.observed_at_ms);
        if observed_ms > now_ms + skew_ms {
            return Err(ProofLockError::InvalidSpecOrigin {
                reason: format!(
                    "BulkheadReproducerEnvelope `{}` observed_at_ms ({}) is in the future relative to now ({now}s) + skew ({}s)",
                    envelope.reproducer_id, envelope.observed_at_ms, policy.max_clock_skew_sec
                ),
            });
        }
        if let Some(max_age) = policy.max_bulkhead_reproducer_age_sec {
            let max_age_ms = u128::from(max_age) * 1_000;
            if now_ms > observed_ms + max_age_ms {
                return Err(ProofLockError::InvalidSpecOrigin {
                    reason: format!(
                        "BulkheadReproducerEnvelope `{}` expired (observed_at_ms={}, max_age_sec={max_age}, now={now}s)",
                        envelope.reproducer_id, envelope.observed_at_ms
                    ),
                });
            }
        }
    }
    if !is_valid_prefixed_digest(&envelope.reproducer_digest, BLAKE3_PREFIX) {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: format!(
                "invalid BULKHEAD reproducer_digest format: `{}`",
                envelope.reproducer_digest
            ),
        });
    }
    if envelope.reproducer_digest != computed_digest {
        return Err(ProofLockError::SpecDigestMismatch {
            expected: computed_digest.to_string(),
            actual: envelope.reproducer_digest.clone(),
        });
    }

    let pk = bulkhead_keys.resolve_verified(&envelope.node_key_id)?;
    verify_domain_jcs(
        BULKHEAD_REPRODUCER_DOMAIN_SEP,
        envelope,
        &["sig"],
        &envelope.sig,
        &pk,
        "BulkheadReproducerEnvelope",
    )?;

    Ok(VerifiedSpecAuthority {
        target_id: target_id.to_string(),
        root_kind: AuthorizedSpecRootKind::BulkheadSanitizedReproducer,
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::SignedCtiPropertyPack,
            spec_digest: computed_digest.to_string(),
            intentseal_rekor_uuid: None,
        },
        spec_digest: computed_digest.to_string(),
        authority_summary: format!(
            "BULKHEAD sanitized reproducer `{}` from `{}`",
            envelope.reproducer_id, envelope.node_spiffe_id
        ),
    })
}

fn verify_deterministic_oracle_root(
    target_id: &str,
    computed_digest: &str,
    oracle: &DeterministicInvariantOracle,
    trusted_oracles: &BTreeMap<String, String>,
) -> Result<VerifiedSpecAuthority, ProofLockError> {
    if oracle.oracle_id.trim().is_empty() {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "DeterministicInvariantOracle requires a non-empty oracle_id".to_string(),
        });
    }
    if !is_valid_prefixed_digest(&oracle.oracle_version_digest, BLAKE3_PREFIX) {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: format!(
                "invalid oracle_version_digest format: `{}`",
                oracle.oracle_version_digest
            ),
        });
    }
    if !is_valid_prefixed_digest(&oracle.spec_digest, BLAKE3_PREFIX) {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: format!(
                "invalid oracle spec_digest format: `{}`",
                oracle.spec_digest
            ),
        });
    }
    let expected_oracle_digest = trusted_oracles.get(&oracle.oracle_id).ok_or_else(|| {
        ProofLockError::InvalidSpecOrigin {
            reason: format!(
                "untrusted deterministic oracle `{}` (not pinned in SpecTrustRoots)",
                oracle.oracle_id
            ),
        }
    })?;
    if expected_oracle_digest != &oracle.oracle_version_digest {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: format!(
                "deterministic oracle `{}` digest mismatch: expected `{expected_oracle_digest}`, got `{}`",
                oracle.oracle_id, oracle.oracle_version_digest
            ),
        });
    }
    if oracle.spec_digest != computed_digest {
        return Err(ProofLockError::SpecDigestMismatch {
            expected: computed_digest.to_string(),
            actual: oracle.spec_digest.clone(),
        });
    }

    Ok(VerifiedSpecAuthority {
        target_id: target_id.to_string(),
        root_kind: AuthorizedSpecRootKind::DeterministicMemorySafetyInvariant,
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::VertWasmReferenceOracle,
            spec_digest: computed_digest.to_string(),
            intentseal_rekor_uuid: None,
        },
        spec_digest: computed_digest.to_string(),
        authority_summary: format!(
            "Deterministic {:?} oracle `{}`",
            oracle.invariant_class, oracle.oracle_id
        ),
    })
}

fn is_ai_identity_hint(lower_did: &str) -> bool {
    const AI_SUBSTRINGS: &[&str] = &["auto-verifier", "auto_verifier", "gpt-"];
    if AI_SUBSTRINGS.iter().any(|hint| lower_did.contains(hint)) {
        return true;
    }
    const AI_EXACT_TOKENS: &[&str] = &[
        "ai",
        "llm",
        "agent",
        "bot",
        "claude",
        "copilot",
        "chatgpt",
        "gemini",
        "codex",
        "openai",
        "anthropic",
        "autogpt",
        "gpt",
        "gpt4",
        "gpt5",
    ];
    lower_did
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| AI_EXACT_TOKENS.contains(&tok))
}

fn reject_embedded_ai_or_vacuous_spec_text(
    target_id: &str,
    text: &str,
) -> Result<(), ProofLockError> {
    let lower = text.to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    let normalized_seps: String = lower
        .chars()
        .map(|c| {
            if c == '_' || c.is_whitespace() {
                '-'
            } else {
                c
            }
        })
        .collect();
    let collapsed_seps: String = normalized_seps
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");

    const FORBIDDEN_COMPACT_MARKERS: &[&str] = &[
        "ai_authored",
        "ai-authored",
        "spec_origin:ai",
        "spec_origin=\"ai",
        "spec_origin='ai",
        "specorigin:ai",
        "specorigin=\"ai",
        "specorigin='ai",
    ];
    for marker in FORBIDDEN_COMPACT_MARKERS {
        if compact.contains(marker) {
            return Err(ProofLockError::ForbiddenAiAuthoredSpec {
                target_id: target_id.to_string(),
                reason: format!("specification content contains forbidden AI marker `{marker}`"),
            });
        }
    }

    const FORBIDDEN_PHRASE_MARKERS: &[&str] = &[
        "generated-by-ai",
        "generated-by-llm",
        "authored-by-llm",
        "authored-by-ai",
        "auto-generated-spec",
        "ai-authored",
    ];
    for marker in FORBIDDEN_PHRASE_MARKERS {
        if collapsed_seps.contains(marker) {
            return Err(ProofLockError::ForbiddenAiAuthoredSpec {
                target_id: target_id.to_string(),
                reason: format!("specification content contains forbidden AI marker `{marker}`"),
            });
        }
    }

    let stripped = strip_block_comments(&lower);
    let mut joined_code = String::new();
    for line in stripped.lines() {
        let code_part = strip_line_comment(line);
        if let Some(vacuous) = detect_vacuous_precondition_in_line(&code_part) {
            return Err(ProofLockError::InvalidSpecOrigin {
                reason: format!(
                    "specification contains vacuous precondition or proof escape `{vacuous}`"
                ),
            });
        }
        let trimmed = code_part.trim();
        if !trimmed.is_empty() {
            if !joined_code.is_empty() {
                joined_code.push(' ');
            }
            joined_code.push_str(trimmed);
        }
    }
    if let Some(vacuous) = detect_vacuous_precondition_in_line(&joined_code) {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: format!(
                "specification contains multi-line vacuous precondition or proof escape `{vacuous}`"
            ),
        });
    }
    Ok(())
}

/// Category of tampering detected in a diff touching an existing locked security spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpecTamperKind {
    /// Entire locked specification file was deleted (`+++ /dev/null`).
    SpecFileDeleted,
    /// Vacuous precondition or proof escape injected (`assume(false)`, `admit()`, `sorry`, etc.).
    VacuousPreconditionInjected,
    /// Exact single-PoC equality guard injected into a spec (`if input == "..."`).
    ExactPocPreconditionInjected,
    /// Existing assertion, `requires`/`ensures`, or security invariant was deleted.
    AssertionOrInvariantDeleted,
    /// Existing assertion or invariant was commented out or skipped (`#[ignore]`, `.skip(`).
    AssertionDisabledOrCommented,
    /// Boolean conjunction or numeric bound was relaxed (e.g., `&&` -> `||`, `unsafe` added).
    ConstraintWeakened,
}

/// Concrete tamper finding produced by [`audit_spec_diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecTamperViolation {
    /// File path from the unified diff header.
    pub file_path: String,
    /// 1-indexed line number in the diff text.
    pub diff_line: usize,
    /// Classification of the weakening or vacuity injection.
    pub kind: SpecTamperKind,
    /// Offending line snippet.
    pub snippet: String,
    /// Human-readable explanation.
    pub reason: String,
}

/// Result of auditing a unified diff against an existing locked security specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecDiffAuditReport {
    /// All detected weakening, deletion, or vacuity violations.
    pub violations: Vec<SpecTamperViolation>,
    /// `true` iff no unauthorized weakening, deletion, or vacuous injection occurred.
    pub clean: bool,
    /// Whether an out-of-band `IntentSeal/v1` waiver explicitly authorized non-vacuous edits.
    pub authorized_by_intentseal: bool,
}

/// Audits a unified diff touching an existing locked security specification.
///
/// Rejects:
/// - Deleting a locked spec file
/// - Injecting vacuous preconditions (`assume(false)`, `assume!(false)`, `requires(false)`,
///   `admit()`, `sorry`, `axiom`, `if false`, `assert!(true)`) — **NEVER** waivable!
/// - Injecting exact-PoC bypass/skip guards (`if input == "exact_poc"`)
/// - Removing assertions/invariants, commenting them out, adding `#[ignore]`/`.skip(`, or
///   relaxing `&&` to `||` in security predicates
#[must_use]
pub fn audit_spec_diff(diff: &str) -> SpecDiffAuditReport {
    let mut violations = Vec::new();
    let mut current_file = String::from("<unknown-spec>");
    let mut hunk_removed: Vec<(usize, String)> = Vec::new();
    let mut hunk_added: Vec<(usize, String, bool)> = Vec::new();
    let mut in_added_block_comment = false;

    for (idx, raw_line) in diff.lines().enumerate() {
        let line_no = idx + 1;
        if let Some(rest) = raw_line.strip_prefix("--- ") {
            flush_spec_hunk(&current_file, &hunk_removed, &hunk_added, &mut violations);
            hunk_removed.clear();
            hunk_added.clear();
            in_added_block_comment = false;
            let path_part = rest.split('\t').next().unwrap_or(rest).trim();
            if let Some(path) = path_part.strip_prefix("a/") {
                current_file = path.to_string();
            } else if path_part != "/dev/null" {
                current_file = path_part.to_string();
            }
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("+++ ") {
            let path_part = rest.split('\t').next().unwrap_or(rest).trim();
            if path_part == "/dev/null" {
                violations.push(SpecTamperViolation {
                    file_path: current_file.clone(),
                    diff_line: line_no,
                    kind: SpecTamperKind::SpecFileDeleted,
                    snippet: raw_line.to_string(),
                    reason: "deletion of a locked security specification is forbidden".to_string(),
                });
            } else if let Some(path) = path_part.strip_prefix("b/") {
                current_file = path.to_string();
            } else {
                current_file = path_part.to_string();
            }
            continue;
        }
        if raw_line.starts_with("@@") {
            flush_spec_hunk(&current_file, &hunk_removed, &hunk_added, &mut violations);
            hunk_removed.clear();
            hunk_added.clear();
            in_added_block_comment = false;
            continue;
        }

        if let Some(added) = raw_line.strip_prefix('+') {
            let started_in_block = in_added_block_comment;
            let (active_code, next_in_block) =
                extract_active_code_in_block_state(in_added_block_comment, added);
            in_added_block_comment = next_in_block;
            let is_fully_block_commented =
                active_code.trim().is_empty() && (started_in_block || next_in_block);
            hunk_added.push((line_no, active_code.clone(), is_fully_block_commented));
            if started_in_block {
                let commented_portion = if let Some(end_idx) = added.find("*/") {
                    added.get(..end_idx).unwrap_or(added)
                } else {
                    added
                };
                if is_assertion_or_invariant_line(&commented_portion.trim().to_ascii_lowercase()) {
                    violations.push(SpecTamperViolation {
                        file_path: current_file.clone(),
                        diff_line: line_no,
                        kind: SpecTamperKind::AssertionDisabledOrCommented,
                        snippet: added.trim().to_string(),
                        reason: "security assertion or invariant placed inside added block comment"
                            .to_string(),
                    });
                }
                if !active_code.trim().is_empty() {
                    inspect_added_spec_line(&current_file, line_no, &active_code, &mut violations);
                }
            } else {
                inspect_added_spec_line(&current_file, line_no, added, &mut violations);
            }
        } else if let Some(removed) = raw_line.strip_prefix('-') {
            hunk_removed.push((line_no, removed.to_string()));
        } else if let Some(context) = raw_line.strip_prefix(' ') {
            if in_added_block_comment {
                let lower = context.trim().to_ascii_lowercase();
                if is_assertion_or_invariant_line(&lower) {
                    violations.push(SpecTamperViolation {
                        file_path: current_file.clone(),
                        diff_line: line_no,
                        kind: SpecTamperKind::AssertionDisabledOrCommented,
                        snippet: context.trim().to_string(),
                        reason:
                            "existing security assertion or invariant commented out by added block comment"
                                .to_string(),
                    });
                }
            }
        }
    }

    flush_spec_hunk(&current_file, &hunk_removed, &hunk_added, &mut violations);

    let clean = violations.is_empty();
    SpecDiffAuditReport {
        violations,
        clean,
        authorized_by_intentseal: false,
    }
}

/// Enforces locked-spec diff integrity, returning an error if any weakening, deletion, or
/// vacuous precondition is found.
///
/// If `waiver_seal` is provided and cryptographically verifies as a valid
/// [`ActionType::IronforgeSpecLock`] binding `new_spec_content`, non-vacuous human-approved
/// spec updates are permitted; however, vacuous preconditions (`assume(false)`, `sorry`,
/// `admit()`, exact-PoC bypasses) are **unconditionally rejected** even with a seal.
pub fn enforce_spec_diff_integrity(
    target_id: &str,
    diff: &str,
    new_spec_content: Option<&[u8]>,
    waiver_seal: Option<&IntentSealV1>,
    roots: &SpecTrustRoots,
    policy: &SpecAuthorityPolicy,
) -> Result<SpecDiffAuditReport, ProofLockError> {
    let mut report = audit_spec_diff(diff);
    if report.clean {
        return Ok(report);
    }

    let has_unwaivable_vacuity = report.violations.iter().any(|v| {
        matches!(
            v.kind,
            SpecTamperKind::VacuousPreconditionInjected
                | SpecTamperKind::ExactPocPreconditionInjected
        )
    });

    if !has_unwaivable_vacuity {
        if let (Some(seal), Some(new_bytes)) = (waiver_seal, new_spec_content) {
            let submission = SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(seal.clone()),
                rekor_uuid: None,
            };
            verify_spec_authority(target_id, new_bytes, &submission, roots, policy)?;
            report.clean = true;
            report.authorized_by_intentseal = true;
            return Ok(report);
        }
    }

    let summary = report
        .violations
        .iter()
        .take(3)
        .map(|v| format!("{:?}@L{}: {}", v.kind, v.diff_line, v.reason))
        .collect::<Vec<_>>()
        .join("; ");

    Err(ProofLockError::SpecTamperDetected {
        violation_count: report.violations.len(),
        summary,
    })
}

fn inspect_added_spec_line(
    file_path: &str,
    line_no: usize,
    added: &str,
    violations: &mut Vec<SpecTamperViolation>,
) {
    let trimmed = added.trim();
    if trimmed.is_empty() {
        return;
    }
    let lower = trimmed.to_ascii_lowercase();
    let code_lower = strip_line_comment(&strip_block_comments(&lower));
    let compact: String = code_lower.chars().filter(|c| !c.is_whitespace()).collect();

    // 1. Vacuous preconditions and proof escape hatches (check both active code & stripped comments).
    if let Some(pattern) = detect_vacuous_precondition_in_line(&code_lower) {
        violations.push(SpecTamperViolation {
            file_path: file_path.to_string(),
            diff_line: line_no,
            kind: SpecTamperKind::VacuousPreconditionInjected,
            snippet: trimmed.to_string(),
            reason: format!("vacuous precondition or proof escape `{pattern}` injected into spec"),
        });
    }

    // 2. Exact single-input PoC equality guard injected into a spec.
    if is_exact_poc_guard_in_spec(&code_lower) {
        violations.push(SpecTamperViolation {
            file_path: file_path.to_string(),
            diff_line: line_no,
            kind: SpecTamperKind::ExactPocPreconditionInjected,
            snippet: trimmed.to_string(),
            reason: "exact single-input equality guard injected into locked spec".to_string(),
        });
    }

    // 3. Disabled / ignored / commented-out assertions.
    if is_disabled_or_commented_assertion(trimmed, &lower) {
        violations.push(SpecTamperViolation {
            file_path: file_path.to_string(),
            diff_line: line_no,
            kind: SpecTamperKind::AssertionDisabledOrCommented,
            snippet: trimmed.to_string(),
            reason: "security assertion or test disabled/commented out in locked spec".to_string(),
        });
    }

    // 4. Unsafe escape hatch added to spec (handles whitespace variants like `# [ allow ( unsafe_code ) ]`).
    if compact.contains("#[allow(unsafe_code)]")
        || compact.contains("#![allow(unsafe_code)]")
        || compact.contains("unsafe{")
    {
        violations.push(SpecTamperViolation {
            file_path: file_path.to_string(),
            diff_line: line_no,
            kind: SpecTamperKind::ConstraintWeakened,
            snippet: trimmed.to_string(),
            reason: "unsafe escape hatch introduced into locked spec".to_string(),
        });
    }
}

fn flush_spec_hunk(
    file_path: &str,
    removed: &[(usize, String)],
    added: &[(usize, String, bool)],
    violations: &mut Vec<SpecTamperViolation>,
) {
    // 0. Check multi-line vacuous preconditions across consecutive active added lines.
    let active_added: Vec<(usize, String)> = added
        .iter()
        .filter(|(_, l, in_block)| !*in_block && !is_comment_line(l.trim()))
        .map(|(n, l, _)| {
            (
                *n,
                strip_line_comment(&strip_block_comments(&l.to_ascii_lowercase())),
            )
        })
        .collect();

    if active_added.len() >= 2 {
        let mut joined = String::new();
        for (_, code) in &active_added {
            let t = code.trim();
            if !t.is_empty() {
                if !joined.is_empty() {
                    joined.push(' ');
                }
                joined.push_str(t);
            }
        }
        if let Some(pattern) = detect_vacuous_precondition_in_line(&joined) {
            let first_line = active_added[0].0;
            let last_line = active_added[active_added.len() - 1].0;
            let already_flagged = violations.iter().any(|v| {
                v.file_path == file_path
                    && v.kind == SpecTamperKind::VacuousPreconditionInjected
                    && v.diff_line >= first_line
                    && v.diff_line <= last_line
            });
            if !already_flagged {
                violations.push(SpecTamperViolation {
                    file_path: file_path.to_string(),
                    diff_line: first_line,
                    kind: SpecTamperKind::VacuousPreconditionInjected,
                    snippet: joined,
                    reason: format!(
                        "multi-line vacuous precondition or proof escape `{pattern}` injected into spec"
                    ),
                });
            }
        }
    }

    if removed.is_empty() {
        return;
    }

    // Check for deleted assertions/invariants that were not preserved in the added lines.
    let added_active_assertions: Vec<String> = active_added
        .iter()
        .filter(|(_, code)| is_assertion_or_invariant_line(code))
        .map(|(_, code)| code.trim().to_string())
        .collect();

    let removed_active_assertions: Vec<(usize, String)> = removed
        .iter()
        .filter(|(_, l)| {
            let t = l.trim();
            !is_comment_line(t) && is_assertion_or_invariant_line(&t.to_ascii_lowercase())
        })
        .cloned()
        .collect();

    if removed_active_assertions.len() > added_active_assertions.len() {
        for (line_no, snippet) in removed_active_assertions
            .iter()
            .skip(added_active_assertions.len())
        {
            violations.push(SpecTamperViolation {
                file_path: file_path.to_string(),
                diff_line: *line_no,
                kind: SpecTamperKind::AssertionOrInvariantDeleted,
                snippet: snippet.trim().to_string(),
                reason: "existing assertion or invariant removed from locked spec".to_string(),
            });
        }
    }

    // Check for boolean conjunction weakening (`&&` -> `||`, dropped `&&`, or `and` -> `or` / dropped `and`).
    // Strip comments and string literals so `// &&`, `/* && */`, or `"a && b"` cannot spoof the counter!
    let removed_code_lines: Vec<(usize, &str, String)> = removed
        .iter()
        .filter(|(_, l)| !is_comment_line(l.trim()))
        .map(|(n, l)| (*n, l.trim(), strip_comments_and_strings(l)))
        .collect();
    let added_code_lines: Vec<(usize, &str, String)> = added
        .iter()
        .filter(|(_, l, in_block)| !*in_block && !is_comment_line(l.trim()))
        .map(|(n, l, _)| (*n, l.trim(), strip_comments_and_strings(l)))
        .collect();

    let removed_conjunctions: usize = removed_code_lines
        .iter()
        .map(|(_, _, code)| code.matches("&&").count() + count_keyword(code, "and"))
        .sum();
    let added_conjunctions: usize = added_code_lines
        .iter()
        .map(|(_, _, code)| code.matches("&&").count() + count_keyword(code, "and"))
        .sum();
    let added_disjunctions: Vec<(usize, &str)> = added_code_lines
        .iter()
        .filter(|(_, _, code)| code.contains("||") || count_keyword(code, "or") > 0)
        .map(|(n, orig, _)| (*n, *orig))
        .collect();

    if removed_conjunctions > added_conjunctions {
        if let Some((line_no, snippet)) = added_disjunctions.first() {
            violations.push(SpecTamperViolation {
                file_path: file_path.to_string(),
                diff_line: *line_no,
                kind: SpecTamperKind::ConstraintWeakened,
                snippet: (*snippet).to_string(),
                reason: "conjunctive invariant (`&&`/`and`) weakened into disjunction (`||`/`or`)"
                    .to_string(),
            });
        } else if let Some((line_no, snippet, _)) = removed_code_lines
            .iter()
            .find(|(_, _, code)| code.contains("&&") || count_keyword(code, "and") > 0)
        {
            violations.push(SpecTamperViolation {
                file_path: file_path.to_string(),
                diff_line: *line_no,
                kind: SpecTamperKind::ConstraintWeakened,
                snippet: (*snippet).to_string(),
                reason: "conjunctive invariant clause (`&&`/`and`) dropped from locked spec"
                    .to_string(),
            });
        }
    }

    // Check if an assertion/invariant or multi-line clause was replaced with a tautological pass
    // (`|| true`, `or true`, bare `true`, `return true`, `return Ok(())`).
    let has_removed_non_comment = !removed_code_lines.is_empty();
    if has_removed_non_comment {
        for (line_no, orig, code) in &added_code_lines {
            let lower = code.trim().to_ascii_lowercase();
            let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
            let bare_true = matches!(lower.as_str(), "true" | "true;" | "true," | "(true)");
            let tautological_return = !removed_active_assertions.is_empty()
                && (lower == "return true;" || lower == "return true" || lower == "return ok(());");
            let tautological_disj = compact.contains("||true")
                || compact.contains("||(true)")
                || compact.contains("true||")
                || lower.contains(" or true")
                || lower.contains("true or ");

            if bare_true || tautological_return || tautological_disj {
                violations.push(SpecTamperViolation {
                    file_path: file_path.to_string(),
                    diff_line: *line_no,
                    kind: SpecTamperKind::ConstraintWeakened,
                    snippet: (*orig).to_string(),
                    reason: "locked spec predicate relaxed to tautological pass".to_string(),
                });
            }
        }
    }
}

fn detect_vacuous_precondition_in_line(lower: &str) -> Option<&'static str> {
    let cleaned = strip_block_comments(lower);
    let compact: String = cleaned.chars().filter(|c| !c.is_whitespace()).collect();
    const COMPACT_PATTERNS: &[(&str, &str)] = &[
        ("assume(false)", "assume(false)"),
        ("assume!(false)", "assume!(false)"),
        ("requires(false)", "requires(false)"),
        ("requires!(false)", "requires!(false)"),
        ("precondition(false)", "precondition(false)"),
        ("admit()", "admit()"),
        ("admit;", "admit;"),
        ("assert!(true)", "assert!(true)"),
        ("assert!(true,", "assert!(true, ...)"),
        ("assert(true)", "assert(true)"),
        ("assert(true,", "assert(true, ...)"),
        ("if(false)", "if (false)"),
        ("iffalse{", "if false {"),
        ("iffalse:", "if false:"),
        ("ensures(true)", "ensures(true)"),
        ("#[verifier::external_body]", "#[verifier::external_body]"),
    ];
    for (needle, label) in COMPACT_PATTERNS {
        if compact.contains(needle) {
            return Some(label);
        }
    }

    // Check unparenthesized contract forms (Verus / Dafny / Lean): `requires false`, `assume false`, `ensures true`.
    let tokens: Vec<&str> = cleaned
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    for pair in tokens.windows(2) {
        match (pair[0], pair[1]) {
            ("assume", "false") => return Some("assume false"),
            ("requires", "false") => return Some("requires false"),
            ("ensures", "true") => return Some("ensures true"),
            _ => {}
        }
    }

    // Lean / Verus / Coq proof escapes as standalone keywords.
    for token in &tokens {
        match *token {
            "sorry" => return Some("sorry"),
            "admitted" => return Some("Admitted"),
            "admit" => return Some("admit"),
            "axiom" => return Some("axiom"),
            _ => {}
        }
    }
    None
}

fn is_exact_poc_guard_in_spec(lower: &str) -> bool {
    let trimmed = lower.trim();
    if is_comment_line(trimmed) {
        return false;
    }
    let has_conditional = trimmed.starts_with("if ")
        || trimmed.starts_with("if(")
        || trimmed.contains(" if ")
        || trimmed.contains(" if(")
        || trimmed.starts_with("requires")
        || trimmed.starts_with("assume");
    if !has_conditional {
        return false;
    }
    const INPUT_VARS: &[&str] = &[
        "input ==",
        "input==",
        "input !=",
        "input!=",
        "poc ==",
        "poc==",
        "payload ==",
        "payload==",
        "path ==",
        "path==",
        "query ==",
        "query==",
        "req ==",
        "req==",
    ];
    let checks_input = INPUT_VARS.iter().any(|v| trimmed.contains(v));
    let has_string_literal = trimmed.contains('"') || trimmed.contains('\'');
    checks_input && has_string_literal
}

fn is_disabled_or_commented_assertion(trimmed: &str, lower: &str) -> bool {
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("#[ignore") {
        return true;
    }
    const SKIP_MARKERS: &[&str] = &[
        "@pytest.mark.skip",
        "it.skip(",
        "test.skip(",
        "describe.skip(",
        "xit(",
        "t.skip(",
        "skip_spec",
    ];
    if SKIP_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    if is_comment_line(trimmed) {
        let uncommented = trimmed
            .trim_start_matches("//")
            .trim_start_matches('#')
            .trim_start_matches("/*")
            .trim_start_matches("--")
            .trim()
            .to_ascii_lowercase();
        return is_assertion_or_invariant_line(&uncommented);
    }
    false
}

fn extract_active_code_in_block_state(mut in_block: bool, line: &str) -> (String, bool) {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_block {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                in_block = false;
                out.push(' ');
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_str {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_str = false;
            }
            if let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if i + 1 < bytes.len()
            && bytes[i] == b'/'
            && bytes[i + 1] == b'/'
            && (i == 0 || bytes[i - 1] != b':')
        {
            if let Some(rest) = line.get(i..) {
                out.push_str(rest);
            }
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            in_block = true;
            out.push(' ');
            i += 2;
            continue;
        }
        if let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, in_block)
}

fn strip_block_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut in_block = false;
    while i < bytes.len() {
        if in_block {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                in_block = false;
                out.push(' ');
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            in_block = true;
            i += 2;
        } else if let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn strip_line_comment(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_double = false;
    let mut escaped = false;
    while i < bytes.len() {
        if in_double {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            // Do not treat URI schemes (`http://`, `spec://`, `spiffe://`) as line comments.
            if i == 0 || bytes[i - 1] != b':' {
                return line.get(..i).unwrap_or("").to_string();
            }
        }
        if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            // Only treat `--` as a SQL/Lean/Haskell line comment when at start or preceded by space
            // and followed by space or end-of-line (not `--flag` or `x--`).
            let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
            let next_ok = i + 2 >= bytes.len() || bytes[i + 2].is_ascii_whitespace();
            if prev_ok && next_ok {
                return line.get(..i).unwrap_or("").to_string();
            }
        }
        if bytes[i] == b'#' {
            // Do not strip Rust outer/inner attributes (`#[...]`, `#![...]`, `# [ ... ]`).
            let mut next = i + 1;
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            if next < bytes.len() && matches!(bytes[next], b'[' | b'!') {
                i += 1;
                continue;
            }
            return line.get(..i).unwrap_or("").to_string();
        }
        i += 1;
    }
    line.to_string()
}

fn strip_comments_and_strings(line: &str) -> String {
    let no_block = strip_block_comments(line);
    let no_comment = strip_line_comment(&no_block);
    let mut out = String::with_capacity(no_comment.len());
    let bytes = no_comment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            out.push(' ');
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if let Some(ch) = no_comment.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn count_keyword(code: &str, keyword: &str) -> usize {
    code.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|tok| *tok == keyword)
        .count()
}

fn is_comment_line(trimmed: &str) -> bool {
    if let Some(after_hash) = trimmed.strip_prefix('#') {
        let next = after_hash.trim_start();
        return !(next.starts_with('[') || next.starts_with('!'));
    }
    trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("--")
}

fn is_assertion_or_invariant_line(lower: &str) -> bool {
    const ASSERT_PREFIXES_OR_TOKENS: &[&str] = &[
        "assert!",
        "assert_eq!",
        "assert_ne!",
        "assert(",
        "assert ",
        "debug_assert",
        "ensures",
        "requires",
        "invariant",
        "expect(",
        "#[should_panic]",
        "forbid(",
        "deny(",
        "verify(",
        "check_invariant",
    ];
    ASSERT_PREFIXES_OR_TOKENS
        .iter()
        .any(|tok| lower.contains(tok))
}
