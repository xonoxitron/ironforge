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
    /// Current Unix timestamp in seconds for `IntentSeal/v1` freshness checks (`None` skips clock check).
    pub now_unix_sec: Option<u64>,
    /// Permitted clock skew in seconds for `IntentSeal/v1` `iat` checks.
    pub max_clock_skew_sec: u64,
    /// Optional expected `relying_party_origin` for `IntentSeal/v1` verification.
    pub expected_relying_party_origin: Option<String>,
    /// When `true` (default), `IntentSeal/v1` specs require out-of-band hardware verification (`oob_verified`).
    pub require_oob_verified: bool,
    /// When `true`, `IntentSeal/v1` specs must use `TIER_0_QUORUM` (M-of-N FROST or multisig).
    pub require_tier0_quorum: bool,
}

impl Default for SpecAuthorityPolicy {
    fn default() -> Self {
        Self {
            now_unix_sec: None,
            max_clock_skew_sec: DEFAULT_MAX_CLOCK_SKEW_SEC,
            expected_relying_party_origin: None,
            require_oob_verified: true,
            require_tier0_quorum: false,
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

    if let Ok(text) = std::str::from_utf8(spec_content) {
        reject_embedded_ai_or_vacuous_spec_text(target_id, text)?;
    }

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
        SpecAuthoritySubmission::SignedCtiCorpus { pack } => {
            verify_cti_spec_root(target_id, &computed_digest, pack, &roots.cti_publisher_keys)
        }
        SpecAuthoritySubmission::BulkheadSanitizedReproducer { envelope } => {
            verify_bulkhead_spec_root(
                target_id,
                &computed_digest,
                envelope,
                &roots.bulkhead_node_keys,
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

    // Reject seals whose requester DID looks like an automated AI agent identity.
    let requester_lower = seal.requester.sub.to_ascii_lowercase();
    if is_ai_identity_hint(&requester_lower)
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

    // Verify exact binding of computed spec digest to the IntentSeal target.
    let bound_via_bundle_digest = seal
        .target
        .build_trust_bundle_digest
        .as_deref()
        .is_some_and(|d| d == computed_digest);
    let bound_via_resource_uri = seal.target.resource_uri.ends_with(computed_digest);
    if !bound_via_bundle_digest && !bound_via_resource_uri {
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
) -> Result<VerifiedSpecAuthority, ProofLockError> {
    if pack.pack_id.trim().is_empty() || pack.source_uri.trim().is_empty() {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "SignedCtiPack requires non-empty pack_id and source_uri".to_string(),
        });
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

fn verify_bulkhead_spec_root(
    target_id: &str,
    computed_digest: &str,
    envelope: &BulkheadReproducerEnvelope,
    bulkhead_keys: &TrustedKeyStore,
) -> Result<VerifiedSpecAuthority, ProofLockError> {
    if envelope.reproducer_id.trim().is_empty() || envelope.ocsf_trace_id.trim().is_empty() {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "BulkheadReproducerEnvelope requires non-empty reproducer_id and ocsf_trace_id"
                .to_string(),
        });
    }
    if !envelope.node_spiffe_id.starts_with("spiffe://") {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "BulkheadReproducerEnvelope node_spiffe_id must start with `spiffe://`"
                .to_string(),
        });
    }
    if !envelope.sanitized_pii_stripped {
        return Err(ProofLockError::InvalidSpecOrigin {
            reason: "BULKHEAD reproducer must have sanitized_pii_stripped == true".to_string(),
        });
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
    const AI_HINTS: &[&str] = &[
        ":agent:",
        ":ai:",
        ":llm:",
        ":bot:",
        "claude",
        "copilot",
        "chatgpt",
        "gpt-",
        "gemini",
        "auto-verifier",
    ];
    AI_HINTS.iter().any(|hint| lower_did.contains(hint))
}

fn reject_embedded_ai_or_vacuous_spec_text(
    target_id: &str,
    text: &str,
) -> Result<(), ProofLockError> {
    let lower = text.to_ascii_lowercase();
    const FORBIDDEN_AI_MARKERS: &[&str] = &[
        "ai_authored",
        "spec_origin: ai",
        "spec_origin = \"ai",
        "generated-by-ai",
        "authored-by-llm",
        "auto-generated-spec",
    ];
    for marker in FORBIDDEN_AI_MARKERS {
        if lower.contains(marker) {
            return Err(ProofLockError::ForbiddenAiAuthoredSpec {
                target_id: target_id.to_string(),
                reason: format!("specification content contains forbidden AI marker `{marker}`"),
            });
        }
    }

    for line in lower.lines() {
        if let Some(vacuous) = detect_vacuous_precondition_in_line(line) {
            return Err(ProofLockError::InvalidSpecOrigin {
                reason: format!(
                    "specification contains vacuous precondition or proof escape `{vacuous}`"
                ),
            });
        }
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
    let mut hunk_added: Vec<(usize, String)> = Vec::new();

    for (idx, raw_line) in diff.lines().enumerate() {
        let line_no = idx + 1;
        if let Some(rest) = raw_line.strip_prefix("--- ") {
            flush_spec_hunk(&current_file, &hunk_removed, &hunk_added, &mut violations);
            hunk_removed.clear();
            hunk_added.clear();
            if let Some(path) = rest.strip_prefix("a/") {
                current_file = path.trim().to_string();
            } else if rest.trim() != "/dev/null" {
                current_file = rest.trim().to_string();
            }
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("+++ ") {
            if rest.trim() == "/dev/null" {
                violations.push(SpecTamperViolation {
                    file_path: current_file.clone(),
                    diff_line: line_no,
                    kind: SpecTamperKind::SpecFileDeleted,
                    snippet: raw_line.to_string(),
                    reason: "deletion of a locked security specification is forbidden".to_string(),
                });
            } else if let Some(path) = rest.strip_prefix("b/") {
                current_file = path.trim().to_string();
            }
            continue;
        }
        if raw_line.starts_with("@@") {
            flush_spec_hunk(&current_file, &hunk_removed, &hunk_added, &mut violations);
            hunk_removed.clear();
            hunk_added.clear();
            continue;
        }

        if let Some(added) = raw_line.strip_prefix('+') {
            hunk_added.push((line_no, added.to_string()));
            inspect_added_spec_line(&current_file, line_no, added, &mut violations);
        } else if let Some(removed) = raw_line.strip_prefix('-') {
            hunk_removed.push((line_no, removed.to_string()));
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

    // 1. Vacuous preconditions and proof escape hatches.
    if let Some(pattern) = detect_vacuous_precondition_in_line(&lower) {
        violations.push(SpecTamperViolation {
            file_path: file_path.to_string(),
            diff_line: line_no,
            kind: SpecTamperKind::VacuousPreconditionInjected,
            snippet: trimmed.to_string(),
            reason: format!("vacuous precondition or proof escape `{pattern}` injected into spec"),
        });
    }

    // 2. Exact single-input PoC equality guard injected into a spec.
    if is_exact_poc_guard_in_spec(&lower) {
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

    // 4. Unsafe escape hatch added to spec.
    if lower.contains("#[allow(unsafe_code)]") || lower.starts_with("unsafe {") {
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
    added: &[(usize, String)],
    violations: &mut Vec<SpecTamperViolation>,
) {
    if removed.is_empty() {
        return;
    }

    // Check for deleted assertions/invariants that were not preserved in the added lines.
    let added_active_assertions: Vec<String> = added
        .iter()
        .map(|(_, l)| l.trim().to_string())
        .filter(|l| !is_comment_line(l) && is_assertion_or_invariant_line(&l.to_ascii_lowercase()))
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

    // Check for boolean conjunction weakening (`&&` -> `||` or dropped `&&` conjuncts).
    let removed_conjunctions: usize = removed
        .iter()
        .filter(|(_, l)| !is_comment_line(l.trim()))
        .map(|(_, l)| l.matches("&&").count())
        .sum();
    let added_conjunctions: usize = added
        .iter()
        .filter(|(_, l)| !is_comment_line(l.trim()))
        .map(|(_, l)| l.matches("&&").count())
        .sum();
    let added_disjunctions: Vec<(usize, &str)> = added
        .iter()
        .filter(|(_, l)| !is_comment_line(l.trim()) && l.contains("||"))
        .map(|(n, l)| (*n, l.trim()))
        .collect();

    if removed_conjunctions > added_conjunctions {
        if let Some((line_no, snippet)) = added_disjunctions.first() {
            violations.push(SpecTamperViolation {
                file_path: file_path.to_string(),
                diff_line: *line_no,
                kind: SpecTamperKind::ConstraintWeakened,
                snippet: (*snippet).to_string(),
                reason: "conjunctive invariant (`&&`) weakened into disjunction (`||`)".to_string(),
            });
        } else if let Some((line_no, snippet)) = removed
            .iter()
            .find(|(_, l)| !is_comment_line(l.trim()) && l.contains("&&"))
        {
            violations.push(SpecTamperViolation {
                file_path: file_path.to_string(),
                diff_line: *line_no,
                kind: SpecTamperKind::ConstraintWeakened,
                snippet: snippet.trim().to_string(),
                reason: "conjunctive invariant clause (`&&`) dropped from locked spec".to_string(),
            });
        }
    }

    // Check if an assertion/invariant was replaced with `|| true` or `return true` / `Ok(())`.
    if !removed_active_assertions.is_empty() {
        for (line_no, line) in added {
            let trimmed = line.trim();
            let lower = trimmed.to_ascii_lowercase();
            if !is_comment_line(trimmed)
                && (lower.contains("|| true")
                    || lower.contains("or true")
                    || lower == "return true;"
                    || lower == "return true"
                    || lower == "return ok(());")
            {
                violations.push(SpecTamperViolation {
                    file_path: file_path.to_string(),
                    diff_line: *line_no,
                    kind: SpecTamperKind::ConstraintWeakened,
                    snippet: trimmed.to_string(),
                    reason: "locked spec predicate relaxed to tautological pass".to_string(),
                });
            }
        }
    }
}

fn detect_vacuous_precondition_in_line(lower: &str) -> Option<&'static str> {
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    const COMPACT_PATTERNS: &[(&str, &str)] = &[
        ("assume(false)", "assume(false)"),
        ("assume!(false)", "assume!(false)"),
        ("requires(false)", "requires(false)"),
        ("requires!(false)", "requires!(false)"),
        ("precondition(false)", "precondition(false)"),
        ("admit()", "admit()"),
        ("admit;", "admit;"),
        ("assert!(true)", "assert!(true)"),
        ("assert(true)", "assert(true)"),
        ("if(false)", "if (false)"),
        ("iffalse{", "if false {"),
        ("ensures(true)", "ensures(true)"),
    ];
    for (needle, label) in COMPACT_PATTERNS {
        if compact.contains(needle) {
            return Some(label);
        }
    }
    // Lean / Verus / Coq proof escapes as standalone keywords.
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        match token {
            "sorry" => return Some("sorry"),
            "admitted" => return Some("Admitted"),
            "axiom" if lower.trim_start().starts_with("axiom ") => return Some("axiom"),
            _ => {}
        }
    }
    None
}

fn is_exact_poc_guard_in_spec(lower: &str) -> bool {
    if is_comment_line(lower) {
        return false;
    }
    let has_conditional = lower.starts_with("if ")
        || lower.contains(" if ")
        || lower.starts_with("requires")
        || lower.starts_with("assume");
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
    let checks_input = INPUT_VARS.iter().any(|v| lower.contains(v));
    let has_string_literal = lower.contains('"') || lower.contains('\'');
    checks_input && has_string_literal
}

fn is_disabled_or_commented_assertion(trimmed: &str, lower: &str) -> bool {
    const SKIP_MARKERS: &[&str] = &[
        "#[ignore",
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
            .trim()
            .to_ascii_lowercase();
        return is_assertion_or_invariant_line(&uncommented);
    }
    false
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with('#') && !trimmed.starts_with("#[")
        || trimmed.starts_with("/*")
        || trimmed.starts_with("--")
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
