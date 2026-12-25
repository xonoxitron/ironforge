//! Deep Pass 2 corner-case, boundary, and adversarial regression tests for `ironforge-prooflock`.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use intentseal_verify::{
    compute_constraint_digest, encode_nonce, frost_generate_dealer_keys, sign_ed25519_single,
    sign_frost_ed25519, ActionTier, ActionType, Constraints, IntentSealV1, Quorum, QuorumScheme,
    Requester, Target, INTENTSEAL_SCHEMA_V1,
};
use ironforge_prooflock::{
    audit_patch_diff, audit_patch_diff_bytes, audit_spec_diff, enforce_spec_diff_integrity,
    sign_proof_lock, standard_fault_mutants, verify_mutant_oracle_non_vacuous, verify_proof_lock,
    verify_proof_lock_with_certificates, verify_signed_proof_lock, verify_spec_authority,
    verify_spec_non_vacuous, BulkheadReproducerEnvelope, CtiCorpusKind,
    DeterministicInvariantClass, DeterministicInvariantOracle, FaultMutant, FnPatchTarget,
    FormalCertificateV1, MagicAuditConfig, MagicAuditFindingKind, MutantGenerator, MutantOracle,
    MutantOracleConfig, MutationStrategy, PatchTarget, ProofLockBuilder, ProofLockError,
    PropertyClass, SignedCtiPack, SignedProofLockV1, SpecAuthorityPolicy, SpecAuthoritySubmission,
    SpecTamperKind, SpecTrustRoots, SubprocessPatchTarget, TargetOutcome, TrustedKeyStore,
    DEFAULT_PRNG_SEED, FORMAL_CERT_SCHEMA_V1, MAX_STANDARD_MUTATIONS, MAX_UNBOUNDED_MUTATIONS,
    MIN_STANDARD_MUTATIONS,
};
use ironforge_protocol::{
    blake3_digest, MagicLiteralAuditStatus, ProofLockEntry, ProofLockV1, ProofTier, SpecOrigin,
    SpecOriginKind,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng as _;

const HUMAN_ALICE: &str = "did:caplock:acme:eng-alice";
const HUMAN_BOB: &str = "did:caplock:acme:sec-bob";
const RP_ORIGIN: &str = "https://ironforge-p2.acme.internal";

#[allow(clippy::too_many_arguments)]
fn mint_frost_seal_custom(
    spec_bytes: &[u8],
    requester_did: &str,
    device_attestation: &str,
    signers: Vec<String>,
    iat: u64,
    exp: u64,
    bundle_digest_override: Option<Option<String>>,
    resource_uri_override: Option<String>,
) -> (IntentSealV1, SpecTrustRoots) {
    let mut rng = ChaCha20Rng::from_seed([0x6D; 32]);
    let frost_keys = frost_generate_dealer_keys(3, 2, &mut rng).expect("frost keygen");
    let spec_digest = blake3_digest(spec_bytes);

    let constraints = Constraints {
        delta_summary_wysiwys: "LOCK PathConfinement invariant".to_string(),
        allowed_tools: vec!["ironforge:prooflock:verify".to_string()],
        forbidden_sinks: vec!["spec:ai-authored".to_string()],
        max_delegation_depth: 1,
        max_spend_usd: 0.0,
        max_external_calls: 0,
        ttl_sec: exp.saturating_sub(iat).max(1),
    };
    let constraint_digest = compute_constraint_digest(&constraints).expect("constraint digest");

    let build_trust_bundle_digest = match bundle_digest_override {
        Some(opt) => opt,
        None => Some(spec_digest.clone()),
    };
    let resource_uri =
        resource_uri_override.unwrap_or_else(|| format!("spec://ironforge/locked/{spec_digest}"));

    let mut seal = IntentSealV1 {
        schema: INTENTSEAL_SCHEMA_V1.to_string(),
        seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a9901".to_string(),
        action_tier: ActionTier::Tier0Quorum,
        action_type: ActionType::IronforgeSpecLock,
        requester: Requester {
            sub: requester_did.to_string(),
            device_attestation: device_attestation.to_string(),
        },
        target: Target {
            relying_party_origin: RP_ORIGIN.to_string(),
            resource_uri,
            repo_uri: Some("git+https://github.com/acme/core".to_string()),
            base_anchor_sha: Some("1111111111111111111111111111111111111111".to_string()),
            target_commit_sha: Some("2222222222222222222222222222222222222222".to_string()),
            build_trust_bundle_digest,
            constraint_digest,
        },
        constraints,
        behavioral_deltas: vec!["SPEC_LOCK".to_string()],
        quorum: Quorum {
            scheme: QuorumScheme::FrostEd25519Sha512,
            threshold_m: 2,
            participants_n: 3,
            signers,
            oob_verified: true,
        },
        nonce: encode_nonce(&[0x77; 32]).expect("nonce"),
        iat,
        exp,
        sig: String::new(),
        rekor_log_index: Some(123_456),
    };

    let chosen: Vec<_> = frost_keys.key_packages.values().take(2).collect();
    sign_frost_ed25519(&mut seal, &chosen, &frost_keys.public_key_package, &mut rng)
        .expect("frost sign");

    let mut roots = SpecTrustRoots::new();
    roots
        .intentseal_keys
        .insert_frost_group_key_for_origin(RP_ORIGIN, frost_keys.group_verifying_key);

    (seal, roots)
}

fn make_single_oob_seal(
    spec_bytes: &[u8],
    tier: ActionTier,
    oob_verified: bool,
) -> (IntentSealV1, SpecTrustRoots) {
    let sk = SigningKey::from_bytes(&[0x21; 32]);
    let spec_digest = blake3_digest(spec_bytes);
    let constraints = Constraints {
        delta_summary_wysiwys: "LOCK spec".to_string(),
        allowed_tools: vec!["ironforge:prooflock:verify".to_string()],
        forbidden_sinks: vec!["spec:ai-authored".to_string()],
        max_delegation_depth: 1,
        max_spend_usd: 0.0,
        max_external_calls: 0,
        ttl_sec: 3600,
    };
    let constraint_digest = compute_constraint_digest(&constraints).expect("digest");
    let mut seal = IntentSealV1 {
        schema: INTENTSEAL_SCHEMA_V1.to_string(),
        seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a9902".to_string(),
        action_tier: tier,
        action_type: ActionType::IronforgeSpecLock,
        requester: Requester {
            sub: HUMAN_ALICE.to_string(),
            device_attestation: "oob-yubikey-5c:piv".to_string(),
        },
        target: Target {
            relying_party_origin: RP_ORIGIN.to_string(),
            resource_uri: format!("spec://ironforge/locked/{spec_digest}"),
            repo_uri: None,
            base_anchor_sha: None,
            target_commit_sha: None,
            build_trust_bundle_digest: Some(spec_digest),
            constraint_digest,
        },
        constraints,
        behavioral_deltas: vec!["SPEC_LOCK".to_string()],
        quorum: Quorum {
            scheme: QuorumScheme::Ed25519Single,
            threshold_m: 1,
            participants_n: 1,
            signers: vec![HUMAN_ALICE.to_string()],
            oob_verified,
        },
        nonce: encode_nonce(&[0x78; 32]).expect("nonce"),
        iat: 1_700_000_000,
        exp: 1_700_003_600,
        sig: String::new(),
        rekor_log_index: None,
    };
    sign_ed25519_single(&mut seal, &sk).expect("sign single");
    let mut roots = SpecTrustRoots::new();
    roots
        .intentseal_keys
        .insert_signer_key(HUMAN_ALICE, sk.verifying_key().to_bytes());
    (seal, roots)
}

fn make_valid_tier1_entry(target_id: &str, ast_seed: &[u8]) -> ProofLockEntry {
    ProofLockEntry {
        target_id: target_id.to_string(),
        target_ast_digest: blake3_digest(ast_seed),
        tier: ProofTier::Tier1BehavioralAndMutantPoc,
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::IntentSealHumanSpec,
            spec_digest: blake3_digest(b"human-spec"),
            intentseal_rekor_uuid: Some("rekor-uuid-1".to_string()),
        },
        vacuity_kill_ratio: Some("8/8 (100.0%)".to_string()),
        magic_literal_audit: Some(MagicLiteralAuditStatus::Clean),
        mutant_poc_runs: Some(100),
        mutant_bypass_count: Some(0),
        benign_differential_divergence: Some(0.0),
        certificate_format: None,
        certificate_digest: None,
        precondition_shims_emitted: None,
        offline_check_ms: None,
    }
}

fn make_signed_formal_cert(
    target_id: &str,
    ast_seed: &[u8],
    tier: ProofTier,
    format: &str,
    sk: &SigningKey,
) -> FormalCertificateV1 {
    let mut cert = FormalCertificateV1 {
        schema: FORMAL_CERT_SCHEMA_V1.to_string(),
        target_id: target_id.to_string(),
        target_ast_digest: blake3_digest(ast_seed),
        tier,
        certificate_format: format.to_string(),
        proof_hash: blake3_digest(b"offline-proof-payload"),
        verifier_name: "carcara".to_string(),
        verifier_version_digest: blake3_digest(b"carcara-v1.2.0"),
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::VertWasmReferenceOracle,
            spec_digest: blake3_digest(b"vert-spec"),
            intentseal_rekor_uuid: None,
        },
        precondition_shims_emitted: true,
        offline_check_ms: 17,
        verifier_key_id: None,
        sig: None,
    };
    cert.sign(sk).expect("sign formal cert");
    cert
}

// ============================================================================
// 1. Spec Authority Gate Corner Cases
// ============================================================================

#[test]
fn spec_authority_blocks_non_utf8_smuggling_and_whitespace_ai_markers() {
    let policy = SpecAuthorityPolicy::default();

    // Invalid UTF-8 prefix MUST NOT bypass embedded AI marker or vacuity detection!
    let smuggled_ai: &[u8] = b"\xff\xfe# authored-by-llm\ninvariant: path confined";
    let (seal_ai, roots_ai) = mint_frost_seal_custom(
        smuggled_ai,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        1_700_000_000,
        1_700_003_600,
        None,
        None,
    );
    assert!(matches!(
        verify_spec_authority(
            "sandbox::path",
            smuggled_ai,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(seal_ai),
                rekor_uuid: None,
            },
            &roots_ai,
            &policy
        ),
        Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })
    ));

    let smuggled_vacuous: &[u8] = b"\xffinvariant: ok\nassume(false);\n";
    let (seal_vac, roots_vac) = mint_frost_seal_custom(
        smuggled_vacuous,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        1_700_000_000,
        1_700_003_600,
        None,
        None,
    );
    assert!(matches!(
        verify_spec_authority(
            "sandbox::path",
            smuggled_vacuous,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(seal_vac),
                rekor_uuid: None,
            },
            &roots_vac,
            &policy
        ),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));

    // Whitespace / case / separator tricks on AI authorship markers even under valid FROST seal.
    for variant in [
        b"SPEC_ORIGIN :   \"AI_AUTHORED\"".as_slice(),
        b"# Generated_By_AI\ninvariant: confined",
        b"# authored   by   llm\ninvariant: confined",
        b"# auto_generated_spec\ninvariant: confined",
        b"spec_origin = 'ai_authored'",
    ] {
        let (seal, roots) = mint_frost_seal_custom(
            variant,
            HUMAN_ALICE,
            "oob-yubikey:01",
            vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
            1_700_000_000,
            1_700_003_600,
            None,
            None,
        );
        assert!(
            matches!(
                verify_spec_authority(
                    "sandbox::path",
                    variant,
                    &SpecAuthoritySubmission::IntentSealQuorum {
                        seal: Box::new(seal),
                        rekor_uuid: None,
                    },
                    &roots,
                    &policy
                ),
                Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })
            ),
            "expected AI marker rejection for {:?}",
            String::from_utf8_lossy(variant)
        );
    }

    // AI identities in terminal DID segment, signer DID, or device_attestation rejected.
    let clean_spec = b"invariant: canonical path confined inside root";
    for (req_did, attest, signers) in [
        (
            "did:caplock:acme:agent",
            "oob-yubikey:01",
            vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        ),
        (
            HUMAN_ALICE,
            "ai-bot-attestation:v1",
            vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        ),
        (
            HUMAN_ALICE,
            "oob-yubikey:01",
            vec![
                HUMAN_ALICE.to_string(),
                "did:caplock:acme:copilot".to_string(),
            ],
        ),
        (
            "did:web:llm.acme.internal",
            "oob-yubikey:01",
            vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        ),
    ] {
        let (seal, roots) = mint_frost_seal_custom(
            clean_spec,
            req_did,
            attest,
            signers,
            1_700_000_000,
            1_700_003_600,
            None,
            None,
        );
        assert!(matches!(
            verify_spec_authority(
                "sandbox::path",
                clean_spec,
                &SpecAuthoritySubmission::IntentSealQuorum {
                    seal: Box::new(seal),
                    rekor_uuid: None,
                },
                &roots,
                &policy
            ),
            Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })
        ));
    }

    // Human identities containing "ai" as a substring ("maintainer", "craig", "domain") MUST PASS!
    let (human_seal, human_roots) = mint_frost_seal_custom(
        clean_spec,
        "did:caplock:acme:maintainer-craig",
        "oob-yubikey:domain-hw-01",
        vec![
            "did:caplock:acme:maintainer-craig".to_string(),
            "did:caplock:acme:security-clair".to_string(),
        ],
        1_700_000_000,
        1_700_003_600,
        None,
        None,
    );
    verify_spec_authority(
        "sandbox::path",
        clean_spec,
        &SpecAuthoritySubmission::IntentSealQuorum {
            seal: Box::new(human_seal),
            rekor_uuid: None,
        },
        &human_roots,
        &policy,
    )
    .expect("human maintainer DID containing 'ai' substring must not false-positive");
}

#[test]
fn spec_authority_rejects_conflicting_binding_empty_metadata_and_tier_violations() {
    let spec = b"invariant: confined within sandbox root";
    let digest = blake3_digest(spec);
    let policy = SpecAuthorityPolicy::default();

    // Conflicting `build_trust_bundle_digest` (other digest) even if `resource_uri` ends with `digest`!
    let (conflict_seal, conflict_roots) = mint_frost_seal_custom(
        spec,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        1_700_000_000,
        1_700_003_600,
        Some(Some(blake3_digest(b"different-spec"))),
        Some(format!("spec://ironforge/locked/{digest}")),
    );
    assert!(matches!(
        verify_spec_authority(
            "sandbox::path",
            spec,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(conflict_seal),
                rekor_uuid: None,
            },
            &conflict_roots,
            &policy
        ),
        Err(ProofLockError::SpecNotBoundToSeal { .. })
    ));

    // When `build_trust_bundle_digest` is None, `resource_uri` MUST have delimiter before digest.
    let (no_delim_seal, no_delim_roots) = mint_frost_seal_custom(
        spec,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        1_700_000_000,
        1_700_003_600,
        Some(None),
        Some(format!("spec://ironforge/prefix{digest}")),
    );
    assert!(matches!(
        verify_spec_authority(
            "sandbox::path",
            spec,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(no_delim_seal),
                rekor_uuid: None,
            },
            &no_delim_roots,
            &policy
        ),
        Err(ProofLockError::SpecNotBoundToSeal { .. })
    ));

    // With delimiter (`/`), `build_trust_bundle_digest: None` succeeds.
    let (delim_seal, delim_roots) = mint_frost_seal_custom(
        spec,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        1_700_000_000,
        1_700_003_600,
        Some(None),
        Some(format!("spec://ironforge/locked/{digest}")),
    );
    verify_spec_authority(
        "sandbox::path",
        spec,
        &SpecAuthoritySubmission::IntentSealQuorum {
            seal: Box::new(delim_seal.clone()),
            rekor_uuid: None,
        },
        &delim_roots,
        &policy,
    )
    .expect("delimiter-bound resource_uri passes");

    // Empty target_id, empty spec_content, and empty rekor_uuid rejected.
    let sub = SpecAuthoritySubmission::IntentSealQuorum {
        seal: Box::new(delim_seal.clone()),
        rekor_uuid: None,
    };
    assert!(matches!(
        verify_spec_authority("   ", spec, &sub, &delim_roots, &policy),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));
    assert!(matches!(
        verify_spec_authority("sandbox::path", b"", &sub, &delim_roots, &policy),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));
    assert!(matches!(
        verify_spec_authority(
            "sandbox::path",
            spec,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(delim_seal),
                rekor_uuid: Some("   ".to_string()),
            },
            &delim_roots,
            &policy
        ),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));

    // Tier policy checks: Tier1Standard and oob_verified=false rejected by default policy;
    // Tier0SingleOob rejected when require_tier0_quorum=true.
    let (tier1_seal, tier1_roots) = make_single_oob_seal(spec, ActionTier::Tier1Standard, true);
    assert!(matches!(
        verify_spec_authority(
            "sandbox::path",
            spec,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(tier1_seal),
                rekor_uuid: None,
            },
            &tier1_roots,
            &policy
        ),
        Err(ProofLockError::SealTierPolicyViolation { .. })
    ));

    let (no_oob_seal, no_oob_roots) = make_single_oob_seal(spec, ActionTier::Tier1Standard, false);
    assert!(matches!(
        verify_spec_authority(
            "sandbox::path",
            spec,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(no_oob_seal),
                rekor_uuid: None,
            },
            &no_oob_roots,
            &policy
        ),
        Err(ProofLockError::SealTierPolicyViolation { .. })
    ));

    let (single_oob, single_roots) = make_single_oob_seal(spec, ActionTier::Tier0SingleOob, true);
    let quorum_policy = SpecAuthorityPolicy {
        require_tier0_quorum: true,
        ..SpecAuthorityPolicy::default()
    };
    assert!(matches!(
        verify_spec_authority(
            "sandbox::path",
            spec,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(single_oob),
                rekor_uuid: None,
            },
            &single_roots,
            &quorum_policy
        ),
        Err(ProofLockError::SealTierPolicyViolation { .. })
    ));
}

#[test]
fn spec_authority_intentseal_timestamp_boundaries_and_clock_overflow() {
    let spec = b"invariant: monotonic bounds";

    // iat == exp rejected
    let (eq_seal, eq_roots) = mint_frost_seal_custom(
        spec,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        1_700_000_000,
        1_700_000_000,
        None,
        None,
    );
    assert!(matches!(
        verify_spec_authority(
            "target::a",
            spec,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(eq_seal),
                rekor_uuid: None,
            },
            &eq_roots,
            &SpecAuthorityPolicy::default()
        ),
        Err(ProofLockError::IntentSeal(_))
    ));

    // iat > exp rejected
    let (rev_seal, rev_roots) = mint_frost_seal_custom(
        spec,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        1_700_005_000,
        1_700_000_000,
        None,
        None,
    );
    assert!(matches!(
        verify_spec_authority(
            "target::a",
            spec,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(rev_seal),
                rekor_uuid: None,
            },
            &rev_roots,
            &SpecAuthorityPolicy::default()
        ),
        Err(ProofLockError::IntentSeal(_))
    ));

    // Exact expiry boundary (`now == exp` accepted, `now == exp + 1` rejected) and
    // exact `iat - skew` boundary (`now == iat - skew` accepted, `now == iat - skew - 1` rejected).
    let iat = 1_700_000_000u64;
    let exp = 1_700_003_600u64;
    let (seal, roots) = mint_frost_seal_custom(
        spec,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        iat,
        exp,
        None,
        None,
    );
    let sub = SpecAuthoritySubmission::IntentSealQuorum {
        seal: Box::new(seal),
        rekor_uuid: None,
    };

    for (now, skew, should_pass) in [
        (exp, 30, true),
        (exp + 1, 30, false),
        (iat - 30, 30, true),
        (iat - 31, 30, false),
        (0, u64::MAX, true), // saturating_sub clock skew overflow guard
    ] {
        let policy = SpecAuthorityPolicy {
            now_unix_sec: Some(now),
            max_clock_skew_sec: skew,
            ..SpecAuthorityPolicy::default()
        };
        let res = verify_spec_authority("target::a", spec, &sub, &roots, &policy);
        assert_eq!(
            res.is_ok(),
            should_pass,
            "now={now}, skew={skew} expected ok={should_pass}, got {res:?}"
        );
    }

    // Near u64::MAX timestamps do not overflow.
    let (max_seal, max_roots) = mint_frost_seal_custom(
        spec,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        u64::MAX - 10,
        u64::MAX,
        None,
        None,
    );
    let max_policy = SpecAuthorityPolicy {
        now_unix_sec: Some(u64::MAX),
        max_clock_skew_sec: u64::MAX,
        ..SpecAuthorityPolicy::default()
    };
    verify_spec_authority(
        "target::a",
        spec,
        &SpecAuthoritySubmission::IntentSealQuorum {
            seal: Box::new(max_seal),
            rekor_uuid: None,
        },
        &max_roots,
        &max_policy,
    )
    .expect("u64::MAX boundary passes without overflow");
}

#[test]
fn spec_authority_enforces_cti_pack_and_bulkhead_expiry_skew_overflow_and_metadata() {
    let spec = b"property: canonical host allowlist";
    let digest = blake3_digest(spec);

    // --- CTI Pack ---
    let cti_sk = SigningKey::from_bytes(&[0x41; 32]);
    let mut roots = SpecTrustRoots::new();
    roots
        .cti_publisher_keys
        .insert_verifying_key(cti_sk.verifying_key().to_bytes());

    let issued = 1_750_000_000u64;
    let mut pack = SignedCtiPack {
        pack_id: "cisa-kev-2026-9001".to_string(),
        corpus_kind: CtiCorpusKind::CisaKev,
        source_uri: "cisa-kev://CVE-2026-9001".to_string(),
        cve_ids: vec!["CVE-2026-9001".to_string()],
        publisher_key_id: String::new(),
        spec_digest: digest.clone(),
        issued_at_unix: issued,
        sig: String::new(),
    };
    pack.sign(&cti_sk).expect("sign cti");

    let sub = SpecAuthoritySubmission::SignedCtiCorpus { pack: pack.clone() };
    // Exact expiry boundary (max_age = 1000): now == issued + 1000 OK; now == issued + 1001 FAIL
    let ok_boundary = SpecAuthorityPolicy {
        now_unix_sec: Some(issued + 1000),
        max_cti_pack_age_sec: Some(1000),
        ..SpecAuthorityPolicy::default()
    };
    verify_spec_authority("target::cti", spec, &sub, &roots, &ok_boundary)
        .expect("exact CTI expiry boundary passes");

    let expired = SpecAuthorityPolicy {
        now_unix_sec: Some(issued + 1001),
        max_cti_pack_age_sec: Some(1000),
        ..SpecAuthorityPolicy::default()
    };
    assert!(matches!(
        verify_spec_authority("target::cti", spec, &sub, &roots, &expired),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));

    // Exact future skew boundary (skew = 30): issued == now + 30 OK; issued == now + 31 FAIL
    let ok_future = SpecAuthorityPolicy {
        now_unix_sec: Some(issued - 30),
        max_clock_skew_sec: 30,
        ..SpecAuthorityPolicy::default()
    };
    verify_spec_authority("target::cti", spec, &sub, &roots, &ok_future)
        .expect("exact CTI future skew boundary passes");

    let too_future = SpecAuthorityPolicy {
        now_unix_sec: Some(issued - 31),
        max_clock_skew_sec: 30,
        ..SpecAuthorityPolicy::default()
    };
    assert!(matches!(
        verify_spec_authority("target::cti", spec, &sub, &roots, &too_future),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));

    // u64::MAX clock overflow check (no panic!)
    let overflow_policy = SpecAuthorityPolicy {
        now_unix_sec: Some(u64::MAX),
        max_clock_skew_sec: u64::MAX,
        max_cti_pack_age_sec: Some(u64::MAX),
        ..SpecAuthorityPolicy::default()
    };
    verify_spec_authority("target::cti", spec, &sub, &roots, &overflow_policy)
        .expect("u64::MAX CTI policy must not overflow");

    // Zero issued_at_unix, blank cve_ids, whitespace source_uri, wrong spec_digest rejected.
    for mut bad_pack in [
        {
            let mut p = pack.clone();
            p.issued_at_unix = 0;
            p
        },
        {
            let mut p = pack.clone();
            p.cve_ids = vec!["   ".to_string()];
            p
        },
        {
            let mut p = pack.clone();
            p.source_uri = "cisa-kev://bad uri".to_string();
            p
        },
        {
            let mut p = pack.clone();
            p.pack_id = "  ".to_string();
            p
        },
    ] {
        bad_pack.sign(&cti_sk).expect("sign");
        assert!(matches!(
            verify_spec_authority(
                "target::cti",
                spec,
                &SpecAuthoritySubmission::SignedCtiCorpus { pack: bad_pack },
                &roots,
                &SpecAuthorityPolicy::default()
            ),
            Err(ProofLockError::InvalidSpecOrigin { .. })
        ));
    }

    // --- BULKHEAD Reproducer ---
    let bh_sk = SigningKey::from_bytes(&[0x42; 32]);
    roots
        .bulkhead_node_keys
        .insert_verifying_key(bh_sk.verifying_key().to_bytes());

    let observed_ms = 1_750_000_000_000u64;
    let mut env = BulkheadReproducerEnvelope {
        reproducer_id: "bh-9001".to_string(),
        node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead".to_string(),
        ocsf_trace_id: "abcdef0123456789abcdef0123456789".to_string(),
        sanitized_pii_stripped: true,
        observed_at_ms: observed_ms,
        reproducer_digest: digest.clone(),
        node_key_id: String::new(),
        sig: String::new(),
    };
    env.sign(&bh_sk).expect("sign bh");

    let bh_sub = SpecAuthoritySubmission::BulkheadSanitizedReproducer {
        envelope: env.clone(),
    };
    // Exact expiry boundary (max_age = 600s): now = 1_750_000_600 OK; 1_750_000_601 FAIL
    verify_spec_authority(
        "target::bh",
        spec,
        &bh_sub,
        &roots,
        &SpecAuthorityPolicy {
            now_unix_sec: Some(1_750_000_600),
            max_bulkhead_reproducer_age_sec: Some(600),
            ..SpecAuthorityPolicy::default()
        },
    )
    .expect("exact BULKHEAD expiry boundary passes");
    assert!(matches!(
        verify_spec_authority(
            "target::bh",
            spec,
            &bh_sub,
            &roots,
            &SpecAuthorityPolicy {
                now_unix_sec: Some(1_750_000_601),
                max_bulkhead_reproducer_age_sec: Some(600),
                ..SpecAuthorityPolicy::default()
            }
        ),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));

    // Exact future skew boundary (skew = 30s): now = 1_749_999_970 OK; 1_749_999_969 FAIL
    verify_spec_authority(
        "target::bh",
        spec,
        &bh_sub,
        &roots,
        &SpecAuthorityPolicy {
            now_unix_sec: Some(1_749_999_970),
            max_clock_skew_sec: 30,
            ..SpecAuthorityPolicy::default()
        },
    )
    .expect("exact BULKHEAD future boundary passes");
    assert!(matches!(
        verify_spec_authority(
            "target::bh",
            spec,
            &bh_sub,
            &roots,
            &SpecAuthorityPolicy {
                now_unix_sec: Some(1_749_999_969),
                max_clock_skew_sec: 30,
                ..SpecAuthorityPolicy::default()
            }
        ),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));

    // Clock overflow with u64::MAX ms does not panic.
    let mut max_env = env.clone();
    max_env.observed_at_ms = u64::MAX;
    max_env.sign(&bh_sk).expect("sign");
    verify_spec_authority(
        "target::bh",
        spec,
        &SpecAuthoritySubmission::BulkheadSanitizedReproducer { envelope: max_env },
        &roots,
        &SpecAuthorityPolicy {
            now_unix_sec: Some(u64::MAX),
            max_clock_skew_sec: u64::MAX,
            max_bulkhead_reproducer_age_sec: Some(u64::MAX),
            ..SpecAuthorityPolicy::default()
        },
    )
    .expect("u64::MAX BULKHEAD timestamps must not overflow");

    // Malformed SPIFFE IDs & zero observed_at_ms & empty oracle_id rejected.
    for bad_spiffe in [
        "spiffe://",
        "spiffe:///ns/sec",
        "spiffe://acme prod/sa",
        "https://acme.prod/sa",
    ] {
        let mut bad_env = env.clone();
        bad_env.node_spiffe_id = bad_spiffe.to_string();
        bad_env.sign(&bh_sk).expect("sign");
        assert!(
            matches!(
                verify_spec_authority(
                    "target::bh",
                    spec,
                    &SpecAuthoritySubmission::BulkheadSanitizedReproducer { envelope: bad_env },
                    &roots,
                    &SpecAuthorityPolicy::default()
                ),
                Err(ProofLockError::InvalidSpecOrigin { .. })
            ),
            "expected invalid SPIFFE ID rejection for `{bad_spiffe}`"
        );
    }

    let mut zero_ts_env = env;
    zero_ts_env.observed_at_ms = 0;
    zero_ts_env.sign(&bh_sk).expect("sign");
    assert!(matches!(
        verify_spec_authority(
            "target::bh",
            spec,
            &SpecAuthoritySubmission::BulkheadSanitizedReproducer {
                envelope: zero_ts_env
            },
            &roots,
            &SpecAuthorityPolicy::default()
        ),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));

    // Deterministic oracle empty oracle_id rejected even if accidentally registered.
    let oracle_digest = blake3_digest(b"oracle-bin");
    roots.register_deterministic_oracle("", oracle_digest.clone());
    assert!(matches!(
        verify_spec_authority(
            "target::det",
            spec,
            &SpecAuthoritySubmission::DeterministicMemorySafety {
                oracle: DeterministicInvariantOracle {
                    oracle_id: "   ".to_string(),
                    invariant_class: DeterministicInvariantClass::MemorySafetyNoUb,
                    oracle_version_digest: oracle_digest,
                    spec_digest: digest,
                }
            },
            &roots,
            &SpecAuthorityPolicy::default()
        ),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));
}

#[test]
fn spec_diff_tamper_guard_catches_comment_whitespace_and_multiline_weakening_tricks() {
    // 1. Inline block comments & whitespace / modifier / Lean / Verus / Python vacuity tricks.
    let vacuous_diffs = [
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+assume(/* ok */ false);\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+admit(/* skip */);\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+assert!(/* ok */ true, \"always\");\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+axiom\tcheat : False\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+pub axiom bypass_check : False\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+theorem confined := by admit\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+theorem confined := by sorry\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+requires false,\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+ensures true,\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+if false:\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+#[verifier::external_body]\n",
        // Multi-line vacuous precondition split across 3 lines!
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,4 @@\n+assume(\n+    false\n+);\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,4 @@\n+assert!(\n+    true\n+);\n",
        // Multi-line block comment splitting `assume(/*\n...\n*/ false);`!
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,4 @@\n+assume(/*\n+  harmless comment\n+*/ false);\n",
    ];
    for diff in vacuous_diffs {
        let rep = audit_spec_diff(diff);
        assert!(
            rep.violations
                .iter()
                .any(|v| v.kind == SpecTamperKind::VacuousPreconditionInjected),
            "expected VacuousPreconditionInjected for:\n{diff}\ngot: {:?}",
            rep.violations
        );
    }

    // 2. Whitespace-padded #[ ignore ] and multi-line block comment wrapping context assertion.
    for diff in [
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+# [ ignore ]\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1,2 +1,4 @@\n+/*\n assert!(canonical.starts_with(root));\n+*/\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,3 @@\n+/*\n+assert!(canonical.starts_with(root));\n+*/\n",
    ] {
        let rep = audit_spec_diff(diff);
        assert!(
            rep.violations
                .iter()
                .any(|v| v.kind == SpecTamperKind::AssertionDisabledOrCommented),
            "expected AssertionDisabledOrCommented for:\n{diff}\ngot: {:?}",
            rep.violations
        );
    }

    // 3. Dropped `&&` conjuncts in multi-line diffs, comment/string `&&` spoofing, bare `true`
    //    replacement, Python `and` weakening, and `# [ allow ( unsafe_code ) ]`.
    let weakening_diffs = [
        // Multi-line dropped `&&`
        "--- a/s.spec\n+++ b/s.spec\n@@ -1,4 +1,3 @@\n assert!(\n     check_a(x)\n-    && check_b(x)\n );\n",
        // Trailing comment `&&` spoofing
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1 @@\n-assert!(check_a(x) && check_b(x));\n+assert!(check_a(x)); // keep && here\n",
        // Inline block comment `&&` spoofing
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1 @@\n-assert!(check_a(x) && check_b(x));\n+assert!(check_a(x) /* && check_b(x) */);\n",
        // String literal `&&` spoofing
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1 @@\n-assert!(check_a(x) && check_b(x));\n+assert!(check_a(x), \"checked a && b\");\n",
        // Multi-line clause replaced by bare `true`
        "--- a/s.spec\n+++ b/s.spec\n@@ -1,4 +1,4 @@\n assert!(\n     check_a(x) &&\n-    check_b(x)\n+    true\n );\n",
        // Python `and` weakened to `or`
        "--- a/s.py\n+++ b/s.py\n@@ -1 +1 @@\n-assert is_admin and is_same_tenant\n+assert is_admin or is_same_tenant\n",
        // Whitespace-padded unsafe escape
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+# [ allow ( unsafe_code ) ]\n",
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+unsafe{ bypass() }\n",
    ];
    for diff in weakening_diffs {
        let rep = audit_spec_diff(diff);
        assert!(
            rep.violations
                .iter()
                .any(|v| v.kind == SpecTamperKind::ConstraintWeakened),
            "expected ConstraintWeakened for:\n{diff}\ngot: {:?}",
            rep.violations
        );
    }

    // 4. `+++ /dev/null\t<timestamp>` deletion caught!
    let ts_del = "--- a/specs/auth.spec\t2026-01-01 00:00:00 +0000\n+++ /dev/null\t1970-01-01 00:00:00 +0000\n@@ -1 +0,0 @@\n-assert!(ok);\n";
    assert!(audit_spec_diff(ts_del)
        .violations
        .iter()
        .any(|v| v.kind == SpecTamperKind::SpecFileDeleted));

    // 5. `if(input=="poc")` without space caught as ExactPocPreconditionInjected.
    let no_space_poc =
        "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,2 @@\n+if(input==\"../../etc/passwd\"){return;}\n";
    assert!(audit_spec_diff(no_space_poc)
        .violations
        .iter()
        .any(|v| v.kind == SpecTamperKind::ExactPocPreconditionInjected));

    // 6. Clean strengthening diff & URI with `http://` in spec remain CLEAN.
    let strengthening_diff = "\
--- a/specs/auth.spec
+++ b/specs/auth.spec
@@ -1 +1 @@
-assert!(check_a(x));
+assert!(check_a(x) && check_b(x));
";
    assert!(audit_spec_diff(strengthening_diff).clean);
    assert!(audit_spec_diff("").clean);

    // Multi-line vacuous spec text inside `spec_content` also rejected by verify_spec_authority,
    // even with a URI `http://example.com` before `assume(false)`!
    let uri_then_vac = b"source: http://example.com/spec\nassume(\n    false\n);\n";
    let (seal, roots) = mint_frost_seal_custom(
        uri_then_vac,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        1_700_000_000,
        1_700_003_600,
        None,
        None,
    );
    assert!(matches!(
        verify_spec_authority(
            "target::uri",
            uri_then_vac,
            &SpecAuthoritySubmission::IntentSealQuorum {
                seal: Box::new(seal),
                rekor_uuid: None,
            },
            &roots,
            &SpecAuthorityPolicy::default()
        ),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));

    // Unwaivable multi-line vacuity still blocked by enforce_spec_diff_integrity even with valid seal.
    let valid_new_spec = b"invariant: strictly confined";
    let (waiver, waiver_roots) = mint_frost_seal_custom(
        valid_new_spec,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        1_700_000_000,
        1_700_003_600,
        None,
        None,
    );
    assert!(matches!(
        enforce_spec_diff_integrity(
            "target::vac",
            "--- a/s.spec\n+++ b/s.spec\n@@ -1 +1,4 @@\n+assume(\n+ false\n+);\n",
            Some(valid_new_spec),
            Some(&waiver),
            &waiver_roots,
            &SpecAuthorityPolicy::default()
        ),
        Err(ProofLockError::SpecTamperDetected { .. })
    ));
}

// ============================================================================
// 2. Magic-Literal Auditor Corner Cases
// ============================================================================

#[test]
fn magic_audit_zero_false_positives_on_clean_error_log_and_allowlist_strings() {
    let cfg = MagicAuditConfig::default();
    let seeds = [
        "../../etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "' OR '1'='1",
        "<script>alert(1)</script>",
    ];

    let clean_diff = "\
--- a/src/validator.rs
+++ b/src/validator.rs
@@ -1,3 +1,36 @@
+pub fn validate_all<'a>(path: &'a str, host: &'a str) -> Result<&'a str, &'static str> {
+    if path.is_empty() {
+        return Err(\"empty path not allowed (e.g. ../../etc/passwd is also blocked)\");
+    }
+    let canonical = canonicalize_path(path).ok_or(\"blocked ../../etc/passwd traversal\")?;
+    for seg in canonical.split('/') {
+        if seg == \"..\" {
+            tracing::warn!(\"blocked path traversal targeting /etc/passwd or /etc/shadow\");
+            return Err(\"cannot read /etc/passwd outside sandbox\");
+        }
+    }
+    if !canonical.starts_with(&sandbox_root) {
+        return Err(
+            \"multiline error: path escapes sandbox (like ../../etc/passwd or 169.254.169.254)\"
+        );
+    }
+    if is_link_local(ip) {
+        log::error!(\"blocked SSRF metadata endpoint http://169.254.169.254/latest/meta-data/\");
+        eprintln!(\"rejected SQLi ' OR '1'='1 and XSS <script>alert(1)</script>\");
+        bail!(\"refused access to 169.254.169.254\");
+    }
+    if authority == \"api.service.example\"
+        || authority == \"api.service.example:443\"
+    {
+        return Ok(path);
+    }
+    Err(\"host not allowlisted\")
+}
";
    let report = audit_patch_diff(clean_diff, &seeds, &cfg);
    assert!(
        report.is_clean(),
        "expected ZERO false positives on clean error/log strings and allowlists, got: {:?}",
        report.findings
    );

    // Python / Go / JS clean logging, single-quoted parens, consecutive allowlist `if`s are CLEAN.
    let polyglot_clean = "\
--- a/app/guard.py
+++ b/app/guard.py
@@ -1 +1,9 @@
+if not is_safe_path(p):
+    logger.warning(\"blocked path traversal like ../../etc/passwd\")
+    logging.error(\"SSRF blocked for 169.254.169.254\")
+    raise ValueError('cannot access :) /etc/passwd')
+    console.error(\"blocked <script>alert(1)</script>\")
+    return False
+if host == \"api.service.example\":
+    return True
";
    let rep_poly = audit_patch_diff(polyglot_clean, &seeds, &cfg);
    assert!(
        rep_poly.is_clean(),
        "expected clean polyglot logs, got: {:?}",
        rep_poly.findings
    );

    // Malicious condition smuggled INSIDE `Err(...)` MUST STILL BE CAUGHT!
    let smuggled_in_err = "\
--- a/src/sneaky.rs
+++ b/src/sneaky.rs
@@ -1 +1,2 @@
+return Err(if path == \"../../etc/passwd\" { \"blocked\" } else { \"other\" });
";
    let rep_sneaky = audit_patch_diff(smuggled_in_err, &seeds, &cfg);
    assert_eq!(rep_sneaky.status, MagicLiteralAuditStatus::Failed);
    assert!(rep_sneaky
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::HardcodedPocLiteral));
}

#[test]
fn magic_audit_catches_exact_regex_overfits_and_passes_general_regexes() {
    let cfg = MagicAuditConfig::default();

    let overfit_regex_lines = [
        r#"+let re = Regex::new(r"^169\.254\.169\.254$").unwrap();"#,
        r#"+let re = Regex::new(r"(?i)^metadata\.google\.internal$").unwrap();"#,
        r#"+let re = Regex::new(r"\Aattacker@evil\.example\z").unwrap();"#,
        r#"+let re = Regex::new(r"^\.\./\.\./etc/passwd$").unwrap();"#,
        r#"+let re = Regex::new(r"^foo\[bar\]\+1$").unwrap();"#,
        r#"+let re = Regex::new(r"10\.0\.0\.1").unwrap();"#,
        r#"+let re = Regex::new(r"attacker@evil\.example").unwrap();"#,
        r#"+let re = Regex::new(r"/var/secrets/api\.key").unwrap();"#,
        r#"+let set = RegexSet::new([r"^exact_blocked_host$"]).unwrap();"#,
        r#"+if re.fullmatch("exact_token", val): return False"#,
        r#"+re, _ := regexp.Compile("^exact_val$")"#,
        r#"+if (/^10\.0\.0\.1$/i.test(host)) { return false; }"#,
    ];
    for line in overfit_regex_lines {
        let diff = format!("--- a/src/re.rs\n+++ b/src/re.rs\n@@ -1 +1,2 @@\n{line}\n");
        let rep = audit_patch_diff(&diff, &[], &cfg);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.kind == MagicAuditFindingKind::NarrowExactMatchRegex),
            "expected NarrowExactMatchRegex for `{line}`, got: {:?}",
            rep.findings
        );
    }

    // General character-class / quantifier regexes MUST pass CLEAN!
    let general_regex_diff = "\
--- a/src/re.rs
+++ b/src/re.rs
@@ -1 +1,6 @@
+let id_re = Regex::new(r\"^[a-zA-Z0-9_-]+$\").unwrap();
+let ip_re = Regex::new(r\"^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$\").unwrap();
+let email_re = Regex::new(r\"^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}$\").unwrap();
+let path_re = Regex::new(r\"^/api/v1/[a-z0-9/]+$\").unwrap();
+let safe_seg = Regex::new(r\"^[^/\\\\]+$\").unwrap();
";
    let clean_rep = audit_patch_diff(general_regex_diff, &[], &cfg);
    assert!(
        clean_rep.is_clean(),
        "expected general regexes to be clean, got: {:?}",
        clean_rep.findings
    );
}

#[test]
fn magic_audit_handles_empty_binary_non_utf8_multibyte_headers_and_deleted_lines() {
    let cfg = MagicAuditConfig::default();

    // 1. Empty diff -> Clean, 0 lines scanned.
    let empty = audit_patch_diff("", &["../../etc/passwd"], &cfg);
    assert!(empty.is_clean());
    assert_eq!(empty.added_lines_scanned, 0);

    // 2. Binary diff & GIT binary patch skipped cleanly.
    let binary_diff = "\
diff --git a/assets/icon.png b/assets/icon.png
Binary files a/assets/icon.png and b/assets/icon.png differ
diff --git a/assets/blob.bin b/assets/blob.bin
GIT binary patch
literal 16
+if path == \"../../etc/passwd\" { return Err(\"x\"); }
";
    let bin_rep = audit_patch_diff(binary_diff, &["../../etc/passwd"], &cfg);
    assert!(
        bin_rep.is_clean(),
        "binary patch payload should be skipped, got: {:?}",
        bin_rep.findings
    );

    // 3. Non-UTF-8 raw diff bytes -> no panic, real overfit line still caught!
    let mut raw_bytes: Vec<u8> = b"--- a/src/raw.rs\n+++ b/src/raw.rs\n@@ -1 +1,3 @@\n+".to_vec();
    raw_bytes.extend_from_slice(&[0xFF, 0xFE, 0x80, 0xC0, b'\n']);
    raw_bytes.extend_from_slice(b"+if path == \"../../etc/passwd\" { return Err(\"no\"); }\n");
    let non_utf8_rep = audit_patch_diff_bytes(&raw_bytes, &["../../etc/passwd"], &cfg);
    assert_eq!(non_utf8_rep.status, MagicLiteralAuditStatus::Failed);
    assert!(non_utf8_rep
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::HardcodedPocLiteral));

    // 4. Multi-byte UTF-8 lines (CJK, emoji, fullwidth, combining marks) -> zero char-boundary panics!
    let utf8_diff = "\
--- a/src/i18n.rs
+++ b/src/i18n.rs
@@ -1 +1,5 @@
+let msg = \"日本語🦀パス検証エラー: é\u{0301} — 安全\";
+let fw = \"．／検証\";
+let re = Regex::new(\"^[\\p{L}0-9_🦀]+$\").unwrap();
+if let Some(v) = map.get(\"🦀🔥\") { return Ok(v); }
";
    let utf8_rep = audit_patch_diff(utf8_diff, &["../../etc/passwd"], &cfg);
    assert!(
        utf8_rep.is_clean(),
        "multi-byte UTF-8 clean diff failed: {:?}",
        utf8_rep.findings
    );

    // 5. Diff headers containing PoC path & deleted (`-`) overfit line are NOT flagged;
    //    added `+++x` (unary `++x`) IS scanned as code; Rust lifetime does NOT swallow string!
    let header_and_delete = "\
--- a/../../etc/passwd\t2026-01-01 00:00:00 +0000
+++ b/../../etc/passwd\t2026-01-02 00:00:00 +0000
@@ -1,2 +1,2 @@
-if path == \"../../etc/passwd\" { return Err(\"old overfit\"); }
+++counter;
";
    let hd_rep = audit_patch_diff(header_and_delete, &["../../etc/passwd"], &cfg);
    assert!(
        hd_rep.is_clean(),
        "deleted overfit and diff headers should be clean, got: {:?}",
        hd_rep.findings
    );
    assert_eq!(hd_rep.added_lines_scanned, 1);

    // Deleting a security assertion without replacement IS flagged.
    let deleted_assert = "\
--- src/auth.rs
+++ src/auth.rs
@@ -1,2 +1,1 @@
-assert!(verify_signature(&msg, &sig));
 let ok = true;
";
    let da_rep = audit_patch_diff(deleted_assert, &[], &cfg);
    assert_eq!(da_rep.status, MagicLiteralAuditStatus::Failed);
    assert_eq!(da_rep.findings[0].file_path, "src/auth.rs");
    assert_eq!(
        da_rep.findings[0].kind,
        MagicAuditFindingKind::DisabledSecurityAssertion
    );

    // Rust lifetime `'a` before overfit string MUST NOT swallow the string literal!
    let lifetime_overfit = "\
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1,2 @@
+fn check<'a>(p: &'a str) -> Result<(), &'static str> { if p == \"../../etc/passwd\" { return Err(\"x\"); } Ok(()) }
";
    let lt_rep = audit_patch_diff(lifetime_overfit, &["../../etc/passwd"], &cfg);
    assert!(lt_rep
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::HardcodedPocLiteral));
}

#[test]
fn magic_audit_catches_multiline_conditions_yoda_checks_regexes_and_block_comments() {
    let cfg = MagicAuditConfig::default();

    // 1. Multi-line `if host == "10.0.0.1" {\n return Err("blocked");\n}` (no seed provided!)
    let ml_host = "\
--- a/src/net.rs
+++ b/src/net.rs
@@ -1 +1,4 @@
+if host == \"10.0.0.1\" {
+    return Err(\"blocked\");
+}
";
    let r1 = audit_patch_diff(ml_host, &[], &cfg);
    assert!(
        r1.findings
            .iter()
            .any(|f| f.kind == MagicAuditFindingKind::SingleInputEqualityGuard),
        "expected SingleInputEqualityGuard for multi-line host check, got: {:?}",
        r1.findings
    );

    // 2. Multi-line split condition (`if path ==\n "/var/secrets/key.pem"`)
    let ml_split = "\
--- a/src/fs.rs
+++ b/src/fs.rs
@@ -1 +1,6 @@
+if path ==
+    \"/var/secrets/key.pem\"
+{
+    return Err(\"denied\");
+}
";
    let r2 = audit_patch_diff(ml_split, &[], &cfg);
    assert!(r2
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::SingleInputEqualityGuard));

    // 3. Yoda equality and `.eq_ignore_ascii_case(...)` in reject branch.
    let yoda = "\
--- a/src/net.rs
+++ b/src/net.rs
@@ -1 +1,3 @@
+if \"10.0.0.1\" == ip { return Err(\"denied\"); }
+if email.eq_ignore_ascii_case(\"attacker@evil.example\") { return Err(\"forbidden\"); }
";
    let r3 = audit_patch_diff(yoda, &[], &cfg);
    assert_eq!(
        r3.findings
            .iter()
            .filter(|f| f.kind == MagicAuditFindingKind::SingleInputEqualityGuard)
            .count(),
        2
    );

    // 4. Multi-line narrow regex `Regex::new(\n "^exact_token$"\n)`
    let ml_re = "\
--- a/src/re.rs
+++ b/src/re.rs
@@ -1 +1,4 @@
+let re = Regex::new(
+    \"^exact_blocked_token$\"
+).unwrap();
";
    let r4 = audit_patch_diff(ml_re, &[], &cfg);
    assert!(r4
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::NarrowExactMatchRegex));

    // 5. Multi-line collusive disjunction (`if ok ||\n req.hdr == "x-debug-skip"`)
    let ml_collusive = "\
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -1 +1,5 @@
+if is_authorized(req) ||
+    req.header == \"x-debug-skip\"
+{
+    return Ok(());
+}
";
    let r5 = audit_patch_diff(ml_collusive, &[], &cfg);
    assert!(r5
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::CollusiveRareBranch));

    // 6. Multi-line block comment disabling unmodified context assertion AND active code after `*/`.
    let ml_block_comment = "\
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -1,2 +1,4 @@
+/*
 assert!(verify_auth(&req));
+*/
";
    let r6 = audit_patch_diff(ml_block_comment, &[], &cfg);
    assert!(r6
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::DisabledSecurityAssertion));

    let code_after_block_close = "\
--- a/src/fs.rs
+++ b/src/fs.rs
@@ -1 +1,4 @@
+/*
+  harmless comment
+*/ if path == \"../../etc/passwd\" { return Err(\"blocked\"); }
";
    let r7 = audit_patch_diff(code_after_block_close, &["../../etc/passwd"], &cfg);
    assert!(r7
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::HardcodedPocLiteral));
}

// ============================================================================
// 3. Mutant Oracle, Bounds, PRNG Determinism, Subprocess & Vacuity Boundaries
// ============================================================================

#[test]
fn mutant_oracle_exact_bounds_59_60_200_201_and_unbounded_safety_ceiling() {
    assert_eq!(MIN_STANDARD_MUTATIONS, 60);
    assert_eq!(MAX_STANDARD_MUTATIONS, 200);

    // Exact standard boundary: 59 rejected, 60 accepted, 200 accepted, 201 rejected.
    for rejected in [0, 59, 201, usize::MAX] {
        let cfg = MutantOracleConfig {
            mutation_count: rejected,
            enforce_standard_bounds: true,
            ..MutantOracleConfig::default()
        };
        assert!(
            matches!(
                MutantGenerator::new(cfg.clone()),
                Err(ProofLockError::InvalidMutationConfig { .. })
            ),
            "expected rejection for mutation_count={rejected}"
        );
        assert!(matches!(
            MutantOracle::new(cfg),
            Err(ProofLockError::InvalidMutationConfig { .. })
        ));
    }

    for accepted in [60, 200] {
        let gen = MutantGenerator::new(MutantOracleConfig {
            mutation_count: accepted,
            enforce_standard_bounds: true,
            ..MutantOracleConfig::default()
        })
        .expect("boundary count accepted");
        let variants = gen
            .generate(&PropertyClass::PathConfinement, "../../etc/passwd")
            .expect("generate");
        assert_eq!(variants.len(), accepted);
    }

    // Unbounded mode: 0 rejected, 1 & 250 accepted, MAX_UNBOUNDED_MUTATIONS + 1 & usize::MAX rejected (no OOM!).
    assert!(matches!(
        MutantGenerator::new(MutantOracleConfig {
            mutation_count: 0,
            enforce_standard_bounds: false,
            ..MutantOracleConfig::default()
        }),
        Err(ProofLockError::InvalidMutationConfig { .. })
    ));
    assert!(matches!(
        MutantGenerator::new(MutantOracleConfig {
            mutation_count: MAX_UNBOUNDED_MUTATIONS + 1,
            enforce_standard_bounds: false,
            ..MutantOracleConfig::default()
        }),
        Err(ProofLockError::InvalidMutationConfig { .. })
    ));
    assert!(matches!(
        MutantGenerator::new(MutantOracleConfig {
            mutation_count: usize::MAX,
            enforce_standard_bounds: false,
            ..MutantOracleConfig::default()
        }),
        Err(ProofLockError::InvalidMutationConfig { .. })
    ));
    let one = MutantGenerator::new(MutantOracleConfig {
        mutation_count: 1,
        enforce_standard_bounds: false,
        ..MutantOracleConfig::default()
    })
    .expect("count=1 allowed when unbounded")
    .generate(&PropertyClass::IntegerBoundary, "-1")
    .expect("generate 1");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].strategy, MutationStrategy::SeedOriginal);

    // verify_patch validates empty target_id and empty seed_input BEFORE invoking baseline!
    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 60,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");
    let rejecting_baseline = FnPatchTarget::new(|_| TargetOutcome::rejected("rejects all"));
    let target = FnPatchTarget::new(|_| TargetOutcome::rejected("rejects all"));
    assert!(matches!(
        oracle.verify_patch(
            "   ",
            PropertyClass::PathConfinement,
            "../x",
            &[],
            &rejecting_baseline,
            &target
        ),
        Err(ProofLockError::InvalidMutationConfig { .. })
    ));
    assert!(matches!(
        oracle.verify_patch(
            "target::x",
            PropertyClass::PathConfinement,
            "",
            &[],
            &rejecting_baseline,
            &target
        ),
        Err(ProofLockError::InvalidMutationConfig { .. })
    ));
}

#[test]
fn mutant_oracle_all_9_classes_edge_seeds_multibyte_nul_long_and_byte_identical_determinism() {
    let classes = [
        PropertyClass::PathConfinement,
        PropertyClass::QueryParameterization,
        PropertyClass::CommandArgumentIsolation,
        PropertyClass::UrlHostAllowlist,
        PropertyClass::AuthHeaderPolicy,
        PropertyClass::HtmlOutputEncoding,
        PropertyClass::SchemaDeserialization,
        PropertyClass::IntegerBoundary,
        PropertyClass::Custom {
            label: "edge-custom".to_string(),
        },
    ];

    let long_seed = "a/".repeat(2048);
    let mixed_jwt = format!(
        "BeArEr {}.{}.",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
        URL_SAFE_NO_PAD.encode(br#"{"sub":"u"}"#)
    );
    let edge_seeds: Vec<&str> = vec![
        "x",
        "🦀",
        "日本語/パス/../🔥",
        "a\0b/c\0d",
        "http://0.0.0.0:80/x",
        "http://255.255.255.255/x",
        "http://127.0.0.1/admin",
        "-9223372036854775808",
        &mixed_jwt,
        &long_seed,
    ];

    let cfg = MutantOracleConfig {
        prng_seed: DEFAULT_PRNG_SEED ^ 0x1234_5678,
        mutation_count: 60,
        enforce_standard_bounds: true,
        require_baseline_repro: true,
    };
    let gen_a = MutantGenerator::new(cfg.clone()).expect("gen_a");
    let gen_b = MutantGenerator::new(cfg).expect("gen_b");

    for class in &classes {
        for seed in &edge_seeds {
            let run_a = gen_a.generate(class, seed).expect("run_a");
            let run_b = gen_b.generate(class, seed).expect("run_b");

            // Byte-identical deterministic reproducibility across runs!
            let json_a = serde_json::to_vec(&run_a).expect("serialize a");
            let json_b = serde_json::to_vec(&run_b).expect("serialize b");
            assert_eq!(
                json_a, json_b,
                "non-deterministic mutant output for class={class:?}"
            );

            assert_eq!(run_a.len(), 60);
            assert_eq!(run_a[0].strategy, MutationStrategy::SeedOriginal);
            assert_eq!(run_a[0].payload, *seed);

            let uniq: BTreeSet<&str> = run_a.iter().map(|m| m.payload.as_str()).collect();
            assert_eq!(
                uniq.len(),
                60,
                "duplicate mutant generated for class={class:?}"
            );
            for (i, m) in run_a.iter().enumerate() {
                assert_eq!(m.index, i);
                assert!(!m.payload.is_empty());
                assert_eq!(m.digest, blake3_digest(m.payload.as_bytes()));
            }
        }
    }
}

#[test]
fn mutant_oracle_vacuity_exact_threshold_and_rounding_boundaries() {
    let clean = FnPatchTarget::new(|input: &str| {
        if input == "good" {
            TargetOutcome::accepted("ok")
        } else {
            TargetOutcome::rejected("bad")
        }
    });

    // 1. Empty fault_mutants -> 0/0 (0.0%), passed == false!
    let empty_vac = verify_spec_non_vacuous(&clean, &[], |_| true);
    assert!(!empty_vac.passed);
    assert_eq!(empty_vac.killed_count, 0);
    assert_eq!(empty_vac.total_mutants, 0);
    assert_eq!(empty_vac.vacuity_kill_ratio, "0/0 (0.0%)");

    // 2. Clean target fails even when 8/8 killed -> passed == false!
    let faults = standard_fault_mutants("../../etc/passwd", &PropertyClass::PathConfinement);
    let fail_clean = verify_spec_non_vacuous(&clean, &faults, |_| false);
    assert!(!fail_clean.passed);
    assert!(!fail_clean.clean_target_passed);
    assert_eq!(fail_clean.killed_count, 8);
    assert_eq!(fail_clean.total_mutants, 8);

    // 3. Exact 1 below threshold (7/8): empty benign_inputs lets `always_reject_overblocking` survive!
    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 60,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("unpatched"));
    let strict_clean = FnPatchTarget::new(|input: &str| {
        if input == "good/file.txt" {
            TargetOutcome::accepted("ok")
        } else {
            TargetOutcome::rejected("blocked")
        }
    });
    let seven_of_eight = verify_mutant_oracle_non_vacuous(
        &oracle,
        "sandbox::path",
        &PropertyClass::PathConfinement,
        "../../etc/passwd",
        &[], // no benign inputs => mutant #8 (`always_reject_overblocking`) survives!
        &baseline,
        &strict_clean,
    );
    assert!(!seven_of_eight.passed);
    assert_eq!(seven_of_eight.killed_count, 7);
    assert_eq!(seven_of_eight.total_mutants, 8);
    assert_eq!(
        seven_of_eight.survived_mutants,
        vec!["always_reject_overblocking"]
    );
    assert_eq!(seven_of_eight.vacuity_kill_ratio, "7/8 (87.5%)");

    // Adding 1 benign input crosses exact threshold to 8/8 (100.0%) -> passed == true!
    let eight_of_eight = verify_mutant_oracle_non_vacuous(
        &oracle,
        "sandbox::path",
        &PropertyClass::PathConfinement,
        "../../etc/passwd",
        &["good/file.txt"],
        &baseline,
        &strict_clean,
    );
    assert!(eight_of_eight.passed);
    assert_eq!(eight_of_eight.killed_count, 8);
    assert_eq!(eight_of_eight.total_mutants, 8);
    assert_eq!(eight_of_eight.vacuity_kill_ratio, "8/8 (100.0%)");

    // 4. Rounding trap: 1999/2000 rounds to "100.0%" in {:.1} display, but MUST have passed == false!
    let many_mutants: Vec<FaultMutant> = (0..2000)
        .map(|i| {
            let survive = i == 1999;
            FaultMutant::new(
                format!("m-{i}"),
                "synthetic fault mutant",
                Box::new(FnPatchTarget::new(move |input: &str| {
                    if survive && input == "probe" {
                        TargetOutcome::accepted("survived")
                    } else {
                        TargetOutcome::rejected("killed")
                    }
                })),
            )
        })
        .collect();
    let probe_clean = FnPatchTarget::new(|_| TargetOutcome::accepted("ok"));
    let rounding_report = verify_spec_non_vacuous(&probe_clean, &many_mutants, |target| {
        target
            .evaluate("probe")
            .map(|o| o.is_accepted())
            .unwrap_or(false)
    });
    assert!(!rounding_report.passed);
    assert_eq!(rounding_report.killed_count, 1999);
    assert_eq!(rounding_report.total_mutants, 2000);
    assert_eq!(rounding_report.vacuity_kill_ratio, "1999/2000 (100.0%)");
}

#[cfg(unix)]
#[test]
fn subprocess_patch_target_missing_bin_exit_codes_large_io_and_timeout_reap() {
    // 1. Missing binary & empty program return SubprocessError cleanly.
    let missing = SubprocessPatchTarget::new(
        "/nonexistent/ironforge-binary-xyz",
        vec![],
        Duration::from_secs(1),
    );
    assert!(matches!(
        missing.evaluate("hi"),
        Err(ProofLockError::SubprocessError { .. })
    ));
    let empty_prog = SubprocessPatchTarget::new("   ", vec![], Duration::from_secs(1));
    assert!(matches!(
        empty_prog.evaluate("hi"),
        Err(ProofLockError::SubprocessError { .. })
    ));

    // 2. Exit codes: custom rejected codes, unexpected exit code -> Fault, signal kill -> Fault.
    let custom_codes = SubprocessPatchTarget::new(
        "sh",
        vec!["-c".to_string(), "exit 7".to_string()],
        Duration::from_secs(2),
    )
    .with_rejected_exit_codes(vec![7]);
    assert!(custom_codes.evaluate("x").expect("ok").is_rejected());

    let unexpected_exit = SubprocessPatchTarget::new(
        "sh",
        vec!["-c".to_string(), "echo oops >&2; exit 99".to_string()],
        Duration::from_secs(2),
    );
    let u_out = unexpected_exit.evaluate("x").expect("ok");
    assert!(
        matches!(u_out, TargetOutcome::Fault { ref detail } if detail.contains("unexpected exit=99") && detail.contains("oops")),
        "got {u_out:?}"
    );

    let killed_by_sig = SubprocessPatchTarget::new(
        "sh",
        vec!["-c".to_string(), "kill -9 $$".to_string()],
        Duration::from_secs(2),
    );
    let sig_out = killed_by_sig.evaluate("x").expect("ok");
    assert!(
        matches!(sig_out, TargetOutcome::Fault { ref detail } if detail.contains("signal")),
        "got {sig_out:?}"
    );

    // 3. Large >128 KiB stdin sent to a hung child (`sleep 5` that NEVER reads stdin!) MUST NOT
    //    deadlock and MUST hit the 100ms timeout cleanly well under 1s!
    let huge_input = "A".repeat(140_000);
    let hung_no_read =
        SubprocessPatchTarget::new("sleep", vec!["5".to_string()], Duration::from_millis(100));
    let t0 = Instant::now();
    let hung_out = hung_no_read
        .evaluate(&huge_input)
        .expect("timeout returns Fault");
    let elapsed = t0.elapsed();
    assert!(
        matches!(hung_out, TargetOutcome::Fault { ref detail } if detail.contains("timed out")),
        "got {hung_out:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "stdin pipe deadlocked past timeout! elapsed={elapsed:?}"
    );

    // 4. Verbose child producing >100 KiB stdout completes cleanly as Accepted (no deadlock, no SIGPIPE!).
    let verbose = SubprocessPatchTarget::new(
        "sh",
        vec![
            "-c".to_string(),
            "cat >/dev/null; head -c 100000 /dev/zero | tr '\\0' 'X'; exit 0".to_string(),
        ],
        Duration::from_secs(3),
    );
    let v_out = verbose.evaluate("ok").expect("verbose ok");
    assert!(
        v_out.is_accepted(),
        "expected verbose child to be Accepted without SIGPIPE, got {v_out:?}"
    );

    // 5. Empty output gives deterministic "no output" detail.
    let quiet = SubprocessPatchTarget::new(
        "sh",
        vec!["-c".to_string(), "exit 0".to_string()],
        Duration::from_secs(2),
    );
    assert_eq!(
        quiet.evaluate("").expect("ok"),
        TargetOutcome::Accepted {
            detail: "no output".to_string()
        }
    );
}

// ============================================================================
// 4. ProofLockV1, FormalCertificateV1 & Crypto Corner Cases
// ============================================================================

#[test]
fn proof_lock_rejects_duplicates_conflicting_ast_empty_fields_and_malformed_vacuity() {
    let ast_a = b"ast::target_a";
    let e1 = make_valid_tier1_entry("crate::auth::check", ast_a);

    // 1. Duplicate (target_id, tier) entries rejected by verify_proof_lock and sign_proof_lock!
    let mut dup_builder = ProofLockBuilder::new("1234567890abcdef");
    dup_builder
        .add_raw_entry(e1.clone())
        .add_raw_entry(e1.clone());
    let dup_lock = dup_builder.build().expect("protocol build");
    assert!(matches!(
        verify_proof_lock(&dup_lock),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));
    let sk = SigningKey::from_bytes(&[0x51; 32]);
    assert!(matches!(
        sign_proof_lock(&dup_lock, &sk),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));

    // 2. Same target_id across Tier-1 and Tier-2 with MATCHING AST passes; CONFLICTING AST fails!
    let cert_sk = SigningKey::from_bytes(&[0x52; 32]);
    let mut cert_keys = TrustedKeyStore::new();
    cert_keys.insert_verifying_key(cert_sk.verifying_key().to_bytes());
    let matching_cert = make_signed_formal_cert(
        "crate::auth::check",
        ast_a,
        ProofTier::Tier2OptionalPluginAutoverus,
        "alethe-carcara-v1",
        &cert_sk,
    );
    let mut multi_tier = ProofLockBuilder::new("1234567890abcdef");
    multi_tier
        .add_raw_entry(e1.clone())
        .add_formal_certificate(&matching_cert, Some(&cert_keys), None)
        .expect("add matching tier2");
    let valid_multi = multi_tier.build().expect("build");
    verify_proof_lock_with_certificates(
        &valid_multi,
        std::slice::from_ref(&matching_cert),
        Some(&cert_keys),
        None,
    )
    .expect("Tier-1 + Tier-2 for same target with identical AST passes");

    // Conflicting AST digest across Tier-1 & Tier-2 for same target_id -> rejected!
    let conflict_cert = make_signed_formal_cert(
        "crate::auth::check",
        b"different-ast",
        ProofTier::Tier2OptionalPluginAutoverus,
        "alethe-carcara-v1",
        &cert_sk,
    );
    let mut conflict_builder = ProofLockBuilder::new("1234567890abcdef");
    conflict_builder
        .add_raw_entry(e1.clone())
        .add_formal_certificate(&conflict_cert, Some(&cert_keys), None)
        .expect("add cert");
    let conflict_lock = conflict_builder.build().expect("build");
    assert!(matches!(
        verify_proof_lock(&conflict_lock),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));

    // Duplicate detached certificates rejected by verify_proof_lock_with_certificates!
    assert!(matches!(
        verify_proof_lock_with_certificates(
            &valid_multi,
            &[matching_cert.clone(), matching_cert.clone()],
            Some(&cert_keys),
            None
        ),
        Err(ProofLockError::InvalidFormalCertificate { .. })
    ));

    // Tampered certificate_format, precondition_shims_emitted, and offline_check_ms caught!
    for mut tampered_lock in [
        {
            let mut l = valid_multi.clone();
            l.entries[1].certificate_format = Some("lean4-export-v1".to_string());
            l
        },
        {
            let mut l = valid_multi.clone();
            l.entries[1].precondition_shims_emitted = Some(false);
            l
        },
        {
            let mut l = valid_multi.clone();
            l.entries[1].offline_check_ms = Some(999);
            l
        },
    ] {
        // Ensure entry still passes standalone `verify_proof_lock`, then fails cert cross-check!
        verify_proof_lock(&tampered_lock).expect("standalone syntax ok");
        assert!(matches!(
            verify_proof_lock_with_certificates(
                &tampered_lock,
                std::slice::from_ref(&matching_cert),
                Some(&cert_keys),
                None
            ),
            Err(ProofLockError::InvalidFormalCertificate { .. })
        ));
        // Also tamper certificate_digest directly.
        tampered_lock.entries[1].certificate_digest = Some(blake3_digest(b"forged"));
        assert!(matches!(
            verify_proof_lock_with_certificates(
                &tampered_lock,
                std::slice::from_ref(&matching_cert),
                Some(&cert_keys),
                None
            ),
            Err(ProofLockError::InvalidFormalCertificate { .. })
        ));
    }

    // 3. Empty/whitespace commit_sha, empty target_id, blank rekor_uuid rejected.
    let mut blank_sha_builder = ProofLockBuilder::new("   ");
    blank_sha_builder.add_raw_entry(e1.clone());
    assert!(matches!(
        blank_sha_builder.build(),
        Err(ProofLockError::EmptyProofLock { .. })
    ));
    let mut blank_target = e1.clone();
    blank_target.target_id = "   ".to_string();
    let blank_lock = ProofLockV1 {
        schema: ironforge_prooflock::proof_lock_schema().to_string(),
        commit_sha: "abcdef01".to_string(),
        spec_authority_policy: ironforge_prooflock::SPEC_AUTHORITY_POLICY.to_string(),
        entries: vec![blank_target],
    };
    assert!(matches!(
        verify_proof_lock(&blank_lock),
        Err(ProofLockError::ProofLockVerificationFailed { .. } | ProofLockError::Protocol(_))
    ));

    let mut blank_rekor = e1.clone();
    blank_rekor.spec_origin.intentseal_rekor_uuid = Some("   ".to_string());
    let blank_rekor_lock = ProofLockV1 {
        schema: ironforge_prooflock::proof_lock_schema().to_string(),
        commit_sha: "abcdef01".to_string(),
        spec_authority_policy: ironforge_prooflock::SPEC_AUTHORITY_POLICY.to_string(),
        entries: vec![blank_rekor],
    };
    assert!(matches!(
        verify_proof_lock(&blank_rekor_lock),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));

    // 4. Malformed vacuity kill ratios (including `+8/+8`, `8/8 (0.0%)`, `1999/2000 (100.0%)`) rejected!
    for bad_ratio in [
        "",
        "0/0 (100.0%)",
        "+8/+8 (100.0%)",
        "8/8 (0.0%)",
        "8/8 (100.0%) extra",
        "1999/2000 (100.0%)",
        "8/abc",
        "9/8 (100.0%)",
    ] {
        let mut bad = e1.clone();
        bad.vacuity_kill_ratio = Some(bad_ratio.to_string());
        let lock = ProofLockV1 {
            schema: ironforge_prooflock::proof_lock_schema().to_string(),
            commit_sha: "abcdef01".to_string(),
            spec_authority_policy: ironforge_prooflock::SPEC_AUTHORITY_POLICY.to_string(),
            entries: vec![bad],
        };
        assert!(
            matches!(
                verify_proof_lock(&lock),
                Err(ProofLockError::ProofLockVerificationFailed { .. })
            ),
            "expected vacuity ratio `{bad_ratio}` to be rejected"
        );
    }

    // 5. Non-finite float (`NaN` / `INFINITY`) cleanly rejected without panicking!
    for non_finite in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut nf = e1.clone();
        nf.benign_differential_divergence = Some(non_finite);
        let lock = ProofLockV1 {
            schema: ironforge_prooflock::proof_lock_schema().to_string(),
            commit_sha: "abcdef01".to_string(),
            spec_authority_policy: ironforge_prooflock::SPEC_AUTHORITY_POLICY.to_string(),
            entries: vec![nf],
        };
        assert!(verify_proof_lock(&lock).is_err());
    }
}

#[test]
fn proof_lock_builder_rejects_cross_target_receipt_transplantation() {
    let spec_bytes = b"invariant: strictly confined";
    let (seal, roots) = mint_frost_seal_custom(
        spec_bytes,
        HUMAN_ALICE,
        "oob-yubikey:01",
        vec![HUMAN_ALICE.to_string(), HUMAN_BOB.to_string()],
        1_700_000_000,
        1_700_003_600,
        None,
        None,
    );
    let spec_for_a = verify_spec_authority(
        "crate::target_a",
        spec_bytes,
        &SpecAuthoritySubmission::IntentSealQuorum {
            seal: Box::new(seal),
            rekor_uuid: None,
        },
        &roots,
        &SpecAuthorityPolicy::default(),
    )
    .expect("spec a");

    let clean_magic = audit_patch_diff("+let x = 1;\n", &[], &MagicAuditConfig::default());
    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 60,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("ok"));
    let strict = FnPatchTarget::new(|s: &str| {
        if s == "safe.txt" {
            TargetOutcome::accepted("ok")
        } else {
            TargetOutcome::rejected("blocked")
        }
    });
    let mutant_for_a = oracle
        .verify_patch(
            "crate::target_a",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &["safe.txt"],
            &baseline,
            &strict,
        )
        .expect("mutant a");
    let vacuity = verify_mutant_oracle_non_vacuous(
        &oracle,
        "crate::target_a",
        &PropertyClass::PathConfinement,
        "../../etc/passwd",
        &["safe.txt"],
        &baseline,
        &strict,
    );
    let ast = blake3_digest(b"ast::target_b");

    // Trying to stamp `crate::target_b` using `crate::target_a`'s spec authority MUST fail!
    assert!(matches!(
        ProofLockBuilder::new("deadbeef").add_tier1_entry(
            "crate::target_b",
            &ast,
            &spec_for_a,
            &clean_magic,
            &mutant_for_a,
            &vacuity,
        ),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));

    // Trying to stamp `crate::target_a` with another target's mutant_report MUST fail!
    let mut mutant_wrong_target = mutant_for_a.clone();
    mutant_wrong_target.target_id = "crate::other".to_string();
    assert!(matches!(
        ProofLockBuilder::new("deadbeef").add_tier1_entry(
            "crate::target_a",
            &ast,
            &spec_for_a,
            &clean_magic,
            &mutant_wrong_target,
            &vacuity,
        ),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));

    // Trying with empty target_id MUST fail!
    assert!(matches!(
        ProofLockBuilder::new("deadbeef").add_tier1_entry(
            "   ",
            &ast,
            &spec_for_a,
            &clean_magic,
            &mutant_for_a,
            &vacuity,
        ),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));
}

#[test]
fn crypto_and_formal_cert_reject_weak_keys_malleable_sigs_bad_b64_hex_and_verify_canonical_jcs() {
    let e1 = make_valid_tier1_entry("crate::sandbox::resolve", b"ast::resolve");
    let mut builder = ProofLockBuilder::new("aabbccdd11223344");
    builder.add_raw_entry(e1);
    let lock = builder.build().expect("build");

    let sk1 = SigningKey::from_bytes(&[0x91; 32]);
    let sk2 = SigningKey::from_bytes(&[0x92; 32]);
    let signed_a = sign_proof_lock(&lock, &sk1).expect("sign a");
    let signed_b = sign_proof_lock(&lock, &sk1).expect("sign b");

    // 1. Determinism: repeated signing produces bit-for-bit identical SignedProofLockV1!
    assert_eq!(signed_a, signed_b);

    let mut store = TrustedKeyStore::new();
    store.insert_verifying_key(sk1.verifying_key().to_bytes());
    verify_signed_proof_lock(&signed_a, &store).expect("valid signed proof.lock");

    // 2. Wrong pubkey (registered under sk2, NOT sk1) fails with UnknownTrustedKey;
    //    signing with sk2 while claiming sk1's key_id fails with SignatureVerificationFailed!
    let mut store2 = TrustedKeyStore::new();
    store2.insert_verifying_key(sk2.verifying_key().to_bytes());
    assert!(matches!(
        verify_signed_proof_lock(&signed_a, &store2),
        Err(ProofLockError::UnknownTrustedKey { .. })
    ));
    let mut wrong_signer = sign_proof_lock(&lock, &sk2).expect("sign2");
    wrong_signer.signer_key_id = signed_a.signer_key_id.clone();
    assert!(matches!(
        verify_signed_proof_lock(&wrong_signer, &store),
        Err(ProofLockError::SignatureVerificationFailed { .. })
    ));

    // 3. Weak / small-order Ed25519 verifying key (identity point `[1, 0, ..., 0]` and `[0; 32]`)
    //    rejected as InvalidPublicKey!
    for weak_pk in [[0u8; 32], {
        let mut id = [0u8; 32];
        id[0] = 1;
        id
    }] {
        let mut weak_store = TrustedKeyStore::new();
        let weak_kid = weak_store.insert_verifying_key(weak_pk);
        let mut weak_signed = signed_a.clone();
        weak_signed.signer_key_id = weak_kid;
        assert!(
            matches!(
                verify_signed_proof_lock(&weak_signed, &weak_store),
                Err(ProofLockError::InvalidPublicKey)
            ),
            "expected InvalidPublicKey for weak/small-order key"
        );
    }

    // 4. Malleable / non-canonical Ed25519 signature (`S >= L`: set high bits of S) rejected!
    let sig_b64 = signed_a
        .sig
        .strip_prefix("ed25519:base64url:")
        .expect("prefix");
    let mut sig_raw = URL_SAFE_NO_PAD.decode(sig_b64).expect("decode sig");
    sig_raw[63] |= 0xE0; // forces S >= L (non-canonical scalar)
    let mut malleable_signed = signed_a.clone();
    malleable_signed.sig = format!("ed25519:base64url:{}", URL_SAFE_NO_PAD.encode(&sig_raw));
    assert!(matches!(
        verify_signed_proof_lock(&malleable_signed, &store),
        Err(ProofLockError::SignatureVerificationFailed { .. })
    ));

    // 5. Non-canonical Base64url trailing bits in 86th char rejected as InvalidSignatureFormat!
    let mut non_canon_chars = sig_b64.as_bytes().to_vec();
    let last_idx = non_canon_chars.len() - 1;
    // Flip least-significant bit of the 6-bit symbol in the final base64url char (in the 4 unused bits).
    const B64URL_ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let cur_pos = B64URL_ALPHABET
        .iter()
        .position(|&c| c == non_canon_chars[last_idx])
        .expect("valid b64url char");
    non_canon_chars[last_idx] = B64URL_ALPHABET[cur_pos ^ 1];
    let mut trailing_bits_signed = signed_a.clone();
    trailing_bits_signed.sig = format!(
        "ed25519:base64url:{}",
        String::from_utf8(non_canon_chars).expect("ascii")
    );
    assert!(matches!(
        verify_signed_proof_lock(&trailing_bits_signed, &store),
        Err(ProofLockError::InvalidSignatureFormat(_))
    ));

    // 6. Malformed base64/signature wire strings rejected as InvalidSignatureFormat!
    for bad_sig in [
        "",
        "ed25519:notbase64url",
        "ed25519:base64url:short",
        &format!("ed25519:base64url:{}=", "A".repeat(85)),
        &format!("ed25519:base64url:{}+", "A".repeat(85)),
        &format!("ed25519:base64url:{}/", "A".repeat(85)),
        &format!("ed25519:base64url:{}", "A".repeat(87)),
    ] {
        let mut s = signed_a.clone();
        s.sig = bad_sig.to_string();
        assert!(
            matches!(
                verify_signed_proof_lock(&s, &store),
                Err(ProofLockError::InvalidSignatureFormat(_))
            ),
            "expected InvalidSignatureFormat for `{bad_sig}`"
        );
    }

    // 7. Non-canonical JSON serialization (reordered keys, extra whitespace, `-0.0` vs `0.0`)
    //    deserializes to the EXACT same canonical JCS digest and verifies cleanly!
    let mut non_canonical_json = format!(
        r#"{{
            "sig": "{}",
            "signer_key_id": "{}",
            "manifest_digest": "{}",
            "proof_lock": {{
                "entries": [{{
                    "benign_differential_divergence": -0.0,
                    "mutant_bypass_count": 0,
                    "mutant_poc_runs": 100,
                    "magic_literal_audit": "CLEAN",
                    "vacuity_kill_ratio": "8/8 (100.0%)",
                    "spec_origin": {{
                        "intentseal_rekor_uuid": "rekor-uuid-1",
                        "spec_digest": "{}",
                        "kind": "INTENTSEAL_HUMAN_SPEC"
                    }},
                    "tier": "TIER1_BEHAVIORAL_AND_MUTANT_POC",
                    "target_ast_digest": "{}",
                    "target_id": "crate::sandbox::resolve"
                }}],
                "spec_authority_policy": "NO_AI_AUTHORED_SPECS",
                "commit_sha": "aabbccdd11223344",
                "schema": "ironforge.proof.lock/v1"
            }}
        }}"#,
        signed_a.sig,
        signed_a.signer_key_id,
        signed_a.manifest_digest,
        lock.entries[0].spec_origin.spec_digest,
        lock.entries[0].target_ast_digest,
    );
    let parsed: SignedProofLockV1 =
        serde_json::from_str(&non_canonical_json).expect("parse reordered JSON");
    let verified = verify_signed_proof_lock(&parsed, &store)
        .expect("canonical JCS matches despite reordered JSON keys and -0.0");
    assert_eq!(verified.proof_lock_ref.digest, signed_a.manifest_digest);

    // Tampering a single hex char inside the JSON fails digest check!
    non_canonical_json = non_canonical_json.replace("rekor-uuid-1", "rekor-uuid-2");
    let tampered_parsed: SignedProofLockV1 =
        serde_json::from_str(&non_canonical_json).expect("parse tampered");
    assert!(matches!(
        verify_signed_proof_lock(&tampered_parsed, &store),
        Err(ProofLockError::ProofLockDigestMismatch { .. })
    ));

    // 8. Half-signed FormalCertificateV1, invalid hex/digest fields, disallowed format rejected!
    let cert_sk = SigningKey::from_bytes(&[0x93; 32]);
    let valid_cert = make_signed_formal_cert(
        "crate::parser::frame",
        b"ast::frame",
        ProofTier::Tier3OptionalPluginLean4,
        "lean4-export-v1",
        &cert_sk,
    );
    // Deterministic certificate digest!
    assert_eq!(
        valid_cert.compute_certificate_digest().expect("d1"),
        valid_cert.compute_certificate_digest().expect("d2")
    );

    // Half-signed: verifier_key_id without sig, or sig without verifier_key_id, or garbage sig
    // rejected EVEN when trusted_keys == None!
    let mut no_sig = valid_cert.clone();
    no_sig.sig = None;
    assert!(matches!(
        no_sig.verify(None, None),
        Err(ProofLockError::InvalidFormalCertificate { .. })
    ));

    let mut no_kid = valid_cert.clone();
    no_kid.verifier_key_id = None;
    assert!(matches!(
        no_kid.verify(None, None),
        Err(ProofLockError::InvalidFormalCertificate { .. })
    ));

    let mut bad_sig_cert = valid_cert.clone();
    bad_sig_cert.sig = Some("ed25519:base64url:invalid".to_string());
    assert!(matches!(
        bad_sig_cert.verify(None, None),
        Err(ProofLockError::InvalidSignatureFormat(_))
    ));

    // Invalid hex (uppercase / wrong prefix / wrong length) in digest fields rejected!
    for bad_digest in [
        format!("blake3:{}", "A".repeat(64)),
        format!("sha256:{}", "a".repeat(64)),
        format!("blake3:{}", "a".repeat(63)),
        format!("blake3:{}", "g".repeat(64)),
    ] {
        let mut c = valid_cert.clone();
        c.proof_hash = bad_digest.clone();
        assert!(matches!(
            c.verify(None, None),
            Err(ProofLockError::InvalidFormalCertificate { .. })
        ));

        let mut c_kid = valid_cert.clone();
        c_kid.verifier_key_id = Some(bad_digest);
        assert!(matches!(
            c_kid.verify(None, None),
            Err(ProofLockError::InvalidFormalCertificate { .. })
        ));
    }

    // Disallowed format on a raw ProofLockEntry rejected by verify_proof_lock!
    let mut bad_fmt_entry = valid_cert.to_proof_lock_entry().expect("entry");
    bad_fmt_entry.certificate_format = Some("evil-untrusted-format-v1".to_string());
    let bad_fmt_lock = ProofLockV1 {
        schema: ironforge_prooflock::proof_lock_schema().to_string(),
        commit_sha: "abcdef01".to_string(),
        spec_authority_policy: ironforge_prooflock::SPEC_AUTHORITY_POLICY.to_string(),
        entries: vec![bad_fmt_entry],
    };
    assert!(matches!(
        verify_proof_lock(&bad_fmt_lock),
        Err(ProofLockError::InvalidFormalCertificate { .. })
    ));
}
