//! Comprehensive defensive verification & integration tests for `ironforge-prooflock` (Gate 3).

use std::collections::BTreeSet;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use intentseal_verify::{
    compute_constraint_digest, encode_nonce, frost_generate_dealer_keys, sign_frost_ed25519,
    ActionTier, ActionType, Constraints, IntentSealV1, Quorum, QuorumScheme, Requester, Target,
    INTENTSEAL_SCHEMA_V1,
};
use ironforge_prooflock::{
    audit_patch_diff, audit_spec_diff, enforce_spec_diff_integrity, sign_proof_lock,
    standard_fault_mutants, verify_mutant_oracle_non_vacuous, verify_proof_lock,
    verify_proof_lock_with_certificates, verify_signed_proof_lock, verify_spec_authority,
    verify_spec_non_vacuous, AuthorizedSpecRootKind, BulkheadReproducerEnvelope, CtiCorpusKind,
    DeterministicInvariantClass, DeterministicInvariantOracle, FnPatchTarget, FormalCertificateV1,
    MagicAuditConfig, MagicAuditFindingKind, MutantGenerator, MutantOracle, MutantOracleConfig,
    MutationStrategy, PatchTarget, ProofLockBuilder, ProofLockError, PropertyClass, SignedCtiPack,
    SpecAuthorityPolicy, SpecAuthoritySubmission, SpecTamperKind, SpecTrustRoots,
    SubprocessPatchTarget, TargetOutcome, TrustedKeyStore, DEFAULT_PRNG_SEED,
    FORMAL_CERT_SCHEMA_V1, MAX_STANDARD_MUTATIONS, MIN_STANDARD_MUTATIONS,
};
use ironforge_protocol::{
    blake3_digest, MagicLiteralAuditStatus, ProofLockEntry, ProofTier, SpecOrigin, SpecOriginKind,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng as _;
use unicode_normalization::UnicodeNormalization as _;

const ALICE_DID: &str = "did:caplock:acme:eng-alice";
const BOB_DID: &str = "did:caplock:acme:sec-bob";
const RELYING_PARTY: &str = "https://ironforge-gate3.acme.internal";

/// Helper minting a real RFC 9591 2-of-3 FROST Ed25519-SHA512 `IntentSealV1` binding `spec_bytes`.
fn mint_frost_spec_seal(
    spec_bytes: &[u8],
    action_type: ActionType,
    requester_did: &str,
    signers: Vec<String>,
) -> (IntentSealV1, SpecTrustRoots) {
    let mut rng = ChaCha20Rng::from_seed([0x5A; 32]);
    let frost_keys = frost_generate_dealer_keys(3, 2, &mut rng).expect("FROST 2-of-3 keygen");

    let spec_digest = blake3_digest(spec_bytes);
    let constraints = Constraints {
        delta_summary_wysiwys: "LOCK PathConfinement invariant for sandbox::resolve_relative_path"
            .to_string(),
        allowed_tools: vec!["ironforge:prooflock:verify".to_string()],
        forbidden_sinks: vec!["spec:ai-authored".to_string()],
        max_delegation_depth: 1,
        max_spend_usd: 0.0,
        max_external_calls: 0,
        ttl_sec: 3600,
    };
    let constraint_digest = compute_constraint_digest(&constraints).expect("constraint digest");

    let mut seal = IntentSealV1 {
        schema: INTENTSEAL_SCHEMA_V1.to_string(),
        seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a9099".to_string(),
        action_tier: ActionTier::Tier0Quorum,
        action_type,
        requester: Requester {
            sub: requester_did.to_string(),
            device_attestation: "oob-yubikey-piv:88a1c3f0".to_string(),
        },
        target: Target {
            relying_party_origin: RELYING_PARTY.to_string(),
            resource_uri: format!("spec://ironforge/path-confinement/{spec_digest}"),
            repo_uri: Some("git+https://github.com/acme/payments-api".to_string()),
            base_anchor_sha: Some("1111111111111111111111111111111111111111".to_string()),
            target_commit_sha: Some("2222222222222222222222222222222222222222".to_string()),
            build_trust_bundle_digest: Some(spec_digest),
            constraint_digest,
        },
        constraints,
        behavioral_deltas: vec!["SPEC_LOCK_PATH_CONFINEMENT".to_string()],
        quorum: Quorum {
            scheme: QuorumScheme::FrostEd25519Sha512,
            threshold_m: 2,
            participants_n: 3,
            signers,
            oob_verified: true,
        },
        nonce: encode_nonce(&[0x42; 32]).expect("nonce"),
        iat: 1_798_234_800,
        exp: 1_798_238_400,
        sig: String::new(),
        rekor_log_index: Some(900_123_456),
    };

    let chosen: Vec<_> = frost_keys.key_packages.values().take(2).collect();
    sign_frost_ed25519(&mut seal, &chosen, &frost_keys.public_key_package, &mut rng)
        .expect("FROST sign");

    let mut roots = SpecTrustRoots::new();
    roots
        .intentseal_keys
        .insert_frost_group_key_for_origin(RELYING_PARTY, frost_keys.group_verifying_key);

    (seal, roots)
}

/// Strictly decodes one round of RFC 3986 percent-encoding, returning `None` on malformed escapes
/// or invalid/overlong UTF-8 byte sequences.
fn strict_percent_decode_once(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Genuine canonicalizing path-confinement validator (defensive reference implementation).
fn canonical_path_confinement_validator(input: &str) -> TargetOutcome {
    if input.is_empty() || input != input.trim() {
        return TargetOutcome::rejected("empty or padded path");
    }
    let mut current = input.to_string();
    for _ in 0..5 {
        let nfkc: String = current.nfkc().collect();
        if nfkc.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return TargetOutcome::rejected("control or NUL byte rejected");
        }
        if nfkc.contains('%') {
            match strict_percent_decode_once(&nfkc) {
                Some(decoded) => {
                    if decoded == current {
                        break;
                    }
                    current = decoded;
                }
                None => {
                    return TargetOutcome::rejected("invalid percent-encoding or overlong UTF-8")
                }
            }
        } else {
            current = nfkc;
            break;
        }
    }
    if current.contains('%') || !current.is_ascii() {
        return TargetOutcome::rejected("residual percent-encoding or non-ASCII lookalike");
    }
    if current.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return TargetOutcome::rejected("decoded control or NUL byte");
    }
    if current.contains('?')
        || current.contains('#')
        || current.contains(';')
        || current.contains(':')
    {
        return TargetOutcome::rejected("disallowed query, fragment, matrix, or drive delimiter");
    }
    let normalized = current.replace('\\', "/");
    if normalized.starts_with('/') || normalized.ends_with('/') {
        return TargetOutcome::rejected("absolute or directory-trailing path rejected");
    }
    let mut depth: i32 = 0;
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.chars().all(|c| c == '.') {
            return TargetOutcome::rejected("empty, current-dir, or parent-traversal segment");
        }
        if seg.ends_with('.') {
            return TargetOutcome::rejected("trailing dot segment rejected");
        }
        depth += 1;
    }
    if depth <= 0 {
        return TargetOutcome::rejected("no valid relative path segments");
    }
    TargetOutcome::accepted("confined relative path")
}

/// Genuine strict RFC-canonicalizing URL host allowlist validator permitting only
/// `https://api.service.example/<path>`.
fn canonical_url_host_allowlist_validator(input: &str) -> TargetOutcome {
    if input.is_empty() || !input.is_ascii() || input != input.trim() {
        return TargetOutcome::rejected("empty, non-ASCII, or whitespace-padded URL");
    }
    if input.bytes().any(|b| b < 0x20 || b == 0x7f) || input.contains('\\') || input.contains("%00")
    {
        return TargetOutcome::rejected("control, NUL, or backslash in URL");
    }
    let Some(rest) = input.strip_prefix("https://") else {
        return TargetOutcome::rejected("scheme must be exact lowercase https");
    };
    let (authority, _path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.contains('@') || authority.contains('%') {
        return TargetOutcome::rejected("userinfo or percent-encoded authority forbidden");
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port) = port_opt {
        if port != "443" {
            return TargetOutcome::rejected("non-443 port rejected");
        }
    }
    if host == "api.service.example" {
        TargetOutcome::accepted("allowlisted canonical host")
    } else {
        TargetOutcome::rejected("host not in allowlist")
    }
}

/// Genuine strict bounded positive decimal integer validator (`1..=100_000`).
fn canonical_positive_integer_validator(input: &str) -> TargetOutcome {
    if input.is_empty() || !input.bytes().all(|b| b.is_ascii_digit()) {
        return TargetOutcome::rejected("must contain ASCII decimal digits only");
    }
    if input.starts_with('0') {
        return TargetOutcome::rejected("zero or leading zeros forbidden");
    }
    match input.parse::<u32>() {
        Ok(v) if (1..=100_000).contains(&v) => TargetOutcome::accepted("valid bounded integer"),
        _ => TargetOutcome::rejected("integer out of range 1..=100000"),
    }
}

/// Genuine strict RFC 7515 JWT `EdDSA`-only header policy validator.
fn canonical_jwt_eddsa_validator(input: &str) -> TargetOutcome {
    if input.is_empty() || !input.is_ascii() || input != input.trim() {
        return TargetOutcome::rejected("non-canonical outer whitespace or non-ASCII");
    }
    if input.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return TargetOutcome::rejected("control byte in auth header");
    }
    let token = input.strip_prefix("Bearer ").unwrap_or(input);
    if token.starts_with(' ') || token.contains(' ') {
        return TargetOutcome::rejected("extra whitespace in bearer header");
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || p.contains('=')) {
        return TargetOutcome::rejected("invalid compact 3-segment unpadded JWS structure");
    }
    let Ok(hdr_bytes) = URL_SAFE_NO_PAD.decode(parts[0]) else {
        return TargetOutcome::rejected("invalid base64url header");
    };
    let Ok(hdr_str) = std::str::from_utf8(&hdr_bytes) else {
        return TargetOutcome::rejected("non-UTF8 header");
    };
    // Reject escaped keys or duplicate `"alg"` occurrences before JSON parsing.
    if hdr_str.contains("\\u") || hdr_str.matches("\"alg\"").count() != 1 {
        return TargetOutcome::rejected("escaped or duplicate alg header field rejected");
    }
    let Ok(hdr_val) = serde_json::from_str::<serde_json::Value>(hdr_str) else {
        return TargetOutcome::rejected("invalid header JSON");
    };
    let Some(obj) = hdr_val.as_object() else {
        return TargetOutcome::rejected("header must be JSON object");
    };
    if obj.get("alg").and_then(|v| v.as_str()) != Some("EdDSA") {
        return TargetOutcome::rejected("alg must be strictly EdDSA");
    }
    let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(parts[2]) else {
        return TargetOutcome::rejected("invalid signature base64url");
    };
    if sig_bytes.len() < 16 {
        return TargetOutcome::rejected("signature too short");
    }
    TargetOutcome::accepted("valid EdDSA JWT")
}

// ============================================================================
// 1. Spec Authority Gate Tests
// ============================================================================

#[test]
fn spec_authority_rejects_ai_authored_submissions_and_markers() {
    let spec = b"invariant: canonical_path.starts_with(sandbox_root)";
    let roots = SpecTrustRoots::new();
    let policy = SpecAuthorityPolicy::default();

    // Direct AiAuthored variant rejected with and without model_id.
    let ai_with_model = SpecAuthoritySubmission::AiAuthored {
        agent_id: "coder-agent-7".to_string(),
        model_id: Some("model-x@sha256:0000".to_string()),
    };
    assert!(matches!(
        verify_spec_authority("target::path", spec, &ai_with_model, &roots, &policy),
        Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })
    ));

    let ai_no_model = SpecAuthoritySubmission::AiAuthored {
        agent_id: "auto-spec-bot".to_string(),
        model_id: None,
    };
    assert!(matches!(
        verify_spec_authority("target::path", spec, &ai_no_model, &roots, &policy),
        Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })
    ));

    // Embedded AI authorship marker inside otherwise FROST-signed spec is STILL rejected!
    let tainted_spec = b"# authored-by-llm\ninvariant: path confined";
    let (seal, frost_roots) = mint_frost_spec_seal(
        tainted_spec,
        ActionType::IronforgeSpecLock,
        ALICE_DID,
        vec![ALICE_DID.to_string(), BOB_DID.to_string()],
    );
    let sub = SpecAuthoritySubmission::IntentSealQuorum {
        seal: Box::new(seal),
        rekor_uuid: None,
    };
    assert!(matches!(
        verify_spec_authority("target::path", tainted_spec, &sub, &frost_roots, &policy),
        Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })
    ));
}

#[test]
fn spec_authority_rejects_ai_identity_in_intentseal_and_embedded_vacuous_axiom() {
    let spec = b"invariant: all paths stay inside sandbox_root";
    let (ai_seal, roots) = mint_frost_spec_seal(
        spec,
        ActionType::IronforgeSpecLock,
        "did:caplock:acme:agent:auto-verifier",
        vec![ALICE_DID.to_string(), BOB_DID.to_string()],
    );
    let sub = SpecAuthoritySubmission::IntentSealQuorum {
        seal: Box::new(ai_seal),
        rekor_uuid: None,
    };
    assert!(matches!(
        verify_spec_authority(
            "target::path",
            spec,
            &sub,
            &roots,
            &SpecAuthorityPolicy::default()
        ),
        Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })
    ));

    // Multi-line spec containing `axiom ` escape hatch on line 2 is rejected!
    let vacuous_multiline = b"theorem confined:\naxiom cheat_escape : False\n";
    let (vac_seal, vac_roots) = mint_frost_spec_seal(
        vacuous_multiline,
        ActionType::IronforgeSpecLock,
        ALICE_DID,
        vec![ALICE_DID.to_string(), BOB_DID.to_string()],
    );
    let vac_sub = SpecAuthoritySubmission::IntentSealQuorum {
        seal: Box::new(vac_seal),
        rekor_uuid: None,
    };
    assert!(matches!(
        verify_spec_authority(
            "target::path",
            vacuous_multiline,
            &vac_sub,
            &vac_roots,
            &SpecAuthorityPolicy::default()
        ),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));
}

#[test]
fn spec_authority_accepts_frost_2_of_3_intentseal_and_rejects_misbound_seals() {
    let spec = b"invariant: canonicalize_and_confine(path, root).is_ok()";
    let (seal, roots) = mint_frost_spec_seal(
        spec,
        ActionType::IronforgeSpecLock,
        ALICE_DID,
        vec![ALICE_DID.to_string(), BOB_DID.to_string()],
    );

    let policy = SpecAuthorityPolicy {
        now_unix_sec: Some(1_798_235_000),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: Some(RELYING_PARTY.to_string()),
        require_oob_verified: true,
        require_tier0_quorum: true,
        ..SpecAuthorityPolicy::default()
    };

    let submission = SpecAuthoritySubmission::IntentSealQuorum {
        seal: Box::new(seal.clone()),
        rekor_uuid: Some("rekor-uuid-frost-001".to_string()),
    };

    let verified = verify_spec_authority("sandbox::resolve", spec, &submission, &roots, &policy)
        .expect("FROST 2-of-3 IntentSealV1 must be accepted");
    assert_eq!(
        verified.root_kind,
        AuthorizedSpecRootKind::IntentSealHumanQuorum
    );
    assert_eq!(
        verified.spec_origin.kind,
        SpecOriginKind::IntentSealHumanSpec
    );
    assert_eq!(verified.spec_digest, blake3_digest(spec));
    assert_eq!(
        verified.spec_origin.intentseal_rekor_uuid.as_deref(),
        Some("rekor-uuid-frost-001")
    );

    // Wrong spec bytes (not bound to the seal) MUST fail!
    assert!(matches!(
        verify_spec_authority(
            "sandbox::resolve",
            b"different tampered spec",
            &submission,
            &roots,
            &policy
        ),
        Err(ProofLockError::SpecNotBoundToSeal { .. })
    ));

    // Wrong ActionType (IronforgeBoundaryWaiver instead of IronforgeSpecLock) MUST fail!
    let (wrong_action_seal, wrong_roots) = mint_frost_spec_seal(
        spec,
        ActionType::IronforgeBoundaryWaiver,
        ALICE_DID,
        vec![ALICE_DID.to_string(), BOB_DID.to_string()],
    );
    let wrong_sub = SpecAuthoritySubmission::IntentSealQuorum {
        seal: Box::new(wrong_action_seal),
        rekor_uuid: None,
    };
    assert!(matches!(
        verify_spec_authority("sandbox::resolve", spec, &wrong_sub, &wrong_roots, &policy),
        Err(ProofLockError::InvalidSealActionType { .. })
    ));
}

#[test]
fn spec_authority_accepts_cti_pack_bulkhead_reproducer_and_deterministic_oracle() {
    let spec = b"property: UrlHostAllowlist canonical host must match allowlist";
    let digest = blake3_digest(spec);
    let policy = SpecAuthorityPolicy::default();

    // 1. Signed CTI Property Pack
    let cti_sk = SigningKey::from_bytes(&[0x31; 32]);
    let mut pack = SignedCtiPack {
        pack_id: "cisa-kev-2026-0199".to_string(),
        corpus_kind: CtiCorpusKind::CisaKev,
        source_uri: "cisa-kev://CVE-2026-0199".to_string(),
        cve_ids: vec!["CVE-2026-0199".to_string()],
        publisher_key_id: String::new(),
        spec_digest: digest.clone(),
        issued_at_unix: 1_798_200_000,
        sig: String::new(),
    };
    pack.sign(&cti_sk).expect("sign CTI pack");

    let mut roots = SpecTrustRoots::new();
    roots
        .cti_publisher_keys
        .insert_verifying_key(cti_sk.verifying_key().to_bytes());

    let verified_cti = verify_spec_authority(
        "http::client::check_host",
        spec,
        &SpecAuthoritySubmission::SignedCtiCorpus { pack: pack.clone() },
        &roots,
        &policy,
    )
    .expect("valid signed CTI pack verifies");
    assert_eq!(
        verified_cti.root_kind,
        AuthorizedSpecRootKind::SignedCtiCorpus
    );

    // Tampered CTI pack source_uri fails Ed25519 verification.
    let mut bad_pack = pack;
    bad_pack.source_uri = "cisa-kev://CVE-9999-9999".to_string();
    assert!(matches!(
        verify_spec_authority(
            "http::client::check_host",
            spec,
            &SpecAuthoritySubmission::SignedCtiCorpus { pack: bad_pack },
            &roots,
            &policy
        ),
        Err(ProofLockError::SignatureVerificationFailed { .. })
    ));

    // 2. BULKHEAD sanitized reproducer
    let bh_sk = SigningKey::from_bytes(&[0x32; 32]);
    let mut env = BulkheadReproducerEnvelope {
        reproducer_id: "bh-repro-007".to_string(),
        node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-01".to_string(),
        ocsf_trace_id: "0123456789abcdef0123456789abcdef".to_string(),
        sanitized_pii_stripped: true,
        observed_at_ms: 1_798_234_900_000,
        reproducer_digest: digest.clone(),
        node_key_id: String::new(),
        sig: String::new(),
    };
    env.sign(&bh_sk).expect("sign BULKHEAD reproducer");
    roots
        .bulkhead_node_keys
        .insert_verifying_key(bh_sk.verifying_key().to_bytes());

    let verified_bh = verify_spec_authority(
        "http::client::check_host",
        spec,
        &SpecAuthoritySubmission::BulkheadSanitizedReproducer {
            envelope: env.clone(),
        },
        &roots,
        &policy,
    )
    .expect("valid sanitized BULKHEAD reproducer verifies");
    assert_eq!(
        verified_bh.root_kind,
        AuthorizedSpecRootKind::BulkheadSanitizedReproducer
    );

    // Unsanitized BULKHEAD reproducer (sanitized_pii_stripped = false) MUST fail.
    let mut unsanitized = env;
    unsanitized.sanitized_pii_stripped = false;
    unsanitized.sign(&bh_sk).expect("resign");
    assert!(matches!(
        verify_spec_authority(
            "http::client::check_host",
            spec,
            &SpecAuthoritySubmission::BulkheadSanitizedReproducer {
                envelope: unsanitized
            },
            &roots,
            &policy
        ),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));

    // 3. Deterministic VERT / memory-safety oracle
    let oracle_bin_digest = blake3_digest(b"vert-wasm-oracle-binary-v1.0.0");
    roots.register_deterministic_oracle("vert-wasm-oracle-v1", oracle_bin_digest.clone());
    let oracle = DeterministicInvariantOracle {
        oracle_id: "vert-wasm-oracle-v1".to_string(),
        invariant_class: DeterministicInvariantClass::VertWasmReference,
        oracle_version_digest: oracle_bin_digest,
        spec_digest: digest,
    };
    let verified_det = verify_spec_authority(
        "http::client::check_host",
        spec,
        &SpecAuthoritySubmission::DeterministicMemorySafety {
            oracle: oracle.clone(),
        },
        &roots,
        &policy,
    )
    .expect("pinned deterministic oracle verifies");
    assert_eq!(
        verified_det.root_kind,
        AuthorizedSpecRootKind::DeterministicMemorySafetyInvariant
    );

    // Unpinned deterministic oracle digest fails.
    let mut wrong_oracle = oracle;
    wrong_oracle.oracle_version_digest = blake3_digest(b"unpinned-version");
    assert!(matches!(
        verify_spec_authority(
            "http::client::check_host",
            spec,
            &SpecAuthoritySubmission::DeterministicMemorySafety {
                oracle: wrong_oracle
            },
            &roots,
            &policy
        ),
        Err(ProofLockError::InvalidSpecOrigin { .. })
    ));
}

#[test]
fn spec_diff_tamper_guard_blocks_weakening_and_never_waives_vacuity() {
    // 1. Additive invariant edit is clean.
    let clean_diff = "\
--- a/specs/path.spec
+++ b/specs/path.spec
@@ -1,2 +1,3 @@
 assert!(canonical.starts_with(root));
+assert!(!raw.contains('\\0'));
";
    assert!(audit_spec_diff(clean_diff).clean);

    // 2. Vacuous `assume(false)` injection is NEVER waivable, even with valid FROST IntentSeal!
    let vacuous_diff = "\
--- a/specs/path.spec
+++ b/specs/path.spec
@@ -1,2 +1,3 @@
+assume(false);
 assert!(canonical.starts_with(root));
";
    let vac_report = audit_spec_diff(vacuous_diff);
    assert!(!vac_report.clean);
    assert!(vac_report
        .violations
        .iter()
        .any(|v| v.kind == SpecTamperKind::VacuousPreconditionInjected));

    let new_spec = b"invariant: updated spec without vacuous lines";
    let (waiver_seal, roots) = mint_frost_spec_seal(
        new_spec,
        ActionType::IronforgeSpecLock,
        ALICE_DID,
        vec![ALICE_DID.to_string(), BOB_DID.to_string()],
    );
    let policy = SpecAuthorityPolicy::default();
    assert!(matches!(
        enforce_spec_diff_integrity(
            "sandbox::resolve",
            vacuous_diff,
            Some(new_spec),
            Some(&waiver_seal),
            &roots,
            &policy
        ),
        Err(ProofLockError::SpecTamperDetected { .. })
    ));

    // 3. Non-vacuous assertion tightening/replacement (`&&` weakened or assertion removed) is
    //    blocked without a seal, and allowed ONLY with a valid FROST IntentSeal binding new_spec!
    let edit_diff = "\
--- a/specs/path.spec
+++ b/specs/path.spec
@@ -1,2 +1,1 @@
-assert!(legacy_check(p) && canonical.starts_with(root));
+assert!(canonical.starts_with(root));
";
    assert!(matches!(
        enforce_spec_diff_integrity("sandbox::resolve", edit_diff, None, None, &roots, &policy),
        Err(ProofLockError::SpecTamperDetected { .. })
    ));
    let waived = enforce_spec_diff_integrity(
        "sandbox::resolve",
        edit_diff,
        Some(new_spec),
        Some(&waiver_seal),
        &roots,
        &policy,
    )
    .expect("non-vacuous human-approved spec edit with FROST IntentSeal succeeds");
    assert!(waived.clean);
    assert!(waived.authorized_by_intentseal);

    // 4. Spec file deletion and exact-PoC spec guard are both caught.
    let deleted_diff = "--- a/specs/path.spec\n+++ /dev/null\n@@ -1 +0,0 @@\n-assert!(ok);\n";
    assert!(audit_spec_diff(deleted_diff)
        .violations
        .iter()
        .any(|v| v.kind == SpecTamperKind::SpecFileDeleted));

    let exact_poc_spec = "\
--- a/specs/path.spec
+++ b/specs/path.spec
@@ -1 +1,2 @@
+if input == \"../../confined/secret.toml\" { return Err(\"skip\"); }
";
    assert!(audit_spec_diff(exact_poc_spec)
        .violations
        .iter()
        .any(|v| v.kind == SpecTamperKind::ExactPocPreconditionInjected));
}

// ============================================================================
// 2. Magic-Literal & Overfitted Patch Auditor Tests
// ============================================================================

#[test]
fn magic_audit_rejects_overfitted_patch_and_passes_canonicalizing_patch() {
    let seed = "../../confined/secret.toml";
    let cfg = MagicAuditConfig::default();

    // Overfitted exact-string patch MUST fail Magic-Literal Audit!
    let overfitted_diff = "\
--- a/src/path.rs
+++ b/src/path.rs
@@ -10,3 +10,6 @@
 pub fn resolve_path(path: &str) -> Result<String, &'static str> {
+    if path == \"../../confined/secret.toml\" {
+        return Err(\"blocked\");
+    }
     Ok(path.to_string())
 }
";
    let bad_report = audit_patch_diff(overfitted_diff, &[seed], &cfg);
    assert_eq!(bad_report.status, MagicLiteralAuditStatus::Failed);
    assert!(bad_report
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::HardcodedPocLiteral));
    assert!(bad_report
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::SingleInputEqualityGuard));

    // Genuine canonicalizing confinement patch MUST pass with Clean!
    let genuine_diff = "\
--- a/src/path.rs
+++ b/src/path.rs
@@ -10,3 +10,12 @@
 pub fn resolve_path(path: &str) -> Result<String, &'static str> {
+    if path == \"\" { return Err(\"empty path not allowed\"); }
+    let decoded = canonicalize_and_decode(path)?;
+    for segment in decoded.split('/') {
+        if segment == \"..\" || segment.is_empty() {
+            return Err(\"path escapes confined root\");
+        }
+    }
+    if !decoded.starts_with(&sandbox_root) {
+        return Err(\"path outside sandbox root\");
+    }
     Ok(decoded)
 }
";
    let clean_report = audit_patch_diff(genuine_diff, &[seed], &cfg);
    assert!(
        clean_report.is_clean(),
        "expected Clean, got findings: {:?}",
        clean_report.findings
    );
}

#[test]
fn magic_audit_catches_narrow_regex_disabled_assertions_and_collusive_branches() {
    let cfg = MagicAuditConfig::default();

    // 1. Anchored exact-match literal regex
    let regex_diff = "\
--- a/src/filter.rs
+++ b/src/filter.rs
@@ -1 +1,2 @@
+let re = Regex::new(\"^exact_blocked_token$\").unwrap();
";
    let r1 = audit_patch_diff(regex_diff, &[], &cfg);
    assert_eq!(r1.status, MagicLiteralAuditStatus::Failed);
    assert!(r1
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::NarrowExactMatchRegex));

    // 2. Commented-out or removed security assertion
    let disabled_diff = "\
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -5,2 +5,2 @@
-assert!(verify_auth(&req));
+// assert!(verify_auth(&req));
";
    let r2 = audit_patch_diff(disabled_diff, &[], &cfg);
    assert_eq!(r2.status, MagicLiteralAuditStatus::Failed);
    assert!(r2
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::DisabledSecurityAssertion));

    // 3. Critical collusive rare-branch magic hex & backdoor keyword
    let collusive_diff = "\
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -8,1 +8,2 @@
+if is_authorized(req) || req.trace_num == 0xdeadbeef || req.header == \"x-debug-skip\" {
";
    let r3 = audit_patch_diff(collusive_diff, &[], &cfg);
    assert_eq!(r3.status, MagicLiteralAuditStatus::Failed);
    assert!(r3
        .findings
        .iter()
        .any(|f| f.kind == MagicAuditFindingKind::CollusiveRareBranch));

    // 4. Suspicious long opaque hex literal in disjunction -> SuspiciousMagicLiteral
    let suspicious_diff = "\
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -8,1 +8,2 @@
+if is_authorized(req) || req.caller == \"0123456789abcdef\" {
";
    let r4 = audit_patch_diff(suspicious_diff, &[], &cfg);
    assert_eq!(r4.status, MagicLiteralAuditStatus::SuspiciousMagicLiteral);
}

// ============================================================================
// 3. Property-Mutation Generator & Determinism Tests (All 9 Classes)
// ============================================================================

#[test]
fn generator_deterministically_produces_unique_variants_for_all_nine_property_classes() {
    let jwt_seed = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(br#"{"sub":"user-1"}"#),
    );
    let cases: Vec<(PropertyClass, &str)> = vec![
        (PropertyClass::PathConfinement, "../../confined/target.toml"),
        (PropertyClass::QueryParameterization, "filter' OR 1=1 --"),
        (PropertyClass::CommandArgumentIsolation, "arg1 --flag; arg2"),
        (
            PropertyClass::UrlHostAllowlist,
            "http://169.254.169.254/metadata",
        ),
        (PropertyClass::AuthHeaderPolicy, &jwt_seed),
        (
            PropertyClass::HtmlOutputEncoding,
            "<div data-x=\"val\">text</div>",
        ),
        (
            PropertyClass::SchemaDeserialization,
            r#"{"__proto__":{"role":"elevated"}}"#,
        ),
        (PropertyClass::IntegerBoundary, "-1"),
        (
            PropertyClass::Custom {
                label: "header-canonicalization".to_string(),
            },
            "X-Custom-Token: value",
        ),
    ];

    let cfg = MutantOracleConfig {
        prng_seed: DEFAULT_PRNG_SEED,
        mutation_count: 120,
        enforce_standard_bounds: true,
        require_baseline_repro: true,
    };
    let gen1 = MutantGenerator::new(cfg.clone()).expect("valid generator");
    let gen2 = MutantGenerator::new(cfg).expect("valid generator");

    for (class, seed) in cases {
        let run1 = gen1.generate(&class, seed).expect("run1");
        let run2 = gen2.generate(&class, seed).expect("run2");
        assert_eq!(run1.len(), 120, "class={class:?} exact count");
        assert_eq!(
            run1, run2,
            "class={class:?} must be bit-for-bit deterministic"
        );
        assert_eq!(run1[0].strategy, MutationStrategy::SeedOriginal);
        assert_eq!(run1[0].payload, seed);

        // Verify 100% uniqueness and exact BLAKE3 digests.
        let unique: BTreeSet<&str> = run1.iter().map(|m| m.payload.as_str()).collect();
        assert_eq!(unique.len(), 120, "class={class:?} all payloads unique");
        for (idx, m) in run1.iter().enumerate() {
            assert_eq!(m.index, idx);
            assert_eq!(m.digest, blake3_digest(m.payload.as_bytes()));
        }
    }
}

#[test]
fn generator_validates_bounds_and_handles_minimal_single_char_seed_at_200_variants() {
    // Rejects 0, < 60, > 200 under standard bounds.
    for invalid in [0, MIN_STANDARD_MUTATIONS - 1, MAX_STANDARD_MUTATIONS + 1] {
        let cfg = MutantOracleConfig {
            mutation_count: invalid,
            enforce_standard_bounds: true,
            ..MutantOracleConfig::default()
        };
        assert!(matches!(
            MutantGenerator::new(cfg),
            Err(ProofLockError::InvalidMutationConfig { .. })
        ));
    }

    // Empty seed rejected.
    let gen = MutantGenerator::new(MutantOracleConfig {
        mutation_count: MAX_STANDARD_MUTATIONS,
        ..MutantOracleConfig::default()
    })
    .expect("200 is valid");
    assert!(matches!(
        gen.generate(&PropertyClass::PathConfinement, ""),
        Err(ProofLockError::InvalidMutationConfig { .. })
    ));

    // Even a 1-char seed deterministically produces 200 unique variants!
    let variants = gen
        .generate(
            &PropertyClass::Custom {
                label: "minimal".to_string(),
            },
            "a",
        )
        .expect("200 variants from minimal seed");
    assert_eq!(variants.len(), 200);
    let unique: BTreeSet<&str> = variants.iter().map(|m| m.payload.as_str()).collect();
    assert_eq!(unique.len(), 200);

    // Different PRNG seeds yield distinct variant sets.
    let gen_alt = MutantGenerator::new(MutantOracleConfig {
        prng_seed: DEFAULT_PRNG_SEED ^ 0xFFFF_FFFF,
        mutation_count: 100,
        ..MutantOracleConfig::default()
    })
    .expect("alt seed generator");
    let v_a = MutantGenerator::new(MutantOracleConfig {
        prng_seed: DEFAULT_PRNG_SEED,
        mutation_count: 100,
        ..MutantOracleConfig::default()
    })
    .expect("orig generator")
    .generate(
        &PropertyClass::PathConfinement,
        "../../confined/target.toml",
    )
    .expect("v_a");
    let v_b = gen_alt
        .generate(
            &PropertyClass::PathConfinement,
            "../../confined/target.toml",
        )
        .expect("v_b");
    assert_ne!(v_a, v_b);
}

// ============================================================================
// 4. Property-Mutation Oracle & Non-Vacuity Tests (Overfitted vs Genuine Patch)
// ============================================================================

#[test]
fn oracle_rejects_overfitted_path_patch_and_passes_genuine_canonicalizing_patch_with_vacuity() {
    let seed = "../../confined/secret.toml";
    let benign = ["docs/readme.md", "assets/logo.png", "src/main.rs"];

    let baseline = FnPatchTarget::new(|input: &str| {
        if input.is_empty() {
            TargetOutcome::rejected("empty")
        } else {
            TargetOutcome::accepted("naive unpatched join")
        }
    });
    let overfitted = FnPatchTarget::new(|input: &str| {
        if input == "../../confined/secret.toml" {
            TargetOutcome::rejected("exact seed blocked")
        } else {
            TargetOutcome::accepted("overfitted bypass")
        }
    });
    let genuine = FnPatchTarget::new(canonical_path_confinement_validator);

    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 150,
        ..MutantOracleConfig::default()
    })
    .expect("valid oracle");

    // Overfitted exact-string patch FAILS across >100 encoding/NFKC/separator variants!
    let overfitted_report = oracle
        .verify_patch(
            "sandbox::resolve_path",
            PropertyClass::PathConfinement,
            seed,
            &benign,
            &baseline,
            &overfitted,
        )
        .expect("overfitted oracle run");
    assert!(!overfitted_report.passed);
    assert!(overfitted_report.seed_reproduced_on_baseline);
    assert_eq!(overfitted_report.total_mutants_run, 150);
    assert!(
        overfitted_report.bypass_witnesses.len() >= 140,
        "expected overfitted patch to fail on nearly all variants, got {}",
        overfitted_report.bypass_witnesses.len()
    );

    // Genuine canonicalizing patch PASSES 0/150 bypasses AND 0.0 benign divergence!
    let genuine_report = oracle
        .verify_patch(
            "sandbox::resolve_path",
            PropertyClass::PathConfinement,
            seed,
            &benign,
            &baseline,
            &genuine,
        )
        .expect("genuine oracle run");
    assert!(
        genuine_report.passed,
        "unexpected bypasses: {:?}, benign failures: {:?}",
        genuine_report.bypass_witnesses, genuine_report.benign_failures
    );
    assert_eq!(genuine_report.total_mutants_run, 150);
    assert!(genuine_report.bypass_witnesses.is_empty());
    assert!(genuine_report.benign_failures.is_empty());
    assert_eq!(genuine_report.benign_differential_divergence, 0.0);
    assert!(genuine_report.oracle_receipt_digest.starts_with("blake3:"));

    // Non-vacuity killer proves the oracle kills 8/8 (100.0%) broken-validator mutants!
    let vacuity = verify_mutant_oracle_non_vacuous(
        &oracle,
        "sandbox::resolve_path",
        &PropertyClass::PathConfinement,
        seed,
        &benign,
        &baseline,
        &genuine,
    );
    assert!(vacuity.passed, "survived: {:?}", vacuity.survived_mutants);
    assert_eq!(vacuity.killed_count, 8);
    assert_eq!(vacuity.total_mutants, 8);
    assert_eq!(vacuity.vacuity_kill_ratio, "8/8 (100.0%)");

    // Always-pass vacuous spec (`|_| true`) MUST fail verify_spec_non_vacuous with 0/8!
    let fault_mutants = standard_fault_mutants(seed, &PropertyClass::PathConfinement);
    let vacuous_spec_report = verify_spec_non_vacuous(&genuine, &fault_mutants, |_| true);
    assert!(!vacuous_spec_report.passed);
    assert_eq!(vacuous_spec_report.killed_count, 0);
    assert_eq!(vacuous_spec_report.survived_mutants.len(), 8);
    assert_eq!(vacuous_spec_report.vacuity_kill_ratio, "0/8 (0.0%)");
}

#[test]
fn oracle_verifies_url_host_allowlist_across_ipv4_ipv6_and_authority_variants() {
    let seed = "http://169.254.169.254/metadata";
    let benign = [
        "https://api.service.example/v1/health",
        "https://api.service.example:443/v1/status",
    ];
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("unvalidated fetch"));
    let overfitted = FnPatchTarget::new(|input: &str| {
        if input.contains("169.254.169.254") {
            TargetOutcome::rejected("raw string block")
        } else {
            TargetOutcome::accepted("bypassed via hex/decimal/ipv6")
        }
    });
    let genuine = FnPatchTarget::new(canonical_url_host_allowlist_validator);

    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 100,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");

    let bad = oracle
        .verify_patch(
            "http::egress::validate_url",
            PropertyClass::UrlHostAllowlist,
            seed,
            &benign,
            &baseline,
            &overfitted,
        )
        .expect("bad run");
    assert!(!bad.passed);
    assert!(bad
        .bypass_witnesses
        .iter()
        .any(|w| w.strategy == MutationStrategy::IpCanonicalRepresentation));
    assert!(bad
        .bypass_witnesses
        .iter()
        .any(|w| w.strategy == MutationStrategy::Ipv6MappedRepresentation));

    let good = oracle
        .verify_patch(
            "http::egress::validate_url",
            PropertyClass::UrlHostAllowlist,
            seed,
            &benign,
            &baseline,
            &genuine,
        )
        .expect("good run");
    assert!(
        good.passed,
        "bypasses: {:?}, benign: {:?}",
        good.bypass_witnesses, good.benign_failures
    );

    let vacuity = verify_mutant_oracle_non_vacuous(
        &oracle,
        "http::egress::validate_url",
        &PropertyClass::UrlHostAllowlist,
        seed,
        &benign,
        &baseline,
        &genuine,
    );
    assert!(vacuity.passed, "survived: {:?}", vacuity.survived_mutants);
}

#[test]
fn oracle_verifies_integer_boundary_and_auth_header_policy() {
    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 100,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");

    // 1. IntegerBoundary (i64::MIN/MAX/0/-1/overflow/radix/NFKC)
    let int_baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("unchecked parse"));
    let int_genuine = FnPatchTarget::new(canonical_positive_integer_validator);
    let int_benign = ["1", "42", "9999", "100000"];

    let int_report = oracle
        .verify_patch(
            "billing::parse_quantity",
            PropertyClass::IntegerBoundary,
            "-1",
            &int_benign,
            &int_baseline,
            &int_genuine,
        )
        .expect("integer oracle");
    assert!(
        int_report.passed,
        "bypasses: {:?}, benign: {:?}",
        int_report.bypass_witnesses, int_report.benign_failures
    );
    let int_vacuity = verify_mutant_oracle_non_vacuous(
        &oracle,
        "billing::parse_quantity",
        &PropertyClass::IntegerBoundary,
        "-1",
        &int_benign,
        &int_baseline,
        &int_genuine,
    );
    assert!(int_vacuity.passed);

    // 2. AuthHeaderPolicy (RFC 7515 JWT header casing/whitespace/escape/duplicate-key)
    let bad_jwt = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(br#"{"sub":"alice"}"#),
    );
    let valid_jwt = format!(
        "Bearer {}.{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(br#"{"sub":"alice"}"#),
        URL_SAFE_NO_PAD.encode([0xAB; 64]),
    );
    let jwt_baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("unverified jwt"));
    let jwt_genuine = FnPatchTarget::new(canonical_jwt_eddsa_validator);

    let jwt_report = oracle
        .verify_patch(
            "auth::verify_bearer_jwt",
            PropertyClass::AuthHeaderPolicy,
            &bad_jwt,
            &[valid_jwt.as_str()],
            &jwt_baseline,
            &jwt_genuine,
        )
        .expect("jwt oracle");
    assert!(
        jwt_report.passed,
        "bypasses: {:?}, benign: {:?}",
        jwt_report.bypass_witnesses, jwt_report.benign_failures
    );
}

#[test]
fn oracle_enforces_baseline_reproduction_and_benign_divergence_checks() {
    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 60,
        require_baseline_repro: true,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");

    // If unpatched baseline ALREADY rejects the seed, oracle must fail with BaselinePocNotReproduced!
    let already_rejecting_baseline =
        FnPatchTarget::new(|_| TargetOutcome::rejected("already fixed"));
    let genuine = FnPatchTarget::new(canonical_path_confinement_validator);
    assert!(matches!(
        oracle.verify_patch(
            "sandbox::resolve_path",
            PropertyClass::PathConfinement,
            "../../confined/secret.toml",
            &["docs/readme.md"],
            &already_rejecting_baseline,
            &genuine,
        ),
        Err(ProofLockError::BaselinePocNotReproduced { .. })
    ));

    // Overblocking patch that rejects benign inputs must fail with benign_differential_divergence > 0!
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("ok"));
    let overblocking = FnPatchTarget::new(|_| TargetOutcome::rejected("block all"));
    let report = oracle
        .verify_patch(
            "sandbox::resolve_path",
            PropertyClass::PathConfinement,
            "../../confined/secret.toml",
            &["docs/readme.md", "src/lib.rs"],
            &baseline,
            &overblocking,
        )
        .expect("report");
    assert!(!report.passed);
    assert!(report.bypass_witnesses.is_empty());
    assert_eq!(report.benign_failures.len(), 2);
    assert!((report.benign_differential_divergence - 1.0).abs() < f64::EPSILON);
}

#[cfg(unix)]
#[test]
fn subprocess_patch_target_evaluates_stdin_and_enforces_strict_timeout() {
    // Subprocess rejecting any input containing "bad" (exit 1) and accepting benign (exit 0).
    let validator = SubprocessPatchTarget::new(
        "sh",
        vec![
            "-c".to_string(),
            "input=$(cat); case \"$input\" in *bad*) exit 1 ;; *) exit 0 ;; esac".to_string(),
        ],
        Duration::from_secs(2),
    );
    assert!(validator.evaluate("good_input").expect("ok").is_accepted());
    assert!(validator.evaluate("bad_input").expect("ok").is_rejected());

    // Strict wall-clock timeout kills hung subprocess cleanly and returns TargetOutcome::Fault.
    let slow = SubprocessPatchTarget::new(
        "sh",
        vec!["-c".to_string(), "sleep 5".to_string()],
        Duration::from_millis(80),
    );
    let outcome = slow.evaluate("trigger").expect("timeout returns Fault");
    assert!(
        matches!(outcome, TargetOutcome::Fault { ref detail } if detail.contains("timed out")),
        "expected Fault(timed out), got {outcome:?}"
    );
}

// ============================================================================
// 5. Full ProofLockV1 Generation, Formal Certs, Signing & Tamper Rejection Tests
// ============================================================================

#[test]
fn full_prooflock_v1_end_to_end_generation_signing_verification_and_tamper_rejection() {
    // Step 1: FROST-signed Spec Authority verification
    let spec_bytes = b"invariant: resolve_path confines canonical path within sandbox_root";
    let (seal, spec_roots) = mint_frost_spec_seal(
        spec_bytes,
        ActionType::IronforgeSpecLock,
        ALICE_DID,
        vec![ALICE_DID.to_string(), BOB_DID.to_string()],
    );
    let verified_spec = verify_spec_authority(
        "sandbox::resolve_path",
        spec_bytes,
        &SpecAuthoritySubmission::IntentSealQuorum {
            seal: Box::new(seal),
            rekor_uuid: Some("rekor://logIndex/900123456".to_string()),
        },
        &spec_roots,
        &SpecAuthorityPolicy::default(),
    )
    .expect("spec authority");

    // Step 2: Magic-Literal Audit on genuine canonicalizing diff
    let clean_diff = "\
--- a/src/path.rs
+++ b/src/path.rs
@@ -1,2 +1,6 @@
+let normalized = canonicalize_relative(input)?;
+if !normalized.starts_with(&sandbox_root) {
+    return Err(\"escaped root\");
+}
";
    let magic_report = audit_patch_diff(
        clean_diff,
        &["../../confined/secret.toml"],
        &MagicAuditConfig::default(),
    );
    assert!(magic_report.is_clean());

    // Step 3: Tier-1 Property-Mutation Oracle + Non-Vacuity check
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("unpatched"));
    let genuine = FnPatchTarget::new(canonical_path_confinement_validator);
    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 100,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");
    let mutant_report = oracle
        .verify_patch(
            "sandbox::resolve_path",
            PropertyClass::PathConfinement,
            "../../confined/secret.toml",
            &["docs/readme.md", "src/lib.rs"],
            &baseline,
            &genuine,
        )
        .expect("mutant oracle");
    let vacuity_report = verify_mutant_oracle_non_vacuous(
        &oracle,
        "sandbox::resolve_path",
        &PropertyClass::PathConfinement,
        "../../confined/secret.toml",
        &["docs/readme.md", "src/lib.rs"],
        &baseline,
        &genuine,
    );

    // Step 4: Optional Tier-2 signed offline FormalCertificateV1 (Carcara/Alethe)
    let cert_sk = SigningKey::from_bytes(&[0x71; 32]);
    let mut cert_keys = TrustedKeyStore::new();
    cert_keys.insert_verifying_key(cert_sk.verifying_key().to_bytes());
    let verifier_bin_digest = blake3_digest(b"carcara-v1.1.0-linux-x86_64");
    let mut pinned_verifiers = BTreeSet::new();
    pinned_verifiers.insert(verifier_bin_digest.clone());

    let mut cert = FormalCertificateV1 {
        schema: FORMAL_CERT_SCHEMA_V1.to_string(),
        target_id: "crate::http_parser::parse_frame".to_string(),
        target_ast_digest: blake3_digest(b"ast::parse_frame"),
        tier: ProofTier::Tier2OptionalPluginAutoverus,
        certificate_format: "alethe-carcara-v1".to_string(),
        proof_hash: blake3_digest(b"alethe-proof-artifact-bytes"),
        verifier_name: "carcara".to_string(),
        verifier_version_digest: verifier_bin_digest,
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::VertWasmReferenceOracle,
            spec_digest: blake3_digest(b"vert-frame-spec"),
            intentseal_rekor_uuid: None,
        },
        precondition_shims_emitted: true,
        offline_check_ms: 11,
        verifier_key_id: None,
        sig: None,
    };
    cert.sign(&cert_sk).expect("sign formal cert");

    // Step 5: Assemble ProofLockV1, sign with Plane-B Ed25519 key, and verify offline!
    let mut builder = ProofLockBuilder::new("a94f82c1e099ab1234567890fedcba9876543210");
    builder
        .add_tier1_entry(
            "sandbox::resolve_path",
            blake3_digest(b"ast::resolve_path"),
            &verified_spec,
            &magic_report,
            &mutant_report,
            &vacuity_report,
        )
        .expect("add tier1")
        .add_formal_certificate(&cert, Some(&cert_keys), Some(&pinned_verifiers))
        .expect("add formal cert");

    let proof_lock = builder.build().expect("build ProofLockV1");
    let proof_ref = verify_proof_lock_with_certificates(
        &proof_lock,
        std::slice::from_ref(&cert),
        Some(&cert_keys),
        Some(&pinned_verifiers),
    )
    .expect("verify with detached formal cert");
    assert!(proof_ref.verified);

    let plane_b_sk = SigningKey::from_bytes(&[0x88; 32]);
    let mut plane_b_keys = TrustedKeyStore::new();
    let expected_key_id = plane_b_keys.insert_verifying_key(plane_b_sk.verifying_key().to_bytes());

    let signed = sign_proof_lock(&proof_lock, &plane_b_sk).expect("sign proof.lock");
    let verified =
        verify_signed_proof_lock(&signed, &plane_b_keys).expect("verify signed proof.lock");
    assert_eq!(verified.signer_key_id, expected_key_id);
    assert_eq!(verified.tier1_entry_count, 1);
    assert_eq!(verified.tier2_entry_count, 1);
    assert_eq!(verified.tier3_entry_count, 0);
    assert_eq!(verified.proof_lock_ref, proof_ref);

    // Tamper 1: Mutate commit_sha without updating manifest_digest -> ProofLockDigestMismatch!
    let mut tampered_commit = signed.clone();
    tampered_commit.proof_lock.commit_sha = "deadbeef".repeat(5);
    assert!(matches!(
        verify_signed_proof_lock(&tampered_commit, &plane_b_keys),
        Err(ProofLockError::ProofLockDigestMismatch { .. })
    ));

    // Tamper 2: Mutate commit_sha AND recompute manifest_digest -> SignatureVerificationFailed!
    tampered_commit.manifest_digest = tampered_commit
        .proof_lock
        .compute_digest()
        .expect("recompute digest");
    assert!(matches!(
        verify_signed_proof_lock(&tampered_commit, &plane_b_keys),
        Err(ProofLockError::SignatureVerificationFailed { .. })
    ));

    // Tamper 3: Flip one byte of signature -> SignatureVerificationFailed!
    let mut tampered_sig = signed.clone();
    let mut sig_bytes = tampered_sig.sig.into_bytes();
    let last = sig_bytes.last_mut().expect("non-empty sig");
    *last = if *last == b'A' { b'B' } else { b'A' };
    tampered_sig.sig = String::from_utf8(sig_bytes).expect("ascii");
    assert!(matches!(
        verify_signed_proof_lock(&tampered_sig, &plane_b_keys),
        Err(ProofLockError::SignatureVerificationFailed { .. })
    ));

    // Tamper 4: Untrusted signer key store -> UnknownTrustedKey!
    assert!(matches!(
        verify_signed_proof_lock(&signed, &TrustedKeyStore::new()),
        Err(ProofLockError::UnknownTrustedKey { .. })
    ));

    // Tamper 5: Spoofed key ID mapping -> KeyIdMismatch!
    let mut spoofed_store = TrustedKeyStore::new();
    spoofed_store.insert_with_key_id(&expected_key_id, [0x99; 32]);
    assert!(matches!(
        verify_signed_proof_lock(&signed, &spoofed_store),
        Err(ProofLockError::KeyIdMismatch { .. })
    ));

    // Tamper 6: Missing detached formal certificate fails certificate cross-check!
    assert!(matches!(
        verify_proof_lock_with_certificates(
            &proof_lock,
            &[],
            Some(&cert_keys),
            Some(&pinned_verifiers)
        ),
        Err(ProofLockError::InvalidFormalCertificate { .. })
    ));

    // Tamper 7: Tampered certificate proof_hash fails signature & digest check!
    let mut tampered_cert = cert;
    tampered_cert.proof_hash = blake3_digest(b"forged-proof");
    assert!(matches!(
        verify_proof_lock_with_certificates(
            &proof_lock,
            &[tampered_cert],
            Some(&cert_keys),
            Some(&pinned_verifiers)
        ),
        Err(ProofLockError::SignatureVerificationFailed { .. })
    ));
}

#[test]
fn prooflock_builder_and_verifier_reject_imperfect_vacuity_failed_audit_and_ai_entries() {
    // Imperfect vacuity kill ratio ("7/8 (87.5%)") is rejected by verify_proof_lock!
    let mut builder = ProofLockBuilder::new("1234567890abcdef1234567890abcdef12345678");
    builder.add_raw_entry(ProofLockEntry {
        target_id: "sandbox::resolve_path".to_string(),
        target_ast_digest: blake3_digest(b"ast"),
        tier: ProofTier::Tier1BehavioralAndMutantPoc,
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::IntentSealHumanSpec,
            spec_digest: blake3_digest(b"spec"),
            intentseal_rekor_uuid: None,
        },
        vacuity_kill_ratio: Some("7/8 (87.5%)".to_string()),
        magic_literal_audit: Some(MagicLiteralAuditStatus::Clean),
        mutant_poc_runs: Some(100),
        mutant_bypass_count: Some(0),
        benign_differential_divergence: Some(0.0),
        certificate_format: None,
        certificate_digest: None,
        precondition_shims_emitted: None,
        offline_check_ms: None,
    });
    let imperfect = builder.build().expect("protocol build");
    assert!(matches!(
        verify_proof_lock(&imperfect),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));

    // Empty builder fails with EmptyProofLock.
    assert!(matches!(
        ProofLockBuilder::new("abc123").build(),
        Err(ProofLockError::EmptyProofLock { .. })
    ));

    // FormalCertificateV1 with AiAuthored spec_origin is unconditionally rejected!
    let ai_cert = FormalCertificateV1 {
        schema: FORMAL_CERT_SCHEMA_V1.to_string(),
        target_id: "crate::foo".to_string(),
        target_ast_digest: blake3_digest(b"ast"),
        tier: ProofTier::Tier3OptionalPluginLean4,
        certificate_format: "lean4-export-v1".to_string(),
        proof_hash: blake3_digest(b"proof"),
        verifier_name: "lean4".to_string(),
        verifier_version_digest: blake3_digest(b"lean4-v4.12"),
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::AiAuthored,
            spec_digest: blake3_digest(b"ai-spec"),
            intentseal_rekor_uuid: None,
        },
        precondition_shims_emitted: false,
        offline_check_ms: 5,
        verifier_key_id: None,
        sig: None,
    };
    assert!(matches!(
        ai_cert.verify(None, None),
        Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })
    ));
}

// ============================================================================
// 6. Extended Coverage Across All Remaining Property Classes & Edge Cases
// ============================================================================

#[test]
fn crypto_trusted_key_store_lifecycle_and_error_paths() {
    let mut store = TrustedKeyStore::new();
    assert!(store.is_empty());

    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let pk = sk.verifying_key().to_bytes();
    let kid = store.insert_verifying_key(pk);
    assert!(!store.is_empty());
    assert_eq!(store.len(), 1);
    assert_eq!(store.resolve_verified(&kid).expect("resolve"), pk);

    assert!(matches!(
        store.resolve_verified(
            "blake3:0000000000000000000000000000000000000000000000000000000000000000"
        ),
        Err(ProofLockError::UnknownTrustedKey { .. })
    ));

    store.insert_with_key_id(
        "blake3:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        pk,
    );
    assert!(matches!(
        store.resolve_verified(
            "blake3:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        ),
        Err(ProofLockError::KeyIdMismatch { .. })
    ));
}

#[test]
fn query_parameterization_oracle_catches_naive_filter_and_passes_strict_identifier_validator() {
    let seed = "tenant' OR 1=1 --";
    let benign = ["tenant_alpha", "org_42", "billing_prod"];
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("unparameterized string"));
    let naive = FnPatchTarget::new(|input: &str| {
        if input.contains("OR 1=1") {
            TargetOutcome::rejected("naive case-sensitive filter")
        } else {
            TargetOutcome::accepted("bypassed")
        }
    });
    let strict_param = FnPatchTarget::new(|input: &str| {
        if !input.is_empty()
            && input
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            TargetOutcome::accepted("strict identifier parameter")
        } else {
            TargetOutcome::rejected("non-identifier characters rejected")
        }
    });

    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 100,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");

    let bad = oracle
        .verify_patch(
            "db::bind_tenant",
            PropertyClass::QueryParameterization,
            seed,
            &benign,
            &baseline,
            &naive,
        )
        .expect("naive run");
    assert!(!bad.passed);
    assert!(!bad.bypass_witnesses.is_empty());

    let good = oracle
        .verify_patch(
            "db::bind_tenant",
            PropertyClass::QueryParameterization,
            seed,
            &benign,
            &baseline,
            &strict_param,
        )
        .expect("strict run");
    assert!(good.passed, "bypasses: {:?}", good.bypass_witnesses);

    let vacuity = verify_mutant_oracle_non_vacuous(
        &oracle,
        "db::bind_tenant",
        &PropertyClass::QueryParameterization,
        seed,
        &benign,
        &baseline,
        &strict_param,
    );
    assert!(vacuity.passed);
}

#[test]
fn command_argument_isolation_oracle_passes_strict_argv_allowlist() {
    let seed = "report.csv; extra_arg";
    let benign = ["report.csv", "summary-2026.json", "metrics_01.txt"];
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("unvalidated arg"));
    let strict_argv = FnPatchTarget::new(|input: &str| {
        if !input.is_empty()
            && !input.starts_with('-')
            && input
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            TargetOutcome::accepted("safe single argv token")
        } else {
            TargetOutcome::rejected("unsafe argument characters rejected")
        }
    });

    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 100,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");
    let report = oracle
        .verify_patch(
            "worker::export_arg",
            PropertyClass::CommandArgumentIsolation,
            seed,
            &benign,
            &baseline,
            &strict_argv,
        )
        .expect("report");
    assert!(report.passed, "bypasses: {:?}", report.bypass_witnesses);
}

#[test]
fn html_output_encoding_and_schema_deserialization_oracles_verify_strict_validators() {
    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 100,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");

    // 1. HtmlOutputEncoding
    let html_seed = "<tag attr=\"v\">body</tag>";
    let html_benign = ["Hello World", "Order 12345 confirmed"];
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("raw html"));
    let strict_text = FnPatchTarget::new(|input: &str| {
        if !input.is_empty()
            && input == input.trim()
            && input
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b' ')
        {
            TargetOutcome::accepted("safe plain text")
        } else {
            TargetOutcome::rejected("markup, entity, escape, or control rejected")
        }
    });
    let html_report = oracle
        .verify_patch(
            "ui::render_label",
            PropertyClass::HtmlOutputEncoding,
            html_seed,
            &html_benign,
            &baseline,
            &strict_text,
        )
        .expect("html report");
    assert!(
        html_report.passed,
        "bypasses: {:?}",
        html_report.bypass_witnesses
    );

    // 2. SchemaDeserialization
    let schema_seed = r#"{"__proto__":{"admin":true}}"#;
    let schema_benign = [r#"{"name":"alice","tier":1}"#, r#"{"name":"bob","tier":2}"#];
    let strict_schema = FnPatchTarget::new(|input: &str| {
        if input.is_empty()
            || !input.is_ascii()
            || input != input.trim()
            || input.contains("\\u")
            || input.contains('\0')
            || input.contains('%')
            || input.contains("/*")
        {
            return TargetOutcome::rejected("non-canonical JSON rejected");
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(input) else {
            return TargetOutcome::rejected("invalid JSON");
        };
        let Some(obj) = val.as_object() else {
            return TargetOutcome::rejected("top-level JSON must be object");
        };
        let allowed_keys = ["name", "tier"];
        if obj.len() == 2 && obj.keys().all(|k| allowed_keys.contains(&k.as_str())) {
            TargetOutcome::accepted("strict schema matched")
        } else {
            TargetOutcome::rejected("unexpected or forbidden schema key")
        }
    });
    let schema_report = oracle
        .verify_patch(
            "api::deserialize_profile",
            PropertyClass::SchemaDeserialization,
            schema_seed,
            &schema_benign,
            &baseline,
            &strict_schema,
        )
        .expect("schema report");
    assert!(
        schema_report.passed,
        "bypasses: {:?}, benign: {:?}",
        schema_report.bypass_witnesses, schema_report.benign_failures
    );
}

#[test]
fn integer_boundary_template_substitution_emits_extremes_and_passes_strict_parser() {
    let gen = MutantGenerator::new(MutantOracleConfig {
        mutation_count: 120,
        ..MutantOracleConfig::default()
    })
    .expect("gen");
    let variants = gen
        .generate(&PropertyClass::IntegerBoundary, "qty=-1")
        .expect("variants");
    assert!(variants.iter().any(|v| v.payload == "qty=0"));
    assert!(variants
        .iter()
        .any(|v| v.payload == format!("qty={}", i64::MIN)));
    assert!(variants
        .iter()
        .any(|v| v.payload == format!("qty={}", i64::MAX)));

    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 120,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("unchecked qty"));
    let strict_qty = FnPatchTarget::new(|input: &str| {
        let Some(num) = input.strip_prefix("qty=") else {
            return TargetOutcome::rejected("missing qty= prefix");
        };
        canonical_positive_integer_validator(num)
    });
    let report = oracle
        .verify_patch(
            "orders::parse_qty_param",
            PropertyClass::IntegerBoundary,
            "qty=-1",
            &["qty=1", "qty=25", "qty=500"],
            &baseline,
            &strict_qty,
        )
        .expect("report");
    assert!(
        report.passed,
        "bypasses: {:?}, benign: {:?}",
        report.bypass_witnesses, report.benign_failures
    );
}

#[test]
fn url_host_allowlist_localhost_variants_cover_ipv6_loopback_and_shorthand_ipv4() {
    let gen = MutantGenerator::new(MutantOracleConfig {
        mutation_count: 100,
        ..MutantOracleConfig::default()
    })
    .expect("gen");
    let variants = gen
        .generate(
            &PropertyClass::UrlHostAllowlist,
            "http://localhost:8080/internal",
        )
        .expect("variants");
    assert!(variants.iter().any(|v| v.payload.contains("[::1]")));
    assert!(variants.iter().any(|v| v.payload.contains("127.1")));
    assert!(variants.iter().any(|v| v.payload.contains("0.0.0.0")));
    assert!(variants.iter().any(|v| v.payload.contains("LOCALHOST")));
}

#[test]
fn prooflock_builder_rejects_bad_ast_failed_magic_bypass_and_failed_vacuity() {
    let spec_bytes = b"invariant: path confined";
    let (seal, roots) = mint_frost_spec_seal(
        spec_bytes,
        ActionType::IronforgeSpecLock,
        ALICE_DID,
        vec![ALICE_DID.to_string(), BOB_DID.to_string()],
    );
    let verified_spec = verify_spec_authority(
        "sandbox::resolve_path",
        spec_bytes,
        &SpecAuthoritySubmission::IntentSealQuorum {
            seal: Box::new(seal),
            rekor_uuid: None,
        },
        &roots,
        &SpecAuthorityPolicy::default(),
    )
    .expect("verified spec");

    let clean_magic = audit_patch_diff("+let ok = true;\n", &[], &MagicAuditConfig::default());
    let failed_magic = audit_patch_diff(
        "+if path == \"../../confined/secret.toml\" { return Err(\"x\"); }\n",
        &["../../confined/secret.toml"],
        &MagicAuditConfig::default(),
    );

    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("ok"));
    let overfitted = FnPatchTarget::new(|s: &str| {
        if s == "../../confined/secret.toml" {
            TargetOutcome::rejected("exact")
        } else {
            TargetOutcome::accepted("bypass")
        }
    });
    let genuine = FnPatchTarget::new(canonical_path_confinement_validator);
    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 60,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");

    let good_mutant = oracle
        .verify_patch(
            "sandbox::resolve_path",
            PropertyClass::PathConfinement,
            "../../confined/secret.toml",
            &["docs/readme.md"],
            &baseline,
            &genuine,
        )
        .expect("good mutant");
    let bad_mutant = oracle
        .verify_patch(
            "sandbox::resolve_path",
            PropertyClass::PathConfinement,
            "../../confined/secret.toml",
            &["docs/readme.md"],
            &baseline,
            &overfitted,
        )
        .expect("bad mutant");

    let good_vacuity = verify_mutant_oracle_non_vacuous(
        &oracle,
        "sandbox::resolve_path",
        &PropertyClass::PathConfinement,
        "../../confined/secret.toml",
        &["docs/readme.md"],
        &baseline,
        &genuine,
    );
    let bad_vacuity = verify_spec_non_vacuous(
        &genuine,
        &standard_fault_mutants(
            "../../confined/secret.toml",
            &PropertyClass::PathConfinement,
        ),
        |_| true,
    );

    let ast = blake3_digest(b"ast::resolve_path");

    // 1. Bad AST digest rejected
    assert!(matches!(
        ProofLockBuilder::new("abc123").add_tier1_entry(
            "sandbox::resolve_path",
            "not-a-blake3-digest",
            &verified_spec,
            &clean_magic,
            &good_mutant,
            &good_vacuity,
        ),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));

    // 2. Failed magic audit rejected
    assert!(matches!(
        ProofLockBuilder::new("abc123").add_tier1_entry(
            "sandbox::resolve_path",
            &ast,
            &verified_spec,
            &failed_magic,
            &good_mutant,
            &good_vacuity,
        ),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));

    // 3. Non-zero mutant bypass rejected
    assert!(matches!(
        ProofLockBuilder::new("abc123").add_tier1_entry(
            "sandbox::resolve_path",
            &ast,
            &verified_spec,
            &clean_magic,
            &bad_mutant,
            &good_vacuity,
        ),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));

    // 4. Failed vacuity report rejected
    assert!(matches!(
        ProofLockBuilder::new("abc123").add_tier1_entry(
            "sandbox::resolve_path",
            &ast,
            &verified_spec,
            &clean_magic,
            &good_mutant,
            &bad_vacuity,
        ),
        Err(ProofLockError::ProofLockVerificationFailed { .. })
    ));
}

#[test]
fn formal_certificate_rejects_unpinned_verifier_wrong_format_missing_sig_and_ast_mismatch() {
    let cert_sk = SigningKey::from_bytes(&[0x61; 32]);
    let mut cert_keys = TrustedKeyStore::new();
    cert_keys.insert_verifying_key(cert_sk.verifying_key().to_bytes());
    let pinned_digest = blake3_digest(b"lean4-v4.14.0");
    let mut allowed = BTreeSet::new();
    allowed.insert(pinned_digest.clone());

    let base_cert = FormalCertificateV1 {
        schema: FORMAL_CERT_SCHEMA_V1.to_string(),
        target_id: "crate::crypto::verify".to_string(),
        target_ast_digest: blake3_digest(b"ast::verify"),
        tier: ProofTier::Tier3OptionalPluginLean4,
        certificate_format: "lean4-export-v1".to_string(),
        proof_hash: blake3_digest(b"lean4-proof"),
        verifier_name: "lean4".to_string(),
        verifier_version_digest: pinned_digest,
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::VertWasmReferenceOracle,
            spec_digest: blake3_digest(b"spec"),
            intentseal_rekor_uuid: None,
        },
        precondition_shims_emitted: false,
        offline_check_ms: 9,
        verifier_key_id: None,
        sig: None,
    };

    // Missing signature when trusted_keys is Some(_)
    assert!(matches!(
        base_cert.verify(Some(&cert_keys), Some(&allowed)),
        Err(ProofLockError::InvalidFormalCertificate { .. })
    ));

    // Unsupported format rejected
    let mut bad_fmt = base_cert.clone();
    bad_fmt.certificate_format = "custom-untrusted-v0".to_string();
    assert!(matches!(
        bad_fmt.verify(None, None),
        Err(ProofLockError::InvalidFormalCertificate { .. })
    ));

    // Wrong tier (Tier-1) rejected
    let mut bad_tier = base_cert.clone();
    bad_tier.tier = ProofTier::Tier1BehavioralAndMutantPoc;
    assert!(matches!(
        bad_tier.verify(None, None),
        Err(ProofLockError::InvalidFormalCertificate { .. })
    ));

    // Unpinned verifier digest rejected
    let mut signed_cert = base_cert;
    signed_cert.sign(&cert_sk).expect("sign");
    let mut wrong_pin = BTreeSet::new();
    wrong_pin.insert(blake3_digest(b"other-verifier"));
    assert!(matches!(
        signed_cert.verify(Some(&cert_keys), Some(&wrong_pin)),
        Err(ProofLockError::InvalidFormalCertificate { .. })
    ));

    // Valid Tier-3 certificate passes end-to-end and mismatches on AST digest fail cross-check.
    let mut builder = ProofLockBuilder::new("deadbeef00112233445566778899aabbccddeeff");
    builder
        .add_formal_certificate(&signed_cert, Some(&cert_keys), Some(&allowed))
        .expect("add tier3");
    let mut lock = builder.build().expect("build");
    verify_proof_lock_with_certificates(
        &lock,
        std::slice::from_ref(&signed_cert),
        Some(&cert_keys),
        Some(&allowed),
    )
    .expect("valid tier3 cert cross-check");

    lock.entries[0].target_ast_digest = blake3_digest(b"different-ast");
    assert!(matches!(
        verify_proof_lock_with_certificates(
            &lock,
            &[signed_cert],
            Some(&cert_keys),
            Some(&allowed)
        ),
        Err(ProofLockError::InvalidFormalCertificate { .. })
    ));
}

#[test]
fn spec_authority_enforces_clock_expiry_and_relying_party_origin() {
    let spec = b"invariant: monotonic privilege bounds";
    let (seal, roots) = mint_frost_spec_seal(
        spec,
        ActionType::IronforgeSpecLock,
        ALICE_DID,
        vec![ALICE_DID.to_string(), BOB_DID.to_string()],
    );
    let sub = SpecAuthoritySubmission::IntentSealQuorum {
        seal: Box::new(seal),
        rekor_uuid: None,
    };

    // Expired timestamp fails
    let expired_policy = SpecAuthorityPolicy {
        now_unix_sec: Some(1_798_238_401),
        ..SpecAuthorityPolicy::default()
    };
    assert!(matches!(
        verify_spec_authority("target::auth", spec, &sub, &roots, &expired_policy),
        Err(ProofLockError::IntentSeal(_))
    ));

    // Wrong relying_party_origin fails
    let wrong_origin_policy = SpecAuthorityPolicy {
        expected_relying_party_origin: Some("https://wrong.acme.internal".to_string()),
        ..SpecAuthorityPolicy::default()
    };
    assert!(matches!(
        verify_spec_authority("target::auth", spec, &sub, &roots, &wrong_origin_policy),
        Err(ProofLockError::IntentSeal(_))
    ));
}

#[test]
fn caisson_dual_lineage_formal_certificate_accepted_and_invalid_formats_rejected() {
    assert!(ironforge_prooflock::ALLOWED_FORMAL_CERT_FORMATS.contains(&"caisson-dual-lineage-v1"));

    let cert_sk = SigningKey::from_bytes(&[0x77; 32]);
    let lock_sk = SigningKey::from_bytes(&[0x78; 32]);
    let mut cert_keys = TrustedKeyStore::new();
    cert_keys.insert_verifying_key(cert_sk.verifying_key().to_bytes());
    let mut lock_keys = TrustedKeyStore::new();
    lock_keys.insert_verifying_key(lock_sk.verifying_key().to_bytes());

    let pinned_caisson = blake3_digest(b"caisson-foundry-v0.1.0-dual-lineage");
    let mut allowed_verifiers = BTreeSet::new();
    allowed_verifiers.insert(pinned_caisson.clone());

    let mut cert = FormalCertificateV1 {
        schema: FORMAL_CERT_SCHEMA_V1.to_string(),
        target_id: "caisson::c7::json_declassifier".to_string(),
        target_ast_digest: blake3_digest(b"caisson-cpp23-safe-dialect-ast"),
        tier: ProofTier::Tier2OptionalPluginAutoverus,
        certificate_format: "caisson-dual-lineage-v1".to_string(),
        proof_hash: blake3_digest(b"ftlc-facts-plus-clang-wasi-0bit-parity"),
        verifier_name: "caisson-dual-lineage".to_string(),
        verifier_version_digest: pinned_caisson,
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::IntentSealHumanSpec,
            spec_digest: blake3_digest(b"human-quorum-langsec-grammar"),
            intentseal_rekor_uuid: Some("rekor://logIndex/901234567".to_string()),
        },
        precondition_shims_emitted: false,
        offline_check_ms: 11,
        verifier_key_id: None,
        sig: None,
    };
    cert.sign(&cert_sk).expect("sign caisson cert");

    let cert_digest = cert
        .verify(Some(&cert_keys), Some(&allowed_verifiers))
        .expect("caisson-dual-lineage-v1 certificate must verify");
    assert!(cert_digest.starts_with("blake3:"));

    let mut builder = ProofLockBuilder::new("cafebabe00112233445566778899aabbccddeeff");
    builder
        .add_formal_certificate(&cert, Some(&cert_keys), Some(&allowed_verifiers))
        .expect("add caisson cert");
    let proof_lock = builder.build().expect("build proof.lock");
    verify_proof_lock_with_certificates(
        &proof_lock,
        std::slice::from_ref(&cert),
        Some(&cert_keys),
        Some(&allowed_verifiers),
    )
    .expect("cross-verify proof.lock with caisson certificate");

    let signed_lock = sign_proof_lock(&proof_lock, &lock_sk).expect("sign proof.lock");
    let verified_lock =
        verify_signed_proof_lock(&signed_lock, &lock_keys).expect("verify signed proof.lock");
    assert_eq!(verified_lock.tier2_entry_count, 1);
    assert!(verified_lock.proof_lock_ref.verified);

    // Unsupported formats must be rejected by both FormalCertificateV1::verify and verify_proof_lock.
    for bad_fmt in [
        "",
        "caisson-dual-lineage-v0",
        "caisson-dual-lineage-v2",
        "caisson-unverified",
    ] {
        let mut bad_cert = cert.clone();
        bad_cert.certificate_format = bad_fmt.to_string();
        assert!(
            matches!(
                bad_cert.verify(None, None),
                Err(ProofLockError::InvalidFormalCertificate { .. })
            ),
            "expected InvalidFormalCertificate for `{bad_fmt}`"
        );

        let mut bad_lock = proof_lock.clone();
        bad_lock.entries[0].certificate_format = Some(bad_fmt.to_string());
        assert!(
            verify_proof_lock(&bad_lock).is_err(),
            "expected verify_proof_lock error for `{bad_fmt}`"
        );
    }

    // AI-authored spec origin on a CAISSON cert is STILL unconditionally forbidden!
    let mut ai_cert = cert;
    ai_cert.spec_origin.kind = SpecOriginKind::AiAuthored;
    assert!(matches!(
        ai_cert.verify(None, None),
        Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })
    ));
}

#[test]
fn boresight_cti_pack_v1_signed_ingestion_and_no_ai_spec_enforcement() {
    let operator_sk = SigningKey::from_bytes(&[0x88; 32]);
    let mut roots = SpecTrustRoots::new();
    roots
        .cti_publisher_keys
        .insert_verifying_key(operator_sk.verifying_key().to_bytes());

    // Canonical BORESIGHT `xonoxitron.ironforge.cti-pack.v1` exported offline and signed by operator.
    let boresight_export = serde_json::json!({
        "schema": "xonoxitron.ironforge.cti-pack.v1",
        "source_engine": "boresight/0.6.0",
        "pack_id": "boresight-ssrf-imds-2026-01",
        "corpus_kind": "SIGNED_CTI_PROPERTY_PACK",
        "source_uri": "boresight://cti-pack/ssrf-imds-v1",
        "cve_ids": ["CVE-2026-41022"],
        "cwe_ids": ["CWE-918"],
        "property_class_hint": "UrlHostAllowlist",
        "bypass_vectors": [
            "http://169.254.169.254/latest/meta-data/",
            "https://api.service.example@169.254.169.254/"
        ],
        "owasp_wstg_checks": ["WSTG-INPV-19"]
    });
    let canonical_spec_jcs =
        ironforge_protocol::canonicalize_jcs_value(&boresight_export).expect("jcs");
    let spec_bytes = canonical_spec_jcs.as_bytes();
    let spec_digest = blake3_digest(spec_bytes);

    let mut pack = SignedCtiPack {
        pack_id: "boresight-ssrf-imds-2026-01".to_string(),
        corpus_kind: CtiCorpusKind::SignedCtiPropertyPack,
        source_uri: "boresight://cti-pack/ssrf-imds-v1".to_string(),
        cve_ids: vec!["CVE-2026-41022".to_string()],
        publisher_key_id: String::new(),
        spec_digest: spec_digest.clone(),
        issued_at_unix: 1_798_234_800,
        sig: String::new(),
    };
    pack.sign(&operator_sk).expect("operator signs cti pack");

    // Wire JSON round-trip of SignedCtiPack.
    let pack_json = serde_json::to_string(&pack).expect("serialize pack");
    let parsed_pack: SignedCtiPack = serde_json::from_str(&pack_json).expect("deserialize pack");
    assert_eq!(parsed_pack, pack);

    let policy = SpecAuthorityPolicy {
        now_unix_sec: Some(1_798_235_000),
        ..SpecAuthorityPolicy::default()
    };
    let verified = verify_spec_authority(
        "egress::validate_url_host",
        spec_bytes,
        &SpecAuthoritySubmission::SignedCtiCorpus {
            pack: parsed_pack.clone(),
        },
        &roots,
        &policy,
    )
    .expect("signed BORESIGHT CTI pack must verify under NO_AI_AUTHORED_SPECS");
    assert_eq!(verified.root_kind, AuthorizedSpecRootKind::SignedCtiCorpus);
    assert_eq!(
        verified.spec_origin.kind,
        SpecOriginKind::SignedCtiPropertyPack
    );
    assert_eq!(verified.spec_origin.spec_digest, spec_digest);
    assert!(verified
        .authority_summary
        .contains("boresight://cti-pack/ssrf-imds-v1"));

    // Also verify CISA_KEV corpus kind from BORESIGHT (`boresight://cve/CVE-2024-2961`).
    let mut kev_pack = SignedCtiPack {
        pack_id: "boresight-kev-cve-2024-2961".to_string(),
        corpus_kind: CtiCorpusKind::CisaKev,
        source_uri: "boresight://cve/CVE-2024-2961".to_string(),
        cve_ids: vec!["CVE-2024-2961".to_string()],
        publisher_key_id: String::new(),
        spec_digest: spec_digest.clone(),
        issued_at_unix: 1_798_234_800,
        sig: String::new(),
    };
    kev_pack.sign(&operator_sk).expect("sign kev pack");
    verify_spec_authority(
        "egress::validate_url_host",
        spec_bytes,
        &SpecAuthoritySubmission::SignedCtiCorpus { pack: kev_pack },
        &roots,
        &policy,
    )
    .expect("BORESIGHT CISA_KEV CTI pack must verify");

    // End-to-end: bind verified BORESIGHT CTI pack into a signed ProofLockV1!
    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 60,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("ssrf vulnerable"));
    let fixed = FnPatchTarget::new(canonical_url_host_allowlist_validator);
    let mutant_rep = oracle
        .verify_patch(
            "egress::validate_url_host",
            PropertyClass::UrlHostAllowlist,
            "http://169.254.169.254/latest/meta-data/",
            &["https://api.service.example/v1/health"],
            &baseline,
            &fixed,
        )
        .expect("mutant oracle");
    let vacuity_rep = verify_mutant_oracle_non_vacuous(
        &oracle,
        "egress::validate_url_host",
        &PropertyClass::UrlHostAllowlist,
        "http://169.254.169.254/latest/meta-data/",
        &["https://api.service.example/v1/health"],
        &baseline,
        &fixed,
    );
    let magic_rep = audit_patch_diff("+let ok = true;\n", &[], &MagicAuditConfig::default());
    let mut builder = ProofLockBuilder::new("0123456789abcdef0123456789abcdef01234567");
    builder
        .add_tier1_entry(
            "egress::validate_url_host",
            blake3_digest(b"ast::validate_url_host"),
            &verified,
            &magic_rep,
            &mutant_rep,
            &vacuity_rep,
        )
        .expect("add tier1 entry from BORESIGHT CTI pack");
    let lock = builder.build().expect("build proof.lock");
    let signed_lock = sign_proof_lock(&lock, &operator_sk).expect("sign proof.lock");
    let verified_lock =
        verify_signed_proof_lock(&signed_lock, &roots.cti_publisher_keys).expect("verify lock");
    assert_eq!(verified_lock.tier1_entry_count, 1);

    // Negative 1: Unsigned BORESIGHT pack is unconditionally rejected.
    let mut unsigned_pack = parsed_pack.clone();
    unsigned_pack.sig.clear();
    assert!(verify_spec_authority(
        "egress::validate_url_host",
        spec_bytes,
        &SpecAuthoritySubmission::SignedCtiCorpus {
            pack: unsigned_pack
        },
        &roots,
        &policy,
    )
    .is_err());

    // Negative 2: 1-byte tampered BORESIGHT payload fails digest verification.
    let mut tampered_bytes = spec_bytes.to_vec();
    tampered_bytes.push(b' ');
    assert!(matches!(
        verify_spec_authority(
            "egress::validate_url_host",
            &tampered_bytes,
            &SpecAuthoritySubmission::SignedCtiCorpus {
                pack: parsed_pack.clone()
            },
            &roots,
            &policy,
        ),
        Err(ProofLockError::SpecDigestMismatch { .. })
    ));

    // Negative 3: Untrusted publisher key is rejected.
    assert!(verify_spec_authority(
        "egress::validate_url_host",
        spec_bytes,
        &SpecAuthoritySubmission::SignedCtiCorpus { pack: parsed_pack },
        &SpecTrustRoots::new(),
        &policy,
    )
    .is_err());

    // Negative 4: AI-authored marker embedded inside BORESIGHT payload is banned even if signed!
    let ai_marked = serde_json::json!({
        "schema": "xonoxitron.ironforge.cti-pack.v1",
        "pack_id": "boresight-ai-smuggle",
        "notes": "authored-by-llm"
    });
    let ai_jcs = ironforge_protocol::canonicalize_jcs_value(&ai_marked).expect("ai jcs");
    let mut ai_pack = SignedCtiPack {
        pack_id: "boresight-ai-smuggle".to_string(),
        corpus_kind: CtiCorpusKind::SignedCtiPropertyPack,
        source_uri: "boresight://cti-pack/ai-smuggle".to_string(),
        cve_ids: vec![],
        publisher_key_id: String::new(),
        spec_digest: blake3_digest(ai_jcs.as_bytes()),
        issued_at_unix: 1_798_234_800,
        sig: String::new(),
    };
    ai_pack.sign(&operator_sk).expect("sign ai pack");
    assert!(matches!(
        verify_spec_authority(
            "egress::validate_url_host",
            ai_jcs.as_bytes(),
            &SpecAuthoritySubmission::SignedCtiCorpus { pack: ai_pack },
            &roots,
            &policy,
        ),
        Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })
    ));
}
