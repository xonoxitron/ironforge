//! # `intentseal-verify`
//!
//! Shared Protocol #1 deterministic cryptographic verifier (`#![no_std]` + `alloc`)
//! for **`IntentSeal/v1`** out-of-band human hardware quorum envelopes.
//!
//! ## Scope
//! - Canonical RFC 8785 JSON Canonicalization Scheme (JCS) using [`ryu_js`] and UTF-16 key ordering
//! - `IntentSeal/v1` schema, nonce, validity window (`iat`/`exp`), and relying-party validation
//! - Strict Ed25519 (`ed25519-dalek` `verify_strict`) verification for:
//!   - `ED25519_SINGLE`
//!   - `ED25519_THRESHOLD_MULTISIG`
//!   - Real RFC 9591 `FROST_ED25519_SHA512` $M$-of-$N$ aggregated signatures
//! - Optional `signing` feature (enabled by `std`) providing Ed25519 and real 2-of-3 / $M$-of-$N$
//!   FROST signing helpers for CLI tooling and integration tests
//!
//! ## TCB Invariants
//! - Strictly `#![no_std]` + `alloc` (embeddable in WASI modules & minimal kernels)
//! - `#![forbid(unsafe_code)]`
//! - Zero runtime LLMs and zero network I/O

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod error;
pub mod jcs;
#[cfg(feature = "signing")]
pub mod signing;
pub mod types;
pub mod verify;

use alloc::string::String;

pub use crate::error::IntentSealError;
pub use crate::jcs::{
    canonicalize_jcs, canonicalize_jcs_value, canonicalize_jcs_without_keys, JcsError,
    MAX_JCS_DEPTH,
};
#[cfg(feature = "signing")]
pub use crate::signing::{
    encode_nonce, frost_generate_dealer_keys, sign_ed25519_multisig, sign_ed25519_single,
    sign_frost_ed25519, FrostKeySet,
};
pub use crate::types::{
    ActionTier, ActionType, Constraints, IntentSealV1, Quorum, QuorumScheme, Requester, Target,
    VerifiedSeal, DEFAULT_MAX_CLOCK_SKEW_SEC, INTENTSEAL_DOMAIN_SEP, INTENTSEAL_SCHEMA_V1,
    MIN_NONCE_BYTES,
};
pub use crate::verify::{
    compute_constraint_digest, signing_jcs, signing_payload, verify_intent_seal,
    verify_intent_seal_with_origin, KeyResolver, StaticKeyResolver, VerifyOptions,
};

/// Crate banner descriptor for diagnostics and CLI summaries.
#[must_use]
pub fn crate_banner() -> String {
    String::from(concat!(
        "intentseal-verify/",
        env!("CARGO_PKG_VERSION"),
        " (no_std+alloc)"
    ))
}

#[cfg(test)]
mod tests {
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;

    use ed25519_dalek::{Signer as _, SigningKey};
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng as _;

    use super::*;

    const ALICE_DID: &str = "did:caplock:acme:eng-alice";
    const BOB_DID: &str = "did:caplock:acme:sec-bob";
    const ALICE_PK_HEX: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
    const BOB_PK_HEX: &str = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";
    const FROST_GROUP_PK_HEX: &str =
        "292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013";

    const GOLDEN_CONSTRAINTS_JCS: &str = r#"{"allowed_tools":["github:pull_request:comment","mcp://code-search/query"],"delta_summary_wysiwys":"NEW TIER0_IAM edge /v2/refund -> arn:aws:iam::123456789012:role/LedgerWrite","forbidden_sinks":["github:release:publish","aws:iam:*","shell:exec"],"max_delegation_depth":3,"max_external_calls":150,"max_spend_usd":25,"ttl_sec":3600}"#;
    const GOLDEN_CONSTRAINT_DIGEST: &str =
        "blake3:952a1369979f1561185ec4bc0ebc8e98a0f1735b34f646231b169405154de685";
    const GOLDEN_NONCE: &str = "base64url:paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU";

    const GOLDEN_VECTOR_1A_JCS: &str = r#"{"action_tier":"TIER_0_QUORUM","action_type":"IRONFORGE_BOUNDARY_WAIVER","behavioral_deltas":["NEW_AGENT_CHECKSUM_FIRST_SEEN","SPEND_CAP_2.5X_TEAM_MEDIAN"],"constraints":{"allowed_tools":["github:pull_request:comment","mcp://code-search/query"],"delta_summary_wysiwys":"NEW TIER0_IAM edge /v2/refund -> arn:aws:iam::123456789012:role/LedgerWrite","forbidden_sinks":["github:release:publish","aws:iam:*","shell:exec"],"max_delegation_depth":3,"max_external_calls":150,"max_spend_usd":25,"ttl_sec":3600},"exp":1798234860,"iat":1798234800,"nonce":"base64url:paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU","quorum":{"oob_verified":true,"participants_n":3,"scheme":"FROST_ED25519_SHA512","signers":["did:caplock:acme:eng-alice","did:caplock:acme:sec-bob"],"threshold_m":2},"requester":{"device_attestation":"oob-ios-secure-enclave:9f3a88c1e0b24d77","sub":"did:caplock:acme:eng-alice"},"schema":"intentseal/v1","seal_id":"0194b8f2-7c41-7e20-9a11-4d3e8f2a901b","target":{"base_anchor_sha":"7c11e9a40f82b31d55e0123456789abcdef01234","build_trust_bundle_digest":"blake3:8d41c9e0b1a20000000000000000000000000000000000000000000000000001","constraint_digest":"blake3:952a1369979f1561185ec4bc0ebc8e98a0f1735b34f646231b169405154de685","relying_party_origin":"https://caplock-pdp.acme.internal","repo_uri":"git+https://github.com/acme/payments-api","resource_uri":"spiffe://acme.prod/ns/ci-agents/sa/pr-reviewer","target_commit_sha":"a94f82c1e099ab1234567890fedcba9876543210"}}"#;
    const GOLDEN_VECTOR_1A_PAYLOAD_BLAKE3: &str =
        "c8d0a9972dcaf55ec685359b244c0f2e1271db1bfd4479e43979f98ca7731260";
    const GOLDEN_VECTOR_1A_SIG: &str = "frost-ed25519:base64url:ZMOx1vUdlHnP0ERnPxMF7v6fgl0LNMqHhxTc_pPMjr81iBuAGmtIY0krErlgfJCt-XUUF2pwm0x_HBRuA08KDQ";
    const GOLDEN_VECTOR_1B_SIG: &str = "ed25519:base64url:34MS2PKH0Rl9as3CHkW522rW5bLMlozRmR-sJbeOgabAsMc10asg95x_xkzkc9I6zLOgMbLSqsjjROJyu3MwAw";
    const GOLDEN_VECTOR_1C_SIG: &str = "ed25519-multisig:base64url:84X1PM0gY2pvdhGS2xAcnhQqEsFghXLrjPNqyCJpjgALidSnfAfImOVOMCmLHPD_hLCDdE0lvQ3dbOq_muKVCw,base64url:7muMCc5T_I4oq078E3yMe3HwVuV1qxEmeXCU_L45EeWi8SvtEqkCsiTxlacwJ7fF_CPXTexrQ7Cpw-8czAp-Dg";

    fn hex32(h: &str) -> [u8; 32] {
        let bytes = hex::decode(h).expect("valid 32-byte hex");
        bytes.try_into().expect("exact 32 bytes")
    }

    fn golden_resolver() -> StaticKeyResolver {
        let mut r = StaticKeyResolver::new();
        r.insert_signer_key(ALICE_DID, hex32(ALICE_PK_HEX));
        r.insert_signer_key(BOB_DID, hex32(BOB_PK_HEX));
        r.set_default_frost_group_key(hex32(FROST_GROUP_PK_HEX));
        r
    }

    fn golden_constraints() -> Constraints {
        Constraints {
            delta_summary_wysiwys:
                "NEW TIER0_IAM edge /v2/refund -> arn:aws:iam::123456789012:role/LedgerWrite"
                    .to_string(),
            allowed_tools: vec![
                "github:pull_request:comment".to_string(),
                "mcp://code-search/query".to_string(),
            ],
            forbidden_sinks: vec![
                "github:release:publish".to_string(),
                "aws:iam:*".to_string(),
                "shell:exec".to_string(),
            ],
            max_delegation_depth: 3,
            max_spend_usd: 25.00,
            max_external_calls: 150,
            ttl_sec: 3600,
        }
    }

    fn golden_seal_1a() -> IntentSealV1 {
        IntentSealV1 {
            schema: INTENTSEAL_SCHEMA_V1.to_string(),
            seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_string(),
            action_tier: ActionTier::Tier0Quorum,
            action_type: ActionType::IronforgeBoundaryWaiver,
            requester: Requester {
                sub: ALICE_DID.to_string(),
                device_attestation: "oob-ios-secure-enclave:9f3a88c1e0b24d77".to_string(),
            },
            target: Target {
                relying_party_origin: "https://caplock-pdp.acme.internal".to_string(),
                resource_uri: "spiffe://acme.prod/ns/ci-agents/sa/pr-reviewer".to_string(),
                repo_uri: Some("git+https://github.com/acme/payments-api".to_string()),
                base_anchor_sha: Some("7c11e9a40f82b31d55e0123456789abcdef01234".to_string()),
                target_commit_sha: Some("a94f82c1e099ab1234567890fedcba9876543210".to_string()),
                build_trust_bundle_digest: Some(
                    "blake3:8d41c9e0b1a20000000000000000000000000000000000000000000000000001"
                        .to_string(),
                ),
                constraint_digest: GOLDEN_CONSTRAINT_DIGEST.to_string(),
            },
            constraints: golden_constraints(),
            behavioral_deltas: vec![
                "NEW_AGENT_CHECKSUM_FIRST_SEEN".to_string(),
                "SPEND_CAP_2.5X_TEAM_MEDIAN".to_string(),
            ],
            quorum: Quorum {
                scheme: QuorumScheme::FrostEd25519Sha512,
                threshold_m: 2,
                participants_n: 3,
                signers: vec![ALICE_DID.to_string(), BOB_DID.to_string()],
                oob_verified: true,
            },
            nonce: GOLDEN_NONCE.to_string(),
            iat: 1_798_234_800,
            exp: 1_798_234_860,
            sig: GOLDEN_VECTOR_1A_SIG.to_string(),
            rekor_log_index: Some(491_827_341),
        }
    }

    fn golden_seal_1b() -> IntentSealV1 {
        let mut seal = golden_seal_1a();
        seal.action_tier = ActionTier::Tier0SingleOob;
        seal.action_type = ActionType::MintHop0AgentMandate;
        seal.quorum = Quorum {
            scheme: QuorumScheme::Ed25519Single,
            threshold_m: 1,
            participants_n: 1,
            signers: vec![ALICE_DID.to_string()],
            oob_verified: true,
        };
        seal.rekor_log_index = None;
        seal.sig = GOLDEN_VECTOR_1B_SIG.to_string();
        seal
    }

    fn golden_seal_1c() -> IntentSealV1 {
        let mut seal = golden_seal_1a();
        seal.quorum.scheme = QuorumScheme::Ed25519ThresholdMultisig;
        seal.sig = GOLDEN_VECTOR_1C_SIG.to_string();
        seal
    }

    #[test]
    fn schema_identifier_and_banner() {
        assert_eq!(INTENTSEAL_SCHEMA_V1, "intentseal/v1");
        assert_eq!(INTENTSEAL_DOMAIN_SEP, b"intentseal/v1\0");
        assert!(crate_banner().contains("intentseal-verify"));
    }

    #[test]
    fn deterministic_key_seeds_match_wire_contract() {
        let alice = SigningKey::from_bytes(&[0x11; 32]);
        let bob = SigningKey::from_bytes(&[0x22; 32]);
        assert_eq!(hex::encode(alice.verifying_key().to_bytes()), ALICE_PK_HEX);
        assert_eq!(hex::encode(bob.verifying_key().to_bytes()), BOB_PK_HEX);
    }

    #[test]
    fn golden_constraints_jcs_and_digest() {
        let constraints = golden_constraints();
        let jcs = canonicalize_jcs(&constraints).expect("JCS succeeds");
        assert_eq!(jcs, GOLDEN_CONSTRAINTS_JCS);

        let digest = compute_constraint_digest(&constraints).expect("digest succeeds");
        assert_eq!(digest, GOLDEN_CONSTRAINT_DIGEST);
        assert_eq!(digest.len(), 71);
    }

    #[test]
    fn golden_vector_1a_frost_ed25519_and_rekor_invariance() {
        let mut seal = golden_seal_1a();
        let jcs = signing_jcs(&seal).expect("signing JCS");
        assert_eq!(jcs, GOLDEN_VECTOR_1A_JCS);

        let payload = signing_payload(&seal).expect("signing payload");
        assert_eq!(
            hex::encode(blake3::hash(&payload).as_bytes()),
            GOLDEN_VECTOR_1A_PAYLOAD_BLAKE3
        );

        let resolver = golden_resolver();
        let opts = VerifyOptions {
            now_unix_sec: Some(1_798_234_830),
            max_clock_skew_sec: 30,
            expected_relying_party_origin: Some("https://caplock-pdp.acme.internal"),
        };

        // Rekor index present verifies cleanly.
        let verified_with_rekor = verify_intent_seal(&seal, &resolver, &opts)
            .expect("Vector 1A with rekor_log_index must verify");
        assert_eq!(verified_with_rekor.rekor_log_index, Some(491_827_341));
        assert_eq!(verified_with_rekor.scheme, QuorumScheme::FrostEd25519Sha512);
        assert_eq!(
            verified_with_rekor.signing_payload_digest,
            alloc::format!("blake3:{GOLDEN_VECTOR_1A_PAYLOAD_BLAKE3}")
        );

        // Rekor index absent verifies cleanly against the exact same sig.
        seal.rekor_log_index = None;
        let verified_without_rekor = verify_intent_seal(&seal, &resolver, &opts)
            .expect("Vector 1A without rekor_log_index must verify");
        assert_eq!(verified_without_rekor.rekor_log_index, None);
    }

    #[test]
    fn golden_vector_1b_ed25519_single_verify_and_resign() {
        let seal = golden_seal_1b();
        let resolver = golden_resolver();
        let opts = VerifyOptions {
            now_unix_sec: Some(1_798_234_800),
            max_clock_skew_sec: 30,
            expected_relying_party_origin: Some("https://caplock-pdp.acme.internal"),
        };

        let verified = verify_intent_seal(&seal, &resolver, &opts).expect("Vector 1B must verify");
        assert_eq!(verified.scheme, QuorumScheme::Ed25519Single);
        assert_eq!(verified.verified_signers, vec![ALICE_DID.to_string()]);

        // Reproduce signature deterministically with Alice's seed.
        let alice = SigningKey::from_bytes(&[0x11; 32]);
        let payload = signing_payload(&seal).expect("payload");
        let sig = alice.sign(&payload);
        let recomputed = alloc::format!(
            "ed25519:base64url:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                sig.to_bytes()
            )
        );
        assert_eq!(recomputed, GOLDEN_VECTOR_1B_SIG);
    }

    #[test]
    fn golden_vector_1c_ed25519_threshold_multisig_verify_and_resign() {
        let seal = golden_seal_1c();
        let resolver = golden_resolver();
        let opts = VerifyOptions {
            now_unix_sec: Some(1_798_234_859),
            max_clock_skew_sec: 30,
            expected_relying_party_origin: Some("https://caplock-pdp.acme.internal"),
        };

        let verified = verify_intent_seal(&seal, &resolver, &opts).expect("Vector 1C must verify");
        assert_eq!(verified.scheme, QuorumScheme::Ed25519ThresholdMultisig);
        assert_eq!(
            verified.verified_signers,
            vec![ALICE_DID.to_string(), BOB_DID.to_string()]
        );

        let alice = SigningKey::from_bytes(&[0x11; 32]);
        let bob = SigningKey::from_bytes(&[0x22; 32]);
        let payload = signing_payload(&seal).expect("payload");
        let sig_a = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            alice.sign(&payload).to_bytes(),
        );
        let sig_b = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            bob.sign(&payload).to_bytes(),
        );
        assert_eq!(
            alloc::format!("ed25519-multisig:base64url:{sig_a},base64url:{sig_b}"),
            GOLDEN_VECTOR_1C_SIG
        );
    }

    #[test]
    fn live_frost_2_of_3_keygen_matches_group_pk_and_verifies() {
        let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
        let (shares, pubkey_pkg) = frost_ed25519::keys::generate_with_dealer(
            3,
            2,
            frost_ed25519::keys::IdentifierList::Default,
            &mut rng,
        )
        .expect("FROST 2-of-3 dealer keygen");

        let group_vk = pubkey_pkg
            .verifying_key()
            .serialize()
            .expect("serialize group vk");
        assert_eq!(hex::encode(&group_vk), FROST_GROUP_PK_HEX);

        // Run a real 2-of-3 FROST signing round with participants 1 and 2.
        let mut seal = golden_seal_1a();
        let payload = signing_payload(&seal).expect("payload");
        let packages: Vec<frost_ed25519::keys::KeyPackage> = shares
            .into_values()
            .take(2)
            .map(|s| frost_ed25519::keys::KeyPackage::try_from(s).expect("key package"))
            .collect();

        let mut nonces_map = alloc::collections::BTreeMap::new();
        let mut commitments_map = alloc::collections::BTreeMap::new();
        for pkg in &packages {
            let (nonces, commitments) =
                frost_ed25519::round1::commit(pkg.signing_share(), &mut rng);
            nonces_map.insert(*pkg.identifier(), nonces);
            commitments_map.insert(*pkg.identifier(), commitments);
        }
        let signing_pkg = frost_ed25519::SigningPackage::new(commitments_map, &payload);
        let mut sig_shares = alloc::collections::BTreeMap::new();
        for pkg in &packages {
            let share = frost_ed25519::round2::sign(
                &signing_pkg,
                nonces_map.get(pkg.identifier()).expect("nonces"),
                pkg,
            )
            .expect("round2 sign");
            sig_shares.insert(*pkg.identifier(), share);
        }
        let agg_sig =
            frost_ed25519::aggregate(&signing_pkg, &sig_shares, &pubkey_pkg).expect("aggregate");
        let sig_bytes = agg_sig.serialize().expect("serialize sig");
        seal.sig = alloc::format!(
            "frost-ed25519:base64url:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &sig_bytes
            )
        );

        let resolver = golden_resolver();
        let verified = verify_intent_seal(&seal, &resolver, &VerifyOptions::default())
            .expect("live FROST 2-of-3 signature must verify via ed25519-dalek verify_strict");
        assert_eq!(verified.scheme, QuorumScheme::FrostEd25519Sha512);
    }

    #[cfg(feature = "signing")]
    #[test]
    fn signing_feature_helpers_roundtrip_all_schemes() {
        let alice = SigningKey::from_bytes(&[0x11; 32]);
        let bob = SigningKey::from_bytes(&[0x22; 32]);
        let resolver = golden_resolver();
        let opts = VerifyOptions::default();

        // Single
        let mut seal_b = golden_seal_1b();
        seal_b.sig.clear();
        let sig_b = sign_ed25519_single(&mut seal_b, &alice).expect("sign single");
        assert_eq!(sig_b, GOLDEN_VECTOR_1B_SIG);
        verify_intent_seal(&seal_b, &resolver, &opts).expect("verify single");

        // Multisig
        let mut seal_c = golden_seal_1c();
        seal_c.sig.clear();
        let sig_c = sign_ed25519_multisig(&mut seal_c, &[&alice, &bob]).expect("sign multisig");
        assert_eq!(sig_c, GOLDEN_VECTOR_1C_SIG);
        verify_intent_seal(&seal_c, &resolver, &opts).expect("verify multisig");

        // FROST 2-of-3 via helper
        let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
        let frost_keys = frost_generate_dealer_keys(3, 2, &mut rng).expect("frost keygen");
        assert_eq!(
            hex::encode(frost_keys.group_verifying_key),
            FROST_GROUP_PK_HEX
        );
        let mut seal_a = golden_seal_1a();
        seal_a.sig.clear();
        let chosen: Vec<&frost_ed25519::keys::KeyPackage> =
            frost_keys.key_packages.values().take(2).collect();
        let sig_a = sign_frost_ed25519(
            &mut seal_a,
            &chosen,
            &frost_keys.public_key_package,
            &mut rng,
        )
        .expect("sign frost");
        assert_eq!(sig_a, GOLDEN_VECTOR_1A_SIG);
        verify_intent_seal(&seal_a, &resolver, &opts).expect("verify frost");

        // Nonce encoding helper
        assert_eq!(encode_nonce(&[0xA5; 32]).expect("nonce"), GOLDEN_NONCE);
        assert!(matches!(
            encode_nonce(&[0xA5; 15]),
            Err(IntentSealError::InvalidNonce(_))
        ));
    }

    #[test]
    fn jcs_utf16_key_sorting_and_number_normalization() {
        // RFC 8785 §3.2.3: U+1F600 (UTF-16: 0xD83D 0xDE00) MUST sort BEFORE U+E000 (UTF-16: 0xE000),
        // even though in UTF-8 U+E000 < U+1F600.
        let input = serde_json::json!({
            "\u{E000}": 1,
            "\u{1F600}": 2,
            "neg_zero": -0.0_f64,
            "whole_float": 25.0_f64,
            "ctrl": "\u{0008}\u{000C}\n\r\t\u{0001}\"\\"
        });
        let jcs = canonicalize_jcs_value(&input).expect("JCS");
        assert_eq!(
            jcs,
            "{\"ctrl\":\"\\b\\f\\n\\r\\t\\u0001\\\"\\\\\",\"neg_zero\":0,\"whole_float\":25,\"\u{1F600}\":2,\"\u{E000}\":1}"
        );
    }

    #[test]
    fn constraints_digest_alias_deserializes_and_serializes_canonically() {
        let mut val = serde_json::to_value(golden_seal_1b()).expect("to_value");
        let target = val.get_mut("target").unwrap().as_object_mut().unwrap();
        let digest = target.remove("constraint_digest").unwrap();
        target.insert("constraints_digest".to_string(), digest);

        let parsed: IntentSealV1 = serde_json::from_value(val).expect("alias deserialize");
        assert_eq!(parsed.target.constraint_digest, GOLDEN_CONSTRAINT_DIGEST);

        // Must always serialize canonically as `constraint_digest` and still verify!
        let serialized = serde_json::to_string(&parsed).expect("serialize");
        assert!(serialized.contains("\"constraint_digest\""));
        assert!(!serialized.contains("\"constraints_digest\""));
        verify_intent_seal(&parsed, &golden_resolver(), &VerifyOptions::default())
            .expect("aliased seal verifies cleanly");
    }

    #[test]
    fn rejects_tampered_payload_and_tampered_signature() {
        let resolver = golden_resolver();
        let opts = VerifyOptions::default();

        // Tamper resource_uri (covered by sig)
        let mut tampered_target = golden_seal_1a();
        tampered_target.target.resource_uri.push_str("/evil");
        assert_eq!(
            verify_intent_seal(&tampered_target, &resolver, &opts),
            Err(IntentSealError::SignatureVerificationFailed)
        );

        // Tamper signature character
        let mut tampered_sig = golden_seal_1b();
        let mut bytes = tampered_sig.sig.into_bytes();
        let last = bytes.last_mut().unwrap();
        *last = if *last == b'A' { b'B' } else { b'A' };
        tampered_sig.sig = String::from_utf8(bytes).unwrap();
        assert_eq!(
            verify_intent_seal(&tampered_sig, &resolver, &opts),
            Err(IntentSealError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn rejects_expired_and_not_yet_valid_seals_with_clock_skew() {
        let seal = golden_seal_1a();
        let resolver = golden_resolver();

        // Expired by 1 second
        let err = verify_intent_seal(
            &seal,
            &resolver,
            &VerifyOptions {
                now_unix_sec: Some(seal.exp + 1),
                ..VerifyOptions::default()
            },
        );
        assert!(matches!(err, Err(IntentSealError::Expired { .. })));

        // Exactly at iat - 30s passes
        verify_intent_seal(
            &seal,
            &resolver,
            &VerifyOptions {
                now_unix_sec: Some(seal.iat - 30),
                max_clock_skew_sec: 30,
                expected_relying_party_origin: None,
            },
        )
        .expect("within clock skew");

        // At iat - 31s fails
        let err = verify_intent_seal(
            &seal,
            &resolver,
            &VerifyOptions {
                now_unix_sec: Some(seal.iat - 31),
                max_clock_skew_sec: 30,
                expected_relying_party_origin: None,
            },
        );
        assert!(matches!(err, Err(IntentSealError::NotYetValid { .. })));

        // exp <= iat fails even without wall clock
        let mut bad_window = golden_seal_1a();
        bad_window.exp = bad_window.iat;
        assert!(matches!(
            verify_intent_seal(&bad_window, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::InvalidValidityWindow { .. })
        ));
    }

    #[test]
    fn rejects_wrong_origin_wrong_digest_and_invalid_constraints() {
        let resolver = golden_resolver();

        // Wrong relying_party_origin
        let err = verify_intent_seal(
            &golden_seal_1a(),
            &resolver,
            &VerifyOptions {
                expected_relying_party_origin: Some("https://wrong-origin.acme.internal"),
                ..VerifyOptions::default()
            },
        );
        assert!(matches!(
            err,
            Err(IntentSealError::RelyingPartyOriginMismatch { .. })
        ));

        // Wrong constraint_digest (mutated constraints without updating digest)
        let mut bad_digest = golden_seal_1a();
        bad_digest.constraints.max_spend_usd = 9999.0;
        assert!(matches!(
            verify_intent_seal(&bad_digest, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::ConstraintDigestMismatch { .. })
        ));

        // Non-finite or negative max_spend_usd
        let mut nan_spend = golden_seal_1a();
        nan_spend.constraints.max_spend_usd = f64::NAN;
        assert!(matches!(
            verify_intent_seal(&nan_spend, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::InvalidMaxSpendUsd(_))
        ));

        let mut neg_spend = golden_seal_1a();
        neg_spend.constraints.max_spend_usd = -1.0;
        assert!(matches!(
            verify_intent_seal(&neg_spend, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::InvalidMaxSpendUsd(_))
        ));
    }

    #[test]
    fn rejects_insufficient_quorum_duplicate_signers_and_tier_violations() {
        let resolver = golden_resolver();
        let opts = VerifyOptions::default();

        // Insufficient signers (< threshold_m)
        let mut too_few = golden_seal_1a();
        too_few.quorum.signers.pop();
        assert!(matches!(
            verify_intent_seal(&too_few, &resolver, &opts),
            Err(IntentSealError::InvalidQuorumBounds { .. })
        ));

        // Duplicate signers
        let mut dup = golden_seal_1c();
        dup.quorum.signers = vec![ALICE_DID.to_string(), ALICE_DID.to_string()];
        assert!(matches!(
            verify_intent_seal(&dup, &resolver, &opts),
            Err(IntentSealError::DuplicateSigner(_))
        ));

        // TIER_0_QUORUM with oob_verified == false
        let mut no_oob = golden_seal_1a();
        no_oob.quorum.oob_verified = false;
        assert!(matches!(
            verify_intent_seal(&no_oob, &resolver, &opts),
            Err(IntentSealError::TierPolicyViolation(_))
        ));

        // TIER_0_QUORUM with threshold_m == 1
        let mut low_m = golden_seal_1a();
        low_m.quorum.threshold_m = 1;
        assert!(matches!(
            verify_intent_seal(&low_m, &resolver, &opts),
            Err(IntentSealError::TierPolicyViolation(_))
        ));

        // TIER_0_QUORUM with ED25519_SINGLE
        let mut single_in_quorum = golden_seal_1a();
        single_in_quorum.quorum.scheme = QuorumScheme::Ed25519Single;
        assert!(matches!(
            verify_intent_seal(&single_in_quorum, &resolver, &opts),
            Err(IntentSealError::TierPolicyViolation(_))
        ));

        // Multisig with missing second signature
        let mut short_multisig = golden_seal_1c();
        short_multisig.sig = short_multisig.sig.split(',').next().unwrap().to_string();
        assert!(matches!(
            verify_intent_seal(&short_multisig, &resolver, &opts),
            Err(IntentSealError::SignatureCountMismatch {
                expected: 2,
                actual: 1
            })
        ));

        // Short nonce (< 16 bytes)
        let mut short_nonce = golden_seal_1a();
        short_nonce.nonce = "base64url:AQIDBAUGBwgJCgsMDQ4".to_string(); // 14 bytes
        assert!(matches!(
            verify_intent_seal(&short_nonce, &resolver, &opts),
            Err(IntentSealError::InvalidNonce(_))
        ));

        // Padded base64url signature rejected
        let mut padded_sig = golden_seal_1b();
        padded_sig.sig.push('=');
        assert!(matches!(
            verify_intent_seal(&padded_sig, &resolver, &opts),
            Err(IntentSealError::InvalidSignatureFormat(_))
        ));

        // Wrong schema rejected
        let mut bad_schema = golden_seal_1a();
        bad_schema.schema = "intentseal/v2".to_string();
        assert!(matches!(
            verify_intent_seal(&bad_schema, &resolver, &opts),
            Err(IntentSealError::InvalidSchema { .. })
        ));

        // TIER_0_SINGLE_OOB requires oob_verified == true
        let mut single_no_oob = golden_seal_1b();
        single_no_oob.quorum.oob_verified = false;
        assert!(matches!(
            verify_intent_seal(&single_no_oob, &resolver, &opts),
            Err(IntentSealError::TierPolicyViolation(_))
        ));

        // Signers count > participants_n rejected
        let mut too_many = golden_seal_1c();
        too_many.quorum.participants_n = 1;
        assert!(matches!(
            verify_intent_seal(&too_many, &resolver, &opts),
            Err(IntentSealError::InvalidQuorumBounds { .. })
        ));

        // Origin-scoped FROST group key + runtime origin string check
        let mut scoped_resolver = StaticKeyResolver::new();
        scoped_resolver.insert_frost_group_key_for_origin(
            "https://caplock-pdp.acme.internal",
            hex32(FROST_GROUP_PK_HEX),
        );
        verify_intent_seal_with_origin(
            &golden_seal_1a(),
            &scoped_resolver,
            Some(1_798_234_830),
            30,
            Some("https://caplock-pdp.acme.internal"),
        )
        .expect("origin-scoped FROST key verifies");

        // Rejects small-order/torsion public key (identity point) via verify_strict
        let mut torsion_resolver = StaticKeyResolver::new();
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1; // Edwards identity point (0, 1) has order 1
        torsion_resolver.insert_signer_key(ALICE_DID, identity_point);
        assert_eq!(
            verify_intent_seal(&golden_seal_1b(), &torsion_resolver, &opts),
            Err(IntentSealError::SignatureVerificationFailed)
        );
    }

    #[cfg(feature = "signing")]
    #[test]
    fn tier1_standard_allows_non_oob_single_signer() {
        let alice = SigningKey::from_bytes(&[0x11; 32]);
        let mut seal = golden_seal_1b();
        seal.action_tier = ActionTier::Tier1Standard;
        seal.quorum.oob_verified = false;
        sign_ed25519_single(&mut seal, &alice).expect("sign tier1");
        let verified = verify_intent_seal(&seal, &golden_resolver(), &VerifyOptions::default())
            .expect("TIER_1_STANDARD verifies cleanly");
        assert_eq!(verified.action_tier, ActionTier::Tier1Standard);
    }

    #[test]
    fn jcs_rejects_non_finite_f32_and_f64_instead_of_null() {
        #[derive(serde::Serialize)]
        struct WithF64 {
            x: f64,
        }
        #[derive(serde::Serialize)]
        struct WithF32 {
            x: f32,
        }
        #[derive(serde::Serialize)]
        struct NestedWithExcluded {
            sig: &'static str,
            nested: Vec<f64>,
        }

        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(canonicalize_jcs(&bad), Err(JcsError::NonFiniteNumber));
            assert_eq!(
                canonicalize_jcs(&WithF64 { x: bad }),
                Err(JcsError::NonFiniteNumber)
            );
            assert_eq!(
                canonicalize_jcs_without_keys(
                    &NestedWithExcluded {
                        sig: "drop",
                        nested: vec![1.0, bad],
                    },
                    &["sig"]
                ),
                Err(JcsError::NonFiniteNumber)
            );
        }
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert_eq!(canonicalize_jcs(&bad), Err(JcsError::NonFiniteNumber));
            assert_eq!(
                canonicalize_jcs(&WithF32 { x: bad }),
                Err(JcsError::NonFiniteNumber)
            );
        }
    }

    #[test]
    fn jcs_normalizes_negative_zero_es6_numbers_and_all_control_chars() {
        #[derive(serde::Serialize)]
        struct Numbers {
            neg_zero_f64: f64,
            neg_zero_f32: f32,
            pos_zero: f64,
            e20: f64,
            e21: f64,
            em6: f64,
            em7: f64,
            i_min: i64,
            i_max: i64,
            u_max: u64,
        }
        let n = Numbers {
            neg_zero_f64: -0.0_f64,
            neg_zero_f32: -0.0_f32,
            pos_zero: 0.0_f64,
            e20: 1e20_f64,
            e21: 1e21_f64,
            em6: 1e-6_f64,
            em7: 1e-7_f64,
            i_min: i64::MIN,
            i_max: i64::MAX,
            u_max: u64::MAX,
        };
        let out = canonicalize_jcs(&n).expect("valid numbers");
        assert!(out.contains("\"neg_zero_f64\":0"));
        assert!(out.contains("\"neg_zero_f32\":0"));
        assert!(out.contains("\"pos_zero\":0"));
        assert!(out.contains("\"e20\":100000000000000000000"));
        assert!(out.contains("\"e21\":1e+21"));
        assert!(out.contains("\"em6\":0.000001"));
        assert!(out.contains("\"em7\":1e-7"));
        assert!(out.contains("\"i_min\":-9223372036854775808"));
        assert!(out.contains("\"i_max\":9223372036854775807"));
        assert!(out.contains("\"u_max\":18446744073709551615"));

        // Out-of-range i128/u128 rejected cleanly as UnsupportedNumber.
        assert_eq!(
            canonicalize_jcs(&i128::MAX),
            Err(JcsError::UnsupportedNumber)
        );
        assert_eq!(
            canonicalize_jcs(&u128::MAX),
            Err(JcsError::UnsupportedNumber)
        );

        // Every ASCII control char 0x00..=0x1F must be escaped; `/` and U+007F stay unescaped.
        let mut all_ctrl = String::new();
        for code in 0u32..=0x1F {
            all_ctrl.push(char::from_u32(code).expect("valid ctrl char"));
        }
        all_ctrl.push_str("/\"\\\u{007F}");
        let escaped = canonicalize_jcs(&all_ctrl).expect("ctrl string");
        assert_eq!(
            escaped,
            "\"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n\\u000b\\f\\r\\u000e\\u000f\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017\\u0018\\u0019\\u001a\\u001b\\u001c\\u001d\\u001e\\u001f/\\\"\\\\\u{007F}\""
        );
    }

    #[test]
    fn jcs_utf16_code_unit_ordering_rfc8785_section_3_2_3() {
        // RFC 8785 §3.2.3 exact boundary:
        // UTF-16 order: U+007F (0x007F) < U+D7FF (0xD7FF) < U+10000 (0xD800 0xDC00)
        //               < U+1F600 (0xD83D 0xDE00) < U+10FFFF (0xDBFF 0xDFFF)
        //               < U+E000 (0xE000) < U+FFFF (0xFFFF)
        let mut map = alloc::collections::BTreeMap::new();
        map.insert("\u{FFFF}", 7);
        map.insert("\u{E000}", 6);
        map.insert("\u{10FFFF}", 5);
        map.insert("\u{1F600}", 4);
        map.insert("\u{10000}", 3);
        map.insert("\u{D7FF}", 2);
        map.insert("\u{007F}", 1);
        let jcs = canonicalize_jcs(&map).expect("UTF-16 JCS");
        assert_eq!(
            jcs,
            "{\"\u{007F}\":1,\"\u{D7FF}\":2,\"\u{10000}\":3,\"\u{1F600}\":4,\"\u{10FFFF}\":5,\"\u{E000}\":6,\"\u{FFFF}\":7}"
        );
    }

    #[test]
    fn jcs_enforces_exact_max_nesting_depth_cap_and_root_object_check() {
        fn build_nested_arrays(depth: usize) -> serde_json::Value {
            let mut v = serde_json::Value::Number(1.into());
            for _ in 0..depth {
                v = serde_json::Value::Array(vec![v]);
            }
            v
        }
        fn build_nested_objects(depth: usize) -> serde_json::Value {
            let mut v = serde_json::Value::Bool(true);
            for _ in 0..depth {
                let mut m = serde_json::Map::new();
                m.insert(String::from("k"), v);
                v = serde_json::Value::Object(m);
            }
            v
        }

        // Exact boundary: depth == MAX_JCS_DEPTH (128) succeeds; depth == 129 rejected cleanly!
        let ok_arr = build_nested_arrays(MAX_JCS_DEPTH);
        assert!(canonicalize_jcs_value(&ok_arr).is_ok());
        assert!(canonicalize_jcs(&ok_arr).is_ok());

        let too_deep_arr = build_nested_arrays(MAX_JCS_DEPTH + 1);
        assert_eq!(
            canonicalize_jcs_value(&too_deep_arr),
            Err(JcsError::NestingDepthExceeded {
                max_depth: MAX_JCS_DEPTH
            })
        );
        assert_eq!(
            canonicalize_jcs(&too_deep_arr),
            Err(JcsError::NestingDepthExceeded {
                max_depth: MAX_JCS_DEPTH
            })
        );

        let ok_obj = build_nested_objects(MAX_JCS_DEPTH);
        assert!(canonicalize_jcs_value(&ok_obj).is_ok());
        let too_deep_obj = build_nested_objects(MAX_JCS_DEPTH + 1);
        assert_eq!(
            canonicalize_jcs_value(&too_deep_obj),
            Err(JcsError::NestingDepthExceeded {
                max_depth: MAX_JCS_DEPTH
            })
        );

        // Non-object root rejected by canonicalize_jcs_without_keys.
        assert_eq!(
            canonicalize_jcs_without_keys(&vec![1, 2, 3], &["sig"]),
            Err(JcsError::ExpectedObject)
        );
    }

    #[test]
    fn quorum_bounds_duplicate_resolved_pubkeys_and_clock_overflow_edge_cases() {
        let resolver = golden_resolver();
        let opts = VerifyOptions::default();

        // threshold_m == 0 rejected
        let mut zero_m = golden_seal_1b();
        zero_m.quorum.threshold_m = 0;
        assert!(matches!(
            verify_intent_seal(&zero_m, &resolver, &opts),
            Err(IntentSealError::InvalidQuorumBounds { threshold_m: 0, .. })
        ));

        // threshold_m > participants_n rejected
        let mut m_gt_n = golden_seal_1c();
        m_gt_n.quorum.threshold_m = 4;
        m_gt_n.quorum.participants_n = 3;
        assert!(matches!(
            verify_intent_seal(&m_gt_n, &resolver, &opts),
            Err(IntentSealError::InvalidQuorumBounds {
                threshold_m: 4,
                participants_n: 3,
                ..
            })
        ));

        // Empty signer DID rejected
        let mut empty_did = golden_seal_1b();
        empty_did.quorum.signers = vec![String::new()];
        assert_eq!(
            verify_intent_seal(&empty_did, &resolver, &opts),
            Err(IntentSealError::EmptySigner)
        );

        // iat > exp rejected
        let mut reversed_window = golden_seal_1b();
        reversed_window.iat = 2_000_000_000;
        reversed_window.exp = 1_999_999_999;
        assert!(matches!(
            verify_intent_seal(&reversed_window, &resolver, &opts),
            Err(IntentSealError::InvalidValidityWindow { .. })
        ));

        // ED25519_THRESHOLD_MULTISIG MUST reject two DISTINCT DIDs resolving to the SAME pubkey!
        let alice = SigningKey::from_bytes(&[0x11; 32]);
        let mut alias_resolver = StaticKeyResolver::new();
        alias_resolver.insert_signer_key(ALICE_DID, alice.verifying_key().to_bytes());
        alias_resolver.insert_signer_key(
            "did:caplock:acme:eng-alice-alias",
            alice.verifying_key().to_bytes(),
        );
        let mut dup_pk_seal = golden_seal_1c();
        dup_pk_seal.quorum.signers = vec![
            ALICE_DID.to_string(),
            "did:caplock:acme:eng-alice-alias".to_string(),
        ];
        let payload = signing_payload(&dup_pk_seal).expect("payload");
        let sig_a = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            alice.sign(&payload).to_bytes(),
        );
        dup_pk_seal.sig = alloc::format!("ed25519-multisig:base64url:{sig_a},base64url:{sig_a}");
        assert_eq!(
            verify_intent_seal(&dup_pk_seal, &alias_resolver, &opts),
            Err(IntentSealError::DuplicateSignerKey(
                "did:caplock:acme:eng-alice-alias".to_string()
            ))
        );

        // u64::MAX clock & skew arithmetic never overflows or panics!
        let mut max_clock_seal = golden_seal_1b();
        max_clock_seal.iat = u64::MAX - 1;
        max_clock_seal.exp = u64::MAX;
        let max_payload = signing_payload(&max_clock_seal).expect("payload");
        max_clock_seal.sig = alloc::format!(
            "ed25519:base64url:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                alice.sign(&max_payload).to_bytes()
            )
        );
        verify_intent_seal(
            &max_clock_seal,
            &resolver,
            &VerifyOptions {
                now_unix_sec: Some(u64::MAX),
                max_clock_skew_sec: u64::MAX,
                expected_relying_party_origin: None,
            },
        )
        .expect("u64::MAX timestamp and skew verify without overflow");

        // iat = 0 with huge skew never underflows!
        let mut zero_iat_seal = golden_seal_1b();
        zero_iat_seal.iat = 0;
        zero_iat_seal.exp = 1;
        let zero_payload = signing_payload(&zero_iat_seal).expect("payload");
        zero_iat_seal.sig = alloc::format!(
            "ed25519:base64url:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                alice.sign(&zero_payload).to_bytes()
            )
        );
        verify_intent_seal(
            &zero_iat_seal,
            &resolver,
            &VerifyOptions {
                now_unix_sec: Some(0),
                max_clock_skew_sec: u64::MAX,
                expected_relying_party_origin: None,
            },
        )
        .expect("iat=0 with u64::MAX skew verifies without underflow");
    }

    #[test]
    fn rejects_malleable_ed25519_sig_small_order_keys_and_non_canonical_b64() {
        // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
        const ED25519_L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];

        let alice = SigningKey::from_bytes(&[0x11; 32]);
        let mut malleable_seal = golden_seal_1b();
        let payload = signing_payload(&malleable_seal).expect("payload");
        let mut sig_bytes = alice.sign(&payload).to_bytes();

        // Add L to S (bytes 32..64, little-endian) to construct a malleable (R, S + L) signature.
        let mut carry: u16 = 0;
        for i in 0..32 {
            let sum = u16::from(sig_bytes[32 + i]) + u16::from(ED25519_L_LE[i]) + carry;
            sig_bytes[32 + i] = (sum & 0xFF) as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "S + L must fit in 256 bits since S < L < 2^253");

        malleable_seal.sig = alloc::format!(
            "ed25519:base64url:{}",
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, sig_bytes)
        );
        assert_eq!(
            verify_intent_seal(
                &malleable_seal,
                &golden_resolver(),
                &VerifyOptions::default()
            ),
            Err(IntentSealError::SignatureVerificationFailed)
        );

        // Reject all low-order Ed25519 torsion points (orders 1, 2, 4, 8).
        let small_order_pks: [[u8; 32]; 4] = [
            // Order 1: (0, 1)
            [
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
            // Order 2: (0, -1)
            [
                0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            // Order 4: (sqrt(-1), 0)
            [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
            // Order 8 torsion point
            [
                0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
                0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
                0x92, 0xac, 0x03, 0x7a,
            ],
        ];
        for pk in small_order_pks {
            let mut r = StaticKeyResolver::new();
            r.insert_signer_key(ALICE_DID, pk);
            let res = verify_intent_seal(&golden_seal_1b(), &r, &VerifyOptions::default());
            assert!(
                matches!(
                    res,
                    Err(IntentSealError::SignatureVerificationFailed
                        | IntentSealError::InvalidPublicKey)
                ),
                "small-order pubkey must be rejected: got {res:?}"
            );
        }

        // Non-canonical base64url trailing bits on 64-byte signature (86th char has 4 low bits).
        let mut non_canon_sig = golden_seal_1b();
        let mut chars: Vec<char> = non_canon_sig.sig.chars().collect();
        // Flip lowest bit of 86th base64url char ('w' -> 'x' sets non-zero trailing bit).
        *chars.last_mut().expect("non-empty") = 'x';
        non_canon_sig.sig = chars.into_iter().collect();
        assert!(matches!(
            verify_intent_seal(
                &non_canon_sig,
                &golden_resolver(),
                &VerifyOptions::default()
            ),
            Err(IntentSealError::InvalidSignatureFormat(_))
        ));

        // Unknown signer key & unknown FROST group key rejected cleanly.
        let empty_resolver = StaticKeyResolver::new();
        assert_eq!(
            verify_intent_seal(
                &golden_seal_1b(),
                &empty_resolver,
                &VerifyOptions::default()
            ),
            Err(IntentSealError::UnknownSignerKey(ALICE_DID.to_string()))
        );
        assert_eq!(
            verify_intent_seal(
                &golden_seal_1a(),
                &empty_resolver,
                &VerifyOptions::default()
            ),
            Err(IntentSealError::UnknownFrostGroupKey)
        );
    }

    #[cfg(feature = "signing")]
    #[test]
    fn signing_helpers_reject_scheme_mismatch_and_invalid_bounds() {
        let alice = SigningKey::from_bytes(&[0x11; 32]);
        let mut seal_frost = golden_seal_1a();
        assert!(matches!(
            sign_ed25519_single(&mut seal_frost, &alice),
            Err(IntentSealError::SigningFailed(_))
        ));
        assert!(matches!(
            sign_ed25519_multisig(&mut seal_frost, &[&alice, &alice]),
            Err(IntentSealError::SigningFailed(_))
        ));

        let mut seal_ms = golden_seal_1c();
        assert!(matches!(
            sign_ed25519_multisig(&mut seal_ms, &[&alice]),
            Err(IntentSealError::SignatureCountMismatch {
                expected: 2,
                actual: 1
            })
        ));

        let mut rng = ChaCha20Rng::from_seed([0x88; 32]);
        assert!(matches!(
            frost_generate_dealer_keys(3, 1, &mut rng),
            Err(IntentSealError::SigningFailed(_))
        ));
        let frost_keys = frost_generate_dealer_keys(3, 2, &mut rng).expect("keygen");
        let one_pkg: Vec<_> = frost_keys.key_packages.values().take(1).collect();
        assert!(matches!(
            sign_frost_ed25519(
                &mut seal_frost,
                &one_pkg,
                &frost_keys.public_key_package,
                &mut rng
            ),
            Err(IntentSealError::InvalidQuorumBounds {
                threshold_m: 2,
                signer_count: 1,
                ..
            })
        ));
        let mut seal_single = golden_seal_1b();
        let two_pkgs: Vec<_> = frost_keys.key_packages.values().take(2).collect();
        assert!(matches!(
            sign_frost_ed25519(
                &mut seal_single,
                &two_pkgs,
                &frost_keys.public_key_package,
                &mut rng
            ),
            Err(IntentSealError::SigningFailed(_))
        ));
    }

    #[test]
    fn no_std_simd_blake3_golden_vectors() {
        // Official BLAKE3 test vectors (empty, 1 KiB, 4 KiB, 64 KiB, 256 KiB patterned input)
        // verified under `#![no_std]` with native SIMD enabled (non-pure build).
        assert_eq!(
            hex::encode(blake3::hash(b"").as_bytes()),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        let pattern_len = |len: usize| -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() };
        assert_eq!(
            hex::encode(blake3::hash(&pattern_len(1024)).as_bytes()),
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
        );
        assert_eq!(
            hex::encode(blake3::hash(&pattern_len(3072)).as_bytes()),
            "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"
        );
        assert_eq!(
            hex::encode(blake3::hash(&pattern_len(4096)).as_bytes()),
            "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"
        );
        // Streaming vs one-shot parity on 256 KiB (crosses AVX2/NEON multi-chunk tree boundary).
        let big = pattern_len(256 * 1024);
        let oneshot = blake3::hash(&big);
        let mut streaming = blake3::Hasher::new();
        for chunk in big.chunks(4093) {
            streaming.update(chunk);
        }
        assert_eq!(oneshot.as_bytes(), streaming.finalize().as_bytes());
    }
}
