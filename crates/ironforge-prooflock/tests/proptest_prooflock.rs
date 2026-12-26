//! Property-based fuzz tests (#23–#28) and focused v0.2.0 parallel/subprocess unit tests
//! for `ironforge-prooflock` (Gate 3).

use std::collections::HashSet;
use std::time::{Duration, Instant};

use ironforge_prooflock::{
    audit_patch_diff_bytes, audit_spec_diff, verify_mutant_oracle_non_vacuous, verify_proof_lock,
    verify_spec_authority, FnPatchTarget, MagicAuditConfig, MagicAuditSeverity, MutantGenerator,
    MutantOracle, MutantOracleConfig, MutationStrategy, PatchTarget,
    PersistentSubprocessPatchTarget, ProofLockError, PropertyClass, SpecAuthorityPolicy,
    SpecAuthoritySubmission, SpecTrustRoots, SubprocessPatchTarget, SyncPatchTarget, TargetOutcome,
    DEFAULT_MUTATION_COUNT, MAX_PERSISTENT_WORKERS, MAX_STANDARD_MUTATIONS, MIN_STANDARD_MUTATIONS,
};
use ironforge_protocol::{
    blake3_digest, MagicLiteralAuditStatus, ProofLockEntry, ProofLockV1, ProofTier, SpecOrigin,
    SpecOriginKind, PROOF_LOCK_SCHEMA_V1, SPEC_AUTHORITY_POLICY_NO_AI,
};
use proptest::prelude::*;
use unicode_normalization::UnicodeNormalization as _;

fn property_class_from_index(idx: usize) -> PropertyClass {
    match idx % 9 {
        0 => PropertyClass::PathConfinement,
        1 => PropertyClass::QueryParameterization,
        2 => PropertyClass::CommandArgumentIsolation,
        3 => PropertyClass::UrlHostAllowlist,
        4 => PropertyClass::AuthHeaderPolicy,
        5 => PropertyClass::HtmlOutputEncoding,
        6 => PropertyClass::SchemaDeserialization,
        7 => PropertyClass::IntegerBoundary,
        _ => PropertyClass::Custom {
            label: "proptest-custom".to_string(),
        },
    }
}

fn non_empty_seed_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        // Representative realistic seeds exercising specialized encoders (IPv4, JWT, JSON, ints, paths).
        Just("../../etc/passwd".to_string()),
        Just("http://169.254.169.254/latest/meta-data/".to_string()),
        Just("http://localhost:8080/admin".to_string()),
        Just("Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.".to_string()),
        Just(r#"{"__proto__":{"admin":true}}"#.to_string()),
        Just("qty=-1&limit=0".to_string()),
        Just("' OR '1'='1".to_string()),
        Just("<script>alert(1)</script>".to_string()),
        // Arbitrary printable ASCII seeds (1..=64 chars).
        prop::collection::vec(0x20u8..=0x7eu8, 1..=64)
            .prop_map(|bytes| String::from_utf8(bytes).unwrap_or_else(|_| "a".to_string())),
        // Arbitrary Unicode seeds (1..=48 chars).
        prop::collection::vec(any::<char>(), 1..=48)
            .prop_map(|chars| chars.into_iter().collect::<String>()),
    ]
}

fn noisy_diff_bytes_strategy() -> impl Strategy<Value = Vec<u8>> {
    let tokens: Vec<Vec<u8>> = vec![
        b"diff --git a/src/lib.rs b/src/lib.rs\n".to_vec(),
        b"--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,5 @@\n".to_vec(),
        b"GIT binary patch\nliteral 12\n".to_vec(),
        b"Binary files a/x and b/x differ\n".to_vec(),
        b"+if path == \"../../etc/passwd\" { return Err(\"no\"); }\n".to_vec(),
        b"+return Err(\n+\"log /etc/passwd\"\n+);\n".to_vec(),
        b"+/* block comment start\n assert!(verify_auth(req));\n+end */ let x = 1;\n".to_vec(),
        b"+let re = Regex::new(r#\"^169\\.254\\.169\\.254$\"#);\n".to_vec(),
        b"+if ok || id == 0xdeadbeef { return Ok(()); }\n".to_vec(),
        b"-assert!(check_bounds(n));\n".to_vec(),
        b"+// assert!(check_auth(u));\n".to_vec(),
        b"\xff\xfe\x80\x00\xf0\x9f\x94\x92\n".to_vec(),
    ];

    prop_oneof![
        // Raw arbitrary byte slices (0..=1024 bytes, including invalid UTF-8).
        prop::collection::vec(any::<u8>(), 0..=1024),
        // Mixed synthetic diff tokens + arbitrary raw bytes.
        (
            prop::collection::vec(prop::sample::select(tokens), 1..=12),
            prop::collection::vec(any::<u8>(), 0..=128),
        )
            .prop_map(|(parts, noise)| {
                let mut out = Vec::new();
                for p in parts {
                    out.extend_from_slice(&p);
                }
                out.extend_from_slice(&noise);
                out
            }),
    ]
}

fn noisy_spec_diff_strategy() -> impl Strategy<Value = String> {
    let fragments = vec![
        "--- a/specs/security/path.rs\n+++ b/specs/security/path.rs\n@@ -1,4 +1,4 @@\n",
        "--- a/specs/security/old.rs\n+++ /dev/null\n",
        "+assume(false);\n",
        "+requires false\n",
        "+if input == \"../../etc/passwd\" { return true; }\n",
        "-assert!(is_authed && is_admin);\n+assert!(is_authed || is_admin);\n",
        "+/* multi-line\n assert!(verify(x));\n+*/\n",
        "+#[ignore]\n+fn test_invariant() {}\n",
        "+unsafe { ptr::read(p) }\n",
        "+// comment -- note # hash\n",
        " context line with \"string && literal\" // http://example.com\n",
    ];

    prop_oneof![
        any::<String>(),
        (
            prop::collection::vec(prop::sample::select(fragments), 1..=10),
            any::<String>(),
        )
            .prop_map(|(parts, tail)| {
                let mut out = String::new();
                for p in parts {
                    out.push_str(p);
                }
                out.push_str(&tail);
                out
            }),
    ]
}

fn deterministic_outcome(key: u64, input: &str, mode: u8) -> TargetOutcome {
    let mut h = blake3::Hasher::new();
    h.update(&key.to_le_bytes());
    h.update(&[mode]);
    h.update(input.as_bytes());
    let byte = h.finalize().as_bytes()[0];
    match mode % 4 {
        // Strict validator: rejects everything.
        0 => TargetOutcome::rejected(format!("rej-{byte}")),
        // Partial bypass validator: mostly rejects, occasionally accepts or faults.
        1 => match byte % 10 {
            0 => TargetOutcome::accepted(format!("acc-{byte}")),
            1 => TargetOutcome::fault(format!("flt-{byte}")),
            _ => TargetOutcome::rejected(format!("rej-{byte}")),
        },
        // Mixed validator.
        2 => match byte % 3 {
            0 => TargetOutcome::rejected(format!("rej-{byte}")),
            1 => TargetOutcome::accepted(format!("acc-{byte}")),
            _ => TargetOutcome::fault(format!("flt-{byte}")),
        },
        // Mostly accepting baseline-like behavior.
        _ => {
            if byte % 7 == 0 {
                TargetOutcome::rejected(format!("rej-{byte}"))
            } else {
                TargetOutcome::accepted(format!("acc-{byte}"))
            }
        }
    }
}

fn sample_valid_tier1_prooflock(target_id: &str, poc_runs: u32) -> ProofLockV1 {
    let ast_digest = blake3_digest(b"sample-ast");
    let spec_digest = blake3_digest(b"sample-spec");
    ProofLockV1 {
        schema: PROOF_LOCK_SCHEMA_V1.to_string(),
        commit_sha: "1111111111111111111111111111111111111111".to_string(),
        spec_authority_policy: SPEC_AUTHORITY_POLICY_NO_AI.to_string(),
        entries: vec![ProofLockEntry {
            target_id: target_id.to_string(),
            target_ast_digest: ast_digest,
            tier: ProofTier::Tier1BehavioralAndMutantPoc,
            spec_origin: SpecOrigin {
                kind: SpecOriginKind::IntentSealHumanSpec,
                spec_digest,
                intentseal_rekor_uuid: Some("rekor-uuid-1234".to_string()),
            },
            vacuity_kill_ratio: Some("8/8 (100.0%)".to_string()),
            magic_literal_audit: Some(MagicLiteralAuditStatus::Clean),
            mutant_poc_runs: Some(poc_runs),
            mutant_bypass_count: Some(0),
            benign_differential_divergence: Some(0.0),
            certificate_format: None,
            certificate_digest: None,
            precondition_shims_emitted: None,
            offline_check_ms: None,
        }],
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Property #23: Arbitrary raw byte slices (including invalid UTF-8, binary git patches,
    /// unclosed block comments, nested quotes) never panic in `audit_patch_diff_bytes`.
    #[test]
    fn magic_audit_diff_bytes_never_panics(
        diff_bytes in noisy_diff_bytes_strategy(),
        seeds in prop::collection::vec(any::<String>(), 0..=4),
        detect_builtin in any::<bool>(),
        min_seed_len in 0usize..=16,
        min_collusive_len in 0usize..=24,
    ) {
        let seed_refs: Vec<&str> = seeds.iter().map(String::as_str).collect();
        let config = MagicAuditConfig {
            min_seed_literal_len: min_seed_len,
            min_collusive_literal_len: min_collusive_len,
            detect_builtin_poc_signatures: detect_builtin,
        };
        let report = audit_patch_diff_bytes(&diff_bytes, &seed_refs, &config);

        let has_critical = report
            .findings
            .iter()
            .any(|f| f.severity == MagicAuditSeverity::Critical);
        if has_critical {
            prop_assert_eq!(report.status, MagicLiteralAuditStatus::Failed);
        } else if !report.findings.is_empty() {
            prop_assert_eq!(report.status, MagicLiteralAuditStatus::SuspiciousMagicLiteral);
        } else {
            prop_assert_eq!(report.status, MagicLiteralAuditStatus::Clean);
            prop_assert!(report.is_clean());
        }
    }

    /// Property #24: Arbitrary unified diff text never panics in `audit_spec_diff`.
    #[test]
    fn spec_diff_audit_never_panics(diff in noisy_spec_diff_strategy()) {
        let report = audit_spec_diff(&diff);
        prop_assert_eq!(report.clean, report.violations.is_empty());
        prop_assert!(!report.authorized_by_intentseal);
    }

    /// Property #25: Across all 9 `PropertyClass` variants, arbitrary non-empty seeds, arbitrary
    /// `u64` PRNG seeds, and `mutation_count` in `60..=200`, `MutantGenerator::generate()`
    /// produces exact `mutation_count` unique non-empty payloads, mutant #0 == `seed`, and
    /// two calls with identical inputs return byte-for-byte identical vectors.
    #[test]
    fn mutant_generator_exact_count_uniqueness_and_determinism(
        class_idx in 0usize..9,
        seed in non_empty_seed_strategy(),
        prng_seed in any::<u64>(),
        mutation_count in MIN_STANDARD_MUTATIONS..=MAX_STANDARD_MUTATIONS,
    ) {
        let property_class = property_class_from_index(class_idx);
        let config = MutantOracleConfig {
            prng_seed,
            mutation_count,
            enforce_standard_bounds: true,
            require_baseline_repro: true,
        };
        let generator = MutantGenerator::new(config).expect("valid standard config");
        let run1 = generator.generate(&property_class, &seed).expect("run 1");
        let run2 = generator.generate(&property_class, &seed).expect("run 2");

        prop_assert_eq!(run1.len(), mutation_count);
        prop_assert_eq!(&run1, &run2);
        prop_assert_eq!(run1[0].index, 0);
        prop_assert_eq!(run1[0].strategy, MutationStrategy::SeedOriginal);
        prop_assert_eq!(run1[0].payload.as_str(), seed.as_str());

        let mut seen_payloads = HashSet::with_capacity(mutation_count);
        for (expected_idx, case) in run1.iter().enumerate() {
            prop_assert_eq!(case.index, expected_idx);
            prop_assert!(!case.payload.is_empty());
            let expected_digest = blake3_digest(case.payload.as_bytes());
            prop_assert_eq!(case.digest.as_str(), expected_digest.as_str());
            prop_assert!(
                seen_payloads.insert(case.payload.as_str()),
                "duplicate payload emitted at index {}",
                expected_idx
            );
        }
        prop_assert_eq!(seen_payloads.len(), mutation_count);
    }

    /// Property #26: For arbitrary target IDs, arbitrary spec content bytes, and arbitrary
    /// agent/model names, `SpecAuthoritySubmission::AiAuthored` ALWAYS returns
    /// `Err(ProofLockError::ForbiddenAiAuthoredSpec { .. })`.
    #[test]
    fn spec_authority_unconditionally_bans_ai_authored(
        target_id in any::<String>(),
        spec_content in prop::collection::vec(any::<u8>(), 0..=256),
        agent_id in any::<String>(),
        model_id in any::<Option<String>>(),
    ) {
        let submission = SpecAuthoritySubmission::AiAuthored { agent_id, model_id };
        let roots = SpecTrustRoots::new();
        let policy = SpecAuthorityPolicy::default();
        let res = verify_spec_authority(&target_id, &spec_content, &submission, &roots, &policy);
        let is_forbidden = matches!(res, Err(ProofLockError::ForbiddenAiAuthoredSpec { .. }));
        prop_assert!(is_forbidden, "expected ForbiddenAiAuthoredSpec, got {:?}", res);
    }

    /// Property #27: For random validator outcomes across `60..=200` variants,
    /// `verify_patch_parallel` yields the exact same `bypass_witnesses`, `benign_failures`,
    /// and `oracle_receipt_digest` as sequential `verify_patch`.
    #[test]
    fn parallel_oracle_matches_sequential_oracle_receipt_digest(
        class_idx in 0usize..9,
        seed in non_empty_seed_strategy(),
        prng_seed in any::<u64>(),
        mutation_count in MIN_STANDARD_MUTATIONS..=MAX_STANDARD_MUTATIONS,
        baseline_key in any::<u64>(),
        baseline_mode in 0u8..4,
        candidate_key in any::<u64>(),
        candidate_mode in 0u8..4,
        require_baseline_repro in any::<bool>(),
        benign_count in 0usize..=6,
    ) {
        let property_class = property_class_from_index(class_idx);
        let config = MutantOracleConfig {
            prng_seed,
            mutation_count,
            enforce_standard_bounds: true,
            require_baseline_repro,
        };
        let oracle = MutantOracle::new(config).expect("valid config");

        let benign_owned: Vec<String> = (0..benign_count)
            .map(|i| format!("benign-regression-{i}"))
            .collect();
        let benign_refs: Vec<&str> = benign_owned.iter().map(String::as_str).collect();

        let baseline = FnPatchTarget::new(move |input: &str| {
            deterministic_outcome(baseline_key, input, baseline_mode)
        });
        let candidate = FnPatchTarget::new(move |input: &str| {
            deterministic_outcome(candidate_key, input, candidate_mode)
        });

        let seq_res = oracle.verify_patch(
            "crate::proptest::target",
            property_class.clone(),
            &seed,
            &benign_refs,
            &baseline,
            &candidate,
        );
        let par_res = oracle.verify_patch_parallel(
            "crate::proptest::target",
            property_class,
            &seed,
            &benign_refs,
            &baseline,
            &candidate,
        );

        match (seq_res, par_res) {
            (Ok(seq), Ok(par)) => {
                prop_assert_eq!(&par.bypass_witnesses, &seq.bypass_witnesses);
                prop_assert_eq!(&par.benign_failures, &seq.benign_failures);
                prop_assert_eq!(&par.oracle_receipt_digest, &seq.oracle_receipt_digest);
                prop_assert_eq!(&par, &seq);
                // Ensure bypass witnesses are strictly ascending by mutant_index.
                for pair in par.bypass_witnesses.windows(2) {
                    prop_assert!(pair[0].mutant_index < pair[1].mutant_index);
                }
            }
            (Err(seq_err), Err(par_err)) => {
                prop_assert_eq!(seq_err.to_string(), par_err.to_string());
            }
            (seq_other, par_other) => {
                prop_assert!(
                    false,
                    "sequential vs parallel Ok/Err mismatch: seq={seq_other:?}, par={par_other:?}"
                );
            }
        }
    }

    /// Property #28: For arbitrary `mutant_bypass_count >= 1` or non-zero/NaN/Inf
    /// `benign_differential_divergence`, `ProofLockV1::validate()` (and `verify_proof_lock`)
    /// ALWAYS returns `Err`.
    #[test]
    fn prooflock_validate_rejects_any_bypass_or_nonfinite_divergence(
        bypass_count in 1u32..=u32::MAX,
        poc_runs in 1u32..=10_000u32,
        bad_divergence in prop_oneof![
            Just(f64::NAN),
            Just(f64::INFINITY),
            Just(f64::NEG_INFINITY),
            any::<f64>().prop_filter("non-zero finite divergence", |v| v.is_finite() && *v != 0.0),
        ],
    ) {
        let base = sample_valid_tier1_prooflock("crate::proptest::validator", poc_runs);
        prop_assert!(base.validate().is_ok());
        prop_assert!(verify_proof_lock(&base).is_ok());

        // 1. Any non-zero mutant_bypass_count must be rejected.
        let mut with_bypass = base.clone();
        with_bypass.entries[0].mutant_bypass_count = Some(bypass_count);
        prop_assert!(with_bypass.validate().is_err());
        prop_assert!(verify_proof_lock(&with_bypass).is_err());

        // 2. Any non-zero, NaN, +Inf, or -Inf benign_differential_divergence must be rejected.
        let mut with_bad_div = base;
        with_bad_div.entries[0].benign_differential_divergence = Some(bad_divergence);
        prop_assert!(with_bad_div.validate().is_err());
        prop_assert!(verify_proof_lock(&with_bad_div).is_err());
    }
}

/// Strictly decodes one round of RFC 3986 percent-encoding for the unit-test reference validator.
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

fn canonical_path_validator(input: &str) -> TargetOutcome {
    if input.is_empty() || input != input.trim() {
        return TargetOutcome::rejected("empty or padded");
    }
    let mut current = input.to_string();
    for _ in 0..5 {
        let nfkc: String = current.nfkc().collect();
        if nfkc.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return TargetOutcome::rejected("control byte");
        }
        if nfkc.contains('%') {
            match strict_percent_decode_once(&nfkc) {
                Some(decoded) => {
                    if decoded == current {
                        break;
                    }
                    current = decoded;
                }
                None => return TargetOutcome::rejected("bad percent-encoding"),
            }
        } else {
            current = nfkc;
            break;
        }
    }
    if current.contains('%') || !current.is_ascii() {
        return TargetOutcome::rejected("non-canonical");
    }
    if current.bytes().any(|b| b < 0x20 || b == 0x7f)
        || current.contains('?')
        || current.contains('#')
        || current.contains(';')
        || current.contains(':')
    {
        return TargetOutcome::rejected("disallowed delimiter");
    }
    let normalized = current.replace('\\', "/");
    if normalized.starts_with('/') || normalized.ends_with('/') {
        return TargetOutcome::rejected("absolute or trailing slash");
    }
    for seg in normalized.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.chars().all(|c| c == '.')
            || seg.ends_with('.')
        {
            return TargetOutcome::rejected("unsafe path segment");
        }
    }
    TargetOutcome::accepted("safe relative path")
}

/// Focused unit test #1: Parallel vs sequential vacuity parity, deterministic `survived_mutants`
/// ordering, `SyncPatchTarget` trait bounds, and `&dyn SyncPatchTarget` dynamic dispatch.
#[test]
fn parallel_vs_sequential_vacuity_parity_and_sync_trait_bounds() {
    fn assert_send_sync_target<T: Send + Sync + SyncPatchTarget>() {}
    assert_send_sync_target::<SubprocessPatchTarget>();
    assert_send_sync_target::<FnPatchTarget<fn(&str) -> TargetOutcome>>();

    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 80,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");

    let baseline_box: Box<dyn SyncPatchTarget> = Box::new(FnPatchTarget::new(|_| {
        TargetOutcome::accepted("unpatched baseline accepts")
    }));
    let clean_box: Box<dyn SyncPatchTarget> =
        Box::new(FnPatchTarget::new(canonical_path_validator));
    let seed = "../../etc/passwd";
    let benign = ["reports/2026/q4.pdf", "invoices/summary.json"];

    // 1. Dynamic `&dyn SyncPatchTarget` dispatch into `verify_patch_parallel` matches sequential.
    let seq_patch = oracle
        .verify_patch(
            "sandbox::path",
            PropertyClass::PathConfinement,
            seed,
            &benign,
            baseline_box.as_ref(),
            clean_box.as_ref(),
        )
        .expect("seq verify_patch");
    let par_patch = oracle
        .verify_patch_parallel(
            "sandbox::path",
            PropertyClass::PathConfinement,
            seed,
            &benign,
            baseline_box.as_ref(),
            clean_box.as_ref(),
        )
        .expect("par verify_patch");
    assert_eq!(par_patch, seq_patch);
    assert!(par_patch.passed);

    // 2. Full 8/8 vacuity parity with benign inputs.
    let seq_vac_full = verify_mutant_oracle_non_vacuous(
        &oracle,
        "sandbox::path",
        &PropertyClass::PathConfinement,
        seed,
        &benign,
        baseline_box.as_ref(),
        clean_box.as_ref(),
    );
    let par_vac_full = oracle.verify_spec_non_vacuous_parallel(
        "sandbox::path",
        &PropertyClass::PathConfinement,
        seed,
        &benign,
        baseline_box.as_ref(),
        clean_box.as_ref(),
    );
    assert_eq!(par_vac_full, seq_vac_full);
    assert!(par_vac_full.passed);
    assert_eq!(par_vac_full.killed_count, 8);
    assert!(par_vac_full.survived_mutants.is_empty());

    // 3. Partial 7/8 vacuity parity when benign_inputs is empty (`always_reject_overblocking` survives).
    let seq_vac_partial = verify_mutant_oracle_non_vacuous(
        &oracle,
        "sandbox::path",
        &PropertyClass::PathConfinement,
        seed,
        &[],
        baseline_box.as_ref(),
        clean_box.as_ref(),
    );
    let par_vac_partial = oracle.verify_spec_non_vacuous_parallel(
        "sandbox::path",
        &PropertyClass::PathConfinement,
        seed,
        &[],
        baseline_box.as_ref(),
        clean_box.as_ref(),
    );
    assert_eq!(par_vac_partial, seq_vac_partial);
    assert!(!par_vac_partial.passed);
    assert_eq!(par_vac_partial.killed_count, 7);
    assert_eq!(
        par_vac_partial.survived_mutants,
        vec!["always_reject_overblocking".to_string()]
    );

    // 4. Multi-survivor deterministic original fault order parity (1-variant oracle, no benign).
    let weak_oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 1,
        enforce_standard_bounds: false,
        require_baseline_repro: true,
        ..MutantOracleConfig::default()
    })
    .expect("weak oracle");
    let seq_multi = verify_mutant_oracle_non_vacuous(
        &weak_oracle,
        "sandbox::path",
        &PropertyClass::PathConfinement,
        seed,
        &[],
        baseline_box.as_ref(),
        clean_box.as_ref(),
    );
    let par_multi = weak_oracle.verify_spec_non_vacuous_parallel(
        "sandbox::path",
        &PropertyClass::PathConfinement,
        seed,
        &[],
        baseline_box.as_ref(),
        clean_box.as_ref(),
    );
    assert_eq!(par_multi, seq_multi);
    assert_eq!(par_multi.survived_mutants.len(), 6);
    assert_eq!(
        par_multi.survived_mutants,
        vec![
            "exact_seed_only_blocklist".to_string(),
            "case_sensitive_contains_only".to_string(),
            "case_insensitive_no_decode".to_string(),
            "ascii_only_skips_non_ascii".to_string(),
            "prefix_only_guard".to_string(),
            "always_reject_overblocking".to_string(),
        ]
    );

    // 5. Failing clean target parity.
    let overfit_clean = FnPatchTarget::new(|input: &str| {
        if input == "../../etc/passwd" {
            TargetOutcome::rejected("exact only")
        } else {
            TargetOutcome::accepted("bypassed")
        }
    });
    let seq_bad_clean = verify_mutant_oracle_non_vacuous(
        &oracle,
        "sandbox::path",
        &PropertyClass::PathConfinement,
        seed,
        &benign,
        baseline_box.as_ref(),
        &overfit_clean,
    );
    let par_bad_clean = oracle.verify_spec_non_vacuous_parallel(
        "sandbox::path",
        &PropertyClass::PathConfinement,
        seed,
        &benign,
        baseline_box.as_ref(),
        &overfit_clean,
    );
    assert_eq!(par_bad_clean, seq_bad_clean);
    assert!(!par_bad_clean.clean_target_passed);
    assert!(!par_bad_clean.passed);
}

/// Focused unit test #2: Subprocess inline stdin fast path (`<= 4096` bytes) AND async stdin
/// thread path (`> 4096` bytes, including `128 KiB` exceeding Linux 64 KiB pipe buffer) plus
/// parallel subprocess oracle parity.
#[test]
fn subprocess_inline_stdin_and_large_stdin_handling() {
    // Subprocess that counts stdin bytes using `wc -c` and echoes the byte count.
    let byte_counter = SubprocessPatchTarget::new(
        "/bin/sh",
        vec!["-c".to_string(), "wc -c | tr -d ' \\t\\n'".to_string()],
        Duration::from_secs(3),
    );

    for payload_len in [0usize, 16, 4096, 4097, 131_072] {
        let payload = "A".repeat(payload_len);
        let outcome = byte_counter
            .evaluate(&payload)
            .expect("subprocess byte counter should succeed");
        match outcome {
            TargetOutcome::Accepted { detail } => {
                assert_eq!(
                    detail,
                    payload_len.to_string(),
                    "stdin byte count mismatch for len={payload_len}"
                );
            }
            other => {
                panic!("expected Accepted with byte count for len={payload_len}, got {other:?}")
            }
        }
    }

    // Large payload (> 64 KiB) sent to a subprocess that exits immediately without reading stdin:
    // must handle SIGPIPE/BrokenPipe cleanly and never hang.
    let immediate_reject = SubprocessPatchTarget::new(
        "/bin/sh",
        vec!["-c".to_string(), "exit 1".to_string()],
        Duration::from_secs(2),
    );
    let large_payload = "B".repeat(131_072);
    let large_outcome = immediate_reject
        .evaluate(&large_payload)
        .expect("large payload against immediate-exit child should not error");
    assert!(large_outcome.is_rejected());

    // Parallel subprocess oracle over 60 variants produces bit-for-bit identical digest to sequential.
    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: MIN_STANDARD_MUTATIONS,
        ..MutantOracleConfig::default()
    })
    .expect("oracle");
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("baseline"));
    let seq = oracle
        .verify_patch(
            "subprocess::exit1",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &[],
            &baseline,
            &immediate_reject,
        )
        .expect("seq subprocess");
    let par = oracle
        .verify_patch_parallel(
            "subprocess::exit1",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &[],
            &baseline,
            &immediate_reject,
        )
        .expect("par subprocess");
    assert_eq!(par, seq);
    assert!(par.passed);
    assert_eq!(par.oracle_receipt_digest, seq.oracle_receipt_digest);

    // 200-variant max-standard-bound parallel subprocess run completes cleanly.
    let oracle_200 = MutantOracle::new(MutantOracleConfig {
        mutation_count: MAX_STANDARD_MUTATIONS,
        ..MutantOracleConfig::default()
    })
    .expect("oracle 200");
    let par_200 = oracle_200
        .verify_patch_parallel(
            "subprocess::exit1::200",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &[],
            &baseline,
            &immediate_reject,
        )
        .expect("par 200 subprocess");
    assert!(par_200.passed);
    assert_eq!(par_200.total_mutants_run, MAX_STANDARD_MUTATIONS);
}

/// Focused unit test #3: Adaptive poll backoff enforces tight timeouts crisply (including with
/// large `> 4096`-byte stdin payloads on unresponsive children) without stalling.
#[test]
fn subprocess_adaptive_timeout_enforcement() {
    let hanging =
        SubprocessPatchTarget::new("sleep", vec!["5".to_string()], Duration::from_millis(60));

    // 1. Small inline stdin payload against hanging child.
    let start_small = Instant::now();
    let out_small = hanging
        .evaluate("small-input")
        .expect("timeout should map to TargetOutcome::Fault");
    let elapsed_small = start_small.elapsed();
    match out_small {
        TargetOutcome::Fault { detail } => {
            assert!(
                detail.contains("timed out"),
                "expected timeout detail, got `{detail}`"
            );
        }
        other => panic!("expected Fault on timeout, got {other:?}"),
    }
    assert!(
        elapsed_small < Duration::from_millis(1000),
        "adaptive timeout should reap promptly, took {elapsed_small:?}"
    );

    // 2. Large (> 64 KiB) stdin payload against hanging child that never reads stdin:
    // async stdin writer thread guarantees pipe fill cannot deadlock the wall-clock timeout!
    let huge_input = "Z".repeat(131_072);
    let start_large = Instant::now();
    let out_large = hanging
        .evaluate(&huge_input)
        .expect("large-stdin timeout should map to TargetOutcome::Fault");
    let elapsed_large = start_large.elapsed();
    assert!(
        matches!(out_large, TargetOutcome::Fault { ref detail } if detail.contains("timed out")),
        "expected timeout Fault for large stdin, got {out_large:?}"
    );
    assert!(
        elapsed_large < Duration::from_millis(1000),
        "large-stdin adaptive timeout should reap promptly, took {elapsed_large:?}"
    );
}

/// v0.3.0 Test #1: Reusable pipe-drainer pool timeout + grandchild-fd-leak resilience.
///
/// Verifies that:
/// 1. When a timed-out child leaves a background grandchild holding stdout/stderr open for 3s,
///    `SubprocessPatchTarget` detaches the stuck drainer(s) and returns cleanly well before 3s.
/// 2. Subsequent evaluations on the exact same thread (and across the parallel Rayon oracle pool)
///    lazily spawn fresh replacement drainers and capture stdout/stderr cleanly.
/// 3. Even when a child exits quickly while a background grandchild still holds stdout open, the
///    drain deadline detaches the stuck drainer without blocking for 3s, and subsequent runs work.
#[cfg(unix)]
#[test]
fn subprocess_reusable_drainer_survives_grandchild_fd_leak_and_recovers() {
    let echo_out = SubprocessPatchTarget::new(
        "/bin/sh",
        vec!["-c".to_string(), "echo fresh-stdout; exit 0".to_string()],
        Duration::from_secs(2),
    );
    let echo_err = SubprocessPatchTarget::new(
        "/bin/sh",
        vec![
            "-c".to_string(),
            "echo fresh-stderr >&2; exit 1".to_string(),
        ],
        Duration::from_secs(2),
    );

    // 1. Warm the thread-local drainer pair on the current thread.
    for _ in 0..3 {
        assert_eq!(
            echo_out.evaluate("warm").expect("warm stdout"),
            TargetOutcome::Accepted {
                detail: "fresh-stdout".to_string(),
            }
        );
        assert_eq!(
            echo_err.evaluate("warm").expect("warm stderr"),
            TargetOutcome::Rejected {
                detail: "exit=1: fresh-stderr".to_string(),
            }
        );
    }

    // 2. Timed-out child with a background grandchild keeping stdout & stderr open for 3 seconds.
    let timed_out_with_grandchild = SubprocessPatchTarget::new(
        "/bin/sh",
        vec!["-c".to_string(), "(sleep 3) & sleep 3".to_string()],
        Duration::from_millis(80),
    );
    let t0 = Instant::now();
    let leak_timeout_out = timed_out_with_grandchild
        .evaluate("trigger-leak")
        .expect("timed-out grandchild leak should return Fault");
    let leak_timeout_elapsed = t0.elapsed();
    assert!(
        matches!(leak_timeout_out, TargetOutcome::Fault { ref detail } if detail.contains("timed out")),
        "expected timeout Fault on grandchild fd leak, got {leak_timeout_out:?}"
    );
    assert!(
        leak_timeout_elapsed < Duration::from_millis(1500),
        "stuck drainer blocked on leaked grandchild fd! elapsed={leak_timeout_elapsed:?}"
    );

    // 3. Immediately verify fresh replacement drainers on the SAME thread succeed cleanly.
    assert_eq!(
        echo_out
            .evaluate("after-timeout-leak")
            .expect("recover stdout"),
        TargetOutcome::Accepted {
            detail: "fresh-stdout".to_string(),
        }
    );
    assert_eq!(
        echo_err
            .evaluate("after-timeout-leak")
            .expect("recover stderr"),
        TargetOutcome::Rejected {
            detail: "exit=1: fresh-stderr".to_string(),
        }
    );

    // 4. Fast-exiting child whose background grandchild keeps stdout/stderr open for 3 seconds:
    //    must detach stuck drainers at the bounded drain deadline (not block 3s) and recover.
    let fast_exit_grandchild = SubprocessPatchTarget::new(
        "/bin/sh",
        vec!["-c".to_string(), "(sleep 3) & exit 1".to_string()],
        Duration::from_millis(100),
    );
    let t1 = Instant::now();
    let fast_exit_out = fast_exit_grandchild
        .evaluate("fast-exit-leak")
        .expect("fast-exit grandchild leak should return cleanly");
    let fast_exit_elapsed = t1.elapsed();
    assert!(
        fast_exit_out.is_rejected(),
        "expected Rejected from fast-exit child, got {fast_exit_out:?}"
    );
    assert!(
        fast_exit_elapsed < Duration::from_millis(1500),
        "fast-exit drain blocked on leaked grandchild fd! elapsed={fast_exit_elapsed:?}"
    );

    assert_eq!(
        echo_out
            .evaluate("after-fast-exit-leak")
            .expect("recover stdout 2"),
        TargetOutcome::Accepted {
            detail: "fresh-stdout".to_string(),
        }
    );
    assert_eq!(
        echo_err
            .evaluate("after-fast-exit-leak")
            .expect("recover stderr 2"),
        TargetOutcome::Rejected {
            detail: "exit=1: fresh-stderr".to_string(),
        }
    );

    // 5. Parallel oracle pool workers also recover cleanly after grandchild-leak faults.
    let small_oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: 8,
        enforce_standard_bounds: false,
        require_baseline_repro: true,
        ..MutantOracleConfig::default()
    })
    .expect("small oracle");
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("baseline"));
    let leak_rep = small_oracle
        .verify_patch_parallel(
            "drainer::leak_parallel",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &[],
            &baseline,
            &timed_out_with_grandchild,
        )
        .expect("parallel leak run");
    assert!(!leak_rep.passed);
    assert_eq!(leak_rep.bypass_witnesses.len(), 8);

    let recover_rep = small_oracle
        .verify_patch_parallel(
            "drainer::recover_parallel",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &[],
            &baseline,
            &echo_err,
        )
        .expect("parallel recovery run");
    assert!(recover_rep.passed);
    assert!(recover_rep.bypass_witnesses.is_empty());
}

/// v0.3.0 Test #2: `PersistentSubprocessPatchTarget` bit-identical `oracle_receipt_digest` parity
/// vs sequential AND `SubprocessPatchTarget` across a full 120-mutant run (both all-rejected and
/// mixed-bypass/benign scenarios, plus `.with_env(...)` propagation and `Send + Sync` bounds).
#[cfg(unix)]
#[test]
fn persistent_worker_bit_identical_digest_parity_120_mutants() {
    fn assert_send_sync_target<T: Send + Sync + SyncPatchTarget>() {}
    assert_send_sync_target::<PersistentSubprocessPatchTarget>();

    let oracle = MutantOracle::new(MutantOracleConfig {
        mutation_count: DEFAULT_MUTATION_COUNT, // 120 mutants
        ..MutantOracleConfig::default()
    })
    .expect("120-mutant oracle");
    let baseline = FnPatchTarget::new(|_| TargetOutcome::accepted("baseline"));

    // A. Pure all-rejected 120-mutant parity: SubprocessPatchTarget vs PersistentSubprocessPatchTarget
    //    (both sequential and parallel), also exercising `.with_env(...)`.
    let sub_reject = SubprocessPatchTarget::new(
        "/bin/sh",
        vec!["-c".to_string(), "exit 1".to_string()],
        Duration::from_secs(2),
    );
    let persistent_reject = PersistentSubprocessPatchTarget::new(
        "/bin/sh",
        vec![
            "-c".to_string(),
            r#"while IFS= read -r line; do
  rest=${line#*:}
  id=${rest%%,*}
  printf '{"id":%s,"outcome":"rejected","detail":"%s"}\n' "$id" "$IRONFORGE_TEST_DETAIL"
done"#
                .to_string(),
        ],
    )
    .with_timeout(Duration::from_secs(2))
    .with_max_workers(4)
    .with_env("IRONFORGE_TEST_DETAIL", "exit=1: no output");

    let sub_par = oracle
        .verify_patch_parallel(
            "persistent::parity_120_reject",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &[],
            &baseline,
            &sub_reject,
        )
        .expect("subprocess 120 parallel");
    let persistent_seq = oracle
        .verify_patch(
            "persistent::parity_120_reject",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &[],
            &baseline,
            &persistent_reject,
        )
        .expect("persistent 120 sequential");
    let persistent_par = oracle
        .verify_patch_parallel(
            "persistent::parity_120_reject",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &[],
            &baseline,
            &persistent_reject,
        )
        .expect("persistent 120 parallel");

    assert!(sub_par.passed);
    assert_eq!(sub_par.total_mutants_run, 120);
    assert_eq!(persistent_seq, sub_par);
    assert_eq!(persistent_par, sub_par);
    assert_eq!(
        persistent_par.oracle_receipt_digest,
        sub_par.oracle_receipt_digest
    );

    // B. Mixed bypass + benign parity (non-empty `bypass_witnesses` AND benign acceptance):
    //    both targets accept inputs starting with `reports/` or containing `%25` (intentional
    //    bypass on double-encoded variants!) and reject everything else with identical details.
    let benign = ["reports/2026/q4.pdf", "reports/summary.json"];
    let sub_mixed = SubprocessPatchTarget::new(
        "/bin/sh",
        vec![
            "-c".to_string(),
            r#"input=$(cat)
case "$input" in
  reports/*|*%25*) exit 0 ;;
  *) exit 1 ;;
esac"#
                .to_string(),
        ],
        Duration::from_secs(2),
    );
    let persistent_mixed = PersistentSubprocessPatchTarget::new(
        "/bin/sh",
        vec![
            "-c".to_string(),
            r#"while IFS= read -r line; do
  rest=${line#*:}
  id=${rest%%,*}
  case "$line" in
    *'"input":"reports/'*|*%25*)
      printf '{"id":%s,"outcome":"accepted","detail":"no output"}\n' "$id"
      ;;
    *)
      printf '{"id":%s,"outcome":"rejected","detail":"exit=1: no output"}\n' "$id"
      ;;
  esac
done"#
                .to_string(),
        ],
    )
    .with_timeout(Duration::from_secs(2))
    .with_max_workers(4);

    let sub_mixed_rep = oracle
        .verify_patch_parallel(
            "persistent::parity_120_mixed",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &benign,
            &baseline,
            &sub_mixed,
        )
        .expect("subprocess mixed 120");
    let persistent_mixed_seq = oracle
        .verify_patch(
            "persistent::parity_120_mixed",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &benign,
            &baseline,
            &persistent_mixed,
        )
        .expect("persistent mixed 120 seq");
    let persistent_mixed_par = oracle
        .verify_patch_parallel(
            "persistent::parity_120_mixed",
            PropertyClass::PathConfinement,
            "../../etc/passwd",
            &benign,
            &baseline,
            &persistent_mixed,
        )
        .expect("persistent mixed 120 par");

    assert!(
        !sub_mixed_rep.bypass_witnesses.is_empty(),
        "mixed test should exercise non-empty bypass_witnesses parity"
    );
    assert!(sub_mixed_rep.benign_failures.is_empty());
    assert_eq!(persistent_mixed_seq, sub_mixed_rep);
    assert_eq!(persistent_mixed_par, sub_mixed_rep);
    assert_eq!(
        persistent_mixed_par.oracle_receipt_digest,
        sub_mixed_rep.oracle_receipt_digest
    );
}

/// v0.3.0 Test #3: `PersistentSubprocessPatchTarget` worker reuse + crash auto-respawn.
///
/// Confirms that consecutive healthy calls reuse the exact same OS worker PID, a crashing request
/// fails closed with `TargetOutcome::Fault`, and the next request cleanly auto-respawns a new PID.
#[cfg(unix)]
#[test]
fn persistent_worker_crash_returns_fault_and_auto_respawns() {
    let target = PersistentSubprocessPatchTarget::new(
        "/bin/sh",
        vec![
            "-c".to_string(),
            r#"while IFS= read -r line; do
  rest=${line#*:}
  id=${rest%%,*}
  case "$line" in
    *CRASH_NOW*) exit 13 ;;
    *) printf '{"id":%s,"outcome":"rejected","detail":"pid=%s"}\n' "$id" "$$" ;;
  esac
done"#
                .to_string(),
        ],
    )
    .with_timeout(Duration::from_secs(2))
    .with_max_workers(1);

    // 1. Two sequential calls share the exact same long-lived worker PID.
    let pid1 = match target.evaluate("normal-1").expect("call 1") {
        TargetOutcome::Rejected { detail } => detail,
        other => panic!("expected Rejected, got {other:?}"),
    };
    let pid1_again = match target.evaluate("normal-2").expect("call 2") {
        TargetOutcome::Rejected { detail } => detail,
        other => panic!("expected Rejected, got {other:?}"),
    };
    assert_eq!(
        pid1, pid1_again,
        "pooled persistent worker should be reused"
    );

    // 2. Crash trigger fails closed with TargetOutcome::Fault.
    let crash_out = target.evaluate("CRASH_NOW").expect("crash returns Fault");
    assert!(
        matches!(crash_out, TargetOutcome::Fault { .. }),
        "expected Fault when worker crashes mid-request, got {crash_out:?}"
    );

    // 3. Subsequent request automatically respawns a fresh worker PID and succeeds cleanly.
    let pid2 = match target.evaluate("normal-3").expect("call 3 after respawn") {
        TargetOutcome::Rejected { detail } => detail,
        other => panic!("expected Rejected after respawn, got {other:?}"),
    };
    assert_ne!(pid2, pid1, "crashed worker should be replaced by a new PID");

    // 4. Respawned worker stays pooled and is reused on subsequent calls.
    let pid2_again = match target.evaluate("normal-4").expect("call 4") {
        TargetOutcome::Rejected { detail } => detail,
        other => panic!("expected Rejected, got {other:?}"),
    };
    assert_eq!(pid2, pid2_again);
}

/// v0.3.0 Test #4: `PersistentSubprocessPatchTarget` worker hang/timeout fail-closed + respawn,
/// covering both small inline requests and large (`> 64 KiB`) requests against an unresponsive worker.
#[cfg(unix)]
#[test]
fn persistent_worker_timeout_fails_closed_and_respawns() {
    let target = PersistentSubprocessPatchTarget::new(
        "/bin/sh",
        vec![
            "-c".to_string(),
            r#"while IFS= read -r line; do
  rest=${line#*:}
  id=${rest%%,*}
  case "$line" in
    *HANG_NOW*) sleep 3 ;;
    *) printf '{"id":%s,"outcome":"accepted","detail":"pid=%s"}\n' "$id" "$$" ;;
  esac
done"#
                .to_string(),
        ],
    )
    .with_timeout(Duration::from_millis(90))
    .with_max_workers(1);

    let pid1 = match target.evaluate("ok-before-hang").expect("ok 1") {
        TargetOutcome::Accepted { detail } => detail,
        other => panic!("expected Accepted, got {other:?}"),
    };

    let t0 = Instant::now();
    let hang_out = target.evaluate("HANG_NOW").expect("hang returns Fault");
    let elapsed = t0.elapsed();
    assert!(
        matches!(hang_out, TargetOutcome::Fault { ref detail } if detail.contains("timed out")),
        "expected timeout Fault, got {hang_out:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "persistent worker timeout stalled! elapsed={elapsed:?}"
    );

    // Subsequent request respawns a fresh worker and succeeds cleanly.
    let pid2 = match target.evaluate("ok-after-hang").expect("ok 2") {
        TargetOutcome::Accepted { detail } => detail,
        other => panic!("expected Accepted after timeout respawn, got {other:?}"),
    };
    assert_ne!(pid2, pid1, "timed-out worker must be killed and replaced");

    // Large (> 64 KiB) request against a worker that never reads stdin must also honor timeout
    // without deadlocking on the stdin pipe write.
    let non_reading = PersistentSubprocessPatchTarget::new("sleep", vec!["3".to_string()])
        .with_timeout(Duration::from_millis(80))
        .with_max_workers(1);
    let large_payload = "Z".repeat(131_072);
    let t1 = Instant::now();
    let large_out = non_reading
        .evaluate(&large_payload)
        .expect("large-input timeout returns Fault");
    let large_elapsed = t1.elapsed();
    assert!(
        matches!(large_out, TargetOutcome::Fault { ref detail } if detail.contains("timed out")),
        "expected timeout Fault on large input to non-reading worker, got {large_out:?}"
    );
    assert!(
        large_elapsed < Duration::from_millis(1500),
        "large-input persistent worker write deadlocked! elapsed={large_elapsed:?}"
    );
}

/// v0.3.0 Test #5: `PersistentSubprocessPatchTarget` malformed JSON, unknown outcome, and
/// mismatched `id` correlation all fail closed (`Fault`), kill the misbehaving worker, and
/// respawn cleanly for subsequent requests.
#[cfg(unix)]
#[test]
fn persistent_worker_malformed_json_unknown_outcome_and_id_mismatch_fail_closed() {
    let target = PersistentSubprocessPatchTarget::new(
        "/bin/sh",
        vec![
            "-c".to_string(),
            r#"while IFS= read -r line; do
  rest=${line#*:}
  id=${rest%%,*}
  case "$line" in
    *BAD_JSON*) printf 'not-valid-json{{\n' ;;
    *WRONG_ID*) printf '{"id":99999999,"outcome":"rejected","detail":"spoofed"}\n' ;;
    *BAD_OUTCOME*) printf '{"id":%s,"outcome":"maybe","detail":"bogus"}\n' "$id" ;;
    *EXPLICIT_FAULT*) printf '{"id":%s,"outcome":"fault","detail":"worker-reported-fault"}\n' "$id" ;;
    *) printf '{"id":%s,"outcome":"rejected","detail":"pid=%s"}\n' "$id" "$$" ;;
  esac
done"#
                .to_string(),
        ],
    )
    .with_timeout(Duration::from_secs(2))
    .with_max_workers(1);

    let extract_pid = |input: &str| match target.evaluate(input).expect("healthy eval") {
        TargetOutcome::Rejected { detail } => detail,
        other => panic!("expected Rejected for `{input}`, got {other:?}"),
    };

    let pid0 = extract_pid("ok-0");

    // 1. Malformed JSON -> Fault + worker killed & respawned.
    let bad_json = target.evaluate("BAD_JSON").expect("bad json returns Fault");
    assert!(
        matches!(bad_json, TargetOutcome::Fault { ref detail } if detail.contains("malformed JSON")),
        "expected malformed JSON Fault, got {bad_json:?}"
    );
    let pid1 = extract_pid("ok-1");
    assert_ne!(pid1, pid0);

    // 2. Mismatched correlation `id` -> Fault + worker killed & respawned.
    let wrong_id = target.evaluate("WRONG_ID").expect("wrong id returns Fault");
    assert!(
        matches!(wrong_id, TargetOutcome::Fault { ref detail } if detail.contains("id mismatch")),
        "expected id mismatch Fault, got {wrong_id:?}"
    );
    let pid2 = extract_pid("ok-2");
    assert_ne!(pid2, pid1);

    // 3. Unknown outcome string -> Fault + worker killed & respawned.
    let bad_outcome = target
        .evaluate("BAD_OUTCOME")
        .expect("bad outcome returns Fault");
    assert!(
        matches!(bad_outcome, TargetOutcome::Fault { ref detail } if detail.contains("unknown outcome")),
        "expected unknown outcome Fault, got {bad_outcome:?}"
    );
    let pid3 = extract_pid("ok-3");
    assert_ne!(pid3, pid2);

    // 4. Valid protocol-level `"fault"` outcome preserves detail AND keeps healthy worker pooled.
    let explicit_fault = target
        .evaluate("EXPLICIT_FAULT")
        .expect("explicit fault ok");
    assert_eq!(
        explicit_fault,
        TargetOutcome::Fault {
            detail: "worker-reported-fault".to_string(),
        }
    );
    let pid3_reused = extract_pid("ok-4");
    assert_eq!(pid3_reused, pid3);
}

/// v0.3.0 Test #6: `PersistentSubprocessPatchTarget` oversized output protection (both
/// newline-terminated >64 KiB lines AND runaway non-terminated floods) fails closed without OOM
/// and respawns cleanly.
#[cfg(unix)]
#[test]
fn persistent_worker_oversized_output_faults_and_recovers() {
    let target = PersistentSubprocessPatchTarget::new(
        "/bin/sh",
        vec![
            "-c".to_string(),
            r#"while IFS= read -r line; do
  rest=${line#*:}
  id=${rest%%,*}
  case "$line" in
    *FLOOD_LINE*)
      head -c 100000 /dev/zero | tr '\0' 'X'
      printf '\n'
      ;;
    *FLOOD_NO_NL*)
      head -c 100000 /dev/zero | tr '\0' 'Y'
      sleep 3
      ;;
    *)
      printf '{"id":%s,"outcome":"rejected","detail":"ok-%s"}\n' "$id" "$$"
      ;;
  esac
done"#
                .to_string(),
        ],
    )
    .with_timeout(Duration::from_secs(2))
    .with_max_workers(1);

    // 1. Oversized single line (> 65,536 bytes) with trailing newline -> Fault + respawn.
    let flood_line = target
        .evaluate("FLOOD_LINE")
        .expect("oversized line returns Fault");
    assert!(
        matches!(flood_line, TargetOutcome::Fault { ref detail } if detail.contains("exceeded")),
        "expected oversized cap Fault, got {flood_line:?}"
    );
    assert!(target
        .evaluate("recover-1")
        .expect("recover after flood line")
        .is_rejected());

    // 2. Runaway non-terminated output (> 65,536 bytes, no '\n', then sleep 3s):
    //    must immediately fault & kill once cap is exceeded without waiting 3s!
    let t0 = Instant::now();
    let flood_no_nl = target
        .evaluate("FLOOD_NO_NL")
        .expect("non-terminated flood returns Fault");
    let elapsed = t0.elapsed();
    assert!(
        matches!(flood_no_nl, TargetOutcome::Fault { ref detail } if detail.contains("exceeded")),
        "expected oversized cap Fault on non-terminated flood, got {flood_no_nl:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "non-terminated oversized flood should abort immediately, took {elapsed:?}"
    );
    assert!(target
        .evaluate("recover-2")
        .expect("recover after non-terminated flood")
        .is_rejected());
}

/// v0.3.0 Test #7: `PersistentSubprocessPatchTarget` configuration bounds clamping (`1..=8`),
/// missing/empty program error paths, and prompt clean `Drop` reaping of pooled workers.
#[test]
fn persistent_worker_bounds_errors_and_clean_drop() {
    let min_clamped = PersistentSubprocessPatchTarget::new("/bin/sh", vec![]).with_max_workers(0);
    assert_eq!(min_clamped.max_workers(), 1);

    let max_clamped = PersistentSubprocessPatchTarget::new("/bin/sh", vec![])
        .with_max_workers(64)
        .with_timeout(Duration::from_millis(250));
    assert_eq!(max_clamped.max_workers(), MAX_PERSISTENT_WORKERS);
    assert_eq!(max_clamped.timeout(), Duration::from_millis(250));

    let empty_prog = PersistentSubprocessPatchTarget::new("   ", vec![]);
    assert!(matches!(
        empty_prog.evaluate("x"),
        Err(ProofLockError::SubprocessError { .. })
    ));

    let missing_bin =
        PersistentSubprocessPatchTarget::new("/nonexistent/ironforge-persistent-worker", vec![]);
    assert!(matches!(
        missing_bin.evaluate("x"),
        Err(ProofLockError::SubprocessError { .. })
    ));

    #[cfg(unix)]
    {
        let drop_start = {
            let pooled = PersistentSubprocessPatchTarget::new(
                "/bin/sh",
                vec![
                    "-c".to_string(),
                    r#"while IFS= read -r line; do
  rest=${line#*:}
  id=${rest%%,*}
  printf '{"id":%s,"outcome":"rejected","detail":"ok"}\n' "$id"
done"#
                        .to_string(),
                ],
            )
            .with_max_workers(2)
            .with_envs([("IRONFORGE_ENV_A", "1"), ("IRONFORGE_ENV_B", "2")]);

            assert!(pooled
                .evaluate("warm-drop-1")
                .expect("warm 1")
                .is_rejected());
            assert!(pooled
                .evaluate("warm-drop-2")
                .expect("warm 2")
                .is_rejected());
            Instant::now()
            // `pooled` drops here and must kill+reap all pooled workers promptly.
        };
        assert!(
            drop_start.elapsed() < Duration::from_secs(2),
            "Drop of PersistentSubprocessPatchTarget stalled!"
        );
    }
}
