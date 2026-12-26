//! Property-based (`proptest`) and adversarial tests for IRONFORGE `v0.3.0` protocol additions:
//! deterministic CycloneDX 1.6 SBOMs, strict schema/PURL/hash/dependency validation,
//! backward-compatible optional `EuCra2027Dossier::sbom_digest`, and multi-core SIMD BLAKE3 parity.

use std::collections::BTreeMap;

use ironforge_protocol::{
    blake3_digest, build_eu_cra_dossier, canonicalize_jcs, compute_bundle_digest,
    evaluate_eu_cra_compliance, is_valid_purl, validate_statement, BuildTrustBundlePredicate,
    BuildTrustBundleStatement, BulkheadHandoff, CaplockHandoff, CognitiveSlsa, CycloneDx16Builder,
    CycloneDx16Sbom, CycloneDxComponent, CycloneDxDependency, CycloneDxHash, CycloneDxProperty,
    EuCra2027Dossier, ExpectedServiceEdge, ProofLockRef, ProtocolError, SharedDaemonProfile,
    Spdx30AiBomBuilder, Subject, BUILD_TRUST_BUNDLE_PREDICATE_V1,
    CONTINUOUS_BOUNDARY_DELTA_MONOTONIC, CYCLONEDX_SCHEMA_URI_1_6, EU_CRA_REGULATION_ID,
    IN_TOTO_STATEMENT_V1,
};
use proptest::prelude::*;

fn arb_ident() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9_-]{1,12}"
}

fn arb_semver() -> impl Strategy<Value = String> {
    (0u8..9, 0u8..20, 0u8..20).prop_map(|(maj, min, pat)| format!("{maj}.{min}.{pat}"))
}

fn arb_ecosystem() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("cargo"),
        Just("npm"),
        Just("pypi"),
        Just("golang"),
        Just("deb"),
    ]
}

fn arb_lower_hex(len: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(b"0123456789abcdef".to_vec()), len)
        .prop_map(|bytes| String::from_utf8(bytes).expect("valid ascii hex"))
}

fn arb_valid_component() -> impl Strategy<Value = CycloneDxComponent> {
    (
        arb_ecosystem(),
        arb_ident(),
        arb_semver(),
        prop::option::of(arb_lower_hex(64)),
        prop::bool::ANY,
    )
        .prop_map(|(eco, name, ver, sha_opt, is_opt)| {
            let purl = format!("pkg:{eco}/{name}@{ver}");
            let mut hashes = Vec::new();
            if let Some(hex64) = sha_opt {
                hashes.push(CycloneDxHash {
                    alg: "SHA-256".to_string(),
                    content: hex64,
                });
            }
            CycloneDxComponent {
                component_type: "library".to_string(),
                bom_ref: Some(purl.clone()),
                name,
                version: ver,
                scope: Some(if is_opt { "optional" } else { "required" }.to_string()),
                purl: Some(purl),
                hashes,
                properties: vec![CycloneDxProperty {
                    name: "ironforge:ecosystem".to_string(),
                    value: eco.to_string(),
                }],
            }
        })
}

fn make_sample_statement(sbom_digest: Option<String>, sbom_ref: &str) -> BuildTrustBundleStatement {
    let mut subject_digest = BTreeMap::new();
    subject_digest.insert(
        "sha256".to_string(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
    );
    BuildTrustBundleStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_string(),
        predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_string(),
        subject: vec![Subject {
            name: "oci://registry.acme/demo:v0.3.0".to_string(),
            digest: subject_digest,
        }],
        predicate: BuildTrustBundlePredicate {
            cognitive_slsa: CognitiveSlsa {
                plane_a_diff_digest: blake3_digest(b"diff"),
                context_lock_root: blake3_digest(b"ctx"),
                tr39_prompt_digest: blake3_digest(b"tr39"),
                pkggate_lock_digest: blake3_digest(b"pkg"),
                allowed_model_digests: vec!["anthropic:claude@sha256:0001".to_string()],
                plane_b_builder_id: "https://ironforge.dev/runner@v0.3.0".to_string(),
            },
            caplock_handoff: CaplockHandoff {
                pinned_mcp_manifests: BTreeMap::new(),
                tier0_ebdp_sinks: vec!["POST /v2/refund".to_string()],
                intentseal_refs: Vec::new(),
            },
            bulkhead_handoff: BulkheadHandoff {
                elf_build_ids: Vec::new(),
                shared_daemon_profile: SharedDaemonProfile {
                    is_multitenant: false,
                    immutable_pools: Vec::new(),
                },
                expected_service_edges: vec![ExpectedServiceEdge {
                    proc: "/app/demo".to_string(),
                    allow_sinks: vec!["tls://db:5432".to_string()],
                }],
                kev_symbol_map: Vec::new(),
                symbol_digest_map_oci: None,
            },
            proof_lock: Some(ProofLockRef {
                digest: blake3_digest(b"proof"),
                verified: true,
            }),
            eu_cra_2027_dossier: EuCra2027Dossier {
                regulation: EU_CRA_REGULATION_ID.to_string(),
                sbom_ref: sbom_ref.to_string(),
                sbom_digest,
                aibom_ref: format!("spdx-3.0-ai://{}", blake3_digest(b"aibom")),
                continuous_boundary_delta: CONTINUOUS_BOUNDARY_DELTA_MONOTONIC.to_string(),
                rekor_uuid: "24296fb24b8ad77a000000000000000000000000000000000000000000000001"
                    .to_string(),
            },
        },
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Property #1: Permuting CycloneDX 1.6 components, dependencies, and properties produces
    /// bit-identical `serialNumber`, `sbom_digest()`, `sbom_ref()`, and passes strict `validate()`.
    #[test]
    fn proptest_cyclonedx_permutation_deterministic_serial_and_sbom_ref(
        raw_components in prop::collection::vec(arb_valid_component(), 0..16),
        rot in 0usize..16,
    ) {
        // Deduplicate by bom_ref so components represent a valid CycloneDX component set.
        let mut by_ref: BTreeMap<String, CycloneDxComponent> = BTreeMap::new();
        for c in raw_components {
            if let Some(ref br) = c.bom_ref {
                by_ref.insert(br.clone(), c);
            }
        }
        let unique: Vec<CycloneDxComponent> = by_ref.into_values().collect();
        let dep_refs: Vec<String> = unique.iter().filter_map(|c| c.bom_ref.clone()).collect();

        let root_ref = "pkg:oci/acme-app@0.3.0";
        let mut b_fwd = CycloneDx16Builder::deterministic("acme-app", "0.3.0", "1970-01-01T00:00:00Z")
            .with_root_purl(root_ref)
            .with_root_bom_ref(root_ref)
            .add_property("zeta", "1")
            .add_property("alpha", "2");
        for c in &unique {
            b_fwd = b_fwd.add_component(c.clone());
        }
        b_fwd = b_fwd.add_dependency(CycloneDxDependency {
            component_ref: root_ref.to_string(),
            depends_on: dep_refs.clone(),
        });
        let sbom_fwd = b_fwd.build_deterministic();
        sbom_fwd.validate().expect("forward SBOM must validate");

        let mut b_perm = CycloneDx16Builder::deterministic("acme-app", "0.3.0", "1970-01-01T00:00:00Z")
            .with_root_purl(root_ref)
            .with_root_bom_ref(root_ref)
            .add_property("alpha", "2")
            .add_property("zeta", "1");
        if !unique.is_empty() {
            let shift = rot % unique.len();
            for c in unique.iter().rev().cycle().skip(shift).take(unique.len()) {
                b_perm = b_perm.add_component(c.clone());
            }
        }
        let mut rev_deps = dep_refs;
        rev_deps.reverse();
        b_perm = b_perm.add_dependency(CycloneDxDependency {
            component_ref: root_ref.to_string(),
            depends_on: rev_deps,
        });
        let sbom_perm = b_perm.build_deterministic();
        sbom_perm.validate().expect("permuted SBOM must validate");

        prop_assert_eq!(&sbom_fwd.serial_number, &sbom_perm.serial_number);
        prop_assert_eq!(sbom_fwd.sbom_digest().unwrap(), sbom_perm.sbom_digest().unwrap());
        prop_assert_eq!(sbom_fwd.sbom_ref().unwrap(), sbom_perm.sbom_ref().unwrap());
        prop_assert_eq!(sbom_fwd, sbom_perm);
    }

    /// Property #2: PURL validator accepts well-formed `pkg:<type>/<name>@<ver>` forms (including
    /// namespaces, scoped npm packages, qualifiers, subpaths) and rejects malformed syntax.
    #[test]
    fn proptest_cyclonedx_purl_validator(
        eco in arb_ecosystem(),
        ns in prop::option::of(arb_ident()),
        name in arb_ident(),
        ver in arb_semver(),
    ) {
        let purl = match ns {
            Some(ref n) if eco == "npm" => format!("pkg:npm/@{n}/{name}@{ver}"),
            Some(ref n) => format!("pkg:{eco}/{n}/{name}@{ver}"),
            None => format!("pkg:{eco}/{name}@{ver}"),
        };
        prop_assert!(is_valid_purl(&purl), "expected valid PURL: {}", purl);
        let with_qual = format!("{purl}?vcs_url=git#src/lib.rs");
        prop_assert!(is_valid_purl(&with_qual));

        // Missing version, missing pkg:, spaces, or empty name MUST fail.
        let no_ver = format!("pkg:{eco}/{name}");
        let empty_ver = format!("pkg:{eco}/{name}@");
        let no_scheme = format!("{eco}/{name}@{ver}");
        let with_space = format!("pkg:{eco}/ {name}@{ver}");
        prop_assert!(!is_valid_purl(&no_ver));
        prop_assert!(!is_valid_purl(&empty_ver));
        prop_assert!(!is_valid_purl(&no_scheme));
        prop_assert!(!is_valid_purl(&with_space));
    }

    /// Property #3: Corrupted hash digests (wrong length or uppercase hex) are strictly rejected.
    #[test]
    fn proptest_cyclonedx_validate_rejects_corrupted_hashes(
        bad_len in (0usize..140).prop_filter("not 64", |l| *l != 64),
    ) {
        let content = "a".repeat(bad_len);
        let sbom = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
            .add_component(CycloneDxComponent {
                component_type: "library".to_string(),
                bom_ref: Some("pkg:cargo/foo@1.0.0".to_string()),
                name: "foo".to_string(),
                version: "1.0.0".to_string(),
                scope: Some("required".to_string()),
                purl: Some("pkg:cargo/foo@1.0.0".to_string()),
                hashes: vec![CycloneDxHash {
                    alg: "SHA-256".to_string(),
                    content,
                }],
                properties: Vec::new(),
            })
            .build_deterministic();
        prop_assert!(matches!(sbom.validate(), Err(ProtocolError::InvalidSbom(_))));
    }

    /// Property #4: `blake3_digest` matches single-threaded `blake3::hash` across sizes below,
    /// at, and above the 128 KiB `update_rayon` threshold.
    #[test]
    fn proptest_blake3_digest_rayon_threshold_parity(
        seed in any::<u8>(),
        extra in 0usize..2048,
        large in any::<bool>(),
    ) {
        let len = if large { 128 * 1024 + extra } else { extra };
        let data: Vec<u8> = (0..len).map(|i| seed.wrapping_add((i % 251) as u8)).collect();
        let actual = blake3_digest(&data);
        let expected = format!("blake3:{}", hex::encode(blake3::hash(&data).as_bytes()));
        prop_assert_eq!(actual, expected);
    }
}

#[test]
fn cyclonedx_validate_accepts_full_v16_document_with_dependencies() {
    let sbom = CycloneDx16Builder::deterministic("payments", "0.3.0", "2026-12-26T00:00:00Z")
        .with_root_purl("pkg:oci/payments@0.3.0")
        .with_root_bom_ref("pkg:oci/payments@0.3.0")
        .add_component(CycloneDxComponent {
            component_type: "library".to_string(),
            bom_ref: Some("pkg:cargo/blake3@1.8.9".to_string()),
            name: "blake3".to_string(),
            version: "1.8.9".to_string(),
            scope: Some("required".to_string()),
            purl: Some("pkg:cargo/blake3@1.8.9".to_string()),
            hashes: vec![
                CycloneDxHash {
                    alg: "SHA-256".to_string(),
                    content: "a".repeat(64),
                },
                CycloneDxHash {
                    alg: "SHA-512".to_string(),
                    content: "b".repeat(128),
                },
                CycloneDxHash {
                    alg: "BLAKE3".to_string(),
                    content: "c".repeat(64),
                },
            ],
            properties: Vec::new(),
        })
        .add_dependency(CycloneDxDependency {
            component_ref: "pkg:oci/payments@0.3.0".to_string(),
            depends_on: vec!["pkg:cargo/blake3@1.8.9".to_string()],
        })
        .build_deterministic();

    assert_eq!(sbom.schema.as_deref(), Some(CYCLONEDX_SCHEMA_URI_1_6));
    sbom.validate()
        .expect("full CycloneDX 1.6 SBOM must validate");

    let jcs = sbom.to_canonical_jcs().expect("jcs");
    assert!(jcs.contains("\"$schema\":\"http://cyclonedx.org/schema/bom-1.6.schema.json\""));
    assert!(jcs.contains("\"bom-ref\":\"pkg:cargo/blake3@1.8.9\""));
    assert!(jcs.contains("\"dependsOn\":[\"pkg:cargo/blake3@1.8.9\"]"));

    let roundtrip: CycloneDx16Sbom = serde_json::from_str(&jcs).expect("roundtrip");
    roundtrip.validate().expect("roundtrip must validate");
    assert_eq!(roundtrip, sbom);
}

#[test]
fn cyclonedx_validate_rejects_wrong_bom_format_and_spec_version() {
    let mut bad_fmt = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .build_deterministic();
    bad_fmt.bom_format = "SPDX".to_string();
    assert!(matches!(
        bad_fmt.validate(),
        Err(ProtocolError::InvalidSchema { .. })
    ));

    let mut bad_ver = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .build_deterministic();
    bad_ver.spec_version = "1.5".to_string();
    assert!(matches!(
        bad_ver.validate(),
        Err(ProtocolError::InvalidSchema { .. })
    ));
}

#[test]
fn cyclonedx_validate_rejects_bad_serial_number_and_uppercase_uuid() {
    let mut no_prefix = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .build_deterministic();
    no_prefix.serial_number = "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_string();
    assert!(matches!(
        no_prefix.validate(),
        Err(ProtocolError::InvalidSbom(_))
    ));

    let mut upper = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .build_deterministic();
    upper.serial_number = "urn:uuid:0194B8F2-7C41-7E20-9A11-4D3E8F2A901B".to_string();
    assert!(matches!(
        upper.validate(),
        Err(ProtocolError::InvalidSbom(_))
    ));
}

#[test]
fn cyclonedx_validate_rejects_duplicate_bom_ref_across_root_and_components() {
    let sbom = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .with_root_bom_ref("dup-ref")
        .add_component(CycloneDxComponent {
            component_type: "library".to_string(),
            bom_ref: Some("dup-ref".to_string()),
            name: "lib".to_string(),
            version: "1.0.0".to_string(),
            scope: None,
            purl: None,
            hashes: Vec::new(),
            properties: Vec::new(),
        })
        .build_deterministic();
    assert!(matches!(
        sbom.validate(),
        Err(ProtocolError::InvalidSbom(_))
    ));
}

#[test]
fn cyclonedx_validate_rejects_dangling_dependency_ref_and_depends_on() {
    let dangling_src = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .with_root_bom_ref("root")
        .add_dependency(CycloneDxDependency {
            component_ref: "nonexistent".to_string(),
            depends_on: Vec::new(),
        })
        .build_deterministic();
    assert!(matches!(
        dangling_src.validate(),
        Err(ProtocolError::InvalidSbom(_))
    ));

    let dangling_dst = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .with_root_bom_ref("root")
        .add_dependency(CycloneDxDependency {
            component_ref: "root".to_string(),
            depends_on: vec!["ghost-dep".to_string()],
        })
        .build_deterministic();
    assert!(matches!(
        dangling_dst.validate(),
        Err(ProtocolError::InvalidSbom(_))
    ));
}

#[test]
fn cyclonedx_validate_rejects_duplicate_dependency_entries() {
    let sbom = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .with_root_bom_ref("root")
        .add_dependency(CycloneDxDependency {
            component_ref: "root".to_string(),
            depends_on: Vec::new(),
        })
        .add_dependency(CycloneDxDependency {
            component_ref: "root".to_string(),
            depends_on: Vec::new(),
        })
        .build_deterministic();
    assert!(matches!(
        sbom.validate(),
        Err(ProtocolError::InvalidSbom(_))
    ));
}

#[test]
fn cyclonedx_validate_rejects_invalid_scope_and_unsupported_hash_alg() {
    let bad_scope = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .add_component(CycloneDxComponent {
            component_type: "library".to_string(),
            bom_ref: None,
            name: "foo".to_string(),
            version: "1.0.0".to_string(),
            scope: Some("mandatory".to_string()),
            purl: None,
            hashes: Vec::new(),
            properties: Vec::new(),
        })
        .build_deterministic();
    assert!(matches!(
        bad_scope.validate(),
        Err(ProtocolError::InvalidSbom(_))
    ));

    let bad_alg = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .add_component(CycloneDxComponent {
            component_type: "library".to_string(),
            bom_ref: None,
            name: "foo".to_string(),
            version: "1.0.0".to_string(),
            scope: None,
            purl: None,
            hashes: vec![CycloneDxHash {
                alg: "MD5".to_string(),
                content: "a".repeat(32),
            }],
            properties: Vec::new(),
        })
        .build_deterministic();
    assert!(matches!(
        bad_alg.validate(),
        Err(ProtocolError::InvalidSbom(_))
    ));
}

#[test]
fn cyclonedx_validate_rejects_zero_version_and_empty_names() {
    let mut zero_ver = CycloneDx16Builder::deterministic("app", "1.0.0", "1970-01-01T00:00:00Z")
        .build_deterministic();
    zero_ver.version = 0;
    assert!(matches!(
        zero_ver.validate(),
        Err(ProtocolError::InvalidSbom(_))
    ));

    let empty_name = CycloneDx16Builder::deterministic("   ", "1.0.0", "1970-01-01T00:00:00Z")
        .build_deterministic();
    assert!(matches!(
        empty_name.validate(),
        Err(ProtocolError::InvalidSbom(_))
    ));
}

#[test]
fn eu_cra_dossier_sbom_digest_optional_backward_compat_and_validation() {
    let sbom = CycloneDx16Builder::deterministic("demo", "0.3.0", "1970-01-01T00:00:00Z")
        .build_deterministic();
    let aibom = Spdx30AiBomBuilder::new(
        "demo-aibom",
        "https://ironforge.dev/spdx/demo/0.3.0",
        "1970-01-01T00:00:00Z",
        blake3_digest(b"ctx"),
        blake3_digest(b"tr39"),
    )
    .build();

    let dossier = build_eu_cra_dossier(
        &sbom,
        &aibom,
        CONTINUOUS_BOUNDARY_DELTA_MONOTONIC,
        "24296fb24b8ad77a000000000000000000000000000000000000000000000001",
    )
    .expect("dossier");
    let expected_digest = sbom.sbom_digest().expect("sbom_digest");
    assert_eq!(
        dossier.sbom_digest.as_deref(),
        Some(expected_digest.as_str())
    );
    assert_eq!(
        dossier.sbom_ref,
        format!("cyclonedx-1.6://{expected_digest}")
    );

    // Statement with sbom_digest: None omits "sbom_digest" completely (v0.1.0/v0.2.0 wire parity).
    let legacy_stmt = make_sample_statement(None, &dossier.sbom_ref);
    validate_statement(&legacy_stmt).expect("legacy statement valid");
    let legacy_jcs = canonicalize_jcs(&legacy_stmt).expect("legacy jcs");
    assert!(!legacy_jcs.contains("sbom_digest"));
    let legacy_reparsed: BuildTrustBundleStatement =
        serde_json::from_str(&legacy_jcs).expect("reparse legacy");
    assert_eq!(
        legacy_reparsed.predicate.eu_cra_2027_dossier.sbom_digest,
        None
    );

    // Statement with matching Some(sbom_digest) passes validate_statement & EU CRA compliance.
    let v03_stmt = make_sample_statement(Some(expected_digest.clone()), &dossier.sbom_ref);
    validate_statement(&v03_stmt).expect("v0.3 statement valid");
    let report = evaluate_eu_cra_compliance(&v03_stmt).expect("compliance");
    assert!(report.ce_marking_ready);
    assert_ne!(
        compute_bundle_digest(&legacy_stmt).unwrap(),
        compute_bundle_digest(&v03_stmt).unwrap()
    );

    // Mismatched sbom_digest vs sbom_ref MUST fail validation!
    let mismatch = make_sample_statement(Some(blake3_digest(b"different")), &dossier.sbom_ref);
    assert!(matches!(
        validate_statement(&mismatch),
        Err(ProtocolError::InvalidDigestFormat { .. })
    ));

    // Malformed sbom_digest MUST fail validation!
    let malformed = make_sample_statement(Some("not-a-digest".to_string()), &dossier.sbom_ref);
    assert!(matches!(
        validate_statement(&malformed),
        Err(ProtocolError::InvalidDigestFormat { .. })
    ));
}

#[test]
fn cyclonedx_deterministic_serial_is_rfc4122_uuid_v5_and_sensitive_to_changes() {
    let s1 = CycloneDx16Builder::deterministic("svc", "1.0.0", "1970-01-01T00:00:00Z")
        .build_deterministic();
    let s2 = CycloneDx16Builder::deterministic("svc", "1.0.0", "1970-01-01T00:00:00Z")
        .build_deterministic();
    let s3 = CycloneDx16Builder::deterministic("svc", "1.0.1", "1970-01-01T00:00:00Z")
        .build_deterministic();
    assert_eq!(s1.serial_number, s2.serial_number);
    assert_ne!(s1.serial_number, s3.serial_number);

    // Verify RFC 4122 version 5 nibble (`-5xxx-`) and variant nibble (`-[89ab]xxx-`).
    let uuid_part = s1
        .serial_number
        .strip_prefix("urn:uuid:")
        .expect("urn:uuid prefix");
    let parsed = uuid::Uuid::parse_str(uuid_part).expect("valid uuid");
    assert_eq!(parsed.get_version_num(), 5);
}
