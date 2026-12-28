//! # `ironforge-protocol`
//!
//! Canonical wire contracts, deterministic RFC 8785 JCS serialization, BLAKE3 content-addressing,
//! DSSE v1.0 signing & strict verification, and EU CRA 2027 compliance builders shared across all
//! IRONFORGE gates.
//!
//! ## Canonical Schemas Owned Here
//! - **`BuildTrustBundle/v1`** (`https://ironforge.dev/BuildTrustBundle/v1`) - `in-toto` Statement
//!   v1 + DSSE v1.0 envelope carrying Cognitive-SLSA, `CAPLOCK` handoff, `BULKHEAD` handoff,
//!   `proof.lock`, and the **EU CRA 2027** dossier
//! - **`ContextLockV1`** (`ironforge.context.lock/v1`) - Hermetic rules, MCP `tools/list`,
//!   build-control locks, coding model pins, and `PkgGate` policy
//! - **`ProofLockV1`** (`ironforge.proof.lock/v1`) - Externally anchored adversarial proof manifest
//!   enforcing `NO_AI_AUTHORED_SPECS`
//! - **`SbmManifestV1` & `ObservedEdge`/`ObservedEdgeV1`** (`ironforge.sbm/v1` and
//!   `ocsf.bulkhead.observed_edge/v1`) - Polyglot Security-Boundary Manifest and `BULKHEAD` runtime
//!   edge telemetry
//! - **EU CRA 2027 Builders** - CycloneDX 1.6 SBOM, SPDX 3.0 AI-BOM, and Annex I compliance report

#![forbid(unsafe_code)]

pub mod bundle;
pub mod config;
pub mod context_lock;
pub mod digest;
pub mod error;
pub mod eu_cra;
pub mod proof_lock;
pub mod sarif;
pub mod sarif_ingest;
pub mod sbm;

pub use intentseal_verify::{
    canonicalize_jcs, canonicalize_jcs_value, canonicalize_jcs_without_keys, JcsError,
};

pub use crate::bundle::{
    add_dsse_signature, compute_agent_checksum, compute_agent_checksum_from_parts,
    compute_bundle_digest, compute_keyid, compute_keyid_from_bytes, compute_mcp_root, dsse_pae,
    sign_bundle_dsse, validate_statement, verify_bundle_dsse, BuildTrustBundlePredicate,
    BuildTrustBundleStatement, BulkheadHandoff, CaplockHandoff, CognitiveSlsa, DsseEnvelope,
    DsseKeyResolver, DsseSignature, EuCra2027Dossier, ExpectedServiceEdge, KevSymbolEntry,
    ProofLockRef, SharedDaemonProfile, StaticDsseKeyResolver, Subject, VerifiedBundle,
    AGENT_CHECKSUM_DOMAIN_SEP, BUILD_TRUST_BUNDLE_PREDICATE_V1, CAISSON_DECLASSIFIER_URI_PREFIX,
    DSSE_IN_TOTO_PAYLOAD_TYPE, IN_TOTO_STATEMENT_V1,
};
pub use crate::config::{
    CleanroomConfigSection, IronforgeConfig, LedgerClonesConfigSection, LedgerConfigSection,
    LedgerDeltaConfigSection, PkgGateConfigSection, ProofLockConfigSection, RepoConfigSection,
    SarifConfigSection, ShearwallConfigSection, CONFIG_DEFAULT_MAX_FILES,
    CONFIG_DEFAULT_MAX_FILE_BYTES, CONFIG_DEFAULT_MUTATIONS, CONFIG_DEFAULT_PRNG_SEED,
    CONFIG_DEFAULT_SUBPROCESS_TIMEOUT_MS, CONFIG_MAX_MUTATIONS, CONFIG_MIN_MUTATIONS,
    IRONFORGE_CONFIG_SCHEMA_VERSION,
};
pub use crate::context_lock::{
    BuildControlFilesLock, CodingModelPin, ContextLockV1, McpServerPin, PkgGatePolicy,
    RulesFileLock, CONTEXT_LOCK_SCHEMA_V1, DEFAULT_BUILD_CONTROL_GLOBS,
    DEFAULT_BUILD_CONTROL_POLICY, DEFAULT_MARKDOWN_IMG_POLICY, DEFAULT_PKGGATE_MIN_AGE_DAYS,
    DEFAULT_POSTINSTALL_SANDBOX, DEFAULT_PREFETCH_MANIFEST, DEFAULT_REJECTED_CODEPOINT_CLASSES,
};
pub use crate::digest::{
    blake3_digest, blake3_merkle_root, is_valid_lowercase_hex, is_valid_prefixed_digest,
    jcs_blake3_digest, sha256_digest, BLAKE3_PREFIX, SHA256_PREFIX,
};
pub use crate::error::ProtocolError;
pub use crate::eu_cra::{
    build_eu_cra_dossier, evaluate_eu_cra_compliance, is_valid_purl, CycloneDx16Builder,
    CycloneDx16Sbom, CycloneDxComponent, CycloneDxDependency, CycloneDxHash, CycloneDxMetadata,
    CycloneDxProperty, CycloneDxTool, EuCraAnnexICheck, EuCraComplianceReport, Spdx30AiBom,
    Spdx30AiBomBuilder, Spdx30AiPackage, Spdx30CreationInfo, Spdx30McpToolElement,
    CONTINUOUS_BOUNDARY_DELTA_MONOTONIC, CONTINUOUS_BOUNDARY_DELTA_VIOLATION,
    CONTINUOUS_BOUNDARY_DELTA_WAIVED, CYCLONEDX_BOM_FORMAT, CYCLONEDX_SCHEMA_URI_1_6,
    CYCLONEDX_SPEC_VERSION, EU_CRA_REGULATION_ID, SPDX_3_0_CONTEXT_URI,
};
pub use crate::proof_lock::{
    MagicLiteralAuditStatus, ProofLockEntry, ProofLockV1, ProofTier, SpecOrigin, SpecOriginKind,
    PROOF_LOCK_SCHEMA_V1, SPEC_AUTHORITY_POLICY_NO_AI,
};
pub use crate::sarif::{
    compute_sarif_fingerprint, lookup_sarif_rule, normalize_sarif_uri, SarifArtifactLocation,
    SarifDriver, SarifInvocation, SarifLevel, SarifLocation, SarifLog, SarifMessage,
    SarifMultiformatMessage, SarifPhysicalLocation, SarifRegion, SarifReportingConfiguration,
    SarifReportingDescriptor, SarifResult, SarifRuleProperties, SarifRuleSpec, SarifRun,
    SarifRunBuilder, SarifSeverity, SarifTool, IRONFORGE_INFORMATION_URI, IRONFORGE_SARIF_RULES,
    SARIF_SCHEMA_URI_V2_1_0, SARIF_SRCROOT_BASE_ID, SARIF_VERSION_2_1_0,
};
pub use crate::sarif_ingest::{
    extract_cves_into, ingest_sarif_json, merge_ingested_sarif_reports, IngestedSarifFinding,
    IngestedSarifReport, IngestedSarifSeverity, SarifIngestPolicy, SarifPolicyEvaluation,
    ShearwallPostureMeta, MAX_SARIF_INGEST_BYTES, MAX_SARIF_INGEST_RESULTS, SARIF_INGEST_SCHEMA_V1,
};
pub use crate::sbm::{
    encode_observed_edges_ndjson, parse_observed_edges, FlowSourceKind, ObservedEdge,
    ObservedEdgeV1, ObservedSinkKind, SbmBarrier, SbmCloneFamily, SbmEntry, SbmGuardedFlow,
    SbmManifestV1, SbmOpaqueEscape, SbmSink, SbmUnguardedFlow, SinkTier,
    OCSF_CLASS_DETECTION_FINDING, OCSF_CLASS_NETWORK_ACTIVITY, OCSF_CLASS_PROCESS_ACTIVITY,
    OCSF_OBSERVED_EDGE_SCHEMA_V1, OCSF_VERSION_V1_3_0, SBM_BARRIER_CAISSON_C7_DECLASSIFIER,
    SBM_BARRIER_CAISSON_LANGSEC_GUARD, SBM_SCHEMA_V1,
};

/// Re-exported `IntentSeal/v1` schema identifier from [`intentseal_verify`].
pub const INTENTSEAL_SCHEMA: &str = intentseal_verify::INTENTSEAL_SCHEMA_V1;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ed25519_dalek::SigningKey;

    use super::*;

    const PLANE_B_PK_HEX: &str = "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce";
    const PLANE_B_KEYID: &str =
        "blake3:af3da09f0f0b45c64f3259fb3870249e810be4383c4c5c89eeeb5f14a2723e51";

    const GOLDEN_BUNDLE_JCS: &str = r#"{"_type":"https://in-toto.io/Statement/v1","predicate":{"bulkhead_handoff":{"elf_build_ids":["4e9a11223344556677889900aabbccddeeff00f1"],"expected_service_edges":[{"allow_sinks":["tls://postgres-ledger:5432","file:/etc/app/cfg.yaml"],"proc":"/app/payments-api"}],"kev_symbol_map":[{"entry_symbols":["SSL_do_handshake"],"purl":"pkg:deb/debian/openssl@3.0.11"}],"shared_daemon_profile":{"immutable_pools":["tcp://postgres-ledger:5432","tcp://redis:6379"],"is_multitenant":true},"symbol_digest_map_oci":"oci://registry.acme/payments-api:v4.12.0.symbols.zst"},"caplock_handoff":{"intentseal_refs":["rekor://491827341"],"pinned_mcp_manifests":{"mcp://github-readonly":"blake3:91d4f20000000000000000000000000000000000000000000000000000005c81","mcp://jira":"blake3:55ee6600000000000000000000000000000000000000000000000000000010aa"},"tier0_ebdp_sinks":["POST /v2/refund","aws:iam:AssumeRole"]},"cognitive_slsa":{"allowed_model_digests":["anthropic:claude-opus-5.5@sha256:77b2000000000000000000000000000000000000000000000000000000000001"],"context_lock_root":"blake3:8f41c0000000000000000000000000000000000000000000000000000000d92a","pkggate_lock_digest":"blake3:5f02000000000000000000000000000000000000000000000000000000000002","plane_a_diff_digest":"blake3:11a9000000000000000000000000000000000000000000000000000000000001","plane_b_builder_id":"https://github.com/ironforge-dev/plane-b-runner@v1.4","tr39_prompt_digest":"blake3:4a92e10000000000000000000000000000000000000000000000000000007b03"},"eu_cra_2027_dossier":{"aibom_ref":"spdx-3.0-ai://blake3:bb34000000000000000000000000000000000000000000000000000000000005","continuous_boundary_delta":"MONOTONIC_ZERO_UNRATIFIED_EXPANSION","regulation":"EU-2024-2847","rekor_uuid":"24296fb24b8ad77a000000000000000000000000000000000000000000000001","sbom_ref":"cyclonedx-1.6://blake3:aa12000000000000000000000000000000000000000000000000000000000004"},"proof_lock":{"digest":"blake3:7d33000000000000000000000000000000000000000000000000000000000003","verified":true}},"predicateType":"https://ironforge.dev/BuildTrustBundle/v1","subject":[{"digest":{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"name":"oci://registry.acme/payments-api:v4.12.0"}]}"#;
    const GOLDEN_BUNDLE_DIGEST: &str =
        "blake3:de32e242fb1a6cbf0dee353fc9f151d4070d99d087d87038d8f65ce6840dc1cd";
    const GOLDEN_PAE_BLAKE3: &str =
        "5a61f08f0230db912ceccdef2a8d81eb4c8c7c14c5fb2d7ec153b6adf6281a25";
    const GOLDEN_DSSE_SIG: &str =
        "v7Gm+mHCOqtu/LCBxwVJsm6JmGmPJE5fOrBJ4EYie8Mhv1FXu4UA59m016IQXa1Nz7gbYEa/nt0HnM6XwW1iAw==";
    const GOLDEN_MCP_ROOT: &str =
        "blake3:c5dd006fc16f6654b1361d26808aea79c38baa39390fdc74de342465b3ffc3dc";
    const GOLDEN_AGENT_CHECKSUM: &str =
        "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe";

    fn golden_bundle_statement() -> BuildTrustBundleStatement {
        let mut subject_digest = BTreeMap::new();
        subject_digest.insert(
            "sha256".to_string(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        );

        let mut pinned_mcp_manifests = BTreeMap::new();
        pinned_mcp_manifests.insert(
            "mcp://github-readonly".to_string(),
            "blake3:91d4f20000000000000000000000000000000000000000000000000000005c81".to_string(),
        );
        pinned_mcp_manifests.insert(
            "mcp://jira".to_string(),
            "blake3:55ee6600000000000000000000000000000000000000000000000000000010aa".to_string(),
        );

        BuildTrustBundleStatement {
            statement_type: IN_TOTO_STATEMENT_V1.to_string(),
            predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_string(),
            subject: vec![Subject {
                name: "oci://registry.acme/payments-api:v4.12.0".to_string(),
                digest: subject_digest,
            }],
            predicate: BuildTrustBundlePredicate {
                cognitive_slsa: CognitiveSlsa {
                    plane_a_diff_digest:
                        "blake3:11a9000000000000000000000000000000000000000000000000000000000001"
                            .to_string(),
                    context_lock_root:
                        "blake3:8f41c0000000000000000000000000000000000000000000000000000000d92a"
                            .to_string(),
                    tr39_prompt_digest:
                        "blake3:4a92e10000000000000000000000000000000000000000000000000000007b03"
                            .to_string(),
                    pkggate_lock_digest:
                        "blake3:5f02000000000000000000000000000000000000000000000000000000000002"
                            .to_string(),
                    allowed_model_digests: vec![
                        "anthropic:claude-opus-5.5@sha256:77b2000000000000000000000000000000000000000000000000000000000001"
                            .to_string(),
                    ],
                    plane_b_builder_id:
                        "https://github.com/ironforge-dev/plane-b-runner@v1.4".to_string(),
                },
                caplock_handoff: CaplockHandoff {
                    pinned_mcp_manifests,
                    tier0_ebdp_sinks: vec![
                        "POST /v2/refund".to_string(),
                        "aws:iam:AssumeRole".to_string(),
                    ],
                    intentseal_refs: vec!["rekor://491827341".to_string()],
                },
                bulkhead_handoff: BulkheadHandoff {
                    elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_string()],
                    shared_daemon_profile: SharedDaemonProfile {
                        is_multitenant: true,
                        immutable_pools: vec![
                            "tcp://postgres-ledger:5432".to_string(),
                            "tcp://redis:6379".to_string(),
                        ],
                    },
                    expected_service_edges: vec![ExpectedServiceEdge {
                        proc: "/app/payments-api".to_string(),
                        allow_sinks: vec![
                            "tls://postgres-ledger:5432".to_string(),
                            "file:/etc/app/cfg.yaml".to_string(),
                        ],
                    }],
                    kev_symbol_map: vec![KevSymbolEntry {
                        purl: "pkg:deb/debian/openssl@3.0.11".to_string(),
                        entry_symbols: vec!["SSL_do_handshake".to_string()],
                    }],
                    symbol_digest_map_oci: Some(
                        "oci://registry.acme/payments-api:v4.12.0.symbols.zst".to_string(),
                    ),
                },
                proof_lock: Some(ProofLockRef {
                    digest:
                        "blake3:7d33000000000000000000000000000000000000000000000000000000000003"
                            .to_string(),
                    verified: true,
                }),
                eu_cra_2027_dossier: EuCra2027Dossier {
                    regulation: EU_CRA_REGULATION_ID.to_string(),
                    sbom_ref:
                        "cyclonedx-1.6://blake3:aa12000000000000000000000000000000000000000000000000000000000004"
                            .to_string(),
                    sbom_digest: None,
                    aibom_ref:
                        "spdx-3.0-ai://blake3:bb34000000000000000000000000000000000000000000000000000000000005"
                            .to_string(),
                    continuous_boundary_delta: CONTINUOUS_BOUNDARY_DELTA_MONOTONIC.to_string(),
                    rekor_uuid:
                        "24296fb24b8ad77a000000000000000000000000000000000000000000000001"
                            .to_string(),
                },
            },
        }
    }

    #[test]
    fn canonical_schema_constants_match_blueprint() {
        assert_eq!(CONTEXT_LOCK_SCHEMA_V1, "ironforge.context.lock/v1");
        assert_eq!(
            BUILD_TRUST_BUNDLE_PREDICATE_V1,
            "https://ironforge.dev/BuildTrustBundle/v1"
        );
        assert_eq!(PROOF_LOCK_SCHEMA_V1, "ironforge.proof.lock/v1");
        assert_eq!(INTENTSEAL_SCHEMA, "intentseal/v1");
        assert_eq!(IN_TOTO_STATEMENT_V1, "https://in-toto.io/Statement/v1");
        assert_eq!(DSSE_IN_TOTO_PAYLOAD_TYPE, "application/vnd.in-toto+json");
        assert_eq!(
            OCSF_OBSERVED_EDGE_SCHEMA_V1,
            "ocsf.bulkhead.observed_edge/v1"
        );
    }

    #[test]
    fn golden_build_trust_bundle_jcs_dsse_and_agent_checksum() {
        let plane_b_sk = SigningKey::from_bytes(&[0x33; 32]);
        let plane_b_vk = plane_b_sk.verifying_key();
        assert_eq!(hex::encode(plane_b_vk.to_bytes()), PLANE_B_PK_HEX);
        assert_eq!(compute_keyid(&plane_b_vk), PLANE_B_KEYID);

        let stmt = golden_bundle_statement();
        let jcs = canonicalize_jcs(&stmt).expect("bundle JCS");
        assert_eq!(jcs.len(), 2213);
        assert_eq!(jcs, GOLDEN_BUNDLE_JCS);

        let digest = compute_bundle_digest(&stmt).expect("bundle digest");
        assert_eq!(digest, GOLDEN_BUNDLE_DIGEST);

        let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, jcs.as_bytes());
        assert_eq!(
            hex::encode(blake3::hash(&pae).as_bytes()),
            GOLDEN_PAE_BLAKE3
        );

        let envelope = sign_bundle_dsse(&stmt, &plane_b_sk).expect("sign DSSE");
        assert_eq!(envelope.payload_type, DSSE_IN_TOTO_PAYLOAD_TYPE);
        assert_eq!(envelope.payload.len(), 2952);
        assert_eq!(envelope.signatures.len(), 1);
        assert_eq!(envelope.signatures[0].keyid, PLANE_B_KEYID);
        assert_eq!(envelope.signatures[0].sig, GOLDEN_DSSE_SIG);

        // Verify DSSE envelope strictly.
        let mut resolver = StaticDsseKeyResolver::new();
        let inserted_id = resolver.insert_verifying_key(plane_b_vk.to_bytes());
        assert_eq!(inserted_id, PLANE_B_KEYID);

        let verified = verify_bundle_dsse(&envelope, &resolver).expect("verify DSSE");
        assert_eq!(verified.bundle_digest, GOLDEN_BUNDLE_DIGEST);
        assert_eq!(verified.verified_keyids, vec![PLANE_B_KEYID.to_string()]);
        assert_eq!(verified.statement, stmt);

        // Verify deterministic mcp_root and agent_checksum golden vectors.
        let mcp_root =
            compute_mcp_root(&stmt.predicate.caplock_handoff.pinned_mcp_manifests).expect("mcp");
        assert_eq!(mcp_root, GOLDEN_MCP_ROOT);

        let model_id = &stmt.predicate.cognitive_slsa.allowed_model_digests[0];
        let agent_checksum = compute_agent_checksum(&stmt, model_id).expect("agent_checksum");
        assert_eq!(agent_checksum, GOLDEN_AGENT_CHECKSUM);
    }

    #[test]
    fn dsse_rejects_tampering_wrong_payload_type_and_untrusted_keys() {
        let plane_b_sk = SigningKey::from_bytes(&[0x33; 32]);
        let stmt = golden_bundle_statement();
        let envelope = sign_bundle_dsse(&stmt, &plane_b_sk).expect("sign DSSE");

        let mut resolver = StaticDsseKeyResolver::new();
        resolver.insert_verifying_key(plane_b_sk.verifying_key().to_bytes());

        // Wrong payloadType rejected
        let mut wrong_type = envelope.clone();
        wrong_type.payload_type = "application/json".to_string();
        assert!(matches!(
            verify_bundle_dsse(&wrong_type, &resolver),
            Err(ProtocolError::InvalidPayloadType { .. })
        ));

        // Tampered payload rejected
        let mut tampered = envelope.clone();
        let mut payload_bytes = tampered.payload.into_bytes();
        payload_bytes[10] = if payload_bytes[10] == b'A' {
            b'B'
        } else {
            b'A'
        };
        tampered.payload = String::from_utf8(payload_bytes).unwrap();
        assert!(matches!(
            verify_bundle_dsse(&tampered, &resolver),
            Err(ProtocolError::SignatureVerificationFailed)
        ));

        // Untrusted key rejected
        let empty_resolver = StaticDsseKeyResolver::new();
        assert!(matches!(
            verify_bundle_dsse(&envelope, &empty_resolver),
            Err(ProtocolError::NoTrustedSignature)
        ));

        // Spoofed keyid mapping rejected
        let mut spoofed_resolver = StaticDsseKeyResolver::new();
        spoofed_resolver.insert_key_with_id(PLANE_B_KEYID, [0x99; 32]);
        assert!(matches!(
            verify_bundle_dsse(&envelope, &spoofed_resolver),
            Err(ProtocolError::KeyIdMismatch { .. })
        ));
    }

    #[test]
    fn observed_edge_v1_roundtrip_ndjson_and_validation() {
        let edge = ObservedEdgeV1 {
            schema: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_string(),
            ocsf_version: OCSF_VERSION_V1_3_0.to_string(),
            class_uid: OCSF_CLASS_NETWORK_ACTIVITY,
            trace_id: "0123456789abcdef0123456789abcdef".to_string(),
            observed_at_ms: 1_798_234_810_500,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_string(),
            source_proc: "/app/payments-api".to_string(),
            source_elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_string()),
            source_entry_hint: Some("POST /v2/refund".to_string()),
            sink_uri: "kafka://ledger-events.acme.internal:9092/refunds".to_string(),
            sink_kind: ObservedSinkKind::AsyncBus,
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_string()),
            taint_c: 0x0000_000b,
            taint_i: 0x0009,
            count: 42,
            first_seen_ms: 1_798_234_800_000,
            last_seen_ms: 1_798_234_810_500,
            matches_bundle_baseline: false,
            reproducer_ref: Some("oci://registry.acme/reproducers/refund-01".to_string()),
        };

        edge.validate().expect("valid observed edge");

        // NDJSON roundtrip
        let ndjson =
            encode_observed_edges_ndjson(std::slice::from_ref(&edge)).expect("ndjson encode");
        assert!(ndjson.contains("\"sink_kind\":\"ASYNC_BUS\""));
        let parsed = parse_observed_edges(&ndjson).expect("ndjson decode");
        assert_eq!(parsed, vec![edge.clone()]);

        // Verify all 8 ObservedSinkKind wire names match the OCSF ObservedEdge v1 wire contract.
        let sink_variants = [
            (ObservedSinkKind::NetworkTls, "\"NETWORK_TLS\""),
            (ObservedSinkKind::NetworkTcp, "\"NETWORK_TCP\""),
            (ObservedSinkKind::FileRead, "\"FILE_READ\""),
            (ObservedSinkKind::FileWrite, "\"FILE_WRITE\""),
            (ObservedSinkKind::IpcPipe, "\"IPC_PIPE\""),
            (ObservedSinkKind::MemfdExec, "\"MEMFD_EXEC\""),
            (ObservedSinkKind::CloudApi, "\"CLOUD_API\""),
            (ObservedSinkKind::AsyncBus, "\"ASYNC_BUS\""),
        ];
        for (variant, expected_json) in sink_variants {
            assert_eq!(serde_json::to_string(&variant).unwrap(), expected_json);
        }

        // JSON array parsing
        let array_json = serde_json::to_string(&vec![edge.clone()]).expect("array json");
        let parsed_arr = parse_observed_edges(&array_json).expect("array decode");
        assert_eq!(parsed_arr, vec![edge.clone()]);

        // Reject invalid lineage_hex (uppercase / wrong length)
        let mut bad_lineage = edge.clone();
        bad_lineage.lineage_hex = Some("0194B8F27C417E200000000B0009B74B".to_string());
        assert!(matches!(
            bad_lineage.validate(),
            Err(ProtocolError::InvalidHexField {
                field: "lineage_hex",
                ..
            })
        ));

        // Reject last_seen_ms < first_seen_ms
        let mut bad_time = edge;
        bad_time.last_seen_ms = bad_time.first_seen_ms - 1;
        assert!(matches!(
            bad_time.validate(),
            Err(ProtocolError::InvalidObservedEdge(_))
        ));
    }

    #[test]
    fn context_lock_v1_validation_and_mcp_map_bridge() {
        let lock = ContextLockV1 {
            schema: CONTEXT_LOCK_SCHEMA_V1.to_string(),
            repo_root_digest: blake3_digest(b"repo-root"),
            rules_files: vec![RulesFileLock {
                path: ".cursorrules".to_string(),
                tr39_stripped: true,
                stripped_codepoints_rejected: DEFAULT_REJECTED_CODEPOINT_CLASSES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                markdown_external_img_uris: DEFAULT_MARKDOWN_IMG_POLICY.to_string(),
                digest: blake3_digest(b"clean-rules"),
            }],
            build_control_files: BuildControlFilesLock {
                policy: DEFAULT_BUILD_CONTROL_POLICY.to_string(),
                globs: DEFAULT_BUILD_CONTROL_GLOBS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                tree_digest: blake3_digest(b"build-tree"),
            },
            mcp_servers: vec![McpServerPin {
                name: "mcp://github-readonly".to_string(),
                transport: "streamable-http+mtls".to_string(),
                spiffe_id: "spiffe://acme.prod/mcp/github-ro".to_string(),
                tools_list_merkle_root: blake3_digest(b"github-tools"),
                allowed_data_taint: "I_UNTRUSTED".to_string(),
            }],
            coding_models: vec![CodingModelPin {
                provider: "anthropic".to_string(),
                model_id: "anthropic:claude-opus-5.5@sha256:77b2000000000000000000000000000000000000000000000000000000000001".to_string(),
                openssf_oms_bundle: "rekor://logIndex/492817201".to_string(),
            }],
            pkggate_policy: PkgGatePolicy::default(),
        };

        lock.validate().expect("valid context.lock");
        let jcs = lock.to_canonical_jcs().expect("context.lock JCS");
        assert!(jcs.contains("\"schema\":\"ironforge.context.lock/v1\""));
        assert!(is_valid_prefixed_digest(
            &lock.compute_digest().expect("digest"),
            BLAKE3_PREFIX
        ));
        assert_eq!(lock.pinned_mcp_manifests_map().len(), 1);
    }

    #[test]
    fn proof_lock_v1_validates_tiers_and_bans_ai_authored_specs() {
        let valid = ProofLockV1 {
            schema: PROOF_LOCK_SCHEMA_V1.to_string(),
            commit_sha: "a94f82c1e099ab1234567890fedcba9876543210".to_string(),
            spec_authority_policy: SPEC_AUTHORITY_POLICY_NO_AI.to_string(),
            entries: vec![
                ProofLockEntry {
                    target_id: "barrier::authz::verify_tenant_scope".to_string(),
                    target_ast_digest: blake3_digest(b"ast-authz"),
                    tier: ProofTier::Tier1BehavioralAndMutantPoc,
                    spec_origin: SpecOrigin {
                        kind: SpecOriginKind::IntentSealHumanSpec,
                        spec_digest: blake3_digest(b"human-spec"),
                        intentseal_rekor_uuid: Some("24296fb24b8ad77a".to_string()),
                    },
                    vacuity_kill_ratio: Some("44/44 (100.0%)".to_string()),
                    magic_literal_audit: Some(MagicLiteralAuditStatus::Clean),
                    mutant_poc_runs: Some(180),
                    mutant_bypass_count: Some(0),
                    benign_differential_divergence: Some(0.0),
                    certificate_format: None,
                    certificate_digest: None,
                    precondition_shims_emitted: None,
                    offline_check_ms: None,
                },
                ProofLockEntry {
                    target_id: "crate::tier0_http_parser::parse_frame".to_string(),
                    target_ast_digest: blake3_digest(b"ast-parser"),
                    tier: ProofTier::Tier2OptionalPluginAutoverus,
                    spec_origin: SpecOrigin {
                        kind: SpecOriginKind::VertWasmReferenceOracle,
                        spec_digest: blake3_digest(b"vert-oracle"),
                        intentseal_rekor_uuid: None,
                    },
                    vacuity_kill_ratio: None,
                    magic_literal_audit: None,
                    mutant_poc_runs: None,
                    mutant_bypass_count: None,
                    benign_differential_divergence: None,
                    certificate_format: Some("alethe-carcara-v1".to_string()),
                    certificate_digest: Some(blake3_digest(b"carcara-cert")),
                    precondition_shims_emitted: Some(true),
                    offline_check_ms: Some(14),
                },
            ],
        };

        valid.validate().expect("valid proof.lock");
        let proof_ref = valid.to_proof_lock_ref().expect("proof ref");
        assert!(proof_ref.verified);
        assert!(is_valid_prefixed_digest(&proof_ref.digest, BLAKE3_PREFIX));

        // Hard ban on AI-authored specs!
        let mut forbidden = valid.clone();
        forbidden.entries[0].spec_origin.kind = SpecOriginKind::AiAuthored;
        assert!(matches!(
            forbidden.validate(),
            Err(ProtocolError::ForbiddenAiAuthoredSpec { .. })
        ));

        // Non-zero mutant bypass rejected!
        let mut bypassed = valid;
        bypassed.entries[0].mutant_bypass_count = Some(1);
        assert!(matches!(
            bypassed.validate(),
            Err(ProtocolError::InvalidProofLockEntry { .. })
        ));
    }

    #[test]
    fn cyclonedx_16_spdx_30_ai_and_eu_cra_compliance_report() {
        let sbom = CycloneDx16Builder::new(
            "payments-api",
            "4.12.0",
            "2026-12-25T22:00:00Z",
            "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b",
        )
        .with_root_purl("pkg:oci/payments-api@v4.12.0")
        .add_component(CycloneDxComponent {
            component_type: "library".to_string(),
            bom_ref: None,
            name: "openssl".to_string(),
            version: "3.0.11".to_string(),
            scope: None,
            purl: Some("pkg:deb/debian/openssl@3.0.11".to_string()),
            hashes: vec![CycloneDxHash {
                alg: "SHA-256".to_string(),
                content: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
            }],
            properties: vec![CycloneDxProperty {
                name: "pkggate:age_days".to_string(),
                value: "180".to_string(),
            }],
        })
        .build();

        let sbom_ref = sbom.sbom_ref().expect("sbom_ref");
        assert!(sbom_ref.starts_with("cyclonedx-1.6://blake3:"));
        assert_eq!(sbom_ref.len(), "cyclonedx-1.6://".len() + 71);

        let aibom = Spdx30AiBomBuilder::new(
            "payments-api-aibom",
            "https://ironforge.dev/spdx/payments-api/v4.12.0",
            "2026-12-25T22:00:00Z",
            blake3_digest(b"context-lock-root"),
            blake3_digest(b"tr39-prompt-digest"),
        )
        .add_ai_package(Spdx30AiPackage {
            spdx_id: "urn:spdx:ironforge:ai-model:0".to_string(),
            element_type: "ai_AIPackage".to_string(),
            provider: "anthropic".to_string(),
            model_id: "anthropic:claude-opus-5.5@sha256:77b2000000000000000000000000000000000000000000000000000000000001".to_string(),
            openssf_oms_bundle: "rekor://logIndex/492817201".to_string(),
            autonomy_type: "PLANE_A_UNTRUSTED_SANDBOX".to_string(),
        })
        .build();

        let aibom_ref = aibom.aibom_ref().expect("aibom_ref");
        assert!(aibom_ref.starts_with("spdx-3.0-ai://blake3:"));
        assert_eq!(aibom_ref.len(), "spdx-3.0-ai://".len() + 71);

        let dossier = build_eu_cra_dossier(
            &sbom,
            &aibom,
            CONTINUOUS_BOUNDARY_DELTA_MONOTONIC,
            "24296fb24b8ad77a000000000000000000000000000000000000000000000001",
        )
        .expect("dossier");
        assert_eq!(dossier.regulation, EU_CRA_REGULATION_ID);
        assert_eq!(dossier.sbom_ref, sbom_ref);
        assert_eq!(dossier.aibom_ref, aibom_ref);

        // Evaluate golden bundle statement -> must be CE-marking ready.
        let mut stmt = golden_bundle_statement();
        let report = evaluate_eu_cra_compliance(&stmt).expect("compliance report");
        assert!(report.ce_marking_ready);
        assert_eq!(report.checks.len(), 6);
        assert!(report.checks.iter().all(|c| c.passed));

        // Unratified boundary expansion flips ce_marking_ready to false.
        stmt.predicate.eu_cra_2027_dossier.continuous_boundary_delta =
            CONTINUOUS_BOUNDARY_DELTA_VIOLATION.to_string();
        let failed_report = evaluate_eu_cra_compliance(&stmt).expect("failed compliance report");
        assert!(!failed_report.ce_marking_ready);
        assert!(!failed_report.checks[0].passed);
    }

    #[test]
    fn dsse_multi_signature_and_digest_helpers() {
        let plane_b_sk = SigningKey::from_bytes(&[0x33; 32]);
        let cosigner_sk = SigningKey::from_bytes(&[0x44; 32]);
        let stmt = golden_bundle_statement();

        let mut env = sign_bundle_dsse(&stmt, &plane_b_sk).expect("sign");
        add_dsse_signature(&mut env, &cosigner_sk).expect("cosign");
        assert_eq!(env.signatures.len(), 2);

        // Resolver trusting only the cosigner still verifies cleanly.
        let mut cosigner_only = StaticDsseKeyResolver::new();
        let cosigner_id =
            cosigner_only.insert_verifying_key(cosigner_sk.verifying_key().to_bytes());
        let verified = verify_bundle_dsse(&env, &cosigner_only).expect("verify cosigner");
        assert_eq!(verified.verified_keyids, vec![cosigner_id]);

        // SHA-256 empty string check + order-independent Merkle root check.
        assert_eq!(
            sha256_digest(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            blake3_merkle_root(&["b", "a", "c"]),
            blake3_merkle_root(&["c", "b", "a"])
        );
        assert_ne!(blake3_merkle_root(&[]), blake3_merkle_root(&[""]));
    }

    #[test]
    fn sbm_manifest_v1_and_spdx_from_context_lock() {
        let mut sbm = SbmManifestV1::new("a94f82c1e099ab1234567890fedcba9876543210");
        sbm.entries.push(SbmEntry {
            id: "entry::refund".to_string(),
            trust_zone: "EXTERNAL_OR_MCP".to_string(),
            route: "POST /v2/refund".to_string(),
            file: "src/refund.rs".to_string(),
        });
        sbm.sinks.push(SbmSink {
            id: "sink::iam".to_string(),
            tier: SinkTier::Tier0Iam,
            resource: "aws:iam:AssumeRole".to_string(),
            iac_arn: "arn:aws:iam::123456789012:role/LedgerWrite".to_string(),
        });
        sbm.unguarded_flows.push(SbmUnguardedFlow {
            entry_id: "entry::refund".to_string(),
            sink_id: "sink::iam".to_string(),
            source_kind: FlowSourceKind::OtelRuntime,
        });
        assert!(SinkTier::Tier0Iam.is_tier0());
        assert!(!SinkTier::Tier1Standard.is_tier0());
        assert_eq!(SinkTier::Tier0Iam.as_datalog_symbol(), "TIER0_IAM");
        let sbm_jcs = sbm.to_canonical_jcs().expect("sbm jcs");
        assert!(sbm_jcs.contains("\"source_kind\":\"otel_runtime\""));
        assert!(is_valid_prefixed_digest(
            &sbm.compute_digest().expect("sbm digest"),
            BLAKE3_PREFIX
        ));

        let lock = ContextLockV1 {
            schema: CONTEXT_LOCK_SCHEMA_V1.to_string(),
            repo_root_digest: blake3_digest(b"repo"),
            rules_files: Vec::new(),
            build_control_files: BuildControlFilesLock {
                policy: DEFAULT_BUILD_CONTROL_POLICY.to_string(),
                globs: vec!["Makefile".to_string()],
                tree_digest: blake3_digest(b"tree"),
            },
            mcp_servers: vec![McpServerPin {
                name: "mcp://jira".to_string(),
                transport: "streamable-http+mtls".to_string(),
                spiffe_id: "spiffe://acme.prod/mcp/jira".to_string(),
                tools_list_merkle_root: blake3_digest(b"jira-tools"),
                allowed_data_taint: "I_UNTRUSTED".to_string(),
            }],
            coding_models: vec![CodingModelPin {
                provider: "anthropic".to_string(),
                model_id: "anthropic:claude-opus-5.5@sha256:77b2".to_string(),
                openssf_oms_bundle: "rekor://logIndex/492817201".to_string(),
            }],
            pkggate_policy: PkgGatePolicy::default(),
        };
        let aibom = Spdx30AiBomBuilder::from_context_lock(
            "payments-api-aibom",
            "https://ironforge.dev/spdx/payments-api/v4.12.0",
            "2026-12-25T22:00:00Z",
            &lock,
            blake3_digest(b"tr39"),
        )
        .build();
        assert_eq!(aibom.ai_packages.len(), 1);
        assert_eq!(aibom.mcp_tools.len(), 1);
        assert!(aibom
            .aibom_ref()
            .unwrap()
            .starts_with("spdx-3.0-ai://blake3:"));
    }

    #[test]
    fn context_lock_v1_rejects_absolute_and_traversal_rules_paths() {
        for bad_path in [
            "/etc/hostname",
            "../outside.md",
            "rules/../../etc/passwd",
            "C:\\Windows\\win.ini",
            "",
        ] {
            let lock = ContextLockV1 {
                schema: CONTEXT_LOCK_SCHEMA_V1.to_string(),
                repo_root_digest: blake3_digest(b"repo"),
                rules_files: vec![RulesFileLock {
                    path: bad_path.to_string(),
                    tr39_stripped: true,
                    stripped_codepoints_rejected: vec!["BIDI_OVERRIDE".to_string()],
                    markdown_external_img_uris: DEFAULT_MARKDOWN_IMG_POLICY.to_string(),
                    digest: blake3_digest(b"rules"),
                }],
                build_control_files: BuildControlFilesLock {
                    policy: DEFAULT_BUILD_CONTROL_POLICY.to_string(),
                    globs: vec!["Makefile".to_string()],
                    tree_digest: blake3_digest(b"tree"),
                },
                mcp_servers: Vec::new(),
                coding_models: Vec::new(),
                pkggate_policy: PkgGatePolicy::default(),
            };
            assert!(
                matches!(lock.validate(), Err(ProtocolError::InvalidContextLock(_))),
                "expected InvalidContextLock for `{bad_path}`"
            );
        }
    }

    #[test]
    fn dsse_multi_sig_key_rotation_fallback_dedup_and_malleability() {
        use base64::Engine as _;

        let old_sk = SigningKey::from_bytes(&[0x33; 32]);
        let new_sk = SigningKey::from_bytes(&[0x44; 32]);
        let stmt = golden_bundle_statement();

        // 1. Key rotation fallback: old_sk signature corrupted/retired, new_sk signature valid!
        let mut env = sign_bundle_dsse(&stmt, &old_sk).expect("sign old");
        add_dsse_signature(&mut env, &new_sk).expect("cosign new");
        // Corrupt the first signature (old key) while keeping both keys in the resolver.
        env.signatures[0].sig = base64::engine::general_purpose::STANDARD.encode([0xAAu8; 64]);

        let mut both_resolver = StaticDsseKeyResolver::new();
        both_resolver.insert_verifying_key(old_sk.verifying_key().to_bytes());
        let new_keyid = both_resolver.insert_verifying_key(new_sk.verifying_key().to_bytes());

        let verified = verify_bundle_dsse(&env, &both_resolver)
            .expect("valid rotated signature must succeed even if earlier trusted sig is corrupt");
        assert_eq!(verified.verified_keyids, vec![new_keyid.clone()]);

        // 2. Duplicate valid signature from same key is deduplicated in verified_keyids.
        let mut dup_env = sign_bundle_dsse(&stmt, &new_sk).expect("sign new");
        add_dsse_signature(&mut dup_env, &new_sk).expect("duplicate sig");
        assert_eq!(dup_env.signatures.len(), 2);
        let dedup = verify_bundle_dsse(&dup_env, &both_resolver).expect("dedup verify");
        assert_eq!(dedup.verified_keyids, vec![new_keyid]);

        // 3. Malleable Ed25519 (R, S + L) signature in DSSE rejected by verify_strict!
        const ED25519_L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut mal_env = sign_bundle_dsse(&stmt, &old_sk).expect("sign");
        let mut raw_sig = base64::engine::general_purpose::STANDARD
            .decode(&mal_env.signatures[0].sig)
            .expect("decode");
        let mut carry: u16 = 0;
        for i in 0..32 {
            let sum = u16::from(raw_sig[32 + i]) + u16::from(ED25519_L_LE[i]) + carry;
            raw_sig[32 + i] = (sum & 0xFF) as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        mal_env.signatures[0].sig = base64::engine::general_purpose::STANDARD.encode(&raw_sig);
        assert!(matches!(
            verify_bundle_dsse(&mal_env, &both_resolver),
            Err(ProtocolError::SignatureVerificationFailed)
        ));

        // 4. Empty signatures, invalid base64 payload, and short 63-byte signature rejected.
        let mut empty_sigs = sign_bundle_dsse(&stmt, &old_sk).expect("sign");
        empty_sigs.signatures.clear();
        assert!(matches!(
            verify_bundle_dsse(&empty_sigs, &both_resolver),
            Err(ProtocolError::EmptySignatures)
        ));

        let mut bad_payload = sign_bundle_dsse(&stmt, &old_sk).expect("sign");
        bad_payload.payload = "!!!not-base64!!!".to_string();
        assert!(matches!(
            verify_bundle_dsse(&bad_payload, &both_resolver),
            Err(ProtocolError::InvalidBase64(_))
        ));

        let mut short_sig = sign_bundle_dsse(&stmt, &old_sk).expect("sign");
        short_sig.signatures[0].sig = base64::engine::general_purpose::STANDARD.encode([0u8; 63]);
        assert!(matches!(
            verify_bundle_dsse(&short_sig, &both_resolver),
            Err(ProtocolError::InvalidBase64(_))
        ));
    }

    #[test]
    fn observed_edge_v1_empty_malformed_and_boundary_inputs() {
        // Empty / whitespace / empty JSON array all return empty Vec cleanly.
        assert!(parse_observed_edges("").expect("empty").is_empty());
        assert!(parse_observed_edges("   \n\t\r\n  ")
            .expect("whitespace")
            .is_empty());
        assert!(parse_observed_edges("[]").expect("empty array").is_empty());
        assert_eq!(encode_observed_edges_ndjson(&[]).expect("empty encode"), "");

        // Malformed inputs fail cleanly with Json error.
        assert!(matches!(
            parse_observed_edges("[{broken"),
            Err(ProtocolError::Json(_))
        ));
        assert!(matches!(
            parse_observed_edges("{not valid json}\n"),
            Err(ProtocolError::Json(_))
        ));

        let base_edge = ObservedEdgeV1 {
            schema: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_string(),
            ocsf_version: OCSF_VERSION_V1_3_0.to_string(),
            class_uid: OCSF_CLASS_PROCESS_ACTIVITY,
            trace_id: "0123456789abcdef0123456789abcdef".to_string(),
            observed_at_ms: 1_798_234_810_500,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-01".to_string(),
            source_proc: "/app/api".to_string(),
            source_elf_build_id: None,
            source_entry_hint: None,
            sink_uri: "file:/etc/shadow".to_string(),
            sink_kind: ObservedSinkKind::FileRead,
            lineage_hex: None,
            taint_c: 0,
            taint_i: 0,
            count: 1,
            first_seen_ms: 1000,
            last_seen_ms: 1000, // exact equality boundary passes!
            matches_bundle_baseline: true,
            reproducer_ref: None,
        };
        base_edge.validate().expect("equal timestamps valid");

        // NDJSON with blank lines parses cleanly.
        let line = base_edge.to_canonical_jcs().expect("jcs");
        let parsed = parse_observed_edges(&format!("\n{line}\n\n{line}\n")).expect("ndjson");
        assert_eq!(parsed.len(), 2);

        // Field validation failures: wrong schema, bad trace_id, empty proc/sink, count == 0.
        let mut bad_schema = base_edge.clone();
        bad_schema.schema = "ocsf.other/v1".to_string();
        assert!(matches!(
            bad_schema.validate(),
            Err(ProtocolError::InvalidSchema { .. })
        ));

        let mut bad_trace = base_edge.clone();
        bad_trace.trace_id = "short".to_string();
        assert!(matches!(
            bad_trace.validate(),
            Err(ProtocolError::InvalidHexField {
                field: "trace_id",
                ..
            })
        ));

        let mut zero_count = base_edge.clone();
        zero_count.count = 0;
        assert!(matches!(
            zero_count.validate(),
            Err(ProtocolError::InvalidObservedEdge(_))
        ));

        let mut empty_sink = base_edge;
        empty_sink.sink_uri.clear();
        assert!(matches!(
            empty_sink.validate(),
            Err(ProtocolError::InvalidObservedEdge(_))
        ));
    }

    #[test]
    fn cyclonedx_and_spdx_empty_large_and_order_independent_determinism() {
        // Empty CycloneDX 1.6 SBOM & SPDX 3.0 AI-BOM.
        let empty_sbom = CycloneDx16Builder::new(
            "empty-svc",
            "0.0.1",
            "2026-12-25T22:00:00Z",
            "urn:uuid:0194b8f2-7c41-7e20-9a11-4d3e8f2a901b",
        )
        .build();
        assert_eq!(
            empty_sbom.serial_number,
            "urn:uuid:0194b8f2-7c41-7e20-9a11-4d3e8f2a901b"
        );
        assert!(empty_sbom.components.is_empty());
        assert!(empty_sbom
            .sbom_ref()
            .expect("ref")
            .starts_with("cyclonedx-1.6://blake3:"));

        let empty_aibom = Spdx30AiBomBuilder::new(
            "empty-aibom",
            "https://ironforge.dev/spdx/empty/0.0.1",
            "2026-12-25T22:00:00Z",
            blake3_digest(b"root"),
            blake3_digest(b"tr39"),
        )
        .build();
        assert!(empty_aibom.ai_packages.is_empty());
        assert!(empty_aibom.mcp_tools.is_empty());
        assert!(empty_aibom
            .aibom_ref()
            .expect("ref")
            .starts_with("spdx-3.0-ai://blake3:"));

        // Large (500-component) CycloneDX 1.6 SBOM: forward vs reversed insertion -> identical digest!
        let mut b_fwd = CycloneDx16Builder::new(
            "mega-svc",
            "2.0.0",
            "2026-12-25T22:00:00Z",
            "0194b8f2-7c41-7e20-9a11-4d3e8f2a9999",
        );
        let mut b_rev = CycloneDx16Builder::new(
            "mega-svc",
            "2.0.0",
            "2026-12-25T22:00:00Z",
            "0194b8f2-7c41-7e20-9a11-4d3e8f2a9999",
        );
        let make_comp = |i: usize| CycloneDxComponent {
            component_type: "library".to_string(),
            bom_ref: None,
            name: format!("pkg-{i:04}"),
            version: format!("1.{}.0", i % 10),
            scope: None,
            purl: Some(format!("pkg:cargo/pkg-{i:04}@1.{}.0", i % 10)),
            hashes: Vec::new(),
            properties: Vec::new(),
        };
        for i in 0..500 {
            b_fwd = b_fwd.add_component(make_comp(i));
        }
        for i in (0..500).rev() {
            b_rev = b_rev.add_component(make_comp(i));
        }
        let sbom_fwd = b_fwd.build();
        let sbom_rev = b_rev.build();
        assert_eq!(sbom_fwd.components.len(), 500);
        assert_eq!(sbom_fwd.sbom_ref().unwrap(), sbom_rev.sbom_ref().unwrap());

        // SPDX 3.0 AI-BOM from ContextLockV1 with models/MCPs in reversed order -> identical aibom_ref!
        let models = vec![
            CodingModelPin {
                provider: "anthropic".to_string(),
                model_id: "anthropic:claude-a@sha256:0001".to_string(),
                openssf_oms_bundle: "rekor://1".to_string(),
            },
            CodingModelPin {
                provider: "openai".to_string(),
                model_id: "openai:gpt-z@sha256:0002".to_string(),
                openssf_oms_bundle: "rekor://2".to_string(),
            },
        ];
        let mcps = vec![
            McpServerPin {
                name: "mcp://alpha".to_string(),
                transport: "mtls".to_string(),
                spiffe_id: "spiffe://acme/alpha".to_string(),
                tools_list_merkle_root: blake3_digest(b"a"),
                allowed_data_taint: "I_UNTRUSTED".to_string(),
            },
            McpServerPin {
                name: "mcp://zeta".to_string(),
                transport: "mtls".to_string(),
                spiffe_id: "spiffe://acme/zeta".to_string(),
                tools_list_merkle_root: blake3_digest(b"z"),
                allowed_data_taint: "I_UNTRUSTED".to_string(),
            },
        ];
        let lock_fwd = ContextLockV1 {
            schema: CONTEXT_LOCK_SCHEMA_V1.to_string(),
            repo_root_digest: blake3_digest(b"root"),
            rules_files: Vec::new(),
            build_control_files: BuildControlFilesLock {
                policy: DEFAULT_BUILD_CONTROL_POLICY.to_string(),
                globs: vec!["Makefile".to_string()],
                tree_digest: blake3_digest(b"tree"),
            },
            mcp_servers: mcps.clone(),
            coding_models: models.clone(),
            pkggate_policy: PkgGatePolicy::default(),
        };
        let mut lock_rev = lock_fwd.clone();
        lock_rev.coding_models.reverse();
        lock_rev.mcp_servers.reverse();

        let ai_fwd = Spdx30AiBomBuilder::from_context_lock(
            "aibom",
            "https://ironforge.dev/spdx/x",
            "2026-12-25T22:00:00Z",
            &lock_fwd,
            blake3_digest(b"tr39"),
        )
        .build();
        let ai_rev = Spdx30AiBomBuilder::from_context_lock(
            "aibom",
            "https://ironforge.dev/spdx/x",
            "2026-12-25T22:00:00Z",
            &lock_rev,
            blake3_digest(b"tr39"),
        )
        .build();
        assert_eq!(ai_fwd, ai_rev);
        assert_eq!(ai_fwd.aibom_ref().unwrap(), ai_rev.aibom_ref().unwrap());

        // evaluate_eu_cra_compliance rejects invalid statement (empty subject / wrong _type).
        let mut empty_subj = golden_bundle_statement();
        empty_subj.subject.clear();
        assert!(matches!(
            evaluate_eu_cra_compliance(&empty_subj),
            Err(ProtocolError::EmptySubjects)
        ));
    }

    #[test]
    fn context_lock_proof_lock_and_agent_checksum_corner_cases() {
        // ContextLockV1 rejects duplicate MCP server names, trailing slash, control chars.
        let mut dup_mcp_lock = ContextLockV1 {
            schema: CONTEXT_LOCK_SCHEMA_V1.to_string(),
            repo_root_digest: blake3_digest(b"repo"),
            rules_files: vec![RulesFileLock {
                path: "rules/".to_string(),
                tr39_stripped: true,
                stripped_codepoints_rejected: Vec::new(),
                markdown_external_img_uris: DEFAULT_MARKDOWN_IMG_POLICY.to_string(),
                digest: blake3_digest(b"r"),
            }],
            build_control_files: BuildControlFilesLock {
                policy: DEFAULT_BUILD_CONTROL_POLICY.to_string(),
                globs: vec!["Makefile".to_string()],
                tree_digest: blake3_digest(b"tree"),
            },
            mcp_servers: Vec::new(),
            coding_models: Vec::new(),
            pkggate_policy: PkgGatePolicy::default(),
        };
        assert!(matches!(
            dup_mcp_lock.validate(),
            Err(ProtocolError::InvalidContextLock(_))
        ));

        dup_mcp_lock.rules_files[0].path = "rules\n.md".to_string();
        assert!(matches!(
            dup_mcp_lock.validate(),
            Err(ProtocolError::InvalidContextLock(_))
        ));

        dup_mcp_lock.rules_files[0].path = ".cursorrules".to_string();
        let mcp = McpServerPin {
            name: "mcp://dup".to_string(),
            transport: "mtls".to_string(),
            spiffe_id: "spiffe://acme/dup".to_string(),
            tools_list_merkle_root: blake3_digest(b"tools"),
            allowed_data_taint: "I_UNTRUSTED".to_string(),
        };
        dup_mcp_lock.mcp_servers = vec![mcp.clone(), mcp];
        assert!(matches!(
            dup_mcp_lock.validate(),
            Err(ProtocolError::InvalidContextLock(_))
        ));

        // ProofLockV1 rejects empty commit_sha, empty target_id, and NaN divergence in JCS!
        let mut pl = ProofLockV1 {
            schema: PROOF_LOCK_SCHEMA_V1.to_string(),
            commit_sha: "".to_string(),
            spec_authority_policy: SPEC_AUTHORITY_POLICY_NO_AI.to_string(),
            entries: Vec::new(),
        };
        assert!(matches!(
            pl.validate(),
            Err(ProtocolError::InvalidProofLockEntry { .. })
        ));
        pl.commit_sha = "a94f82c1e099ab1234567890fedcba9876543210".to_string();
        // Empty entries -> to_proof_lock_ref sets verified = false.
        assert!(!pl.to_proof_lock_ref().expect("ref").verified);

        pl.entries.push(ProofLockEntry {
            target_id: "target::1".to_string(),
            target_ast_digest: blake3_digest(b"ast"),
            tier: ProofTier::Tier1BehavioralAndMutantPoc,
            spec_origin: SpecOrigin {
                kind: SpecOriginKind::IntentSealHumanSpec,
                spec_digest: blake3_digest(b"spec"),
                intentseal_rekor_uuid: None,
            },
            vacuity_kill_ratio: Some("8/8 (100.0%)".to_string()),
            magic_literal_audit: Some(MagicLiteralAuditStatus::Clean),
            mutant_poc_runs: Some(100),
            mutant_bypass_count: Some(0),
            benign_differential_divergence: Some(f64::NAN),
            certificate_format: None,
            certificate_digest: None,
            precondition_shims_emitted: None,
            offline_check_ms: None,
        });
        assert!(matches!(
            pl.validate(),
            Err(ProtocolError::InvalidProofLockEntry { .. })
        ));
        assert!(matches!(
            pl.compute_digest(),
            Err(ProtocolError::Jcs(JcsError::NonFiniteNumber))
        ));

        // compute_agent_checksum handles sha256: prefix and rejects invalid/missing sha256.
        let mut stmt = golden_bundle_statement();
        let model = stmt.predicate.cognitive_slsa.allowed_model_digests[0].clone();
        let cs_plain = compute_agent_checksum(&stmt, &model).expect("plain");
        stmt.subject[0].digest.insert(
            "sha256".to_string(),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        );
        let cs_prefixed = compute_agent_checksum(&stmt, &model).expect("prefixed");
        assert_eq!(cs_plain, cs_prefixed);

        stmt.subject[0]
            .digest
            .insert("sha256".to_string(), "NOT_HEX".to_string());
        assert!(matches!(
            compute_agent_checksum(&stmt, &model),
            Err(ProtocolError::InvalidDigestFormat { .. })
        ));

        stmt.subject[0].digest.clear();
        assert!(matches!(
            compute_agent_checksum(&stmt, &model),
            Err(ProtocolError::MissingSubjectDigest("sha256"))
        ));
    }

    #[test]
    fn sarif_210_envelope_and_github_code_scanning_properties() {
        let mut builder = SarifRunBuilder::new("gate2-ledger")
            .with_version("0.2.0")
            .with_manifest_digest(blake3_digest(b"sbm-v1"));

        builder.add_finding(
            "LEDGER_BOUNDARY_EXPANSION_TIER0",
            None,
            "Unguarded Tier-0 expansion to aws:iam:AssumeRole",
            Some("./src\\api\\refund.rs"),
            Some(42),
            Some(5),
            "entry::refund->sink::iam",
        );

        let log = builder.build_log();
        assert_eq!(log.schema, SARIF_SCHEMA_URI_V2_1_0);
        assert_eq!(log.version, SARIF_VERSION_2_1_0);
        assert_eq!(log.runs.len(), 1);
        let run = &log.runs[0];
        assert_eq!(run.tool.driver.name, "IRONFORGE");
        assert_eq!(run.tool.driver.semantic_version, "0.2.0");
        assert_eq!(run.tool.driver.rules.len(), 1);
        assert_eq!(
            run.tool.driver.rules[0].id,
            "LEDGER_BOUNDARY_EXPANSION_TIER0"
        );
        let props = run.tool.driver.rules[0]
            .properties
            .as_ref()
            .expect("rule props");
        assert_eq!(props.security_severity, "9.5");
        assert_eq!(props.precision, "very-high");
        assert!(props.tags.contains(&"security".to_string()));

        assert_eq!(run.results.len(), 1);
        let res = &run.results[0];
        assert_eq!(res.level, SarifLevel::Error);
        assert_eq!(
            res.locations[0].physical_location.artifact_location.uri,
            "src/api/refund.rs"
        );
        assert_eq!(
            res.locations[0]
                .physical_location
                .artifact_location
                .uri_base_id,
            SARIF_SRCROOT_BASE_ID
        );
        let reg = res.locations[0].physical_location.region.as_ref().unwrap();
        assert_eq!(reg.start_line, 42);
        assert_eq!(reg.start_column, Some(5));
        assert_eq!(
            res.partial_fingerprints["primaryLocationLineHash"].len(),
            32
        );

        let pretty = log.to_json_pretty().expect("sarif json");
        let parsed: serde_json::Value = serde_json::from_str(&pretty).expect("valid json");
        assert_eq!(parsed["$schema"], SARIF_SCHEMA_URI_V2_1_0);
        assert_eq!(parsed["version"], "2.1.0");
    }

    #[test]
    fn sarif_rule_catalog_has_unique_ids_and_valid_severities() {
        let mut seen = std::collections::BTreeSet::new();
        for rule in IRONFORGE_SARIF_RULES {
            assert!(seen.insert(rule.id), "duplicate SARIF rule id: {}", rule.id);
            assert!(!rule.short_description.is_empty());
            assert!(!rule.full_description.is_empty());
            assert!(rule.tags.contains(&"security"));
            assert_eq!(lookup_sarif_rule(rule.id).map(|r| r.id), Some(rule.id));
        }
        assert!(seen.len() >= 45);
    }

    #[test]
    fn sarif_uri_normalization_strips_host_prefixes_and_backslashes() {
        assert_eq!(normalize_sarif_uri("./src/auth.rs"), "src/auth.rs");
        assert_eq!(
            normalize_sarif_uri("/abs/path/src/auth.rs"),
            "abs/path/src/auth.rs"
        );
        assert_eq!(normalize_sarif_uri("C:\\repo\\src\\a.rs"), "repo/src/a.rs");
        assert_eq!(normalize_sarif_uri("1:foo"), "1:foo");
        assert_eq!(normalize_sarif_uri("a:bar"), "a:bar");
        assert_eq!(normalize_sarif_uri("a/b/../c/./d.py"), "a/c/d.py");
        assert_eq!(normalize_sarif_uri(""), ".");
    }

    #[test]
    fn sarif_fingerprints_are_deterministic_and_sensitive_to_inputs() {
        let fp1 = compute_sarif_fingerprint("TR39_TAG_CHARS", ".cursorrules", Some(3), "U+E0061");
        let fp2 = compute_sarif_fingerprint("TR39_TAG_CHARS", ".cursorrules", Some(3), "U+E0061");
        let fp3 = compute_sarif_fingerprint("TR39_TAG_CHARS", ".cursorrules", Some(4), "U+E0061");
        let fp4 =
            compute_sarif_fingerprint("TR39_BIDI_OVERRIDE", ".cursorrules", Some(3), "U+E0061");
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);
        assert_ne!(fp1, fp4);
        assert_eq!(fp1.len(), 32);
    }

    #[test]
    fn sarif_results_are_deterministically_sorted_regardless_of_insertion_order() {
        let mut b1 = SarifRunBuilder::new("verify");
        b1.add_finding(
            "TR39_TAG_CHARS",
            None,
            "msg B",
            Some("z.md"),
            Some(10),
            None,
            "b",
        );
        b1.add_finding(
            "CI_PR_TARGET_CHECKOUT",
            None,
            "msg A",
            Some("a.yml"),
            Some(2),
            None,
            "a",
        );

        let mut b2 = SarifRunBuilder::new("verify");
        b2.add_finding(
            "CI_PR_TARGET_CHECKOUT",
            None,
            "msg A",
            Some("a.yml"),
            Some(2),
            None,
            "a",
        );
        b2.add_finding(
            "TR39_TAG_CHARS",
            None,
            "msg B",
            Some("z.md"),
            Some(10),
            None,
            "b",
        );

        assert_eq!(b1.build_log(), b2.build_log());
    }

    #[test]
    fn sarif_handles_zero_line_and_unknown_custom_rule_gracefully() {
        let mut b = SarifRunBuilder::new("gate1-cleanroom");
        b.add_finding(
            "CUSTOM_CHECK_RULE",
            Some(SarifSeverity::Low),
            "informational note",
            Some("Makefile"),
            Some(0),
            Some(0),
            "subj",
        );
        let log = b.build_log();
        assert_eq!(log.runs[0].tool.driver.rules.len(), 1);
        assert_eq!(log.runs[0].results[0].level, SarifLevel::Note);
        assert!(log.runs[0].results[0].locations[0]
            .physical_location
            .region
            .is_none());
    }

    #[test]
    fn sarif_severity_levels_and_scores_match_contract() {
        assert_eq!(SarifSeverity::Critical.level(), SarifLevel::Error);
        assert_eq!(SarifSeverity::Critical.security_severity(), "9.5");
        assert_eq!(SarifSeverity::Critical.precision(), "very-high");
        assert_eq!(SarifSeverity::High.level(), SarifLevel::Error);
        assert_eq!(SarifSeverity::High.security_severity(), "8.0");
        assert_eq!(SarifSeverity::Medium.level(), SarifLevel::Warning);
        assert_eq!(SarifSeverity::Medium.security_severity(), "5.5");
        assert_eq!(SarifSeverity::Low.level(), SarifLevel::Note);
        assert_eq!(SarifSeverity::Low.security_severity(), "3.0");
        assert_eq!(SarifSeverity::Info.level(), SarifLevel::Note);
        assert_eq!(SarifSeverity::Info.security_severity(), "1.0");
    }

    #[test]
    fn ironforge_config_defaults_validate_cleanly() {
        let cfg = IronforgeConfig::default();
        cfg.validate().expect("default config valid");
        assert_eq!(cfg.schema_version, IRONFORGE_CONFIG_SCHEMA_VERSION);
        assert_eq!(cfg.pkggate.per_version_min_age_days, 14);
        assert_eq!(cfg.prooflock.default_mutations, 120);
        assert!(cfg.cleanroom.require_context_lock);
    }

    #[test]
    fn ironforge_config_rejects_unknown_fields_and_bad_schema_version() {
        let unknown_json = r#"{"schema_version": 1, "rogue_field": true}"#;
        assert!(serde_json::from_str::<IronforgeConfig>(unknown_json).is_err());

        let bad_ver = IronforgeConfig {
            schema_version: 99,
            ..IronforgeConfig::default()
        };
        assert!(matches!(
            bad_ver.validate(),
            Err(ProtocolError::InvalidConfig(_))
        ));
    }

    #[test]
    fn ironforge_config_enforces_immutable_tcb_guardrails() {
        let mut low_muts = IronforgeConfig::default();
        low_muts.prooflock.default_mutations = 59;
        assert!(matches!(
            low_muts.validate(),
            Err(ProtocolError::InvalidConfig(_))
        ));

        let mut high_muts = IronforgeConfig::default();
        high_muts.prooflock.default_mutations = 201;
        assert!(matches!(
            high_muts.validate(),
            Err(ProtocolError::InvalidConfig(_))
        ));

        let mut bad_tau = IronforgeConfig::default();
        bad_tau.ledger.clones.jaccard_threshold = f64::NAN;
        assert!(matches!(
            bad_tau.validate(),
            Err(ProtocolError::InvalidConfig(_))
        ));

        let mut zero_tau = IronforgeConfig::default();
        zero_tau.ledger.clones.jaccard_threshold = 0.0;
        assert!(matches!(
            zero_tau.validate(),
            Err(ProtocolError::InvalidConfig(_))
        ));

        let mut bad_pct = IronforgeConfig::default();
        bad_pct.ledger.clones.guarded_threshold_pct = 101;
        assert!(matches!(
            bad_pct.validate(),
            Err(ProtocolError::InvalidConfig(_))
        ));

        let mut zero_shingle = IronforgeConfig::default();
        zero_shingle.ledger.clones.shingle_size = 0;
        assert!(matches!(
            zero_shingle.validate(),
            Err(ProtocolError::InvalidConfig(_))
        ));
    }

    #[test]
    fn ironforge_config_rejects_traversal_in_rules_and_metadata_paths() {
        let mut bad_rules = IronforgeConfig::default();
        bad_rules
            .cleanroom
            .extra_rules_paths
            .push("../etc/passwd".to_string());
        assert!(matches!(
            bad_rules.validate(),
            Err(ProtocolError::InvalidConfig(_))
        ));

        let mut bad_meta = IronforgeConfig::default();
        bad_meta.pkggate.metadata_path = Some("/etc/shadow".to_string());
        assert!(matches!(
            bad_meta.validate(),
            Err(ProtocolError::InvalidConfig(_))
        ));
    }

    #[test]
    fn ironforge_config_json_roundtrip_with_full_sections() {
        let mut cfg = IronforgeConfig::default();
        cfg.repo.uri = Some("git+https://github.com/acme/payments-api".to_string());
        cfg.cleanroom
            .extra_build_control_globs
            .push("deploy/helm/**".to_string());
        cfg.cleanroom
            .extra_rules_paths
            .push("docs/AGENT_PLAYBOOK.md".to_string());
        cfg.pkggate
            .allowlisted_packages
            .push("@acme/internal-auth".to_string());
        cfg.pkggate.metadata_path = Some(".ironforge/pkggate-metadata.json".to_string());
        cfg.validate().expect("full config valid");

        let json = serde_json::to_string(&cfg).expect("serialize");
        let parsed: IronforgeConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn caisson_declassifier_pin_helper_commits_to_mcp_root_and_preserves_golden_bundle() {
        let mut stmt = golden_bundle_statement();
        // Omitting CAISSON declassifiers keeps GOLDEN_BUNDLE_JCS 100% byte-identical.
        assert_eq!(
            canonicalize_jcs(&stmt).expect("golden jcs"),
            GOLDEN_BUNDLE_JCS
        );
        assert_eq!(
            stmt.predicate
                .caplock_handoff
                .caisson_declassifier_pins()
                .count(),
            0
        );

        let wasm_digest = blake3_digest(b"caisson-c7-zero-import-wasi-declassifier");
        let pin_uri = stmt
            .predicate
            .caplock_handoff
            .insert_caisson_declassifier_pin("json-c7-v1.0", &wasm_digest)
            .expect("insert caisson declassifier pin");
        assert_eq!(pin_uri, "caisson://declassifier/json-c7-v1.0");
        assert_eq!(
            stmt.predicate
                .caplock_handoff
                .pinned_mcp_manifests
                .get(&pin_uri)
                .map(String::as_str),
            Some(wasm_digest.as_str())
        );
        let pins: Vec<(&str, &str)> = stmt
            .predicate
            .caplock_handoff
            .caisson_declassifier_pins()
            .collect();
        assert_eq!(pins, vec![("json-c7-v1.0", wasm_digest.as_str())]);

        // Pin rolls cleanly into mcp_root, agent_checksum, and DSSE sign/verify!
        let new_mcp_root =
            compute_mcp_root(&stmt.predicate.caplock_handoff.pinned_mcp_manifests).expect("mcp");
        assert_ne!(new_mcp_root, GOLDEN_MCP_ROOT);
        let model_id = &stmt.predicate.cognitive_slsa.allowed_model_digests[0];
        let new_checksum = compute_agent_checksum(&stmt, model_id).expect("checksum");
        assert_ne!(new_checksum, GOLDEN_AGENT_CHECKSUM);

        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let env = sign_bundle_dsse(&stmt, &sk).expect("sign");
        let mut resolver = StaticDsseKeyResolver::new();
        resolver.insert_verifying_key(sk.verifying_key().to_bytes());
        let verified = verify_bundle_dsse(&env, &resolver).expect("verify");
        assert_eq!(verified.statement, stmt);

        // Reject invalid declassifier IDs and invalid BLAKE3 digests.
        let too_long = "a".repeat(129);
        for bad_id in [
            "",
            "   ",
            ".",
            "..",
            "a..b",
            "foo/bar",
            "bad id",
            "bad:id",
            too_long.as_str(),
        ] {
            assert!(
                matches!(
                    stmt.predicate
                        .caplock_handoff
                        .insert_caisson_declassifier_pin(bad_id, &wasm_digest),
                    Err(ProtocolError::InvalidCaissonDeclassifierId { .. })
                ),
                "expected InvalidCaissonDeclassifierId for `{bad_id}`"
            );
        }
        for bad_digest in [
            "",
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "blake3:short",
            "blake3:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(
                matches!(
                    stmt.predicate
                        .caplock_handoff
                        .insert_caisson_declassifier_pin("valid-id", bad_digest),
                    Err(ProtocolError::InvalidDigestFormat { .. })
                ),
                "expected InvalidDigestFormat for `{bad_digest}`"
            );
        }
    }

    #[test]
    fn sbm_manifest_merge_external_sbm_is_deterministic_idempotent_and_fail_closed() {
        let mut base = SbmManifestV1::new("1111111111111111111111111111111111111111");
        base.entries.push(SbmEntry {
            id: "entry::api::refund".to_string(),
            trust_zone: "EXTERNAL_OR_MCP".to_string(),
            route: "POST /v2/refund".to_string(),
            file: "src/refund.rs".to_string(),
        });
        base.barriers.push(SbmBarrier {
            id: "barrier::api::admin".to_string(),
            kind: "AUTHZ_MIDDLEWARE".to_string(),
            ast_digest: blake3_digest(b"admin"),
            policy_digest: blake3_digest(b"policy"),
        });
        base.sinks.push(SbmSink {
            id: "sink::api::ledger".to_string(),
            tier: SinkTier::Tier0Billing,
            resource: "billing:ledger:mutate".to_string(),
            iac_arn: String::new(),
        });
        base.guarded_flows.push(SbmGuardedFlow {
            entry_id: "entry::api::refund".to_string(),
            barrier_id: "barrier::api::admin".to_string(),
            sink_id: "sink::api::ledger".to_string(),
            source_kind: FlowSourceKind::Static,
        });

        let mut caisson_ext = SbmManifestV1::new("2222222222222222222222222222222222222222");
        caisson_ext.entries.push(SbmEntry {
            id: "entry::caisson::c_parser".to_string(),
            trust_zone: "EXTERNAL_OR_MCP".to_string(),
            route: "WASI caisson_parse_json".to_string(),
            file: "guards/c7_json.cpp".to_string(),
        });
        caisson_ext.barriers.push(SbmBarrier {
            id: "barrier::caisson::c7_json".to_string(),
            kind: SBM_BARRIER_CAISSON_C7_DECLASSIFIER.to_string(),
            ast_digest: blake3_digest(b"c7-ast"),
            policy_digest: blake3_digest(b"c7-facts"),
        });
        caisson_ext.barriers.push(SbmBarrier {
            id: "barrier::caisson::http_guard".to_string(),
            kind: SBM_BARRIER_CAISSON_LANGSEC_GUARD.to_string(),
            ast_digest: blake3_digest(b"guard-ast"),
            policy_digest: blake3_digest(b"guard-facts"),
        });
        caisson_ext.sinks.push(SbmSink {
            id: "sink::caisson::upstream_json".to_string(),
            tier: SinkTier::Tier1Standard,
            resource: "wasi:emit:canonical_json".to_string(),
            iac_arn: String::new(),
        });
        caisson_ext.guarded_flows.push(SbmGuardedFlow {
            entry_id: "entry::caisson::c_parser".to_string(),
            barrier_id: "barrier::caisson::c7_json".to_string(),
            sink_id: "sink::caisson::upstream_json".to_string(),
            source_kind: FlowSourceKind::Static,
        });

        let mut m1 = base.clone();
        m1.merge_external_sbm(&caisson_ext).expect("merge");
        let d1 = m1.compute_digest().expect("digest 1");
        assert_eq!(m1.entries.len(), 2);
        assert_eq!(m1.barriers.len(), 3);
        assert_eq!(m1.sinks.len(), 2);
        assert_eq!(m1.guarded_flows.len(), 2);
        assert_eq!(m1.commit_sha, "1111111111111111111111111111111111111111");

        // Idempotence: merging identical manifest again yields identical JCS digest.
        m1.merge_external_sbm(&caisson_ext).expect("re-merge");
        assert_eq!(m1.compute_digest().expect("digest 1b"), d1);

        // Order-independence: reversing vectors in external yields bit-identical JCS & digest.
        let mut reversed_ext = caisson_ext.clone();
        reversed_ext.barriers.reverse();
        let mut m2 = base.clone();
        m2.merge_external_sbm(&reversed_ext)
            .expect("merge reversed");
        assert_eq!(m2.compute_digest().expect("digest 2"), d1);
        assert_eq!(
            m2.to_canonical_jcs().expect("jcs 2"),
            m1.to_canonical_jcs().expect("jcs 1")
        );

        // Stratified fail-closed pruning: adding an unguarded bypass for an existing guarded
        // `(entry_id, sink_id)` prunes the shadowed guarded flow!
        let mut bypass_ext = SbmManifestV1::new("3333333333333333333333333333333333333333");
        bypass_ext.unguarded_flows.push(SbmUnguardedFlow {
            entry_id: "entry::api::refund".to_string(),
            sink_id: "sink::api::ledger".to_string(),
            source_kind: FlowSourceKind::Static,
        });
        m1.merge_external_sbm(&bypass_ext).expect("merge bypass");
        assert!(m1
            .unguarded_flows
            .iter()
            .any(|f| f.entry_id == "entry::api::refund" && f.sink_id == "sink::api::ledger"));
        assert!(!m1
            .guarded_flows
            .iter()
            .any(|f| f.entry_id == "entry::api::refund" && f.sink_id == "sink::api::ledger"));

        // Invalid schema or empty IDs rejected atomically without mutating `self`.
        let before = m1.clone();
        let mut bad_schema = caisson_ext.clone();
        bad_schema.schema = "ironforge.sbm/v0".to_string();
        assert!(matches!(
            m1.merge_external_sbm(&bad_schema),
            Err(ProtocolError::InvalidSchema { .. })
        ));
        assert_eq!(m1, before);

        let mut empty_id = caisson_ext;
        empty_id.barriers[0].id = "   ".to_string();
        assert!(matches!(
            m1.merge_external_sbm(&empty_id),
            Err(ProtocolError::InvalidSbm(_))
        ));
        assert_eq!(m1, before);
    }
}
