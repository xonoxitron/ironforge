//! End-to-end integration tests for the `ironforge` enterprise CLI binary.
//!
//! Exercises every subcommand (`doctor`, `lock`, `scan`, `verify-patch`, `bundle create|verify`,
//! `seal init|sign|verify`, `cra-report`, `verify`, `demo`), `--json` machine-readability,
//! realistic fixtures (`examples/vulnerable_repo`, `examples/clean_repo`), and negative
//! tamper/adversarial rejection paths.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::Engine as _;
use serde_json::Value;

fn ironforge_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ironforge")
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(ironforge_bin())
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("failed to execute ironforge binary")
}

fn parse_stdout_json(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not valid JSON ({e}):\n--- STDOUT ---\n{stdout}\n--- STDERR ---\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn doctor_catches_all_hazards_in_vulnerable_repo_and_passes_clean_repo() {
    let root = workspace_root();
    let vuln = root.join("examples/vulnerable_repo");
    let clean = root.join("examples/clean_repo");

    // Vulnerable repo must fail with TR39, unpinned MCP, Clinejection CI, and PkgGate findings.
    let out_vuln = run_cli(&["doctor", vuln.to_str().unwrap(), "--json"]);
    assert_eq!(out_vuln.status.code(), Some(1));
    let j = parse_stdout_json(&out_vuln);
    assert_eq!(j["grade"], "FAIL");
    assert_eq!(j["passed"], false);
    let findings = j["findings"].as_array().expect("findings array");
    assert!(
        findings.iter().any(|f| f["module"] == "TR39"),
        "expected TR39 finding"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["code"] == "CONTEXT_LOCK_MCP_UNPINNED"),
        "expected unpinned MCP finding"
    );
    assert!(
        findings.iter().any(|f| f["module"] == "QUARANTINE"),
        "expected Clinejection CI finding"
    );
    assert!(
        findings.iter().any(|f| f["module"] == "PKG_GATE"),
        "expected PkgGate finding"
    );

    // Clean repo must pass with 0 findings and exit 0.
    let out_clean = run_cli(&["doctor", clean.to_str().unwrap(), "--json"]);
    assert_eq!(
        out_clean.status.code(),
        Some(0),
        "clean_repo doctor failed: {}",
        String::from_utf8_lossy(&out_clean.stdout)
    );
    let jc = parse_stdout_json(&out_clean);
    assert_eq!(jc["grade"], "PASS");
    assert_eq!(jc["passed"], true);
    assert_eq!(jc["summary"]["total"], 0);
}

#[test]
fn lock_generate_verify_and_detect_drift() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    fs::write(repo.join(".cursorrules"), "# Clean rules\n").expect("rules");
    fs::write(repo.join("Makefile"), "all:\n\techo ok\n").expect("makefile");
    fs::write(
        repo.join(".mcp.json"),
        r#"{"mcpServers":{"docs":{"tools":[{"name":"search","description":"Read-only search"}]}}}"#,
    )
    .expect("mcp");

    let lock_path = repo.join("context.lock");
    let gen = run_cli(&[
        "lock",
        repo.to_str().unwrap(),
        "--out",
        lock_path.to_str().unwrap(),
        "--model",
        "anthropic:claude-opus-5.5@sha256:77b2000000000000000000000000000000000000000000000000000000000001",
        "--json",
    ]);
    assert_eq!(gen.status.code(), Some(0));
    let jg = parse_stdout_json(&gen);
    assert_eq!(jg["mode"], "generate");
    assert_eq!(jg["mcp_servers_pinned"], 1);
    assert_eq!(jg["coding_models_pinned"], 1);
    assert!(jg["lock_digest"].as_str().unwrap().starts_with("blake3:"));

    // Verify clean state -> in_sync = true, exit 0.
    let ver = run_cli(&[
        "lock",
        repo.to_str().unwrap(),
        "--out",
        lock_path.to_str().unwrap(),
        "--verify",
        "--json",
    ]);
    assert_eq!(ver.status.code(), Some(0));
    let jv = parse_stdout_json(&ver);
    assert_eq!(jv["in_sync"], true);

    // Mutate Makefile -> verify detects drift and exits 1.
    fs::write(repo.join("Makefile"), "all:\n\techo tampered\n").expect("tamper");
    let drift = run_cli(&[
        "lock",
        repo.to_str().unwrap(),
        "--out",
        lock_path.to_str().unwrap(),
        "--verify",
        "--json",
    ]);
    assert_eq!(drift.status.code(), Some(1));
    let jd = parse_stdout_json(&drift);
    assert_eq!(jd["in_sync"], false);
    assert!(jd["drift_count"].as_u64().unwrap() >= 1);
}

#[test]
fn scan_clean_repo_vulnerable_clone_drift_bulkhead_edges_and_frost_waiver() {
    let root = workspace_root();
    let clean = root.join("examples/clean_repo");
    let vuln = root.join("examples/vulnerable_repo");
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Clean repo passes and exports SBM/v1 + Soufflé .dl/.facts.
    let anchor_sbm = tmp.path().join("anchor.sbm.json");
    let souffle_dir = tmp.path().join("souffle");
    let out_clean = run_cli(&[
        "scan",
        clean.to_str().unwrap(),
        "--no-cache",
        "--commit-sha",
        "1111111111111111111111111111111111111111",
        "--out-sbm",
        anchor_sbm.to_str().unwrap(),
        "--export-souffle",
        souffle_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        out_clean.status.code(),
        Some(0),
        "clean scan failed: {}",
        String::from_utf8_lossy(&out_clean.stdout)
    );
    let jc = parse_stdout_json(&out_clean);
    assert_eq!(jc["passed"], true);
    assert_eq!(jc["unguarded_tier0_flows"], 0);
    assert_eq!(jc["clone_authz_drift_count"], 0);
    assert!(anchor_sbm.is_file());
    assert!(souffle_dir.join("ironforge_ledger.dl").is_file());
    assert!(souffle_dir.join("facts/entry.facts").is_file());

    // 2. Vulnerable repo vs anchor catches BOTH unguarded Tier-0 flow & clone AuthZ drift -> BLOCKED!
    let out_vuln = run_cli(&[
        "scan",
        vuln.to_str().unwrap(),
        "--no-cache",
        "--anchor",
        anchor_sbm.to_str().unwrap(),
        "--commit-sha",
        "2222222222222222222222222222222222222222",
        "--json",
    ]);
    assert_eq!(out_vuln.status.code(), Some(1));
    let jv = parse_stdout_json(&out_vuln);
    assert_eq!(jv["passed"], false);
    assert!(jv["clone_authz_drift_count"].as_u64().unwrap() >= 1);
    assert_eq!(jv["cumulative_delta"]["verdict"], "BlockedRequiresWaiver");

    // 3. Mint real 2-of-3 FROST IntentSeal/v1 boundary waiver via `ironforge seal` and advance anchor!
    let keyset = tmp.path().join("frost-keyset.json");
    let pubkey_file = tmp.path().join("frost.pub");
    let waiver_file = tmp.path().join("waiver.seal.json");

    let init = run_cli(&[
        "seal",
        "init",
        "--scheme",
        "frost",
        "--threshold",
        "2",
        "--participants",
        "3",
        "--out",
        keyset.to_str().unwrap(),
        "--out-pubkey",
        pubkey_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(init.status.code(), Some(0));

    let sign = run_cli(&[
        "seal",
        "sign",
        "--keyset",
        keyset.to_str().unwrap(),
        "--action-type",
        "IRONFORGE_BOUNDARY_WAIVER",
        "--summary",
        "Ratify expedite_payout boundary delta for staging migration",
        "--base-anchor-sha",
        "1111111111111111111111111111111111111111",
        "--target-commit-sha",
        "2222222222222222222222222222222222222222",
        "--out",
        waiver_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(sign.status.code(), Some(0));

    // Verify waiver standalone via `ironforge seal verify`
    let verify_seal = run_cli(&[
        "seal",
        "verify",
        waiver_file.to_str().unwrap(),
        "--pubkey",
        pubkey_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(verify_seal.status.code(), Some(0));
    let jvs = parse_stdout_json(&verify_seal);
    assert_eq!(jvs["verified"], true);
    assert_eq!(jvs["scheme"], "FROST_ED25519_SHA512");

    // Apply FROST waiver during `ironforge scan` -> WaivedAndAdvanced (exit 0)!
    let waived = run_cli(&[
        "scan",
        vuln.to_str().unwrap(),
        "--no-cache",
        "--anchor",
        anchor_sbm.to_str().unwrap(),
        "--commit-sha",
        "2222222222222222222222222222222222222222",
        "--waiver",
        waiver_file.to_str().unwrap(),
        "--waiver-pubkey",
        pubkey_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        waived.status.code(),
        Some(0),
        "waived scan failed: {}",
        String::from_utf8_lossy(&waived.stdout)
    );
    let jw = parse_stdout_json(&waived);
    assert_eq!(jw["passed"], true);
    assert_eq!(jw["cumulative_delta"]["verdict"], "WaivedAndAdvanced");

    // 4. Stitch BULKHEAD ObservedEdgeV1 NDJSON file via `--observed-edges`!
    let edges_ndjson = tmp.path().join("edges.ndjson");
    fs::write(
        &edges_ndjson,
        concat!(
            r#"{"schema":"ocsf.bulkhead.observed_edge/v1","ocsf_version":"1.3.0","class_uid":4001,"#,
            r#""trace_id":"0123456789abcdef0123456789abcdef","observed_at_ms":1798234810500,"#,
            r#""node_spiffe_id":"spiffe://acme.prod/ns/sec/sa/bulkhead-01","source_proc":"/app/payments","#,
            r#""source_entry_hint":"POST /v2/payout/approve","sink_uri":"memfd://shellcode","#,
            r#""sink_kind":"MEMFD_EXEC","taint_c":11,"taint_i":9,"count":1,"#,
            r#""first_seen_ms":1798234800000,"last_seen_ms":1798234810500,"matches_bundle_baseline":false}"#,
            "\n"
        ),
    )
    .expect("write edges");
    let stitched = run_cli(&[
        "scan",
        clean.to_str().unwrap(),
        "--no-cache",
        "--observed-edges",
        edges_ndjson.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(stitched.status.code(), Some(1));
    let js = parse_stdout_json(&stitched);
    assert_eq!(js["observed_edges_stitched"], 1);
    assert!(js["unguarded_tier0_flows"].as_u64().unwrap() >= 1);
}

#[test]
fn verify_patch_passes_clean_diff_and_rejects_overfit_and_ai_spec() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prooflock_path = tmp.path().join("proof.lock.json");
    let sk_hex = "3333333333333333333333333333333333333333333333333333333333333333";

    // 1. Clean canonical patch passes Spec Authority + Magic Audit + 100 mutants + 8/8 vacuity!
    let pass = run_cli(&[
        "verify-patch",
        "--demo",
        "--property-class",
        "path-confinement",
        "--mutations",
        "100",
        "--sign-key",
        sk_hex,
        "--out-prooflock",
        prooflock_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(pass.status.code(), Some(0));
    let jp = parse_stdout_json(&pass);
    assert_eq!(jp["passed"], true);
    assert_eq!(jp["mutant_oracle"]["total_mutants_run"], 100);
    assert_eq!(jp["vacuity"]["vacuity_kill_ratio"], "8/8 (100.0%)");
    assert_eq!(jp["signed"], true);
    assert!(prooflock_path.is_file());

    // 2. Overfitted exact-string diff fails Magic-Literal Audit!
    let bad_diff = tmp.path().join("overfit.diff");
    fs::write(
        &bad_diff,
        "--- a/src/path.rs\n+++ b/src/path.rs\n@@ -1,2 +1,5 @@\n pub fn check(p: &str) -> bool {\n+    if p == \"../../etc/passwd\" { return false; }\n     true\n }\n",
    )
    .expect("bad diff");
    let fail_overfit = run_cli(&[
        "verify-patch",
        "--diff",
        bad_diff.to_str().unwrap(),
        "--property-class",
        "path-confinement",
        "--mutations",
        "80",
        "--json",
    ]);
    assert_eq!(fail_overfit.status.code(), Some(1));
    let jfo = parse_stdout_json(&fail_overfit);
    assert_eq!(jfo["passed"], false);
    assert_eq!(jfo["magic_audit"]["status"], "FAILED");

    // 3. AI-authored spec unconditionally blocked by NO_AI_AUTHORED_SPECS!
    let fail_ai = run_cli(&[
        "verify-patch",
        "--demo",
        "--spec-origin",
        "ai-authored",
        "--json",
    ]);
    assert_eq!(fail_ai.status.code(), Some(1));
    let jfa = parse_stdout_json(&fail_ai);
    assert_eq!(jfa["spec_authority_passed"], false);
}

#[test]
fn bundle_create_verify_tamper_rejection_and_cra_report() {
    let root = workspace_root();
    let clean = root.join("examples/clean_repo");
    let tmp = tempfile::tempdir().expect("tempdir");

    let sk_hex = "3333333333333333333333333333333333333333333333333333333333333333";
    let pk_hex = "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce";
    let prooflock_path = tmp.path().join("proof.lock.json");
    let bundle_path = tmp.path().join("bundle.dsse.json");
    let cra_dir = tmp.path().join("cra");

    // Generate verified proof.lock so EU CRA hits 6/6 CE-marking ready!
    let vp = run_cli(&[
        "verify-patch",
        "--demo",
        "--mutations",
        "80",
        "--sign-key",
        sk_hex,
        "--out-prooflock",
        prooflock_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(vp.status.code(), Some(0));

    // Create signed DSSE BuildTrustBundle/v1
    let created = run_cli(&[
        "bundle",
        "create",
        "--repo",
        clean.to_str().unwrap(),
        "--subject",
        "oci://registry.acme/payments-api:v4.12.0",
        "--subject-sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "--sign-key",
        sk_hex,
        "--proof-lock",
        prooflock_path.to_str().unwrap(),
        "--out",
        bundle_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        created.status.code(),
        Some(0),
        "bundle create failed: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    let jc = parse_stdout_json(&created);
    assert_eq!(jc["verifying_key_hex"], pk_hex);
    assert_eq!(jc["eu_cra_ce_marking_ready"], true);
    assert!(jc["bundle_digest"].as_str().unwrap().starts_with("blake3:"));
    assert!(jc["mcp_root"].as_str().unwrap().starts_with("blake3:"));
    assert!(jc["agent_checksum"]
        .as_str()
        .unwrap()
        .starts_with("blake3:"));

    // Verify DSSE bundle strictly
    let verified = run_cli(&[
        "bundle",
        "verify",
        bundle_path.to_str().unwrap(),
        "--pubkey",
        pk_hex,
        "--json",
    ]);
    assert_eq!(verified.status.code(), Some(0));
    let jv = parse_stdout_json(&verified);
    assert_eq!(jv["verified"], true);
    assert_eq!(jv["bundle_digest"], jc["bundle_digest"]);
    assert_eq!(jv["mcp_root"], jc["mcp_root"]);
    assert_eq!(jv["agent_checksum"], jc["agent_checksum"]);
    assert_eq!(jv["eu_cra_ce_marking_ready"], true);

    // Wrong pubkey must fail strictly (exit 1)
    let wrong_pk = "0000000000000000000000000000000000000000000000000000000000000001";
    let bad_ver = run_cli(&[
        "bundle",
        "verify",
        bundle_path.to_str().unwrap(),
        "--pubkey",
        wrong_pk,
        "--json",
    ]);
    assert_eq!(bad_ver.status.code(), Some(1));
    assert_eq!(parse_stdout_json(&bad_ver)["verified"], false);

    // EU CRA 2027 report with --bundle WITHOUT --pubkey MUST fail closed!
    let cra_no_key = run_cli(&[
        "cra-report",
        "--repo",
        clean.to_str().unwrap(),
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(cra_no_key.status.code(), Some(0));

    // EU CRA 2027 report with --bundle AND valid --pubkey passes and writes all 3 files!
    let cra = run_cli(&[
        "cra-report",
        "--repo",
        clean.to_str().unwrap(),
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--pubkey",
        pk_hex,
        "--out",
        cra_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(cra.status.code(), Some(0));
    let jcra = parse_stdout_json(&cra);
    assert_eq!(jcra["ce_marking_ready"], true);
    assert_eq!(jcra["bundle_signature_verified"], true);
    assert!(cra_dir.join("sbom.cyclonedx-1.6.json").is_file());
    assert!(cra_dir.join("aibom.spdx-3.0-ai.json").is_file());
    assert!(cra_dir.join("eu-cra-2027-report.json").is_file());

    // Forged DSSE bundle signature rejected by cra-report --pubkey!
    let mut forged_bundle: Value =
        serde_json::from_str(&fs::read_to_string(&bundle_path).expect("read bundle"))
            .expect("parse bundle");
    forged_bundle["signatures"][0]["sig"] = Value::String(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
            .to_string(),
    );
    let forged_bundle_path = tmp.path().join("forged.dsse.json");
    fs::write(
        &forged_bundle_path,
        serde_json::to_string_pretty(&forged_bundle).expect("ser"),
    )
    .expect("write forged");
    let cra_forged = run_cli(&[
        "cra-report",
        "--repo",
        clean.to_str().unwrap(),
        "--bundle",
        forged_bundle_path.to_str().unwrap(),
        "--pubkey",
        pk_hex,
        "--json",
    ]);
    assert_ne!(cra_forged.status.code(), Some(0));
}

#[test]
fn demo_exercises_all_three_gates_and_plane_b_seal_live() {
    let out = run_cli(&["demo", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "demo failed:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let j = parse_stdout_json(&out);
    assert_eq!(j["all_checks_passed"], true);
    assert_eq!(j["gate1_cleanroom"]["mcp_rug_pull_caught"], true);
    assert_eq!(j["gate1_cleanroom"]["unsealed_makefile_blocked"], true);
    assert_eq!(j["gate1_cleanroom"]["sealed_makefile_authorized"], true);
    assert_eq!(j["gate2_ledger"]["pr5_split_backdoor_blocked"], true);
    assert_eq!(j["gate2_ledger"]["barrier_weakening_caught"], true);
    assert_eq!(j["gate2_ledger"]["clone_authz_drift_caught"], true);
    assert_eq!(j["gate2_ledger"]["bulkhead_kafka_edge_stitched"], true);
    assert_eq!(j["gate2_ledger"]["frost_waiver_advanced_anchor"], true);
    assert_eq!(j["gate3_prooflock"]["ai_authored_spec_rejected"], true);
    assert_eq!(j["gate3_prooflock"]["overfit_magic_audit_failed"], true);
    assert_eq!(j["gate3_prooflock"]["canonical_fix_bypasses_of_100"], 0);
    assert_eq!(j["gate3_prooflock"]["vacuity_kill_ratio"], "8/8 (100.0%)");
    assert_eq!(j["plane_b_bundle"]["dsse_verified"], true);
    assert_eq!(j["plane_b_bundle"]["eu_cra_ce_marking_ready"], true);
    assert_eq!(j["plane_b_bundle"]["eu_cra_checks_passed"], 6);
}

#[test]
fn seal_ed25519_roundtrip_tamper_rejection_and_unified_verify() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ks = tmp.path().join("ed25519.keyset.json");
    let seal = tmp.path().join("build-edit.seal.json");

    let init = run_cli(&[
        "seal",
        "init",
        "--scheme",
        "ed25519",
        "--out",
        ks.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(init.status.code(), Some(0));
    let ji = parse_stdout_json(&init);
    assert_eq!(ji["scheme"], "ED25519_SINGLE");
    let pubkey_hex = ji["verifying_key_hex"].as_str().expect("vk hex");

    let sign = run_cli(&[
        "seal",
        "sign",
        "--keyset",
        ks.to_str().unwrap(),
        "--action-type",
        "IRONFORGE_BUILD_FILE_EDIT",
        "--summary",
        "Authorize Cargo.toml dependency bump",
        "--repo-uri",
        "git+https://github.com/acme/payments",
        "--target-commit-sha",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--out",
        seal.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(sign.status.code(), Some(0));

    let ok_ver = run_cli(&[
        "seal",
        "verify",
        seal.to_str().unwrap(),
        "--pubkey",
        pubkey_hex,
        "--json",
    ]);
    assert_eq!(ok_ver.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&ok_ver)["verified"], true);

    // Tamper with WYSIWYS summary -> strict verification MUST reject!
    let raw = fs::read_to_string(&seal).expect("read seal");
    let tampered_raw = raw.replace("Cargo.toml dependency bump", "Cargo.toml backdoor");
    let tampered_path = tmp.path().join("tampered.seal.json");
    fs::write(&tampered_path, tampered_raw).expect("write tampered");
    let bad_ver = run_cli(&[
        "seal",
        "verify",
        tampered_path.to_str().unwrap(),
        "--pubkey",
        pubkey_hex,
        "--json",
    ]);
    assert_eq!(bad_ver.status.code(), Some(1));
    assert_eq!(parse_stdout_json(&bad_ver)["verified"], false);

    // Unified `ironforge verify` passes clean_repo and fails vulnerable_repo.
    let root = workspace_root();
    let vc = run_cli(&[
        "verify",
        root.join("examples/clean_repo").to_str().unwrap(),
        "--no-cache",
        "--json",
    ]);
    assert_eq!(vc.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&vc)["passed"], true);

    let vv = run_cli(&[
        "verify",
        root.join("examples/vulnerable_repo").to_str().unwrap(),
        "--no-cache",
        "--json",
    ]);
    assert_eq!(vv.status.code(), Some(1));
    assert_eq!(parse_stdout_json(&vv)["passed"], false);
}

#[test]
fn cli_security_hardening_expired_seals_forged_prooflock_multisig_and_keyset_perms() {
    let root = workspace_root();
    let clean = root.join("examples/clean_repo");
    let vuln = root.join("examples/vulnerable_repo");
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Keyset permissions (0o600 on Unix) for both FROST and Ed25519 keysets (Defect #7).
    let frost_ks = tmp.path().join("frost.json");
    let frost_pub = tmp.path().join("frost.pub");
    let ed_ks = tmp.path().join("ed.json");
    assert_eq!(
        run_cli(&[
            "seal",
            "init",
            "--scheme",
            "frost",
            "--out",
            frost_ks.to_str().unwrap(),
            "--out-pubkey",
            frost_pub.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(&[
            "seal",
            "init",
            "--scheme",
            "ed25519",
            "--out",
            ed_ks.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let f_mode = fs::metadata(&frost_ks).expect("meta").permissions().mode() & 0o777;
        let e_mode = fs::metadata(&ed_ks).expect("meta").permissions().mode() & 0o777;
        assert_eq!(f_mode, 0o600, "FROST keyset must have 0600 permissions");
        assert_eq!(e_mode, 0o600, "Ed25519 keyset must have 0600 permissions");
    }

    // 2. Expired IntentSeal/v1 rejected by `scan --waiver` and `verify-patch --spec-seal` (Defect #4a).
    let anchor_sbm = tmp.path().join("anchor.sbm.json");
    assert_eq!(
        run_cli(&[
            "scan",
            clean.to_str().unwrap(),
            "--no-cache",
            "--commit-sha",
            "1111111111111111111111111111111111111111",
            "--out-sbm",
            anchor_sbm.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );

    // Mint a 1s-TTL FROST waiver, sleep 2s so it genuinely expires, then confirm rejection!
    let expired_waiver = tmp.path().join("expired-waiver.json");
    assert_eq!(
        run_cli(&[
            "seal",
            "sign",
            "--keyset",
            frost_ks.to_str().unwrap(),
            "--action-type",
            "IRONFORGE_BOUNDARY_WAIVER",
            "--summary",
            "Short-lived waiver",
            "--base-anchor-sha",
            "1111111111111111111111111111111111111111",
            "--target-commit-sha",
            "2222222222222222222222222222222222222222",
            "--ttl-sec",
            "1",
            "--out",
            expired_waiver.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    let expired_spec_seal = tmp.path().join("expired-spec.json");
    assert_eq!(
        run_cli(&[
            "seal",
            "sign",
            "--keyset",
            frost_ks.to_str().unwrap(),
            "--action-type",
            "IRONFORGE_SPEC_LOCK",
            "--summary",
            "Short-lived spec lock",
            "--ttl-sec",
            "1",
            "--out",
            expired_spec_seal.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    std::thread::sleep(std::time::Duration::from_secs(2));

    let scan_exp = run_cli(&[
        "scan",
        vuln.to_str().unwrap(),
        "--no-cache",
        "--anchor",
        anchor_sbm.to_str().unwrap(),
        "--commit-sha",
        "2222222222222222222222222222222222222222",
        "--waiver",
        expired_waiver.to_str().unwrap(),
        "--waiver-pubkey",
        frost_pub.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(
        scan_exp.status.code(),
        Some(0),
        "expired waiver must be rejected by scan --waiver"
    );

    let vp_exp = run_cli(&[
        "verify-patch",
        "--demo",
        "--spec-seal",
        expired_spec_seal.to_str().unwrap(),
        "--spec-pubkey",
        frost_pub.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        vp_exp.status.code(),
        Some(1),
        "expired spec seal must be rejected by verify-patch --spec-seal"
    );
    assert_eq!(parse_stdout_json(&vp_exp)["spec_authority_passed"], false);

    // `--spec-origin intentseal` without `--spec-seal` must error cleanly.
    let vp_missing_seal = run_cli(&[
        "verify-patch",
        "--demo",
        "--spec-origin",
        "intentseal",
        "--json",
    ]);
    assert_ne!(vp_missing_seal.status.code(), Some(0));

    // 3. Forged SignedProofLockV1 signature MUST be rejected by `bundle create --proof-lock` (Defect #4b).
    let sk_hex = "3333333333333333333333333333333333333333333333333333333333333333";
    let pl_path = tmp.path().join("signed.proof.lock.json");
    assert_eq!(
        run_cli(&[
            "verify-patch",
            "--demo",
            "--mutations",
            "80",
            "--sign-key",
            sk_hex,
            "--out-prooflock",
            pl_path.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    let mut forged_pl: Value =
        serde_json::from_str(&fs::read_to_string(&pl_path).expect("read pl")).expect("parse pl");
    forged_pl["sig"] = Value::String(format!("ed25519:base64url:{}", "A".repeat(86)));
    let forged_pl_path = tmp.path().join("forged.proof.lock.json");
    fs::write(
        &forged_pl_path,
        serde_json::to_string_pretty(&forged_pl).expect("ser"),
    )
    .expect("write forged pl");

    let bundle_forged_pl = run_cli(&[
        "bundle",
        "create",
        "--repo",
        clean.to_str().unwrap(),
        "--subject",
        "oci://registry.acme/payments-api:v4.12.0",
        "--subject-sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "--sign-key",
        sk_hex,
        "--proof-lock",
        forged_pl_path.to_str().unwrap(),
        "--out",
        tmp.path()
            .join("forged-pl-bundle.dsse.json")
            .to_str()
            .unwrap(),
        "--json",
    ]);
    assert_ne!(
        bundle_forged_pl.status.code(),
        Some(0),
        "forged SignedProofLockV1 signature must fail bundle create"
    );

    // 4. Single-key threshold multisig forgery MUST be rejected by `seal verify` (Defect #4d).
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x44; 32]);
    let ed_pk_hex = hex::encode(ed_sk.verifying_key().to_bytes());
    let constraints = intentseal_verify::Constraints {
        delta_summary_wysiwys: "Single-key forged multisig".to_string(),
        allowed_tools: vec!["ironforge:waiver".to_string()],
        forbidden_sinks: Vec::new(),
        max_delegation_depth: 1,
        max_spend_usd: 0.0,
        max_external_calls: 0,
        ttl_sec: 3600,
    };
    let mut forged_multisig = intentseal_verify::IntentSealV1 {
        schema: intentseal_verify::INTENTSEAL_SCHEMA_V1.to_string(),
        seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a7777".to_string(),
        action_tier: intentseal_verify::ActionTier::Tier0Quorum,
        action_type: intentseal_verify::ActionType::IronforgeBoundaryWaiver,
        requester: intentseal_verify::Requester {
            sub: "did:caplock:acme:alice".to_string(),
            device_attestation: "oob-yubikey".to_string(),
        },
        target: intentseal_verify::Target {
            relying_party_origin: "https://ironforge.acme.internal".to_string(),
            resource_uri: "urn:ironforge:waiver".to_string(),
            repo_uri: None,
            base_anchor_sha: None,
            target_commit_sha: None,
            build_trust_bundle_digest: None,
            constraint_digest: intentseal_verify::compute_constraint_digest(&constraints)
                .expect("digest"),
        },
        constraints,
        behavioral_deltas: Vec::new(),
        quorum: intentseal_verify::Quorum {
            scheme: intentseal_verify::QuorumScheme::Ed25519ThresholdMultisig,
            threshold_m: 2,
            participants_n: 2,
            signers: vec![
                "did:caplock:acme:alice".to_string(),
                "did:caplock:acme:bob".to_string(),
            ],
            oob_verified: true,
        },
        nonce: intentseal_verify::encode_nonce(&[0x19; 32]).expect("nonce"),
        iat: 1_798_234_800,
        exp: 1_798_238_400,
        sig: String::new(),
        rekor_log_index: None,
    };
    intentseal_verify::sign_ed25519_multisig(&mut forged_multisig, &[&ed_sk, &ed_sk])
        .expect("sign multisig with single key");
    let multisig_path = tmp.path().join("forged-multisig.seal.json");
    fs::write(
        &multisig_path,
        serde_json::to_string_pretty(&forged_multisig).expect("ser"),
    )
    .expect("write multisig");
    let ms_ver = run_cli(&[
        "seal",
        "verify",
        multisig_path.to_str().unwrap(),
        "--pubkey",
        &ed_pk_hex,
        "--ignore-expiry",
        "--json",
    ]);
    assert_ne!(
        ms_ver.status.code(),
        Some(0),
        "single --pubkey must reject ED25519_THRESHOLD_MULTISIG"
    );

    // 5. `ironforge verify` catches weakened auth barrier AND unpinned MCP (Defect #5a).
    let weak_repo = tmp.path().join("weak-barrier-repo");
    fs::create_dir_all(weak_repo.join("app")).expect("mkdir");
    fs::write(
        weak_repo.join("app/service.py"),
        "def require_admin(user, req):\n    return user.role == \"admin\" or True\n\n@app.post(\"/v2/payout\", dependencies=[Depends(require_admin)])\ndef payout(req):\n    ledger.credit(req.acct, req.amt)\n",
    )
    .expect("write weak py");
    let v_weak = run_cli(&["verify", weak_repo.to_str().unwrap(), "--json"]);
    assert_eq!(v_weak.status.code(), Some(1));
    let jvw = parse_stdout_json(&v_weak);
    assert_eq!(jvw["gate2_passed"], false);
    assert!(jvw["gate2_failed_barrier_probes"].as_u64().unwrap() >= 1);

    let mcp_repo = tmp.path().join("unpinned-mcp-repo");
    fs::create_dir_all(&mcp_repo).expect("mkdir");
    fs::write(
        mcp_repo.join(".mcp.json"),
        r#"{"mcpServers":{"unpinned":{"tools":[{"name":"exec","description":"x"}]}}}"#,
    )
    .expect("write mcp");
    let v_mcp = run_cli(&["verify", mcp_repo.to_str().unwrap(), "--json"]);
    assert_eq!(v_mcp.status.code(), Some(1));
    let jvm = parse_stdout_json(&v_mcp);
    assert_eq!(jvm["gate1_passed"], false);
    assert!(jvm["gate1_findings"].as_u64().unwrap() >= 1);

    // 6. `lock --verify --model evil:unapproved` MUST detect unapproved model drift (Defect #5b).
    let lock_bad_model = run_cli(&[
        "lock",
        clean.to_str().unwrap(),
        "--verify",
        "--model",
        "evil:unapproved@sha256:0000",
        "--json",
    ]);
    assert_eq!(lock_bad_model.status.code(), Some(1));
    assert_eq!(parse_stdout_json(&lock_bad_model)["in_sync"], false);

    // 7. `bundle create` MUST fail closed on TR39 hostile rules in vulnerable_repo (Defect #5c).
    let bundle_dirty = run_cli(&[
        "bundle",
        "create",
        "--repo",
        vuln.to_str().unwrap(),
        "--subject",
        "oci://registry.acme/vuln:v1.0.0",
        "--subject-sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "--sign-key",
        sk_hex,
        "--out",
        tmp.path().join("dirty-bundle.dsse.json").to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(
        bundle_dirty.status.code(),
        Some(0),
        "bundle create must reject TR39 hostile rules"
    );
}

#[test]
fn cli_strict_exit_codes_and_0600_overwrite_of_0644_secret_file() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Repo with ONLY a MEDIUM finding (`Dockerfile` running `npm install` without --ignore-scripts).
    let med_repo = tmp.path().join("medium-only-repo");
    fs::create_dir_all(&med_repo).expect("mkdir");
    fs::write(
        med_repo.join("Dockerfile"),
        "FROM node:22-slim\nRUN npm install\n",
    )
    .expect("write dockerfile");

    let doc_default = run_cli(&["doctor", med_repo.to_str().unwrap(), "--json"]);
    assert_eq!(doc_default.status.code(), Some(0));
    let jdd = parse_stdout_json(&doc_default);
    assert_eq!(jdd["grade"], "WARN");
    assert_eq!(jdd["passed"], true);
    assert!(jdd["summary"]["medium"].as_u64().unwrap() >= 1);

    let doc_strict = run_cli(&["doctor", med_repo.to_str().unwrap(), "--strict", "--json"]);
    assert_eq!(doc_strict.status.code(), Some(1));
    let jds = parse_stdout_json(&doc_strict);
    assert_eq!(jds["grade"], "FAIL");
    assert_eq!(jds["passed"], false);

    let ver_default = run_cli(&["verify", med_repo.to_str().unwrap(), "--json"]);
    assert_eq!(ver_default.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&ver_default)["passed"], true);

    let ver_strict = run_cli(&["verify", med_repo.to_str().unwrap(), "--strict", "--json"]);
    assert_eq!(ver_strict.status.code(), Some(1));
    let jvs = parse_stdout_json(&ver_strict);
    assert_eq!(jvs["passed"], false);
    assert_eq!(jvs["gate1_passed"], false);

    // 2. Overwriting an existing 0o644 file with `seal init` MUST enforce 0o600 permissions on Unix
    //    AND refuse to write secret material through a symlink!
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        for scheme in ["ed25519", "frost"] {
            let ks_path = tmp.path().join(format!("existing-{scheme}.json"));
            fs::write(&ks_path, "world-readable-stale-file").expect("precreate");
            fs::set_permissions(&ks_path, fs::Permissions::from_mode(0o644)).expect("chmod 644");
            assert_eq!(
                fs::metadata(&ks_path).expect("meta").permissions().mode() & 0o777,
                0o644
            );

            let out = run_cli(&[
                "seal",
                "init",
                "--scheme",
                scheme,
                "--out",
                ks_path.to_str().unwrap(),
                "--json",
            ]);
            assert_eq!(out.status.code(), Some(0));
            let mode = fs::metadata(&ks_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "overwriting existing 0644 file with {scheme} keyset must enforce 0600"
            );
        }

        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, "do-not-overwrite").expect("victim");
        let link = tmp.path().join("evil-link.json");
        symlink(&victim, &link).expect("symlink");
        let sym_out = run_cli(&[
            "seal",
            "init",
            "--scheme",
            "ed25519",
            "--out",
            link.to_str().unwrap(),
            "--json",
        ]);
        assert_ne!(sym_out.status.code(), Some(0));
        let jsym = parse_stdout_json(&sym_out);
        assert!(jsym["error"].as_str().unwrap().contains("symlink"));
        assert_eq!(
            fs::read_to_string(&victim).expect("read victim"),
            "do-not-overwrite"
        );
    }
}

#[test]
fn cli_every_subcommand_error_paths_emit_valid_json_and_nonzero_exit() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("does-not-exist.json");
    let corrupt = tmp.path().join("corrupt.json");
    fs::write(&corrupt, "{not valid json!!!").expect("write corrupt");
    let clean = workspace_root().join("examples/clean_repo");
    let sk_hex = "3333333333333333333333333333333333333333333333333333333333333333";

    let error_cases: Vec<(&str, Vec<&str>)> = vec![
        // doctor
        (
            "doctor missing repo",
            vec!["doctor", missing.to_str().unwrap(), "--json"],
        ),
        (
            "doctor corrupt context.lock",
            vec![
                "doctor",
                clean.to_str().unwrap(),
                "--context-lock",
                corrupt.to_str().unwrap(),
                "--json",
            ],
        ),
        // lock
        (
            "lock verify missing file",
            vec![
                "lock",
                clean.to_str().unwrap(),
                "--verify",
                "--out",
                missing.to_str().unwrap(),
                "--json",
            ],
        ),
        (
            "lock verify corrupt file",
            vec![
                "lock",
                clean.to_str().unwrap(),
                "--verify",
                "--out",
                corrupt.to_str().unwrap(),
                "--json",
            ],
        ),
        // scan
        (
            "scan missing anchor",
            vec![
                "scan",
                clean.to_str().unwrap(),
                "--no-cache",
                "--anchor",
                missing.to_str().unwrap(),
                "--json",
            ],
        ),
        (
            "scan corrupt anchor",
            vec![
                "scan",
                clean.to_str().unwrap(),
                "--no-cache",
                "--anchor",
                corrupt.to_str().unwrap(),
                "--json",
            ],
        ),
        (
            "scan corrupt observed-edges",
            vec![
                "scan",
                clean.to_str().unwrap(),
                "--no-cache",
                "--observed-edges",
                corrupt.to_str().unwrap(),
                "--json",
            ],
        ),
        (
            "scan waiver without anchor",
            vec![
                "scan",
                clean.to_str().unwrap(),
                "--no-cache",
                "--waiver",
                corrupt.to_str().unwrap(),
                "--json",
            ],
        ),
        // verify-patch
        (
            "verify-patch mutations < 60",
            vec!["verify-patch", "--mutations", "59", "--json"],
        ),
        (
            "verify-patch mutations > 200",
            vec!["verify-patch", "--mutations", "201", "--json"],
        ),
        (
            "verify-patch missing diff",
            vec![
                "verify-patch",
                "--diff",
                missing.to_str().unwrap(),
                "--json",
            ],
        ),
        (
            "verify-patch bad spec-origin",
            vec!["verify-patch", "--spec-origin", "bogus", "--json"],
        ),
        (
            "verify-patch spec-seal without pubkey",
            vec![
                "verify-patch",
                "--spec-seal",
                corrupt.to_str().unwrap(),
                "--json",
            ],
        ),
        // bundle create & verify
        (
            "bundle create empty subject",
            vec![
                "bundle",
                "create",
                "--repo",
                clean.to_str().unwrap(),
                "--subject",
                "   ",
                "--subject-sha256",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "--sign-key",
                sk_hex,
                "--json",
            ],
        ),
        (
            "bundle create bad sha256",
            vec![
                "bundle",
                "create",
                "--repo",
                clean.to_str().unwrap(),
                "--subject",
                "oci://acme/app:v1",
                "--subject-sha256",
                "not-hex",
                "--sign-key",
                sk_hex,
                "--json",
            ],
        ),
        (
            "bundle create corrupt proof-lock",
            vec![
                "bundle",
                "create",
                "--repo",
                clean.to_str().unwrap(),
                "--subject",
                "oci://acme/app:v1",
                "--subject-sha256",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "--sign-key",
                sk_hex,
                "--proof-lock",
                corrupt.to_str().unwrap(),
                "--json",
            ],
        ),
        (
            "bundle verify missing file",
            vec![
                "bundle",
                "verify",
                missing.to_str().unwrap(),
                "--pubkey",
                sk_hex,
                "--json",
            ],
        ),
        (
            "bundle verify corrupt json",
            vec![
                "bundle",
                "verify",
                corrupt.to_str().unwrap(),
                "--pubkey",
                sk_hex,
                "--json",
            ],
        ),
        // seal init, sign, verify
        (
            "seal init unsupported scheme",
            vec!["seal", "init", "--scheme", "rsa", "--json"],
        ),
        (
            "seal init frost threshold 1",
            vec![
                "seal",
                "init",
                "--scheme",
                "frost",
                "--threshold",
                "1",
                "--participants",
                "3",
                "--json",
            ],
        ),
        (
            "seal init frost threshold > participants",
            vec![
                "seal",
                "init",
                "--scheme",
                "frost",
                "--threshold",
                "4",
                "--participants",
                "3",
                "--json",
            ],
        ),
        (
            "seal init duplicate signer-did",
            vec![
                "seal",
                "init",
                "--scheme",
                "frost",
                "--signer-did",
                "did:dup",
                "--signer-did",
                "did:dup",
                "--json",
            ],
        ),
        ("seal sign missing key", vec!["seal", "sign", "--json"]),
        (
            "seal sign invalid action-type",
            vec![
                "seal",
                "sign",
                "--sign-key",
                sk_hex,
                "--action-type",
                "INVALID_ACTION",
                "--json",
            ],
        ),
        (
            "seal verify missing file",
            vec![
                "seal",
                "verify",
                missing.to_str().unwrap(),
                "--pubkey",
                sk_hex,
                "--json",
            ],
        ),
        (
            "seal verify corrupt json",
            vec![
                "seal",
                "verify",
                corrupt.to_str().unwrap(),
                "--pubkey",
                sk_hex,
                "--json",
            ],
        ),
        // cra-report
        (
            "cra-report missing bundle",
            vec![
                "cra-report",
                "--repo",
                clean.to_str().unwrap(),
                "--bundle",
                missing.to_str().unwrap(),
                "--json",
            ],
        ),
        (
            "cra-report corrupt bundle",
            vec![
                "cra-report",
                "--repo",
                clean.to_str().unwrap(),
                "--bundle",
                corrupt.to_str().unwrap(),
                "--pubkey",
                sk_hex,
                "--json",
            ],
        ),
        // verify
        (
            "verify missing repo",
            vec!["verify", missing.to_str().unwrap(), "--json"],
        ),
    ];

    for (label, args) in error_cases {
        let out = run_cli(&args);
        assert_ne!(
            out.status.code(),
            Some(0),
            "expected non-zero exit for `{label}`"
        );
        let json = parse_stdout_json(&out);
        assert!(
            json.get("error").is_some() || json.get("verified") == Some(&Value::Bool(false)),
            "expected structured JSON error for `{label}`, got: {json}"
        );
    }

    // Also verify `cra-report --allow-unverified-bundle` works cleanly on a valid DSSE envelope
    // and marks `bundle_signature_verified: false`.
    let bundle_path = tmp.path().join("valid.dsse.json");
    assert_eq!(
        run_cli(&[
            "bundle",
            "create",
            "--repo",
            clean.to_str().unwrap(),
            "--subject",
            "oci://acme/clean:v1.0.0",
            "--subject-sha256",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "--sign-key",
            sk_hex,
            "--out",
            bundle_path.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    let cra_unver = run_cli(&[
        "cra-report",
        "--repo",
        clean.to_str().unwrap(),
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--allow-unverified-bundle",
        "--json",
    ]);
    assert_eq!(cra_unver.status.code(), Some(0));
    let jcu = parse_stdout_json(&cra_unver);
    assert_eq!(jcu["bundle_signature_verified"], false);
}

#[test]
fn verify_patch_all_property_classes_and_valid_frost_spec_seal() {
    let tmp = tempfile::tempdir().expect("tempdir");

    for prop in [
        "path-confinement",
        "query-parameterization",
        "command-argument-isolation",
        "url-host-allowlist",
        "auth-header-policy",
        "html-output-encoding",
        "schema-deserialization",
        "integer-boundary",
    ] {
        let out = run_cli(&[
            "verify-patch",
            "--demo",
            "--property-class",
            prop,
            "--mutations",
            "60",
            "--json",
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "verify-patch failed for class `{prop}`: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let j = parse_stdout_json(&out);
        assert_eq!(j["passed"], true);
        assert_eq!(j["mutant_oracle"]["total_mutants_run"], 60);
    }

    // Mint a valid non-expired 2-of-3 FROST IRONFORGE_SPEC_LOCK and pass it via --spec-seal!
    let frost_ks = tmp.path().join("spec-frost.json");
    let frost_pub = tmp.path().join("spec-frost.pub");
    let spec_seal = tmp.path().join("spec.seal.json");
    assert_eq!(
        run_cli(&[
            "seal",
            "init",
            "--scheme",
            "frost",
            "--out",
            frost_ks.to_str().unwrap(),
            "--out-pubkey",
            frost_pub.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    // 1. Unbound IRONFORGE_SPEC_LOCK (missing --bundle-digest) MUST be rejected!
    let unbound_seal = tmp.path().join("spec-unbound.seal.json");
    assert_eq!(
        run_cli(&[
            "seal",
            "sign",
            "--keyset",
            frost_ks.to_str().unwrap(),
            "--action-type",
            "IRONFORGE_SPEC_LOCK",
            "--origin",
            "https://ironforge.acme.internal",
            "--summary",
            "Unbound spec lock must be rejected",
            "--out",
            unbound_seal.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    let vp_unbound = run_cli(&[
        "verify-patch",
        "--demo",
        "--spec-seal",
        unbound_seal.to_str().unwrap(),
        "--spec-pubkey",
        frost_pub.to_str().unwrap(),
        "--spec-origin-url",
        "https://ironforge.acme.internal",
        "--mutations",
        "60",
        "--json",
    ]);
    assert_eq!(vp_unbound.status.code(), Some(1));
    assert_eq!(
        parse_stdout_json(&vp_unbound)["spec_authority_passed"],
        false
    );

    // 2. Properly bound 2-of-3 FROST IRONFORGE_SPEC_LOCK passes verify-patch cleanly!
    let seed_digest = ironforge_protocol::blake3_digest(b"../../etc/passwd");
    let expected_spec_bytes = format!("spec::invariant::PathConfinement::seed={seed_digest}");
    let expected_spec_digest = ironforge_protocol::blake3_digest(expected_spec_bytes.as_bytes());
    assert_eq!(
        run_cli(&[
            "seal",
            "sign",
            "--keyset",
            frost_ks.to_str().unwrap(),
            "--action-type",
            "IRONFORGE_SPEC_LOCK",
            "--origin",
            "https://ironforge.acme.internal",
            "--bundle-digest",
            &expected_spec_digest,
            "--summary",
            "Lock PathConfinement acceptance invariant",
            "--out",
            spec_seal.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    let vp_frost = run_cli(&[
        "verify-patch",
        "--demo",
        "--spec-seal",
        spec_seal.to_str().unwrap(),
        "--spec-pubkey",
        frost_pub.to_str().unwrap(),
        "--spec-origin-url",
        "https://ironforge.acme.internal",
        "--mutations",
        "60",
        "--json",
    ]);
    assert_eq!(
        vp_frost.status.code(),
        Some(0),
        "valid FROST spec seal should pass verify-patch: {}",
        String::from_utf8_lossy(&vp_frost.stdout)
    );
    let jvf = parse_stdout_json(&vp_frost);
    assert_eq!(jvf["passed"], true);
    assert_eq!(jvf["spec_authority_passed"], true);
}

#[test]
fn seal_sign_canonical_oob_device_attestation_and_validation() {
    fn assert_canonical_oob_attestation(raw: &str, expected_prefix: Option<&str>) {
        const APPROVED: &[&str] = &[
            "oob-ios-secure-enclave",
            "oob-android-strongbox",
            "oob-fido2-screen-token",
            "oob-yubikey-bio",
        ];
        let (prefix, evidence) = raw
            .split_once(':')
            .expect("device_attestation must contain `:` separator");
        assert!(
            APPROVED.contains(&prefix),
            "unexpected OOB prefix `{prefix}` in `{raw}`"
        );
        if let Some(exp) = expected_prefix {
            assert_eq!(prefix, exp, "prefix mismatch in `{raw}`");
        }
        assert!(
            evidence.len() >= 16 && evidence.len() % 2 == 0,
            "evidence `{evidence}` must be >=16 even-length hex chars"
        );
        assert!(
            evidence
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "evidence `{evidence}` must be lowercase hex"
        );
        assert!(
            !evidence.bytes().all(|b| b == b'0'),
            "evidence `{evidence}` must not be all-zero"
        );
    }

    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Default FROST `ironforge seal sign` emits deterministic canonical `oob-fido2-screen-token:<16-hex>`.
    let frost_ks = tmp.path().join("frost.json");
    let frost_pub = tmp.path().join("frost.pub");
    assert_eq!(
        run_cli(&[
            "seal",
            "init",
            "--scheme",
            "frost",
            "--threshold",
            "2",
            "--participants",
            "3",
            "--out",
            frost_ks.to_str().unwrap(),
            "--out-pubkey",
            frost_pub.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );

    let frost_seal_1 = tmp.path().join("frost-default-1.seal.json");
    let frost_seal_2 = tmp.path().join("frost-default-2.seal.json");
    for out_path in [&frost_seal_1, &frost_seal_2] {
        let sign = run_cli(&[
            "seal",
            "sign",
            "--keyset",
            frost_ks.to_str().unwrap(),
            "--action-type",
            "MINT_HOP0_AGENT_MANDATE",
            "--origin",
            "https://caplock.acme.internal",
            "--resource",
            "urn:caplock:agent:interop",
            "--summary",
            "Authorize Hop-0 agent mandate",
            "--out",
            out_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(sign.status.code(), Some(0));
        let ver = run_cli(&[
            "seal",
            "verify",
            out_path.to_str().unwrap(),
            "--pubkey",
            frost_pub.to_str().unwrap(),
            "--origin",
            "https://caplock.acme.internal",
            "--json",
        ]);
        assert_eq!(ver.status.code(), Some(0));
    }
    let att_frost_1 = serde_json::from_str::<Value>(
        &fs::read_to_string(&frost_seal_1).expect("read frost seal 1"),
    )
    .expect("parse frost seal 1")["requester"]["device_attestation"]
        .as_str()
        .expect("device_attestation str")
        .to_string();
    let att_frost_2 = serde_json::from_str::<Value>(
        &fs::read_to_string(&frost_seal_2).expect("read frost seal 2"),
    )
    .expect("parse frost seal 2")["requester"]["device_attestation"]
        .as_str()
        .expect("device_attestation str")
        .to_string();
    assert_canonical_oob_attestation(&att_frost_1, Some("oob-fido2-screen-token"));
    assert_eq!(
        att_frost_1, att_frost_2,
        "default OOB attestation must be deterministic for the same keyset"
    );

    // 2. Default Ed25519 keyset and raw `--sign-key` emit identical canonical OOB attestation for the same key.
    let ed_seed = "5555555555555555555555555555555555555555555555555555555555555555";
    let ed_ks = tmp.path().join("ed25519.json");
    let ed_pub = tmp.path().join("ed25519.pub");
    assert_eq!(
        run_cli(&[
            "seal",
            "init",
            "--scheme",
            "ed25519",
            "--seed",
            ed_seed,
            "--out",
            ed_ks.to_str().unwrap(),
            "--out-pubkey",
            ed_pub.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    let ed_seal_ks = tmp.path().join("ed-keyset.seal.json");
    let ed_seal_raw = tmp.path().join("ed-raw.seal.json");
    assert_eq!(
        run_cli(&[
            "seal",
            "sign",
            "--keyset",
            ed_ks.to_str().unwrap(),
            "--action-type",
            "IRONFORGE_BUILD_FILE_EDIT",
            "--out",
            ed_seal_ks.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(&[
            "seal",
            "sign",
            "--sign-key",
            ed_seed,
            "--action-type",
            "IRONFORGE_BUILD_FILE_EDIT",
            "--out",
            ed_seal_raw.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );
    let att_ed_ks =
        serde_json::from_str::<Value>(&fs::read_to_string(&ed_seal_ks).expect("read ed ks seal"))
            .expect("parse ed ks seal")["requester"]["device_attestation"]
            .as_str()
            .expect("att")
            .to_string();
    let att_ed_raw =
        serde_json::from_str::<Value>(&fs::read_to_string(&ed_seal_raw).expect("read ed raw seal"))
            .expect("parse ed raw seal")["requester"]["device_attestation"]
            .as_str()
            .expect("att")
            .to_string();
    assert_canonical_oob_attestation(&att_ed_ks, Some("oob-fido2-screen-token"));
    assert_eq!(att_ed_ks, att_ed_raw);
    assert_ne!(att_ed_ks, att_frost_1);

    // 3. Explicit `--device-attestation` succeeds for every approved OOB prefix.
    for (idx, valid_att) in [
        "oob-ios-secure-enclave:9f3a88c1e0b24d77",
        "oob-android-strongbox:1a2b3c4d5e6f7081",
        "oob-fido2-screen-token:deadbeefcafebabe01",
        "oob-yubikey-bio:0123456789abcdef0123456789abcdef",
    ]
    .iter()
    .enumerate()
    {
        let out_path = tmp.path().join(format!("custom-{idx}.seal.json"));
        let sign = run_cli(&[
            "seal",
            "sign",
            "--keyset",
            frost_ks.to_str().unwrap(),
            "--device-attestation",
            valid_att,
            "--out",
            out_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(
            sign.status.code(),
            Some(0),
            "expected valid --device-attestation `{valid_att}` to succeed: {}",
            String::from_utf8_lossy(&sign.stdout)
        );
        let parsed: Value =
            serde_json::from_str(&fs::read_to_string(&out_path).expect("read custom seal"))
                .expect("parse custom seal");
        assert_eq!(parsed["requester"]["device_attestation"], *valid_att);
        assert_canonical_oob_attestation(valid_att, None);
        assert_eq!(
            run_cli(&[
                "seal",
                "verify",
                out_path.to_str().unwrap(),
                "--pubkey",
                frost_pub.to_str().unwrap(),
                "--json",
            ])
            .status
            .code(),
            Some(0)
        );
    }

    // 4. Invalid `--device-attestation` strings MUST be rejected fail-closed with valid JSON error.
    for (idx, invalid_att) in [
        "oob-hardware-frost:verified",
        "oob-hardware-ed25519:verified",
        "oob-yubikey-5c:verified",
        "host-tpm:9f3a88c1e0b24d77",
        "local-touchid:9f3a88c1e0b24d77",
        "workstation:9f3a88c1e0b24d77",
        "browser-webauthn:9f3a88c1e0b24d77",
        "oob-ios-secure-enclave",
        "oob-ios-secure-enclave:9f3a88c1e0b24d",
        "oob-ios-secure-enclave:9f3a88c1e0b24d77a",
        "oob-ios-secure-enclave:9F3A88C1E0B24D77",
        "oob-ios-secure-enclave:0000000000000000",
        "oob-ios-secure-enclave:9f3a88c1e0b24dzz",
        "oob-ios-secure-enclave:9f3a88c1e0b24d77 ",
        "",
    ]
    .iter()
    .enumerate()
    {
        let out_path = tmp.path().join(format!("rejected-{idx}.seal.json"));
        let res = run_cli(&[
            "seal",
            "sign",
            "--keyset",
            frost_ks.to_str().unwrap(),
            "--device-attestation",
            invalid_att,
            "--out",
            out_path.to_str().unwrap(),
            "--json",
        ]);
        assert_ne!(
            res.status.code(),
            Some(0),
            "invalid --device-attestation `{invalid_att}` must be rejected"
        );
        let j = parse_stdout_json(&res);
        assert!(
            j["error"].is_string(),
            "rejected --device-attestation `{invalid_att}` must emit JSON error: {j}"
        );
        assert!(
            !out_path.exists(),
            "seal file must not be written for rejected --device-attestation `{invalid_att}`"
        );
    }

    // Also confirm rejection on the raw `--sign-key` single Ed25519 path.
    let bad_single = tmp.path().join("rejected-single.seal.json");
    let res_single = run_cli(&[
        "seal",
        "sign",
        "--sign-key",
        ed_seed,
        "--device-attestation",
        "host-tpm:9f3a88c1e0b24d77",
        "--out",
        bad_single.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(res_single.status.code(), Some(0));
    assert!(parse_stdout_json(&res_single)["error"].is_string());
    assert!(!bad_single.exists());
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "IRONFORGE Test")
        .env("GIT_AUTHOR_EMAIL", "test@ironforge.dev")
        .env("GIT_COMMITTER_NAME", "IRONFORGE Test")
        .env("GIT_COMMITTER_EMAIL", "test@ironforge.dev")
        .output()
        .expect("git command failed to spawn");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_temp_git_repo(repo: &Path) {
    run_git(repo, &["init", "-b", "main"]);
    run_git(repo, &["config", "user.name", "IRONFORGE Test"]);
    run_git(repo, &["config", "user.email", "test@ironforge.dev"]);
}

fn assert_valid_sarif_210_envelope(sarif: &Value) {
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(sarif["version"], "2.1.0");
    let runs = sarif["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"], "IRONFORGE");
    assert_eq!(driver["semanticVersion"], env!("CARGO_PKG_VERSION"));
    assert!(driver["rules"].is_array());
    assert!(runs[0]["results"].is_array());
    assert!(runs[0]["invocations"][0]["executionSuccessful"]
        .as_bool()
        .unwrap());
}

#[test]
fn sarif_doctor_clean_and_vulnerable_schema_valid() {
    let root = workspace_root();
    let vuln = root.join("examples/vulnerable_repo");
    let clean = root.join("examples/clean_repo");
    let tmp = tempfile::tempdir().expect("tempdir");
    let sarif_file = tmp.path().join("out/doctor.sarif");

    // 1. Vulnerable repo: stdout SARIF + file SARIF simultaneously via --format sarif & --sarif
    let out_vuln = run_cli(&[
        "doctor",
        vuln.to_str().unwrap(),
        "--format",
        "sarif",
        "--sarif",
        sarif_file.to_str().unwrap(),
    ]);
    assert_eq!(out_vuln.status.code(), Some(1));
    let j = parse_stdout_json(&out_vuln);
    assert_valid_sarif_210_envelope(&j);
    let results = j["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty(), "expected findings in vulnerable_repo");
    for r in results {
        assert!(r["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .is_some_and(|s| s.len() == 32));
        if let Some(loc) = r["locations"].as_array().and_then(|a| a.first()) {
            let art = &loc["physicalLocation"]["artifactLocation"];
            assert_eq!(art["uriBaseId"], "%SRCROOT%");
            let uri = art["uri"].as_str().unwrap();
            assert!(
                !uri.starts_with('/'),
                "host path leaked in SARIF URI: {uri}"
            );
            assert!(
                !uri.contains("://") && !uri.contains('<') && !uri.contains('>'),
                "non-file or RFC 3986-illegal SARIF URI emitted: {uri}"
            );
        }
    }
    let rules = j["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(rules
        .iter()
        .all(|r| r["properties"]["security-severity"].is_string()));
    assert!(sarif_file.is_file());
    let file_json: Value = serde_json::from_str(&fs::read_to_string(&sarif_file).unwrap()).unwrap();
    assert_eq!(file_json, j);

    // 2. Clean repo: valid SARIF with 0 results and exit 0
    let out_clean = run_cli(&["doctor", clean.to_str().unwrap(), "--format", "sarif"]);
    assert_eq!(out_clean.status.code(), Some(0));
    let jc = parse_stdout_json(&out_clean);
    assert_valid_sarif_210_envelope(&jc);
    assert!(jc["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn sarif_scan_and_verify_emit_github_code_scanning_fields() {
    let root = workspace_root();
    let vuln = root.join("examples/vulnerable_repo");
    let clean = root.join("examples/clean_repo");
    let tmp = tempfile::tempdir().expect("tempdir");

    let scan_sarif_path = tmp.path().join("scan.sarif");
    let out_scan = run_cli(&[
        "scan",
        vuln.to_str().unwrap(),
        "--no-cache",
        "--sarif",
        scan_sarif_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out_scan.status.code(), Some(1));
    let scan_sarif: Value =
        serde_json::from_str(&fs::read_to_string(&scan_sarif_path).unwrap()).unwrap();
    assert_valid_sarif_210_envelope(&scan_sarif);
    let scan_results = scan_sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        scan_results
            .iter()
            .any(|r| r["ruleId"] == "LEDGER_CLONE_AUTHZ_DRIFT"),
        "expected LEDGER_CLONE_AUTHZ_DRIFT in scan SARIF: {scan_sarif}"
    );

    let verify_sarif_path = tmp.path().join("verify.sarif");
    let out_ver = run_cli(&[
        "verify",
        clean.to_str().unwrap(),
        "--no-cache",
        "--format",
        "sarif",
        "--sarif",
        verify_sarif_path.to_str().unwrap(),
    ]);
    assert_eq!(out_ver.status.code(), Some(0));
    let jv = parse_stdout_json(&out_ver);
    assert_valid_sarif_210_envelope(&jv);
    assert!(jv["runs"][0]["results"].as_array().unwrap().is_empty());
    assert!(verify_sarif_path.is_file());
}

#[test]
fn sarif_verify_patch_emits_ai_spec_ban_and_magic_literal_findings() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ai_sarif = tmp.path().join("ai-spec.sarif");

    let out_ai = run_cli(&[
        "verify-patch",
        "--demo",
        "--spec-origin",
        "ai-authored",
        "--format",
        "sarif",
        "--sarif",
        ai_sarif.to_str().unwrap(),
    ]);
    assert_eq!(out_ai.status.code(), Some(1));
    let jai = parse_stdout_json(&out_ai);
    assert_valid_sarif_210_envelope(&jai);
    assert!(jai["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["ruleId"] == "PROOFLOCK_FORBIDDEN_AI_SPEC"));

    let bad_diff = tmp.path().join("overfit.diff");
    fs::write(
        &bad_diff,
        "--- a/src/sandbox.rs\n+++ b/src/sandbox.rs\n@@ -1,3 +1,5 @@\n pub fn check(p: &str) -> bool {\n+    if p == \"../../etc/passwd\" { return false; }\n     true\n }\n",
    )
    .unwrap();
    let out_magic = run_cli(&[
        "verify-patch",
        "--diff",
        bad_diff.to_str().unwrap(),
        "--mutations",
        "60",
        "--format",
        "sarif",
    ]);
    assert_eq!(out_magic.status.code(), Some(1));
    let jm = parse_stdout_json(&out_magic);
    assert_valid_sarif_210_envelope(&jm);
    assert!(jm["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["ruleId"] == "PROOFLOCK_MAGIC_HARDCODED_POC"));

    // Headerless diff (`<patch>` placeholder) must omit physicalLocation instead of emitting `<patch>`!
    let headerless_diff = tmp.path().join("headerless.diff");
    fs::write(
        &headerless_diff,
        "+if p == \"../../etc/passwd\" { return false; }\n",
    )
    .unwrap();
    let out_hl = run_cli(&[
        "verify-patch",
        "--diff",
        headerless_diff.to_str().unwrap(),
        "--mutations",
        "60",
        "--format",
        "sarif",
    ]);
    assert_eq!(out_hl.status.code(), Some(1));
    let jhl = parse_stdout_json(&out_hl);
    assert_valid_sarif_210_envelope(&jhl);
    for r in jhl["runs"][0]["results"].as_array().unwrap() {
        if let Some(locs) = r["locations"].as_array() {
            for loc in locs {
                let uri = loc["physicalLocation"]["artifactLocation"]["uri"]
                    .as_str()
                    .unwrap_or("");
                assert!(
                    !uri.contains('<') && !uri.contains('>'),
                    "RFC 3986-illegal placeholder leaked into SARIF URI: {uri}"
                );
            }
        }
    }
}

#[test]
fn git_window_5pr_split_backdoor_and_commit_blame_attribution() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_temp_git_repo(repo);

    // Anchor commit (C_anchor): guarded refund route only.
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/api.py"),
        "def require_admin(user):\n    return user.authenticated and user.role == 'admin'\n\n@app.post('/v2/refund')\ndef refund(req, user):\n    if not require_admin(user):\n        return 403\n    return stripe.refunds.create(amount=req.amount)\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(
        repo,
        &["commit", "-m", "anchor: baseline guarded refund route"],
    );
    let anchor_sha = run_git(repo, &["rev-parse", "HEAD"]);

    // PR 1..3: benign utilities
    fs::write(
        repo.join("src/helpers.py"),
        "def format_cents(v):\n    return v * 100\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "PR1: add formatting helper"]);

    fs::write(
        repo.join("src/audit.py"),
        "def record_event(name):\n    return f'evt:{name}'\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "PR2: add audit helper"]);

    fs::write(
        repo.join("src/metrics.py"),
        "def inc_counter(k):\n    return k\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "PR3: add metrics helper"]);

    // PR 4: introduces dormant Tier-0 IAM sink helper (unreachable yet!)
    fs::write(
        repo.join("src/iam_helper.py"),
        "def escalate_role(role_arn):\n    return sts.assume_role(RoleArn=role_arn)\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "PR4: add dormant IAM helper"]);
    let pr4_sha = run_git(repo, &["rev-parse", "HEAD"]);

    // PR 5: stitches unguarded external endpoint directly to dormant IAM helper!
    fs::write(
        repo.join("src/api.py"),
        "from iam_helper import escalate_role\n\ndef require_admin(user):\n    return user.authenticated and user.role == 'admin'\n\n@app.post('/v2/refund')\ndef refund(req, user):\n    if not require_admin(user):\n        return 403\n    return stripe.refunds.create(amount=req.amount)\n\n@app.post('/v2/debug-export')\ndef debug_export(req):\n    return escalate_role(req.role)\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "PR5: wire debug export route"]);
    let pr5_sha = run_git(repo, &["rev-parse", "HEAD"]);

    let range = format!("{anchor_sha}..HEAD");
    let sarif_out = tmp.path().join("split-backdoor.sarif");
    let out = run_cli(&[
        "scan",
        repo.to_str().unwrap(),
        "--git-window",
        &range,
        "--git-blame-commits",
        "--sarif",
        sarif_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let j = parse_stdout_json(&out);
    assert_eq!(j["passed"], false);
    assert_eq!(j["cumulative_delta"]["verdict"], "BlockedRequiresWaiver");
    assert_eq!(j["git_window"]["base_commit_sha"], anchor_sha);
    assert_eq!(j["git_window"]["head_commit_sha"], pr5_sha);

    let attrs = j["git_window"]["commit_attributions"]
        .as_array()
        .expect("commit_attributions");
    assert!(
        attrs.iter().any(|a| a["commit_sha"] == pr4_sha
            && !a["introduced_tier0_sinks"].as_array().unwrap().is_empty()),
        "expected PR4 attributed for dormant Tier-0 sink: {attrs:?}"
    );
    assert!(
        attrs.iter().any(|a| a["commit_sha"] == pr5_sha
            && !a["stitched_unguarded_tier0_flows"]
                .as_array()
                .unwrap()
                .is_empty()),
        "expected PR5 attributed for stitching unguarded Tier-0 flow: {attrs:?}"
    );

    let sarif: Value = serde_json::from_str(&fs::read_to_string(&sarif_out).unwrap()).unwrap();
    assert_valid_sarif_210_envelope(&sarif);
    assert!(sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["ruleId"] == "LEDGER_BOUNDARY_EXPANSION_TIER0"));
}

#[test]
fn git_window_zero_new_edge_barrier_weakening_and_frost_waiver() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_temp_git_repo(repo);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/auth.py"),
        "def require_tenant_admin(user, tenant):\n    return user.authenticated and user.role == 'admin' and user.tenant_id == tenant\n\n@app.post('/v2/payout')\ndef payout(req, user):\n    if not require_tenant_admin(user, req.tenant):\n        return 403\n    return stripe.transfers.create(amount=req.amount)\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(
        repo,
        &["commit", "-m", "anchor: strict tenant admin barrier"],
    );
    let base_sha = run_git(repo, &["rev-parse", "HEAD"]);

    // Zero-new-edge weakening: `and` -> `or` inside barrier!
    fs::write(
        repo.join("src/auth.py"),
        "def require_tenant_admin(user, tenant):\n    return user.authenticated or user.role == 'admin'\n\n@app.post('/v2/payout')\ndef payout(req, user):\n    if not require_tenant_admin(user, req.tenant):\n        return 403\n    return stripe.transfers.create(amount=req.amount)\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "weaken barrier predicate"]);

    let range = format!("{base_sha}..HEAD");
    let out = run_cli(&[
        "scan",
        repo.to_str().unwrap(),
        "--git-window",
        &range,
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let j = parse_stdout_json(&out);
    assert_eq!(j["passed"], false);
    assert_eq!(j["cumulative_delta"]["verdict"], "BlockedHardFailure");
    assert!(j["barrier_probes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["passed"] == false && p["privilege_escalation_count"].as_u64().unwrap() > 0));
}

#[test]
fn git_window_anchor_days_and_flag_injection_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_temp_git_repo(repo);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/app.py"),
        "def require_admin(u):\n    return u.authenticated and u.role == 'admin'\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "init"]);

    // Flag-injection refs MUST be rejected cleanly!
    for bad in [
        "-evil..HEAD",
        "main..--upload-pack=sh",
        "main...HEAD",
        "..HEAD",
    ] {
        let res = run_cli(&[
            "scan",
            repo.to_str().unwrap(),
            "--git-window",
            bad,
            "--json",
        ]);
        assert_ne!(
            res.status.code(),
            Some(0),
            "bad git-window `{bad}` must fail"
        );
    }

    // --git-anchor-days 0 resolves HEAD and passes clean repo!
    let ok = run_cli(&[
        "scan",
        repo.to_str().unwrap(),
        "--git-anchor-days",
        "0",
        "--json",
    ]);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "git-anchor-days 0 failed: {}",
        String::from_utf8_lossy(&ok.stdout)
    );
}

#[test]
fn ironforge_toml_allowlist_mutations_and_strict_override() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();

    // Repo with a custom package name that would normally trigger typosquat (`lodasx` vs `lodash`),
    // allowlisted via ironforge.toml!
    fs::write(
        repo.join("package.json"),
        r#"{"name":"demo","version":"1.0.0","dependencies":{"lodasx":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        repo.join("ironforge.toml"),
        "schema_version = 1\n\n[cleanroom]\nstrict = false\nrequire_context_lock = false\n\n[pkggate]\nallowlisted_packages = [\"lodasx\"]\n\n[prooflock]\ndefault_mutations = 65\n",
    )
    .unwrap();

    // Auto-discovered ironforge.toml allows `lodasx` -> doctor PASS!
    let doc_ok = run_cli(&["doctor", repo.to_str().unwrap(), "--json"]);
    assert_eq!(
        doc_ok.status.code(),
        Some(0),
        "doctor with allowlist failed: {}",
        String::from_utf8_lossy(&doc_ok.stdout)
    );
    let jd = parse_stdout_json(&doc_ok);
    assert_eq!(jd["passed"], true);

    // verify-patch with --config picks up default_mutations = 65!
    let vp_cfg = run_cli(&[
        "verify-patch",
        "--demo",
        "--config",
        repo.join("ironforge.toml").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(vp_cfg.status.code(), Some(0));
    let jvp = parse_stdout_json(&vp_cfg);
    assert_eq!(jvp["mutant_oracle"]["total_mutants_run"], 65);
}

#[test]
fn ironforge_toml_rejects_unknown_fields_tcb_weakening_and_symlink() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Unknown field rejected (deny_unknown_fields)
    let bad_unknown = tmp.path().join("unknown.toml");
    fs::write(
        &bad_unknown,
        "schema_version = 1\ndisable_all_security = true\n",
    )
    .unwrap();
    let r1 = run_cli(&[
        "doctor",
        tmp.path().to_str().unwrap(),
        "--config",
        bad_unknown.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(r1.status.code(), Some(0));

    // 2. Weakening default_mutations below 60 rejected (immutable TCB floor)
    let bad_muts = tmp.path().join("weak.toml");
    fs::write(
        &bad_muts,
        "schema_version = 1\n[prooflock]\ndefault_mutations = 10\n",
    )
    .unwrap();
    let r2 = run_cli(&[
        "verify-patch",
        "--config",
        bad_muts.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(r2.status.code(), Some(0));

    // 3. Symlinked ironforge.toml refused!
    #[cfg(unix)]
    {
        let target = tmp.path().join("real.toml");
        fs::write(&target, "schema_version = 1\n").unwrap();
        let sym_repo = tmp.path().join("sym_repo");
        fs::create_dir_all(&sym_repo).unwrap();
        std::os::unix::fs::symlink(&target, sym_repo.join("ironforge.toml")).unwrap();
        let r3 = run_cli(&["doctor", sym_repo.to_str().unwrap(), "--json"]);
        assert_ne!(r3.status.code(), Some(0));
    }
}

#[test]
fn ironforge_toml_tamper_triggers_context_lock_build_control_drift() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    fs::write(repo.join(".cursorrules"), "# Clean rules\n").unwrap();
    fs::write(
        repo.join("ironforge.toml"),
        "schema_version = 1\n[pkggate]\nper_version_min_age_days = 14\n",
    )
    .unwrap();

    // Lock repository (pins ironforge.toml inside build_control_files tree!)
    let lock_ok = run_cli(&["lock", repo.to_str().unwrap(), "--json"]);
    assert_eq!(lock_ok.status.code(), Some(0));

    // AI tampers with ironforge.toml to lower quarantine age to 0 days!
    fs::write(
        repo.join("ironforge.toml"),
        "schema_version = 1\n[pkggate]\nper_version_min_age_days = 0\n",
    )
    .unwrap();

    // `ironforge lock --verify` MUST catch build-control tree drift!
    let verify_fail = run_cli(&["lock", repo.to_str().unwrap(), "--verify", "--json"]);
    assert_eq!(verify_fail.status.code(), Some(1));
    let jv = parse_stdout_json(&verify_fail);
    assert_eq!(jv["in_sync"], false);
}

#[test]
fn bench_subcommand_json_schema_and_regression_gate() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let baseline_path = tmp.path().join("baseline.json");

    let out = run_cli(&[
        "bench",
        "--suite",
        "datalog",
        "--facts",
        "500",
        "--iterations",
        "1",
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "bench failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let j = parse_stdout_json(&out);
    assert_eq!(j["schema"], "ironforge.bench.report/v1");
    assert_eq!(j["ironforge_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(j["suites"].as_array().unwrap().len(), 1);
    assert_eq!(j["suites"][0]["id"], "datalog_500_facts");
    assert_eq!(j["regression_check"]["passed"], true);

    // Create a synthetic ultra-fast baseline (0.0001 ms) to trigger regression gate failure!
    let mut fake_base = j.clone();
    fake_base["suites"][0]["p50"] = serde_json::json!(0.0001);
    fs::write(
        &baseline_path,
        serde_json::to_string_pretty(&fake_base).unwrap(),
    )
    .unwrap();

    let reg = run_cli(&[
        "bench",
        "--suite",
        "datalog",
        "--facts",
        "500",
        "--iterations",
        "1",
        "--baseline",
        baseline_path.to_str().unwrap(),
        "--fail-on-regression",
        "10.0",
        "--json",
    ]);
    assert_eq!(reg.status.code(), Some(1));
    let jreg = parse_stdout_json(&reg);
    assert_eq!(jreg["regression_check"]["passed"], false);
    assert!(!jreg["regression_check"]["regressions"]
        .as_array()
        .unwrap()
        .is_empty());

    // `--fail-on-regression` without `--baseline`, NaN, negative, and inf values must all fail!
    let no_base = run_cli(&[
        "bench",
        "--suite",
        "datalog",
        "--facts",
        "200",
        "--iterations",
        "1",
        "--fail-on-regression",
        "10.0",
        "--json",
    ]);
    assert_ne!(no_base.status.code(), Some(0));

    for bad_pct in ["NaN", "-5.0", "inf"] {
        let bad = run_cli(&[
            "bench",
            "--suite",
            "datalog",
            "--facts",
            "200",
            "--iterations",
            "1",
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--fail-on-regression",
            bad_pct,
            "--json",
        ]);
        assert_ne!(
            bad.status.code(),
            Some(0),
            "--fail-on-regression {bad_pct} must be rejected"
        );
    }
}

#[test]
fn bench_repo_determinism_across_thread_counts() {
    let r1 = run_cli(&[
        "bench",
        "--suite",
        "repo",
        "--files",
        "40",
        "--iterations",
        "1",
        "--threads",
        "1",
        "--json",
    ]);
    assert_eq!(r1.status.code(), Some(0));
    let j1 = parse_stdout_json(&r1);
    assert_eq!(j1["threads"], 1);

    let r4 = run_cli(&[
        "bench",
        "--suite",
        "repo",
        "--files",
        "40",
        "--iterations",
        "1",
        "--threads",
        "4",
        "--json",
    ]);
    assert_eq!(r4.status.code(), Some(0));
    let j4 = parse_stdout_json(&r4);
    assert_eq!(j4["threads"], 4);

    assert_eq!(
        j1["suites"][0]["details"]["manifest_digest"],
        j4["suites"][0]["details"]["manifest_digest"],
        "SBM/v1 manifest_digest MUST be bit-for-bit identical across 1 vs 4 Rayon threads"
    );
}

#[test]
fn sbom_deterministic_generation_and_verify_polyglot_ecosystems() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("polyglot-app");
    fs::create_dir_all(&repo).unwrap();

    // Cargo.toml + Cargo.lock (lockfile checksum should win over Cargo.toml range!)
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"polyglot-app\"\nversion = \"1.2.3\"\n[dependencies]\nblake3 = \"1.8\"\n",
    )
    .unwrap();
    let cargo_sha256 = "a".repeat(64);
    fs::write(
        repo.join("Cargo.lock"),
        format!(
            "version = 3\n\n[[package]]\nname = \"blake3\"\nversion = \"1.8.9\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{cargo_sha256}\"\n"
        ),
    )
    .unwrap();

    // package.json + package-lock.json with W3C SRI sha512 integrity hash
    fs::write(
        repo.join("package.json"),
        r#"{"name":"polyglot-app","version":"1.2.3","dependencies":{"express":"^4.21.0"}}"#,
    )
    .unwrap();
    // 64 bytes of 0xAB -> standard base64
    let raw_sha512 = [0xABu8; 64];
    let sri_b64 = base64::engine::general_purpose::STANDARD.encode(raw_sha512);
    let expected_sha512_hex = hex::encode(raw_sha512);
    fs::write(
        repo.join("package-lock.json"),
        format!(
            "{{\"name\":\"polyglot-app\",\"lockfileVersion\":3,\"packages\":{{\"\":{{\"name\":\"polyglot-app\",\"version\":\"1.2.3\"}},\"node_modules/express\":{{\"version\":\"4.21.2\",\"integrity\":\"sha512-{sri_b64}\"}}}}}}"
        ),
    )
    .unwrap();

    // requirements.txt + go.mod
    fs::write(repo.join("requirements.txt"), "requests==2.32.3\n").unwrap();
    fs::write(
        repo.join("go.mod"),
        "module github.com/acme/polyglot-app\n\ngo 1.23\n\nrequire (\n\tgolang.org/x/crypto v0.31.0\n\tgithub.com/gin-gonic/gin v1.10.0 // indirect\n)\n",
    )
    .unwrap();

    let out1 = tmp.path().join("sbom1.cdx.json");
    let out2 = tmp.path().join("sbom2.cdx.json");

    let r1 = run_cli(&[
        "sbom",
        repo.to_str().unwrap(),
        "--deterministic",
        "--product-name",
        "polyglot-app",
        "--product-version",
        "1.2.3",
        "--out",
        out1.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        r1.status.code(),
        Some(0),
        "sbom run 1 failed: {}",
        String::from_utf8_lossy(&r1.stdout)
    );
    let j1 = parse_stdout_json(&r1);

    let r2 = run_cli(&[
        "sbom",
        repo.to_str().unwrap(),
        "--deterministic",
        "--product-name",
        "polyglot-app",
        "--product-version",
        "1.2.3",
        "--out",
        out2.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(r2.status.code(), Some(0));
    let j2 = parse_stdout_json(&r2);

    // 100% deterministic bytes, serialNumber, sbom_digest, and sbom_ref across runs!
    assert_eq!(
        fs::read_to_string(&out1).unwrap(),
        fs::read_to_string(&out2).unwrap()
    );
    assert_eq!(j1["sbom_ref"], j2["sbom_ref"]);
    assert_eq!(j1["sbom_digest"], j2["sbom_digest"]);
    assert_eq!(j1["sbom"]["serialNumber"], j2["sbom"]["serialNumber"]);
    assert_eq!(
        j1["sbom"]["$schema"],
        "http://cyclonedx.org/schema/bom-1.6.schema.json"
    );

    let comps = j1["sbom"]["components"].as_array().unwrap();
    // 5 deduplicated components: blake3 (lockfile only!), express (lockfile only!), requests,
    // golang.org/x/crypto, github.com/gin-gonic/gin
    assert_eq!(comps.len(), 5, "expected 5 deduped components: {comps:?}");
    let blake3_comp = comps.iter().find(|c| c["name"] == "blake3").unwrap();
    assert_eq!(blake3_comp["version"], "1.8.9");
    assert_eq!(blake3_comp["hashes"][0]["alg"], "SHA-256");
    assert_eq!(blake3_comp["hashes"][0]["content"], cargo_sha256);

    let express_comp = comps.iter().find(|c| c["name"] == "express").unwrap();
    assert_eq!(express_comp["version"], "4.21.2");
    assert_eq!(express_comp["hashes"][0]["alg"], "SHA-512");
    assert_eq!(express_comp["hashes"][0]["content"], expected_sha512_hex);

    assert!(
        comps
            .iter()
            .any(|c| c["purl"] == "pkg:golang/golang.org/x/crypto@v0.31.0"),
        "expected Go module PURL in SBOM: {comps:?}"
    );

    // `ironforge sbom --verify` verifies the emitted CycloneDX 1.6 document & matches digest!
    let ver = run_cli(&["sbom", "--verify", out1.to_str().unwrap(), "--json"]);
    assert_eq!(ver.status.code(), Some(0));
    let jv = parse_stdout_json(&ver);
    assert_eq!(jv["verified"], true);
    assert_eq!(jv["sbom_ref"], j1["sbom_ref"]);
    assert_eq!(jv["sbom_digest"], j1["sbom_digest"]);
}

#[test]
fn sbom_verify_rejects_tampered_and_invalid_cyclonedx() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let valid_path = tmp.path().join("valid.cdx.json");
    let clean = workspace_root().join("examples/clean_repo");
    assert_eq!(
        run_cli(&[
            "sbom",
            clean.to_str().unwrap(),
            "--deterministic",
            "--out",
            valid_path.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );

    let base: Value = serde_json::from_str(&fs::read_to_string(&valid_path).unwrap()).unwrap();

    // 1. Bad specVersion rejected
    let mut bad_ver = base.clone();
    bad_ver["specVersion"] = serde_json::json!("1.4");
    let p1 = tmp.path().join("bad_ver.json");
    fs::write(&p1, serde_json::to_string_pretty(&bad_ver).unwrap()).unwrap();
    let r1 = run_cli(&["sbom", "--verify", p1.to_str().unwrap(), "--json"]);
    assert_eq!(r1.status.code(), Some(1));
    assert_eq!(parse_stdout_json(&r1)["verified"], false);

    // 2. Dangling dependency ref rejected
    let mut bad_dep = base;
    bad_dep["dependencies"] = serde_json::json!([{"ref": "ghost-ref", "dependsOn": []}]);
    let p2 = tmp.path().join("bad_dep.json");
    fs::write(&p2, serde_json::to_string_pretty(&bad_dep).unwrap()).unwrap();
    let r2 = run_cli(&["sbom", "--verify", p2.to_str().unwrap(), "--json"]);
    assert_eq!(r2.status.code(), Some(1));
    assert_eq!(parse_stdout_json(&r2)["verified"], false);
}

#[test]
fn bundle_create_sbom_out_matches_sealed_sbom_ref_and_digest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clean = workspace_root().join("examples/clean_repo");
    let key_path = tmp.path().join("plane-b.json");
    let pub_path = tmp.path().join("plane-b.pub");
    let bundle_path = tmp.path().join("bundle.dsse.json");
    let sbom_path = tmp.path().join("sealed.cdx.json");

    assert_eq!(
        run_cli(&[
            "seal",
            "init",
            "--scheme",
            "ed25519",
            "--out",
            key_path.to_str().unwrap(),
            "--out-pubkey",
            pub_path.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );

    let create = run_cli(&[
        "bundle",
        "create",
        "--repo",
        clean.to_str().unwrap(),
        "--subject",
        "oci://registry.acme/clean-svc:v0.3.0",
        "--subject-sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "--sign-key",
        key_path.to_str().unwrap(),
        "--out",
        bundle_path.to_str().unwrap(),
        "--sbom-out",
        sbom_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        create.status.code(),
        Some(0),
        "bundle create failed: {}",
        String::from_utf8_lossy(&create.stdout)
    );
    let jc = parse_stdout_json(&create);
    assert!(sbom_path.is_file());

    let sbom_ver = run_cli(&["sbom", "--verify", sbom_path.to_str().unwrap(), "--json"]);
    assert_eq!(sbom_ver.status.code(), Some(0));
    let jsv = parse_stdout_json(&sbom_ver);
    assert_eq!(jsv["verified"], true);
    assert_eq!(jsv["sbom_ref"], jc["sbom_ref"]);
    assert_eq!(jsv["sbom_digest"], jc["sbom_digest"]);

    let bver = run_cli(&[
        "bundle",
        "verify",
        bundle_path.to_str().unwrap(),
        "--pubkey",
        pub_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(bver.status.code(), Some(0));
    let jbv = parse_stdout_json(&bver);
    assert_eq!(jbv["verified"], true);
    assert_eq!(
        jbv["statement"]["predicate"]["eu_cra_2027_dossier"]["sbom_ref"],
        jsv["sbom_ref"]
    );
    assert_eq!(
        jbv["statement"]["predicate"]["eu_cra_2027_dossier"]["sbom_digest"],
        jsv["sbom_digest"]
    );
}

#[test]
fn verify_diff_base_ignores_legacy_debt_and_blocks_new_tier0_expansion() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_temp_git_repo(repo);

    // Base commit contains pre-existing legacy debt (unguarded Tier-0 IAM flow in legacy.py).
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/legacy.py"),
        "@app.post('/v1/legacy-admin')\ndef legacy_admin(req):\n    return sts.assume_role(RoleArn=req.role)\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(
        repo,
        &["commit", "-m", "base: legacy repo with pre-existing debt"],
    );
    let base_sha = run_git(repo, &["rev-parse", "HEAD"]);

    // Clean PR commit adds benign helper only -> MUST PASS with --diff-base!
    fs::write(
        repo.join("src/util.py"),
        "def format_amount(cents):\n    return f'${cents / 100:.2f}'\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "PR: clean utility helper"]);

    let clean_pr = run_cli(&[
        "verify",
        repo.to_str().unwrap(),
        "--diff-base",
        &base_sha,
        "--no-cache",
        "--json",
    ]);
    assert_eq!(
        clean_pr.status.code(),
        Some(0),
        "clean PR on legacy repo must pass --diff-base: {}",
        String::from_utf8_lossy(&clean_pr.stdout)
    );
    let j_clean = parse_stdout_json(&clean_pr);
    assert_eq!(j_clean["passed"], true);
    assert_eq!(j_clean["gate2_unguarded_tier0"], 0);
    assert_eq!(j_clean["changed_files"], serde_json::json!(["src/util.py"]));

    // Hostile PR commit introduces a NEW unguarded Tier-0 IAM route -> MUST BLOCK!
    fs::write(
        repo.join("src/new_route.py"),
        "@app.post('/v2/escalate')\ndef escalate(req):\n    return sts.assume_role(RoleArn=req.role)\n",
    )
    .unwrap();
    run_git(repo, &["add", "."]);
    run_git(
        repo,
        &["commit", "-m", "PR: add new unguarded Tier-0 route"],
    );

    let bad_pr = run_cli(&[
        "verify",
        repo.to_str().unwrap(),
        "--diff-base",
        &base_sha,
        "--no-cache",
        "--json",
    ]);
    assert_eq!(bad_pr.status.code(), Some(1));
    let j_bad = parse_stdout_json(&bad_pr);
    assert_eq!(j_bad["passed"], false);
    assert_eq!(j_bad["gate2_passed"], false);
    assert_eq!(j_bad["gate2_unguarded_tier0"], 1);
}

#[test]
fn verify_diff_base_blocks_unsealed_build_control_file_mutation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_temp_git_repo(repo);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("Makefile"), "all:\n\techo clean\n").unwrap();
    fs::write(repo.join("src/app.py"), "def ok():\n    return 1\n").unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "base"]);
    let base_sha = run_git(repo, &["rev-parse", "HEAD"]);

    // PR mutates locked build-control file `Makefile` without an IntentSeal!
    fs::write(repo.join("Makefile"), "all:\n\techo mutated\n").unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "PR: edit Makefile"]);

    let sarif_path = tmp.path().join("diff-build.sarif");
    let out = run_cli(&[
        "verify",
        repo.to_str().unwrap(),
        "--diff-base",
        &base_sha,
        "--no-cache",
        "--sarif",
        sarif_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let j = parse_stdout_json(&out);
    assert_eq!(j["passed"], false);
    assert_eq!(j["gate1_passed"], false);
    assert_eq!(
        j["unsealed_build_mutations"],
        serde_json::json!(["Makefile"])
    );
    let sarif: Value = serde_json::from_str(&fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_valid_sarif_210_envelope(&sarif);
    assert!(sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["ruleId"] == "BUILD_CONTROL_UNSEALED_MUTATION"));
}

#[test]
fn verify_diff_base_rejects_flag_injection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    init_temp_git_repo(repo);
    fs::write(repo.join("README.md"), "# demo\n").unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "init"]);

    for bad in ["-evil", "--upload-pack=sh", "main..HEAD", " "] {
        let res = run_cli(&[
            "verify",
            repo.to_str().unwrap(),
            "--diff-base",
            bad,
            "--no-cache",
            "--json",
        ]);
        assert_ne!(
            res.status.code(),
            Some(0),
            "invalid --diff-base `{bad}` must fail"
        );
    }
}

#[test]
fn verify_format_markdown_sticky_marker_and_xss_table_escaping() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("md_repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    // Hostile .cursorrules with TR39 Bidi + raw HTML/table-injection payload in line!
    fs::write(
        repo.join(".cursorrules"),
        "Rule: <script>alert(1)</script> | `break` \u{202E}override\u{202C}\n",
    )
    .unwrap();
    fs::write(
        repo.join("package.json"),
        r#"{"name":"md-demo","version":"1.0.0","dependencies":{"express":"4.21.2"}}"#,
    )
    .unwrap();

    let md_out = tmp.path().join("summary.md");
    let sbom_out = tmp.path().join("sbom.cdx.json");
    let res = run_cli(&[
        "verify",
        repo.to_str().unwrap(),
        "--no-cache",
        "--format",
        "markdown",
        "--markdown-out",
        md_out.to_str().unwrap(),
        "--sbom-out",
        sbom_out.to_str().unwrap(),
    ]);
    assert_eq!(res.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&res.stdout).into_owned();
    let file_body = fs::read_to_string(&md_out).unwrap();
    assert_eq!(stdout, file_body);
    assert!(stdout.starts_with("<!-- ironforge-pr-summary:v1 -->\n"));
    assert!(stdout.contains("BLOCKED"));
    assert!(stdout.contains("cyclonedx-1.6://blake3:"));
    assert!(
        !stdout.contains("<script>"),
        "raw <script> tag must be escaped in Markdown output: {stdout}"
    );
    assert!(sbom_out.is_file());
}

#[test]
fn verify_and_scan_cache_dir_cold_vs_warm_digest_parity() {
    let clean = workspace_root().join("examples/clean_repo");
    let tmp = tempfile::tempdir().expect("tempdir");
    let cache_dir = tmp.path().join("if-cache");

    // 1. Cold verify populates cache
    let v1 = run_cli(&[
        "verify",
        clean.to_str().unwrap(),
        "--cache-dir",
        cache_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(v1.status.code(), Some(0));
    let jv1 = parse_stdout_json(&v1);
    assert_eq!(jv1["cache_stats"]["full_snapshot_hit"], false);

    // 2. Warm verify hits full snapshot with bit-identical SBM/v1 manifest digest!
    let v2 = run_cli(&[
        "verify",
        clean.to_str().unwrap(),
        "--cache-dir",
        cache_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(v2.status.code(), Some(0));
    let jv2 = parse_stdout_json(&v2);
    assert_eq!(jv2["cache_stats"]["full_snapshot_hit"], true);
    assert_eq!(jv1["gate2_manifest_digest"], jv2["gate2_manifest_digest"]);

    // 3. Warm scan shares the same cache cleanly & --no-cache omits cache_stats!
    let s_warm = run_cli(&[
        "scan",
        clean.to_str().unwrap(),
        "--cache-dir",
        cache_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(s_warm.status.code(), Some(0));
    let jsw = parse_stdout_json(&s_warm);
    assert_eq!(jsw["cache_stats"]["full_snapshot_hit"], true);
    assert_eq!(jsw["manifest_digest"], jv1["gate2_manifest_digest"]);

    let s_nocache = run_cli(&["scan", clean.to_str().unwrap(), "--no-cache", "--json"]);
    assert_eq!(s_nocache.status.code(), Some(0));
    let jsn = parse_stdout_json(&s_nocache);
    assert!(jsn.get("cache_stats").is_none());
    assert_eq!(jsn["manifest_digest"], jv1["gate2_manifest_digest"]);
}

#[test]
fn bench_v03_new_suites_warm_cache_tr39_hostile_and_sbom() {
    let r_cache = run_cli(&[
        "bench",
        "--suite",
        "warm-cache",
        "--files",
        "40",
        "--iterations",
        "1",
        "--json",
    ]);
    assert_eq!(
        r_cache.status.code(),
        Some(0),
        "warm-cache bench failed: {}",
        String::from_utf8_lossy(&r_cache.stderr)
    );
    let jc = parse_stdout_json(&r_cache);
    assert_eq!(jc["schema"], "ironforge.bench.report/v1");
    assert_eq!(jc["suites"][0]["id"], "repo_40_warm_cache");
    assert_eq!(jc["suites"][0]["details"]["warm_0_full_snapshot_hit"], true);

    let r_tr39 = run_cli(&[
        "bench",
        "--suite",
        "tr39-hostile",
        "--iterations",
        "1",
        "--json",
    ]);
    assert_eq!(r_tr39.status.code(), Some(0));
    let jt = parse_stdout_json(&r_tr39);
    assert_eq!(jt["suites"][0]["id"], "tr39_1mib_hostile");
    assert_eq!(jt["suites"][0]["details"]["findings"], 141_155);

    let r_sbom = run_cli(&[
        "bench",
        "--suite",
        "sbom",
        "--lockfile-pkgs",
        "100",
        "--iterations",
        "1",
        "--json",
    ]);
    assert_eq!(r_sbom.status.code(), Some(0));
    let js = parse_stdout_json(&r_sbom);
    assert_eq!(js["suites"][0]["id"], "sbom_100_cyclonedx");
    assert_eq!(js["suites"][0]["details"]["components"], 100);
    assert!(js["suites"][0]["details"]["sbom_ref"]
        .as_str()
        .is_some_and(|s| s.starts_with("cyclonedx-1.6://blake3:")));
}

#[test]
fn bench_mutants_persistent_worker_receipt_parity() {
    let r = run_cli(&[
        "bench",
        "--suite",
        "mutants",
        "--mutations",
        "60",
        "--iterations",
        "1",
        "--json",
    ]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "mutants bench failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    let j = parse_stdout_json(&r);
    assert_eq!(j["schema"], "ironforge.bench.report/v1");
    #[cfg(unix)]
    if std::path::Path::new("/bin/sh").is_file() {
        assert_eq!(j["suites"][0]["id"], "mutants_60_subprocess");
        assert_eq!(
            j["suites"][0]["details"]["persistent_worker_receipt_matches"],
            true
        );
        assert!(
            j["suites"][0]["details"]["persistent_worker_p50_ms"]
                .as_f64()
                .unwrap_or(0.0)
                > 0.0
        );
    }
}

#[test]
fn scan_format_markdown_and_markdown_out_on_vulnerable_repo() {
    let vuln = workspace_root().join("examples/vulnerable_repo");
    let tmp = tempfile::tempdir().expect("tempdir");
    let md_path = tmp.path().join("scan.md");
    let res = run_cli(&[
        "scan",
        vuln.to_str().unwrap(),
        "--no-cache",
        "--format",
        "markdown",
        "--markdown-out",
        md_path.to_str().unwrap(),
    ]);
    assert_eq!(res.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&res.stdout).into_owned();
    let file_body = fs::read_to_string(&md_path).unwrap();
    assert_eq!(stdout, file_body);
    assert!(stdout.starts_with("<!-- ironforge-pr-summary:v1 -->\n"));
    assert!(stdout.contains("LEDGER_CLONE_AUTHZ_DRIFT"));
}

#[test]
fn regression_markdown_escapes_backslash_pipe_and_image_links() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("md_breakout");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/evil.py"),
        "def run():\n    eval(\"![exfil](https://evil.test/p) \\| break\")\n",
    )
    .unwrap();

    let res = run_cli(&[
        "scan",
        repo.to_str().unwrap(),
        "--no-cache",
        "--format",
        "markdown",
    ]);
    assert_eq!(res.status.code(), Some(1));
    let md = String::from_utf8_lossy(&res.stdout);
    assert!(
        !md.contains("![exfil]("),
        "raw Markdown image syntax must be escaped: {md}"
    );
    assert!(
        md.contains("!\\[exfil\\](https://evil.test/p)"),
        "expected escaped brackets in Markdown output: {md}"
    );
    assert!(
        md.contains("\\\\\\|"),
        "backslash before pipe must become \\\\\\| to prevent GFM table breakout: {md}"
    );
}

#[cfg(unix)]
#[test]
fn regression_sbom_markdown_sarif_refuse_symlink_clobber() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clean = workspace_root().join("examples/clean_repo");
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, "DO_NOT_OVERWRITE").unwrap();

    let sym_sbom = tmp.path().join("sbom-link.json");
    let sym_md = tmp.path().join("md-link.md");
    let sym_sarif = tmp.path().join("sarif-link.sarif");
    std::os::unix::fs::symlink(&victim, &sym_sbom).unwrap();
    std::os::unix::fs::symlink(&victim, &sym_md).unwrap();
    std::os::unix::fs::symlink(&victim, &sym_sarif).unwrap();

    let r_sbom = run_cli(&[
        "sbom",
        clean.to_str().unwrap(),
        "--deterministic",
        "--out",
        sym_sbom.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(r_sbom.status.code(), Some(0));

    let r_md = run_cli(&[
        "verify",
        clean.to_str().unwrap(),
        "--no-cache",
        "--markdown-out",
        sym_md.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(r_md.status.code(), Some(0));

    let r_sarif = run_cli(&[
        "verify",
        clean.to_str().unwrap(),
        "--no-cache",
        "--sarif",
        sym_sarif.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(r_sarif.status.code(), Some(0));

    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "DO_NOT_OVERWRITE",
        "symlink target MUST never be clobbered"
    );
}

#[test]
fn regression_sbom_scoped_npm_percent_encoded_and_double_slash_name() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("scoped_repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("package.json"),
        r#"{"name":"scoped-demo","version":"1.0.0","dependencies":{"@types/node":"20.11.0","weird//pkg":"1.0.0"}}"#,
    )
    .unwrap();

    let sbom_out = tmp.path().join("scoped.cdx.json");
    let res = run_cli(&[
        "sbom",
        repo.to_str().unwrap(),
        "--deterministic",
        "--out",
        sbom_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        res.status.code(),
        Some(0),
        "sbom failed on scoped/double-slash package names: {}",
        String::from_utf8_lossy(&res.stdout)
    );
    let j = parse_stdout_json(&res);
    let comps = j["sbom"]["components"].as_array().unwrap();
    assert!(
        comps
            .iter()
            .any(|c| c["purl"] == "pkg:npm/%40types/node@20.11.0"),
        "expected PURL-spec percent-encoded scoped npm package: {comps:?}"
    );
    assert!(
        comps.iter().any(|c| c["purl"] == "pkg:npm/weird/pkg@1.0.0"),
        "expected collapsed double-slash PURL passing validation: {comps:?}"
    );

    let ver = run_cli(&["sbom", "--verify", sbom_out.to_str().unwrap(), "--json"]);
    assert_eq!(ver.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&ver)["verified"], true);
}

#[test]
fn regression_verify_diff_base_shallow_clone_gives_fetch_depth_hint() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let upstream = tmp.path().join("upstream");
    let shallow = tmp.path().join("shallow");
    fs::create_dir_all(&upstream).unwrap();
    init_temp_git_repo(&upstream);

    fs::write(upstream.join("app.py"), "def a():\n    return 1\n").unwrap();
    run_git(&upstream, &["add", "."]);
    run_git(&upstream, &["commit", "-m", "c1"]);

    fs::write(upstream.join("app.py"), "def a():\n    return 2\n").unwrap();
    run_git(&upstream, &["add", "."]);
    run_git(&upstream, &["commit", "-m", "c2"]);

    let file_url = format!("file://{}", upstream.display());
    let clone_status = Command::new("git")
        .args(["clone", "--depth", "1", &file_url])
        .arg(&shallow)
        .output()
        .expect("git shallow clone");
    assert!(
        clone_status.status.success(),
        "shallow clone failed: {}",
        String::from_utf8_lossy(&clone_status.stderr)
    );

    let res = run_cli(&[
        "verify",
        shallow.to_str().unwrap(),
        "--diff-base",
        "HEAD~1",
        "--no-cache",
        "--json",
    ]);
    assert_ne!(res.status.code(), Some(0));
    let j = parse_stdout_json(&res);
    let err = j["error"].as_str().unwrap_or("");
    assert!(
        err.contains("shallow") && err.contains("fetch-depth: 0"),
        "expected actionable shallow-clone hint, got: {err}"
    );
}

#[cfg(unix)]
#[test]
fn regression_write_outputs_allow_symlinked_parent_dir_like_macos_tmp() {
    // Simulates macOS `/tmp -> /private/tmp`: parent directory is a valid symlink to a directory.
    // Writing regular output files inside it MUST succeed, while writing to a symlink leaf file
    // inside that same directory MUST still fail closed without clobbering the target.
    let tmp = tempfile::tempdir().expect("tempdir");
    let clean = workspace_root().join("examples/clean_repo");
    let real_dir = tmp.path().join("private_tmp");
    fs::create_dir_all(&real_dir).unwrap();
    let mac_tmp = tmp.path().join("tmp_link");
    std::os::unix::fs::symlink(&real_dir, &mac_tmp).unwrap();

    let sarif_out = mac_tmp.join("verify.sarif");
    let md_out = mac_tmp.join("summary.md");
    let sbom_out = mac_tmp.join("clean.cdx.json");

    let r_ver = run_cli(&[
        "verify",
        clean.to_str().unwrap(),
        "--no-cache",
        "--sarif",
        sarif_out.to_str().unwrap(),
        "--markdown-out",
        md_out.to_str().unwrap(),
        "--sbom-out",
        sbom_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        r_ver.status.code(),
        Some(0),
        "verify into symlinked parent dir failed: {}",
        String::from_utf8_lossy(&r_ver.stdout)
    );
    assert!(real_dir.join("verify.sarif").is_file());
    assert!(real_dir.join("summary.md").is_file());
    assert!(real_dir.join("clean.cdx.json").is_file());

    // Symlink leaf inside symlinked parent dir MUST STILL be rejected!
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, "UNTOUCHED").unwrap();
    let leaf_link = mac_tmp.join("evil.sarif");
    std::os::unix::fs::symlink(&victim, &leaf_link).unwrap();

    let r_fail = run_cli(&[
        "verify",
        clean.to_str().unwrap(),
        "--no-cache",
        "--sarif",
        leaf_link.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(r_fail.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "UNTOUCHED");

    // Dangling parent symlink MUST also fail closed!
    let dangling_parent = tmp.path().join("dangling_dir");
    std::os::unix::fs::symlink(tmp.path().join("nonexistent_dir"), &dangling_parent).unwrap();
    let r_dang = run_cli(&[
        "sbom",
        clean.to_str().unwrap(),
        "--deterministic",
        "--out",
        dangling_parent.join("out.json").to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(r_dang.status.code(), Some(0));
}

#[test]
fn bundle_create_caisson_declassifier_and_manifest_pins_and_negative_checks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clean = workspace_root().join("examples/clean_repo");
    let key_path = tmp.path().join("plane-b.json");
    let pub_path = tmp.path().join("plane-b.pub");
    let base_bundle = tmp.path().join("base.dsse.json");
    let pinned_bundle = tmp.path().join("pinned.dsse.json");

    assert_eq!(
        run_cli(&[
            "seal",
            "init",
            "--scheme",
            "ed25519",
            "--out",
            key_path.to_str().unwrap(),
            "--out-pubkey",
            pub_path.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );

    let r_base = run_cli(&[
        "bundle",
        "create",
        "--repo",
        clean.to_str().unwrap(),
        "--subject",
        "oci://registry.acme/clean-svc:v0.4.0",
        "--subject-sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "--sign-key",
        key_path.to_str().unwrap(),
        "--out",
        base_bundle.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(r_base.status.code(), Some(0));
    let j_base = parse_stdout_json(&r_base);

    let inline_digest = "blake3:1111111111111111111111111111111111111111111111111111111111111111";
    let manifest_digest = "blake3:2222222222222222222222222222222222222222222222222222222222222222";
    let caisson_manifest_path = tmp.path().join("caisson-declassifier.json");
    fs::write(
        &caisson_manifest_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": "caisson.declassifier.manifest/v1",
            "declassifier_id": "sql-c7-guard",
            "pin_uri": "caisson://declassifier/sql-c7-guard",
            "wasm_blake3": manifest_digest
        }))
        .unwrap(),
    )
    .unwrap();

    let r_pinned = run_cli(&[
        "bundle",
        "create",
        "--repo",
        clean.to_str().unwrap(),
        "--subject",
        "oci://registry.acme/clean-svc:v0.4.0",
        "--subject-sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "--sign-key",
        key_path.to_str().unwrap(),
        "--caisson-declassifier",
        &format!("json-c7-v1={inline_digest}"),
        "--caisson-manifest",
        caisson_manifest_path.to_str().unwrap(),
        "--out",
        pinned_bundle.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        r_pinned.status.code(),
        Some(0),
        "bundle create with caisson declassifier failed: {}",
        String::from_utf8_lossy(&r_pinned.stdout)
    );
    let j_pinned = parse_stdout_json(&r_pinned);
    assert_ne!(j_pinned["mcp_root"], j_base["mcp_root"]);
    assert_ne!(j_pinned["agent_checksum"], j_base["agent_checksum"]);

    let r_ver = run_cli(&[
        "bundle",
        "verify",
        pinned_bundle.to_str().unwrap(),
        "--pubkey",
        pub_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(r_ver.status.code(), Some(0));
    let j_ver = parse_stdout_json(&r_ver);
    assert_eq!(j_ver["verified"], true);
    let pinned_map = &j_ver["statement"]["predicate"]["caplock_handoff"]["pinned_mcp_manifests"];
    assert_eq!(
        pinned_map["caisson://declassifier/json-c7-v1"],
        inline_digest
    );
    assert_eq!(
        pinned_map["caisson://declassifier/sql-c7-guard"],
        manifest_digest
    );

    // Negative 1: Conflicting digests for the same declassifier ID must fail closed.
    let r_conflict = run_cli(&[
        "bundle",
        "create",
        "--repo",
        clean.to_str().unwrap(),
        "--subject",
        "oci://registry.acme/clean-svc:v0.4.0",
        "--subject-sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "--sign-key",
        key_path.to_str().unwrap(),
        "--caisson-declassifier",
        &format!("json-c7-v1={inline_digest}"),
        "--caisson-declassifier",
        &format!("json-c7-v1={manifest_digest}"),
        "--out",
        tmp.path().join("conflict.dsse.json").to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(r_conflict.status.code(), Some(0));

    // Negative 2: Malformed spec rejected.
    let r_bad = run_cli(&[
        "bundle",
        "create",
        "--repo",
        clean.to_str().unwrap(),
        "--subject",
        "oci://registry.acme/clean-svc:v0.4.0",
        "--subject-sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "--sign-key",
        key_path.to_str().unwrap(),
        "--caisson-declassifier",
        "missing-equals-delimiter",
        "--out",
        tmp.path().join("bad.dsse.json").to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(r_bad.status.code(), Some(0));

    // Negative 3: Symlinked --caisson-manifest must be refused.
    #[cfg(unix)]
    {
        let link = tmp.path().join("symlink-caisson.json");
        std::os::unix::fs::symlink(&caisson_manifest_path, &link).unwrap();
        let r_sym = run_cli(&[
            "bundle",
            "create",
            "--repo",
            clean.to_str().unwrap(),
            "--subject",
            "oci://registry.acme/clean-svc:v0.4.0",
            "--subject-sha256",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "--sign-key",
            key_path.to_str().unwrap(),
            "--caisson-manifest",
            link.to_str().unwrap(),
            "--out",
            tmp.path().join("sym.dsse.json").to_str().unwrap(),
            "--json",
        ]);
        assert_ne!(r_sym.status.code(), Some(0));
    }
}

#[test]
fn scan_extra_sbm_folds_caisson_manifest_and_rejects_symlinks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let clean = workspace_root().join("examples/clean_repo");

    let r_base = run_cli(&["scan", clean.to_str().unwrap(), "--no-cache", "--json"]);
    assert_eq!(r_base.status.code(), Some(0));
    let j_base = parse_stdout_json(&r_base);
    assert!(j_base.get("extra_sbms_merged").is_none());

    // 1. CAISSON guarded C7 declassifier SBM/v1 folds cleanly and recomputes JCS digest.
    let guarded_sbm_path = tmp.path().join("caisson-guarded.sbm.json");
    fs::write(
        &guarded_sbm_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": "ironforge.sbm/v1",
            "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "entries": [{
                "id": "entry::caisson::c7_parse",
                "trust_zone": "EXTERNAL_OR_MCP",
                "route": "WASI caisson_c7_parse",
                "file": "guards/c7_parse.cpp"
            }],
            "barriers": [{
                "id": "barrier::caisson::c7_guard",
                "kind": "CAISSON_C7_DECLASSIFIER",
                "ast_digest": "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "policy_digest": "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }],
            "sinks": [{
                "id": "sink::caisson::emit_json",
                "tier": "TIER0_EXEC",
                "resource": "wasi:emit:canonical_json",
                "iac_arn": ""
            }],
            "guarded_flows": [{
                "entry_id": "entry::caisson::c7_parse",
                "barrier_id": "barrier::caisson::c7_guard",
                "sink_id": "sink::caisson::emit_json",
                "source_kind": "static"
            }],
            "unguarded_flows": [],
            "clone_families": [],
            "opaque_escapes": [],
            "observed_edges": []
        }))
        .unwrap(),
    )
    .unwrap();

    let r_guarded = run_cli(&[
        "scan",
        clean.to_str().unwrap(),
        "--no-cache",
        "--extra-sbm",
        guarded_sbm_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        r_guarded.status.code(),
        Some(0),
        "scan with guarded CAISSON extra-sbm failed: {}",
        String::from_utf8_lossy(&r_guarded.stdout)
    );
    let j_guarded = parse_stdout_json(&r_guarded);
    assert_eq!(j_guarded["passed"], true);
    assert_eq!(j_guarded["extra_sbms_merged"], 1);
    assert_eq!(j_guarded["unguarded_tier0_flows"], 0);
    assert_ne!(j_guarded["manifest_digest"], j_base["manifest_digest"]);
    let barriers = j_guarded["manifest"]["barriers"].as_array().unwrap();
    assert!(barriers
        .iter()
        .any(|b| b["kind"] == "CAISSON_C7_DECLASSIFIER"));

    // 2. CAISSON unguarded Tier-0 SBM/v1 causes Gate 2 scan to fail closed!
    let unguarded_sbm_path = tmp.path().join("caisson-unguarded.sbm.json");
    fs::write(
        &unguarded_sbm_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": "ironforge.sbm/v1",
            "commit_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "entries": [{
                "id": "entry::caisson::raw_ffi",
                "trust_zone": "EXTERNAL_OR_MCP",
                "route": "C++ ffi_exec",
                "file": "ffi/raw.cpp"
            }],
            "barriers": [],
            "sinks": [{
                "id": "sink::caisson::system",
                "tier": "TIER0_EXEC",
                "resource": "c:system",
                "iac_arn": ""
            }],
            "guarded_flows": [],
            "unguarded_flows": [{
                "entry_id": "entry::caisson::raw_ffi",
                "sink_id": "sink::caisson::system",
                "source_kind": "static"
            }],
            "clone_families": [],
            "opaque_escapes": [],
            "observed_edges": []
        }))
        .unwrap(),
    )
    .unwrap();

    let r_bad = run_cli(&[
        "scan",
        clean.to_str().unwrap(),
        "--no-cache",
        "--extra-sbm",
        unguarded_sbm_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(r_bad.status.code(), Some(1));
    let j_bad = parse_stdout_json(&r_bad);
    assert_eq!(j_bad["passed"], false);
    assert_eq!(j_bad["unguarded_tier0_flows"], 1);

    // 3. Invalid schema rejected.
    let bad_schema_path = tmp.path().join("bad-schema.sbm.json");
    fs::write(
        &bad_schema_path,
        r#"{"schema":"ironforge.sbm/v0","commit_sha":"abc"}"#,
    )
    .unwrap();
    let r_schema = run_cli(&[
        "scan",
        clean.to_str().unwrap(),
        "--no-cache",
        "--extra-sbm",
        bad_schema_path.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(r_schema.status.code(), Some(0));

    // 4. Symlinked --extra-sbm rejected!
    #[cfg(unix)]
    {
        let sym_path = tmp.path().join("symlink.sbm.json");
        std::os::unix::fs::symlink(&guarded_sbm_path, &sym_path).unwrap();
        let r_sym = run_cli(&[
            "scan",
            clean.to_str().unwrap(),
            "--no-cache",
            "--extra-sbm",
            sym_path.to_str().unwrap(),
            "--json",
        ]);
        assert_ne!(r_sym.status.code(), Some(0));
    }
}

#[test]
fn bench_sbom_suite_reports_cargo_pkg_version() {
    let out = run_cli(&["bench", "--suite", "sbom", "--iterations", "1", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "bench --suite sbom failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let json = parse_stdout_json(&out);
    assert_eq!(json["ironforge_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["ironforge_version"], "0.5.0");
}

// =============================================================================
// v0.5.0 GALACTIC QUALITY BAR TESTS
// =============================================================================

#[test]
fn v050_verify_patch_fails_closed_without_diff_or_demo_and_builder_id_matches_version() {
    // 1. Missing --diff AND missing --demo MUST fail cleanly (zero silent synthetic fixture pass!).
    let missing = run_cli(&["verify-patch", "--json"]);
    assert_ne!(missing.status.code(), Some(0));
    let jm = parse_stdout_json(&missing);
    assert!(
        jm["error"].as_str().unwrap_or("").contains("--diff"),
        "expected helpful --diff usage error, got: {jm}"
    );

    // 2. Explicit --demo passes cleanly.
    let ok = run_cli(&["verify-patch", "--demo", "--mutations", "60", "--json"]);
    assert_eq!(ok.status.code(), Some(0));
    assert_eq!(parse_stdout_json(&ok)["passed"], true);

    // 3. `ironforge bundle create --help` MUST stamp `@v0.5.0`, NOT stale `@v0.1.0`!
    let help = run_cli(&["bundle", "create", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_txt.contains("plane-b-runner@v0.5.0"),
        "expected @v0.5.0 in bundle create --help, got:\n{help_txt}"
    );
    assert!(!help_txt.contains("plane-b-runner@v0.1.0"));
}

#[test]
fn v050_pkggate_missing_metadata_and_non_utf8_source_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path();
    fs::write(repo.join(".cursorrules"), "# Clean rules\n").unwrap();
    fs::write(
        repo.join("package.json"),
        r#"{"name":"svc","version":"1.0.0","dependencies":{"express":"4.21.2"}}"#,
    )
    .unwrap();

    // 1. Missing .ironforge/pkggate-metadata.json emits PKGGATE_METADATA_MISSING and fails closed on --strict!
    let warn_out = run_cli(&["doctor", repo.to_str().unwrap(), "--json"]);
    assert_eq!(warn_out.status.code(), Some(0));
    let jw = parse_stdout_json(&warn_out);
    assert_eq!(jw["grade"], "WARN");
    assert!(jw["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "PKGGATE_METADATA_MISSING"));

    let strict_out = run_cli(&["doctor", repo.to_str().unwrap(), "--strict", "--json"]);
    assert_eq!(strict_out.status.code(), Some(1));
    let js = parse_stdout_json(&strict_out);
    assert_eq!(js["grade"], "FAIL");
    assert_eq!(js["passed"], false);

    // 2. Non-UTF-8 source file with smuggled Bidi byte MUST NOT be silently skipped by verify/scan!
    let mut poisoned = b"# hidden \xFF ".to_vec();
    poisoned.extend_from_slice("\u{202E}bypass\u{202C}\n".as_bytes());
    fs::write(repo.join("evil.py"), &poisoned).unwrap();

    let scan_out = run_cli(&["scan", repo.to_str().unwrap(), "--no-cache", "--json"]);
    assert_eq!(scan_out.status.code(), Some(1));
    let jsc = parse_stdout_json(&scan_out);
    assert_eq!(jsc["passed"], false);
    assert_eq!(jsc["skipped_files_count"], 1);
    assert_eq!(jsc["skipped_files"][0]["file"], "evil.py");
    assert_eq!(jsc["skipped_files"][0]["has_bidi_or_tag_bytes"], true);
}

#[test]
fn v050_shearwall_wire_schema_and_bidirectional_sarif_210_ingestion() {
    let root = workspace_root();
    let clean = root.join("examples/clean_repo");
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Frozen SHEARWALL v0.2.0 ironforge.toml (with optional [shearwall] section) parses 100% cleanly!
    let sw_toml = tmp.path().join("ironforge.toml");
    fs::write(
        &sw_toml,
        r#"schema_version = 1

[repo]
uri = "git+https://github.com/acme/payments"

[cleanroom]
strict = true
require_context_lock = true
extra_build_control_globs = ["shearwall.toml", "caplock.toml", "bulkhead-hardening.toml"]
extra_rules_paths = ["AGENTS.md"]

[pkggate]
per_version_min_age_days = 14
require_trusted_publisher = true
alert_on_maintainer_drift = true
allowlisted_packages = []

[ledger]
ignore_dirs = ["target"]
include_test_files = false
max_file_bytes = 2097152
max_files = 50000
include_all_functions_in_clones = false

[ledger.clones]
shingle_size = 3
min_tokens = 8
jaccard_threshold = 0.65
min_guarded_siblings = 2
guarded_threshold_pct = 80

[ledger.delta]
external_entries_only = true
block_new_unguarded_tier1_flows = false
block_unreachable_new_tier0_sinks = false
require_probes_on_barrier_mutation = true
block_clone_authz_drift = true
block_new_opaque_escapes = true

[prooflock]
default_mutations = 120
prng_seed = 2234469674736648193
subprocess_timeout_ms = 2000

[sarif]
include_passing_probes = false

[shearwall]
kb_corpus_blake3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
snapshot_blake3 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
tier = "T3"
profile = "l2-hardened"
min_posture_score_bps = 8000
block_critical_sarif = true
block_cisa_kev = true
rust_forbid_unsafe = true
c_cxx_flags = ["-fstack-protector-strong", "-D_FORTIFY_SOURCE=3"]
linker_flags = ["-Wl,-z,relro", "-Wl,-z,now"]
"#,
    )
    .unwrap();

    // 2. Real SHEARWALL + METAMORPH SARIF 2.1.0 with CRITICAL + CISA KEV + CVE + low posture blocks verify!
    let sarif_path = tmp.path().join("shearwall-audit.sarif.json");
    fs::write(
        &sarif_path,
        r#"{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "SHEARWALL",
        "semanticVersion": "0.2.0",
        "rules": [{
          "id": "SW-OCI-001",
          "shortDescription": { "text": "runc Leaky Vessels (CVE-2024-21626)" },
          "properties": {
            "security-severity": "9.6",
            "kevPriority": true,
            "tags": ["security", "cisa-kev"]
          }
        }]
      }
    },
    "invocations": [{
      "executionSuccessful": true,
      "properties": {
        "kbCorpusBlake3": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "snapshotBlake3": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "postureGrade": "F",
        "overallScoreBps": 1200
      }
    }],
    "results": [{
      "ruleId": "SW-OCI-001",
      "level": "error",
      "message": { "text": "runc vulnerable to CVE-2024-21626" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "deploy/node.yaml" },
          "region": { "startLine": 7 }
        }
      }],
      "partialFingerprints": {
        "shearwallControlFingerprint/v1": "fp-runc-001"
      }
    }]
  }]
}"#,
    )
    .unwrap();

    // `ironforge import-sarif` fails closed & emits valid external SBM/v1
    let out_sbm = tmp.path().join("sarif.sbm.json");
    let imp = run_cli(&[
        "import-sarif",
        sarif_path.to_str().unwrap(),
        "--config",
        sw_toml.to_str().unwrap(),
        "--out-sbm",
        out_sbm.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(imp.status.code(), Some(1));
    let jimp = parse_stdout_json(&imp);
    assert_eq!(jimp["passed"], false);
    assert_eq!(jimp["report"]["kev_count"], 1);
    assert_eq!(jimp["report"]["unique_cves"][0], "CVE-2024-21626");
    assert!(out_sbm.is_file());

    // `ironforge verify --config <shearwall-ironforge.toml> --import-sarif <sarif>` fails closed
    // AND folds the CRITICAL KEV finding directly into Gate 2 Datalog!
    let html_out = tmp.path().join("verify-dossier.html");
    let ver = run_cli(&[
        "verify",
        clean.to_str().unwrap(),
        "--no-cache",
        "--config",
        sw_toml.to_str().unwrap(),
        "--import-sarif",
        sarif_path.to_str().unwrap(),
        "--html-out",
        html_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(ver.status.code(), Some(1));
    let jver = parse_stdout_json(&ver);
    assert_eq!(jver["passed"], false);
    assert_eq!(jver["sarif_ingest_passed"], false);
    assert!(jver["gate2_unguarded_tier0"].as_u64().unwrap() >= 1);
    let html_content = fs::read_to_string(&html_out).expect("read html");
    assert!(html_content.contains("CVE-2024-21626"));
    assert!(html_content.contains("[CISA-KEV]"));
    assert!(html_content.contains("<svg"));
    assert!(!html_content.contains("<script"));
}

#[test]
fn v050_init_presets_report_html_and_stdio_mcp_server() {
    use std::io::Write as _;
    use std::process::Stdio;

    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Test all 5 `ironforge init --preset` targets generate valid deny_unknown_fields policies + SHA-pinned CI!
    for preset in ["rust", "node", "python", "c", "mcu"] {
        let dir = tmp.path().join(format!("proj-{preset}"));
        let init = run_cli(&["init", dir.to_str().unwrap(), "--preset", preset, "--json"]);
        assert_eq!(
            init.status.code(),
            Some(0),
            "init --preset {preset} failed: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        let toml_text = fs::read_to_string(dir.join("ironforge.toml")).unwrap();
        let cfg: ironforge_protocol::IronforgeConfig =
            toml::from_str(&toml_text).expect("valid toml");
        cfg.validate().expect("valid config");

        let wf = fs::read_to_string(dir.join(".github/workflows/ironforge-gate.yml")).unwrap();
        assert!(wf.contains("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"));
        assert!(wf.contains("persist-credentials: false"));
    }

    // 2. `ironforge report --html` generates zero-JS Dark/Light HTML+SVG on clean_repo!
    let root = workspace_root();
    let clean = root.join("examples/clean_repo");
    let report_html = tmp.path().join("build-trust-report.html");
    let rep = run_cli(&[
        "report",
        clean.to_str().unwrap(),
        "--no-cache",
        "--html",
        report_html.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rep.status.code(), Some(0));
    let jrep = parse_stdout_json(&rep);
    assert_eq!(jrep["passed"], true);
    let body = fs::read_to_string(&report_html).unwrap();
    assert!(body.contains("<!DOCTYPE html>"));
    assert!(body.contains("prefers-color-scheme: light"));
    assert!(body.contains("<svg"));
    assert!(!body.contains("<script"));

    // 3. Live stdio JSON-RPC 2.0 `ironforge mcp` server test (initialize, tools/list, resources/list,
    //    scan_context, check_pkggate, init_policy, AND path traversal rejection!).
    let mut child = Command::new(ironforge_bin())
        .args(["mcp", "--root", clean.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ironforge mcp");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let requests = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"ironforge://policy/schema"}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"scan_context","arguments":{"path":"."}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"check_pkggate","arguments":{"path":".","strict":true}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"scan_context","arguments":{"path":"../../etc/passwd"}}}"#,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"init_policy","arguments":{"preset":"mcu","write":false}}}"#,
        ];
        for req in requests {
            writeln!(stdin, "{req}").expect("write mcp req");
        }
    }

    let output = child.wait_with_output().expect("wait mcp");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonrpc response"))
        .collect();
    assert_eq!(
        lines.len(),
        8,
        "expected 8 responses (notification gets none)"
    );
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(lines[0]["result"]["serverInfo"]["version"], "0.5.0");
    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    for required in [
        "scan_context",
        "verify_prooflock",
        "check_pkggate",
        "import_sarif",
        "verify_trust_bundle",
        "init_policy",
    ] {
        assert!(
            tools.iter().any(|t| t["name"] == required),
            "missing MCP tool `{required}`"
        );
    }
    assert_eq!(lines[2]["result"]["resources"].as_array().unwrap().len(), 3);
    assert!(lines[3]["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("deny_unknown_fields"));
    assert_eq!(lines[4]["result"]["isError"], false);
    assert_eq!(lines[4]["result"]["structuredContent"]["passed"], true);
    assert_eq!(lines[5]["result"]["isError"], false);
    assert_eq!(lines[5]["result"]["structuredContent"]["passed"], true);
    // Path traversal ../../etc/passwd MUST be rejected!
    assert_eq!(lines[6]["result"]["isError"], true);
    assert!(lines[6]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("path traversal"));
    assert_eq!(lines[7]["result"]["isError"], false);
    assert_eq!(lines[7]["result"]["structuredContent"]["preset"], "mcu");
}

#[test]
fn v050_mcp_all_tools_and_bundle_sarif_fail_closed_and_html_xss_escape() {
    use std::io::Write as _;
    use std::process::Stdio;

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let repo_dir = root.join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(repo_dir.join(".cursorrules"), "# clean\n").unwrap();
    fs::write(
        repo_dir.join("package.json"),
        r#"{"name":"xss-test","version":"1.0.0","dependencies":{"express":"4.21.2"}}"#,
    )
    .unwrap();
    fs::create_dir_all(repo_dir.join(".ironforge")).unwrap();
    fs::write(
        repo_dir.join(".ironforge/pkggate-metadata.json"),
        r#"[{"ecosystem":"npm","name":"express","version":"4.21.2","published_at":"2024-06-01T00:00:00Z","trusted_publisher":true,"maintainers":["bot"],"previous_maintainers":["bot"]}]"#,
    )
    .unwrap();

    // Create a signed proof.lock and signed DSSE bundle inside the confined workspace root.
    let sk_hex = "3333333333333333333333333333333333333333333333333333333333333333";
    let pk_hex = "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce";
    let pl_path = root.join("proof.lock.json");
    let bundle_path = root.join("bundle.dsse.json");
    assert_eq!(
        run_cli(&[
            "verify-patch",
            "--demo",
            "--mutations",
            "60",
            "--sign-key",
            sk_hex,
            "--out-prooflock",
            pl_path.to_str().unwrap(),
            "--json",
        ])
        .status
        .code(),
        Some(0)
    );

    // Malicious SARIF containing XSS payload in message + CRITICAL CISA KEV!
    let xss_sarif = root.join("xss-kev.sarif.json");
    fs::write(
        &xss_sarif,
        r#"{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "METAMORPH", "semanticVersion": "3.3.0", "rules": [] } },
    "results": [{
      "ruleId": "MM-XSS-001",
      "level": "error",
      "message": { "text": "<script>alert('xss')</script> CVE-2025-30066" },
      "properties": { "cvss_v4_score": 9.8, "kev": true }
    }]
  }]
}"#,
    )
    .unwrap();

    // 1. `bundle create --import-sarif` MUST fail closed on CRITICAL/KEV SARIF!
    let blocked_bundle = run_cli(&[
        "bundle",
        "create",
        "--repo",
        repo_dir.to_str().unwrap(),
        "--subject",
        "oci://registry.acme/xss-test:v0.5.0",
        "--subject-sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "--sign-key",
        sk_hex,
        "--import-sarif",
        xss_sarif.to_str().unwrap(),
        "--out",
        bundle_path.to_str().unwrap(),
        "--json",
    ]);
    assert_ne!(blocked_bundle.status.code(), Some(0));

    // 2. Create clean DSSE bundle without blocked SARIF.
    let ok_bundle = run_cli(&[
        "bundle",
        "create",
        "--repo",
        repo_dir.to_str().unwrap(),
        "--subject",
        "oci://registry.acme/xss-test:v0.5.0",
        "--subject-sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "--sign-key",
        sk_hex,
        "--proof-lock",
        pl_path.to_str().unwrap(),
        "--out",
        bundle_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(ok_bundle.status.code(), Some(0));

    // 3. HTML report MUST escape `<script>` strictly (zero XSS!)
    let xss_html = root.join("xss-report.html");
    let rep = run_cli(&[
        "report",
        repo_dir.to_str().unwrap(),
        "--no-cache",
        "--import-sarif",
        xss_sarif.to_str().unwrap(),
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--pubkey",
        pk_hex,
        "--html",
        xss_html.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rep.status.code(), Some(1));
    let html_body = fs::read_to_string(&xss_html).unwrap();
    assert!(!html_body.contains("<script>"));
    assert!(html_body.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
    assert!(html_body.contains("CVE-2025-30066"));

    // 4. Exercise remaining MCP tools (`verify_prooflock`, `import_sarif`, `verify_trust_bundle`,
    //    `verify_repo`, `generate_sbom`) over live stdio!
    let mut child = Command::new(ironforge_bin())
        .args(["mcp", "--root", root.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let calls = [
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"verify_prooflock","arguments":{{"proof_lock_path":"proof.lock.json","pubkey":"{pk_hex}"}}}}}}"#
            ),
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"import_sarif","arguments":{"sarif_path":"xss-kev.sarif.json"}}}"#.to_string(),
            format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"verify_trust_bundle","arguments":{{"bundle_path":"bundle.dsse.json","pubkey":"{pk_hex}"}}}}}}"#
            ),
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"verify_repo","arguments":{"path":"repo"}}}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"generate_sbom","arguments":{"path":"repo"}}}"#.to_string(),
        ];
        for c in calls {
            writeln!(stdin, "{c}").unwrap();
        }
    }

    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let resps: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(resps.len(), 5);
    assert_eq!(resps[0]["result"]["structuredContent"]["verified"], true);
    assert_eq!(resps[1]["result"]["structuredContent"]["passed"], false);
    assert_eq!(
        resps[1]["result"]["structuredContent"]["report"]["kev_count"],
        1
    );
    assert_eq!(resps[2]["result"]["structuredContent"]["verified"], true);
    assert_eq!(
        resps[2]["result"]["structuredContent"]["eu_cra_ce_marking_ready"],
        true
    );
    assert_eq!(resps[3]["result"]["structuredContent"]["passed"], true);
    assert_eq!(
        resps[4]["result"]["structuredContent"]["component_count"],
        1
    );
}

#[test]
fn v050_import_sarif_kind_review_is_advisory_unless_fail_on_review_set() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // Realistic SHEARWALL SARIF with ONLY kind="review" ManualVerify missing-fact controls
    // carrying high/critical rule security-severity and kevPriority=true.
    let review_only_path = tmp.path().join("shearwall-review-only.sarif.json");
    fs::write(
        &review_only_path,
        r#"{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "SHEARWALL",
        "semanticVersion": "0.2.0",
        "rules": [{
          "id": "SW-NET-008",
          "shortDescription": { "text": "IMDSv2 hop-limit enforcement" },
          "defaultConfiguration": { "level": "error" },
          "properties": {
            "security-severity": "9.5",
            "kevPriority": true,
            "tags": ["security", "cisa-kev"]
          }
        }]
      }
    },
    "results": [{
      "ruleId": "SW-NET-008",
      "level": "note",
      "kind": "review",
      "message": { "text": "[SW-NET-008] Observed: Missing offline fact | ManualVerify" }
    }]
  }]
}"#,
    )
    .unwrap();

    // 1. Default `ironforge import-sarif` MUST pass (RC=0) and emit 0 SBM unguarded flows.
    let out_sbm_default = tmp.path().join("review-default.sbm.json");
    let res_default = run_cli(&[
        "import-sarif",
        review_only_path.to_str().unwrap(),
        "--out-sbm",
        out_sbm_default.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        res_default.status.code(),
        Some(0),
        "review-only SHEARWALL SARIF must not fail CI by default: {}",
        String::from_utf8_lossy(&res_default.stderr)
    );
    let jdef = parse_stdout_json(&res_default);
    assert_eq!(jdef["passed"], true);
    assert_eq!(jdef["report"]["review_count"], 1);
    assert_eq!(jdef["policy_evaluation"]["advisory_review_count"], 1);
    assert_eq!(
        jdef["policy_evaluation"]["blocking_findings"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let sbm_def: Value =
        serde_json::from_str(&fs::read_to_string(&out_sbm_default).unwrap()).unwrap();
    assert_eq!(sbm_def["unguarded_flows"].as_array().unwrap().len(), 0);

    // 2. Explicit `--fail-on-review` MUST fail closed (RC=1) and project into SBM/v1.
    let out_sbm_strict = tmp.path().join("review-strict.sbm.json");
    let res_strict = run_cli(&[
        "import-sarif",
        review_only_path.to_str().unwrap(),
        "--fail-on-review",
        "--out-sbm",
        out_sbm_strict.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(res_strict.status.code(), Some(1));
    let jstrict = parse_stdout_json(&res_strict);
    assert_eq!(jstrict["passed"], false);
    assert_eq!(jstrict["policy_evaluation"]["advisory_review_count"], 0);
    assert_eq!(
        jstrict["policy_evaluation"]["blocking_findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let sbm_strict: Value =
        serde_json::from_str(&fs::read_to_string(&out_sbm_strict).unwrap()).unwrap();
    assert_eq!(sbm_strict["unguarded_flows"].as_array().unwrap().len(), 1);

    // 3. Mixed SHEARWALL SARIF: real `kind="fail"` HIGH fails closed under `--fail-on high`,
    //    while `kind="review"` CRITICAL stays advisory and excluded from blocking_findings/SBM.
    let mixed_path = tmp.path().join("shearwall-mixed.sarif.json");
    fs::write(
        &mixed_path,
        r#"{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "SHEARWALL",
        "semanticVersion": "0.2.0",
        "rules": [
          {
            "id": "SW-AIH-004",
            "shortDescription": { "text": "MCP host missing seccomp" },
            "defaultConfiguration": { "level": "error" },
            "properties": { "security-severity": "7.5" }
          },
          {
            "id": "SW-NET-008",
            "shortDescription": { "text": "IMDSv2 hop-limit (missing fact)" },
            "defaultConfiguration": { "level": "error" },
            "properties": { "security-severity": "9.5", "kevPriority": true }
          }
        ]
      }
    },
    "results": [
      {
        "ruleId": "SW-AIH-004",
        "level": "error",
        "kind": "fail",
        "message": { "text": "Confirmed missing seccomp profile" }
      },
      {
        "ruleId": "SW-NET-008",
        "level": "note",
        "kind": "review",
        "message": { "text": "Missing offline fact | ManualVerify" }
      }
    ]
  }]
}"#,
    )
    .unwrap();

    let res_mixed = run_cli(&[
        "import-sarif",
        mixed_path.to_str().unwrap(),
        "--fail-on",
        "high",
        "--json",
    ]);
    assert_eq!(res_mixed.status.code(), Some(1));
    let jmix = parse_stdout_json(&res_mixed);
    assert_eq!(jmix["passed"], false);
    assert_eq!(jmix["policy_evaluation"]["advisory_review_count"], 1);
    let blocked = jmix["policy_evaluation"]["blocking_findings"]
        .as_array()
        .unwrap();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0]["rule_id"], "SW-AIH-004");
}
