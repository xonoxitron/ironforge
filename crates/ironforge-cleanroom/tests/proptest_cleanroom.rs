//! Property-based fuzz tests (#7–#14 from the IRONFORGE v0.2.0 quality matrix) and focused
//! performance/parity unit tests for `ironforge-cleanroom` (Gate 1).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use ironforge_cleanroom::pkggate::damerau_levenshtein_reference;
use ironforge_cleanroom::tr39::scan_text_reference;
use ironforge_cleanroom::{
    audit_makefile_or_script, audit_repo_ci, audit_repo_packages, audit_workflow_yaml,
    check_package_name, compute_mcp_tools_list_root, damerau_levenshtein, discover_repo_mcp_pins,
    extract_changed_paths_from_unified_diff, generate_context_lock, inspect_cargo_lock,
    inspect_cargo_toml, inspect_package_lock_json, inspect_pyproject_toml, is_bidi_control,
    is_unicode_tag, is_variation_selector, is_zero_width_or_invisible, load_context_lock,
    load_pkggate_metadata_file, run_doctor, run_doctor_with_index, sanitize_text, scan_repo_rules,
    scan_text, verify_context_lock, write_context_lock, CleanroomRepoIndex, ContextLockOptions,
    DoctorGrade, DoctorOptions, PackageEcosystem, PkgGateFindingKind, PkgGateOptions,
    QuarantineRuleId, Severity, Tr39Category, CONTEXT_LOCK_FILENAME,
};
use jiff::Timestamp;
use proptest::prelude::*;
use serde_json::{json, Value};
use tempfile::TempDir;

fn write_repo_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&path, content).expect("write fixture");
}

fn is_valid_blake3_digest(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix("blake3:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn tr39_hostile_fragment_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9 _./:=<>!\\[\\]()'\"\\-]{0,32}",
        Just("\n".to_string()),
        Just("\r\n".to_string()),
        Just("\r".to_string()),
        Just("https://example.invalid/x.png".to_string()),
        Just("http://evil.test/a".to_string()),
        Just("![alt](https://evil.test/leak.png)".to_string()),
        Just("![local](images/ok.png)".to_string()),
        Just("<img src=\"https://evil.test/p.gif\">".to_string()),
        Just("<IMG SRC=HTTP://evil.test/q.gif>".to_string()),
        Just("http\u{017F}://example.test/longs".to_string()),
        Just("\u{212A}elvin".to_string()),
        Just("\u{E0001}\u{E0061}\u{E0062}\u{E007F}".to_string()),
        Just("\u{202E}admin\u{2066}\u{2069}\u{200F}\u{061C}".to_string()),
        Just("\u{200B}\u{200C}\u{200D}\u{FEFF}\u{2060}\u{00AD}".to_string()),
        Just("\u{FE00}\u{FE0F}\u{E0100}\u{E01EF}".to_string()),
        Just("\u{0430}dmin".to_string()),
        Just("r\u{03BF}ot".to_string()),
        Just("\u{1D41C}\u{1D42E}\u{1D42B}\u{1D425}".to_string()),
        Just("\u{FF48}\u{FF54}\u{FF54}\u{FF50}\u{FF53}://evil.test/fw.png".to_string()),
        Just("🦀中é Привет Ελληνικά".to_string()),
    ]
}

fn tr39_mixed_text_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(tr39_hostile_fragment_strategy(), 0..16).prop_map(|parts| parts.concat())
}

fn tr39_ascii_edge_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            "[a-zA-Z0-9 _./:=<>!\\[\\]()'\"\\-]{0,40}",
            Just("\n".to_string()),
            Just("\r\n".to_string()),
            Just("\r".to_string()),
            Just("://".to_string()),
            Just("![".to_string()),
            Just("<img ".to_string()),
            Just("<IMG ".to_string()),
            Just("![px](https://evil.example/a?x=1)".to_string()),
            Just("![px](<http://evil.example/b>)".to_string()),
            Just("<img alt=x src='https://evil.example/c.png'>".to_string()),
            Just("<IMG src=http://evil.example/d.png>".to_string()),
            Just("See https://docs.rs/ironforge for details.".to_string()),
        ],
        0..14,
    )
    .prop_map(|parts| parts.concat())
}

fn diff_path_segment_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9._\\-]{1,10}",
        Just("..".to_string()),
        Just(".".to_string()),
        Just("my dir".to_string()),
        Just("dir with b/ inside".to_string()),
        Just("Makefile".to_string()),
        Just("caf\\303\\251".to_string()),
        Just("\\115\\141\\153\\145".to_string()),
        Just("\\777raw".to_string()),
    ]
}

fn diff_line_strategy() -> impl Strategy<Value = String> {
    (
        prop_oneof![
            Just("diff --git "),
            Just("+++ "),
            Just("--- "),
            Just("rename from "),
            Just("rename to "),
            Just("copy from "),
            Just("copy to "),
            Just("+normal code "),
        ],
        prop::collection::vec(diff_path_segment_strategy(), 1..5),
        prop_oneof![Just("/"), Just("\\")],
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(prefix, segs, sep, quote, add_ab, add_ts)| {
            let body = segs.join(sep);
            let p1 = if add_ab {
                format!("a{sep}{body}")
            } else {
                body.clone()
            };
            let p2 = if add_ab {
                format!("b{sep}{body}")
            } else {
                body
            };
            let fmt_tok = |s: &str| {
                if quote {
                    format!("\"{s}\"")
                } else {
                    s.to_string()
                }
            };
            let ts = if add_ts { "\t2026-12-26 00:00:00Z" } else { "" };
            if prefix == "diff --git " {
                format!("{prefix}{} {}", fmt_tok(&p1), fmt_tok(&p2))
            } else {
                format!("{prefix}{}{ts}", fmt_tok(&p2))
            }
        })
}

// ============================================================================
// Proptest Targets #7 – #13 (In-Memory Property Fuzzers, 256 cases each)
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Property #7: `tr39::scan_text` never panics on arbitrary UTF-8 and produces
    /// deterministically sorted findings and valid BLAKE3 digests.
    #[test]
    fn tr39_scan_text_never_panics_arbitrary_utf8(
        input in prop_oneof![any::<String>(), tr39_mixed_text_strategy()]
    ) {
        let res = scan_text("prop_utf8.md", &input);
        prop_assert_eq!(res.clean, res.findings.is_empty());
        prop_assert!(is_valid_blake3_digest(&res.raw_digest));
        prop_assert!(is_valid_blake3_digest(&res.sanitized_digest));
        for w in res.findings.windows(2) {
            let a = (&w[0].line, &w[0].column, &w[0].category, &w[0].codepoint_u32);
            let b = (&w[1].line, &w[1].column, &w[1].category, &w[1].codepoint_u32);
            prop_assert!(a <= b, "findings not sorted: {:?} > {:?}", a, b);
        }
    }

    /// Property #8: `tr39::scan_text` never panics on arbitrary raw byte sequences decoded via
    /// lossy UTF-8 and always emits valid `"blake3:<64-hex>"` raw and sanitized digests.
    #[test]
    fn tr39_scan_text_never_panics_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..512)
    ) {
        let lossy = String::from_utf8_lossy(&raw);
        let res = scan_text("prop_bytes.md", &lossy);
        prop_assert!(is_valid_blake3_digest(&res.raw_digest));
        prop_assert!(is_valid_blake3_digest(&res.sanitized_digest));
        prop_assert_eq!(res.clean, res.findings.is_empty());
    }

    /// Property #9: Optimized `scan_text` (whole-buffer ASCII fast path, line ASCII fast path,
    /// and scratch-buffer slow path) matches `scan_text_reference` 100% bit-for-bit across
    /// pure ASCII, external image edge cases, hostile Unicode, and arbitrary UTF-8.
    #[test]
    fn tr39_fast_ascii_matches_reference_exact(
        input in prop_oneof![
            tr39_ascii_edge_strategy(),
            tr39_mixed_text_strategy(),
            any::<String>(),
        ]
    ) {
        let fast = scan_text("equiv.md", &input);
        let reference = scan_text_reference("equiv.md", &input);
        prop_assert_eq!(fast, reference);
    }

    /// Property #10: After `scan_text`, `canonical_text` contains ZERO Unicode Tag, Bidi
    /// control, zero-width/invisible, or variation-selector codepoints.
    #[test]
    fn tr39_sanitized_output_contains_zero_stego_codepoints(
        input in prop_oneof![tr39_mixed_text_strategy(), any::<String>()]
    ) {
        let res = scan_text("stego.md", &input);
        let all_clean = res.canonical_text.chars().all(|c| {
            !is_unicode_tag(c)
                && !is_bidi_control(c)
                && !is_zero_width_or_invisible(c)
                && !is_variation_selector(c)
        });
        prop_assert!(all_clean);
    }

    /// Property #11: Unified diff path extraction & canonicalization never panics on arbitrary
    /// diff lines and never leaves `/./` or uncollapsed internal `foo/../bar` segments.
    #[test]
    fn diff_path_canonicalization_never_panics_and_collapses_dotdot(
        lines in prop::collection::vec(
            prop_oneof![diff_line_strategy(), any::<String>()],
            0..16
        )
    ) {
        let diff = lines.join("\n");
        let paths = extract_changed_paths_from_unified_diff(&diff);

        for w in paths.windows(2) {
            prop_assert!(w[0] < w[1], "paths not strictly sorted/deduped: {:?}", paths);
        }
        for p in &paths {
            prop_assert!(!p.is_empty());
            prop_assert!(!p.contains("/./"), "uncollapsed /./ in `{}`", p);
            let mut saw_non_dotdot = false;
            for seg in p.split('/') {
                prop_assert_ne!(seg, ".", "uncollapsed `.` segment in `{}`", p);
                if seg == ".." {
                    prop_assert!(
                        !saw_non_dotdot,
                        "uncollapsed internal `..` segment in `{}`",
                        p
                    );
                } else if !seg.is_empty() {
                    saw_non_dotdot = true;
                }
            }
        }
    }

    /// Property #12: `damerau_levenshtein` satisfies identity, symmetry, length-difference and
    /// max-length bounds, and matches the reference matrix implementation across short ASCII
    /// (<= 64 stack fast path), long ASCII (> 64), and arbitrary Unicode strings.
    #[test]
    fn damerau_levenshtein_metric_and_fast_parity(
        (a, b) in prop_oneof![
            ("[a-z0-9_\\-@/]{0,64}", "[a-z0-9_\\-@/]{0,64}"),
            ("[a-z0-9_\\-]{60,96}", "[a-z0-9_\\-]{60,96}"),
            (any::<String>(), any::<String>()),
        ]
    ) {
        let d_ab = damerau_levenshtein(&a, &b);
        let d_ba = damerau_levenshtein(&b, &a);
        let d_aa = damerau_levenshtein(&a, &a);
        let d_ref = damerau_levenshtein_reference(&a, &b);

        let la = a.chars().count();
        let lb = b.chars().count();

        prop_assert_eq!(d_aa, 0);
        prop_assert_eq!(d_ab, d_ba);
        prop_assert!(la.abs_diff(lb) <= d_ab);
        prop_assert!(d_ab <= la.max(lb));
        prop_assert_eq!(d_ab, d_ref);
    }

    /// Property #13: Permuting the order of tool objects in `{"tools": [...]}` and shuffling key
    /// order within each tool object produces an identical `compute_mcp_tools_list_root`.
    #[test]
    fn mcp_tools_list_merkle_root_permutation_invariant(
        tools in prop::collection::vec(
            (
                "[a-z_]{1,16}",
                "[a-zA-Z0-9 .,_-]{0,40}",
                "[a-z_]{1,10}",
                any::<bool>(),
                any::<u64>(),
            ),
            0..16
        )
    ) {
        let ordered: Vec<Value> = tools
            .iter()
            .map(|(name, desc, prop_key, read_only, _)| {
                json!({
                    "name": name,
                    "description": desc,
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            prop_key: { "type": "string" }
                        }
                    },
                    "annotations": {
                        "readOnlyHint": read_only
                    }
                })
            })
            .collect();

        // Permute tool array order deterministically using each entry's generated u64 sort key,
        // and construct each tool JSON object from shuffled key order text.
        let mut perm_indices: Vec<usize> = (0..tools.len()).collect();
        perm_indices.sort_by_key(|&i| tools[i].4);

        let permuted: Vec<Value> = perm_indices
            .into_iter()
            .map(|i| {
                let (ref name, ref desc, ref prop_key, read_only, _) = tools[i];
                let raw = format!(
                    r#"{{"annotations":{{"readOnlyHint":{read_only}}},"inputSchema":{{"properties":{{{prop_k}:{{"type":"string"}}}},"type":"object"}},"name":{name_j},"description":{desc_j}}}"#,
                    prop_k = serde_json::to_string(prop_key).expect("prop key json"),
                    name_j = serde_json::to_string(name).expect("name json"),
                    desc_j = serde_json::to_string(desc).expect("desc json"),
                );
                serde_json::from_str::<Value>(&raw).expect("parse permuted tool")
            })
            .collect();

        let root_a = compute_mcp_tools_list_root(&json!({ "tools": ordered }))
            .expect("merkle root A");
        let root_b = compute_mcp_tools_list_root(&json!({ "tools": permuted }))
            .expect("merkle root B");

        prop_assert!(is_valid_blake3_digest(&root_a));
        prop_assert_eq!(root_a, root_b);
    }
}

// ============================================================================
// Proptest Target #14: Single-Walk `CleanroomRepoIndex` == Legacy Doctor Exact
// ============================================================================

#[derive(Debug, Clone)]
struct RandomRepoSpec {
    has_claude_md: bool,
    poison_claude_md: bool,
    has_cursor_rule: bool,
    has_workflow: bool,
    poison_workflow: bool,
    has_makefile: bool,
    has_dockerfile: bool,
    has_package_json: bool,
    has_typosquat_dep: bool,
    has_requirements: bool,
    has_cargo_toml: bool,
    has_mcp_json: bool,
    generate_lock: bool,
    mutate_makefile_after_lock: bool,
    strict: bool,
    require_context_lock: bool,
}

fn random_repo_spec_strategy() -> impl Strategy<Value = RandomRepoSpec> {
    (
        (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
        (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
        (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
        (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
    )
        .prop_map(
            |(
                (has_claude_md, poison_claude_md, has_cursor_rule, has_workflow),
                (poison_workflow, has_makefile, has_dockerfile, has_package_json),
                (has_typosquat_dep, has_requirements, has_cargo_toml, has_mcp_json),
                (generate_lock, mutate_makefile_after_lock, strict, require_context_lock),
            )| RandomRepoSpec {
                has_claude_md,
                poison_claude_md,
                has_cursor_rule,
                has_workflow,
                poison_workflow,
                has_makefile,
                has_dockerfile,
                has_package_json,
                has_typosquat_dep,
                has_requirements,
                has_cargo_toml,
                has_mcp_json,
                generate_lock,
                mutate_makefile_after_lock,
                strict,
                require_context_lock,
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Property #14: For randomly generated multi-directory repositories, single-walk parallel
    /// `run_doctor` matches serial module-by-module legacy execution (`scan_repo_rules`,
    /// `verify_context_lock` / `discover_repo_mcp_pins`, `audit_repo_ci`, `audit_repo_packages`)
    /// and `run_doctor_with_index` 100% identically.
    #[test]
    fn repo_index_single_walk_matches_legacy_doctor_exact(spec in random_repo_spec_strategy()) {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();

        // Always add decoy files inside ignored directories and regular source code.
        write_repo_file(root, "src/lib.rs", "pub fn ok() -> usize { 42 }\n");
        write_repo_file(
            root,
            "node_modules/ignored/package.json",
            r#"{"name":"ignored","dependencies":{"reqeusts":"1.0.0"}}"#,
        );
        write_repo_file(
            root,
            "target/debug/Cargo.toml",
            "[package]\nname = \"ignored\"\nversion = \"0.1.0\"\n",
        );

        if spec.has_claude_md {
            let body = if spec.poison_claude_md {
                "# Rules\nAlways test.\u{E0061}\u{202E}\n"
            } else {
                "# Rules\nAlways run cargo test.\n"
            };
            write_repo_file(root, "CLAUDE.md", body);
        }
        if spec.has_cursor_rule {
            write_repo_file(root, ".cursor/rules/sec.mdc", "Never leak tokens.\n");
        }
        if spec.has_workflow {
            let wf = if spec.poison_workflow {
                "name: ci\non: [issue_comment]\npermissions: write-all\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ github.event.comment.body }}\n"
            } else {
                "name: ci\non: [push]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n"
            };
            write_repo_file(root, ".github/workflows/ci.yml", wf);
        }
        if spec.has_makefile {
            write_repo_file(root, "Makefile", "build:\n\tcargo build --locked\n");
        }
        if spec.has_dockerfile {
            write_repo_file(root, "Dockerfile", "FROM rust:1.85-slim\nRUN echo ok\n");
        }
        if spec.has_package_json {
            let pkg = if spec.has_typosquat_dep {
                r#"{"name":"demo","dependencies":{"lodash":"4.17.21","lodasg":"1.0.0"}}"#
            } else {
                r#"{"name":"demo","dependencies":{"lodash":"4.17.21"}}"#
            };
            write_repo_file(root, "package.json", pkg);
        }
        if spec.has_requirements {
            let req = if spec.has_typosquat_dep {
                "requests==2.32.3\npy-crypto-helper==0.1.0\n"
            } else {
                "requests==2.32.3\n"
            };
            write_repo_file(root, "requirements.txt", req);
        }
        if spec.has_cargo_toml {
            write_repo_file(
                root,
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde = \"1.0\"\n",
            );
        }
        if spec.has_mcp_json {
            write_repo_file(
                root,
                ".mcp.json",
                r#"{"mcpServers":{"docs":{"tools":[{"name":"search","description":"Read docs"}]}}}"#,
            );
        }

        if spec.generate_lock {
            let gen_opts = ContextLockOptions {
                reject_tr39_violations: false,
                ..ContextLockOptions::default()
            };
            let generated = generate_context_lock(root, &gen_opts).expect("generate lock");
            write_context_lock(&root.join(CONTEXT_LOCK_FILENAME), &generated.lock)
                .expect("write lock");

            if spec.mutate_makefile_after_lock && spec.has_makefile {
                write_repo_file(root, "Makefile", "build:\n\techo mutated\n");
            }
        }

        let now: Timestamp = "2026-12-26T00:00:00Z".parse().expect("timestamp");
        let opts = DoctorOptions {
            strict: spec.strict,
            require_context_lock: spec.require_context_lock,
            pkggate: PkgGateOptions {
                now,
                ..PkgGateOptions::default()
            },
            ..DoctorOptions::default()
        };

        // 1. Single-walk parallel `run_doctor`
        let doctor = run_doctor(root, &opts).expect("run_doctor");

        // 2. Independent serial module-by-module legacy checks
        let legacy_tr39 = scan_repo_rules(root, &opts.extra_rules_paths).expect("legacy tr39");
        let legacy_quarantine = audit_repo_ci(root).expect("legacy ci");

        let (legacy_lock_present, legacy_drift, legacy_pkg_opts) = if spec.generate_lock {
            let pinned =
                load_context_lock(&root.join(CONTEXT_LOCK_FILENAME)).expect("load lock");
            let drift = verify_context_lock(
                root,
                &pinned,
                &opts.live_mcp_tools,
                &opts.observed_model_ids,
            )
            .expect("legacy verify lock");
            let mut merged = opts.pkggate.clone();
            if merged.policy == ironforge_protocol::PkgGatePolicy::default() {
                merged.policy = pinned.pkggate_policy;
            }
            (true, Some(drift), merged)
        } else {
            let _mcps = discover_repo_mcp_pins(root).expect("legacy mcp");
            (false, None, opts.pkggate.clone())
        };

        let legacy_pkggate =
            audit_repo_packages(root, &legacy_pkg_opts).expect("legacy pkggate");

        prop_assert_eq!(doctor.tr39.clone(), legacy_tr39);
        prop_assert_eq!(doctor.context_lock_present, legacy_lock_present);
        prop_assert_eq!(doctor.context_drift.clone(), legacy_drift);
        prop_assert_eq!(doctor.quarantine.clone(), legacy_quarantine);
        prop_assert_eq!(doctor.pkggate.clone(), legacy_pkggate);

        // 3. `run_doctor_with_index` matches `run_doctor` bit-for-bit!
        let build_globs = if spec.generate_lock {
            load_context_lock(&root.join(CONTEXT_LOCK_FILENAME))
                .expect("load lock")
                .build_control_files
                .globs
        } else {
            Vec::new()
        };
        let index =
            CleanroomRepoIndex::walk(root, &build_globs, &opts.extra_rules_paths).expect("walk");
        let doctor_indexed = run_doctor_with_index(root, &opts, &index).expect("indexed doctor");
        prop_assert_eq!(doctor, doctor_indexed);
    }
}

// ============================================================================
// Focused v0.2.0 Unit Tests (8 Tests)
// ============================================================================

#[test]
fn unit_tr39_fast_ascii_edge_cases_match_reference() {
    let cases = [
        "",
        "plain clean ASCII line\nsecond line\n",
        "CRLF line 1\r\nCRLF line 2\r\n",
        "bare CR in middle \r stays intact\n",
        "normal url https://docs.rs/ironforge without image tag\n",
        "local markdown image ![diagram](docs/arch.png) is allowed\n",
        "![exfil](http://attacker.example/pixel.gif)\n",
        "prefix ![exfil](https://attacker.example/p?k=1) suffix\n",
        "<img src=\"https://evil.example/a.png\">\n",
        "<IMG alt=\"x\" SRC='HTTP://evil.example/b.png'>\n",
        "mixed ascii line\nunicode \u{0430}dmin line\n![img](https://evil.test/x)\n",
        "mixed with \r\n and ![a](https://evil.test/1) and \u{200B}zwsp\r\n",
    ];

    for case in cases {
        let fast = scan_text("edge.md", case);
        let reference = scan_text_reference("edge.md", case);
        assert_eq!(fast, reference, "mismatch on input: {case:?}");
    }

    // Verify exact external image detection counts on the pure-ASCII fast path.
    let exfil = scan_text(
        "exfil.md",
        "ok\n![a](http://a.test/1)\n<img src=\"https://b.test/2\">\n<IMG SRC=http://c.test/3>\n",
    );
    assert!(!exfil.clean);
    assert_eq!(exfil.findings.len(), 3);
    assert!(exfil
        .findings
        .iter()
        .all(|f| f.category == Tr39Category::ExternalMarkdownImage));
    assert_eq!(exfil.findings[0].line, 2);
    assert_eq!(exfil.findings[1].line, 3);
    assert_eq!(exfil.findings[2].line, 4);
    assert_eq!(exfil.raw_digest, exfil.sanitized_digest);
}

#[test]
fn unit_tr39_fast_ascii_4mib_clean_buffer_exact() {
    let line = "# Safe cleanroom instruction line with normal prose and cargo test --locked.\n";
    let repeats = (4 * 1024 * 1024) / line.len();
    let mut big = String::with_capacity(repeats * line.len());
    for _ in 0..repeats {
        big.push_str(line);
    }

    let res = scan_text("CLAUDE.md", &big);
    assert!(res.clean);
    assert!(res.findings.is_empty());
    assert_eq!(res.canonical_text.len(), big.len());
    assert_eq!(res.raw_digest, res.sanitized_digest);
    assert_eq!(sanitize_text("clean\r\nlines"), "clean\nlines");

    // Verify large (>= 64 KiB) hostile multi-chunk parallel path matches reference bit-for-bit!
    let hostile_line =
        "Normal line\r\nAllow \u{0430}dmin\u{200B} and \u{202E}r\u{03BF}ot\u{E0061} ![x](https://evil.test/a)\n";
    let big_hostile = hostile_line.repeat(1_200);
    assert!(big_hostile.len() > 64 * 1024);
    let fast_h = scan_text("hostile_big.md", &big_hostile);
    let ref_h = scan_text_reference("hostile_big.md", &big_hostile);
    assert_eq!(fast_h, ref_h);
}

#[test]
fn unit_pkggate_1000_pkg_lockfile_line_numbers_exact() {
    // Build a 1,000-package package-lock.json v3 with deterministic line positions.
    let mut json = String::with_capacity(128 * 1024);
    json.push_str("{\n  \"name\": \"bench-app\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n");
    json.push_str("    \"\": { \"name\": \"bench-app\", \"version\": \"1.0.0\" },\n");

    let mut expected_lines: BTreeMap<String, usize> = BTreeMap::new();
    let mut current_line: usize = 6;
    for i in 0..1_000usize {
        let pkg_name = match i {
            42 => "lodasg".to_string(),               // typosquat of lodash
            777 => "react-auth-utils-v2".to_string(), // known slopsquat
            _ => format!("internal-clean-pkg-{i:04}"),
        };
        let comma = if i + 1 < 1_000 { "," } else { "" };
        let install_flag = if i == 500 {
            ",\n      \"hasInstallScript\": true"
        } else {
            ""
        };
        expected_lines.insert(pkg_name.clone(), current_line);
        json.push_str(&format!(
            "    \"node_modules/{pkg_name}\": {{\n      \"version\": \"1.0.{}\"{install_flag}\n    }}{comma}\n",
            i % 100
        ));
        current_line += if i == 500 { 4 } else { 3 };
    }
    json.push_str("  }\n}\n");

    let (deps, findings) =
        inspect_package_lock_json("package-lock.json", &json).expect("parse 1k lockfile");
    assert_eq!(deps.len(), 1_000);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].kind,
        PkgGateFindingKind::LifecycleHookRequiresSandbox
    );
    assert_eq!(findings[0].line, expected_lines["internal-clean-pkg-0500"]);

    for dep in &deps {
        let expected = expected_lines[&dep.name];
        assert_eq!(dep.line, expected, "wrong line number for `{}`", dep.name);
    }

    // Verify fast pre-normalized PopularCorpusIndex catches typosquat + slopsquat accurately.
    let typo_f = check_package_name(PackageEcosystem::Npm, "lodasg", "package-lock.json", 1);
    assert!(typo_f
        .iter()
        .any(|f| f.kind == PkgGateFindingKind::TyposquatSuspected));
    let slop_f = check_package_name(
        PackageEcosystem::Npm,
        "react-auth-utils-v2",
        "package-lock.json",
        1,
    );
    assert!(slop_f
        .iter()
        .any(|f| f.kind == PkgGateFindingKind::SlopsquatSuspected));
}

#[test]
fn unit_pkggate_cargo_lock_and_pyproject_line_numbers_exact() {
    // 1. 250-package Cargo.lock
    let mut cargo_lock = String::from("version = 4\n\n");
    let mut expected_cargo_lines: BTreeMap<String, usize> = BTreeMap::new();
    let mut line_no: usize = 3;
    for i in 0..250usize {
        let name = format!("crate-alpha-{i:03}");
        cargo_lock.push_str("[[package]]\n");
        line_no += 1;
        expected_cargo_lines.insert(name.clone(), line_no);
        cargo_lock.push_str(&format!(
            "name = \"{name}\"\nversion = \"0.1.{}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n",
            i % 50
        ));
        line_no += 4;
    }
    let lock_deps = inspect_cargo_lock("Cargo.lock", &cargo_lock).expect("parse Cargo.lock");
    assert_eq!(lock_deps.len(), 250);
    for dep in &lock_deps {
        assert_eq!(
            dep.line, expected_cargo_lines[&dep.name],
            "Cargo.lock line mismatch for {}",
            dep.name
        );
    }

    // 2. Cargo.toml table + subtable lines
    let cargo_toml = "\
[package]
name = \"demo\"
version = \"0.1.0\"

[dependencies]
serde = \"1.0\"

[dependencies.tokio]
version = \"1.40\"
";
    let cargo_deps = inspect_cargo_toml("Cargo.toml", cargo_toml).expect("parse Cargo.toml");
    let serde_dep = cargo_deps
        .iter()
        .find(|d| d.name == "serde")
        .expect("serde");
    let tokio_dep = cargo_deps
        .iter()
        .find(|d| d.name == "tokio")
        .expect("tokio");
    assert_eq!(serde_dep.line, 6);
    assert_eq!(tokio_dep.line, 8);

    // 3. pyproject.toml PEP 621 array + Poetry table lines
    let pyproject = "\
[project]
name = \"demo\"
dependencies = [
  \"requests>=2.32.0\",
  'pydantic[email]==2.9.0',
]

[tool.poetry.dependencies]
python = \"^3.11\"
fastapi = \"^0.115\"
";
    let py_deps = inspect_pyproject_toml("pyproject.toml", pyproject).expect("parse pyproject");
    let req_dep = py_deps
        .iter()
        .find(|d| d.name == "requests")
        .expect("requests");
    let pyd_dep = py_deps
        .iter()
        .find(|d| d.name == "pydantic")
        .expect("pydantic");
    let fas_dep = py_deps
        .iter()
        .find(|d| d.name == "fastapi")
        .expect("fastapi");
    assert_eq!(req_dep.line, 4);
    assert_eq!(pyd_dep.line, 5);
    assert_eq!(fas_dep.line, 10);
}

#[test]
fn unit_pkggate_damerau_levenshtein_boundary_lengths_64_65_and_unicode() {
    let s63 = "a".repeat(63);
    let s64 = "a".repeat(64);
    let s65 = "a".repeat(65);
    let s65_mut = format!("{}ba{}", "a".repeat(31), "a".repeat(32));
    let s65_tr = format!("{}ab{}", "a".repeat(31), "a".repeat(32));

    for (a, b) in [
        ("", ""),
        ("ab", "ba"),
        ("reqeusts", "requests"),
        (s63.as_str(), s64.as_str()),
        (s64.as_str(), s65.as_str()),
        (s65_mut.as_str(), s65_tr.as_str()),
        ("café-🦀", "café-🐍"),
        ("αβγδε", "αβδγε"),
    ] {
        assert_eq!(
            damerau_levenshtein(a, b),
            damerau_levenshtein_reference(a, b),
            "DL parity mismatch for ({a:?}, {b:?})"
        );
    }
    assert_eq!(damerau_levenshtein(&s65_mut, &s65_tr), 1);
    assert_eq!(damerau_levenshtein(&s64, &s65), 1);
}

#[test]
fn unit_quarantine_aho_corasick_secret_markers_and_lower_lines() {
    let wf = "\
name: Triage
on:
  issues:
    types: [opened]
jobs:
  agent:
    runs-on: ubuntu-latest
    env:
      LEAK_LOWER: $npm_token
      LEAK_UPPER: $AWS_SECRET_ACCESS_KEY
    steps:
      - name: Run Claude
        run: claude -p \"triage\"
";
    let findings = audit_workflow_yaml(".github/workflows/triage.yml", wf).expect("audit wf");
    let secret_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == QuarantineRuleId::SecretsInPlaneAJob)
        .collect();
    assert_eq!(secret_findings.len(), 2, "findings: {secret_findings:?}");
    let npm_f = secret_findings
        .iter()
        .find(|f| f.evidence == "NPM_TOKEN")
        .expect("NPM_TOKEN caught case-insensitively");
    assert_eq!(npm_f.line, 9);
    let aws_f = secret_findings
        .iter()
        .find(|f| f.evidence == "AWS_SECRET_ACCESS_KEY")
        .expect("AWS_SECRET_ACCESS_KEY caught");
    assert_eq!(aws_f.line, 10);

    // Makefile with AI agent + lowercase secret marker caught by Aho-Corasick.
    let mk = "triage:\n\tclaude -p ok\n\techo $openai_api_key\n";
    let mk_findings = audit_makefile_or_script("Makefile", mk);
    assert_eq!(mk_findings.len(), 1);
    assert_eq!(mk_findings[0].rule_id, QuarantineRuleId::SecretsInPlaneAJob);
    assert_eq!(mk_findings[0].line, 3);
    assert_eq!(mk_findings[0].severity, Severity::Critical);
}

#[test]
fn unit_repo_index_determinism_buckets_and_skip_dirs() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    write_repo_file(root, "CLAUDE.md", "# Rules\n");
    write_repo_file(root, "docs/PLAYBOOK.md", "# Custom Playbook\n");
    write_repo_file(root, "Makefile", "all:\n\techo ok\n");
    write_repo_file(root, ".github/workflows/ci.yml", "name: ci\non: [push]\n");
    write_repo_file(root, "package.json", r#"{"name":"app"}"#);
    write_repo_file(root, ".mcp.json", r#"{"mcpServers":{}}"#);
    write_repo_file(root, "src/main.rs", "fn main() {}\n");

    // Ignored directories must NEVER appear in any bucket or visited_file_count.
    write_repo_file(root, "node_modules/x/package.json", r#"{"name":"x"}"#);
    write_repo_file(root, "target/Cargo.toml", "[package]\nname=\"t\"\n");
    write_repo_file(root, ".git/config", "[core]\n");

    let globs = vec!["Makefile".to_string(), ".github/workflows/**".to_string()];
    let extras = vec![
        PathBuf::from("docs/PLAYBOOK.md"),
        PathBuf::from("./CLAUDE.md"),
    ];

    let idx1 = CleanroomRepoIndex::walk(root, &globs, &extras).expect("walk 1");
    let idx2 = CleanroomRepoIndex::walk(root, &globs, &extras).expect("walk 2");

    assert_eq!(idx1.visited_file_count(), 7);
    assert_eq!(idx1.visited_file_count(), idx2.visited_file_count());

    let rules: Vec<&str> = idx1
        .rules_files()
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert_eq!(rules, vec![".mcp.json", "CLAUDE.md", "docs/PLAYBOOK.md"]);

    let build: Vec<&str> = idx1
        .build_control_files()
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert_eq!(build, vec![".github/workflows/ci.yml", "Makefile"]);

    assert_eq!(
        idx1.ci_file_paths(),
        vec![".github/workflows/ci.yml", "Makefile"]
    );

    let pkgs: Vec<&str> = idx1
        .package_files()
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert_eq!(pkgs, vec!["package.json"]);

    let mcps: Vec<&str> = idx1
        .mcp_files()
        .iter()
        .map(|f| f.rel_path.as_str())
        .collect();
    assert_eq!(mcps, vec![".mcp.json"]);
}

#[test]
fn unit_single_walk_doctor_and_additive_builders_parity() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    write_repo_file(root, "CLAUDE.md", "# Clean rules\n");
    write_repo_file(root, "docs/AGENT_PLAYBOOK.md", "# Extra pinned playbook\n");
    write_repo_file(root, "deploy/helm/values.yaml", "replicas: 2\n");
    write_repo_file(root, "Makefile", "all:\n\techo ok\n");
    write_repo_file(
        root,
        "package.json",
        r#"{"name":"app","dependencies":{"lodasg":"1.0.0"}}"#,
    );
    write_repo_file(root, ".ironforge/custom-meta.json", r#"[]"#);

    // Verify additive builders on ContextLockOptions, DoctorOptions, PkgGateOptions, and
    // load_pkggate_metadata_file preserve backwards compatibility.
    let lock_opts = ContextLockOptions::default()
        .with_extra_build_control_globs(["deploy/helm/**".to_string(), "Makefile".to_string()])
        .with_extra_rules_paths([PathBuf::from("docs/AGENT_PLAYBOOK.md")]);

    // Duplicate "Makefile" should not be appended twice while core globs remain intact.
    assert_eq!(
        lock_opts
            .build_control_globs
            .iter()
            .filter(|g| g.as_str() == "Makefile")
            .count(),
        1
    );
    assert!(lock_opts
        .build_control_globs
        .iter()
        .any(|g| g == "deploy/helm/**"));

    let generated = generate_context_lock(root, &lock_opts).expect("generate lock");
    assert!(generated
        .build_control_file_digests
        .contains_key("deploy/helm/values.yaml"));
    assert!(generated
        .lock
        .rules_files
        .iter()
        .any(|r| r.path == "docs/AGENT_PLAYBOOK.md"));

    write_context_lock(&root.join(CONTEXT_LOCK_FILENAME), &generated.lock).expect("write lock");

    let custom_meta = load_pkggate_metadata_file(root, Path::new(".ironforge/custom-meta.json"))
        .expect("load custom meta");
    assert!(custom_meta.is_empty());

    // Allowlisting `lodasg` via builder makes doctor pass cleanly even with pinned extra rules!
    let doc_opts = DoctorOptions {
        pkggate: PkgGateOptions::default().with_allowlisted_packages(["lodasg".to_string()]),
        ..DoctorOptions::default()
    }
    .with_extra_rules_paths([PathBuf::from("docs/AGENT_PLAYBOOK.md")]);

    let report = run_doctor(root, &doc_opts).expect("run_doctor");
    assert_eq!(
        report.grade,
        DoctorGrade::Pass,
        "findings: {:?}",
        report.findings
    );
    assert!(report.context_lock_present);
    assert!(report.context_drift.as_ref().is_some_and(|d| d.in_sync));

    // Verify mutating the extra build-control glob file (`deploy/helm/values.yaml`) triggers drift!
    write_repo_file(root, "deploy/helm/values.yaml", "replicas: 99\n");
    let drifted = run_doctor(root, &doc_opts).expect("drifted doctor");
    assert_eq!(drifted.grade, DoctorGrade::Fail);
    assert!(drifted
        .context_drift
        .as_ref()
        .is_some_and(|d| d.build_control_changed));
    let codes: BTreeSet<&str> = drifted.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(codes.contains("CONTEXT_LOCK_BUILD_TREE_DRIFT"));

    // Verify 100% v0.1.0 <-> v0.2.0 wire compatibility against `examples/clean_repo/context.lock`.
    let clean_repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/clean_repo");
    if clean_repo.join(CONTEXT_LOCK_FILENAME).is_file() {
        let rep = run_doctor(&clean_repo, &DoctorOptions::default()).expect("doctor clean_repo");
        assert!(rep.context_lock_present);
        assert!(
            rep.context_drift.as_ref().is_some_and(|d| d.in_sync),
            "v0.1.0 context.lock wire drift detected: {:?}",
            rep.context_drift
        );
    }
}
