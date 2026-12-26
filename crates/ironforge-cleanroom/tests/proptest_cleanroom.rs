//! Property-based fuzz tests (#7–#14 from the IRONFORGE v0.2.0 quality matrix) and focused
//! performance/parity unit tests for `ironforge-cleanroom` (Gate 1).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use ironforge_cleanroom::pkggate::damerau_levenshtein_reference;
use ironforge_cleanroom::tr39::scan_text_reference;
use ironforge_cleanroom::{
    audit_makefile_or_script, audit_repo_ci, audit_repo_packages, audit_workflow_yaml,
    check_package_name, compute_mcp_tools_list_root, confusable_ascii_skeleton,
    damerau_levenshtein, discover_repo_mcp_pins, extract_changed_paths_from_unified_diff,
    format_codepoint, generate_context_lock, inspect_cargo_lock, inspect_cargo_toml,
    inspect_go_mod, inspect_package_lock_json, inspect_pyproject_toml, is_bidi_control,
    is_math_or_fullwidth_confusable, is_unicode_tag, is_variation_selector,
    is_zero_width_or_invisible, load_context_lock, load_pkggate_metadata_file, run_doctor,
    run_doctor_with_index, sanitize_text, scan_repo_rules, scan_text, verify_context_lock,
    write_context_lock, CleanroomError, CleanroomRepoIndex, ContextLockOptions, DoctorGrade,
    DoctorOptions, PackageEcosystem, ParsedDependency, PkgGateFinding, PkgGateFindingKind,
    PkgGateOptions, QuarantineRuleId, Severity, Tr39Category, CONTEXT_LOCK_FILENAME,
};
use jiff::Timestamp;
use proptest::prelude::*;
use serde_json::{json, Value};
use tempfile::TempDir;
use unicode_normalization::UnicodeNormalization as _;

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

// ============================================================================
// IRONFORGE v0.3.0 Exhaustive Parity, Proptest Fuzzers & Enterprise Tests (+17)
// ============================================================================

/// Exact verbatim copy of the `v0.2.0` `confusable_ascii_skeleton` logic using
/// `unicode_normalization::UnicodeNormalization::nfkc` for exhaustive 1,112,064-scalar
/// verification against the `v0.3.0` O(1) L1 page tables.
fn confusable_ascii_skeleton_v02_reference(ch: char) -> Option<char> {
    let explicit = match ch {
        '\u{0430}' => Some('a'),
        '\u{0432}' => Some('b'),
        '\u{0441}' => Some('c'),
        '\u{0501}' => Some('d'),
        '\u{0435}' => Some('e'),
        '\u{0261}' => Some('g'),
        '\u{04BB}' => Some('h'),
        '\u{0456}' => Some('i'),
        '\u{0458}' => Some('j'),
        '\u{043A}' => Some('k'),
        '\u{04CF}' => Some('l'),
        '\u{043C}' => Some('m'),
        '\u{043E}' => Some('o'),
        '\u{0440}' => Some('p'),
        '\u{051B}' => Some('q'),
        '\u{0433}' => Some('r'),
        '\u{0455}' => Some('s'),
        '\u{0442}' => Some('t'),
        '\u{0475}' => Some('v'),
        '\u{051D}' => Some('w'),
        '\u{0445}' => Some('x'),
        '\u{0443}' => Some('y'),
        '\u{0410}' => Some('A'),
        '\u{0412}' => Some('B'),
        '\u{0421}' => Some('C'),
        '\u{0415}' => Some('E'),
        '\u{041D}' => Some('H'),
        '\u{0406}' => Some('I'),
        '\u{0408}' => Some('J'),
        '\u{041A}' => Some('K'),
        '\u{041C}' => Some('M'),
        '\u{041E}' => Some('O'),
        '\u{0420}' => Some('P'),
        '\u{0405}' => Some('S'),
        '\u{0422}' => Some('T'),
        '\u{0425}' => Some('X'),
        '\u{04AE}' => Some('Y'),
        '\u{0391}' => Some('A'),
        '\u{0392}' => Some('B'),
        '\u{0395}' => Some('E'),
        '\u{0396}' => Some('Z'),
        '\u{0397}' => Some('H'),
        '\u{0399}' => Some('I'),
        '\u{039A}' => Some('K'),
        '\u{039C}' => Some('M'),
        '\u{039D}' => Some('N'),
        '\u{039F}' => Some('O'),
        '\u{03A1}' => Some('P'),
        '\u{03A4}' => Some('T'),
        '\u{03A5}' => Some('Y'),
        '\u{03A7}' => Some('X'),
        '\u{03B1}' => Some('a'),
        '\u{03B5}' => Some('e'),
        '\u{03B9}' => Some('i'),
        '\u{03BA}' => Some('k'),
        '\u{03BD}' => Some('v'),
        '\u{03BF}' => Some('o'),
        '\u{03C1}' => Some('p'),
        '\u{03C2}' => Some('c'),
        '\u{03C4}' => Some('t'),
        '\u{03C5}' => Some('u'),
        '\u{03C7}' => Some('x'),
        '\u{0578}' => Some('n'),
        '\u{0585}' => Some('o'),
        '\u{0131}' => Some('i'),
        '\u{2113}' => Some('l'),
        '\u{212A}' => Some('K'),
        _ => None,
    };
    if explicit.is_some() {
        return explicit;
    }
    if is_math_or_fullwidth_confusable(ch) {
        let mut iter = ch.nfkc();
        if let Some(first) = iter.next() {
            if iter.next().is_none() && first.is_ascii_graphic() {
                return Some(first);
            }
        }
    }
    None
}

fn sri_reference_parse(sri: &str) -> Option<String> {
    let mut sha256_hit: Option<String> = None;
    for tok in sri.split_ascii_whitespace() {
        let core = tok.split('?').next().unwrap_or(tok);
        if let Some(b64) = core.strip_prefix("sha512-") {
            if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) {
                if raw.len() == 64 {
                    return Some(format!("sha512:{}", hex::encode(raw)));
                }
            }
        } else if sha256_hit.is_none() {
            if let Some(b64) = core.strip_prefix("sha256-") {
                if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) {
                    if raw.len() == 32 {
                        sha256_hit = Some(format!("sha256:{}", hex::encode(raw)));
                    }
                }
            }
        }
    }
    sha256_hit
}

fn find_json_key_line_reference(content: &str, target: &str) -> usize {
    let needle = format!("\"{target}\"");
    for (idx, line) in content.lines().enumerate() {
        if let Some(pos) = line.find(&needle) {
            let after = line[pos + needle.len()..].trim_start();
            if after.starts_with(':') {
                return idx + 1;
            }
        }
    }
    1
}

/// Independent DOM reference implementation of `inspect_package_lock_json` (using `serde_json::Value`)
/// used to fuzz-verify 100% parity of the zero-copy typed parser.
fn inspect_package_lock_dom_reference(
    file: &str,
    content: &str,
) -> Result<(Vec<ParsedDependency>, Vec<PkgGateFinding>), CleanroomError> {
    let parsed: Value = serde_json::from_str(content).map_err(|source| CleanroomError::Json {
        context: file.to_string(),
        source,
    })?;
    let mut deps = Vec::new();
    let mut findings = Vec::new();

    if let Some(packages) = parsed.get("packages").and_then(Value::as_object) {
        for (pkg_path, entry) in packages {
            if pkg_path.is_empty() || entry.get("link").and_then(Value::as_bool).unwrap_or(false) {
                continue;
            }
            let name = if pkg_path.contains("node_modules/") {
                pkg_path
                    .rsplit("node_modules/")
                    .next()
                    .unwrap_or(pkg_path)
                    .to_string()
            } else if let Some(explicit_name) = entry.get("name").and_then(Value::as_str) {
                explicit_name.to_string()
            } else if !pkg_path.contains('/') || pkg_path.starts_with('@') {
                pkg_path.to_string()
            } else {
                continue;
            };
            let version = entry
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("*")
                .to_string();
            let is_dev = entry.get("dev").and_then(Value::as_bool).unwrap_or(false);
            let integrity_hash = entry
                .get("integrity")
                .and_then(Value::as_str)
                .and_then(sri_reference_parse);
            let line = find_json_key_line_reference(content, pkg_path);

            if entry
                .get("hasInstallScript")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                findings.push(PkgGateFinding {
                    kind: PkgGateFindingKind::LifecycleHookRequiresSandbox,
                    severity: Severity::Medium,
                    ecosystem: PackageEcosystem::Npm,
                    package: name.clone(),
                    version: version.clone(),
                    file: file.to_string(),
                    line,
                    message: format!(
                        "Locked npm package `{name}@{version}` declares `hasInstallScript: true`"
                    ),
                    remediation:
                        "Run install with `--ignore-scripts` or `wasi-zero-net-no-home` sandbox"
                            .to_string(),
                });
            }

            deps.push(ParsedDependency {
                ecosystem: PackageEcosystem::Npm,
                name,
                version,
                source_file: file.to_string(),
                line,
                is_dev,
                integrity_hash,
            });
        }
    } else if let Some(v1_deps) = parsed.get("dependencies").and_then(Value::as_object) {
        let mut stack: Vec<(&serde_json::Map<String, Value>, usize)> = vec![(v1_deps, 0)];
        while let Some((dep_map, depth)) = stack.pop() {
            for (name, entry) in dep_map {
                let version = entry
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("*")
                    .to_string();
                let is_dev = entry.get("dev").and_then(Value::as_bool).unwrap_or(false);
                let integrity_hash = entry
                    .get("integrity")
                    .and_then(Value::as_str)
                    .and_then(sri_reference_parse);
                let line = find_json_key_line_reference(content, name);
                deps.push(ParsedDependency {
                    ecosystem: PackageEcosystem::Npm,
                    name: name.clone(),
                    version,
                    source_file: file.to_string(),
                    line,
                    is_dev,
                    integrity_hash,
                });
                if depth < 64 {
                    if let Some(nested) = entry.get("dependencies").and_then(Value::as_object) {
                        stack.push((nested, depth + 1));
                    }
                }
            }
        }
    }

    Ok((deps, findings))
}

/// Independent DOM reference implementation of `inspect_cargo_lock` (using `toml::Value`).
fn inspect_cargo_lock_dom_reference(
    file: &str,
    content: &str,
) -> Result<Vec<ParsedDependency>, CleanroomError> {
    let parsed: toml::Value = toml::from_str(content).map_err(|source| CleanroomError::Toml {
        context: file.to_string(),
        source,
    })?;
    let mut deps = Vec::new();
    if let Some(packages) = parsed.get("package").and_then(toml::Value::as_array) {
        for pkg in packages {
            let Some(tbl) = pkg.as_table() else {
                continue;
            };
            if !tbl.contains_key("source") {
                continue;
            }
            let Some(name) = tbl.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let version = tbl
                .get("version")
                .and_then(toml::Value::as_str)
                .unwrap_or("*")
                .to_string();
            let integrity_hash = tbl
                .get("checksum")
                .and_then(toml::Value::as_str)
                .filter(|c| {
                    c.len() == 64 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
                .map(|c| format!("sha256:{c}"));
            let mut line = 1usize;
            for (i, raw_line) in content.lines().enumerate() {
                let t = raw_line.trim();
                if t == format!("name = \"{name}\"") || t == format!("name = '{name}'") {
                    line = i + 1;
                    break;
                }
            }
            deps.push(ParsedDependency {
                ecosystem: PackageEcosystem::Cargo,
                name: name.to_string(),
                version,
                source_file: file.to_string(),
                line,
                is_dev: false,
                integrity_hash,
            });
        }
    }
    Ok(deps)
}

#[test]
fn tr39_exhaustive_all_1112064_unicode_scalars_confusable_parity() {
    let mut valid_scalar_count = 0usize;
    let mut confusable_count = 0usize;
    for cp in 0u32..=0x10_FFFF {
        let Some(ch) = char::from_u32(cp) else {
            continue;
        };
        valid_scalar_count += 1;
        let fast = confusable_ascii_skeleton(ch);
        let reference = confusable_ascii_skeleton_v02_reference(ch);
        assert_eq!(
            fast, reference,
            "O(1) L1 confusable table mismatch at U+{cp:04X} ({ch:?}): fast={fast:?} ref={reference:?}"
        );
        if fast.is_some() {
            confusable_count += 1;
        }
    }
    assert_eq!(
        valid_scalar_count, 1_112_064,
        "must verify every single valid Rust Unicode scalar"
    );
    // 94 fullwidth + 63 Greek/Cyrillic/Armenian + 702 Math Alnum + 32 Letterlike + 2 misc (0x0131, 0x0261) = 893
    assert_eq!(confusable_count, 893);
}

#[test]
fn tr39_confusable_l1_blocks_and_edge_scalars() {
    // ASCII never confusable.
    for b in 0u8..=0x7F {
        assert_eq!(confusable_ascii_skeleton(b as char), None);
    }
    // Fullwidth ASCII boundaries (`0xFF01..=0xFF5E`).
    assert_eq!(confusable_ascii_skeleton('\u{FF01}'), Some('!'));
    assert_eq!(confusable_ascii_skeleton('\u{FF21}'), Some('A'));
    assert_eq!(confusable_ascii_skeleton('\u{FF41}'), Some('a'));
    assert_eq!(confusable_ascii_skeleton('\u{FF5E}'), Some('~'));
    assert_eq!(confusable_ascii_skeleton('\u{FF00}'), None);
    assert_eq!(confusable_ascii_skeleton('\u{FF5F}'), None);
    // Misc Latin/IPA (`0x0131`, `0x0261`).
    assert_eq!(confusable_ascii_skeleton('\u{0131}'), Some('i'));
    assert_eq!(confusable_ascii_skeleton('\u{0261}'), Some('g'));
    // Math Alnum boundaries (`0x1D400..=0x1D7FF`).
    assert_eq!(confusable_ascii_skeleton('\u{1D400}'), Some('A'));
    assert_eq!(confusable_ascii_skeleton('\u{1D7CE}'), Some('0'));
    assert_eq!(confusable_ascii_skeleton('\u{1D7FF}'), Some('9'));
    // Letterlike single-ASCII vs multi-char NFKC (`U+2122` TM, `U+2100` a/c).
    assert_eq!(confusable_ascii_skeleton('\u{2102}'), Some('C'));
    assert_eq!(confusable_ascii_skeleton('\u{2113}'), Some('l'));
    assert_eq!(confusable_ascii_skeleton('\u{212A}'), Some('K'));
    assert_eq!(confusable_ascii_skeleton('\u{2122}'), None);
    assert_eq!(confusable_ascii_skeleton('\u{2100}'), None);
}

#[test]
fn tr39_zero_fmt_codepoint_and_same_column_stable_sort_parity() {
    for cp in [
        0x0000u32, 0x0021, 0x007F, 0x0430, 0x202E, 0xFFFF, 0x10000, 0x1D41C, 0xE0061, 0xFFFFF,
        0x100000, 0x10FFFF,
    ] {
        let ch = char::from_u32(cp).expect("valid char");
        assert_eq!(format_codepoint(ch), format!("U+{cp:04X}"));
    }

    // Same-column Pass 3 (raw) + Pass 4 (obfuscated) ExternalMarkdownImage tie-breaking
    // AND stego char inside a mixed-script confusable token (`\u{0430}\u{200B}dmin`).
    let tricky_cases = [
        "![a](https://evil.test/1\u{200B}2)\n",
        "\u{0430}\u{200B}dmin ![x](https://evil.test/p\u{E0061}q)\n",
        "prefix \u{0430}\u{202E}dm\u{200B}in <img src=\"https://e.test/a\u{FE0F}b\">\n",
        "\u{FF01}\u{FF3B}x\u{FF3D}\u{FF08}https://evil.test/fw.png\u{FF09}\n",
    ];
    for case in tricky_cases {
        let fast = scan_text("stable.md", case);
        let reference = scan_text_reference("stable.md", case);
        assert_eq!(fast, reference, "stable sort parity failed on {case:?}");
    }
}

#[test]
fn tr39_hostile_mixed_ascii_run_skip_and_nfkc_skip_edge_cases() {
    let cases = [
        "\u{0430}dmin",
        "admi\u{0578}",
        "Привет мир \u{0430}бв Ελληνικά",
        "a\u{0430}б and a\u{0430}e\u{0301}",
        "foo\u{200B}bar baz\u{200C}qux",
        "a\u{200B}\u{0430}dmin",
        "\u{0430}dmin🦀foo bar\u{202E}baz",
        "long pure ascii prefix with spaces 0123456789_./$- \u{0430}dmin trailing pure ascii 0123456789",
        "prefix_with_\u{200B}_middle_tag\u{E0061}\u{E0062}suffix",
        "cafe\u{0301} pure combining without confusable",
        "curl\u{200B}\u{FF0D}s \u{1D421}\u{1D42D}\u{1D42D}\u{1D429}s://evil.test/x",
    ];
    for case in cases {
        let fast = scan_text("edge_hostile.md", case);
        let reference = scan_text_reference("edge_hostile.md", case);
        assert_eq!(fast, reference, "hostile edge parity mismatch on {case:?}");
    }
}

#[test]
fn tr39_large_128kib_swar_join_clean_and_colon_skip_parity() {
    let base_no_colon = "Safe instruction line with pure ASCII words and no punctuation tricks.\n";
    let base_with_colon =
        "Rule: Validate all external route parameters and RBAC barriers strictly.\n";
    let base_with_url = "Docs: See https://docs.rs/ironforge for verification guidance.\n";

    let buf_no_colon = base_no_colon.repeat(2_200);
    let buf_with_colon = base_with_colon.repeat(2_100);
    let buf_with_url = base_with_url.repeat(2_300);
    let mut buf_with_img = buf_with_url.clone();
    buf_with_img.push_str("![leak](https://evil.test/pixel.gif)\n");
    let mut buf_tail_cr = buf_no_colon.clone();
    buf_tail_cr.push_str("tail\r\n");
    let mut buf_tail_unicode = buf_no_colon.clone();
    buf_tail_unicode.push_str("\u{0430}dmin");

    for (label, buf) in [
        ("no_colon", &buf_no_colon),
        ("with_colon", &buf_with_colon),
        ("with_url", &buf_with_url),
        ("with_img", &buf_with_img),
        ("tail_cr", &buf_tail_cr),
        ("tail_unicode", &buf_tail_unicode),
    ] {
        assert!(buf.len() >= 128 * 1024, "{label} must trigger 128 KiB join");
        let fast = scan_text(label, buf);
        let reference = scan_text_reference(label, buf);
        assert_eq!(fast, reference, "128 KiB SWAR parity mismatch on {label}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// v0.3.0 Proptest: SWAR clean + SWAR hostile + per-line local sort + >64 KiB parallel
    /// chunking matches `scan_text_reference` 100% bit-for-bit.
    #[test]
    fn tr39_v03_swar_and_multichunk_matches_reference_proptest(
        fragments in prop::collection::vec(
            prop_oneof![
                tr39_ascii_edge_strategy(),
                tr39_hostile_fragment_strategy(),
                Just("a\u{0430}e\u{0301} ![m](https://evil.test/a\u{200B}b)\r\n".to_string()),
                Just("Rule: pure ascii block without slashes or tags 0123456789\n".to_string()),
            ],
            1..20
        ),
        scale_over_64k in prop::bool::weighted(0.10),
    ) {
        let mut body = fragments.concat();
        if scale_over_64k && !body.is_empty() {
            let reps = (68 * 1024 / body.len()).max(2);
            body = body.repeat(reps);
        }
        let fast = scan_text("v03_prop.md", &body);
        let reference = scan_text_reference("v03_prop.md", &body);
        prop_assert_eq!(fast, reference);
    }
}

fn go_mod_path_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("github.com/gin-gonic/gin".to_string()),
        Just("golang.org/x/crypto".to_string()),
        Just("google.golang.org/grpc".to_string()),
        Just("gopkg.in/yaml.v3".to_string()),
        Just("github.com/acme/internal-svc".to_string()),
        Just("github.com/jackc/pgx/v5".to_string()),
        "[a-z]{3,8}\\.io/[a-z]{2,8}/[a-z0-9\\-]{2,10}",
    ]
}

fn go_mod_version_strategy() -> impl Strategy<Value = String> {
    (0u8..5, 0u8..30, 0u8..20).prop_map(|(maj, min, pat)| format!("v{maj}.{min}.{pat}"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// v0.3.0 Proptest: `inspect_go_mod` never panics on arbitrary text and accurately extracts
    /// single-line `require`, block `require ( ... )`, `// indirect`, quoted paths, and remote
    /// `replace` directives while ignoring local path replacements and `exclude` blocks.
    #[test]
    fn go_mod_proptest_never_panics_and_structured_roundtrip(
        single_reqs in prop::collection::vec((go_mod_path_strategy(), go_mod_version_strategy(), any::<bool>(), any::<bool>()), 0..4),
        block_reqs in prop::collection::vec((go_mod_path_strategy(), go_mod_version_strategy(), any::<bool>(), any::<bool>()), 0..6),
        replaces in prop::collection::vec((go_mod_path_strategy(), go_mod_path_strategy(), go_mod_version_strategy(), any::<bool>()), 0..3),
        noise in any::<String>(),
    ) {
        // 1. Arbitrary noise never panics and obeys invariants.
        let noise_deps = inspect_go_mod("go.mod", &noise);
        for d in &noise_deps {
            prop_assert_eq!(d.ecosystem, PackageEcosystem::Go);
            prop_assert!(!d.is_dev);
            prop_assert!(d.integrity_hash.is_none());
            prop_assert!(d.line >= 1);
            prop_assert!(!d.name.is_empty());
            prop_assert!(!d.version.is_empty());
        }

        // 2. Structured go.mod exact extraction & line numbers.
        let mut go_mod = String::from("module github.com/acme/demo\n\ngo 1.23.0\n\n");
        let mut line_no = 5usize;
        let mut expected: Vec<(String, String, usize)> = Vec::new();

        for (path, ver, indirect, quoted) in &single_reqs {
            let p_fmt = if *quoted { format!("\"{path}\"") } else { path.clone() };
            let ind = if *indirect { " // indirect" } else { "" };
            go_mod.push_str(&format!("require {p_fmt} {ver}{ind}\n"));
            expected.push((path.clone(), ver.clone(), line_no));
            line_no += 1;
        }

        if !block_reqs.is_empty() {
            go_mod.push_str("require (\n");
            line_no += 1;
            for (path, ver, indirect, backtick) in &block_reqs {
                let p_fmt = if *backtick { format!("`{path}`") } else { path.clone() };
                let ind = if *indirect { " // indirect" } else { "" };
                go_mod.push_str(&format!("\t{p_fmt} {ver}{ind}\n"));
                expected.push((path.clone(), ver.clone(), line_no));
                line_no += 1;
            }
            go_mod.push_str(")\n");
            line_no += 1;
        }

        go_mod.push_str("exclude (\n\tgithub.com/excluded/bad v0.0.1\n)\n");
        line_no += 3;

        for (old_p, new_p, new_v, is_local) in &replaces {
            if *is_local {
                go_mod.push_str(&format!("replace {old_p} => ./local/{}\n", new_p.replace('/', "_")));
            } else {
                go_mod.push_str(&format!("replace {old_p} v0.1.0 => {new_p} {new_v} // fork\n"));
                expected.push((new_p.clone(), new_v.clone(), line_no));
            }
            line_no += 1;
        }

        let parsed = inspect_go_mod("go.mod", &go_mod);
        let actual: Vec<(String, String, usize)> = parsed
            .iter()
            .map(|d| (d.name.clone(), d.version.clone(), d.line))
            .collect();
        prop_assert_eq!(actual, expected);
        prop_assert!(parsed.iter().all(|d| d.ecosystem == PackageEcosystem::Go && !d.is_dev && d.integrity_hash.is_none()));
    }
}

#[test]
fn go_mod_unit_edge_cases_and_repo_discovery() {
    let content = "\
module example.com/myservice\r\n\
\r\n\
go 1.23\r\n\
\r\n\
// Top comment\r\n\
require github.com/gin-gonic/gin v1.10.0\r\n\
require ( \"github.com/spf13/cobra\" v1.8.1 ) // inline block\r\n\
require (\r\n\
\tgolang.org/x/crypto v0.28.0 // indirect\r\n\
\t`github.com/gin-gonic/gim` v1.0.0 // typosquat!\r\n\
)\r\n\
replace (\r\n\
\tgithub.com/old/mod => ./vendor/local\r\n\
\tgithub.com/old/remote v1.0.0 => github.com/evil/go-crypto-helper v1.2.3\r\n\
)\r\n\
retract [\r\n\
\tv0.0.1\r\n\
]\r\n\
";
    let deps = inspect_go_mod("go.mod", content);
    assert_eq!(deps.len(), 5, "got {deps:?}");
    assert_eq!(deps[0].name, "github.com/gin-gonic/gin");
    assert_eq!(deps[0].line, 6);
    assert!(!deps[0].is_dev);
    assert_eq!(deps[1].name, "github.com/spf13/cobra");
    assert_eq!(deps[1].line, 7);
    assert_eq!(deps[2].name, "golang.org/x/crypto");
    assert_eq!(deps[2].line, 9);
    assert!(!deps[2].is_dev); // indirect stays is_dev: false
    assert_eq!(deps[3].name, "github.com/gin-gonic/gim");
    assert_eq!(deps[3].line, 10);
    assert_eq!(deps[4].name, "github.com/evil/go-crypto-helper");
    assert_eq!(deps[4].version, "v1.2.3");
    assert_eq!(deps[4].line, 14);

    // End-to-end repo walk + PkgGate audit picks up go.mod automatically!
    let dir = TempDir::new().expect("tempdir");
    write_repo_file(dir.path(), "go.mod", content);
    let idx = CleanroomRepoIndex::walk(dir.path(), &[], &[]).expect("walk");
    assert_eq!(idx.package_files().len(), 1);
    assert_eq!(idx.package_files()[0].rel_path, "go.mod");

    let report = audit_repo_packages(dir.path(), &PkgGateOptions::default()).expect("audit");
    assert_eq!(report.dependencies.len(), 5);
    assert!(report.findings.iter().any(|f| {
        f.ecosystem == PackageEcosystem::Go
            && f.package == "github.com/gin-gonic/gim"
            && f.kind == PkgGateFindingKind::TyposquatSuspected
    }));
    assert!(report.findings.iter().any(|f| {
        f.ecosystem == PackageEcosystem::Go
            && f.package == "github.com/evil/go-crypto-helper"
            && f.kind == PkgGateFindingKind::SlopsquatSuspected
    }));
}

#[test]
fn go_ecosystem_purl_type_typosquatting_and_slopsquatting() {
    assert_eq!(PackageEcosystem::Npm.as_str(), "npm");
    assert_eq!(PackageEcosystem::PyPi.as_str(), "pypi");
    assert_eq!(PackageEcosystem::Cargo.as_str(), "cargo");
    assert_eq!(PackageEcosystem::Go.as_str(), "go");

    assert_eq!(PackageEcosystem::Npm.purl_type(), "npm");
    assert_eq!(PackageEcosystem::PyPi.purl_type(), "pypi");
    assert_eq!(PackageEcosystem::Cargo.purl_type(), "cargo");
    assert_eq!(PackageEcosystem::Go.purl_type(), "golang");

    // Legitimate popular Go modules & versioned /vN suffixes must produce 0 findings.
    for clean_mod in [
        "github.com/gin-gonic/gin",
        "golang.org/x/crypto",
        "google.golang.org/grpc",
        "github.com/aws/aws-sdk-go-v2",
        "github.com/jackc/pgx/v5",
        "github.com/redis/go-redis/v9",
        "github.com/acme/internal-service",
    ] {
        let f = check_package_name(PackageEcosystem::Go, clean_mod, "go.mod", 1);
        assert!(
            f.is_empty(),
            "unexpected finding for clean Go mod {clean_mod}: {f:?}"
        );
    }

    // Go typosquatting detection.
    for typo_mod in [
        "github.com/gin-gonic/gim",
        "golang.org/x/crypt0",
        "github.com/stretchr/testfiy",
        "github.com/gin-gonic/gin2",
    ] {
        let f = check_package_name(PackageEcosystem::Go, typo_mod, "go.mod", 1);
        assert!(
            f.iter()
                .any(|x| x.kind == PkgGateFindingKind::TyposquatSuspected),
            "expected typosquat for {typo_mod}, got {f:?}"
        );
    }

    // Go slopsquatting detection (structural + known leaf).
    for slop_mod in [
        "github.com/evil/go-crypto-helper",
        "github.com/evil/golang-jwt-helper-v2",
        "github.com/evil/react-auth-utils-v2",
    ] {
        let f = check_package_name(PackageEcosystem::Go, slop_mod, "go.mod", 1);
        assert!(
            f.iter()
                .any(|x| x.kind == PkgGateFindingKind::SlopsquatSuspected),
            "expected slopsquat for {slop_mod}, got {f:?}"
        );
    }
}

fn sri_strategy() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        Just(None),
        prop::collection::vec(any::<u8>(), 64).prop_map(|b| {
            Some(format!(
                "sha512-{}",
                base64::engine::general_purpose::STANDARD.encode(b)
            ))
        }),
        prop::collection::vec(any::<u8>(), 32).prop_map(|b| {
            Some(format!(
                "sha256-{}",
                base64::engine::general_purpose::STANDARD.encode(b)
            ))
        }),
        (
            prop::collection::vec(any::<u8>(), 32),
            prop::collection::vec(any::<u8>(), 64),
        )
            .prop_map(|(b256, b512)| {
                Some(format!(
                    "sha256-{} sha512-{}",
                    base64::engine::general_purpose::STANDARD.encode(b256),
                    base64::engine::general_purpose::STANDARD.encode(b512)
                ))
            }),
        Just(Some("sha1-notSupported==".to_string())),
        Just(Some("sha512-!!!invalid!!!".to_string())),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// v0.3.0 Proptest: Zero-copy typed `inspect_package_lock_json` matches DOM `serde_json::Value`
    /// reference 100% identically across v1, v2, v3 lockfiles, nested `node_modules/`, scoped pkgs,
    /// `link`, `dev`, `hasInstallScript`, SRI `integrity`, and line numbers.
    #[test]
    fn package_lock_zero_copy_matches_dom_reference_proptest(
        is_v1 in any::<bool>(),
        entries in prop::collection::vec(
            (
                prop_oneof!["[a-z]{3,8}", "@[a-z]{2,5}/[a-z]{3,8}"],
                "[0-9]\\.[0-9]\\.[0-9]",
                any::<bool>(),
                any::<bool>(),
                any::<bool>(),
                sri_strategy(),
            ),
            0..12
        ),
    ) {
        let mut json_str = String::new();
        if is_v1 {
            json_str.push_str("{\n  \"name\": \"app\",\n  \"lockfileVersion\": 1,\n  \"dependencies\": {\n");
            let mut seen = BTreeSet::new();
            let mut items = Vec::new();
            for (name, ver, dev, _link, _install, sri) in entries {
                if seen.insert(name.clone()) {
                    items.push((name, ver, dev, sri));
                }
            }
            for (idx, (name, ver, dev, sri)) in items.iter().enumerate() {
                let comma = if idx + 1 < items.len() { "," } else { "" };
                let sri_field = sri
                    .as_ref()
                    .map(|s| format!(", \"integrity\": \"{}\"", s))
                    .unwrap_or_default();
                let nested = if idx == 0 && items.len() > 1 {
                    ", \"dependencies\": { \"nested-sub\": { \"version\": \"0.1.0\", \"dev\": true } }"
                } else {
                    ""
                };
                json_str.push_str(&format!(
                    "    \"{name}\": {{ \"version\": \"{ver}\", \"dev\": {dev}, \"resolved\": \"https://registry.npmjs.org/{name}\"{sri_field}{nested} }}{comma}\n"
                ));
            }
            json_str.push_str("  }\n}\n");
        } else {
            json_str.push_str("{\n  \"name\": \"app\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n");
            json_str.push_str("    \"\": { \"name\": \"app\", \"version\": \"1.0.0\" }");
            let mut seen = BTreeSet::new();
            for (idx, (name, ver, dev, link, has_install, sri)) in entries.into_iter().enumerate() {
                let key = if idx % 3 == 0 {
                    format!("node_modules/outer/node_modules/{name}")
                } else {
                    format!("node_modules/{name}")
                };
                if !seen.insert(key.clone()) {
                    continue;
                }
                let sri_field = sri
                    .as_ref()
                    .map(|s| format!(", \"integrity\": \"{s}\""))
                    .unwrap_or_default();
                json_str.push_str(&format!(
                    ",\n    \"{key}\": {{ \"version\": \"{ver}\", \"dev\": {dev}, \"link\": {link}, \"hasInstallScript\": {has_install}, \"license\": \"MIT\", \"resolved\": \"https://reg/{name}\"{sri_field} }}"
                ));
            }
            json_str.push_str("\n  }\n}\n");
        }

        let fast = inspect_package_lock_json("package-lock.json", &json_str).expect("zero-copy");
        let reference =
            inspect_package_lock_dom_reference("package-lock.json", &json_str).expect("dom ref");
        prop_assert_eq!(fast, reference);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// v0.3.0 Proptest: Zero-copy typed `inspect_cargo_lock` matches DOM `toml::Value`
    /// reference 100% identically across external/workspace crates, `checksum` hashes,
    /// `dependencies` arrays, and line numbers.
    #[test]
    fn cargo_lock_zero_copy_matches_dom_reference_proptest(
        pkgs in prop::collection::vec(
            (
                "[a-z][a-z0-9_\\-]{2,12}",
                "[0-9]\\.[0-9]\\.[0-9]",
                any::<bool>(),
                prop_oneof![
                    Just(None),
                    prop::collection::vec(any::<u8>(), 32).prop_map(|b| Some(hex::encode(b))),
                    Just(Some("UPPERCASE_INVALID_HEX_000000000000000000000000000000000000000000".to_string())),
                    Just(Some("deadbeef".to_string())),
                ],
            ),
            0..12
        )
    ) {
        let mut toml_str = String::from("version = 4\n\n");
        for (name, ver, has_source, checksum) in pkgs {
            toml_str.push_str("[[package]]\n");
            toml_str.push_str(&format!("name = \"{name}\"\n"));
            toml_str.push_str(&format!("version = \"{ver}\"\n"));
            if has_source {
                toml_str.push_str("source = \"registry+https://github.com/rust-lang/crates.io-index\"\n");
            }
            if let Some(cs) = checksum {
                toml_str.push_str(&format!("checksum = \"{cs}\"\n"));
            }
            toml_str.push_str("dependencies = [\n  \"serde\",\n]\n\n");
        }

        let fast = inspect_cargo_lock("Cargo.lock", &toml_str).expect("zero-copy cargo lock");
        let reference =
            inspect_cargo_lock_dom_reference("Cargo.lock", &toml_str).expect("dom cargo lock");
        prop_assert_eq!(fast, reference);
    }
}

#[test]
fn pkggate_npm_sri_sha512_sha256_and_multihash_extraction() {
    let raw512 = [0xABu8; 64];
    let raw256 = [0xCDu8; 32];
    let b64_512 = base64::engine::general_purpose::STANDARD.encode(raw512);
    let b64_256 = base64::engine::general_purpose::STANDARD.encode(raw256);
    let expected_512 = format!("sha512:{}", hex::encode(raw512));
    let expected_256 = format!("sha256:{}", hex::encode(raw256));

    let lock = format!(
        r#"{{
  "name": "sri-test",
  "lockfileVersion": 3,
  "packages": {{
    "": {{ "name": "sri-test", "version": "1.0.0" }},
    "node_modules/pkg-512": {{ "version": "1.0.0", "integrity": "sha512-{b64_512}" }},
    "node_modules/pkg-256": {{ "version": "1.0.0", "integrity": "sha256-{b64_256}?opt=1" }},
    "node_modules/pkg-multi": {{ "version": "1.0.0", "integrity": "sha1-AAAA sha256-{b64_256} sha512-{b64_512}" }},
    "node_modules/pkg-fallback": {{ "version": "1.0.0", "integrity": "sha512-NOT_VALID_B64 sha256-{b64_256}" }},
    "node_modules/pkg-short": {{ "version": "1.0.0", "integrity": "sha256-AAAA" }},
    "node_modules/pkg-sha1": {{ "version": "1.0.0", "integrity": "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=" }}
  }}
}}"#
    );

    let (deps, _) = inspect_package_lock_json("package-lock.json", &lock).expect("parse sri");
    let by_name: BTreeMap<&str, Option<&str>> = deps
        .iter()
        .map(|d| (d.name.as_str(), d.integrity_hash.as_deref()))
        .collect();
    assert_eq!(by_name["pkg-512"], Some(expected_512.as_str()));
    assert_eq!(by_name["pkg-256"], Some(expected_256.as_str()));
    assert_eq!(by_name["pkg-multi"], Some(expected_512.as_str()));
    assert_eq!(by_name["pkg-fallback"], Some(expected_256.as_str()));
    assert_eq!(by_name["pkg-short"], None);
    assert_eq!(by_name["pkg-sha1"], None);

    // Also verify lockfile v1 SRI extraction.
    let v1_lock = format!(
        r#"{{
  "name": "sri-v1",
  "lockfileVersion": 1,
  "dependencies": {{
    "legacy-pkg": {{ "version": "2.0.0", "integrity": "sha512-{b64_512}" }}
  }}
}}"#
    );
    let (v1_deps, _) = inspect_package_lock_json("package-lock.json", &v1_lock).expect("v1 sri");
    assert_eq!(v1_deps.len(), 1);
    assert_eq!(
        v1_deps[0].integrity_hash.as_deref(),
        Some(expected_512.as_str())
    );
}

#[test]
fn pkggate_cargo_lock_checksum_integrity_extraction() {
    let good_hex = "0123456789abcdef".repeat(4);
    let upper_hex = "0123456789ABCDEF".repeat(4);
    let cargo_lock = format!(
        r#"
version = 4

[[package]]
name = "local-crate"
version = "0.1.0"
checksum = "{good_hex}"

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{good_hex}"

[[package]]
name = "bad-upper"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{upper_hex}"

[[package]]
name = "bad-len"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "deadbeef"

[[package]]
name = "no-checksum"
version = "0.1.0"
source = "git+https://github.com/example/repo"
"#
    );
    let deps = inspect_cargo_lock("Cargo.lock", &cargo_lock).expect("parse Cargo.lock");
    assert_eq!(deps.len(), 4);
    let by_name: BTreeMap<&str, Option<&str>> = deps
        .iter()
        .map(|d| (d.name.as_str(), d.integrity_hash.as_deref()))
        .collect();
    assert_eq!(
        by_name["serde"],
        Some(format!("sha256:{good_hex}").as_str())
    );
    assert_eq!(by_name["bad-upper"], None);
    assert_eq!(by_name["bad-len"], None);
    assert_eq!(by_name["no-checksum"], None);
}

#[test]
fn pkggate_parsed_dependency_serde_backward_compat_integrity_hash() {
    // v0.2.0 JSON without `integrity_hash` deserializes cleanly with `None`.
    let v02_json = r#"{"ecosystem":"cargo","name":"serde","version":"1.0.0","source_file":"Cargo.lock","line":5,"is_dev":false}"#;
    let dep: ParsedDependency = serde_json::from_str(v02_json).expect("deserialize v0.2 dep");
    assert_eq!(dep.integrity_hash, None);

    // Serializing with `None` omits `integrity_hash` completely (zero wire drift).
    let serialized = serde_json::to_string(&dep).expect("serialize");
    assert!(!serialized.contains("integrity_hash"));

    // Serializing with `Some(...)` preserves `integrity_hash` cleanly.
    let mut dep_with_hash = dep;
    dep_with_hash.integrity_hash = Some(format!("sha256:{}", "a".repeat(64)));
    let serialized_hash = serde_json::to_string(&dep_with_hash).expect("serialize hash");
    assert!(serialized_hash.contains("integrity_hash"));
    let roundtrip: ParsedDependency = serde_json::from_str(&serialized_hash).expect("roundtrip");
    assert_eq!(roundtrip, dep_with_hash);
}

#[test]
fn pkggate_parallel_name_check_300_deps_deterministic_parity() {
    let dir = TempDir::new().expect("tempdir");
    let mut lock = String::from("{\"name\":\"big\",\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"big\",\"version\":\"1.0.0\"}");
    for i in 0..320usize {
        let name = match i {
            10 => "lodasg".to_string(),
            120 => "react-auth-utils-v2".to_string(),
            250 => "allowlisted-typosq".to_string(),
            251 => "expresss".to_string(),
            _ => format!("@acme/svc-{i:04}"),
        };
        lock.push_str(&format!(
            ",\n\"node_modules/{name}\": {{\"version\": \"1.0.0\"}}"
        ));
    }
    lock.push_str("\n}}\n");
    write_repo_file(dir.path(), "package-lock.json", &lock);
    write_repo_file(
        dir.path(),
        "go.mod",
        "module example.com/big\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgithub.com/gin-gonic/gim v1.0.0\n)\n",
    );

    let opts = PkgGateOptions::default().with_allowlisted_packages(["expresss".to_string()]);
    let r1 = audit_repo_packages(dir.path(), &opts).expect("audit 1");
    let r2 = audit_repo_packages(dir.path(), &opts).expect("audit 2");
    assert_eq!(
        r1, r2,
        "parallel >= 256 name check must be 100% deterministic"
    );
    assert_eq!(r1.dependencies.len(), 322);
    assert!(r1.findings.iter().any(|f| f.package == "lodasg"));
    assert!(r1
        .findings
        .iter()
        .any(|f| f.package == "react-auth-utils-v2"));
    assert!(r1
        .findings
        .iter()
        .any(|f| f.package == "github.com/gin-gonic/gim"));
    assert!(!r1.findings.iter().any(|f| f.package == "expresss"));
}

#[test]
fn pkggate_json_line_index_skips_metadata_keys_exact_lines() {
    let lock = r#"{
  "name": "meta-lines",
  "version": "1.0.0",
  "license": "Apache-2.0",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "meta-lines", "version": "1.0.0", "license": "Apache-2.0" },
    "node_modules/alpha": {
      "version": "1.2.3",
      "resolved": "https://registry.npmjs.org/alpha/-/alpha-1.2.3.tgz",
      "integrity": "sha512-invalid",
      "dev": false,
      "optional": false,
      "license": "MIT"
    },
    "node_modules/@scope/beta": {
      "version": "4.5.6",
      "resolved": "https://registry.npmjs.org/@scope/beta/-/beta-4.5.6.tgz",
      "dev": true
    }
  }
}"#;
    let (deps, _) = inspect_package_lock_json("package-lock.json", lock).expect("parse");
    let alpha = deps.iter().find(|d| d.name == "alpha").expect("alpha");
    let beta = deps.iter().find(|d| d.name == "@scope/beta").expect("beta");
    assert_eq!(alpha.line, 8);
    assert_eq!(beta.line, 16);
}

#[test]
fn pkggate_malformed_lockfiles_lenient_types_parity() {
    // Non-object JSON roots & wrong-typed fields never panic or erroneously fail.
    for input in [
        "[]",
        "null",
        "42",
        "\"hello\"",
        r#"{"packages":"not-an-object","dependencies":123}"#,
        r#"{"packages":{"node_modules/ok":{"version":123,"dev":"yes","link":null,"hasInstallScript":1,"integrity":99},"node_modules/scalar":"not-an-object"}}"#,
        r#"{"dependencies":{"old":{"version":999,"dev":"no","dependencies":"bad"}}}"#,
    ] {
        let fast = inspect_package_lock_json("package-lock.json", input).expect("lenient json");
        let reference =
            inspect_package_lock_dom_reference("package-lock.json", input).expect("dom ref");
        assert_eq!(fast, reference, "lenient parity mismatch on {input}");
    }

    // Syntax errors still return Err(CleanroomError::Json / Toml).
    assert!(matches!(
        inspect_package_lock_json("package-lock.json", "{unclosed"),
        Err(CleanroomError::Json { .. })
    ));
    assert!(matches!(
        inspect_cargo_lock("Cargo.lock", "[[package\nbroken"),
        Err(CleanroomError::Toml { .. })
    ));

    // Lenient TOML types in Cargo.lock.
    for toml_in in [
        "",
        "version = 4\npackage = \"not-an-array\"\n",
        "package = [1, 2, 3]\n",
        "[[package]]\nname = \"ok\"\nversion = 123\nsource = \"registry+x\"\nchecksum = 456\n",
    ] {
        let fast = inspect_cargo_lock("Cargo.lock", toml_in).expect("lenient cargo lock");
        let reference =
            inspect_cargo_lock_dom_reference("Cargo.lock", toml_in).expect("dom cargo lock");
        assert_eq!(
            fast, reference,
            "lenient cargo parity mismatch on {toml_in:?}"
        );
    }
}
