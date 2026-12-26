//! # `ironforge-cleanroom` (Gate 1)
//!
//! Hermetic Context & Two-Plane CI Cleanroom enforcing upstream integrity before
//! any AI-authored diff enters semantic boundary analysis or release signing.
//!
//! ## Modules
//! - [`tr39`] — TR39 Unicode sanitizer & confusable/steganography detector (`U+E0000..=U+E007F`
//!   Tags, Bidi Trojan Source overrides/isolates, zero-width invisibles, variation selectors,
//!   Cyrillic/Greek/Mathematical mixed-script homoglyphs, and external Markdown image URIs).
//! - [`context_lock`] — `context.lock` (`ironforge.context.lock/v1`) BLAKE3 Merkle pinner,
//!   MCP `tools/list` RFC 8785 JCS rug-pull detector, and `IntentSeal/v1` build/CI mutation gate.
//! - [`quarantine`] — Two-Plane CI Quarantine auditor catching *Clinejection* / *AIShellJack*,
//!   `pull_request_target` untrusted checkouts, shared build-cache poisoning, and Plane-A secret leaks.
//! - [`pkggate`] — Per-version 14-day release-age quarantine, maintainer ownership-drift alerts,
//!   Damerau-Levenshtein typosquatting & AI slopsquatting heuristics, and `postinstall` / `setup.py` /
//!   `build.rs` lifecycle-hook inspection (*s1ngularity/Nx* defense).
//! - [`repo_index`] — Unified single-walk [`CleanroomRepoIndex`] indexing rules, build-control,
//!   CI, package, and MCP files in one bounded traversal.
//! - [`doctor`] — Unified `run_doctor(repo_path, options)` entry point producing a structured
//!   [`DoctorReport`] ready for `ironforge doctor`.

#![forbid(unsafe_code)]

pub mod context_lock;
pub mod doctor;
pub mod error;
pub mod pkggate;
pub mod quarantine;
pub mod repo_index;
pub mod tr39;

pub use crate::context_lock::{
    compile_glob_set, compute_build_control_tree, compute_build_control_tree_with_index,
    compute_mcp_tools_list_root, discover_repo_mcp_pins, discover_repo_mcp_pins_with_index,
    extract_changed_paths_from_unified_diff, generate_context_lock, load_context_lock,
    verify_build_file_mutations, verify_context_lock, verify_context_lock_with_index,
    verify_mcp_server_manifest, write_context_lock, BuildMutationVerdict, ContextDrift,
    ContextDriftKind, ContextDriftReport, ContextLockOptions, GeneratedContextLock, McpDriftResult,
    McpServerManifestInput, RulesFileDigestRecord, CONTEXT_LOCK_FILENAME,
    EXTENDED_BUILD_CONTROL_GLOBS,
};
pub use crate::doctor::{
    run_doctor, run_doctor_with_index, DoctorFinding, DoctorGrade, DoctorModule, DoctorOptions,
    DoctorReport, SeveritySummary, DOCTOR_REPORT_SCHEMA_V1,
};
pub use crate::error::{CleanroomError, Severity};
pub use crate::pkggate::{
    audit_repo_packages, audit_repo_packages_with_index, check_package_name, damerau_levenshtein,
    evaluate_release_metadata, inspect_build_rs, inspect_cargo_lock, inspect_cargo_toml,
    inspect_go_mod, inspect_package_json, inspect_package_lock_json, inspect_pyproject_toml,
    inspect_requirements_txt, inspect_setup_py, load_pkggate_metadata_file, PackageEcosystem,
    PackageReleaseMetadata, ParsedDependency, PkgGateFinding, PkgGateFindingKind, PkgGateOptions,
    PkgGateReport, DEFAULT_PKGGATE_METADATA_PATH,
};
pub use crate::quarantine::{
    audit_dockerfile, audit_makefile_or_script, audit_repo_ci, audit_repo_ci_with_index,
    audit_workflow_yaml, QuarantineFinding, QuarantineReport, QuarantineRuleId,
};
pub use crate::repo_index::{CleanroomRepoIndex, IndexedFile};
pub use crate::tr39::{
    confusable_ascii_skeleton, format_codepoint, is_agent_rules_path, is_bidi_control,
    is_math_or_fullwidth_confusable, is_unicode_tag, is_variation_selector,
    is_zero_width_or_invisible, sanitize_text, scan_file, scan_repo_rules,
    scan_repo_rules_with_index, scan_text, Tr39Category, Tr39Finding, Tr39RepoReport,
    Tr39SanitizeResult,
};

/// Default minimum per-version dependency quarantine window in days (`PkgGate`).
pub const DEFAULT_PKGGATE_MIN_AGE_DAYS: u32 = ironforge_protocol::DEFAULT_PKGGATE_MIN_AGE_DAYS;

/// Gate 1 identifier.
pub const GATE_NAME: &str = "ironforge-cleanroom";

/// Returns the canonical `context.lock` schema version enforced by Gate 1.
#[must_use]
pub const fn context_lock_schema() -> &'static str {
    ironforge_protocol::CONTEXT_LOCK_SCHEMA_V1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_cleanroom_policy() {
        assert_eq!(DEFAULT_PKGGATE_MIN_AGE_DAYS, 14);
        assert_eq!(GATE_NAME, "ironforge-cleanroom");
        assert_eq!(context_lock_schema(), "ironforge.context.lock/v1");
    }

    #[test]
    fn severity_ordering_and_display() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
        assert_eq!(Severity::Critical.to_string(), "CRITICAL");
        assert_eq!(Severity::Info.to_string(), "INFO");
    }

    #[test]
    fn codepoint_formatting_and_confusable_skeletons() {
        assert_eq!(format_codepoint('\u{202E}'), "U+202E");
        assert_eq!(format_codepoint('\u{E0061}'), "U+E0061");
        assert_eq!(confusable_ascii_skeleton('\u{0430}'), Some('a'));
        assert_eq!(confusable_ascii_skeleton('\u{03BF}'), Some('o'));
        assert_eq!(confusable_ascii_skeleton('\u{1D41C}'), Some('c'));
        assert_eq!(confusable_ascii_skeleton('a'), None);
    }

    #[test]
    fn unified_diff_path_extractor_handles_add_modify_delete() {
        let diff = "\
--- /dev/null
+++ b/.github/workflows/new.yml
@@ -0,0 +1 @@
+name: new
--- a/Makefile
+++ b/Makefile
@@ -1 +1 @@
-a
+b
--- a/old/obsolete.rs
+++ /dev/null
@@ -1 +0,0 @@
-fn old() {}
";
        let paths = extract_changed_paths_from_unified_diff(diff);
        assert_eq!(
            paths,
            vec![".github/workflows/new.yml", "Makefile", "old/obsolete.rs"]
        );
    }

    #[test]
    fn discover_repo_mcp_pins_parses_dot_mcp_json() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        std::fs::write(
            dir.path().join(".mcp.json"),
            r#"{
  "mcpServers": {
    "github-ro": {
      "transport": "streamable-http+mtls",
      "spiffe_id": "spiffe://acme/mcp/github-ro",
      "tools": [
        {"name": "list_prs", "description": "Read PRs"}
      ]
    }
  }
}"#,
        )
        .expect("write .mcp.json");

        let pins = discover_repo_mcp_pins(dir.path()).expect("discover pins");
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].name, "mcp://github-ro");
        assert_eq!(pins[0].spiffe_id, "spiffe://acme/mcp/github-ro");
        assert!(pins[0].tools_list_merkle_root.starts_with("blake3:"));
    }
}
