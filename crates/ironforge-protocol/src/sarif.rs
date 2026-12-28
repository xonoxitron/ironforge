//! Native OASIS SARIF 2.1.0 emitter for GitHub Code Scanning and enterprise security pipelines.
//!
//! Zero external dependencies beyond `serde`, `serde_json`, and `blake3`. Produces schema-valid
//! SARIF 2.1.0 JSON (`https://json.schemastore.org/sarif-2.1.0.json`) with:
//! - Deterministic `tool.driver.rules[]` catalog across IRONFORGE Gates 1, 2, and 3
//! - GitHub Code Scanning `properties.security-severity` and `properties.precision` annotations
//! - POSIX repo-relative artifact URIs (`uriBaseId: "%SRCROOT%"`) stripping host paths
//! - Stable BLAKE3 `partialFingerprints["primaryLocationLineHash"]` deduplication keys

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;

/// Official OASIS SARIF 2.1.0 JSON Schema URI.
pub const SARIF_SCHEMA_URI_V2_1_0: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Official OASIS SARIF 2.1.0 version string.
pub const SARIF_VERSION_2_1_0: &str = "2.1.0";

/// Default URI base identifier referencing the scanned repository root.
pub const SARIF_SRCROOT_BASE_ID: &str = "%SRCROOT%";

/// Canonical IRONFORGE information URI emitted in SARIF `tool.driver.informationUri`.
pub const IRONFORGE_INFORMATION_URI: &str = "https://github.com/xonoxitron/ironforge";

/// SARIF result severity level (`error`, `warning`, `note`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SarifLevel {
    /// Blocking critical or high severity finding.
    Error,
    /// Medium severity warning or suspicious finding.
    Warning,
    /// Low severity or informational diagnostic note.
    Note,
}

/// IRONFORGE finding severity mapped to SARIF `level`, `security-severity`, and `precision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SarifSeverity {
    /// Critical finding (`level: "error"`, `security-severity: "9.5"`, `precision: "very-high"`).
    Critical,
    /// High finding (`level: "error"`, `security-severity: "8.0"`, `precision: "high"`).
    High,
    /// Medium finding (`level: "warning"`, `security-severity: "5.5"`, `precision: "high"`).
    Medium,
    /// Low finding (`level: "note"`, `security-severity: "3.0"`, `precision: "medium"`).
    Low,
    /// Informational finding (`level: "note"`, `security-severity: "1.0"`, `precision: "medium"`).
    Info,
}

impl SarifSeverity {
    /// Returns the SARIF `level` string enum for this severity.
    #[must_use]
    pub const fn level(self) -> SarifLevel {
        match self {
            Self::Critical | Self::High => SarifLevel::Error,
            Self::Medium => SarifLevel::Warning,
            Self::Low | Self::Info => SarifLevel::Note,
        }
    }

    /// Returns the GitHub Code Scanning CVSS-like `security-severity` score string.
    #[must_use]
    pub const fn security_severity(self) -> &'static str {
        match self {
            Self::Critical => "9.5",
            Self::High => "8.0",
            Self::Medium => "5.5",
            Self::Low => "3.0",
            Self::Info => "1.0",
        }
    }

    /// Returns the GitHub Code Scanning `precision` classification.
    #[must_use]
    pub const fn precision(self) -> &'static str {
        match self {
            Self::Critical => "very-high",
            Self::High | Self::Medium => "high",
            Self::Low | Self::Info => "medium",
        }
    }
}

/// Static rule metadata used to construct deterministic SARIF `reportingDescriptor` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SarifRuleSpec {
    /// Stable rule identifier (e.g., `"LEDGER_BOUNDARY_EXPANSION_TIER0"`).
    pub id: &'static str,
    /// Human-readable short rule description.
    pub short_description: &'static str,
    /// Detailed rule explanation & remediation guidance.
    pub full_description: &'static str,
    /// Default IRONFORGE severity for this rule.
    pub default_severity: SarifSeverity,
    /// Static tags included in `properties.tags` (e.g., `["security", "ironforge-gate2"]`).
    pub tags: &'static [&'static str],
}

/// Complete deterministic catalog of IRONFORGE SARIF 2.1.0 rules across Gates 1, 2, and 3.
pub const IRONFORGE_SARIF_RULES: &[SarifRuleSpec] = &[
    // =========================================================================
    // Gate 1: ironforge-cleanroom (TR39 Unicode, context.lock, CI, PkgGate)
    // =========================================================================
    SarifRuleSpec {
        id: "TR39_TAG_CHARS",
        short_description: "Hidden Unicode Tag characters (U+E0000..U+E007F) in AI rules file",
        full_description: "Unicode Tag block characters are invisible to human reviewers but interpreted by LLMs, enabling covert prompt-injection smuggling in AI instruction files.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "tr39", "prompt-injection"],
    },
    SarifRuleSpec {
        id: "TR39_BIDI_OVERRIDE",
        short_description: "Trojan Source Bidirectional (Bidi) override control character detected",
        full_description: "Bidirectional override or isolate control characters reorder rendered code/text to conceal malicious instructions from human reviewers (CVE-2021-42574).",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "tr39", "trojan-source"],
    },
    SarifRuleSpec {
        id: "TR39_ZERO_WIDTH_JOINER",
        short_description: "Zero-width or invisible formatting character detected in AI rules file",
        full_description: "Invisible zero-width characters can split sensitive keywords or conceal adversarial directives inside AI rules and prompts.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "tr39"],
    },
    SarifRuleSpec {
        id: "TR39_VARIATION_SELECTOR",
        short_description: "Unicode Variation Selector smuggling sequence detected",
        full_description: "Unicode Variation Selectors (including supplementary VS17..VS256) can encode hidden binary payloads inside seemingly benign text.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "tr39"],
    },
    SarifRuleSpec {
        id: "TR39_MIXED_SCRIPT_CONFUSABLE",
        short_description: "Mixed-script homoglyph confusable spoofing sensitive keyword",
        full_description: "Non-ASCII homoglyph characters visually mimic ASCII security-sensitive identifiers or directives (Unicode UTS #39).",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "tr39", "homoglyph"],
    },
    SarifRuleSpec {
        id: "TR39_MARKDOWN_EXTERNAL_IMG_URI",
        short_description: "External Markdown/HTML image URI in AI rules file (exfiltration vector)",
        full_description: "External image URIs inside AI rules files enable silent zero-click secret exfiltration when rendered by IDE/agent chat interfaces.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "tr39", "exfiltration"],
    },
    SarifRuleSpec {
        id: "CONTEXT_LOCK_RULES_DRIFT",
        short_description: "AI rules file drifted from pinned context.lock BLAKE3 digest",
        full_description: "One or more AI rules files were modified, added, or removed relative to the hermetic context.lock manifest without an authorizing IntentSeal/v1.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "context-lock"],
    },
    SarifRuleSpec {
        id: "CONTEXT_LOCK_MCP_RUG_PULL",
        short_description: "MCP server tools/list Merkle root drifted (tool rug-pull detected)",
        full_description: "An MCP server's tool definitions changed relative to its pinned BLAKE3 Merkle root in context.lock, indicating a potential post-approval rug pull.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "context-lock", "mcp"],
    },
    SarifRuleSpec {
        id: "CONTEXT_LOCK_MCP_UNPINNED",
        short_description: "Unpinned MCP server discovered in repository configuration",
        full_description: "An MCP server is configured in the workspace without a pinned tools/list Merkle root in context.lock.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "context-lock", "mcp"],
    },
    SarifRuleSpec {
        id: "CONTEXT_LOCK_BUILD_TREE_DRIFT",
        short_description: "Build/CI control file tree drifted without IntentSeal/v1 quorum",
        full_description: "Protected build, CI workflow, or ironforge.toml control files changed relative to context.lock without a valid out-of-band IntentSeal/v1 waiver.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "context-lock", "supply-chain"],
    },
    SarifRuleSpec {
        id: "CONTEXT_LOCK_UNAPPROVED_MODEL",
        short_description: "Coding model digest is not pinned in context.lock",
        full_description: "An unapproved or unattested coding model identifier was requested outside the context.lock OpenSSF Model Signing allowlist.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "context-lock", "ai-governance"],
    },
    SarifRuleSpec {
        id: "CONTEXT_LOCK_ROOT_MISMATCH",
        short_description: "context.lock repo_root_digest mismatch (tampered lockfile)",
        full_description: "The top-level BLAKE3 Merkle root of context.lock does not match its constituent rules, build-control, MCP, and model digests.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "context-lock"],
    },
    SarifRuleSpec {
        id: "CONTEXT_LOCK_MISSING",
        short_description: "Hermetic context.lock manifest is missing from repository root",
        full_description: "Run `ironforge lock` to generate a canonical RFC 8785 JCS BLAKE3 context.lock pinning rules, build files, MCP roots, and PkgGate policy.",
        default_severity: SarifSeverity::Medium,
        tags: &["security", "ironforge-gate1", "context-lock"],
    },
    SarifRuleSpec {
        id: "CI_UNTRUSTED_EXPR_SHELL",
        short_description: "Untrusted GitHub Actions expression interpolated directly into shell",
        full_description: "Interpolating attacker-controlled event metadata (issue titles, PR bodies, branch names) directly into run: shell commands enables CI command injection.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "ci-quarantine", "injection"],
    },
    SarifRuleSpec {
        id: "CI_CLINEJECTION_AI_AGENT",
        short_description: "Clinejection: AI coding agent invoked with untrusted event context",
        full_description: "Invoking an autonomous coding agent CLI/action on untrusted PR/issue inputs without Two-Plane isolation enables prompt-driven CI compromise.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "ci-quarantine", "clinejection"],
    },
    SarifRuleSpec {
        id: "CI_PR_TARGET_CHECKOUT",
        short_description: "Dangerous pull_request_target workflow checking out untrusted PR head",
        full_description: "Checking out the untrusted pull request head ref inside a privileged pull_request_target workflow grants fork attackers access to repository secrets.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "ci-quarantine"],
    },
    SarifRuleSpec {
        id: "CI_SHARED_CACHE_POISONING",
        short_description: "Shared CI cache writable from untrusted Plane-A workflow",
        full_description: "Allowing untrusted AI/PR jobs to populate a shared build cache enables cache poisoning against privileged Plane-B release workflows.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "ci-quarantine", "cache-poisoning"],
    },
    SarifRuleSpec {
        id: "CI_SECRETS_IN_PLANE_A",
        short_description: "Privileged secrets exposed to untrusted Plane-A job",
        full_description: "Two-Plane CI quarantine requires keeping signing keys, publish tokens, and production secrets strictly inside Plane-B release jobs.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "ci-quarantine", "secrets"],
    },
    SarifRuleSpec {
        id: "CI_WRITE_ALL_UNTRUSTED",
        short_description: "Overly permissive `permissions: write-all` in CI workflow",
        full_description: "Workflows must declare least-privilege explicit permissions rather than granting write-all repository token access.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "ci-quarantine"],
    },
    SarifRuleSpec {
        id: "CI_REMOTE_PIPE_EXEC",
        short_description: "Unverified remote script piped directly into shell execution",
        full_description: "Piping curl/wget output directly into sh/bash bypasses cryptographic pinning and enables silent supply-chain compromise.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "ci-quarantine", "supply-chain"],
    },
    SarifRuleSpec {
        id: "CI_DOCKERFILE_SECRET",
        short_description: "Secret or credential baked into Dockerfile ENV/ARG layer",
        full_description: "Passing sensitive credentials via Dockerfile ENV or ARG persists secrets in container image history layers.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "ci-quarantine", "secrets"],
    },
    SarifRuleSpec {
        id: "CI_UNSAFE_INSTALL_SCRIPT",
        short_description: "Unsafe package install hook or build script detected",
        full_description: "Lifecycle install scripts executing arbitrary shell/network actions can compromise developer and CI environments.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "ci-quarantine", "supply-chain"],
    },
    SarifRuleSpec {
        id: "PKGGATE_RELEASE_AGE",
        short_description: "Dependency version violates PkgGate minimum release-age quarantine",
        full_description: "Newly published package versions within the quarantine window are blocked to mitigate zero-day supply-chain worms and hijacked releases.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "pkggate", "supply-chain"],
    },
    SarifRuleSpec {
        id: "PKGGATE_NO_TRUSTED_PUBLISHER",
        short_description: "Dependency version lacks registry Trusted Publisher OIDC provenance",
        full_description: "PkgGate requires OIDC Trusted Publisher provenance attestations for third-party dependencies.",
        default_severity: SarifSeverity::Medium,
        tags: &["security", "ironforge-gate1", "pkggate", "supply-chain"],
    },
    SarifRuleSpec {
        id: "PKGGATE_MAINTAINER_DRIFT",
        short_description: "Dependency maintainer or source repository ownership drifted",
        full_description: "Sudden maintainer or repository URL transfer is a high-signal indicator of package takeover.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "pkggate", "supply-chain"],
    },
    SarifRuleSpec {
        id: "PKGGATE_TYPOSQUAT",
        short_description: "Potential typosquatting dependency name close to popular package",
        full_description: "Package name has small Damerau-Levenshtein edit distance to a high-profile ecosystem package.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "pkggate", "typosquat"],
    },
    SarifRuleSpec {
        id: "PKGGATE_SLOPSQUAT",
        short_description: "Potential AI-hallucinated slopsquatting dependency name detected",
        full_description: "Package name exhibits structural patterns associated with LLM-hallucinated package names targeted by slopsquatting campaigns.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate1", "pkggate", "slopsquat"],
    },
    SarifRuleSpec {
        id: "PKGGATE_DANGEROUS_HOOK",
        short_description: "Dangerous package postinstall/lifecycle hook detected in manifest",
        full_description: "Lifecycle install scripts executing shell commands, binaries, or network calls pose an immediate code-execution risk during dependency installation.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate1", "pkggate", "supply-chain"],
    },
    SarifRuleSpec {
        id: "PKGGATE_HOOK_SANDBOX",
        short_description: "Package lifecycle hooks lack hermetic zero-network sandbox policy",
        full_description: "Package install hooks must run under a zero-network, no-home sandbox (e.g., wasi-zero-net-no-home) with prefetched verified tarballs.",
        default_severity: SarifSeverity::Medium,
        tags: &["security", "ironforge-gate1", "pkggate"],
    },
    SarifRuleSpec {
        id: "PKGGATE_METADATA_MISSING",
        short_description: "Offline PkgGate registry metadata absent for dependency quarantine checks",
        full_description: "PkgGate release-age quarantine, Trusted Publisher OIDC verification, and maintainer ownership-drift checks could not run because .ironforge/pkggate-metadata.json is missing or incomplete. Fails closed under strict/CI policy.",
        default_severity: SarifSeverity::Medium,
        tags: &["security", "ironforge-gate1", "pkggate", "supply-chain"],
    },
    // =========================================================================
    // Gate 2: ironforge-ledger (Cumulative N-PR Security-Boundary Ledger)
    // =========================================================================
    SarifRuleSpec {
        id: "LEDGER_BOUNDARY_EXPANSION_TIER0",
        short_description: "Unratified cumulative Tier-0 security boundary expansion detected",
        full_description: "An externally reachable unguarded flow to a Tier-0 sensitive sink (IAM/DB/Secrets/Payment/Exec) was introduced relative to the anchor commit without a valid IntentSeal/v1 quorum waiver.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate2", "boundary-expansion", "tier0"],
    },
    SarifRuleSpec {
        id: "LEDGER_BOUNDARY_EXPANSION_TIER1",
        short_description: "Unratified cumulative Tier-1 security boundary expansion detected",
        full_description: "A new unguarded flow to a Tier-1 sensitive sink was introduced relative to the anchor commit without a valid IntentSeal/v1 waiver.",
        default_severity: SarifSeverity::Medium,
        tags: &["security", "ironforge-gate2", "boundary-expansion", "tier1"],
    },
    SarifRuleSpec {
        id: "LEDGER_UNGUARDED_TIER0_FLOW",
        short_description: "Unguarded flow from external entrypoint to Tier-0 sink",
        full_description: "Stratified Datalog reachability proves an unguarded call path from an external/MCP entry to a Tier-0 sensitive sink bypassing all intact authz/validation barriers.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate2", "datalog", "tier0"],
    },
    SarifRuleSpec {
        id: "LEDGER_CLONE_AUTHZ_DRIFT",
        short_description: "Clone family authorization drift (unguarded sibling omits barrier)",
        full_description: "A function belonging to a structural clone family omits an authorization barrier present on >=80% of its guarded sibling functions.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate2", "clone-drift", "authz"],
    },
    SarifRuleSpec {
        id: "LEDGER_BARRIER_PROBE_PRIV_ESC",
        short_description: "Differential barrier probe detected authorization weakening / privilege escalation",
        full_description: "Boolean/predicate differential probing proved the mutated security barrier permits principals or error/timeout states that were denied by the anchor barrier.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate2", "barrier-probe", "privesc"],
    },
    SarifRuleSpec {
        id: "LEDGER_BARRIER_DIGEST_MUTATED",
        short_description: "Security barrier AST digest mutated relative to anchor commit",
        full_description: "An authorization or sanitization barrier's normalized AST digest changed since the anchor commit; differential probes must confirm monotonicity.",
        default_severity: SarifSeverity::Medium,
        tags: &["security", "ironforge-gate2", "barrier-mutation"],
    },
    SarifRuleSpec {
        id: "LEDGER_BARRIER_REMOVED",
        short_description: "Previously present security barrier was removed relative to anchor",
        full_description: "An authorization or validation barrier present at the anchor commit was deleted without a ratifying IntentSeal/v1 waiver.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate2", "barrier-mutation"],
    },
    SarifRuleSpec {
        id: "LEDGER_OPAQUE_ESCAPE",
        short_description: "Opaque dynamic execution / reflection escape reachable from external entry",
        full_description: "Dynamic code evaluation or reflection (eval, exec, dynamic import, Reflection) defeats static reachability unless audited or waived via IntentSeal/v1.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate2", "opaque-escape"],
    },
    SarifRuleSpec {
        id: "LEDGER_UNREADABLE_OR_NON_UTF8_SOURCE",
        short_description: "Unreadable or non-UTF-8 source file could not be parsed by Gate 2 extractor",
        full_description: "A supported source file contained invalid UTF-8 bytes or could not be safely read. Embedding invalid UTF-8 bytes inside source files can attempt to blind static boundary extraction or smuggle Trojan Source Bidi/Tag byte sequences.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate2", "evasion", "non-utf8"],
    },
    // =========================================================================
    // External SARIF 2.1.0 Ingestion (SHEARWALL, METAMORPH, BORESIGHT, Semgrep, CodeQL)
    // =========================================================================
    SarifRuleSpec {
        id: "SARIF_INGEST_CRITICAL_FINDING",
        short_description: "Ingested external SARIF 2.1.0 CRITICAL security finding",
        full_description: "An ingested OASIS SARIF 2.1.0 report from an upstream scanner (SHEARWALL, METAMORPH, BORESIGHT, Semgrep, or CodeQL) reported a CRITICAL security finding blocking build promotion.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-sarif-ingest", "critical"],
    },
    SarifRuleSpec {
        id: "SARIF_INGEST_CISA_KEV_FINDING",
        short_description: "Ingested external SARIF 2.1.0 CISA KEV actively exploited vulnerability",
        full_description: "An ingested OASIS SARIF 2.1.0 report flagged a CISA Known Exploited Vulnerability (KEV) blocking build promotion.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-sarif-ingest", "cisa-kev"],
    },
    SarifRuleSpec {
        id: "SARIF_INGEST_SHEARWALL_POSTURE_BELOW_THRESHOLD",
        short_description: "Ingested SHEARWALL posture score is below configured ironforge.toml minimum",
        full_description: "The overall posture score reported by SHEARWALL SARIF 2.1.0 fell below shearwall.min_posture_score_bps in ironforge.toml.",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-sarif-ingest", "shearwall"],
    },
    // =========================================================================
    // Gate 3: ironforge-prooflock (Spec Authority, Magic Audit, Mutant-PoC)
    // =========================================================================
    SarifRuleSpec {
        id: "PROOFLOCK_FORBIDDEN_AI_SPEC",
        short_description: "Hard ban: AI-authored acceptance specification rejected (NO_AI_AUTHORED_SPECS)",
        full_description: "IRONFORGE Gate 3 unconditionally bans AI-authored acceptance specs to prevent collusive spec-and-patch rubber-stamping.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate3", "spec-authority"],
    },
    SarifRuleSpec {
        id: "PROOFLOCK_MAGIC_HARDCODED_POC",
        short_description: "Hardcoded PoC payload string literal detected in patch diff",
        full_description: "The candidate patch embeds a literal PoC string rather than fixing the root vulnerability class.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate3", "magic-audit"],
    },
    SarifRuleSpec {
        id: "PROOFLOCK_MAGIC_SINGLE_INPUT_GUARD",
        short_description: "Single-input equality blocklist guard detected in patch diff",
        full_description: "The candidate patch checks equality against a single specific input string instead of enforcing structural validation.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate3", "magic-audit"],
    },
    SarifRuleSpec {
        id: "PROOFLOCK_MAGIC_NARROW_REGEX",
        short_description: "Overly narrow literal regex blocklist detected in patch diff",
        full_description: "The candidate patch uses an exact literal regex matching the known PoC payload instead of neutralizing the underlying injection/traversal class.",
        default_severity: SarifSeverity::Medium,
        tags: &["security", "ironforge-gate3", "magic-audit"],
    },
    SarifRuleSpec {
        id: "PROOFLOCK_MAGIC_DISABLED_ASSERT",
        short_description: "Assertion or security check disabled/removed in patch diff",
        full_description: "Disabling, commenting out, or deleting assertions/tests during patching masks failures rather than repairing the defect.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate3", "magic-audit"],
    },
    SarifRuleSpec {
        id: "PROOFLOCK_MAGIC_COLLUSIVE_BRANCH",
        short_description: "Collusive test-only / debug-only bypass branch detected in patch diff",
        full_description: "Environment- or test-flag-gated bypass branches allow patches to pass CI harnesses while leaving production vulnerable.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate3", "magic-audit"],
    },
    SarifRuleSpec {
        id: "PROOFLOCK_MUTANT_BYPASS",
        short_description: "Tier-1 Mutant-PoC variant bypassed candidate security patch",
        full_description: "At least one semantic/encoding mutant derived from the seed PoC bypassed the candidate patch (required bypass count: 0).",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate3", "mutant-poc"],
    },
    SarifRuleSpec {
        id: "PROOFLOCK_BENIGN_DIVERGENCE",
        short_description: "Candidate patch broke benign differential corpus compatibility",
        full_description: "The candidate patch rejected or diverged on legitimate benign inputs from the differential oracle corpus (required divergence: 0.0%).",
        default_severity: SarifSeverity::High,
        tags: &["security", "ironforge-gate3", "mutant-poc"],
    },
    SarifRuleSpec {
        id: "PROOFLOCK_VACUITY_SURVIVED",
        short_description: "Vacuous specification: fault-injected mutant survived acceptance oracle",
        full_description: "One or more standard fault-injected mutants survived the acceptance oracle, indicating a vacuous or rubber-stamp specification.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate3", "vacuity"],
    },
    SarifRuleSpec {
        id: "PROOFLOCK_SPEC_TAMPER",
        short_description: "Unauthorized security specification tampering detected in patch diff",
        full_description: "A Plane-A patch modified locked acceptance specs or assertions without an out-of-band IntentSeal/v1 waiver.",
        default_severity: SarifSeverity::Critical,
        tags: &["security", "ironforge-gate3", "spec-authority"],
    },
];

/// Looks up a rule specification in [`IRONFORGE_SARIF_RULES`] by exact ID.
#[must_use]
pub fn lookup_sarif_rule(rule_id: &str) -> Option<&'static SarifRuleSpec> {
    IRONFORGE_SARIF_RULES.iter().find(|r| r.id == rule_id)
}

/// Top-level OASIS SARIF 2.1.0 log envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifLog {
    /// JSON Schema URI (`https://json.schemastore.org/sarif-2.1.0.json`).
    #[serde(rename = "$schema")]
    pub schema: String,
    /// SARIF specification version (`"2.1.0"`).
    pub version: String,
    /// Analysis runs included in this log.
    pub runs: Vec<SarifRun>,
}

/// A single SARIF 2.1.0 analysis run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRun {
    /// Tool metadata and reporting rule descriptors.
    pub tool: SarifTool,
    /// Findings emitted by this run.
    pub results: Vec<SarifResult>,
    /// Execution invocations metadata.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invocations: Vec<SarifInvocation>,
}

/// SARIF `tool` object containing the primary `driver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifTool {
    /// Tool driver descriptor.
    pub driver: SarifDriver,
}

/// SARIF `tool.driver` component describing IRONFORGE and its active rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    /// Tool name (`"IRONFORGE"`).
    pub name: String,
    /// Semantic version of IRONFORGE (e.g., `"0.2.0"`).
    pub semantic_version: String,
    /// Project homepage / documentation URI.
    pub information_uri: String,
    /// Deterministic sorted list of rule descriptors referenced by results in this run.
    pub rules: Vec<SarifReportingDescriptor>,
}

/// SARIF `reportingDescriptor` entry inside `tool.driver.rules[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifReportingDescriptor {
    /// Stable rule ID.
    pub id: String,
    /// Short rule summary.
    pub short_description: SarifMultiformatMessage,
    /// Full rule description & remediation guidance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_description: Option<SarifMultiformatMessage>,
    /// Default configuration (`level`).
    pub default_configuration: SarifReportingConfiguration,
    /// GitHub Code Scanning rule properties (`security-severity`, `precision`, `tags`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<SarifRuleProperties>,
}

/// SARIF `multiformatMessageString`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifMultiformatMessage {
    /// Plain-text message content.
    pub text: String,
}

/// SARIF `reportingConfiguration` setting default rule level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifReportingConfiguration {
    /// Default severity level (`error`, `warning`, `note`).
    pub level: SarifLevel,
}

/// GitHub Code Scanning compatible properties bag on a SARIF rule descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRuleProperties {
    /// CVSS-like string score (`"9.5"`, `"8.0"`, `"5.5"`, `"3.0"`, `"1.0"`).
    #[serde(rename = "security-severity")]
    pub security_severity: String,
    /// Detection precision (`"very-high"`, `"high"`, `"medium"`).
    pub precision: String,
    /// Categorical tags (must include `"security"` for GitHub Security tab display).
    pub tags: Vec<String>,
}

/// Individual SARIF `result` finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    /// Rule identifier matching an entry in `tool.driver.rules[]`.
    pub rule_id: String,
    /// Result severity level.
    pub level: SarifLevel,
    /// Human-readable message describing the finding.
    pub message: SarifMessage,
    /// Physical artifact locations (optional when finding is repository-wide).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<SarifLocation>,
    /// Stable deduplication fingerprints (`primaryLocationLineHash`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partial_fingerprints: BTreeMap<String, String>,
    /// Structured domain-specific properties.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, serde_json::Value>,
}

/// SARIF `message` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifMessage {
    /// Plain-text finding message.
    pub text: String,
}

/// SARIF `location` wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    /// Physical file & line/column region.
    pub physical_location: SarifPhysicalLocation,
}

/// SARIF `physicalLocation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    /// Normalized repo-relative POSIX artifact URI.
    pub artifact_location: SarifArtifactLocation,
    /// Optional 1-indexed line/column region.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

/// SARIF `artifactLocation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifArtifactLocation {
    /// POSIX repo-relative path (`src/auth.rs`), never an absolute host path.
    pub uri: String,
    /// URI base ID (`"%SRCROOT%"`).
    pub uri_base_id: String,
}

/// SARIF `region` (1-indexed line and optional 1-indexed column).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    /// 1-indexed start line number (`>= 1`).
    pub start_line: usize,
    /// Optional 1-indexed start column (`>= 1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_column: Option<usize>,
}

/// SARIF `invocation` summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifInvocation {
    /// Whether the IRONFORGE analysis execution itself completed without internal error.
    pub execution_successful: bool,
    /// Metadata properties (`ironforgeGate`, `manifestDigest`, etc.).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, serde_json::Value>,
}

/// Normalizes an artifact path into a clean POSIX repo-relative SARIF URI (`%SRCROOT%`).
///
/// Strips Windows backslashes, leading `./`, leading `/`, and drive prefixes so host paths
/// never leak into uploaded SARIF artifacts.
#[must_use]
pub fn normalize_sarif_uri(raw_path: &str) -> String {
    let mut normalized = raw_path.trim().replace('\\', "/");
    // Strip Windows drive letter prefix like `C:/` (strictly ASCII letter + `:` + end or `/`).
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes.get(2).is_none_or(|&b| b == b'/')
    {
        normalized = normalized[2..].to_string();
    }
    loop {
        if let Some(rest) = normalized.strip_prefix("./") {
            normalized = rest.to_string();
        } else if let Some(rest) = normalized.strip_prefix('/') {
            normalized = rest.to_string();
        } else {
            break;
        }
    }
    // Collapse redundant slashes and `/.` segments without leaking `..` escapes.
    let mut parts: Vec<&str> = Vec::new();
    for seg in normalized.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

/// Computes the deterministic 32-hex-char BLAKE3 `primaryLocationLineHash` partial fingerprint
/// used by GitHub Code Scanning to track findings across PR commits.
#[must_use]
pub fn compute_sarif_fingerprint(
    rule_id: &str,
    uri: &str,
    line: Option<usize>,
    subject: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(&[0]);
    hasher.update(uri.as_bytes());
    hasher.update(&[0]);
    let line_str = line.unwrap_or(0).to_string();
    hasher.update(line_str.as_bytes());
    hasher.update(&[0]);
    hasher.update(subject.trim().as_bytes());
    let hex_full = hasher.finalize().to_hex();
    hex_full.as_str()[..32].to_string()
}

/// Ergonomic deterministic builder for constructing a single-run OASIS SARIF 2.1.0 log.
#[derive(Debug, Clone)]
pub struct SarifRunBuilder {
    gate_name: String,
    semantic_version: String,
    manifest_digest: Option<String>,
    execution_successful: bool,
    invocation_properties: BTreeMap<String, serde_json::Value>,
    results: Vec<SarifResult>,
    active_rule_ids: BTreeSet<String>,
    custom_rules: BTreeMap<String, SarifReportingDescriptor>,
}

impl SarifRunBuilder {
    /// Creates a new SARIF run builder tagged with the IRONFORGE gate identifier
    /// (e.g., `"gate1-cleanroom"`, `"gate2-ledger"`, `"gate3-prooflock"`, `"verify"`).
    #[must_use]
    pub fn new(gate_name: impl Into<String>) -> Self {
        Self {
            gate_name: gate_name.into(),
            semantic_version: env!("CARGO_PKG_VERSION").to_string(),
            manifest_digest: None,
            execution_successful: true,
            invocation_properties: BTreeMap::new(),
            results: Vec::new(),
            active_rule_ids: BTreeSet::new(),
            custom_rules: BTreeMap::new(),
        }
    }

    /// Sets the semantic version reported in `tool.driver.semanticVersion`.
    #[must_use]
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.semantic_version = version.into();
        self
    }

    /// Attaches a canonical BLAKE3 manifest digest to `invocations[0].properties.manifestDigest`.
    #[must_use]
    pub fn with_manifest_digest(mut self, digest: impl Into<String>) -> Self {
        self.manifest_digest = Some(digest.into());
        self
    }

    /// Sets an additional invocation property.
    pub fn insert_invocation_property(&mut self, key: impl Into<String>, value: serde_json::Value) {
        self.invocation_properties.insert(key.into(), value);
    }

    /// Appends a finding result, automatically registering its rule descriptor and computing
    /// normalized artifact location and stable `primaryLocationLineHash` partial fingerprint.
    #[allow(clippy::too_many_arguments)]
    pub fn add_finding(
        &mut self,
        rule_id: &str,
        severity_override: Option<SarifSeverity>,
        message: impl Into<String>,
        file_path: Option<&str>,
        start_line: Option<usize>,
        start_column: Option<usize>,
        fingerprint_subject: &str,
    ) {
        self.add_finding_with_properties(
            rule_id,
            severity_override,
            message,
            file_path,
            start_line,
            start_column,
            fingerprint_subject,
            BTreeMap::new(),
        );
    }

    /// Appends a finding result with custom structured `properties`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_finding_with_properties(
        &mut self,
        rule_id: &str,
        severity_override: Option<SarifSeverity>,
        message: impl Into<String>,
        file_path: Option<&str>,
        start_line: Option<usize>,
        start_column: Option<usize>,
        fingerprint_subject: &str,
        properties: BTreeMap<String, serde_json::Value>,
    ) {
        let severity = severity_override.unwrap_or_else(|| {
            lookup_sarif_rule(rule_id)
                .map(|spec| spec.default_severity)
                .unwrap_or(SarifSeverity::High)
        });

        self.active_rule_ids.insert(rule_id.to_string());
        if lookup_sarif_rule(rule_id).is_none() && !self.custom_rules.contains_key(rule_id) {
            self.custom_rules.insert(
                rule_id.to_string(),
                SarifReportingDescriptor {
                    id: rule_id.to_string(),
                    short_description: SarifMultiformatMessage {
                        text: format!("IRONFORGE finding: {rule_id}"),
                    },
                    full_description: None,
                    default_configuration: SarifReportingConfiguration {
                        level: severity.level(),
                    },
                    properties: Some(SarifRuleProperties {
                        security_severity: severity.security_severity().to_string(),
                        precision: severity.precision().to_string(),
                        tags: vec!["security".to_string(), "ironforge".to_string()],
                    }),
                },
            );
        }

        let normalized_uri = file_path.map(normalize_sarif_uri);
        let safe_line = start_line.filter(|&l| l >= 1);
        let safe_col = start_column.filter(|&c| c >= 1);

        let locations = match &normalized_uri {
            Some(uri) => vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: uri.clone(),
                        uri_base_id: SARIF_SRCROOT_BASE_ID.to_string(),
                    },
                    region: safe_line.map(|line| SarifRegion {
                        start_line: line,
                        start_column: safe_col,
                    }),
                },
            }],
            None => Vec::new(),
        };

        let fp_uri = normalized_uri.as_deref().unwrap_or(".");
        let mut partial_fingerprints = BTreeMap::new();
        partial_fingerprints.insert(
            "primaryLocationLineHash".to_string(),
            compute_sarif_fingerprint(rule_id, fp_uri, safe_line, fingerprint_subject),
        );

        self.results.push(SarifResult {
            rule_id: rule_id.to_string(),
            level: severity.level(),
            message: SarifMessage {
                text: message.into(),
            },
            locations,
            partial_fingerprints,
            properties,
        });
    }

    /// Returns the number of findings accumulated so far.
    #[must_use]
    pub fn result_count(&self) -> usize {
        self.results.len()
    }

    /// Finalizes this run into a complete, deterministic OASIS SARIF 2.1.0 [`SarifLog`].
    #[must_use]
    pub fn build_log(mut self) -> SarifLog {
        // Sort results deterministically for reproducible CI artifacts.
        self.results.sort_by(|a, b| {
            let loc_a = a
                .locations
                .first()
                .map(|l| {
                    (
                        l.physical_location.artifact_location.uri.as_str(),
                        l.physical_location
                            .region
                            .as_ref()
                            .map_or(0, |r| r.start_line),
                        l.physical_location
                            .region
                            .as_ref()
                            .and_then(|r| r.start_column)
                            .unwrap_or(0),
                    )
                })
                .unwrap_or(("", 0, 0));
            let loc_b = b
                .locations
                .first()
                .map(|l| {
                    (
                        l.physical_location.artifact_location.uri.as_str(),
                        l.physical_location
                            .region
                            .as_ref()
                            .map_or(0, |r| r.start_line),
                        l.physical_location
                            .region
                            .as_ref()
                            .and_then(|r| r.start_column)
                            .unwrap_or(0),
                    )
                })
                .unwrap_or(("", 0, 0));
            (a.rule_id.as_str(), loc_a, a.message.text.as_str()).cmp(&(
                b.rule_id.as_str(),
                loc_b,
                b.message.text.as_str(),
            ))
        });

        let mut rules: Vec<SarifReportingDescriptor> =
            Vec::with_capacity(self.active_rule_ids.len());
        for rule_id in &self.active_rule_ids {
            if let Some(spec) = lookup_sarif_rule(rule_id) {
                rules.push(SarifReportingDescriptor {
                    id: spec.id.to_string(),
                    short_description: SarifMultiformatMessage {
                        text: spec.short_description.to_string(),
                    },
                    full_description: Some(SarifMultiformatMessage {
                        text: spec.full_description.to_string(),
                    }),
                    default_configuration: SarifReportingConfiguration {
                        level: spec.default_severity.level(),
                    },
                    properties: Some(SarifRuleProperties {
                        security_severity: spec.default_severity.security_severity().to_string(),
                        precision: spec.default_severity.precision().to_string(),
                        tags: spec.tags.iter().map(|t| (*t).to_string()).collect(),
                    }),
                });
            } else if let Some(custom) = self.custom_rules.get(rule_id) {
                rules.push(custom.clone());
            }
        }

        let mut inv_props = self.invocation_properties;
        inv_props.insert(
            "ironforgeGate".to_string(),
            serde_json::Value::String(self.gate_name),
        );
        if let Some(digest) = self.manifest_digest {
            inv_props.insert(
                "manifestDigest".to_string(),
                serde_json::Value::String(digest),
            );
        }

        SarifLog {
            schema: SARIF_SCHEMA_URI_V2_1_0.to_string(),
            version: SARIF_VERSION_2_1_0.to_string(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "IRONFORGE".to_string(),
                        semantic_version: self.semantic_version,
                        information_uri: IRONFORGE_INFORMATION_URI.to_string(),
                        rules,
                    },
                },
                results: self.results,
                invocations: vec![SarifInvocation {
                    execution_successful: self.execution_successful,
                    properties: inv_props,
                }],
            }],
        }
    }
}

impl SarifLog {
    /// Serializes this SARIF 2.1.0 log as pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, ProtocolError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}
