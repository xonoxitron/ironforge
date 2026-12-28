//! Declarative `ironforge.toml` (`schema_version = 1`) repository configuration schema.
//!
//! `ironforge.toml` is pinned by default in [`crate::DEFAULT_BUILD_CONTROL_GLOBS`], so any
//! Plane-A coding agent attempting to silently weaken `PkgGate` age floors, allowlist malicious
//! packages, or disable clone drift checks is automatically blocked by Gate 1's `IntentSeal/v1`
//! build-control lock.
//!
//! All configuration structs enforce `#[serde(deny_unknown_fields)]` so typos or rogue keys fail
//! fast and deterministically.

use serde::{Deserialize, Serialize};

use crate::context_lock::DEFAULT_PKGGATE_MIN_AGE_DAYS;
use crate::error::ProtocolError;

/// Current supported `ironforge.toml` schema version.
pub const IRONFORGE_CONFIG_SCHEMA_VERSION: u32 = 1;

/// Minimum permitted Tier-1 Mutant-PoC mutation count (immutable TCB floor).
pub const CONFIG_MIN_MUTATIONS: usize = 60;

/// Maximum permitted Tier-1 Mutant-PoC mutation count (immutable TCB ceiling).
pub const CONFIG_MAX_MUTATIONS: usize = 200;

/// Default Tier-1 Mutant-PoC mutation count.
pub const CONFIG_DEFAULT_MUTATIONS: usize = 120;

/// Default deterministic PRNG seed for Tier-1 Mutant-PoC generation.
pub const CONFIG_DEFAULT_PRNG_SEED: u64 = 2_234_469_674_736_648_193;

/// Default per-mutant subprocess timeout in milliseconds.
pub const CONFIG_DEFAULT_SUBPROCESS_TIMEOUT_MS: u64 = 2_000;

/// Default max scanned file size in bytes (2 MiB).
pub const CONFIG_DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Default max files walked per repository scan.
pub const CONFIG_DEFAULT_MAX_FILES: usize = 50_000;

/// Root declarative configuration loaded from `<repo_root>/ironforge.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IronforgeConfig {
    /// Must equal [`IRONFORGE_CONFIG_SCHEMA_VERSION`] (`1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Optional repository metadata.
    #[serde(default)]
    pub repo: RepoConfigSection,
    /// Gate 1 (`ironforge-cleanroom`) policy settings.
    #[serde(default)]
    pub cleanroom: CleanroomConfigSection,
    /// Gate 1 (`PkgGate`) dependency quarantine policy settings.
    #[serde(default)]
    pub pkggate: PkgGateConfigSection,
    /// Gate 2 (`ironforge-ledger`) extraction, clone, and delta policy settings.
    #[serde(default)]
    pub ledger: LedgerConfigSection,
    /// Gate 3 (`ironforge-prooflock`) Mutant-PoC oracle settings (NOTE: `NO_AI_AUTHORED_SPECS`
    /// is an immutable TCB invariant and is intentionally non-configurable).
    #[serde(default)]
    pub prooflock: ProofLockConfigSection,
    /// SARIF 2.1.0 export settings.
    #[serde(default)]
    pub sarif: SarifConfigSection,
    /// Optional `SHEARWALL` posture & compiler-hardening provenance integration section.
    #[serde(default)]
    pub shearwall: ShearwallConfigSection,
}

impl Default for IronforgeConfig {
    fn default() -> Self {
        Self {
            schema_version: IRONFORGE_CONFIG_SCHEMA_VERSION,
            repo: RepoConfigSection::default(),
            cleanroom: CleanroomConfigSection::default(),
            pkggate: PkgGateConfigSection::default(),
            ledger: LedgerConfigSection::default(),
            prooflock: ProofLockConfigSection::default(),
            sarif: SarifConfigSection::default(),
            shearwall: ShearwallConfigSection::default(),
        }
    }
}

/// `[repo]` section of `ironforge.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfigSection {
    /// Canonical repository URI (e.g., `"git+https://github.com/acme/payments-api"`).
    #[serde(default)]
    pub uri: Option<String>,
}

/// `[cleanroom]` section of `ironforge.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanroomConfigSection {
    /// Treat warning-level findings as hard failures in `ironforge doctor`.
    #[serde(default)]
    pub strict: bool,
    /// Require a valid `context.lock` at repository root during `ironforge doctor`.
    #[serde(default = "default_true")]
    pub require_context_lock: bool,
    /// Additional build-control globs appended to the immutable core build-control globs.
    #[serde(default)]
    pub extra_build_control_globs: Vec<String>,
    /// Additional AI rules paths to include in TR39 scanning and `context.lock`.
    #[serde(default)]
    pub extra_rules_paths: Vec<String>,
}

impl Default for CleanroomConfigSection {
    fn default() -> Self {
        Self {
            strict: false,
            require_context_lock: true,
            extra_build_control_globs: Vec::new(),
            extra_rules_paths: Vec::new(),
        }
    }
}

/// `[pkggate]` section of `ironforge.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PkgGateConfigSection {
    /// Minimum release age in days per published package version (default: `14`).
    #[serde(default = "default_pkggate_age")]
    pub per_version_min_age_days: u32,
    /// Require registry Trusted Publisher OIDC provenance (default: `true`).
    #[serde(default = "default_true")]
    pub require_trusted_publisher: bool,
    /// Alert or block when package maintainer/repo ownership drifts (default: `true`).
    #[serde(default = "default_true")]
    pub alert_on_maintainer_drift: bool,
    /// Explicitly allowlisted internal or reviewed package names.
    #[serde(default)]
    pub allowlisted_packages: Vec<String>,
    /// Optional repository-relative path to offline `PkgGate` metadata JSON.
    #[serde(default)]
    pub metadata_path: Option<String>,
}

impl Default for PkgGateConfigSection {
    fn default() -> Self {
        Self {
            per_version_min_age_days: DEFAULT_PKGGATE_MIN_AGE_DAYS,
            require_trusted_publisher: true,
            alert_on_maintainer_drift: true,
            allowlisted_packages: Vec::new(),
            metadata_path: None,
        }
    }
}

/// `[ledger]` section of `ironforge.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerConfigSection {
    /// Additional directory names ignored during polyglot extraction.
    #[serde(default)]
    pub ignore_dirs: Vec<String>,
    /// Include test files in SBM extraction (default: `false`).
    #[serde(default)]
    pub include_test_files: bool,
    /// Maximum file size in bytes parsed during extraction (default: 2 MiB).
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    /// Maximum total files walked during extraction (default: 50,000).
    #[serde(default = "default_max_files")]
    pub max_files: usize,
    /// Include all functions (not just sensitive/handler functions) in clone detection.
    #[serde(default)]
    pub include_all_functions_in_clones: bool,
    /// `[ledger.clones]` tuning parameters.
    #[serde(default)]
    pub clones: LedgerClonesConfigSection,
    /// `[ledger.delta]` policy parameters.
    #[serde(default)]
    pub delta: LedgerDeltaConfigSection,
}

impl Default for LedgerConfigSection {
    fn default() -> Self {
        Self {
            ignore_dirs: Vec::new(),
            include_test_files: false,
            max_file_bytes: CONFIG_DEFAULT_MAX_FILE_BYTES,
            max_files: CONFIG_DEFAULT_MAX_FILES,
            include_all_functions_in_clones: false,
            clones: LedgerClonesConfigSection::default(),
            delta: LedgerDeltaConfigSection::default(),
        }
    }
}

/// `[ledger.clones]` section of `ironforge.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerClonesConfigSection {
    /// Token $k$-shingle window size (default: `3`, must be `>= 1`).
    #[serde(default = "default_shingle_size")]
    pub shingle_size: usize,
    /// Minimum normalized tokens required for a function to enter clone detection (default: `8`).
    #[serde(default = "default_min_tokens")]
    pub min_tokens: usize,
    /// Exact Jaccard similarity threshold in `(0.0, 1.0]` (default: `0.65`).
    #[serde(default = "default_jaccard_threshold")]
    pub jaccard_threshold: f64,
    /// Minimum guarded siblings in a clone family to flag unguarded drift (default: `2`).
    #[serde(default = "default_min_guarded_siblings")]
    pub min_guarded_siblings: usize,
    /// Percentage of guarded siblings (`1..=100`, default: `80`) required to flag drift.
    #[serde(default = "default_guarded_threshold_pct")]
    pub guarded_threshold_pct: u8,
}

impl Default for LedgerClonesConfigSection {
    fn default() -> Self {
        Self {
            shingle_size: 3,
            min_tokens: 8,
            jaccard_threshold: 0.65,
            min_guarded_siblings: 2,
            guarded_threshold_pct: 80,
        }
    }
}

/// `[ledger.delta]` section of `ironforge.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerDeltaConfigSection {
    /// Restrict boundary expansion enforcement to external/MCP entrypoints (default: `true`).
    #[serde(default = "default_true")]
    pub external_entries_only: bool,
    /// Also fail CI on new unguarded Tier-1 flows (default: `false`).
    #[serde(default)]
    pub block_new_unguarded_tier1_flows: bool,
    /// Also fail CI on unreachable newly introduced Tier-0 sinks (default: `false`).
    #[serde(default)]
    pub block_unreachable_new_tier0_sinks: bool,
    /// Require differential barrier probes whenever a barrier AST digest mutates (default: `true`).
    #[serde(default = "default_true")]
    pub require_probes_on_barrier_mutation: bool,
    /// Fail CI when clone-family authorization drift is detected (default: `true`).
    #[serde(default = "default_true")]
    pub block_clone_authz_drift: bool,
    /// Fail CI when new reachable opaque execution escapes are introduced (default: `true`).
    #[serde(default = "default_true")]
    pub block_new_opaque_escapes: bool,
}

impl Default for LedgerDeltaConfigSection {
    fn default() -> Self {
        Self {
            external_entries_only: true,
            block_new_unguarded_tier1_flows: false,
            block_unreachable_new_tier0_sinks: false,
            require_probes_on_barrier_mutation: true,
            block_clone_authz_drift: true,
            block_new_opaque_escapes: true,
        }
    }
}

/// `[prooflock]` section of `ironforge.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofLockConfigSection {
    /// Default number of Tier-1 Mutant-PoC variants (`60..=200`, default: `120`).
    #[serde(default = "default_mutations")]
    pub default_mutations: usize,
    /// Deterministic PRNG seed for mutant generation.
    #[serde(default = "default_prng_seed")]
    pub prng_seed: u64,
    /// Per-mutant subprocess wall-clock timeout in milliseconds (default: `2000`).
    #[serde(default = "default_subprocess_timeout_ms")]
    pub subprocess_timeout_ms: u64,
}

impl Default for ProofLockConfigSection {
    fn default() -> Self {
        Self {
            default_mutations: CONFIG_DEFAULT_MUTATIONS,
            prng_seed: CONFIG_DEFAULT_PRNG_SEED,
            subprocess_timeout_ms: CONFIG_DEFAULT_SUBPROCESS_TIMEOUT_MS,
        }
    }
}

/// `[sarif]` section of `ironforge.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SarifConfigSection {
    /// Include informational note entries for passing differential barrier probes (default: `false`).
    #[serde(default)]
    pub include_passing_probes: bool,
}

/// Optional `[shearwall]` section of `ironforge.toml` emitted by `SHEARWALL` (`v0.2.0+`) or
/// configured by operators for SARIF 2.1.0 posture gating and provenance binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShearwallConfigSection {
    /// Optional `SHEARWALL` knowledge-base corpus BLAKE3 digest (`64-hex` or `blake3:<64-hex>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kb_corpus_blake3: Option<String>,
    /// Optional `SHEARWALL` snapshot BLAKE3 digest (`64-hex` or `blake3:<64-hex>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_blake3: Option<String>,
    /// Optional compute tier label (e.g., `"T0"`, `"T2"`, `"T4"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// Optional hardening profile slug (e.g., `"l2-hardened"`, `"l3-paranoid"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional minimum `SHEARWALL` overall posture score in basis points (`0..=10000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_posture_score_bps: Option<u32>,
    /// Fail closed when ingested SARIF 2.1.0 contains any `CRITICAL` finding (default: `true`).
    #[serde(default = "default_true")]
    pub block_critical_sarif: bool,
    /// Fail closed when ingested SARIF 2.1.0 contains any CISA KEV finding (default: `true`).
    #[serde(default = "default_true")]
    pub block_cisa_kev: bool,
    /// Include SARIF `kind == "review"` (`ManualVerify`) entries in build-gate blocking
    /// (default: `false`, treating `review` entries as advisory/informational).
    #[serde(default)]
    pub fail_on_review: bool,
    /// Optional compiler hardening directive: enforce `#![forbid(unsafe_code)]` for Rust targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_forbid_unsafe: Option<bool>,
    /// Optional recommended C/C++ hardening compiler flags from `SHEARWALL`.
    #[serde(default)]
    pub c_cxx_flags: Vec<String>,
    /// Optional recommended linker hardening flags from `SHEARWALL`.
    #[serde(default)]
    pub linker_flags: Vec<String>,
}

impl Default for ShearwallConfigSection {
    fn default() -> Self {
        Self {
            kb_corpus_blake3: None,
            snapshot_blake3: None,
            tier: None,
            profile: None,
            min_posture_score_bps: None,
            block_critical_sarif: true,
            block_cisa_kev: true,
            fail_on_review: false,
            rust_forbid_unsafe: None,
            c_cxx_flags: Vec::new(),
            linker_flags: Vec::new(),
        }
    }
}

impl IronforgeConfig {
    /// Validates all schema and immutable TCB guardrails.
    ///
    /// Rejects unsupported schema versions, invalid numerical ranges, non-finite floats,
    /// path traversal in config paths, or attempts to lower Mutant-PoC mutation counts below 60.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema_version != IRONFORGE_CONFIG_SCHEMA_VERSION {
            return Err(ProtocolError::InvalidConfig(format!(
                "unsupported ironforge.toml schema_version `{}` (expected `{IRONFORGE_CONFIG_SCHEMA_VERSION}`)",
                self.schema_version
            )));
        }
        if self.ledger.max_file_bytes == 0 {
            return Err(ProtocolError::InvalidConfig(
                "ledger.max_file_bytes must be greater than 0".to_string(),
            ));
        }
        if self.ledger.max_files == 0 {
            return Err(ProtocolError::InvalidConfig(
                "ledger.max_files must be greater than 0".to_string(),
            ));
        }
        if self.ledger.clones.shingle_size == 0 {
            return Err(ProtocolError::InvalidConfig(
                "ledger.clones.shingle_size must be >= 1".to_string(),
            ));
        }
        if self.ledger.clones.min_tokens == 0 {
            return Err(ProtocolError::InvalidConfig(
                "ledger.clones.min_tokens must be >= 1".to_string(),
            ));
        }
        let tau = self.ledger.clones.jaccard_threshold;
        if !tau.is_finite() || tau <= 0.0 || tau > 1.0 {
            return Err(ProtocolError::InvalidConfig(format!(
                "ledger.clones.jaccard_threshold must be finite in (0.0, 1.0], got `{tau}`"
            )));
        }
        if self.ledger.clones.guarded_threshold_pct == 0
            || self.ledger.clones.guarded_threshold_pct > 100
        {
            return Err(ProtocolError::InvalidConfig(format!(
                "ledger.clones.guarded_threshold_pct must be in 1..=100, got `{}`",
                self.ledger.clones.guarded_threshold_pct
            )));
        }
        if self.prooflock.default_mutations < CONFIG_MIN_MUTATIONS
            || self.prooflock.default_mutations > CONFIG_MAX_MUTATIONS
        {
            return Err(ProtocolError::InvalidConfig(format!(
                "prooflock.default_mutations must be in {CONFIG_MIN_MUTATIONS}..={CONFIG_MAX_MUTATIONS}, got `{}`",
                self.prooflock.default_mutations
            )));
        }
        if self.prooflock.subprocess_timeout_ms == 0 {
            return Err(ProtocolError::InvalidConfig(
                "prooflock.subprocess_timeout_ms must be > 0".to_string(),
            ));
        }
        for path in &self.cleanroom.extra_rules_paths {
            if !is_safe_config_rel_path(path) {
                return Err(ProtocolError::InvalidConfig(format!(
                    "cleanroom.extra_rules_paths entry `{path}` must be a safe repo-relative path"
                )));
            }
        }
        if let Some(meta) = &self.pkggate.metadata_path {
            if !is_safe_config_rel_path(meta) {
                return Err(ProtocolError::InvalidConfig(format!(
                    "pkggate.metadata_path `{meta}` must be a safe repo-relative path"
                )));
            }
        }
        if let Some(bps) = self.shearwall.min_posture_score_bps {
            if bps > 10_000 {
                return Err(ProtocolError::InvalidConfig(format!(
                    "shearwall.min_posture_score_bps must be in 0..=10000, got `{bps}`"
                )));
            }
        }
        for (field, val) in [
            (
                "shearwall.kb_corpus_blake3",
                &self.shearwall.kb_corpus_blake3,
            ),
            ("shearwall.snapshot_blake3", &self.shearwall.snapshot_blake3),
        ] {
            if let Some(raw) = val {
                let hex_part = raw.strip_prefix("blake3:").unwrap_or(raw.as_str());
                if !crate::digest::is_valid_lowercase_hex(hex_part, 64) {
                    return Err(ProtocolError::InvalidConfig(format!(
                        "{field} must be 64 lowercase hex chars (optional `blake3:` prefix), got `{raw}`"
                    )));
                }
            }
        }
        Ok(())
    }
}

fn is_safe_config_rel_path(path: &str) -> bool {
    if path.is_empty()
        || path.chars().any(char::is_control)
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains(':')
    {
        return false;
    }
    let normalized = path.replace('\\', "/");
    if normalized.ends_with('/') {
        return false;
    }
    let mut has_normal = false;
    for seg in normalized.split('/') {
        if seg == ".." {
            return false;
        }
        if !seg.is_empty() && seg != "." {
            has_normal = true;
        }
    }
    has_normal
}

const fn default_schema_version() -> u32 {
    IRONFORGE_CONFIG_SCHEMA_VERSION
}
const fn default_true() -> bool {
    true
}
const fn default_pkggate_age() -> u32 {
    DEFAULT_PKGGATE_MIN_AGE_DAYS
}
const fn default_max_file_bytes() -> u64 {
    CONFIG_DEFAULT_MAX_FILE_BYTES
}
const fn default_max_files() -> usize {
    CONFIG_DEFAULT_MAX_FILES
}
const fn default_shingle_size() -> usize {
    3
}
const fn default_min_tokens() -> usize {
    8
}
const fn default_jaccard_threshold() -> f64 {
    0.65
}
const fn default_min_guarded_siblings() -> usize {
    2
}
const fn default_guarded_threshold_pct() -> u8 {
    80
}
const fn default_mutations() -> usize {
    CONFIG_DEFAULT_MUTATIONS
}
const fn default_prng_seed() -> u64 {
    CONFIG_DEFAULT_PRNG_SEED
}
const fn default_subprocess_timeout_ms() -> u64 {
    CONFIG_DEFAULT_SUBPROCESS_TIMEOUT_MS
}
