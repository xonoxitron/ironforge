//! Canonical `context.lock` (`ironforge.context.lock/v1`) schema for IRONFORGE Gate 1.
//!
//! Committed at the repository root in RFC 8785 JCS canonical form to pin sanitized AI rules
//! files, locked build/CI control files, MCP `tools/list` Merkle roots, allowed coding models,
//! and per-version `PkgGate` quarantine policies.

use std::collections::{BTreeMap, BTreeSet};

use intentseal_verify::canonicalize_jcs;
use serde::{Deserialize, Serialize};

use crate::digest::{blake3_digest, is_valid_prefixed_digest, BLAKE3_PREFIX};
use crate::error::ProtocolError;

/// Canonical schema identifier for `context.lock`.
pub const CONTEXT_LOCK_SCHEMA_V1: &str = "ironforge.context.lock/v1";

/// Canonical policy string requiring out-of-band `IntentSeal/v1` on build/CI file mutations.
pub const DEFAULT_BUILD_CONTROL_POLICY: &str = "INTENTSEAL_REQUIRED_ON_MUTATION";

/// Default policy for external Markdown image URIs inside AI rules files.
pub const DEFAULT_MARKDOWN_IMG_POLICY: &str = "DENY";

/// Default zero-network WASI postinstall sandbox identifier.
pub const DEFAULT_POSTINSTALL_SANDBOX: &str = "wasi-zero-net-no-home";

/// Default prefetch dependency lock manifest filename.
pub const DEFAULT_PREFETCH_MANIFEST: &str = "ironforge.prefetch.lock";

/// Default minimum per-version dependency quarantine window in days (`PkgGate`).
pub const DEFAULT_PKGGATE_MIN_AGE_DAYS: u32 = 14;

/// Default build-control globs protected by `IntentSeal/v1` quorum lock.
pub const DEFAULT_BUILD_CONTROL_GLOBS: &[&str] = &[
    "Makefile",
    "**/build.rs",
    "package.json",
    "pyproject.toml",
    "Dockerfile*",
    ".github/workflows/**",
    "ironforge.toml",
    "specs/security/**",
];

/// Default Unicode TR39 hostile codepoint classes stripped/rejected from AI rules files.
pub const DEFAULT_REJECTED_CODEPOINT_CLASSES: &[&str] =
    &["BIDI_OVERRIDE", "TAG_CHARS", "ZERO_WIDTH_JOINER"];

/// Canonical `ironforge.context.lock/v1` document committed to repository root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextLockV1 {
    /// Must equal [`CONTEXT_LOCK_SCHEMA_V1`] (`"ironforge.context.lock/v1"`).
    pub schema: String,
    /// `"blake3:<64-hex>"` Merkle root covering pinned context artifacts.
    pub repo_root_digest: String,
    /// Pinned AI instruction/rules files after Unicode TR39 sanitization.
    #[serde(default)]
    pub rules_files: Vec<RulesFileLock>,
    /// Build, CI, and security-spec globs locked behind `IntentSeal/v1`.
    pub build_control_files: BuildControlFilesLock,
    /// Pinned MCP servers with `tools/list` BLAKE3 Merkle roots.
    #[serde(default)]
    pub mcp_servers: Vec<McpServerPin>,
    /// Approved coding model digests (OpenSSF Model Signing / Rekor bundles).
    #[serde(default)]
    pub coding_models: Vec<CodingModelPin>,
    /// Per-version dependency quarantine and postinstall jail policy (`PkgGate`).
    pub pkggate_policy: PkgGatePolicy,
}

/// Pinned AI rules/prompt file entry (`.cursorrules`, `CLAUDE.md`, `AGENTS.md`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesFileLock {
    /// Repository-relative path to the rules file.
    pub path: String,
    /// Whether TR39 hostile Unicode normalization/stripping was applied.
    pub tr39_stripped: bool,
    /// Hostile Unicode codepoint classes rejected by the sanitizer.
    #[serde(default)]
    pub stripped_codepoints_rejected: Vec<String>,
    /// External Markdown image URI policy (canonical: `"DENY"`).
    pub markdown_external_img_uris: String,
    /// `"blake3:<64-hex>"` digest of the sanitized rules file bytes.
    pub digest: String,
}

/// Build-control and security-spec file lock protecting Plane A → Plane B boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildControlFilesLock {
    /// Enforcement policy (canonical: `"INTENTSEAL_REQUIRED_ON_MUTATION"`).
    pub policy: String,
    /// Glob patterns matching protected build/CI/spec files.
    pub globs: Vec<String>,
    /// `"blake3:<64-hex>"` Merkle tree digest of all matching files.
    pub tree_digest: String,
}

/// Pinned Model Context Protocol (MCP) server configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerPin {
    /// Logical MCP URI (e.g., `"mcp://github-readonly"`).
    pub name: String,
    /// Transport protocol (e.g., `"streamable-http+mtls"`).
    pub transport: String,
    /// Expected SPIFFE workload identity of the MCP server.
    pub spiffe_id: String,
    /// `"blake3:<64-hex>"` Merkle root of the server's pinned `tools/list` schema.
    pub tools_list_merkle_root: String,
    /// Default integrity taint assigned to outputs from this server (e.g., `"I_UNTRUSTED"`).
    pub allowed_data_taint: String,
}

/// Pinned coding model digest and OpenSSF Model Signing attestation reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodingModelPin {
    /// Model provider or local OCI registry class (e.g., `"anthropic"`, `"local-oci"`).
    pub provider: String,
    /// Content-addressed model identifier (e.g., `"anthropic:claude-opus-5.5@sha256:..."`).
    pub model_id: String,
    /// Transparency log or OpenSSF Model Signing bundle URI (e.g., `"rekor://logIndex/..."`).
    pub openssf_oms_bundle: String,
}

/// Per-version dependency quarantine and postinstall sandbox policy (`PkgGate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgGatePolicy {
    /// Minimum age in days required for each published package *version* (default: `14`).
    pub per_version_min_age_days: u32,
    /// Require registry trusted-publisher OIDC provenance.
    pub require_trusted_publisher: bool,
    /// Alert or block when package maintainer / source-repository ownership drifts.
    pub alert_on_maintainer_drift: bool,
    /// Sandbox profile for package install hooks (default: `"wasi-zero-net-no-home"`).
    pub postinstall_sandbox: String,
    /// Lockfile listing pre-fetched, verified dependency tarballs.
    pub prefetch_manifest: String,
}

impl Default for PkgGatePolicy {
    fn default() -> Self {
        Self {
            per_version_min_age_days: DEFAULT_PKGGATE_MIN_AGE_DAYS,
            require_trusted_publisher: true,
            alert_on_maintainer_drift: true,
            postinstall_sandbox: DEFAULT_POSTINSTALL_SANDBOX.to_string(),
            prefetch_manifest: DEFAULT_PREFETCH_MANIFEST.to_string(),
        }
    }
}

impl ContextLockV1 {
    /// Serializes this `context.lock` document into canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }

    /// Computes `"blake3:<64-hex>"` over the canonical RFC 8785 JCS bytes of this document.
    pub fn compute_digest(&self) -> Result<String, ProtocolError> {
        let jcs = self.to_canonical_jcs()?;
        Ok(blake3_digest(jcs.as_bytes()))
    }

    /// Extracts a deterministic `BTreeMap<mcp_name, tools_list_merkle_root>` suitable for
    /// [`crate::CaplockHandoff::pinned_mcp_manifests`].
    #[must_use]
    pub fn pinned_mcp_manifests_map(&self) -> BTreeMap<String, String> {
        self.mcp_servers
            .iter()
            .map(|srv| (srv.name.clone(), srv.tools_list_merkle_root.clone()))
            .collect()
    }

    /// Validates schema version, BLAKE3 digest formats, and required cleanroom invariants.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema != CONTEXT_LOCK_SCHEMA_V1 {
            return Err(ProtocolError::InvalidSchema {
                expected: CONTEXT_LOCK_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        if !is_valid_prefixed_digest(&self.repo_root_digest, BLAKE3_PREFIX) {
            return Err(ProtocolError::InvalidDigestFormat {
                field: "repo_root_digest",
                value: self.repo_root_digest.clone(),
            });
        }
        if !is_valid_prefixed_digest(&self.build_control_files.tree_digest, BLAKE3_PREFIX) {
            return Err(ProtocolError::InvalidDigestFormat {
                field: "build_control_files.tree_digest",
                value: self.build_control_files.tree_digest.clone(),
            });
        }
        if self.build_control_files.globs.is_empty() {
            return Err(ProtocolError::InvalidContextLock(
                "build_control_files.globs must not be empty",
            ));
        }
        let mut seen_rule_paths: BTreeSet<&str> = BTreeSet::new();
        for rule in &self.rules_files {
            if !is_safe_repo_relative_path(&rule.path) {
                return Err(ProtocolError::InvalidContextLock(
                    "rules_files entry path must be a safe repository-relative path without `..` or absolute prefix",
                ));
            }
            if !seen_rule_paths.insert(rule.path.as_str()) {
                return Err(ProtocolError::InvalidContextLock(
                    "rules_files contains duplicate path entry",
                ));
            }
            if !is_valid_prefixed_digest(&rule.digest, BLAKE3_PREFIX) {
                return Err(ProtocolError::InvalidDigestFormat {
                    field: "rules_files[].digest",
                    value: rule.digest.clone(),
                });
            }
        }
        let mut seen_mcp_names: BTreeSet<&str> = BTreeSet::new();
        for mcp in &self.mcp_servers {
            if mcp.name.is_empty() || mcp.spiffe_id.is_empty() {
                return Err(ProtocolError::InvalidContextLock(
                    "mcp_servers entry requires non-empty name and spiffe_id",
                ));
            }
            if !seen_mcp_names.insert(mcp.name.as_str()) {
                return Err(ProtocolError::InvalidContextLock(
                    "mcp_servers contains duplicate server name",
                ));
            }
            if !is_valid_prefixed_digest(&mcp.tools_list_merkle_root, BLAKE3_PREFIX) {
                return Err(ProtocolError::InvalidDigestFormat {
                    field: "mcp_servers[].tools_list_merkle_root",
                    value: mcp.tools_list_merkle_root.clone(),
                });
            }
        }
        Ok(())
    }
}

fn is_safe_repo_relative_path(path: &str) -> bool {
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
