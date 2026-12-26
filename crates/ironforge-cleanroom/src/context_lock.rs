//! `context.lock` (`ironforge.context.lock/v1`) BLAKE3 Merkle Pinner, Drift Detector,
//! MCP `tools/list` Rug-Pull Guard, and `IntentSeal/v1` Build/CI Mutation Verifier.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use intentseal_verify::{
    verify_intent_seal_with_origin, ActionTier, ActionType, IntentSealV1, KeyResolver,
    VerifiedSeal, VerifyOptions,
};
use ironforge_protocol::{
    blake3_digest, blake3_merkle_root, canonicalize_jcs_value, jcs_blake3_digest,
    BuildControlFilesLock, CodingModelPin, ContextLockV1, McpServerPin, PkgGatePolicy,
    RulesFileLock, CONTEXT_LOCK_SCHEMA_V1, DEFAULT_BUILD_CONTROL_POLICY,
    DEFAULT_MARKDOWN_IMG_POLICY,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{
    ensure_repo_dir, normalize_rel_str, read_bytes_checked, read_to_string_checked,
    resolve_contained_in_repo_optional, validate_safe_repo_relative, CleanroomError, Severity,
};
use crate::repo_index::CleanroomRepoIndex;
use crate::tr39::{
    scan_repo_rules_with_index, scan_text, Tr39Finding, Tr39RepoReport, Tr39SanitizeResult,
};

/// Default canonical filename for the committed repository context lockfile.
pub const CONTEXT_LOCK_FILENAME: &str = "context.lock";

/// Comprehensive default globs for protected build, CI, and security-spec control files.
pub const EXTENDED_BUILD_CONTROL_GLOBS: &[&str] = &[
    "Makefile",
    "**/Makefile",
    "GNUmakefile",
    "**/GNUmakefile",
    "Cargo.toml",
    "**/Cargo.toml",
    "package.json",
    "**/package.json",
    "pyproject.toml",
    "**/pyproject.toml",
    ".github/workflows/**",
    "Dockerfile*",
    "**/Dockerfile*",
    "*.dockerfile",
    "**/*.dockerfile",
    "build.rs",
    "**/build.rs",
    ".gitattributes",
    "ironforge.toml",
    "specs/security/**",
];

/// Input manifest for pinning an MCP server's `tools/list` schema in `context.lock`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpServerManifestInput {
    /// Logical MCP server URI (e.g., `"mcp://github-readonly"`).
    pub name: String,
    /// Transport protocol (e.g., `"streamable-http+mtls"`, `"stdio"`).
    pub transport: String,
    /// Expected SPIFFE workload identity for the MCP server.
    pub spiffe_id: String,
    /// Default integrity taint assigned to outputs from this server (e.g., `"I_UNTRUSTED"`).
    pub allowed_data_taint: String,
    /// Raw MCP `tools/list` JSON response (`{"tools": [...]}`) or JSON array of tool objects.
    pub tools_list: Value,
}

/// Configuration options controlling `context.lock` generation.
#[derive(Debug, Clone)]
pub struct ContextLockOptions {
    /// Build/CI control globs to pin (defaults to [`EXTENDED_BUILD_CONTROL_GLOBS`]).
    pub build_control_globs: Vec<String>,
    /// Explicit MCP server `tools/list` manifests to pin in addition to any discovered in-repo.
    pub mcp_manifests: Vec<McpServerManifestInput>,
    /// Approved coding model pins (OpenSSF Model Signing / SHA-256 digests).
    pub coding_models: Vec<CodingModelPin>,
    /// Per-version `PkgGate` quarantine policy to embed in `context.lock`.
    pub pkggate_policy: PkgGatePolicy,
    /// Extra rules/prompt files to include in TR39 rules pinning.
    pub extra_rules_paths: Vec<PathBuf>,
    /// If `true`, generation fails with [`CleanroomError::Tr39Violation`] when any rules file
    /// contains hostile Unicode or external Markdown image URIs.
    pub reject_tr39_violations: bool,
}

impl ContextLockOptions {
    /// Appends additional build/CI control globs without removing any core protected globs.
    #[must_use]
    pub fn with_extra_build_control_globs(
        mut self,
        extra_globs: impl IntoIterator<Item = String>,
    ) -> Self {
        for glob in extra_globs {
            if !glob.is_empty() && !self.build_control_globs.iter().any(|g| g == &glob) {
                self.build_control_globs.push(glob);
            }
        }
        self
    }

    /// Appends extra repository-relative agent rules/prompt paths for TR39 pinning.
    #[must_use]
    pub fn with_extra_rules_paths(
        mut self,
        extra_paths: impl IntoIterator<Item = PathBuf>,
    ) -> Self {
        self.extra_rules_paths.extend(extra_paths);
        self
    }
}

impl Default for ContextLockOptions {
    fn default() -> Self {
        Self {
            build_control_globs: EXTENDED_BUILD_CONTROL_GLOBS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            mcp_manifests: Vec::new(),
            coding_models: Vec::new(),
            pkggate_policy: PkgGatePolicy::default(),
            extra_rules_paths: Vec::new(),
            reject_tr39_violations: true,
        }
    }
}

/// Per-rules-file dual-digest summary recorded alongside [`ContextLockV1`] generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesFileDigestRecord {
    /// Repository-relative rules file path.
    pub path: String,
    /// `"blake3:<64-hex>"` digest of the raw file bytes before sanitization.
    pub raw_digest: String,
    /// `"blake3:<64-hex>"` digest of the TR39-sanitized canonical text.
    pub sanitized_digest: String,
    /// Number of TR39 violations discovered in this file.
    pub violation_count: usize,
}

/// Output of [`generate_context_lock`], combining the canonical [`ContextLockV1`] with
/// forensic generation metadata (raw vs. sanitized digests and pinned build file list).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedContextLock {
    /// Validated `ironforge.context.lock/v1` document ready for JCS serialization.
    pub lock: ContextLockV1,
    /// Canonical RFC 8785 JCS JSON string of `lock`.
    pub canonical_jcs: String,
    /// `"blake3:<64-hex>"` digest of `canonical_jcs`.
    pub lock_digest: String,
    /// Dual raw + TR39-sanitized BLAKE3 digests for every pinned rules file.
    pub rules_digests: Vec<RulesFileDigestRecord>,
    /// Map of every matched build/CI control file path to its `"blake3:<64-hex>"` file digest.
    pub build_control_file_digests: BTreeMap<String, String>,
    /// TR39 findings encountered during generation (always empty if `reject_tr39_violations` was `true`).
    pub tr39_findings: Vec<Tr39Finding>,
}

/// Kind of cleanroom context drift detected by [`verify_context_lock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContextDriftKind {
    /// A pinned rules file was modified, added, removed, or now contains TR39 violations.
    RulesFileDrift,
    /// An MCP server's `tools/list` Merkle root changed (potential tool rug pull / prompt injection).
    McpToolRugPull,
    /// An unpinned MCP server appeared or a pinned server disappeared.
    McpServerInventoryDrift,
    /// One or more protected build/CI control files changed relative to `build_control_files.tree_digest`.
    BuildControlTreeDrift,
    /// An unapproved coding model digest was observed outside `coding_models`.
    UnapprovedCodingModel,
    /// Top-level `repo_root_digest` failed consistency validation.
    RepoRootDigestMismatch,
}

/// Single cleanroom drift item reported by [`verify_context_lock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextDrift {
    /// Drift classification.
    pub kind: ContextDriftKind,
    /// Severity level.
    pub severity: Severity,
    /// Affected file path, MCP URI, or model identifier.
    pub subject: String,
    /// Expected pinned digest or state.
    pub expected: String,
    /// Observed live digest or state.
    pub actual: String,
    /// Human-readable explanation.
    pub message: String,
    /// Actionable remediation guidance.
    pub remediation: String,
}

/// Result of comparing a live MCP server's `tools/list` JSON against its pinned [`McpServerPin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpDriftResult {
    /// MCP server URI.
    pub server_name: String,
    /// `true` iff the live canonical RFC 8785 JCS BLAKE3 Merkle root matches the pin.
    pub matched: bool,
    /// Pinned Merkle root from `context.lock`.
    pub expected_root: String,
    /// Recomputed Merkle root from live `tools/list`.
    pub actual_root: String,
}

/// Complete verification report returned by [`verify_context_lock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextDriftReport {
    /// `true` iff zero drift items and zero TR39 violations were detected.
    pub in_sync: bool,
    /// All detected drift items sorted deterministically.
    pub drifts: Vec<ContextDrift>,
    /// `true` iff `build_control_files.tree_digest` diverged from the pinned lock.
    pub build_control_changed: bool,
    /// Current build/CI control file paths matched in the repository.
    pub current_build_control_files: Vec<String>,
    /// TR39 hostile Unicode findings detected while re-scanning rules files.
    pub tr39_findings: Vec<Tr39Finding>,
}

/// Verdict returned by [`verify_build_file_mutations`] for a set of changed repository paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildMutationVerdict {
    /// No protected build/CI control files were touched by the diff.
    NoBuildFilesTouched,
    /// Protected build/CI control files were modified and authorized by a valid `IntentSeal/v1`.
    AuthorizedByIntentSeal {
        /// Protected build/CI control file paths authorized by the seal.
        changed_build_files: Vec<String>,
        /// Verified cryptographic `IntentSeal/v1` attestation summary.
        verified_seal: Box<VerifiedSeal>,
    },
}

/// Compiles build-control glob patterns into a case-insensitive [`GlobSet`] so case-variant
/// filenames (`makefile`, `DOCKERFILE`, `.GITHUB/WORKFLOWS/ci.yml`) cannot bypass the lock.
pub fn compile_glob_set(patterns: &[String]) -> Result<GlobSet, CleanroomError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = GlobBuilder::new(pat)
            .case_insensitive(true)
            .build()
            .map_err(|source| CleanroomError::Glob {
                pattern: pat.clone(),
                source,
            })?;
        builder.add(glob);
    }
    builder.build().map_err(|source| CleanroomError::Glob {
        pattern: patterns.join(","),
        source,
    })
}

/// Computes a deterministic RFC 8785 JCS BLAKE3 Merkle root (`"blake3:<64-hex>"`) over an MCP
/// server's `tools/list` JSON response or manifest object.
///
/// Any silent mutation to a tool's `name`, `description` (prompt injection rug pull),
/// `inputSchema`, or `annotations` deterministically alters the returned Merkle root regardless
/// of JSON key ordering or tool array permutation.
pub fn compute_mcp_tools_list_root(tools_list_json: &Value) -> Result<String, CleanroomError> {
    let items: Option<&Vec<Value>> = if let Some(arr) = tools_list_json.as_array() {
        Some(arr)
    } else {
        tools_list_json.get("tools").and_then(Value::as_array)
    };

    if let Some(tools) = items {
        let mut canonical_leaves = Vec::with_capacity(tools.len());
        for tool in tools {
            let jcs =
                canonicalize_jcs_value(tool).map_err(ironforge_protocol::ProtocolError::from)?;
            canonical_leaves.push(format!("mcp-tool:{jcs}"));
        }
        let leaf_refs: Vec<&str> = canonical_leaves.iter().map(String::as_str).collect();
        return Ok(blake3_merkle_root(&leaf_refs));
    }

    // Fallback: canonicalize the entire server manifest JSON object with RFC 8785 JCS.
    let jcs =
        canonicalize_jcs_value(tools_list_json).map_err(ironforge_protocol::ProtocolError::from)?;
    Ok(blake3_merkle_root(&[&format!("mcp-manifest:{jcs}")]))
}

/// Verifies a live MCP `tools/list` JSON payload against a pinned [`McpServerPin`].
pub fn verify_mcp_server_manifest(
    pinned: &McpServerPin,
    live_tools_list: &Value,
) -> Result<McpDriftResult, CleanroomError> {
    let actual_root = compute_mcp_tools_list_root(live_tools_list)?;
    Ok(McpDriftResult {
        server_name: pinned.name.clone(),
        matched: actual_root == pinned.tools_list_merkle_root,
        expected_root: pinned.tools_list_merkle_root.clone(),
        actual_root,
    })
}

fn parse_mcp_manifest_file(
    rel: &str,
    raw: &str,
    pins_by_name: &mut BTreeMap<String, McpServerPin>,
) -> Result<(), CleanroomError> {
    let parsed: Value = serde_json::from_str(raw).map_err(|source| CleanroomError::Json {
        context: rel.to_string(),
        source,
    })?;

    let servers_obj = parsed
        .get("mcpServers")
        .or_else(|| parsed.get("servers"))
        .and_then(Value::as_object);

    if let Some(servers_obj) = servers_obj {
        for (name, cfg) in servers_obj {
            let raw_name = name.trim();
            let bare_name = raw_name.strip_prefix("mcp://").unwrap_or(raw_name).trim();
            if bare_name.is_empty() {
                return Err(CleanroomError::LockVerificationFailed(format!(
                    "MCP server entry in `{rel}` has an empty server name"
                )));
            }
            let logical_name = format!("mcp://{bare_name}");
            let transport = cfg
                .get("transport")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    if cfg.get("url").is_some() {
                        "streamable-http+mtls".to_string()
                    } else {
                        "stdio".to_string()
                    }
                });
            let spiffe_id = cfg
                .get("spiffe_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("spiffe://local/mcp/{bare_name}"));
            let allowed_data_taint = cfg
                .get("allowed_data_taint")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("I_UNTRUSTED")
                .to_string();
            let root = compute_mcp_tools_list_root(cfg)?;
            let pin = McpServerPin {
                name: logical_name.clone(),
                transport,
                spiffe_id,
                tools_list_merkle_root: root,
                allowed_data_taint,
            };
            if let Some(existing) = pins_by_name.get(&logical_name) {
                if existing != &pin {
                    return Err(CleanroomError::LockVerificationFailed(format!(
                        "conflicting duplicate MCP server URI `{logical_name}` in `{rel}`"
                    )));
                }
            } else {
                pins_by_name.insert(logical_name, pin);
            }
        }
    }

    Ok(())
}

/// Discovers in-repo MCP manifest files previously classified by [`CleanroomRepoIndex`]
/// and converts them into pinned [`McpServerPin`] records without re-walking the repository.
pub fn discover_repo_mcp_pins_with_index(
    index: &CleanroomRepoIndex,
) -> Result<Vec<McpServerPin>, CleanroomError> {
    if let Some(err_msg) = index.mcp_symlink_error() {
        return Err(CleanroomError::InvalidPath(err_msg.to_string()));
    }

    let mut pins_by_name: BTreeMap<String, McpServerPin> = BTreeMap::new();
    for entry in index.mcp_files() {
        let raw = read_to_string_checked(&entry.abs_path)?;
        parse_mcp_manifest_file(&entry.rel_path, &raw, &mut pins_by_name)?;
    }
    Ok(pins_by_name.into_values().collect())
}

/// Discovers in-repo MCP manifest files (`mcp.json`, `.mcp.json`, `.cursor/mcp.json`,
/// `.vscode/mcp.json`) and converts them into pinned [`McpServerPin`] records.
pub fn discover_repo_mcp_pins(repo_root: &Path) -> Result<Vec<McpServerPin>, CleanroomError> {
    ensure_repo_dir(repo_root)?;
    let candidates = [
        "mcp.json",
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
    ];
    let mut pins_by_name: BTreeMap<String, McpServerPin> = BTreeMap::new();

    for rel in candidates {
        let Some((path, _)) = resolve_contained_in_repo_optional(repo_root, Path::new(rel))? else {
            continue;
        };
        let raw = read_to_string_checked(&path)?;
        parse_mcp_manifest_file(rel, &raw, &mut pins_by_name)?;
    }

    Ok(pins_by_name.into_values().collect())
}

/// Computes BLAKE3 digests and the deterministic Merkle tree root over build/CI control files
/// previously classified by [`CleanroomRepoIndex`], hashing matched files in parallel.
///
/// Falls back to [`compute_build_control_tree`] if `index` was constructed with a different
/// `build_control_globs` slice than `globs`.
pub fn compute_build_control_tree_with_index(
    repo_root: &Path,
    globs: &[String],
    index: &CleanroomRepoIndex,
) -> Result<(String, BTreeMap<String, String>), CleanroomError> {
    if index.build_control_globs() != globs {
        return compute_build_control_tree(repo_root, globs);
    }

    let files = index.build_control_files();
    let hashed: Vec<(String, String)> = if files.len() <= 1 {
        let mut out = Vec::with_capacity(files.len());
        for entry in files {
            let bytes = read_bytes_checked(&entry.abs_path)?;
            out.push((entry.rel_path.clone(), blake3_digest(&bytes)));
        }
        out
    } else {
        files
            .par_iter()
            .map(|entry| {
                let bytes = read_bytes_checked(&entry.abs_path)?;
                Ok((entry.rel_path.clone(), blake3_digest(&bytes)))
            })
            .collect::<Result<Vec<_>, CleanroomError>>()?
    };

    let matched: BTreeMap<String, String> = hashed.into_iter().collect();
    let leaves: Vec<String> = matched
        .iter()
        .map(|(path, digest)| format!("{path}\0{digest}"))
        .collect();
    let leaf_refs: Vec<&str> = leaves.iter().map(String::as_str).collect();
    let tree_digest = blake3_merkle_root(&leaf_refs);

    Ok((tree_digest, matched))
}

/// Collects all files in `repo_root` matching `globs` and computes each file's BLAKE3 digest
/// along with the deterministic Merkle tree root over `rel_path + "\0" + file_digest`.
pub fn compute_build_control_tree(
    repo_root: &Path,
    globs: &[String],
) -> Result<(String, BTreeMap<String, String>), CleanroomError> {
    let index = CleanroomRepoIndex::walk(repo_root, globs, &[])?;
    compute_build_control_tree_with_index(repo_root, globs, &index)
}

fn compute_repo_root_digest(
    rules_files: &[RulesFileLock],
    build_tree_digest: &str,
    mcp_servers: &[McpServerPin],
    coding_models: &[CodingModelPin],
    pkggate_policy: &PkgGatePolicy,
) -> Result<String, CleanroomError> {
    let mut leaves = Vec::new();
    for rule in rules_files {
        leaves.push(format!("rules:{}:{}", rule.path, rule.digest));
    }
    leaves.push(format!("build_tree:{build_tree_digest}"));
    for mcp in mcp_servers {
        leaves.push(format!("mcp:{}:{}", mcp.name, mcp.tools_list_merkle_root));
    }
    for model in coding_models {
        leaves.push(format!(
            "model:{}:{}:{}",
            model.provider, model.model_id, model.openssf_oms_bundle
        ));
    }
    let pkggate_digest = jcs_blake3_digest(pkggate_policy)?;
    leaves.push(format!("pkggate:{pkggate_digest}"));

    let leaf_refs: Vec<&str> = leaves.iter().map(String::as_str).collect();
    Ok(blake3_merkle_root(&leaf_refs))
}

/// Generates a validated [`ContextLockV1`] over `repo_root`, pinning TR39-sanitized rules files,
/// MCP `tools/list` Merkle roots, build/CI control files, coding models, and `PkgGatePolicy`.
pub fn generate_context_lock(
    repo_root: &Path,
    options: &ContextLockOptions,
) -> Result<GeneratedContextLock, CleanroomError> {
    let index = CleanroomRepoIndex::walk(
        repo_root,
        &options.build_control_globs,
        &options.extra_rules_paths,
    )?;

    let (tr39_res, (build_res, mcp_res)) = rayon::join(
        || scan_repo_rules_with_index(&index),
        || {
            rayon::join(
                || {
                    compute_build_control_tree_with_index(
                        repo_root,
                        &options.build_control_globs,
                        &index,
                    )
                },
                || discover_repo_mcp_pins_with_index(&index),
            )
        },
    );

    let tr39_report = tr39_res?;

    if options.reject_tr39_violations && !tr39_report.clean {
        let first_file = tr39_report
            .findings
            .first()
            .map(|f| f.file.clone())
            .unwrap_or_else(|| "<unknown>".to_string());
        return Err(CleanroomError::Tr39Violation {
            file: first_file,
            count: tr39_report.findings.len(),
        });
    }

    let mut rules_files = Vec::with_capacity(tr39_report.file_results.len());
    let mut rules_digests = Vec::with_capacity(tr39_report.file_results.len());
    for res in &tr39_report.file_results {
        rules_files.push(RulesFileLock {
            path: res.file.clone(),
            tr39_stripped: true,
            stripped_codepoints_rejected: res.rejected_classes.clone(),
            markdown_external_img_uris: DEFAULT_MARKDOWN_IMG_POLICY.to_string(),
            digest: res.sanitized_digest.clone(),
        });
        rules_digests.push(RulesFileDigestRecord {
            path: res.file.clone(),
            raw_digest: res.raw_digest.clone(),
            sanitized_digest: res.sanitized_digest.clone(),
            violation_count: res.findings.len(),
        });
    }
    rules_files.sort_by(|a, b| a.path.cmp(&b.path));
    rules_digests.sort_by(|a, b| a.path.cmp(&b.path));

    let (tree_digest, build_control_file_digests) = build_res?;

    let mut mcp_map: BTreeMap<String, McpServerPin> =
        mcp_res?.into_iter().map(|p| (p.name.clone(), p)).collect();
    let mut explicit_seen: BTreeMap<String, McpServerPin> = BTreeMap::new();
    for explicit in &options.mcp_manifests {
        let root = compute_mcp_tools_list_root(&explicit.tools_list)?;
        let pin = McpServerPin {
            name: explicit.name.clone(),
            transport: explicit.transport.clone(),
            spiffe_id: explicit.spiffe_id.clone(),
            tools_list_merkle_root: root,
            allowed_data_taint: explicit.allowed_data_taint.clone(),
        };
        if let Some(prev) = explicit_seen.get(&pin.name) {
            if prev != &pin {
                return Err(CleanroomError::LockVerificationFailed(format!(
                    "conflicting duplicate explicit MCP manifest for `{}`",
                    pin.name
                )));
            }
        } else {
            explicit_seen.insert(pin.name.clone(), pin.clone());
        }
        mcp_map.insert(pin.name.clone(), pin);
    }
    let mcp_servers: Vec<McpServerPin> = mcp_map.into_values().collect();

    let mut coding_models = options.coding_models.clone();
    coding_models.sort_by(|a, b| {
        a.provider
            .cmp(&b.provider)
            .then_with(|| a.model_id.cmp(&b.model_id))
    });

    let repo_root_digest = compute_repo_root_digest(
        &rules_files,
        &tree_digest,
        &mcp_servers,
        &coding_models,
        &options.pkggate_policy,
    )?;

    let lock = ContextLockV1 {
        schema: CONTEXT_LOCK_SCHEMA_V1.to_string(),
        repo_root_digest,
        rules_files,
        build_control_files: BuildControlFilesLock {
            policy: DEFAULT_BUILD_CONTROL_POLICY.to_string(),
            globs: options.build_control_globs.clone(),
            tree_digest,
        },
        mcp_servers,
        coding_models,
        pkggate_policy: options.pkggate_policy.clone(),
    };

    lock.validate()?;
    let canonical_jcs = lock.to_canonical_jcs()?;
    let lock_digest = blake3_digest(canonical_jcs.as_bytes());

    Ok(GeneratedContextLock {
        lock,
        canonical_jcs,
        lock_digest,
        rules_digests,
        build_control_file_digests,
        tr39_findings: tr39_report.findings,
    })
}

/// Writes a [`ContextLockV1`] to disk in canonical RFC 8785 JCS JSON form.
pub fn write_context_lock(path: &Path, lock: &ContextLockV1) -> Result<String, CleanroomError> {
    lock.validate()?;
    let jcs = lock.to_canonical_jcs()?;
    std::fs::write(path, format!("{jcs}\n")).map_err(|source| CleanroomError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(jcs)
}

/// Loads and schema-validates a [`ContextLockV1`] from disk.
pub fn load_context_lock(path: &Path) -> Result<ContextLockV1, CleanroomError> {
    let raw = read_to_string_checked(path)?;
    let lock: ContextLockV1 =
        serde_json::from_str(&raw).map_err(|source| CleanroomError::Json {
            context: path.display().to_string(),
            source,
        })?;
    lock.validate()?;
    Ok(lock)
}

/// Reconstructs the TR39 rules report required for [`verify_context_lock_with_index`] over
/// `auto_rules_files ∪ resolved(pinned.rules_files)`, reusing precomputed results from
/// `precomputed_tr39` whenever available so `run_doctor` never scans rules files twice.
fn resolve_tr39_for_lock_verification(
    repo_root: &Path,
    pinned: &ContextLockV1,
    index: &CleanroomRepoIndex,
    precomputed_tr39: Option<&Tr39RepoReport>,
) -> Result<Tr39RepoReport, CleanroomError> {
    let cached: HashMap<&str, &Tr39SanitizeResult> = precomputed_tr39
        .map(|rep| {
            rep.file_results
                .iter()
                .map(|r| (r.file.as_str(), r))
                .collect()
        })
        .unwrap_or_default();

    let mut targets: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut auto_set: HashSet<&str> = HashSet::with_capacity(index.auto_rules_files().len() * 2);
    for entry in index.auto_rules_files() {
        auto_set.insert(entry.rel_path.as_str());
        targets.insert(entry.rel_path.clone(), entry.abs_path.clone());
    }

    for rule in &pinned.rules_files {
        let rule_path = Path::new(&rule.path);
        validate_safe_repo_relative(rule_path)?;
        if auto_set.contains(rule.path.as_str()) {
            continue;
        }
        if let Some((canon_path, rel_str)) =
            resolve_contained_in_repo_optional(repo_root, rule_path)?
        {
            targets.entry(rel_str).or_insert(canon_path);
        }
    }

    let mut file_results: Vec<Tr39SanitizeResult> = Vec::with_capacity(targets.len());
    let mut to_scan: Vec<(String, PathBuf)> = Vec::new();
    for (rel_path, abs_path) in targets {
        if let Some(&existing) = cached.get(rel_path.as_str()) {
            file_results.push(existing.clone());
        } else {
            to_scan.push((rel_path, abs_path));
        }
    }

    if !to_scan.is_empty() {
        let freshly_scanned: Vec<Tr39SanitizeResult> = if to_scan.len() <= 1 {
            let mut out = Vec::with_capacity(to_scan.len());
            for (rel_path, abs_path) in to_scan {
                let content = read_to_string_checked(&abs_path)?;
                out.push(scan_text(rel_path, &content));
            }
            out
        } else {
            to_scan
                .par_iter()
                .map(|(rel_path, abs_path)| {
                    let content = read_to_string_checked(abs_path)?;
                    Ok(scan_text(rel_path.clone(), &content))
                })
                .collect::<Result<Vec<_>, CleanroomError>>()?
        };
        file_results.extend(freshly_scanned);
    }

    file_results.sort_by(|a, b| a.file.cmp(&b.file));
    let mut scanned_files = Vec::with_capacity(file_results.len());
    let mut all_findings = Vec::new();
    for res in &file_results {
        scanned_files.push(res.file.clone());
        all_findings.extend(res.findings.iter().cloned());
    }
    scanned_files.sort();
    all_findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.category.cmp(&b.category))
    });

    Ok(Tr39RepoReport {
        scanned_files,
        file_results,
        clean: all_findings.is_empty(),
        findings: all_findings,
    })
}

/// Verifies a repository against a pinned [`ContextLockV1`] using a pre-walked
/// [`CleanroomRepoIndex`] and optional pre-computed [`Tr39RepoReport`], avoiding duplicate
/// directory walks and redundant TR39 file scans.
pub fn verify_context_lock_with_index(
    repo_root: &Path,
    pinned: &ContextLockV1,
    live_mcp_tools: &BTreeMap<String, Value>,
    observed_model_ids: &[String],
    index: &CleanroomRepoIndex,
    precomputed_tr39: Option<&Tr39RepoReport>,
) -> Result<ContextDriftReport, CleanroomError> {
    pinned.validate()?;

    let mut drifts = Vec::new();

    // 1. Validate internal repo_root_digest consistency of the lock itself.
    let recomputed_root = compute_repo_root_digest(
        &pinned.rules_files,
        &pinned.build_control_files.tree_digest,
        &pinned.mcp_servers,
        &pinned.coding_models,
        &pinned.pkggate_policy,
    )?;
    if recomputed_root != pinned.repo_root_digest {
        drifts.push(ContextDrift {
            kind: ContextDriftKind::RepoRootDigestMismatch,
            severity: Severity::Critical,
            subject: CONTEXT_LOCK_FILENAME.to_string(),
            expected: pinned.repo_root_digest.clone(),
            actual: recomputed_root,
            message: "context.lock repo_root_digest does not match its constituent sections"
                .to_string(),
            remediation:
                "Re-generate context.lock via `ironforge lock` and verify commit provenance"
                    .to_string(),
        });
    }

    // 2-4. Run rules resolution, build-control tree hashing, and MCP discovery over `index`.
    let (tr39_res, (build_res, mcp_res)) = rayon::join(
        || resolve_tr39_for_lock_verification(repo_root, pinned, index, precomputed_tr39),
        || {
            rayon::join(
                || {
                    compute_build_control_tree_with_index(
                        repo_root,
                        &pinned.build_control_files.globs,
                        index,
                    )
                },
                || discover_repo_mcp_pins_with_index(index),
            )
        },
    );

    let tr39_report = tr39_res?;

    let live_rules: BTreeMap<String, (&str, &str, bool)> = tr39_report
        .file_results
        .iter()
        .map(|r| {
            (
                r.file.clone(),
                (r.raw_digest.as_str(), r.sanitized_digest.as_str(), r.clean),
            )
        })
        .collect();
    let pinned_rules: BTreeMap<&str, &RulesFileLock> = pinned
        .rules_files
        .iter()
        .map(|r| (r.path.as_str(), r))
        .collect();

    for (path, rule) in &pinned_rules {
        match live_rules.get(*path) {
            None => drifts.push(ContextDrift {
                kind: ContextDriftKind::RulesFileDrift,
                severity: Severity::High,
                subject: (*path).to_string(),
                expected: rule.digest.clone(),
                actual: "<missing>".to_string(),
                message: format!("Pinned rules file `{path}` is missing from repository"),
                remediation: "Restore the pinned rules file or re-pin via `ironforge lock`"
                    .to_string(),
            }),
            Some((raw_dig, san_dig, clean)) => {
                if !clean {
                    drifts.push(ContextDrift {
                        kind: ContextDriftKind::RulesFileDrift,
                        severity: Severity::Critical,
                        subject: (*path).to_string(),
                        expected: "TR39_CLEAN".to_string(),
                        actual: format!("TR39_VIOLATION (raw={raw_dig})"),
                        message: format!(
                            "Pinned rules file `{path}` contains hostile TR39 Unicode or exfiltration payload"
                        ),
                        remediation:
                            "Strip hostile Unicode payloads and re-audit rules file before pinning"
                                .to_string(),
                    });
                }
                if *san_dig != rule.digest {
                    drifts.push(ContextDrift {
                        kind: ContextDriftKind::RulesFileDrift,
                        severity: Severity::High,
                        subject: (*path).to_string(),
                        expected: rule.digest.clone(),
                        actual: (*san_dig).to_string(),
                        message: format!(
                            "Pinned rules file `{path}` content diverged from context.lock"
                        ),
                        remediation:
                            "Inspect diff in rules file and refresh context.lock if intentional"
                                .to_string(),
                    });
                }
            }
        }
    }

    for (path, (_, san_dig, _)) in &live_rules {
        if !pinned_rules.contains_key(path.as_str()) {
            drifts.push(ContextDrift {
                kind: ContextDriftKind::RulesFileDrift,
                severity: Severity::High,
                subject: path.clone(),
                expected: "<unpinned>".to_string(),
                actual: (*san_dig).to_string(),
                message: format!("Unpinned agent rules/MCP file `{path}` detected in repository"),
                remediation:
                    "Review the new rules file for prompt injection and pin with `ironforge lock`"
                        .to_string(),
            });
        }
    }

    // 3. Verify build/CI control files Merkle tree digest.
    let (live_tree_digest, live_build_files) = build_res?;
    let build_control_changed = live_tree_digest != pinned.build_control_files.tree_digest;
    if build_control_changed {
        drifts.push(ContextDrift {
            kind: ContextDriftKind::BuildControlTreeDrift,
            severity: Severity::Critical,
            subject: "build_control_files".to_string(),
            expected: pinned.build_control_files.tree_digest.clone(),
            actual: live_tree_digest,
            message: "Protected build/CI control file tree diverged from context.lock".to_string(),
            remediation:
                "Provide a verified out-of-band IntentSeal/v1 (IRONFORGE_BUILD_FILE_EDIT) for the diff"
                    .to_string(),
        });
    }

    // 4. Verify MCP server pins against discovered repo configs and live tools/list snapshots.
    let discovered_mcp: BTreeMap<String, McpServerPin> =
        mcp_res?.into_iter().map(|p| (p.name.clone(), p)).collect();
    let pinned_mcp: BTreeMap<&str, &McpServerPin> = pinned
        .mcp_servers
        .iter()
        .map(|p| (p.name.as_str(), p))
        .collect();

    for (name, pin) in &pinned_mcp {
        if let Some(live_tools) = live_mcp_tools.get(*name) {
            let check = verify_mcp_server_manifest(pin, live_tools)?;
            if !check.matched {
                drifts.push(ContextDrift {
                    kind: ContextDriftKind::McpToolRugPull,
                    severity: Severity::Critical,
                    subject: (*name).to_string(),
                    expected: check.expected_root,
                    actual: check.actual_root,
                    message: format!(
                        "MCP server `{name}` tools/list Merkle root mutated (suspected silent tool rug pull / description prompt injection)"
                    ),
                    remediation:
                        "Quarantine MCP server immediately, diff tools/list descriptions/schemas, and re-pin only after review"
                            .to_string(),
                });
            }
        } else if let Some(repo_pin) = discovered_mcp.get(*name) {
            if repo_pin.tools_list_merkle_root != pin.tools_list_merkle_root {
                drifts.push(ContextDrift {
                    kind: ContextDriftKind::McpToolRugPull,
                    severity: Severity::Critical,
                    subject: (*name).to_string(),
                    expected: pin.tools_list_merkle_root.clone(),
                    actual: repo_pin.tools_list_merkle_root.clone(),
                    message: format!(
                        "In-repo MCP manifest for `{name}` mutated relative to context.lock"
                    ),
                    remediation: "Inspect mcp.json changes and re-pin via `ironforge lock`"
                        .to_string(),
                });
            }
        }
    }

    for name in live_mcp_tools.keys() {
        if !pinned_mcp.contains_key(name.as_str()) {
            drifts.push(ContextDrift {
                kind: ContextDriftKind::McpServerInventoryDrift,
                severity: Severity::High,
                subject: name.clone(),
                expected: "<not-pinned>".to_string(),
                actual: "active-live-mcp".to_string(),
                message: format!(
                    "Unpinned live MCP server `{name}` is not present in context.lock"
                ),
                remediation:
                    "Pin approved MCP server manifests in context.lock before invoking tools"
                        .to_string(),
            });
        }
    }
    for name in discovered_mcp.keys() {
        if !pinned_mcp.contains_key(name.as_str()) && !live_mcp_tools.contains_key(name) {
            drifts.push(ContextDrift {
                kind: ContextDriftKind::McpServerInventoryDrift,
                severity: Severity::High,
                subject: name.clone(),
                expected: "<not-pinned>".to_string(),
                actual: "discovered-in-repo".to_string(),
                message: format!(
                    "Unpinned MCP server `{name}` declared in repository configuration"
                ),
                remediation:
                    "Audit MCP server declaration and pin its tools/list root in context.lock"
                        .to_string(),
            });
        }
    }

    // 5. Verify observed coding model digests against allowlisted pins.
    if !observed_model_ids.is_empty() {
        let allowed: BTreeSet<&str> = pinned
            .coding_models
            .iter()
            .map(|m| m.model_id.as_str())
            .collect();
        for model_id in observed_model_ids {
            if !allowed.contains(model_id.as_str()) {
                drifts.push(ContextDrift {
                    kind: ContextDriftKind::UnapprovedCodingModel,
                    severity: Severity::High,
                    subject: model_id.clone(),
                    expected: "allowlisted coding_models entry".to_string(),
                    actual: model_id.clone(),
                    message: format!(
                        "Coding model `{model_id}` is not pinned in context.lock coding_models"
                    ),
                    remediation:
                        "Pin the approved OpenSSF Model Signing digest in context.lock or block Plane-A run"
                            .to_string(),
                });
            }
        }
    }

    drifts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.subject.cmp(&b.subject))
    });

    Ok(ContextDriftReport {
        in_sync: drifts.is_empty() && tr39_report.clean,
        drifts,
        build_control_changed,
        current_build_control_files: live_build_files.into_keys().collect(),
        tr39_findings: tr39_report.findings,
    })
}

/// Verifies a repository (plus optional live MCP `tools/list` snapshots and observed coding
/// model IDs) against a pinned [`ContextLockV1`], reporting all drift and rug-pull mutations.
pub fn verify_context_lock(
    repo_root: &Path,
    pinned: &ContextLockV1,
    live_mcp_tools: &BTreeMap<String, Value>,
    observed_model_ids: &[String],
) -> Result<ContextDriftReport, CleanroomError> {
    pinned.validate()?;
    let index = CleanroomRepoIndex::walk(repo_root, &pinned.build_control_files.globs, &[])?;
    verify_context_lock_with_index(
        repo_root,
        pinned,
        live_mcp_tools,
        observed_model_ids,
        &index,
        None,
    )
}

/// Unquotes a Git C-quoted path (`"..."`) supporting standard escapes (`\\`, `\"`, `\a`, `\b`,
/// `\f`, `\t`, `\n`, `\r`, `\v`, and valid 3-digit byte octal UTF-8 sequences `\000`..`\377`).
fn unquote_git_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return trimmed.to_string();
    };
    let bytes = inner.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                }
                b'a' => {
                    out.push(0x07);
                    i += 2;
                }
                b'b' => {
                    out.push(0x08);
                    i += 2;
                }
                b'f' => {
                    out.push(0x0C);
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b'v' => {
                    out.push(0x0B);
                    i += 2;
                }
                b'0'..=b'3' if i + 3 < bytes.len() => {
                    let o0 = bytes[i + 1];
                    let o1 = bytes[i + 2];
                    let o2 = bytes[i + 3];
                    if (b'0'..=b'7').contains(&o1) && (b'0'..=b'7').contains(&o2) {
                        let val = ((o0 - b'0') << 6) | ((o1 - b'0') << 3) | (o2 - b'0');
                        out.push(val);
                        i += 4;
                    } else {
                        out.push(bytes[i + 1]);
                        i += 2;
                    }
                }
                other => {
                    out.push(other);
                    i += 2;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses a single path field from a unified diff header (`+++`, `---`, `rename from/to`,
/// `copy from/to`, or `diff --git`), stripping POSIX tab timestamps, unquoting Git C-quoted
/// paths, normalizing Windows `\` separators, stripping `a/` or `b/` diff prefixes, and
/// collapsing internal `..` segments.
fn parse_diff_header_path(raw: &str, strip_ab_prefix: Option<&str>) -> Option<String> {
    let without_ts = raw.split('\t').next().unwrap_or(raw).trim();
    if without_ts.is_empty() {
        return None;
    }
    let unquoted = unquote_git_path(without_ts);
    if unquoted == "/dev/null" {
        return None;
    }
    let slash_norm = unquoted.replace('\\', "/");
    let stripped = match strip_ab_prefix {
        Some(pfx) => slash_norm.strip_prefix(pfx).unwrap_or(&slash_norm),
        None => &slash_norm,
    };
    let norm = normalize_rel_str(stripped);
    if norm.is_empty() {
        None
    } else {
        Some(norm)
    }
}

/// Parses the two path tokens from a `diff --git <a_path> <b_path>` header line, handling
/// `"..."`-quoted paths, unquoted paths with spaces, mixed quoted/unquoted pairs, and Windows
/// backslash path separators.
fn parse_diff_git_line(rest: &str) -> Vec<String> {
    let rest = rest.trim_end_matches('\r').trim();
    if rest.is_empty() {
        return Vec::new();
    }

    let (a_tok, b_tok): (Option<&str>, Option<&str>) = if rest.starts_with('"') {
        let bytes = rest.as_bytes();
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else if bytes[i] == b'"' {
                i += 1;
                break;
            } else {
                i += 1;
            }
        }
        let first = rest.get(..i);
        let second = rest.get(i..).map(str::trim_start).filter(|s| !s.is_empty());
        (first, second)
    } else if let Some(split_pos) = rest.find(" \"").or_else(|| rest.find("\t\"")) {
        let first = rest.get(..split_pos).map(str::trim_end);
        let second = rest
            .get(split_pos + 1..)
            .map(str::trim_start)
            .filter(|s| !s.is_empty());
        (first, second)
    } else {
        // Both paths are unquoted. First check the common identical-path form `a/<P> b/<P>`
        // (or `a\<P> b\<P>`), which handles arbitrary spaces (even `" b/"` inside a filename).
        let identical_split = if (rest.starts_with("a/") || rest.starts_with("a\\"))
            && rest.len() >= 5
            && (rest.len() - 1) % 2 == 0
        {
            let mid = (rest.len() - 1) / 2;
            if rest.as_bytes().get(mid) == Some(&b' ')
                && matches!(rest.get(mid + 1..mid + 3), Some("b/" | "b\\"))
                && rest.get(2..mid) == rest.get(mid + 3..)
            {
                Some((rest.get(..mid), rest.get(mid + 1..)))
            } else {
                None
            }
        } else {
            None
        };

        if let Some(pair) = identical_split {
            pair
        } else if let Some(rel_pos) = rest
            .get(2..)
            .and_then(|tail| tail.find(" b/").or_else(|| tail.find(" b\\")))
        {
            let pos = rel_pos + 2;
            (rest.get(..pos), rest.get(pos + 1..))
        } else {
            let mut it = rest.split_whitespace();
            (it.next(), it.next())
        }
    };

    let mut out = Vec::new();
    if let Some(tok) = a_tok {
        if let Some(p) = parse_diff_header_path(tok, Some("a/")) {
            out.push(p);
        }
    }
    if let Some(tok) = b_tok {
        if let Some(p) = parse_diff_header_path(tok, Some("b/")) {
            out.push(p);
        }
    }
    out
}

/// Extracts repository-relative changed file paths from a standard unified diff (`git diff` or
/// POSIX `diff -u`), handling timestamps (`\t...`), Git C-quoted paths, `..` segment collapse,
/// and hunk-free pure renames/copies (`diff --git`, `rename from/to`, `copy from/to`).
#[must_use]
pub fn extract_changed_paths_from_unified_diff(diff: &str) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            for p in parse_diff_git_line(rest) {
                paths.insert(p);
            }
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            if let Some(p) = parse_diff_header_path(rest, Some("b/")) {
                paths.insert(p);
            }
        } else if let Some(rest) = line.strip_prefix("--- ") {
            if let Some(p) = parse_diff_header_path(rest, Some("a/")) {
                paths.insert(p);
            }
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            if let Some(p) = parse_diff_header_path(rest, None) {
                paths.insert(p);
            }
        }
    }
    paths.into_iter().collect()
}

/// Enforces the Plane-A → Plane-B Build/CI Control File Lock.
///
/// Rejects ANY diff touching files matched by `build_control_globs` (or attempting root-escaping
/// `..` traversal) unless accompanied by a cryptographically verified out-of-band [`IntentSealV1`]
/// carrying:
/// - `action_type == ActionType::IronforgeBuildFileEdit`
/// - `action_tier != ActionTier::Tier1Standard` (`TIER_0_QUORUM` or `TIER_0_SINGLE_OOB`)
/// - `quorum.oob_verified == true`
/// - `target.repo_uri == Some(expected_repo_uri)`
/// - `target.target_commit_sha == Some(expected_target_commit_sha)`
/// - `target.base_anchor_sha == expected_base_anchor_sha` (when `expected_base_anchor_sha` is `Some`)
#[allow(clippy::too_many_arguments)]
pub fn verify_build_file_mutations(
    changed_paths: &[String],
    build_control_globs: &[String],
    expected_repo_uri: &str,
    expected_target_commit_sha: &str,
    expected_base_anchor_sha: Option<&str>,
    seal: Option<&IntentSealV1>,
    key_resolver: &dyn KeyResolver,
    verify_opts: &VerifyOptions,
    expected_origin: Option<&str>,
) -> Result<BuildMutationVerdict, CleanroomError> {
    let glob_set = compile_glob_set(build_control_globs)?;
    let mut normalized_paths = Vec::with_capacity(changed_paths.len());
    for raw in changed_paths {
        if raw.contains('\0') {
            return Err(CleanroomError::InvalidPath(
                "diff contains forbidden NUL byte in path".to_string(),
            ));
        }
        let norm = normalize_rel_str(raw);
        if norm.starts_with('/') {
            return Err(CleanroomError::InvalidPath(format!(
                "diff contains forbidden absolute path `{norm}`"
            )));
        }
        if norm.contains(':') {
            return Err(CleanroomError::InvalidPath(format!(
                "diff contains forbidden drive/colon path `{norm}`"
            )));
        }
        if norm == ".." || norm.starts_with("../") {
            return Err(CleanroomError::InvalidPath(format!(
                "diff contains root-escaping path traversal `{norm}`"
            )));
        }
        normalized_paths.push(norm);
    }

    let mut changed_build_files: Vec<String> = normalized_paths
        .into_iter()
        .filter(|p| glob_set.is_match(p))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    changed_build_files.sort();

    if changed_build_files.is_empty() {
        return Ok(BuildMutationVerdict::NoBuildFilesTouched);
    }

    let seal = seal.ok_or_else(|| CleanroomError::BuildFileMutationUnsealed {
        changed_files: changed_build_files.clone(),
        reason: "missing required out-of-band IntentSeal/v1 (IRONFORGE_BUILD_FILE_EDIT)"
            .to_string(),
    })?;

    let origin = expected_origin.or(verify_opts.expected_relying_party_origin);
    let verified = verify_intent_seal_with_origin(
        seal,
        key_resolver,
        verify_opts.now_unix_sec,
        verify_opts.max_clock_skew_sec,
        origin,
    )?;

    if verified.action_type != ActionType::IronforgeBuildFileEdit {
        return Err(CleanroomError::BuildFileMutationUnsealed {
            changed_files: changed_build_files,
            reason: format!(
                "IntentSeal action_type must be IRONFORGE_BUILD_FILE_EDIT, got {:?}",
                verified.action_type
            ),
        });
    }

    if verified.action_tier == ActionTier::Tier1Standard || !seal.quorum.oob_verified {
        return Err(CleanroomError::BuildFileMutationUnsealed {
            changed_files: changed_build_files,
            reason: format!(
                "build/CI control file edit requires out-of-band Tier-0 IntentSeal (action_tier={:?}, oob_verified={})",
                verified.action_tier, seal.quorum.oob_verified
            ),
        });
    }

    match seal.target.repo_uri.as_deref() {
        Some(repo) if repo == expected_repo_uri => {}
        other => {
            return Err(CleanroomError::BuildFileMutationUnsealed {
                changed_files: changed_build_files,
                reason: format!(
                    "IntentSeal target.repo_uri mismatch: expected `{expected_repo_uri}`, got `{}`",
                    other.unwrap_or("<none>")
                ),
            });
        }
    }

    match seal.target.target_commit_sha.as_deref() {
        Some(sha) if sha == expected_target_commit_sha => {}
        other => {
            return Err(CleanroomError::BuildFileMutationUnsealed {
                changed_files: changed_build_files,
                reason: format!(
                    "IntentSeal target.target_commit_sha mismatch: expected `{expected_target_commit_sha}`, got `{}`",
                    other.unwrap_or("<none>")
                ),
            });
        }
    }

    if let Some(expected_base) = expected_base_anchor_sha {
        match seal.target.base_anchor_sha.as_deref() {
            Some(base) if base == expected_base => {}
            other => {
                return Err(CleanroomError::BuildFileMutationUnsealed {
                    changed_files: changed_build_files,
                    reason: format!(
                        "IntentSeal target.base_anchor_sha mismatch: expected `{expected_base}`, got `{}`",
                        other.unwrap_or("<none>")
                    ),
                });
            }
        }
    }

    Ok(BuildMutationVerdict::AuthorizedByIntentSeal {
        changed_build_files,
        verified_seal: Box::new(verified),
    })
}
