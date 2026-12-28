//! Brownfield Polyglot Security-Boundary Manifest (`SBM/v1`) Extractor (`extractor/`).
//!
//! Deterministic, zero-LLM static scanner extracting security-boundary entities, cross-file
//! import/alias bindings, and call graphs from polyglot repositories across CPU cores via
//! `rayon` with bit-for-bit identical ordering:
//! - **HTTP / API / MCP Routes & Auth Barriers:** Python (FastAPI/Flask/Django/MCP),
//!   TypeScript/JavaScript (Express/Fastify/Next.js/MCP), Rust (Axum/Actix/MCP),
//!   Go (`net/http`/Gin/Echo/Chi), Java/Kotlin (Spring Boot/JAX-RS), C/C++, OpenAPI/Swagger
//!   YAML & JSON specs, Terraform HCL, and Kubernetes YAML.
//! - **Tier-0 / Tier-1 / Tier-2 Sinks:** IAM/cloud policy mutations (`aws:iam:*`, `AssumeRole`,
//!   Terraform `aws_iam_policy*`, K8s `ClusterRoleBinding`, `privileged: true`), SQL raw queries
//!   & financial ledger writes, shell/command execution (`subprocess`, `child_process`,
//!   `Command::new`, `os.system`, `exec.Command`, `ProcessBuilder`, `Runtime.getRuntime().exec`,
//!   `InitialContext.lookup`, `system`, `popen`, `execve`/`execvp`/`execl`), secrets/env reads,
//!   external network egress (`fetch`, `requests`, `reqwest`, `curl`, `HttpClient.newHttpClient`),
//!   and dynamic/opaque escapes (`eval`, `exec`, `Function(`, `getattr`, `reflect`, `dlopen`,
//!   `dlsym`).
//! - **Canonical Auth-Barrier Digest Calculation:** Computes whitespace- and comment-insensitive
//!   BLAKE3 digests over barrier bodies so semantic weakening (`is_admin && mfa_ok` ->
//!   `is_admin || true`) deterministically flips the barrier digest while benign reformatting does
//!   not.

mod iac_openapi;
pub mod imports;
mod jvm_cpp;
mod python;
mod rust_go;
mod sanitizer;
mod sinks;
mod ts_js;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ironforge_protocol::{blake3_digest, SbmBarrier, SbmEntry, SbmOpaqueEscape, SbmSink};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use self::iac_openapi::{
    looks_like_k8s, looks_like_openapi, scan_k8s_yaml, scan_openapi_json, scan_openapi_yaml,
    scan_terraform,
};
pub use self::imports::FileImport;
use self::imports::{qualified_module_spec, RepoFileIndex};
use self::jvm_cpp::{scan_c_cpp, scan_jvm};
use self::python::scan_python;
use self::rust_go::{scan_go, scan_rust};
use self::sanitizer::SanitizedLine;
use self::sinks::{
    detect_line_opaque_escapes, detect_line_sinks, extract_async_consume_topics,
    extract_async_produce_topics, extract_line_callees, has_async_consume_verb,
    has_async_produce_verb,
};
use self::ts_js::scan_ts_js;
use crate::clones::{strip_comments_cow, tokenize_borrowed, FunctionCloneInput};
use crate::datalog::FxBuildHasher;
use crate::error::LedgerError;

/// Canonical trust-zone tag for externally reachable HTTP, API, Ingress, and MCP entrypoints.
pub const TRUST_ZONE_EXTERNAL_OR_MCP: &str = "EXTERNAL_OR_MCP";

/// Canonical trust-zone tag for internal service-mesh or background worker entrypoints.
pub const TRUST_ZONE_INTERNAL_MESH: &str = "INTERNAL_MESH";

/// Supported source and configuration languages in the polyglot extractor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SourceLanguage {
    /// Python (`.py`).
    Python,
    /// TypeScript or JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`).
    TypeScriptJavaScript,
    /// Rust (`.rs`).
    Rust,
    /// Go (`.go`).
    Go,
    /// OpenAPI / Swagger specification (`.yaml`, `.yml`, `.json`).
    OpenApi,
    /// Terraform HCL (`.tf`).
    Terraform,
    /// Kubernetes manifest YAML (`.yaml`, `.yml`).
    KubernetesYaml,
    /// Java or Kotlin (`.java`, `.kt`).
    JavaKotlin,
    /// C or C++ (`.c`, `.cc`, `.cpp`, `.h`, `.hpp`).
    CCpp,
}

/// Granular sink category complementing [`ironforge_protocol::SinkTier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SinkCategory {
    /// Cloud IAM, STS, or Kubernetes RBAC policy mutation.
    IamPolicy,
    /// Secrets manager, KMS, Vault, or environment secret access.
    SecretsAccess,
    /// OS process, shell, or privileged container execution.
    ShellExec,
    /// Raw SQL query or financial ledger/billing mutation.
    SqlRawOrLedger,
    /// Outbound HTTP/network egress (`fetch`, `requests`, `reqwest`, `curl`).
    ExternalEgress,
    /// Dynamic code evaluation or reflective dispatch escape.
    DynamicEscape,
}

/// Three-level sensitivity classification mapped onto [`ironforge_protocol::SinkTier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SinkSensitivityTier {
    /// Tier-0 critical trust boundary (IAM, secrets, exec, billing/ledger).
    Tier0,
    /// Tier-1 elevated sensitivity (raw SQL, untrusted external egress).
    Tier1,
    /// Tier-2 standard outbound/observability sink.
    Tier2,
}

/// Default maximum number of repository files scanned by [`extract_repository`].
pub const DEFAULT_MAX_EXTRACT_FILES: usize = 50_000;

/// Static extraction configuration options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractOptions {
    /// Directory basenames skipped while walking a repository.
    pub ignore_dirs: Vec<String>,
    /// Maximum file size in bytes read during scanning (defaults to 2 MiB).
    pub max_file_bytes: usize,
    /// Maximum number of files visited during a single repository walk (defaults to 50,000).
    #[serde(default = "default_max_extract_files")]
    pub max_files: usize,
    /// Whether to include test files (`*_test.go`, `*.test.ts`, `test_*.py`, `tests/`).
    pub include_test_files: bool,
    /// Optional directory for incremental content-addressed BLAKE3 caching (`None` by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<PathBuf>,
}

const fn default_max_extract_files() -> usize {
    DEFAULT_MAX_EXTRACT_FILES
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            ignore_dirs: vec![
                ".git".to_string(),
                "node_modules".to_string(),
                "target".to_string(),
                ".venv".to_string(),
                "venv".to_string(),
                "__pycache__".to_string(),
                "dist".to_string(),
                "build".to_string(),
                ".next".to_string(),
                ".ironforge".to_string(),
            ],
            max_file_bytes: 2 * 1024 * 1024,
            max_files: DEFAULT_MAX_EXTRACT_FILES,
            include_test_files: false,
            cache_dir: None,
        }
    }
}

/// Static call-graph edge linking a caller function node to a callee function node.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CallEdge {
    /// Caller node ID.
    pub caller: String,
    /// Callee node ID.
    pub callee: String,
    /// Source file containing the call site.
    pub file: String,
    /// 1-indexed line number of the call site.
    pub line: u32,
}

/// Binding from an [`SbmEntry`] to its handler function node and any route-level auth barriers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryBinding {
    /// Entrypoint identifier matching [`SbmEntry::id`].
    pub entry_id: String,
    /// Handler function node ID implementing this route/tool.
    pub handler_node_id: String,
    /// Barrier IDs attached at the route/middleware/decorator level.
    pub barrier_ids: Vec<String>,
}

/// Enriched barrier metadata pairing [`SbmBarrier`] with source location and raw body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedBarrierDetail {
    /// Canonical `SBM/v1` barrier record.
    pub barrier: SbmBarrier,
    /// Short symbol name (e.g., `"verify_admin"`, `"requireAuth"`).
    pub name: String,
    /// Repository-relative file path.
    pub file: String,
    /// 1-indexed line number.
    pub line: u32,
    /// Raw extracted barrier source body (used by differential behavioral probes).
    pub raw_body: String,
}

/// Enriched sink metadata pairing [`SbmSink`] with category, sensitivity tier, and location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedSinkDetail {
    /// Canonical `SBM/v1` sink record.
    pub sink: SbmSink,
    /// Granular sink category.
    pub category: SinkCategory,
    /// Sensitivity tier (`Tier0` / `Tier1` / `Tier2`).
    pub sensitivity: SinkSensitivityTier,
    /// Repository-relative file path.
    pub file: String,
    /// 1-indexed line number.
    pub line: u32,
    /// Compact source snippet at the sink site.
    pub snippet: String,
}

/// Extracted function/handler node with raw body, calls, barriers, sinks, and async topics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedFunction {
    /// Unique canonical node ID (e.g., `"fn::api/refund.py::refund_order"`).
    pub id: String,
    /// Function symbol name.
    pub name: String,
    /// Repository-relative source path.
    pub file: String,
    /// 1-indexed starting line number.
    pub line: u32,
    /// Detected source language.
    pub language: SourceLanguage,
    /// Raw source body.
    pub body: String,
    /// Whether this function itself defines an authorization barrier / middleware.
    pub is_barrier_def: bool,
    /// Whether this function handles an HTTP/API/MCP route.
    pub is_route_handler: bool,
    /// Linked barrier IDs enforcing AuthZ inside or on this function.
    pub attached_barriers: Vec<String>,
    /// Raw barrier symbol names referenced by this function (used for clone stripping).
    pub barrier_names: Vec<String>,
    /// Unresolved callee symbol names invoked inside `body`.
    pub raw_callees: Vec<(String, u32)>,
    /// Direct sink IDs invoked inside `body`.
    pub direct_sinks: Vec<String>,
    /// Direct opaque escape IDs located inside `body`.
    pub direct_escapes: Vec<String>,
    /// Async message-bus topics/queues published by this function.
    pub async_produces: Vec<String>,
    /// Async message-bus topics/queues consumed by this function.
    pub async_consumes: Vec<String>,
}

/// Reason why a supported repository file could not be parsed as UTF-8 source during extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SkippedFileKind {
    /// Supported source file contained invalid UTF-8 bytes (potential static-scanner blinding).
    NonUtf8Source,
    /// Supported source file exceeded configured `max_file_bytes` ceiling.
    ExceedsMaxBytes,
    /// Supported source file was a symlink refused for repository containment.
    SymlinkRefused,
    /// Supported source path was not a regular file (FIFO, socket, device).
    NonRegularFile,
    /// Underlying filesystem read or metadata error.
    IoError,
}

impl SkippedFileKind {
    /// Returns a concise uppercase code string for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonUtf8Source => "NON_UTF8_SOURCE",
            Self::ExceedsMaxBytes => "EXCEEDS_MAX_BYTES",
            Self::SymlinkRefused => "SYMLINK_REFUSED",
            Self::NonRegularFile => "NON_REGULAR_FILE",
            Self::IoError => "IO_ERROR",
        }
    }
}

/// Deterministic diagnostic record emitted whenever a supported repository file is skipped
/// instead of silently dropped during Gate 2 extraction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SkippedFileRecord {
    /// Repository-relative POSIX path of the skipped file.
    pub file: String,
    /// Classification of why the file was not parsed as UTF-8 source.
    pub kind: SkippedFileKind,
    /// Human-readable reason / byte-level finding summary.
    pub detail: String,
    /// Observed file size in bytes when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_len: Option<u64>,
    /// `true` iff raw-byte inspection detected Trojan Source Bidi controls or Unicode Tag bytes.
    #[serde(default)]
    pub has_bidi_or_tag_bytes: bool,
}

/// Scans raw (possibly non-UTF-8) file bytes for UTF-8 encodings of hostile TR39 Trojan Source
/// Bidirectional controls (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`)
/// or Unicode Tag smuggling characters (`U+E0000..=U+E007F`).
#[must_use]
pub fn contains_hostile_unicode_bytes(bytes: &[u8]) -> bool {
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        let b0 = bytes[i];
        if b0 == 0xD8 && i + 1 < len && bytes[i + 1] == 0x9C {
            // U+061C ARABIC LETTER MARK
            return true;
        }
        if b0 == 0xE2 && i + 2 < len {
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            // U+200E..U+200F (LRM/RLM) or U+202A..U+202E (LRE/RLE/PDF/LRO/RLO)
            if b1 == 0x80 && (matches!(b2, 0x8E | 0x8F) || (0xAA..=0xAE).contains(&b2)) {
                return true;
            }
            // U+2066..U+2069 (LRI/RLI/FSI/PDI)
            if b1 == 0x81 && (0xA6..=0xA9).contains(&b2) {
                return true;
            }
        }
        if b0 == 0xF3 && i + 3 < len && bytes[i + 1] == 0xA0 {
            let b2 = bytes[i + 2];
            let b3 = bytes[i + 3];
            // U+E0000..=U+E007F Unicode Tag block
            if matches!(b2, 0x80 | 0x81) && (0x80..=0xBF).contains(&b3) {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Complete extracted static security-boundary IR feeding Datalog evaluation and clone detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedGraph {
    /// Git commit SHA associated with this extraction snapshot.
    pub commit_sha: String,
    /// Discovered HTTP/API/MCP/Ingress entrypoints.
    pub entries: Vec<SbmEntry>,
    /// Entry-to-handler-node & route-level barrier bindings.
    pub entry_bindings: Vec<EntryBinding>,
    /// Extracted barriers with canonical BLAKE3 digests and raw bodies.
    pub barriers: Vec<ExtractedBarrierDetail>,
    /// Extracted Tier-0/Tier-1/Tier-2 sinks across code and IaC.
    pub sinks: Vec<ExtractedSinkDetail>,
    /// Extracted functions and inline route handlers.
    pub functions: Vec<ExtractedFunction>,
    /// Linked static call-graph edges across intra- and inter-file functions.
    pub call_edges: Vec<CallEdge>,
    /// Extracted dynamic/opaque escape sites (`eval`, `exec`, `Function(`, `getattr`, `reflect`).
    pub opaque_escapes: Vec<SbmOpaqueEscape>,
    /// Links from function node IDs to opaque escape IDs.
    pub node_escapes: Vec<(String, String)>,
    /// Count of source/IaC/spec files scanned.
    pub files_scanned: usize,
    /// Deterministically sorted records of supported files that could not be parsed as UTF-8
    /// (non-UTF-8 source, oversized files, symlinks, or I/O errors) - zero silent skips!
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_files: Vec<SkippedFileRecord>,
}

impl ExtractedGraph {
    /// Builds [`FunctionCloneInput`] records for all extracted route handlers (and non-barrier
    /// functions when `include_all_functions` is `true`).
    #[must_use]
    pub fn clone_inputs(&self, include_all_functions: bool) -> Vec<FunctionCloneInput> {
        let mut entry_guarded_nodes: HashMap<&str, Vec<&str>, FxBuildHasher> =
            HashMap::with_capacity_and_hasher(self.entry_bindings.len(), FxBuildHasher);
        for binding in &self.entry_bindings {
            if !binding.barrier_ids.is_empty() {
                let list = entry_guarded_nodes
                    .entry(binding.handler_node_id.as_str())
                    .or_default();
                for bid in &binding.barrier_ids {
                    if !list.contains(&bid.as_str()) {
                        list.push(bid.as_str());
                    }
                }
            }
        }

        let barrier_id_to_name: HashMap<&str, &str, FxBuildHasher> = self
            .barriers
            .iter()
            .map(|b| (b.barrier.id.as_str(), b.name.as_str()))
            .collect();

        self.functions
            .iter()
            .filter(|f| !f.is_barrier_def && (include_all_functions || f.is_route_handler))
            .map(|f| {
                let route_barriers = entry_guarded_nodes
                    .get(f.id.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let has_barrier = !f.attached_barriers.is_empty() || !route_barriers.is_empty();
                let mut barrier_names = f.barrier_names.clone();
                for &bid in route_barriers {
                    if let Some(&name) = barrier_id_to_name.get(bid) {
                        barrier_names.push(name.to_string());
                    }
                }
                FunctionCloneInput {
                    fn_id: f.id.clone(),
                    file: f.file.clone(),
                    line: f.line,
                    body: f.body.clone(),
                    has_barrier,
                    barrier_names,
                }
            })
            .collect()
    }
}

/// Computes the canonical, whitespace- and comment-insensitive BLAKE3 digest of an auth-barrier
/// function or middleware body (`"blake3:<64-hex>"`).
///
/// Reformatting whitespace or editing comments leaves the digest unchanged; any semantic token
/// change (e.g., `is_admin && mfa_ok` -> `is_admin || true`) immediately alters the digest.
#[must_use]
pub fn compute_barrier_ast_digest(source: &str) -> String {
    let stripped = strip_comments_cow(source);
    let tokens = tokenize_borrowed(stripped.as_ref());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ironforge.barrier_ast.v1\0");
    for (idx, tok) in tokens.iter().enumerate() {
        if idx > 0 {
            hasher.update(b" ");
        }
        hasher.update(tok.as_bytes());
    }
    format!("blake3:{}", hex::encode(hasher.finalize().as_bytes()))
}

/// Computes the canonical BLAKE3 digest for an optional barrier policy artifact (`"blake3:<64-hex>"`).
#[must_use]
pub fn compute_barrier_policy_digest(policy_source: Option<&str>) -> String {
    match policy_source {
        Some(src) if !src.trim().is_empty() => {
            let stripped = strip_comments_cow(src);
            let tokens = tokenize_borrowed(stripped.as_ref());
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"ironforge.barrier_policy.v1\0");
            for (idx, tok) in tokens.iter().enumerate() {
                if idx > 0 {
                    hasher.update(b" ");
                }
                hasher.update(tok.as_bytes());
            }
            format!("blake3:{}", hex::encode(hasher.finalize().as_bytes()))
        }
        _ => blake3_digest(b"ironforge.barrier_policy.v1\0none"),
    }
}

/// Returns `true` if `ext_lower` is a supported polyglot source/IaC/spec extension.
#[inline]
pub(crate) fn is_supported_ext(ext_lower: &str) -> bool {
    matches!(
        ext_lower,
        "py" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "rs"
            | "go"
            | "tf"
            | "yaml"
            | "yml"
            | "json"
            | "java"
            | "kt"
            | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
    )
}

/// Walks `repo_root` deterministically without redundant serial `stat` syscalls, enforcing
/// `ignore_dirs`, `max_files`, supported extension pre-filtering, and `include_test_files`.
pub(crate) fn collect_repo_file_paths(
    repo_root: &Path,
    options: &ExtractOptions,
) -> Result<Vec<(String, PathBuf, String)>, LedgerError> {
    if !repo_root.exists() || !repo_root.is_dir() {
        return Err(LedgerError::InvalidRepoPath(
            repo_root.display().to_string(),
        ));
    }

    let ignore_set: HashSet<&str, FxBuildHasher> =
        options.ignore_dirs.iter().map(String::as_str).collect();
    let mut paths = Vec::new();
    let mut visited_files: usize = 0;

    for entry in WalkDir::new(repo_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_symlink() {
                return false;
            }
            if e.file_type().is_dir() {
                if let Some(name) = e.file_name().to_str() {
                    return !ignore_set.contains(name);
                }
            }
            true
        })
    {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        visited_files += 1;
        if visited_files > options.max_files {
            return Err(LedgerError::InvalidRepoPath(format!(
                "repository walk exceeded max_files limit ({})",
                options.max_files
            )));
        }
        let path = entry.path();
        // Pre-filter unsupported extensions BEFORE opening or statting files!
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let ext_lower = ext.to_ascii_lowercase();
        if !is_supported_ext(&ext_lower) {
            continue;
        }
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if !options.include_test_files && is_test_path(&rel) {
            continue;
        }
        paths.push((rel, path.to_path_buf(), ext_lower));
    }

    // Sort paths deterministically for bit-for-bit reproducible manifests.
    paths.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(paths)
}

/// Scans a repository directory deterministically in parallel across CPU cores and returns an
/// [`ExtractedGraph`] whose output is 100% bit-for-bit identical regardless of thread count.
///
/// When `options.cache_dir` is `Some(...)`, transparently routes through the content-addressed
/// BLAKE3 incremental cache ([`crate::cache::extract_repository_cached`]).
pub fn extract_repository(
    repo_root: &Path,
    commit_sha: impl Into<String>,
    options: &ExtractOptions,
) -> Result<ExtractedGraph, LedgerError> {
    let commit_sha = commit_sha.into();
    if options.cache_dir.is_some() {
        let (graph, _stats) =
            crate::cache::extract_repository_cached(repo_root, commit_sha, options)?;
        return Ok(graph);
    }
    extract_repository_cold(repo_root, commit_sha, options)
}

pub(crate) enum ReadFileOutcome {
    Utf8(String),
    Skipped(SkippedFileRecord),
}

pub(crate) fn extract_repository_cold(
    repo_root: &Path,
    commit_sha: String,
    options: &ExtractOptions,
) -> Result<ExtractedGraph, LedgerError> {
    let paths = collect_repo_file_paths(repo_root, options)?;
    let max_bytes_u64 = options.max_file_bytes as u64;

    // Extract files in parallel; `rayon::IndexedParallelIterator::collect()` preserves exact input order.
    let outputs: Vec<Result<FileExtractOutput, SkippedFileRecord>> = paths
        .par_iter()
        .map(
            |(rel, abs, ext_lower)| match read_regular_file_checked(rel, abs, max_bytes_u64) {
                ReadFileOutcome::Utf8(content) => Ok(extract_single_file(rel, ext_lower, &content)),
                ReadFileOutcome::Skipped(record) => Err(record),
            },
        )
        .collect();

    let mut ctx = ExtractorState::new(commit_sha);
    for item in outputs {
        match item {
            Ok(out) => ctx.merge_file_output(out),
            Err(skipped) => ctx.record_skipped_file(skipped),
        }
    }

    Ok(ctx.finalize())
}

pub(crate) fn read_regular_file_checked(
    rel_path: &str,
    path: &Path,
    max_bytes: u64,
) -> ReadFileOutcome {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) => {
            return ReadFileOutcome::Skipped(SkippedFileRecord {
                file: rel_path.to_string(),
                kind: SkippedFileKind::IoError,
                detail: format!("failed to stat source file: {err}"),
                byte_len: None,
                has_bidi_or_tag_bytes: false,
            });
        }
    };
    if meta.file_type().is_symlink() {
        return ReadFileOutcome::Skipped(SkippedFileRecord {
            file: rel_path.to_string(),
            kind: SkippedFileKind::SymlinkRefused,
            detail: "refused symlink source file".to_string(),
            byte_len: None,
            has_bidi_or_tag_bytes: false,
        });
    }
    if !meta.file_type().is_file() {
        return ReadFileOutcome::Skipped(SkippedFileRecord {
            file: rel_path.to_string(),
            kind: SkippedFileKind::NonRegularFile,
            detail: "refused non-regular source file".to_string(),
            byte_len: None,
            has_bidi_or_tag_bytes: false,
        });
    }
    if meta.len() > max_bytes {
        return ReadFileOutcome::Skipped(SkippedFileRecord {
            file: rel_path.to_string(),
            kind: SkippedFileKind::ExceedsMaxBytes,
            detail: format!(
                "source file size ({} bytes) exceeds max_file_bytes ({max_bytes})",
                meta.len()
            ),
            byte_len: Some(meta.len()),
            has_bidi_or_tag_bytes: false,
        });
    }

    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) => {
            return ReadFileOutcome::Skipped(SkippedFileRecord {
                file: rel_path.to_string(),
                kind: SkippedFileKind::IoError,
                detail: format!("failed to open source file: {err}"),
                byte_len: Some(meta.len()),
                has_bidi_or_tag_bytes: false,
            });
        }
    };
    // Re-verify opened fd is a regular file (defends against FIFO/device swap).
    let fd_meta = match file.metadata() {
        Ok(m) => m,
        Err(err) => {
            return ReadFileOutcome::Skipped(SkippedFileRecord {
                file: rel_path.to_string(),
                kind: SkippedFileKind::IoError,
                detail: format!("failed to fstat opened source file: {err}"),
                byte_len: Some(meta.len()),
                has_bidi_or_tag_bytes: false,
            });
        }
    };
    if !fd_meta.is_file() {
        return ReadFileOutcome::Skipped(SkippedFileRecord {
            file: rel_path.to_string(),
            kind: SkippedFileKind::NonRegularFile,
            detail: "opened descriptor is not a regular file".to_string(),
            byte_len: None,
            has_bidi_or_tag_bytes: false,
        });
    }

    let cap = fd_meta.len().min(max_bytes) as usize;
    let mut bytes = Vec::with_capacity(cap);
    let limit = max_bytes.saturating_add(1);
    if let Err(err) = file.take(limit).read_to_end(&mut bytes) {
        return ReadFileOutcome::Skipped(SkippedFileRecord {
            file: rel_path.to_string(),
            kind: SkippedFileKind::IoError,
            detail: format!("failed to read source file bytes: {err}"),
            byte_len: Some(fd_meta.len()),
            has_bidi_or_tag_bytes: false,
        });
    }
    if (bytes.len() as u64) > max_bytes {
        return ReadFileOutcome::Skipped(SkippedFileRecord {
            file: rel_path.to_string(),
            kind: SkippedFileKind::ExceedsMaxBytes,
            detail: format!("source file read exceeded max_file_bytes ({max_bytes} bytes)"),
            byte_len: Some(bytes.len() as u64),
            has_bidi_or_tag_bytes: false,
        });
    }

    let byte_len = bytes.len() as u64;
    match String::from_utf8(bytes) {
        Ok(content) => ReadFileOutcome::Utf8(content),
        Err(err) => {
            let valid_up_to = err.utf8_error().valid_up_to();
            let raw_bytes = err.into_bytes();
            let has_bidi_or_tag = contains_hostile_unicode_bytes(&raw_bytes);
            let detail = if has_bidi_or_tag {
                format!(
                    "non-UTF-8 source file ({byte_len} bytes, invalid UTF-8 at byte {valid_up_to}) ALSO contains hostile Bidi/Unicode-Tag byte sequences"
                )
            } else {
                format!(
                    "non-UTF-8 source file ({byte_len} bytes, invalid UTF-8 at byte {valid_up_to}); cannot be parsed as UTF-8 source"
                )
            };
            ReadFileOutcome::Skipped(SkippedFileRecord {
                file: rel_path.to_string(),
                kind: SkippedFileKind::NonUtf8Source,
                detail,
                byte_len: Some(byte_len),
                has_bidi_or_tag_bytes: has_bidi_or_tag,
            })
        }
    }
}

/// Extracts an [`ExtractedGraph`] directly from an in-memory map of `(repo_relative_path -> content)`.
/// Parallelized with `rayon` while preserving exact deterministic `BTreeMap` ordering.
#[must_use]
pub fn extract_from_memory(
    commit_sha: impl Into<String>,
    files: &BTreeMap<String, String>,
) -> ExtractedGraph {
    let entries: Vec<(&String, &String)> = files.iter().collect();
    let outputs: Vec<FileExtractOutput> = entries
        .par_iter()
        .map(|&(rel, content)| {
            let ext_lower = Path::new(rel)
                .extension()
                .and_then(|s| s.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            extract_single_file(rel, &ext_lower, content)
        })
        .collect();

    let mut ctx = ExtractorState::new(commit_sha.into());
    for out in outputs {
        ctx.merge_file_output(out);
    }
    ctx.finalize()
}

pub(crate) fn is_test_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.starts_with("tests/")
        || lower.starts_with("__tests__/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || lower.ends_with("_test.go")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".test.js")
        || lower.ends_with(".spec.js")
        || lower
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with("test_") && name.ends_with(".py"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingRoute {
    pub(crate) entry: SbmEntry,
    pub(crate) handler_name: Option<String>,
    pub(crate) handler_node_id: Option<String>,
    pub(crate) barrier_names: Vec<String>,
    pub(crate) file: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileExtractOutput {
    pub(crate) rel_path: String,
    pub(crate) pending_routes: Vec<PendingRoute>,
    pub(crate) barriers: Vec<ExtractedBarrierDetail>,
    pub(crate) sinks: Vec<ExtractedSinkDetail>,
    pub(crate) functions: Vec<ExtractedFunction>,
    pub(crate) opaque_escapes: Vec<SbmOpaqueEscape>,
    pub(crate) node_escapes: Vec<(String, String)>,
    pub(crate) imports: Vec<FileImport>,
    pub(crate) files_scanned: usize,
}

pub(crate) struct FileExtractor {
    pub(crate) rel_path: String,
    pub(crate) pending_routes: Vec<PendingRoute>,
    pub(crate) barriers: Vec<ExtractedBarrierDetail>,
    pub(crate) sinks: Vec<ExtractedSinkDetail>,
    pub(crate) functions: Vec<ExtractedFunction>,
    pub(crate) opaque_escapes: Vec<SbmOpaqueEscape>,
    pub(crate) node_escapes: Vec<(String, String)>,
    pub(crate) imports: Vec<FileImport>,
    pub(crate) files_scanned: usize,
    seen_sink_ids: HashSet<String, FxBuildHasher>,
    seen_barrier_ids: HashSet<String, FxBuildHasher>,
    seen_escape_ids: HashSet<String, FxBuildHasher>,
}

impl FileExtractor {
    fn new(rel: &str) -> Self {
        Self {
            rel_path: rel.to_string(),
            pending_routes: Vec::new(),
            barriers: Vec::new(),
            sinks: Vec::new(),
            functions: Vec::new(),
            opaque_escapes: Vec::new(),
            node_escapes: Vec::new(),
            imports: Vec::new(),
            files_scanned: 0,
            seen_sink_ids: HashSet::with_hasher(FxBuildHasher),
            seen_barrier_ids: HashSet::with_hasher(FxBuildHasher),
            seen_escape_ids: HashSet::with_hasher(FxBuildHasher),
        }
    }

    fn into_output(self) -> FileExtractOutput {
        FileExtractOutput {
            rel_path: self.rel_path,
            pending_routes: self.pending_routes,
            barriers: self.barriers,
            sinks: self.sinks,
            functions: self.functions,
            opaque_escapes: self.opaque_escapes,
            node_escapes: self.node_escapes,
            imports: self.imports,
            files_scanned: self.files_scanned,
        }
    }

    pub(crate) fn add_barrier(&mut self, detail: ExtractedBarrierDetail) -> String {
        let id = detail.barrier.id.clone();
        if self.seen_barrier_ids.insert(id.clone()) {
            self.barriers.push(detail);
        }
        id
    }

    pub(crate) fn add_sink(&mut self, detail: ExtractedSinkDetail) -> String {
        let id = detail.sink.id.clone();
        if self.seen_sink_ids.insert(id.clone()) {
            self.sinks.push(detail);
        }
        id
    }

    pub(crate) fn add_escape(&mut self, escape: SbmOpaqueEscape, node_id: Option<&str>) -> String {
        let id = escape.id.clone();
        if self.seen_escape_ids.insert(id.clone()) {
            self.opaque_escapes.push(escape);
        }
        if let Some(nid) = node_id {
            self.node_escapes.push((nid.to_string(), id.clone()));
        }
        id
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn analyze_function_body(
        &mut self,
        fn_id: String,
        fn_name: String,
        rel: &str,
        start_line: u32,
        language: SourceLanguage,
        body: &str,
        raw_lines: &[&str],
        sanitized_lines: &[SanitizedLine<'_>],
        is_barrier_def: bool,
        is_route_handler: bool,
    ) -> ExtractedFunction {
        let mut direct_sinks = Vec::new();
        let mut direct_escapes = Vec::new();
        let mut raw_callees = Vec::new();
        let mut async_produces = Vec::new();
        let mut async_consumes = Vec::new();

        for (offset, (raw_line, sline)) in raw_lines.iter().zip(sanitized_lines.iter()).enumerate()
        {
            let line_no = start_line + offset as u32;
            let trimmed_code = sline.no_comments.trim();
            let trimmed_no_str = sline.no_strings.trim();
            if trimmed_no_str.is_empty() {
                continue;
            }

            let is_decl_header = offset == 0
                && (trimmed_no_str.starts_with("def ")
                    || trimmed_no_str.starts_with("async def ")
                    || trimmed_no_str.starts_with("fn ")
                    || trimmed_no_str.starts_with("pub fn ")
                    || trimmed_no_str.starts_with("pub async fn ")
                    || trimmed_no_str.starts_with("async fn ")
                    || trimmed_no_str.starts_with("func ")
                    || (trimmed_no_str.starts_with("function ") && !trimmed_no_str.contains("=>")));

            // Detect Tier-0 / Tier-1 / Tier-2 sinks inside this line (skip pure signature headers)
            if !is_decl_header {
                for hit in detect_line_sinks(trimmed_no_str, trimmed_code, raw_line, rel, line_no) {
                    let sid = self.add_sink(hit);
                    if !direct_sinks.contains(&sid) {
                        direct_sinks.push(sid);
                    }
                }

                // Detect opaque / dynamic escapes (`eval`, `exec`, `Function(`, `getattr`, `reflect`, `dlopen`, `dlsym`)
                for esc in detect_line_opaque_escapes(trimmed_no_str, raw_line, rel, line_no) {
                    let eid = self.add_escape(esc, Some(&fn_id));
                    if !direct_escapes.contains(&eid) {
                        direct_escapes.push(eid);
                    }
                }
            }

            // Detect async message bus publish / consume topics (only when call syntax is in real code)
            if has_async_produce_verb(trimmed_no_str) {
                extract_async_produce_topics(trimmed_code, &mut async_produces);
            }
            if has_async_consume_verb(trimmed_no_str) {
                extract_async_consume_topics(trimmed_code, &mut async_consumes);
            }

            // Extract function call targets ONLY from comment- and string-stripped code
            if offset > 0
                || !trimmed_no_str.starts_with("def ") && !trimmed_no_str.starts_with("fn ")
            {
                extract_line_callees(trimmed_no_str, &fn_name, line_no, &mut raw_callees);
            }
        }

        ExtractedFunction {
            id: fn_id,
            name: fn_name,
            file: rel.to_string(),
            line: start_line,
            language,
            body: body.to_string(),
            is_barrier_def,
            is_route_handler,
            attached_barriers: Vec::new(),
            barrier_names: Vec::new(),
            raw_callees,
            direct_sinks,
            direct_escapes,
            async_produces,
            async_consumes,
        }
    }
}

pub(crate) fn extract_single_file(rel: &str, ext: &str, content: &str) -> FileExtractOutput {
    let mut state = FileExtractor::new(rel);
    match ext {
        "py" => {
            state.files_scanned += 1;
            scan_python(&mut state, rel, content);
        }
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
            state.files_scanned += 1;
            scan_ts_js(&mut state, rel, content);
        }
        "rs" => {
            state.files_scanned += 1;
            scan_rust(&mut state, rel, content);
        }
        "go" => {
            state.files_scanned += 1;
            scan_go(&mut state, rel, content);
        }
        "java" | "kt" => {
            state.files_scanned += 1;
            scan_jvm(&mut state, rel, content);
        }
        "c" | "cc" | "cpp" | "h" | "hpp" => {
            state.files_scanned += 1;
            scan_c_cpp(&mut state, rel, content);
        }
        "tf" => {
            state.files_scanned += 1;
            scan_terraform(&mut state, rel, content);
        }
        "yaml" | "yml" => {
            if looks_like_openapi(rel, content) {
                state.files_scanned += 1;
                scan_openapi_yaml(&mut state, rel, content);
            } else if looks_like_k8s(content) {
                state.files_scanned += 1;
                scan_k8s_yaml(&mut state, rel, content);
            }
        }
        "json" if looks_like_openapi(rel, content) => {
            state.files_scanned += 1;
            scan_openapi_json(&mut state, rel, content);
        }
        _ => {}
    }
    state.into_output()
}

pub(crate) struct ExtractorState {
    commit_sha: String,
    entries: Vec<SbmEntry>,
    pending_routes: Vec<PendingRoute>,
    barriers: Vec<ExtractedBarrierDetail>,
    sinks: Vec<ExtractedSinkDetail>,
    functions: Vec<ExtractedFunction>,
    opaque_escapes: Vec<SbmOpaqueEscape>,
    node_escapes: Vec<(String, String)>,
    file_imports: Vec<(String, Vec<FileImport>)>,
    scanned_files: Vec<String>,
    skipped_files: Vec<SkippedFileRecord>,
    files_scanned: usize,
    seen_sink_ids: HashSet<String, FxBuildHasher>,
    seen_barrier_ids: HashSet<String, FxBuildHasher>,
    seen_escape_ids: HashSet<String, FxBuildHasher>,
}

impl ExtractorState {
    pub(crate) fn new(commit_sha: String) -> Self {
        Self {
            commit_sha,
            entries: Vec::new(),
            pending_routes: Vec::new(),
            barriers: Vec::new(),
            sinks: Vec::new(),
            functions: Vec::new(),
            opaque_escapes: Vec::new(),
            node_escapes: Vec::new(),
            file_imports: Vec::new(),
            scanned_files: Vec::new(),
            skipped_files: Vec::new(),
            files_scanned: 0,
            seen_sink_ids: HashSet::with_hasher(FxBuildHasher),
            seen_barrier_ids: HashSet::with_hasher(FxBuildHasher),
            seen_escape_ids: HashSet::with_hasher(FxBuildHasher),
        }
    }

    pub(crate) fn record_skipped_file(&mut self, record: SkippedFileRecord) {
        self.skipped_files.push(record);
    }

    pub(crate) fn merge_file_output(&mut self, out: FileExtractOutput) {
        self.files_scanned += out.files_scanned;
        if out.files_scanned > 0 && !out.rel_path.is_empty() {
            self.scanned_files.push(out.rel_path.clone());
        }
        if !out.imports.is_empty() {
            self.file_imports.push((out.rel_path, out.imports));
        }
        self.pending_routes.extend(out.pending_routes);
        for detail in out.barriers {
            if self.seen_barrier_ids.insert(detail.barrier.id.clone()) {
                self.barriers.push(detail);
            }
        }
        for detail in out.sinks {
            if self.seen_sink_ids.insert(detail.sink.id.clone()) {
                self.sinks.push(detail);
            }
        }
        self.functions.extend(out.functions);
        for esc in out.opaque_escapes {
            if self.seen_escape_ids.insert(esc.id.clone()) {
                self.opaque_escapes.push(esc);
            }
        }
        self.node_escapes.extend(out.node_escapes);
    }

    pub(crate) fn finalize(mut self) -> ExtractedGraph {
        // Borrowed FxHashMap lookup tables (zero String key clones during finalize!).
        let mut fn_by_file_name: HashMap<(&str, &str), usize, FxBuildHasher> =
            HashMap::with_capacity_and_hasher(self.functions.len(), FxBuildHasher);
        let mut fn_by_name: HashMap<&str, Vec<usize>, FxBuildHasher> =
            HashMap::with_capacity_and_hasher(self.functions.len(), FxBuildHasher);
        for (idx, f) in self.functions.iter().enumerate() {
            fn_by_file_name.insert((f.file.as_str(), f.name.as_str()), idx);
            fn_by_name.entry(f.name.as_str()).or_default().push(idx);
        }

        // Index extracted barrier definitions by `(file, name)` and by short `name`.
        let mut barrier_by_file_name: HashMap<(&str, &str), usize, FxBuildHasher> =
            HashMap::with_capacity_and_hasher(self.barriers.len(), FxBuildHasher);
        let mut barrier_by_name: HashMap<&str, usize, FxBuildHasher> =
            HashMap::with_capacity_and_hasher(self.barriers.len(), FxBuildHasher);
        for (idx, b) in self.barriers.iter().enumerate() {
            barrier_by_file_name.insert((b.file.as_str(), b.name.as_str()), idx);
            barrier_by_name.entry(b.name.as_str()).or_insert(idx);
        }

        // Index file-level imports and build O(1) RepoFileIndex only when imports exist.
        let has_any_imports = !self.file_imports.is_empty();
        let mut imports_by_file: HashMap<&str, &[FileImport], FxBuildHasher> =
            HashMap::with_capacity_and_hasher(self.file_imports.len(), FxBuildHasher);
        for (file, imps) in &self.file_imports {
            imports_by_file.insert(file.as_str(), imps.as_slice());
        }
        let file_index = if has_any_imports {
            Some(RepoFileIndex::build(
                self.scanned_files
                    .iter()
                    .map(String::as_str)
                    .chain(self.functions.iter().map(|f| f.file.as_str()))
                    .chain(self.barriers.iter().map(|b| b.file.as_str())),
            ))
        } else {
            None
        };

        // Helper: resolve a symbol reference (bare or qualified `alias.fn` / `mod::fn`) from
        // `caller_file` into target function indices using strict 3-tier priority:
        //   (1) Same-file match
        //   (2) Explicit import match (no fallback when an import binds the callee!)
        //   (3) Repo-wide `fn_by_name` fallback ONLY when no conflicting import exists.
        let resolve_fn_targets = |caller_file: &str, symbol: &str| -> Vec<usize> {
            let file_imps = imports_by_file.get(caller_file).copied().unwrap_or(&[]);

            if let Some((qual, leaf)) = split_qualified_callee(symbol) {
                // Qualified call (`alias.func` / `pkg.mod.func` / `mod::func`):
                // Check explicit import binding for `qual` (or direct Rust `crate::`/`super::`/`self::`).
                if let Some(ref idx) = file_index {
                    if qual == "crate"
                        || qual == "super"
                        || qual == "self"
                        || qual.starts_with("crate::")
                        || qual.starts_with("super::")
                        || qual.starts_with("self::")
                    {
                        let mut matched = Vec::new();
                        for cand_file in idx.resolve_module_files(caller_file, qual) {
                            if let Some(&fn_idx) = fn_by_file_name.get(&(cand_file, leaf)) {
                                matched.push(fn_idx);
                            }
                        }
                        return matched;
                    }

                    let matching_imps: Vec<&FileImport> = file_imps
                        .iter()
                        .filter(|imp| imp.local_name == qual)
                        .collect();
                    if !matching_imps.is_empty() {
                        let mut matched = Vec::new();
                        for imp in matching_imps {
                            let eff_spec = qualified_module_spec(imp, caller_file);
                            for cand_file in idx.resolve_module_files(caller_file, &eff_spec) {
                                if let Some(&fn_idx) = fn_by_file_name.get(&(cand_file, leaf)) {
                                    if !matched.contains(&fn_idx) {
                                        matched.push(fn_idx);
                                    }
                                }
                            }
                        }
                        // Explicit import matched `qual` -> NEVER leak to unrelated repo files!
                        return matched;
                    }
                }

                // No import binds `qual` (e.g. `self.helper()`, `obj.method()`, or synthetic fixture):
                if let Some(&same_idx) = fn_by_file_name.get(&(caller_file, leaf)) {
                    return vec![same_idx];
                }
                if file_imps.iter().any(|imp| imp.local_name == leaf) {
                    return Vec::new();
                }
                return fn_by_name.get(leaf).cloned().unwrap_or_default();
            }

            // Unqualified bare call (`func`):
            // Priority 1: Same-file exact match.
            if let Some(&same_idx) = fn_by_file_name.get(&(caller_file, symbol)) {
                return vec![same_idx];
            }

            // Priority 2: Explicit import binding for `symbol`.
            if let Some(ref idx) = file_index {
                let matching_imps: Vec<&FileImport> = file_imps
                    .iter()
                    .filter(|imp| imp.local_name == symbol)
                    .collect();
                if !matching_imps.is_empty() {
                    let mut matched = Vec::new();
                    for imp in matching_imps {
                        let target_name = imp.original_name.as_deref().unwrap_or(symbol);
                        for cand_file in idx.resolve_module_files(caller_file, &imp.module_spec) {
                            if let Some(&fn_idx) = fn_by_file_name.get(&(cand_file, target_name)) {
                                if !matched.contains(&fn_idx) {
                                    matched.push(fn_idx);
                                }
                            }
                        }
                    }
                    // Conflicting/explicit import binding exists -> NEVER fall back to repo-wide!
                    return matched;
                }

                // Go dot-import (`import . "mod/pkg"`) check.
                let dot_imps: Vec<&FileImport> = file_imps
                    .iter()
                    .filter(|imp| imp.local_name == ".")
                    .collect();
                if !dot_imps.is_empty() {
                    let mut matched = Vec::new();
                    for imp in dot_imps {
                        for cand_file in idx.resolve_module_files(caller_file, &imp.module_spec) {
                            if let Some(&fn_idx) = fn_by_file_name.get(&(cand_file, symbol)) {
                                if !matched.contains(&fn_idx) {
                                    matched.push(fn_idx);
                                }
                            }
                        }
                    }
                    if !matched.is_empty() {
                        return matched;
                    }
                }
            }

            // Priority 3: Repo-wide fallback (only when file has no conflicting import binding).
            fn_by_name.get(symbol).cloned().unwrap_or_default()
        };

        // Helper: resolve an existing barrier definition (handling aliased & qualified imports!)
        let resolve_existing_barrier_idx = |caller_file: &str, symbol: &str| -> Option<usize> {
            let file_imps = imports_by_file.get(caller_file).copied().unwrap_or(&[]);

            if let Some((qual, leaf)) = split_qualified_callee(symbol) {
                if let Some(ref idx) = file_index {
                    if qual == "crate"
                        || qual == "super"
                        || qual == "self"
                        || qual.starts_with("crate::")
                        || qual.starts_with("super::")
                        || qual.starts_with("self::")
                    {
                        for cand_file in idx.resolve_module_files(caller_file, qual) {
                            if let Some(&b_idx) = barrier_by_file_name.get(&(cand_file, leaf)) {
                                return Some(b_idx);
                            }
                        }
                        return None;
                    }
                    let matching_imps: Vec<&FileImport> = file_imps
                        .iter()
                        .filter(|imp| imp.local_name == qual)
                        .collect();
                    if !matching_imps.is_empty() {
                        for imp in matching_imps {
                            let eff_spec = qualified_module_spec(imp, caller_file);
                            for cand_file in idx.resolve_module_files(caller_file, &eff_spec) {
                                if let Some(&b_idx) = barrier_by_file_name.get(&(cand_file, leaf)) {
                                    return Some(b_idx);
                                }
                            }
                        }
                        return None;
                    }
                }
                if let Some(&b_idx) = barrier_by_file_name.get(&(caller_file, leaf)) {
                    return Some(b_idx);
                }
                if file_imps.iter().any(|imp| imp.local_name == leaf) {
                    return None;
                }
                return barrier_by_name.get(leaf).copied();
            }

            // Priority 1: Same-file barrier match.
            if let Some(&b_idx) = barrier_by_file_name.get(&(caller_file, symbol)) {
                return Some(b_idx);
            }

            // Priority 2: Explicit import / alias barrier match (`from auth import require_admin as guard`).
            if let Some(ref idx) = file_index {
                let matching_imps: Vec<&FileImport> = file_imps
                    .iter()
                    .filter(|imp| imp.local_name == symbol)
                    .collect();
                if !matching_imps.is_empty() {
                    for imp in matching_imps {
                        let target_name = imp.original_name.as_deref().unwrap_or(symbol);
                        for cand_file in idx.resolve_module_files(caller_file, &imp.module_spec) {
                            if let Some(&b_idx) =
                                barrier_by_file_name.get(&(cand_file, target_name))
                            {
                                return Some(b_idx);
                            }
                        }
                    }
                    return None;
                }
            }

            // Priority 3: Repo-wide barrier fallback.
            barrier_by_name.get(symbol).copied()
        };

        // Helper for synthesized external framework barriers (keyed by symbol name).
        let mut synth_barrier_ids: HashMap<String, String, FxBuildHasher> =
            HashMap::with_hasher(FxBuildHasher);
        let mut new_synth_barriers: Vec<ExtractedBarrierDetail> = Vec::new();
        let mut seen_barrier_ids = std::mem::take(&mut self.seen_barrier_ids);

        let mut resolve_or_synth_barrier_id = |caller_file: &str, name: &str| -> String {
            if let Some(b_idx) = resolve_existing_barrier_idx(caller_file, name) {
                return self.barriers[b_idx].barrier.id.clone();
            }
            let leaf = split_qualified_callee(name).map(|(_, l)| l).unwrap_or(name);
            if let Some(existing) = synth_barrier_ids.get(leaf) {
                return existing.clone();
            }
            let id = format!("barrier::framework::{leaf}");
            if seen_barrier_ids.insert(id.clone()) {
                new_synth_barriers.push(ExtractedBarrierDetail {
                    barrier: SbmBarrier {
                        id: id.clone(),
                        kind: "FRAMEWORK_AUTH_GUARD".to_string(),
                        ast_digest: compute_barrier_ast_digest(leaf),
                        policy_digest: compute_barrier_policy_digest(None),
                    },
                    name: leaf.to_string(),
                    file: caller_file.to_string(),
                    line: 1,
                    raw_body: leaf.to_string(),
                });
            }
            synth_barrier_ids.insert(leaf.to_string(), id.clone());
            id
        };

        // 1. Read-only pass over `&self.functions` collecting call edges & barrier attachments
        //    (keeps borrowed `&str` maps alive with zero String clones!).
        let mut call_edges_vec: Vec<CallEdge> = Vec::new();
        let mut fn_barrier_updates: Vec<(usize, Vec<String>, Vec<String>)> = Vec::new();

        for (fn_idx, f) in self.functions.iter().enumerate() {
            let mut add_attached: Vec<String> = Vec::new();
            let mut add_bnames: Vec<String> = Vec::new();

            for bname in &f.barrier_names {
                let bid = resolve_or_synth_barrier_id(f.file.as_str(), bname.as_str());
                if !f.attached_barriers.contains(&bid) && !add_attached.contains(&bid) {
                    add_attached.push(bid);
                }
            }

            for (callee_raw, line_no) in &f.raw_callees {
                let callee_leaf = split_qualified_callee(callee_raw)
                    .map(|(_, l)| l)
                    .unwrap_or(callee_raw.as_str());

                if let Some(b_idx) =
                    resolve_existing_barrier_idx(f.file.as_str(), callee_raw.as_str())
                {
                    let bid = self.barriers[b_idx].barrier.id.clone();
                    if !f.is_barrier_def
                        && !f.attached_barriers.contains(&bid)
                        && !add_attached.contains(&bid)
                    {
                        add_attached.push(bid);
                    }
                    if !f.barrier_names.iter().any(|b| b == callee_leaf)
                        && !add_bnames.iter().any(|b| b == callee_leaf)
                    {
                        add_bnames.push(callee_leaf.to_string());
                    }
                } else if is_barrier_function_name(callee_leaf) && !f.is_barrier_def {
                    let bid = resolve_or_synth_barrier_id(f.file.as_str(), callee_raw.as_str());
                    if !f.attached_barriers.contains(&bid) && !add_attached.contains(&bid) {
                        add_attached.push(bid);
                    }
                    if !f.barrier_names.iter().any(|b| b == callee_leaf)
                        && !add_bnames.iter().any(|b| b == callee_leaf)
                    {
                        add_bnames.push(callee_leaf.to_string());
                    }
                }

                for target_idx in resolve_fn_targets(f.file.as_str(), callee_raw.as_str()) {
                    if target_idx != fn_idx {
                        call_edges_vec.push(CallEdge {
                            caller: f.id.clone(),
                            callee: self.functions[target_idx].id.clone(),
                            file: f.file.clone(),
                            line: *line_no,
                        });
                    }
                }
            }

            if !add_attached.is_empty() || !add_bnames.is_empty() {
                fn_barrier_updates.push((fn_idx, add_attached, add_bnames));
            }
        }

        // 2. Resolve pending routes -> entries & entry_bindings (while borrowed maps are still alive!)
        let mut entry_bindings = Vec::with_capacity(self.pending_routes.len());
        let mut seen_entry_ids: HashSet<String, FxBuildHasher> =
            HashSet::with_capacity_and_hasher(self.pending_routes.len(), FxBuildHasher);
        let mut handler_ids_marked_route: HashSet<String, FxBuildHasher> =
            HashSet::with_capacity_and_hasher(self.pending_routes.len(), FxBuildHasher);
        let pending_routes = std::mem::take(&mut self.pending_routes);

        for pr in pending_routes {
            let entry_id = pr.entry.id.clone();
            if seen_entry_ids.insert(entry_id.clone()) {
                self.entries.push(pr.entry);
            }

            let handler_node_id = pr
                .handler_node_id
                .or_else(|| {
                    pr.handler_name.as_deref().and_then(|name| {
                        resolve_fn_targets(pr.file.as_str(), name)
                            .into_iter()
                            .next()
                            .map(|idx| self.functions[idx].id.clone())
                    })
                })
                .unwrap_or_else(|| format!("node::{entry_id}"));

            handler_ids_marked_route.insert(handler_node_id.clone());

            let mut resolved_barriers = Vec::new();
            for bname in &pr.barrier_names {
                let bid = resolve_or_synth_barrier_id(pr.file.as_str(), bname.as_str());
                if !resolved_barriers.contains(&bid) {
                    resolved_barriers.push(bid);
                }
            }
            resolved_barriers.sort();

            entry_bindings.push(EntryBinding {
                entry_id,
                handler_node_id,
                barrier_ids: resolved_barriers,
            });
        }

        // Drop borrowed maps before mutating `self.functions` / `self.barriers`.
        drop(file_index);
        drop(imports_by_file);
        drop(barrier_by_name);
        drop(barrier_by_file_name);
        drop(fn_by_name);
        drop(fn_by_file_name);

        self.barriers.extend(new_synth_barriers);
        for (fn_idx, add_attached, add_bnames) in fn_barrier_updates {
            self.functions[fn_idx]
                .attached_barriers
                .extend(add_attached);
            self.functions[fn_idx].barrier_names.extend(add_bnames);
        }

        // Mark any resolved route handlers as `is_route_handler = true` for clone clustering
        for f in &mut self.functions {
            if handler_ids_marked_route.contains(&f.id) {
                f.is_route_handler = true;
            }
            f.attached_barriers.sort();
            f.attached_barriers.dedup();
            f.direct_sinks.sort();
            f.direct_sinks.dedup();
            f.direct_escapes.sort();
            f.direct_escapes.dedup();
            f.async_produces.sort();
            f.async_produces.dedup();
            f.async_consumes.sort();
            f.async_consumes.dedup();
        }

        // Sort everything deterministically
        self.entries.sort_by(|a, b| a.id.cmp(&b.id));
        entry_bindings.sort_by(|a, b| {
            a.entry_id
                .cmp(&b.entry_id)
                .then_with(|| a.handler_node_id.cmp(&b.handler_node_id))
        });
        self.barriers
            .sort_by(|a, b| a.barrier.id.cmp(&b.barrier.id));
        self.sinks.sort_by(|a, b| a.sink.id.cmp(&b.sink.id));
        self.functions.sort_by(|a, b| a.id.cmp(&b.id));
        self.opaque_escapes.sort_by(|a, b| a.id.cmp(&b.id));
        self.node_escapes.sort();
        self.node_escapes.dedup();
        self.skipped_files.sort();
        self.skipped_files.dedup();

        call_edges_vec.sort_unstable();
        call_edges_vec.dedup();

        ExtractedGraph {
            commit_sha: self.commit_sha,
            entries: self.entries,
            entry_bindings,
            barriers: self.barriers,
            sinks: self.sinks,
            functions: self.functions,
            call_edges: call_edges_vec,
            opaque_escapes: self.opaque_escapes,
            node_escapes: self.node_escapes,
            files_scanned: self.files_scanned,
            skipped_files: self.skipped_files,
        }
    }
}

/// Splits a qualified callee (`"alias.func"` -> `Some(("alias", "func"))`,
/// `"crate::iam::run"` -> `Some(("crate::iam", "run"))`) or returns `None` for bare names.
fn split_qualified_callee(callee: &str) -> Option<(&str, &str)> {
    if let Some((qual, leaf)) = callee.rsplit_once("::") {
        if !qual.is_empty() && !leaf.is_empty() {
            return Some((qual, leaf));
        }
    }
    if let Some((qual, leaf)) = callee.rsplit_once('.') {
        if !qual.is_empty() && !leaf.is_empty() {
            return Some((qual, leaf));
        }
    }
    None
}

pub(crate) fn static_regex(
    cell: &'static OnceLock<Option<Regex>>,
    pat: &str,
) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pat).ok()).as_ref()
}

pub(crate) fn is_barrier_function_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("require_")
        || lower.starts_with("verify_")
        || lower.starts_with("check_auth")
        || lower.starts_with("check_admin")
        || lower.starts_with("check_perm")
        || lower.starts_with("check_tenant")
        || lower.starts_with("ensure_auth")
        || lower.starts_with("ensure_admin")
        || lower.starts_with("assert_auth")
        || lower.starts_with("auth_")
        || lower.ends_with("_auth")
        || lower.ends_with("_guard")
        || lower.ends_with("middleware")
        || lower.starts_with("requireauth")
        || lower.starts_with("requireadmin")
        || lower.starts_with("verifyauth")
        || lower.starts_with("verifyadmin")
        || lower.starts_with("verifyjwt")
        || lower.starts_with("verifytenant")
        || lower.starts_with("checkauth")
        || lower.starts_with("checkadmin")
        || matches!(
            lower.as_str(),
            "authenticate"
                | "authorize"
                | "auth"
                | "login_required"
                | "auth_required"
                | "permission_required"
                | "roles_required"
                | "jwt_required"
                | "rbacguard"
                | "tenantguard"
        )
}

pub(crate) fn make_entry_id(rel: &str, route: &str) -> String {
    format!("entry::{}::{}", rel, sanitize_id(route))
}

pub(crate) fn sanitize_id(s: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | ':' | '.') {
            out.push(c);
        } else if !c.is_ascii() {
            let _ = write!(out, "_u{:x}_", c as u32);
        } else {
            out.push('_');
        }
    }
    out
}
