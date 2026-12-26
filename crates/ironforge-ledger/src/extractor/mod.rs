//! Brownfield Polyglot Security-Boundary Manifest (`SBM/v1`) Extractor (`extractor/`).
//!
//! Deterministic, zero-LLM static scanner extracting security-boundary entities and call graphs
//! from polyglot repositories across CPU cores via `rayon` with bit-for-bit identical ordering:
//! - **HTTP / API / MCP Routes & Auth Barriers:** Python (FastAPI/Flask/Django/MCP),
//!   TypeScript/JavaScript (Express/Fastify/Next.js/MCP), Rust (Axum/Actix/MCP),
//!   Go (`net/http`/Gin/Echo/Chi), and OpenAPI/Swagger YAML & JSON specs.
//! - **Tier-0 / Tier-1 / Tier-2 Sinks:** IAM/cloud policy mutations (`aws:iam:*`, `AssumeRole`,
//!   Terraform `aws_iam_policy*`, K8s `ClusterRoleBinding`, `privileged: true`), SQL raw queries
//!   & financial ledger writes, shell/command execution (`subprocess`, `child_process`,
//!   `Command::new`, `os.system`, `exec.Command`), secrets/env reads, external network egress
//!   (`fetch`, `requests`, `reqwest`, `curl`), and dynamic/opaque escapes (`eval`, `exec`,
//!   `Function(`, `getattr`, `reflect`).
//! - **Canonical Auth-Barrier Digest Calculation:** Computes whitespace- and comment-insensitive
//!   BLAKE3 digests over barrier bodies so semantic weakening (`is_admin && mfa_ok` ->
//!   `is_admin || true`) deterministically flips the barrier digest while benign reformatting does
//!   not.

mod iac_openapi;
mod python;
mod rust_go;
mod sanitizer;
mod sinks;
mod ts_js;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;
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
use self::python::scan_python;
use self::rust_go::{scan_go, scan_rust};
use self::sanitizer::SanitizedLine;
use self::sinks::{
    detect_line_opaque_escapes, detect_line_sinks, extract_async_consume_topics,
    extract_async_produce_topics, extract_line_callees, has_async_consume_verb,
    has_async_produce_verb,
};
use self::ts_js::scan_ts_js;
use crate::clones::{tokenize_canonical, FunctionCloneInput};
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
}

impl ExtractedGraph {
    /// Builds [`FunctionCloneInput`] records for all extracted route handlers (and non-barrier
    /// functions when `include_all_functions` is `true`).
    #[must_use]
    pub fn clone_inputs(&self, include_all_functions: bool) -> Vec<FunctionCloneInput> {
        let mut entry_guarded_nodes: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for binding in &self.entry_bindings {
            if !binding.barrier_ids.is_empty() {
                let list = entry_guarded_nodes
                    .entry(binding.handler_node_id.as_str())
                    .or_default();
                for bid in &binding.barrier_ids {
                    if !list.contains(bid) {
                        list.push(bid.clone());
                    }
                }
            }
        }

        let barrier_id_to_name: BTreeMap<&str, &str> = self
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
                    .cloned()
                    .unwrap_or_default();
                let has_barrier = !f.attached_barriers.is_empty() || !route_barriers.is_empty();
                let mut barrier_names = f.barrier_names.clone();
                for bid in &route_barriers {
                    if let Some(&name) = barrier_id_to_name.get(bid.as_str()) {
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
    let tokens = tokenize_canonical(source);
    let normalized = format!("ironforge.barrier_ast.v1\0{}", tokens.join(" "));
    blake3_digest(normalized.as_bytes())
}

/// Computes the canonical BLAKE3 digest for an optional barrier policy artifact (`"blake3:<64-hex>"`).
#[must_use]
pub fn compute_barrier_policy_digest(policy_source: Option<&str>) -> String {
    match policy_source {
        Some(src) if !src.trim().is_empty() => {
            let tokens = tokenize_canonical(src);
            let normalized = format!("ironforge.barrier_policy.v1\0{}", tokens.join(" "));
            blake3_digest(normalized.as_bytes())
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
    )
}

/// Scans a repository directory deterministically in parallel across CPU cores and returns an
/// [`ExtractedGraph`] whose output is 100% bit-for-bit identical regardless of thread count.
pub fn extract_repository(
    repo_root: &Path,
    commit_sha: impl Into<String>,
    options: &ExtractOptions,
) -> Result<ExtractedGraph, LedgerError> {
    if !repo_root.exists() || !repo_root.is_dir() {
        return Err(LedgerError::InvalidRepoPath(
            repo_root.display().to_string(),
        ));
    }

    let ignore_set: BTreeSet<&str> = options.ignore_dirs.iter().map(String::as_str).collect();
    let mut paths = Vec::new();
    let max_bytes_u64 = options.max_file_bytes as u64;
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
        // Pre-filter unsupported extensions BEFORE calling stat or opening files!
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let ext_lower = ext.to_ascii_lowercase();
        if !is_supported_ext(&ext_lower) {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.file_type().is_symlink() || meta.len() > max_bytes_u64 {
                continue;
            }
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

    // Extract files in parallel; `rayon::IndexedParallelIterator::collect()` preserves exact input order.
    let outputs: Vec<Option<FileExtractOutput>> = paths
        .par_iter()
        .map(|(rel, abs, ext_lower)| {
            let content = read_regular_file_bounded(abs, max_bytes_u64)?;
            Some(extract_single_file(rel, ext_lower, &content))
        })
        .collect();

    let mut ctx = ExtractorState::new(commit_sha.into());
    for out in outputs.into_iter().flatten() {
        ctx.merge_file_output(out);
    }

    Ok(ctx.finalize())
}

fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = File::open(path).ok()?;
    // Re-verify opened fd is a regular file (defends against FIFO/device swap).
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() {
        return None;
    }
    let cap = fd_meta.len().min(max_bytes) as usize;
    let mut bytes = Vec::with_capacity(cap);
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut bytes).ok()?;
    if (bytes.len() as u64) > max_bytes {
        return None;
    }
    String::from_utf8(bytes).ok()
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

pub(crate) struct PendingRoute {
    pub(crate) entry: SbmEntry,
    pub(crate) handler_name: Option<String>,
    pub(crate) handler_node_id: Option<String>,
    pub(crate) barrier_names: Vec<String>,
    pub(crate) file: String,
}

struct FileExtractOutput {
    pending_routes: Vec<PendingRoute>,
    barriers: Vec<ExtractedBarrierDetail>,
    sinks: Vec<ExtractedSinkDetail>,
    functions: Vec<ExtractedFunction>,
    opaque_escapes: Vec<SbmOpaqueEscape>,
    node_escapes: Vec<(String, String)>,
    files_scanned: usize,
}

pub(crate) struct FileExtractor {
    pub(crate) pending_routes: Vec<PendingRoute>,
    pub(crate) barriers: Vec<ExtractedBarrierDetail>,
    pub(crate) sinks: Vec<ExtractedSinkDetail>,
    pub(crate) functions: Vec<ExtractedFunction>,
    pub(crate) opaque_escapes: Vec<SbmOpaqueEscape>,
    pub(crate) node_escapes: Vec<(String, String)>,
    pub(crate) files_scanned: usize,
    seen_sink_ids: BTreeSet<String>,
    seen_barrier_ids: BTreeSet<String>,
    seen_escape_ids: BTreeSet<String>,
}

impl FileExtractor {
    fn new() -> Self {
        Self {
            pending_routes: Vec::new(),
            barriers: Vec::new(),
            sinks: Vec::new(),
            functions: Vec::new(),
            opaque_escapes: Vec::new(),
            node_escapes: Vec::new(),
            files_scanned: 0,
            seen_sink_ids: BTreeSet::new(),
            seen_barrier_ids: BTreeSet::new(),
            seen_escape_ids: BTreeSet::new(),
        }
    }

    fn into_output(self) -> FileExtractOutput {
        FileExtractOutput {
            pending_routes: self.pending_routes,
            barriers: self.barriers,
            sinks: self.sinks,
            functions: self.functions,
            opaque_escapes: self.opaque_escapes,
            node_escapes: self.node_escapes,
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

                // Detect opaque / dynamic escapes (`eval`, `exec`, `Function(`, `getattr`, `reflect`)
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

fn extract_single_file(rel: &str, ext: &str, content: &str) -> FileExtractOutput {
    let mut state = FileExtractor::new();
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

struct ExtractorState {
    commit_sha: String,
    entries: Vec<SbmEntry>,
    pending_routes: Vec<PendingRoute>,
    barriers: Vec<ExtractedBarrierDetail>,
    sinks: Vec<ExtractedSinkDetail>,
    functions: Vec<ExtractedFunction>,
    opaque_escapes: Vec<SbmOpaqueEscape>,
    node_escapes: Vec<(String, String)>,
    files_scanned: usize,
    seen_sink_ids: BTreeSet<String>,
    seen_barrier_ids: BTreeSet<String>,
    seen_escape_ids: BTreeSet<String>,
}

impl ExtractorState {
    fn new(commit_sha: String) -> Self {
        Self {
            commit_sha,
            entries: Vec::new(),
            pending_routes: Vec::new(),
            barriers: Vec::new(),
            sinks: Vec::new(),
            functions: Vec::new(),
            opaque_escapes: Vec::new(),
            node_escapes: Vec::new(),
            files_scanned: 0,
            seen_sink_ids: BTreeSet::new(),
            seen_barrier_ids: BTreeSet::new(),
            seen_escape_ids: BTreeSet::new(),
        }
    }

    fn merge_file_output(&mut self, out: FileExtractOutput) {
        self.files_scanned += out.files_scanned;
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

    fn finalize(mut self) -> ExtractedGraph {
        // Index functions by short name and by (file, name)
        let mut fn_by_file_name: BTreeMap<(String, String), String> = BTreeMap::new();
        let mut fn_by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for f in &self.functions {
            fn_by_file_name.insert((f.file.clone(), f.name.clone()), f.id.clone());
            fn_by_name
                .entry(f.name.clone())
                .or_default()
                .push(f.id.clone());
        }

        // Index extracted barrier definitions by short name
        let mut barrier_by_name: BTreeMap<String, String> = BTreeMap::new();
        for b in &self.barriers {
            barrier_by_name
                .entry(b.name.clone())
                .or_insert_with(|| b.barrier.id.clone());
        }

        // Helper to resolve or synthesize an external framework barrier ID
        let resolve_or_synth_barrier = |name: &str,
                                        file: &str,
                                        barriers: &mut Vec<ExtractedBarrierDetail>,
                                        seen: &mut BTreeSet<String>,
                                        bmap: &mut BTreeMap<String, String>|
         -> String {
            if let Some(existing) = bmap.get(name) {
                return existing.clone();
            }
            let id = format!("barrier::framework::{name}");
            if seen.insert(id.clone()) {
                barriers.push(ExtractedBarrierDetail {
                    barrier: SbmBarrier {
                        id: id.clone(),
                        kind: "FRAMEWORK_AUTH_GUARD".to_string(),
                        ast_digest: compute_barrier_ast_digest(name),
                        policy_digest: compute_barrier_policy_digest(None),
                    },
                    name: name.to_string(),
                    file: file.to_string(),
                    line: 1,
                    raw_body: name.to_string(),
                });
            }
            bmap.insert(name.to_string(), id.clone());
            id
        };

        // 1. Link call edges and inline barrier calls for every extracted function
        let mut call_edges_set: BTreeSet<CallEdge> = BTreeSet::new();
        for f in &mut self.functions {
            let names_copy = f.barrier_names.clone();
            for bname in &names_copy {
                let bid = resolve_or_synth_barrier(
                    bname,
                    &f.file,
                    &mut self.barriers,
                    &mut self.seen_barrier_ids,
                    &mut barrier_by_name,
                );
                if !f.attached_barriers.contains(&bid) {
                    f.attached_barriers.push(bid);
                }
            }

            for (callee_name, line_no) in &f.raw_callees {
                if let Some(bid) = barrier_by_name.get(callee_name) {
                    if !f.is_barrier_def && !f.attached_barriers.contains(bid) {
                        f.attached_barriers.push(bid.clone());
                    }
                    if !f.barrier_names.contains(callee_name) {
                        f.barrier_names.push(callee_name.clone());
                    }
                } else if is_barrier_function_name(callee_name) && !f.is_barrier_def {
                    let bid = resolve_or_synth_barrier(
                        callee_name,
                        &f.file,
                        &mut self.barriers,
                        &mut self.seen_barrier_ids,
                        &mut barrier_by_name,
                    );
                    if !f.attached_barriers.contains(&bid) {
                        f.attached_barriers.push(bid);
                    }
                    if !f.barrier_names.contains(callee_name) {
                        f.barrier_names.push(callee_name.clone());
                    }
                }

                if let Some(target_id) = fn_by_file_name.get(&(f.file.clone(), callee_name.clone()))
                {
                    if target_id != &f.id {
                        call_edges_set.insert(CallEdge {
                            caller: f.id.clone(),
                            callee: target_id.clone(),
                            file: f.file.clone(),
                            line: *line_no,
                        });
                    }
                } else if let Some(targets) = fn_by_name.get(callee_name) {
                    for target_id in targets {
                        if target_id != &f.id {
                            call_edges_set.insert(CallEdge {
                                caller: f.id.clone(),
                                callee: target_id.clone(),
                                file: f.file.clone(),
                                line: *line_no,
                            });
                        }
                    }
                }
            }
        }

        // 2. Resolve pending routes -> entries & entry_bindings
        let mut entry_bindings = Vec::new();
        let mut seen_entry_ids: BTreeSet<String> = BTreeSet::new();
        let mut handler_ids_marked_route: BTreeSet<String> = BTreeSet::new();

        for pr in self.pending_routes {
            let entry_id = pr.entry.id.clone();
            if seen_entry_ids.insert(entry_id.clone()) {
                self.entries.push(pr.entry);
            }

            let handler_node_id = pr
                .handler_node_id
                .or_else(|| {
                    pr.handler_name.as_ref().and_then(|name| {
                        fn_by_file_name
                            .get(&(pr.file.clone(), name.clone()))
                            .cloned()
                            .or_else(|| fn_by_name.get(name).and_then(|v| v.first().cloned()))
                    })
                })
                .unwrap_or_else(|| format!("node::{entry_id}"));

            handler_ids_marked_route.insert(handler_node_id.clone());

            let mut resolved_barriers = Vec::new();
            for bname in &pr.barrier_names {
                let bid = resolve_or_synth_barrier(
                    bname,
                    &pr.file,
                    &mut self.barriers,
                    &mut self.seen_barrier_ids,
                    &mut barrier_by_name,
                );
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

        ExtractedGraph {
            commit_sha: self.commit_sha,
            entries: self.entries,
            entry_bindings,
            barriers: self.barriers,
            sinks: self.sinks,
            functions: self.functions,
            call_edges: call_edges_set.into_iter().collect(),
            opaque_escapes: self.opaque_escapes,
            node_escapes: self.node_escapes,
            files_scanned: self.files_scanned,
        }
    }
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
