//! Brownfield Polyglot Security-Boundary Manifest (`SBM/v1`) Extractor (`extractor.rs`).
//!
//! Deterministic, zero-LLM static scanner extracting security-boundary entities and call graphs
//! from polyglot repositories:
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

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;
use std::sync::OnceLock;

use ironforge_protocol::{blake3_digest, SbmBarrier, SbmEntry, SbmOpaqueEscape, SbmSink, SinkTier};
use regex::Regex;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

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

/// Three-level sensitivity classification mapped onto [`SinkTier`].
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

/// Scans a repository directory deterministically and returns an [`ExtractedGraph`].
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
        if let Ok(meta) = fs::symlink_metadata(path) {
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
        paths.push((rel, path.to_path_buf()));
    }

    // Sort paths deterministically for bit-for-bit reproducible manifests.
    paths.sort_by(|a, b| a.0.cmp(&b.0));

    let mut ctx = ExtractorState::new(commit_sha.into());
    for (rel, abs) in paths {
        let Some(ext) = abs.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let ext_lower = ext.to_ascii_lowercase();
        let supported = matches!(
            ext_lower.as_str(),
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
        );
        if !supported {
            continue;
        }
        let Some(content) = read_regular_file_bounded(&abs, max_bytes_u64) else {
            continue;
        };
        ctx.scan_file(&rel, &ext_lower, &content);
    }

    Ok(ctx.finalize())
}

fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    // Re-verify opened fd is a regular file (defends against FIFO/device swap).
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut bytes).ok()?;
    if (bytes.len() as u64) > max_bytes {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Extracts an [`ExtractedGraph`] directly from an in-memory map of `(repo_relative_path -> content)`.
/// Useful for deterministic CI diff evaluation and unit tests without temporary files.
#[must_use]
pub fn extract_from_memory(
    commit_sha: impl Into<String>,
    files: &BTreeMap<String, String>,
) -> ExtractedGraph {
    let mut ctx = ExtractorState::new(commit_sha.into());
    for (rel, content) in files {
        let ext_lower = Path::new(rel)
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        ctx.scan_file(rel, &ext_lower, content);
    }
    ctx.finalize()
}

fn is_test_path(rel: &str) -> bool {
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

struct PendingRoute {
    entry: SbmEntry,
    handler_name: Option<String>,
    handler_node_id: Option<String>,
    barrier_names: Vec<String>,
    file: String,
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

    fn scan_file(&mut self, rel: &str, ext: &str, content: &str) {
        match ext {
            "py" => {
                self.files_scanned += 1;
                self.scan_python(rel, content);
            }
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
                self.files_scanned += 1;
                self.scan_ts_js(rel, content);
            }
            "rs" => {
                self.files_scanned += 1;
                self.scan_rust(rel, content);
            }
            "go" => {
                self.files_scanned += 1;
                self.scan_go(rel, content);
            }
            "tf" => {
                self.files_scanned += 1;
                self.scan_terraform(rel, content);
            }
            "yaml" | "yml" => {
                if looks_like_openapi(rel, content) {
                    self.files_scanned += 1;
                    self.scan_openapi_yaml(rel, content);
                } else if looks_like_k8s(content) {
                    self.files_scanned += 1;
                    self.scan_k8s_yaml(rel, content);
                }
            }
            "json" if looks_like_openapi(rel, content) => {
                self.files_scanned += 1;
                self.scan_openapi_json(rel, content);
            }
            _ => {}
        }
    }

    fn add_barrier(&mut self, detail: ExtractedBarrierDetail) -> String {
        let id = detail.barrier.id.clone();
        if self.seen_barrier_ids.insert(id.clone()) {
            self.barriers.push(detail);
        }
        id
    }

    fn add_sink(&mut self, detail: ExtractedSinkDetail) -> String {
        let id = detail.sink.id.clone();
        if self.seen_sink_ids.insert(id.clone()) {
            self.sinks.push(detail);
        }
        id
    }

    fn add_escape(&mut self, escape: SbmOpaqueEscape, node_id: Option<&str>) -> String {
        let id = escape.id.clone();
        if self.seen_escape_ids.insert(id.clone()) {
            self.opaque_escapes.push(escape);
        }
        if let Some(nid) = node_id {
            self.node_escapes.push((nid.to_string(), id.clone()));
        }
        id
    }

    // -------------------------------------------------------------------------
    // Python (FastAPI / Flask / Django / MCP)
    // -------------------------------------------------------------------------
    fn scan_python(&mut self, rel: &str, content: &str) {
        let lines: Vec<&str> = content.lines().collect();
        let mut sanitizer = LineSanitizer::new(SourceLanguage::Python);
        let mut i = 0;

        while i < lines.len() {
            let (code_no_comments, code_no_strings) = sanitizer.sanitize_line(lines[i]);
            let trimmed_code = code_no_comments.trim();
            let trimmed_no_str = code_no_strings.trim();

            if trimmed_no_str.is_empty() {
                i += 1;
                continue;
            }

            // Django `path("route/", view_fn)` / `re_path(...)` (must appear in real code, not strings/comments)
            if trimmed_no_str.contains("path(") {
                if let Some(re) = re_django_path() {
                    if let Some(caps) = re.captures(trimmed_code) {
                        let raw_path = caps.get(1).map(|m| m.as_str()).unwrap_or("/");
                        let view = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                        let route = format!("ANY /{}", raw_path.trim_start_matches('/'));
                        let entry_id = make_entry_id(rel, &route);
                        let entry = SbmEntry {
                            id: entry_id,
                            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                            route,
                            file: rel.to_string(),
                        };
                        self.pending_routes.push(PendingRoute {
                            entry,
                            handler_name: Some(view.rsplit('.').next().unwrap_or(view).to_string()),
                            handler_node_id: None,
                            barrier_names: Vec::new(),
                            file: rel.to_string(),
                        });
                    }
                }
            }

            // Collect contiguous (including multi-line balanced-paren) decorators before `def` / `async def`
            if trimmed_code.starts_with('@') {
                let dec_start = i;
                let mut dec_sanitizer = LineSanitizer::new(SourceLanguage::Python);
                let mut decorators = Vec::new();
                let mut j = i;
                while j < lines.len() {
                    let (nc, ns) = dec_sanitizer.sanitize_line(lines[j]);
                    let tc = nc.trim();
                    if tc.is_empty() {
                        j += 1;
                        continue;
                    }
                    if !tc.starts_with('@') {
                        break;
                    }
                    let mut full_dec = tc.to_string();
                    let mut paren_depth = paren_delta(&ns);
                    j += 1;
                    while paren_depth > 0 && j < lines.len() {
                        let (nc2, ns2) = dec_sanitizer.sanitize_line(lines[j]);
                        paren_depth += paren_delta(&ns2);
                        let tc2 = nc2.trim();
                        if !tc2.is_empty() {
                            full_dec.push(' ');
                            full_dec.push_str(tc2);
                        }
                        j += 1;
                    }
                    decorators.push(full_dec);
                }

                if j < lines.len() {
                    if let Some((fn_name, fn_line, body, sig_header, next_idx)) =
                        extract_python_def(&lines, j)
                    {
                        self.process_python_function(
                            rel,
                            &fn_name,
                            fn_line,
                            &body,
                            &decorators,
                            &sig_header,
                        );
                        for line in &lines[dec_start + 1..next_idx] {
                            let _ = sanitizer.sanitize_line(line);
                        }
                        i = next_idx;
                        continue;
                    }
                }
                i = dec_start + 1;
                continue;
            }

            // Undecorated `def` / `async def`
            if let Some((fn_name, fn_line, body, sig_header, next_idx)) =
                extract_python_def(&lines, i)
            {
                self.process_python_function(rel, &fn_name, fn_line, &body, &[], &sig_header);
                for line in &lines[i + 1..next_idx] {
                    let _ = sanitizer.sanitize_line(line);
                }
                i = next_idx;
                continue;
            }

            i += 1;
        }
    }

    fn process_python_function(
        &mut self,
        rel: &str,
        fn_name: &str,
        fn_line: u32,
        body: &str,
        decorators: &[String],
        sig_header: &str,
    ) {
        let fn_id = format!("fn::{rel}::{fn_name}");
        let mut route_spec: Option<String> = None;
        let mut barrier_names = Vec::new();
        let mut async_consumes = Vec::new();

        for dec in decorators {
            if let Some(route) = parse_python_route_decorator(dec, fn_name) {
                route_spec = Some(route);
            }
            extract_python_depends_barriers(dec, &mut barrier_names);
            if let Some(b) = parse_python_auth_decorator(dec) {
                barrier_names.push(b);
            }
            extract_async_consume_topics(dec, &mut async_consumes);
        }
        extract_python_depends_barriers(sig_header, &mut barrier_names);

        let is_barrier_def = is_barrier_function_name(fn_name);
        if is_barrier_def {
            let barrier_id = format!("barrier::{rel}::{fn_name}");
            let ast_digest = compute_barrier_ast_digest(body);
            let policy_digest = compute_barrier_policy_digest(None);
            self.add_barrier(ExtractedBarrierDetail {
                barrier: SbmBarrier {
                    id: barrier_id,
                    kind: "AUTHZ_GUARD".to_string(),
                    ast_digest,
                    policy_digest,
                },
                name: fn_name.to_string(),
                file: rel.to_string(),
                line: fn_line,
                raw_body: body.to_string(),
            });
        }

        let mut func = self.analyze_function_body(
            fn_id.clone(),
            fn_name.to_string(),
            rel,
            fn_line,
            SourceLanguage::Python,
            body,
            is_barrier_def,
            route_spec.is_some(),
        );
        func.barrier_names.extend(barrier_names.clone());
        func.async_consumes.extend(async_consumes);
        self.functions.push(func);

        if let Some(route) = route_spec {
            let entry_id = make_entry_id(rel, &route);
            self.pending_routes.push(PendingRoute {
                entry: SbmEntry {
                    id: entry_id,
                    trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                    route,
                    file: rel.to_string(),
                },
                handler_name: Some(fn_name.to_string()),
                handler_node_id: Some(fn_id),
                barrier_names,
                file: rel.to_string(),
            });
        }
    }

    // -------------------------------------------------------------------------
    // TypeScript / JavaScript (Express / Fastify / Next.js / MCP)
    // -------------------------------------------------------------------------
    fn scan_ts_js(&mut self, rel: &str, content: &str) {
        let lines: Vec<&str> = content.lines().collect();
        let mut sanitizer = LineSanitizer::new(SourceLanguage::TypeScriptJavaScript);

        // 1. Named functions & arrow functions
        let mut i = 0;
        while i < lines.len() {
            let (code_no_comments, code_no_strings) = sanitizer.sanitize_line(lines[i]);
            let trimmed_code = code_no_comments.trim();
            let trimmed_no_str = code_no_strings.trim();

            if trimmed_no_str.is_empty() {
                i += 1;
                continue;
            }

            if let Some((fn_name, fn_line, body, next_idx)) =
                extract_ts_function(&lines, i, trimmed_no_str)
            {
                let fn_id = format!("fn::{rel}::{fn_name}");
                let is_nextjs_route = is_nextjs_api_route(rel)
                    && matches!(
                        fn_name.as_str(),
                        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "handler"
                    );
                let is_barrier_def = !is_nextjs_route && is_barrier_function_name(&fn_name);
                if is_barrier_def {
                    let barrier_id = format!("barrier::{rel}::{fn_name}");
                    self.add_barrier(ExtractedBarrierDetail {
                        barrier: SbmBarrier {
                            id: barrier_id,
                            kind: "AUTHZ_MIDDLEWARE".to_string(),
                            ast_digest: compute_barrier_ast_digest(&body),
                            policy_digest: compute_barrier_policy_digest(None),
                        },
                        name: fn_name.clone(),
                        file: rel.to_string(),
                        line: fn_line,
                        raw_body: body.clone(),
                    });
                }
                let func = self.analyze_function_body(
                    fn_id.clone(),
                    fn_name.clone(),
                    rel,
                    fn_line,
                    SourceLanguage::TypeScriptJavaScript,
                    &body,
                    is_barrier_def,
                    is_nextjs_route,
                );
                self.functions.push(func);

                if is_nextjs_route {
                    let route = format!(
                        "{} {}",
                        fn_name.to_ascii_uppercase(),
                        nextjs_route_path(rel)
                    );
                    let entry_id = make_entry_id(rel, &route);
                    self.pending_routes.push(PendingRoute {
                        entry: SbmEntry {
                            id: entry_id,
                            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                            route,
                            file: rel.to_string(),
                        },
                        handler_name: Some(fn_name),
                        handler_node_id: Some(fn_id),
                        barrier_names: Vec::new(),
                        file: rel.to_string(),
                    });
                }

                for line in &lines[i + 1..next_idx] {
                    let _ = sanitizer.sanitize_line(line);
                }
                i = next_idx;
                continue;
            }

            // 2. Express / Fastify route registrations: `app.post("/path", authMw, handler)` or inline arrow
            if re_express_route().is_some_and(|re| re.is_match(trimmed_no_str)) {
                if let Some(re) = re_express_route() {
                    if let Some(caps) = re.captures(trimmed_code) {
                        let method = caps
                            .get(1)
                            .map(|m| m.as_str().to_ascii_uppercase())
                            .unwrap_or_else(|| "ANY".to_string());
                        let path = caps.get(2).map(|m| m.as_str()).unwrap_or("/");
                        let rest = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                        let route = format!("{method} {path}");
                        let entry_id = make_entry_id(rel, &route);
                        let line_no = (i + 1) as u32;

                        let (barriers, named_handler, has_inline_body) =
                            parse_express_route_args(rest);

                        if has_inline_body {
                            let inline_has_brace = inline_handler_opens_brace(
                                trimmed_no_str,
                                &lines,
                                i,
                                SourceLanguage::TypeScriptJavaScript,
                            );
                            let (body, end_idx) = if inline_has_brace {
                                extract_brace_block(&lines, i, false)
                            } else {
                                (lines[i].to_string(), i + 1)
                            };
                            let synth_name = format!("route_handler_L{line_no}");
                            let synth_id = format!("fn::{rel}::{synth_name}");
                            let mut func = self.analyze_function_body(
                                synth_id.clone(),
                                synth_name,
                                rel,
                                line_no,
                                SourceLanguage::TypeScriptJavaScript,
                                &body,
                                false,
                                true,
                            );
                            func.barrier_names.extend(barriers.clone());
                            self.functions.push(func);
                            self.pending_routes.push(PendingRoute {
                                entry: SbmEntry {
                                    id: entry_id,
                                    trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                    route,
                                    file: rel.to_string(),
                                },
                                handler_name: None,
                                handler_node_id: Some(synth_id),
                                barrier_names: barriers,
                                file: rel.to_string(),
                            });
                            let next_i = end_idx.max(i + 1);
                            for line in &lines[i + 1..next_i] {
                                let _ = sanitizer.sanitize_line(line);
                            }
                            i = next_i;
                            continue;
                        } else {
                            self.pending_routes.push(PendingRoute {
                                entry: SbmEntry {
                                    id: entry_id,
                                    trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                    route,
                                    file: rel.to_string(),
                                },
                                handler_name: named_handler,
                                handler_node_id: None,
                                barrier_names: barriers,
                                file: rel.to_string(),
                            });
                        }
                    }
                }
            }

            // 3. MCP TypeScript SDK: `server.tool("tool_name", ...)` / `registerTool(...)`
            if re_mcp_ts_tool().is_some_and(|re| re.is_match(trimmed_no_str)) {
                if let Some(re) = re_mcp_ts_tool() {
                    if let Some(caps) = re.captures(trimmed_code) {
                        let tool_name = caps.get(1).map(|m| m.as_str()).unwrap_or("unknown");
                        let route = format!("MCP {tool_name}");
                        let entry_id = make_entry_id(rel, &route);
                        let line_no = (i + 1) as u32;
                        let has_brace = has_inline_brace_in_call(
                            &lines,
                            i,
                            SourceLanguage::TypeScriptJavaScript,
                        );
                        let (body, end_idx) = if has_brace {
                            extract_brace_block(&lines, i, false)
                        } else {
                            (lines[i].to_string(), i + 1)
                        };
                        let synth_name = format!("mcp_tool_{tool_name}");
                        let synth_id = format!("fn::{rel}::{synth_name}");
                        let func = self.analyze_function_body(
                            synth_id.clone(),
                            synth_name,
                            rel,
                            line_no,
                            SourceLanguage::TypeScriptJavaScript,
                            &body,
                            false,
                            true,
                        );
                        self.functions.push(func);
                        self.pending_routes.push(PendingRoute {
                            entry: SbmEntry {
                                id: entry_id,
                                trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                route,
                                file: rel.to_string(),
                            },
                            handler_name: None,
                            handler_node_id: Some(synth_id),
                            barrier_names: Vec::new(),
                            file: rel.to_string(),
                        });
                        let next_i = end_idx.max(i + 1);
                        for line in &lines[i + 1..next_i] {
                            let _ = sanitizer.sanitize_line(line);
                        }
                        i = next_i;
                        continue;
                    }
                }
            }

            i += 1;
        }
    }

    // -------------------------------------------------------------------------
    // Rust (Axum / Actix-web / MCP macros)
    // -------------------------------------------------------------------------
    fn scan_rust(&mut self, rel: &str, content: &str) {
        let lines: Vec<&str> = content.lines().collect();

        // Pass 1: Capture all Axum `.route(...)` registrations anywhere in non-test code
        // (including inside `fn router()` / `fn main()`).
        let mut p1_san = LineSanitizer::new(SourceLanguage::Rust);
        let mut r_idx = 0;
        while r_idx < lines.len() {
            let (code_no_comments, code_no_strings) = p1_san.sanitize_line(lines[r_idx]);
            let trimmed_code = code_no_comments.trim();
            let trimmed_no_str = code_no_strings.trim();

            if trimmed_no_str.is_empty() {
                r_idx += 1;
                continue;
            }
            if trimmed_code.starts_with("#[cfg(test)]") {
                let next_idx = skip_rust_cfg_test_item(&lines, r_idx);
                for line in &lines[r_idx + 1..next_idx] {
                    let _ = p1_san.sanitize_line(line);
                }
                r_idx = next_idx;
                continue;
            }
            if trimmed_no_str.contains(".route(") {
                if let Some(re) = re_axum_route() {
                    for caps in re.captures_iter(trimmed_code) {
                        let path = caps.get(1).map(|m| m.as_str()).unwrap_or("/");
                        let method = caps
                            .get(2)
                            .map(|m| m.as_str().to_ascii_uppercase())
                            .unwrap_or_else(|| "ANY".to_string());
                        let handler = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                        let route = format!("{method} {path}");
                        let entry_id = make_entry_id(rel, &route);
                        let mut barriers = Vec::new();
                        if let Some(re_layer) = re_axum_layer() {
                            if let Some(lcaps) = re_layer.captures(trimmed_code) {
                                if let Some(m) = lcaps.get(1) {
                                    barriers.push(m.as_str().to_string());
                                }
                            } else if let Some(next_line) = lines.get(r_idx + 1) {
                                let next_trim = next_line.trim();
                                if next_trim.starts_with(".layer(")
                                    || next_trim.starts_with(".route_layer(")
                                {
                                    if let Some(lcaps) = re_layer.captures(next_trim) {
                                        if let Some(m) = lcaps.get(1) {
                                            barriers.push(m.as_str().to_string());
                                        }
                                    }
                                }
                            }
                        }
                        self.pending_routes.push(PendingRoute {
                            entry: SbmEntry {
                                id: entry_id,
                                trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                route,
                                file: rel.to_string(),
                            },
                            handler_name: Some(
                                handler.rsplit("::").next().unwrap_or(handler).to_string(),
                            ),
                            handler_node_id: None,
                            barrier_names: barriers,
                            file: rel.to_string(),
                        });
                    }
                }
            }
            r_idx += 1;
        }

        // Pass 2: Extract Rust function definitions, Actix/MCP route attributes, and barriers.
        let mut p2_san = LineSanitizer::new(SourceLanguage::Rust);
        let mut i = 0;
        while i < lines.len() {
            let (code_no_comments, code_no_strings) = p2_san.sanitize_line(lines[i]);
            let trimmed_code = code_no_comments.trim();
            let trimmed_no_str = code_no_strings.trim();

            if trimmed_no_str.is_empty() {
                i += 1;
                continue;
            }

            // Skip `#[cfg(test)]` items cleanly without swallowing following production functions
            if trimmed_code.starts_with("#[cfg(test)]") {
                let next_idx = skip_rust_cfg_test_item(&lines, i);
                for line in &lines[i + 1..next_idx] {
                    let _ = p2_san.sanitize_line(line);
                }
                i = next_idx;
                continue;
            }

            // Collect Actix / MCP attributes before `fn` (allowing doc comments and blank lines between)
            let mut attrs = Vec::new();
            let attr_start = i;
            let mut j = i;
            if trimmed_code.starts_with("#[") {
                let mut attr_san = LineSanitizer::new(SourceLanguage::Rust);
                while j < lines.len() {
                    let (nc, ns) = attr_san.sanitize_line(lines[j]);
                    let tc = nc.trim();
                    if tc.starts_with("#[") {
                        attrs.push(tc.to_string());
                        j += 1;
                    } else if ns.trim().is_empty() {
                        // Blank or comment/doc-comment line between attribute and `fn`
                        j += 1;
                    } else {
                        break;
                    }
                }
            }
            if j < lines.len() {
                let fn_trimmed = if j == i {
                    trimmed_code.to_string()
                } else {
                    let mut tmp_san = LineSanitizer::new(SourceLanguage::Rust);
                    tmp_san.sanitize_line(lines[j]).0.trim().to_string()
                };
                if let Some((fn_name, fn_line, body, next_idx)) =
                    extract_rust_fn(&lines, j, &fn_trimmed)
                {
                    let fn_id = format!("fn::{rel}::{fn_name}");
                    let mut route_spec: Option<String> = None;
                    let mut barriers = Vec::new();

                    for attr in &attrs {
                        if let Some(r) = parse_actix_attr(attr, &fn_name) {
                            route_spec = Some(r);
                        }
                        if attr.contains("protect(") || attr.contains("require_auth") {
                            barriers.push("actix_protect".to_string());
                        }
                    }

                    // Check Rust extractor-based auth parameters across the FULL function signature
                    // (before the opening `{`), supporting multi-line parameter lists.
                    let sig_header = body.split('{').next().unwrap_or(&body);
                    for extractor_guard in [
                        "AdminUser",
                        "AuthUser",
                        "AuthenticatedUser",
                        "VerifiedClaims",
                        "RequireAuth",
                    ] {
                        if sig_header.contains(extractor_guard) {
                            barriers.push(extractor_guard.to_string());
                        }
                    }

                    let is_barrier_def = is_barrier_function_name(&fn_name);
                    if is_barrier_def {
                        let barrier_id = format!("barrier::{rel}::{fn_name}");
                        self.add_barrier(ExtractedBarrierDetail {
                            barrier: SbmBarrier {
                                id: barrier_id,
                                kind: "AUTHZ_GUARD".to_string(),
                                ast_digest: compute_barrier_ast_digest(&body),
                                policy_digest: compute_barrier_policy_digest(None),
                            },
                            name: fn_name.clone(),
                            file: rel.to_string(),
                            line: fn_line,
                            raw_body: body.clone(),
                        });
                    }

                    let mut func = self.analyze_function_body(
                        fn_id.clone(),
                        fn_name.clone(),
                        rel,
                        fn_line,
                        SourceLanguage::Rust,
                        &body,
                        is_barrier_def,
                        route_spec.is_some(),
                    );
                    func.barrier_names.extend(barriers.clone());
                    self.functions.push(func);

                    if let Some(route) = route_spec {
                        let entry_id = make_entry_id(rel, &route);
                        self.pending_routes.push(PendingRoute {
                            entry: SbmEntry {
                                id: entry_id,
                                trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                route,
                                file: rel.to_string(),
                            },
                            handler_name: Some(fn_name),
                            handler_node_id: Some(fn_id),
                            barrier_names: barriers,
                            file: rel.to_string(),
                        });
                    }

                    for line in &lines[attr_start + 1..next_idx] {
                        let _ = p2_san.sanitize_line(line);
                    }
                    i = next_idx;
                    continue;
                }
            }

            i = attr_start + 1;
        }
    }

    // -------------------------------------------------------------------------
    // Go (net/http, Gin, Echo, Chi)
    // -------------------------------------------------------------------------
    fn scan_go(&mut self, rel: &str, content: &str) {
        let lines: Vec<&str> = content.lines().collect();

        // Pass 1: Capture all `HandleFunc` and Gin/Echo route registrations anywhere in the file
        // (typically inside `func main()` / `func setup(r *gin.Engine)`).
        let mut p1_san = LineSanitizer::new(SourceLanguage::Go);
        for (idx, line) in lines.iter().enumerate() {
            let (code_no_comments, code_no_strings) = p1_san.sanitize_line(line);
            let trimmed_code = code_no_comments.trim();
            let trimmed_no_str = code_no_strings.trim();
            if trimmed_no_str.is_empty() {
                continue;
            }
            if trimmed_no_str.contains(".HandleFunc(") {
                if let Some(re) = re_go_handle_func() {
                    if let Some(caps) = re.captures(trimmed_code) {
                        let raw_path = caps.get(1).map(|m| m.as_str()).unwrap_or("/");
                        let handler = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                        let route = if raw_path.contains(' ') {
                            raw_path.to_string()
                        } else {
                            format!("ANY {raw_path}")
                        };
                        let entry_id = make_entry_id(rel, &route);
                        let is_inline_anon = handler == "func"
                            && has_inline_brace_in_call(&lines, idx, SourceLanguage::Go);
                        if is_inline_anon {
                            let line_no = (idx + 1) as u32;
                            let (body, _) = extract_brace_block(&lines, idx, false);
                            let synth_name = format!("go_handler_L{line_no}");
                            let synth_id = format!("fn::{rel}::{synth_name}");
                            let func = self.analyze_function_body(
                                synth_id.clone(),
                                synth_name,
                                rel,
                                line_no,
                                SourceLanguage::Go,
                                &body,
                                false,
                                true,
                            );
                            self.functions.push(func);
                            self.pending_routes.push(PendingRoute {
                                entry: SbmEntry {
                                    id: entry_id,
                                    trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                    route,
                                    file: rel.to_string(),
                                },
                                handler_name: None,
                                handler_node_id: Some(synth_id),
                                barrier_names: Vec::new(),
                                file: rel.to_string(),
                            });
                        } else {
                            self.pending_routes.push(PendingRoute {
                                entry: SbmEntry {
                                    id: entry_id,
                                    trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                    route,
                                    file: rel.to_string(),
                                },
                                handler_name: Some(
                                    handler.rsplit('.').next().unwrap_or(handler).to_string(),
                                ),
                                handler_node_id: None,
                                barrier_names: Vec::new(),
                                file: rel.to_string(),
                            });
                        }
                    }
                }
            }

            if re_go_gin_route().is_some_and(|re| re.is_match(trimmed_no_str)) {
                if let Some(re) = re_go_gin_route() {
                    if let Some(caps) = re.captures(trimmed_code) {
                        let method = caps
                            .get(1)
                            .map(|m| m.as_str().to_ascii_uppercase())
                            .unwrap_or_else(|| "ANY".to_string());
                        let path = caps.get(2).map(|m| m.as_str()).unwrap_or("/");
                        let rest = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                        let route = format!("{method} {path}");
                        let entry_id = make_entry_id(rel, &route);
                        let (barriers, named_handler, has_inline) = parse_express_route_args(rest);
                        if has_inline && has_inline_brace_in_call(&lines, idx, SourceLanguage::Go) {
                            let line_no = (idx + 1) as u32;
                            let (body, _) = extract_brace_block(&lines, idx, false);
                            let synth_name = format!("gin_handler_L{line_no}");
                            let synth_id = format!("fn::{rel}::{synth_name}");
                            let mut func = self.analyze_function_body(
                                synth_id.clone(),
                                synth_name,
                                rel,
                                line_no,
                                SourceLanguage::Go,
                                &body,
                                false,
                                true,
                            );
                            func.barrier_names.extend(barriers.clone());
                            self.functions.push(func);
                            self.pending_routes.push(PendingRoute {
                                entry: SbmEntry {
                                    id: entry_id,
                                    trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                    route,
                                    file: rel.to_string(),
                                },
                                handler_name: None,
                                handler_node_id: Some(synth_id),
                                barrier_names: barriers,
                                file: rel.to_string(),
                            });
                        } else {
                            self.pending_routes.push(PendingRoute {
                                entry: SbmEntry {
                                    id: entry_id,
                                    trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                    route,
                                    file: rel.to_string(),
                                },
                                handler_name: named_handler,
                                handler_node_id: None,
                                barrier_names: barriers,
                                file: rel.to_string(),
                            });
                        }
                    }
                }
            }
        }

        // Pass 2: Extract Go function definitions & middleware barriers.
        let mut p2_san = LineSanitizer::new(SourceLanguage::Go);
        let mut i = 0;
        while i < lines.len() {
            let (code_no_comments, code_no_strings) = p2_san.sanitize_line(lines[i]);
            if code_no_strings.trim().is_empty() {
                i += 1;
                continue;
            }
            if let Some((fn_name, fn_line, body, next_idx)) =
                extract_go_func(&lines, i, code_no_comments.trim())
            {
                let fn_id = format!("fn::{rel}::{fn_name}");
                let is_barrier_def = is_barrier_function_name(&fn_name);
                if is_barrier_def {
                    let barrier_id = format!("barrier::{rel}::{fn_name}");
                    self.add_barrier(ExtractedBarrierDetail {
                        barrier: SbmBarrier {
                            id: barrier_id,
                            kind: "AUTHZ_MIDDLEWARE".to_string(),
                            ast_digest: compute_barrier_ast_digest(&body),
                            policy_digest: compute_barrier_policy_digest(None),
                        },
                        name: fn_name.clone(),
                        file: rel.to_string(),
                        line: fn_line,
                        raw_body: body.clone(),
                    });
                }
                let func = self.analyze_function_body(
                    fn_id,
                    fn_name,
                    rel,
                    fn_line,
                    SourceLanguage::Go,
                    &body,
                    is_barrier_def,
                    false,
                );
                self.functions.push(func);
                for line in &lines[i + 1..next_idx] {
                    let _ = p2_san.sanitize_line(line);
                }
                i = next_idx;
                continue;
            }
            i += 1;
        }
    }

    // -------------------------------------------------------------------------
    // Terraform HCL IaC (aws_iam_policy*, aws_iam_role*, wildcards, AssumeRole)
    // -------------------------------------------------------------------------
    fn scan_terraform(&mut self, rel: &str, content: &str) {
        let lines: Vec<&str> = content.lines().collect();
        let mut sanitizer = LineSanitizer::new(SourceLanguage::Terraform);
        let mut i = 0;

        while i < lines.len() {
            let (code_no_comments, code_no_strings) = sanitizer.sanitize_line(lines[i]);
            let trimmed = code_no_comments.trim();
            if code_no_strings.trim().is_empty() {
                i += 1;
                continue;
            }
            if let Some(re) = re_tf_block() {
                if let Some(caps) = re.captures(trimmed) {
                    let kind = caps.get(1).map(|m| m.as_str()).unwrap_or("resource");
                    let res_type = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                    let res_name = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                    let line_no = (i + 1) as u32;
                    let (block, end_idx) = extract_brace_block(&lines, i, false);

                    if res_type.starts_with("aws_iam_") || res_type.contains("iam_policy") {
                        let has_wildcard = block.contains("\"*\"")
                            || block.contains("\"iam:*\"")
                            || block.contains("sts:AssumeRole")
                            || block.contains("AdministratorAccess");
                        let resource = format!("{kind}.{res_type}.{res_name}");
                        let iac_arn = extract_arn_from_text(&block)
                            .unwrap_or_else(|| format!("terraform://{rel}#{res_type}.{res_name}"));
                        let sink_id = format!("sink::iac::{rel}::{res_type}::{res_name}");
                        let tier = if has_wildcard || res_type.contains("policy") {
                            SinkTier::Tier0Iam
                        } else {
                            SinkTier::Tier1Standard
                        };
                        let sensitivity = if tier.is_tier0() {
                            SinkSensitivityTier::Tier0
                        } else {
                            SinkSensitivityTier::Tier1
                        };
                        self.add_sink(ExtractedSinkDetail {
                            sink: SbmSink {
                                id: sink_id,
                                tier,
                                resource,
                                iac_arn,
                            },
                            category: SinkCategory::IamPolicy,
                            sensitivity,
                            file: rel.to_string(),
                            line: line_no,
                            snippet: trimmed.to_string(),
                        });
                    } else if res_type.contains("secretsmanager") || res_type.contains("kms_key") {
                        let sink_id = format!("sink::iac::{rel}::{res_type}::{res_name}");
                        self.add_sink(ExtractedSinkDetail {
                            sink: SbmSink {
                                id: sink_id,
                                tier: SinkTier::Tier0Secret,
                                resource: format!("{kind}.{res_type}.{res_name}"),
                                iac_arn: extract_arn_from_text(&block).unwrap_or_else(|| {
                                    format!("terraform://{rel}#{res_type}.{res_name}")
                                }),
                            },
                            category: SinkCategory::SecretsAccess,
                            sensitivity: SinkSensitivityTier::Tier0,
                            file: rel.to_string(),
                            line: line_no,
                            snippet: trimmed.to_string(),
                        });
                    }

                    let next_i = end_idx.max(i + 1);
                    for line in &lines[i + 1..next_i] {
                        let _ = sanitizer.sanitize_line(line);
                    }
                    i = next_i;
                    continue;
                }
            }
            i += 1;
        }
    }

    // -------------------------------------------------------------------------
    // OpenAPI / Swagger YAML & JSON
    // -------------------------------------------------------------------------
    fn scan_openapi_yaml(&mut self, rel: &str, content: &str) {
        if let Ok(val) = serde_yaml_ng::from_str::<serde_json::Value>(content) {
            self.extract_openapi_value(rel, &val);
        }
    }

    fn scan_openapi_json(&mut self, rel: &str, content: &str) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
            self.extract_openapi_value(rel, &val);
        }
    }

    fn extract_openapi_value(&mut self, rel: &str, root: &serde_json::Value) {
        let root_security = root.get("security");
        let schemes_str = root
            .get("components")
            .and_then(|c| c.get("securitySchemes"))
            .map(|v| v.to_string());

        let Some(paths) = root.get("paths").and_then(|p| p.as_object()) else {
            return;
        };

        for (path, path_item) in paths {
            let Some(ops) = path_item.as_object() else {
                continue;
            };
            for (method, op_val) in ops {
                let m_lower = method.to_ascii_lowercase();
                if !matches!(
                    m_lower.as_str(),
                    "get" | "post" | "put" | "delete" | "patch" | "options" | "head"
                ) {
                    continue;
                }
                let route = format!("{} {path}", method.to_ascii_uppercase());
                let entry_id = make_entry_id(rel, &route);
                let op_security = op_val.get("security").or(root_security);
                let mut barriers = Vec::new();

                // In OpenAPI 3.x, `security: []`, `security: [{}]`, or `security: [{ bearerAuth: [] }, {}]`
                // permit anonymous/unauthenticated access; only treat as guarded when non-empty AND
                // every security requirement object requires at least one scheme.
                if let Some(sec_arr) = op_security.and_then(|v| v.as_array()) {
                    let requires_auth = !sec_arr.is_empty()
                        && sec_arr
                            .iter()
                            .all(|req| req.as_object().is_some_and(|m| !m.is_empty()));
                    if requires_auth {
                        let barrier_name = format!("openapi_sec_{m_lower}_{}", sanitize_id(path));
                        let barrier_id = format!("barrier::{rel}::{barrier_name}");
                        let sec_text = op_security.map(|v| v.to_string()).unwrap_or_default();
                        self.add_barrier(ExtractedBarrierDetail {
                            barrier: SbmBarrier {
                                id: barrier_id,
                                kind: "OPENAPI_SECURITY".to_string(),
                                ast_digest: compute_barrier_ast_digest(&sec_text),
                                policy_digest: compute_barrier_policy_digest(
                                    schemes_str.as_deref(),
                                ),
                            },
                            name: barrier_name.clone(),
                            file: rel.to_string(),
                            line: 1,
                            raw_body: sec_text,
                        });
                        barriers.push(barrier_name);
                    }
                }

                let op_id = op_val
                    .get("operationId")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);

                self.pending_routes.push(PendingRoute {
                    entry: SbmEntry {
                        id: entry_id,
                        trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                        route,
                        file: rel.to_string(),
                    },
                    handler_name: op_id,
                    handler_node_id: None,
                    barrier_names: barriers,
                    file: rel.to_string(),
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // Kubernetes YAML (ClusterRoleBinding, ClusterRole, privileged pods, Ingress)
    // -------------------------------------------------------------------------
    fn scan_k8s_yaml(&mut self, rel: &str, content: &str) {
        use serde::Deserialize as _;
        for (doc_idx, doc) in serde_yaml_ng::Deserializer::from_str(content).enumerate() {
            let Ok(val) = serde_json::Value::deserialize(doc) else {
                continue;
            };
            let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let name = val
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("unnamed");
            let ns = val
                .get("metadata")
                .and_then(|m| m.get("namespace"))
                .and_then(|n| n.as_str())
                .unwrap_or("default");

            match kind {
                "ClusterRoleBinding" | "RoleBinding" => {
                    let role_name = val
                        .get("roleRef")
                        .and_then(|r| r.get("name"))
                        .and_then(|n| n.as_str())
                        .unwrap_or("");
                    let sink_id = format!("sink::k8s::{rel}::{kind}::{name}::{doc_idx}");
                    self.add_sink(ExtractedSinkDetail {
                        sink: SbmSink {
                            id: sink_id,
                            tier: SinkTier::Tier0Iam,
                            resource: format!("k8s:{kind}:{role_name}"),
                            iac_arn: format!("k8s://{ns}/{kind}/{name}"),
                        },
                        category: SinkCategory::IamPolicy,
                        sensitivity: SinkSensitivityTier::Tier0,
                        file: rel.to_string(),
                        line: 1,
                        snippet: format!("{kind} `{name}` -> roleRef `{role_name}`"),
                    });
                }
                "ClusterRole" | "Role" => {
                    if k8s_role_grants_wildcard_or_secrets(&val) {
                        let sink_id = format!("sink::k8s::{rel}::{kind}::{name}::{doc_idx}");
                        self.add_sink(ExtractedSinkDetail {
                            sink: SbmSink {
                                id: sink_id,
                                tier: SinkTier::Tier0Iam,
                                resource: format!("k8s:{kind}:{name}"),
                                iac_arn: format!("k8s://{ns}/{kind}/{name}"),
                            },
                            category: SinkCategory::IamPolicy,
                            sensitivity: SinkSensitivityTier::Tier0,
                            file: rel.to_string(),
                            line: 1,
                            snippet: format!("{kind} `{name}` grants wildcard or secrets access"),
                        });
                    }
                }
                "Deployment" | "Pod" | "DaemonSet" | "StatefulSet" | "Job" | "CronJob" => {
                    if json_has_true_bool_key(
                        &val,
                        &["privileged", "hostPID", "allowPrivilegeEscalation"],
                    ) {
                        let sink_id =
                            format!("sink::k8s::{rel}::{kind}::{name}::{doc_idx}::privileged");
                        self.add_sink(ExtractedSinkDetail {
                            sink: SbmSink {
                                id: sink_id,
                                tier: SinkTier::Tier0Exec,
                                resource: format!("k8s:{kind}:privileged"),
                                iac_arn: format!("k8s://{ns}/{kind}/{name}"),
                            },
                            category: SinkCategory::ShellExec,
                            sensitivity: SinkSensitivityTier::Tier0,
                            file: rel.to_string(),
                            line: 1,
                            snippet: format!(
                                "{kind} `{name}` enables privileged/hostPID execution"
                            ),
                        });
                    }
                }
                "Ingress" => {
                    if let Some(rules) = val
                        .get("spec")
                        .and_then(|s| s.get("rules"))
                        .and_then(|r| r.as_array())
                    {
                        for rule in rules {
                            let host = rule.get("host").and_then(|h| h.as_str()).unwrap_or("*");
                            if let Some(paths) = rule
                                .get("http")
                                .and_then(|h| h.get("paths"))
                                .and_then(|p| p.as_array())
                            {
                                for p in paths {
                                    let path =
                                        p.get("path").and_then(|v| v.as_str()).unwrap_or("/");
                                    let route = format!("INGRESS {host}{path}");
                                    let entry_id = make_entry_id(rel, &route);
                                    self.pending_routes.push(PendingRoute {
                                        entry: SbmEntry {
                                            id: entry_id,
                                            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                                            route,
                                            file: rel.to_string(),
                                        },
                                        handler_name: None,
                                        handler_node_id: None,
                                        barrier_names: Vec::new(),
                                        file: rel.to_string(),
                                    });
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // -------------------------------------------------------------------------
    // Per-function sink, opaque-escape, call-site, and async-topic analysis
    // -------------------------------------------------------------------------
    #[allow(clippy::too_many_arguments)]
    fn analyze_function_body(
        &mut self,
        fn_id: String,
        fn_name: String,
        rel: &str,
        start_line: u32,
        language: SourceLanguage,
        body: &str,
        is_barrier_def: bool,
        is_route_handler: bool,
    ) -> ExtractedFunction {
        let mut direct_sinks = Vec::new();
        let mut direct_escapes = Vec::new();
        let mut raw_callees = Vec::new();
        let mut async_produces = Vec::new();
        let mut async_consumes = Vec::new();

        let mut sanitizer = LineSanitizer::new(language);
        for (offset, raw_line) in body.lines().enumerate() {
            let line_no = start_line + offset as u32;
            let (code_no_comments, code_no_strings) = sanitizer.sanitize_line(raw_line);
            let trimmed_code = code_no_comments.trim();
            let trimmed_no_str = code_no_strings.trim();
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

            // Extract function call targets ONLY from comment- and string-stripped code (prevents
            // barrier spoofing via comments or string literals like `// verify_admin()` or `"verify_admin()"`!)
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

    // -------------------------------------------------------------------------
    // Symbol linking & deterministic finalization
    // -------------------------------------------------------------------------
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
            // Resolve explicit decorator/parameter barrier names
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

            // Resolve raw call sites to either barriers or call edges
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

                // Prefer same-file callee, otherwise link cross-file symbols deterministically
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

// =============================================================================
// Static Sink & Opaque-Escape Matchers
// =============================================================================

fn detect_line_sinks(
    code_no_strings: &str,
    code_no_comments: &str,
    raw_line: &str,
    rel: &str,
    line_no: u32,
) -> Vec<ExtractedSinkDetail> {
    let mut hits = Vec::new();
    let lower = code_no_strings.to_ascii_lowercase();
    let lower_with_strings = code_no_comments.to_ascii_lowercase();

    // 1. Tier-0 IAM / Cloud Policy Mutations
    if code_no_strings.contains("AssumeRole")
        || lower.contains("assume_role")
        || lower.contains("aws:iam:")
        || lower.contains("create_policy")
        || lower.contains("attach_role_policy")
        || lower.contains("put_role_policy")
        || lower.contains("create_access_key")
        || lower.contains("grant_admin")
        || lower.contains("clusterrolebinding")
    {
        let arn = extract_arn_from_text(code_no_comments).unwrap_or_default();
        let resource = if code_no_strings.contains("AssumeRole") || lower.contains("assume_role") {
            "aws:iam:AssumeRole".to_string()
        } else if lower.contains("attach_role_policy") {
            "aws:iam:AttachRolePolicy".to_string()
        } else if lower.contains("put_role_policy") {
            "aws:iam:PutRolePolicy".to_string()
        } else if lower.contains("create_policy") {
            "aws:iam:CreatePolicy".to_string()
        } else if lower.contains("create_access_key") {
            "aws:iam:CreateAccessKey".to_string()
        } else {
            "aws:iam:PolicyMutation".to_string()
        };
        let sink_id = format!("sink::iam::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier0Iam,
                resource,
                iac_arn: arn,
            },
            category: SinkCategory::IamPolicy,
            sensitivity: SinkSensitivityTier::Tier0,
            file: rel.to_string(),
            line: line_no,
            snippet: truncate_snippet(raw_line),
        });
    }

    // 2. Tier-0 Shell / Command Execution
    if lower.contains("subprocess.run")
        || lower.contains("subprocess.popen")
        || lower.contains("subprocess.call")
        || lower.contains("subprocess.check_output")
        || lower.contains("os.system(")
        || lower.contains("os.popen(")
        || lower.contains("child_process")
        || lower.contains("execsync(")
        || lower.contains("spawnsync(")
        || code_no_strings.contains("Command::new(")
        || code_no_strings.contains("exec.Command(")
        || lower.contains("runtime.getruntime().exec")
    {
        let resource = if lower.contains("subprocess") {
            "shell:subprocess".to_string()
        } else if lower.contains("os.system") || lower.contains("os.popen") {
            "shell:os.system".to_string()
        } else if code_no_strings.contains("Command::new") {
            "shell:std::process::Command".to_string()
        } else if code_no_strings.contains("exec.Command") {
            "shell:os/exec.Command".to_string()
        } else {
            "shell:child_process".to_string()
        };
        let sink_id = format!("sink::exec::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier0Exec,
                resource,
                iac_arn: String::new(),
            },
            category: SinkCategory::ShellExec,
            sensitivity: SinkSensitivityTier::Tier0,
            file: rel.to_string(),
            line: line_no,
            snippet: truncate_snippet(raw_line),
        });
    }

    // 3. Tier-0 Secrets / KMS / Vault / Env Secret Reads
    if lower.contains("get_secret_value")
        || code_no_strings.contains("GetSecretValue")
        || lower.contains("secretsmanager")
        || lower.contains("kms.decrypt")
        || lower.contains("vault.read")
        || lower.contains("os.environ[")
        || lower.contains("os.environ.get(")
        || lower.contains("os.getenv(")
        || lower.contains("process.env.")
        || code_no_strings.contains("std::env::var(")
        || code_no_strings.contains("os.Getenv(")
    {
        let resource = if lower.contains("secretsmanager") || lower.contains("secret_value") {
            "secret:aws:secretsmanager".to_string()
        } else if lower.contains("kms") {
            "secret:aws:kms:Decrypt".to_string()
        } else if lower.contains("vault") {
            "secret:vault:read".to_string()
        } else {
            "secret:env:read".to_string()
        };
        let sink_id = format!("sink::secret::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier0Secret,
                resource,
                iac_arn: extract_arn_from_text(code_no_comments).unwrap_or_default(),
            },
            category: SinkCategory::SecretsAccess,
            sensitivity: SinkSensitivityTier::Tier0,
            file: rel.to_string(),
            line: line_no,
            snippet: truncate_snippet(raw_line),
        });
    }

    // 4. Tier-0 Billing / Ledger Writes & Raw SQL Queries
    let is_ledger_or_billing = lower.contains("ledger.credit")
        || lower.contains("ledger.debit")
        || lower.contains("ledger.write")
        || lower.contains("ledger.transfer")
        || lower.contains("stripe.refund")
        || lower.contains("stripe.transfers")
        || lower.contains("issue_refund(")
        || lower.contains("transfer_funds(")
        || lower.contains("payout(");

    let is_raw_sql = lower.contains("cursor.execute(")
        || lower.contains("db.execute(")
        || lower.contains("db.exec(")
        || lower.contains("db.query(")
        || lower.contains("raw_sql(")
        || lower.contains("execute_raw(")
        || lower.contains("sqlx::query")
        || lower.contains("prisma.$queryraw")
        || lower.contains("prisma.$executeraw");

    if is_ledger_or_billing || is_raw_sql {
        // Inspect SQL query strings (without comments) once a real SQL execution call matched.
        let is_mutating_sql = lower_with_strings.contains("insert into")
            || lower_with_strings.contains("update ")
            || lower_with_strings.contains("delete from")
            || lower_with_strings.contains("drop table")
            || lower_with_strings.contains("ledger")
            || lower_with_strings.contains("accounts")
            || lower_with_strings.contains("payments");

        let (tier, sensitivity, resource) = if is_ledger_or_billing || is_mutating_sql {
            (
                SinkTier::Tier0Billing,
                SinkSensitivityTier::Tier0,
                if is_ledger_or_billing {
                    "billing:ledger:mutate".to_string()
                } else {
                    "sql:raw_write".to_string()
                },
            )
        } else {
            (
                SinkTier::Tier1Standard,
                SinkSensitivityTier::Tier1,
                "sql:raw_query".to_string(),
            )
        };
        let sink_id = format!("sink::sql::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier,
                resource,
                iac_arn: String::new(),
            },
            category: SinkCategory::SqlRawOrLedger,
            sensitivity,
            file: rel.to_string(),
            line: line_no,
            snippet: truncate_snippet(raw_line),
        });
    }

    // 5. Tier-1 / Tier-2 External Network Egress
    if lower.contains("requests.get(")
        || lower.contains("requests.post(")
        || lower.contains("requests.put(")
        || lower.contains("requests.request(")
        || lower.contains("httpx.get(")
        || lower.contains("httpx.post(")
        || lower.contains("urllib.request")
        || contains_word_token(&lower, "fetch(")
        || lower.contains("axios.get(")
        || lower.contains("axios.post(")
        || lower.contains("reqwest::")
        || code_no_strings.contains("http.Get(")
        || code_no_strings.contains("http.Post(")
        || contains_word_token(&lower, "curl ")
    {
        let sink_id = format!("sink::egress::{rel}::L{line_no}");
        hits.push(ExtractedSinkDetail {
            sink: SbmSink {
                id: sink_id,
                tier: SinkTier::Tier1Standard,
                resource: "net:http:egress".to_string(),
                iac_arn: String::new(),
            },
            category: SinkCategory::ExternalEgress,
            sensitivity: SinkSensitivityTier::Tier1,
            file: rel.to_string(),
            line: line_no,
            snippet: truncate_snippet(raw_line),
        });
    }

    hits
}

fn detect_line_opaque_escapes(
    code_no_strings: &str,
    raw_line: &str,
    rel: &str,
    line_no: u32,
) -> Vec<SbmOpaqueEscape> {
    let mut escapes = Vec::new();
    let patterns: &[(&str, &str)] = &[
        ("eval(", "eval"),
        ("exec(", "exec"),
        ("new Function(", "new_Function"),
        ("Function(", "Function"),
        ("getattr(", "getattr"),
        ("__import__(", "dynamic_import"),
        ("importlib.import_module(", "importlib"),
        ("reflect.ValueOf(", "go_reflect"),
        (".MethodByName(", "go_reflect_method"),
        ("vm.runInNewContext(", "node_vm"),
        ("libloading::Library", "rust_dlopen"),
    ];

    for &(needle, tag) in patterns {
        let matched = match needle {
            s if s.starts_with('.') => code_no_strings.contains(s),
            // Avoid matching `cursor.exec(` / `db.exec(` / `re.exec(` as standalone `exec(`,
            // while still detecting `db.exec(q); exec(user_code)` on the same line!
            "exec(" => contains_word_token_not_after(code_no_strings, "exec(", "."),
            // Avoid double-counting `new Function(` as both `new_Function` and `Function`,
            // while still detecting `new Function(a); Function(b)`!
            "Function(" => contains_word_token_not_after(code_no_strings, "Function(", "new "),
            _ => contains_word_token(code_no_strings, needle),
        };
        if matched {
            let id = format!("escape::{rel}::L{line_no}::{tag}");
            escapes.push(SbmOpaqueEscape {
                id,
                file: rel.to_string(),
                line: line_no,
                expression: truncate_snippet(raw_line),
                sink_hint: Some(tag.to_string()),
            });
        }
    }

    escapes
}

/// Returns `true` if `haystack` contains `needle` starting on a Unicode non-identifier boundary.
fn contains_word_token(haystack: &str, needle: &str) -> bool {
    contains_word_token_not_after(haystack, needle, "")
}

/// Returns `true` if `haystack` contains `needle` starting on a Unicode non-identifier boundary
/// and (when `forbidden_prefix` is non-empty) NOT immediately preceded by `forbidden_prefix`.
fn contains_word_token_not_after(haystack: &str, needle: &str, forbidden_prefix: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(rel_idx) = haystack[start..].find(needle) {
        let abs_idx = start + rel_idx;
        let before = &haystack[..abs_idx];
        let boundary_ok = before
            .chars()
            .next_back()
            .is_none_or(|prev| !(prev.is_alphanumeric() || prev == '_'));
        let prefix_ok = forbidden_prefix.is_empty() || !before.ends_with(forbidden_prefix);
        if boundary_ok && prefix_ok {
            return true;
        }
        start = abs_idx + needle.len();
    }
    false
}

// =============================================================================
// Parsing Helpers (Zero-Panic, Linear-Time Regexes)
// =============================================================================

fn static_regex(cell: &'static OnceLock<Option<Regex>>, pat: &str) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pat).ok()).as_ref()
}

fn re_django_path() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?:re_)?path\(\s*["']([^"']+)["']\s*,\s*([A-Za-z_][A-Za-z0-9_\.]*)"#,
    )
}

fn re_py_route_dec() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"@[A-Za-z_][A-Za-z0-9_]*\.(get|post|put|delete|patch|route|api_route)\(\s*["']([^"']+)["']"#,
    )
}

fn re_py_mcp_dec() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(&RE, r#"@[A-Za-z_][A-Za-z0-9_]*\.tool\("#)
}

fn re_py_depends() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(&RE, r#"(?:Depends|Security)\(\s*([A-Za-z_][A-Za-z0-9_]*)"#)
}

fn re_express_route() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"\b[A-Za-z_][A-Za-z0-9_]*\.(get|post|put|delete|patch|all)\(\s*["'`]([^"'`]+)["'`]\s*,\s*(.+)"#,
    )
}

fn re_mcp_ts_tool() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"\b[A-Za-z_][A-Za-z0-9_]*\.(?:tool|registerTool)\(\s*["'`]([^"'`]+)["'`]"#,
    )
}

fn re_axum_route() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"\.route\(\s*"([^"]+)"\s*,\s*(get|post|put|delete|patch|any)\(\s*([A-Za-z_][A-Za-z0-9_:]*)\s*\)"#,
    )
}

fn re_axum_layer() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?i)\.(?:route_)?layer\([^)]*\b((?:[A-Za-z_][A-Za-z0-9_]*)?(?:auth|admin|guard|jwt|rbac|verify|tenant)[A-Za-z0-9_]*)\b"#,
    )
}

fn re_go_handle_func() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"\.HandleFunc\(\s*"([^"]+)"\s*,\s*([A-Za-z_][A-Za-z0-9_\.]*)"#,
    )
}

fn re_go_gin_route() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"\b[A-Za-z_][A-Za-z0-9_]*\.(GET|POST|PUT|DELETE|PATCH)\(\s*"([^"]+)"\s*,\s*(.+)"#,
    )
}

fn re_tf_block() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"^(resource|data)\s+"([A-Za-z0-9_]+)"\s+"([A-Za-z0-9_-]+)""#,
    )
}

fn re_call_site() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(&RE, r#"\b([\p{L}_][\p{L}\p{N}_]*)\s*\("#)
}

fn re_arn() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(&RE, r#"arn:aws:[A-Za-z0-9_*:/-]+"#)
}

fn re_async_produce() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?:publish|send|produce|enqueue|xadd)\(\s*["']([^"']+)["']"#,
    )
}

fn re_async_consume() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?:subscribe|consume|consumer|on_message|listen)\(\s*["']([^"']+)["']"#,
    )
}

fn is_barrier_function_name(name: &str) -> bool {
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

fn parse_python_route_decorator(dec: &str, fn_name: &str) -> Option<String> {
    if let Some(re) = re_py_route_dec() {
        if let Some(caps) = re.captures(dec) {
            let method = caps.get(1)?.as_str();
            let path = caps.get(2)?.as_str();
            let http_method = if method.eq_ignore_ascii_case("route")
                || method.eq_ignore_ascii_case("api_route")
            {
                if dec.contains("POST") {
                    "POST"
                } else if dec.contains("DELETE") {
                    "DELETE"
                } else if dec.contains("PUT") {
                    "PUT"
                } else if dec.contains("PATCH") {
                    "PATCH"
                } else {
                    "GET"
                }
            } else {
                match method {
                    "get" => "GET",
                    "post" => "POST",
                    "put" => "PUT",
                    "delete" => "DELETE",
                    "patch" => "PATCH",
                    _ => "ANY",
                }
            };
            return Some(format!("{http_method} {path}"));
        }
    }
    if re_py_mcp_dec().is_some_and(|re| re.is_match(dec)) {
        return Some(format!("MCP {fn_name}"));
    }
    None
}

fn parse_python_auth_decorator(dec: &str) -> Option<String> {
    let rest = dec.strip_prefix('@')?;
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .collect();
    let leaf = ident.rsplit('.').next().unwrap_or(&ident);
    if is_barrier_function_name(leaf) {
        Some(leaf.to_string())
    } else {
        None
    }
}

fn extract_python_depends_barriers(text: &str, out: &mut Vec<String>) {
    if let Some(re) = re_py_depends() {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let name = m.as_str();
                if is_barrier_function_name(name)
                    || name.to_ascii_lowercase().contains("auth")
                    || name.to_ascii_lowercase().contains("admin")
                    || name.to_ascii_lowercase().contains("user")
                    || name.to_ascii_lowercase().contains("token")
                    || name.to_ascii_lowercase().contains("tenant")
                {
                    out.push(name.to_string());
                }
            }
        }
    }
}

fn extract_python_def(
    lines: &[&str],
    start: usize,
) -> Option<(String, u32, String, String, usize)> {
    let line = lines.get(start)?;
    let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("async def ")
        .or_else(|| trimmed.strip_prefix("def "))?;
    let fn_name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if fn_name.is_empty() {
        return None;
    }

    let mut sig_san = LineSanitizer::new(SourceLanguage::Python);
    let (first_code, _) = sig_san.sanitize_line(line);
    let mut sig_header = first_code.trim().to_string();
    let mut end = start + 1;
    // Handle multi-line signature until `:` (ignoring trailing `#` comments)
    let mut sig_complete = first_code.trim().ends_with(':');
    while !sig_complete && end < lines.len() {
        let (code_l, _) = sig_san.sanitize_line(lines[end]);
        let tc = code_l.trim();
        if !tc.is_empty() {
            sig_header.push(' ');
            sig_header.push_str(tc);
        }
        if tc.ends_with(':') {
            sig_complete = true;
        }
        end += 1;
    }
    let mut body_san = LineSanitizer::new(SourceLanguage::Python);
    while end < lines.len() {
        let l = lines[end];
        let l_trimmed = l.trim();
        let was_in_triple = body_san.in_py_triple.is_some();
        let _ = body_san.sanitize_line(l);
        if was_in_triple || l_trimmed.is_empty() || l_trimmed.starts_with('#') {
            end += 1;
            continue;
        }
        let l_indent = l.len() - l.trim_start_matches([' ', '\t']).len();
        if l_indent <= indent {
            break;
        }
        end += 1;
    }
    let body = lines[start..end].join("\n");
    Some((fn_name, (start + 1) as u32, body, sig_header, end))
}

fn extract_ts_function(
    lines: &[&str],
    start: usize,
    trimmed: &str,
) -> Option<(String, u32, String, usize)> {
    // `export async function name(` or `function name(` (single-line or multi-line params)
    if let Some(pos) = trimmed.find("function ") {
        let before = &trimmed[..pos];
        if before.is_empty()
            || before
                .split_whitespace()
                .all(|w| matches!(w, "export" | "default" | "async"))
        {
            let rest = &trimmed[pos + "function ".len()..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
                .collect();
            if !name.is_empty()
                && has_opening_brace_before_semicolon(
                    lines,
                    start,
                    SourceLanguage::TypeScriptJavaScript,
                )
            {
                let (body, end) = extract_brace_block(lines, start, false);
                return Some((name, (start + 1) as u32, body, end));
            }
        }
    }

    // `export const name = async (...) => {` or `const name = (...) => expr`
    let stripped = trimmed.strip_prefix("export ").unwrap_or(trimmed);
    let after_kw = stripped
        .strip_prefix("const ")
        .or_else(|| stripped.strip_prefix("let "))
        .or_else(|| stripped.strip_prefix("var "))?;
    if !after_kw.contains("=>") {
        return None;
    }
    let (lhs, rhs) = after_kw.split_once('=')?;
    let name = lhs.split(':').next().unwrap_or(lhs).trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
    {
        return None;
    }
    let after_arrow = rhs.split_once("=>").map(|(_, tail)| tail).unwrap_or("");
    if after_arrow.contains('{') {
        let (body, end) = extract_brace_block(lines, start, false);
        Some((name.to_string(), (start + 1) as u32, body, end))
    } else {
        Some((
            name.to_string(),
            (start + 1) as u32,
            lines[start].trim().to_string(),
            start + 1,
        ))
    }
}

fn extract_rust_fn(
    lines: &[&str],
    start: usize,
    trimmed: &str,
) -> Option<(String, u32, String, usize)> {
    let pos = trimmed.find("fn ")?;
    let before = &trimmed[..pos];
    let valid_prefix = before.split_whitespace().all(|w| {
        matches!(w, "pub" | "async" | "const" | "extern" | "unsafe") || w.starts_with("pub(")
    });
    if !valid_prefix {
        return None;
    }
    let rest = &trimmed[pos + 3..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    // Skip trait method signatures / extern fn declarations ending in `;` with no `{` body
    if !has_opening_brace_before_semicolon(lines, start, SourceLanguage::Rust) {
        return None;
    }
    let (body, end) = extract_brace_block(lines, start, true);
    Some((name, (start + 1) as u32, body, end))
}

fn extract_go_func(
    lines: &[&str],
    start: usize,
    trimmed: &str,
) -> Option<(String, u32, String, usize)> {
    let rest = trimmed.strip_prefix("func ")?;
    let after_recv = if rest.starts_with('(') {
        let (_, after) = rest.split_once(')')?;
        after.trim_start()
    } else {
        rest
    };
    let name: String = after_recv
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    if !has_opening_brace_before_semicolon(lines, start, SourceLanguage::Go) {
        return None;
    }
    let (body, end) = extract_brace_block(lines, start, false);
    Some((name, (start + 1) as u32, body, end))
}

fn extract_brace_block(lines: &[&str], start: usize, is_rust: bool) -> (String, usize) {
    let mut depth: i32 = 0;
    let mut seen_open = false;
    let mut in_block_comment = false;
    let mut end = start;

    while end < lines.len() {
        let line = lines[end];
        let mut in_str: Option<u8> = None;
        let bytes = line.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() {
            let b = bytes[idx];
            if in_block_comment {
                if b == b'*' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
                    in_block_comment = false;
                    idx += 2;
                } else {
                    idx += 1;
                }
                continue;
            }
            if let Some(q) = in_str {
                if b == b'\\' && q != b'`' {
                    idx += 1;
                    if idx < bytes.len() {
                        if let Some(ch) = line[idx..].chars().next() {
                            idx += ch.len_utf8();
                        } else {
                            idx += 1;
                        }
                    }
                    continue;
                }
                if b == q {
                    in_str = None;
                }
                idx += 1;
                continue;
            }
            if b == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
                break;
            }
            if b == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'*' {
                in_block_comment = true;
                idx += 2;
                continue;
            }
            if b == b'\'' {
                if is_rust {
                    if let Some(char_end) = rust_char_literal_end(line, idx) {
                        idx = char_end;
                        continue;
                    }
                    // Rust lifetime (`'a`, `'static`) — never enters string mode!
                    idx += 1;
                    continue;
                }
                in_str = Some(b);
            } else if b == b'"' || b == b'`' {
                in_str = Some(b);
            } else if b == b'{' {
                depth = depth.saturating_add(1);
                seen_open = true;
            } else if b == b'}' && seen_open {
                depth = depth.saturating_sub(1);
            }
            idx += 1;
        }
        end += 1;
        if seen_open && depth <= 0 {
            break;
        }
    }

    (lines[start..end].join("\n"), end)
}

/// Splits top-level comma-separated route arguments (respecting nested `()`, `{}`, `[]`, and
/// quoted strings) and stops at the closing `)` of the route registration call.
fn split_top_level_route_args(rest: &str) -> Vec<&str> {
    let mut args = Vec::new();
    let bytes = rest.as_bytes();
    let mut paren: usize = 0;
    let mut brace: usize = 0;
    let mut bracket: usize = 0;
    let mut in_str: Option<u8> = None;
    let mut start = 0;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' && q != b'`' {
                i += 1;
                if i < bytes.len() {
                    if let Some(ch) = rest[i..].chars().next() {
                        i += ch.len_utf8();
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }

        match b {
            b'"' | b'\'' | b'`' => in_str = Some(b),
            b'(' => paren += 1,
            b')' => {
                if paren == 0 && brace == 0 && bracket == 0 {
                    let piece = rest[start..i].trim();
                    if !piece.is_empty() {
                        args.push(piece);
                    }
                    return args;
                }
                paren = paren.saturating_sub(1);
            }
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b',' if paren == 0 && brace == 0 && bracket == 0 => {
                let piece = rest[start..i].trim();
                if !piece.is_empty() {
                    args.push(piece);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }

    let tail = rest[start..].trim().trim_end_matches(';').trim();
    if !tail.is_empty() {
        args.push(tail);
    }
    args
}

fn parse_express_route_args(rest: &str) -> (Vec<String>, Option<String>, bool) {
    let args = split_top_level_route_args(rest);
    if args.is_empty() {
        return (Vec::new(), None, false);
    }

    let last = args[args.len() - 1];
    let has_inline = last.contains("=>")
        || last.starts_with("function(")
        || last.starts_with("function (")
        || last.starts_with("async function")
        || last.starts_with("func(")
        || last.starts_with("func (");

    let mut barriers = Vec::new();
    let mw_slice = &args[..args.len() - 1];
    for &mw in mw_slice {
        if mw.starts_with('{') {
            if mw.contains("preHandler") || mw.contains("onRequest") {
                for tok in tokenize_canonical(mw) {
                    if is_barrier_function_name(&tok) && !barriers.contains(&tok) {
                        barriers.push(tok);
                    }
                }
            }
            continue;
        }
        let leaf = mw.rsplit('.').next().unwrap_or(mw).trim();
        if !leaf.is_empty()
            && leaf.chars().all(|c| c.is_alphanumeric() || c == '_')
            && !barriers.contains(&leaf.to_string())
        {
            barriers.push(leaf.to_string());
        }
    }

    if has_inline {
        (barriers, None, true)
    } else {
        let handler = last
            .trim_end_matches([')', ';', ' '])
            .rsplit('.')
            .next()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_string);
        (barriers, handler, false)
    }
}

/// Stateful per-language sanitizer producing `(code_no_comments, code_no_strings)` for each line.
///
/// - `code_no_comments` strips line comments, block comments, and hash comments (outside strings)
///   while retaining string literal contents (needed for ARNs, SQL keywords, and route/topic URIs).
/// - `code_no_strings` additionally replaces string literal interiors with `"_"` (and omits lines
///   inside multiline Python triple-quoted docstrings) so code-level matchers never trigger on
///   comments or strings and attackers cannot spoof auth barriers via comments/strings.
struct LineSanitizer {
    lang: SourceLanguage,
    in_block_comment: bool,
    in_py_triple: Option<u8>,
}

impl LineSanitizer {
    fn new(lang: SourceLanguage) -> Self {
        Self {
            lang,
            in_block_comment: false,
            in_py_triple: None,
        }
    }

    fn sanitize_line(&mut self, line: &str) -> (String, String) {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut no_comments = String::with_capacity(len);
        let mut no_strings = String::with_capacity(len);
        let mut i = 0;

        let supports_c_comments = matches!(
            self.lang,
            SourceLanguage::TypeScriptJavaScript
                | SourceLanguage::Rust
                | SourceLanguage::Go
                | SourceLanguage::Terraform
        );
        let supports_hash_comments = matches!(
            self.lang,
            SourceLanguage::Python | SourceLanguage::Terraform
        );
        let is_python = self.lang == SourceLanguage::Python;
        let is_rust = self.lang == SourceLanguage::Rust;
        let is_go = self.lang == SourceLanguage::Go;

        while i < len {
            let b = bytes[i];

            if self.in_block_comment {
                if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    self.in_block_comment = false;
                    no_comments.push(' ');
                    no_strings.push(' ');
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }

            if let Some(q) = self.in_py_triple {
                if b == b'\\' && i + 1 < len {
                    if let Some(ch) = line[i..].chars().next() {
                        no_comments.push(ch);
                        i += ch.len_utf8();
                    }
                    if i < len {
                        if let Some(ch) = line[i..].chars().next() {
                            no_comments.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    continue;
                }
                if b == q && i + 2 < len && bytes[i + 1] == q && bytes[i + 2] == q {
                    self.in_py_triple = None;
                    no_comments.push(q as char);
                    no_comments.push(q as char);
                    no_comments.push(q as char);
                    no_strings.push(' ');
                    i += 3;
                    continue;
                }
                if let Some(ch) = line[i..].chars().next() {
                    no_comments.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
                continue;
            }

            // Python triple-quoted string / docstring
            if is_python
                && (b == b'"' || b == b'\'')
                && i + 2 < len
                && bytes[i + 1] == b
                && bytes[i + 2] == b
            {
                let q = b;
                no_comments.push(q as char);
                no_comments.push(q as char);
                no_comments.push(q as char);
                i += 3;
                // Check if closing triple quote is on the same line; otherwise enter multiline mode.
                let mut closed_same_line = false;
                while i < len {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < len {
                        if let Some(ch) = line[i..].chars().next() {
                            no_comments.push(ch);
                            i += ch.len_utf8();
                        }
                        if i < len {
                            if let Some(ch) = line[i..].chars().next() {
                                no_comments.push(ch);
                                i += ch.len_utf8();
                            }
                        }
                        continue;
                    }
                    if c == q && i + 2 < len && bytes[i + 1] == q && bytes[i + 2] == q {
                        no_comments.push(q as char);
                        no_comments.push(q as char);
                        no_comments.push(q as char);
                        i += 3;
                        closed_same_line = true;
                        break;
                    }
                    if let Some(ch) = line[i..].chars().next() {
                        no_comments.push(ch);
                        i += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if !closed_same_line {
                    self.in_py_triple = Some(q);
                } else if !no_strings.trim().is_empty() {
                    // Inline triple-quoted expression (not a standalone docstring line)
                    no_strings.push(q as char);
                    no_strings.push('_');
                    no_strings.push(q as char);
                }
                continue;
            }

            // Line comment `//`
            if supports_c_comments && b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                break;
            }

            // Block comment `/*`
            if supports_c_comments && b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                self.in_block_comment = true;
                no_comments.push(' ');
                no_strings.push(' ');
                i += 2;
                continue;
            }

            // Hash comment `#`
            if supports_hash_comments && b == b'#' {
                break;
            }

            // Rust single-quote: char literal vs lifetime (`'a`, `'static`)
            if is_rust && b == b'\'' {
                if let Some(char_end) = rust_char_literal_end(line, i) {
                    no_comments.push_str(&line[i..char_end]);
                    no_strings.push_str("'_'");
                    i = char_end;
                } else {
                    no_comments.push('\'');
                    no_strings.push('\'');
                    i += 1;
                }
                continue;
            }

            // Single/double/backtick string literals
            if b == b'"' || b == b'\'' || b == b'`' {
                let q = b;
                let allow_escape = !(is_go && q == b'`');
                no_comments.push(q as char);
                no_strings.push(q as char);
                i += 1;
                let mut had_inner = false;
                while i < len {
                    let c = bytes[i];
                    if allow_escape && c == b'\\' && i + 1 < len {
                        had_inner = true;
                        if let Some(ch) = line[i..].chars().next() {
                            no_comments.push(ch);
                            i += ch.len_utf8();
                        }
                        if i < len {
                            if let Some(ch) = line[i..].chars().next() {
                                no_comments.push(ch);
                                i += ch.len_utf8();
                            }
                        }
                        continue;
                    }
                    if let Some(ch) = line[i..].chars().next() {
                        no_comments.push(ch);
                        i += ch.len_utf8();
                        if c == q {
                            break;
                        }
                        had_inner = true;
                    } else {
                        break;
                    }
                }
                if had_inner {
                    no_strings.push('_');
                }
                no_strings.push(q as char);
                continue;
            }

            if let Some(ch) = line[i..].chars().next() {
                no_comments.push(ch);
                no_strings.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }

        (no_comments, no_strings)
    }
}

/// If `line[quote_pos..]` begins a valid Rust char literal (`'x'`, `'\n'`, `'\x7f'`, `'\u{1f600}'`),
/// returns the byte index immediately after the closing `'`. Returns `None` for lifetimes (`'a`, `'static`).
fn rust_char_literal_end(line: &str, quote_pos: usize) -> Option<usize> {
    let rest = line.get(quote_pos + 1..)?;
    if let Some(after_esc) = rest.strip_prefix('\\') {
        let mut chars = after_esc.chars();
        let esc = chars.next()?;
        let consumed = match esc {
            'x' => {
                // \xNN'
                let h1 = chars.next()?;
                let h2 = chars.next()?;
                if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
                    return None;
                }
                if chars.next() != Some('\'') {
                    return None;
                }
                1 + 1 + 2 + 1
            }
            'u' => {
                // \u{HEX}'
                if chars.next() != Some('{') {
                    return None;
                }
                let mut len = 3; // \u{
                let mut closed = false;
                for ch in chars.by_ref() {
                    len += ch.len_utf8();
                    if ch == '}' {
                        closed = true;
                        break;
                    }
                    if !(ch.is_ascii_hexdigit() || ch == '_') {
                        return None;
                    }
                }
                if !closed || chars.next() != Some('\'') {
                    return None;
                }
                len + 1
            }
            other => {
                if chars.next() != Some('\'') {
                    return None;
                }
                1 + other.len_utf8() + 1
            }
        };
        Some(quote_pos + 1 + consumed)
    } else {
        let mut chars = rest.chars();
        let ch = chars.next()?;
        if ch == '\'' || ch == '\n' || ch == '\r' {
            return None;
        }
        if chars.next() == Some('\'') {
            Some(quote_pos + 1 + ch.len_utf8() + 1)
        } else {
            None
        }
    }
}

fn paren_delta(code_no_strings: &str) -> i32 {
    let mut delta: i32 = 0;
    for b in code_no_strings.bytes() {
        match b {
            b'(' => delta = delta.saturating_add(1),
            b')' => delta = delta.saturating_sub(1),
            _ => {}
        }
    }
    delta
}

/// Returns `true` if a declaration starting at `start` opens a `{` body before hitting a
/// top-level `;` (preventing trait signatures, `#[cfg(test)] use ...;`, or brace-less calls
/// from swallowing subsequent functions).
fn has_opening_brace_before_semicolon(lines: &[&str], start: usize, lang: SourceLanguage) -> bool {
    let mut san = LineSanitizer::new(lang);
    let mut paren_depth: usize = 0;
    let limit = (start + 24).min(lines.len());
    for line in &lines[start..limit] {
        let (_, ns) = san.sanitize_line(line);
        for b in ns.bytes() {
            match b {
                b'(' => paren_depth = paren_depth.saturating_add(1),
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b'{' if paren_depth == 0 => return true,
                b';' if paren_depth == 0 => return false,
                _ => {}
            }
        }
    }
    false
}

/// Returns `true` if a call expression starting at `start` (e.g., `server.tool("x", async () => {`
/// or `http.HandleFunc("/x", func(...) {`) contains an inline `{` block before the outer call closes.
fn has_inline_brace_in_call(lines: &[&str], start: usize, lang: SourceLanguage) -> bool {
    let mut san = LineSanitizer::new(lang);
    let mut seen_paren = false;
    let mut paren_depth: usize = 0;
    let limit = (start + 8).min(lines.len());
    for line in &lines[start..limit] {
        let (_, ns) = san.sanitize_line(line);
        for b in ns.bytes() {
            match b {
                b'(' => {
                    seen_paren = true;
                    paren_depth = paren_depth.saturating_add(1);
                }
                b')' => {
                    paren_depth = paren_depth.saturating_sub(1);
                    if seen_paren && paren_depth == 0 {
                        return false;
                    }
                }
                b'{' => return true,
                b';' if paren_depth == 0 => return false,
                _ => {}
            }
        }
    }
    false
}

/// Checks whether an inline Express/Fastify handler (`=>` or `function(...)`) opens a `{` block
/// (vs a single-line brace-less expression arrow like `(req, res) => res.send("ok");`).
fn inline_handler_opens_brace(
    trimmed_no_str: &str,
    lines: &[&str],
    start: usize,
    lang: SourceLanguage,
) -> bool {
    if let Some((_, after_arrow)) = trimmed_no_str.split_once("=>") {
        let tail = after_arrow.trim();
        if tail.starts_with('{') {
            return true;
        }
        if !tail.is_empty() {
            // Expression arrow on the same line (e.g., `=> res.send("ok");`)
            return false;
        }
        // Arrow at end of line: peek next non-empty line
        if let Some(next_line) = lines.get(start + 1) {
            return next_line.trim_start().starts_with('{');
        }
        return false;
    }
    has_inline_brace_in_call(lines, start, lang)
}

/// Skips a `#[cfg(test)]` item cleanly: consumes a `{ ... }` block for `mod tests { ... }` or
/// stops at the `;` line for `#[cfg(test)] use ...;` / `#[cfg(test)] mod tests;`.
fn skip_rust_cfg_test_item(lines: &[&str], start: usize) -> usize {
    if has_opening_brace_before_semicolon(lines, start, SourceLanguage::Rust) {
        let (_, end_idx) = extract_brace_block(lines, start, true);
        return end_idx.max(start + 1);
    }
    let mut san = LineSanitizer::new(SourceLanguage::Rust);
    let mut idx = start;
    while idx < lines.len() {
        let (_, ns) = san.sanitize_line(lines[idx]);
        idx += 1;
        if ns.contains(';') {
            break;
        }
    }
    idx.max(start + 1)
}

fn k8s_role_grants_wildcard_or_secrets(val: &serde_json::Value) -> bool {
    let Some(rules) = val.get("rules").and_then(|r| r.as_array()) else {
        return false;
    };
    for rule in rules {
        for field in ["verbs", "resources", "apiGroups"] {
            if let Some(arr) = rule.get(field).and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if s == "*" || s.eq_ignore_ascii_case("secrets") {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn json_has_true_bool_key(val: &serde_json::Value, keys: &[&str]) -> bool {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if keys.contains(&k.as_str()) && v.as_bool() == Some(true) {
                    return true;
                }
                if json_has_true_bool_key(v, keys) {
                    return true;
                }
            }
            false
        }
        serde_json::Value::Array(arr) => arr.iter().any(|v| json_has_true_bool_key(v, keys)),
        _ => false,
    }
}

fn has_async_produce_verb(code_no_strings: &str) -> bool {
    code_no_strings.contains("publish(")
        || code_no_strings.contains("send(")
        || code_no_strings.contains("produce(")
        || code_no_strings.contains("enqueue(")
        || code_no_strings.contains("xadd(")
}

fn has_async_consume_verb(code_no_strings: &str) -> bool {
    code_no_strings.contains("subscribe(")
        || code_no_strings.contains("consume(")
        || code_no_strings.contains("consumer(")
        || code_no_strings.contains("on_message(")
        || code_no_strings.contains("listen(")
}

fn parse_actix_attr(attr: &str, fn_name: &str) -> Option<String> {
    for (kw, method) in [
        ("#[get(", "GET"),
        ("#[post(", "POST"),
        ("#[put(", "PUT"),
        ("#[delete(", "DELETE"),
        ("#[patch(", "PATCH"),
    ] {
        if let Some(rest) = attr.strip_prefix(kw) {
            let path = rest.trim_start().strip_prefix('"')?.split('"').next()?;
            return Some(format!("{method} {path}"));
        }
    }
    if attr.starts_with("#[tool") {
        return Some(format!("MCP {fn_name}"));
    }
    None
}

fn is_nextjs_api_route(rel: &str) -> bool {
    (rel.contains("/api/") || rel.starts_with("api/"))
        && (rel.ends_with("route.ts") || rel.ends_with("route.js") || rel.contains("pages/api/"))
}

fn nextjs_route_path(rel: &str) -> String {
    let trimmed = rel
        .trim_start_matches("src/")
        .trim_start_matches("app")
        .trim_start_matches("pages")
        .trim_end_matches("/route.ts")
        .trim_end_matches("/route.js")
        .trim_end_matches(".ts")
        .trim_end_matches(".js");
    if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn extract_line_callees(line: &str, self_name: &str, line_no: u32, out: &mut Vec<(String, u32)>) {
    let Some(re) = re_call_site() else {
        return;
    };
    const IGNORE: &[&str] = &[
        "if", "for", "while", "match", "switch", "return", "catch", "sizeof", "typeof", "fn",
        "def", "func", "function", "async", "await", "print", "println", "format", "vec", "Some",
        "Ok", "Err", "len", "str", "int", "dict", "list", "set", "range", "Depends", "Security",
    ];
    for caps in re.captures_iter(line) {
        if let Some(m) = caps.get(1) {
            let name = m.as_str();
            if name != self_name && !IGNORE.contains(&name) {
                out.push((name.to_string(), line_no));
            }
        }
    }
}

fn extract_async_produce_topics(line: &str, out: &mut Vec<String>) {
    if let Some(re) = re_async_produce() {
        for caps in re.captures_iter(line) {
            if let Some(m) = caps.get(1) {
                out.push(m.as_str().to_string());
            }
        }
    }
}

fn extract_async_consume_topics(line: &str, out: &mut Vec<String>) {
    if let Some(re) = re_async_consume() {
        for caps in re.captures_iter(line) {
            if let Some(m) = caps.get(1) {
                out.push(m.as_str().to_string());
            }
        }
    }
}

fn extract_arn_from_text(text: &str) -> Option<String> {
    re_arn()
        .and_then(|re| re.find(text))
        .map(|m| m.as_str().to_string())
}

fn looks_like_openapi(rel: &str, content: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.contains("openapi")
        || lower.contains("swagger")
        || ((content.contains("openapi:") || content.contains("\"openapi\""))
            && (content.contains("paths:") || content.contains("\"paths\"")))
}

fn looks_like_k8s(content: &str) -> bool {
    content.contains("apiVersion:") && content.contains("kind:")
}

fn make_entry_id(rel: &str, route: &str) -> String {
    format!("entry::{}::{}", rel, sanitize_id(route))
}

fn sanitize_id(s: &str) -> String {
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

fn truncate_snippet(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.len() <= 160 {
        trimmed.to_string()
    } else {
        let mut end = 160;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}
