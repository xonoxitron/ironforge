//! `ironforge mcp` - Native zero-dep stdio JSON-RPC 2.0 MCP server (`#![forbid(unsafe_code)]`).
//!
//! Exposes deterministic build-security tools (`scan_context`, `verify_prooflock`, `check_pkggate`,
//! `import_sarif`, `verify_trust_bundle`, `init_policy`, `verify_repo`, `generate_sbom`) and
//! read-only resources (`ironforge://policy/schema`, `ironforge://rules/catalog`,
//! `ironforge://presets/list`) with bounded stdin framing and strict workspace path confinement.

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, bail, Context as _, Result};
use clap::Args;
use ironforge_cleanroom::{audit_repo_packages, run_doctor, DoctorOptions, PkgGateOptions};
use ironforge_ledger::{probe_all_extracted_barriers, scan_repository, LedgerScanOptions};
use ironforge_prooflock::{
    audit_patch_diff, verify_proof_lock, verify_signed_proof_lock, MagicAuditConfig,
    SignedProofLockV1, TrustedKeyStore,
};
use ironforge_protocol::{
    compute_agent_checksum, compute_mcp_root, evaluate_eu_cra_compliance, ingest_sarif_json,
    verify_bundle_dsse, DsseEnvelope, IronforgeConfig, ProofLockV1, SarifIngestPolicy,
    StaticDsseKeyResolver, IRONFORGE_SARIF_RULES,
};
use serde_json::{json, Value};

use crate::cmd::init::{
    detect_repo_preset, render_github_workflow_yml, render_policy_toml, InitPreset,
};
use crate::cmd::sbom::build_repo_cyclonedx_sbom;
use crate::keys;

/// Maximum permitted JSON-RPC message line length (`4 MiB`), defending against unbounded stdin OOM.
pub const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Supported MCP protocol versions negotiated during `initialize`.
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2024-11-05"];

/// CLI arguments for `ironforge mcp`.
#[derive(Debug, Args)]
pub struct McpArgs {
    /// Workspace root directory confining all file and repository paths requested over MCP.
    #[arg(long, default_value = ".")]
    pub root: PathBuf,
}

/// Starts the synchronous stdio JSON-RPC 2.0 MCP server loop until EOF.
pub fn run(args: &McpArgs) -> Result<i32> {
    let canonical_root = fs::canonicalize(&args.root).with_context(|| {
        format!(
            "failed to canonicalize MCP workspace root `{}`",
            args.root.display()
        )
    })?;
    if !canonical_root.is_dir() {
        bail!(
            "MCP workspace root `{}` is not a directory",
            canonical_root.display()
        );
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    serve_stdio(&canonical_root, &mut reader, &mut writer)?;
    Ok(0)
}

/// Runs the bounded JSON-RPC 2.0 stdio loop over arbitrary `BufRead` / `Write` streams (testable
/// in-process without spawning threads or sockets).
pub fn serve_stdio<R: BufRead, W: Write>(
    workspace_root: &Path,
    reader: &mut R,
    writer: &mut W,
) -> Result<()> {
    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        let read_res = read_bounded_line(reader, &mut buf, MAX_MCP_LINE_BYTES)?;
        match read_res {
            LineRead::Eof => break,
            LineRead::Oversized => {
                let err_resp = jsonrpc_error(
                    Value::Null,
                    -32600,
                    &format!("JSON-RPC line exceeded maximum size ({MAX_MCP_LINE_BYTES} bytes)"),
                );
                writeln!(writer, "{err_resp}")?;
                writer.flush()?;
                continue;
            }
            LineRead::Line => {}
        }

        let line = match std::str::from_utf8(&buf) {
            Ok(s) => s.trim(),
            Err(_) => {
                let err_resp =
                    jsonrpc_error(Value::Null, -32700, "request line is not valid UTF-8");
                writeln!(writer, "{err_resp}")?;
                writer.flush()?;
                continue;
            }
        };
        if line.is_empty() {
            continue;
        }

        if let Some(resp) = handle_jsonrpc_request(workspace_root, line) {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

enum LineRead {
    Eof,
    Line,
    Oversized,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<LineRead> {
    let mut total = 0usize;
    let mut oversized = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if total == 0 {
                return Ok(LineRead::Eof);
            }
            return Ok(if oversized {
                LineRead::Oversized
            } else {
                LineRead::Line
            });
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=pos];
            if !oversized {
                if total + chunk.len() <= limit {
                    out.extend_from_slice(chunk);
                } else {
                    oversized = true;
                }
            }
            let consume_len = chunk.len();
            reader.consume(consume_len);
            return Ok(if oversized {
                LineRead::Oversized
            } else {
                LineRead::Line
            });
        } else {
            let chunk_len = available.len();
            if !oversized {
                if total + chunk_len <= limit {
                    out.extend_from_slice(available);
                } else {
                    oversized = true;
                }
            }
            total = total.saturating_add(chunk_len);
            reader.consume(chunk_len);
        }
    }
}

/// Processes a single JSON-RPC 2.0 request string against `workspace_root`.
/// Returns `None` for notifications (messages without an `id`).
#[must_use]
pub fn handle_jsonrpc_request(workspace_root: &Path, line: &str) -> Option<Value> {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                &format!("parse error: {e}"),
            ));
        }
    };

    let Some(obj) = req.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "invalid JSON-RPC request (expected JSON object)",
        ));
    };

    let id_opt = obj.get("id").cloned();
    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return id_opt.map(|id| jsonrpc_error(id, -32600, "missing `method` field"));
        }
    };

    // Notifications (no `id`) receive no response per JSON-RPC 2.0.
    let id = id_opt?;

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    let result = match method {
        "initialize" => Ok(handle_initialize(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(handle_tools_list()),
        "tools/call" => handle_tools_call(workspace_root, &params),
        "resources/list" => Ok(handle_resources_list()),
        "resources/read" => handle_resources_read(&params),
        other => {
            return Some(jsonrpc_error(
                id,
                -32601,
                &format!("method not found: `{other}`"),
            ));
        }
    };

    match result {
        Ok(val) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": val
        })),
        Err((code, msg)) => Some(jsonrpc_error(id, code, &msg)),
    }
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn handle_initialize(params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or("2025-11-25");
    let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
        requested
    } else {
        SUPPORTED_PROTOCOL_VERSIONS[0]
    };

    json!({
        "protocolVersion": negotiated,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false }
        },
        "serverInfo": {
            "name": "ironforge",
            "version": env!("CARGO_PKG_VERSION")
        },
        "instructions": "IRONFORGE zero-LLM deterministic build & merge control plane MCP server. All paths are strictly confined to the configured workspace root."
    })
}

fn handle_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "scan_context",
                "description": "Run IRONFORGE Gate 1 Cleanroom audit (TR39 Unicode traps, MCP tools/list rug pulls, context.lock drift, Clinejection CI quarantine, and PkgGate).",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Workspace-relative repository directory (default: `.`)." },
                        "strict": { "type": "boolean", "description": "Fail closed on MEDIUM findings including missing PkgGate metadata." },
                        "require_context_lock": { "type": "boolean", "description": "Flag missing context.lock as a finding." }
                    }
                }
            },
            {
                "name": "verify_prooflock",
                "description": "Strictly verify a Gate 3 proof.lock / SignedProofLockV1 file OR audit a unified patch diff for magic-literal PoC overfitting.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "proof_lock_path": { "type": "string", "description": "Workspace-relative path to proof.lock or SignedProofLockV1 JSON." },
                        "pubkey": { "type": "string", "description": "Optional Ed25519 verifying key (64-char hex or workspace-relative key file) for SignedProofLockV1." },
                        "diff_text": { "type": "string", "description": "Optional raw unified diff text to run Magic-Literal overfit audit against." },
                        "seed_inputs": { "type": "array", "items": { "type": "string" }, "description": "Optional PoC seed strings for Magic-Literal diff audit." }
                    }
                }
            },
            {
                "name": "check_pkggate",
                "description": "Run IRONFORGE PkgGate dependency audit (14-day release-age quarantine, Trusted Publisher OIDC, maintainer drift, typosquat/slopsquat, lifecycle hooks, and explicit MetadataMissing detection).",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Workspace-relative repository directory (default: `.`)." },
                        "strict": { "type": "boolean", "description": "Fail closed if metadata is missing or medium findings exist." }
                    }
                }
            },
            {
                "name": "import_sarif",
                "description": "Ingest OASIS SARIF 2.1.0 from SHEARWALL, METAMORPH, BORESIGHT, Semgrep, or CodeQL and evaluate fail-closed build-gate policy (preserving CRITICAL scores, CVEs, CISA KEV flags, and partialFingerprints).",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "required": ["sarif_path"],
                    "properties": {
                        "sarif_path": { "type": "string", "description": "Workspace-relative path to SARIF 2.1.0 JSON file." },
                        "block_high": { "type": "boolean", "description": "Also block on HIGH findings in addition to CRITICAL/KEV." },
                        "fail_on_review": { "type": "boolean", "description": "Also evaluate SARIF kind=review (ManualVerify) entries against blocking policy (default: false)." },
                        "min_posture_score_bps": { "type": "integer", "description": "Optional minimum SHEARWALL posture score (0..=10000 bps)." }
                    }
                }
            },
            {
                "name": "verify_trust_bundle",
                "description": "Strictly verify an Ed25519 DSSE v1.0 BuildTrustBundle/v1 envelope and return bundle_digest, mcp_root, agent_checksum, and EU CRA 2027 compliance status.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "required": ["bundle_path", "pubkey"],
                    "properties": {
                        "bundle_path": { "type": "string", "description": "Workspace-relative path to DSSE BuildTrustBundle/v1 JSON." },
                        "pubkey": { "type": "string", "description": "64-char hex Ed25519 public key or workspace-relative public key / keyset file." },
                        "model": { "type": "string", "description": "Optional model digest override for agent_checksum derivation." }
                    }
                }
            },
            {
                "name": "init_policy",
                "description": "Generate ready-to-use ironforge.toml (schema_version = 1) and SHA-pinned .github/workflows/ironforge-gate.yml for preset rust|node|python|c|mcu|auto.",
                "annotations": { "readOnlyHint": false, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Workspace-relative directory (default: `.`)." },
                        "preset": { "type": "string", "enum": ["auto", "rust", "node", "python", "c", "mcu"], "description": "Project preset." },
                        "write": { "type": "boolean", "description": "If true, writes files inside confined workspace root (default: false preview-only)." }
                    }
                }
            },
            {
                "name": "verify_repo",
                "description": "Run unified Gate 1 Cleanroom + Gate 2 Polyglot SBM/v1 Datalog + 6-Principal Barrier Probes verification on a repository.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Workspace-relative repository directory (default: `.`)." },
                        "strict": { "type": "boolean", "description": "Treat MEDIUM findings as blocking." }
                    }
                }
            },
            {
                "name": "generate_sbom",
                "description": "Generate a deterministic CycloneDX 1.6 SBOM summary across Cargo, npm, PyPI, and Go manifests.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Workspace-relative repository directory (default: `.`)." }
                    }
                }
            }
        ]
    })
}

fn handle_resources_list() -> Value {
    json!({
        "resources": [
            {
                "uri": "ironforge://policy/schema",
                "name": "IRONFORGE ironforge.toml v1 Policy Schema",
                "description": "Canonical schema_version = 1 ironforge.toml reference including SHEARWALL v0.2.0 wire fields and strict deny_unknown_fields rules.",
                "mimeType": "application/json"
            },
            {
                "uri": "ironforge://rules/catalog",
                "name": "IRONFORGE Deterministic SARIF 2.1.0 Rules Catalog",
                "description": "All Gate 1, Gate 2, Gate 3, and SARIF-ingest rule IDs, severities, and tags.",
                "mimeType": "application/json"
            },
            {
                "uri": "ironforge://presets/list",
                "name": "IRONFORGE Init Presets",
                "description": "Supported stack presets for ironforge init (rust, node, python, c, mcu).",
                "mimeType": "application/json"
            }
        ]
    })
}

fn handle_resources_read(params: &Value) -> std::result::Result<Value, (i64, String)> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing required parameter `uri`".to_string()))?;

    let text = match uri {
        "ironforge://policy/schema" => {
            let default_cfg = IronforgeConfig::default();
            serde_json::to_string_pretty(&json!({
                "schema_version": default_cfg.schema_version,
                "deny_unknown_fields": true,
                "default_config": default_cfg,
                "notes": [
                    "NO_AI_AUTHORED_SPECS is an immutable TCB invariant and is intentionally non-configurable.",
                    "ironforge.toml is sealed automatically inside context.lock build-control globs.",
                    "Optional [shearwall] section harmonizes with SHEARWALL v0.2.0 posture & compiler hardening directives."
                ]
            }))
            .unwrap_or_else(|_| "{}".to_string())
        }
        "ironforge://rules/catalog" => {
            let rules: Vec<Value> = IRONFORGE_SARIF_RULES
                .iter()
                .map(|r| {
                    json!({
                        "id": r.id,
                        "short_description": r.short_description,
                        "security_severity": r.default_severity.security_severity(),
                        "precision": r.default_severity.precision(),
                        "tags": r.tags,
                    })
                })
                .collect();
            serde_json::to_string_pretty(&json!({
                "version": env!("CARGO_PKG_VERSION"),
                "count": rules.len(),
                "rules": rules
            }))
            .unwrap_or_else(|_| "{}".to_string())
        }
        "ironforge://presets/list" => serde_json::to_string_pretty(&json!({
            "presets": ["auto", "rust", "node", "python", "c", "mcu"],
            "workflow_action_pinning": "100% 40-char Node-24 commit SHAs"
        }))
        .unwrap_or_else(|_| "{}".to_string()),
        other => {
            return Err((-32602, format!("unknown resource URI `{other}`")));
        }
    };

    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": text
        }]
    }))
}

fn handle_tools_call(
    workspace_root: &Path,
    params: &Value,
) -> std::result::Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing required parameter `name`".to_string()))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let outcome = match name {
        "scan_context" => tool_scan_context(workspace_root, &args),
        "verify_prooflock" => tool_verify_prooflock(workspace_root, &args),
        "check_pkggate" => tool_check_pkggate(workspace_root, &args),
        "import_sarif" => tool_import_sarif(workspace_root, &args),
        "verify_trust_bundle" => tool_verify_trust_bundle(workspace_root, &args),
        "init_policy" => tool_init_policy(workspace_root, &args),
        "verify_repo" => tool_verify_repo(workspace_root, &args),
        "generate_sbom" => tool_generate_sbom(workspace_root, &args),
        other => {
            return Err((-32602, format!("unknown tool `{other}`")));
        }
    };

    match outcome {
        Ok(payload) => {
            let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
            Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": payload,
                "isError": false
            }))
        }
        Err(err) => Ok(json!({
            "content": [{ "type": "text", "text": format!("ERROR: {err:#}") }],
            "isError": true
        })),
    }
}

/// Strictly confines a caller-provided relative path inside `workspace_root`, rejecting NUL bytes,
/// `..` traversal, absolute paths escaping `workspace_root`, and symlinks pointing outside.
pub fn resolve_confined_path(
    workspace_root: &Path,
    raw: &str,
    must_exist: bool,
) -> Result<PathBuf> {
    if raw.bytes().any(|b| b == 0) {
        bail!("path contains forbidden NUL byte");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(workspace_root.to_path_buf());
    }
    let p = Path::new(trimmed);
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            bail!("path traversal (`..`) rejected: `{trimmed}`");
        }
    }
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else {
        workspace_root.join(p)
    };

    if must_exist {
        let canon = fs::canonicalize(&candidate)
            .with_context(|| format!("path `{trimmed}` does not exist or cannot be resolved"))?;
        if !canon.starts_with(workspace_root) {
            bail!("path `{trimmed}` escapes MCP workspace root");
        }
        Ok(canon)
    } else {
        // Walk up to the nearest existing ancestor and verify containment.
        let mut ancestor = candidate.as_path();
        while !ancestor.exists() {
            ancestor = ancestor
                .parent()
                .ok_or_else(|| anyhow!("path `{trimmed}` has no existing parent"))?;
        }
        let canon_ancestor = fs::canonicalize(ancestor)?;
        if !canon_ancestor.starts_with(workspace_root) {
            bail!("target path `{trimmed}` escapes MCP workspace root");
        }
        Ok(candidate)
    }
}

fn tool_scan_context(root: &Path, args: &Value) -> Result<Value> {
    let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
    let strict = args.get("strict").and_then(Value::as_bool).unwrap_or(false);
    let require_lock = args
        .get("require_context_lock")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let target = resolve_confined_path(root, rel, true)?;
    let opts = DoctorOptions {
        strict,
        require_context_lock: require_lock,
        ..DoctorOptions::default()
    };
    let rep = run_doctor(&target, &opts)?;
    Ok(serde_json::to_value(&rep)?)
}

fn tool_check_pkggate(root: &Path, args: &Value) -> Result<Value> {
    let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
    let strict = args.get("strict").and_then(Value::as_bool).unwrap_or(false);
    let target = resolve_confined_path(root, rel, true)?;
    let rep = audit_repo_packages(&target, &PkgGateOptions::default())?;
    let has_blocking = rep.findings.iter().any(|f| {
        matches!(
            f.severity,
            ironforge_cleanroom::Severity::Critical | ironforge_cleanroom::Severity::High
        ) || (strict && f.severity == ironforge_cleanroom::Severity::Medium)
    });
    Ok(json!({
        "passed": !has_blocking,
        "strict": strict,
        "metadata_present": rep.metadata_present,
        "unverified_dependencies_count": rep.unverified_dependencies_count,
        "dependency_count": rep.dependencies.len(),
        "pkggate_lock_digest": rep.pkggate_lock_digest,
        "findings": rep.findings,
    }))
}

fn tool_verify_prooflock(root: &Path, args: &Value) -> Result<Value> {
    if let Some(pl_rel) = args.get("proof_lock_path").and_then(Value::as_str) {
        let pl_path = resolve_confined_path(root, pl_rel, true)?;
        let raw = keys::read_regular_file_to_string_no_symlink_bounded(&pl_path, "proof.lock")?;
        if let Ok(signed) = serde_json::from_str::<SignedProofLockV1>(&raw) {
            let pk_arg = args
                .get("pubkey")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("SignedProofLockV1 requires `pubkey`"))?;
            let pk_bytes = load_confined_pubkey(root, pk_arg)?;
            let mut ks = TrustedKeyStore::new();
            ks.insert_verifying_key(pk_bytes);
            let verified = verify_signed_proof_lock(&signed, &ks)?;
            return Ok(json!({
                "verified": true,
                "signed": true,
                "proof_lock_digest": verified.proof_lock_ref.digest,
                "entries": signed.proof_lock.entries.len(),
                "spec_authority_policy": signed.proof_lock.spec_authority_policy,
            }));
        }
        let unsigned: ProofLockV1 = serde_json::from_str(&raw)?;
        let proof_ref = verify_proof_lock(&unsigned)?;
        return Ok(json!({
            "verified": true,
            "signed": false,
            "proof_lock_digest": proof_ref.digest,
            "entries": unsigned.entries.len(),
            "spec_authority_policy": unsigned.spec_authority_policy,
        }));
    }

    if let Some(diff_text) = args.get("diff_text").and_then(Value::as_str) {
        let seeds: Vec<String> = args
            .get("seed_inputs")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let seed_refs: Vec<&str> = seeds.iter().map(String::as_str).collect();
        let audit = audit_patch_diff(diff_text, &seed_refs, &MagicAuditConfig::default());
        return Ok(json!({
            "mode": "magic_literal_audit",
            "passed": audit.is_clean(),
            "magic_audit": audit,
        }));
    }

    bail!("provide either `proof_lock_path` or `diff_text`")
}

fn tool_import_sarif(root: &Path, args: &Value) -> Result<Value> {
    let sarif_rel = args
        .get("sarif_path")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required `sarif_path`"))?;
    let sarif_path = resolve_confined_path(root, sarif_rel, true)?;
    let raw = keys::read_regular_file_to_string_no_symlink_bounded(&sarif_path, "SARIF 2.1.0")?;
    let report = ingest_sarif_json(&raw)?;
    let policy = SarifIngestPolicy {
        block_critical: true,
        block_high: args
            .get("block_high")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        block_medium: false,
        block_cisa_kev: true,
        fail_on_review: args
            .get("fail_on_review")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        min_posture_score_bps: args
            .get("min_posture_score_bps")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok()),
    };
    let evaluation = report.evaluate_policy(&policy);
    Ok(json!({
        "passed": evaluation.passed,
        "report": report,
        "policy_evaluation": evaluation,
    }))
}

fn tool_verify_trust_bundle(root: &Path, args: &Value) -> Result<Value> {
    let bundle_rel = args
        .get("bundle_path")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required `bundle_path`"))?;
    let pubkey_arg = args
        .get("pubkey")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required `pubkey`"))?;
    let bundle_path = resolve_confined_path(root, bundle_rel, true)?;
    let raw = keys::read_regular_file_to_string_no_symlink_bounded(
        &bundle_path,
        "DSSE BuildTrustBundle/v1",
    )?;
    let env: DsseEnvelope = serde_json::from_str(&raw)?;
    let pk_bytes = load_confined_pubkey(root, pubkey_arg)?;
    let mut resolver = StaticDsseKeyResolver::new();
    resolver.insert_verifying_key(pk_bytes);
    let verified = verify_bundle_dsse(&env, &resolver)?;
    let mcp_root = compute_mcp_root(
        &verified
            .statement
            .predicate
            .caplock_handoff
            .pinned_mcp_manifests,
    )?;
    let model_id = args
        .get("model")
        .and_then(Value::as_str)
        .or_else(|| {
            verified
                .statement
                .predicate
                .cognitive_slsa
                .allowed_model_digests
                .first()
                .map(String::as_str)
        })
        .ok_or_else(|| anyhow!("bundle has no allowed_model_digests"))?;
    let agent_checksum = compute_agent_checksum(&verified.statement, model_id)?;
    let eu_cra = evaluate_eu_cra_compliance(&verified.statement)?;
    Ok(json!({
        "verified": true,
        "bundle_digest": verified.bundle_digest,
        "mcp_root": mcp_root,
        "agent_checksum": agent_checksum,
        "verified_keyids": verified.verified_keyids,
        "eu_cra_ce_marking_ready": eu_cra.ce_marking_ready,
        "eu_cra_report": eu_cra,
    }))
}

fn tool_init_policy(root: &Path, args: &Value) -> Result<Value> {
    let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
    let write = args.get("write").and_then(Value::as_bool).unwrap_or(false);
    let target = resolve_confined_path(root, rel, true)?;
    let preset = match args.get("preset").and_then(Value::as_str).unwrap_or("auto") {
        "rust" => InitPreset::Rust,
        "node" => InitPreset::Node,
        "python" => InitPreset::Python,
        "c" => InitPreset::C,
        "mcu" => InitPreset::Mcu,
        "auto" => detect_repo_preset(&target),
        other => bail!("unknown preset `{other}` (expected auto|rust|node|python|c|mcu)"),
    };
    let repo_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repository");
    let toml_text = render_policy_toml(preset, repo_name);
    let workflow_text = render_github_workflow_yml(preset);

    let mut written = Vec::new();
    if write {
        let toml_path = target.join("ironforge.toml");
        let wf_path = target.join(".github/workflows/ironforge-gate.yml");
        keys::write_regular_file_no_symlink(&toml_path, toml_text.as_bytes(), "ironforge.toml")?;
        keys::write_regular_file_no_symlink(&wf_path, workflow_text.as_bytes(), "workflow")?;
        written.push("ironforge.toml".to_string());
        written.push(".github/workflows/ironforge-gate.yml".to_string());
    }

    Ok(json!({
        "preset": preset.as_str(),
        "written": written,
        "ironforge_toml": toml_text,
        "github_workflow_yml": workflow_text,
    }))
}

fn tool_verify_repo(root: &Path, args: &Value) -> Result<Value> {
    let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
    let strict = args.get("strict").and_then(Value::as_bool).unwrap_or(false);
    let target = resolve_confined_path(root, rel, true)?;
    let g1 = run_doctor(
        &target,
        &DoctorOptions {
            strict,
            ..DoctorOptions::default()
        },
    )?;
    let sha = keys::resolve_commit_sha(&target, None);
    let g2 = scan_repository(&target, &sha, &LedgerScanOptions::default())?;
    let probes = probe_all_extracted_barriers(&g2.graph);
    let failed_probes = probes.iter().filter(|p| !p.passed).count();
    let unguarded_t0 = g2
        .manifest
        .unguarded_flows
        .iter()
        .filter(|u| {
            g2.manifest
                .sinks
                .iter()
                .find(|s| s.id == u.sink_id)
                .is_some_and(|s| s.tier.is_tier0())
        })
        .count();
    let gate2_passed = unguarded_t0 == 0
        && g2.clone_analysis.drift_findings.is_empty()
        && g2.manifest.opaque_escapes.is_empty()
        && failed_probes == 0
        && g2.graph.skipped_files.is_empty();
    Ok(json!({
        "passed": g1.passed && gate2_passed,
        "gate1_passed": g1.passed,
        "gate1_findings": g1.findings.len(),
        "gate2_passed": gate2_passed,
        "gate2_unguarded_tier0": unguarded_t0,
        "gate2_clone_drift": g2.clone_analysis.drift_findings.len(),
        "gate2_skipped_files": g2.graph.skipped_files.len(),
        "gate2_manifest_digest": g2.manifest_digest,
    }))
}

fn tool_generate_sbom(root: &Path, args: &Value) -> Result<Value> {
    let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
    let target = resolve_confined_path(root, rel, true)?;
    let built = build_repo_cyclonedx_sbom(&target, None, None, None, true, true)?;
    Ok(json!({
        "sbom_ref": built.sbom_ref,
        "sbom_digest": built.sbom_digest,
        "component_count": built.sbom.components.len(),
        "sbom": built.sbom,
    }))
}

/// Loads a verifying key strictly as raw 64-char hex OR from a workspace-confined file path
/// (never reading arbitrary host files outside `workspace_root`).
fn load_confined_pubkey(root: &Path, spec: &str) -> Result<[u8; 32]> {
    if let Ok(arr) = keys::decode_hex_32(spec, "pubkey") {
        return Ok(arr);
    }
    let confined = resolve_confined_path(root, spec, true)?;
    let path_str = confined
        .to_str()
        .ok_or_else(|| anyhow!("non-UTF-8 pubkey path"))?;
    keys::load_verifying_key(path_str)
}
