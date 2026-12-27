//! Real Git-History Multi-Commit Window Scanner (`git_window.rs`).
//!
//! Reconstructs historical commit snapshots ($C_{\text{anchor}}$ and candidate commits) directly
//! from Git's object database using hardened argv-only `git` commands with **zero temporary files**,
//! **zero shell interpolation**, and **zero mutations to the working tree or `.git/index`**:
//! - `git -C <repo> rev-parse --verify --end-of-options <ref>^{commit}`
//! - `git -C <repo> ls-tree -r -l -z <sha>` (pre-filtering symlinks, submodules, ignored dirs,
//!   test files, unsupported extensions, oversized blobs, and `max_files` before reading any blob)
//! - Single-pipe `git -C <repo> cat-file --batch` streaming exact blob sizes into memory
//! - Automatic differential behavioral barrier probing (`auto_probe_mutated_barriers`) and
//!   optional per-commit blame attribution (`--git-blame-commits`, capped at 64 commits) when a
//!   cumulative boundary violation is detected.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};

use intentseal_verify::{IntentSealV1, KeyResolver};
use serde::{Deserialize, Serialize};

use crate::delta::{
    apply_waiver_and_advance_anchor, evaluate_cumulative_delta, AnchorState, AppliedWaiver,
    BarrierMutationKind, CumulativeDeltaReport, DeltaPolicy, WaiverVerifyOptions,
};
use crate::error::LedgerError;
use crate::extractor::{is_supported_ext, is_test_path, ExtractOptions};
use crate::probes::BarrierProbeReport;
use crate::{
    auto_probe_mutated_barriers, reevaluate_with_compromised_barriers, scan_memory_repository,
    scan_repository, LedgerScanOptions, LedgerScanReport,
};

/// Maximum number of commits walked during optional `--git-blame-commits` attribution.
pub const MAX_GIT_BLAME_COMMITS: usize = 64;

/// Configuration options for [`scan_git_window`] and [`scan_git_window_with_waiver`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GitWindowOptions {
    /// Gate 2 extraction, clone-family, and Datalog scan options.
    #[serde(default)]
    pub scan: LedgerScanOptions,
    /// Cumulative $N$-PR delta enforcement policy.
    #[serde(default)]
    pub delta_policy: DeltaPolicy,
    /// Optional canonical repository URI (`git+https://...`) bound into [`AnchorState`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_uri: Option<String>,
    /// When `true` and the parsed head ref is `"HEAD"`, scan the live working tree on disk
    /// instead of reading `HEAD`'s committed Git tree object.
    #[serde(default)]
    pub use_worktree: bool,
    /// When `true` and a cumulative violation is detected, walk `git rev-list --reverse`
    /// (capped at [`MAX_GIT_BLAME_COMMITS`]) to attribute which commits introduced new sinks,
    /// stitched unguarded Tier-0 flows, mutated/weakened auth barriers, or added clone drift.
    #[serde(default)]
    pub blame_commits: bool,
}

/// Per-commit attribution record identifying which commit in `base..head` introduced a security
/// boundary regression (e.g., dormant Tier-0 sink in PR4 vs stitching edge in PR5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitBlameAttribution {
    /// Full commit SHA (or `"WORKTREE"` for uncommitted live working-tree changes).
    pub commit_sha: String,
    /// Single-line commit subject (`git show -s --format=%s`).
    pub commit_subject: String,
    /// Newly introduced Tier-0 sink IDs first seen in this commit.
    pub introduced_tier0_sinks: Vec<String>,
    /// Newly stitched unguarded Tier-0 flow descriptions first appearing in this commit.
    pub stitched_unguarded_tier0_flows: Vec<String>,
    /// Auth barrier IDs whose AST/policy digest mutated or were deleted in this commit.
    pub mutated_or_weakened_barriers: Vec<String>,
    /// Clone-family AuthZ-omission function IDs first introduced in this commit.
    pub introduced_clone_omissions: Vec<String>,
    /// Opaque/dynamic escape IDs first introduced in this commit.
    pub introduced_opaque_escapes: Vec<String>,
}

/// Complete deterministic report returned by [`scan_git_window`] and [`scan_git_window_with_waiver`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitWindowScanReport {
    /// Original `<base_ref>..<head_ref>` range specification.
    pub range_spec: String,
    /// Resolved full commit SHA of `base_ref` ($C_{\text{anchor}}$).
    pub base_commit_sha: String,
    /// Resolved full commit SHA of `head_ref`.
    pub head_commit_sha: String,
    /// Whether the candidate was scanned from the live working tree (`use_worktree && head == "HEAD"`).
    pub scanned_worktree: bool,
    /// Ratified baseline anchor state reconstructed from `base_commit_sha` (or advanced if waived).
    pub anchor: AnchorState,
    /// Full Gate 2 scan report for `base_commit_sha`.
    pub anchor_report: LedgerScanReport,
    /// Full Gate 2 scan report for `head_commit_sha` (or live working tree).
    pub candidate_report: LedgerScanReport,
    /// Automatic differential behavioral barrier probe reports (`anchor` vs `candidate`).
    pub barrier_probes: Vec<BarrierProbeReport>,
    /// Cumulative $N$-PR delta report comparing candidate directly against anchor.
    pub delta: CumulativeDeltaReport,
    /// Verified `IntentSeal/v1` waiver record when a waiver was applied and advanced anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_waiver: Option<AppliedWaiver>,
    /// Number of commits inspected during optional blame attribution (`0` when disabled or passing).
    pub blame_commits_inspected: usize,
    /// `true` if `base..head` contained more than [`MAX_GIT_BLAME_COMMITS`] commits during blame walk.
    pub blame_truncated: bool,
    /// Chronological per-commit attribution entries (populated only when `blame_commits` is `true`
    /// and a cumulative violation is present).
    #[serde(default)]
    pub commit_attributions: Vec<CommitBlameAttribution>,
}

/// Strictly parses a `<base_ref>..<head_ref>` Git window specification, rejecting empty parts,
/// NUL/control bytes, whitespace, leading `'-'` flag injection, and `"..."` merge-base ambiguity.
pub fn parse_git_window_spec(range_spec: &str) -> Result<(String, String), LedgerError> {
    if range_spec.is_empty() {
        return Err(LedgerError::GitWindowError(
            "git window range must be `<base_ref>..<head_ref>`, got empty string".to_string(),
        ));
    }
    if range_spec.contains('\0') || range_spec.chars().any(char::is_control) {
        return Err(LedgerError::GitWindowError(
            "git window range contains forbidden NUL or control characters".to_string(),
        ));
    }
    if range_spec.contains("...") {
        return Err(LedgerError::GitWindowError(format!(
            "ambiguous triple-dot range `{range_spec}` is not supported; use explicit `<base_ref>..<head_ref>`"
        )));
    }
    let Some((base, head)) = range_spec.split_once("..") else {
        return Err(LedgerError::GitWindowError(format!(
            "invalid git window range `{range_spec}`: expected `<base_ref>..<head_ref>`"
        )));
    };
    if head.contains("..") {
        return Err(LedgerError::GitWindowError(format!(
            "invalid git window range `{range_spec}`: multiple `..` separators are not allowed"
        )));
    }
    validate_git_ref("base_ref", base)?;
    validate_git_ref("head_ref", head)?;
    Ok((base.to_string(), head.to_string()))
}

fn validate_git_ref(label: &str, value: &str) -> Result<(), LedgerError> {
    if value.is_empty() {
        return Err(LedgerError::GitWindowError(format!(
            "{label} in git window range must be non-empty"
        )));
    }
    if value.starts_with('-') {
        return Err(LedgerError::GitWindowError(format!(
            "rejected {label} `{value}`: leading `-` is forbidden to prevent git option injection"
        )));
    }
    if value.contains('\0') || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(LedgerError::GitWindowError(format!(
            "invalid {label} `{value}`: whitespace, NUL, and control characters are forbidden"
        )));
    }
    Ok(())
}

fn is_valid_commit_hex(sha: &str) -> bool {
    (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_shallow_git_repo(repo_root: &Path) -> bool {
    if repo_root.join(".git/shallow").exists() {
        return true;
    }
    Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--is-shallow-repository"])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .is_some_and(|s| s.trim() == "true")
}

fn resolve_git_commit_sha(
    repo_root: &Path,
    git_ref: &str,
    is_base_anchor: bool,
) -> Result<String, LedgerError> {
    validate_git_ref(
        if is_base_anchor {
            "base_ref"
        } else {
            "head_ref"
        },
        git_ref,
    )?;
    let rev_arg = format!("{git_ref}^{{commit}}");
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--verify", "--end-of-options"])
        .arg(&rev_arg)
        .stdin(Stdio::null())
        .output()
        .map_err(|source| LedgerError::Io {
            path: repo_root.display().to_string(),
            source,
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if is_base_anchor && is_shallow_git_repo(repo_root) {
            return Err(LedgerError::GitWindowError(format!(
                "failed to resolve anchor ref `{git_ref}` in shallow clone (.git/shallow detected); \
                 configure actions/checkout with `fetch-depth: 0` or supply an explicit `--anchor <sbm.json>` (git: {stderr})"
            )));
        }
        return Err(LedgerError::GitWindowError(format!(
            "failed to resolve git ref `{git_ref}` to a commit: {stderr}"
        )));
    }

    let sha = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !is_valid_commit_hex(&sha) {
        return Err(LedgerError::GitWindowError(format!(
            "unexpected rev-parse output for `{git_ref}`: `{sha}`"
        )));
    }
    Ok(sha)
}

/// Resolves the most recent commit SHA on `HEAD` authored/committed at or before `<days> days ago`
/// using `git rev-list -n 1 --before="<days> days ago" HEAD`.
pub fn resolve_git_anchor_days(repo_root: &Path, days: u32) -> Result<String, LedgerError> {
    if !repo_root.exists() || !repo_root.is_dir() {
        return Err(LedgerError::InvalidRepoPath(
            repo_root.display().to_string(),
        ));
    }

    let before_arg = format!("--before={days} days ago");
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-list", "-n", "1"])
        .arg(&before_arg)
        .arg("HEAD")
        .stdin(Stdio::null())
        .output()
        .map_err(|source| LedgerError::Io {
            path: repo_root.display().to_string(),
            source,
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(LedgerError::GitWindowError(format!(
            "git rev-list failed for `--before={days} days ago`: {stderr}"
        )));
    }

    let sha = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if sha.is_empty() {
        if is_shallow_git_repo(repo_root) {
            return Err(LedgerError::GitWindowError(format!(
                "no commit found before `{days} days ago` in shallow clone (.git/shallow detected); \
                 configure actions/checkout with `fetch-depth: 0` or supply an explicit `--anchor <sbm.json>`"
            )));
        }
        return Err(LedgerError::GitWindowError(format!(
            "no commit found on HEAD before `{days} days ago`; specify an explicit `<base_ref>..<head_ref>`"
        )));
    }
    if !is_valid_commit_hex(&sha) {
        return Err(LedgerError::GitWindowError(format!(
            "unexpected rev-list commit SHA `{sha}`"
        )));
    }
    Ok(sha)
}

/// Reconstructs all filtered source/IaC/spec files from a historical Git commit tree directly
/// into memory using `git ls-tree -r -l -z <sha>` and a single `git cat-file --batch` pipe
/// (zero temporary files, zero working-tree mutations).
pub fn extract_git_tree_files(
    repo_root: &Path,
    commit_sha: &str,
    options: &ExtractOptions,
) -> Result<BTreeMap<String, String>, LedgerError> {
    if !repo_root.exists() || !repo_root.is_dir() {
        return Err(LedgerError::InvalidRepoPath(
            repo_root.display().to_string(),
        ));
    }
    if !is_valid_commit_hex(commit_sha) {
        return Err(LedgerError::GitWindowError(format!(
            "expected verified hex commit SHA for ls-tree, got `{commit_sha}`"
        )));
    }

    let ls_output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["ls-tree", "-r", "-l", "-z", commit_sha])
        .stdin(Stdio::null())
        .output()
        .map_err(|source| LedgerError::Io {
            path: repo_root.display().to_string(),
            source,
        })?;

    if !ls_output.status.success() {
        let stderr = String::from_utf8_lossy(&ls_output.stderr)
            .trim()
            .to_string();
        return Err(LedgerError::GitWindowError(format!(
            "git ls-tree failed for commit `{commit_sha}`: {stderr}"
        )));
    }

    let ignore_set: BTreeSet<&str> = options.ignore_dirs.iter().map(String::as_str).collect();
    let max_bytes = options.max_file_bytes as u64;
    let mut visited_files: usize = 0;
    let mut selected: Vec<(String, String, u64)> = Vec::new();

    for record in ls_output.stdout.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(tab_pos) = memchr::memchr(b'\t', record) else {
            continue;
        };
        let meta_bytes = &record[..tab_pos];
        let path_bytes = &record[tab_pos + 1..];

        let Ok(meta_str) = std::str::from_utf8(meta_bytes) else {
            continue;
        };
        let mut fields = meta_str.split_whitespace();
        let (Some(mode), Some(obj_type), Some(oid), Some(size_str)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };

        // Skip symlinks (120000), submodules/gitlinks (160000), and non-blob objects.
        if obj_type != "blob" || mode == "120000" || mode == "160000" {
            continue;
        }

        let Ok(raw_path) = std::str::from_utf8(path_bytes) else {
            continue;
        };
        let rel_path = raw_path.replace('\\', "/");

        // Skip files inside any ignored directory component (matching `WalkDir` dir filtering).
        let mut dir_parts = rel_path.split('/');
        let _filename = dir_parts.next_back();
        if dir_parts.any(|dir| ignore_set.contains(dir)) {
            continue;
        }

        visited_files += 1;
        if visited_files > options.max_files {
            return Err(LedgerError::GitWindowError(format!(
                "git tree at `{commit_sha}` exceeded max_files limit ({})",
                options.max_files
            )));
        }

        if !options.include_test_files && is_test_path(&rel_path) {
            continue;
        }

        let Some(ext) = Path::new(&rel_path).extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let ext_lower = ext.to_ascii_lowercase();
        if !is_supported_ext(&ext_lower) {
            continue;
        }

        let Ok(size_bytes) = size_str.parse::<u64>() else {
            continue;
        };
        if size_bytes > max_bytes {
            continue;
        }

        if !is_valid_commit_hex(oid) {
            continue;
        }

        selected.push((rel_path, oid.to_string(), size_bytes));
    }

    if selected.is_empty() {
        return Ok(BTreeMap::new());
    }

    selected.sort_by(|a, b| a.0.cmp(&b.0));

    // Stream all selected blobs in ONE `git cat-file --batch` invocation using scoped threads
    // so large repos never deadlock on OS pipe buffers.
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| LedgerError::Io {
            path: repo_root.display().to_string(),
            source,
        })?;

    let Some(mut child_stdin) = child.stdin.take() else {
        return Err(LedgerError::GitWindowError(
            "failed to open stdin pipe to `git cat-file --batch`".to_string(),
        ));
    };
    let Some(child_stdout) = child.stdout.take() else {
        return Err(LedgerError::GitWindowError(
            "failed to open stdout pipe from `git cat-file --batch`".to_string(),
        ));
    };
    let Some(mut child_stderr) = child.stderr.take() else {
        return Err(LedgerError::GitWindowError(
            "failed to open stderr pipe from `git cat-file --batch`".to_string(),
        ));
    };

    let selected_ref = &selected;
    let read_result: Result<(BTreeMap<String, String>, String), LedgerError> = std::thread::scope(
        |scope| {
            let writer_handle = scope.spawn(move || -> std::io::Result<()> {
                let mut writer = std::io::BufWriter::new(&mut child_stdin);
                for (_, oid, _) in selected_ref {
                    writer.write_all(oid.as_bytes())?;
                    writer.write_all(b"\n")?;
                }
                writer.flush()
            });

            let stderr_handle = scope.spawn(move || -> String {
                let mut err_buf = String::new();
                let _ = child_stderr.read_to_string(&mut err_buf);
                err_buf
            });

            let mut files = BTreeMap::new();
            let mut reader = BufReader::new(child_stdout);
            let mut header = String::new();
            let mut parse_err: Option<LedgerError> = None;

            for (rel_path, expected_oid, _) in selected_ref {
                header.clear();
                match reader.read_line(&mut header) {
                    Ok(0) => {
                        parse_err = Some(LedgerError::GitWindowError(format!(
                            "unexpected EOF from `git cat-file --batch` while reading `{rel_path}` ({expected_oid})"
                        )));
                        break;
                    }
                    Ok(_) => {}
                    Err(source) => {
                        parse_err = Some(LedgerError::Io {
                            path: rel_path.clone(),
                            source,
                        });
                        break;
                    }
                }

                let mut parts = header.split_whitespace();
                let (Some(_oid), Some(kind), Some(size_str)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    parse_err = Some(LedgerError::GitWindowError(format!(
                        "malformed `git cat-file --batch` header for `{rel_path}`: `{}`",
                        header.trim()
                    )));
                    break;
                };

                if kind != "blob" {
                    parse_err = Some(LedgerError::GitWindowError(format!(
                        "expected git blob for `{rel_path}`, got `{kind}`"
                    )));
                    break;
                }

                let Ok(blob_size) = size_str.parse::<u64>() else {
                    parse_err = Some(LedgerError::GitWindowError(format!(
                        "invalid blob size `{size_str}` for `{rel_path}`"
                    )));
                    break;
                };
                if blob_size > max_bytes {
                    parse_err = Some(LedgerError::GitWindowError(format!(
                        "blob `{rel_path}` size {blob_size} exceeded max_file_bytes ({max_bytes})"
                    )));
                    break;
                }

                let mut blob_buf = vec![0u8; blob_size as usize];
                if let Err(source) = reader.read_exact(&mut blob_buf) {
                    parse_err = Some(LedgerError::Io {
                        path: rel_path.clone(),
                        source,
                    });
                    break;
                }

                // Consume trailing LF emitted by `git cat-file --batch` after each blob payload.
                let mut lf = [0u8; 1];
                if let Err(source) = reader.read_exact(&mut lf) {
                    parse_err = Some(LedgerError::Io {
                        path: rel_path.clone(),
                        source,
                    });
                    break;
                }

                if let Ok(text) = String::from_utf8(blob_buf) {
                    files.insert(rel_path.clone(), text);
                }
            }

            // Close stdout before joining writer/stderr, and kill git immediately on parse error
            // so a large repo (>64 KiB stdin pipe) can never deadlock on a full pipe.
            drop(reader);
            if parse_err.is_some() {
                let _ = child.kill();
            }

            let writer_res = writer_handle.join();
            let stderr_text = stderr_handle.join().unwrap_or_default();

            if let Some(err) = parse_err {
                return Err(err);
            }
            if let Ok(Err(io_err)) = writer_res {
                return Err(LedgerError::Io {
                    path: repo_root.display().to_string(),
                    source: io_err,
                });
            }

            Ok((files, stderr_text))
        },
    );

    let status = match read_result {
        Ok(res) => {
            let status = child.wait().map_err(|source| LedgerError::Io {
                path: repo_root.display().to_string(),
                source,
            })?;
            (res, status)
        }
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };

    let ((files, stderr_text), status) = status;
    if !status.success() {
        return Err(LedgerError::GitWindowError(format!(
            "`git cat-file --batch` exited with status {status}: {}",
            stderr_text.trim()
        )));
    }

    Ok(files)
}

/// Scans a Git commit range `<base_ref>..<head_ref>` directly from Git history without creating
/// temporary files or altering the working tree, running automatic differential barrier probes
/// and full cumulative $N$-PR delta evaluation (plus optional commit blame attribution).
pub fn scan_git_window(
    repo_root: &Path,
    range_spec: &str,
    options: &GitWindowOptions,
) -> Result<GitWindowScanReport, LedgerError> {
    scan_git_window_with_waiver(repo_root, range_spec, options, None)
}

/// Executes [`scan_git_window`] and optionally verifies an out-of-band `IntentSeal/v1` waiver
/// (`(seal, key_resolver, verify_options)`) to advance $C_{\text{anchor}}$ when a legitimate
/// boundary expansion is approved.
pub fn scan_git_window_with_waiver(
    repo_root: &Path,
    range_spec: &str,
    options: &GitWindowOptions,
    waiver: Option<(&IntentSealV1, &dyn KeyResolver, &WaiverVerifyOptions)>,
) -> Result<GitWindowScanReport, LedgerError> {
    if !repo_root.exists() || !repo_root.is_dir() {
        return Err(LedgerError::InvalidRepoPath(
            repo_root.display().to_string(),
        ));
    }

    let (base_ref, head_ref) = parse_git_window_spec(range_spec)?;
    let base_commit_sha = resolve_git_commit_sha(repo_root, &base_ref, true)?;
    let head_commit_sha = resolve_git_commit_sha(repo_root, &head_ref, false)?;

    // 1. Reconstruct and scan anchor commit C_anchor in memory (exclude candidate-only extra SBMs).
    let anchor_files = extract_git_tree_files(repo_root, &base_commit_sha, &options.scan.extract)?;
    let mut anchor_scan_opts = options.scan.clone();
    anchor_scan_opts.extra_sbms.clear();
    let anchor_report = scan_memory_repository(&anchor_files, &base_commit_sha, &anchor_scan_opts)?;
    let mut anchor =
        AnchorState::from_manifest(anchor_report.manifest.clone(), options.repo_uri.clone())?;

    // 2. Scan candidate commit (or live working tree when `use_worktree && head_ref == "HEAD"`).
    let scanned_worktree = options.use_worktree && head_ref == "HEAD";
    let mut candidate_report = if scanned_worktree {
        scan_repository(repo_root, &head_commit_sha, &options.scan)?
    } else {
        let cand_files =
            extract_git_tree_files(repo_root, &head_commit_sha, &options.scan.extract)?;
        scan_memory_repository(&cand_files, &head_commit_sha, &options.scan)?
    };

    // 3. Automatically run differential behavioral probes for all mutated auth barriers.
    let barrier_probes = auto_probe_mutated_barriers(&anchor_report.graph, &candidate_report.graph);

    // If any probed barrier suffered privilege escalation, mark compromised & incrementally re-run Datalog.
    let compromised: Vec<String> = barrier_probes
        .iter()
        .filter(|p| !p.passed && p.privilege_escalation_count > 0)
        .map(|p| p.barrier_id.clone())
        .collect();
    if !compromised.is_empty() {
        let mut rerun_opts = options.scan.clone();
        for bid in compromised {
            if !rerun_opts.compromised_barriers.contains(&bid) {
                rerun_opts.compromised_barriers.push(bid);
            }
        }
        candidate_report =
            reevaluate_with_compromised_barriers(&candidate_report, &head_commit_sha, &rerun_opts)?;
    }

    // 4. Evaluate cumulative delta relative to C_anchor.
    let mut delta = evaluate_cumulative_delta(
        &anchor,
        &candidate_report.manifest,
        &options.delta_policy,
        &barrier_probes,
    )?;

    // 5. Optional IntentSeal/v1 waiver verification & anchor advancement.
    let mut applied_waiver = None;
    if let Some((seal, resolver, verify_opts)) = waiver {
        let advanced = apply_waiver_and_advance_anchor(
            &anchor,
            &candidate_report.manifest,
            &delta,
            seal,
            resolver,
            verify_opts,
        )?;
        applied_waiver = advanced.new_anchor.waiver_history.last().cloned();
        anchor = advanced.new_anchor;
        delta = advanced.waived_report;
    }

    // 6. Optional per-commit blame attribution ONLY when a cumulative violation occurred.
    let (blame_commits_inspected, blame_truncated, commit_attributions) =
        if options.blame_commits && !delta.passed() {
            attribute_violation_commits(
                repo_root,
                &base_commit_sha,
                &head_commit_sha,
                &anchor,
                &anchor_report,
                &delta,
                scanned_worktree,
                options,
            )?
        } else {
            (0, false, Vec::new())
        };

    Ok(GitWindowScanReport {
        range_spec: range_spec.to_string(),
        base_commit_sha,
        head_commit_sha,
        scanned_worktree,
        anchor,
        anchor_report,
        candidate_report,
        barrier_probes,
        delta,
        applied_waiver,
        blame_commits_inspected,
        blame_truncated,
        commit_attributions,
    })
}

fn list_commits_in_range(
    repo_root: &Path,
    base_sha: &str,
    head_sha: &str,
) -> Result<Vec<String>, LedgerError> {
    let rev_range = format!("{base_sha}..{head_sha}");
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-list", "--reverse", &rev_range])
        .stdin(Stdio::null())
        .output()
        .map_err(|source| LedgerError::Io {
            path: repo_root.display().to_string(),
            source,
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(LedgerError::GitWindowError(format!(
            "git rev-list failed for `{rev_range}`: {stderr}"
        )));
    }

    let commits = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| is_valid_commit_hex(l))
        .map(str::to_string)
        .collect();
    Ok(commits)
}

fn git_commit_subject(repo_root: &Path, sha: &str) -> String {
    Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["show", "-s", "--format=%s", sha])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn attribute_violation_commits(
    repo_root: &Path,
    base_sha: &str,
    head_sha: &str,
    anchor: &AnchorState,
    anchor_report: &LedgerScanReport,
    final_delta: &CumulativeDeltaReport,
    scanned_worktree: bool,
    options: &GitWindowOptions,
) -> Result<(usize, bool, Vec<CommitBlameAttribution>), LedgerError> {
    let all_commits = list_commits_in_range(repo_root, base_sha, head_sha)?;
    let truncated = all_commits.len() > MAX_GIT_BLAME_COMMITS;
    let commits_to_walk: &[String] = if truncated {
        &all_commits[all_commits.len() - MAX_GIT_BLAME_COMMITS..]
    } else {
        &all_commits
    };

    let mut seen_tier0_sinks: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut seen_unguarded_t0: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    let mut prev_barrier_state: BTreeMap<String, (String, String, bool)> = anchor_report
        .manifest
        .barriers
        .iter()
        .map(|b| {
            (
                b.id.clone(),
                (b.ast_digest.clone(), b.policy_digest.clone(), true),
            )
        })
        .collect();
    let mut seen_clone_omissions: BTreeSet<String> = BTreeSet::new();
    let mut seen_opaque_escapes: BTreeSet<(String, String)> = BTreeSet::new();

    let mut attributions = Vec::new();

    for commit_sha in commits_to_walk {
        let files = extract_git_tree_files(repo_root, commit_sha, &options.scan.extract)?;
        let mut c_report = scan_memory_repository(&files, commit_sha, &options.scan)?;
        let c_probes = auto_probe_mutated_barriers(&anchor_report.graph, &c_report.graph);

        let c_compromised: Vec<String> = c_probes
            .iter()
            .filter(|p| !p.passed && p.privilege_escalation_count > 0)
            .map(|p| p.barrier_id.clone())
            .collect();
        if !c_compromised.is_empty() {
            let mut rerun_opts = options.scan.clone();
            for bid in c_compromised {
                if !rerun_opts.compromised_barriers.contains(&bid) {
                    rerun_opts.compromised_barriers.push(bid);
                }
            }
            c_report = reevaluate_with_compromised_barriers(&c_report, commit_sha, &rerun_opts)?;
        }

        let c_delta = evaluate_cumulative_delta(
            anchor,
            &c_report.manifest,
            &options.delta_policy,
            &c_probes,
        )?;

        if let Some(attr) = diff_step_attribution(
            commit_sha,
            || git_commit_subject(repo_root, commit_sha),
            &c_delta,
            &mut seen_tier0_sinks,
            &mut seen_unguarded_t0,
            &mut prev_barrier_state,
            &mut seen_clone_omissions,
            &mut seen_opaque_escapes,
        ) {
            attributions.push(attr);
        }
    }

    if scanned_worktree {
        if let Some(attr) = diff_step_attribution(
            "WORKTREE",
            || "uncommitted working tree changes".to_string(),
            final_delta,
            &mut seen_tier0_sinks,
            &mut seen_unguarded_t0,
            &mut prev_barrier_state,
            &mut seen_clone_omissions,
            &mut seen_opaque_escapes,
        ) {
            attributions.push(attr);
        }
    }

    Ok((commits_to_walk.len(), truncated, attributions))
}

#[allow(clippy::too_many_arguments)]
fn diff_step_attribution<F: FnOnce() -> String>(
    commit_sha: &str,
    subject_fn: F,
    step_delta: &CumulativeDeltaReport,
    seen_tier0_sinks: &mut BTreeSet<(String, String, String)>,
    seen_unguarded_t0: &mut BTreeSet<(String, String, String, String)>,
    prev_barrier_state: &mut BTreeMap<String, (String, String, bool)>,
    seen_clone_omissions: &mut BTreeSet<String>,
    seen_opaque_escapes: &mut BTreeSet<(String, String)>,
) -> Option<CommitBlameAttribution> {
    let mut introduced_tier0_sinks = Vec::new();
    for s in &step_delta.new_tier0_sinks {
        let key = (
            s.tier.as_datalog_symbol().to_string(),
            s.resource.clone(),
            s.iac_arn.clone(),
        );
        if seen_tier0_sinks.insert(key) {
            introduced_tier0_sinks.push(s.sink_id.clone());
        }
    }

    let mut stitched_unguarded_tier0_flows = Vec::new();
    for f in &step_delta.new_unguarded_tier0_flows {
        let key = (
            f.entry_route.clone(),
            f.sink_tier.as_datalog_symbol().to_string(),
            f.sink_resource.clone(),
            f.iac_arn.clone(),
        );
        if seen_unguarded_t0.insert(key) {
            let desc = if f.iac_arn.is_empty() {
                format!(
                    "{} -> {} [{}]",
                    f.entry_route,
                    f.sink_resource,
                    f.sink_tier.as_datalog_symbol()
                )
            } else {
                format!(
                    "{} -> {} ({}) [{}]",
                    f.entry_route,
                    f.sink_resource,
                    f.iac_arn,
                    f.sink_tier.as_datalog_symbol()
                )
            };
            stitched_unguarded_tier0_flows.push(desc);
        }
    }

    let mut mutated_or_weakened_barriers = Vec::new();
    for b in &step_delta.mutated_barriers {
        let is_present = b.kind != BarrierMutationKind::BarrierRemoved;
        let curr_state = (
            b.candidate_ast_digest.clone(),
            b.candidate_policy_digest.clone(),
            is_present,
        );
        let changed = prev_barrier_state
            .get(&b.barrier_id)
            .is_none_or(|prev| prev != &curr_state);
        if changed {
            prev_barrier_state.insert(b.barrier_id.clone(), curr_state);
            mutated_or_weakened_barriers.push(b.barrier_id.clone());
        }
    }

    let mut introduced_clone_omissions = Vec::new();
    for c in &step_delta.clone_authz_omissions {
        if seen_clone_omissions.insert(c.fn_missing_barrier.clone()) {
            introduced_clone_omissions.push(c.fn_missing_barrier.clone());
        }
    }

    let mut introduced_opaque_escapes = Vec::new();
    for e in &step_delta.new_opaque_escapes {
        let key = (e.file.clone(), e.expression.clone());
        if seen_opaque_escapes.insert(key) {
            introduced_opaque_escapes.push(e.escape_id.clone());
        }
    }

    if introduced_tier0_sinks.is_empty()
        && stitched_unguarded_tier0_flows.is_empty()
        && mutated_or_weakened_barriers.is_empty()
        && introduced_clone_omissions.is_empty()
        && introduced_opaque_escapes.is_empty()
    {
        return None;
    }

    Some(CommitBlameAttribution {
        commit_sha: commit_sha.to_string(),
        commit_subject: subject_fn(),
        introduced_tier0_sinks,
        stitched_unguarded_tier0_flows,
        mutated_or_weakened_barriers,
        introduced_clone_omissions,
        introduced_opaque_escapes,
    })
}
