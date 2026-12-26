//! Unified single-walk repository index for IRONFORGE Gate 1 (`ironforge-cleanroom`).
//!
//! Performs ONE bounded `WalkDir` traversal over a repository (`follow_links(false)`,
//! unified VCS/cache directory filtering, and [`MAX_CLEANROOM_WALK_FILES`]) and classifies every
//! regular file into deterministic, sorted buckets consumed by `tr39`, `context_lock`,
//! `quarantine`, `pkggate`, and `doctor`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::context_lock::compile_glob_set;
use crate::error::{
    ensure_repo_dir, normalize_rel_path, resolve_contained_in_repo_optional, should_skip_dir,
    CleanroomError, MAX_CLEANROOM_WALK_FILES,
};
use crate::pkggate::is_package_manifest_file;
use crate::quarantine::{classify_ci_file, CiFileKind};
use crate::tr39::is_agent_rules_path;

/// Canonical MCP manifest relative paths discovered inside a repository.
pub(crate) const REPO_MCP_CANDIDATES: &[&str] = &[
    "mcp.json",
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
];

/// A single regular, non-symlinked repository file recorded by [`CleanroomRepoIndex`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IndexedFile {
    /// Canonical POSIX `/`-separated path relative to the repository root.
    pub rel_path: String,
    /// Full filesystem path on disk ready for bounded reading.
    pub abs_path: PathBuf,
}

/// A CI / build script file classified by [`CleanroomRepoIndex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IndexedCiFile {
    /// Canonical POSIX `/`-separated path relative to the repository root.
    pub(crate) rel_path: String,
    /// Full filesystem path on disk.
    pub(crate) abs_path: PathBuf,
    /// Classified CI file kind.
    pub(crate) kind: CiFileKind,
}

/// Deterministic, single-walk repository index powering Gate 1 (`tr39`, `context_lock`,
/// `quarantine`, `pkggate`, and `doctor`).
#[derive(Debug, Clone)]
pub struct CleanroomRepoIndex {
    auto_rules_files: Vec<IndexedFile>,
    rules_files: Vec<IndexedFile>,
    build_control_globs: Vec<String>,
    build_control_files: Vec<IndexedFile>,
    ci_files: Vec<IndexedCiFile>,
    package_files: Vec<IndexedFile>,
    mcp_files: Vec<IndexedFile>,
    mcp_symlink_error: Option<String>,
    visited_file_count: usize,
}

impl CleanroomRepoIndex {
    /// Walks `repo_root` exactly once (`follow_links(false)`), enforcing
    /// [`MAX_CLEANROOM_WALK_FILES`], skipping VCS/cache/build directories, and classifying
    /// regular files into sorted deterministic buckets.
    ///
    /// - `build_control_globs`: glob patterns used to populate [`Self::build_control_files`].
    ///   Pass an empty slice when build-control tree hashing is not required.
    /// - `extra_rules_paths`: explicit repository-relative rules files verified via strict
    ///   containment checks and merged into [`Self::rules_files`].
    pub fn walk(
        repo_root: &Path,
        build_control_globs: &[String],
        extra_rules_paths: &[PathBuf],
    ) -> Result<Self, CleanroomError> {
        ensure_repo_dir(repo_root)?;

        let glob_set = if build_control_globs.is_empty() {
            None
        } else {
            Some(compile_glob_set(build_control_globs)?)
        };

        let mut auto_rules_map: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut build_control_files: Vec<IndexedFile> = Vec::new();
        let mut ci_files: Vec<IndexedCiFile> = Vec::new();
        let mut package_files: Vec<IndexedFile> = Vec::new();
        let mut mcp_files: Vec<IndexedFile> = Vec::new();
        let mut mcp_symlink_error: Option<String> = None;
        let mut visited_file_count: usize = 0;

        for entry in WalkDir::new(repo_root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if e.file_type().is_dir() {
                    let name = e.file_name().to_string_lossy();
                    return !should_skip_dir(&name);
                }
                true
            })
        {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    let path = err.path().unwrap_or(repo_root).to_path_buf();
                    if let Some(io_err) = err.into_io_error() {
                        return Err(CleanroomError::Io {
                            path,
                            source: io_err,
                        });
                    }
                    continue;
                }
            };

            let ft = entry.file_type();
            if ft.is_symlink() {
                // `follow_links(false)` never descends into symlinks, but we still detect
                // symlinks shadowing canonical MCP config paths so `discover_repo_mcp_pins`
                // fails closed identically to `resolve_contained_in_repo_optional`.
                if mcp_symlink_error.is_none() {
                    if let Ok(rel) = entry.path().strip_prefix(repo_root) {
                        let rel_str = normalize_rel_path(rel);
                        let matched_mcp = match rel_str.as_str() {
                            ".cursor" => Some(".cursor/mcp.json"),
                            ".vscode" => Some(".vscode/mcp.json"),
                            "mcp.json" | ".mcp.json" | ".cursor/mcp.json" | ".vscode/mcp.json" => {
                                Some(rel_str.as_str())
                            }
                            _ => None,
                        };
                        if let Some(target) = matched_mcp {
                            mcp_symlink_error = Some(format!(
                                "symlink escape forbidden in repository path `{target}`"
                            ));
                        }
                    }
                }
                continue;
            }

            if !ft.is_file() {
                continue;
            }

            visited_file_count += 1;
            if visited_file_count > MAX_CLEANROOM_WALK_FILES {
                return Err(CleanroomError::InvalidPath(format!(
                    "repository walk exceeded cleanroom file cap ({MAX_CLEANROOM_WALK_FILES})"
                )));
            }

            let Ok(rel) = entry.path().strip_prefix(repo_root) else {
                continue;
            };
            let rel_str = normalize_rel_path(rel);
            let abs_path = entry.path().to_path_buf();

            if is_agent_rules_path(&rel_str) {
                auto_rules_map.insert(rel_str.clone(), abs_path.clone());
            }

            if let Some(ref gs) = glob_set {
                if gs.is_match(&rel_str) {
                    build_control_files.push(IndexedFile {
                        rel_path: rel_str.clone(),
                        abs_path: abs_path.clone(),
                    });
                }
            }

            if let Some(kind) = classify_ci_file(&rel_str) {
                ci_files.push(IndexedCiFile {
                    rel_path: rel_str.clone(),
                    abs_path: abs_path.clone(),
                    kind,
                });
            }

            if is_package_manifest_file(&rel_str) {
                package_files.push(IndexedFile {
                    rel_path: rel_str.clone(),
                    abs_path: abs_path.clone(),
                });
            }

            if REPO_MCP_CANDIDATES.contains(&rel_str.as_str()) {
                mcp_files.push(IndexedFile {
                    rel_path: rel_str,
                    abs_path,
                });
            }
        }

        // Merge explicitly supplied extra rules paths (strictly contained in `repo_root`).
        let mut merged_rules_map = auto_rules_map.clone();
        for extra in extra_rules_paths {
            if let Some((canon_path, rel_str)) =
                resolve_contained_in_repo_optional(repo_root, extra)?
            {
                merged_rules_map.entry(rel_str).or_insert(canon_path);
            }
        }

        let auto_rules_files: Vec<IndexedFile> = auto_rules_map
            .into_iter()
            .map(|(rel_path, abs_path)| IndexedFile { rel_path, abs_path })
            .collect();
        let rules_files: Vec<IndexedFile> = merged_rules_map
            .into_iter()
            .map(|(rel_path, abs_path)| IndexedFile { rel_path, abs_path })
            .collect();

        build_control_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        ci_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        package_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        mcp_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        Ok(Self {
            auto_rules_files,
            rules_files,
            build_control_globs: build_control_globs.to_vec(),
            build_control_files,
            ci_files,
            package_files,
            mcp_files,
            mcp_symlink_error,
            visited_file_count,
        })
    }

    /// Returns the sorted list of TR39 target files (auto-discovered rules files plus any
    /// validated `extra_rules_paths`).
    #[must_use]
    pub fn rules_files(&self) -> &[IndexedFile] {
        &self.rules_files
    }

    /// Returns only the auto-discovered rules files matched by
    /// [`is_agent_rules_path`](crate::tr39::is_agent_rules_path) during the walk.
    #[must_use]
    pub(crate) fn auto_rules_files(&self) -> &[IndexedFile] {
        &self.auto_rules_files
    }

    /// Returns the build/CI control globs used when constructing this index.
    #[must_use]
    pub fn build_control_globs(&self) -> &[String] {
        &self.build_control_globs
    }

    /// Returns the sorted list of regular files matching [`Self::build_control_globs`].
    #[must_use]
    pub fn build_control_files(&self) -> &[IndexedFile] {
        &self.build_control_files
    }

    /// Returns the sorted list of classified CI / build script files.
    #[must_use]
    pub(crate) fn ci_files(&self) -> &[IndexedCiFile] {
        &self.ci_files
    }

    /// Returns the sorted list of CI / build script file relative paths discovered.
    #[must_use]
    pub fn ci_file_paths(&self) -> Vec<&str> {
        self.ci_files.iter().map(|f| f.rel_path.as_str()).collect()
    }

    /// Returns the sorted list of package manifests, lockfiles, and lifecycle hooks.
    #[must_use]
    pub fn package_files(&self) -> &[IndexedFile] {
        &self.package_files
    }

    /// Returns the sorted list of discovered in-repo MCP configuration files.
    #[must_use]
    pub fn mcp_files(&self) -> &[IndexedFile] {
        &self.mcp_files
    }

    /// Returns an error message if a symlink shadowed any canonical MCP config path.
    #[must_use]
    pub(crate) fn mcp_symlink_error(&self) -> Option<&str> {
        self.mcp_symlink_error.as_deref()
    }

    /// Returns the total number of regular files visited during the single repository walk.
    #[must_use]
    pub const fn visited_file_count(&self) -> usize {
        self.visited_file_count
    }
}
