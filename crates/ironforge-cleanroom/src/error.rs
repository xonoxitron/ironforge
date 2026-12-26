//! Shared error types, severity levels, bounded I/O, and deterministic containment path helpers
//! for `ironforge-cleanroom`.

use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum bytes read from any single file during Gate 1 cleanroom scanning (`16 MiB`).
pub const MAX_CLEANROOM_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum files visited during a single repository walk in Gate 1 (`50,000`).
pub const MAX_CLEANROOM_WALK_FILES: usize = 50_000;

/// Unified finding severity ordered from lowest (`Info`) to highest (`Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    /// Informational note or hygiene advisory.
    Info,
    /// Low-severity hardening suggestion.
    Low,
    /// Medium-severity policy warning requiring attention or sandboxing.
    Medium,
    /// High-severity cleanroom violation blocking promotion by default.
    High,
    /// Critical exploit-grade cleanroom violation requiring immediate block.
    Critical,
}

impl Severity {
    /// Returns a human-readable uppercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned by `ironforge-cleanroom` Gate 1 operations.
#[derive(Debug, Error)]
pub enum CleanroomError {
    /// Filesystem I/O failure with associated path.
    #[error("I/O error at `{path}`: {source}")]
    Io {
        /// Path that caused the I/O failure.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// JSON parsing or serialization error.
    #[error("JSON error ({context}): {source}")]
    Json {
        /// File or subsystem context.
        context: String,
        /// Underlying `serde_json` error.
        #[source]
        source: serde_json::Error,
    },

    /// YAML workflow parsing error.
    #[error("YAML error ({context}): {source}")]
    Yaml {
        /// File or subsystem context.
        context: String,
        /// Underlying `serde_yaml_ng` error.
        #[source]
        source: serde_yaml_ng::Error,
    },

    /// TOML manifest parsing error.
    #[error("TOML error ({context}): {source}")]
    Toml {
        /// File or subsystem context.
        context: String,
        /// Underlying `toml` error.
        #[source]
        source: toml::de::Error,
    },

    /// Invalid glob pattern encountered while compiling build-control matchers.
    #[error("invalid glob pattern `{pattern}`: {source}")]
    Glob {
        /// Raw glob pattern string.
        pattern: String,
        /// Underlying `globset` error.
        #[source]
        source: globset::Error,
    },

    /// Protocol schema or JCS error propagated from `ironforge-protocol`.
    #[error("protocol error: {0}")]
    Protocol(#[from] ironforge_protocol::ProtocolError),

    /// Cryptographic `IntentSeal/v1` verification error propagated from `intentseal-verify`.
    #[error("IntentSeal verification error: {0}")]
    IntentSeal(#[from] intentseal_verify::IntentSealError),

    /// Repository path is invalid, non-existent, symlinked, or escapes repository root.
    #[error("invalid repository path: {0}")]
    InvalidPath(String),

    /// TR39 hostile Unicode violations detected while strict cleanroom mode is enabled.
    #[error("TR39 hostile Unicode detected in `{file}` ({count} violation(s))")]
    Tr39Violation {
        /// Repository-relative file path containing the violation.
        file: String,
        /// Number of hostile Unicode / exfiltration findings detected.
        count: usize,
    },

    /// Build or CI control files were mutated without a valid `IntentSeal/v1` authorization.
    #[error(
        "build/CI control file mutation rejected for [{}]: {reason}",
        changed_files.join(", ")
    )]
    BuildFileMutationUnsealed {
        /// Repository-relative paths of protected build/CI control files that changed.
        changed_files: Vec<String>,
        /// Exact policy rejection reason.
        reason: String,
    },

    /// Context lock file verification failed.
    #[error("context.lock verification failed: {0}")]
    LockVerificationFailed(String),
}

/// Normalizes a repository-relative path into canonical POSIX `/`-separated form.
pub(crate) fn normalize_rel_path(path: &Path) -> String {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                parts.push(seg.to_string_lossy().into_owned());
            }
            Component::ParentDir => {
                parts.push("..".to_string());
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    parts.join("/")
}

/// Normalizes a raw string path (e.g., from a unified diff) into canonical POSIX form,
/// lexically collapsing internal `..` segments (`sub/../.github/workflows/ci.yml` ->
/// `.github/workflows/ci.yml`) while preserving leading `/` on absolute paths and leading `..`
/// on root-escaping paths so callers can detect and reject traversal or absolute escapes.
pub(crate) fn normalize_rel_str(raw: &str) -> String {
    let normalized_slashes = raw.trim().replace('\\', "/");
    let is_abs = normalized_slashes.starts_with('/');
    let stripped = normalized_slashes.trim_start_matches('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in stripped.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = out.last() {
                    if last != ".." {
                        out.pop();
                    } else {
                        out.push("..");
                    }
                } else if !is_abs {
                    out.push("..");
                }
            }
            other => out.push(other),
        }
    }
    if is_abs {
        format!("/{}", out.join("/"))
    } else {
        out.join("/")
    }
}

/// Validates that `repo_root` exists and is a directory (following the root path itself if the
/// OS temp/mount root uses symlinks, while rejecting missing paths and regular files).
pub(crate) fn ensure_repo_dir(repo_root: &Path) -> Result<(), CleanroomError> {
    let meta = fs::metadata(repo_root).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            CleanroomError::InvalidPath(format!(
                "repository path does not exist: {}",
                repo_root.display()
            ))
        } else {
            CleanroomError::Io {
                path: repo_root.to_path_buf(),
                source: e,
            }
        }
    })?;
    if !meta.is_dir() {
        return Err(CleanroomError::InvalidPath(format!(
            "repository path is not a directory: {}",
            repo_root.display()
        )));
    }
    Ok(())
}

/// Validates that `rel_path` is strictly repository-relative (non-empty, non-absolute, no `..`,
/// no Windows drive prefix, no NUL bytes).
pub(crate) fn validate_safe_repo_relative(rel_path: &Path) -> Result<(), CleanroomError> {
    let raw = rel_path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err(CleanroomError::InvalidPath(
            "path must be non-empty and contain no NUL bytes".to_string(),
        ));
    }
    if rel_path.is_absolute() || raw.starts_with('/') || raw.starts_with('\\') {
        return Err(CleanroomError::InvalidPath(format!(
            "absolute paths are forbidden inside repository context: `{}`",
            rel_path.display()
        )));
    }
    let mut saw_normal = false;
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') || s.contains('\\') || s == ".." {
                    return Err(CleanroomError::InvalidPath(format!(
                        "unsafe path segment `{s}` in `{}`",
                        rel_path.display()
                    )));
                }
                saw_normal = true;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CleanroomError::InvalidPath(format!(
                    "path traversal or root prefix forbidden: `{}`",
                    rel_path.display()
                )));
            }
        }
    }
    if !saw_normal {
        return Err(CleanroomError::InvalidPath(format!(
            "path `{}` resolves to repository root instead of a file",
            rel_path.display()
        )));
    }
    Ok(())
}

/// Resolves an optional repository-relative file strictly inside `repo_root`, rejecting absolute
/// paths, `..` traversal, symlinks (on the file OR any intermediate directory component inside
/// `repo_root`), and canonical escapes outside `repo_root`.
///
/// Returns `Ok(None)` if the file genuinely does not exist (`NotFound`), or `Ok(Some((canon_path,
/// normalized_rel)))` if it is a regular file strictly contained within `repo_root`.
pub(crate) fn resolve_contained_in_repo_optional(
    repo_root: &Path,
    rel_path: &Path,
) -> Result<Option<(PathBuf, String)>, CleanroomError> {
    validate_safe_repo_relative(rel_path)?;

    let canon_root = fs::canonicalize(repo_root).map_err(|source| CleanroomError::Io {
        path: repo_root.to_path_buf(),
        source,
    })?;

    // Walk component-by-component inside repo_root to reject intermediate or leaf symlinks.
    let normal_comps: Vec<&std::ffi::OsStr> = rel_path
        .components()
        .filter_map(|comp| match comp {
            Component::Normal(seg) => Some(seg),
            _ => None,
        })
        .collect();
    let mut cursor = repo_root.to_path_buf();
    for (idx, seg) in normal_comps.iter().enumerate() {
        cursor.push(seg);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CleanroomError::InvalidPath(format!(
                        "symlink escape forbidden in repository path `{}`",
                        rel_path.display()
                    )));
                }
                if idx + 1 < normal_comps.len() && !meta.file_type().is_dir() {
                    return Ok(None);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(CleanroomError::Io {
                    path: cursor,
                    source,
                });
            }
        }
    }

    let meta = match fs::symlink_metadata(&cursor) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(CleanroomError::Io {
                path: cursor,
                source,
            });
        }
    };
    if !meta.file_type().is_file() {
        return Ok(None);
    }

    let canon_file = fs::canonicalize(&cursor).map_err(|source| CleanroomError::Io {
        path: cursor,
        source,
    })?;
    if !canon_file.starts_with(&canon_root) {
        return Err(CleanroomError::InvalidPath(format!(
            "resolved path `{}` escapes repository root `{}`",
            canon_file.display(),
            canon_root.display()
        )));
    }
    let rel = canon_file
        .strip_prefix(&canon_root)
        .map(normalize_rel_path)
        .unwrap_or_else(|_| normalize_rel_path(rel_path));
    Ok(Some((canon_file, rel)))
}

/// Resolves a required repository-relative file strictly inside `repo_root`.
pub(crate) fn resolve_contained_in_repo(
    repo_root: &Path,
    rel_path: &Path,
) -> Result<(PathBuf, String), CleanroomError> {
    resolve_contained_in_repo_optional(repo_root, rel_path)?.ok_or_else(|| CleanroomError::Io {
        path: repo_root.join(rel_path),
        source: std::io::Error::new(ErrorKind::NotFound, "file not found inside repository"),
    })
}

/// Returns `true` for VCS, dependency-cache, and build-output directories that should be
/// skipped when walking a repository tree.
pub(crate) fn should_skip_dir(dir_name: &str) -> bool {
    matches!(
        dir_name,
        ".git"
            | "target"
            | "node_modules"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".tox"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".next"
            | ".nuxt"
            | ".svelte-kit"
            | "vendor"
    )
}

/// Reads a regular, non-symlinked file into memory with a strict byte ceiling (`max_bytes`),
/// preventing OOM DoS or `/dev/zero` exhaustion.
pub(crate) fn read_bytes_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, CleanroomError> {
    let meta = fs::symlink_metadata(path).map_err(|source| CleanroomError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(CleanroomError::InvalidPath(format!(
            "refusing to read symlinked file `{}`",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(CleanroomError::InvalidPath(format!(
            "refusing to read non-regular file `{}`",
            path.display()
        )));
    }

    let file = File::open(path).map_err(|source| CleanroomError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let initial_cap = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|source| CleanroomError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if (buf.len() as u64) > max_bytes {
        return Err(CleanroomError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                ErrorKind::InvalidData,
                format!("file exceeds cleanroom byte limit ({max_bytes} bytes)"),
            ),
        });
    }
    Ok(buf)
}

/// Reads a regular, non-symlinked file to UTF-8 text bounded by [`MAX_CLEANROOM_FILE_BYTES`].
pub(crate) fn read_to_string_checked(path: &Path) -> Result<String, CleanroomError> {
    let bytes = read_bytes_bounded(path, MAX_CLEANROOM_FILE_BYTES)?;
    String::from_utf8(bytes).map_err(|e| CleanroomError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(ErrorKind::InvalidData, e),
    })
}

/// Reads a regular, non-symlinked file to raw bytes bounded by [`MAX_CLEANROOM_FILE_BYTES`].
pub(crate) fn read_bytes_checked(path: &Path) -> Result<Vec<u8>, CleanroomError> {
    read_bytes_bounded(path, MAX_CLEANROOM_FILE_BYTES)
}
