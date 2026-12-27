//! Declarative `ironforge.toml` loader with strict repository containment and symlink refusal.
//!
//! Resolution precedence:
//! 1. Explicit CLI flags
//! 2. `ironforge.toml` (auto-discovered at `<repo_root>/ironforge.toml` or supplied via `--config`)
//! 3. `context.lock` pinned policies
//! 4. Compiled-in IRONFORGE defaults

use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};
use ironforge_ledger::{CloneConfig, DeltaPolicy, ExtractOptions, LedgerScanOptions};
use ironforge_protocol::{IronforgeConfig, ObservedEdgeV1};

/// Default configuration filename discovered at repository root.
pub const IRONFORGE_CONFIG_FILENAME: &str = "ironforge.toml";

/// Maximum permitted `ironforge.toml` file size (`1 MiB`).
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Loaded configuration alongside the optional filesystem path it was read from.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    /// Validated declarative configuration (defaults if no `ironforge.toml` was present).
    pub config: IronforgeConfig,
    /// Path to the loaded `ironforge.toml`, if one was found or explicitly specified.
    pub source_path: Option<PathBuf>,
}

/// Loads and strictly validates `ironforge.toml`.
///
/// - If `explicit_path` is `Some`, the file MUST exist, MUST NOT be a symlink, and MUST parse and
///   pass [`IronforgeConfig::validate`].
/// - If `explicit_path` is `None`, checks `<repo_root>/ironforge.toml`. If present, refuses
///   symlinks, verifies containment inside `repo_root`, parses TOML (`deny_unknown_fields`), and
///   validates all immutable TCB guardrails. If absent, returns [`IronforgeConfig::default()`].
pub fn load_ironforge_config(
    repo_root: &Path,
    explicit_path: Option<&Path>,
) -> Result<LoadedConfig> {
    let (path, enforce_containment) = match explicit_path {
        Some(p) => (p.to_path_buf(), false),
        None => {
            let candidate = repo_root.join(IRONFORGE_CONFIG_FILENAME);
            match fs::symlink_metadata(&candidate) {
                Ok(_) => (candidate, true),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(LoadedConfig {
                        config: IronforgeConfig::default(),
                        source_path: None,
                    });
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to inspect ironforge.toml at `{}`",
                            candidate.display()
                        )
                    });
                }
            }
        }
    };

    let meta = fs::symlink_metadata(&path)
        .with_context(|| format!("failed to stat config file `{}`", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to load ironforge.toml through symlink `{}`",
            path.display()
        );
    }
    if !meta.file_type().is_file() {
        bail!("config path `{}` is not a regular file", path.display());
    }

    if enforce_containment {
        let canon_root = fs::canonicalize(repo_root).with_context(|| {
            format!("failed to canonicalize repo root `{}`", repo_root.display())
        })?;
        let canon_cfg = fs::canonicalize(&path)
            .with_context(|| format!("failed to canonicalize config file `{}`", path.display()))?;
        if !canon_cfg.starts_with(&canon_root) {
            bail!(
                "refusing to load ironforge.toml escaping repository root `{}`",
                repo_root.display()
            );
        }
    }

    let file = File::open(&path)
        .with_context(|| format!("failed to open config file `{}`", path.display()))?;
    let mut raw = Vec::with_capacity(meta.len().min(MAX_CONFIG_FILE_BYTES) as usize);
    file.take(MAX_CONFIG_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .with_context(|| format!("failed to read config file `{}`", path.display()))?;
    if (raw.len() as u64) > MAX_CONFIG_FILE_BYTES {
        bail!(
            "config file `{}` exceeds maximum permitted size ({MAX_CONFIG_FILE_BYTES} bytes)",
            path.display()
        );
    }
    let text = String::from_utf8(raw)
        .with_context(|| format!("config file `{}` is not valid UTF-8", path.display()))?;

    let config: IronforgeConfig = toml::from_str(&text)
        .with_context(|| format!("failed to parse TOML in `{}`", path.display()))?;
    config
        .validate()
        .with_context(|| format!("invalid configuration in `{}`", path.display()))?;

    Ok(LoadedConfig {
        config,
        source_path: Some(path),
    })
}

impl LoadedConfig {
    /// Builds Gate 2 [`LedgerScanOptions`] applying `ironforge.toml` overrides (if present).
    #[must_use]
    pub fn to_ledger_scan_options(&self, observed_edges: Vec<ObservedEdgeV1>) -> LedgerScanOptions {
        if self.source_path.is_none() {
            return LedgerScanOptions {
                observed_edges,
                ..LedgerScanOptions::default()
            };
        }
        let l = &self.config.ledger;
        let mut extract = ExtractOptions {
            max_file_bytes: usize::try_from(l.max_file_bytes).unwrap_or(usize::MAX),
            max_files: l.max_files,
            include_test_files: l.include_test_files,
            ..ExtractOptions::default()
        };
        for dir in &l.ignore_dirs {
            if !dir.is_empty() && !extract.ignore_dirs.iter().any(|d| d == dir) {
                extract.ignore_dirs.push(dir.clone());
            }
        }
        let clones = CloneConfig {
            shingle_size: l.clones.shingle_size,
            min_tokens: l.clones.min_tokens,
            jaccard_threshold: l.clones.jaccard_threshold,
            min_guarded_siblings: l.clones.min_guarded_siblings,
            guarded_threshold_pct: l.clones.guarded_threshold_pct,
        };
        LedgerScanOptions {
            extract,
            clones,
            observed_edges,
            compromised_barriers: Vec::new(),
            extra_sbms: Vec::new(),
            include_all_functions_in_clones: l.include_all_functions_in_clones,
        }
    }

    /// Builds Gate 2 [`DeltaPolicy`] applying `ironforge.toml` overrides (if present).
    #[must_use]
    pub fn to_delta_policy(&self) -> DeltaPolicy {
        if self.source_path.is_none() {
            return DeltaPolicy::default();
        }
        let d = &self.config.ledger.delta;
        DeltaPolicy {
            external_entries_only: d.external_entries_only,
            block_new_unguarded_tier1_flows: d.block_new_unguarded_tier1_flows,
            block_unreachable_new_tier0_sinks: d.block_unreachable_new_tier0_sinks,
            require_probes_on_barrier_mutation: d.require_probes_on_barrier_mutation,
            block_clone_authz_drift: d.block_clone_authz_drift,
            block_new_opaque_escapes: d.block_new_opaque_escapes,
            ..DeltaPolicy::default()
        }
    }
}
