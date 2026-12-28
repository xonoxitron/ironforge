//! `ironforge init` - Zero-friction repository onboarding generating `ironforge.toml`
//! and a SHA-pinned `.github/workflows/ironforge-gate.yml` CI workflow.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};
use clap::{Args, ValueEnum};
use ironforge_cleanroom::{
    generate_context_lock, write_context_lock, ContextLockOptions, CONTEXT_LOCK_FILENAME,
};
use ironforge_protocol::IronforgeConfig;
use serde::Serialize;

use crate::keys;
use crate::theme;

/// Supported project presets for `ironforge init --preset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InitPreset {
    /// Auto-detect repository stack from manifests on disk.
    Auto,
    /// Rust Cargo workspace / crate (`Cargo.toml`, `build.rs`, strict `#![forbid(unsafe_code)]`).
    Rust,
    /// Node.js / TypeScript project (`package.json`, `package-lock.json`, npm lifecycle hooks).
    Node,
    /// Python project (`pyproject.toml`, `requirements*.txt`, `setup.py`).
    Python,
    /// C / C++ project (`CMakeLists.txt`, `Makefile`, C/C++ compiler hardening flags).
    C,
    /// Embedded bare-metal / RTOS MCU project (`sdkconfig`, `prj.conf`, `lwipopts.h`).
    Mcu,
}

impl InitPreset {
    /// Returns the lowercase slug string for this preset.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Rust => "rust",
            Self::Node => "node",
            Self::Python => "python",
            Self::C => "c",
            Self::Mcu => "mcu",
        }
    }
}

/// CLI arguments for `ironforge init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Target repository directory to initialize (defaults to `.`).
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Language/stack preset (`auto`, `rust`, `node`, `python`, `c`, or `mcu`).
    #[arg(long, value_enum, default_value_t = InitPreset::Auto)]
    pub preset: InitPreset,

    /// Overwrite existing `ironforge.toml` / `.github/workflows/ironforge-gate.yml` files.
    #[arg(long)]
    pub force: bool,

    /// Skip generating `.github/workflows/ironforge-gate.yml`.
    #[arg(long)]
    pub no_workflow: bool,

    /// Also generate an initial canonical `context.lock` pinned to the repository.
    #[arg(long)]
    pub with_context_lock: bool,
}

#[derive(Debug, Serialize)]
struct InitReportJson {
    repo_path: String,
    preset: String,
    files_written: Vec<String>,
    context_lock_root: Option<String>,
}

/// Resolves `InitPreset::Auto` by inspecting standard stack markers inside `repo_dir`.
#[must_use]
pub fn detect_repo_preset(repo_dir: &Path) -> InitPreset {
    if repo_dir.join("sdkconfig").is_file()
        || repo_dir.join("prj.conf").is_file()
        || repo_dir.join("lwipopts.h").is_file()
        || repo_dir.join("include/lwipopts.h").is_file()
    {
        return InitPreset::Mcu;
    }
    if repo_dir.join("Cargo.toml").is_file() {
        return InitPreset::Rust;
    }
    if repo_dir.join("package.json").is_file() {
        return InitPreset::Node;
    }
    if repo_dir.join("pyproject.toml").is_file()
        || repo_dir.join("requirements.txt").is_file()
        || repo_dir.join("setup.py").is_file()
    {
        return InitPreset::Python;
    }
    if repo_dir.join("CMakeLists.txt").is_file() || repo_dir.join("Makefile").is_file() {
        return InitPreset::C;
    }
    InitPreset::Rust
}

/// Renders a schema-valid `ironforge.toml` (`schema_version = 1`, `deny_unknown_fields`-clean)
/// tailored to `preset`.
#[must_use]
pub fn render_policy_toml(preset: InitPreset, repo_name: &str) -> String {
    let resolved = if preset == InitPreset::Auto {
        InitPreset::Rust
    } else {
        preset
    };
    let clean_name: String = repo_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let repo_slug = if clean_name.is_empty() {
        "repository".to_string()
    } else {
        clean_name
    };

    let (extra_globs, ignore_dirs, tier, profile, rust_unsafe, c_flags, ld_flags) = match resolved {
        InitPreset::Rust | InitPreset::Auto => (
            r#"["Cargo.lock", "rust-toolchain.toml", "deny.toml", "shearwall.toml"]"#,
            r#"["target", ".ironforge"]"#,
            "T2",
            "l2-hardened",
            Some(true),
            "[]",
            "[]",
        ),
        InitPreset::Node => (
            r#"["package-lock.json", "pnpm-lock.yaml", "tsconfig.json", "shearwall.toml"]"#,
            r#"["node_modules", "dist", ".next", ".ironforge"]"#,
            "T2",
            "l2-hardened",
            None,
            "[]",
            "[]",
        ),
        InitPreset::Python => (
            r#"["requirements.txt", "poetry.lock", "uv.lock", "setup.py", "shearwall.toml"]"#,
            r#"[".venv", "venv", "__pycache__", ".mypy_cache", ".ironforge"]"#,
            "T2",
            "l2-hardened",
            None,
            "[]",
            "[]",
        ),
        InitPreset::C => (
            r#"["CMakeLists.txt", "meson.build", "configure.ac", "shearwall.toml"]"#,
            r#"["build", "out", "cmake-build-debug", ".ironforge"]"#,
            "T2",
            "l2-hardened",
            None,
            r#"["-fstack-protector-strong", "-D_FORTIFY_SOURCE=3", "-fPIE", "-ftrivial-auto-var-init=zero", "-Wformat-security"]"#,
            r#"["-Wl,-z,relro", "-Wl,-z,now", "-Wl,-z,noexecstack"]"#,
        ),
        InitPreset::Mcu => (
            r#"["sdkconfig", "prj.conf", "CMakeLists.txt", "lwipopts.h", "mbedtls_config.h", "shearwall.toml"]"#,
            r#"["build", "managed_components", ".ironforge"]"#,
            "T0",
            "l3-paranoid",
            None,
            r#"["-fstack-protector-strong", "-ftrivial-auto-var-init=zero", "-Wformat-security", "-fno-strict-overflow"]"#,
            r#"["-Wl,-z,noexecstack"]"#,
        ),
    };

    let rust_line = match rust_unsafe {
        Some(v) => format!("rust_forbid_unsafe = {v}\n"),
        None => String::new(),
    };

    format!(
        r#"# IRONFORGE v{ver} Declarative Repository Policy (preset: {preset_str})
# Sealed automatically inside `context.lock` build-control globs.
schema_version = 1

[repo]
uri = "git+https://github.com/org/{repo_slug}"

[cleanroom]
strict = true
require_context_lock = true
extra_build_control_globs = {extra_globs}
extra_rules_paths = ["AGENTS.md"]

[pkggate]
per_version_min_age_days = 14
require_trusted_publisher = true
alert_on_maintainer_drift = true
allowlisted_packages = []

[ledger]
ignore_dirs = {ignore_dirs}
include_test_files = false
max_file_bytes = 2097152
max_files = 50000
include_all_functions_in_clones = false

[ledger.clones]
shingle_size = 3
min_tokens = 8
jaccard_threshold = 0.65
min_guarded_siblings = 2
guarded_threshold_pct = 80

[ledger.delta]
external_entries_only = true
block_new_unguarded_tier1_flows = false
block_unreachable_new_tier0_sinks = false
require_probes_on_barrier_mutation = true
block_clone_authz_drift = true
block_new_opaque_escapes = true

[prooflock]
default_mutations = 120
prng_seed = 2234469674736648193
subprocess_timeout_ms = 2000

[sarif]
include_passing_probes = false

[shearwall]
tier = "{tier}"
profile = "{profile}"
block_critical_sarif = true
block_cisa_kev = true
{rust_line}c_cxx_flags = {c_flags}
linker_flags = {ld_flags}
"#,
        ver = env!("CARGO_PKG_VERSION"),
        preset_str = resolved.as_str(),
    )
}

/// Renders a least-privilege, 40-char Node-24 SHA-pinned `.github/workflows/ironforge-gate.yml`
/// workflow that passes both IRONFORGE Gate 1 CI Quarantine and SHEARWALL `SW-BLD-005`/`SW-BLD-006`.
#[must_use]
pub fn render_github_workflow_yml(preset: InitPreset) -> String {
    let resolved = if preset == InitPreset::Auto {
        InitPreset::Rust
    } else {
        preset
    };
    let ver = env!("CARGO_PKG_VERSION");
    format!(
        r#"# Generated by IRONFORGE v{ver} (`ironforge init --preset {preset_str}`)
# 100% 40-char Node-24 SHA-pinned Actions, least-privilege permissions, zero Clinejection hazards.
name: IRONFORGE Build-Trust Gate

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  ironforge-gate:
    name: IRONFORGE Gate 1 + Gate 2 ({preset_str})
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 0

      - name: Install Rust toolchain
        uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1 # stable

      - name: Install IRONFORGE v{ver}
        run: cargo install --locked --git https://github.com/xonoxitron/ironforge.git --tag v{ver} ironforge-cli

      - name: Run IRONFORGE verification (SARIF 2.1.0 + PR Markdown + HTML Report + SBOM)
        run: |
          ironforge verify . \
            --config ironforge.toml \
            --strict \
            --sarif ironforge.sarif \
            --markdown-out ironforge-summary.md \
            --html-out ironforge-report.html \
            --sbom-out sbom.cdx.json
          cat ironforge-summary.md >> "$GITHUB_STEP_SUMMARY"

      - name: Upload OASIS SARIF 2.1.0 to GitHub Code Scanning
        if: always() && hashFiles('ironforge.sarif') != ''
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4
        with:
          sarif_file: ironforge.sarif
"#,
        preset_str = resolved.as_str(),
    )
}

/// Executes `ironforge init` and returns exit code `0` on success.
pub fn run(args: &InitArgs, json_mode: bool) -> Result<i32> {
    if !args.path.exists() {
        fs::create_dir_all(&args.path).with_context(|| {
            format!(
                "failed to create target directory `{}`",
                args.path.display()
            )
        })?;
    }
    if !args.path.is_dir() {
        bail!("target path `{}` is not a directory", args.path.display());
    }

    let resolved_preset = match args.preset {
        InitPreset::Auto => detect_repo_preset(&args.path),
        explicit => explicit,
    };

    let repo_name = args
        .path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != ".")
        .unwrap_or("repository");

    let toml_body = render_policy_toml(resolved_preset, repo_name);
    // Self-verify generated policy parses and passes all IronforgeConfig guardrails before writing!
    let parsed_cfg: IronforgeConfig = toml::from_str(&toml_body)
        .context("internal error: generated ironforge.toml failed TOML parsing")?;
    parsed_cfg
        .validate()
        .context("internal error: generated ironforge.toml failed validation")?;

    let toml_path = args.path.join("ironforge.toml");
    let workflow_path = args.path.join(".github/workflows/ironforge-gate.yml");

    if !args.force {
        if toml_path.exists() || fs::symlink_metadata(&toml_path).is_ok() {
            bail!(
                "`{}` already exists; pass `--force` to overwrite",
                toml_path.display()
            );
        }
        if !args.no_workflow
            && (workflow_path.exists() || fs::symlink_metadata(&workflow_path).is_ok())
        {
            bail!(
                "`{}` already exists; pass `--force` to overwrite",
                workflow_path.display()
            );
        }
    }

    let mut files_written = Vec::new();
    keys::write_regular_file_no_symlink(&toml_path, toml_body.as_bytes(), "ironforge.toml")?;
    files_written.push(toml_path.display().to_string());

    if !args.no_workflow {
        let wf_body = render_github_workflow_yml(resolved_preset);
        keys::write_regular_file_no_symlink(
            &workflow_path,
            wf_body.as_bytes(),
            "GitHub Actions workflow",
        )?;
        files_written.push(workflow_path.display().to_string());
    }

    let mut context_lock_root = None;
    if args.with_context_lock {
        let generated = generate_context_lock(&args.path, &ContextLockOptions::default())
            .context("failed to generate initial context.lock")?;
        let lock_path = args.path.join(CONTEXT_LOCK_FILENAME);
        write_context_lock(&lock_path, &generated.lock)
            .with_context(|| format!("failed to write `{}`", lock_path.display()))?;
        context_lock_root = Some(generated.lock.repo_root_digest);
        files_written.push(lock_path.display().to_string());
    }

    let report = InitReportJson {
        repo_path: args.path.display().to_string(),
        preset: resolved_preset.as_str().to_string(),
        files_written,
        context_lock_root,
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(0);
    }

    theme::print_banner(
        "IRONFORGE POLICY & CI WORKFLOW INITIALIZED",
        "Strict schema_version = 1 Policy + 40-char Node-24 SHA-Pinned GitHub Actions Gate",
    );
    theme::print_kv("Repository", &theme::white_bold(&report.repo_path));
    theme::print_kv("Preset", &theme::amber_bold(&report.preset));
    for f in &report.files_written {
        theme::print_kv("Created", &theme::emerald_bold(f));
    }
    if let Some(ref root) = report.context_lock_root {
        theme::print_kv("context.lock Root", &theme::steel_blue(root));
    }
    println!();
    println!(
        "  {} Run {} to pin rules/MCPs and {} to verify your repository.",
        theme::molten_bold("Next:"),
        theme::steel_blue("ironforge lock"),
        theme::steel_blue("ironforge verify . --strict --html-out ironforge-report.html")
    );
    Ok(0)
}
