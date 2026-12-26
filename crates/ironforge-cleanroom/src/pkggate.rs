//! Per-Version `PkgGate` Anti-Slopsquatting, Release-Age Quarantine, Maintainer-Drift,
//! and Lifecycle-Hook (`postinstall` / `setup.py` / `build.rs`) Inspector for IRONFORGE Gate 1.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ironforge_protocol::{blake3_merkle_root, PkgGatePolicy};
use jiff::{SignedDuration, Timestamp};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use walkdir::WalkDir;

use crate::error::{
    ensure_repo_dir, normalize_rel_path, read_to_string_checked,
    resolve_contained_in_repo_optional, should_skip_dir, CleanroomError, Severity,
    MAX_CLEANROOM_WALK_FILES,
};

/// Default optional repository-local path for cached `PkgGate` registry provenance metadata.
pub const DEFAULT_PKGGATE_METADATA_PATH: &str = ".ironforge/pkggate-metadata.json";

/// Package registry ecosystem inspected by `PkgGate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageEcosystem {
    /// JavaScript / TypeScript npm registry (`package.json`, `package-lock.json`).
    Npm,
    /// Python Package Index (`requirements.txt`, `pyproject.toml`, `setup.py`).
    PyPi,
    /// Rust crates.io (`Cargo.toml`, `Cargo.lock`, `build.rs`).
    Cargo,
}

impl PackageEcosystem {
    /// Returns a lowercase string identifier for this ecosystem.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::PyPi => "pypi",
            Self::Cargo => "cargo",
        }
    }
}

/// Dependency declaration extracted from a manifest or lockfile.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ParsedDependency {
    /// Registry ecosystem.
    pub ecosystem: PackageEcosystem,
    /// Package name as declared.
    pub name: String,
    /// Declared or locked version specifier.
    pub version: String,
    /// Repository-relative manifest or lockfile path.
    pub source_file: String,
    /// 1-indexed line number (or `1` when derived from parsed JSON/TOML structure).
    pub line: usize,
    /// `true` if declared under dev/optional/build dependencies.
    pub is_dev: bool,
}

/// Per-version registry provenance metadata used to enforce 14-day release-age quarantine
/// and maintainer/ownership-drift alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageReleaseMetadata {
    /// Registry ecosystem.
    pub ecosystem: PackageEcosystem,
    /// Package name.
    pub name: String,
    /// Exact published version (e.g., `"1.4.2"`).
    pub version: String,
    /// Publication timestamp for this exact version (enforces per-version quarantine).
    pub published_at: Timestamp,
    /// Optional initial creation timestamp of the package itself (historical age does NOT bypass
    /// per-version quarantine for newly published versions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_created_at: Option<Timestamp>,
    /// Whether this release carries verified registry Trusted Publisher / OIDC provenance.
    #[serde(default)]
    pub trusted_publisher: bool,
    /// Current package maintainers / publishers for this release.
    #[serde(default)]
    pub maintainers: Vec<String>,
    /// Maintainers from the previous pinned/known-good release.
    #[serde(default)]
    pub previous_maintainers: Vec<String>,
    /// Current source repository URL declared by this release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_url: Option<String>,
    /// Previous source repository URL from the prior release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_repository_url: Option<String>,
}

/// Classification of a `PkgGate` finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PkgGateFindingKind {
    /// Package version is younger than `PkgGatePolicy::per_version_min_age_days`.
    ReleaseAgeQuarantineViolation,
    /// Package version lacks Trusted Publisher OIDC provenance when required by policy.
    MissingTrustedPublisher,
    /// Maintainer roster or source repository ownership drifted relative to prior release.
    MaintainerOwnershipDrift,
    /// Package name is within Damerau-Levenshtein typosquat distance of a popular package.
    TyposquatSuspected,
    /// Package name matches known or structural AI-hallucinated slopsquatting heuristics.
    SlopsquatSuspected,
    /// Dangerous shell, network, or credential-exfiltration install/build hook (*s1ngularity/Nx*).
    DangerousLifecycleHook,
    /// Non-empty install lifecycle script requiring zero-network WASI sandboxing.
    LifecycleHookRequiresSandbox,
}

impl PkgGateFindingKind {
    /// Returns a stable uppercase rule code for CLI/report output.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ReleaseAgeQuarantineViolation => "PKGGATE_RELEASE_AGE",
            Self::MissingTrustedPublisher => "PKGGATE_NO_TRUSTED_PUBLISHER",
            Self::MaintainerOwnershipDrift => "PKGGATE_MAINTAINER_DRIFT",
            Self::TyposquatSuspected => "PKGGATE_TYPOSQUAT",
            Self::SlopsquatSuspected => "PKGGATE_SLOPSQUAT",
            Self::DangerousLifecycleHook => "PKGGATE_DANGEROUS_HOOK",
            Self::LifecycleHookRequiresSandbox => "PKGGATE_HOOK_SANDBOX",
        }
    }
}

/// Structured `PkgGate` policy finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgGateFinding {
    /// Finding classification.
    pub kind: PkgGateFindingKind,
    /// Severity level.
    pub severity: Severity,
    /// Affected ecosystem.
    pub ecosystem: PackageEcosystem,
    /// Affected package or lifecycle hook name.
    pub package: String,
    /// Version specifier (if applicable).
    pub version: String,
    /// Repository-relative manifest, lockfile, or hook script path.
    pub file: String,
    /// 1-indexed line number.
    pub line: usize,
    /// Human-readable explanation.
    pub message: String,
    /// Concrete remediation guidance.
    pub remediation: String,
}

/// Configuration options for [`audit_repo_packages`].
#[derive(Debug, Clone)]
pub struct PkgGateOptions {
    /// Canonical `PkgGatePolicy` from `ironforge-protocol` (`context.lock`).
    pub policy: PkgGatePolicy,
    /// Reference UTC clock used for deterministic release-age quarantine evaluation.
    pub now: Timestamp,
    /// Optional in-memory registry metadata records (merged with `.ironforge/pkggate-metadata.json` if present).
    pub registry_metadata: Vec<PackageReleaseMetadata>,
    /// Explicit package names exempt from typosquat/slopsquat heuristics (internal/private packages).
    pub allowlisted_packages: BTreeSet<String>,
}

impl Default for PkgGateOptions {
    fn default() -> Self {
        Self {
            policy: PkgGatePolicy::default(),
            now: Timestamp::now(),
            registry_metadata: Vec::new(),
            allowlisted_packages: BTreeSet::new(),
        }
    }
}

/// Aggregated output of [`audit_repo_packages`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgGateReport {
    /// All parsed dependencies across npm, Python, and Cargo manifests/lockfiles.
    pub dependencies: Vec<ParsedDependency>,
    /// All policy violations, typosquat/slopsquat alerts, and lifecycle-hook findings.
    pub findings: Vec<PkgGateFinding>,
    /// Deterministic `"blake3:<64-hex>"` Merkle root over all parsed `(ecosystem, name, version)` tuples.
    pub pkggate_lock_digest: String,
    /// `true` iff zero `High` or `Critical` findings exist (and zero findings overall if strict).
    pub clean: bool,
}

const POPULAR_NPM: &[&str] = &[
    "react",
    "react-dom",
    "react-router",
    "react-router-dom",
    "next",
    "vue",
    "nuxt",
    "angular",
    "svelte",
    "express",
    "fastify",
    "koa",
    "hono",
    "lodash",
    "underscore",
    "ramda",
    "axios",
    "got",
    "node-fetch",
    "undici",
    "typescript",
    "ts-node",
    "tsx",
    "webpack",
    "vite",
    "vitest",
    "esbuild",
    "rollup",
    "parcel",
    "turbo",
    "nx",
    "eslint",
    "prettier",
    "jest",
    "mocha",
    "chai",
    "cypress",
    "playwright",
    "chalk",
    "commander",
    "yargs",
    "inquirer",
    "ora",
    "dotenv",
    "zod",
    "joi",
    "yup",
    "jsonwebtoken",
    "jose",
    "bcrypt",
    "bcryptjs",
    "argon2",
    "cors",
    "helmet",
    "uuid",
    "nanoid",
    "moment",
    "dayjs",
    "date-fns",
    "luxon",
    "mongoose",
    "prisma",
    "sequelize",
    "typeorm",
    "drizzle-orm",
    "pg",
    "mysql2",
    "sqlite3",
    "redis",
    "ioredis",
    "graphql",
    "socket.io",
    "ws",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "rxjs",
    "debug",
    "semver",
    "glob",
    "rimraf",
    "minimist",
    "cross-env",
    "stripe",
    "aws-sdk",
    "openai",
    "@anthropic-ai/sdk",
    "@modelcontextprotocol/sdk",
];

const POPULAR_PYPI: &[&str] = &[
    "requests",
    "numpy",
    "pandas",
    "scipy",
    "matplotlib",
    "flask",
    "django",
    "fastapi",
    "starlette",
    "uvicorn",
    "gunicorn",
    "pydantic",
    "sqlalchemy",
    "alembic",
    "pytest",
    "boto3",
    "botocore",
    "cryptography",
    "pyyaml",
    "pillow",
    "urllib3",
    "certifi",
    "charset-normalizer",
    "idna",
    "click",
    "typer",
    "httpx",
    "aiohttp",
    "celery",
    "redis",
    "psycopg2",
    "psycopg2-binary",
    "pymongo",
    "beautifulsoup4",
    "lxml",
    "scrapy",
    "scikit-learn",
    "torch",
    "tensorflow",
    "transformers",
    "huggingface-hub",
    "openai",
    "anthropic",
    "langchain",
    "langchain-core",
    "jinja2",
    "werkzeug",
    "paramiko",
    "pyjwt",
    "passlib",
    "python-dotenv",
    "python-dateutil",
    "python-multipart",
    "rich",
    "tqdm",
    "setuptools",
    "wheel",
    "pip",
    "packaging",
    "attrs",
    "six",
    "typing-extensions",
    "colorama",
    "grpcio",
    "protobuf",
    "mcp",
];

const POPULAR_CARGO: &[&str] = &[
    "serde",
    "serde_json",
    "serde_yaml",
    "tokio",
    "clap",
    "anyhow",
    "thiserror",
    "reqwest",
    "hyper",
    "axum",
    "actix-web",
    "rocket",
    "warp",
    "rand",
    "rand_core",
    "rand_chacha",
    "chrono",
    "time",
    "uuid",
    "regex",
    "tracing",
    "tracing-subscriber",
    "log",
    "env_logger",
    "futures",
    "async-trait",
    "bytes",
    "http",
    "tower",
    "tower-http",
    "sqlx",
    "diesel",
    "rusqlite",
    "blake3",
    "sha2",
    "ring",
    "rustls",
    "openssl",
    "ed25519-dalek",
    "frost-ed25519",
    "subtle",
    "zeroize",
    "rayon",
    "crossbeam",
    "parking_lot",
    "itertools",
    "once_cell",
    "lazy_static",
    "toml",
    "walkdir",
    "globset",
    "tempfile",
    "hex",
    "base64",
    "url",
    "num-traits",
    "libc",
    "nix",
    "syn",
    "quote",
    "proc-macro2",
    "unicode-normalization",
    "owo-colors",
    "ryu-js",
];

/// Documented AI-hallucinated slopsquat package names (Spracklen et al. / field telemetry).
const KNOWN_SLOPSQUAT_NAMES: &[&str] = &[
    "huggingface-cli",
    "react-auth-utils-v2",
    "py-crypto-helper",
    "flask-jwt-auth-helper",
    "flask-jwt-helper",
    "node-crypto-utils",
    "python-dotenv-helper",
    "openai-helper-utils",
    "langchain-utils-v2",
    "fastapi-auth-helper",
    "aws-s3-helper-utils",
    "express-auth-middleware-v2",
    "cargo-crypto-utils",
    "py-auth-utils",
    "react-jwt-helper",
    "django-auth-helper-v2",
    "node-jwt-utils-v2",
    "tokio-http-helper",
];

const SLOP_PREFIXES: &[&str] = &[
    "py",
    "python",
    "node",
    "js",
    "ts",
    "react",
    "vue",
    "next",
    "express",
    "flask",
    "django",
    "fastapi",
    "rust",
    "cargo",
    "aws",
    "ai",
    "llm",
    "mcp",
    "langchain",
    "openai",
];

const SLOP_SUFFIXES: &[&str] = &[
    "helper",
    "helpers",
    "utils",
    "util",
    "tools",
    "toolkit",
    "wrapper",
    "manager",
    "middleware",
    "client",
    "sdk",
    "kit",
];

const SLOP_VERSION_TAILS: &[&str] = &["v2", "v3", "v4", "plus", "pro", "ng", "ext"];

/// Computes the deterministic Optimal String Alignment Damerau-Levenshtein edit distance
/// between two strings (insertions, deletions, substitutions, and adjacent transpositions).
#[must_use]
pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();

    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let stride = n + 1;
    let mut d = vec![0usize; (m + 1) * stride];

    for i in 0..=m {
        if let Some(cell) = d.get_mut(i * stride) {
            *cell = i;
        }
    }
    for j in 0..=n {
        if let Some(cell) = d.get_mut(j) {
            *cell = j;
        }
    }

    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a_chars.get(i - 1) != b_chars.get(j - 1));
            let del = d.get((i - 1) * stride + j).copied().unwrap_or(usize::MAX);
            let ins = d.get(i * stride + (j - 1)).copied().unwrap_or(usize::MAX);
            let sub = d
                .get((i - 1) * stride + (j - 1))
                .copied()
                .unwrap_or(usize::MAX);

            let mut best = del
                .saturating_add(1)
                .min(ins.saturating_add(1))
                .min(sub.saturating_add(cost));

            if i > 1
                && j > 1
                && a_chars.get(i - 1) == b_chars.get(j - 2)
                && a_chars.get(i - 2) == b_chars.get(j - 1)
            {
                let trans = d
                    .get((i - 2) * stride + (j - 2))
                    .copied()
                    .unwrap_or(usize::MAX);
                best = best.min(trans.saturating_add(1));
            }

            if let Some(cell) = d.get_mut(i * stride + j) {
                *cell = best;
            }
        }
    }

    d.get(m * stride + n).copied().unwrap_or(m.max(n))
}

fn normalize_pkg_name(ecosystem: PackageEcosystem, name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match ecosystem {
        PackageEcosystem::PyPi => lower.replace(['_', '.'], "-"),
        PackageEcosystem::Cargo => lower.replace('_', "-"),
        PackageEcosystem::Npm => lower,
    }
}

fn strip_version_prefix(version: &str) -> &str {
    version
        .trim()
        .trim_start_matches("==")
        .trim_start_matches(">=")
        .trim_start_matches("<=")
        .trim_start_matches("!=")
        .trim_start_matches('~')
        .trim_start_matches('^')
        .trim_start_matches('=')
        .trim_start_matches('>')
        .trim_start_matches('<')
        .trim()
}

fn popular_corpus(ecosystem: PackageEcosystem) -> &'static [&'static str] {
    match ecosystem {
        PackageEcosystem::Npm => POPULAR_NPM,
        PackageEcosystem::PyPi => POPULAR_PYPI,
        PackageEcosystem::Cargo => POPULAR_CARGO,
    }
}

fn is_in_popular_corpus(ecosystem: PackageEcosystem, normalized: &str) -> bool {
    popular_corpus(ecosystem)
        .iter()
        .any(|p| normalize_pkg_name(ecosystem, p) == normalized)
}

fn looks_like_structural_slopsquat(ecosystem: PackageEcosystem, normalized: &str) -> bool {
    let unscoped = normalized
        .strip_prefix('@')
        .and_then(|s| s.split_once('/').map(|(_, pkg)| pkg))
        .unwrap_or(normalized);
    let parts: Vec<&str> = unscoped.split('-').filter(|s| !s.is_empty()).collect();
    if parts.len() < 3 {
        return false;
    }

    let first = parts.first().copied().unwrap_or("");
    let last = parts.last().copied().unwrap_or("");
    let prev = parts
        .get(parts.len().saturating_sub(2))
        .copied()
        .unwrap_or("");

    let has_slop_prefix = SLOP_PREFIXES.contains(&first)
        || popular_corpus(ecosystem)
            .iter()
            .any(|p| normalize_pkg_name(ecosystem, p) == first);

    let ends_with_slop_suffix = SLOP_SUFFIXES.contains(&last);
    let ends_with_slop_versioned =
        SLOP_VERSION_TAILS.contains(&last) && SLOP_SUFFIXES.contains(&prev);

    has_slop_prefix && (ends_with_slop_suffix || ends_with_slop_versioned)
}

/// Evaluates a single package name against curated popular-package corpora for typosquatting
/// and AI-hallucinated slopsquatting.
#[must_use]
pub fn check_package_name(
    ecosystem: PackageEcosystem,
    name: &str,
    source_file: &str,
    line: usize,
) -> Vec<PkgGateFinding> {
    let mut findings = Vec::new();
    let normalized = normalize_pkg_name(ecosystem, name);
    if normalized.is_empty() || is_in_popular_corpus(ecosystem, &normalized) {
        return findings;
    }

    // 1. Known AI-hallucinated slopsquat names.
    if KNOWN_SLOPSQUAT_NAMES.contains(&normalized.as_str()) {
        findings.push(PkgGateFinding {
            kind: PkgGateFindingKind::SlopsquatSuspected,
            severity: Severity::Critical,
            ecosystem,
            package: name.to_string(),
            version: String::new(),
            file: source_file.to_string(),
            line,
            message: format!(
                "Package `{name}` ({}) matches known AI-hallucinated slopsquatting target",
                ecosystem.as_str()
            ),
            remediation:
                "Remove suspected hallucinated package and verify official package name & Trusted Publisher provenance"
                    .to_string(),
        });
        return findings;
    }

    // 2. Structural AI-hallucinated slopsquatting signature (e.g., `react-auth-utils-v2`, `py-crypto-helper`).
    if looks_like_structural_slopsquat(ecosystem, &normalized) {
        findings.push(PkgGateFinding {
            kind: PkgGateFindingKind::SlopsquatSuspected,
            severity: Severity::High,
            ecosystem,
            package: name.to_string(),
            version: String::new(),
            file: source_file.to_string(),
            line,
            message: format!(
                "Package `{name}` ({}) matches AI-hallucinated slopsquatting naming taxonomy",
                ecosystem.as_str()
            ),
            remediation:
                "Verify package existence, release age (>=14d), and upstream source repository before installing"
                    .to_string(),
        });
    }

    // 3. Affix-wrapped typosquat (`python-requests`, `requests-python`, `py-requests`, `node-lodash`).
    let affix_wrappers = [
        ("python-", ""),
        ("py-", ""),
        ("node-", ""),
        ("js-", ""),
        ("", "-python"),
        ("", "-js"),
        ("", "-node"),
        ("", "2"),
    ];
    for (pre, suf) in affix_wrappers {
        if let Some(inner) = normalized
            .strip_prefix(pre)
            .and_then(|s| s.strip_suffix(suf))
        {
            if inner.len() >= 4 && inner != normalized && is_in_popular_corpus(ecosystem, inner) {
                findings.push(PkgGateFinding {
                    kind: PkgGateFindingKind::TyposquatSuspected,
                    severity: Severity::High,
                    ecosystem,
                    package: name.to_string(),
                    version: String::new(),
                    file: source_file.to_string(),
                    line,
                    message: format!(
                        "Package `{name}` ({}) appears to be an affix-spoofed typosquat of popular package `{inner}`",
                        ecosystem.as_str()
                    ),
                    remediation: format!("Verify whether you intended to depend on `{inner}`"),
                });
                return findings;
            }
        }
    }

    // 4. Damerau-Levenshtein typosquat distance against popular packages.
    let norm_char_len = normalized.chars().count();
    let mut best_match: Option<(&str, usize)> = None;
    for &popular in popular_corpus(ecosystem) {
        let pop_norm = normalize_pkg_name(ecosystem, popular);
        let pop_char_len = pop_norm.chars().count();
        if pop_char_len < 4 || pop_norm == normalized {
            continue;
        }
        let max_dist = if pop_char_len >= 8 { 2 } else { 1 };
        if pop_char_len.abs_diff(norm_char_len) > max_dist {
            continue;
        }
        let dist = damerau_levenshtein(&normalized, &pop_norm);
        if dist >= 1 && dist <= max_dist {
            let replace = match best_match {
                None => true,
                Some((_, best_d)) => dist < best_d,
            };
            if replace {
                best_match = Some((popular, dist));
            }
        }
    }

    if let Some((target, dist)) = best_match {
        findings.push(PkgGateFinding {
            kind: PkgGateFindingKind::TyposquatSuspected,
            severity: Severity::High,
            ecosystem,
            package: name.to_string(),
            version: String::new(),
            file: source_file.to_string(),
            line,
            message: format!(
                "Package `{name}` ({}) is Damerau-Levenshtein distance {dist} from popular package `{target}` (suspected typosquat)",
                ecosystem.as_str()
            ),
            remediation: format!(
                "Replace `{name}` with `{target}` unless explicitly audited and allowlisted"
            ),
        });
    }

    findings
}

fn npm_dangerous_script_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\b(curl|wget|nc|ncat|bash|sh\s+-c|powershell|pwsh|python3?\s+-c|node\s+(?:-[ep]|--eval)|eval|base64|printenv)\b|https?://|\b(claude|gemini|codex|q)\b.*(--dangerously-skip-permissions|--yolo|-p)|\.(ssh|aws|npmrc)|/etc/passwd|NPM_TOKEN|GITHUB_TOKEN|AWS_SECRET)",
        )
        .ok()
    })
    .as_ref()
}

fn setup_py_dangerous_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\b(?:subprocess\.(?:run|popen|call|check_output|check_call)|os\.(?:system|popen|exec[lv][pe]?|spawn[lv][pe]?)|urllib\.request|http\.client|requests\.(?:get|post|put|request)|socket\.socket|base64\.b64decode|curl|wget)\b|\b(?:exec|eval|__import__)\s*\()",
        )
        .ok()
    })
    .as_ref()
}

fn build_rs_dangerous_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(Command::new\(\s*"(?:[^"\n]*/)?(sh|bash|dash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|curl|wget|python3?|node|nc|ncat)"|TcpStream::connect|UdpSocket::bind|reqwest::|ureq::|https?://|\.(ssh|aws|npmrc)|CARGO_REGISTRY_TOKEN|NPM_TOKEN|AWS_SECRET)"#,
        )
        .ok()
    })
    .as_ref()
}

fn find_json_key_line(content: &str, key: &str) -> usize {
    let needle = format!("\"{key}\"");
    for (idx, line) in content.lines().enumerate() {
        if line.contains(&needle) {
            return idx + 1;
        }
    }
    1
}

/// Parses an npm `package.json`, returning declared dependencies and lifecycle-hook findings
/// (`preinstall`, `install`, `postinstall`, `prepare`, `prepack`, `prepublish`).
pub fn inspect_package_json(
    file: &str,
    content: &str,
) -> Result<(Vec<ParsedDependency>, Vec<PkgGateFinding>), CleanroomError> {
    let parsed: JsonValue =
        serde_json::from_str(content).map_err(|source| CleanroomError::Json {
            context: file.to_string(),
            source,
        })?;
    let mut deps = Vec::new();
    let mut findings = Vec::new();

    for (section, is_dev) in [
        ("dependencies", false),
        ("devDependencies", true),
        ("optionalDependencies", true),
        ("peerDependencies", false),
    ] {
        if let Some(obj) = parsed.get(section).and_then(JsonValue::as_object) {
            for (name, ver_val) in obj {
                let version = ver_val.as_str().unwrap_or("*").to_string();
                let line = find_json_key_line(content, name);
                deps.push(ParsedDependency {
                    ecosystem: PackageEcosystem::Npm,
                    name: name.clone(),
                    version,
                    source_file: file.to_string(),
                    line,
                    is_dev,
                });
            }
        }
    }

    if let Some(scripts) = parsed.get("scripts").and_then(JsonValue::as_object) {
        let pkg_name = parsed
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or("<root-package>");
        for hook in [
            "preinstall",
            "install",
            "postinstall",
            "prepare",
            "prepack",
            "prepublish",
            "prepublishOnly",
        ] {
            if let Some(cmd) = scripts.get(hook).and_then(JsonValue::as_str) {
                let trimmed = cmd.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let line = find_json_key_line(content, hook);
                let is_dangerous =
                    npm_dangerous_script_regex().is_some_and(|re| re.is_match(trimmed));
                if is_dangerous {
                    findings.push(PkgGateFinding {
                        kind: PkgGateFindingKind::DangerousLifecycleHook,
                        severity: Severity::Critical,
                        ecosystem: PackageEcosystem::Npm,
                        package: format!("{pkg_name}:{hook}"),
                        version: String::new(),
                        file: file.to_string(),
                        line,
                        message: format!(
                            "Dangerous npm `{hook}` lifecycle hook executes shell/network/credential command (`{trimmed}`) — s1ngularity/Nx vector"
                        ),
                        remediation:
                            "Block unverified install scripts (`npm ci --ignore-scripts`) and quarantine inside `wasi-zero-net-no-home`"
                                .to_string(),
                    });
                } else if matches!(hook, "preinstall" | "install" | "postinstall") {
                    findings.push(PkgGateFinding {
                        kind: PkgGateFindingKind::LifecycleHookRequiresSandbox,
                        severity: Severity::Medium,
                        ecosystem: PackageEcosystem::Npm,
                        package: format!("{pkg_name}:{hook}"),
                        version: String::new(),
                        file: file.to_string(),
                        line,
                        message: format!(
                            "npm `{hook}` lifecycle hook (`{trimmed}`) requires zero-network WASI sandboxing"
                        ),
                        remediation:
                            "Audit install script and execute only inside `wasi-zero-net-no-home` sandbox"
                                .to_string(),
                    });
                }
            }
        }
    }

    Ok((deps, findings))
}

/// Parses an npm `package-lock.json` (lockfile v1, v2, v3) returning locked dependencies
/// and any `hasInstallScript: true` lifecycle advisories.
pub fn inspect_package_lock_json(
    file: &str,
    content: &str,
) -> Result<(Vec<ParsedDependency>, Vec<PkgGateFinding>), CleanroomError> {
    let parsed: JsonValue =
        serde_json::from_str(content).map_err(|source| CleanroomError::Json {
            context: file.to_string(),
            source,
        })?;
    let mut deps = Vec::new();
    let mut findings = Vec::new();

    if let Some(packages) = parsed.get("packages").and_then(JsonValue::as_object) {
        for (pkg_path, entry) in packages {
            if pkg_path.is_empty() {
                continue;
            }
            if entry
                .get("link")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
            {
                continue;
            }
            let name = if pkg_path.contains("node_modules/") {
                pkg_path
                    .rsplit("node_modules/")
                    .next()
                    .unwrap_or(pkg_path)
                    .to_string()
            } else if let Some(explicit_name) = entry.get("name").and_then(JsonValue::as_str) {
                explicit_name.to_string()
            } else if !pkg_path.contains('/') || pkg_path.starts_with('@') {
                pkg_path.to_string()
            } else {
                // Local workspace directory path (e.g. `packages/web`) without an external package name.
                continue;
            };
            let version = entry
                .get("version")
                .and_then(JsonValue::as_str)
                .unwrap_or("*")
                .to_string();
            let is_dev = entry
                .get("dev")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let line = find_json_key_line(content, pkg_path);

            if entry
                .get("hasInstallScript")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
            {
                findings.push(PkgGateFinding {
                    kind: PkgGateFindingKind::LifecycleHookRequiresSandbox,
                    severity: Severity::Medium,
                    ecosystem: PackageEcosystem::Npm,
                    package: name.clone(),
                    version: version.clone(),
                    file: file.to_string(),
                    line,
                    message: format!(
                        "Locked npm package `{name}@{version}` declares `hasInstallScript: true`"
                    ),
                    remediation:
                        "Run install with `--ignore-scripts` or `wasi-zero-net-no-home` sandbox"
                            .to_string(),
                });
            }

            deps.push(ParsedDependency {
                ecosystem: PackageEcosystem::Npm,
                name,
                version,
                source_file: file.to_string(),
                line,
                is_dev,
            });
        }
    } else if let Some(v1_deps) = parsed.get("dependencies").and_then(JsonValue::as_object) {
        // Lockfile v1 supports nested `dependencies` objects; traverse iteratively with a depth cap.
        const MAX_LOCK_V1_DEPTH: usize = 64;
        let mut stack: Vec<(&serde_json::Map<String, JsonValue>, usize)> = vec![(v1_deps, 0)];
        while let Some((dep_map, depth)) = stack.pop() {
            for (name, entry) in dep_map {
                let version = entry
                    .get("version")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("*")
                    .to_string();
                let is_dev = entry
                    .get("dev")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let line = find_json_key_line(content, name);
                deps.push(ParsedDependency {
                    ecosystem: PackageEcosystem::Npm,
                    name: name.clone(),
                    version,
                    source_file: file.to_string(),
                    line,
                    is_dev,
                });
                if depth < MAX_LOCK_V1_DEPTH {
                    if let Some(nested) = entry.get("dependencies").and_then(JsonValue::as_object) {
                        stack.push((nested, depth + 1));
                    }
                }
            }
        }
    }

    Ok((deps, findings))
}

fn strip_pip_inline_comment(raw: &str) -> &str {
    let trimmed = raw.trim_start();
    if trimmed.starts_with('#') {
        return "";
    }
    let mut prev_ws = false;
    for (idx, ch) in raw.char_indices() {
        if ch == '#' && prev_ws {
            return raw.get(..idx).unwrap_or(raw);
        }
        prev_ws = ch.is_whitespace();
    }
    raw
}

fn strip_trailing_pip_options(raw: &str) -> &str {
    let mut in_brackets = false;
    let mut prev_ws = false;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            '-' if prev_ws && !in_brackets => {
                return raw.get(..idx).unwrap_or(raw).trim_end();
            }
            _ => {}
        }
        prev_ws = ch.is_whitespace();
    }
    raw.trim()
}

fn extract_vcs_or_url_package_name(url: &str) -> Option<String> {
    // 1. Prefer explicit `#egg=<name>` or `&egg=<name>` fragment when present.
    if let Some((_, frag)) = url.split_once('#') {
        for part in frag.split('&') {
            if let Some(egg_raw) = part.strip_prefix("egg=") {
                let egg = egg_raw.split('[').next().unwrap_or(egg_raw).trim();
                if !egg.is_empty()
                    && egg
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                {
                    return Some(egg.to_string());
                }
            }
        }
    }
    // 2. Fallback: extract repository stem from `git+https://.../repo.git[@ref]`.
    let before_frag = url.split('#').next().unwrap_or(url);
    let last_seg = before_frag.rsplit('/').next().unwrap_or("");
    let before_ref = last_seg.split('@').next().unwrap_or(last_seg);
    let stem = before_ref
        .strip_suffix(".git")
        .or_else(|| before_ref.strip_suffix(".tar.gz"))
        .or_else(|| before_ref.strip_suffix(".zip"))
        .unwrap_or(before_ref);
    let stem = if let Some(whl) = stem.strip_suffix(".whl") {
        whl.split('-').next().unwrap_or(whl)
    } else {
        stem
    };
    if !stem.is_empty()
        && stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        Some(stem.to_string())
    } else {
        None
    }
}

fn is_url_or_vcs_spec(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("git+")
        || lower.starts_with("hg+")
        || lower.starts_with("svn+")
        || lower.starts_with("bzr+")
        || lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("ssh://")
        || lower.starts_with("file://")
}

fn parse_pep508_spec(raw: &str) -> Option<(String, String)> {
    let without_comment = strip_pip_inline_comment(raw).trim();
    if without_comment.is_empty() {
        return None;
    }

    // Handle `-e` / `--editable` VCS/URL lines while skipping local paths and other pip flags.
    let body = if let Some(rest) = without_comment
        .strip_prefix("-e ")
        .or_else(|| without_comment.strip_prefix("--editable "))
        .or_else(|| without_comment.strip_prefix("--editable="))
    {
        let target = rest.trim();
        if !is_url_or_vcs_spec(target) {
            return None;
        }
        target
    } else if without_comment.starts_with('-') {
        return None;
    } else {
        without_comment
    };

    // Strip environment markers (`; python_version >= "3.10"`) and trailing `--hash=...` flags.
    let without_marker = body.split(';').next().unwrap_or(body).trim();
    let spec = strip_trailing_pip_options(without_marker);
    if spec.is_empty() {
        return None;
    }

    // Handle bare VCS / direct URL requirements (`git+https://...#egg=pkg`).
    if is_url_or_vcs_spec(spec) {
        let name = extract_vcs_or_url_package_name(spec)?;
        return Some((name, spec.to_string()));
    }

    let mut name_end = spec.len();
    for (idx, ch) in spec.char_indices() {
        if ch.is_whitespace() || matches!(ch, '[' | '=' | '>' | '<' | '!' | '~' | '@') {
            name_end = idx;
            break;
        }
    }
    let name = spec.get(..name_end)?.trim();
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains(':') {
        return None;
    }
    let rest = spec.get(name_end..).unwrap_or("").trim();
    // Skip `[extras]` (including multi-extra lists with spaces like `[security, socks]`) if present.
    let version_part = if rest.starts_with('[') {
        rest.split_once(']').map_or("", |(_, after)| after).trim()
    } else {
        rest
    };
    let version = if version_part.is_empty() {
        "*".to_string()
    } else {
        version_part.to_string()
    };
    Some((name.to_string(), version))
}

/// Parses a Python `requirements.txt` file into [`ParsedDependency`] records, joining
/// backslash (`\`) line continuations while preserving each requirement's starting line number.
#[must_use]
pub fn inspect_requirements_txt(file: &str, content: &str) -> Vec<ParsedDependency> {
    let mut deps = Vec::new();
    let mut logical = String::new();
    let mut logical_start_line: usize = 1;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if logical.is_empty() {
            logical_start_line = line_no;
        }
        if let Some(continued) = line.strip_suffix('\\') {
            logical.push_str(continued);
            logical.push(' ');
            continue;
        }
        logical.push_str(line);
        if let Some((name, version)) = parse_pep508_spec(&logical) {
            deps.push(ParsedDependency {
                ecosystem: PackageEcosystem::PyPi,
                name,
                version,
                source_file: file.to_string(),
                line: logical_start_line,
                is_dev: false,
            });
        }
        logical.clear();
    }

    if !logical.is_empty() {
        if let Some((name, version)) = parse_pep508_spec(&logical) {
            deps.push(ParsedDependency {
                ecosystem: PackageEcosystem::PyPi,
                name,
                version,
                source_file: file.to_string(),
                line: logical_start_line,
                is_dev: false,
            });
        }
    }

    deps
}

/// Parses a Python `pyproject.toml` (`[project.dependencies]`, `[project.optional-dependencies]`,
/// and `[tool.poetry.dependencies]`).
pub fn inspect_pyproject_toml(
    file: &str,
    content: &str,
) -> Result<Vec<ParsedDependency>, CleanroomError> {
    let parsed: toml::Value = toml::from_str(content).map_err(|source| CleanroomError::Toml {
        context: file.to_string(),
        source,
    })?;
    let mut deps = Vec::new();

    if let Some(proj) = parsed.get("project").and_then(toml::Value::as_table) {
        if let Some(arr) = proj.get("dependencies").and_then(toml::Value::as_array) {
            for item in arr {
                if let Some(spec) = item.as_str() {
                    if let Some((name, version)) = parse_pep508_spec(spec) {
                        let line = find_toml_line(content, &name);
                        deps.push(ParsedDependency {
                            ecosystem: PackageEcosystem::PyPi,
                            name,
                            version,
                            source_file: file.to_string(),
                            line,
                            is_dev: false,
                        });
                    }
                }
            }
        }
        if let Some(opt_tbl) = proj
            .get("optional-dependencies")
            .and_then(toml::Value::as_table)
        {
            for (_, val) in opt_tbl {
                if let Some(arr) = val.as_array() {
                    for item in arr {
                        if let Some(spec) = item.as_str() {
                            if let Some((name, version)) = parse_pep508_spec(spec) {
                                let line = find_toml_line(content, &name);
                                deps.push(ParsedDependency {
                                    ecosystem: PackageEcosystem::PyPi,
                                    name,
                                    version,
                                    source_file: file.to_string(),
                                    line,
                                    is_dev: true,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(dep_groups) = parsed
        .get("dependency-groups")
        .and_then(toml::Value::as_table)
    {
        for (_, val) in dep_groups {
            if let Some(arr) = val.as_array() {
                for item in arr {
                    if let Some(spec) = item.as_str() {
                        if let Some((name, version)) = parse_pep508_spec(spec) {
                            let line = find_toml_line(content, &name);
                            deps.push(ParsedDependency {
                                ecosystem: PackageEcosystem::PyPi,
                                name,
                                version,
                                source_file: file.to_string(),
                                line,
                                is_dev: true,
                            });
                        }
                    }
                }
            }
        }
    }

    if let Some(poetry) = parsed
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(toml::Value::as_table)
    {
        let extract_poetry_version = |val: &toml::Value| -> String {
            val.as_str()
                .or_else(|| val.get("version").and_then(toml::Value::as_str))
                .or_else(|| {
                    val.as_array()
                        .and_then(|arr| arr.first())
                        .and_then(|first| first.get("version"))
                        .and_then(toml::Value::as_str)
                })
                .unwrap_or("*")
                .to_string()
        };

        for (sec, is_dev) in [("dependencies", false), ("dev-dependencies", true)] {
            if let Some(tbl) = poetry.get(sec).and_then(toml::Value::as_table) {
                for (name, val) in tbl {
                    if name.eq_ignore_ascii_case("python") {
                        continue;
                    }
                    let version = extract_poetry_version(val);
                    let line = find_toml_line(content, name);
                    deps.push(ParsedDependency {
                        ecosystem: PackageEcosystem::PyPi,
                        name: name.clone(),
                        version,
                        source_file: file.to_string(),
                        line,
                        is_dev,
                    });
                }
            }
        }

        if let Some(groups) = poetry.get("group").and_then(toml::Value::as_table) {
            for (_, group_val) in groups {
                if let Some(tbl) = group_val
                    .get("dependencies")
                    .and_then(toml::Value::as_table)
                {
                    for (name, val) in tbl {
                        if name.eq_ignore_ascii_case("python") {
                            continue;
                        }
                        let version = extract_poetry_version(val);
                        let line = find_toml_line(content, name);
                        deps.push(ParsedDependency {
                            ecosystem: PackageEcosystem::PyPi,
                            name: name.clone(),
                            version,
                            source_file: file.to_string(),
                            line,
                            is_dev: true,
                        });
                    }
                }
            }
        }
    }

    Ok(deps)
}

/// Inspects a Python `setup.py` for dangerous install-time execution (`cmdclass`, `subprocess`,
/// `os.system`, `exec`, `eval`, network exfiltration).
#[must_use]
pub fn inspect_setup_py(file: &str, content: &str) -> Vec<PkgGateFinding> {
    let mut findings = Vec::new();
    let has_cmdclass = content.contains("cmdclass");
    let mut cmdclass_line: Option<usize> = None;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if cmdclass_line.is_none() && trimmed.contains("cmdclass") {
            cmdclass_line = Some(idx + 1);
        }
        if let Some(re) = setup_py_dangerous_regex() {
            if let Some(m) = re.find(trimmed) {
                findings.push(PkgGateFinding {
                    kind: PkgGateFindingKind::DangerousLifecycleHook,
                    severity: Severity::Critical,
                    ecosystem: PackageEcosystem::PyPi,
                    package: "setup.py".to_string(),
                    version: String::new(),
                    file: file.to_string(),
                    line: idx + 1,
                    message: format!(
                        "Python `setup.py` executes dangerous operation `{}`{} during package install",
                        m.as_str(),
                        if has_cmdclass {
                            " with custom `cmdclass` override"
                        } else {
                            ""
                        }
                    ),
                    remediation:
                        "Replace `setup.py` hooks with declarative `pyproject.toml` PEP 517 metadata and install pre-built wheels only"
                            .to_string(),
                });
            }
        }
    }
    if findings.is_empty() {
        if let Some(line) = cmdclass_line {
            findings.push(PkgGateFinding {
                kind: PkgGateFindingKind::LifecycleHookRequiresSandbox,
                severity: Severity::Medium,
                ecosystem: PackageEcosystem::PyPi,
                package: "setup.py:cmdclass".to_string(),
                version: String::new(),
                file: file.to_string(),
                line,
                message: "Python `setup.py` defines a custom `cmdclass` install hook requiring zero-network WASI sandboxing".to_string(),
                remediation: "Audit custom `cmdclass` hooks or migrate to declarative PEP 517 `pyproject.toml` builds".to_string(),
            });
        }
    }
    findings
}

fn find_toml_line(content: &str, key: &str) -> usize {
    for (idx, line) in content.lines().enumerate() {
        if line.contains(key) {
            return idx + 1;
        }
    }
    1
}

/// Parses a Rust `Cargo.toml` extracting dependencies from `[dependencies]`,
/// `[dev-dependencies]`, `[build-dependencies]`, and `[workspace.dependencies]`.
pub fn inspect_cargo_toml(
    file: &str,
    content: &str,
) -> Result<Vec<ParsedDependency>, CleanroomError> {
    let parsed: toml::Value = toml::from_str(content).map_err(|source| CleanroomError::Toml {
        context: file.to_string(),
        source,
    })?;
    let mut deps = Vec::new();

    let extract_table = |tbl: &toml::map::Map<String, toml::Value>,
                         is_dev: bool,
                         out: &mut Vec<ParsedDependency>| {
        for (name, val) in tbl {
            // Skip workspace-internal path dependencies from external slopsquatting checks only
            // if they specify a local path and no version, or record them with their version.
            let is_local_path_only = val
                .as_table()
                .is_some_and(|t| t.contains_key("path") && !t.contains_key("version"));
            if is_local_path_only {
                continue;
            }
            let pkg_name = val
                .as_table()
                .and_then(|t| t.get("package"))
                .and_then(toml::Value::as_str)
                .unwrap_or(name.as_str())
                .to_string();
            let version = val
                .as_str()
                .or_else(|| val.get("version").and_then(toml::Value::as_str))
                .unwrap_or("*")
                .to_string();
            let line = find_toml_line(content, name);
            out.push(ParsedDependency {
                ecosystem: PackageEcosystem::Cargo,
                name: pkg_name,
                version,
                source_file: file.to_string(),
                line,
                is_dev,
            });
        }
    };

    for (sec, is_dev) in [
        ("dependencies", false),
        ("dev-dependencies", true),
        ("build-dependencies", true),
    ] {
        if let Some(tbl) = parsed.get(sec).and_then(toml::Value::as_table) {
            extract_table(tbl, is_dev, &mut deps);
        }
    }

    if let Some(ws_deps) = parsed
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        extract_table(ws_deps, false, &mut deps);
    }

    if let Some(targets) = parsed.get("target").and_then(toml::Value::as_table) {
        for (_, target_val) in targets {
            for (sec, is_dev) in [
                ("dependencies", false),
                ("dev-dependencies", true),
                ("build-dependencies", true),
            ] {
                if let Some(tbl) = target_val.get(sec).and_then(toml::Value::as_table) {
                    extract_table(tbl, is_dev, &mut deps);
                }
            }
        }
    }

    Ok(deps)
}

/// Parses a Rust `Cargo.lock` extracting every external `[[package]]` entry (with a `source`).
pub fn inspect_cargo_lock(
    file: &str,
    content: &str,
) -> Result<Vec<ParsedDependency>, CleanroomError> {
    let parsed: toml::Value = toml::from_str(content).map_err(|source| CleanroomError::Toml {
        context: file.to_string(),
        source,
    })?;
    let mut deps = Vec::new();

    if let Some(packages) = parsed.get("package").and_then(toml::Value::as_array) {
        for pkg in packages {
            let Some(tbl) = pkg.as_table() else {
                continue;
            };
            // Local workspace crates omit `source`; only lock external registry/git packages.
            if !tbl.contains_key("source") {
                continue;
            }
            let Some(name) = tbl.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let version = tbl
                .get("version")
                .and_then(toml::Value::as_str)
                .unwrap_or("*")
                .to_string();
            let line = find_toml_line(content, &format!("name = \"{name}\""));
            deps.push(ParsedDependency {
                ecosystem: PackageEcosystem::Cargo,
                name: name.to_string(),
                version,
                source_file: file.to_string(),
                line,
                is_dev: false,
            });
        }
    }

    Ok(deps)
}

/// Inspects a Rust `build.rs` build script for dangerous shell execution, outbound network calls,
/// or credential-file harvesting during `cargo build`.
#[must_use]
pub fn inspect_build_rs(file: &str, content: &str) -> Vec<PkgGateFinding> {
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if let Some(re) = build_rs_dangerous_regex() {
            if let Some(m) = re.find(trimmed) {
                findings.push(PkgGateFinding {
                    kind: PkgGateFindingKind::DangerousLifecycleHook,
                    severity: Severity::Critical,
                    ecosystem: PackageEcosystem::Cargo,
                    package: "build.rs".to_string(),
                    version: String::new(),
                    file: file.to_string(),
                    line: idx + 1,
                    message: format!(
                        "Cargo build script `{file}` contains dangerous shell/network/credential pattern `{}`",
                        m.as_str()
                    ),
                    remediation:
                        "Require out-of-band IntentSeal/v1 review for `build.rs` edits and block network/shell calls in build scripts"
                            .to_string(),
                });
            }
        }
    }
    findings
}

/// Evaluates a dependency against [`PackageReleaseMetadata`] and [`PkgGatePolicy`]
/// (per-version 14-day quarantine, trusted publisher, and maintainer/repo ownership drift).
#[must_use]
pub fn evaluate_release_metadata(
    dep: &ParsedDependency,
    meta: &PackageReleaseMetadata,
    policy: &PkgGatePolicy,
    now: Timestamp,
) -> Vec<PkgGateFinding> {
    let mut findings = Vec::new();

    // 1. Per-version release-age quarantine check (resets on every newly published version!).
    let min_age = SignedDuration::from_secs(
        i64::from(policy.per_version_min_age_days).saturating_mul(86_400),
    );
    if meta.published_at <= Timestamp::UNIX_EPOCH {
        findings.push(PkgGateFinding {
            kind: PkgGateFindingKind::ReleaseAgeQuarantineViolation,
            severity: Severity::Critical,
            ecosystem: dep.ecosystem,
            package: dep.name.clone(),
            version: meta.version.clone(),
            file: dep.source_file.clone(),
            line: dep.line,
            message: format!(
                "Version `{}` of `{}` ({}) has an invalid/epoch-0 publication timestamp ({}); PkgGate fails closed and requires a verified >= {} day release age",
                meta.version,
                dep.name,
                dep.ecosystem.as_str(),
                meta.published_at,
                policy.per_version_min_age_days
            ),
            remediation: format!(
                "Obtain verified registry publication metadata at least {} days old or an IntentSeal/v1 waiver",
                policy.per_version_min_age_days
            ),
        });
    } else {
        let age = now.duration_since(meta.published_at);
        if age < min_age {
            let age_secs = age.as_secs();
            let (severity, message) = if age.is_negative() {
                (
                    Severity::Critical,
                    format!(
                        "Version `{}` of `{}` ({}) has a future/clock-skew publication timestamp ({}s ahead of clock); PkgGate requires >= {} days per-version quarantine",
                        meta.version,
                        dep.name,
                        dep.ecosystem.as_str(),
                        age_secs.saturating_neg(),
                        policy.per_version_min_age_days
                    ),
                )
            } else {
                let age_days = age_secs / 86_400;
                let sev = if age_days < 3 {
                    Severity::Critical
                } else {
                    Severity::High
                };
                (
                    sev,
                    format!(
                        "Version `{}` of `{}` ({}) is only {age_days} day(s) old; PkgGate requires >= {} days per-version quarantine",
                        meta.version,
                        dep.name,
                        dep.ecosystem.as_str(),
                        policy.per_version_min_age_days
                    ),
                )
            };
            findings.push(PkgGateFinding {
                kind: PkgGateFindingKind::ReleaseAgeQuarantineViolation,
                severity,
                ecosystem: dep.ecosystem,
                package: dep.name.clone(),
                version: meta.version.clone(),
                file: dep.source_file.clone(),
                line: dep.line,
                message,
                remediation: format!(
                    "Pin an older version published at least {} days ago or obtain an IntentSeal/v1 waiver after manual diff audit",
                    policy.per_version_min_age_days
                ),
            });
        }
    }

    // 2. Trusted Publisher OIDC provenance check.
    if policy.require_trusted_publisher && !meta.trusted_publisher {
        findings.push(PkgGateFinding {
            kind: PkgGateFindingKind::MissingTrustedPublisher,
            severity: Severity::Medium,
            ecosystem: dep.ecosystem,
            package: dep.name.clone(),
            version: meta.version.clone(),
            file: dep.source_file.clone(),
            line: dep.line,
            message: format!(
                "Release `{}@{}` ({}) lacks verified registry Trusted Publisher OIDC provenance",
                dep.name,
                meta.version,
                dep.ecosystem.as_str()
            ),
            remediation:
                "Prefer releases attested via Trusted Publishers / Sigstore OIDC provenance"
                    .to_string(),
        });
    }

    // 3. Maintainer & source-repository ownership drift alerts.
    if policy.alert_on_maintainer_drift {
        if !meta.previous_maintainers.is_empty() && !meta.maintainers.is_empty() {
            let prev: BTreeSet<&str> = meta
                .previous_maintainers
                .iter()
                .map(String::as_str)
                .collect();
            let curr: BTreeSet<&str> = meta.maintainers.iter().map(String::as_str).collect();
            let added: Vec<&str> = curr.difference(&prev).copied().collect();
            let retained = curr.intersection(&prev).count();
            if !added.is_empty() {
                let severity = if retained == 0 {
                    Severity::Critical
                } else {
                    Severity::High
                };
                findings.push(PkgGateFinding {
                    kind: PkgGateFindingKind::MaintainerOwnershipDrift,
                    severity,
                    ecosystem: dep.ecosystem,
                    package: dep.name.clone(),
                    version: meta.version.clone(),
                    file: dep.source_file.clone(),
                    line: dep.line,
                    message: format!(
                        "Maintainer ownership drift on `{}@{}`: new publisher(s) [{}] ({} prior maintainer(s) retained)",
                        dep.name,
                        meta.version,
                        added.join(", "),
                        retained
                    ),
                    remediation:
                        "Quarantine upgrade and audit full tarball diff against the previous release before promoting"
                            .to_string(),
                });
            }
        }

        if let (Some(curr_repo), Some(prev_repo)) =
            (&meta.repository_url, &meta.previous_repository_url)
        {
            if !curr_repo.eq_ignore_ascii_case(prev_repo) {
                findings.push(PkgGateFinding {
                    kind: PkgGateFindingKind::MaintainerOwnershipDrift,
                    severity: Severity::High,
                    ecosystem: dep.ecosystem,
                    package: dep.name.clone(),
                    version: meta.version.clone(),
                    file: dep.source_file.clone(),
                    line: dep.line,
                    message: format!(
                        "Source repository URL drifted on `{}@{}` from `{prev_repo}` to `{curr_repo}`",
                        dep.name, meta.version
                    ),
                    remediation: "Verify package ownership transfer before trusting new versions"
                        .to_string(),
                });
            }
        }
    }

    findings
}

fn load_repo_metadata_file(
    repo_root: &Path,
) -> Result<Vec<PackageReleaseMetadata>, CleanroomError> {
    let Some((path, _)) =
        resolve_contained_in_repo_optional(repo_root, Path::new(DEFAULT_PKGGATE_METADATA_PATH))?
    else {
        return Ok(Vec::new());
    };
    let raw = read_to_string_checked(&path)?;
    serde_json::from_str(&raw).map_err(|source| CleanroomError::Json {
        context: DEFAULT_PKGGATE_METADATA_PATH.to_string(),
        source,
    })
}

/// Walks `repo_root` and runs full `PkgGate` inspection across npm, Python, and Cargo manifests,
/// lockfiles, lifecycle hooks (`postinstall`/`setup.py`/`build.rs`), release-age quarantine,
/// maintainer drift, and typosquat/slopsquat heuristics.
pub fn audit_repo_packages(
    repo_root: &Path,
    options: &PkgGateOptions,
) -> Result<PkgGateReport, CleanroomError> {
    ensure_repo_dir(repo_root)?;

    let mut files: Vec<(String, PathBuf)> = Vec::new();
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
        if !entry.file_type().is_file() {
            continue;
        }
        visited_files += 1;
        if visited_files > MAX_CLEANROOM_WALK_FILES {
            return Err(CleanroomError::InvalidPath(format!(
                "repository walk exceeded cleanroom file cap ({MAX_CLEANROOM_WALK_FILES})"
            )));
        }
        if let Ok(rel) = entry.path().strip_prefix(repo_root) {
            let rel_str = normalize_rel_path(rel);
            let file_name = rel_str.rsplit('/').next().unwrap_or(&rel_str);
            if matches!(
                file_name,
                "package.json"
                    | "package-lock.json"
                    | "requirements.txt"
                    | "pyproject.toml"
                    | "setup.py"
                    | "Cargo.toml"
                    | "Cargo.lock"
                    | "build.rs"
            ) || (file_name.starts_with("requirements") && file_name.ends_with(".txt"))
            {
                files.push((rel_str, entry.path().to_path_buf()));
            }
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut dependencies = Vec::new();
    let mut findings = Vec::new();

    for (rel_str, full_path) in files {
        let content = read_to_string_checked(&full_path)?;
        let file_name = rel_str.rsplit('/').next().unwrap_or(&rel_str);
        match file_name {
            "package.json" => {
                let (d, f) = inspect_package_json(&rel_str, &content)?;
                dependencies.extend(d);
                findings.extend(f);
            }
            "package-lock.json" => {
                let (d, f) = inspect_package_lock_json(&rel_str, &content)?;
                dependencies.extend(d);
                findings.extend(f);
            }
            "pyproject.toml" => {
                dependencies.extend(inspect_pyproject_toml(&rel_str, &content)?);
            }
            "setup.py" => {
                findings.extend(inspect_setup_py(&rel_str, &content));
            }
            "Cargo.toml" => {
                dependencies.extend(inspect_cargo_toml(&rel_str, &content)?);
            }
            "Cargo.lock" => {
                dependencies.extend(inspect_cargo_lock(&rel_str, &content)?);
            }
            "build.rs" => {
                findings.extend(inspect_build_rs(&rel_str, &content));
            }
            other if other.starts_with("requirements") && other.ends_with(".txt") => {
                dependencies.extend(inspect_requirements_txt(&rel_str, &content));
            }
            _ => {}
        }
    }

    // Build deterministic registry metadata lookup map (repo file + in-memory overrides).
    let mut meta_by_exact: BTreeMap<(PackageEcosystem, String, String), PackageReleaseMetadata> =
        BTreeMap::new();
    let mut meta_by_name: BTreeMap<(PackageEcosystem, String), PackageReleaseMetadata> =
        BTreeMap::new();

    for meta in load_repo_metadata_file(repo_root)?
        .into_iter()
        .chain(options.registry_metadata.iter().cloned())
    {
        let norm = normalize_pkg_name(meta.ecosystem, &meta.name);
        let ver = strip_version_prefix(&meta.version).to_string();
        meta_by_exact.insert((meta.ecosystem, norm.clone(), ver), meta.clone());
        meta_by_name.insert((meta.ecosystem, norm), meta);
    }

    // Deduplicate name-level checks per (ecosystem, normalized_name, source_file).
    let mut checked_names: BTreeSet<(PackageEcosystem, String, String)> = BTreeSet::new();
    let mut checked_meta: BTreeSet<(PackageEcosystem, String, String)> = BTreeSet::new();

    for dep in &dependencies {
        let norm = normalize_pkg_name(dep.ecosystem, &dep.name);
        let clean_ver = strip_version_prefix(&dep.version).to_string();

        if !options.allowlisted_packages.contains(&dep.name)
            && !options.allowlisted_packages.contains(&norm)
            && checked_names.insert((dep.ecosystem, norm.clone(), dep.source_file.clone()))
        {
            for mut f in check_package_name(dep.ecosystem, &dep.name, &dep.source_file, dep.line) {
                f.version = dep.version.clone();
                findings.push(f);
            }
        }

        let matched_meta = meta_by_exact
            .get(&(dep.ecosystem, norm.clone(), clean_ver.clone()))
            .or_else(|| meta_by_name.get(&(dep.ecosystem, norm.clone())));

        if let Some(meta) = matched_meta {
            if checked_meta.insert((dep.ecosystem, norm, meta.version.clone())) {
                findings.extend(evaluate_release_metadata(
                    dep,
                    meta,
                    &options.policy,
                    options.now,
                ));
            }
        }
    }

    dependencies.sort();
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.package.cmp(&b.package))
    });

    let leaves: Vec<String> = dependencies
        .iter()
        .map(|d| format!("{}:{}@{}", d.ecosystem.as_str(), d.name, d.version))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let leaf_refs: Vec<&str> = leaves.iter().map(String::as_str).collect();
    let pkggate_lock_digest = blake3_merkle_root(&leaf_refs);

    Ok(PkgGateReport {
        dependencies,
        clean: findings.is_empty(),
        findings,
        pkggate_lock_digest,
    })
}
