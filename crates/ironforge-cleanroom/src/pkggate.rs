//! Per-Version `PkgGate` Anti-Slopsquatting, Release-Age Quarantine, Maintainer-Drift,
//! and Lifecycle-Hook (`postinstall` / `setup.py` / `build.rs`) Inspector for IRONFORGE Gate 1.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use ironforge_protocol::{blake3_merkle_root, PkgGatePolicy};
use jiff::{SignedDuration, Timestamp};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::error::{
    read_to_string_checked, resolve_contained_in_repo_optional, CleanroomError, Severity,
};
use crate::repo_index::{CleanroomRepoIndex, IndexedFile};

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

impl PkgGateOptions {
    /// Appends explicit package names exempt from typosquatting and slopsquatting heuristics.
    #[must_use]
    pub fn with_allowlisted_packages(mut self, packages: impl IntoIterator<Item = String>) -> Self {
        self.allowlisted_packages.extend(packages);
        self
    }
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

/// Stack-allocated 3-row rolling OSA Damerau-Levenshtein distance for ASCII byte slices
/// where `b.len() <= 64` (zero heap allocations).
#[inline]
fn damerau_levenshtein_bytes_stack(a: &[u8], b: &[u8]) -> usize {
    let m = a.len();
    let n = b.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let mut buf0 = [0usize; 65];
    let mut buf1 = [0usize; 65];
    let mut buf2 = [0usize; 65];
    let (mut prev2, mut prev1, mut curr) = (&mut buf0[..=n], &mut buf1[..=n], &mut buf2[..=n]);

    for (j, slot) in prev1.iter_mut().enumerate() {
        *slot = j;
    }

    for i in 1..=m {
        curr[0] = i;
        let ai = a[i - 1];
        for j in 1..=n {
            let bj = b[j - 1];
            let cost = usize::from(ai != bj);
            let mut best = prev1[j]
                .saturating_add(1)
                .min(curr[j - 1].saturating_add(1))
                .min(prev1[j - 1].saturating_add(cost));
            if i > 1 && j > 1 && ai == b[j - 2] && a[i - 2] == bj {
                best = best.min(prev2[j - 2].saturating_add(1));
            }
            curr[j] = best;
        }
        std::mem::swap(&mut prev2, &mut prev1);
        std::mem::swap(&mut prev1, &mut curr);
    }

    prev1[n]
}

/// Rolling 3-row OSA Damerau-Levenshtein distance for arbitrary `Eq + Copy` slices (used for
/// long ASCII strings `min(m, n) > 64` or non-ASCII `Vec<char>` slices).
fn damerau_levenshtein_slice_rolling<T: Copy + Eq>(a: &[T], b: &[T]) -> usize {
    let (a, b) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    let m = a.len();
    let n = b.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let mut prev2 = vec![0usize; n + 1];
    let mut prev1: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];

    for i in 1..=m {
        curr[0] = i;
        let ai = a[i - 1];
        for j in 1..=n {
            let bj = b[j - 1];
            let cost = usize::from(ai != bj);
            let mut best = prev1[j]
                .saturating_add(1)
                .min(curr[j - 1].saturating_add(1))
                .min(prev1[j - 1].saturating_add(cost));
            if i > 1 && j > 1 && ai == b[j - 2] && a[i - 2] == bj {
                best = best.min(prev2[j - 2].saturating_add(1));
            }
            curr[j] = best;
        }
        std::mem::swap(&mut prev2, &mut prev1);
        std::mem::swap(&mut prev1, &mut curr);
    }

    prev1[n]
}

/// Computes the deterministic Optimal String Alignment Damerau-Levenshtein edit distance
/// between two strings (insertions, deletions, substitutions, and adjacent transpositions).
#[must_use]
pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    if a == b {
        return 0;
    }
    if a.is_ascii() && b.is_ascii() {
        let (a_bytes, b_bytes) = if a.len() >= b.len() {
            (a.as_bytes(), b.as_bytes())
        } else {
            (b.as_bytes(), a.as_bytes())
        };
        if b_bytes.len() <= 64 {
            return damerau_levenshtein_bytes_stack(a_bytes, b_bytes);
        }
        return damerau_levenshtein_slice_rolling(a_bytes, b_bytes);
    }

    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    damerau_levenshtein_slice_rolling(&a_chars, &b_chars)
}

/// Reference matrix implementation of [`damerau_levenshtein`] retained for property-based
/// equivalence verification against the stack-buffered ASCII fast path.
#[doc(hidden)]
#[must_use]
pub fn damerau_levenshtein_reference(a: &str, b: &str) -> usize {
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

fn normalize_pkg_name_cow(ecosystem: PackageEcosystem, name: &str) -> Cow<'_, str> {
    let trimmed = name.trim();
    let needs_transform = trimmed.bytes().any(|b| match ecosystem {
        PackageEcosystem::PyPi => b.is_ascii_uppercase() || b == b'_' || b == b'.',
        PackageEcosystem::Cargo => b.is_ascii_uppercase() || b == b'_',
        PackageEcosystem::Npm => b.is_ascii_uppercase(),
    });
    if !needs_transform {
        return Cow::Borrowed(trimmed);
    }
    let lower = trimmed.to_ascii_lowercase();
    match ecosystem {
        PackageEcosystem::PyPi => Cow::Owned(lower.replace(['_', '.'], "-")),
        PackageEcosystem::Cargo => Cow::Owned(lower.replace('_', "-")),
        PackageEcosystem::Npm => Cow::Owned(lower),
    }
}

fn normalize_pkg_name(ecosystem: PackageEcosystem, name: &str) -> String {
    normalize_pkg_name_cow(ecosystem, name).into_owned()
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

/// Computes a compact 64-bit ASCII character-presence bitmask for normalized package names
/// (`a..=z`, `0..=9`, `-`, `_`, `.`, `/`, `@`). Returns `None` if any byte falls outside that
/// 41-character alphabet so callers safely bypass the bitmask prefilter.
#[inline]
fn pkg_ascii_char_mask(s: &str) -> Option<u64> {
    let mut mask = 0u64;
    for &b in s.as_bytes() {
        let bit = match b {
            b'a'..=b'z' => u32::from(b - b'a'),
            b'0'..=b'9' => 26 + u32::from(b - b'0'),
            b'-' => 36,
            b'_' => 37,
            b'.' => 38,
            b'/' => 39,
            b'@' => 40,
            _ => return None,
        };
        mask |= 1u64 << bit;
    }
    Some(mask)
}

/// Single pre-normalized entry inside a length bucket of [`PopularCorpusIndex`].
struct PopularCorpusEntry {
    corpus_idx: usize,
    raw: &'static str,
    normalized: String,
    ascii_mask: Option<u64>,
}

/// Pre-normalized popular-package index per ecosystem enabling O(1) exact lookups,
/// O(1) character-mask lower-bound pruning, and length-bucketed edit-distance scans.
struct PopularCorpusIndex {
    exact_set: HashSet<String>,
    /// Bucketed by normalized character length.
    by_len: Vec<Vec<PopularCorpusEntry>>,
    max_len: usize,
}

impl PopularCorpusIndex {
    fn build(ecosystem: PackageEcosystem, corpus: &'static [&'static str]) -> Self {
        let mut exact_set = HashSet::with_capacity(corpus.len() * 2);
        let mut entries: Vec<(usize, PopularCorpusEntry)> = Vec::with_capacity(corpus.len());
        let mut max_len = 0usize;

        for (corpus_idx, &raw) in corpus.iter().enumerate() {
            let normalized = normalize_pkg_name(ecosystem, raw);
            let char_len = if normalized.is_ascii() {
                normalized.len()
            } else {
                normalized.chars().count()
            };
            let ascii_mask = pkg_ascii_char_mask(&normalized);
            exact_set.insert(normalized.clone());
            if char_len >= 4 {
                max_len = max_len.max(char_len);
                entries.push((
                    char_len,
                    PopularCorpusEntry {
                        corpus_idx,
                        raw,
                        normalized,
                        ascii_mask,
                    },
                ));
            }
        }

        let mut by_len: Vec<Vec<PopularCorpusEntry>> = (0..=max_len).map(|_| Vec::new()).collect();
        for (char_len, entry) in entries {
            if let Some(bucket) = by_len.get_mut(char_len) {
                bucket.push(entry);
            }
        }

        Self {
            exact_set,
            by_len,
            max_len,
        }
    }
}

fn popular_corpus_index(ecosystem: PackageEcosystem) -> &'static PopularCorpusIndex {
    match ecosystem {
        PackageEcosystem::Npm => {
            static NPM_IDX: OnceLock<PopularCorpusIndex> = OnceLock::new();
            NPM_IDX.get_or_init(|| PopularCorpusIndex::build(PackageEcosystem::Npm, POPULAR_NPM))
        }
        PackageEcosystem::PyPi => {
            static PYPI_IDX: OnceLock<PopularCorpusIndex> = OnceLock::new();
            PYPI_IDX.get_or_init(|| PopularCorpusIndex::build(PackageEcosystem::PyPi, POPULAR_PYPI))
        }
        PackageEcosystem::Cargo => {
            static CARGO_IDX: OnceLock<PopularCorpusIndex> = OnceLock::new();
            CARGO_IDX
                .get_or_init(|| PopularCorpusIndex::build(PackageEcosystem::Cargo, POPULAR_CARGO))
        }
    }
}

fn known_slopsquat_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| KNOWN_SLOPSQUAT_NAMES.iter().copied().collect())
}

fn looks_like_structural_slopsquat(index: &PopularCorpusIndex, normalized: &str) -> bool {
    let unscoped = normalized
        .strip_prefix('@')
        .and_then(|s| s.split_once('/').map(|(_, pkg)| pkg))
        .unwrap_or(normalized);

    let mut count = 0usize;
    let mut first = "";
    let mut prev = "";
    let mut last = "";
    for part in unscoped.split('-').filter(|s| !s.is_empty()) {
        if count == 0 {
            first = part;
        }
        prev = last;
        last = part;
        count += 1;
    }
    if count < 3 {
        return false;
    }

    let has_slop_prefix = SLOP_PREFIXES.contains(&first) || index.exact_set.contains(first);
    if !has_slop_prefix {
        return false;
    }

    let ends_with_slop_suffix = SLOP_SUFFIXES.contains(&last);
    let ends_with_slop_versioned =
        SLOP_VERSION_TAILS.contains(&last) && SLOP_SUFFIXES.contains(&prev);

    ends_with_slop_suffix || ends_with_slop_versioned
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
    let normalized_cow = normalize_pkg_name_cow(ecosystem, name);
    let normalized: &str = normalized_cow.as_ref();
    let index = popular_corpus_index(ecosystem);
    if normalized.is_empty() || index.exact_set.contains(normalized) {
        return findings;
    }

    // 1. Known AI-hallucinated slopsquat names.
    if known_slopsquat_set().contains(normalized) {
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
    if looks_like_structural_slopsquat(index, normalized) {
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
            if inner.len() >= 4 && inner != normalized && index.exact_set.contains(inner) {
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

    // 4. Length-bucketed Damerau-Levenshtein typosquat distance against popular packages
    //    with O(1) exact character-set bitmask lower-bound pruning (zero false negatives)
    //    and exact tie-breaking by original corpus index.
    let norm_char_len = if normalized.is_ascii() {
        normalized.len()
    } else {
        normalized.chars().count()
    };
    let norm_mask = pkg_ascii_char_mask(normalized);
    let lo = norm_char_len.saturating_sub(2).max(4);
    let hi = norm_char_len.saturating_add(2).min(index.max_len);
    let mut best_match: Option<(usize, &str, usize)> = None;

    if lo <= hi {
        for pop_char_len in lo..=hi {
            let max_dist = if pop_char_len >= 8 { 2 } else { 1 };
            if pop_char_len.abs_diff(norm_char_len) > max_dist {
                continue;
            }
            let Some(bucket) = index.by_len.get(pop_char_len) else {
                continue;
            };
            for entry in bucket {
                if let Some((best_idx, _, best_d)) = best_match {
                    if best_d == 1 && entry.corpus_idx >= best_idx {
                        break;
                    }
                }
                // Exact lower bound: every insert/delete/substitute changes at most 1 char
                // in either directional set difference; transpositions change 0.
                if let (Some(ma), Some(mb)) = (norm_mask, entry.ascii_mask) {
                    let only_a = (ma & !mb).count_ones() as usize;
                    let only_b = (mb & !ma).count_ones() as usize;
                    if only_a > max_dist || only_b > max_dist {
                        continue;
                    }
                }
                let dist = damerau_levenshtein(normalized, &entry.normalized);
                if dist >= 1 && dist <= max_dist {
                    let replace = match best_match {
                        None => true,
                        Some((best_idx, _, best_d)) => {
                            dist < best_d || (dist == best_d && entry.corpus_idx < best_idx)
                        }
                    };
                    if replace {
                        best_match = Some((entry.corpus_idx, entry.raw, dist));
                    }
                }
            }
        }
    }

    if let Some((_, target, dist)) = best_match {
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

/// Single-pass O(L) JSON object-key line index built via `memchr::memchr_iter`.
struct JsonLineIndex<'a> {
    key_lines: HashMap<&'a str, usize>,
}

impl<'a> JsonLineIndex<'a> {
    fn build(content: &'a str) -> Self {
        let bytes = content.as_bytes();
        let cap = (bytes.len() / 256).clamp(16, 4096);
        let mut key_lines: HashMap<&'a str, usize> = HashMap::with_capacity(cap);
        let mut line_start = 0usize;
        let mut line_no = 1usize;

        for nl_pos in memchr::memchr_iter(b'\n', bytes) {
            if let Some(line) = content.get(line_start..nl_pos) {
                Self::index_line(line, line_no, &mut key_lines);
            }
            line_start = nl_pos + 1;
            line_no += 1;
        }
        if line_start < content.len() {
            if let Some(line) = content.get(line_start..) {
                Self::index_line(line, line_no, &mut key_lines);
            }
        }

        Self { key_lines }
    }

    fn index_line(line: &'a str, line_no: usize, key_lines: &mut HashMap<&'a str, usize>) {
        let bytes = line.as_bytes();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let Some(rel_open) = memchr::memchr(b'"', &bytes[pos..]) else {
                break;
            };
            let open = pos + rel_open;
            let mut scan = open + 1;
            let mut close = None;
            while scan < bytes.len() {
                let Some(rel_q) = memchr::memchr(b'"', &bytes[scan..]) else {
                    break;
                };
                let q = scan + rel_q;
                let mut bs = 0usize;
                let mut k = q;
                while k > open + 1 && bytes[k - 1] == b'\\' {
                    bs += 1;
                    k -= 1;
                }
                if bs % 2 == 0 {
                    close = Some(q);
                    break;
                }
                scan = q + 1;
            }
            let Some(end) = close else {
                break;
            };
            let mut after = end + 1;
            while after < bytes.len() && matches!(bytes[after], b' ' | b'\t' | b'\r') {
                after += 1;
            }
            if bytes.get(after) == Some(&b':') {
                if let Some(key) = line.get(open + 1..end) {
                    key_lines.entry(key).or_insert(line_no);
                }
                pos = after + 1;
            } else {
                pos = end + 1;
            }
        }
    }

    #[inline]
    fn line_of(&self, key: &str) -> usize {
        self.key_lines.get(key).copied().unwrap_or(1)
    }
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
    let line_index = JsonLineIndex::build(content);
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
                let line = line_index.line_of(name);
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
                let line = line_index.line_of(hook);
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
    let line_index = JsonLineIndex::build(content);
    let mut deps = Vec::new();
    let mut findings = Vec::new();

    if let Some(packages) = parsed.get("packages").and_then(JsonValue::as_object) {
        deps.reserve(packages.len());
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
            let line = line_index.line_of(pkg_path);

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
                let line = line_index.line_of(name);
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
    let line_index = TomlLineIndex::build(content, true);
    let mut deps = Vec::new();

    if let Some(proj) = parsed.get("project").and_then(toml::Value::as_table) {
        if let Some(arr) = proj.get("dependencies").and_then(toml::Value::as_array) {
            for item in arr {
                if let Some(spec) = item.as_str() {
                    if let Some((name, version)) = parse_pep508_spec(spec) {
                        let line = line_index.line_of(&name);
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
                                let line = line_index.line_of(&name);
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
                            let line = line_index.line_of(&name);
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
                    let line = line_index.line_of(name);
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
                        let line = line_index.line_of(name);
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

/// Strips matching surrounding single or double quotes from a TOML key/token segment.
#[inline]
fn unquote_toml_token(tok: &str) -> &str {
    let trimmed = tok.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(trimmed)
}

/// Single-pass O(L) TOML line index for `Cargo.toml` and `pyproject.toml`, built via
/// `memchr::memchr_iter(b'\n', ...)` with an exact fallback on miss.
struct TomlLineIndex<'a> {
    content: &'a str,
    key_lines: HashMap<&'a str, usize>,
}

impl<'a> TomlLineIndex<'a> {
    fn build(content: &'a str, index_quoted_specs: bool) -> Self {
        let bytes = content.as_bytes();
        let cap = (bytes.len() / 64).clamp(16, 2048);
        let mut key_lines: HashMap<&'a str, usize> = HashMap::with_capacity(cap);
        let mut line_start = 0usize;
        let mut line_no = 1usize;

        for nl_pos in memchr::memchr_iter(b'\n', bytes) {
            if let Some(line) = content.get(line_start..nl_pos) {
                Self::index_line(line, line_no, index_quoted_specs, &mut key_lines);
            }
            line_start = nl_pos + 1;
            line_no += 1;
        }
        if line_start < content.len() {
            if let Some(line) = content.get(line_start..) {
                Self::index_line(line, line_no, index_quoted_specs, &mut key_lines);
            }
        }

        Self { content, key_lines }
    }

    fn index_line(
        raw_line: &'a str,
        line_no: usize,
        index_quoted_specs: bool,
        key_lines: &mut HashMap<&'a str, usize>,
    ) {
        let trimmed = raw_line.trim_end_matches('\r').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return;
        }

        // Table headers such as `[dependencies.serde]` or `[tool.poetry.dependencies.requests]`.
        if trimmed.starts_with('[') {
            let header = trimmed
                .split('#')
                .next()
                .unwrap_or(trimmed)
                .trim()
                .trim_matches(|c| c == '[' || c == ']');
            for seg in header.split('.') {
                let k = unquote_toml_token(seg);
                if !k.is_empty() {
                    key_lines.entry(k).or_insert(line_no);
                }
            }
            return;
        }

        // Key-value lines such as `serde = "1.0"` or `serde.workspace = true`.
        if let Some((lhs, _)) = trimmed.split_once('=') {
            let lhs = lhs.trim();
            if !lhs.is_empty() && !lhs.starts_with('"') && !lhs.starts_with('\'') {
                if let Some(first) = lhs.split('.').next() {
                    let k = unquote_toml_token(first);
                    if !k.is_empty() {
                        key_lines.entry(k).or_insert(line_no);
                    }
                }
            } else if !lhs.is_empty() {
                let k = unquote_toml_token(lhs);
                if !k.is_empty() {
                    key_lines.entry(k).or_insert(line_no);
                }
            }
        }

        // Quoted PEP 508 dependency items inside `pyproject.toml` arrays (e.g. `"requests>=2.31"`).
        if index_quoted_specs {
            let bytes = trimmed.as_bytes();
            let mut pos = 0usize;
            while pos < bytes.len() {
                let Some(rel_q) = memchr::memchr2(b'"', b'\'', &bytes[pos..]) else {
                    break;
                };
                let open = pos + rel_q;
                let quote = bytes[open];
                let Some(rel_end) = memchr::memchr(quote, &bytes[open + 1..]) else {
                    break;
                };
                let end = open + 1 + rel_end;
                if let Some(spec) = trimmed.get(open + 1..end) {
                    let s = spec.trim();
                    let mut name_end = s.len();
                    for (i, ch) in s.char_indices() {
                        if ch.is_whitespace()
                            || matches!(ch, '[' | '=' | '>' | '<' | '!' | '~' | '@' | ';')
                        {
                            name_end = i;
                            break;
                        }
                    }
                    if let Some(pkg) = s.get(..name_end).map(str::trim) {
                        if !pkg.is_empty() {
                            key_lines.entry(pkg).or_insert(line_no);
                        }
                    }
                }
                pos = end + 1;
            }
        }
    }

    #[inline]
    fn line_of(&self, key: &str) -> usize {
        self.key_lines
            .get(key)
            .copied()
            .unwrap_or_else(|| find_toml_line(self.content, key))
    }
}

/// Single-pass O(L) line index for `Cargo.lock` mapping `name = "<pkg>"` to its 1-indexed line.
struct CargoLockLineIndex<'a> {
    name_lines: HashMap<&'a str, usize>,
}

impl<'a> CargoLockLineIndex<'a> {
    fn build(content: &'a str) -> Self {
        let bytes = content.as_bytes();
        let cap = (bytes.len() / 256).clamp(16, 4096);
        let mut name_lines: HashMap<&'a str, usize> = HashMap::with_capacity(cap);
        let mut line_start = 0usize;
        let mut line_no = 1usize;

        for nl_pos in memchr::memchr_iter(b'\n', bytes) {
            if let Some(line) = content.get(line_start..nl_pos) {
                Self::index_line(line, line_no, &mut name_lines);
            }
            line_start = nl_pos + 1;
            line_no += 1;
        }
        if line_start < content.len() {
            if let Some(line) = content.get(line_start..) {
                Self::index_line(line, line_no, &mut name_lines);
            }
        }

        Self { name_lines }
    }

    #[inline]
    fn index_line(raw_line: &'a str, line_no: usize, name_lines: &mut HashMap<&'a str, usize>) {
        let trimmed = raw_line.trim_end_matches('\r').trim();
        let Some(after_name) = trimmed.strip_prefix("name") else {
            return;
        };
        let after_ws = after_name.trim_start();
        let Some(after_eq) = after_ws.strip_prefix('=') else {
            return;
        };
        let val = after_eq.trim();
        let pkg = val
            .strip_prefix('"')
            .and_then(|s| s.split('"').next())
            .or_else(|| val.strip_prefix('\'').and_then(|s| s.split('\'').next()));
        if let Some(pkg) = pkg {
            if !pkg.is_empty() {
                name_lines.entry(pkg).or_insert(line_no);
            }
        }
    }

    #[inline]
    fn line_of(&self, name: &str) -> usize {
        self.name_lines.get(name).copied().unwrap_or(1)
    }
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
    let line_index = TomlLineIndex::build(content, false);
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
            let line = line_index.line_of(name);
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
    let line_index = CargoLockLineIndex::build(content);
    let mut deps = Vec::new();

    if let Some(packages) = parsed.get("package").and_then(toml::Value::as_array) {
        deps.reserve(packages.len());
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
            let line = line_index.line_of(name);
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

/// Returns `true` if `rel_str` is a package manifest, lockfile, or build/install lifecycle
/// hook inspected by `PkgGate`.
pub(crate) fn is_package_manifest_file(rel_str: &str) -> bool {
    let file_name = rel_str.rsplit('/').next().unwrap_or(rel_str);
    matches!(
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
}

/// Loads a repository-contained `PkgGate` registry metadata JSON file (rejecting symlinks
/// and traversal escapes outside `repo_root`), returning an empty vector if the file does not exist.
pub fn load_pkggate_metadata_file(
    repo_root: &Path,
    rel_path: &Path,
) -> Result<Vec<PackageReleaseMetadata>, CleanroomError> {
    let Some((path, normalized_rel)) = resolve_contained_in_repo_optional(repo_root, rel_path)?
    else {
        return Ok(Vec::new());
    };
    let raw = read_to_string_checked(&path)?;
    serde_json::from_str(&raw).map_err(|source| CleanroomError::Json {
        context: normalized_rel,
        source,
    })
}

fn load_repo_metadata_file(
    repo_root: &Path,
) -> Result<Vec<PackageReleaseMetadata>, CleanroomError> {
    load_pkggate_metadata_file(repo_root, Path::new(DEFAULT_PKGGATE_METADATA_PATH))
}

fn inspect_indexed_package_file(
    entry: &IndexedFile,
) -> Result<(Vec<ParsedDependency>, Vec<PkgGateFinding>), CleanroomError> {
    let content = read_to_string_checked(&entry.abs_path)?;
    let rel_str = entry.rel_path.as_str();
    let file_name = rel_str.rsplit('/').next().unwrap_or(rel_str);
    match file_name {
        "package.json" => inspect_package_json(rel_str, &content),
        "package-lock.json" => inspect_package_lock_json(rel_str, &content),
        "pyproject.toml" => Ok((inspect_pyproject_toml(rel_str, &content)?, Vec::new())),
        "setup.py" => Ok((Vec::new(), inspect_setup_py(rel_str, &content))),
        "Cargo.toml" => Ok((inspect_cargo_toml(rel_str, &content)?, Vec::new())),
        "Cargo.lock" => Ok((inspect_cargo_lock(rel_str, &content)?, Vec::new())),
        "build.rs" => Ok((Vec::new(), inspect_build_rs(rel_str, &content))),
        other if other.starts_with("requirements") && other.ends_with(".txt") => {
            Ok((inspect_requirements_txt(rel_str, &content), Vec::new()))
        }
        _ => Ok((Vec::new(), Vec::new())),
    }
}

/// Runs full `PkgGate` inspection across all package manifests, lockfiles, and lifecycle hooks
/// previously classified by [`CleanroomRepoIndex`], parsing files in parallel while preserving
/// 100% deterministic output ordering.
pub fn audit_repo_packages_with_index(
    repo_root: &Path,
    options: &PkgGateOptions,
    index: &CleanroomRepoIndex,
) -> Result<PkgGateReport, CleanroomError> {
    let files = index.package_files();
    let per_file: Vec<(Vec<ParsedDependency>, Vec<PkgGateFinding>)> = if files.len() <= 1 {
        let mut out = Vec::with_capacity(files.len());
        for entry in files {
            out.push(inspect_indexed_package_file(entry)?);
        }
        out
    } else {
        files
            .par_iter()
            .map(inspect_indexed_package_file)
            .collect::<Result<Vec<_>, CleanroomError>>()?
    };

    let mut dependencies = Vec::new();
    let mut findings = Vec::new();
    for (d, f) in per_file {
        dependencies.extend(d);
        findings.extend(f);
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

/// Walks `repo_root` and runs full `PkgGate` inspection across npm, Python, and Cargo manifests,
/// lockfiles, lifecycle hooks (`postinstall`/`setup.py`/`build.rs`), release-age quarantine,
/// maintainer drift, and typosquat/slopsquat heuristics.
pub fn audit_repo_packages(
    repo_root: &Path,
    options: &PkgGateOptions,
) -> Result<PkgGateReport, CleanroomError> {
    let index = CleanroomRepoIndex::walk(repo_root, &[], &[])?;
    audit_repo_packages_with_index(repo_root, options, &index)
}
