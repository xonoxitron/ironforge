//! `ironforge sbom` — Deterministic CycloneDX 1.6 SBOM generator & schema/digest verifier.
//!
//! Scans `Cargo.lock`, `Cargo.toml`, `package-lock.json`, `package.json`, `requirements*.txt`,
//! `pyproject.toml`, and `go.mod`, deduplicates dependencies preferring pinned lockfile versions
//! and cryptographic hashes (`SHA-512` / `SHA-256`), emits schema-valid CycloneDX 1.6 JSON, and
//! verifies existing SBOM artifacts (`--verify <SBOM_JSON>`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use anyhow::{Context as _, Result};
use clap::Args;
use ironforge_cleanroom::{
    audit_repo_packages, PackageEcosystem, ParsedDependency, PkgGateOptions,
};
use ironforge_protocol::{
    is_valid_lowercase_hex, CycloneDx16Builder, CycloneDx16Sbom, CycloneDxComponent,
    CycloneDxDependency, CycloneDxHash, CycloneDxProperty,
};
use jiff::Timestamp;
use serde::Serialize;
use uuid::Uuid;

use crate::keys;
use crate::theme;

/// Fixed epoch fallback timestamp used by `--deterministic` outside a Git repository.
pub const DETERMINISTIC_FALLBACK_TIMESTAMP: &str = "1970-01-01T00:00:00Z";

/// CLI arguments for `ironforge sbom`.
#[derive(Debug, Args)]
pub struct SbomArgs {
    /// Repository directory to inspect for dependency manifests & lockfiles.
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Write CycloneDX 1.6 JSON SBOM document to this file path.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Override root product component name (defaults to repository directory name).
    #[arg(long)]
    pub product_name: Option<String>,

    /// Override root product component version (defaults to `"0.3.0"`).
    #[arg(long)]
    pub product_version: Option<String>,

    /// Explicit RFC 3339 UTC timestamp for `metadata.timestamp`.
    #[arg(long)]
    pub timestamp: Option<String>,

    /// Emit 100% deterministic bytes, UUIDv5 `serialNumber`, and `sbom_ref` across runs.
    #[arg(long)]
    pub deterministic: bool,

    /// Verify an existing CycloneDX 1.6 JSON SBOM file instead of generating one.
    #[arg(long)]
    pub verify: Option<PathBuf>,

    /// Include optional/development dependencies (`scope: "optional"`).
    #[arg(long)]
    pub include_dev: bool,
}

/// Generated SBOM paired with its canonical BLAKE3 digest and URI reference.
#[derive(Debug, Clone)]
pub struct BuiltSbomInfo {
    /// Validated CycloneDX 1.6 SBOM document.
    pub sbom: CycloneDx16Sbom,
    /// Raw `"blake3:<64-lowercase-hex>"` canonical JCS digest.
    pub sbom_digest: String,
    /// Canonical `"cyclonedx-1.6://blake3:<64-lowercase-hex>"` URI reference.
    pub sbom_ref: String,
    /// Number of components carrying at least one cryptographic hash.
    pub hashed_components: usize,
}

#[derive(Debug, Serialize)]
struct SbomGenerateJson {
    repo_path: String,
    product_name: String,
    product_version: String,
    deterministic: bool,
    components_count: usize,
    hashed_components_count: usize,
    dependencies_count: usize,
    sbom_digest: String,
    sbom_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    out_path: Option<String>,
    elapsed_ms: u128,
    sbom: CycloneDx16Sbom,
}

#[derive(Debug, Serialize)]
struct SbomVerifyJson {
    verified: bool,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    serial_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    components_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependencies_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sbom_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sbom_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    elapsed_ms: u128,
}

/// Executes `ironforge sbom` (generation or `--verify`).
pub fn run(args: &SbomArgs, json_mode: bool) -> Result<i32> {
    if let Some(ref verify_path) = args.verify {
        return run_verify(verify_path, json_mode);
    }

    let start = Instant::now();
    let built = build_repo_cyclonedx_sbom(
        &args.path,
        args.product_name.as_deref(),
        args.product_version.as_deref(),
        args.timestamp.as_deref(),
        args.deterministic,
        args.include_dev,
    )?;

    if let Some(ref out_path) = args.out {
        write_sbom_file(out_path, &built.sbom)?;
    }

    let elapsed_ms = start.elapsed().as_millis();
    let out_json = SbomGenerateJson {
        repo_path: args.path.display().to_string(),
        product_name: built.sbom.metadata.component.name.clone(),
        product_version: built.sbom.metadata.component.version.clone(),
        deterministic: args.deterministic,
        components_count: built.sbom.components.len(),
        hashed_components_count: built.hashed_components,
        dependencies_count: built.sbom.dependencies.len(),
        sbom_digest: built.sbom_digest,
        sbom_ref: built.sbom_ref,
        out_path: args.out.as_ref().map(|p| p.display().to_string()),
        elapsed_ms,
        sbom: built.sbom,
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&out_json)?);
        return Ok(0);
    }

    theme::print_banner(
        "CYCLONEDX 1.6 SOFTWARE BILL OF MATERIALS (EU CRA 2027)",
        "Deterministic RFC 8785 JCS · Cargo / npm / PyPI / Go · Cryptographic Lockfile Hashes",
    );
    theme::print_kv("Repository", &theme::white_bold(&out_json.repo_path));
    theme::print_kv(
        "Product",
        &theme::white_bold(&format!(
            "{}@{}",
            out_json.product_name, out_json.product_version
        )),
    );
    theme::print_kv(
        "Serial Number",
        &theme::steel_blue(&out_json.sbom.serial_number),
    );
    theme::print_kv("sbom_digest", &theme::steel_blue(&out_json.sbom_digest));
    theme::print_kv("sbom_ref", &theme::emerald_bold(&out_json.sbom_ref));
    theme::print_kv(
        "Components",
        &theme::steel(&format!(
            "{} total ({} with cryptographic hashes) · deterministic: {} · {} ms",
            out_json.components_count,
            out_json.hashed_components_count,
            out_json.deterministic,
            out_json.elapsed_ms
        )),
    );
    if let Some(ref p) = out_json.out_path {
        theme::print_kv("SBOM Written", &theme::emerald_bold(p));
    }
    Ok(0)
}

fn run_verify(path: &Path, json_mode: bool) -> Result<i32> {
    let start = Instant::now();
    let raw = keys::read_to_string_bounded(path)
        .with_context(|| format!("failed to read CycloneDX SBOM `{}`", path.display()))?;
    let parsed: Result<CycloneDx16Sbom, _> = serde_json::from_str(&raw);

    let outcome = match parsed {
        Ok(sbom) => match sbom.validate() {
            Ok(()) => {
                let sbom_digest = sbom.sbom_digest()?;
                let sbom_ref = sbom.sbom_ref()?;
                Ok((sbom, sbom_digest, sbom_ref))
            }
            Err(err) => Err(err.to_string()),
        },
        Err(err) => Err(format!("JSON parse error: {err}")),
    };

    let elapsed_ms = start.elapsed().as_millis();
    match outcome {
        Ok((sbom, sbom_digest, sbom_ref)) => {
            let out = SbomVerifyJson {
                verified: true,
                path: path.display().to_string(),
                serial_number: Some(sbom.serial_number),
                components_count: Some(sbom.components.len()),
                dependencies_count: Some(sbom.dependencies.len()),
                sbom_digest: Some(sbom_digest),
                sbom_ref: Some(sbom_ref),
                error: None,
                elapsed_ms,
            };
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                theme::print_banner(
                    "CYCLONEDX 1.6 SBOM VERIFICATION",
                    "Strict Schema, PURL, Hash Length & Dependency Referential Integrity Check",
                );
                theme::print_kv("Status", &theme::badge_pass("SBOM VERIFIED"));
                theme::print_kv("File", &theme::white_bold(&out.path));
                if let Some(ref d) = out.sbom_digest {
                    theme::print_kv("sbom_digest", &theme::steel_blue(d));
                }
                if let Some(ref r) = out.sbom_ref {
                    theme::print_kv("sbom_ref", &theme::emerald_bold(r));
                }
                theme::print_kv(
                    "Summary",
                    &theme::steel(&format!(
                        "{} components · {} dependency nodes · {} ms",
                        out.components_count.unwrap_or(0),
                        out.dependencies_count.unwrap_or(0),
                        out.elapsed_ms
                    )),
                );
            }
            Ok(0)
        }
        Err(msg) => {
            let out = SbomVerifyJson {
                verified: false,
                path: path.display().to_string(),
                serial_number: None,
                components_count: None,
                dependencies_count: None,
                sbom_digest: None,
                sbom_ref: None,
                error: Some(msg.clone()),
                elapsed_ms,
            };
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                theme::print_banner(
                    "CYCLONEDX 1.6 SBOM VERIFICATION",
                    "Strict Schema, PURL, Hash Length & Dependency Referential Integrity Check",
                );
                theme::print_kv("Status", &theme::badge_fail("SBOM INVALID"));
                theme::print_kv("File", &theme::white_bold(&out.path));
                theme::print_kv("Reason", &theme::crimson_bold(&msg));
            }
            Ok(1)
        }
    }
}

/// Builds and strictly validates a CycloneDX 1.6 SBOM directly from `repo_path`.
pub fn build_repo_cyclonedx_sbom(
    repo_path: &Path,
    product_name_override: Option<&str>,
    product_version_override: Option<&str>,
    timestamp_override: Option<&str>,
    deterministic: bool,
    include_dev: bool,
) -> Result<BuiltSbomInfo> {
    let pkggate =
        audit_repo_packages(repo_path, &PkgGateOptions::default()).with_context(|| {
            format!(
                "PkgGate dependency scan failed on `{}`",
                repo_path.display()
            )
        })?;

    let product_name = product_name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| derive_default_product_name(repo_path));
    let product_version = product_version_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());

    let timestamp = if let Some(ts) = timestamp_override {
        ts.to_string()
    } else if deterministic {
        resolve_deterministic_timestamp(repo_path)
    } else {
        Timestamp::now().to_string()
    };

    build_cyclonedx_from_dependencies(
        &product_name,
        &product_version,
        &timestamp,
        deterministic,
        include_dev,
        &pkggate.dependencies,
        &pkggate.pkggate_lock_digest,
    )
}

/// Builds and strictly validates a CycloneDX 1.6 SBOM from already-parsed [`ParsedDependency`] items.
///
/// Deduplicates `(ecosystem, name, version)` preferring lockfile entries (with cryptographic
/// hashes) over manifest range declarations when both exist.
pub fn build_cyclonedx_from_dependencies(
    product_name: &str,
    product_version: &str,
    timestamp: &str,
    deterministic: bool,
    include_dev: bool,
    dependencies: &[ParsedDependency],
    pkggate_lock_digest: &str,
) -> Result<BuiltSbomInfo> {
    // Identify `(ecosystem, name)` pairs that have pinned lockfile entries so manifest ranges
    // (Cargo.toml, package.json, pyproject.toml) do not duplicate lockfile-pinned entries.
    let mut lockfile_pinned: BTreeSet<(&'static str, &str)> = BTreeSet::new();
    for dep in dependencies {
        if !include_dev && dep.is_dev {
            continue;
        }
        if is_lockfile_source(&dep.source_file) {
            lockfile_pinned.insert((dep.ecosystem.purl_type(), dep.name.as_str()));
        }
    }

    // Deduplicate by `(purl_type, name, clean_version)`, merging hashes & keeping required scope.
    #[derive(Clone)]
    struct MergedDep {
        ecosystem: PackageEcosystem,
        name: String,
        version: String,
        is_dev: bool,
        hashes: BTreeMap<String, String>,
        source_files: BTreeSet<String>,
    }

    let mut merged: BTreeMap<(&'static str, String, String), MergedDep> = BTreeMap::new();
    for dep in dependencies {
        if !include_dev && dep.is_dev {
            continue;
        }
        let purl_type = dep.ecosystem.purl_type();
        if !is_lockfile_source(&dep.source_file)
            && lockfile_pinned.contains(&(purl_type, dep.name.as_str()))
        {
            continue;
        }
        let clean_ver = sanitize_purl_version(&dep.version);
        let key = (purl_type, dep.name.clone(), clean_ver.clone());
        let entry = merged.entry(key).or_insert_with(|| MergedDep {
            ecosystem: dep.ecosystem,
            name: dep.name.clone(),
            version: clean_ver,
            is_dev: dep.is_dev,
            hashes: BTreeMap::new(),
            source_files: BTreeSet::new(),
        });
        if !dep.is_dev {
            entry.is_dev = false;
        }
        entry.source_files.insert(dep.source_file.clone());
        if let Some(ref h) = dep.integrity_hash {
            if let Some((alg, hex_val)) = parse_integrity_hash(h) {
                entry.hashes.insert(alg.to_string(), hex_val);
            }
        }
    }

    let root_name_clean = sanitize_purl_segment(product_name);
    let root_ver_clean = sanitize_purl_version(product_version);
    let root_purl = format!("pkg:oci/{root_name_clean}@{root_ver_clean}");
    let root_bom_ref = format!("root:{root_purl}");

    let mut builder = if deterministic {
        CycloneDx16Builder::deterministic(product_name, product_version, timestamp)
    } else {
        CycloneDx16Builder::new(
            product_name,
            product_version,
            timestamp,
            Uuid::now_v7().to_string(),
        )
        .with_standard_schema()
    }
    .with_root_purl(root_purl)
    .with_root_bom_ref(root_bom_ref.clone())
    .add_property("pkggate:lock_digest", pkggate_lock_digest.to_string());

    let mut dep_refs = Vec::with_capacity(merged.len());
    let mut hashed_components = 0usize;

    for dep in merged.into_values() {
        let purl = build_component_purl(dep.ecosystem, &dep.name, &dep.version);
        let bom_ref = purl.clone();
        dep_refs.push(bom_ref.clone());

        let hashes: Vec<CycloneDxHash> = dep
            .hashes
            .into_iter()
            .map(|(alg, content)| CycloneDxHash { alg, content })
            .collect();
        if !hashes.is_empty() {
            hashed_components += 1;
        }

        let source_summary = dep.source_files.into_iter().collect::<Vec<_>>().join(",");

        builder = builder.add_component(CycloneDxComponent {
            component_type: "library".to_string(),
            bom_ref: Some(bom_ref),
            name: dep.name,
            version: dep.version,
            scope: Some(if dep.is_dev { "optional" } else { "required" }.to_string()),
            purl: Some(purl),
            hashes,
            properties: vec![CycloneDxProperty {
                name: "ironforge:source_file".to_string(),
                value: source_summary,
            }],
        });
    }

    builder = builder.add_dependency(CycloneDxDependency {
        component_ref: root_bom_ref,
        depends_on: dep_refs,
    });

    let sbom = if deterministic {
        builder.build_deterministic()
    } else {
        builder.build()
    };
    sbom.validate()
        .context("generated CycloneDX 1.6 SBOM failed strict schema validation")?;
    let sbom_digest = sbom.sbom_digest()?;
    let sbom_ref = format!("cyclonedx-1.6://{sbom_digest}");

    Ok(BuiltSbomInfo {
        sbom,
        sbom_digest,
        sbom_ref,
        hashed_components,
    })
}

/// Writes a [`CycloneDx16Sbom`] as pretty-printed JSON to `path`, refusing symlinks and
/// non-regular files.
pub fn write_sbom_file(path: &Path, sbom: &CycloneDx16Sbom) -> Result<()> {
    let body = serde_json::to_string_pretty(sbom)
        .context("failed to serialize CycloneDX 1.6 SBOM JSON")?;
    keys::write_regular_file_no_symlink(path, format!("{body}\n").as_bytes(), "SBOM file")
}

fn is_lockfile_source(path: &str) -> bool {
    let fname = path.rsplit(['/', '\\']).next().unwrap_or(path);
    matches!(
        fname,
        "Cargo.lock" | "package-lock.json" | "poetry.lock" | "yarn.lock" | "pnpm-lock.yaml"
    )
}

fn parse_integrity_hash(raw: &str) -> Option<(&'static str, String)> {
    let (alg, hex_part, expected_len) = if let Some(h) = raw.strip_prefix("sha512:") {
        ("SHA-512", h, 128)
    } else if let Some(h) = raw.strip_prefix("sha256:") {
        ("SHA-256", h, 64)
    } else if let Some(h) = raw.strip_prefix("blake3:") {
        ("BLAKE3", h, 64)
    } else {
        return None;
    };
    let lower = hex_part.to_ascii_lowercase();
    if is_valid_lowercase_hex(&lower, expected_len) {
        Some((alg, lower))
    } else {
        None
    }
}

fn sanitize_purl_version(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches(['^', '~', '=', '>', '<', ' '])
        .split([',', ' ', '\t'])
        .next()
        .unwrap_or("")
        .trim();
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace() && *c != '/' && *c != '@' && *c != '#')
        .collect();
    if cleaned.is_empty() || cleaned == "*" {
        "0.0.0".to_string()
    } else {
        cleaned
    }
}

fn sanitize_purl_segment(raw: &str) -> String {
    let mut segments: Vec<String> = Vec::new();
    for seg in raw.trim().split('/') {
        let mut encoded = String::with_capacity(seg.len());
        for ch in seg.chars() {
            if ch.is_control() || ch.is_whitespace() || ch == '?' || ch == '#' {
                continue;
            }
            match ch {
                '%' => encoded.push_str("%25"),
                '@' => encoded.push_str("%40"),
                other => encoded.push(other),
            }
        }
        if !encoded.is_empty() {
            segments.push(encoded);
        }
    }
    if segments.is_empty() {
        "ironforge-app".to_string()
    } else {
        segments.join("/")
    }
}

fn build_component_purl(eco: PackageEcosystem, name: &str, clean_ver: &str) -> String {
    let safe_name = sanitize_purl_segment(name);
    format!("pkg:{}/{}@{}", eco.purl_type(), safe_name, clean_ver)
}

fn derive_default_product_name(repo_path: &Path) -> String {
    let canon = fs::canonicalize(repo_path).unwrap_or_else(|_| repo_path.to_path_buf());
    canon
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != ".")
        .unwrap_or("ironforge-project")
        .to_string()
}

fn resolve_deterministic_timestamp(repo_path: &Path) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["show", "-s", "--format=%cI", "HEAD"])
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !s.is_empty() {
                if let Ok(ts) = s.parse::<Timestamp>() {
                    return ts.to_string();
                }
                return s;
            }
        }
    }
    DETERMINISTIC_FALLBACK_TIMESTAMP.to_string()
}
