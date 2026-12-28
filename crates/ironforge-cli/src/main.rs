//! # `ironforge` CLI
//!
//! Single static `#![forbid(unsafe_code)]` Rust enterprise CLI for **IRONFORGE -
//! Post-Human Software Factory Build & Merge Control Plane** (Zero-LLM TCB).
//!
//! ## Subcommands
//! - `ironforge init` - Generate `ironforge.toml` + SHA-pinned `.github/workflows/ironforge-gate.yml`
//! - `ironforge doctor` - Gate 1 Hermetic Cleanroom diagnostics (TR39, MCP, Clinejection, PkgGate)
//! - `ironforge lock` - Generate or verify canonical RFC 8785 JCS BLAKE3 `context.lock`
//! - `ironforge scan` - Gate 2 Brownfield polyglot `SBM/v1` + cumulative N-PR Datalog + `BULKHEAD` stitching
//! - `ironforge verify-patch` - Gate 3 Spec Authority + Magic-Literal Audit + Tier-1 Mutant-PoC + Vacuity + `proof.lock`
//! - `ironforge import-sarif` - Native bi-directional OASIS SARIF 2.1.0 ingestion (`SHEARWALL`/`METAMORPH`/`BORESIGHT`/Semgrep/CodeQL)
//! - `ironforge report` - Self-contained zero-JS Dark/Light HTML+SVG Build-Trust & SBM Report
//! - `ironforge mcp` - Native zero-dep stdio JSON-RPC 2.0 MCP server (`#![forbid(unsafe_code)]`)
//! - `ironforge bundle create|verify` - Signed `in-toto` DSSE v1.0 `BuildTrustBundle/v1` (`CAPLOCK` + `BULKHEAD` handoff)
//! - `ironforge seal init|sign|verify` - Ed25519 & real 2-of-3 RFC 9591 FROST `IntentSeal/v1` tooling
//! - `ironforge cra-report` - CycloneDX-1.6 SBOM + SPDX-3.0-AI AIBOM + EU CRA 2027 Annex I readiness report
//! - `ironforge sbom` - Deterministic CycloneDX 1.6 SBOM generator & schema/digest verifier
//! - `ironforge demo` - Self-contained end-to-end live showcase exercising all 3 gates + Plane B DSSE seal
//! - `ironforge verify` - Unified Gate 1 + Gate 2 repository verification (with `--diff-base`, `--import-sarif`, `--html-out`, `--format markdown`, `--sbom-out`)
//! - `ironforge bench` - Built-in deterministic multi-core performance benchmark suite

#![forbid(unsafe_code)]

mod cmd;
mod config;
mod html;
mod keys;
mod markdown;
mod sarif;
mod theme;

use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};

/// IRONFORGE - Post-Human Software Factory Build & Merge Control Plane (Zero-LLM TCB).
#[derive(Debug, Parser)]
#[command(
    name = "ironforge",
    version,
    about = "Post-Human Software Factory Build & Merge Control Plane (Zero-LLM TCB)",
    long_about = "IRONFORGE seals autonomous AI software pipelines across three deterministic compile-time gates (Hermetic Cleanroom, Cumulative N-PR Security-Boundary Ledger, and Externally-Anchored Proof-Gate) emitting signed BuildTrustBundle/v1 DSSE attestations and EU CRA 2027 dossiers."
)]
struct Cli {
    /// Emit machine-readable JSON output on stdout (suppresses ANSI formatting).
    #[arg(long, global = true)]
    json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Zero-friction setup: generate `ironforge.toml` + SHA-pinned `.github/workflows/ironforge-gate.yml`.
    Init(cmd::init::InitArgs),
    /// Gate 1: Audit TR39 Unicode rules traps, MCP rug pulls, Clinejection CI, and PkgGate hooks.
    Doctor(cmd::doctor::DoctorArgs),
    /// Gate 1: Generate or verify BLAKE3 Merkle `context.lock` over rules, MCPs, build files, and models.
    Lock(cmd::lock::LockArgs),
    /// Gate 2: Polyglot `SBM/v1` extraction, cumulative N-PR Datalog delta, BULKHEAD edges, clones & probes.
    Scan(cmd::scan::ScanArgs),
    /// Gate 3: Spec Authority (`NO_AI_AUTHORED_SPECS`), Magic-Literal Audit, Tier-1 Mutant-PoC & `proof.lock`.
    VerifyPatch(cmd::verify_patch::VerifyPatchArgs),
    /// Bi-directional OASIS SARIF 2.1.0 ingestion (`SHEARWALL`/`METAMORPH`/`BORESIGHT`/Semgrep/CodeQL).
    ImportSarif(cmd::import_sarif::ImportSarifArgs),
    /// Emit a self-contained zero-JS Dark/Light HTML+SVG Build-Trust & SBM Report (`--html`).
    Report(cmd::report::ReportArgs),
    /// Start the native zero-dep stdio JSON-RPC 2.0 MCP server (`#![forbid(unsafe_code)]`).
    Mcp(cmd::mcp::McpArgs),
    /// Plane B: Create and strictly verify signed `in-toto` DSSE v1.0 `BuildTrustBundle/v1` envelopes.
    Bundle(cmd::bundle::BundleArgs),
    /// Protocol #1: Generate Ed25519 / RFC 9591 FROST keysets, sign, and verify `IntentSeal/v1` envelopes.
    Seal(cmd::seal::SealArgs),
    /// EU CRA 2027: Emit CycloneDX-1.6 SBOM + SPDX-3.0-AI AIBOM + Annex I compliance readiness report.
    CraReport(cmd::cra_report::CraReportArgs),
    /// EU CRA 2027: Generate or verify a deterministic CycloneDX 1.6 SBOM across Cargo/npm/PyPI/Go.
    Sbom(cmd::sbom::SbomArgs),
    /// Run a self-contained live showcase exercising all 3 IRONFORGE gates & Plane B DSSE.
    Demo,
    /// Run unified Gate 1 (Cleanroom) + Gate 2 (Security-Boundary Ledger) verification on a repository.
    Verify(cmd::verify::VerifyArgs),
    /// Run deterministic multi-core hot-path benchmarks (repo, Datalog, clones, TR39, PkgGate, Mutant-PoC).
    Bench(cmd::bench::BenchArgs),
}

fn dispatch(cli: &Cli) -> Result<i32> {
    match &cli.command {
        Commands::Init(args) => cmd::init::run(args, cli.json),
        Commands::Doctor(args) => cmd::doctor::run(args, cli.json),
        Commands::Lock(args) => cmd::lock::run(args, cli.json),
        Commands::Scan(args) => cmd::scan::run(args, cli.json),
        Commands::VerifyPatch(args) => cmd::verify_patch::run(args, cli.json),
        Commands::ImportSarif(args) => cmd::import_sarif::run(args, cli.json),
        Commands::Report(args) => cmd::report::run(args, cli.json),
        Commands::Mcp(args) => cmd::mcp::run(args),
        Commands::Bundle(args) => cmd::bundle::run(args, cli.json),
        Commands::Seal(args) => cmd::seal::run(args, cli.json),
        Commands::CraReport(args) => cmd::cra_report::run(args, cli.json),
        Commands::Sbom(args) => cmd::sbom::run(args, cli.json),
        Commands::Demo => cmd::demo::run(cli.json),
        Commands::Verify(args) => cmd::verify::run(args, cli.json),
        Commands::Bench(args) => cmd::bench::run(args, cli.json),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(&cli) {
        Ok(code) => ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1)),
        Err(err) => {
            if cli.json {
                let err_json = serde_json::json!({
                    "error": format!("{err:#}"),
                });
                println!("{err_json}");
            } else {
                eprintln!("{} {err:#}", theme::badge_fail("ERROR"));
            }
            ExitCode::FAILURE
        }
    }
}
