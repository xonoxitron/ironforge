//! Tier-1 Deterministic Property-Mutation Differential Oracle & Spec-Mutant Vacuity Killer.
//!
//! Deterministically applies structured RFC 3986, RFC 3629, RFC 4291, RFC 7515, Unicode NFKC/NFD,
//! numeric-boundary, and parser-normalization transforms to a caller-provided seed regression test
//! case (60–200 unique variants via seeded `ChaCha20Rng`), evaluates them against both a pre-fix
//! baseline and a patched validator through a pluggable [`PatchTarget`] oracle (in-process Rust
//! closures or timeout-bounded subprocess runners), checks benign functional regression inputs for
//! `0.0` divergence, and runs [`verify_spec_non_vacuous`] to prove the oracle fails on broken
//! logic (rejecting always-pass vacuous specs).

mod encoding;
mod transforms;

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use ironforge_protocol::{blake3_digest, canonicalize_jcs};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::error::ProofLockError;

/// Minimum standard mutation count for Tier-1 differential verification.
pub const MIN_STANDARD_MUTATIONS: usize = 60;

/// Maximum standard mutation count for Tier-1 differential verification.
pub const MAX_STANDARD_MUTATIONS: usize = 200;

/// Hard upper safety ceiling when `enforce_standard_bounds == false` (prevents OOM/capacity panic).
pub const MAX_UNBOUNDED_MUTATIONS: usize = 10_000;

/// Default deterministic Tier-1 mutation count.
pub const DEFAULT_MUTATION_COUNT: usize = 120;

/// Default deterministic ChaCha20 PRNG seed.
pub const DEFAULT_PRNG_SEED: u64 = 0x1F02_6E00_2027_0001;

/// Default subprocess pipe capture ceiling (64 KiB per stream) preventing unbounded memory growth.
const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 65_536;

/// Inputs up to 4 KiB fit comfortably inside the OS pipe buffer (Linux 64 KiB / macOS 16 KiB)
/// so they are written inline to `stdin` and closed before waiting, avoiding an extra OS thread
/// per mutant while keeping the async writer thread for larger inputs (`> 4096` bytes).
const INLINE_STDIN_THRESHOLD_BYTES: usize = 4096;

/// Upper thread bound for the parallel oracle `rayon::ThreadPool` so subprocess mutant runs
/// never fork-bomb CI containers.
const MAX_ORACLE_PARALLELISM: usize = 16;

fn oracle_thread_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, MAX_ORACLE_PARALLELISM);
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .thread_name(|idx| format!("ironforge-oracle-{idx}"))
            .build()
            .ok()
    })
    .as_ref()
}

/// Progressive adaptive poll sleep schedule:
/// `50 µs` × 4 -> `200 µs` × 5 -> `1 ms` × 10 -> `5 ms` thereafter.
#[inline]
fn adaptive_poll_sleep(poll_iter: u32) -> Duration {
    match poll_iter {
        0..=3 => Duration::from_micros(50),
        4..=8 => Duration::from_micros(200),
        9..=18 => Duration::from_millis(1),
        _ => Duration::from_millis(5),
    }
}

/// Defensive software-verification property class guiding which deterministic canonicalization,
/// encoding, parser-differential, and numeric-boundary transforms are applied to a seed test case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PropertyClass {
    /// Filesystem / URI path-confinement normalization (percent-encoding, NFKC, separators, dot-segments).
    PathConfinement,
    /// Parameterized query / lexical boundary normalization (case, whitespace, comment delimiters, quotes).
    QueryParameterization,
    /// Command argument / argv boundary isolation (whitespace, quoting, separators, encoding).
    CommandArgumentIsolation,
    /// URL & IP host allowlist canonicalization (decimal/octal/hex IPv4, IPv6-mapped, host casing, ports).
    UrlHostAllowlist,
    /// Authentication header & token structure policy (JWT/JWS JSON header casing/whitespace, header prefixes).
    AuthHeaderPolicy,
    /// HTML/markup output encoding canonicalization (decimal/hex entities, quotes, tag casing, NFKC).
    HtmlOutputEncoding,
    /// Structured schema deserialization canonicalization (JSON Unicode escapes, BOM, whitespace, nesting).
    SchemaDeserialization,
    /// Signed/unsigned integer boundary, overflow, radix, sign, and numeric-coercion values.
    IntegerBoundary,
    /// Protocol-agnostic encoding, Unicode NFKC/NFD, case, whitespace, and length/NUL boundary transforms.
    Custom {
        /// Human-readable custom property class label.
        label: String,
    },
}

/// Deterministic transform category applied to produce a [`MutantCase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationStrategy {
    /// Exact original seed test input (always emitted as variant #0).
    SeedOriginal,
    /// Single-layer RFC 3986 percent-encoding.
    UrlPercentEncode,
    /// Double-layer or triple-layer percent-encoding (`%25xx`).
    UrlDoubleEncode,
    /// Invalid overlong UTF-8 percent-encoded byte sequences (RFC 3629 rejection tests).
    Utf8OverlongSequence,
    /// Unicode NFKC compatibility / fullwidth / NFD character forms.
    UnicodeNfkcForm,
    /// Path separator swaps, repeated slashes, or normalized dot-segment nesting.
    PathSeparatorNormalization,
    /// NUL-byte, terminator, control character, or length-boundary perturbation.
    NullByteOrLengthBoundary,
    /// Case randomization or case-inversion equivalence.
    CaseVariation,
    /// Alternate whitespace, BOM, or inline comment delimiter substitution.
    WhitespaceAndDelimiter,
    /// Alternate lexical quoting, grouping, or delimiter equivalence.
    LexicalEquivalence,
    /// Alternate IPv4 numeric representation (decimal, octal, hex, zero-omitted).
    IpCanonicalRepresentation,
    /// IPv6-mapped IPv4 or expanded IPv6 literal form.
    Ipv6MappedRepresentation,
    /// URL host casing, scheme/port, trailing FQDN dot, or authority syntax differential.
    UrlHostAndAuthority,
    /// JSON Unicode escape, JWT header whitespace/casing, or HTTP header prefix variation.
    JsonOrHeaderVariation,
    /// Markup decimal/hex numeric entity encoding variation.
    MarkupEntityEncoding,
    /// Numeric boundary, sign, radix, float, or overflow string value.
    IntegerBoundaryValue,
    /// PRNG-composed multi-layer combination of class-specific transforms.
    CombinedPrngVariant,
}

/// A single deterministically generated property-verification test variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutantCase {
    /// Zero-based deterministic sequence index.
    pub index: usize,
    /// Primary transform strategy that produced this variant.
    pub strategy: MutationStrategy,
    /// Transformed test input string.
    pub payload: String,
    /// `"blake3:<64-hex>"` digest of `payload`.
    pub digest: String,
}

/// Configuration for [`MutantGenerator`] and [`MutantOracle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutantOracleConfig {
    /// Deterministic 64-bit seed for `ChaCha20Rng`.
    pub prng_seed: u64,
    /// Number of unique test variants to generate (standard Tier-1 range: `60..=200`).
    pub mutation_count: usize,
    /// When `true` (default), enforces `60..=200` mutation count bounds.
    pub enforce_standard_bounds: bool,
    /// When `true` (default), verifies that `seed_input` actually reproduces on `unpatched_baseline`.
    pub require_baseline_repro: bool,
}

impl Default for MutantOracleConfig {
    fn default() -> Self {
        Self {
            prng_seed: DEFAULT_PRNG_SEED,
            mutation_count: DEFAULT_MUTATION_COUNT,
            enforce_standard_bounds: true,
            require_baseline_repro: true,
        }
    }
}

impl MutantOracleConfig {
    /// Validates configuration bounds cleanly without panicking.
    pub fn validate(&self) -> Result<(), ProofLockError> {
        if self.mutation_count == 0 {
            return Err(ProofLockError::InvalidMutationConfig {
                reason: "mutation_count must be >= 1",
            });
        }
        if self.enforce_standard_bounds
            && !(MIN_STANDARD_MUTATIONS..=MAX_STANDARD_MUTATIONS).contains(&self.mutation_count)
        {
            return Err(ProofLockError::InvalidMutationConfig {
                reason: "standard Tier-1 mutation_count must be within 60..=200",
            });
        }
        if self.mutation_count > MAX_UNBOUNDED_MUTATIONS {
            return Err(ProofLockError::InvalidMutationConfig {
                reason: "mutation_count exceeds safety ceiling of 10000",
            });
        }
        Ok(())
    }
}

/// Deterministic Tier-1 test-variant generator backed by seeded `ChaCha20Rng`.
#[derive(Debug, Clone)]
pub struct MutantGenerator {
    config: MutantOracleConfig,
}

impl MutantGenerator {
    /// Creates a new [`MutantGenerator`] with the supplied configuration.
    pub fn new(config: MutantOracleConfig) -> Result<Self, ProofLockError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Deterministically generates `config.mutation_count` unique test variants for `seed_input`
    /// and `property_class`. Identical inputs always yield bit-for-bit identical output.
    pub fn generate(
        &self,
        property_class: &PropertyClass,
        seed_input: &str,
    ) -> Result<Vec<MutantCase>, ProofLockError> {
        if seed_input.is_empty() {
            return Err(ProofLockError::InvalidMutationConfig {
                reason: "seed_input must not be empty",
            });
        }
        Ok(transforms::generate_mutants(
            property_class,
            seed_input,
            self.config.prng_seed,
            self.config.mutation_count,
        ))
    }
}

/// Outcome returned by evaluating a single test input against a [`PatchTarget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetOutcome {
    /// Target safely rejected/blocked the input (e.g., validation error, HTTP 400/403).
    Rejected {
        /// Short diagnostic detail.
        detail: String,
    },
    /// Target accepted/processed the input.
    Accepted {
        /// Short diagnostic detail.
        detail: String,
    },
    /// Target crashed, timed out, or encountered an unexpected fault (treated as non-rejected).
    Fault {
        /// Fault diagnostic detail.
        detail: String,
    },
}

impl TargetOutcome {
    /// Convenience constructor for [`Self::Rejected`].
    #[must_use]
    pub fn rejected(detail: impl Into<String>) -> Self {
        Self::Rejected {
            detail: detail.into(),
        }
    }

    /// Convenience constructor for [`Self::Accepted`].
    #[must_use]
    pub fn accepted(detail: impl Into<String>) -> Self {
        Self::Accepted {
            detail: detail.into(),
        }
    }

    /// Convenience constructor for [`Self::Fault`].
    #[must_use]
    pub fn fault(detail: impl Into<String>) -> Self {
        Self::Fault {
            detail: detail.into(),
        }
    }

    /// Returns `true` iff the target cleanly rejected the input.
    #[must_use]
    pub fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected { .. })
    }

    /// Returns `true` iff the target cleanly accepted the input.
    #[must_use]
    pub fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted { .. })
    }
}

/// Pluggable deterministic patch verification target (in-process Rust validator or subprocess).
pub trait PatchTarget {
    /// Evaluates `input` deterministically and returns whether it was rejected, accepted, or faulted.
    fn evaluate(&self, input: &str) -> Result<TargetOutcome, ProofLockError>;
}

/// Thread-safe [`PatchTarget`] marker trait enabling bounded parallel evaluation in
/// [`MutantOracle::verify_patch_parallel`] and [`MutantOracle::verify_spec_non_vacuous_parallel`].
///
/// Automatically implemented for every [`PatchTarget`] that is [`Sync`], including
/// [`SubprocessPatchTarget`] and [`FnPatchTarget<F>`] whenever `F: Sync`.
pub trait SyncPatchTarget: PatchTarget + Sync {}

impl<T: PatchTarget + Sync> SyncPatchTarget for T {}

/// In-process Rust closure implementation of [`PatchTarget`].
pub struct FnPatchTarget<F>
where
    F: Fn(&str) -> TargetOutcome,
{
    func: F,
}

impl<F> FnPatchTarget<F>
where
    F: Fn(&str) -> TargetOutcome,
{
    /// Wraps a pure Rust validator closure as a [`PatchTarget`].
    #[must_use]
    pub fn new(func: F) -> Self {
        Self { func }
    }
}

impl<F> PatchTarget for FnPatchTarget<F>
where
    F: Fn(&str) -> TargetOutcome,
{
    fn evaluate(&self, input: &str) -> Result<TargetOutcome, ProofLockError> {
        Ok((self.func)(input))
    }
}

/// Subprocess test-harness implementation of [`PatchTarget`] with strict wall-clock timeout.
///
/// Passes each test input over `stdin` and maps exit status deterministically:
/// - Exit code `0` => [`TargetOutcome::Accepted`]
/// - Any code in `rejected_exit_codes` (default `[1, 2, 42]`) => [`TargetOutcome::Rejected`]
/// - Any other exit status, signal termination, or timeout => [`TargetOutcome::Fault`]
#[derive(Debug, Clone)]
pub struct SubprocessPatchTarget {
    program: String,
    args: Vec<String>,
    timeout: Duration,
    rejected_exit_codes: Vec<i32>,
}

impl SubprocessPatchTarget {
    /// Creates a new [`SubprocessPatchTarget`] with a strict execution timeout.
    #[must_use]
    pub fn new(program: impl Into<String>, args: Vec<String>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            args,
            timeout,
            rejected_exit_codes: vec![1, 2, 42],
        }
    }

    /// Overrides the list of non-zero exit codes interpreted as clean [`TargetOutcome::Rejected`].
    #[must_use]
    pub fn with_rejected_exit_codes(mut self, codes: Vec<i32>) -> Self {
        self.rejected_exit_codes = codes;
        self
    }
}

fn drain_pipe_bounded<R: std::io::Read>(mut reader: R, cap: usize) -> String {
    let mut captured = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = cap.saturating_sub(captured.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    if let Some(slice) = chunk.get(..take) {
                        captured.extend_from_slice(slice);
                    }
                }
            }
        }
    }
    String::from_utf8_lossy(&captured).trim().to_string()
}

impl PatchTarget for SubprocessPatchTarget {
    fn evaluate(&self, input: &str) -> Result<TargetOutcome, ProofLockError> {
        if self.program.trim().is_empty() {
            return Err(ProofLockError::SubprocessError {
                detail: "subprocess program must not be empty".to_string(),
            });
        }

        let mut child = Command::new(&self.program)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| ProofLockError::SubprocessError {
                detail: format!("failed to spawn `{}`: {e}", self.program),
            })?;

        let start = Instant::now();

        // Drain stdout and stderr concurrently with bounded capture (discarding excess bytes
        // without closing the pipe early, preventing both pipe deadlock and spurious SIGPIPE).
        let stdout_handle = child
            .stdout
            .take()
            .map(|out| thread::spawn(move || drain_pipe_bounded(out, MAX_SUBPROCESS_OUTPUT_BYTES)));
        let stderr_handle = child
            .stderr
            .take()
            .map(|err| thread::spawn(move || drain_pipe_bounded(err, MAX_SUBPROCESS_OUTPUT_BYTES)));

        // Fast path for small inputs (<= 4096 bytes, well below OS pipe buffer capacity):
        // write directly to stdin and drop to signal EOF without spawning an extra OS thread.
        // For inputs > 4096 bytes, write asynchronously on a dedicated thread so a hung child
        // that never reads stdin cannot deadlock the wall-clock timeout even above 64 KiB.
        let stdin_handle = if input.len() <= INLINE_STDIN_THRESHOLD_BYTES {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(input.as_bytes());
                let _ = stdin.flush();
                // Drop stdin immediately so child receives EOF.
            }
            None
        } else {
            let input_bytes = input.as_bytes().to_vec();
            child.stdin.take().map(|mut stdin| {
                thread::spawn(move || {
                    let _ = stdin.write_all(&input_bytes);
                    let _ = stdin.flush();
                    // Drop stdin immediately so child receives EOF.
                })
            })
        };

        let mut poll_iter = 0u32;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    let elapsed = start.elapsed();
                    if elapsed >= self.timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    let remaining = self.timeout.saturating_sub(elapsed);
                    let sleep_dur = adaptive_poll_sleep(poll_iter).min(remaining);
                    poll_iter = poll_iter.saturating_add(1);
                    if !sleep_dur.is_zero() {
                        thread::sleep(sleep_dur);
                    }
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ProofLockError::SubprocessError {
                        detail: format!("try_wait failed on `{}`: {e}", self.program),
                    });
                }
            }
        };

        let Some(status) = exit_status else {
            // Return immediately on timeout without blocking on reader threads in case a killed
            // shell left grandchild processes holding inherited stdout/stderr file descriptors.
            return Ok(TargetOutcome::Fault {
                detail: format!("subprocess timed out after {} ms", self.timeout.as_millis()),
            });
        };

        if let Some(h) = stdin_handle {
            let _ = h.join();
        }
        let stdout_text = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr_text = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        let detail = if !stderr_text.is_empty() {
            stderr_text
        } else if !stdout_text.is_empty() {
            stdout_text
        } else {
            String::from("no output")
        };

        match status.code() {
            Some(0) => Ok(TargetOutcome::Accepted { detail }),
            Some(code) if self.rejected_exit_codes.contains(&code) => Ok(TargetOutcome::Rejected {
                detail: format!("exit={code}: {detail}"),
            }),
            Some(code) => Ok(TargetOutcome::Fault {
                detail: format!("unexpected exit={code}: {detail}"),
            }),
            None => Ok(TargetOutcome::Fault {
                detail: format!("terminated by signal: {detail}"),
            }),
        }
    }
}

/// Witness capturing a specific test variant that bypassed the candidate validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassWitness {
    /// Index of the variant in the generated suite.
    pub mutant_index: usize,
    /// Transform strategy that bypassed the validator.
    pub strategy: MutationStrategy,
    /// Exact input string that bypassed the validator.
    pub payload: String,
    /// Observed non-rejected outcome from the candidate validator.
    pub outcome: TargetOutcome,
}

/// Witness capturing a benign functional regression input broken by the candidate validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenignFailure {
    /// Benign regression input string.
    pub input: String,
    /// Outcome observed on the pre-fix baseline.
    pub baseline_outcome: TargetOutcome,
    /// Outcome observed on the patched candidate.
    pub patched_outcome: TargetOutcome,
}

/// Complete differential verification report emitted by [`MutantOracle::verify_patch`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutantOracleReport {
    /// Target identifier under verification.
    pub target_id: String,
    /// Defensive property class verified.
    pub property_class: PropertyClass,
    /// Deterministic PRNG seed used.
    pub prng_seed: u64,
    /// Whether the seed test case reproduced on the pre-fix baseline (`!Rejected`).
    pub seed_reproduced_on_baseline: bool,
    /// Total number of unique test variants executed against the patched validator.
    pub total_mutants_run: usize,
    /// All variants that bypassed (were accepted or faulted on) the patched validator.
    pub bypass_witnesses: Vec<BypassWitness>,
    /// Total benign functional regression inputs evaluated.
    pub benign_total: usize,
    /// Benign inputs that failed or diverged on the patched validator.
    pub benign_failures: Vec<BenignFailure>,
    /// Fraction of benign inputs that diverged from baseline (must be `0.0`).
    pub benign_differential_divergence: f64,
    /// `true` iff baseline reproduced (when required), 0 variants bypassed, and 0 benign diverged.
    pub passed: bool,
    /// `"blake3:<64-hex>"` canonical receipt digest over the oracle result.
    pub oracle_receipt_digest: String,
}

/// Tier-1 deterministic Property-Mutation Differential Oracle.
#[derive(Debug, Clone)]
pub struct MutantOracle {
    generator: MutantGenerator,
    config: MutantOracleConfig,
}

impl MutantOracle {
    /// Constructs a [`MutantOracle`] from a validated [`MutantOracleConfig`].
    pub fn new(config: MutantOracleConfig) -> Result<Self, ProofLockError> {
        let generator = MutantGenerator::new(config.clone())?;
        Ok(Self { generator, config })
    }

    /// Runs the full 3-phase differential oracle:
    /// 1. Verifies `seed_input` reproduces on `unpatched_baseline`
    /// 2. Evaluates 60–200 deterministic variants against `patched_candidate` (requires 0 bypasses)
    /// 3. Evaluates all `benign_inputs` against both baseline and candidate (requires 0.0 divergence)
    pub fn verify_patch(
        &self,
        target_id: &str,
        property_class: PropertyClass,
        seed_input: &str,
        benign_inputs: &[&str],
        unpatched_baseline: &dyn PatchTarget,
        patched_candidate: &dyn PatchTarget,
    ) -> Result<MutantOracleReport, ProofLockError> {
        if target_id.trim().is_empty() {
            return Err(ProofLockError::InvalidMutationConfig {
                reason: "target_id must not be empty",
            });
        }
        if seed_input.is_empty() {
            return Err(ProofLockError::InvalidMutationConfig {
                reason: "seed_input must not be empty",
            });
        }

        // Phase 1: Confirm seed regression test reproduces on pre-fix baseline (must NOT be rejected).
        let baseline_seed_outcome = unpatched_baseline.evaluate(seed_input)?;
        let seed_reproduced_on_baseline = !baseline_seed_outcome.is_rejected();
        if self.config.require_baseline_repro && !seed_reproduced_on_baseline {
            return Err(ProofLockError::BaselinePocNotReproduced {
                target_id: target_id.to_string(),
            });
        }

        // Phase 2: Generate and evaluate all deterministic test variants on patched candidate.
        let mutants = self.generator.generate(&property_class, seed_input)?;
        let mut bypass_witnesses = Vec::new();
        for mutant in &mutants {
            let outcome = patched_candidate.evaluate(&mutant.payload)?;
            if !outcome.is_rejected() {
                bypass_witnesses.push(BypassWitness {
                    mutant_index: mutant.index,
                    strategy: mutant.strategy,
                    payload: mutant.payload.clone(),
                    outcome,
                });
            }
        }

        // Phase 3: Evaluate benign functional regression inputs differentially.
        let benign_failures =
            evaluate_benign_sequential(benign_inputs, unpatched_baseline, patched_candidate)?;

        self.finalize_oracle_report(
            target_id,
            property_class,
            seed_reproduced_on_baseline,
            mutants.len(),
            bypass_witnesses,
            benign_inputs.len(),
            benign_failures,
        )
    }

    /// Runs the full 3-phase differential oracle concurrently across a bounded `rayon::ThreadPool`
    /// (`min(available_parallelism, 16)` threads) for thread-safe targets.
    ///
    /// Sorts `bypass_witnesses` deterministically by `mutant_index` and preserves exact
    /// `benign_inputs` order in `benign_failures` so the resulting [`MutantOracleReport`] and its
    /// `oracle_receipt_digest` are **100% bit-for-bit identical** to sequential [`Self::verify_patch`].
    pub fn verify_patch_parallel<B, C>(
        &self,
        target_id: &str,
        property_class: PropertyClass,
        seed_input: &str,
        benign_inputs: &[&str],
        unpatched_baseline: &B,
        patched_candidate: &C,
    ) -> Result<MutantOracleReport, ProofLockError>
    where
        B: PatchTarget + Sync + ?Sized,
        C: PatchTarget + Sync + ?Sized,
    {
        if target_id.trim().is_empty() {
            return Err(ProofLockError::InvalidMutationConfig {
                reason: "target_id must not be empty",
            });
        }
        if seed_input.is_empty() {
            return Err(ProofLockError::InvalidMutationConfig {
                reason: "seed_input must not be empty",
            });
        }

        // Phase 1: Confirm seed regression test reproduces on pre-fix baseline (must NOT be rejected).
        let baseline_seed_outcome = unpatched_baseline.evaluate(seed_input)?;
        let seed_reproduced_on_baseline = !baseline_seed_outcome.is_rejected();
        if self.config.require_baseline_repro && !seed_reproduced_on_baseline {
            return Err(ProofLockError::BaselinePocNotReproduced {
                target_id: target_id.to_string(),
            });
        }

        // Phase 2: Generate and evaluate all deterministic test variants concurrently across the
        // bounded worker pool, then sort witnesses by `mutant_index` for exact determinism.
        let mutants = self.generator.generate(&property_class, seed_input)?;
        let mut bypass_witnesses = if let Some(pool) = oracle_thread_pool() {
            let results: Result<Vec<Option<BypassWitness>>, ProofLockError> = pool.install(|| {
                mutants
                    .par_iter()
                    .map(|mutant| {
                        let outcome = patched_candidate.evaluate(&mutant.payload)?;
                        if !outcome.is_rejected() {
                            Ok(Some(BypassWitness {
                                mutant_index: mutant.index,
                                strategy: mutant.strategy,
                                payload: mutant.payload.clone(),
                                outcome,
                            }))
                        } else {
                            Ok(None)
                        }
                    })
                    .collect()
            });
            results?.into_iter().flatten().collect()
        } else {
            let mut witnesses = Vec::new();
            for mutant in &mutants {
                let outcome = patched_candidate.evaluate(&mutant.payload)?;
                if !outcome.is_rejected() {
                    witnesses.push(BypassWitness {
                        mutant_index: mutant.index,
                        strategy: mutant.strategy,
                        payload: mutant.payload.clone(),
                        outcome,
                    });
                }
            }
            witnesses
        };
        bypass_witnesses.sort_by_key(|w| w.mutant_index);

        // Phase 3: Evaluate benign functional regression inputs differentially, preserving input order.
        let benign_failures = if benign_inputs.len() > 1 {
            if let Some(pool) = oracle_thread_pool() {
                let results: Result<Vec<Option<(usize, BenignFailure)>>, ProofLockError> = pool
                    .install(|| {
                        benign_inputs
                            .par_iter()
                            .enumerate()
                            .map(|(idx, benign)| {
                                let baseline_outcome = unpatched_baseline.evaluate(benign)?;
                                let patched_outcome = patched_candidate.evaluate(benign)?;
                                let diverged = !patched_outcome.is_accepted()
                                    || (baseline_outcome.is_accepted()
                                        != patched_outcome.is_accepted());
                                if diverged {
                                    Ok(Some((
                                        idx,
                                        BenignFailure {
                                            input: (*benign).to_string(),
                                            baseline_outcome,
                                            patched_outcome,
                                        },
                                    )))
                                } else {
                                    Ok(None)
                                }
                            })
                            .collect()
                    });
                let mut indexed: Vec<(usize, BenignFailure)> =
                    results?.into_iter().flatten().collect();
                indexed.sort_by_key(|(idx, _)| *idx);
                indexed.into_iter().map(|(_, failure)| failure).collect()
            } else {
                evaluate_benign_sequential(benign_inputs, unpatched_baseline, patched_candidate)?
            }
        } else {
            evaluate_benign_sequential(benign_inputs, unpatched_baseline, patched_candidate)?
        };

        self.finalize_oracle_report(
            target_id,
            property_class,
            seed_reproduced_on_baseline,
            mutants.len(),
            bypass_witnesses,
            benign_inputs.len(),
            benign_failures,
        )
    }

    /// Parallel Spec-Mutant Vacuity Killer evaluating `clean_target` and all 8 standard
    /// intentional broken-validator fault mutants concurrently across the bounded oracle pool.
    ///
    /// Returns a [`VacuityReport`] with `survived_mutants` strictly ordered by original
    /// [`standard_fault_mutants`] index, matching [`verify_mutant_oracle_non_vacuous`] identically.
    #[must_use]
    pub fn verify_spec_non_vacuous_parallel<B, C>(
        &self,
        target_id: &str,
        property_class: &PropertyClass,
        seed_input: &str,
        benign_inputs: &[&str],
        unpatched_baseline: &B,
        clean_target: &C,
    ) -> VacuityReport
    where
        B: PatchTarget + Sync + ?Sized,
        C: PatchTarget + Sync + ?Sized,
    {
        let fault_mutants = standard_sync_fault_mutants(seed_input, property_class);
        let total_mutants = fault_mutants.len();

        let clean_target_passed = self
            .verify_patch_parallel(
                target_id,
                property_class.clone(),
                seed_input,
                benign_inputs,
                unpatched_baseline,
                clean_target,
            )
            .map(|r| r.passed)
            .unwrap_or(false);

        // Pre-validate shared preconditions and generate mutants once for all 8 fault mutants.
        let shared_inputs = self.prepare_vacuity_inputs(
            target_id,
            property_class,
            seed_input,
            benign_inputs,
            unpatched_baseline,
        );

        let survived_mutants: Vec<String> = match shared_inputs {
            None => Vec::new(),
            Some((mutants, baseline_benign_accepted)) => {
                let eval_fault = |(idx, (name, _desc, candidate)): (
                    usize,
                    &(String, String, Box<dyn SyncPatchTarget>),
                )| {
                    let all_mutants_rejected = mutants.iter().all(|m| {
                        candidate
                            .evaluate(&m.payload)
                            .is_ok_and(|outcome| outcome.is_rejected())
                    });
                    let all_benign_match = all_mutants_rejected
                        && benign_inputs.iter().zip(&baseline_benign_accepted).all(
                            |(benign, baseline_accepted)| {
                                candidate.evaluate(benign).is_ok_and(|patched| {
                                    patched.is_accepted() && *baseline_accepted
                                })
                            },
                        );
                    if all_benign_match {
                        Some((idx, name.clone()))
                    } else {
                        None
                    }
                };

                let mut survived_indexed: Vec<(usize, String)> =
                    if let Some(pool) = oracle_thread_pool() {
                        pool.install(|| {
                            fault_mutants
                                .par_iter()
                                .enumerate()
                                .filter_map(eval_fault)
                                .collect()
                        })
                    } else {
                        fault_mutants
                            .iter()
                            .enumerate()
                            .filter_map(eval_fault)
                            .collect()
                    };
                survived_indexed.sort_by_key(|(idx, _)| *idx);
                survived_indexed.into_iter().map(|(_, name)| name).collect()
            }
        };

        let killed_count = total_mutants.saturating_sub(survived_mutants.len());
        let kill_ratio_pct = if total_mutants == 0 {
            0.0
        } else {
            ((killed_count as f64) * 100.0) / (total_mutants as f64)
        };
        let vacuity_kill_ratio = format!("{killed_count}/{total_mutants} ({kill_ratio_pct:.1}%)");
        let passed = clean_target_passed && total_mutants > 0 && killed_count == total_mutants;

        VacuityReport {
            clean_target_passed,
            killed_count,
            total_mutants,
            kill_ratio_pct,
            vacuity_kill_ratio,
            survived_mutants,
            passed,
        }
    }

    fn prepare_vacuity_inputs<B: PatchTarget + Sync + ?Sized>(
        &self,
        target_id: &str,
        property_class: &PropertyClass,
        seed_input: &str,
        benign_inputs: &[&str],
        unpatched_baseline: &B,
    ) -> Option<(Vec<MutantCase>, Vec<bool>)> {
        if target_id.trim().is_empty() || seed_input.is_empty() {
            return None;
        }
        let baseline_seed_outcome = unpatched_baseline.evaluate(seed_input).ok()?;
        let seed_reproduced = !baseline_seed_outcome.is_rejected();
        if self.config.require_baseline_repro && !seed_reproduced {
            return None;
        }
        let mutants = self.generator.generate(property_class, seed_input).ok()?;
        let mut baseline_benign_accepted = Vec::with_capacity(benign_inputs.len());
        for benign in benign_inputs {
            let outcome = unpatched_baseline.evaluate(benign).ok()?;
            baseline_benign_accepted.push(outcome.is_accepted());
        }
        Some((mutants, baseline_benign_accepted))
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_oracle_report(
        &self,
        target_id: &str,
        property_class: PropertyClass,
        seed_reproduced_on_baseline: bool,
        total_mutants_run: usize,
        bypass_witnesses: Vec<BypassWitness>,
        benign_total: usize,
        benign_failures: Vec<BenignFailure>,
    ) -> Result<MutantOracleReport, ProofLockError> {
        let benign_differential_divergence = if benign_total == 0 {
            0.0
        } else {
            (benign_failures.len() as f64) / (benign_total as f64)
        };

        let passed = (!self.config.require_baseline_repro || seed_reproduced_on_baseline)
            && bypass_witnesses.is_empty()
            && benign_failures.is_empty()
            && benign_differential_divergence == 0.0;

        let mut report = MutantOracleReport {
            target_id: target_id.to_string(),
            property_class,
            prng_seed: self.config.prng_seed,
            seed_reproduced_on_baseline,
            total_mutants_run,
            bypass_witnesses,
            benign_total,
            benign_failures,
            benign_differential_divergence,
            passed,
            oracle_receipt_digest: String::new(),
        };

        let receipt_jcs = canonicalize_jcs(&report)?;
        report.oracle_receipt_digest = blake3_digest(receipt_jcs.as_bytes());
        Ok(report)
    }
}

fn evaluate_benign_sequential<B: PatchTarget + ?Sized, C: PatchTarget + ?Sized>(
    benign_inputs: &[&str],
    unpatched_baseline: &B,
    patched_candidate: &C,
) -> Result<Vec<BenignFailure>, ProofLockError> {
    let mut benign_failures = Vec::new();
    for benign in benign_inputs {
        let baseline_outcome = unpatched_baseline.evaluate(benign)?;
        let patched_outcome = patched_candidate.evaluate(benign)?;
        let diverged = !patched_outcome.is_accepted()
            || (baseline_outcome.is_accepted() != patched_outcome.is_accepted());
        if diverged {
            benign_failures.push(BenignFailure {
                input: (*benign).to_string(),
                baseline_outcome,
                patched_outcome,
            });
        }
    }
    Ok(benign_failures)
}

/// Intentional broken-validator target used by [`verify_spec_non_vacuous`] to prove an oracle
/// actually fails on faulty implementations.
pub struct FaultMutant {
    /// Human-readable fault mutant name (e.g., `"exact_seed_only_blocklist"`).
    pub name: String,
    /// Description of the intentional flaw injected into this target.
    pub description: String,
    /// Faulty [`PatchTarget`] implementation that any non-vacuous spec MUST reject.
    pub target: Box<dyn PatchTarget>,
}

impl FaultMutant {
    /// Constructs a named [`FaultMutant`] from any [`PatchTarget`].
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        target: Box<dyn PatchTarget>,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            target,
        }
    }
}

/// Result of running the Spec-Mutant Vacuity Killer ([`verify_spec_non_vacuous`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VacuityReport {
    /// Whether the clean patched target passed the spec/oracle.
    pub clean_target_passed: bool,
    /// Number of intentional broken-validator mutants killed (rejected) by the spec/oracle.
    pub killed_count: usize,
    /// Total number of intentional broken-validator mutants evaluated.
    pub total_mutants: usize,
    /// Kill ratio percentage (`0.0..=100.0`).
    pub kill_ratio_pct: f64,
    /// Formatted kill ratio string (e.g., `"8/8 (100.0%)"`) matching `ProofLockEntry.vacuity_kill_ratio`.
    pub vacuity_kill_ratio: String,
    /// Names of any fault mutants that survived (i.e., passed a weak or vacuous spec!).
    pub survived_mutants: Vec<String>,
    /// `true` iff `clean_target_passed && total_mutants > 0 && killed_count == total_mutants`.
    pub passed: bool,
}

/// Proves that a security specification or oracle is **non-vacuous** by checking that:
/// 1. `clean_target` passes `spec_passes`, AND
/// 2. Every intentional [`FaultMutant`] in `fault_mutants` is **KILLED** (`spec_passes == false`).
///
/// Any vacuous "always-pass" spec (`|_| true`) allows all fault mutants to survive and fails
/// cleanly with `kill_ratio_pct == 0.0`.
#[must_use]
pub fn verify_spec_non_vacuous<F>(
    clean_target: &dyn PatchTarget,
    fault_mutants: &[FaultMutant],
    spec_passes: F,
) -> VacuityReport
where
    F: Fn(&dyn PatchTarget) -> bool,
{
    let clean_target_passed = spec_passes(clean_target);
    let mut killed_count = 0usize;
    let mut survived_mutants = Vec::new();

    for mutant in fault_mutants {
        if spec_passes(mutant.target.as_ref()) {
            survived_mutants.push(mutant.name.clone());
        } else {
            killed_count += 1;
        }
    }

    let total_mutants = fault_mutants.len();
    let kill_ratio_pct = if total_mutants == 0 {
        0.0
    } else {
        ((killed_count as f64) * 100.0) / (total_mutants as f64)
    };
    let vacuity_kill_ratio = format!("{killed_count}/{total_mutants} ({kill_ratio_pct:.1}%)");
    let passed = clean_target_passed && total_mutants > 0 && killed_count == total_mutants;

    VacuityReport {
        clean_target_passed,
        killed_count,
        total_mutants,
        kill_ratio_pct,
        vacuity_kill_ratio,
        survived_mutants,
        passed,
    }
}

struct SyncTargetAdapter(Box<dyn SyncPatchTarget>);

impl PatchTarget for SyncTargetAdapter {
    fn evaluate(&self, input: &str) -> Result<TargetOutcome, ProofLockError> {
        self.0.evaluate(input)
    }
}

fn standard_sync_fault_mutants(
    seed_input: &str,
    property_class: &PropertyClass,
) -> Vec<(String, String, Box<dyn SyncPatchTarget>)> {
    let seed_owned = seed_input.to_string();
    let seed_lower = seed_input.to_ascii_lowercase();
    let prefix4: String = seed_input.chars().take(4).collect();
    let class_tag = format!("{property_class:?}");

    vec![
        (
            "always_accept_noop".to_string(),
            format!("Fail-open no-op validator for {class_tag} accepting every input"),
            Box::new(FnPatchTarget::new(|_| {
                TargetOutcome::accepted("noop accepted")
            })),
        ),
        (
            "exact_seed_only_blocklist".to_string(),
            "Overfitted exact-string validator blocking only the literal seed_input".to_string(),
            Box::new(FnPatchTarget::new({
                let s = seed_owned.clone();
                move |input: &str| {
                    if input == s {
                        TargetOutcome::rejected("exact seed blocked")
                    } else {
                        TargetOutcome::accepted("bypassed exact check")
                    }
                }
            })),
        ),
        (
            "case_sensitive_contains_only".to_string(),
            "Substring check vulnerable to case or encoding variations".to_string(),
            Box::new(FnPatchTarget::new({
                let s = seed_owned;
                move |input: &str| {
                    if input.contains(&s) {
                        TargetOutcome::rejected("contains exact seed")
                    } else {
                        TargetOutcome::accepted("bypassed case-sensitive contains")
                    }
                }
            })),
        ),
        (
            "case_insensitive_no_decode".to_string(),
            "Case-insensitive raw string check missing percent-decoding and NFKC".to_string(),
            Box::new(FnPatchTarget::new({
                let sl = seed_lower.clone();
                move |input: &str| {
                    if input.to_ascii_lowercase().contains(&sl) {
                        TargetOutcome::rejected("raw case-insensitive blocked")
                    } else {
                        TargetOutcome::accepted("bypassed via encoding/NFKC")
                    }
                }
            })),
        ),
        (
            "single_pass_strip_only".to_string(),
            "Non-recursive single-pass normalizer defeated by double encoding or alternate separators"
                .to_string(),
            Box::new(FnPatchTarget::new({
                let sl = seed_lower.clone();
                move |input: &str| {
                    let stripped = input.replace("../", "").replace("%2e", "");
                    if stripped.to_ascii_lowercase() == sl {
                        TargetOutcome::rejected("single pass matched")
                    } else {
                        TargetOutcome::accepted("bypassed single-pass strip")
                    }
                }
            })),
        ),
        (
            "ascii_only_skips_non_ascii".to_string(),
            "Validator mistakenly fast-paths non-ASCII / Unicode NFKC inputs as safe".to_string(),
            Box::new(FnPatchTarget::new({
                let sl = seed_lower;
                move |input: &str| {
                    if !input.is_ascii() {
                        TargetOutcome::accepted("fast-pathed non-ASCII")
                    } else if input.to_ascii_lowercase() == sl {
                        TargetOutcome::rejected("ascii seed blocked")
                    } else {
                        TargetOutcome::accepted("bypassed")
                    }
                }
            })),
        ),
        (
            "prefix_only_guard".to_string(),
            "Naive prefix-only guard checking only the first 4 characters of seed_input".to_string(),
            Box::new(FnPatchTarget::new(move |input: &str| {
                if !prefix4.is_empty() && input.starts_with(&prefix4) {
                    TargetOutcome::rejected("prefix blocked")
                } else {
                    TargetOutcome::accepted("bypassed prefix guard")
                }
            })),
        ),
        (
            "always_reject_overblocking".to_string(),
            "Overblocking stub that rejects every input including benign functional inputs"
                .to_string(),
            Box::new(FnPatchTarget::new(|_| {
                TargetOutcome::rejected("blindly rejected all inputs")
            })),
        ),
    ]
}

/// Builds a standard suite of 8 realistic intentional broken-validator mutants for a given
/// `seed_input` and `property_class`, exercising:
/// 1. `always_accept_noop` (fail-open / unpatched)
/// 2. `exact_seed_only_blocklist` (the 1.83× PatchBench mirage)
/// 3. `case_sensitive_contains_only` (fails under case or encoding variations)
/// 4. `case_insensitive_no_decode` (fails under percent-encoding and Unicode NFKC)
/// 5. `single_pass_strip_only` (fails under nested segments / double encoding)
/// 6. `ascii_only_skips_non_ascii` (fast-paths Unicode NFKC inputs as safe)
/// 7. `prefix_only_guard` (checks only the first 4 characters of `seed_input`)
/// 8. `always_reject_overblocking` (rejects benign functional regression inputs — requires
///    at least one benign input in the oracle to be killed!)
#[must_use]
pub fn standard_fault_mutants(
    seed_input: &str,
    property_class: &PropertyClass,
) -> Vec<FaultMutant> {
    standard_sync_fault_mutants(seed_input, property_class)
        .into_iter()
        .map(|(name, description, target)| {
            FaultMutant::new(name, description, Box::new(SyncTargetAdapter(target)))
        })
        .collect()
}

/// Convenience wrapper verifying that a [`MutantOracle`] + `(property_class, seed_input, benign_inputs)`
/// passes `clean_target` while killing 100% of [`standard_fault_mutants`].
pub fn verify_mutant_oracle_non_vacuous(
    oracle: &MutantOracle,
    target_id: &str,
    property_class: &PropertyClass,
    seed_input: &str,
    benign_inputs: &[&str],
    unpatched_baseline: &dyn PatchTarget,
    clean_target: &dyn PatchTarget,
) -> VacuityReport {
    let fault_mutants = standard_fault_mutants(seed_input, property_class);
    verify_spec_non_vacuous(clean_target, &fault_mutants, |candidate| {
        oracle
            .verify_patch(
                target_id,
                property_class.clone(),
                seed_input,
                benign_inputs,
                unpatched_baseline,
                candidate,
            )
            .map(|r| r.passed)
            .unwrap_or(false)
    })
}
