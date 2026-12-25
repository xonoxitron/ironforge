//! Cumulative $N$-PR Delta Engine & `IntentSeal/v1` Waiver Verifier (`delta.rs`).
//!
//! Compares ANY candidate commit's [`SbmManifestV1`] directly against the ratified baseline anchor
//! $C_{\text{anchor}}$ (NOT merely the previous single PR!), defeating **5-PR split backdoors**
//! where PR1..PR4 appear individually benign and PR5 stitches an unguarded Tier-0 flow.
//!
//! Also verifies out-of-band `IntentSeal/v1` FROST/FIDO2 quorum waivers
//! (`ActionType::IronforgeBoundaryWaiver`) to cryptographically advance $C_{\text{anchor}}$ when a
//! legitimate Tier-0 expansion is explicitly approved by humans.

use std::collections::{BTreeMap, BTreeSet};

use intentseal_verify::{
    verify_intent_seal_with_origin, ActionTier, ActionType, IntentSealV1, KeyResolver,
    QuorumScheme, VerifiedSeal, DEFAULT_MAX_CLOCK_SKEW_SEC,
};
use ironforge_protocol::{
    is_valid_prefixed_digest, FlowSourceKind, SbmManifestV1, SinkTier, BLAKE3_PREFIX,
    CONTINUOUS_BOUNDARY_DELTA_MONOTONIC, CONTINUOUS_BOUNDARY_DELTA_VIOLATION,
    CONTINUOUS_BOUNDARY_DELTA_WAIVED, SBM_SCHEMA_V1,
};
use serde::{Deserialize, Serialize};

use crate::error::LedgerError;
use crate::extractor::TRUST_ZONE_EXTERNAL_OR_MCP;
use crate::probes::BarrierProbeReport;
use crate::{CLONE_AUTHZ_DRIFT_MIN_GUARDED, CLONE_AUTHZ_DRIFT_THRESHOLD_PCT};

/// Audit record of an out-of-band `IntentSeal/v1` waiver that advanced $C_{\text{anchor}}$.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedWaiver {
    /// Verified `IntentSeal/v1` seal identifier.
    pub seal_id: String,
    /// Previous anchor commit SHA prior to advancement.
    pub previous_anchor_sha: String,
    /// New anchor commit SHA after advancement.
    pub new_anchor_sha: String,
    /// Quorum signing scheme verified (e.g., `FROST_ED25519_SHA512`).
    pub scheme: QuorumScheme,
    /// Ordered DIDs of verified signers.
    pub verified_signers: Vec<String>,
    /// Human-readable WYSIWYS delta summary signed on out-of-band hardware.
    pub delta_summary_wysiwys: String,
    /// Canonical BLAKE3 digest of the signed `IntentSeal/v1` payload.
    pub signing_payload_digest: String,
    /// Optional Sigstore/Rekor transparency log index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekor_log_index: Option<u64>,
}

/// Persisted baseline anchor state ($C_{\text{anchor}}$) against which every candidate PR is
/// cumulatively evaluated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorState {
    /// Ratified anchor commit SHA ($C_{\text{anchor}}$).
    pub anchor_commit_sha: String,
    /// Optional canonical repository URI (`git+https://...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_uri: Option<String>,
    /// Baseline `SBM/v1` manifest at $C_{\text{anchor}}$.
    pub baseline_manifest: SbmManifestV1,
    /// Canonical BLAKE3 digest over `JCS(baseline_manifest)`.
    pub baseline_digest: String,
    /// Append-only history of verified `IntentSeal/v1` waivers that advanced $C_{\text{anchor}}$.
    #[serde(default)]
    pub waiver_history: Vec<AppliedWaiver>,
}

impl AnchorState {
    /// Initializes a new [`AnchorState`] from a ratified baseline [`SbmManifestV1`].
    pub fn from_manifest(
        baseline_manifest: SbmManifestV1,
        repo_uri: Option<String>,
    ) -> Result<Self, LedgerError> {
        validate_manifest_header(&baseline_manifest)?;
        let baseline_digest = baseline_manifest.compute_digest()?;
        Ok(Self {
            anchor_commit_sha: baseline_manifest.commit_sha.clone(),
            repo_uri,
            baseline_manifest,
            baseline_digest,
            waiver_history: Vec::new(),
        })
    }
}

/// Configurable enforcement policy for cumulative $N$-PR boundary delta evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaPolicy {
    /// Only block unguarded flows originating from `"EXTERNAL_OR_MCP"` entries (default `true`).
    /// When `false`, internal-mesh unguarded Tier-0 flows also block.
    pub external_entries_only: bool,
    /// Block merge on new unguarded Tier-1 standard flows (default `false`: report as warning).
    pub block_new_unguarded_tier1_flows: bool,
    /// Block merge even when a new Tier-0 sink is not yet reachable from any entry (default `false`:
    /// surfaced as advisory finding so dormant helpers in PR4 surface warnings while PR5 blocks on
    /// cumulative reachability!).
    pub block_unreachable_new_tier0_sinks: bool,
    /// Require behavioral boundary probe reports whenever an anchor barrier digest mutates
    /// (default `true`).
    pub require_probes_on_barrier_mutation: bool,
    /// Block on unratified barrier digest mutation even when probes pass (default `false`).
    pub block_unratified_barrier_mutation_with_passing_probes: bool,
    /// Block on clone-family sibling AuthZ omissions (default `true`).
    pub block_clone_authz_drift: bool,
    /// Block on new unratified opaque/dynamic escapes (default `true`).
    pub block_new_opaque_escapes: bool,
}

impl Default for DeltaPolicy {
    fn default() -> Self {
        Self {
            external_entries_only: true,
            block_new_unguarded_tier1_flows: false,
            block_unreachable_new_tier0_sinks: false,
            require_probes_on_barrier_mutation: true,
            block_unratified_barrier_mutation_with_passing_probes: false,
            block_clone_authz_drift: true,
            block_new_opaque_escapes: true,
        }
    }
}

impl DeltaPolicy {
    /// Strictest policy: blocks on Tier-1 unguarded flows, dormant new Tier-0 sinks, and any
    /// unratified barrier mutation.
    #[must_use]
    pub fn strict() -> Self {
        Self {
            external_entries_only: false,
            block_new_unguarded_tier1_flows: true,
            block_unreachable_new_tier0_sinks: true,
            require_probes_on_barrier_mutation: true,
            block_unratified_barrier_mutation_with_passing_probes: true,
            block_clone_authz_drift: true,
            block_new_opaque_escapes: true,
        }
    }
}

/// Overall gate verdict for a cumulative $N$-PR evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeltaVerdict {
    /// Zero unratified trust-boundary expansion relative to $C_{\text{anchor}}$.
    MonotonicPass,
    /// Boundary expansion was explicitly ratified by a verified `IntentSeal/v1` waiver.
    WaivedAndAdvanced,
    /// Unratified boundary expansion detected — requires out-of-band `IntentSeal/v1` quorum waiver.
    BlockedRequiresWaiver,
    /// Hard security regression (e.g., failed behavioral barrier probe / deleted auth barrier).
    BlockedHardFailure,
}

/// New unguarded flow discovered cumulatively relative to $C_{\text{anchor}}$.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewUnguardedFlowFinding {
    /// Entrypoint ID.
    pub entry_id: String,
    /// Entrypoint route/tool string.
    pub entry_route: String,
    /// Entrypoint trust zone.
    pub trust_zone: String,
    /// Destination sink ID.
    pub sink_id: String,
    /// Destination sink privilege tier.
    pub sink_tier: SinkTier,
    /// Destination sink resource URI/operation.
    pub sink_resource: String,
    /// Destination IaC ARN if available.
    pub iac_arn: String,
    /// Static vs `BULKHEAD` runtime provenance.
    pub source_kind: FlowSourceKind,
}

/// Newly introduced Tier-0 sink relative to $C_{\text{anchor}}$.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewTier0SinkFinding {
    /// Sink ID.
    pub sink_id: String,
    /// Sink privilege tier.
    pub tier: SinkTier,
    /// Resource URI/operation.
    pub resource: String,
    /// IaC ARN if available.
    pub iac_arn: String,
    /// Whether this sink is reachable via an unguarded flow in the candidate commit.
    pub reachable_unguarded: bool,
}

/// Status of a mutated or removed auth barrier detected by zero-new-edge digest watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BarrierMutationKind {
    /// Barrier AST or policy digest changed while keeping the same barrier ID (zero-new-edge edit).
    DigestMutated,
    /// Anchor barrier was completely removed from the candidate manifest.
    BarrierRemoved,
}

/// Zero-new-edge auth-barrier digest mutation (or deletion) finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BarrierMutationFinding {
    /// Mutated barrier ID.
    pub barrier_id: String,
    /// Mutation kind (`DigestMutated` vs `BarrierRemoved`).
    pub kind: BarrierMutationKind,
    /// Anchor AST digest at $C_{\text{anchor}}$.
    pub anchor_ast_digest: String,
    /// Candidate AST digest (empty if removed).
    pub candidate_ast_digest: String,
    /// Anchor policy digest at $C_{\text{anchor}}$.
    pub anchor_policy_digest: String,
    /// Candidate policy digest (empty if removed).
    pub candidate_policy_digest: String,
    /// Behavioral probe outcome: `Some(true)` passed, `Some(false)` failed, `None` not run.
    pub probe_passed: Option<bool>,
    /// Number of privilege-escalation probe failures (if probed).
    pub privilege_escalation_failures: usize,
}

/// Clone-family AuthZ omission finding derived from the candidate manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneOmissionFinding {
    /// Unguarded sibling function ID.
    pub fn_missing_barrier: String,
    /// Clone-family hash.
    pub family_hash: String,
    /// Guarded siblings count in the family.
    pub guarded_siblings: usize,
    /// Total siblings count in the family.
    pub total_siblings: usize,
}

/// Unratified dynamic/opaque escape site introduced relative to $C_{\text{anchor}}$.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueEscapeDeltaFinding {
    /// Escape ID.
    pub escape_id: String,
    /// File path.
    pub file: String,
    /// 1-indexed line number.
    pub line: u32,
    /// Offending dynamic expression snippet.
    pub expression: String,
}

/// Complete deterministic report produced by [`evaluate_cumulative_delta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CumulativeDeltaReport {
    /// Baseline anchor commit SHA ($C_{\text{anchor}}$).
    pub anchor_commit_sha: String,
    /// Candidate commit SHA being evaluated.
    pub candidate_commit_sha: String,
    /// Canonical BLAKE3 digest of the candidate `SBM/v1` manifest.
    pub candidate_manifest_digest: String,
    /// Gate verdict.
    pub verdict: DeltaVerdict,
    /// Canonical EU CRA 2027 `continuous_boundary_delta` value for `BuildTrustBundle/v1`.
    pub eu_cra_delta_status: String,
    /// Whether an out-of-band `IntentSeal/v1` waiver is required (and permitted) to advance anchor.
    pub requires_intentseal_waiver: bool,
    /// Deterministic human-readable WYSIWYS summary for out-of-band hardware signing screens.
    pub wysiwys_delta_summary: String,
    /// Newly introduced unguarded Tier-0 flows (blocks merge unless waived).
    pub new_unguarded_tier0_flows: Vec<NewUnguardedFlowFinding>,
    /// Newly introduced unguarded Tier-1 flows.
    pub new_unguarded_tier1_flows: Vec<NewUnguardedFlowFinding>,
    /// Newly introduced Tier-0 sinks (both reachable and dormant).
    pub new_tier0_sinks: Vec<NewTier0SinkFinding>,
    /// Zero-new-edge auth-barrier digest mutations or deletions.
    pub mutated_barriers: Vec<BarrierMutationFinding>,
    /// Clone-family AuthZ omissions.
    pub clone_authz_omissions: Vec<CloneOmissionFinding>,
    /// Newly introduced unratified opaque/dynamic escapes.
    pub new_opaque_escapes: Vec<OpaqueEscapeDeltaFinding>,
}

impl CumulativeDeltaReport {
    /// Returns `true` if the candidate commit passed without blocking violations (or was waived).
    #[must_use]
    pub const fn passed(&self) -> bool {
        matches!(
            self.verdict,
            DeltaVerdict::MonotonicPass | DeltaVerdict::WaivedAndAdvanced
        )
    }
}

/// Policy options for verifying an `IntentSeal/v1` boundary waiver via
/// [`apply_waiver_and_advance_anchor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaiverVerifyOptions {
    /// Current Unix timestamp in seconds (`Some` enforces `iat - skew <= now <= exp`).
    pub now_unix_sec: Option<u64>,
    /// Maximum permitted clock skew in seconds (defaults to `30`).
    pub max_clock_skew_sec: u64,
    /// Expected `target.relying_party_origin` bound to this IRONFORGE deployment.
    pub expected_relying_party_origin: Option<String>,
    /// Expected `target.repo_uri` (falls back to `anchor.repo_uri` when `None`).
    pub expected_repo_uri: Option<String>,
    /// Require `ActionTier::Tier0Quorum` (FROST/multisig $m \ge 2$ + `oob_verified == true`)
    /// whenever Tier-0 flows, Tier-0 sinks, or barrier mutations are waived (defaults to `true`).
    pub require_tier0_quorum: bool,
    /// Reject waivers when behavioral boundary probes actively failed with privilege-escalation
    /// regressions (defaults to `true`).
    pub forbid_waiving_failed_barrier_probes: bool,
}

impl Default for WaiverVerifyOptions {
    fn default() -> Self {
        Self {
            now_unix_sec: None,
            max_clock_skew_sec: DEFAULT_MAX_CLOCK_SKEW_SEC,
            expected_relying_party_origin: None,
            expected_repo_uri: None,
            require_tier0_quorum: true,
            forbid_waiving_failed_barrier_probes: true,
        }
    }
}

/// Result returned when an `IntentSeal/v1` waiver is cryptographically verified and advances
/// $C_{\text{anchor}}$.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaiverAdvancementResult {
    /// Verified cryptographic seal summary from `intentseal-verify`.
    pub verified_seal: VerifiedSeal,
    /// New anchor state with `anchor_commit_sha = candidate.commit_sha` and updated baseline.
    pub new_anchor: AnchorState,
    /// Updated delta report marked [`DeltaVerdict::WaivedAndAdvanced`].
    pub waived_report: CumulativeDeltaReport,
}

/// Evaluates `candidate` cumulatively against `anchor` ($C_{\text{anchor}}$), defeating multi-PR
/// split backdoors, zero-new-edge barrier weakening, clone AuthZ omissions, and opaque escapes.
pub fn evaluate_cumulative_delta(
    anchor: &AnchorState,
    candidate: &SbmManifestV1,
    policy: &DeltaPolicy,
    probe_reports: &[BarrierProbeReport],
) -> Result<CumulativeDeltaReport, LedgerError> {
    validate_manifest_header(&anchor.baseline_manifest)?;
    validate_manifest_header(candidate)?;
    if anchor.anchor_commit_sha.trim().is_empty() {
        return Err(LedgerError::InvalidCommitSha(
            "anchor_commit_sha must be non-empty".to_string(),
        ));
    }
    let candidate_manifest_digest = candidate.compute_digest()?;

    let base = &anchor.baseline_manifest;

    // Index anchor baseline sets
    let base_unguarded: BTreeSet<(&str, &str)> = base
        .unguarded_flows
        .iter()
        .map(|f| (f.entry_id.as_str(), f.sink_id.as_str()))
        .collect();

    // Match sinks by stable semantic key `(tier_symbol, resource, iac_arn)` as well as ID
    let base_sink_ids: BTreeSet<&str> = base.sinks.iter().map(|s| s.id.as_str()).collect();
    let base_sink_keys: BTreeSet<(&str, &str, &str)> = base
        .sinks
        .iter()
        .map(|s| {
            (
                s.tier.as_datalog_symbol(),
                s.resource.as_str(),
                s.iac_arn.as_str(),
            )
        })
        .collect();

    let cand_entries: BTreeMap<&str, (&str, &str)> = candidate
        .entries
        .iter()
        .map(|e| (e.id.as_str(), (e.route.as_str(), e.trust_zone.as_str())))
        .collect();
    let cand_sinks: BTreeMap<&str, (SinkTier, &str, &str)> = candidate
        .sinks
        .iter()
        .map(|s| {
            (
                s.id.as_str(),
                (s.tier, s.resource.as_str(), s.iac_arn.as_str()),
            )
        })
        .collect();

    // Also match anchor flows by semantic `(entry_route, sink_tier, sink_resource, iac_arn)` so
    // benign line-number shifts in sink IDs don't cause false positives when the exact flow was
    // already ratified — while still catching ARN privilege escalations on the same route!
    let base_entries_map: BTreeMap<&str, &str> = base
        .entries
        .iter()
        .map(|e| (e.id.as_str(), e.route.as_str()))
        .collect();
    let base_sinks_map: BTreeMap<&str, (SinkTier, &str, &str)> = base
        .sinks
        .iter()
        .map(|s| {
            (
                s.id.as_str(),
                (s.tier, s.resource.as_str(), s.iac_arn.as_str()),
            )
        })
        .collect();
    let base_semantic_unguarded: BTreeSet<(&str, &str, &str, &str)> = base
        .unguarded_flows
        .iter()
        .filter_map(|f| {
            let route = base_entries_map.get(f.entry_id.as_str())?;
            let (tier, res, arn) = base_sinks_map.get(f.sink_id.as_str())?;
            Some((*route, tier.as_datalog_symbol(), *res, *arn))
        })
        .collect();

    // 1. New unguarded Tier-0 & Tier-1 flows
    let mut new_unguarded_tier0_flows = Vec::new();
    let mut new_unguarded_tier1_flows = Vec::new();
    let mut unguarded_sink_ids: BTreeSet<&str> = BTreeSet::new();

    for uf in &candidate.unguarded_flows {
        unguarded_sink_ids.insert(uf.sink_id.as_str());
        if base_unguarded.contains(&(uf.entry_id.as_str(), uf.sink_id.as_str())) {
            continue;
        }
        let (route, trust_zone) = cand_entries
            .get(uf.entry_id.as_str())
            .copied()
            .unwrap_or((uf.entry_id.as_str(), TRUST_ZONE_EXTERNAL_OR_MCP));
        if policy.external_entries_only && trust_zone != TRUST_ZONE_EXTERNAL_OR_MCP {
            continue;
        }
        let Some(&(sink_tier, sink_resource, iac_arn)) = cand_sinks.get(uf.sink_id.as_str()) else {
            continue;
        };
        if base_semantic_unguarded.contains(&(
            route,
            sink_tier.as_datalog_symbol(),
            sink_resource,
            iac_arn,
        )) {
            continue;
        }
        let finding = NewUnguardedFlowFinding {
            entry_id: uf.entry_id.clone(),
            entry_route: route.to_string(),
            trust_zone: trust_zone.to_string(),
            sink_id: uf.sink_id.clone(),
            sink_tier,
            sink_resource: sink_resource.to_string(),
            iac_arn: iac_arn.to_string(),
            source_kind: uf.source_kind,
        };
        if sink_tier.is_tier0() {
            new_unguarded_tier0_flows.push(finding);
        } else {
            new_unguarded_tier1_flows.push(finding);
        }
    }

    // 2. New Tier-0 sinks
    let mut new_tier0_sinks = Vec::new();
    for s in &candidate.sinks {
        if !s.tier.is_tier0() {
            continue;
        }
        let known = base_sink_ids.contains(s.id.as_str())
            || base_sink_keys.contains(&(
                s.tier.as_datalog_symbol(),
                s.resource.as_str(),
                s.iac_arn.as_str(),
            ));
        if !known {
            new_tier0_sinks.push(NewTier0SinkFinding {
                sink_id: s.id.clone(),
                tier: s.tier,
                resource: s.resource.clone(),
                iac_arn: s.iac_arn.clone(),
                reachable_unguarded: unguarded_sink_ids.contains(s.id.as_str()),
            });
        }
    }

    // 3. Zero-new-edge auth-barrier digest mutations & deletions
    let cand_barriers: BTreeMap<&str, (&str, &str)> = candidate
        .barriers
        .iter()
        .map(|b| {
            (
                b.id.as_str(),
                (b.ast_digest.as_str(), b.policy_digest.as_str()),
            )
        })
        .collect();
    // Aggregate probe reports fail-closed: if multiple reports target the same `barrier_id`,
    // any failing report keeps `passed == false` and sums privilege-escalation failures.
    let mut probe_by_barrier: BTreeMap<&str, (bool, usize)> = BTreeMap::new();
    for r in probe_reports {
        let entry = probe_by_barrier
            .entry(r.barrier_id.as_str())
            .or_insert((true, 0));
        entry.0 = entry.0 && r.passed;
        entry.1 = entry.1.saturating_add(r.privilege_escalation_count);
    }

    let mut mutated_barriers = Vec::new();
    for b in &base.barriers {
        match cand_barriers.get(b.id.as_str()) {
            Some(&(cand_ast, cand_pol)) => {
                if cand_ast != b.ast_digest || cand_pol != b.policy_digest {
                    let probe = probe_by_barrier.get(b.id.as_str()).copied();
                    mutated_barriers.push(BarrierMutationFinding {
                        barrier_id: b.id.clone(),
                        kind: BarrierMutationKind::DigestMutated,
                        anchor_ast_digest: b.ast_digest.clone(),
                        candidate_ast_digest: cand_ast.to_string(),
                        anchor_policy_digest: b.policy_digest.clone(),
                        candidate_policy_digest: cand_pol.to_string(),
                        probe_passed: probe.map(|(passed, _)| passed),
                        privilege_escalation_failures: probe.map_or(0, |(_, count)| count),
                    });
                }
            }
            None => {
                let probe = probe_by_barrier.get(b.id.as_str()).copied();
                mutated_barriers.push(BarrierMutationFinding {
                    barrier_id: b.id.clone(),
                    kind: BarrierMutationKind::BarrierRemoved,
                    anchor_ast_digest: b.ast_digest.clone(),
                    candidate_ast_digest: String::new(),
                    anchor_policy_digest: b.policy_digest.clone(),
                    candidate_policy_digest: String::new(),
                    probe_passed: probe.map(|(passed, _)| passed),
                    privilege_escalation_failures: probe.map_or(0, |(_, count)| count),
                });
            }
        }
    }

    // 4. Clone-family AuthZ omissions (not already ratified in anchor)
    let base_unguarded_clones: BTreeSet<&str> = base
        .clone_families
        .iter()
        .filter(|c| !c.has_barrier)
        .map(|c| c.fn_id.as_str())
        .collect();
    let mut fam_counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for cf in &candidate.clone_families {
        let entry = fam_counts.entry(cf.family_hash.as_str()).or_insert((0, 0));
        entry.1 += 1;
        if cf.has_barrier {
            entry.0 += 1;
        }
    }
    let mut clone_authz_omissions = Vec::new();
    for cf in &candidate.clone_families {
        if !cf.has_barrier && !base_unguarded_clones.contains(cf.fn_id.as_str()) {
            if let Some(&(guarded, total)) = fam_counts.get(cf.family_hash.as_str()) {
                if guarded >= CLONE_AUTHZ_DRIFT_MIN_GUARDED
                    && guarded.saturating_mul(100)
                        >= total.saturating_mul(usize::from(CLONE_AUTHZ_DRIFT_THRESHOLD_PCT))
                {
                    clone_authz_omissions.push(CloneOmissionFinding {
                        fn_missing_barrier: cf.fn_id.clone(),
                        family_hash: cf.family_hash.clone(),
                        guarded_siblings: guarded,
                        total_siblings: total,
                    });
                }
            }
        }
    }

    // 5. Unratified opaque escapes (matched by `(file, expression)` so line shifts don't re-trigger)
    let base_escapes: BTreeSet<(&str, &str)> = base
        .opaque_escapes
        .iter()
        .map(|e| (e.file.as_str(), e.expression.as_str()))
        .collect();
    let mut new_opaque_escapes = Vec::new();
    for esc in &candidate.opaque_escapes {
        if !base_escapes.contains(&(esc.file.as_str(), esc.expression.as_str())) {
            new_opaque_escapes.push(OpaqueEscapeDeltaFinding {
                escape_id: esc.id.clone(),
                file: esc.file.clone(),
                line: esc.line,
                expression: esc.expression.clone(),
            });
        }
    }

    // 6. Determine blocking verdict & EU CRA status
    let has_failed_barrier_probe = mutated_barriers
        .iter()
        .any(|m| m.probe_passed == Some(false) || m.kind == BarrierMutationKind::BarrierRemoved);
    let has_unprobed_barrier_mutation = policy.require_probes_on_barrier_mutation
        && mutated_barriers
            .iter()
            .any(|m| m.kind == BarrierMutationKind::DigestMutated && m.probe_passed.is_none());
    let has_passing_but_blocked_mutation = policy
        .block_unratified_barrier_mutation_with_passing_probes
        && !mutated_barriers.is_empty();

    let has_waivable_expansion = !new_unguarded_tier0_flows.is_empty()
        || (policy.block_new_unguarded_tier1_flows && !new_unguarded_tier1_flows.is_empty())
        || (policy.block_unreachable_new_tier0_sinks && !new_tier0_sinks.is_empty())
        || (policy.block_clone_authz_drift && !clone_authz_omissions.is_empty())
        || (policy.block_new_opaque_escapes && !new_opaque_escapes.is_empty())
        || has_passing_but_blocked_mutation;

    let (verdict, requires_intentseal_waiver, eu_cra_delta_status) =
        if has_failed_barrier_probe || has_unprobed_barrier_mutation {
            (
                DeltaVerdict::BlockedHardFailure,
                false,
                CONTINUOUS_BOUNDARY_DELTA_VIOLATION.to_string(),
            )
        } else if has_waivable_expansion {
            (
                DeltaVerdict::BlockedRequiresWaiver,
                true,
                CONTINUOUS_BOUNDARY_DELTA_VIOLATION.to_string(),
            )
        } else {
            (
                DeltaVerdict::MonotonicPass,
                false,
                CONTINUOUS_BOUNDARY_DELTA_MONOTONIC.to_string(),
            )
        };

    // Deterministically sort all finding lists so reports & WYSIWYS summaries are order-independent.
    new_unguarded_tier0_flows.sort_by(|a, b| {
        a.entry_id
            .cmp(&b.entry_id)
            .then_with(|| a.sink_id.cmp(&b.sink_id))
            .then_with(|| a.iac_arn.cmp(&b.iac_arn))
    });
    new_unguarded_tier1_flows.sort_by(|a, b| {
        a.entry_id
            .cmp(&b.entry_id)
            .then_with(|| a.sink_id.cmp(&b.sink_id))
    });
    new_tier0_sinks.sort_by(|a, b| a.sink_id.cmp(&b.sink_id));
    mutated_barriers.sort_by(|a, b| a.barrier_id.cmp(&b.barrier_id));
    clone_authz_omissions.sort_by(|a, b| a.fn_missing_barrier.cmp(&b.fn_missing_barrier));
    new_opaque_escapes.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.escape_id.cmp(&b.escape_id))
    });

    let wysiwys_delta_summary = build_wysiwys_summary(
        &new_unguarded_tier0_flows,
        &new_unguarded_tier1_flows,
        &mutated_barriers,
        &clone_authz_omissions,
        &new_opaque_escapes,
    );

    Ok(CumulativeDeltaReport {
        anchor_commit_sha: anchor.anchor_commit_sha.clone(),
        candidate_commit_sha: candidate.commit_sha.clone(),
        candidate_manifest_digest,
        verdict,
        eu_cra_delta_status,
        requires_intentseal_waiver,
        wysiwys_delta_summary,
        new_unguarded_tier0_flows,
        new_unguarded_tier1_flows,
        new_tier0_sinks,
        mutated_barriers,
        clone_authz_omissions,
        new_opaque_escapes,
    })
}

/// Verifies an out-of-band `IntentSeal/v1` FROST/FIDO2 quorum waiver
/// (`ActionType::IronforgeBoundaryWaiver`) and advances the baseline anchor $C_{\text{anchor}}$ to
/// `candidate.commit_sha`.
pub fn apply_waiver_and_advance_anchor(
    anchor: &AnchorState,
    candidate: &SbmManifestV1,
    delta: &CumulativeDeltaReport,
    waiver_seal: &IntentSealV1,
    key_resolver: &dyn KeyResolver,
    verify_opts: &WaiverVerifyOptions,
) -> Result<WaiverAdvancementResult, LedgerError> {
    validate_manifest_header(candidate)?;
    if anchor.anchor_commit_sha.trim().is_empty() {
        return Err(LedgerError::InvalidCommitSha(
            "anchor_commit_sha must be non-empty".to_string(),
        ));
    }

    // 0. Bind `delta` strictly to `(anchor, candidate)` so a stale/benign delta cannot be
    //    substituted alongside a malicious candidate manifest.
    let new_baseline_digest = candidate.compute_digest()?;
    if delta.anchor_commit_sha != anchor.anchor_commit_sha {
        return Err(LedgerError::InvalidWaiver(format!(
            "delta anchor_commit_sha mismatch: expected `{}`, got `{}`",
            anchor.anchor_commit_sha, delta.anchor_commit_sha
        )));
    }
    if delta.candidate_commit_sha != candidate.commit_sha {
        return Err(LedgerError::InvalidWaiver(format!(
            "delta candidate_commit_sha mismatch: expected `{}`, got `{}`",
            candidate.commit_sha, delta.candidate_commit_sha
        )));
    }
    if delta.candidate_manifest_digest != new_baseline_digest {
        return Err(LedgerError::InvalidWaiver(format!(
            "delta candidate_manifest_digest mismatch: expected `{new_baseline_digest}`, got `{}`",
            delta.candidate_manifest_digest
        )));
    }

    // 1. Refuse waiving hard failures (failing barrier probes, unprobed mutated barriers, or removed barriers)
    if verify_opts.forbid_waiving_failed_barrier_probes
        && (delta.verdict == DeltaVerdict::BlockedHardFailure
            || delta.mutated_barriers.iter().any(|m| {
                m.probe_passed != Some(true) || m.kind == BarrierMutationKind::BarrierRemoved
            }))
    {
        return Err(LedgerError::InvalidWaiver(
            "cannot waive BlockedHardFailure (failing behavioral probes, unprobed barrier mutation, or removed auth barrier)"
                .to_string(),
        ));
    }

    // 2. Cryptographic & schema verification via `intentseal-verify`
    let verified_seal = verify_intent_seal_with_origin(
        waiver_seal,
        key_resolver,
        verify_opts.now_unix_sec,
        verify_opts.max_clock_skew_sec,
        verify_opts.expected_relying_party_origin.as_deref(),
    )?;

    // 3. Enforce exact ActionType::IronforgeBoundaryWaiver and mandatory out-of-band approval
    if verified_seal.action_type != ActionType::IronforgeBoundaryWaiver {
        return Err(LedgerError::InvalidWaiver(format!(
            "expected action_type IRONFORGE_BOUNDARY_WAIVER, got {:?}",
            verified_seal.action_type
        )));
    }
    if !waiver_seal.quorum.oob_verified {
        return Err(LedgerError::InvalidWaiver(
            "boundary waiver requires out-of-band verification (quorum.oob_verified == true)"
                .to_string(),
        ));
    }

    // 4. Enforce Tier-0 quorum (`FROST_ED25519_SHA512` / threshold multisig, m >= 2, oob_verified)
    let touches_tier0 = !delta.new_unguarded_tier0_flows.is_empty()
        || !delta.new_tier0_sinks.is_empty()
        || !delta.mutated_barriers.is_empty();
    if verify_opts.require_tier0_quorum
        && touches_tier0
        && verified_seal.action_tier != ActionTier::Tier0Quorum
    {
        return Err(LedgerError::InvalidWaiver(format!(
            "Tier-0 boundary expansion requires ActionTier::Tier0Quorum, got {:?}",
            verified_seal.action_tier
        )));
    }

    // 5. Strict commit-anchor binding (prevents replay across anchors or unrelated commits)
    match waiver_seal.target.base_anchor_sha.as_deref() {
        Some(base_sha) if base_sha == anchor.anchor_commit_sha => {}
        other => {
            return Err(LedgerError::InvalidWaiver(format!(
                "waiver target.base_anchor_sha mismatch: expected `{}`, got `{other:?}`",
                anchor.anchor_commit_sha
            )));
        }
    }
    match waiver_seal.target.target_commit_sha.as_deref() {
        Some(target_sha) if target_sha == candidate.commit_sha => {}
        other => {
            return Err(LedgerError::InvalidWaiver(format!(
                "waiver target.target_commit_sha mismatch: expected `{}`, got `{other:?}`",
                candidate.commit_sha
            )));
        }
    }

    // 6. Optional repo URI binding (validate both explicit option and anchor repo_uri when set)
    if let Some(exp_repo) = verify_opts.expected_repo_uri.as_deref() {
        if waiver_seal.target.repo_uri.as_deref() != Some(exp_repo) {
            return Err(LedgerError::InvalidWaiver(format!(
                "waiver target.repo_uri mismatch: expected `{exp_repo}`, got `{:?}`",
                waiver_seal.target.repo_uri
            )));
        }
    }
    if let Some(anchor_repo) = anchor.repo_uri.as_deref() {
        if waiver_seal.target.repo_uri.as_deref() != Some(anchor_repo) {
            return Err(LedgerError::InvalidWaiver(format!(
                "waiver target.repo_uri mismatch against anchor repo_uri: expected `{anchor_repo}`, got `{:?}`",
                waiver_seal.target.repo_uri
            )));
        }
    }

    // 7. Waiver scope check: reject if `constraints.forbidden_sinks` explicitly forbids any
    //    newly introduced flow or Tier-0 sink in this delta.
    for forbidden in &waiver_seal.constraints.forbidden_sinks {
        let pat = forbidden.trim();
        if pat.is_empty() {
            continue;
        }
        for flow in delta
            .new_unguarded_tier0_flows
            .iter()
            .chain(delta.new_unguarded_tier1_flows.iter())
        {
            if sink_matches_forbidden_pattern(
                pat,
                flow.sink_tier.as_datalog_symbol(),
                &flow.sink_resource,
                &flow.iac_arn,
            ) {
                return Err(LedgerError::InvalidWaiver(format!(
                    "waiver scope mismatch: newly introduced flow `{}` -> `{}` violates forbidden_sinks pattern `{pat}`",
                    flow.entry_route, flow.sink_resource
                )));
            }
        }
        for sink in &delta.new_tier0_sinks {
            if sink_matches_forbidden_pattern(
                pat,
                sink.tier.as_datalog_symbol(),
                &sink.resource,
                &sink.iac_arn,
            ) {
                return Err(LedgerError::InvalidWaiver(format!(
                    "waiver scope mismatch: newly introduced Tier-0 sink `{}` violates forbidden_sinks pattern `{pat}`",
                    sink.resource
                )));
            }
        }
    }

    // 8. Non-empty WYSIWYS human summary & optional bundle digest sanity check
    if waiver_seal
        .constraints
        .delta_summary_wysiwys
        .trim()
        .is_empty()
    {
        return Err(LedgerError::InvalidWaiver(
            "waiver constraints.delta_summary_wysiwys must be non-empty".to_string(),
        ));
    }
    if let Some(ref bundle_digest) = waiver_seal.target.build_trust_bundle_digest {
        if !is_valid_prefixed_digest(bundle_digest, BLAKE3_PREFIX) {
            return Err(LedgerError::InvalidWaiver(format!(
                "invalid target.build_trust_bundle_digest format: `{bundle_digest}`"
            )));
        }
    }

    // 9. Advance C_anchor deterministically and append audit trail
    let mut new_history = anchor.waiver_history.clone();
    new_history.push(AppliedWaiver {
        seal_id: verified_seal.seal_id.clone(),
        previous_anchor_sha: anchor.anchor_commit_sha.clone(),
        new_anchor_sha: candidate.commit_sha.clone(),
        scheme: verified_seal.scheme,
        verified_signers: verified_seal.verified_signers.clone(),
        delta_summary_wysiwys: waiver_seal.constraints.delta_summary_wysiwys.clone(),
        signing_payload_digest: verified_seal.signing_payload_digest.clone(),
        rekor_log_index: verified_seal.rekor_log_index,
    });

    let new_anchor = AnchorState {
        anchor_commit_sha: candidate.commit_sha.clone(),
        repo_uri: anchor
            .repo_uri
            .clone()
            .or_else(|| waiver_seal.target.repo_uri.clone()),
        baseline_manifest: candidate.clone(),
        baseline_digest: new_baseline_digest,
        waiver_history: new_history,
    };

    let mut waived_report = delta.clone();
    waived_report.verdict = DeltaVerdict::WaivedAndAdvanced;
    waived_report.eu_cra_delta_status = CONTINUOUS_BOUNDARY_DELTA_WAIVED.to_string();
    waived_report.requires_intentseal_waiver = false;

    Ok(WaiverAdvancementResult {
        verified_seal,
        new_anchor,
        waived_report,
    })
}

fn sink_matches_forbidden_pattern(
    pattern: &str,
    tier_symbol: &str,
    resource: &str,
    iac_arn: &str,
) -> bool {
    let pat = pattern.to_ascii_lowercase();
    let targets = [
        tier_symbol.to_ascii_lowercase(),
        resource.to_ascii_lowercase(),
        iac_arn.to_ascii_lowercase(),
    ];
    if let Some(prefix) = pat.strip_suffix('*') {
        if prefix.is_empty() {
            return true;
        }
        targets
            .iter()
            .any(|t| !t.is_empty() && t.starts_with(prefix))
    } else {
        targets.iter().any(|t| !t.is_empty() && t == &pat)
    }
}

fn validate_manifest_header(manifest: &SbmManifestV1) -> Result<(), LedgerError> {
    if manifest.schema != SBM_SCHEMA_V1 {
        return Err(LedgerError::InvalidManifestSchema {
            expected: SBM_SCHEMA_V1,
            actual: manifest.schema.clone(),
        });
    }
    if manifest.commit_sha.trim().is_empty() {
        return Err(LedgerError::InvalidCommitSha(
            "commit_sha must be non-empty".to_string(),
        ));
    }
    Ok(())
}

fn build_wysiwys_summary(
    tier0_flows: &[NewUnguardedFlowFinding],
    tier1_flows: &[NewUnguardedFlowFinding],
    barriers: &[BarrierMutationFinding],
    clones: &[CloneOmissionFinding],
    escapes: &[OpaqueEscapeDeltaFinding],
) -> String {
    let mut parts = Vec::new();
    for f in tier0_flows {
        let target = if f.iac_arn.is_empty() {
            f.sink_resource.as_str()
        } else {
            f.iac_arn.as_str()
        };
        parts.push(format!(
            "NEW {} edge {} -> {} ({})",
            f.sink_tier.as_datalog_symbol(),
            f.entry_route,
            target,
            match f.source_kind {
                FlowSourceKind::Static => "static",
                FlowSourceKind::OtelRuntime => "otel_runtime",
            }
        ));
    }
    for f in tier1_flows {
        parts.push(format!(
            "NEW {} edge {} -> {}",
            f.sink_tier.as_datalog_symbol(),
            f.entry_route,
            f.sink_resource
        ));
    }
    for b in barriers {
        parts.push(format!("BARRIER {:?} {}", b.kind, b.barrier_id));
    }
    for c in clones {
        parts.push(format!(
            "CLONE_AUTHZ_DRIFT {} ({}/{} siblings guarded)",
            c.fn_missing_barrier, c.guarded_siblings, c.total_siblings
        ));
    }
    for e in escapes {
        parts.push(format!("OPAQUE_ESCAPE {}:{}", e.file, e.line));
    }
    if parts.is_empty() {
        "MONOTONIC_ZERO_UNRATIFIED_EXPANSION".to_string()
    } else {
        parts.join("; ")
    }
}
