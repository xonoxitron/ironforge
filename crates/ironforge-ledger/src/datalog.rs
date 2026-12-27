//! Pure-Rust Deterministic Fixed-Point Datalog Engine + Soufflé `.dl` Exporter (`datalog.rs`).
//!
//! Evaluates cumulative security-boundary relations over
//! `(Entry, Barrier, Sink, CallEdge, ObservedEdge)` using stratified bottom-up semi-naive
//! fixed-point iteration over flat CSR adjacency tables, active-subgraph pruning, node-major
//! bit-parallel `u64` propagation, factored post-barrier sink-node backward pull (with striped
//! forward bit-parallel fallback), and zero-`HashSet` canonical bitset projection — guaranteeing
//! 100% deterministic UTF-8 lexicographic output with `#![forbid(unsafe_code)]`.
//!
//! ## Derived Relations (IDB)
//! - `reachable(entry, sink, source_kind)`: Multi-hop static call-graph reachability stitched with
//!   `BULKHEAD` runtime [`ObservedEdgeV1`] telemetry (closing async Kafka/Redis/reflection blind
//!   spots).
//! - `unguarded_flow(entry, sink, source_kind)`: At least one path reaches a Tier-0/Tier-1 sink
//!   WITHOUT crossing an intact auth barrier.
//! - `guarded_flow(entry, barrier, sink, source_kind)`: All paths from `entry` to `sink` are
//!   dominated by an intact auth barrier (`!unguarded_flow(entry, sink, _)`).
//! - `opaque_escape(entry, site, source_kind)`: Entrypoint reaches a dynamic/opaque escape site.
//! - `clone_authz_drift(fn_id, family_hash)`: Sibling omits a barrier present on $\ge 2$ and
//!   $\ge 80\%$ of its clone family.
//! - `boundary_expansion(entry, sink, tier)`: Unratified external-to-Tier-0 unguarded flow relative
//!   to baseline anchor $C_{\text{anchor}}$.
//! - `barrier_mutated(barrier, old_ast_digest, new_ast_digest)`: Zero-new-edge auth-barrier digest
//!   mutation relative to $C_{\text{anchor}}$.
//!
//! Also exports the exact equivalent Soufflé `.dl` program and `.facts` tables via
//! [`DatalogEngine::export_souffle_program`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;

use ironforge_protocol::{
    FlowSourceKind, ObservedEdgeV1, ObservedSinkKind, SbmBarrier, SbmCloneFamily, SbmEntry,
    SbmGuardedFlow, SbmManifestV1, SbmOpaqueEscape, SbmSink, SbmUnguardedFlow, SinkTier,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::error::LedgerError;
use crate::extractor::{ExtractedGraph, TRUST_ZONE_EXTERNAL_OR_MCP};
use crate::{CLONE_AUTHZ_DRIFT_MIN_GUARDED, CLONE_AUTHZ_DRIFT_THRESHOLD_PCT};

/// Default threshold on active sink-carrying nodes (`|S_nodes|`) below or equal to which Phase 2
/// uses factored Sink-Node Backward Bit-Parallel Pull instead of Active-Node Forward Bit-Parallel
/// propagation.
pub const DEFAULT_SINK_PULL_THRESHOLD: usize = 2048;

/// Minimum projected output tuple count at which Phase 3 parallelizes per-entry `String`
/// materialization across CPU cores via `rayon`.
const PARALLEL_MATERIALIZE_TUPLE_THRESHOLD: usize = 8_192;

/// Maximum pre-packed sink bitset matrix words (`65_536 * 8 = 512 KiB`) before falling back to
/// sparse CSR bit-setting during Phase 3 projection.
const MAX_SNODE_SINK_MASK_WORDS: usize = 65_536;

/// Stripe width (`4096` `(entry, barrier)` pairs = `64` `u64` words) for bounded-memory forward
/// fallback propagation when `|S_nodes| > sink_pull_threshold`.
const FORWARD_FALLBACK_STRIPE_PAIRS: usize = 4096;

/// Canonical Soufflé `.dl` program equivalent to the pure-Rust fixed-point solver.
pub const SOUFFLE_PROGRAM_DL: &str = r#"// IRONFORGE Gate 2 — Cumulative N-PR Security-Boundary Ledger (Souffle Datalog)
// Generated deterministically by `ironforge-ledger` (Zero-LLM TCB).

.decl entry(id: symbol, trust_zone: symbol, route: symbol, file: symbol)
.input entry

.decl barrier(id: symbol, kind: symbol, ast_digest: symbol, policy_digest: symbol)
.input barrier

.decl intact_barrier(id: symbol)
.input intact_barrier

.decl sink(id: symbol, tier: symbol, resource: symbol, iac_arn: symbol)
.input sink

.decl entry_handler(entry_id: symbol, node_id: symbol)
.input entry_handler

.decl entry_barrier(entry_id: symbol, barrier_id: symbol)
.input entry_barrier

.decl node_barrier(node_id: symbol, barrier_id: symbol)
.input node_barrier

.decl node_sink(node_id: symbol, sink_id: symbol)
.input node_sink

.decl node_opaque_escape(node_id: symbol, site_id: symbol)
.input node_opaque_escape

.decl call_edge(caller: symbol, callee: symbol)
.input call_edge

.decl observed_call_edge(caller: symbol, callee: symbol)
.input observed_call_edge

.decl observed_edge(entry_id: symbol, sink_id: symbol, untrusted_bypass: number)
.input observed_edge

.decl clone_family(fn_id: symbol, family_hash: symbol, has_barrier: number)
.input clone_family

.decl anchor_unguarded(entry_id: symbol, sink_id: symbol)
.input anchor_unguarded

.decl anchor_barrier(id: symbol, ast_digest: symbol, policy_digest: symbol)
.input anchor_barrier

// Helper barrier predicates
.decl entry_has_intact_barrier(e: symbol)
entry_has_intact_barrier(e) :- entry_barrier(e, b), intact_barrier(b).

.decl node_has_intact_barrier(n: symbol)
node_has_intact_barrier(n) :- node_barrier(n, b), intact_barrier(b).

// Stratum 1: Multi-hop reachability across static call graphs + BULKHEAD runtime edges
.decl reach_any(e: symbol, n: symbol, src: symbol)
reach_any(e, n, "static") :- entry_handler(e, n).
reach_any(e, v, src) :- reach_any(e, u, src), call_edge(u, v).
reach_any(e, v, "otel_runtime") :- reach_any(e, u, _), observed_call_edge(u, v).

.decl reach_unguarded(e: symbol, n: symbol, src: symbol)
reach_unguarded(e, n, "static") :-
    entry_handler(e, n),
    !entry_has_intact_barrier(e),
    !node_has_intact_barrier(n).
reach_unguarded(e, v, src) :-
    reach_unguarded(e, u, src),
    call_edge(u, v),
    !node_has_intact_barrier(v).
reach_unguarded(e, v, "otel_runtime") :-
    reach_unguarded(e, u, _),
    observed_call_edge(u, v),
    !node_has_intact_barrier(v).

.decl reach_via_barrier(e: symbol, b: symbol, n: symbol, src: symbol)
reach_via_barrier(e, b, n, "static") :-
    entry_handler(e, n),
    entry_barrier(e, b),
    intact_barrier(b).
reach_via_barrier(e, b, n, "static") :-
    entry_handler(e, n),
    node_barrier(n, b),
    intact_barrier(b).
reach_via_barrier(e, b, v, src) :-
    reach_unguarded(e, u, src),
    call_edge(u, v),
    node_barrier(v, b),
    intact_barrier(b).
reach_via_barrier(e, b, v, "otel_runtime") :-
    reach_unguarded(e, u, _),
    observed_call_edge(u, v),
    node_barrier(v, b),
    intact_barrier(b).
reach_via_barrier(e, b, v, src) :-
    reach_via_barrier(e, b, u, src),
    call_edge(u, v).
reach_via_barrier(e, b, v, "otel_runtime") :-
    reach_via_barrier(e, b, u, _),
    observed_call_edge(u, v).

// Output 1: All reachable entry -> sink flows
.decl reachable(e: symbol, s: symbol, src: symbol)
.output reachable
reachable(e, s, src) :- reach_any(e, n, src), node_sink(n, s).
reachable(e, s, "otel_runtime") :- observed_edge(e, s, _).

// Output 2: Unguarded flows (at least one path bypasses intact auth barriers)
.decl unguarded_flow(e: symbol, s: symbol, src: symbol)
.output unguarded_flow
unguarded_flow(e, s, src) :- reach_unguarded(e, n, src), node_sink(n, s).
unguarded_flow(e, s, "otel_runtime") :- observed_edge(e, s, 0), !entry_has_intact_barrier(e).
unguarded_flow(e, s, "otel_runtime") :- observed_edge(e, s, 1).

.decl has_unguarded_path(e: symbol, s: symbol)
has_unguarded_path(e, s) :- unguarded_flow(e, s, _).

// Output 3: Guarded flows (all paths dominated by an intact auth barrier)
.decl guarded_flow(e: symbol, b: symbol, s: symbol, src: symbol)
.output guarded_flow
guarded_flow(e, b, s, src) :-
    reach_via_barrier(e, b, n, src),
    node_sink(n, s),
    !has_unguarded_path(e, s).
guarded_flow(e, b, s, "otel_runtime") :-
    observed_edge(e, s, 0),
    entry_barrier(e, b),
    intact_barrier(b),
    !has_unguarded_path(e, s).

// Output 4: Opaque escapes reachable from entrypoints
.decl opaque_escape(e: symbol, site: symbol, src: symbol)
.output opaque_escape
opaque_escape(e, site, src) :- reach_any(e, n, src), node_opaque_escape(n, site).

// Output 5: Cumulative N-PR Trust-Boundary Expansion (defeats 5-PR split backdoors)
.decl boundary_expansion(e: symbol, s: symbol, tier: symbol)
.output boundary_expansion
boundary_expansion(e, s, tier) :-
    entry(e, "EXTERNAL_OR_MCP", _, _),
    sink(s, tier, _, _),
    unguarded_flow(e, s, _),
    !anchor_unguarded(e, s),
    (tier = "TIER0_IAM" ; tier = "TIER0_SECRET" ; tier = "TIER0_EXEC" ; tier = "TIER0_BILLING").

// Output 6: Sibling Clone AuthZ Drift (>=2 and >=80% guarded siblings)
.decl clone_authz_drift(fn_missing: symbol, family_hash: symbol)
.output clone_authz_drift
clone_authz_drift(f_bad, fam) :-
    clone_family(f_bad, fam, 0),
    c_guarded = count : { clone_family(_, fam, 1) },
    c_total = count : { clone_family(_, fam, _) },
    c_guarded >= 2,
    c_guarded * 100 >= c_total * 80.

// Output 7: Zero-New-Edge Barrier Digest Mutation Trigger
.decl barrier_mutated(b: symbol, old_digest: symbol, new_digest: symbol)
.output barrier_mutated
barrier_mutated(b, old_d, new_d) :-
    anchor_barrier(b, old_d, old_p),
    barrier(b, _, new_d, new_p),
    (old_d != new_d ; old_p != new_p).
"#;

/// Reachable entry-to-sink fact `(entry_id, sink_id, source_kind)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachableFact {
    /// Source entrypoint ID.
    pub entry_id: String,
    /// Destination sink ID.
    pub sink_id: String,
    /// Provenance (`static` vs `otel_runtime`).
    pub source_kind: FlowSourceKind,
}

/// Reachable opaque escape fact `(entry_id, site_id, source_kind)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueEscapeFact {
    /// Source entrypoint ID.
    pub entry_id: String,
    /// Opaque escape identifier matching [`SbmOpaqueEscape::id`].
    pub site_id: String,
    /// Provenance (`static` vs `otel_runtime`).
    pub source_kind: FlowSourceKind,
}

/// Derived cumulative boundary expansion `(entry_id, sink_id, tier)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryExpansionFact {
    /// Source external entrypoint ID.
    pub entry_id: String,
    /// Destination Tier-0 sink ID.
    pub sink_id: String,
    /// Tier-0 sink classification.
    pub tier: SinkTier,
}

/// Derived clone AuthZ-drift fact `(fn_missing, family_hash)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CloneDriftFact {
    /// Function ID missing an authorization barrier.
    pub fn_missing: String,
    /// Clone-family BLAKE3 hash.
    pub family_hash: String,
}

/// Derived zero-new-edge barrier mutation fact.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BarrierMutatedFact {
    /// Mutated barrier ID.
    pub barrier_id: String,
    /// Previous anchor AST digest.
    pub old_ast_digest: String,
    /// Candidate AST digest.
    pub new_ast_digest: String,
    /// Previous anchor policy digest.
    pub old_policy_digest: String,
    /// Candidate policy digest.
    pub new_policy_digest: String,
}

/// Complete deterministic output of the pure-Rust fixed-point Datalog engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatalogResult {
    /// Number of semi-naive fixed-point iterations executed to reach convergence.
    pub fixpoint_iterations: usize,
    /// All `reachable(entry, sink, src)` facts.
    pub reachable: Vec<ReachableFact>,
    /// All `guarded_flow(entry, barrier, sink, src)` facts (dominated by intact barriers).
    pub guarded_flows: Vec<SbmGuardedFlow>,
    /// All `unguarded_flow(entry, sink, src)` facts (at least one unbarriered path).
    pub unguarded_flows: Vec<SbmUnguardedFlow>,
    /// All `opaque_escape(entry, site, src)` facts.
    pub opaque_escapes: Vec<OpaqueEscapeFact>,
    /// All `boundary_expansion(entry, sink, tier)` facts against loaded anchor facts.
    pub boundary_expansions: Vec<BoundaryExpansionFact>,
    /// All `clone_authz_drift(fn_missing, family_hash)` facts.
    pub clone_authz_drift: Vec<CloneDriftFact>,
    /// All `barrier_mutated(...)` facts against loaded anchor barriers.
    pub barrier_mutations: Vec<BarrierMutatedFact>,
}

/// Exportable Soufflé `.dl` program and corresponding tab-separated `.facts` tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SouffleExport {
    /// Complete Soufflé Datalog program source (`ironforge_ledger.dl`).
    pub program_dl: String,
    /// Map of `<relation>.facts` filename to tab-separated fact rows.
    pub facts: BTreeMap<String, String>,
}

impl SouffleExport {
    /// Writes `ironforge_ledger.dl` and `<dir>/facts/*.facts` for external Soufflé CI execution.
    pub fn write_to_dir(&self, dir: &Path) -> Result<(), LedgerError> {
        let facts_dir = dir.join("facts");
        fs::create_dir_all(&facts_dir).map_err(|source| LedgerError::Io {
            path: facts_dir.display().to_string(),
            source,
        })?;
        let dl_path = dir.join("ironforge_ledger.dl");
        fs::write(&dl_path, &self.program_dl).map_err(|source| LedgerError::Io {
            path: dl_path.display().to_string(),
            source,
        })?;
        for (file_name, content) in &self.facts {
            let p = facts_dir.join(file_name);
            fs::write(&p, content).map_err(|source| LedgerError::Io {
                path: p.display().to_string(),
                source,
            })?;
        }
        Ok(())
    }
}

/// Evaluates `engine` using an explicit `sink_pull_threshold` governing whether Phase 2 runs
/// Sink-Node Backward Bit-Parallel Pull (`|S_nodes| <= threshold`) or Active-Node Forward
/// Bit-Parallel fallback (`|S_nodes| > threshold`). Both paths produce 100% bit-identical results.
#[must_use]
pub fn evaluate_datalog_with_sink_pull_threshold(
    engine: &DatalogEngine,
    threshold: usize,
) -> DatalogResult {
    engine.evaluate_with_sink_pull_threshold(threshold)
}

/// Pure-Rust deterministic stratified semi-naive fixed-point Datalog engine.
#[derive(Debug, Clone, Default)]
pub struct DatalogEngine {
    entries: BTreeMap<String, SbmEntry>,
    barriers: BTreeMap<String, SbmBarrier>,
    compromised_barriers: BTreeSet<String>,
    sinks: BTreeMap<String, SbmSink>,
    opaque_escape_defs: BTreeMap<String, SbmOpaqueEscape>,
    entry_handlers: BTreeSet<(String, String)>,
    entry_barriers: BTreeSet<(String, String)>,
    node_barriers: BTreeSet<(String, String)>,
    node_sinks: BTreeSet<(String, String)>,
    node_opaque_escapes: BTreeSet<(String, String)>,
    call_edges: BTreeSet<(String, String)>,
    observed_call_edges: BTreeSet<(String, String)>,
    observed_direct_edges: BTreeSet<(String, String, bool)>,
    observed_edges_raw: Vec<ObservedEdgeV1>,
    clone_families: BTreeSet<(String, String, bool)>,
    anchor_unguarded: BTreeSet<(String, String)>,
    anchor_barriers: BTreeMap<String, (String, String)>,
    async_consumers_by_topic: BTreeMap<String, BTreeSet<String>>,
    async_producers_by_topic: BTreeMap<String, BTreeSet<String>>,
}

impl DatalogEngine {
    /// Creates an empty Datalog engine.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads all extracted static relations from an [`ExtractedGraph`].
    pub fn load_extracted_graph(&mut self, graph: &ExtractedGraph) {
        for e in &graph.entries {
            self.add_entry(e.clone());
        }
        for b in &graph.barriers {
            self.add_barrier(b.barrier.clone());
        }
        for s in &graph.sinks {
            self.add_sink(s.sink.clone());
        }
        for esc in &graph.opaque_escapes {
            self.opaque_escape_defs.insert(esc.id.clone(), esc.clone());
        }
        for binding in &graph.entry_bindings {
            self.add_entry_handler(&binding.entry_id, &binding.handler_node_id);
            for bid in &binding.barrier_ids {
                self.add_entry_barrier(&binding.entry_id, bid);
            }
        }
        for func in &graph.functions {
            for bid in &func.attached_barriers {
                self.add_node_barrier(&func.id, bid);
            }
            for sid in &func.direct_sinks {
                self.add_node_sink(&func.id, sid);
            }
            for eid in &func.direct_escapes {
                self.add_node_opaque_escape(&func.id, eid);
            }
            for topic in &func.async_produces {
                let norm = normalize_topic(topic);
                if !norm.is_empty() {
                    self.async_producers_by_topic
                        .entry(norm)
                        .or_default()
                        .insert(func.id.clone());
                }
            }
            for topic in &func.async_consumes {
                let norm = normalize_topic(topic);
                if !norm.is_empty() {
                    self.async_consumers_by_topic
                        .entry(norm)
                        .or_default()
                        .insert(func.id.clone());
                }
            }
        }
        for edge in &graph.call_edges {
            self.add_call_edge(&edge.caller, &edge.callee);
        }
        for (nid, eid) in &graph.node_escapes {
            self.add_node_opaque_escape(nid, eid);
        }
    }

    /// Adds an `entry(id, trust_zone, route, file)` fact.
    pub fn add_entry(&mut self, entry: SbmEntry) {
        self.entries.insert(entry.id.clone(), entry);
    }

    /// Adds a `barrier(id, kind, ast_digest, policy_digest)` fact (intact by default).
    pub fn add_barrier(&mut self, barrier: SbmBarrier) {
        self.barriers.insert(barrier.id.clone(), barrier);
    }

    /// Marks a barrier as compromised/weakened (e.g., failed behavioral probe), excluding it from
    /// `intact_barrier` so flows crossing it become `unguarded_flow`.
    pub fn mark_barrier_compromised(&mut self, barrier_id: impl Into<String>) {
        self.compromised_barriers.insert(barrier_id.into());
    }

    /// Adds a `sink(id, tier, resource, iac_arn)` fact.
    pub fn add_sink(&mut self, sink: SbmSink) {
        self.sinks.insert(sink.id.clone(), sink);
    }

    /// Links an entrypoint to its root handler node: `entry_handler(entry_id, node_id)`.
    pub fn add_entry_handler(&mut self, entry_id: impl Into<String>, node_id: impl Into<String>) {
        self.entry_handlers
            .insert((entry_id.into(), node_id.into()));
    }

    /// Attaches a route-level auth barrier to an entrypoint: `entry_barrier(entry_id, barrier_id)`.
    pub fn add_entry_barrier(
        &mut self,
        entry_id: impl Into<String>,
        barrier_id: impl Into<String>,
    ) {
        self.entry_barriers
            .insert((entry_id.into(), barrier_id.into()));
    }

    /// Attaches an auth barrier to a function node: `node_barrier(node_id, barrier_id)`.
    pub fn add_node_barrier(&mut self, node_id: impl Into<String>, barrier_id: impl Into<String>) {
        self.node_barriers
            .insert((node_id.into(), barrier_id.into()));
    }

    /// Attaches a sink invocation to a function node: `node_sink(node_id, sink_id)`.
    pub fn add_node_sink(&mut self, node_id: impl Into<String>, sink_id: impl Into<String>) {
        self.node_sinks.insert((node_id.into(), sink_id.into()));
    }

    /// Attaches an opaque escape site to a function node: `node_opaque_escape(node_id, site_id)`.
    pub fn add_node_opaque_escape(
        &mut self,
        node_id: impl Into<String>,
        site_id: impl Into<String>,
    ) {
        self.node_opaque_escapes
            .insert((node_id.into(), site_id.into()));
    }

    /// Adds a static call edge: `call_edge(caller, callee)`.
    pub fn add_call_edge(&mut self, caller: impl Into<String>, callee: impl Into<String>) {
        self.call_edges.insert((caller.into(), callee.into()));
    }

    /// Adds a runtime-stitched call edge: `observed_call_edge(caller, callee)`.
    pub fn add_observed_call_edge(&mut self, caller: impl Into<String>, callee: impl Into<String>) {
        self.observed_call_edges
            .insert((caller.into(), callee.into()));
    }

    /// Loads clone-family membership facts (`clone_family(fn_id, family_hash, has_barrier)`).
    pub fn load_clone_families(&mut self, families: &[SbmCloneFamily]) {
        for cf in families {
            self.clone_families
                .insert((cf.fn_id.clone(), cf.family_hash.clone(), cf.has_barrier));
        }
    }

    /// Loads ratified baseline anchor facts from $C_{\text{anchor}}$'s [`SbmManifestV1`] so the
    /// Datalog engine directly computes `boundary_expansion` and `barrier_mutated`.
    pub fn load_anchor_manifest(&mut self, anchor: &SbmManifestV1) {
        for uf in &anchor.unguarded_flows {
            self.anchor_unguarded
                .insert((uf.entry_id.clone(), uf.sink_id.clone()));
        }
        for b in &anchor.barriers {
            self.anchor_barriers.insert(
                b.id.clone(),
                (b.ast_digest.clone(), b.policy_digest.clone()),
            );
        }
    }

    /// Folds an external [`SbmManifestV1`] (e.g., `CAISSON` AST-extracted C/C++ LangSec guards
    /// and C7 WASI declassifiers) directly into the Datalog EDB so fixed-point reachability,
    /// stratified barrier dominance, Soufflé `.dl`/`.facts` export, and cumulative delta
    /// evaluation treat external boundary facts identically to natively extracted code.
    pub fn ingest_external_sbm(&mut self, external: &SbmManifestV1) -> Result<(), LedgerError> {
        external.validate()?;

        for entry in &external.entries {
            self.entries
                .entry(entry.id.clone())
                .or_insert_with(|| entry.clone());
        }
        for barrier in &external.barriers {
            self.barriers
                .entry(barrier.id.clone())
                .or_insert_with(|| barrier.clone());
        }
        for sink in &external.sinks {
            self.sinks
                .entry(sink.id.clone())
                .or_insert_with(|| sink.clone());
        }
        for esc in &external.opaque_escapes {
            self.opaque_escape_defs
                .entry(esc.id.clone())
                .or_insert_with(|| esc.clone());
        }
        if !external.clone_families.is_empty() {
            self.load_clone_families(&external.clone_families);
        }
        if !external.observed_edges.is_empty() {
            self.ingest_observed_edges(&external.observed_edges)?;
        }

        for gf in &external.guarded_flows {
            let node_id = format!(
                "ext_sbm::guarded::{}::{}::{}",
                gf.entry_id, gf.barrier_id, gf.sink_id
            );
            match gf.source_kind {
                FlowSourceKind::Static => {
                    self.add_entry_handler(&gf.entry_id, &node_id);
                    self.add_node_barrier(&node_id, &gf.barrier_id);
                    self.add_node_sink(&node_id, &gf.sink_id);
                }
                FlowSourceKind::OtelRuntime => {
                    let src_node = format!("ext_sbm::entry::{}", gf.entry_id);
                    self.add_entry_handler(&gf.entry_id, &src_node);
                    self.add_observed_call_edge(&src_node, &node_id);
                    self.add_node_barrier(&node_id, &gf.barrier_id);
                    self.add_node_sink(&node_id, &gf.sink_id);
                }
            }
        }

        for uf in &external.unguarded_flows {
            match uf.source_kind {
                FlowSourceKind::Static => {
                    let node_id = format!("ext_sbm::unguarded::{}::{}", uf.entry_id, uf.sink_id);
                    self.add_entry_handler(&uf.entry_id, &node_id);
                    self.add_node_sink(&node_id, &uf.sink_id);
                }
                FlowSourceKind::OtelRuntime => {
                    self.observed_direct_edges.insert((
                        uf.entry_id.clone(),
                        uf.sink_id.clone(),
                        true,
                    ));
                }
            }
        }

        Ok(())
    }

    /// Ingests and stitches `BULKHEAD` runtime [`ObservedEdgeV1`] telemetry into the Datalog EDB,
    /// closing async Kafka/Redis/NATS queue and dynamic-reflection static blind spots!
    ///
    /// Returns an error if any [`ObservedEdgeV1`] fails protocol validation.
    pub fn ingest_observed_edges(&mut self, edges: &[ObservedEdgeV1]) -> Result<(), LedgerError> {
        for edge in edges {
            edge.validate()?;
            if !self.observed_edges_raw.contains(edge) {
                self.observed_edges_raw.push(edge.clone());
            }

            // 1. Resolve or synthesize source entry ID from `source_entry_hint` / `source_proc`
            let entry_id = self.resolve_or_synth_entry_for_observed_edge(edge);

            // 2. If `AsyncBus`, stitch runtime call edges to any static consumers subscribed to
            //    this topic/queue URI!
            let mut stitched_async_consumers = false;
            if edge.sink_kind == ObservedSinkKind::AsyncBus {
                let topic_key = normalize_topic(&edge.sink_uri);
                let mut matching_consumers = BTreeSet::new();
                if !topic_key.is_empty() {
                    for (ctopic, cnodes) in &self.async_consumers_by_topic {
                        if !ctopic.is_empty()
                            && (topic_key == *ctopic
                                || topic_key.ends_with(&format!("/{ctopic}"))
                                || ctopic.ends_with(&format!("/{topic_key}")))
                        {
                            matching_consumers.extend(cnodes.iter().cloned());
                        }
                    }
                }
                if !matching_consumers.is_empty() {
                    stitched_async_consumers = true;
                    let bus_node = format!("bus::{}", edge.sink_uri);
                    let entry_nodes: Vec<String> = self
                        .entry_handlers
                        .iter()
                        .filter(|(e, _)| e == &entry_id)
                        .map(|(_, n)| n.clone())
                        .collect();
                    let sources = if entry_nodes.is_empty() {
                        let synth = format!("node::{entry_id}");
                        self.add_entry_handler(&entry_id, &synth);
                        vec![synth]
                    } else {
                        entry_nodes
                    };
                    for src_node in sources {
                        self.add_observed_call_edge(&src_node, &bus_node);
                    }
                    for consumer_node in matching_consumers {
                        self.add_observed_call_edge(&bus_node, &consumer_node);
                    }
                }
            }

            // 3. Also stitch direct observed edge to matching or synthesized sink (if direct sink
            //    or no async consumer matched, or sink itself is a Tier-0 resource).
            let sink_id = self.resolve_or_synth_sink_for_observed_edge(edge);
            let untrusted_bypass = !edge.matches_bundle_baseline && ((edge.taint_i & 0x8008) != 0);
            if !stitched_async_consumers
                || self.sinks.get(&sink_id).is_some_and(|s| s.tier.is_tier0())
            {
                self.observed_direct_edges
                    .insert((entry_id, sink_id, untrusted_bypass));
            }
        }
        // Keep `observed_edges_raw` deterministically ordered regardless of telemetry arrival order.
        self.observed_edges_raw.sort_by(|a, b| {
            a.trace_id
                .cmp(&b.trace_id)
                .then_with(|| a.source_proc.cmp(&b.source_proc))
                .then_with(|| a.sink_uri.cmp(&b.sink_uri))
                .then_with(|| a.observed_at_ms.cmp(&b.observed_at_ms))
                .then_with(|| a.source_entry_hint.cmp(&b.source_entry_hint))
                .then_with(|| a.count.cmp(&b.count))
        });
        Ok(())
    }

    fn resolve_or_synth_entry_for_observed_edge(&mut self, edge: &ObservedEdgeV1) -> String {
        let clean_hint = edge
            .source_entry_hint
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty());

        if let Some(hint) = clean_hint {
            if let Some((id, _)) = self
                .entries
                .iter()
                .find(|(id, e)| id.as_str() == hint || e.route.eq_ignore_ascii_case(hint))
            {
                return id.clone();
            }
            let hint_path = hint.split_once(' ').map(|(_, p)| p);
            if let Some((id, _)) = self.entries.iter().find(|(_, e)| {
                let entry_path = e.route.split_once(' ').map(|(_, p)| p);
                entry_path.is_some_and(|ep| ep == hint)
                    || hint_path.is_some_and(|hp| hp == e.route.as_str())
            }) {
                return id.clone();
            }
        }

        let route = clean_hint
            .map(str::to_string)
            .unwrap_or_else(|| format!("PROC {}", edge.source_proc));
        let synth_id = format!(
            "entry::runtime::{}",
            route
                .chars()
                .map(
                    |c| if c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-') {
                        c
                    } else {
                        '_'
                    }
                )
                .collect::<String>()
        );
        self.entries
            .entry(synth_id.clone())
            .or_insert_with(|| SbmEntry {
                id: synth_id.clone(),
                trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                route,
                file: edge.source_proc.clone(),
            });
        synth_id
    }

    fn resolve_or_synth_sink_for_observed_edge(&mut self, edge: &ObservedEdgeV1) -> String {
        if let Some((id, _)) = self.sinks.iter().find(|(_, s)| {
            s.resource == edge.sink_uri || (!s.iac_arn.is_empty() && s.iac_arn == edge.sink_uri)
        }) {
            return id.clone();
        }
        let tier = infer_sink_tier_from_observed_edge(edge);
        let sink_id = format!(
            "sink::runtime::{}",
            edge.sink_uri
                .chars()
                .map(
                    |c| if c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | ':') {
                        c
                    } else {
                        '_'
                    }
                )
                .collect::<String>()
        );
        self.sinks
            .entry(sink_id.clone())
            .or_insert_with(|| SbmSink {
                id: sink_id.clone(),
                tier,
                resource: edge.sink_uri.clone(),
                iac_arn: String::new(),
            });
        sink_id
    }

    /// Executes the stratified bottom-up semi-naive fixed-point Datalog evaluation using flat CSR
    /// tables, active-subgraph pruning, node-major bit-parallel `u64` propagation, factored
    /// post-barrier sink-node pull, and canonical bitset projection.
    #[must_use]
    pub fn evaluate(&self) -> DatalogResult {
        self.evaluate_with_sink_pull_threshold(DEFAULT_SINK_PULL_THRESHOLD)
    }

    /// Evaluates the Datalog program with an explicit `sink_pull_threshold` controlling whether
    /// Phase 2 uses Sink-Node Backward Bit-Parallel Pull (`|S_nodes| <= sink_pull_threshold`) or
    /// striped Active-Node Forward Bit-Parallel fallback (`|S_nodes| > sink_pull_threshold`).
    #[must_use]
    pub fn evaluate_with_sink_pull_threshold(&self, sink_pull_threshold: usize) -> DatalogResult {
        const SEED_STATIC: u8 = 1;
        const SEED_OTEL: u8 = 2;

        // ---------------------------------------------------------------------
        // Step 0: Single-Pass Lexicographic Symbol Table (`sort_unstable + dedup`)
        // ---------------------------------------------------------------------
        let est_raw_syms = self
            .entries
            .len()
            .saturating_add(self.barriers.len())
            .saturating_add(self.sinks.len())
            .saturating_add(self.entry_handlers.len().saturating_mul(2))
            .saturating_add(self.entry_barriers.len().saturating_mul(2))
            .saturating_add(self.node_barriers.len().saturating_mul(2))
            .saturating_add(self.node_sinks.len().saturating_mul(2))
            .saturating_add(self.node_opaque_escapes.len().saturating_mul(2))
            .saturating_add(self.call_edges.len().saturating_mul(2))
            .saturating_add(self.observed_call_edges.len().saturating_mul(2))
            .saturating_add(self.observed_direct_edges.len().saturating_mul(2));

        let mut sym_builder: Vec<&str> = Vec::with_capacity(est_raw_syms);
        for id in self.entries.keys() {
            sym_builder.push(id.as_str());
        }
        for id in self.barriers.keys() {
            sym_builder.push(id.as_str());
        }
        for id in self.sinks.keys() {
            sym_builder.push(id.as_str());
        }
        for (e, n) in &self.entry_handlers {
            sym_builder.push(e.as_str());
            sym_builder.push(n.as_str());
        }
        for (e, b) in &self.entry_barriers {
            sym_builder.push(e.as_str());
            sym_builder.push(b.as_str());
        }
        for (n, b) in &self.node_barriers {
            sym_builder.push(n.as_str());
            sym_builder.push(b.as_str());
        }
        for (n, s) in &self.node_sinks {
            sym_builder.push(n.as_str());
            sym_builder.push(s.as_str());
        }
        for (n, site) in &self.node_opaque_escapes {
            sym_builder.push(n.as_str());
            sym_builder.push(site.as_str());
        }
        for (u, v) in &self.call_edges {
            sym_builder.push(u.as_str());
            sym_builder.push(v.as_str());
        }
        for (u, v) in &self.observed_call_edges {
            sym_builder.push(u.as_str());
            sym_builder.push(v.as_str());
        }
        for (e, s, _) in &self.observed_direct_edges {
            sym_builder.push(e.as_str());
            sym_builder.push(s.as_str());
        }

        let sym = SymbolTable::from_unsorted(sym_builder);
        let num_syms = sym.len();

        // Derive `clone_authz_drift` and `barrier_mutated` independently of graph reachability.
        let clone_drift = self.derive_clone_drift();
        let barrier_mutations = self.derive_barrier_mutations();

        if self.entry_handlers.is_empty() && self.observed_direct_edges.is_empty() {
            return DatalogResult {
                fixpoint_iterations: 0,
                reachable: Vec::new(),
                guarded_flows: Vec::new(),
                unguarded_flows: Vec::new(),
                opaque_escapes: Vec::new(),
                boundary_expansions: Vec::new(),
                clone_authz_drift: clone_drift,
                barrier_mutations,
            };
        }

        // Build global static & runtime FlatCsrs for active-subgraph BFS pruning.
        let mut static_pairs: Vec<(u32, u32)> = Vec::with_capacity(self.call_edges.len());
        for (u, v) in &self.call_edges {
            if let (Some(uid), Some(vid)) = (sym.get(u.as_str()), sym.get(v.as_str())) {
                static_pairs.push((uid, vid));
            }
        }
        let global_static_adj = FlatCsr::from_pairs(num_syms, &static_pairs);

        let mut runtime_pairs: Vec<(u32, u32)> = Vec::with_capacity(self.observed_call_edges.len());
        for (u, v) in &self.observed_call_edges {
            if let (Some(uid), Some(vid)) = (sym.get(u.as_str()), sym.get(v.as_str())) {
                runtime_pairs.push((uid, vid));
            }
        }
        let global_runtime_adj = FlatCsr::from_pairs(num_syms, &runtime_pairs);

        // Intact barriers = declared barriers minus compromised barriers.
        let mut is_intact_barrier = vec![false; num_syms];
        for b in self.barriers.keys() {
            if !self.compromised_barriers.contains(b.as_str()) {
                if let Some(bid) = sym.get(b.as_str()) {
                    if let Some(slot) = is_intact_barrier.get_mut(bid as usize) {
                        *slot = true;
                    }
                }
            }
        }

        // Intern `entry_handlers` pairs `(eid, nid)`.
        let mut entry_handler_sym_pairs: Vec<(u32, u32)> =
            Vec::with_capacity(self.entry_handlers.len());
        for (e, n) in &self.entry_handlers {
            if let (Some(eid), Some(nid)) = (sym.get(e.as_str()), sym.get(n.as_str())) {
                entry_handler_sym_pairs.push((eid, nid));
            }
        }

        // Intern `observed_direct_edges` triples `(eid, sid, untrusted_bypass)`.
        let mut observed_direct_ids: Vec<(u32, u32, bool)> =
            Vec::with_capacity(self.observed_direct_edges.len());
        for (e, s, untrusted_bypass) in &self.observed_direct_edges {
            if let (Some(eid), Some(sid)) = (sym.get(e.as_str()), sym.get(s.as_str())) {
                observed_direct_ids.push((eid, sid, *untrusted_bypass));
            }
        }

        // ---------------------------------------------------------------------
        // Phase 0: Active-Subgraph Pruning (BFS from `entry_handler` roots)
        // ---------------------------------------------------------------------
        let mut sym_to_active = vec![u32::MAX; num_syms];
        let mut active_to_sym: Vec<u32> = Vec::new();
        for &(_, nid) in &entry_handler_sym_pairs {
            let n_idx = nid as usize;
            if sym_to_active.get(n_idx).copied() == Some(u32::MAX) {
                let aid = active_to_sym.len() as u32;
                sym_to_active[n_idx] = aid;
                active_to_sym.push(nid);
            }
        }

        let mut bfs_head = 0usize;
        while bfs_head < active_to_sym.len() {
            let u_sym = active_to_sym[bfs_head];
            bfs_head += 1;
            for &v_sym in global_static_adj
                .slice(u_sym)
                .iter()
                .chain(global_runtime_adj.slice(u_sym).iter())
            {
                let v_idx = v_sym as usize;
                if sym_to_active.get(v_idx).copied() == Some(u32::MAX) {
                    let aid = active_to_sym.len() as u32;
                    sym_to_active[v_idx] = aid;
                    active_to_sym.push(v_sym);
                }
            }
        }
        let num_active_nodes = active_to_sym.len();

        // Build compact active-subgraph CSRs (zero memory spent on unreachable nodes!).
        let mut active_static_pairs: Vec<(u32, u32)> = Vec::new();
        let mut active_runtime_pairs: Vec<(u32, u32)> = Vec::new();
        for (u_aid, &u_sym) in active_to_sym.iter().enumerate() {
            let u_aid_u32 = u_aid as u32;
            for &v_sym in global_static_adj.slice(u_sym) {
                let v_aid = sym_to_active[v_sym as usize];
                if v_aid != u32::MAX {
                    active_static_pairs.push((u_aid_u32, v_aid));
                }
            }
            for &v_sym in global_runtime_adj.slice(u_sym) {
                let v_aid = sym_to_active[v_sym as usize];
                if v_aid != u32::MAX {
                    active_runtime_pairs.push((u_aid_u32, v_aid));
                }
            }
        }
        let active_static_adj = FlatCsr::from_pairs(num_active_nodes, &active_static_pairs);
        let active_runtime_adj = FlatCsr::from_pairs(num_active_nodes, &active_runtime_pairs);

        // Active node intact barriers, active node sinks, active node escapes.
        let mut active_node_barrier_pairs: Vec<(u32, u32)> = Vec::new();
        for (n, b) in &self.node_barriers {
            if let (Some(nid), Some(bid)) = (sym.get(n.as_str()), sym.get(b.as_str())) {
                let aid = sym_to_active[nid as usize];
                if aid != u32::MAX && is_intact_barrier[bid as usize] {
                    active_node_barrier_pairs.push((aid, bid));
                }
            }
        }
        let active_node_barriers =
            FlatCsr::from_pairs(num_active_nodes, &active_node_barrier_pairs);

        let mut active_node_sink_pairs: Vec<(u32, u32)> = Vec::new();
        for (n, s) in &self.node_sinks {
            if let (Some(nid), Some(sid)) = (sym.get(n.as_str()), sym.get(s.as_str())) {
                let aid = sym_to_active[nid as usize];
                if aid != u32::MAX {
                    active_node_sink_pairs.push((aid, sid));
                }
            }
        }
        let active_node_sinks = FlatCsr::from_pairs(num_active_nodes, &active_node_sink_pairs);

        let mut active_node_escape_pairs: Vec<(u32, u32)> = Vec::new();
        for (n, site) in &self.node_opaque_escapes {
            if let (Some(nid), Some(site_id)) = (sym.get(n.as_str()), sym.get(site.as_str())) {
                let aid = sym_to_active[nid as usize];
                if aid != u32::MAX {
                    active_node_escape_pairs.push((aid, site_id));
                }
            }
        }
        let active_node_escapes = FlatCsr::from_pairs(num_active_nodes, &active_node_escape_pairs);

        // Compact barrier-node table (`0..num_barrier_nodes`).
        let mut active_to_bnode = vec![u32::MAX; num_active_nodes];
        let mut bnode_to_active: Vec<u32> = Vec::new();
        for (aid, slot) in active_to_bnode.iter_mut().enumerate() {
            if !active_node_barriers.slice(aid as u32).is_empty() {
                *slot = bnode_to_active.len() as u32;
                bnode_to_active.push(aid as u32);
            }
        }
        let num_barrier_nodes = bnode_to_active.len();

        // Compact active-sink-node table (`0..num_active_sink_nodes`).
        let mut active_sink_nodes: Vec<u32> = Vec::new();
        for aid in 0..num_active_nodes {
            if !active_node_sinks.slice(aid as u32).is_empty() {
                active_sink_nodes.push(aid as u32);
            }
        }
        let num_active_sink_nodes = active_sink_nodes.len();

        // Compact active-escape-node table (`0..num_active_escape_nodes`).
        let mut active_escape_nodes: Vec<u32> = Vec::new();
        for aid in 0..num_active_nodes {
            if !active_node_escapes.slice(aid as u32).is_empty() {
                active_escape_nodes.push(aid as u32);
            }
        }

        // Canonical sorted `active_entries` (entries present in `entry_handlers`).
        let mut active_entries: Vec<u32> = entry_handler_sym_pairs
            .iter()
            .map(|&(eid, _)| eid)
            .collect();
        active_entries.sort_unstable();
        active_entries.dedup();
        let num_active_entries = active_entries.len();

        // Canonical sorted `proj_entries` = `active_entries ∪ {e | (e, _, _) ∈ observed_direct_ids}`.
        let mut proj_entries: Vec<u32> =
            Vec::with_capacity(num_active_entries + observed_direct_ids.len());
        proj_entries.extend_from_slice(&active_entries);
        for &(eid, _, _) in &observed_direct_ids {
            proj_entries.push(eid);
        }
        proj_entries.sort_unstable();
        proj_entries.dedup();
        let num_proj_entries = proj_entries.len();

        let mut sym_to_active_entry = vec![u32::MAX; num_syms];
        for (idx, &eid) in active_entries.iter().enumerate() {
            sym_to_active_entry[eid as usize] = idx as u32;
        }
        let mut sym_to_proj_entry = vec![u32::MAX; num_syms];
        for (idx, &eid) in proj_entries.iter().enumerate() {
            sym_to_proj_entry[eid as usize] = idx as u32;
        }

        // Entry intact barriers indexed by `proj_entry_idx`.
        let mut entry_intact_barrier_pairs: Vec<(u32, u32)> = Vec::new();
        for (e, b) in &self.entry_barriers {
            if let (Some(eid), Some(bid)) = (sym.get(e.as_str()), sym.get(b.as_str())) {
                let pe_idx = sym_to_proj_entry[eid as usize];
                if pe_idx != u32::MAX && is_intact_barrier[bid as usize] {
                    entry_intact_barrier_pairs.push((pe_idx, bid));
                }
            }
        }
        let entry_intact_barriers_by_pe =
            FlatCsr::from_pairs(num_proj_entries, &entry_intact_barrier_pairs);

        // ---------------------------------------------------------------------
        // Phase 1: Transposed Node-Major Bit-Parallel `u64` Propagation
        // ---------------------------------------------------------------------
        let w_e = num_active_entries.div_ceil(64);
        let mut any_st: Vec<u64> = vec![0u64; num_active_nodes.saturating_mul(w_e)];
        let mut any_ot: Vec<u64> = vec![0u64; num_active_nodes.saturating_mul(w_e)];
        let mut ung_st: Vec<u64> = vec![0u64; num_active_nodes.saturating_mul(w_e)];
        let mut ung_ot: Vec<u64> = vec![0u64; num_active_nodes.saturating_mul(w_e)];
        let mut via_arrival_st: Vec<u64> = vec![0u64; num_barrier_nodes.saturating_mul(w_e)];
        let mut via_arrival_ot: Vec<u64> = vec![0u64; num_barrier_nodes.saturating_mul(w_e)];

        let mut dirty_nodes: Vec<u32> = Vec::with_capacity(num_active_nodes);
        let mut next_dirty: Vec<u32> = Vec::with_capacity(num_active_nodes);
        let mut dirty_bits: Vec<u64> = vec![0u64; num_active_nodes.div_ceil(64)];

        #[inline]
        fn mark_dirty(node: u32, dirty_bits: &mut [u64], list: &mut Vec<u32>) {
            let w = (node as usize) >> 6;
            let m = 1u64 << (node & 63);
            if (dirty_bits[w] & m) == 0 {
                dirty_bits[w] |= m;
                list.push(node);
            }
        }

        // Seed Phase 1 base cases from `entry_handler(e, n)`.
        if num_active_nodes > 0 && w_e > 0 {
            for &(eid, nid) in &entry_handler_sym_pairs {
                let e_idx = sym_to_active_entry[eid as usize];
                let pe_idx = sym_to_proj_entry[eid as usize];
                let aid = sym_to_active[nid as usize];
                if e_idx == u32::MAX || aid == u32::MAX {
                    continue;
                }
                let word_e = (e_idx as usize) >> 6;
                let bit_e = 1u64 << (e_idx & 63);
                let row_off = (aid as usize) * w_e + word_e;

                if (any_st[row_off] & bit_e) == 0 {
                    any_st[row_off] |= bit_e;
                    mark_dirty(aid, &mut dirty_bits, &mut dirty_nodes);
                }

                let bnode = active_to_bnode[aid as usize];
                let e_has_barrier = !entry_intact_barriers_by_pe.slice(pe_idx).is_empty();
                if !e_has_barrier && bnode == u32::MAX && (ung_st[row_off] & bit_e) == 0 {
                    ung_st[row_off] |= bit_e;
                    mark_dirty(aid, &mut dirty_bits, &mut dirty_nodes);
                }

                // Seed 2 (`entry_handler(e, n), node_barrier(n, b), intact_barrier(b)`):
                if bnode != u32::MAX {
                    via_arrival_st[(bnode as usize) * w_e + word_e] |= bit_e;
                }
            }
        }

        // Clear dirty_bits after seeding so `next_dirty` can reuse the same bitset cleanly.
        for &u in &dirty_nodes {
            dirty_bits[(u as usize) >> 6] = 0;
        }

        let mut iterations = 0usize;
        while !dirty_nodes.is_empty() {
            iterations += 1;

            for &u in &dirty_nodes {
                let u_off = (u as usize) * w_e;

                // Static edges `u -> v`
                for &v in active_static_adj.slice(u) {
                    let v_off = (v as usize) * w_e;
                    let mut v_changed = false;

                    for w in 0..w_e {
                        let a_st = any_st[u_off + w];
                        let a_ot = any_ot[u_off + w];
                        let dst_st = &mut any_st[v_off + w];
                        let new_st = *dst_st | a_st;
                        if new_st != *dst_st {
                            *dst_st = new_st;
                            v_changed = true;
                        }
                        let dst_ot = &mut any_ot[v_off + w];
                        let new_ot = *dst_ot | a_ot;
                        if new_ot != *dst_ot {
                            *dst_ot = new_ot;
                            v_changed = true;
                        }
                    }

                    let bnode = active_to_bnode[v as usize];
                    if bnode != u32::MAX {
                        let b_off = (bnode as usize) * w_e;
                        for w in 0..w_e {
                            via_arrival_st[b_off + w] |= ung_st[u_off + w];
                            via_arrival_ot[b_off + w] |= ung_ot[u_off + w];
                        }
                    } else {
                        for w in 0..w_e {
                            let u_st = ung_st[u_off + w];
                            let u_ot = ung_ot[u_off + w];
                            let dst_st = &mut ung_st[v_off + w];
                            let new_st = *dst_st | u_st;
                            if new_st != *dst_st {
                                *dst_st = new_st;
                                v_changed = true;
                            }
                            let dst_ot = &mut ung_ot[v_off + w];
                            let new_ot = *dst_ot | u_ot;
                            if new_ot != *dst_ot {
                                *dst_ot = new_ot;
                                v_changed = true;
                            }
                        }
                    }

                    if v_changed {
                        mark_dirty(v, &mut dirty_bits, &mut next_dirty);
                    }
                }

                // Runtime edges `u -> v` (forces provenance to `otel_runtime`)
                for &v in active_runtime_adj.slice(u) {
                    let v_off = (v as usize) * w_e;
                    let mut v_changed = false;

                    for w in 0..w_e {
                        let a_all = any_st[u_off + w] | any_ot[u_off + w];
                        let dst_ot = &mut any_ot[v_off + w];
                        let new_ot = *dst_ot | a_all;
                        if new_ot != *dst_ot {
                            *dst_ot = new_ot;
                            v_changed = true;
                        }
                    }

                    let bnode = active_to_bnode[v as usize];
                    if bnode != u32::MAX {
                        let b_off = (bnode as usize) * w_e;
                        for w in 0..w_e {
                            via_arrival_ot[b_off + w] |= ung_st[u_off + w] | ung_ot[u_off + w];
                        }
                    } else {
                        for w in 0..w_e {
                            let u_all = ung_st[u_off + w] | ung_ot[u_off + w];
                            let dst_ot = &mut ung_ot[v_off + w];
                            let new_ot = *dst_ot | u_all;
                            if new_ot != *dst_ot {
                                *dst_ot = new_ot;
                                v_changed = true;
                            }
                        }
                    }

                    if v_changed {
                        mark_dirty(v, &mut dirty_bits, &mut next_dirty);
                    }
                }
            }

            for &v in &next_dirty {
                dirty_bits[(v as usize) >> 6] = 0;
            }
            std::mem::swap(&mut dirty_nodes, &mut next_dirty);
            next_dirty.clear();
        }

        // ---------------------------------------------------------------------
        // Phase 2: Factored Post-Barrier Reachability
        //          (Sink-Node Backward Pull if |S_nodes| <= threshold, else
        //           Striped Active-Node Forward Bit-Parallel Fallback)
        // ---------------------------------------------------------------------
        // Collect all `reach_via_barrier` seeds `(active_e_idx, bid, x_aid, s0_mask)`.
        let mut via_seeds: Vec<(u32, u32, u32, u8)> = Vec::new();
        if num_active_sink_nodes > 0 && num_active_entries > 0 {
            // Rule A (Seed 1): `entry_handler(e, x), entry_barrier(e, b), intact_barrier(b)`
            for &(eid, nid) in &entry_handler_sym_pairs {
                let e_idx = sym_to_active_entry[eid as usize];
                let pe_idx = sym_to_proj_entry[eid as usize];
                let x_aid = sym_to_active[nid as usize];
                if e_idx == u32::MAX || x_aid == u32::MAX {
                    continue;
                }
                for &bid in entry_intact_barriers_by_pe.slice(pe_idx) {
                    via_seeds.push((e_idx, bid, x_aid, SEED_STATIC));
                }
            }

            // Rule B (Seeds 2, 3, 4): `via_arrival_{st,ot}[bnode]` x `active_node_barriers[x_aid]`
            for (bnode_idx, &x_aid) in bnode_to_active.iter().enumerate() {
                let b_off = bnode_idx * w_e;
                let node_bs = active_node_barriers.slice(x_aid);
                for w in 0..w_e {
                    let st_word = via_arrival_st[b_off + w];
                    let ot_word = via_arrival_ot[b_off + w];
                    let mut combined = st_word | ot_word;
                    while combined != 0 {
                        let tz = combined.trailing_zeros();
                        let mask = 1u64 << tz;
                        combined &= combined - 1;
                        let e_idx = ((w << 6) as u32) + tz;
                        let mut s0 = 0u8;
                        if (st_word & mask) != 0 {
                            s0 |= SEED_STATIC;
                        }
                        if (ot_word & mask) != 0 {
                            s0 |= SEED_OTEL;
                        }
                        for &bid in node_bs {
                            via_seeds.push((e_idx, bid, x_aid, s0));
                        }
                    }
                }
            }
        }

        // Sort & coalesce duplicate `(active_e_idx, bid, x_aid)` seeds.
        via_seeds.sort_unstable_by_key(|&(e_idx, bid, x_aid, _)| (e_idx, bid, x_aid));
        if !via_seeds.is_empty() {
            let mut write = 0usize;
            for read in 1..via_seeds.len() {
                if via_seeds[read].0 == via_seeds[write].0
                    && via_seeds[read].1 == via_seeds[write].1
                    && via_seeds[read].2 == via_seeds[write].2
                {
                    via_seeds[write].3 |= via_seeds[read].3;
                } else {
                    write += 1;
                    via_seeds[write] = via_seeds[read];
                }
            }
            via_seeds.truncate(write + 1);
        }

        // Group contiguous `(active_e_idx, bid)` slices in canonical sorted order.
        struct EbSeedGroup {
            bid: u32,
            seed_start: usize,
            seed_end: usize,
        }
        let mut eb_groups: Vec<EbSeedGroup> = Vec::new();
        let mut eb_range_by_active_entry: Vec<(usize, usize)> = vec![(0, 0); num_active_entries];
        {
            let mut idx = 0usize;
            while idx < via_seeds.len() {
                let (e_idx, bid, _, _) = via_seeds[idx];
                let start = idx;
                idx += 1;
                while idx < via_seeds.len() && via_seeds[idx].0 == e_idx && via_seeds[idx].1 == bid
                {
                    idx += 1;
                }
                let group_idx = eb_groups.len();
                eb_groups.push(EbSeedGroup {
                    bid,
                    seed_start: start,
                    seed_end: idx,
                });
                let range = &mut eb_range_by_active_entry[e_idx as usize];
                if range.0 == range.1 {
                    *range = (group_idx, group_idx + 1);
                } else {
                    range.1 = group_idx + 1;
                }
            }
        }

        enum Phase2Reached {
            Empty,
            DenseSinkNodeMasks {
                w_s: usize,
                st: Vec<u64>,
                ot: Vec<u64>,
            },
            SparseSinkNodeLists {
                st: Vec<Vec<u32>>,
                ot: Vec<Vec<u32>>,
            },
        }

        let phase2_reached = if eb_groups.is_empty() || num_active_sink_nodes == 0 {
            Phase2Reached::Empty
        } else if num_active_sink_nodes <= sink_pull_threshold {
            // Path 2A: Sink-Node Backward Bit-Parallel Pull (`|S_nodes| <= sink_pull_threshold`)
            let w_s = num_active_sink_nodes.div_ceil(64);
            let mut rev_static_pairs: Vec<(u32, u32)> =
                Vec::with_capacity(active_static_pairs.len());
            for &(u, v) in &active_static_pairs {
                rev_static_pairs.push((v, u));
            }
            let rev_static_adj = FlatCsr::from_pairs(num_active_nodes, &rev_static_pairs);

            let mut rev_runtime_pairs: Vec<(u32, u32)> =
                Vec::with_capacity(active_runtime_pairs.len());
            for &(u, v) in &active_runtime_pairs {
                rev_runtime_pairs.push((v, u));
            }
            let rev_runtime_adj = FlatCsr::from_pairs(num_active_nodes, &rev_runtime_pairs);

            let mut can_reach_sink_st = vec![0u64; num_active_nodes.saturating_mul(w_s)];
            let mut can_reach_sink_ot = vec![0u64; num_active_nodes.saturating_mul(w_s)];

            dirty_nodes.clear();
            next_dirty.clear();
            for (s_node_idx, &s_aid) in active_sink_nodes.iter().enumerate() {
                let sw = s_node_idx >> 6;
                let sm = 1u64 << (s_node_idx & 63);
                can_reach_sink_st[(s_aid as usize) * w_s + sw] |= sm;
                mark_dirty(s_aid, &mut dirty_bits, &mut dirty_nodes);
            }
            for &v in &dirty_nodes {
                dirty_bits[(v as usize) >> 6] = 0;
            }

            while !dirty_nodes.is_empty() {
                for &v in &dirty_nodes {
                    let v_off = (v as usize) * w_s;

                    for &u in rev_static_adj.slice(v) {
                        let u_off = (u as usize) * w_s;
                        let mut changed = false;
                        for w in 0..w_s {
                            let st_v = can_reach_sink_st[v_off + w];
                            let ot_v = can_reach_sink_ot[v_off + w];
                            let dst_st = &mut can_reach_sink_st[u_off + w];
                            let n_st = *dst_st | st_v;
                            if n_st != *dst_st {
                                *dst_st = n_st;
                                changed = true;
                            }
                            let dst_ot = &mut can_reach_sink_ot[u_off + w];
                            let n_ot = *dst_ot | ot_v;
                            if n_ot != *dst_ot {
                                *dst_ot = n_ot;
                                changed = true;
                            }
                        }
                        if changed {
                            mark_dirty(u, &mut dirty_bits, &mut next_dirty);
                        }
                    }

                    for &u in rev_runtime_adj.slice(v) {
                        let u_off = (u as usize) * w_s;
                        let mut changed = false;
                        for w in 0..w_s {
                            let all_v = can_reach_sink_st[v_off + w] | can_reach_sink_ot[v_off + w];
                            let dst_ot = &mut can_reach_sink_ot[u_off + w];
                            let n_ot = *dst_ot | all_v;
                            if n_ot != *dst_ot {
                                *dst_ot = n_ot;
                                changed = true;
                            }
                        }
                        if changed {
                            mark_dirty(u, &mut dirty_bits, &mut next_dirty);
                        }
                    }
                }
                for &u in &next_dirty {
                    dirty_bits[(u as usize) >> 6] = 0;
                }
                std::mem::swap(&mut dirty_nodes, &mut next_dirty);
                next_dirty.clear();
            }

            let num_eb = eb_groups.len();
            let mut eb_st = vec![0u64; num_eb.saturating_mul(w_s)];
            let mut eb_ot = vec![0u64; num_eb.saturating_mul(w_s)];
            for (g_idx, grp) in eb_groups.iter().enumerate() {
                let g_off = g_idx * w_s;
                for &(_, _, x_aid, s0) in &via_seeds[grp.seed_start..grp.seed_end] {
                    let x_off = (x_aid as usize) * w_s;
                    if (s0 & SEED_STATIC) != 0 {
                        for w in 0..w_s {
                            eb_st[g_off + w] |= can_reach_sink_st[x_off + w];
                            eb_ot[g_off + w] |= can_reach_sink_ot[x_off + w];
                        }
                    }
                    if (s0 & SEED_OTEL) != 0 {
                        for w in 0..w_s {
                            eb_ot[g_off + w] |=
                                can_reach_sink_st[x_off + w] | can_reach_sink_ot[x_off + w];
                        }
                    }
                }
            }

            Phase2Reached::DenseSinkNodeMasks {
                w_s,
                st: eb_st,
                ot: eb_ot,
            }
        } else {
            // Path 2B: Striped Active-Node Forward Bit-Parallel Fallback (`|S_nodes| > threshold`)
            let num_eb = eb_groups.len();
            let mut eb_snodes_st: Vec<Vec<u32>> = vec![Vec::new(); num_eb];
            let mut eb_snodes_ot: Vec<Vec<u32>> = vec![Vec::new(); num_eb];

            let mut stripe_start = 0usize;
            while stripe_start < num_eb {
                let stripe_end = (stripe_start + FORWARD_FALLBACK_STRIPE_PAIRS).min(num_eb);
                let stripe_len = stripe_end - stripe_start;
                let w_p = stripe_len.div_ceil(64);

                let mut via_st = vec![0u64; num_active_nodes.saturating_mul(w_p)];
                let mut via_ot = vec![0u64; num_active_nodes.saturating_mul(w_p)];

                dirty_nodes.clear();
                next_dirty.clear();
                for (local_p, grp) in eb_groups[stripe_start..stripe_end].iter().enumerate() {
                    let pw = local_p >> 6;
                    let pm = 1u64 << (local_p & 63);
                    for &(_, _, x_aid, s0) in &via_seeds[grp.seed_start..grp.seed_end] {
                        let off = (x_aid as usize) * w_p + pw;
                        let mut changed = false;
                        if (s0 & SEED_STATIC) != 0 && (via_st[off] & pm) == 0 {
                            via_st[off] |= pm;
                            changed = true;
                        }
                        if (s0 & SEED_OTEL) != 0 && (via_ot[off] & pm) == 0 {
                            via_ot[off] |= pm;
                            changed = true;
                        }
                        if changed {
                            mark_dirty(x_aid, &mut dirty_bits, &mut dirty_nodes);
                        }
                    }
                }
                for &u in &dirty_nodes {
                    dirty_bits[(u as usize) >> 6] = 0;
                }

                while !dirty_nodes.is_empty() {
                    for &u in &dirty_nodes {
                        let u_off = (u as usize) * w_p;

                        for &v in active_static_adj.slice(u) {
                            let v_off = (v as usize) * w_p;
                            let mut changed = false;
                            for w in 0..w_p {
                                let st_u = via_st[u_off + w];
                                let ot_u = via_ot[u_off + w];
                                let dst_st = &mut via_st[v_off + w];
                                let n_st = *dst_st | st_u;
                                if n_st != *dst_st {
                                    *dst_st = n_st;
                                    changed = true;
                                }
                                let dst_ot = &mut via_ot[v_off + w];
                                let n_ot = *dst_ot | ot_u;
                                if n_ot != *dst_ot {
                                    *dst_ot = n_ot;
                                    changed = true;
                                }
                            }
                            if changed {
                                mark_dirty(v, &mut dirty_bits, &mut next_dirty);
                            }
                        }

                        for &v in active_runtime_adj.slice(u) {
                            let v_off = (v as usize) * w_p;
                            let mut changed = false;
                            for w in 0..w_p {
                                let all_u = via_st[u_off + w] | via_ot[u_off + w];
                                let dst_ot = &mut via_ot[v_off + w];
                                let n_ot = *dst_ot | all_u;
                                if n_ot != *dst_ot {
                                    *dst_ot = n_ot;
                                    changed = true;
                                }
                            }
                            if changed {
                                mark_dirty(v, &mut dirty_bits, &mut next_dirty);
                            }
                        }
                    }

                    for &v in &next_dirty {
                        dirty_bits[(v as usize) >> 6] = 0;
                    }
                    std::mem::swap(&mut dirty_nodes, &mut next_dirty);
                    next_dirty.clear();
                }

                // Project reached `(e, b)` pairs at every active sink node.
                for (s_node_idx, &s_aid) in active_sink_nodes.iter().enumerate() {
                    let s_off = (s_aid as usize) * w_p;
                    let s_node_u32 = s_node_idx as u32;
                    for w in 0..w_p {
                        let mut st_word = via_st[s_off + w];
                        while st_word != 0 {
                            let tz = st_word.trailing_zeros() as usize;
                            st_word &= st_word - 1;
                            let p_global = stripe_start + (w << 6) + tz;
                            eb_snodes_st[p_global].push(s_node_u32);
                        }
                        let mut ot_word = via_ot[s_off + w];
                        while ot_word != 0 {
                            let tz = ot_word.trailing_zeros() as usize;
                            ot_word &= ot_word - 1;
                            let p_global = stripe_start + (w << 6) + tz;
                            eb_snodes_ot[p_global].push(s_node_u32);
                        }
                    }
                }

                stripe_start = stripe_end;
            }

            Phase2Reached::SparseSinkNodeLists {
                st: eb_snodes_st,
                ot: eb_snodes_ot,
            }
        };

        // ---------------------------------------------------------------------
        // Phase 3: Zero-HashSet, Zero-Sort Canonical Bitset Projection &
        //          Conditional Parallel Materialization
        // ---------------------------------------------------------------------
        // Canonical sorted `proj_sinks` = all sinks on active sink nodes ∪ observed direct sinks.
        let mut proj_sinks: Vec<u32> =
            Vec::with_capacity(active_node_sink_pairs.len() + observed_direct_ids.len());
        for &(_, sid) in &active_node_sink_pairs {
            proj_sinks.push(sid);
        }
        for &(_, sid, _) in &observed_direct_ids {
            proj_sinks.push(sid);
        }
        proj_sinks.sort_unstable();
        proj_sinks.dedup();
        let num_proj_sinks = proj_sinks.len();
        let w_k = num_proj_sinks.div_ceil(64);

        let mut sym_to_proj_sink = vec![u32::MAX; num_syms];
        for (sk_idx, &sid) in proj_sinks.iter().enumerate() {
            sym_to_proj_sink[sid as usize] = sk_idx as u32;
        }

        // Pre-pack per-sink-node sink bitmasks when small, else sparse CSR of `sk_idx`.
        let use_dense_snode_masks =
            w_k > 0 && num_active_sink_nodes.saturating_mul(w_k) <= MAX_SNODE_SINK_MASK_WORDS;
        let mut snode_sink_masks: Vec<u64> = if use_dense_snode_masks {
            vec![0u64; num_active_sink_nodes.saturating_mul(w_k)]
        } else {
            Vec::new()
        };
        let mut snode_sink_idx_pairs: Vec<(u32, u32)> = if use_dense_snode_masks {
            Vec::new()
        } else {
            Vec::with_capacity(active_node_sink_pairs.len())
        };

        for (s_node_idx, &s_aid) in active_sink_nodes.iter().enumerate() {
            if use_dense_snode_masks {
                let off = s_node_idx * w_k;
                for &sid in active_node_sinks.slice(s_aid) {
                    let sk = sym_to_proj_sink[sid as usize] as usize;
                    snode_sink_masks[off + (sk >> 6)] |= 1u64 << (sk & 63);
                }
            } else {
                let s_u32 = s_node_idx as u32;
                for &sid in active_node_sinks.slice(s_aid) {
                    let sk = sym_to_proj_sink[sid as usize];
                    snode_sink_idx_pairs.push((s_u32, sk));
                }
            }
        }
        let snode_sink_csr = if use_dense_snode_masks {
            FlatCsr::empty()
        } else {
            FlatCsr::from_pairs(num_active_sink_nodes, &snode_sink_idx_pairs)
        };

        // Canonical sorted `proj_escapes`.
        let mut proj_escapes: Vec<u32> = active_node_escape_pairs
            .iter()
            .map(|&(_, site_id)| site_id)
            .collect();
        proj_escapes.sort_unstable();
        proj_escapes.dedup();
        let num_proj_escapes = proj_escapes.len();
        let w_esc = num_proj_escapes.div_ceil(64);

        let mut sym_to_proj_escape = vec![u32::MAX; num_syms];
        for (esc_idx, &site_id) in proj_escapes.iter().enumerate() {
            sym_to_proj_escape[site_id as usize] = esc_idx as u32;
        }
        let mut enode_escape_pairs: Vec<(u32, u32)> =
            Vec::with_capacity(active_node_escape_pairs.len());
        for (e_node_idx, &e_aid) in active_escape_nodes.iter().enumerate() {
            let en_u32 = e_node_idx as u32;
            for &site_id in active_node_escapes.slice(e_aid) {
                let esc_idx = sym_to_proj_escape[site_id as usize];
                enode_escape_pairs.push((en_u32, esc_idx));
            }
        }
        let enode_escape_csr = FlatCsr::from_pairs(active_escape_nodes.len(), &enode_escape_pairs);

        // Per-`pe_idx` metadata: `is_external_pe`, `obs_direct` (packed `(sk_idx << 1) | bypass`),
        // `anchor_ung_by_pe`.
        let mut is_external_pe = vec![false; num_proj_entries];
        for (id, entry) in &self.entries {
            if entry.trust_zone == TRUST_ZONE_EXTERNAL_OR_MCP {
                if let Some(eid) = sym.get(id.as_str()) {
                    let pe_idx = sym_to_proj_entry[eid as usize];
                    if pe_idx != u32::MAX {
                        is_external_pe[pe_idx as usize] = true;
                    }
                }
            }
        }

        let mut proj_sink_tier0: Vec<Option<SinkTier>> = vec![None; num_proj_sinks];
        for (id, sink) in &self.sinks {
            if sink.tier.is_tier0() {
                if let Some(sid) = sym.get(id.as_str()) {
                    let sk = sym_to_proj_sink[sid as usize];
                    if sk != u32::MAX {
                        proj_sink_tier0[sk as usize] = Some(sink.tier);
                    }
                }
            }
        }

        let mut obs_direct_pairs: Vec<(u32, u32)> = Vec::with_capacity(observed_direct_ids.len());
        for &(eid, sid, untrusted_bypass) in &observed_direct_ids {
            let pe_idx = sym_to_proj_entry[eid as usize];
            let sk_idx = sym_to_proj_sink[sid as usize];
            if pe_idx != u32::MAX && sk_idx != u32::MAX {
                obs_direct_pairs.push((pe_idx, (sk_idx << 1) | u32::from(untrusted_bypass)));
            }
        }
        let obs_direct_by_pe = FlatCsr::from_pairs(num_proj_entries, &obs_direct_pairs);

        let mut anchor_ung_pairs: Vec<(u32, u32)> = Vec::with_capacity(self.anchor_unguarded.len());
        for (e, s) in &self.anchor_unguarded {
            if let (Some(eid), Some(sid)) = (sym.get(e.as_str()), sym.get(s.as_str())) {
                let pe_idx = sym_to_proj_entry[eid as usize];
                let sk_idx = sym_to_proj_sink[sid as usize];
                if pe_idx != u32::MAX && sk_idx != u32::MAX {
                    anchor_ung_pairs.push((pe_idx, sk_idx));
                }
            }
        }
        let anchor_ung_by_pe = FlatCsr::from_pairs(num_proj_entries, &anchor_ung_pairs);

        // Scratch buffers reused per-entry (or per Rayon thread when parallelized).
        struct EntryScratch {
            reach_st: Vec<u64>,
            reach_ot: Vec<u64>,
            ung_st: Vec<u64>,
            ung_ot: Vec<u64>,
            not_ung: Vec<u64>,
            anchor_mask: Vec<u64>,
            obs_guarded_mask: Vec<u64>,
            g_st: Vec<u64>,
            g_ot: Vec<u64>,
            esc_st: Vec<u64>,
            esc_ot: Vec<u64>,
            merged_bids: Vec<(u32, Option<usize>, bool)>,
        }

        impl EntryScratch {
            fn new(w_k: usize, w_esc: usize) -> Self {
                Self {
                    reach_st: vec![0u64; w_k],
                    reach_ot: vec![0u64; w_k],
                    ung_st: vec![0u64; w_k],
                    ung_ot: vec![0u64; w_k],
                    not_ung: vec![0u64; w_k],
                    anchor_mask: vec![0u64; w_k],
                    obs_guarded_mask: vec![0u64; w_k],
                    g_st: vec![0u64; w_k],
                    g_ot: vec![0u64; w_k],
                    esc_st: vec![0u64; w_esc],
                    esc_ot: vec![0u64; w_esc],
                    merged_bids: Vec::new(),
                }
            }
        }

        #[derive(Default)]
        struct EntryOutputChunk {
            reachable: Vec<ReachableFact>,
            guarded: Vec<SbmGuardedFlow>,
            unguarded: Vec<SbmUnguardedFlow>,
            escapes: Vec<OpaqueEscapeFact>,
            expansions: Vec<BoundaryExpansionFact>,
        }

        let or_snode_sinks = |s_node_idx: usize, dst: &mut [u64]| {
            if use_dense_snode_masks {
                let off = s_node_idx * w_k;
                for w in 0..w_k {
                    dst[w] |= snode_sink_masks[off + w];
                }
            } else {
                for &sk in snode_sink_csr.slice(s_node_idx as u32) {
                    let sk_usize = sk as usize;
                    dst[sk_usize >> 6] |= 1u64 << (sk_usize & 63);
                }
            }
        };

        let project_entry =
            |pe_idx: usize, scratch: &mut EntryScratch, out: &mut EntryOutputChunk| {
                let eid = proj_entries[pe_idx];
                let active_e_idx = sym_to_active_entry[eid as usize];
                let entry_str = sym.resolve(eid);

                // 1. Build `reach_{st,ot}`, `ung_{st,ot}`, and `obs_guarded_mask` for `pe_idx`.
                if w_k > 0 {
                    scratch.reach_st.fill(0);
                    scratch.reach_ot.fill(0);
                    scratch.ung_st.fill(0);
                    scratch.ung_ot.fill(0);
                    scratch.obs_guarded_mask.fill(0);

                    if active_e_idx != u32::MAX && w_e > 0 {
                        let ew = (active_e_idx as usize) >> 6;
                        let em = 1u64 << (active_e_idx & 63);
                        for (s_node_idx, &s_aid) in active_sink_nodes.iter().enumerate() {
                            let off = (s_aid as usize) * w_e + ew;
                            if (any_st[off] & em) != 0 {
                                or_snode_sinks(s_node_idx, &mut scratch.reach_st);
                            }
                            if (any_ot[off] & em) != 0 {
                                or_snode_sinks(s_node_idx, &mut scratch.reach_ot);
                            }
                            if (ung_st[off] & em) != 0 {
                                or_snode_sinks(s_node_idx, &mut scratch.ung_st);
                            }
                            if (ung_ot[off] & em) != 0 {
                                or_snode_sinks(s_node_idx, &mut scratch.ung_ot);
                            }
                        }
                    }

                    let entry_bs = entry_intact_barriers_by_pe.slice(pe_idx as u32);
                    let e_has_barrier = !entry_bs.is_empty();
                    let mut has_obs_guarded = false;
                    for &packed in obs_direct_by_pe.slice(pe_idx as u32) {
                        let sk = (packed >> 1) as usize;
                        let untrusted_bypass = (packed & 1) != 0;
                        let sw = sk >> 6;
                        let sm = 1u64 << (sk & 63);
                        scratch.reach_ot[sw] |= sm;
                        if untrusted_bypass || !e_has_barrier {
                            scratch.ung_ot[sw] |= sm;
                        } else {
                            scratch.obs_guarded_mask[sw] |= sm;
                            has_obs_guarded = true;
                        }
                    }

                    for w in 0..w_k {
                        scratch.not_ung[w] = !(scratch.ung_st[w] | scratch.ung_ot[w]);
                    }

                    // Emit `reachable(e, s, src)` in exact ascending `(s, src)` order.
                    for w in 0..w_k {
                        let st_w = scratch.reach_st[w];
                        let ot_w = scratch.reach_ot[w];
                        let mut combined = st_w | ot_w;
                        while combined != 0 {
                            let tz = combined.trailing_zeros() as usize;
                            let m = 1u64 << tz;
                            combined &= combined - 1;
                            let sid = proj_sinks[(w << 6) + tz];
                            let sink_str = sym.resolve(sid);
                            if (st_w & m) != 0 {
                                out.reachable.push(ReachableFact {
                                    entry_id: entry_str.to_string(),
                                    sink_id: sink_str.to_string(),
                                    source_kind: FlowSourceKind::Static,
                                });
                            }
                            if (ot_w & m) != 0 {
                                out.reachable.push(ReachableFact {
                                    entry_id: entry_str.to_string(),
                                    sink_id: sink_str.to_string(),
                                    source_kind: FlowSourceKind::OtelRuntime,
                                });
                            }
                        }
                    }

                    // Emit `unguarded_flow(e, s, src)` in exact ascending `(s, src)` order.
                    for w in 0..w_k {
                        let st_w = scratch.ung_st[w];
                        let ot_w = scratch.ung_ot[w];
                        let mut combined = st_w | ot_w;
                        while combined != 0 {
                            let tz = combined.trailing_zeros() as usize;
                            let m = 1u64 << tz;
                            combined &= combined - 1;
                            let sid = proj_sinks[(w << 6) + tz];
                            let sink_str = sym.resolve(sid);
                            if (st_w & m) != 0 {
                                out.unguarded.push(SbmUnguardedFlow {
                                    entry_id: entry_str.to_string(),
                                    sink_id: sink_str.to_string(),
                                    source_kind: FlowSourceKind::Static,
                                });
                            }
                            if (ot_w & m) != 0 {
                                out.unguarded.push(SbmUnguardedFlow {
                                    entry_id: entry_str.to_string(),
                                    sink_id: sink_str.to_string(),
                                    source_kind: FlowSourceKind::OtelRuntime,
                                });
                            }
                        }
                    }

                    // Emit `boundary_expansion(e, s, tier)` in exact ascending `s` order.
                    if is_external_pe[pe_idx] {
                        let anc_slice = anchor_ung_by_pe.slice(pe_idx as u32);
                        if !anc_slice.is_empty() {
                            scratch.anchor_mask.fill(0);
                            for &sk in anc_slice {
                                let sk_u = sk as usize;
                                scratch.anchor_mask[sk_u >> 6] |= 1u64 << (sk_u & 63);
                            }
                        }
                        for w in 0..w_k {
                            let mut exp_w = scratch.ung_st[w] | scratch.ung_ot[w];
                            if !anc_slice.is_empty() {
                                exp_w &= !scratch.anchor_mask[w];
                            }
                            while exp_w != 0 {
                                let tz = exp_w.trailing_zeros() as usize;
                                exp_w &= exp_w - 1;
                                let sk_idx = (w << 6) + tz;
                                if let Some(tier) = proj_sink_tier0[sk_idx] {
                                    out.expansions.push(BoundaryExpansionFact {
                                        entry_id: entry_str.to_string(),
                                        sink_id: sym.resolve(proj_sinks[sk_idx]).to_string(),
                                        tier,
                                    });
                                }
                            }
                        }
                    }

                    // Emit `guarded_flow(e, b, s, src)` in exact ascending `(b, s, src)` order!
                    // Merge sorted Phase 2 barrier groups for `active_e_idx` with `entry_bs` (when
                    // `has_obs_guarded` is true).
                    scratch.merged_bids.clear();
                    let (eb_start, eb_end) = if active_e_idx != u32::MAX {
                        eb_range_by_active_entry[active_e_idx as usize]
                    } else {
                        (0, 0)
                    };
                    let obs_bs: &[u32] = if has_obs_guarded { entry_bs } else { &[] };

                    let mut i_eb = eb_start;
                    let mut i_obs = 0usize;
                    while i_eb < eb_end || i_obs < obs_bs.len() {
                        match (
                            (i_eb < eb_end).then(|| eb_groups[i_eb].bid),
                            obs_bs.get(i_obs).copied(),
                        ) {
                            (Some(b1), Some(b2)) if b1 == b2 => {
                                scratch.merged_bids.push((b1, Some(i_eb), true));
                                i_eb += 1;
                                i_obs += 1;
                            }
                            (Some(b1), Some(b2)) if b1 < b2 => {
                                scratch.merged_bids.push((b1, Some(i_eb), false));
                                i_eb += 1;
                            }
                            (Some(b1), None) => {
                                scratch.merged_bids.push((b1, Some(i_eb), false));
                                i_eb += 1;
                            }
                            (_, Some(b2)) => {
                                scratch.merged_bids.push((b2, None, true));
                                i_obs += 1;
                            }
                            (None, None) => break,
                        }
                    }

                    for &(bid, opt_group_idx, include_obs) in &scratch.merged_bids {
                        scratch.g_st.fill(0);
                        scratch.g_ot.fill(0);

                        if let Some(g_idx) = opt_group_idx {
                            match &phase2_reached {
                                Phase2Reached::Empty => {}
                                Phase2Reached::DenseSinkNodeMasks { w_s, st, ot } => {
                                    let g_off = g_idx * *w_s;
                                    for sw in 0..*w_s {
                                        let mut m_st = st[g_off + sw];
                                        while m_st != 0 {
                                            let tz = m_st.trailing_zeros() as usize;
                                            m_st &= m_st - 1;
                                            or_snode_sinks((sw << 6) + tz, &mut scratch.g_st);
                                        }
                                        let mut m_ot = ot[g_off + sw];
                                        while m_ot != 0 {
                                            let tz = m_ot.trailing_zeros() as usize;
                                            m_ot &= m_ot - 1;
                                            or_snode_sinks((sw << 6) + tz, &mut scratch.g_ot);
                                        }
                                    }
                                }
                                Phase2Reached::SparseSinkNodeLists { st, ot } => {
                                    for &s_node in &st[g_idx] {
                                        or_snode_sinks(s_node as usize, &mut scratch.g_st);
                                    }
                                    for &s_node in &ot[g_idx] {
                                        or_snode_sinks(s_node as usize, &mut scratch.g_ot);
                                    }
                                }
                            }
                        }

                        if include_obs {
                            for w in 0..w_k {
                                scratch.g_ot[w] |= scratch.obs_guarded_mask[w];
                            }
                        }

                        let barrier_str = sym.resolve(bid);
                        for w in 0..w_k {
                            let st_w = scratch.g_st[w] & scratch.not_ung[w];
                            let ot_w = scratch.g_ot[w] & scratch.not_ung[w];
                            let mut combined = st_w | ot_w;
                            while combined != 0 {
                                let tz = combined.trailing_zeros() as usize;
                                let m = 1u64 << tz;
                                combined &= combined - 1;
                                let sid = proj_sinks[(w << 6) + tz];
                                let sink_str = sym.resolve(sid);
                                if (st_w & m) != 0 {
                                    out.guarded.push(SbmGuardedFlow {
                                        entry_id: entry_str.to_string(),
                                        barrier_id: barrier_str.to_string(),
                                        sink_id: sink_str.to_string(),
                                        source_kind: FlowSourceKind::Static,
                                    });
                                }
                                if (ot_w & m) != 0 {
                                    out.guarded.push(SbmGuardedFlow {
                                        entry_id: entry_str.to_string(),
                                        barrier_id: barrier_str.to_string(),
                                        sink_id: sink_str.to_string(),
                                        source_kind: FlowSourceKind::OtelRuntime,
                                    });
                                }
                            }
                        }
                    }
                }

                // 2. Emit `opaque_escape(e, site, src)` in exact ascending `(site, src)` order.
                if w_esc > 0 && active_e_idx != u32::MAX && w_e > 0 {
                    scratch.esc_st.fill(0);
                    scratch.esc_ot.fill(0);
                    let ew = (active_e_idx as usize) >> 6;
                    let em = 1u64 << (active_e_idx & 63);
                    for (e_node_idx, &e_aid) in active_escape_nodes.iter().enumerate() {
                        let off = (e_aid as usize) * w_e + ew;
                        let a_st = (any_st[off] & em) != 0;
                        let a_ot = (any_ot[off] & em) != 0;
                        if a_st || a_ot {
                            for &esc_idx in enode_escape_csr.slice(e_node_idx as u32) {
                                let eu = esc_idx as usize;
                                let ew_idx = eu >> 6;
                                let em_bit = 1u64 << (eu & 63);
                                if a_st {
                                    scratch.esc_st[ew_idx] |= em_bit;
                                }
                                if a_ot {
                                    scratch.esc_ot[ew_idx] |= em_bit;
                                }
                            }
                        }
                    }

                    for w in 0..w_esc {
                        let st_w = scratch.esc_st[w];
                        let ot_w = scratch.esc_ot[w];
                        let mut combined = st_w | ot_w;
                        while combined != 0 {
                            let tz = combined.trailing_zeros() as usize;
                            let m = 1u64 << tz;
                            combined &= combined - 1;
                            let site_id = proj_escapes[(w << 6) + tz];
                            let site_str = sym.resolve(site_id);
                            if (st_w & m) != 0 {
                                out.escapes.push(OpaqueEscapeFact {
                                    entry_id: entry_str.to_string(),
                                    site_id: site_str.to_string(),
                                    source_kind: FlowSourceKind::Static,
                                });
                            }
                            if (ot_w & m) != 0 {
                                out.escapes.push(OpaqueEscapeFact {
                                    entry_id: entry_str.to_string(),
                                    site_id: site_str.to_string(),
                                    source_kind: FlowSourceKind::OtelRuntime,
                                });
                            }
                        }
                    }
                }
            };

        // Estimate output work to decide between direct sequential emission vs parallel per-entry
        // chunk materialization (`>= 8_192` tuples).
        let estimated_tuples = num_proj_entries
            .saturating_mul(num_proj_sinks.saturating_add(num_proj_escapes))
            .saturating_add(eb_groups.len().saturating_mul(num_proj_sinks));

        let (reachable, guarded_flows, unguarded_flows, opaque_escapes, boundary_expansions) =
            if num_proj_entries >= 2 && estimated_tuples >= PARALLEL_MATERIALIZE_TUPLE_THRESHOLD {
                let chunks: Vec<EntryOutputChunk> = (0..num_proj_entries)
                    .into_par_iter()
                    .map_init(
                        || EntryScratch::new(w_k, w_esc),
                        |scratch, pe_idx| {
                            let mut chunk = EntryOutputChunk::default();
                            project_entry(pe_idx, scratch, &mut chunk);
                            chunk
                        },
                    )
                    .collect();

                let tot_r: usize = chunks.iter().map(|c| c.reachable.len()).sum();
                let tot_g: usize = chunks.iter().map(|c| c.guarded.len()).sum();
                let tot_u: usize = chunks.iter().map(|c| c.unguarded.len()).sum();
                let tot_e: usize = chunks.iter().map(|c| c.escapes.len()).sum();
                let tot_x: usize = chunks.iter().map(|c| c.expansions.len()).sum();

                let mut reachable = Vec::with_capacity(tot_r);
                let mut guarded = Vec::with_capacity(tot_g);
                let mut unguarded = Vec::with_capacity(tot_u);
                let mut escapes = Vec::with_capacity(tot_e);
                let mut expansions = Vec::with_capacity(tot_x);

                for chunk in chunks {
                    reachable.extend(chunk.reachable);
                    guarded.extend(chunk.guarded);
                    unguarded.extend(chunk.unguarded);
                    escapes.extend(chunk.escapes);
                    expansions.extend(chunk.expansions);
                }
                (reachable, guarded, unguarded, escapes, expansions)
            } else {
                let mut scratch = EntryScratch::new(w_k, w_esc);
                let mut out = EntryOutputChunk::default();
                for pe_idx in 0..num_proj_entries {
                    project_entry(pe_idx, &mut scratch, &mut out);
                }
                (
                    out.reachable,
                    out.guarded,
                    out.unguarded,
                    out.escapes,
                    out.expansions,
                )
            };

        DatalogResult {
            fixpoint_iterations: iterations,
            reachable,
            guarded_flows,
            unguarded_flows,
            opaque_escapes,
            boundary_expansions,
            clone_authz_drift: clone_drift,
            barrier_mutations,
        }
    }

    fn derive_clone_drift(&self) -> Vec<CloneDriftFact> {
        let mut family_counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for (_, fam, has_b) in &self.clone_families {
            let entry = family_counts.entry(fam.as_str()).or_insert((0, 0));
            entry.1 += 1;
            if *has_b {
                entry.0 += 1;
            }
        }
        let mut clone_drift = Vec::new();
        for (fn_id, fam, has_b) in &self.clone_families {
            if !*has_b {
                if let Some(&(guarded, total)) = family_counts.get(fam.as_str()) {
                    if guarded >= CLONE_AUTHZ_DRIFT_MIN_GUARDED
                        && guarded.saturating_mul(100)
                            >= total.saturating_mul(usize::from(CLONE_AUTHZ_DRIFT_THRESHOLD_PCT))
                    {
                        clone_drift.push(CloneDriftFact {
                            fn_missing: fn_id.clone(),
                            family_hash: fam.clone(),
                        });
                    }
                }
            }
        }
        clone_drift.sort();
        clone_drift
    }

    fn derive_barrier_mutations(&self) -> Vec<BarrierMutatedFact> {
        let mut barrier_mutations = Vec::new();
        for (bid, (old_ast, old_pol)) in &self.anchor_barriers {
            if let Some(curr) = self.barriers.get(bid) {
                if &curr.ast_digest != old_ast || &curr.policy_digest != old_pol {
                    barrier_mutations.push(BarrierMutatedFact {
                        barrier_id: bid.clone(),
                        old_ast_digest: old_ast.clone(),
                        new_ast_digest: curr.ast_digest.clone(),
                        old_policy_digest: old_pol.clone(),
                        new_policy_digest: curr.policy_digest.clone(),
                    });
                }
            }
        }
        barrier_mutations.sort();
        barrier_mutations
    }

    /// Evaluates the Datalog engine and materializes a canonical [`SbmManifestV1`].
    #[must_use]
    pub fn materialize_manifest(
        &self,
        commit_sha: impl Into<String>,
    ) -> (SbmManifestV1, DatalogResult) {
        let result = self.evaluate();
        let mut manifest = SbmManifestV1::new(commit_sha);
        manifest.entries = self.entries.values().cloned().collect();
        manifest.barriers = self.barriers.values().cloned().collect();
        manifest.sinks = self.sinks.values().cloned().collect();
        manifest.guarded_flows = result.guarded_flows.clone();
        manifest.unguarded_flows = result.unguarded_flows.clone();
        manifest.clone_families = self
            .clone_families
            .iter()
            .map(|(fn_id, family_hash, has_barrier)| SbmCloneFamily {
                fn_id: fn_id.clone(),
                family_hash: family_hash.clone(),
                has_barrier: *has_barrier,
            })
            .collect();
        manifest.opaque_escapes = self.opaque_escape_defs.values().cloned().collect();
        manifest.observed_edges = self.observed_edges_raw.clone();
        (manifest, result)
    }

    /// Exports the exact equivalent Soufflé `.dl` program and all `.facts` tables for native
    /// Soufflé execution in CI or external security audits.
    #[must_use]
    pub fn export_souffle_program(&self) -> SouffleExport {
        let mut facts = BTreeMap::new();

        facts.insert(
            "entry.facts".to_string(),
            format_tsv(self.entries.values().map(|e| {
                [
                    e.id.as_str(),
                    e.trust_zone.as_str(),
                    e.route.as_str(),
                    e.file.as_str(),
                ]
            })),
        );
        facts.insert(
            "barrier.facts".to_string(),
            format_tsv(self.barriers.values().map(|b| {
                [
                    b.id.as_str(),
                    b.kind.as_str(),
                    b.ast_digest.as_str(),
                    b.policy_digest.as_str(),
                ]
            })),
        );
        facts.insert(
            "intact_barrier.facts".to_string(),
            format_tsv(
                self.barriers
                    .keys()
                    .filter(|b| !self.compromised_barriers.contains(*b))
                    .map(|b| [b.as_str()]),
            ),
        );
        facts.insert(
            "sink.facts".to_string(),
            format_tsv(self.sinks.values().map(|s| {
                [
                    s.id.as_str(),
                    s.tier.as_datalog_symbol(),
                    s.resource.as_str(),
                    s.iac_arn.as_str(),
                ]
            })),
        );
        facts.insert(
            "entry_handler.facts".to_string(),
            format_tsv(
                self.entry_handlers
                    .iter()
                    .map(|(e, n)| [e.as_str(), n.as_str()]),
            ),
        );
        facts.insert(
            "entry_barrier.facts".to_string(),
            format_tsv(
                self.entry_barriers
                    .iter()
                    .map(|(e, b)| [e.as_str(), b.as_str()]),
            ),
        );
        facts.insert(
            "node_barrier.facts".to_string(),
            format_tsv(
                self.node_barriers
                    .iter()
                    .map(|(n, b)| [n.as_str(), b.as_str()]),
            ),
        );
        facts.insert(
            "node_sink.facts".to_string(),
            format_tsv(
                self.node_sinks
                    .iter()
                    .map(|(n, s)| [n.as_str(), s.as_str()]),
            ),
        );
        facts.insert(
            "node_opaque_escape.facts".to_string(),
            format_tsv(
                self.node_opaque_escapes
                    .iter()
                    .map(|(n, site)| [n.as_str(), site.as_str()]),
            ),
        );
        facts.insert(
            "call_edge.facts".to_string(),
            format_tsv(
                self.call_edges
                    .iter()
                    .map(|(u, v)| [u.as_str(), v.as_str()]),
            ),
        );
        facts.insert(
            "observed_call_edge.facts".to_string(),
            format_tsv(
                self.observed_call_edges
                    .iter()
                    .map(|(u, v)| [u.as_str(), v.as_str()]),
            ),
        );
        facts.insert(
            "observed_edge.facts".to_string(),
            format_tsv(
                self.observed_direct_edges.iter().map(|(e, s, bypass)| {
                    [e.as_str(), s.as_str(), if *bypass { "1" } else { "0" }]
                }),
            ),
        );
        facts.insert(
            "clone_family.facts".to_string(),
            format_tsv(
                self.clone_families.iter().map(|(f, fam, has_b)| {
                    [f.as_str(), fam.as_str(), if *has_b { "1" } else { "0" }]
                }),
            ),
        );
        facts.insert(
            "anchor_unguarded.facts".to_string(),
            format_tsv(
                self.anchor_unguarded
                    .iter()
                    .map(|(e, s)| [e.as_str(), s.as_str()]),
            ),
        );
        facts.insert(
            "anchor_barrier.facts".to_string(),
            format_tsv(
                self.anchor_barriers
                    .iter()
                    .map(|(b, (d, p))| [b.as_str(), d.as_str(), p.as_str()]),
            ),
        );

        SouffleExport {
            program_dl: SOUFFLE_PROGRAM_DL.to_string(),
            facts,
        }
    }
}

/// Zero-pointer-chasing Compressed Sparse Row (CSR) table built via two-pass counting sort.
struct FlatCsr {
    offsets: Vec<u32>,
    targets: Vec<u32>,
}

impl FlatCsr {
    fn empty() -> Self {
        Self {
            offsets: vec![0],
            targets: Vec::new(),
        }
    }

    fn from_pairs(num_rows: usize, pairs: &[(u32, u32)]) -> Self {
        let mut offsets = vec![0u32; num_rows + 1];
        for &(u, _) in pairs {
            if let Some(slot) = offsets.get_mut((u as usize) + 1) {
                *slot = slot.saturating_add(1);
            }
        }
        for i in 0..num_rows {
            offsets[i + 1] = offsets[i + 1].saturating_add(offsets[i]);
        }
        let total = offsets[num_rows] as usize;
        let mut targets = vec![0u32; total];
        let mut cursor = offsets[..num_rows].to_vec();
        for &(u, v) in pairs {
            let idx = u as usize;
            if let Some(pos) = cursor.get_mut(idx) {
                let p = *pos as usize;
                if let Some(dst) = targets.get_mut(p) {
                    *dst = v;
                }
                *pos = pos.saturating_add(1);
            }
        }
        Self { offsets, targets }
    }

    #[inline]
    fn slice(&self, id: u32) -> &[u32] {
        let idx = id as usize;
        let start = self.offsets[idx] as usize;
        let end = self.offsets[idx + 1] as usize;
        &self.targets[start..end]
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct FxHasher {
    hash: u64,
}

impl FxHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    fn add_to_hash(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&bytes[..8]);
            self.add_to_hash(u64::from_ne_bytes(chunk));
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let mut chunk = [0u8; 4];
            chunk.copy_from_slice(&bytes[..4]);
            self.add_to_hash(u64::from(u32::from_ne_bytes(chunk)));
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let mut chunk = [0u8; 2];
            chunk.copy_from_slice(&bytes[..2]);
            self.add_to_hash(u64::from(u16::from_ne_bytes(chunk)));
            bytes = &bytes[2..];
        }
        if let Some(&b) = bytes.first() {
            self.add_to_hash(u64::from(b));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_to_hash(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_to_hash(i as u64);
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct FxBuildHasher;

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher::default()
    }
}

/// Single-pass lexicographic symbol table: sorts and deduplicates borrowed `&str` references first,
/// then populates the `FxBuildHasher` reverse map exactly once.
struct SymbolTable<'a> {
    to_id: HashMap<&'a str, u32, FxBuildHasher>,
    from_id: Vec<&'a str>,
}

impl<'a> SymbolTable<'a> {
    fn from_unsorted(mut from_id: Vec<&'a str>) -> Self {
        from_id.sort_unstable();
        from_id.dedup();
        let mut to_id = HashMap::with_capacity_and_hasher(from_id.len(), FxBuildHasher);
        for (idx, &s) in from_id.iter().enumerate() {
            to_id.insert(s, idx as u32);
        }
        Self { to_id, from_id }
    }

    #[inline]
    fn get(&self, s: &str) -> Option<u32> {
        self.to_id.get(s).copied()
    }

    #[inline]
    fn resolve(&self, id: u32) -> &'a str {
        self.from_id.get(id as usize).copied().unwrap_or("")
    }

    #[inline]
    fn len(&self) -> usize {
        self.from_id.len()
    }
}

fn normalize_topic(uri_or_topic: &str) -> String {
    let trimmed = uri_or_topic.trim();
    if let Some(after_scheme) = trimmed.split("://").nth(1) {
        if let Some((_, tail)) = after_scheme.split_once('/') {
            return tail.trim_matches('/').to_ascii_lowercase();
        }
    }
    trimmed.trim_matches('/').to_ascii_lowercase()
}

fn infer_sink_tier_from_observed_edge(edge: &ObservedEdgeV1) -> SinkTier {
    let uri = edge.sink_uri.to_ascii_lowercase();
    match edge.sink_kind {
        ObservedSinkKind::MemfdExec => SinkTier::Tier0Exec,
        ObservedSinkKind::CloudApi => {
            if uri.contains("kms") || uri.contains("secret") || uri.contains("vault") {
                SinkTier::Tier0Secret
            } else {
                SinkTier::Tier0Iam
            }
        }
        ObservedSinkKind::FileRead | ObservedSinkKind::FileWrite => {
            if uri.contains("secret")
                || uri.contains(".ssh")
                || uri.contains("shadow")
                || uri.contains("token")
                || uri.contains("key")
            {
                SinkTier::Tier0Secret
            } else {
                SinkTier::Tier1Standard
            }
        }
        ObservedSinkKind::AsyncBus
        | ObservedSinkKind::NetworkTls
        | ObservedSinkKind::NetworkTcp
        | ObservedSinkKind::IpcPipe => {
            if uri.contains("iam") || uri.contains("sts") || uri.contains("rbac") {
                SinkTier::Tier0Iam
            } else if uri.contains("ledger")
                || uri.contains("refund")
                || uri.contains("billing")
                || uri.contains("payout")
                || uri.contains("payment")
            {
                SinkTier::Tier0Billing
            } else if uri.contains("vault") || uri.contains("kms") || uri.contains("secret") {
                SinkTier::Tier0Secret
            } else {
                SinkTier::Tier1Standard
            }
        }
    }
}

/// Escapes a single Soufflé `.facts` TSV column value injectively (no raw `\t`, `\n`, `\r`, `\0`,
/// or Unicode control characters).
#[must_use]
pub fn escape_souffle_tsv(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    write_escaped_tsv(&mut out, value);
    out
}

fn write_escaped_tsv(out: &mut String, col: &str) {
    use std::fmt::Write as _;

    // Fast bulk-slice ASCII path: every byte in `0x20..=0x7E` except `\` and `"` copies verbatim.
    if !col
        .bytes()
        .any(|b| b < 0x20 || b == b'\\' || b == b'"' || b >= 0x7F)
    {
        out.push_str(col);
        return;
    }

    let mut run_start = 0usize;
    for (idx, ch) in col.char_indices() {
        let escaped = match ch {
            '\\' => Some("\\\\"),
            '"' => Some("\\\""),
            '\t' => Some("\\t"),
            '\n' => Some("\\n"),
            '\r' => Some("\\r"),
            '\0' => Some("\\0"),
            c if c.is_control() => None,
            _ => continue,
        };
        if run_start < idx {
            out.push_str(&col[run_start..idx]);
        }
        if let Some(lit) = escaped {
            out.push_str(lit);
        } else {
            let code = ch as u32;
            if code <= 0xFF {
                let _ = write!(out, "\\x{code:02x}");
            } else {
                let _ = write!(out, "\\u{{{code:x}}}");
            }
        }
        run_start = idx + ch.len_utf8();
    }
    if run_start < col.len() {
        out.push_str(&col[run_start..]);
    }
}

fn format_tsv<'a, const N: usize>(rows: impl Iterator<Item = [&'a str; N]>) -> String {
    let mut out = String::new();
    for cols in rows {
        for (idx, col) in cols.iter().enumerate() {
            if idx > 0 {
                out.push('\t');
            }
            write_escaped_tsv(&mut out, col);
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod sparse_parity_tests {
    use super::*;

    fn mk_entry(id: &str) -> SbmEntry {
        SbmEntry {
            id: id.to_string(),
            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
            route: format!("POST /{id}"),
            file: "src/api.rs".to_string(),
        }
    }

    fn mk_barrier(id: &str, dig: &str) -> SbmBarrier {
        SbmBarrier {
            id: id.to_string(),
            kind: "AUTHZ_MIDDLEWARE".to_string(),
            ast_digest: format!("blake3:{dig:0<64}"),
            policy_digest: format!("blake3:{dig:0<64}"),
        }
    }

    fn mk_sink(id: &str, tier: SinkTier) -> SbmSink {
        SbmSink {
            id: id.to_string(),
            tier,
            resource: format!("res::{id}"),
            iac_arn: String::new(),
        }
    }

    #[test]
    fn dense_and_sparse_solvers_produce_bit_identical_results_on_complex_cyclic_graph() {
        let mut engine = DatalogEngine::new();
        engine.add_entry(mk_entry("e_guarded"));
        engine.add_entry(mk_entry("e_compromised"));
        engine.add_entry(mk_entry("e_bypass_dual"));
        engine.add_entry(mk_entry("e_direct_guarded"));
        engine.add_entry(mk_entry("e_direct_untrusted"));

        engine.add_barrier(mk_barrier("b_intact", "11"));
        engine.add_barrier(mk_barrier("b_entry", "22"));
        engine.add_barrier(mk_barrier("b_broken", "33"));
        engine.mark_barrier_compromised("b_broken");

        engine.add_sink(mk_sink("s_iam", SinkTier::Tier0Iam));
        engine.add_sink(mk_sink("s_sec", SinkTier::Tier0Secret));
        engine.add_sink(mk_sink("s_std", SinkTier::Tier1Standard));

        // 1. Guarded cyclic chain: e_guarded -> n0 -> n1(b_intact) -> n2 -> n1 (cycle) & n2 -> s_iam
        engine.add_entry_handler("e_guarded", "n0");
        engine.add_call_edge("n0", "n1");
        engine.add_node_barrier("n1", "b_intact");
        engine.add_call_edge("n1", "n2");
        engine.add_call_edge("n2", "n1");
        engine.add_observed_call_edge("n2", "n3");
        engine.add_node_sink("n2", "s_iam");
        engine.add_node_sink("n3", "s_sec");
        engine.add_node_opaque_escape("n3", "esc::eval_1");

        // 2. Compromised barrier path: e_compromised -> c0(b_broken) -> c1 -> s_iam (must be UNGUARDED)
        engine.add_entry_handler("e_compromised", "c0");
        engine.add_node_barrier("c0", "b_broken");
        engine.add_call_edge("c0", "c1");
        engine.add_call_edge("c1", "c0");
        engine.add_node_sink("c1", "s_iam");

        // 3. Stratified negation: e_bypass_dual has BOTH guarded path (via b_intact) AND unguarded path to s_iam
        //    -> must appear ONLY in unguarded_flows, NEVER in guarded_flows!
        engine.add_entry_handler("e_bypass_dual", "d0");
        engine.add_call_edge("d0", "n1");
        engine.add_call_edge("d0", "d_raw");
        engine.add_node_sink("d_raw", "s_iam");

        // 4. Direct observed edges: guarded (untrusted_bypass=false) vs bypass (untrusted_bypass=true)
        engine.add_entry_barrier("e_direct_guarded", "b_entry");
        engine.add_entry_barrier("e_direct_untrusted", "b_entry");
        engine.observed_direct_edges.insert((
            "e_direct_guarded".to_string(),
            "s_std".to_string(),
            false,
        ));
        engine.observed_direct_edges.insert((
            "e_direct_untrusted".to_string(),
            "s_sec".to_string(),
            true,
        ));

        let pull = engine.evaluate_with_sink_pull_threshold(DEFAULT_SINK_PULL_THRESHOLD);
        let fwd = engine.evaluate_with_sink_pull_threshold(0);

        assert_eq!(pull, fwd, "sink-pull and forward Datalog solvers diverged");
        assert!(fwd
            .guarded_flows
            .iter()
            .any(|g| g.entry_id == "e_guarded" && g.sink_id == "s_iam"));
        assert!(fwd
            .unguarded_flows
            .iter()
            .any(|u| u.entry_id == "e_compromised" && u.sink_id == "s_iam"));
        assert!(fwd
            .unguarded_flows
            .iter()
            .any(|u| u.entry_id == "e_bypass_dual" && u.sink_id == "s_iam"));
        assert!(!fwd
            .guarded_flows
            .iter()
            .any(|g| g.entry_id == "e_bypass_dual" && g.sink_id == "s_iam"));
        assert!(fwd
            .guarded_flows
            .iter()
            .any(|g| g.entry_id == "e_direct_guarded" && g.sink_id == "s_std"));
        assert!(fwd
            .unguarded_flows
            .iter()
            .any(|u| u.entry_id == "e_direct_untrusted" && u.sink_id == "s_sec"));
    }

    #[test]
    fn sparse_fallback_triggers_and_converges_above_16384_symbols() {
        let mut engine = DatalogEngine::new();
        engine.add_entry(mk_entry("e_large_g"));
        engine.add_entry(mk_entry("e_large_u"));
        engine.add_barrier(mk_barrier("b_large", "aa"));
        engine.add_sink(mk_sink("s_large", SinkTier::Tier0Iam));

        // Guarded chain of 5 hops + cycle
        engine.add_entry_handler("e_large_g", "g_0");
        engine.add_node_barrier("g_1", "b_large");
        for i in 0..4 {
            engine.add_call_edge(format!("g_{i}"), format!("g_{}", i + 1));
        }
        engine.add_call_edge("g_4", "g_1");
        engine.add_node_sink("g_4", "s_large");

        // Unguarded chain of 4 hops
        engine.add_entry_handler("e_large_u", "u_0");
        for i in 0..3 {
            engine.add_call_edge(format!("u_{i}"), format!("u_{}", i + 1));
        }
        engine.add_node_sink("u_3", "s_large");

        // Populate > 16,500 unreachable background symbols (pruned by Phase 0!).
        for i in 0..16_600u32 {
            engine.add_call_edge(format!("pad_a_{i}"), format!("pad_b_{i}"));
        }

        let res = engine.evaluate();
        let res_fwd = evaluate_datalog_with_sink_pull_threshold(&engine, 0);
        assert_eq!(res, res_fwd);
        assert!(res
            .guarded_flows
            .iter()
            .any(|g| g.entry_id == "e_large_g" && g.sink_id == "s_large"));
        assert!(res
            .unguarded_flows
            .iter()
            .any(|u| u.entry_id == "e_large_u" && u.sink_id == "s_large"));
        assert!(!res
            .unguarded_flows
            .iter()
            .any(|u| u.entry_id == "e_large_g" && u.sink_id == "s_large"));
    }
}
