//! Pure-Rust Deterministic Fixed-Point Datalog Engine + Soufflé `.dl` Exporter (`datalog.rs`).
//!
//! Evaluates cumulative security-boundary relations over
//! `(Entry, Barrier, Sink, CallEdge, ObservedEdge)` using stratified bottom-up semi-naive
//! fixed-point iteration, guaranteeing 100% deterministic ordering via `BTreeMap`/`BTreeSet`
//! and zero unsafe code.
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

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use ironforge_protocol::{
    FlowSourceKind, ObservedEdgeV1, ObservedSinkKind, SbmBarrier, SbmCloneFamily, SbmEntry,
    SbmGuardedFlow, SbmManifestV1, SbmOpaqueEscape, SbmSink, SbmUnguardedFlow, SinkTier,
};
use serde::{Deserialize, Serialize};

use crate::error::LedgerError;
use crate::extractor::{ExtractedGraph, TRUST_ZONE_EXTERNAL_OR_MCP};
use crate::{CLONE_AUTHZ_DRIFT_MIN_GUARDED, CLONE_AUTHZ_DRIFT_THRESHOLD_PCT};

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
            // Exact ID or route match
            if let Some((id, _)) = self
                .entries
                .iter()
                .find(|(id, e)| id.as_str() == hint || e.route.eq_ignore_ascii_case(hint))
            {
                return id.clone();
            }
            // Exact path component match (e.g., `POST /v2/refund` <-> `/v2/refund`), avoiding
            // empty-string or substring collisions like `/` or `/v2/pay` vs `/v2/payout`.
            let hint_path = hint.split_once(' ').map(|(_, p)| p);
            if let Some((id, _)) = self.entries.iter().find(|(_, e)| {
                let entry_path = e.route.split_once(' ').map(|(_, p)| p);
                entry_path.is_some_and(|ep| ep == hint)
                    || hint_path.is_some_and(|hp| hp == e.route.as_str())
            }) {
                return id.clone();
            }
        }

        // Fallback: synthesize runtime-observed external entry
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

    /// Executes the stratified bottom-up semi-naive fixed-point Datalog evaluation.
    #[must_use]
    pub fn evaluate(&self) -> DatalogResult {
        // Precompute adjacency maps for fast O(|E|) semi-naive evaluation.
        let mut static_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (u, v) in &self.call_edges {
            static_adj.entry(u.as_str()).or_default().push(v.as_str());
        }
        let mut runtime_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (u, v) in &self.observed_call_edges {
            runtime_adj.entry(u.as_str()).or_default().push(v.as_str());
        }

        // Intact barriers = all barriers minus compromised barriers.
        let intact_barriers: BTreeSet<&str> = self
            .barriers
            .keys()
            .map(String::as_str)
            .filter(|b| !self.compromised_barriers.contains(*b))
            .collect();

        let mut entry_intact_barriers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (e, b) in &self.entry_barriers {
            if intact_barriers.contains(b.as_str()) {
                entry_intact_barriers
                    .entry(e.as_str())
                    .or_default()
                    .push(b.as_str());
            }
        }

        let mut node_intact_barriers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (n, b) in &self.node_barriers {
            if intact_barriers.contains(b.as_str()) {
                node_intact_barriers
                    .entry(n.as_str())
                    .or_default()
                    .push(b.as_str());
            }
        }

        // ---------------------------------------------------------------------
        // Stratum 1: Semi-naive fixpoint over reach_any, reach_unguarded, reach_via_barrier
        // ---------------------------------------------------------------------
        let mut reach_any: BTreeSet<(String, String, SourceTag)> = BTreeSet::new();
        let mut delta_any: Vec<(String, String, SourceTag)> = Vec::new();

        let mut reach_unguarded: BTreeSet<(String, String, SourceTag)> = BTreeSet::new();
        let mut delta_unguarded: Vec<(String, String, SourceTag)> = Vec::new();

        let mut reach_via_barrier: BTreeSet<(String, String, String, SourceTag)> = BTreeSet::new();
        let mut delta_via_barrier: Vec<(String, String, String, SourceTag)> = Vec::new();

        // Seed base cases from `entry_handler(e, n)`
        for (e, n) in &self.entry_handlers {
            let tup_any = (e.clone(), n.clone(), SourceTag::Static);
            if reach_any.insert(tup_any.clone()) {
                delta_any.push(tup_any);
            }

            let e_barriers = entry_intact_barriers.get(e.as_str());
            let n_barriers = node_intact_barriers.get(n.as_str());
            let e_has = e_barriers.is_some_and(|v| !v.is_empty());
            let n_has = n_barriers.is_some_and(|v| !v.is_empty());

            if !e_has && !n_has {
                let tup_u = (e.clone(), n.clone(), SourceTag::Static);
                if reach_unguarded.insert(tup_u.clone()) {
                    delta_unguarded.push(tup_u);
                }
            }
            if let Some(bs) = e_barriers {
                for &b in bs {
                    let tup_b = (e.clone(), b.to_string(), n.clone(), SourceTag::Static);
                    if reach_via_barrier.insert(tup_b.clone()) {
                        delta_via_barrier.push(tup_b);
                    }
                }
            }
            if let Some(bs) = n_barriers {
                for &b in bs {
                    let tup_b = (e.clone(), b.to_string(), n.clone(), SourceTag::Static);
                    if reach_via_barrier.insert(tup_b.clone()) {
                        delta_via_barrier.push(tup_b);
                    }
                }
            }
        }

        let mut iterations = 0usize;
        while !delta_any.is_empty() || !delta_unguarded.is_empty() || !delta_via_barrier.is_empty()
        {
            iterations += 1;
            let mut next_any = Vec::new();
            let mut next_unguarded = Vec::new();
            let mut next_via_barrier = Vec::new();

            // Expand reach_any
            for (e, u, src) in delta_any {
                if let Some(neighbors) = static_adj.get(u.as_str()) {
                    for &v in neighbors {
                        let cand = (e.clone(), v.to_string(), src);
                        if reach_any.insert(cand.clone()) {
                            next_any.push(cand);
                        }
                    }
                }
                if let Some(neighbors) = runtime_adj.get(u.as_str()) {
                    for &v in neighbors {
                        let cand = (e.clone(), v.to_string(), SourceTag::OtelRuntime);
                        if reach_any.insert(cand.clone()) {
                            next_any.push(cand);
                        }
                    }
                }
            }

            // Expand reach_unguarded (either stays unguarded or crosses an intact barrier into reach_via_barrier)
            for (e, u, src) in delta_unguarded {
                if let Some(neighbors) = static_adj.get(u.as_str()) {
                    for &v in neighbors {
                        if let Some(bs) = node_intact_barriers.get(v) {
                            for &b in bs {
                                let cand = (e.clone(), b.to_string(), v.to_string(), src);
                                if reach_via_barrier.insert(cand.clone()) {
                                    next_via_barrier.push(cand);
                                }
                            }
                        } else {
                            let cand = (e.clone(), v.to_string(), src);
                            if reach_unguarded.insert(cand.clone()) {
                                next_unguarded.push(cand);
                            }
                        }
                    }
                }
                if let Some(neighbors) = runtime_adj.get(u.as_str()) {
                    for &v in neighbors {
                        if let Some(bs) = node_intact_barriers.get(v) {
                            for &b in bs {
                                let cand = (
                                    e.clone(),
                                    b.to_string(),
                                    v.to_string(),
                                    SourceTag::OtelRuntime,
                                );
                                if reach_via_barrier.insert(cand.clone()) {
                                    next_via_barrier.push(cand);
                                }
                            }
                        } else {
                            let cand = (e.clone(), v.to_string(), SourceTag::OtelRuntime);
                            if reach_unguarded.insert(cand.clone()) {
                                next_unguarded.push(cand);
                            }
                        }
                    }
                }
            }

            // Expand reach_via_barrier
            for (e, b, u, src) in delta_via_barrier {
                if let Some(neighbors) = static_adj.get(u.as_str()) {
                    for &v in neighbors {
                        let cand = (e.clone(), b.clone(), v.to_string(), src);
                        if reach_via_barrier.insert(cand.clone()) {
                            next_via_barrier.push(cand);
                        }
                    }
                }
                if let Some(neighbors) = runtime_adj.get(u.as_str()) {
                    for &v in neighbors {
                        let cand = (e.clone(), b.clone(), v.to_string(), SourceTag::OtelRuntime);
                        if reach_via_barrier.insert(cand.clone()) {
                            next_via_barrier.push(cand);
                        }
                    }
                }
            }

            delta_any = next_any;
            delta_unguarded = next_unguarded;
            delta_via_barrier = next_via_barrier;
        }

        // Index node -> sinks and node -> opaque_escapes
        let mut sinks_by_node: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (n, s) in &self.node_sinks {
            sinks_by_node
                .entry(n.as_str())
                .or_default()
                .push(s.as_str());
        }
        let mut escapes_by_node: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (n, site) in &self.node_opaque_escapes {
            escapes_by_node
                .entry(n.as_str())
                .or_default()
                .push(site.as_str());
        }

        // Derive `reachable(entry, sink, src)`
        let mut reachable_set: BTreeSet<(String, String, SourceTag)> = BTreeSet::new();
        for (e, n, src) in &reach_any {
            if let Some(sinks) = sinks_by_node.get(n.as_str()) {
                for &s in sinks {
                    reachable_set.insert((e.clone(), s.to_string(), *src));
                }
            }
        }
        for (e, s, _) in &self.observed_direct_edges {
            reachable_set.insert((e.clone(), s.clone(), SourceTag::OtelRuntime));
        }

        // Derive `unguarded_flow(entry, sink, src)`
        let mut unguarded_set: BTreeSet<(String, String, SourceTag)> = BTreeSet::new();
        for (e, n, src) in &reach_unguarded {
            if let Some(sinks) = sinks_by_node.get(n.as_str()) {
                for &s in sinks {
                    unguarded_set.insert((e.clone(), s.to_string(), *src));
                }
            }
        }
        for (e, s, untrusted_bypass) in &self.observed_direct_edges {
            let entry_has_barrier = entry_intact_barriers
                .get(e.as_str())
                .is_some_and(|v| !v.is_empty());
            if *untrusted_bypass || !entry_has_barrier {
                unguarded_set.insert((e.clone(), s.clone(), SourceTag::OtelRuntime));
            }
        }

        // Stratified negation helper: pairs `(entry, sink)` having ANY unguarded path
        let has_unguarded_pair: BTreeSet<(String, String)> = unguarded_set
            .iter()
            .map(|(e, s, _)| (e.clone(), s.clone()))
            .collect();

        // ---------------------------------------------------------------------
        // Stratum 2: Stratified negation (`guarded_flow`) + aggregates (`clone_authz_drift`)
        // ---------------------------------------------------------------------
        let mut guarded_set: BTreeSet<(String, String, String, SourceTag)> = BTreeSet::new();
        for (e, b, n, src) in &reach_via_barrier {
            if let Some(sinks) = sinks_by_node.get(n.as_str()) {
                for &s in sinks {
                    if !has_unguarded_pair.contains(&(e.clone(), s.to_string())) {
                        guarded_set.insert((e.clone(), b.clone(), s.to_string(), *src));
                    }
                }
            }
        }
        for (e, s, untrusted_bypass) in &self.observed_direct_edges {
            if !*untrusted_bypass && !has_unguarded_pair.contains(&(e.clone(), s.clone())) {
                if let Some(bs) = entry_intact_barriers.get(e.as_str()) {
                    for &b in bs {
                        guarded_set.insert((
                            e.clone(),
                            b.to_string(),
                            s.clone(),
                            SourceTag::OtelRuntime,
                        ));
                    }
                }
            }
        }

        // Derive `opaque_escape(entry, site, src)`
        let mut escape_set: BTreeSet<(String, String, SourceTag)> = BTreeSet::new();
        for (e, n, src) in &reach_any {
            if let Some(sites) = escapes_by_node.get(n.as_str()) {
                for &site in sites {
                    escape_set.insert((e.clone(), site.to_string(), *src));
                }
            }
        }

        // Derive `boundary_expansion(entry, sink, tier)`
        let mut expansions: BTreeMap<(String, String), SinkTier> = BTreeMap::new();
        for (e, s, _) in &unguarded_set {
            let is_external = self
                .entries
                .get(e)
                .is_some_and(|entry| entry.trust_zone == TRUST_ZONE_EXTERNAL_OR_MCP);
            if !is_external {
                continue;
            }
            if self.anchor_unguarded.contains(&(e.clone(), s.clone())) {
                continue;
            }
            if let Some(sink) = self.sinks.get(s) {
                if sink.tier.is_tier0() {
                    expansions.insert((e.clone(), s.clone()), sink.tier);
                }
            }
        }

        // Derive `clone_authz_drift(fn_missing, family_hash)`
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

        // Derive `barrier_mutated(b, old_d, new_d)`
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

        DatalogResult {
            fixpoint_iterations: iterations,
            reachable: reachable_set
                .into_iter()
                .map(|(entry_id, sink_id, src)| ReachableFact {
                    entry_id,
                    sink_id,
                    source_kind: src.into(),
                })
                .collect(),
            guarded_flows: guarded_set
                .into_iter()
                .map(|(entry_id, barrier_id, sink_id, src)| SbmGuardedFlow {
                    entry_id,
                    barrier_id,
                    sink_id,
                    source_kind: src.into(),
                })
                .collect(),
            unguarded_flows: unguarded_set
                .into_iter()
                .map(|(entry_id, sink_id, src)| SbmUnguardedFlow {
                    entry_id,
                    sink_id,
                    source_kind: src.into(),
                })
                .collect(),
            opaque_escapes: escape_set
                .into_iter()
                .map(|(entry_id, site_id, src)| OpaqueEscapeFact {
                    entry_id,
                    site_id,
                    source_kind: src.into(),
                })
                .collect(),
            boundary_expansions: expansions
                .into_iter()
                .map(|((entry_id, sink_id), tier)| BoundaryExpansionFact {
                    entry_id,
                    sink_id,
                    tier,
                })
                .collect(),
            clone_authz_drift: clone_drift,
            barrier_mutations,
        }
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
                vec![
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
                vec![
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
                    .map(|b| vec![b.as_str()]),
            ),
        );
        facts.insert(
            "sink.facts".to_string(),
            format_tsv(self.sinks.values().map(|s| {
                vec![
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
                    .map(|(e, n)| vec![e.as_str(), n.as_str()]),
            ),
        );
        facts.insert(
            "entry_barrier.facts".to_string(),
            format_tsv(
                self.entry_barriers
                    .iter()
                    .map(|(e, b)| vec![e.as_str(), b.as_str()]),
            ),
        );
        facts.insert(
            "node_barrier.facts".to_string(),
            format_tsv(
                self.node_barriers
                    .iter()
                    .map(|(n, b)| vec![n.as_str(), b.as_str()]),
            ),
        );
        facts.insert(
            "node_sink.facts".to_string(),
            format_tsv(
                self.node_sinks
                    .iter()
                    .map(|(n, s)| vec![n.as_str(), s.as_str()]),
            ),
        );
        facts.insert(
            "node_opaque_escape.facts".to_string(),
            format_tsv(
                self.node_opaque_escapes
                    .iter()
                    .map(|(n, site)| vec![n.as_str(), site.as_str()]),
            ),
        );
        facts.insert(
            "call_edge.facts".to_string(),
            format_tsv(
                self.call_edges
                    .iter()
                    .map(|(u, v)| vec![u.as_str(), v.as_str()]),
            ),
        );
        facts.insert(
            "observed_call_edge.facts".to_string(),
            format_tsv(
                self.observed_call_edges
                    .iter()
                    .map(|(u, v)| vec![u.as_str(), v.as_str()]),
            ),
        );
        facts.insert(
            "observed_edge.facts".to_string(),
            format_tsv(self.observed_direct_edges.iter().map(|(e, s, bypass)| {
                vec![e.as_str(), s.as_str(), if *bypass { "1" } else { "0" }]
            })),
        );
        facts.insert(
            "clone_family.facts".to_string(),
            format_tsv(self.clone_families.iter().map(|(f, fam, has_b)| {
                vec![f.as_str(), fam.as_str(), if *has_b { "1" } else { "0" }]
            })),
        );
        facts.insert(
            "anchor_unguarded.facts".to_string(),
            format_tsv(
                self.anchor_unguarded
                    .iter()
                    .map(|(e, s)| vec![e.as_str(), s.as_str()]),
            ),
        );
        facts.insert(
            "anchor_barrier.facts".to_string(),
            format_tsv(
                self.anchor_barriers
                    .iter()
                    .map(|(b, (d, p))| vec![b.as_str(), d.as_str(), p.as_str()]),
            ),
        );

        SouffleExport {
            program_dl: SOUFFLE_PROGRAM_DL.to_string(),
            facts,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SourceTag {
    Static,
    OtelRuntime,
}

impl From<SourceTag> for FlowSourceKind {
    fn from(value: SourceTag) -> Self {
        match value {
            SourceTag::Static => Self::Static,
            SourceTag::OtelRuntime => Self::OtelRuntime,
        }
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

fn format_tsv<'a>(rows: impl Iterator<Item = Vec<&'a str>>) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    for cols in rows {
        for (idx, col) in cols.iter().enumerate() {
            if idx > 0 {
                out.push('\t');
            }
            for ch in col.chars() {
                match ch {
                    '\\' => out.push_str("\\\\"),
                    '"' => out.push_str("\\\""),
                    '\t' => out.push_str("\\t"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\0' => out.push_str("\\0"),
                    c if c.is_control() => {
                        let code = c as u32;
                        if code <= 0xFF {
                            let _ = write!(out, "\\x{code:02x}");
                        } else {
                            let _ = write!(out, "\\u{{{code:x}}}");
                        }
                    }
                    c => out.push(c),
                }
            }
        }
        out.push('\n');
    }
    out
}
