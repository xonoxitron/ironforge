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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::hash::{BuildHasher, Hasher};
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

    /// Executes the stratified bottom-up semi-naive fixed-point Datalog evaluation using an
    /// interned `u32` symbol table, flat adjacency tables, compact `Copy` tuples, and
    /// double-buffered delta frontiers for high throughput with 100% deterministic output.
    #[must_use]
    pub fn evaluate(&self) -> DatalogResult {
        self.evaluate_with_dense_threshold(16_384)
    }

    fn evaluate_with_dense_threshold(&self, dense_threshold: usize) -> DatalogResult {
        const SRC_STATIC: u8 = 0;
        const SRC_OTEL: u8 = 1;

        let mut sym = SymbolTable::with_capacity(
            self.entries
                .len()
                .saturating_add(self.barriers.len())
                .saturating_add(self.sinks.len())
                .saturating_add(self.call_edges.len()),
        );

        // Intern all symbols referenced by EDB relations.
        for id in self.entries.keys() {
            sym.intern(id.as_str());
        }
        for id in self.barriers.keys() {
            sym.intern(id.as_str());
        }
        for id in self.sinks.keys() {
            sym.intern(id.as_str());
        }
        for (e, n) in &self.entry_handlers {
            sym.intern(e.as_str());
            sym.intern(n.as_str());
        }
        for (e, b) in &self.entry_barriers {
            sym.intern(e.as_str());
            sym.intern(b.as_str());
        }
        for (n, b) in &self.node_barriers {
            sym.intern(n.as_str());
            sym.intern(b.as_str());
        }
        for (n, s) in &self.node_sinks {
            sym.intern(n.as_str());
            sym.intern(s.as_str());
        }
        for (n, site) in &self.node_opaque_escapes {
            sym.intern(n.as_str());
            sym.intern(site.as_str());
        }
        for (u, v) in &self.call_edges {
            sym.intern(u.as_str());
            sym.intern(v.as_str());
        }
        for (u, v) in &self.observed_call_edges {
            sym.intern(u.as_str());
            sym.intern(v.as_str());
        }
        for (e, s, _) in &self.observed_direct_edges {
            sym.intern(e.as_str());
            sym.intern(s.as_str());
        }

        // Canonicalize symbol IDs in UTF-8 lexicographic order so `u32` ID order matches `&str`
        // order verbatim (enabling pure integer `sort_unstable()` on output relations with zero
        // string dereferences!).
        sym.sort_lexicographically();

        let num_syms = sym.len();

        // Build flat CSR-style `Vec<Vec<u32>>` adjacency and lookup tables indexed by `symbol_id`.
        let mut static_adj: Vec<Vec<u32>> = vec![Vec::new(); num_syms];
        for (u, v) in &self.call_edges {
            if let (Some(uid), Some(vid)) = (sym.get(u.as_str()), sym.get(v.as_str())) {
                if let Some(slot) = static_adj.get_mut(uid as usize) {
                    slot.push(vid);
                }
            }
        }

        let mut runtime_adj: Vec<Vec<u32>> = vec![Vec::new(); num_syms];
        for (u, v) in &self.observed_call_edges {
            if let (Some(uid), Some(vid)) = (sym.get(u.as_str()), sym.get(v.as_str())) {
                if let Some(slot) = runtime_adj.get_mut(uid as usize) {
                    slot.push(vid);
                }
            }
        }

        // Intact barriers = all declared barriers minus compromised barriers.
        let mut is_intact_barrier: Vec<bool> = vec![false; num_syms];
        for b in self.barriers.keys() {
            if !self.compromised_barriers.contains(b.as_str()) {
                if let Some(bid) = sym.get(b.as_str()) {
                    if let Some(flag) = is_intact_barrier.get_mut(bid as usize) {
                        *flag = true;
                    }
                }
            }
        }

        let mut entry_intact_barriers: Vec<Vec<u32>> = vec![Vec::new(); num_syms];
        for (e, b) in &self.entry_barriers {
            if let (Some(eid), Some(bid)) = (sym.get(e.as_str()), sym.get(b.as_str())) {
                if is_intact_barrier
                    .get(bid as usize)
                    .copied()
                    .unwrap_or(false)
                {
                    if let Some(slot) = entry_intact_barriers.get_mut(eid as usize) {
                        slot.push(bid);
                    }
                }
            }
        }

        let mut node_intact_barriers: Vec<Vec<u32>> = vec![Vec::new(); num_syms];
        for (n, b) in &self.node_barriers {
            if let (Some(nid), Some(bid)) = (sym.get(n.as_str()), sym.get(b.as_str())) {
                if is_intact_barrier
                    .get(bid as usize)
                    .copied()
                    .unwrap_or(false)
                {
                    if let Some(slot) = node_intact_barriers.get_mut(nid as usize) {
                        slot.push(bid);
                    }
                }
            }
        }

        let mut sinks_by_node: Vec<Vec<u32>> = vec![Vec::new(); num_syms];
        for (n, s) in &self.node_sinks {
            if let (Some(nid), Some(sid)) = (sym.get(n.as_str()), sym.get(s.as_str())) {
                if let Some(slot) = sinks_by_node.get_mut(nid as usize) {
                    slot.push(sid);
                }
            }
        }

        let mut escapes_by_node: Vec<Vec<u32>> = vec![Vec::new(); num_syms];
        for (n, site) in &self.node_opaque_escapes {
            if let (Some(nid), Some(site_id)) = (sym.get(n.as_str()), sym.get(site.as_str())) {
                if let Some(slot) = escapes_by_node.get_mut(nid as usize) {
                    slot.push(site_id);
                }
            }
        }

        let mut is_external_entry: Vec<bool> = vec![false; num_syms];
        for (id, entry) in &self.entries {
            if entry.trust_zone == TRUST_ZONE_EXTERNAL_OR_MCP {
                if let Some(eid) = sym.get(id.as_str()) {
                    if let Some(flag) = is_external_entry.get_mut(eid as usize) {
                        *flag = true;
                    }
                }
            }
        }

        let mut sink_tier_by_id: Vec<Option<SinkTier>> = vec![None; num_syms];
        for (id, sink) in &self.sinks {
            if let Some(sid) = sym.get(id.as_str()) {
                if let Some(slot) = sink_tier_by_id.get_mut(sid as usize) {
                    *slot = Some(sink.tier);
                }
            }
        }

        let mut observed_direct_ids: Vec<(u32, u32, bool)> =
            Vec::with_capacity(self.observed_direct_edges.len());
        for (e, s, untrusted_bypass) in &self.observed_direct_edges {
            if let (Some(eid), Some(sid)) = (sym.get(e.as_str()), sym.get(s.as_str())) {
                observed_direct_ids.push((eid, sid, *untrusted_bypass));
            }
        }

        #[inline]
        fn pack_pair(a: u32, b: u32) -> u64 {
            ((a as u64) << 32) | (b as u64)
        }
        #[inline]
        fn pack_triple(e: u32, n: u32, src: u8) -> u64 {
            ((e as u64) << 33) | ((n as u64) << 1) | (src as u64)
        }
        #[inline]
        fn unpack_triple(packed: u64) -> (u32, u32, u8) {
            let e = (packed >> 33) as u32;
            let n = ((packed >> 1) & 0xFFFF_FFFF) as u32;
            let src = (packed & 1) as u8;
            (e, n, src)
        }
        #[inline]
        fn pack_quad(e: u32, b: u32, n: u32, src: u8) -> (u64, u64) {
            (
                ((e as u64) << 32) | (b as u64),
                ((n as u64) << 1) | (src as u64),
            )
        }
        #[inline]
        fn unpack_quad(packed: (u64, u64)) -> (u32, u32, u32, u8) {
            let e = (packed.0 >> 32) as u32;
            let b = (packed.0 & 0xFFFF_FFFF) as u32;
            let n = (packed.1 >> 1) as u32;
            let src = (packed.1 & 1) as u8;
            (e, b, n, src)
        }

        // ---------------------------------------------------------------------
        // Stratum 1: Semi-naive fixpoint (zero-hash dense bitsets for <= 16,384 symbols,
        //            packed FxHashSet fallback for ultra-large sparse symbol spaces)
        // ---------------------------------------------------------------------
        let mut reachable_set: HashSet<u64, FxBuildHasher> = HashSet::with_hasher(FxBuildHasher);
        let mut unguarded_set: HashSet<u64, FxBuildHasher> = HashSet::with_hasher(FxBuildHasher);
        let mut guarded_set: HashSet<(u64, u64), FxBuildHasher> =
            HashSet::with_hasher(FxBuildHasher);
        let mut escape_set: HashSet<u64, FxBuildHasher> = HashSet::with_hasher(FxBuildHasher);
        let mut iterations = 0usize;

        if num_syms <= dense_threshold {
            let bitset_words = (num_syms.saturating_mul(2)).div_ceil(64).max(1);

            let mut active_entries: Vec<u32> = Vec::new();
            let mut entry_to_idx: HashMap<u32, u32, FxBuildHasher> =
                HashMap::with_hasher(FxBuildHasher);
            for (e, _) in &self.entry_handlers {
                if let Some(eid) = sym.get(e.as_str()) {
                    entry_to_idx.entry(eid).or_insert_with(|| {
                        let idx = active_entries.len() as u32;
                        active_entries.push(eid);
                        idx
                    });
                }
            }
            let num_active_entries = active_entries.len();

            let mut reach_any_bits: Vec<Vec<u64>> =
                vec![vec![0u64; bitset_words]; num_active_entries];
            let mut reach_unguarded_bits: Vec<Vec<u64>> =
                vec![vec![0u64; bitset_words]; num_active_entries];

            let mut eb_keys: Vec<(u32, u32)> = Vec::new();
            let mut eb_to_idx: HashMap<u64, u32, FxBuildHasher> =
                HashMap::with_hasher(FxBuildHasher);
            let mut reach_via_bits: Vec<Vec<u64>> = Vec::new();

            let mut delta_any: Vec<(u32, u32, u8)> = Vec::with_capacity(self.entry_handlers.len());
            let mut next_any: Vec<(u32, u32, u8)> = Vec::new();
            let mut delta_unguarded: Vec<(u32, u32, u8)> =
                Vec::with_capacity(self.entry_handlers.len());
            let mut next_unguarded: Vec<(u32, u32, u8)> = Vec::new();
            let mut delta_via: Vec<(u32, u32, u8)> = Vec::new();
            let mut next_via: Vec<(u32, u32, u8)> = Vec::new();

            #[inline]
            fn bit_test_and_set(bits: &mut [u64], node_id: u32, src: u8) -> bool {
                let bit = ((node_id as usize) << 1) | (src as usize);
                let w = bit >> 6;
                let m = 1u64 << (bit & 63);
                if let Some(word) = bits.get_mut(w) {
                    if (*word & m) == 0 {
                        *word |= m;
                        return true;
                    }
                }
                false
            }

            // Seed base cases from `entry_handler(e, n)`.
            for (e, n) in &self.entry_handlers {
                let (Some(eid), Some(nid)) = (sym.get(e.as_str()), sym.get(n.as_str())) else {
                    continue;
                };
                let Some(&e_idx) = entry_to_idx.get(&eid) else {
                    continue;
                };
                if bit_test_and_set(&mut reach_any_bits[e_idx as usize], nid, SRC_STATIC) {
                    delta_any.push((e_idx, nid, SRC_STATIC));
                }

                let e_barriers = entry_intact_barriers
                    .get(eid as usize)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let n_barriers = node_intact_barriers
                    .get(nid as usize)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                if e_barriers.is_empty()
                    && n_barriers.is_empty()
                    && bit_test_and_set(&mut reach_unguarded_bits[e_idx as usize], nid, SRC_STATIC)
                {
                    delta_unguarded.push((e_idx, nid, SRC_STATIC));
                }

                for &bid in e_barriers.iter().chain(n_barriers.iter()) {
                    let key = pack_pair(eid, bid);
                    let eb_idx = match eb_to_idx.get(&key) {
                        Some(&idx) => idx,
                        None => {
                            let idx = eb_keys.len() as u32;
                            eb_to_idx.insert(key, idx);
                            eb_keys.push((eid, bid));
                            reach_via_bits.push(vec![0u64; bitset_words]);
                            idx
                        }
                    };
                    if bit_test_and_set(&mut reach_via_bits[eb_idx as usize], nid, SRC_STATIC) {
                        delta_via.push((eb_idx, nid, SRC_STATIC));
                    }
                }
            }

            while !delta_any.is_empty() || !delta_unguarded.is_empty() || !delta_via.is_empty() {
                iterations += 1;

                // Expand reach_any (zero hashing!)
                for &(e_idx, u, src) in &delta_any {
                    let bits = &mut reach_any_bits[e_idx as usize];
                    if let Some(neighbors) = static_adj.get(u as usize) {
                        for &v in neighbors {
                            if bit_test_and_set(bits, v, src) {
                                next_any.push((e_idx, v, src));
                            }
                        }
                    }
                    if let Some(neighbors) = runtime_adj.get(u as usize) {
                        for &v in neighbors {
                            if bit_test_and_set(bits, v, SRC_OTEL) {
                                next_any.push((e_idx, v, SRC_OTEL));
                            }
                        }
                    }
                }

                // Expand reach_unguarded
                for &(e_idx, u, src) in &delta_unguarded {
                    let eid = active_entries[e_idx as usize];
                    if let Some(neighbors) = static_adj.get(u as usize) {
                        for &v in neighbors {
                            let bs = node_intact_barriers
                                .get(v as usize)
                                .map(Vec::as_slice)
                                .unwrap_or(&[]);
                            if !bs.is_empty() {
                                for &b in bs {
                                    let key = pack_pair(eid, b);
                                    let eb_idx = match eb_to_idx.get(&key) {
                                        Some(&idx) => idx,
                                        None => {
                                            let idx = eb_keys.len() as u32;
                                            eb_to_idx.insert(key, idx);
                                            eb_keys.push((eid, b));
                                            reach_via_bits.push(vec![0u64; bitset_words]);
                                            idx
                                        }
                                    };
                                    if bit_test_and_set(
                                        &mut reach_via_bits[eb_idx as usize],
                                        v,
                                        src,
                                    ) {
                                        next_via.push((eb_idx, v, src));
                                    }
                                }
                            } else if bit_test_and_set(
                                &mut reach_unguarded_bits[e_idx as usize],
                                v,
                                src,
                            ) {
                                next_unguarded.push((e_idx, v, src));
                            }
                        }
                    }
                    if let Some(neighbors) = runtime_adj.get(u as usize) {
                        for &v in neighbors {
                            let bs = node_intact_barriers
                                .get(v as usize)
                                .map(Vec::as_slice)
                                .unwrap_or(&[]);
                            if !bs.is_empty() {
                                for &b in bs {
                                    let key = pack_pair(eid, b);
                                    let eb_idx = match eb_to_idx.get(&key) {
                                        Some(&idx) => idx,
                                        None => {
                                            let idx = eb_keys.len() as u32;
                                            eb_to_idx.insert(key, idx);
                                            eb_keys.push((eid, b));
                                            reach_via_bits.push(vec![0u64; bitset_words]);
                                            idx
                                        }
                                    };
                                    if bit_test_and_set(
                                        &mut reach_via_bits[eb_idx as usize],
                                        v,
                                        SRC_OTEL,
                                    ) {
                                        next_via.push((eb_idx, v, SRC_OTEL));
                                    }
                                }
                            } else if bit_test_and_set(
                                &mut reach_unguarded_bits[e_idx as usize],
                                v,
                                SRC_OTEL,
                            ) {
                                next_unguarded.push((e_idx, v, SRC_OTEL));
                            }
                        }
                    }
                }

                // Expand reach_via_barrier (zero hashing!)
                for &(eb_idx, u, src) in &delta_via {
                    let bits = &mut reach_via_bits[eb_idx as usize];
                    if let Some(neighbors) = static_adj.get(u as usize) {
                        for &v in neighbors {
                            if bit_test_and_set(bits, v, src) {
                                next_via.push((eb_idx, v, src));
                            }
                        }
                    }
                    if let Some(neighbors) = runtime_adj.get(u as usize) {
                        for &v in neighbors {
                            if bit_test_and_set(bits, v, SRC_OTEL) {
                                next_via.push((eb_idx, v, SRC_OTEL));
                            }
                        }
                    }
                }

                std::mem::swap(&mut delta_any, &mut next_any);
                next_any.clear();
                std::mem::swap(&mut delta_unguarded, &mut next_unguarded);
                next_unguarded.clear();
                std::mem::swap(&mut delta_via, &mut next_via);
                next_via.clear();
            }

            // Collect only nodes that actually carry sinks or opaque escapes for fast Stratum 2 projection!
            let sink_nodes: Vec<u32> = sinks_by_node
                .iter()
                .enumerate()
                .filter(|(_, s)| !s.is_empty())
                .map(|(n, _)| n as u32)
                .collect();
            let escape_nodes: Vec<u32> = escapes_by_node
                .iter()
                .enumerate()
                .filter(|(_, e)| !e.is_empty())
                .map(|(n, _)| n as u32)
                .collect();

            #[inline]
            fn bit_is_set(bits: &[u64], node_id: u32, src: u8) -> bool {
                let bit = ((node_id as usize) << 1) | (src as usize);
                bits.get(bit >> 6)
                    .is_some_and(|w| (*w & (1u64 << (bit & 63))) != 0)
            }

            // Derive `reachable(e, s, src)` & `opaque_escape(e, site, src)`
            for (e_idx, &eid) in active_entries.iter().enumerate() {
                let any_bits = &reach_any_bits[e_idx];
                let ung_bits = &reach_unguarded_bits[e_idx];

                for &nid in &sink_nodes {
                    let any_static = bit_is_set(any_bits, nid, SRC_STATIC);
                    let any_otel = bit_is_set(any_bits, nid, SRC_OTEL);
                    if any_static || any_otel {
                        for &sid in &sinks_by_node[nid as usize] {
                            if any_static {
                                reachable_set.insert(pack_triple(eid, sid, SRC_STATIC));
                            }
                            if any_otel {
                                reachable_set.insert(pack_triple(eid, sid, SRC_OTEL));
                            }
                        }
                    }

                    let ung_static = bit_is_set(ung_bits, nid, SRC_STATIC);
                    let ung_otel = bit_is_set(ung_bits, nid, SRC_OTEL);
                    if ung_static || ung_otel {
                        for &sid in &sinks_by_node[nid as usize] {
                            if ung_static {
                                unguarded_set.insert(pack_triple(eid, sid, SRC_STATIC));
                            }
                            if ung_otel {
                                unguarded_set.insert(pack_triple(eid, sid, SRC_OTEL));
                            }
                        }
                    }
                }

                for &nid in &escape_nodes {
                    let any_static = bit_is_set(any_bits, nid, SRC_STATIC);
                    let any_otel = bit_is_set(any_bits, nid, SRC_OTEL);
                    if any_static || any_otel {
                        for &site_id in &escapes_by_node[nid as usize] {
                            if any_static {
                                escape_set.insert(pack_triple(eid, site_id, SRC_STATIC));
                            }
                            if any_otel {
                                escape_set.insert(pack_triple(eid, site_id, SRC_OTEL));
                            }
                        }
                    }
                }
            }

            for &(e, s, untrusted_bypass) in &observed_direct_ids {
                reachable_set.insert(pack_triple(e, s, SRC_OTEL));
                let entry_has_barrier = entry_intact_barriers
                    .get(e as usize)
                    .is_some_and(|v| !v.is_empty());
                if untrusted_bypass || !entry_has_barrier {
                    unguarded_set.insert(pack_triple(e, s, SRC_OTEL));
                }
            }

            let mut has_unguarded_pair: HashSet<u64, FxBuildHasher> =
                HashSet::with_capacity_and_hasher(unguarded_set.len(), FxBuildHasher);
            for &packed in &unguarded_set {
                let (e, s, _) = unpack_triple(packed);
                has_unguarded_pair.insert(pack_pair(e, s));
            }

            // Stratum 2: Stratified negation (`guarded_flow`)
            for (eb_idx, &(eid, bid)) in eb_keys.iter().enumerate() {
                let via_bits = &reach_via_bits[eb_idx];
                for &nid in &sink_nodes {
                    let via_static = bit_is_set(via_bits, nid, SRC_STATIC);
                    let via_otel = bit_is_set(via_bits, nid, SRC_OTEL);
                    if via_static || via_otel {
                        for &sid in &sinks_by_node[nid as usize] {
                            if !has_unguarded_pair.contains(&pack_pair(eid, sid)) {
                                if via_static {
                                    guarded_set.insert(pack_quad(eid, bid, sid, SRC_STATIC));
                                }
                                if via_otel {
                                    guarded_set.insert(pack_quad(eid, bid, sid, SRC_OTEL));
                                }
                            }
                        }
                    }
                }
            }
            for &(e, s, untrusted_bypass) in &observed_direct_ids {
                if !untrusted_bypass && !has_unguarded_pair.contains(&pack_pair(e, s)) {
                    if let Some(bs) = entry_intact_barriers.get(e as usize) {
                        for &b in bs {
                            guarded_set.insert(pack_quad(e, b, s, SRC_OTEL));
                        }
                    }
                }
            }
        } else {
            // Ultra-large sparse symbol space fallback (> 16,384 symbols)
            let est_cap = self.entry_handlers.len().saturating_mul(4);
            let mut reach_any: HashSet<u64, FxBuildHasher> =
                HashSet::with_capacity_and_hasher(est_cap, FxBuildHasher);
            let mut delta_any: Vec<(u32, u32, u8)> = Vec::with_capacity(self.entry_handlers.len());
            let mut next_any: Vec<(u32, u32, u8)> = Vec::new();

            let mut reach_unguarded: HashSet<u64, FxBuildHasher> =
                HashSet::with_capacity_and_hasher(est_cap, FxBuildHasher);
            let mut delta_unguarded: Vec<(u32, u32, u8)> =
                Vec::with_capacity(self.entry_handlers.len());
            let mut next_unguarded: Vec<(u32, u32, u8)> = Vec::new();

            let mut reach_via_barrier: HashSet<(u64, u64), FxBuildHasher> =
                HashSet::with_capacity_and_hasher(est_cap, FxBuildHasher);
            let mut delta_via_barrier: Vec<(u32, u32, u32, u8)> = Vec::new();
            let mut next_via_barrier: Vec<(u32, u32, u32, u8)> = Vec::new();

            for (e, n) in &self.entry_handlers {
                let (Some(eid), Some(nid)) = (sym.get(e.as_str()), sym.get(n.as_str())) else {
                    continue;
                };
                if reach_any.insert(pack_triple(eid, nid, SRC_STATIC)) {
                    delta_any.push((eid, nid, SRC_STATIC));
                }
                let e_barriers = entry_intact_barriers
                    .get(eid as usize)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let n_barriers = node_intact_barriers
                    .get(nid as usize)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if e_barriers.is_empty()
                    && n_barriers.is_empty()
                    && reach_unguarded.insert(pack_triple(eid, nid, SRC_STATIC))
                {
                    delta_unguarded.push((eid, nid, SRC_STATIC));
                }
                for &bid in e_barriers.iter().chain(n_barriers.iter()) {
                    if reach_via_barrier.insert(pack_quad(eid, bid, nid, SRC_STATIC)) {
                        delta_via_barrier.push((eid, bid, nid, SRC_STATIC));
                    }
                }
            }

            while !delta_any.is_empty()
                || !delta_unguarded.is_empty()
                || !delta_via_barrier.is_empty()
            {
                iterations += 1;
                for &(e, u, src) in &delta_any {
                    if let Some(neighbors) = static_adj.get(u as usize) {
                        for &v in neighbors {
                            if reach_any.insert(pack_triple(e, v, src)) {
                                next_any.push((e, v, src));
                            }
                        }
                    }
                    if let Some(neighbors) = runtime_adj.get(u as usize) {
                        for &v in neighbors {
                            if reach_any.insert(pack_triple(e, v, SRC_OTEL)) {
                                next_any.push((e, v, SRC_OTEL));
                            }
                        }
                    }
                }
                for &(e, u, src) in &delta_unguarded {
                    if let Some(neighbors) = static_adj.get(u as usize) {
                        for &v in neighbors {
                            let bs = node_intact_barriers
                                .get(v as usize)
                                .map(Vec::as_slice)
                                .unwrap_or(&[]);
                            if !bs.is_empty() {
                                for &b in bs {
                                    if reach_via_barrier.insert(pack_quad(e, b, v, src)) {
                                        next_via_barrier.push((e, b, v, src));
                                    }
                                }
                            } else if reach_unguarded.insert(pack_triple(e, v, src)) {
                                next_unguarded.push((e, v, src));
                            }
                        }
                    }
                    if let Some(neighbors) = runtime_adj.get(u as usize) {
                        for &v in neighbors {
                            let bs = node_intact_barriers
                                .get(v as usize)
                                .map(Vec::as_slice)
                                .unwrap_or(&[]);
                            if !bs.is_empty() {
                                for &b in bs {
                                    if reach_via_barrier.insert(pack_quad(e, b, v, SRC_OTEL)) {
                                        next_via_barrier.push((e, b, v, SRC_OTEL));
                                    }
                                }
                            } else if reach_unguarded.insert(pack_triple(e, v, SRC_OTEL)) {
                                next_unguarded.push((e, v, SRC_OTEL));
                            }
                        }
                    }
                }
                for &(e, b, u, src) in &delta_via_barrier {
                    if let Some(neighbors) = static_adj.get(u as usize) {
                        for &v in neighbors {
                            if reach_via_barrier.insert(pack_quad(e, b, v, src)) {
                                next_via_barrier.push((e, b, v, src));
                            }
                        }
                    }
                    if let Some(neighbors) = runtime_adj.get(u as usize) {
                        for &v in neighbors {
                            if reach_via_barrier.insert(pack_quad(e, b, v, SRC_OTEL)) {
                                next_via_barrier.push((e, b, v, SRC_OTEL));
                            }
                        }
                    }
                }
                std::mem::swap(&mut delta_any, &mut next_any);
                next_any.clear();
                std::mem::swap(&mut delta_unguarded, &mut next_unguarded);
                next_unguarded.clear();
                std::mem::swap(&mut delta_via_barrier, &mut next_via_barrier);
                next_via_barrier.clear();
            }

            for &packed in &reach_any {
                let (e, n, src) = unpack_triple(packed);
                if let Some(sinks) = sinks_by_node.get(n as usize) {
                    for &s in sinks {
                        reachable_set.insert(pack_triple(e, s, src));
                    }
                }
                if let Some(sites) = escapes_by_node.get(n as usize) {
                    for &site in sites {
                        escape_set.insert(pack_triple(e, site, src));
                    }
                }
            }
            for &packed in &reach_unguarded {
                let (e, n, src) = unpack_triple(packed);
                if let Some(sinks) = sinks_by_node.get(n as usize) {
                    for &s in sinks {
                        unguarded_set.insert(pack_triple(e, s, src));
                    }
                }
            }
            for &(e, s, untrusted_bypass) in &observed_direct_ids {
                reachable_set.insert(pack_triple(e, s, SRC_OTEL));
                let entry_has_barrier = entry_intact_barriers
                    .get(e as usize)
                    .is_some_and(|v| !v.is_empty());
                if untrusted_bypass || !entry_has_barrier {
                    unguarded_set.insert(pack_triple(e, s, SRC_OTEL));
                }
            }
            let mut has_unguarded_pair: HashSet<u64, FxBuildHasher> =
                HashSet::with_capacity_and_hasher(unguarded_set.len(), FxBuildHasher);
            for &packed in &unguarded_set {
                let (e, s, _) = unpack_triple(packed);
                has_unguarded_pair.insert(pack_pair(e, s));
            }
            for &packed in &reach_via_barrier {
                let (e, b, n, src) = unpack_quad(packed);
                if let Some(sinks) = sinks_by_node.get(n as usize) {
                    for &s in sinks {
                        if !has_unguarded_pair.contains(&pack_pair(e, s)) {
                            guarded_set.insert(pack_quad(e, b, s, src));
                        }
                    }
                }
            }
            for &(e, s, untrusted_bypass) in &observed_direct_ids {
                if !untrusted_bypass && !has_unguarded_pair.contains(&pack_pair(e, s)) {
                    if let Some(bs) = entry_intact_barriers.get(e as usize) {
                        for &b in bs {
                            guarded_set.insert(pack_quad(e, b, s, SRC_OTEL));
                        }
                    }
                }
            }
        }

        // Derive `boundary_expansion(entry, sink, tier)`
        let mut anchor_unguarded_ids: HashSet<u64, FxBuildHasher> =
            HashSet::with_capacity_and_hasher(self.anchor_unguarded.len(), FxBuildHasher);
        for (e, s) in &self.anchor_unguarded {
            if let (Some(eid), Some(sid)) = (sym.get(e.as_str()), sym.get(s.as_str())) {
                anchor_unguarded_ids.insert(pack_pair(eid, sid));
            }
        }

        let mut expansions_map: HashMap<(u32, u32), SinkTier, FxBuildHasher> =
            HashMap::with_hasher(FxBuildHasher);
        for &packed in &unguarded_set {
            let (e, s, _) = unpack_triple(packed);
            if !is_external_entry.get(e as usize).copied().unwrap_or(false) {
                continue;
            }
            if anchor_unguarded_ids.contains(&pack_pair(e, s)) {
                continue;
            }
            if let Some(tier) = sink_tier_by_id.get(s as usize).copied().flatten() {
                if tier.is_tier0() {
                    expansions_map.insert((e, s), tier);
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

        // Because `sym` IDs are sorted in UTF-8 lexicographic order, sorting packed integers
        // directly yields the exact same deterministic order as `BTreeSet` iteration (`v0.1.0`)
        // with zero string comparisons!
        let mut reachable_packed: Vec<u64> = reachable_set.into_iter().collect();
        reachable_packed.sort_unstable();

        let mut guarded_packed: Vec<(u64, u64)> = guarded_set.into_iter().collect();
        guarded_packed.sort_unstable();

        let mut unguarded_packed: Vec<u64> = unguarded_set.into_iter().collect();
        unguarded_packed.sort_unstable();

        let mut escape_packed: Vec<u64> = escape_set.into_iter().collect();
        escape_packed.sort_unstable();

        let mut expansions_vec: Vec<((u32, u32), SinkTier)> = expansions_map.into_iter().collect();
        expansions_vec.sort_unstable_by_key(|&(pair, _)| pair);

        let tag_to_flow = |src: u8| -> FlowSourceKind {
            if src == SRC_STATIC {
                FlowSourceKind::Static
            } else {
                FlowSourceKind::OtelRuntime
            }
        };

        DatalogResult {
            fixpoint_iterations: iterations,
            reachable: reachable_packed
                .into_iter()
                .map(|p| {
                    let (e, s, src) = unpack_triple(p);
                    ReachableFact {
                        entry_id: sym.resolve(e).to_string(),
                        sink_id: sym.resolve(s).to_string(),
                        source_kind: tag_to_flow(src),
                    }
                })
                .collect(),
            guarded_flows: guarded_packed
                .into_iter()
                .map(|p| {
                    let (e, b, s, src) = unpack_quad(p);
                    SbmGuardedFlow {
                        entry_id: sym.resolve(e).to_string(),
                        barrier_id: sym.resolve(b).to_string(),
                        sink_id: sym.resolve(s).to_string(),
                        source_kind: tag_to_flow(src),
                    }
                })
                .collect(),
            unguarded_flows: unguarded_packed
                .into_iter()
                .map(|p| {
                    let (e, s, src) = unpack_triple(p);
                    SbmUnguardedFlow {
                        entry_id: sym.resolve(e).to_string(),
                        sink_id: sym.resolve(s).to_string(),
                        source_kind: tag_to_flow(src),
                    }
                })
                .collect(),
            opaque_escapes: escape_packed
                .into_iter()
                .map(|p| {
                    let (e, site, src) = unpack_triple(p);
                    OpaqueEscapeFact {
                        entry_id: sym.resolve(e).to_string(),
                        site_id: sym.resolve(site).to_string(),
                        source_kind: tag_to_flow(src),
                    }
                })
                .collect(),
            boundary_expansions: expansions_vec
                .into_iter()
                .map(|((e, s), tier)| BoundaryExpansionFact {
                    entry_id: sym.resolve(e).to_string(),
                    sink_id: sym.resolve(s).to_string(),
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

#[derive(Debug, Default, Clone, Copy)]
struct FxHasher {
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
struct FxBuildHasher;

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher::default()
    }
}

struct SymbolTable<'a> {
    to_id: HashMap<&'a str, u32, FxBuildHasher>,
    from_id: Vec<&'a str>,
}

impl<'a> SymbolTable<'a> {
    fn with_capacity(cap: usize) -> Self {
        Self {
            to_id: HashMap::with_capacity_and_hasher(cap, FxBuildHasher),
            from_id: Vec::with_capacity(cap),
        }
    }

    #[inline]
    fn intern(&mut self, s: &'a str) -> u32 {
        if let Some(&id) = self.to_id.get(s) {
            return id;
        }
        let id = self.from_id.len() as u32;
        self.from_id.push(s);
        self.to_id.insert(s, id);
        id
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

    fn sort_lexicographically(&mut self) {
        self.from_id.sort_unstable();
        self.to_id.clear();
        for (idx, &s) in self.from_id.iter().enumerate() {
            self.to_id.insert(s, idx as u32);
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

fn format_tsv<'a>(rows: impl Iterator<Item = Vec<&'a str>>) -> String {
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
        engine.add_call_edge("d0", "n1"); // guarded route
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

        let dense = engine.evaluate_with_dense_threshold(16_384);
        let sparse = engine.evaluate_with_dense_threshold(0);

        assert_eq!(dense, sparse, "dense and sparse Datalog solvers diverged");
        // Sanity check stratified negation & compromised barrier semantics
        assert!(sparse
            .guarded_flows
            .iter()
            .any(|g| g.entry_id == "e_guarded" && g.sink_id == "s_iam"));
        assert!(sparse
            .unguarded_flows
            .iter()
            .any(|u| u.entry_id == "e_compromised" && u.sink_id == "s_iam"));
        assert!(sparse
            .unguarded_flows
            .iter()
            .any(|u| u.entry_id == "e_bypass_dual" && u.sink_id == "s_iam"));
        assert!(!sparse
            .guarded_flows
            .iter()
            .any(|g| g.entry_id == "e_bypass_dual" && g.sink_id == "s_iam"));
        assert!(sparse
            .guarded_flows
            .iter()
            .any(|g| g.entry_id == "e_direct_guarded" && g.sink_id == "s_std"));
        assert!(sparse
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

        // Populate > 16,500 symbols so public `evaluate()` enters the sparse (> 16,384) branch!
        for i in 0..16_600u32 {
            engine.add_call_edge(format!("pad_a_{i}"), format!("pad_b_{i}"));
        }

        let res = engine.evaluate();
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
