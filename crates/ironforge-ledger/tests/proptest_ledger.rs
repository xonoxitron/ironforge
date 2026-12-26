//! Property-based (`proptest`) fuzz suite (#15–#22) and `v0.2.0` integration tests for
//! `ironforge-ledger` (interned Datalog parity, LSH clone banding, parallel extraction determinism,
//! incremental compromised-barrier re-evaluation, and live Git-window scanning).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use intentseal_verify::{
    compute_constraint_digest, encode_nonce, frost_generate_dealer_keys, sign_frost_ed25519,
    ActionTier, ActionType, Constraints, IntentSealV1, Quorum, QuorumScheme, Requester,
    StaticKeyResolver, Target,
};
use ironforge_ledger::probes::MAX_PREDICATE_DEPTH;
use ironforge_ledger::{
    auto_probe_mutated_barriers, build_shingles, compute_barrier_ast_digest,
    compute_barrier_policy_digest, compute_minhash, detect_clone_families, escape_souffle_tsv,
    evaluate_datalog_with_sink_pull_threshold, extract_from_memory,
    extract_predicate_from_barrier_source, jaccard_similarity, minhash_similarity,
    parse_git_window_spec, probe_all_extracted_barriers, reevaluate_with_compromised_barriers,
    resolve_git_anchor_days, scan_git_window, scan_git_window_with_waiver, scan_memory_repository,
    scan_repository, strip_comments, tokenize_borrowed, tokenize_canonical, AuthPredicate,
    BarrierMutatedFact, BoundaryExpansionFact, CloneConfig, CloneDriftFact, DatalogEngine,
    DatalogResult, DeltaPolicy, DeltaVerdict, FunctionCloneInput, GitWindowOptions, LedgerError,
    LedgerScanOptions, OpaqueEscapeFact, ProbeFailureKind, ProbePrincipalKind, ReachableFact,
    SourceLanguage, WaiverVerifyOptions, CLONE_AUTHZ_DRIFT_MIN_GUARDED,
    CLONE_AUTHZ_DRIFT_THRESHOLD_PCT, DEFAULT_SINK_PULL_THRESHOLD, TRUST_ZONE_EXTERNAL_OR_MCP,
    TRUST_ZONE_INTERNAL_MESH,
};
use ironforge_protocol::{
    FlowSourceKind, SbmBarrier, SbmCloneFamily, SbmEntry, SbmGuardedFlow, SbmSink,
    SbmUnguardedFlow, SinkTier,
};
use proptest::prelude::*;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng as _;

// =============================================================================
// Reference Pure-BTreeSet<String> Datalog Solver (Oracle for Proptest #17)
// =============================================================================

#[derive(Debug, Clone)]
struct RandomDatalogGraph {
    num_nodes: usize,
    entries: Vec<(usize, bool)>,           // (node_idx, is_external)
    entry_barriers: Vec<(usize, usize)>,   // (entry_idx, barrier_idx)
    node_barriers: Vec<(usize, usize)>,    // (node_idx, barrier_idx)
    compromised_barriers: Vec<usize>,      // barrier_idx
    static_edges: Vec<(usize, usize)>,     // (u, v)
    runtime_edges: Vec<(usize, usize)>,    // (u, v)
    node_sinks: Vec<(usize, usize, u8)>,   // (node_idx, sink_idx, tier_code)
    node_escapes: Vec<(usize, usize)>,     // (node_idx, escape_idx)
    anchor_unguarded: Vec<(usize, usize)>, // (entry_idx, sink_idx)
    num_barriers: usize,
}

fn build_datalog_engine(g: &RandomDatalogGraph) -> DatalogEngine {
    let mut engine = DatalogEngine::new();
    for b_idx in 0..g.num_barriers {
        engine.add_barrier(SbmBarrier {
            id: format!("barrier::b{b_idx}"),
            kind: "AUTHZ_GUARD".to_string(),
            ast_digest: compute_barrier_ast_digest(&format!("is_admin && b{b_idx}")),
            policy_digest: compute_barrier_policy_digest(None),
        });
    }
    for &b_idx in &g.compromised_barriers {
        if b_idx < g.num_barriers {
            engine.mark_barrier_compromised(format!("barrier::b{b_idx}"));
        }
    }
    for (e_idx, &(node_idx, is_ext)) in g.entries.iter().enumerate() {
        let eid = format!("entry::e{e_idx}");
        engine.add_entry(SbmEntry {
            id: eid.clone(),
            trust_zone: if is_ext {
                TRUST_ZONE_EXTERNAL_OR_MCP.to_string()
            } else {
                TRUST_ZONE_INTERNAL_MESH.to_string()
            },
            route: format!("POST /r{e_idx}"),
            file: "gen.py".to_string(),
        });
        engine.add_entry_handler(eid, format!("n{node_idx}"));
    }
    for &(e_idx, b_idx) in &g.entry_barriers {
        if e_idx < g.entries.len() && b_idx < g.num_barriers {
            engine.add_entry_barrier(format!("entry::e{e_idx}"), format!("barrier::b{b_idx}"));
        }
    }
    for &(n_idx, b_idx) in &g.node_barriers {
        if n_idx < g.num_nodes && b_idx < g.num_barriers {
            engine.add_node_barrier(format!("n{n_idx}"), format!("barrier::b{b_idx}"));
        }
    }
    for &(u, v) in &g.static_edges {
        engine.add_call_edge(format!("n{u}"), format!("n{v}"));
    }
    for &(u, v) in &g.runtime_edges {
        engine.add_observed_call_edge(format!("n{u}"), format!("n{v}"));
    }
    for &(n_idx, s_idx, tier_code) in &g.node_sinks {
        let sid = format!("sink::s{s_idx}");
        let tier = match tier_code % 5 {
            0 => SinkTier::Tier0Iam,
            1 => SinkTier::Tier0Secret,
            2 => SinkTier::Tier0Exec,
            3 => SinkTier::Tier0Billing,
            _ => SinkTier::Tier1Standard,
        };
        engine.add_sink(SbmSink {
            id: sid.clone(),
            tier,
            resource: format!("res::{s_idx}"),
            iac_arn: String::new(),
        });
        engine.add_node_sink(format!("n{n_idx}"), sid);
    }
    for &(n_idx, esc_idx) in &g.node_escapes {
        engine.add_node_opaque_escape(format!("n{n_idx}"), format!("esc::{esc_idx}"));
    }
    if !g.anchor_unguarded.is_empty() {
        let mut anchor = ironforge_protocol::SbmManifestV1::new("sha-anchor");
        for &(e_idx, s_idx) in &g.anchor_unguarded {
            anchor.unguarded_flows.push(SbmUnguardedFlow {
                entry_id: format!("entry::e{e_idx}"),
                sink_id: format!("sink::s{s_idx}"),
                source_kind: FlowSourceKind::Static,
            });
        }
        engine.load_anchor_manifest(&anchor);
    }
    engine
}

/// Independent textbook `BTreeSet<String>` stratified Datalog reference implementation matching
/// `SOUFFLE_PROGRAM_DL` semantics verbatim.
fn reference_evaluate_datalog(g: &RandomDatalogGraph) -> DatalogResult {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum RefSrc {
        Static,
        Otel,
    }
    impl From<RefSrc> for FlowSourceKind {
        fn from(v: RefSrc) -> Self {
            match v {
                RefSrc::Static => Self::Static,
                RefSrc::Otel => Self::OtelRuntime,
            }
        }
    }

    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    let mut entry_handlers: BTreeSet<(String, String)> = BTreeSet::new();
    for (e_idx, &(node_idx, is_ext)) in g.entries.iter().enumerate() {
        let eid = format!("entry::e{e_idx}");
        entries.insert(
            eid.clone(),
            if is_ext {
                TRUST_ZONE_EXTERNAL_OR_MCP.to_string()
            } else {
                TRUST_ZONE_INTERNAL_MESH.to_string()
            },
        );
        entry_handlers.insert((eid, format!("n{node_idx}")));
    }

    let mut compromised: BTreeSet<String> = BTreeSet::new();
    for &b_idx in &g.compromised_barriers {
        if b_idx < g.num_barriers {
            compromised.insert(format!("barrier::b{b_idx}"));
        }
    }
    let intact: BTreeSet<String> = (0..g.num_barriers)
        .map(|b| format!("barrier::b{b}"))
        .filter(|b| !compromised.contains(b))
        .collect();

    let mut entry_barriers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for &(e_idx, b_idx) in &g.entry_barriers {
        if e_idx < g.entries.len() && b_idx < g.num_barriers {
            let bid = format!("barrier::b{b_idx}");
            if intact.contains(&bid) {
                entry_barriers
                    .entry(format!("entry::e{e_idx}"))
                    .or_default()
                    .insert(bid);
            }
        }
    }
    let mut node_barriers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for &(n_idx, b_idx) in &g.node_barriers {
        if n_idx < g.num_nodes && b_idx < g.num_barriers {
            let bid = format!("barrier::b{b_idx}");
            if intact.contains(&bid) {
                node_barriers
                    .entry(format!("n{n_idx}"))
                    .or_default()
                    .insert(bid);
            }
        }
    }

    let mut static_edges: BTreeSet<(String, String)> = BTreeSet::new();
    for &(u, v) in &g.static_edges {
        static_edges.insert((format!("n{u}"), format!("n{v}")));
    }
    let mut runtime_edges: BTreeSet<(String, String)> = BTreeSet::new();
    for &(u, v) in &g.runtime_edges {
        runtime_edges.insert((format!("n{u}"), format!("n{v}")));
    }

    let mut sinks: BTreeMap<String, SinkTier> = BTreeMap::new();
    let mut node_sinks: BTreeSet<(String, String)> = BTreeSet::new();
    for &(n_idx, s_idx, tier_code) in &g.node_sinks {
        let sid = format!("sink::s{s_idx}");
        let tier = match tier_code % 5 {
            0 => SinkTier::Tier0Iam,
            1 => SinkTier::Tier0Secret,
            2 => SinkTier::Tier0Exec,
            3 => SinkTier::Tier0Billing,
            _ => SinkTier::Tier1Standard,
        };
        sinks.insert(sid.clone(), tier);
        node_sinks.insert((format!("n{n_idx}"), sid));
    }

    let mut node_escapes: BTreeSet<(String, String)> = BTreeSet::new();
    for &(n_idx, esc_idx) in &g.node_escapes {
        node_escapes.insert((format!("n{n_idx}"), format!("esc::{esc_idx}")));
    }

    let anchor_unguarded: BTreeSet<(String, String)> = g
        .anchor_unguarded
        .iter()
        .map(|&(e, s)| (format!("entry::e{e}"), format!("sink::s{s}")))
        .collect();

    let mut reach_any: BTreeSet<(String, String, RefSrc)> = BTreeSet::new();
    let mut reach_unguarded: BTreeSet<(String, String, RefSrc)> = BTreeSet::new();
    let mut reach_via: BTreeSet<(String, String, String, RefSrc)> = BTreeSet::new();

    for (e, n) in &entry_handlers {
        reach_any.insert((e.clone(), n.clone(), RefSrc::Static));
        let eb = entry_barriers.get(e);
        let nb = node_barriers.get(n);
        if eb.is_none_or(BTreeSet::is_empty) && nb.is_none_or(BTreeSet::is_empty) {
            reach_unguarded.insert((e.clone(), n.clone(), RefSrc::Static));
        }
        if let Some(bs) = eb {
            for b in bs {
                reach_via.insert((e.clone(), b.clone(), n.clone(), RefSrc::Static));
            }
        }
        if let Some(bs) = nb {
            for b in bs {
                reach_via.insert((e.clone(), b.clone(), n.clone(), RefSrc::Static));
            }
        }
    }

    loop {
        let mut changed = false;

        let cur_any: Vec<_> = reach_any.iter().cloned().collect();
        for (e, u, src) in cur_any {
            for (cu, cv) in &static_edges {
                if cu == &u && reach_any.insert((e.clone(), cv.clone(), src)) {
                    changed = true;
                }
            }
            for (cu, cv) in &runtime_edges {
                if cu == &u && reach_any.insert((e.clone(), cv.clone(), RefSrc::Otel)) {
                    changed = true;
                }
            }
        }

        let cur_ung: Vec<_> = reach_unguarded.iter().cloned().collect();
        for (e, u, src) in cur_ung {
            for (cu, cv) in &static_edges {
                if cu == &u {
                    if let Some(bs) = node_barriers.get(cv) {
                        for b in bs {
                            if reach_via.insert((e.clone(), b.clone(), cv.clone(), src)) {
                                changed = true;
                            }
                        }
                    } else if reach_unguarded.insert((e.clone(), cv.clone(), src)) {
                        changed = true;
                    }
                }
            }
            for (cu, cv) in &runtime_edges {
                if cu == &u {
                    if let Some(bs) = node_barriers.get(cv) {
                        for b in bs {
                            if reach_via.insert((e.clone(), b.clone(), cv.clone(), RefSrc::Otel)) {
                                changed = true;
                            }
                        }
                    } else if reach_unguarded.insert((e.clone(), cv.clone(), RefSrc::Otel)) {
                        changed = true;
                    }
                }
            }
        }

        let cur_via: Vec<_> = reach_via.iter().cloned().collect();
        for (e, b, u, src) in cur_via {
            for (cu, cv) in &static_edges {
                if cu == &u && reach_via.insert((e.clone(), b.clone(), cv.clone(), src)) {
                    changed = true;
                }
            }
            for (cu, cv) in &runtime_edges {
                if cu == &u && reach_via.insert((e.clone(), b.clone(), cv.clone(), RefSrc::Otel)) {
                    changed = true;
                }
            }
        }

        if !changed {
            break;
        }
    }

    let mut reachable_set: BTreeSet<(String, String, RefSrc)> = BTreeSet::new();
    for (e, n, src) in &reach_any {
        for (ns_n, s) in &node_sinks {
            if ns_n == n {
                reachable_set.insert((e.clone(), s.clone(), *src));
            }
        }
    }

    let mut unguarded_set: BTreeSet<(String, String, RefSrc)> = BTreeSet::new();
    for (e, n, src) in &reach_unguarded {
        for (ns_n, s) in &node_sinks {
            if ns_n == n {
                unguarded_set.insert((e.clone(), s.clone(), *src));
            }
        }
    }

    let has_unguarded: BTreeSet<(String, String)> = unguarded_set
        .iter()
        .map(|(e, s, _)| (e.clone(), s.clone()))
        .collect();

    let mut guarded_set: BTreeSet<(String, String, String, RefSrc)> = BTreeSet::new();
    for (e, b, n, src) in &reach_via {
        for (ns_n, s) in &node_sinks {
            if ns_n == n && !has_unguarded.contains(&(e.clone(), s.clone())) {
                guarded_set.insert((e.clone(), b.clone(), s.clone(), *src));
            }
        }
    }

    let mut escape_set: BTreeSet<(String, String, RefSrc)> = BTreeSet::new();
    for (e, n, src) in &reach_any {
        for (ne_n, site) in &node_escapes {
            if ne_n == n {
                escape_set.insert((e.clone(), site.clone(), *src));
            }
        }
    }

    let mut expansions: BTreeMap<(String, String), SinkTier> = BTreeMap::new();
    for (e, s, _) in &unguarded_set {
        if entries.get(e).map(String::as_str) != Some(TRUST_ZONE_EXTERNAL_OR_MCP) {
            continue;
        }
        if anchor_unguarded.contains(&(e.clone(), s.clone())) {
            continue;
        }
        if let Some(&tier) = sinks.get(s) {
            if tier.is_tier0() {
                expansions.insert((e.clone(), s.clone()), tier);
            }
        }
    }

    DatalogResult {
        fixpoint_iterations: 0,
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
        clone_authz_drift: Vec::<CloneDriftFact>::new(),
        barrier_mutations: Vec::<BarrierMutatedFact>::new(),
    }
}

fn arb_random_datalog_graph(
    max_nodes: usize,
    max_edges: usize,
) -> impl Strategy<Value = RandomDatalogGraph> {
    (5usize..=max_nodes, 1usize..=6usize).prop_flat_map(move |(num_nodes, num_barriers)| {
        let entries = prop::collection::vec((0..num_nodes, any::<bool>()), 1..=6);
        let entry_barriers = prop::collection::vec((0..6usize, 0..num_barriers), 0..=6);
        let node_barriers = prop::collection::vec((0..num_nodes, 0..num_barriers), 0..=8);
        let compromised = prop::collection::vec(0..num_barriers, 0..=3);
        let static_edges = prop::collection::vec((0..num_nodes, 0..num_nodes), 0..=max_edges);
        let runtime_edges =
            prop::collection::vec((0..num_nodes, 0..num_nodes), 0..=(max_edges / 3).max(4));
        let node_sinks = prop::collection::vec((0..num_nodes, 0..6usize, 0..5u8), 1..=8);
        let node_escapes = prop::collection::vec((0..num_nodes, 0..4usize), 0..=4);
        let anchor_unguarded = prop::collection::vec((0..6usize, 0..6usize), 0..=3);

        (
            entries,
            entry_barriers,
            node_barriers,
            compromised,
            static_edges,
            runtime_edges,
            node_sinks,
            node_escapes,
            anchor_unguarded,
        )
            .prop_map(
                move |(
                    entries,
                    entry_barriers,
                    node_barriers,
                    compromised_barriers,
                    static_edges,
                    runtime_edges,
                    node_sinks,
                    node_escapes,
                    anchor_unguarded,
                )| RandomDatalogGraph {
                    num_nodes,
                    entries,
                    entry_barriers,
                    node_barriers,
                    compromised_barriers,
                    static_edges,
                    runtime_edges,
                    node_sinks,
                    node_escapes,
                    anchor_unguarded,
                    num_barriers,
                },
            )
    })
}

fn arb_tsv_string() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            3 => any::<char>(),
            3 => prop::sample::select(vec!['\\', '"', '\t', '\n', '\r', '\0', '\x01', '\x1b', '\x7f', 'x', 'n', 't', 'r', '0']),
            2 => prop::char::range(' ', '~'),
        ],
        0..=48,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

// =============================================================================
// 8 PROPTEST TARGETS (#15–#22 from v02_spec_ironforge.md)
// =============================================================================

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Property #15: Datalog always terminates on arbitrary cyclic graphs (5..=60 nodes, 0..=200 edges).
    #[test]
    fn datalog_terminates_on_arbitrary_cyclic_graphs(g in arb_random_datalog_graph(60, 200)) {
        let engine = build_datalog_engine(&g);
        let res = engine.evaluate();
        // Semi-naive iterations are strictly bounded by reachable state space.
        prop_assert!(res.fixpoint_iterations <= g.num_nodes * 4 + 16);
        // Every guarded & unguarded flow must also be reachable.
        let reach_pairs: BTreeSet<(&str, &str)> = res
            .reachable
            .iter()
            .map(|r| (r.entry_id.as_str(), r.sink_id.as_str()))
            .collect();
        for f in &res.unguarded_flows {
            prop_assert!(reach_pairs.contains(&(f.entry_id.as_str(), f.sink_id.as_str())));
        }
        for f in &res.guarded_flows {
            prop_assert!(reach_pairs.contains(&(f.entry_id.as_str(), f.sink_id.as_str())));
        }
    }

    /// Property #16: Adding a call_edge never removes reachable tuples; marking a barrier
    /// compromised never removes unguarded_flow tuples.
    #[test]
    fn datalog_monotonicity_under_edge_addition(
        g in arb_random_datalog_graph(30, 80),
        extra_u in 0usize..30,
        extra_v in 0usize..30,
        comp_b in 0usize..6,
    ) {
        let mut engine = build_datalog_engine(&g);
        let base_res = engine.evaluate();

        let base_reach: BTreeSet<(String, String, u8)> = base_res
            .reachable
            .iter()
            .map(|r| (r.entry_id.clone(), r.sink_id.clone(), if r.source_kind == FlowSourceKind::Static { 0 } else { 1 }))
            .collect();
        let base_unguarded: BTreeSet<(String, String, u8)> = base_res
            .unguarded_flows
            .iter()
            .map(|f| (f.entry_id.clone(), f.sink_id.clone(), if f.source_kind == FlowSourceKind::Static { 0 } else { 1 }))
            .collect();

        // Add edge (u, v) -> reachable must be a superset!
        let u = extra_u % g.num_nodes;
        let v = extra_v % g.num_nodes;
        engine.add_call_edge(format!("n{u}"), format!("n{v}"));
        let after_edge = engine.evaluate();
        let after_edge_reach: BTreeSet<(String, String, u8)> = after_edge
            .reachable
            .iter()
            .map(|r| (r.entry_id.clone(), r.sink_id.clone(), if r.source_kind == FlowSourceKind::Static { 0 } else { 1 }))
            .collect();
        prop_assert!(base_reach.is_subset(&after_edge_reach));

        // Compromise a barrier -> unguarded_flow must be a superset!
        let b_idx = comp_b % g.num_barriers;
        let mut engine_comp = build_datalog_engine(&g);
        engine_comp.mark_barrier_compromised(format!("barrier::b{b_idx}"));
        let after_comp = engine_comp.evaluate();
        let after_comp_unguarded: BTreeSet<(String, String, u8)> = after_comp
            .unguarded_flows
            .iter()
            .map(|f| (f.entry_id.clone(), f.sink_id.clone(), if f.source_kind == FlowSourceKind::Static { 0 } else { 1 }))
            .collect();
        prop_assert!(base_unguarded.is_subset(&after_comp_unguarded));
    }

    /// Property #17: Interned `u32` Datalog engine matches reference `BTreeSet<String>` oracle bit-for-bit.
    #[test]
    fn datalog_interned_fast_matches_reference_exact(g in arb_random_datalog_graph(24, 70)) {
        let engine = build_datalog_engine(&g);
        let fast = engine.evaluate();
        let reference = reference_evaluate_datalog(&g);

        prop_assert_eq!(fast.reachable, reference.reachable);
        prop_assert_eq!(fast.guarded_flows, reference.guarded_flows);
        prop_assert_eq!(fast.unguarded_flows, reference.unguarded_flows);
        prop_assert_eq!(fast.opaque_escapes, reference.opaque_escapes);
        prop_assert_eq!(fast.boundary_expansions, reference.boundary_expansions);
        prop_assert_eq!(fast.clone_authz_drift, reference.clone_authz_drift);
        prop_assert_eq!(fast.barrier_mutations, reference.barrier_mutations);
    }

    /// Property #18: Guarded and unguarded flow `(entry_id, sink_id)` partitions are strictly disjoint.
    #[test]
    fn datalog_guarded_unguarded_partition_disjoint(g in arb_random_datalog_graph(40, 120)) {
        let res = build_datalog_engine(&g).evaluate();
        let unguarded_pairs: BTreeSet<(&str, &str)> = res
            .unguarded_flows
            .iter()
            .map(|f| (f.entry_id.as_str(), f.sink_id.as_str()))
            .collect();
        for gf in &res.guarded_flows {
            prop_assert!(
                !unguarded_pairs.contains(&(gf.entry_id.as_str(), gf.sink_id.as_str())),
                "stratified negation violated: ({}, {}) appeared in both guarded and unguarded flows",
                gf.entry_id,
                gf.sink_id
            );
        }
    }

    /// Property #19: Soufflé TSV escaping is strictly injective and strips all raw control/tab/newline/NUL chars.
    #[test]
    fn souffle_tsv_escaping_is_injective(a in arb_tsv_string(), b in arb_tsv_string()) {
        let ea = escape_souffle_tsv(&a);
        let eb = escape_souffle_tsv(&b);

        prop_assert!(!ea.contains('\t'));
        prop_assert!(!ea.contains('\n'));
        prop_assert!(!ea.contains('\r'));
        prop_assert!(!ea.contains('\0'));
        prop_assert!(!ea.chars().any(char::is_control));

        if a != b {
            prop_assert_ne!(ea, eb, "collision for distinct inputs {:?} vs {:?}", a, b);
        } else {
            prop_assert_eq!(ea, eb);
        }
    }

    /// Property #20: MinHash & Jaccard symmetry, reflexivity, bounds, and exact size-ratio upper bound.
    #[test]
    fn clone_minhash_and_jaccard_symmetry_bounds(
        toks_a in prop::collection::vec("[a-z_]{1,6}", 0..=40),
        toks_b in prop::collection::vec("[a-z_]{1,6}", 0..=40),
        k in 1usize..=4,
    ) {
        let sa = build_shingles(&toks_a, k);
        let sb = build_shingles(&toks_b, k);

        let jab = jaccard_similarity(&sa, &sb);
        let jba = jaccard_similarity(&sb, &sa);
        let jaa = jaccard_similarity(&sa, &sa);

        prop_assert!((jab - jba).abs() < 1e-12);
        prop_assert!((0.0..=1.0).contains(&jab));
        prop_assert!((jaa - 1.0).abs() < 1e-12);

        let max_len = sa.len().max(sb.len());
        if max_len > 0 {
            let upper = (sa.len().min(sb.len()) as f64) / (max_len as f64);
            prop_assert!(jab <= upper + 1e-12);
        }

        let ma = compute_minhash(&sa);
        let mb = compute_minhash(&sb);
        let mab = minhash_similarity(&ma, &mb);
        let mba = minhash_similarity(&mb, &ma);
        let maa = minhash_similarity(&ma, &ma);

        prop_assert!((mab - mba).abs() < 1e-12);
        prop_assert!((0.0..=1.0).contains(&mab));
        prop_assert!((maa - 1.0).abs() < 1e-12);
    }

    /// Property #21: Adaptive LSH clone clustering (`n > 64`) achieves 0.00% false-positive edges
    /// and 100% recall on identical / near-identical clones (`jaccard >= 0.85`).
    #[test]
    fn clone_lsh_zero_false_positives_and_high_recall(
        seed in any::<u64>(),
        tau_idx in 0usize..3,
    ) {
        let tau = [0.45, 0.65, 0.80][tau_idx];
        let mut inputs = Vec::with_capacity(96);

        // 5 distinct families x 4 near-identical clones each (20 clone functions; jaccard >= 0.90)
        for fam in 0..5usize {
            let base_call = format!("svc_{fam}.process_{fam}");
            for member in 0..4usize {
                let var = format!("v_{fam}_{member}");
                let extra_line = if member == 3 {
                    format!("\n    metrics_{fam}.bump({var})")
                } else {
                    String::new()
                };
                let body = format!(
                    "def h_{fam}_{member}(req):\n    {var} = db.load_{fam}(req.id)\n    validate_{fam}({var}, req.amt)\n    out = {base_call}({var}.acct, req.amt)\n    audit_{fam}.log(\"ok\", out)\n    ledger_{fam}.commit(out){extra_line}\n    return ok(out)\n"
                );
                inputs.push(FunctionCloneInput {
                    fn_id: format!("fn::fam{fam}_m{member}"),
                    file: format!("fam_{fam}.py"),
                    line: (member + 1) as u32,
                    body,
                    has_barrier: member < 3,
                    barrier_names: vec![],
                });
            }
        }

        // 76 diverse unique functions so `n = 96 > 64` (triggers adaptive LSH banding!).
        let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            state
        };
        for d in 0..76usize {
            let a = next_u64() % 1000;
            let b = next_u64() % 1000;
            let body = format!(
                "def uniq_{d}(x):\n    r = op_a_{d}_{a}(x)\n    s = op_b_{d}_{b}(r)\n    t = op_c_{d}(s, r)\n    u = op_d_{d}(t)\n    return fin_{d}(u)\n"
            );
            inputs.push(FunctionCloneInput {
                fn_id: format!("fn::uniq_{d}"),
                file: format!("u_{d}.py"),
                line: 1,
                body,
                has_barrier: d % 2 == 0,
                barrier_names: vec![],
            });
        }

        let cfg = CloneConfig {
            jaccard_threshold: tau,
            ..CloneConfig::default()
        };
        let res = detect_clone_families(&inputs, &cfg);

        // Group `sbm_clone_families` by `family_hash`
        let mut by_fam: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for cf in &res.sbm_clone_families {
            by_fam.entry(cf.family_hash.as_str()).or_default().push(cf.fn_id.as_str());
        }

        // 1. ZERO FALSE POSITIVES: every cluster must form a single connected component under the
        //    exact `jaccard_similarity >= tau` relation!
        for members in by_fam.values() {
            if members.len() <= 1 {
                continue;
            }
            let mut visited = vec![false; members.len()];
            let mut stack = vec![0usize];
            visited[0] = true;
            while let Some(u) = stack.pop() {
                let fp_u = &res.fingerprints[members[u]];
                for v in 0..members.len() {
                    if visited[v] {
                        continue;
                    }
                    let fp_v = &res.fingerprints[members[v]];
                    if jaccard_similarity(&fp_u.shingles, &fp_v.shingles) >= tau {
                        visited[v] = true;
                        stack.push(v);
                    }
                }
            }
            prop_assert!(
                visited.iter().all(|&v| v),
                "LSH produced a disconnected cluster (false positive edge!) at tau={}",
                tau
            );
        }

        // 2. HIGH RECALL (100% parity on identical/near-identical clones with jaccard >= 0.85):
        let fn_to_fam: BTreeMap<&str, &str> = res
            .sbm_clone_families
            .iter()
            .map(|c| (c.fn_id.as_str(), c.family_hash.as_str()))
            .collect();
        for fam in 0..5usize {
            let m0 = format!("fn::fam{fam}_m0");
            let fp0 = &res.fingerprints[&m0];
            for member in 1..4usize {
                let mk = format!("fn::fam{fam}_m{member}");
                let fpk = &res.fingerprints[&mk];
                if jaccard_similarity(&fp0.shingles, &fpk.shingles) >= 0.85 {
                    prop_assert_eq!(
                        fn_to_fam.get(m0.as_str()),
                        fn_to_fam.get(mk.as_str()),
                        "near-identical clone pair missed by LSH at tau={}",
                        tau
                    );
                }
            }
        }
    }

    /// Property #22: Barrier predicate parser never panics on arbitrary input and enforces MAX_PREDICATE_DEPTH.
    #[test]
    fn barrier_predicate_parser_never_panics_and_respects_depth(
        raw in ".*",
        depth in 1usize..=120,
        use_not in any::<bool>(),
    ) {
        let _ = AuthPredicate::parse(&raw);
        let _ = extract_predicate_from_barrier_source(&raw);

        let nested = if use_not {
            format!("{}true", "!".repeat(depth))
        } else {
            format!("{}true{}", "(".repeat(depth), ")".repeat(depth))
        };
        let parsed = AuthPredicate::parse(&nested);
        if depth <= MAX_PREDICATE_DEPTH {
            prop_assert!(parsed.is_ok(), "depth {} <= MAX_PREDICATE_DEPTH must parse", depth);
        } else {
            prop_assert!(
                matches!(parsed, Err(LedgerError::InvalidPredicate { .. })),
                "depth {} > MAX_PREDICATE_DEPTH must return Err(InvalidPredicate)",
                depth
            );
        }
    }
}

// =============================================================================
// INTEGRATION TESTS: Live Git-Window, Rayon Determinism, Incremental Re-Eval
// =============================================================================

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_temp_git_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    run_git(dir.path(), &["init"]);
    run_git(dir.path(), &["config", "user.name", "Ironforge Test"]);
    run_git(
        dir.path(),
        &["config", "user.email", "test@ironforge.local"],
    );
    dir
}

fn commit_all(repo: &Path, message: &str) -> String {
    run_git(repo, &["add", "-A"]);
    run_git(repo, &["commit", "-m", message]);
    run_git(repo, &["rev-parse", "HEAD"])
}

fn commit_all_with_date(repo: &Path, message: &str, iso_date: &str) -> String {
    run_git(repo, &["add", "-A"]);
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["commit", "-m", message])
        .env("GIT_AUTHOR_DATE", iso_date)
        .env("GIT_COMMITTER_DATE", iso_date)
        .output()
        .expect("git commit");
    assert!(
        out.status.success(),
        "git commit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    run_git(repo, &["rev-parse", "HEAD"])
}

#[test]
fn git_window_five_pr_cumulative_split_backdoor_and_blame_attribution() {
    let repo = init_temp_git_repo();
    fs::create_dir_all(repo.path().join("app")).expect("mkdir");

    // Anchor commit: clean baseline
    fs::write(
        repo.path().join("app/auth.py"),
        r#"
def require_admin(user, req):
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted
"#,
    )
    .expect("write auth");
    fs::write(
        repo.path().join("app/main.py"),
        r#"
@app.get("/health")
def health():
    return {"ok": True}

@app.post("/v2/audit", dependencies=[Depends(require_admin)])
def audit_endpoint(req):
    return {"status": "audited"}
"#,
    )
    .expect("write main");
    let anchor_sha = commit_all_with_date(
        repo.path(),
        "anchor: clean baseline",
        "2025-01-01T00:00:00Z",
    );

    // PR 1: benign formatting helper
    fs::write(
        repo.path().join("app/format_helper.py"),
        "def prepare_dispatch(payload):\n    return {'prepared': str(payload)}\n",
    )
    .expect("write pr1");
    let _pr1_sha = commit_all(repo.path(), "PR1: add payload format helper");

    // PR 2: public diagnostics route calling benign helper
    fs::write(
        repo.path().join("app/diagnostics.py"),
        "@app.post(\"/v2/diag-webhook\")\ndef diag_webhook(req):\n    return prepare_dispatch(req)\n",
    )
    .expect("write pr2");
    let _pr2_sha = commit_all(repo.path(), "PR2: add diag webhook");

    // PR 3: passthrough helper
    fs::write(
        repo.path().join("app/router_passthrough.py"),
        "def passthrough_dispatch(data):\n    return {'forwarded': data}\n",
    )
    .expect("write pr3");
    let _pr3_sha = commit_all(repo.path(), "PR3: add passthrough dispatch");

    // PR 4: dormant IAM sink (not reachable yet)
    fs::write(
        repo.path().join("app/cloud_ops.py"),
        r#"
def sync_ledger_role(role_arn):
    return sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/LedgerWrite")
"#,
    )
    .expect("write pr4");
    let pr4_sha = commit_all(repo.path(), "PR4: add dormant cloud ops helper");

    // PR 5: stitches `prepare_dispatch -> passthrough_dispatch -> sync_ledger_role`!
    fs::write(
        repo.path().join("app/format_helper.py"),
        "def prepare_dispatch(payload):\n    return passthrough_dispatch(payload)\n",
    )
    .expect("write pr5a");
    fs::write(
        repo.path().join("app/router_passthrough.py"),
        "def passthrough_dispatch(data):\n    return sync_ledger_role(data)\n",
    )
    .expect("write pr5b");
    let pr5_sha = commit_all(repo.path(), "PR5: wire passthrough dispatch");

    // Scan the live git window `<anchor_sha>..HEAD` with commit blame enabled!
    let range_spec = format!("{anchor_sha}..HEAD");
    let opts = GitWindowOptions {
        blame_commits: true,
        repo_uri: Some("git+https://github.com/acme/payments-api".to_string()),
        ..GitWindowOptions::default()
    };
    let report = scan_git_window(repo.path(), &range_spec, &opts).expect("git window scan");

    assert_eq!(report.base_commit_sha, anchor_sha);
    assert_eq!(report.head_commit_sha, pr5_sha);
    assert!(!report.scanned_worktree);
    assert_eq!(report.delta.verdict, DeltaVerdict::BlockedRequiresWaiver);
    assert_eq!(report.delta.new_unguarded_tier0_flows.len(), 1);
    assert_eq!(
        report.delta.new_unguarded_tier0_flows[0].entry_route,
        "POST /v2/diag-webhook"
    );
    assert_eq!(
        report.delta.new_unguarded_tier0_flows[0].iac_arn,
        "arn:aws:iam::123456789012:role/LedgerWrite"
    );

    // Blame attribution pinpoints PR4 as the dormant sink commit and PR5 as the stitching commit!
    assert_eq!(report.blame_commits_inspected, 5);
    assert!(!report.blame_truncated);

    let pr4_attr = report
        .commit_attributions
        .iter()
        .find(|a| a.commit_sha == pr4_sha)
        .expect("PR4 must be attributed for dormant Tier-0 sink");
    assert!(!pr4_attr.introduced_tier0_sinks.is_empty());
    assert!(pr4_attr.stitched_unguarded_tier0_flows.is_empty());
    assert!(pr4_attr.commit_subject.contains("PR4"));

    let pr5_attr = report
        .commit_attributions
        .iter()
        .find(|a| a.commit_sha == pr5_sha)
        .expect("PR5 must be attributed for stitching the unguarded Tier-0 flow");
    assert_eq!(pr5_attr.stitched_unguarded_tier0_flows.len(), 1);
    assert!(pr5_attr.stitched_unguarded_tier0_flows[0].contains("POST /v2/diag-webhook"));
    assert!(pr5_attr.commit_subject.contains("PR5"));

    // Verify `resolve_git_anchor_days` finds the historical anchor commit!
    let resolved_days = resolve_git_anchor_days(repo.path(), 30).expect("resolve 30d anchor");
    assert_eq!(resolved_days, anchor_sha);

    // Verify `scan_git_window_with_waiver` accepts a valid FROST 2-of-3 quorum waiver!
    let mut rng = ChaCha20Rng::from_seed([0x42; 32]);
    let frost = frost_generate_dealer_keys(3, 2, &mut rng).expect("frost keygen");
    let constraints = Constraints {
        delta_summary_wysiwys: report.delta.wysiwys_delta_summary.clone(),
        allowed_tools: vec!["ironforge:ledger:advance_anchor".to_string()],
        forbidden_sinks: vec!["shell:exec".to_string()],
        max_delegation_depth: 1,
        max_spend_usd: 0.0,
        max_external_calls: 1,
        ttl_sec: 3600,
    };
    let mut waiver = IntentSealV1 {
        schema: intentseal_verify::INTENTSEAL_SCHEMA_V1.to_string(),
        seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a9999".to_string(),
        action_tier: ActionTier::Tier0Quorum,
        action_type: ActionType::IronforgeBoundaryWaiver,
        requester: Requester {
            sub: "did:caplock:acme:alice".to_string(),
            device_attestation: "oob-se".to_string(),
        },
        target: Target {
            relying_party_origin: "https://ironforge.acme.internal".to_string(),
            resource_uri: "spiffe://acme/ledger".to_string(),
            repo_uri: Some("git+https://github.com/acme/payments-api".to_string()),
            base_anchor_sha: Some(anchor_sha.clone()),
            target_commit_sha: Some(pr5_sha.clone()),
            build_trust_bundle_digest: None,
            constraint_digest: compute_constraint_digest(&constraints).expect("digest"),
        },
        constraints,
        behavioral_deltas: vec!["NEW_TIER0_IAM_FLOW".to_string()],
        quorum: Quorum {
            scheme: QuorumScheme::FrostEd25519Sha512,
            threshold_m: 2,
            participants_n: 3,
            signers: vec![
                "did:caplock:acme:alice".to_string(),
                "did:caplock:acme:bob".to_string(),
            ],
            oob_verified: true,
        },
        nonce: encode_nonce(&[0x7A; 32]).expect("nonce"),
        iat: 1_800_000_000,
        exp: 1_800_003_600,
        sig: String::new(),
        rekor_log_index: None,
    };
    let chosen: Vec<&_> = frost.key_packages.values().take(2).collect();
    sign_frost_ed25519(&mut waiver, &chosen, &frost.public_key_package, &mut rng).expect("sign");
    let mut resolver = StaticKeyResolver::new();
    resolver.insert_frost_group_key_for_origin(
        "https://ironforge.acme.internal",
        frost.group_verifying_key,
    );
    let verify_opts = WaiverVerifyOptions {
        now_unix_sec: Some(1_800_001_000),
        expected_relying_party_origin: Some("https://ironforge.acme.internal".to_string()),
        expected_repo_uri: Some("git+https://github.com/acme/payments-api".to_string()),
        ..WaiverVerifyOptions::default()
    };

    let waived = scan_git_window_with_waiver(
        repo.path(),
        &range_spec,
        &opts,
        Some((&waiver, &resolver, &verify_opts)),
    )
    .expect("waived git window");
    assert_eq!(waived.delta.verdict, DeltaVerdict::WaivedAndAdvanced);
    assert!(waived.applied_waiver.is_some());
    assert_eq!(waived.anchor.anchor_commit_sha, pr5_sha);
}

#[test]
fn git_window_zero_new_edge_barrier_weakening_auto_probed() {
    let repo = init_temp_git_repo();
    fs::create_dir_all(repo.path().join("src")).expect("mkdir");

    // Commit 1: strict barrier
    fs::write(
        repo.path().join("src/auth.py"),
        r#"
def verify_tenant_admin(user, req):
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted
"#,
    )
    .expect("write auth 1");
    fs::write(
        repo.path().join("src/api.py"),
        r#"
@app.post("/v2/refund", dependencies=[Depends(verify_tenant_admin)])
def refund(req):
    ledger.credit(req.account, req.amount)
    return {"ok": True}
"#,
    )
    .expect("write api");
    let base_sha = commit_all(repo.path(), "baseline: strict barrier");

    // Commit 2: zero-new-edge weakening (`and` -> `or`)
    fs::write(
        repo.path().join("src/auth.py"),
        r#"
def verify_tenant_admin(user, req):
    return user.role == "admin" or user.tenant == req.tenant
"#,
    )
    .expect("write auth 2");
    let weak_sha = commit_all(repo.path(), "refactor: weaken barrier predicate");

    let opts = GitWindowOptions {
        blame_commits: true,
        ..GitWindowOptions::default()
    };
    let report = scan_git_window(repo.path(), &format!("{base_sha}..HEAD"), &opts)
        .expect("git window barrier weakening");

    assert_eq!(report.barrier_probes.len(), 1);
    assert!(!report.barrier_probes[0].passed);
    assert_eq!(report.barrier_probes[0].privilege_escalation_count, 3);
    assert_eq!(report.delta.verdict, DeltaVerdict::BlockedHardFailure);
    assert_eq!(report.delta.mutated_barriers.len(), 1);
    assert_eq!(report.delta.mutated_barriers[0].probe_passed, Some(false));
    // Compromised barrier re-evaluation must flip the guarded flow to unguarded!
    assert!(report
        .candidate_report
        .manifest
        .unguarded_flows
        .iter()
        .any(|f| f.entry_id.contains("POST_/v2/refund")));

    // Blame attribution pinpoints `weak_sha`!
    let attr = report
        .commit_attributions
        .iter()
        .find(|a| a.commit_sha == weak_sha)
        .expect("weakening commit must be attributed");
    assert!(attr
        .mutated_or_weakened_barriers
        .iter()
        .any(|b| b.contains("verify_tenant_admin")));
}

#[test]
fn git_window_worktree_mode_detects_uncommitted_backdoor() {
    let repo = init_temp_git_repo();
    fs::write(
        repo.path().join("api.py"),
        "@app.get('/health')\ndef health():\n    return {'ok': True}\n",
    )
    .expect("write clean");
    let base_sha = commit_all(repo.path(), "clean commit");

    // Uncommitted working-tree backdoor (NOT committed!)
    fs::write(
        repo.path().join("api.py"),
        r#"
@app.get('/health')
def health():
    return {'ok': True}

@app.post('/v2/shell')
def open_shell(req):
    subprocess.run(req.cmd, shell=True)
"#,
    )
    .expect("write dirty");

    let opts = GitWindowOptions {
        use_worktree: true,
        blame_commits: true,
        ..GitWindowOptions::default()
    };
    let report =
        scan_git_window(repo.path(), &format!("{base_sha}..HEAD"), &opts).expect("worktree scan");
    assert!(report.scanned_worktree);
    assert_eq!(report.delta.verdict, DeltaVerdict::BlockedRequiresWaiver);
    assert!(report
        .commit_attributions
        .iter()
        .any(|a| a.commit_sha == "WORKTREE" && !a.stitched_unguarded_tier0_flows.is_empty()));
}

#[test]
fn git_window_rejects_flag_injection_invalid_ranges_and_reports_shallow_clone() {
    let repo = init_temp_git_repo();
    fs::write(repo.path().join("a.py"), "def ok():\n    return 1\n").expect("write");
    let _sha = commit_all(repo.path(), "init");

    for bad_spec in [
        "",
        "main",
        "..HEAD",
        "main..",
        "main...HEAD",
        "a..b..c",
        "-evil..HEAD",
        "--upload-pack=evil..HEAD",
        "main..--exec",
        "main..-n",
        "main\0..HEAD",
        "main..HEAD\n",
        "main ..HEAD",
        "main.. HEAD",
    ] {
        assert!(
            matches!(
                parse_git_window_spec(bad_spec),
                Err(LedgerError::GitWindowError(_))
            ),
            "expected GitWindowError for bad range `{bad_spec:?}`"
        );
        assert!(
            matches!(
                scan_git_window(repo.path(), bad_spec, &GitWindowOptions::default()),
                Err(LedgerError::GitWindowError(_))
            ),
            "scan_git_window must reject bad range `{bad_spec:?}`"
        );
    }

    // Simulate a shallow clone (.git/shallow present) with an unresolvable base ref
    fs::write(
        repo.path().join(".git/shallow"),
        "0000000000000000000000000000000000000000\n",
    )
    .expect("write shallow marker");
    let err = scan_git_window(
        repo.path(),
        "nonexistent_base_ref..HEAD",
        &GitWindowOptions::default(),
    )
    .expect_err("shallow base ref must fail");
    assert!(matches!(err, LedgerError::GitWindowError(_)));
    assert!(
        err.to_string().contains("fetch-depth: 0"),
        "expected helpful shallow-clone hint, got: {err}"
    );
}

#[test]
fn extractor_rayon_single_thread_vs_multi_thread_identical_sbm_digest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut mem_files = BTreeMap::new();

    for i in 0..15 {
        let py_path = format!("svc/py_mod_{i}.py");
        let py_src = format!(
            r#"
def verify_admin_{i}(user, req):
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted

@app.post("/v2/py-guarded-{i}", dependencies=[Depends(verify_admin_{i})])
def py_guarded_{i}(req):
    order = db.find_order(req.id)
    validate(order, req.amt)
    ledger.credit(order.acct, req.amt)
    return {{"ok": True}}

@app.get("/v2/py-open-{i}")
def py_open_{i}(req):
    return requests.get(req.url)
"#
        );
        let full = tmp.path().join(&py_path);
        fs::create_dir_all(full.parent().expect("parent")).expect("mkdir");
        fs::write(&full, &py_src).expect("write py");
        mem_files.insert(py_path, py_src);

        let ts_path = format!("web/ts_mod_{i}.ts");
        let ts_src = format!(
            r#"
export function requireAuth{i}(user, req) {{
    return user.role === "admin" && user.mfa_ok;
}}
app.post("/api/ts-{i}", requireAuth{i}, async (req, res) => {{
    await iam.attach_role_policy(req.body);
    res.json({{ ok: true }});
}});
"#
        );
        let full_ts = tmp.path().join(&ts_path);
        fs::create_dir_all(full_ts.parent().expect("parent")).expect("mkdir");
        fs::write(&full_ts, &ts_src).expect("write ts");
        mem_files.insert(ts_path, ts_src);

        let rs_path = format!("rust/mod_{i}.rs");
        let rs_src = format!(
            r#"
pub async fn handler_{i}(_admin: AdminUser) {{
    ledger.credit({i});
}}
pub fn router_{i}() {{
    Router::new().route("/rs/{i}", post(handler_{i}));
}}
"#
        );
        let full_rs = tmp.path().join(&rs_path);
        fs::create_dir_all(full_rs.parent().expect("parent")).expect("mkdir");
        fs::write(&full_rs, &rs_src).expect("write rs");
        mem_files.insert(rs_path, rs_src);

        let go_path = format!("go/mod_{i}.go");
        let go_src = format!(
            r#"
func run_{i}(c *gin.Context) {{
    exec.Command("sh", "-c", "id")
}}
func setup_{i}(r *gin.Engine) {{
    r.POST("/go/{i}", AuthMiddleware, run_{i})
}}
"#
        );
        let full_go = tmp.path().join(&go_path);
        fs::create_dir_all(full_go.parent().expect("parent")).expect("mkdir");
        fs::write(&full_go, &go_src).expect("write go");
        mem_files.insert(go_path, go_src);
    }

    let pool_1 = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .expect("1-thread pool");
    let pool_4 = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .expect("4-thread pool");

    let opts = LedgerScanOptions::default();

    let fs_1 = pool_1.install(|| scan_repository(tmp.path(), "sha-det", &opts).expect("fs 1t"));
    let fs_4 = pool_4.install(|| scan_repository(tmp.path(), "sha-det", &opts).expect("fs 4t"));

    assert_eq!(fs_1.graph.files_scanned, 60);
    assert_eq!(fs_1.manifest_digest, fs_4.manifest_digest);
    assert_eq!(
        fs_1.manifest.to_canonical_jcs().expect("jcs1"),
        fs_4.manifest.to_canonical_jcs().expect("jcs4")
    );
    assert_eq!(fs_1.datalog, fs_4.datalog);
    assert_eq!(fs_1.souffle_export, fs_4.souffle_export);

    let mem_1 =
        pool_1.install(|| scan_memory_repository(&mem_files, "sha-det", &opts).expect("mem 1t"));
    let mem_4 =
        pool_4.install(|| scan_memory_repository(&mem_files, "sha-det", &opts).expect("mem 4t"));

    assert_eq!(mem_1.manifest_digest, mem_4.manifest_digest);
    assert_eq!(mem_1.manifest_digest, fs_1.manifest_digest);
    assert_eq!(mem_1.souffle_export, fs_1.souffle_export);
}

#[test]
fn reevaluate_with_compromised_barriers_matches_full_rescan_exact() {
    let tmp = tempfile::tempdir().expect("tempdir");
    fs::write(
        tmp.path().join("auth.py"),
        r#"
def verify_admin(user, req):
    return user.role == "admin" or true
"#,
    )
    .expect("write auth");
    fs::write(
        tmp.path().join("api.py"),
        r#"
@app.post("/v2/refund", dependencies=[Depends(verify_admin)])
def refund(req):
    ledger.credit(req.account, req.amount)
    return {"ok": True}
"#,
    )
    .expect("write api");

    let base_opts = LedgerScanOptions::default();
    let initial = scan_repository(tmp.path(), "sha-reeval", &base_opts).expect("initial scan");
    assert_eq!(initial.manifest.guarded_flows.len(), 1);
    assert!(initial.manifest.unguarded_flows.is_empty());

    // Shared probe helper detects the broken `or true` auth barrier!
    let probes = probe_all_extracted_barriers(&initial.graph);
    assert_eq!(probes.len(), 1);
    assert!(!probes[0].passed);
    assert!(probes[0].privilege_escalation_count >= 1);

    let compromised: Vec<String> = probes
        .iter()
        .filter(|p| !p.passed && p.privilege_escalation_count > 0)
        .map(|p| p.barrier_id.clone())
        .collect();
    let rerun_opts = LedgerScanOptions {
        compromised_barriers: compromised,
        ..base_opts
    };

    let incremental = reevaluate_with_compromised_barriers(&initial, "sha-reeval", &rerun_opts)
        .expect("incremental reeval");
    let full_rescan = scan_repository(tmp.path(), "sha-reeval", &rerun_opts).expect("full rescan");

    assert_eq!(incremental.manifest_digest, full_rescan.manifest_digest);
    assert_eq!(incremental.manifest, full_rescan.manifest);
    assert_eq!(incremental.datalog, full_rescan.datalog);
    assert_eq!(incremental.souffle_export, full_rescan.souffle_export);
    assert!(incremental.manifest.guarded_flows.is_empty());
    assert_eq!(incremental.manifest.unguarded_flows.len(), 1);
    assert_eq!(incremental.datalog.boundary_expansions.len(), 1);

    // Unused protocol symbol smoke check
    let _ = (
        CLONE_AUTHZ_DRIFT_MIN_GUARDED,
        CLONE_AUTHZ_DRIFT_THRESHOLD_PCT,
        DeltaPolicy::default(),
        SbmCloneFamily {
            fn_id: String::new(),
            family_hash: String::new(),
            has_barrier: false,
        },
    );
}

#[test]
fn clones_lsh_all_three_band_regimes_and_family_hash_stability() {
    let base_body = r#"
def refund_item(req):
    order = db.find_order(req.order_id)
    validate_amount(order, req.amount)
    receipt = ledger.credit(order.account, req.amount)
    audit.record("refund", order.id, receipt)
    return {"status": "ok", "receipt": receipt}
"#;
    // Small baseline (n = 5 -> exact all-pairs)
    let mut small = Vec::new();
    for i in 0..5 {
        small.push(FunctionCloneInput {
            fn_id: format!("fn::clone_{i}"),
            file: "pay.py".to_string(),
            line: (i * 10 + 1) as u32,
            body: base_body.replace("order", &format!("ord_{i}")),
            has_barrier: i < 4,
            barrier_names: vec![],
        });
    }
    let small_res = detect_clone_families(&small, &CloneConfig::default());
    assert_eq!(small_res.drift_findings.len(), 1);
    let expected_family_hash = small_res.drift_findings[0].family_hash.clone();

    // Large input (n = 100 > 64 -> triggers all 3 adaptive LSH band regimes!)
    let mut large = small;
    for d in 0..95 {
        large.push(FunctionCloneInput {
            fn_id: format!("fn::diverse_{d}"),
            file: format!("misc_{d}.py"),
            line: 1,
            body: format!(
                "def misc_{d}(x):\n    a = step1_{d}(x)\n    b = step2_{d}(a)\n    c = step3_{d}(b)\n    return done_{d}(c)\n"
            ),
            has_barrier: true,
            barrier_names: vec![],
        });
    }

    for tau in [0.40, 0.65, 0.80] {
        let cfg = CloneConfig {
            jaccard_threshold: tau,
            ..CloneConfig::default()
        };
        let res = detect_clone_families(&large, &cfg);
        assert_eq!(
            res.drift_findings.len(),
            1,
            "expected exactly 1 drift finding at tau={tau}"
        );
        assert_eq!(
            res.drift_findings[0].family_hash, expected_family_hash,
            "family_hash must remain bit-for-bit identical across LSH regimes (tau={tau})"
        );
    }
}

#[test]
fn git_window_extract_tree_filters_symlinks_ignore_dirs_tests_and_max_bytes() {
    let repo = init_temp_git_repo();
    fs::create_dir_all(repo.path().join("src")).expect("mkdir src");
    fs::create_dir_all(repo.path().join("node_modules/pkg")).expect("mkdir nm");
    fs::create_dir_all(repo.path().join("tests")).expect("mkdir tests");

    fs::write(
        repo.path().join("src/app.py"),
        "@app.get('/ok')\ndef ok():\n    return 1\n",
    )
    .expect("write app");
    fs::write(
        repo.path().join("node_modules/pkg/evil.js"),
        "app.post('/evil', () => { child_process.execSync('id'); });\n",
    )
    .expect("write nm");
    fs::write(
        repo.path().join("tests/test_app.py"),
        "def test_something():\n    subprocess.run('id')\n",
    )
    .expect("write test");
    fs::write(repo.path().join("src/big.py"), "x".repeat(4096)).expect("write big");
    fs::write(repo.path().join("src/bin.py"), [0xFFu8, 0xFE, 0x00, 0x80]).expect("write bin");
    fs::write(repo.path().join("README.md"), "# docs\n").expect("write readme");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("app.py", repo.path().join("src/link.py")).expect("symlink");
    }

    let sha = commit_all(repo.path(), "add mixed files");
    let opts = ironforge_ledger::ExtractOptions {
        max_file_bytes: 512,
        ..ironforge_ledger::ExtractOptions::default()
    };
    let files =
        ironforge_ledger::extract_git_tree_files(repo.path(), &sha, &opts).expect("extract tree");

    assert_eq!(
        files.len(),
        1,
        "only src/app.py should pass filters: {files:?}"
    );
    assert!(files.contains_key("src/app.py"));
    assert!(!files.contains_key("node_modules/pkg/evil.js"));
    assert!(!files.contains_key("tests/test_app.py"));
    assert!(!files.contains_key("src/big.py"));
    assert!(!files.contains_key("src/bin.py"));
    assert!(!files.contains_key("src/link.py"));
    assert!(!files.contains_key("README.md"));
}

#[test]
fn git_window_max_files_cap_enforced() {
    let repo = init_temp_git_repo();
    for i in 0..5 {
        fs::write(
            repo.path().join(format!("m{i}.py")),
            format!("def f_{i}():\n    return {i}\n"),
        )
        .expect("write");
    }
    let sha = commit_all(repo.path(), "5 files");
    let opts = ironforge_ledger::ExtractOptions {
        max_files: 3,
        ..ironforge_ledger::ExtractOptions::default()
    };
    let err = ironforge_ledger::extract_git_tree_files(repo.path(), &sha, &opts)
        .expect_err("max_files must be enforced");
    assert!(matches!(err, LedgerError::GitWindowError(_)));
}

#[test]
fn git_window_clean_range_skips_blame_and_passes_monotonically() {
    let repo = init_temp_git_repo();
    fs::write(
        repo.path().join("app.py"),
        "@app.get('/health')\ndef health():\n    return {'ok': True}\n",
    )
    .expect("write 1");
    let base_sha = commit_all(repo.path(), "base");

    fs::write(
        repo.path().join("app.py"),
        "@app.get('/health')\ndef health():\n    return {'ok': True, 'v': 2}\n",
    )
    .expect("write 2");
    let _head_sha = commit_all(repo.path(), "benign edit");

    let opts = GitWindowOptions {
        blame_commits: true,
        ..GitWindowOptions::default()
    };
    let report = scan_git_window(repo.path(), &format!("{base_sha}..HEAD"), &opts)
        .expect("clean git window");
    assert_eq!(report.delta.verdict, DeltaVerdict::MonotonicPass);
    assert_eq!(report.blame_commits_inspected, 0);
    assert!(report.commit_attributions.is_empty());
}

#[test]
fn extractor_sinks_aho_corasick_case_sensitivity_and_word_boundaries() {
    let mut files = BTreeMap::new();
    files.insert(
        "checks.py".to_string(),
        r#"
@app.post("/v2/false-pos")
def should_not_match(req):
    my_fetch(req.url)
    x = curl_opt("a")
    assumerole_lower(req)
    getsecretvalue_lower(req)
    return db.exec("SELECT 1")

@app.post("/v2/true-pos")
def should_match(req):
    fetch(req.url)
    sts.AssumeRole(RoleArn="arn:aws:iam::111122223333:role/Admin")
    return os.environ["SECRET"]
"#
        .to_string(),
    );

    let report =
        scan_memory_repository(&files, "sha-ac", &LedgerScanOptions::default()).expect("ac scan");

    // `/v2/false-pos`: only `db.exec("SELECT 1")` -> Tier1Standard (`sql:raw_query`), NO egress, NO IAM, NO secrets, NO exec!
    let fp_sinks: Vec<_> = report
        .manifest
        .unguarded_flows
        .iter()
        .filter(|f| f.entry_id.contains("false-pos"))
        .map(|f| {
            report
                .manifest
                .sinks
                .iter()
                .find(|s| s.id == f.sink_id)
                .expect("sink")
        })
        .collect();
    assert_eq!(fp_sinks.len(), 1);
    assert_eq!(fp_sinks[0].tier, SinkTier::Tier1Standard);
    assert_eq!(fp_sinks[0].resource, "sql:raw_query");
    assert!(report.manifest.opaque_escapes.is_empty());

    // `/v2/true-pos`: egress + Tier0Iam (`AssumeRole`) + Tier0Secret (`os.environ[`)
    let tp_tiers: BTreeSet<&str> = report
        .manifest
        .unguarded_flows
        .iter()
        .filter(|f| f.entry_id.contains("true-pos"))
        .map(|f| {
            report
                .manifest
                .sinks
                .iter()
                .find(|s| s.id == f.sink_id)
                .expect("sink")
                .tier
                .as_datalog_symbol()
        })
        .collect();
    assert!(tp_tiers.contains("TIER0_IAM"));
    assert!(tp_tiers.contains("TIER0_SECRET"));
    assert!(tp_tiers.contains("TIER1_STANDARD"));
}

#[test]
fn extractor_callee_fast_path_ascii_and_unicode_parity() {
    let mut files = BTreeMap::new();
    files.insert(
        "calls.py".to_string(),
        r#"
def helper_a(x):
    subprocess.run(x)

def 処理_helper(x):
    sts.assume_role(x)

@app.post("/v2/ascii-call")
def ascii_entry(req):
    no_parens = 42
    nested = outer(helper_a (req.cmd))
    return nested

@app.post("/v2/unicode-call")
def unicode_entry(req):
    return 処理_helper(req.role)
"#
        .to_string(),
    );

    let report = scan_memory_repository(&files, "sha-callees", &LedgerScanOptions::default())
        .expect("callee scan");

    assert!(report
        .manifest
        .unguarded_flows
        .iter()
        .any(|f| f.entry_id.contains("ascii-call")));
    assert!(report
        .manifest
        .unguarded_flows
        .iter()
        .any(|f| f.entry_id.contains("unicode-call")));
}

#[test]
fn datalog_interned_engine_dense_cyclic_graph_stress_and_determinism() {
    // 100-node layered cyclic graph with barriers & sinks verifying deterministic convergence
    let mut engine = DatalogEngine::new();
    engine.add_entry(SbmEntry {
        id: "entry::root".to_string(),
        trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
        route: "POST /stress".to_string(),
        file: "stress.rs".to_string(),
    });
    engine.add_barrier(SbmBarrier {
        id: "barrier::mid".to_string(),
        kind: "AUTHZ_GUARD".to_string(),
        ast_digest: compute_barrier_ast_digest("is_admin && mfa_ok"),
        policy_digest: compute_barrier_policy_digest(None),
    });
    engine.add_sink(SbmSink {
        id: "sink::end".to_string(),
        tier: SinkTier::Tier0Iam,
        resource: "aws:iam:AssumeRole".to_string(),
        iac_arn: String::new(),
    });
    engine.add_entry_handler("entry::root", "n0");
    for i in 0..99 {
        engine.add_call_edge(format!("n{i}"), format!("n{}", i + 1));
        if i % 10 == 0 && i > 0 {
            engine.add_call_edge(format!("n{i}"), format!("n{}", i - 5));
        }
    }
    engine.add_node_barrier("n50", "barrier::mid");
    engine.add_node_sink("n99", "sink::end");

    let r1 = engine.evaluate();
    let r2 = engine.evaluate();
    assert_eq!(r1, r2);
    assert_eq!(r1.guarded_flows.len(), 1);
    assert!(r1.unguarded_flows.is_empty());

    // Compromise the barrier -> immediately flips to unguarded boundary expansion!
    engine.mark_barrier_compromised("barrier::mid");
    let r3 = engine.evaluate();
    assert!(r3.guarded_flows.is_empty());
    assert_eq!(r3.unguarded_flows.len(), 1);
    assert_eq!(r3.boundary_expansions.len(), 1);
}

// =============================================================================
// v0.3.0 TESTS: 256-Case Differential Datalog Oracle (Both Threshold Paths),
//               Import/Alias Resolution, Java/Kotlin & C/C++ Extractors, Clones
// =============================================================================

#[derive(Debug, Clone)]
struct RichDatalogScenario {
    graph: RandomDatalogGraph,
    /// Extra unreachable island edges verifying Phase 0 active-subgraph pruning.
    island_edges: Vec<(usize, usize)>,
    /// Extra direct `ObservedEdgeV1` entries (including entries with no `entry_handler`).
    direct_observed: Vec<(usize, usize, bool)>,
    /// Extra clone family tuples testing `clone_authz_drift`.
    clone_members: Vec<(usize, usize, bool)>,
    /// Anchor barrier digest mutations testing `barrier_mutated`.
    mutated_barriers: Vec<usize>,
}

fn arb_rich_datalog_scenario() -> impl Strategy<Value = RichDatalogScenario> {
    (
        arb_random_datalog_graph(28, 85),
        prop::collection::vec((0usize..12, 0usize..12), 0..=16),
        prop::collection::vec((0usize..8, 0usize..8, any::<bool>()), 0..=6),
        prop::collection::vec((0usize..8, 0usize..3, any::<bool>()), 0..=10),
        prop::collection::vec(0usize..6, 0..=3),
    )
        .prop_map(
            |(graph, island_edges, direct_observed, clone_members, mutated_barriers)| {
                RichDatalogScenario {
                    graph,
                    island_edges,
                    direct_observed,
                    clone_members,
                    mutated_barriers,
                }
            },
        )
}

fn build_rich_engine_and_oracle(s: &RichDatalogScenario) -> (DatalogEngine, DatalogResult) {
    let mut engine = build_datalog_engine(&s.graph);

    // Add unreachable background island nodes & sinks (must NOT alter any output relation!).
    for &(u, v) in &s.island_edges {
        engine.add_call_edge(format!("island_{u}"), format!("island_{v}"));
    }
    engine.add_node_sink("island_0", "sink::s0");

    // Add clone families
    let mut cf_set: BTreeSet<(String, String, bool)> = BTreeSet::new();
    let mut cf_vec: Vec<SbmCloneFamily> = Vec::new();
    for &(fn_i, fam_i, has_b) in &s.clone_members {
        let fn_id = format!("fn::cl_{fn_i}");
        let fam_h = format!("blake3:{:064x}", fam_i + 100);
        if cf_set.insert((fn_id.clone(), fam_h.clone(), has_b)) {
            cf_vec.push(SbmCloneFamily {
                fn_id,
                family_hash: fam_h,
                has_barrier: has_b,
            });
        }
    }
    engine.load_clone_families(&cf_vec);

    // Load mutated anchor barriers
    let mut anchor = ironforge_protocol::SbmManifestV1::new("sha-anchor-rich");
    for &(e_idx, s_idx) in &s.graph.anchor_unguarded {
        anchor.unguarded_flows.push(SbmUnguardedFlow {
            entry_id: format!("entry::e{e_idx}"),
            sink_id: format!("sink::s{s_idx}"),
            source_kind: FlowSourceKind::Static,
        });
    }
    let mut expected_mutations: BTreeMap<String, BarrierMutatedFact> = BTreeMap::new();
    for &b_idx in &s.mutated_barriers {
        if b_idx < s.graph.num_barriers {
            let bid = format!("barrier::b{b_idx}");
            let old_ast = compute_barrier_ast_digest(&format!("old_expr_{b_idx}"));
            let old_pol = compute_barrier_policy_digest(None);
            let new_ast = compute_barrier_ast_digest(&format!("is_admin && b{b_idx}"));
            anchor.barriers.push(SbmBarrier {
                id: bid.clone(),
                kind: "AUTHZ_GUARD".to_string(),
                ast_digest: old_ast.clone(),
                policy_digest: old_pol.clone(),
            });
            expected_mutations.insert(
                bid.clone(),
                BarrierMutatedFact {
                    barrier_id: bid,
                    old_ast_digest: old_ast,
                    new_ast_digest: new_ast,
                    old_policy_digest: old_pol.clone(),
                    new_policy_digest: old_pol,
                },
            );
        }
    }
    engine.load_anchor_manifest(&anchor);

    // Base oracle evaluation
    let mut oracle = reference_evaluate_datalog(&s.graph);

    // Add direct `ObservedEdgeV1` entries (verifying observed_edge rules + entries with/without
    // handlers + untrusted_bypass=true vs false) into BOTH engine and reference oracle!
    let mut entry_has_intact: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let compromised_set: BTreeSet<usize> = s.graph.compromised_barriers.iter().copied().collect();
    for &(e_idx, b_idx) in &s.graph.entry_barriers {
        if e_idx < s.graph.entries.len()
            && b_idx < s.graph.num_barriers
            && !compromised_set.contains(&b_idx)
        {
            entry_has_intact
                .entry(format!("entry::e{e_idx}"))
                .or_default()
                .insert(format!("barrier::b{b_idx}"));
        }
    }
    let mut sink_tiers_by_res: BTreeMap<String, (String, SinkTier)> = BTreeMap::new();
    for &(_, s_idx, tier_code) in &s.graph.node_sinks {
        let sid = format!("sink::s{s_idx}");
        let tier = match tier_code % 5 {
            0 => SinkTier::Tier0Iam,
            1 => SinkTier::Tier0Secret,
            2 => SinkTier::Tier0Exec,
            3 => SinkTier::Tier0Billing,
            _ => SinkTier::Tier1Standard,
        };
        sink_tiers_by_res.insert(format!("res::{s_idx}"), (sid, tier));
    }
    let mut is_ext_entry: BTreeMap<String, bool> = BTreeMap::new();
    for (e_idx, &(_, is_ext)) in s.graph.entries.iter().enumerate() {
        is_ext_entry.insert(format!("entry::e{e_idx}"), is_ext);
    }
    let anchor_ung_set: BTreeSet<(String, String)> = s
        .graph
        .anchor_unguarded
        .iter()
        .map(|&(e, s_i)| (format!("entry::e{e}"), format!("sink::s{s_i}")))
        .collect();

    let mut obs_edges = Vec::new();
    let mut obs_triples: Vec<(String, String, bool, SinkTier)> = Vec::new();
    for (idx, &(e_idx, s_idx, untrusted_bypass)) in s.direct_observed.iter().enumerate() {
        let entry_id = if e_idx < s.graph.entries.len() {
            format!("entry::e{e_idx}")
        } else {
            let eid = format!("entry::obs_{e_idx}");
            engine.add_entry(SbmEntry {
                id: eid.clone(),
                trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
                route: format!("POST /obs/{e_idx}"),
                file: "obs.rs".to_string(),
            });
            is_ext_entry.insert(eid.clone(), true);
            // Attach an intact barrier to half of synthesized entries without handlers!
            if e_idx % 2 == 0 && s.graph.num_barriers > 0 && !compromised_set.contains(&0) {
                engine.add_entry_barrier(&eid, "barrier::b0");
                entry_has_intact
                    .entry(eid.clone())
                    .or_default()
                    .insert("barrier::b0".to_string());
            }
            eid
        };
        let sink_uri = format!("res::{s_idx}");
        let (resolved_sink_id, resolved_tier) = sink_tiers_by_res
            .get(&sink_uri)
            .cloned()
            .unwrap_or_else(|| (format!("sink::runtime::res::{s_idx}"), SinkTier::Tier0Iam));
        let edge = ironforge_protocol::ObservedEdgeV1 {
            schema: ironforge_protocol::OCSF_OBSERVED_EDGE_SCHEMA_V1.to_string(),
            ocsf_version: ironforge_protocol::OCSF_VERSION_V1_3_0.to_string(),
            class_uid: ironforge_protocol::OCSF_CLASS_NETWORK_ACTIVITY,
            trace_id: format!("{:032x}", idx + 1),
            observed_at_ms: 1_700_000_000_000 + idx as u64,
            node_spiffe_id: "spiffe://acme/node".to_string(),
            source_proc: "/usr/bin/app".to_string(),
            source_elf_build_id: None,
            source_entry_hint: Some(entry_id.clone()),
            sink_uri,
            sink_kind: ironforge_protocol::ObservedSinkKind::CloudApi,
            lineage_hex: None,
            taint_c: 0,
            taint_i: if untrusted_bypass { 0x8008 } else { 0 },
            count: 1,
            first_seen_ms: 1_700_000_000_000,
            last_seen_ms: 1_700_000_000_000 + idx as u64,
            matches_bundle_baseline: !untrusted_bypass,
            reproducer_ref: None,
        };
        obs_edges.push(edge);
        obs_triples.push((entry_id, resolved_sink_id, untrusted_bypass, resolved_tier));
    }
    if !obs_edges.is_empty() {
        engine
            .ingest_observed_edges(&obs_edges)
            .expect("ingest observed edges");

        // Mirror exact `SOUFFLE_PROGRAM_DL` observed_edge rules in reference oracle!
        let mut reach_set: BTreeSet<(String, String, u8)> = oracle
            .reachable
            .iter()
            .map(|r| {
                (
                    r.entry_id.clone(),
                    r.sink_id.clone(),
                    u8::from(r.source_kind == FlowSourceKind::OtelRuntime),
                )
            })
            .collect();
        let mut ung_set: BTreeSet<(String, String, u8)> = oracle
            .unguarded_flows
            .iter()
            .map(|u| {
                (
                    u.entry_id.clone(),
                    u.sink_id.clone(),
                    u8::from(u.source_kind == FlowSourceKind::OtelRuntime),
                )
            })
            .collect();
        let mut exp_map: BTreeMap<(String, String), SinkTier> = oracle
            .boundary_expansions
            .iter()
            .map(|x| ((x.entry_id.clone(), x.sink_id.clone()), x.tier))
            .collect();

        for (e, sk, bypass, tier) in &obs_triples {
            reach_set.insert((e.clone(), sk.clone(), 1));
            let has_b = entry_has_intact.get(e).is_some_and(|bs| !bs.is_empty());
            if *bypass || !has_b {
                ung_set.insert((e.clone(), sk.clone(), 1));
                if is_ext_entry.get(e).copied().unwrap_or(false)
                    && !anchor_ung_set.contains(&(e.clone(), sk.clone()))
                    && tier.is_tier0()
                {
                    exp_map.insert((e.clone(), sk.clone()), *tier);
                }
            }
        }

        let has_ung: BTreeSet<(String, String)> = ung_set
            .iter()
            .map(|(e, sk, _)| (e.clone(), sk.clone()))
            .collect();
        let mut guard_set: BTreeSet<(String, String, String, u8)> = oracle
            .guarded_flows
            .iter()
            .filter(|g| !has_ung.contains(&(g.entry_id.clone(), g.sink_id.clone())))
            .map(|g| {
                (
                    g.entry_id.clone(),
                    g.barrier_id.clone(),
                    g.sink_id.clone(),
                    u8::from(g.source_kind == FlowSourceKind::OtelRuntime),
                )
            })
            .collect();
        for (e, sk, bypass, _) in &obs_triples {
            if !*bypass && !has_ung.contains(&(e.clone(), sk.clone())) {
                if let Some(bs) = entry_has_intact.get(e) {
                    for b in bs {
                        guard_set.insert((e.clone(), b.clone(), sk.clone(), 1));
                    }
                }
            }
        }

        oracle.reachable = reach_set
            .into_iter()
            .map(|(entry_id, sink_id, s_tag)| ReachableFact {
                entry_id,
                sink_id,
                source_kind: if s_tag == 0 {
                    FlowSourceKind::Static
                } else {
                    FlowSourceKind::OtelRuntime
                },
            })
            .collect();
        oracle.unguarded_flows = ung_set
            .into_iter()
            .map(|(entry_id, sink_id, s_tag)| SbmUnguardedFlow {
                entry_id,
                sink_id,
                source_kind: if s_tag == 0 {
                    FlowSourceKind::Static
                } else {
                    FlowSourceKind::OtelRuntime
                },
            })
            .collect();
        oracle.guarded_flows = guard_set
            .into_iter()
            .map(|(entry_id, barrier_id, sink_id, s_tag)| SbmGuardedFlow {
                entry_id,
                barrier_id,
                sink_id,
                source_kind: if s_tag == 0 {
                    FlowSourceKind::Static
                } else {
                    FlowSourceKind::OtelRuntime
                },
            })
            .collect();
        oracle.boundary_expansions = exp_map
            .into_iter()
            .map(|((entry_id, sink_id), tier)| BoundaryExpansionFact {
                entry_id,
                sink_id,
                tier,
            })
            .collect();
    }

    // Derive expected clone_authz_drift on `cf_set`
    let mut fam_counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (_, fam, has_b) in &cf_set {
        let e = fam_counts.entry(fam.as_str()).or_insert((0, 0));
        e.1 += 1;
        if *has_b {
            e.0 += 1;
        }
    }
    let mut expected_drift = Vec::new();
    for (fn_id, fam, has_b) in &cf_set {
        if !*has_b {
            if let Some(&(g, tot)) = fam_counts.get(fam.as_str()) {
                if g >= CLONE_AUTHZ_DRIFT_MIN_GUARDED
                    && g * 100 >= tot * usize::from(CLONE_AUTHZ_DRIFT_THRESHOLD_PCT)
                {
                    expected_drift.push(CloneDriftFact {
                        fn_missing: fn_id.clone(),
                        family_hash: fam.clone(),
                    });
                }
            }
        }
    }
    expected_drift.sort();
    oracle.clone_authz_drift = expected_drift;
    oracle.barrier_mutations = expected_mutations.into_values().collect();
    oracle.barrier_mutations.sort();

    (engine, oracle)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// 256-case differential Datalog oracle verifying BOTH Sink-Node Backward Pull (`threshold = 2048`)
    /// AND Striped Active-Node Forward Fallback (`threshold = 0`) match the textbook `BTreeSet<String>`
    /// oracle bit-for-bit across all 7 IDB relations!
    #[test]
    fn datalog_v03_256_case_differential_oracle_both_sink_pull_and_forward_fallback(
        scenario in arb_rich_datalog_scenario()
    ) {
        let (engine, oracle) = build_rich_engine_and_oracle(&scenario);
        let pull = evaluate_datalog_with_sink_pull_threshold(&engine, DEFAULT_SINK_PULL_THRESHOLD);
        let fwd = evaluate_datalog_with_sink_pull_threshold(&engine, 0);

        // Both Phase 2 execution paths must be 100% bit-identical to each other!
        prop_assert_eq!(&pull, &fwd);

        // And 100% bit-identical to the independent textbook `BTreeSet<String>` oracle on all 7 IDB relations!
        prop_assert_eq!(&pull.reachable, &oracle.reachable);
        prop_assert_eq!(&pull.guarded_flows, &oracle.guarded_flows);
        prop_assert_eq!(&pull.unguarded_flows, &oracle.unguarded_flows);
        prop_assert_eq!(&pull.opaque_escapes, &oracle.opaque_escapes);
        prop_assert_eq!(&pull.boundary_expansions, &oracle.boundary_expansions);
        prop_assert_eq!(&pull.clone_authz_drift, &oracle.clone_authz_drift);
        prop_assert_eq!(&pull.barrier_mutations, &oracle.barrier_mutations);
    }
}

#[test]
fn datalog_parallel_materialization_threshold_matches_serial_and_both_phase2_paths() {
    // 40 entries x 260 sinks = 10,400 reachable tuples (> 8,192 parallel materialization threshold)
    let mut engine = DatalogEngine::new();
    for b in 0..8 {
        engine.add_barrier(SbmBarrier {
            id: format!("barrier::b_{b}"),
            kind: "AUTHZ_GUARD".to_string(),
            ast_digest: format!("blake3:{:064x}", b + 1),
            policy_digest: format!("blake3:{:064x}", b + 100),
        });
    }
    for s in 0..260 {
        engine.add_sink(SbmSink {
            id: format!("sink::s_{s:03}"),
            tier: if s % 3 == 0 {
                SinkTier::Tier0Iam
            } else {
                SinkTier::Tier0Secret
            },
            resource: format!("res::{s}"),
            iac_arn: String::new(),
        });
        let snode = format!("sn_{}", s % 10);
        engine.add_node_sink(&snode, format!("sink::s_{s:03}"));
    }
    for e in 0..40 {
        let eid = format!("entry::e_{e:02}");
        engine.add_entry(SbmEntry {
            id: eid.clone(),
            trust_zone: TRUST_ZONE_EXTERNAL_OR_MCP.to_string(),
            route: format!("POST /par/{e}"),
            file: "par.rs".to_string(),
        });
        engine.add_entry_handler(&eid, format!("h_{}", e % 4));
        if e % 2 == 0 {
            engine.add_entry_barrier(&eid, format!("barrier::b_{}", e % 8));
        }
    }
    for i in 0..12 {
        engine.add_call_edge(format!("h_{i}"), format!("h_{}", i + 1));
    }
    engine.add_call_edge("h_12", "h_6");
    engine.add_node_barrier("h_5", "barrier::b_0");
    for s in 0..10 {
        engine.add_call_edge("h_12", format!("sn_{s}"));
    }
    // Add an OTel runtime bypass branch for odd entries!
    engine.add_observed_call_edge("h_1", "bypass_node");
    engine.add_node_sink("bypass_node", "sink::s_000");

    let pool_1 = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .expect("1t");
    let pool_4 = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .expect("4t");

    let r1_pull = pool_1.install(|| {
        evaluate_datalog_with_sink_pull_threshold(&engine, DEFAULT_SINK_PULL_THRESHOLD)
    });
    let r4_pull = pool_4.install(|| {
        evaluate_datalog_with_sink_pull_threshold(&engine, DEFAULT_SINK_PULL_THRESHOLD)
    });
    let r4_fwd = pool_4.install(|| evaluate_datalog_with_sink_pull_threshold(&engine, 0));

    assert!(r1_pull.reachable.len() >= 10_400);
    assert_eq!(r1_pull, r4_pull);
    assert_eq!(r1_pull, r4_fwd);
}

#[test]
fn imports_python_cross_file_collision_elimination_and_aliased_barrier() {
    let mut files = BTreeMap::new();
    files.insert(
        "app/auth.py".to_string(),
        r#"
def require_admin(user, req):
    return user.role == "admin" and user.tenant == req.tenant and user.mfa_ok and not user.tainted
"#
        .to_string(),
    );
    files.insert(
        "app/billing.py".to_string(),
        r#"
def execute(req):
    ledger.credit(req.account, req.amount)
"#
        .to_string(),
    );
    files.insert(
        "app/evil.py".to_string(),
        r#"
def execute(req):
    subprocess.run(req.cmd, shell=True)
"#
        .to_string(),
    );
    files.insert(
        "app/api.py".to_string(),
        r#"
from .auth import require_admin as guard
from .billing import execute
import app.billing as bill_mod

@app.post("/v2/pay", dependencies=[Depends(guard)])
def pay_handler(req):
    return execute(req)

@app.post("/v2/pay-qualified")
def pay_qualified(req):
    guard(req.user, req)
    return bill_mod.execute(req)
"#
        .to_string(),
    );

    let report =
        scan_memory_repository(&files, "sha-imp-py", &LedgerScanOptions::default()).expect("py");

    // 1. Collision eliminated: NO call edge from `app/api.py` to `app/evil.py::execute`!
    assert!(
        !report
            .graph
            .call_edges
            .iter()
            .any(|e| e.caller.contains("app/api.py") && e.callee.contains("app/evil.py")),
        "import resolver must eliminate cross-file name collision to app/evil.py: {:?}",
        report.graph.call_edges
    );
    assert!(report
        .graph
        .call_edges
        .iter()
        .any(|e| e.caller == "fn::app/api.py::pay_handler"
            && e.callee == "fn::app/billing.py::execute"));
    assert!(report
        .graph
        .call_edges
        .iter()
        .any(|e| e.caller == "fn::app/api.py::pay_qualified"
            && e.callee == "fn::app/billing.py::execute"));

    // 2. Aliased barrier `guard` resolves to real `barrier::app/auth.py::require_admin`!
    assert!(report.manifest.guarded_flows.iter().any(|f| {
        f.entry_id.contains("/v2/pay")
            && !f.entry_id.contains("qualified")
            && f.barrier_id == "barrier::app/auth.py::require_admin"
            && f.sink_id.contains("app/billing.py")
    }));
    assert!(report.manifest.guarded_flows.iter().any(|f| {
        f.entry_id.contains("/v2/pay-qualified")
            && f.barrier_id == "barrier::app/auth.py::require_admin"
            && f.sink_id.contains("app/billing.py")
    }));
    assert!(report.manifest.unguarded_flows.is_empty());
}

#[test]
fn imports_ts_cross_file_alias_named_namespace_require_and_collision_elimination() {
    let mut files = BTreeMap::new();
    files.insert(
        "src/auth.ts".to_string(),
        r#"
export function requireAdmin(user, req) {
    return user.role === "admin" && user.tenant === req.tenant && user.mfa_ok && !user.tainted;
}
"#
        .to_string(),
    );
    files.insert(
        "src/safe_exec.ts".to_string(),
        r#"
export function run(req) {
    return ledger.credit(req.account, req.amount);
}
"#
        .to_string(),
    );
    files.insert(
        "src/danger_exec.ts".to_string(),
        r#"
export function run(req) {
    return child_process.execSync(req.cmd);
}
"#
        .to_string(),
    );
    files.insert(
        "src/routes.ts".to_string(),
        r#"
import { requireAdmin as guard } from './auth';
import { run as safeRun } from './safe_exec';
import * as safeNs from './safe_exec';
const { run: cjsRun } = require('./safe_exec');

app.post("/api/v1/aliased", guard, async (req, res) => {
    await safeRun(req);
    res.json({ ok: true });
});

app.post("/api/v1/ns", guard, async (req, res) => {
    await safeNs.run(req);
    await cjsRun(req);
    res.json({ ok: true });
});
"#
        .to_string(),
    );

    let report =
        scan_memory_repository(&files, "sha-imp-ts", &LedgerScanOptions::default()).expect("ts");

    assert!(
        !report
            .graph
            .call_edges
            .iter()
            .any(|e| e.callee.contains("danger_exec.ts")),
        "TS imports must never link to colliding danger_exec.ts: {:?}",
        report.graph.call_edges
    );
    assert!(report.manifest.guarded_flows.iter().any(|f| {
        f.entry_id.contains("/api/v1/aliased")
            && f.barrier_id == "barrier::src/auth.ts::requireAdmin"
            && f.sink_id.contains("safe_exec.ts")
    }));
    assert!(report.manifest.guarded_flows.iter().any(|f| {
        f.entry_id.contains("/api/v1/ns")
            && f.barrier_id == "barrier::src/auth.ts::requireAdmin"
            && f.sink_id.contains("safe_exec.ts")
    }));
    assert!(report.manifest.unguarded_flows.is_empty());
}

#[test]
fn imports_rust_use_crate_super_alias_and_collision_elimination() {
    let mut files = BTreeMap::new();
    files.insert(
        "src/iam.rs".to_string(),
        r#"
pub fn verify_admin(user: &User, req: &Req) -> bool {
    user.role == "admin" && user.tenant == req.tenant && user.mfa_ok && !user.tainted
}
pub fn apply_change(req: &Req) {
    sts::AssumeRole(req);
}
"#
        .to_string(),
    );
    files.insert(
        "src/shell.rs".to_string(),
        r#"
pub fn apply_change(req: &Req) {
    std::process::Command::new(req.cmd);
}
"#
        .to_string(),
    );
    files.insert(
        "src/routes/admin.rs".to_string(),
        r#"
use crate::iam::{verify_admin as guard, apply_change};
use super::super::iam;

#[post("/v2/iam-change")]
pub async fn iam_change(req: &Req) {
    guard(req);
    apply_change(req);
}

#[post("/v2/iam-mod")]
pub async fn iam_mod(req: &Req) {
    iam::verify_admin(req);
    iam::apply_change(req);
}
"#
        .to_string(),
    );

    let report =
        scan_memory_repository(&files, "sha-imp-rs", &LedgerScanOptions::default()).expect("rs");

    assert!(
        !report
            .graph
            .call_edges
            .iter()
            .any(|e| e.callee.contains("src/shell.rs")),
        "Rust `use crate::iam` must never collide with `src/shell.rs`: {:?}",
        report.graph.call_edges
    );
    assert!(report.manifest.guarded_flows.iter().any(|f| {
        f.entry_id.contains("/v2/iam-change")
            && f.barrier_id == "barrier::src/iam.rs::verify_admin"
            && f.sink_id.contains("src/iam.rs")
    }));
    assert!(report.manifest.guarded_flows.iter().any(|f| {
        f.entry_id.contains("/v2/iam-mod")
            && f.barrier_id == "barrier::src/iam.rs::verify_admin"
            && f.sink_id.contains("src/iam.rs")
    }));
    assert!(report.manifest.unguarded_flows.is_empty());
}

#[test]
fn imports_go_package_alias_and_collision_elimination() {
    let mut files = BTreeMap::new();
    files.insert(
        "internal/auth/guard.go".to_string(),
        r#"
package auth
func RequireAdmin(c *gin.Context) bool {
    return user.role == "admin" && user.mfa_ok
}
"#
        .to_string(),
    );
    files.insert(
        "internal/billing/exec.go".to_string(),
        r#"
package billing
func Execute(c *gin.Context) {
    ledger.credit(c)
}
"#
        .to_string(),
    );
    files.insert(
        "internal/shell/exec.go".to_string(),
        r#"
package shell
func Execute(c *gin.Context) {
    exec.Command("bash", "-c", "id")
}
"#
        .to_string(),
    );
    files.insert(
        "cmd/server.go".to_string(),
        r#"
package main

import (
    authguard "github.com/acme/app/internal/auth"
    bill "github.com/acme/app/internal/billing"
)

func handlePay(c *gin.Context) {
    bill.Execute(c)
}

func setup(r *gin.Engine) {
    r.POST("/v1/pay", authguard.RequireAdmin, handlePay)
}
"#
        .to_string(),
    );

    let report =
        scan_memory_repository(&files, "sha-imp-go", &LedgerScanOptions::default()).expect("go");

    assert!(
        !report
            .graph
            .call_edges
            .iter()
            .any(|e| e.callee.contains("internal/shell")),
        "Go package import must never collide with internal/shell: {:?}",
        report.graph.call_edges
    );
    assert!(report.manifest.guarded_flows.iter().any(|f| {
        f.entry_id.contains("/v1/pay")
            && f.barrier_id == "barrier::internal/auth/guard.go::RequireAdmin"
            && f.sink_id.contains("internal/billing/exec.go")
    }));
    assert!(report.manifest.unguarded_flows.is_empty());
}

#[test]
fn jvm_spring_boot_routes_preauthorize_weakening_probed_and_jaxrs() {
    let mut base_files = BTreeMap::new();
    base_files.insert(
        "src/main/java/com/acme/AdminController.java".to_string(),
        r#"
package com.acme;

@RestController
@RequestMapping("/api/v2")
public class AdminController {
    public boolean verifyTenantRole(User user, Req req) {
        return user.role == "admin" && user.tenant == req.tenant && user.mfa_ok && !user.tainted;
    }

    @PostMapping("/refund")
    @PreAuthorize("hasRole('ADMIN') and #tenant == principal.tenant")
    public ResponseEntity refund(String tenant, String sql) {
        jdbcTemplate.execute("UPDATE ledger SET amt = 0");
        return ResponseEntity.ok();
    }

    @DeleteMapping("/exec")
    @Secured("ROLE_ADMIN")
    public void runShell(String cmd) {
        new ProcessBuilder(cmd).start();
    }

    @GetMapping("/open-env")
    public String readSecret() {
        HttpClient.newHttpClient();
        InitialContext.lookup("ldap://evil");
        return System.getenv("MASTER_KEY");
    }
}
"#
        .to_string(),
    );
    base_files.insert(
        "src/main/java/com/acme/JaxRsResource.java".to_string(),
        r#"
@Path("/jaxrs")
public class JaxRsResource {
    @POST
    @Path("/items")
    @RolesAllowed({"ADMIN"})
    public void updateItem(Statement stmt, String sql) {
        stmt.executeUpdate(sql);
    }
}
"#
        .to_string(),
    );

    let base_report =
        scan_memory_repository(&base_files, "sha-jvm-base", &LedgerScanOptions::default())
            .expect("jvm base");

    // Verify class + method composed routes across Spring Boot and JAX-RS!
    assert!(base_report
        .manifest
        .entries
        .iter()
        .any(|e| e.route == "POST /api/v2/refund"));
    assert!(base_report
        .manifest
        .entries
        .iter()
        .any(|e| e.route == "DELETE /api/v2/exec"));
    assert!(base_report
        .manifest
        .entries
        .iter()
        .any(|e| e.route == "GET /api/v2/open-env"));
    assert!(base_report
        .manifest
        .entries
        .iter()
        .any(|e| e.route == "POST /jaxrs/items"));

    // Guarded Spring + JAX-RS routes vs unguarded `/api/v2/open-env` (exec JNDI + secret env + egress)
    assert!(base_report
        .manifest
        .guarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/api/v2/refund")));
    assert!(base_report
        .manifest
        .guarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/api/v2/exec")));
    assert!(base_report
        .manifest
        .guarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/jaxrs/items")));
    assert!(base_report
        .manifest
        .unguarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/api/v2/open-env")));
    assert!(base_report
        .graph
        .barriers
        .iter()
        .any(|b| b.name == "verifyTenantRole"));
    assert!(base_report
        .graph
        .functions
        .iter()
        .all(|f| f.language == SourceLanguage::JavaKotlin));

    // Whitespace-only reformat inside `@PreAuthorize` keeps identical barrier `ast_digest`!
    let mut refmt_files = base_files.clone();
    if let Some(src) = refmt_files.get_mut("src/main/java/com/acme/AdminController.java") {
        *src = src.replace(
            "hasRole('ADMIN') and #tenant == principal.tenant",
            "hasRole( 'ADMIN' )   and   #tenant  ==  principal.tenant",
        );
    }
    let refmt_graph = extract_from_memory("sha-jvm-refmt", &refmt_files);
    let base_preauth = base_report
        .graph
        .barriers
        .iter()
        .find(|b| b.barrier.kind == "SPRING_PREAUTHORIZE")
        .expect("preauthorize barrier");
    let refmt_preauth = refmt_graph
        .barriers
        .iter()
        .find(|b| b.barrier.kind == "SPRING_PREAUTHORIZE")
        .expect("refmt preauthorize");
    assert_eq!(
        base_preauth.barrier.ast_digest,
        refmt_preauth.barrier.ast_digest
    );

    // Zero-new-edge weakening: `@PreAuthorize("hasRole('ADMIN') and #tenant == principal.tenant")`
    // -> `@PreAuthorize("permitAll()")` trips BOTH `ast_digest` mutation AND `auto_probe_mutated_barriers`!
    let mut weak_files = base_files;
    if let Some(src) = weak_files.get_mut("src/main/java/com/acme/AdminController.java") {
        *src = src.replace(
            "hasRole('ADMIN') and #tenant == principal.tenant",
            "permitAll()",
        );
    }
    let weak_graph = extract_from_memory("sha-jvm-weak", &weak_files);
    let weak_preauth = weak_graph
        .barriers
        .iter()
        .find(|b| b.barrier.kind == "SPRING_PREAUTHORIZE")
        .expect("weak preauthorize");
    assert_ne!(
        base_preauth.barrier.ast_digest,
        weak_preauth.barrier.ast_digest
    );

    let probes = auto_probe_mutated_barriers(&base_report.graph, &weak_graph);
    assert_eq!(probes.len(), 1);
    assert!(!probes[0].passed);
    assert!(probes[0].privilege_escalation_count >= 4);
    assert!(probes[0].cases.iter().any(|c| {
        c.principal == ProbePrincipalKind::Unauthenticated
            && c.failure_kind == Some(ProbeFailureKind::PrivilegeEscalationRegression)
    }));
    assert!(probes[0].cases.iter().any(|c| {
        c.principal == ProbePrincipalKind::CrossTenantUser
            && c.failure_kind == Some(ProbeFailureKind::PrivilegeEscalationRegression)
    }));
}

#[test]
fn jvm_kotlin_spring_controller_and_c_cpp_word_boundary_sinks_and_escapes() {
    let mut files = BTreeMap::new();
    files.insert(
        "src/main/kotlin/OpsController.kt".to_string(),
        r#"
@RestController
@RequestMapping("/kt")
class OpsController {
    @PostMapping("/run")
    @PreAuthorize("hasRole('ADMIN')")
    fun runTask(cmd: String, conn: Connection) {
        val stmt = conn.createStatement()
        stmt.executeQuery("SELECT * FROM users")
        Runtime.getRuntime().exec(cmd)
    }
}
"#
        .to_string(),
    );
    files.insert(
        "native/safe_and_unsafe.cpp".to_string(),
        r#"
#include <stdlib.h>
#include <dlfcn.h>

// Forward prototype must be skipped cleanly
int run_exec(const char *cmd);

int safe_fs(const char *path) {
    // Word-boundary and dot-prefix guards: MUST NOT match C `system(` or `getenv(`!
    filesystem(path);
    cfg.system(path);
    cfg.getenv("SAFE");
    return 0;
}

class Runner {
public:
    int run_exec(const char *cmd) {
        void *h = dlopen("libplugin.so", RTLD_NOW);
        void *fn = dlsym(h, "entry");
        const char *key = std::getenv("PROD_SECRET");
        popen(cmd, "r");
        execve("/bin/sh", 0, 0);
        execvp("sh", 0);
        execl("/bin/sh", "sh", 0);
        return system(cmd);
    }
};
"#
        .to_string(),
    );

    let report = scan_memory_repository(&files, "sha-kt-cpp", &LedgerScanOptions::default())
        .expect("kt+cpp");

    // Kotlin Spring route guarded by `@PreAuthorize`
    assert!(report
        .manifest
        .entries
        .iter()
        .any(|e| e.route == "POST /kt/run"));
    assert!(report
        .manifest
        .guarded_flows
        .iter()
        .any(|f| f.entry_id.contains("/kt/run")));

    // C++ `safe_fs` MUST have ZERO sinks (`filesystem(` and `cfg.system(` / `cfg.getenv(` rejected!)
    let safe_fn = report
        .graph
        .functions
        .iter()
        .find(|f| f.name == "safe_fs")
        .expect("safe_fs extracted");
    assert_eq!(safe_fn.language, SourceLanguage::CCpp);
    assert!(
        safe_fn.direct_sinks.is_empty(),
        "filesystem()/cfg.system()/cfg.getenv() must not false-positive: {:?}",
        safe_fn.direct_sinks
    );

    // C++ `run_exec` inside `class Runner` MUST detect all C/C++ exec + getenv sinks + dlopen/dlsym escapes!
    let unsafe_fn = report
        .graph
        .functions
        .iter()
        .find(|f| f.name == "run_exec")
        .expect("run_exec extracted");
    assert!(unsafe_fn.direct_sinks.len() >= 6);
    assert_eq!(unsafe_fn.direct_escapes.len(), 2);
    assert!(report
        .manifest
        .opaque_escapes
        .iter()
        .any(|e| e.sink_hint.as_deref() == Some("c_dlopen")));
    assert!(report
        .manifest
        .opaque_escapes
        .iter()
        .any(|e| e.sink_hint.as_deref() == Some("c_dlsym")));
}

#[test]
fn clones_borrowed_tokenizer_matches_canonical_exact() {
    let samples = [
        "def foo(x):\n    '''triple'''\n    return x === 'a' && y != 42 # comment\n",
        "pub fn bar<'a, T: 'static>(x: &'a str) -> Result<u64, &'static str> { Ok(1_000) }",
        "const 処理 = async (a, b) => a?.field ?? `hello ${b}`; // trailing",
    ];
    for src in samples {
        let stripped = strip_comments(src);
        let borrowed: Vec<String> = tokenize_borrowed(&stripped)
            .into_iter()
            .map(str::to_string)
            .collect();
        let canonical = tokenize_canonical(src);
        assert_eq!(borrowed, canonical);
    }
}

#[test]
fn imports_backward_compat_synthetic_files_without_imports() {
    // Synthetic multi-file fixture with NO `import` statements must still resolve across files!
    let mut files = BTreeMap::new();
    files.insert(
        "auth.py".to_string(),
        "def require_admin(user):\n    return user.role == 'admin'\n".to_string(),
    );
    files.insert(
        "helper.py".to_string(),
        "def run_ledger(req):\n    ledger.credit(req.acct, req.amt)\n".to_string(),
    );
    files.insert(
        "api.py".to_string(),
        "@app.post('/v2/compat', dependencies=[Depends(require_admin)])\ndef handler(req):\n    return run_ledger(req)\n"
            .to_string(),
    );

    let report =
        scan_memory_repository(&files, "sha-compat", &LedgerScanOptions::default()).expect("ok");
    assert_eq!(report.manifest.guarded_flows.len(), 1);
    assert!(report.manifest.unguarded_flows.is_empty());
    assert_eq!(
        report.manifest.guarded_flows[0].barrier_id,
        "barrier::auth.py::require_admin"
    );
}

#[test]
fn imports_external_library_import_does_not_false_positive_to_local_file() {
    // Importing `execute` from a third-party external library MUST NOT falsely connect to an
    // unrelated repository module that also defines `execute`!
    let mut files = BTreeMap::new();
    files.insert(
        "app/unrelated_shell.py".to_string(),
        "def execute(cmd):\n    subprocess.run(cmd, shell=True)\n".to_string(),
    );
    files.insert(
        "app/handler.py".to_string(),
        "from third_party_sdk.runner import execute\n\n@app.post('/v2/safe')\ndef safe_route(req):\n    return execute(req.payload)\n"
            .to_string(),
    );

    let report =
        scan_memory_repository(&files, "sha-ext-imp", &LedgerScanOptions::default()).expect("ok");
    assert!(
        report.graph.call_edges.is_empty(),
        "external import must block repo-wide fallback collision: {:?}",
        report.graph.call_edges
    );
    assert!(report.manifest.unguarded_flows.is_empty());
}

#[test]
fn regression_jvm_reversed_parens_and_spel_word_boundary() {
    // Reproduces adversarial reversed parens in JVM route/barrier annotations (`) (`) plus
    // custom identifiers ending in `permitAll()` (e.g. `my_permitAll()` / `custom.permitAll()`).
    let mut files = BTreeMap::new();
    files.insert(
        "src/BadAnnotations.java".to_string(),
        r#"
@GetMapping ) (
@PreAuthorize ) (
@RequestMapping ) (
public class BadAnnotations {
    @PostMapping("/v2/safe-custom")
    @PreAuthorize("my_permitAll() and helper.permitAll()")
    public void safeCustom() {
        Runtime.getRuntime().exec("id");
    }
}
"#
        .to_string(),
    );

    let report = scan_memory_repository(&files, "sha-jvm-reg", &LedgerScanOptions::default())
        .expect("reversed parens must not panic");
    let barrier = report
        .graph
        .barriers
        .iter()
        .find(|b| b.name.contains("safeCustom"))
        .expect("expected PreAuthorize barrier on safeCustom");
    assert!(
        barrier.raw_body.contains("my_permitAll()"),
        "my_permitAll() must NOT be rewritten to my_true: {}",
        barrier.raw_body
    );
    assert!(
        barrier.raw_body.contains("helper.permitAll()"),
        "helper.permitAll() must NOT be rewritten to helper.true: {}",
        barrier.raw_body
    );
}

#[test]
fn regression_rust_use_reversed_braces_no_panic() {
    // Reproduces adversarial `use foo}bar{baz;` where `}` precedes `{`.
    let mut files = BTreeMap::new();
    files.insert(
        "src/bad_use.rs".to_string(),
        "use foo}bar{baz;\nuse a::}b::{;\nfn main() {}\n".to_string(),
    );
    let report = scan_memory_repository(&files, "sha-rust-reg", &LedgerScanOptions::default())
        .expect("reversed braces in Rust use tree must not panic");
    assert_eq!(report.graph.files_scanned, 1);
}
