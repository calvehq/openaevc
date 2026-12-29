//! Gate M3 multi-agent scenarios (plan §16.2): MA-01–04, MA-09, MA-10, MA-30 (immutable-Baseline
//! part; the head part is NOT_APPLICABLE while ADR 0024 does not ship the head) and MA-40.
//!
//! Concurrent agents are real threads against one runtime, released together by a barrier; every
//! assertion holds for any interleaving. The oracle rebuilds each pack's effects and generation
//! from the hash-chained journal alone and is compared with what the runtime's aggregates serve,
//! so a lost, duplicated or partially applied transition shows up as a disagreement.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Barrier};

use openaevc::protocol::*;
use openaevc::store::{Failpoint, SqliteStore};
use openaevc_testkit::*;
use serde_json::{json, Value};

/// Independent oracle: per pack, the effect IDs from `effect.applied` events and the generation
/// from the last event naming the pack and a generation, plus the journal's own continuity.
struct Oracle {
    effects: BTreeMap<String, Vec<String>>,
    generation: BTreeMap<String, u64>,
    baselines: usize,
}

fn oracle(events: &[Value]) -> Oracle {
    let mut o = Oracle {
        effects: BTreeMap::new(),
        generation: BTreeMap::new(),
        baselines: 0,
    };
    for (i, e) in events.iter().enumerate() {
        assert_eq!(e["sequence"], json!(i as u64 + 1), "journal is contiguous");
        let kind = e["kind"].as_str().unwrap_or_default();
        let body = &e["body"];
        if kind == "effect.applied" {
            let pack = e["subjects"][2].as_str().unwrap().to_owned();
            let id = body["effect"].as_str().unwrap().to_owned();
            let list = o.effects.entry(pack).or_default();
            assert!(!list.contains(&id), "effect {id} applied twice");
            list.push(id);
        }
        // Every pack transition event (changepack.*, workunit.*, dependency.*) names the pack
        // and its resulting generation.
        if let (Some(p), Some(g)) = (body["pack"].as_str(), body["generation"].as_u64()) {
            o.generation.insert(p.to_owned(), g);
        }
        if kind == "baseline.created" {
            o.baselines += 1;
        }
    }
    o
}

/// The runtime's view of `pack` agrees with the oracle.
fn agrees(h: &Harness, who: &Identity, ns: NamespaceId, pack: PackId) -> Oracle {
    let o = oracle(&h.events(who, ns));
    let p = h.pack(who, ns, pack);
    let served: Vec<String> = p
        .candidate_effects
        .iter()
        .map(|e| e.id.to_string())
        .collect();
    assert_eq!(
        o.effects
            .get(&pack.to_string())
            .cloned()
            .unwrap_or_default(),
        served,
        "served candidate effects match the journal"
    );
    if let Some(g) = o.generation.get(&pack.to_string()) {
        assert_eq!(*g, p.generation, "served generation matches the journal");
    }
    o
}

fn setup() -> (Extensions, Harness, Identity, NamespaceId) {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    (ext, h, root, ns)
}

const AGENT: &[&str] = &[
    "changepack.*",
    "execution.start",
    "observation.append",
    "kv.write",
    "namespace.read",
    "verification.run",
    "object.read",
];

/// MA-01: two agents propose compatible effects concurrently into one pack (separate work units
/// and executions): every proposal is retained exactly once and nothing is lost.
#[test]
fn ma_01_concurrent_compatible_effects_are_all_retained() {
    let (_ext, h, root, ns) = setup();
    let pack = h.create_pack(&root, ns);
    let agents: Vec<Identity> = (0..2)
        .map(|_| {
            let a = h.register_key_principal(&root, ns);
            h.grant(&root, ns, &a, AGENT);
            a
        })
        .collect();
    // Work units first: each is a structural change that bumps the generation.
    let wus: Vec<WorkUnitId> = agents.iter().map(|_| h.add_work(&root, ns, pack)).collect();
    let starts: Vec<(ExecutionId, Lease)> = agents
        .iter()
        .zip(&wus)
        .map(|(a, wu)| h.start(a, ns, pack, *wu))
        .collect();
    let barrier = Barrier::new(agents.len());
    std::thread::scope(|s| {
        for (i, (a, (exe, lease))) in agents.iter().zip(&starts).enumerate() {
            let (h, barrier) = (&h, &barrier);
            s.spawn(move || {
                barrier.wait();
                for k in 0..10 {
                    h.client(a, ns)
                        .cmd(Command::SubmitEffectProposal {
                            execution: *exe,
                            lease: lease.id,
                            effect: kv_set(&format!("agent{i}.k{k}"), "v"),
                            idempotency_key: None,
                        })
                        .expect("compatible effect admitted");
                }
            });
        }
    });
    let o = agrees(&h, &root, ns, pack);
    assert_eq!(o.effects[&pack.to_string()].len(), 20);
    for (a, (exe, lease)) in agents.iter().zip(&starts) {
        h.client(a, ns)
            .cmd(Command::CompleteExecution {
                execution: *exe,
                lease: lease.id,
            })
            .unwrap();
    }
    h.seal(&root, ns, pack);
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    h.promote(&root, ns, pack)
        .expect("compatible effects promote together");
}

/// MA-02: two agents promote conflicting effects concurrently; the domain conflict is reported
/// and the two are never accepted together without an explicit order.
#[test]
fn ma_02_conflicting_effects_are_never_silently_composed() {
    let (_ext, h, root, ns) = setup();
    let barrier = Barrier::new(2);
    let promoted: Vec<Digest> = std::thread::scope(|s| {
        let handles: Vec<_> = ["1", "2"]
            .into_iter()
            .map(|v| {
                let (h, root, barrier) = (&h, &root, &barrier);
                s.spawn(move || {
                    barrier.wait();
                    h.promote_new(root, ns, vec![kv_set("shared", v)]).1
                })
            })
            .collect();
        handles.into_iter().map(|j| j.join().unwrap()).collect()
    });
    let before = oracle(&h.events(&root, ns)).baselines;
    let e = h
        .client(&root, ns)
        .cmd(Command::CreateBaseline {
            members: promoted.clone(),
            edges: vec![],
            policies: vec![],
            metadata: Default::default(),
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::CompositionInvalid, "{e}");
    assert!(e.message.contains("kv.terminal-values"), "{e}");
    assert_eq!(
        oracle(&h.events(&root, ns)).baselines,
        before,
        "nothing recorded"
    );
    // An explicit order resolves the conflict: the later member's terminal value wins.
    h.client(&root, ns)
        .cmd(Command::CreateBaseline {
            members: promoted.clone(),
            edges: vec![CompositionEdge {
                from: promoted[1],
                to: promoted[0],
                kind: CompositionEdgeKind::OrdersAfter,
                relation: None,
            }],
            policies: vec![],
            metadata: Default::default(),
        })
        .expect("ordered members compose");
}

/// MA-03: many agents race transitions from the same `expected_generation` (reopen, abandon,
/// structural change); exactly one commits, the rest get `STALE_GENERATION`, and the carried
/// effects are neither lost nor duplicated.
#[test]
fn ma_03_generation_race_has_exactly_one_winner() {
    let (_ext, h, root, ns) = setup();
    for round in 0..3 {
        let pack = h.create_pack(&root, ns);
        h.run(
            &root,
            ns,
            pack,
            &mut ScriptedHarness {
                effects: vec![kv_set(&format!("r{round}"), "1")],
            },
        );
        h.seal(&root, ns, pack);
        let g = h.pack(&root, ns, pack).generation;
        let barrier = Barrier::new(6);
        let results: Vec<Result<CommandReceipt, ProtocolError>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..6)
                .map(|i| {
                    let (h, root, barrier) = (&h, &root, &barrier);
                    s.spawn(move || {
                        let cmd = match (round, i % 2) {
                            (2, 1) => Command::AbandonChangePack {
                                pack,
                                expected_generation: g,
                            },
                            _ => Command::ReopenChangePack {
                                pack,
                                expected_generation: g,
                                baseline_context: None,
                            },
                        };
                        let env = h.client(root, ns).command_envelope(cmd);
                        barrier.wait();
                        h.rt.execute(env)
                    })
                })
                .collect();
            handles.into_iter().map(|j| j.join().unwrap()).collect()
        });
        let winners = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(winners, 1, "round {round}: {results:?}");
        let p = h.pack(&root, ns, pack);
        // A live winner (reopen) leaves the losers STALE_GENERATION (INV-014); a terminal winner
        // (abandon) leaves them the terminal-state error AEVC-LIFE-0005 requires.
        let loser = if p.state == PackState::Abandoned {
            ErrorCode::InvalidTransition
        } else {
            ErrorCode::StaleGeneration
        };
        for r in results.iter().filter_map(|r| r.as_ref().err()) {
            assert_eq!(r.code, loser, "round {round}: {r}");
        }
        let o = agrees(&h, &root, ns, pack);
        assert_eq!(o.effects[&pack.to_string()].len(), 1, "effect carried once");
        assert_eq!(p.generation, g + u64::from(p.state == PackState::Open));
    }
    // Structural changes racing each other and a seal on an OPEN pack.
    let pack = h.create_pack(&root, ns);
    let g = h.pack(&root, ns, pack).generation;
    let barrier = Barrier::new(4);
    let results: Vec<(usize, Result<CommandReceipt, ProtocolError>)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let (h, root, barrier) = (&h, &root, &barrier);
                s.spawn(move || {
                    let cmd = if i == 0 {
                        Command::SealChangePack {
                            pack,
                            expected_generation: g,
                        }
                    } else {
                        Command::AddWorkUnit {
                            pack,
                            expected_generation: g,
                            kind: "org.example.task".into(),
                            spec: None,
                            depends_on: vec![],
                        }
                    };
                    let env = h.client(root, ns).command_envelope(cmd);
                    barrier.wait();
                    (i, h.rt.execute(env))
                })
            })
            .collect();
        handles.into_iter().map(|j| j.join().unwrap()).collect()
    });
    let winners: Vec<usize> = results
        .iter()
        .filter(|(_, r)| r.is_ok())
        .map(|(i, _)| *i)
        .collect();
    assert_eq!(winners.len(), 1, "{results:?}");
    let codes: Vec<ErrorCode> = results
        .iter()
        .filter_map(|(_, r)| r.as_ref().err().map(|e| e.code))
        .collect();
    // A structural winner creates g + 1: every loser is STALE_GENERATION (INV-014). A seal
    // winner creates no generation; the losers' structural changes then hit a SEALED pack, which
    // AEVC-LIFE-0002 answers INVALID_TRANSITION (plan/spec reconciliation in the gap ledger).
    let want = if winners[0] == 0 {
        ErrorCode::InvalidTransition
    } else {
        ErrorCode::StaleGeneration
    };
    assert!(
        codes.iter().all(|c| *c == want),
        "winner {winners:?}: {codes:?}"
    );
    agrees(&h, &root, ns, pack);
}

/// MA-04: promotion enforces the declared bindings at its own commit: a mandatory policy added
/// after qualification denies, a dependency that is not promoted blocks, and an independently
/// created Baseline neither changes another Baseline nor affects promotion.
///
/// Gap (recorded in the gap ledger): packs carry no binding to a base Baseline in v0.1/v0.2, so
/// "the exact verified Baseline-context digest" has nothing to bind to; that part needs the
/// ADR 0024 decision.
#[test]
fn ma_04_promotion_rechecks_policy_dependencies_and_ignores_unrelated_baselines() {
    let (_ext, h, root, ns) = setup();
    // An existing Baseline X.
    let (_, m) = h.promote_new(&root, ns, vec![kv_set("x", "1")]);
    let x = h
        .client(&root, ns)
        .cmd(Command::CreateBaseline {
            members: vec![m],
            edges: vec![],
            policies: vec![],
            metadata: Default::default(),
        })
        .unwrap();
    let x_id: BaselineId = receipt_id(&x);
    let x_digest = x.result.digest.unwrap();
    // Policy changes between qualification and promotion.
    let pack = h.create_pack(&root, ns);
    h.run(
        &root,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("p", "1")],
        },
    );
    h.seal(&root, ns, pack);
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    h.kv_gate(&root, ns);
    assert_eq!(
        h.promote(&root, ns, pack).unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    // Dependency: P's work waits on Q's; P cannot promote until Q is promoted, then binds Q's
    // exact PromotedPack digest.
    let ns2_root = Identity::generate();
    let ns2 = h.create_namespace(&ns2_root);
    h.setup_kv(&ns2_root, ns2, &_ext);
    let q = h.create_pack(&ns2_root, ns2);
    let q_wu = h.add_work(&ns2_root, ns2, q);
    let p = h.create_pack(&ns2_root, ns2);
    let g = h.pack(&ns2_root, ns2, p).generation;
    h.client(&ns2_root, ns2)
        .cmd(Command::AddWorkUnit {
            pack: p,
            expected_generation: g,
            kind: "org.example.task".into(),
            spec: None,
            depends_on: vec![NodeRef::from(q_wu)],
        })
        .unwrap();
    h.seal(&ns2_root, ns2, p);
    h.qualify(&ns2_root, ns2, p);
    assert_eq!(
        h.promote(&ns2_root, ns2, p).unwrap_err().code,
        ErrorCode::DependencyMissing
    );
    let (_, q_promoted) = h.finish_pack(&ns2_root, ns2, q, vec![]);
    // An unrelated Baseline Y is created in between.
    let y = h
        .client(&ns2_root, ns2)
        .cmd(Command::CreateBaseline {
            members: vec![q_promoted],
            edges: vec![],
            policies: vec![],
            metadata: Default::default(),
        })
        .unwrap();
    let p_promoted = h
        .promote(&ns2_root, ns2, p)
        .expect("dependency now promoted");
    let body: PromotedPack = serde_json::from_value(
        h.client(&ns2_root, ns2)
            .query(Query::GetPromotedPack {
                pack: None,
                digest: Some(p_promoted),
            })
            .unwrap()["body"]
            .clone(),
    )
    .unwrap_or_else(|_| {
        serde_json::from_value(
            h.client(&ns2_root, ns2)
                .query(Query::GetObject { digest: p_promoted })
                .unwrap()["envelope"]["body"]
                .clone(),
        )
        .unwrap()
    });
    assert_eq!(body.dependencies, vec![q_promoted]);
    assert_ne!(y.result.digest, Some(x_digest));
    let x_now = h
        .client(&root, ns)
        .query(Query::GetBaseline { baseline: x_id })
        .unwrap();
    assert_eq!(x_now["digest"], json!(x_digest), "X is unchanged by Y");
}

fn sqlite_setup(
    dir: &std::path::Path,
    ext: &Extensions,
) -> (Harness, Arc<SqliteStore>, Identity, NamespaceId) {
    let (h, store) = Harness::sqlite_with_store(dir, Some(ext));
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, ext);
    (h, store, root, ns)
}

/// MA-09 (complements `crash_points.rs`): after a crash right after the reopen commit, the
/// pack is wholly at g + 1 with its carried effects, and a *different* envelope still naming g
/// gets `STALE_GENERATION`.
#[test]
fn ma_09_stale_envelope_after_crash_is_refused() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (h, store, root, ns) = sqlite_setup(dir.path(), &ext);
    let pack = h.create_pack(&root, ns);
    h.run(
        &root,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("a", "1")],
        },
    );
    h.seal(&root, ns, pack);
    let g = h.pack(&root, ns, pack).generation;
    store.set_failpoint(Some(Failpoint::AfterSqliteCommit));
    assert!(h
        .client(&root, ns)
        .cmd(Command::ReopenChangePack {
            pack,
            expected_generation: g,
            baseline_context: None,
        })
        .is_err());
    store.set_failpoint(None);
    drop(h);
    drop(store);
    let (h, _store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    let p = h.pack(&root, ns, pack);
    assert_eq!((p.generation, p.state), (g + 1, PackState::Open));
    assert_eq!(p.candidate_effects.len(), 1);
    agrees(&h, &root, ns, pack);
    let e = h
        .client(&root, ns)
        .cmd(Command::AbandonChangePack {
            pack,
            expected_generation: g,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::StaleGeneration);
}

/// MA-10: a crash before the Baseline commit leaves no Baseline object, event or record; after
/// the commit the Baseline is complete.
#[test]
fn ma_10_crash_during_baseline_publication_leaves_nothing_dangling() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (h, store, root, ns) = sqlite_setup(dir.path(), &ext);
    let (_, m) = h.promote_new(&root, ns, vec![kv_set("a", "1")]);
    let baselines = |h: &Harness| {
        h.client(&root, ns)
            .query(Query::ListObjectDigests {
                kind: Some(ObjectKind::Baseline),
                after: None,
                limit: None,
            })
            .unwrap()["objects"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0)
    };
    store.set_failpoint(Some(Failpoint::BeforeSqliteCommit));
    let cmd = Command::CreateBaseline {
        members: vec![m],
        edges: vec![],
        policies: vec![],
        metadata: Default::default(),
    };
    assert!(h.client(&root, ns).cmd(cmd.clone()).is_err());
    store.set_failpoint(None);
    drop(h);
    drop(store);
    let (h, _store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    assert_eq!(baselines(&h), 0, "no Baseline object indexed");
    assert_eq!(
        oracle(&h.events(&root, ns)).baselines,
        0,
        "no baseline event"
    );
    let r = h
        .client(&root, ns)
        .cmd(cmd)
        .expect("publication after restart");
    assert_eq!(baselines(&h), 1);
    let v = h
        .client(&root, ns)
        .query(Query::ValidateBaseline {
            digest: r.result.digest.unwrap(),
        })
        .unwrap();
    assert_eq!(v["valid"], json!(true), "{v}");
}

/// MA-30 (immutable-Baseline part, mandatory): concurrent `CreateBaseline` calls over
/// overlapping members all produce valid, independent Baselines whose members never change.
/// The Baseline-head part is NOT_APPLICABLE (ADR 0024: head not shipped) and is not claimed.
#[test]
fn ma_30_concurrent_baselines_are_independent_and_immutable() {
    let (_ext, h, root, ns) = setup();
    let members: Vec<Digest> = ["a", "b", "c"]
        .iter()
        .map(|k| h.promote_new(&root, ns, vec![kv_set(k, "1")]).1)
        .collect();
    let sets = [
        vec![members[0], members[1]],
        vec![members[1], members[2]],
        vec![members[0], members[1], members[2]],
        vec![members[0], members[1]],
    ];
    let barrier = Barrier::new(sets.len());
    let created: Vec<(BaselineId, Digest)> = std::thread::scope(|s| {
        let handles: Vec<_> = sets
            .iter()
            .map(|set| {
                let (h, root, barrier) = (&h, &root, &barrier);
                let set = set.clone();
                s.spawn(move || {
                    let env = h
                        .client(root, ns)
                        .command_envelope(Command::CreateBaseline {
                            members: set,
                            edges: vec![],
                            policies: vec![],
                            metadata: Default::default(),
                        });
                    barrier.wait();
                    let r = h.rt.execute(env).expect("independent Baseline");
                    (receipt_id(&r), r.result.digest.unwrap())
                })
            })
            .collect();
        handles.into_iter().map(|j| j.join().unwrap()).collect()
    });
    let ids: BTreeSet<BaselineId> = created.iter().map(|(i, _)| *i).collect();
    assert_eq!(ids.len(), sets.len(), "every call made its own Baseline");
    // Same members twice: distinct Baselines, same graph.
    let graph = |d: Digest| {
        h.client(&root, ns)
            .query(Query::GetObject { digest: d })
            .unwrap()["envelope"]["body"]["graph_digest"]
            .clone()
    };
    assert_eq!(graph(created[0].1), graph(created[3].1));
    // Later commands never change a Baseline: each still resolves to its creation digest.
    h.promote_new(&root, ns, vec![kv_set("d", "1")]);
    for (id, d) in &created {
        let now = h
            .client(&root, ns)
            .query(Query::GetBaseline { baseline: *id })
            .unwrap();
        assert_eq!(now["digest"], json!(d));
    }
}

/// MA-40: a domain conflict verdict of `UNKNOWN` blocks the exclusive composition, as does an
/// invalid answer that lists no conflict; `COMPATIBLE` verdicts compose (AEVC-CMP-0006).
#[test]
fn ma_40_unknown_conflict_blocks_composition() {
    let (ext, h, root, ns) = setup();
    h.register_extension(&root, ns, &ext, "conformance-fixture-conflict-unknown");
    let _ = h.client(&root, ns).cmd(Command::RegisterProvider {
        provider: provider_descriptor(root.id(), false),
    });
    let mode = "conflict-unknown";
    let promote = |key: &str, verdict: Option<&str>| {
        let pack = h.create_pack(&root, ns);
        let wu = h.add_work(&root, ns, pack);
        let g = h.pack(&root, ns, pack).generation;
        let mut req = h.execution_request(pack, g, wu);
        req.allowed_resources = vec![ResourceSelector {
            kind: format!("fixture.{mode}.item"),
            locator_prefix: None,
        }];
        req.allowed_effects = vec![format!("fixture.{mode}.set")];
        let r = h
            .client(&root, ns)
            .cmd(Command::StartExecution { request: req })
            .unwrap();
        let (exe, lease): (ExecutionId, Lease) = (receipt_id(&r), r.result.lease.unwrap());
        h.client(&root, ns)
            .cmd(Command::SubmitEffectProposal {
                execution: exe,
                lease: lease.id,
                effect: EffectProposal {
                    kind: format!("fixture.{mode}.set"),
                    target: ResourceRef {
                        kind: format!("fixture.{mode}.item"),
                        locator: key.into(),
                        version: None,
                        extension: format!("org.openaevc.conformance.{mode}"),
                    },
                    payload: verdict.map_or(json!({}), |v| json!({"verdict": v})),
                    preconditions: vec![],
                    outputs: vec![],
                },
                idempotency_key: None,
            })
            .unwrap();
        h.client(&root, ns)
            .cmd(Command::CompleteExecution {
                execution: exe,
                lease: lease.id,
            })
            .unwrap();
        h.finish_pack(&root, ns, pack, vec![]).1
    };
    let base = |members: Vec<Digest>| {
        h.client(&root, ns).cmd(Command::CreateBaseline {
            members,
            edges: vec![],
            policies: vec![],
            metadata: Default::default(),
        })
    };
    let (a, b) = (promote("a", None), promote("b", None));
    let e = base(vec![a, b]).unwrap_err();
    assert_eq!(e.code, ErrorCode::CompositionInvalid);
    assert!(e.message.contains("UNKNOWN"), "{e}");
    let (c, d) = (
        promote("c", Some("COMPATIBLE")),
        promote("d", Some("COMPATIBLE")),
    );
    base(vec![c, d]).expect("COMPATIBLE verdicts compose");
    let bad = promote("e", Some("INVALID"));
    let e = base(vec![c, bad]).unwrap_err();
    assert_eq!(e.code, ErrorCode::CompositionInvalid, "{e}");
    assert!(
        e.message.contains("reported the composition invalid"),
        "{e}"
    );
}
