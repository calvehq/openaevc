//! M11 simulations (plan §16.1/§16.2): seeded multi-agent schedules against the real runtime,
//! checked step by step against an independent reference model (`sim/mod.rs`).
//!
//! - `ma_20_randomized_interleavings_memory`: MA-20, hundreds of seeded actor interleavings.
//! - `randomized_interleavings_with_crashes_sqlite`: the same over SQLite with crashes before and
//!   after commits and identical-envelope resends (MA-07, MA-09, Scenario F).
//!
//! `AEVC_SIM_SEEDS=<n>` widens the seed range; `AEVC_SIM_SEED=<seed>` replays one seed and prints
//! its trace. A failing seed's trace is written under `tests/sim-failures/` and must be kept.

mod sim;

use openaevc_testkit::Extensions;
use sim::{persist_failure, Config, Sim};

fn seeds(default: u64) -> Vec<u64> {
    if let Ok(s) = std::env::var("AEVC_SIM_SEED") {
        let s = s.trim_start_matches("0x");
        return vec![u64::from_str_radix(s, 16).expect("hex seed")];
    }
    let n = std::env::var("AEVC_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default);
    // Regression seeds (once failing) always run first.
    let mut out: Vec<u64> = include_str!("sim-seeds.txt")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| u64::from_str_radix(l.trim_start_matches("0x"), 16).expect("seed"))
        .collect();
    out.extend((0..n).map(|i| 0x5eed_0000 + i));
    out
}

fn run(name: &str, sqlite: bool, cfg: Config, default_seeds: u64) {
    let ext = Extensions::install();
    let mut totals = sim::Stats::default();
    for seed in seeds(default_seeds) {
        let mut s = Sim::new(&ext, sqlite, cfg.actors);
        match s.run(seed, &cfg) {
            Ok(st) => {
                totals.steps += st.steps;
                totals.accepted += st.accepted;
                totals.rejected += st.rejected;
                totals.crashes += st.crashes;
                totals.replays += st.replays;
                if std::env::var("AEVC_SIM_SEED").is_ok() {
                    println!("{}", s.trace);
                }
            }
            Err(e) => {
                let path = persist_failure(name, seed, &e, &s.trace);
                panic!("seed {seed:#x} failed: {e}\ntrace: {}", path.display());
            }
        }
    }
    println!("{name}: {totals:?}");
    assert!(
        totals.accepted > 0 && totals.rejected > 0,
        "both outcomes exercised"
    );
}

#[test]
fn ma_20_randomized_interleavings_memory() {
    run(
        "memory",
        false,
        Config {
            actors: 4,
            steps: 40,
            max_packs: 4,
            crash_pct: 0,
        },
        100,
    );
}

#[test]
fn randomized_interleavings_with_crashes_sqlite() {
    run(
        "sqlite",
        true,
        Config {
            actors: 3,
            steps: 40,
            max_packs: 3,
            crash_pct: 15,
        },
        25,
    );
}

use sim::Sym::*;

fn explored(name: &str, setup: &[sim::Sym], programs: &[&[sim::Sym]]) {
    let ext = Extensions::install();
    match sim::explore(&ext, setup, programs) {
        Ok((schedules, outcomes)) => {
            println!("{name}: {schedules} schedules, {outcomes} distinct outcome sequences");
            assert!(outcomes > 1, "the schedules must reach different outcomes");
        }
        Err(e) => {
            let path = persist_failure(name, 0, "exhaustive exploration", &e);
            panic!("{name}: {}", path.display());
        }
    }
}

/// MA-03 (exhaustive): three actors read a sealed pack's generation, then race a reopen, a
/// second reopen and an abandon on what they read. In every interleaving the model predicts
/// each outcome (one CAS winner per generation, `STALE_GENERATION` or a transition error for
/// the rest) and the served pack and journal agree.
#[test]
fn explore_generation_race_every_interleaving() {
    explored(
        "explore-generation-race",
        &[
            Create,
            Read(0),
            AddWork(0),
            Start,
            Submit("a", "1"),
            Complete,
            Read(0),
            Seal(0),
        ],
        &[
            &[Read(0), Reopen(0)],
            &[Read(0), Reopen(0)],
            &[Read(0), Abandon(0)],
        ],
    );
}

/// §6.4.1 fencing (exhaustive): two workers each add a work unit, start, propose and complete
/// on one pack. Every other worker's admission moves the generation, so a worker admitted
/// earlier is fenced (`STALE_GENERATION`) in exactly the interleavings the model predicts, and
/// no effect from a fenced execution is ever applied.
#[test]
fn explore_execution_fencing_every_interleaving() {
    explored(
        "explore-fencing",
        &[Create],
        &[
            &[Read(0), AddWork(0), Start, Submit("a", "1"), Complete],
            &[Read(0), AddWork(0), Start, Submit("b", "2")],
        ],
    );
}

/// Seal, qualification and promotion racing a reopen (exhaustive): no stale qualification or
/// promotion is accepted after the reopen in any interleaving.
#[test]
fn explore_promotion_against_reopen_every_interleaving() {
    explored(
        "explore-promotion-reopen",
        &[
            Create,
            Read(0),
            AddWork(0),
            Start,
            Submit("a", "1"),
            Complete,
            Read(0),
            Seal(0),
        ],
        &[
            &[Read(0), Qualify(0), Promote(0)],
            &[Read(0), Reopen(0), Read(0), Seal(0)],
        ],
    );
}

/// Linearizability (§16.1): concurrent actors on threads; see `sim::concurrent`.
#[test]
fn concurrent_actors_are_linearizable() {
    let ext = Extensions::install();
    let n = std::env::var("AEVC_SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20u64);
    let (mut acc, mut rej) = (0, 0);
    for seed in (0..n).map(|i| 0x11ea_0000 + i) {
        match sim::concurrent(&ext, seed, 4, 12) {
            Ok((a, r)) => {
                acc += a;
                rej += r;
            }
            Err(e) => {
                let path = persist_failure("concurrent", seed, &e, "");
                panic!("seed {seed:#x}: {e} ({})", path.display());
            }
        }
    }
    println!("concurrent: {acc} accepted, {rej} refused");
    assert!(acc > 0 && rej > 0);
}

// ---------------------------------------------------------------------------------------------
// Step 7g, phase 1A: leases, authority and revocation.

use openaevc::protocol::{ErrorCode, PackState};
use sim::{Op, Rng};

/// Runs one scripted step: the model must predict `expected` (written by hand from the spec,
/// independently of the model), then the runtime must answer what the model predicts.
fn scripted(s: &mut Sim, actor: usize, op: Op, expected: Result<(), ErrorCode>) {
    let issuer = (!matches!(
        op,
        Op::Revoke { .. } | Op::Regrant { .. } | Op::Advance { .. }
    ))
    .then_some(actor);
    assert_eq!(
        s.model.predict_by(issuer, &op),
        expected,
        "model vs the hand-written rule for {op:?}\n{}",
        s.trace
    );
    s.step(&mut Rng::new(0), actor, op, 0)
        .unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
}

/// Every transition the step-7g model adds, on the controlled clock (lease 10 000 ms):
/// - a heartbeat renews the lease (AEVC-EXE-0005); one at another generation is
///   `STALE_GENERATION`;
/// - past expiry the periodic sweep marks the execution `LOST`, and submit, complete, cancel and
///   heartbeat for it are `EXECUTION_LOST` (AEVC-EXE-0006); its work unit stays `OPEN` and its
///   admitted effects stay in the candidate, so the pack seals;
/// - a revoked actor is refused with `CAPABILITY_REVOKED` (AEVC-CAP-0005);
/// - a seal whose candidate holds an effect admitted under a since-revoked grant is
///   `CAPABILITY_REVOKED` and the pack stays `OPEN`; a new grant for that actor does not repair
///   the old effect (AEVC-LIFE-0008); promotion repeats the check (AEVC-PRO-0001).
fn leases_and_authority(sqlite: bool) {
    use ErrorCode::*;
    let ext = openaevc_testkit::Extensions::install();
    let mut s = Sim::new(&ext, sqlite, 3);

    // Lease renewal and expiry.
    scripted(&mut s, 0, Op::Create, Ok(()));
    let p0 = s.model.packs[0].0;
    let g = s.model.pack(p0).generation;
    scripted(&mut s, 0, Op::AddWork { pack: p0, eg: g }, Ok(()));
    let g = s.model.pack(p0).generation;
    let wu = s.actor_state(0).wu.unwrap().1;
    scripted(
        &mut s,
        0,
        Op::Start {
            pack: p0,
            wu,
            eg: g,
        },
        Ok(()),
    );
    let (x0, l0) = s.actor_state(0).exec.unwrap();
    let submit = |exec, lease, k: &str| Op::Submit {
        exec,
        lease,
        key: k.into(),
        value: Some("1".into()),
    };
    scripted(&mut s, 0, submit(x0, l0, "a"), Ok(()));
    scripted(&mut s, 0, Op::Advance { ms: 6_003 }, Ok(()));
    scripted(
        &mut s,
        0,
        Op::Heartbeat {
            exec: x0,
            lease: l0,
            generation: g,
        },
        Ok(()),
    );
    scripted(&mut s, 0, Op::Advance { ms: 6_003 }, Ok(()));
    scripted(&mut s, 0, submit(x0, l0, "b"), Ok(())); // 12 006 ms after start, 6 003 after renewal
    scripted(
        &mut s,
        0,
        Op::Heartbeat {
            exec: x0,
            lease: l0,
            generation: g + 1,
        },
        Err(StaleGeneration),
    );
    scripted(&mut s, 0, Op::Advance { ms: 12_000 }, Ok(()));
    assert!(s.model.exec(x0).lost, "the sweep marked the execution LOST");
    scripted(&mut s, 0, submit(x0, l0, "c"), Err(ExecutionLost));
    scripted(
        &mut s,
        0,
        Op::Heartbeat {
            exec: x0,
            lease: l0,
            generation: g,
        },
        Err(ExecutionLost),
    );
    scripted(
        &mut s,
        0,
        Op::Complete {
            exec: x0,
            lease: l0,
        },
        Err(ExecutionLost),
    );
    scripted(&mut s, 0, Op::Cancel { exec: x0 }, Err(ExecutionLost));
    assert_eq!(s.model.pack(p0).effects.len(), 2, "admitted effects stay");

    // Revocation: actor 1 admits an effect in P1, then loses its grant.
    scripted(&mut s, 1, Op::Create, Ok(()));
    let p1 = s.model.packs[1].0;
    let g1 = s.model.pack(p1).generation;
    scripted(&mut s, 1, Op::AddWork { pack: p1, eg: g1 }, Ok(()));
    let g1 = s.model.pack(p1).generation;
    let wu1 = s.actor_state(1).wu.unwrap().1;
    scripted(
        &mut s,
        1,
        Op::Start {
            pack: p1,
            wu: wu1,
            eg: g1,
        },
        Ok(()),
    );
    let (x1, l1) = s.actor_state(1).exec.unwrap();
    scripted(&mut s, 1, submit(x1, l1, "k"), Ok(()));
    scripted(
        &mut s,
        1,
        Op::Complete {
            exec: x1,
            lease: l1,
        },
        Ok(()),
    );
    scripted(&mut s, 0, Op::Revoke { actor: 1 }, Ok(()));
    scripted(&mut s, 1, Op::Create, Err(CapabilityRevoked));
    scripted(
        &mut s,
        1,
        Op::Seal { pack: p1, eg: g1 },
        Err(CapabilityRevoked),
    );
    scripted(
        &mut s,
        0,
        Op::Seal { pack: p1, eg: g1 },
        Err(CapabilityRevoked),
    );
    assert_eq!(
        s.model.pack(p1).state,
        PackState::Open,
        "the pack stays OPEN"
    );
    scripted(&mut s, 0, Op::Regrant { actor: 1 }, Ok(()));
    scripted(&mut s, 1, Op::Create, Ok(()));
    scripted(
        &mut s,
        0,
        Op::Seal { pack: p1, eg: g1 },
        Err(CapabilityRevoked),
    );

    // The lost execution's pack seals (no live execution, no revoked authority).
    scripted(&mut s, 2, Op::Seal { pack: p0, eg: g }, Ok(()));

    // Promotion repeats the revalidation: actor 2's effect is qualified, then revoked.
    scripted(&mut s, 2, Op::Create, Ok(()));
    let p3 = s.model.packs[3].0;
    let g3 = s.model.pack(p3).generation;
    scripted(&mut s, 2, Op::AddWork { pack: p3, eg: g3 }, Ok(()));
    let g3 = s.model.pack(p3).generation;
    let wu3 = s.actor_state(2).wu.unwrap().1;
    scripted(
        &mut s,
        2,
        Op::Start {
            pack: p3,
            wu: wu3,
            eg: g3,
        },
        Ok(()),
    );
    let (x3, l3) = s.actor_state(2).exec.unwrap();
    scripted(&mut s, 2, submit(x3, l3, "q"), Ok(()));
    scripted(
        &mut s,
        2,
        Op::Complete {
            exec: x3,
            lease: l3,
        },
        Ok(()),
    );
    scripted(&mut s, 0, Op::Seal { pack: p3, eg: g3 }, Ok(()));
    scripted(&mut s, 0, Op::Qualify { pack: p3, g: g3 }, Ok(()));
    scripted(&mut s, 0, Op::Revoke { actor: 2 }, Ok(()));
    scripted(
        &mut s,
        0,
        Op::Promote { pack: p3, g: g3 },
        Err(CapabilityRevoked),
    );
    s.finish().unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    println!("{}", s.trace);
}

#[test]
fn leases_and_authority_known_transitions_memory() {
    leases_and_authority(false);
}

#[test]
fn leases_and_authority_known_transitions_sqlite() {
    leases_and_authority(true);
}

/// Seeded schedules with the step-7g operations (controlled clock, heartbeats, revocations and
/// regrants) mixed into the lifecycle schedule: memory, then SQLite with crashes around commits.
fn extended(name: &str, sqlite: bool, crash_pct: u64, default_seeds: u64) {
    let ext = Extensions::install();
    let mut totals = sim::Stats::default();
    for seed in seeds(default_seeds) {
        let mut s = Sim::new(&ext, sqlite, 3);
        let cfg = Config {
            actors: 3,
            steps: 60,
            max_packs: 4,
            crash_pct,
        };
        match s.run_with(seed, &cfg, true) {
            Ok(st) => {
                totals.steps += st.steps;
                totals.accepted += st.accepted;
                totals.rejected += st.rejected;
                totals.crashes += st.crashes;
                totals.replays += st.replays;
                if std::env::var("AEVC_SIM_SEED").is_ok() {
                    println!("{}", s.trace);
                }
            }
            Err(e) => {
                let path = persist_failure(name, seed, &e, &s.trace);
                panic!("seed {seed:#x} failed: {e}\ntrace: {}", path.display());
            }
        }
    }
    println!("{name}: {totals:?}");
    assert!(totals.accepted > 0 && totals.rejected > 0);
}

#[test]
fn leases_and_authority_randomized_memory() {
    extended("leases-authority-memory", false, 0, 60);
}

#[test]
fn leases_and_authority_randomized_sqlite_with_crashes() {
    extended("leases-authority-sqlite", true, 15, 15);
}

// ---------------------------------------------------------------------------------------------
// Step 7g, phase 1B: policy, host verification versus claims, stale verification.

/// Runs actor `a` through create → add work → start → submit `kv` → complete; returns the pack.
fn pack_with_effect(s: &mut Sim, a: usize, key: &str, value: &str) -> openaevc::protocol::PackId {
    scripted(s, a, Op::Create, Ok(()));
    let p = s.model.packs.last().unwrap().0;
    let g = s.model.pack(p).generation;
    scripted(s, a, Op::AddWork { pack: p, eg: g }, Ok(()));
    let g = s.model.pack(p).generation;
    let wu = s.actor_state(a).wu.unwrap().1;
    scripted(s, a, Op::Start { pack: p, wu, eg: g }, Ok(()));
    let (x, l) = s.actor_state(a).exec.unwrap();
    scripted(
        s,
        a,
        Op::Submit {
            exec: x,
            lease: l,
            key: key.into(),
            value: Some(value.into()),
        },
        Ok(()),
    );
    scripted(s, a, Op::Complete { exec: x, lease: l }, Ok(()));
    p
}

/// Every phase-1B transition, with outcomes written by hand from the spec:
/// - verification of an OPEN pack is `INVALID_TRANSITION`, at another generation
///   `STALE_GENERATION` (AEVC-VRF-0001);
/// - the model computes `kv.expect` itself (the candidate's terminal value) and the runtime's
///   PASS/FAIL must agree;
/// - without a gate qualification allows; with the gate only the latest current-generation host
///   result counts (AEVC-VRF-0003/0005); a class-3 claim never does (§7.6);
/// - any new result or evidence returns a QUALIFIED pack to SEALED (AEVC-VRF-0004);
/// - a result for an earlier generation never counts after a reopen (AEVC-EVD-0002, VRF-0003);
/// - a pack qualified before the gate existed is refused at promotion with `POLICY_DENIED`
///   (AEVC-PRO-0001 re-evaluates the gates).
fn policy_and_evidence(sqlite: bool) {
    use ErrorCode::*;
    let ext = openaevc_testkit::Extensions::install();
    let mut s = Sim::new(&ext, sqlite, 2);
    // Q: qualified with no gate, then the gate arrives: promotion is denied by policy.
    let q = pack_with_effect(&mut s, 0, "a", "1");
    let gq = s.model.pack(q).generation;
    let vfy = |pack, g, v: Option<&str>| Op::Verify {
        pack,
        g,
        key: "a".into(),
        value: v.map(Into::into),
        rerun: false,
    };
    scripted(&mut s, 0, vfy(q, gq, Some("1")), Err(InvalidTransition)); // still OPEN
    scripted(&mut s, 0, Op::Seal { pack: q, eg: gq }, Ok(()));
    scripted(&mut s, 0, vfy(q, gq + 1, Some("1")), Err(StaleGeneration));
    scripted(&mut s, 0, Op::Qualify { pack: q, g: gq }, Ok(()));
    assert_eq!(
        s.model.pack(q).state,
        PackState::Qualified,
        "no gate: ALLOW"
    );
    scripted(&mut s, 1, Op::Gate, Ok(()));
    scripted(&mut s, 0, Op::Promote { pack: q, g: gq }, Err(PolicyDenied));

    // R: under the gate. A claim does not qualify; FAIL does not; the latest PASS does.
    let r = pack_with_effect(&mut s, 1, "a", "1");
    let gr = s.model.pack(r).generation;
    scripted(&mut s, 1, Op::Seal { pack: r, eg: gr }, Ok(()));
    scripted(&mut s, 1, Op::Claim { pack: r, g: gr }, Ok(()));
    scripted(&mut s, 1, Op::Qualify { pack: r, g: gr }, Ok(()));
    assert_eq!(
        s.model.pack(r).state,
        PackState::Sealed,
        "a claim never qualifies"
    );
    scripted(&mut s, 1, vfy(r, gr, Some("2")), Ok(())); // FAIL
    scripted(&mut s, 1, Op::Qualify { pack: r, g: gr }, Ok(()));
    assert_eq!(
        s.model.pack(r).state,
        PackState::Sealed,
        "a FAIL never qualifies"
    );
    scripted(&mut s, 1, vfy(r, gr, Some("1")), Ok(())); // PASS, now the latest
    scripted(&mut s, 1, Op::Qualify { pack: r, g: gr }, Ok(()));
    assert_eq!(s.model.pack(r).state, PackState::Qualified);
    scripted(&mut s, 1, Op::Claim { pack: r, g: gr }, Ok(()));
    assert_eq!(
        s.model.pack(r).state,
        PackState::Sealed,
        "new evidence disqualifies"
    );
    scripted(&mut s, 1, Op::Promote { pack: r, g: gr }, Err(NotQualified));
    scripted(&mut s, 1, vfy(r, gr, Some("2")), Ok(())); // the latest is now FAIL
    scripted(&mut s, 1, Op::Qualify { pack: r, g: gr }, Ok(()));
    assert_eq!(
        s.model.pack(r).state,
        PackState::Sealed,
        "the latest result decides"
    );

    // Reopen: the earlier generation's PASS no longer counts.
    scripted(&mut s, 1, vfy(r, gr, Some("1")), Ok(()));
    scripted(&mut s, 1, Op::Reopen { pack: r, eg: gr }, Ok(()));
    let gr2 = s.model.pack(r).generation;
    scripted(&mut s, 1, Op::Seal { pack: r, eg: gr2 }, Ok(()));
    scripted(&mut s, 1, Op::Qualify { pack: r, g: gr2 }, Ok(()));
    assert_eq!(
        s.model.pack(r).state,
        PackState::Sealed,
        "an old generation's PASS is historical"
    );
    scripted(&mut s, 1, vfy(r, gr2, Some("1")), Ok(()));
    scripted(&mut s, 1, Op::Qualify { pack: r, g: gr2 }, Ok(()));
    scripted(&mut s, 1, Op::Promote { pack: r, g: gr2 }, Ok(()));
    s.finish().unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    println!("{}", s.trace);
}

#[test]
fn policy_and_evidence_known_transitions_memory() {
    policy_and_evidence(false);
}

#[test]
fn policy_and_evidence_known_transitions_sqlite() {
    policy_and_evidence(true);
}

/// DEV-17, step 7h (AEVC-VRF-0008, AEVC-EXT-0014): reading a key the candidate never touched.
/// Expected outcomes are written from the spec, not from the model. reference-kv is registered
/// unconfined, so its verifier invocations are external-class:
/// - an out-of-scope read is `EXTENSION_FAILED` and leaves the invocation INDETERMINATE;
/// - a plain verification of that subject is then `CONFLICT`;
/// - a `rerun_of` that reads out of scope again fails again;
/// - an in-scope rerun records the ordinary result;
/// - a reopened generation is a new subject, so the block does not carry over.
fn read_scope(sqlite: bool) {
    use ErrorCode::*;
    let ext = openaevc_testkit::Extensions::install();
    let mut s = Sim::new(&ext, sqlite, 1);
    scripted(&mut s, 0, Op::Gate, Ok(()));
    let p = pack_with_effect(&mut s, 0, "a", "1");
    let g = s.model.pack(p).generation;
    scripted(&mut s, 0, Op::Seal { pack: p, eg: g }, Ok(()));
    let v = |key: &str, value: Option<&str>, rerun| Op::Verify {
        pack: p,
        g,
        key: key.into(),
        value: value.map(Into::into),
        rerun,
    };
    scripted(&mut s, 0, v("b", None, false), Err(ExtensionFailed)); // `absent` would PASS
    scripted(&mut s, 0, Op::Qualify { pack: p, g }, Ok(()));
    assert_eq!(
        s.model.pack(p).state,
        PackState::Sealed,
        "an out-of-scope read never qualifies"
    );
    scripted(&mut s, 0, v("a", Some("1"), false), Err(Conflict));
    scripted(&mut s, 0, v("c", Some("1"), true), Err(ExtensionFailed));
    scripted(&mut s, 0, v("a", Some("1"), false), Err(Conflict));
    scripted(&mut s, 0, v("a", Some("1"), true), Ok(())); // PASS
    scripted(&mut s, 0, v("a", Some("2"), false), Ok(())); // ordinary FAIL, unblocked
    scripted(&mut s, 0, v("b", Some("1"), false), Err(ExtensionFailed));
    // A new generation is a new subject.
    scripted(&mut s, 0, Op::Reopen { pack: p, eg: g }, Ok(()));
    let g2 = s.model.pack(p).generation;
    scripted(&mut s, 0, Op::Seal { pack: p, eg: g2 }, Ok(()));
    let v2 = |key: &str, value: Option<&str>| Op::Verify {
        pack: p,
        g: g2,
        key: key.into(),
        value: value.map(Into::into),
        rerun: false,
    };
    scripted(&mut s, 0, v2("a", Some("1")), Ok(()));
    scripted(&mut s, 0, Op::Qualify { pack: p, g: g2 }, Ok(()));
    assert_eq!(s.model.pack(p).state, PackState::Qualified);
}

#[test]
fn read_scope_known_transitions_memory() {
    read_scope(false);
}

#[test]
fn read_scope_known_transitions_sqlite() {
    read_scope(true);
}

// ---------------------------------------------------------------------------------------------
// Step 7h, phase 1: delegation, attenuation, depth, pack scope, act-as, expiry, chain
// revocation (also during a live execution), quarantine, dependencies and Baseline context.
// Every expected outcome is written by hand from spec/capabilities.md, authority.md,
// changepack.md, promotion.md and verification.md, before the model is asked.

use openaevc::protocol::PackId;

#[allow(clippy::too_many_arguments)]
fn delegate(
    from: usize,
    parent: usize,
    to: usize,
    actions: &[&str],
    depth: u32,
    ttl: i64,
    packs: Option<Vec<PackId>>,
) -> Op {
    Op::Delegate {
        from,
        parent,
        to,
        actions: actions.iter().map(|a| a.to_string()).collect(),
        depth,
        ttl,
        packs,
    }
}

/// The index of the grant the last accepted command created.
fn last_grant(s: &Sim) -> usize {
    s.model.grants.len() - 1
}

/// KEY actors a0, a1 act as ACTOR principals p2, p3; roots issued G0 (a0) and G1 (a1),
/// depth 2, unconstrained.
fn delegation_and_revocation(sqlite: bool) {
    use ErrorCode::*;
    let ext = openaevc_testkit::Extensions::install();
    let mut s = Sim::with_act_as(&ext, sqlite, 2);
    // `changepack.create` is included so that only the pack constraint refuses p3's Create
    // below (the check names no pack; `mutant.pack_constraint_ignored`).
    let worker: &[&str] = &[
        "changepack.create",
        "changepack.mutate",
        "execution.start",
        "kv.write",
        "changepack.seal",
    ];
    let all: Vec<&str> = sim::ACTIONS
        .iter()
        .copied()
        .filter(|a| !a.starts_with("grant."))
        .collect();

    // AEVC-AUTH-0002/0003: authorization is evaluated for p2, which holds nothing.
    scripted(&mut s, 0, Op::Create, Err(Forbidden));
    let main = &[
        "changepack.*",
        "execution.start",
        "kv.write",
        "verification.run",
    ];
    scripted(&mut s, 0, delegate(0, 0, 2, main, 1, 60_001, None), Ok(()));
    scripted(&mut s, 0, Op::Create, Ok(()));
    let p0 = s.model.packs[0].0;
    // AEVC-CAP-0009: p3's grant is constrained to P0.
    scripted(
        &mut s,
        1,
        delegate(1, 1, 3, worker, 0, 15_002, Some(vec![p0])),
        Ok(()),
    );
    let g3 = last_grant(&s);
    // A check without a pack is never authorized by a constrained grant.
    scripted(&mut s, 1, Op::Create, Err(Forbidden));
    scripted(&mut s, 1, Op::AddWork { pack: p0, eg: 1 }, Ok(()));
    scripted(&mut s, 0, Op::Create, Ok(()));
    let p1 = s.model.packs[1].0;
    scripted(&mut s, 1, Op::AddWork { pack: p1, eg: 1 }, Err(Forbidden)); // cross-pack

    // AEVC-CAP-0003: invalid children are refused at issue; AEVC-CAP-0012 (DEV-18 (b)): a
    // well-formed child that widens, outlives or out-depths its parent, or that its issuer may
    // not issue, is FORBIDDEN.
    let invalid = [
        delegate(0, 0, 2, &["kv.write"], 2, 6_001, None), // depth not strictly lower
        delegate(0, 0, 2, &["kv.write"], 1, sim::ROOT_GRANT_MS + 3, None), // outlives parent
        delegate(0, 0, 2, &["quarantine.manage"], 1, 6_001, None), // action not covered
        delegate(0, 1, 2, &["kv.write"], 1, 6_001, None), // parent's subject is not the issuer
    ];
    for op in invalid {
        assert!(
            !s.model.delegation_valid(&op),
            "{op:?} is invalid by CAP-0003"
        );
        let code = s
            .refused(0, op)
            .unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
        assert_eq!(code, Forbidden, "{}", s.trace);
    }

    // AEVC-CAP-0001: past expires_at the grant fails with CAPABILITY_EXPIRED.
    scripted(&mut s, 0, Op::Advance { ms: 15_003 }, Ok(()));
    scripted(
        &mut s,
        1,
        Op::AddWork { pack: p0, eg: 2 },
        Err(CapabilityExpired),
    );
    scripted(
        &mut s,
        1,
        delegate(1, 1, 3, worker, 0, 60_001, Some(vec![p0])),
        Ok(()),
    );
    let g4 = last_grant(&s);
    assert_ne!(g3, g4);
    scripted(&mut s, 1, Op::AddWork { pack: p0, eg: 2 }, Ok(()));
    let wu = s.actor_state(1).wu.unwrap().1;
    scripted(
        &mut s,
        1,
        Op::Start {
            pack: p0,
            wu,
            eg: 3,
        },
        Ok(()),
    );
    let (x, l) = s.actor_state(1).exec.unwrap();
    let submit = |exec, lease, k: &str| Op::Submit {
        exec,
        lease,
        key: k.into(),
        value: Some("1".into()),
    };
    scripted(&mut s, 1, submit(x, l, "a"), Ok(()));
    scripted(&mut s, 1, Op::Complete { exec: x, lease: l }, Ok(()));
    // AEVC-CAP-0005: only the issuer (or a root) revokes.
    scripted(
        &mut s,
        0,
        Op::RevokeGrant { by: 0, grant: g4 },
        Err(Forbidden),
    );
    scripted(&mut s, 1, Op::RevokeGrant { by: 1, grant: g4 }, Ok(()));
    // AEVC-LIFE-0008: the effect's recorded chain holds a revoked grant; P0 stays OPEN.
    scripted(
        &mut s,
        0,
        Op::Seal { pack: p0, eg: 3 },
        Err(CapabilityRevoked),
    );
    assert_eq!(s.model.pack(p0).state, PackState::Open);

    // Transitive revocation: the root revokes G0, so p2's G2 fails too.
    scripted(&mut s, 0, Op::Revoke { actor: 0 }, Ok(()));
    scripted(&mut s, 0, Op::Create, Err(CapabilityRevoked));
    // A new grant for the KEY principal does not revive the delegation under the old one.
    scripted(&mut s, 0, Op::Regrant { actor: 0 }, Ok(()));
    let g5 = last_grant(&s);
    scripted(&mut s, 0, Op::Create, Err(CapabilityRevoked));
    scripted(&mut s, 0, delegate(0, g5, 2, &all, 1, 60_001, None), Ok(()));

    // Revocation during a live execution: admission and the worker commands fail from then on.
    scripted(&mut s, 0, Op::AddWork { pack: p1, eg: 1 }, Ok(()));
    let wu = s.actor_state(0).wu.unwrap().1;
    scripted(
        &mut s,
        0,
        Op::Start {
            pack: p1,
            wu,
            eg: 2,
        },
        Ok(()),
    );
    let (x, l) = s.actor_state(0).exec.unwrap();
    scripted(&mut s, 0, submit(x, l, "b"), Ok(()));
    scripted(&mut s, 0, Op::Revoke { actor: 0 }, Ok(()));
    scripted(&mut s, 0, submit(x, l, "c"), Err(CapabilityRevoked));
    let hb = Op::Heartbeat {
        exec: x,
        lease: l,
        generation: 2,
    };
    scripted(&mut s, 0, hb, Err(CapabilityRevoked));
    scripted(
        &mut s,
        0,
        Op::Complete { exec: x, lease: l },
        Err(CapabilityRevoked),
    );
    scripted(&mut s, 0, Op::Cancel { exec: x }, Err(CapabilityRevoked));
    // p3 holds G3 (expired) and G4 (revoked), both constrained to P0: neither matches P1.
    scripted(&mut s, 1, Op::Seal { pack: p1, eg: 2 }, Err(Forbidden));
    // The execution's lease runs out (AEVC-EXE-0006).
    scripted(&mut s, 0, Op::Advance { ms: 12_000 }, Ok(()));
    assert!(s.model.exec(x).lost);
    scripted(&mut s, 0, Op::Regrant { actor: 0 }, Ok(()));
    let g7 = last_grant(&s);
    scripted(&mut s, 0, delegate(0, g7, 2, &all, 1, 60_001, None), Ok(()));
    // The effect admitted under the revoked chain blocks the seal (AEVC-LIFE-0008).
    scripted(
        &mut s,
        0,
        Op::Seal { pack: p1, eg: 2 },
        Err(CapabilityRevoked),
    );
    assert_eq!(s.model.pack(p1).state, PackState::Open);
    s.finish().unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    println!("{}", s.trace);
}

#[test]
fn delegation_and_revocation_known_transitions_memory() {
    delegation_and_revocation(false);
}

#[test]
fn delegation_and_revocation_known_transitions_sqlite() {
    delegation_and_revocation(true);
}

/// Quarantine (AEVC-LIFE-0006), dependencies (AEVC-ACG-0001..0003, AEVC-EXE-0001,
/// AEVC-PRO-0001) and immutable Baseline contexts (AEVC-VRF-0007).
fn quarantine_dependencies_context(sqlite: bool) {
    use ErrorCode::*;
    let ext = openaevc_testkit::Extensions::install();
    let mut s = Sim::new(&ext, sqlite, 2);
    let p0 = pack_with_effect(&mut s, 0, "a", "1");
    scripted(&mut s, 0, Op::Seal { pack: p0, eg: 2 }, Ok(()));
    scripted(&mut s, 0, Op::Qualify { pack: p0, g: 2 }, Ok(()));
    assert_eq!(s.model.pack(p0).state, PackState::Qualified);
    scripted(&mut s, 0, Op::Quarantine { pack: p0 }, Ok(()));
    scripted(&mut s, 0, Op::Promote { pack: p0, g: 2 }, Err(Quarantined));
    scripted(&mut s, 0, Op::Reopen { pack: p0, eg: 2 }, Err(Quarantined));
    // Abandoning a quarantined pack (DEV-19) is asserted at the end, on a pack of its own.
    scripted(&mut s, 0, Op::Release { pack: p0 }, Ok(()));
    assert_eq!(s.model.pack(p0).state, PackState::Qualified); // exactly the previous state

    // P1 depends on P0 (QUALIFIED satisfies the dependency for execution, not for promotion).
    scripted(&mut s, 1, Op::Create, Ok(()));
    let p1 = s.model.packs[1].0;
    scripted(
        &mut s,
        1,
        Op::Depend {
            pack: p1,
            eg: 1,
            on: p0,
        },
        Ok(()),
    );
    scripted(
        &mut s,
        1,
        Op::Depend {
            pack: p1,
            eg: 2,
            on: p1,
        },
        Err(DependencyCycle),
    );
    scripted(&mut s, 1, Op::AddWork { pack: p1, eg: 2 }, Ok(()));
    let wu = s.actor_state(1).wu.unwrap().1;
    scripted(
        &mut s,
        1,
        Op::Start {
            pack: p1,
            wu,
            eg: 3,
        },
        Ok(()),
    );
    let (x, l) = s.actor_state(1).exec.unwrap();
    let submit = Op::Submit {
        exec: x,
        lease: l,
        key: "b".into(),
        value: Some("1".into()),
    };
    scripted(&mut s, 1, submit, Ok(()));
    scripted(&mut s, 1, Op::Complete { exec: x, lease: l }, Ok(()));
    scripted(&mut s, 1, Op::Seal { pack: p1, eg: 3 }, Ok(()));
    scripted(&mut s, 1, Op::Qualify { pack: p1, g: 3 }, Ok(()));
    scripted(
        &mut s,
        1,
        Op::Promote { pack: p1, g: 3 },
        Err(DependencyMissing),
    );
    scripted(&mut s, 0, Op::Promote { pack: p0, g: 2 }, Ok(()));
    scripted(&mut s, 1, Op::Promote { pack: p1, g: 3 }, Ok(()));

    // P3 waits on the OPEN P2: not ready; the reverse edge closes a cycle.
    scripted(&mut s, 0, Op::Create, Ok(()));
    let p2 = s.model.packs[2].0;
    scripted(&mut s, 0, Op::Create, Ok(()));
    let p3 = s.model.packs[3].0;
    scripted(
        &mut s,
        0,
        Op::Depend {
            pack: p3,
            eg: 1,
            on: p2,
        },
        Ok(()),
    );
    scripted(
        &mut s,
        0,
        Op::Depend {
            pack: p2,
            eg: 1,
            on: p3,
        },
        Err(DependencyCycle),
    );
    scripted(&mut s, 0, Op::AddWork { pack: p3, eg: 2 }, Ok(()));
    let wu = s.actor_state(0).wu.unwrap().1;
    scripted(
        &mut s,
        0,
        Op::Start {
            pack: p3,
            wu,
            eg: 3,
        },
        Err(ExecutionNotReady),
    );
    // A quarantined dependency is not SEALED, QUALIFIED or PROMOTED either.
    scripted(&mut s, 0, Op::Quarantine { pack: p2 }, Ok(()));
    scripted(&mut s, 0, Op::AddWork { pack: p2, eg: 1 }, Err(Quarantined));
    scripted(&mut s, 0, Op::Release { pack: p2 }, Ok(()));
    assert_eq!(s.model.pack(p2).state, PackState::Open);

    // Baseline contexts: recorded at create, changed only by a rebasing reopen, never by an
    // independently created Baseline.
    scripted(&mut s, 0, Op::Baseline { members: vec![p0] }, Ok(()));
    scripted(&mut s, 0, Op::CreateIn { baseline: 0 }, Ok(()));
    let p4 = s.model.packs[4].0;
    assert_eq!(s.model.pack(p4).context, Some(0));
    // AEVC-CMP-0001: P1 depends on P0, so P0 must be a member.
    let b = |members| Op::Baseline { members };
    scripted(&mut s, 0, b(vec![p1]), Err(DependencyMissing));
    scripted(&mut s, 0, b(vec![p0, p1]), Ok(()));
    assert_eq!(s.model.pack(p4).context, Some(0));
    scripted(&mut s, 0, Op::Seal { pack: p2, eg: 1 }, Ok(()));
    let rebase = |eg, baseline| Op::Rebase {
        pack: p2,
        eg,
        baseline,
    };
    scripted(&mut s, 0, rebase(1, 1), Ok(()));
    assert_eq!(s.model.pack(p2).generation, 2);
    assert_eq!(s.model.pack(p2).context, Some(1));
    scripted(&mut s, 0, rebase(2, 0), Err(InvalidTransition)); // OPEN
                                                               // AEVC-LIFE-0006 (DEV-19): an authorized abandon of a quarantined pack is terminal; the
                                                               // pack cannot be released, reopened or promoted afterwards.
    let p5 = pack_with_effect(&mut s, 0, "q", "1");
    scripted(&mut s, 0, Op::Seal { pack: p5, eg: 2 }, Ok(()));
    scripted(&mut s, 0, Op::Quarantine { pack: p5 }, Ok(()));
    scripted(&mut s, 0, Op::Abandon { pack: p5, eg: 2 }, Ok(()));
    assert_eq!(s.model.pack(p5).state, PackState::Abandoned);
    scripted(&mut s, 0, Op::Release { pack: p5 }, Err(InvalidTransition));
    scripted(
        &mut s,
        0,
        Op::Reopen { pack: p5, eg: 2 },
        Err(InvalidTransition),
    );
    scripted(
        &mut s,
        0,
        Op::Promote { pack: p5, g: 2 },
        Err(InvalidTransition),
    );
    s.finish().unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    println!("{}", s.trace);
}

#[test]
fn quarantine_dependencies_context_known_transitions_memory() {
    quarantine_dependencies_context(false);
}

#[test]
fn quarantine_dependencies_context_known_transitions_sqlite() {
    quarantine_dependencies_context(true);
}

/// Phase 1 in randomized schedules: act-as principals whose authority is all delegated.
fn authority(name: &str, sqlite: bool, crash_pct: u64, default_seeds: u64) {
    let ext = openaevc_testkit::Extensions::install();
    let mut totals = sim::Stats::default();
    for seed in seeds(default_seeds) {
        let mut s = Sim::with_act_as(&ext, sqlite, 3);
        let cfg = Config {
            actors: 3,
            steps: 80,
            max_packs: 4,
            crash_pct,
        };
        match s.run_with(seed, &cfg, true) {
            Ok(st) => {
                totals.steps += st.steps;
                totals.accepted += st.accepted;
                totals.rejected += st.rejected;
                totals.crashes += st.crashes;
                totals.replays += st.replays;
                if std::env::var("AEVC_SIM_SEED").is_ok() {
                    println!("{}", s.trace);
                }
            }
            Err(e) => {
                let path = persist_failure(name, seed, &e, &s.trace);
                panic!("seed {seed:#x} failed: {e}\ntrace: {}", path.display());
            }
        }
    }
    println!("{name}: {totals:?}");
    assert!(totals.accepted > 0 && totals.rejected > 0);
}

#[test]
fn authority_randomized_memory() {
    authority("authority-memory", false, 0, 60);
}

#[test]
fn authority_randomized_sqlite_with_crashes() {
    authority("authority-sqlite", true, 15, 15);
}

// ---------------------------------------------------------------------------------------------
// Step 7h, phase 2: external-invocation uncertainty (AEVC-EXT-0014, AEVC-EXT-0020,
// AEVC-EXT-0021), with outcomes written by hand. The partial fixture and reference-kv are both
// registered unconfined, so their verifier invocations are class `external`.

fn partial(pack: PackId, g: u64, variant: &'static str, rerun: bool) -> Op {
    Op::Partial {
        pack,
        g,
        variant,
        rerun,
    }
}

/// - a whole result frame followed by an abnormal exit fails the invocation and leaves it
///   INDETERMINATE; a plain re-run is `CONFLICT` (no automatic duplicate), and only `rerun_of`
///   runs it again (EXT-0014/0020);
/// - one verifier's INDETERMINATE invocation does not block another verifier;
/// - a refusal before spawning (a replaced artifact, EXT-0021) journals nothing and blocks nothing;
/// - SQLite only, crashes and an identical resend (the lost response):
///   - before the start commit: nothing started, so the resend runs normally;
///   - after the start commit, or before the outcome commit: INDETERMINATE after restart, and the
///     resend (signed before that invocation existed) is `CONFLICT`;
///   - after the outcome commit: the result is durable and the resend returns its receipt.
///
/// The journal oracle then requires exactly the modelled starts and INDETERMINATE marks, and
/// `finish` exactly the modelled results.
fn external_uncertainty(sqlite: bool) {
    use openaevc::store::Failpoint::*;
    use ErrorCode::*;
    let ext = openaevc_testkit::Extensions::install();
    let mut s = Sim::new(&ext, sqlite, 1);
    let p = pack_with_effect(&mut s, 0, "a", "1");
    scripted(&mut s, 0, Op::Seal { pack: p, eg: 2 }, Ok(()));
    scripted(
        &mut s,
        0,
        partial(p, 2, "complete-then-crash", false),
        Err(ExtensionFailed),
    );
    assert_eq!(s.model.invocations, [false]);
    scripted(
        &mut s,
        0,
        partial(p, 2, "complete-then-exit", false),
        Err(Conflict),
    );
    // Another verifier on the same subject is not blocked.
    let kv = Op::Verify {
        pack: p,
        g: 2,
        key: "a".into(),
        value: Some("1".into()),
        rerun: false,
    };
    scripted(&mut s, 0, kv, Ok(()));
    scripted(&mut s, 0, partial(p, 2, "complete-then-exit", true), Ok(()));
    scripted(
        &mut s,
        0,
        partial(p, 2, "complete-then-exit", false),
        Ok(()),
    );
    scripted(
        &mut s,
        0,
        partial(p, 2, "complete-then-garbage", false),
        Err(ExtensionFailed),
    );
    scripted(
        &mut s,
        0,
        partial(p, 2, "stderr", true),
        Err(ExtensionFailed),
    );
    scripted(&mut s, 0, partial(p, 2, "complete-then-exit", true), Ok(()));
    assert_eq!(
        s.model.invocations,
        [false, true, true, true, false, false, true]
    );

    // A refusal before spawning journals no invocation and leaves the subject unblocked.
    s.tamper_partial(true);
    scripted(
        &mut s,
        0,
        partial(p, 2, "complete-then-exit", false),
        Err(ExtensionIncompatible),
    );
    s.tamper_partial(false);
    scripted(
        &mut s,
        0,
        partial(p, 2, "complete-then-exit", false),
        Ok(()),
    );
    assert_eq!(s.model.invocations.len(), 8);

    if sqlite {
        let ok = |rerun| partial(p, 2, "complete-then-exit", rerun);
        s.force_crash = Some((BeforeSqliteCommit, 0));
        scripted(&mut s, 0, ok(false), Ok(()));
        assert_eq!(s.model.invocations.len(), 9, "the resend ran it once");
        s.force_crash = Some((AfterSqliteCommit, 0));
        scripted(&mut s, 0, ok(false), Ok(())); // predicted before the crash
        assert_eq!(s.model.pack(p).blocked_partial, Some(2));
        scripted(&mut s, 0, ok(false), Err(Conflict));
        scripted(&mut s, 0, ok(true), Ok(()));
        s.force_crash = Some((BeforeSqliteCommit, 1));
        scripted(&mut s, 0, ok(false), Ok(()));
        assert_eq!(s.model.pack(p).blocked_partial, Some(2));
        scripted(&mut s, 0, ok(true), Ok(()));
        s.force_crash = Some((AfterSqliteCommit, 1));
        scripted(&mut s, 0, ok(false), Ok(()));
        assert_eq!(s.model.pack(p).blocked_partial, None);
        assert_eq!(
            s.model.invocations[8..],
            [true, false, true, false, true, true]
        );
    }
    s.finish().unwrap_or_else(|e| panic!("{e}\n{}", s.trace));
    println!("{}", s.trace);
}

#[test]
fn external_uncertainty_known_transitions_memory() {
    external_uncertainty(false);
}

#[test]
fn external_uncertainty_known_transitions_sqlite() {
    external_uncertainty(true);
}

/// Phase 2 in randomized schedules: the extended chooser, with 35 % of steps an external
/// verification of a sealed pack (`sim::choose_external`); on SQLite, crashes before and after
/// either commit with identical resends. Coverage is asserted, not assumed.
fn external_randomized(name: &str, sqlite: bool, crash_pct: u64, default_seeds: u64) {
    let ext = openaevc_testkit::Extensions::install();
    let (mut done, mut indeterminate, mut crashes) = (0usize, 0usize, 0usize);
    for seed in seeds(default_seeds) {
        let mut s = Sim::new(&ext, sqlite, 2);
        let mut rng = Rng::new(seed);
        let run = (|| {
            for _ in 0..80 {
                let a = rng.below(2);
                let ext_op = if rng.chance(35) {
                    sim::choose_external(&s.model, &mut rng)
                } else {
                    None
                };
                let op = ext_op
                    .unwrap_or_else(|| sim::choose_ext(&s.model, s.actor_state(a), &mut rng, 3));
                s.step(&mut rng, a, op, crash_pct)?;
            }
            s.finish()
        })();
        if let Err(e) = run {
            let path = persist_failure(name, seed, &e, &s.trace);
            panic!("seed {seed:#x} failed: {e}\ntrace: {}", path.display());
        }
        done += s.model.invocations.iter().filter(|c| **c).count();
        indeterminate += s.model.invocations.iter().filter(|c| !**c).count();
        crashes += s.stats.crashes;
    }
    println!(
        "{name}: {done} completed, {indeterminate} INDETERMINATE invocations, {crashes} crashes"
    );
    assert!(done > 0 && indeterminate > 0, "both outcomes exercised");
    assert!(!sqlite || crashes > 0, "crashes exercised");
}

#[test]
fn external_randomized_memory() {
    external_randomized("external-memory", false, 0, 30);
}

#[test]
fn external_randomized_sqlite_with_crashes() {
    external_randomized("external-sqlite", true, 25, 10);
}
