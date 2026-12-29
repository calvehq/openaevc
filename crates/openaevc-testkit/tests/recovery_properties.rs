//! Crash consistency with request pruning and garbage collection (plan §16.3): property tests on
//! SQLite with the controlled clock. Random sequences of commands, commands crashed before or
//! after their SQLite commit (then a restart and an identical resend, as a client whose response
//! was lost), clock advances followed by the runtime's sweep (which prunes request records,
//! AEVC-AUTH-0008), garbage collection, plain restarts and identical replays. The oracle:
//!
//! - after every restart, `verify_integrity` and `verify_state` report no problem;
//! - a command crashed before its commit did not happen and its resend executes it once; one
//!   crashed after its commit happened and its resend returns the original receipt;
//! - every accepted request executed exactly once (one `changepack.created` each);
//! - an identical replay returns the original receipt while the record must be retained (age ≤
//!   R); beyond R it is the original receipt or `REPLAY_DETECTED` with `outcome_unknown`;
//! - garbage collection never removes an indexed object: every created pack stays readable.

use std::sync::Arc;

use openaevc::core::FixedClock;
use openaevc::protocol::*;
use openaevc::store::{Failpoint, SqliteOptions, SqliteStore, Store};
use openaevc_testkit::*;
use proptest::prelude::*;

const W: i64 = 300_000;
const R: i64 = 600_000;

#[derive(Debug, Clone)]
enum Step {
    Command,
    CrashBefore,
    CrashAfter,
    Advance(i64),
    Gc,
    Restart,
    Replay(usize),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => Just(Step::Command),
        2 => Just(Step::CrashBefore),
        2 => Just(Step::CrashAfter),
        2 => prop_oneof![Just(W + 11), Just(R + 13), 1i64..200_000].prop_map(Step::Advance),
        1 => Just(Step::Gc),
        1 => Just(Step::Restart),
        2 => (0usize..32).prop_map(Step::Replay),
    ]
}

struct Rig {
    dir: tempfile::TempDir,
    clock: FixedClock,
    store: Option<Arc<SqliteStore>>,
    h: Option<Harness>,
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Rig {
            dir,
            clock: FixedClock::new(EPOCH_2025),
            store: None,
            h: None,
        };
        r.open();
        r
    }
    fn open(&mut self) {
        self.h = None;
        self.store = None;
        let store = Arc::new(SqliteStore::open(self.dir.path(), SqliteOptions::create()).unwrap());
        self.h = Some(Harness::build(store.clone(), self.clock.clone(), |c| {
            c.replay_window_ms = W as u64;
            c.request_retention_ms = R as u64;
        }));
        self.store = Some(store);
    }
    fn h(&self) -> &Harness {
        self.h.as_ref().unwrap()
    }
    fn check(&self) -> Result<(), TestCaseError> {
        let s = self.store.as_ref().unwrap();
        let report = s
            .verify_integrity()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            report.problems.is_empty(),
            "integrity: {:?}",
            report.problems
        );
        for ns in s
            .namespaces()
            .map_err(|e| TestCaseError::fail(e.to_string()))?
        {
            let state = openaevc::store::verify_state(s.as_ref(), &ns)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(
                state.is_empty(),
                "state verification: {} problems",
                state.len()
            );
        }
        Ok(())
    }
}

struct Sent {
    env: CommandEnvelope,
    receipt: Digest,
    pack: PackId,
    at: i64,
}

fn run(steps: &[Step]) -> Result<(), TestCaseError> {
    let mut rig = Rig::new();
    let root = Identity::generate();
    let ns = rig.h().create_namespace(&root);
    let mut now = 0i64;
    let mut sent: Vec<Sent> = vec![];
    let cmd = || Command::CreateChangePack {
        spec: PackSpec::default(),
    };
    let accept = |sent: &mut Vec<Sent>, env: CommandEnvelope, r: CommandReceipt, now| {
        let pack = r.result.id.as_deref().unwrap().parse().unwrap();
        sent.push(Sent {
            env,
            receipt: r.receipt,
            pack,
            at: now,
        });
    };
    for s in steps {
        match s {
            Step::Command => {
                let env = rig.h().client(&root, ns).command_envelope(cmd());
                let r = rig
                    .h()
                    .rt
                    .execute(env.clone())
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
                accept(&mut sent, env, r, now);
            }
            Step::CrashBefore | Step::CrashAfter => {
                let fp = if matches!(s, Step::CrashBefore) {
                    Failpoint::BeforeSqliteCommit
                } else {
                    Failpoint::AfterSqliteCommit
                };
                let env = rig.h().client(&root, ns).command_envelope(cmd());
                rig.store.as_ref().unwrap().set_failpoint(Some(fp));
                prop_assert!(
                    rig.h().rt.execute(env.clone()).is_err(),
                    "the crash fails the command"
                );
                rig.open();
                rig.check()?;
                // The client never saw a response: it resends the identical envelope.
                let r = rig
                    .h()
                    .rt
                    .execute(env.clone())
                    .map_err(|e| TestCaseError::fail(format!("resend after {fp:?}: {e}")))?;
                accept(&mut sent, env, r, now);
            }
            Step::Advance(ms) => {
                rig.clock.advance_millis(*ms);
                now += ms;
                rig.h()
                    .rt
                    .tick()
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
            }
            Step::Gc => {
                rig.store
                    .as_ref()
                    .unwrap()
                    .collect_garbage(std::time::Duration::ZERO)
                    .map_err(|e| TestCaseError::fail(e.to_string()))?;
            }
            Step::Restart => {
                rig.open();
                rig.check()?;
            }
            Step::Replay(i) if !sent.is_empty() => {
                let x = &sent[i % sent.len()];
                match rig.h().rt.execute(x.env.clone()) {
                    Ok(r) => prop_assert_eq!(r.receipt, x.receipt),
                    Err(e) => {
                        prop_assert!(now - x.at > R, "refused within retention: {}", e);
                        prop_assert_eq!(e.code, ErrorCode::ReplayDetected);
                        prop_assert!(e.outcome_unknown);
                    }
                }
            }
            _ => {}
        }
    }
    rig.open();
    rig.check()?;
    let created = rig
        .h()
        .events(&root, ns)
        .iter()
        .filter(|e| e["kind"] == "changepack.created")
        .count();
    prop_assert_eq!(
        created,
        sent.len(),
        "each accepted request executed exactly once"
    );
    for x in &sent {
        rig.h().pack(&root, ns, x.pack);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("AEVC_PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(16),
        ..ProptestConfig::default()
    })]
    #[test]
    fn crashes_pruning_and_gc_keep_the_root_consistent_and_requests_once(
        steps in prop::collection::vec(step(), 1..24)
    ) {
        run(&steps)?;
    }
}
