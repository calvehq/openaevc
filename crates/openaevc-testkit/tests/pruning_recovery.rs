//! Step 7h, T-19: request pruning interrupted before or after its commit, then a restart and
//! replays, on a SQLite root with a controlled clock. The expectations come from the spec:
//! - AEVC-AUTH-0006: while a request record is retained, an identical retry returns the
//!   original receipt without re-executing, even beyond the replay window;
//! - AEVC-AUTH-0008: once the record is pruned (request-ID time older than now − R), the retry
//!   fails `REPLAY_DETECTED` and executes nothing.
//!
//! So an interrupted prune must leave every record (counted straight after the restart, before
//! any command can prune again), and no retry ever re-executes. Store-level crashes by a real
//! process kill on a v0.1.0 root are in `crates/openaevc/tests/storage.rs`
//! (`an_interrupted_prune_marks_only_with_its_deletion`).

use std::sync::Arc;

use openaevc::core::FixedClock;
use openaevc::protocol::*;
use openaevc::store::{Failpoint, SqliteOptions, SqliteStore, Store};
use openaevc_testkit::*;

const WINDOW_MS: u64 = 300_000;
const RETENTION_MS: u64 = 600_000; // R, at least twice the window (AEVC-AUTH-0008)

struct Root {
    dir: tempfile::TempDir,
    clock: FixedClock,
    store: Option<Arc<SqliteStore>>,
    h: Option<Harness>,
}

impl Root {
    fn new() -> Self {
        let mut r = Root {
            dir: tempfile::tempdir().unwrap(),
            clock: FixedClock::new(EPOCH_2025),
            store: None,
            h: None,
        };
        r.restart();
        r
    }

    /// Drops the runtime and store (a crash: nothing else runs) and reopens both.
    fn restart(&mut self) {
        self.h = None;
        self.store = None;
        let store = Arc::new(
            SqliteStore::open(self.dir.path(), SqliteOptions::create()).expect("open root"),
        );
        assert!(
            store.verify_integrity().unwrap().ok(),
            "integrity after restart"
        );
        self.h = Some(Harness::build(store.clone(), self.clock.clone(), |c| {
            c.replay_window_ms = WINDOW_MS;
            c.request_retention_ms = RETENTION_MS;
        }));
        self.store = Some(store);
    }

    fn h(&self) -> &Harness {
        self.h.as_ref().unwrap()
    }

    fn store(&self) -> &SqliteStore {
        self.store.as_ref().unwrap()
    }
}

fn pruning_case(at: Failpoint) {
    let mut r = Root::new();
    let root = Identity::generate();
    let ns = r.h().create_namespace(&root);
    // An old command (to be pruned) and its receipt.
    let old = r
        .h()
        .client(&root, ns)
        .command_envelope(Command::CreateChangePack {
            spec: PackSpec::default(),
        });
    let old_receipt = r.h().rt.execute(old.clone()).expect("old command").receipt;
    // Within R, beyond the replay window: the retry returns the original receipt.
    r.h().clock.advance_millis(WINDOW_MS as i64 + 3);
    let again = r.h().rt.execute(old.clone()).expect("retained retry");
    assert_eq!(again.receipt, old_receipt, "AEVC-AUTH-0006 within R");
    // A second command at the same time (t1); any pruning it runs deletes nothing yet.
    let recent = r
        .h()
        .client(&root, ns)
        .command_envelope(Command::CreateChangePack {
            spec: PackSpec::default(),
        });
    let recent_receipt = r
        .h()
        .rt
        .execute(recent.clone())
        .expect("recent command")
        .receipt;
    // Now the old record (t0) lies before the runtime's cutoff (now − R − window) and the
    // recent one (t1 = t0 + window + 3 ms) does not. No command runs before the tick, which
    // is the first pruning attempt at this time.
    r.h().clock.advance_millis(RETENTION_MS as i64 + 3);
    let caller = root.id();
    let records = r.store().count_requests(&caller).unwrap();
    let events = r.h().events(&root, ns).len();
    r.store().set_failpoint(Some(at));
    assert!(
        r.h().rt.tick().is_err(),
        "{at:?}: the tick crashed inside pruning"
    );
    r.store().set_failpoint(None);
    r.restart();
    let after = r.store().count_requests(&caller).unwrap();
    match at {
        Failpoint::BeforePruneCommit => {
            assert_eq!(after, records, "rolled back: every record kept")
        }
        _ => assert!(after < records, "committed: the expired records are gone"),
    }
    // Replays after the restart. The old request is beyond R: AEVC-AUTH-0008 lets the runtime
    // delete its record at any time, so the retry returns the original receipt (record still
    // there) or REPLAY_DETECTED (pruned) - and never executes again.
    match r.h().rt.execute(old) {
        Ok(rc) => assert_eq!(rc.receipt, old_receipt, "the original receipt or nothing"),
        Err(e) => assert_eq!(e.code, ErrorCode::ReplayDetected, "AEVC-AUTH-0008: {e}"),
    }
    let kept = r
        .h()
        .rt
        .execute(recent)
        .expect("the recent request is retained");
    assert_eq!(
        kept.receipt, recent_receipt,
        "AEVC-AUTH-0006 after the crash"
    );
    assert_eq!(
        r.h().events(&root, ns).len(),
        events,
        "no replay executed anything"
    );
    let state = openaevc::store::verify_state(r.store(), &ns).unwrap();
    assert!(state.is_empty(), "state verification: {state:?}");
}

#[test]
fn pruning_interrupted_before_its_commit_keeps_every_record() {
    pruning_case(Failpoint::BeforePruneCommit);
}

#[test]
fn pruning_interrupted_after_its_commit_is_complete() {
    pruning_case(Failpoint::AfterPruneCommit);
}
