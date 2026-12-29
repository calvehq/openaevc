//! Plan §5.5 (M2): a full disk. `cap_db_growth_for_tests` caps the SQLite database so the next
//! write that grows it fails with a real `SQLITE_FULL`. The command fails retryably and leaves
//! nothing visible or half-written; once space is back, the identical envelope executes once and
//! the data root verifies after a restart.

use openaevc::protocol::*;
use openaevc::store::{SqliteStore, Store};
use openaevc_testkit::*;

fn verifies(store: &SqliteStore) {
    for ns in store.namespaces().unwrap() {
        assert_eq!(openaevc::store::verify_state(store, &ns).unwrap(), vec![]);
    }
}

#[test]
fn a_full_disk_commits_nothing_and_the_retry_executes_once() {
    let dir = tempfile::tempdir().unwrap();
    let (h, store) = Harness::sqlite_with_store(dir.path(), None);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    // Each pack carries 16 KiB of intent, so every create needs new pages.
    let big = |i: usize| Command::CreateChangePack {
        spec: PackSpec {
            intent: Some(
                serde_json::json!({ "org.example.note": format!("{i}{}", "x".repeat(16 * 1024)) }),
            ),
            ..PackSpec::default()
        },
    };
    store.cap_db_growth_for_tests(Some(0)).unwrap();
    let mut failed = None;
    for i in 0..64 {
        let env = c.command_envelope(big(i));
        let head = store.journal_head(&ns).unwrap();
        let visible = h.events(&root, ns).len();
        match h.rt.execute(env.clone()) {
            Ok(_) => continue,
            Err(e) => {
                assert_eq!(
                    e.code,
                    ErrorCode::Internal,
                    "a full disk is retryable INTERNAL: {e}"
                );
                assert!(
                    !e.message.contains(dir.path().to_str().unwrap()),
                    "no path leaks: {e}"
                );
                assert_eq!(store.journal_head(&ns).unwrap(), head, "nothing committed");
                assert_eq!(h.events(&root, ns).len(), visible, "no event visible");
                failed = Some(env);
                break;
            }
        }
    }
    let env = failed.expect("the capped database filled up within 64 commands");
    verifies(&store);
    // Space is back: the identical envelope executes exactly once, then replays.
    store.cap_db_growth_for_tests(None).unwrap();
    let first =
        h.rt.execute(env.clone())
            .expect("executes once space is back");
    let events = h.events(&root, ns).len();
    let again = h.rt.execute(env).expect("identical retry replays");
    assert_eq!(first.receipt, again.receipt);
    assert_eq!(
        h.events(&root, ns).len(),
        events,
        "the replay adds no event"
    );
    drop((h, store));
    let (_h, store) = Harness::sqlite_with_store(dir.path(), None);
    verifies(&store);
}
