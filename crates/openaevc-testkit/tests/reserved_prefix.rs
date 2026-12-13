//! Plan §13.5 (M10, AEVC-EXT-0019): offline, history-preserving retirement of registrations
//! stored under the runtime-reserved `aevc.` prefix before v0.2. `migration.reserved_prefix_report`,
//! `_retire`, `_history_verifies` and `_open_pack_seal_fails`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use openaevc::core::{FixedClock, SequentialIds};
use openaevc::protocol::*;
use openaevc::runtime::reserved::{self, RetireOptions};
use openaevc::store::{AggregatePut, SqliteOptions, SqliteStore, Store};
use openaevc_testkit::*;
use serde_json::{json, Value};

const LEGACY: &str = "aevc.legacy-kv";
const REPLACEMENT: &str = "org.example.legacy-kv";

fn offline(root: &Path) -> SqliteStore {
    SqliteStore::open(root, SqliteOptions::default()).expect("open data root")
}

fn retire(
    s: &dyn Store,
    backup: &Path,
    map: &[(&str, &str)],
) -> Result<Vec<reserved::Retired>, ProtocolError> {
    reserved::retire_reserved(
        s,
        &SequentialIds::new(3),
        &FixedClock::new(EPOCH_2025),
        &RetireOptions {
            backup_confirmed: backup.to_owned(),
            map: map
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect::<BTreeMap<_, _>>(),
        },
    )
}

/// Rewrites the reference-kv registration as the one a v0.1 runtime would have stored under a
/// reserved ID: the same manifest and kinds, registered as `aevc.legacy-kv` (the original
/// record is left inactive). The write is journaled with its state delta, as v0.2 requires.
fn forge_v01_reserved_registration(s: &dyn Store, ns: NamespaceId) {
    let recs = s.list_aggregates("extension", &format!("{ns}/")).unwrap();
    let (key, rec) = recs
        .iter()
        .find(|(_, r)| r.body["manifest"]["id"] == "org.openaevc.reference.kv")
        .expect("reference-kv registration");
    let mut legacy = rec.body.clone();
    legacy["manifest"]["id"] = json!(LEGACY);
    let mut old = rec.body.clone();
    old["active"] = json!(false);
    openaevc::store::conformance::append_event(
        s,
        ns,
        "test.v01_registration",
        json!({}),
        vec![
            AggregatePut {
                kind: "extension".into(),
                key: format!("{ns}/{LEGACY}"),
                expected_version: 0,
                body: legacy,
            },
            AggregatePut {
                kind: "extension".into(),
                key: key.clone(),
                expected_version: rec.version,
                body: old,
            },
        ],
    )
    .unwrap();
}

#[test]
fn reserved_registrations_retire_without_rewriting_history() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let root = Identity::generate();
    let (ns, open, promoted) = {
        let (h, _) = Harness::sqlite_with_store(dir.path(), Some(&ext));
        let ns = h.create_namespace(&root);
        h.setup_kv(&root, ns, &ext);
        let (_, promoted) = h.promote_new(&root, ns, vec![kv_set("a", "1")]);
        let open = h.create_pack(&root, ns);
        h.run(
            &root,
            ns,
            open,
            &mut ScriptedHarness {
                effects: vec![kv_set("b", "2")],
            },
        );
        (ns, open, promoted)
    };
    {
        let s = offline(dir.path());
        forge_v01_reserved_registration(&s, ns);
        // migration.reserved_prefix_report: read-only, names the registration and the open pack.
        let before = s.journal_head(&ns).unwrap();
        let r = reserved::reserved_prefix_report(&s, 100).unwrap();
        assert_eq!(
            s.journal_head(&ns).unwrap(),
            before,
            "the report writes nothing"
        );
        let reg = &r["registrations"][0];
        assert_eq!(reg["extension"], LEGACY, "{r}");
        assert_eq!(reg["active"], true);
        assert_eq!(reg["reserved_names"], json!([LEGACY]));
        assert_eq!(
            reg["unpromoted_packs_using_its_effects"],
            json!([open.to_string()])
        );
    }
    // Before retirement the legacy registration still provides the kinds: the pack would seal.
    // Preconditions refuse without writing: no backup, a non-reserved source, a reserved
    // replacement, an unknown registration, a many-to-one mapping.
    {
        let s = offline(dir.path());
        let head = s.journal_head(&ns).unwrap();
        let b = backup.path();
        for (map, what) in [
            (vec![(LEGACY, REPLACEMENT)], "no backup"),
            (vec![("org.example.x", REPLACEMENT)], "not reserved"),
            (vec![(LEGACY, "aevc.other")], "reserved replacement"),
            (vec![("aevc.unknown", REPLACEMENT)], "not registered"),
            (
                vec![(LEGACY, REPLACEMENT), ("aevc.unknown", REPLACEMENT)],
                "many to one",
            ),
        ] {
            let at = if what == "no backup" {
                Path::new("/nonexistent")
            } else {
                b
            };
            let e = retire(&s, at, &map).unwrap_err();
            assert_eq!(e.code, ErrorCode::InvalidArgument, "{what}: {e}");
            assert_eq!(
                s.journal_head(&ns).unwrap(),
                head,
                "{what}: nothing written"
            );
        }
        // migration.reserved_prefix_retire.
        let r = retire(&s, b, &[(LEGACY, REPLACEMENT)]).unwrap();
        assert_eq!((r.len(), r[0].already), (1, false));
        // A rerun (as after an interruption) is a no-op.
        let r = retire(&s, b, &[(LEGACY, REPLACEMENT)]).unwrap();
        assert!(r[0].already);
        let ev = s
            .read_events(&ns, s.journal_head(&ns).unwrap().unwrap().0 - 1, 1)
            .unwrap();
        assert_eq!(ev[0].kind, reserved::RETIRED_EVENT);
        assert_eq!(ev[0].body["replacement"], REPLACEMENT);
        assert!(openaevc::store::verify_state(&s, &ns).unwrap().is_empty());
    }
    // migration.reserved_prefix_history_verifies: startup verification passes, history is
    // served, and the retired identity stays resolvable but inactive.
    let store = Arc::new(offline(dir.path()));
    let dirs = vec![ext.dir.path().to_path_buf()];
    let h = Harness::try_build(store, FixedClock::new(EPOCH_2025), |c| {
        c.extension_dirs = dirs
    })
    .expect("startup verifies the retired root");
    let c = h.client(&root, ns);
    c.query(Query::GetObject { digest: promoted })
        .expect("historical promoted pack");
    let list = c.query(Query::ListExtensions {}).unwrap();
    let legacy = list
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == LEGACY)
        .expect("retired registration still listed");
    assert_eq!(legacy["active"], false);
    assert_eq!(legacy["replaced_by"], REPLACEMENT);
    // migration.reserved_prefix_open_pack_seal_fails: its effects' kind is no longer provided.
    let g = h.pack(&root, ns, open).generation;
    let e = c
        .cmd(Command::SealChangePack {
            pack: open,
            expected_generation: g,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict, "{e}");
    assert!(e.message.contains("no longer provided"), "{e}");
    // The retired registration is already inactive: nothing left to unregister.
    let e = c
        .cmd(Command::UnregisterExtension {
            extension: LEGACY.into(),
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidTransition);
}

/// ADR 0031 (accepted): the retirement mapping grants nothing and a replacement never inherits
/// the retired registration's authority. Effects admitted under the retired `aevc.` registration
/// fail seal revalidation even after an authenticated registration provides the same kinds again;
/// the replacement identity exists only once registered through the protocol, under normal
/// authority.
#[test]
fn a_replacement_never_inherits_the_retired_registrations_authority() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let root = Identity::generate();
    let dirs = vec![ext.dir.path().to_path_buf()];
    let reopen = || {
        let dirs = dirs.clone();
        Harness::try_build(
            Arc::new(offline(dir.path())),
            FixedClock::new(EPOCH_2025),
            |c| c.extension_dirs = dirs,
        )
        .expect("open")
    };
    let ns = {
        let (h, _) = Harness::sqlite_with_store(dir.path(), Some(&ext));
        let ns = h.create_namespace(&root);
        h.setup_kv(&root, ns, &ext);
        ns
    };
    let open = {
        let h = reopen();
        let open = h.create_pack(&root, ns);
        h.run(
            &root,
            ns,
            open,
            &mut ScriptedHarness {
                effects: vec![kv_set("b", "2")],
            },
        );
        open
    };
    // As a v0.1 runtime would have recorded it: the registration and the open pack's effects
    // under the reserved ID (a v0.2 runtime refuses effects on `aevc.` resources).
    {
        let s = offline(dir.path());
        forge_v01_reserved_registration(&s, ns);
        let key = format!("{ns}/{open}");
        let (_, rec) = s
            .list_aggregates("pack", &key)
            .unwrap()
            .into_iter()
            .find(|(k, _)| *k == key)
            .expect("open pack");
        let mut body = rec.body.clone();
        for fx in body["candidate_effects"].as_array_mut().unwrap() {
            fx["target"]["extension"] = json!(LEGACY);
            fx["provenance"]["extension"]["id"] = json!(LEGACY);
        }
        openaevc::store::conformance::append_event(
            &s,
            ns,
            "test.v01_effects",
            json!({}),
            vec![AggregatePut {
                kind: "pack".into(),
                key,
                expected_version: rec.version,
                body,
            }],
        )
        .unwrap();
    }
    retire(
        &offline(dir.path()),
        backup.path(),
        &[(LEGACY, REPLACEMENT)],
    )
    .unwrap();
    let h = reopen();
    let c = h.client(&root, ns);
    // The mapping registers nothing and is never resolved.
    let ids: Vec<Value> = c
        .query(Query::ListExtensions {})
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].clone())
        .collect();
    assert!(!ids.contains(&json!(REPLACEMENT)), "{ids:?}");
    let e = c
        .cmd(Command::UnregisterExtension {
            extension: REPLACEMENT.into(),
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound, "{e}");
    let pack = h.create_pack(&root, ns);
    h.seal(&root, ns, pack);
    let e = h
        .verify(
            &root,
            ns,
            pack,
            "kv.expect",
            json!({"key": "b", "value": "2"}),
        )
        .unwrap_err();
    assert_eq!(
        e.code,
        ErrorCode::NotFound,
        "no provider through the mapping: {e}"
    );
    // Replacement registration needs ordinary authority.
    let stranger = h.register_key_principal(&root, ns);
    let e = h
        .client(&stranger, ns)
        .cmd(Command::RegisterExtension {
            entrypoint: Extensions::entrypoint("openaevc-ext-reference-kv"),
            artifact_digest: ext.digest("openaevc-ext-reference-kv"),
            approved_host_capabilities: vec![],
            legacy_external_apply: false,
            approve_unconfined: true,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden, "{e}");
    // An authenticated registration provides the kinds again, under its own identity.
    h.register_extension(&root, ns, &ext, "openaevc-ext-reference-kv");
    let g = h.pack(&root, ns, open).generation;
    let e = c
        .cmd(Command::SealChangePack {
            pack: open,
            expected_generation: g,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict, "{e}");
    assert!(
        e.message.contains("retired from the reserved prefix"),
        "{e}"
    );
    // New work under the replacement seals; the retired record stays inactive and listed.
    let fresh = h.create_pack(&root, ns);
    h.run(
        &root,
        ns,
        fresh,
        &mut ScriptedHarness {
            effects: vec![kv_set("c", "3")],
        },
    );
    h.seal(&root, ns, fresh);
    let list = c.query(Query::ListExtensions {}).unwrap();
    let legacy = list
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == LEGACY)
        .unwrap();
    assert_eq!(
        (&legacy["active"], &legacy["replaced_by"]),
        (&json!(false), &json!(REPLACEMENT))
    );
}
