//! Gate M5 scenarios (plan §16.2): MA-17, MA-25, MA-29, MA-37. Each asserts both the refusal
//! and that nothing authoritative was written by the refused attempt.

use openaevc::protocol::*;
use openaevc_testkit::*;
use serde_json::{json, Value};

fn setup(deadline_ms: u64) -> (Extensions, Harness, Identity, NamespaceId) {
    let ext = Extensions::install();
    let dir = ext.dir.path().to_path_buf();
    let h = Harness::with_config(move |c| {
        c.extension_dirs = vec![dir];
        c.extension_deadline_ms = deadline_ms;
    });
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    (ext, h, root, ns)
}

fn kinds_after(h: &Harness, who: &Identity, ns: NamespaceId, before: usize) -> Vec<String> {
    h.events(who, ns)[before..]
        .iter()
        .filter_map(|e| e["kind"].as_str().map(str::to_owned))
        .collect()
}

fn sealed(h: &Harness, root: &Identity, ns: NamespaceId) -> PackId {
    let pack = h.create_pack(root, ns);
    h.seal(root, ns, pack);
    pack
}

/// MA-17: an undeclared verifier kind, or a declared kind used as the wrong operation, is
/// refused by the host before any extension is started; nothing is recorded.
#[test]
fn ma_17_undeclared_or_wrong_kind_operations_never_dispatch() {
    let (_ext, h, root, ns) = setup(10_000);
    let pack = sealed(&h, &root, ns);
    let before = h.events(&root, ns).len();
    for (verifier, evaluator) in [
        ("org.nobody.check", None),
        ("kv.size", None),
        ("kv.expect", Some("kv.expect")),
    ] {
        let e = match evaluator {
            None => h.verify(&root, ns, pack, verifier, json!({})).unwrap_err(),
            Some(k) => h.evaluate(&root, ns, pack, k, json!({})).unwrap_err(),
        };
        assert!(
            matches!(
                e.code,
                ErrorCode::NotFound | ErrorCode::ExtensionIncompatible
            ),
            "{verifier}: {e}"
        );
    }
    assert_eq!(kinds_after(&h, &root, ns, before), Vec::<String>::new());
}

/// MA-25: a result for the wrong invocation, or one arriving after the deadline, never becomes
/// a verification; a cancelled execution's late submission is refused.
#[test]
fn ma_25_out_of_order_and_late_results_are_discarded() {
    let (ext, h, root, ns) = setup(2_000);
    for m in ["wrong-id", "slow"] {
        h.register_extension(&root, ns, &ext, &format!("conformance-fixture-{m}"));
    }
    let pack = sealed(&h, &root, ns);
    let before = h.events(&root, ns).len();
    let e = h
        .verify(&root, ns, pack, "fixture.wrong-id.check", json!({}))
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{e}");
    assert!(e.message.contains("protocol"), "{e}");
    let e = h
        .verify(&root, ns, pack, "fixture.slow.check", json!({}))
        .unwrap_err();
    assert!(e.message.contains("deadline"), "{e}");
    let recorded = kinds_after(&h, &root, ns, before);
    assert!(
        recorded
            .iter()
            .all(|k| k.starts_with("extension.invocation_")),
        "only the external-invocation journal: {recorded:?}"
    );
    // A cancelled execution cannot add an effect with its old lease.
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    h.client(&root, ns)
        .cmd(Command::CancelExecution {
            execution: exe,
            reason: None,
        })
        .unwrap();
    let e = h
        .client(&root, ns)
        .cmd(Command::SubmitEffectProposal {
            execution: exe,
            lease: lease.id,
            effect: kv_set("late", "1"),
            idempotency_key: None,
        })
        .unwrap_err();
    assert_ne!(e.code, ErrorCode::Internal, "{e}");
    assert!(h.pack(&root, ns, pack).candidate_effects.is_empty());
}

/// MA-29: the registration and pinned artifact are re-checked at every invocation, so an
/// artifact swapped or an extension unregistered while an execution is open is never silently
/// substituted.
#[test]
fn ma_29_changed_or_unregistered_extensions_are_not_substituted() {
    let (ext, h, root, ns) = setup(10_000);
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    let submit = |key: &str| {
        h.client(&root, ns).cmd(Command::SubmitEffectProposal {
            execution: exe,
            lease: lease.id,
            effect: kv_set(key, "1"),
            idempotency_key: None,
        })
    };
    submit("a").expect("the pinned artifact runs");
    // Swap the installed kv executable for another binary (break the hard link first).
    let kv = ext.path("openaevc-ext-reference-kv");
    let other = std::fs::read(ext.path("openaevc-ext-reference-null")).unwrap();
    std::fs::remove_file(&kv).unwrap();
    std::fs::write(&kv, other).unwrap();
    let e = submit("b").unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionIncompatible, "{e}");
    assert_eq!(h.pack(&root, ns, pack).candidate_effects.len(), 1);
    // Unregistered while the execution is open: refused, not run by anything else.
    h.client(&root, ns)
        .cmd(Command::UnregisterExtension {
            extension: KV.into(),
        })
        .unwrap();
    let e = submit("c").unwrap_err();
    assert!(
        matches!(
            e.code,
            ErrorCode::ExtensionIncompatible | ErrorCode::NotFound | ErrorCode::Conflict
        ),
        "{e}"
    );
    assert_eq!(h.pack(&root, ns, pack).candidate_effects.len(), 1);
}

/// MA-37: an operation the host requires confined, on a host whose runner does not confine, is
/// refused before any spawn, and the refusal is recorded (`extension.runner_refused`).
#[test]
fn ma_37_unavailable_mandatory_confinement_records_a_specific_denial() {
    let ext = Extensions::install();
    let dir = ext.dir.path().to_path_buf();
    let h = Harness::with_config(move |c| {
        c.extension_dirs = vec![dir];
        c.confinement_required = vec!["verify".into()];
    });
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, &ext, "conformance-fixture-marker");
    let pack = sealed(&h, &root, ns);
    let marker = ext.dir.path().join("spawned");
    let before = h.events(&root, ns).len();
    let e = h
        .verify(
            &root,
            ns,
            pack,
            "fixture.marker.check",
            json!({"marker": marker.to_str().unwrap()}),
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::SandboxUnavailable, "{e}");
    assert!(!marker.exists(), "no extension process ran");
    let after: Vec<Value> = h.events(&root, ns)[before..].to_vec();
    assert_eq!(after.len(), 1, "{after:?}");
    assert_eq!(after[0]["kind"], "extension.runner_refused");
    assert_eq!(after[0]["body"]["code"], "SANDBOX_UNAVAILABLE");
    assert_eq!(after[0]["body"]["command"], "RunVerification");
}
