//! Gate M11 multi-agent scenarios added at step 7b (plan §16.2): MA-05 and MA-14, and the
//! assertions that the step-7a candidate review found missing. Each test names the scenario row
//! it covers.

use std::sync::Arc;

use openaevc::protocol::*;
use openaevc::store::{Failpoint, SqliteStore, Store};
use openaevc_testkit::*;
use serde_json::{json, Value};

const PARTIAL: &str = "conformance-fixture-partial";
const CHECK: &str = "fixture.partial.check";

/// Variants of `conformance-fixture-partial` that never put a whole `result` frame on stdout.
const TRUNCATED: &[&str] = &[
    "header",
    "body",
    "body-clean",
    "all-but-one",
    "text",
    "stderr",
];

/// A mandatory policy: every `fixture.partial.check` verification must pass.
fn partial_gate(h: &Harness, root: &Identity, ns: NamespaceId) {
    let doc: PolicyDocument = serde_json::from_value(json!({
        "name": "org.openaevc.testkit.partial-gate",
        "rules": [{"id": "partial-pass", "expr": {"verifier": {"kind": CHECK, "status": "PASS"}}}]
    }))
    .unwrap();
    h.client(root, ns)
        .cmd(Command::RegisterPolicy {
            document: doc,
            mandatory: true,
        })
        .unwrap();
}

fn kinds(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect::<Vec<_>>()
}

/// Verification results recorded for `pack` (a refused qualification records its own DENY
/// decision, which is expected).
fn verifications(h: &Harness, who: &Identity, ns: NamespaceId, pack: PackId) -> Vec<Value> {
    h.client(who, ns)
        .query(Query::ListPackResults {
            pack,
            result: Some(ResultType::Verification),
            generation: None,
            after: None,
            limit: None,
        })
        .unwrap()["results"]
        .as_array()
        .unwrap()
        .clone()
}

/// After a verifier attempt that must not count: no verification result for the pack, the pack
/// is not qualified, and promotion is refused.
fn untrusted(h: &Harness, who: &Identity, ns: NamespaceId, pack: PackId, what: &str) {
    assert_eq!(
        verifications(h, who, ns, pack),
        Vec::<Value>::new(),
        "{what}: no verification result exists"
    );
    let q = h.qualify(who, ns, pack);
    assert_ne!(
        q.result.state.as_deref(),
        Some("QUALIFIED"),
        "{what}: {q:?}"
    );
    assert_eq!(h.pack(who, ns, pack).state, PackState::Sealed, "{what}");
    assert_eq!(
        h.promote(who, ns, pack).unwrap_err().code,
        ErrorCode::NotQualified,
        "{what}"
    );
}

/// MA-05 (in process): a verifier that dies with its PASS answer partly written (a cut length
/// prefix, half a body with a crash or a clean exit, all but one byte, plain text, a whole frame
/// on stderr) fails the command `EXTENSION_FAILED`. Nothing of it becomes a verification,
/// qualification or promotion. The audit trail holds exactly the external invocation's start
/// and its `INDETERMINATE` outcome under the same invocation ID (AEVC-EXT-0014), and an implicit
/// retry is refused `CONFLICT`.
#[test]
fn ma_05_partial_verifier_output_is_never_trusted() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, &ext, PARTIAL);
    partial_gate(&h, &root, ns);
    for variant in TRUNCATED {
        let pack = h.create_pack(&root, ns);
        h.seal(&root, ns, pack);
        let before = h.events(&root, ns).len();
        let e = h
            .verify(&root, ns, pack, CHECK, json!({ "variant": variant }))
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::ExtensionFailed, "{variant}: {e}");
        let after = h.events(&root, ns)[before..].to_vec();
        assert_eq!(
            kinds(&after),
            [
                "extension.invocation_started",
                "extension.invocation_indeterminate"
            ],
            "{variant}: only the invocation audit is recorded"
        );
        assert_eq!(
            after[0]["body"]["invocation"], after[1]["body"]["invocation"],
            "{variant}"
        );
        untrusted(&h, &root, ns, pack, variant);
        assert_eq!(
            h.verify(&root, ns, pack, CHECK, json!({ "variant": "body" }))
                .unwrap_err()
                .code,
            ErrorCode::Conflict,
            "{variant}: no implicit re-run of an indeterminate invocation"
        );
    }
    let p = h.create_pack(&root, ns);
    assert_eq!(
        h.pack(&root, ns, p).state,
        PackState::Open,
        "runtime healthy"
    );
}

/// MA-05, the boundary: a whole `result` frame is the extension's answer (AEVC-EXT-0006 frames,
/// AEVC-EXT-0014). A crash after a complete frame has been read is recorded as that answer;
/// the host never waits for or interprets the exit status. This pins the documented behaviour so
/// a change to it is deliberate.
/// A whole PASS frame followed by an exchange that does not complete (AEVC-EXT-0020): an
/// abnormal exit, a signal, trailing bytes, an extra frame, or no exit before the deadline.
const COMPLETE_THEN: &[&str] = &[
    "complete-then-crash",
    "complete-then-abort",
    "complete-then-garbage",
    "complete-then-extra",
    "complete-then-hang",
];

fn rerun(
    h: &Harness,
    who: &Identity,
    ns: NamespaceId,
    pack: PackId,
    variant: &str,
    of: String,
) -> Result<CommandReceipt, ProtocolError> {
    let g = h.pack(who, ns, pack).generation;
    h.client(who, ns).cmd(Command::RunVerification {
        pack,
        generation: g,
        verifier: CHECK.into(),
        config: Some(json!({ "variant": variant })),
        evidence: vec![],
        rerun_of: Some(of),
    })
}

#[test]
fn ma_05_a_whole_result_frame_never_passes_unless_the_exchange_completes() {
    let ext = Extensions::install();
    let dir = ext.dir.path().to_path_buf();
    // A short deadline bounds `complete-then-hang`, which ignores `shutdown`.
    let h = Harness::with_config(move |c| {
        c.extension_dirs = vec![dir.clone()];
        c.extension_deadline_ms = 3_000;
    });
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, &ext, PARTIAL);
    partial_gate(&h, &root, ns);
    for variant in COMPLETE_THEN {
        let pack = h.create_pack(&root, ns);
        h.seal(&root, ns, pack);
        let before = h.events(&root, ns).len();
        let e = h
            .verify(&root, ns, pack, CHECK, json!({ "variant": variant }))
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::ExtensionFailed, "{variant}: {e}");
        assert_eq!(
            e.extension_error.as_ref().map(|x| x.code.as_str()),
            Some("incomplete"),
            "{variant}: {e}"
        );
        let after = h.events(&root, ns)[before..].to_vec();
        assert_eq!(
            kinds(&after),
            [
                "extension.invocation_started",
                "extension.invocation_indeterminate"
            ],
            "{variant}: the PASS frame is discarded; only the invocation audit is recorded"
        );
        untrusted(&h, &root, ns, pack, variant);
        // D4 is unchanged: no implicit re-run, and an explicit one must itself complete.
        assert_eq!(
            h.verify(
                &root,
                ns,
                pack,
                CHECK,
                json!({ "variant": "complete-then-exit" })
            )
            .unwrap_err()
            .code,
            ErrorCode::Conflict,
            "{variant}"
        );
        let id = after[1]["body"]["invocation"].as_str().unwrap().to_owned();
        let r = rerun(&h, &root, ns, pack, "complete-then-exit", id)
            .unwrap_or_else(|e| panic!("{variant}: explicit re-run that completes: {e}"));
        assert_eq!(r.result.state.as_deref(), Some("PASS"), "{variant}");
        assert_eq!(
            h.qualify(&root, ns, pack).result.state.as_deref(),
            Some("QUALIFIED"),
            "{variant}"
        );
    }
}

/// Reopens a data root inside this test process.
fn reopen(root: &std::path::Path, ext: &Extensions) -> (Harness, Arc<SqliteStore>) {
    let store = Arc::new(
        SqliteStore::open(root, openaevc::store::SqliteOptions::create()).expect("reopen"),
    );
    let dirs = vec![ext.dir.path().to_path_buf()];
    let h = Harness::build(
        store.clone(),
        openaevc::core::FixedClock::new(EPOCH_2025),
        move |c| c.extension_dirs = dirs,
    );
    (h, store)
}

struct Root<'e> {
    dir: tempfile::TempDir,
    ext: &'e Extensions,
    h: Option<(Harness, Arc<SqliteStore>)>,
}

impl Root<'_> {
    fn h(&self) -> &Harness {
        &self.h.as_ref().unwrap().0
    }
    fn store(&self) -> &SqliteStore {
        &self.h.as_ref().unwrap().1
    }
    /// Simulated crash: drop the runtime and store, reopen the data root, verify state.
    fn restart(&mut self) {
        self.h = None;
        self.h = Some(reopen(self.dir.path(), self.ext));
        for n in self.store().namespaces().unwrap() {
            assert!(openaevc::store::verify_state(self.store(), &n)
                .unwrap()
                .is_empty());
        }
    }
}

/// MA-05 (crash around result recording): a partial-output verifier on SQLite, with the runtime
/// itself crashed before and after each of the command's two commits (the pre-spawn invocation
/// record and the outcome). After every restart: no result, not qualified, promotion refused,
/// the invocation is `INDETERMINATE` (marked at startup when the runtime died before recording
/// it), and only an explicit `rerun_of` may run the verifier again.
/// Positive boundary: a result that completed the exchange counts only once its outcome commit
/// is durable; a crash just before that commit leaves the invocation INDETERMINATE and no
/// result, and repeated decisions after the commit are identical.
#[test]
fn ma_05_a_completed_result_counts_only_after_its_commit_survives_restart() {
    let ext = Extensions::install();
    let mut r = Root {
        dir: tempfile::tempdir().unwrap(),
        ext: &ext,
        h: None,
    };
    r.restart();
    let root = Identity::generate();
    let ns = r.h().create_namespace(&root);
    r.h().register_extension(&root, ns, &ext, PARTIAL);
    partial_gate(r.h(), &root, ns);
    let ok = json!({ "variant": "complete-then-exit" });

    // Crash before the outcome commit (hit 1): no result after restart.
    let pack = r.h().create_pack(&root, ns);
    r.h().seal(&root, ns, pack);
    r.store()
        .set_failpoint_after(Some(Failpoint::BeforeSqliteCommit), 1);
    assert!(r.h().verify(&root, ns, pack, CHECK, ok.clone()).is_err());
    r.store().set_failpoint(None);
    r.restart();
    assert!(verifications(r.h(), &root, ns, pack).is_empty());
    untrusted(r.h(), &root, ns, pack, "before the outcome commit");
    let ev = r.h().events(&root, ns);
    assert!(ev
        .iter()
        .any(|e| e["kind"] == "extension.invocation_indeterminate"));

    // Crash right after the outcome commit: the PASS is durable and decides.
    let pack = r.h().create_pack(&root, ns);
    r.h().seal(&root, ns, pack);
    r.store()
        .set_failpoint_after(Some(Failpoint::AfterSqliteCommit), 1);
    assert!(r.h().verify(&root, ns, pack, CHECK, ok.clone()).is_err());
    r.store().set_failpoint(None);
    r.restart();
    let v = verifications(r.h(), &root, ns, pack);
    assert_eq!(v.len(), 1, "{v:?}");
    let q = r.h().qualify(&root, ns, pack);
    assert_eq!(q.result.state.as_deref(), Some("QUALIFIED"));
    r.restart();
    assert_eq!(r.h().pack(&root, ns, pack).state, PackState::Qualified);
    assert_eq!(
        verifications(r.h(), &root, ns, pack),
        v,
        "unchanged after restart"
    );
}

#[test]
fn ma_05_runtime_crashes_around_a_partial_verifier_never_record_a_result() {
    let ext = Extensions::install();
    let mut r = Root {
        dir: tempfile::tempdir().unwrap(),
        ext: &ext,
        h: None,
    };
    r.restart();
    let root = Identity::generate();
    let ns = r.h().create_namespace(&root);
    r.h().register_extension(&root, ns, &ext, PARTIAL);
    partial_gate(r.h(), &root, ns);
    // (failpoint, hits to let pass): 0 = the invocation record, 1 = the outcome commit.
    for (fp, skip) in [
        (Failpoint::BeforeSqliteCommit, 0),
        (Failpoint::AfterSqliteCommit, 0),
        (Failpoint::BeforeSqliteCommit, 1),
        (Failpoint::AfterSqliteCommit, 1),
    ] {
        let what = format!("{fp:?}#{skip}");
        let pack = r.h().create_pack(&root, ns);
        r.h().seal(&root, ns, pack);
        r.store().set_failpoint_after(Some(fp), skip);
        assert!(
            r.h()
                .verify(&root, ns, pack, CHECK, json!({"variant": "body"}))
                .is_err(),
            "{what}"
        );
        r.store().set_failpoint(None);
        r.restart();
        let events = r.h().events(&root, ns);
        let mine = |k: &str| {
            events
                .iter()
                .filter(|e| e["kind"] == k && e["subjects"].to_string().contains(&pack.to_string()))
                .count()
        };
        assert_eq!(mine("verification.completed"), 0, "{what}");
        untrusted(r.h(), &root, ns, pack, &what);
        let started = mine("extension.invocation_started");
        let indeterminate = mine("extension.invocation_indeterminate");
        if (fp, skip) == (Failpoint::BeforeSqliteCommit, 0) {
            assert_eq!((started, indeterminate), (0, 0), "{what}: nothing spawned");
            continue;
        }
        assert_eq!((started, indeterminate), (1, 1), "{what}: {events:?}");
        let id = events
            .iter()
            .rev()
            .find(|e| e["kind"] == "extension.invocation_indeterminate")
            .and_then(|e| e["body"]["invocation"].as_str())
            .unwrap()
            .to_owned();
        assert_eq!(
            r.h()
                .verify(&root, ns, pack, CHECK, json!({"variant": "body"}))
                .unwrap_err()
                .code,
            ErrorCode::Conflict,
            "{what}"
        );
        let g = r.h().pack(&root, ns, pack).generation;
        let e = r
            .h()
            .client(&root, ns)
            .cmd(Command::RunVerification {
                pack,
                generation: g,
                verifier: CHECK.into(),
                config: Some(json!({"variant": "all-but-one"})),
                evidence: vec![],
                rerun_of: Some(id),
            })
            .unwrap_err();
        assert_eq!(
            e.code,
            ErrorCode::ExtensionFailed,
            "{what}: explicit re-run"
        );
        untrusted(r.h(), &root, ns, pack, &what);
    }
}

/// Journal events other than authorization-denial audit records (AEVC-AUTH-0007), which a
/// refused request is required to write.
fn mutations(h: &Harness, who: &Identity, ns: NamespaceId) -> Vec<Value> {
    h.events(who, ns)
        .into_iter()
        .filter(|e| e["kind"] != "authorization.denied")
        .collect()
}

/// MA-08: the same idempotency key with a different request, actor or payload is an explicit
/// conflict and mutates nothing, for each key the protocol defines: the request ID
/// (AEVC-AUTH-0006), the execution admission key (AEVC-EXE-0003: the fingerprint includes the
/// actor) and the effect key (AEVC-EXE-0010: scoped to its execution, looked up only for the
/// execution's actor or provider, so another actor learns nothing from it).
#[test]
fn ma_08_reused_keys_conflict_without_mutation_across_payloads_and_actors() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let b = h.register_key_principal(&root, ns);
    h.grant(
        &root,
        ns,
        &b,
        &[
            "changepack.*",
            "execution.start",
            "kv.write",
            "namespace.read",
            "object.read",
        ],
    );
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);

    // Request ID: another envelope under the same ID is refused and nothing is written.
    let c = h.client(&root, ns);
    let env = c.command_envelope(Command::AddWorkUnit {
        pack,
        expected_generation: h.pack(&root, ns, pack).generation,
        kind: "org.example.task".into(),
        spec: None,
        depends_on: vec![],
    });
    let first = h.rt.execute(env.clone()).unwrap();
    let before = mutations(&h, &root, ns);
    let mut other = env.clone();
    other.body = Command::AbandonChangePack {
        pack,
        expected_generation: h.pack(&root, ns, pack).generation,
    };
    let e = h.rt.execute(c.resign(other)).unwrap_err();
    assert_eq!(e.code, ErrorCode::ReplayDetected, "{e}");
    assert_eq!(mutations(&h, &root, ns), before);
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Open);
    // Another actor reusing the ID gets its own request, never the first actor's receipt.
    let mut theirs = h
        .client(&b, ns)
        .command_envelope(Command::CreateChangePack {
            spec: PackSpec::default(),
        });
    theirs.request_id = env.request_id;
    let theirs = h.client(&b, ns).resign(theirs);
    if let Ok(r) = h.rt.execute(theirs) {
        assert_ne!(r.receipt, first.receipt, "a receipt crossed actors");
    }

    // Execution admission key: same key with another actor, or another fingerprint, conflicts.
    let g = h.pack(&root, ns, pack).generation;
    let req = h.execution_request(pack, g, wu);
    let started = c
        .cmd(Command::StartExecution {
            request: req.clone(),
        })
        .unwrap();
    let exe: ExecutionId = receipt_id(&started);
    let lease = started.result.lease.unwrap();
    let executions = |h: &Harness| {
        h.client(&root, ns)
            .query(Query::ListExecutions {
                pack: Some(pack),
                state: None,
                work_unit: None,
                after: None,
                limit: None,
            })
            .unwrap()
    };
    let (before, listed) = (mutations(&h, &root, ns), executions(&h));
    let e = h
        .client(&b, ns)
        .cmd(Command::StartExecution {
            request: req.clone(),
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict, "another actor, same key: {e}");
    let mut changed = req.clone();
    changed.timeout_ms += 1;
    let e = c
        .cmd(Command::StartExecution { request: changed })
        .unwrap_err();
    assert_eq!(
        e.code,
        ErrorCode::Conflict,
        "another fingerprint, same key: {e}"
    );
    assert_eq!(mutations(&h, &root, ns), before);
    assert_eq!(executions(&h), listed);

    // Effect key: another payload conflicts; another actor is refused before the lookup.
    let submit = |who: &Identity, value: &str| {
        h.client(who, ns).cmd(Command::SubmitEffectProposal {
            execution: exe,
            lease: lease.id,
            effect: kv_set("k", value),
            idempotency_key: Some("key-1".into()),
        })
    };
    let applied = submit(&root, "1").unwrap();
    let before = mutations(&h, &root, ns);
    let e = submit(&root, "2").unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict, "{e}");
    let e = submit(&b, "1").unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden, "another actor: {e}");
    assert!(
        !e.message
            .contains(&applied.result.id.clone().unwrap_or_default()),
        "{e}"
    );
    assert_eq!(mutations(&h, &root, ns), before);
    let p = h.pack(&root, ns, pack);
    assert_eq!(p.candidate_effects.len(), 1);
    assert_eq!(p.candidate_effects[0].payload, json!({"value": "1"}));
}

/// MA-12: authority revoked after a worker prepared an acceptance (sealed and qualified the
/// pack) is rechecked at the promotion commit: the promotion is refused and nothing is promoted;
/// a promotion committed before a revocation stands. Then, racing revocation against promotion
/// on threads, every promotion that commits is ordered before the revocation in the journal (its
/// receipt's `first_seq`) and every other promotion is refused: no acceptance ever commits on
/// revoked authority. (The race's split is printed, not asserted; both orders are asserted
/// sequentially above.)
#[test]
fn ma_12_revocation_before_the_acceptance_commit_denies_it() {
    let ext = Extensions::install();
    let h = Arc::new(Harness::with_extensions(&ext));
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let worker = Arc::new(h.register_key_principal(&root, ns));
    let prepared = |h: &Harness| {
        let grant = h.grant(
            &root,
            ns,
            &worker,
            &[
                "changepack.*",
                "verification.run",
                "namespace.read",
                "object.read",
            ],
        );
        let pack = h.create_pack(&worker, ns);
        h.seal(&worker, ns, pack);
        assert_eq!(
            h.qualify(&worker, ns, pack).result.state.as_deref(),
            Some("QUALIFIED")
        );
        (grant, pack)
    };
    let revoke = |h: &Harness, grant| {
        h.client(&root, ns).cmd(Command::RevokeCapabilityGrant {
            grant,
            reason: Some("MA-12".into()),
        })
    };
    let (grant, pack) = prepared(&h);
    revoke(&h, grant).unwrap();
    let g = h.pack(&root, ns, pack).generation;
    let e = h
        .client(&worker, ns)
        .cmd(Command::PromoteChangePack {
            pack,
            generation: g,
        })
        .unwrap_err();
    assert!(
        matches!(e.code, ErrorCode::Forbidden | ErrorCode::CapabilityRevoked),
        "{e}"
    );
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Qualified);
    assert!(!h
        .events(&root, ns)
        .iter()
        .any(|e| e["kind"] == "changepack.promoted"));

    // The other order, sequentially: a promotion committed before the revocation stands.
    let (grant, pack) = prepared(&h);
    let p = h.promote(&worker, ns, pack).unwrap();
    revoke(&h, grant).unwrap();
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Promoted);
    assert!(h
        .client(&root, ns)
        .query(Query::GetObject { digest: p })
        .is_ok());

    // Racing: the safety property holds whichever commits first.
    let (mut committed, mut refused) = (0, 0);
    for i in 0..12u64 {
        let (grant, pack) = prepared(&h);
        let g = h.pack(&root, ns, pack).generation;
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let promoter = {
            let (h, worker, barrier) = (h.clone(), worker.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                // Stepped delays so both orders occur.
                std::thread::sleep(std::time::Duration::from_micros(i * 400));
                h.client(&worker, ns).cmd(Command::PromoteChangePack {
                    pack,
                    generation: g,
                })
            })
        };
        barrier.wait();
        let revoked = revoke(&h, grant).unwrap();
        match promoter.join().unwrap() {
            Ok(p) => {
                assert!(
                    p.first_seq < revoked.first_seq,
                    "promotion at {} committed after the revocation at {}",
                    p.first_seq,
                    revoked.first_seq
                );
                assert_eq!(h.pack(&root, ns, pack).state, PackState::Promoted);
                committed += 1;
            }
            Err(e) => {
                assert!(
                    matches!(e.code, ErrorCode::Forbidden | ErrorCode::CapabilityRevoked),
                    "{e}"
                );
                assert_eq!(h.pack(&root, ns, pack).state, PackState::Qualified);
                refused += 1;
            }
        }
    }
    println!("MA-12 race: {committed} promoted before revocation, {refused} refused after");
}

/// MA-16: an evidence object stored in the content-addressed store is corrupted on disk (same
/// length, one byte flipped). Reading it fails `STORAGE_INTEGRITY_ERROR` (re-hash on read), and
/// the pack whose policy depends on that evidence cannot become ready: qualification and
/// promotion fail, nothing is recorded as qualified. Truncating it instead makes the runtime
/// refuse to start (fail closed at the startup presence check) until it is restored.
#[test]
fn ma_16_a_corrupted_evidence_blob_blocks_dependent_readiness() {
    let dir = tempfile::tempdir().unwrap();
    let (h, store) = Harness::sqlite_with_store(dir.path(), None);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let doc: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.needs-approval",
        "rules": [{"id": "approval", "expr": {"evidence": {"kind": "org.example.approval"}}}]
    }))
    .unwrap();
    let policy = h
        .client(&root, ns)
        .cmd(Command::RegisterPolicy {
            document: doc,
            mandatory: false,
        })
        .unwrap()
        .result
        .digest
        .unwrap();
    let pack: PackId = receipt_id(
        &h.client(&root, ns)
            .cmd(Command::CreateChangePack {
                spec: PackSpec {
                    required_policies: vec![policy],
                    ..Default::default()
                },
            })
            .unwrap(),
    );
    h.seal(&root, ns, pack);
    let sealed = h.pack(&root, ns, pack).sealed.unwrap();
    // 64 KiB: well above the 16 KiB inline threshold, so the object lives in the CAS.
    h.client(&root, ns)
        .cmd(Command::RegisterEvidence {
            pack,
            generation: sealed.generation,
            candidate: sealed.candidate,
            kind: "org.example.approval".into(),
            payload: Blob {
                media_type: "application/octet-stream".into(),
                data: (0..65_536u32).map(|i| (i % 251) as u8).collect(),
            },
            schema: None,
            sources: vec![],
            extension: None,
            payload_ref: None,
        })
        .unwrap();
    // The largest CAS file is the evidence content (its name is its hex digest).
    let file = walk(&dir.path().join("objects/sha256"))
        .into_iter()
        .max_by_key(|f| std::fs::metadata(f).unwrap().len())
        .expect("evidence content is in the CAS");
    let hex = file.file_name().unwrap().to_str().unwrap().to_owned();
    let evidence: Digest = format!("sha256:{hex}").parse().unwrap();
    let mut bytes = std::fs::read(&file).unwrap();
    assert!(bytes.len() > 65_536);
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    std::fs::write(&file, &bytes).unwrap();

    let e = h
        .client(&root, ns)
        .query(Query::GetObject { digest: evidence })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{e}");
    let g = h.pack(&root, ns, pack).generation;
    match h.client(&root, ns).cmd(Command::RefreshQualification {
        pack,
        generation: g,
    }) {
        Err(e) => assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{e}"),
        Ok(q) => assert_ne!(q.result.state.as_deref(), Some("QUALIFIED"), "{q:?}"),
    }
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Sealed);
    let e = h
        .client(&root, ns)
        .cmd(Command::PromoteChangePack {
            pack,
            generation: g,
        })
        .unwrap_err();
    assert!(
        matches!(
            e.code,
            ErrorCode::NotQualified | ErrorCode::StorageIntegrityError
        ),
        "{e}"
    );
    assert!(store
        .verify_integrity()
        .unwrap()
        .problems
        .iter()
        .any(|p| format!("{p:?}").contains(&hex)));

    // Truncated: the runtime refuses to start rather than serve a pack missing its evidence.
    bytes.truncate(mid);
    std::fs::write(&file, &bytes).unwrap();
    drop(h);
    drop(store);
    let e = SqliteStore::open(dir.path(), openaevc::store::SqliteOptions::default()).unwrap_err();
    assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{e}");
}

/// MA-16, well-formed substitution (§16.4 `mutant.altered_evidence_bytes`): the stored evidence
/// payload is replaced by other bytes that still decode as a valid object (one base64url character
/// of its data changed). Only the digest comparison on read can tell, so reading it, qualifying
/// and promoting must fail closed exactly as for a malformed corruption.
#[test]
fn ma_16_a_well_formed_substitution_is_refused_by_its_digest() {
    let dir = tempfile::tempdir().unwrap();
    let (h, _store) = Harness::sqlite_with_store(dir.path(), None);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let doc: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.needs-approval",
        "rules": [{"id": "approval", "expr": {"evidence": {"kind": "org.example.approval"}}}]
    }))
    .unwrap();
    let policy = h
        .client(&root, ns)
        .cmd(Command::RegisterPolicy {
            document: doc,
            mandatory: false,
        })
        .unwrap()
        .result
        .digest
        .unwrap();
    let pack: PackId = receipt_id(
        &h.client(&root, ns)
            .cmd(Command::CreateChangePack {
                spec: PackSpec {
                    required_policies: vec![policy],
                    ..Default::default()
                },
            })
            .unwrap(),
    );
    h.seal(&root, ns, pack);
    let sealed = h.pack(&root, ns, pack).sealed.unwrap();
    h.client(&root, ns)
        .cmd(Command::RegisterEvidence {
            pack,
            generation: sealed.generation,
            candidate: sealed.candidate,
            kind: "org.example.approval".into(),
            payload: Blob {
                media_type: "application/octet-stream".into(),
                data: (0..65_536u32).map(|i| (i % 251) as u8).collect(),
            },
            schema: None,
            sources: vec![],
            extension: None,
            payload_ref: None,
        })
        .unwrap();
    let file = walk(&dir.path().join("objects/sha256"))
        .into_iter()
        .max_by_key(|f| std::fs::metadata(f).unwrap().len())
        .expect("evidence content is in the CAS");
    let hex = file.file_name().unwrap().to_str().unwrap().to_owned();
    let blob: Digest = format!("sha256:{hex}").parse().unwrap();
    let mut bytes = std::fs::read(&file).unwrap();
    // A character in the middle of the base64url data: swapping it for another alphanumeric
    // keeps the object canonical and decodable.
    let mid = (bytes.len() / 2..bytes.len())
        .find(|&i| bytes[i].is_ascii_alphanumeric())
        .unwrap();
    bytes[mid] = if bytes[mid] == b'A' { b'B' } else { b'A' };
    assert!(
        openaevc::core::ImmutableObject::from_bytes(&bytes, None).is_ok(),
        "the substitute must be a well-formed object"
    );
    std::fs::write(&file, &bytes).unwrap();
    let e = h
        .client(&root, ns)
        .query(Query::GetObject { digest: blob })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{e}");
    let g = h.pack(&root, ns, pack).generation;
    match h.client(&root, ns).cmd(Command::RefreshQualification {
        pack,
        generation: g,
    }) {
        Err(e) => assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{e}"),
        Ok(q) => assert_ne!(q.result.state.as_deref(), Some("QUALIFIED"), "{q:?}"),
    }
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Sealed);
}

/// MA-04 / AEVC-VRF-0007 (§16.4 "falsely accept stale Baselines"): the named Baseline a pack was
/// qualified against must still exist and verify when it is promoted. Corrupting that Baseline
/// object between qualification and promotion fails the promotion closed, and nothing is promoted.
#[test]
fn ma_04_a_named_baseline_that_no_longer_verifies_blocks_promotion() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (h, _store) = Harness::sqlite_with_store(dir.path(), Some(&ext));
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let (_, member) = h.promote_new(&root, ns, vec![kv_set("x", "1")]);
    // Large metadata keeps the Baseline object in the CAS, where it can be corrupted on disk.
    let x: Digest = h
        .client(&root, ns)
        .cmd(Command::CreateBaseline {
            members: vec![member],
            edges: vec![],
            policies: vec![],
            metadata: [("org.example.pad".to_owned(), json!("b".repeat(20_000)))].into(),
        })
        .unwrap()
        .result
        .digest
        .unwrap();
    let gate: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.context-gate",
        "rules": [{"id": "pass", "expr": {"verifier": {"kind": "kv.expect", "status": "PASS"}}}]
    }))
    .unwrap();
    h.client(&root, ns)
        .cmd(Command::RegisterPolicy {
            document: gate,
            mandatory: true,
        })
        .unwrap();
    let pack: PackId = receipt_id(
        &h.client(&root, ns)
            .cmd(Command::CreateChangePack {
                spec: PackSpec {
                    baseline_context: Some(BaselineContext::Baseline(x)),
                    ..Default::default()
                },
            })
            .unwrap(),
    );
    h.run(
        &root,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("p", "1")],
        },
    );
    h.seal(&root, ns, pack);
    h.verify(
        &root,
        ns,
        pack,
        "kv.expect",
        json!({"key": "p", "value": "1"}),
    )
    .unwrap();
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    let hex = x.to_string().trim_start_matches("sha256:").to_owned();
    let file = dir.path().join("objects/sha256").join(&hex[..2]).join(&hex);
    let mut bytes = std::fs::read(&file).expect("the Baseline object is in the CAS");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    std::fs::write(&file, &bytes).unwrap();
    let g = h.pack(&root, ns, pack).generation;
    let e = h
        .client(&root, ns)
        .cmd(Command::PromoteChangePack {
            pack,
            generation: g,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{e}");
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Qualified);
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

fn approval(
    h: &Harness,
    who: &Identity,
    ns: NamespaceId,
    pack: PackId,
    g: u64,
    c: Digest,
) -> Result<CommandReceipt, ProtocolError> {
    h.client(who, ns).cmd(Command::RegisterEvidence {
        pack,
        generation: g,
        candidate: c,
        kind: "org.example.approval".into(),
        payload: Blob {
            media_type: "text/plain".into(),
            data: b"approved".to_vec(),
        },
        schema: None,
        sources: vec![],
        extension: None,
        payload_ref: None,
    })
}

/// MA-11: evidence and results of generation 1 are never accepted for generation 2. v0.2 has no
/// evidence-reuse policy, so there is no permitted exception. G1 evidence stops counting toward
/// a G2 policy, cannot be registered against G2, cannot be a G2 verification input, and a G1
/// verification does not qualify G2; the identical approval re-registered for G2 is a new object
/// bound to G2 and qualifies. G1's evidence remains inspectable.
#[test]
fn ma_11_generation_one_evidence_is_never_accepted_for_generation_two() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let doc: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.approved",
        "rules": [{"id": "approval", "expr": {"evidence": {"kind": "org.example.approval"}}}]
    }))
    .unwrap();
    let policy = h
        .client(&root, ns)
        .cmd(Command::RegisterPolicy {
            document: doc,
            mandatory: false,
        })
        .unwrap()
        .result
        .digest
        .unwrap();
    let pack: PackId = receipt_id(
        &h.client(&root, ns)
            .cmd(Command::CreateChangePack {
                spec: PackSpec {
                    required_policies: vec![policy],
                    ..Default::default()
                },
            })
            .unwrap(),
    );
    h.run(
        &root,
        ns,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("a", "1")],
        },
    );
    let c1 = h.seal(&root, ns, pack);
    let g1 = h.pack(&root, ns, pack).generation;
    let e1 = approval(&h, &root, ns, pack, g1, c1)
        .unwrap()
        .result
        .digest
        .unwrap();
    h.verify(
        &root,
        ns,
        pack,
        "kv.expect",
        json!({"key": "a", "value": "1"}),
    )
    .unwrap();
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );

    h.client(&root, ns)
        .cmd(Command::ReopenChangePack {
            pack,
            expected_generation: g1,
            baseline_context: None,
        })
        .unwrap();
    let c2 = h.seal(&root, ns, pack);
    let g2 = h.pack(&root, ns, pack).generation;
    assert!(g2 > g1);
    assert_ne!(c1, c2);
    // G1's evidence and verification do not count for G2.
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("SEALED")
    );
    assert_eq!(
        h.promote(&root, ns, pack).unwrap_err().code,
        ErrorCode::NotQualified
    );
    // G1-bound evidence cannot be attached again, nor fed to a G2 verification.
    assert_eq!(
        approval(&h, &root, ns, pack, g1, c1).unwrap_err().code,
        ErrorCode::EvidenceInvalid
    );
    let e = h
        .client(&root, ns)
        .cmd(Command::RunVerification {
            pack,
            generation: g2,
            verifier: "kv.expect".into(),
            config: Some(json!({"key": "a", "value": "1"})),
            evidence: vec![e1],
            rerun_of: None,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::EvidenceInvalid, "{e}");
    // The same approval, registered for G2, is a different object bound to G2.
    let e2 = approval(&h, &root, ns, pack, g2, c2)
        .unwrap()
        .result
        .digest
        .unwrap();
    assert_ne!(e1, e2);
    h.verify(
        &root,
        ns,
        pack,
        "kv.expect",
        json!({"key": "a", "value": "1"}),
    )
    .unwrap();
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    assert!(h
        .client(&root, ns)
        .query(Query::GetObject { digest: e1 })
        .is_ok());
}

/// MA-18: receipts accepted before a relevant policy change, replayed after it. The identical
/// promotion envelope returns its original receipt (the historical record, still inspectable)
/// and writes nothing. A qualification receipt replayed for a pack not yet promoted also returns
/// its stored receipt, but grants nothing: the promotion re-evaluates the current policy and is
/// denied.
#[test]
fn ma_18_replayed_receipts_stay_historical_and_never_authorize_anew() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let c = h.client(&root, ns);
    // P: promoted under the old policy set.
    let p = h.create_pack(&root, ns);
    h.run(
        &root,
        ns,
        p,
        &mut ScriptedHarness {
            effects: vec![kv_set("p", "1")],
        },
    );
    h.seal(&root, ns, p);
    h.qualify(&root, ns, p);
    let promote_p = c.command_envelope(Command::PromoteChangePack {
        pack: p,
        generation: h.pack(&root, ns, p).generation,
    });
    let accepted = h.rt.execute(promote_p.clone()).unwrap();
    // Q: qualified under the old policy set, not promoted.
    let q = h.create_pack(&root, ns);
    h.run(
        &root,
        ns,
        q,
        &mut ScriptedHarness {
            effects: vec![kv_set("q", "1")],
        },
    );
    h.seal(&root, ns, q);
    let qualify_q = c.command_envelope(Command::RefreshQualification {
        pack: q,
        generation: h.pack(&root, ns, q).generation,
    });
    let qualified = h.rt.execute(qualify_q.clone()).unwrap();
    assert_eq!(qualified.result.state.as_deref(), Some("QUALIFIED"));

    // The relevant change: a mandatory gate neither pack satisfies.
    h.kv_gate(&root, ns);
    let before = h.events(&root, ns).len();
    let replayed = h.rt.execute(promote_p).unwrap();
    assert_eq!(replayed, accepted, "the historical receipt, unchanged");
    let again = h.rt.execute(qualify_q).unwrap();
    assert_eq!(again, qualified);
    assert_eq!(h.events(&root, ns).len(), before, "replays write nothing");
    assert_eq!(h.pack(&root, ns, p).state, PackState::Promoted);
    assert!(
        c.query(Query::GetObject {
            digest: accepted.result.digest.unwrap()
        })
        .is_ok(),
        "the accepted record stays inspectable"
    );
    let e = h.promote(&root, ns, q).unwrap_err();
    assert_eq!(e.code, ErrorCode::PolicyDenied, "{e}");
    assert_ne!(h.pack(&root, ns, q).state, PackState::Promoted);
}

fn listed(h: &Harness, who: &Identity, ns: NamespaceId, pack: PackId, t: ResultType) -> Vec<Value> {
    h.client(who, ns)
        .query(Query::ListPackResults {
            pack,
            result: Some(t),
            generation: None,
            after: None,
            limit: None,
        })
        .unwrap()["results"]
        .as_array()
        .unwrap()
        .clone()
}

/// MA-36: a new mandatory policy denies what a formerly passing verifier result allowed. The
/// historical PASS verification and the ALLOW decision stay recorded and inspectable; every new
/// decision (re-qualification, promotion) obeys the effective policy and denies.
#[test]
fn ma_36_a_new_policy_denies_a_formerly_passing_verifier_without_rewriting_history() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    h.kv_gate(&root, ns);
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
    let v = h
        .verify(
            &root,
            ns,
            pack,
            "kv.expect",
            json!({"key": "a", "value": "1"}),
        )
        .unwrap()
        .result
        .digest
        .unwrap();
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    let allow = listed(&h, &root, ns, pack, ResultType::Decision);
    assert_eq!(allow.len(), 1);
    assert_eq!(allow[0]["outcome"], "ALLOW");

    let deny: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.no-kv-expect",
        "rules": [{"id": "deny-expect", "expr": {"not": {"verifier": {"kind": "kv.expect", "status": "PASS"}}}}]
    }))
    .unwrap();
    h.client(&root, ns)
        .cmd(Command::RegisterPolicy {
            document: deny,
            mandatory: true,
        })
        .unwrap();
    assert_eq!(
        h.promote(&root, ns, pack).unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    assert_ne!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    assert_ne!(h.pack(&root, ns, pack).state, PackState::Promoted);
    // History: the PASS result and the ALLOW decision are preserved; a DENY decision is added.
    let r = h
        .client(&root, ns)
        .query(Query::GetVerification { digest: v })
        .unwrap();
    assert_eq!(r["envelope"]["body"]["status"], "PASS", "{r}");
    let decisions = listed(&h, &root, ns, pack, ResultType::Decision);
    assert_eq!(decisions[0], allow[0], "the ALLOW decision is unchanged");
    assert!(
        decisions[1..].iter().any(|d| d["outcome"] == "DENY"),
        "{decisions:?}"
    );
    assert_eq!(
        listed(&h, &root, ns, pack, ResultType::Verification).len(),
        1
    );
}

/// MA-35: agents in distinct Namespaces propose concurrently, using the same resource keys and
/// the same effect idempotency key. Each Namespace ends with exactly its own effects and values;
/// no journal names another Namespace's objects; an agent's authority does not reach another
/// Namespace, and a foreign execution is not found rather than revealed.
#[test]
fn ma_35_concurrent_agents_in_distinct_namespaces_are_isolated() {
    let ext = Extensions::install();
    let h = Arc::new(Harness::with_extensions(&ext));
    let tenants: Vec<(Identity, NamespaceId, Identity)> = (0..3)
        .map(|_| {
            let root = Identity::generate();
            let ns = h.create_namespace(&root);
            h.setup_kv(&root, ns, &ext);
            let agent = h.register_key_principal(&root, ns);
            h.grant(
                &root,
                ns,
                &agent,
                &[
                    "changepack.*",
                    "execution.start",
                    "kv.write",
                    "namespace.read",
                    "object.read",
                ],
            );
            (root, ns, agent)
        })
        .collect();
    let barrier = Arc::new(std::sync::Barrier::new(tenants.len()));
    let handles: Vec<_> = tenants
        .iter()
        .enumerate()
        .map(|(i, (_, ns, agent))| {
            let (h, barrier, ns, agent) = (h.clone(), barrier.clone(), *ns, agent.clone());
            std::thread::spawn(move || {
                let pack = h.create_pack(&agent, ns);
                let wu = h.add_work(&agent, ns, pack);
                let (exe, lease) = h.start(&agent, ns, pack, wu);
                barrier.wait();
                for k in 0..10 {
                    h.client(&agent, ns)
                        .cmd(Command::SubmitEffectProposal {
                            execution: exe,
                            lease: lease.id,
                            effect: kv_set(&format!("shared-{k}"), &format!("tenant-{i}")),
                            idempotency_key: Some(format!("same-key-{k}")),
                        })
                        .unwrap();
                }
                (pack, exe)
            })
        })
        .collect();
    let made: Vec<(PackId, ExecutionId)> = handles.into_iter().map(|t| t.join().unwrap()).collect();
    for (i, ((root, ns, agent), (pack, _))) in tenants.iter().zip(&made).enumerate() {
        let p = h.pack(root, *ns, *pack);
        assert_eq!(p.candidate_effects.len(), 10, "tenant {i}");
        assert!(p
            .candidate_effects
            .iter()
            .all(|e| e.payload == json!({"value": format!("tenant-{i}")})));
        let journal = serde_json::to_string(&h.events(root, *ns)).unwrap();
        for (j, (other_pack, other_exe)) in made.iter().enumerate() {
            if j != i {
                assert!(
                    !journal.contains(&other_pack.to_string()),
                    "tenant {i} journal names {j}'s pack"
                );
                assert!(
                    !journal.contains(&other_exe.to_string()),
                    "tenant {i} journal names {j}'s execution"
                );
            }
        }
        let (_, other_ns, _) = &tenants[(i + 1) % tenants.len()];
        let (other_pack, other_exe) = made[(i + 1) % made.len()];
        // Authority does not cross Namespaces: the agent is not a principal there.
        let e = h
            .client(agent, *other_ns)
            .cmd(Command::CreateChangePack {
                spec: PackSpec::default(),
            })
            .unwrap_err();
        assert!(
            matches!(e.code, ErrorCode::Unauthorized | ErrorCode::Forbidden),
            "{e}"
        );
        // Another tenant's objects are not found from this Namespace.
        let e = h
            .client(agent, *ns)
            .query(Query::GetChangePack {
                pack: other_pack,
                generation: None,
            })
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound, "{e}");
        let e = h
            .client(agent, *ns)
            .cmd(Command::CancelExecution {
                execution: other_exe,
                reason: None,
            })
            .unwrap_err();
        assert!(
            matches!(e.code, ErrorCode::NotFound | ErrorCode::Forbidden),
            "{e}"
        );
    }
}

/// MA-26: Namespace A's root tries to read and use Namespace B's private evidence (its evidence
/// object, payload, verification and the pack's result list) and to attach evidence to B's pack.
/// Every attempt is refused, and each refusal for B's existing objects is indistinguishable from
/// the refusal for an object that does not exist (same code, same message with the identifier
/// swapped), so A learns nothing about B. B's state is unchanged.
#[test]
fn ma_26_another_namespace_cannot_inspect_or_modify_private_evidence() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let (ra, rb) = (Identity::generate(), Identity::generate());
    let (a, b) = (h.create_namespace(&ra), h.create_namespace(&rb));
    h.setup_kv(&rb, b, &ext);
    let pack = h.create_pack(&rb, b);
    h.run(
        &rb,
        b,
        pack,
        &mut ScriptedHarness {
            effects: vec![kv_set("secret", "1")],
        },
    );
    let cand = h.seal(&rb, b, pack);
    let g = h.pack(&rb, b, pack).generation;
    let evidence = approval(&h, &rb, b, pack, g, cand)
        .unwrap()
        .result
        .digest
        .unwrap();
    let verification = h
        .verify(
            &rb,
            b,
            pack,
            "kv.expect",
            json!({"key": "secret", "value": "1"}),
        )
        .unwrap()
        .result
        .digest
        .unwrap();
    let before = h.events(&rb, b);
    let absent: Digest = format!("sha256:{}", "ab".repeat(32)).parse().unwrap();
    // A well-formed pack ID that exists nowhere in this runtime.
    let absent_pack = {
        let other = Harness::new();
        let r = Identity::generate();
        let n = other.create_namespace(&r);
        other.create_pack(&r, n)
    };
    let ca = h.client(&ra, a);
    // Same refusal for B's object as for one that does not exist.
    let same =
        |real: ProtocolError, fake: ProtocolError, real_id: &str, fake_id: &str, what: &str| {
            assert_ne!(real.code, ErrorCode::Internal, "{what}: {real}");
            assert_eq!(real.code, fake.code, "{what}: {real} / {fake}");
            assert_eq!(
                real.message.replace(real_id, "<id>"),
                fake.message.replace(fake_id, "<id>"),
                "{what}"
            );
            assert!(
                real.object_ids.iter().all(|o| o == real_id),
                "{what}: {real:?}"
            );
        };
    for (what, real) in [
        ("evidence", evidence),
        ("verification", verification),
        ("candidate", cand),
    ] {
        let r = ca.query(Query::GetObject { digest: real }).unwrap_err();
        let f = ca.query(Query::GetObject { digest: absent }).unwrap_err();
        same(r, f, &real.to_string(), &absent.to_string(), what);
    }
    let r = ca
        .query(Query::GetVerification {
            digest: verification,
        })
        .unwrap_err();
    let f = ca
        .query(Query::GetVerification { digest: absent })
        .unwrap_err();
    same(
        r,
        f,
        &verification.to_string(),
        &absent.to_string(),
        "GetVerification",
    );
    let list = |p: PackId| {
        ca.query(Query::ListPackResults {
            pack: p,
            result: None,
            generation: None,
            after: None,
            limit: None,
        })
        .unwrap_err()
    };
    same(
        list(pack),
        list(absent_pack),
        &pack.to_string(),
        &absent_pack.to_string(),
        "ListPackResults",
    );
    let r = approval(&h, &ra, a, pack, g, cand).unwrap_err();
    let f = approval(&h, &ra, a, absent_pack, g, cand).unwrap_err();
    same(
        r,
        f,
        &pack.to_string(),
        &absent_pack.to_string(),
        "RegisterEvidence",
    );
    assert_eq!(h.events(&rb, b), before, "B unchanged");
}

/// MA-27: one logical object, encoded differently (a non-shortest integer, an indefinite-length
/// map, trailing bytes, a truncation). Every alternate encoding is refused by the decoder,
/// whether it claims its own digest or the canonical one, and none of them ever becomes an
/// object: the only identity is the canonical bytes' SHA-256, which serves exactly those bytes.
#[test]
fn ma_27_alternate_encodings_never_create_an_alternate_identity() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let env = ObjectEnvelope {
        kind: ObjectKind::Blob,
        protocol_version: openaevc::protocol::PROTOCOL_0_1,
        namespace: ns,
        id: None,
        created_seq: 1,
        creator: root.id(),
        body: json!({"media_type": "text/plain", "data": "aGVsbG8"}),
        signatures: vec![],
    };
    let canonical = openaevc::canonical::to_canonical(&env).unwrap();
    let digest = openaevc::crypto::sha256(&canonical);
    // `created_seq: 1` is the text key followed by 0x01; 0x18 0x01 is the same value, longer.
    let key = b"\x6bcreated_seq\x01";
    let at = canonical
        .windows(key.len())
        .position(|w| w == key)
        .expect("created_seq");
    let mut non_shortest = canonical.clone();
    non_shortest.splice(at + key.len() - 1..at + key.len(), [0x18, 0x01]);
    assert_eq!(canonical[0] & 0xe0, 0xa0, "a definite-length map");
    let mut indefinite = canonical.clone();
    indefinite[0] = 0xbf;
    indefinite.push(0xff);
    let mut trailing = canonical.clone();
    trailing.push(0x00);
    let truncated = canonical[..canonical.len() - 1].to_vec();
    let put = |d: Digest, bytes: Vec<u8>| {
        h.client(&root, ns)
            .cmd(Command::PutImmutableObject { digest: d, bytes })
    };
    let get = |d: Digest| h.client(&root, ns).query(Query::GetObject { digest: d });
    for (what, alt) in [
        ("non-shortest integer", non_shortest),
        ("indefinite-length map", indefinite),
        ("trailing bytes", trailing),
        ("truncated", truncated),
    ] {
        let own = openaevc::crypto::sha256(&alt);
        assert_ne!(own, digest);
        let e = put(own, alt.clone()).unwrap_err();
        assert_eq!(e.code, ErrorCode::CanonicalEncodingError, "{what}: {e}");
        let e = put(digest, alt).unwrap_err();
        assert!(
            matches!(
                e.code,
                ErrorCode::CanonicalEncodingError | ErrorCode::DigestMismatch
            ),
            "{what} under the canonical digest: {e}"
        );
        assert_eq!(get(own).unwrap_err().code, ErrorCode::NotFound, "{what}");
        assert_eq!(get(digest).unwrap_err().code, ErrorCode::NotFound, "{what}");
    }
    put(digest, canonical.clone()).expect("the canonical encoding is accepted");
    let served = get(digest).unwrap();
    let b64 = served["canonical"].as_str().unwrap();
    assert_eq!(openaevc::protocol::b64::decode(b64).unwrap(), canonical);
}

fn upload(bytes: Vec<u8>) -> ObjectUpload {
    ObjectUpload {
        digest: openaevc::crypto::sha256(&bytes),
        bytes,
    }
}

/// MA-32: an import batch (the v0.2 transfer unit, AEVC-XCH-0002/0008) that is malformed or
/// truncated, or that carries a signed object whose signature was altered, is refused as a
/// whole: none of its members, including the valid ones, becomes visible. The complete,
/// untampered batch then imports.
#[test]
fn ma_32_malformed_truncated_or_forged_imports_leave_nothing_behind() {
    const CS: usize = 65_536;
    let src = Harness::new();
    let sr = Identity::generate();
    let sns = src.create_namespace(&sr);
    let r = src
        .client(&sr, sns)
        .cmd(Command::CreateChangePack {
            spec: PackSpec::default(),
        })
        .unwrap();
    let signed = src
        .client(&sr, sns)
        .query(Query::GetObject { digest: r.receipt })
        .unwrap();
    let signed_bytes =
        openaevc::protocol::b64::decode(signed["canonical"].as_str().unwrap()).unwrap();
    // The receipt is runtime-signed: alter one signature byte and re-encode canonically.
    let mut env: Value = signed["envelope"].clone();
    let sig = env["signatures"][0]["signature"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut raw = openaevc::protocol::b64::decode(&sig).unwrap();
    raw[0] ^= 1;
    env["signatures"][0]["signature"] = json!(openaevc::protocol::b64::encode(&raw));
    let forged: ObjectEnvelope = serde_json::from_value(env).unwrap();
    let forged = openaevc::canonical::to_canonical(&forged).unwrap();

    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let data: Vec<u8> = (0..3 * CS + 7).map(|i| (i * 7 % 251) as u8).collect();
    let object = |kind, body: Value| {
        openaevc::canonical::to_canonical(&ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: ns,
            id: None,
            created_seq: 1,
            creator: root.id(),
            body,
            signatures: vec![],
        })
        .unwrap()
    };
    let chunks: Vec<Vec<u8>> = data
        .chunks(CS)
        .map(|d| object(ObjectKind::Blob, json!({"media_type": "application/octet-stream", "data": openaevc::protocol::b64::encode(d)})))
        .collect();
    let manifest = object(
        ObjectKind::BlobManifest,
        json!({
            "total_length": data.len(),
            "chunk_size": CS,
            "chunks": chunks.iter().map(|c| openaevc::crypto::sha256(c)).collect::<Vec<_>>(),
            "content_digest": openaevc::crypto::sha256(&data),
        }),
    );
    let mut complete: Vec<ObjectUpload> = chunks.iter().cloned().map(upload).collect();
    complete.push(upload(manifest.clone()));
    complete.push(upload(signed_bytes.clone()));
    let all: Vec<Digest> = complete.iter().map(|o| o.digest).collect();
    let c = h.client(&root, ns);
    let nothing_visible = |what: &str| {
        let has = c
            .query(Query::HasObject {
                digests: all.clone(),
            })
            .unwrap();
        for d in &all {
            assert_eq!(has[d.to_string()], false, "{what}: {d} became visible");
        }
    };
    let mut truncated_member = complete.clone();
    let last = chunks.len() - 1;
    truncated_member[last] = upload(chunks[last][..chunks[last].len() - 1].to_vec());
    let mut missing_chunk = complete.clone();
    missing_chunk.remove(last);
    let mut forged_member = complete.clone();
    let n = forged_member.len() - 1;
    forged_member[n] = upload(forged);
    for (what, batch) in [
        ("truncated member", truncated_member),
        ("manifest without its last chunk", missing_chunk),
        ("altered signature", forged_member),
    ] {
        let e = c
            .cmd(Command::PutImmutableObjects { objects: batch })
            .unwrap_err();
        assert_ne!(e.code, ErrorCode::Internal, "{what}: {e}");
        println!("{what}: {} {}", e.code.as_str(), e.message);
        nothing_visible(what);
    }
    c.cmd(Command::PutImmutableObjects { objects: complete })
        .expect("the complete batch");
    let has = c
        .query(Query::HasObject {
            digests: all.clone(),
        })
        .unwrap();
    assert!(all.iter().all(|d| has[d.to_string()] == true));
}

/// MA-33: lease expiry is decided by the runtime clock, never by the worker's. A worker whose
/// clock is skewed beyond the replay window is refused outright; once the runtime clock passes
/// the lease's expiry, a late effect is refused even before the maintenance sweep runs, and even
/// in an envelope whose `issued_at` claims an earlier time. The sweep then records the lost
/// lease (`execution.lost`), and nothing from the stale worker was applied.
#[test]
fn ma_33_lease_expiry_follows_the_runtime_clock_and_late_effects_are_denied() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    let c = h.client(&root, ns);
    let submit = |key: &str| Command::SubmitEffectProposal {
        execution: exe,
        lease: lease.id,
        effect: kv_set(key, "1"),
        idempotency_key: None,
    };
    let skewed = |cmd: Command, ms: i128| {
        let mut env = c.command_envelope(cmd);
        env.issued_at = Timestamp::from_unix_nanos(env.issued_at.unix_nanos() + ms * 1_000_000);
        h.rt.execute(c.resign(env))
    };
    c.cmd(submit("in-time")).unwrap();
    for ms in [600_000, -600_000] {
        let e = skewed(submit("skewed"), ms).unwrap_err();
        assert_eq!(e.code, ErrorCode::ReplayDetected, "skew {ms} ms: {e}");
    }
    let effects = |h: &Harness| h.pack(&root, ns, pack).candidate_effects.len();
    assert_eq!(effects(&h), 1);

    h.clock
        .advance_millis(h.rt.config().lease_ms as i64 + 1_000);
    // Expired, no sweep yet.
    let e = c.cmd(submit("late")).unwrap_err();
    assert_eq!(e.code, ErrorCode::ExecutionLost, "{e}");
    // A lagging worker clock (inside the replay window) does not revive the lease.
    let e = skewed(submit("lagging"), -(h.rt.config().lease_ms as i128)).unwrap_err();
    assert_eq!(e.code, ErrorCode::ExecutionLost, "{e}");
    assert_eq!(effects(&h), 1);

    h.rt.tick().unwrap();
    let lost: Vec<Value> = h
        .events(&root, ns)
        .into_iter()
        .filter(|e| e["kind"] == "execution.lost")
        .collect();
    assert_eq!(lost.len(), 1, "the sweep records the lost lease once");
    assert!(lost[0].to_string().contains(&exe.to_string()));
    let e = c
        .cmd(Command::HeartbeatExecution {
            execution: exe,
            lease: lease.id,
            generation: lease.generation,
        })
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ExecutionLost);
    assert_eq!(effects(&h), 1, "nothing of the stale worker after expiry");
}

/// MA-38: an extension's own, admissible statements (facts in its namespace claiming
/// `decision: ALLOW` and `policy_compliant: true`, with status PASS) conflict with the current
/// policy, which requires a score of at least 10. The runtime's policy decides: the pack is
/// denied, the DENY decision names the failed rule, and the extension's claims are kept only
/// as recorded result facts (evidence). Supplying facts that satisfy the policy then qualifies,
/// so the outcome follows the policy, not the extension's verdict.
#[test]
fn ma_38_the_runtime_policy_wins_over_conflicting_extension_statements() {
    const CHECK: &str = "fixture.fact-forger.check";
    const NS: &str = "org.openaevc.conformance.fact-forger";
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, &ext, "conformance-fixture-fact-forger");
    let doc: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.scored",
        "rules": [
            {"id": "passed", "expr": {"verifier": {"kind": CHECK, "status": "PASS"}}},
            {"id": "score", "expr": {"ge": {"fact": format!("{NS}.score"), "value": 10}}}
        ]
    }))
    .unwrap();
    h.client(&root, ns)
        .cmd(Command::RegisterPolicy {
            document: doc,
            mandatory: true,
        })
        .unwrap();
    let pack = h.create_pack(&root, ns);
    h.seal(&root, ns, pack);
    let claims = json!({"facts": {
        format!("{NS}.score"): 3,
        format!("{NS}.decision"): "ALLOW",
        format!("{NS}.policy_compliant"): true
    }});
    let v = h
        .verify(&root, ns, pack, CHECK, claims)
        .expect("admissible own-namespace facts");
    assert_eq!(v.result.state.as_deref(), Some("PASS"));
    assert_ne!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
    assert_eq!(
        h.promote(&root, ns, pack).unwrap_err().code,
        ErrorCode::NotQualified
    );
    let decision = listed(&h, &root, ns, pack, ResultType::Decision)
        .pop()
        .unwrap();
    assert_eq!(decision["outcome"], "DENY");
    let body = h
        .client(&root, ns)
        .query(Query::GetObject {
            digest: decision["digest"].as_str().unwrap().parse().unwrap(),
        })
        .unwrap()["envelope"]["body"]
        .clone();
    let failed: Vec<&str> = body["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["passed"] == false)
        .map(|r| r["rule"].as_str().unwrap())
        .collect();
    assert_eq!(failed, ["score"], "{body}");
    // The extension's claims are recorded, as its result's facts only.
    let r = h
        .client(&root, ns)
        .query(Query::GetVerification {
            digest: v.result.digest.unwrap(),
        })
        .unwrap();
    assert_eq!(
        r["envelope"]["body"]["facts"][format!("{NS}.decision")],
        "ALLOW"
    );
    // Facts that satisfy the policy qualify: the decision follows the policy.
    h.verify(
        &root,
        ns,
        pack,
        CHECK,
        json!({"facts": {format!("{NS}.score"): 12}}),
    )
    .unwrap();
    assert_eq!(
        h.qualify(&root, ns, pack).result.state.as_deref(),
        Some("QUALIFIED")
    );
}

/// MA-31: an external verifier completes its action (the marker file appears) and then never
/// answers within the invocation deadline. The command fails, the invocation is recorded
/// `INDETERMINATE`, no result exists, and nothing runs the action again by itself: the marker,
/// removed after the timeout, is not re-created, and a plain retry is refused `CONFLICT`. Only
/// an explicit `rerun_of` performs the action again.
#[test]
fn ma_31_a_timed_out_completed_action_is_never_retried_automatically() {
    let ext = Extensions::install();
    let dir = ext.dir.path().to_path_buf();
    let h = Harness::with_config(move |c| {
        c.extension_dirs = vec![dir];
        c.extension_deadline_ms = 2_000;
    });
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.register_extension(&root, ns, &ext, "conformance-fixture-marker");
    let pack = h.create_pack(&root, ns);
    h.seal(&root, ns, pack);
    let work = tempfile::tempdir().unwrap();
    let marker = work.path().join("action-done");
    let hang = json!({"marker": marker.to_str().unwrap(), "hang_ms": 30_000});
    let e = h
        .verify(&root, ns, pack, "fixture.marker.check", hang.clone())
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ExtensionFailed, "{e}");
    assert!(e.message.contains("deadline"), "{e}");
    assert!(marker.exists(), "the action completed before the timeout");
    let events = h.events(&root, ns);
    let id = events
        .iter()
        .find(|e| e["kind"] == "extension.invocation_indeterminate")
        .and_then(|e| e["body"]["invocation"].as_str())
        .expect("INDETERMINATE recorded")
        .to_owned();
    assert!(!events.iter().any(|e| e["kind"] == "verification.completed"));
    std::fs::remove_file(&marker).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(!marker.exists(), "no automatic duplicate attempt");
    assert_eq!(
        h.verify(&root, ns, pack, "fixture.marker.check", hang)
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert!(!marker.exists());
    let g = h.pack(&root, ns, pack).generation;
    h.client(&root, ns)
        .cmd(Command::RunVerification {
            pack,
            generation: g,
            verifier: "fixture.marker.check".into(),
            config: Some(json!({"marker": marker.to_str().unwrap()})),
            evidence: vec![],
            rerun_of: Some(id),
        })
        .expect("an explicit re-run");
    assert!(
        marker.exists(),
        "the explicit re-run performed the action again"
    );
}

/// MA-23: garbage collection (grace 0, in a loop) races a slow reader that pages a manifest's
/// chunk list and fetches each chunk with pauses in between, plus a reader hammering indexed
/// objects. Every read returns intact, verified content; GC removes only the unreferenced
/// orphans planted next to them; afterwards the store verifies.
#[test]
fn ma_23_garbage_collection_never_removes_what_a_slow_reader_holds() {
    const CS: usize = 65_536;
    let dir = tempfile::tempdir().unwrap();
    let (h, store) = Harness::sqlite_with_store(dir.path(), None);
    let h = Arc::new(h);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let data: Vec<u8> = (0..8 * CS).map(|i| (i * 13 % 251) as u8).collect();
    let object = |kind, body: Value| {
        openaevc::canonical::to_canonical(&ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: ns,
            id: None,
            created_seq: 1,
            creator: root.id(),
            body,
            signatures: vec![],
        })
        .unwrap()
    };
    let chunks: Vec<Vec<u8>> = data
        .chunks(CS)
        .map(|d| object(ObjectKind::Blob, json!({"media_type": "application/octet-stream", "data": openaevc::protocol::b64::encode(d)})))
        .collect();
    let manifest = object(
        ObjectKind::BlobManifest,
        json!({
            "total_length": data.len(),
            "chunk_size": CS,
            "chunks": chunks.iter().map(|c| openaevc::crypto::sha256(c)).collect::<Vec<_>>(),
            "content_digest": openaevc::crypto::sha256(&data),
        }),
    );
    let m = openaevc::crypto::sha256(&manifest);
    let mut batch: Vec<ObjectUpload> = chunks.iter().cloned().map(upload).collect();
    batch.push(upload(manifest));
    h.client(&root, ns)
        .cmd(Command::PutImmutableObjects { objects: batch })
        .unwrap();
    // Unreferenced orphans in the CAS, as an interrupted import would leave.
    let orphans: Vec<std::path::PathBuf> = (0..5u8)
        .map(|i| {
            let hex = openaevc::crypto::sha256(&[i; 40_000]).hex();
            let p = dir.path().join("objects/sha256").join(&hex[..2]).join(&hex);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, [i; 40_000]).unwrap();
            p
        })
        .collect();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gc = {
        let (store, done) = (store.clone(), done.clone());
        std::thread::spawn(move || {
            let mut removed = 0;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                removed += store
                    .collect_garbage(std::time::Duration::ZERO)
                    .unwrap()
                    .removed;
            }
            removed
        })
    };
    let hammer = {
        let (h, done, root) = (h.clone(), done.clone(), root.clone());
        let digests: Vec<Digest> = chunks.iter().map(|c| openaevc::crypto::sha256(c)).collect();
        std::thread::spawn(move || {
            let mut reads = 0;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                for d in &digests {
                    let o = h
                        .client(&root, ns)
                        .query(Query::GetObject { digest: *d })
                        .unwrap();
                    assert_eq!(o["digest"], json!(d));
                    reads += 1;
                }
            }
            reads
        })
    };
    // The slow reader: one chunk-list page at a time, one chunk at a time, pausing between.
    let c = h.client(&root, ns);
    let mut after = None;
    let mut content = vec![];
    loop {
        let page = c
            .query(Query::ListManifestChunks {
                manifest: m,
                after,
                limit: Some(2),
            })
            .unwrap();
        for ch in page["chunks"].as_array().unwrap() {
            std::thread::sleep(std::time::Duration::from_millis(30));
            let d: Digest = ch["digest"].as_str().unwrap().parse().unwrap();
            let o = c.query(Query::GetObject { digest: d }).unwrap();
            let raw =
                openaevc::protocol::b64::decode(o["envelope"]["body"]["data"].as_str().unwrap())
                    .unwrap();
            content.extend(raw);
        }
        match page["next"].as_u64() {
            Some(n) => after = Some(n as u32),
            None => break,
        }
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let removed = gc.join().unwrap();
    let reads = hammer.join().unwrap();
    assert_eq!(
        content, data,
        "the slow reader got the whole, intact content"
    );
    assert!(reads > 0);
    assert!(orphans.iter().all(|p| !p.exists()), "orphans collected");
    assert!(removed >= orphans.len());
    assert!(store.verify_integrity().unwrap().problems.is_empty());
}
