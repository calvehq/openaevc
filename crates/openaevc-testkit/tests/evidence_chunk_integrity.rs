//! DEV-09 (AEVC-REC-0007, MA-16): qualification and promotion stream and re-hash every chunk of
//! every chunked (`blob_manifest`) evidence payload they rely on, outside the Namespace writer
//! lock, and then require exactly that verification under the lock. Corruption at any chunk
//! position, a missing chunk, a payload bound after the verification pass, a crash, and a
//! repeated decision after corruption all fail closed. Nothing is cached across decisions.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use openaevc::protocol::*;
use openaevc::store::{Failpoint, SqliteOptions, SqliteStore};
use openaevc_testkit::*;
use serde_json::{json, Value};

const CS: usize = 65_536;
const CHUNKS: usize = 4;
const KIND: &str = "org.example.report";

fn raw(ns: NamespaceId, who: &Identity, kind: ObjectKind, body: Value) -> ObjectUpload {
    let env = ObjectEnvelope {
        kind,
        protocol_version: openaevc::protocol::compat::object_version(kind, &body),
        namespace: ns,
        id: None,
        created_seq: 1,
        creator: who.id(),
        body,
        signatures: vec![],
    };
    let bytes = openaevc::canonical::to_canonical(&env).unwrap();
    ObjectUpload {
        digest: openaevc::crypto::sha256(&bytes),
        bytes,
    }
}

/// Imports a `CHUNKS`-chunk content (each chunk 64 KiB, so each lives in the CAS) and its
/// manifest; returns (manifest, chunk digests).
fn content(h: &Harness, who: &Identity, ns: NamespaceId, salt: u8) -> (Digest, Vec<Digest>) {
    let data: Vec<u8> = (0..CHUNKS * CS)
        .map(|i| ((i % 241) as u8) ^ ((i / CS) as u8) ^ salt)
        .collect();
    let mut batch: Vec<ObjectUpload> = data
        .chunks(CS)
        .map(|d| {
            raw(
                ns,
                who,
                ObjectKind::Blob,
                json!({"media_type": "application/octet-stream", "data": b64::encode(d)}),
            )
        })
        .collect();
    let chunks: Vec<Digest> = batch.iter().map(|c| c.digest).collect();
    let m = raw(
        ns,
        who,
        ObjectKind::BlobManifest,
        json!({"total_length": data.len(), "chunk_size": CS, "chunks": chunks,
               "content_digest": openaevc::crypto::sha256(&data)}),
    );
    let digest = m.digest;
    batch.push(m);
    h.client(who, ns)
        .cmd(Command::PutImmutableObjects { objects: batch })
        .unwrap();
    (digest, chunks)
}

fn register(
    h: &Harness,
    who: &Identity,
    ns: NamespaceId,
    pack: PackId,
    manifest: Digest,
) -> Result<CommandReceipt, ProtocolError> {
    let s = h.pack(who, ns, pack).sealed.unwrap();
    h.client(who, ns).cmd(register_cmd(pack, &s, manifest))
}

fn register_cmd(pack: PackId, s: &SealInfo, manifest: Digest) -> Command {
    Command::RegisterEvidence {
        pack,
        generation: s.generation,
        candidate: s.candidate,
        kind: KIND.into(),
        payload: Blob {
            media_type: "application/x-report".into(),
            data: vec![],
        },
        schema: None,
        sources: vec![],
        extension: None,
        payload_ref: Some(manifest),
    }
}

/// A Namespace with a mandatory policy that needs `KIND` evidence, and a sealed pack.
fn setup(h: &Harness) -> (Identity, NamespaceId, PackId) {
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let doc: PolicyDocument = serde_json::from_value(json!({
        "name": "org.example.needs-report",
        "rules": [{"id": "report", "expr": {"evidence": {"kind": KIND}}}]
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
    (root, ns, pack)
}

fn qualify(
    h: &Harness,
    who: &Identity,
    ns: NamespaceId,
    pack: PackId,
) -> Result<CommandReceipt, ProtocolError> {
    let generation = h.pack(who, ns, pack).generation;
    h.client(who, ns)
        .cmd(Command::RefreshQualification { pack, generation })
}

fn promote(
    h: &Harness,
    who: &Identity,
    ns: NamespaceId,
    pack: PackId,
) -> Result<CommandReceipt, ProtocolError> {
    let generation = h.pack(who, ns, pack).generation;
    h.client(who, ns)
        .cmd(Command::PromoteChangePack { pack, generation })
}

fn walk(dir: &Path) -> Vec<PathBuf> {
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

/// The CAS file of `d` (named by its hex digest).
fn cas_file(root: &Path, d: &Digest) -> PathBuf {
    let hex = d.to_string().trim_start_matches("sha256:").to_owned();
    walk(&root.join("objects/sha256"))
        .into_iter()
        .find(|f| f.file_name().unwrap().to_str().unwrap() == hex)
        .unwrap_or_else(|| panic!("{d} is not in the CAS"))
}

/// Flips one byte of a stored object; returns the original bytes.
fn corrupt(root: &Path, d: &Digest) -> (PathBuf, Vec<u8>) {
    let f = cas_file(root, d);
    let orig = std::fs::read(&f).unwrap();
    let mut bad = orig.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 0x5a;
    std::fs::write(&f, &bad).unwrap();
    (f, orig)
}

fn integrity(r: Result<CommandReceipt, ProtocolError>, what: &str) -> ProtocolError {
    let e = r.expect_err(what);
    assert_eq!(e.code, ErrorCode::StorageIntegrityError, "{what}: {e}");
    e
}

#[test]
fn a_corrupted_chunk_at_any_position_blocks_qualification_and_promotion() {
    let dir = tempfile::tempdir().unwrap();
    let (h, _store) = Harness::sqlite_with_store(dir.path(), None);
    let (root, ns, pack) = setup(&h);
    let (m, chunks) = content(&h, &root, ns, 0);
    register(&h, &root, ns, pack, m).unwrap();
    for (pos, c) in [
        (0, chunks[0]),
        (1, chunks[1]),
        (CHUNKS - 1, chunks[CHUNKS - 1]),
    ] {
        let (f, orig) = corrupt(dir.path(), &c);
        let e = integrity(qualify(&h, &root, ns, pack), &format!("chunk {pos}"));
        assert!(
            e.message.contains(&c.to_string()) || e.object_ids.contains(&c.to_string()),
            "{e:?}"
        );
        assert_eq!(
            h.pack(&root, ns, pack).state,
            PackState::Sealed,
            "chunk {pos}"
        );
        std::fs::write(&f, &orig).unwrap();
    }
    // Intact: qualifies. Then a corruption after qualification blocks promotion: the
    // qualification's verification is not reused.
    assert_eq!(
        qualify(&h, &root, ns, pack)
            .unwrap()
            .result
            .state
            .as_deref(),
        Some("QUALIFIED")
    );
    let (f, orig) = corrupt(dir.path(), &chunks[2]);
    integrity(promote(&h, &root, ns, pack), "promotion after corruption");
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Qualified);
    // Repeated decisions verify again every time.
    integrity(qualify(&h, &root, ns, pack), "repeated qualification");
    integrity(promote(&h, &root, ns, pack), "repeated promotion");
    std::fs::write(&f, &orig).unwrap();
    promote(&h, &root, ns, pack).expect("promotes once intact");
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Promoted);
}

#[test]
fn a_missing_chunk_blocks_decisions() {
    let dir = tempfile::tempdir().unwrap();
    let (h, _store) = Harness::sqlite_with_store(dir.path(), None);
    let (root, ns, pack) = setup(&h);
    let (m, chunks) = content(&h, &root, ns, 1);
    register(&h, &root, ns, pack, m).unwrap();
    let f = cas_file(dir.path(), &chunks[1]);
    let orig = std::fs::read(&f).unwrap();
    std::fs::remove_file(&f).unwrap();
    integrity(qualify(&h, &root, ns, pack), "missing chunk");
    // A truncated chunk, likewise.
    std::fs::write(&f, &orig[..orig.len() / 2]).unwrap();
    integrity(qualify(&h, &root, ns, pack), "truncated chunk");
    std::fs::write(&f, &orig).unwrap();
    qualify(&h, &root, ns, pack).expect("qualifies once restored");
}

/// A payload bound after the decision's verification pass, but before the decision takes the
/// writer lock, is not relied on: the decision fails CONFLICT (retryable), and a retry verifies
/// it. The writer lock is a FIFO ticket queue; a slow verifier holds it while the evidence
/// registration and then the decision queue behind it.
#[test]
fn a_payload_bound_after_the_verification_pass_is_not_relied_on() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let (root, ns, pack) = setup(&h);
    h.register_extension(&root, ns, &ext, "conformance-fixture-slow");
    let (m1, _) = content(&h, &root, ns, 2);
    let (m2, _) = content(&h, &root, ns, 3);
    register(&h, &root, ns, pack, m1).unwrap();
    let slow = {
        let env = h
            .client(&root, ns)
            .command_envelope(Command::RunVerification {
                pack,
                generation: h.pack(&root, ns, pack).generation,
                verifier: "fixture.slow.check".into(),
                config: Some(json!({ "sleep_ms": 4_000 })),
                evidence: vec![],
                rerun_of: None,
            });
        let rt = h.rt.clone();
        std::thread::spawn(move || rt.execute(env))
    };
    std::thread::sleep(Duration::from_millis(600));
    let s = h.pack(&root, ns, pack).sealed.unwrap();
    let bind = {
        let env = h
            .client(&root, ns)
            .command_envelope(register_cmd(pack, &s, m2));
        let rt = h.rt.clone();
        std::thread::spawn(move || rt.execute(env))
    };
    std::thread::sleep(Duration::from_millis(600));
    let generation = h.pack(&root, ns, pack).generation;
    let decide = {
        let env = h
            .client(&root, ns)
            .command_envelope(Command::RefreshQualification { pack, generation });
        let rt = h.rt.clone();
        std::thread::spawn(move || rt.execute(env))
    };
    slow.join().unwrap().expect("slow verification");
    bind.join()
        .unwrap()
        .expect("evidence bound while the decision waited");
    let e = decide
        .join()
        .unwrap()
        .expect_err("unverified payload relied on");
    assert_eq!(e.code, ErrorCode::Conflict, "{e}");
    assert!(e.retryable, "{e:?}");
    assert!(e.message.contains(&m2.to_string()), "{e}");
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Sealed);
    assert_eq!(
        qualify(&h, &root, ns, pack)
            .unwrap()
            .result
            .state
            .as_deref(),
        Some("QUALIFIED"),
        "a retry verifies both payloads"
    );
}

/// Crashes before and after the decision commit: nothing verified is remembered across the
/// restart, so a corruption made while the runtime was down blocks the next decision.
#[test]
fn crash_recovery_never_reuses_a_verification() {
    let dir = tempfile::tempdir().unwrap();
    let open = |dir: &Path| {
        let store = Arc::new(SqliteStore::open(dir, SqliteOptions::create()).unwrap());
        let h = Harness::build(
            store.clone(),
            openaevc::core::FixedClock::new(EPOCH_2025),
            |_| {},
        );
        (h, store)
    };
    let (h, store) = open(dir.path());
    let (root, ns, pack) = setup(&h);
    let (m, chunks) = content(&h, &root, ns, 4);
    register(&h, &root, ns, pack, m).unwrap();

    // Crash just before the qualification commits: no decision.
    store.set_failpoint(Some(Failpoint::BeforeSqliteCommit));
    assert!(qualify(&h, &root, ns, pack).is_err());
    store.set_failpoint(None);
    drop((h, store));
    let (f, orig) = corrupt(dir.path(), &chunks[3]);
    let (h, store) = open(dir.path());
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Sealed);
    integrity(
        qualify(&h, &root, ns, pack),
        "after restart, corrupted while down",
    );
    std::fs::write(&f, &orig).unwrap();

    // Crash just after the qualification commits: the decision is durable, the verification
    // is not; promotion verifies again.
    store.set_failpoint(Some(Failpoint::AfterSqliteCommit));
    assert!(qualify(&h, &root, ns, pack).is_err());
    store.set_failpoint(None);
    drop((h, store));
    let (f, orig) = corrupt(dir.path(), &chunks[0]);
    let (h, _store) = open(dir.path());
    assert_eq!(h.pack(&root, ns, pack).state, PackState::Qualified);
    integrity(promote(&h, &root, ns, pack), "promotion after restart");
    std::fs::write(&f, &orig).unwrap();
    promote(&h, &root, ns, pack).expect("promotes once intact");
}
