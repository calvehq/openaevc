//! OpenAEVC persistence.
//!
//! The runtime depends only on the [`Store`] trait. Every state transition is one
//! [`WriteBatch`] committed atomically: aggregate updates (optimistically versioned), new
//! immutable objects, Namespace index entries, journal events (hash-chain checked), request
//! records (replay protection) and snapshots. Either all of a batch becomes visible or none of
//! it does.
//!
//! Two reference backends are provided: [`MemoryStore`] (tests/conformance) and
//! [`SqliteStore`] (SQLite WAL + filesystem CAS). The storage layout and SQLite schema are
//! implementation details, never an integration API. Alternate backends must pass
//! [`conformance::run_storage_profile`].
#![forbid(unsafe_code)]

pub mod conformance;
#[cfg(feature = "fault-injection")]
mod faulty;
pub mod genesis;
mod memory;
mod sqlite;

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::core::ImmutableObject;
use crate::protocol::{
    err, Digest, ErrorCode, Event, NamespaceId, ObjectKind, PrincipalId, ProtocolError, RequestId,
    Sequence, Timestamp,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(feature = "fault-injection")]
pub use faulty::FaultyStore;
pub use memory::MemoryStore;
pub use sqlite::{Durability, Failpoint, SqliteOptions, SqliteStore, TakeOver, SCHEMA_VERSION};

pub type Result<T> = std::result::Result<T, ProtocolError>;

/// Event-body key of a commit's state delta (AEVC-REC-0005): carried by the final event of every
/// committed batch and covered by the journal hash chain.
pub const STATE_DELTA: &str = "aevc.state_delta";
/// Event-body key marking the first event of a Namespace journal whose aggregates are covered by
/// state deltas from an empty genesis (AEVC-REC-0005).
pub const GENESIS: &str = "aevc.genesis";
/// Aggregate kinds outside the state commitment. The checkpoint pointer is written after the
/// events it points to are hashed and is authenticated by the runtime-signed checkpoint object
/// it names, which startup verifies against the journal. The migration owner lives outside the
/// source snapshot a paged genesis commits to (AEVC-REC-0006).
pub const UNCOVERED_KINDS: &[&str] = &["checkpoint", genesis::OWNER_KIND];
/// Aggregate kinds under this prefix are derived (layer 3, ADR 0030): disposable, rebuildable,
/// outside the state commitment, and never read by anything that authorizes.
pub const DERIVED_PREFIX: &str = "derived.";

/// Whether rows of `kind` are outside the state commitment.
pub fn is_uncovered(kind: &str) -> bool {
    UNCOVERED_KINDS.contains(&kind) || kind.starts_with(DERIVED_PREFIX)
}

/// One aggregate write of a commit: `SHA-256(canonical body)` under `(kind, key)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaEntry {
    pub kind: String,
    pub key: String,
    /// `Digest::ZERO` for a delete.
    pub digest: Digest,
    /// *(v0.2)* The commit deleted the row (absent when false, so put entries keep their bytes).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
}

/// Digest of an aggregate body: SHA-256 over a domain tag and the body's JSON with object keys
/// sorted recursively. Aggregates are runtime-internal JSON (they may hold `null`), so the
/// canonical-CBOR object encoding does not apply.
pub fn aggregate_digest(body: &Value) -> Result<Digest> {
    fn sorted(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let ordered: BTreeMap<&String, Value> =
                    m.iter().map(|(k, v)| (k, sorted(v))).collect();
                Value::Object(ordered.into_iter().map(|(k, v)| (k.clone(), v)).collect())
            }
            Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    let mut bytes = b"aevc.aggregate.v1\0".to_vec();
    serde_json::to_writer(&mut bytes, &sorted(body))
        .map_err(|_| err::internal("aggregate encoding failed"))?;
    Ok(crate::crypto::sha256(&bytes))
}

/// Sorted state delta of a set of aggregate writes (uncovered kinds excluded); a `None` body
/// is a delete.
pub fn state_delta<'a>(
    writes: impl IntoIterator<Item = (&'a str, &'a str, Option<&'a Value>)>,
) -> Result<Vec<DeltaEntry>> {
    let mut out: Vec<DeltaEntry> = writes
        .into_iter()
        .filter(|(kind, _, _)| !is_uncovered(kind))
        .map(|(kind, key, body)| {
            Ok(DeltaEntry {
                kind: kind.to_owned(),
                key: key.to_owned(),
                digest: body
                    .map(aggregate_digest)
                    .transpose()?
                    .unwrap_or(Digest::ZERO),
                deleted: body.is_none(),
            })
        })
        .collect::<Result<_>>()?;
    out.sort();
    Ok(out)
}

/// Domain tag of the snapshot commitment (AEVC-REC-0005, AEVC-REC-0006).
const SNAPSHOT_TAG: &[u8] = b"aevc.snapshot.v1\0";

/// Rolling, length-prefixed commitment over a complete sorted sequence of `(kind, key, digest)`:
/// `R0 = SHA-256(tag)`, `R(i) = SHA-256(R(i-1) || u32be(len kind) || kind || u32be(len key) ||
/// key || digest bytes)`. The empty sequence commits to `R0`. Used by new-root genesis (count 0)
/// and by paged genesis of existing roots.
pub fn snapshot_commitment<'a>(entries: impl IntoIterator<Item = &'a DeltaEntry>) -> Digest {
    entries.into_iter().fold(snapshot_init(), snapshot_step)
}

/// `R0` of [`snapshot_commitment`].
pub(crate) fn snapshot_init() -> Digest {
    crate::crypto::sha256(SNAPSHOT_TAG)
}

/// One step of [`snapshot_commitment`]: a running state, not a verifiable prefix digest.
pub(crate) fn snapshot_step(root: Digest, e: &DeltaEntry) -> Digest {
    let mut buf = root.as_bytes().to_vec();
    for part in [e.kind.as_bytes(), e.key.as_bytes()] {
        buf.extend_from_slice(&(part.len() as u32).to_be_bytes());
        buf.extend_from_slice(part);
    }
    buf.extend_from_slice(e.digest.as_bytes());
    crate::crypto::sha256(&buf)
}

/// The genesis marker of a new Namespace journal: an empty state (AEVC-REC-0005).
pub fn empty_genesis() -> Value {
    serde_json::json!({
        "version": 1,
        "count": 0,
        "snapshot_root": snapshot_commitment(std::iter::empty()),
    })
}

/// The state delta an event carries, if any.
pub fn event_delta(e: &Event) -> Result<Option<Vec<DeltaEntry>>> {
    e.body
        .get(STATE_DELTA)
        .map(|v| {
            serde_json::from_value(v.clone()).map_err(|_| {
                err::integrity(format!("event {} has a malformed state delta", e.sequence))
            })
        })
        .transpose()
}

/// INV-057: a batch's aggregate writes must be exactly the state delta its final event declares.
fn check_state_delta(b: &WriteBatch) -> Result<()> {
    let actual = state_delta(
        b.aggregates
            .iter()
            .map(|a| (a.kind.as_str(), a.key.as_str(), Some(&a.body)))
            .chain(
                b.deletes
                    .iter()
                    .map(|d| (d.kind.as_str(), d.key.as_str(), None)),
            ),
    )?;
    let Some(last) = b.events.last() else {
        return if actual.is_empty() {
            Ok(())
        } else {
            Err(err::internal("aggregate writes without a journal event"))
        };
    };
    match event_delta(last)? {
        Some(declared) if declared == actual => Ok(()),
        _ => Err(err::internal(
            "batch aggregate writes differ from its declared state delta",
        )),
    }
}

/// A versioned mutable aggregate (ChangePack, Execution, registry entries...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateRecord {
    pub version: u64,
    pub body: Value,
}

impl AggregateRecord {
    pub fn decode<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_value(self.body.clone())
            .map_err(|e| err::integrity(format!("stored aggregate is malformed: {e}")))
    }
}

/// Create-or-update of an aggregate. `expected_version` 0 means "must not exist yet"; the new
/// version is `expected_version + 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregatePut {
    pub kind: String,
    pub key: String,
    pub expected_version: u64,
    pub body: Value,
}

/// One aggregate delete of a commit. The row must exist at `expected_version`. A key deleted
/// and re-created starts again at version 1; every commit also checks the journal head, so a
/// stale reader cannot slip past that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateDelete {
    pub kind: String,
    pub key: String,
    pub expected_version: u64,
}

/// Logical visibility of an immutable object inside a Namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexEntry {
    pub namespace: NamespaceId,
    pub digest: Digest,
    pub kind: ObjectKind,
}

/// Replay-protection record of an admitted command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRecord {
    pub principal: PrincipalId,
    pub request_id: RequestId,
    pub nonce: String,
    pub envelope_digest: Digest,
    pub receipt: Option<Digest>,
    pub issued_at: Timestamp,
}

/// Derived recovery accelerator: journal position plus a digest of the aggregate projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub namespace: NamespaceId,
    pub sequence: Sequence,
    pub event_hash: Digest,
    pub projection_digest: Digest,
}

#[derive(Debug, Clone, Default)]
pub struct WriteBatch {
    pub aggregates: Vec<AggregatePut>,
    /// *(v0.2)* Rows removed by this commit, each at its expected version.
    pub deletes: Vec<AggregateDelete>,
    pub objects: Vec<ImmutableObject>,
    pub index: Vec<IndexEntry>,
    pub events: Vec<Event>,
    pub requests: Vec<RequestRecord>,
    pub snapshots: Vec<SnapshotRecord>,
}

impl WriteBatch {
    pub fn is_empty(&self) -> bool {
        self.aggregates.is_empty()
            && self.deletes.is_empty()
            && self.objects.is_empty()
            && self.index.is_empty()
            && self.events.is_empty()
            && self.requests.is_empty()
            && self.snapshots.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntegrityReport {
    pub problems: Vec<String>,
    pub namespaces: usize,
    pub events: u64,
    pub objects: u64,
}

impl IntegrityReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    pub scanned: usize,
    pub removed: usize,
}

pub trait Store: Send + Sync {
    fn get_aggregate(&self, kind: &str, key: &str) -> Result<Option<AggregateRecord>>;
    /// Aggregates of `kind` whose key starts with `prefix`, ordered by key.
    fn list_aggregates(&self, kind: &str, prefix: &str) -> Result<Vec<(String, AggregateRecord)>>;
    /// Keyset page of [`Store::list_aggregates`]: at most `limit` aggregates of `kind` whose
    /// key starts with `prefix` and sorts after `after`, ordered by key (bounded scan, v0.2).
    fn list_aggregates_page(
        &self,
        kind: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, AggregateRecord)>>;
    /// The number of aggregates of `kind` whose key starts with `prefix`.
    fn count_aggregates(&self, kind: &str, prefix: &str) -> Result<u64> {
        Ok(self.list_aggregates(kind, prefix)?.len() as u64)
    }
    /// Loads and digest-verifies an object (`STORAGE_INTEGRITY_ERROR` on mismatch).
    fn get_object(&self, digest: &Digest) -> Result<Option<ImmutableObject>>;
    fn has_object(&self, digest: &Digest) -> Result<bool>;
    fn is_indexed(&self, namespace: &NamespaceId, digest: &Digest) -> Result<bool>;
    /// Namespace index in digest order after `after`, optionally filtered by kind.
    fn list_index(
        &self,
        namespace: &NamespaceId,
        kind: Option<ObjectKind>,
        after: Option<Digest>,
        limit: usize,
    ) -> Result<Vec<(Digest, ObjectKind)>>;
    fn journal_head(&self, namespace: &NamespaceId) -> Result<Option<(Sequence, Digest)>>;
    /// Events with sequence > `after`, ascending, at most `limit`.
    fn read_events(
        &self,
        namespace: &NamespaceId,
        after: Sequence,
        limit: usize,
    ) -> Result<Vec<Event>>;
    fn get_request(
        &self,
        principal: &PrincipalId,
        request_id: &RequestId,
    ) -> Result<Option<RequestRecord>>;
    fn nonce_used(&self, principal: &PrincipalId, nonce: &str) -> Result<bool>;
    /// Request records currently retained for `principal` (per-caller quota, AEVC-AUTH-0008).
    fn count_requests(&self, principal: &PrincipalId) -> Result<u64>;
    /// Drops request records issued before `before` (outside the replay window).
    fn prune_requests(&self, before: Timestamp) -> Result<usize>;
    fn latest_snapshot(&self, namespace: &NamespaceId) -> Result<Option<SnapshotRecord>>;
    fn namespaces(&self) -> Result<Vec<NamespaceId>>;
    /// Visits every aggregate of a Namespace (key equal to the Namespace ID or starting with
    /// `<namespace>/`) as `(kind, key, record)`, in ascending `(kind, key)` order, for state
    /// verification (AEVC-REC-0005). Rows are streamed so memory does not grow with the state
    /// size; `f` must not call back into the store. An error from `f` stops the visit.
    fn visit_namespace_aggregates(
        &self,
        namespace: &NamespaceId,
        f: &mut dyn FnMut(String, String, AggregateRecord) -> Result<()>,
    ) -> Result<()> {
        self.visit_namespace_aggregates_from(namespace, None, &mut |kind, key, rec| {
            f(kind, key, rec).map(|()| true)
        })
    }
    /// [`Store::visit_namespace_aggregates`] starting strictly after `after` = `(kind, key)`;
    /// `f` returns `false` to stop. Lets paged genesis read bounded, ordered pages (AEVC-REC-0006).
    fn visit_namespace_aggregates_from(
        &self,
        namespace: &NamespaceId,
        after: Option<(&str, &str)>,
        f: &mut dyn FnMut(String, String, AggregateRecord) -> Result<bool>,
    ) -> Result<()>;
    /// Atomically applies a batch after validating it (versions, journal chain, references, replay).
    fn commit(&self, batch: WriteBatch) -> Result<()>;
    /// Full offline integrity scan: journal chains, object digests, index references,
    /// snapshots.
    fn verify_integrity(&self) -> Result<IntegrityReport>;
}

/// Current-state lookups used to validate a batch.
pub(crate) trait BatchContext {
    fn version(&self, kind: &str, key: &str) -> Result<u64>;
    fn head(&self, ns: &NamespaceId) -> Result<Option<(Sequence, Digest)>>;
    fn has_object(&self, d: &Digest) -> Result<bool>;
    fn has_request(&self, p: &PrincipalId, r: &RequestId) -> Result<bool>;
    fn nonce_used(&self, p: &PrincipalId, n: &str) -> Result<bool>;
}

/// Aggregate `key` belongs to Namespace `ns`.
pub(crate) fn in_namespace(ns: &NamespaceId, key: &str) -> bool {
    let ns = ns.to_string();
    key.strip_prefix(ns.as_str())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Replays a Namespace's state deltas into `(kind, key) -> digest` (AEVC-REC-0005).
pub(crate) type StateMap = BTreeMap<(String, String), Digest>;

/// How an aggregate row differs from the journal's state commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateProblemKind {
    Missing,
    Extra,
    Modified,
}

impl StateProblemKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            StateProblemKind::Missing => "is missing",
            StateProblemKind::Extra => "was never committed",
            StateProblemKind::Modified => "was modified",
        }
    }
}

/// One aggregate row that does not match the replayed state deltas (no values are reported).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateProblem {
    pub kind: String,
    pub key: String,
    pub problem: StateProblemKind,
}

/// Whether a Namespace's journal has a genesis: the new-root marker, or a paged genesis
/// (AEVC-REC-0006; one still in progress counts, and fails [`verify_state`]). Namespaces without
/// one (created before v0.2, not migrated) are not covered by [`verify_state`] and must be
/// reported as unverified, never as verified (AEVC-REC-0005/0006).
pub fn has_genesis(store: &dyn Store, ns: &NamespaceId) -> Result<bool> {
    Ok(!matches!(
        genesis::replay(store, ns, false)?,
        genesis::Genesis::None
    ))
}

/// AEVC-REC-0005: replays every state delta of a Namespace from its genesis (the new-root marker
/// or a complete paged genesis, AEVC-REC-0006) and compares the result with every aggregate row.
/// Returns the differences (empty when consistent). A Namespace without genesis (created before
/// v0.2) yields no problems because it is not covered at all: callers must check
/// [`has_genesis`] before calling the result "verified". An incomplete paged genesis fails.
/// Journal-chain verification is separate (the runtime and `verify_integrity` do it).
pub fn verify_state(store: &dyn Store, ns: &NamespaceId) -> Result<Vec<StateProblem>> {
    let mut expected = match genesis::replay(store, ns, true)? {
        // shortcut: pre-v0.2 Namespaces are unverified until migrated (M10 genesis).
        genesis::Genesis::None => return Ok(vec![]),
        genesis::Genesis::Open(p) => {
            return Err(err::integrity(format!(
                "{ns}: state genesis of migration {} has no end: the migration is incomplete",
                p.begin.migration_id
            )))
        }
        genesis::Genesis::Complete(m) => m,
    };
    // Rows are streamed and matched against the replayed map, so memory is bounded by the
    // (kind, key, digest) map, not by the aggregate bodies.
    let mut out = Vec::new();
    store.visit_namespace_aggregates(ns, &mut |kind, key, rec| {
        if is_uncovered(&kind) {
            return Ok(());
        }
        let actual = aggregate_digest(&rec.body)?;
        let problem = match expected.remove(&(kind.clone(), key.clone())) {
            None => StateProblemKind::Extra,
            Some(d) if d != actual => StateProblemKind::Modified,
            Some(_) => return Ok(()),
        };
        out.push(StateProblem { kind, key, problem });
        Ok(())
    })?;
    out.extend(expected.into_keys().map(|(kind, key)| StateProblem {
        kind,
        key,
        problem: StateProblemKind::Missing,
    }));
    out.sort_by(|a, b| (&a.kind, &a.key).cmp(&(&b.kind, &b.key)));
    Ok(out)
}

fn conflict(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::Conflict, msg)
}

/// Validation shared by all backends. Guarantees journal continuity, event hash integrity,
/// optimistic aggregate versions, request/nonce uniqueness and index referential integrity.
/// Longest aggregate kind and key (bytes). They bound a paged-genesis entry, which fixes
/// [`GENESIS_PAGE_CAP`] (AEVC-REC-0006).
pub const MAX_AGGREGATE_KIND_LEN: usize = 64;
pub const MAX_AGGREGATE_KEY_LEN: usize = 512;
/// Entries per `state.genesis.page` event: at maximum kind and key length a page stays under
/// 1 MiB canonical (`tests/m1_size_bounds.rs`).
pub const GENESIS_PAGE_CAP: usize = 1024;

pub(crate) fn validate_batch(b: &WriteBatch, cx: &dyn BatchContext) -> Result<()> {
    check_state_delta(b)?;
    let mut seen = HashSet::new();
    for a in &b.aggregates {
        if a.kind.len() > MAX_AGGREGATE_KIND_LEN || a.key.len() > MAX_AGGREGATE_KEY_LEN {
            return Err(err::internal(format!(
                "aggregate {}/{} exceeds the kind/key length bound",
                a.kind, a.key
            )));
        }
        if !seen.insert((a.kind.as_str(), a.key.as_str())) {
            return Err(err::internal(format!(
                "batch updates aggregate {}/{} twice",
                a.kind, a.key
            )));
        }
        let current = cx.version(&a.kind, &a.key)?;
        if current != a.expected_version {
            return Err(conflict(format!(
                "aggregate {}/{} changed concurrently (version {current}, expected {})",
                a.kind, a.key, a.expected_version
            )));
        }
    }
    for d in &b.deletes {
        if !seen.insert((d.kind.as_str(), d.key.as_str())) {
            return Err(err::internal(format!(
                "batch updates aggregate {}/{} twice",
                d.kind, d.key
            )));
        }
        let current = cx.version(&d.kind, &d.key)?;
        if current == 0 || current != d.expected_version {
            return Err(conflict(format!(
                "aggregate {}/{} to delete changed concurrently (version {current}, expected {})",
                d.kind, d.key, d.expected_version
            )));
        }
    }
    let mut heads: HashMap<NamespaceId, (Sequence, Digest)> = HashMap::new();
    for e in &b.events {
        let (seq, hash) = match heads.get(&e.namespace) {
            Some(h) => *h,
            None => cx.head(&e.namespace)?.unwrap_or((0, Digest::ZERO)),
        };
        if e.sequence != seq + 1 || e.previous_hash != hash {
            return Err(conflict(format!(
                "journal of {} moved (expected sequence {})",
                e.namespace,
                seq + 1
            )));
        }
        if crate::core::events::event_hash(e)? != e.hash {
            return Err(err::integrity(format!(
                "event {} hash does not match its content",
                e.sequence
            )));
        }
        heads.insert(e.namespace, (e.sequence, e.hash));
    }
    let batch_objects: HashSet<Digest> = b.objects.iter().map(ImmutableObject::digest).collect();
    for i in &b.index {
        if !batch_objects.contains(&i.digest) && !cx.has_object(&i.digest)? {
            return Err(err::integrity(format!(
                "index entry references missing object {}",
                i.digest
            )));
        }
    }
    let mut reqs = HashSet::new();
    let mut nonces = HashSet::new();
    for r in &b.requests {
        if !reqs.insert((r.principal, r.request_id))
            || cx.has_request(&r.principal, &r.request_id)?
        {
            return Err(ProtocolError::new(
                ErrorCode::ReplayDetected,
                format!("request {} already recorded", r.request_id),
            ));
        }
        if !nonces.insert((r.principal, r.nonce.clone()))
            || cx.nonce_used(&r.principal, &r.nonce)?
        {
            return Err(ProtocolError::new(
                ErrorCode::ReplayDetected,
                "nonce already used",
            ));
        }
    }
    Ok(())
}
