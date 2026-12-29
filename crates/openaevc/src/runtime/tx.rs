//! Command transaction: a read-through overlay over the store that accumulates aggregate
//! updates, new immutable objects and journal events, then turns them into one atomic
//! `WriteBatch`. A command either commits everything it staged or nothing.

use std::cell::Cell;
use std::collections::BTreeMap;

use crate::core::{IdGeneratorExt, ImmutableObject};
use crate::protocol::{
    err, Digest, Event, JournalCheckpoint, NamespaceId, ObjectEnvelope, ObjectKind, PrincipalId,
    ProtocolError, RequestId, Sequence, Timestamp,
};
use crate::store::{AggregatePut, IndexEntry, WriteBatch};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::runtime::locks::Unlock;
use crate::runtime::records;
use crate::runtime::Shared;

pub(crate) struct PendingEvent {
    pub kind: String,
    pub body: Value,
    pub subjects: Vec<String>,
}

pub(crate) struct Tx<'a> {
    pub rt: &'a Shared,
    pub ns: NamespaceId,
    pub now: Timestamp,
    pub request_id: Option<RequestId>,
    pub actor: Option<PrincipalId>,
    /// Principal recorded as creator of new objects.
    pub creator: PrincipalId,
    pub first_seq: Sequence,
    pub head_hash: Digest,
    reads: BTreeMap<(String, String), u64>,
    writes: BTreeMap<(String, String), Value>,
    objects: Vec<ImmutableObject>,
    index: Vec<IndexEntry>,
    events: Vec<PendingEvent>,
    /// External-class invocations started (and durably recorded) by this command, completed
    /// or not: a completion is only staged, so if the command does not commit (an error or a
    /// fencing conflict) each of them becomes INDETERMINATE (AEVC-EXT-0014, D7).
    pub started_invocations: Vec<String>,
    /// Releases the runtime lock around extension processes (commands only; D7).
    pub unlock: Option<&'a dyn Unlock>,
    /// Evidence payload manifests whose chunks this command verified before taking the writer
    /// lock (DEV-09). `None`: no integrity pass ran, so no chunked payload may be relied on.
    pub verified_payloads: Option<std::collections::BTreeSet<Digest>>,
    /// The protocol version the request was sent at (AEVC-VER-0006): a 0.1 request keeps v0.1
    /// meaning where v0.2 would record more.
    pub protocol: crate::protocol::ProtocolVersion,
    unlocked_sections: Cell<u32>,
    external_sections: Cell<u32>,
}

/// Drops `null` object members recursively: the canonical model has no null, and absent
/// optional fields are omitted (events and query results alike).
pub(crate) fn strip(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, strip(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(strip).collect()),
        other => other,
    }
}

impl<'a> Tx<'a> {
    pub fn new(
        rt: &'a Shared,
        ns: NamespaceId,
        creator: PrincipalId,
    ) -> Result<Self, ProtocolError> {
        let (seq, head_hash) = rt.store.journal_head(&ns)?.unwrap_or((0, Digest::ZERO));
        Ok(Tx {
            rt,
            ns,
            now: rt.clock.now(),
            request_id: None,
            actor: None,
            creator,
            first_seq: seq + 1,
            head_hash,
            reads: BTreeMap::new(),
            writes: BTreeMap::new(),
            objects: Vec::new(),
            index: Vec::new(),
            events: Vec::new(),
            started_invocations: Vec::new(),
            unlock: None,
            verified_payloads: None,
            protocol: crate::protocol::PROTOCOL_VERSION,
            unlocked_sections: Cell::new(0),
            external_sections: Cell::new(0),
        })
    }

    /// Runs `f`, which must not touch runtime state (an extension process, an artifact hash),
    /// with the runtime lock released when this transaction belongs to a command. The command
    /// keeps its Namespace writer lock, and revalidates before committing (D7, ADR 0026).
    /// `class` is the side-effect class of the process `f` runs: after an `External` section
    /// a fencing conflict never re-runs the command automatically (AEVC-EXT-0014).
    pub fn unlocked<R>(
        &self,
        class: crate::protocol::SideEffectClass,
        f: impl FnOnce() -> R,
    ) -> Result<R, ProtocolError> {
        let Some(u) = self.unlock else {
            return Ok(f());
        };
        self.unlocked_sections.set(self.unlocked_sections.get() + 1);
        if class != crate::protocol::SideEffectClass::None {
            self.external_sections.set(self.external_sections.get() + 1);
        }
        let mut f = Some(f);
        let mut out = None;
        u.run_unlocked(&mut || out = f.take().map(|f| f()))?;
        out.ok_or_else(|| err::internal("unlocked section did not run"))
    }

    /// Whether the runtime lock was released during this transaction.
    pub fn was_unlocked(&self) -> bool {
        self.unlocked_sections.get() > 0
    }

    /// Whether a process that may have had an external side effect ran unlocked.
    pub fn ran_external(&self) -> bool {
        self.external_sections.get() > 0
    }

    /// Whether the Namespace's journal is still at the head this transaction builds on.
    pub fn head_is_current(&self) -> Result<bool, ProtocolError> {
        let (seq, head) = self
            .rt
            .store
            .journal_head(&self.ns)?
            .unwrap_or((0, Digest::ZERO));
        Ok(seq + 1 == self.first_seq && head == self.head_hash)
    }

    fn version_of(&mut self, kind: &str, key: &str) -> Result<u64, ProtocolError> {
        let k = (kind.to_owned(), key.to_owned());
        if let Some(v) = self.reads.get(&k) {
            return Ok(*v);
        }
        let v = self
            .rt
            .store
            .get_aggregate(kind, key)?
            .map_or(0, |r| r.version);
        self.reads.insert(k, v);
        Ok(v)
    }

    pub fn get<T: DeserializeOwned>(
        &mut self,
        kind: &str,
        key: &str,
    ) -> Result<Option<T>, ProtocolError> {
        let k = (kind.to_owned(), key.to_owned());
        if let Some(v) = self.writes.get(&k) {
            return serde_json::from_value(v.clone())
                .map(Some)
                .map_err(|e| err::internal(format!("aggregate decode: {e}")));
        }
        match self.rt.store.get_aggregate(kind, key)? {
            None => {
                self.reads.entry(k).or_insert(0);
                Ok(None)
            }
            Some(r) => {
                self.reads.entry(k).or_insert(r.version);
                r.decode().map(Some)
            }
        }
    }

    /// Read without recording a version dependency (authorization views, queries).
    pub fn peek<T: DeserializeOwned>(
        &self,
        kind: &str,
        key: &str,
    ) -> Result<Option<T>, ProtocolError> {
        if let Some(v) = self.writes.get(&(kind.to_owned(), key.to_owned())) {
            if v.is_null() {
                return Ok(None);
            }
            return serde_json::from_value(v.clone())
                .map(Some)
                .map_err(|e| err::internal(format!("aggregate decode: {e}")));
        }
        self.rt
            .store
            .get_aggregate(kind, key)?
            .map(|r| r.decode())
            .transpose()
    }

    pub fn peek_list<T: DeserializeOwned>(
        &self,
        kind: &str,
        prefix: &str,
    ) -> Result<Vec<(String, T)>, ProtocolError> {
        let mut map: BTreeMap<String, Value> = self
            .rt
            .store
            .list_aggregates(kind, prefix)?
            .into_iter()
            .map(|(k, r)| (k, r.body))
            .collect();
        for ((wk, key), v) in &self.writes {
            if wk == kind && key.starts_with(prefix) {
                if v.is_null() {
                    map.remove(key);
                } else {
                    map.insert(key.clone(), v.clone());
                }
            }
        }
        map.into_iter()
            .map(|(k, v)| {
                serde_json::from_value(v)
                    .map(|t| (k, t))
                    .map_err(|e| err::internal(format!("aggregate decode: {e}")))
            })
            .collect()
    }

    pub fn require<T: DeserializeOwned>(
        &mut self,
        kind: &str,
        key: &str,
        what: &str,
    ) -> Result<T, ProtocolError> {
        self.get(kind, key)?
            .ok_or_else(|| err::not_found(format!("{what} not found")))
    }

    pub fn put<T: Serialize>(
        &mut self,
        kind: &str,
        key: &str,
        value: &T,
    ) -> Result<(), ProtocolError> {
        self.version_of(kind, key)?;
        let v = serde_json::to_value(value)
            .map_err(|e| err::internal(format!("aggregate encode: {e}")))?;
        self.writes.insert((kind.to_owned(), key.to_owned()), v);
        Ok(())
    }

    /// This commit's non-delete writes of `kind`, as `(key, body)`.
    pub fn staged(&self, kind: &str) -> Vec<(String, Value)> {
        self.writes
            .iter()
            .filter(|((k, _), v)| k == kind && !v.is_null())
            .map(|((_, key), v)| (key.clone(), v.clone()))
            .collect()
    }

    /// Sequence of the journal head this transaction builds on (0 for an empty journal).
    pub fn head_seq(&self) -> Sequence {
        self.first_seq - 1
    }

    /// Deletes an aggregate row in this commit (it must exist). Staged as a `null` write:
    /// aggregate bodies are never `null`.
    pub fn delete(&mut self, kind: &str, key: &str) -> Result<(), ProtocolError> {
        if self.version_of(kind, key)? == 0
            && !self.writes.contains_key(&(kind.to_owned(), key.to_owned()))
        {
            return Err(err::internal(format!(
                "delete of absent aggregate {kind}/{key}"
            )));
        }
        self.writes
            .insert((kind.to_owned(), key.to_owned()), Value::Null);
        Ok(())
    }

    /// Builds, stores and indexes a new immutable object created by this command.
    pub fn object<T: Serialize>(
        &mut self,
        kind: ObjectKind,
        id: Option<String>,
        body: &T,
        runtime_signed: bool,
    ) -> Result<ImmutableObject, ProtocolError> {
        let body = crate::canonical::to_value(body)?;
        let env = ObjectEnvelope {
            kind,
            protocol_version: crate::protocol::compat::object_version(kind, &body),
            namespace: self.ns,
            id,
            created_seq: self.first_seq,
            creator: if runtime_signed {
                self.rt.runtime_principal
            } else {
                self.creator
            },
            body,
            signatures: vec![],
        };
        let env = if runtime_signed {
            crate::core::sign_envelope(env, self.rt.signer.as_ref())?
        } else {
            env
        };
        let obj = ImmutableObject::build(env)?;
        self.add_object(obj.clone());
        Ok(obj)
    }

    /// Stages an existing (e.g. imported) object and indexes it into this Namespace.
    pub fn add_object(&mut self, obj: ImmutableObject) {
        self.index.push(IndexEntry {
            namespace: self.ns,
            digest: obj.digest(),
            kind: obj.kind(),
        });
        if !self.objects.iter().any(|o| o.digest() == obj.digest()) {
            self.objects.push(obj);
        }
    }

    /// Stores an object's bytes without indexing it in any Namespace (private chunk staging,
    /// AEVC-XCH-0007): nothing can read it until a later commit indexes it.
    pub fn add_unindexed_object(&mut self, obj: ImmutableObject) {
        if !self.objects.iter().any(|o| o.digest() == obj.digest()) {
            self.objects.push(obj);
        }
    }

    /// Indexes an object whose bytes are already stored (finalizing a staged upload).
    pub fn index_existing(&mut self, digest: Digest, kind: ObjectKind) {
        self.index.push(IndexEntry {
            namespace: self.ns,
            digest,
            kind,
        });
    }

    /// Object visible in this Namespace: indexed, or indexed by this transaction.
    pub fn load_object(&self, d: &Digest) -> Result<Option<ImmutableObject>, ProtocolError> {
        let pending = self.index.iter().any(|i| &i.digest == d);
        if pending {
            if let Some(o) = self.objects.iter().find(|o| &o.digest() == d) {
                return Ok(Some(o.clone()));
            }
        }
        if !pending && !self.rt.store.is_indexed(&self.ns, d)? {
            return Ok(None);
        }
        self.rt.store.get_object(d)
    }

    pub fn require_object<T: Serialize + DeserializeOwned>(
        &self,
        d: &Digest,
        kind: ObjectKind,
    ) -> Result<(ImmutableObject, T), ProtocolError> {
        let o = self
            .load_object(d)?
            .ok_or_else(|| err::not_found(format!("object {d} not found")).with_object(d))?;
        if o.kind() != kind {
            return Err(err::invalid(format!(
                "object {d} is a {}, expected {}",
                o.kind().as_str(),
                kind.as_str()
            ))
            .with_object(d));
        }
        let body = o.body()?;
        Ok((o, body))
    }

    /// Stages a journal event. Absent (`null`) fields are omitted, as in every canonical object.
    pub fn emit(&mut self, kind: &str, body: Value, subjects: Vec<String>) {
        self.events.push(PendingEvent {
            kind: kind.to_owned(),
            body: strip(body),
            subjects,
        });
    }

    /// Re-reads the journal head after a separate commit made by this command (an invocation
    /// record). Only valid before this transaction staged events or objects.
    pub fn refresh_head(&mut self) -> Result<(), ProtocolError> {
        if !self.events.is_empty() || !self.objects.is_empty() {
            return Err(err::internal("journal head refreshed after staging"));
        }
        let (seq, head) = self
            .rt
            .store
            .journal_head(&self.ns)?
            .unwrap_or((0, Digest::ZERO));
        self.first_seq = seq + 1;
        self.head_hash = head;
        Ok(())
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    /// Sequence of the last event staged so far.
    pub fn last_seq(&self) -> Sequence {
        self.first_seq + self.events.len() as u64 - 1
    }

    /// Assigns sequences and hash-chains the staged events. The final event carries the
    /// commit's state delta (AEVC-REC-0005); a new Namespace journal's first event also marks
    /// the empty genesis the deltas start from.
    pub fn finish_events(&mut self) -> Result<Vec<Event>, ProtocolError> {
        crate::runtime::derived::maintain(self)?;
        let delta = crate::store::state_delta(self.writes.iter().map(|((kind, key), body)| {
            (
                kind.as_str(),
                key.as_str(),
                Some(body).filter(|b| !b.is_null()),
            )
        }))?;
        if self.first_seq == 1 {
            let first = self
                .events
                .first_mut()
                .and_then(|e| e.body.as_object_mut())
                .ok_or_else(|| err::internal("journal genesis needs an object event body"))?;
            first.insert(crate::store::GENESIS.into(), crate::store::empty_genesis());
        }
        let last = self
            .events
            .last_mut()
            .and_then(|e| e.body.as_object_mut())
            .ok_or_else(|| err::internal("a commit's final event needs an object body"))?;
        last.insert(
            crate::store::STATE_DELTA.into(),
            serde_json::to_value(&delta).map_err(|e| err::internal(e.to_string()))?,
        );
        let mut prev = self.head_hash;
        let mut events = Vec::with_capacity(self.events.len());
        for (i, p) in std::mem::take(&mut self.events).into_iter().enumerate() {
            let mut e = Event {
                id: self.rt.ids.next(),
                namespace: self.ns,
                sequence: self.first_seq + i as u64,
                runtime_instance: self.rt.instance,
                request_id: self.request_id,
                actor: self.actor,
                kind: p.kind,
                body: p.body,
                subjects: p.subjects,
                timestamp: self.now,
                previous_hash: prev,
                hash: Digest::ZERO,
            };
            e.hash = crate::core::events::event_hash(&e)?;
            prev = e.hash;
            events.push(e);
        }
        self.checkpoint(&events)?;
        Ok(events)
    }

    /// AEVC-EVT-0004: when this commit's events include a multiple of `checkpoint_interval`,
    /// stage a runtime-signed `journal_checkpoint` for the highest one. Every commit path
    /// (commands, denials, lease sweeps) goes through `finish_events`.
    fn checkpoint(&mut self, events: &[Event]) -> Result<(), ProtocolError> {
        let interval = self.rt.config.checkpoint_interval.max(1);
        let Some(e) = events.iter().rev().find(|e| e.sequence % interval == 0) else {
            return Ok(());
        };
        let cp = JournalCheckpoint {
            sequence: e.sequence,
            event_hash: e.hash,
            runtime_key: self.rt.signer.public_key(),
            runtime_instance: self.rt.instance,
            created_at: self.now,
        };
        let obj = self.object(ObjectKind::JournalCheckpoint, None, &cp, true)?;
        let ns = self.ns.to_string();
        self.put(
            records::CHECKPOINT,
            &ns,
            &records::CheckpointRecord {
                digest: obj.digest(),
                sequence: e.sequence,
            },
        )
    }

    pub fn into_batch(self, events: Vec<Event>) -> Result<WriteBatch, ProtocolError> {
        let mut aggregates = Vec::new();
        let mut deletes = Vec::new();
        for ((kind, key), body) in self.writes {
            let expected_version = self
                .reads
                .get(&(kind.clone(), key.clone()))
                .copied()
                .unwrap_or(0);
            if body.is_null() {
                // A row created and deleted within this commit never reaches the store.
                if expected_version > 0 {
                    deletes.push(crate::store::AggregateDelete {
                        kind,
                        key,
                        expected_version,
                    });
                }
            } else {
                aggregates.push(AggregatePut {
                    kind,
                    key,
                    expected_version,
                    body,
                });
            }
        }
        Ok(WriteBatch {
            aggregates,
            deletes,
            objects: self.objects,
            index: self.index,
            events,
            ..Default::default()
        })
    }
}
