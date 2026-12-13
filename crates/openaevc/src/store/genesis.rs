//! AEVC-REC-0006 (plan §9.1.1, ADR 0019): paged genesis. It brings a Namespace created before
//! v0.2 under state verification by committing the covered aggregate rows as found at migration:
//! `state.genesis.begin`, pages of at most `page_cap` `(kind, key, digest)` entries, then
//! `state.genesis.end`, all bound to the content-derived snapshot commitment of AEVC-REC-0005.
//!
//! Genesis makes later tampering detectable. It does not authenticate v0.1 aggregate history.
//! The same reader ([`replay`]) serves startup verification and crash resumption.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::core::{Clock, IdGenerator, IdGeneratorExt};
use crate::protocol::{
    err, Digest, ErrorCode, Event, JournalCheckpoint, NamespaceId, ObjectKind, ProtocolError,
    RuntimeInstanceId, Timestamp,
};
use crate::store::{
    aggregate_digest, event_delta, in_namespace, is_uncovered, snapshot_init, snapshot_step,
    AggregateDelete, AggregatePut, DeltaEntry, Result, StateMap, Store, WriteBatch, GENESIS,
    GENESIS_PAGE_CAP, STATE_DELTA,
};

pub const BEGIN: &str = "state.genesis.begin";
pub const PAGE: &str = "state.genesis.page";
pub const END: &str = "state.genesis.end";
/// The durable migration owner. Its kind is uncovered: it lives outside the source snapshot.
pub const OWNER_KIND: &str = "migration.owner";
pub const OWNER_KEY: &str = "state.genesis";

/// `state.genesis.begin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Begin {
    pub migration_id: String,
    pub snapshot_id: Digest,
    pub snapshot_root: Digest,
    /// Hash of the source journal's head event; `begin` is appended directly after it.
    pub source_journal_head: Digest,
    /// Digest of the Namespace's latest signed checkpoint; all-zero when it has none.
    pub source_checkpoint_digest: Digest,
    pub source_schema_version: u32,
    pub expected_count: u64,
    pub page_cap: u64,
}

/// `state.genesis.page`. Keys are `(kind, key)` pairs, the order the snapshot commits to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    pub migration_id: String,
    /// 0 for the first page.
    pub index: u64,
    pub first_key: (String, String),
    pub last_key: (String, String),
    pub entries: Vec<DeltaEntry>,
}

/// `state.genesis.end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub migration_id: String,
    pub count: u64,
    pub pages: u64,
    pub rolling_digest: Digest,
}

/// The durable owner of a migration in progress (plan §9.1.1 step 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub migration_id: String,
    pub pid: u32,
    pub host: String,
    pub started_at: Timestamp,
}

/// `SHA-256(canonical [snapshot_root, expected_count, source_journal_head,
/// source_checkpoint_digest, source_schema_version])`: it binds the snapshot's contents, never
/// only its row count.
pub fn snapshot_id(b: &Begin) -> Result<Digest> {
    let tuple = json!([
        b.snapshot_root,
        b.expected_count,
        b.source_journal_head,
        b.source_checkpoint_digest,
        b.source_schema_version
    ]);
    let bytes = crate::canonical::encode(&tuple).map_err(|e| err::internal(e.to_string()))?;
    Ok(crate::crypto::sha256(&bytes))
}

fn parse<T: DeserializeOwned>(ns: &NamespaceId, e: &Event) -> Result<T> {
    // Genesis events write no aggregates: their state delta must be empty.
    if event_delta(e)?.is_some_and(|d| !d.is_empty()) {
        return Err(err::integrity(format!(
            "{ns}: genesis event {} declares aggregate writes",
            e.sequence
        )));
    }
    serde_json::from_value(e.body.clone()).map_err(|_| {
        err::integrity(format!(
            "{ns}: event {} is a malformed {}",
            e.sequence, e.kind
        ))
    })
}

/// A paged genesis read back from the journal, page by page, with the checks of AEVC-REC-0006.
#[derive(Debug)]
pub(crate) struct Paged {
    pub begin: Begin,
    pub rolling: Digest,
    pub count: u64,
    pub pages: u64,
    pub last: Option<(String, String)>,
    map: Option<StateMap>,
}

impl Paged {
    fn new(begin: Begin, keep: bool) -> Self {
        Paged {
            begin,
            rolling: snapshot_init(),
            count: 0,
            pages: 0,
            last: None,
            map: keep.then(StateMap::new),
        }
    }

    fn begin(ns: &NamespaceId, e: &Event, keep: bool) -> Result<Self> {
        let b: Begin = parse(ns, e)?;
        let bad = |what: &str| {
            Err(err::integrity(format!(
                "{ns}: genesis begin at event {} {what}",
                e.sequence
            )))
        };
        if b.page_cap == 0 || b.page_cap > GENESIS_PAGE_CAP as u64 {
            return bad("has an invalid page cap");
        }
        if e.previous_hash != b.source_journal_head {
            return bad("is not anchored at its recorded source journal head");
        }
        if snapshot_id(&b)? != b.snapshot_id {
            return bad("has a snapshot ID that does not commit to its fields");
        }
        Ok(Paged::new(b, keep))
    }

    fn page(&mut self, ns: &NamespaceId, e: &Event) -> Result<()> {
        let p: Page = parse(ns, e)?;
        let bad = |what: String| {
            Err(err::integrity(format!(
                "{ns}: genesis page at event {} {what}",
                e.sequence
            )))
        };
        if p.migration_id != self.begin.migration_id {
            return bad(format!(
                "belongs to migration {}, not {}",
                p.migration_id, self.begin.migration_id
            ));
        }
        if p.index != self.pages {
            return bad(format!(
                "has index {} where {} was expected (duplicate or out of order)",
                p.index, self.pages
            ));
        }
        let key = |d: &DeltaEntry| (d.kind.clone(), d.key.clone());
        match (p.entries.first(), p.entries.last()) {
            (Some(f), Some(l)) if p.entries.len() as u64 <= self.begin.page_cap => {
                if key(f) != p.first_key || key(l) != p.last_key {
                    return bad("has first/last keys that differ from its entries".into());
                }
            }
            _ => return bad("is empty or exceeds the page cap".into()),
        }
        for d in &p.entries {
            if d.deleted || is_uncovered(&d.kind) || !in_namespace(ns, &d.key) {
                return bad(format!(
                    "lists {}/{}, which is not a covered row of the Namespace",
                    d.kind, d.key
                ));
            }
            let k = key(d);
            if self.last.as_ref().is_some_and(|l| &k <= l) {
                return bad(format!("repeats or reorders {}/{}", d.kind, d.key));
            }
            self.rolling = snapshot_step(self.rolling, d);
            self.count += 1;
            if let Some(m) = self.map.as_mut() {
                m.insert(k.clone(), d.digest);
            }
            self.last = Some(k);
        }
        self.pages += 1;
        Ok(())
    }

    fn end(self, ns: &NamespaceId, e: &Event) -> Result<StateMap> {
        let x: End = parse(ns, e)?;
        let bad = |what: &str| {
            Err(err::integrity(format!(
                "{ns}: genesis end at event {} {what}",
                e.sequence
            )))
        };
        if x.migration_id != self.begin.migration_id {
            return bad("belongs to another migration");
        }
        if x.count != self.count || x.count != self.begin.expected_count {
            return bad("does not match the expected row count");
        }
        if x.pages != self.pages {
            return bad("does not match the page count");
        }
        if x.rolling_digest != self.rolling || self.rolling != self.begin.snapshot_root {
            return bad("does not commit to the snapshot root");
        }
        Ok(self.map.unwrap_or_default())
    }
}

/// Where a Namespace's journal stands with respect to genesis.
#[derive(Debug)]
pub(crate) enum Genesis {
    /// No genesis: created before v0.2 and not migrated. Unverified, never "verified".
    None,
    /// Genesis (marker or paged) plus every later state delta; the map is empty unless kept.
    Complete(StateMap),
    /// `begin` without `end`: a migration in progress or interrupted.
    Open(Box<Paged>),
}

/// Applies one event's state delta to the replayed state (AEVC-REC-0005).
fn apply(ns: &NamespaceId, e: &Event, m: &mut StateMap) -> Result<()> {
    for d in event_delta(e)?.unwrap_or_default() {
        if !in_namespace(ns, &d.key) {
            return Err(err::integrity(format!(
                "{ns}: event {} declares a write outside the Namespace",
                e.sequence
            )));
        }
        if d.deleted {
            if m.remove(&(d.kind.clone(), d.key.clone())).is_none() {
                return Err(err::integrity(format!(
                    "{ns}: event {} deletes {}/{}, which no earlier delta wrote",
                    e.sequence, d.kind, d.key
                )));
            }
        } else {
            m.insert((d.kind, d.key), d.digest);
        }
    }
    Ok(())
}

/// Reads a Namespace journal once: the new-root marker or the paged genesis, then (when `keep`)
/// every later state delta into the expected `(kind, key) -> digest` map. Deltas before genesis
/// are not replayed: genesis commits to the rows they produced.
pub(crate) fn replay(store: &dyn Store, ns: &NamespaceId, keep: bool) -> Result<Genesis> {
    let mut state: Option<StateMap> = None;
    let mut open: Option<Paged> = None;
    let mut seq = 0;
    loop {
        let events = store.read_events(ns, seq, 1000)?;
        let Some(last) = events.last() else { break };
        seq = last.sequence;
        for e in &events {
            if let Some(g) = e.body.get(GENESIS) {
                if e.sequence != 1 || *g != crate::store::empty_genesis() {
                    return Err(err::integrity(format!(
                        "{ns}: event {} carries a genesis marker that is not the empty genesis \
                         of the first event",
                        e.sequence
                    )));
                }
                state = Some(StateMap::new());
            }
            match e.kind.as_str() {
                BEGIN => {
                    if state.is_some() || open.is_some() {
                        return Err(err::integrity(format!(
                            "{ns}: event {} begins a second genesis",
                            e.sequence
                        )));
                    }
                    open = Some(Paged::begin(ns, e, keep)?);
                    continue;
                }
                PAGE => {
                    open.as_mut()
                        .ok_or_else(|| {
                            err::integrity(format!(
                                "{ns}: genesis page at event {} has no begin",
                                e.sequence
                            ))
                        })?
                        .page(ns, e)?;
                    continue;
                }
                END => {
                    let p = open.take().ok_or_else(|| {
                        err::integrity(format!(
                            "{ns}: genesis end at event {} has no begin",
                            e.sequence
                        ))
                    })?;
                    state = Some(p.end(ns, e)?);
                    continue;
                }
                _ if open.is_some() => {
                    return Err(err::integrity(format!(
                        "{ns}: event {} interrupts the genesis pages",
                        e.sequence
                    )));
                }
                _ => {}
            }
            if keep {
                if let Some(m) = state.as_mut() {
                    apply(ns, e, m)?;
                }
            }
        }
    }
    Ok(match (state, open) {
        (_, Some(p)) => Genesis::Open(Box::new(p)),
        (Some(m), None) => Genesis::Complete(m),
        (None, None) => Genesis::None,
    })
}

/// Covered source rows of `ns` strictly after `after`, at most `limit`, as genesis entries.
fn source_page(
    store: &dyn Store,
    ns: &NamespaceId,
    after: Option<&(String, String)>,
    limit: usize,
) -> Result<Vec<DeltaEntry>> {
    let mut out = Vec::new();
    let after = after.map(|(k, key)| (k.as_str(), key.as_str()));
    store.visit_namespace_aggregates_from(ns, after, &mut |kind, key, rec| {
        if is_uncovered(&kind) {
            return Ok(true);
        }
        out.push(DeltaEntry {
            digest: aggregate_digest(&rec.body)?,
            kind,
            key,
            deleted: false,
        });
        Ok(out.len() < limit)
    })?;
    Ok(out)
}

/// One streaming pass over the covered source rows: `(snapshot_root, count)`.
fn source_snapshot(store: &dyn Store, ns: &NamespaceId) -> Result<(Digest, u64)> {
    let (mut root, mut n) = (snapshot_init(), 0u64);
    store.visit_namespace_aggregates(ns, &mut |kind, key, rec| {
        if !is_uncovered(&kind) {
            let d = DeltaEntry {
                digest: aggregate_digest(&rec.body)?,
                kind,
                key,
                deleted: false,
            };
            root = snapshot_step(root, &d);
            n += 1;
        }
        Ok(())
    })?;
    Ok((root, n))
}

/// The Namespace's latest checkpoint, checked against the journal (signatures are verified
/// when the object loads). The runtime re-checks the signing key at startup.
fn checkpoint(store: &dyn Store, ns: &NamespaceId) -> Result<Digest> {
    let Some(rec) = store.get_aggregate("checkpoint", &ns.to_string())? else {
        return Ok(Digest::ZERO);
    };
    let bad = |what: &str| err::integrity(format!("{ns}: checkpoint {what}"));
    let digest: Digest = rec
        .body
        .get("digest")
        .and_then(|d| serde_json::from_value(d.clone()).ok())
        .ok_or_else(|| bad("record is malformed"))?;
    let obj = store
        .get_object(&digest)?
        .ok_or_else(|| bad("object is missing"))?;
    if obj.kind() != ObjectKind::JournalCheckpoint {
        return Err(bad("record points at another object kind"));
    }
    let cp: JournalCheckpoint = obj.body().map_err(|_| bad("object is malformed"))?;
    let at = store.read_events(ns, cp.sequence.saturating_sub(1), 1)?;
    let rehashed = at
        .first()
        .map(crate::core::events::event_hash)
        .transpose()?;
    if at.first().map(|e| (e.sequence, e.hash)) != Some((cp.sequence, cp.event_hash))
        || rehashed != Some(cp.event_hash)
    {
        return Err(bad("does not match the journal"));
    }
    Ok(digest)
}

/// Namespaces that need genesis, each with the journal head the operator must record: the
/// current head, or for an interrupted migration the head its `begin` recorded.
pub fn pending(store: &dyn Store) -> Result<Vec<(NamespaceId, Digest)>> {
    let mut out = vec![];
    for ns in store.namespaces()? {
        match replay(store, &ns, false)? {
            Genesis::Complete(_) => {}
            Genesis::Open(p) => out.push((ns, p.begin.source_journal_head)),
            Genesis::None => {
                let (_, head) = store
                    .journal_head(&ns)?
                    .ok_or_else(|| err::integrity(format!("{ns}: journal has no head")))?;
                out.push((ns, head));
            }
        }
    }
    Ok(out)
}

/// The owner of a migration in progress or interrupted, if any.
pub fn owner(store: &dyn Store) -> Result<Option<Owner>> {
    store
        .get_aggregate(OWNER_KIND, OWNER_KEY)?
        .map(|r| r.decode())
        .transpose()
}

/// Operator inputs of a migration (plan §9.1.1 step 2).
#[derive(Debug, Clone)]
pub struct Options {
    /// The pre-migration backup the operator confirmed; it must exist and be readable.
    pub backup_confirmed: PathBuf,
    /// The externally anchored or operator-recorded journal head of every Namespace to migrate.
    pub recorded_heads: BTreeMap<NamespaceId, Digest>,
    /// Explicit approval to take over this interrupted migration (its stale owner).
    pub take_over: Option<String>,
    pub page_cap: usize,
    pub source_schema_version: u32,
    pub host: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NamespaceReport {
    pub namespace: NamespaceId,
    pub count: u64,
    pub pages: u64,
    /// Pages already committed by the interrupted run this one resumed (0 for a fresh start).
    pub resumed_after_pages: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub migration_id: String,
    pub namespaces: Vec<NamespaceReport>,
}

fn restore(ns: &NamespaceId, what: &str) -> ProtocolError {
    err::integrity(format!(
        "{ns}: {what}; the root keeps refusing service: restore the confirmed backup"
    ))
}

/// The next event of `ns` written by an offline tool: hash-chained to the current head, carrying
/// the state delta of `puts`.
#[allow(clippy::too_many_arguments)]
fn offline_event(
    store: &dyn Store,
    ids: &dyn IdGenerator,
    clock: &dyn Clock,
    instance: RuntimeInstanceId,
    ns: &NamespaceId,
    kind: &str,
    mut body: Value,
    puts: &[AggregatePut],
) -> Result<Event> {
    let delta = crate::store::state_delta(
        puts.iter()
            .map(|p| (p.kind.as_str(), p.key.as_str(), Some(&p.body))),
    )?;
    if let Value::Object(m) = &mut body {
        m.insert(
            STATE_DELTA.into(),
            serde_json::to_value(delta).map_err(|e| err::internal(e.to_string()))?,
        );
    }
    let (seq, head) = store.journal_head(ns)?.unwrap_or((0, Digest::ZERO));
    let mut e = Event {
        id: ids.next(),
        namespace: *ns,
        sequence: seq + 1,
        runtime_instance: instance,
        request_id: None,
        actor: None,
        kind: kind.into(),
        body,
        subjects: vec![],
        timestamp: clock.now(),
        previous_hash: head,
        hash: Digest::ZERO,
    };
    e.hash = crate::core::events::event_hash(&e)?;
    Ok(e)
}

/// Commits `puts` with one offline-written event declaring them (offline migrations after
/// genesis, e.g. reserved-prefix retirement).
#[allow(clippy::too_many_arguments)]
pub fn append(
    store: &dyn Store,
    ids: &dyn IdGenerator,
    clock: &dyn Clock,
    instance: RuntimeInstanceId,
    ns: &NamespaceId,
    kind: &str,
    body: Value,
    puts: Vec<AggregatePut>,
) -> Result<Event> {
    let e = offline_event(store, ids, clock, instance, ns, kind, body, &puts)?;
    store.commit(WriteBatch {
        aggregates: puts,
        events: vec![e.clone()],
        ..Default::default()
    })?;
    Ok(e)
}

/// The operator-confirmed backup must exist and be readable (plan §9.1.1 step 2).
pub fn check_backup(path: &std::path::Path) -> Result<()> {
    std::fs::read_dir(path)
        .map(|_| ())
        .or_else(|_| std::fs::File::open(path).map(|_| ()))
        .map_err(|_| err::invalid("the confirmed backup does not exist or is not readable"))
}

struct Writer<'a> {
    store: &'a dyn Store,
    ids: &'a dyn IdGenerator,
    clock: &'a dyn Clock,
    instance: RuntimeInstanceId,
}

impl Writer<'_> {
    /// The next event of `ns`, hash-chained to the current head, with an empty state delta.
    fn event<T: Serialize>(&self, ns: &NamespaceId, kind: &str, body: &T) -> Result<Event> {
        let body = serde_json::to_value(body).map_err(|e| err::internal(e.to_string()))?;
        offline_event(
            self.store,
            self.ids,
            self.clock,
            self.instance,
            ns,
            kind,
            body,
            &[],
        )
    }

    fn commit(&self, e: Event) -> Result<()> {
        self.store.commit(WriteBatch {
            events: vec![e],
            ..Default::default()
        })
    }

    /// Writes (or resumes) the paged genesis of one Namespace, one page per transaction.
    fn namespace(&self, ns: &NamespaceId, id: &str, opts: &Options) -> Result<NamespaceReport> {
        let (root, count) = source_snapshot(self.store, ns)?;
        let mut run = match replay(self.store, ns, false)? {
            Genesis::Complete(_) => return Err(err::internal(format!("{ns} already has genesis"))),
            Genesis::Open(p) => {
                if p.begin.migration_id != id {
                    return Err(restore(
                        ns,
                        &format!(
                            "its genesis belongs to migration {}, not {id}",
                            p.begin.migration_id
                        ),
                    ));
                }
                if (root, count) != (p.begin.snapshot_root, p.begin.expected_count) {
                    return Err(restore(ns, "the source rows changed since genesis began"));
                }
                self.recheck(ns)?;
                *p
            }
            Genesis::None => {
                let (_, head) = self
                    .store
                    .journal_head(ns)?
                    .ok_or_else(|| err::integrity(format!("{ns}: journal has no head")))?;
                let mut b = Begin {
                    migration_id: id.to_owned(),
                    snapshot_id: Digest::ZERO,
                    snapshot_root: root,
                    source_journal_head: head,
                    source_checkpoint_digest: checkpoint(self.store, ns)?,
                    source_schema_version: opts.source_schema_version,
                    expected_count: count,
                    page_cap: opts.page_cap as u64,
                };
                b.snapshot_id = snapshot_id(&b)?;
                let e = self.event(ns, BEGIN, &b)?;
                let run = Paged::begin(ns, &e, false)?;
                self.commit(e)?;
                run
            }
        };
        let resumed = run.pages;
        let cap = run.begin.page_cap as usize;
        loop {
            let entries = source_page(self.store, ns, run.last.as_ref(), cap)?;
            let (Some(f), Some(l)) = (entries.first(), entries.last()) else {
                break;
            };
            let page = Page {
                migration_id: id.to_owned(),
                index: run.pages,
                first_key: (f.kind.clone(), f.key.clone()),
                last_key: (l.kind.clone(), l.key.clone()),
                entries,
            };
            let e = self.event(ns, PAGE, &page)?;
            // The writer applies the verifier's own checks before anything is committed.
            run.page(ns, &e)?;
            self.commit(e)?;
        }
        if run.count != run.begin.expected_count || run.rolling != run.begin.snapshot_root {
            return Err(restore(
                ns,
                "the pages do not commit to the snapshot root (rows changed during migration)",
            ));
        }
        let (pages, total) = (run.pages, run.count);
        let e = self.event(
            ns,
            END,
            &End {
                migration_id: id.to_owned(),
                count: total,
                pages,
                rolling_digest: run.rolling,
            },
        )?;
        run.end(ns, &e)?;
        self.commit(e)?;
        Ok(NamespaceReport {
            namespace: *ns,
            count: total,
            pages,
            resumed_after_pages: resumed,
        })
    }

    /// On resumption, every committed page must still match the source rows it lists.
    fn recheck(&self, ns: &NamespaceId) -> Result<()> {
        let mut after: Option<(String, String)> = None;
        let mut seq = 0;
        loop {
            let events = self.store.read_events(ns, seq, 1000)?;
            let Some(last) = events.last() else {
                return Ok(());
            };
            seq = last.sequence;
            for e in events.iter().filter(|e| e.kind == PAGE) {
                let p: Page = parse(ns, e)?;
                if source_page(self.store, ns, after.as_ref(), p.entries.len())? != p.entries {
                    return Err(restore(
                        ns,
                        &format!("rows of committed genesis page {} changed", p.index),
                    ));
                }
                after = Some(p.last_key);
            }
        }
    }
}

/// Runs (or, with `take_over`, resumes) the paged-genesis migration of every Namespace without
/// genesis, then verifies each one in full before releasing the owner. Every precondition is
/// checked before anything is written; any later failure leaves the owner row in place, so the
/// runtime keeps refusing service until the root is restored from the backup.
pub fn migrate(
    store: &dyn Store,
    ids: &dyn IdGenerator,
    clock: &dyn Clock,
    opts: &Options,
) -> Result<Report> {
    if opts.page_cap == 0 || opts.page_cap > GENESIS_PAGE_CAP {
        return Err(err::invalid(format!(
            "page cap must be between 1 and {GENESIS_PAGE_CAP}"
        )));
    }
    let current = owner(store)?;
    let migration_id = match (&current, &opts.take_over) {
        (Some(o), Some(t)) if &o.migration_id == t => o.migration_id.clone(),
        (Some(o), _) => {
            return Err(ProtocolError::new(
                ErrorCode::RecoveryRequired,
                format!(
                    "migration {} (pid {} on {}, started {}) was interrupted; take it over \
                     explicitly once that process is gone, or restore the backup",
                    o.migration_id, o.pid, o.host, o.started_at
                ),
            ))
        }
        (None, Some(t)) => {
            return Err(err::invalid(format!(
                "there is no migration {t} to take over"
            )))
        }
        (None, None) => {
            let b = ids.next_bytes();
            b.iter().map(|x| format!("{x:02x}")).collect()
        }
    };
    // Trust preconditions (plan §9.1.1 step 2), all before the first write.
    check_backup(&opts.backup_confirmed)?;
    let report = store.verify_integrity()?;
    if let Some(p) = report.problems.first() {
        return Err(err::integrity(format!(
            "the source root fails integrity verification; no genesis is written: {p}"
        )));
    }
    let targets = pending(store)?;
    for (ns, head) in &targets {
        match opts.recorded_heads.get(ns) {
            Some(h) if h == head => {}
            Some(_) => {
                return Err(err::invalid(format!(
                    "{ns}: the journal head differs from the recorded head"
                )))
            }
            None => return Err(err::invalid(format!("{ns}: no recorded journal head"))),
        }
        checkpoint(store, ns)?;
    }
    if let Some(ns) = opts
        .recorded_heads
        .keys()
        .find(|ns| !targets.iter().any(|(t, _)| t == *ns))
    {
        return Err(err::invalid(format!("{ns} needs no migration")));
    }
    if current.is_none() {
        let o = Owner {
            migration_id: migration_id.clone(),
            pid: std::process::id(),
            host: opts.host.clone(),
            started_at: clock.now(),
        };
        store.commit(WriteBatch {
            aggregates: vec![AggregatePut {
                kind: OWNER_KIND.into(),
                key: OWNER_KEY.into(),
                expected_version: 0,
                body: serde_json::to_value(&o).map_err(|e| err::internal(e.to_string()))?,
            }],
            ..Default::default()
        })?;
    }
    let w = Writer {
        store,
        ids,
        clock,
        instance: ids.next(),
    };
    let mut namespaces = vec![];
    for (ns, _) in &targets {
        namespaces.push(w.namespace(ns, &migration_id, opts)?);
    }
    // VALIDATING: full state verification of every migrated Namespace before service resumes.
    for (ns, _) in &targets {
        if let Some(p) = crate::store::verify_state(store, ns)?.first() {
            return Err(restore(
                ns,
                &format!(
                    "state verification failed: aggregate {}/{} {}",
                    p.kind,
                    p.key,
                    p.problem.as_str()
                ),
            ));
        }
    }
    let version = store
        .get_aggregate(OWNER_KIND, OWNER_KEY)?
        .map(|r| r.version)
        .ok_or_else(|| err::internal("the migration owner row disappeared"))?;
    store.commit(WriteBatch {
        deletes: vec![AggregateDelete {
            kind: OWNER_KIND.into(),
            key: OWNER_KEY.into(),
            expected_version: version,
        }],
        ..Default::default()
    })?;
    Ok(Report {
        migration_id,
        namespaces,
    })
}
