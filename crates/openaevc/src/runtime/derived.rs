//! First derived (layer-3) index: ChangePacks by state (ADR 0030; plan §9.1–9.3).
//!
//! Rows live under the reserved `derived.` aggregate kinds, which are outside the state
//! commitment: they are disposable and rebuildable from the authoritative pack aggregates,
//! and nothing that authorizes (commands, policy, promotion) ever reads them (INV-024).
//! They are maintained eagerly, in the same commit as the pack change, but only while the
//! Namespace's descriptor says `CURRENT` for this algorithm version. Queries cross-check every
//! row against the authoritative pack, so a stale or corrupted index can hide or delay a
//! listing but never change an answer's content.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::protocol::{err, ChangePack, NamespaceId, PackId, PackState, ProtocolError};
use crate::runtime::records;
use crate::runtime::tx::Tx;
use crate::runtime::Result;

pub(crate) const PACK_STATUS: &str = "derived.pack_status";
pub(crate) const META: &str = "derived.meta";
pub(crate) const ALGORITHM_VERSION: u32 = 1;

/// Projection descriptor (plan §9.2), key `{ns}/pack_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Descriptor {
    pub schema_version: u32,
    pub algorithm_version: u32,
    /// Increments in every commit that changes an index row; cursors carry it (MA-21).
    pub change_counter: u64,
    pub status: String,
}

impl Descriptor {
    pub fn current(change_counter: u64) -> Self {
        Descriptor {
            schema_version: 1,
            algorithm_version: ALGORITHM_VERSION,
            change_counter,
            status: "CURRENT".into(),
        }
    }

    fn usable(&self) -> bool {
        self.status == "CURRENT" && self.algorithm_version == ALGORITHM_VERSION
    }
}

pub fn meta_key(ns: &NamespaceId) -> String {
    format!("{ns}/pack_status")
}

fn state_name(s: PackState) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

pub fn row_key(ns: &NamespaceId, state: PackState, pack: PackId) -> String {
    format!("{ns}/{}/{pack}", state_name(state))
}

/// The index rows a set of packs implies: `(key, value)`, deterministic (rebuild oracle).
pub fn rows_for<'a>(
    ns: &NamespaceId,
    packs: impl IntoIterator<Item = &'a ChangePack>,
) -> Vec<(String, Value)> {
    let mut rows: Vec<(String, Value)> = packs
        .into_iter()
        .map(|p| {
            (
                row_key(ns, p.state, p.id),
                json!({"generation": p.generation}),
            )
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

/// Brings the index in line with this commit's pack writes (called while finishing events).
pub(crate) fn maintain(tx: &mut Tx<'_>) -> Result<()> {
    let pack_writes = tx.staged(records::PACK);
    if pack_writes.is_empty() {
        return Ok(());
    }
    let mkey = meta_key(&tx.ns);
    let Some(mut d) = tx.peek::<Descriptor>(META, &mkey)? else {
        return Ok(());
    };
    if !d.usable() {
        return Ok(());
    }
    let mut changed = false;
    for (key, body) in pack_writes {
        let new: ChangePack =
            serde_json::from_value(body).map_err(|e| err::internal(format!("pack decode: {e}")))?;
        let old: Option<ChangePack> = tx
            .rt
            .store
            .get_aggregate(records::PACK, &key)?
            .map(|r| r.decode())
            .transpose()?;
        if let Some(o) = &old {
            if o.state == new.state && o.generation == new.generation {
                continue;
            }
            if o.state != new.state {
                let k = row_key(&tx.ns, o.state, o.id);
                // A missing row (dropped or corrupted index) is not an error here.
                if tx.peek::<Value>(PACK_STATUS, &k)?.is_some() {
                    tx.delete(PACK_STATUS, &k)?;
                }
            }
        }
        let k = row_key(&tx.ns, new.state, new.id);
        tx.put(PACK_STATUS, &k, &json!({"generation": new.generation}))?;
        changed = true;
    }
    if changed {
        d.change_counter += 1;
        tx.put(META, &mkey, &d)?;
    }
    Ok(())
}

fn conflict(msg: &str) -> ProtocolError {
    err::conflict(format!("{msg}; restart the listing"))
}

/// `ListChangePacks`: the index when usable for a state listing, the authoritative scan otherwise.
pub(crate) fn list(
    tx: &Tx<'_>,
    state: Option<PackState>,
    after: Option<String>,
    limit: Option<u32>,
    authoritative: bool,
) -> Result<Value> {
    let limit = limit
        .unwrap_or(tx.rt.config.max_page)
        .clamp(1, tx.rt.config.max_page) as usize;
    let d: Option<Descriptor> = tx.peek(META, &meta_key(&tx.ns))?;
    let entry =
        |p: &ChangePack| json!({"pack": p.id, "state": p.state, "generation": p.generation});
    if let (Some(state), Some(d), false) = (state, d.filter(Descriptor::usable), authoritative) {
        let mut cursor = None;
        if let Some(a) = &after {
            let mut it = a.splitn(3, ':');
            let (Some("d"), Some(n), Some(pack)) = (it.next(), it.next(), it.next()) else {
                return Err(err::invalid("cursor does not belong to an indexed listing"));
            };
            if n.parse::<u64>().ok() != Some(d.change_counter) {
                return Err(conflict("the listing changed since this cursor was issued"));
            }
            cursor = Some(pack.to_owned());
        }
        let prefix = format!("{}/{}/", tx.ns, state_name(state));
        let after_key = cursor.map(|p| format!("{prefix}{p}"));
        let page =
            tx.rt
                .store
                .list_aggregates_page(PACK_STATUS, &prefix, after_key.as_deref(), limit)?;
        let mut packs = Vec::new();
        let mut stale = false;
        for (key, _) in &page {
            let id = key.rsplit('/').next().unwrap_or_default();
            let auth: Option<ChangePack> = tx.peek(records::PACK, &format!("{}/{id}", tx.ns))?;
            match auth {
                Some(p) if p.state == state => packs.push(entry(&p)),
                _ => stale = true,
            }
        }
        let next = (page.len() == limit)
            .then(|| page.last())
            .flatten()
            .and_then(|(k, _)| k.rsplit('/').next())
            .map(|p| format!("d:{}:{p}", d.change_counter));
        return Ok(json!({
            "packs": packs, "next": next, "index": "derived", "index_stale": stale,
            "scanned": page.len(), "source_seq": tx.head_seq(),
        }));
    }
    // Authoritative: every pack, filtered and ordered by ID; the snapshot is the journal head.
    let head = tx.head_seq();
    let mut cursor = None;
    if let Some(a) = &after {
        let mut it = a.splitn(3, ':');
        let (Some("a"), Some(n), Some(pack)) = (it.next(), it.next(), it.next()) else {
            return Err(err::invalid(
                "cursor does not belong to an authoritative listing",
            ));
        };
        if n.parse::<u64>().ok() != Some(head) {
            return Err(conflict(
                "the Namespace changed since this cursor was issued",
            ));
        }
        cursor = Some(pack.to_owned());
    }
    let all: Vec<(String, ChangePack)> = tx.peek_list(records::PACK, &format!("{}/", tx.ns))?;
    let scanned = all.len();
    let rest: Vec<&ChangePack> = all
        .iter()
        .map(|(_, p)| p)
        .filter(|p| state.is_none_or(|s| p.state == s))
        .filter(|p| {
            cursor
                .as_deref()
                .is_none_or(|c| p.id.to_string().as_str() > c)
        })
        .collect();
    let page = &rest[..limit.min(rest.len())];
    let next = (rest.len() > page.len())
        .then(|| page.last())
        .flatten()
        .map(|p| format!("a:{head}:{}", p.id));
    Ok(json!({
        "packs": page.iter().map(|p| entry(p)).collect::<Vec<_>>(), "next": next,
        "index": "authoritative", "index_stale": false, "scanned": scanned, "source_seq": head,
    }))
}

// ---------------------------------------------------------------------------------------------
// Operator workflows (offline, on a data root no daemon holds): status, verify, rebuild, drop.

use crate::store::{AggregateDelete, AggregatePut, Store, WriteBatch};

fn packs_of(store: &dyn Store, ns: &NamespaceId) -> Result<Vec<ChangePack>> {
    store
        .list_aggregates(records::PACK, &format!("{ns}/"))?
        .into_iter()
        .map(|(_, r)| r.decode())
        .collect()
}

fn rows_of(
    store: &dyn Store,
    ns: &NamespaceId,
) -> Result<Vec<(String, crate::store::AggregateRecord)>> {
    store.list_aggregates(PACK_STATUS, &format!("{ns}/"))
}

/// `{descriptor, rows}` of one Namespace's pack index.
pub fn index_status(store: &dyn Store, ns: &NamespaceId) -> Result<Value> {
    let d = store.get_aggregate(META, &meta_key(ns))?.map(|r| r.body);
    Ok(json!({"namespace": ns, "descriptor": d, "rows": rows_of(store, ns)?.len()}))
}

/// Differences between the index and an oracle built from the authoritative packs; empty when
/// the index is complete and exact. An absent or non-current descriptor is reported too.
pub fn index_verify(store: &dyn Store, ns: &NamespaceId) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    match store.get_aggregate(META, &meta_key(ns))? {
        None => problems.push("no descriptor: queries use the authoritative scan".to_owned()),
        Some(r) => {
            let d: Descriptor = r.decode()?;
            if !d.usable() {
                problems.push(format!("descriptor not usable: {d:?}"));
            }
        }
    }
    let packs = packs_of(store, ns)?;
    let want: std::collections::BTreeMap<String, Value> =
        rows_for(ns, &packs).into_iter().collect();
    let have: std::collections::BTreeMap<String, Value> = rows_of(store, ns)?
        .into_iter()
        .map(|(k, r)| (k, r.body))
        .collect();
    for (k, v) in &want {
        match have.get(k) {
            None => problems.push(format!("missing {k}")),
            Some(h) if h != v => problems.push(format!("modified {k}")),
            Some(_) => {}
        }
    }
    problems.extend(
        have.keys()
            .filter(|k| !want.contains_key(*k))
            .map(|k| format!("extra {k}")),
    );
    Ok(problems)
}

/// Rebuilds one Namespace's index from the authoritative packs in a single atomic commit, so
/// an interruption leaves the previous index (MA-22). Deterministic: the same packs always give
/// the same rows (MA-24). Bumps the change counter, invalidating outstanding cursors.
pub fn index_rebuild(store: &dyn Store, ns: &NamespaceId) -> Result<()> {
    let packs = packs_of(store, ns)?;
    let want = rows_for(ns, &packs);
    let have: std::collections::BTreeMap<String, u64> = rows_of(store, ns)?
        .into_iter()
        .map(|(k, r)| (k, r.version))
        .collect();
    let meta = store.get_aggregate(META, &meta_key(ns))?;
    let counter = match &meta {
        Some(r) => r
            .decode::<Descriptor>()
            .map(|d| d.change_counter + 1)
            .unwrap_or(1),
        None => 1,
    };
    let mut b = WriteBatch::default();
    for (k, v) in &want {
        b.aggregates.push(AggregatePut {
            kind: PACK_STATUS.into(),
            key: k.clone(),
            expected_version: have.get(k).copied().unwrap_or(0),
            body: v.clone(),
        });
    }
    let wanted: std::collections::BTreeSet<&String> = want.iter().map(|(k, _)| k).collect();
    for (k, version) in &have {
        if !wanted.contains(k) {
            b.deletes.push(AggregateDelete {
                kind: PACK_STATUS.into(),
                key: k.clone(),
                expected_version: *version,
            });
        }
    }
    b.aggregates.push(AggregatePut {
        kind: META.into(),
        key: meta_key(ns),
        expected_version: meta.map_or(0, |r| r.version),
        body: serde_json::to_value(Descriptor::current(counter))
            .map_err(|e| err::internal(e.to_string()))?,
    });
    store.commit(b)
}

/// Removes one Namespace's index and descriptor; queries fall back to the authoritative scan.
pub fn index_drop(store: &dyn Store, ns: &NamespaceId) -> Result<()> {
    let mut b = WriteBatch::default();
    for (k, r) in rows_of(store, ns)? {
        b.deletes.push(AggregateDelete {
            kind: PACK_STATUS.into(),
            key: k,
            expected_version: r.version,
        });
    }
    if let Some(r) = store.get_aggregate(META, &meta_key(ns))? {
        b.deletes.push(AggregateDelete {
            kind: META.into(),
            key: meta_key(ns),
            expected_version: r.version,
        });
    }
    if b.is_empty() {
        return Ok(());
    }
    store.commit(b)
}
