//! Scenario Q (derived-index recovery), plan §16.5.

use std::sync::Arc;

use openaevc::crypto::SigningKey;
use openaevc::protocol::*;
use openaevc::store::{AggregateDelete, AggregatePut, Store, WriteBatch};
use openaevc_sdk::{OpenAevcClient, TypedClient};
use serde_json::{json, Value};

use super::full::Controlled;
use crate::ctx::{ensure, Check, Ctx};
use crate::target::Client;
use crate::CaseResult;

const STATES: [PackState; 4] = [
    PackState::Open,
    PackState::Sealed,
    PackState::Abandoned,
    PackState::Promoted,
];
const ROWS: &str = "derived.pack_status";

struct Who {
    ns: NamespaceId,
    key: Arc<SigningKey>,
    id: PrincipalId,
}

impl Who {
    /// A fresh client: an in-process client would keep a stopped runtime (and its lock) alive.
    fn client(&self, cx: &Ctx) -> Client {
        cx.client_for(self.ns, self.key.clone(), self.id)
    }
}

/// One complete listing (all pages, 3 per page): pack IDs, the answering index (`derived` or
/// `authoritative`) and whether any page reported the index stale.
async fn listing(
    c: &Client,
    state: PackState,
    authoritative: bool,
) -> Result<(Vec<String>, String, bool), String> {
    let (mut packs, mut after, mut stale) = (vec![], None, false);
    loop {
        let page = c
            .query(Query::ListChangePacks {
                state: Some(state),
                after,
                limit: Some(3),
                authoritative: Some(authoritative),
            })
            .await
            .c()?;
        stale |= page["index_stale"] == json!(true);
        packs.extend(
            page["packs"]
                .as_array()
                .ok_or("packs")?
                .iter()
                .filter_map(|p| p["pack"].as_str().map(str::to_owned)),
        );
        let index = page["index"].as_str().unwrap_or("").to_owned();
        match page["next"].as_str() {
            Some(n) => after = Some(n.to_owned()),
            None => return Ok((packs, index, stale)),
        }
    }
}

/// The authoritative listing of every state (the oracle).
async fn oracle(c: &Client) -> Result<Vec<Vec<String>>, String> {
    let mut out = vec![];
    for s in STATES {
        out.push(listing(c, s, true).await?.0);
    }
    Ok(out)
}

/// Every state's default listing equals `want`; returns the answering indexes.
async fn answers_equal(
    c: &Client,
    want: &[Vec<String>],
    when: &str,
) -> Result<Vec<String>, String> {
    let mut kinds = vec![];
    for (s, w) in STATES.iter().zip(want) {
        let (got, kind, _) = listing(c, *s, false).await?;
        ensure(
            &got == w,
            format!("{when}: {s:?} listing {got:?} != oracle {w:?}"),
        )?;
        kinds.push(kind);
    }
    Ok(kinds)
}

/// Authoritative state as a client sees it: the journal (sequence and hash of every event) and
/// every pack's record.
async fn authoritative(cx: &Ctx, c: &Client, packs: &[PackId]) -> Result<Value, String> {
    let journal: Vec<Value> = cx
        .events(c)
        .await?
        .iter()
        .map(|e| json!([e.sequence, e.hash]))
        .collect();
    let mut records = vec![];
    for p in packs {
        records.push(
            serde_json::to_value(c.get_change_pack(*p).await.c()?).map_err(|e| e.to_string())?,
        );
    }
    Ok(json!({"journal": journal, "packs": records}))
}

fn rows(store: &dyn Store, ns: &NamespaceId) -> Result<Vec<(String, Value)>, String> {
    Ok(store
        .list_aggregates(ROWS, &format!("{ns}/"))
        .c()?
        .into_iter()
        .map(|(k, r)| (k, r.body))
        .collect())
}

/// Scenario Q (rev 2): derived-index recovery. A Namespace with packs in every state; its
/// derived pack-status index is dropped, rebuilt, and corrupted (a forged row and a deleted
/// row) offline in the data root, with the implementation stopped. Every listing still equals
/// the authoritative oracle, the authoritative state (journal and pack records) is unchanged,
/// a forged row never authorises anything (INV-024), a rebuild is deterministic and repairs the
/// index, and tampering with an *authoritative* aggregate is refused at startup (§9.1.1) — a
/// rebuild does not repair it. Reuses MA-15 and MA-22.
pub async fn scenario_q(cx: &Ctx) -> CaseResult {
    let mut c = Controlled::new(cx, "derived-index recovery")?;
    let (who, packs) = {
        let cx1 = c.ctx(cx);
        let ns = cx1.namespace().await?;
        let mut packs = vec![];
        for i in 0..12 {
            let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
            match i % 4 {
                1 => {
                    ns.root.seal(p, 1).await.c()?;
                }
                2 => {
                    ns.root
                        .command(Command::AbandonChangePack {
                            pack: p,
                            expected_generation: 1,
                        })
                        .await
                        .c()?;
                }
                3 => {
                    cx1.finish(&ns.root, p, 1).await?;
                }
                _ => {}
            }
            packs.push(p);
        }
        (
            Who {
                ns: ns.id,
                key: ns.root_key.clone(),
                id: ns.root_id,
            },
            packs,
        )
    };
    let (want, before) = {
        let cx1 = c.ctx(cx);
        let root = who.client(cx1);
        let want = oracle(&root).await?;
        ensure(
            want.iter().all(|l| !l.is_empty()),
            format!("every state populated: {want:?}"),
        )?;
        let kinds = answers_equal(&root, &want, "populated").await?;
        ensure(
            kinds.iter().all(|k| k == "derived"),
            format!("served from the index: {kinds:?}"),
        )?;
        (want, authoritative(cx1, &root, &packs).await?)
    };

    // 1. Drop the index: listings fall back to the authoritative scan.
    c.stop().await?;
    {
        let store = c.store()?;
        ensure(
            openaevc::runtime::index_verify(&store, &who.ns)
                .c()?
                .is_empty(),
            "the populated index verifies",
        )?;
        openaevc::runtime::index_drop(&store, &who.ns).c()?;
        ensure(rows(&store, &who.ns)?.is_empty(), "the rows are gone")?;
    }
    c.start().await?;
    {
        let root = who.client(c.ctx(cx));
        let kinds = answers_equal(&root, &want, "after drop").await?;
        ensure(
            kinds.iter().all(|k| k == "authoritative"),
            format!("after drop: {kinds:?}"),
        )?;
    }

    // 2. Rebuild twice: identical rows, a verified index, derived answers equal the oracle.
    c.stop().await?;
    {
        let store = c.store()?;
        openaevc::runtime::index_rebuild(&store, &who.ns).c()?;
        let first = rows(&store, &who.ns)?;
        openaevc::runtime::index_rebuild(&store, &who.ns).c()?;
        ensure(
            first == rows(&store, &who.ns)?,
            "a rebuild is deterministic",
        )?;
        ensure(
            first.len() == packs.len(),
            format!("{} rows for {} packs", first.len(), packs.len()),
        )?;
        ensure(
            openaevc::runtime::index_verify(&store, &who.ns)
                .c()?
                .is_empty(),
            "rebuilt index verifies",
        )?;
    }
    c.start().await?;
    {
        let cx1 = c.ctx(cx);
        let root = who.client(cx1);
        let kinds = answers_equal(&root, &want, "after rebuild").await?;
        ensure(
            kinds.iter().all(|k| k == "derived"),
            format!("after rebuild: {kinds:?}"),
        )?;
        ensure(
            authoritative(cx1, &root, &packs).await? == before,
            "drop and rebuild left the authoritative state unchanged",
        )?;
    }

    // 3. Corrupt: a forged row claims an OPEN pack is SEALED; a PROMOTED pack's row is deleted.
    let open = packs[0];
    let promoted = packs[3];
    c.stop().await?;
    {
        let store = c.store()?;
        let all = store.list_aggregates(ROWS, &format!("{}/", who.ns)).c()?;
        let (gone, rec) = all
            .iter()
            .find(|(k, _)| k.ends_with(&promoted.to_string()))
            .ok_or("the promoted pack's row")?;
        store
            .commit(WriteBatch {
                aggregates: vec![AggregatePut {
                    kind: ROWS.into(),
                    key: format!("{}/SEALED/{open}", who.ns),
                    expected_version: 0,
                    body: json!({"generation": 1}),
                }],
                deletes: vec![AggregateDelete {
                    kind: ROWS.into(),
                    key: gone.clone(),
                    expected_version: rec.version,
                }],
                ..Default::default()
            })
            .c()?;
        let problems = openaevc::runtime::index_verify(&store, &who.ns).c()?;
        ensure(
            problems.iter().any(|p| p.starts_with("extra"))
                && problems.iter().any(|p| p.starts_with("missing")),
            format!("verify reports both corruptions: {problems:?}"),
        )?;
    }
    c.start().await?;
    let want = {
        let cx1 = c.ctx(cx);
        let root = who.client(cx1);
        // While corrupted, an answer never contains a pack the oracle does not list, and the
        // forged row is detected rather than served. A deleted row can hide its pack until the
        // rebuild: ADR 0030 guarantees content, not completeness, of a damaged index, and
        // `index verify` (above) reports the row as missing.
        for (s, w) in STATES.iter().zip(&want) {
            let (got, kind, stale) = listing(&root, *s, false).await?;
            ensure(
                got.iter().all(|p| w.contains(p)),
                format!("corrupted index: {s:?} listing {got:?} is not within the oracle {w:?}"),
            )?;
            if *s == PackState::Sealed {
                ensure(
                    !got.contains(&open.to_string()) && (stale || kind == "authoritative"),
                    format!("the forged row is detected, not served: {got:?} {kind} stale={stale}"),
                )?;
            }
            if *s == PackState::Promoted {
                println!(
                    "scenario.q: corrupted index hides {} of {} PROMOTED packs (index {kind}, stale {stale})",
                    w.len() - got.len(),
                    w.len()
                );
            }
        }
        ensure(
            authoritative(cx1, &root, &packs).await? == before,
            "corruption left the authoritative state unchanged",
        )?;
        // A corrupted index never authorises (INV-024): the OPEN pack it calls SEALED cannot
        // be promoted, and then seals, qualifies and promotes normally.
        let e = root.promote(open, 1).await;
        ensure(e.is_err(), "the forged SEALED row authorised a promotion")?;
        let code = e.err().map(|e| e.code);
        ensure(
            matches!(
                code,
                Some(ErrorCode::InvalidTransition | ErrorCode::NotQualified)
            ),
            format!("promoting an OPEN pack: {code:?}"),
        )?;
        cx1.finish(&root, open, 1).await?;
        oracle(&root).await?
    };

    // 4. Rebuild repairs it.
    c.stop().await?;
    {
        let store = c.store()?;
        openaevc::runtime::index_rebuild(&store, &who.ns).c()?;
        ensure(
            openaevc::runtime::index_verify(&store, &who.ns)
                .c()?
                .is_empty(),
            "repaired index verifies",
        )?;
    }
    c.start().await?;
    {
        let root = who.client(c.ctx(cx));
        let kinds = answers_equal(&root, &want, "after repair").await?;
        ensure(
            kinds.iter().all(|k| k == "derived"),
            format!("after repair: {kinds:?}"),
        )?;
    }

    // 5. Authoritative-aggregate tampering is detected at startup and is not "rebuilt".
    c.stop().await?;
    let key = format!("{}/{open}", who.ns);
    let body = c.read("pack", &key)?;
    let mut forged = body.clone();
    forged["state"] = json!("OPEN");
    c.tamper("pack", &key, Some(forged))?;
    c.start_refused("tampered pack aggregate").await?;
    openaevc::runtime::index_rebuild(&c.store()?, &who.ns).c()?;
    c.start_refused("tampered pack aggregate after an index rebuild")
        .await?;
    c.tamper("pack", &key, Some(body))?;
    // The rebuild above derived its rows from the tampered row; with the row restored, verify
    // reports the mismatch and another rebuild brings the answers back to the oracle.
    {
        let store = c.store()?;
        let problems = openaevc::runtime::index_verify(&store, &who.ns).c()?;
        ensure(
            !problems.is_empty(),
            "an index derived from tampered state disagrees with the restored state",
        )?;
        openaevc::runtime::index_rebuild(&store, &who.ns).c()?;
        ensure(
            openaevc::runtime::index_verify(&store, &who.ns)
                .c()?
                .is_empty(),
            "rebuilt from the restored state",
        )?;
    }
    c.start().await?;
    let root = who.client(c.ctx(cx));
    answers_equal(&root, &want, "restored").await.map(drop)
}
