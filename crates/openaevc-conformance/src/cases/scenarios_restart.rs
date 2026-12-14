//! Scenario F (rev 2): crash and retry at every §5.7 commit point, against an oracle.

use std::path::PathBuf;
use std::sync::Arc;

use openaevc::crypto::SigningKey;
use openaevc::protocol::*;
use openaevc::store::{SqliteOptions, SqliteStore};
use openaevc_sdk::{OpenAevcClient, TypedClient};
use serde_json::{json, Value};

use crate::ctx::{ensure, expect_code, kv_set, Check, Ctx};
use crate::lifecycle::Lifecycle;
use crate::target::{Client, Identity, Target};
use crate::CaseResult;

/// The runtime under test and a way to crash and restart it on the same data root.
pub(super) enum Rig<'a> {
    /// In-process over SQLite: the runtime is dropped and reopened (a process restart at the
    /// commit boundary; crashes *inside* a commit are the testkit's `crash_points`).
    Local {
        dir: tempfile::TempDir,
        id: Box<Identity>,
        ext: Option<PathBuf>,
        cx: Option<Box<Ctx>>,
    },
    /// A daemon under the harness's lifecycle controller: SIGKILL and restart.
    Remote { cx: &'a Ctx, l: Arc<dyn Lifecycle> },
}

impl Rig<'_> {
    pub(super) fn cx(&self) -> &Ctx {
        match self {
            Rig::Local { cx, .. } => cx.as_ref().expect("open"),
            Rig::Remote { cx, .. } => cx,
        }
    }

    pub(super) async fn crash(&mut self) -> CaseResult {
        match self {
            Rig::Local { dir, id, ext, cx } => {
                drop(cx.take());
                let store = SqliteStore::open(dir.path(), SqliteOptions::create()).c()?;
                *cx = Some(Box::new(Ctx::new(
                    Target::with_store(Arc::new(store), id, ext.clone()).c()?,
                )));
                Ok(())
            }
            Rig::Remote { l, .. } => {
                for f in [
                    (|l: &dyn Lifecycle| l.stop()) as fn(&dyn Lifecycle) -> Result<(), String>,
                    |l: &dyn Lifecycle| l.start(),
                ] {
                    let l = l.clone();
                    tokio::task::spawn_blocking(move || f(l.as_ref()))
                        .await
                        .map_err(|e| e.to_string())??;
                }
                Ok(())
            }
        }
    }
}

pub(super) struct Root {
    pub(super) ns: NamespaceId,
    pub(super) key: Arc<SigningKey>,
    pub(super) id: PrincipalId,
}

impl Root {
    pub(super) fn client(&self, cx: &Ctx) -> Client {
        cx.client_for(self.ns, self.key.clone(), self.id)
    }
}

/// Sends `cmd` as one signed envelope, crashes the runtime right after its commit, restarts it,
/// and resends the identical envelope: the original receipt comes back and nothing is recorded
/// twice. The crash also precedes the next commit point.
async fn commit_crash_retry(
    rig: &mut Rig<'_>,
    root: &Root,
    point: &str,
    cmd: Command,
) -> Result<CommandReceipt, String> {
    let env = rig
        .cx()
        .envelope_value(&root.key, root.id, Some(root.ns), cmd)?;
    let first = rig
        .cx()
        .target
        .command_value(env.clone())
        .await
        .map_err(|e| format!("{point}: {} {}", e.code, e.message))?;
    let before = rig.cx().events(&root.client(rig.cx())).await?;
    rig.crash().await?;
    let again = rig
        .cx()
        .target
        .command_value(env)
        .await
        .map_err(|e| format!("{point} retry after restart: {} {}", e.code, e.message))?;
    ensure(
        again == first,
        format!("{point}: the identical envelope after a crash returned another receipt"),
    )?;
    let after = rig.cx().events(&root.client(rig.cx())).await?;
    ensure(
        after == before,
        format!(
            "{point}: the retry recorded something ({} → {} events; new: {:?})",
            before.len(),
            after.len(),
            after
                .iter()
                .skip(before.len())
                .map(|e| format!("{} request={:?} actor={:?}", e.kind, e.request_id, e.actor))
                .collect::<Vec<_>>()
        ),
    )?;
    Ok(first)
}

/// What the pack must look like (the oracle), checked after every restart.
async fn check(
    rig: &Rig<'_>,
    root: &Root,
    pack: PackId,
    generation: u64,
    state: PackState,
    effects: usize,
) -> CaseResult {
    let p = root.client(rig.cx()).get_change_pack(pack).await.c()?;
    ensure(
        p.generation == generation && p.state == state && p.candidate_effects.len() == effects,
        format!(
            "after restart: generation {} state {:?} effects {} (oracle {generation} {state:?} {effects})",
            p.generation,
            p.state,
            p.candidate_effects.len()
        ),
    )
}

/// A crashable rig for `cx`'s target: the daemon under its lifecycle controller, or a fresh
/// in-process SQLite root. `None` when the target is remote without a controller.
pub(super) fn rig(cx: &Ctx) -> Result<Option<Rig<'_>>, String> {
    if cx.target.is_remote() {
        return Ok(cx.target.lifecycle().map(|l| Rig::Remote { cx, l }));
    }
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let id = Identity::generate();
    let ext = cx.target.extensions().map(|p| p.to_path_buf());
    let store = SqliteStore::open(dir.path(), SqliteOptions::create()).c()?;
    let local = Ctx::new(Target::with_store(Arc::new(store), &id, ext.clone()).c()?);
    Ok(Some(Rig::Local {
        dir,
        id: Box::new(id),
        ext,
        cx: Some(Box::new(local)),
    }))
}

pub async fn scenario_f(cx: &Ctx) -> CaseResult {
    let Some(mut rig) = rig(cx)? else {
        return Err(format!(
            "{}crash and restart need control of the target's process (no lifecycle controller)",
            crate::NOT_EXERCISED
        ));
    };
    // No client may outlive a restart: an in-process client holds the runtime (and its data
    // root) open.
    let root = {
        let ns = rig.cx().namespace().await?;
        rig.cx().setup_kv(&ns).await?;
        Root {
            ns: ns.id,
            key: ns.root_key.clone(),
            id: ns.root_id,
        }
    };
    let pack = root
        .client(rig.cx())
        .create_change_pack(PackSpec::default())
        .await
        .c()?;
    let journal_start = rig.cx().events(&root.client(rig.cx())).await?;

    // Structural change.
    let r = commit_crash_retry(
        &mut rig,
        &root,
        "structural change",
        Command::AddWorkUnit {
            pack,
            expected_generation: 1,
            kind: "org.openaevc.scenario.task".into(),
            spec: None,
            depends_on: vec![],
        },
    )
    .await?;
    let wu: WorkUnitId = r
        .result
        .id
        .ok_or("work unit id")?
        .parse()
        .map_err(|e| format!("{e:?}"))?;
    check(&rig, &root, pack, 2, PackState::Open, 0).await?;
    // A different envelope naming the stale generation.
    expect_code(
        root.client(rig.cx())
            .add_work_unit(pack, 1, "org.openaevc.scenario.task")
            .await,
        ErrorCode::StaleGeneration,
    )
    .map_err(|e| format!("stale structural change after restart: {e}"))?;

    // Execution admission.
    let req = rig.cx().execution_request(pack, 2, wu, &["kv.set"]);
    let r = commit_crash_retry(
        &mut rig,
        &root,
        "execution admission",
        Command::StartExecution { request: req },
    )
    .await?;
    let lease = r.result.lease.ok_or("lease")?;
    root.client(rig.cx()).heartbeat(&lease).await.c()?;

    // Effect admission, keyed: the identical envelope and a re-signed one with the same key.
    let effect = kv_set("f/key", "1");
    let submit = |key: &str| Command::SubmitEffectProposal {
        execution: lease.execution,
        lease: lease.id,
        effect: effect.clone(),
        idempotency_key: Some(key.into()),
    };
    let r = commit_crash_retry(&mut rig, &root, "effect admission", submit("f-1")).await?;
    {
        let c = root.client(rig.cx());
        c.heartbeat(&lease).await.c()?;
        let resigned = c.command(submit("f-1")).await.c()?;
        ensure(
            resigned.result.id == r.result.id,
            "the same effect key after a crash yields the same effect",
        )?;
    }
    check(&rig, &root, pack, 2, PackState::Open, 1).await?;
    root.client(rig.cx()).complete_execution(&lease).await.c()?;

    // Seal, reopen, seal again, qualification, promotion.
    commit_crash_retry(
        &mut rig,
        &root,
        "seal",
        Command::SealChangePack {
            pack,
            expected_generation: 2,
        },
    )
    .await?;
    check(&rig, &root, pack, 2, PackState::Sealed, 1).await?;
    commit_crash_retry(
        &mut rig,
        &root,
        "reopen",
        Command::ReopenChangePack {
            pack,
            expected_generation: 2,
            baseline_context: None,
        },
    )
    .await?;
    check(&rig, &root, pack, 3, PackState::Open, 1).await?;
    // A different envelope naming the pre-reopen generation (MA-09).
    let stale = root
        .client(rig.cx())
        .command(Command::ReopenChangePack {
            pack,
            expected_generation: 2,
            baseline_context: None,
        })
        .await;
    ensure(
        matches!(&stale, Err(e) if e.code == ErrorCode::StaleGeneration || e.code == ErrorCode::InvalidTransition),
        format!("a stale reopen after restart: {stale:?}"),
    )?;
    commit_crash_retry(
        &mut rig,
        &root,
        "seal (generation 3)",
        Command::SealChangePack {
            pack,
            expected_generation: 3,
        },
    )
    .await?;
    let q = commit_crash_retry(
        &mut rig,
        &root,
        "qualification",
        Command::RefreshQualification {
            pack,
            generation: 3,
        },
    )
    .await?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        format!("qualification {:?}", q.result.state),
    )?;
    check(&rig, &root, pack, 3, PackState::Qualified, 1).await?;
    let pr = commit_crash_retry(
        &mut rig,
        &root,
        "promotion",
        Command::PromoteChangePack {
            pack,
            generation: 3,
        },
    )
    .await?;
    check(&rig, &root, pack, 3, PackState::Promoted, 1).await?;
    let promoted = pr.result.digest.ok_or("promoted digest")?;
    let c = root.client(rig.cx());
    c.get_object(promoted).await.c()?;

    // Journal: the pre-crash journal is a prefix, every event chains, nothing is half-promoted.
    let events = rig.cx().events(&c).await?;
    ensure(
        events.starts_with(&journal_start),
        "the journal survives every restart",
    )?;
    ensure(
        events
            .windows(2)
            .all(|w| w[1].sequence == w[0].sequence + 1 && w[1].previous_hash == w[0].hash),
        "the journal is gap-free and hash-chained across restarts",
    )?;
    let applied = events.iter().filter(|e| e.kind == "effect.applied").count();
    ensure(
        applied == 1,
        format!("one effect per key across crashes ({applied})"),
    )?;
    for ev in events.iter().filter(|e| e.kind == "changepack.promoted") {
        for k in ["promoted_pack", "promotion_record"] {
            let d: Digest =
                serde_json::from_value(ev.body[k].clone()).map_err(|e| format!("{k}: {e}"))?;
            c.get_object(d).await.c()?;
        }
    }
    let cp: Value = c.query(Query::GetJournalCheckpoint {}).await.c()?;
    ensure(cp != json!(null), "a journal checkpoint is served")
}
