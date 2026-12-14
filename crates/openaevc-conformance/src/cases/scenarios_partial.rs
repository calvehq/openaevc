//! Scenario S (rev 2): partial object or evidence admission. Uploads, staging and an evidence
//! command are interrupted by a crash at each point; nothing partial ever becomes visible or
//! authoritative, and an interrupted staging session resumes or is discarded explicitly.

use openaevc::protocol::*;
use openaevc_sdk::{chunked, OpenAevcClient, TypedClient};
use serde_json::json;

use super::scenarios_restart::{rig, Rig, Root};
use crate::ctx::{ensure, expect_code, Check};
use crate::CaseResult;

const CS: usize = 65_536;

fn content(seed: u8, off: u64, len: usize) -> Vec<u8> {
    (off..off + len as u64)
        .map(|x| (x.wrapping_mul(31) as u8) ^ seed ^ ((x / CS as u64) as u8))
        .collect()
}

async fn visible(rig: &Rig<'_>, root: &Root, d: Digest) -> Result<bool, String> {
    let has = root
        .client(rig.cx())
        .query(Query::HasObject { digests: vec![d] })
        .await
        .c()?;
    Ok(has[d.to_string()] == json!(true))
}

/// The planned manifest and its chunk objects for `n` chunks of stream `seed`.
fn planned(
    root: &Root,
    seed: u8,
    n: u64,
) -> Result<(openaevc::core::ImmutableObject, Vec<Vec<u8>>), String> {
    let total = n * CS as u64 - 5;
    let (m, _) = chunked::plan(
        root.ns,
        root.id,
        |o, len| Ok(content(seed, o, len)),
        total,
        CS,
        None,
    )
    .c()?;
    let mut chunks = vec![];
    let mut off = 0;
    while off < total {
        let len = (CS as u64).min(total - off) as usize;
        chunks.push(
            chunked::blob_object(root.ns, root.id, &content(seed, off, len))
                .c()?
                .bytes()
                .to_vec(),
        );
        off += CS as u64;
    }
    Ok((m, chunks))
}

async fn missing(rig: &Rig<'_>, root: &Root, m: Digest) -> Result<Vec<u32>, ProtocolError> {
    let page = root
        .client(rig.cx())
        .query(Query::GetUpload {
            manifest: m,
            after: None,
            limit: None,
        })
        .await?;
    Ok(serde_json::from_value(page["missing"].clone()).unwrap_or_default())
}

async fn stage(rig: &Rig<'_>, root: &Root, m: Digest, i: u32, bytes: &[u8]) -> CaseResult {
    root.client(rig.cx())
        .command(Command::PutStagedChunk {
            manifest: m,
            index: i,
            bytes: bytes.to_vec(),
        })
        .await
        .c()
        .map(drop)
}

pub async fn scenario_s(cx: &crate::ctx::Ctx) -> CaseResult {
    let Some(mut rig) = rig(cx)? else {
        return Err(format!(
            "{}crashes need control of the target's process (no lifecycle controller)",
            crate::NOT_EXERCISED
        ));
    };
    let root = {
        let ns = rig.cx().namespace().await?;
        Root {
            ns: ns.id,
            key: ns.root_key.clone(),
            id: ns.root_id,
        }
    };
    let journal = rig.cx().events(&root.client(rig.cx())).await?;

    // 1. A chunk upload interrupted at every point: after BeginUpload, after each staged chunk.
    let (m, chunks) = planned(&root, 1, 3)?;
    let md = m.digest();
    root.client(rig.cx())
        .command(Command::BeginUpload {
            manifest: ObjectUpload {
                digest: md,
                bytes: m.bytes().to_vec(),
            },
        })
        .await
        .c()?;
    rig.crash().await?;
    ensure(
        !visible(&rig, &root, md).await?,
        "a manifest is visible after BeginUpload",
    )?;
    ensure(
        missing(&rig, &root, md).await.c()? == vec![0, 1, 2],
        "the session survives a crash",
    )?;
    for (i, bytes) in chunks.iter().enumerate() {
        stage(&rig, &root, md, i as u32, bytes).await?;
        rig.crash().await?;
        ensure(
            !visible(&rig, &root, md).await?,
            format!("manifest visible after staging chunk {i}"),
        )?;
        let chunk = openaevc::crypto::sha256(bytes);
        ensure(
            !visible(&rig, &root, chunk).await?,
            format!("staged chunk {i} is indexed before finalization"),
        )?;
        expect_code(
            root.client(rig.cx()).get_object(chunk).await,
            ErrorCode::NotFound,
        )
        .map_err(|e| format!("staged chunk {i} readable: {e}"))?;
        let left = missing(&rig, &root, md).await.c()?;
        ensure(
            left == ((i as u32 + 1)..3).collect::<Vec<_>>(),
            format!("after chunk {i}: missing {left:?}"),
        )?;
    }
    root.client(rig.cx())
        .command(Command::FinalizeUpload { manifest: md })
        .await
        .c()?;
    rig.crash().await?;
    ensure(
        visible(&rig, &root, md).await?,
        "the finalized manifest survives a crash",
    )?;
    let mut n = Vec::new();
    chunked::download(&root.client(rig.cx()), md, &mut n)
        .await
        .c()?;

    // 2. An evidence command whose payload is still staging; crash before and after it.
    let pack = root
        .client(rig.cx())
        .create_change_pack(PackSpec::default())
        .await
        .c()?;
    let cand = root.client(rig.cx()).seal(pack, 1).await.c()?;
    let (m2, chunks2) = planned(&root, 2, 2)?;
    let m2d = m2.digest();
    root.client(rig.cx())
        .command(Command::BeginUpload {
            manifest: ObjectUpload {
                digest: m2d,
                bytes: m2.bytes().to_vec(),
            },
        })
        .await
        .c()?;
    stage(&rig, &root, m2d, 0, &chunks2[0]).await?;
    let evidence = Command::RegisterEvidence {
        pack,
        generation: 1,
        candidate: cand,
        kind: "org.openaevc.scenario.partial".into(),
        payload: Blob {
            media_type: "application/octet-stream".into(),
            data: vec![],
        },
        schema: None,
        sources: vec![],
        extension: None,
        payload_ref: Some(m2d),
    };
    let r = root.client(rig.cx()).command(evidence.clone()).await;
    ensure(
        r.is_err(),
        "evidence over an unfinished upload was admitted",
    )?;
    rig.crash().await?;
    let registered = |events: &[Event]| {
        events
            .iter()
            .filter(|e| e.kind == "evidence.registered")
            .count()
    };
    ensure(
        registered(&rig.cx().events(&root.client(rig.cx())).await?) == 0,
        "no evidence recorded for an incomplete payload",
    )?;
    stage(&rig, &root, m2d, 1, &chunks2[1]).await?;
    root.client(rig.cx())
        .command(Command::FinalizeUpload { manifest: m2d })
        .await
        .c()?;
    let ev = root
        .client(rig.cx())
        .command(evidence)
        .await
        .c()?
        .result
        .digest
        .ok_or("evidence")?;
    rig.crash().await?;
    root.client(rig.cx()).get_object(ev).await.c()?;
    ensure(
        registered(&rig.cx().events(&root.client(rig.cx())).await?) == 1,
        "the evidence is recorded once",
    )?;

    // 3. An aborted session: its bytes are discarded, never indexed, across a crash.
    let (m3, chunks3) = planned(&root, 3, 2)?;
    let m3d = m3.digest();
    root.client(rig.cx())
        .command(Command::BeginUpload {
            manifest: ObjectUpload {
                digest: m3d,
                bytes: m3.bytes().to_vec(),
            },
        })
        .await
        .c()?;
    stage(&rig, &root, m3d, 0, &chunks3[0]).await?;
    root.client(rig.cx())
        .command(Command::AbortUpload { manifest: m3d })
        .await
        .c()?;
    rig.crash().await?;
    expect_code(missing(&rig, &root, m3d).await, ErrorCode::NotFound)
        .map_err(|e| format!("an aborted session survived: {e}"))?;
    ensure(
        !visible(&rig, &root, m3d).await?
            && !visible(&rig, &root, openaevc::crypto::sha256(&chunks3[0])).await?,
        "an aborted upload left indexed content",
    )?;

    // 4. A batch import with one truncated object is refused whole (MA-32).
    let (m4, chunks4) = planned(&root, 4, 2)?;
    let good = chunks4[0].clone();
    let mut truncated = chunks4[1].clone();
    truncated.truncate(truncated.len() / 2);
    let batch = vec![
        ObjectUpload {
            digest: openaevc::crypto::sha256(&good),
            bytes: good.clone(),
        },
        ObjectUpload {
            digest: openaevc::crypto::sha256(&chunks4[1]),
            bytes: truncated,
        },
        ObjectUpload {
            digest: m4.digest(),
            bytes: m4.bytes().to_vec(),
        },
    ];
    let r = root
        .client(rig.cx())
        .command(Command::PutImmutableObjects { objects: batch })
        .await;
    ensure(r.is_err(), "a batch with a truncated object was admitted")?;
    rig.crash().await?;
    ensure(
        !visible(&rig, &root, openaevc::crypto::sha256(&good)).await?
            && !visible(&rig, &root, m4.digest()).await?,
        "a refused batch admitted part of itself",
    )?;

    // The journal survived every crash, gap-free.
    let events = rig.cx().events(&root.client(rig.cx())).await?;
    ensure(events.starts_with(&journal), "the journal survives")?;
    ensure(
        events
            .windows(2)
            .all(|w| w[1].sequence == w[0].sequence + 1 && w[1].previous_hash == w[0].hash),
        "the journal is gap-free and hash-chained",
    )
}
