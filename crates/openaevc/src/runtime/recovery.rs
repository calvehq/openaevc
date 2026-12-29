//! Startup recovery and lease expiry (spec/recovery.md).

use crate::protocol::{err, Digest, JournalCheckpoint, NamespaceId, Timestamp};

use crate::runtime::records::{self, CheckpointRecord};
use crate::runtime::{Result, Shared};

/// Verifies every Namespace journal from its latest signed checkpoint (or genesis) to the head.
/// Fails closed with `STORAGE_INTEGRITY_ERROR`.
pub(crate) fn startup(rt: &Shared) -> Result<()> {
    // A paged-genesis migration owns the root from its first write until it has verified every
    // migrated Namespace (AEVC-REC-0006): no command, query, sweep or spawn before that.
    if let Some(o) = crate::store::genesis::owner(rt.store.as_ref())? {
        return Err(crate::protocol::ProtocolError::new(
            crate::protocol::ErrorCode::RecoveryRequired,
            format!(
                "state-genesis migration {} is in progress or was interrupted; finish it with \
                 openaevc-migrate or restore the backup",
                o.migration_id
            ),
        ));
    }
    for ns in rt.store.namespaces()? {
        verify_journal(rt, ns)?;
        verify_state(rt, ns)?;
        sweep_invocations(rt, ns)?;
        expire_leases(rt, ns)?;
    }
    Ok(())
}

/// AEVC-REC-0005 (D11): replays the state deltas from the Namespace's genesis and compares the
/// result with every aggregate row. A missing, extra or modified row fails closed with
/// `STORAGE_INTEGRITY_ERROR`; nothing is repaired. Namespaces created before v0.2 have no
/// genesis and are verified only after the M10 migration writes one.
pub(crate) fn verify_state(rt: &Shared, ns: NamespaceId) -> Result<()> {
    match crate::store::verify_state(rt.store.as_ref(), &ns)?.first() {
        Some(p) => Err(err::integrity(format!(
            "{ns}: state verification failed: aggregate {}/{} {}",
            p.kind,
            p.key,
            p.problem.as_str()
        ))),
        None => Ok(()),
    }
}

/// AEVC-REC-0002: the whole chain is re-hashed from the first event, so a modified event
/// body anywhere fails startup; state replay (AEVC-REC-0005) reads every delta from genesis and
/// relies on the chain covering them. The latest signed checkpoint must lie on that chain.
pub(crate) fn verify_journal(rt: &Shared, ns: NamespaceId) -> Result<()> {
    let mut anchor = None;
    if let Some(rec) = rt
        .store
        .get_aggregate(records::CHECKPOINT, &ns.to_string())?
    {
        let rec: CheckpointRecord = rec.decode()?;
        let obj = rt
            .store
            .get_object(&rec.digest)?
            .ok_or_else(|| err::integrity(format!("{ns}: checkpoint object missing")))?;
        // Signatures were verified on load; the checkpoint must also be this runtime's own.
        let key = rt.signer.public_key();
        if obj.kind() != crate::protocol::ObjectKind::JournalCheckpoint {
            return Err(err::integrity(format!(
                "{ns}: checkpoint record points at a {} object",
                obj.kind().as_str()
            )));
        }
        let cp: JournalCheckpoint = obj
            .body()
            .map_err(|_| err::integrity(format!("{ns}: checkpoint object is malformed")))?;
        if cp.runtime_key != key
            || !obj
                .envelope()
                .signatures
                .iter()
                .any(|s| s.public_key == key)
        {
            return Err(err::integrity(format!(
                "{ns}: checkpoint is not signed by this runtime's key"
            )));
        }
        anchor = Some((cp.sequence, cp.event_hash));
    }
    let (mut seq, mut hash) = (0, Digest::ZERO);
    loop {
        // Stop exactly at the checkpointed event, so its hash is compared before going on.
        let limit = match anchor {
            Some((at, _)) if seq < at => (at - seq).min(1000) as usize,
            _ => 1000,
        };
        let events = rt.store.read_events(&ns, seq, limit)?;
        if events.is_empty() {
            return match anchor {
                Some((at, _)) if seq < at => Err(err::integrity(format!(
                    "{ns}: journal does not match signed checkpoint {at}"
                ))),
                _ => Ok(()),
            };
        }
        (seq, hash) = crate::core::events::verify_chain(&events, seq, hash)
            .map_err(|e| err::integrity(format!("{ns}: {}", e.message)))?;
        if matches!(anchor, Some((at, h)) if seq == at && hash != h) {
            let at = seq;
            return Err(err::integrity(format!(
                "{ns}: journal does not match signed checkpoint {at}"
            )));
        }
    }
}

/// External invocations left STARTED by a crash become INDETERMINATE (AEVC-EXT-0014).
fn sweep_invocations(rt: &Shared, ns: NamespaceId) -> Result<()> {
    let started: Vec<String> = rt
        .store
        .list_aggregates(records::INVOCATION, &records::prefix(&ns))?
        .into_iter()
        .map(|(_, r)| r.decode::<records::InvocationRecord>())
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter(|r| r.state == "STARTED")
        .map(|r| r.id)
        .collect();
    if started.is_empty() {
        return Ok(());
    }
    crate::runtime::ext::mark_indeterminate(rt, ns, &started, "runtime restarted")
}

/// Marks executions whose lease expired as LOST. No-op until executions exist.
pub(crate) fn expire_leases(rt: &Shared, ns: NamespaceId) -> Result<Timestamp> {
    crate::runtime::handlers::expire_leases(rt, ns)
}
