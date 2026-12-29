//! Store wrapper that fails reads of chosen aggregate kinds on demand (`fault-injection`
//! feature; tests only). It simulates storage errors on authority lookups (AEVC-CAP-0008).

use std::sync::{Arc, Mutex};

use crate::core::ImmutableObject;
use crate::protocol::{
    Digest, ErrorCode, Event, NamespaceId, ObjectKind, PrincipalId, ProtocolError, RequestId,
    Sequence, Timestamp,
};
use crate::store::{
    AggregateRecord, IntegrityReport, RequestRecord, Result, SnapshotRecord, Store, WriteBatch,
};

/// Delegates to `inner`; while armed, `get_aggregate` and `list_aggregates` of the armed kinds
/// fail with a retryable `INTERNAL` storage error (`fail_gets`: single-key reads only).
pub struct FaultyStore {
    inner: Arc<dyn Store>,
    failing: Mutex<Vec<String>>,
    failing_gets: Mutex<Vec<String>>,
}

impl std::fmt::Debug for FaultyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaultyStore").finish_non_exhaustive()
    }
}

impl FaultyStore {
    pub fn new(inner: Arc<dyn Store>) -> Self {
        FaultyStore {
            inner,
            failing: Mutex::new(vec![]),
            failing_gets: Mutex::new(vec![]),
        }
    }

    /// Fails reads of these aggregate kinds from now on (empty disarms).
    pub fn fail_kinds(&self, kinds: &[&str]) {
        if let Ok(mut f) = self.failing.lock() {
            *f = kinds.iter().map(|k| (*k).to_owned()).collect();
        }
    }

    /// Fails only single-key reads (`get_aggregate`) of these kinds; listings still work, so a
    /// lookup made after a successful listing can be failed on its own (empty disarms).
    pub fn fail_gets(&self, kinds: &[&str]) {
        if let Ok(mut f) = self.failing_gets.lock() {
            *f = kinds.iter().map(|k| (*k).to_owned()).collect();
        }
    }

    fn check(&self, kind: &str) -> Result<()> {
        Self::armed(&self.failing, kind)
    }

    fn armed(list: &Mutex<Vec<String>>, kind: &str) -> Result<()> {
        let armed = list
            .lock()
            .map(|f| f.iter().any(|k| k == kind))
            .unwrap_or(true);
        if armed {
            return Err(ProtocolError::new(
                ErrorCode::Internal,
                "injected storage failure",
            ));
        }
        Ok(())
    }
}

impl Store for FaultyStore {
    fn get_aggregate(&self, kind: &str, key: &str) -> Result<Option<AggregateRecord>> {
        self.check(kind)?;
        Self::armed(&self.failing_gets, kind)?;
        self.inner.get_aggregate(kind, key)
    }
    fn list_aggregates(&self, kind: &str, prefix: &str) -> Result<Vec<(String, AggregateRecord)>> {
        self.check(kind)?;
        self.inner.list_aggregates(kind, prefix)
    }
    fn list_aggregates_page(
        &self,
        kind: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, AggregateRecord)>> {
        self.check(kind)?;
        self.inner.list_aggregates_page(kind, prefix, after, limit)
    }
    fn count_aggregates(&self, kind: &str, prefix: &str) -> Result<u64> {
        self.check(kind)?;
        self.inner.count_aggregates(kind, prefix)
    }
    fn get_object(&self, d: &Digest) -> Result<Option<ImmutableObject>> {
        self.inner.get_object(d)
    }
    fn has_object(&self, d: &Digest) -> Result<bool> {
        self.inner.has_object(d)
    }
    fn is_indexed(&self, ns: &NamespaceId, d: &Digest) -> Result<bool> {
        self.inner.is_indexed(ns, d)
    }
    fn list_index(
        &self,
        ns: &NamespaceId,
        kind: Option<ObjectKind>,
        after: Option<Digest>,
        limit: usize,
    ) -> Result<Vec<(Digest, ObjectKind)>> {
        self.inner.list_index(ns, kind, after, limit)
    }
    fn journal_head(&self, ns: &NamespaceId) -> Result<Option<(Sequence, Digest)>> {
        self.inner.journal_head(ns)
    }
    fn read_events(&self, ns: &NamespaceId, after: Sequence, limit: usize) -> Result<Vec<Event>> {
        self.inner.read_events(ns, after, limit)
    }
    fn get_request(&self, p: &PrincipalId, r: &RequestId) -> Result<Option<RequestRecord>> {
        self.inner.get_request(p, r)
    }
    fn nonce_used(&self, p: &PrincipalId, n: &str) -> Result<bool> {
        self.inner.nonce_used(p, n)
    }
    fn count_requests(&self, p: &PrincipalId) -> Result<u64> {
        self.inner.count_requests(p)
    }
    fn prune_requests(&self, before: Timestamp) -> Result<usize> {
        self.inner.prune_requests(before)
    }
    fn latest_snapshot(&self, ns: &NamespaceId) -> Result<Option<SnapshotRecord>> {
        self.inner.latest_snapshot(ns)
    }
    fn namespaces(&self) -> Result<Vec<NamespaceId>> {
        self.inner.namespaces()
    }
    fn visit_namespace_aggregates_from(
        &self,
        ns: &NamespaceId,
        after: Option<(&str, &str)>,
        f: &mut dyn FnMut(String, String, AggregateRecord) -> Result<bool>,
    ) -> Result<()> {
        self.inner.visit_namespace_aggregates_from(ns, after, f)
    }
    fn commit(&self, b: WriteBatch) -> Result<()> {
        self.inner.commit(b)
    }
    fn verify_integrity(&self) -> Result<IntegrityReport> {
        self.inner.verify_integrity()
    }
}
