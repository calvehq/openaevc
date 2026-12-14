//! Runtime lock scope (D7, ADR 0026, plan §6.4.1).
//!
//! Lock order is always **Namespace writer lock → runtime lock**:
//!
//! - Every write to a Namespace's journal holds that Namespace's writer lock for the whole
//!   command, so commands of one Namespace stay strictly serialized, exactly as before.
//! - The runtime lock covers runtime-wide state (request records, quotas, pruning) and gives
//!   queries a consistent view. A command releases it only while an extension process runs
//!   ([`Gate::run_unlocked`]); queries and other Namespaces' commands proceed meanwhile.
//! - Nothing waits for a writer lock while holding the runtime lock. [`Gate::with_namespace`]
//!   drops the runtime lock first, and the maintenance tick only *tries* writer locks.
//!
//! Writer locks are FIFO (ticket order), so one Namespace's waiting writers are served fairly.
//! Each Namespace's queue is bounded: a command that would wait behind `max_queue` other
//! commands fails with `RESOURCE_LIMIT` (backpressure). Denial-audit writers never count
//! against the command bound and always wait for their turn: a processed denial is journalled
//! before its response (AEVC-AUTH-0007). What bounds them is admission ([`Admission`]): an
//! authenticated caller may have at most `max_inflight` requests in flight per Namespace, and
//! a request beyond that is refused before its authorization is evaluated.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use crate::protocol::{err, ErrorCode, NamespaceId, PrincipalId, ProtocolError};

type Result<T> = std::result::Result<T, ProtocolError>;

#[derive(Default)]
struct Tickets {
    next: u64,
    serving: u64,
    /// Audit writers holding a ticket that has not been served yet.
    audit_waiting: u64,
}

#[derive(Default)]
struct WriterLock {
    tickets: Mutex<Tickets>,
    turn: Condvar,
}

/// Held writer lock of one Namespace; released on drop (also while unwinding).
pub(crate) struct NamespaceGuard {
    lock: Arc<WriterLock>,
}

impl Drop for NamespaceGuard {
    fn drop(&mut self) {
        let mut t = match self.lock.tickets.lock() {
            Ok(t) => t,
            Err(p) => p.into_inner(),
        };
        t.serving += 1;
        drop(t);
        self.lock.turn.notify_all();
    }
}

/// The per-Namespace writer locks.
pub(crate) struct NamespaceLocks {
    locks: Mutex<HashMap<NamespaceId, Arc<WriterLock>>>,
    max_queue: usize,
    inflight: Arc<Mutex<Inflight>>,
    max_inflight: usize,
    max_inflight_ns: usize,
}

#[derive(Default)]
struct Inflight {
    by_caller: HashMap<(NamespaceId, PrincipalId), usize>,
    by_ns: HashMap<NamespaceId, usize>,
}

/// One admitted request of an authenticated caller in a Namespace; released on drop.
pub(crate) struct Admission {
    key: (NamespaceId, PrincipalId),
    inflight: Arc<Mutex<Inflight>>,
}

fn release<K: std::hash::Hash + Eq>(m: &mut HashMap<K, usize>, k: &K) {
    if let Some(n) = m.get_mut(k) {
        *n -= 1;
        if *n == 0 {
            m.remove(k);
        }
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        let mut m = match self.inflight.lock() {
            Ok(m) => m,
            Err(p) => p.into_inner(),
        };
        release(&mut m.by_caller, &self.key);
        release(&mut m.by_ns, &self.key.0);
    }
}

impl NamespaceLocks {
    pub fn new(max_queue: usize, max_inflight: usize, max_inflight_ns: usize) -> Self {
        NamespaceLocks {
            locks: Mutex::new(HashMap::new()),
            max_queue,
            inflight: Arc::new(Mutex::new(Inflight::default())),
            max_inflight: max_inflight.max(1),
            max_inflight_ns: max_inflight_ns.max(1),
        }
    }

    /// Admits one request of the authenticated `caller` in `ns`, or refuses it for overload
    /// (`RESOURCE_LIMIT`) when `max_inflight` of its requests, or `max_inflight_ns` requests of
    /// the Namespace in all, are already in flight. Called
    /// after the signature is verified and before any authorization is evaluated, so a refusal
    /// reveals no authorization outcome and records nothing.
    pub fn admit(&self, ns: NamespaceId, caller: PrincipalId) -> Result<Admission> {
        let mut m = self
            .inflight
            .lock()
            .map_err(|_| err::internal("admission table poisoned"))?;
        let mine = m.by_caller.get(&(ns, caller)).copied().unwrap_or(0);
        let all = m.by_ns.get(&ns).copied().unwrap_or(0);
        if mine >= self.max_inflight || all >= self.max_inflight_ns {
            return Err(ProtocolError::new(
                ErrorCode::ResourceLimit,
                "overloaded: too many requests are in flight in this Namespace; the request was not processed; retry later",
            ));
        }
        *m.by_caller.entry((ns, caller)).or_default() += 1;
        *m.by_ns.entry(ns).or_default() += 1;
        Ok(Admission {
            key: (ns, caller),
            inflight: self.inflight.clone(),
        })
    }

    fn of(&self, ns: NamespaceId) -> Result<Arc<WriterLock>> {
        let mut m = self
            .locks
            .lock()
            .map_err(|_| err::internal("namespace lock table poisoned"))?;
        Ok(m.entry(ns).or_default().clone())
    }

    /// Waits for the Namespace's writer lock in FIFO order, or fails with `RESOURCE_LIMIT`
    /// when more than `max_queue` commands already hold or await it.
    pub fn lock(&self, ns: NamespaceId) -> Result<NamespaceGuard> {
        let lock = self.of(ns)?;
        let poisoned = || err::internal("namespace lock poisoned");
        let mut t = lock.tickets.lock().map_err(|_| poisoned())?;
        if t.next - t.serving - t.audit_waiting > self.max_queue as u64 {
            return Err(ProtocolError::new(
                ErrorCode::ResourceLimit,
                "too many commands are queued for this Namespace; retry later",
            ));
        }
        let ticket = t.next;
        t.next += 1;
        while t.serving != ticket {
            t = lock.turn.wait(t).map_err(|_| poisoned())?;
        }
        drop(t);
        Ok(NamespaceGuard { lock })
    }

    /// Waits for the writer lock in FIFO order to record an authorization denial. Audit
    /// writers do not count against the command bound; admission bounds how many can wait.
    pub fn lock_for_audit(&self, ns: NamespaceId) -> Result<NamespaceGuard> {
        let lock = self.of(ns)?;
        let poisoned = || err::internal("namespace lock poisoned");
        let mut t = lock.tickets.lock().map_err(|_| poisoned())?;
        let ticket = t.next;
        t.next += 1;
        t.audit_waiting += 1;
        while t.serving != ticket {
            t = lock.turn.wait(t).map_err(|_| poisoned())?;
        }
        t.audit_waiting -= 1;
        drop(t);
        Ok(NamespaceGuard { lock })
    }

    /// The writer lock if it is free now; `None` if any writer holds or awaits it.
    pub fn try_lock(&self, ns: NamespaceId) -> Result<Option<NamespaceGuard>> {
        let lock = self.of(ns)?;
        let mut t = lock
            .tickets
            .lock()
            .map_err(|_| err::internal("namespace lock poisoned"))?;
        if t.next != t.serving {
            return Ok(None);
        }
        t.next += 1;
        drop(t);
        Ok(Some(NamespaceGuard { lock }))
    }
}

/// Releases the runtime lock around work that touches no runtime state (an extension process).
pub(crate) trait Unlock {
    fn run_unlocked(&self, f: &mut dyn FnMut()) -> Result<()>;
}

/// The runtime lock as held by one request, plus the Namespace writer lock it holds (commands).
pub(crate) struct Gate<'g> {
    mutex: &'g Mutex<()>,
    locks: &'g NamespaceLocks,
    guard: RefCell<Option<MutexGuard<'g, ()>>>,
    namespace: Cell<Option<NamespaceId>>,
}

fn take(mutex: &Mutex<()>) -> Result<MutexGuard<'_, ()>> {
    mutex
        .lock()
        .map_err(|_| err::internal("runtime lock poisoned"))
}

impl<'g> Gate<'g> {
    /// Takes the runtime lock. A command must already hold the writer lock of `namespace`.
    pub fn new(
        mutex: &'g Mutex<()>,
        locks: &'g NamespaceLocks,
        namespace: Option<NamespaceId>,
    ) -> Result<Self> {
        Ok(Gate {
            mutex,
            locks,
            guard: RefCell::new(Some(take(mutex)?)),
            namespace: Cell::new(namespace),
        })
    }

    /// Runs `f`, which records an authorization denial in `ns`'s journal, under that
    /// Namespace's writer lock. A request that does not hold it (a query, or a command before
    /// it queues) drops the runtime lock, waits for the writer lock, then re-takes the runtime
    /// lock, preserving the lock order. It always waits: the denial is journalled before the
    /// response (AEVC-AUTH-0007); admission bounds the waiters.
    pub fn with_namespace<R>(&self, ns: NamespaceId, f: impl FnOnce() -> Result<R>) -> Result<R> {
        if self.namespace.get() == Some(ns) {
            return f();
        }
        drop(self.guard.borrow_mut().take());
        let writer = self.locks.lock_for_audit(ns);
        *self.guard.borrow_mut() = Some(take(self.mutex)?);
        let _writer = writer?;
        f()
    }
}

impl Unlock for Gate<'_> {
    fn run_unlocked(&self, f: &mut dyn FnMut()) -> Result<()> {
        drop(self.guard.borrow_mut().take());
        f();
        *self.guard.borrow_mut() = Some(take(self.mutex)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn principal(n: u8) -> PrincipalId {
        let mut b = [0u8; 16];
        b[6] = 0x70;
        b[8] = 0x80;
        b[15] = n;
        PrincipalId::from_bytes(b).unwrap()
    }

    #[test]
    fn admission_bounds_a_callers_requests_per_namespace() {
        let locks = NamespaceLocks::new(64, 2, 3);
        let (a, b) = (principal(1), principal(2));
        let first = locks.admit(ns(1), a).unwrap();
        let _second = locks.admit(ns(1), a).unwrap();
        let e = locks
            .admit(ns(1), a)
            .err()
            .expect("third of a caller is refused");
        assert_eq!(e.code, ErrorCode::ResourceLimit);
        assert!(e.message.contains("not processed"), "{e}");
        // Another caller and another Namespace are unaffected by a caller's bound...
        let _b = locks.admit(ns(1), b).unwrap();
        let _other_ns = locks.admit(ns(2), a).unwrap();
        // ...but the Namespace budget (3) is now used up, even for a fresh caller.
        let e = locks
            .admit(ns(1), principal(3))
            .err()
            .expect("namespace budget");
        assert_eq!(e.code, ErrorCode::ResourceLimit);
        drop(first);
        let _again = locks
            .admit(ns(1), a)
            .expect("a finished request frees its slot");
    }

    fn ns(n: u8) -> NamespaceId {
        let mut b = [0u8; 16];
        b[6] = 0x70;
        b[8] = 0x80;
        b[15] = n;
        NamespaceId::from_bytes(b).unwrap()
    }

    #[test]
    fn writers_are_served_in_arrival_order_and_the_queue_is_bounded() {
        let locks = Arc::new(NamespaceLocks::new(3, 64, 1024));
        let id = ns(1);
        let order = Arc::new(Mutex::new(vec![]));
        let first = locks.lock(id).unwrap();
        let mut threads = vec![];
        for i in 0..3 {
            let (l, o) = (locks.clone(), order.clone());
            threads.push(std::thread::spawn(move || {
                let _g = l.lock(id).unwrap();
                o.lock().unwrap().push(i);
            }));
            // Let thread i take its ticket before thread i + 1.
            while locks.of(id).unwrap().tickets.lock().unwrap().next < i as u64 + 2 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        // Holder + 3 waiters: the next writer is refused.
        let e = locks.lock(id).err().expect("queue is full");
        assert_eq!(e.code, ErrorCode::ResourceLimit);
        assert!(locks.try_lock(id).unwrap().is_none());
        // Another Namespace is unaffected.
        assert!(locks.try_lock(ns(2)).unwrap().is_some());
        // Audit writes still queue (behind the others) when the command queue is full; they
        // never take command slots.
        let audits: Vec<_> = (0..5)
            .map(|_| {
                let l = locks.clone();
                std::thread::spawn(move || drop(l.lock_for_audit(id).unwrap()))
            })
            .collect();
        while locks.of(id).unwrap().tickets.lock().unwrap().audit_waiting < 5 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let e = locks.lock(id).err().expect("command queue is still full");
        assert_eq!(e.code, ErrorCode::ResourceLimit);
        drop(first);
        for t in threads {
            t.join().unwrap();
        }
        for a in audits {
            a.join().unwrap();
        }
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2]);
        assert!(locks.try_lock(id).unwrap().is_some());
    }

    #[test]
    fn a_panicking_holder_releases_its_writer_lock() {
        let locks = Arc::new(NamespaceLocks::new(4, 64, 1024));
        let id = ns(1);
        let l = locks.clone();
        let _ = std::thread::spawn(move || {
            let _g = l.lock(id).unwrap();
            panic!("holder fails");
        })
        .join();
        assert!(locks.try_lock(id).unwrap().is_some());
    }
}
