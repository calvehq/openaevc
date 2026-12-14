//! Deterministic multi-agent simulator (plan §16.1, M11).
//!
//! Actors drive the real runtime through signed public-API commands. A separate, pure reference
//! model (written from the normative lifecycle rules, never calling runtime code) predicts every
//! response before the command runs: success, or the exact error code. After every step the
//! served state of every pack is compared with the model, and at the end the journal is checked
//! independently (contiguous, hash-chained, every applied effect journaled once) together with
//! aggregate state verification.
//!
//! Schedules are chosen by a seeded generator, so a seed replays the same schedule (IDs, keys
//! and signatures differ between runs; the trace names entities by creation order). On SQLite
//! the simulator also crashes the runtime around the commit of a command (the failpoint makes
//! the command fail before or after its commit, then the runtime is reopened) and resends the
//! identical envelope, as a client whose response was lost would.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use openaevc::core::{Clock as _, IdGeneratorExt as _};
use openaevc::protocol::*;
use openaevc::store::{Failpoint, MemoryStore, SqliteStore, Store};
use openaevc_testkit::*;
use serde_json::Value;

/// splitmix64: small, seedable and stable across platforms.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.next() % 100 < pct
    }
}

pub const ACTIONS: &[&str] = &[
    "changepack.*",
    "execution.start",
    "execution.cancel",
    "kv.write",
    "namespace.read",
    "object.read",
    "verification.run",
    "baseline.create",
    "evidence.append",
    "grant.issue",
    "grant.revoke",
];

/// How the partial fixture's exchange ends. Only `complete-then-exit` completes it
/// (AEVC-EXT-0020): a whole result frame followed by an abnormal exit, a signal, trailing
/// bytes or an extra frame, and every truncated answer, fail the invocation. (`complete-then-hang`
/// is left out: it waits for the invocation deadline.)
pub const PARTIAL_VARIANTS: &[&str] = &[
    "complete-then-exit",
    "complete-then-crash",
    "complete-then-abort",
    "complete-then-garbage",
    "complete-then-extra",
    "header",
    "body",
    "stderr",
];
pub const PARTIAL_CHECK: &str = "fixture.partial.check";

/// Lifetime of a root-issued grant (the testkit's `sign_grant`: 365 days).
pub const ROOT_GRANT_MS: i64 = 365 * 24 * 3600 * 1000;

/// One public-API command, naming entities by their real IDs.
#[derive(Clone, Debug)]
pub enum Op {
    Create,
    AddWork {
        pack: PackId,
        eg: u64,
    },
    Start {
        pack: PackId,
        wu: WorkUnitId,
        eg: u64,
    },
    Submit {
        exec: ExecutionId,
        lease: LeaseId,
        key: String,
        value: Option<String>,
    },
    Complete {
        exec: ExecutionId,
        lease: LeaseId,
    },
    Cancel {
        exec: ExecutionId,
    },
    Seal {
        pack: PackId,
        eg: u64,
    },
    Reopen {
        pack: PackId,
        eg: u64,
    },
    Qualify {
        pack: PackId,
        g: u64,
    },
    Promote {
        pack: PackId,
        g: u64,
    },
    Abandon {
        pack: PackId,
        eg: u64,
    },
    Baseline {
        members: Vec<PackId>,
    },
    /// Renews the execution's lease (`HeartbeatExecution`) at `generation`.
    Heartbeat {
        exec: ExecutionId,
        lease: LeaseId,
        generation: u64,
    },
    /// Not a command: the controlled clock moves forward, then the runtime's periodic sweep runs
    /// (AEVC-EXE-0005 "and periodically").
    Advance {
        ms: i64,
    },
    /// The Namespace root revokes the actor's current grant (AEVC-CAP-0005).
    Revoke {
        actor: usize,
    },
    /// The Namespace root issues the actor a new grant (a revocation cannot be undone).
    Regrant {
        actor: usize,
    },
    /// Host-run `kv.expect` (`RunVerification`) for `key` = `value` (`None`: absent);
    /// `rerun`: names the subject's INDETERMINATE invocation in `rerun_of` (AEVC-EXT-0014).
    Verify {
        pack: PackId,
        g: u64,
        key: String,
        value: Option<String>,
        rerun: bool,
    },
    /// `fixture.partial.check` by the misbehaving verifier fixture (`conformance-fixture-partial`,
    /// registered unconfined, so class `external`): `variant` chooses how its exchange ends.
    Partial {
        pack: PackId,
        g: u64,
        variant: &'static str,
        rerun: bool,
    },
    /// KEY principal `from` delegates to principal `to` under its grant `parent`
    /// (`IssueCapabilityGrant`; AEVC-CAP-0003/0004/0009).
    Delegate {
        from: usize,
        parent: usize,
        to: usize,
        actions: Vec<String>,
        depth: u32,
        ttl: i64,
        packs: Option<Vec<PackId>>,
    },
    /// KEY principal `by` revokes grant `grant`, which it issued (AEVC-CAP-0005).
    RevokeGrant {
        by: usize,
        grant: usize,
    },
    /// The Namespace root quarantines / releases a pack (AEVC-LIFE-0006).
    Quarantine {
        pack: PackId,
    },
    Release {
        pack: PackId,
    },
    /// A pack-level `DEPENDS_ON` edge `pack → on` (`AddActiveDependency`; AEVC-ACG-0001/0002).
    Depend {
        pack: PackId,
        eg: u64,
        on: PackId,
    },
    /// `CreateChangePack` with Baseline context `baseline` (model index; AEVC-VRF-0007).
    CreateIn {
        baseline: usize,
    },
    /// `ReopenChangePack` rebased onto Baseline `baseline` (AEVC-VRF-0007).
    Rebase {
        pack: PackId,
        eg: u64,
        baseline: usize,
    },
    /// A class-3 claim (`RegisterEvidence`) saying `kv.expect` passed, for the sealed candidate.
    Claim {
        pack: PackId,
        g: u64,
    },
    /// The Namespace root registers the mandatory gate `kv.expect` = PASS (`RegisterPolicy`).
    Gate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wu {
    Open,
    Completed,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MPack {
    pub state: PackState,
    pub generation: u64,
    /// `(key, Some(value))` for `kv.set`, `(key, None)` for `kv.delete`, in admission order.
    pub effects: Vec<(String, Option<String>)>,
    pub work: Vec<(WorkUnitId, Wu)>,
    pub promoted: Option<Digest>,
    /// The sealed candidate (from the seal receipt).
    pub candidate: Option<Digest>,
    /// Host `kv.expect` results in order: (generation, PASS?).
    pub results: Vec<(u64, bool)>,
    /// The generation whose latest external `kv.expect` invocation is INDETERMINATE.
    pub blocked: Option<u64>,
    /// The generation whose latest `fixture.partial.check` invocation is INDETERMINATE.
    pub blocked_partial: Option<u64>,
    /// Verification results recorded for the partial fixture (all PASS).
    pub partial_results: usize,
    /// While quarantined, the state to restore (AEVC-LIFE-0006).
    pub prev: Option<PackState>,
    /// Baseline context (model Baseline index; `None`: explicitly no Baseline).
    pub context: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct MExec {
    pub pack: PackId,
    pub wu: WorkUnitId,
    pub generation: u64,
    pub live: bool,
    /// The actor that started it (`None` for runs predicted without an actor).
    pub actor: Option<usize>,
    /// Lease expiry on the model clock (ms).
    pub expires: i64,
    /// AEVC-EXE-0005/0006: the lease expired; every later command for it is `EXECUTION_LOST`.
    pub lost: bool,
}

/// Per candidate effect, the grant chain (indices into `Model::grants`, leaf first) its
/// admission was authorized by; empty: not modelled (a run without actors).
pub type Authority = Vec<Vec<usize>>;

/// A capability grant as the spec defines it (spec/capabilities.md).
#[derive(Clone, Debug)]
pub struct MGrant {
    pub subject: usize,
    /// `None`: a Namespace root issued it.
    pub issuer: Option<usize>,
    pub parent: Option<usize>,
    pub actions: Vec<String>,
    pub depth: u32,
    /// `expires_at` on the model clock (ms): valid while `now < expires` (AEVC-CAP-0001).
    pub expires: i64,
    /// `aevc.packs` (AEVC-CAP-0009).
    pub packs: Option<Vec<PackId>>,
    pub revoked: bool,
}

/// The pure reference model. Insertion-ordered so that seeded choices are reproducible.
#[derive(Clone, Debug, Default)]
pub struct Model {
    pub packs: Vec<(PackId, MPack)>,
    pub execs: Vec<(ExecutionId, MExec)>,
    pub baselines: usize,
    /// Model clock (ms since the run started) and the runtime's configured lease (0: leases are
    /// not modelled, as in the step-7a/7f runs whose clock never moves).
    pub now: i64,
    pub lease_ms: i64,
    /// Every grant of the run, in issue order.
    pub grants: Vec<MGrant>,
    /// Per principal (KEY actors first, then ACTOR principals): `Some(k)` for an ACTOR linked
    /// to KEY principal `k` (AEVC-AUTH-0002).
    pub linked: Vec<Option<usize>>,
    /// Per KEY actor: the ACTOR principal its requests name in `act_as` (test setup).
    pub acts_as: Vec<Option<usize>>,
    /// Per KEY actor: its current root-issued grant.
    pub current: Vec<Option<usize>>,
    /// Per pack, the chain each candidate effect was admitted under, in admission order
    /// (parallel to `MPack::effects`).
    pub authority: Vec<(PackId, Authority)>,
    /// Pack-level `DEPENDS_ON` edges `(from, to)`.
    pub deps: Vec<(PackId, PackId)>,
    /// Baseline digests in creation order.
    pub baseline_ids: Vec<Digest>,
    /// Every external verifier invocation that was durably started (AEVC-EXT-0014), in order,
    /// with its outcome: `true` COMPLETED (a result is recorded), `false` INDETERMINATE.
    pub invocations: Vec<bool>,
    /// The partial fixture's registered artifact no longer matches its pinned digest.
    pub partial_tampered: bool,
    /// The mandatory `kv.expect = PASS` gate is registered.
    pub gate: bool,
    /// Test setup, not runtime logic: reference-kv is registered unconfined
    /// (`approve_unconfined`), so its verifier invocations are class `external`
    /// (AEVC-EXT-0014).
    pub external_verifiers: bool,
}

pub type Expect = Result<(), ErrorCode>;

fn state_err(s: PackState) -> ErrorCode {
    // AEVC-LIFE-0005: a promoted pack is immutable; every other refused move is a transition error.
    // AEVC-LIFE-0006: while quarantined, lifecycle commands fail with QUARANTINED.
    match s {
        PackState::Promoted => ErrorCode::ImmutableObject,
        PackState::Quarantined => ErrorCode::Quarantined,
        _ => ErrorCode::InvalidTransition,
    }
}

fn live_state(s: PackState) -> bool {
    matches!(
        s,
        PackState::Open | PackState::Sealed | PackState::Qualified
    )
}

impl Model {
    pub fn pack(&self, id: PackId) -> &MPack {
        &self
            .packs
            .iter()
            .find(|(p, _)| *p == id)
            .expect("model pack")
            .1
    }
    fn pack_mut(&mut self, id: PackId) -> &mut MPack {
        &mut self
            .packs
            .iter_mut()
            .find(|(p, _)| *p == id)
            .expect("model pack")
            .1
    }
    pub fn exec(&self, id: ExecutionId) -> &MExec {
        &self
            .execs
            .iter()
            .find(|(e, _)| *e == id)
            .expect("model exec")
            .1
    }
    fn exec_mut(&mut self, id: ExecutionId) -> &mut MExec {
        &mut self
            .execs
            .iter_mut()
            .find(|(e, _)| *e == id)
            .expect("model exec")
            .1
    }

    /// A CAS write naming `eg` (AEVC-LIFE-0001): a stale generation loses while the pack is live.
    fn cas(p: &MPack, eg: u64) -> Expect {
        if live_state(p.state) && p.generation != eg {
            return Err(ErrorCode::StaleGeneration);
        }
        Ok(())
    }

    /// The execution may still contribute: live, its pack OPEN and at the admitted generation.
    fn admitted(&self, exec: ExecutionId) -> Expect {
        let e = self.exec(exec);
        if e.lost {
            return Err(ErrorCode::ExecutionLost);
        }
        if self.pack(e.pack).state == PackState::Quarantined {
            return Err(ErrorCode::Quarantined); // DEV-18 (e)
        }
        if !e.live {
            return Err(ErrorCode::InvalidTransition);
        }
        let p = self.pack(e.pack);
        if p.state != PackState::Open {
            return Err(state_err(p.state));
        }
        if p.generation != e.generation {
            return Err(ErrorCode::StaleGeneration);
        }
        Ok(())
    }

    /// Composition of promoted packs under `kv.terminal-values`: two members that leave one key
    /// at different terminal values (a delete counts as a value) conflict.
    fn composes(&self, members: &[PackId]) -> bool {
        let terminal = |id: PackId| -> BTreeMap<&str, &Option<String>> {
            self.pack(id)
                .effects
                .iter()
                .map(|(k, v)| (k.as_str(), v))
                .collect()
        };
        let states: Vec<_> = members.iter().map(|m| terminal(*m)).collect();
        for (i, a) in states.iter().enumerate() {
            for b in &states[i + 1..] {
                if a.iter().any(|(k, va)| b.get(k).is_some_and(|vb| vb != va)) {
                    return false;
                }
            }
        }
        true
    }

    /// A Namespace root issues KEY actor `a` a new grant of `ACTIONS` (depth 2, 365 days).
    pub fn issue_root(&mut self, a: usize) {
        self.grants.push(MGrant {
            subject: a,
            issuer: None,
            parent: None,
            actions: ACTIONS.iter().map(|s| s.to_string()).collect(),
            depth: 2,
            expires: self.now + ROOT_GRANT_MS,
            packs: None,
            revoked: false,
        });
        if self.current.len() <= a {
            self.current.resize(a + 1, None);
        }
        self.current[a] = Some(self.grants.len() - 1);
    }

    /// The KEY actor's current root grant is revoked.
    pub fn actor_revoked(&self, a: usize) -> bool {
        self.current
            .get(a)
            .copied()
            .flatten()
            .is_some_and(|g| self.grants[g].revoked)
    }

    /// The principal a KEY actor's requests are authorized for (AEVC-AUTH-0002).
    pub fn subject(&self, actor: usize) -> usize {
        self.acts_as.get(actor).copied().flatten().unwrap_or(actor)
    }

    /// A grant and its ancestors, leaf first.
    pub fn chain(&self, g: usize) -> Vec<usize> {
        let mut c = vec![g];
        while let Some(p) = self.grants[*c.last().expect("chain")].parent {
            c.push(p);
        }
        c
    }

    /// AEVC-CAP-0005 (the grant or any ancestor revoked) and AEVC-CAP-0001 (expired: the
    /// validity window is `[not_before, expires_at)`).
    pub fn chain_state(&self, g: usize) -> Expect {
        // AEVC-CAP-0010 (DEV-18 (a)): expiry anywhere in the chain before revocation.
        let c = self.chain(g);
        if c.iter().any(|i| self.now >= self.grants[*i].expires) {
            return Err(ErrorCode::CapabilityExpired);
        }
        if c.iter().any(|i| self.grants[*i].revoked) {
            return Err(ErrorCode::CapabilityRevoked);
        }
        Ok(())
    }

    /// spec/capabilities.md: `p.*` matches any action with prefix `p.` and one more segment.
    fn pattern(p: &str, action: &str) -> bool {
        p == "*"
            || p == action
            || p.strip_suffix(".*").is_some_and(|pre| {
                action.len() > pre.len() + 1
                    && action.starts_with(pre)
                    && action.as_bytes()[pre.len()] == b'.'
            })
    }

    /// AEVC-CAP-0007/0009 matching, then AEVC-AUTH-0003: the first grant of `subject` matching
    /// `(action, pack)` whose chain is valid. A constrained grant never matches a check without
    /// a pack. No matching grant: FORBIDDEN; otherwise CAPABILITY_EXPIRED if any matching chain
    /// is expired, else CAPABILITY_REVOKED (AEVC-CAP-0010, DEV-18 (a)).
    pub fn authorize(
        &self,
        subject: usize,
        action: &str,
        pack: Option<PackId>,
    ) -> Result<usize, ErrorCode> {
        let mut failure = None;
        for (i, g) in self.grants.iter().enumerate() {
            if g.subject != subject || !g.actions.iter().any(|p| Self::pattern(p, action)) {
                continue;
            }
            if let Some(ps) = &g.packs {
                if !pack.is_some_and(|p| ps.contains(&p)) {
                    continue;
                }
            }
            match self.chain_state(i) {
                Ok(()) => return Ok(i),
                Err(c) if failure != Some(ErrorCode::CapabilityExpired) => failure = Some(c),
                Err(_) => {}
            }
        }
        Err(failure.unwrap_or(ErrorCode::Forbidden))
    }

    /// The principal holds a grant whose chain is valid.
    pub fn holds_valid(&self, subject: usize) -> bool {
        (0..self.grants.len())
            .any(|i| self.grants[i].subject == subject && self.chain_state(i).is_ok())
    }

    /// AEVC-CAP-0003: the child is valid under its parent (issue-time refusal codes are not
    /// specified, DEV-18, so randomized schedules issue only valid children).
    pub fn delegation_valid(&self, op: &Op) -> bool {
        let Op::Delegate {
            from,
            parent,
            actions,
            depth,
            ttl,
            packs,
            ..
        } = op
        else {
            return false;
        };
        let p = &self.grants[*parent];
        p.subject == *from
            && self.chain_state(*parent).is_ok()
            && p.depth > 0
            && *depth < p.depth
            && self.now + ttl <= p.expires
            && actions
                .iter()
                .all(|a| p.actions.iter().any(|pp| pp == a || Self::pattern(pp, a)))
            && match (&p.packs, packs) {
                (None, _) => true,
                (Some(pp), Some(c)) => c.iter().all(|x| pp.contains(x)),
                (Some(_), None) => false,
            }
    }

    /// AEVC-LIFE-0008: an effect whose recorded chain holds a grant revoked since fails
    /// revalidation (expiry after admission does not).
    fn revoked_effects(&self, pack: PackId) -> bool {
        self.authority
            .iter()
            .find(|(p, _)| *p == pack)
            .is_some_and(|(_, v)| v.iter().flatten().any(|g| self.grants[*g].revoked))
    }

    /// The action and pack a command is authorized for (spec/authority.md, AEVC-CAP-0009).
    fn required(&self, op: &Op) -> Option<(&'static str, Option<PackId>)> {
        Some(match op {
            Op::Create | Op::CreateIn { .. } => ("changepack.create", None),
            Op::AddWork { pack, .. } | Op::Depend { pack, .. } => {
                ("changepack.mutate", Some(*pack))
            }
            Op::Start { pack, .. } => ("execution.start", Some(*pack)),
            Op::Heartbeat { exec, .. } | Op::Complete { exec, .. } => {
                ("execution.start", Some(self.exec(*exec).pack))
            }
            Op::Submit { exec, .. } => ("kv.write", Some(self.exec(*exec).pack)),
            Op::Cancel { exec } => ("execution.cancel", Some(self.exec(*exec).pack)),
            Op::Seal { pack, .. } => ("changepack.seal", Some(*pack)),
            Op::Reopen { pack, .. } | Op::Rebase { pack, .. } => ("changepack.reopen", Some(*pack)),
            Op::Abandon { pack, .. } => ("changepack.abandon", Some(*pack)),
            Op::Qualify { pack, .. } | Op::Verify { pack, .. } | Op::Partial { pack, .. } => {
                ("verification.run", Some(*pack))
            }
            Op::Promote { pack, .. } => ("changepack.promote", Some(*pack)),
            Op::Claim { pack, .. } => ("evidence.append", Some(*pack)),
            Op::Baseline { .. } => ("baseline.create", None),
            Op::Delegate { .. } => ("grant.issue", None),
            Op::RevokeGrant { .. } => ("grant.revoke", None),
            _ => return None,
        })
    }

    /// The dependency `from → to` would close a cycle (AEVC-ACG-0002).
    fn closes_cycle(&self, from: PackId, to: PackId) -> bool {
        let mut stack = vec![to];
        let mut seen = vec![];
        while let Some(n) = stack.pop() {
            if n == from {
                return true;
            }
            if seen.contains(&n) {
                continue;
            }
            seen.push(n);
            stack.extend(self.deps.iter().filter(|(a, _)| *a == n).map(|(_, b)| *b));
        }
        false
    }

    /// AEVC-EXE-0005: the sweep marks every live execution whose lease has expired `LOST`.
    /// Called when the clock moves (the runtime's periodic sweep).
    pub fn sweep(&mut self) {
        if self.lease_ms == 0 {
            return;
        }
        let now = self.now;
        for (_, e) in &mut self.execs {
            if e.live && now >= e.expires {
                e.live = false;
                e.lost = true;
            }
        }
    }

    /// The candidate's terminal value of `key` (`kv.set` value, `None` after a delete or never
    /// set), as `kv.expect` reads it (reference-kv documentation).
    fn terminal(&self, pack: PackId, key: &str) -> Option<String> {
        self.pack(pack)
            .effects
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| v.clone())
    }

    /// AEVC-VRF-0003: the latest host result bound to the current generation decides.
    fn verified(&self, pack: PackId) -> bool {
        let p = self.pack(pack);
        p.results
            .iter()
            .rev()
            .find(|(g, _)| *g == p.generation)
            .is_some_and(|(_, pass)| *pass)
    }

    /// What `RefreshQualification` decides (AEVC-VRF-0005): without the gate, ALLOW; with it,
    /// ALLOW only when the latest current-generation `kv.expect` passed. Claims never count.
    pub fn qualifies(&self, pack: PackId) -> bool {
        !self.gate || self.verified(pack)
    }

    /// The controlled clock moves forward by `ms`; the periodic sweep follows.
    pub fn advance(&mut self, ms: i64) {
        self.now += ms;
        self.sweep();
    }

    /// `predict` for a command issued by `actor` (authority is modelled per actor).
    pub fn predict_by(&self, actor: Option<usize>, op: &Op) -> Expect {
        match op {
            Op::Advance { .. } => return Ok(()),
            // Root commands: the root holds every action.
            Op::Revoke { actor } => {
                return if self.actor_revoked(*actor) {
                    Err(ErrorCode::CapabilityRevoked)
                } else {
                    Ok(())
                }
            }
            Op::Regrant { .. } | Op::Gate => return Ok(()),
            Op::Quarantine { pack } => {
                return match self.pack(*pack).state {
                    PackState::Open | PackState::Sealed | PackState::Qualified => Ok(()),
                    s => Err(state_err(s)),
                }
            }
            // AEVC-LIFE-0006: only a quarantined pack is released.
            Op::Release { pack } => {
                return match self.pack(*pack).state {
                    PackState::Quarantined => Ok(()),
                    s => Err(state_err(s)),
                }
            }
            _ => {}
        }
        // AEVC-EXE-0004 (DEV-18 (g)): the owner of a LOST execution learns EXECUTION_LOST before
        // its own authority is checked; on a live execution its grant failures apply.
        if let (
            Some(a),
            Op::Submit { exec, .. } | Op::Complete { exec, .. } | Op::Heartbeat { exec, .. },
        ) = (actor, op)
        {
            let e = self.exec(*exec);
            if e.lost && e.actor.map(|o| self.subject(o)) == Some(self.subject(a)) {
                return Err(ErrorCode::ExecutionLost);
            }
        }
        // Authorization before state (AEVC-AUTH-0003/0004). A grant is issued and revoked by
        // the KEY principal itself; other requests act for the actor's `act_as` principal.
        if let (Some(a), Some((action, pack))) = (actor, self.required(op)) {
            let s = match op {
                Op::Delegate { from, .. } => *from,
                Op::RevokeGrant { by, .. } => *by,
                _ => self.subject(a),
            };
            self.authorize(s, action, pack)?;
            // AEVC-EXE-0002: the effect kinds' required actions over the allowed resources.
            if let Op::Start { pack, .. } = op {
                self.authorize(s, "kv.write", Some(*pack))?;
            }
        }
        self.predict(op)
    }

    /// State a refused command still changes: an external verifier terminated for an
    /// out-of-scope read is INDETERMINATE (AEVC-EXT-0014, AEVC-VRF-0008).
    pub fn reject(&mut self, op: &Op, code: ErrorCode) {
        if code == ErrorCode::ExtensionFailed && self.external_verifiers {
            self.indeterminate(op);
        }
    }

    /// AEVC-EXT-0014: an external invocation that was started and has no committed result is
    /// INDETERMINATE and blocks its verifier on the subject until a run names it.
    pub fn indeterminate(&mut self, op: &Op) {
        match op {
            Op::Verify { pack, g, .. } => self.pack_mut(*pack).blocked = Some(*g),
            Op::Partial { pack, g, .. } => self.pack_mut(*pack).blocked_partial = Some(*g),
            _ => return,
        }
        self.invocations.push(false);
    }

    /// An external verification: two commits (the invocation's start, then its outcome).
    pub fn external(&self, op: &Op) -> bool {
        self.external_verifiers && matches!(op, Op::Verify { .. } | Op::Partial { .. })
    }

    pub fn predict(&self, op: &Op) -> Expect {
        use PackState::*;
        match op {
            Op::Advance { .. } | Op::Regrant { .. } | Op::Gate => Ok(()),
            // AEVC-VRF-0001, then AEVC-EXT-0014 (a pending INDETERMINATE invocation needs
            // `rerun_of`), then AEVC-VRF-0008 (the read scope is the candidate's targets).
            Op::Verify {
                pack,
                g,
                key,
                rerun,
                ..
            } => {
                let p = self.pack(*pack);
                match p.state {
                    Open => Err(ErrorCode::InvalidTransition),
                    Sealed | Qualified if p.generation != *g => Err(ErrorCode::StaleGeneration),
                    Sealed | Qualified if p.blocked == Some(*g) && !rerun => {
                        Err(ErrorCode::Conflict)
                    }
                    Sealed | Qualified if !p.effects.iter().any(|(k, _)| k == key) => {
                        Err(ErrorCode::ExtensionFailed)
                    }
                    Sealed | Qualified => Ok(()),
                    s => Err(state_err(s)),
                }
            }
            // Only generated for a sealed or qualified pack at its current generation.
            Op::Claim { .. } => Ok(()),
            // AEVC-CAP-0003; the refusal code is unspecified (DEV-18): scripted only.
            Op::Delegate { .. } if self.delegation_valid(op) => Ok(()),
            Op::Delegate { .. } => Err(ErrorCode::Forbidden),
            // AEVC-CAP-0005: the revoker must be the issuer (or a root); revoked stays revoked.
            Op::RevokeGrant { by, grant } => {
                let g = &self.grants[*grant];
                if g.issuer != Some(*by) {
                    Err(ErrorCode::Forbidden)
                } else if g.revoked {
                    Err(ErrorCode::AlreadyExists) // AEVC-CAP-0005 (DEV-18 (d))
                } else {
                    Ok(())
                }
            }
            Op::Quarantine { .. } | Op::Release { .. } => self.predict_by(None, op),
            Op::Depend { pack, eg, on } => {
                let p = self.pack(*pack);
                Self::cas(p, *eg)?;
                if p.state != Open {
                    return Err(state_err(p.state));
                }
                if self.deps.contains(&(*pack, *on)) {
                    return Err(ErrorCode::AlreadyExists); // AEVC-ACG-0004 (DEV-18 (h))
                }
                if self.closes_cycle(*pack, *on) {
                    return Err(ErrorCode::DependencyCycle);
                }
                Ok(())
            }
            Op::CreateIn { .. } => Ok(()),
            Op::Rebase { pack, eg, .. } => {
                let p = self.pack(*pack);
                Self::cas(p, *eg)?;
                if !matches!(p.state, Sealed | Qualified) {
                    return Err(state_err(p.state));
                }
                Ok(())
            }
            Op::Revoke { actor } => {
                if self.actor_revoked(*actor) {
                    Err(ErrorCode::CapabilityRevoked)
                } else {
                    Ok(())
                }
            }
            Op::Heartbeat {
                exec, generation, ..
            } => {
                // AEVC-EXE-0004/0005/0006 only: the current lease, the execution's own
                // generation, and a live execution. The pack's generation is a submit rule
                // (AEVC-EXE-0008); step 7g's first randomized runs (seeds 0x5eed0008 and
                // 0x5eed0003) showed the model wrongly applying it to heartbeats.
                let e = self.exec(*exec);
                if e.lost {
                    return Err(ErrorCode::ExecutionLost);
                }
                // AEVC-LIFE-0006 (DEV-18 (e)): no worker command while the pack is quarantined.
                if self.pack(e.pack).state == PackState::Quarantined {
                    return Err(ErrorCode::Quarantined);
                }
                if !e.live {
                    return Err(ErrorCode::InvalidTransition);
                }
                if *generation != e.generation {
                    return Err(ErrorCode::StaleGeneration);
                }
                Ok(())
            }
            // AEVC-VRF-0001, AEVC-EXT-0014, then AEVC-EXT-0020: only an exchange that ends with
            // a clean exit after the result frame succeeds.
            Op::Partial {
                pack,
                g,
                variant,
                rerun,
            } => {
                let p = self.pack(*pack);
                match p.state {
                    Open => Err(ErrorCode::InvalidTransition),
                    Sealed | Qualified if p.generation != *g => Err(ErrorCode::StaleGeneration),
                    Sealed | Qualified if p.blocked_partial == Some(*g) && !rerun => {
                        Err(ErrorCode::Conflict)
                    }
                    // AEVC-EXT-0021: refused before anything runs or is journaled.
                    Sealed | Qualified if self.partial_tampered => {
                        Err(ErrorCode::ExtensionIncompatible)
                    }
                    Sealed | Qualified if *variant != "complete-then-exit" => {
                        Err(ErrorCode::ExtensionFailed)
                    }
                    Sealed | Qualified => Ok(()),
                    s => Err(state_err(s)),
                }
            }
            Op::Create => Ok(()),
            Op::AddWork { pack, eg } => {
                let p = self.pack(*pack);
                Self::cas(p, *eg)?;
                if p.state != Open {
                    return Err(state_err(p.state));
                }
                Ok(())
            }
            Op::Start { pack, wu, eg } => {
                let p = self.pack(*pack);
                if p.state != Open {
                    return Err(state_err(p.state));
                }
                if p.generation != *eg {
                    return Err(ErrorCode::StaleGeneration);
                }
                match p.work.iter().find(|(w, _)| w == wu) {
                    Some((_, Wu::Open)) => {}
                    Some(_) => return Err(ErrorCode::InvalidTransition),
                    None => return Err(ErrorCode::NotFound),
                }
                // AEVC-EXE-0001 / AEVC-ACG-0003: every pack it waits on is SEALED, QUALIFIED or
                // PROMOTED.
                let waiting = self.deps.iter().any(|(a, b)| {
                    *a == *pack && !matches!(self.pack(*b).state, Sealed | Qualified | Promoted)
                });
                if waiting {
                    return Err(ErrorCode::ExecutionNotReady);
                }
                Ok(())
            }
            Op::Submit { exec, .. } | Op::Complete { exec, .. } => self.admitted(*exec),
            Op::Cancel { exec } => {
                let e = self.exec(*exec);
                if e.lost {
                    Err(ErrorCode::ExecutionLost)
                } else if self.pack(e.pack).state == PackState::Quarantined {
                    Err(ErrorCode::Quarantined) // DEV-18 (e), after authorization
                } else if e.live {
                    Ok(())
                } else {
                    Err(ErrorCode::InvalidTransition)
                }
            }
            Op::Seal { pack, eg } => {
                let p = self.pack(*pack);
                Self::cas(p, *eg)?;
                if p.state != Open {
                    return Err(state_err(p.state));
                }
                if self.execs.iter().any(|(_, e)| e.live && e.pack == *pack) {
                    return Err(ErrorCode::Conflict);
                }
                // AEVC-LIFE-0008: only revocation fails, so CAPABILITY_REVOKED; the pack stays OPEN.
                if self.revoked_effects(*pack) {
                    return Err(ErrorCode::CapabilityRevoked);
                }
                Ok(())
            }
            Op::Reopen { pack, eg } => {
                let p = self.pack(*pack);
                Self::cas(p, *eg)?;
                if !matches!(p.state, Sealed | Qualified) {
                    return Err(state_err(p.state));
                }
                Ok(())
            }
            Op::Qualify { pack, g } => {
                let p = self.pack(*pack);
                if !matches!(p.state, Sealed | Qualified) {
                    return Err(state_err(p.state));
                }
                if p.generation != *g {
                    return Err(ErrorCode::StaleGeneration);
                }
                Ok(())
            }
            Op::Promote { pack, g } => {
                let p = self.pack(*pack);
                match p.state {
                    Qualified => {}
                    Open | Sealed => return Err(ErrorCode::NotQualified),
                    s => return Err(state_err(s)),
                }
                if p.generation != *g {
                    return Err(ErrorCode::StaleGeneration);
                }
                // AEVC-PRO-0001: promotion repeats the seal revalidation of AEVC-LIFE-0008.
                if self.revoked_effects(*pack) {
                    return Err(ErrorCode::CapabilityRevoked);
                }
                // AEVC-PRO-0001: the gate policies must still allow over the current facts.
                if !self.qualifies(*pack) {
                    return Err(ErrorCode::PolicyDenied);
                }
                // AEVC-PRO-0001: every pack this pack depends on is already promoted.
                if self
                    .deps
                    .iter()
                    .any(|(a, b)| *a == *pack && self.pack(*b).state != Promoted)
                {
                    return Err(ErrorCode::DependencyMissing);
                }
                Ok(())
            }
            Op::Abandon { pack, eg } => {
                let p = self.pack(*pack);
                Self::cas(p, *eg)?;
                // AEVC-LIFE-0006 (DEV-19): a quarantined pack may be abandoned directly, under
                // the same compare-and-set (AEVC-LIFE-0001); seed 0x5eed0037 found the model
                // skipping it for the quarantined case.
                if !live_state(p.state) && p.state != PackState::Quarantined {
                    return Err(state_err(p.state));
                }
                if p.generation != *eg {
                    return Err(ErrorCode::StaleGeneration);
                }
                Ok(())
            }
            Op::Baseline { members } => {
                // AEVC-CMP-0001: every dependency of a member is a member.
                let missing = self
                    .deps
                    .iter()
                    .any(|(a, b)| members.contains(a) && !members.contains(b));
                if missing {
                    Err(ErrorCode::DependencyMissing)
                } else if self.composes(members) {
                    Ok(())
                } else {
                    Err(ErrorCode::CompositionInvalid)
                }
            }
        }
    }

    /// Applies an accepted `op`, taking created IDs from its receipt.
    pub fn apply(&mut self, op: &Op, r: &CommandReceipt) -> Result<(), String> {
        self.apply_by(None, op, r)
    }

    /// `apply` for a command issued by `actor` (records whose authority admitted what).
    pub fn apply_by(
        &mut self,
        actor: Option<usize>,
        op: &Op,
        r: &CommandReceipt,
    ) -> Result<(), String> {
        let id = || r.result.id.clone().ok_or("receipt has no id");
        match op {
            Op::Advance { .. } => return Err("Advance is applied with `advance`".into()),
            Op::Heartbeat { exec, .. } => {
                let (now, lease) = (self.now, self.lease_ms);
                self.exec_mut(*exec).expires = now + lease;
                return Ok(());
            }
            Op::Revoke { actor } => {
                let g = self.current[*actor].ok_or("no current grant")?;
                self.grants[g].revoked = true;
                return Ok(());
            }
            Op::Regrant { actor } => {
                self.issue_root(*actor);
                return Ok(());
            }
            Op::Delegate {
                from,
                parent,
                to,
                actions,
                depth,
                ttl,
                packs,
            } => {
                self.grants.push(MGrant {
                    subject: *to,
                    issuer: Some(*from),
                    parent: Some(*parent),
                    actions: actions.clone(),
                    depth: *depth,
                    expires: self.now + ttl,
                    packs: packs.clone(),
                    revoked: false,
                });
                return Ok(());
            }
            Op::RevokeGrant { grant, .. } => {
                self.grants[*grant].revoked = true;
                return Ok(());
            }
            Op::Quarantine { pack } => {
                let p = self.pack_mut(*pack);
                p.prev = Some(p.state);
                p.state = PackState::Quarantined;
                // AEVC-LIFE-0006 (DEV-18 (f)): live attempts are CANCELLED in the same commit.
                for (_, e) in self.execs.iter_mut() {
                    if e.pack == *pack && e.live {
                        e.live = false;
                    }
                }
                return Ok(());
            }
            Op::Release { pack } => {
                let p = self.pack_mut(*pack);
                p.state = p.prev.take().ok_or("release of a pack not quarantined")?;
                return Ok(());
            }
            Op::Depend { pack, on, .. } => {
                self.deps.push((*pack, *on));
                self.pack_mut(*pack).generation += 1;
                return Ok(());
            }
            Op::Rebase { pack, baseline, .. } => {
                let p = self.pack_mut(*pack);
                p.state = PackState::Open;
                p.generation += 1;
                p.context = Some(*baseline);
                return Ok(());
            }
            Op::Gate => {
                self.gate = true;
                return Ok(());
            }
            Op::Verify {
                pack, key, value, ..
            } => {
                // The model's own verdict, compared with the runtime's.
                let pass = self.terminal(*pack, key) == *value;
                let got = r.result.state.as_deref();
                let want = if pass { "PASS" } else { "FAIL" };
                if got != Some(want) {
                    return Err(format!("kv.expect: model {want}, runtime {got:?}"));
                }
                if self.external_verifiers {
                    self.invocations.push(true);
                }
                let p = self.pack_mut(*pack);
                p.results.push((p.generation, pass));
                p.blocked = None;
                // AEVC-VRF-0004: a new result returns a QUALIFIED pack to SEALED.
                if p.state == PackState::Qualified {
                    p.state = PackState::Sealed;
                }
                return Ok(());
            }
            Op::Partial { pack, .. } => {
                if r.result.state.as_deref() != Some("PASS") {
                    return Err(format!("partial fixture: runtime {:?}", r.result.state));
                }
                self.invocations.push(true);
                let p = self.pack_mut(*pack);
                p.partial_results += 1;
                p.blocked_partial = None;
                if p.state == PackState::Qualified {
                    p.state = PackState::Sealed;
                }
                return Ok(());
            }
            Op::Claim { pack, .. } => {
                let p = self.pack_mut(*pack);
                if p.state == PackState::Qualified {
                    p.state = PackState::Sealed;
                }
                return Ok(());
            }
            _ => {}
        }
        match op {
            Op::Advance { .. }
            | Op::Heartbeat { .. }
            | Op::Revoke { .. }
            | Op::Regrant { .. }
            | Op::Gate
            | Op::Verify { .. }
            | Op::Partial { .. }
            | Op::Claim { .. }
            | Op::Delegate { .. }
            | Op::RevokeGrant { .. }
            | Op::Quarantine { .. }
            | Op::Release { .. }
            | Op::Depend { .. }
            | Op::Rebase { .. } => unreachable!(),
            Op::Create | Op::CreateIn { .. } => {
                let context = match op {
                    Op::CreateIn { baseline } => Some(*baseline),
                    _ => None,
                };
                let pack: PackId = id()?.parse().map_err(|_| "pack id")?;
                self.packs.push((
                    pack,
                    MPack {
                        state: PackState::Open,
                        generation: 1,
                        effects: vec![],
                        work: vec![],
                        promoted: None,
                        candidate: None,
                        results: vec![],
                        blocked: None,
                        blocked_partial: None,
                        partial_results: 0,
                        prev: None,
                        context,
                    },
                ));
                self.authority.push((pack, vec![]));
            }
            Op::AddWork { pack, .. } => {
                let wu: WorkUnitId = id()?.parse().map_err(|_| "work unit id")?;
                let p = self.pack_mut(*pack);
                p.generation += 1;
                p.work.push((wu, Wu::Open));
            }
            Op::Start { pack, wu, eg } => {
                let exec: ExecutionId = id()?.parse().map_err(|_| "execution id")?;
                self.execs.push((
                    exec,
                    MExec {
                        pack: *pack,
                        wu: *wu,
                        generation: *eg,
                        live: true,
                        actor,
                        expires: self.now + self.lease_ms,
                        lost: false,
                    },
                ));
            }
            Op::Submit {
                exec, key, value, ..
            } => {
                if r.result.state.as_deref() != Some("APPLIED") {
                    return Err(format!("effect not applied: {:?}", r.result.state));
                }
                let (pack, by) = {
                    let e = self.exec(*exec);
                    (e.pack, e.actor)
                };
                // The chain recorded at admission (AEVC-EXE-0007, AEVC-LIFE-0008).
                let chain = by
                    .and_then(|a| self.authorize(self.subject(a), "kv.write", Some(pack)).ok())
                    .map(|g| self.chain(g))
                    .unwrap_or_default();
                self.pack_mut(pack)
                    .effects
                    .push((key.clone(), value.clone()));
                if let Some((_, v)) = self.authority.iter_mut().find(|(p, _)| *p == pack) {
                    v.push(chain);
                }
            }
            Op::Complete { exec, .. } => {
                let (pack, wu) = {
                    let e = self.exec_mut(*exec);
                    e.live = false;
                    (e.pack, e.wu)
                };
                if let Some(w) = self.pack_mut(pack).work.iter_mut().find(|(w, _)| *w == wu) {
                    w.1 = Wu::Completed;
                }
            }
            Op::Cancel { exec } => self.exec_mut(*exec).live = false,
            Op::Seal { pack, .. } => {
                let p = self.pack_mut(*pack);
                p.state = PackState::Sealed;
                p.candidate = r.result.digest;
            }
            Op::Reopen { pack, .. } => {
                let p = self.pack_mut(*pack);
                p.state = PackState::Open;
                p.generation += 1;
            }
            Op::Qualify { pack, .. } => {
                // AEVC-VRF-0005: ALLOW → QUALIFIED; DENY leaves or returns it SEALED.
                let allow = self.qualifies(*pack);
                let got = r.result.state.as_deref() == Some("QUALIFIED");
                if got != allow {
                    return Err(format!(
                        "qualification: model {}, runtime {:?}",
                        if allow { "QUALIFIED" } else { "not qualified" },
                        r.result.state
                    ));
                }
                self.pack_mut(*pack).state = if allow {
                    PackState::Qualified
                } else {
                    PackState::Sealed
                };
            }
            Op::Promote { pack, .. } => {
                let d = r.result.digest.ok_or("promotion without digest")?;
                let p = self.pack_mut(*pack);
                p.state = PackState::Promoted;
                p.promoted = Some(d);
            }
            Op::Abandon { pack, .. } => {
                let p = self.pack_mut(*pack);
                p.state = PackState::Abandoned;
                p.prev = None;
                for w in &mut p.work {
                    if w.1 == Wu::Open {
                        w.1 = Wu::Cancelled;
                    }
                }
                // AEVC-LIFE-0006 (interpretation 6, owner refinement at step 7j): live attempts
                // are CANCELLED in the abandonment's commit.
                for (_, e) in self.execs.iter_mut() {
                    if e.pack == *pack && e.live {
                        e.live = false;
                    }
                }
            }
            Op::Baseline { .. } => {
                self.baselines += 1;
                if let Some(d) = r.result.digest {
                    self.baseline_ids.push(d);
                }
            }
        }
        Ok(())
    }

    /// Short, ID-free description for traces: entities by creation index.
    pub fn describe(&self, op: &Op) -> String {
        let p = |id: &PackId| {
            self.packs
                .iter()
                .position(|(x, _)| x == id)
                .map_or("P?".into(), |i| format!("P{i}"))
        };
        let x = |id: &ExecutionId| {
            self.execs
                .iter()
                .position(|(e, _)| e == id)
                .map_or("X?".into(), |i| format!("X{i}"))
        };
        match op {
            Op::Create => "Create".into(),
            Op::AddWork { pack, eg } => format!("AddWork {} eg={eg}", p(pack)),
            Op::Start { pack, eg, .. } => format!("Start {} eg={eg}", p(pack)),
            Op::Submit {
                exec, key, value, ..
            } => format!("Submit {} {key}={value:?}", x(exec)),
            Op::Complete { exec, .. } => format!("Complete {}", x(exec)),
            Op::Cancel { exec } => format!("Cancel {}", x(exec)),
            Op::Seal { pack, eg } => format!("Seal {} eg={eg}", p(pack)),
            Op::Reopen { pack, eg } => format!("Reopen {} eg={eg}", p(pack)),
            Op::Qualify { pack, g } => format!("Qualify {} g={g}", p(pack)),
            Op::Promote { pack, g } => format!("Promote {} g={g}", p(pack)),
            Op::Abandon { pack, eg } => format!("Abandon {} eg={eg}", p(pack)),
            Op::Baseline { members } => {
                format!(
                    "Baseline [{}]",
                    members.iter().map(p).collect::<Vec<_>>().join(",")
                )
            }
            Op::Heartbeat {
                exec, generation, ..
            } => format!("Heartbeat {} g={generation}", x(exec)),
            Op::Advance { ms } => format!("Advance {ms} ms"),
            Op::Revoke { actor } => format!("Revoke a{actor}"),
            Op::Regrant { actor } => format!("Regrant a{actor}"),
            Op::Verify {
                pack,
                g,
                key,
                value,
                rerun,
            } => format!(
                "Verify {} g={g} {key}={value:?}{}",
                p(pack),
                if *rerun { " rerun" } else { "" }
            ),
            Op::Claim { pack, g } => format!("Claim {} g={g}", p(pack)),
            Op::Partial {
                pack,
                g,
                variant,
                rerun,
            } => format!(
                "Partial {} g={g} {variant}{}",
                p(pack),
                if *rerun { " rerun" } else { "" }
            ),
            Op::Delegate {
                from,
                parent,
                to,
                actions,
                depth,
                ttl,
                packs,
            } => format!(
                "Delegate a{from}/G{parent} -> p{to} {actions:?} d={depth} ttl={ttl}{}",
                packs.as_ref().map_or(String::new(), |ps| format!(
                    " packs={:?}",
                    ps.iter().map(p).collect::<Vec<_>>()
                ))
            ),
            Op::RevokeGrant { by, grant } => format!("RevokeGrant a{by} G{grant}"),
            Op::Quarantine { pack } => format!("Quarantine {}", p(pack)),
            Op::Release { pack } => format!("Release {}", p(pack)),
            Op::Depend { pack, eg, on } => format!("Depend {} eg={eg} on {}", p(pack), p(on)),
            Op::CreateIn { baseline } => format!("CreateIn B{baseline}"),
            Op::Rebase { pack, eg, baseline } => {
                format!("Rebase {} eg={eg} onto B{baseline}", p(pack))
            }
            Op::Gate => "Gate kv.expect=PASS".into(),
        }
    }
}

pub fn command(h: &Harness, op: &Op) -> Command {
    command_with(op, |pack, eg, wu| h.execution_request(pack, eg, wu))
}

/// The command for `op`; `start` builds the execution request (each backend has its own
/// provider registration).
pub fn command_with(
    op: &Op,
    start: impl Fn(PackId, u64, WorkUnitId) -> ExecutionRequest,
) -> Command {
    match op.clone() {
        Op::Create => Command::CreateChangePack {
            spec: PackSpec::default(),
        },
        Op::AddWork { pack, eg } => Command::AddWorkUnit {
            pack,
            expected_generation: eg,
            kind: "org.example.task".into(),
            spec: None,
            depends_on: vec![],
        },
        Op::Start { pack, wu, eg } => Command::StartExecution {
            request: start(pack, eg, wu),
        },
        Op::Submit {
            exec,
            lease,
            key,
            value,
        } => Command::SubmitEffectProposal {
            execution: exec,
            lease,
            effect: match value {
                Some(v) => kv_set(&key, &v),
                None => kv_delete(&key),
            },
            idempotency_key: None,
        },
        Op::Complete { exec, lease } => Command::CompleteExecution {
            execution: exec,
            lease,
        },
        Op::Cancel { exec } => Command::CancelExecution {
            execution: exec,
            reason: None,
        },
        Op::Seal { pack, eg } => Command::SealChangePack {
            pack,
            expected_generation: eg,
        },
        Op::Reopen { pack, eg } => Command::ReopenChangePack {
            pack,
            expected_generation: eg,
            baseline_context: None,
        },
        Op::Qualify { pack, g } => Command::RefreshQualification {
            pack,
            generation: g,
        },
        Op::Promote { pack, g } => Command::PromoteChangePack {
            pack,
            generation: g,
        },
        Op::Abandon { pack, eg } => Command::AbandonChangePack {
            pack,
            expected_generation: eg,
        },
        Op::Baseline { .. } => unreachable!("built by the simulator with member digests"),
        Op::Heartbeat {
            exec,
            lease,
            generation,
        } => Command::HeartbeatExecution {
            execution: exec,
            lease,
            generation,
        },
        Op::Verify {
            pack,
            g,
            key,
            value,
            ..
        } => Command::RunVerification {
            pack,
            generation: g,
            verifier: "kv.expect".into(),
            config: Some(match value {
                Some(v) => serde_json::json!({"key": key, "value": v}),
                None => serde_json::json!({"key": key, "absent": true}),
            }),
            evidence: vec![],
            rerun_of: None,
        },
        Op::Gate => Command::RegisterPolicy {
            document: serde_json::from_value(serde_json::json!({
                "name": "org.openaevc.sim.kv-gate",
                "rules": [{"id": "expect-pass",
                           "expr": {"verifier": {"kind": "kv.expect", "status": "PASS"}}}]
            }))
            .expect("policy"),
            mandatory: true,
        },
        Op::Partial {
            pack, g, variant, ..
        } => Command::RunVerification {
            pack,
            generation: g,
            verifier: PARTIAL_CHECK.into(),
            config: Some(serde_json::json!({ "variant": variant })),
            evidence: vec![],
            rerun_of: None,
        },
        Op::Quarantine { pack } => Command::QuarantineChangePack {
            pack,
            reason: "org.openaevc.sim".into(),
        },
        Op::Release { pack } => Command::ReleaseQuarantine { pack },
        Op::Depend { pack, eg, on } => Command::AddActiveDependency {
            pack,
            expected_generation: eg,
            from: pack.into(),
            to: on.into(),
            kind: ActiveEdgeKind::DependsOn,
            annotations: BTreeMap::new(),
        },
        Op::Advance { .. }
        | Op::Revoke { .. }
        | Op::Regrant { .. }
        | Op::Claim { .. }
        | Op::Delegate { .. }
        | Op::RevokeGrant { .. }
        | Op::CreateIn { .. }
        | Op::Rebase { .. } => {
            unreachable!("run by the simulator: the clock, grants, claims, Baseline contexts")
        }
    }
}

fn served_effects(p: &ChangePack) -> Vec<(String, Option<String>)> {
    p.candidate_effects
        .iter()
        .map(|e| {
            let v = (e.kind == "kv.set")
                .then(|| e.payload["value"].as_str().map(str::to_owned))
                .flatten();
            (e.target.locator.clone(), v)
        })
        .collect()
}

fn served_work(p: &ChangePack) -> Vec<(WorkUnitId, Wu)> {
    p.work_units
        .iter()
        .map(|w| {
            let s = match w.state {
                WorkUnitState::Open => Wu::Open,
                WorkUnitState::Completed => Wu::Completed,
                WorkUnitState::Cancelled => Wu::Cancelled,
            };
            (w.id, s)
        })
        .collect()
}

/// Compares every pack the runtime serves with the model.
pub fn compare(h: &Harness, who: &Identity, ns: NamespaceId, m: &Model) -> Result<(), String> {
    compare_with(m, |id| {
        let p = h
            .client(who, ns)
            .query(Query::GetChangePack {
                pack: id,
                generation: None,
            })
            .map_err(|e| format!("GetChangePack: {e}"))?;
        serde_json::from_value(p).map_err(|e| e.to_string())
    })
}

/// Compares every pack `read` serves with the model (any backend).
pub fn compare_with(
    m: &Model,
    mut read: impl FnMut(PackId) -> Result<ChangePack, String>,
) -> Result<(), String> {
    for (id, mp) in &m.packs {
        let p = read(*id)?;
        // AEVC-VRF-0007: a protocol-0.2 pack records its context explicitly.
        let context = Some(match mp.context {
            None => BaselineContext::None,
            Some(b) => BaselineContext::Baseline(m.baseline_ids[b]),
        });
        let served = (
            p.state,
            p.generation,
            served_effects(&p),
            served_work(&p),
            p.baseline_context,
        );
        let model = (
            mp.state,
            mp.generation,
            mp.effects.clone(),
            mp.work.clone(),
            context,
        );
        if served != model {
            return Err(format!(
                "pack {} diverges from the model:\n  served {:?}\n  model  {:?}",
                m.describe(&Op::Seal { pack: *id, eg: 0 }),
                served,
                model
            ));
        }
    }
    Ok(())
}

/// Independent journal oracle: contiguous sequence, each applied effect once, and as many
/// applied effects as the model holds.
pub fn journal_oracle(events: &[Value], m: &Model) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for (i, e) in events.iter().enumerate() {
        if e["sequence"] != serde_json::json!(i as u64 + 1) {
            return Err(format!("journal gap at {i}"));
        }
        if e["kind"] == "effect.applied" && !seen.insert(e["body"]["effect"].to_string()) {
            return Err(format!("effect applied twice: {}", e["body"]["effect"]));
        }
    }
    // AEVC-EXT-0014: every durably started external invocation is in the journal, and exactly
    // the ones the model holds INDETERMINATE are marked so: no lost record, no automatic
    // duplicate, no INDETERMINATE invocation concealed as completed.
    if m.external_verifiers {
        let ids = |kind: &str| -> Vec<String> {
            events
                .iter()
                .filter(|e| e["kind"] == kind)
                .map(|e| e["body"]["invocation"].to_string())
                .collect()
        };
        let started = ids("extension.invocation_started");
        let indeterminate = ids("extension.invocation_indeterminate");
        let want_ind = m.invocations.iter().filter(|c| !**c).count();
        if started.len() != m.invocations.len() || indeterminate.len() != want_ind {
            return Err(format!(
                "invocations: journal {} started, {} indeterminate; model {} started, {want_ind} indeterminate",
                started.len(),
                indeterminate.len(),
                m.invocations.len()
            ));
        }
        let unique: std::collections::BTreeSet<_> = indeterminate.iter().collect();
        if unique.len() != indeterminate.len() || indeterminate.iter().any(|i| !started.contains(i))
        {
            return Err("an INDETERMINATE mark without its own started invocation".into());
        }
    }
    let modelled: usize = m.packs.iter().map(|(_, p)| p.effects.len()).sum();
    if seen.len() != modelled {
        return Err(format!(
            "{} effect.applied events, model holds {modelled}",
            seen.len()
        ));
    }
    let baselines = events
        .iter()
        .filter(|e| e["kind"] == "baseline.created")
        .count();
    if baselines != m.baselines {
        return Err(format!(
            "{baselines} baseline.created events, model {}",
            m.baselines
        ));
    }
    Ok(())
}

pub enum Backend {
    Memory(Arc<MemoryStore>),
    Sqlite(tempfile::TempDir, Option<Arc<SqliteStore>>),
}

#[derive(Default, Clone)]
pub struct ActorState {
    /// A work unit this actor added and has not started yet.
    pub wu: Option<(PackId, WorkUnitId)>,
    /// This actor's execution and lease, until it completes or cancels it.
    pub exec: Option<(ExecutionId, LeaseId)>,
    /// The generation this actor last read or wrote, per pack (exploration only).
    pub seen: BTreeMap<PackId, u64>,
}

impl ActorState {
    /// What an actor learns from its own accepted command (shared by every backend).
    pub fn after_accept(&mut self, model: &Model, op: &Op, r: &CommandReceipt) {
        match op {
            Op::AddWork { pack, .. } => {
                self.wu = Some((*pack, r.result.id.as_deref().unwrap().parse().unwrap()));
            }
            Op::Start { .. } => {
                self.wu = None;
                self.exec = Some((
                    r.result.id.as_deref().unwrap().parse().unwrap(),
                    r.result.lease.as_ref().expect("lease").id,
                ));
            }
            Op::Complete { .. } | Op::Cancel { .. } => self.exec = None,
            _ => {}
        }
        // An actor knows the generation its own accepted write produced.
        if let Op::AddWork { pack, .. }
        | Op::Reopen { pack, .. }
        | Op::Seal { pack, .. }
        | Op::Depend { pack, .. }
        | Op::Rebase { pack, .. } = op
        {
            self.seen.insert(*pack, model.pack(*pack).generation);
        }
    }

    pub fn after_reject(&mut self, op: &Op) {
        if let Op::Start { .. } = op {
            self.wu = None;
        }
    }

    /// Forgets an execution the model no longer holds live (fenced by quarantine, lost).
    pub fn drop_dead(&mut self, m: &Model) {
        if self.exec.is_some_and(|(x, _)| !m.exec(x).live) {
            self.exec = None;
        }
    }
}

fn stale(rng: &mut Rng, g: u64) -> u64 {
    if rng.chance(85) {
        g
    } else if g > 1 && rng.chance(70) {
        g - 1
    } else {
        g + 1
    }
}

/// `choose` plus the step-7g operations: clock advances (multiples of 3 ms, so time never
/// lands exactly on an expiry instant, which the spec leaves unspecified), heartbeats (some at a
/// stale generation), and root revocations and regrants. Only an actor without a live
/// execution is revoked: revocation during an execution is not modelled.
pub fn choose_ext(m: &Model, s: &ActorState, rng: &mut Rng, max_packs: usize) -> Op {
    if rng.chance(8) {
        return Op::Advance {
            ms: [3_000, 6_003, 9_999, 12_000][rng.below(4)],
        };
    }
    if let Some((exec, lease)) = s.exec {
        if rng.chance(20) {
            let g = m.exec(exec).generation;
            return Op::Heartbeat {
                exec,
                lease,
                generation: if rng.chance(15) { g + 1 } else { g },
            };
        }
    }
    // Phase 1B: the gate (once), host verifications (some on open packs or at a stale
    // generation, some expecting the wrong value) and class-3 claims on sealed candidates.
    if !m.gate && rng.chance(2) {
        return Op::Gate;
    }
    if !m.packs.is_empty() && rng.chance(10) {
        let (pack, p) = &m.packs[rng.below(m.packs.len())];
        let live = matches!(p.state, PackState::Sealed | PackState::Qualified);
        if live && p.candidate.is_some() && rng.chance(30) {
            return Op::Claim {
                pack: *pack,
                g: p.generation,
            };
        }
        // Step 7h phase 2: the partial fixture, whose exchange mostly fails after spawning.
        if m.external_verifiers && rng.chance(25) {
            return Op::Partial {
                pack: *pack,
                g: if rng.chance(85) {
                    p.generation
                } else {
                    p.generation + 1
                },
                variant: PARTIAL_VARIANTS[rng.below(PARTIAL_VARIANTS.len())],
                rerun: p.blocked_partial == Some(p.generation) && rng.chance(70),
            };
        }
        // Mostly keys the candidate touches; 15 % any key, so reads outside the candidate's
        // targets occur (AEVC-VRF-0008; step 7g restricted this before DEV-17 was decided).
        let keys: Vec<&String> = p.effects.iter().map(|(k, _)| k).collect();
        if (live || p.state == PackState::Open) && !keys.is_empty() {
            let blocked = p.blocked == Some(p.generation);
            return Op::Verify {
                pack: *pack,
                g: if rng.chance(85) {
                    p.generation
                } else {
                    p.generation + 1
                },
                key: if rng.chance(15) {
                    ["a", "b", "c"][rng.below(3)].to_owned()
                } else {
                    keys[rng.below(keys.len())].clone()
                },
                value: (!rng.chance(20)).then(|| ["1", "2"][rng.below(2)].to_owned()),
                rerun: blocked && rng.chance(70),
            };
        }
    }
    // Step 7h: root revocation also during a live execution (AEVC-CAP-0005 at admission,
    // AEVC-LIFE-0008 at seal and promotion).
    if !m.current.is_empty() && rng.chance(6) {
        let b = rng.below(m.current.len());
        return if m.actor_revoked(b) {
            Op::Regrant { actor: b }
        } else {
            Op::Revoke { actor: b }
        };
    }
    // Step 7i: worker commands of a fenced execution (QUARANTINED, AEVC-LIFE-0006), and
    // verification, qualification, dependency edits and abandonment (DEV-19) of a quarantined
    // pack, are generated.
    let op = choose_authority(m, rng, max_packs).unwrap_or_else(|| choose(m, s, rng, max_packs));
    // A class-3 claim is generated only for a sealed or qualified pack (the model accepts it
    // unconditionally); on a quarantined pack it becomes the pack's release.
    match op {
        Op::Claim { pack, .. } if m.pack(pack).state == PackState::Quarantined => {
            Op::Release { pack }
        }
        op => op,
    }
}

/// Step 7h phase 2: an external verification (partial fixture or `kv.expect` on a touched key)
/// of a sealed or qualified pack, at its current generation, naming the pending invocation in
/// `rerun_of` 60 % of the time when one blocks the subject. `None` without such a pack.
pub fn choose_external(m: &Model, rng: &mut Rng) -> Option<Op> {
    let live: Vec<&(PackId, MPack)> = m
        .packs
        .iter()
        .filter(|(_, p)| matches!(p.state, PackState::Sealed | PackState::Qualified))
        .collect();
    if live.is_empty() {
        return None;
    }
    let (pack, p) = live[rng.below(live.len())];
    let g = p.generation;
    if rng.chance(60) || p.effects.is_empty() {
        return Some(Op::Partial {
            pack: *pack,
            g,
            variant: PARTIAL_VARIANTS[rng.below(PARTIAL_VARIANTS.len())],
            rerun: p.blocked_partial == Some(g) && rng.chance(60),
        });
    }
    let (key, value) = p.effects[rng.below(p.effects.len())].clone();
    Some(Op::Verify {
        pack: *pack,
        g,
        key,
        value,
        rerun: p.blocked == Some(g) && rng.chance(60),
    })
}

/// Step 7h, phase 1: delegation to ACTOR principals (some pack-scoped, all expiring), revocation
/// of delegated grants (some by a principal that did not issue them), quarantine and release,
/// pack dependencies, and Baseline contexts. Only valid delegations are issued, and only to a
/// principal holding no valid grant, so no principal ever holds two valid grants: any valid
/// chain may be recorded (AEVC-CAP-0011), so the model could not know which; invalid children's
/// exact codes (AEVC-CAP-0012) are asserted by the scripted schedules and owner_decisions.rs.
fn choose_authority(m: &Model, rng: &mut Rng, max_packs: usize) -> Option<Op> {
    let keys = m.current.len();
    let actors: Vec<usize> = (keys..m.linked.len()).collect();
    if !actors.is_empty() && rng.chance(8) {
        let from = rng.below(keys);
        let to = actors[rng.below(actors.len())];
        if let Some(parent) = m.current[from] {
            if !m.holds_valid(to) {
                let mut actions: Vec<String> = ACTIONS
                    .iter()
                    .filter(|_| rng.chance(85))
                    .map(|a| a.to_string())
                    .collect();
                if actions.is_empty() {
                    actions.push("changepack.create".into());
                }
                let packs = (!m.packs.is_empty() && rng.chance(40)).then(|| {
                    let mut ps = vec![m.packs[rng.below(m.packs.len())].0];
                    if rng.chance(30) {
                        ps.push(m.packs[rng.below(m.packs.len())].0);
                    }
                    ps.sort_by_key(|p| p.to_string());
                    ps.dedup();
                    ps
                });
                let op = Op::Delegate {
                    from,
                    parent,
                    to,
                    actions,
                    depth: rng.below(2) as u32,
                    // Not multiples of 3: the clock never lands on an expiry instant.
                    ttl: [6_001, 15_002, 60_001, 3_600_001][rng.below(4)],
                    packs,
                };
                // A revoked issuer is refused at authorization (CAPABILITY_REVOKED), which the
                // spec defines; an otherwise invalid child is never generated.
                if m.actor_revoked(from) || m.delegation_valid(&op) {
                    return Some(op);
                }
            }
        }
    }
    let delegated: Vec<usize> = (0..m.grants.len())
        // Re-revoking a revoked grant is ALREADY_EXISTS (AEVC-CAP-0005, DEV-18 (d)).
        .filter(|g| m.grants[*g].issuer.is_some())
        .collect();
    if !delegated.is_empty() && rng.chance(4) {
        let grant = delegated[rng.below(delegated.len())];
        let issuer = m.grants[grant].issuer.expect("delegated");
        let by = if rng.chance(20) {
            rng.below(keys)
        } else {
            issuer
        };
        return Some(Op::RevokeGrant { by, grant });
    }
    if !m.packs.is_empty() && rng.chance(4) {
        let (pack, p) = &m.packs[rng.below(m.packs.len())];
        if p.state == PackState::Quarantined {
            return Some(Op::Release { pack: *pack });
        }
        // Quarantine fences live executions (AEVC-LIFE-0006, DEV-18 (f)).
        if live_state(p.state) {
            return Some(Op::Quarantine { pack: *pack });
        }
    }
    if m.packs.len() > 1 && rng.chance(4) {
        let (pack, p) = &m.packs[rng.below(m.packs.len())];
        let on = if rng.chance(5) {
            *pack
        } else {
            m.packs[rng.below(m.packs.len())].0
        };
        // A duplicate edge is ALREADY_EXISTS (AEVC-ACG-0004, DEV-18 (h)).
        return Some(Op::Depend {
            pack: *pack,
            eg: stale(rng, p.generation),
            on,
        });
    }
    if !m.baseline_ids.is_empty() && rng.chance(4) {
        let baseline = rng.below(m.baseline_ids.len());
        if m.packs.len() < max_packs && rng.chance(50) {
            return Some(Op::CreateIn { baseline });
        }
        let (pack, p) = &m.packs[rng.below(m.packs.len())];
        return Some(Op::Rebase {
            pack: *pack,
            eg: stale(rng, p.generation),
            baseline,
        });
    }
    None
}

/// Chooses an actor's next command from its own state and a (possibly stale) read of the model.
/// Shared by the in-process and daemon simulators, so a seed means the same policy in both.
pub fn choose(m: &Model, s: &ActorState, rng: &mut Rng, max_packs: usize) -> Op {
    if let Some((exec, lease)) = s.exec {
        match rng.below(10) {
            0..=5 => {
                let key = ["a", "b", "c"][rng.below(3)].to_owned();
                let value = (!rng.chance(15)).then(|| ["1", "2"][rng.below(2)].to_owned());
                return Op::Submit {
                    exec,
                    lease,
                    key,
                    value,
                };
            }
            6..=7 => return Op::Complete { exec, lease },
            8 => return Op::Cancel { exec },
            _ => {}
        }
    }
    if let Some((pack, wu)) = s.wu {
        if rng.chance(80) && s.exec.is_none() {
            let g = m.pack(pack).generation;
            return Op::Start {
                pack,
                wu,
                eg: stale(rng, g),
            };
        }
    }
    if m.packs.is_empty() || (m.packs.len() < max_packs && rng.chance(8)) {
        return Op::Create;
    }
    let promoted: Vec<PackId> = m
        .packs
        .iter()
        .filter(|(_, p)| p.promoted.is_some())
        .map(|(id, _)| *id)
        .collect();
    if !promoted.is_empty() && rng.chance(6) {
        let mut members = vec![];
        for p in &promoted {
            if members.is_empty() || rng.chance(60) {
                members.push(*p);
            }
        }
        return Op::Baseline { members };
    }
    let (pack, p) = &m.packs[rng.below(m.packs.len())];
    let (pack, g) = (*pack, stale(rng, p.generation));
    match rng.below(100) {
        0..=29 => Op::AddWork { pack, eg: g },
        30..=46 => Op::Seal { pack, eg: g },
        47..=59 => Op::Reopen { pack, eg: g },
        60..=74 => Op::Qualify { pack, g },
        75..=93 => Op::Promote { pack, g },
        _ => Op::Abandon { pack, eg: g },
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub steps: usize,
    pub accepted: usize,
    pub rejected: usize,
    pub crashes: usize,
    pub replays: usize,
}

pub struct Config {
    pub actors: usize,
    pub steps: usize,
    pub max_packs: usize,
    /// Percentage of accepted-predicted commands run with a crash around their commit (SQLite).
    pub crash_pct: u64,
}

/// The runtime's lease in every simulator runtime (the model uses the same value).
pub const LEASE_MS: i64 = 10_000;

pub struct Sim<'e> {
    ext: &'e Extensions,
    backend: Backend,
    h: Option<Harness>,
    /// The controlled clock, shared by every runtime the simulator opens (restarts keep time).
    clock: openaevc::core::FixedClock,
    root: Identity,
    ns: NamespaceId,
    actors: Vec<Identity>,
    /// Per model grant (parallel to `Model::grants`): its ID and object digest.
    grant_refs: Vec<(GrantId, Digest)>,
    /// Every principal by model index: KEY actors, then the ACTOR principals linked to them.
    pids: Vec<PrincipalId>,
    state: Vec<ActorState>,
    pub model: Model,
    /// Accepted envelopes and their receipts, for identical-envelope replays.
    accepted: Vec<(CommandEnvelope, Digest)>,
    pub trace: String,
    pub stats: Stats,
    /// A crash the next step injects (scripted tests): failpoint and commit index.
    pub force_crash: Option<(Failpoint, u32)>,
    /// The partial fixture's original bytes while its registered file is replaced.
    partial_bytes: Option<Vec<u8>>,
}

impl<'e> Sim<'e> {
    fn open_sqlite(
        dir: &Path,
        ext: &Extensions,
        clock: &openaevc::core::FixedClock,
    ) -> (Harness, Arc<SqliteStore>) {
        let store = Arc::new(
            SqliteStore::open(dir, openaevc::store::SqliteOptions::create()).expect("open sqlite"),
        );
        let dirs = vec![ext.dir.path().to_path_buf()];
        let h = Harness::build(store.clone(), clock.clone(), move |c| {
            c.extension_dirs = dirs;
            c.lease_ms = LEASE_MS as u64;
        });
        (h, store)
    }

    pub fn new(ext: &'e Extensions, sqlite: bool, actors: usize) -> Self {
        Self::build(ext, sqlite, actors, false)
    }

    /// Each KEY actor acts as (`act_as`) an ACTOR principal linked to it, which starts with no
    /// grant: its authority is what KEY principals delegate to it (AEVC-AUTH-0002, CAP-0003).
    pub fn with_act_as(ext: &'e Extensions, sqlite: bool, actors: usize) -> Self {
        Self::build(ext, sqlite, actors, true)
    }

    fn build(ext: &'e Extensions, sqlite: bool, actors: usize, act_as: bool) -> Self {
        let clock = openaevc::core::FixedClock::new(EPOCH_2025);
        let (backend, h) = if sqlite {
            let dir = tempfile::tempdir().expect("tempdir");
            let (h, store) = Self::open_sqlite(dir.path(), ext, &clock);
            (Backend::Sqlite(dir, Some(store)), h)
        } else {
            let store = Arc::new(MemoryStore::new());
            let dirs = vec![ext.dir.path().to_path_buf()];
            let h = Harness::build(store.clone(), clock.clone(), |c| {
                c.extension_dirs = dirs;
                c.lease_ms = LEASE_MS as u64;
            });
            (Backend::Memory(store), h)
        };
        let root = Identity::generate();
        let ns = h.create_namespace(&root);
        h.setup_kv(&root, ns, ext);
        h.register_extension(&root, ns, ext, "conformance-fixture-partial");
        let (actors, grant_refs): (Vec<Identity>, Vec<(GrantId, Digest)>) = (0..actors)
            .map(|_| {
                let a = h.register_key_principal(&root, ns);
                let g = h.sign_grant(&root, ns, a.id(), ACTIONS, None);
                let id = g.body.id;
                let r = h
                    .client(&root, ns)
                    .cmd(Command::IssueCapabilityGrant { grant: g })
                    .expect("root grant");
                (a, (id, r.result.digest.expect("grant digest")))
            })
            .unzip();
        let mut model = Model {
            external_verifiers: true,
            lease_ms: LEASE_MS,
            ..Model::default()
        };
        let mut pids: Vec<PrincipalId> = actors.iter().map(|a| a.id()).collect();
        model.linked = vec![None; actors.len()];
        for a in 0..actors.len() {
            model.issue_root(a);
            if act_as {
                pids.push(h.register_actor(&root, ns, &actors[a]).id());
                model.linked.push(Some(a));
                model.acts_as.push(Some(actors.len() + a));
            }
        }
        Sim {
            ext,
            backend,
            h: Some(h),
            clock,
            root,
            ns,
            state: vec![ActorState::default(); actors.len()],
            actors,
            grant_refs,
            pids,
            model,
            accepted: vec![],
            trace: String::new(),
            stats: Stats::default(),
            force_crash: None,
            partial_bytes: None,
        }
    }

    pub fn harness(&self) -> &Harness {
        self.h.as_ref().expect("runtime open")
    }

    fn store(&self) -> Arc<dyn Store> {
        match &self.backend {
            Backend::Memory(s) => s.clone(),
            Backend::Sqlite(_, s) => s.clone().expect("store open"),
        }
    }

    /// Kills the runtime (drops it and its store) and opens a new one over the same data root.
    fn restart(&mut self) {
        let Backend::Sqlite(dir, store) = &mut self.backend else {
            unreachable!("restart is SQLite-only")
        };
        self.h = None;
        drop(store.take());
        let (h, s) = Self::open_sqlite(dir.path(), self.ext, &self.clock);
        *store = Some(s);
        self.h = Some(h);
    }

    fn log(&mut self, line: String) {
        let _ = writeln!(self.trace, "{line}");
    }

    /// The signed envelope for `op`; root commands (Revoke, Regrant) are signed by the root.
    /// Returns the new grant's ID for a Regrant.
    fn envelope_for(&self, actor: usize, op: &Op) -> (CommandEnvelope, Option<GrantId>) {
        let h = self.harness();
        match op {
            Op::Revoke { actor } => {
                let g = self.model.current[*actor].expect("current grant");
                let cmd = Command::RevokeCapabilityGrant {
                    grant: self.grant_refs[g].0,
                    reason: None,
                };
                (h.client(&self.root, self.ns).command_envelope(cmd), None)
            }
            Op::Regrant { actor } => {
                let g = h.sign_grant(&self.root, self.ns, self.actors[*actor].id(), ACTIONS, None);
                let id = g.body.id;
                let cmd = Command::IssueCapabilityGrant { grant: g };
                (
                    h.client(&self.root, self.ns).command_envelope(cmd),
                    Some(id),
                )
            }
            Op::Gate => (
                h.client(&self.root, self.ns)
                    .command_envelope(command(h, op)),
                None,
            ),
            Op::Claim { pack, g } => {
                let cmd = Command::RegisterEvidence {
                    pack: *pack,
                    generation: *g,
                    candidate: self.model.pack(*pack).candidate.expect("sealed candidate"),
                    kind: "org.example.claim".into(),
                    payload: Blob {
                        media_type: "application/json".into(),
                        data: br#"{"tests":"passed","kv.expect":"PASS"}"#.to_vec(),
                    },
                    schema: None,
                    sources: vec![],
                    extension: None,
                    payload_ref: None,
                };
                (self.client_for(actor).command_envelope(cmd), None)
            }
            Op::Verify {
                pack,
                g,
                rerun: true,
                ..
            }
            | Op::Partial {
                pack,
                g,
                rerun: true,
                ..
            } => {
                // AEVC-EXT-0014: the rerun names the latest INDETERMINATE invocation of this
                // verifier on this subject.
                let verifier = match op {
                    Op::Partial { .. } => PARTIAL_CHECK,
                    _ => "kv.expect",
                };
                let inv = h
                    .events(&self.root, self.ns)
                    .iter()
                    .rev()
                    .find(|e| {
                        e["kind"] == "extension.invocation_indeterminate"
                            && e["body"]["pack"] == pack.to_string()
                            && e["body"]["generation"] == serde_json::json!(g)
                            && e["body"]["verifier"] == verifier
                    })
                    .and_then(|e| e["body"]["invocation"].as_str().map(str::to_owned));
                let mut cmd = command(h, op);
                if let Command::RunVerification { rerun_of, .. } = &mut cmd {
                    *rerun_of = inv;
                }
                (self.client_for(actor).command_envelope(cmd), None)
            }
            // Grants are issued and revoked by the KEY principal itself, never via `act_as`.
            Op::Delegate {
                from,
                parent,
                to,
                actions,
                depth,
                ttl,
                packs,
            } => {
                let now = h.clock.now();
                let mut constraints = BTreeMap::new();
                if let Some(ps) = packs {
                    let mut ids: Vec<String> = ps.iter().map(|p| p.to_string()).collect();
                    ids.sort();
                    ids.dedup();
                    constraints.insert("aevc.packs".to_string(), serde_json::json!(ids));
                }
                let body = GrantBody {
                    id: h.ids.next(),
                    namespace: self.ns,
                    issuer: self.actors[*from].id(),
                    subject: self.pids[*to],
                    actions: actions.iter().cloned().collect(),
                    resources: vec![],
                    constraints,
                    not_before: now.plus_millis(0),
                    expires_at: now.plus_millis(*ttl as u64),
                    delegation_depth: *depth,
                    parent: Some(self.grant_refs[*parent].1),
                    nonce: b64::encode(&h.ids.next_bytes()),
                };
                let id = body.id;
                let g = openaevc::authority::sign_grant(body, self.actors[*from].key())
                    .expect("sign grant");
                (
                    h.client(&self.actors[*from], self.ns)
                        .command_envelope(Command::IssueCapabilityGrant { grant: g }),
                    Some(id),
                )
            }
            Op::RevokeGrant { by, grant } => (
                h.client(&self.actors[*by], self.ns).command_envelope(
                    Command::RevokeCapabilityGrant {
                        grant: self.grant_refs[*grant].0,
                        reason: None,
                    },
                ),
                None,
            ),
            Op::Quarantine { .. } | Op::Release { .. } => (
                h.client(&self.root, self.ns)
                    .command_envelope(command(h, op)),
                None,
            ),
            _ => (self.envelope(actor, op), None),
        }
    }

    /// Actor `a`'s client: with `act_as` its linked ACTOR principal, when it has one.
    fn client_for(&self, a: usize) -> Client<'_> {
        let c = self.harness().client(&self.actors[a], self.ns);
        match self.model.acts_as.get(a).copied().flatten() {
            Some(p) => c.act_as(self.pids[p]),
            None => c,
        }
    }

    fn baseline(&self, b: usize) -> Option<BaselineContext> {
        Some(BaselineContext::Baseline(self.model.baseline_ids[b]))
    }

    fn envelope(&self, actor: usize, op: &Op) -> CommandEnvelope {
        let h = self.harness();
        let cmd = match op {
            Op::Baseline { members } => Command::CreateBaseline {
                members: members
                    .iter()
                    .map(|p| self.model.pack(*p).promoted.expect("promoted member"))
                    .collect(),
                edges: vec![],
                policies: vec![],
                metadata: BTreeMap::new(),
            },
            Op::CreateIn { baseline } => Command::CreateChangePack {
                spec: PackSpec {
                    baseline_context: self.baseline(*baseline),
                    ..PackSpec::default()
                },
            },
            Op::Rebase { pack, eg, baseline } => Command::ReopenChangePack {
                pack: *pack,
                expected_generation: *eg,
                baseline_context: self.baseline(*baseline),
            },
            _ => command(h, op),
        };
        self.client_for(actor).command_envelope(cmd)
    }

    /// Runs one command: predict, execute (possibly crashing around the commit), compare.
    pub fn step(
        &mut self,
        rng: &mut Rng,
        actor: usize,
        op: Op,
        crash_pct: u64,
    ) -> Result<(), String> {
        let n = self.stats.steps;
        self.stats.steps += 1;
        let desc = self.model.describe(&op);
        if let Op::Advance { ms } = op {
            // Controlled time: the runtime's clock and the model's move together, then the
            // runtime's periodic sweep runs (AEVC-EXE-0005), as the daemon's tick would.
            self.harness().clock.advance_millis(ms);
            self.harness()
                .rt
                .tick()
                .map_err(|e| format!("step {n}: tick: {e}"))?;
            self.model.advance(ms);
            self.log(format!("{n:4}    {desc}"));
            return compare(self.harness(), &self.root, self.ns, &self.model)
                .map_err(|e| format!("after step {n}: {e}"));
        }
        let by_root = is_root(&op);
        let issuer = (!by_root).then_some(actor);
        let mut want = self.model.predict_by(issuer, &op);
        let (env, new_grant) = self.envelope_for(actor, &op);
        let external = self.model.external(&op);
        let forced = self.force_crash.take();
        let crash = match (&self.backend, want) {
            (Backend::Sqlite(_, Some(s)), Ok(())) if forced.is_some() => {
                let (fp, hit) = forced.expect("forced");
                s.set_failpoint_after(Some(fp), hit);
                Some((fp, hit))
            }
            (Backend::Sqlite(_, Some(s)), Ok(())) if rng.chance(crash_pct) => {
                let fp = if rng.chance(50) {
                    Failpoint::BeforeSqliteCommit
                } else {
                    Failpoint::AfterSqliteCommit
                };
                // An external verification commits twice: its invocation's start (hit 0),
                // then its outcome (hit 1).
                let hit = u32::from(external && rng.chance(50));
                s.set_failpoint_after(Some(fp), hit);
                Some((fp, hit))
            }
            _ => None,
        };
        let mut got = self.harness().rt.execute(env.clone());
        if let Some((fp, hit)) = crash {
            if let Backend::Sqlite(_, Some(s)) = &self.backend {
                s.set_failpoint(None);
            }
            self.stats.crashes += 1;
            if got.is_ok() {
                return Err(format!(
                    "step {n}: {desc}: the {fp:?} crash did not fail the command"
                ));
            }
            self.restart();
            // AEVC-EXT-0014/0020: the invocation's start is durable and its outcome is not, so
            // it is INDETERMINATE: no result, no automatic retry. The resent envelope was signed
            // before that invocation existed, so it cannot name it: CONFLICT.
            let started_only = matches!(
                (fp, hit),
                (Failpoint::AfterSqliteCommit, 0) | (Failpoint::BeforeSqliteCommit, 1)
            );
            if external && started_only {
                self.model.indeterminate(&op);
                want = Err(ErrorCode::Conflict);
            }
            // The client never saw a response: it resends the identical envelope.
            got = self.harness().rt.execute(env.clone());
        }
        let line = format!(
            "{n:4} a{actor} {desc:<28} want {:<22} got {}{}",
            fmt_expect(&want),
            match &got {
                Ok(_) => "OK".into(),
                Err(e) => format!("{:?}", e.code),
            },
            crash.map_or(String::new(), |(fp, hit)| format!(
                "  [crash {fp:?} at commit {hit}, resent]"
            )),
        );
        self.log(line);
        match (&want, got) {
            (Ok(()), Ok(r)) => {
                self.model
                    .apply_by(issuer, &op, &r)
                    .map_err(|e| format!("step {n}: {e}"))?;
                if let Some(g) = new_grant {
                    self.grant_refs
                        .push((g, r.result.digest.ok_or("grant receipt without digest")?));
                }
                if !by_root {
                    self.after_accept(actor, &op, &r);
                }
                self.accepted.push((env, r.receipt));
                self.stats.accepted += 1;
            }
            (Err(c), Err(e)) if *c == e.code => {
                self.model.reject(&op, e.code);
                self.after_reject(actor, &op, e.code)
            }
            (_, got) => {
                return Err(format!(
                    "step {n}: {desc}: model expects {}, runtime answered {}",
                    fmt_expect(&want),
                    match got {
                        Ok(r) => format!("OK {:?}", r.result),
                        Err(e) => format!("{:?}: {}", e.code, e.message),
                    }
                ))
            }
        }
        compare(self.harness(), &self.root, self.ns, &self.model)
            .map_err(|e| format!("after step {n}: {e}"))
    }

    /// Replaces (`true`) or restores (`false`) the partial fixture's registered file. The file
    /// may be a hard link to the built binary, so the entry is replaced, never written in place.
    pub fn tamper_partial(&mut self, on: bool) {
        let path = self.ext.dir.path().join(format!(
            "conformance-fixture-partial{}",
            std::env::consts::EXE_SUFFIX
        ));
        let bytes = if on {
            self.partial_bytes = Some(std::fs::read(&path).expect("read fixture"));
            b"#!/bin/sh\nexit 0\n".to_vec()
        } else {
            self.partial_bytes.take().expect("tampered")
        };
        std::fs::remove_file(&path).expect("remove fixture entry");
        std::fs::write(&path, bytes).expect("write fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        self.model.partial_tampered = on;
        self.log(format!(
            "     [partial fixture artifact {}]",
            if on { "replaced" } else { "restored" }
        ));
    }

    /// Runs `op`, which the spec says MUST be refused without naming the code (DEV-18: an
    /// invalid delegation at issue); returns the runtime's code. The model is unchanged.
    pub fn refused(&mut self, actor: usize, op: Op) -> Result<ErrorCode, String> {
        let n = self.stats.steps;
        self.stats.steps += 1;
        let desc = self.model.describe(&op);
        let (env, _) = self.envelope_for(actor, &op);
        let got = self.harness().rt.execute(env);
        self.log(format!(
            "{n:4} a{actor} {desc:<28} want REFUSED{:<14} got {}",
            "",
            match &got {
                Ok(_) => "OK".into(),
                Err(e) => format!("{:?}", e.code),
            }
        ));
        let code = match got {
            Ok(r) => return Err(format!("step {n}: {desc}: accepted {:?}", r.result)),
            Err(e) => e.code,
        };
        self.stats.rejected += 1;
        compare(self.harness(), &self.root, self.ns, &self.model)
            .map_err(|e| format!("after step {n}: {e}"))?;
        Ok(code)
    }

    fn after_accept(&mut self, actor: usize, op: &Op, r: &CommandReceipt) {
        self.state[actor].after_accept(&self.model, op, r);
    }

    fn after_reject(&mut self, actor: usize, op: &Op, code: ErrorCode) {
        self.stats.rejected += 1;
        if is_root(op) {
            return;
        }
        self.state[actor].after_reject(op);
        // A lost execution never comes back (AEVC-EXE-0006): its actor stops using it, as it
        // does an execution quarantine fenced (AEVC-LIFE-0006).
        if code == ErrorCode::ExecutionLost {
            self.state[actor].exec = None;
        }
        self.state[actor].drop_dead(&self.model);
    }

    /// Resends an earlier accepted envelope: the original receipt, and no state change.
    pub fn replay(&mut self, rng: &mut Rng) -> Result<(), String> {
        let n = self.stats.steps;
        self.stats.steps += 1;
        self.stats.replays += 1;
        let (env, receipt) = self.accepted[rng.below(self.accepted.len())].clone();
        let got = self.harness().rt.execute(env);
        self.log(format!("{n:4} replay of an accepted envelope"));
        match got {
            Ok(r) if r.receipt == receipt => {}
            Ok(r) => {
                return Err(format!(
                    "step {n}: replay returned a different receipt {}",
                    r.receipt
                ))
            }
            Err(e) => return Err(format!("step {n}: replay refused: {e}")),
        }
        compare(self.harness(), &self.root, self.ns, &self.model)
            .map_err(|e| format!("after replay {n}: {e}"))
    }

    /// Chooses actor `a`'s next command from its own state and a (possibly stale) read.
    pub fn choose(&self, rng: &mut Rng, a: usize, max_packs: usize) -> Op {
        choose(&self.model, &self.state[a], rng, max_packs)
    }

    /// End-of-run checks independent of the step comparisons.
    pub fn finish(&self) -> Result<(), String> {
        let events = self.harness().events(&self.root, self.ns);
        journal_oracle(&events, &self.model)?;
        // Exactly the results the model recorded exist: none from a failed or INDETERMINATE
        // invocation (AEVC-EXT-0014/0020), none from an automatic retry.
        for (id, p) in &self.model.packs {
            let served = self
                .harness()
                .client(&self.root, self.ns)
                .query(Query::ListPackResults {
                    pack: *id,
                    result: Some(ResultType::Verification),
                    generation: None,
                    after: None,
                    limit: None,
                })
                .map_err(|e| format!("ListPackResults: {e}"))?["results"]
                .as_array()
                .map_or(0, Vec::len);
            let model = p.results.len() + p.partial_results;
            if served != model {
                return Err(format!(
                    "{}: {served} verification results served, model {model}",
                    self.model.describe(&Op::Seal { pack: *id, eg: 0 })
                ));
            }
        }
        let store = self.store();
        let report = store.verify_integrity().map_err(|e| e.to_string())?;
        if !report.problems.is_empty() {
            return Err(format!("integrity: {:?}", report.problems));
        }
        let state =
            openaevc::store::verify_state(store.as_ref(), &self.ns).map_err(|e| e.to_string())?;
        if !state.is_empty() {
            return Err(format!("state verification: {} problems", state.len()));
        }
        Ok(())
    }

    pub fn run(&mut self, seed: u64, cfg: &Config) -> Result<Stats, String> {
        self.run_with(seed, cfg, false)
    }

    /// `run`; `extended` adds the step-7g operations (controlled clock, heartbeats, revocation).
    pub fn run_with(&mut self, seed: u64, cfg: &Config, extended: bool) -> Result<Stats, String> {
        let mut rng = Rng::new(seed);
        for _ in 0..cfg.steps {
            if !self.accepted.is_empty() && rng.chance(5) {
                self.replay(&mut rng)?;
                continue;
            }
            let a = rng.below(self.actors.len());
            let op = if extended {
                choose_ext(&self.model, &self.state[a], &mut rng, cfg.max_packs)
            } else {
                self.choose(&mut rng, a, cfg.max_packs)
            };
            self.step(&mut rng, a, op, cfg.crash_pct)?;
        }
        self.finish()?;
        Ok(self.stats)
    }

    /// An actor's own knowledge (its work unit and execution), for scripted tests.
    pub fn actor_state(&self, a: usize) -> &ActorState {
        &self.state[a]
    }
}

/// Commands the simulator signs as the Namespace root.
pub fn is_root(op: &Op) -> bool {
    matches!(
        op,
        Op::Revoke { .. }
            | Op::Regrant { .. }
            | Op::Gate
            | Op::Quarantine { .. }
            | Op::Release { .. }
    )
}

pub fn fmt_expect(e: &Expect) -> String {
    match e {
        Ok(()) => "OK".into(),
        Err(c) => format!("{c:?}"),
    }
}

/// Where failing traces are kept: committed next to the tests, never discarded (plan §16.1).
pub fn failure_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sim-failures")
}

/// Persists a failing run's seed, configuration and trace, and returns the file relative to the
/// repository root. Traces are committed, so local paths (the checkout, the home directory) are
/// redacted from what is written and from the returned path that failure messages print.
pub fn persist_failure(name: &str, seed: u64, detail: &str, trace: &str) -> PathBuf {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let repo = repo.canonicalize().unwrap_or(repo);
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"));
    let redact = |s: &str| {
        let mut s = s
            .replace(&format!("{}/", repo.display()), "")
            .replace(&format!("{}\\", repo.display()), "");
        if let Ok(h) = home.as_deref() {
            if h.len() > 1 {
                s = s.replace(h, "~");
            }
        }
        s
    };
    let dir = failure_dir();
    std::fs::create_dir_all(&dir).expect("failure dir");
    // Never overwrite an earlier failure of the same seed (step 7g lost one that way).
    let mut path = dir.join(format!("{name}-{seed:#x}.trace"));
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("{name}-{seed:#x}.{n}.trace"));
        n += 1;
    }
    std::fs::write(
        &path,
        redact(&format!("seed {seed:#x}\n{detail}\n\n{trace}")),
    )
    .expect("write trace");
    let path = path.canonicalize().unwrap_or(path);
    path.strip_prefix(&repo)
        .map(Path::to_path_buf)
        .unwrap_or(path)
}

/// A step of a fixed actor program, resolved against that actor's own knowledge when it runs.
#[derive(Clone, Copy, Debug)]
pub enum Sym {
    Create,
    /// Read pack `i`'s generation from the runtime; later CAS steps name what was read.
    Read(usize),
    AddWork(usize),
    Start,
    Submit(&'static str, &'static str),
    Complete,
    Cancel,
    Seal(usize),
    Reopen(usize),
    Qualify(usize),
    Promote(usize),
    Abandon(usize),
}

impl Sim<'_> {
    fn served_generation(&self, pack: PackId) -> u64 {
        self.harness().pack(&self.root, self.ns, pack).generation
    }

    /// Runs one program step; a step whose prerequisite is missing (no work unit or execution
    /// of its own) is skipped and logged.
    pub fn sym(&mut self, actor: usize, s: Sym) -> Result<(), String> {
        let pack = |m: &Model, i: usize| m.packs.get(i).map(|p| p.0);
        let st = self.state[actor].clone();
        let seen = |p: PackId| st.seen.get(&p).copied().unwrap_or(0);
        let op = match s {
            Sym::Create => Some(Op::Create),
            Sym::Read(i) => {
                let p = pack(&self.model, i).ok_or("read of an unknown pack")?;
                let g = self.served_generation(p);
                self.state[actor].seen.insert(p, g);
                self.log(format!("     a{actor} Read P{i} -> {g}"));
                None
            }
            Sym::AddWork(i) => pack(&self.model, i).map(|p| Op::AddWork {
                pack: p,
                eg: seen(p),
            }),
            Sym::Start => st.wu.map(|(p, wu)| Op::Start {
                pack: p,
                wu,
                eg: seen(p),
            }),
            Sym::Submit(k, v) => st.exec.map(|(exec, lease)| Op::Submit {
                exec,
                lease,
                key: k.into(),
                value: Some(v.into()),
            }),
            Sym::Complete => st.exec.map(|(exec, lease)| Op::Complete { exec, lease }),
            Sym::Cancel => st.exec.map(|(exec, _)| Op::Cancel { exec }),
            Sym::Seal(i) => pack(&self.model, i).map(|p| Op::Seal {
                pack: p,
                eg: seen(p),
            }),
            Sym::Reopen(i) => pack(&self.model, i).map(|p| Op::Reopen {
                pack: p,
                eg: seen(p),
            }),
            Sym::Qualify(i) => pack(&self.model, i).map(|p| Op::Qualify {
                pack: p,
                g: seen(p),
            }),
            Sym::Promote(i) => pack(&self.model, i).map(|p| Op::Promote {
                pack: p,
                g: seen(p),
            }),
            Sym::Abandon(i) => pack(&self.model, i).map(|p| Op::Abandon {
                pack: p,
                eg: seen(p),
            }),
        };
        match op {
            Some(op) => self.step(&mut Rng::new(0), actor, op, 0),
            None if matches!(s, Sym::Read(_)) => Ok(()),
            None => {
                self.log(format!(
                    "     a{actor} {s:?} skipped (nothing of its own to act on)"
                ));
                Ok(())
            }
        }
    }
}

/// Every interleaving of programs of the given lengths, as sequences of actor indices.
pub fn interleavings(lens: &[usize]) -> Vec<Vec<usize>> {
    fn go(left: &mut Vec<usize>, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if left.iter().all(|&l| l == 0) {
            out.push(cur.clone());
            return;
        }
        for a in 0..left.len() {
            if left[a] > 0 {
                left[a] -= 1;
                cur.push(a);
                go(left, cur, out);
                cur.pop();
                left[a] += 1;
            }
        }
    }
    let mut out = vec![];
    go(&mut lens.to_vec(), &mut vec![], &mut out);
    out
}

/// Runs `setup` (actor 0) and then every interleaving of `programs` (actor i runs program i),
/// each on a fresh runtime, checking the model at every step. Returns the number of schedules
/// and the distinct outcome sequences seen, or the failing schedule's trace.
pub fn explore(
    ext: &Extensions,
    setup: &[Sym],
    programs: &[&[Sym]],
) -> Result<(usize, usize), String> {
    let lens: Vec<usize> = programs.iter().map(|p| p.len()).collect();
    let schedules = interleavings(&lens);
    let mut outcomes = std::collections::BTreeSet::new();
    for sched in &schedules {
        let mut sim = Sim::new(ext, false, programs.len());
        let run = (|| {
            for s in setup {
                sim.sym(0, *s)?;
            }
            let mut pc = vec![0; programs.len()];
            for &a in sched {
                sim.sym(a, programs[a][pc[a]])?;
                pc[a] += 1;
            }
            sim.finish()
        })();
        if let Err(e) = run {
            return Err(format!("schedule {sched:?}: {e}\n{}", sim.trace));
        }
        outcomes.insert(
            sim.trace
                .lines()
                .filter_map(|l| l.split(" got ").nth(1).map(str::to_owned))
                .collect::<Vec<_>>(),
        );
    }
    Ok((schedules.len(), outcomes.len()))
}

/// One call made by a concurrent actor, with logical invocation and return instants.
#[derive(Debug)]
pub struct Call {
    pub actor: usize,
    /// The actor whose authority the model checks (`None`: a root command, or a model without
    /// authority, as in `concurrent`).
    pub issuer: Option<usize>,
    pub op: Op,
    pub inv: u64,
    pub ret: u64,
    pub res: Result<CommandReceipt, ErrorCode>,
}

/// The linearizability check (§16.1) over concurrent `calls` from the model state `start`:
/// 1. accepted calls are ordered by their receipt's `first_seq` (the journal position, the
///    recorded linearization point), and that order must respect real time (`inv`/`ret`);
/// 2. each accepted call must be accepted by the model at its point;
/// 3. each refused call must be refused with its code (or a code the spec equally permits,
///    DEV-18) by the model at some point between its invocation and its return.
///
/// Returns the model after every accepted call; sorts `calls` by invocation.
pub fn linearize(start: &Model, calls: &mut [Call]) -> Result<Model, String> {
    calls.sort_by_key(|c| c.inv);
    let mut accepted: Vec<&Call> = calls.iter().filter(|c| c.res.is_ok()).collect();
    accepted.sort_by_key(|c| c.res.as_ref().unwrap().first_seq);
    for (i, a) in accepted.iter().enumerate() {
        for b in &accepted[i + 1..] {
            if b.ret < a.inv {
                return Err(format!("real-time order violated: {:?} returned before {:?} began but is later in the journal", b.op, a.op));
            }
        }
    }
    let mut states = vec![start.clone()];
    for c in &accepted {
        let m = states.last().unwrap();
        let want = m.predict_by(c.issuer, &c.op);
        if want != Ok(()) {
            return Err(format!(
                "accepted {} at its linearization point, model expects {want:?}",
                m.describe(&c.op)
            ));
        }
        let mut next = m.clone();
        next.apply_by(c.issuer, &c.op, c.res.as_ref().unwrap())?;
        states.push(next);
    }
    for c in calls.iter().filter(|c| c.res.is_err()) {
        let code = *c.res.as_ref().unwrap_err();
        // Points at which c could have taken effect: after every accepted call that returned
        // before c began, and before any accepted call that began after c returned.
        let lo = accepted
            .iter()
            .rposition(|a| a.ret < c.inv)
            .map_or(0, |i| i + 1);
        let hi = accepted
            .iter()
            .position(|a| a.inv > c.ret)
            .unwrap_or(accepted.len());
        let ok = (lo..=hi.max(lo)).any(|k| {
            let m = &states[k];
            let known = match &c.op {
                Op::Submit { exec, .. } | Op::Complete { exec, .. } | Op::Cancel { exec } => {
                    m.execs.iter().any(|(e, _)| e == exec)
                }
                _ => true,
            };
            known
                && match m.predict_by(c.issuer, &c.op) {
                    Err(w) => w == code,
                    Ok(()) => false,
                }
        });
        if !ok {
            return Err(format!(
                "a{} {} refused with {code:?}, which no linearization point in [{lo}, {hi}] explains",
                c.actor,
                states[lo].describe(&c.op)
            ));
        }
    }
    Ok(states.pop().expect("states"))
}

/// Concurrent actors on real threads against one runtime, then a linearizability check: the
/// accepted commands, ordered by their journal sequence (the recorded linearization point),
/// must respect real-time order and each be accepted by the model at its point; every refused
/// command must be refused with the same code by the model at some point within its
/// invocation-to-return interval. The final served state must equal the linearized model.
pub fn concurrent(
    ext: &Extensions,
    seed: u64,
    actors: usize,
    ops: usize,
) -> Result<(usize, usize), String> {
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    let mut sim = Sim::new(ext, false, actors);
    for _ in 0..2 {
        sim.sym(0, Sym::Create)?;
    }
    let packs: Vec<PackId> = sim.model.packs.iter().map(|p| p.0).collect();
    let clock = AtomicU64::new(0);
    let h = sim.harness();
    let (root, ns) = (&sim.root, sim.ns);
    let mut calls: Vec<Call> = std::thread::scope(|sc| {
        let handles: Vec<_> = (0..actors)
            .map(|a| {
                let (who, clock, packs) = (&sim.actors[a], &clock, &packs);
                sc.spawn(move || {
                    let mut rng = Rng::new(seed ^ ((a as u64 + 1) << 32));
                    let mut st = ActorState::default();
                    let mut out = vec![];
                    for _ in 0..ops {
                        let pack = packs[rng.below(packs.len())];
                        let g = h.pack(root, ns, pack).generation;
                        let op = match (st.exec, st.wu, rng.below(10)) {
                            (Some((exec, lease)), _, 0..=4) => Op::Submit {
                                exec,
                                lease,
                                key: ["a", "b"][rng.below(2)].into(),
                                value: Some(["1", "2"][rng.below(2)].into()),
                            },
                            (Some((exec, lease)), _, 5..=6) => Op::Complete { exec, lease },
                            (Some((exec, _)), _, 7) => Op::Cancel { exec },
                            (None, Some((p, wu)), 0..=6) => {
                                let g = h.pack(root, ns, p).generation;
                                Op::Start { pack: p, wu, eg: g }
                            }
                            _ => match rng.below(6) {
                                0 | 1 => Op::AddWork { pack, eg: g },
                                2 => Op::Seal { pack, eg: g },
                                3 => Op::Reopen { pack, eg: g },
                                4 => Op::Qualify { pack, g },
                                _ => Op::Promote { pack, g },
                            },
                        };
                        let env = h.client(who, ns).command_envelope(command(h, &op));
                        let inv = clock.fetch_add(1, SeqCst);
                        let res = h.rt.execute(env).map_err(|e| e.code);
                        let ret = clock.fetch_add(1, SeqCst);
                        if let Ok(r) = &res {
                            match &op {
                                Op::AddWork { pack, .. } => {
                                    st.wu = Some((
                                        *pack,
                                        r.result.id.as_deref().unwrap().parse().unwrap(),
                                    ))
                                }
                                Op::Start { .. } => {
                                    st.wu = None;
                                    st.exec = Some((
                                        r.result.id.as_deref().unwrap().parse().unwrap(),
                                        r.result.lease.as_ref().unwrap().id,
                                    ));
                                }
                                Op::Complete { .. } | Op::Cancel { .. } => st.exec = None,
                                _ => {}
                            }
                        } else if matches!(op, Op::Start { .. }) {
                            st.wu = None;
                        }
                        out.push(Call {
                            actor: a,
                            issuer: None,
                            op,
                            inv,
                            ret,
                            res,
                        });
                    }
                    out
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|t| t.join().expect("actor thread"))
            .collect()
    });
    let last = linearize(&sim.model, &mut calls)?;
    compare(h, root, ns, &last)?;
    journal_oracle(&h.events(root, ns), &last)?;
    let accepted = calls.iter().filter(|c| c.res.is_ok()).count();
    Ok((accepted, calls.len() - accepted))
}
