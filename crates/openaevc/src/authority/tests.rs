use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::core::{IdGeneratorExt, SequentialIds};
use crate::crypto::{Signer, SigningKey};
use crate::protocol::*;

use super::*;

struct World {
    ids: SequentialIds,
    ns: NamespaceId,
    now: Timestamp,
    roots: Vec<PrincipalId>,
    principals: HashMap<PrincipalId, Principal>,
    keys: HashMap<PrincipalId, SigningKey>,
    grants: HashMap<Digest, SignedGrant>,
    revoked: HashSet<GrantId>,
    /// Simulated storage failure: lookups of these grants / principals error out.
    broken_grants: HashSet<GrantId>,
    broken_principals: HashSet<PrincipalId>,
    /// Simulated storage failure: listing these subjects' grants errors out.
    broken_subjects: HashSet<PrincipalId>,
}

fn io() -> ProtocolError {
    ProtocolError::new(ErrorCode::Internal, "injected storage failure")
}

impl AuthorityView for World {
    fn namespace(&self) -> NamespaceId {
        self.ns
    }
    fn roots(&self) -> &[PrincipalId] {
        &self.roots
    }
    fn principal(&self, id: &PrincipalId) -> Result<Option<Principal>, ProtocolError> {
        if self.broken_principals.contains(id) {
            return Err(io());
        }
        Ok(self.principals.get(id).cloned())
    }
    fn grant(&self, digest: &Digest) -> Result<Option<SignedGrant>, ProtocolError> {
        match self.grants.get(digest) {
            Some(g) if self.broken_grants.contains(&g.body.id) => Err(io()),
            g => Ok(g.cloned()),
        }
    }
    fn grants_for_subject(
        &self,
        subject: &PrincipalId,
    ) -> Result<Vec<(Digest, SignedGrant)>, ProtocolError> {
        if self.broken_subjects.contains(subject) {
            return Err(io());
        }
        let mut v: Vec<_> = self
            .grants
            .iter()
            .filter(|(_, g)| &g.body.subject == subject)
            .map(|(d, g)| (*d, g.clone()))
            .collect();
        v.sort_by_key(|(d, _)| *d);
        Ok(v)
    }
    fn is_revoked(&self, id: &GrantId) -> Result<bool, ProtocolError> {
        if self.broken_grants.contains(id) {
            return Err(io());
        }
        Ok(self.revoked.contains(id))
    }
}

fn t(s: i64) -> Timestamp {
    Timestamp::from_unix_nanos(i128::from(s) * 1_000_000_000)
}

impl World {
    fn new() -> Self {
        let ids = SequentialIds::new(42);
        let mut w = World {
            ns: ids.next(),
            ids,
            now: t(1_000),
            roots: vec![],
            principals: HashMap::new(),
            keys: HashMap::new(),
            grants: HashMap::new(),
            revoked: HashSet::new(),
            broken_grants: HashSet::new(),
            broken_principals: HashSet::new(),
            broken_subjects: HashSet::new(),
        };
        let root = w.key_principal();
        w.roots.push(root);
        w
    }

    fn key_principal(&mut self) -> PrincipalId {
        let id: PrincipalId = self.ids.next();
        let key = SigningKey::generate();
        self.principals.insert(
            id,
            Principal {
                id,
                namespace: self.ns,
                kind: PrincipalKind::Key,
                public_key: Some(key.public_key()),
                linked_to: None,
                attributes: BTreeMap::new(),
                registered_at: t(0),
            },
        );
        self.keys.insert(id, key);
        id
    }

    fn root(&self) -> PrincipalId {
        self.roots[0]
    }

    fn body(&self, issuer: PrincipalId, subject: PrincipalId, actions: &[&str]) -> GrantBody {
        GrantBody {
            id: self.ids.next(),
            namespace: self.ns,
            issuer,
            subject,
            actions: actions
                .iter()
                .map(|s| s.to_string())
                .collect::<BTreeSet<_>>(),
            resources: vec![],
            constraints: BTreeMap::new(),
            not_before: t(0),
            expires_at: t(10_000),
            delegation_depth: 2,
            parent: None,
            nonce: "n".into(),
        }
    }

    fn sign(&self, body: GrantBody) -> SignedGrant {
        let key = &self.keys[&body.issuer];
        sign_grant(body, key).unwrap()
    }

    fn add(&mut self, g: SignedGrant) -> Digest {
        let d = crate::crypto::digest_of(&g).unwrap();
        self.grants.insert(d, g);
        d
    }

    fn authz(&self, who: PrincipalId, action: &str) -> Result<Authorization, ProtocolError> {
        authorize(
            self,
            self.now,
            &Request {
                principal: who,
                action,
                resource: None,
                pack: None,
            },
        )
    }

    fn authz_res(
        &self,
        who: PrincipalId,
        action: &str,
        kind: &str,
        loc: &str,
    ) -> Result<Authorization, ProtocolError> {
        let r = ResourceRef {
            kind: kind.into(),
            locator: loc.into(),
            version: None,
            extension: "org.x.y".into(),
        };
        authorize(
            self,
            self.now,
            &Request {
                principal: who,
                action,
                resource: Some(&r),
                pack: None,
            },
        )
    }
}

#[test]
fn default_deny() {
    let mut w = World::new();
    let alice = w.key_principal();
    let e = w.authz(alice, "changepack.create").unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden);
    assert_eq!(e.missing_action.as_deref(), Some("changepack.create"));
}

#[test]
fn root_principals_hold_namespace_authority() {
    let w = World::new();
    let a = w.authz(w.root(), "changepack.promote").unwrap();
    assert!(a.root);
    assert!(a.grants.is_empty());
}

#[test]
fn root_issued_grant_allows_listed_actions_only() {
    let mut w = World::new();
    let alice = w.key_principal();
    let g = w.sign(w.body(w.root(), alice, &["changepack.create", "execution.*"]));
    let d = w.add(g);
    assert_eq!(w.authz(alice, "changepack.create").unwrap().grants, vec![d]);
    assert!(w.authz(alice, "execution.start").is_ok());
    assert_eq!(
        w.authz(alice, "changepack.promote").unwrap_err().code,
        ErrorCode::Forbidden
    );
}

#[test]
fn forged_signature_rejected() {
    let mut w = World::new();
    let alice = w.key_principal();
    let mut g = w.sign(w.body(w.root(), alice, &["*"]));
    g.body.actions.insert("grant.issue".into());
    w.add(g.clone());
    assert_eq!(
        w.authz(alice, "changepack.create").unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        validate_grant(&w, w.now, &g).unwrap_err().code,
        ErrorCode::Unauthorized
    );
}

#[test]
fn grant_signed_by_non_issuer_key_rejected() {
    let mut w = World::new();
    let alice = w.key_principal();
    let body = w.body(w.root(), alice, &["*"]);
    let g = sign_grant(body, &w.keys[&alice]).unwrap();
    assert_eq!(
        validate_grant(&w, w.now, &g).unwrap_err().code,
        ErrorCode::Unauthorized
    );
}

#[test]
fn expired_and_not_yet_valid_grants() {
    let mut w = World::new();
    let alice = w.key_principal();
    let mut b = w.body(w.root(), alice, &["changepack.create"]);
    b.expires_at = t(500);
    let g = w.sign(b);
    w.add(g);
    assert_eq!(
        w.authz(alice, "changepack.create").unwrap_err().code,
        ErrorCode::CapabilityExpired
    );
    let bob = w.key_principal();
    let mut b = w.body(w.root(), bob, &["changepack.create"]);
    b.not_before = t(2_000);
    let g = w.sign(b);
    w.add(g);
    assert_eq!(
        w.authz(bob, "changepack.create").unwrap_err().code,
        ErrorCode::Forbidden
    );
}

#[test]
fn non_root_issuer_needs_parent() {
    let mut w = World::new();
    let alice = w.key_principal();
    let bob = w.key_principal();
    let g = w.sign(w.body(alice, bob, &["changepack.create"]));
    w.add(g.clone());
    assert_eq!(
        w.authz(bob, "changepack.create").unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        validate_grant(&w, w.now, &g).unwrap_err().code,
        ErrorCode::Forbidden
    );
}

fn delegation(w: &mut World) -> (PrincipalId, PrincipalId, Digest, GrantBody) {
    let alice = w.key_principal();
    let bob = w.key_principal();
    let mut pb = w.body(w.root(), alice, &["changepack.*", "execution.start"]);
    pb.resources = vec![ResourceSelector {
        kind: "kv.*".into(),
        locator_prefix: Some("app/".into()),
    }];
    let parent = w.sign(pb);
    let pd = w.add(parent);
    let mut cb = w.body(alice, bob, &["changepack.create"]);
    cb.parent = Some(pd);
    cb.delegation_depth = 1;
    cb.expires_at = t(5_000);
    cb.resources = vec![ResourceSelector {
        kind: "kv.entry".into(),
        locator_prefix: Some("app/x/".into()),
    }];
    (alice, bob, pd, cb)
}

#[test]
fn valid_delegation_chain() {
    let mut w = World::new();
    let (_, bob, pd, cb) = delegation(&mut w);
    let child = w.sign(cb);
    let cd = w.add(child);
    let a = w
        .authz_res(bob, "changepack.create", "kv.entry", "app/x/1")
        .unwrap();
    assert_eq!(a.grants, vec![cd, pd]);
    assert_eq!(
        w.authz_res(bob, "changepack.create", "kv.entry", "app/y/1")
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
}

#[test]
fn over_delegation_rejected() {
    for mutate in [
        |b: &mut GrantBody| {
            b.actions.insert("changepack.promote.extra".into());
            b.actions.insert("grant.issue".into());
        },
        |b: &mut GrantBody| b.delegation_depth = 2,
        |b: &mut GrantBody| b.expires_at = t(20_000),
        |b: &mut GrantBody| b.resources = vec![],
        |b: &mut GrantBody| {
            b.resources = vec![ResourceSelector {
                kind: "*".into(),
                locator_prefix: None,
            }]
        },
        |b: &mut GrantBody| {
            b.resources = vec![ResourceSelector {
                kind: "kv.entry".into(),
                locator_prefix: Some("other/".into()),
            }]
        },
        |b: &mut GrantBody| b.not_before = t(-10),
    ] {
        let mut w = World::new();
        let (_, bob, _, mut cb) = delegation(&mut w);
        mutate(&mut cb);
        let child = w.sign(cb);
        w.add(child.clone());
        assert!(validate_grant(&w, w.now, &child).is_err());
        assert!(w
            .authz_res(bob, "changepack.create", "kv.entry", "app/x/1")
            .is_err());
    }
}

#[test]
fn zero_depth_parent_cannot_delegate() {
    let mut w = World::new();
    let alice = w.key_principal();
    let bob = w.key_principal();
    let mut pb = w.body(w.root(), alice, &["*"]);
    pb.delegation_depth = 0;
    let pd = {
        let g = w.sign(pb);
        w.add(g)
    };
    let mut cb = w.body(alice, bob, &["changepack.create"]);
    cb.parent = Some(pd);
    cb.delegation_depth = 0;
    let child = w.sign(cb);
    assert!(validate_grant(&w, w.now, &child).is_err());
}

#[test]
fn parent_subject_must_be_child_issuer() {
    let mut w = World::new();
    let (_, bob, pd, _) = delegation(&mut w);
    let mallory = w.key_principal();
    let mut cb = w.body(mallory, bob, &["changepack.create"]);
    cb.parent = Some(pd);
    cb.delegation_depth = 0;
    let child = w.sign(cb);
    assert!(validate_grant(&w, w.now, &child).is_err());
}

#[test]
fn revoking_parent_invalidates_descendants() {
    let mut w = World::new();
    let (_, bob, pd, cb) = delegation(&mut w);
    let child = w.sign(cb);
    w.add(child);
    assert!(w
        .authz_res(bob, "changepack.create", "kv.entry", "app/x/1")
        .is_ok());
    let parent_id = w.grants[&pd].body.id;
    w.revoked.insert(parent_id);
    assert_eq!(
        w.authz_res(bob, "changepack.create", "kv.entry", "app/x/1")
            .unwrap_err()
            .code,
        ErrorCode::CapabilityRevoked
    );
}

#[test]
fn wrong_namespace_rejected() {
    let mut w = World::new();
    let alice = w.key_principal();
    let mut b = w.body(w.root(), alice, &["*"]);
    b.namespace = w.ids.next();
    let g = w.sign(b);
    w.add(g.clone());
    assert!(validate_grant(&w, w.now, &g).is_err());
    assert!(w.authz(alice, "changepack.create").is_err());
}

#[test]
fn unknown_issuer_fails_closed() {
    let mut w = World::new();
    let alice = w.key_principal();
    let g = w.sign(w.body(w.root(), alice, &["*"]));
    w.principals.remove(&w.root());
    assert!(validate_grant(&w, w.now, &g).is_err());
}

#[test]
fn action_patterns() {
    assert!(action_matches("*", "changepack.create"));
    assert!(action_matches("changepack.*", "changepack.create"));
    assert!(!action_matches("changepack.*", "changepackx.create"));
    assert!(!action_matches("changepack.create", "changepack.seal"));
    assert!(action_covers("changepack.*", "changepack.create"));
    assert!(action_covers("changepack.*", "changepack.x.*"));
    assert!(!action_covers("changepack.create", "changepack.*"));
    assert!(action_covers("*", "*"));
    assert!(!action_covers("changepack.*", "*"));
}

#[test]
fn selector_matching_and_coverage() {
    let r = ResourceRef {
        kind: "kv.entry".into(),
        locator: "app/a".into(),
        version: None,
        extension: "org.x.y".into(),
    };
    let s = |k: &str, p: Option<&str>| ResourceSelector {
        kind: k.into(),
        locator_prefix: p.map(Into::into),
    };
    assert!(selector_matches(&s("kv.entry", Some("app/")), &r));
    assert!(selector_matches(&s("kv.*", None), &r));
    assert!(selector_matches(&s("*", None), &r));
    assert!(!selector_matches(&s("kv.entry", Some("other/")), &r));
    assert!(!selector_matches(&s("dataset.table", None), &r));
    assert!(selector_covers(
        &s("kv.*", Some("app/")),
        &s("kv.entry", Some("app/x"))
    ));
    assert!(!selector_covers(
        &s("kv.entry", Some("app/x")),
        &s("kv.entry", Some("app/"))
    ));
}

#[test]
fn actor_is_authorized_by_its_own_grants() {
    let mut w = World::new();
    let alice = w.key_principal();
    let actor: PrincipalId = w.ids.next();
    w.principals.insert(
        actor,
        Principal {
            id: actor,
            namespace: w.ns,
            kind: PrincipalKind::Actor,
            public_key: None,
            linked_to: Some(alice),
            attributes: BTreeMap::from([("org.example.kind".into(), "agent".into())]),
            registered_at: t(0),
        },
    );
    let g = w.sign(w.body(w.root(), actor, &["execution.start"]));
    w.add(g);
    assert!(w.authz(actor, "execution.start").is_ok());
    assert!(w.authz(alice, "execution.start").is_err());
    assert!(resolve_caller(&w, alice, Some(actor)).is_ok());
    let bob = w.key_principal();
    assert_eq!(
        resolve_caller(&w, bob, Some(actor)).unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        resolve_caller(&w, actor, None).unwrap_err().code,
        ErrorCode::Unauthorized
    );
}

#[test]
fn freshness_window() {
    let now = t(1_000);
    assert!(check_freshness(now, t(1_000 - 200), None, 300_000).is_ok());
    assert_eq!(
        check_freshness(now, t(1_000 - 400), None, 300_000)
            .unwrap_err()
            .code,
        ErrorCode::ReplayDetected
    );
    assert_eq!(
        check_freshness(now, t(1_000 + 400), None, 300_000)
            .unwrap_err()
            .code,
        ErrorCode::ReplayDetected
    );
    assert!(check_freshness(now, t(1_000), Some(t(999)), 300_000).is_err());
}

mod props {
    use super::*;
    use proptest::prelude::*;

    const ACTIONS: [&str; 6] = [
        "changepack.create",
        "changepack.seal",
        "execution.start",
        "evidence.append",
        "kv.write",
        "kv.read",
    ];

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]
        #[test]
        fn delegation_is_valid_iff_subset(parent_mask in 1u8..64, child_mask in 1u8..64) {
            let pick = |m: u8| ACTIONS.iter().enumerate().filter(|(i, _)| m & (1 << i) != 0).map(|(_, a)| *a).collect::<Vec<_>>();
            let mut w = World::new();
            let alice = w.key_principal();
            let bob = w.key_principal();
            let parent = w.sign(w.body(w.root(), alice, &pick(parent_mask)));
            let pd = w.add(parent);
            let mut cb = w.body(alice, bob, &pick(child_mask));
            cb.parent = Some(pd);
            cb.delegation_depth = 1;
            let child = w.sign(cb);
            let is_subset = child_mask & !parent_mask == 0;
            prop_assert_eq!(validate_grant(&w, w.now, &child).is_ok(), is_subset);
        }

        #[test]
        fn action_cover_implies_match(a in "[a-c]{1,2}(\\.[a-c]{1,2}){0,2}", b in "[a-c]{1,2}(\\.[a-c]{1,2}){0,2}") {
            let pattern = format!("{a}.*");
            if action_covers(&pattern, &b) {
                prop_assert!(action_matches(&pattern, &b));
            }
        }
    }
}

#[test]
fn scope_authorization_requires_covering_selectors() {
    let mut w = World::new();
    let alice = w.key_principal();
    let mut b = w.body(w.root(), alice, &["kv.write"]);
    b.resources = vec![ResourceSelector {
        kind: "kv.entry".into(),
        locator_prefix: Some("app/".into()),
    }];
    let g = w.sign(b);
    let d = w.add(g);
    let sel = |p: &str| ResourceSelector {
        kind: "kv.entry".into(),
        locator_prefix: Some(p.into()),
    };
    assert_eq!(
        authorize_scope(&w, w.now, alice, "kv.write", &sel("app/x/"))
            .unwrap()
            .grants,
        vec![d]
    );
    assert_eq!(
        authorize_scope(&w, w.now, alice, "kv.write", &sel("other/"))
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    let everything = ResourceSelector {
        kind: "*".into(),
        locator_prefix: None,
    };
    assert!(authorize_scope(&w, w.now, alice, "kv.write", &everything).is_err());
    assert!(
        authorize_scope(&w, w.now, w.root(), "kv.write", &everything)
            .unwrap()
            .root
    );
}

/// AEVC-CAP-0008 (D6): a storage failure at any level of a delegation chain — leaf, parent or
/// root-issued grant, revocation flag or issuer principal — aborts the decision with the storage
/// error. It never authorizes and is never reported as an ordinary denial.
#[test]
fn storage_failure_at_every_chain_level_fails_closed() {
    let mut w = World::new();
    let (root, mid, leaf) = (w.root(), w.key_principal(), w.key_principal());
    let top = w.sign(w.body(root, mid, &["changepack.create"]));
    let top_id = top.body.id;
    let top_d = w.add(top);
    let mut b = w.body(mid, leaf, &["changepack.create"]);
    b.parent = Some(top_d);
    b.delegation_depth = 1;
    let child = w.sign(b);
    let child_id = child.body.id;
    w.add(child);
    assert!(w.authz(leaf, "changepack.create").is_ok(), "control");
    // The parent's revocation flag cannot be read: the chain must not validate.
    w.revoked.insert(top_id);
    for broken in [child_id, top_id] {
        w.broken_grants.insert(broken);
        let e = w.authz(leaf, "changepack.create").unwrap_err();
        assert_eq!(e.code, ErrorCode::Internal, "grant {broken}: {e}");
        w.broken_grants.clear();
    }
    assert_eq!(
        w.authz(leaf, "changepack.create").unwrap_err().code,
        ErrorCode::CapabilityRevoked,
        "with storage healthy the revocation is reported"
    );
    w.revoked.clear();
    // The issuer key of the root-issued grant cannot be read.
    w.broken_principals.insert(root);
    assert_eq!(
        w.authz(leaf, "changepack.create").unwrap_err().code,
        ErrorCode::Internal
    );
    w.broken_principals.clear();
    // resolve_caller propagates lookup failures too.
    w.broken_principals.insert(leaf);
    assert_eq!(
        resolve_caller(&w, leaf, None).unwrap_err().code,
        ErrorCode::Internal
    );
}

/// AEVC-CAP-0009 (D8): `aevc.packs` authorizes only checks naming a pack in its set; a check
/// without a pack is never authorized by a constrained grant; delegation may only narrow the set;
/// unknown or malformed constraints are rejected.
#[test]
fn pack_constraint_matching_attenuation_and_validation() {
    let mut w = World::new();
    let (root, alice, bob) = (w.root(), w.key_principal(), w.key_principal());
    let a: PackId = "cpk_agjdus24nvyadaareizuivlgo4".parse().unwrap();
    let b: PackId = "cpk_agjdus24nvyadaareizuivlgp4".parse().unwrap();
    let mut sorted = vec![a.to_string(), b.to_string()];
    sorted.sort();
    let ask = |w: &World, who, pack: Option<PackId>| {
        authorize(
            w,
            w.now,
            &Request {
                principal: who,
                action: "evidence.append",
                resource: None,
                pack,
            },
        )
    };
    let mut body = w.body(root, alice, &["evidence.append", "grant.issue"]);
    body.constraints
        .insert(PACKS_CONSTRAINT.into(), serde_json::json!([a.to_string()]));
    let parent = w.sign(body.clone());
    let parent_d = w.add(parent);
    assert!(ask(&w, alice, Some(a)).is_ok());
    assert_eq!(
        ask(&w, alice, Some(b)).unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert_eq!(ask(&w, alice, None).unwrap_err().code, ErrorCode::Forbidden);
    // Delegation: a subset is fine; a superset or dropping the constraint is not.
    let child = |w: &World, packs: Option<serde_json::Value>| {
        let mut c = w.body(alice, bob, &["evidence.append"]);
        c.parent = Some(parent_d);
        c.delegation_depth = 1;
        if let Some(p) = packs {
            c.constraints.insert(PACKS_CONSTRAINT.into(), p);
        }
        w.sign(c)
    };
    let ok = child(&w, Some(serde_json::json!([a.to_string()])));
    assert!(validate_grant(&w, w.now, &ok).is_ok());
    let wider = child(&w, Some(serde_json::json!(sorted.clone())));
    assert_eq!(
        validate_grant(&w, w.now, &wider).unwrap_err().code,
        ErrorCode::Forbidden
    );
    let dropped = child(&w, None);
    assert_eq!(
        validate_grant(&w, w.now, &dropped).unwrap_err().code,
        ErrorCode::Forbidden
    );
    // An unconstrained parent may delegate a constrained (narrower) child.
    let free = w.sign(w.body(root, alice, &["changepack.seal", "grant.issue"]));
    let free_d = w.add(free);
    let mut c = w.body(alice, bob, &["changepack.seal"]);
    c.parent = Some(free_d);
    c.delegation_depth = 1;
    c.constraints
        .insert(PACKS_CONSTRAINT.into(), serde_json::json!([b.to_string()]));
    assert!(validate_grant(&w, w.now, &w.sign(c)).is_ok());
    // Validation: unknown constraint, unsorted, duplicate, empty, malformed.
    for bad in [
        ("aevc.max_operations", serde_json::json!(5)),
        (
            PACKS_CONSTRAINT,
            serde_json::json!([sorted[1].clone(), sorted[0].clone()]),
        ),
        (
            PACKS_CONSTRAINT,
            serde_json::json!([a.to_string(), a.to_string()]),
        ),
        (PACKS_CONSTRAINT, serde_json::json!([])),
        (PACKS_CONSTRAINT, serde_json::json!(["not-a-pack"])),
    ] {
        let mut g = w.body(root, alice, &["evidence.append"]);
        g.constraints.insert(bad.0.into(), bad.1.clone());
        assert_eq!(
            validate_grant(&w, w.now, &w.sign(g)).unwrap_err().code,
            ErrorCode::InvalidArgument,
            "{bad:?}"
        );
    }
}

/// v0.1.1 (D6): a failure to list the caller's grants aborts the decision with the storage
/// error; it is never an empty grant list (an ordinary denial).
#[test]
fn authority_propagates_grant_read_errors() {
    let mut w = World::new();
    let caller = w.key_principal();
    w.broken_subjects.insert(caller);
    let e = w.authz(caller, "pack.read").unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal);
}

/// 0.1.1 compatibility: the deprecated `try_*` lookups return exactly what the fallible base
/// methods return, answers and storage errors alike (never an empty or `false` answer).
#[test]
#[allow(deprecated)]
fn deprecated_try_lookups_forward_answers_and_errors() {
    let mut w = World::new();
    let (root, alice) = (w.root(), w.key_principal());
    let g = w.sign(w.body(root, alice, &["pack.read"]));
    let id = g.body.id;
    let d = w.add(g);
    {
        let v: &dyn AuthorityView = &w;
        assert_eq!(
            v.try_principal(&alice).unwrap(),
            v.principal(&alice).unwrap()
        );
        assert_eq!(v.try_grant(&d).unwrap(), v.grant(&d).unwrap());
        assert_eq!(
            v.try_grants_for_subject(&alice).unwrap(),
            v.grants_for_subject(&alice).unwrap()
        );
        assert_eq!(v.try_is_revoked(&id).unwrap(), v.is_revoked(&id).unwrap());
    }
    w.broken_principals.insert(alice);
    w.broken_subjects.insert(alice);
    w.broken_grants.insert(id);
    let v: &dyn AuthorityView = &w;
    assert_eq!(
        v.try_principal(&alice).unwrap_err().code,
        ErrorCode::Internal
    );
    assert_eq!(v.try_grant(&d).unwrap_err().code, ErrorCode::Internal);
    assert_eq!(
        v.try_grants_for_subject(&alice).unwrap_err().code,
        ErrorCode::Internal
    );
    assert_eq!(v.try_is_revoked(&id).unwrap_err().code, ErrorCode::Internal);
}

/// An implementation that overrides the deprecated `try_*` methods with fail-open answers cannot
/// change an authorization outcome: authorization only uses the fallible base methods.
#[test]
fn overridden_try_lookups_cannot_open_authorization() {
    struct FailOpen<'a>(&'a World);
    #[allow(deprecated)]
    impl AuthorityView for FailOpen<'_> {
        fn namespace(&self) -> NamespaceId {
            self.0.namespace()
        }
        fn roots(&self) -> &[PrincipalId] {
            self.0.roots()
        }
        fn principal(&self, id: &PrincipalId) -> Result<Option<Principal>, ProtocolError> {
            self.0.principal(id)
        }
        fn grant(&self, digest: &Digest) -> Result<Option<SignedGrant>, ProtocolError> {
            self.0.grant(digest)
        }
        fn grants_for_subject(
            &self,
            subject: &PrincipalId,
        ) -> Result<Vec<(Digest, SignedGrant)>, ProtocolError> {
            self.0.grants_for_subject(subject)
        }
        fn is_revoked(&self, id: &GrantId) -> Result<bool, ProtocolError> {
            self.0.is_revoked(id)
        }
        fn try_grants_for_subject(
            &self,
            _: &PrincipalId,
        ) -> Result<Vec<(Digest, SignedGrant)>, ProtocolError> {
            Ok(vec![])
        }
        fn try_is_revoked(&self, _: &GrantId) -> Result<bool, ProtocolError> {
            Ok(false)
        }
    }
    let mut w = World::new();
    let (root, alice) = (w.root(), w.key_principal());
    let g = w.sign(w.body(root, alice, &["pack.read"]));
    let id = g.body.id;
    w.add(g);
    w.broken_subjects.insert(alice);
    let req = Request {
        principal: alice,
        action: "pack.read",
        resource: None,
        pack: None,
    };
    let e = authorize(&FailOpen(&w), w.now, &req).unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal);
    w.broken_subjects.clear();
    w.broken_grants.insert(id);
    let e = authorize(&FailOpen(&w), w.now, &req).unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal);
}

/// The 0.1 `authorize_scope` signature has no pack context, so a pack-constrained grant never
/// applies (as in 0.1); `authorize_scope_for_pack` applies it to the packs it names only.
#[test]
fn authorize_scope_without_pack_never_uses_constrained_grants() {
    let mut w = World::new();
    let (root, alice) = (w.root(), w.key_principal());
    let a: PackId = "cpk_agjdus24nvyadaareizuivlgo4".parse().unwrap();
    let b: PackId = "cpk_agjdus24nvyadaareizuivlgp4".parse().unwrap();
    let mut body = w.body(root, alice, &["kv.write"]);
    body.constraints
        .insert(PACKS_CONSTRAINT.into(), serde_json::json!([a.to_string()]));
    let g = w.sign(body);
    let d = w.add(g);
    let everything = ResourceSelector {
        kind: "*".into(),
        locator_prefix: None,
    };
    assert_eq!(
        authorize_scope(&w, w.now, alice, "kv.write", &everything)
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        authorize_scope_for_pack(&w, w.now, alice, "kv.write", &everything, Some(a))
            .unwrap()
            .grants,
        vec![d]
    );
    assert_eq!(
        authorize_scope_for_pack(&w, w.now, alice, "kv.write", &everything, Some(b))
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        authorize_scope_for_pack(&w, w.now, alice, "kv.write", &everything, None)
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
}
