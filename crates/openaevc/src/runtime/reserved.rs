//! Offline retirement of registrations under the runtime-reserved `aevc.` prefix (plan §13.5,
//! AEVC-EXT-0019). A registration stored before v0.2 under an `aevc.` name is marked
//! `RETIRED_RESERVED`: inactive, so it has no authority for any new invocation, but kept and
//! resolvable for verifying history. No historical object, effect, promoted pack or signature is
//! rewritten. It runs after the Namespace's genesis, with the daemon stopped, so its state delta is
//! covered from the start.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Serialize;
use serde_json::{json, Value};

use crate::core::{names, Clock, IdGenerator, IdGeneratorExt};
use crate::protocol::{err, ChangePack, ErrorCode, NamespaceId, PackState, ProtocolError};
use crate::runtime::records::{self, ExtensionRecord};
use crate::store::{genesis, AggregatePut, Result, Store};

pub const RETIRED_EVENT: &str = "registration.reserved_prefix_retired";

/// Every name a registration claims: its ID, declared kinds and effect resource kinds.
fn claimed(r: &ExtensionRecord) -> Vec<String> {
    let m = &r.manifest;
    std::iter::once(m.id.clone())
        .chain(m.resource_kinds.iter().map(|k| k.kind.clone()))
        .chain(m.effect_kinds.iter().map(|e| e.kind.clone()))
        .chain(m.effect_kinds.iter().map(|e| e.resource_kind.clone()))
        .chain(m.verifier_kinds.iter().cloned())
        .chain(m.evaluator_kinds.iter().cloned())
        .chain(m.composition_validators.iter().cloned())
        .collect()
}

fn registrations(
    store: &dyn Store,
    ns: &NamespaceId,
) -> Result<Vec<(String, u64, ExtensionRecord)>> {
    store
        .list_aggregates(records::EXTENSION, &records::prefix(ns))?
        .into_iter()
        .map(|(k, r)| Ok((k, r.version, r.decode()?)))
        .collect()
}

/// Unpromoted packs whose candidate effects use a kind `r` provides, at most `limit`.
fn open_packs(
    store: &dyn Store,
    ns: &NamespaceId,
    r: &ExtensionRecord,
    limit: usize,
) -> Result<Vec<String>> {
    let kinds: Vec<&str> = r
        .manifest
        .effect_kinds
        .iter()
        .map(|e| e.kind.as_str())
        .collect();
    let mut out = vec![];
    let mut after: Option<String> = None;
    loop {
        let page = store.list_aggregates_page(
            records::PACK,
            &records::prefix(ns),
            after.as_deref(),
            256,
        )?;
        let Some((last, _)) = page.last() else { break };
        after = Some(last.clone());
        for (_, rec) in &page {
            let p: ChangePack = rec.decode()?;
            if matches!(p.state, PackState::Open | PackState::Sealed)
                && p.candidate_effects
                    .iter()
                    .any(|e| kinds.contains(&e.kind.as_str()))
            {
                out.push(p.id.to_string());
                if out.len() >= limit {
                    return Ok(out);
                }
            }
        }
    }
    Ok(out)
}

/// `openaevc-inspect reserved-prefix-report`: read-only and bounded. Every registration that
/// uses an `aevc.` name, its reserved names and status, and the unpromoted packs whose
/// candidate effects depend on it (they cannot seal once it is retired).
pub fn reserved_prefix_report(store: &dyn Store, limit: usize) -> Result<Value> {
    let mut found = vec![];
    for ns in store.namespaces()? {
        for (_, _, r) in registrations(store, &ns)? {
            let reserved: Vec<String> = claimed(&r)
                .into_iter()
                .filter(|n| names::is_reserved(n))
                .collect();
            if reserved.is_empty() {
                continue;
            }
            found.push(json!({
                "namespace": ns,
                "extension": r.manifest.id,
                "active": r.active,
                "retired_reserved": r.retired_reserved,
                "reserved_names": reserved,
                "unpromoted_packs_using_its_effects": open_packs(store, &ns, &r, limit)?,
                "genesis": crate::store::has_genesis(store, &ns)?,
            }));
            if found.len() >= limit {
                return Ok(json!({"registrations": found, "truncated": true}));
            }
        }
    }
    Ok(json!({"registrations": found, "truncated": false}))
}

#[derive(Debug, Clone)]
pub struct RetireOptions {
    pub backup_confirmed: PathBuf,
    /// One-to-one `aevc.x` → replacement identity.
    pub map: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Retired {
    pub namespace: NamespaceId,
    pub extension: String,
    pub replacement: String,
    /// Already retired with this replacement by an earlier (interrupted) run.
    pub already: bool,
}

/// `openaevc-migrate reserved-prefix`: retires every registration named by `map`, one atomic
/// commit per registration, after the same trust preconditions as genesis. Each commit is
/// self-contained, so an interrupted run leaves every registration retired or untouched and a
/// rerun completes it. The replacement is registered afterwards through the normal API, from an
/// artifact whose manifest declares the replacement identity.
pub fn retire_reserved(
    store: &dyn Store,
    ids: &dyn IdGenerator,
    clock: &dyn Clock,
    opts: &RetireOptions,
) -> Result<Vec<Retired>> {
    if let Some(o) = genesis::owner(store)? {
        return Err(ProtocolError::new(
            ErrorCode::RecoveryRequired,
            format!("state-genesis migration {} owns the root", o.migration_id),
        ));
    }
    genesis::check_backup(&opts.backup_confirmed)?;
    if let Some(p) = store.verify_integrity()?.problems.first() {
        return Err(err::integrity(format!(
            "the root fails integrity verification: {p}"
        )));
    }
    if opts.map.is_empty() {
        return Err(err::invalid("no mapping given"));
    }
    let mut targets = std::collections::BTreeSet::new();
    for (from, to) in &opts.map {
        if !names::is_reserved(from) {
            return Err(err::invalid(format!(
                "{from} is not under the reserved aevc. prefix"
            )));
        }
        names::validate_extension_id(to)?;
        if names::is_reserved(to) || !targets.insert(to) {
            return Err(err::invalid(format!(
                "{to} is reserved or the replacement of more than one registration"
            )));
        }
    }
    // Preflight every Namespace before the first write.
    let mut plan = vec![];
    for ns in store.namespaces()? {
        let regs = registrations(store, &ns)?;
        for (key, version, r) in &regs {
            let Some(to) = opts.map.get(&r.manifest.id) else {
                continue;
            };
            match &r.retired_reserved {
                Some(x) if x == to => {
                    plan.push((ns, key.clone(), *version, r.clone(), to.clone(), true));
                    continue;
                }
                Some(x) => {
                    return Err(err::invalid(format!(
                        "{ns}: {} is already retired in favour of {x}",
                        r.manifest.id
                    )))
                }
                None => {}
            }
            if !crate::store::has_genesis(store, &ns)? {
                return Err(err::invalid(format!(
                    "{ns} has no state genesis: run openaevc-migrate genesis first"
                )));
            }
            if let Some(p) = crate::store::verify_state(store, &ns)?.first() {
                return Err(err::integrity(format!(
                    "{ns}: state verification failed: aggregate {}/{} {}",
                    p.kind,
                    p.key,
                    p.problem.as_str()
                )));
            }
            if regs
                .iter()
                .any(|(_, _, o)| &o.manifest.id == to && o.active)
            {
                return Err(err::invalid(format!(
                    "{ns}: an active registration already holds {to}"
                )));
            }
            plan.push((ns, key.clone(), *version, r.clone(), to.clone(), false));
        }
    }
    if let Some(from) = opts
        .map
        .keys()
        .find(|f| !plan.iter().any(|(_, _, _, r, _, _)| &&r.manifest.id == f))
    {
        return Err(err::invalid(format!(
            "{from} is not registered in any Namespace"
        )));
    }
    let instance = ids.next();
    let mut out = vec![];
    for (ns, key, version, mut r, to, already) in plan {
        if !already {
            let names: Vec<String> = claimed(&r)
                .into_iter()
                .filter(|n| names::is_reserved(n))
                .collect();
            r.active = false;
            r.retired_reserved = Some(to.clone());
            let put = AggregatePut {
                kind: records::EXTENSION.into(),
                key,
                expected_version: version,
                body: serde_json::to_value(&r).map_err(|e| err::internal(e.to_string()))?,
            };
            genesis::append(
                store,
                ids,
                clock,
                instance,
                &ns,
                RETIRED_EVENT,
                json!({"extension": r.manifest.id, "replacement": to, "reserved_names": names}),
                vec![put],
            )?;
            if let Some(p) = crate::store::verify_state(store, &ns)?.first() {
                return Err(err::integrity(format!(
                    "{ns}: state verification failed after retirement: {}/{}",
                    p.kind, p.key
                )));
            }
        }
        out.push(Retired {
            namespace: ns,
            extension: r.manifest.id,
            replacement: to,
            already,
        });
    }
    Ok(out)
}
