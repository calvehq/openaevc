//! Extension and provider registry commands (spec/extensions.md, spec/execution.md).

use std::collections::BTreeSet;

use crate::core::names;
use crate::extension::host;
use crate::protocol::{
    err, CommandResult, Digest, ErrorCode, HostCapability, ObjectKind, ProtocolError,
    ProviderDescriptor,
};
use serde_json::json;

use crate::runtime::ext;
use crate::runtime::records::{self, ExtensionRecord};
use crate::runtime::tx::Tx;
use crate::runtime::{authz, Ctx, Result};

fn incompatible(m: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::ExtensionIncompatible, m)
}

fn validate_manifest(m: &crate::protocol::ExtensionManifest) -> Result<()> {
    names::validate_extension_id(&m.id)?;
    names::validate_semver(&m.version)?;
    let resources: BTreeSet<&str> = m.resource_kinds.iter().map(|r| r.kind.as_str()).collect();
    for r in &resources {
        names::validate_namespaced(r)?;
    }
    for e in &m.effect_kinds {
        names::validate_namespaced(&e.kind)?;
        if !resources.contains(e.resource_kind.as_str()) {
            return Err(incompatible(format!(
                "effect {} targets undeclared resource kind {}",
                e.kind, e.resource_kind
            )));
        }
        if e.required_actions.is_empty() {
            return Err(incompatible(format!(
                "effect {} declares no required actions",
                e.kind
            )));
        }
        e.required_actions
            .iter()
            .try_for_each(|a| names::validate_namespaced(a))?;
    }
    for k in m
        .verifier_kinds
        .iter()
        .chain(&m.evaluator_kinds)
        .chain(&m.composition_validators)
    {
        names::validate_namespaced(k)?;
    }
    Ok(())
}

/// AEVC-EXT-0017: validates the operation descriptors and returns the optional ones this host
/// does not offer: the daemon offers none; an embedder offers those it invokes through
/// `extension::host::invoke_operation` (`RuntimeConfig::offered_operations`, ADR 0028). A
/// mandatory descriptor the host does not offer refuses the registration.
fn check_operations(
    m: &crate::protocol::ExtensionManifest,
    offered: &[String],
) -> Result<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut unsupported = vec![];
    for op in &m.operations {
        names::validate_extension_id(&op.namespace)?;
        names::validate_namespaced(&op.name)?;
        if names::is_reserved(&op.namespace) {
            return Err(err::invalid(format!(
                "operation namespace {} is runtime-reserved",
                op.namespace
            )));
        }
        let v = &op.contract_version;
        if v.is_empty()
            || v.len() > 32
            || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        {
            return Err(err::invalid(format!(
                "operation contract version {v:?} is malformed"
            )));
        }
        let id = format!("{}/{}@{}", op.namespace, op.name, op.contract_version);
        if !seen.insert(id.clone()) {
            return Err(err::invalid(format!("operation {id} is declared twice")));
        }
        if let Some(c) = op
            .required_host_capabilities
            .iter()
            .find(|c| !m.host_capabilities.contains(c))
        {
            return Err(err::invalid(format!(
                "operation {id} requires undeclared host capability {c:?}"
            )));
        }
        if offered.contains(&id) {
            continue;
        }
        if op.mandatory {
            return Err(incompatible(format!(
                "this host does not offer mandatory operation {id}"
            )));
        }
        unsupported.push(id);
    }
    Ok(unsupported)
}

/// The manifest must declare the execution mode its artifact actually needs: `wasm` for a WASM
/// module (AEVC-EXT-0016), `subprocess` otherwise.
fn check_mode(m: &crate::protocol::ExtensionManifest, runner: &host::Runner) -> Result<()> {
    let mode = if *runner == host::Runner::Wasm {
        "wasm"
    } else {
        "subprocess"
    };
    if !m.execution_modes.iter().any(|x| x == mode) {
        return Err(incompatible(format!(
            "extension does not support the {mode} execution mode"
        )));
    }
    Ok(())
}

fn claimed_kinds(m: &crate::protocol::ExtensionManifest) -> Vec<String> {
    m.resource_kinds
        .iter()
        .map(|r| r.kind.clone())
        .chain(m.effect_kinds.iter().map(|e| e.kind.clone()))
        .chain(m.verifier_kinds.iter().cloned())
        .chain(m.evaluator_kinds.iter().cloned())
        .chain(m.composition_validators.iter().cloned())
        .collect()
}

/// Requested host capabilities this host cannot provide: reported, never granted.
pub(crate) fn unsupported_capabilities(
    m: &crate::protocol::ExtensionManifest,
) -> Vec<HostCapability> {
    let mut v: Vec<HostCapability> = m
        .host_capabilities
        .iter()
        .copied()
        .filter(|c| !host::SUPPORTED_HOST_CAPABILITIES.contains(c))
        .collect();
    v.sort();
    v.dedup();
    v
}

pub(crate) fn register(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    entrypoint: String,
    pinned: Digest,
    approved: Vec<HostCapability>,
    legacy_external_apply: bool,
    approve_unconfined: bool,
) -> Result<CommandResult> {
    authz(tx, ctx, "extension.register", None)?;
    let program = ext::resolve_entrypoint(&tx.rt.config.extension_dirs, &entrypoint)?;
    let ep = host::Entrypoint {
        program: program.clone(),
        args: vec![],
        pinned: Some(pinned),
    };
    let lim = ext::limits(tx);
    // Verification and the handshake touch no runtime state; the runtime lock is released
    // (D7). The handshake runs the executable unconfined, so its class is External. The host
    // runs only a verified copy of bytes hashing to `pinned` (AEVC-EXT-0021).
    let external = crate::protocol::SideEffectClass::External;
    let actual = pinned;
    let manifest = tx.unlocked(external, || -> Result<_> {
        let (manifest, _) = host::handshake(&ep, &lim).map_err(|e| e.into_protocol(&entrypoint))?;
        Ok(manifest)
    })??;
    if manifest.artifact_digest != actual {
        return Err(incompatible(format!(
            "manifest artifact digest {} does not match the executable ({actual})",
            manifest.artifact_digest
        )));
    }
    validate_manifest(&manifest)?;
    check_mode(
        &manifest,
        &host::effective_runner(&tx.rt.config.extension_runner, &program),
    )?;
    // AEVC-EXT-0012: `aevc.` names belong to the runtime.
    if let Some(n) = std::iter::once(manifest.id.clone())
        .chain(claimed_kinds(&manifest))
        .chain(
            manifest
                .effect_kinds
                .iter()
                .map(|e| e.resource_kind.clone()),
        )
        .find(|n| crate::core::names::is_reserved(n))
    {
        return Err(err::invalid(format!(
            "{n} uses the runtime-reserved aevc. prefix"
        )));
    }
    let contract = crate::protocol::SUPPORTED_CONTRACT
        .negotiate(&manifest.contract)
        .ok_or_else(|| incompatible("no common extension contract version".to_string()))?;
    let v02 = contract >= crate::protocol::CONTRACT_VERSION;
    if !v02 && (manifest.fact_namespace.is_some() || !manifest.verifier_traits.is_empty()) {
        return Err(err::invalid(
            "fact_namespace and verifier_traits require extension contract 0.2",
        ));
    }
    if !v02 && !manifest.operations.is_empty() {
        return Err(err::invalid(
            "operation descriptors require extension contract 0.2",
        ));
    }
    let unsupported_operations = check_operations(&manifest, &tx.rt.config.offered_operations)?;
    if v02 && legacy_external_apply {
        return Err(err::invalid(
            "legacy_external_apply is only for contract-0.1 extensions; contract 0.2 apply_effect never gets external capabilities",
        ));
    }
    if let Some(k) = manifest
        .verifier_traits
        .keys()
        .find(|k| !manifest.verifier_kinds.contains(k))
    {
        return Err(err::invalid(format!(
            "verifier_traits names undeclared verifier {k}"
        )));
    }
    if let Some(ns) = &manifest.fact_namespace {
        names::validate_extension_id(ns)?;
        if names::is_reserved_fact(ns) {
            return Err(err::invalid(format!(
                "fact namespace {ns} is under a runtime-reserved prefix"
            )));
        }
    }
    // AEVC-POL-0009: a contract-0.2 fact namespace may not overlap (in either direction) any
    // other registered extension's namespace, and no extension may register into one.
    let candidate_rec = ExtensionRecord {
        manifest: manifest.clone(),
        manifest_digest: Digest::ZERO,
        program: String::new(),
        approved: vec![],
        active: true,
        registered_at: tx.now,
        contract,
        legacy_external_apply,
        approve_unconfined,
        retired_reserved: None,
    };
    let mine_ns = ext::fact_namespace(&candidate_rec);
    for other in tx
        .peek_list::<ExtensionRecord>(records::EXTENSION, &records::prefix(&tx.ns))?
        .into_iter()
        .map(|(_, r)| r)
        .filter(|r| r.manifest.id != manifest.id)
    {
        let theirs = ext::fact_namespace(&other);
        let overlap =
            names::in_namespace(&mine_ns, &theirs) || names::in_namespace(&theirs, &mine_ns);
        if overlap && (v02 || other.contract >= crate::protocol::CONTRACT_VERSION) {
            return Err(err::conflict(format!(
                "fact namespace {mine_ns} overlaps {theirs} of extension {}",
                other.manifest.id
            )));
        }
    }
    let mine: BTreeSet<String> = claimed_kinds(&manifest).into_iter().collect();
    for other in ext::active_extensions(tx)?
        .iter()
        .filter(|r| r.manifest.id != manifest.id)
    {
        if let Some(k) = claimed_kinds(&other.manifest)
            .into_iter()
            .find(|k| mine.contains(k))
        {
            return Err(err::conflict(format!(
                "kind {k} is already provided by extension {}",
                other.manifest.id
            )));
        }
    }
    let mut approved: Vec<HostCapability> = approved
        .into_iter()
        .filter(|c| {
            manifest.host_capabilities.contains(c) && host::SUPPORTED_HOST_CAPABILITIES.contains(c)
        })
        .collect();
    approved.sort();
    approved.dedup();
    let unsupported = unsupported_capabilities(&manifest);
    let obj = tx.object(
        ObjectKind::ExtensionManifest,
        Some(manifest.id.clone()),
        &manifest,
        false,
    )?;
    let id = manifest.id.clone();
    let rec = ExtensionRecord {
        manifest,
        manifest_digest: obj.digest(),
        program: program.to_string_lossy().into_owned(),
        approved: approved.clone(),
        active: true,
        registered_at: tx.now,
        contract,
        legacy_external_apply,
        approve_unconfined,
        retired_reserved: None,
    };
    tx.put(records::EXTENSION, &records::key(&tx.ns, &id), &rec)?;
    tx.emit(
        "extension.registered",
        json!({"extension": id, "version": rec.manifest.version, "manifest": obj.digest(), "artifact": actual, "contract": contract, "granted_host_capabilities": approved, "unsupported_host_capabilities": unsupported, "legacy_external_apply": legacy_external_apply, "approve_unconfined": approve_unconfined, "unsupported_operations": unsupported_operations}),
        vec![id.clone(), obj.digest().to_string()],
    );
    Ok(CommandResult {
        id: Some(id),
        digest: Some(obj.digest()),
        ..Default::default()
    })
}

pub(crate) fn unregister(tx: &mut Tx<'_>, ctx: &Ctx, id: String) -> Result<CommandResult> {
    authz(tx, ctx, "extension.register", None)?;
    let key = records::key(&tx.ns, &id);
    let mut rec: ExtensionRecord = tx.require(records::EXTENSION, &key, "extension")?;
    if !rec.active {
        return Err(ProtocolError::new(
            ErrorCode::InvalidTransition,
            format!("extension {id} is not registered"),
        ));
    }
    rec.active = false;
    tx.put(records::EXTENSION, &key, &rec)?;
    tx.emit(
        "extension.unregistered",
        json!({"extension": id}),
        vec![id.clone()],
    );
    Ok(CommandResult {
        id: Some(id),
        ..Default::default()
    })
}

pub(crate) fn register_provider(
    tx: &mut Tx<'_>,
    ctx: &Ctx,
    p: ProviderDescriptor,
) -> Result<CommandResult> {
    authz(tx, ctx, "provider.register", None)?;
    names::validate_extension_id(&p.id)?;
    names::validate_semver(&p.version)?;
    for n in p
        .worker_kinds
        .iter()
        .chain(&p.harnesses)
        .chain(&p.required_actions)
        .chain(&p.provenance_fields)
    {
        names::validate_namespaced(n)?;
    }
    names::validate_keys(&p.limits)?;
    if p.harnesses.is_empty() || p.worker_kinds.is_empty() {
        return Err(err::invalid(
            "a provider needs at least one worker kind and harness",
        ));
    }
    if tx
        .peek::<crate::protocol::Principal>(records::PRINCIPAL, &records::key(&tx.ns, p.principal))?
        .is_none()
    {
        return Err(err::not_found(format!(
            "provider principal {} not found",
            p.principal
        )));
    }
    let id = p.id.clone();
    // The provider principal drives executions: only it or a root may replace a registration.
    if let Some(old) =
        tx.peek::<ProviderDescriptor>(records::PROVIDER, &records::key(&tx.ns, &id))?
    {
        if old.principal != ctx.principal && !ctx.roots.contains(&ctx.principal) {
            return Err(err::forbidden(format!(
                "provider {id} is registered to another principal"
            ))
            .with_missing_action("provider.register"));
        }
    }
    tx.put(records::PROVIDER, &records::key(&tx.ns, &id), &p)?;
    tx.emit(
        "provider.registered",
        json!({"provider": id, "version": p.version}),
        vec![id.clone()],
    );
    Ok(CommandResult {
        id: Some(id),
        ..Default::default()
    })
}
