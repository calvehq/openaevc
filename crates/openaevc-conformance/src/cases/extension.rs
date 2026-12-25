//! EXTENSION_HOST profile, exercised through the runtime with the `conformance-fixture-<mode>`
//! executables (installed in the extension directory the target is configured with).

use std::collections::BTreeMap;

use openaevc::protocol::*;
use openaevc_sdk::{OpenAevcClient, TypedClient};
use serde_json::json;

use crate::ctx::{ensure, exe_name, expect_code, fresh, Check, Ctx, Ns};
use crate::CaseResult;

fn fixture(mode: &str) -> String {
    exe_name(&format!("conformance-fixture-{mode}"))
}

/// Registers a fixture (resource.read approved); returns the manifest digest.
async fn register(cx: &Ctx, ns: &Ns, name: &str) -> Result<Digest, String> {
    let bytes = std::fs::read(cx.extensions()?.join(name))
        .map_err(|e| format!("SKIP: fixture {name} not installed: {e}"))?;
    ns.root
        .register_extension(
            name,
            openaevc::crypto::sha256(&bytes),
            vec![HostCapability::ResourceRead],
            true,
        )
        .await
        .c()
}

async fn sealed(ns: &Ns) -> Result<PackId, String> {
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ns.root.seal(pack, 1).await.c()?;
    Ok(pack)
}

async fn verify(ns: &Ns, pack: PackId, mode: &str) -> Result<CommandReceipt, ProtocolError> {
    ns.root
        .run_verification(pack, 1, &format!("fixture.{mode}.check"), json!({}))
        .await
}

/// A private copy of the well-behaved fixture under a unique name, removed on drop.
struct Copy(std::path::PathBuf, String);

impl Copy {
    fn new(cx: &Ctx) -> Result<Self, String> {
        let dir = cx.extensions()?;
        let mode = format!("copy{}", fresh::<RequestId>().to_string().replace('_', ""));
        let name = fixture(&mode);
        std::fs::copy(dir.join(fixture("well-behaved")), dir.join(&name))
            .map_err(|e| format!("SKIP: cannot write to the extension directory: {e}"))?;
        Ok(Copy(dir.join(&name), mode))
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub async fn confinement(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let name = fixture("well-behaved");
    let bytes = std::fs::read(cx.extensions()?.join(&name)).map_err(|e| format!("SKIP: {e}"))?;
    let d = openaevc::crypto::sha256(&bytes);
    for bad in [
        format!("../{name}"),
        "/bin/sh".into(),
        String::new(),
        format!("./../{name}"),
    ] {
        expect_code(
            ns.root.register_extension(&bad, d, vec![], true).await,
            ErrorCode::InvalidArgument,
        )
        .map_err(|e| format!("{bad:?}: {e}"))?;
    }
    expect_code(
        ns.root
            .register_extension("no-such-extension", d, vec![], true)
            .await,
        ErrorCode::NotFound,
    )?;
    let m = cx.member(&ns).await?;
    let e = expect_code(
        m.client.register_extension(&name, d, vec![], true).await,
        ErrorCode::Forbidden,
    )?;
    ensure(
        e.missing_action.as_deref() == Some("extension.register"),
        "registration requires extension.register",
    )
}

pub async fn pinning(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let name = fixture("well-behaved");
    expect_code(
        ns.root
            .register_extension(&name, openaevc::crypto::sha256(b"other"), vec![], true)
            .await,
        ErrorCode::ExtensionIncompatible,
    )?;
    for mode in ["wrong-digest", "incompatible"] {
        let name = fixture(mode);
        let bytes =
            std::fs::read(cx.extensions()?.join(&name)).map_err(|e| format!("SKIP: {e}"))?;
        expect_code(
            ns.root
                .register_extension(&name, openaevc::crypto::sha256(&bytes), vec![], true)
                .await,
            ErrorCode::ExtensionIncompatible,
        )
        .map_err(|e| format!("{mode}: {e}"))?;
    }
    let list = ns.root.query(Query::ListExtensions {}).await.c()?;
    ensure(list == json!([]), "failed registrations record nothing")
}

pub async fn kinds(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let name = exe_name("openaevc-ext-reference-null");
    let bytes = std::fs::read(cx.extensions()?.join(&name)).map_err(|e| format!("SKIP: {e}"))?;
    let d = openaevc::crypto::sha256(&bytes);
    let first = ns
        .root
        .register_extension(
            &name,
            d,
            vec![HostCapability::ResourceRead, HostCapability::ProcessExecute],
            true,
        )
        .await
        .c()?;
    let obj = ns.root.get_object(first).await.c()?;
    ensure(
        obj.kind() == ObjectKind::ExtensionManifest,
        "the manifest is stored as an immutable object",
    )?;
    let body: ExtensionManifest = obj.body().c()?;
    ensure(
        body.artifact_digest == d,
        "stored manifest pins the artifact",
    )?;
    // Re-registration is an upgrade; the earlier manifest stays resolvable.
    ns.root
        .register_extension(&name, d, vec![], true)
        .await
        .c()?;
    ensure(
        ns.root.get_object(first).await.c()? == obj,
        "earlier manifests remain",
    )?;
    let list = ns.root.query(Query::ListExtensions {}).await.c()?;
    ensure(
        list.as_array()
            .is_some_and(|l| l.len() == 1 && l[0]["active"] == true),
        format!("one active registration per extension: {list}"),
    )?;
    let events = cx.events(&ns.root).await?;
    let reg: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "extension.registered")
        .collect();
    ensure(
        reg.len() == 2,
        "each registration appends extension.registered",
    )?;
    // Granted = requested ∩ approved: the extension requests nothing it was approved beyond.
    let granted = |i: usize| {
        reg[i].body["granted_host_capabilities"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    let requested: Vec<String> = body
        .host_capabilities
        .iter()
        .map(|c| {
            serde_json::to_value(c)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default()
        })
        .collect();
    ensure(
        granted(0)
            .iter()
            .all(|g| g.as_str().is_some_and(|g| requested.iter().any(|r| r == g))),
        "grants never exceed the manifest's requests",
    )?;
    ensure(
        granted(1).is_empty(),
        "grants never exceed the caller's approvals",
    )
}

pub async fn capabilities(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = sealed(&ns).await?;
    for mode in ["undeclared-resource", "undeclared-process"] {
        register(cx, &ns, &fixture(mode)).await?;
        expect_code(verify(&ns, pack, mode).await, ErrorCode::ExtensionFailed)
            .map_err(|e| format!("{mode}: {e}"))?;
    }
    ensure(
        !cx.events(&ns.root)
            .await?
            .iter()
            .any(|e| e.kind == "verification.completed"),
        "failed invocations record no results",
    )
}

pub async fn limits(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = sealed(&ns).await?;
    // Deadline and frame size depend on runtime configuration; the in-process target sets them
    // below the fixtures' 30 s sleep and 8 MiB output.
    // A remote target launched by the harness (lifecycle present) is configured below them too.
    let limited = !cx.target.is_remote() || cx.target.lifecycle().is_some();
    let modes: &[&str] = if limited {
        &["invalid-frame", "crash", "oversized", "slow", "no-read"]
    } else {
        &["invalid-frame", "crash"]
    };
    for mode in modes {
        register(cx, &ns, &fixture(mode)).await?;
        expect_code(verify(&ns, pack, mode).await, ErrorCode::ExtensionFailed)
            .map_err(|e| format!("{mode}: {e}"))?;
    }
    let p = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    ensure(
        ns.root.get_change_pack(p).await.c()?.state == PackState::Open,
        "the runtime remains available",
    )?;
    if limited {
        // A descendant holding the extension's output open must not keep the invocation (and
        // the runtime) waiting. Every platform: the descendant is the fixture executable itself.
        // Diagnostics only (the bound is unchanged): a well-behaved invocation timed just
        // before is the control, so a failure shows whether the host was slow for every
        // invocation or this one waited. The descendant sleeps 30 s, so an invocation that
        // waited for it takes at least that long.
        register(cx, &ns, &fixture("well-behaved")).await?;
        let t = std::time::Instant::now();
        verify(&ns, pack, "well-behaved").await.c()?;
        let control = t.elapsed();
        register(cx, &ns, &fixture("detached-child")).await?;
        let start = std::time::Instant::now();
        verify(&ns, pack, "detached-child").await.c()?;
        let took = start.elapsed();
        println!(
            "extension.limits: detached-child invocation {} ms; well-behaved control {} ms",
            took.as_millis(),
            control.as_millis()
        );
        ensure(
            took < std::time::Duration::from_secs(15),
            format!(
                "an invocation waited for a detached descendant: {} ms (bound 15000 ms; the \
                 descendant sleeps 30000 ms; a well-behaved invocation just before took {} ms)",
                took.as_millis(),
                control.as_millis()
            ),
        )?;
        Ok(())
    } else {
        Err(format!(
            "{}deadline and frame-size enforcement need a target configured below the fixtures' 30 s / 8 MiB (no lifecycle controller)",
            crate::NOT_EXERCISED
        ))
    }
}

pub async fn environment(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = sealed(&ns).await?;
    register(cx, &ns, &fixture("probe")).await?;
    let r = verify(&ns, pack, "probe").await.c()?;
    let v: VerificationResult = ns
        .root
        .get_object(r.result.digest.ok_or("digest")?)
        .await
        .c()?
        .body()
        .c()?;
    let env = match v.facts.get("org.openaevc.conformance.probe.env") {
        Some(FactValue::Set(s)) => s.clone(),
        other => return Err(format!("probe reported no environment: {other:?}")),
    };
    // AEVC-EXT-0007: a cleared environment, except PATH and, for a pinned artifact, the
    // host-verified digest (AEVC-EXT-0021).
    ensure(
        env.iter()
            .all(|k| k == "PATH" || k == "AEVC_ARTIFACT_DIGEST")
            && env.contains("AEVC_ARTIFACT_DIGEST"),
        format!("extension saw environment variables {env:?}"),
    )?;
    let cwd = match v.facts.get("org.openaevc.conformance.probe.cwd") {
        Some(FactValue::Text(s)) => s.clone(),
        _ => return Err("probe reported no cwd".into()),
    };
    let dir = cx.extensions()?;
    let same = std::fs::canonicalize(&cwd).ok() == std::fs::canonicalize(&dir).ok();
    ensure(
        same,
        format!("working directory {cwd} is not the extension directory"),
    )
}

pub async fn reverification(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = sealed(&ns).await?;
    let copy = Copy::new(cx)?;
    register(cx, &ns, &fixture(&copy.1)).await?;
    verify(&ns, pack, &copy.1).await.c()?;
    let original = std::fs::read(&copy.0).map_err(|e| e.to_string())?;
    let mut bytes = original.clone();
    bytes.push(0);
    std::fs::write(&copy.0, &bytes).map_err(|e| e.to_string())?;
    expect_code(
        verify(&ns, pack, &copy.1).await,
        ErrorCode::ExtensionIncompatible,
    )?;
    // AEVC-EXT-0021: replaced by rename (as a deployment would), still refused; the registered
    // bytes run again once restored. Each attempt uses a fresh subject: a refused external
    // invocation leaves the previous one INDETERMINATE (AEVC-EXT-0014).
    let swap = copy.0.with_extension("swap");
    std::fs::write(&swap, b"#!/bin/sh\nexit 0\n").map_err(|e| e.to_string())?;
    std::fs::rename(&swap, &copy.0).map_err(|e| e.to_string())?;
    expect_code(
        verify(&ns, sealed(&ns).await?, &copy.1).await,
        ErrorCode::ExtensionIncompatible,
    )?;
    std::fs::write(&swap, &original).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    std::fs::set_permissions(&swap, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    std::fs::rename(&swap, &copy.0).map_err(|e| e.to_string())?;
    verify(&ns, sealed(&ns).await?, &copy.1).await.c().map(drop)
}

async fn manifests(ns: &Ns) -> Result<usize, String> {
    let v = ns
        .root
        .query(Query::ListObjectDigests {
            kind: Some(ObjectKind::ExtensionManifest),
            after: None,
            limit: Some(1000),
        })
        .await
        .c()?;
    Ok(v["objects"].as_array().map_or(0, Vec::len))
}

async fn registered(ns: &Ns) -> Result<serde_json::Value, String> {
    ns.root.query(Query::ListExtensions {}).await.c()
}

/// AEVC-EXT-0003: another extension claiming an active kind is refused and records nothing.
pub async fn kind_conflicts(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    register(cx, &ns, &fixture("well-behaved")).await?;
    let (list, objects) = (registered(&ns).await?, manifests(&ns).await?);
    let events = cx.events(&ns.root).await?.len();
    // Different ID, different version, same kinds.
    let thief = fixture("kind-thief");
    let bytes = std::fs::read(cx.extensions()?.join(&thief))
        .map_err(|e| format!("SKIP: fixture {thief} not installed: {e}"))?;
    expect_code(
        ns.root
            .register_extension(&thief, openaevc::crypto::sha256(&bytes), vec![], true)
            .await,
        ErrorCode::Conflict,
    )
    .map_err(|e| format!("conflicting kind claim: {e}"))?;
    ensure(
        registered(&ns).await? == list,
        "a refused registration changes the registry",
    )?;
    ensure(
        manifests(&ns).await? == objects,
        "a refused registration stores a manifest",
    )?;
    let after = cx.events(&ns.root).await?;
    ensure(
        !after[events..]
            .iter()
            .any(|e| e.kind == "extension.registered"),
        "a refused registration appends extension.registered",
    )?;
    // The owner keeps working.
    let pack = sealed(&ns).await?;
    verify(&ns, pack, "well-behaved").await.c()?;
    // Once the owner is unregistered, the kind is free.
    ns.root
        .command(Command::UnregisterExtension {
            extension: "org.openaevc.conformance.well-behaved".into(),
        })
        .await
        .c()?;
    register(cx, &ns, &fixture("kind-thief")).await.map(drop)
}

/// AEVC-EXT-0010: same ID re-registration is an upgrade (any version) or an idempotent replace.
pub async fn upgrades(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let v1 = register(cx, &ns, &fixture("well-behaved")).await?;
    let v2 = register(cx, &ns, &fixture("upgrade")).await?;
    let list = registered(&ns).await?;
    ensure(
        list.as_array().is_some_and(|l| l.len() == 1)
            && list[0]["version"] == "0.2.0"
            && list[0]["manifest"] == json!(v2),
        format!("an upgrade replaces the active registration: {list}"),
    )?;
    ensure(
        ns.root.get_object(v1).await.is_ok(),
        "earlier manifests remain resolvable",
    )?;
    // Identical re-registration replaces again and is recorded.
    let before = cx.events(&ns.root).await?.len();
    let again = register(cx, &ns, &fixture("upgrade")).await?;
    let body = |d: Digest| {
        let c = ns.root.clone();
        async move { c.get_object(d).await.c()?.body::<ExtensionManifest>().c() }
    };
    ensure(
        body(again).await? == body(v2).await?,
        "re-registration stores the same manifest",
    )?;
    let after = cx.events(&ns.root).await?;
    ensure(
        after[before..]
            .iter()
            .filter(|e| e.kind == "extension.registered")
            .count()
            == 1,
        "every registration appends extension.registered",
    )?;
    let pack = sealed(&ns).await?;
    verify(&ns, pack, "well-behaved").await.c().map(drop)
}

/// AEVC-EXT-0009: requested capabilities the host implements no call for are reported, never
/// granted, even when approved.
pub async fn unsupported_capabilities(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let name = fixture("wants-unsupported");
    let bytes = std::fs::read(cx.extensions()?.join(&name))
        .map_err(|e| format!("SKIP: fixture {name} not installed: {e}"))?;
    let all = vec![
        HostCapability::ResourceRead,
        HostCapability::ResourceWrite,
        HostCapability::NetworkConnect,
        HostCapability::SecretRead,
    ];
    ns.root
        .register_extension(&name, openaevc::crypto::sha256(&bytes), all, true)
        .await
        .c()?;
    let events = cx.events(&ns.root).await?;
    let reg = events
        .iter()
        .rev()
        .find(|e| e.kind == "extension.registered")
        .ok_or("no extension.registered event")?;
    let names = |v: &serde_json::Value| -> std::collections::BTreeSet<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let granted = names(&reg.body["granted_host_capabilities"]);
    let unsupported = names(&reg.body["unsupported_host_capabilities"]);
    for c in ["network.connect", "secret.read", "resource.write"] {
        ensure(!granted.contains(c), format!("{c} was granted"))?;
    }
    ensure(
        granted.contains("resource.read"),
        "supported approvals are granted",
    )?;
    ensure(
        unsupported.contains("network.connect") && unsupported.contains("secret.read"),
        format!("unsupported capabilities not reported: {unsupported:?}"),
    )?;
    let list = registered(&ns).await?;
    ensure(
        names(&list[0]["unsupported_host_capabilities"]) == unsupported
            && names(&list[0]["granted_host_capabilities"]) == granted,
        "ListExtensions reports the same grants",
    )
}

/// AEVC-POL-0007/0008 (D5): runtime-reserved fact prefixes, segment-aware producer ownership
/// (longest registered namespace wins), duplicate and oversized outputs. Each refusal records
/// nothing; a correctly namespaced fact is admitted.
pub async fn reserved_facts(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = sealed(&ns).await?;
    register(cx, &ns, &fixture("fact-forger")).await?;
    register(cx, &ns, &fixture("fact-forger-nested")).await?;
    let own = "org.openaevc.conformance.fact-forger";
    // Each attempt gets its own sealed subject: a refused output of an unconfined (external)
    // verifier leaves an INDETERMINATE invocation that blocks implicit re-runs (AEVC-EXT-0014).
    let forge = |config: serde_json::Value| {
        let root = &ns.root;
        async move {
            let pack = root.create_change_pack(PackSpec::default()).await?;
            root.seal(pack, 1).await?;
            root.run_verification(pack, 1, "fixture.fact-forger.check", config)
                .await
        }
    };
    let set: Vec<String> = (0..10_001).map(|i| i.to_string()).collect();
    for bad in [
        json!({"facts": {"verification.fixture.well-behaved.check.status": "PASS"}}),
        json!({"emit": {"verification.fixture.well-behaved.check.status": "PASS"}}),
        json!({"facts": {"evaluation.org.example.size.verdict": "ALLOW"}}),
        json!({"facts": {"evidence.org.example.snapshot.count": 9}}),
        json!({"facts": {"candidate.effects.unsuccessful_execution": 0}}),
        json!({"emit": {"aevc.runtime.x": true}}),
        json!({"facts": {"org.openaevc.reference.kv.count": 1}}),
        json!({"facts": {format!("{own}.nested.status"): "PASS"}}),
        json!({"facts": {format!("{own}x.status"): "PASS"}}),
        json!({"facts": {format!("{own}..x"): 1}}),
        json!({"facts": {format!("{own}.Upper"): 1}}),
        json!({"facts": {format!("{own}.dup"): 1}, "emit": {format!("{own}.dup"): 2}}),
        json!({"facts": {format!("{own}.set"): set}}),
    ] {
        expect_code(forge(bad.clone()).await, ErrorCode::ExtensionFailed)
            .map_err(|e| format!("{bad}: {e}"))?;
    }
    let ok =
        forge(json!({"facts": {format!("{own}.status"): "ok"}, "emit": {format!("{own}.n"): 1}}))
            .await
            .c()?;
    let v: VerificationResult = ns
        .root
        .get_object(ok.result.digest.ok_or("digest")?)
        .await
        .c()?
        .body()
        .c()?;
    ensure(
        v.facts.len() == 2 && v.facts.contains_key(&format!("{own}.status")),
        format!("owned facts are admitted: {:?}", v.facts),
    )?;
    // The nested extension owns its own, more specific namespace.
    ns.root
        .run_verification(
            pack,
            1,
            "fixture.fact-forger-nested.check",
            json!({"facts": {format!("{own}.nested.status"): "PASS"}}),
        )
        .await
        .c()
        .map(drop)
}

/// AEVC-POL-0008: a fact produced by two bound results of the same extension is a collision. It
/// is never resolved last-write-wins: qualification fails closed with `EVIDENCE_INVALID`.
pub async fn fact_collision(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = sealed(&ns).await?;
    register(cx, &ns, &fixture("fact-forger")).await?;
    let fact = "org.openaevc.conformance.fact-forger.level";
    ns.root
        .run_verification(
            pack,
            1,
            "fixture.fact-forger.check",
            json!({"facts": {fact: 1}}),
        )
        .await
        .c()?;
    ns.root
        .run_evaluation(
            pack,
            1,
            "fixture.fact-forger.score",
            json!({"facts": {fact: 2}}),
        )
        .await
        .c()?;
    let e = expect_code(
        ns.root.refresh_qualification(pack, 1).await,
        ErrorCode::EvidenceInvalid,
    )?;
    ensure(
        e.message.contains("FACT_COLLISION") && e.message.contains(fact),
        format!("a colliding fact must fail qualification: {e}"),
    )
}

/// AEVC-POL-0007: facts under a runtime-reserved prefix are refused even from an extension whose
/// own (contract-0.1) namespace lies under that prefix, where segment-aware ownership alone would
/// accept them. The invocation fails `EXTENSION_FAILED` and records nothing.
pub async fn reserved_prefix_owner(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let pack = sealed(&ns).await?;
    register(cx, &ns, &fixture("reserved-fact-id")).await?;
    let e = expect_code(
        ns.root
            .run_verification(
                pack,
                1,
                "fixture.reserved-fact-id.check",
                json!({"facts": {"evidence.conformance-forger.count": 7}}),
            )
            .await,
        ErrorCode::ExtensionFailed,
    )?;
    ensure(
        e.message.contains("runtime-reserved"),
        format!("refused for the reserved prefix: {e}"),
    )
}

/// AEVC-EXT-0012: `aevc.` names are runtime-reserved: such an extension is refused and nothing is
/// recorded; effects cannot target `aevc.` resources.
pub async fn reserved_names(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let name = fixture("reserved-name");
    let bytes = std::fs::read(cx.extensions()?.join(&name)).map_err(|e| format!("SKIP: {e}"))?;
    expect_code(
        ns.root
            .register_extension(&name, openaevc::crypto::sha256(&bytes), vec![], true)
            .await,
        ErrorCode::InvalidArgument,
    )?;
    ensure(
        !cx.events(&ns.root)
            .await?
            .iter()
            .any(|e| e.kind == "extension.registered"),
        "nothing is recorded",
    )?;
    cx.setup_kv(&ns).await?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let (_, lease) = ns
        .root
        .start_execution(cx.execution_request(pack, 2, wu, &["kv.set"]))
        .await
        .c()?;
    let mut fx = crate::ctx::kv_set("a", "1");
    fx.target.kind = "aevc.baseline_head".into();
    fx.target.extension = "org.evil.x".into();
    expect_code(
        ns.root.submit_effect(&lease, fx).await,
        ErrorCode::InvalidArgument,
    )
    .map(drop)
}

// ---------------------------------------------------------------------------------------------
// Contract 0.2 (D4)

/// Registers a fixture with every host capability approved and explicit approval flags.
async fn register_with(
    cx: &Ctx,
    ns: &Ns,
    mode: &str,
    legacy_external_apply: bool,
    approve_unconfined: bool,
) -> Result<CommandReceipt, ProtocolError> {
    let name = fixture(mode);
    let bytes = std::fs::read(
        cx.extensions()
            .map_err(|e| ProtocolError::new(ErrorCode::NotFound, e))?
            .join(&name),
    )
    .map_err(|e| ProtocolError::new(ErrorCode::NotFound, format!("SKIP: fixture {name}: {e}")))?;
    ns.root
        .command(Command::RegisterExtension {
            entrypoint: name,
            artifact_digest: openaevc::crypto::sha256(&bytes),
            approved_host_capabilities: HostCapability::ALL.to_vec(),
            legacy_external_apply,
            approve_unconfined,
        })
        .await
}

fn fixture_effect(mode: &str, key: &str) -> EffectProposal {
    EffectProposal {
        kind: format!("fixture.{mode}.set"),
        target: ResourceRef {
            kind: format!("fixture.{mode}.item"),
            locator: key.into(),
            version: None,
            extension: format!("org.openaevc.conformance.{mode}"),
        },
        payload: json!({}),
        preconditions: vec![],
        outputs: vec![],
    }
}

/// Starts an execution allowed to apply `mode`'s effect kind.
async fn start(cx: &Ctx, ns: &Ns, mode: &str) -> Result<(PackId, ExecutionId, Lease), String> {
    let _ = ns
        .root
        .command(Command::RegisterProvider {
            provider: crate::ctx::provider(ns.root_id, false),
        })
        .await;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let mut req = cx.execution_request(pack, 2, wu, &[]);
    req.allowed_resources = vec![ResourceSelector {
        kind: format!("fixture.{mode}.item"),
        locator_prefix: None,
    }];
    req.allowed_effects = vec![format!("fixture.{mode}.set")];
    let (exe, lease) = ns.root.start_execution(req).await.c()?;
    ns.root.heartbeat(&lease).await.c()?;
    Ok((pack, exe, lease))
}

fn skip_missing(e: ProtocolError) -> String {
    if e.message.starts_with("SKIP: ") {
        e.message
    } else {
        format!("{}: {}", e.code, e.message)
    }
}

/// AEVC-EXT-0005 (v0.2): `apply_effect` gets no capability with external effects; a contract-0.1
/// extension needs explicit `legacy_external_apply` approval, which labels its effects, and
/// contract-0.2 registrations cannot request it.
pub async fn apply_capabilities(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    expect_code(
        register_with(cx, &ns, "transcript-proc", true, true).await,
        ErrorCode::InvalidArgument,
    )?;
    register_with(cx, &ns, "transcript-proc", false, true)
        .await
        .map_err(skip_missing)?;
    let (_, _, lease) = start(cx, &ns, "transcript-proc").await?;
    expect_code(
        ns.root
            .submit_effect(&lease, fixture_effect("transcript-proc", "a"))
            .await,
        ErrorCode::ExtensionFailed,
    )?;
    let legacy = cx.namespace().await?;
    register_with(cx, &legacy, "legacy-0-1", false, true)
        .await
        .map_err(skip_missing)?;
    let (_, _, lease) = start(cx, &legacy, "legacy-0-1").await?;
    expect_code(
        legacy
            .root
            .submit_effect(&lease, fixture_effect("legacy-0-1", "a"))
            .await,
        ErrorCode::ExtensionFailed,
    )?;
    let approved = cx.namespace().await?;
    register_with(cx, &approved, "legacy-0-1", true, true)
        .await
        .c()?;
    let (pack, _, lease) = start(cx, &approved, "legacy-0-1").await?;
    ensure(
        approved
            .root
            .submit_effect(&lease, fixture_effect("legacy-0-1", "a"))
            .await
            .c()?,
        "an approved contract-0.1 apply_effect may use process.execute",
    )?;
    let p = approved.root.get_change_pack(pack).await.c()?;
    ensure(
        p.candidate_effects
            .first()
            .is_some_and(|e| e.provenance.legacy_external_apply),
        "its effect is labelled legacy_external_apply",
    )
}

/// AEVC-EXT-0013: contract-0.2 `apply_effect` host calls are recorded in a transcript bound to
/// the effect; content is a separate blob; reading either needs resource read authority.
pub async fn transcripts(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    register_with(cx, &ns, "transcript", false, true)
        .await
        .map_err(skip_missing)?;
    let (pack, exe, lease) = start(cx, &ns, "transcript").await?;
    let effect = fixture_effect("transcript", "a");
    ns.root.submit_effect(&lease, effect.clone()).await.c()?;
    let p = ns.root.get_change_pack(pack).await.c()?;
    let td = p.candidate_effects[0]
        .provenance
        .host_call_transcript
        .ok_or("contract-0.2 apply_effect recorded no transcript")?;
    let t: HostCallTranscript = ns.root.get_object(td).await.c()?.body().c()?;
    ensure(
        t.execution == exe
            && t.effect_proposal_digest == openaevc::crypto::digest_of(&effect).c()?
            && t.entry_count == 3
            && t.entries
                .iter()
                .enumerate()
                .all(|(i, e)| e.seq as usize == i),
        "the transcript header binds the proposal and execution; entries are ordered",
    )?;
    let calls: Vec<&str> = t.entries.iter().map(|e| e.call.as_str()).collect();
    ensure(
        calls == ["resource.read", "clock.now", "entropy.random"],
        format!("recorded calls {calls:?}"),
    )?;
    let content: Digest = t.entries[0].response["content"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or("resource content is not a digest reference")?;
    let reader = cx.member(&ns).await?;
    cx.grant(&ns, reader.id, &["object.read", "namespace.read"])
        .await?;
    for d in [td, content] {
        expect_code(reader.client.get_object(d).await, ErrorCode::Forbidden)
            .map_err(|e| format!("{d}: {e}"))?;
    }
    let view = reader
        .client
        .query(Query::GetTranscript { digest: td })
        .await
        .c()?;
    ensure(
        view["entries"][0]["redacted"] == json!(true)
            && view["entries"][1].get("response").is_some(),
        "the filtered view redacts only the resource entry",
    )
}

/// AEVC-EXT-0014: an external-class verifier whose command fails after the spawn leaves an
/// INDETERMINATE invocation, no result, and requires an explicit `rerun_of`.
pub async fn indeterminate_invocations(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    register_with(cx, &ns, "marker", false, true)
        .await
        .map_err(skip_missing)?;
    let pack = sealed(&ns).await?;
    let marker = std::env::temp_dir().join(format!("aevc-marker-{}", fresh::<RequestId>()));
    let config = json!({"marker": marker.to_string_lossy(), "crash": true});
    expect_code(
        ns.root
            .run_verification(pack, 1, "fixture.marker.check", config.clone())
            .await,
        ErrorCode::ExtensionFailed,
    )?;
    let events = cx.events(&ns.root).await?;
    let started = events
        .iter()
        .any(|e| e.kind == "extension.invocation_started");
    let id = events
        .iter()
        .find(|e| e.kind == "extension.invocation_indeterminate")
        .and_then(|e| e.body["invocation"].as_str().map(str::to_owned));
    if !started {
        // A host whose runner confines this verifier and grants it no external capability
        // classes it `none`; the marker verifier always gets process.execute, so this is a
        // conformance failure.
        return Err("an external-class invocation was not recorded before spawning".into());
    }
    let id = id.ok_or("the failed external invocation was not marked INDETERMINATE")?;
    ensure(
        !events.iter().any(|e| e.kind == "verification.completed"),
        "no verification result was recorded",
    )?;
    expect_code(
        ns.root
            .run_verification(
                pack,
                1,
                "fixture.marker.check",
                json!({"marker": marker.to_string_lossy()}),
            )
            .await,
        ErrorCode::Conflict,
    )?;
    ns.root
        .command(Command::RunVerification {
            pack,
            generation: 1,
            verifier: "fixture.marker.check".into(),
            config: Some(json!({"marker": marker.to_string_lossy()})),
            evidence: vec![],
            rerun_of: Some(id),
        })
        .await
        .c()?;
    let _ = std::fs::remove_file(&marker);
    Ok(())
}

/// MA-05 (AEVC-EXT-0006, AEVC-EXT-0014): a verifier that exits with its PASS answer only partly
/// written (cut length prefix, half a body with a crash or a clean exit, all but one byte, plain
/// text, a whole frame on stderr) fails `EXTENSION_FAILED`. No verification is recorded, a pack
/// gated on that verifier neither qualifies nor promotes, and the invocation is audited as
/// started then `INDETERMINATE`.
pub async fn partial_output(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    register_with(cx, &ns, "partial", false, true)
        .await
        .map_err(skip_missing)?;
    let doc: PolicyDocument = serde_json::from_value(json!({"name": "org.openaevc.conformance.partial", "rules": [{"id": "pass", "expr": {"verifier": {"kind": "fixture.partial.check", "status": "PASS"}}}]}))
        .map_err(|e| e.to_string())?;
    let policy = ns
        .root
        .command(Command::RegisterPolicy {
            document: doc,
            mandatory: false,
        })
        .await
        .c()?
        .result
        .digest
        .ok_or("policy digest")?;
    for variant in [
        "header",
        "body",
        "body-clean",
        "all-but-one",
        "text",
        "stderr",
        // A whole PASS frame, then an exchange that does not complete (AEVC-EXT-0020).
        "complete-then-crash",
        "complete-then-abort",
        "complete-then-garbage",
        "complete-then-extra",
        "complete-then-hang",
    ] {
        let spec = PackSpec {
            required_policies: vec![policy],
            ..Default::default()
        };
        let pack = ns.root.create_change_pack(spec).await.c()?;
        ns.root.seal(pack, 1).await.c()?;
        let before = cx.events(&ns.root).await?.len();
        expect_code(
            ns.root
                .run_verification(
                    pack,
                    1,
                    "fixture.partial.check",
                    json!({ "variant": variant }),
                )
                .await,
            ErrorCode::ExtensionFailed,
        )
        .map_err(|e| format!("{variant}: {e}"))?;
        let events = cx.events(&ns.root).await?;
        let kinds: Vec<&str> = events[before..].iter().map(|e| e.kind.as_str()).collect();
        ensure(
            kinds
                == [
                    "extension.invocation_started",
                    "extension.invocation_indeterminate",
                ],
            format!("{variant}: expected only the invocation audit, got {kinds:?}"),
        )?;
        let q = ns.root.refresh_qualification(pack, 1).await.c()?;
        ensure(
            q.result.state.as_deref() != Some("QUALIFIED"),
            format!("{variant}: partial output qualified the pack"),
        )?;
        expect_code(ns.root.promote(pack, 1).await, ErrorCode::NotQualified)
            .map_err(|e| format!("{variant}: {e}"))?;
    }
    // Positive boundary: a whole PASS frame and a successful exit complete the exchange.
    let spec = PackSpec {
        required_policies: vec![policy],
        ..Default::default()
    };
    let pack = ns.root.create_change_pack(spec).await.c()?;
    ns.root.seal(pack, 1).await.c()?;
    let r = ns
        .root
        .run_verification(
            pack,
            1,
            "fixture.partial.check",
            json!({ "variant": "complete-then-exit" }),
        )
        .await
        .c()?;
    ensure(
        r.result.state.as_deref() == Some("PASS"),
        format!(
            "complete-then-exit: expected PASS, got {:?}",
            r.result.state
        ),
    )?;
    let q = ns.root.refresh_qualification(pack, 1).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        format!(
            "complete-then-exit: expected QUALIFIED, got {:?}",
            q.result.state
        ),
    )?;
    Ok(())
}

/// AEVC-EXT-0015: the host's runner decides; an unconfined host runs only registrations that
/// approved unconfined execution, a confining host records the runner and side-effect class.
pub async fn runner_policy(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    register_with(cx, &ns, "well-behaved", false, false)
        .await
        .map_err(skip_missing)?;
    let pack = sealed(&ns).await?;
    match verify(&ns, pack, "well-behaved").await {
        Err(e) if e.code == ErrorCode::SandboxUnavailable => Ok(()),
        Err(e) => Err(format!("unexpected {}: {}", e.code, e.message)),
        Ok(r) => {
            let v: VerificationResult = ns
                .root
                .get_object(r.result.digest.ok_or("digest")?)
                .await
                .c()?
                .body()
                .c()?;
            let inv = v.provenance.invocation.ok_or("no invocation provenance")?;
            ensure(
                inv.runner != "unconfined-native" && inv.side_effect_class == SideEffectClass::None,
                format!("ran unconfined without approval ({inv:?})"),
            )
        }
    }
}

/// AEVC-POL-0009: contract-0.2 fact namespaces never overlap another registration's.
pub async fn fact_namespaces(cx: &Ctx) -> CaseResult {
    for order in [["fact-forger", "fact-ns"], ["fact-ns", "fact-forger"]] {
        let ns = cx.namespace().await?;
        register_with(cx, &ns, order[0], false, true)
            .await
            .map_err(skip_missing)?;
        expect_code(
            register_with(cx, &ns, order[1], false, true).await,
            ErrorCode::Conflict,
        )
        .map_err(|e| format!("{order:?}: {e}"))?;
    }
    Ok(())
}

/// AEVC-LIFE-0010 (INV-058): `candidate.remediation.<kind>.status` exists only for a declared
/// remediation-capable verifier echoing the runtime-computed subject of the sealed candidate.
pub async fn remediation(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    cx.setup_kv(&ns).await?;
    register_with(cx, &ns, "remediator", false, true)
        .await
        .map_err(skip_missing)?;
    let pack = ns.root.create_change_pack(PackSpec::default()).await.c()?;
    let wu = ns.root.add_work_unit(pack, 1, "org.x.t").await.c()?;
    let (exe, lease) = ns
        .root
        .start_execution(cx.execution_request(pack, 2, wu, &["kv.set"]))
        .await
        .c()?;
    ns.root.heartbeat(&lease).await.c()?;
    ns.root
        .submit_effect(&lease, crate::ctx::kv_set("a", "1"))
        .await
        .c()?;
    ns.root
        .command(Command::FailExecution {
            execution: exe,
            lease: lease.id,
            reason: "crashed".into(),
        })
        .await
        .c()?;
    ns.root.seal(pack, 2).await.c()?;
    let fact = "candidate.remediation.fixture.remediator.check.status";
    let pass = Some(FactValue::Text("PASS".into()));
    let root = &ns.root;
    let fact_after = |generation: u64, config: Option<serde_json::Value>| async move {
        if let Some(config) = config {
            root.run_verification(pack, generation, "fixture.remediator.check", config)
                .await
                .c()?;
        }
        let q = root.refresh_qualification(pack, generation).await.c()?;
        let d: PolicyDecision = root
            .get_object(q.result.digest.ok_or("decision")?)
            .await
            .c()?
            .body()
            .c()?;
        Ok::<_, String>(d.facts.get(fact).cloned())
    };
    for (echo, want) in [
        ("wrong", None),
        ("none", None),
        // A subject leaving out an unsuccessful effect.
        ("omit", None),
        ("right", pass.clone()),
    ] {
        let got = fact_after(2, Some(json!({"echo": echo}))).await?;
        ensure(got == want, format!("echo {echo}: {fact} = {got:?}"))?;
    }
    // The subject of the previous candidate does not count for the resealed one.
    let previous = ns
        .root
        .get_change_pack(pack)
        .await
        .c()?
        .sealed
        .ok_or("sealed")?
        .candidate;
    ns.root
        .command(Command::ReopenChangePack {
            pack,
            expected_generation: 2,
            baseline_context: None,
        })
        .await
        .c()?;
    ns.root.seal(pack, 3).await.c()?;
    let got = fact_after(3, Some(json!({"echo": "stale", "candidate": previous}))).await?;
    ensure(
        got.is_none(),
        format!("previous candidate: {fact} = {got:?}"),
    )?;
    ensure(
        fact_after(3, Some(json!({"echo": "right"}))).await? == pass,
        "the resealed candidate's own subject counts",
    )?;
    // A result pinned to a registration that is no longer current is refused until re-run.
    register_with(cx, &ns, "remediator-upgrade", false, true)
        .await
        .map_err(skip_missing)?;
    let e = expect_code(
        root.refresh_qualification(pack, 3).await,
        ErrorCode::EvidenceInvalid,
    )?;
    ensure(
        e.message.contains("RESULT_MANIFEST_CHANGED"),
        format!("unpinned verifier: {e}"),
    )?;
    ensure(
        fact_after(3, Some(json!({"echo": "right"}))).await? == pass,
        "the active registration's result counts",
    )?;
    Ok(())
}

/// AEVC-CMP-0006 (MA-40): an `UNKNOWN` domain conflict verdict blocks the exclusive Baseline
/// composition; with `COMPATIBLE` verdicts the same members compose (positive control).
pub async fn unknown_conflict_blocks(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    register_with(cx, &ns, "conflict-unknown", false, true)
        .await
        .map_err(skip_missing)?;
    let mut promoted = BTreeMap::new();
    for (verdict, key) in [
        ("UNKNOWN", "a"),
        ("UNKNOWN", "b"),
        ("COMPATIBLE", "c"),
        ("COMPATIBLE", "d"),
    ] {
        let (pack, exe, lease) = start(cx, &ns, "conflict-unknown").await?;
        let mut e = fixture_effect("conflict-unknown", key);
        if verdict == "COMPATIBLE" {
            e.payload = json!({"verdict": "COMPATIBLE"});
        }
        ns.root.submit_effect(&lease, e).await.c()?;
        ns.root
            .command(Command::CompleteExecution {
                execution: exe,
                lease: lease.id,
            })
            .await
            .c()?;
        ns.root.seal(pack, 2).await.c()?;
        ns.root.refresh_qualification(pack, 2).await.c()?;
        promoted.insert(key, ns.root.promote(pack, 2).await.c()?);
    }
    let e = expect_code(
        ns.root
            .create_baseline(vec![promoted["a"], promoted["b"]], vec![])
            .await,
        ErrorCode::CompositionInvalid,
    )?;
    ensure(
        e.message.contains("UNKNOWN"),
        format!("names the verdict: {e}"),
    )?;
    ns.root
        .create_baseline(vec![promoted["c"], promoted["d"]], vec![])
        .await
        .c()?;
    Ok(())
}

/// AEVC-VRF-0006: a result stops counting once its extension is re-registered with a different
/// manifest; re-running the verifier under the current registration restores it.
pub async fn reregistered_manifest(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    register(cx, &ns, &fixture("well-behaved")).await?;
    let gate: PolicyDocument = serde_json::from_value(json!({"name": "org.x.wb", "rules": [{"id": "pass", "expr": {"verifier": {"kind": "fixture.well-behaved.check", "status": "PASS"}}}]})).map_err(|e| e.to_string())?;
    ns.root
        .command(Command::RegisterPolicy {
            document: gate,
            mandatory: true,
        })
        .await
        .c()?;
    let pack = sealed(&ns).await?;
    verify(&ns, pack, "well-behaved").await.c()?;
    let q = ns.root.refresh_qualification(pack, 1).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        "qualifies under v1",
    )?;
    register(cx, &ns, &fixture("upgrade")).await?;
    expect_code(
        ns.root.refresh_qualification(pack, 1).await,
        ErrorCode::EvidenceInvalid,
    )?;
    // The pack is still QUALIFIED; promotion re-assembles the facts and refuses too.
    expect_code(
        ns.root
            .command(Command::PromoteChangePack {
                pack,
                generation: 1,
            })
            .await,
        ErrorCode::EvidenceInvalid,
    )?;
    verify(&ns, pack, "well-behaved").await.c()?;
    let q = ns.root.refresh_qualification(pack, 1).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        "re-verified under the current registration",
    )
}

/// `promotion.stale_evidence_reverified` (AEVC-POL-0010 workaround): a verifier checks an
/// attestation's expiry at run time; once it reports FAIL, the pack no longer qualifies or
/// promotes on the earlier PASS.
pub async fn stale_evidence_reverified(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let name = fixture("attestation");
    let bytes = std::fs::read(cx.extensions()?.join(&name))
        .map_err(|e| format!("SKIP: fixture {name} not installed: {e}"))?;
    ns.root
        .register_extension(
            &name,
            openaevc::crypto::sha256(&bytes),
            vec![HostCapability::ResourceRead, HostCapability::ClockRead],
            true,
        )
        .await
        .c()?;
    let gate: PolicyDocument = serde_json::from_value(json!({"name": "org.x.att", "rules": [{"id": "valid", "expr": {"verifier": {"kind": "fixture.attestation.check", "status": "PASS"}}}]})).map_err(|e| e.to_string())?;
    ns.root
        .command(Command::RegisterPolicy {
            document: gate,
            mandatory: true,
        })
        .await
        .c()?;
    let pack = sealed(&ns).await?;
    let check = |expires_at: &str| {
        let root = ns.root.clone();
        let cfg = json!({"expires_at": expires_at});
        async move {
            root.run_verification(pack, 1, "fixture.attestation.check", cfg)
                .await
        }
    };
    let v = check("9999-01-01T00:00:00Z").await.c()?;
    ensure(
        v.result.state.as_deref() == Some("PASS"),
        format!("valid attestation: {v:?}"),
    )?;
    let q = ns.root.refresh_qualification(pack, 1).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("QUALIFIED"),
        "qualified on PASS",
    )?;
    // The attestation has expired: the verifier, run again, reports FAIL and the pack falls back.
    let v = check("2000-01-01T00:00:00Z").await.c()?;
    ensure(
        v.result.state.as_deref() == Some("FAIL"),
        format!("expired: {v:?}"),
    )?;
    expect_code(
        ns.root
            .command(Command::PromoteChangePack {
                pack,
                generation: 1,
            })
            .await,
        ErrorCode::NotQualified,
    )?;
    let q = ns.root.refresh_qualification(pack, 1).await.c()?;
    ensure(
        q.result.state.as_deref() == Some("SEALED"),
        "the latest FAIL denies",
    )
}

/// AEVC-EXT-0016: a WASM artifact runs under the T1 runner — no unconfined approval needed,
/// recorded as `wasm-wasmi` with class `none` — and an ungranted host call fails closed.
pub async fn wasm_runner(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let name = "conformance-fixture-wasm.wasm";
    let bytes = std::fs::read(cx.extensions()?.join(name))
        .map_err(|e| format!("SKIP: fixture {name} not installed: {e}"))?;
    ns.root
        .command(Command::RegisterExtension {
            entrypoint: name.into(),
            artifact_digest: openaevc::crypto::sha256(&bytes),
            approved_host_capabilities: vec![HostCapability::ResourceRead],
            legacy_external_apply: false,
            approve_unconfined: false,
        })
        .await
        .c()?;
    let pack = sealed(&ns).await?;
    let r = ns
        .root
        .run_verification(pack, 1, "fixture.wasm.check", json!({"behave": "pass"}))
        .await
        .c()?;
    let v: VerificationResult = ns
        .root
        .get_object(r.result.digest.ok_or("digest")?)
        .await
        .c()?
        .body()
        .c()?;
    let inv = v.provenance.invocation.ok_or("invocation provenance")?;
    ensure(
        inv.runner == "wasm-wasmi" && inv.side_effect_class == SideEffectClass::None,
        format!(
            "T1 provenance: {} / {:?}",
            inv.runner, inv.side_effect_class
        ),
    )?;
    expect_code(
        ns.root
            .run_verification(pack, 1, "fixture.wasm.check", json!({"behave": "process"}))
            .await,
        ErrorCode::ExtensionFailed,
    )
    .map(drop)
}

/// AEVC-EXT-0017: a mandatory operation the host does not offer refuses the registration and
/// records nothing; an optional one is registered, listed as unsupported and never invoked.
pub async fn operation_descriptors(cx: &Ctx) -> CaseResult {
    let ns = cx.namespace().await?;
    let before = cx.events(&ns.root).await?.len();
    let e = register(cx, &ns, &fixture("op-mandatory")).await;
    if let Err(m) = &e {
        if m.starts_with("SKIP: ") {
            return Err(m.clone());
        }
    }
    ensure(
        e.as_ref()
            .err()
            .is_some_and(|m| m.contains("EXTENSION_INCOMPATIBLE")),
        format!("a mandatory unavailable operation refuses: {e:?}"),
    )?;
    ensure(
        cx.events(&ns.root).await?.len() == before,
        "a refused registration records nothing",
    )?;
    register(cx, &ns, &fixture("op-optional")).await?;
    let ev = cx
        .events(&ns.root)
        .await?
        .into_iter()
        .rfind(|e| e.kind == "extension.registered")
        .ok_or("registration event")?;
    ensure(
        ev.body["unsupported_operations"]
            == json!(["org.openaevc.conformance/resource.compare@1.0"]),
        format!("unsupported operations listed: {}", ev.body),
    )?;
    let pack = sealed(&ns).await?;
    verify(&ns, pack, "op-optional").await.c().map(drop)
}

/// AEVC-EXT-0018: the host's `bounded_stream` receiver, exercised through the reference host
/// library against the `stream` fixture. It delivers a valid stream intact, with a digest
/// independent of chunking, and refuses out-of-order chunks and over-quota streams (one that
/// ignores acks included).
pub async fn streaming(cx: &Ctx) -> CaseResult {
    use openaevc::extension::host::{self, Entrypoint, HostError, HostLimits, StreamSink};
    use openaevc::extension::wire::StreamLimits;
    let program = cx.extensions()?.join(fixture("stream"));
    if !program.exists() {
        return Err(format!("SKIP: fixture {} not installed", program.display()));
    }
    tokio::task::spawn_blocking(move || -> CaseResult {
        let ep = Entrypoint {
            program,
            args: vec![],
            pinned: None,
        };
        let limits = HostLimits::default();
        let (manifest, _) = host::handshake(&ep, &limits).map_err(|e| format!("{e:?}"))?;
        let run = |behave: &str, bytes: u64, max_chunk: u32, max_total: u64| {
            let mut sink = Vec::new();
            let r = host::invoke_operation(
                &ep,
                &limits,
                &manifest,
                ("org.openaevc.conformance", "stream.dump", "1"),
                json!({"behave": behave, "bytes": bytes}),
                vec![],
                &mut NoHostCalls,
                Some(StreamSink {
                    limits: StreamLimits {
                        max_chunk,
                        max_total,
                    },
                    sink: &mut sink,
                }),
            );
            (r, sink)
        };
        let (a, sa) = run("ok", 200_000, 65_536, 1 << 20);
        let (b, sb) = run("ok", 200_000, 999, 1 << 20);
        let (a, b) = (
            a.map_err(|e| format!("{e:?}"))?.stream.ok_or("summary")?,
            b.map_err(|e| format!("{e:?}"))?.stream.ok_or("summary")?,
        );
        ensure(
            sa == sb && a.digest == b.digest && a.digest == openaevc::crypto::sha256(&sa),
            "stream content and digest must not depend on chunk boundaries",
        )?;
        let (r, _) = run("gap", 0, 1024, 1 << 20);
        ensure(
            matches!(&r, Err(HostError::Protocol(m)) if m.contains("out of order")),
            format!("a chunk gap must fail: {r:?}"),
        )?;
        let (r, sink) = run("flood", 0, 4096, 64 * 1024);
        ensure(
            matches!(&r, Err(HostError::Protocol(m)) if m.contains("quota"))
                && sink.len() <= 64 * 1024,
            format!("a stream ignoring acks must stop at the quota: {r:?}"),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

struct NoHostCalls;

impl openaevc::extension::host::HostCallHandler for NoHostCalls {
    fn handle(
        &mut self,
        _: &openaevc::extension::wire::HostCall,
    ) -> Result<serde_json::Value, openaevc::extension::host::CallError> {
        Err(openaevc::extension::host::CallError::Failed(
            openaevc::extension::wire::WireError::new("unavailable", "no host calls"),
        ))
    }
}

/// AEVC-EVT-0006 (D7, plan §6.4.1 `concurrency.query_during_extension_call`): while a
/// verifier holds its extension call open, a query in the same Namespace, and a query and a
/// command in another Namespace, all complete before the call is released. Latencies are
/// reported against a baseline command taken before the call, so storage latency (fsync) is
/// distinguishable from waiting for the extension.
pub async fn query_during_extension_call(cx: &Ctx) -> CaseResult {
    use std::time::{Duration, Instant};
    let a = cx.namespace().await?;
    let b = cx.namespace().await?;
    register(cx, &a, &fixture("slow")).await?;
    let pack = sealed(&a).await?;
    let t = Instant::now();
    b.root.create_change_pack(PackSpec::default()).await.c()?;
    let baseline = t.elapsed();
    // Below the in-process target's 10 s deadline; the call passes after this hold.
    let hold = Duration::from_millis(8_000);
    let root = a.root.clone();
    let started = Instant::now();
    let call = tokio::spawn(async move {
        let r = root
            .run_verification(
                pack,
                1,
                "fixture.slow.check",
                json!({"sleep_ms": hold.as_millis() as u64}),
            )
            .await;
        (r, Instant::now())
    });
    // Wait until the process is about to start (an unconfined verifier records
    // `extension.invocation_started` first, AEVC-EXT-0014), so the command's own commits before
    // the spawn overlap nothing below.
    // The fixture is released no earlier than `hold` after that record was seen.
    let until = Instant::now() + Duration::from_secs(5);
    let mut fixture_release = None;
    while Instant::now() < until {
        let events = a
            .root
            .query(Query::ListEvents {
                after: 0,
                limit: None,
                kinds: vec!["extension.invocation_started".into()],
            })
            .await
            .c()?;
        if events.as_array().is_some_and(|e| !e.is_empty()) {
            fixture_release = Some(Instant::now() + hold);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut done = vec![];
    let t = Instant::now();
    b.root
        .query(Query::ListEvents {
            after: 0,
            limit: Some(1),
            kinds: vec![],
        })
        .await
        .c()?;
    done.push(("a query in another Namespace", t.elapsed(), Instant::now()));
    let t = Instant::now();
    a.root.get_change_pack(pack).await.c()?;
    done.push(("a query in the same Namespace", t.elapsed(), Instant::now()));
    let t = Instant::now();
    b.root.create_change_pack(PackSpec::default()).await.c()?;
    done.push((
        "a command in another Namespace",
        t.elapsed(),
        Instant::now(),
    ));
    let (r, returned) = call.await.map_err(|e| format!("verification task: {e}"))?;
    r.c()?;
    // Without a start record (a confined target), the command's return bounds the release.
    let released = fixture_release.unwrap_or(returned);
    for (what, took, at) in done {
        ensure(
            at < released,
            format!(
                "{what} completed only after the extension call was released (took {took:?}; \
                 baseline command {baseline:?}; call returned after {:?})",
                returned - started
            ),
        )?;
    }
    Ok(())
}
