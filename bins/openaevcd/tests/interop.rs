//! Scenario J: the same flow from the Rust, TypeScript, Python and Go SDKs against one packaged
//! `openaevcd`. A missing language toolchain fails the test unless
//! `OPENAEVC_ALLOW_MISSING_TOOLCHAINS=1`.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openaevc::crypto::SigningKey;
use openaevc::protocol::*;
use openaevc::transport::client::Endpoint;
use openaevc_sdk::{OpenAevcClient, RemoteClient, Session, TypedClient};
use openaevc_testkit::Extensions;
use serde_json::json;

const BIN: &str = env!("CARGO_BIN_EXE_openaevcd");

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn start_daemon(dir: &Path, ext_dir: &Path) -> (Daemon, String, PathBuf) {
    let config = dir.join("openaevcd.toml");
    let admin = dir.join("admin.json");
    let out = Command::new(BIN)
        .args(["init", "--data-root"])
        .arg(dir.join("data"))
        .arg("--config-out")
        .arg(&config)
        .arg("--admin-key-out")
        .arg(&admin)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&config)
        .unwrap()
        .replace("[listen]", "[listen]\ntcp = \"127.0.0.1:0\"")
        .replace(
            "[extensions]\ndirectories = []",
            &format!(
                "[extensions]\ndirectories = [{:?}]",
                ext_dir.display().to_string()
            ),
        );
    std::fs::write(&config, text).unwrap();
    let mut child = Command::new(BIN)
        .args(["run", "--config"])
        .arg(&config)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        match lines.next() {
            Some(Ok(line)) => {
                if let Some(addr) = line.split("listening tcp ").nth(1) {
                    std::thread::spawn(move || for _ in lines {});
                    return (Daemon(child), addr.trim().to_owned(), admin);
                }
            }
            _ => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("daemon did not start");
}

fn allow_missing() -> bool {
    std::env::var("OPENAEVC_ALLOW_MISSING_TOOLCHAINS").as_deref() == Ok("1")
}

fn find(tool: &str, extra: &[PathBuf]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(extra.iter().cloned())
        .flat_map(|d| {
            [
                d.join(tool),
                d.join(format!("{tool}{}", std::env::consts::EXE_SUFFIX)),
            ]
        })
        .find(|p| p.is_file())
}

fn run_sdk(name: &str, mut cmd: Command, env: &[(&str, String)]) {
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap_or_else(|e| panic!("{name}: {e}"));
    assert!(
        out.status.success(),
        "{name} e2e failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

async fn rust_flow(addr: &str, admin: &Path, kv: &str, kv_digest: Digest) {
    let a: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(admin).unwrap()).unwrap();
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&a["seed"].as_str().unwrap()[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let admin_id: PrincipalId = a["id"].as_str().unwrap().parse().unwrap();
    let ep = Endpoint::Tcp(addr.to_owned());
    let ac = RemoteClient::connect(
        ep.clone(),
        Session::new(Arc::new(SigningKey::from_seed(seed)), admin_id, None),
    )
    .await
    .unwrap();
    let root = Arc::new(SigningKey::generate());
    use openaevc::crypto::Signer;
    let (ns, roots) = ac
        .create_namespace(vec![NewPrincipal {
            kind: PrincipalKind::Key,
            public_key: Some(root.public_key()),
            linked_to: None,
            attributes: Default::default(),
        }])
        .await
        .unwrap();
    let c = RemoteClient::new(ep, Session::new(root, roots[0], Some(ns)));
    c.register_extension(kv, kv_digest, vec![HostCapability::ResourceRead], true)
        .await
        .unwrap();
    c.command(openaevc::protocol::Command::RegisterProvider {
        provider: openaevc_testkit::provider_descriptor(roots[0], false),
    })
    .await
    .unwrap();
    let pack = c.create_change_pack(PackSpec::default()).await.unwrap();
    let wu = c.add_work_unit(pack, 1, "org.example.task").await.unwrap();
    let mut req = openaevc_testkit::Harness::new().execution_request(pack, 2, wu);
    req.allowed_effects = vec!["kv.set".into()];
    let (_, lease) = c.start_execution(req).await.unwrap();
    c.heartbeat(&lease).await.unwrap();
    assert!(c
        .submit_effect(&lease, openaevc_testkit::kv_set("lang", "rust"))
        .await
        .unwrap());
    c.complete_execution(&lease).await.unwrap();
    let candidate = c.seal(pack, 2).await.unwrap();
    assert_eq!(
        c.run_verification(
            pack,
            2,
            "kv.expect",
            json!({"key": "lang", "value": "rust"})
        )
        .await
        .unwrap()
        .result
        .state
        .as_deref(),
        Some("PASS")
    );
    assert_eq!(
        c.refresh_qualification(pack, 2)
            .await
            .unwrap()
            .result
            .state
            .as_deref(),
        Some("QUALIFIED")
    );
    let promoted = c.promote(pack, 2).await.unwrap();
    let (_, baseline) = c.create_baseline(vec![promoted], vec![]).await.unwrap();
    assert_eq!(
        c.query(Query::ValidateBaseline { digest: baseline })
            .await
            .unwrap()["valid"],
        true
    );
    assert_eq!(c.get_object(candidate).await.unwrap().digest(), candidate);
}

#[test]
fn scenario_j_all_sdks_against_one_daemon() {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (_daemon, addr, admin) = start_daemon(dir.path(), ext.dir.path());
    let kv = Extensions::entrypoint("openaevc-ext-reference-kv");
    let kv_digest = ext.digest("openaevc-ext-reference-kv");
    // Rust.
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(rust_flow(&addr, &admin, &kv, kv_digest));
    let env = [
        ("OPENAEVC_ENDPOINT", addr.clone()),
        ("OPENAEVC_ADMIN_KEY", admin.display().to_string()),
        ("OPENAEVC_KV_ENTRYPOINT", kv.clone()),
        ("OPENAEVC_KV_DIGEST", kv_digest.to_string()),
    ];
    let root = repo();
    let home_go = PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".local/go/bin");
    let mut missing = Vec::new();
    // TypeScript.
    match find("node", &[]) {
        Some(node) => {
            let mut c = Command::new(node);
            c.current_dir(root.join("sdk/typescript")).args([
                "--experimental-strip-types",
                "--no-warnings",
                "test/e2e.ts",
            ]);
            run_sdk("typescript", c, &env);
        }
        None => missing.push("node"),
    }
    // Python.
    match find("python3", &[]).or_else(|| find("python", &[])) {
        Some(py) => {
            let mut c = Command::new(py);
            c.current_dir(root.join("sdk/python")).arg("tests/e2e.py");
            run_sdk("python", c, &env);
        }
        None => missing.push("python3"),
    }
    // Go.
    match find("go", &[home_go]) {
        Some(go) => {
            let mut c = Command::new(go);
            c.current_dir(root.join("sdk/go"))
                .args(["test", "-count=1", "-run", "TestE2E", "./..."]);
            run_sdk("go", c, &env);
        }
        None => missing.push("go"),
    }
    assert!(
        missing.is_empty() || allow_missing(),
        "missing SDK toolchains: {missing:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Scenario M (rev 2, plan §16.5): cross-SDK equivalence.

use openaevc::protocol::Command as ProtoCmd;

fn hex32(s: &str) -> [u8; 32] {
    (0..32)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

/// Runs the Rust leg of Scenario M with the same inputs as the other SDKs; returns its result.
async fn rust_m(addr: &str, env: &std::collections::BTreeMap<&str, String>) -> serde_json::Value {
    use openaevc_sdk::chunked;
    let ep = Endpoint::Tcp(addr.to_owned());
    let ns: NamespaceId = env["OPENAEVC_M_NAMESPACE"].parse().unwrap();
    let root_key = Arc::new(SigningKey::from_seed(hex32(&env["OPENAEVC_M_ROOT_SEED"])));
    let root_id: PrincipalId = env["OPENAEVC_M_ROOT_ID"].parse().unwrap();
    let root = RemoteClient::new(
        ep.clone(),
        Session::new(root_key.clone(), root_id, Some(ns)),
    );
    let worker = RemoteClient::new(
        ep.clone(),
        Session::new(
            Arc::new(SigningKey::from_seed(hex32(&env["OPENAEVC_M_WORKER_SEED"]))),
            env["OPENAEVC_M_WORKER_ID"].parse().unwrap(),
            Some(ns),
        ),
    );
    let mut out = serde_json::Map::new();
    out.insert("lang".into(), json!("rust"));
    // 1. The fixed grant.
    let body: GrantBody = serde_json::from_str(&env["OPENAEVC_M_FIXED_GRANT"]).unwrap();
    let fixed = openaevc::authority::sign_grant(body, root_key.as_ref()).unwrap();
    out.insert("grant_signature".into(), json!(fixed.signature));
    out.insert(
        "grant_digest".into(),
        json!(openaevc::crypto::digest_of(&fixed).unwrap()),
    );
    // 2. Chunked upload.
    let blob: Vec<u8> = (0..2 * 65536 + 5)
        .map(|i| ((i * 7 + 3) % 256) as u8)
        .collect();
    let m = chunked::upload(
        &root,
        |o, n| Ok(blob[o as usize..o as usize + n].to_vec()),
        blob.len() as u64,
        65536,
        None,
    )
    .await
    .unwrap();
    out.insert("manifest".into(), json!(m));
    // 3. Scenario A's flow.
    let mut states = vec![];
    macro_rules! cmd {
        ($c:expr, $body:expr) => {{
            let r = $c.command($body).await.unwrap();
            states.push(r.result.state.clone().unwrap_or_else(|| "-".into()));
            r
        }};
    }
    let pack: PackId = cmd!(
        root,
        ProtoCmd::CreateChangePack {
            spec: PackSpec::default()
        }
    )
    .result
    .id
    .unwrap()
    .parse()
    .unwrap();
    let mut grant: serde_json::Value =
        serde_json::from_str(&env["OPENAEVC_M_GRANT_TEMPLATE"]).unwrap();
    grant["constraints"] = json!({"aevc.packs": [pack]});
    let grant =
        openaevc::authority::sign_grant(serde_json::from_value(grant).unwrap(), root_key.as_ref())
            .unwrap();
    cmd!(root, ProtoCmd::IssueCapabilityGrant { grant });
    let wu: WorkUnitId = cmd!(
        root,
        ProtoCmd::AddWorkUnit {
            pack,
            expected_generation: 1,
            kind: "org.openaevc.scenario.task".into(),
            spec: None,
            depends_on: vec![]
        }
    )
    .result
    .id
    .unwrap()
    .parse()
    .unwrap();
    let mut req: serde_json::Value =
        serde_json::from_str(&env["OPENAEVC_M_EXECUTION_TEMPLATE"]).unwrap();
    req["pack"] = json!(pack);
    req["expected_generation"] = json!(2);
    req["work_unit"] = json!(wu);
    req["idempotency_key"] = json!("m-rust");
    let request: ExecutionRequest = serde_json::from_value(req.clone()).unwrap();
    let lease = cmd!(worker, ProtoCmd::StartExecution { request })
        .result
        .lease
        .unwrap();
    let hb = || ProtoCmd::HeartbeatExecution {
        execution: lease.execution,
        lease: lease.id,
        generation: lease.generation,
    };
    cmd!(worker, hb());
    let submit = || ProtoCmd::SubmitEffectProposal {
        execution: lease.execution,
        lease: lease.id,
        effect: openaevc_testkit::kv_set("m/rust", "rust"),
        idempotency_key: Some("m-1".into()),
    };
    let first = cmd!(worker, submit());
    let again = cmd!(worker, submit());
    assert_eq!(
        first.result.id, again.result.id,
        "a keyed retry admitted twice"
    );
    cmd!(worker, hb());
    cmd!(
        worker,
        ProtoCmd::CompleteExecution {
            execution: lease.execution,
            lease: lease.id
        }
    );
    cmd!(
        root,
        ProtoCmd::SealChangePack {
            pack,
            expected_generation: 2
        }
    );
    cmd!(
        worker,
        ProtoCmd::RunVerification {
            pack,
            generation: 2,
            verifier: "kv.expect".into(),
            config: Some(json!({"key": "m/rust", "value": "rust"})),
            evidence: vec![],
            rerun_of: None
        }
    );
    cmd!(
        root,
        ProtoCmd::RefreshQualification {
            pack,
            generation: 2
        }
    );
    let promoted = cmd!(
        root,
        ProtoCmd::PromoteChangePack {
            pack,
            generation: 2
        }
    );
    out.insert("states".into(), json!(states));
    req["pack"] = json!(env["OPENAEVC_M_OTHER_PACK"]);
    req["idempotency_key"] = json!("m-rust-other");
    let other = worker
        .command(ProtoCmd::StartExecution {
            request: serde_json::from_value(req).unwrap(),
        })
        .await;
    out.insert(
        "other_pack".into(),
        json!(other.map_or_else(|e| e.code.to_string(), |_| "ACCEPTED".into())),
    );
    let events: Vec<Event> = serde_json::from_value(
        root.query(Query::ListEvents {
            after: 0,
            limit: None,
            kinds: vec![],
        })
        .await
        .unwrap(),
    )
    .unwrap();
    let kinds: Vec<String> = events
        .into_iter()
        .filter(|e| e.subjects.contains(&pack.to_string()))
        .map(|e| e.kind)
        .collect();
    out.insert("events".into(), json!(kinds));
    // 4. Receipts by digest.
    let r = root
        .query(Query::GetReceipt {
            digest: promoted.receipt,
        })
        .await
        .unwrap();
    let mut keys: Vec<String> = r["envelope"]["body"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort();
    out.insert("receipt_keys".into(), json!(keys));
    out.insert(
        "receipt_matches".into(),
        json!(r["digest"] == json!(promoted.receipt)),
    );
    // 5. Unsupported and unknown capabilities.
    let side_key = root_key.clone();
    let side_ns: NamespaceId = env["OPENAEVC_M_SIDE_NAMESPACE"].parse().unwrap();
    let side_id: PrincipalId = env["OPENAEVC_M_SIDE_ROOT_ID"].parse().unwrap();
    let side = RemoteClient::new(ep, Session::new(root_key, side_id, Some(side_ns)));
    let digest: Digest = env["OPENAEVC_M_UNSUPPORTED_DIGEST"].parse().unwrap();
    side.register_extension(
        &env["OPENAEVC_M_UNSUPPORTED_ENTRYPOINT"],
        digest,
        vec![
            HostCapability::ResourceRead,
            HostCapability::ResourceWrite,
            HostCapability::NetworkConnect,
            HostCapability::SecretRead,
        ],
        true,
    )
    .await
    .unwrap();
    let list = side.query(Query::ListExtensions {}).await.unwrap();
    let sorted = |v: &serde_json::Value| {
        let mut s: Vec<String> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect();
        s.sort();
        json!(s)
    };
    let ext = list.as_array().unwrap().iter().find(|x| {
        x["unsupported_host_capabilities"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    });
    out.insert(
        "unsupported".into(),
        ext.map_or(json!(null), |x| sorted(&x["unsupported_host_capabilities"])),
    );
    out.insert(
        "granted".into(),
        ext.map_or(json!(null), |x| sorted(&x["granted_host_capabilities"])),
    );
    // An unknown capability: a raw signed envelope (the typed Rust API cannot express it).
    let raw = {
        use openaevc::core::IdGeneratorExt;
        use openaevc::crypto::Signer;
        let ids = openaevc::core::UuidV7Ids::new(Arc::new(openaevc::core::SystemClock));
        let mut v = json!({
            "protocol_version": PROTOCOL_VERSION,
            "request_id": ids.next::<RequestId>(),
            "caller": side_id,
            "namespace": side_ns,
            "nonce": b64::encode(ids.next::<RequestId>().as_bytes()),
            "issued_at": openaevc::core::Clock::now(&openaevc::core::SystemClock),
            "body": {"type": "RegisterExtension", "entrypoint": env["OPENAEVC_M_UNSUPPORTED_ENTRYPOINT"],
                     "artifact_digest": digest, "approved_host_capabilities": ["teleport.now"],
                     "approve_unconfined": true},
        });
        let bytes = openaevc::canonical::encode(&v).unwrap();
        v["signature"] = json!(side_key
            .sign(openaevc::crypto::Domain::Request, &bytes)
            .to_string());
        openaevc::transport::client::HttpClient::new(Endpoint::Tcp(addr.to_owned()))
            .command_value(&v)
            .await
    };
    out.insert(
        "unknown_capability".into(),
        json!(raw.map_or_else(|e| e.code.to_string(), |_| "ACCEPTED".into())),
    );
    serde_json::Value::Object(out)
}

fn m_result(stdout: &str) -> serde_json::Value {
    let line = stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("M-RESULT "))
        .unwrap_or_else(|| panic!("no M-RESULT line in:\n{stdout}"));
    serde_json::from_str(line).unwrap()
}

fn rand_seed() -> [u8; 32] {
    openaevc::crypto::random_bytes(32).try_into().unwrap()
}

/// Scenario M: Scenario A's flow plus chunked upload, receipts and a constrained grant from the
/// Rust, TypeScript, Python and Go SDKs against one daemon: byte-identical canonical objects and
/// digests (the fixed grant's signature and digest, the chunked manifest), identical receipts and
/// outcomes (modulo IDs), the same refusal codes, and no SDK accepting an unsupported capability
/// silently. A missing toolchain fails unless `OPENAEVC_ALLOW_MISSING_TOOLCHAINS=1`.
#[test]
fn scenario_m_cross_sdk_equivalence() {
    use openaevc::crypto::Signer;
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (_daemon, addr, admin) = start_daemon(dir.path(), ext.dir.path());
    let a: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&admin).unwrap()).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let ep = Endpoint::Tcp(addr.clone());
    let seed_hex = |k: &[u8; 32]| k.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let (root_seed, worker_seed) = (rand_seed(), rand_seed());
    let root_key = Arc::new(SigningKey::from_seed(root_seed));
    let worker_key = SigningKey::from_seed(worker_seed);
    let principal = |k: &SigningKey| NewPrincipal {
        kind: PrincipalKind::Key,
        public_key: Some(k.public_key()),
        linked_to: None,
        attributes: Default::default(),
    };
    let kv = Extensions::entrypoint("openaevc-ext-reference-kv");
    let unsupported = Extensions::entrypoint("conformance-fixture-wants-unsupported");
    let langs = ["rust", "typescript", "python", "go"];
    let (base, sides) = rt.block_on(async {
        let ac = RemoteClient::connect(
            ep.clone(),
            Session::new(
                Arc::new(SigningKey::from_seed(hex32(a["seed"].as_str().unwrap()))),
                a["id"].as_str().unwrap().parse().unwrap(),
                None,
            ),
        )
        .await
        .unwrap();
        let (ns, roots) = ac
            .create_namespace(vec![principal(&root_key)])
            .await
            .unwrap();
        let root = RemoteClient::new(ep.clone(), Session::new(root_key.clone(), roots[0], Some(ns)));
        let worker = root.register_principal(principal(&worker_key)).await.unwrap();
        root.register_extension(
            &kv,
            ext.digest("openaevc-ext-reference-kv"),
            vec![HostCapability::ResourceRead],
            true,
        )
        .await
        .unwrap();
        root.command(ProtoCmd::RegisterProvider {
            provider: openaevc_testkit::provider_descriptor(roots[0], false),
        })
        .await
        .unwrap();
        let other = root.create_change_pack(PackSpec::default()).await.unwrap();
        let now = openaevc::core::Clock::now(&openaevc::core::SystemClock);
        let ids = {
            use openaevc::core::IdGeneratorExt;
            let g = openaevc::core::UuidV7Ids::new(Arc::new(openaevc::core::SystemClock));
            move || g.next::<GrantId>()
        };
        let grant = |id: GrantId, nonce: &str| {
            json!({"id": id, "namespace": ns, "issuer": roots[0], "subject": worker,
                   "actions": ["evidence.append", "execution.start", "kv.write", "verification.run"],
                   "not_before": Timestamp::from_unix_nanos(now.unix_nanos() - 60_000_000_000),
                   "expires_at": now.plus_millis(3_600_000), "delegation_depth": 0, "nonce": nonce})
        };
        let mut fixed = grant(ids(), "bS1maXhlZA");
        fixed["constraints"] = json!({"aevc.packs": [other]});
        let h = openaevc_testkit::Harness::new();
        let mut exec = serde_json::to_value(h.execution_request(other, 2, h.ids_next())).unwrap();
        for k in ["pack", "expected_generation", "work_unit", "idempotency_key"] {
            exec.as_object_mut().unwrap().remove(k);
        }
        exec["allowed_effects"] = json!(["kv.set"]);
        let mut base = std::collections::BTreeMap::new();
        base.insert("OPENAEVC_ENDPOINT", addr.clone());
        base.insert("OPENAEVC_M_NAMESPACE", ns.to_string());
        base.insert("OPENAEVC_M_ROOT_SEED", seed_hex(&root_seed));
        base.insert("OPENAEVC_M_ROOT_ID", roots[0].to_string());
        base.insert("OPENAEVC_M_WORKER_SEED", seed_hex(&worker_seed));
        base.insert("OPENAEVC_M_WORKER_ID", worker.to_string());
        base.insert("OPENAEVC_M_FIXED_GRANT", fixed.to_string());
        base.insert("OPENAEVC_M_EXECUTION_TEMPLATE", exec.to_string());
        base.insert("OPENAEVC_M_OTHER_PACK", other.to_string());
        base.insert("OPENAEVC_M_UNSUPPORTED_ENTRYPOINT", unsupported.clone());
        base.insert(
            "OPENAEVC_M_UNSUPPORTED_DIGEST",
            ext.digest("conformance-fixture-wants-unsupported").to_string(),
        );
        let mut sides = vec![];
        for (i, lang) in langs.iter().enumerate() {
            let (sns, sroots) = ac
                .create_namespace(vec![principal(&root_key)])
                .await
                .unwrap();
            let g = grant(ids(), &format!("bS1n{i}"));
            sides.push((lang.to_string(), sns.to_string(), sroots[0].to_string(), g.to_string()));
        }
        (base, sides)
    });
    let env_for = |lang: &str| {
        let mut e = base.clone();
        let (_, sns, sroot, g) = sides.iter().find(|s| s.0 == lang).unwrap();
        e.insert("OPENAEVC_M_LANG", lang.to_string());
        e.insert("OPENAEVC_M_SIDE_NAMESPACE", sns.clone());
        e.insert("OPENAEVC_M_SIDE_ROOT_ID", sroot.clone());
        e.insert("OPENAEVC_M_GRANT_TEMPLATE", g.clone());
        e
    };
    let mut results = vec![rt.block_on(rust_m(&addr, &env_for("rust")))];
    let root = repo();
    let home_go = PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".local/go/bin");
    let mut missing = vec![];
    let run = |name: &str, mut c: Command, env: &std::collections::BTreeMap<&str, String>| {
        for (k, v) in env {
            c.env(k, v);
        }
        let out = c.output().unwrap_or_else(|e| panic!("{name}: {e}"));
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{name} scenario M failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        m_result(&stdout)
    };
    match find("node", &[]) {
        Some(node) => {
            let mut c = Command::new(node);
            c.current_dir(root.join("sdk/typescript")).args([
                "--experimental-strip-types",
                "--no-warnings",
                "test/scenario_m.ts",
            ]);
            results.push(run("typescript", c, &env_for("typescript")));
        }
        None => missing.push("node"),
    }
    match find("python3", &[]).or_else(|| find("python", &[])) {
        Some(py) => {
            let mut c = Command::new(py);
            c.current_dir(root.join("sdk/python"))
                .arg("tests/scenario_m.py");
            results.push(run("python", c, &env_for("python")));
        }
        None => missing.push("python3"),
    }
    match find("go", &[home_go]) {
        Some(go) => {
            let mut c = Command::new(go);
            c.current_dir(root.join("sdk/go")).args([
                "test",
                "-count=1",
                "-v",
                "-run",
                "TestScenarioM",
                ".",
            ]);
            results.push(run("go", c, &env_for("go")));
        }
        None => missing.push("go"),
    }
    assert!(
        missing.is_empty() || allow_missing(),
        "missing SDK toolchains: {missing:?}"
    );
    for r in &results {
        println!("{r}");
    }
    let strip = |v: &serde_json::Value| {
        let mut v = v.clone();
        v.as_object_mut().unwrap().remove("lang");
        v
    };
    let rust = strip(&results[0]);
    for r in &results[1..] {
        assert_eq!(strip(r), rust, "{} differs from rust", r["lang"]);
    }
    assert_eq!(rust["other_pack"], "FORBIDDEN");
    assert_eq!(rust["unknown_capability"], "INVALID_ARGUMENT");
    assert_eq!(rust["receipt_matches"], true);
    for c in ["network.connect", "secret.read"] {
        assert!(
            rust["unsupported"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x == c),
            "{c} reported"
        );
        assert!(
            !rust["granted"].as_array().unwrap().iter().any(|x| x == c),
            "{c} never granted"
        );
    }
    let states: Vec<&str> = rust["states"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    println!("scenario M states: {states:?}");
    assert!(
        states.contains(&"PASS") && states.contains(&"QUALIFIED"),
        "{states:?}"
    );
}
