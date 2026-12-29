//! Boundary tests against the reference daemon (plan §2.4):
//!
//! - B-07: an out-of-tree MCP-style shim (`examples/out-of-tree/mcp-shim`, not a workspace member)
//!   builds against the public SDK alone and drives `openaevcd`; nothing MCP- or ACP-specific is
//!   in the core.
//! - B-10, daemon variant: a third, previously unknown harness does every supported operation
//!   through the unchanged Rust SDK against `openaevcd`.
//!
//! The in-process boundary tests are `crates/openaevc-testkit/tests/boundary.rs`.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as Proc, Stdio};
use std::sync::Arc;

use openaevc::crypto::SigningKey;
use openaevc::protocol::*;
use openaevc::transport::client::Endpoint;
use openaevc_conformance::lifecycle::{Lifecycle, ReferenceDaemon};
use openaevc_conformance::{Ctx, Target};
use openaevc_sdk::{OpenAevcClient, TypedClient};
use openaevc_testkit::Extensions;
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_openaevcd");

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Daemon {
    ext: Extensions,
    _dir: tempfile::TempDir,
    daemon: Arc<ReferenceDaemon>,
    addr: String,
    seed: [u8; 32],
    admin_id: PrincipalId,
}

fn launch() -> Daemon {
    let ext = Extensions::install();
    let dir = tempfile::tempdir().unwrap();
    let (config, admin, data) = (
        dir.path().join("openaevcd.toml"),
        dir.path().join("admin.json"),
        dir.path().join("data"),
    );
    let out = Proc::new(BIN)
        .args(["init", "--data-root"])
        .arg(&data)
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
                ext.dir.path().display().to_string()
            ),
        );
    std::fs::write(&config, text).unwrap();
    let daemon = Arc::new(ReferenceDaemon::new(BIN.into(), config, data));
    let addr = daemon.launch().unwrap();
    let a: Value = serde_json::from_str(&std::fs::read_to_string(&admin).unwrap()).unwrap();
    let s = a["seed"].as_str().unwrap();
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    Daemon {
        ext,
        _dir: dir,
        daemon,
        addr,
        admin_id: a["id"].as_str().unwrap().parse().unwrap(),
        seed,
    }
}

fn ctx(d: &Daemon) -> Ctx {
    Ctx::new(Target::remote(
        Endpoint::Tcp(d.addr.clone()),
        Arc::new(SigningKey::from_seed(d.seed)),
        d.admin_id,
        Some(d.ext.dir.path().to_path_buf()),
        10,
    ))
}

/// Every file under `dir` (recursively) whose text contains `needle`.
fn mentions(dir: &Path, needle: &str, hits: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            let n = e.file_name().to_string_lossy().into_owned();
            if !matches!(
                n.as_str(),
                "target" | "node_modules" | "dist" | ".venv" | "__pycache__"
            ) {
                mentions(&p, needle, hits);
            }
        } else if std::fs::read(&p).is_ok_and(|b| String::from_utf8_lossy(&b).contains(needle)) {
            hits.push(p.display().to_string());
        }
    }
}

/// B-07: the shim depends only on `openaevc-sdk`, `openaevc` with default features (the
/// protocol and crypto types the SDK's API takes), `serde_json` and `tokio`; its code names no
/// other `openaevc` module; its own dependency graph has no MCP or ACP crate; it builds out of
/// tree from its own manifest and lockfile; and, speaking MCP-style JSON-RPC on stdio, it
/// creates and reads a ChangePack on the daemon. The daemon confirms the pack independently.
#[tokio::test(flavor = "multi_thread")]
async fn b07_an_out_of_tree_mcp_shim_needs_only_the_public_sdk() {
    let shim = repo().join("examples/out-of-tree/mcp-shim");
    let manifest = std::fs::read_to_string(shim.join("Cargo.toml")).unwrap();
    let deps: Vec<&str> = manifest
        .split("[dependencies]")
        .nth(1)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .take_while(|l| !l.starts_with('['))
        .collect();
    let names: Vec<&str> = deps.iter().map(|l| l.split(' ').next().unwrap()).collect();
    assert_eq!(
        names,
        ["openaevc-sdk", "openaevc", "serde_json", "tokio"],
        "{manifest}"
    );
    assert!(
        deps.iter()
            .any(|l| l.starts_with("openaevc =") && !l.contains("features")),
        "openaevc with default features only"
    );
    let src = std::fs::read_to_string(shim.join("src/main.rs")).unwrap();
    for (i, _) in src.match_indices("openaevc::") {
        let module = src[i + "openaevc::".len()..]
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .next()
            .unwrap();
        assert!(
            matches!(module, "protocol" | "crypto"),
            "the shim uses openaevc::{module}, not public SDK surface"
        );
    }
    assert!(
        manifest.contains("[workspace]"),
        "the shim is its own workspace"
    );

    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let target = repo().join("target/out-of-tree-shim");
    let tree = Proc::new(&cargo)
        .args([
            "tree",
            "--offline",
            "--locked",
            "-e",
            "normal,build",
            "--prefix",
            "none",
        ])
        .arg("--manifest-path")
        .arg(shim.join("Cargo.toml"))
        .output()
        .unwrap();
    assert!(
        tree.status.success(),
        "{}",
        String::from_utf8_lossy(&tree.stderr)
    );
    let tree = String::from_utf8(tree.stdout).unwrap();
    let bad: Vec<&str> = tree
        .lines()
        .filter(|l| {
            let n = l.split(' ').next().unwrap_or("").to_lowercase();
            // The shim itself is the one MCP-shaped package, by design.
            (n != "openaevc-mcp-shim" && n.contains("mcp"))
                || n.contains("agent-client-protocol")
                || n == "acp"
                || n.starts_with("acp-")
        })
        .collect();
    assert!(
        tree.lines().count() > 10,
        "cargo tree listed the shim's graph"
    );
    assert!(bad.is_empty(), "the shim pulls MCP/ACP crates: {bad:?}");
    let build = Proc::new(&cargo)
        .args(["build", "--offline", "--locked", "-q"])
        .arg("--manifest-path")
        .arg(shim.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target)
        .status()
        .unwrap();
    assert!(build.success(), "the shim builds out of tree");

    let d = launch();
    let cx = ctx(&d);
    let ns = cx.namespace().await.unwrap();
    let hex: String = ns
        .root_key
        .seed()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut child = Proc::new(target.join("debug/openaevc-mcp-shim"))
        .env("OPENAEVC_TCP", &d.addr)
        .env("OPENAEVC_SEED", hex)
        .env("OPENAEVC_PRINCIPAL", ns.root_id.to_string())
        .env("OPENAEVC_NAMESPACE", ns.id.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut call = |req: Value| -> Value {
        writeln!(stdin, "{req}").unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let init = call(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}));
    assert_eq!(init["result"]["serverInfo"]["name"], "openaevc-mcp-shim");
    let tools = call(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 2);
    let created = call(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                              "params": {"name": "create_change_pack", "arguments": {}}}));
    let pack: PackId = created["result"]["pack"]
        .as_str()
        .unwrap_or_else(|| panic!("{created}"))
        .parse()
        .unwrap();
    let read = call(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                           "params": {"name": "get_change_pack", "arguments": {"pack": pack.to_string()}}}));
    assert_eq!(read["result"]["state"], "OPEN", "{read}");
    let unknown = call(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                              "params": {"name": "promote_everything", "arguments": {}}}));
    assert!(unknown["error"].is_object(), "{unknown}");
    drop(stdin);
    assert!(child.wait().unwrap().success());
    // The daemon, asked directly, has the pack the shim created.
    let p = ns.root.get_change_pack(pack).await.unwrap();
    assert_eq!(p.state, PackState::Open);
    let _ = d.daemon.stop();
}

/// B-10, daemon variant: a harness no part of OpenAEVC names is registered and used through the
/// unchanged Rust SDK against `openaevcd`: start, heartbeat, observe, submit, complete, seal,
/// verify (host-run `kv.expect`), qualify, promote. Its name appears in no spec, schema, SDK,
/// conformance or daemon source file.
#[tokio::test(flavor = "multi_thread")]
async fn b10_an_unknown_harness_works_through_the_sdk_against_the_daemon() {
    const PROVIDER: &str = "org.zz-unlisted.provider";
    const HARNESS: &str = "org.zz-unlisted.harness";
    const KIND: &str = "org.zz-unlisted.worker";
    let d = launch();
    let cx = ctx(&d);
    let ns = cx.namespace().await.unwrap();
    cx.setup_kv(&ns).await.unwrap();
    let w = cx.member(&ns).await.unwrap();
    cx.grant(
        &ns,
        w.id,
        &["execution.start", "kv.write", "observation.append"],
    )
    .await
    .unwrap();
    ns.root
        .command(Command::RegisterProvider {
            provider: ProviderDescriptor {
                id: PROVIDER.into(),
                version: "1.0.0".into(),
                worker_kinds: vec![KIND.into()],
                harnesses: vec![HARNESS.into()],
                required_actions: vec![],
                cancellation: false,
                resumable: false,
                heartbeat: true,
                limits: Default::default(),
                provenance_fields: vec![],
                principal: w.id,
            },
        })
        .await
        .unwrap();
    let pack = ns
        .root
        .create_change_pack(PackSpec::default())
        .await
        .unwrap();
    let g = ns.root.get_change_pack(pack).await.unwrap().generation;
    let wu = ns
        .root
        .add_work_unit(pack, g, "org.zz-unlisted.task")
        .await
        .unwrap();
    let req = ExecutionRequest {
        provider: PROVIDER.into(),
        harness: HARNESS.into(),
        worker: Some(WorkerInfo {
            id: "zz-1".into(),
            kind: KIND.into(),
            attributes: Default::default(),
        }),
        ..cx.execution_request(pack, g + 1, wu, &["kv.set"])
    };
    let (_, lease) = w.client.start_execution(req).await.unwrap();
    w.client.heartbeat(&lease).await.unwrap();
    w.client
        .command(Command::AppendObservation {
            execution: lease.execution,
            lease: lease.id,
            kind: "org.zz-unlisted.note".into(),
            payload: Some(json!({"n": 1})),
            blob: None,
            related_resources: vec![],
            related_effects: vec![],
            blob_ref: None,
        })
        .await
        .unwrap();
    let effect = EffectProposal {
        kind: "kv.set".into(),
        target: ResourceRef {
            kind: "kv.entry".into(),
            locator: "k".into(),
            version: None,
            extension: "org.openaevc.reference.kv".into(),
        },
        payload: json!({"value": "v"}),
        preconditions: vec![],
        outputs: vec![],
    };
    assert!(w.client.submit_effect(&lease, effect).await.unwrap());
    w.client.complete_execution(&lease).await.unwrap();
    let g = g + 1;
    let cand = ns.root.seal(pack, g).await.unwrap();
    let p = ns.root.get_change_pack(pack).await.unwrap();
    assert_eq!(p.candidate_effects[0].provenance.harness, HARNESS);
    let v = ns
        .root
        .run_verification(pack, g, "kv.expect", json!({"key": "k", "value": "v"}))
        .await
        .unwrap();
    assert_eq!(v.result.state.as_deref(), Some("PASS"), "{v:?}");
    let q = ns.root.refresh_qualification(pack, g).await.unwrap();
    assert_eq!(q.result.state.as_deref(), Some("QUALIFIED"));
    ns.root.promote(pack, g).await.unwrap();
    assert!(cand != Digest::ZERO);

    let mut hits = vec![];
    for dir in [
        "spec",
        "schemas",
        "sdk",
        "crates/openaevc",
        "crates/openaevc-conformance",
        "bins/openaevcd/src",
    ] {
        mentions(&repo().join(dir), "zz-unlisted", &mut hits);
    }
    assert!(hits.is_empty(), "the unknown harness is named in: {hits:?}");
    let _ = d.daemon.stop();
}
