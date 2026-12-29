//! `openaevc-inspect`: a deliberately narrow developer tool for protocol inspection. It never
//! manages workflows; it decodes, canonicalizes, hashes and verifies protocol data.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use openaevc::core::ImmutableObject;
use openaevc::protocol::{ObjectEnvelope, SUPPORTED_PROTOCOL};
use openaevc::store::{SqliteOptions, SqliteStore, Store};
use serde_json::Value;

/// Generated copy of `schemas/json/openaevc.schema.json`, written by `generate-schemas` (checked by
/// `generate-schemas --check`) so the published crate is self-contained. Do not edit.
const SCHEMA: &str = include_str!("../openaevc.schema.json");

#[derive(Parser, Debug)]
#[command(
    name = "openaevc-inspect",
    version,
    about = "Inspect OpenAEVC protocol data"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Decode canonical CBOR (strictly) and print it as JSON.
    Decode { file: PathBuf },
    /// Print canonical JSON, canonical CBOR hex and digest of a JSON document (`-` for stdin).
    Canonicalize { file: PathBuf },
    /// Digest of a canonical CBOR file, or of the canonical encoding of a JSON file.
    Digest { file: PathBuf },
    /// Verify an immutable object (canonical CBOR or JSON envelope): schema, digest, signatures.
    VerifyObject { file: PathBuf },
    /// Verify a data root's journals, objects and indexes (the daemon must be stopped).
    VerifyJournal { data_root: PathBuf },
    /// Verify every aggregate row of a data root against the journal's state deltas
    /// (AEVC-REC-0005). Read-only; prints `{namespace, kind, key, problem}` lines, no values.
    VerifyState { data_root: PathBuf },
    /// Derived pack-status index (ADR 0030) of every Namespace of a data root: `status`,
    /// `verify` (against the authoritative packs), `rebuild` or `drop`. The daemon must be
    /// stopped. Indexes are disposable; authoritative state is never touched.
    Index { action: String, data_root: PathBuf },
    /// Registrations stored before v0.2 under the runtime-reserved `aevc.` prefix (plan §13.5,
    /// AEVC-EXT-0019): status, reserved names and dependent unpromoted packs. Read-only and
    /// bounded; the daemon must be stopped.
    ReservedPrefixReport {
        data_root: PathBuf,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Replay one recorded contract-0.2 `apply_effect` against its host-call transcript (plan
    /// §5.3.1, AEVC-EXT-0013): prints `match`, or fails with `nondeterministic: <why>`. Read-only;
    /// the daemon must be stopped. A native artifact runs unconfined on this host and needs
    /// `--approve-unconfined`; the artifact must hash to the pinned digest.
    ReplayEffect {
        data_root: PathBuf,
        #[arg(long)]
        namespace: String,
        #[arg(long)]
        pack: String,
        #[arg(long)]
        effect: String,
        /// Artifact to run instead of the registered path.
        #[arg(long)]
        program: Option<PathBuf>,
        #[arg(long)]
        approve_unconfined: bool,
    },
    /// Print the JSON Schema of a protocol type (`list` for all names).
    Schema { name: String },
    /// Query a daemon's supported versions: `host:port` or `unix:/path`.
    Compatibility { endpoint: String },
}

fn read(file: &Path) -> Result<Vec<u8>, String> {
    if file.as_os_str() == "-" {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut b).map_err(|e| e.to_string())?;
        return Ok(b);
    }
    std::fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn json_value(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))
}

fn object_from(bytes: &[u8]) -> Result<ImmutableObject, String> {
    if bytes.first() == Some(&b'{') {
        let env: ObjectEnvelope = serde_json::from_value(json_value(bytes)?)
            .map_err(|e| format!("not an object envelope: {e}"))?;
        return ImmutableObject::build(env).map_err(|e| e.to_string());
    }
    ImmutableObject::from_bytes(bytes, None).map_err(|e| e.to_string())
}

fn run(cmd: Cmd) -> Result<(), String> {
    match cmd {
        Cmd::Decode { file } => {
            let v = openaevc::canonical::decode(&read(&file)?)
                .map_err(|e| format!("not canonical CBOR: {e}"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?
            );
        }
        Cmd::Canonicalize { file } => {
            let v = json_value(&read(&file)?)?;
            let bytes = openaevc::canonical::encode(&v).map_err(|e| e.to_string())?;
            println!(
                "{}",
                openaevc::canonical::canonical_json(&v).map_err(|e| e.to_string())?
            );
            println!("cbor {}", hex(&bytes));
            println!("digest {}", openaevc::crypto::sha256(&bytes));
        }
        Cmd::Digest { file } => {
            let bytes = read(&file)?;
            let d = if openaevc::canonical::decode(&bytes).is_ok() {
                openaevc::crypto::sha256(&bytes)
            } else {
                let v = json_value(&bytes)
                    .map_err(|_| "file is neither canonical CBOR nor JSON".to_string())?;
                openaevc::crypto::sha256(
                    &openaevc::canonical::encode(&v).map_err(|e| e.to_string())?,
                )
            };
            println!("{d}");
        }
        Cmd::VerifyObject { file } => {
            let o = object_from(&read(&file)?)?;
            println!("valid {} {}", o.kind().as_str(), o.digest());
            println!(
                "namespace {} created_seq {} creator {}",
                o.envelope().namespace,
                o.envelope().created_seq,
                o.envelope().creator
            );
            println!(
                "signatures {} (all verified)",
                o.envelope().signatures.len()
            );
            for r in o.references().map_err(|e| e.to_string())? {
                println!("references {r}");
            }
        }
        Cmd::VerifyJournal { data_root } => {
            let store =
                SqliteStore::open(&data_root, SqliteOptions::default()).map_err(|e| e.message)?;
            let report = store.verify_integrity().map_err(|e| e.message)?;
            for p in &report.problems {
                println!("problem {p}");
            }
            if !report.ok() {
                return Err(format!("{} integrity problem(s)", report.problems.len()));
            }
            println!(
                "ok: {} namespace(s), {} event(s), {} object(s)",
                report.namespaces, report.events, report.objects
            );
        }
        Cmd::ReservedPrefixReport { data_root, limit } => {
            let store =
                SqliteStore::open(&data_root, SqliteOptions::default()).map_err(|e| e.message)?;
            let r = openaevc::runtime::reserved::reserved_prefix_report(&store, limit.max(1))
                .map_err(|e| e.message)?;
            println!("{r}");
        }
        Cmd::VerifyState { data_root } => {
            let store =
                SqliteStore::open(&data_root, SqliteOptions::default()).map_err(|e| e.message)?;
            let mut problems = 0usize;
            let mut unverified = 0usize;
            for ns in store.namespaces().map_err(|e| e.message)? {
                if !openaevc::store::has_genesis(&store, &ns).map_err(|e| e.message)? {
                    unverified += 1;
                    println!(
                        "{}",
                        serde_json::json!({"namespace": ns, "status": "unverified", "reason": "no genesis: created before v0.2 and not migrated (openaevc-migrate genesis)"})
                    );
                    continue;
                }
                for p in openaevc::store::verify_state(&store, &ns).map_err(|e| e.message)? {
                    problems += 1;
                    if problems <= 1000 {
                        println!(
                            "{}",
                            serde_json::json!({"namespace": ns, "kind": p.kind, "key": p.key, "problem": format!("{:?}", p.problem).to_lowercase()})
                        );
                    }
                }
            }
            if problems > 0 {
                return Err(format!(
                    "{problems} aggregate row(s) do not match the journal"
                ));
            }
            if unverified > 0 {
                return Err(format!(
                    "{unverified} namespace(s) unverified (no genesis); the others match the journal"
                ));
            }
            println!("ok: aggregate state matches the journal");
        }
        Cmd::Index { action, data_root } => {
            let store =
                SqliteStore::open(&data_root, SqliteOptions::default()).map_err(|e| e.message)?;
            let mut problems = 0usize;
            for ns in store.namespaces().map_err(|e| e.message)? {
                match action.as_str() {
                    "status" => println!(
                        "{}",
                        openaevc::runtime::index_status(&store, &ns).map_err(|e| e.message)?
                    ),
                    "verify" => {
                        for p in
                            openaevc::runtime::index_verify(&store, &ns).map_err(|e| e.message)?
                        {
                            problems += 1;
                            println!("{}", serde_json::json!({"namespace": ns, "problem": p}));
                        }
                    }
                    "rebuild" => {
                        openaevc::runtime::index_rebuild(&store, &ns).map_err(|e| e.message)?
                    }
                    "drop" => openaevc::runtime::index_drop(&store, &ns).map_err(|e| e.message)?,
                    other => {
                        return Err(format!(
                            "unknown index action {other:?} (status, verify, rebuild, drop)"
                        ))
                    }
                }
            }
            if problems > 0 {
                return Err(format!("{problems} index problem(s)"));
            }
            if action != "status" {
                println!("ok: index {action}");
            }
        }
        Cmd::ReplayEffect {
            data_root,
            namespace,
            pack,
            effect,
            program,
            approve_unconfined,
        } => {
            let parse = |what: &str, s: &str| format!("invalid {what} {s:?}");
            let ns = namespace
                .parse()
                .map_err(|_| parse("namespace", &namespace))?;
            let pack = pack.parse().map_err(|_| parse("pack", &pack))?;
            let effect = effect.parse().map_err(|_| parse("effect", &effect))?;
            let store =
                SqliteStore::open(&data_root, SqliteOptions::default()).map_err(|e| e.message)?;
            openaevc::runtime::replay::replay_effect(
                &store,
                &ns,
                pack,
                effect,
                program.as_deref(),
                approve_unconfined,
            )
            .map_err(|e| e.message)??;
            println!("match: the replay reproduces the recorded outcome");
        }
        Cmd::Schema { name } => {
            let schema: Value = serde_json::from_str(SCHEMA).map_err(|e| e.to_string())?;
            let defs = schema["$defs"]
                .as_object()
                .ok_or("schema has no definitions")?;
            if name == "list" {
                for k in defs.keys() {
                    println!("{k}");
                }
            } else {
                let def = defs
                    .get(&name)
                    .ok_or_else(|| format!("unknown type {name}; try `schema list`"))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(def).map_err(|e| e.to_string())?
                );
            }
        }
        Cmd::Compatibility { endpoint } => {
            use openaevc::transport::client::{Endpoint, HttpClient};
            let ep = match endpoint.strip_prefix("unix:") {
                #[cfg(unix)]
                Some(path) => Endpoint::Unix(path.into()),
                #[cfg(not(unix))]
                Some(_) => return Err("Unix sockets are not supported on this platform".into()),
                None => Endpoint::Tcp(endpoint.clone()),
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let info = rt
                .block_on(HttpClient::new(ep).info())
                .map_err(|e| e.to_string())?;
            println!(
                "daemon protocol {}..={}, contract {}..={}",
                info.protocol.min, info.protocol.max, info.contract.min, info.contract.max
            );
            println!(
                "implementation {} {}",
                info.implementation.name, info.implementation.version
            );
            match SUPPORTED_PROTOCOL.negotiate(&info.protocol) {
                Some(v) => println!("negotiated protocol {v}"),
                None => {
                    return Err(format!(
                        "incompatible: this tool supports {}..={}",
                        SUPPORTED_PROTOCOL.min, SUPPORTED_PROTOCOL.max
                    ))
                }
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("openaevc-inspect: {e}");
            ExitCode::FAILURE
        }
    }
}
