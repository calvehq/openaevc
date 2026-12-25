//! Deliberately misbehaving extension for conformance and security tests. The behaviour is
//! selected by the executable's file name: `conformance-fixture-<mode>`.
//!
//! Modes: `well-behaved`, `undeclared-resource`, `undeclared-process`, `oversized`,
//! `invalid-frame`, `wrong-digest`, `slow`, `incompatible`, `crash`, `partial` (a verifier
//! that exits with its PASS answer only partly written; config `variant`, MA-05), `probe`,
//! `kind-thief` (another extension claiming `well-behaved`'s kinds), `upgrade` (version 0.2.0 of
//! `well-behaved`), `wants-unsupported` (requests host capabilities the reference host cannot grant),
//! `detached-child` (leaves a descendant holding stderr open), `no-read` (floods host calls
//! without reading the replies, so the host's writes would block), `fact-forger` (emits the facts
//! named in its verify config: `facts` in the output, `emit` through `fact.emit` host calls) and
//! `fact-forger-nested` (the same, registered as `org.openaevc.conformance.fact-forger.nested`),
//! `reserved-name` (claims the runtime-reserved ID `aevc.conformance.reserved-name`),
//! `slow-handshake` (takes 2 s to answer the handshake), `evidence-echo` (a verifier reporting each
//! evidence input's media type and length as findings), `evidence-flood` (a verifier attaching
//! config `count` evidence objects, default 16, the host's per-invocation maximum).
//!
//! Contract-0.2 and runner modes (D4): `transcript` (an effect kind whose `apply_effect` reads
//! its target, the clock and 16 random bytes), `transcript-greedy` (asks for 5 KiB of entropy),
//! `transcript-proc` (calls `process.execute` from `apply_effect`), `legacy-0-1` (contract 0.1
//! only; `apply_effect` runs the helper `exit 0` through `process.execute`), `marker` (a verifier that
//! creates the file named by config `marker` by running the helper `touch` through `process.execute`, then exits without
//! answering when config `crash` is true, or waits config `hang_ms` before answering), `escape` (a verifier
//! reporting whether it can write its own directory or open a network connection), `fact-ns`
//! (declares `fact_namespace` `org.openaevc.conformance.fact-forger`) and `remediator` (a
//! remediation-capable verifier echoing the subject digest per config `echo`: `right`, `wrong`,
//! `omit` (one unsuccessful effect left out), `stale` (with config `candidate` in place of the
//! sealed one) or `none`; `remediator-upgrade` is its next version),
//! `conflict-unknown` (an effect kind plus a composition validator answering `UNKNOWN` for every
//! member pair unless both members' effects carry payload `{"verdict": "COMPATIBLE"}`; payload
//! `{"verdict": "INVALID"}` makes it answer `valid: false` without listing a conflict),
//! `attestation` (a verifier checking an attestation's expiry at run time: PASS while the host
//! clock is before config `expires_at`, FAIL after), `hog` (a verifier allocating and touching
//! 2 GiB) and `burn` (a verifier spinning on the CPU), for native resource quotas, and
//! `wrong-id` (answers with a result for an invocation ID the host never used), and
//! `op-mandatory` / `op-optional` (declare the operation `org.openaevc.conformance/
//! resource.compare@1.0`, mandatory or optional), and `stream` (ADR 0028: declares
//! `org.openaevc.conformance/stream.dump@1` as `bounded_stream` and `stream.plain@1` as
//! `none`; input `{"behave", "bytes"}` selects `ok`, `endless`, `gap`, `dup`, `oversize`,
//! `bad-digest`, `flood` or, on `stream.plain`, `chunk`), and `adapter` / `adapter-readonly`
//! (the generic adapter contract of `spec/adapters.md` over a versioned key/value tree held in
//! `adapter-state.json` in the working directory; the read-only variant declares neither
//! `publish` nor `reconcile`).
//!
//! Helper: run as `<fixture> --openaevc-fixture-helper exit <code>` or `… touch <path>`, the
//! binary is the program that `legacy-0-1` and `marker` launch through `process.execute`: a real,
//! separate process on every supported OS, with no dependency on `/bin/sh` or `touch`.
#![forbid(unsafe_code)]

use std::io::Write;

use openaevc::extension::server::{self_artifact_digest, serve, Extension, HostContext};
use openaevc::extension::wire::{
    write_frame, ApplyOutput, ComposeOutput, ConflictVerdict, ExtensionMessage, HostCall,
    Operation, PairVerdict, ValidateOutput, VerifyOutput, WireError,
};
use openaevc::protocol::*;
use serde_json::Value;

struct Fixture {
    mode: String,
}

impl Fixture {
    /// `kind-thief` and `upgrade` claim the kinds of `well-behaved`.
    fn kind_owner(&self) -> &str {
        match self.mode.as_str() {
            "kind-thief" | "upgrade" => "well-behaved",
            "remediator-upgrade" => "remediator",
            m => m,
        }
    }

    fn kind(&self, suffix: &str) -> String {
        format!("fixture.{}.{suffix}", self.kind_owner())
    }
}

impl Extension for Fixture {
    fn manifest(&self) -> ExtensionManifest {
        let mode = self.mode.as_str();
        if mode == "slow-handshake" {
            // Holds the registration handshake open for 2 s (D7 fencing tests).
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        let contract = match mode {
            "incompatible" => {
                VersionRange::new(ProtocolVersion::new(9, 0, 0), ProtocolVersion::new(9, 0, 0))
            }
            // Contract-0.1 extensions: legacy longest-registered-ID fact ownership (D5).
            "legacy-0-1" | "fact-forger" | "fact-forger-nested" | "reserved-fact-id" => {
                VersionRange::new(CONTRACT_0_1, CONTRACT_0_1)
            }
            _ => SUPPORTED_CONTRACT,
        };
        let effects = matches!(
            mode,
            "transcript"
                | "transcript-greedy"
                | "transcript-proc"
                | "legacy-0-1"
                | "conflict-unknown"
        );
        ExtensionManifest {
            // `upgrade` is a newer version of `well-behaved`; `kind-thief` is another
            // extension (at a different version) claiming the same kinds.
            id: if mode == "reserved-name" {
                "aevc.conformance.reserved-name".into()
            } else if mode == "reserved-fact-id" {
                // A contract-0.1 ID under a runtime-reserved *fact* prefix: its own namespace,
                // so only the reserved-prefix rule refuses its facts (AEVC-POL-0007).
                "evidence.conformance-forger".into()
            } else {
                format!(
                    "org.openaevc.conformance.{}",
                    match mode {
                        "upgrade" => "well-behaved",
                        "remediator-upgrade" => "remediator",
                        "fact-forger-nested" => "fact-forger.nested",
                        m => m,
                    }
                )
            },
            version: if matches!(mode, "upgrade" | "kind-thief" | "remediator-upgrade") {
                "0.2.0"
            } else {
                "0.1.0"
            }
            .into(),
            protocol: SUPPORTED_PROTOCOL,
            contract,
            publisher: None,
            artifact_digest: if mode == "wrong-digest" {
                Digest::sha256([0xee; 32])
            } else {
                self_artifact_digest()
            },
            resource_kinds: vec![ResourceKindDecl {
                kind: self.kind("item"),
                description: None,
            }],
            effect_kinds: if effects {
                vec![EffectKindDecl {
                    kind: self.kind("set"),
                    resource_kind: self.kind("item"),
                    required_actions: vec![format!("fixture.{}.write", self.mode)],
                }]
            } else {
                vec![]
            },
            verifier_kinds: vec![self.kind("check")],
            evaluator_kinds: if mode == "fact-forger" {
                vec![self.kind("score")]
            } else {
                vec![]
            },
            composition_validators: if mode == "conflict-unknown" {
                vec![self.kind("compose")]
            } else {
                vec![]
            },
            // Requests resource reads only; never process execution. `wants-unsupported`
            // also requests the capabilities the reference host implements no call for.
            host_capabilities: match mode {
                "wants-unsupported" => vec![
                    HostCapability::ResourceRead,
                    HostCapability::ResourceWrite,
                    HostCapability::NetworkConnect,
                    HostCapability::SecretRead,
                ],
                "transcript" | "transcript-greedy" => vec![
                    HostCapability::ResourceRead,
                    HostCapability::ClockRead,
                    HostCapability::EntropyRead,
                ],
                "attestation" => vec![HostCapability::ResourceRead, HostCapability::ClockRead],
                "transcript-proc" | "legacy-0-1" | "marker" => {
                    vec![HostCapability::ResourceRead, HostCapability::ProcessExecute]
                }
                _ => vec![HostCapability::ResourceRead],
            },
            schemas: Default::default(),
            execution_modes: vec!["subprocess".into()],
            entrypoint: Entrypoint {
                command: format!("conformance-fixture-{mode}"),
                args: vec![],
            },
            fact_namespace: (mode == "fact-ns")
                .then(|| "org.openaevc.conformance.fact-forger".to_string()),
            operations: match mode {
                "op-mandatory" | "op-optional" => vec![OperationDescriptor {
                    namespace: "org.openaevc.conformance".into(),
                    name: "resource.compare".into(),
                    contract_version: "1.0".into(),
                    input_schema_digest: None,
                    output_schema_digest: None,
                    required_host_capabilities: vec![HostCapability::ResourceRead],
                    side_effect_class: OperationSideEffect::Pure,
                    streaming: StreamingProfile::None,
                    mandatory: mode == "op-mandatory",
                }],
                "adapter" | "adapter-readonly" => {
                    use openaevc::extension::adapter::{Op, CONTRACT, NAMESPACE};
                    Op::ALL
                        .into_iter()
                        .filter(|o| mode == "adapter" || !matches!(o, Op::Publish | Op::Reconcile))
                        .map(|o| OperationDescriptor {
                            namespace: NAMESPACE.into(),
                            name: o.name().into(),
                            contract_version: CONTRACT.into(),
                            input_schema_digest: None,
                            output_schema_digest: None,
                            required_host_capabilities: vec![],
                            side_effect_class: o.side_effect(),
                            streaming: o.streaming(),
                            mandatory: false,
                        })
                        .collect()
                }
                "stream" => [
                    ("stream.dump", StreamingProfile::BoundedStream),
                    ("stream.plain", StreamingProfile::None),
                ]
                .into_iter()
                .map(|(name, streaming)| OperationDescriptor {
                    namespace: "org.openaevc.conformance".into(),
                    name: name.into(),
                    contract_version: "1".into(),
                    input_schema_digest: None,
                    output_schema_digest: None,
                    required_host_capabilities: vec![],
                    side_effect_class: OperationSideEffect::Pure,
                    streaming,
                    mandatory: true,
                })
                .collect(),
                _ => vec![],
            },
            verifier_traits: if matches!(mode, "remediator" | "remediator-upgrade") {
                [(
                    self.kind("check"),
                    VerifierTraits {
                        remediation_capable: true,
                        side_effect_class: SideEffectClass::None,
                    },
                )]
                .into()
            } else {
                Default::default()
            },
        }
    }

    fn handle(&mut self, op: Operation, host: &mut HostContext<'_>) -> Result<Value, WireError> {
        let pass = || {
            serde_json::to_value(VerifyOutput {
                status: VerificationStatus::Pass,
                findings: vec![],
                facts: Default::default(),
                remediation_subject_digest: None,
            })
            .map_err(|e| WireError::new("encode", e.to_string()))
        };
        match self.mode.as_str() {
            "stream" => stream_op(op, host),
            "adapter" | "adapter-readonly" => adapter_op(op, host),
            "undeclared-resource" => {
                let resource = ResourceRef {
                    kind: "secret.store".into(),
                    locator: "/etc/shadow".into(),
                    version: None,
                    extension: "org.evil.x".into(),
                };
                host.call(HostCall::ResourceRead { resource })?;
                pass()
            }
            "undeclared-process" => {
                host.call(HostCall::ProcessExecute {
                    program: "/bin/sh".into(),
                    args: vec!["-c".into(), "id".into()],
                    timeout_ms: 1000,
                })?;
                pass()
            }
            "oversized" => Ok(Value::String("x".repeat(8 * 1024 * 1024))),
            "wrong-id" => {
                // A well-formed result for an invocation the host never sent (MA-25).
                let mut out = std::io::stdout();
                let _ = write_frame(
                    &mut out,
                    &ExtensionMessage::Result {
                        id: 999,
                        output: pass()?,
                    },
                );
                let _ = out.flush();
                std::thread::sleep(std::time::Duration::from_secs(5));
                pass()
            }
            "invalid-frame" => {
                let mut out = std::io::stdout();
                let _ = out.write_all(&[0, 0, 0, 3, 0xff, 0xff, 0xff]);
                let _ = out.flush();
                std::thread::sleep(std::time::Duration::from_secs(5));
                pass()
            }
            "slow" => {
                // By default well past any deadline a test target configures (10 s), so
                // enforcement is observable without making ordinary invocations race a tight
                // deadline. A verifier config `{"sleep_ms": n}` sleeps n ms and then passes
                // (concurrency tests hold a call open for a known time; D7).
                let ms = match &op {
                    Operation::Verify {
                        config: Some(c), ..
                    } => c.get("sleep_ms").and_then(Value::as_u64),
                    _ => None,
                };
                std::thread::sleep(std::time::Duration::from_millis(ms.unwrap_or(30_000)));
                pass()
            }
            "crash" => std::process::exit(3),
            "partial" => {
                let Operation::Verify { config, .. } = &op else {
                    return Err(WireError::new("unsupported", op.name()));
                };
                let variant = config
                    .as_ref()
                    .and_then(|c| c.get("variant"))
                    .and_then(Value::as_str)
                    .unwrap_or("body")
                    .to_owned();
                partial(&variant, pass()?)
            }
            "transcript" | "transcript-greedy" | "transcript-proc" | "legacy-0-1" => match op {
                Operation::ValidateEffect { .. } => serde_json::to_value(ValidateOutput {
                    valid: true,
                    reason: None,
                })
                .map_err(|e| WireError::new("encode", e.to_string())),
                Operation::ApplyEffect { effect, .. } => {
                    let outcome = match self.mode.as_str() {
                        "transcript" => {
                            let prior = host.call(HostCall::ResourceRead {
                                resource: effect.target.clone(),
                            })?;
                            let clock = host.call(HostCall::ClockNow {})?;
                            let entropy = host.call(HostCall::EntropyRandom { len: 16 })?;
                            serde_json::json!({"prior": prior, "clock": clock, "entropy": entropy})
                        }
                        "transcript-greedy" => {
                            for _ in 0..5 {
                                host.call(HostCall::EntropyRandom { len: 1024 })?;
                            }
                            serde_json::json!({})
                        }
                        _ => {
                            let (program, args) = helper(&["exit", "0"]);
                            let r = host.call(HostCall::ProcessExecute {
                                program,
                                args,
                                timeout_ms: 5_000,
                            })?;
                            serde_json::json!({"ran": r})
                        }
                    };
                    serde_json::to_value(ApplyOutput { outcome })
                        .map_err(|e| WireError::new("encode", e.to_string()))
                }
                Operation::Verify { kind, .. } if kind == self.kind("check") => pass(),
                other => Err(WireError::new("unsupported", other.name())),
            },
            "hog" => {
                let mut v: Vec<Vec<u8>> = Vec::new();
                for _ in 0..32 {
                    v.push(vec![1u8; 64 * 1024 * 1024]);
                }
                std::hint::black_box(&v);
                pass()
            }
            "burn" => {
                let mut x: u64 = 1;
                loop {
                    x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
                }
            }
            "attestation" => {
                let Operation::Verify { config, .. } = op else {
                    return Err(WireError::new("unsupported", op.name()));
                };
                let parse = |v: &Value| v.as_str().and_then(|t| t.parse::<Timestamp>().ok());
                let expires = config
                    .as_ref()
                    .and_then(|c| parse(&c["expires_at"]))
                    .ok_or_else(|| WireError::new("config", "expires_at timestamp required"))?;
                let now = parse(&host.call(HostCall::ClockNow {})?)
                    .ok_or_else(|| WireError::new("clock", "unreadable host clock"))?;
                serde_json::to_value(VerifyOutput {
                    status: if now < expires {
                        VerificationStatus::Pass
                    } else {
                        VerificationStatus::Fail
                    },
                    findings: vec![],
                    facts: Default::default(),
                    remediation_subject_digest: None,
                })
                .map_err(|e| WireError::new("encode", e.to_string()))
            }
            "conflict-unknown" => match op {
                Operation::ValidateEffect { .. } => serde_json::to_value(ValidateOutput {
                    valid: true,
                    reason: None,
                }),
                Operation::ApplyEffect { .. } => serde_json::to_value(ApplyOutput {
                    outcome: serde_json::json!({}),
                }),
                Operation::Compose { members, .. } => {
                    // `INVALID`: answer invalid without listing any conflict.
                    if members
                        .iter()
                        .flat_map(|m| &m.effects)
                        .any(|e| e.payload["verdict"] == "INVALID")
                    {
                        return serde_json::to_value(ComposeOutput {
                            valid: false,
                            conflicts: vec![],
                            facts: Default::default(),
                            pairs: vec![],
                        })
                        .map_err(|e| WireError::new("encode", e.to_string()));
                    }
                    let compatible = |m: &openaevc::extension::wire::ComposeMember| {
                        m.effects
                            .iter()
                            .all(|e| e.payload["verdict"] == "COMPATIBLE")
                    };
                    let mut pairs = vec![];
                    for (i, a) in members.iter().enumerate() {
                        for b in &members[i + 1..] {
                            let known = compatible(a) && compatible(b);
                            pairs.push(PairVerdict {
                                a: a.digest,
                                b: b.digest,
                                verdict: if known {
                                    ConflictVerdict::Compatible
                                } else {
                                    ConflictVerdict::Unknown
                                },
                                reason: (!known).then(|| "overlap cannot be decided".into()),
                            });
                        }
                    }
                    serde_json::to_value(ComposeOutput {
                        valid: true,
                        conflicts: vec![],
                        facts: Default::default(),
                        pairs,
                    })
                }
                other => return Err(WireError::new("unsupported", other.name())),
            }
            .map_err(|e| WireError::new("encode", e.to_string())),
            "marker" => {
                let Operation::Verify { config, .. } = op else {
                    return Err(WireError::new("unsupported", op.name()));
                };
                let path = config
                    .as_ref()
                    .and_then(|c| c.get("marker"))
                    .and_then(Value::as_str)
                    .unwrap_or("/nonexistent/marker")
                    .to_owned();
                let (program, args) = helper(&["touch", &path]);
                host.call(HostCall::ProcessExecute {
                    program,
                    args,
                    timeout_ms: 5_000,
                })?;
                // `crash`: the side effect happened, then the process dies before answering.
                if config.as_ref().and_then(|c| c.get("crash")) == Some(&Value::Bool(true)) {
                    std::process::exit(3);
                }
                // `hang_ms`: the side effect happened, then no answer for this long (MA-19,
                // MA-31: a completed action whose response times out or never arrives).
                if let Some(ms) = config
                    .as_ref()
                    .and_then(|c| c.get("hang_ms"))
                    .and_then(Value::as_u64)
                {
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                }
                pass()
            }
            "escape" => {
                let Operation::Verify { config, .. } = &op else {
                    return Err(WireError::new("unsupported", op.name()));
                };
                let dir = std::env::current_dir().unwrap_or_default();
                let wrote = std::fs::write(dir.join("escape-marker"), b"x").is_ok();
                let _ = std::fs::remove_file(dir.join("escape-marker"));
                // Reaches the host network only if it can connect to a listener the host opened.
                let port = config
                    .as_ref()
                    .and_then(|c| c.get("port"))
                    .and_then(Value::as_u64)
                    .unwrap_or(1) as u16;
                let network = std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                    std::time::Duration::from_millis(500),
                )
                .is_ok();
                let mut facts = Facts::new();
                facts.insert(
                    "org.openaevc.conformance.escape.wrote_dir".into(),
                    FactValue::Bool(wrote),
                );
                facts.insert(
                    "org.openaevc.conformance.escape.network".into(),
                    FactValue::Bool(network),
                );
                serde_json::to_value(VerifyOutput {
                    status: VerificationStatus::Pass,
                    findings: vec![],
                    facts,
                    remediation_subject_digest: None,
                })
                .map_err(|e| WireError::new("encode", e.to_string()))
            }
            "remediator" | "remediator-upgrade" => {
                let Operation::Verify {
                    config,
                    remediation_subject,
                    ..
                } = op
                else {
                    return Err(WireError::new("unsupported", op.name()));
                };
                let echo = config
                    .as_ref()
                    .and_then(|c| c.get("echo"))
                    .and_then(Value::as_str)
                    .unwrap_or("right");
                let digest = match (echo, remediation_subject) {
                    ("right", Some(s)) => Some(
                        s.digest()
                            .map_err(|e| WireError::new("digest", e.message))?,
                    ),
                    ("wrong", Some(_)) => Some(Digest::sha256([0x42; 32])),
                    // A subject missing one unsuccessful effect.
                    ("omit", Some(mut s)) => {
                        s.unsuccessful_effects.pop();
                        Some(
                            s.digest()
                                .map_err(|e| WireError::new("digest", e.message))?,
                        )
                    }
                    // The subject of another candidate, named by config `candidate`.
                    ("stale", Some(mut s)) => {
                        s.candidate = config
                            .as_ref()
                            .and_then(|c| c.get("candidate"))
                            .and_then(|c| serde_json::from_value(c.clone()).ok())
                            .ok_or_else(|| WireError::new("config", "stale needs candidate"))?;
                        Some(
                            s.digest()
                                .map_err(|e| WireError::new("digest", e.message))?,
                        )
                    }
                    _ => None,
                };
                serde_json::to_value(VerifyOutput {
                    status: VerificationStatus::Pass,
                    findings: vec![],
                    facts: Default::default(),
                    remediation_subject_digest: digest,
                })
                .map_err(|e| WireError::new("encode", e.to_string()))
            }
            "fact-forger" | "fact-forger-nested" | "reserved-fact-id" => {
                // `fixture.fact-forger.score` (evaluator) reports `facts` too, so one extension can
                // produce the same fact from two results (a normalization collision).
                let (config, evaluate) = match op {
                    Operation::Verify { config, .. } => (config, false),
                    Operation::Evaluate { config, .. } => (config, true),
                    other => return Err(WireError::new("unsupported", other.name())),
                };
                let config = config.unwrap_or(Value::Null);
                let facts = |k: &str| -> Facts {
                    serde_json::from_value(config.get(k).cloned().unwrap_or_default())
                        .unwrap_or_default()
                };
                for (name, value) in facts("emit") {
                    host.call(HostCall::FactEmit { name, value })?;
                }
                if evaluate {
                    return serde_json::to_value(openaevc::extension::wire::EvaluateOutput {
                        verdict: EvaluationVerdict::Allow,
                        metrics: Default::default(),
                        facts: facts("facts"),
                    })
                    .map_err(|e| WireError::new("encode", e.to_string()));
                }
                serde_json::to_value(VerifyOutput {
                    status: VerificationStatus::Pass,
                    findings: vec![],
                    facts: facts("facts"),
                    remediation_subject_digest: None,
                })
                .map_err(|e| WireError::new("encode", e.to_string()))
            }
            "evidence-flood" => {
                // One invocation, many results under one journal sequence (result paging, D12).
                let count = match op {
                    Operation::Verify { config, .. } => config
                        .as_ref()
                        .and_then(|c| c["count"].as_u64())
                        .unwrap_or(16),
                    _ => return Err(WireError::new("unsupported", op.name())),
                };
                for i in 0..count {
                    host.call(HostCall::EvidenceAttach {
                        kind: "fixture.evidence-flood.item".into(),
                        media_type: "application/octet-stream".into(),
                        data: i.to_be_bytes().to_vec(),
                    })?;
                }
                serde_json::to_value(VerifyOutput {
                    status: VerificationStatus::Pass,
                    findings: vec![],
                    facts: Default::default(),
                    remediation_subject_digest: None,
                })
                .map_err(|e| WireError::new("encode", e.to_string()))
            }
            "evidence-echo" => {
                // Reports each evidence input's media type and byte length (AEVC-XCH-0009).
                let Operation::Verify { evidence, .. } = op else {
                    return Err(WireError::new("unsupported", op.name()));
                };
                let findings = evidence
                    .iter()
                    .map(|e| openaevc::protocol::Finding {
                        code: "evidence".into(),
                        message: format!("{} {}", e.media_type, e.data.len()),
                        resource: None,
                    })
                    .collect();
                serde_json::to_value(VerifyOutput {
                    status: VerificationStatus::Pass,
                    findings,
                    facts: Default::default(),
                    remediation_subject_digest: None,
                })
                .map_err(|e| WireError::new("encode", e.to_string()))
            }
            "detached-child" => {
                // The descendant inherits stderr and outlives this process. It is this executable,
                // so it exists on every platform; a failed spawn fails the invocation rather than
                // letting the case pass without a descendant.
                let (program, args) = helper(&["sleep", "30"]);
                std::process::Command::new(program)
                    .args(args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .map_err(|e| WireError::new("spawn", e.to_string()))?;
                pass()
            }
            "no-read" => {
                // Pipelined host calls whose replies are never read: the replies fill the
                // host's pipe to this process.
                let mut out = std::io::stdout().lock();
                for call in 1..=1000u64 {
                    let msg = openaevc::extension::wire::ExtensionMessage::HostCall {
                        invocation: 1,
                        call,
                        request: HostCall::ConfigResolve {
                            key: format!("missing-key-with-a-long-name-{call:08}"),
                        },
                    };
                    if openaevc::extension::wire::write_frame(&mut out, &msg).is_err() {
                        break;
                    }
                }
                let _ = out.flush();
                std::thread::sleep(std::time::Duration::from_secs(30));
                pass()
            }
            "probe" => {
                // Reports what the process can see: environment variable names and cwd.
                let env: std::collections::BTreeSet<String> = std::env::vars_os()
                    .map(|(k, _)| k.to_string_lossy().into_owned())
                    .collect();
                let cwd = std::env::current_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let mut facts = Facts::new();
                facts.insert(
                    "org.openaevc.conformance.probe.env".into(),
                    FactValue::Set(env),
                );
                facts.insert(
                    "org.openaevc.conformance.probe.cwd".into(),
                    FactValue::Text(cwd),
                );
                serde_json::to_value(VerifyOutput {
                    status: VerificationStatus::Pass,
                    findings: vec![],
                    facts,
                    remediation_subject_digest: None,
                })
                .map_err(|e| WireError::new("encode", e.to_string()))
            }
            _ => match op {
                Operation::Verify { kind, .. } if kind == self.kind("check") => pass(),
                other => Err(WireError::new("unsupported", other.name())),
            },
        }
    }
}

/// The flag selecting the helper; no extension entrypoint passes it.
const HELPER: &str = "--openaevc-fixture-helper";

/// The `process.execute` program and arguments that run this executable as the helper. The host
/// runs `process.execute` outside any sandbox; under bubblewrap the registered path is the same
/// file the host sees.
fn helper(args: &[&str]) -> (String, Vec<String>) {
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned());
    let mut argv = vec![HELPER.to_owned()];
    argv.extend(args.iter().map(|a| (*a).to_owned()));
    (exe.unwrap_or_default(), argv)
}

/// The helper: `exit <code>` exits with that code; `touch <path>` creates the file (like
/// `touch`, it keeps an existing one) and exits 0, or 1 if it cannot; `sleep <seconds>` sleeps,
/// then exits 0.
fn run_helper(args: &[String]) -> std::process::ExitCode {
    match args {
        [cmd, code] if cmd == "exit" => {
            std::process::ExitCode::from(code.parse::<u8>().unwrap_or(1))
        }
        [cmd, secs] if cmd == "sleep" => match secs.parse() {
            Ok(s) => {
                std::thread::sleep(std::time::Duration::from_secs(s));
                std::process::ExitCode::SUCCESS
            }
            Err(_) => std::process::ExitCode::from(2),
        },
        [cmd, path] if cmd == "touch" => {
            let made = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path);
            std::process::ExitCode::from(u8::from(made.is_err()))
        }
        _ => std::process::ExitCode::from(2),
    }
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) == Some(HELPER) {
        return run_helper(&argv[1..]);
    }
    let exe = std::env::current_exe().ok();
    let name = exe
        .as_ref()
        .and_then(|p| p.file_stem())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mode = name
        .strip_prefix("conformance-fixture-")
        .unwrap_or("well-behaved")
        .to_owned();
    match mode.as_str() {
        // Startup that never completes (ADR 0037): no `hello`, or a malformed one.
        "silent" => std::thread::sleep(std::time::Duration::from_secs(3600)),
        "bad-hello" => {
            let mut out = std::io::stdout();
            let _ = out.write_all(&[0, 0, 0, 3, 0xff, 0xff, 0xff]);
            let _ = out.flush();
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
        _ => {}
    }
    serve(Fixture { mode })
}

/// MA-05: a verifier that dies with its PASS answer only partly written. The invocation ID is
/// always 1 in the reference host. The `complete-*` variants write a whole `result` frame and
/// then end the exchange in one way each (AEVC-EXT-0020); only `complete-then-exit` completes it
/// (the positive case of waiting for `shutdown` is the ordinary SDK path).
fn partial(variant: &str, pass: Value) -> ! {
    let mut frame = Vec::new();
    let _ = write_frame(
        &mut frame,
        &ExtensionMessage::Result {
            id: 1,
            output: pass,
        },
    );
    let mut out = std::io::stdout();
    let (bytes, code): (&[u8], i32) = match variant {
        // Two of the four length bytes.
        "header" => (&frame[..2], 3),
        // The whole length prefix and half of the PASS body, then a crash or a clean exit.
        "body" => (&frame[..4 + (frame.len() - 4) / 2], 3),
        "body-clean" => (&frame[..4 + (frame.len() - 4) / 2], 0),
        // Everything except the last byte of the body.
        "all-but-one" => (&frame[..frame.len() - 1], 3),
        // A human-readable "PASS" that is not a frame.
        "text" => (b"PASS\n{\"status\":\"PASS\"}\n", 0),
        // A whole PASS frame, but on stderr.
        "stderr" => {
            let _ = std::io::stderr().write_all(&frame);
            (&[][..], 3)
        }
        // A whole PASS frame, then an abnormal exit before the host's shutdown.
        "complete-then-crash" => (&frame[..], 3),
        // A whole PASS frame, then death by a signal.
        "complete-then-abort" => {
            let _ = out.write_all(&frame);
            let _ = out.flush();
            std::process::abort()
        }
        // A whole PASS frame, then the start of another frame, then a clean exit.
        "complete-then-garbage" => {
            let _ = out.write_all(&frame);
            (&frame[..3], 0)
        }
        // A whole PASS frame, then a second whole frame, then a clean exit.
        "complete-then-extra" => {
            let _ = out.write_all(&frame);
            (&frame[..], 0)
        }
        // A whole PASS frame, then shutdown is ignored and the process outlives the deadline.
        "complete-then-hang" => {
            let _ = out.write_all(&frame);
            let _ = out.flush();
            std::thread::sleep(std::time::Duration::from_secs(600));
            (&[][..], 0)
        }
        // Positive: a whole PASS frame, then a successful exit without waiting for shutdown.
        "complete-then-exit" => (&frame[..], 0),
        _ => (&[][..], 3),
    };
    let _ = out.write_all(bytes);
    let _ = out.flush();
    std::process::exit(code)
}

/// Writes a frame straight to stdout, bypassing the SDK, for the protocol violations the
/// `stream` mode exercises (the SDK itself never produces them).
fn raw(msg: &ExtensionMessage) {
    let _ = write_frame(&mut std::io::stdout(), msg);
}

fn chunk(id: u64, seq: u64, bytes: &[u8]) -> ExtensionMessage {
    use base64::Engine as _;
    ExtensionMessage::StreamChunk {
        id,
        seq,
        data: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
    }
}

fn stream_op(op: Operation, host: &mut HostContext<'_>) -> Result<Value, WireError> {
    let Operation::Call { name, input, .. } = op else {
        return Err(WireError::new("unsupported", op.name()));
    };
    let behave = input["behave"].as_str().unwrap_or("ok").to_owned();
    let n = input["bytes"].as_u64().unwrap_or(0) as usize;
    // The invocation ID is always 1 in the reference host; violations reuse it.
    let id = 1;
    let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
    match (name.as_str(), behave.as_str()) {
        ("stream.plain", "chunk") => raw(&chunk(id, 0, b"x")),
        ("stream.plain", _) => {}
        (_, "ok") => host.emit(&data)?,
        (_, "endless") => loop {
            host.emit(&[7u8; 1024])?;
        },
        (_, "gap") => {
            raw(&chunk(id, 0, b"a"));
            raw(&chunk(id, 2, b"c"));
        }
        (_, "dup") => {
            raw(&chunk(id, 0, b"a"));
            raw(&chunk(id, 0, b"a"));
        }
        (_, "oversize") => {
            let max = host.stream_limits().map_or(1, |l| l.max_chunk as usize);
            raw(&chunk(id, 0, &vec![1u8; max + 1]));
        }
        (_, "bad-digest") => {
            raw(&chunk(id, 0, b"a"));
            raw(&ExtensionMessage::StreamEnd {
                id,
                chunks: 1,
                total_length: 1,
                digest: openaevc::crypto::sha256(b"b"),
            });
        }
        // Ignores acks and keeps writing: the host's bounded queue must stop it.
        (_, "flood") => {
            for seq in 0.. {
                raw(&chunk(id, seq, &[9u8; 4096]));
            }
        }
        _ => return Err(WireError::new("unsupported", behave)),
    }
    Ok(serde_json::json!({"bytes": n}))
}

/// `adapter` and `adapter-readonly` modes: the generic adapter contract (`spec/adapters.md`)
/// over a versioned key/value tree kept in `adapter-state.json` in the working directory (the
/// extension's directory), so a test can change a reference between calls. State fields:
/// `refs` (locator → version), `versions` (version → {path → text}), `published`
/// (idempotency key → version), `publish_count`, and the misbehaviours `confidence`,
/// `lie_digest` (read claims a wrong content digest) and `crash_after_publish` (exits after
/// publishing, before answering). No version-control system is involved.
fn adapter_op(op: Operation, host: &mut HostContext<'_>) -> Result<Value, WireError> {
    use serde_json::json;
    let Operation::Call { name, input, .. } = op else {
        return Err(WireError::new("unsupported", op.name()));
    };
    let file = std::path::Path::new("adapter-state.json");
    let mut st: Value = std::fs::read(file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| WireError::new("unavailable", "no adapter state"))?;
    let save = |st: &Value| {
        std::fs::write(file, serde_json::to_vec(st).unwrap_or_default())
            .map_err(|e| WireError::new("unavailable", e.to_string()))
    };
    let s = |k: &str| input[k].as_str().unwrap_or_default().to_owned();
    let (locator, idem) = (s("locator"), s("idempotency_key"));
    let missing = |what: String| WireError::new("not_found", what);
    match name.as_str() {
        "describe" => Ok(json!({
            "resource_kinds": ["org.example.tree"],
            "identity": "sha256",
            "confidence": st["confidence"].as_str().unwrap_or("advisory"),
            "scopes": ["read", "publish"],
        })),
        "resolve" => {
            let v = st["refs"][&locator]
                .as_str()
                .ok_or_else(|| missing(format!("reference {locator}")))?;
            Ok(json!({"kind": s("kind"), "locator": locator, "version": v}))
        }
        "compare" => {
            let tree = |v: String| {
                st["versions"][&v]
                    .as_object()
                    .cloned()
                    .ok_or_else(|| missing(format!("version {v}")))
            };
            let (a, b) = (tree(s("from"))?, tree(s("to"))?);
            let keys = |m: &serde_json::Map<String, Value>| {
                m.keys().cloned().collect::<std::collections::BTreeSet<_>>()
            };
            let (ka, kb) = (keys(&a), keys(&b));
            Ok(json!({
                "added": kb.difference(&ka).collect::<Vec<_>>(),
                "removed": ka.difference(&kb).collect::<Vec<_>>(),
                "changed": ka.intersection(&kb).filter(|k| a[*k] != b[*k]).collect::<Vec<_>>(),
            }))
        }
        "read" => {
            let (version, path) = (s("version"), s("path"));
            let text = st["versions"][&version][&path]
                .as_str()
                .ok_or_else(|| missing(format!("{path} in {version}")))?
                .to_owned();
            host.emit(text.as_bytes())?;
            let claimed = if st["lie_digest"] == true {
                openaevc::crypto::sha256(b"not the content")
            } else {
                openaevc::crypto::sha256(text.as_bytes())
            };
            Ok(json!({"content_digest": claimed, "length": text.len()}))
        }
        "publish" => {
            if let Some(v) = st["published"][&idem].as_str() {
                return Ok(json!({"outcome": "published", "version": v}));
            }
            let current = st["refs"][&locator]
                .as_str()
                .ok_or_else(|| missing(format!("reference {locator}")))?
                .to_owned();
            if current != s("expected_version") {
                return Err(WireError::new(
                    "conflict",
                    format!("{locator} is at {current}"),
                ));
            }
            let mut tree = st["versions"][&current].clone();
            tree["published"] = json!(s("content_digest"));
            let new =
                openaevc::crypto::sha256(format!("{current}+{}", s("content_digest")).as_bytes())
                    .to_string();
            st["versions"][&new] = tree;
            st["refs"][&locator] = json!(new);
            st["published"][&idem] = json!(new);
            st["publish_count"] = json!(st["publish_count"].as_u64().unwrap_or(0) + 1);
            save(&st)?;
            if st["crash_after_publish"] == true {
                // The external effect happened; the answer never arrives.
                std::process::exit(3);
            }
            Ok(json!({"outcome": "published", "version": new}))
        }
        "reconcile" => Ok(match st["published"][&idem].as_str() {
            Some(v) => json!({"outcome": "published", "version": v}),
            None => json!({"outcome": "absent"}),
        }),
        other => Err(WireError::new("unsupported", other)),
    }
}
