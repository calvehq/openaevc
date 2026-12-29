//! T1 (WASM) runner fixture (AEVC-EXT-0016): the ordinary extension protocol over the `aevc`
//! host imports. Behaviour per verify config `behave`:
//! `pass` (default), `spin` (loops forever: stopped by fuel and the deadline), `grow` (grows
//! linear memory past any limit), `read` (reads its target through `resource.read`),
//! `process` (asks for `process.execute`, which a WASM guest is never granted).
// FFI with the host imports is the only unsafe code; the extension logic is safe Rust.
#![allow(unsafe_code)]

use std::io::{BufReader, Read, Write};

use openaevc::extension::server::{serve_on, Extension, HostContext};
use openaevc::extension::wire::{ApplyOutput, HostCall, Operation, ValidateOutput, VerifyOutput, WireError};
use openaevc::protocol::*;
use serde_json::{json, Value};

#[link(wasm_import_module = "aevc")]
extern "C" {
    fn read(ptr: *mut u8, len: i32) -> i32;
    fn write(ptr: *const u8, len: i32) -> i32;
    fn artifact_digest(ptr: *mut u8) -> i32;
}

// No entropy source: built with `--cfg getrandom_backend="unsupported"` (see the testkit).

struct In;
impl Read for In {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = unsafe { read(buf.as_mut_ptr(), buf.len().min(i32::MAX as usize) as i32) };
        usize::try_from(n).map_err(|_| std::io::Error::other("cancelled"))
    }
}

struct Out;
impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = unsafe { write(buf.as_ptr(), buf.len().min(i32::MAX as usize) as i32) };
        usize::try_from(n).map_err(|_| std::io::Error::other("host stopped listening"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

const ID: &str = "org.openaevc.conformance.wasm";

struct Fixture;

impl Extension for Fixture {
    fn manifest(&self) -> ExtensionManifest {
        let mut d = [0u8; 32];
        unsafe { artifact_digest(d.as_mut_ptr()) };
        ExtensionManifest {
            id: ID.into(),
            version: "0.1.0".into(),
            protocol: SUPPORTED_PROTOCOL,
            contract: SUPPORTED_CONTRACT,
            publisher: None,
            artifact_digest: Digest::sha256(d),
            resource_kinds: vec![ResourceKindDecl {
                kind: "fixture.wasm.item".into(),
                description: None,
            }],
            effect_kinds: vec![EffectKindDecl {
                kind: "fixture.wasm.set".into(),
                resource_kind: "fixture.wasm.item".into(),
                required_actions: vec!["fixture.wasm.write".into()],
            }],
            verifier_kinds: vec!["fixture.wasm.check".into()],
            evaluator_kinds: vec![],
            composition_validators: vec![],
            host_capabilities: vec![HostCapability::ResourceRead, HostCapability::ProcessExecute],
            schemas: Default::default(),
            execution_modes: vec!["wasm".into()],
            entrypoint: Entrypoint {
                command: "conformance-fixture-wasm.wasm".into(),
                args: vec![],
            },
            fact_namespace: None,
            operations: vec![],
            verifier_traits: Default::default(),
        }
    }

    fn handle(&mut self, op: Operation, host: &mut HostContext<'_>) -> Result<Value, WireError> {
        let enc = |v: Result<Value, serde_json::Error>| v.map_err(|e| WireError::new("encode", e.to_string()));
        match op {
            Operation::ValidateEffect { .. } => enc(serde_json::to_value(ValidateOutput { valid: true, reason: None })),
            Operation::ApplyEffect { effect, .. } => {
                let prior = host.call(HostCall::ResourceRead { resource: effect.target })?;
                enc(serde_json::to_value(ApplyOutput { outcome: json!({"prior": prior}) }))
            }
            Operation::Verify { config, .. } => {
                let behave = config.as_ref().and_then(|c| c["behave"].as_str()).unwrap_or("pass").to_owned();
                let mut findings = vec![];
                match behave.as_str() {
                    "spin" => {
                        let mut x: u64 = 1;
                        loop {
                            x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
                        }
                    }
                    "grow" => {
                        let mut hog: Vec<Vec<u8>> = vec![];
                        loop {
                            hog.push(vec![1u8; 8 * 1024 * 1024]);
                            std::hint::black_box(&hog);
                        }
                    }
                    "process" => {
                        host.call(HostCall::ProcessExecute { program: "/bin/true".into(), args: vec![], timeout_ms: 1000 })?;
                    }
                    "read" => {
                        let r = host.call(HostCall::ResourceRead {
                            resource: ResourceRef { kind: "fixture.wasm.item".into(), locator: "a".into(), version: None, extension: ID.into() },
                        })?;
                        findings.push(Finding { code: "read".into(), message: r.to_string(), resource: None });
                    }
                    _ => {}
                }
                enc(serde_json::to_value(VerifyOutput {
                    status: VerificationStatus::Pass,
                    findings,
                    facts: Default::default(),
                    remediation_subject_digest: None,
                }))
            }
            other => Err(WireError::new("unsupported", other.name())),
        }
    }
}

/// Guest entry point: serves the protocol until the host shuts the session down.
#[no_mangle]
pub extern "C" fn aevc_main() {
    let _ = serve_on(&mut Fixture, &mut BufReader::new(In), &mut Out);
}
