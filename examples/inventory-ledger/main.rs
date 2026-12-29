//! `inventory-ledger`: a non-software domain extension (plan §16.5 Scenario O). Resources are
//! opaque stock-keeping units (`inv.sku`, locator = an opaque SKU code, never a path); the only
//! effect is `inv.adjust`, either a movement `{delta, reason}` or a cycle count `{count, reason}`
//! that sets the quantity on hand; the verifier `inv.conservation` checks that a candidate's
//! movements net to the declared `net` (default 0: stock only moves between SKUs); the
//! composition validator `inv.consistent-counts` refuses a Baseline whose members end with
//! different counted quantities for one SKU. Domain facts are emitted under the declared
//! `fact_namespace` `org.example.inventory` (contract 0.2).
//!
//! Stock is candidate-local, as reference-kv's preconditions are: a SKU starts at zero in each
//! candidate, so an outbound adjustment needs an inbound one earlier in the same candidate.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use openaevc::extension::server::{self_artifact_digest, serve, Extension, HostContext};
use openaevc::extension::wire::{
    ApplyOutput, ComposeMember, ComposeOutput, CompositionConflict, Operation, ValidateOutput,
    VerifyOutput, WireError,
};
use openaevc::protocol::*;
use serde_json::{json, Value};

const ID: &str = "org.example.inventory-ledger";
const FACTS: &str = "org.example.inventory";
const SKU: &str = "inv.sku";
const ADJUST: &str = "inv.adjust";
const MAX_DELTA: i64 = 1_000_000;

struct Ledger;

fn to_value<T: serde::Serialize>(v: T) -> Result<Value, WireError> {
    serde_json::to_value(v).map_err(|e| WireError::new("encode", e.to_string()))
}

/// A well-formed adjustment: a movement or a cycle count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Adjust {
    Delta(i64),
    Count(i64),
}

fn adjust(e: &Value) -> Result<Adjust, String> {
    match e.get("reason").and_then(Value::as_str) {
        Some(r) if !r.is_empty() && r.len() <= 256 => {}
        _ => return Err("inv.adjust needs a reason of 1..=256 bytes".into()),
    }
    match (e.get("delta"), e.get("count")) {
        (Some(d), None) => match d.as_i64() {
            Some(d) if d != 0 && d.abs() <= MAX_DELTA => Ok(Adjust::Delta(d)),
            _ => Err(format!(
                "delta must be a non-zero integer of size at most {MAX_DELTA}"
            )),
        },
        (None, Some(c)) => match c.as_i64() {
            Some(c) if (0..=MAX_DELTA).contains(&c) => Ok(Adjust::Count(c)),
            _ => Err(format!("count must be an integer in 0..={MAX_DELTA}")),
        },
        _ => Err("inv.adjust needs exactly one of delta or count".into()),
    }
}

/// Quantity on hand per SKU after `effects`, and whether it was counted.
fn on_hand<'a>(
    effects: impl IntoIterator<Item = &'a AppliedEffect>,
) -> BTreeMap<String, (i64, bool)> {
    let mut m: BTreeMap<String, (i64, bool)> = BTreeMap::new();
    for e in effects {
        if e.kind == ADJUST {
            let q = m.entry(e.target.locator.clone()).or_default();
            match adjust(&e.payload) {
                Ok(Adjust::Delta(d)) => q.0 += d,
                Ok(Adjust::Count(c)) => *q = (c, true),
                Err(_) => {}
            }
        }
    }
    m
}

fn validate(effect: &EffectProposal, prior: &[AppliedEffect]) -> Result<i64, String> {
    if effect.kind != ADJUST || effect.target.kind != SKU {
        return Err(format!("only {ADJUST} on {SKU} is supported"));
    }
    let sku = &effect.target.locator;
    if sku.is_empty()
        || sku.len() > 64
        || !sku.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err("a SKU is an opaque code of 1..=64 ASCII letters, digits or '-'".into());
    }
    let before = on_hand(prior).get(sku).map_or(0, |q| q.0);
    let now = match adjust(&effect.payload)? {
        Adjust::Delta(d) => before + d,
        Adjust::Count(c) => c,
    };
    if now < 0 {
        return Err(format!("{sku} would go below zero ({now})"));
    }
    Ok(now)
}

fn conservation(effects: &[AppliedEffect], config: &Value) -> Result<VerifyOutput, WireError> {
    let net = match config.get("net") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| WireError::new("invalid_config", "net must be an integer"))?,
    };
    let moves: Vec<i64> = effects
        .iter()
        .filter(|e| e.kind == ADJUST)
        .filter_map(|e| match adjust(&e.payload) {
            Ok(Adjust::Delta(d)) => Some(d),
            _ => None,
        })
        .collect();
    let total: i64 = moves.iter().sum();
    let stock = on_hand(effects);
    let mut facts = Facts::new();
    facts.insert(format!("{FACTS}.net_delta"), FactValue::Int(total));
    facts.insert(
        format!("{FACTS}.movements"),
        FactValue::Int(moves.len() as i64),
    );
    facts.insert(format!("{FACTS}.skus"), FactValue::Int(stock.len() as i64));
    facts.insert(
        format!("{FACTS}.counted_skus"),
        FactValue::Int(stock.values().filter(|q| q.1).count() as i64),
    );
    let ok = total == net;
    Ok(VerifyOutput {
        status: if ok {
            VerificationStatus::Pass
        } else {
            VerificationStatus::Fail
        },
        findings: if ok {
            vec![]
        } else {
            vec![Finding {
                code: "not_conserved".into(),
                message: format!("adjustments net {total}, expected {net}"),
                resource: None,
            }]
        },
        facts,
        remediation_subject_digest: None,
    })
}

/// Members that counted one SKU must end with the same counted quantity: two Baselines members
/// disagreeing about a physical count cannot both be the state of record.
fn compose(members: &[ComposeMember]) -> ComposeOutput {
    let mut counted: BTreeMap<String, Vec<(Digest, i64)>> = BTreeMap::new();
    for m in members {
        for (sku, (q, was_counted)) in on_hand(&m.effects) {
            if was_counted {
                counted.entry(sku).or_default().push((m.digest, q));
            }
        }
    }
    let mut conflicts = vec![];
    for (sku, by) in counted {
        for (i, (a, qa)) in by.iter().enumerate() {
            for (b, qb) in &by[i + 1..] {
                if qa != qb {
                    conflicts.push(CompositionConflict {
                        a: *a,
                        b: *b,
                        reason: format!("{sku}: counted {qa} vs {qb}"),
                    });
                }
            }
        }
    }
    ComposeOutput {
        valid: conflicts.is_empty(),
        conflicts,
        facts: Facts::new(),
        pairs: vec![],
    }
}

impl Extension for Ledger {
    fn manifest(&self) -> ExtensionManifest {
        ExtensionManifest {
            id: ID.into(),
            version: "0.1.0".into(),
            protocol: SUPPORTED_PROTOCOL,
            contract: SUPPORTED_CONTRACT,
            publisher: None,
            artifact_digest: self_artifact_digest(),
            resource_kinds: vec![ResourceKindDecl {
                kind: SKU.into(),
                description: Some("A stock-keeping unit; the locator is an opaque SKU code".into()),
            }],
            effect_kinds: vec![EffectKindDecl {
                kind: ADJUST.into(),
                resource_kind: SKU.into(),
                required_actions: vec!["inv.write".into()],
            }],
            verifier_kinds: vec!["inv.conservation".into()],
            evaluator_kinds: vec![],
            composition_validators: vec!["inv.consistent-counts".into()],
            host_capabilities: vec![],
            schemas: Default::default(),
            execution_modes: vec!["subprocess".into()],
            entrypoint: Entrypoint {
                command: "openaevc-example-inventory-ledger".into(),
                args: vec![],
            },
            fact_namespace: Some(FACTS.into()),
            operations: vec![],
            verifier_traits: Default::default(),
        }
    }

    fn handle(&mut self, op: Operation, _host: &mut HostContext<'_>) -> Result<Value, WireError> {
        match op {
            Operation::ValidateEffect { effect, prior } => {
                let r = validate(&effect, &prior);
                to_value(ValidateOutput {
                    valid: r.is_ok(),
                    reason: r.err(),
                })
            }
            Operation::ApplyEffect { effect, prior } => {
                let now =
                    validate(&effect, &prior).map_err(|m| WireError::new("invalid_effect", m))?;
                to_value(ApplyOutput {
                    outcome: json!({"sku": effect.target.locator, "on_hand": now}),
                })
            }
            Operation::Verify {
                kind,
                config,
                effects,
                ..
            } if kind == "inv.conservation" => {
                to_value(conservation(&effects, &config.unwrap_or(Value::Null))?)
            }
            Operation::Compose {
                validator, members, ..
            } if validator == "inv.consistent-counts" => to_value(compose(&members)),
            other => Err(WireError::new(
                "unsupported",
                format!("{} is not supported for this kind", other.name()),
            )),
        }
    }
}

fn main() -> std::process::ExitCode {
    serve(Ledger)
}
