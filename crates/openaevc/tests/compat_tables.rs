//! The protocol-0.2 tables in `protocol::compat` are complete and exact: every field, command
//! and query that the current schema has and the frozen v0.1.0 schema
//! (`schemas/json/v0.1/openaevc.schema.json`, copied from tag v0.1.0) lacks is listed, and
//! nothing else (AEVC-VER-0005/0006). A protocol change that forgets the tables fails here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use openaevc::protocol::compat::*;
use openaevc::protocol::ObjectKind;
use serde_json::Value;

fn defs(rel: &str) -> serde_json::Map<String, Value> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../")
        .join(rel);
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    v["$defs"].as_object().unwrap().clone()
}

fn props(d: &Value) -> serde_json::Map<String, Value> {
    d.get("properties")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// Paths (from a body of type `name`) to fields present in `new` but not in `old`.
fn added(
    old: &serde_json::Map<String, Value>,
    new: &serde_json::Map<String, Value>,
    name: &str,
    path: Vec<String>,
    seen: &BTreeSet<String>,
    out: &mut BTreeSet<Vec<String>>,
) {
    if seen.contains(name) {
        return;
    }
    let mut seen = seen.clone();
    seen.insert(name.to_owned());
    let (n, o) = (&new[name], old.get(name).cloned().unwrap_or(Value::Null));
    let (np, op) = (props(n), props(&o));
    for f in np.keys().filter(|f| !op.contains_key(*f)) {
        let mut p = path.clone();
        p.push(f.clone());
        out.insert(p);
    }
    fn sub(
        old: &serde_json::Map<String, Value>,
        new: &serde_json::Map<String, Value>,
        x: &Value,
        path: &[String],
        seen: &BTreeSet<String>,
        out: &mut BTreeSet<Vec<String>>,
    ) {
        let Some(m) = x.as_object() else { return };
        if let Some(r) = m.get("$ref").and_then(Value::as_str) {
            added(
                old,
                new,
                r.rsplit('/').next().unwrap(),
                path.to_vec(),
                seen,
                out,
            );
        }
        for (k, v) in m {
            match k.as_str() {
                "items" => {
                    let mut p = path.to_vec();
                    p.push("*".into());
                    sub(old, new, v, &p, seen, out);
                }
                "anyOf" | "oneOf" | "allOf" => {
                    for i in v.as_array().into_iter().flatten() {
                        sub(old, new, i, path, seen, out);
                    }
                }
                _ => {}
            }
        }
    }
    for (f, v) in np.iter().filter(|(f, _)| op.contains_key(*f)) {
        let mut p = path.clone();
        p.push(f.clone());
        sub(old, new, v, &p, &seen, out);
    }
    for k in ["anyOf", "oneOf", "allOf"] {
        for i in n.get(k).and_then(Value::as_array).into_iter().flatten() {
            sub(old, new, i, &path, &seen, out);
        }
    }
}

/// Body type of each object kind in the schema.
fn body_type(kind: ObjectKind) -> String {
    match kind {
        ObjectKind::CapabilityGrant => "SignedGrant".into(),
        k => k
            .as_str()
            .split('_')
            .map(|p| p[..1].to_uppercase() + &p[1..])
            .collect(),
    }
}

#[test]
fn object_tables_match_the_schema_diff() {
    let (old, new) = (
        defs("schemas/json/v0.1/openaevc.schema.json"),
        defs("schemas/json/openaevc.schema.json"),
    );
    let mut derived = BTreeSet::new();
    for kind in ObjectKind::ALL {
        if OBJECT_KINDS_0_2.contains(kind) {
            continue;
        }
        let t = body_type(*kind);
        assert!(
            old.contains_key(&t),
            "v0.1 kind {kind:?} has no schema type {t}"
        );
        let mut out = BTreeSet::new();
        added(&old, &new, &t, vec![], &BTreeSet::new(), &mut out);
        derived.extend(
            out.into_iter()
                .map(|p| (kind.as_str().to_owned(), p.join("."))),
        );
    }
    let table: BTreeSet<_> = OBJECT_FIELDS_0_2
        .iter()
        .map(|(k, p)| (k.as_str().to_owned(), p.join(".")))
        .collect();
    assert_eq!(table, derived);
    // New kinds: exactly the kinds whose body type v0.1 did not define.
    for kind in ObjectKind::ALL {
        let known = old.contains_key(&body_type(*kind));
        assert_eq!(OBJECT_KINDS_0_2.contains(kind), !known, "{kind:?}");
    }
}

fn variants(d: &serde_json::Map<String, Value>, name: &str) -> BTreeMap<String, Value> {
    d[name]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                props(v)["type"]["const"].as_str().unwrap().to_owned(),
                v.clone(),
            )
        })
        .collect()
}

#[test]
fn request_tables_match_the_schema_diff() {
    let (old, new) = (
        defs("schemas/json/v0.1/openaevc.schema.json"),
        defs("schemas/json/openaevc.schema.json"),
    );
    for (name, kinds, fields) in [
        ("Command", COMMANDS_0_2, COMMAND_FIELDS_0_2),
        ("Query", QUERIES_0_2, QUERY_FIELDS_0_2),
    ] {
        let (o, n) = (variants(&old, name), variants(&new, name));
        assert!(
            o.keys().all(|k| n.contains_key(k)),
            "{name}: a v0.1 variant was removed"
        );
        let new_variants: BTreeSet<_> = n.keys().filter(|k| !o.contains_key(*k)).cloned().collect();
        let table: BTreeSet<_> = kinds.iter().map(|s| s.to_string()).collect();
        assert_eq!(table, new_variants, "{name} variants");
        let mut derived = BTreeSet::new();
        for (t, nv) in &n {
            let Some(ov) = o.get(t) else { continue };
            // Each variant as a pseudo-type, so nested additions are found like object fields.
            let (mut old, mut new) = (old.clone(), new.clone());
            old.insert("__variant".into(), ov.clone());
            new.insert("__variant".into(), nv.clone());
            let mut out = BTreeSet::new();
            added(&old, &new, "__variant", vec![], &BTreeSet::new(), &mut out);
            derived.extend(out.into_iter().map(|p| (t.clone(), p.join("."))));
        }
        let table: BTreeSet<_> = fields
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        assert_eq!(table, derived, "{name} fields");
    }
}
