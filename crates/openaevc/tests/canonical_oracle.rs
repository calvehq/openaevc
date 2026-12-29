//! Step 7h, phase 4: spec-derived canonical-decoding cases with an independent validity oracle.
//!
//! `oracle` is a byte-level checker written from spec/canonical-encoding.md (AEVC-ENC-0001..0006)
//! that shares no code with `openaevc::canonical`. A generator builds CBOR item trees, plants
//! defects of every class the spec names, and serializes them with its own writer:
//! - non-shortest arguments, indefinite lengths;
//! - unsorted and duplicate map keys, non-text keys;
//! - floats, `null`, `undefined`, other simple values, tags, byte strings;
//! - integers beyond ±(2^53 − 1), invalid UTF-8;
//! - truncated input, trailing bytes, reserved additional-information values;
//! - excessive nesting.
//!
//! The property: `decode` accepts exactly the inputs the oracle accepts, decodes them to the
//! oracle's value, and re-encodes them to the same bytes. Coverage of every class is asserted.
//! Nesting is generated only well inside or well beyond the 128-level limit, because where the
//! count starts (a top-level scalar as level 0 or 1) is not specified.

use std::collections::BTreeMap;

use openaevc::canonical::{decode, encode};
use proptest::prelude::*;
use serde_json::Value;

const MAX_SAFE: u64 = (1 << 53) - 1;
const MAX_DEPTH: usize = 128;

// ---------------------------------------------------------------------------------------------
// The oracle (from the spec only).

struct P<'a> {
    b: &'a [u8],
    i: usize,
}

impl P<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], &'static str> {
        let end = self.i.checked_add(n).ok_or("length overflow")?;
        if end > self.b.len() {
            return Err("truncated");
        }
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }

    /// Header: (major type, argument). Arguments must be shortest; indefinite lengths and the
    /// reserved additional-information values are not canonical (ENC-0004/0005).
    fn head(&mut self) -> Result<(u8, u64), &'static str> {
        let ib = self.take(1)?[0];
        let (major, ai) = (ib >> 5, ib & 0x1f);
        let arg = match ai {
            0..=23 => u64::from(ai),
            24 => {
                let v = u64::from(self.take(1)?[0]);
                if v < 24 && major != 7 {
                    return Err("non-shortest argument");
                }
                v
            }
            25 => {
                let v = u64::from(u16::from_be_bytes(self.take(2)?.try_into().unwrap()));
                if v <= 0xff && major != 7 {
                    return Err("non-shortest argument");
                }
                v
            }
            26 => {
                let v = u64::from(u32::from_be_bytes(self.take(4)?.try_into().unwrap()));
                if v <= 0xffff && major != 7 {
                    return Err("non-shortest argument");
                }
                v
            }
            27 => {
                let v = u64::from_be_bytes(self.take(8)?.try_into().unwrap());
                if v <= 0xffff_ffff && major != 7 {
                    return Err("non-shortest argument");
                }
                v
            }
            31 => return Err("indefinite length"),
            _ => return Err("reserved additional information"),
        };
        if major == 7 {
            // Only `false` and `true` exist in the data model; floats, null, undefined and
            // every other simple value are excluded (ENC-0001).
            return match (ai, arg) {
                (20, _) | (21, _) => Ok((7, arg)),
                _ => Err("float, null, undefined or simple value"),
            };
        }
        Ok((major, arg))
    }

    fn item(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > MAX_DEPTH {
            return Err("nesting too deep");
        }
        let (major, arg) = self.head()?;
        Ok(match major {
            0 if arg <= MAX_SAFE => Value::from(arg),
            1 if arg < MAX_SAFE => Value::from(-1 - arg as i64),
            0 | 1 => return Err("integer outside ±(2^53 − 1)"),
            2 => return Err("byte string"),
            3 => Value::String(
                std::str::from_utf8(self.take(arg as usize)?)
                    .map_err(|_| "invalid UTF-8")?
                    .to_owned(),
            ),
            4 => Value::Array(
                (0..arg)
                    .map(|_| self.item(depth + 1))
                    .collect::<Result<_, _>>()?,
            ),
            5 => {
                let mut m = serde_json::Map::new();
                let mut last: Option<Vec<u8>> = None;
                for _ in 0..arg {
                    let start = self.i;
                    let k = match self.item(depth + 1)? {
                        Value::String(s) => s,
                        _ => return Err("non-text map key"),
                    };
                    let enc = self.b[start..self.i].to_vec();
                    match &last {
                        Some(prev) if enc == *prev => return Err("duplicate map key"),
                        Some(prev) if enc < *prev => return Err("unsorted map keys"),
                        _ => {}
                    }
                    last = Some(enc);
                    let v = self.item(depth + 1)?;
                    m.insert(k, v);
                }
                Value::Object(m)
            }
            6 => return Err("tag"),
            7 => Value::Bool(arg == 21),
            _ => unreachable!(),
        })
    }
}

fn oracle(b: &[u8]) -> Result<Value, &'static str> {
    let mut p = P { b, i: 0 };
    let v = p.item(0)?;
    if p.i != b.len() {
        return Err("trailing bytes");
    }
    Ok(v)
}

// ---------------------------------------------------------------------------------------------
// The generator: item trees with planted defects, and an independent writer.

#[derive(Clone, Debug)]
enum Item {
    Uint(u64),
    Neg(u64), // the CBOR argument: value is -1 - n
    Text(Vec<u8>),
    Array(Vec<Item>),
    /// Entries in the given order (the writer does not sort: unsorted keys are a defect class).
    Map(Vec<(Item, Item)>),
    Bool(bool),
    /// Raw defects.
    Simple(u8),
    Float16,
    Tag(Box<Item>),
    Bytes(Vec<u8>),
    /// The child written with a non-shortest argument, or with an indefinite length.
    Wide(Box<Item>),
    Indefinite(Box<Item>),
    Raw(Vec<u8>),
}

/// A header with the shortest argument, or (`wide`) one width class wider. An argument that
/// already needs eight bytes cannot be widened and stays shortest (the oracle decides).
fn head(out: &mut Vec<u8>, major: u8, arg: u64, wide: bool) {
    let m = major << 5;
    let shortest = match arg {
        0..=23 => 0,
        24..=0xff => 1,
        0x100..=0xffff => 2,
        0x1_0000..=0xffff_ffff => 4,
        _ => 8,
    };
    let w = match (wide, shortest) {
        (true, 0) => 1,
        (true, 1) => 2,
        (true, 2) => 4,
        (true, _) => 8,
        (false, w) => w,
    };
    match w {
        0 => out.push(m | arg as u8),
        1 => out.extend([m | 24, arg as u8]),
        2 => {
            out.push(m | 25);
            out.extend((arg as u16).to_be_bytes());
        }
        4 => {
            out.push(m | 26);
            out.extend((arg as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(arg.to_be_bytes());
        }
    }
}

fn write(it: &Item, out: &mut Vec<u8>, wide: bool) {
    match it {
        Item::Uint(n) => head(out, 0, *n, wide),
        Item::Neg(n) => head(out, 1, *n, wide),
        Item::Text(t) => {
            head(out, 3, t.len() as u64, wide);
            out.extend(t);
        }
        Item::Bytes(t) => {
            head(out, 2, t.len() as u64, wide);
            out.extend(t);
        }
        Item::Array(xs) => {
            head(out, 4, xs.len() as u64, wide);
            xs.iter().for_each(|x| write(x, out, false));
        }
        Item::Map(es) => {
            head(out, 5, es.len() as u64, wide);
            for (k, v) in es {
                write(k, out, false);
                write(v, out, false);
            }
        }
        Item::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Item::Simple(s) => out.push(0xe0 | (s & 0x1f)),
        Item::Float16 => out.extend([0xf9, 0x3c, 0x00]),
        Item::Tag(x) => {
            out.push(0xc1);
            write(x, out, false);
        }
        Item::Wide(x) => write(x, out, true),
        Item::Indefinite(x) => match &**x {
            Item::Array(xs) => {
                out.push(0x9f);
                xs.iter().for_each(|x| write(x, out, false));
                out.push(0xff);
            }
            Item::Map(es) => {
                out.push(0xbf);
                for (k, v) in es {
                    write(k, out, false);
                    write(v, out, false);
                }
                out.push(0xff);
            }
            Item::Text(t) => {
                out.extend([0x7f]);
                head(out, 3, t.len() as u64, false);
                out.extend(t);
                out.push(0xff);
            }
            other => write(other, out, false),
        },
        Item::Raw(b) => out.extend(b),
    }
}

fn text_key(s: &str) -> Item {
    Item::Text(s.as_bytes().to_vec())
}

/// Canonical key order: by encoded key bytes.
fn sorted(mut es: Vec<(Item, Item)>) -> Vec<(Item, Item)> {
    es.sort_by_key(|(k, _)| {
        let mut b = vec![];
        write(k, &mut b, false);
        b
    });
    es
}

fn arb_valid() -> impl Strategy<Value = Item> {
    let leaf = prop_oneof![
        prop_oneof![0..30u64, 20..300u64, 250..70_000u64, Just(MAX_SAFE)].prop_map(Item::Uint),
        prop_oneof![0..30u64, 250..70_000u64, Just(MAX_SAFE - 1)].prop_map(Item::Neg),
        "[a-z\u{e9}\u{4e2d}]{0,6}".prop_map(|s| Item::Text(s.into_bytes())),
        any::<bool>().prop_map(Item::Bool),
    ];
    leaf.prop_recursive(4, 40, 5, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Item::Array),
            prop::collection::btree_map("[a-z]{0,4}", inner, 0..5).prop_map(|m: BTreeMap<_, _>| {
                Item::Map(sorted(
                    m.into_iter().map(|(k, v)| (text_key(&k), v)).collect(),
                ))
            }),
        ]
    })
}

/// Plants one defect (or none) somewhere in the tree.
fn plant(it: Item, defect: u8, path: &[usize]) -> Item {
    // Descend along `path` into containers; plant at the node reached.
    if let Some((&i, rest)) = path.split_first() {
        match it {
            Item::Array(mut xs) if !xs.is_empty() => {
                let j = i % xs.len();
                let x = xs.remove(j);
                xs.insert(j, plant(x, defect, rest));
                return Item::Array(xs);
            }
            Item::Map(mut es) if !es.is_empty() => {
                let j = i % es.len();
                let (k, v) = es.remove(j);
                es.insert(j, (k, plant(v, defect, rest)));
                return Item::Map(es);
            }
            other => return plant(other, defect, &[]),
        }
    }
    match (defect, it) {
        (0, x) => x,
        (1, x) => Item::Wide(Box::new(x)),
        (2, x @ (Item::Array(_) | Item::Map(_) | Item::Text(_))) => Item::Indefinite(Box::new(x)),
        (3, Item::Map(es)) if es.len() >= 2 => Item::Map(es.into_iter().rev().collect()),
        (4, Item::Map(mut es)) if !es.is_empty() => {
            let d = es[0].clone();
            es.insert(1, d);
            Item::Map(es)
        }
        (5, _) => Item::Map(vec![(Item::Uint(1), Item::Uint(1))]),
        (6, _) => Item::Float16,
        (7, _) => Item::Simple(22), // null
        (8, _) => Item::Simple(23), // undefined
        (9, _) => Item::Simple(10),
        (10, x) => Item::Tag(Box::new(x)),
        (11, _) => Item::Bytes(vec![0, 1]),
        (12, _) => Item::Uint(MAX_SAFE + 1),
        (13, _) => Item::Neg(MAX_SAFE - 1 + 1),
        (14, _) => Item::Text(vec![b'a', 0xff]),
        (15, _) => Item::Text(vec![0xc3]), // a truncated UTF-8 sequence
        (16, _) => Item::Raw(vec![0x1c]),  // reserved additional information
        (17, _) => {
            // Nesting far beyond the limit.
            let mut x = Item::Uint(0);
            for _ in 0..(MAX_DEPTH + 40) {
                x = Item::Array(vec![x]);
            }
            x
        }
        (18, _) => {
            // Deep but well inside the limit: valid.
            let mut x = Item::Uint(0);
            for _ in 0..(MAX_DEPTH - 40) {
                x = Item::Array(vec![x]);
            }
            x
        }
        (_, x) => x,
    }
}

/// Whole-input defects: truncation and trailing bytes.
#[derive(Clone, Debug)]
enum Frame {
    Whole,
    Truncate(usize),
    Trailing(u8),
}

fn arb_case() -> impl Strategy<Value = (Item, Frame)> {
    (
        arb_valid(),
        0..19u8,
        prop::collection::vec(0..6usize, 0..4),
        prop_oneof![
            6 => Just(Frame::Whole),
            1 => (1..8usize).prop_map(Frame::Truncate),
            1 => any::<u8>().prop_map(Frame::Trailing),
        ],
    )
        .prop_map(|(it, d, path, f)| (plant(it, d, &path), f))
}

fn bytes_of(it: &Item, f: &Frame) -> Vec<u8> {
    let mut b = vec![];
    write(it, &mut b, false);
    match f {
        Frame::Whole => {}
        Frame::Truncate(n) => {
            let n = (*n).min(b.len());
            b.truncate(b.len() - n);
        }
        Frame::Trailing(x) => b.push(*x),
    }
    b
}

// ---------------------------------------------------------------------------------------------
// The properties.

/// The oracle itself agrees with the spec's own examples (hand-checked).
#[test]
fn oracle_agrees_with_hand_checked_examples() {
    let h = |s: &str| -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    assert_eq!(oracle(&h("17")), Ok(Value::from(23)));
    assert_eq!(oracle(&h("1818")), Ok(Value::from(24)));
    assert_eq!(oracle(&h("1817")), Err("non-shortest argument"));
    assert_eq!(oracle(&h("a2616101616202")).unwrap()["b"], 2);
    assert_eq!(oracle(&h("a2616201616101")), Err("unsorted map keys"));
    assert_eq!(oracle(&h("a2616101616102")), Err("duplicate map key"));
    // Shorter key first, then bytewise: "b" before "aa".
    assert!(oracle(&h("a261620162616102")).is_ok());
    assert_eq!(oracle(&h("a262616102616201")), Err("unsorted map keys"));
    assert_eq!(
        oracle(&h("f6")).unwrap_err(),
        "float, null, undefined or simple value"
    );
    assert_eq!(
        oracle(&h("1b0020000000000000")),
        Err("integer outside ±(2^53 − 1)")
    );
    assert_eq!(oracle(&h("1b001fffffffffffff")), Ok(Value::from(MAX_SAFE)));
    assert_eq!(
        oracle(&h("3b001ffffffffffffe")),
        Ok(Value::from(-(MAX_SAFE as i64)))
    );
    assert_eq!(
        oracle(&h("3b001fffffffffffff")),
        Err("integer outside ±(2^53 − 1)")
    );
    assert_eq!(oracle(&h("0000")), Err("trailing bytes"));
    assert_eq!(oracle(&h("")), Err("truncated"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]

    /// The codec accepts exactly what the oracle accepts, with the same value and bytes.
    #[test]
    fn decode_agrees_with_the_spec_oracle((it, f) in arb_case()) {
        let b = bytes_of(&it, &f);
        match (oracle(&b), decode(&b)) {
            (Ok(want), Ok(got)) => {
                prop_assert_eq!(&got, &want);
                prop_assert_eq!(encode(&got).unwrap(), b);
            }
            (Err(_), Err(_)) => {}
            (Ok(v), Err(e)) => prop_assert!(false, "valid by the spec, refused: {e:?}; {v}"),
            (Err(why), Ok(v)) => prop_assert!(false, "{why} by the spec, accepted as {v}"),
        }
    }
}

/// Every defect class is generated (coverage is asserted, not assumed).
#[test]
fn every_defect_class_is_generated() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut valid = 0;
    for _ in 0..4000 {
        let (it, f) = arb_case().new_tree(&mut runner).unwrap().current();
        match oracle(&bytes_of(&it, &f)) {
            Ok(_) => valid += 1,
            Err(e) => *seen.entry(e.to_owned()).or_default() += 1,
        }
    }
    for c in [
        "non-shortest argument",
        "indefinite length",
        "unsorted map keys",
        "duplicate map key",
        "non-text map key",
        "float, null, undefined or simple value",
        "tag",
        "byte string",
        "integer outside ±(2^53 − 1)",
        "invalid UTF-8",
        "truncated",
        "trailing bytes",
        "reserved additional information",
        "nesting too deep",
    ] {
        assert!(
            seen.get(c).copied().unwrap_or(0) > 0,
            "class {c} never generated: {seen:?}"
        );
    }
    assert!(valid > 500, "valid inputs too: {valid}; {seen:?}");
    println!("valid {valid}; invalid by class {seen:?}");
}

// ---------------------------------------------------------------------------------------------
// Typed cases: a signed object with omitted security fields, invalid lengths, malformed
// versions and unknown or empty optional fields. Every expectation is written from the spec
// (capabilities.md field table, AEVC-ENC-0003/0007, AEVC-ID-0001..0003, versioning.md SemVer),
// not from the types.

fn signed_grant_json() -> Value {
    use openaevc::core::{IdGeneratorExt as _, SequentialIds};
    use openaevc::protocol::{GrantBody, Timestamp};
    let ids = SequentialIds::new(7);
    let key = openaevc::crypto::SigningKey::from_seed([3; 32]);
    let body = GrantBody {
        id: ids.next(),
        namespace: ids.next(),
        issuer: ids.next(),
        subject: ids.next(),
        actions: ["changepack.*".to_owned()].into(),
        resources: vec![],
        constraints: Default::default(),
        not_before: Timestamp::from_unix_nanos(1_700_000_000_000_000_000),
        expires_at: Timestamp::from_unix_nanos(1_700_000_060_000_000_000),
        delegation_depth: 1,
        parent: None,
        nonce: "n1".into(),
    };
    serde_json::to_value(openaevc::authority::sign_grant(body, &key).unwrap()).unwrap()
}

#[test]
fn signed_grant_mutations_follow_the_spec() {
    use openaevc::canonical::from_canonical;
    use openaevc::protocol::{ProtocolVersion, SignedGrant};
    let base = signed_grant_json();
    let accepts = |v: &Value| from_canonical::<SignedGrant>(&encode(v).unwrap()).is_ok();
    assert!(accepts(&base), "the unmutated grant decodes");
    let with = |f: &dyn Fn(&mut Value)| {
        let mut v = base.clone();
        f(&mut v);
        v
    };
    let set = |path: &'static [&'static str], x: Value| {
        with(&move |v: &mut Value| {
            let (last, parents) = path.split_last().unwrap();
            let mut o = v;
            for p in parents {
                o = &mut o[*p];
            }
            o[*last] = x.clone();
        })
    };
    let id = base["body"]["id"].as_str().unwrap().to_owned();
    let digest = format!("sha256:{}", "ab".repeat(32));
    let mut cases: Vec<(String, Value, bool)> = vec![];
    // Omitted fields: every field the table defines without "for delegated grants" or a stated
    // default is required; the signature is (capabilities.md: body plus signature).
    for f in [
        "id",
        "namespace",
        "issuer",
        "subject",
        "actions",
        "not_before",
        "expires_at",
        "delegation_depth",
        "nonce",
    ] {
        cases.push((
            format!("body without {f}"),
            with(&|v: &mut Value| {
                v["body"].as_object_mut().unwrap().remove(f);
            }),
            false,
        ));
    }
    cases.push((
        "no signature".into(),
        with(&|v: &mut Value| {
            v.as_object_mut().unwrap().remove("signature");
        }),
        false,
    ));
    // Unknown fields (ENC-0007) and empty optional collections (ENC-0003).
    cases.push((
        "unknown body field".into(),
        set(&["body", "zz"], Value::from(1)),
        false,
    ));
    cases.push((
        "unknown top-level field".into(),
        set(&["zz"], Value::from(1)),
        false,
    ));
    cases.push((
        "empty constraints".into(),
        set(&["body", "constraints"], serde_json::json!({})),
        false,
    ));
    cases.push((
        "empty resources".into(),
        set(&["body", "resources"], serde_json::json!([])),
        false,
    ));
    // Identifiers (ID-0001/0002) and digests (ID-0003).
    cases.push((
        "uppercase id".into(),
        set(&["body", "id"], Value::from(id.to_uppercase())),
        false,
    ));
    cases.push((
        "id one character short".into(),
        set(&["body", "id"], Value::from(&id[..id.len() - 1])),
        false,
    ));
    cases.push((
        "id one character long".into(),
        set(&["body", "id"], Value::from(format!("{id}a"))),
        false,
    ));
    cases.push((
        "id with a wrong prefix".into(),
        set(&["body", "id"], Value::from(id.replacen("grt_", "cpk_", 1))),
        false,
    ));
    cases.push((
        "parent digest valid".into(),
        set(&["body", "parent"], Value::from(digest.clone())),
        true,
    ));
    cases.push((
        "parent digest uppercase".into(),
        set(
            &["body", "parent"],
            Value::from(digest.to_uppercase().replacen("SHA256", "sha256", 1)),
        ),
        false,
    ));
    cases.push((
        "parent digest short".into(),
        set(
            &["body", "parent"],
            Value::from(&digest[..digest.len() - 2]),
        ),
        false,
    ));
    cases.push((
        "parent digest unknown algorithm".into(),
        set(
            &["body", "parent"],
            Value::from(digest.replacen("sha256", "sha512", 1)),
        ),
        false,
    ));
    // Signature length: Ed25519 signatures are 64 bytes.
    let sig = base["signature"].clone();
    if let Some(s) = sig.as_str() {
        cases.push((
            "signature truncated".into(),
            set(&["signature"], Value::from(&s[..s.len() - 4])),
            false,
        ));
    }
    // Integers: depth beyond ±(2^53 − 1) (ENC-0002) cannot even be encoded; a negative depth
    // is outside "how many further levels".
    cases.push((
        "negative depth".into(),
        set(&["body", "delegation_depth"], Value::from(-1)),
        false,
    ));
    // Key order and whitespace never matter (ENC-0008): a reordered body is the same object.
    let reordered: serde_json::Map<String, Value> = base["body"]
        .as_object()
        .unwrap()
        .iter()
        .rev()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    cases.push((
        "reordered body".into(),
        set(&["body"], Value::Object(reordered)),
        true,
    ));
    let mut bad = vec![];
    for (why, v, valid) in &cases {
        if accepts(v) != *valid {
            bad.push(format!("{why}: expected valid={valid}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");

    // Versions are SemVer MAJOR.MINOR.PATCH (versioning.md); a well-formed but unsupported
    // version is refused by the runtime (AEVC-VER-0002, conformance `core`), not by parsing.
    for (s, valid) in [
        ("0.2.0", true),
        ("9.0.0", true),
        ("0.2", false),
        ("v0.2.0", false),
        ("0.02.0", false),
        ("0.2.0.0", false),
        ("0.2.-1", false),
        ("0.2.0-rc1", false),
        ("", false),
    ] {
        assert_eq!(s.parse::<ProtocolVersion>().is_ok(), valid, "version {s:?}");
    }
    println!("{} typed grant cases", cases.len());
}
