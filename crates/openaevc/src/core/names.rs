//! Namespaced name validation (spec/namespace.md §Names).
//!
//! A namespaced name is two or more dot-separated lowercase segments, optionally followed by
//! `/`-separated path segments: `kv.entry`, `org.example.kv/size`. Segments use `[a-z0-9]`
//! with inner `-`/`_`, and must start and end alphanumeric. Maximum length 128 bytes.

use crate::protocol::{err, ProtocolError};

pub const MAX_NAME_LEN: usize = 128;

fn segment_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
}

fn path_segment_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
}

pub fn is_namespaced(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return false;
    }
    let mut parts = name.split('/');
    let head = parts.next().unwrap_or_default();
    let dotted: Vec<&str> = head.split('.').collect();
    dotted.len() >= 2 && dotted.iter().all(|s| segment_ok(s)) && parts.all(path_segment_ok)
}

pub fn validate_namespaced(name: &str) -> Result<(), ProtocolError> {
    if is_namespaced(name) {
        Ok(())
    } else {
        Err(err::invalid(format!(
            "{name:?} is not a namespaced name (e.g. org.example.thing)"
        )))
    }
}

/// Validates every key of a metadata/extension map.
pub fn validate_keys<'a, V: 'a>(
    map: impl IntoIterator<Item = (&'a String, V)>,
) -> Result<(), ProtocolError> {
    map.into_iter()
        .try_for_each(|(k, _)| validate_namespaced(k))
}

/// Reverse-DNS extension identifier: a namespaced name without a path part.
pub fn validate_extension_id(id: &str) -> Result<(), ProtocolError> {
    if !id.contains('/') && is_namespaced(id) {
        Ok(())
    } else {
        Err(err::invalid(format!(
            "{id:?} is not a reverse-DNS extension id"
        )))
    }
}

/// SemVer 2.0 version (pre-release/build allowed).
pub fn validate_semver(v: &str) -> Result<(), ProtocolError> {
    let bad = || err::invalid(format!("{v:?} is not a SemVer version"));
    let core = v.split(['-', '+']).next().ok_or_else(bad)?;
    let rest = &v[core.len()..];
    let nums: Vec<&str> = core.split('.').collect();
    let num_ok = |n: &&str| {
        !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) && (*n == "0" || !n.starts_with('0'))
    };
    if nums.len() != 3 || !nums.iter().all(num_ok) {
        return Err(bad());
    }
    let tail_ok = rest.is_empty()
        || (rest.len() > 1
            && rest[1..]
                .split(['.', '+', '-'])
                .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric())));
    if !tail_ok {
        return Err(bad());
    }
    Ok(())
}

/// First segments under which only the runtime produces facts (AEVC-POL-0007).
pub const RESERVED_FACT_PREFIXES: &[&str] = &[
    "verification",
    "evaluation",
    "evidence",
    "candidate",
    "aevc",
];

/// The `aevc.` prefix is reserved for runtime-owned names: extension IDs, kinds and facts.
pub fn is_reserved(name: &str) -> bool {
    name.split(['.', '/']).next() == Some("aevc")
}

/// Fact name under a runtime-reserved prefix (AEVC-POL-0007).
pub fn is_reserved_fact(name: &str) -> bool {
    name.split(['.', '/'])
        .next()
        .is_some_and(|first| RESERVED_FACT_PREFIXES.contains(&first))
}

/// Segment-aware namespace match (AEVC-POL-0008): `name` equals `ns` or continues it after a
/// `.` or `/` boundary. Bytewise; `org.examplex` is not inside `org.example`.
pub fn in_namespace(ns: &str, name: &str) -> bool {
    name.strip_prefix(ns)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '/']))
}

/// Owner of a fact among registered extension IDs: the longest segment-boundary match
/// (AEVC-POL-0008), independent of registration order.
pub fn fact_owner<'a>(registry: impl IntoIterator<Item = &'a str>, name: &str) -> Option<&'a str> {
    registry
        .into_iter()
        .filter(|ns| in_namespace(ns, name))
        .max_by_key(|ns| ns.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_dotted_lowercase_names() {
        for ok in [
            "kv.entry",
            "org.example.kv/size",
            "verification.kv.expect.status",
            "a.b_c-d",
            "x1.y2",
        ] {
            assert!(validate_namespaced(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn rejects_unqualified_or_malformed_names() {
        for bad in [
            "kv",
            "",
            "Kv.entry",
            ".kv",
            "kv.",
            "kv..entry",
            "kv.entry/",
            "kv entry.x",
            "kv.-x",
            &"a.b".repeat(100),
        ] {
            assert!(validate_namespaced(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reverse_dns_extension_ids() {
        assert!(validate_extension_id("org.openaevc.reference.kv").is_ok());
        assert!(validate_extension_id("org.openaevc/kv").is_err());
        assert!(validate_extension_id("kv").is_err());
    }

    #[test]
    fn semver_versions() {
        assert!(validate_semver("1.2.3").is_ok());
        assert!(validate_semver("1.2.3-rc.1").is_ok());
        assert!(validate_semver("1.2").is_err());
        assert!(validate_semver("01.2.3").is_err());
    }

    #[test]
    fn fact_ownership_is_segment_aware_and_longest_wins() {
        let reg = ["org.example", "org.example.security", "org.examplex"];
        assert!(in_namespace("org.example", "org.example"));
        assert!(in_namespace("org.example", "org.example.a"));
        assert!(in_namespace("org.example", "org.example/a"));
        assert!(!in_namespace("org.example", "org.examplex.a"));
        assert_eq!(
            fact_owner(reg, "org.example.security.status"),
            Some("org.example.security")
        );
        assert_eq!(
            fact_owner(reg, "org.example.securityx"),
            Some("org.example")
        );
        assert_eq!(fact_owner(reg, "org.examplex.a"), Some("org.examplex"));
        assert_eq!(fact_owner(reg, "com.other.a"), None);
        // Order independent.
        let rev = ["org.example.security", "org.example"];
        assert_eq!(
            fact_owner(rev, "org.example.security.status"),
            Some("org.example.security")
        );
        for r in [
            "verification.x.status",
            "evaluation.x.verdict",
            "evidence.x.count",
            "candidate.effects.total",
            "aevc.x",
        ] {
            assert!(is_reserved_fact(r), "{r}");
        }
        assert!(!is_reserved_fact("verificationx.a"));
        assert!(is_reserved("aevc.runtime") && !is_reserved("aevcx.a"));
    }
}
