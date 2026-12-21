//! Plan §16.3 areas with pure entry points, one per leading byte: version negotiation, graph
//! cycle detection, the supersession/transition engine and extension-manifest negotiation. Each
//! checks an oracle, not only the absence of a panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use openaevc::core::graph::{closure, cycle_with_edge};
use openaevc::core::lifecycle::{
    check_execution_transition, check_pack_transition, execution_transition_allowed,
    pack_transition_allowed,
};
use openaevc::protocol::{ExecutionState, ExtensionManifest, PackState, ProtocolVersion};

const PACK: [PackState; 6] = [
    PackState::Open,
    PackState::Sealed,
    PackState::Qualified,
    PackState::Promoted,
    PackState::Abandoned,
    PackState::Quarantined,
];
const EXEC: [ExecutionState; 8] = [
    ExecutionState::Pending,
    ExecutionState::Admitted,
    ExecutionState::Starting,
    ExecutionState::Running,
    ExecutionState::Succeeded,
    ExecutionState::Failed,
    ExecutionState::Cancelled,
    ExecutionState::Lost,
];

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    match sel % 4 {
        // Versions: a parsed version prints back to itself; negotiation picks the highest
        // version inside both ranges (AEVC-VER-0003).
        0 => {
            if let Ok(s) = std::str::from_utf8(rest) {
                if let Ok(v) = s.parse::<ProtocolVersion>() {
                    assert_eq!(v.to_string().parse::<ProtocolVersion>().unwrap(), v);
                }
            }
            if rest.len() >= 12 {
                let v = |i: usize| {
                    let b = |j: usize| u32::from(rest[i + j] % 3);
                    ProtocolVersion::new(b(0), b(1), b(2))
                };
                let (a, b) = (
                    openaevc::protocol::VersionRange::new(v(0), v(3)),
                    openaevc::protocol::VersionRange::new(v(6), v(9)),
                );
                match a.negotiate(&b) {
                    Some(n) => assert!(a.contains(n) && b.contains(n) && n == a.max.min(b.max)),
                    None => assert!(a.min.max(b.min) > a.max.min(b.max)),
                }
            }
        }
        // Cycles: a reported cycle is a real closed walk through the new edge; none is reported
        // exactly when the new edge's head cannot reach its tail.
        1 => {
            let nodes: Vec<u8> = rest.iter().map(|b| b % 8).collect();
            let Some((pair, edges)) = nodes.split_first_chunk::<2>() else {
                return;
            };
            let new = (pair[0], pair[1]);
            let edges: Vec<(u8, u8)> = edges.chunks_exact(2).map(|c| (c[0], c[1])).collect();
            let reaches = new.0 == new.1 || closure(&edges, &new.1, false).contains(&new.0);
            match cycle_with_edge(&edges, new) {
                Some(c) => {
                    assert!(reaches);
                    assert_eq!((c.first(), c.last()), (Some(&new.0), Some(&new.0)));
                    assert_eq!(c.get(1), Some(&new.1));
                    for w in c[1..].windows(2) {
                        assert!(edges.contains(&(w[0], w[1])) || (w[0], w[1]) == new);
                    }
                }
                None => assert!(!reaches),
            }
        }
        // Transitions: the checked and the boolean engines agree, and terminal states are final.
        2 => {
            for w in rest.windows(2) {
                let (f, t) = (PACK[w[0] as usize % 6], PACK[w[1] as usize % 6]);
                assert_eq!(
                    check_pack_transition(f, t).is_ok(),
                    pack_transition_allowed(f, t)
                );
                assert!(!(f.is_terminal() && pack_transition_allowed(f, t)));
                let (f, t) = (EXEC[w[0] as usize % 8], EXEC[w[1] as usize % 8]);
                assert_eq!(
                    check_execution_transition(f, t).is_ok(),
                    execution_transition_allowed(f, t)
                );
                assert!(!(f.is_terminal() && execution_transition_allowed(f, t)));
            }
        }
        // Manifests: any decodable manifest is checked without panicking, and its canonical
        // form decodes to the same manifest.
        _ => {
            if let Ok(m) = serde_json::from_slice::<ExtensionManifest>(rest) {
                let _ = openaevc::extension::adapter::check_manifest(&m);
                let again: ExtensionManifest =
                    serde_json::from_value(serde_json::to_value(&m).unwrap()).unwrap();
                assert_eq!(again, m);
            }
        }
    }
});
