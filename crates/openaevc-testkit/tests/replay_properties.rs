//! Replay window and request retention (plan §16.3; AEVC-AUTH-0005/0006/0008): property tests
//! on the controlled clock. Random sequences of fresh commands, clock advances, identical
//! replays (ambiguous acknowledgements), request-ID reuse with a different body, stale
//! `issued_at` and nonce reuse. The oracle is written from spec/authority.md:
//!
//! - an identical envelope returns its original receipt while its record must be retained
//!   (request-ID age ≤ R), whatever the freshness window (AUTH-0006 v0.2);
//! - beyond R the record MAY be pruned: the answer is the original receipt or `REPLAY_DETECTED`
//!   with `outcome_unknown`, never a second execution (AUTH-0008);
//! - a reused request ID with a different envelope, an `issued_at` outside the window, and a
//!   nonce reused within the window are `REPLAY_DETECTED` (AUTH-0005/0006/0008);
//! - every accepted command executed exactly once: the journal holds one `changepack.created`
//!   per distinct accepted request, however often it was resent.
//!
//! proptest shrinks failures; seeds persist in `replay_properties.proptest-regressions`.

use openaevc::protocol::*;
use openaevc_testkit::*;
use proptest::prelude::*;

/// Replay window W and retention R (R ≥ 2W, AUTH-0008), in ms.
const W: i64 = 300_000;
const R: i64 = 600_000;

#[derive(Debug, Clone)]
enum Step {
    Fresh,
    Advance(i64),
    Replay(usize),
    ReuseId(usize),
    StaleIssued,
    ReuseNonce(usize),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => Just(Step::Fresh),
        3 => prop_oneof![Just(1_000i64), Just(W - 7), Just(W + 11), Just(R + 13), 1i64..400_000]
            .prop_map(Step::Advance),
        3 => (0usize..32).prop_map(Step::Replay),
        1 => (0usize..32).prop_map(Step::ReuseId),
        1 => Just(Step::StaleIssued),
        1 => (0usize..32).prop_map(Step::ReuseNonce),
    ]
}

struct Sent {
    env: CommandEnvelope,
    receipt: Digest,
    at: i64,
}

fn created(h: &Harness, root: &Identity, ns: NamespaceId) -> usize {
    h.events(root, ns)
        .iter()
        .filter(|e| e["kind"] == "changepack.created")
        .count()
}

fn run(steps: &[Step]) -> Result<(), TestCaseError> {
    let h = Harness::with_config(|c| {
        c.replay_window_ms = W as u64;
        c.request_retention_ms = R as u64;
    });
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    let mut now = 0i64;
    let mut sent: Vec<Sent> = vec![];
    // Commands accepted that are not replayed later (a nonce reused outside the window).
    let mut extra = 0usize;
    let fresh_cmd = || Command::CreateChangePack {
        spec: PackSpec::default(),
    };
    for s in steps {
        match s {
            Step::Fresh => {
                let env = c.command_envelope(fresh_cmd());
                let r = h.rt.execute(env.clone());
                let r =
                    r.map_err(|e| TestCaseError::fail(format!("fresh command refused: {e}")))?;
                sent.push(Sent {
                    env,
                    receipt: r.receipt,
                    at: now,
                });
            }
            Step::Advance(ms) => {
                h.clock.advance_millis(*ms);
                now += ms;
            }
            Step::Replay(i) if !sent.is_empty() => {
                let x = &sent[i % sent.len()];
                let age = now - x.at;
                match h.rt.execute(x.env.clone()) {
                    Ok(r) => prop_assert_eq!(
                        r.receipt,
                        x.receipt,
                        "a replay returns the original receipt"
                    ),
                    Err(e) => {
                        prop_assert!(age > R, "refused within retention (age {} ms): {}", age, e);
                        prop_assert_eq!(e.code, ErrorCode::ReplayDetected);
                        prop_assert!(e.outcome_unknown, "beyond R the outcome is unknown: {}", e);
                    }
                }
            }
            Step::ReuseId(i) if !sent.is_empty() => {
                let x = &sent[i % sent.len()];
                let mut env = c.command_envelope(fresh_cmd());
                env.request_id = x.env.request_id;
                env.issued_at = x.env.issued_at;
                let env = c.resign(env);
                let e =
                    h.rt.execute(env)
                        .expect_err("a reused request ID with another envelope must be refused");
                prop_assert_eq!(e.code, ErrorCode::ReplayDetected, "{}", e);
            }
            Step::StaleIssued => {
                let mut env = c.command_envelope(fresh_cmd());
                env.issued_at = Timestamp::from_unix_nanos(
                    env.issued_at.unix_nanos() - i128::from(W + 1_000) * 1_000_000,
                );
                let env = c.resign(env);
                let e =
                    h.rt.execute(env)
                        .expect_err("an issued_at outside the window must be refused");
                prop_assert_eq!(e.code, ErrorCode::ReplayDetected, "{}", e);
            }
            Step::ReuseNonce(i) if !sent.is_empty() => {
                let x = &sent[i % sent.len()];
                let age = now - x.at;
                let mut env = c.command_envelope(fresh_cmd());
                env.nonce = x.env.nonce.clone();
                let env = c.resign(env);
                let r = h.rt.execute(env);
                if age <= W - 1_000 {
                    let e = r.expect_err("a nonce reused within the window must be refused");
                    prop_assert_eq!(e.code, ErrorCode::ReplayDetected, "{}", e);
                } else {
                    // Outside the window (with a 1 s margin either side of the boundary, which
                    // the spec does not pin) a reused nonce MAY be accepted as a new request.
                    match r {
                        Ok(_) => extra += 1,
                        Err(e) => prop_assert_eq!(e.code, ErrorCode::ReplayDetected, "{}", e),
                    }
                }
            }
            _ => {}
        }
    }
    prop_assert_eq!(
        created(&h, &root, ns),
        sent.len() + extra,
        "each accepted request executed exactly once"
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("AEVC_PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(96),
        ..ProptestConfig::default()
    })]
    #[test]
    fn replays_are_answered_once_within_retention_and_never_re_executed(
        steps in prop::collection::vec(step(), 1..28)
    ) {
        run(&steps)?;
    }
}
