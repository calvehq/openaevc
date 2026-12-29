//! Controlled-clock lease renewal probe. The frozen v0.1.0 `full.recovery` case waits past the
//! admission-time lease expiry + 1 s, although its heartbeat renewed the lease. This runs the same
//! timing on a controlled clock: heartbeat 2 s after start, check at admission expiry + 1 s, then
//! past the renewed expiry. `compat_v01_clients` runs this exact file in the frozen v0.1.0 tree
//! too, as evidence for the owner-approved historical-client exception (identical source, both
//! runtimes must print the same `PROBE` line).
use openaevc::core::Clock;
use openaevc::protocol::*;
use openaevc_testkit::*;

fn state(h: &Harness, who: &Identity, ns: NamespaceId, exe: ExecutionId) -> ExecutionState {
    let e: Execution = serde_json::from_value(
        h.client(who, ns)
            .query(Query::GetExecution { execution: exe })
            .unwrap(),
    )
    .unwrap();
    e.state
}

#[test]
fn renewed_lease_outlives_the_admission_time_expiry() {
    let ext = Extensions::install();
    let h = Harness::with_extensions(&ext);
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    h.setup_kv(&root, ns, &ext);
    let pack = h.create_pack(&root, ns);
    let wu = h.add_work(&root, ns, pack);
    let (exe, lease) = h.start(&root, ns, pack, wu);
    let admission_expiry = lease.expires_at;
    let lease_ms = h.clock.now().millis_until(admission_expiry) as i64;
    h.clock.advance_millis(2_000);
    h.client(&root, ns)
        .cmd(Command::HeartbeatExecution {
            execution: exe,
            lease: lease.id,
            generation: lease.generation,
        })
        .unwrap();
    // The frozen case's check point: admission-time expiry + 1 s (renewed expiry is +2 s).
    h.clock.advance_millis(lease_ms - 2_000 + 1_000);
    h.rt.tick().unwrap();
    let at_frozen_check = state(&h, &root, ns, exe);
    // Past the renewed expiry.
    h.clock.advance_millis(1_001);
    h.rt.tick().unwrap();
    let past_renewed = state(&h, &root, ns, exe);
    println!(
        "PROBE lease_ms={lease_ms} at_admission_expiry_plus_1s={at_frozen_check:?} past_renewed_expiry={past_renewed:?}"
    );
    assert_eq!(at_frozen_check, ExecutionState::Running);
    assert_eq!(past_renewed, ExecutionState::Lost);
}
