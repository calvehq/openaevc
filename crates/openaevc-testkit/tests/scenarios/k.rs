//! Scenario K (plan §16.5); the case is `scenario.k`.

crate::in_process!("scenario.k");

/// The plan's 300 MiB workload, an explicit profile:
/// `OPENAEVC_SCENARIO_K_BYTES=314572800 cargo test -p openaevc-testkit --all-features --test scenarios k::large_300_mib -- --ignored --nocapture`.
/// It refuses to run at any other size, so it can never pass on a smaller workload.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "explicit profile: 300 MiB exchange (set OPENAEVC_SCENARIO_K_BYTES=314572800)"]
async fn large_300_mib() {
    assert_eq!(
        std::env::var("OPENAEVC_SCENARIO_K_BYTES").as_deref(),
        Ok("314572800"),
        "the 300 MiB profile needs OPENAEVC_SCENARIO_K_BYTES=314572800"
    );
    crate::common::scenario("scenario.k", true).await
}
