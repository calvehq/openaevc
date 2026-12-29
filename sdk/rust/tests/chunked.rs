//! Rust SDK chunk helpers against a real runtime: staged upload, verified download, and a
//! substituted manifest refused.

use std::sync::Arc;

use openaevc::protocol::*;
use openaevc_sdk::{chunked, EmbeddedClient, Session};
use openaevc_testkit::{Harness, Identity};

#[tokio::test(flavor = "multi_thread")]
async fn upload_then_download_round_trips_and_verifies() {
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let session =
        Session::new(root.signer(), root.id(), Some(ns)).with_clock(Arc::new(h.clock.clone()));
    let c = EmbeddedClient::new(h.rt.clone(), session);
    let data: Vec<u8> = (0..3 * 65_536 + 5)
        .map(|i| ((i % 239) as u8) ^ ((i / 65_536) as u8))
        .collect();
    let m = chunked::upload(
        &c,
        |o, n| Ok(data[o as usize..o as usize + n].to_vec()),
        data.len() as u64,
        65_536,
        Some("application/x-test"),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    let got = chunked::download(&c, m, &mut out).await.unwrap();
    assert_eq!(got, openaevc::crypto::sha256(&data));
    assert_eq!(out, data);
    // A digest that is not a manifest is refused before anything is written.
    let first_chunk = chunked::blob_object(ns, root.id(), &data[..65_536])
        .unwrap()
        .digest();
    let e = chunked::download(&c, first_chunk, &mut Vec::new())
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument, "{e}");
}
