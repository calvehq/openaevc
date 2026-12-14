//! D9 `exchange.chunked*`: peak RSS while admitting a manifest is O(chunk_size), not O(content)
//! (AEVC-XCH-0006). Its own test binary, so no other test shares the process (Linux only:
//! reads and resets the RSS high-water mark through procfs).

#[cfg(target_os = "linux")]
#[test]
fn manifest_admission_peak_rss_is_bounded_by_the_chunk_size() {
    use openaevc::protocol::*;
    use openaevc_testkit::*;
    use serde_json::json;

    fn kib(field: &str) -> u64 {
        let s = std::fs::read_to_string("/proc/self/status").unwrap();
        s.lines()
            .find(|l| l.starts_with(field))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .unwrap()
    }

    const CS: usize = 1 << 20;
    const N: usize = 96;
    let h = Harness::new();
    let root = Identity::generate();
    let ns = h.create_namespace(&root);
    let c = h.client(&root, ns);
    let raw = |kind: ObjectKind, body: serde_json::Value| {
        let env = ObjectEnvelope {
            kind,
            protocol_version: openaevc::protocol::compat::object_version(kind, &body),
            namespace: ns,
            id: None,
            created_seq: 1,
            creator: root.id(),
            body,
            signatures: vec![],
        };
        let bytes = openaevc::canonical::to_canonical(&env).unwrap();
        ObjectUpload {
            digest: openaevc::crypto::sha256(&bytes),
            bytes,
        }
    };
    // 96 distinct 1 MiB chunks, imported in small batches (not part of the measurement).
    let mut content = sha2_digest::Sha256::default();
    let mut digests = Vec::new();
    for batch in 0..(N / 8) {
        let objects: Vec<ObjectUpload> = (0..8)
            .map(|k| {
                let i = batch * 8 + k;
                let data: Vec<u8> = (0..CS).map(|j| ((j % 251) as u8) ^ (i as u8)).collect();
                content.update(&data);
                raw(
                    ObjectKind::Blob,
                    json!({"media_type": "application/octet-stream", "data": b64::encode(&data)}),
                )
            })
            .collect();
        digests.extend(objects.iter().map(|o| o.digest));
        c.cmd(Command::PutImmutableObjects { objects }).unwrap();
    }
    let manifest = raw(
        ObjectKind::BlobManifest,
        json!({"total_length": N * CS, "chunk_size": CS, "chunks": digests,
               "content_digest": content.finish()}),
    );
    // Reset the high-water mark to the current RSS, then admit the manifest.
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let base = kib("VmRSS:");
    c.cmd(Command::PutImmutableObject {
        digest: manifest.digest,
        bytes: manifest.bytes.clone(),
    })
    .expect("manifest admitted");
    let growth_mib = (kib("VmHWM:").saturating_sub(base)) / 1024;
    // Content is 96 MiB; streamed admission holds about one chunk (plus its canonical and
    // base64 forms). 32 MiB leaves room for allocator noise while catching O(content).
    assert!(
        growth_mib < 32,
        "peak RSS grew {growth_mib} MiB while admitting 96 MiB"
    );
    eprintln!(
        "peak RSS growth during admission: {growth_mib} MiB for {} MiB of content",
        N
    );

    // A manifest claiming 2^63 bytes: its total_length is outside the canonical integer range,
    // so it is refused while decoding, with no allocation in proportion to the claim.
    let small = raw(
        ObjectKind::BlobManifest,
        json!({"total_length": 1u64 << 52, "chunk_size": CS, "chunks": [digests[0]],
               "content_digest": digests[0]}),
    );
    let two52 = [0x1b, 0x00, 0x10, 0, 0, 0, 0, 0, 0];
    let pos = small
        .bytes
        .windows(9)
        .position(|w| w == two52)
        .expect("2^52 is encoded as an 8-byte unsigned integer");
    let mut huge = small.bytes.clone();
    huge[pos..pos + 9].copy_from_slice(&[0x1b, 0x80, 0, 0, 0, 0, 0, 0, 0]);
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let base = kib("VmRSS:");
    let e = c
        .cmd(Command::PutImmutableObject {
            digest: openaevc::crypto::sha256(&huge),
            bytes: huge,
        })
        .unwrap_err();
    assert!(
        matches!(
            e.code,
            ErrorCode::CanonicalEncodingError | ErrorCode::InvalidArgument
        ),
        "{e}"
    );
    let growth_mib = (kib("VmHWM:").saturating_sub(base)) / 1024;
    assert!(
        growth_mib < 4,
        "a 2^63-byte claim grew RSS by {growth_mib} MiB"
    );
}

/// Minimal SHA-256 accumulator over the crate's one-shot hash (no extra dependency).
#[cfg(target_os = "linux")]
mod sha2_digest {
    #[derive(Default)]
    pub struct Sha256(Vec<u8>);
    impl Sha256 {
        pub fn update(&mut self, b: &[u8]) {
            self.0.extend_from_slice(b);
        }
        pub fn finish(self) -> openaevc::protocol::Digest {
            openaevc::crypto::sha256(&self.0)
        }
    }
}
