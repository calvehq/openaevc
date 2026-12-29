# 0025. Ordered `blob_manifest` for large objects (PADR-25, fixes D9)

- Status: **implemented on `feat/v0.2.0` (items 1–4 and Amendment A); formal acceptance not yet recorded.** Owner decision (2026-11-28): approved a distinct private staging lifecycle for chunk uploads; staged content is not indexed or generally readable until finalization, and existing immutable-object import semantics stay. Amendment A below is that lifecycle. See "Later status (2026-12-28)".
- Plan: §9.4.1 (O8; C10, C20, C27), milestones M1 (normative text) → M7/M10 (implementation)

## Context

v0.1 transfers each object in one request and frame (16 MiB limits), so content larger than that
cannot be stored or exchanged (D9).

## Proposed decision

1. **An ordered digest list, not a Merkle tree** (v0.2 needs no partial-content proofs). New object
   kind `blob_manifest {total_length, chunk_size, chunks: [Digest], content_digest, media_type?}`;
   chunk *i* covers bytes `[i·chunk_size, min((i+1)·chunk_size, total_length))`.
2. **Identity.** The manifest digest is the object identity used in references;
   `content_digest` (SHA-256 of the reassembled stream) identifies the content. Chunks are
   ordinary `blob` objects, deduplicated by digest. Existing `blob` digests are unchanged.
3. **Bounds, checked at decode before allocating anything proportional to the claims:**
   65 536 ≤ `chunk_size` ≤ 4 194 304; `len(chunks) = ceil(total_length / chunk_size)`;
   1 ≤ `len(chunks)` ≤ 65 536; `total_length` ≤ the configured maximum (default 4 GiB, hard
   maximum `chunk_size × 65 536`); every chunk but the last is exactly `chunk_size`, the last
   1..`chunk_size`.
4. **Admission (INV-053).** `PutImmutableObject(blob_manifest)` commits only when every chunk is
   present and verified and a streamed reassembly in O(`chunk_size`) memory re-hashes to
   `content_digest`; otherwise `CONTENT_MISSING` / `DIGEST_MISMATCH`.
5. **Transfer.** One chunk per `PUT /v1/objects/{digest}`, staged bytes bounded per principal
   (`RESOURCE_LIMIT`); resume via `ComputeMissingObjects`; `ListManifestChunks` and paged closure
   queries; atomic `PutImmutableObjects` batch import.
6. **GC.** Chunks reachable from a committed manifest are protected; staged chunks with no
   committed manifest are swept after 24 h.

## Size check (C27)

The maximum manifest must fit the 16 MiB request and frame limits. The measured canonical size
at 65 536 chunks (`crates/openaevc/tests/m1_size_bounds.rs`) is 4 784 629 bytes (4.563 MiB; 6.084 MiB as inline base64url). If it ever
exceeded the limit, the maximum chunk count would be lowered, never the transport limit raised.

## Implementation notes (2026-11-20, step 1 on `feat/v0.2.0`; status unchanged: proposed)

- Built: the object kind, the structural bounds (item 3), the configured maximum
  (`max_blob_total_length`, default 4 GiB) and INV-053 admission (item 4), with
  `CONTENT_MISSING` (retryable; names up to 256 missing chunks; HTTP 409).
- **Read authority for assembly** (added after an automated security review): admission
  requires `object.read`, and the resource authority of protected chunks, before revealing
  presence, kind or length. Without it, `object.exchange` alone would be a presence, size and
  content-confirmation oracle, since `ComputeMissingObjects` already requires `object.read`.
  `DIGEST_MISMATCH` does not report the computed hash.
- **Work bound.** Admission hashes up to `total_length` bytes, so one small upload (one 64 KiB
  chunk listed 65 536 times) can demand up to 4 GiB of hashing. Mitigations:
  - a chunk listed several times in a row is read and verified once;
  - reassembly runs with the runtime lock released (class `none`), so queries and other
    Namespaces proceed; only this Namespace's writers wait;
  - operators lower `max_blob_total_length` to bound it further.

  The hashing itself is inherent to INV-053. At this host's 33 MB/s (ADR 0029), 4 GiB takes
  about 2 minutes.
- **Item 5/6 needs an amendment before it can be built.** Every imported object is indexed,
  and indexed objects are never collected (spec/recovery.md). A staging quota with a 24 h
  sweep therefore cannot apply to chunks imported as ordinary blobs. Candidate: an explicit
  staged upload, stored but not indexed until a manifest commits; the existing GC then removes
  expired, unreferenced staged bytes. This is proposed for the owner's review (step 3).

## Amendment A: private chunk staging (2026-11-28; direction approved by the owner, text for review; implemented on `feat/v0.2.0`)

Existing `PutImmutableObject(s)` semantics are unchanged: an import is indexed at once and
stays forever. Staging is a separate, private lifecycle.

1. **Begin.** `BeginUpload{manifest_bytes}` decodes the manifest (structure, configured maximum)
   and records a staging session keyed by `(Namespace, manifest digest)`, owned by the caller.
   It requires `object.exchange` and `object.read`. Its accounting counts the bytes of chunks
   that are not already indexed in the Namespace. Beginning again with the same manifest by the
   same owner returns the existing session (idempotent). Another principal gets `CONFLICT`.
2. **Stage.** `PutStagedChunk{manifest, index, bytes}`, a signed command on the ordinary command endpoint (a 4 MiB chunk is about 5.6 MB inline, under the 16 MiB request limit; no separate HTTP route is built)
   verifies that the bytes are a `blob` whose digest is chunk `index` of the manifest, with
   exactly that chunk's length. The bytes are stored **unindexed**: not readable through any
   query, absent from `ComputeMissingObjects`, and invisible to every other Namespace. A repeated
   chunk is a no-op.
3. **Quota.** Each principal's staged bytes in a Namespace are bounded
   (`max_staged_bytes_per_principal`, default 8 GiB). A `BeginUpload` that would exceed it
   fails with `RESOURCE_LIMIT` (retryable); the bytes are reserved at begin, so staging
   itself never exceeds the quota.
4. **Finalize.** `FinalizeUpload{manifest}` runs INV-053 admission over the staged and already
   indexed chunks. In one commit it indexes the staged chunks and the manifest, and ends the
   session, so index admission is atomic. Finalizing an already-finalized manifest is a no-op
   success.
5. **Abort / expiry / sweep.** `AbortUpload{manifest}` (owner) or expiry ends the session. A
   session expires after the staging window since its last activity (default 24 h). Expired
   sessions are removed by the maintenance tick. Bytes no live session references and no
   Namespace indexes are then removed by the existing garbage collection, which treats
   bytes referenced by a live session as protected.
6. **Restart.** Sessions are durable aggregate rows, so a restart neither loses them nor
   extends their expiry. `GetUpload{manifest}` reports the received and missing chunk
   indices for resumption.
7. **Storage.** Session rows are authoritative state (state-delta covered). Ending a session
   deletes its rows, which requires aggregate deletes in `WriteBatch` and `state_delta`
   (a delete entry covered by the hash chain like a put).

## Later status (2026-12-28)

Reviewed against the implementation and tests; no open correctness, security or compatibility
concern was found.

- **Items 1–4:** the object kind, decode-time bounds, the configured maximum, and INV-053
  admission with `CONTENT_MISSING` / `DIGEST_MISMATCH` are built. The largest manifest fits the
  16 MiB limits (`m1_size_bounds.rs`).
- **Item 5 is superseded by Amendment A.** Chunks are staged with the signed `PutStagedChunk`
  command on the ordinary command endpoint, not one `PUT /v1/objects/{digest}` per chunk.
  `ComputeMissingObjects`, `ListManifestChunks` and the atomic `PutImmutableObjects` batch exist
  as described.
- **Item 6 is realised by Amendment A, items 3, 5 and 7:** expired sessions are swept, and GC
  protects bytes a live session references.
- **Amendment A has a test for each guarantee:**
  - private until finalize, and finalize admits to the index atomically;
  - ownership and `CONFLICT` for another principal;
  - the per-principal quota, with the reservation released on abort;
  - expiry and sweep;
  - restart durability;
  - invisibility to other Namespaces;
  - GC protection;
  - idempotent begin, stage and finalize.

  These are in `staging.rs`. Crash points are in `chunked_crash.rs`, and conformance covers it
  in the large-object and partial-transfer scenarios.

