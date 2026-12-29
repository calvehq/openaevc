# 0035. Pre-decision streaming integrity of chunked evidence (DEV-09)

- Status: **accepted** (owner decision after step 7b, 2026-11-30)
- Date: 2026-11-30

## Context

Step 7b (MA-16) found that qualification and promotion read each counted evidence object and
its payload object, but not the chunks behind a `blob_manifest` payload. A corrupted chunk
therefore did not block readiness. Re-hashing up to `max_blob_total_length` (4 GiB) under the
Namespace writer lock at every decision would stall that Namespace's writers (D7).

## Decision

AEVC-REC-0007:

1. **Before the writer lock.** For `RefreshQualification` and `PromoteChangePack` the runtime
   first runs the handler's own authorization check under the short pre-lock gate. An
   unauthorized caller triggers no reading and learns nothing; the locked path still reports
   and audits the denial. It then collects the `blob_manifest` payloads of the evidence bound
   to the pack's sealed subject.
2. **Streaming with no lock held.** Every chunk of those payloads is read, re-hashed by the
   store and length-checked, and the reassembled content is hashed against
   `content_digest`. At most one chunk is in memory, and admission uses the same routine
   (`exchange::reassemble`). The Namespace writer lock and the runtime gate are not held, so
   writers, queries and other Namespaces proceed. Chunks are content-addressed and
   immutable, so a concurrent change can only make the pass fail. A missing, corrupted or
   truncated chunk fails the decision with `STORAGE_INTEGRITY_ERROR` and writes nothing.
3. **Authoritative revalidation at commit.** Under the writer lock, `decide` recomputes the
   bound chunked payloads from the authoritative state and requires each to be in the set this
   command verified. A payload bound after the pass fails the decision with `CONFLICT`
   (retryable), and a retry verifies it.
4. **No cache.** A verification result lives only in the command (`Tx::verified_payloads`).
   It is never persisted or reused, before or after a restart. Without an enforceable
   immutable-storage guarantee, the reference store cannot advertise a cached "verified" mark
   as integrity-safe, and none is offered.

## Consequences

- **Cost.** Each decision reads every byte of every chunked payload it relies on, so its cost
  is O(total chunked evidence bytes); memory stays at one chunk. Large evidence makes each
  decision slower, but not other writers.
- **Tests.** `evidence_chunk_integrity.rs` covers corruption of the first, a middle and the
  last chunk; a missing and a truncated chunk; a payload bound after the pass (ordered
  deterministically by the FIFO writer queue); crashes before and after the decision commit;
  and repeated decisions after corruption. The conformance case
  `full.chunked_evidence_integrity` runs in process and, with a lifecycle, through the daemon.
- **Unchunked payloads.** These are inline or single CAS objects, re-hashed on read as before
  (DEV-06).
