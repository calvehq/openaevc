# 0028. Generic `bounded_stream` profile and declared-operation invocation (M5, plan §8.4–8.5)

- Status: **accepted** (owner, 2026-11-28; confirmed 2026-11-30 "only within its implemented
  bounds") as a bounded extension → host, library-level contract. No daemon-level, host →
  extension or bidirectional streaming is implemented, offered or advertised: the runtime's
  `GetRuntimeInfo` names no streaming or operation capability, `openaevcd` offers no operation,
  and a manifest can name only the profiles `none` and `bounded_stream`. Streamed data is never
  authoritative (Decision 4). Confirmed by
  `streaming::streams_are_not_authoritative_and_no_other_mode_is_advertised`.
- Plan: §8.4 (operation descriptors), §8.5 (streaming and framing), §8.6 fixtures, M5 checklist
  "generic framed streaming with backpressure, cancellation and chunk-order/content validation;
  no Calve-only syntax in core"
- Requirements: AEVC-EXT-0017 (amended), AEVC-EXT-0018 (new)

## Context

AEVC-EXT-0017 lets a contract-0.2 manifest declare extension-defined operations with a
streaming profile (`none` | `bounded_stream`). Until now no host could invoke one, so a
mandatory descriptor always refused registration. Embedders such as Calve need generic
operations, for example project capture producing large content, that stream output without
the core gaining domain verbs. The OpenAEVC daemon itself has no command that invokes such an
operation, and this ADR adds none.

## Decision

1. **Invocation.** A new wire operation `call {namespace, name, contract_version, input}` is
   sent only for a descriptor the registered manifest declares. The host library refuses any
   other `call` before spawning anything (`EXTENSION_INCOMPATIBLE`). There is no prefix
   inference: the triple must match exactly.
2. **Offer.** `RuntimeConfig.offered_operations` lists the descriptor identities
   (`namespace/name@version`) the embedder can invoke. Registration refuses a mandatory
   descriptor that is not offered (`EXTENSION_INCOMPATIBLE`, unchanged) and lists optional
   unoffered ones as `unsupported_operations`. `openaevcd` offers none.
3. **Stream profile (extension → host), only when the descriptor says `bounded_stream`:**
   - `Invoke.stream = {max_chunk, max_total}` announces the bounds.
   - `stream_chunk {id, seq, data}` frames: `seq` starts at 0 and increases by exactly 1 (any
     gap, duplicate or reordering fails). `data` is base64url without padding, because
     canonical CBOR has no byte strings. Each chunk is 1..`max_chunk` bytes, and the running
     total stays ≤ `max_total`.
   - **Flow control is stop-and-wait.** The host answers each chunk with `stream_ack {id, seq}`
     only after the caller's sink accepted the bytes, and the extension sends the next chunk
     only after that ack. The host's frame queue is bounded, so an extension that ignores acks
     blocks on its own output and never grows host memory.
   - **Terminal status:** `stream_end {id, chunks, total_length, digest}` must precede
     `result`. The host checks the count, the length and SHA-256 over the concatenated bytes,
     so chunk boundaries never affect the final digest. A `result` without `stream_end`, or a
     chunk for a non-streaming operation, is a protocol violation.
   - **Cancellation:** when the host aborts (sink error, quota, deadline) it sends
     `cancel {id}`. A conforming extension answers with `error {id, code: "cancelled"}`, which
     is the cancellation ack. The host waits at most 500 ms for it, then terminates the process.
   - **No reconnection:** a stream lives inside one invocation. A broken session fails the
     invocation, and a retry starts a new stream from `seq` 0.
4. **Nothing streamed is authoritative.** The host writes chunks only to a caller-provided
   sink and reports success only after `stream_end` validates. On any failure the caller
   discards the sink, and the API documents this. Spooling (CAS, owner-only temp files) is the
   embedder's choice; core stores nothing.
5. **Same limits as every invocation:** deadline, frame size, host-call budget and runner
   policy apply unchanged. The WASM runner carries the same frames, since the protocol is
   identical.

## Consequences

- Mandatory descriptors become registrable where the embedder offers them. Nothing changes for
  `openaevcd`.
- `stream_chunk`, `stream_end`, `stream_ack` and the `call` operation are contract-0.2 wire
  additions. A contract-0.1 extension never receives them, because it cannot declare
  descriptors.
- Not included: a host → extension input stream, windowed flow control, and a daemon command to
  invoke operations. Any of them would need a new ADR.
