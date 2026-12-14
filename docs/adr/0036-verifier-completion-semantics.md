# 0036. A result counts only when the extension exchange completes (AEVC-EXT-0020)

- Status: **accepted** (owner decision after step 7b, 2026-11-30: "a complete result frame
  followed by abnormal verifier termination must never produce PASS")
- Date: 2026-11-30

## Context

The extension host accepted a whole `result` frame as soon as it arrived and ignored how the
process then ended. Step 7b pinned that boundary with a test: a whole PASS frame followed by
`exit(3)` produced PASS.

## Decision

The `result` frame is provisional. After it arrives, the host sends `shutdown` and requires,
within the invocation deadline:

- no further bytes on the extension's output (no extra frame, no partial frame);
- a successful exit: status 0 for a process, a normal return of `aevc_main` for a WASM guest.

Otherwise the invocation fails `EXTENSION_FAILED`, with extension error code `incomplete`, and
the result is discarded. For an `external` invocation the D4 rules apply unchanged: it becomes
INDETERMINATE, it is never retried automatically, and only an explicit `rerun_of` runs it
again. That re-run must itself complete. A result becomes authoritative only through its own
durable commit; a crash before that commit records nothing, and startup recovery marks an
`external` invocation INDETERMINATE.

## Consequences

- All extensions shipped here already exit 0 after `shutdown`: the Rust SDK server, the Python
  SDK server, the reference extensions and the fixtures.
- A descendant that keeps the output pipe open cannot make the host wait beyond the 200 ms
  drain grace once the extension itself has exited successfully.
- Tests:
  - `ma_m11::ma_05_a_whole_result_frame_never_passes_unless_the_exchange_completes` covers an
    abnormal exit, a signal, trailing bytes, an extra frame and no exit before the deadline,
    then an explicit re-run that completes;
  - `ma_m11::ma_05_a_completed_result_counts_only_after_its_commit_survives_restart` covers
    crashes before and after the outcome commit;
  - the conformance case `extension.partial_output` (the same endings plus the positive case),
    in process and through the daemon.
