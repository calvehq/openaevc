# 0037. Verified artifact execution and separate startup budget (AEVC-EXT-0021)

- Status: **accepted**, amended at step 7d (2026-12-01, bounded verification; see the amendment) (owner decision after the post-correctness closure, 2026-11-30:
  "eliminate unnecessary extension-side rehashing of the executable while preserving strict
  executable identity validation")
- Date: 2026-11-30

## Context

The flaky-test investigation traced the extension-handshake deadline failures to the
extension itself. The Rust SDK's `self_artifact_digest()` read and hashed the extension's own
34.5 MB debug executable before sending `hello`, inside the one 10 s invocation deadline. With a
cold page cache under I/O saturation that read failed 33 of 40 handshakes
(`crates/openaevc-testkit/tests/handshake_phases.rs`, 2026-11-30).

The audit of the path from registration to spawning also found a second problem. The runtime
hashed the registered file, then executed the same *path*. Replacing the file between those
two steps ran bytes nobody had verified: an executable-swap TOCTOU. The extension contract
(spec "Trust boundary") documented this, but it was not prevented.

Paths audited:

- `RegisterExtension` (`handlers/extensions.rs`): hash, handshake, compare the manifest's
  digest;
- every invocation (`runtime/ext.rs::invoke_as`): hash, spawn;
- the WASM runner, which already hashed and ran the same in-memory bytes (AEVC-EXT-0016);
- the bubblewrap and `prlimit` runners, which received the registered path;
- the SDK digest helpers (Rust `self_artifact_digest`, Python `artifact_digest`).

## Decision

1. **Verified, immutable execution path.** For a pinned native artifact, the host:
   - streams the registered file through SHA-256 and compares the result with the pinned
     digest;
   - writes a copy of exactly the bytes it hashed into a host-private directory: per runtime,
     under the system temp directory, `0700`, files `0500`, keyed by digest and keeping the file
     name;
   - executes that copy.

   A retained copy is re-hashed before every use. A missing, unreadable or mismatching
   registered file fails with `EXTENSION_INCOMPATIBLE` before anything runs. The bubblewrap
   runner mounts the copy read-only *over* the registered path inside the sandbox. The working
   directory stays the extension directory. The copies are removed with the runtime, and the
   directory of a host process that died is swept on Linux.
2. **No extension self-hashing.** The host passes the digest it verified in
   `AEVC_ARTIFACT_DIGEST`, the native counterpart of the WASM import `artifact_digest`. The
   Rust and Python SDK helpers echo it and fall back to hashing only when it is absent, which
   means an older host or no host. The host still compares the manifest's digest with its own
   verification (at registration) and the whole manifest with the registered one (at every
   invocation). The reported value therefore never establishes trust, and an extension that
   reports anything else is refused as before.
3. **Separate budgets.**
   - `startup` (`RuntimeConfig::extension_startup_ms`, daemon `[extensions] startup_ms`, default
     10 s) runs from spawning until the `hello` frame. Expiry gives `EXTENSION_FAILED`, with
     extension error code `startup_deadline` (`HostError::StartupDeadline`).
   - The invocation deadline (`extension_deadline_ms`, unchanged default 10 s) now runs from
     `hello` until the exchange completes.
   - Host-side verification precedes both (step 7d: under its own preflight budget).
   - The existing 10 s value was not raised. Neither budget can consume the other.
4. **Unchanged:** runner isolation, cancellation and kill-on-deadline, invocation provenance
   (`artifact_digest` is the pinned digest, which is now by construction the digest of the
   executed bytes), the side-effect classes, and D4: a failed `external` invocation is still
   INDETERMINATE and is never retried automatically.

## Alternatives rejected

- **Raise the deadline.** It hides the failure and keeps the TOCTOU (owner: "do not merely
  increase the existing 10-second timeout").
- **Sealed `memfd` executed through `/proc/self/fd`.** This is Linux only. It needs the
  descriptor to survive the `prlimit` and `bwrap` exec (with `unsafe_code` forbidden, only by
  clearing `CLOEXEC` process-wide). It makes `current_exe` an anonymous name, which breaks
  extensions that use it. It also does not run interpreted scripts.
- **A digest beside the executable, or trusting the extension's own report.** Both are
  mutable inputs to a trust decision.

## Consequences

- **Residual trust boundary.** The verified copy is protected by the host user's file
  permissions, the same boundary as the data root and the runtime key. Code that runs as the
  host user, including an unconfined extension, is outside this guarantee (spec "Trust
  boundary"). Deployments that need more run extensions under bubblewrap or a separate
  identity.
- **Cost.** Every invocation reads the registered file once. The first use per runtime also
  reads it again while writing the copy, and later uses re-hash the copy (normally from the
  page cache). Both happen before the startup budget starts. The extension no longer reads
  itself.
- **Measured** (same 33/40 workload). With the
  executable evicted before every handshake and I/O saturated:
  - the old self-hashing start failed 32 of 40 with `StartupDeadline`;
  - the verified path failed 0 of 40, with extension startup at 2–3 ms.

  The verification itself was host work that no budget covered (superseded at step 7d: it is now
  bounded by the preflight budget and a verification queue; see the amendment). Under that worst case it took
  seconds to minutes (p50 44 s): it delays the invocation but cannot fail it or consume the
  extension's budgets. Bounding it would turn I/O slowness back into failures.
- **Scripts.** An interpreted extension runs from the copy, so it must locate its siblings
  through the working directory, not through its own path. The Python example was changed
  accordingly.
- **Tests** (`crates/openaevc-testkit/tests/artifact_execution.rs`):
  - a replaced, rewritten or removed artifact is refused before anything runs;
  - under a concurrent swap, only the verified bytes ever run;
  - startup and protocol budgets are separate, covering a hanging (`silent`) start, a slow
    start and a malformed `hello` (`bad-hello`);
  - the extension reports the host-verified digest.

  Unit tests in `extension/artifact.rs` cover copy permissions, re-verification of a tampered
  copy and cleanup. The 33/40 workload stays as an opt-in measurement (`handshake_phases`),
  now comparing the old self-hashing path with the verified path.

## Amendment (step 7d, 2026-12-01): bounded verification and copy reuse

Owner request: bound the host-side verification cost that the decision above left unbudgeted,
without weakening the executed-bytes guarantee.

### Options evaluated

- **Admission-time verification only**, executing a sealed, content-addressed copy afterwards
  without re-reading the registered file. *Rejected.* AEVC-EXT-0008 requires re-verifying the
  registered executable before every invocation, and `extension.reverification` (a v0.1
  conformance case, kept unchanged per INV-002) observes that a replaced artifact is refused.
- **Skipping the re-hash of the registered file by its stat identity.** *Rejected.* The file lies
  in a directory others may write, possibly on a filesystem whose metadata they control (FUSE,
  network filesystems), so its identity does not guarantee its bytes. It is re-hashed on every
  use, as before.
- **Reusing the host's own verified copy by its file identity.** *Adopted.* The copy lies in the
  host-private directory under the host's temp dir. Its identity is device, inode, size, mode,
  mtime and ctime, compared through `lstat`, so a symbolic link in its place is refused. The
  kernel updates ctime on every write, permission change and rename. No process without the
  privilege to set the system clock can set ctime back.

  So an unchanged identity after a hash proves unchanged bytes. That holds within the same
  boundary as before: the host user's permissions, where code running as that user, or as
  root, is already outside the guarantee.

  The identity is trusted only once a hash *started* at least 2 s after the copy's last status
  change ("settled"). This covers coarse filesystem timestamps, the same idea as Git's racy-index
  rule. Until then the copy is re-hashed, as before. On platforms without ctime (not Unix) the
  copy is always re-hashed.
- **Single-pass first use.** The first use reads the registered file once, hashing exactly the
  bytes it writes into the copy. Before, it hashed the file and then copied it, re-hashing it
  in the process.
- **Sealed `memfd` / fs-verity / immutable attribute.** Still rejected. They are Linux-only,
  need privilege or filesystem support, and have the issues listed above.

### Bounded failure semantics

A safe optimization exists only for the copy. The registered file must still be read once per
use, so verification time cannot be made constant under I/O saturation. It is now explicitly
bounded instead:

- **Preflight budget.** `HostLimits::preflight` (`RuntimeConfig::extension_preflight_ms`,
  daemon `[extensions] preflight_ms`, default 120 s) is a third budget, before startup and
  protocol. It covers waiting for a verification slot plus hashing. The deadline is checked
  between 64 KiB reads, so a slow read is abandoned at the next one and no partial copy is left.
  Expiry gives `RESOURCE_LIMIT` with extension error code `preflight_deadline`
  (`HostError::PreflightDeadline`).
- **Concurrency and admission quota.**
  - At most `verify_concurrency` verifications hash at once (default 2, per runtime).
  - At most `verify_queue` wait (default 64). One more is refused at once with `RESOURCE_LIMIT`
    and extension error code `verification_busy` (`HostError::Exhausted`).
  - Concurrent first uses of one artifact under one name write one copy (a per-digest-and-name
    lock).
  - The name is part of the key: one binary registered under several names may select its
    behaviour by its name. The conformance fixtures do. A digest-only key ran the wrong mode,
    caught by `policy.reserved_facts` during development.
- **Never an external invocation.** `host::prepare` verifies an artifact before anything runs.
  `RunVerification` calls it before journaling an `external` invocation
  (`extension.invocation_started`, AEVC-EXT-0014). A missing, changed or unverifiable artifact,
  a full queue or an expired preflight is therefore a plain refusal: nothing is journaled, and it
  never becomes INDETERMINATE. Before step 7d, verification ran after the journal entry, so a
  swapped artifact left an INDETERMINATE invocation.
- **The preflight is fenced.** The preflight runs outside the runtime lock (D7). The first
  full-regression run of step 7d found that a Namespace change made meanwhile by a second writer
  was absorbed: `begin_invocation` refreshed the command's journal head and hid it from the
  fence (`concurrency::a_namespace_change_behind_the_writer_lock_discards_an_external_result`
  saw a PASS where a CONFLICT was due). `begin_invocation` now refuses with the fence conflict,
  before journaling anything, when the head moved during an unlocked section. The command loop
  then re-runs the command once, since nothing external has run (INV-049, AEVC-EXT-0014). The
  existing test now waits for `extension.invocation_started`, not a fixed 500 ms that can fall
  inside the preflight. The new test
  `concurrency::a_namespace_change_during_artifact_verification_reruns_the_command` intrudes
  while the preflight is observed running (`Runtime::artifact_verification().active`). It sees
  one fence conflict, one re-run, one journaled invocation and nothing INDETERMINATE.
- **Only regular files.** An artifact path replaced by a FIFO (or a device) would block `open`
  outside every deadline while holding a verification slot. Artifacts and copies are opened
  non-blocking (Linux; elsewhere after a metadata check) and refused unless they are regular
  files: `EXTENSION_INCOMPATIBLE`, at once
  (`artifact_execution::a_fifo_in_the_artifacts_place_is_refused_without_blocking`).
  The same applies to every other read of an artifact. The test first hung in runner
  detection (`effective_runner` reads the first four bytes to recognize WASM), which used a
  blocking open. That read, the WASM module load and `host::artifact_digest` (now streamed)
  go through the same regular-file open.
- **Budgets stay separate.** Startup still runs from spawn to `hello`, and the protocol budget
  from `hello` to completion. Neither can be consumed by preflight.

### Measured (`crates/openaevc-testkit/tests/artifact_verification_cost.rs`, 2026-12-01)

Bytes read per verification, from `/proc/self/io` (deterministic):

| Use | Before (a247e49) | After |
|---|---|---|
| First use (copy written) | 2.00× artifact read, 1.00× written | 1.00× read, 1.00× written |
| Repeated use, copy settled | 2.00× | 1.00× (the registered file only) |
| Repeated use within 2 s of writing the copy | 2.00× | 1.5–2.0× (the copy is re-hashed until settled) |

Time, warm page cache, debug reference-kv (35.1 MB), p50:

- first use: 573 ms before, 345 ms after;
- settled reuse: 554 ms before, 259 ms after.

Release build (1.7 MB), p50:

- first use: 30 ms before, 18 ms after;
- settled reuse: 25 ms before, 12 ms after.

The after run started with the host already at PSI some ≈ 85 % from load outside the test, so
these are conservative. Cold cache and induced pressure (4 fsync writers) were dominated by host
contention: PSI reached 91–99 %, and medians moved by minutes between runs of the same binary.

- Debug, settled and cold under pressure: p50 53 s before, 101 s after.
- Debug, first use: 125 s before, 293 s after.

These timings are not evidence of a change in either direction. They show why the bound is
needed: at the default 120 s preflight budget, the slowest of these would be refused with
`RESOURCE_LIMIT` (`preflight_deadline`) instead of delaying the invocation without limit.

### Tests (step 7d)

- `extension::artifact::tests`:
  - `a_settled_copy_is_reused_by_identity_and_any_change_to_it_is_detected`: a same-size
    rewrite, a mode change, a rename over the copy and a symbolic link in its place are each
    detected and the copy rewritten. The source is re-hashed on every use.
  - `verification_is_bounded_by_its_deadline_and_its_queue`: an expired deadline leaves no
    temporary file. A queue overflow is refused at once. A waiter past its deadline is refused.
  - `one_digest_under_two_names_keeps_both_names`.
- `artifact_execution`:
  - `a_refused_preflight_is_never_an_external_invocation`: a swapped artifact gives
    `EXTENSION_INCOMPATIBLE` and an expired preflight gives `RESOURCE_LIMIT`, with no invocation
    events either way. Restored, the verification runs and is journaled.
  - `simultaneous_registrations_are_bounded_and_write_one_copy`: 12 concurrent handshakes with
    one slot and a queue of two. Each either registers or gets `verification_busy`. One copy is
    written.
- Mutants `mutant.retained_copy_identity_unchecked` and `mutant.preflight_after_journal`
  (`tooling/mutants/catalog.toml`).
- Opt-in measurement `artifact_verification_cost` (`--ignored`).

### Platform limitations

- **Identity reuse** applies on Unix only. Windows re-hashes the copy on every use.
- **The private directory** must be on a local filesystem with kernel-maintained ctime. The
  host's temp dir is the operator's configuration, the same trust as the data root.
- **Sweeping stale directories** works on Linux only. It removes only this user's real
  directories of dead PIDs, never symbolic links.
