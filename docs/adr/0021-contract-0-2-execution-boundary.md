# 0021. Contract 0.2: candidate-local apply_effect, host-call transcripts, invocation journal and host-selected runners (PADR-19, PADR-06, D4)

- Status: accepted
- Date: 2026-11-18

## Context

v0.1 granted `apply_effect` every capability (process, network, secrets, writes) and `verify` all
but writes, inside the command transaction. A failed commit rolled back protocol state but not
what a subprocess, socket or file write had done (D4). Host capabilities never confined what a
native process can do through the OS.

## Decision

1. **Candidate-local `apply_effect` (AEVC-EXT-0005).** At most `resource.read`, `clock.read`,
   `entropy.read`. Contract-0.1 extensions get the old set only with an explicit
   `legacy_external_apply` registration approval, recorded on the registration and labelled in
   every effect's provenance; contract-0.2 registrations cannot request it.
2. **Transcripts (AEVC-EXT-0013).** Contract-0.2 `apply_effect` host calls are recorded in an
   immutable `host_call_transcript` bound by digest into effect provenance (so into the candidate
   digest). Resource content is a separate blob; transcripts and content are readable only with
   `object.read` plus `resource.read` over every bound resource (`protected_object` bindings; the
   union for deduplicated bytes). `GetTranscript` redacts. Replay
   (`extension::replay::replay_apply_effect`) must reproduce the outcome.
3. **External verifier invocations (AEVC-EXT-0014).** The host decides the class from its runner
   and grants; `external` invocations are journaled STARTED in their own commit before spawn and
   become INDETERMINATE on any failure or restart; never retried automatically; a re-run needs
   `rerun_of`. Option B (an outbox for `apply_effect`) was rejected: it would make every candidate
   mutation an external transaction.
4. **Runners (AEVC-EXT-0015).** The host selects `unconfined-native` (T3) or `linux-bwrap` (T2).
   Operations configured as requiring confinement fail `SANDBOX_UNAVAILABLE` on T3; T3 runs only
   registrations with `approve_unconfined` (pre-v0.2 registrations keep their implicit approval until
   re-registered; an update states its own approval and never inherits it — owner decision
   2026-11-19);
   a configured T2 runner that is unavailable stops the runtime from starting. No fallback.

## Consequences and limits

- With `unconfined-native`, a malicious native `apply_effect` can still act through the OS; the
  host labels the runner and treats every such verifier as `external`, but cannot prevent it.
  Only a confining runner gives the D4 guarantee against hostile extension code. macOS and Windows
  runners are PENDING_EXTERNAL.
- `linux-bwrap` checks the artifact digest before spawning bubblewrap, not atomically with the
  exec (the extension directory is bound read-only inside the sandbox; it must still not be
  writable by untrusted identities outside it).
- Not implemented: memory/CPU quotas inside the runner, WASM (T1), operation descriptors beyond the
  five v0.1 operations, streaming (plan §8.4–8.5), a `replay-effect` inspector command.

## Later status (2026-12-14)

The limits above are as written on 2026-11-19. Since then:
- WASM (T1) is implemented (ADR 0027, AEVC-EXT-0016).
- Native memory and CPU quotas are enforced on Linux; a configured quota that cannot be enforced
  refuses startup on every platform.
- Operation descriptors (AEVC-EXT-0017) and the `bounded_stream` profile (ADR 0028,
  AEVC-EXT-0018) are implemented.
- The artifact check is no longer separate from the exec: the host runs a host-private copy of
  exactly the bytes it verified (ADR 0037, AEVC-EXT-0021).
- `openaevc-inspect replay-effect` replays a recorded `apply_effect` against its transcript.
- Runners on macOS and Windows: Linux, macOS and Windows stay supported. `linux-bwrap` is
  Linux-only. macOS and Windows offer only the explicitly approved unconfined runner, with no
  fallback, and no sandbox-equivalence claim is made.
