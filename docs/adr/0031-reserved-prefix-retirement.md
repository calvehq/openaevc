# 0031. Offline retirement of pre-v0.2 `aevc.` registrations (plan §13.5)

- Status: **accepted** (owner, 2026-11-30: "offline reserved-prefix retirement without automatic
  replacement registration. The mapping must not grant executable authority or impersonate an
  active registration. Preserve historical identity and require authenticated replacement
  registration through the normal protocol.") Implemented on `feat/v0.2.0` 2026-11-29; deviation
  3 closed on acceptance (below).
- Date: 2026-11-29

## Context

v0.1 accepted extension registrations under the `aevc.` prefix that v0.2 reserves for the runtime
(AEVC-EXT-0012). Plan §13.5 asks for an offline, history-preserving procedure: a read-only
report, then `openaevc-migrate reserved-prefix --map aevc.x=org.y` which "writes a new
registration at the replacement identity and marks the old registration `RETIRED_RESERVED`",
appending `registration.reserved_prefix_retired` with its state delta, after genesis, with open
packs using retired kinds unable to seal.

A registration pins an artifact: the stored manifest is the one the executable reports in its
handshake, bound to its artifact digest. A replacement identity `org.y` therefore needs an
artifact whose manifest declares `org.y`. Copying the old record under a new ID would describe a
manifest no executable produces, and spawning it would fail the pinned-manifest check.

## Options

1. **Tool writes the replacement registration from a supplied rebuilt artifact.** The offline
   tool runs the extension handshake and the full registration validation (runner mode,
   operations, fact-namespace overlap, approvals) outside the runtime, or opens an embedded
   runtime with the daemon's signing key. It duplicates the registration path, or needs the key
   offline.
2. **Tool writes a copied record under the new ID.** Rejected: it is unusable (the pinned
   manifest no longer matches the artifact) and invents a manifest nobody signed or built.
3. **Tool retires only; the replacement is registered through the protocol afterwards
   (selected).** The tool marks the old registration `RETIRED_RESERVED` with the mapping
   recorded (`retired_reserved = org.y`) and journals the event; the operator then registers the
   rebuilt artifact (`org.y`) with `RegisterExtension`, under normal authority and validation.

## Decision

Option 3. AEVC-EXT-0019 specifies it. What holds:

- Nothing historical is rewritten; the retired record and its manifest stay resolvable.
- A retired registration is inactive, so it provides no kind: no new invocation, and candidate
  effects of its kinds fail seal revalidation (existing rule "kind is no longer provided").
- The runtime opens without any prior API call (plan requirement).
- It runs after genesis, so the retirement's state delta is covered; it refuses otherwise.
- One commit per registration. An interrupted run leaves each registration retired or untouched,
  and a rerun with the same mapping completes it (no owner row; each step is atomic).

## Deviations from plan §13.5, for the owner

1. The replacement registration is **not** written by the tool (above).
2. No migration owner row, because each retirement is a single atomic commit; runtime startup
   still verifies every Namespace before serving.
3. *(Closed on acceptance, 2026-11-30.)* As proposed, a replacement rebuilt to provide the
   **same non-reserved kinds** would have let open packs whose effects were admitted under the
   retired registration seal again, because revalidation checked only that a kind was provided
   and that the effect's recorded manifest resolved. That would have let the replacement inherit
   the retired registration's authority. Seal and promotion revalidation (AEVC-LIFE-0008 (c))
   now also refuse an effect whose recorded registration is `RETIRED_RESERVED`, whatever
   registration now provides its kind. Such packs always need recreation.

## Acceptance conditions (owner, 2026-11-30) and how they hold

- **No automatic replacement registration.** The tool only retires. The replacement identity
  exists only after a `RegisterExtension` under normal authority and validation; a principal
  without `extension.register` is refused (`FORBIDDEN`).
- **The mapping grants no executable authority.** `replaced_by` is informational. It is never
  used to resolve a kind, an invocation, an unregistration or a fact owner; the replacement
  identity is unknown (`NOT_FOUND`) until registered, and the retired kinds have no provider.
- **No impersonation of an active registration.** A retired record is never active again, and
  effects admitted under it never revalidate (deviation 3 above).
- **Historical identity preserved.** The retired record and its manifest stay resolvable and are
  listed inactive with `replaced_by`; history and startup verification are unchanged.

## Tests

`crates/openaevc-testkit/tests/reserved_prefix.rs`: report (read-only), preconditions refused
without writing, retirement and idempotent rerun, startup verification and history after
retirement, open pack refused at seal, the retired registration listed inactive with
`replaced_by`; `a_replacement_never_inherits_the_retired_registrations_authority` (the mapping
resolves nothing, an unauthorized replacement registration is refused, an authenticated one
providing the same kinds does not make effects admitted under the retired registration seal).
Conformance: `full.reserved_prefix_retirement`.
