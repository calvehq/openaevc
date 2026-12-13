# 0023. Trust classes, runtime-derived evidence origin, no elevation, producer facts (PADR-23)

- Status: **accepted** (owner decision 2026-12-13), subject to the amendments of the
  2026-12-12 review, now applied:
  - A1: this status line;
  - A2: the executable test mapping in "Tests";
  - A3: `evidence.<k>.count` counts every class (decision 1);
  - A4: the answer on results' origin (first question below).

  The direction and its six principles were approved earlier (2026-11-28, 2026-12-12):
  - external claims cannot impersonate host-run verification;
  - imports stay inert;
  - origin is host-assigned;
  - provenance, registration identity and producer facts are protected;
  - untrusted evidence cannot satisfy a host-verification requirement;
  - no external claim qualifies or promotes on its own.

  Fail-closed trust classes, host-assigned origin and producer ownership are part of the
  accepted decision. Implemented (M4).
- Plan: §7.2.1 (O3/O7/O9; C4, C8, C21), milestones M1 → M4

## Context

Evidence enters the runtime two ways: results of extension invocations the runtime itself made,
and records a principal registers (`RegisterEvidence`, observations). v0.1 distinguishes them only
implicitly (object kind, `producer`, `sources`); a payload label such as `extension` is an
unverified claim, and policy cannot require evidence from a specific principal.

## Decision

1. **Five trust classes, derived only from authenticated records or recorded host actions;
   nothing declares its own class.** 1 runtime fact (state, counts, `policy_decision`,
   `candidate.*`); 2 host-run result (an invocation this runtime made; extension reference set by
   the host); 3 principal claim (`RegisterEvidence`, observations; `producer` is the authenticated
   principal, an `extension` field is a claim); 4 authenticated attestation (a class-3 payload
   whose signature a declared verifier kind checked, as a class-2 result); 5 policy-qualified
   (an `ALLOW` decision). Authenticity is not truth and not sufficiency: policy decides.
   `evidence.<k>.count` counts every class. A policy that requires host-run evidence names
   `verification.<kind>.status`, `evidence.<k>.host_count` or `evidence.<k>.producers`.
2. **`origin`.** New-version `evidence` objects carry a runtime-derived
   `origin: HOST_INVOCATION | REGISTERED`. A client-supplied `origin` is `INVALID_ARGUMENT`.
   v0.1 evidence objects stay valid and are classified by their `sources`.
3. **No elevation.** A class-2 result counts toward qualification only if it is bound to the
   exact pack, generation and candidate digest; was recorded by this runtime (imports are inert,
   AEVC-XCH-0003); its verifier kind's provider is still registered with the pinned manifest digest
   recorded on the result; the invoker held `verification.run` (and `aevc.packs` when
   constrained); and policy names that kind and status. Imports never change class.
4. **Producer facts.** `evidence.<k>.producers` (set of principal IDs, testable with
   `contains`) and `evidence.<k>.host_count`, so policy can require evidence from, for example, a
   CI service principal rather than the agent. Both sit under the reserved `evidence.` prefix.
5. **Policy stays clock-free (O7.t).** Time-based attestation expiry inside policy is deferred to
   v0.3. A policy referencing a time fact is rejected at registration (`policy.no_clock`); expiry
   is checked by a verifier at run time, and promotion re-checks current facts
   (`promotion.stale_evidence_reverified`).

## Alternatives considered

- Self-declared trust labels in payloads: rejected (no authority, trivially forged).
- A wall-clock fact for policy: rejected for v0.2 (AEVC-POL-0002; breaks decision determinism).

## Tests

| Requirement | Executable test |
|---|---|
| origin forgery | conformance `evidence.origin`; scenario `client_origin_refused` |
| imported results inert | testkit `trust_v02::imported_results_and_evidence_are_inert` |
| re-registered manifest | conformance `verification.reregistered_manifest` |
| wrong candidate | conformance `lifecycle.reopen_invalidates`, `evidence.binding` |
| unauthorized invoker | testkit `authorization_coverage` |
| producer facts | conformance `evidence.origin` (`producers`, `host_count`) |
| no clock | conformance `policy.no_clock` |
| stale evidence | conformance `promotion.stale_evidence_reverified` |

## Questions recorded with the implementation

The acceptance covers the first answer (amendment A4). The others record what is implemented and
were not decided separately by the owner.

- `origin` on `verification_result`/`evaluation_result` (A4): not recorded. The object kind
  makes them class 2, and they carry invocation provenance (`RunProvenance.invocation`).
- `policy.no_clock` rule. *Implemented (pending this review):* every `aevc.` fact is reserved and
  v0.2 defines none, so a policy referencing any `aevc.` fact is refused (AEVC-POL-0010). An earlier
  draft rejected fact names ending in `time`/`now`/`timestamp`/`expires_at`/`issued_at`; that was
  dropped because domain facts with such names are ordinary extension facts, not a clock.
- Results whose extension was re-registered with a different manifest: *implemented (pending this
  review)* as `EVIDENCE_INVALID` until re-run (AEVC-VRF-0006), rather than silently dropping the
  result's facts, so a `not exists` rule can never pass because a result disappeared.
- Legacy (v0.1) evidence records count as `REGISTERED` for `host_count`: they never over-credit
  host evidence, at the cost of under-counting attachments made before v0.2.

## Implementation status

Implemented on `feat/v0.2.0` as described, spec AEVC-EVD-0003/0004, AEVC-VRF-0006,
AEVC-POL-0010; conformance `evidence.origin`, `verification.reregistered_manifest`,
`policy.no_clock`, `promotion.stale_evidence_reverified`; testkit `trust_v02.rs`. The
implementation follows the accepted text.
