# 0014. Runtime-reserved fact namespaces and producer ownership (PADR-20, D5)

- Status: accepted
- Date: 2026-11-18

## Context

Extension facts were only checked for being namespaced names, then merged into the policy fact
map last-write-wins **after** the runtime's evidence counts (`runtime/ext.rs merge_facts`,
`verification::normalize`). Any registered verifier could therefore forge
`verification.<other>.status`, `evaluation.*`, overwrite `evidence.*.count`, or overwrite another
extension's facts, and a pack could qualify and promote on forged facts (plan §1.4.2 D5).

## Decision

1. **Reserved prefixes (AEVC-POL-0007).** Facts whose first segment is `verification`,
   `evaluation`, `evidence`, `candidate` or `aevc` are produced only by the runtime.
2. **Ownership (AEVC-POL-0008).** Under contract 0.1 an extension's fact namespace is its
   registered ID. Matching is segment-aware (`F == N` or `F` continues `N` after `.` or `/`),
   bytewise. The owner of a fact is the registered extension with the longest match, independent
   of registration order; inactive registrations still count.
3. **Ingestion.** `admit_facts` validates the output map plus every `fact.emit` call of one
   invocation (verify, evaluate, compose). Any malformed, reserved, foreign-owned or duplicated
   fact, more than 1024 facts, or a set over 10 000 members fails the invocation with
   `EXTENSION_FAILED` and records nothing.
4. **Normalisation.** `verification::normalize` re-attributes stored facts against the current
   registry (v0.1 result records get their producer from the immutable result object), assembles
   extension facts by explicit insertion, drops and reports owner mismatches and collisions
   (including two kinds of one extension), and inserts runtime facts last. Qualification and
   promotion refuse to decide (`EVIDENCE_INVALID`, nothing recorded) while any problem exists.
   An old producer can never gain authority for a newly registered, longer namespace.
5. Contract-0.2 `fact_namespace` declarations (M3 parse, M4 enforce) build on these checks.

## Consequences

- **Breaking for extensions** that emit facts outside their ID. The reference `kv` extension now
  emits `org.openaevc.reference.kv.{count,keys,members}`; the examples were updated the same way.
  Policies that tested `kv.count`/`kv.keys` must use the new names. Historical v0.1 objects
  (including golden fixtures) are unchanged and still verify.
- Packs whose stored results carry now-inadmissible facts cannot qualify until re-verified with a
  conforming extension (fail closed, never last-write-wins).
- Tests: `known_defect_d5_*` (one per exploit path, testkit), unit tests in `core::names` and
  `verification`, conformance case `policy.reserved_facts` (fixture modes `fact-forger`,
  `fact-forger-nested`). Disclosure timing of the advisory is an owner decision (plan §14).
