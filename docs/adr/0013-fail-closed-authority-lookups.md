# 0013. Fail-closed authority lookups (PADR-21, D6)

- Status: accepted
- Date: 2026-11-18

## Context

`AuthorityView` was infallible. The runtime implementation (`runtime/view.rs`) converted every
storage error into `None`, `false` or an empty list. `is_revoked` therefore **failed open**: a
read error on a revoked grant's record made it look unrevoked. `principal`, `grant` and
`grants_for_subject` failed closed only by accident (an absence denies). Execution admission
also treated an extension-registry read error as "unregistered" (defect D6).

## Decision

- `AuthorityView` lookups return `Result<Option<T>>`, `Result<Vec<T>>` and `Result<bool>`.
- `validate_grant`, `authorize`, `authorize_scope` and `resolve_caller` propagate lookup errors.
  A storage failure (`INTERNAL`), integrity failure (`STORAGE_INTEGRITY_ERROR`) or
  `RECOVERY_REQUIRED` met while evaluating **any** candidate grant aborts the whole decision,
  even if another grant might have authorized. Decisions stay deterministic and fail closed.
- A stored grant object that fails to decode is `STORAGE_INTEGRITY_ERROR`, not an unknown parent.
- Admission distinguishes `NOT_FOUND` (unregistered effect kind) from other registry errors,
  which propagate.
- Normative rule: AEVC-CAP-0008.

Outcome table (unchanged codes for ordinary outcomes):

| Outcome | Code |
|---|---|
| Unknown caller / principal | `UNAUTHORIZED` |
| No covering grant | `FORBIDDEN` + `missing_action` |
| Revoked / expired | `CAPABILITY_REVOKED` / `CAPABILITY_EXPIRED` |
| Storage failure | `INTERNAL` (retryable), never success |
| Corrupt record | `STORAGE_INTEGRITY_ERROR` |

## Consequences

- `AuthorityView` is a public trait: third-party implementors must update their signatures
  (breaking API change, recorded in CHANGELOG and COMPATIBILITY.md). Wire behaviour is
  unchanged except that storage failures now surface as `INTERNAL` instead of a decision.
- Tests: unit test at every chain level (`authority::tests::storage_failure_at_every_chain_level_fails_closed`),
  testkit reproduction `known_defect_d6_revocation_lookup_fails_open`, conformance case
  `capability.fail_closed_lookups` (in-process target; `NOT_EXERCISED` remotely because a black-box
  target cannot have its storage failed).
- A v0.1.x backport is a separate owner decision (plan §27 R-01).
