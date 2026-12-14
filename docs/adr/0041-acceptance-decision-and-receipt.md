# 0041. Acceptance decision and receipt (PADR-05)

- Status: **accepted** (owner decision 2026-12-13): Option A, absent-fact semantics kept
- Date: 2026-12-12

## Context

Plan §7.3 asks for an explicit acceptance decision and receipt. It prefers extending the
existing qualification, policy and promotion records to adding a second source of truth. Its
sketch is an `AcceptanceReceiptV2`. This ADR records what v0.2 implements against that sketch.

## Decision

Acceptance is the existing three-object chain. No `AcceptanceReceiptV2` kind is added.

1. **`policy_decision`** (AEVC-POL-0005), written on every qualification attempt. It holds:
   - the subject (`pack`, `generation`, `candidate`);
   - the evaluated policy digests;
   - the complete fact map, the outcome (`ALLOW`/`DENY`) and the per-rule results;
   - `evaluated_at`;
   - from v0.2, the subject's `baseline_context` (AEVC-VRF-0007, ADR 0034).

   A `DENY` decision is immutable audit evidence and authorizes nothing (AEVC-POL-0006).
2. **`promotion_record`** (AEVC-PRO-0002). It binds the decision digest, the promoter and the
   request.
3. **`promoted_pack`**. It names the decisions, verification, evaluation and evidence digests,
   and the provenance commitment, and it validates from immutable objects alone (AEVC-PRO-0004).

The signed command receipt of the promotion is the transition receipt.

- **Reviewer and approver authority** is generic. A review is an evaluation result or evidence
  produced by an authenticated principal or extension, under the grants that admit it.
  Producer ownership and trust classes apply (ADR 0014, ADR 0023). There is no hard-coded
  reviewer role.
- **Revalidation.** Promotion re-checks the current policies over current facts, the Baseline
  context and every effect's recorded admission authority, including revocation, in one
  transaction (AEVC-PRO-0001, AEVC-LIFE-0008, ADR 0015). Historical decisions are never edited.
  A later decision supersedes an earlier one.
- **Indeterminate.** A decision outcome is `ALLOW` or `DENY`; there is no third outcome. An
  `INDETERMINATE` external invocation records no verification result (AEVC-EXT-0014), so it
  contributes no fact. An absent fact makes every comparison false except `ne`, and `not`
  inverts (v0.1 semantics). So a positive rule (`eq PASS`, `exists`) is unsatisfied and the
  decision is `DENY` with the rule recorded, but a negative rule such as `ne FAIL` is satisfied.
  Policies that require a verifier to have run use positive rules. **`ne FAIL` is not proof of
  PASS**: it also holds when the verifier never ran or its outcome is unknown.

## Owner decisions (2026-12-13)

1. **Option A.** Acceptance is the existing chain: policy decision, promotion record, promoted
   pack, and the promotion command receipt. No additional authoritative acceptance object is
   introduced. The rejected alternatives were a signed `AcceptanceReceiptV2` (a second record
   that must agree with the chain) and a derived acceptance-view query.
2. **Absent-fact semantics are kept** (the historical v0.1 meaning). No `INDETERMINATE` status
   fact is recorded. Policy guidance: require `eq PASS` (or `verifier: {kind, status: PASS}`)
   when a verifier must have run.

## Tests

- Positive PASS, absent and indeterminate verification:
  `contract_02::absent_and_indeterminate_verification_satisfy_ne_fail_but_never_eq_pass`.
  A verifier that never ran and an INDETERMINATE external invocation both leave the status fact
  absent: `eq PASS` fails (`DENY`, rule recorded) and `ne FAIL` holds. A genuine PASS satisfies
  both.
- Operator semantics: `policy::tests` (`ne` is exactly `not eq`).
- A `DENY` decision is never promoted; re-decision at promotion; superseded decisions are not
  edited; offline validation of the `promoted_pack` closure (AEVC-PRO-0004): promotion and
  Scenario I suites.

## Consequences

- No new object kind, and no migration of v0.1 decisions.
- `GetPackStatus` (AEVC-QRY-0002) and `GetPolicyDecision` serve the "why blocked" explanation.
- Not provided: a separately signed receipt object that bundles the chain. A consumer that needs
  one reads the `promoted_pack` closure (AEVC-PRO-0004).
