# 0044. Auditing denied host calls

- Status: **proposed; needs owner approval.** Nothing is implemented.
- Date: 2026-12-28
- Related: AEVC-EXT-0005, AEVC-VRF-0008, AEVC-AUTH-0007, AEVC-EXT-0014, ADR 0039

## Context

There are two kinds of denial.

**A caller is denied.** For example, a caller reads a transcript, a content blob or a protected
payload without `resource.read`. Such a denial is already audited (AEVC-AUTH-0007):

- `authorization.denied` is written in its own commit before the error is returned;
- it records the actor, the command, the missing action and the error code, and nothing about
  the object or the resource;
- `contract_02.rs::transcript_and_content_need_resource_read_authority` asserts this.

**An extension is denied, inside an invocation.** This happens when the extension makes a host
call it was not granted (for example `secret.read`, which this host never grants), or reads a
resource outside the invocation's scope. AEVC-EXT-0005 and AEVC-VRF-0008 require the invocation
to terminate with `EXTENSION_FAILED`, and nothing is recorded. An operator sees a failed command,
but the journal does not show that an extension tried to step outside its grant. The plan
expected such a read to be "recorded" in the transcript. The implementation records nothing,
because a transcript belongs to an effect that is never admitted.

Recording this second kind of denial changes what the journal contains, and no requirement
covers it today. It is a normative amendment and needs the owner's approval.

## Proposed amendment

Append to **AEVC-EXT-0005**:

> *(v0.2, ADR 0044)* When denial auditing is enabled, a host call refused because its
> capability was not granted, or because it reads a resource outside the invocation's scope,
> MUST be recorded as an `extension.host_call_denied` journal event. The event is written in a
> transaction separate from the failed command, and before the failure is returned. Its body is
> exactly:
>
> - `{command, extension, manifest_digest, operation, call, reason, caller}`;
> - `call` is the host-call name, for example `resource.read` or `secret.read`;
> - `reason` is `capability_not_granted` or `out_of_scope`;
> - plus `invocation` when the invocation was durably started (AEVC-EXT-0014).
>
> It MUST NOT contain the request's arguments: no resource reference, locator, secret name,
> payload or response. It is attributed to the principal whose command started the invocation,
> in that command's Namespace. If it cannot be recorded, that failure is returned instead of
> `EXTENSION_FAILED`.
>
> The denial still terminates the invocation exactly as before. Nothing it produced is
> admitted: no effect, transcript, verification or evaluation result, or fact. An external-class
> invocation so terminated is still `INDETERMINATE`.

## Why each guarantee holds

- **Still denied, same termination.** The event is written after the existing failure, on the
  `audited` path that already records `authorization.denied`. The command's own transaction
  still rolls back.
- **Nothing sensitive or attacker-shaped is stored.** The arguments are chosen by the extension.
  An out-of-scope locator could be any string, for example a protected path or data the
  extension wants to leak. The body is therefore fixed fields only: host-assigned names, digests
  and an enumerated reason.
- **No existence information.** The event names no resource, so it says nothing about what
  exists beyond the extension's identity, which the caller already chose to run.
- **No trusted output.** The command's transaction never commits. The event kind is not an
  input to policy, qualification or promotion, the same as `authorization.denied` (INV-024).
- **Attribution and isolation.** The event goes in the command's Namespace, under the command's
  principal, like `authorization.denied`.
- **Replay and recovery.** It is an ordinary hash-chained event in its own commit. A crash
  before that commit loses only the audit record, never a state change. A retried request runs
  the command again and records a new event, like a repeated authorization denial.
- **Bounded per command, not in total.** Each denial terminates its invocation, so there is at
  most one event per command. Nothing bounds the rate. Admission controls bound concurrency,
  not throughput, and the existing `authorization.denied` events are unbounded the same way: the
  2026-12-29 adversarial review sent one signed, denied query 200 times and got 200 journal
  events. A per-principal denial budget, refused as overload before authorization, would bound
  both. That is a separate owner decision, which this ADR does not need.

## Tests the implementation must add

- **Positive:** the event is recorded for `secret.read` and for an out-of-scope `resource.read`,
  from both `apply_effect` and `verify`.
- **Negative:**
  - the body holds no locator, no secret name and no argument;
  - no effect, transcript or result is recorded;
  - with auditing off, nothing is recorded.
- **Concurrency:** concurrent denied invocations in two Namespaces each record in their own
  Namespace only.
- **Replay:** retrying the same signed request does not admit anything.
- **Crash recovery:** a failpoint before the event's commit leaves a verifiable journal with
  neither the event nor the command's writes.
- **Daemon and in-process conformance:** a case under `extension.capabilities`.

## Alternative

Keep the current behaviour. Fail-closed enforcement is unchanged either way. The cost of keeping
it is that a misbehaving extension is visible only as `EXTENSION_FAILED` responses and in daemon
logs, not in the journal.
