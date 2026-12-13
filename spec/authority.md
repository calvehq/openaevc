# Authority

Authority answers **may this principal attempt this operation?** It is decided only by the runtime, the same way for embedded and daemon callers. Policy (policy.md) is a separate question and can never grant authority.

## Principals

| Kind | Authenticates | Notes |
| --- | --- | --- |
| `KEY` | Ed25519 key | General principal. |
| `RUNTIME` | Ed25519 key | A runtime instance identity (signs receipts and checkpoints). |
| `SERVICE` | Ed25519 key | A service identity. |
| `ACTOR` | — | Linked to one key principal (`linked_to`); carries consumer-defined namespaced attributes (for example human vs agent). |

The protocol does not distinguish humans from agents for authorization.

**AEVC-AUTH-0001** Every command and query MUST be carried in an envelope signed by the calling principal's key in the `request` domain (transport.md). Requests with an unknown caller, a caller without a key, an ACTOR caller, or an invalid signature MUST fail with `UNAUTHORIZED`.

**AEVC-AUTH-0002** A request MAY name `act_as`: an ACTOR linked to the caller. Authorization is then evaluated for the actor. Naming an actor not linked to the caller MUST fail with `FORBIDDEN`.

## Default deny

**AEVC-AUTH-0003** Any protected action not explicitly allowed by a valid capability chain MUST be denied (`FORBIDDEN`, `missing_action` set). The Namespace's root principals (named at `CreateNamespace`) hold every action in their Namespace; they are the trust roots of all chains.

**AEVC-AUTH-0004** Every protected state mutation and every read MUST pass through runtime authorization. Linking the runtime into a process MUST NOT confer additional authority.

## Actions

Core actions: `namespace.read`, `changepack.create`, `changepack.mutate`, `changepack.seal`, `changepack.reopen`, `changepack.abandon`, `execution.start`, `execution.cancel`, `observation.append`, `evidence.append`, `verification.run`, `evaluation.run`, `changepack.promote`, `baseline.create`, `object.read`, `object.exchange`, `extension.register`, `extension.invoke`, `provider.register`, `principal.register`, `policy.register`, `grant.issue`, `grant.revoke`, `quarantine.manage`. Extensions may define additional namespaced actions (for example `kv.write`), which are required through their effect declarations.

| Command | Action | Command | Action |
| --- | --- | --- | --- |
| CreateNamespace | runtime administrator | StartExecution | `execution.start` (+ resource scope) |
| RegisterPrincipal | `principal.register` | HeartbeatExecution, CompleteExecution, FailExecution | `execution.start` |
| IssueCapabilityGrant | `grant.issue` | CancelExecution | `execution.cancel` |
| RevokeCapabilityGrant | `grant.revoke` | SubmitEffectProposal | effect's `required_actions` on target |
| RegisterPolicy | `policy.register` | AppendObservation | `observation.append` |
| Register/UnregisterExtension | `extension.register` | RegisterEvidence | `evidence.append` |
| RegisterProvider | `provider.register` | RunVerification | `verification.run` |
| CreateChangePack/RevisionPack | `changepack.create` | RunEvaluation | `evaluation.run` |
| Update*/Add*/Remove\* | `changepack.mutate` | RefreshQualification | `verification.run` |
| SealChangePack | `changepack.seal` | PromoteChangePack | `changepack.promote` |
| ReopenChangePack | `changepack.reopen` | CreateBaseline | `baseline.create` |
| AbandonChangePack | `changepack.abandon` | PutImmutableObject | `object.exchange` |
| Quarantine/ReleaseQuarantine | `quarantine.manage` | queries | `namespace.read`; object queries `object.read` |

## Replay protection

**AEVC-AUTH-0005** A runtime MUST reject (`REPLAY_DETECTED`) a request whose `issued_at` differs from its clock by more than the replay window (default 300 s) or whose `expires_at` has passed, and a command whose nonce was already used by the same caller within the window.

Nonces are consumed by committed commands only. Queries (including event subscriptions and object reads) are side-effect free and are not nonce-tracked: a captured query envelope can be replayed until its freshness window closes, returning what its signer may read. Clients that expose envelopes (for example in URLs) should set a short `expires_at`. A command that failed did not consume its nonce and can be resubmitted within the window; a client abandoning a command should let it expire rather than rely on its failure.

**AEVC-AUTH-0006** A command retried with the same `request_id` and an identical envelope MUST return the original receipt without re-executing. Reusing a `request_id` with a different envelope MUST fail with `REPLAY_DETECTED`. *(v0.2)* The request record is looked up after signature verification and caller resolution but **before** the freshness checks of AEVC-AUTH-0005, so a client that lost an acknowledgement recovers it for as long as the record is retained (AEVC-AUTH-0008), not only within the replay window.

**AEVC-AUTH-0008** *(v0.2; fixes D2/D3)* The UUIDv7 time of a request's `request_id` MUST lie within the replay window of its `issued_at` (`REPLAY_DETECTED` otherwise). A runtime retains request records for a configured horizon R (default 7 days, at least twice the replay window) and MAY delete a record once its request-ID time is older than now − R. A command whose `request_id` is not recorded and whose request-ID time is older than now − R MUST fail with `REPLAY_DETECTED` and `outcome_unknown: true`, without executing; a pruned request ID therefore never becomes a new request. A runtime MAY bound the request records retained per caller; a new command beyond that quota fails `RESOURCE_LIMIT` (retryable) without executing. Replay recovers an outcome only within R; beyond it, outcomes are found through receipts and subject queries.

**AEVC-AUTH-0009** *(v0.2)* Receipts remain retrievable after their request records are pruned: `GetReceipt` returns a receipt object and `ListReceipts` lists the Namespace's receipts in digest order, optionally for one caller, paged by `after`/`limit`. Both need `namespace.read`; reading another caller's receipts additionally needs `object.read`.

## Audit

**AEVC-AUTH-0007** Authorization denials of authenticated requests in an existing Namespace MUST be recorded as `authorization.denied` journal events (actor, action, error code), in a transaction separate from the rejected command. *(v0.2)* A processed denial MUST be durably recorded before the authorization-denied response is returned; if it cannot be recorded, the runtime MUST return that failure instead of the denial. A runtime MAY refuse requests for overload *before processing them*: after authenticating the caller and before evaluating any authorization, with `RESOURCE_LIMIT`. Such a refusal does not depend on what the authorization outcome would have been, records nothing in the journal, and is not a denial. It MAY be counted in telemetry, which MUST be identified as volatile and best-effort.
