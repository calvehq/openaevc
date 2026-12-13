# Events and the Audit Journal

Every Namespace has one append-only, hash-chained journal of immutable events.

| Field                    | Meaning                                                            |
| ------------------------ | ------------------------------------------------------------------ |
| `id`                     | `evt_` identifier.                                                 |
| `namespace`              | Owning Namespace.                                                  |
| `sequence`               | Per-Namespace sequence, starting at 1, incremented by exactly 1.   |
| `runtime_instance`       | Runtime instance that wrote the event.                             |
| `request_id` / `actor`   | Originating request and effective principal, when applicable.      |
| `kind`                   | Dotted event kind, e.g. `changepack.sealed`.                       |
| `body`                   | Kind-specific canonical body.                                      |
| `subjects`               | Typed IDs and digests the event concerns (subscription filtering). |
| `timestamp`              | Informative wall-clock time.                                       |
| `previous_hash` / `hash` | Hash-chain links.                                                  |

**AEVC-EVT-0001** Every successful state-changing command MUST append at least one event, and the state change and its events MUST become visible atomically (one transaction).

**AEVC-EVT-0002** Event sequences MUST be strictly monotonic per Namespace with no gaps; sequence, not timestamp, is the authoritative order.

**AEVC-EVT-0003** `hash = SHA-256(canonical(event with "hash" omitted) || previous_hash)` where `previous_hash` contributes its 32 raw bytes. The first event of a Namespace uses the all-zero SHA-256 value as `previous_hash`. Any modification, removal, reordering or relinking of events MUST be detectable by recomputing the chain.

**AEVC-EVT-0004** Whenever a commit's events include a sequence that is a multiple of `checkpoint_interval` (reference default 1000), the runtime writes, in the same transaction (command, denial audit or lease sweep alike), a `journal_checkpoint` object signed by its runtime key committing to that sequence and its event hash. `GetJournalCheckpoint` returns the latest one.

## Concurrency

**AEVC-EVT-0006** *(v0.2; D7, ADR 0026)* Commands of one Namespace are linearizable in journal order. An extension process started by a command MUST NOT delay queries, or other Namespaces' commands, for its duration. The reference runtime holds only the command's Namespace writer lock while an extension process runs, and releases its runtime-wide lock. A query whose authorization denial is journaled (AEVC-AUTH-0007) takes that Namespace's writer lock to append the denial. Work done without the runtime-wide lock MUST commit only after revalidation (INV-049):
- the Namespace's journal head is unchanged, which covers pack generations, leases, extension registrations and policies, since every change to them appends to that journal;
- the request ID and nonce are still unused;
- the caller's request-record quota still holds.

Otherwise nothing from that work is committed. When the head moved, the result is discarded and the command re-run at most once, then it fails with `CONFLICT`. An external-class verifier invocation is never re-run: the conflict marks it `INDETERMINATE` (AEVC-EXT-0014). Request freshness is judged once, when the command starts. A command that would wait behind more than the configured number of commands of its Namespace (reference default 64) fails with `RESOURCE_LIMIT`. This is concurrency within one runtime; multi-writer deployments remain unsupported.

## Event kinds

`namespace.created`, `principal.registered`, `grant.issued`, `grant.revoked`, `policy.registered`, `extension.registered`, `extension.unregistered`, `provider.registered`, `changepack.created`, `changepack.updated`, `workunit.added`, `workunit.updated`, `dependency.added`, `dependency.removed`, `changepack.sealed`, `changepack.reopened`, `changepack.abandoned`, `changepack.quarantined`, `changepack.released`, `changepack.qualified`, `changepack.disqualified`, `changepack.promoted`, `execution.admitted`, `execution.admission_replayed`, `execution.starting`, `execution.running`, `execution.heartbeat`, `execution.succeeded`, `execution.failed`, `execution.cancelled`, `execution.lost`, `effect.applied`, `effect.rejected`, `observation.appended`, `evidence.registered`, `verification.completed`, `evaluation.completed`, `qualification.evaluated`, `baseline.created`, `object.imported`, `authorization.denied`. A journal checkpoint is an object written in the commit it covers (AEVC-EVT-0004), not a separate event.

## Subscriptions

Consumers subscribe with a filter (Namespace, `after` cursor, kinds, subjects). Delivery is at-least-once in sequence order; consumers deduplicate by sequence. A consumer resumes by passing the last sequence it processed as `after` (over SSE: `Last-Event-ID`), without replaying earlier events.

**AEVC-EVT-0005** A subscription resumed with cursor `n` MUST deliver exactly the matching events with sequence greater than `n`, in order.

**AEVC-EVT-0007** *(v0.2)* A subscription opened by a protocol-0.2 request with a cursor greater than the Namespace's journal head MUST be refused (`INVALID_ARGUMENT`): the cursor does not belong to the journal served here (for example after a restore from an older backup), and the subscriber is never left waiting as if caught up. Protocol-0.1 subscriptions keep their 0.1 meaning. `ListEventPage` applies the same rule (AEVC-QRY-0008).

*Informative (v0.2, plan §10.4).* Cursors do not expire. The reference runtime never prunes the event journal: it is the hash-chained authoritative history (AEVC-EVT-0002, AEVC-EVT-0003), and state verification replays it from genesis (AEVC-REC-0005). So every sequence a consumer has seen stays resumable, and there is no gap, `CURSOR_EXPIRED` or `SNAPSHOT_REQUIRED` outcome. A slow subscriber is disconnected (AEVC-TRN-0004) and resumes from its last processed sequence without loss. An implementation that adds journal retention must first define an explicit expired-cursor error. It must never silently skip events.
