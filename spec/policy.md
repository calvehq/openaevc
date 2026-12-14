# Policy

Authority asks _may this actor attempt this operation?_ Policy asks _does the current protocol evidence satisfy the gates required for this transition?_ Policy never grants authority.

## PolicyDocument

An immutable `policy_document` object: a namespaced `name`, optional `description`, and a non-empty list of rules with unique IDs. Every rule is a boolean expression; a document allows only if all of its rules hold.

Expressions (JSON: an object with exactly one operator key):

| Operator                                 | Holds when                                               |
| ---------------------------------------- | -------------------------------------------------------- |
| `all: [e...]` / `any: [e...]` / `not: e` | boolean combination (`all: []` is true, `any: []` false) |
| `eq` / `ne: {fact, value}`               | fact present and equal / not (`ne` is exactly `not eq`)  |
| `lt` `le` `gt` `ge: {fact, value}`       | fact is an integer and compares as stated                |
| `in: {fact, values}`                     | fact present and equal to one of `values`                |
| `contains: {fact, value}`                | fact is a set containing `value`                         |
| `exists: {fact}`                         | fact present                                             |
| `verifier: {kind, status}`               | fact `verification.<kind>.status` equals `status`        |
| `evaluator: {kind, verdict}`             | fact `evaluation.<kind>.verdict` equals `verdict`        |
| `evidence: {kind}`                       | fact `evidence.<kind>.count` ≥ 1                         |

Runtime evidence facts *(v0.2)*: `evidence.<kind>.producers` (set of principal IDs) and `evidence.<kind>.host_count` (AEVC-EVD-0004).

Extension-provided facts use namespaced names and are tested with the generic operators.

## Fact ownership

Policy is only as trustworthy as its facts. The runtime alone produces the facts it derives from authenticated records; every extension fact has exactly one owning extension.

**AEVC-POL-0007** Facts whose first segment is `verification`, `evaluation`, `evidence`, `candidate` or `aevc` are runtime facts. An extension output (verify, evaluate or compose result, or a `fact.emit` host call) containing such a fact MUST fail the invocation with `EXTENSION_FAILED`, recording nothing. When the fact map is assembled, runtime facts are inserted last and no extension fact can displace one. *(v0.2; fixes D5.)*

**AEVC-POL-0008** An extension fact MUST be owned by the extension that produced it. Under contract 0.1 an extension's fact namespace is its registered ID. A namespace `N` contains a fact `F` only when `F == N` or `F` continues `N` after a `.` or `/` boundary (bytewise; `org.examplex.a` is not in `org.example`). The owner of `F` is the registered extension (active or not) of the Namespace with the longest such match, regardless of registration order. An invocation fails with `EXTENSION_FAILED`, recording nothing, if any fact is not a namespaced name, is not owned by the producer, appears twice in one output (output map plus `fact.emit` calls), the output has more than 1024 facts, or a set fact has more than 10 000 members. When qualification or promotion assembles the fact map, every stored extension fact is re-attributed against the current registry; a fact whose owner is no longer its producer, or that two results (including two kinds of one extension) produced, makes the decision fail with `EVIDENCE_INVALID` and no decision is recorded. Conflicts are never resolved last-write-wins. *(v0.2; fixes D5.)*

**AEVC-POL-0009** *(v0.2)* A contract-0.2 extension's fact namespace is its declared `fact_namespace`, or its ID. Registration MUST be refused (`CONFLICT`, nothing recorded) when a contract-0.2 namespace overlaps, under segment-aware comparison in either direction, the namespace of any other registered extension, or when any extension's namespace overlaps a registered contract-0.2 namespace. AEVC-POL-0008's longest-owner rule continues to govern nested contract-0.1 namespaces.

**AEVC-POL-0001** Fact names and kinds in expressions MUST be namespaced names; nesting deeper than 64 levels, empty rule lists and duplicate rule IDs are invalid (`INVALID_ARGUMENT`).

**AEVC-POL-0002** Policy evaluation MUST be deterministic and side-effect free: it reads only the policy documents and the canonical fact map (no network, filesystem, clock or randomness), so the same inputs always produce the same decision.

**AEVC-POL-0010** *(v0.2)* Policy has no clock. Facts under `aevc.` are reserved for the runtime and v0.2 defines none, in particular no time or clock fact; `RegisterPolicy` MUST reject (`INVALID_ARGUMENT`) a document whose expressions reference an `aevc.` fact, so that no policy is evaluated against a time fact that is merely absent. An attestation's expiry is checked by a verifier at run time; because results bind to the candidate and promotion re-assembles the current facts, re-running the verifier after expiry returns `FAIL` and the pack can no longer qualify or promote on the old result. Time-based expiry inside policy is deferred to v0.3.

**AEVC-POL-0003** No scripting language or externally defined operator is permitted in protocol 0.1; unknown operators fail to decode.

## Gates and decisions

Each Namespace has mandatory policies (`RegisterPolicy{mandatory: true}`). A pack may add `required_policies`. Qualification evaluates the union of both.

**AEVC-POL-0004** A pack's policies can only add gates: mandatory Namespace policies are always evaluated, and protocol 0.1 defines no override.

**AEVC-POL-0005** Each qualification attempt records an immutable `policy_decision` object: subject (pack, generation, candidate), the evaluated policy digests, the complete fact map, the outcome (`ALLOW`/`DENY`) and every rule result. A pack with no applicable policies is allowed.

**AEVC-POL-0006** Policy decisions cannot authorize anything; promotion additionally requires `changepack.promote` authority.
