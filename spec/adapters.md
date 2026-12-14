# External resource adapters *(v0.2)*

An adapter connects OpenAEVC to an external system of record (a source repository, a document
store, a ledger) without making that system a protocol dependency (plan §11, ADR 0043). An
adapter is an extension. Its contract is a set of extension-defined operations (AEVC-EXT-0017)
with fixed names and contract version, so discovery, version negotiation, capability grants,
side-effect classes and bounded streaming are those of the extension contract. Nothing here
names a vendor, a version-control system or a consumer, and no field is specific to one.

The contract's operations are identified by namespace `org.openaevc.adapter`, contract version
`1`:

| Operation | Side-effect class | Streaming | Input | Output |
|---|---|---|---|---|
| `describe` | `pure` | `none` | `{}` | `{resource_kinds, identity, confidence, scopes}` |
| `resolve` | `pure` | `none` | `{kind, locator}` | `{kind, locator, version}` |
| `compare` | `pure` | `none` | `{kind, locator, from, to}` | `{changed, added, removed}` |
| `read` | `pure` | `bounded_stream` | `{kind, locator, version, path}` | `{content_digest, length}` and the content as a stream |
| `publish` | `external` | `none` | `{kind, locator, expected_version, content_digest, idempotency_key}` | `{outcome, version?}` |
| `reconcile` | `pure` | `none` | `{kind, locator, idempotency_key}` | `{outcome, version?}` |

`version` and `content_digest` are content digests (`sha256:<hex>`); `locator` is opaque to the
host. An adapter declares the operations it implements; `describe` is mandatory, the others are
optional, and a host offers and invokes only declared and offered operations (AEVC-EXT-0017).

**AEVC-ADP-0001** An adapter MUST declare `describe@1` under namespace `org.openaevc.adapter`, and MUST declare each other contract operation it implements at the same contract version with exactly the side-effect class and streaming profile in the table above. The contract version is negotiated by declaration: a host that implements contract `1` treats an adapter declaring any other version under this namespace as not an adapter it can use. A host MUST NOT invoke an adapter operation that is not declared with that identity, class and profile: it is refused before the extension starts, so an unsupported operation is never attempted.

**AEVC-ADP-0002** Every adapter output is a claim by the adapter, never a grant of authority. `describe`'s `confidence` (`authoritative` or `advisory`) and `scopes` are informational: an adapter does not become trusted, verified, compatible or authorized by asserting it, and its outputs bypass no host-controlled verification, qualification, policy or promotion rule. Adapter results reach protocol state only through the ordinary authorized commands of the caller (effects, evidence, verification), under the caller's grants, and are then subject to the same binding, provenance and trust-class rules as any other input (ADR 0014, ADR 0023).

**AEVC-ADP-0003** `resolve` maps a mutable reference (`locator`) to an immutable identity (`version`). A consumer binds that exact identity into the `version` of the `ResourceRef`s it submits, so the candidate, its results and its acceptance are bound to an immutable subject. Before relying on an earlier resolution for acceptance, the consumer resolves the reference again; if the version changed, the earlier subject MUST NOT be accepted as if it were current.

**AEVC-ADP-0004** Content identity is decided by the host, not the adapter. For `read`, the host MUST compute the digest of the streamed bytes (AEVC-EXT-0018) and MUST refuse the result when it differs from the output's `content_digest` or from the digest the caller expected; streamed bytes are discarded unless the invocation succeeds. Content becomes authoritative only when stored as an immutable object, whose digest the runtime verifies (AEVC-OBJ-0001).

**AEVC-ADP-0005** `compare` and `read` let a consumer inspect differences and selected content without materializing a whole project; no operation of the contract requires materialization. A consumer that needs files materializes only the items it selects, from `read` with the digest it expects, so materialization is selective and conditional on identity. `read` is bounded by the host's stream limits and fails closed when they are exceeded.

**AEVC-ADP-0006** `publish` is an external side effect. It MUST carry an `idempotency_key` and the `expected_version` of the reference (a conditional publication). Its outcome is `published` (with the new `version`) or `conflict` (the reference is not at `expected_version`; nothing was published). This is the contract's conflict evaluation: it detects a concurrent change to the reference, and makes no claim about whether two changes could be merged. If the invocation fails, times out or returns anything else, the outcome is unknown: the host MUST NOT retry the publication automatically and MUST NOT report it as published or as not published. The outcome is established only with `reconcile`, by the same `idempotency_key`, whose `outcome` is `published` (with `version`) or `absent`.

**AEVC-ADP-0007** Adapter failures are extension errors whose `code` is one of `not_found`, `conflict`, `unauthenticated`, `forbidden`, `unavailable`, `timeout`, `invalid` and `unsupported`. Every invocation runs under the host's deadline; an expired deadline is a failure of the invocation (for `publish`, an unknown outcome). The host grants an operation only the capabilities its descriptor declares and the caller allows. Secrets reach an adapter only through the `secret.read` host capability granted for the invocation (AEVC-EXT-0005); an adapter MUST NOT return secret material in any output, and a host never records adapter outputs that it did not admit through a command.

*Informative.* The reference host side is `openaevc::extension::adapter`: it checks declarations,
grants an operation only the capabilities it declares and the caller allows, computes `read`
digests, and reports a publication as `Published`, `Conflict` or `Unknown`, with no retry. The
reference daemon invokes no adapter operations; an embedding application does, then submits
what it accepts through ordinary commands. The conformance cases `adapter.consumer_workflow` and
`adapter.host_contract` exercise the contract against a fixture adapter over a versioned
key/value tree, standing in for an external consumer. They show the interfaces suffice; they are
not evidence that any particular consumer or adapter works.
