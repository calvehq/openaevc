# Capabilities

A capability grant is a `SignedGrant`: a `GrantBody` plus the issuer's Ed25519 signature over `canonical(body)` in the `grant` domain.

| Field | Meaning |
| --- | --- |
| `id` | `grt_` identifier chosen by the issuer. |
| `namespace` | Namespace the grant is valid in. |
| `issuer` / `subject` | Issuing principal / receiving principal (may be an ACTOR). |
| `actions` | Set of action patterns: exact (`changepack.seal`), `prefix.*`, or `*`. |
| `resources` | Resource selectors `{kind, locator_prefix?}`; `kind` is exact, `prefix.*` or `*`. Empty means all resources. |
| `constraints` | Namespaced constraint map. Protocol 0.2 defines exactly one constraint, `aevc.packs` (AEVC-CAP-0009); any other constraint is rejected (AEVC-CAP-0006). Protocol 0.1 runtimes reject every constraint, which fails closed. |
| `not_before` / `expires_at` | Validity window `[not_before, expires_at)`. |
| `delegation_depth` | How many further delegation levels are allowed. |
| `parent` | Object digest of the parent's `capability_grant` object, for delegated grants. |
| `nonce` | Issuer-chosen uniqueness value. |

A pattern `p.*` matches any action or kind with prefix `p.` (at least one more segment).

## Validity

**AEVC-CAP-0001** A grant MUST be rejected unless its signature verifies with the issuer's registered key, its namespace matches, and `not_before <= now < expires_at` (`UNAUTHORIZED` for a signature that does not verify with the issuer's key, `FORBIDDEN` for a namespace mismatch or a grant not yet valid, `CAPABILITY_EXPIRED` after expiry).

**AEVC-CAP-0002** A grant without `parent` is valid only when its issuer is a root principal of the Namespace. Unknown issuers and unknown parents fail closed.

**AEVC-CAP-0003** A delegated grant is valid only when: its parent is valid; the parent's `subject` is the child's `issuer`; the parent's `delegation_depth` > 0 and the child's depth is strictly lower; the child neither outlives nor predates the parent; every child action pattern is covered by a parent pattern; every child resource selector is covered by a parent selector (a child with no selectors is only covered by a parent with none); and every parent constraint appears in the child unchanged or narrowed under that constraint's rule *(v0.2; for `aevc.packs` the child's set is a subset of the parent's; an unconstrained parent may delegate a constrained child)*.

**AEVC-CAP-0004** `IssueCapabilityGrant` MUST be called by the grant's issuer, who must hold `grant.issue`. The runtime validates the whole chain at issue time and again at every use.

**AEVC-CAP-0012** *(v0.2, DEV-18 (b))* `IssueCapabilityGrant` refuses a structurally malformed grant — no actions, an empty validity window, a grant namespace different from the request's, a malformed `aevc.packs` value, or any constraint type the protocol version does not define (AEVC-CAP-0006) — with `INVALID_ARGUMENT`. It refuses a well-formed delegation that widens actions, resources or constraints, outlives or predates its parent, does not lower `delegation_depth` (or has a depth-0 parent), names an unknown parent, is not rooted, is submitted by anyone other than its issuer, or whose issuer is not its parent's subject, with `FORBIDDEN`. A signature that does not verify is `UNAUTHORIZED` (AEVC-CAP-0001). When the parent chain is otherwise valid but has lapsed, AEVC-CAP-0010 decides between `CAPABILITY_EXPIRED` and `CAPABILITY_REVOKED`.

**AEVC-CAP-0006** A grant carrying any constraint this protocol version does not define and enforce MUST be rejected (`INVALID_ARGUMENT` at issue, never honoured at use); protocol 0.2 defines only `aevc.packs`. An implementation that honoured a constraint it does not enforce would grant more than the issuer intended. *(v0.2: `aevc.max_operations` is reserved for a later version and is rejected.)*

## Revocation

**AEVC-CAP-0005** `RevokeCapabilityGrant` records an immutable `revocation` object and adds the grant to the Namespace revocation registry. A revoked grant and every grant delegated from it (directly or transitively) MUST fail with `CAPABILITY_REVOKED` from that point on. Revocation cannot be undone; issue a new grant instead. The revoker must hold `grant.revoke` and be the grant's issuer or a root principal. *(v0.2, DEV-18 (d))* A new, authenticated and authorized command revoking a grant that is already revoked fails with `ALREADY_EXISTS` and changes nothing (no revocation object, no event); the authorization and issuer checks come first, so an unauthorized caller never learns a grant's revocation state. An identical-envelope retry of the original revocation returns its original receipt (AEVC-AUTH-0006).

## Matching

To authorize `(principal, action, resource?)` the runtime considers the principal's grants whose action patterns match and whose selectors match the resource, and succeeds with one whose chain is valid.

**AEVC-CAP-0010** *(v0.2, DEV-18 (a))* Every matching chain is considered, and the operation is allowed if any chain is fully valid. Otherwise the error is decided over the matching chains that would authorize if they had not lapsed (every other check passes: signature, namespace, constraints, rooting, attenuation, depth, lifetime nesting, `not_before`): `CAPABILITY_EXPIRED` if any such chain contains an expired grant; otherwise `CAPABILITY_REVOKED` if any such chain contains a revoked grant; otherwise `FORBIDDEN` with `missing_action`. A chain that is both expired and revoked reports `CAPABILITY_EXPIRED`. A chain failing any other check never contributes `CAPABILITY_EXPIRED` or `CAPABILITY_REVOKED`. Scope authorization (AEVC-EXE-0002) and effect authorization (AEVC-EXE-0007) use the same rule. Storage and integrity failures are not authorization answers: they abort with `INTERNAL` or `STORAGE_INTEGRITY_ERROR` (AEVC-CAP-0008), never `FORBIDDEN`.

**AEVC-CAP-0011** *(v0.2, DEV-18 (c))* When several chains are valid the runtime MAY use any of them (the reference runtime takes the first in grant-ID order). The decision records that chain's exact grant digests, leaf first (AEVC-CAP-0007), and the recorded chain is the one revalidated at seal and promotion (AEVC-LIFE-0008). The runtime MUST NOT substitute another valid chain to rehabilitate an effect, execution or decision whose recorded chain has since been revoked.

**AEVC-CAP-0007** A grant with resource selectors MUST only authorize resource-scoped checks on a matching resource. An action checked without a resource (every action in the command table except effect authorization) is authorized only by grants with no selectors, so `{actions: ["*"], resources: [kv.entry "a/"]}` never confers `grant.issue` or `changepack.promote`. A `locator_prefix` is a plain string prefix: issuers who mean a path segment include the separator (`"tenant-a/"`). The decision records the chain's grant digests (leaf first) as provenance.

**AEVC-CAP-0008** Authority lookups — principal, grant, parent grant, the grants of a subject and revocation state — MUST fail closed. A storage failure aborts the decision with retryable `INTERNAL` and a corrupt record with `STORAGE_INTEGRITY_ERROR`; neither is ever treated as "no such principal", "no such grant", "no grants" or "not revoked", and neither ever authorizes. The same holds for every level of a delegation chain and for the extension registry consulted at execution admission. *(v0.2; fixes D6.)*

**AEVC-CAP-0009** *(v0.2; fixes D8)* `aevc.packs` is a sorted, duplicate-free array of 1–256 pack IDs (`cpk_`/`rpk_`); a malformed value is `INVALID_ARGUMENT`. IDs need not exist yet when the grant is issued. Every pack-addressed command passes its pack to authorization: `UpdateChangePack`, `AddWorkUnit`, `UpdateWorkUnit`, `Add/RemoveActiveDependency`, `SealChangePack`, `ReopenChangePack`, `AbandonChangePack`, `QuarantineChangePack`, `ReleaseQuarantine`, `StartExecution` (including its scope checks), the worker commands of an execution (`HeartbeatExecution`, `SubmitEffectProposal` and its effect authorization, `AppendObservation`, `CompleteExecution`, `FailExecution`, `CancelExecution`; the execution's pack), `RegisterEvidence`, `RunVerification`, `RunEvaluation`, `RefreshQualification` and `PromoteChangePack`. A constrained grant authorizes a check only when the check names a pack in its set; a check without a pack (for example `CreateChangePack`, `grant.issue`, `namespace.read`) is never authorized by a constrained grant.

`fixtures/authority/matrix.json` is the normative authorization test matrix.
