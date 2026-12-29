# Evidence

Evidence is an immutable, content-addressed `evidence` object: ID, namespaced kind, producer, pack, generation, candidate digest, payload (digest of a `blob` object), media type, optional schema reference, source nodes, optional extension reference and creation time.

Evidence enters through `RegisterEvidence` (action `evidence.append`) or as attachments produced by a verifier during `RunVerification`; nothing else (in particular no imported object) is accepted as a verification or evaluation input (`EVIDENCE_INVALID`, object-exchange.md). The `producer` is always the registering principal. The optional extension reference of registered evidence is the registrant's claim about which extension produced the payload; the runtime checks only that the extension is registered, so consumers must not treat it as proof of origin. Attachments produced during `RunVerification` carry the verifier's extension reference as established by the host.

**AEVC-EVD-0001** Evidence MUST bind to the pack's current sealed generation and candidate digest. Registering evidence for any other generation or candidate fails with `EVIDENCE_INVALID`.

**AEVC-EVD-0002** Evidence produced for an earlier generation is historical only; it never contributes facts to, and can never be an input to, qualification of a later generation.

Evidence of kind `k` bound to the current subject contributes the fact `evidence.<k>.count`.

## Trust classes *(v0.2; ADR 0023)*

Every input to a decision has a class the runtime derives from authenticated records or from what it did itself; nothing declares its own class, and imports never change one.

| Class | What | How the runtime knows | Contributes to qualification |
|---|---|---|---|
| 1 Runtime fact | state, counts, `candidate.*`, `policy_decision` | computed by the runtime | through policy |
| 2 Host-run result | `verification_result`, `evaluation_result`, verifier attachments | an invocation this runtime made; extension reference set by the host | only as AEVC-VRF-0006 allows |
| 3 Principal claim | `RegisterEvidence`, observations | `producer` is the authenticated principal; `extension` is a claim | only as `evidence.<k>.*` facts a policy names |
| 4 Authenticated attestation | a class-3 payload whose signature a declared verifier checked | that verifier's class-2 result | authenticity is not truth or sufficiency: policy decides |
| 5 Policy-qualified | an `ALLOW` decision | AEVC-VRF-0005 | — |

**AEVC-EVD-0003** *(v0.2)* Evidence objects created by a v0.2 runtime carry `origin`, which only the runtime sets: `HOST_INVOCATION` for attachments produced during `RunVerification`, `REGISTERED` for `RegisterEvidence`. A command that supplies `origin` MUST fail `INVALID_ARGUMENT`. Evidence objects without `origin` (written by v0.1) remain valid and count as `REGISTERED`.

**AEVC-EVD-0004** *(v0.2)* Besides `evidence.<k>.count`, evidence of kind `k` bound to the current subject contributes `evidence.<k>.producers` (the set of producing principal IDs, testable with `contains`) and `evidence.<k>.host_count` (how many have origin `HOST_INVOCATION`), so a policy can require evidence from a specific principal, such as a CI service, rather than from the agent whose work is being judged.
