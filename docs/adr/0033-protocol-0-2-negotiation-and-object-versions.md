# 0033. Protocol 0.1/0.2 negotiation and content-decided object versions (DEV-07)

- Status: **accepted** (owner decision after step 7b, 2026-11-30: "implement real protocol
  0.1/0.2 negotiation and separately versioned canonical objects, extension contracts and
  stored schemas")
- Date: 2026-11-30

## Context

Step 7b found that the v0.2 runtime still advertised and stamped protocol `0.1.0`, while
objects of 0.1 kinds carried fields that v0.2 added (`evidence.origin`, result
`provenance.invocation`, …). Frozen v0.1.0 clients refused to decode them with `unknown
field`. That failed closed, but it broke AEVC-VER-0004, and nothing documented it. Plan
§13.1.1 asks for: track 1, the runtime advertises 0.1–0.2; track 6, new fields need new kinds or
versions, and v0.1 bytes never change.

## Decision

1. **Negotiation.** `SUPPORTED_PROTOCOL` is `0.1.0..=0.2.0` and `PROTOCOL_VERSION` (what this
   crate's clients send) is `0.2.0`. The SDKs negotiate the highest common version
   (AEVC-VER-0003) and send it in every envelope. The Rust SDK does this through
   `RemoteClient::connect`; Python, TypeScript and Go through `negotiate()`, which now selects
   instead of only checking. A v0.2 SDK talking to a 0.1 runtime therefore sends 0.1.
2. **Object versions are decided by content (AEVC-VER-0005).** An object is stamped `0.2.0`
   exactly when its kind is new in 0.2 or its body uses a field 0.2 added to a 0.1 kind;
   otherwise it is stamped `0.1.0`. Any other stamp is rejected (`CANONICAL_ENCODING_ERROR`),
   so one content has exactly one identity. A 0.1-representable object keeps the v0.1 bytes,
   digest and signatures whichever party builds it. This is why a blanket 0.2 stamp was
   rejected: it would give the same candidate two digests.
3. **The tables of what 0.2 added** (`protocol::compat`) are checked against the frozen v0.1.0
   schema. That schema is copied verbatim from tag v0.1.0 into
   `schemas/json/v0.1/openaevc.schema.json` (sha256
   `99e47d76e57eb2e179a176badb802a77865e1c874668d3179cad28f0d05967cf`).
   `tests/compat_tables.rs` derives every added field (nested ones included), command and
   query from the two schemas and requires the tables to equal that set. A protocol change
   that forgets the tables fails there; the test already caught one.
4. **0.1 requests keep 0.1 meaning (AEVC-VER-0006).** A request sent at 0.1 that uses a 0.2
   command, query or field (including nested ones such as `CreateChangePack.spec.baseline_context`)
   fails with `PROTOCOL_VERSION_UNSUPPORTED`, naming the feature. Where v0.2 would record more
   for the same request, it records the v0.1 form: a pack created at 0.1 records no Baseline
   context (ADR 0034).
5. **Unrepresentable objects are refused, explicitly (AEVC-VER-0007).** A 0.1 request's
   response never carries an object stamped 0.2: `GetObject`, the raw object read and every
   query result that embeds `{digest, envelope, canonical}` fail with
   `PROTOCOL_VERSION_UNSUPPORTED` ("cannot be represented under protocol 0.1.0").
6. **Security hardening is not reversed.** Evidence always carries its runtime-derived
   `origin` (ADR 0023 trust class), and extension results always carry invocation provenance
   (D4). Both are therefore 0.2 objects, and a 0.1 client cannot read them back. This is a
   documented compatibility exception (COMPATIBILITY.md), not something emulated.
7. **Other version tracks stay separate.** The extension contract is still negotiated 0.1/0.2
   in the handshake, and the extension wire `protocol` range follows `SUPPORTED_PROTOCOL`. The
   stored schema version is the store's `schema_version`, unchanged here and changed only by an
   explicit migration. Golden fixtures for v0.1 objects and the v0.1 request signature are
   byte-identical (`fixture-builder --check`); only the three 0.2 objects in `objects.json` and
   the chunked manifest were re-stamped.

## Consequences

- MA-28 rerun with the unmodified frozen v0.1.0 clients:
  - The two DEV-07 differences are now explicit `PROTOCOL_VERSION_UNSUPPORTED` refusals instead
    of decoder errors.
  - The frozen SDK e2e flows now end at an explicit refusal to return their sealed candidate.
    Its effects came from the contract-0.2 kv artifact and record `host_call_transcript` (D4),
    so it is a 0.2 object. The frozen Python SDK had read it leniently before; the steps after
    that point are no longer exercised by those flows.
  - Every expected exception is listed in COMPATIBILITY.md and in `compat_v01_clients`.
- Event bodies and derived query results (for example `GetChangePack`) are not versioned
  objects. A 0.1 client may see 0.2 event kinds and optional fields there. v0.1 clients
  already treat event kinds as open, and the frozen suite passes these cases.
- Error responses may carry the 0.2 `outcome_unknown` field (only when set). That is
  unchanged.
- Development data roots written by unreleased v0.2 builds may hold 0.2-content objects
  stamped 0.1.0. They now fail validation. No released data is affected, and no production
  migration exists or is needed.
