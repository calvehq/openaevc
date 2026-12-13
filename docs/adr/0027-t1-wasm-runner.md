# 0027. T1 extension runner: WASM guests under an embedded interpreter (M5, plan §8.2)

- Status: **accepted by the owner (2026-11-28)**: pinned bytes, metered, fail-closed; platform and resource-limit gates retained (implemented on `feat/v0.2.0`).
- Date: 2026-11-19

## Context

Plan §8.2 prefers a T1 restricted guest for untrusted semantic extensions and M5 requires a
WASM runner with memory, fuel and deadline limits, no inherited authority and no unconfined
fallback. The reference host only had native runners (T3 unconfined, T2 bubblewrap).

## Decision

1. **Engine: `wasmi` 2.0.1** (pure Rust interpreter, MIT/Apache-2.0, MSRV 1.86), behind the
   optional `wasm` feature of the `openaevc` crate (`full` and `openaevcd` enable it). Chosen
   over Wasmtime for its small dependency tree and pure-Rust build (no JIT, no C toolchain);
   resumable out-of-fuel calls let the host enforce the wall-clock deadline between fuel slices.
   Cost: interpretation is slower than JIT; acceptable for extension workloads that are mostly
   protocol traffic. 2.0.0 was yanked upstream and is not used.
2. **ABI: the existing framed protocol over byte streams** (`aevc.read`, `aevc.write`) plus
   `aevc.artifact_digest`. Native and WASM extensions share one wire protocol, one host session,
   one set of deadline/frame/host-call checks, and the Rust `serve_on` helper. No WASI: a module
   importing anything else fails to instantiate.
3. **Selection by artifact bytes** (`\0asm`), never by manifest; a WASM artifact never runs
   natively, and without the feature it is refused (`SANDBOX_UNAVAILABLE`).
4. **Pinning without a window:** the bytes hashed are the bytes executed.
5. **Limits:** 64 MiB linear memory, 5 M fuel per slice, 20 G total fuel, the invocation
   deadline, 16 MiB per transfer; one memory, one instance.

## Consequences and limits

- A guest stopped at its deadline keeps its interpreter thread until the next host call or fuel
  slice (≤ one slice of work); it holds no host resources.
- Guest SDK support exists for Rust (`extensions/wasm-fixture` shows the ~40 lines of glue);
  other languages need the same three imports.
- Not done: operation descriptors and streaming for guests (separate M5 items), Windows/macOS
  runs (PENDING_EXTERNAL; the interpreter itself is platform-independent).
