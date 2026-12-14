# 0018. Pack-scoped grants: the `aevc.packs` constraint (PADR-22, D8)

- Status: accepted
- Date: 2026-11-18

## Decision

- `authority::Request` carries `pack: Option<PackId>`; every pack-addressed command passes it,
  including execution worker commands (the execution's pack) and admission scope checks.
- `aevc.packs` is the only constraint defined: a sorted, duplicate-free array of 1–256 pack IDs.
  A constrained grant authorizes only checks naming a pack in its set; checks without a pack are
  never authorized by it. Unknown constraints (including the reserved `aevc.max_operations`)
  remain rejected.
- Delegation may narrow: each parent constraint appears in the child unchanged or narrowed (subset
  for `aevc.packs`); an unconstrained parent may delegate a constrained child.

## Consequences

v0.1 runtimes reject constrained grants (fail closed). The public `Request` struct gained `pack`
(breaking Rust API). `authorize_scope` keeps its 0.1 signature and never applies a constrained
grant (no pack context); `authorize_scope_for_pack` takes the pack.
