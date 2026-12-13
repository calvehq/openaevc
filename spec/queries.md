# Checkout-free inspection queries *(v0.2)*

These read-only queries let a caller inspect immutable facts and authoritative state without
materializing any domain project (plan §10). They require `namespace.read`, the same
authority as `GetChangePack` and the individual result getters, so they disclose nothing those
do not. High-cardinality results are bounded by `limit` (clamped to the runtime's page
maximum) and keyset-paged by a stable key. Each answer comes from authoritative records and
names the journal sequence it observed (`source_seq`) where relevant. Unknown filters are
validation errors (`INVALID_ARGUMENT`), never a fallback to an unfiltered read.

**AEVC-QRY-0001** `ListPackResults{pack, result?, generation?, after?, limit?}` MUST return the pack's recorded results (`result` is one of `evidence`, `verification`, `evaluation`, `decision`) in creation order. Each entry carries `type`, `digest`, `kind`, `generation`, `candidate`, `sequence` and `outcome`; `next` is the last `sequence` returned while more remain. A page never repeats a result. Results are immutable, so later pages show results recorded after the first page but never change earlier ones. An unknown pack fails `NOT_FOUND`.

**AEVC-QRY-0002** `GetPackStatus{pack}` MUST explain the pack's position from authoritative records: its `state`, `generation` and `candidate`; its latest policy `decision` with `outcome`, whether it is `current` (bound to the current generation and candidate) and its `failed_rules` (policy and rule identifiers only); the number of `stale_results` bound to other generations; `waits_on`, the direct prerequisites that are not promoted; and `blocked`, true for a sealed pack without a current `ALLOW` decision. It MUST NOT include facts or rule inputs beyond what `GetPolicyDecision` discloses under the same authority.

**AEVC-QRY-0003** `ListBaselines{after?, limit?}` MUST return the Namespace's Baselines `{baseline, digest}` keyset-paged by Baseline ID, with `next` while more remain.

**AEVC-QRY-0004** `CompareBaselines{a, b}` MUST return the PromotedPack digests only in `a`, only in `b` and common to both, plus the lineage heads only in either, each sorted. It compares immutable Baselines and never consults a "current" Baseline.

**AEVC-QRY-0005** `GetProjectionHealth{}` MUST report each derived index's descriptor and whether it is usable; when it is not, listings that could use it are served by the authoritative scan (AEVC-LIFE-0012). A missing or unusable index is never reported as an empty result.

**AEVC-QRY-0006** `GetDependencyClosure` and `GetAffectedNodes` accept `max_depth` and `limit`. With either, the result is `{nodes, truncated}`. Nodes are visited breadth-first from the start node, at most `max_depth` edges away and at most `limit` nodes (clamped to the page maximum). Cycles are visited once, and `truncated` is true exactly when a reachable node was left out. Without either, the v0.1 unbounded array is unchanged.
