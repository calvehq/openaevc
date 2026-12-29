# Operating `openaevcd`

## Install and initialize

```sh
openaevcd init --data-root /var/lib/openaevc --config-out /etc/openaevc/openaevcd.toml \
  --admin-key-out /etc/openaevc/admin.json
openaevcd check-config --config /etc/openaevc/openaevcd.toml
openaevcd run --config /etc/openaevc/openaevcd.toml
```

`init` creates the data-root schema and the runtime signing key (`runtime-key/ed25519.seed`, mode 0600) and never overwrites an existing key. The admin key file (`{id, seed, public_key}`) is the only credential that can create Namespaces; keep it offline.

## Configuration

`openaevcd print-effective-config` shows the file plus environment overrides with secrets redacted. Sections:

| Section | Keys |
| --- | --- |
| `[listen]` | `unix_socket` (default `<data_root>/openaevcd.sock`), `tcp` (loopback only), `[listen.tls]` `address`, `certificate`, `private_key` |
| `[runtime]` | `replay_window_ms`, `request_retention_ms` (default 7 days, ≥ 2 × replay window), `checkpoint_interval`, `lease_ms`, `heartbeat_interval_ms`, `audit_denials`, `max_page` (default 1000, at least 1: the most results or entries one page reads), `max_query_response_bytes` (default 64 MiB: a larger query answer fails `RESOURCE_LIMIT`, never truncated), `max_event_scan` (default 10 000: journal events one `ListEventPage` reads), `max_namespace_queue` (default 64: commands that may hold or await one Namespace's writer lock; one more gets `RESOURCE_LIMIT`), `max_blob_total_length` (default 4 GiB: largest `blob_manifest` content admitted), `max_inflight_per_principal` (default 64: requests one caller may have in flight per Namespace; one more is refused for overload before it is processed), `max_inflight_per_namespace` (default 1024: the same, across all callers of a Namespace), `max_staged_bytes_per_principal` (default 8 GiB: chunk-staging reservation per principal and Namespace), `staging_window_ms` (default 24 h: a staging session expires this long after its last activity) |
| `[storage]` | `durability` (`full`/`normal`), `inline_threshold`, `auto_migrate` |
| `[extensions]` | `directories`, `deadline_ms` (protocol budget, from the extension's `hello`), `startup_ms` (spawn until `hello`, ADR 0037), `preflight_ms` (host-side artifact verification before startup, default 120000; expiry is `RESOURCE_LIMIT`, `preflight_deadline`), `verify_concurrency` (default 2) and `verify_queue` (default 64; beyond is `RESOURCE_LIMIT`, `verification_busy`), `max_frame_bytes` |
| `[limits]` | `max_request_bytes`, `request_timeout_ms`, `event_buffer`, `slow_consumer_timeout_ms`, `tick_interval_ms`, `shutdown_grace_ms` |
| `[telemetry]` | `log_format` (`text`/`json`), `log_level`, `metrics` |

Non-loopback listeners must use TLS.

## Extensions and OS privileges

Registered extensions run as child processes with the daemon's OS identity. OpenAEVC's host capabilities restrict what an extension may ask the runtime for, not what the process may do on the machine: the reference host does not sandbox it (spec/security-model.md). For a deployment that must contain extension code:

- run `openaevcd` as a dedicated user, and keep extension directories writable only by administrators (digest pinning is checked before each spawn, not atomically with it);
- register only extensions you would run as that user, or wrap each extension entrypoint in a launcher that drops to a separate unprivileged user or sandbox (container, seccomp/AppArmor, sandbox-exec) with no access to the data root or `runtime-key/`;
- keep the admin key off the host.

## Health and metrics

- `GET /v1/health/live` — process is up.
- `GET /v1/health/ready` — accepting requests (false while starting or draining).
- `GET /v1/metrics` — Prometheus text: commands, queries, authorization denials, lost executions, extension invocations and failures, fencing conflicts (`openaevc_fence_conflicts_total`) and requests refused for overload before processing (`openaevc_overload_rejections_volatile_total`: volatile, best-effort, reset at restart, never journalled). Every processed denial is journalled durably before its response.
- `GET /v1/info` — protocol, contract and implementation versions.

Logs are structured (`tracing`); secrets and payloads are never logged.

## Shutdown, backup and restore

`SIGTERM`/`SIGINT` stop accepting connections and drain for `shutdown_grace_ms`. For a consistent backup, stop the daemon and copy the whole data root; the data root is locked (`locks/runtime.lock`) while the daemon runs.

**One host per data root (ADR 0032).** The lock excludes a second process on the same host only. The data root also records its owning host in `locks/owner`, and an opener on any other host is refused (`CONFLICT`, "multi-host access to one data root is unsupported"). A clean shutdown releases ownership, so a cleanly stopped root can be moved. After a crash, move it only once you are sure no runtime on the old host uses it, and then run `openaevc-migrate take-over <data-root> --from <old host> --confirm-quiescent <old host>`. Use the host exactly as the refusal names it. This is a refusal, not a coordinator: multi-host writers are unsupported, including on network filesystems.

```sh
openaevc-inspect verify-journal /var/lib/openaevc   # journals, objects and indexes (daemon stopped)
# Re-run one recorded contract-0.2 apply_effect against its host-call transcript (daemon stopped).
# A native artifact runs unconfined on this host, so the approval flag is explicit.
openaevc-inspect replay-effect /var/lib/openaevc --namespace <ns> --pack <pack> --effect <effect> --approve-unconfined
# The derived ChangePack status index (ADR 0030; daemon stopped): status, verify, rebuild or drop.
openaevc-inspect index verify /var/lib/openaevc
```

The derived index only speeds up listings. A missing, stale or damaged index makes a listing fall back to the authoritative scan (`index_stale: true`), and never shortens or changes an answer. Roots written by earlier v0.2 development builds keep a version-1 index, which is not used until `openaevc-inspect index rebuild`. `GetProjectionHealth` reports whether the index is usable.

On startup the runtime verifies the schema version, the committed objects and every journal from its last signed checkpoint. Corruption stops startup with `STORAGE_INTEGRITY_ERROR`; restore from backup — the runtime never repairs state silently.

## Upgrades

Upgrading from v0.1.0 to v0.1.1 requires no data-root migration because both releases use schema 1.
Upgrading from v0.1.1 to v0.1.2 requires no data-root migration (schema 1). Qualification and promotion now reject stored verification or evaluation results that exceed the extension fact-size limits; rerun verification to replace them.
Use the extension's registered ID followed by a dot as the prefix for its fact keys, and update policies that refer to the old keys.
Re-register rebuilt extensions with their new artifact digests. If qualification or promotion rejects older facts, rerun verification with the updated extension.
See the [extension authoring guide](../extension-authoring/README.md#2-handle-operations).

Data-root migrations are forward-only. A newer release refuses an older schema until started with `openaevcd run --migrate` (or `storage.auto_migrate = true`); an older release refuses a newer schema. See `COMPATIBILITY.md`.

## Garbage collection

```sh
openaevcd gc --config /etc/openaevc/openaevcd.toml --grace-seconds 3600   # daemon stopped
```

Removes bytes no Namespace indexes (crash leftovers, abandoned uploads) older than the grace period. Accepted history — every object indexed in any Namespace — is never removed.

## Conformance of a deployment

```sh
openaevc-conformance --profile FULL --target remote --endpoint 127.0.0.1:7878 \
  --admin-key admin.json --extensions /var/lib/openaevc/extensions --checkpoint-interval 1000
```

Run it against a staging instance: it creates Namespaces and objects.
