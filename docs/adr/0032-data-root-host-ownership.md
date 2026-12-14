# 0032. Data-root host ownership record (MA-14)

- Status: **accepted** (owner decision, 2026-11-30; proposed 2026-11-29)
- Date: 2026-11-30

## Context

Plan §16.2 MA-14 requires a multi-host writer race without a supported coordinator to end in
an explicit "unsupported" or a denial, with no implied cross-host single writer. The reference
store excluded a second writer only with an advisory OS lock (`locks/runtime.lock`,
`File::try_lock`). That lock spans the processes of one host. On a network filesystem whose
locks do not span hosts, a second host could open the same data root and write next to the
first. Nothing refused it, and nothing told the operator the configuration is unsupported.

## Decision

The owner accepted explicit host ownership with offline take-over. It is **single-host
protection, not distributed coordination**.

With the OS lock held, the store reads `locks/owner`, a small JSON record
`{host, pid, opened_at}`:

- No record, or a record naming this host: the opener writes its own record (temporary file,
  fsync, rename, directory fsync) and proceeds. On the same host the OS lock already
  guarantees that the previous owner is gone.
- A record naming another host: opening is refused with `CONFLICT`. The message says that
  multi-host access to one data root is unsupported and names the explicit take-over.
- A clean close removes the record. A crash leaves it, so the same host may reopen and any
  other host is refused.

**Take-over is offline and needs operator-confirmed quiescence.** `openaevc-migrate take-over
<root> --from <host> --confirm-quiescent <host>` (`SqliteOptions::take_over`, a `TakeOver`
with `quiescence_confirmed`):

- It must name exactly the recorded host (`INVALID_ARGUMENT` otherwise).
- The operator confirms that no runtime on that host still uses the root by repeating the
  host name. Without that confirmation the take-over is refused and nothing changes.
- Each take-over is appended, fsynced, to `locks/takeover.log` (`{from, to, pid, at}`).

**Shared-storage writable deployments are refused.** On Linux, opening a data root that lives
on shared or network storage is refused with `INVALID_ARGUMENT`. This covers NFS, SMB/CIFS,
Ceph, GlusterFS, SSHFS, Lustre, GPFS, OCFS2, GFS2, BeeGFS, AFS and FUSE object-store mounts.
The store detects this from the filesystem type of the mount holding the root, read from
`/proc/self/mountinfo`. Every open of the reference store is writable, so the refusal covers
every open; offline inspection of such a root starts from a local copy.

The host identity is the host name plus `/etc/machine-id` where present.
`SqliteOptions::host` overrides it; tests use it to simulate a second host.

## Consequences

- An unsupported configuration is refused where it can be observed, with a message naming it.
  This is a refusal, not a coordinator.
- Not excluded: two hosts that open a root with no record at the same instant, on a
  filesystem that does not span locks across hosts and is not recognized as shared (for
  example a block device mounted on two hosts at once, or an unlisted network filesystem).
  That configuration stays unsupported. No test or document claims cross-host
  linearizability.
- A real two-host test (two machines and real shared storage) is **PENDING_EXTERNAL** until it
  is actually run. The shared-storage refusal is unit-tested against mount tables; it has not
  been exercised on a real NFS or SMB mount here.
- Moving a crashed host's disk to another host now needs the explicit, confirmed take-over.
  Moving a root after a clean shutdown does not.
- Two hosts that report the same identity (same host name, no machine ID) are not
  distinguished.
- Shared-storage detection is Linux-only; elsewhere no refusal happens and the deployment rule
  is documented only.
- The record and the log are not part of the protocol. They belong to the reference data-root
  layout, like `runtime.lock`.

Tests:
- `bins/openaevcd/tests/writers.rs`: real daemon processes, a crash, a simulated second host,
  unconfirmed and confirmed take-over, and no corruption.
- `bins/openaevc-migrate/tests/cli.rs`
  (`take_over_moves_a_crashed_root_to_this_host_only_when_named`): confirmation required, the
  log written.
- `store::sqlite::tests::shared_storage_is_detected_by_the_mount_holding_the_root`.
