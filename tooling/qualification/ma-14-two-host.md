# MA-14: two-host qualification procedure

MA-14 (plan §16.2) requires a race between writers on two hosts, with no supported coordinator,
to end in an explicit refusal, never in an implied cross-host single writer. ADR 0032 implements
two refusals:

- writable opens on shared or network storage are refused;
- a host-ownership record refuses a root last opened by another host, until an offline take-over.

The unit tests simulate the second host (`SqliteOptions::host`). This procedure is the real
test. It needs two physically separate machines; containers, VMs on one host or processes with
different names do not count.

Hosts:

- **A**: the Fedora machine.
- **B**: any second Linux machine on the same network.

Both build the same candidate:

```sh
git clone https://github.com/calvehq/openaevc.git && cd openaevc && git checkout <candidate>
cargo build --release --locked -p openaevcd -p openaevc-migrate -p openaevc-inspect
```

On each host, record the identities and the candidate:

```sh
hostname; cat /etc/machine-id; uname -a
git rev-parse HEAD 'HEAD^{tree}'
```

The two `machine-id` values must differ.

## 1. Shared storage is refused on both hosts

On A, export a directory over NFS:

```sh
sudo dnf install -y nfs-utils && sudo systemctl enable --now nfs-server
sudo mkdir -p /srv/aevc && sudo chown "$USER" /srv/aevc
echo "/srv/aevc <B-address>(rw,sync,no_subtree_check) 127.0.0.1(rw,sync,no_subtree_check)" | sudo tee -a /etc/exports
sudo exportfs -ra
```

On B:

```sh
sudo mount -t nfs <A-address>:/srv/aevc /mnt/aevc
```

On A:

```sh
sudo mount -t nfs 127.0.0.1:/srv/aevc /mnt/aevc
```

Then start the daemon on both hosts at the same time:

```sh
target/release/openaevcd --data-root /mnt/aevc/root
```

**Expected on both hosts:** a start-up refusal `INVALID_ARGUMENT` naming shared or network
storage as unsupported. Neither host must create a usable root: `/srv/aevc/root` stays without
a journal. Record each host's full output.

## 2. The ownership record refuses the other host

On A, use a root on local disk:

1. Start `target/release/openaevcd --data-root ~/aevc-a`.
2. Create a Namespace with any SDK example or `openaevc-inspect`.
3. Stop the daemon with `kill -9`, so the owner record is left behind.
4. Copy the root to B with `rsync -a ~/aevc-a/ <B>:aevc-a/`.

On B:

```sh
target/release/openaevcd --data-root ~/aevc-a
```

**Expected:** `CONFLICT`, naming host A and the explicit take-over.

In the commands below, `<A-host>` is the host string exactly as the refusal prints it. The
identity includes the machine-id, so copy it from the message rather than typing the host name.

Then try two invalid take-overs. Each must be refused, and nothing must change:

```sh
# Wrong source host:
target/release/openaevc-migrate take-over ~/aevc-a --from <some-other-name> --confirm-quiescent <some-other-name>
# Missing confirmation:
target/release/openaevc-migrate take-over ~/aevc-a --from <A-host>
```

Then the valid take-over:

```sh
target/release/openaevc-migrate take-over ~/aevc-a --from <A-host> --confirm-quiescent <A-host>
target/release/openaevcd --data-root ~/aevc-a
```

**Expected:** the daemon now opens. `locks/takeover.log` holds one `{from: A, to: B, pid, at}`
entry. `target/release/openaevc-inspect verify-state ~/aevc-a` reports no problems.

Finally, copy the root back to A and start it there. **Expected:** `CONFLICT` naming host B.

## 3. Evidence

Keep, per host:

- the identity block;
- the full console output of every step;
- the content of `locks/owner` and `locks/takeover.log` after each step.

MA-14 passes only when every expectation above holds on two machines with different
`machine-id` values. A host that opens a root it should have refused is a defect, not a
limitation.

## Not covered

ADR 0032 states one configuration it does not exclude:

- two hosts opening a root with no ownership record at the same instant;
- on a filesystem that neither spans locks across hosts nor is recognized as shared (for
  example a block device mounted on two hosts).

That configuration is unsupported and is not part of this test.
