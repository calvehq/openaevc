#!/usr/bin/env bash
# Native Linux qualification profile (M11 step 7i, phase 5). Run on a dedicated non-WSL Linux
# host (ADR 0029 reference environment: x86-64, >= 4 dedicated cores, 16 GiB RAM, local
# NVMe/ext4) with nothing else running. Usage:
#
#   tooling/qualification/native-linux.sh <commit> [work-dir]
#
# From a fresh clone of <commit>, with its own target directory, it records the environment, then
# runs each stage once, sequentially, with no retry, while sampling I/O, memory and CPU pressure
# (1 s) and fsync latency on the work directory's filesystem (one 4 KiB write + fsync per second):
#
#   env         OS, kernel, filesystem and mount options, CPU, memory, disk, toolchains, allocator
#   workspace   cargo test --workspace --all-features --no-fail-fast, with HOME an empty canary
#   inv-040     the canary HOME is still empty and the checkout unchanged (INV-040)
#   conf-local  FULL conformance in-process
#   conf-remote FULL conformance against the daemon, with crash/restart
#   frozen-v01  MA-28 frozen v0.1.0 SDKs, frozen v0.1.0 and v0.1.2 conformance suites, Scenario T
#               for the v0.1.0, v0.1.1 and v0.1.2 daemons (needs those three tags and bubblewrap)
#   k-24        Scenario K, 24 MiB (remote, peak RSS growth bound 160 MiB)
#   k-300       Scenario K, 300 MiB profile (remote); k-24-local / k-300-local in-process SQLite
#   crash       the daemon crash-boundary tests (feature fault-injection)
#   startup     ADR 0029 startup budget, release build (1k, 10k, 100k packs)
#   queries     ADR 0029 decision 6: indexed first page and status read, p50/p95/p99 (10k, 100k)
#   bench-o11   ADR 0029 command, signature, encoding and durable-mutation baselines
#   bench-d7    ADR 0029 decision 4: another Namespace's stall during a slow extension call
#   load        engineering load targets (50 000 packs, >= 100 000 journal events)
#   sdk         TypeScript, Python and Go SDK tests (needs node 22, python 3.12, go 1.24)
#   coverage    requirement coverage and release markers
#   checks      fmt, clippy (all features, -D warnings), schema/SDK/fixture generators --check
#   msrv        cargo +1.89 check (needs toolchain 1.89)
#   audit       cargo deny check (needs cargo-deny)
#
# QUAL_STAGES (space-separated stage names; default: every stage) runs a subset, so the stages can
# be split across machines that each start from the same commit. env.txt is recorded every time.
#
# Nothing here changes leases, deadlines, retries or acceptance criteria. Each stage writes
# <work>/out/<stage>.txt; SUMMARY.txt lists, per stage, rc, passed, failed and ignored counts and
# the exact failed and ignored test names. Keep <work>/out with the release evidence.
set -uo pipefail
commit=${1:?commit required}
work=${2:-$HOME/.cache/openaevc-qualification-$commit}
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
rm -rf "$work"; mkdir -p "$work/out"
out=$work/out
git clone -q "$repo" "$work/clone" && git -C "$work/clone" checkout -q "$commit" || exit 2
cd "$work/clone"
export CARGO_TARGET_DIR=$work/target OPENAEVC_DAEMON_LOG_DIR=$out/daemon

overlap=$(pgrep -a -f 'cargo (test|build)|rustc' | grep -v "$work" || true)
{
  echo "commit $(git rev-parse HEAD) tree $(git rev-parse 'HEAD^{tree}') start $(date -u +%FT%TZ)"
  echo "== overlapping cargo/rustc processes at start (must be empty)"; echo "${overlap:-none}"
  echo "== os"; uname -a; cat /etc/os-release 2>/dev/null | head -4
  grep -qi microsoft /proc/version && echo "WARNING: WSL kernel; not a reference environment"
  echo "== filesystem of the work directory"; df -hT "$work"; findmnt -T "$work" -o TARGET,SOURCE,FSTYPE,OPTIONS
  echo "== cpu"; lscpu | grep -E 'Model name|^CPU\(s\)|Thread|Core|Socket|MHz' ; nproc
  echo "== memory"; free -h
  echo "== disks"; lsblk -o NAME,MODEL,ROTA,SIZE,TYPE,MOUNTPOINT 2>/dev/null
  echo "== toolchain"; rustc -V; cargo -V; python3 -V; node -v; go version; command -v bwrap || echo "bwrap missing"
  # No crate sets a #[global_allocator]: the daemon uses the C library's malloc.
  echo "== allocator (system malloc)"; ldd --version 2>&1 | head -1
  echo "== pressure at start"; for r in io memory cpu; do echo "$r $(head -1 /proc/pressure/$r 2>/dev/null)"; done
} > "$out/env.txt" 2>&1
[ -n "$overlap" ] && echo "overlapping jobs found; see env.txt" >&2

( while :; do echo "$(date +%s%3N) io $(head -1 /proc/pressure/io) | mem $(head -1 /proc/pressure/memory) | cpu $(head -1 /proc/pressure/cpu)"; sleep 1; done ) > "$out/psi.txt" 2>/dev/null &
sampler=$!
python3 -c '
import os,time,sys
p=sys.argv[1]
while True:
    t=time.time(); fd=os.open(p,os.O_WRONLY|os.O_CREAT,0o600); os.write(fd,b"x"*4096); os.fsync(fd); os.close(fd)
    print(int(t*1000), round((time.time()-t)*1000,1), flush=True); time.sleep(1)
' "$work/fsync-probe.bin" > "$out/fsync.txt" &
probe=$!
trap 'kill $sampler $probe 2>/dev/null' EXIT

want() { [ -z "${QUAL_STAGES:-}" ] || [[ " $QUAL_STAGES " == *" $1 "* ]]; }
stage() {  # stage <name> <env assignments...> -- <command...>
  local name=$1; shift
  want "$name" || return 0
  local envs=(); while [ "$1" != "--" ]; do envs+=("$1"); shift; done; shift
  echo "== $name start $(date -u +%FT%TZ): ${envs[*]} $*" | tee "$out/$name.txt"
  env "${envs[@]}" "$@" >> "$out/$name.txt" 2>&1
  local rc=$?
  echo "== $name end $(date -u +%FT%TZ) rc $rc" | tee -a "$out/$name.txt"
}

remote=(cargo test -p openaevcd --all-features --test scenario_k -- --exact scenario_k_daemon_passes_full_conformance_remotely --nocapture)
[ "${QUAL_SKIP_BUILD:-}" = 1 ] || cargo build --workspace --all-features --tests > "$out/build.txt" 2>&1 || echo "build failed" >&2
# INV-040: the workspace runs with HOME pointing at an empty canary directory; toolchain and tool
# caches are pinned outside it. Anything the tests write there, or any change to the checkout,
# fails the inv-040 stage.
canary=$work/canary-home; tools=$work/tool-caches; mkdir -p "$canary" "$tools"
before=$(git status --porcelain --untracked-files=all)
if want workspace; then
stage workspace HOME="$canary" CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
  GOCACHE="$tools/go-build" GOMODCACHE="$tools/go-mod" GOPATH="$tools/go" npm_config_cache="$tools/npm" \
  XDG_CACHE_HOME="$tools/xdg-cache" XDG_CONFIG_HOME="$tools/xdg-config" XDG_DATA_HOME="$tools/xdg-data" \
  PATH="$PATH:$HOME/.local/go/bin" -- cargo test --workspace --all-features --no-fail-fast
{
  echo "== inv-040 start $(date -u +%FT%TZ)"
  written=$(find "$canary" -mindepth 1 | sed "s|^$canary|~|")
  after=$(git status --porcelain --untracked-files=all)
  changed=; [ "$before" = "$after" ] || changed=$(diff <(echo "$before") <(echo "$after"))
  echo "written under HOME: ${written:-none}"; echo "checkout changes: ${changed:-none}"
  if [ -z "$written$changed" ]; then echo "test result: ok. 1 passed; 0 failed; 0 ignored"; rc=0
  else echo "test inv_040_canary ... FAILED"; echo "test result: FAILED. 0 passed; 1 failed; 0 ignored"; rc=1; fi
  echo "== inv-040 end $(date -u +%FT%TZ) rc $rc"
} > "$out/inv-040.txt" 2>&1
fi
stage conf-local -- cargo test -p openaevc-conformance --all-features --test in_process -- --nocapture
stage conf-remote -- "${remote[@]}"
stage frozen-v01 -- cargo test -p openaevcd --all-features --test compat_v01_clients -- --nocapture
stage k-24 CONFORMANCE_FILTER=scenario.k -- "${remote[@]}"
stage k-300 CONFORMANCE_FILTER=scenario.k OPENAEVC_SCENARIO_K_BYTES=314572800 -- "${remote[@]}"
stage k-24-local -- cargo test -p openaevc-testkit --all-features --test scenarios -- --exact k::in_process_sqlite --nocapture
stage k-300-local OPENAEVC_SCENARIO_K_BYTES=314572800 -- cargo test -p openaevc-testkit --all-features --test scenarios -- --ignored --exact k::large_300_mib --nocapture
stage crash -- cargo test -p openaevcd --all-features --test crash_boundaries
stage startup BENCH_SCALES=1000,10000,100000 BENCH_OUT=$out/startup.jsonl -- cargo test --release -p openaevc-testkit --all-features --test bench_startup -- --ignored --nocapture
stage queries BENCH_SCALES=10000,100000 BENCH_OUT=$out/queries.jsonl -- cargo test --release -p openaevc-testkit --all-features --test bench_queries -- --ignored --nocapture
stage bench-o11 BENCH_OUT=$out/o11.jsonl -- bash -c 'set -e; cargo test --release -p openaevc-testkit --all-features --test bench_o11 -- --ignored --nocapture; BENCH_OUT=${BENCH_OUT%.jsonl}-ext.jsonl cargo test --release -p openaevc-testkit --all-features --test bench_o11_ext -- --ignored --nocapture --test-threads 1'
stage bench-d7 BENCH_OUT=$out/d7.jsonl -- cargo test --release -p openaevc-testkit --all-features --test bench_d7 -- --ignored --nocapture
stage load -- cargo test --release -p openaevc-testkit --all-features --test load -- --ignored --nocapture
stage sdk -- bash -c 'set -e; (cd sdk/typescript && npm ci && npm run typecheck && npm test && npm run build); (cd sdk/python && python3 -m unittest discover -s tests -p "test_*.py"); (cd sdk/go && go vet ./... && go test ./...)'
stage coverage -- bash -c 'python3 tooling/release-check/coverage.py && python3 tooling/release-check/check.py --markers'
stage checks -- bash -c 'set -e; cargo fmt --all --check; cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; cargo run -q --locked -p generate-schemas -- --check; cargo run -q --locked -p generate-sdks -- --check; cargo run -q --locked -p fixture-builder -- --check'
stage docs RUSTDOCFLAGS=-Dwarnings -- bash -c 'set -e; cargo doc --workspace --no-deps --locked; cargo doc -p openaevc --no-default-features --no-deps --locked'
stage msrv -- cargo +1.89 check --workspace --locked
# cargo-deny (advisories, licenses, bans, sources) as in .github/workflows/security.yml; a missing tool is a failed stage, not a skip.
stage audit -- cargo deny --locked check

kill $sampler $probe 2>/dev/null
{
  echo "commit $(git rev-parse HEAD) end $(date -u +%FT%TZ)"
  for f in workspace inv-040 conf-local conf-remote frozen-v01 k-24 k-300 k-24-local k-300-local crash startup queries bench-o11 bench-d7 load sdk coverage checks docs msrv audit; do
    t=$out/$f.txt
    [ -f "$t" ] || continue
    rc=$(grep -oE "^== $f end .* rc [0-9]+" "$t" | awk '{print $NF}')
    sum() { grep -E '^test result' "$t" | awk -v c="$1" '{s+=$c} END{print s+0}'; }
    echo "$f rc=$rc passed=$(sum 4) failed=$(sum 6) ignored=$(sum 8)"
    grep -E '^test .* FAILED$|^FAIL ' "$t" | sort -u | sed 's/^/  failed: /'
    grep -E '^test .* ignored' "$t" | sort -u | sed 's/^/  ignored: /'
  done
  echo "psi io avg10 peak $(grep -oE 'io some avg10=[0-9.]+' "$out/psi.txt" | cut -d= -f2 | sort -n | tail -1)"
  echo "fsync max ms $(awk '{print $2}' "$out/fsync.txt" | sort -n | tail -1) median ms $(awk '{print $2}' "$out/fsync.txt" | sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}')"
  echo "executables:"; sha256sum "$CARGO_TARGET_DIR"/debug/openaevcd "$CARGO_TARGET_DIR"/debug/openaevc-ext-* "$CARGO_TARGET_DIR"/debug/conformance-fixture-* 2>/dev/null
} > "$out/SUMMARY.txt"
cat "$out/SUMMARY.txt"
