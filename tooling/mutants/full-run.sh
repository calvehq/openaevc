#!/usr/bin/env bash
# Complete §16.4 mutation run for qualification: every mutant in catalog.toml, from a fresh clone
# of one commit, with a fresh sandbox and target directory, so the result is tied to exactly that
# commit. Usage: tooling/mutants/full-run.sh <commit> [work-dir] [run.py options]
# (extra options, e.g. `--only <id>`, are for preflights only: a qualification run passes none)
# Output: <work-dir>/out (report.json, REPORT.md, logs/) and <work-dir>/console.txt. Keep them with
# the release evidence as <date>-full-<commit>/ and record the run there.
set -euo pipefail
commit=${1:?commit required}
work=${2:-$HOME/.cache/openaevc-mutants-full-$commit}
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
rm -rf "$work"; mkdir -p "$work"
git clone -q "$repo" "$work/clone"
git -C "$work/clone" checkout -q "$commit"
cd "$work/clone"
echo "commit $(git rev-parse HEAD) tree $(git rev-parse HEAD^{tree}) start $(date -u +%FT%TZ)" | tee "$work/console.txt"
# run.py exits 1 when any mutant is not KILLED; still record the end (step 7g lost it).
rc=0
python3 tooling/mutants/run.py --sandbox "$work/sandbox" --out "$work/out" "${@:3}" 2>&1 | tee -a "$work/console.txt" || rc=$?
echo "end $(date -u +%FT%TZ) rc $rc summary $(python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); print(json.dumps({"summary": r.get("summary"), "complete": r.get("complete")}))' "$work/out/report.json" 2>&1)" | tee -a "$work/console.txt"
exit "$rc"
