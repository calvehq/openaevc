# §16.4 mutation-sensitivity suite

`catalog.toml` lists every mandatory mutation point of the v0.2 plan (§16.4): the general list,
the rev-2 and rev-3 mutants, the step-7a hand mutants, and the owner's step-7c coverage areas
(authority, evidence forgery, generation CAS, replay and idempotency, external-effect handling,
migration, storage-integrity verification, chunk validation and projection
non-authoritativeness). Each mutant records:

- the plan item it realizes;
- its normative IDs, invariants and threats;
- one exact `find` → `replace` change to **production** source;
- the checks expected to detect it.

## Running

```sh
python3 tooling/mutants/run.py --check          # validate mutation points; builds nothing
python3 tooling/mutants/run.py                  # full run (hours on a loaded host)
python3 tooling/mutants/run.py --only mutant.authority_fail_open
python3 tooling/mutants/run.py --render target/mutants/out/report.json   # Markdown summary
```

## How a run works

- **Sandbox.** The runner copies the working tree (tracked and untracked, non-ignored files)
  into a sandbox outside the repository (`--sandbox`, default `<tmp>/openaevc-mutants-sandbox`; inside the repository Cargo would resolve the sandbox's excluded WASM fixture against the real workspace) and builds there with its own target directory. The working
  tree is never mutated. `TREE` records the SHA-256 of the copied tree.
- **Baseline.** Every distinct check first runs on the unmutated sandbox and must pass.
  Otherwise a failure would prove nothing.
- **Classification.** For each mutant the change is applied and the checks run in order:
  - **KILLED**: the build succeeded, the check failed, and its output names an expected
    failing test or conformance case (`kill` markers).
  - **INVALID**: the build failed. This never counts as a kill.
  - **FAILED_OTHERWISE**: the check failed without naming an expected test. Each needs review.
  - **TIMEOUT**: the check ran past its time limit.
  - **SURVIVED**: every check passed. A survivor is fixed by extending the tests, never by
    weakening the expected detection.
- **Restore.** The original bytes are restored and verified by SHA-256 after every mutant,
  whatever happened. While a mutant is applied, `.mutant-active` and a backup sit in the
  sandbox. A run with `--reuse-sandbox` restores an interrupted mutant from them before doing
  anything else.
- **Evidence.** `target/mutants/out/report.json` records for each mutant and check:
  - the exact command and environment;
  - the exit code, duration and verdict;
  - the failing test names;
  - the log path and the log's SHA-256.

  The logs are in `out/logs/`. Keep each recorded run with the release evidence.
- **Check kinds.**
  - `conformance`: one FULL in-process conformance case.
  - `testkit`: one test of an `openaevc-testkit` integration test.
  - `lib`: one `openaevc` unit test.
  - `itest` (step 7e): one test of any package's integration test, given as `package` and `test`.
- **Complete run for qualification.** `tooling/mutants/full-run.sh <commit>` runs the whole
  catalog from a fresh clone of `<commit>`, with a fresh sandbox and target directory. A result
  for "every mutant" is valid only from such a run. Extra arguments after the work directory
  go to `run.py` and are for preflights only (for example `--only` with a known survivor); a
  qualification run passes none.
- **Summary.** `report.json` always ends with `finished`, `summary` (counts by status) and
  `complete` (whether every selected mutant was classified), also when a baseline fails or the
  run is interrupted (step 7h). `full-run.sh` prints that summary on its `end` line.
- **CI.** `.github/workflows/mutants.yml` runs the whole catalog on every new pull request and
  every push to `master`, in 8 shards of one workflow run (a hosted job is capped at 6 h). Each
  shard is a fresh checkout of the same commit with its own sandbox and baseline. The verdict job
  (`ci_verdict.py`) passes only when every catalog mutant is classified exactly once, from one
  head and one tree, every shard complete, every mutant restored, and every mutant KILLED, or
  SURVIVED with an `equivalent` proof. The shard reports and logs are uploaded as artifacts.
