#!/usr/bin/env python3
"""Verdict over the shard reports of one CI mutation run (.github/workflows/mutants.yml).

Usage: ci_verdict.py <expected-head> <report.json>...

Passes only when the shards, together, classify every catalog mutant exactly once, from one
head and one tree, each shard complete with every baseline passed and exercised, every mutant
restored, and every mutant KILLED, or SURVIVED with an `equivalent` proof in the catalog.
TIMEOUT, INVALID, FAILED_OTHERWISE and unexplained survivors fail the run.

Each shard's `identity.json` (identity.py, next to its report) must name the expected candidate as
both the requested and the checked-out commit, with one Git tree, this catalog, one toolchain and
one workflow run, and the shards must be exactly 0..N-1, each once.
"""
import hashlib
import json
import os
import sys
import tomllib
from pathlib import Path

CATALOG = Path(__file__).with_name("catalog.toml")


def identity_problems(head, paths):
    """Every shard tested `head`, from one tree, catalog, toolchain and run; shards 0..N-1 once."""
    problems, ids = [], []
    for p in paths:
        f = Path(p).with_name("identity.json")
        if not f.is_file():
            problems.append(f"{p}: no identity.json")
            continue
        ids.append((p, json.loads(f.read_text())))
    catalog_sha = hashlib.sha256(CATALOG.read_bytes()).hexdigest()
    for p, i in ids:
        if i.get("candidate") != head or i.get("checked_out_commit") != head:
            problems.append(f"{p}: candidate {i.get('candidate')} / checked out "
                            f"{i.get('checked_out_commit')}, not {head}")
        if i.get("checked_out_tree") != i.get("candidate_tree"):
            problems.append(f"{p}: checked-out tree is not the candidate's tree")
        if i.get("catalog_sha256") != catalog_sha:
            problems.append(f"{p}: ran a different catalog")
    for key, what in (("candidate_tree", "trees"), ("toolchain", "toolchains"), ("shards", "shard counts")):
        if len({json.dumps(i.get(key), sort_keys=True) for _, i in ids}) > 1:
            problems.append(f"shards recorded different {what}")
    runs = {(i.get("workflow") or {}).get("GITHUB_RUN_ID") for _, i in ids}
    if len(runs) > 1:
        problems.append(f"shards come from different workflow runs: {sorted(map(str, runs))}")
    if ids:
        n = ids[0][1].get("shards")
        got = sorted(i.get("shard") for _, i in ids)
        if not isinstance(n, int) or got != list(range(n)):
            problems.append(f"shards {got} are not exactly 0..{n}-1 once each")
    return problems


def main():
    head, paths = sys.argv[1], sys.argv[2:]
    catalog = {m["id"]: m for m in tomllib.loads(CATALOG.read_text())["mutant"]}
    problems, seen, rows = [], {}, []
    if not paths:
        problems.append("no shard reports")
    reports = [(p, json.loads(Path(p).read_text())) for p in paths]
    problems += identity_problems(head, paths)
    for p, r in reports:
        if r.get("head") != head:
            problems.append(f"{p}: head {r.get('head')} is not {head}")
        if not r.get("complete") or "finished" not in r:
            problems.append(f"{p}: shard incomplete (complete={r.get('complete')})")
        for b in r.get("baseline", []):
            if b["exit"] != 0 or not b["exercised"]:
                problems.append(f"{p}: baseline failed or not exercised: {b['argv'][-3:]} {b['env']}")
        for e in r.get("mutants", []):
            seen.setdefault(e["id"], []).append(p)
            status = e["status"]
            if not e.get("restored"):
                problems.append(f"{e['id']}: source not restored")
            if status == "SURVIVED" and catalog.get(e["id"], {}).get("equivalent"):
                status = "EQUIVALENT"
            elif status != "KILLED":
                problems.append(f"{e['id']}: {status}")
            rows.append((e["id"], status))
    if len({r.get("tree_sha256") for _, r in reports}) > 1:
        problems.append("shards ran different trees")
    problems += [f"{i}: classified {len(ps)} times" for i, ps in seen.items() if len(ps) > 1]
    problems += [f"{i}: not in the catalog" for i in seen if i not in catalog]
    problems += [f"{i}: never classified" for i in catalog if i not in seen]

    counts = {}
    for _, s in rows:
        counts[s] = counts.get(s, 0) + 1
    lines = [f"## Mutation run at `{head}`", "",
             f"{len(catalog)} mutants in the catalog; {len(seen)} classified; "
             + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), ""]
    lines += [f"- **FAIL** {p}" for p in problems] or ["**PASS**"]
    lines += ["", "| Mutant | Status |", "|---|---|"] + [f"| `{i}` | {s} |" for i, s in sorted(rows)]
    text = "\n".join(lines) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(text)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
