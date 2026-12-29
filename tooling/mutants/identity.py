#!/usr/bin/env python3
"""Identity of one CI mutation shard (.github/workflows/mutants.yml), as JSON on stdout.

Usage: identity.py <candidate-sha> <shard> <shards>

Records the candidate the workflow was asked to test, what was actually checked out (commit and
Git tree), the catalog's sha256, the toolchain, the workflow run and the runner. Exits non-zero
when the checked-out commit is not the candidate, so a shard never tests another tree.
"""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def out(*argv):
    return subprocess.run(argv, cwd=REPO, capture_output=True, text=True, check=True).stdout.strip()


def main():
    candidate, shard, shards = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    head = out("git", "rev-parse", "HEAD")
    env = {k: os.environ.get(k) for k in (
        "GITHUB_REPOSITORY", "GITHUB_EVENT_NAME", "GITHUB_REF", "GITHUB_SHA", "GITHUB_WORKFLOW_REF",
        "GITHUB_WORKFLOW_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS", "RUNNER_ARCH",
        "ImageOS", "ImageVersion")}
    identity = {
        "candidate": candidate,
        "candidate_tree": out("git", "rev-parse", f"{candidate}^{{tree}}"),
        "checked_out_commit": head,
        "checked_out_tree": out("git", "rev-parse", "HEAD^{tree}"),
        "catalog_sha256": hashlib.sha256((REPO / "tooling/mutants/catalog.toml").read_bytes()).hexdigest(),
        "toolchain": {"rustc": out("rustc", "-Vv"), "cargo": out("cargo", "-V")},
        "shard": shard,
        "shards": shards,
        "workflow": env,
    }
    print(json.dumps(identity, indent=1, sort_keys=True))
    if head != candidate:
        sys.exit(f"checked out {head}, not the candidate {candidate}")


if __name__ == "__main__":
    main()
