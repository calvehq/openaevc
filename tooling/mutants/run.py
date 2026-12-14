#!/usr/bin/env python3
"""Automated §16.4 mutation-sensitivity suite (M11 step 7c).

Each mutant in `catalog.toml` is one exact textual change to production source. For each mutant
the runner:

1. applies the change to a sandbox copy of the tree (never to the working tree);
2. runs the mutant's checks in order;
3. restores the original bytes and verifies them by SHA-256, whatever happened, including
   failures, timeouts and interruptions.

A check kills the mutant only when the build succeeded, the command failed, and its output
names the expected failing test or conformance case (`kill` markers). A build failure is
INVALID, never a kill. A mutant whose checks all pass SURVIVED, and its expected detection
condition must not be weakened: extend the tests instead.

Before any mutant runs, every distinct check runs once on the unmutated sandbox and must pass
(BASELINE). An interrupted run leaves a journal (`.mutant-active`) in the sandbox; the next run
restores from it before doing anything else.

Usage: tooling/mutants/run.py [--check] [--only ID[,ID...]] [--sandbox DIR] [--out DIR]
  --check    validate the catalog against the current tree (each `find` occurs exactly once);
             build nothing
  --sandbox  defaults to <tmp>/openaevc-mutants-sandbox (outside the repository), recreated from
             the working tree (tracked and untracked, non-ignored files) unless --reuse-sandbox
  --out      evidence directory, defaults to target/mutants/out
"""
import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CATALOG = Path(__file__).with_name("catalog.toml")
JOURNAL = ".mutant-active"
COMPILE_ERROR = ("error: could not compile", "error[E")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_catalog():
    with open(CATALOG, "rb") as f:
        c = tomllib.load(f)
    ids = [m["id"] for m in c["mutant"]]
    assert len(ids) == len(set(ids)), "duplicate mutant ids"
    return c


def command(check):
    """(argv, env, kill markers, protocol_surface) of a check."""
    k = check["kind"]
    env = {}
    if k == "conformance":
        # --nocapture: the case summary is printed even when the suite passes, so the baseline can
        # prove the case was exercised (PASS), not skipped.
        argv = ["cargo", "test", "-p", "openaevc-conformance", "--all-features", "--test", "in_process",
                "--", "--exact", "reference_runtime_is_fully_conformant", "--nocapture"]
        env["CONFORMANCE_FILTER"] = check["case"]
        cases = check.get("kill_cases", [check["case"]])
        return argv, env, [f"FAIL {c} [" for c in cases], True
    if k == "testkit":
        argv = ["cargo", "test", "-p", "openaevc-testkit", "--all-features", "--test", check["test"],
                "--", "--exact", check["name"]]
        return argv, env, [f"test {check['name']} ... FAILED"], check.get("protocol_surface", True)
    if k == "itest":
        argv = ["cargo", "test", "-p", check["package"], "--all-features", "--test", check["test"],
                "--", "--exact", check["name"]]
        return argv, env, [f"test {check['name']} ... FAILED"], check.get("protocol_surface", False)
    if k == "lib":
        argv = ["cargo", "test", "-p", "openaevc", "--all-features", "--lib", "--", "--exact", check["name"]]
        return argv, env, [f"test {check['name']} ... FAILED"], False
    raise ValueError(f"unknown check kind {k}")


def check_key(check):
    argv, env, _, _ = command(check)
    return json.dumps([argv, env], sort_keys=True)


def make_sandbox(sandbox: Path):
    files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=REPO,
                           capture_output=True, check=True).stdout.split(b"\0")
    src = sandbox / "src"
    src.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    wanted = set()
    for f in sorted(x.decode() for x in files if x):
        p = REPO / f
        if not p.is_file():
            continue  # deleted in the working tree
        wanted.add(f)
        data = p.read_bytes()
        dst = src / f
        # Unchanged files keep the sandbox's mtime and build artifacts; a changed file is written
        # anew, so its mtime is newer than any previous build (copying the working tree's older
        # mtime would let Cargo keep a stale artifact).
        if not dst.is_file() or dst.read_bytes() != data:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            shutil.copymode(p, dst)
        digest.update(f.encode() + b"\0" + data)
    for p in sorted(src.rglob("*"), reverse=True):
        rel = p.relative_to(src).as_posix()
        if p.is_file() and rel not in wanted and not rel.startswith(".mutant"):
            p.unlink()
        elif p.is_dir() and not any(p.iterdir()):
            p.rmdir()
    (sandbox / "TREE").write_text(digest.hexdigest() + "\n")
    return src


def recover(src: Path):
    """Restores a mutant left applied by an interrupted run."""
    j = src / JOURNAL
    if not j.exists():
        return None
    rec = json.loads(j.read_text())
    target, backup = src / rec["file"], src / rec["backup"]
    target.write_bytes(backup.read_bytes())
    assert sha(target.read_bytes()) == rec["original_sha256"], "recovery restored the wrong bytes"
    backup.unlink()
    j.unlink()
    return rec["id"]


class Applied:
    """Applies one mutant; restoring is guaranteed on exit, success or not."""

    def __init__(self, src: Path, m):
        self.src, self.m = src, m
        self.path = src / m["file"]
        self.original = self.path.read_bytes()
        self.backup = src / f".mutant-backup-{m['id']}"

    def __enter__(self):
        text = self.original.decode()
        n = text.count(self.m["find"])
        if n != 1:
            raise RuntimeError(f"{self.m['id']}: mutation point occurs {n} times in {self.m['file']}")
        self.backup.write_bytes(self.original)
        (self.src / JOURNAL).write_text(json.dumps({
            "id": self.m["id"], "file": self.m["file"], "backup": self.backup.name,
            "original_sha256": sha(self.original)}))
        self.path.write_bytes(text.replace(self.m["find"], self.m["replace"]).encode())
        return self

    def __exit__(self, *exc):
        self.path.write_bytes(self.original)
        assert sha(self.path.read_bytes()) == sha(self.original), "restore failed"
        self.backup.unlink(missing_ok=True)
        (self.src / JOURNAL).unlink(missing_ok=True)
        return False


def run(argv, env, cwd: Path, target: Path, timeout: int, log: Path):
    e = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_TERM_COLOR="never", **env)
    t0 = time.time()
    with open(log, "wb") as out:
        out.write(f"$ {' '.join(f'{k}={v}' for k, v in env.items())} {' '.join(argv)}\n".encode())
        out.flush()
        p = subprocess.Popen(argv, cwd=cwd, env=e, stdout=out, stderr=subprocess.STDOUT,
                             start_new_session=True)
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            rc = "TIMEOUT"
        except BaseException:
            # Interrupted: stop the build or test before the mutant is restored.
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            raise
    return rc, round(time.time() - t0, 1), log.read_text(errors="replace")


def render(report_path: Path):
    """Markdown summary of a report.json (for the release evidence)."""
    r = json.loads(report_path.read_text())
    out = [f"Tree sha256 `{r['tree_sha256']}` (HEAD `{r['head'][:7]}` plus working-tree changes), "
           f"{r['started']} – {r.get('finished', 'unfinished')}.", "",
           f"Baseline: {sum(b['exit'] == 0 for b in r['baseline'])}/{len(r['baseline'])} distinct checks "
           "passed on the unmutated tree.", "",
           "| Mutant | §16.4 item | Requirements / invariants / threats | Status | Killed by | Exit | Log sha256 |",
           "|---|---|---|---|---|---|---|"]
    for m in r["mutants"]:
        k = next((c for c in m["checks"] if c["verdict"] == "KILLED"), m["checks"][-1] if m["checks"] else None)
        by = ", ".join(f"`{f}`" for f in k["failed"]) if k else ""
        surface = "" if not k or k["protocol_surface"] else " (unit test, not protocol surface)"
        refs = ", ".join(m["requirements"] + m["invariants"] + m["threats"])
        status = m["status"] + (" (EQUIVALENT: proof in catalog; not a security result)"
                                if m.get("equivalent") and m["status"] == "SURVIVED" else "")
        out.append(f"| `{m['id']}` | {m['plan']} | {refs} | {status} | {by}{surface} | "
                   f"{k['exit'] if k else ''} | `{k['log_sha256'][:12] if k else ''}` |")
    out += ["", f"Summary: {r.get('summary')}"]
    return "\n".join(out)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--render":
        print(render(Path(sys.argv[2])))
        return
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only")
    # Outside the repository: inside it, Cargo would resolve the sandbox's excluded packages
    # (the WASM fixture) against the real workspace root.
    ap.add_argument("--sandbox", default=str(Path(tempfile.gettempdir()) / "openaevc-mutants-sandbox"))
    ap.add_argument("--out", default=str(REPO / "target/mutants/out"))
    ap.add_argument("--reuse-sandbox", action="store_true")
    ap.add_argument("--timeout", type=int, default=5400)
    ap.add_argument("--skip-baseline", action="store_true")
    a = ap.parse_args()
    cat = load_catalog()
    mutants = cat["mutant"]
    if a.only:
        want = set(a.only.split(","))
        mutants = [m for m in mutants if m["id"] in want]
        assert {m["id"] for m in mutants} == want, f"unknown ids: {want - {m['id'] for m in mutants}}"
    if a.check:
        bad = 0
        for m in mutants:
            text = (REPO / m["file"]).read_text()
            n = text.count(m["find"])
            ok = n == 1 and m["find"] != m["replace"] and m["checks"]
            bad += not ok
            print(("ok   " if ok else "BAD  ") + f"{m['id']}: {m['file']} ({n} occurrence(s))")
        print(f"{len(mutants)} mutants, {bad} invalid")
        sys.exit(1 if bad else 0)

    sandbox, out = Path(a.sandbox), Path(a.out)
    (out / "logs").mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    src = sandbox / "src"
    if a.reuse_sandbox and src.exists():
        r = recover(src)
        if r:
            print(f"recovered interrupted mutant {r}")
    else:
        src = make_sandbox(sandbox)
    tree = (sandbox / "TREE").read_text().strip()
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True).stdout.strip()
    target = sandbox / "target"
    report = {"tree_sha256": tree, "head": head, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "baseline": [], "mutants": []}

    def save():
        (out / "report.json").write_text(json.dumps(report, indent=1) + "\n")

    try:
        if not a.skip_baseline:
            seen = {}
            for m in mutants:
                for c in m["checks"]:
                    seen.setdefault(check_key(c), c)
            for i, c in enumerate(seen.values()):
                argv, env, _, _ = command(c)
                rc, secs, text = run(argv, env, src, target, a.timeout, out / "logs" / f"baseline-{i}.log")
                # A conformance case must actually run and pass, not be skipped or not exercised.
                exercised = c["kind"] != "conformance" or any(
                    f"PASS {k} [" in text for k in c.get("kill_cases", [c["case"]]))
                report["baseline"].append({"argv": argv, "env": env, "exit": rc, "exercised": exercised,
                                           "seconds": secs, "log": f"logs/baseline-{i}.log"})
                print(f"baseline {i}: {' '.join(argv[-3:])} {env} -> {rc} exercised={exercised} ({secs}s)",
                      flush=True)
                save()
                if rc != 0 or not exercised:
                    sys.exit(f"baseline check failed or not exercised: {argv} {env}; see logs/baseline-{i}.log")

        for m in mutants:
            entry = {k: m.get(k) for k in ("id", "title", "plan", "requirements", "invariants", "threats",
                                            "file", "find", "replace", "equivalent")}
            entry["checks"] = []
            status = "SURVIVED"
            with Applied(src, m) as applied:
                entry["mutated_sha256"] = sha((src / m["file"]).read_bytes())
                for i, c in enumerate(m["checks"]):
                    argv, env, markers, surface = command(c)
                    log = out / "logs" / f"{m['id']}.{i}.log"
                    rc, secs, text = run(argv, env, src, target, a.timeout, log)
                    if rc == "TIMEOUT":
                        verdict = "TIMEOUT"
                    elif rc == 0:
                        verdict = "PASSED"
                    elif any(x in text for x in COMPILE_ERROR):
                        verdict = "BUILD_FAILED"
                    elif any(x in text for x in markers):
                        verdict = "KILLED"
                    else:
                        verdict = "FAILED_OTHERWISE"
                    failed = sorted({l.split(" ")[1] for l in text.splitlines()
                                     if l.startswith("test ") and l.endswith("FAILED")}
                                    | {l.split(" ")[1] for l in text.splitlines() if l.startswith("FAIL ")})
                    entry["checks"].append({"argv": argv, "env": env, "markers": markers, "protocol_surface": surface,
                                            "exit": rc, "seconds": secs, "verdict": verdict, "failed": failed,
                                            "log": f"logs/{log.name}", "log_sha256": sha(log.read_bytes())})
                    print(f"{m['id']} check {i}: {verdict} ({secs}s) failed={failed}", flush=True)
                    if verdict == "KILLED":
                        status = "KILLED"
                        break
                    if verdict == "BUILD_FAILED":
                        status = "INVALID"
                        break
                    if verdict in ("TIMEOUT", "FAILED_OTHERWISE"):
                        status = verdict
            restored = sha((src / m["file"]).read_bytes()) == sha(applied.original)
            entry.update(status=status, restored=restored,
                         killed_by_protocol_surface=any(c["verdict"] == "KILLED" and c["protocol_surface"]
                                                        for c in entry["checks"]))
            report["mutants"].append(entry)
            save()
            print(f"== {m['id']}: {status} (restored: {restored})", flush=True)
    finally:
        # Always record how the run ended (step 7h): a baseline failure, an exception or an
        # interrupt still leaves a summary of every mutant classified so far.
        report["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        counts = {}
        for e in report["mutants"]:
            counts[e["status"]] = counts.get(e["status"], 0) + 1
        report["summary"] = counts
        report["complete"] = len(report["mutants"]) == len(mutants)
        save()
        print(json.dumps({"summary": counts, "complete": report["complete"]}), flush=True)
    sys.exit(0 if set(counts) <= {"KILLED"} else 1)


if __name__ == "__main__":
    main()
