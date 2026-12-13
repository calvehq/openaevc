#!/usr/bin/env python3
"""SDK parity check: every operation in sdk/parity.json is defined in every SDK."""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def name_for(lang: str, op: str, overrides: dict) -> str:
    op = overrides.get(lang, {}).get(op, op)
    parts = op.split("_")
    if lang == "typescript":
        return parts[0] + "".join(p.title() for p in parts[1:])
    if lang == "go":
        return "".join(p.title() for p in parts)
    return op


PATTERNS = {
    "rust": r"\bfn {}\b",
    "python": r"\bdef {}\(",
    "typescript": r"(?:^\s*(?:async\s+)?{0}\(|\bfunction {0}\()",
    "go": r"\bfunc (?:\([^)]*\) )?{}\(",
}


def missing() -> list:
    spec = json.loads((ROOT / "sdk/parity.json").read_text())
    out = []
    for lang, files in spec["sources"].items():
        text = "\n".join((ROOT / f).read_text() for f in files)
        for op in spec["operations"]:
            n = name_for(lang, op, spec.get("overrides", {}))
            if not re.search(PATTERNS[lang].format(re.escape(n)), text, re.M):
                out.append(f"{lang}: {n}")
    return out


if __name__ == "__main__":
    gaps = missing()
    for g in gaps:
        print("missing", g)
    print(f"{len(gaps)} gap(s)")
    sys.exit(1 if gaps else 0)
