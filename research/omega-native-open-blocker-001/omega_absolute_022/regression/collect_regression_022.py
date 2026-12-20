#!/usr/bin/env python3
"""Summarize exact original unittest log inventory without exposing local logs."""
import argparse
import hashlib
import json
from pathlib import Path
import re


def collect(logs, old_file):
    old = json.loads(old_file.read_bytes())
    expected = old["logs"]
    seen = {}
    for p in sorted(x for x in logs.rglob("*") if x.is_file() and x.suffix in (".log", ".txt")):
        raw = p.read_bytes()
        body = raw.decode("utf-8")
        counts = list(map(int, re.findall(r"^Ran (\d+) tests? in .*?$", body, re.M)))
        if not counts:
            continue
        statuses = re.findall(r"^(?:OK|FAILED)(?: \(.*?\))?$", body, re.M)
        if statuses != ["OK"] * len(counts) or re.search(r"\bskipped\s*=", body):
            raise ValueError("nonpassing or skipped log: " + p.name)
        key = p.relative_to(logs).as_posix()
        normalized = re.sub(rb"(?m)^(Ran \d+ tests? in )[^\n]+$", rb"\g<1><elapsed>", raw)
        seen[key] = {"count": sum(counts), "normalized_sha256": hashlib.sha256(normalized).hexdigest()}
    if {k: c["count"] for k, c in seen.items()} != {k: c["count"] for k, c in expected.items()}:
        raise ValueError("historical inventoried tests changed")
    total = sum(x["count"] for x in seen.values())
    if total != 2 * 1480:
        raise ValueError("unexpected replay count")
    return {"schema": "omega022-frozen-regression", "passed_each": 1480,
            "runs": 2, "skips": 0, "log_files": len(seen), "separate_020_021": True,
            "standalone_labbuild_included": False, "logs": seen,
            "reference_sha256": hashlib.sha256(old_file.read_bytes()).hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    print(json.dumps(collect(args.logs, args.reference), sort_keys=True, indent=2))
