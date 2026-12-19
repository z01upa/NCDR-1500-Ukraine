"""Bind the OMEGA 008 campaign findings to their reviewed public receipts."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

STATUS = {"supported", "refuted", "unresolved"}
LEVEL = {"laboratory", "component", "system", "physical"}
KEYS = {"id", "status", "level", "question", "inputs", "outcome", "next_run", "receipts"}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def checked_path(root, value):
    need(isinstance(value, str) and '\\' not in value and '\0' not in value, "receipt path")
    name = PurePosixPath(value)
    need(value == name.as_posix() and not name.is_absolute() and
         len(name.parts) >= 2 and all(p not in {'.', '..'} for p in name.parts), "receipt path")
    f = root.joinpath(*name.parts)
    need(f.suffix in {'.json', '.log', '.md', '.txt'} and f.is_file() and
         all(not p.is_symlink() for p in [f, *f.parents] if p != root), "not a regular receipt")
    return f


def bind(root, source):
    need(isinstance(source, list) and len(source) <= 128 and source, "campaign rows")
    ids, result = set(), []
    for row in source:
        need(isinstance(row, dict) and set(row) == KEYS, "claim schema")
        ident = row["id"]
        need(isinstance(ident, str) and re.fullmatch(r"MF008-[A-Z0-9-]{2,48}", ident)
             and ident not in ids, "duplicate or malformed claim ID")
        ids.add(ident)
        need(row["status"] in STATUS and row["level"] in LEVEL, "evidence classification")
        need(not (row["status"] == "supported" and row["level"] in {"system", "physical"}),
             "008 has no positive independent system or physical witness")
        for k in ("question", "inputs", "outcome", "next_run"):
            need(isinstance(row[k], str) and 10 <= len(row[k].strip()) <= 4000, "empty/invalid " + k)
        paths = row["receipts"]
        need(isinstance(paths, list) and 0 < len(paths) <= 16 and
             all(isinstance(p, str) for p in paths) and len(set(paths)) == len(paths), "receipt set")
        bound = []
        for p in sorted(paths):
            raw = checked_path(root, p).read_bytes()
            need(0 < len(raw) <= 500_000 and b'\0' not in raw, "receipt length/type")
            raw.decode("utf-8")
            bound.append({"path": p, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        result.append(dict(row, receipts=bound))
    return {"schema":"omega-008-campaign-receipts-v1", "status":"BLOCKER 001 / NO_GO",
            "scope":"evidence provenance, not automatic adjudication or release permission",
            "observations":sorted(result, key=lambda row: row["id"])}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--check", action="store_true")
    a = p.parse_args()
    root = a.directory.resolve(strict=True)
    out = bind(root, json.loads((root / "CAMPAIGN-HYPOTHESES-008.json").read_bytes()))
    text = json.dumps(out, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if a.check:
        need(text.encode() == (root / "CAMPAIGN-RECEIPTS-008.json").read_bytes(), "evidence receipt mismatch")
        print(len(out["observations"]), "observations verified")
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
