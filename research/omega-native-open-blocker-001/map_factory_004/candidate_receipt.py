"""Verify reproducibility and byte isolation of detached MF004 experiments.

This check cannot prove stock acceptance. It never writes an MP0 or FEA.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

BASE = "6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47"
MP0_PIN = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
FEA_OVERLAY_PIN = "b48a9a4b2ddb55fcab395ec822c7c1e79b21f7accd5b43bcf7980e5e8e15b37f"


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def delta(before, after, allowed):
    if len(before) != len(after):
        raise ValueError("length changed")
    edits = [i for i, (x, y) in enumerate(zip(before, after, strict=True)) if x != y]
    if not edits or not set(edits) <= allowed:
        raise ValueError("no change or edit outside demonstrated fields")
    return {"bytes": len(after), "sha256": digest(after), "changed_offsets": edits}


def compare(kind, original, first, second):
    if first.samefile(second) or first.parent.resolve() == second.parent.resolve():
        raise ValueError("the results must be separate files in two output directories")
    old, a, b = (p.read_bytes() for p in (original, first, second))
    if a != b:
        raise ValueError("compilations differ")
    if kind == "mp0-header":
        if digest(old) != MP0_PIN:
            raise ValueError("wrong immutable graph")
        if len(a) != 94 or old[64:80] != bytes(16):
            raise ValueError("expected detached 94-byte header probe")
        # Exact representation disagreements stay unresolved. This compares
        # experiment bytes only, not the canonical writer or release contract.
        proof = delta(old[:94], a, set(range(64, 80)))
    elif kind == "fea-header":
        if digest(old) != FEA_OVERLAY_PIN:
            raise ValueError("wrong MF003 corrected-scale overlay")
        # This gate is deliberately limited to the known marker and local
        # version fields. It does not define their content or grant admission.
        proof = delta(old, a, set(range(0, 13)) | set(range(64, 80)))
    else:
        raise ValueError("unknown experiment")
    return {"schema": "mf004-two-detached-output-comparison-v1",
            "base_commit": BASE, "kind": kind, "source_sha256": digest(old),
            "byte_identical": True, "isolated_diff": proof,
            "map_registration_observed": False, "release": "NO_GO"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kind", choices=("mp0-header", "fea-header"))
    for key in ("original", "first", "second"):
        p.add_argument(key, type=Path)
    a = p.parse_args()
    print(json.dumps(compare(a.kind, a.original, a.first, a.second), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
