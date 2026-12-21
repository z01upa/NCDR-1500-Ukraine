"""Independent receipt of physical LAB file equality across clean H26 builds."""
import argparse
import hashlib
import json
from pathlib import Path

NATIVE = "BLOCKER 001 / NO_GO"
TARGETS = ("a/bundle.NON_DRIVABLE", "b/bundle.NON_DRIVABLE")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def inventory(root):
    if not root.is_dir():
        raise ValueError("missing physical edition")
    rows = {}
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            raise ValueError("linked physical output")
        if p.is_file():
            rows[p.relative_to(root).as_posix()] = [p.stat().st_size, digest(p)]
    if not {"DATA.PACK", "OFFLINE-EDITION.json"}.issubset(rows):
        raise ValueError("missing physical package or manifest")
    return rows


def audit(first, second):
    trials = [json.loads((p / "clean.json").read_bytes()) for p in (first, second)]
    copies = []
    stats = {}
    for target in TARGETS:
        one, two = (inventory(p / target) for p in (first, second))
        if one != two:
            raise ValueError("clean physical output mismatch: " + target)
        edition = target[0]
        stats[edition] = {
            "files": one, "bytes": sum(r[0] for r in one.values()),
            "identical_repeats": True,
        }
        copies.append(one["DATA.PACK"][1])
        for trial in trials:
            if trial["reports"][edition]["native_accepted_roles"]:
                raise ValueError("unexpected native claim")
    if copies[0] == copies[1]:
        raise ValueError("the expected physical repacking did not occur")
    if not all(t["twins"]["same_logical_map"] and t["twins"]["same_graphics"]
               and t["twins"]["same_search"] for t in trials):
        raise ValueError("logical cross-edition evidence missing")
    return {
        "schema":"omega029-h26-clean-replay/v1",
        "classification":"REPLAY_BASELINE_NOT_NEW_FUNCTIONAL_TEST",
        "editions": stats, "two_clean_runs": True,
        "different_packed_bytes_between_editions": True,
        "different_edge_identity_proven_by_pack_hash": False,
        "logical_cross_edition_check": "inherited O28 reader, executed in both clean runs",
        "timings": [t["timings"] for t in trials],
        "native_accepted_roles": 0, "release": NATIVE,
    }


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("first", type=Path); p.add_argument("second", type=Path)
    a=p.parse_args()
    print(json.dumps(audit(a.first,a.second), sort_keys=True, indent=2))
