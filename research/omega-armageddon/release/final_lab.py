"""Read-only release custody and two clean compiler runs. Never emits a map."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import struct
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "release")]
from address_joint.verify import blocks
from workbench import checksum, compile_labs, inventory

ANCHOR = "fabbaeb0f35fab015d4872b8e548f4d44fe1fc13ce0cd9f66333b165b271c388"
BASE = "947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2"
GRAPH = "Map.NON_DRIVABLE.mp0lab"
FILES = {GRAPH, "ZONE.CFG.disabled", *(
    f"Address.NON_DRIVABLE.{kind}lab" for kind in ("ct", "cl", "cty", "rd", "rl", "rt")
)}
INPUT = {"osm":".osm", "graphics":".geojson", "pois":".json"}
OUTPUT = {
    "roads/Region.NON_DRIVABLE_FIXTURE.mp0lab",
    "roads/LAB_REVISION.json",
    "Geometry.NON_DRIVABLE.fealab",
    "Points.NON_DRIVABLE.pdxlab",
    "WORKBENCH.json",
}


def json_unique(raw):
    def unique(pairs):
        d = dict(pairs)
        if len(d) != len(pairs):
            raise ValueError("duplicate JSON field")
        return d
    return json.loads(raw, object_pairs_hook=unique)


def canonical(folder):
    """Read the fixed, inactive 8-resource historical regression profile."""
    observed, subdirs = inventory(folder)
    if subdirs or set(observed) != FILES | {"RECEIPT.json"} or observed["RECEIPT.json"] != ANCHOR:
        raise ValueError("unexpected canonical profile inventory or receipt")
    raw = (folder / "RECEIPT.json").read_bytes()
    if sha256(raw).hexdigest() != ANCHOR:
        raise ValueError("canonical receipt changed")
    receipt = json_unique(raw)
    if (observed[GRAPH] != BASE or receipt["files"] != {k: observed[k] for k in FILES}
            or receipt["mountable"] is not False or receipt["native_accepted"] != 0
            or receipt["release"] != "NO_GO"):
        raise ValueError("canonical payload or inactive status differs")
    data = (folder / GRAPH).read_bytes()
    if sha256(data).hexdigest() != BASE:
        raise ValueError("canonical MP0 changed")
    count, s8 = 0, 0
    for raw in blocks(data):
        count += 1
        s8 += struct.unpack_from("<H", raw, 34)[0]
    if (count, s8) != (98, 0) or (folder / "ZONE.CFG.disabled").read_bytes() != b"khk = DB 0":
        raise ValueError("canonical layout or inactive zone changed")
    if inventory(folder) != (observed, subdirs):
        raise ValueError("canonical folder changed during read")
    return dict(receipt_sha256=ANCHOR, mp0_sha256=BASE, resources=len(FILES),
                parcels=count, s8_rows=s8, active=False)


def reproduce(anchor_dir, sources, expected):
    """Build three detached labs twice; confirm exact matches, return no media."""
    if (set(sources) != set(INPUT) or type(expected) is not dict or set(expected) != set(INPUT)
            or any(type(x) is not str or not re.fullmatch("[0-9a-f]{64}", x) for x in expected.values())):
        raise ValueError("independent SHA-256 pins required for OSM, graphics, and POI plans")
    original = canonical(anchor_dir)
    with TemporaryDirectory() as temp:
        t = Path(temp)
        staged = []
        for sequence in ("first", "second"):
            run_dir = t / sequence
            run_dir.mkdir()
            source_dir = run_dir / "sources"
            source_dir.mkdir()
            out = run_dir / "outputs"
            copied = {}
            for k, ext in INPUT.items():
                src = sources[k]
                if src.is_symlink() or not src.is_file():
                    raise ValueError("not a regular source: " + k)
                copy = source_dir / (k + ext)
                shutil.copyfile(src, copy)
                if checksum(copy) != expected[k]:
                    raise ValueError("independent source pin differs: " + k)
                copied[k] = copy
            result = compile_labs(ROOT, *copied.values(), out)
            if (result["status"] != "NO_GO" or result["cross_resource_bound"] is not False
                    or result["native_accepted"] is not False or result["primary_sha256"] != expected):
                raise ValueError("invalid detached workbench scope")
            files, dirs = inventory(out)
            if set(files) != OUTPUT or dirs != {"roads"}:
                raise ValueError("only expected non-driving laboratory resources are admitted")
            if {k: v for k, v in files.items() if k != "WORKBENCH.json"} != result["output_sha256"]:
                raise ValueError("lab output custody mismatch")
            if json_unique((out / "WORKBENCH.json").read_bytes()) != result:
                raise ValueError("lab receipt differs from clean build")
            staged.append((files, result))
        if staged[0] != staged[1]:
            raise ValueError("two isolated source builds do not match")
    if canonical(anchor_dir) != original:
        raise ValueError("canonical profile changed during laboratory work")
    return {
        "scope": "FIXED_947B_CUSTODY_AND_DETACHED_SOURCE_REBUILD",
        "canonical_custody": original,
        "independent_clean_builds": 2,
        "compiler_inputs": dict(expected),
        "matched_outputs": staged[0][0],
        "cross_resource_bound": False,
        "full_city_compile_verified": False,
        "native_accepted": False,
        "ready_for_driving": False,
        "release": "NO_GO",
    }


def report_path(canonical_dir, report):
    if report.resolve().is_relative_to(canonical_dir.resolve()):
        raise ValueError("report must stay outside the read-only canonical profile")
    if report.suffix != ".json" or report.exists() or report.is_symlink():
        raise ValueError("use a fresh .json report path")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("canonical_dir", "osm", "graphics", "pois", "pins", "report"):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    try:
        report_path(a.canonical_dir, a.report)
    except ValueError as exc:
        p.error(str(exc))
    result = reproduce(a.canonical_dir, {key: getattr(a, key) for key in INPUT},
                       json_unique(a.pins.read_bytes()))
    with a.report.open("x", encoding="utf-8") as f:
        f.write(json.dumps(result, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
