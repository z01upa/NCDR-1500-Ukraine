"""Reproduce a frozen, disabled MAP FACTORY 002 package; never claim native acceptance.

Independent package verifier: no writer/library imports or road metric computation.
Replay runs the unmodified, pinned historical compiler in separate output directories.
Verify-only compares separate files, and cannot attest how they were produced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import zlib

PARENT = "b24d1acd7240f3dbebb9877ef315a343fb6bf12f"
H26 = "0be0e2a960e89cdad8c0faa69f3219079fdc942f"
H26_MANIFEST = "33994208e69d99d127798e7184a386dc0741e56f62c25075288d23e843fede58"
FROZEN_MANIFEST = "da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad"
SOURCE = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
OLD_MP0 = "824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642"
MP0 = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
CROSSWALK = "1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7"
RECORDS = "ddc59a1ba63f0ae949e542567f1866fb32e7d113fcacaa1f8df24869520b739d"
BASELINE_CROSSWALK = "FINAL-CROSSWALK.private.json"
REBOUND = "private/FINAL-CROSSWALK.private.json"
PROVENANCE = "private/S5-PROVENANCE.NON_DRIVABLE.private.json"
READBACK = "proof/READBACK.json"
REBIND = "proof/RESOURCE-REBIND.json"
MANIFEST = "H26-MAP-FACTORY-002-MANIFEST.json"
LAB = Path("research/omega-native-open-blocker-001/map_factory_002")
MP0_NAME = "H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"
SEEDS = (312, 913)
PRESENT = set("CL CT CTY FEA MP0 RD RL RT".split())
INVENTORY = set("ABC AFF ASC CL CNY CT CTY FEA IL IOF MG1 MG2 MG3 MP0 PDX PTI PTP RD RL RT STT TYP ZONE.CFG".split())
NO_FLAGS = ("installable", "drivable", "native_accepted", "firmware_modified",
            "iso_created", "live_provider_claim", "synthetic_route_characteristics_written")


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def json_data(data):
    def no_duplicates(items):
        result = dict(items)
        check(len(items) == len(result), "duplicate JSON key")
        return result

    def no_constant(_):
        raise ValueError("nonfinite JSON constant")

    return json.loads(data, object_pairs_hook=no_duplicates, parse_constant=no_constant)


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def pretty(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("ascii")


def inode(path, expected_type):
    st = path.lstat()
    check(expected_type(st.st_mode), "expected ordinary non-symlink file or directory")
    return st.st_dev, st.st_ino


def simple_parts(name):
    check(type(name) is str and "\\" not in name, "not a relative package path")
    parts = name.split("/")
    check(all(part not in ("", ".", "..") for part in parts), "unsafe relative package path")
    return parts


def regular(root, name):
    parts = simple_parts(name)
    inode(root, stat.S_ISDIR)
    for parent in parts[:-1]:
        root = root / parent
        inode(root, stat.S_ISDIR)
    path = root / parts[-1]
    inode(path, stat.S_ISREG)
    return path


def roster(root, expected):
    def walk(directory):
        inode(directory, stat.S_ISDIR)
        for entry in directory.iterdir():
            mode = entry.lstat().st_mode
            if stat.S_ISDIR(mode):
                actual_directories.add(entry.relative_to(root).as_posix())
                yield from walk(entry)
            else:
                inode(entry, stat.S_ISREG)
                yield entry.relative_to(root).as_posix()

    actual_directories = set()
    expected_directories = {str(parent) for name in expected
                            for parent in Path(name).parents if parent != Path(".")}
    check(set(walk(root)) == set(expected) and actual_directories == expected_directories,
          "transaction has missing or unlisted package paths")


def baseline_paths(h26):
    for name, expected in (("DUAL-SOURCE.osm", SOURCE), (BASELINE_CROSSWALK, CROSSWALK),
                           ("disabled/H26-LAB-MANIFEST.json", H26_MANIFEST)):
        check(digest(regular(h26, name)) == expected, f"wrong immutable H26 pin: {name}")
    manifest = json_data(regular(h26, "disabled/H26-LAB-MANIFEST.json").read_bytes())
    old = manifest["resources"]
    check(set(old) == PRESENT and manifest["new_crosswalk_file_sha256"] == CROSSWALK
          and manifest["release"] == "NO_GO" and manifest["native_accepted"] is False,
          "wrong baseline resource roster")
    for key, row in old.items():
        p = regular(h26, "disabled/" + row["file"])
        check(p.stat().st_size == row["bytes"] and digest(p) == row["sha256"]
              and row["bound_to_mp0_sha256"] == OLD_MP0, f"wrong H26 member pin: {key}")
    check(old["MP0"]["sha256"] == OLD_MP0, "wrong H26 MP0")
    return old


def frozen_paths(frozen, old, checkout):
    manifest_bin = regular(frozen, MANIFEST).read_bytes()
    check(sha(manifest_bin) == FROZEN_MANIFEST
          and manifest_bin == regular(checkout, f"{LAB}/{MANIFEST}").read_bytes(),
          "wrong frozen MF002 manifest")
    manifest = json_data(manifest_bin)
    check(manifest["release"] == "NO_GO" and all(manifest[k] is False for k in NO_FLAGS)
          and manifest["authored_input_commit"] == H26 and manifest["mp0_sha256"] == MP0
          and manifest["exact_source_sha256"] == SOURCE and manifest["old_mp0_sha256"] == OLD_MP0
          and manifest["old_manifest_sha256"] == H26_MANIFEST
          and manifest["old_crosswalk_sha256"] == CROSSWALK
          and manifest["compiler_invocations_fresh_directories"] == 0
          and set(manifest["resources"]) == PRESENT and manifest["physical_files"] == 8,
          "invalid frozen manifest commitments")
    rows = manifest["resources"]
    for key, row in rows.items():
        name = MP0_NAME if key == "MP0" else old[key]["file"]
        mp0_row = key == "MP0"
        check(row["file"] == "disabled/" + name and row["bound_to_mp0_sha256"] == MP0
              and row["derived_from_h26_member_sha256"] == old[key]["sha256"]
              and row["reused_h26_bytes"] is (not mp0_row)
              and row["sha256"] == (MP0 if mp0_row else old[key]["sha256"])
              and (mp0_row or row["bytes"] == old[key]["bytes"]),
              f"wrong MF002 resource binding: {key}")
    names = {row["file"] for row in rows.values()} | {MANIFEST, REBIND, READBACK, REBOUND, PROVENANCE}
    check(len(names) == 13, "duplicate package resource identity")
    roster(frozen, names)
    hashes = {name: digest(regular(frozen, name)) for name in sorted(names)}
    for key, row in rows.items():
        check(hashes[row["file"]] == row["sha256"]
              and regular(frozen, row["file"]).stat().st_size == row["bytes"],
              f"broken frozen resource bytes: {key}")
    check(digest(regular(checkout, f"{LAB}/{MP0_NAME}")) == MP0, "Git MP0 copy differs")
    for name, key in ((READBACK, "independent_readback_sha256"),
                      (REBIND, "address_audit_sha256"), (REBOUND, "rebound_crosswalk_sha256")):
        check(hashes[name] == manifest[key], f"broken frozen proof binding: {name}")
    return manifest, hashes


def crosswalk_and_provenance(h26, frozen, manifest):
    original = json_data(regular(h26, BASELINE_CROSSWALK).read_bytes())
    rebound = json_data(regular(frozen, REBOUND).read_bytes())
    provenance = json_data(regular(frozen, PROVENANCE).read_bytes())
    check(original["records"] == rebound["records"]
          and dict(original["summary"], mp0_sha256=MP0) == rebound["summary"]
          and original["summary"]["mp0_sha256"] == OLD_MP0,
          "crosswalk changed outside its exact MP0 binding")
    check(sha(canonical(original["records"])) == RECORDS
          == manifest["unchanged_crosswalk_records_sha256"]
          and len(original["records"]) == 114653, "wrong logical graph identity")
    seen = set()
    pairs = 0
    for record in rebound["records"]:
        copies = record[7]
        check(len(copies) in (1, 2), "crosswalk copy count outside baseline contract")
        keys = {(cp[0], cp[1]) for cp in copies}
        check(len(keys) == len(copies) and not (seen & keys), "physical key collision")
        seen.update(keys)
        pairs += len(copies) == 2
    pkeys = {(r[0], r[1]) for r in provenance["rows"]}
    check(len(seen) == len(pkeys) == len(provenance["rows"]) == 116090
          and seen == pkeys and pairs == 1437,
          "physical provenance coverage differs from graph crosswalk")
    check(provenance["mp0_sha256"] == MP0 and provenance["source_sha256"] == SOURCE
          and provenance["release"] == "NO_GO" and provenance["installable"] is False
          and provenance["drivable"] is False
          and sha(canonical(provenance["rows"])) == provenance["rows_sha256"]
          == manifest["metrics_provenance_rows_sha256"], "broken private provenance binding")
    readback = json_data(regular(frozen, READBACK).read_bytes())
    rebind = json_data(regular(frozen, REBIND).read_bytes())
    check(readback["counts"]["physical_s7"] == 44204 and readback["counts"]["parcels"] == 82
          and readback["unknown_native_acceptance"] is True
          and rebind["bound_to_mp0_sha256"] == MP0 and rebind["native_search_verified"] is False
          and rebind["resources"]["FEA"]["native_render_verified"] is False
          and rebind["exact_street_keys"] == 2976 and rebind["street_prefixes"] == 30170,
          "independent baseline proof scope or cardinality drift")
    return {"logical_occurrences_from_crosswalk": len(original["records"]),
            "physical_s5_keys_from_crosswalk_and_provenance": len(seen),
            "reciprocal_pairs_from_crosswalk": pairs,
            "physical_s7_from_frozen_readback": readback["counts"]["physical_s7"],
            "parcels_from_frozen_readback": readback["counts"]["parcels"],
            "exact_street_keys_from_frozen_readback": rebind["exact_street_keys"],
            "street_prefixes_from_frozen_readback": rebind["street_prefixes"]}


def compare(frozen, replay_a, replay_b, frozen_manifest, expected_digests):
    roots = (frozen, replay_a, replay_b)
    check(len({inode(root, stat.S_ISDIR) for root in roots}) == 3, "package directory alias")
    for root in roots:
        roster(root, expected_digests)
    result = {}
    for name, frozen_hash in sorted(expected_digests.items()):
        all_paths = [regular(root, name) for root in roots]
        check(len({inode(p, stat.S_ISREG) for p in all_paths}) == 3,
              "different output path names alias one physical file")
        a, b = all_paths[1:]
        a_hash, b_hash = digest(a), digest(b)
        check(a_hash == b_hash, f"independent compiler outputs differ: {name}")
        if name != MANIFEST:
            check(a_hash == frozen_hash, f"rebuild drift from frozen MF002: {name}")
        else:
            expected = pretty(dict(frozen_manifest, compiler_invocations_fresh_directories=2))
            check(a.read_bytes() == expected and b.read_bytes() == expected,
                  "replay manifest differs beyond actual fresh compiler invocation count")
        result[name] = {"frozen_sha256": frozen_hash, "replay_a_sha256": a_hash,
                        "replay_b_sha256": b_hash, "bytes": a.stat().st_size}
    return result


def checkout_pin(checkout):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(checkout), *args], text=True).strip()

    check(git("rev-parse", "--verify", "HEAD") == PARENT, "checkout is not exact pinned commit")
    check(not git("status", "--porcelain=v1", "--untracked-files=no"),
          "pinned checkout has tracked changes")
    return git("rev-parse", "HEAD^{tree}")


def compile_two(checkout, h26, out):
    out.mkdir(exist_ok=False)
    replay_dirs = []
    for label, seed in zip(("A", "B"), SEEDS, strict=True):
        run = out / label
        tmp = run / "tmp"
        tmp.mkdir(parents=True, exist_ok=False)
        stage = run / "REPLAY.NON_DRIVABLE"
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONHASHSEED=str(seed),
                   LC_ALL="C.UTF-8", TZ="UTC", TMPDIR=str(tmp))
        env.pop("PYTHONPATH", None)
        args = [sys.executable, "-B", str(checkout / LAB / "h26_metric_transaction.py"),
                str(h26 / "DUAL-SOURCE.osm"), str(h26 / "disabled"),
                str(h26 / BASELINE_CROSSWALK), str(stage)]
        with (run / "private-compiler-out.json").open("xb") as stdout, \
                (run / "private-compiler-stderr.log").open("xb") as stderr:
            proc = subprocess.run(args, cwd=run, env=env, stdout=stdout, stderr=stderr, check=False)
        check(proc.returncode == 0, f"historical compiler replay {label} exited {proc.returncode}")
        replay_dirs.append(stage)
    return replay_dirs


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout", type=Path, help="clean clone exactly at the frozen MF002 commit")
    p.add_argument("h26", type=Path, help="exact recovered H26 input directory")
    p.add_argument("frozen", type=Path, help="archived MF002 transaction directory")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build-under", type=Path, help="new output parent; build A and B now")
    mode.add_argument("--compare-only", nargs=2, type=Path, metavar=("A", "B"),
                      help="compare existing A and B without claiming execution")
    args = p.parse_args(argv)
    try:
        checkout = args.checkout.resolve(strict=True)
        h26 = args.h26.resolve(strict=True)
        frozen = args.frozen.resolve(strict=True)
        tree = checkout_pin(checkout)
        old = baseline_paths(h26)
        manifest, expected = frozen_paths(frozen, old, checkout)
        counts = crosswalk_and_provenance(h26, frozen, manifest)
        if args.build_under is not None:
            dirs = compile_two(checkout, h26, args.build_under.absolute())
        else:
            dirs = [x.absolute() for x in args.compare_only]
        receipt = {
            "schema": "map-factory-003-independent-mf002-replay-audit-v1",
            "scope": "offline disabled package provenance and reproducibility; not a stock Siemens session",
            "frozen_commit": PARENT, "frozen_tree": tree, "h26_commit": H26,
            "pinned_input_sha256": {"h26_manifest": H26_MANIFEST, "h26_mp0": OLD_MP0,
                                   "h26_source": SOURCE, "h26_crosswalk": CROSSWALK,
                                   "frozen_mf002_manifest": FROZEN_MANIFEST, "frozen_mf002_mp0": MP0},
            "independent_build_runs_executed_here": 2 if args.build_under is not None else 0,
            "historical_compiler_invocations_per_executed_run": 2 if args.build_under is not None else None,
            "hash_seeds_for_executed_runs": list(SEEDS) if args.build_under is not None else None,
            "runtime": {"python": ".".join(map(str, sys.version_info[:3])),
                        "zlib": zlib.ZLIB_RUNTIME_VERSION},
            "counts": counts, "resources_present": sorted(PRESENT),
            "resources_without_physical_members_in_this_package": sorted(INVENTORY - PRESENT),
            "inventory_count_not_a_requirement_claim": len(INVENTORY),
            "replay_trees_byte_identical": True, "archived_package_only_expected_manifest_metadata_delta": True,
            "artifact_digests": compare(frozen, *dirs, manifest, expected),
            "native_accepted": False, "drivable": False, "installable": False, "release": "NO_GO",
        }
        check(checkout_pin(checkout) == tree, "immutable checkout changed during audit")
        print(json.dumps(receipt, sort_keys=True, indent=2, allow_nan=False))
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.CalledProcessError) as exc:
        p.exit(2, f"audit blocked: {exc}\n")


if __name__ == "__main__":
    main()
