"""Verify the additive MF004 source tree and run frozen MF003/MF004 tests.

Does not import/rewrite a validator or edit the source tree. The mutation
tests execute from the historical suites, not a reconstructed acceptance
gate. Test output is summarized without timing or machine-local paths.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
BASE_TREE = "bb2e1b348c735996ece1ed8e4e0b4fd6fc17a0a8"
PARENT = "6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47"
PARENT_TREE = "1ac56b82547fd30c6f26c987fd630bbe2ea69b31"
MF002 = "b24d1acd7240f3dbebb9877ef315a343fb6bf12f"
STAGE_DIR = Path("research/omega-native-open-blocker-001")
NAME = "SHA256-MANIFEST.json"
REGRESSION_MANIFEST = {
    "map_factory_003": (MF002, "eba98d85e30248b7709b841340fb967d1a0a4106b2c9eb6681604b2f306ed438", 53),
    "map_factory_004": (PARENT, "9dc7825d49cec52b6d09c2f727eeea0eb71c537b97a8d848578135096d9a3b5d", 42),
}
NAME_PATTERN = re.compile(r"[A-Za-z0-9_.\-]{1,128}")
SHA_PATTERN = re.compile(r"[a-f0-9]{64}")
CASES = {"map_factory_003": 50, "map_factory_004": 52}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def strict_json(data):
    def unique(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), "duplicate JSON key")
        return obj

    def reject(value):
        raise ValueError("non-finite JSON number")

    return json.loads(data, object_pairs_hook=unique, parse_constant=reject)


def read_regular(path):
    need(stat.S_ISREG(path.lstat().st_mode), "tracked source not a regular file")
    return path.read_bytes()


def git(path, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(LC_ALL="C", GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
    return subprocess.check_output(["git", "-C", str(path), *args], env=env)


def index(path, ref):
    records = {}
    for raw in git(path, "ls-tree", "-r", "-z", ref).split(b"\0"):
        if raw:
            metadata, name = raw.split(b"\t", 1)
            mode, kind, oid = metadata.split(b" ")
            need(name not in records, "duplicate Git tree path")
            records[name] = mode, kind, oid
    return records


def blobid(raw):
    return sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest().encode("ascii")


def verify_manifest(checkout, current, dirname):
    prefix = STAGE_DIR / dirname
    directory = checkout / prefix
    need(stat.S_ISDIR(directory.lstat().st_mode), "not exact manifest directory")
    pin_base, expected_sha, count = REGRESSION_MANIFEST[dirname]
    data = read_regular(directory / NAME)
    need(sha256(data).hexdigest() == expected_sha, "immutable manifest digest mismatch")
    m = strict_json(data)
    need(m.get("base_commit") == pin_base and m.get("release") == "NO_GO"
         and m.get("native_session_confirmed") is False, "invalid historical manifest scope")
    rows = m.get("files")
    need(type(rows) is dict and len(rows) == count, "wrong historical manifest size")
    need({p.name for p in directory.iterdir()} == set(rows) | {NAME},
         "unlisted working-tree entry inside pinned regression stage")
    checked = {}
    for member, meta in sorted(rows.items()):
        need(NAME_PATTERN.fullmatch(member) and member not in {".", "..", NAME},
             "unreviewed manifest path")
        need(type(meta) is dict and set(meta) == {"sha256", "bytes"}
             and type(meta["bytes"]) is int and meta["bytes"] >= 0
             and type(meta["sha256"]) is str and SHA_PATTERN.fullmatch(meta["sha256"]),
             "invalid digest/size schema")
        contents = read_regular(directory / member)
        need(len(contents) == meta["bytes"] and sha256(contents).hexdigest() == meta["sha256"],
             "working file differs from proven MF manifest: " + member)
        checked[(prefix / member).as_posix().encode("ascii")] = blobid(contents)
    checked[(prefix / NAME).as_posix().encode("ascii")] = blobid(data)
    dir_prefix = (prefix.as_posix() + "/").encode("ascii")
    need(set(checked) == {p for p in current if p.startswith(dir_prefix)}, "tracked manifest roster mismatch")
    need(all(current[name] == (b"100644", b"blob", oid) for name, oid in checked.items()),
         "manifest file does not match Git object")
    return checked


def source_audit(checkout, parent_objects):
    need(git(checkout, "rev-parse", "--show-object-format").strip() == b"sha1",
         "repository uses another object format")
    need(git(checkout, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
         == [BASE, BASE_TREE], "not exact MF004 checkout")
    need(git(parent_objects, "rev-parse", PARENT, PARENT + "^{tree}").decode().splitlines()
         == [PARENT, PARENT_TREE], "not exact MF003 parent object")
    need(not git(checkout, "status", "--porcelain=v1", "--untracked-files=no"),
         "tracked working-tree changes in MF004 checkout")
    # Allow untracked *neighboring* experiment output; never include it in
    # this source inventory or allow unlisted inputs under the pinned dirs.
    old = index(parent_objects, PARENT)
    new = index(checkout, BASE)
    checked3 = verify_manifest(checkout, new, "map_factory_003")
    checked4 = verify_manifest(checkout, new, "map_factory_004")
    need(set(new) - set(old) == set(checked4) and all(new.get(k) == v for k, v in old.items()),
         "MF004 is not strictly additive to MF003")
    return {
        "mf003_commit": PARENT, "mf003_tree": PARENT_TREE,
        "mf004_commit": BASE, "mf004_tree": BASE_TREE,
        "mf003_manifest_sha256": REGRESSION_MANIFEST["map_factory_003"][1],
        "mf004_manifest_sha256": REGRESSION_MANIFEST["map_factory_004"][1],
        "mf003_manifest_files": len(checked3) - 1, "mf004_manifest_files": len(checked4) - 1,
        "mf003_git_objects": len(checked3), "mf004_git_objects": len(checked4),
        "all_prior_paths_mode_and_blob_id_unchanged": len(old), "mf004_added_paths": len(checked4),
        "mf004_total_paths": len(new), "tracked_tree_clean": True,
    }


def test_suite(checkout, dirname, seeds):
    expected = CASES[dirname]
    reports = []
    for seed in seeds:
        with TemporaryDirectory(prefix="mf005-regression-") as tmp:
            env = os.environ.copy()
            env.pop("PYTHONPATH", None)
            env.update(PYTHONHASHSEED=str(seed), PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1",
                       MF004_REPO=str(checkout.resolve()), TMPDIR=tmp, LC_ALL="C")
            task = subprocess.run([sys.executable, "-B", "-m", "unittest", "-q"],
                                  cwd=checkout / STAGE_DIR / dirname, env=env,
                                  capture_output=True, text=True)
            m = re.search(r"^Ran (\d+) tests in [0-9.]+s$", task.stderr, re.M)
            if task.returncode != 0 or not m or int(m.group(1)) != expected or not task.stderr.strip().endswith("OK"):
                raise ValueError("regression unit suite not entirely green (" + dirname + "): "
                                 + task.stdout + task.stderr)
            reports.append({"seed": seed, "tests_passed": expected, "skipped": 0, "process_exit": 0})
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("parent_objects", type=Path,
                        help="local Git object store holding exact MF003, may equal checkout")
    parser.add_argument("--source-only", action="store_true")
    a = parser.parse_args()
    source = source_audit(a.checkout, a.parent_objects)
    reports = None if a.source_only else {d: test_suite(a.checkout, d, (37, 417)) for d in CASES}
    result = {
        "schema": "omega-map-factory-005-frozen-regression-verification-v1",
        "base_commit": BASE, "source": source, "unit_suites": reports,
        "native_executed_by_this_script": False, "release": "NO_GO",
        "scope": "immutable Git leaf/same historical unittest entrypoints; not all runtime or gameplay regressions",
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
