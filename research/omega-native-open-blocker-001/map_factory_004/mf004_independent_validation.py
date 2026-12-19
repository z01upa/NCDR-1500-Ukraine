"""Authenticate MF003 regression inputs and compare MF004 detached experiments.

No module from the project, writer, emulator, ISO parser or native code is
imported. This is offline byte/lineage evidence only, never an acceptance,
admission, installation, region-registration or rendering decision.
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

MF002 = "b24d1acd7240f3dbebb9877ef315a343fb6bf12f"
MF002_TREE = "4c7e1653756a3586d4246ebaa4dfca3addbc79a7"
MF003 = "6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47"
MF003_TREE = "1ac56b82547fd30c6f26c987fd630bbe2ea69b31"
LAB = Path("research/omega-native-open-blocker-001/map_factory_003")
MANIFEST = "SHA256-MANIFEST.json"
MANIFEST_SHA256 = "eba98d85e30248b7709b841340fb967d1a0a4106b2c9eb6681604b2f306ed438"
MP0 = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
MP0_BYTES = 1_577_462
MP0_PROBE_BYTES = 94
MP0_PROBE_OBSERVED_SLOT = b"4.4.3".ljust(16, b"\0")
FEA = "b48a9a4b2ddb55fcab395ec822c7c1e79b21f7accd5b43bcf7980e5e8e15b37f"
FEA_BYTES = 1_750_731
FEA_PLAIN_MARKER = b"(*$SIEMENS&^)\0"
FEA_MAJOR_TEXT = b"08"
HEX256 = re.compile("[a-f0-9]{64}")
SIMPLE = re.compile("[A-Za-z0-9_.-]+")


def need(value, reason):
    if not value:
        raise ValueError(reason)


def strict_json(raw):
    def unique(pairs):
        d = dict(pairs)
        need(len(d) == len(pairs), "duplicate manifest key")
        return d

    def no_nonfinite(_):
        raise ValueError("non-finite manifest value")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=no_nonfinite)


def inode(path, predicate):
    st = path.lstat()
    need(predicate(st.st_mode), f"unexpected file type: {path.name}")
    return st.st_dev, st.st_ino


def bytes_at(path):
    inode(path, stat.S_ISREG)
    return path.read_bytes()


def git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
    return subprocess.run(
        ["git", "-C", str(repo), *args], env=env, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout


def tree(repo, ref):
    entries = {}
    for row in git(repo, "ls-tree", "-r", "-z", ref).split(b"\0"):
        if not row:
            continue
        meta, name = row.split(b"\t", 1)
        mode, git_type, object_id = meta.split(b" ")
        need(name not in entries, "duplicate path in Git tree")
        entries[name] = mode, git_type, object_id
    return entries


def git_blob(raw):
    return sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest().encode("ascii")


def manifest_rows(directory):
    inode(directory, stat.S_ISDIR)
    blob = bytes_at(directory / MANIFEST)
    need(sha256(blob).hexdigest() == MANIFEST_SHA256, "wrong immutable MF003 manifest")
    m = strict_json(blob)
    need(m["base_commit"] == MF002 and m["native_session_confirmed"] is False
         and m["release"] == "NO_GO", "untrusted MF003 status or base")
    rows = m["files"]
    need(type(rows) is dict and len(rows) == 53
         and {p.name for p in directory.iterdir()} == set(rows) | {MANIFEST},
         "missing, unlisted or non-public MF003 file")
    result = {}
    for name, meta in sorted(rows.items()):
        need(SIMPLE.fullmatch(name) is not None and name not in (".", "..", MANIFEST),
             "unsafe manifest member name")
        need(type(meta) is dict and set(meta) == {"bytes", "sha256"}
             and type(meta["bytes"]) is int and meta["bytes"] >= 0
             and type(meta["sha256"]) is str and HEX256.fullmatch(meta["sha256"]),
             "invalid manifest member fields")
        raw = bytes_at(directory / name)
        need(len(raw) == meta["bytes"] and sha256(raw).hexdigest() == meta["sha256"],
             f"MF003 listed file digest/size differs: {name}")
        result[name] = git_blob(raw)
    result[MANIFEST] = git_blob(blob)
    return result


def source(checkout, parent_objects):
    need(git(checkout, "rev-parse", "--show-object-format").strip() == b"sha1",
         "unrecognized Git object format")
    x = git(checkout, "rev-parse", "HEAD", "HEAD^{tree}").decode("ascii").splitlines()
    need(x == [MF003, MF003_TREE], "wrong exact MF003 checkout")
    need(git(parent_objects, "rev-parse", MF002, MF002 + "^{tree}").decode("ascii")
         .splitlines() == [MF002, MF002_TREE], "wrong exact MF002 parent tree")
    need(not git(checkout, "status", "--porcelain=v1", "--untracked-files=all"),
         "MF003 audit requires unmodified clean checkout")
    hashes = manifest_rows(checkout / LAB)
    previous = tree(parent_objects, MF002)
    current = tree(checkout, MF003)
    need(all(current.get(path) == row for path, row in previous.items()),
         "existing Git path, mode or object differs")
    course = LAB.as_posix().encode("ascii") + b"/"
    added = set(current) - set(previous)
    need(added == {course + name.encode("ascii") for name in hashes},
         "MF003 changes exceed exact additive roster")
    for name, oid in hashes.items():
        need(current[course + name.encode("ascii")] == (b"100644", b"blob", oid),
             f"MF003 checked-out bytes do not match Git object: {name}")
    return {
        "schema": "map-factory-004-mf003-independent-source-audit-v1",
        "prior_commit": MF002, "prior_tree": MF002_TREE,
        "checked_commit": MF003, "checked_tree": MF003_TREE,
        "manifest_sha256": MANIFEST_SHA256, "manifest_listed_sha256_matches": len(hashes) - 1,
        "verified_git_blob_matches_including_manifest": len(hashes),
        "prior_tree_paths_unchanged": len(previous), "new_tree_total_paths": len(current),
        "changes_are_only_additive_mf003_research": True, "clean_baseline_checkout": True,
        "release": "NO_GO", "native_accepted": False,
        "scope": "Git tree paths, modes, blob IDs, file sizes and SHA-256; not native behavior",
    }


def difference(old, new):
    need(len(old) == len(new), "unexpected length delta")
    return [idx for idx, pair in enumerate(zip(old, new, strict=True)) if pair[0] != pair[1]]


def verify_mp0(base, a, b):
    need(len(base) == MP0_BYTES and sha256(base).hexdigest() == MP0,
         "wrong frozen metric MP0 source")
    need(len(a) == len(b) == MP0_PROBE_BYTES and a == b,
         "not two equal complete detached 94-byte probes")
    need(base[64:80] == bytes(16), "wrong baseline MP0 +64 slot")
    applied_bytes = set(range(64, 69))
    offsets = difference(base[:MP0_PROBE_BYTES], a)
    need(set(offsets) == applied_bytes and a[64:80] == MP0_PROBE_OBSERVED_SLOT,
         "MP0 probe alters more or less than the defined +64 laboratory value")
    return {
        "source_sha256": MP0, "source_bytes": MP0_BYTES,
        "detached_prefix_bytes": MP0_PROBE_BYTES,
        "candidate_a_sha256": sha256(a).hexdigest(), "candidate_b_sha256": sha256(b).hexdigest(),
        "allowlisted_difference_offsets": offsets,
        "changed_bytes": len(offsets), "candidate_bytes_equal": True,
        "whole_mp0_candidate_compared": False, "source_metric_payload_used_as_frozen_input": True,
        "observed_laboratory_version": a[64:80].split(b"\0", 1)[0].decode("ascii"),
        "author_suffix_policy_established_by_this_check": False,
    }


def verify_fea(base, a, b):
    need(len(base) == FEA_BYTES and sha256(base).hexdigest() == FEA,
         "wrong pinned MF003 reference scale overlay")
    need(len(a) == len(b) == FEA_BYTES and a == b,
         "not two equal MF004 detached FEA copies")
    need(base[:88] == bytes(88), "wrong laboratory zero header before count")
    offsets = difference(base, a)
    applied_bytes = set(range(13)) | {64, 65}
    need(set(offsets) == applied_bytes and a[:len(FEA_PLAIN_MARKER)] == FEA_PLAIN_MARKER
         and a[64:66] == FEA_MAJOR_TEXT, "FEA probe alters unsupported/plain-field bytes")
    need(base[66:] == a[66:] and base[100:] == a[100:],
         "unexpected FEA suffix, catalogue or geometry change")
    return {
        "input_mf003_overlay_sha256": FEA, "candidate_bytes": len(a),
        "candidate_a_sha256": sha256(a).hexdigest(), "candidate_b_sha256": sha256(b).hexdigest(),
        "allowlisted_difference_offsets": offsets, "changed_bytes": len(offsets),
        "candidate_bytes_equal": True, "suffix_and_all_catalogue_payload_bytes_unchanged": True,
        "scale_key_words_unchanged_from_mf003": True,
        "after_fixed_prefix_sha256": sha256(a[100:]).hexdigest(),
    }


def detached(mp0_source, mp0_a, mp0_b, fea_base, fea_a, fea_b):
    paths = (mp0_source, mp0_a, mp0_b, fea_base, fea_a, fea_b)
    need(len({inode(p, stat.S_ISREG) for p in paths}) == len(paths),
         "aliased reference/probe; two separate outputs are mandatory")
    mp0 = verify_mp0(*(bytes_at(x) for x in paths[:3]))
    fea = verify_fea(*(bytes_at(x) for x in paths[3:]))
    return {
        "schema": "map-factory-004-independent-detached-compare-v1",
        "base": MF003, "mode": "verify-only; distinct files, not provenance of invocations",
        "mp0": mp0, "fea": fea, "release": "NO_GO",
        "installable": False, "native_accepted": False, "native_frame_confirmed": False,
        "scope": "offline byte comparison, no simulated or live stock state",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    modes = p.add_subparsers(dest="mode", required=True)
    a = modes.add_parser("source", help="verify pinned MF003 and its exact earlier MF002 tree")
    a.add_argument("checkout", type=Path)
    a.add_argument("--parent-objects", type=Path, help="separate Git object store if checkout is shallow")
    b = modes.add_parser("detached", help="independently compare literal MP0/FEA laboratory scopes")
    for name in ("mp0_source", "mp0_a", "mp0_b", "fea_base", "fea_a", "fea_b"):
        b.add_argument(name, type=Path)
    args = p.parse_args()
    try:
        if args.mode == "source":
            receipt = source(args.checkout, args.parent_objects or args.checkout)
        else:
            receipt = detached(*(getattr(args, name) for name in
                ("mp0_source", "mp0_a", "mp0_b", "fea_base", "fea_a", "fea_b")))
    except (KeyError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        p.exit(2, f"validation blocked: {exc}\n")
    print(json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
