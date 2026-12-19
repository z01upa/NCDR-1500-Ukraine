"""Lift the MF004 format-slot witness onto exact MF002, detached and NO_GO."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
STAGES = Path("research/omega-native-open-blocker-001")
SOURCE = STAGES / "map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"
MF004 = STAGES / "map_factory_004"
SOURCE_SHA = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
SOURCE_SIZE = 1_577_462
PREFIX_SHA = "e27a07e7980f3f5124c3b434a6e5fe9e3aef926df47005af9d8fcf4f207acf0d"
POST94_SHA = "69201188e6ee4469332452197b8ed89aed29bedff08b5d816732ea58ebf15094"
PROBE_SHA = "2a49ed521ddbf0a88a13a8ed85abf2b065b79dd1e474695a1322881cfa88f3a4"
PROBE_RECEIPT_SHA = "4a0a8b283db07e859c086b038b70309db91ac5f4c141d8e9ce8d21be5e8a0c01"
NATIVE_RECEIPT_SHA = "77038657a3e5a4a03a25b983a1a6762f334e97bd33491b21d967f36438ed58e5"
OUTPUT_NAME = "MF005.NON_DRIVABLE.MP0.lab"
PREFIX = 94
VERSION = slice(64, 80)


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_exact(path, expect, limit):
    """Reject oversized or nonordinary inputs before reading their payload."""
    check(not path.is_symlink(), "refuse symlinked input")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        check(stat.S_ISREG(st.st_mode) and st.st_size <= limit, "input type/extent")
        raw = fh.read(limit + 1)
    check(len(raw) == st.st_size and sha(raw) == expect, "input SHA-256 mismatch: " + path.name)
    return raw


def build(repo):
    source = read_exact(repo / SOURCE, SOURCE_SHA, SOURCE_SIZE)
    proof = json.loads(read_exact(repo / MF004 / "MP0-VERSION-PROBE.json",
                                  PROBE_RECEIPT_SHA, 16_384))
    native = json.loads(read_exact(repo / MF004 / "MP0-NATIVE-VERSION-CONTROLS.json",
                                   NATIVE_RECEIPT_SHA, 131_072))
    head = source[:PREFIX]
    check(len(source) == SOURCE_SIZE and sha(head) == PREFIX_SHA
          and sha(source[PREFIX:]) == POST94_SHA and b"NO_GO\0" in head[:32],
          "wrong frozen disabled metric input")
    check(proof["schema"] == "mf004-detached-mp0-version-probe-v1"
          and proof["source"]["sha256"] == SOURCE_SHA
          and proof["output"]["sha256"] == PROBE_SHA
          and proof["full_mp0_written"] is False and proof["release"] == "NO_GO",
          "wrong pinned MF004 writer witness")
    check(native["schema"] == "mf004-native-mp0-compatibility-caller-v1"
          and native["probe"] == proof["output"] and native["release"] == "NO_GO"
          and native["source_mp0_sha256"] == SOURCE_SHA
          and native["gates"]["local_plus64_probe_reaches_next_branch"] is True
          and native["gates"]["native_mp0_file_open"] is False
          and native["gates"]["native_registration"] is False
          and native["gates"]["live_provider"] is False,
          "MF004 scope or probe lineage changed")
    label = proof["probe_value_seen_in_corpus_by_resource_type"]
    check(type(label) is str and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", label)
          and label.startswith(proof["format_family_observed"])
          and len(label) < 16 and head[32:80] == bytes(48),
          "unexpected format label grammar or nonblank authored fields")
    slot = label.encode("ascii").ljust(16, b"\0")
    proposal = head[:VERSION.start] + slot + head[VERSION.stop:]
    check(len(proposal) == PREFIX and sha(proposal) == PROBE_SHA,
          "result is not the exact MF004 probe")
    delta = [i for i, (before, after) in enumerate(zip(head, proposal, strict=True)) if before != after]
    check(delta == proof["output"]["changed_offsets"]
          and all(VERSION.start <= i < VERSION.stop for i in delta),
          "version experiment touched an unrelated header field")
    result = proposal + source[PREFIX:]
    check(len(result) == len(source) and result[48:64] == bytes(16)
          and result[80:] == source[80:], "candidate edition or graph payload changed")
    return result, {
        "schema": "mf005-detached-full-mp0-version-lift-v1",
        "base_commit": BASE, "release": "NO_GO",
        "source_mp0_sha256": SOURCE_SHA, "source_header94_sha256": PREFIX_SHA,
        "mf004_probe_sha256": PROBE_SHA, "mf004_probe_receipt_sha256": PROBE_RECEIPT_SHA,
        "mf004_native_receipt_sha256": NATIVE_RECEIPT_SHA,
        "candidate": {"sha256": sha(result), "bytes": len(result), "changed_offsets": delta,
                      "unchanged_suffix_start": 94, "unchanged_suffix_sha256": POST94_SHA,
                      "format_test_label": label},
        "full_length_laboratory_mp0": True, "candidate_edition48_written": False,
        "candidate_edition32_written": False, "normative_author_edition_established": False,
        "repacked_or_recomputed_graph": False, "metrics_written": False,
        "native_file_open_tested": False, "native_provider_tested": False,
        "native_accepted": False, "native_registration": False, "firmware_modified": False,
        "installable": False, "drivable": False, "iso_created": False,
    }


def write_candidate(path, blob):
    check(path.name == OUTPUT_NAME and path.parent.is_dir()
          and not path.parent.is_symlink(), "expected a fresh named disabled laboratory file")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    # O_EXCL preserves the baseline and also refuses symlinks or existing experiments.
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        if fh.write(blob) != len(blob):
            raise OSError("short candidate write")
        fh.flush()
        os.fsync(fh.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmds = parser.add_subparsers(dest="action", required=True)
    p = cmds.add_parser("build")
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--output", type=Path, help=f"new {OUTPUT_NAME}; omit to dry-run")
    args = parser.parse_args()
    blob, receipt = build(args.repo)
    if args.output is not None:
        write_candidate(args.output, blob)
    print(json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
