"""Selective genuine replays of existing stock procedure boundaries.

Uses pinned original media and the held bytes as explicit *local* ABI test
inputs, not as a native filesystem. It does not create a map or ISO. The
temporary files are the two detached 94-byte fragments plus the previously
published MF003 scale-only *control*, checked against its exact digest.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from struct import pack_into
import subprocess
import sys
from tempfile import TemporaryDirectory

from mf005_held_readback import BASE, PINNED_SCALE_KEYS, freeze, need, run as held_run, sha

STAGES = Path("research/omega-native-open-blocker-001")
MF3_CONTROL = "b48a9a4b2ddb55fcab395ec822c7c1e79b21f7accd5b43bcf7980e5e8e15b37f"
MF4_PREFIX = "2a49ed521ddbf0a88a13a8ed85abf2b065b79dd1e474695a1322881cfa88f3a4"
TOOLS = {
    "native_open_boundaries.py": (
        "90f8d3ee307b80ead3322be9503671e260ffa2d4c5317806ca9d96d1cc340c30",
        "NATIVE-OPEN-BOUNDARIES.json",
        "fce5b74bb849593b2dbdbbf71001ac25df7323293595415ab933a1fb22231518",
    ),
    "mf004_native_leaf_crosscheck.py": (
        "32e48b0f4478d65d342c15c79a8c464d962dd7cb2449abb3c0cb1f50179d3fd5",
        "MF004-NATIVE-LEAF-CROSSCHECK.json",
        "e2b624f4254ac6b898025f28c54c41fd606ed6926443e095f86cdc98e3a182d3",
    ),
    "atlas_graph_lane_mf4.py": (
        "029f699a01e9e210936a4a1e702c665de89503a4e41ef96f358fe72af609d80b",
        "ATLAS-GRAPH-LANE.json",
        "2f46a7b3a4bfc5362083ff69bdf7c96ecfdf229166aa1e52826cf57bc4152781",
    ),
}


def replay(repo, modules, decoded, bnl, uk, archive, a, b):
    held = held_run(archive, a, b)
    repo, modules, decoded, bnl, uk, a, b = (
        x.resolve() for x in (repo, modules, decoded, bnl, uk, a, b)
    )
    p = repo / STAGES / "map_factory_004"
    old = repo / STAGES / "map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"
    data = freeze(archive)
    candidate_probe = [(d / "held/MP0.NON_DRIVABLE.lab").read_bytes()[:94] for d in (a,b)]
    need(all(sha(probe) == MF4_PREFIX for probe in candidate_probe),
         "held input bytes are not the pinned MF004 local probe prefix")
    scale = bytearray(data["FEA"])
    for offset, value in zip(held["fea"]["scale_word_offsets"], PINNED_SCALE_KEYS, strict=True):
        pack_into(">I", scale, offset, value)
    need(sha(scale) == MF3_CONTROL, "did not reconstruct exact prior scale control")
    with TemporaryDirectory(prefix="mf005-frozen-native-") as tmp:
        t = Path(tmp)
        control = t / "scale-only-control.fealab"
        control.write_bytes(scale)
        hdr_a, hdr_b = (t / f"{w}.mp0-header-probe" for w in ("A", "B"))
        hdr_a.write_bytes(candidate_probe[0]); hdr_b.write_bytes(candidate_probe[1])
        fea_a, fea_b = (x / "held/FEA.NON_DRIVABLE.lab" for x in (a,b))
        args = {
            "native_open_boundaries.py": [repo, decoded, modules, bnl, uk],
            "mf004_native_leaf_crosscheck.py": [repo, modules, old, hdr_a, hdr_b, control, fea_a, fea_b],
            "atlas_graph_lane_mf4.py": [repo, modules, bnl, uk, fea_a],
        }
        receipts = {}
        env = os.environ.copy()
        env.update(PYTHONDONTWRITEBYTECODE="1", LC_ALL="C", TZ="UTC")
        for script, (code_sha, name, expected) in TOOLS.items():
            need(sha((p / script).read_bytes()) == code_sha, "wrong frozen stock harness source")
            prior = (p / name).read_bytes()
            need(sha(prior) == expected, "wrong frozen stock witness input")
            proof = subprocess.check_output([sys.executable, "-B", str(p / script), *map(str, args[script])],
                                            cwd=t, env=env)
            need(proof == prior, "exact historical native receipt not reproduced: " + name)
            receipts[name] = {"hash": expected, "bytes": len(proof), "byte_identical": True,
                              "source_harness_sha256": code_sha, "exit_code": 0}
    return {
        "schema": "omega-map-factory-005-selective-frozen-native-replay-v1",
        "base_commit": BASE, "held_manifest_sha256": held["held_manifest_sha256"],
        "scope": "three pinned local stock checks on exact input; not a continuous native session",
        "exact_receipts_replayed": receipts, "native_data_manager_live": False,
        "native_map_open": False, "native_frame": False, "new_iso": False, "release": "NO_GO",
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ("repo", "modules", "decoded", "bnl", "uk", "archive", "a", "b"):
        ap.add_argument(arg, type=Path)
    print(json.dumps(replay(**vars(ap.parse_args())), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
