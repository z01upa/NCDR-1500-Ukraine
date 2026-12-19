"""Re-run pinned, unmodified MF003 procedure slices on both detached outputs.

The candidate bytes are explicit local ABI inputs, never media/file reads. No
codec, provider, system response, allocator or display is simulated here.
"""
from __future__ import annotations

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import sys

from mf004_independent_validation import LAB, bytes_at, detached, manifest_rows, need


def run(repo, modules, mp0_source, mp0_a, mp0_b, fea_base, fea_a, fea_b):
    # Validate every local result and the exact prior helper code before imports.
    offline = detached(mp0_source, mp0_a, mp0_b, fea_base, fea_a, fea_b)
    folder = repo / LAB
    manifest_rows(folder)
    sys.path.insert(0, str(folder))
    from native_map_header_branch import native_cases, pin_api_sources
    from native_atlas_mf3 import runtime, header_gate, select

    stages = pin_api_sources(repo)
    heads = {"blank_mf002": bytes_at(mp0_source)[:94],
             "detached_A": bytes_at(mp0_a), "detached_B": bytes_at(mp0_b)}
    branch = native_cases(modules, stages, heads)
    outcomes = {}
    for k, d in branch.items():
        b = d["native_branch"]
        want = k != "blank_mf002"
        need(b["stock_version_succeeded"] is want and b["observed_cut"]
             == ("0xffb6cc" if want else "0xffb6fa") and b["r0"] == (0 if want else -1)
             and d["native_map_acceptance"] is False and d["file_open_executed"] is False,
             "unexpected bounded MP0 version outcome")
        outcomes[k] = {"branch": b, "header_sha256": d["prefix_sha256"]}
    need(outcomes["detached_A"] == outcomes["detached_B"], "MP0 trace not deterministic")

    variants = {"blank_mf003_scale_overlay": fea_base, "detached_A": fea_a, "detached_B": fea_b}
    atlas = {}
    expected_row = [0,0,0,0,1,1,1,2,2,3,3,3,3]
    for k, path in variants.items():
        b = bytes_at(path)
        vm, _ = runtime(repo, modules)
        header = header_gate(vm, b[:92])
        vm, _ = runtime(repo, modules)
        keys = select(vm, b)
        want = k != "blank_mf003_scale_overlay"
        need(header["decision"] ==
             ("BOTH_LOCAL_CHECKS_PASSED_NOT_ALLOCATED" if want else "MAGIC_MISMATCH")
             and header["table_allocation"] is False, "unexpected bounded FEA header outcome")
        need(keys["valid_assignments"] == 39 and keys["as_levels"] == [expected_row]*3,
             "MF003 scale selector regression")
        atlas[k] = {"header": header, "selector": keys, "fea_sha256": sha256(b).hexdigest()}
    need(atlas["detached_A"] == atlas["detached_B"], "FEA trace not deterministic")
    return {"schema": "map-factory-004-independent-native-leaves-v1",
            "source_commit": offline["base"], "release": "NO_GO", "installable": False,
            "file_open_executed": False, "native_region_registration": False,
            "native_frame_confirmed": False, "native_accepted": False,
            "scope": "isolated stock procedure inputs only, no live provider or data read",
            "mp0_comparator_cases": outcomes, "fea_local_cases": atlas}


def main():
    p = ArgumentParser(description=__doc__)
    for arg in ("repo", "modules", "mp0_source", "mp0_a", "mp0_b", "fea_base", "fea_a", "fea_b"):
        p.add_argument(arg, type=Path)
    a = p.parse_args()
    print(json.dumps(run(**vars(a)), indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
