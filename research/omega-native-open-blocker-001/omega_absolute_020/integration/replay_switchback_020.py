#!/usr/bin/env python3
"""Reproduce Switchback v1.1 LAB on independent processes/stores and compare v1.0 evidence."""

from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from map_factory_020 import BASE19, HERE, TREE, VERSION

NO_GO = "BLOCKER 001 / NO_GO"
ROLES = ("CL", "CT", "CTY", "FEA", "IL", "IOF", "MP0", "PDX", "RD", "RL", "RT")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def run(command, *args, seed=179, code=0, message=""):
    child = subprocess.run((*command, *map(str, args)), check=False, capture_output=True, text=True,
                           timeout=90, env={**os.environ, "PYTHONHASHSEED": str(seed)})
    require(child.returncode == code and message in child.stderr,
            f"{args[0]} returned {child.returncode}: {child.stderr[:600]}")
    return json.loads(child.stdout) if child.stdout else child.stderr.strip()


def inventory(p):
    return {q.relative_to(p).as_posix(): sha256(q.read_bytes()).hexdigest()
            for q in p.rglob("*") if q.is_file()}


def generations(p, receipt):
    return p / "generations" / receipt["generation"]


def seed_profile(cmd, holder, name, template, parcels=None, seed=179):
    inp = holder / name
    args = ("--parcels", parcels) if parcels is not None else ()
    run(cmd, "seed", "--inputs", inp, "--template", template, *args, seed=seed)
    return inp


def route_in_both_directions(here):
    trace = json.loads((here / "stages/route/ROUTE-DIFF-018.json").read_bytes())
    variants = {}
    for key, layout in sorted(trace["layouts"].items()):
        assert trace["independent_algorithms_agree"] and trace["release"] == NO_GO
        variants[key] = {x["source"]["claim"] + "→" + x["target"]["claim"]: {
                        "status": x["status"], "stored_metric_units": x["clipped_stored_metric_units"]}
                         for x in layout["witnesses"]}
    require(variants["A"] == variants["B"] and len(variants["A"]) == 4,
            "route semantics changed under physical reordering")
    return variants["A"]


def switchback_case(cmd, old, holder, n):
    label = f"switchback-{n}"
    left = seed_profile(cmd, holder, "left-" + label, "switchback", n)
    right = seed_profile(cmd, holder, "right-" + label, "switchback", n, seed=719)
    require(inventory(left) == inventory(right), "seeded fixture input bytes changed")
    legacy_refusal = run(old, "build", "--inputs", left, "--store", holder / f"old-{label}.NON_DRIVABLE",
                         code=2, message="no reviewed stable label anchor per RD")
    a, b = (holder / (f"{side}-{label}.NON_DRIVABLE") for side in ("a", "b"))
    pa = run(cmd, "build", "--inputs", left, "--store", a)
    pb = run(cmd, "build", "--inputs", right, "--store", b, seed=719)
    ra = run(cmd, "verify", "--store", a)
    rb = run(cmd, "verify", "--store", b, seed=719)
    twins = run(cmd, "compare", "--store", a, "--other", b, "--strict-twins")
    require(ra == rb and ra["generation"] == pa["generation"] == pb["generation"] and twins["identical"],
            "separate clean builds do not reopen identically")
    result = ra["result"]
    require(result["status"] == NO_GO and result["native_gates_promoted"] == []
            and result["live_oem"] is result["release"] is result["iso_created"] is False
            and result["matrix"]["criteria"] == 31 and result["matrix"]["historical_gates"] == 17
            and result["version"] == VERSION, "release/status or historical matrix changed")
    summary = {}
    for lay, profile in result["profiles"].items():
        grid = profile["switchback_grid"]
        require(profile["parcel_count"] == n and profile["exact_s8"] == 2
                and grid["selected_phase_xy"] == [0, 1] and grid["zero_phase_missing"] == ["LAB RETURN"]
                and grid["omitted_RD_labels"] == [] and profile["scene"]["titles"] == 8
                and set(profile["roles"]) == set(ROLES) | {"TYP"}
                and profile["native_map_accepted"] is profile["scene"]["live_atlas"] is False,
                "scope or exact graphic proof changed")
        camera = next(f for f in profile["scene"]["frames"] if f["scale"] == 200000 and f["turn_degrees"] == 0)
        require(len(camera["labels"]) == 8 and "LAB RETURN" in {x["text"] for x in camera["labels"]},
                "missing LAB RETURN label in the independent 1:200000 compositor")
        summary[lay] = {"grid": grid, "physical_s5": profile["physical_s5"], "exact_s8": profile["exact_s8"],
                        "roles": profile["roles"], "type195_titles": profile["scene"]["titles"],
                        "full_host_frame_200000_sha256": camera["sha256"],
                        "edition_sha256": profile["edition_sha256"]}
    root = generations(a, ra)
    members = inventory(root)
    require(all(not f.lower().endswith(".iso") for f in members), "unexpected ISO")
    routes = route_in_both_directions(root)
    if n == 3:
        require(routes["START_DOOR→END_DOOR"]["stored_metric_units"] == 2424
                and routes["END_DOOR→START_DOOR"]["stored_metric_units"] == 2044,
                "independent historical Switchback-3 route metrics changed")
    no_op = run(cmd, "build", "--inputs", left, "--store", a)
    require(no_op["generation"] == ra["generation"] and not no_op["built"]
            and no_op["transaction_changed"] is False, "warm exact input unexpectedly rebuilt")
    bad, saved = left / "graphics.json", (left / "graphics.json").read_bytes()
    policy = json.loads(saved)
    policy["label_policy"] = "reviewed-first-word"
    bad.write_text(json.dumps(policy))
    refused = run(cmd, "build", "--inputs", left, "--store", a, code=2,
                  message="ambiguous short label in this edition")
    bad.write_bytes(saved)
    require(run(cmd, "verify", "--store", a) == ra and inventory(root) == members,
            "a refused ambiguous label changed the prior active generation")
    return {"layout_proofs": summary, "clean_twins": twins, "directed_typed_routes": routes,
            "no_op_rebuilt_stages": no_op["built"], "v1_0_refusal": legacy_refusal,
            "v1_1_ambiguous_label_refusal": refused, "failed_build_preserved_active_generation": True,
            "manifest_sha256": members["MANIFEST.json"],
            "independent_byte_inventory_sha256": sha256(json.dumps(members, sort_keys=True).encode()).hexdigest(),
            "remapped_fea_rows": result["remapped_fea_rows"], "omitted_roles": ["ZONE.CFG"],
            "native": False, "physical": False}


def historical_case(cmd, old, holder, template, parcels):
    tag = template + (str(parcels) if parcels is not None else "")
    inp = seed_profile(cmd, holder, "input-" + tag, template, parcels)
    s1, s2 = (holder / f"v{v}-{tag}.NON_DRIVABLE" for v in (10, 11))
    p1 = run(old, "build", "--inputs", inp, "--store", s1)
    p2 = run(cmd, "build", "--inputs", inp, "--store", s2)
    r1 = run(old, "verify", "--store", s1)["result"]
    r2 = run(cmd, "verify", "--store", s2)["result"]
    i1, i2 = [inventory(generations(s, p) / "stages") for s, p in ((s1, p1), (s2, p2))]
    require(set(i1) == set(i2), "historical fixture product inventory changed")
    changed = sorted(k for k in i1 if i1[k] != i2[k])
    require(changed == ["factory/MAP-FACTORY-V1-LAB.json"] and r1["profiles"] == r2["profiles"]
            and r1["route_host_validated_only"] == r2["route_host_validated_only"], "historical fixture output changed")
    return {"byte_identical_stage_members": len(i1) - 1, "changed_stage_members": changed,
            "same_typed_route_and_resource_results": True}


def main():
    parser = ArgumentParser(description=__doc__)
    for n in (19, 18, 17, 16):
        parser.add_argument(f"--base{n}", type=Path, required=True)
    args = parser.parse_args()
    bases = {n: getattr(args, f"base{n}").resolve(strict=True) for n in (19, 18, 17, 16)}
    prior = [word for n in (18, 17, 16) for word in (f"--base{n}", str(bases[n]))]
    cmd = (sys.executable, "-B", str(HERE / "map_factory_020.py"), "--base19", str(bases[19]), *prior)
    old = (sys.executable, "-B", str(bases[19] / TREE / "omega_absolute_019/integration/map_factory_019.py"), *prior)
    with TemporaryDirectory(prefix="omega020-switchback-twins-") as temp:
        root = Path(temp)
        profiles = {f"switchback-{n}": switchback_case(cmd, old, root, n) for n in (2, 3, 4)}
        legacy = {t + (str(n) if n else ""): historical_case(cmd, old, root, t, n)
                  for t, n in (("classic", None), ("bridges", None), ("terrace", 2),
                               ("terrace", 3), ("terrace", 4))}
        guard = run(cmd, "release-guard", code=3)
        require(guard["status"] == NO_GO and guard["installable_media_permitted"] is False,
                "release guard changed")
    report = {"schema": "omega020-switchback-replay-v1", "version": VERSION, "base19": BASE19,
              "status": NO_GO, "scope": "authored-fictional-not-for-driving",
              "profiles": profiles, "legacy_byte_regression": legacy, "release_guard": guard,
              "release_guard_exit": 3, "gates_promoted": [], "iso_created": False}
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
