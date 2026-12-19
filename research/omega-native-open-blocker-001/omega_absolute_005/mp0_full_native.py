"""Native post-read metadata test of the actual complete detached MF005 MP0."""
from argparse import ArgumentParser
import json
from pathlib import Path
import sys

from mp0_full_readback import BASE, CANDIDATE, SIZE, SOURCE, digest, exact_delta, regular

PINS = {
    "map_factory_003/native_map_header_branch.py":
        "6eb4ff00958757c8741883e70dc6b70ca6b4ad368c2bbdee04f26c2593ed2311",
    "map_factory_004/mp0_native_version_controls.py":
        "b7a602e140f4db3efb5554fe2fb4294019d64a3e19df1b2c9d5e9d6d93cc5689",
    "map_factory_004/mp0_version_probe.py":
        "e02ed8d8cc800c60923177fe08cff6227f1f160e966a63dbed86d54a873e37d8",
}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def run(repo, modules, complete, bnl):
    stages = repo/"research/omega-native-open-blocker-001"
    before, _ = regular(stages/"map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab", SIZE)
    actual, _ = regular(complete, SIZE)
    edits = exact_delta(before, actual)
    loaded = {}
    for rel, pin in PINS.items():
        raw = (stages/rel).read_bytes()
        need(digest(raw) == pin, "unrecognized native replay helper")
        loaded[rel] = pin
    sys.path[:0] = [str(stages/a) for a in ("map_factory_004","map_factory_003")]
    import native_map_header_branch as previous
    from mp0_native_version_controls import next_edition_copies
    p = previous.pin_api_sources(repo)
    import regional_metadata as stock
    orig = stock.load(bnl, "7184")[2]["MP0"][1]
    need(len(orig) == 114, "wrong stock MP0")
    inputs = {"read_from_complete_mf005":actual[:94], "read_from_complete_mf002":before[:94],
              "read_from_pinned_original_bnl":orig[:94]}
    versions = previous.native_cases(modules,p,inputs)
    editions = next_edition_copies(modules,inputs)
    out = {}
    for label, expect in (("read_from_complete_mf005",(0,1,"0xffb6cc")),
                          ("read_from_complete_mf002",(-1,0,"0xffb6fa")),
                          ("read_from_pinned_original_bnl",(0,1,"0xffb6cc"))):
        case = versions[label]
        cut = case["native_branch"]
        need((cut["r0"],cut["comparison_output_on_exit"],cut["observed_cut"]) == expect
             and not case["file_open_executed"] and not case["native_map_acceptance"],
             "local code did not reach expected version boundary")
        edition = editions[label]
        need((edition["visible_len"] > 0) is (label == "read_from_pinned_original_bnl"),
             "separate edition projection criterion changed")
        out[label] = {"version_branch":cut,"header94_sha256":case["prefix_sha256"],
                      "edition_plus48_is_empty":edition["visible_len"] == 0,
                      "edition_copy":edition,"native_file_open":False}
    return {"schema":"mf005-complete-mp0-bounded-stock-header-replay-v1","base_commit":BASE,
            "complete_bytes_verified":len(actual),"full_mf005_input_sha256":CANDIDATE,
            "full_mf002_input_sha256":SOURCE,"exact_edits":edits,
            "original_benelux_iso_sha256":stock.ISOS["7184"], "helpers":loaded,"cases":out,
            "scope":"host input reads, exact native post-read projection/getter/version and separate edition copy",
            "actual_native_file_open":False,"native_volume_or_provider":False,"native_registration":False,
            "release":"NO_GO","installable":False}


if __name__ == "__main__":
    p=ArgumentParser(description=__doc__)
    for k in ("repo","modules","complete","bnl"):
        p.add_argument(k,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True,allow_nan=False))
