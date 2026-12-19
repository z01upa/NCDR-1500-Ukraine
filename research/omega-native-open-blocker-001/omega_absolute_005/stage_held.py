"""Stage a pinned, explicitly non-installable laboratory resource set.

No ISO, OEM edition token, root disc listing or native acceptance is generated.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import zipfile

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
ARCHIVE = "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"
MANIFEST = "da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad"
NEW_MP0 = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
NEW_FEA = "eecf41157a40f9e2d410ba57b5536fbf913c31feaa1f75dd2234fd52db9710f8"
ROOT = "H26-METRIC.NON_DRIVABLE/"
DECLARED = {"CL", "CT", "CTY", "FEA", "MP0", "RD", "RL", "RT"}
MISSING = ("ABC", "AFF", "ASC", "CNY", "IL", "IOF", "MG1", "MG2", "MG3",
           "PDX", "PTI", "PTP", "STT", "TYP", "ZONE.CFG")


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(blob, digest, size):
    check(len(blob) == size and sha(blob) == digest, "size or SHA mismatch")
    return blob


def exact_delta(a, b, expected):
    check(len(a) == len(b), "length changed")
    offsets = tuple(i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y)
    check(offsets == tuple(expected), "unexpected byte delta")
    return offsets


def gather(zpath, mp0_path, fea_path):
    with zpath.open("rb") as f:
        check(hashlib.file_digest(f, "sha256").hexdigest() == ARCHIVE, "wrong MF002 archive")
    with zipfile.ZipFile(zpath) as z:
        check(len(z.namelist()) == len(set(z.namelist())), "duplicate archive members")
        man = z.read(ROOT + "H26-MAP-FACTORY-002-MANIFEST.json")
        check(sha(man) == MANIFEST, "wrong MF002 manifest")
        m = json.loads(man)
        check(set(m["resources"]) == DECLARED and m["release"] == "NO_GO"
              and m["installable"] is False, "not the held baseline")
        old = {name: pin(z.read(ROOT + row["file"]), row["sha256"], row["bytes"])
               for name, row in m["resources"].items()}
    a = pin(mp0_path.read_bytes(), NEW_MP0, len(old["MP0"]))
    b = pin(fea_path.read_bytes(), NEW_FEA, len(old["FEA"]))
    offsets = exact_delta(old["MP0"], a, range(64, 69))
    check(a[94:] == old["MP0"][94:] and a[48:64] == bytes(16), "graph body or edition changed")

    # The exact FEA pin is the MF004 output, whose separately verified
    # delta is header magic/major and MF003's 13 scale keys, no payload edits.
    check(b[404:] == old["FEA"][404:], "FEA geometry/catalogue changed")
    resources = dict(old, MP0=a, FEA=b)
    manifest = {
        "schema": "omega005-held-offline-transaction-v1", "base": BASE,
        "source_archive_sha256": ARCHIVE, "source_manifest_sha256": MANIFEST,
        "release": "NO_GO", "installable": False, "drivable": False,
        "native_registration_observed": False, "iso_created": False,
        "mp0_changed_offsets": offsets, "mp0_unchanged_body_sha256": sha(a[94:]),
        "contents_missing_vs_original_comparison_catalog_not_a_boot_requirement_list": MISSING,
        "resources": {name: {"bytes": len(data), "file": f"held/{name}.NON_DRIVABLE.lab",
                             "sha256": sha(data), "previous_sha256": sha(old[name]),
                             "bound_to_experimental_mp0_sha256": NEW_MP0}
                      for name, data in sorted(resources.items())},
    }
    return resources, manifest


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for n in ("mf002_zip", "experimental_mp0", "held_fea"):
        p.add_argument(n, type=Path)
    p.add_argument("--output-directory", type=Path)
    a = p.parse_args()
    resources, manifest = gather(a.mf002_zip, a.experimental_mp0, a.held_fea)
    result = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    if a.output_directory is not None:
        a.output_directory.mkdir(mode=0o700)
        (a.output_directory / "held").mkdir(mode=0o700)
        for n, data in resources.items():
            (a.output_directory / manifest["resources"][n]["file"]).write_bytes(data)
        (a.output_directory / "NON_DRIVABLE-MANIFEST.json").write_text(result)
    print(result, end="")


if __name__ == "__main__":
    main()
