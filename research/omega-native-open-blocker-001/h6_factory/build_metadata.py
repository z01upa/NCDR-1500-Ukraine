"""Replay reviewed H5 profiles with H6 metadata derivation; laboratory ZIP only."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
from struct import unpack_from
import zipfile

from h5_verify import decode_zip1
from h5_zip1 import wrap
from regional_metadata import FIXED, MARKERS, logical_fields

MAX = 8 * 1024 * 1024
PINS = {
    "kharkiv": "2b1d8a5eba9c34059acab95d6833b92edd590da62913ed524835e029d3e89460",
    "greater": "5d57623e1def6cf90588928519c853d4dc4f36d24e49a00c8f263a29f1e63ca7",
}
PENDING = {
    "ABC": "author provenance for ordered selectable bytes, tail role and prefix",
    "ZONE.CFG": "author region ID and unresolved initialization descriptors",
    "CTY": "CNY cross-reference, geographical fields and regional prefix",
    "PDX": "regional prefix and complete city/category semantics",
    "RD": "regional prefix",
    "CT": "regional prefix", "CL": "regional prefix", "RT": "regional prefix", "RL": "regional prefix",
}
FIELDS = FIXED | MARKERS


def digest(b):
    return sha256(b).hexdigest()


def build(profile, archive):
    if profile not in PINS or type(archive) is not bytes or len(archive) > MAX or digest(archive) != PINS[profile]:
        raise ValueError("archive must match the reviewed H5 profile exactly")
    with zipfile.ZipFile(io.BytesIO(archive)) as f:
        payloads = {n: f.read(n) for n in f.namelist()}
    h5 = json.loads(payloads.pop("H5-MANIFEST.json"))
    if h5["release"] != "NO_GO" or h5["native_accepted"] or h5["drivable"]:
        raise ValueError("H5 input is not non-drivable")
    out_rows = {}
    for key, src in h5["resources"].items():
        name = src["output"]
        prev = payloads[name]
        if digest(prev) != src["sha256"]:
            raise ValueError(f"{key}: resource digest mismatch")
        r = {"path": name, "input_sha256": digest(prev), "output_sha256": digest(prev),
             "stock_complete": False, "native_accepted": False}
        if key in FIELDS:
            wrapped = prev.startswith(b"zip\x01")
            raw = decode_zip1(prev)[0] if wrapped else prev
            updated, span_evidence = logical_fields(key, raw)
            if updated != raw:
                payloads[name] = wrap(updated) if wrapped else updated
            recovered = decode_zip1(payloads[name])[0] if wrapped else payloads[name]
            if recovered != updated:
                raise ValueError(f"{key}: independent physical readback mismatch")
            for v in span_evidence:
                layout = {2: "<H", 4: "<I"}[v["width"]]
                if unpack_from(layout, recovered, v["offset"])[0] != v["value"]:
                    raise ValueError(f"{key}: field readback mismatch")
            r.update(input_logical_sha256=digest(raw), output_logical_sha256=digest(recovered),
                     output_sha256=digest(payloads[name]), fields=span_evidence,
                     logical_changed=recovered != raw, unresolved=PENDING[key])
        out_rows[key] = r
    positions = {key: {"lab_member": key in out_rows, "stock_complete": False,
                       "native_accepted": False, "unresolved": PENDING.get(key, "not promoted in H6")}
                 for key in h5["stock_catalog_coverage"]}
    result = {"profile": profile, "input_h5_archive_sha256": digest(archive), "release": "NO_GO",
              "drivable": False, "native_accepted": False, "active_configuration": False,
              "not_a_build_from_primary_geometry": True, "resources": out_rows,
              "stock_catalog_coverage": positions, "attribution": h5["attribution"]}
    payloads["H6-MANIFEST.json"] = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as out:
        for name, data in sorted(payloads.items()):
            record = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            record.create_system = 3
            record.external_attr = 0o100644 << 16
            out.writestr(record, data)
    return buf.getvalue()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("profile", choices=PINS)
    p.add_argument("reviewed_h5", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    try:
        if not a.output.name.endswith(".NON_DRIVABLE.zip"):
            raise ValueError("output must end with .NON_DRIVABLE.zip")
        with a.reviewed_h5.open("rb") as src:
            result = build(a.profile, src.read(MAX + 1))
        with a.output.open("xb") as out:
            out.write(result)
        print(digest(result))
    except (ValueError, OSError, zipfile.BadZipFile, KeyError) as exc:
        p.exit(2, f"H6 lab: {exc}\n")


if __name__ == "__main__":
    main()
