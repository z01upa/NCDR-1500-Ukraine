"""Build two separately pinned MAP FACTORY H5 non-drivable lab packages."""

import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import zipfile

from h5_verify import decode_zip1, decode_pinned_legacy_zip1
from h5_zip1 import compile_cty_labels, wrap, wrap_cty
from poi_sections import ptp_fields_for_pdx

MIB = 1024 * 1024
REF = {
    "kharkiv": {
        "archive_sha": "b8e522daaf8ce825eef82f43a617a10a4e29569df7e55f1555215394aeef83d2",
        "receipt": "LAB/CITY-TRANSACTION.json",
        "key": "outputs",
        "prefix": "LAB/",
        "wrapped": {
            "CT": "Search.NON_DRIVABLE.ctlab", "CL": "Search.NON_DRIVABLE.cllab",
            "RT": "Search.NON_DRIVABLE.rtlab", "RL": "Search.NON_DRIVABLE.rllab",
            "CTY": "Place.NON_DRIVABLE.ctylogical",
        },
        "untouched": {
            "RD": "Search.NON_DRIVABLE.rdlogical", "PDX": "Places.NON_DRIVABLE.pdxlab",
            "MP0": "Roads.NON_DRIVABLE.mp0lab", "FEA": "Roads.NON_DRIVABLE.fealab",
        },
    },
    "greater": {
        "archive_sha": "3647b13763e9c26cdc29a78ff9bbc23353fe8ca232f4040a594cc4d2f1292750",
        "receipt": "GREATER-3OF12.json",
        "key": "resources",
        "prefix": "",
        "wrapped": {"CTY": "KHARKIV-PISOCHYN.NON_DRIVABLE.ctylogical"},
        "untouched": {
            "MP0": "KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab",
            "FEA": "KHARKIV-PISOCHYN.NON_DRIVABLE.fealab",
        },
    },
}
POSITIONS = ("ABC", "AFF", "ASC", "CL", "CNY", "CT", "CTY", "FEA", "IL",
             "IOF", "MG1", "MG2", "MG3", "MP0", "PDX", "PTI", "PTP", "RD", "RL",
             "RT", "STT", "TYP", "ZONE.CFG")
TOOLS = {
    "ABC": "charset byte fragment only",
    "ASC": "confirmed body fragment only, external groups required",
    "STT": "confirmed ordinal fragment only, external grouping required",
    "PTI": "label slot fragment only",
    "PTP": "category key and label fragments only",
    "MG1": "container fragment only, no authored level payload",
    "MG2": "container fragment only, no authored level payload",
    "MG3": "container fragment only, no authored level payload",
    "ZONE.CFG": "selector fragment only, regional metadata open",
}
ATTRIBUTION = "Contains map-derived data © OpenStreetMap contributors, ODbL 1.0 (https://www.openstreetmap.org/copyright)."


def digest(value):
    return sha256(value).hexdigest()


def build(profile, archive_bytes):
    cfg = REF[profile]
    if len(archive_bytes) > 24 * MIB or digest(archive_bytes) != cfg["archive_sha"]:
        raise ValueError("source archive digest differs from this specific reviewed profile")
    payloads = {}
    evidence = {}
    detached_fragments = {}
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as arc:
        info = arc.infolist()
        if len({i.filename for i in info}) != len(info):
            raise ValueError("source contains repeated names")
        receipt = json.loads(arc.read(cfg["receipt"]))
        if receipt["native_accepted"] is not False or receipt["release"] != "NO_GO":
            raise ValueError("source is not the intended non-drivable archive")
        selected = cfg["wrapped"] | cfg["untouched"]
        if set(receipt[cfg["key"]]) != set(selected.values()):
            raise ValueError("source inventory differs from this specific profile")
        for key, name in selected.items():
            item = arc.getinfo(cfg["prefix"] + name)
            if item.is_dir() or not 0 < item.file_size <= 4 * MIB:
                raise ValueError("out-of-profile member size")
            old = arc.read(item)
            if digest(old) != receipt[cfg["key"]][name]:
                raise ValueError("input bytes differ from the reviewed receipt")
            row = {"prior_sha256": digest(old)}
            if key in cfg["wrapped"]:
                if key == "CTY":
                    labels = (b"KHARKIV",) if profile == "kharkiv" else (b"KHARKIV", b"PISOCHYN")
                    logical = compile_cty_labels(labels)
                    if logical != old:
                        raise ValueError("recompiled CTY differs from prior author scope")
                    result = wrap_cty(logical)
                else:
                    logical = decode_pinned_legacy_zip1(old, receipt[cfg["key"]][name])
                    result = wrap(logical)
                recovered, meta = decode_zip1(result)
                if recovered != logical:
                    raise ValueError("new independent ZIP1 readback did not preserve logical bytes")
                name = key + ".NON_DRIVABLE.zip1lab"
                row.update(physical_zip1="checked", independent_read="exact logical readback",
                           logical_sha256=digest(recovered), header_12=meta["header_word_12"],
                           only_word_12_changed=(key!="CTY" and result[:12]==old[:12]
                                                 and result[16:]==old[16:]))
            else:
                result = old
                row.update(physical_zip1="not regenerated", independent_read="prior digest carried forward")
                if key == "PDX":
                    recovered, meta = decode_zip1(result)
                    logical_sha = digest(recovered)
                    row.update(physical_zip1="checked unchanged", independent_read="complete ZIP1 readback",
                               logical_sha256=logical_sha, header_12=meta["header_word_12"])
                    fields = ptp_fields_for_pdx(recovered, pinned_sha256=logical_sha)
                    detached_fragments["H5-PTP-FIELDS.json"] = {
                        "source_logical_pdx_sha256": logical_sha,
                        "scope": "PTP_NONROOT_FIELDS_ONLY_NO_GO",
                        "fields": [{"key_be_hex": f.key_be.hex(), "name_slot_hex": f.name_slot.hex()} for f in fields],
                        "native_accepted": False,
                    }
            row.update(output=name, sha256=digest(result), bytes=len(result))
            payloads[name] = result
            evidence[key] = row

    coverage = {}
    for key in POSITIONS:
        row = evidence.get(key, {})
        coverage[key] = {
            "author_writer": ("H5 shared ZIP1 wrapper over prior author bytes" if key in cfg["wrapped"]
                              else "prior artifact; no new writer" if key in evidence
                              else TOOLS.get(key, "no applicable H5 writer")),
            "physical_container": row.get("physical_zip1", "not built for this profile"),
            "logical_structure": ("prior dated lab inputs, no logical changes" if key in evidence else "not admitted"),
            "service_metadata": "stock semantics not established for this profile",
            "cross_resource": ("same archive and prior receipt; no cross-profile mixing" if key in evidence else "not admitted"),
            "independent_read": row.get("independent_read", "not built for this profile"),
            "native_accepted": False,
        }
    manifest = {
        "profile": "H5_NON_DRIVABLE_" + profile.upper(),
        "release": "NO_GO",
        "native_accepted": False,
        "drivable": False,
        "active_configuration": False,
        "source_archive_sha256": cfg["archive_sha"],
        "source_receipt": cfg["receipt"],
        "not_a_build_from_primary_geometry": True,
        "resources": evidence,
        "stock_catalog_coverage": coverage,
        "attribution": ATTRIBUTION,
        "detached_fragments": sorted(detached_fragments),
    }
    for name, fragment in detached_fragments.items():
        payloads[name] = (json.dumps(fragment, indent=2, sort_keys=True) + "\n").encode()
    payloads["H5-MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    payloads["ATTRIBUTION.txt"] = (ATTRIBUTION + "\nLaboratory artifact only. Not for media or driving.\n").encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as out:
        for name, data in sorted(payloads.items()):
            record = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            record.create_system = 3
            record.external_attr = (0o100644 << 16)
            out.writestr(record, data)
    return buf.getvalue()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("profile", choices=REF)
    p.add_argument("reviewed_source", type=Path)
    p.add_argument("new_output", type=Path)
    a = p.parse_args()
    try:
        if not a.new_output.name.endswith(".NON_DRIVABLE.zip"):
            raise ValueError("output must end with .NON_DRIVABLE.zip")
        with a.reviewed_source.open("rb") as f:
            out = build(a.profile, f.read(24 * MIB + 1))
        with a.new_output.open("xb") as f:
            f.write(out)
        print(digest(out))
    except (OSError, ValueError, zipfile.BadZipFile, KeyError) as exc:
        p.exit(2, f"H5 lab: {exc}\n")


if __name__ == "__main__":
    main()
