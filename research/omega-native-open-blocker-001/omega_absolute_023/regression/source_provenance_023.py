#!/usr/bin/env python3
"""Verify exact source pins and PBF headers; do not publish raw source/member bytes."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

DATE = "2026-12-19T21:20:56Z"
ROOT = "https://download.geofabrik.de/europe/"
SOURCES = {
    "H26-exact.osm": ("a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741", 91132112,
                      "xml", None, "Pinned MF002 DUAL-SOURCE.osm", "Exact historical H26 source, upstream date unverified"),
    "ukraine.osm.pbf": ("e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881", 888141800,
                       "pbf", DATE, ROOT+"ukraine/ukraine-latest.osm.pbf", "Entire publisher extract; not a guarantee of complete civil road rules"),
    "luxembourg.osm.pbf": ("449bbefdbb3bed3800a9a77f011b3b52d5365f784390bd947f7378e88bef6023", 48199145,
                          "pbf", DATE, ROOT+"luxembourg/luxembourg-latest.osm.pbf", "Entire publisher extract; streaming capacity control"),
    "kharkiv-pisochyn.osm.pbf": ("a60a488a1b9ca568bcbed72b86eb8b495fe2afbdad873db458cdb9dfdf2c7748", 15169803,
                                "pbf", DATE, ROOT+"ukraine/ukraine-latest.osm.pbf", "Osmium smart extract of Kharkiv–Pisochyn; restriction members attempted, closure audited separately")
}


def acquire_receipt(directory, osmium, manifest_dir=None):
    output = {}
    for name, (pin, count, fmt, dated, origin, coverage) in SOURCES.items():
        path = directory/name
        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        if digest != pin or path.stat().st_size != count:
            raise ValueError("Source drift: "+ name)
        manifest = dict(origin=origin, snapshot_utc=dated, license="ODbL-1.0",
                        attribution="© OpenStreetMap contributors", coverage=coverage,
                        format=fmt, sha256=pin, source_bytes=count)
        row = dict(manifest=manifest)
        if fmt == "pbf":
            header = json.loads(subprocess.check_output([str(osmium), "fileinfo", "-j", str(path)], timeout=60))["header"]
            if header["option"].get("osmosis_replication_timestamp") != dated:
                raise ValueError("PBF date drift: "+ name)
            row["observed_header_timestamp"] = dated
            row["header_generator"] = header["option"].get("generator")
        if name in ("ukraine.osm.pbf", "luxembourg.osm.pbf"):
            md5_file = directory/(name.replace(".osm.pbf", "-latest.osm.pbf.md5"))
            md5 = md5_file.read_text(encoding="ascii").split()[0]
            with path.open("rb") as f:
                actual = hashlib.file_digest(f, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
            if not re.fullmatch("[a-f0-9]{32}",md5) or md5 != actual:
                raise ValueError("Provider checksum mismatch: "+ name)
            row["publisher_md5"] = md5
        output[name] = row
        if manifest_dir:
            with (manifest_dir/(name+".json")).open("x",encoding="utf-8") as f:
                json.dump(manifest,f,indent=2,sort_keys=True,ensure_ascii=False)
                f.write("\n")
    output["kharkiv-pisochyn.osm.pbf"]["parent_sha256"] = SOURCES["ukraine.osm.pbf"][0]
    output["kharkiv-pisochyn.osm.pbf"]["clip_bounds"] = [36.03,49.88,36.47,50.12]
    return dict(schema="omega023-source-provenance", geofabrik_ukraine_index=ROOT+"ukraine.html",
                geofabrik_luxembourg_index=ROOT+"luxembourg.html",
                attribution_url="https://www.openstreetmap.org/copyright",
                country_files_received=True, ukraine_countrywide_sqlite_import_claimed=False,
                source_rows=output)


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("data",type=Path)
    p.add_argument("osmium",type=Path)
    p.add_argument("--write-manifests",type=Path)
    q=p.parse_args()
    print(json.dumps(acquire_receipt(q.data,q.osmium,q.write_manifests),indent=2,sort_keys=True,ensure_ascii=False))
