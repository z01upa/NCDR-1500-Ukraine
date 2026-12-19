"""Audit immutable MF002 bytes; intentionally incapable of granting stock acceptance."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

BASE = "b24d1acd7240f3dbebb9877ef315a343fb6bf12f"
MANIFEST = "da83ee8195e3510ac8f374c09edd9a07cd355c036c3f589c86c69cbb80afd1ad"
MP0 = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
CATALOG = frozenset("ZONE.CFG ABC AFF ASC CL CNY CT CTY FEA IL IOF MG1 MG2 MG3 MP0 PDX PTI PTP RD RL RT STT TYP".split())
DECLARED = frozenset("CL CT CTY FEA MP0 RD RL RT".split())
STAGES = (
    "live_stock_provider", "regional_config_read_and_application",
    "stock_registration", "stock_mp0_open_read", "live_stock_inflate",
    "atlas_kharkiv", "atlas_pisochyn", "city_search", "street_search",
    "house_address_search", "address_to_edge", "stock_route", "stock_manoeuvres",
)


def digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def audit(manifest: Path, mp0: Path, transaction: Path | None = None) -> dict:
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != MANIFEST:
        raise ValueError("not the pinned MF002 manifest")
    m = json.loads(raw)
    if digest(mp0) != MP0 or mp0.stat().st_size != m["resources"]["MP0"]["bytes"]:
        raise ValueError("not the pinned metric MP0")
    if set(m["resources"]) != DECLARED or any(m[k] is not False for k in
            ("native_accepted", "live_provider_claim", "installable", "drivable")):
        raise ValueError("unexpected baseline manifest")
    rows = {}
    for name in sorted(CATALOG):
        if name not in m["resources"]:
            rows[name] = {"status": "absent_from_baseline_manifest"}
            continue
        row = m["resources"][name]
        if row["bound_to_mp0_sha256"] != MP0:
            raise ValueError(f"{name}: wrong MP0 binding")
        candidate = transaction / row["file"] if transaction is not None else mp0 if name == "MP0" else None
        if candidate is not None:
            if candidate.stat().st_size != row["bytes"] or digest(candidate) != row["sha256"]:
                raise ValueError(f"{name}: length/hash mismatch")
        rows[name] = {"status": "bytes_verified" if candidate is not None else "declared_only",
                      "bytes": row["bytes"], "sha256": row["sha256"]}
    return {
        "schema": "mf003-immutable-baseline-inventory-v1", "commit": BASE,
        "manifest_sha256": MANIFEST, "graph_sha256": MP0, "release": "NO_GO",
        "comparison_catalog_is_not_minimum_native_requirements": True,
        "resources": rows, "embedded_s8": "not_evaluated_by_this_preflight",
        "native_stages": {name: "not_evaluated_by_this_preflight" for name in STAGES},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("mp0", type=Path)
    parser.add_argument("--transaction", type=Path,
                        help="Root of exact MF002 transaction, including disabled/")
    a = parser.parse_args()
    print(json.dumps(audit(a.manifest, a.mp0, a.transaction), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
