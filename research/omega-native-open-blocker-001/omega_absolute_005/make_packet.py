"""Build the OMEGA005 held evidence packet from local named receipts."""
from pathlib import Path
from readiness import BASE, sha_file
import argparse
import json

SUPPORT = {
    "regression_tree_and_prior_tests": ("offline", "FROZEN-REGRESSION.json"),
    "independent_held_readback": ("offline", "HELD-INDEPENDENT-READBACK.json"),
    "held_payload_transaction": ("offline", "HELD-TRANSACTION.json"),
    "local_full_mp0_version": ("isolated_stock", "MP0-FULL-NATIVE.json"),
    "local_ce_boot_prefix": ("isolated_stock", "CE-BOOT-THREAD-PREFIX.json"),
    "local_atlas_vector_controls": ("isolated_stock", "FEA-VECTOR-NATIVE.json"),
    "local_pdx_directory_and_rows": ("isolated_stock", "PDX-NATIVE-PRIMARY.json"),
    "local_junction_costs": ("isolated_stock", "NATIVE-JUNCTION-COSTS.json"),
    "local_destination_storage": ("isolated_stock", "NATIVE-COLOCATION-STORAGE.json"),
    "two_iso_file_readers": ("offline", "MEDIA-LIBARCHIVE-CROSSCHECK.json"),
}

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    a = p.parse_args()
    out = {"base": BASE, "witnesses": [], "supporting": [
        {"kind": k, "scope": scope, "artifact": name,
         "sha256": sha_file(a.folder / name), "session": None}
        for k, (scope, name) in sorted(SUPPORT.items())]}
    print(json.dumps(out, indent=2, sort_keys=True))
