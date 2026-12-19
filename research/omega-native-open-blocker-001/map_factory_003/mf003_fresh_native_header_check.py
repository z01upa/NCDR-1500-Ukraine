"""Cross-replay native ABI cases on the actual two freshly compiled MF002 files.

Read the original header directly at the pinned physical BeNeLux MP0 extent.
Uses the primary bounded Siemens ABI harness, not a second emulator. No live
file open, replacement service response, or modified author header.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import stat

from mf002_replay_audit import MP0, OLD_MP0, check, digest, inode, json_data
from native_map_header_branch import BNL_HEADER, known_prefix, native_cases, pin_api_sources


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("checkout", "restored_stock_modules", "benelux_iso", "old_h26_mp0",
                "replay_a_mp0", "replay_b_mp0", "primary_native_receipt"):
        p.add_argument(key, type=Path)
    a = p.parse_args()
    try:
        check(inode(a.replay_a_mp0, stat.S_ISREG) != inode(a.replay_b_mp0, stat.S_ISREG),
              "replays share one inode")
        stages, _ = pin_api_sources(a.checkout)
        from regional_metadata import ISOS
        check(digest(a.benelux_iso) == ISOS["7184"], "wrong canonical BeNeLux ISO")
        with a.benelux_iso.open("rb") as f:
            f.seek(68685 * 2048)
            original = f.read(114)
        check(sha256(original).hexdigest() == BNL_HEADER, "wrong physical MP0 header at known extent")
        old = known_prefix(a.old_h26_mp0, OLD_MP0, 94)
        h_a, h_b = (known_prefix(f, MP0, 94) for f in (a.replay_a_mp0, a.replay_b_mp0))
        obs = native_cases(a.restored_stock_modules, stages, {
            "BeNeLux_CD_7184": original[:94], "exact_H26_control": old,
            "exact_MF002_author": h_a, "fresh_B": h_b})
        payload = a.primary_native_receipt.read_bytes()
        prior = json_data(payload)
        for label, actual in obs.items():
            key = "exact_MF002_author" if label == "fresh_B" else label
            check(actual == prior["cases"][key], "native slice witness does not reproduce")
        subset = {key: {"prefix_sha256": result["prefix_sha256"],
                        "r0": result["native_branch"]["r0"],
                        "observed_cut": result["native_branch"]["observed_cut"]}
                  for key, result in obs.items()}
        print(json.dumps({
            "schema": "map-factory-003-fresh-replay-stock-header-branch-v1",
            "replay_method": "same pinned native ABI harness; physically independent author build files",
            "bounded_stock_abi_only": True, "original_range": "BeNeLux LSN 68685 prefix114",
            "exact_primary_cases_reproduced": True, "fresh_A_equals_fresh_B": h_a == h_b,
            "primary_native_receipt_sha256": sha256(payload).hexdigest(),
            "cases": subset, "live_file_open": False, "native_accepted": False, "release": "NO_GO",
        }, indent=2, sort_keys=True))
    except (ValueError, KeyError, TypeError, IndexError, OSError) as exc:
        p.exit(2, f"cross-check blocked: {exc}\n")


if __name__ == "__main__":
    main()
