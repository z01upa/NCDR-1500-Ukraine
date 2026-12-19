"""Read-only cross-check of the detached MF003 scale-key overlay (not a native test)."""
import argparse
import json
from pathlib import Path
import stat

from mf002_replay_audit import check, inode, sha


FEA_SHA = "941b99c321d788caa78709790bb93cd1deef668b7cf322aec6d77648d072940d"
NAV_RDATA_SHA = "87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751"


def u32(data, offset, byteorder):
    check(len(data) >= offset + 4 and offset >= 0, "incomplete 32-bit field")
    return int.from_bytes(data[offset:offset + 4], byteorder)


def run(baseline, a, b, rdata):
    check(sha(baseline) == FEA_SHA and sha(rdata) == NAV_RDATA_SHA, "wrong pinned input")
    check(len(a) == len(b) == len(baseline) and a == b, "two overlay files are not byte identical")
    # Use independently extracted stock NavigationRem data section, not the
    # atlas writer or its whole-ROM address calculation.
    tables = [[u32(rdata, start + 28*i, "little") for i in range(13)]
              for start in (0xBEA0, 0xC00C, 0xC178)]
    check(tables[0] == tables[1] == tables[2], "stock scale table profiles differ")
    check(len(set(tables[0])) == 13 and all(x % 100 == 0 for x in tables[0]),
          "scale profile representation changed")
    expected = [x // 100 for x in tables[0]]
    check(u32(baseline, 88, "big") == 4, "unexpected descriptor count")
    starts = [100 + 76*i for i in range(4)]
    slots = [(p + 40 + 4*j) for p in starts for j in range(u32(baseline, p + 36, "big"))]
    check([u32(baseline, off, "big") for off in slots] == list(range(1, 14)),
          "wrong baseline ordinal-only key table")
    check([u32(a, off, "big") for off in slots] == expected, "overlay does not match stock scale keys")
    changed = [i for i, (old, new) in enumerate(zip(baseline, a, strict=True)) if old != new]
    active_words = {offset + delta: offset for offset in slots for delta in range(4)}
    check(set(changed) <= set(active_words) and {active_words[k] for k in changed} == set(slots),
          "overlay does not change exactly the 13 designated key words")
    check(baseline[:100] == a[:100] and a[:88] == bytes(88) and baseline[404:] == a[404:],
          "header or cell store modified outside claimed scope")
    return {
        "schema": "map-factory-003-detached-fea-independent-overlay-check-v1",
        "scope": "offline byte comparison; no native reads, selection, geometry or display executed",
        "input_fea_sha256": FEA_SHA, "stock_navigationrem_data_sha256": NAV_RDATA_SHA,
        "candidate_a_sha256": sha(a), "candidate_b_sha256": sha(b), "candidate_bytes": len(a),
        "candidate_bytes_equal": a == b, "header_and_all_cell_bytes_unchanged": True,
        "stock_scale_key_projection": expected, "scale_key_word_offsets": slots,
        "modified_byte_offsets": changed, "modified_bytes": len(changed),
        "installable": False, "native_accepted": False, "release": "NO_GO",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("baseline", "replay_a", "replay_b", "stock_navigationrem_data_section"):
        p.add_argument(key, type=Path)
    args = p.parse_args()
    try:
        paths = (args.baseline, args.replay_a, args.replay_b, args.stock_navigationrem_data_section)
        check(len({inode(x, stat.S_ISREG) for x in paths}) == 4, "inputs alias the same inode")
        receipt = run(*(x.read_bytes() for x in paths))
        print(json.dumps(receipt, sort_keys=True, indent=2))
    except (ValueError, OSError) as exc:
        p.exit(2, f"cross-check blocked: {exc}\n")


if __name__ == "__main__":
    main()
