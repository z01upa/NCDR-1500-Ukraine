"""Independently extract the pinned BeNeLux p80 reference. Offline only."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import zlib

from capture_check import (BASE, BNL_PATH, BNL_OFFSET, BNL_SIZE, BNL_LOGICAL_SIZE,
                           BNL_DECODED, BNL_PACKED, BNL_ISO, require)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def oracle(repo, iso):
    root = repo / "research/omega-native-open-blocker-001"
    sys.path[:0] = [str(root / "genesis_001"), str(root / "genesis_002")]
    from physical_witness import StockISO
    from cdfs_host_oracle import libarchive_member
    with iso.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == BNL_ISO,
                "not the pinned BeNeLux ISO")
        stream.seek(0)
        disc = StockISO(stream)
        item = disc.entries(disc.entries(disc.root)["DB"])["BNLZ.MP0"]
        packed = disc.file(item, BNL_OFFSET, BNL_SIZE)
        negative = disc.file(item, BNL_OFFSET - 1, BNL_SIZE)
    independent, version = libarchive_member(iso, "DB/BNLZ.MP0", BNL_OFFSET, BNL_SIZE)
    require(packed == independent and len(packed) == BNL_SIZE and digest(packed) == BNL_PACKED,
            "offline readers disagree")
    require(len(negative) == BNL_SIZE and negative != independent, "shifted control did not differ")
    d = zlib.decompressobj()
    raw = d.decompress(packed, BNL_LOGICAL_SIZE + 1)
    require(d.eof and not d.unused_data and not d.unconsumed_tail and len(raw) == BNL_LOGICAL_SIZE
            and digest(raw) == BNL_DECODED, "incorrect decoded reference")
    return packed, raw, {"base": BASE, "iso_sha256": BNL_ISO, "member": "DB/BNLZ.MP0",
                         "logical_offset": BNL_OFFSET, "packed_sha256": digest(packed),
                         "decoded_sha256": digest(raw), "packed_bytes": len(packed),
                         "decoded_bytes": len(raw), "shifted_sha256": digest(negative),
                         "oracle": ["PVD extent read", version, "host zlib"],
                         "scope": "offline_only", "release": "NO_GO"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--iso", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True, help="fresh private folder")
    a = p.parse_args()
    packed, raw, receipt = oracle(a.repo, a.iso)
    a.output.mkdir(exist_ok=False, mode=0o700)
    (a.output / "p80.packed.reference").write_bytes(packed)
    (a.output / "p80.decoded.reference").write_bytes(raw)
    plan = {"base": BASE, "stage": "benelux_mp0", "path": BNL_PATH, "offset": BNL_OFFSET,
            "read_size": BNL_SIZE, "reference_offset": 0,
            "reference": {"file": "p80.packed.reference", "sha256": BNL_PACKED},
            "decoded_reference": {"file": "p80.decoded.reference", "sha256": BNL_DECODED}}
    (a.output / "plan.json").write_text(json.dumps(plan, sort_keys=True, indent=2) + "\n")
    print(json.dumps(receipt, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
