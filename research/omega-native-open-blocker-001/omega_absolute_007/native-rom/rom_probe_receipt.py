"""Reproducible host-only proof for the OMEGA 007 ROM observation contract."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from

import rom_probe_observation as p
import test_rom_probe_observation as test

FIXTURE_PATHS = ("rom_probe_abi.h", "rom_probe_wince.c", "rom_probe_layout.c",
                 "rom_probe_receipt.py", "rom_probe_observation.py", "test_rom_probe_observation.py")
LAYOUT = {"bytes": 352, "sample_bytes": 92, "samples_at": 76, "sample_payload_at": 28,
          "phase_at": 20, "first_fault_at": 24}


def dig(data):
    return sha256(data).hexdigest()


def no_frozen_name_alias(image):
    """Read names only in known ROMHDR FILES/MODULES records from the pinned ROM."""
    p.require(dig(image) == p.ROM, "unmatched addressed ROM")
    base = 0x8C1F0000
    hdr, = unpack_from("<I", image, 0x44)
    h = hdr - base
    nmods = unpack_from("<I", image, h+16)[0]
    nfiles = unpack_from("<I", image, h+48)[0]
    p.require(image[0x40:0x44] == b"ECEC" and (nmods, nfiles) == (154, 619),
              "unexpected ROM table identity")
    m, f = h + 84, h + 84 + nmods * 32
    ptrs = [unpack_from("<I", image, m + 32*i + 16)[0] for i in range(nmods)]
    ptrs.extend(unpack_from("<I", image, f + 28*i + 20)[0] for i in range(nfiles))
    def name(addr):
        at = addr - base
        p.require(0 <= at < len(image), "unexpected directory name pointer")
        stop = image.find(b"\x00", at, at + 256)
        p.require(stop > at, "unexpected NUL-termination")
        return image[at:stop].decode("ascii").casefold()
    names = [name(addr) for addr in ptrs]
    absent = p.MISSING_PATH.split("\\")[-1].casefold()
    candidate = p.PATH.split("\\")[-1].casefold()
    p.require(absent not in names and names[nmods:].count(candidate) == 1
              and candidate not in names[:nmods],
              "wrong normal/negative file candidate selection")
    return nmods, nfiles


def main():
    a = ArgumentParser(description=__doc__)
    for name in ("image", "reference-receipt", "first-range", "packet", "layout-a", "layout-b"):
        a.add_argument("--" + name, type=Path, required=True)
    n = a.parse_args()
    expected = p.stock_reference(n.reference_receipt.read_bytes(), n.first_range.read_bytes(),
                                 n.packet.read_bytes())
    modules, files = no_frozen_name_alias(n.image.read_bytes())
    layout1, layout2 = n.layout_a.read_bytes(), n.layout_b.read_bytes()
    p.require(layout1 == layout2 and json.loads(layout1) == LAYOUT
              and p.FRAME_SIZE == 352 and p.HEADER.size == 76, "C/Python layout disagreement")
    synthetic = p.assess(*test.bundle(test.frame(test.structured(expected))), expected)
    p.require(synthetic["state"] == "synthetic_control_only" and not synthetic["accepted_gate_01"],
              "wrong offline fixture classification")
    root = Path(__file__).parent
    report = {
        "schema": "omega-007-rom-probe-offline-receipt-v1",
        "base": p.BASE, "scope": "offline_reference_and_synthetic_abi",
        "source_manifest_sha256": {f: dig((root/f).read_bytes()) for f in FIXTURE_PATHS},
        "stock_reference_sha256": p.PIN_006,
        "addressed_image_sha256": p.ROM,
        "rom_directory_counts": {"modules": modules, "files": files},
        "negative_path": p.MISSING_PATH,
        "negative_basename_absent_in_frozen_rom_tables_only": True,
        "layout": LAYOUT, "two_host_build_reports_equal": True,
        "synthetic_probe_receipt": synthetic,
        "guest_executable_built": False, "guest_execution_observed": False,
        "live_filesys_w32a_registration": False, "native_rom_bytes_observed": False,
        "accepted_gate_01": False, "release": "NO_GO",
    }
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
