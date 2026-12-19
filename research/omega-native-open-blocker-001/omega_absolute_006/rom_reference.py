"""Make a *host-only* reference for the GENESIS 003 plain ROM file control.

Consumes local, pinned artifacts only. Does not call an emulator or copy
the result into any target. The output directory must stay private.
"""
from __future__ import annotations

from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from

BASE = "8d6a884638d8426c2827a63d80ef1a1646106bfc"
IMAGE_SHA = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
COVERAGE_SHA = "e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738"
PACKET_SHA = "4495eea7860fad9e029a87e3b94ca424d39f25bd344c0bdbc91de17a94509b86"
GENESIS_SHA = "da33f6d2b22f9ed6dd9269bcc35771b7343bec2be81d7c706c87df3f5ab2619f"
FILE_SHA = "b34d0458dcc30cc9a130520969ba66a8de5f06e3d605b61540ebf3263328c77e"
HEAD_SHA = "4218763263bba92a61700b55546c581e7e7fd1286cb89245cf75505181a49553"
TAIL_SHA = "88bd9ec36fc9614d44e4b596234fe70c50daf9f8e10faf4ea328e1afa5253477"
FILE_NAME = "LK841_17.fnt"
ROM_PATH = "\\Windows\\" + FILE_NAME
FILE_SIZE = 6663
READ_SIZE = 64
TAIL_SIZE = 11
REF_NAME = "rom-file-first64.reference"

def digest(data):
    return sha256(data).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pin(data, expected, label):
    require(digest(data) == expected, f"{label}: SHA-256 does not match")
    return data


def mapped_slice(image, coverage, address, size):
    base, end = coverage["base"], coverage["end"]
    require(end - base == len(image) and 0 <= size and base <= address <= end - size,
            "range outside addressed image")
    covers = [r for r in coverage["regions"] if
              r["present"] is True and r["start"] <= address <= r["end"] - size]
    require(len(covers) == 1, "range not contained in one covered ROM extent")
    return image[address - base:address - base + size]


def oracle(image, layout, packet, legacy_receipt):
    pin(image, IMAGE_SHA, "ROM image")
    coverage = json.loads(pin(layout, COVERAGE_SHA, "ROM coverage"))
    pin(packet, PACKET_SHA, "original transport packet 415")
    genesis = json.loads(pin(legacy_receipt, GENESIS_SHA, "GENESIS 003 reference receipt"))
    require(coverage["sha256"] == genesis["input_pin"]["image"] == IMAGE_SHA and
            coverage["base"] == 0x8C1F0000 and len(packet) == FILE_SIZE + 1,
            "input extent or lineage mismatch")

    def at(address, count):
        return mapped_slice(image, coverage, address, count)

    def word(address):
        return int.from_bytes(at(address, 4), "little")

    signature = coverage["base"] + 0x40
    require(at(signature, 4) == b"ECEC", "missing ROM header marker")
    header = word(signature + 4)
    module_count, file_count = word(header + 0x10), word(header + 0x30)
    require((header, module_count, file_count) == (0x8D2F66CC, 154, 619), "ROM header layout")
    ordinal = 4
    row = header + 84 + module_count * 32 + ordinal * 28
    attr, _, _, size, stored_size, name_addr, data_addr = unpack_from("<7I", at(row, 28))
    require((attr, size, stored_size) == (7, FILE_SIZE, FILE_SIZE) and
            data_addr == 0x8D1FBCD8, "not the pinned plain FILES entry")
    require(at(name_addr, len(FILE_NAME) + 1) == FILE_NAME.encode("ascii") + b"\0",
            "FILE name does not match the pinned path")
    full = at(data_addr, size)
    require(full == packet[:size], "mapped file disagrees with the original packet")
    pin(full, FILE_SHA, "complete file")
    head, tail = full[:READ_SIZE], full[-TAIL_SIZE:]
    pin(head, HEAD_SHA, "first 64 file bytes")
    pin(tail, TAIL_SHA, "last 11 file bytes")
    match = [r for r in genesis["reference_bytes_host_only"] if r["path"] == ROM_PATH]
    require(match == [{"path": ROM_PATH, "ordinal": ordinal, "logical_count": size,
                       "stored_count": size, "rom_row_attr": "0x00000007", "host_only": True,
                       "first64_sha256": HEAD_SHA, "last11_sha256": TAIL_SHA, "full_sha256": FILE_SHA}],
            "GENESIS 003 control disagrees")
    plan = {"base": BASE, "stage": "rom_file", "path": ROM_PATH, "offset": 0,
            "read_size": READ_SIZE, "reference_offset": 0,
            "reference": {"file": REF_NAME, "sha256": HEAD_SHA}, "decoded_reference": None}
    receipt = {"schema": "omega-006-host-rom-reference-v1", "base": BASE, "scope": "offline_only",
               "release": "NO_GO", "live_system_executed": False, "native_bytes_observed": False,
               "inputs_sha256": {"addressed_image": IMAGE_SHA, "coverage_map": COVERAGE_SHA,
                                 "transport_packet_415": PACKET_SHA, "genesis_003_reference_receipt": GENESIS_SHA},
               "path": ROM_PATH, "rom_files_ordinal": ordinal, "rom_file_attributes": attr,
               "logical_file_bytes": size, "stored_bytes": stored_size,
               "transport_packet_bytes": len(packet), "raw_packet_matches_mapped_file": True,
               "packet_padding_excluded": len(packet) - size, "full_file_sha256": FILE_SHA,
               "first_range": {"offset": 0, "size": READ_SIZE, "sha256": HEAD_SHA},
               "last_range_not_used_for_gate": {"offset": size - TAIL_SIZE, "size": TAIL_SIZE, "sha256": TAIL_SHA}}
    return head, plan, receipt


def format_json(value):
    return json.dumps(value, sort_keys=True, indent=2) + "\n"


def output_reference(output, head, plan):
    output.mkdir(exist_ok=False, mode=0o700)
    (output / REF_NAME).write_bytes(head)
    (output / "plan.json").write_text(format_json(plan), encoding="utf-8")


def main():
    p = ArgumentParser(description=__doc__)
    for key in ("image", "coverage", "packet", "genesis", "output"):
        p.add_argument("--" + key, type=Path, required=True)
    a = p.parse_args()
    try:
        head, plan, receipt = oracle(
            a.image.read_bytes(), a.coverage.read_bytes(), a.packet.read_bytes(), a.genesis.read_bytes())
        output_reference(a.output, head, plan)
    except (OSError, ValueError) as exc:
        p.exit(2, f"reference rejected: {exc}\n")
    print(format_json(receipt), end="")


if __name__ == "__main__":
    main()
