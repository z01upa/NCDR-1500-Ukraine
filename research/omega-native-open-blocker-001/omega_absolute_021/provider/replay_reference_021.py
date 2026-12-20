"""Replay the O21 consumer's private offline reference inputs; print only hashes."""
from __future__ import annotations

from argparse import ArgumentParser
import json
from pathlib import Path
import subprocess

import provider_rom_receipt_021 as evidence


def replay(base, paths):
    evidence.fixed_base(base)
    source = evidence.pinned(base, "source")
    old = evidence.pinned(base, "transport")
    plan, transport = json.loads(source), json.loads(old)
    first, second = paths
    evidence.need(not first.samefile(second), "need two distinct private offline replays")
    originals = [evidence.bounded(f, evidence.BYTES_ROM + 1) for f in paths]
    rom = [evidence.reference_from_packet(b, transport, plan) for b in originals]
    evidence.need(rom[0] == rom[1], "offline generations differ")
    unpinned_pad = originals[0][:-1] + bytes([originals[0][-1] ^ 1])
    rejected = False
    try:
        evidence.reference_from_packet(unpinned_pad, transport, plan)
    except ValueError as ex:
        rejected = "frozen packet oracle" in str(ex)
    evidence.need(rejected, "wrong offline packet was not refused")
    return {
        "schema": "omega021.integration.offline-rom-reference.v1",
        "exact_base": evidence.BASE,
        "scope": "offline content integration only",
        "observations": len(rom),
        "transport_bytes": [len(raw) for raw in originals],
        "transport_sha256": [evidence.sha(raw) for raw in originals],
        "logical_bytes": [len(raw) for raw in rom],
        "logical_sha256": [evidence.sha(raw) for raw in rom],
        "exact_full_content_equal": True,
        "modified_transport_pad_rejected": rejected,
        "frozen_006_sha256": evidence.sha(old),
        "frozen_017_sha256": evidence.sha(source),
        "sdk_built": False,
        "oem_executed": False,
        "w32a": False,
        "cdfs": False,
        "data_manager": False,
        "new_gates_promoted": [],
        "release": "BLOCKER 001 / NO_GO",
    }


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("--base", type=Path, required=True)
    p.add_argument("--packets", type=Path, nargs=2, required=True)
    a = p.parse_args()
    try:
        print(json.dumps(replay(a.base, a.packets), sort_keys=True, indent=2))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as ex:
        p.exit(2, "Offline integration replay held: " + str(ex) + "\n")


if __name__ == "__main__":
    main()
