#!/usr/bin/env python3
"""Static registered-board RAM representation test, no OEM firmware executed."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy


PIN = {
    "nk": "d5a626f03cd1ef945d699b17332d57acf8f7c6fd7bbe765fbbcc771e14d90847",
    "decoder": "f62bfd100861623b474c6576433eecac5e3f4a283faf59c141c036c8be0570cd",
    "mame_dc_source": "1909b7ed61833cdc8f1cc1b6097c5763e3f5af3b6433b11ced435dc0b271d0fd",
}
LOW, WIDTH, SIZE = 0x0c000000, 0x01000000, 0x04000000


def pinned(path, key):
    b = path.read_bytes()
    if hashlib.sha256(b).hexdigest() != PIN[key]:
        raise ValueError("SHA-256 mismatch for " + key)
    return b


def experiment(nk, decoder, mame):
    data = pinned(nk, "nk")
    pinned(decoder, "decoder")
    dc = pinned(mame, "mame_dc_source").decode()
    assert 'SH7091(config, m_maincpu, CPU_CLOCK)' in dc and 'ATAPI_GDROM' in dc
    for block in range(4):
        address = LOW + WIDTH*block
        assert f'map(0x{address:08x}, 0x{address+WIDTH-1:08x}).ram().share("dc_ram");' in dc

    # Execute the unchanged previously published host decoder, not NK. Do not dump bytes.
    d = runpy.run_path(str(decoder), run_name="local_pinned_decode")
    pos = data.index(b"CE00FF\n") + 16
    mem, cov = bytearray(SIZE), bytearray(SIZE)
    records = n_payload = 0
    while True:
        h = d["header"](data, pos)
        assert h and h["header_checksum"] == h["header_checksum_actual"]
        address, size = h["address"], h["declared_size"]
        if address == 0:
            assert pos + 16 == len(data)
            entry_hint_not_cold = size
            break
        packet, pos, _ = d["decode_packet"](data, h["payload_offset"], size)
        assert sum(packet) & 0xffffffff == h["declared_checksum"]
        assert 0x80000000 <= address < 0xA0000000  # P1 external bus alias
        phys = address & 0x1fffffff
        i = phys - LOW
        assert 0 <= i <= i + size <= SIZE
        mem[i:i+size] = packet
        cov[i:i+size] = b"\x01"*size
        records += 1
        n_payload += size
    assert LOW <= entry_hint_not_cold & 0x1fffffff < LOW+SIZE
    first = cov.index(1)
    last = cov.rindex(1)
    # Remapping a byte to the same address as a different required byte cannot
    # preserve both. Count only positions in the OEM image with coverage on
    # both shared Dreamcast mirrors; never assume holes are OEM zeroes.
    mir = cov.find(1, WIDTH)
    assert mir >= WIDTH and last < 2*WIDTH
    occupied = conflicts = 0
    first_conflict = None
    for i in range(mir-WIDTH, last-WIDTH+1):
        if cov[i] and cov[i+WIDTH]:
            occupied += 1
            if mem[i] != mem[i+WIDTH]:
                conflicts += 1
                if first_conflict is None:
                    first_conflict = [hex(LOW+i), hex(LOW+WIDTH+i)]
    return {
        "scope": "unmodified NK transport positions mapped in situ, no OEM launch",
        "input_sha256": PIN,
        "mame_tree_commit": "ca48656c92325c821b85984952e96241d60c7aef",
        "mame_atapi_cs0_physical": "0x005f7080",
        "mame_shared_main_ram": 16 * 1024 * 1024,
        "r2d_unique_ram": SIZE,
        "mame_evidence_type": "static first-party src/mame/sega/dccons.cpp",
        "nk_addressed_bytes_total": n_payload,
        "nk_records_with_addresses": records,
        "first_offset_physical": hex(LOW+first),
        "last_offset_physical_end_exclusive": hex(LOW+last+1),
        "entry_hint_not_cold_boot": hex(entry_hint_not_cold),
        "unique_after_overlay": cov.count(1),
        "simultaneously_required_offsets_in_dreamcast_shared_16m": occupied,
        "conflicting_required_offsets_in_dreamcast_shared_16m": conflicts,
        "first_incompatible_dreamcast_physical_pair": first_conflict,
        "all_records_fit_r2d_unique_ram_not_evidence_of_boot": True,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("original_nk", type=Path)
    p.add_argument("original_decoder_source", type=Path)
    p.add_argument("mame_dccons_source", type=Path)
    a = p.parse_args()
    print(json.dumps(experiment(a.original_nk, a.original_decoder_source, a.mame_dccons_source),
                     indent=2, sort_keys=True))
