#!/usr/bin/env python3
"""Verify recovered SH4 instruction encodings without executing OEM code."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

BASE = 0x02FD1000
SHA = "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"

def verify(data):
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError("unrecognized recovered .text section SHA-256")
    def word(pc):
        return struct.unpack_from("<H", data, pc-BASE)[0]
    def raw(pc):
        return data[pc-BASE:pc-BASE+2].hex()
    edges = []
    for source, pc, target in [
        (0x030AB4D0,0x030AB552,0x030AC04C),
        (0x030AC04C,0x030AC18E,0x030AC72C),
        (0x030688C8,0x030688CC,0x030688E8),
        (0x030688D8,0x030688DC,0x030688E8),
        (0x030688E8,0x03068B92,0x030687A8),
        (0x0301983C,0x03019990,0x03019CE4)
    ]:
        op = word(pc)
        displacement = (op & 4095) - ((op & 2048) * 2)
        if op >> 12 != 0xB or pc + 4 + displacement * 2 != target:
            raise ValueError(f"invalid BSR at {pc:#x}")
        edges.append(dict(source=hex(source),pc=hex(pc),target=hex(target),raw=raw(pc),kind="BSR"))
    for source, load, pc, target in [
        (0x030718AC,0x03071958,0x03071960,0x03098AE8),
        (0x03098AE8,0x03099046,0x0309904A,0x030AB4D0),
        (0x030AC04C,0x030AC108,0x030AC10C,0x030688C8)
    ]:
        opcode = word(load)
        literal = ((load+4)&~3) + (opcode&255)*4
        addr = struct.unpack_from("<I",data,literal-BASE)[0]
        if opcode>>8 != 0xD0 or word(pc)!=0x400B or addr + 0x02000000 != target:
            raise ValueError(f"invalid resolved JSR at {pc:#x}")
        edges.append(dict(source=hex(source),pc=hex(pc),target=hex(target),raw=raw(pc),kind="LITERAL_JSR",literal_pc=hex(literal),literal_value=hex(addr)))
    return {"module":"NavigationRem.dll","section_base":hex(BASE),"section_sha256":SHA,"status":"STATIC_VERIFIED","edges":edges,"unknown":["OEM entry from GPS coordinates to caller 0x30718AC","live connection from 0x30688E8 map-resource resolution to Ukrainian coordinates and MP0 on disk","executed route and maneuver generation"],"standalone_e50":"Not linked to the OEM search/expand chain by this evidence"}

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("section",type=Path)
    args=p.parse_args()
    print(json.dumps(verify(args.section.read_bytes()), indent=2))
