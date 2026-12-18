"""Audit PC-relative SH-4 branches to the known STT routines in a pinned stock ROM."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
from struct import unpack_from

IMAGE_SHA = "ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
DECODER_SHA = "90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b"
BASE, TOC = 0x8c1f0000, 17852192
TARGETS = {0x1057fbc: "extended_entry", 0x105805c: "extended_iterator",
           0x1058408: "extended_row", 0xfff1a4: "extended_projection"}


def branch(pc, op):
    kind = {0xa: "BRA", 0xb: "BSR"}.get(op >> 12)
    if kind is None:
        return None
    # SH instructions are two bytes; PC-relative BRA/BSR use PC+4.
    delta = (op & 0xfff)
    if delta & 0x800:
        delta -= 0x1000
    return kind, pc + 4 + 2 * delta


def scan(image, decoder):
    data = image.read_bytes()
    if sha256(data).hexdigest() != IMAGE_SHA or sha256(decoder.read_bytes()).hexdigest() != DECODER_SHA:
        raise ValueError("wrong pinned image or decoder")
    expand = runpy.run_path(str(decoder))["ce_blocks"]

    def at(addr, size):
        pos = addr - BASE
        if not 0 <= pos <= len(data) - size:
            raise ValueError("out-of-bounds ROM extent")
        return data[pos:pos+size]

    targets = {addr + 0x2000000: (addr, label) for addr, label in TARGETS.items()}
    hits, windows = [], 0
    for i in range(154):
        nameptr, eptr, optr, _ = unpack_from("<4I", data, TOC + 32*i + 16)
        name = at(nameptr, 80).split(b"\0", 1)[0].decode("ascii")
        n, = unpack_from("<H", at(eptr, 2))
        for j in range(n):
            vs, _, ps, dp, mapped, flags = unpack_from("<6I", at(optr+24*j, 24))
            if not (flags & 0x20 and vs and ps and mapped):
                continue
            # Signed displacement reaches [-4096,4094] from PC+4.
            if not any(mapped-4092 <= t < mapped+vs+4098 for t in targets):
                continue
            windows += 1
            buf = at(dp, ps if flags & 0x2000 else min(ps, vs))
            if flags & 0x2000:
                buf = expand(buf)[0][:vs]
            for off in range(0, len(buf)-1, 2):
                pc = mapped+off
                decoded = branch(pc, unpack_from("<H", buf, off)[0])
                if decoded and decoded[1] in targets:
                    addr, label = targets[decoded[1]]
                    hits.append([name,j,hex(pc),decoded[0],hex(addr),label])
    return {"rom_modules":154,"executable_windows_in_branch_range":windows,"hits":hits,
            "scope":"aligned BRA/BSR only; not a result for indirect calls or proof of execution"}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("image", type=Path)
    p.add_argument("decoder", type=Path)
    a = p.parse_args()
    print(json.dumps(scan(a.image,a.decoder),indent=2))
