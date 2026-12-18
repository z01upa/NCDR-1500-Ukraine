"""H25 causal negative: exact numeric recoding alone need not preserve winner order.

Two synthetic, distinct physical keys with overlapping numeric ranges. NavigationRem
collectors S8/S9 run in H24 caller order using genuine carried output. This proves
a local order effect, not acceptance by a live provider.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from native_address import LEAF, LOOKUP, normalize, ranges, vm_factory
from numeric_author import Mode, Span, encode


OFF = Span(Mode.DISABLED, 0, 0)
A = Span(Mode.ANY, 1008, 1048)
B = Span(Mode.ANY, 1026, 1062)
P = 10
KEY_A, KEY_B = (P << 12) + 1, (P << 12) + 2
RD = 2
COLLECT = {8: (0xFFFD20, 0xFFFE46), 9: (0xFFFF80, 0x10000A6)}
GUARD = bytes.fromhex("c10fe528182970fe30ea12041ea009f2")


def run(modules, pinned_vm):
    factory, node, out, stack = vm_factory(modules, pinned_vm)

    def stage(section, sources, prefix=b""):
        wire = b"".join(struct.pack("<HBI", key & 4095, 0, RD)
                        + encode(span, OFF, section=section).data for key, span in sources)
        normalized, norm_steps = normalize(factory, node, out, section, wire, len(sources))
        n_initial = len(prefix) // 52
        def setup(v):
            v.put(stack + 0x10, struct.pack("<III", out, n_initial, 2 - n_initial))
            v.put(out, prefix)
            v.put(out + 104, GUARD)
        v = factory()
        lo, hi = COLLECT[section]
        buf, _ = v.run(normalized, entry=lo, allowed=(lo, hi), allowed_extra=(LEAF, LOOKUP),
                       setup=setup, output_size=120, budget=600,
                       abi=dict(r4=node, r5=len(sources), r6=P << 12, r7=RD))
        limit = len(prefix) + len(sources) * 52
        if (v.regs()["r0"] != len(sources) or buf[:len(prefix)] != prefix or buf[limit:104] != bytes(104-limit)
                or buf[104:] != GUARD):
            raise ValueError("unexpected collector count, carry mutation, or output overflow")
        return buf[:limit], {"section": section, "collector_steps": v.steps, "normalizer_steps": norm_steps,
                             "returned": len(sources)}

    def choose(candidate, q):
        def setup(v):
            v.put(out, struct.pack("<IIII", 0, 0x7FFFFFFF, 0, 0xFEC0FFEE))
            v.put(stack + 0x14, struct.pack("<II", node, 2))
            v.put(stack + 0x50, struct.pack("<I", out + 12))
        v = factory()
        outcome, _ = v.run(candidate, entry=0x101EA56, stop_at=0x101EB94,
                           allowed=(0x101EA56, 0x101EB92), setup=setup,
                           output_size=16, budget=1000,
                           abi=dict(r8=q, r11=out + 8, r12=out + 4, r13=out))
        found, _, _, key = struct.unpack("<4I", outcome)
        if found != 1 or key not in (KEY_A, KEY_B):
            raise ValueError("expected exact candidate")
        return key, v.steps

    original, s0 = stage(8, ((KEY_A, A), (KEY_B, B)))
    one, s1 = stage(8, ((KEY_B, B),))
    recoded, s2 = stage(9, ((KEY_A, A),), prefix=one)
    verified = []
    bykey = []
    for data, order in ((original, (KEY_A, KEY_B)), (recoded, (KEY_B, KEY_A))):
        m = {}
        for i, expected in enumerate(order):
            raw = data[52*i:52*(i+1)]
            key, rd = struct.unpack_from("<II", raw)
            if (key, rd) != (expected, RD):
                raise ValueError("unexpected candidate order or owner")
            m[key] = ranges(raw[8:])
        bykey.append(m)
        verified.append({"candidate_order": order, "candidate_sha256": hashlib.sha256(data).hexdigest()})
    if bykey[0] != bykey[1] or bykey[0] != {KEY_A: ((2, 3), ((A.start, A.end), (0, 0))),
                                             KEY_B: ((2, 3), ((B.start, B.end), (0, 0)))}:
        raise ValueError("numeric states changed across formats")
    controls = {}
    for q, key in ((1012, (KEY_A, KEY_A)), (1040, (KEY_A, KEY_B)), (1056, (KEY_B, KEY_B))):
        l, r = choose(original, q), choose(recoded, q)
        if (l[0], r[0]) != key:
            raise ValueError(f"unexpected winner order for {q}")
        controls[q] = {"S8_then_S8": l[0], "S8_then_S9": r[0], "chooser_steps": [l[1], r[1]]}
    return {"scope": "synthetic associations; native collectors carried actual buffer; caller orders S8 before S9",
            "associated_keys_and_numeric_states_unchanged": True, "cases": controls,
            "candidate_orders": verified, "stock_stages": [s0, s1, s2], "release": "NO_GO"}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("rom_modules", type=Path)
    p.add_argument("pinned_vm", type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.rom_modules, a.pinned_vm), sort_keys=True, indent=2))
