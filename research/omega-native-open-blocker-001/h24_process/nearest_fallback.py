"""Execute the stock nearest-address choice on authentic BeNeLux range outputs.

The stock collectors and chooser operate on host-carried original parcel buffers.
The wrapper's bounded branch uses the exact miss and neighbors returned by the
chooser. This is not a live provider or destination call.
"""
import json
from pathlib import Path
import struct
import sys

from native_address import vm_factory, pin, MP0_SHA, parcel, table, normalize, collect

OWNER = 357959
PARCEL_ORDER = (343, 5527)    # independently reproduced by spatial_order.py


def run(modules, vm_file, db):
    factory, node, out, stack = vm_factory(modules, vm_file)
    mp0 = pin(db / "BNLZ.MP0", MP0_SHA)
    buffers = []
    for p in PARCEL_ORDER:
        raw = parcel(mp0, p)
        rows9, _ = table(raw, 9)
        if any(int.from_bytes(rows9[i + 3:i + 7], "little") == OWNER for i in range(0, len(rows9), 13)):
            raise ValueError("original controls unexpectedly require S9")
        prior = None
        for s in (7, 8):
            raw_rows, n = table(raw, s)
            if n:
                normalized, _ = normalize(factory, node, out, s, raw_rows, n)
                _, prior = collect(factory, node, out, stack, p, OWNER, s, normalized,
                                   raw_rows, n, initial=prior)
        if prior is None or not prior[0]:
            raise ValueError("missing authentic response")
        buffers.append(prior[0])
    candidate_bytes = b"".join(buffers)

    def chooser(query, *, miss_branch=False):
        v = factory()
        def setup(m):
            m.put(out, struct.pack("<IIII", 0, 999999, 0, 0xfec0ffee))
            m.put(stack + 0x14, struct.pack("<II", node, len(candidate_bytes) // 52))
            m.put(stack + 0x50, struct.pack("<I", out + 12))
        got, _ = v.run(candidate_bytes, entry=0x101EA56,
                       stop_at=0x101EB82 if miss_branch else 0x101EB94,
                       allowed=(0x101EA56, 0x101EB92),
                       abi={"r8": query, "r11": out + 8, "r12": out + 4, "r13": out},
                       setup=setup, budget=6000, output_size=16)
        return struct.unpack("<IIII", got), v.steps

    def branch(query, exact, lo, hi):
        v = factory()
        def setup(m):
            m.put(node, struct.pack("<II", lo, hi))
            m.put(stack + 0x20, struct.pack("<I", exact))
        got, _ = v.run(b"", entry=0xFFEA60, stop_at=0xFFEAA4,
                       allowed=(0xFFEA60, 0xFFEAA2),
                       abi={"r12": query, "r14": node, "r9": out}, setup=setup,
                       budget=64, output_size=4)
        return struct.unpack("<I", got)[0], v.steps

    controls=[]
    for query, want_lo, want_hi, want in ((187, 185, 189, 185),
                                          (213, 211, 219, 211),
                                          (217, 211, 219, 219)):
        (exact, hi, lo, _), chooser_steps = chooser(query, miss_branch=True)
        if (exact, lo, hi) != (0, want_lo, want_hi):
            raise ValueError(f"mismatch from native chooser {query}: {exact}, {lo}, {hi}")
        selected, branch_steps = branch(query, exact, lo, hi)
        (exact2, _, _, key), rerun_steps = chooser(selected)
        if selected != want or exact2 != 1:
            raise ValueError(f"native nearest result mismatch {query}: {selected}")
        controls.append(dict(query=query, lower=lo, upper=hi, chosen=selected,
                             parcel=key >> 12, s5=key & 4095,
                             chooser_steps=chooser_steps, branch_steps=branch_steps,
                             followup_chooser_steps=rerun_steps))
    return dict(scope="authentic stock collector bytes and isolated chooser/wrapper branch; no live provider",
                original_parcels=PARCEL_ORDER, owner=OWNER,
                candidates=len(candidate_bytes) // 52, cases=controls, release="NO_GO")


if __name__ == "__main__":
    print(json.dumps(run(*(Path(x) for x in sys.argv[1:])), indent=2, sort_keys=True))

