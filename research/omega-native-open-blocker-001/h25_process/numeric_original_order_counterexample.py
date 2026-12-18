"""H25 held-out original BeNeLux S9→S8 competition and same-key merge controls.

One equivalent numeric payload is substituted only in a caller-owned buffer.
Original MP0 is SHA-pinned and opened read-only. No changed image is emitted.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from native_address import LEAF, LOOKUP, MP0_SHA, normalize, parcel, pin, ranges, table, vm_factory
from numeric_author import Mode, Span, encode


COLLECT = {7: (0xFFFBD8, 0xFFFC7A), 8: (0xFFFD20, 0xFFFE46), 9: (0xFFFF80, 0x10000A6)}
WIDTH = {7: 7, 8: 11, 9: 13}
GUARD = bytes.fromhex("c10fe528182970fe30ea12041ea009f2")
OFF = Span(Mode.DISABLED, 0, 0)


def run(modules, vm_file, mp0):
    factory, node, out, stack = vm_factory(modules, vm_file)
    raw = pin(mp0, MP0_SHA)
    cap = 16

    def candidates(tables, p, rd):
        prefix = b""
        stages = []
        for s, data in tables.items():
            if not data:
                continue
            count = len(data) // WIDTH[s]
            normalized, nstep = normalize(factory, node, out, s, data, count)
            v = factory()
            prior = len(prefix) // 52
            if len(prefix) != prior * 52 or not prior < cap:
                raise ValueError("unexpected candidate capacity")
            def setup(v):
                v.put(stack + 0x10, struct.pack("<III", out, prior, cap - prior))
                v.put(out, prefix)
                v.put(out + 52 * cap, GUARD)
            lo, hi = COLLECT[s]
            got, _ = v.run(normalized, entry=lo, allowed=(lo, hi), allowed_extra=(LEAF, LOOKUP),
                           setup=setup, output_size=52 * cap + 16, budget=130 * count + 500,
                           abi=dict(r4=node, r5=count, r6=p << 12, r7=rd))
            # Stock counter may include one compatible merge, so physical cardinality is derived by
            # independently expected key presence, not by reading beyond the compact records.
            current = [struct.unpack_from("<I", prefix, i)[0] for i in range(0, len(prefix), 52)]
            novel = {(p << 12) | struct.unpack_from("<H", data, i)[0]
                     for i in range(0, len(data), WIDTH[s])
                     if struct.unpack_from("<I", data, i + 3)[0] == rd} - set(current)
            if prior + len(novel) > cap or got[-16:] != GUARD or any(got[52*(prior+len(novel)):52*cap]):
                raise ValueError("collector overflow or extra record")
            prefix = got[:52*(prior+len(novel))]
            seen = {struct.unpack_from("<I", prefix, i)[0] for i in range(0, len(prefix), 52)}
            if seen != set(current) | novel:
                raise ValueError("unexpected collector physical identity set")
            stages.append({"section": s, "normalized_rows": count, "normalizer_steps": nstep,
                           "collector_steps": v.steps, "collector_return": v.regs()["r0"],
                           "physical_candidates": len(seen)})
        return prefix, stages

    def choose(candidate_buf, query):
        v = factory()
        def setup(v):
            v.put(out, struct.pack("<IIII", 0, 0x7FFFFFFF, 0, 0xFEC0FFEE))
            v.put(stack + 0x14, struct.pack("<II", node, len(candidate_buf)//52))
            v.put(stack + 0x50, struct.pack("<I", out + 12))
        got, _ = v.run(candidate_buf, entry=0x101EA56, stop_at=0x101EB94,
                       allowed=(0x101EA56, 0x101EB92), setup=setup, output_size=16, budget=7000,
                       abi=dict(r8=query, r11=out+8, r12=out+4, r13=out))
        ok, _, _, key = struct.unpack("<4I", got)
        if ok != 1:
            raise ValueError("expected exact stock match")
        return (key & 4095), v.steps

    def semantic(buf):
        ans = {}
        for i in range(0, len(buf), 52):
            key, rd = struct.unpack_from("<II", buf, i)
            if key in ans:
                raise ValueError("duplicate physical candidate")
            ans[key] = rd, ranges(buf[i+8:i+28])
        return ans

    controls = {}
    for p, rd, s5, j, a, b, expectations in (
        (1480, 417655, 92, 1, 512, 1, ((1, (92, 92)), (500, (463, 463)), (501, (86, 92)), (521, (86, 86)))),
        (7621, 514376, 149, 0, 611, 100, ((18, (149, 149)), (100, (149, 149)), (442, (149, 149)), (611, (149, 149)))),
    ):
        page = parcel(raw, p)
        t = {s: table(page, s)[0] for s in (7, 8, 9)}
        w = t[9][13*j:13*(j+1)]
        if struct.unpack_from("<HBI", w) != (s5, 0, rd):
            raise ValueError("wrong reviewed S9 witness")
        new_payload = w[:7] + encode(Span(Mode.ANY, a, b), OFF, section=8).data
        changed = {7: t[7], 8: t[8] + new_payload, 9: t[9][:13*j] + t[9][13*(j+1):]}
        stock_buf, stock_stages = candidates(t, p, rd)
        edit_buf, edit_stages = candidates(changed, p, rd)
        old, new = semantic(stock_buf), semantic(edit_buf)
        if old != new or old[(p<<12)|s5][1][1][0] != (a, b):
            raise ValueError("causal isolation failed: semantic candidate state changed")
        cases = {}
        for q, expected in expectations:
            left, right = choose(stock_buf, q), choose(edit_buf, q)
            if (left[0], right[0]) != expected:
                raise ValueError(f"unexpected winner for parcel {p} query {q}: {left[0]}, {right[0]}")
            cases[q] = {"original": left[0], "equivalent_recoding": right[0], "steps": [left[1], right[1]]}
        controls[p] = {"rd": rd, "edited_S5": s5, "original_row_sha256": sha256(w).hexdigest(),
                       "same_physical_candidates_and_numeric_state": old == new,
                       "original_order": [x & 4095 for x in old], "recoded_order": [x & 4095 for x in new],
                       "original_stages": stock_stages, "recoded_stages": edit_stages, "queries": cases}
    return {"scope": "two untouched OEM parcels with one offline, in-memory exact recoding each; no live provider",
            "mp0_sha256": MP0_SHA, "controls": controls, "release": "NO_GO"}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for v in ("modules", "vm_file", "mp0"):
        p.add_argument(v, type=Path)
    a = p.parse_args()
    print(json.dumps(run(a.modules, a.vm_file, a.mp0), sort_keys=True, indent=2))
