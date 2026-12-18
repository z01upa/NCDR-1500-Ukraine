"""Replay fresh detached H25 encoder outputs on unchanged Siemens numeric leaves."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from native_address import LEAF, LOOKUP, decode, normalize, pin, ranges, vm_factory
from numeric_author import Mode, Span, candidates


OFF = Span(Mode.DISABLED, 0, 0)
CASES = {
    "two_slot_disjoint_parity_up": (Span(Mode.EVEN, 120, 136), Span(Mode.ODD, 121, 137)),
    "two_slot_disjoint_parity_down": (Span(Mode.ODD, 315, 293), Span(Mode.EVEN, 314, 292)),
    "right_slot_only_positive": (OFF, Span(Mode.ANY, 34565, 34782)),
    "raw_anchor_alias": (Span(Mode.ODD, 853, 811), OFF),
    "single_even_unchanged": (Span(Mode.EVEN, 24006, 24006), OFF),
    "delta_s8_min": (Span(Mode.ANY, 33013, 32501), OFF),
    "delta_s8_max": (Span(Mode.ANY, 65432, 65943), OFF),
    "delta_needs_s9_pos": (Span(Mode.EVEN, 88240, 88752), OFF),
    "delta_needs_s9_neg": (Span(Mode.ANY, 167100, 166587), OFF),
    "delta_s9_min": (Span(Mode.EVEN, 400282, 269210), OFF),
    "delta_s9_max": (Span(Mode.ANY, 260773, 391844), OFF),
    "anchor_s8_max": (Span(Mode.ANY, 262143, 262137), OFF),
    "anchor_s8_even_nudge": (Span(Mode.EVEN, 262144, 262154), OFF),
    "anchor_needs_s9": (Span(Mode.ANY, 262144, 262134), OFF),
    "anchor_s9_even_nudge": (Span(Mode.EVEN, 67108864, 67108858), OFF),
}


def run(modules, vm_file):
    factory, node, out, stack = vm_factory(modules, vm_file)
    prototype = factory()
    coredll = pin(modules / "coredll.dll" / "section_0.bin",
                  "9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f")

    class QuantVM(type(prototype)):
        def read(self, address, size):
            off = address - 0x1FA1000
            if 0 <= off <= len(coredll) - size:
                return coredll[off:off + size]
            return super().read(address, size)

    def quantize(a, b, q):
        v = QuantVM(prototype.rom)
        v.base = prototype.base
        v.run(b"", entry=0x101EC84, stop_at=0x101ECEA, allowed=(0x101EC84, 0x101ECE8),
              allowed_extra=((0x10B3BCC, 0x10B3BD2), (0x1FBD98C, 0x1FBDCEC)),
              abi=dict(r8=b-a, r9=a, r11=q, r12=out), budget=300, output_size=4)
        return struct.unpack("<I", v.read(out, 4))[0]

    packed_key, owner = 0xA001, 2
    collector = {8: (0xFFFD20, 0xFFFE46), 9: (0xFFFF80, 0x10000A6)}

    def collect_one(section, normalized):
        guard = bytes.fromhex("c10fe528182970fe30ea12041ea009f2")
        def setup(v):
            v.put(stack + 0x10, struct.pack("<III", out, 0, 1))
            v.put(out + 52, guard)
        v = factory()
        a, b = collector[section]
        got, _ = v.run(normalized, entry=a, allowed=(a, b), allowed_extra=(LEAF, LOOKUP),
                       setup=setup, output_size=68, budget=400,
                       abi=dict(r4=node, r5=1, r6=packed_key & ~0xFFF, r7=owner))
        if v.regs()["r0"] != 1 or got[52:] != guard or struct.unpack_from("<II", got) != (packed_key, owner):
            raise ValueError("stock collector failed exact one-row association or wrote outside capacity")
        return got[:52]

    def choose_exact(candidate, q, *, expect_miss):
        def setup(v):
            v.put(out, struct.pack("<IIII", 0, 0x7FFFFFFF, 0, 0xFEC0FFEE))
            v.put(stack + 0x14, struct.pack("<II", node, 1))
            v.put(stack + 0x50, struct.pack("<I", out + 12))
        v = factory()
        outcome, _ = v.run(candidate, entry=0x101EA56, stop_at=0x101EB82 if expect_miss else 0x101EB94,
                           allowed=(0x101EA56, 0x101EB92), setup=setup,
                           output_size=16, budget=1000,
                           abi=dict(r8=q, r11=out + 8, r12=out + 4, r13=out))
        found, _, _, key = struct.unpack("<4I", outcome)
        if found not in (0, 1) or (found and key != packed_key) or (not found and key != 0xFEC0FFEE):
            raise ValueError("stock chooser result/physical key differs")
        return bool(found)

    def in_span(slot, q):
        return (slot.mode != Mode.DISABLED and min(slot.start, slot.end) <= q <= max(slot.start, slot.end)
                and (slot.mode == Mode.ANY or q % 2 == slot.mode))

    quant_tests = select_tests = select_exact = 0
    cases = {}
    # Header is only a caller-owned test carrier; it names no real association.
    carrier = struct.pack("<HBI", packed_key & 0xFFF, 0, owner)
    for name, pair in CASES.items():
        modes = tuple(s.mode for s in pair)
        ends = tuple((s.start, s.end) for s in pair)
        details = []
        queries = sorted({x + gap for s in pair if s.mode != Mode.DISABLED
                          for x in (s.start, s.end, (s.start + s.end) // 2) for gap in (-1, 0, 1)})
        candidate_bytes = None
        for p in candidates(*pair):
            wire = carrier + p.data
            norm, norm_steps = normalize(factory, node, out, p.section, wire, 1)
            native = decode(factory, node, out, p.section, norm, wire)
            if (native["selectors"], native["ranges"], native["base"], native["delta"]) != (
                    modes, ends, p.base, p.delta):
                raise ValueError(f"stock round-trip differs: {name}")
            candidate = collect_one(p.section, norm)
            if ranges(candidate[8:]) != (modes, ends):
                raise ValueError(f"stock combined record ranges differ: {name}")
            # +8..+9 and +12..+27 are semantic here; compiler's stack padding is not.
            comparable = candidate[:10] + candidate[12:28]
            if candidate_bytes is not None and candidate_bytes != comparable:
                raise ValueError(f"S8/S9 candidate-state not equivalent: {name}")
            candidate_bytes = comparable
            for q in queries:
                expected = any(in_span(s, q) for s in pair)
                found = choose_exact(candidate, q, expect_miss=not expected)
                if found != expected:
                    raise ValueError(f"exact query classification differs: {name} {q}")
                select_tests += 1
                select_exact += found
            details.append({"section": p.section, "numeric_sha256": sha256(p.data).hexdigest(),
                            "normalizer_steps": norm_steps, "decoder_steps": native["steps"]})
        for mode, (a, b) in zip(modes, ends):
            if mode == Mode.DISABLED or a == b:
                continue
            # Probe interior signed distances and parity-conforming numbers only.
            for n in range(1, 6):
                size = abs(b - a)
                distance = size * n // 6
                if mode != Mode.ANY:
                    distance -= distance % 2
                if not 0 < distance < size:
                    continue
                q = a + distance * (1 if b > a else -1)
                want = 1 + (12 * distance + size) // (2 * size)
                actual = quantize(a, b, q)
                if actual != want:
                    raise ValueError(f"quantizer differs: {name} {q} {actual} != {want}")
                quant_tests += 1
        cases[name] = details
    return {
        "native_numeric_roundtrips": sum(map(len, cases.values())),
        "native_quantizer_interior_checks": quant_tests,
        "native_chooser_checks": select_tests,
        "native_chooser_exact_hits": select_exact,
        "native_chooser_exact_misses": select_tests - select_exact,
        "fixture_count": len(cases),
        "case_receipts": cases,
        "uses_only_detached_synthetic_numeric_intents": True,
        "author_addresses_admitted": 0,
        "stock_acceptance_proven": False,
        "release": "NO_GO",
    }


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("rom_modules", type=Path)
    args.add_argument("pinned_vm_file", type=Path)
    ns = args.parse_args()
    print(json.dumps(run(ns.rom_modules, ns.pinned_vm_file), indent=2, sort_keys=True))
