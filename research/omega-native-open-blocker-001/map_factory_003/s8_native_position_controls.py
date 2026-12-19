"""Isolated stock S7/S8 candidate-order and position controls, not a CE session.

New exact MF002 carrier controls use only caller-owned RAM. They do not authorize
any house number on any road. The independent OEM witness uses the pinned EUZ MP0
from the legacy repository archive, unmodified. Do not publish its raw bytes.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

WORK = Path(__file__).resolve().parents[1]
for part in ("h23_process", "h25_process", "map_factory_002", "one_road"):
    sys.path.insert(0, str(WORK / part))

from native_address import FORMATS, LEAF, LOOKUP, expected_range, normalize, parcel, pin, ranges, table
from numeric_author import Mode, Span, encode
from s4_field_291 import VM, NODE, OUT, STACK

GRAPH = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
EUZ = "73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e"
VM_HASH = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
NAV_HASH = (
    (0xFD1000, 929724, "91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9"),
    (0x10B4000, 140842, "87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751"),
    (0x10D7000, 497977, "f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3"),
)
CE_HASH = "9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f"
COLLECT = {7: (0xFFFBD8, 0xFFFC7A), 8: (0xFFFD20, 0xFFFE46), 9: (0xFFFF80, 0x10000A6)}
CALLS = ((0x10B3BCC, 0x10B3BD2), (0x1FBD98C, 0x1FBDCEC))
GUARD = bytes.fromhex("97496e0ee04332069de913d4287a913b")
MISSING = 0xFEC0FFEE
OFF = Span(Mode.DISABLED, 0, 0)


def hash_bytes(b):
    return sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def factory(module_root):
    pin(Path(sys.modules[VM.__module__].__file__), VM_HASH)
    nav = Path(module_root) / "NavigationRem.dll"
    ce = pin(Path(module_root) / "coredll.dll" / "section_0.bin", CE_HASH)
    sections = {addr: pin(nav / f"section_{i}.bin", digest).ljust(ext, b"\0")
                for i, (addr, ext, digest) in enumerate(NAV_HASH)}
    sections[0x1FA1000] = ce

    class Stock(VM):
        def read(self, a, n):
            for base, raw in sections.items():
                if base <= a <= base + len(raw) - n:
                    return raw[a-base:a-base+n]
            return super().read(a, n)

    def new():
        v = Stock(sections[0xFD1000])
        v.base = 0xFD1000
        return v

    return new


def concrete_table(page, section):
    raw, n = table(page, section)
    w = FORMATS[section][0]
    return tuple(raw[i*w:(i+1)*w] for i in range(n))


def rd_tables(page, owner):
    return {s: tuple(r for r in concrete_table(page, s)
                     if struct.unpack_from("<I", r, 3)[0] == owner) for s in (7, 8, 9)}


def collect(new, p, owner, tables):
    """Keep authentic stock outputs, including legal duplicate physical candidate keys."""
    cap = 48
    buf = b""
    stages = []
    for section in (7, 8, 9):
        records = tables.get(section, ())
        if not records:
            continue
        w = FORMATS[section][0]
        need(all(len(r) == w for r in records), "invalid caller-provided row")
        count = len(records)
        prior = len(buf)//52
        need(prior + count < cap, "control exceeds isolated candidate capacity")
        raw = b"".join(records)
        normalized, nstep = normalize(new, NODE, OUT, section, raw, count)
        v = new()

        def setup(m):
            m.put(STACK+0x10, struct.pack("<III", OUT, prior, cap-prior))
            m.put(OUT, buf)
            m.put(OUT+52*cap, GUARD)

        lo, hi = COLLECT[section]
        got, _ = v.run(normalized, entry=lo, allowed=(lo, hi), allowed_extra=(LEAF, LOOKUP),
                       setup=setup, output_size=52*cap+len(GUARD), budget=400+220*count+40*prior,
                       abi=dict(r4=NODE, r5=count, r6=p << 12, r7=owner))
        nnew = v.regs()["r0"]
        n = prior+nnew
        need(nnew <= count and got[52*n:52*cap] == bytes(52*(cap-n))
             and got[52*cap:] == GUARD, "collector output extent or guard")
        buf = got[:52*n]
        stages.append({"section": section, "normalizer_steps": nstep, "collector_steps": v.steps,
                       "new_records": nnew, "physical_candidates": n})
    return buf, stages


def host_candidates(buf):
    return [(struct.unpack_from("<I", buf, i)[0], ranges(buf[i+8:i+28]))
            for i in range(0, len(buf), 52)]


def in_range(a, b, q):
    return min(a, b) <= q <= max(a, b)


def host_chooser(buf, q):
    for key, (modes, spans) in host_candidates(buf):
        for slot, (mode, (a, b)) in enumerate(zip(modes, spans, strict=True)):
            if mode != 3 and (mode == 2 or mode == q % 2) and in_range(a, b, q):
                return key, slot
    return None


def host_position(buf, key, q):
    """Reference logic over stock candidate buffers; fixtures avoid near float32 ties."""
    for j, (candidate, (_, spans)) in enumerate(host_candidates(buf)):
        if key != candidate:
            continue
        for slot, (a, b) in enumerate(spans):
            if a != b and in_range(a, b, q):
                n, d = abs(q-a), abs(b-a)
                return j, slot, 1+(12*n+d)//(2*d)
        return j, None, 4
    raise ValueError("selected key missing")


def choose(new, buf, q):
    v = new()
    expected = host_chooser(buf, q)

    def setup(m):
        m.put(OUT, struct.pack("<4I", 0, 0x7FFFFFFF, 0, MISSING))
        m.put(STACK+0x14, struct.pack("<II", NODE, len(buf)//52))
        m.put(STACK+0x50, struct.pack("<I", OUT+12))

    got, _ = v.run(buf, entry=0x101EA56, stop_at=0x101EB94 if expected else 0x101EB82,
                   allowed=(0x101EA56, 0x101EB92), setup=setup,
                   output_size=16, budget=280*len(buf)//52+200,
                   abi=dict(r8=q, r11=OUT+8, r12=OUT+4, r13=OUT))
    ok, _, _, key = struct.unpack("<4I", got)
    result = (key, v.regs()["r9"]) if ok == 1 else None
    need(result == expected and (result is not None or (ok, key) == (0, MISSING)),
         "exact stock selection disagrees with independent scan")
    return result, v.steps


def position(new, buf, q, key, permit_position=1):
    """Run stock first-key lookup and quantization only, with a real chooser key."""
    v = new()
    selected = STACK+0x80
    watched = []

    def setup(m):
        m.put(STACK+0x18, struct.pack("<III", NODE, len(buf)//52, 0))
        m.put(STACK+0x60, struct.pack("<II", permit_position, selected))
        m.put(selected, struct.pack("<I", key))
        m.put(OUT, struct.pack("<I", MISSING))

    def trace(event):
        if event["kind"] == "READ":
            watched.append((event["pc"], event["addr"]-NODE))

    got, _ = v.run(buf, entry=0x101EC02, stop_at=0x101ECF2,
                   allowed=(0x101EC02, 0x101ECF0), allowed_extra=CALLS,
                   setup=setup, output_size=4, budget=280+20*len(buf)//52,
                   watch=((NODE,NODE+len(buf),"candidate"),), observer=trace,
                   abi=dict(r11=q, r12=OUT, r13=0))
    j, side, want = host_position(buf, key, q)
    actual = struct.unpack("<I", got)[0]
    need(actual == (want if permit_position else 4), "stock position class differs")
    # Endpoints reached and read, but candidate selector bytes +8/+9 never read.
    need(all(offset % 52 not in (8,9) for _, offset in watched), "unexpected selector consumption")
    keys=[offset for pc,offset in watched if int(pc,16)==0x101EC1E]
    span_ends=[offset for pc,offset in watched if int(pc,16)==0x101EC48]
    expected_last_span=side if side is not None else 1
    need(keys and keys[-1]==52*j and span_ends and span_ends[-1]==52*j+16+8*expected_last_span,
         "first-key/first-range memory trace differs")
    return actual, j, side, v.steps, len(watched)


def offset(new, length, cls):
    v = new()
    v.run(b"", entry=0xFFEE0C, stop_at=0xFFEE66, allowed=(0xFFEE0C,0xFFEE64),
          setup=lambda m:m.put(STACK+0x28, struct.pack("<I",length)),
          abi=dict(r4=cls), budget=100, output_size=0)
    result = v.regs()["r4"]
    need(result == (cls-1)*length//6, "stock offset differs in fixture")
    return result, v.steps


def measure(new, p, owner, tt, q, length, *, permit_position=1):
    buf, stages = collect(new,p,owner,tt)
    exact, steps = choose(new,buf,q)
    control = dict(stages=stages,exact=exact is not None, exact_chooser_steps=steps)
    if exact:
        key, slot = exact
        cls, j, site, class_steps, reads = position(new,buf,q,key,permit_position=permit_position)
        off, off_steps = offset(new,length,cls)
        control.update(selected_ordinal=key & 4095, exact_slot=slot, position_candidate=j,
                       position_span_slot=site, position_class=cls, position_offset_word=off,
                       position_steps=class_steps, position_candidate_reads=reads,
                       position_read_selector=False, offset_steps=off_steps,
                       same_key_records=sum(e == key for e, _ in host_candidates(buf)))
    return control


def metric_cases(new, authored):
    p, edge, owner = 80, 24, 1106
    page = parcel(authored,p)
    (carrier,) = [r for r in rd_tables(page,owner)[7] if struct.unpack_from("<H",r)[0] == edge]
    need(carrier == struct.pack("<HBI",edge,0,owner), "unexpected MF002 S7 carrier")
    at, count = struct.unpack_from("<HH", page, 20)
    need(edge < count, "MF002 S5 ordinal")
    length = struct.unpack_from("<I",page,at+edge*14+10)[0]
    need(length == 60, "MF002 metric control sentinel")
    def row(a, b=OFF, section=8):
        return carrier + encode(a,b,section=section).data

    # Detached numeric INTENTS ARE SYNTHETIC for every one of these stock calls.
    # The source only supplies an immutable association/metric length, not a number or side.
    single = row(Span(Mode.ODD, 801, 801))
    one = row(Span(Mode.ODD, 801, 841))
    two = row(Span(Mode.ODD, 801, 841), Span(Mode.EVEN, 800, 840))
    # Independently representable single sides with different anchors / deltas.
    overlap = (row(Span(Mode.EVEN,800,840)), row(OFF,Span(Mode.ODD,821,827)))
    tests = (
        ("bare_s7_numeric_miss", {7:(carrier,)}, 801, None),
        ("single_number_first_slot_legacy_merges", {7:(carrier,),8:(single,)},801,(0,None,4,30,1)),
        ("one_active_slot_legacy_merges", {7:(carrier,),8:(one,)},801,(0,0,1,0,1)),
        ("two_active_slots_without_legacy", {8:(two,)},801,(0,0,1,0,1)),
        ("two_active_slots_after_legacy_same_key", {7:(carrier,),8:(two,)},801,(0,None,4,30,2)),
        ("independent_side_rows_merge_but_position_uses_first_interval", {7:(carrier,),8:overlap},821,
         (1,0,4,30,1)),
        ("independent_side_rows_second_only", {7:(carrier,),8:overlap[1:]},821,(1,1,1,0,1)),
        ("single_s9_same_key_legacy_merges",{7:(carrier,),9:(row(Span(Mode.ODD,801,841),section=9),)},801,(0,0,1,0,1)),
        ("two_active_slots_after_legacy_s9_does_not_merge",
         {7:(carrier,),9:(row(Span(Mode.ODD,801,841),Span(Mode.EVEN,800,840),section=9),)},801,(0,None,4,30,2)),
    )
    receipts = {}
    for name, tables, q, want in tests:
        control = measure(new,p,owner,tables,q,length)
        actual = None if not control["exact"] else tuple(control[k] for k in
            ("exact_slot","position_span_slot","position_class","position_offset_word","same_key_records"))
        need(actual == want, f"unexpected MF002 isolated result {name}: {actual!r}")
        receipts[name] = control
    return dict(parcel=p, native_length_word=length, fabricated_number_associations_published=0,
                fixed_s7_carrier_sha256=hash_bytes(carrier), controls=receipts)


def original_case(new, original):
    """Look for a real two-active stock record with query accepted by the second slot.

    The expected difference is between *logical* slots, not proof of the physical left/right side.
    Preserve full per-parcel RD same-owner record order and only then run stock helpers.
    """
    n = struct.unpack_from("<I",original,86)[0]
    for p in range(min(n,2048)):
        page = parcel(original,p)
        at, cnt = struct.unpack_from("<HH",page,20)
        groups={}
        for i, r in enumerate(concrete_table(page,8)):
            modes, spans, _, _ = expected_range(r,8)
            if modes not in ((0,1),(1,0)):
                continue
            (a,b),(c,d)=spans
            if a == b or c == d or min(a,b,c,d) < 1:
                continue
            first,last = max(min(a,b), min(c,d)),min(max(a,b),max(c,d))
            if first > last:
                continue
            probes={first,last,(first+last)//2,first+(last-first)//6,last-(last-first)//6}
            probes |= {a+q*(b-a)//12 for q in range(1,12,2)}
            probes |= {c+q*(d-c)//12 for q in range(1,12,2)}
            probes={x+y for x in probes for y in (-1,0,1)
                    if first <= x+y <= last and (x+y)%2 == modes[1]}
            for q in sorted(probes):
                ca=(12*abs(q-a)+abs(b-a))//(2*abs(b-a))+1
                cb=(12*abs(q-c)+abs(d-c))//(2*abs(d-c))+1
                if ca == cb:
                    continue
                edge,_,owner=struct.unpack_from("<HBI",r)
                if edge >= cnt:
                    continue
                length = struct.unpack_from("<I",page,at+14*edge+10)[0]
                if not 2 <= length <= 32767:
                    continue
                if owner not in groups:
                    groups[owner] = rd_tables(page,owner)
                tt = groups[owner]
                if sum(map(len,tt.values())) >= 47:
                    continue
                # Ensure precisely one original row addresses this key: isolate slot
                # competition from the independent S7 duplicate-key effect.
                if sum(struct.unpack_from("<H",x)[0] == edge for v in tt.values() for x in v) != 1:
                    continue
                try:
                    control=measure(new,p,owner,tt,q,length)
                except ValueError as exc:
                    if str(exc) != "stock position class differs":
                        raise
                    continue
                if (control.get("selected_ordinal"), control.get("exact_slot"),
                    control.get("position_span_slot"),control.get("position_class")) == (edge,1,0,ca):
                    return dict(original_parcel=p, traversal_row=i, original_word_sha256=hash_bytes(r),
                                original_ranges_sha256=hash_bytes(struct.pack("<5i",a,b,c,d,q)),
                                native_result=control, exact_slot_only_class=cb,
                                exact_slot_only_offset=(cb-1)*length//6, length_word=length,
                                source_sha256=EUZ)
    raise ValueError("no qualifying original control found")


def run(modules, authored, original):
    new=factory(modules)
    result=dict(schema="mf003-s8-native-merge-position-controls-v1", base_mp0_sha256=GRAPH,
                profile="detached non-drivable; no map acceptance", release="NO_GO",
                systems_substituted=False, live_provider=False,
                vm_sha256=VM_HASH, nav_text_sha256=NAV_HASH[0][2], coredll_text_sha256=CE_HASH)
    result["author_synthetic_controls"] = metric_cases(new,pin(authored,GRAPH))
    result["oem_read_only_control"] = original_case(new,pin(original,EUZ))
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("modules","authored","original"):
        p.add_argument(name,type=Path)
    args=p.parse_args()
    print(json.dumps(run(args.modules,args.authored,args.original),sort_keys=True,indent=2))
