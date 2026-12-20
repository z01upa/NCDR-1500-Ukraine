#!/usr/bin/env python3
"""Build non-installable S8 parcel controls on exact original evidence.

Compile complete decoded native-layout parcels, not OEM disks or authorized
addresses. Stock numeric, collection and position slices read existing inputs
and a locally compiled parcel; no FILESYS, Data Manager or route context.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from hashlib import file_digest, sha256
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import zlib

BASE = "f3811485a3f76977114d70ed045037f89980812b"
TREE = Path("research/omega-native-open-blocker-001")
PINS = {
    "media": ("map_factory_004/resource_coherence.py", "f22747bd9b17e0396d613406823216e18b7146ef5197646dcbf55075c5c4725e"),
    "address": ("omega_absolute_010/navigation/native_address_chain_010.py", "9d4d2860f9d09c0d27d67fdbf3844844c11f8344fdb604414596a2782eb64fed"),
    "turn": ("omega_absolute_010/navigation/turn_filter_010.py", "f042061e17e1dd9f67e4c6eaf9c39e1fb604e292b2f65bb594cbaae818be5593"),
    "runtime": ("map_factory_003/native_street_chain.py", "cec7969009a752a79c6a7bdc293b3b6f3bc4f3be1fe9e0c06cb1e36bf908c63f"),
    "numeric": ("h25_process/numeric_author.py", "09fda8ce32c528ba656a920aab5d7c8d0aa78eb7da487c34e37fc863acc4627d"),
}
ORIGINALS = {
    "7184": ("BNLZ.MP0", "BNL.RD", "BNLZ.CTY", "5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a"),
    "7186": ("SCZ.MP0", "SC.RD", "SCZ.CTY", "d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a"),
}
ROW = struct.Struct("<HBI")
PAIR = struct.Struct("<HH")
S5 = struct.Struct("<H4xHHI")
FORM = {7: 7, 8: 11, 9: 13}
CAT = struct.Struct("<4iIHH")
MAX_SPAN = 65535
SLOT_OFF = (3, 0, 0)
KINDS = ("split", "reanchor", "separate_delta")
HELD_MANIFEST = "e1c91063d59abf4749d0c998e1da2b7e4da6ff12c7ac87fa574b53b68f48b917"
HELD_GRAPH = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
SUFFIX = ".NON_DRIVABLE.s8"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(blob):
    return sha256(blob).hexdigest()


def pretty(obj):
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def helper(repo, role):
    rel, pin = PINS[role]
    p = repo / TREE / rel
    raw = p.read_bytes()
    need(digest(raw) == pin, "wrong frozen helper: " + role)
    # The address helper imports turn_filter_010 by name; load verified bytes
    # before executing the caller, rather than relying on an ambient import.
    name = "turn_filter_010" if role == "turn" else "o12_resource_" + role
    s = importlib.util.spec_from_file_location(name, p)
    m = importlib.util.module_from_spec(s)
    sys.modules[name] = m
    exec(compile(raw, str(p), "exec"), vars(m))
    return m


def at(f, off, extent):
    f.seek(off)
    got = f.read(extent)
    need(len(got) == extent, "wrong read extent")
    return got


@dataclass(frozen=True)
class Parcel:
    idx: tuple
    sections: tuple

    @classmethod
    def read(cls, raw):
        need(46 <= len(raw) <= MAX_SPAN, "raw section parcel extent")
        idx = tuple(PAIR.unpack_from(raw, x * PAIR.size) for x in range(11))
        offs = tuple(o for o, _ in idx)
        need(offs[0] == 46 and list(offs) == sorted(offs) and offs[-1] + struct.unpack_from("<H", raw, 44)[0] == len(raw),
             "raw offsets or S10 tail extent")
        sec = tuple(raw[lo:hi] for lo, hi in zip(offs, offs[1:] + (len(raw),)))
        need(len(sec[4]) == 10 * idx[4][1] and len(sec[5]) == S5.size * idx[5][1] and
             all(len(sec[i]) == w * idx[i][1] for i, w in FORM.items()),
             "physical S4/S5/S7/S8/S9 count mismatch")
        return cls(idx, sec)

    def records(self, section):
        b, w = self.sections[section], FORM[section]
        return tuple(b[i:i+w] for i in range(0, len(b), w))

    def local(self, edge):
        need(0 <= edge < min(self.idx[5][1], 4096), "invalid physical S5")
        flags, a, b, length = S5.unpack_from(self.sections[5], S5.size * edge)
        return (a, b, length) if not flags & 0x3000 and a != b and length >= 4 else None


def reframe(raw, replacement):
    """Splice only S8, shifting later offsets, and independently check inverse."""
    old = Parcel.read(raw)
    need(len(replacement) % FORM[8] == 0, "bad S8 row width")
    a, b = old.idx[8][0], old.idx[9][0]
    delta = len(replacement) - (b - a)
    need(46 <= len(raw) + delta <= MAX_SPAN and len(replacement)//FORM[8] <= MAX_SPAN,
         "S8 would exceed the raw parcel field")
    out = bytearray(raw[:a] + replacement + raw[b:])
    PAIR.pack_into(out, 32, a, len(replacement)//FORM[8])
    for i in (9, 10):
        struct.pack_into("<H", out, 4 * i, old.idx[i][0] + delta)
    result = bytes(out)
    now = Parcel.read(result)
    need(now.sections[8] == replacement and now.idx[8] == (a, len(replacement)//FORM[8]) and
         all(now.sections[i] == old.sections[i] for i in range(11) if i != 8) and
         all(now.idx[i][1] == old.idx[i][1] for i in range(11) if i != 8),
         "readback changed an untouched section/count")
    reverse = bytearray(result[:a] + old.sections[8] + result[a+len(replacement):])
    reverse[:46] = raw[:46]
    need(reverse == raw, "S8 inverse mismatch")
    return result


def semantic(row):
    """Separate bit-field reader; does not import the encoding implementation."""
    need(len(row) == FORM[8], "S8 wire width")
    c, d, a = struct.unpack_from("<BBH", row, ROW.size)
    anchor = a | ((c >> 4) & 3) << 16
    delta = d | (c >> 6) << 8
    delta = delta - 1024 if delta >= 512 else delta
    out = []
    for q in ((c >> 2) & 3, c & 3):
        if q == 3:
            out.append(SLOT_OFF)
        else:
            start = anchor + int(q < 2 and anchor % 2 != q)
            out.append((q, start, start + delta))
    return tuple(out)


def authored_rows(prefix, slots, numeric, *, split):
    """Compose verified explicit constraints; no geography/address inference.

    Native first-key merge on the same RD/S5 is validated separately. Always
    preserve explicit inactive selectors. Never silently reduce S9 to S8.
    """
    need(len(prefix) == ROW.size, "wrong S5/RD association width")
    e, tag, _ = ROW.unpack(prefix)
    need(tag == 0 and e < 4096 and len(slots) == 2, "unsupported physical address association flags")
    need(any(s != SLOT_OFF for s in slots), "no operative slot")

    def encode(xs):
        spans = tuple(numeric.Span(numeric.Mode(s), a, b) for s, a, b in xs)
        p = numeric.encode(*spans, section=8)
        row = prefix + p.data
        need(semantic(row) == tuple(xs), "independent S8 numeric reader disagrees")
        return row

    if split:
        result = tuple(encode((x, SLOT_OFF) if i == 0 else (SLOT_OFF, x)) for i, x in enumerate(slots) if x != SLOT_OFF)
    else:
        result = (encode(slots),)
    return result


class OriginalMP0:
    def __init__(self, f, path, code, media, repo):
        self.f, self.code = f, code
        stats = os.fstat(f.fileno())
        self.stats = (stats.st_size, stats.st_mtime_ns, stats.st_ctime_ns)
        need(stat.S_ISREG(stats.st_mode) and not path.is_symlink(), "ISO must be a regular private file")
        pin = media.PIN_ISOS[code]
        self.iso_sha = file_digest(f, "sha256").hexdigest()
        need(self.iso_sha == pin, "wrong original edition ISO")
        views = media.directories(f, media.helpers(repo), stats.st_size)
        mp0, rd, city, expected = ORIGINALS[code]
        self.start, size, _ = views[mp0]
        f.seek(self.start)
        hasher = sha256()
        todo = size
        while todo:
            block = f.read(min(1 << 20, todo))
            need(block, "short original MP0 member")
            hasher.update(block)
            todo -= len(block)
        self.mp0_sha = hasher.hexdigest()
        need(self.mp0_sha == expected, "wrong original MP0 member")
        h = at(f, self.start, 114)
        n = struct.unpack_from("<I", h, 86)[0]
        need(h.startswith(b"(*$SIEMENS&^)") and 1 <= n <= 65535 and n == struct.unpack_from("<H", h, 112)[0] and
             114 + 28*n < size, "wrong MP0 catalogue envelope")
        self.rows = tuple(CAT.iter_unpack(at(f, self.start+114, CAT.size*n)))
        need(all(114 + 28*n <= off and off + stored <= size and
                 46 <= logical <= MAX_SPAN and 0 < stored <= logical
                 for *_, off, logical, stored in self.rows), "wrong original physical page extents")
        self.rd_at, self.rd_extent, _ = views[rd]
        rd_header = at(f, self.rd_at, 94)
        self.rd_n = struct.unpack_from("<I", rd_header, 86)[0]
        need(self.rd_n and self.rd_extent == 94 + 60*self.rd_n and
             struct.unpack_from("<H", rd_header, 84)[0] == 4, "wrong original RD framing")
        city_at, city_size, _ = views[city]
        city_phys = at(f, city_at, city_size)
        self.cty_sha = digest(city_phys)
        self.cty, _ = media.zip1(city_phys) if city_phys.startswith(b"zip\1") else (city_phys, 0)
        self.city_n = media.fixed("CTY", self.cty)

    def page(self, p):
        need(0 <= p < len(self.rows), "outside original physical catalogue")
        *_, off, logical, stored = self.rows[p]
        raw = at(self.f, self.start+off, stored)
        if stored < logical:
            d = zlib.decompressobj()
            raw = d.decompress(raw, logical+1)
            need(d.eof and not d.unused_data and not d.unconsumed_tail, "original parcel stream or extent")
        need(len(raw) == logical, "original logical parcel extent")
        return raw

    def association(self, road):
        need(type(road) is int and 0 <= road < self.rd_n, "S8 owner outside exact RD")
        rd = at(self.f, self.rd_at+94+60*road, 60)
        c = struct.unpack_from("<I", rd)[0]
        need(c < self.city_n and bool(rd[24]) and b"\0" in rd[24:], "wrong exact city/road association")
        city = self.cty[94+178*c:94+178*(c+1)]
        need(struct.unpack_from("<I", city)[0] == c and bool(city[34]), "CTY self ordinal mismatch")
        return digest(rd), digest(city)

    def finish(self):
        s = os.fstat(self.f.fileno())
        need((s.st_size, s.st_mtime_ns, s.st_ctime_ns) == self.stats, "original changed in flight")


def model(view, p, owner, native_address, address):
    rows = {}
    for s in FORM:
        address.oracle_append(native_address, rows, p, s, view.sections[s], owner)
    need(0 < len(rows) <= 175, "full local owner scope exceeds bounded harness")
    return rows


def probes(ranges, key):
    """Include edges, interior and a far miss; no simulated nearest result."""
    wanted = ranges[key]
    proposed = set()
    for mode, (a, b) in zip(*wanted[:2], strict=True):
        if mode != 3:
            lo, hi = sorted((a, b))
            mid = (a + b)//2
            proposed.update(k for k in (lo-1, lo, lo+1, mid-1, mid, mid+1, hi-1, hi, hi+1)
                            if 0 < k < 999998)
    return sorted(proposed | {999998})


def target_proven(read, raw, view, edge):
    # H26/DF independently developed reader parses real S4/S5 from the page.
    # Explicit storage-side binding: a coordinate match is not accepted.
    g = read(raw)
    ends = view.local(edge)
    need(ends and len(g["edges"]) == view.idx[5][1] and ends[2] == g["edges"][edge]["length_word"],
         "S5 not a non-reciprocal typed local edge")
    need(g["edges"][edge]["ends"] == [(False,ends[0]),(False,ends[1])], "S5 reader endpoints differ")
    for side, n in enumerate(ends[:2]):
        item = g["nodes"][n]
        slots = item["refs"]
        need(slots.count(edge) == 1, "physical S5 does not have exact head incidence")
        side_bits = item["prefix"][1] if len(slots)>4 else item["prefix"][0]>>4
        need((side_bits>>slots.index(edge))&1 == side, "S4 arm does not corroborate the S5 storage side")
    return g


def native_collect(m, raw, p, owner, address):
    """Read all three original address sections, in their unchanged native order."""
    na, _, F, _ = m
    node, out, stack = (F[x] for x in ("NODE", "OUT", "STACK"))
    view = Parcel.read(raw)
    records = {}
    prior = b""
    cap = 176
    tallies = Counter()
    for s in FORM:
        wire, n = na.table(raw, s)
        need(wire == view.sections[s] and n == view.idx[s][1], "independent native input extent differs")
        if not n:
            continue
        old = len(prior)//52
        got = address.oracle_append(na, records, p, s, wire, owner)
        need(len(records) < cap, "unsupported cumulative collector capacity")
        norm, steps = na.normalize(F["make"], node, out, s, wire, n)
        def setup(v):
            v.put(stack+0x10, address.packi(out,old,cap-old))
            v.put(out, prior)
            v.put(out+52*cap, address.GRD)
        b,v=F["run"](norm,*address.COLL[s],dict(r4=node,r5=n,r6=p<<12,r7=owner),
             52*cap+len(address.GRD), setup=setup, allowed_extra=(na.LOOKUP,na.LEAF), budget=125*n+420)
        total = len(records)
        need(v.regs()["r0"]==total-old and b[52*total:52*cap] == bytes(52*(cap-total)) and
                b[-len(address.GRD):] == address.GRD, "stock candidate count or bounds differs")
        for i,(key,(modes,ends,kinds)) in enumerate(records.items()):
            row = b[52*i:52*(i+1)]
            need(struct.unpack_from("<II",row)==(key,owner) and na.ranges(row[8:28])==(tuple(modes),tuple(ends)),
                 "stock table differs from independent cumulative collector")
        prior = b[:52*total]
        tallies["collector_calls"] += 1
        tallies["rows_normalized"] += n
        tallies["owner_rows_read"] += got
        tallies["normalizer_steps"] += steps
        tallies["collector_steps"] += v.steps
    return prior, records, dict(tallies)


def candidates_for(view, kind, numeric):
    """Only authentic wire positions. Refuse reordering, duplicate keys or opaque fields."""
    rows = view.records(8)
    group = {}
    for s in FORM:
        for i,row in enumerate(view.records(s)):
            e,tag,rd = ROW.unpack_from(row)
            group.setdefault((e,rd),[]).append((s,i,row))
    for (edge,owner),maybe in group.items():
        if not view.local(edge) or any(s != 8 or w[2] != 0 for s,_,w in maybe):
            # In particular, the true two-slot + pre-existing S7 collision
            # from MF003 is inadmissible for this transformation.
            continue
        first = maybe[0][1]
        rr = tuple(w for _,_,w in maybe)
        if len(rr)>2 or tuple(i for _,i,_ in maybe) != tuple(range(first,first+len(rr))):
            continue
        sd = tuple(semantic(w) for w in rr)
        if kind == "split":
            if len(rr) != 1 or any(s==SLOT_OFF or s[1]==s[2] for s in sd[0]):
                continue
            slots = sd[0]
        elif kind == "reanchor":
            if len(rr) != 1 or sd[0].count(SLOT_OFF) != 1 or not any(a != b for _,a,b in sd[0]):
                continue
            slots = sd[0]
        elif kind == "separate_delta":
            if len(rr) != 2 or any(s.count(SLOT_OFF)!=1 for s in sd) or sd[0].index(SLOT_OFF)==sd[1].index(SLOT_OFF):
                continue
            slots = tuple(a if a != SLOT_OFF else b for a,b in zip(*sd))
            if slots[0][2]-slots[0][1] == slots[1][2]-slots[1][1]:
                continue
            if sd[0][0] == SLOT_OFF:
                # Preserve pre-existing carrier order; the supplied two
                # sides are independent constraints, not a direction rule.
                order = (1,0)
            else:
                order = (0,1)
        else:
            raise ValueError("unsupported original control")
        try:
            plan = authored_rows(rr[0][:ROW.size], slots, numeric, split=kind!="reanchor")
        except ValueError:
            continue
        if kind=="separate_delta" and order==(1,0):
            plan=tuple(reversed(plan))
        if rr != plan or kind == "separate_delta":
            yield edge,owner,first,rr,plan,slots


def genuine_negative(fn, expected):
    try:
        fn()
    except ValueError as e:
        need(expected in str(e), "negative refused for a different reason")
        return str(e)
    raise ValueError("must refuse this negative before any output")


def compile_case(mp, p, raw, kind, helpers, m):
    address, numeric = helpers
    na,_,_,reader=m
    v=Parcel.read(raw)
    for e,owner,first,wire,plan,slots in candidates_for(v,kind,numeric):
        try:
            target_proven(reader.read,raw,v,e)
            rd_sha,cty_sha=mp.association(owner)
            baseline = model(v,p,owner,na,address)
            replacement = v.sections[8][:first*11] + b"".join(plan) + v.sections[8][(first+len(wire))*11:]
            built = reframe(raw,replacement)
            compare = model(Parcel.read(built),p,owner,na,address)
            key = p << 12 | e
            expected = address.exact_matches
            chosen = {q:expected(baseline,q)[0][2] for q in probes(baseline,key)
                      if expected(baseline,q) and expected(baseline,q)[0][1]==key}
            def first_class(q):
                numeric = [(a,b) for a,b in baseline[key][1] if a!=b and min(a,b)<=q<=max(a,b)]
                return address.bin_value(*numeric[0],q) if numeric else 4
            inner = [q for q in chosen if 2 <= first_class(q) <= 6]
            exclusive = [q for q in chosen if len(expected(baseline,q)) == 1]
            need(baseline==compare and list(baseline)==list(compare) and len(chosen)>=2 and inner and
                 (slots.count(SLOT_OFF) == 1 or len(set(chosen.values())) == 2 and exclusive),
                 "unresolved owner candidate domain")
            probes_to_run = {min(chosen), max(chosen), inner[len(inner)//2], 999998}
            for side in set(chosen.values()):
                probes_to_run.add(next(q for q in chosen if chosen[q]==side))
        except (ValueError, KeyError, IndexError):
            continue
        # Once selected by independent evidence, a failed stock replay is a
        # real failed control, not grounds to search for a more convenient one.
        before,r0,n0 = native_collect(m,raw,p,owner,address)
        after,r1,n1 = native_collect(m,built,p,owner,address)
        need(before==after and r0==r1==baseline and list(r0)==list(r1), "order or exact native state changed")
        q_controls=[]
        exercised=frozenset()
        geometry_checks=0
        for q in sorted(probes_to_run):
            old,choice0 = address.candidate_choice(m,before,r0,q)
            new,choice1 = address.candidate_choice(m,after,r1,q)
            need(old == new and choice0 == choice1, "changed stock exact choice or miss")
            check={"exact":old is not None,"choice_steps":choice0["stock_steps"]}
            if old:
                cls0,t0 = address.quantizer(m,before,r0,old,q,True)
                cls1,t1 = address.quantizer(m,after,r1,new,q,True)
                need(cls0==cls1 and t0==t1, "stock positional quantizer differs")
                check["range_class"]=cls0
                exercised |= {choice0["matched_parity_side"]}
                if 2 <= cls0 <= 6:
                    _,xy0,proof0=address.geometry(m,raw,e,cls0)
                    _,xy1,proof1=address.geometry(m,built,e,cls1)
                    need(xy0==xy1 and proof0==proof1, "stock physical offset/point differs")
                    check["offset_sha256"]=digest(struct.pack("<I",proof1["accumulated_offset_word"]))
                    check["coordinate_sha256"]=digest(xy1)
                    geometry_checks += 1
            q_controls.append(check)
        need(geometry_checks > 0 and q_controls[-1]["exact"] is False, "independent stock position/miss coverage")
        g0=target_proven(reader.read,raw,v,e)
        g1=target_proven(reader.read,built,Parcel.read(built),e)
        need(all(g0[k]==g1[k] for k in ("nodes","edges","coordinates","secondary","runs")),
             "independent graph geometry/incidence changed")
        rebound = reframe(built,v.sections[8])
        need(raw==rebound,"canonical inverse does not return original page")
        ctr = {}
        if kind=="separate_delta":
            ctr["unsupported_single_common_delta"] = genuine_negative(lambda:
                authored_rows(wire[0][:ROW.size],slots,numeric,split=False),"share a signed delta")
        if kind=="split":
            # A constructively useful inverse: a newly split pair can be
            # coalesced because its two independently held spans do share
            # evidence for one exact representation. Restore its position.
            joined = authored_rows(wire[0][:ROW.size],slots,numeric,split=False)[0]
            joined_page = reframe(built, replacement[:first*11]+joined+replacement[(first+2)*11:])
            need(len(joined_page)==len(raw) and model(Parcel.read(joined_page),p,owner,na,address)==r0,
                 "canonical new coalescing changed candidate semantics")
            b2,r2,n2 = native_collect(m,joined_page,p,owner,address)
            need(b2==before and r2==r0, "actual native rejoin changes logical candidate table")
            ctr["generated_split_rejoin_compiles"]={"rejoined_page_sha256":digest(joined_page),"stock_calls":n2}
        if slots.count(SLOT_OFF) == 0:
            # A structurally valid counterexample: dropping a real observed
            # side still yields a well-formed parcel, but its exact lookup
            # fails. Refuse publication of that negative parcel.
            q = exclusive[0]
            side = chosen[q]
            narrowed = tuple(SLOT_OFF if i == side else s for i, s in enumerate(slots))
            reduced = authored_rows(wire[0][:ROW.size], narrowed, numeric, split=True)
            removed = reframe(raw, v.sections[8][:first*11] + b"".join(reduced) +
                              v.sections[8][(first+len(wire))*11:])
            before_match, _ = address.candidate_choice(m, before, r0, q)
            mutated, rm, _ = native_collect(m, removed, p, owner, address)
            after_match, miss = address.candidate_choice(m, mutated, rm, q)
            need(before_match is not None and after_match is None and
                 miss["key_untouched"] and mutated != before,
                 "structurally valid missing-side negative was not discriminated")
            ctr["valid_missing_side_changes_exact_hit_to_miss"]={
                "stock_steps":miss["stock_steps"],"miss_did_not_write_physical_key":True}
        ctr["partial_s8_row_refused"] = genuine_negative(lambda:reframe(raw,replacement[:-1]),"row width")
        return built, {
            "source_decoded_parcel_sha256":digest(raw),"output_decoded_parcel_sha256":digest(built),
            "original_section_sha256":digest(v.sections[8]),"generated_section_sha256":digest(replacement),
            "original_selected_rows_sha256":digest(b"".join(wire)),"generated_rows_sha256":digest(b"".join(plan)),
            "typed_binding_sha256":digest(struct.pack("<II",key,owner)), "original_RD_record_sha256":rd_sha,
            "original_CTY_record_sha256":cty_sha,"non_s8_sections_and_typed_s4_s5_preserved":True,
            "physical_s8_count": [v.idx[8][1], Parcel.read(built).idx[8][1]],
            "decoded_parcel_bytes":[len(raw),len(built)],"complete_of_original_parcel":True,
            "original_context_should_not_be_reordered":True, "candidate_order_preserved":True,
            "stock_candidate_buffer_sha256":digest(after), "matched_logical_slots_count":len(exercised),
            "stock_positions_checked":geometry_checks,"stock_exact_queries_checked":q_controls,
            "stock_original":n0,"stock_generated":n1,"counterexamples":ctr,
        }


def edition(repo, path, code, media, address, num, m):
    result, outputs = {}, {}
    with path.open("rb") as f:
        mp = OriginalMP0(f,path,code,media,repo)
        order = tuple(range(min(len(mp.rows),32))) + ((5527,) if code=="7184" else ())
        attempted=0
        for p in order:
            attempted += 1
            raw = mp.page(p)
            for k in KINDS:
                if k in result:
                    continue
                case = compile_case(mp,p,raw,k,(address,num),m)
                if case:
                    outputs[code+"-"+k+".raw"] , result[k] = case
            if len(result)==len(KINDS):
                break
        need(set(result)==set(KINDS), "all three original S8 layout controls required")
        mp.finish()
    return {"edition":code,"iso_sha256":mp.iso_sha,"mp0_sha256":mp.mp0_sha,"cty_physical_sha256":mp.cty_sha,
            "original_parcels_examined_in_fixed_control_order":attempted,"cases":result}, outputs


def hold(held):
    """Check only the exact frozen capsule, not arbitrary H26-looking inputs."""
    raw = (held/"FULL-CHAIN-009.json").read_bytes()
    need(digest(raw)==HELD_MANIFEST,"H26 capsule identity differs")
    doc = json.loads(raw)
    need(doc["current"]["graph_mp0_sha256"]==HELD_GRAPH,"H26 graph identity differs")
    mp = held / doc["current"]["physical_graph_path"]
    with mp.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==HELD_GRAPH,"H26 physical graph does not match capsule")
        n = struct.unpack("<I",at(f,86,4))[0]
        rows = tuple(CAT.iter_unpack(at(f,114,CAT.size*n)))
        counts=Counter()
        for *_,off,logical,stored in rows:
            page=at(f,off,stored)
            if logical!=stored:
                d=zlib.decompressobj()
                page=d.decompress(page,logical+1)
                need(d.eof and not d.unused_data and not d.unconsumed_tail,"H26 parcel stream extent")
            need(len(page)==logical,"H26 raw parcel extent")
            got=Parcel.read(page)
            counts.update({"S5":got.idx[5][1],"S7":got.idx[7][1],"S8":got.idx[8][1],"S9":got.idx[9][1]})
    need(n==82 and counts=={"S5":116090,"S7":44204,"S8":0,"S9":0},"unexpected strict H26 graph cardinality")
    return {"manifest_sha256":HELD_MANIFEST,"mp0_sha256":HELD_GRAPH,"parcels":n,"physical":dict(counts),
            "new_S8_S9_rows_emitted":0,"independent_side_approach_and_offset_manifest_available":False,
            "not_a_probe_using_an_arbitrary_owner_or_number":True}


def install_private(output, artifacts, report):
    need(output.name.endswith(SUFFIX) and output.parent.is_dir() and
         not output.exists() and not output.is_symlink(), "require a fresh private decoded-parcel output path")
    need(artifacts.keys() <= {code+"-"+kind+".raw" for code in ORIGINALS for kind in KINDS},
         "refuse unexpected private artifact name")
    # Never synthesize a media header, ISO, executable, or a raw provider
    # handoff. The output is explicitly non-installable.
    output.mkdir(mode=0o700)
    try:
        for name, blob in sorted(artifacts.items()):
            fd = os.open(output/name, os.O_WRONLY|os.O_EXCL|os.O_CREAT, 0o600)
            with os.fdopen(fd,"wb") as f:
                f.write(blob)
        fd = os.open(output/"RECEIPT.json", os.O_WRONLY|os.O_EXCL|os.O_CREAT, 0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(report)
        need(all((output/name).read_bytes()==blob for name,blob in artifacts.items()),"private carry readback")
    except BaseException:
        # This directory was newly created; never remove pre-existing inputs.
        for name in list(artifacts)+["RECEIPT.json"]:
            p=output/name
            if p.is_file() and not p.is_symlink():
                p.unlink()
        output.rmdir()
        raise


def run(args):
    here = subprocess.check_output(["git","--no-replace-objects","-C",str(args.repo),"rev-parse","HEAD"],
                                   timeout=20,text=True).strip()
    need(here==BASE,"expected frozen 011 checkout")
    if args.private_output:
        out = args.private_output
        need(out.name.endswith(SUFFIX) and out.parent.is_dir() and
             not out.exists() and not out.is_symlink(), "require a fresh private decoded-parcel output path")
    import pypcode
    need(sys.version_info[:2]==(3,12) and pypcode.__version__=="3.3.3" and not sys.flags.optimize,
         "Python 3.12 without -O and exact PyPcode 3.3.3 are required")
    media=helper(args.repo,"media")
    helper(args.repo,"turn")
    address=helper(args.repo,"address")
    num=helper(args.repo,"numeric")
    _,m=helper(args.repo,"runtime").lab(args.repo,args.modules)
    exact={}
    for item in args.original:
        code,sep,path=item.partition("=")
        need(sep and code in ORIGINALS and code not in exact and path,"provide exact supported edition IDs once")
        exact[code]=Path(path)
    need(exact,"missing original scope")
    strict = None if args.held is None else hold(args.held)
    results, private = {}, {}
    for code,path in sorted(exact.items()):
        r,f=edition(args.repo,path,code,media,address,num,m)
        private.update(f)
        results[code]=r
    report={
        "schema":"omega012-original-S8-native-parcel-compiler-v1","base":BASE,"release":"BLOCKER 001 / NO_GO",
        "originals":results,"immutable_helpers_sha256":{k:v[1] for k,v in PINS.items()},
        "private_decoded_parcel_artifacts":{k:{"bytes":len(x),"sha256":digest(x)} for k,x in sorted(private.items())},
        "strict_H26_admission":strict,
        "slot_side_or_approach_guessed":False,"original_associations_exported_as_author_addresses":False,
        "new_author_S8_S9_IOF_IL_PDX_ZONE_roles":0,"provider_activated":False,"map_or_iso_created":False,
        "full_native_coverage_or_route_claimed":False,
    }
    summary=pretty(report)
    if args.private_output:
        install_private(args.private_output,private,summary)
    return summary


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("repo","modules"):
        p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--original",action="append",required=True,metavar="CD=EXACT_ORIGINAL_ISO")
    p.add_argument("--held",type=Path,help="optionally verify exact H26 kept disabled, no author rows")
    p.add_argument("--private-output",type=Path,help=SUFFIX+" scratch directory; contains original derived bytes")
    a=p.parse_args()
    try:
        sys.stdout.buffer.write(run(a))
    except (ValueError,OSError,KeyError,IndexError,OverflowError,struct.error,
            subprocess.SubprocessError,zlib.error) as e:
        p.exit(2,"S8 012 refused: "+str(e)+"\n")


if __name__=="__main__":
    main()
