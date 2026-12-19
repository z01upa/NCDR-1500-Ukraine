"""Read-only stock SH-4 junction/edge-cost experiment, not native route search.

Unchanged NavigationRem projects a host-extracted, native-normalized original
parcel. Entry is after a provider call, using explicitly caller-owned buffers.
No service, provider return/status, or executable byte is replaced.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
from hashlib import file_digest, sha256
import json
from pathlib import Path
import platform
import struct
import sys

BASE = "a3089824ad20ced023a7b29e815beea52d4ed284"
TREE = Path("research/omega-native-open-blocker-001")
HELPERS = {
    "one_road/s4_field_291.py": "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8",
    "map_factory_002/native_author_metric.py": "810695711feb098aaaab3777902b2d27136c5b6a8837dfc1267ae6a40f17d21f",
    "map_factory_001/s5_common.py": "5f91f1852e1cf702f8b2ce3e6cba3a9d6f75c76c280ef1b82844f6b0b201682e",
    "map_factory_001/s5_stock_distance.py": "b3aad2d9b7870bc2b6e6a6545bd184a80d25ef6f8e6b26dc54ac9b99ca7809a4",
    "map_factory_001/native_s5_consumers.py": "15e0722365b6783561efdda699fa3ba565c5e7e9523c82b1f06150394997ba66",
    "genesis_001/physical_witness.py": "63174e10b182ef332abff5437722f5fb9e59f57ba7fdbe06171da08130abe3c5",
}
POST = (0x1068942, 0x1068CFE)
STOP = 0x1068D00
SIZE = 52
SIDE_FLAGS = (0x1000, 0x2000)
EDGE = struct.Struct("<HIHHI")
U16 = struct.Struct("<H")
U32 = struct.Struct("<I")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def hs(v):
    return sha256(v).hexdigest()


def w16(v, i):
    return U16.unpack_from(v, i)[0]


def w32(v, i):
    return U32.unpack_from(v, i)[0]


def p32(v):
    return U32.pack(v & 0xffffffff)


def trunc(a, b):
    need(b != 0, "unsupported zero native divisor")
    return (abs(a) // abs(b)) * (-1 if (a < 0) != (b < 0) else 1)


def narrow(x):
    return (x & 0xffff) or 1


def cost(flags, length, ds, bs):
    c, comp = (flags >> 3) & 15, flags & 7
    # Same selector inputs as the native operand, but a separate numerical oracle.
    # Beyond these class-5 branches the report does not claim a cost formula.
    need(0 < length <= 0x100000 and (c != 5 or comp <= 4), "unsupported cost domain")
    plain = narrow(trunc(length + bs[c], ds[c]))
    if c == 5:
        factor = (15, 15, 15, 12, 11)[comp]
        return plain, narrow(trunc(trunc(length * factor, 10) + bs[3], ds[3])), "class5_scaled_then_class3"
    if c == 7 and comp:
        return plain, narrow(trunc(length + bs[3], ds[3])), "class7_nonzero_category_uses_class3"
    return plain, plain, "ordinary"


def wire_rows(page):
    s4, nodes, send4 = struct.unpack_from("<HHH", page, 16)
    s5, edges, send5 = struct.unpack_from("<HHH", page, 20)
    need(s4 <= send4 == s5 <= send5 <= len(page) and send4 - s4 == 10 * nodes
         and send5 - s5 == EDGE.size * edges, "bad physical S4/S5 range")
    return page[s4:send4], tuple(EDGE.iter_unpack(page[s5:send5]))


def heads(raw, edges):
    """Independent low/high-degree S4 and exact local incidence check."""
    n = 0
    while n < len(raw) // 10:
        at = n * 10
        deg = raw[at] & 15
        need(1 <= deg <= 8, "unexpected S4 degree")
        wide = deg > 4
        start = at + (4 if wide else 2)
        mask = raw[at+1] if wide else raw[at] >> 4
        ordered = tuple((w16(raw, start+2*j), (mask >> j) & 1) for j in range(deg))
        # Do not assume unknown upper fields or continued-row length bits.
        for e, side in ordered:
            need(e < len(edges) and not (edges[e][0] & SIDE_FLAGS[side])
                 and edges[e][2+side] == n, "S4 arm absent from typed S5 local endpoint")
        yield n, ordered
        n += 1 + int(wide)
    need(10*n == len(raw), "wrong wide S4 progression")


def category(r):
    c, comp = (r[0] >> 3) & 15, r[0] & 7
    return (c, comp) if c in (5, 7) else (c, -1)


def specimens(policy, mp0, layout, helpers):
    """Pick first qualifying original head for each predeclared coverage bucket."""
    found = {}
    for p, (a, raw, count) in enumerate(layout):
        page = helpers[1](mp0[a:a+count], raw)[1]
        s4, e = wire_rows(page)
        for n, order in heads(s4, e):
            if len(order) < 2:
                continue
            rows = [e[i] for i, _ in order]
            if any(not (0 < w[4] <= 0x100000)
                   or ((w[0]>>3)&15) == 5 and (w[0]&7)>4
                   or any(not table[1][(w[0]>>3)&15] for table in policy) for w in rows):
                continue
            tags = set()
            deg = len(order)
            if deg <= 4:
                tags.add("short_head")
            else:
                tags.add("long_head")
            if any(w[0] & SIDE_FLAGS[1-side] for w, (_, side) in zip(rows, order, strict=True)):
                tags.add("foreign_opposite_endpoint")
            if {s for _,s in order} == {0,1}:
                tags.add("both_endpoint_orientations")
            for w in rows:
                c, group = category(w)
                if c == 5:
                    tags.add("class5_category_" + str(group))
                elif c == 7 and group:
                    tags.add("class7_nonzero_category")
            for tag in sorted(tags):
                if tag not in found:
                    found[tag] = p, n, page, order
        if len(found) >= 10:
            break
    return found


def project(native, norm, p, n, mode, speed_mode):
    need(mode in (2, 8), "unwitnessed wrapper mode")
    meta, buffers, _, _ = norm
    OUT, STK, P = native.OUT, native.STACK, native.abi
    OTHER = OUT + 8*SIZE
    sentinel = b"\xa5" * SIZE
    # Public provider call and success branch are outside the start address.
    # Only verified local data, numerical keys and explicitly owned output
    # storage are supplied. No return status, mutex, CE identity or DB handle.
    def init(v):
        for a, b in buffers:
            v.put(a, b)
        v.put(P.META, meta)
        v.put(STK-0x200, bytes(0x300))
        v.put(STK+0x10, struct.pack("<HHI", 0, p, P.META))
        v.put(STK+0x1c, p32(n))
        v.put(STK+0x84, p32(OTHER))
        v.put(STK+0x8c, p32(mode))
        v.put(P.TABLE, native.tables[speed_mode][0])
        v.put(OUT, sentinel*17)
    watch = (
        (w32(meta,0x2c),w32(meta,0x2c)+10*w32(meta,0x30),"normalized S4"),
        (w32(meta,0x34),w32(meta,0x34)+16*w32(meta,0x38),"normalized S5"),
        (OUT,OUT+16*SIZE,"caller output"),
    )
    output, v, events = native.leaf(b"", POST, {"r8":OUT}, 17*SIZE, stop=STOP,
        setup=init, allowed=((0x10687A8,0x10688C6), (0x101B270,0x101B2F6), native.abi.GET,
                             *native.abi.DIV_LEAVES), budget=15000,watch=watch)
    count = v.regs()["r11"]
    need(1 <= count <= 8 and output[count*SIZE:8*SIZE] == sentinel*(8-count)
         and output[(8+count)*SIZE:] == sentinel*(9-count), "unexpected output bounds")
    need(any(q["kind"] == "READ" and "normalized S4" in q["provenance"] for q in events)
         and any(q["kind"] == "READ" and "normalized S5" in q["provenance"] for q in events)
         and any(q["kind"] == "WRITE" and "caller output" in q["provenance"] for q in events),
         "native provenance lost")
    return output, count, v.steps, events


def original_generic(native, norm, p, i, speed):
    """Independent normal edge projection on the identical original S5."""
    meta, buffers, _, _ = norm
    P, OUT, STK = native.abi, native.OUT, native.STACK
    def init(v):
        for address, data in buffers:
            v.put(address, data)
        v.put(P.META, meta)
        v.put(STK+0x10,p32(P.META))
        v.put(P.TABLE,native.tables[speed][0])
        v.put(OUT,b"\x97"*0x3c)
    data,v,events = native.leaf(b"", P.PACK, {"r8":OUT,"r10":p<<12|i},
                    0x3c, stop=0xffbac2, setup=init,
                    allowed=(P.GET,*P.DIV_LEAVES),
                    watch=((w32(meta,0x34)+16*i+12,w32(meta,0x34)+16*i+16,"same length"),))
    got = [q for q in events if q["kind"]=="READ" and q["pc"]=="0x0101B434"]
    c1,c2=struct.unpack_from("<HH",data,12)
    need(len(got)==1 and got[0]["value"]==w32(data,8) and c1==c2
         and data[0x34:]==b"\x97"*8, "independent generic edge projection failed")
    return c1, v.steps


def verify(native, p, n, page, arms, cache):
    s4, e = wire_rows(page)
    if p not in cache:
        cache[p] = native.norm(page)
    norm = cache[p]
    meta, buffers, rows, steps = norm
    blocks = dict(buffers)
    local, foreign = blocks[w32(meta,0x1c)], blocks.get(w32(meta,0x24), b"")
    # Both actual native endpoint projection modes can be driven by the same
    # original data. Comparator mode 8 only omits costs, not geometry.
    a8, nn, ns8, logs = project(native, norm, p, n, 8, 0)
    need(nn == len(arms) and not any(x["pc"]=="0x0101B434" for x in logs),
         "mode 8 unexpected stock distance read")
    controls = []
    for speed, (_,ds,bs) in enumerate(native.tables):
        actual, nn, ns, events = project(native, norm, p, n, 2, speed)
        need(nn == len(arms), "native S4 degree differs from wire oracle")
        # With mode 2 the PC must read the 32-bit physical length again via
        # the original S5 getter rather than copying our numerical model.
        loads = [x for x in events if x["kind"] == "READ" and x["pc"]=="0x0101B434"]
        need(len(loads) == nn, "not all normalized S5 lengths read by stock getter")
        walk = []
        for j, (i, side) in enumerate(arms):
            f, desc, a, b, lng = e[i]
            x, y = (a,b)[side], (a,b)[1-side]
            foreign_far = bool(f & SIDE_FLAGS[1-side])
            opposite = -2 if foreign_far else p<<12 | y
            packet, other = actual[SIZE*j:SIZE*(j+1)], actual[SIZE*(8+j):SIZE*(9+j)]
            packet8 = a8[SIZE*j:SIZE*(j+1)]
            local_xy = local[12*x:12*x+12]
            far_xy = (foreign if foreign_far else local)[12*y:12*y+12]
            need(len(local_xy) == len(far_xy) == 12 and n == x, "independent endpoint index")
            need(w32(packet,0)==p<<12|i and w32(packet,4)==w32(rows,16*i)
                 and w32(packet,8)==lng and packet[28+12*side:40+12*side]==local_xy
                 and packet[28+12*(1-side):40+12*(1-side)]==far_xy,
                 "native projected S5 fields/geometry differ")
            need(w32(packet,20+4*(1-side))==opposite & 0xffffffff
                 and w32(other,0)==opposite & 0xffffffff and other[4:16]==far_xy,
                 "wrong graph-key namespace or foreign endpoint sentinel")
            # Slot geometry may vary while its physical address remains equal;
            # this negative comparator fails that conflation without editing wire.
            need(packet8[:8]==packet[:8] and packet8[16:]==packet[16:]
                 and packet8[8:16]==b"\xa5"*8,
                 "mode 8 changed geometry or emitted distance/cost")
            g,k,kind = cost(f,lng,ds,bs)
            generic, generic_iters = original_generic(native,norm,p,i,speed)
            need(struct.unpack_from("<HH",packet,12)==(k,k) and g==generic,
                 "stock junction/generic cost oracle mismatch")
            need(loads[j]["addr"]==w32(meta,0x34)+16*i+12 and loads[j]["value"]==lng,
                 "native cost binds to a different physical S5 length")
            walk.append(dict(slot=j,s5=i,local_side=side,packed_key=f"0x{(p<<12|i):08x}",
                  other_node_key=opposite,foreign_other=foreign_far,
                  cost_before_edge_options=k,stock_generic_same_input_cost=generic,
                  generic_leaf_iterations=generic_iters,formula=kind,
                  cost_differs_from_generic=k!=g,
                  class_index=(f>>3)&15, category_bits=f&7,
                  s5_wire_sha256=hs(EDGE.pack(*e[i])),raw_length_word=lng,
                  geometry_sha256=hs(packet[28:52])))
        controls.append(dict(speed_table_mode=speed,stock_instructions=ns,
                             native_s5_length_reads=len(loads),arms=walk))
    return dict(parcel=p, s4=n, degree=len(arms), physical_order=[list(a) for a in arms],
                parcel_sha256=hs(page), s4_wire_sha256=hs(s4[10*n:10*(n+(len(arms)>4)+1)]),
                normalize_iters=steps, native_mode8_omitted_cost_iters=ns8,
                native_mode8_geometry_match=True, native_mode8_no_length_load=True,
                alternatives=controls)


def run(repo, modules, bnl, scandinavia=None):
    r = repo / TREE
    for rel,pin in HELPERS.items():
        need(hs((r/rel).read_bytes()) == pin, "wrong pinned dependency:" + rel)
    for folder in ("one_road","genesis_001","map_factory_001","map_factory_002"):
        sys.path.insert(0, str(r/folder))
    from native_author_metric import Native
    from s5_common import sources, layout, disc_member, MEDIA
    helpers = sources(r,repo/"research/NCDR-224-Dnipro-Native-S0/tools/NCDR224_INDEPENDENT_VERIFIER.py",
                      r/"genesis_003/map_factory_length.py")
    native = Native(modules,r/"one_road/s4_field_291.py",r/"map_factory_001")
    individual = {}
    combined = Counter()
    for key, media in (("BNL",bnl),("SC",scandinavia)):
        if media is None:
            continue
        mp0 = disc_member(media,key,helpers)
        chosen = specimens(native.tables,mp0,layout(mp0,helpers),helpers)
        need({"short_head","long_head","foreign_opposite_endpoint","both_endpoint_orientations",
              "class5_category_0","class5_category_3","class5_category_4",
              "class7_nonzero_category"} <= chosen.keys(), "missing original curve/junction coverage")
        grouped, cache = {}, {}
        for tag,(p,n,b,arms) in chosen.items():
            if (p,n) not in grouped:
                grouped[p,n] = dict(roles=[], **verify(native,p,n,b,arms,cache))
            grouped[p,n]["roles"].append(tag)
        result = [grouped[k] for k in sorted(grouped)]
        totals = Counter()
        for z in result:
            for t in z["alternatives"]:
                for arm in t["arms"]:
                    totals["original_arm_speed_pairs"] += 1
                    totals["generic_leaf_extra_checks"] += 1
                    totals[arm["formula"]] += 1
                    if arm["cost_differs_from_generic"]:
                        totals["genuine_cost_divergence"] += 1
        need(totals["genuine_cost_divergence"]>0, "stock controls did not discriminate generic edge cost")
        # Record the ordered digest of every arm and one discriminating example
        # per mode/head, not the private original coordinate payloads.
        for z in result:
            for t in z["alternatives"]:
                detailed = t.pop("arms")
                t["all_ordered_arms_sha256"] = hs(json.dumps(detailed,sort_keys=True,separators=(",",":")).encode())
                t["arm_count"] = len(detailed)
                t["changed_costs"] = sum(a["cost_differs_from_generic"] for a in detailed)
                t["first_differential_or_positive"] = next((a for a in detailed
                    if a["cost_differs_from_generic"]),detailed[0])
        individual[key] = dict(source_original=MEDIA[key][1],original_iso_sha256=MEDIA[key][0],
             original_MP0_sha256=hs(mp0),tested_cut_count=len(result),
             oracle_counts=dict(sorted(totals.items())),controls=result)
        combined.update(totals)
    return dict(schema="mf005-native-original-junction-v1",release="NO_GO",base_commit=BASE,
                stock_pins=native.stock_fingerprints,originals=individual,
                native_junction_post_provider_entry="0x01068942",
                actual_native_stop_before_synchronization_cleanup="0x01068d00",
                costs_have_global_route_or_access_semantics=False,stock_route=False,
                physical_voice_or_frame=False,set_destination=False,
                live_provider=False, system_responses_substituted=False,
                input_scope="original bytes via host ISO/zlib; native S4/S5 normalization; numerical ABI, caller buffers",
                flags_not_authorized_for_writer=True,
                independent_integer_oracle_check_counts=dict(sorted(combined.items())))


if __name__ == "__main__":
    import pypcode
    if sys.flags.optimize or pypcode.__version__ != "3.3.3" or platform.python_version_tuple()[:2] != ("3","12"):
        raise SystemExit("Use Python 3.12 and PyPcode 3.3.3 without -O")
    p=ArgumentParser(description=__doc__)
    for k in ("repo","modules","bnl"): p.add_argument(k,type=Path)
    p.add_argument("--scandinavia",type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
