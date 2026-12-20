"""Bounded named-road resource indexing from decoded O21 MP0 pages.

Indexes each S4/S5/S7/S8 occurrence once, even when the same named road
crosses many parcels. Input must be the result of full MP0 wire readback.
No road, address, permitted movement or administrative identity is inferred.
"""
from collections import defaultdict
from struct import iter_unpack, unpack_from
import re

MAX_PARCELS = 96
MAX_PAGE = 16_384

def require(check, why):
    if not check:
        raise ValueError(why)


def named_index(road):
    pages = road["pages"]
    require(type(pages) is dict and 1 <= len(pages) <= MAX_PARCELS,
            "road outside O21 named-resource parcel bound")
    names, ids = {}, {}
    roads = road["roads"]
    require(type(roads) is list and 1 <= len(roads) <= 48,
            "road outside proven civic name vocabulary")
    for n, rec in enumerate(roads):
        stem, suffix, ident = (rec[k] for k in ("stem", "suffix", "street_id"))
        name = stem + (" " + suffix if suffix else "")
        require(type(rec["rd"]) is int and rec["rd"] == n and
                re.fullmatch("[A-Z][A-Z0-9_]{0,63}", ident) and
                ident not in ids.values() and name not in names.values() and
                re.fullmatch("[A-Z0-9]+(?: [A-Z0-9]+)*", name) and
                0 < len(stem) <= 36 and len(suffix) <= 41 and len(name) <= 45,
                "RD/TYP identity or label unsupported")
        names[n], ids[n] = name, ident

    by_parcel, edges, heads, spans = defaultdict(dict), {}, {}, {}
    for rec in road["owners"]:
        p, i, k, r = (rec[s] for s in ("parcel", "ordinal", "s5_key", "rd"))
        require(type(p) is type(i) is type(k) is type(r) is int and
                p in pages and 0 <= i < 4096 and k == p * 4096 + i and
                k not in edges and r in names and rec["street_id"] == ids[r],
                "bad physical RD/S5 witness")
        by_parcel[p][i], edges[k] = rec, rec

    extents = {}
    rd_keys, rd_logical_keys = defaultdict(list), defaultdict(list)
    for p, raw in sorted(pages.items()):
        require(type(p) is int and 0 <= p < 65535 and type(raw) is bytes and
                46 <= len(raw) <= MAX_PAGE, "bad named resource road page")
        a4, n4, a5, n5, e5 = unpack_from("<HHHHH", raw, 16)
        a7, n7, a8, n8, a9, n9, a10, n10 = unpack_from("<8H", raw, 28)
        require(46 <= a4 <= a5 <= e5 <= a7 <= a8 <= a9 == a10 == len(raw) and
                n9 == n10 == 0 and n4 < 4096 and 0 < n5 == n7 < 4096 and
                a5-a4 == 10*n4 and e5-a5 == 14*n5 and
                a8-a7 == 7*n7 and a9-a8 == 11*n8,
                "sections outside verified named singleton resources")
        owners = by_parcel[p]
        require(owners.keys() == set(range(n5)), "S5 witness domain incomplete")
        named = {}
        for i, mode, rd in iter_unpack("<HBI", raw[a7:a8]):
            require(mode == 0 and i in owners and i not in named and rd in names,
                    "ambiguous physical S7 row")
            named[i] = rd
        local_heads = {}
        for i, (flags, _, _, _, first, second, metric) in enumerate(
                iter_unpack("<HHBBHHI", raw[a5:e5])):
            own, physical, rd = owners[i], p * 4096 + i, named[i]
            require(own["rd"] == rd and own["metric"] == metric, "S5/S7 disagrees with bound RD")
            endpoints = []
            for side, (j, end) in enumerate(zip((first, second), own["ends"], strict=True)):
                foreign = bool(flags & (0x1000 << side))
                xyz, node = tuple(end["typed_xyz"]), end["node"]
                require(end["ordinal"] == j and end["side"] == side and end["foreign"] is foreign and
                        len(xyz) == 3 and all(type(k) is int for k in xyz),
                        "S5 witness orientation mismatch")
                x, y, _ = xyz
                a, b, c, d = extents.get(rd, (x, y, x, y))
                extents[rd] = min(a,x), min(b,y), max(c,x), max(d,y)
                endpoints.append((node, xyz))
                if not foreign:
                    v = local_heads.setdefault(j, {"keys":set(), "rd":set(), "xyz":xyz, "node":node})
                    require(v["xyz"] == xyz and v["node"] == node, "ambiguous typed S4 head")
                    v["keys"].add((physical,side))
                    v["rd"].add(rd)
            rd_keys[rd].append(physical)
            rd_logical_keys[rd].append((own["part"], own["edge"], tuple(endpoints)))

        i, verified = 0, set()
        while i < n4:
            q = a4 + 10*i
            tag = raw[q]
            n = tag & 15
            require(1 <= n <= 8 and i in local_heads and (n <= 4 or i+1 < n4),
                    "unbound or truncated physical S4 head")
            at, bits = (q+2, tag>>4) if n <= 4 else (q+4, raw[q+1])
            arms = {(p*4096+unpack_from("<H",raw,at+2*j)[0],(bits>>j)&1) for j in range(n)}
            v = local_heads[i]
            require(len(arms) == n and arms == v["keys"], "S4 physical direction or ownership mismatch")
            heads[p*4096+i] = v
            verified.add(i)
            i += 1 if n <= 4 else 2
        require(verified == local_heads.keys(), "unreferenced typed S5 end")

        for edge, tag, rd, word, delta, floor in iter_unpack("<HBIBBH", raw[a8:a9]):
            modes = ((word>>2)&3, word&3)
            require(tag == 0 and named.get(edge) == rd and modes.count(3) == 1,
                    "S8 outside admitted named-road singleton profile")
            side = int(modes[0] == 3)
            mode = modes[side]
            base = floor + 65536*((word>>4)&3)
            number = base + int(base % 2 != mode)
            key = (p*4096+edge, side, number)
            require(mode in (0,1) and delta == 0 and word>>6 == 0 and
                    0 < number < 262144 and key not in spans,
                    "S8 row not in the proven parity singleton dialect")
            spans[key] = rd

    s8 = {}
    for w in road["addresses"]:
        k = (w["s5_key"], w["side"], w["number"])
        require(k in spans and spans[k] == w["rd"] and w["position_class"] == 4 and k not in s8,
                "address witness outside exact S8 scope")
        s8[k] = w
    require(s8.keys() == spans.keys() and extents.keys() == names.keys(),
            "unreviewed S8 row or missing RD extent")
    return {"pages":pages, "street_names":names,"street_ids":ids,
            "edges":edges,"heads":heads,"s8":s8,"extents":extents,
            "by_rd":tuple(tuple(rd_keys[i]) for i in names),
            "logical_by_rd":tuple(tuple(sorted(rd_logical_keys[i])) for i in names)}
