"""Independent small authored-format readers. No OEM parser or release permission."""
import hashlib
import json
from struct import unpack_from
import zlib


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pretty(x):
    return (json.dumps(x, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")


CORNERS = {"RD": "RD.NON_DRIVABLE.logical", **{k: k + ".NON_DRIVABLE.zip1" for k in ("TYP","IOF","IL")}}
CORNER_KINDS = {"RD": 4, "TYP": 1, "IOF": 21, "IL": 20}
GRAPH_PARCELS = (31, 47)


def zip1(raw):
    need(type(raw) is bytes and 24 < len(raw) < 32768, "only bounded authored ZIP1")
    marker, page, size, limit = unpack_from("<4sIII", raw)
    need(marker == b"zip\x01" and page == 3072 and 94 < size <= 8192 and 0 < limit <= page,
         "unexpected authored ZIP1 descriptor")
    n = (size + page - 1) // page
    need(len(raw) > 16 + (n + 1) * 4, "short ZIP1 directory")
    points = unpack_from("<" + str(n + 1) + "I", raw, 16)
    need(points[0] == 16 + 4 * (n + 1) and points[-1] == len(raw)
         and all(a < b for a,b in zip(points, points[1:])), "invalid authored ZIP1 section bounds")
    blocks = []
    sizes = []
    for i,(a,b) in enumerate(zip(points, points[1:])):
        expect = min(page, size - page*i)
        data = raw[a:b]
        sizes.append(len(data))
        need(0 < len(data) <= expect, "stored ZIP1 chunk exceeds declared logical size")
        if len(data) < expect:
            z = zlib.decompressobj()
            data = z.decompress(data, expect + 1)
            need(z.eof and not z.unconsumed_tail and not z.unused_data, "noncanonical bounded ZIP1 compressed chunk")
        need(len(data) == expect, "ZIP1 logical chunk extent drift")
        blocks.append(data)
    need(max(sizes) == limit, "wrong ZIP1 maximum stored chunk extent")
    return b"".join(blocks), n


def unpack_page(raw):
    need(type(raw) is bytes and 46 <= len(raw) <= 65535, "decoded page extent is invalid")
    tabs = tuple(unpack_from("<HH", raw, 4*i) for i in range(11))
    position = [at for at,_ in tabs] + [len(raw)]
    need(position[0] == 46 and position == sorted(position), "decoded page directory offsets drift")
    data = {}
    for i,(_,n) in enumerate(tabs):
        b = raw[position[i]:position[i+1]]
        need(bool(n) == bool(b), "decoded rows and byte bounds disagree")
        data[i] = (n,b)
    return data


def rows(page, role, width):
    n, data = page[role]
    need(len(data) == n * width, "unexpected decoded section width")
    return [data[i:i+width] for i in range(0,len(data),width)]


def corner_streets(pages, key):
    p, ix = divmod(key, 4096)
    need(p in pages, "IL head refers to foreign parcel")
    data = unpack_page(pages[p])
    h, e, named = rows(data, 4, 10), rows(data, 5, 14), rows(data, 7, 7)
    need(ix < len(h), "IL head is not a physical S4")
    labels = {}
    for row in named:
        j, kind, rd = unpack_from("<HBI", row)
        need(kind == 0 and j < len(e) and j not in labels, "ambiguous S7 street key")
        labels[j] = rd
    deg = h[ix][0] & 15
    need(1 <= deg <= 4, "not a typed local corner head")
    all_rd = set()
    for s in range(deg):
        j, = unpack_from("<H", h[ix], 2 + 2*s)
        side = ((h[ix][0] >> 4) >> s) & 1
        need(j in labels and unpack_from("<H", e[j], 6 + 2*side)[0] == ix, "S4/S5 typed arm mismatch")
        all_rd.add(labels[j])
    return all_rd


def text_field(s):
    b, sep, tail = s.partition(b"\0")
    need(not sep or not any(tail), "garbage after fixed label terminator")
    return b.decode("ascii")


def corner_members(artifacts, receipt):
    pages = {p: artifacts[f"PARCEL-{p}.NON_DRIVABLE.page"] for p in GRAPH_PARCELS}
    graph = sha(pretty([[p, sha(b)] for p,b in pages.items()]))
    need(graph == receipt["fictional_graph_sha256"] and receipt["source_is_fictional"] is True,
         "physical corner parcels do not match graph identity")
    prefix = None
    logical = {}
    counts = {}
    for role, n in CORNERS.items():
        raw = artifacts[n]
        b, chunks = (raw, 0) if role == "RD" else zip1(raw)
        need(len(b) > 94 and b.startswith(b"NON-DRIVABLE\0") and b[32:47] == ("G" + graph[:13]).encode() + b"\0",
             "not an authored graph-scoped header")
        if prefix is None:
            prefix = b[:84]
        need(prefix == b[:84] and sha(prefix) == receipt["common_not_oem_sha256"], "mixed authored label revision")
        kind, count, extent = unpack_from("<HII", b, 84)
        need(kind == CORNER_KINDS[role] and 0 < count < 100
             and extent == (len(b) if role in ("RD","TYP") else len(b)-94), "typed file extent mismatch")
        expected = {"count": count, "logical_bytes": len(b), "logical_sha256": sha(b),
                    "physical_bytes": len(raw), "type": kind, "zip1_pages": chunks}
        need(receipt["resources"][role] == expected, "actual authored typed member differs")
        logical[role] = b[94:]
        counts[role] = count
    names = {}
    need(len(logical["RD"]) == counts["RD"] * 60 and len(logical["TYP"]) == counts["TYP"] * 54,
         "incomplete RD or TYP arrays")
    for i in range(counts["RD"]):
        row = logical["RD"][i*60:(i+1)*60]
        j, = unpack_from("<H", row, 5)
        need(j < counts["TYP"], "foreign TYP name reference")
        stem = text_field(row[24:])
        suffix = text_field(logical["TYP"][j*54+13:(j+1)*54])
        names[i] = ((stem + " " + suffix) if suffix else stem)[:45]
    owners = counts["IOF"]
    io, il = logical["IOF"], logical["IL"]
    need(owners == counts["RD"] and len(io) == 6*owners, "explicit IOF owner extent drift")
    listed = {}
    i = 0
    for owner in range(owners):
        pointer, n = unpack_from("<IH", io, owner*6)
        need(pointer == i + 94 and 2 <= n < min(96, owners), "wrong explicit IOF pointer/count")
        found = []
        for q in range(n):
            end = il.find(b"\0", i+11, i+57)
            need(end > i+11 and il[i+8:i+11] == bytes(3), "misbounded IL record")
            target, key = unpack_from("<II", il, i)
            need(target < owners and target != owner and all(r[0] != target for r in found),
                 "invalid or duplicate directed corner")
            label = il[i+11:end].decode("ascii")
            need(label == names[target] and {owner,target} <= corner_streets(pages,key),
                 "IL row does not bind to exact RD/TYP and typed S4")
            found.append([target,key,label])
            i = end + 1
        listed[str(owner)] = found
    need(i == len(il) and sum(map(len,listed.values())) == counts["IL"], "unconsumed IL or wrong item count")
    need(listed == receipt["independently_decoded_lists"], "actual direction or evidenced head differs")
    by = {(int(o), t): h for o,lst in listed.items() for t,h,_ in lst}
    need((0,2) in by and (2,0) not in by and by[0,1] != by[1,0], "lost asymmetry or direction")
    return {"fictional_graph_sha256": graph, "typed_member_count": len(counts),
            "explicit_owner_lists": listed, "rows": counts["IL"],
            "page_sha256": {str(p): sha(q) for p,q in pages.items()},
            "native_file_open": False, "original_prefix_copied": False, "usable_for_navigation": False}


def points(page, role):
    n,b = page[role]
    k,signs = page[role+1]
    if n == 0:
        need(k == 0, "tag without local point")
        return []
    need(len(b) == 10 + 4*(n-1) and len(signs) == 3*k, "typed packed coordinate or tag extent")
    following,x,y = unpack_from("<Hii",b)
    need(following == n-1, "wrong coordinate run length")
    tags = {}
    for i in range(k):
        j, tag = unpack_from("<Hb", signs, 3*i)
        need(j < n and tag != 0 and j not in tags, "bad signed coordinate tag")
        tags[j] = tag
    result = [(x,y,tags.get(0,0))]
    for at in range(10, len(b), 4):
        dx,dy = unpack_from("<hh" if role == 2 else "<Hh", b, at)
        x,y = x+dx,y+dy
        result.append((x,y,tags.get(len(result),0)))
    need(len(set(result)) == len(result), "ambiguous full typed point")
    return result


def seam_page(raw, part):
    p = unpack_page(raw)
    need(not any(p[i][0] for i in range(6,11)), "outside the straight fictional independently decoded dialect")
    l, f = points(p,0), points(p,2)
    h, e = rows(p,4,10), rows(p,5,14)
    paired = {}
    incidence = {}
    need(len(h) == len(l), "one narrow S4 for each local point")
    for i,head in enumerate(h):
        n = head[0] & 15
        need(1 <= n <= 4 and head[1] == 0 and not head[0] >> (4+n), "not a standalone narrow S4")
        for s in range(n):
            edge, = unpack_from("<H", head, 2+2*s)
            side = (head[0] >> (4+s)) & 1
            need(edge < len(e) and (edge,side) not in incidence, "ambiguous physical typed arm")
            incidence[edge,side] = i
    expect = {}
    used = set()
    for i,edge in enumerate(e):
        flags, opaque, ma, mb, left, right, length = unpack_from("<HHBBHHI",edge)
        need(opaque == 0 and flags & 0xC000 == 0 and flags & 0x3000 != 0x3000 and 0 < length < 65536,
             "unsupported straight typed edge")
        ends = []
        far = None
        for s,o,m in ((0,left,ma),(1,right,mb)):
            b = bool(flags & (0x1000<<s))
            src = f if b else l
            need(o < len(src), "typed edge references missing point")
            ends.append(src[o])
            if b:
                need(m == 255, "unsupported foreign mask was given a meaning")
                far = s,o
                used.add(o)
            else:
                expect[i,s] = o
        if far is not None:
            side, foreign_ordinal = far
            local, = (t for t in (0,1) if t != side)
            index = (left,right)[local]
            paired[i] = (flags & ~0x3000, length, tuple(ends),
                         {"parcel":part, "edge":i, "local_side":local, "local_head":index,
                          "foreign_ordinal":foreign_ordinal})
    need(expect == incidence and used == set(range(len(f))), "unbound local S4 or foreign point identity")
    return paired


def seam_members(a,b,desc):
    need(desc["schema"] == "omega015-author-seam-binding-v1" and desc["parcel_ids"] == {"A":3,"B":9}
         and desc["live_provider_resolved"] is False and desc["author_H26_modified"] is False,
         "seam schema or scope differs")
    actual_hash = {"A":sha(a),"B":sha(b)}
    need(desc["page_sha256"] == actual_hash and actual_hash["A"] != actual_hash["B"], "stale seam page hash")
    left,right = seam_page(a,3),seam_page(b,9)
    matches = {}
    def xy(t):
        return tuple(n[:2] for n in t)
    for i,(c,n,xyzt,r) in left.items():
        positions = [d for d in right.values() if d[0] == c and d[1] == n and xy(d[2]) == xy(xyzt)
                     and d[3]["local_side"] != r["local_side"]]
        exact = [d for d in positions if d[2] == xyzt]
        need(len(exact) == 1 and len(positions) > 1, "no unique fully typed seam or omitted XY negative")
        matches[i] = (r,exact[0][3],[[*z] for z in xyzt],n,len(positions))
    need(len(left) == len(right) == len(desc["reciprocals"]) == len({r[1]["edge"] for r in matches.values()}),
         "reciprocal typed copies not bijective")
    matched = set()
    for row in desc["reciprocals"]:
        i = row["A"]["edge"]
        need(i in matches and i not in matched and matches[i] ==
             (row["A"], row["B"], row["ordered_endpoints"], row["length"], row["xy_only_matching_candidates"]),
             "receipt does not describe actual exact typed seam bytes")
        matched.add(i)
    return {"fictional_graph_sha256":desc["graph_sha256"], "page_sha256":actual_hash,
            "seam_pairs":desc["reciprocals"], "live_provider_resolved":False, "road_permission_proven":False}
