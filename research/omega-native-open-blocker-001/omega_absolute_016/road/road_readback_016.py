#!/usr/bin/env python3
"""Independent bounded wire reader for the OMEGA016 fictional parcel transaction."""
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
import math
import struct

ROW = struct.Struct("<HHBBHHI")
CLASSES = {(4, 0), (5, 3), (7, 1), (10, 0)}


def require(ok, cause):
    if not ok:
        raise ValueError(cause)


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(v):
    return (json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def uint16(raw, at):
    return int.from_bytes(raw[at:at+2], "little")


def coords(body, tags, count, num_tags, external=False):
    result = []
    cur = 0
    while cur < len(body):
        require(cur + 10 <= len(body), "short coordinate block")
        more, x, y = struct.unpack_from("<Hii", body, cur)
        end = cur + 10 + 4 * more
        require(end <= len(body) and len(result) + 1 + more <= count, "bad run extent")
        result.append((x, y))
        for dx, dy in struct.iter_unpack("<hh" if external else "<Hh", body[cur+10:end]):
            x, y = x + dx, y + dy
            result.append((x, y))
        cur = end
    require(len(result) == count and len(tags) == 3*num_tags, "coordinate or tag count differs")
    tag_rows = dict(struct.iter_unpack("<Hb", tags))
    require(len(tag_rows) == num_tags and all(i < count and v for i,v in tag_rows.items()),
            "duplicate, zero or out-of-range signed type")
    return tuple((*xy,tag_rows.get(i,0)) for i,xy in enumerate(result))


@dataclass(frozen=True)
class Page:
    local: tuple
    remote: tuple
    heads: dict
    rows: tuple

    def end(self, eid, side):
        row = self.rows[eid]
        off = bool(row[0] & (0x1000 << side))
        ordinal = row[4+side]
        table = self.remote if off else self.local
        require(ordinal < len(table), "S5 end outside its typed directory")
        return off,ordinal,table[ordinal]


def decode(raw):
    require(type(raw) is bytes and 46 <= len(raw) <= 16_384, "outside fenced decoded-page profile")
    offs = [uint16(raw, i*4) for i in range(11)] + [len(raw)]
    cnt = [uint16(raw, i*4+2) for i in range(11)]
    require(offs[0] == 46 and sorted(offs) == offs and not uint16(raw,44)
            and all(not cnt[i] and offs[i] == offs[i+1] for i in range(6,11)),
            "unsupported directory or nonempty S6–S10")
    payload = [raw[a:b] for a,b in zip(offs,offs[1:])]
    local = coords(payload[0],payload[1],cnt[0],cnt[1])
    remote = coords(payload[2],payload[3],cnt[2],cnt[3],True)
    require(len(set(remote)) == len(remote) and cnt[4] == cnt[0]
            and len(payload[4]) == cnt[4] * 10 and len(payload[5]) == cnt[5] * ROW.size,
            "invalid S4/S5/foreign density")
    heads, rows, hits = {}, tuple(ROW.iter_unpack(payload[5])), Counter()
    head = 0
    while head < cnt[4]:
        at = head * 10
        degree = payload[4][at] & 15
        require(1 <= degree <= 8, "degree outside tested local S4 domain")
        if degree > 4:
            require(head+1 < cnt[4] and local[head+1] == (*local[head][:2],0)
                    and payload[4][at] == degree and uint16(payload[4],at+2) == 0,
                    "invalid S4 continuation")
            slots, side_bits, capacity = at+4, payload[4][at+1], 8
        else:
            require(payload[4][at+1] == 0, "unexpected narrow S4 byte")
            slots, side_bits, capacity = at+2, payload[4][at]>>4, 4
        ords = [uint16(payload[4], slots+2*j) for j in range(capacity)]
        require(not side_bits >> degree and not any(ords[degree:])
                and len(set(ords[:degree])) == degree, "invalid S4 tail or repeated ordinal")
        heads[head] = tuple((e, (side_bits >> i) & 1) for i,e in enumerate(ords[:degree]))
        for i,(e,s) in enumerate(heads[head]):
            require(e < len(rows) and not rows[e][0] & (0x1000 << s)
                    and rows[e][4+s] == head and not rows[e][2+s] >> degree
                    and rows[e][2+s] & (1 << i), "bad local ownership, self bit or mask span")
            hits[e,s] += 1
        head += 1 + int(degree > 4)
    require(len({local[i] for i in heads}) == len(heads), "ambiguous complete head coordinates")
    parsed = Page(local,remote,heads,rows)
    far = set()
    for e,(flags, op, ma, mb, _, _, length) in enumerate(rows):
        require(not (flags & ~0x337f) and flags & 0x0300 and flags & 0x3000 != 0x3000
                and not op and 0 < length < 65536 and ((flags >> 3)&15,flags&7) in CLASSES,
                "unsupported S5 flags or length")
        for s,m in enumerate((ma,mb)):
            foreign, ordinal, _ = parsed.end(e,s)
            require(hits[e,s] == int(not foreign), "local endpoint does not have exactly one owner")
            if foreign:
                require(m == 255, "foreign mask is not the untouched placeholder")
                far.add(ordinal)
    require(far == set(range(len(remote))), "unreferenced foreign point")
    return parsed


def length(a,b):
    mean = (a[1]+b[1])//2
    deg = lambda units: math.radians(units/100_000)
    h = deg(b[0]-a[0])*math.cos(deg(mean))*6378137
    v = deg(b[1]-a[1])*6356752.3
    return math.floor(math.hypot(h,v)/0.3048006096012192+0.5)


def image(pages, source, layout):
    """Recover semantic edges from ordered typed endpoint bytes, never writer offsets."""
    require(set(pages) == set(source["parcels"]) and layout in source["layouts"],"wrong transaction members")
    src_node = {tuple(n[2:5]):n for n in source["nodes"]}
    src_edge = {(a,b,c,r):list(v) for v in source["edges"] for _,a,b,c,r,*_ in (v,)}
    require(len(src_node) == len(source["nodes"]) and len(src_edge) == len(source["edges"]),
            "source itself aliases an exact physical edge")
    out = {p:decode(b) for p,b in pages.items()}
    owners, denied, markers, alias_counts, edge_names, head_names = {},set(),set(),[],{},{}
    for part, page in sorted(out.items()):
        ns, es = {}, {}
        for h in page.heads:
            n = src_node.get(page.local[h])
            require(n is not None and n[1] == part, "local head recovers a different source owner")
            ns[h] = n[0]
        require(set(ns.values()) == {n[0] for n in source["nodes"] if n[1] == part},
                "omitted source head")
        for e,row in enumerate(page.rows):
            ends = tuple(page.end(e,s) for s in (0,1))
            srcs = [src_node.get(t[2]) for t in ends]
            require(all(n is not None and t[0] == (n[1] != part) for t,n in zip(ends,srcs,strict=True)),
                    "foreign/owned endpoint cannot be bound by signed triple")
            f = row[0]
            a,b = srcs
            edge = src_edge.get((a[0],b[0],(f>>3)&15,f&7))
            require(edge is not None and row[-1] == length(ends[0][2],ends[1][2]),
                    "unowned edge or altered straight metric")
            name = edge[0]
            require((name,part) not in owners,"duplicate physical source edge in one parcel")
            es[e] = name
            owner = {"part":part,"parcel":source["parcels"][part],"ordinal":e,
                     "s5_key":source["parcels"][part]<<12|e,"metric":row[-1],"flags":f&~0x3000,
                     "ends":[]}
            for s,(foreign,i,xyz) in enumerate(ends):
                slot = None if foreign else page.heads[i].index((e,s))
                owner["ends"].append({"side":s,"ordinal":i,"slot":slot,"typed_xyz":list(xyz),
                                      "node":srcs[s][0],"foreign":foreign})
                if not f & (0x100 << (1-s)):
                    markers.add((name,s,part))
            owners[name,part] = owner
        want = source["layouts"][layout]
        require(list(es.values()) == want["edge_order"][part], "S5 order belongs to a different revision")
        for h,ars in page.heads.items():
            require([es[e] for e,_ in ars] == want["arm_order"][ns[h]], "S4 order belongs to a different revision")
            for j,(out_e,s) in enumerate(ars):
                for i,(from_e,_) in enumerate(ars):
                    if i != j and page.rows[out_e][2+s] & (1<<i):
                        denied.add((ns[h],es[from_e],es[out_e]))
        edge_names[part],head_names[part] = es,ns
    # Independent matching by observed typed endpoints, not name only and not XY.
    peers = {}
    for (name,p),v in sorted(owners.items()):
        foreign = next((e for e in v["ends"] if e["foreign"]),None)
        if not foreign:
            continue
        target = next(n[1] for n in source["nodes"] if n[0] == foreign["node"])
        semantic = lambda x: (x["metric"],x["flags"],[r["typed_xyz"] for r in x["ends"]])
        wanted = semantic(v)
        choices = [x for (n,pp),x in owners.items() if pp == target and
                   [e["foreign"] for e in v["ends"]] == [not e["foreign"] for e in x["ends"]]]
        exact = [q for q in choices if semantic(q) == wanted]
        require(len(exact) == 1 and exact[0] == owners.get((name,target)),
                "reciprocal typed copy, metric or common marker mismatch")
        # Do not require common flags when demonstrating that an XY/geometry-only
        # lookup is nonunique even if a later policy would filter candidates.
        alias = [q for q in choices if (q["metric"],q["flags"]&~0x300,
                                       [r["typed_xyz"][:2] for r in q["ends"]]) ==
                 (wanted[0],wanted[1]&~0x300,[x[:2] for x in wanted[2]])]
        alias_counts.append((name,p,target,len(alias)))
        peers[p,v["ordinal"]] = target, exact[0]["ordinal"]
    require(all(peers.get(v)==k for k,v in peers.items()),"asymmetric reciprocal lookup")
    return out,owners,denied,markers,edge_names,head_names,alias_counts,peers


def exact_binding(pages, binding):
    expected = {p:digest(v) for p,v in sorted(pages.items())}
    require(binding["page_sha256"] == expected and
            binding["revision_sha256"] == digest(canonical([binding["layout"],
                                                            binding["semantic_sha256"],expected])),
            "stale physical revision")


def semantic_checksum(source):
    rows={k:v for k,v in source.items() if k!="layouts"}
    for k in ("nodes","edges","records"):
        rows[k]=sorted(rows[k],key=canonical)
    return digest(canonical(rows))


def registry_owners(decoded,source):
    occurrences={r[0]:list(r[5:8]) for r in source["edges"]}
    return [{"edge":e,"source_occurrence":occurrences[e],**v}
            for (e,_),v in sorted(decoded[1].items())]


def open_binding(pages, source, binding, expected_revision):
    require(binding["schema"]=="omega016-private-typed-bind-v1" and
            binding["release"]=="BLOCKER 001 / NO_GO" and binding["native_provider"] is False and
            binding["revision_sha256"]==expected_revision and
            binding["semantic_sha256"]==semantic_checksum(source),"wrong transaction scope, source or revision pin")
    exact_binding(pages,binding)
    decoded=image(pages,source,binding["layout"])
    # Raw provenance and physical keys are reconstructed independently, so replacing
    # sidecar ordinals without changing page bytes cannot create a valid handoff.
    require(binding["owners"]==registry_owners(decoded,source),"altered physical sidecar")
    wanted=sorted(((r["original"],r["binding"]) for r in source["records"]),key=canonical)
    seen=sorted(((r["source"],r["binding"]) for r in binding["source_coverage"]),key=canonical)
    require(seen==wanted,"sidecar dropped or changed raw source provenance")
    return decoded


def resolve_peer(pages, source, binding, *, expected_revision, part, s5_key, local_side, far_xyz):
    """Exact offline ownership lookup; not an OEM provider or a traffic permission."""
    require(part in source["parcels"] and type(s5_key) is int and
            s5_key>>12==source["parcels"][part] and type(local_side) is int and local_side in (0,1)
            and type(far_xyz) is tuple and len(far_xyz)==3 and
            all(type(x) is int for x in far_xyz),"invalid local source key or remote typed tuple")
    decoded=open_binding(pages,source,binding,expected_revision)
    _,owners,_,_,enames,_,_,peers=decoded
    ordinal=s5_key&4095
    require((part,ordinal) in peers,"physical key has no exact reciprocal peer")
    own=owners[enames[part][ordinal],part]
    far=own["ends"][1-local_side]
    require(far["foreign"] and tuple(far["typed_xyz"])==far_xyz,"wrong signed foreign tuple or local side")
    p,e=peers[part,ordinal]
    peer=owners[enames[p][e],p]
    return {"revision_sha256":expected_revision,"physical_owner":peer,"receiving_side":1-local_side,
            "live_provider":False,"traffic_permission_proven":False}
