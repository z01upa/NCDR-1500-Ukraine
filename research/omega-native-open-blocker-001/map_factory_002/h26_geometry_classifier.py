#!/usr/bin/env python3
"""Independent, read-only geometry classifier for the pinned, disabled H26 MP0.

No factory writer and no byte injection. The H6 switch is a labelled old control,
never a fallback. Without exact source + crosswalk the analysis is wire-only.
"""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import dataclass
from decimal import Decimal, ROUND_FLOOR, localcontext
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import Struct, unpack_from
from xml.etree import ElementTree as ET
import zipfile
import zlib

H26_COMMIT = "0be0e2a960e89cdad8c0faa69f3219079fdc942f"
H26 = {
    "mp0": "824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642",
    "source": "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741",
    "crosswalk": "1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7",
    "crosswalk_records": "ddc59a1ba63f0ae949e542567f1866fb32e7d113fcacaa1f8df24869520b739d",
}
H26_COUNTS = {
    "catalogue_parcels": 82, "source_heads": 106061, "physical_s5": 116090,
    "physical_s7": 44204, "logical_s5": 114653, "reciprocal_pairs": 1437,
}
PUBLIC_KOSMICHNA = {
    "mp0": "1ab329df5445cfc69f2a069f141d0f633c73028ab67eb89d7ffe9268961ad672",
    "source": "449d190e21106bb4521faeee3c21f88fb68e0dd0edbe88738e405d54c8d2b656",
    "manifest": "fe88d0ead73c6902a378115b3af7e519ca7e8102fe0cb65060ba40f7442c2964",
    "pre_metric_baseline": "fe2006c056adb252166116800f22674c4e4912aa76af774e0648041d6b92b6ce",
}
H6_ZIP = "b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c"
H6_MP0 = "87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"
H6_MEMBER = "KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab"
HEADER = b"(*$SIEMENS&^)NO_GO"
CATALOG = Struct("<4iIHH")
EDGE = Struct("<HIHHI")
RUN = Struct("<Hii")
S7 = Struct("<HBI")
X_BOUNDS = 18000000
Y_BOUNDS = 9000000
SHAPE = 0x8000
LOCALITY = 0x3000
MIN_ORIGINAL_WORD, MAX_ORIGINAL_WORD = 4, 812459
MAX_ORIGINAL_DX, MAX_ORIGINAL_DY = 373771, 158907
SIGNED_MAX = (1 << 31) - 1
PI = Decimal("3.141592653589793238462643383279502884197169399375105820974944592307816406286")
HALF = Decimal("0.5")
TIE_GUARD = Decimal("1e-40")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return sha256(data).hexdigest()


def compact(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def strict_json(raw):
    def distinct(pairs):
        out = dict(pairs)
        need(len(out) == len(pairs), "duplicate JSON field")
        return out

    def nonfinite(value):
        raise ValueError("nonfinite JSON field: " + value)

    return json.loads(raw, object_pairs_hook=distinct, parse_constant=nonfinite)


def le16(data, where):
    return unpack_from("<H", data, where)[0]


def le32(data, where):
    return unpack_from("<I", data, where)[0]


@dataclass(frozen=True)
class PhysicalEdge:
    flags: int
    opaque: int
    slots: tuple
    word: int
    points: tuple
    rd: int | None


@dataclass
class Parcel:
    local: list
    remote: list
    heads: dict
    edges: list
    box: tuple
    logical_bytes: int
    stored_bytes: int
    raw: bytes


def decode_runs(raw, count, external):
    """The external S2 coordinate deltas are both signed; local S0 X is not."""
    cursor = 0
    points = []
    stepper = Struct("<hh" if external else "<Hh")
    while cursor < len(raw):
        need(cursor + RUN.size <= len(raw), "truncated coordinate run")
        n, x, y = RUN.unpack_from(raw, cursor)
        cursor += RUN.size
        stop = cursor + n * stepper.size
        need(stop <= len(raw) and len(points) + n + 1 <= count, "coordinate run exceeds extent")
        points.append((x, y))
        for dx, dy in stepper.iter_unpack(raw[cursor:stop]):
            x += dx
            y += dy
            points.append((x, y))
        cursor = stop
    need(len(points) == count, "coordinate run count mismatch")
    need(external or all(a[0] <= b[0] for a, b in zip(points, points[1:])), "unsorted S0 heads")
    return points


def decode_logical(raw, box, stored_bytes):
    need(46 <= len(raw) <= 65535, "MP0 raw parcel size")
    index = list(Struct("<HH").iter_unpack(raw[:44]))
    offsets, counts = zip(*index, strict=True)
    need(offsets[0] == 46 and tuple(sorted(offsets)) == offsets and
         offsets[10] + le16(raw, 44) == len(raw), "MP0 logical section extents")
    sections = [raw[a:b] for a, b in zip(offsets, (*offsets[1:], len(raw)), strict=True)]
    for i, (label, stride) in {1: ("S1", 3), 3: ("S3", 3), 4: ("S4", 10),
                                5: ("S5", EDGE.size), 7: ("S7", S7.size)}.items():
        need(len(sections[i]) == counts[i] * stride, label + " stride/count")
    local = decode_runs(sections[0], counts[0], False)
    remote = decode_runs(sections[2], counts[2], True)
    need(local and len(local) == counts[4], "empty or inconsistent S0/S4 domain")
    for tag_section, domain in ((1, local), (3, remote)):
        need(all(i < len(domain) for i, _ in Struct("<HB").iter_unpack(sections[tag_section])),
             "S1/S3 tag outside endpoint domain")
    xs, ys = zip(*local, strict=True)
    need(box == (min(xs), min(ys), max(xs), max(ys)), "parcel bounds differ from S0")
    need(counts[5] <= 4096, "S5 ordinal exceeds 12-bit laboratory parcel model")
    heads = {}
    q = 0
    s4 = sections[4]
    while q < counts[4]:
        p = q * 10
        degree = s4[p] & 15
        need(1 <= degree <= 7, "S4 degree out of domain")
        long_record = degree >= 5
        width = 20 if long_record else 10
        head = p + (4 if long_record else 2)
        need(p + width <= len(s4), "truncated S4 continuation")
        refs = tuple(le16(s4, head + w*2) for w in range(degree))
        need(all(e < counts[5] for e in refs), "S4 S5 ordinal out of bounds")
        mask = s4[p+1] if long_record else s4[p] >> 4
        heads[q] = Counter((e, (mask >> lane) & 1) for lane, e in enumerate(refs))
        q += width // 10
    named = {}
    prev = -1
    for edge, tag, rd in S7.iter_unpack(sections[7]):
        need(prev < edge < counts[5] and tag == 0 and rd < 2976, "S7 bad ordinal, order, or tag")
        named[edge] = rd
        prev = edge

    s10 = sections[10]
    nshape = counts[10]
    if not nshape:
        need(not s10, "unowned S10 bytes")
        shape_ix = ()
    else:
        total = 2 * (nshape + 1)
        need(len(s10) >= total, "short S10 offset catalogue")
        shape_ix = unpack_from("<" + "H" * (nshape+1), s10)
        need(shape_ix[0] == total and shape_ix[-1] == len(s10) and
             all(b >= a and (b-a) % 4 == 0 for a, b in zip(shape_ix, shape_ix[1:])),
             "S10 offset catalogue extent")

    actual = {k: Counter() for k in heads}
    edges = []
    cursor = 0
    for e, (flags, opaque, u, v, word) in enumerate(EDGE.iter_unpack(sections[5])):
        foreign = tuple(bool(flags & mask) for mask in (0x1000, 0x2000))
        endpoints = []
        for side, (f, k) in enumerate(zip(foreign, (u, v), strict=True)):
            if f:
                need(k < len(remote), "S5 external S2 ordinal out of bounds")
                endpoints.append(remote[k])
            else:
                need(k in heads, "S5 local S4 endpoint is not a head")
                actual[k][e, side] += 1
                endpoints.append(local[k])
        points = [endpoints[0]]
        if flags & SHAPE:
            need(cursor < nshape, "flagged S5 without its S10 entry")
            a, b = shape_ix[cursor:cursor+2]
            for dx, dy in Struct("<hh").iter_unpack(s10[a:b]):
                x, y = points[-1]
                points.append((x+dx, y+dy))
            cursor += 1
        points.append(endpoints[1])
        edges.append(PhysicalEdge(flags, opaque, (u, v), word, tuple(points), named.get(e)))
    need(cursor == nshape, "unowned S10 entry")
    need(actual == heads, "S4 directed incidence differs from S5")
    return Parcel(local, remote, heads, edges, box, len(raw), stored_bytes, raw)


def read_mp0(blob):
    need(len(blob) >= 114 and blob[:len(HEADER)] == HEADER and
         blob[len(HEADER):86] == bytes(86-len(HEADER)), "not a frozen disabled laboratory MP0")
    n = le32(blob, 86)
    start = 114 + n * 28
    need(0 < n <= 128 and le16(blob, 112) == n and start < len(blob), "MP0 container catalogue count")
    need(blob[114+n*CATALOG.size:start] == bytes(n*4), "nonzero MP0 catalogue tail")
    declaration = le32(blob,90)
    need(declaration in (0,len(blob)-start), "inconsistent declared physical payload extent")
    rows = list(CATALOG.iter_unpack(blob[114:114+n*CATALOG.size]))
    previous = start
    for *_, where, raw, stored in sorted(rows, key=lambda row: row[4]):
        need(where == previous and 46 <= raw <= 65535 and 0 < stored <= raw and
             where + stored <= len(blob), "MP0 parcel physical extent/overlap")
        previous = where + stored
    need(previous == len(blob), "trailing or missing physical MP0 bytes")
    boxes = []
    parcels = []
    for w, s, e, n_, where, raw, stored in rows:
        piece = blob[where:where+stored]
        if stored < raw:
            stream = zlib.decompressobj()
            piece = stream.decompress(piece, raw+1)
            need(stream.eof and not stream.unconsumed_tail and not stream.unused_data and
                 len(piece) == raw, "invalid compressed parcel or extent")
        box = (w,s,e,n_)
        need(all(max(w,l)>min(e,r) or max(s,b)>min(n_,t) for l,b,r,t in boxes),
             "overlapping laboratory S0 parcel boxes")
        boxes.append(box)
        parcels.append(decode_logical(piece, box, stored))
    envelope = (min(b[0] for b in boxes), min(b[1] for b in boxes),
                max(b[2] for b in boxes), max(b[3] for b in boxes))
    need(unpack_from("<4i", blob, 94) == envelope, "root X/Y envelope mismatch")
    return parcels


def family(e):
    if not (e.flags & SHAPE):
        return "straight" if e.points[0] != e.points[-1] else "coincident_straight"
    if len(e.points) == 2:
        return "s10_empty_entry"
    if e.points[0] != e.points[-1]:
        return "s10_open_polyline"
    return "s10_closed_polyline" if len(set(e.points)) > 1 else "s10_all_coincident"


@lru_cache(maxsize=65536)
def scale(mid):
    """Independently evaluate cosine via Decimal Taylor; no machine libm rounding."""
    with localcontext(prec=65):
        rad = PI / Decimal(18000000)
        a = Decimal(mid)*rad
        aa, term, total = -(a*a), Decimal(1), Decimal(1)
        k = 0
        while abs(term) >= Decimal("1e-69"):
            k += 1
            term = term*aa / Decimal((2*k-1)*(2*k))
            total += term
        unit = rad * Decimal(3937)/Decimal(1200)
        return unit*Decimal("6378137.0")*total, unit*Decimal("6356752.3")


def candidate(e):
    """Return (value, margin, tier); curves and unresolved geometry have no value."""
    fam = family(e)
    if fam != "straight":
        return None, None, fam
    (x1,y1),(x2,y2) = e.points
    dx, dy = abs(x1-x2), abs(y1-y2)
    if not (max(abs(x1),abs(x2)) <= X_BOUNDS and 0 <= y1 <= Y_BOUNDS and
            0 <= y2 <= Y_BOUNDS and dx <= X_BOUNDS):
        return None, None, "unsupported_coordinate_domain"
    with localcontext(prec=65):
        east, north = scale((y1+y2)//2)
        g = ((east*dx)**2 + (north*dy)**2).sqrt()
        word = int((g+HALF).to_integral_value(rounding=ROUND_FLOOR))
        margin = abs((g - g.to_integral_value(rounding=ROUND_FLOOR)) - HALF)
        if margin < TIE_GUARD:
            return None, margin, "unresolved_rounding_boundary"
    if not 0 < word <= SIGNED_MAX:
        return None, margin, "nonpositive_or_signed_consumer_overflow"
    if word in (2,3):
        return word, margin, "short_local_reader_only"
    if (MIN_ORIGINAL_WORD <= word <= MAX_ORIGINAL_WORD and
            dx <= MAX_ORIGINAL_DX and dy <= MAX_ORIGINAL_DY):
        return word, margin, "straight_observed_original_envelope"
    return word, margin, "straight_outside_observed_original_envelope"


def wire_heads(parcels):
    by_xy = defaultdict(list)
    for p, g in enumerate(parcels):
        for k in g.heads:
            by_xy[g.local[k]].append((p,k))
    return by_xy


def resolve(parcels, head_by_xy, p, edge):
    found = []
    for side, mask in enumerate((0x1000,0x2000)):
        if edge.flags & mask:
            a = head_by_xy.get(edge.points[0 if side == 0 else -1], ())
            if len(a) != 1 or a[0][0] == p:
                return None
            found.append(a[0])
        else:
            found.append((p,edge.slots[side]))
    return tuple(found)


def wire_pair_census(parcels, by_xy, metric_words):
    """Group by directed heads, nonlocality metadata and shape, never by S5 word."""
    externals = defaultdict(list)
    no_unique_head = two_external = one_external = 0
    for p, g in enumerate(parcels):
        for s5, e in enumerate(g.edges):
            if not (e.flags & LOCALITY):
                continue
            if (e.flags & LOCALITY) == LOCALITY:
                two_external += 1
                continue
            one_external += 1
            headref = resolve(parcels, by_xy, p, e)
            if headref is None:
                no_unique_head += 1
                continue
            key = (headref, e.flags & ~LOCALITY, e.opaque, e.points)
            externals[key].append((p,s5,e))
    success_pairs = multiple = missing = bad_metrics = 0
    structural_pairs = []
    for (headref, _, _, _), items in externals.items():
        if len(items) > 2:
            multiple += len(items)
            continue
        if len(items) != 2 or {p for p,_,_ in items} != {p for p,_ in headref}:
            missing += len(items)
            continue
        (p,i,a),(q,j,b) = items
        if (a.flags & LOCALITY) == (b.flags & LOCALITY):
            missing += 2
            continue
        if a.word != b.word or a.rd != b.rd or metric_words[p,i] != metric_words[q,j]:
            bad_metrics += 2
            continue
        structural_pairs.append(((p,i),(q,j)))
        success_pairs += 1
    need(2*success_pairs + no_unique_head + multiple + missing + bad_metrics == one_external,
         "reciprocal observed count inconsistency")
    return {
        "one_external_end": one_external,
        "two_external_ends": two_external,
        "unresolved_region_or_coordinate_head": no_unique_head,
        "ambiguous_candidate_multiplicity": multiple,
        "missing_complementary_side": missing,
        "copy_payload_word_s7_or_candidate_disagreement": bad_metrics,
        "wire_unique_reciprocal_pairs": success_pairs,
        "confirmed_physical_copies": 2*success_pairs,
        "wire_excess_copies": success_pairs,
        "wire_unresolved_external_records": one_external + two_external - 2*success_pairs,
        "pair_physical_keys_sha256": sha(compact(structural_pairs)),
        "not_source_identity_proof_without_crosswalk": True,
    }


def xml_source(source, nodes, occurrence, *, order_required=True):
    """Extract only selected way/node occurrences and independent Decimal S0 snapping."""
    content_upper = source.upper()
    need(b"<!DOCTYPE" not in content_upper and b"<!ENTITY" not in content_upper, "unexpected XML declaration")
    del content_upper
    events = ET.iterparse(BytesIO(source), events=("start", "end"))
    try:
        _, root = next(events)
    except StopIteration as exc:
        raise ValueError("empty source") from exc
    need(root.tag == "osm", "not an OSM root")
    by_way = defaultdict(dict)
    for (w,i), ab in occurrence.items():
        by_way[w][i] = ab
    seen_way = set()
    snapped = {}
    pos = 1
    for event, el in events:
        if event == "start":
            pos += 1
            continue
        if pos == 2:
            need(el.tag != "remark", "source reports a partial OSM result")
            if el.tag == "way" and int(el.attrib["id"]) in by_way:
                w = int(el.attrib["id"])
                need(w not in seen_way, "duplicate selected OSM way ID")
                way_refs = [int(nd.attrib["ref"]) for nd in el if nd.tag == "nd"]
                for i, ab in by_way[w].items():
                    need(i + 1 < len(way_refs), "source way ordinal exceeds node pair extent")
                    pair = tuple(way_refs[i:i+2])
                    if not order_required:
                        pair = tuple(sorted(pair))
                    need(pair == ab, "source way ordinal is not the bound consecutive OSM pair")
                seen_way.add(w)
            if el.tag == "node" and int(el.attrib["id"]) in nodes:
                node = int(el.attrib["id"])
                lon, lat = (Decimal(el.attrib[k]) for k in ("lon","lat"))
                need(node not in snapped and lon.is_finite() and lat.is_finite() and
                     abs(lon)<=180 and abs(lat)<=90, "invalid or repeated OSM node")
                snapped[node] = (round(lon*Decimal(100000)), round(lat*Decimal(100000)))
            root.remove(el)
        pos -= 1
    need(seen_way == set(by_way) and set(snapped) == nodes, "missing selected source ways or nodes")
    return snapped


def source_binding(parcels, source, crosswalk, mp0_bytes, tiers, values, *, pins=H26):
    c = strict_json(crosswalk)
    s, rows = c["summary"], c["records"]
    need(s.get("schema") == "mp0-physical-crosswalk-v1" and s.get("release") == "NO_GO" and
         s.get("address_inference") is False and s.get("source_sha256") == pins["source"] == sha(source) and
         sha(crosswalk) == pins["crosswalk"] and s.get("mp0_sha256") == pins["mp0"] == sha(mp0_bytes) and
         s.get("records_sha256") == pins["crosswalk_records"] == sha(compact(rows)), "crosswalk digest/source/graph mismatch")
    occurrence = {}
    by_node = {}
    by_head = {}
    foreign_xy = set()
    track = set()
    proof_tiers = Counter()
    pairs = 0
    n_named = 0
    short_logical = Counter()

    def point(h):
        p,k = h
        need(type(p) is type(k) is int and 0 <= p < len(parcels) and k in parcels[p].heads,
             "source maps to an absent or continuation S4 slot")
        return parcels[p].local[k]

    for row in rows:
        w, i, a, b, forward, h0, h1, copies = row
        need(all(type(x) is int for x in (w,i,a,b)) and min(w,a,b)>0 and a!=b and i>=0 and
             type(forward) is bool and forward == (a<b) and (w,i) not in occurrence,
             "invalid or duplicate source way pair")
        occurrence[w,i] = (a,b)
        heads = (tuple(h0),tuple(h1))
        node_ids = (a,b) if forward else (b,a)
        for node, head in zip(node_ids, heads, strict=True):
            point(head)
            need(by_node.setdefault(node, head) == head and by_head.setdefault(head,node) == node,
                 "OSM node / S4 head alias or movement")
        home = {p for p,_ in heads}
        need(len(copies) == len(home) and {piece[0] for piece in copies} == home,
             "source occurrence missing its physical copies")
        shape = []
        payload = set()
        for p,e,b0,b1 in copies:
            need(type(p) is type(e) is int and p in home and 0 <= e < len(parcels[p].edges) and
                 (p,e) not in track, "invalid/repeated physical S5 identity")
            track.add((p,e))
            raw = parcels[p].edges[e]
            for side, ((foreign, slot),head) in enumerate(zip((b0,b1),heads,strict=True)):
                need(type(foreign) is bool and type(slot) is int and slot == raw.slots[side] and
                     foreign == bool(raw.flags & (0x1000 << side)) == (p!=head[0]), "wrong wire S5 endpoint")
                if foreign:
                    xy = raw.points[0 if side==0 else -1]
                    need(xy == point(head), "wrong external S2 coordinate")
                    foreign_xy.add(xy)
                else:
                    need((p,slot) == head, "local wire S4 endpoint identity drift")
            shape.append(raw.points)
            payload.add((raw.flags & ~LOCALITY, raw.word, raw.rd, raw.opaque, values[p,e], tiers[p,e]))
        need(len(set(shape)) == len(payload) == 1, "source copies disagree in shape/metric/S7")
        pair_metric = next(iter(payload))
        proof_tiers[pair_metric[-1]] += 1
        pairs += len(copies) == 2
        n_named += pair_metric[2] is not None
        if pair_metric[-1] == "short_local_reader_only":
            short_logical[pair_metric[-2]] += 1

    need(len(track) == sum(len(g.edges) for g in parcels) == s["physical_s5"] and
         len(by_head) == sum(len(g.heads) for g in parcels) == s["source_heads"] and
         len(rows) == s["logical_edges"] and pairs == s["reciprocal_pairs"],
         "source crosswalk does not cover every graph slot/occurrence")
    snapped = xml_source(source, set(by_node), occurrence)
    need(all(point(by_node[b]) == xy for b,xy in snapped.items()), "source snap does not equal a stored S4 head")
    by_xy = wire_heads(parcels)
    need(all(len(by_xy[xy]) == 1 for xy in foreign_xy), "bound external S2 coordinate is ambiguous on wire")
    return {
        "status": "EXACT_CANONICAL_OSM_AND_H26_CROSSWALK_VERIFIED",
        "logical_s5": len(rows),
        "source_heads": len(by_head),
        "reciprocal_pairs": pairs,
        "named_logical_occurrences": n_named,
        "source_consecutive_pair_occurrences": len(occurrence),
        "logical_candidate_tiers": dict(sorted(proof_tiers.items())),
        "logical_short_words": dict(sorted(short_logical.items())),
    }


def classify(blob, *, source=None, crosswalk=None, profile, pins=H26):
    need(profile in ("H26_PINNED", "H6_ARCHIVE_CONTROL", "SYNTHETIC_UNIT_TEST", "MF002_PUBLIC_KOSMICHNA_CONTROL"), "unknown evidence profile")
    h26 = profile == "H26_PINNED"
    h6 = profile == "H6_ARCHIVE_CONTROL"
    if h26:
        need(sha(blob) == H26["mp0"], "not the exact H26 MP0 byte stream")
    if profile == "MF002_PUBLIC_KOSMICHNA_CONTROL":
        need(sha(blob) == PUBLIC_KOSMICHNA["mp0"] and source is None,
             "not the pinned public Kosmichna control or wrong source mode")
    if h6:
        need(sha(blob) == H6_MP0, "not the exact H6 archived member")
    need((source is None) == (crosswalk is None) and (source is None or not h6),
         "source and crosswalk must be paired; no source claim for H6")
    parcels = read_mp0(blob)
    totals = Counter({
        "catalogue_parcels": len(parcels),
        "physical_s5": sum(len(g.edges) for g in parcels),
        "source_heads": sum(len(g.heads) for g in parcels),
        "physical_s7": sum(edge.rd is not None for g in parcels for edge in g.edges),
    })
    shape_counts = Counter()
    tier_counts = Counter()
    words = {}
    tiers = {}
    candidate_words = []
    candidate_digest_rows = []
    trial_short = Counter()
    nearest = None
    existing_lengths = []
    per_parcel = []
    for p,g in enumerate(parcels):
        pshape, ptier = Counter(), Counter()
        for k,e in enumerate(g.edges):
            l = e.word
            existing_lengths.append(l)
            fam = family(e)
            pshape[fam] += 1
            totals["shape_flag"] += bool(e.flags & SHAPE)
            totals["has_internal_vertices"] += len(e.points) > 2
            totals["xy_closed"] += e.points[0] == e.points[-1]
            totals["closed_positive_geometry"] += fam == "s10_closed_polyline"
            totals["consecutive_equal_vertex"] += any(x == y for x,y in zip(e.points,e.points[1:]))
            totals["stored_s5_zero"] += l == 0
            totals["stored_s5_one"] += l == 1
            totals["stored_s5_gt_u16"] += l > 65535
            totals["stored_s5_gt_signed_max"] += l > SIGNED_MAX
            val, margin, tier = candidate(e)
            ptier[tier] += 1
            words[p,k], tiers[p,k] = val,tier
            if tier == "short_local_reader_only":
                trial_short[val] += 1
            if val is not None:
                candidate_words.append(val)
                candidate_digest_rows.append([p,k,val])
                if nearest is None or margin < nearest[0]:
                    nearest = margin,p,k,val
        shape_counts.update(pshape)
        tier_counts.update(ptier)
        per_parcel.append(dict(
            parcel=p, logical_bytes=g.logical_bytes, stored_bytes=g.stored_bytes, physical_s5=len(g.edges),
            shape_families=dict(sorted(pshape.items())), proposal_tiers=dict(sorted(ptier.items())),
        ))
    copies = wire_pair_census(parcels, wire_heads(parcels), words)
    binding = None if source is None else source_binding(parcels,source,crosswalk,blob,tiers,words,pins=pins)
    if h26:
        for key,n in H26_COUNTS.items():
            if key in ("logical_s5","reciprocal_pairs"):
                if binding is not None:
                    need(binding[key] == n, "exact H26 source count drift: " + key)
            else:
                need(totals[key] == n, "exact H26 wire count drift: " + key)
    if h6:
        need(totals["catalogue_parcels"] == 78 and totals["physical_s5"] == 116050 and
             copies["wire_unique_reciprocal_pairs"] == 1397 and not totals["physical_s7"] and
             not totals["shape_flag"], "exact H6 control domain drift")
    need(sum(shape_counts.values()) == sum(tier_counts.values()) == totals["physical_s5"],
         "geometry census did not reconcile physical S5")
    return dict(
        schema="map-factory-002-h26-independent-geometry-classification-v1",
        profile=profile,
        canonical_h26_wire_read=h26,
        canonical_h26_source_bound=h26 and binding is not None,
        release="NO_GO", native_accepted=False, routing_accepted=False,
        writer_called=False, mp0_emitted=False, mp0_sha256=sha(blob),
        measure="rounded-minor decimal S5 straight candidate from MAP FACTORY 001; no OEM curved writer claim",
        counts=dict(sorted(totals.items())),
        topology_on_wire=copies,
        physical_shape_families=dict(sorted(shape_counts.items())),
        physical_candidate_tiers=dict(sorted(tier_counts.items())),
        formula_in_observed_original_envelope_physical=tier_counts["straight_observed_original_envelope"],
        source_bound_formula_in_observed_original_envelope_physical=(
            tier_counts["straight_observed_original_envelope"] if h26 and binding is not None else None),
        short_candidate_word_histogram_physical=dict(sorted(trial_short.items())),
        rounded_candidate_values=dict(
            physical=len(candidate_words), minimum=min(candidate_words, default=None),
            maximum=max(candidate_words, default=None),
            candidate_xyz_emitted=False,
            nearest_half_word_guard="1e-40",
            nearest_nonblocked_half_word_gap=(None if nearest is None else str(nearest[0])),
            nearest_nonblocked_half_word_witness=None if nearest is None else list(nearest[1:]),
            candidate_physical_keys_and_words_sha256=sha(compact(candidate_digest_rows)),
        ),
        original_positive_straight_observed_bounds={
            "min_word": MIN_ORIGINAL_WORD, "max_word": MAX_ORIGINAL_WORD,
            "max_abs_dx": MAX_ORIGINAL_DX, "max_abs_dy": MAX_ORIGINAL_DY,
            "not_a_native_consumer_or_global_geo_limit": True,
        },
        original_lab_s5_words={
            "minimum": min(existing_lengths,default=None), "maximum": max(existing_lengths,default=None),
            "all_ones": totals["stored_s5_one"] == totals["physical_s5"],
        },
        source_crosswalk=binding,
        parcel_rows=per_parcel,
    )


def audit_public_kosmichna(blob, source, manifest, baseline=None):
    """Verify fresh scoped author output, not a reconstruction of H26 or H6."""
    want = PUBLIC_KOSMICHNA
    need(sha(blob) == want["mp0"] and sha(source) == want["source"] and
         sha(manifest) == want["manifest"], "wrong public-control MP0, OSM, or manifest digest")
    d = strict_json(manifest)
    need(d["schema"]=="osm-metric-mp0-disabled-v1" and d["release"]=="NO_GO" and
         d["h26_used"] is False and d["installable"] is False and d["native_accepted"] is False and
         d["addresses_encoded"] is False and d["mp0_sha256"]==want["mp0"] and
         d["source_sha256"]==want["source"] and
         d["baseline_before_metric_sha256"]==want["pre_metric_baseline"],
         "scoped author manifest asserts a different stage")
    g = read_mp0(blob)
    by_xy = wire_heads(g)
    occurrences = {}
    wanted_nodes = set()
    for r in d["records"]:
        w, i = r["way"], r["way_segment"]
        ends = tuple(r["source_nodes"])
        need(type(w) is int and type(i) is int and w>0 and i>=0 and
             len(ends) == 2 and all(type(n) is int for n in ends) and 0 < ends[0] < ends[1] and
             occurrences.setdefault((w,i),ends) == ends, "manifest nonunique geographic source occurrence")
        wanted_nodes.update(ends)
    snapped = xml_source(source, wanted_nodes, occurrences, order_required=False)
    by_keys = {}
    by_occurrence = defaultdict(list)
    s4_to_node = {}
    node_to_s4 = {}
    for r in d["records"]:
        p,i = r["parcel"],r["s5"]
        need(type(p) is type(i) is int and 0 <= p < len(g) and 0 <= i < len(g[p].edges) and
             (p,i) not in by_keys, "manifest absent/repeated physical S5")
        e = g[p].edges[i]
        old = r["length_units"]
        result,_,tier = candidate(e)
        need(type(old) is int and old==e.word==result and
             tier == "straight_observed_original_envelope", "physical S5 does not match independent Decimal projection")
        expected_locality = tuple(bool(e.flags & mask) for mask in (0x1000,0x2000))
        need(len(e.points)==2 and not e.flags & SHAPE and e.rd is None and
             tuple(r["external"]) == expected_locality and
             tuple(map(tuple,r["xy"])) == e.points, "public control wire/manifest mismatch")
        nodes = tuple(r["source_nodes"])
        a,b = (snapped[n] for n in nodes)
        if (a,b) != e.points:
            need((b,a) == e.points, "edge does not match both snapped canonical OSM nodes")
            nodes = nodes[::-1]
        heads = resolve(g,by_xy,p,e)
        need(heads is not None, "unresolved public control S2 reference")
        for k,h in zip(nodes,heads,strict=True):
            need(s4_to_node.setdefault(h,k)==k and node_to_s4.setdefault(k,h)==h, "public source/S4 alias")
        by_keys[p,i] = (e.word,heads,nodes)
        by_occurrence[r["way"],r["way_segment"]].append((p,i))
    nrec = sum(len(parcel.edges) for parcel in g)
    nheads = sum(len(parcel.heads) for parcel in g)
    need(len(by_keys) == nrec == d["record_count"] == 252 and len(g) == d["physical_parcels"] == 13 and
         len(by_occurrence) == d["logical_count"] == 234 and len(s4_to_node) == nheads == 237,
         "manifest coverage does not equal physical and source census")
    reciprocal = 0
    for k,copies in by_occurrence.items():
        need(len(copies) in (1,2), "source occurrence unsupported copy count")
        shared = {by_keys[q] for q in copies}
        need(len(shared)==1, "source reciprocal S5 words, directed heads, or OSM endpoints differ")
        _,heads,_ = next(iter(shared))
        homes = {p for p,_ in heads}
        need({q[0] for q in copies} == homes and len(copies) == len(homes),
             "source occurrence split not one copy per home parcel")
        reciprocal += len(copies)==2
    need(reciprocal == d["reciprocal_pairs"] == 18, "wrong public control reciprocal count")
    metrics = [e.word for parcel in g for e in parcel.edges]
    need(min(metrics) == d["min_length"] == 4 and max(metrics) == d["max_length"] == 608,
         "public source min/max length receipt drift")
    out = classify(blob,profile="MF002_PUBLIC_KOSMICHNA_CONTROL")
    need(out["topology_on_wire"]["wire_unique_reciprocal_pairs"]==reciprocal,
         "manifest and independent structural pairing disagree")
    out["public_osm_source_binding"] = dict(
        records_verified=nrec, logical_occurrences_verified=len(by_occurrence),
        reciprocal_pairs_source_verified=reciprocal, source_heads_verified=nheads,
        candidate_words_match_all_existing_s5=True,
        source_sha256=want["source"], manifest_sha256=want["manifest"],
        scope="selected public fixture occurrences only; not a proof of map completeness",
    )
    if baseline is not None:
        need(sha(baseline)==want["pre_metric_baseline"], "wrong pre-metric public control MP0")
        b = read_mp0(baseline)
        need(len(g)==len(b) and blob[:114]==baseline[:114], "pre-metric header/parcel domain changed")
        nchanged = 0
        for new, old in zip(g,b,strict=True):
            need(new.box==old.box and new.logical_bytes==old.logical_bytes and
                 len(new.edges)==len(old.edges), "pre-metric parcel box/size/edge domain changed")
            start = le16(old.raw,20)
            check = bytearray(new.raw)
            for ordinal,e in enumerate(old.edges):
                need(e.word==1 and new.edges[ordinal].word!=1, "pre-metric control is not a placeholder")
                loc = start+ordinal*EDGE.size+10
                check[loc:loc+4] = old.raw[loc:loc+4]
                nchanged += 1
            need(bytes(check)==old.raw, "decoded bytes outside LE32 S5+10 changed")
        out["independent_pre_metric_parcel_byte_control"] = dict(
            baseline_sha256=want["pre_metric_baseline"], words_changed=nchanged,
            no_decoded_byte_changes_outside_s5_length=True, mp0_header_unchanged=True,
        )
    else:
        out["independent_pre_metric_parcel_byte_control"] = None
    return out


def main():
    p=ArgumentParser(description=__doc__)
    m=p.add_mutually_exclusive_group(required=True)
    m.add_argument("--mp0",type=Path,help="exact disabled H26 MP0; current artifact hash is pinned")
    m.add_argument("--h6-control",type=Path,help="optional old pinned H6 zip; always labelled not H26")
    m.add_argument("--public-kosmichna-control",type=Path,help="fixed new detached MF002 fixture; not H26")
    p.add_argument("--public-manifest",type=Path)
    p.add_argument("--public-baseline",type=Path,help="optional fixed pre-metric fixture for a whole-payload diff")
    p.add_argument("--source",type=Path,help="paired exact H26 canonical OSM, or pinned public extract in public-control mode")
    p.add_argument("--crosswalk",type=Path,help="paired exact H26 final crosswalk")
    a=p.parse_args()
    try:
        if a.public_kosmichna_control is not None:
            need(a.source is not None and a.public_manifest is not None and a.crosswalk is None,
                 "public control requires separate pinned OSM and manifest, not H26 crosswalk")
            output=audit_public_kosmichna(a.public_kosmichna_control.read_bytes(),a.source.read_bytes(),
                                           a.public_manifest.read_bytes(),
                                           None if a.public_baseline is None else a.public_baseline.read_bytes())
            print(json.dumps(output,indent=2,sort_keys=True))
            return
        need(a.public_manifest is None and a.public_baseline is None,
             "public manifest/baseline are not H26 or H6 inputs")
        need((a.source is None)==(a.crosswalk is None), "source and crosswalk must be supplied together")
        if a.h6_control is not None:
            need(a.source is None, "H6 control never supplies H26 source coverage")
            raw=a.h6_control.read_bytes()
            need(sha(raw)==H6_ZIP, "wrong H6 control archive")
            with zipfile.ZipFile(BytesIO(raw)) as z:
                info=z.getinfo(H6_MEMBER)
                need(info.file_size == 1273321, "unexpected pinned H6 member extent")
                out=classify(z.read(info),profile="H6_ARCHIVE_CONTROL")
            out["h6_archive_sha256"] = H6_ZIP
        else:
            out=classify(a.mp0.read_bytes(),source=None if a.source is None else a.source.read_bytes(),
                         crosswalk=None if a.crosswalk is None else a.crosswalk.read_bytes(),profile="H26_PINNED")
        print(json.dumps(out,indent=2,sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, SyntaxError, zipfile.BadZipFile, zlib.error) as exc:
        p.exit(2, "BLOCKED: " + str(exc) + "\n")


if __name__=="__main__":
    main()

