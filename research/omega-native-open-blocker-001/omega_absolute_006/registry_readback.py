#!/usr/bin/env python3
"""Independent offline bytes-to-registry audit. This module never imports the writer."""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
from decimal import Decimal
from xml.etree import ElementTree as ET
from pathlib import Path
import stat
from struct import Struct
import sys
from zipfile import BadZipFile
import zlib

import registry_contract as c
import detached_receipts as extras

MANIFEST = c.MANIFEST
AUDIT_PATH = "receipts/OFFLINE-CHECKS.json"
PDX_NAMES = ("quarantine/PDX-PRIMARY.NON_DRIVABLE.bin", "quarantine/PDX-ROWS.NON_DRIVABLE.bin",
             "receipts/PDX-PRIMARY.json")
PRIVATE_WITNESS = "private/OSM-STRAIGHT-READBACK.NON_DRIVABLE.json"
LOGICAL_PINS = {
    "CL":"e72d4dde0e651eb85d0fe6b5f6408468c043a7a1a91ded3f4f461d94a6773622",
    "CT":"9e2cc79b964b608e3beb01e0a0a81c21a42c835e24a5df952d4512f6d60e3e01",
    "CTY":"4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3",
    "RD":"21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108",
    "RL":"8e4b99e86bafbb0685edcf6b1b6eefc270ee9cae8277873a93900dbf899b9bd7",
    "RT":"c3741dbf8be867e484c1f8b7434a89332248816a54fcb503409f57cc36f45c3e",
}
S5_WORDS = "3ffed9f778a29dd540ccd6e5fb9c6e6a0046a74726de4cfa3e5fd482c0729b47"
FEA_ROW = Struct(">IIH")
FEA_SEG = Struct(">BBHiiiBBiihh")
CL_ROW = Struct("<I36sI")
RD_ROW = Struct("<IIiiii36s")
CLH = Struct("<HII")
FEA_TABLE = Struct(">8i11I")
NO_GO = b"(*$SIEMENS&^)NO_GO"


def num(data, at, width=4, endian="little"):
    c.need(0 <= at <= len(data) - width, "truncated numeric field")
    return int.from_bytes(data[at:at+width], endian)


def exact_zlib(raw, target, cap=65535):
    c.need(0 < len(raw) <= target < cap+1, "compressed span is outside bounded format")
    if len(raw) == target:
        return raw
    d = zlib.decompressobj()
    try:
        out = d.decompress(raw, target + 1)
    except zlib.error as exc:
        raise ValueError("invalid compressed stream") from exc
    c.need(len(out) == target and d.eof and not d.unconsumed_tail and not d.unused_data,
           "wrong exact compressed stream boundary")
    return out


def unzip1(data):
    c.need(data[:4] == b"zip\1" and num(data,4) == 3072, "ZIP1 marker or cadence")
    length = num(data,8)
    c.need(94 <= length <= 4*2**20, "ZIP1 logical extent")
    n = (length+3071)//3072
    offsets = [num(data,16+4*j) for j in range(n+1)]
    c.need(offsets[0] == 20+4*n and offsets[-1] == len(data), "ZIP1 catalogue extent")
    pieces = []
    spans = []
    for j, (a, b) in enumerate(zip(offsets, offsets[1:])):
        want = min(3072, length-3072*j)
        c.need(0 < b-a < want and b <= len(data), "unreviewed ZIP1 page span")
        pieces.append(exact_zlib(data[a:b], want))
        spans.append(b-a)
    c.need(num(data,12) == max(spans), "ZIP1 largest-page mismatch")
    return b"".join(pieces), n


def name_field(b):
    name, sep, rest = b.partition(b"\0")
    c.need(bool(name) and bool(sep) and not any(rest), "unterminated or padded name mismatch")
    return name


def address(repo, files):
    docs = {}
    nzip = 0
    for role, pin in LOGICAL_PINS.items():
        raw, n = (files[role],0) if role == "RD" else unzip1(files[role])
        c.need(c.digest(raw) == pin and len(raw) >= 94, "unexpected logical address baseline: " + role)
        nzip += n
        docs[role] = raw
    cty, cl = docs["CTY"], docs["CL"]
    c.need(CLH.unpack_from(cty,84) == (3,2,450) and CLH.unpack_from(cl,84) == (19,2,182)
           and len(cty) == 450 and len(cl) == 182 and nzip == 98, "wrong paired city layout")
    for i, (city, lab, start) in enumerate(CL_ROW.iter_unpack(cl[94:])):
        p = 94 + 178*i
        lab_full = name_field(cty[p+34:p+110])
        c.need(city == i == num(cty,p) and name_field(lab) == lab_full and
               lab_full == (b"KHARKIV",b"PISOCHYN")[i], "CL/CTY city namespace mismatch")
        c.need(start <= len(docs["RT"])-106, "CL points outside RT root table")
    rd = docs["RD"]
    rds = tuple(RD_ROW.iter_unpack(rd[94:]))
    c.need(CLH.unpack_from(rd,84) == (4,2976,len(rd)) and len(rds) == 2976
           and all(row[0] in (0,1) and row[1] == 0 and row[4] >= 0 and row[5] >= 0 and (row[4] or row[5]) for row in rds),
           "RD city/geometry domain changed")
    independent = c.get_helper(repo, "h22_process/independent_search.py")
    result = independent.run(docs)
    c.need(sum(v["rd_rows"] for v in result["domains"].values()) == len(rds)
           and sum(v["prefixes"] for v in result["domains"].values()) == 30170
           and result["cross_city_equal_names"] == 72 and result["canonical_city_kosmichna"],
           "exact address index no longer follows this graph")
    return docs, rds, {"zip1_pages": nzip, "city_ordinals_checked": 2, "street_keys": len(rds),
                       "prefixes": 30170, "same_label_across_cities": result["cross_city_equal_names"],
                       "host_search_only": True}


def graph(repo, data, old, cross_h26, cross_mf002, rds):
    c.need(c.digest(data) == c.CANDIDATE and c.digest(old) == c.ORIGINAL_MP0 and
           len(old) == len(data) and old[94:] == data[94:] and old[:64] == data[:64] and old[69:] == data[69:]
           and bytes(data[64:69]) == b"4.4.3" and not any(old[64:69])
           and data.startswith(NO_GO) and data[32:64] == bytes(32),
           "unexpected graph candidate outside its metadata-only delta")
    h26, metric = c.strict(cross_h26), c.strict(cross_mf002)
    c.need(c.digest(cross_h26) == c.H26_CROSSWALK and c.digest(cross_mf002) == c.MF002_CROSSWALK,
           "wrong exact crosswalks")
    before, after = h26["summary"], metric["summary"]
    logical = metric["records"]
    c.need(logical == h26["records"] and len(logical) == 114653
           and before["records_sha256"] == after["records_sha256"] == c.LINEAGE == c.digest(c.canonical(logical))
           and before["source_sha256"] == after["source_sha256"] == c.H26_OSM
           and after["mp0_sha256"] == c.ORIGINAL_MP0, "ledger changed beyond graph revision")
    # This independent pinned reader requires the frozen blank +64 format.
    # The bytes it reads after +94 are already compared against the full result.
    p = c.get_helper(repo, "map_factory_002/h26_metric_readback.py").parse_mp0(old, len(rds)).parcels
    used, shapes, source_heads, source_logical, names = set(), Counter(), {}, set(), Counter()
    rd_envelopes = {}
    reciprocal = short = 0
    for row in logical:
        w, j, u, v, order, a, b, copies = row
        c.need((w,j) not in source_logical and len(copies) in (1,2) and type(order) is bool and order == (u<v),
               "duplicate or ambiguous source occurrence")
        source_logical.add((w,j))
        expected = []
        for k, (pi, si) in zip(sorted([u,v]), (a,b), strict=True):
            c.need(si in p[pi].heads and source_heads.setdefault(k, (pi,si)) == (pi,si),
                   "missing/unstable source head")
            expected.append(p[pi].positions[si])
        ids, shorts, lengths, memberships = set(), 0, set(), set()
        for pi, ei, x, y in copies:
            pair = p[pi].edges[ei]
            c.need((pi,ei) not in used and (tuple(x),tuple(y)) == pair.ends, "duplicate or stale S5 position")
            used.add((pi,ei))
            actual = [(p[pi].foreign if f else p[pi].positions)[i] for f,i in pair.ends]
            c.need(actual == expected and pi not in memberships and any(not z[0] for z in pair.ends),
                   "S5 points differ from typed source heads")
            memberships.add(pi)
            owners = {x[0] for x in (a,b)}
            c.need(pi in owners and all((hp[0] != pi) == bool(ref[0])
                                       for hp, ref in zip((a,b),pair.ends,strict=True)),
                   "S5 local/remote head flags disagree with parcel")
            ids.add(p[pi].names.get(ei))
            lengths.add(pair.length)
            shorts += int(pair.length in (2,3))
        c.need(len(ids) == len(lengths) == 1 and len(copies) == len({a[0], b[0]})
               and min(lengths) > 1, "reciprocal S7 or physical metric mismatch")
        rid = next(iter(ids))
        if rid is not None:
            names[rds[rid][0]] += len(copies)
            xs, ys = zip(*expected, strict=True)
            bound = (min(xs),min(ys),max(xs),max(ys))
            if rid in rd_envelopes:
                q = rd_envelopes[rid]
                bound = (min(q[0],bound[0]),min(q[1],bound[1]),max(q[2],bound[2]),max(q[3],bound[3]))
            rd_envelopes[rid] = bound
        short += shorts
        reciprocal += int(len(copies) == 2)
        shapes[tuple(sorted(expected))] += 1
    word_table = [[pi, ei, edge.length] for pi, parcel in enumerate(p) for ei, edge in enumerate(parcel.edges)]
    c.need((len(p),len(used),sum(names.values()),len(source_heads),reciprocal,short) ==
           (82,116090,44204,106061,1437,264) and len(word_table) == len(used)
           and len(set(source_heads.values())) == len(source_heads)
           and len(rd_envelopes) == len(rds) and c.digest(c.canonical(word_table)) == S5_WORDS,
           "incomplete ordered metric/S7/source coverage")
    rd_boxes = [(r[2],r[3],r[2]+r[4],r[3]+r[5]) for r in rds]
    rd_matches = sum(road == rd_envelopes[q] for q, road in enumerate(rd_boxes))
    rd_encloses = sum(all((road[k] <= w if k<2 else road[k] >= w) for k, w in enumerate(rd_envelopes[q]))
                      for q, road in enumerate(rd_boxes))
    c.need(rd_encloses == rd_matches == 2976, "RD origin/delta does not match all typed S7 endpoints")
    return shapes, dict(parcels=82, logical_s5=114653, physical_s5=116090, physical_s7=44204,
                        source_heads=106061, reciprocal_pairs=1437, short_words_2_or_3=264,
                        per_city_physical_s7={str(k):v for k,v in sorted(names.items())},
                        rd_bbox_equals_s7_geometry=rd_matches, rd_bbox_encloses_s7_geometry=rd_encloses,
                        graph_body_sha256=c.digest(data[94:]), metric_words_sha256=S5_WORDS,
                        decoded_source_heads_sha256=c.digest(c.canonical([[node,*p[pi].positions[si]]
                                     for node,(pi,si) in sorted(source_heads.items())])))


def geometry(data, old, graph_shapes):
    c.need(c.digest(data) == c.CANDIDATE_FEA and data[404:] == old[404:]
           and data[:13] == b"(*$SIEMENS&^)" and data[64:66] == b"08"
           and not any(data[13:64]) and not any(data[66:88]), "changed FEA geometry or non-format metadata")
    c.need(num(data,88,endian="big") == 4, "unreviewed FEA descriptor count")
    bodies = []
    keys = []
    position = 404
    max_logical = max_physical = 0
    previous = graph_shapes
    for level in range(4):
        x,y,X,Y,dx,dy,nx,ny,gate,arity,*rest = FEA_TABLE.unpack_from(data, 100+76*level)
        rel = rest[-1]
        c.need(dx > 0 and dy > 0 and nx > 0 and ny > 0 and nx*ny == 3807 and X > x and Y > y
               and 1+(X-x)//dx == nx and 1+(Y-y)//dy == ny and arity == c.FEA_COUNTS[level]
               and gate == 0 and rel == position, "bad FEA grid or unreviewed type gate")
        keys.extend(rest[:arity])
        d = rel + 10*(nx*ny+1)
        table = tuple(FEA_ROW.iter_unpack(data[rel:d]))
        c.need(len(table) == nx*ny+1 and table[0][0] == d and table[-1][1:] == (0,0),
               "bad FEA directory endpoints")
        stage, nonempty, cross = Counter(),0,0
        for cell, ((a,sz,n),(b,_,_)) in enumerate(zip(table,table[1:])):
            c.need(d <= a <= b <= len(data), "FEA physical extent")
            if a == b:
                c.need((sz,n) == (0,0), "FEA invalid empty cell")
                continue
            c.need(n > 0 and sz == n * FEA_SEG.size, "FEA logical record extent")
            max_logical,max_physical = max(max_logical,sz),max(max_physical,b-a)
            payload = exact_zlib(data[a:b],sz,1_000_000)
            nonempty += 1
            for k,flags,sub,points,px,py,mask,label,sx,sy,rx,ry in FEA_SEG.iter_unpack(payload):
                ex,ey = sx+rx,sy+ry
                c.need((k,flags,sub,points,px,py,mask,label) == (20,0,0,2,sx,sy,1,0)
                       and x <= sx <= X and y <= sy <= Y and x <= ex <= X and y <= ey <= Y,
                       "outside held FEA type20 extent")
                ix = lambda a, b: ((b-y)//dy)*nx + (a-x)//dx
                c.need(ix(sx,sy) == cell, "FEA start does not belong to directory cell")
                cross += int(ix(ex,ey) != cell)
                stage[tuple(sorted(((sx,sy),(ex,ey))))] += 1
        c.need(not stage-previous and (level > 0 or stage == graph_shapes),
               "FEA/MP0 or multiresolution geometry cannot be joined")
        bodies.append(dict(level=level, cells=nx*ny, nonempty=nonempty, display_segments=stage.total(),
                           end_in_different_stored_cell=cross, exact_subset_of_parent=True))
        previous = stage
        position = table[-1][0]
    c.need(position == len(data) and (max_logical,max_physical) == (num(data,92,endian="big"),num(data,96,endian="big"))
           and tuple(keys) == c.SCALES, "FEA EOF, maxima or frozen scale words differ")
    return dict(levels=bodies, verified_scale_words=list(keys), files_unchanged_after_descriptors=True,
                full_l0_join_by_undirected_shape_multiplicity=True,
                country_style_or_pixels_observed_here=False)


def inspect_held(repo, resources, old, cross_h26, cross_mf002, source):
    c.need(set(resources) == set(old) == c.HELD
           and all(resources[r] == old[r] for r in c.HELD-{"MP0","FEA"}),
           "wrong retained resource roster or changed address bytes")
    docs, rds, address_report = address(repo, resources)
    shapes, graph_report = graph(repo, resources["MP0"], old["MP0"], cross_h26, cross_mf002, rds)
    c.need(source.get("quantized_source_heads_sha256") == graph_report["decoded_source_heads_sha256"]
           and source.get("osm_source_heads_joined") == graph_report["source_heads"]
           and source.get("osm_occurrences_joined") == graph_report["logical_s5"],
           "source graph coordinates or exact occurrence order disagree with OSM")
    return dict(schema="omega006-frozen-binary-joins-v1", release="NO_GO", feet_or_routes_recomputed=False,
                graph=graph_report, address=address_report,
                fea=geometry(resources["FEA"],old["FEA"],shapes), native_frame=False), docs["CTY"]


LAB_ROAD_CLASSES = frozenset((
    "motorway", "trunk", "primary", "secondary", "tertiary", "residential", "living_street",
    "unclassified", "service", "road", "motorway_link", "trunk_link", "primary_link",
    "secondary_link", "tertiary_link",
))


def straight_source_recount(cfg, raw, witness):
    """Prove completeness of this deliberately limited offline geometry policy."""
    root = ET.fromstring(raw)
    by_source = {int(n.attrib["id"]):(Decimal(n.attrib["lon"]),Decimal(n.attrib["lat"]))
                 for n in root.findall("node")}
    low_x, low_y, hi_x, hi_y = map(Decimal,c.decimal_bbox(cfg["bbox_e7"]))
    selectable, ruled_out = {}, {}
    ignored = 0
    for way in root.findall("way"):
        w = int(way.attrib["id"])
        tagrows = [(x.attrib["k"],x.attrib["v"]) for x in way.findall("tag")]
        tags = dict(tagrows)
        c.need(len(tags) == len(tagrows), "ambiguous repeated way tag")
        if tags.get("highway") not in LAB_ROAD_CLASSES or tags.get("area") == "yes":
            ignored += 1
            continue
        refs = [int(x.attrib["ref"]) for x in way.findall("nd")]
        c.need(len(refs)>=2 and all(k in by_source for k in refs), "missing selected way geometry")
        for q,(a,b) in enumerate(zip(refs,refs[1:])):
            if any(not (low_x<=by_source[n][0]<=hi_x and low_y<=by_source[n][1]<=hi_y) for n in (a,b)):
                ruled_out[w,q]="outside_bbox"
            elif a==b:
                ruled_out[w,q]="self_loop"
            else:
                selectable[w,q]=tuple(sorted((a,b)))
    incidence = Counter(v for p in selectable.values() for v in p)
    qxy = {v:tuple(round(k*100_000) for k in by_source[v]) for v in incidence}
    same_quantized = Counter(qxy.values())
    same_pair = Counter(selectable.values())
    want = {}
    for key,(a,b) in selectable.items():
        if same_pair[a,b]>1:
            ruled_out[key]="parallel"
        elif max(same_quantized[qxy[a]],same_quantized[qxy[b]])>1:
            ruled_out[key]="ambiguous_quantization"
        elif max(incidence[a],incidence[b])>7:
            ruled_out[key]="degree_above_7"
        else:
            want[key]=(a,b)

    got = {}
    rows = witness["records"]
    for r in rows:
        key=(r["way"],r["way_segment"])
        ab=tuple(r["source_nodes"])
        c.need(got.setdefault(key,ab)==ab, "one selected source occurrence has different physical bindings")
    counts = dict(sorted(Counter(ruled_out.values()).items()))
    c.need(got == want and counts == witness["excluded_source_incidence"],
           "metric MP0 did not retain exactly the independently selected source domain")
    return dict(independently_retained=len(want), excluded_by_reason=counts,
                ignored_nonroad_or_area_ways=ignored,
                transit_directions_or_access_not_inferred=True)


def inspect_straight(repo, cfg, raw, mp0, replay):
    c.need(replay["source_bbox"] == c.decimal_bbox(cfg["bbox_e7"]) and replay["requested_parcel_budget"] == cfg["parcel_budget"]
           and replay["no_s10"] is True and replay["release"] == "NO_GO" and replay["native_accepted"] is False
           and replay["addresses_encoded"] is False and replay["drivable"] is False
           and replay["installable"] is False, "straight witness is bound to another configuration or scope")
    # Verify source-to-physical interpolation with separate 65-digit implementation.
    reader = c.get_helper(repo, "map_factory_002/osm_metric_readback.py")
    result = reader.verify(raw, mp0, replay)
    c.need(result["source_sha256"] == cfg["source_sha256"] and result["h26_used"] is False and result["release"] == "NO_GO",
           "not an independent match for the exact configured snapshot")
    return dict(schema="omega006-straight-independent-readback-v1", release="NO_GO",
                bbox_e7=cfg["bbox_e7"], metric_readback=result,
                source_completeness=straight_source_recount(cfg,raw,replay),
                private_witness_sha256=c.digest(c.pretty(replay)),
                access_direction_turns_or_native_route_certified=False)


def inspect_pdx(config, mp0, cty_wire, cty, plan_raw, collected_index, collected_body, proof_raw):
    plan = c.strict(plan_raw)
    mode = config["mode"]
    c.need(c.digest(plan_raw) == config["reviewed_rows_sha256"] and
           type(plan) is list and 0 < len(plan) <= 8192 and mode in (1,2),
           "unreviewed PDX rows or mode")
    n = num(cty,86)
    city = {}
    for i in range(n):
        r = cty[94+178*i:94+178*(i+1)]
        c.need(i == num(r,0), "invalid PDX candidate city ordinal")
        city[i] = (c.digest(r), name_field(r[34:110]))
    groups = []
    last_id = -1
    for row in plan:
        c.need(type(row) is list and len(row) == 3, "unchosen PDX row")
        i, pin, row_hex = row
        c.need(type(i) is int and i in city and i >= last_id and pin == city[i][0], "wrong sorted typed PDX city record")
        c.need(type(row_hex) is str and len(row_hex) <= 4096, "invalid PDX row length")
        w = bytes.fromhex(row_hex)
        first = w.find(b"\0")
        second = w.find(b"\0", first+1)
        third = w.find(b"\0",second+9)
        fourth = w.find(b"\0",third+1)
        c.need(0 <= first < second < third < fourth and len(w) == fourth+21 and
               num(w,second+5,endian="big") == i and w[second+9:third] == city[i][1],
               "PDX row city/label or detached framing mismatch")
        if i != last_id:
            groups.append((i,[]))
        groups[-1][1].append(w)
        last_id = i
    directory = bytearray()
    body = bytearray()
    n = 0
    mark = 0
    first = groups[0][0]
    for q, (i, lines) in enumerate(groups):
        if n == 0:
            first = i
        n += len(lines)
        body += b"".join(lines)
        if mode == 1 or n >= 67 or q == len(groups)-1:
            directory += b"".join(x.to_bytes(4,"big") for x in (first,n,mark))
            mark,n = len(body),0
    c.need(bytes(directory) == collected_index and bytes(body) == collected_body, "PDX grouping or payload readback differs")
    proof_expected = dict(schema="mf005-bound-detached-primary-v1", profile="NON_DRIVABLE",
                          bound_mp0_sha256=c.digest(mp0), physical_cty_sha256=c.digest(cty_wire),
                          cty_sha256=c.digest(cty), input_rows_sha256=c.digest(plan_raw), mode=mode,
                          rows=len(plan), buckets=len(directory)//12, directory_sha256=c.digest(directory),
                          payload_sha256=c.digest(body), native_map_open=False, full_pdx=False, release="NO_GO")
    c.need(proof_expected == c.strict(proof_raw) and c.pretty(proof_expected) == proof_raw,
           "PDX attachment reports a mixed resource or unsupported state")
    return dict(primary_buckets=len(directory)//12, detached_rows=len(plan), full_pdx=False,
                external_wire_content_provenance_verified=False, mode=mode)


def file_inventory(root, expected):
    c.need(stat.S_ISDIR(root.lstat().st_mode), "output root must be a real directory")
    want_dirs = {Path(n).parent for n in expected if Path(n).parent != Path(".")}
    got = {}
    seen = {(root.stat().st_dev,root.stat().st_ino)}
    dirs = set()
    for path in root.rglob("*"):
        st = path.lstat()
        here = path.relative_to(root)
        ident = (st.st_dev,st.st_ino)
        c.need(ident not in seen, "aliased output file or directory")
        seen.add(ident)
        if stat.S_ISDIR(st.st_mode):
            c.need(here in want_dirs, "unlisted output directory")
            dirs.add(here)
        else:
            c.need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and here.as_posix() in expected,
                   "symbolic, hardlinked, unlisted, or nonordinary output file")
            got[here.as_posix()] = c.ordinary(path,c.MAX_OUTPUT)
    c.need(got.keys() == set(expected) and dirs == want_dirs, "missing output artifact")
    return got, seen


def side_inputs(args):
    # Separate reader checks archive and source choices from the CLI itself.
    with c.safe_zip(c.ordinary(args.mf002_zip, 20*2**20, c.MF002)) as z:
        p = "H26-METRIC.NON_DRIVABLE/"
        doc = c.strict(c.member(z,p+"H26-MAP-FACTORY-002-MANIFEST.json",10000,c.MF002_MF))
        c.need(set(doc["resources"]) == c.HELD and doc["exact_source_sha256"] == c.H26_OSM
               and doc["native_accepted"] is False, "not the frozen author input transaction")
        snap = {k:c.member(z,p+row["file"],4*2**20,row["sha256"],row["bytes"])
                for k,row in doc["resources"].items()}
        after = c.member(z,p+"private/FINAL-CROSSWALK.private.json",16*2**20,c.MF002_CROSSWALK)
    with c.safe_zip(c.ordinary(args.h26_zip,32*2**20,c.H26_ARCHIVE)) as z:
        prior = c.member(z,"FINAL-CROSSWALK.private.json",16*2**20,c.H26_CROSSWALK)
        osm = c.member(z,"DUAL-SOURCE.osm",100*2**20,c.H26_OSM,91_132_112)
    return c.osm_intake(osm,c.H26_OSM,source_ledger=c.strict(prior)["records"]), snap, prior, after


def verify(args):
    cfg = c.load_config(args.config)
    roles = c.HELD if cfg["profile"] == c.H26 else {"MP0"}
    local = {c.filenames(k) for k in roles} | {MANIFEST, AUDIT_PATH}
    if cfg["pdx"] is not None:
        local.update(PDX_NAMES)
    if cfg["profile"] == c.STRAIGHT:
        local.add(PRIVATE_WITNESS)
    if args.evidence:
        local.add(extras.PATH)
    observed, ids = file_inventory(args.output, local)
    pair_verified = False
    if args.second is not None:
        other, other_ids = file_inventory(args.second, local)
        c.need(not ids & other_ids and observed == other, "outputs are mixed, nonidentical, or aliases")
        pair_verified = True
    raw_doc = observed.pop(MANIFEST)
    doc = c.strict(raw_doc)
    c.need(raw_doc == c.pretty(doc), "registry serialization changed")
    c.keys(doc, "schema base flags source build_context_sha256 config resource_inventory held_binary_count regional_identity_scope rom_and_native_gate_claims upstream_evidence source_chain artifact_inventory", "output registry")
    c.need(doc["base"] == c.BASE and doc["schema"] == c.MANIFEST_SCHEMA and
           c.pretty(doc["flags"]) == c.pretty(c.FLAGS) and c.pretty(doc["config"]) == c.pretty(cfg)
           and doc["regional_identity_scope"] == "LAB_ONLY_NOT_OEM_TOKEN" and not doc["rom_and_native_gate_claims"]
           and type(doc["rom_and_native_gate_claims"]) is list and type(doc["held_binary_count"]) is int
           and doc["held_binary_count"] == len(roles),
           "release claim or build profile changed")
    c.need(c.pretty(doc["artifact_inventory"]) == c.pretty({k:c.receipt_ref(k,v) for k,v in observed.items()}),
           "registry byte identity does not match physical artifacts")
    mp = observed[c.filenames("MP0")]
    binaries = {k:observed[c.filenames(k)] for k in roles}
    if cfg["profile"] == c.H26:
        c.need(args.osm is None and args.mf002_zip is not None and args.h26_zip is not None and
               (cfg["pdx"] is None) == (args.pdx_rows is None), "wrong readback inputs for H26")
        source, old, cross_h26, cross_mf002 = side_inputs(args)
        report, cty = inspect_held(args.repo,binaries,old,cross_h26,cross_mf002,source)
        if cfg["pdx"] is not None:
            report["detached_pdx"] = inspect_pdx(cfg["pdx"],mp,binaries["CTY"],cty,
                c.ordinary(args.pdx_rows,2*2**20,cfg["pdx"]["reviewed_rows_sha256"]),
                *(observed[k] for k in PDX_NAMES))
        chain = dict(h26_archive_sha256=c.H26_ARCHIVE, h26_crosswalk_sha256=c.H26_CROSSWALK,
                     mf002_archive_sha256=c.MF002, mf002_crosswalk_sha256=c.MF002_CROSSWALK,
                     mf005_manifest_sha256=c.MF005_MF)
        ev = [{"kind":"upstream_offline_not_live","basename":name,"sha256":pin}
              for name,pin in sorted(c.EVIDENCE_PINS.items())]
        c.ordinary(args.repo/c.ROOT/"omega_absolute_005"/"HELD-TRANSACTION.json",16000,c.MF005_MF)
        for a in ev:
            c.ordinary(args.repo/c.ROOT/"omega_absolute_005"/a["basename"],2*2**20,a["sha256"])
    else:
        c.need(args.osm is not None and not any((args.mf002_zip,args.h26_zip,args.pdx_rows)), "wrong straight readback inputs")
        raw = c.ordinary(args.osm,16*2**20,cfg["source_sha256"])
        source = c.osm_intake(raw,cfg["source_sha256"])
        witness = c.strict(observed[PRIVATE_WITNESS])
        c.need(observed[PRIVATE_WITNESS] == c.pretty(witness), "noncanonical private witness")
        report = inspect_straight(args.repo,cfg,raw,mp,witness)
        chain, ev = dict(external_osm_sha256=cfg["source_sha256"],
                         straight_support_manifest_sha256=c.check_straight_support(args.repo)), []
    c.need(c.pretty(doc["source"]) == c.pretty(source) and doc["source_chain"] == chain and
           doc["upstream_evidence"] == ev and observed[AUDIT_PATH] == c.pretty(report), "wrong source chain, fixture, or readback claim")

    if args.evidence:
        c.need(observed[extras.PATH] == c.pretty(extras.check(args.evidence,binaries,source)),
               "wrong detached evidence packet")
    scope = c.digest(c.canonical(dict(base=c.BASE,config=cfg,source=source,mp0=c.digest(mp))))
    c.need(doc["build_context_sha256"] == scope and set(doc["resource_inventory"]) == set(c.ROLES),
           "wrong context or role namespace")
    for role in c.ROLES:
        row = doc["resource_inventory"][role]
        c.keys(row,"state artifacts observed_links lab_id blocker", "resource "+role)
        state, name, blocker = "absent_not_a_native_requirement_claim", (), "no integrated binary in this build profile"
        identity_file = None
        if role in roles:
            state, name, blocker = "held_complete_binary_not_native", (c.filenames(role),), None
            identity_file = name[0]
        elif role == "PDX" and cfg["pdx"] is not None:
            state, name = "detached_primary_only_full_resource_absent", PDX_NAMES
            blocker = "caller-pinned wire rows; format replay is not address provenance or registration"
            identity_file = PDX_NAMES[2]
        need_id = c.reference(role,c.digest(observed[identity_file]),scope) if name else None
        edges = {}
        if name:
            for d, label in c.JOINS.get(role,{}).items():
                if d in binaries:
                    dsha = c.digest(binaries[d])
                    edges[d] = dict(kind=label,lab_id=c.reference(d,dsha,scope),physical_sha256=dsha)
        c.need((row["state"],row["lab_id"],row["blocker"]) == (state,need_id,blocker)
               and row["artifacts"] == [c.receipt_ref(k,observed[k]) for k in name]
               and row["observed_links"] == edges, "mixed or retyped resource row: " + role)
    return dict(schema="omega006-independent-registry-readback-v1", release="NO_GO", installable=False,
                profile=cfg["profile"], roles_checked=len(c.ROLES), held_binaries=len(roles),
                detached_pdx_primary=cfg["pdx"] is not None, independent_artifacts_checked=len(observed),
                two_distinct_clean_builds_byte_identical=pair_verified,
                registry_sha256=c.digest(raw_doc),
                detached_evidence_sha256=c.digest(observed[extras.PATH]) if args.evidence else None,
                verification=report)


def main():
    p = ArgumentParser(description=__doc__)
    for k in ("repo","config","output","second","mf002-zip","h26-zip","osm","pdx-rows"):
        p.add_argument("--"+k,type=Path,required=k in {"repo","config","output"})
    p.add_argument("--evidence", action="append", default=[], metavar="TYPE=FILE")
    try:
        sys.stdout.buffer.write(c.pretty(verify(p.parse_args())))
    except (OSError, ValueError, KeyError, IndexError, TypeError, BadZipFile) as exc:
        p.exit(2,"BLOCKED (independent readback): " + str(exc) + "\n")


if __name__ == "__main__":
    main()
