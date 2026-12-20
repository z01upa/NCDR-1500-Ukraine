#!/usr/bin/env python3
"""Compile a private searchable OSM address/S4 review index for the exact held H26.

This is a host-side database, not an OEM address file, arrival point or route.
No nearest-edge assignment, house-range synthesis, OEM selector, copied vendor
header, zone string or assumed passage permission is emitted.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import ctypes as c
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from struct import pack, unpack_from
import subprocess
import sys
import tempfile
import unicodedata as ud
import xml.etree.ElementTree as ET
from zipfile import ZipFile

BASE = "8f8da17b0b6a5df0e9b2c189e4860fc991714601"
TREE = Path("research/omega-native-open-blocker-001")
OLD = "omega_absolute_010/address-resources/"
H26 = "a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
SOURCE = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
GRAPH = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
CHAIN = "1290522d49e49c26b34a76b3e8e0d7bd347c3d6164028024ced9e8b50d9749e2"
CAPSULE_RD = "21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108"
CAPSULE_CTY_WIRE = "9ca79b4ecf9405c38b3b022f9e4469b9bfc4aa1f69b4f9c920360cf4a22dd836"
CAPSULE_CTY_LOGICAL = "4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3"
PROJ_PIN = "07eb57a9d798899582e1061eeae4d7cb191f94e39de41b47f85bcbe5c778938c"
PACK_PIN = "77239095364f650e7ddd299291f2eccd7ae0591edffaa4bbbd8a197df1401d16"
GEO_KH = "10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8"
GEO_KH_ORIGINAL_FULL = "61f69da58f4d6be3f6b64cd7ad6395f2b07caa23da729b2066b84f408327efb5"
GEO_PI = "3b30b87c9a9cf9907bd459d6ca1033a5e4f64c8065cfcdec8ddbec533d09023e"
PISO_FILE = Path("research/omega-armageddon/territory/PISOCHYN-OSM-3559942-v35.geojson")
OUT_SUFFIX = ".NON_DRIVABLE.address"
DB = "AUTHOR-ADDRESS.NON_DRIVABLE.sqlite3"
RECEIPT = "AUTHOR-ADDRESS-INDEX-011.json"
APPID = 0x4F313141   # "O11A", host-only
SCHEMA = "omega011-author-address-index-v1"
IDS = (3154746, 3559942)
CITY_INFO = {
    0: (3154746, 82, "Харків", "KHARKIV"),
    1: (3559942, 35, "Пісочин", "PISOCHYN"),
}
NANO = 10_000_000
NUM = re.compile(r"(-?)([0-9]{1,3})(?:\.([0-9]{1,7}))?\Z")
SORTED_TAGS = ("addr:housenumber", "addr:street", "addr:city", "addr:place",
               "addr:unit", "addr:flats", "addr:postcode")
SETTLEMENT_ALIASES = {
    "харків": 0, "kharkiv": 0,
    "пісочин": 1, "pisochyn": 1,
}
STATUSES = frozenset((
    "mapped", "blank_or_control_number", "place_not_street", "missing_street",
    "unsupported_geometry", "out_of_scope_or_boundary_crossing",
    "conflicting_or_unrecognized_declared_city", "no_literal_street_in_domain",
    "ambiguous_literal_street_in_domain",
))


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def pretty(obj):
    return (json.dumps(obj, ensure_ascii=True, sort_keys=True, allow_nan=False,
                       indent=2) + "\n").encode("ascii")


def strict_json(data):
    def pairs(items):
        d = dict(items)
        need(len(d) == len(items), "duplicate JSON key")
        return d

    def constant(_):
        raise ValueError("nonfinite JSON")
    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)


def plain_pin(path, size, digest):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and
             (size is None or s.st_size == size) and 0 < s.st_size < 105 * 2**20,
             "invalid pinned input extent or alias")
        raw = f.read(s.st_size + 1)
        need(len(raw) == s.st_size and sha(raw) == digest, "pinned input changed")
        return raw


def loaded(path, modname, pin):
    raw = plain_pin(path, None, pin)
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader(modname, loader=None))
    sys.modules[modname] = m
    exec(compile(raw, str(path), "exec"), vars(m))
    return m


def helpers(repo):
    rev = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), "rev-parse", "HEAD"],
        text=True, timeout=20).strip()
    need(rev == BASE, "expected a separate exact OMEGA 010 checkout")
    packer = loaded(repo/TREE/OLD/"pdx_pack_010.py", "pdx_pack_010", PACK_PIN)
    projector = loaded(repo/TREE/OLD/"pdx_author_projection_010.py",
                       "omega011_frozen_author_projection", PROJ_PIN)
    return packer, projector


def name_key(raw):
    """Literal NFC/casefold/whitespace; no transliteration or street-type clipping."""
    need(type(raw) is str, "nontext name")
    s = ud.normalize("NFC", " ".join(raw.split()).casefold())
    return s if s and len(s) <= 300 and all(not ud.category(a).startswith("C") for a in s) else None


def number_key(raw):
    """Preserve Cyrillic/Latin, separators, leading zeroes and suffix case."""
    need(type(raw) is str, "nontext house number")
    s = ud.normalize("NFC", raw.strip())
    return s if s and len(s) <= 150 and all(not ud.category(a).startswith("C") for a in s) else None


def e7(s, limit):
    m = NUM.fullmatch(s)
    need(m, "unexpected source coordinate precision")
    sign, whole, frac = m.groups()
    out = int(whole) * NANO + int((frac or "").ljust(7, "0"))
    need(out <= limit*NANO, "source coordinate out of range")
    return -out if sign else out


def lattice(e):
    """Exact tie-to-even from E7 to E5, including negative inputs."""
    q, r = divmod(e, 100)
    return q + (r > 50 or (r == 50 and q % 2 != 0))


@dataclass(frozen=True)
class Claim:
    kind: str
    id: int
    version: int
    refs: tuple[int, ...]
    tags: dict
    building: bool


@dataclass
class OsmData:
    nodes: dict
    ways: dict
    tagged: list
    boundary: dict
    node_hints: dict
    totals: Counter


def source_xml(z, wanted_ways):
    coordinates, ways, claims, boundaries, hints = {}, {}, [], {}, {}
    totals = Counter()
    with z.open("DUAL-SOURCE.osm") as f:
        it = iter(ET.iterparse(f, events=("start","end")))
        _, root = next(it)
        need(root.tag == "osm" and root.get("version") == "0.6", "unexpected source XML root")
        for event,e in it:
            kind = e.tag
            if event != "end" or kind not in ("node", "way", "relation"):
                continue
            totals[kind] += 1
            n, v = (int(e.get(k)) for k in ("id", "version"))
            need(n > 0 and v > 0, "invalid source identity")
            pp = [(t.get("k"), t.get("v")) for t in e.findall("tag")]
            ts = dict(pp)
            need(len(ts) == len(pp), "duplicate OSM tag")
            nodes = tuple(int(t.get("ref")) for t in e.findall("nd"))
            if kind == "node":
                need(n not in coordinates, "duplicate OSM node")
                coordinates[n] = e7(e.get("lon"), 180), e7(e.get("lat"),90)
                if ts.get("entrance") or ts.get("barrier"):
                    hints[n] = (ts.get("entrance"), ts.get("barrier"))
            elif kind == "way":
                need(n not in ways, "duplicate OSM way")
                # Keep full node order for the two boundaries and all versioned
                # edges; untouched other tags are not used for membership.
                ways[n] = (v, nodes, ts.get("name") if n in wanted_ways else None,
                           bool(ts.get("highway")) if n in wanted_ways else None)
            elif n in IDS:
                need(n not in boundaries, "duplicate source boundary")
                boundaries[n] = (
                    v, ts.get("name"), ts.get("boundary"),
                    tuple((m.get("type"), int(m.get("ref")), m.get("role"))
                          for m in e.findall("member")),
                )
            if "addr:housenumber" in ts:
                claims.append(Claim(kind, n, v, nodes,
                                    {k:ts[k] for k in SORTED_TAGS if k in ts},
                                    ts.get("building") not in (None,"","no") and
                                    ts.get("area") != "no"))
            root.remove(e)
    need(totals == {"node":475847,"way":92103,"relation":1447} and
         len(claims) == 72349 and set(boundaries) == set(IDS), "source object scope changed")
    return OsmData(coordinates, ways, claims, boundaries, hints, totals)


def read_h26(path, wanted):
    raw = plain_pin(path, 18_791_506, H26)
    from io import BytesIO
    with ZipFile(BytesIO(raw)) as z:
        names = z.namelist()
        need(len(names) == len(set(names)), "duplicate source archive name")
        info = z.getinfo("DUAL-SOURCE.osm")
        need(info.file_size == 91_132_112, "wrong canonical XML extent")
        with z.open(info) as f:
            need(hashlib.file_digest(f, "sha256").hexdigest() == SOURCE, "wrong canonical XML")
        return source_xml(z,wanted)


def stitch(parts):
    """Keep declared first segment; only unique shared endpoint joins; no geometry snaps."""
    need(parts and all(len(p) >= 2 for p in parts), "short outer way")
    pieces = list(parts)
    ring = list(pieces.pop(0))
    while pieces:
        matches = [(i, p if p[0] == ring[-1] else p[::-1])
                   for i,p in enumerate(pieces) if ring[-1] in (p[0],p[-1])]
        need(len(matches) == 1, "unclosed or ambiguous boundary join")
        i,p = matches[0]
        pieces.pop(i)
        ring.extend(p[1:])
    need(len(ring) >= 4 and ring[0] == ring[-1] and len(set(ring)) == len(ring)-1,
         "not one closed simple source ring")
    return ring


def ring_edges(ring):
    """No rotation or orientation concern; preserve coordinate edge multiplicity."""
    need(len(ring) >= 4 and ring[0] == ring[-1], "not closed coordinate ring")
    return Counter(tuple(sorted((a,b))) for a,b in zip(ring,ring[1:]))


def boundaries(repo,data):
    polys, proof = [], {}
    for owner,(rel,version,name,alias) in CITY_INFO.items():
        v,text,typ,members = data.boundary[rel]
        need((v,text,typ) == (version,name,"administrative"), "different settlement identity")
        parts = [data.ways[n][1] for t,n,r in members if (t,r) == ("way","outer")]
        need(len(parts)==sum(t=="way" for t,_,_ in members) and
             all(t=="way" or (t,r)==("node","label") for t,_,r in members),
             "unexpected settlement members")
        rows = [data.nodes[n] for n in stitch(parts)]
        coords = [[x/NANO,y/NANO] for x,y in rows]
        if owner == 0:
            xs,ys = zip(*coords)
            # Historical audit representation only. The present input is the
            # exact union XML, not an asserted matching /full response.
            control = dict(type="FeatureCollection", features=[
                dict(type="Feature",bbox=[min(xs),min(ys),max(xs),max(ys)],
                     properties=dict(relation=rel,version=str(version),
                         source="https://api.openstreetmap.org/api/0.6/relation/3154746/full",
                         source_sha256=GEO_KH_ORIGINAL_FULL),
                     geometry=dict(type="Polygon",coordinates=[coords]))])
            need(sha((json.dumps(control)+"\n").encode("ascii")) == GEO_KH,
                 "Kharkiv ring differs from exact historical polygon")
            old_pin = GEO_KH
        else:
            pinned = strict_json(plain_pin(repo/PISO_FILE,None,GEO_PI))
            g = pinned["features"][0]["geometry"]
            seq = g["coordinates"]
            need(g["type"] == "MultiPolygon" and len(seq) == len(seq[0]) == 1,
                 "exact historical Pisochyn ring shape")
            ref = [(round(x*NANO),round(y*NANO)) for x,y in seq[0][0]]
            need(ring_edges(ref) == ring_edges(rows), "Pisochyn ring differs from exact historical polygon")
            old_pin = GEO_PI
        polys.append(rows)
        proof[str(owner)] = {"relation":rel,"version":version,"ring_vertices":len(rows)-1,
                             "outer_ways":len(parts),"historical_boundary_sha256":old_pin,
                             "ring_edges_sha256":sha(canonical(sorted(ring_edges(rows).items())))}
    return polys, proof


def encode_wkb(points, kind):
    t = {"point":1,"polygon":3}.get(kind)
    need(t is not None, "unsupported geometry input")
    if t == 1:
        need(len(points)==1, "point cardinality")
        head = pack("<BI",1,t)
    else:
        need(len(points)>=4 and points[0]==points[-1], "open footprint")
        head = pack("<BIII",1,t,1,len(points))
    return head + b"".join(pack("<dd",x/NANO,y/NANO) for x,y in points)


class Geos:
    """Bounded public GEOS C API coverage on frozen source only."""
    def __init__(self, rings):
        lib = c.CDLL("libgeos_c.so.1")
        f = c.c_void_p
        def call(name,out,*params):
            fn=getattr(lib,name); fn.restype=out; fn.argtypes=params; return fn
        self._c = call("GEOS_init_r",f)()
        need(self._c, "GEOS context creation")
        self._fini = call("GEOS_finish_r",None,f)
        self._read = call("GEOSWKBReader_read_r",f,f,f,c.c_char_p,c.c_size_t)
        self._d_reader = call("GEOSWKBReader_destroy_r",None,f,f)
        self._prep = call("GEOSPrepare_r",f,f,f)
        self._d_prep = call("GEOSPreparedGeom_destroy_r",None,f,f)
        self._d_geom = call("GEOSGeom_destroy_r",None,f,f)
        self._valid = call("GEOSisValid_r",c.c_ubyte,f,f)
        self._covers = call("GEOSPreparedCovers_r",c.c_ubyte,f,f,f)
        self.version = call("GEOSversion",c.c_char_p)().decode("ascii")
        self._r = call("GEOSWKBReader_create_r",f,f)(self._c)
        self._p = []
        try:
            need(self._r, "GEOS reader creation")
            for points in rings:
                g = self.geom(points,"polygon")
                if not g:
                    raise ValueError("invalid boundary geometry")
                self._p.append((g,None))
                p = self._prep(self._c,g)
                self._p[-1] = g,p
                need(p, "GEOS preparation")
            need(len(self._p)==2, "wrong settlement geometry count")
        except BaseException:
            self.close()
            raise

    def geom(self,points,kind):
        b = encode_wkb(points,kind)
        g = self._read(self._c,self._r,b,len(b))
        if not g:
            return None
        valid = self._valid(self._c,g)
        if valid != 1:
            self._d_geom(self._c,g)
            need(valid == 0, "GEOS geometry predicate error")
            return None
        return g

    def owners(self,points,kind):
        g = self.geom(points,kind)
        if not g:
            return None
        try:
            matches = tuple(self._covers(self._c,p,g) for _,p in self._p)
            need(all(x in (0,1) for x in matches), "GEOS coverage error")
            return tuple(i for i,r in enumerate(matches) if r)
        finally:
            self._d_geom(self._c,g)

    def close(self):
        for g,p in reversed(self._p):
            if p:
                self._d_prep(self._c,p)
            self._d_geom(self._c,g)
        self._p.clear()
        if self._r:
            self._d_reader(self._c,self._r)
            self._r = None
        if self._c:
            self._fini(self._c)
            self._c = None

def read_h26_graph(repo,capsule):
    packer, projection = helpers(repo)
    root, manifest, blobs = projection.capsule_inputs(capsule)
    for role,pin in (("MP0",GRAPH),("RD",CAPSULE_RD),("CTY",CAPSULE_CTY_WIRE)):
        need(sha(blobs[role])==pin, "cross-profile resource bytes")
    ctyhelp = packer.helper(repo,"primary")
    city = ctyhelp.inflate_author_cty(blobs["CTY"])
    need(sha(city)==CAPSULE_CTY_LOGICAL and
         [name.decode("ascii") for name,_ in ctyhelp.cty_table(city)] ==
         [CITY_INFO[i][3] for i in sorted(CITY_INFO)], "CTY identity/order")
    rd = blobs["RD"]
    token,n,stop = unpack_from("<HII",rd,84)
    need((token,n,stop) == (4,2976,len(rd)) and len(rd)==94+n*60, "RD framing")
    roads = {}
    for idx in range(n):
        owner, _,key = unpack_from("<II16x36s",rd,94+idx*60)
        need(owner in CITY_INFO, "RD owner outside CTY")
        roads[idx] = owner,key.rstrip(b"\0").decode("ascii")
    parcels = projection.decode_pinned_mp0(repo,blobs["MP0"])
    scope = manifest["source_and_physical_s5_scope"]
    raw_hash = hashlib.sha256()
    prev = None
    loaded_rows = []
    need(len(scope["private_shards"])==28, "private lineage incomplete")
    for n,s in enumerate(scope["private_shards"]):
        name = f"private/S5-KEYS-{n:03d}.NON_DRIVABLE.jsonl"
        need(s["path"]==name, "shard layout")
        raw = plain_pin(root/name,s["bytes"],s["sha256"])
        raw_hash.update(raw)
        lines=raw.splitlines()
        need(len(lines)==s["rows"], "shard rows")
        for line in lines:
            d = strict_json(line)
            ident = tuple(d["source"])
            need(prev is None or prev < ident, "source occurrence repeated or unordered")
            prev = ident
            loaded_rows.append((ident,d["copies"],d["ordered_xy_sha256"]))
    need(len(loaded_rows)==114653 and raw_hash.hexdigest()==scope["canonical_rows_sha256"],
         "total source occurrence lineage changed")
    return roads,parcels,loaded_rows,scope["canonical_rows_sha256"]


@dataclass
class RoadData:
    names: dict
    refs: list
    incidents: dict
    s4heads: dict
    stats: dict


def resolver(roads,parcels,lineage,data):
    names = defaultdict(set)
    edge_rows = []
    incidence = defaultdict(list)
    node_head, head_node = {}, {}
    physical = set()
    foreign_checks = set()
    per_road = Counter()
    reciprocal = 0
    for (way,version,idx,a,b), copies, xy_digest in lineage:
        v,refs,title,highway = data.ways[way]
        need(v==version and a!=b and refs[idx:idx+2]==(a,b),
             "source occurrence version or direction changed")
        xy = [[lattice(c) for c in data.nodes[node]] for node in (a,b)]
        need(sha(canonical(xy)) == xy_digest, "source endpoint lattice differs")
        native_order = (a,b) if a < b else (b,a)
        coords = xy if a < b else xy[::-1]
        need(len(copies) in (1,2) and len({s[0] for s in copies})==len(copies),
             "physical copies must be distinct")
        need(len({tuple(s[2:]) for s in copies}) == 1, "reciprocal S5/S7 owner differs")
        reciprocal += len(copies)==2
        for p,k,length,rd,city in copies:
            need((p,k) not in physical and 0<=p<len(parcels) and 0<=k<len(parcels[p].edge),
                 "duplicate or nonphysical S5")
            physical.add((p,k))
            page=parcels[p]
            _, _, ends, w = page.edge[k]
            need(w==length and page.street.get(k)==rd, "physical S5/S7 differs")
            need((rd is None and city is None) or
                 (rd is not None and rd in roads and city==roads[rd][0] and
                  highway and title is not None and name_key(title)), "wrong city/S7 street identity")
            for side,(node,(remote,e),pos) in enumerate(zip(native_order,ends,coords,strict=True)):
                need(list((page.foreign if remote else page.position)[e])==pos,
                     "decoded S5 endpoint differs from exact source occurrence")
                if remote:
                    foreign_checks.add((node,p))
                else:
                    need(e in page.heads and page.heads[e].get(k)==side,
                         "S4 head/side differs from local endpoint")
                    root=(p,e)
                    need(node_head.setdefault(node,root)==root and
                         head_node.setdefault(root,node)==node, "source node to local S4 is not bijective")
                if rd is not None:
                    incidence[(city,rd,node)].append((p,k,side,int(remote)))
            if rd is not None:
                names[rd].add(title)
                edge_rows.append((p,k,rd,city,way,version,idx,a,b,length))
                per_road[rd] += 1
    need(len(physical)==116090 and len(edge_rows)==44204 and len(per_road)==2976 and
         reciprocal==1437, "named/full graph census changed")
    need(len(node_head)==sum(len(p.heads) for p in parcels)
         and all(node in node_head and node_head[node][0]!=p for node,p in foreign_checks),
         "unresolved exact reciprocal S4 identity")
    return RoadData(names,sorted(edge_rows),incidence,node_head,
                    {"graph_logical_occurrences":len(lineage),"actual_s5_records":len(physical),
                     "actual_s4_heads":len(node_head),"named_s7_physical":len(edge_rows),
                     "physical_reciprocal_pairs":reciprocal})


def case_for(claim,data,geos,literal):
    t=claim.tags
    city = None
    n = number_key(t["addr:housenumber"])
    st = name_key(t.get("addr:street",""))
    if n is None:
        return city,None,n,"blank_or_control_number"
    if st is None:
        return city,None,n,"place_not_street" if t.get("addr:place") else "missing_street"
    if claim.kind=="node":
        geom = (data.nodes[claim.id],)
        kind = "point"
    elif (claim.kind=="way" and claim.building and len(claim.refs)>=4
          and claim.refs[0]==claim.refs[-1] and all(ref in data.nodes for ref in claim.refs)):
        geom = tuple(data.nodes[ref] for ref in claim.refs)
        kind = "polygon"
    else:
        return city,None,n,"unsupported_geometry"
    owners = geos.owners(geom,kind)
    if owners is None:
        return city,None,n,"unsupported_geometry"
    if len(owners)!=1:
        return city,None,n,"out_of_scope_or_boundary_crossing"
    city, = owners
    declared = t.get("addr:city")
    if declared is not None and SETTLEMENT_ALIASES.get(name_key(declared)) != city:
        return city,None,n,"conflicting_or_unrecognized_declared_city"
    matched = literal.get((city, st), set())
    if len(matched)!=1:
        return city,None,n,"ambiguous_literal_street_in_domain" if matched else "no_literal_street_in_domain"
    return city,next(iter(matched)),n,"mapped"


def stage_records(roads,rob,data,geos):
    street_list,street_aliases,literal = [],set(),defaultdict(set)
    cross = defaultdict(set)
    for rd,(city,ascii_key) in sorted(roads.items()):
        spellings = sorted(rob.names[rd])
        display = spellings[0]
        street_list.append((rd,city,ascii_key,display))
        street_aliases.add((city,name_key(ascii_key),rd,"held-rd-ascii"))
        for label in spellings:
            key = name_key(label)
            literal[(city,key)].add(rd)
            street_aliases.add((city,key,rd,"literal-osm-name"))
    for city,rd,node in rob.incidents:
        cross[(city,node)].add(rd)
    crossrows = []
    for (city,n), rr in sorted(cross.items()):
        if len(rr)<2:
            continue
        p,k=rob.s4heads[n]
        # Retain a single exact physical S4 per source node; no IL order/mode.
        # Ordinals r0/r1 are a symmetric lookup key, not direction permissions.
        rds=sorted(rr)
        for i,r1 in enumerate(rds):
            for r2 in rds[i+1:]:
                crossrows.append((city,r1,r2,p,k,n,
                                  len(rob.incidents[(city,r1,n)]),
                                  len(rob.incidents[(city,r2,n)])))
    records, links = [],[]
    stats, by_city = Counter(),Counter()
    address_keys = Counter()
    for claim in sorted(data.tagged,key=lambda q:(q.kind,q.id,q.version)):
        city,rd,n,status = case_for(claim,data,geos,literal)
        need(status in STATUSES, "unexpected address disposition")
        ident = claim.kind,claim.id,claim.version
        records.append((*ident,city,rd,n,status,canonical(claim.tags).decode("ascii")))
        stats[status]+=1
        if status != "mapped":
            continue
        by_city[city] += 1
        address_keys[(city,rd,n)]+=1
        stats["mapped_non_integer_label"] += not (n.isascii() and n.isdecimal())
        stats["mapped_literal_multivalue_label_not_split"] += ";" in n
        stats["mapped_from_geometry_without_declared_city"] += "addr:city" not in claim.tags
        if claim.kind == "node":
            candidates = (claim.id,)
            source = "shared-address-node"
        else:
            candidates = tuple(sorted(set(claim.refs)))
            source = "shared-footprint-vertex"
        count=0
        for node in candidates:
            for p,k,side,remote in rob.incidents.get((city,rd,node),()):
                entrance, barrier = data.node_hints.get(node,(None,None))
                links.append((*ident,node,p,k,side,remote,source,entrance,barrier))
                count+=1
        stats["mapped_with_same_named_road_incidence"] += count!=0
    stats["unique_exact_address_labels"] = len(address_keys)
    stats["duplicate_exact_address_label_groups"] = sum(n>1 for n in address_keys.values())
    stats["claims_in_duplicate_exact_address_label_groups"] = sum(n for n in address_keys.values() if n>1)
    stats["typed_endpoint_links"] = len(links)
    stats["structural_cross_street_rows"] = len(crossrows)
    stats["cross_street_same_rd_pair_more_than_one_s4"] = sum(
        v>1 for v in Counter(r[:3] for r in crossrows).values())
    return street_list,sorted(street_aliases),records,sorted(links),sorted(crossrows),stats,by_city


DDL = """
CREATE TABLE manifest(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE city(
  city INTEGER PRIMARY KEY, osm_boundary INTEGER NOT NULL,
  boundary_version INTEGER NOT NULL, display TEXT NOT NULL, held_cty_name TEXT NOT NULL
);
CREATE TABLE road(
  rd INTEGER PRIMARY KEY, city INTEGER NOT NULL REFERENCES city, held_rd_name TEXT NOT NULL,
  source_display TEXT NOT NULL
);
CREATE TABLE alias(
  city INTEGER REFERENCES city, name_key TEXT, rd INTEGER REFERENCES road,
  provenance TEXT, PRIMARY KEY(city,name_key,rd,provenance)
) WITHOUT ROWID;
CREATE TABLE s5(
  parcel INTEGER, s5 INTEGER, rd INTEGER NOT NULL REFERENCES road,
  city INTEGER NOT NULL REFERENCES city, osm_way INTEGER NOT NULL, osm_way_version INTEGER NOT NULL,
  way_occurrence INTEGER NOT NULL, source_node_a INTEGER NOT NULL, source_node_b INTEGER NOT NULL,
  metric_word INTEGER NOT NULL, PRIMARY KEY(parcel,s5)
) WITHOUT ROWID;
CREATE TABLE claim(
  osm_kind TEXT, osm_id INTEGER, osm_version INTEGER, geometric_city INTEGER REFERENCES city,
  rd INTEGER REFERENCES road, number_key TEXT, disposition TEXT NOT NULL, source_tags_json TEXT NOT NULL,
  PRIMARY KEY(osm_kind,osm_id,osm_version)
) WITHOUT ROWID;
CREATE INDEX claim_by_road_number ON claim (rd,number_key,osm_kind,osm_id,osm_version)
  WHERE disposition='mapped';
CREATE TABLE s5_contact(
  osm_kind TEXT, osm_id INTEGER, osm_version INTEGER,
  source_node INTEGER, parcel INTEGER, s5 INTEGER, stored_endpoint INTEGER, external_copy INTEGER,
  contact_kind TEXT NOT NULL, source_entrance_tag TEXT, source_barrier_tag TEXT,
  PRIMARY KEY(osm_kind,osm_id,osm_version,source_node,parcel,s5,stored_endpoint,external_copy),
  FOREIGN KEY(parcel,s5) REFERENCES s5,
  FOREIGN KEY(osm_kind,osm_id,osm_version) REFERENCES claim
) WITHOUT ROWID;
CREATE TABLE s4_contact(
  city INTEGER REFERENCES city, rd_low INTEGER REFERENCES road, rd_high INTEGER REFERENCES road,
  parcel INTEGER, s4 INTEGER, osm_node INTEGER NOT NULL,
  low_physical_incidence_count INTEGER NOT NULL, high_physical_incidence_count INTEGER NOT NULL,
  PRIMARY KEY(city,rd_low,rd_high,parcel,s4),
  CHECK(rd_low<rd_high)
) WITHOUT ROWID;
"""
TABLES = ("manifest","city","road","alias","s5","claim","s5_contact","s4_contact")


def write_db(path, roads, staged, geo, lineage_pin):
    street,aliases,claims,links,crosses,_,_ = staged
    with sqlite3.connect(path) as db:
        os.chmod(path,0o600)
        db.execute("PRAGMA page_size=4096")
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(f"PRAGMA application_id={APPID}; PRAGMA user_version=1;"+DDL)
        hashes = {
            "base":BASE,"capsule_sha256":CHAIN,"graph_sha256":GRAPH,"osm_sha256":SOURCE,
            "rd_sha256":CAPSULE_RD,"cty_sha256":CAPSULE_CTY_WIRE,"lineage_sha256":lineage_pin,
            "schema":SCHEMA,"release":"NO_GO","risk":"Non-drivable; no native write, address arrival or permissions.",
            "GEOS":geo,
        }
        db.executemany("INSERT INTO manifest VALUES(?,?)",sorted(hashes.items()))
        db.executemany("INSERT INTO city VALUES(?,?,?,?,?)",[(c,*v) for c,v in sorted(CITY_INFO.items())])
        db.executemany("INSERT INTO road VALUES(?,?,?,?)",street)
        db.executemany("INSERT INTO alias VALUES(?,?,?,?)",aliases)
        db.executemany("INSERT INTO s5 VALUES(?,?,?,?,?,?,?,?,?,?)",roads.refs)
        db.executemany("INSERT INTO claim VALUES(?,?,?,?,?,?,?,?)",claims)
        db.executemany("INSERT INTO s5_contact VALUES(?,?,?,?,?,?,?,?,?,?,?)",links)
        db.executemany("INSERT INTO s4_contact VALUES(?,?,?,?,?,?,?,?)",crosses)
    # Connection context commits but Python's sqlite connection closes on
    # explicit close. No WAL or post-read modifications are allowed.
    db.close()


def check_db(path):
    with readonly(path) as db:
        need(db.execute("PRAGMA integrity_check").fetchall()==[("ok",)] and
             not db.execute("PRAGMA foreign_key_check").fetchone(),"SQLite physical or foreign key failure")
        roles={r[0] for r in db.execute("select name from sqlite_schema where type='table'")}
        need(roles==set(TABLES),"unexpected staging schema roles")
        counts = {k:db.execute(f"SELECT count(*) FROM {k}").fetchone()[0] for k in TABLES}
        bad = db.execute("""SELECT count(*) FROM claim c LEFT JOIN road r on c.rd=r.rd
                            WHERE (c.disposition='mapped' AND (c.rd IS NULL OR c.geometric_city<>r.city))
                            OR (c.disposition<>'mapped' AND c.rd IS NOT NULL)""").fetchone()[0]
        need(bad==0,"unresolved claim entered searchable key space")
        bad = db.execute("""SELECT count(*) FROM s5_contact c JOIN claim a USING(osm_kind,osm_id,osm_version)
                            JOIN s5 e USING(parcel,s5)
                            WHERE a.disposition<>'mapped' OR a.rd IS NULL OR a.geometric_city IS NULL OR
                            a.rd<>e.rd OR a.geometric_city<>e.city OR
                            (c.source_node<>e.source_node_a AND c.source_node<>e.source_node_b)""").fetchone()[0]
        need(bad==0,"physical contact diverges from exact source and address owner")
        bad = db.execute("""SELECT count(*) FROM s4_contact x JOIN road a ON x.rd_low=a.rd
                            JOIN road b ON x.rd_high=b.rd WHERE a.city<>x.city OR b.city<>x.city
                            OR x.low_physical_incidence_count<=0 OR x.high_physical_incidence_count<=0""").fetchone()[0]
        need(bad==0,"structural cross-street contact scope changed")
        dup = db.execute("""SELECT count(*) FROM (SELECT rd,number_key FROM claim
                  WHERE disposition='mapped' GROUP BY rd,number_key HAVING count(*)>1)""").fetchone()[0]
        proof = sha(canonical(list(db.execute(
            "SELECT geometric_city,rd,number_key,osm_kind,osm_id,osm_version FROM claim "
            "WHERE disposition='mapped' ORDER BY geometric_city,rd,number_key,osm_kind,osm_id,osm_version"))))
        result={"physical_sqlite_rows": counts, "duplicate_search_keys_preserved":dup,
                "mapped_source_claims_sha256":proof}
    db.close()
    return result


def readonly(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_nlink==1,
         "expected one ordinary private SQLite database")
    db=sqlite3.connect(path.absolute().as_uri()+"?mode=ro&immutable=1", uri=True)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA foreign_keys=ON")
    need(db.execute("PRAGMA application_id").fetchone()==(APPID,) and
         db.execute("PRAGMA user_version").fetchone()==(1,), "not OMEGA 011 private address database")
    return db


def query(path,graph,city,street=None,number=None,cross=None):
    need(graph==GRAPH, "query requests other physical MP0 revision")
    ck = SETTLEMENT_ALIASES.get(name_key(city))
    need(ck is not None,"unknown city spelling in this exact profile")
    need((number is None and cross is None) or (street is not None and
         (number is None or cross is None)), "supply exactly the intended lookup parameters")
    with readonly(path) as db:
        pins = dict(db.execute("SELECT key,value FROM manifest"))
        need(pins.get("schema")==SCHEMA and pins.get("graph_sha256")==graph and
             pins.get("release")=="NO_GO" and pins.get("capsule_sha256")==CHAIN,
             "wrong private graph or release metadata")
        out={"schema":SCHEMA,"graph_sha256":graph,"city_ordinal":ck,"release":"NO_GO",
             "native_route_or_arrival":False}
        a = lambda name: list(db.execute(
            """SELECT r.rd,r.held_rd_name,r.source_display FROM road r
               WHERE r.city=? AND EXISTS(SELECT 1 FROM alias a WHERE a.city=r.city
                  AND a.rd=r.rd AND a.name_key=?) ORDER BY r.rd""",(ck,name_key(name))))
        if street is None:
            out["streets"] = list(db.execute(
                "SELECT rd,held_rd_name,source_display FROM road WHERE city=? ORDER BY rd",(ck,)))
        elif cross is not None:
            first, second = a(street),a(cross)
            hits = []
            if len(first)==len(second)==1 and first[0][0]!=second[0][0]:
                lo,hi = sorted((first[0][0],second[0][0]))
                hits=list(db.execute(
                    "SELECT parcel,s4,osm_node,low_physical_incidence_count,high_physical_incidence_count "
                    "FROM s4_contact WHERE city=? AND rd_low=? AND rd_high=? ORDER BY parcel,s4",
                    (ck,lo,hi)))
            out.update({"first_street":first,"second_street":second,
                        "s4_structural_contacts":hits,"native_iof_il_order_or_selection":False})
        else:
            streets = a(street)
            out["streets"]=streets
            if len(streets)==1 and number is not None:
                key=number_key(number)
                need(key is not None, "empty/unsupported literal house lookup")
                claimrows=list(db.execute(
                    "SELECT osm_kind,osm_id,osm_version,source_tags_json FROM claim "
                    "WHERE rd=? AND number_key=? AND disposition='mapped' ORDER BY osm_kind,osm_id,osm_version",
                    (streets[0][0],key)))
                out["resolve"] = ("multiple_source_claims" if len(claimrows)>1 else
                                  "unique_source_claim" if claimrows else "not_found")
                out["claims"]=[
                    {"source":row[:3],
                     "tags":strict_json(row[3]),
                     "exact_contacts":list(db.execute(
                         "SELECT parcel,s5,stored_endpoint,external_copy,contact_kind,"
                         "source_entrance_tag,source_barrier_tag FROM s5_contact "
                         "WHERE osm_kind=? AND osm_id=? AND osm_version=? "
                         "ORDER BY source_node,parcel,s5,stored_endpoint,external_copy", row[:3]))}
                    for row in claimrows
                ]
            elif number is not None:
                out["resolve"] = "ambiguous_street" if streets else "no_exact_street"
                out["claims"]=[]
    db.close()
    return out


def prepare(args,folder):
    roads,pages,lineage,lineage_pin = read_h26_graph(args.repo,args.capsule)
    data=read_h26(args.h26,{r[0][0] for r in lineage})
    rings,bproof=boundaries(args.repo,data)
    road=resolver(roads,pages,lineage,data)
    g=Geos(rings)
    try:
        staged=stage_records(roads,road,data,g)
        geos=g.version
    finally:
        g.close()
    write_db(folder/DB,road,staged,geos,lineage_pin)
    proof=check_db(folder/DB)
    need(proof["duplicate_search_keys_preserved"]==staged[-2]["duplicate_exact_address_label_groups"],
         "the stored exact-index duplicate check did not match source compilation")
    raw=(folder/DB).read_bytes()
    report={
        "schema":SCHEMA,"base":BASE,"release":"NO_GO","native_files_emitted":[],
        "native_provider_executed":False,"vehicle_arrival_inferred":False,
        "input_sha256":{"source_archive":H26,"source_xml":SOURCE,"graph":GRAPH,
                        "held_rd":CAPSULE_RD,"held_cty":CAPSULE_CTY_WIRE,"resource_chain_009":CHAIN,
                        "physical_lineage":lineage_pin},
        "boundaries":bproof,"source_counts":dict(data.totals),"graph_counts":road.stats,
        "dispositions_and_compilation":dict(staged[-2]),"mapped_claims_by_city":dict(staged[-1]),
        "readback":proof,"private_output":{"file":DB,"size":len(raw),"sha256":sha(raw)},
        "tool_versions":{"geos_c":geos,"sqlite":sqlite3.sqlite_version},
        "held_back":["S8/S9: served side, native interval and arrival position",
                     "PDX: category, two selectors, native row/order and location policies",
                     "IOF/IL: directed menu membership/order, implicit numbers and author type metadata",
                     "ZONE.CFG: authored edition identity and live parser/registration",
                     "Any permission, vehicle route, destination, physical media or OEM release"],
    }
    f=folder/RECEIPT
    f.write_bytes(pretty(report))
    os.chmod(f,0o600)
    return report


def exact_query_input(folder):
    need(folder.is_dir() and not folder.is_symlink() and folder.name.endswith(OUT_SUFFIX),
         "expected exact private .NON_DRIVABLE.address directory")
    need(set(p.name for p in folder.iterdir())=={DB,RECEIPT}, "unexpected private directory layout")
    receipt = strict_json((folder/RECEIPT).read_bytes())
    need(receipt.get("schema")==SCHEMA and receipt.get("release")=="NO_GO" and
         receipt.get("native_files_emitted")==[] and receipt["input_sha256"]["graph"]==GRAPH,
         "unexpected receipt profile")
    rec = receipt["private_output"]
    need(rec["file"]==DB,"unexpected private database path")
    plain_pin(folder/DB,rec["size"],rec["sha256"])
    return folder/DB


def publish(folder,target):
    f=c.CDLL(None,use_errno=True).renameat2
    f.argtypes=(c.c_int,c.c_char_p,c.c_int,c.c_char_p,c.c_uint); f.restype=c.c_int
    if f(-100,os.fsencode(folder),-100,os.fsencode(target),1)!=0:
        err=c.get_errno()
        raise OSError(err,os.strerror(err))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    for name in ("build","verify"):
        b=sub.add_parser(name)
        for a in ("repo","h26","capsule","output"):
            b.add_argument("--"+a,type=Path,required=True)
    q=sub.add_parser("lookup")
    q.add_argument("--output",type=Path,required=True)
    q.add_argument("--graph-sha256",required=True)
    q.add_argument("--city",required=True)
    q.add_argument("--street")
    q.add_argument("--number")
    q.add_argument("--cross-street")
    args=p.parse_args()
    try:
        dest=args.output
        need(dest.name.endswith(OUT_SUFFIX) and dest.name!=OUT_SUFFIX and not dest.is_symlink(),
             "a private .NON_DRIVABLE.address directory is required")
        if args.command == "lookup":
            print(pretty(query(exact_query_input(dest),args.graph_sha256,args.city,args.street,
                               args.number,args.cross_street)).decode("ascii"),end="")
            return
        if args.command == "build":
            need(not dest.exists(),"private output exists; not overwriting")
        else:
            exact_query_input(dest)
        with tempfile.TemporaryDirectory(prefix=".author-address-011-",dir=dest.parent) as home:
            folder=Path(home)/"fresh"; folder.mkdir(mode=0o700)
            out=prepare(args,folder)
            if args.command == "build":
                publish(folder,dest)
            else:
                need(set(p.name for p in dest.iterdir())=={DB,RECEIPT} and
                     all((dest/k).read_bytes()==(folder/k).read_bytes() for k in (DB,RECEIPT)),
                     "independent recompilation differs from existing private stage")
        print(pretty(out).decode("ascii"),end="")
    except (ValueError,OSError,KeyError,OverflowError,TypeError,sqlite3.Error,subprocess.SubprocessError) as e:
        p.exit(2,"Address011 rejected: "+str(e)+"\n")


if __name__ == "__main__":
    main()
