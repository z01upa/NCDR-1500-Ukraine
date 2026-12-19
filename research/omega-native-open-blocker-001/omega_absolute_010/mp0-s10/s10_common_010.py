"""Exact input binding for the separate OMEGA 010 S10 geometry profile.

No input modification, stock-code alteration, or system-response substitution.
This is not the edition/permission/vehicle contract of the live provider.
"""
from collections import Counter
from dataclasses import dataclass
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import zipfile
from xml.etree import ElementTree as et

BASE = "8768613593da0e81b8aa71d5d656eb06712d28c3"
ROOT = Path("research/omega-native-open-blocker-001")
KIT = "a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36"
SOURCE_OSM = "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
PROFILE = "omega010-held-s10-exact-atom-subdivision-v1"
OUTPUT = "MAP-S10.NON_DRIVABLE.mp0lab"
ATOMS = "ATOMS.NON_DRIVABLE.private.jsonl"
MANIFEST = "S10-BUILD-010.json"
FLAGS = {"installable": False, "drivable": False, "native_accepted": False,
         "native_transport_encoded": False, "used_as_h26_replacement": False,
         "release": "NO_GO"}
PREVIOUS = {
    "omega_absolute_005/mp0_full_candidate.py":"ba25ae1fd1ffcca21d65e5d9352c8e9fa3042c957b8d3893443f6fc26ab7d026",
    "omega_absolute_005/mp0_full_readback.py":"789cb372498d32c882e79f2c397754ef1838afc3286350e1f1ac6d76a191fab0",
    "omega_absolute_005/s10_shape_factory.py":"1fcf5fafafdbd45b341ed2b9670da7873184d85a5e76af1d936d1545eadb8519",
    "map_factory_001/s5_common.py":"5f91f1852e1cf702f8b2ce3e6cba3a9d6f75c76c280ef1b82844f6b0b201682e",
}
READER = "773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c"
# Exclude any way bearing tags outside a deliberately small geometry-only set.
# This whitelist does not assert legality or equivalence of route cost.
WAY_KEYS = frozenset(("highway", "surface", "smoothness", "source"))
WAY_CLASSES = frozenset(("service", "residential", "unclassified", "road"))


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(doc):
    return json.dumps(doc, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def inspect(path, sha):
    need(digest(path.read_bytes()) == sha, "changed prerequisite code: " + path.name)
    return path


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@dataclass
class Inputs:
    donor: bytes
    wire: object
    parcels: list
    catalogue: list
    order: list
    records: list
    coords: dict
    tagged: set
    uses: dict
    ways: dict
    relation_nodes: set
    relation_ways: set
    model: object
    cosine: tuple
    independent_reader: object
    shape: object
    pins: dict


def decimal_grid(text):
    """Quantize an exact fixed-point degree without binary-float ties."""
    sign = -1 if text.startswith("-") else 1
    whole, _, tail = text.lstrip("-+").partition(".")
    need(whole.isdecimal() and (not tail or tail.isdecimal()) and len(tail) <= 7,
         "fixed point source coordinate")
    q, r = divmod(sign*(int(whole)*10_000_000 + int(tail.ljust(7, "0"))), 100)
    return q + int(r > 50 or (r == 50 and q % 2))


def evidence(raw, records):
    need(len(raw) == 91_132_112 and digest(raw) == SOURCE_OSM, "wrong H26 source XML")
    vertices = {n for r in records for n in r[2:4]}
    way_ids = {r[0] for r in records}
    coords, ways = {}, {}
    tagged, relation_nodes, relation_ways = set(), set(), set()
    uses = Counter()
    walk = et.iterparse(io.BytesIO(raw), events=("start", "end"))
    _, root = next(walk)
    need(root.tag == "osm" and root.get("version") == "0.6", "unsupported source root")
    depth = 1
    for ev, tag in walk:
        if ev == "start":
            depth += 1
            continue
        if depth == 2:
            if tag.tag == "node":
                n = int(tag.attrib["id"])
                if n in vertices:
                    need(n not in coords, "duplicate used source node")
                    coords[n] = decimal_grid(tag.attrib["lon"]), decimal_grid(tag.attrib["lat"])
                    if tag.find("tag") is not None:
                        tagged.add(n)
            elif tag.tag == "way":
                w = int(tag.attrib["id"])
                refs = tuple(int(n.attrib["ref"]) for n in tag.findall("nd"))
                uses.update(n for n in refs if n in vertices)
                if w in way_ids:
                    tags = {e.attrib["k"]:e.attrib["v"] for e in tag.findall("tag")}
                    need(w not in ways, "duplicate used source way")
                    allow = tags.keys() <= WAY_KEYS and tags.get("highway") in WAY_CLASSES
                    ways[w] = (int(tag.get("version", "0")), refs, allow)
            elif tag.tag == "relation":
                for m in tag.findall("member"):
                    ref = int(m.attrib["ref"])
                    if m.attrib["type"] == "node" and ref in vertices:
                        relation_nodes.add(ref)
                    if m.attrib["type"] == "way" and ref in way_ids:
                        relation_ways.add(ref)
            root.remove(tag)
        depth -= 1
    need(not depth and coords.keys() == vertices and ways.keys() == way_ids,
         "source vertices or ways unavailable")
    return coords, tagged, uses, ways, relation_nodes, relation_ways


def source_inputs(repo, exact_h26, archive, modules, candidate=None):
    repo = repo.resolve()
    need(subprocess.check_output(["git","-C",str(repo),"rev-parse","HEAD"], text=True).strip() == BASE,
         "check out exactly OMEGA 009")
    base = repo/ROOT
    for path, pin in PREVIOUS.items():
        inspect(base/path, pin)
    reader_path = repo/"research/omega-armageddon/factory/tools/NCDR224_INDEPENDENT_VERIFIER.py"
    independent = load_module("_s10_parcel_reader_010", inspect(reader_path, READER))
    frozen = load_module("_s10_frozen_wire_010", base/"omega_absolute_005/mp0_full_readback.py")
    if candidate is None:
        prior = load_module("_s10_edition_lift_010", base/"omega_absolute_005/mp0_full_candidate.py")
        donor = prior.build(repo)[0]
    else:
        donor, _ = frozen.regular(candidate, frozen.SIZE)
    need(digest(donor) == frozen.CANDIDATE, "wrong exact disabled MF005 graph")
    parsed = frozen.parse_wire(donor)
    parcels, catalogue, order, _ = parsed
    # Verify every existing physical/crosswalk endpoint and type, not only archive identity.
    _, bound = frozen.audit_rebind(archive, parsed, donor)
    cross = bound["FINAL-CROSSWALK.private.json"]
    records = frozen.json_strict(cross)["records"]
    need(digest(canonical(records)) == frozen.RECORDS, "wrong frozen crosswalk order")
    kit, _ = frozen.regular(exact_h26, 18_791_506)
    need(digest(kit) == KIT, "wrong exact H26 input archive")
    with zipfile.ZipFile(io.BytesIO(kit)) as z:
        inf = z.getinfo("DUAL-SOURCE.osm")
        need(inf.file_size == 91_132_112 and not inf.is_dir(), "wrong frozen XML member extent")
        inventory = evidence(z.read(inf), records)
    coords, tagged, uses, ways, relation_nodes, relation_ways = inventory

    for w,i,a,b,forward,h0,h1,copies in records:
        _, refs, _ = ways[w]
        need(refs[i:i+2] == (a,b) and forward is (a < b), "stale source occurrence")
        for n, (p,s) in zip(sorted((a,b)), (h0,h1), strict=True):
            need(coords[n] == parcels[p].position[s], "typed source grid differs from donor S4")
    old_shape = load_module("_s10_codec_010", base/"omega_absolute_005/s10_shape_factory.py")
    metric = load_module("_s10_metric_010", base/"map_factory_001/s5_common.py")
    return Inputs(donor, frozen, parcels, catalogue, order, records, coords, tagged, uses, ways,
                  relation_nodes, relation_ways, metric.native, metric.table_from_module(modules),
                  independent, old_shape, {"source_h26_osm_sha256":SOURCE_OSM, "exact_h26_kit_sha256":KIT,
                                           "mf002_archive_sha256":frozen.ARCHIVE,
                                           "original_ordered_atom_records_sha256":frozen.RECORDS,
                                           "base_mp0_sha256":frozen.CANDIDATE,
                                           "native_q13_table_sha256":metric.TABLE_SHA})


def bound_shape(source, first, second, aliases, endpoint_pairs):
    """Return (geometry, reason). Retain all unresolved and street-bearing edges."""
    w,i,a,b,f0,h0,h1,c0 = first
    v,j,bb,c,f1,k0,k1,c1 = second
    need(w == v and j == i+1 and bb == b, "nonconsecutive source pair")
    path = (a,b,c)
    if a == c or (tuple(sorted((a,c))) in endpoint_pairs):
        return None, "closed_or_parallel_held"
    if not source.ways[w][2] or w in source.relation_ways:
        return None, "way_tags_class_or_relation_held"
    if source.uses[b] != 1 or b in source.tagged or b in source.relation_nodes or aliases[b] != 1:
        return None, "interior_participation_tag_or_alias_held"
    if len(c0) != 1 or len(c1) != 1 or c0[0][0] != c1[0][0]:
        return None, "interparcel_or_dual_copy_held"
    p,e0 = c0[0][:2]
    _,e1 = c1[0][:2]
    page = source.parcels[p]
    fl0, desc0, ends0, len0 = page.edge[e0]
    fl1, desc1, ends1, len1 = page.edge[e1]
    mid0, mid1 = ends0[int(f0)][1], ends1[int(not f1)][1]
    if (fl0 or fl1 or desc0 != desc1 or e0 in page.street or e1 in page.street or
            mid0 != mid1 or len(page.heads[mid0]) != 2 or set(page.heads[mid0]) != {e0,e1}):
        return None, "direction_fields_heads_or_named_association_held"
    pts = tuple(source.coords[k] for k in path)
    x,y = pts[1]
    w0,s0,e,n = page.bounds
    if not (w0 < x < e and s0 < y < n):
        return None, "catalogue_extremum_held"
    vec = tuple((b[0]-a[0], b[1]-a[1]) for a,b in zip(pts,pts[1:]))
    if (len(set(pts)) != 3 or not (vec[0][0]*vec[1][1]-vec[0][1]*vec[1][0]) or
            any(abs(val)>32767 for step in vec for val in step)):
        return None, "degenerate_or_delta_geometry_held"
    metric = tuple(source.model(a,b,source.cosine) for a,b in zip(pts,pts[1:]))
    if min(len0,len1)<4 or metric != (len0,len1) or sum(metric) >= 1<<31:
        return None, "stroke_chords_do_not_equal_existing_words_held"
    return (p,e0,e1,mid0,pts,metric), "qualified"
