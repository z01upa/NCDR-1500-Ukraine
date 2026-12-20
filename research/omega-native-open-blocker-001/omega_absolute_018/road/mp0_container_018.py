#!/usr/bin/env python3
"""Compile and open a bounded held MP0; never output installable media."""
from __future__ import annotations

import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import zlib

from mp0_read_018 import read_wire, check_spatial, MAX_BLOB, need

BASE17 = "712d4f60d86d3ce3b36453929fe5386ffc755605"
BASE16 = "ee85fdb6b2f02438f717166de725df54c5fe9ee6"
HOLD = "BLOCKER 001 / NO_GO"
TREE17 = Path("research/omega-native-open-blocker-001/omega_absolute_017/road")
SUFFIX = ".NON_DRIVABLE"
MP0_NAME = "MP0.NON_DRIVABLE.mp0lab"
BINDING_NAME = "MP0-BINDING-018.json"
BIND_SCHEMA = "omega018-held-indexed-mp0-v1"
PINS = {
    "road_readback_017": "e3d61f8a9bf915c923a93ea1b06e43cf34b83d3909c6e68adea7e8561b2aab24",
    "author_road_017": "2898f89789bc0ed14d03a05a11c252bbcbc85dcb1d1fe87df2687ad048518619",
}
FIXTURE_SHA = "d2af8b9d03c4608586dacd1815a23019520e47543ac735e48e28b9e8892cec83"
LOCK = threading.RLock()
LOCAL_BASE17 = None
ROW = struct.Struct("<4iI2H")


def digest(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False)+"\n").encode("ascii")


def exact_source(path, pin):
    path = Path(path).resolve()
    head = subprocess.check_output(("git","--no-replace-objects","-C",str(path),"rev-parse","HEAD"),
                                   text=True,timeout=15).strip()
    need(head == pin, "expected exact protected source checkout "+pin)
    return path


def source_file(path, limit):
    need(path.is_file() and not path.is_symlink(), "missing/nonordinary held input file")
    with path.open("rb") as f:
        data = f.read(limit+1)
    need(0 < len(data) <= limit, "held input extent exceeded")
    return data


def default_base17():
    if LOCAL_BASE17 is not None:
        return LOCAL_BASE17
    value = os.environ.get("OMEGA018_BASE")
    need(bool(value), "pass original OMEGA017 checkout or OMEGA018_BASE")
    return Path(value)


def module_from_source(repo, name):
    path = repo / TREE17 / (name+".py")
    raw = source_file(path, 140_000)
    need(digest(raw) == PINS[name], "frozen OMEGA017 helper drift: "+name)
    prior = sys.modules.get(name)
    if prior is not None:
        loaded = getattr(prior, "__file__", None)
        need(loaded is not None and digest(source_file(Path(loaded),140_000))==PINS[name],
             "conflicting helper of same name: "+name)
        return prior
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec"),vars(module))
    except BaseException:
        del sys.modules[name]
        raise
    return module


def library(base17=None, *, author=False):
    global LOCAL_BASE17
    base = exact_source(default_base17() if base17 is None else base17, BASE17)
    with LOCK:
        rb = module_from_source(base,"road_readback_017")
        LOCAL_BASE17 = base
        return (base,rb,module_from_source(base,"author_road_017")) if author else (base,rb)


def source_fixture(base17):
    base, rb = library(base17)
    raw = source_file(base/TREE17/"ROAD-FIXTURE-017.json", 400_000)
    need(digest(raw) == FIXTURE_SHA, "changed exact fictional OMEGA017 control source")
    return rb.unique_json(raw)


def source_bounds(source):
    """Derive source-local rectangles, not the huge bounding boxes of foreign endpoints."""
    xy = {part:[] for part in source["parcels"]}
    for node in source["nodes"]:
        xy[node[1]].append(node[2:4])
    need(all(xy.values()), "empty catalogue source parcel")
    return {part:(min(x for x,_ in pts), min(y for _,y in pts),
                  max(x for x,_ in pts), max(y for _,y in pts))
            for part,pts in xy.items()}


def envelope(rects):
    return tuple(operation(r[i] for r in rects) for i,operation in enumerate((min,min,max,max)))


def canonical_catalog(boxes):
    """Complete balanced ordinary index; physical traversal is independently audited."""
    def left_size(n):
        if n <= 1:
            return 0
        level = n.bit_length()-1
        half = 1 << (level-1)
        return (half-1) + min(n-((1 << level)-1), half)

    result = [None]*len(boxes)
    def put(parts, slot, depth):
        if parts:
            ix = depth % 4
            parts.sort(key=lambda p:(boxes[p][ix], boxes[p], p))
            cut = left_size(len(parts))
            result[slot] = parts[cut]
            put(parts[:cut],2*slot+1,depth+1)
            put(parts[cut+1:],2*slot+2,depth+1)
    put(list(boxes),0,0)
    return tuple(result)


def wire_body(pages, boxes, catalog):
    header = bytearray(114)
    descriptors = bytearray()
    data = bytearray()
    tail = 114+28*len(catalog)
    for part in catalog:
        raw = pages[part]
        c = zlib.compress(raw, 9)
        stored = c if len(c) < len(raw) else raw
        descriptors += ROW.pack(*boxes[part], tail+len(data), len(raw), len(stored))
        data += stored
    struct.pack_into("<II4i",header,86,len(catalog),len(data),
                     *envelope([boxes[p] for p in catalog]))
    struct.pack_into("<H",header,112,len(catalog))
    return bytes(header[86:])+descriptors+bytes(4*len(catalog))+data


def identities(source_sha, body):
    revision = digest(canonical(["physical-mp0-018", digest(body)]))
    edition = digest(canonical(["held-map-018",revision,source_sha]))
    return revision,edition


def verify_order(catalog, parts):
    need(isinstance(catalog,(list,tuple)) and len(catalog)==len(parts)
         and all(type(p) is str for p in catalog) and set(catalog)==set(parts),
         "catalogue order may not add, omit or duplicate any source parcel")
    return tuple(catalog)


def remap(graph, catalog, wire, revision, edition, blob, rb):
    """Translate former source parcel tokens to row ordinals from the actual MP0."""
    by_part = {p: row.ordinal for p,row in zip(catalog,wire.rows,strict=True)}
    by_source = {graph["source_declarations"]["parcels"][p]: n for p,n in by_part.items()}

    def key(old):
        return (by_source[old >> 12] << 12) | (old & 4095)

    def own(v):
        return dict(v,parcel=by_part[v["part"]],s5_key=key(v["s5_key"]))

    heads = {key(k):dict(v,parcel=by_part[v["part"]],
             arms=[dict(a,s5_key=key(a["s5_key"])) for a in v["arms"]])
             for k,v in graph["heads"].items()}
    owners = [own(v) for v in graph["owners"]]
    addresses = sorted((own(v) for v in graph["addresses"]),key=lambda v:(v["s5_key"],v["side"]))
    peers = {key(k):key(v) for k,v in graph["peers"].items()}
    # Per-page geometry is stripped of names and numbers independently by Road017's reader.
    geometric = [(p, rb.sha(graph["legacy_projection"][p])) for p in catalog]
    common = rb.common_prefix(revision,edition)
    need(common==blob[:84], "full held prefix does not bind the actual container")
    rows = []
    for part, row in zip(catalog,wire.rows,strict=True):
        page = rb.read_page(row.raw)
        rows.append(dict(part=part,catalogue_ordinal=row.ordinal,
                         source_parcel_provenance=graph["source_geometry"]["parcels"][part],
                         bounds=list(row.bounds),offset=row.start,logical_bytes=row.logical_size,
                         physical_bytes=row.stored_size,encoding="raw" if row.logical_size==row.stored_size else "zlib",
                         page_sha256=rb.sha(row.raw),physical_sha256=rb.sha(blob[row.start:row.start+row.stored_size]),
                         s4_heads=len(page.heads),s5=page.counts[5],s7=page.counts[7],s8=page.counts[8]))
    mp0_sha = digest(blob)
    geom_sha = digest(canonical(["held-physical-geometry-018",geometric]))
    binding = dict(schema=BIND_SCHEMA,base_commit=BASE17,scope=rb.GEOMETRY_SCOPE,release=HOLD,
                   installable=False,native_accepted=False,source=graph["source_declarations"],
                   source_sha256=graph["source_sha256"],layout=graph["layout"],catalog_order=list(catalog),
                   container_sha256=mp0_sha,revision_sha256=revision,edition_sha256=edition,
                   geometry_sha256=geom_sha,root_bounds=list(wire.root),physical_payload_bytes=wire.extent,
                   header_sha256=digest(blob[:114]),common_prefix_sha256=digest(common),catalogue=rows,
                   prior_raw_page_binding_sha256=digest(rb.canonical(graph["binding"])),
                   owners=owners,heads=[dict(s4_key=k,**v) for k,v in sorted(heads.items())],
                   addresses=addresses,peers=[list(t) for t in sorted(peers.items())],
                   source_coverage=graph["source_coverage"])
    return dict(graph, owners=owners, heads=heads, addresses=addresses, peers=peers,
                pages={r.ordinal:r.raw for r in wire.rows}, common_prefix=common,
                revision_sha256=revision,edition_sha256=edition,graph_sha256=revision,
                container_sha256=mp0_sha,geometry_sha256=geom_sha,catalog_order=catalog,
                catalog_by_part=by_part,root_bounds=wire.root,catalogue=rows,binding=binding)


def extract(blob, source, layout, catalog, rb):
    catalog = verify_order(catalog,source["parcels"])
    wire = read_wire(blob,rb.read_page)
    need(len(catalog)==len(wire.rows),"catalogue/caller domain mismatch")
    raw_pages = {p:r.raw for p,r in zip(catalog,wire.rows,strict=True)}
    graph = rb.bind(raw_pages,source,layout)
    rev, ed = identities(graph["source_sha256"],blob[86:])
    return remap(graph,catalog,wire,rev,ed,blob,rb)


def read_profile(blob, binding, *, expected_edition=None, expected_revision=None, base17=None):
    """Open actual container plus external manifest; recompute every physical key and both pins."""
    _,rb = library(base17)
    need(type(binding) is dict and binding.get("schema")==BIND_SCHEMA and binding.get("release")==HOLD,
         "wrong held MP0 binding")
    road = extract(blob,binding["source"],binding["layout"],binding["catalog_order"],rb)
    need(road["binding"] == binding, "stale or mixed MP0/container binding")
    need(expected_edition is None or expected_edition==road["edition_sha256"],"foreign held MP0 edition")
    need(expected_revision is None or expected_revision==road["revision_sha256"],"foreign held MP0 revision")
    return road


class UnrepresentedPolicy(ValueError):
    """A source condition was preserved in the ledger, but cannot be encoded."""


def compile_bound_profile(base17, road_dict, *, catalog_order=None, strict=False):
    """Pack a validated bounded graph without recompiling already emitted page sections."""
    _,rb = library(base17)
    source = road_dict["source_declarations"]
    layout = road_dict["layout"]
    pages = road_dict["pages_in_order"]
    previous = rb.bind(pages,source,layout)
    needs = [r["record_id"] for r in previous["source_coverage"] if not r["status"].endswith("-projected")]
    if strict and needs:
        raise UnrepresentedPolicy("held unsupported source policy: "+", ".join(needs))
    boxes = source_bounds(source)
    if catalog_order is None:
        # Geometry alone decides placement: names, S8, and policy edits cannot
        # unexpectedly switch catalogue order. A may exercise an alternate
        # lexicographic placement when the independent heap proof permits it.
        catalog_order = tuple(sorted(boxes)) if layout=="A" else canonical_catalog(boxes)
        if layout=="A":
            ordered_boxes = tuple(boxes[p] for p in catalog_order)
            try:
                check_spatial(ordered_boxes,envelope(ordered_boxes))
            except ValueError:
                catalog_order = canonical_catalog(boxes)
    catalog = verify_order(catalog_order,boxes)
    body = wire_body(pages,boxes,catalog)
    rev,ed = identities(previous["source_sha256"],body)
    blob = rb.common_prefix(rev,ed)+b"\0\0"+body
    road = extract(blob,source,layout,catalog,rb)
    need(road["pages_in_order"]==pages and road["revision_sha256"]==rev and road["edition_sha256"]==ed,
         "independent container read changed Road017 page bytes or keys")
    return blob, road["binding"], road


def compile_road(base17, base16, source, layout):
    """Compile source model into checked Road017-family page sections."""
    _,_,writer = library(base17,author=True)
    with LOCK:
        return writer.compile_layout(exact_source(base16,BASE16),source,layout)


def compile_profile(base17, base16, source, layout, *, catalog_order=None, strict=False):
    """Compile a caller-supplied bounded source and independently read back full MP0."""
    return compile_bound_profile(base17,compile_road(base17,base16,source,layout),
                                 catalog_order=catalog_order,strict=strict)


def open_profile(path, *, expected_edition=None, expected_revision=None, base17=None):
    path = Path(path)
    need(path.is_dir() and not path.is_symlink() and {x.name for x in path.iterdir()} == {MP0_NAME,BINDING_NAME},
         "wrong held MP0 profile member set")
    _,rb = library(base17)
    raw = source_file(path/BINDING_NAME,1_000_000)
    m = rb.unique_json(raw)
    need(raw==canonical(m),"manifest is not canonical")
    return read_profile(source_file(path/MP0_NAME,MAX_BLOB),m,
                        expected_edition=expected_edition,expected_revision=expected_revision,base17=base17)


def write_profile(path, blob, binding, *, base17=None):
    path = Path(path)
    need(path.name.endswith(SUFFIX) and path.parent.is_dir() and not path.parent.is_symlink()
         and not os.path.lexists(path), "fresh .NON_DRIVABLE directory required")
    with TemporaryDirectory(dir=path.parent,prefix=".held-mp0-") as temp:
        stage = Path(temp)/path.name
        stage.mkdir(mode=0o700)
        (stage/MP0_NAME).write_bytes(blob)
        (stage/BINDING_NAME).write_bytes(canonical(binding))
        result = open_profile(stage,expected_edition=binding["edition_sha256"],base17=base17)
        path.mkdir(mode=0o700)
        try:
            os.rename(stage,path)
        except OSError:
            path.rmdir()
            raise
    return result


def report(road):
    return dict(schema="omega018-held-mp0-receipt-v1",release=HOLD,native_accepted=False,
                installable=False,base_commit=BASE17,layout=road["layout"],
                source_sha256=road["source_sha256"],container_sha256=road["container_sha256"],
                edition_sha256=road["edition_sha256"],revision_sha256=road["revision_sha256"],
                geometry_sha256=road["geometry_sha256"],root_bounds=list(road["root_bounds"]),
                catalogue=road["catalogue"],physical_S5=len(road["owners"]),logical_S5=len(road["metrics"]),
                physical_S7=sum(r["s7"] for r in road["catalogue"]),
                physical_S8=len(road["addresses"]),reciprocal_pairs=len(road["peers"])//2,
                unrepresented_policy=[r for r in road["source_coverage"] if not r["status"].endswith("-projected")],
                lab_prefix_only=True,OEM_version_created=False,ISO_created=False,acceptance_gates_promoted=[])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base17",required=True,type=Path)
    op = p.add_subparsers(dest="command",required=True)
    build = op.add_parser("build")
    build.add_argument("--base16",required=True,type=Path)
    build.add_argument("--source",type=Path)
    build.add_argument("--layout",choices=("A","B"),default="A")
    build.add_argument("--catalog-order",nargs="+")
    build.add_argument("--strict",action="store_true")
    build.add_argument("--output",required=True,type=Path)
    audit = op.add_parser("verify")
    audit.add_argument("--profile",required=True,type=Path)
    audit.add_argument("--edition-sha256")
    try:
        a = p.parse_args(argv)
        if a.command == "build":
            if a.source is None:
                source = source_fixture(a.base17)
            else:
                _,rb = library(a.base17)
                source = rb.unique_json(source_file(a.source,400_000))
            blob,m,_ = compile_profile(a.base17,a.base16,source,a.layout,
                                       catalog_order=a.catalog_order,strict=a.strict)
            found = write_profile(a.output,blob,m,base17=a.base17)
        else:
            found = open_profile(a.profile,expected_edition=a.edition_sha256,base17=a.base17)
        sys.stdout.buffer.write(canonical(report(found)))
        return 0
    except UnrepresentedPolicy as e:
        print("held:",e,file=sys.stderr)
        return 3
    except (OSError,ValueError,TypeError,IndexError,KeyError,AttributeError,struct.error,subprocess.SubprocessError) as e:
        print("refused:",e,file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
