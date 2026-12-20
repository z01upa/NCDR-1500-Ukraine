"""Versioned, bounded compiler for held fictional OSM controls, never a release tool.

The 021 compiler specializes the immutable in-tree format libraries in an isolated
module namespace. Only the aggregate bounds, the source indexes, and the source
fixture range change; per-page extent, typed identities, source coverage, address
and release checks remain intact. No historical module, file, or native program
is patched. The public data compiler never accepts real input as a fixture.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import threading
import sys
from functools import lru_cache
from pathlib import Path
from types import ModuleType, SimpleNamespace

ROOT = Path("research/omega-native-open-blocker-001")
HOLD = "BLOCKER 001 / NO_GO"
MAX_PARCELS = 96
_BASE = Path(__file__).parent
_LOCK = threading.RLock()
PINS = {
    'r16': ('omega_absolute_016/road/road_readback_016.py', '656b455e5c46b84fa7670cfc078a175fc408609d405424700808f8974d05618e'),
    'a16': ('omega_absolute_016/road/author_road_016.py', '115646354216a3fa0f5540347965aa3e023fe7332747277235f70dfa11f78da1'),
    'r17': ('omega_absolute_017/road/road_readback_017.py', 'e3d61f8a9bf915c923a93ea1b06e43cf34b83d3909c6e68adea7e8561b2aab24'),
    'a17': ('omega_absolute_017/road/author_road_017.py', '2898f89789bc0ed14d03a05a11c252bbcbc85dcb1d1fe87df2687ad048518619'),
    's8': ('omega_absolute_012/resources/s8_layout_012.py', 'aa09fb57603a375db49b28157bf24e3f9d80b248649f98d1257fa1b8ff5ae731'),
    'numeric': ('h25_process/numeric_author.py', '09fda8ce32c528ba656a920aab5d7c8d0aa78eb7da487c34e37fc863acc4627d'),
    'wire': ('omega_absolute_018/road/mp0_read_018.py', '09e4b6915666fe6a74492b5373c8c449dd8661528462ce0957fa6724695dce7d'),
    'mp': ('omega_absolute_018/road/mp0_container_018.py', '77b3b410313ab453f2d26452cd21bb50cc7eaf372e50d4e9aae4f0932023ddda'),
    'osm': ('omega_absolute_018/road/osm_bridge_018.py', '35e9d3316c85e3aea8b7c7d9e9944cdabf2a3c4b53244680a0dfd6381fde7b11'),
    'p19': ('omega_absolute_019/road/profile_019.py', '0b891ec57f8c5d8567d207aa14eb169a141d8324fcca890da497f0919570c2db'),
}
NS = "_ncdr021_held_"
# Ordinary versioned source adaptations. Replace once against exact reviewed
# input hashes; preserve the protected checkouts, all native code, and page caps.
EDITS = {
 "wire": [("MAX_PAGES = 16","MAX_PAGES = 96")],
 "mp": [("from mp0_read_018 import","from "+NS+"wire import")],
 "p19": [
   ("2 <= parcels <= 16","2 <= parcels <= 96"),
   ("2..16 parcels, terrace/switchback","2..96 parcels, terrace/switchback"),
   ('return importlib.import_module("osm_bridge_018"), importlib.import_module("mp0_container_018")',
    'return importlib.import_module("'+NS+'osm"), importlib.import_module("'+NS+'mp")'),
 ],
 "osm": [("from mp0_container_018 import","from "+NS+"mp import"),
   ('len(g["node"])<=96','len(g["node"])<=768'),('len(g["way"])<=128','len(g["way"])<=1024'),
   ('len(config["parcels"])<=16','len(config["parcels"])<=96'),('len(edges)<=256','len(edges)<=1536')],
 "r17":[("len(pars)<=16","len(pars)<=96"),('len(gs["nodes"])<=96','len(gs["nodes"])<=768'),
   ('len(gs["edges"])<=256','len(gs["edges"])<=1536'),
   ('''    for ident in {e[5] for e in edges.values()}:
        need(len({e[6] for e in edges.values() if e[5]==ident})==1, "mixed way revisions")''',
    '''    revisions={}
    for edge in edges.values():
        need(revisions.setdefault(edge[5],edge[6])==edge[6], "mixed way revisions")''')],
 "a16":[("import road_readback_016 as rb","import "+NS+"r16 as rb"),
   ("len(parcels)<=16","len(parcels)<=96"),('len(o["nodes"])<=96','len(o["nodes"])<=768'),
   ('len(o["edges"])<=256','len(o["edges"])<=1536'),
   ('''    for ident in {e[5] for e in edges.values()}:
        need(len({e[6] for e in edges.values() if e[5]==ident})==1,"mixed way revisions")''',
    '''    revisions={}
    for edge in edges.values():
        need(revisions.setdefault(edge[5],edge[6])==edge[6],"mixed way revisions")'''),
   ('''    belongs={p:{e[0] for e in edges.values() if p in {nodes[a][1] for a in e[1:3]}} for p in parcels}''',
    '''    belongs={p:set() for p in parcels}
    for name,a,b,*_ in edges.values():
        belongs[nodes[a][1]].add(name)
        belongs[nodes[b][1]].add(name)''')],
 "a17":[("import road_readback_017 as read","import "+NS+"r17 as read")],
 "r16":[('''    for (name,p),v in sorted(owners.items()):''',
   '''    nodes_by_name={n[0]:n for n in source["nodes"]}
    by_part={}
    for (edge,pp),owner in owners.items():
        by_part.setdefault(pp,[]).append(owner)
    for (name,p),v in sorted(owners.items()):'''),
   ('''next(n[1] for n in source["nodes"] if n[0] == foreign["node"])''',
    '''nodes_by_name[foreign["node"]][1]'''),
   ('''[x for (n,pp),x in owners.items() if pp == target and''',
    '''[x for x in by_part[target] if''')],
}
def digest(raw):
    return hashlib.sha256(raw).hexdigest()
def canonical(x):
    return (json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
def require(ok,reason):
    if not ok: raise ValueError(reason)
def recipe_files(baseline):
    return [Path(__file__).resolve(),*(Path(baseline)/ROOT/name for name,h in PINS.values())]
def _read_sources(baseline):
    code={}
    for name,(path,sha) in PINS.items():
        p=Path(baseline)/ROOT/path
        require(p.is_file() and not p.is_symlink(),"missing base source: "+path)
        raw=p.read_bytes()
        require(digest(raw)==sha,"changed protected source: "+path)
        code[name]=(p,raw.decode("utf-8"))
    return code
@lru_cache(maxsize=4)
def _modules(root):
    with _LOCK:
        code=_read_sources(root)
        modules={}
        for name,(p,s) in code.items():
            key=NS+name
            if key in sys.modules:
                m=sys.modules[key]
                require(getattr(m,"_source_pin",None)==PINS[name][1],"conflicting isolated compiler module")
            else:
                for old,new in EDITS.get(name,()):
                    # Both immutable O19 file-loading entry points refer to the
                    # old pair; the dedicated 021 entry uses incumbent(None).
                    count=2 if name=="p19" and old.startswith("return importlib") else 1
                    require(s.count(old)==count,"outdated source edit: "+name+" "+old)
                    s=s.replace(old,new)
                m=ModuleType(key)
                m.__file__=str(p)
                m._source_pin=PINS[name][1]
                sys.modules[key]=m
                try: exec(compile(s,str(p), "exec"),m.__dict__)
                except BaseException:
                    del sys.modules[key]
                    raise
            modules[name]=m
        return SimpleNamespace(**modules)
def modules(baseline):
    return _modules(str(Path(baseline).resolve()))
def provenance(baseline, parcels, variant="terrace", *, address_numbers=None):
    m=modules(baseline)
    raw,decl,model,source=m.p19.make_region(parcels,variant)
    if address_numbers is not None:
        require(isinstance(address_numbers,dict) and set(address_numbers)<={
            c["claim"] for c in decl["address_claims"]},"unknown civic claim")
        for c in decl["address_claims"]:
            if c["claim"] in address_numbers:
                c["number"]=address_numbers[c["claim"]]
        model,source=m.p19.project_region(raw,decl)
    return raw,decl,model,source

def compile_claims(baseline,raw,declaration,layout, *, strict=False):
    """Independent caller-supplied O19 fictional declaration, not real OSM."""
    m=modules(baseline)
    model,s=m.p19.project_region(raw,declaration)
    return _compile_source(m,model,s,layout,strict)

def _compile_source(m,model,s,layout,strict):
    require(layout in ("A","B"),"unknown physical layout")
    g=m.a16.graph(m.r17.geometry_source(s))
    missing=[r["record_id"] for r in g.ledger if not r["status"].endswith("-projected")]
    if strict and missing: raise ValueError("held unsupported source policy: "+", ".join(missing))
    decorated=m.a17.decorated(m.a16,m.s8,m.numeric,g,s,layout)
    pages=decorated["pages_in_order"]
    boxes=m.mp.source_bounds(s)
    catalog=tuple(sorted(boxes)) if layout=="A" else m.mp.canonical_catalog(boxes)
    if layout=="A":
        rects=tuple(boxes[p] for p in catalog)
        try: m.wire.check_spatial(rects,m.mp.envelope(rects))
        except ValueError: catalog=m.mp.canonical_catalog(boxes)
    body=m.mp.wire_body(pages,boxes,catalog)
    rev,ed=m.mp.identities(decorated["source_sha256"],body)
    blob=m.r17.common_prefix(rev,ed)+b"\0\0"+body
    road=m.mp.extract(blob,s,layout,catalog,m.r17)
    proof=m.p19.witness_layout(road,model)
    require(road["pages_in_order"]==pages and ed==road["edition_sha256"] and
            proof["seams"]==len(road["peers"])//2,"container/source mismatch")
    return blob,road["binding"],road
def build(baseline,parcels,layout="A",variant="terrace", *, address_numbers=None, strict=False):
    _,_,model,s=provenance(baseline,parcels,variant,address_numbers=address_numbers)
    return _compile_source(modules(baseline),model,s,layout,strict)
def read(baseline,blob,manifest, *, expected_edition=None):
    m=modules(baseline)
    require(isinstance(manifest,dict) and manifest.get("schema")==m.mp.BIND_SCHEMA
            and manifest.get("release")==HOLD,"wrong held binding")
    r=m.mp.extract(blob,manifest["source"],manifest["layout"],manifest["catalog_order"],m.r17)
    require(r["binding"]==manifest,"stale or foreign edition manifest")
    require(expected_edition is None or expected_edition==r["edition_sha256"],"foreign physical edition")
    return r
