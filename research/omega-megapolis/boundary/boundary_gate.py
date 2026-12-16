"""Opt-in geometry audit only: keep complete source occurrences, never clip."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

from shapely.geometry import LineString, shape
from shapely.prepared import prep

SOURCE = "b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52"
BOUNDARY = "10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8"
ROADS = set("motorway trunk primary secondary tertiary residential living_street unclassified service road motorway_link trunk_link primary_link secondary_link tertiary_link".split())


def include_attached(edges, seeds):
    """Complete each source component touched by a seed using shared OSM IDs only."""
    inc=defaultdict(set)
    for key,(a,b) in edges.items():
        inc[a].add(key)
        inc[b].add(key)
    keep=set(seeds)
    pending=list(seeds)
    expanded=set()
    while pending:
        for u in edges[pending.pop()]:
            if u in expanded:
                continue
            expanded.add(u)
            for k in inc[u]-keep:
                keep.add(k)
                pending.append(k)
    assert all(inc[n]<=keep for n in expanded)
    return keep


def fates(edges, keep):
    d0=Counter(n for e in edges.values() for n in set(e))
    d1=Counter(n for k in keep for n in set(edges[k]))
    return dict(edges=len(keep), nodes=len(d1), new_dead_ends=sum(d==1 and d0[n]>1 for n,d in d1.items()),
                source_incidence_deficit_nodes=sum(d0[n]!=d for n,d in d1.items()))


def segment_policy(root, polygon):
    coords={}
    for n in root.findall("node"):
        k=int(n.attrib['id'])
        if k in coords:
            raise ValueError("duplicate source node")
        coords[k]=tuple(float(n.attrib[f]) for f in ("lon","lat"))
    edges={}
    kinds={}
    written=set()
    pp=prep(polygon)
    for w in root.findall("way"):
        k=int(w.attrib['id'])
        if k in written:
            raise ValueError("duplicate way")
        written.add(k)
        tags={t.attrib['k']:t.attrib['v'] for t in w.findall("tag")}
        if tags.get("highway") not in ROADS or tags.get("area")=="yes":
            continue
        if {"military","defence","security","surveillance"} & tags.keys() or tags.get("landuse")=="military":
            raise ValueError("unexpected non-civil source way")
        refs=[int(r.attrib['ref']) for r in w.findall("nd")]
        for i,(a,b) in enumerate(zip(refs,refs[1:])):
            key=k,i
            edges[key]=a,b
            if coords[a]==coords[b]:
                kinds[key]="degenerate_xy"
                continue
            line=LineString((coords[a],coords[b]))
            if pp.covers(line):
                kinds[key]="contained"
            elif not pp.intersects(line):
                kinds[key]="exterior"
            elif polygon.intersection(line).length>0:
                kinds[key]="crossing"
            else:
                kinds[key]="touch_only"
    return edges,kinds


def compare(a,b):
    if (a["independent_nodes"],a["independent_logical_edges"]) != (b["independent_nodes"],b["independent_logical_edges"]):
        raise ValueError("different structural totals")
    cols=("bytes","max_unpacked_payload_bytes","physical_s5_records","reciprocal_links","parcels","unpacked_payload_bytes")
    if a["parcels"]!=70 or b["parcels"]!=98:
        raise ValueError("unexpected comparison evidence")
    return {k:{"70":a[k], "98":b[k], "delta_98_minus_70":b[k]-a[k]} for k in cols}


def main(source,boundary,head70,head98):
    s,p=Path(source).read_bytes(),Path(boundary).read_bytes()
    if (sha256(s).hexdigest(),sha256(p).hexdigest())!=(SOURCE,BOUNDARY):
        raise ValueError("unpinned source or municipal boundary")
    feature,=json.loads(p)["features"]
    poly=shape(feature["geometry"])
    if poly.is_empty or not poly.is_valid or poly.geom_type not in ("Polygon","MultiPolygon"):
        raise ValueError("invalid boundary")
    root=ET.fromstring(s)
    if root.tag!="osm" or root.find("remark") is not None:
        raise ValueError("invalid source")
    edges,kinds=segment_policy(root,poly)
    inside={k for k,v in kinds.items() if v=="contained"}
    crossings={k for k,v in kinds.items() if v=="crossing"}
    complete=include_attached(edges,inside|crossings)
    comp=compare(*(json.loads(Path(q).read_bytes())["artifact"] for q in (head70,head98)))
    return dict(source_sha256=SOURCE,boundary_sha256=BOUNDARY,raw_occurrences_by_fate=Counter(kinds.values()),
        contained_only=fates(edges,inside),whole_intersecting=fates(edges,inside|crossings),
        source_relative_closure=fates(edges,complete),closure_outside_seed_edges=len(complete-(inside|crossings)),
        unseeded_discarded_edges=len(edges)-len(complete),comparative_parcel_metrics=comp,
        notes="Never rekeys way/ordinal or nodes. Closure is relative to this extract only. Degenerate geometry and transport unresolved; not a compiler, restriction closure, exact-polygon map, memory or device test.",
        receiver_memory_measured=False,release="NO_GO")


if __name__=="__main__":
    if sys.argv[1:]==["--selftest"]:
        e={(1,0):(1,2),(1,1):(2,3),(2,0):(3,4),(3,0):(8,9),(4,0):(4,5),(5,0):(10,11)}
        seed={(1,0),(4,0)}
        assert fates(e,seed)["new_dead_ends"]==2
        keep=include_attached(e,seed)
        assert keep=={(1,0),(1,1),(2,0),(4,0)}
        assert fates(e,keep)["source_incidence_deficit_nodes"]==0
        print("boundary gate synthetic test PASS")
    else:
        print(json.dumps(main(*sys.argv[1:]),sort_keys=True,indent=2))
