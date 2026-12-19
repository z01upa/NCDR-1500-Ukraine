#!/usr/bin/env python3
"""Explain S10=0 without flattening OSM ways in the fixed MF002 public control."""
from argparse import ArgumentParser
from collections import defaultdict
import json
from pathlib import Path
from xml.etree import ElementTree as ET
from h26_geometry_classifier import audit_public_kosmichna, strict_json, xml_source


def source_continuity(blob, source, manifest):
    graph = audit_public_kosmichna(blob, source, manifest)
    assert graph["public_osm_source_binding"]["logical_occurrences_verified"] == 234
    selected = {(r["way"], r["way_segment"]):tuple(r["source_nodes"])
                for r in strict_json(manifest)["records"]}
    points = xml_source(source, {n for pair in selected.values() for n in pair},
                        selected, order_required=False)
    by_way = defaultdict(set)
    for way, at in selected:
        by_way[way].add(at)
    orders = {int(w.attrib["id"]): tuple(int(n.attrib["ref"]) for n in w if n.tag=="nd")
              for w in ET.fromstring(source).findall("way") if int(w.attrib["id"]) in by_way}
    adjacent = bends = straight_backtracks = longest = 0
    for way, slots in by_way.items():
        current=0
        prior=None
        for i in sorted(slots):
            if prior is not None and i==prior+1:
                aa,bb,cc=orders[way][prior:prior+3]
                a,b,c=(points[n] for n in (aa,bb,cc))
                dx,dy=b[0]-a[0],b[1]-a[1]
                ex,ey=c[0]-b[0],c[1]-b[1]
                adjacent+=1
                bends+=dx*ey-dy*ex!=0
                straight_backtracks+=dx*ey-dy*ex==0 and dx*ex+dy*ey<0
                current+=1
            else:
                current=1
            longest=max(longest,current)
            prior=i
    return dict(
        scope="MF002_PUBLIC_KOSMICHNA_CONTROL",
        h26_scope=False,native_accepted=False,release="NO_GO",
        source_selected_ways=len(by_way),source_selected_logical_s5=len(selected),
        contiguous_source_way_joins=adjacent,noncollinear_snapped_internal_way_joins=bends,
        collinear_backtracks=straight_backtracks,longest_consecutive_s5_run=longest,
        wire_s10_shape_flags=graph["counts"]["shape_flag"],
        interpretation="adjacent S5 can share an S4 vertex and preserve a bend; not a route or S10 writer",
        mp0_sha256=graph["mp0_sha256"],source_sha256=graph["public_osm_source_binding"]["source_sha256"],
        manifest_sha256=graph["public_osm_source_binding"]["manifest_sha256"],
    )


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for arg in ("mp0","source","manifest"):
        p.add_argument(arg,type=Path)
    a=p.parse_args()
    out=source_continuity(a.mp0.read_bytes(),a.source.read_bytes(),a.manifest.read_bytes())
    print(json.dumps(out,indent=2,sort_keys=True))

