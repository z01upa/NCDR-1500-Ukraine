#!/usr/bin/env python3
"""OSM import and fixed-point graph preflight. No OEM writer and no routing."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ncdr_mac import graph
from tools.ncdr220_spatial_probe import quantize

def validate(raw_graph):
    verdict=graph.validate(raw_graph)
    if not verdict["valid"]:raise ValueError("OSM graph contains unresolved references")
    nodes={str(n["id"]):quantize((n["lon"],n["lat"])) for n in raw_graph["nodes"]}
    if not nodes:raise ValueError("empty OSM road graph")
    degrees=Counter()
    collapsed=[]
    for e in raw_graph["edges"]:
        a,b=str(e["a"]),str(e["b"])
        if nodes[a]==nodes[b]:collapsed.append(e["id"])
        degrees.update((a,b))
    coincident=[dict(xy=xy,count=n) for xy,n in Counter(nodes.values()).items() if n>1]
    return dict(input_graph=verdict,quantized_bbox=[min(x[0] for x in nodes.values()),min(x[1] for x in nodes.values()),
                  max(x[0] for x in nodes.values()),max(x[1] for x in nodes.values())],
                direction_tag_counts=dict(Counter(e["direction"] for e in raw_graph["edges"])),
                highway_counts=dict(Counter(e["attributes"].get("highway") for e in raw_graph["edges"])),
                relation_restrictions_retained=len(raw_graph["restrictions"]),restrictions_applied=False,
                quantization_collapsed_edge_ids=collapsed,quantized_coincident_distinct_nodes=coincident,
                max_incidence=max(degrees.values(),default=0),
                over7_incidence_nodes=sum(v>7 for v in degrees.values()))

def run(input_file,source,out):
    source_hash=hashlib.sha256(input_file.read_bytes()).hexdigest()
    g=graph.from_osm(input_file)
    r=validate(g)
    report=dict(verified_preflight="OSM_XML_IMPORT_AND_FIXED_POINT_STRUCTURAL_ONLY",source=source,source_sha256=source_hash,
        attribution=g["attribution"],**r,mp0_emitted=False,
        OEM_ROUTE_PASS=False,SYNTHETIC_COMPILER_PASS=False,
        generation_refused_because=["OEM geographic registration and parcel selection not reproduced",
            "not a legal car graph: directions, conditional access, turn restrictions not evaluated",
            "no complete S4/new-edge, address and companion-format serialization rules"],
        note="Coincident source nodes are not merged and snapped/short links are not silently rewritten.")
    out.parent.mkdir(exist_ok=True,parents=True)
    out.write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n")

if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--osm",type=Path,required=True)
    ap.add_argument("--source",required=True)
    ap.add_argument("--out",type=Path,required=True)
    a=ap.parse_args();run(a.osm,a.source,a.out)
