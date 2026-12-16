"""Match structural MP0 build provenance to untouched original source occurrences."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
from shapely.geometry import shape

from boundary_gate import SOURCE, BOUNDARY, segment_policy, fates
from region_context import context


def audit(source, boundary, receipt, artifact):
    if (sha256(source).hexdigest(),sha256(boundary).hexdigest())!=(SOURCE,BOUNDARY):
        raise ValueError("unpinned source or city boundary")
    poly,=json.loads(boundary)["features"]
    edges,kinds=segment_policy(ET.fromstring(source),shape(poly["geometry"]))
    scope=context(edges,kinds)
    if set(scope)!=set(edges):
        raise ValueError("scoped closure does not cover supplied extract")
    report=receipt["report"]
    src=report["source"]
    checked=report["artifact"]
    if src["source_sha256"]!=SOURCE or checked["sha256"]!=sha256(artifact).hexdigest():
        raise ValueError("mixed revision")
    if not artifact or receipt["driving"] or receipt["release"]!="NO_GO":
        raise ValueError("unsafe input class")
    kept={}
    for w,i,a,b in src["retained_way_segment_node_ids"]:
        k=(w,i)
        if k in kept or k not in scope or sorted(edges[k])!=[a,b]:
            raise ValueError("retained occurrence changes source topology")
        if scope[k]=="UNENCODABLE_DEGENERATE":
            raise ValueError("degenerate segment encoded")
        kept[k]=(a,b)
    omitted={}
    for w,i,why in src["excluded_segments"]:
        k=(w,i)
        if k in omitted or k in kept or k not in scope or why=="outside_bbox":
            raise ValueError("out-of-scope, duplicate, or clipped occurrence")
        omitted[k]=why
    if set(kept)|set(omitted)!=set(scope):
        raise ValueError("coverage is not exhaustive")
    if checked["independent_logical_edges"]!=len(kept):
        raise ValueError("readback coverage mismatch")
    rk=Counter(scope[k] for k in kept)
    re=Counter(f"{scope[k]}:{v}" for k,v in omitted.items())
    from collections import defaultdict
    original=defaultdict(set)
    for k,(a,b) in edges.items():
        original[a].add(k)
        original[b].add(k)
    deficits=Counter()
    for n,all_edges in original.items():
        present=all_edges & set_by_membership(kept,all_edges)
        if len(present)==1 and len(all_edges)>1:
            deficits[scope[next(iter(present))]]+=1
    return dict(source_sha256=SOURCE,boundary_sha256=BOUNDARY,
                artifact=checked,retained_by_region_class=rk,explicit_omissions=re,
                structural_coverage=fates(edges,kept),
                new_degree_one_by_surviving_edge_context=deficits,
                city_addresses_emitted=0,
                scope="Source-relative structural evidence; every departure uses original edge identity. Missing source corridors and unsupported incidence remain release blockers.",
                release="NO_GO")


def set_by_membership(mapping, keys):
    return {k for k in keys if k in mapping}


if __name__=="__main__":
    s,p,q,b=map(Path,sys.argv[1:])
    print(json.dumps(audit(s.read_bytes(),p.read_bytes(),json.loads(q.read_bytes()),b.read_bytes()),sort_keys=True,indent=2))
