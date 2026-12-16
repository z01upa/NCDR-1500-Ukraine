"""Reconcile CONFLUENCE restored source occurrences, never legal routing."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
from shapely.geometry import shape

from boundary_gate import SOURCE, BOUNDARY, fates, segment_policy
from region_context import context


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def analyze(s,p,g,c,blob):
    h=lambda b:sha256(b).hexdigest()
    check((h(s),h(p))==(SOURCE,BOUNDARY),"unpinned source or polygon")
    receipt,join=map(json.loads,(g,c))
    check(join["geometry_receipt_sha256"]==h(g) and join["geometry_sha256"]==receipt["report"]["artifact"]["sha256"]
       and join["candidate_sha256"]==h(blob) and join["candidate_bytes"]==len(blob)
       and join["inputs"]==receipt["inputs"] and receipt["inputs"]["source_sha256"]==SOURCE,
       "mixed source or artifact revision")
    check(join["release"]=="NO_GO" and not join["native_route"] and not join["navigation_ready"],"unexpected release claim")
    poly,=json.loads(p)["features"]
    edges,kinds=segment_policy(ET.fromstring(s),shape(poly["geometry"]))
    scope=context(edges,kinds)
    check(set(scope)==set(edges),"source-context scope gap")
    src=receipt["report"]["source"]
    kept={}
    for w,i,a,b in src["retained_way_segment_node_ids"]:
        k=w,i
        check(k not in kept and sorted(edges[k])==[a,b] and scope[k]!="UNENCODABLE_DEGENERATE",
              "wrong retained topology")
        kept[k]=a,b
    missing={}
    for w,i,r in src["excluded_segments"]:
        k=w,i
        check(k not in missing and k not in kept and k in edges and r!="outside_bbox","inconsistent baseline omissions")
        missing[k]=r
    check(set(kept)|set(missing)==set(edges),"baseline coverage gap")
    initial=fates(edges,kept)
    restored=Counter()
    for w,i,a,b,mm,word,parcel in join["restored_source_incidence"]:
        k=w,i
        check(missing.get(k)=="ambiguous_quantization" and scope[k]=="MUNICIPAL_CORE"
           and (a,b)==edges[k] and mm>0 and 0<word<=65535 and 0<=parcel<receipt["report"]["artifact"]["parcels"],
           "invalid or repeated recovered incidence")
        restored[scope[k]]+=1
        del missing[k]
        kept[k]=a,b
    check(len(kept)==join["logical_edges"] and set(kept)|set(missing)==set(edges),"joined coverage disagreement")
    return dict(source_sha256=SOURCE,boundary_sha256=BOUNDARY,candidate_sha256=h(blob),
                baseline=initial,combined=fates(edges,kept),restored_by_context=restored,
                remaining_omissions=Counter(scope[k]+":"+r for k,r in missing.items()),
                retained_by_context=Counter(scope[k] for k in kept),
                release="NO_GO",scope="Original occurrences and incidence only; separate CONFLUENCE binary verification required.")


if __name__=="__main__":
    print(json.dumps(analyze(*(Path(a).read_bytes() for a in sys.argv[1:])),indent=2,sort_keys=True))
