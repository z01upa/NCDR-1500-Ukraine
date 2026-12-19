"""Do coarse wire records replicate across original map editions? No raw output."""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import struct
import sys

from fea_cell_corpus_mf6 import IDS,STAGE


def layer_fingerprints(repo, edition, path):
    sys.path[:0]=[str(repo/STAGE/x) for x in ('h14b_factory','h13_factory','h6_factory','omega_absolute_005')]
    from taxonomy import as_reader,cells,fea,from_iso,raw_records,ISOS
    from fea_vector_mf5 import decode_geometry,runs
    b=from_iso(edition,path)
    result={}
    for l,d in enumerate(fea(as_reader(b),len(b))["levels"]):
        if l not in (1,2,3):
            continue
        raw, shapes, masked = Counter(),Counter(),Counter()
        for c,_,_,payload,n in cells(b,d):
            for kind,flags,sub,nv,_,__,mask,s,g,e in raw_records(payload,n):
                if kind!=190:
                    continue
                raw[sha256(payload[s:e]).digest()]+=1
                for pts in runs(decode_geometry(payload[g:e],nv).display):
                    if len(pts)<2:
                        continue
                    v=min(pts,pts[::-1])
                    body=b''.join(struct.pack(">ii",*p) for p in v)
                    h=sha256(body).digest()
                    shapes[h]+=1
                    masked[(h,sub,mask)]+=1
        result[l]=(raw,shapes,masked)
    return edition,result,ISOS[edition]


def counters_match(analyzed):
    totals = {}
    for level in (1,2,3):
        rows={}
        for i, edition in enumerate(IDS):
            v=analyzed[edition][level]
            others=[analyzed[x][level] for x in IDS if x!=edition]
            invariant=[counter.copy() for counter in v]
            for other in others:
                invariant=[p&q for p,q in zip(invariant,other)]
            rows[edition]={"counts":[sum(k.values()) for k in v],
                "all_eight_intersection":[sum(k.values()) for k in invariant]}
        pairwise={}
        for k,m in combinations(IDS,2):
            v,w=analyzed[k][level],analyzed[m][level]
            pairwise[f"{k}:{m}"]=[sum((a&b).values()) for a,b in zip(v,w)]
        totals[level]=dict(per_edition=rows, pairwise_multiset_intersections=pairwise)
    return totals


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--isos",type=Path,required=True)
    p.add_argument("--jobs", type=int, default=2, choices=(1,2,3))
    a=p.parse_args()
    with ProcessPoolExecutor(max_workers=a.jobs) as pool:
        results=[pool.submit(layer_fingerprints,a.repo,edition,a.isos/f"CD_{edition}.iso") for edition in IDS]
        results=[r.result() for r in results]
    report=counters_match({edition:value for edition,value,_ in results})
    print(json.dumps(dict(schema="mf6-shared-coarse-FEA-originals-v1",
        schema_metric_order=["exact_wire_rows","orientation_independent_non_singleton_strokes","same_stroke_id_subtype_mask"],
        original_sha256={k:p for k,_,p in results},counts=report,raw_wire_or_coordinates_included=False,
        interpretation="Scope of shared display data between editions only; not a method to classify or geolocate roads",
        release="BLOCKER 001 / NO_GO"),sort_keys=True))


if __name__=="__main__":
    main()
