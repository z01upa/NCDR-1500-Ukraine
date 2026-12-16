"""Produce a source-key long S4 slot plan, not writable MP0 bytes."""
import json, csv, sys
from pathlib import Path
from collections import defaultdict, Counter
from hashlib import sha256
from priority import require,match
def run(geo,receipt,omissions,table):
    for f,h in zip((geo,receipt,omissions,table),('be2bd1307df9413e154c5d3021f168ed50903332334d17eeeb1ee12b4133c3fc','782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707','35ebf603bf9b1e25fa0c0e5491676f0606a37280f10d6d66479d048cf5479c19','d84dbcc0338a8f83db7dbd1f4c28ec9b9775e3892c6b71250f6042903210497e'),strict=True):match(f.read_bytes(),h)
    g,c=map(lambda p:json.loads(p.read_bytes()),(geo,receipt))
    kept={(w,i):(a,b) for w,i,a,b,*_ in g['report']['source']['retained_way_segment_node_ids']+c['restored_source_incidence']}
    lost={}; why={}
    for r in csv.DictReader(omissions.open(encoding='utf-8-sig')):
        k=int(r['way_id']),int(r['segment_index_0'])
        lost[k]=(int(r['node_a']),int(r['node_b']));why[k]=r['reason_code']
    require(len(kept)==109444 and len(lost)==437 and not kept.keys()&lost.keys())
    all_edges=kept|lost; stars=defaultdict(set)
    for k,e in all_edges.items():
        for n in set(e):stars[n].add(k)
    relations=json.loads(table.read_bytes())
    seeds={tuple(k) for r in relations for role in ('from_keys','to_keys') for k in r[role]} & lost.keys()
    require(len(seeds)==41)
    chosen=set(seeds)
    for r in relations:chosen|=stars[r['via']] & lost.keys()
    initial=len(chosen)
    steps=[]
    while True:
        touched={n for k in chosen for n in lost[k]}
        add={k for n in touched if len(stars[n])>4 for k in stars[n] if k in lost}-chosen
        if not add:break
        chosen|=add;steps.append(len(add))
    nodes=sorted(n for n in touched if len(stars[n])>4)
    plan={}
    for n in nodes:
        incidences=sorted(stars[n])
        require(5<=len(incidences)<=7 and all(all_edges[k].count(n)==1 for k in incidences))
        require(not (set(incidences)&lost.keys())-chosen)
        plan[n]=dict(ordered_source_keys=incidences,xy_continuation_slots=1,degree=len(incidences))
    require(all(k in all_edges for k in chosen))
    return dict(initial_relation_edges=len(seeds),direct_via_closure=initial,additional_high_degree_rounds=steps,closed_omitted_edges=len(chosen),by_omission_reason=Counter(why[k] for k in chosen),long_shape_degrees=Counter(x['degree'] for x in plan.values()),short_shape_touched=len(touched)-len(nodes),plan_sha256=sha256(json.dumps(plan,sort_keys=True).encode()).hexdigest(),release='NO_GO',scope='High degree source incidence closure only. Both endpoints and reciprocal references still need parcel assignment, binary readback, native routing and legal turn checks.')
if __name__=='__main__':print(json.dumps(run(*map(Path,sys.argv[1:])),sort_keys=True,indent=2))
