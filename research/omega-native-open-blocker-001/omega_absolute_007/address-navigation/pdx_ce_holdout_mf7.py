
"""Diagnose real Central Europe PDX key exceptions without remapping any key."""
from argparse import ArgumentParser
from collections import Counter
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
from struct import pack,unpack_from

from pdx_road_reference_mf7 import BASE,EdgeKey,load_one,need,s5helpers,tail_key,raw_distance2

CE='7183'
LIMIT=20


def experiment(repo,media):
    cats,graph,source=load_one(repo,media/f'CD_{CE}.iso',CE,s5helpers(repo))
    invalid=(Counter(),Counter())
    retained=Counter()
    @lru_cache(maxsize=None)
    def count(p):
        raw,_,n=graph.sub(p)
        return n,unpack_from('<H',raw,18)[0]
    for c in cats:
        for which,rows in enumerate((c.primary,(r for _,rr in c.secondary for r in rr))):
            for r in rows:
                k=EdgeKey.from_word(tail_key(r.wire))
                n,nh=count(k.parcel)
                if k.edge>=n:
                    invalid[which][(c.code,k,r.x,r.y,r.without_city)]+=1
                elif k.parcel==19489:
                    retained[which]+=1
    need(invalid[0]==invalid[1] and len(invalid[0])==sum(invalid[0].values())==21,
         'the CE negative corpus differs')
    stats=Counter()
    distinct=set()
    alternate=Counter()
    sourcehash=sha256()
    @lru_cache(maxsize=64)
    def paths(p):
        return tuple(graph.geometries(graph.page(p),p))
    for c,k,x,y,projection in sorted(invalid[0],key=lambda e:(e[0],e[1].word,e[2],e[3],e[4])):
        n,nh=count(k.parcel)
        stats['root_outside_physical_s5']+=k.edge>=n
        stats['also_outside_s4_count']+=k.edge>=nh
        stats['explainable_as_one_based_max']+=k.edge==n
        distinct.add(k)
        nearby=set()
        for q,(a,b,A,B) in enumerate(graph.boxes):
            if q==k.parcel or not a-LIMIT<=x<=A+LIMIT or not b-LIMIT<=y<=B+LIMIT:
                continue
            nq,_=count(q)
            if k.edge>=nq:
                continue
            pts=paths(q)[k.edge][-2]
            d,t=raw_distance2((x,y),pts)
            if d<=LIMIT**2*t:
                nearby.add(q)
        stats['no_same_s5_ordinal_in_nearby_other_parcel']+=not nearby
        stats['single_same_s5_ordinal_in_nearby_other_parcel']+=len(nearby)==1
        stats['ambiguous_same_s5_ordinal_in_nearby_parcels']+=len(nearby)>1
        alternate.update(nearby)
        sourcehash.update(pack('<IIii',c,k.word,x,y))
        sourcehash.update(sha256(projection).digest())
    unique={k.parcel for k in distinct}
    need(unique=={19489},'unexpected CE exception parcel set')
    n,nh=count(19489)
    s4_controls={}
    for p in range(19486,19493):
        raw=graph.page(p)
        start,heads,end,s5n=unpack_from('<4H',raw,16)
        need(end-start==heads*10,'bad S4 packed slots')
        refs=Counter()
        j=0
        while j<heads:
            h=raw[start+j*10]&15
            need(1<=h<=8 and j+int(h>4)<heads,'bad S4 head')
            off=start+j*10+(4 if h>4 else 2)
            refs.update(unpack_from(f'<{h}H',raw,off))
            j+=1+int(h>4)
        s4_controls[str(p)]={'physical_s5_count':s5n,'s4_arm_rows':sum(refs.values()),
                             's4_arm_rows_outside_physical_s5':sum(v for k,v in refs.items() if k>=s5n),
                             'distinct_oob_s4_arm_ordinals':sum(k>=s5n for k in refs),
                             'max_s4_arm_ordinal':max(refs)}
        if p==19489:
            stats['pdx_missing_ordinals_also_in_s4_arms']=sum(k.edge in refs for k in distinct)
    need(s4_controls['19489']['s4_arm_rows_outside_physical_s5']>0,
         'other physical key references unexpectedly all resolve')
    return {'schema':'mf007-ce-pdx-physical-ref-negative-controls-v1','base_commit':BASE,
            'source':source,'paired_physical_occurrences':42,'projected_identities':len(invalid[0]),
            'distinct_bad_keys':len(distinct),'parcel_number':19489,
            'neighbour_s4_incidence_controls':s4_controls,'physical_S5_count':n,
            'physical_S4_slot_count':nh,'low_ordinal_range':[min(k.edge for k in distinct),max(k.edge for k in distinct)],
            'apparently_in_range_same_parcel':dict(retained),'negative_counts':dict(stats),
            'hypothesis_fixed_alternate_parcel_full_match':any(v==len(invalid[0]) for v in alternate.values()),
            'max_identical_alternate_parcel_hypothesis_support':max(alternate.values(),default=0),
            'nearby_threshold_lattice_units':LIMIT,'ordered_control_projection_sha256':sourcehash.hexdigest(),
            'original_issue_cause_established':False,'nearest_edge_is_not_a_binding':True,
            'reassignment_performed':False,'native_provider':False,'installed':False,'release':'NO_GO'}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('repo',type=Path);p.add_argument('media',type=Path)
    print(json.dumps(experiment(**vars(p.parse_args())),sort_keys=True,indent=2))

