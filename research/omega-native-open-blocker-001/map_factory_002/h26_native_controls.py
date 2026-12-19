#!/usr/bin/env python3
"""Choose small deterministic native controls from exact H26 crosswalk and authored wire."""
from __future__ import annotations
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from native_author_metric import EDGE, H26, hexkey, need

CROSSWALK='1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7'
PIVOTS=((80,24),(39,21))


def select(before,after,cross,root,reader,shape,standard,after_sha):
    sys.path.insert(0,str(standard))
    from s5_common import layout, sources, load_bound_file
    h=sources(root,reader,shape)
    a=load_bound_file(before,H26)
    b=load_bound_file(after,after_sha)
    x=json.loads(load_bound_file(cross,CROSSWALK))
    pl=layout(b,h)
    need(len(pl)==len(layout(a,h))==82 and b[64:84]==a[64:84],'not H26-metric shape')
    physical={}
    kosmichna=set()
    for p,(at,n,z) in enumerate(pl):
        page=h[1](b[at:at+z],n)[1]
        start,nr,end=struct.unpack_from('<HHH',page,20)
        need(end-start==nr*EDGE.size and end<=len(page),'wire S5 extent')
        s7,n7,s8=struct.unpack_from('<HHH',page,28)
        need(s8-s7==7*n7 and s8<=len(page),'S7 extent')
        kosmichna.update((p,e) for e,tag,rd in struct.iter_unpack('<HBI',page[s7:s8]) if rd==1106)
        for e,(flags,opaque,u,v,L) in enumerate(EDGE.iter_unpack(page[start:end])):
            need(0<L<=0x7fffffff,'unsupported length for current native controls')
            physical[p,e]=(L,(flags>>3)&15,flags)
    need(len(physical)==116090,'H26 physical cardinality changed')
    bycopy={}
    lawful=[]
    pivot_groups=[]
    subset=set(PIVOTS)
    for row in x['records']:
        copies=tuple(sorted((int(c[0]),int(c[1])) for c in row[7]))
        for k in copies:
            need(k in physical and k not in bycopy,'bad H26 physical crosswalk coverage')
            bycopy[k]=copies
        if len(copies)==2:
            ca,cb=(physical[k]for k in copies)
            need(copies[0][0]!=copies[1][0] and ca[0]==cb[0] and
                 (ca[2]^cb[2])==0x3000 and (ca[2]&0x3000) in (0x1000,0x2000),
                 'wrong reciprocal locality or wire length')
            lawful.append(copies)
            if set(copies).intersection(subset):
                pivot_groups.append(copies)
    need(len(bycopy)==len(physical) and len(lawful)==1437,'incomplete H26 reciprocal proof')
    choosen_pairs=sorted(set(pivot_groups))
    # Find the actual reciprocal attached to the same frozen street RD domain.
    kosi_copies=[pair for pair in lawful if set(pair)<=kosmichna]
    need(len(kosmichna)==48 and len(kosi_copies)==1,'frozen H26 KOSMICHNA S7 reciprocal domain changed')
    choosen_pairs=sorted(set(choosen_pairs+kosi_copies))
    for p in choosen_pairs: subset.update(p)
    def edge_rank(k):
        return (k[0] not in {p for p,e in subset},k)
    lo=min(t[0] for t in physical.values())
    hi=max(t[0] for t in physical.values())
    lo_edge=min((k for k,t in physical.items() if t[0]==lo),key=edge_rank)
    subset.add(lo_edge)
    hi_edge=min((k for k,t in physical.items() if t[0]==hi),key=edge_rank)
    subset.add(hi_edge)
    typed= [k for k,t in physical.items() if 1<=t[1]<=10]
    chosen_typed=min(typed,key=edge_rank) if typed else None
    if chosen_typed is not None:
        subset.add(chosen_typed)
    args=[s for p,e in sorted(subset-set(sum((list(x)for x in choosen_pairs),[])))
          for s in ('--edge',f'{p}:{e}')]
    args += [s for ((p,e),(f,g)) in choosen_pairs for s in ('--reciprocal',f'{p}:{e}',f'{f}:{g}')]
    return dict(scope='host control selection from H26 pinned graph, not native output', release='NO_GO',
      source_parcels=len(pl), kosmichna_s7_physical_records=len(kosmichna),
      kosmichna_reciprocal_group=[[hexkey(v) for v in pair]for pair in kosi_copies], class_histogram=dict(Counter(y for _,y,_ in physical.values())),
      word2=sum(L==2 for L,_,_ in physical.values()),word3=sum(L==3 for L,_,_ in physical.values()),
      min_keys=[hexkey(lo_edge)], max_keys=[hexkey(hi_edge)],
      pivot_copy_pairs={hexkey(k):[hexkey(i) for i in bycopy[k]]for k in PIVOTS},
      nonzero_class_test_key=hexkey(chosen_typed) if chosen_typed is not None else None,
      plan=dict(cli=args,
       keys=[dict(key=hexkey(k),parcel=k[0],s5=k[1],length=physical[k][0],road_type_index=physical[k][1])
             for k in sorted(subset)],
       pairs=[[hexkey(v)for v in pair]for pair in choosen_pairs]))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for a in ('before','after','cross','root','reader','shape','standard'):p.add_argument(a,type=Path)
    p.add_argument('--after-sha',required=True)
    print(json.dumps(select(**vars(p.parse_args())),indent=2,sort_keys=True))

