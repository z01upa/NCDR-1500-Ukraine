#!/usr/bin/env python3
"""Look for positive direct evidence of lost S10 vertices between original editions."""
from argparse import ArgumentParser
from collections import defaultdict,Counter
from hashlib import file_digest
from pathlib import Path
from math import cos,floor,hypot,pi
import json, os, sys
from edition_metric import PINS
from s5_common import sources, layout, parcel

RAD=pi/18_000_000
US_FT=1200/3937
A=6378137*RAD/US_FT
B=6356752.3*RAD/US_FT
FLAGS_TOPOLOGY=0x3000

def point(a,b):
    return floor(hypot(abs(b[0]-a[0])*A*cos(((a[1]+b[1])//2)*RAD),abs(b[1]-a[1])*B)+.5)

def inline(shape):
    return sum(point(a,b) for a,b in zip(shape,shape[1:]))

def is_subsequence(small,big):
    # Match exact ordered vertices, preserving repeated coordinates and both endpoints.
    if not 2<len(small)<len(big) or small[0]!=big[0] or small[-1]!=big[-1]:
        return False
    it=iter(big[1:-1])
    return all(any(g==w for g in it) for w in small[1:-1])

def get(path,helpers):
    St,_,_,dual,rec,_,_=helpers
    with path.open("rb") as f:
        d=St.__new__(St);d.fd=f.fileno();d.length=os.fstat(d.fd).st_size
        r=d.read(16*2048,2048);vol=r[40:72].rstrip(b' ').decode('ascii').upper()
        if r[:7]!=b'\x01CD001\x01' or dual(r,128,2)!=2048 or file_digest(f,'sha256').hexdigest()!=PINS[vol]:
            raise ValueError("not pinned original disc")
        d.root=rec(r[156:156+r[156]])
        db=d.entries(d.entries(d.root)['DB'])
        mp=[k for k in db if k.endswith('.MP0')]
        if len(mp)!=1:raise ValueError("wrong member count")
        return vol,d.file(db[mp[0]])

def build(paths,helpers,stride):
    target=defaultdict(list); witness={}; C=Counter(); counts=defaultdict(Counter)
    for path in paths:
        if not ("CD_7184" in path.name or "CD_7186" in path.name):continue
        vol,mp=get(path,helpers);rows=layout(mp,helpers)
        for p,row in enumerate(rows):
            if p%stride!=0 and p not in (37,11214,11251):continue
            for i,f,opaque,L,pts,can in parcel(mp,row,p,helpers):
                if len(pts)<3 or not 0<L<50_000 or pts[0]==pts[-1]:continue
                if any(max(abs(b[0]-a[0]),abs(b[1]-a[1]))>=8192 for a,b in zip(pts,pts[1:])):continue
                k=inline(can)
                if L-k<2:continue
                target[can[0],can[-1]].append((vol,p,i,f,opaque,L,can,k))
                C['fit_rows']+=1
                C['fit_rows_'+vol]+=1
    C['distinct_endpoint_pairs']=len(target)
    matches=defaultdict(set)
    for path in paths:
        vol,mp=get(path,helpers); rows=layout(mp,helpers)
        for p,row in enumerate(rows):
            for i,f,opaque,L,pts,can in parcel(mp,row,p,helpers):
                hit=target.get((can[0],can[-1]))
                if not hit: continue
                for t_vol,t_p,t_i,t_f,t_op,t_L,t_can,t_k in hit:
                    if vol==t_vol:continue
                    key=(t_vol,t_p,t_i)
                    counts[vol]['cross_edition_same_endpoints_pairs']+=1
                    def observe(mode):
                        counts[vol][mode]+=1
                        matches[mode].add(key)
                        if (mode,vol) not in witness:
                            witness[mode,vol]={'fit_edition':t_vol,'fit_parcel':t_p,'fit_s5':t_i,'fit_flags':t_f,
                                'fit_opaque':t_op,'fit_L':t_L,'fit_num_vert':len(t_can),'fit_dist':t_k,
                                'holdout_edition':vol,'holdout_parcel':p,'holdout_s5':i,'holdout_flags':f,
                                'holdout_opaque':opaque,'holdout_L':L,'holdout_num_vert':len(can),'holdout_dist':inline(can)}
                    if L!=t_L:continue
                    observe('same_word')
                    if can==t_can:observe('same_full_geometry')
                    if opaque!=t_op or (f&~FLAGS_TOPOLOGY)!=(t_f&~FLAGS_TOPOLOGY):continue
                    observe('same_word_flags_opaque')
                    if is_subsequence(t_can,can):
                        observe('proper_ordered_dense_superset')
                        if inline(can)==L:observe('proper_dense_and_exact_distance')
                    if is_subsequence(can,t_can):
                        observe('proper_ordered_simplified_subsequence')
    return dict(scope='targeted original cross-edition controls; no writer',
                recipe='fixed b=6356752.3; fit BNL/SC every stride parcel + 37,11214,11251; shaped word 1..49999 but positive discrepancy ≥2 and all decoded chords under 8192 lattice each axis',
                stride=stride,targets=dict(C), by_other_edition={k:dict(v) for k,v in counts.items()},
                distinct_fit_records_with_match={k:len(v) for k,v in matches.items()},
                witnesses={k+'/'+d:v for (k,d),v in witness.items()})

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for n in ('reader','shape','root'): p.add_argument(n,type=Path)
    p.add_argument('isos',type=Path,nargs='+')
    p.add_argument('--stride',type=int,default=41)
    a=p.parse_args()
    h=sources(a.root,a.reader,a.shape)
    print(json.dumps(build(a.isos,h,a.stride),sort_keys=True,indent=2))

