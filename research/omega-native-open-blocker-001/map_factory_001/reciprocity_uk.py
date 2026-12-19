#!/usr/bin/env python3
"""UK counterpart test independent of matching lengths and interior geometry."""
from __future__ import annotations
import argparse, collections, hashlib, json, math, struct
from pathlib import Path
from heldout_uk import CAT, PAIR, RAD, Image, coord, parcel, compare
VALIDATED_UK_ISO="295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb"

def coordinate_allowance(path):
    # Conservative hypothetical same-source grid model: each stored coordinate
    # may move by one full grid unit in either direction. Differences can move
    # by two units; mean latitude by one. Segment bounds need not be jointly attainable.
    n=(29819/8192); e=(29918/8192)
    lo=hi=0
    for a,b in zip(path,path[1:]):
        dx,dy=(abs(b[k]-a[k]) for k in range(2))
        lat=abs(a[1]+b[1])/2
        cmin=math.cos((lat+1)*RAD)
        cmax=math.cos(max(0,lat-1)*RAD)
        lo+=math.floor(math.hypot(max(0,dx-2)*e*cmin,max(0,dy-2)*n)+.5)
        hi+=math.floor(math.hypot((dx+2)*e*cmax,(dy+2)*n)+.5)
    return lo,hi

def clean(path):
    # A direction-independent geometric equivalence test omits null runs and
    # strictly co-directed collinear subdivisions, never reversals/turns.
    q=[]
    for c in path:
        if q and q[-1]==c:continue
        while len(q)>=2:
            a,b=q[-2],q[-1]; x,y=b[0]-a[0],b[1]-a[1];u,v=c[0]-b[0],c[1]-b[1]
            if x*v==y*u and x*u+y*v>0:q.pop()
            else:break
        q.append(c)
    return tuple(q)

def digest(path):
    h=hashlib.sha256()
    for a,b in path:h.update(struct.pack("<ii",a,b))
    return h.hexdigest()

def analyze(iso,expected,stride):
    di=Image(iso,expected)
    groups=collections.defaultdict(list)
    stats=collections.Counter()
    witnesses={}; most=None;case_metrics=collections.Counter()
    for p in range(0,len(di.rows),stride):
        for e,f,o,L,shape,u,v in parcel(di,p):
            stats["physical_records"]+=1
            modes=f&0x3000
            if modes in (0x1000,0x2000):
                stats["one_foreign_endpoint"]+=1
                ends=shape[0],shape[-1]
                # NO identical polyline/length requirement; strip S10-existence flag too.
                by=ends,f&~0xb000,o
                groups[by].append((p,e,f,L,shape,u,v))
            elif modes==0x3000:
                stats["two_foreign_endpoints"]+=1
            if L<=7:
                case_metrics[f"encoded_{L}"]+=1
            raw=compare(shape)[0][0]
            if raw==L:continue
            lo,hi=coordinate_allowance(shape)
            if lo<=L<=hi:continue
            k="below_hypothetical_grid_envelope" if L<lo else "above_hypothetical_grid_envelope"
            stats[k]+=1
            observed=dict(parcel=p,S5=e,length=L,raw_model=raw,lo=lo,hi=hi,vertices=len(shape),
                          polyline_sha256=digest(shape))
            witnesses.setdefault(k,observed)
            barrier=max(lo-L,L-hi)
            if most is None or barrier>most[0]:most=(barrier,observed)
    candidates=[]
    for ((a,b),flags,opaque),seq in groups.items():
        A=[x for x in seq if x[2]&0x3000==0x1000]; B=[x for x in seq if x[2]&0x3000==0x2000]
        if not (A and B):
            stats["one_sided_groups"]+=1;continue
        if len(A)!=1 or len(B)!=1:
            stats["ambiguous_groups"]+=1;continue
        x,y=A[0],B[0]
        if x[0]==y[0] or a==b:
            stats["same_parcel_or_coincident_candidates"]+=1;continue
        candidates.append((a,b,x,y))
    need={pt for a,b,_,_ in candidates for pt in (a,b)}
    owners={}
    for p in range(0,len(di.rows),stride):
        blob=di.decode(p)
        rows=list(PAIR.iter_unpack(blob[:44]))
        xy=coord(memoryview(blob)[rows[0][0]:rows[1][0]],rows[0][1],False)
        for i,pt in enumerate(xy):
            if pt not in need:continue
            if pt in owners:owners[pt]=None
            else:owners[pt]=(p,i)
    for a,b,x,y in candidates:
        stats["two_way_unique_typed_endpoint_groups"]+=1
        if owners[a]!=(y[0],y[5]) or owners[b]!=(x[0],x[6]):
            stats["ambiguous_or_mismatched_global_S0_head"]+=1;continue
        stats["both_S0_heads_unique_across_sample"]+=1
        g=x[4]==y[4]
        l=x[3]==y[3]
        form=("same_shape" if g else "different_shape")+("_word_equal" if l else "_word_differs")
        stats[form]+=1
        if not g or not l:
            stats["geometrically_equivalent_after_collinear_reduction"]+=clean(x[4])==clean(y[4])
            witnesses.setdefault(form,[
                dict(parcel=w[0],S5=w[1],flags=f"0x{w[2]:04x}",length=w[3],
                     vertex_count=len(w[4]),polyline_sha256=digest(w[4])) for w in (x,y)])
    fixed=synth_negative()
    return {"scope":"original ISO host verification, no OEM authoring claim and no file writes",
        "label":di.label,"iso_sha256":di.iso,"member_sha256":di.member,"sample_stride":stride,
        "counts":dict(stats),"minimum_data":dict(case_metrics),"witnesses":witnesses,
        "largest_gap_to_hypothetical_grid_envelope":most,"test_arithmetic_controls":fixed,
        "copy_pairing_is_source_id":False,"rating":"NO_GO"}

def synth_negative():
    p=((0,0),(0,2),(0,4))
    q=((0,0),(0,4))
    r=((0,0),(0,8),(0,4))
    clo,chi=coordinate_allowance(p)
    allv={
        "redundant_collinear_vertex_removed":clean(p)==clean(q),
        "backtracking_vertex_not_removed":clean(r)!=clean(q),
        "grid_envelope_includes_unshifted_model":clo<=compare(p)[0][0]<=chi,
        "grid_envelope_excludes_impossible_value":9999>chi,
    }
    if not all(allv.values()):raise AssertionError("negative controls")
    return allv

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso",type=Path)
    p.add_argument("--iso-sha256",default=VALIDATED_UK_ISO)
    p.add_argument("--stride",type=int,default=1)
    a=p.parse_args()
    if a.stride<1:raise ValueError("invalid stride")
    print(json.dumps(analyze(a.iso,a.iso_sha256,a.stride),sort_keys=True,indent=2))

