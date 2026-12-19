#!/usr/bin/env python3
"""Exhaustive straight-S5 controls for near-half ties, no fit to regional outcomes."""
import argparse
from collections import Counter
from hashlib import file_digest,sha256
from pathlib import Path
import json
import os
import sys
import numpy as np
from edition_metric import PINS,RAD,A,B
def run(path,src,prior):
    sys.path.insert(0,str(prior))
    from s5_common import sources,layout,parcel
    helpers=sources(src,src/'tools/NCDR224_INDEPENDENT_VERIFIER.py',src/'genesis_003/map_factory_length.py')
    St,_,_,dual,record,_,_=helpers
    with path.open('rb') as f:
        d=St.__new__(St);d.fd=f.fileno();d.length=os.fstat(d.fd).st_size
        raw=d.read(16*2048,2048);vol=raw[40:72].rstrip(b' ').decode('ascii').upper()
        h=file_digest(f,'sha256').hexdigest()
        if h!=PINS[vol] or raw[:7]!=b'\x01CD001\x01' or dual(raw,128,2)!=2048:raise ValueError('bad media')
        d.root=record(raw[156:156+raw[156]])
        db=d.entries(d.entries(d.root)['DB'])
        mp0=d.file(db[next(k for k in db if k.endswith('.MP0'))])
    rows=layout(mp0,helpers); aa,bb=A*RAD*(3937/1200),B*RAD*(3937/1200)
    wrong=Counter(); samples={}; n=0; closest_below=None;closest_above=None; feasible_low=-1e99;feasible_high=1e99
    for p,row in enumerate(rows):
        q=[e for e in parcel(mp0,row,p,helpers) if len(e[4])==2]
        if not q:continue
        v=np.asarray([e[4] for e in q]); y=np.asarray([e[3] for e in q]);ids=np.asarray([e[0] for e in q])
        dx,dy=np.abs(v[:,0]-v[:,1]).T;n+=len(y)
        mid=(v[:,0,1]+v[:,1,1])//2
        cos=np.cos(mid*RAD); c0=dx*aa*cos; c1=dy*bb; base=np.hypot(c0,c1)
        # Interval for a single additive correction before floor(x+1/2).
        feasible_low=max(feasible_low,float(np.max(y-.5-base)))
        feasible_high=min(feasible_high,float(np.min(y+.5-base)))
        # Use separately specified hypotheses: float32 at specific stages, rounded Earth axes,
        # or truncation of the positive raw chord to six/five decimal places before quantization.
        variants=dict(double=base,
          f32_before_round=base.astype(np.float32).astype(np.float64),
          f32_components=np.hypot(c0.astype(np.float32),c1.astype(np.float32)).astype(np.float64),
          f32_coeffs=np.hypot(dx*float(np.float32(aa))*cos,dy*float(np.float32(bb))),
          f32_cos=np.hypot(dx*aa*cos.astype(np.float32).astype(np.float64),c1),
          rounded_b_1dp=np.hypot(c0,dy*round(B,1)*RAD*(3937/1200)),
          pi_8dp=np.hypot(dx*A*np.cos(mid*(3.14159265/18e6)),dy*B)*(3.14159265/18e6)*(3937/1200),
          round5_then_halfup=np.floor(base*1e5+.5)/1e5,
          tie_to_even=np.rint(base)-.5)
        for model,x in variants.items():
            z=np.floor(x+.5).astype(np.int64)
            bad=np.flatnonzero(z!=y);wrong[model]+=len(bad)
            lim=100 if model=='double' else 3
            if len(bad) and len(samples.setdefault(model,[]))<lim:
                samples[model].extend(dict(parcel=p,s5=int(ids[i]),expected=int(y[i]),got=int(z[i]),raw=float(x[i]),base=float(base[i]),dx=int(dx[i]),dy=int(dy[i]),mid=int(mid[i])) for i in bad[:lim-len(samples[model])])
    return dict(volume=vol,iso_sha256=h,mp0_sha256=sha256(mp0).hexdigest(),rows=n,
                mismatches=dict(wrong),witnesses=samples,
                constant_additive_pre_round_interval=dict(inclusive_lower=feasible_low,exclusive_upper=feasible_high),
                release='NO_GO')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('iso','source','prior_s5'):p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.iso,a.source,a.prior_s5),indent=2,sort_keys=True))
