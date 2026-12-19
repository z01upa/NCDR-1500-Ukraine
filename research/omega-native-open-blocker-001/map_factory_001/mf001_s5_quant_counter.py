#!/usr/bin/env python3
"""Read-only S5 counterexample to per-vertex displaying/coordinate rounding."""
from argparse import ArgumentParser
import json
from math import pi,hypot,cos,floor
from pathlib import Path
import s5_common as s
RAD=pi/18_000_000
AX_A=6378137.0
AX_B=6356752.3
US_FT=1200/3937
E=AX_A*RAD/US_FT
N=AX_B*RAD/US_FT
TARGETS={'BNL':[(37,8),(37,161),(3409,1)],'SC':[(11214,100),(11251,418),(4745,4)]}

def oracle(a,b):
    # Valid for Northern Hemisphere; disallow a silent negative odd-lat rounding decision.
    assert a[1]>=0 and b[1]>=0
    dx,dy=abs(b[0]-a[0]),abs(b[1]-a[1])
    f1=E*dx*cos(((a[1]+b[1])//2)*RAD)
    f2=N*dy
    return hypot(f1,f2)

def bound(a,b,d):
    """||vector error|| bound, ±d grid cells for *every* x/y component."""
    assert d>=0
    dx=abs(b[0]-a[0])
    # Changes to either endpoint are independent, hence |Δdx|, |Δdy|≤2d. Cosine
    # is 1-Lipschitz in radians; midpoint perturbation (if the unknown original
    # inputs used a real midpoint) is ≤ d + .5 units vs the stored integer midpoint.
    cap=hypot(E*(2*d+dx*(d+.5)*RAD),N*(2*d))
    base=oracle(a,b)
    return {'base':base, 'raw_error_bound':cap, 'lower_q':floor(max(0,base-cap)+.5),
            'upper_q':floor(base+cap+.5)}

def run(iso,reader,shape,root):
    helpers=s.sources(root,reader,shape)
    which=[k for k,vs in s.MEDIA.items() if vs[1] in iso.name]
    s.need(len(which)==1 and which[0] in TARGETS,'need pinned original BeNeLux or Scandinavia')
    key=which[0]
    mp=s.disc_member(iso,key,helpers);rows=s.layout(mp,helpers)
    result=[]
    for p,i in TARGETS[key]:
        j,f,opaque,L,pts,_=s.parcel(mp,rows[p],p,helpers)[i]
        s.need(j==i,'physical ordinal changed')
        spans=[bound(a,b,1.) for a,b in zip(pts,pts[1:])]
        predicted=sum(floor(q['base']+.5) for q in spans)
        lo=sum(q['lower_q'] for q in spans);hi=sum(q['upper_q'] for q in spans)
        dxmax=max(abs(a[0]-b[0]) for a,b in zip(pts,pts[1:]))
        dymax=max(abs(a[1]-b[1]) for a,b in zip(pts,pts[1:]))
        result.append(dict(parcel=p,s5=i,flags=f,stored=L,predicted=predicted,vertices=len(pts),
                           target_ordinate_unit=0.00001,max_abs_decoded_step=[dxmax,dymax],
                           all_decoded_steps_fit_int16=dxmax<32768 and dymax<32768,
                           all_vertices_perturbed_up_to_one_grid_unit_each_axis_interval=[lo,hi],
                           excludes_rounding_only=not lo<=L<=hi,chords=spans))
    return dict(edition=key, media_sha256=s.MEDIA[key][0], mp0_sha256=s.MEDIA[key][3],
                purpose='bound changes to same decoded topology; does not prove omitted vertices or OEM scale elsewhere',
                result=result)

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for k in ('iso','reader','shape','root'):p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(run(**vars(a)),sort_keys=True,indent=2))

