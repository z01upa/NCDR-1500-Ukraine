#!/usr/bin/env python3
"""Independent straight-wire UK replay of the later all-edition rounded-axis model."""
import argparse, json, math
from pathlib import Path
from heldout_uk import Image, parcel, RAD
from frozen_survey_uk import UK

A_M=6378137.0
B_M=6356752.3
UNIT=1200/3937
SCALE=RAD/UNIT

def audit(d):
    bounds={"a_m_given_b": [[0,None],[10**9,None]],
            "b_m_given_a": [[0,None],[10**9,None]]}
    counts={"all_records":0,"straight":0,"exact":0,"lower_half_slack_1e_minus_7":0,
            "upper_half_slack_1e_minus_7":0}
    errors=[]
    def update(key,sl,x,y,L,p,e):
        # x is a fixed side component, y is positive scaling of the unknown.
        w=x*x
        lo=math.sqrt(max(0,(L-.5)**2-w))/y
        hi2=(L+.5)**2-w
        q=[p,e,L]
        if hi2<0:
            raise ValueError(f"fixed component violates upper bound at {q}")
        hi=math.sqrt(hi2)/y
        if lo>sl[0][0]:sl[0]=[lo,q]
        if hi<sl[1][0]:sl[1]=[hi,q]
    for p in range(len(d.rows)):
        for e,f,o,L,g,u,v in parcel(d,p):
            counts["all_records"]+=1
            if len(g)!=2:continue
            counts["straight"]+=1
            (x,y),(x2,y2)=g
            cx=abs(x2-x)*SCALE*math.cos(((y+y2)//2)*RAD)
            cy=abs(y2-y)*SCALE
            a=A_M*cx;b=B_M*cy
            q=math.hypot(a,b)
            v=math.floor(q+.5)
            if v==L:counts["exact"]+=1
            elif len(errors)<16:errors.append([p,e,L,v])
            counts["lower_half_slack_1e_minus_7"]+=abs(q-(L-.5))<=1e-7
            counts["upper_half_slack_1e_minus_7"]+=abs(q-(L+.5))<=1e-7
            if cy:update("b",bounds["b_m_given_a"],a,cy,L,p,e)
            if cx:update("a",bounds["a_m_given_b"],b,cx,L,p,e)
    return dict(scope="independent host replay after refinement, not blind fit/qualification",
                label=d.label,iso_sha256=d.iso,member_sha256=d.member,parcels=len(d.rows),
                counted=counts,first_errors=errors,
                N_axes={"semi_major_m":A_M,"semi_minor_m":B_M,"survey_foot_m":UNIT},
                axis_feasible_interval_conditional_lower_inclusive_upper_exclusive=bounds,
                conditional_interval_is_approximate_float64=True,author_curves_not_qualified=True,
                native_acceptance=False,release="NO_GO")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso",type=Path);p.add_argument("--iso-sha256",default=UK)
    a=p.parse_args()
    print(json.dumps(audit(Image(a.iso,a.iso_sha256)),sort_keys=True,indent=2))

