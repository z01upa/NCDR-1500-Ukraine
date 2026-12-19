#!/usr/bin/env python3
"""Blind UK replay of frozen BNL straight-edge hypothesis and explicit negatives."""
import argparse, collections, json, math
from pathlib import Path
from heldout_uk import Image, parcel, compare, RAD

UK="295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb"
A=6378137*RAD/(1200/3937)
B=A*(1-1/298.257223563)
A_INT=6378137*RAD/.3048
B_INT=A_INT*(1-1/298.257223563)
METHODS=("frozen_survey_integer_midpoint_round_chords",
         "negative_international_foot_same_midpoint",
         "negative_survey_unquantized_midpoint",
         "negative_survey_floor_chord",
         "survey_round_after_sum_integer_midpoint")

def trial(img):
    tally=collections.defaultdict(collections.Counter)
    errs={}
    worst={}
    for p in range(len(img.rows)):
        for e,f,q,L,g,u,v in parcel(img,p):
            d=[];i=[];s=[]; n=0; rounded=0; delta_zero=0
            for (x0,y0),(x1,y1) in zip(g,g[1:]):
                x=abs(x1-x0);y=abs(y1-y0);lat=y0+y1
                ci=math.cos((lat//2)*RAD); cs=math.cos(lat*RAD/2)
                a=math.hypot(x*A*ci,y*B)
                d.append(a)
                n+=math.floor(a)
                i.append(math.floor(math.hypot(x*A_INT*ci,y*B_INT)+.5))
                s.append(math.floor(math.hypot(x*A*cs,y*B)+.5))
                rounded+=math.floor(a+.5)
                delta_zero+=not (x or y)
            tests=(rounded,sum(i),sum(s),n,math.floor(math.fsum(d)+.5))
            label="straight" if len(g)==2 else "with_interior"
            for k in ("all",label):
                for m,vv in zip(METHODS,tests):
                    arr=tally[k,m];err=vv-L
                    arr["n"]+=1;arr["exact"]+=not err
                    arr["within_1"]+=abs(err)<=1;arr["within_2"]+=abs(err)<=2
                    arr["abs_total"]+=abs(err);arr["signed_total"]+=err
                    arr["over_1000"]+=abs(err)>1000
                    if err and (k,m) not in errs:
                        errs[k,m]=dict(parcel=p,S5=e,stored=L,predicted=vv,vertices=len(g),zero_chords=delta_zero)
                    if abs(err)>arr["max_abs"]:
                        arr["max_abs"]=abs(err)
                        worst[k,m]=dict(parcel=p,S5=e,stored=L,predicted=vv,vertices=len(g),zero_chords=delta_zero)
    return {"scope":"blind heldout UK, fixed parameters from original BNL, read-only independent parser",
            "label":img.label,"iso_sha256":img.iso,"member_sha256":img.member,"parcels":len(img.rows),
            "frozen_coefficients":{"north":B,"east_before_cos":A,"longitude_degree_per_cell":.00001,
                "latitude_operand":"floor arithmetic mean of two stored integer latitudes",
                "feet_conversion_m_per_unit":1200/3937},
            "strata":{label:{m:{**tally[label,m],"first_error":errs.get((label,m)),
                                              "max_error_witness":worst.get((label,m))}
                               for m in METHODS} for label in ("all","straight","with_interior")},
            "curves_claimed_universal":False,"native_acceptance":False,"release":"NO_GO"}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso",type=Path);p.add_argument("--iso-sha256",default=UK)
    a=p.parse_args()
    print(json.dumps(trial(Image(a.iso,a.iso_sha256)),sort_keys=True,indent=2))

