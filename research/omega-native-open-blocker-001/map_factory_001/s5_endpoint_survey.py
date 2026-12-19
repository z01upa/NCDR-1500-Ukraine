#!/usr/bin/env python3
"""Compare two S5 length hypotheses on the 237 BeNeLux same-XY controls."""
from collections import Counter, defaultdict
from hashlib import sha256
from math import cos, floor, hypot, pi
from pathlib import Path
import argparse
import json

from s5_endpoint_audit import model, need, parcels, parse, read_iso, shape_sig

RAD=pi/18_000_000
A=6378137.0
B=A*(1-1/298.257223563)
SFOOT=1200/3937
AA=A*RAD/SFOOT
BB=B*RAD/SFOOT


def surveyed(points):
    vals=[]
    for a,b in zip(points,points[1:]):
        latitude = (a[1]+b[1])//2  # All targeted controls in positive-latitude domain.
        need(latitude>=0, 'southern hemisphere outside original controls')
        vals.append(hypot((b[0]-a[0])*AA*cos(latitude*RAD),(b[1]-a[1])*BB))
    return sum(floor(x+.5) for x in vals), floor(sum(vals)+.5)


def compare(iso, receipt):
    d=json.loads(receipt.read_text())
    label,member,pin,mp=read_iso(iso)
    need(label==d['label']=='CD_7184' and pin==(d['original_iso_sha256'],d['mp0_sha256']),'wrong receipt inputs')
    controls=d['endpoint_disagreement_rows']
    need(len(controls)==237,'not complete 237-row census')
    roots=defaultdict(set)
    for r in controls:
        roots[r["p"]].update(r[k]['edge'] for k in ('left','right'))
    choices={}
    for p,page in parcels(mp):
        if p in roots:
            for r in parse(page):
                if r[0] in roots[p]:
                    choices[p,r[0]]=r
    hist=defaultdict(Counter)
    bad=[]
    case_hash=sha256()
    for rec in controls:
        p=rec['p']
        l,r=(choices[p,rec[k]['edge']] for k in ('left','right'))
        L,R=l[4],r[4]
        need((l[5][0],l[5][-1])==(r[5][0],r[5][-1]) and L!=R,'not a same-XY length disagreement')
        for row,k in ((l,'left'),(r,'right')):
            need(row[4]==rec[k]['length'] and shape_sig(row[5])==rec[k]['geometry_sha256'],
                 'geometry or length does not match original receipt')
        item=dict(parcel=p,S5_ordinals=[l[0],r[0]],lengths=[L,R],vertex_counts=[len(l[5]),len(r[5])],
                  endpoint_tags=[l[6],r[6]],exact_leg_rule=[*surveyed(l[5]),*surveyed(r[5])])
        for method,model_f in [('q13_smooth',model),('survey_integer_midlatitude',surveyed)]:
            x,y=map(model_f,(l[5],r[5]))
            t=hist[method]
            t['left_exact']+=x[0]==L
            t['right_exact']+=y[0]==R
            t['both_exact']+=x[0]==L and y[0]==R
            t['at_least_one_exact']+=x[0]==L or y[0]==R
            t['correct_delta_sign']+=(y[0]-x[0])*(R-L)>0
            t['aggregate_round_both_exact']+=x[1]==L and y[1]==R
            t['max_individual_abs_residual']=max(t['max_individual_abs_residual'],abs(x[0]-L),abs(y[0]-R))
            t['max_delta_abs_residual']=max(t['max_delta_abs_residual'],abs((y[0]-x[0])-(R-L)))
            if method=='survey_integer_midlatitude' and (x[0]!=L or y[0]!=R):
                bad.append(item)
        case_hash.update(json.dumps(item,sort_keys=True,separators=(',',':')).encode()+b'\n')
    return dict(scope='read-only same-endpoint controls; independent replay, not a shape writer',
                original_iso_sha256=pin[0],mp0_sha256=pin[1],mp0_member='DB/'+member,controls=len(controls),
                hypotheses=hist,survey_failed_controls=bad,new_control_sha256=case_hash.hexdigest())

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('iso',type=Path);p.add_argument('original_endpoint_receipt',type=Path)
    a=p.parse_args()
    print(json.dumps(compare(a.iso,a.original_endpoint_receipt),sort_keys=True,separators=(',',':')))

