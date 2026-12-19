#!/usr/bin/env python3
"""Test three non-oracle S10 lift hypotheses with the independent survey-foot recipe."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import statistics
from metric_exception_inputs import MEDIA,disc_member,layout,parcel,sources
from metric_exception_audit import P, RAD, minimum_l2, oppose_terminal

# Same candidate as the independent straight-edge lane. Positive-latitude
# originals only: Python //2 is therefore equal to truncation toward zero.
R_MAJOR=6378137
R_MINOR=6356752.3
FT=1200/3937
X=R_MAJOR*RAD
Y=R_MINOR*RAD

def smooth(a,b):
    return math.hypot((b[0]-a[0])*X*math.cos(((a[1]+b[1])//2)*RAD),(b[1]-a[1])*Y)/FT

def metric(g):
    return sum(math.floor(smooth(a,b)+.5) for a,b in zip(g,g[1:]))

def materialize(g,fn):
    ds=tuple(zip(*(tuple(u-v for u,v in zip(b,a)) for a,b in zip(g,g[1:]))))
    xx,yy=(fn(d)[0] for d in ds)
    out=[g[0]]
    for x,y in zip(xx,yy):
        a,b=out[-1]
        out.append((a+x,b+y))
    if out[-1]!=g[-1]:
        raise AssertionError("lift modified endpoint")
    return out

def envelope_optimum(g):
    """Exact DP within endpoint envelope ±P/2, always including raw vertices."""
    first,last=g[0],g[-1]
    samples=[(first,)]
    for z in g[1:-1]:
        coordinate_sets=[]
        for a,b,c in zip(first,last,z):
            lo,hi=min(a,b)-P//2,max(a,b)+P//2
            kmin=-((c-lo)//P); kmax=(hi-c)//P
            coordinate_sets.append(sorted({c}|{c+k*P for k in range(kmin,kmax+1)}))
        samples.append(tuple((x,y) for x in coordinate_sets[0] for y in coordinate_sets[1]))
    samples.append((last,))
    prev_cost=[0.]
    predecessors=[]
    for a,b in zip(samples,samples[1:]):
        result=[min((c+smooth(x,y),i) for i,(x,c) in enumerate(zip(a,prev_cost))) for y in b]
        prev_cost=[c for c,i in result]
        predecessors.append([i for c,i in result])
    i=0
    out=[last]
    for states,prev_idx in zip(reversed(samples[:-1]),reversed(predecessors)):
        i=prev_idx[i];out.append(states[i])
    out.reverse()
    assert all((q-u)%P==0 for a,b in zip(g,out) for q,u in zip(a,b))
    return out

def audit(iso,ed,h,known=frozenset()):
    b=disc_member(iso,ed,h);rows=layout(b,h)
    report={};case_rows={};canonical=set()
    for p,row in enumerate(rows):
        q=parcel(b,row,p,h)
        for e,f,op,W,g,canon in q:
            if len(g)<3:
                continue
            d=tuple(zip(*(tuple(u-v for u,v in zip(b,a)) for a,b in zip(g,g[1:]))))
            if not any(max(dd)-min(dd)>P for dd in d):
                continue
            canonical.add(canon)
            fits=dict(raw=metric(g),min_L2=metric(materialize(g,minimum_l2)),
                      oppose_terminal=metric(materialize(g,oppose_terminal)),
                      shortest_envelope=metric(envelope_optimum(g)))
            outs=('all','not_seen_in_BNL' if canon not in known else 'seen_in_BNL')
            for group in outs:
                report.setdefault(group,{})
                for label,v in sorted(fits.items()):
                    val=abs(v-W)
                    report[group].setdefault(label,([],Counter()))
                    arr,c=report[group][label]
                    arr.append((val,p,e,W,v))
                    base=abs(fits['raw']-W)
                    c['worse' if val>base else 'better' if val<base else 'same']+=1
                    if val==0 and base: c['recovered_exact']+=1
                    if val and base==0: c['lost_exact']+=1
            states={'BNL':{(3409,1),(3931,2),(3428,392),(3428,394),(848,242)},
                    'SC':{(4745,4),(4745,1),(9324,2),(2385,1),(2215,3),(4773,4),(9480,396)}}[ed]
            if (p,e) in states:
                case_rows[f"{p}/{e}"]=dict(stored=W,**fits)
    out={}
    for k,hits in report.items():
        out[k]={}
        for name,(rows,c) in hits.items():
            scores=[x[0] for x in rows]
            out[k][name]=dict(n=len(rows),max_case=max(rows),exact=scores.count(0),
                within_2=sum(a<=2 for a in scores),MAE=statistics.fmean(scores),transitions=c)
    return dict(source=ed,ISO_sha256=MEDIA[ed][0],MP0_sha256=MEDIA[ed][3],groups=out,cases=case_rows),canonical

def run(bnl,sc,reader,shape,root):
    h=sources(root,reader,shape)
    a,k=audit(bnl,'BNL',h);b,z=audit(sc,'SC',h,k)
    return dict(BNL=a,SC=b,shared_exact_shapes=len(k&z),
        scope='read only: diagnostic S10 alternative shapes; no length candidate written or OEM contract asserted',
        coefficients=dict(major=R_MAJOR,minor=R_MINOR,survey_foot_m=FT,rad_per_tick=RAD),
        release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for q in ('bnl','sc','reader','shape','root'):
        p.add_argument(q,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
