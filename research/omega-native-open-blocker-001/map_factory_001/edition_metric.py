#!/usr/bin/env python3
"""Eight-disc S5 census and fixed length hypotheses. Read-only; never exports road geometry."""
import argparse
from hashlib import file_digest,sha256
from pathlib import Path
import json
import sys
import numpy as np

PINS={
'CD_7178':'6018955b273fb83966e38937f7b5eb84c37072b5e16fb21f62c5335774800811',
'CD_7182':'7e12d7e15ea10bcd82391eb4367f0e6a9861cdc200557c8d80fa099fdae83a28',
'CD_7183':'f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6',
'CD_7184':'0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd',
'CD_7185':'ac013b7717698b96147b6c339ef7d75ae61738be0d366a5bd9baf5f8f22ab119',
'CD_7186':'58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c',
'CD_7187':'9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7',
'CD_7188':'295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb',
}
RAD=np.pi/18_000_000
A=6378137.0
B=A*(1-1/298.257223563)
MODELS=('q13_chord','axes_us_survey_chord','axes_international_chord','local_wgs84_us_survey_chord','axes_us_survey_once','axes_us_survey_integer_mid_chord','axes_us_survey_integer_mid_once','axes_us_survey_rounded_b_chord','axes_us_survey_rounded_b_once')
GROUPS=('all','straight','curved','east_only','north_only','closed','external_endpoint')
def initialize():
    return dict(n=0,exact=0,within_one=0,absolute_sum=0,signed_sum=0,max_abs=-1)
def predictions(a,b,start):
    dx,dy=np.abs(b-a).T
    mid=(a[:,1]+b[:,1])*(RAD/2); co=np.cos(mid); si=np.sin(mid)
    axes=np.hypot(dx*(A*RAD)*co,dy*(B*RAD))
    e2=1-(B/A)**2; den=np.sqrt(1-e2*si*si)
    wgs=np.hypot(dx*(A*RAD)*co/den,dy*(A*RAD)*(1-e2)/den**3)
    q13=np.hypot(dx*(29918/8192)*co,dy*(29819/8192))
    survey=axes*(3937/1200)
    mid_integer=((a[:,1]+b[:,1])//2)*RAD
    survey_integer=np.hypot(dx*np.cos(mid_integer)*A,dy*B)*RAD*(3937/1200)
    survey_rounded=np.hypot(dx*np.cos(mid_integer)*A,dy*round(B,1))*RAD*(3937/1200)
    r=np.add.reduceat
    return [r(np.floor(k+.5).astype(np.int64),start) for k in (q13,survey,axes/.3048,wgs*(3937/1200))]+[np.floor(r(survey,start)+.5).astype(np.int64),r(np.floor(survey_integer+.5).astype(np.int64),start),np.floor(r(survey_integer,start)+.5).astype(np.int64),r(np.floor(survey_rounded+.5).astype(np.int64),start),np.floor(r(survey_rounded,start)+.5).astype(np.int64)]
def update(row,d,ids,y,mal,p):
    if not len(d): return
    z=np.abs(d); j=int(z.argmax()); a=int(z[j])
    row['n']+=len(d); row['exact']+=int(np.count_nonzero(z==0))
    row['within_one']+=int(np.count_nonzero(z<=1)); row['absolute_sum']+=int(z.sum()); row['signed_sum']+=int(d.sum())
    if a>row['max_abs']:
        row['max_abs']=a
        row['worst']={'parcel':p,'s5':int(ids[j]),'stored':int(y[j]),'hypothesis':int(mal[j])}
def run(path,src,prior,stride):
    sys.path.insert(0,str(prior))
    from s5_common import sources,layout,parcel
    helpers=sources(src,src/'tools/NCDR224_INDEPENDENT_VERIFIER.py',src/'genesis_003/map_factory_length.py')
    StockISO,_,_,dual,record,_,_=helpers
    with path.open('rb') as f:
        import os
        d=StockISO.__new__(StockISO);d.fd=f.fileno();d.length=os.fstat(d.fd).st_size
        raw=d.read(16*2048,2048); vol=raw[40:72].rstrip(b' ').decode('ascii').upper()
        if raw[:7]!=b'\x01CD001\x01' or dual(raw,128,2)!=2048: raise ValueError('bad primary volume')
        iso_hash=file_digest(f,'sha256').hexdigest()
        if iso_hash!=PINS[vol]: raise ValueError('wrong pinned disc')
        d.root=record(raw[156:156+raw[156]])
        db=d.entries(d.entries(d.root)['DB'])
        names=[k for k in db if k.endswith('.MP0')]
        if len(names)!=1: raise ValueError('ambiguous MP0')
        name=names[0]; mp0=d.file(db[name])
    rows=layout(mp0,helpers)
    totals={g:{k:initialize() for k in MODELS} for g in GROUPS}
    stored_min=None; stored_max=None; zero=0; one=0; hist={}; empty=0; chordn=0
    for p in range(0,len(rows),stride):
        es=parcel(mp0,rows[p],p,helpers)
        if not es: empty+=1;continue
        ids=np.array([q[0] for q in es]); flags=np.array([q[1] for q in es]); y=np.array([q[3] for q in es],dtype=np.int64); shapes=[q[4] for q in es]
        lengths=np.fromiter((len(g)-1 for g in shapes),np.int64); start=np.r_[0,np.cumsum(lengths)[:-1]]
        if np.any(lengths<1): raise ValueError('edge missing start/end')
        n=int(lengths.sum());chordn+=n
        a=np.empty((n,2),np.int64);b=np.empty_like(a)
        for at,g,l in zip(start,shapes,lengths):
            a[at:at+l]=g[:-1];b[at:at+l]=g[1:]
        begin,end=a[start],b[start+lengths-1]
        masks=dict(all=np.ones(len(es),bool),straight=lengths==1,curved=lengths>1,
                   east_only=(lengths==1)&(begin[:,1]==end[:,1])&(begin[:,0]!=end[:,0]),
                   north_only=(lengths==1)&(begin[:,0]==end[:,0])&(begin[:,1]!=end[:,1]),
                   closed=np.all(begin==end,axis=1),external_endpoint=(flags&0x3000)!=0)
        lo,hi=int(y.min()),int(y.max());stored_min=lo if stored_min is None else min(lo,stored_min);stored_max=hi if stored_max is None else max(hi,stored_max)
        zero+=int(np.count_nonzero(y==0));one+=int(np.count_nonzero(y==1))
        for k,v in zip(*np.unique(lengths+1,return_counts=True)):hist[int(k)]=hist.get(int(k),0)+int(v)
        for k,h in zip(MODELS,predictions(a,b,start)):
            d=y-h
            for g,m in masks.items():update(totals[g][k],d[m],ids[m],y[m],h[m],p)
    return dict(volume=vol,iso_sha256=iso_hash,mp0_name=name,mp0_sha256=sha256(mp0).hexdigest(),catalogue_parcels=len(rows),tested_parcels=len(range(0,len(rows),stride)),empty_parcels=empty,stride=stride,chords=chordn,stored_min=stored_min,stored_max=stored_max,stored_zero=zero,stored_one=one,vertices=hist,comparisons=totals,scope='geometry readback and offline hypotheses only; no MP0 writer',release='NO_GO')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('iso','source','prior_s5'):p.add_argument(k,type=Path)
    p.add_argument('--stride',type=int,default=1)
    a=p.parse_args()
    if a.stride<1: p.error('positive stride required')
    print(json.dumps(run(a.iso,a.source,a.prior_s5,a.stride),sort_keys=True,indent=2))
