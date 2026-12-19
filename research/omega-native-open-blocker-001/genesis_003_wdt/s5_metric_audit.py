#!/usr/bin/env python3
"""Compare S5 distance rules on two pinned editions; no new resource is written."""
import argparse
from collections import defaultdict
from hashlib import blake2b
import json
import math
from pathlib import Path
import struct
import numpy as np
from s5_common import (EAST, MEDIA, NORTH, PRE_LIMIT, SQ_LIMIT, disc_member, layout,
                       native, need, parcel, sources, table_from_module)

BASES=('axis_smooth','axis_table','sphere_feet','ellipsoid_feet')
RAD=math.pi/18_000_000
HOLDOUT_CELLS=5


def chord_native(dx,dy,coef):
    x=dx.copy(); y=dy.copy(); k=np.zeros(x.shape,np.int64)
    while (m:=y>PRE_LIMIT).any():
        y[m]>>=1;k[m]+=1
    y*=NORTH; x>>=k
    while (m:=x>PRE_LIMIT).any():
        x[m]>>=1;y[m]>>=1;k[m]+=1
    x*=coef
    while (m:=(x>SQ_LIMIT)|(y>SQ_LIMIT)).any():
        x[m]>>=1;y[m]>>=1;k[m]+=1
    z=x+y
    mixed=(x!=0)&(y!=0)
    m=x[mixed]*x[mixed]+y[mixed]*y[mixed]
    s=np.ones(m.shape,np.int64); a=m.copy()
    while (hits:=a>2*s).any():
        a[hits]>>=1;s[hits]<<=1
    q=(a+s)//2
    z[mixed]=(q+m//q)//2
    return (z>>np.maximum(13-k,0))<<np.maximum(k-13,0)


def features(poly,t):
    lengths=np.fromiter((len(g)-1 for g in poly),np.int64)
    n=lengths.sum()
    a=np.zeros((n,2),np.int64); b=a.copy()
    cursor=0
    for g,L in zip(poly,lengths):
        a[cursor:cursor+L]=g[:-1]
        b[cursor:cursor+L]=g[1:]
        cursor+=L
    start=np.r_[0,np.cumsum(lengths)[:-1]]
    dx,dy=np.abs(b-a).T
    mid=(a[:,1]+b[:,1])* (RAD/2)
    lat=np.abs(a[:,1]+b[:,1])//2
    while (x:=lat>>16>=138).any():
        lat[x]//=10
    i=lat>>16; q=(lat&65535)>>10
    coef=((64-q)*t[i]+q*t[i+1]+32)>>6
    stock=chord_native(dx,dy,coef)
    for j in (0,int(n)//2,int(n)-1):
        need(stock[j]==native(a[j],b[j],t),'scalar vs vector runtime chord mismatch')
    co=np.cos(mid); si=np.sin(mid)
    axis_smooth=np.hypot(dx*(EAST/8192)*co,dy*(NORTH/8192))
    axis_table=np.hypot(dx*coef/8192,dy*(NORTH/8192))
    hv=np.sin(dy*RAD/2)**2+np.cos(a[:,1]*RAD)*np.cos(b[:,1]*RAD)*np.sin(dx*RAD/2)**2
    sphere=(2*6371008.8/.3048)*np.arcsin(np.sqrt(np.clip(hv,0,1)))
    # Local WGS84 tangent-plane formula at segment mean latitude, not exact ellipsoidal geodesic.
    e2=6.6943799901413165e-3; denom=np.sqrt(1-e2*si*si)
    meters_north=6378137.0*(1-e2)/denom**3; meters_east=6378137.0/denom*co
    ellip=np.hypot(dx*meters_east,dy*meters_north)*(RAD/.3048)
    reduce=np.add.reduceat
    return [reduce(x,start) for x in (axis_smooth, axis_table, sphere, ellip, stock,
                                       np.floor(axis_smooth+0.5))]


def folds_for(edges,p):
    # Stable 0.5° cells, assigned as whole parcels by median starting XY. No recorded S5 words read.
    center=np.median(np.asarray([q[4][0] for q in edges]),axis=0)
    cx,cy=np.floor(center/50_000).astype(np.int64)
    h=int(cx)*733+int(cy)*353
    return int(h%HOLDOUT_CELLS), (int(cx),int(cy))


def keybytes(poly):
    # Only used to propose identical polylines; candidates are checked by exact tuple equality.
    v=[x for q in poly for x in q]
    return blake2b(struct.pack('<'+'i'*len(v),*v),digest_size=16).digest()


def is_collisions(keys,mp0,rows,ids,words,helpers):
    two=np.frombuffer(keys,'<u8').reshape(-1,2)
    order=np.lexsort((words,two[:,1],two[:,0]))
    hashes=two[order]
    dup=np.all(hashes[1:]==hashes[:-1],axis=1)
    delta=np.flatnonzero(dup & (words[order][1:]!=words[order][:-1]))
    if not len(delta):
        return dict(cross_parcel_or_local_same_ordered_polyline_different_length=0,
                    same_flags_opaque_and_polyline_different_length=0)
    # Handle a whole hash group, not just the adjacent pair with differing words.
    groups=[]
    L=-1
    for j in delta:
        if j<=L: continue
        a=b=int(j)
        while a>0 and dup[a-1]: a-=1
        while b+1<len(dup) and dup[b+1]: b+=1
        groups.append(order[a:b+2]);L=b
    n_meta=0; exemplar=None; meta_exemplar=None; cache={}
    first=0
    for group in groups:
        by_shape=defaultdict(list)
        for v in group:
            p,e=map(int,ids[v])
            if p not in cache:
                cache[p]=parcel(mp0,rows[p],p,helpers)
            q=cache[p][e]
            need(q[0]==e and q[3]==words[v],'conflicting-group reparse')
            by_shape[q[4]].append((p,e,q[3],q[1],q[2]))
        for _, pairs in by_shape.items():
            if len({q[2] for q in pairs})<=1: continue
            first+=1
            if exemplar is None:
                exemplar=dict(records=[s[:3] for s in (pairs[0],next(q for q in pairs if q[2]!=pairs[0][2]))],
                              vertices=len(_))
            keys2={}
            yes=False
            for p,e,L,k,w in pairs:
                if (k,w) in keys2 and keys2[k,w][2]!=L:
                    yes=True
                    if meta_exemplar is None:
                        meta_exemplar=dict(records=[keys2[k,w],(p,e,L)],vertices=len(_))
                else: keys2[k,w]=(p,e,L)
            n_meta+=yes
    return dict(cross_parcel_or_local_same_ordered_polyline_different_length=first,
                same_flags_opaque_and_polyline_different_length=n_meta,
                positive_examples=exemplar,positive_matching_metadata_examples=meta_exemplar,
                hash_groups_with_differing_lengths=len(groups))


def gather(iso,name,helpers,t,stride):
    mp0=disc_member(iso,name,helpers)
    rows=layout(mp0,helpers)
    ids=[];words=[];feat=[];fold=[];vertices=[];flags=[];keys=bytearray()
    cells=[set() for _ in range(HOLDOUT_CELLS)]
    for p in range(0,len(rows),stride):
        es=parcel(mp0,rows[p],p,helpers)
        if not es:continue
        f,xy=folds_for(es,p)
        cells[f].add(xy)
        g=[q[4] for q in es]
        feat.append(np.column_stack(features(g,t)))
        ids.append(np.column_stack((np.full(len(es),p,np.int32),[q[0] for q in es])).astype(np.int32))
        words.extend(q[3] for q in es)
        flags.extend(q[1] for q in es)
        vertices.extend(len(q) for q in g)
        fold.extend([f]*len(es))
        keys.extend(b''.join(map(keybytes,g)))
    v=np.asarray(vertices,np.int16); words=np.asarray(words,np.int64)
    ix=np.concatenate(ids)
    controls=is_collisions(keys,mp0,rows,ix,words,helpers)
    return dict(n=len(rows),words=words,ids=ix,v=v,geom_flags=np.asarray(flags,np.uint16),
                features=np.concatenate(feat,axis=0),fold=np.asarray(fold,np.uint8),
                cells=[len(c) for c in cells], collisions=controls)


def predicted(data):
    M=data['features']; raw={k:M[:,i] for i,k in enumerate(BASES)}
    approaches={}
    for k,z in raw.items():
        approaches[k+'_floor']=np.floor(z)
        approaches[k+'_nearest']=np.floor(z+.5)
        approaches[k+'_ceil']=np.ceil(z)
    approaches['sum_native_chords']=M[:,4]
    approaches['sum_smooth_rounded_chords']=M[:,5]
    approaches['sum_native_chords_add_half_per_chord']=M[:,4]+(data['v']//2)
    return approaches


def eval_group(data,mask,approaches):
    y=data['words'][mask]
    ix=data['ids'][mask]
    v=data['v'][mask]
    need(len(y)>0,'empty heldout group')
    control={}
    for k,Q in approaches.items():
        z=Q[mask].astype(np.int64)
        e=z-y;de=np.abs(e)
        lo=int(np.argmax(de))
        control[k]=dict(exact=int((de==0).sum()),within_one=int((de<=1).sum()),within_two=int((de<=2).sum()),
                        MAE=round(float(de.mean()),5),signed_mean=round(float(e.mean()),5),
                        abs_q95=round(float(np.percentile(de,95)),2),max_abs=int(de[lo]),
                        witness=dict(parcel=int(ix[lo,0]),edge=int(ix[lo,1]),vertices=int(v[lo]),observed=int(y[lo]),predicted=int(z[lo])))
    return dict(n=len(y),comparisons=control)


def report(x,scale,name,stride):
    methods=predicted(x)
    M=x['features']
    for i,k in enumerate(BASES):
        methods[k+'_bnl_scale_nearest']=np.floor(M[:,i]*scale[k]+.5)
    N=x['words'];f=x['fold'];v=x['v']; mask=np.ones(len(N),bool)
    sub=dict(all=eval_group(x,mask,methods))
    if name=='BNL':
        sub['fit_spatial_folds_0_1_2']=eval_group(x,f<3,methods)
        sub['holdout_spatial_folds_3_4']=eval_group(x,f>=3,methods)
        s=f>=3
    else:
        s=mask
    sub['held_out_straight']=eval_group(x,s&(v==2),methods)
    sub['held_out_polyline']=eval_group(x,s&(v>2),methods)
    sub['held_out_cross_parcel_endpoint']=eval_group(x,s&(x['geom_flags']&0x3000!=0),methods)
    return dict(parcels=x['n'],sample_parcels=len(range(0,x['n'],stride)),cells_by_fold=x['cells'],scores=sub,
                bit_exact_shape_controls=x['collisions'],iso_sha256=MEDIA[name][0],member_sha256=MEDIA[name][3])


def compact(result):
    detailed=('sum_smooth_rounded_chords','axis_smooth_nearest','sum_native_chords')
    for k in ('BNL','SC'):
        for label,group in result[k]['scores'].items():
            if label not in ('all','holdout_spatial_folds_3_4'):
                group['comparisons']={k:v for k,v in group['comparisons'].items() if k in detailed}
            for k,metric in group['comparisons'].items():
                if k not in detailed:
                    metric.pop('witness')
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('bnl','sc','reader','shape','modules','root'):
        p.add_argument(k,type=Path)
    p.add_argument('--stride',type=int,default=1)
    p.add_argument('--full-report',action='store_true',help='retain all recipes and witnesses in every subgroup')
    a=p.parse_args()
    need(1<=a.stride<=37,'invalid stride')
    t=np.asarray(table_from_module(a.modules),np.int64)
    helpers=sources(a.root,a.reader,a.shape)
    bnl=gather(a.bnl,'BNL',helpers,t,a.stride)
    N=bnl['words']; M=bnl['features']
    use=(bnl['fold']<3)&(N>=128)&(N<=4096)&(M[:,0]>0)
    scale={k:float(np.median(N[use]/M[use,i])) for i,k in enumerate(BASES)}
    b=report(bnl,scale,'BNL',a.stride)
    del bnl,N,M
    sc=gather(a.sc,'SC',helpers,t,a.stride)
    out=dict(scope='read-only metric candidates vs genuine S5; no write, no release',
             fit_method='median ratio 128..4096 stored units in BNL spatial folds 0..2; objective fixed, no SC fit',
             fit_count=int(use.sum()),fit_scale=scale,
             spatial_split='per parcel median start coordinate 0.5 degree cell, (733*x+353*y)%5',
             BNL=b,SC=report(sc,scale,'SC',a.stride),sc_external_holdout=True,
             no_oem_writer_confirmed=True,release='NO_GO')
    print(json.dumps(out,sort_keys=True,indent=2) if a.full_report
          else json.dumps(compact(out),sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    main()
