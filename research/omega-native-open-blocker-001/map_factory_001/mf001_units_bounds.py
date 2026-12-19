#!/usr/bin/env python3
"""Fit intersection of exact straight-edition S5 quantization inequalities, not a writer."""
from argparse import ArgumentParser
from hashlib import file_digest,sha256
from pathlib import Path
import json, os, sys
import numpy as np
import struct
from edition_metric import PINS

U=1200/3937
A=6378137.
B=A*(1-1/298.257223563)
PI=np.pi
R=PI/18_000_000
NF={'survey_exact':U,'survey_rounded_8dp':.30480061,'survey_rounded_9dp':.304800610,
    'survey_rounded_10dp':.3048006096,'survey_as_ratio_3_28083333':1/3.28083333,
    'survey_as_ratio_3_2808333':1/3.2808333,'international':.3048}
VARIANTS=('survey_exact','survey_rounded_8dp','survey_rounded_9dp','survey_rounded_10dp','survey_as_ratio_3_28083333','survey_as_ratio_3_2808333','international',
          'pi_3_14159265','pi_3_141592653','pi_3_1415926','b_decimal_6356752_3','b_decimal_6356752_31','b_decimal_6356752_314',
          'feet_degx_6dp','coeff_north_f32','coeff_east_f32','both_coeff_f32','lat_rad_f32','cos_f32','squared_f32')
RECEIPTS=('mean_int_both_axis','mean_real_both_axis','mean_int_east_only','mean_int_north_only',
          'mean_int_relative_east_scale','mean_int_relative_north_scale',
          'mean_int_common_scale_phi_gt_45','mean_int_common_scale_phi_le_45')
EDGE_DTYPE=np.dtype([('f','<u2'),('o','<u4'),('u','<u2'),('v','<u2'),('length','<u4')])


def solve(iso,src,prior):
    sys.path.insert(0,str(prior))
    from s5_common import sources,layout
    h=sources(src,src/'tools/NCDR224_INDEPENDENT_VERIFIER.py',src/'genesis_003/map_factory_length.py')
    StockISO,decode,_,dual,record,s0,_=h
    with iso.open('rb') as f:
        d=StockISO.__new__(StockISO)
        d.fd=f.fileno();d.length=os.fstat(d.fd).st_size
        raw=d.read(16*2048,2048);vol=raw[40:72].rstrip(b' ').decode('ascii').upper()
        if raw[:7]!=b'\x01CD001\x01' or dual(raw,128,2)!=2048: raise ValueError('invalid primary volume')
        pin=file_digest(f,'sha256').hexdigest()
        if pin!=PINS[vol]: raise ValueError('wrong pinned disc')
        d.root=record(raw[156:156+raw[156]])
        db=d.entries(d.entries(d.root)['DB'])
        mps=[k for k in db if k.endswith('.MP0')]
        if len(mps)!=1:raise ValueError('ambiguous MP0 member')
        mp=d.file(db[mps[0]])
    receipts={k:{'interval':[0.,1e8], 'controls':0, 'limiting_witnesses':[None,None]} for k in RECEIPTS}
    totals={'records':0,'minimum':None,'maximum':None,'single_word':0,'min_below_one_unit':0,'max_deltas':[0,0],
      'equal_endpoints_straight':0,'external_straights':0,'odd_lat_middle':0,
      'phase_tight':{str(k):0 for k in [1e-7,1e-6,1e-5,1e-4,1e-3,1e-2,1e-1]}}
    exact={k:0 for k in VARIANTS}; witnesses={k:[] for k in VARIANTS}
    for p,(at,raw,z) in enumerate(layout(mp,h)):
        b=decode(mp[at:at+z],raw)[1]
        ix=np.frombuffer(b,'<u2',22).reshape(11,2)
        xy=s0(b[ix[0,0]:ix[1,0]],int(ix[0,1]))[0]
        zz=s0(b[ix[2,0]:ix[3,0]],int(ix[2,1]),True)[0]
        edges=np.frombuffer(b,EDGE_DTYPE,int(ix[5,1]),int(ix[5,0]))
        keep=np.flatnonzero((edges['f']&0x8000)==0)
        if not len(keep):continue
        e=edges[keep]
        a,c=(np.empty((len(keep),2),np.int64) for _ in (0,1))
        for dest,mask,field in ((a,0x1000,'u'),(c,0x2000,'v')):
            ext=(e['f']&mask)!=0
            for m,ary in ((True,zz),(False,xy)):
                slots=ext==m
                if slots.any(): dest[slots]=np.asarray(ary,np.int64)[e[field][slots]]
        y=e['length'].astype(np.int64)
        dx,dy=abs(a-c).T
        lat2=a[:,1]+c[:,1]
        if np.any(lat2<0):raise ValueError('southern hemisphere is outside this edition census')
        li=lat2//2
        wgs=np.cos(li*R)
        x=dx*(A*R)*wgs; z=dy*(B*R)
        mr=np.hypot(dx*(A*R)*np.cos(lat2*(R/2)),z)
        dsi=np.hypot(x,z)
        ref=dsi/U
        dsq=(y+0.5)**2
        dsqlo=(y-0.5)**2
        totals['records']+=len(keep); low,high=int(y.min()),int(y.max())
        totals['minimum']=min(low,totals['minimum']) if totals['minimum'] is not None else low
        totals['maximum']=max(high,totals['maximum']) if totals['maximum'] is not None else high
        totals['single_word']+=int((y==1).sum())
        totals['equal_endpoints_straight']+=int(((dx==0)&(dy==0)).sum())
        totals['external_straights']+=int(((e['f']&0x3000)!=0).sum())
        totals['odd_lat_middle']+=int((lat2&1).sum())
        totals['max_deltas']=[max(int(dx.max()),totals['max_deltas'][0]),max(int(dy.max()),totals['max_deltas'][1])]
        totals['min_below_one_unit']+=int((ref<1).sum())
        margin=abs(ref+0.5-np.rint(ref+0.5))
        for k in totals['phase_tight']:totals['phase_tight'][k]+=int((margin<=float(k)).sum())

        Y=y+.0
        # For common scale in meters per word, lower endpoint excluded and upper included.
        # For per-axis multipliers, lower endpoint included and upper excluded.
        qlo,qhi=Y-.5,Y+.5
        ze=dsi>0
        mref=ref*0+U
        entries={
         'mean_int_both_axis':(dsi/qhi,dsi/np.maximum(qlo,1e-100),ze),
         'mean_real_both_axis':(mr/qhi,mr/np.maximum(qlo,1e-100),ze),
         'mean_int_east_only':(dsi/qhi,dsi/np.maximum(qlo,1e-100),ze&(dy==0)),
         'mean_int_north_only':(dsi/qhi,dsi/np.maximum(qlo,1e-100),ze&(dx==0)),
         'mean_int_relative_east_scale':(np.sqrt(np.maximum(0,dsqlo-(z/U)**2))/np.maximum(x/U,1e-100),np.sqrt(np.maximum(0,dsq-(z/U)**2))/np.maximum(x/U,1e-100),x>0),
         'mean_int_relative_north_scale':(np.sqrt(np.maximum(0,dsqlo-(x/U)**2))/np.maximum(z/U,1e-100),np.sqrt(np.maximum(0,dsq-(x/U)**2))/np.maximum(z/U,1e-100),z>0),
         'mean_int_common_scale_phi_gt_45':(dsi/qhi,dsi/np.maximum(qlo,1e-100),ze&(li>4_500_000)),
         'mean_int_common_scale_phi_le_45':(dsi/qhi,dsi/np.maximum(qlo,1e-100),ze&(li<=4_500_000)),
        }
        def witness(j):
            return {'parcel':p,'edge':int(keep[j]),'dx':int(dx[j]),'dy':int(dy[j]),'lat2':int(lat2[j]),
                    'stored':int(y[j]),'input_exact_survey_int_mid':float(ref[j]),'half_margin':float(margin[j]),
                    'flag':int(e['f'][j]),'opaque':int(e['o'][j])}
        for k,(lo,hi,mask) in entries.items():
            idx=np.flatnonzero(mask)
            if not len(idx):continue
            k0,k1=int(idx[lo[idx].argmax()]),int(idx[hi[idx].argmin()])
            f=receipts[k];f['controls']+=len(idx)
            if f['interval'][0]<lo[k0]:f['interval'][0]=float(lo[k0]);f['limiting_witnesses'][0]=witness(k0)
            if f['interval'][1]>hi[k1]:f['interval'][1]=float(hi[k1]);f['limiting_witnesses'][1]=witness(k1)
        values={k:dsi/coef for k,coef in NF.items()}
        for n,pi in ((9,3.141592653),(8,3.14159265),(7,3.1415926)):
            rr=pi/18_000_000
            values['pi_'+str(pi).replace('.','_')]=np.hypot(dx*A*rr*np.cos(li*rr),dy*B*rr)/U
        for ln,bx in ((1,6356752.3),(2,6356752.31),(3,6356752.314)):
            values['b_decimal_'+str(bx).replace('.','_')]=np.hypot(x,dy*bx*R)/U
        aa,bb=A*R/U,B*R/U
        xq=dx*round(aa*100000,6)/100000*wgs
        yq=dy*round(bb*100000,6)/100000
        values['feet_degx_6dp']=np.hypot(xq,yq)
        values['coeff_north_f32']=np.hypot(x/U,dy*np.float32(bb))
        values['coeff_east_f32']=np.hypot(dx*np.float32(aa)*wgs,z/U)
        values['both_coeff_f32']=np.hypot(dx*np.float32(aa)*wgs,dy*np.float32(bb))
        values['lat_rad_f32']=np.hypot(dx*aa*np.cos((li*R).astype(np.float32).astype(np.float64)),z/U)
        values['cos_f32']=np.hypot(dx*aa*wgs.astype(np.float32),z/U)
        values['squared_f32']=np.sqrt(((x/U)**2+(z/U)**2).astype(np.float32).astype(np.float64))
        for k in VARIANTS:
            pred=np.floor(values[k]+.5).astype(np.int64)
            err=np.flatnonzero(pred!=y)
            exact[k]+=len(pred)-len(err)
            if len(witnesses[k])<8:
                for j in err[:8-len(witnesses[k])]:
                    witnesses[k].append(dict(witness(int(j)),verdict=int(pred[j]),raw=float(values[k][j])))
    return {'volume':vol,'pin':pin,'mp0_sha256':sha256(mp).hexdigest(),'scope':'straight records only; no MP0 generated',
        'domain':totals,'exact':exact,'failures_sample':witnesses,'fit_receipts':receipts}
if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('iso',type=Path)
    p.add_argument('sources',type=Path)
    p.add_argument('prior',type=Path)
    a=p.parse_args()
    print(json.dumps(solve(a.iso,a.sources,a.prior),sort_keys=True,separators=(',',':')))

