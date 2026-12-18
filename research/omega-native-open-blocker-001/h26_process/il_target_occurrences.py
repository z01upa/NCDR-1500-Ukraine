"""For 17 unrecovered CE records, locate original exact target RDs by independent ID."""
from collections import defaultdict
from fractions import Fraction
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import argparse,json,struct
from il_multiboundary import PINS,pin,section,parts,inflate,s0,words,find_s10,canonical_line,endpoints
U=struct.unpack_from
def sq_segment(x,q,r):
    a,b=(u-v for u,v in zip(x,q,strict=True));c,d=(u-v for u,v in zip(r,q,strict=True))
    den=c*c+d*d;num=a*c+b*d
    if num<=0:return Fraction(a*a+b*b)
    if num>=den:return Fraction((a-c)**2+(b-d)**2)
    return Fraction((a*d-b*c)**2,den)
def inside(bounds,x):
    west,south,east,north=bounds
    return min(west,east)<=x[0]<=max(west,east) and min(south,north)<=x[1]<=max(south,north)
def run(db,prior):
    mp,rd=(pin(next(db.glob('*.'+s)),w) for s,w in zip(('MP0','RD'),PINS['CEZ'][:2],strict=True))
    nrd=U('<I',rd,86)[0]
    assert len(rd)==94+60*nrd
    _,rows,_,blobs=parts(mp)
    del mp
    cases=[d for d in prior['results'] if d['H25_unresolved']]
    assert len(cases)==17
    assert not any(d['strict']['exact'] or d['weak']['exact'] for d in cases)
    def raw(p):
        r=rows[p];return blobs[p] if r[5]==r[6] else inflate(blobs[p],r[5])
    @lru_cache
    def local_xy(p):return s0(*section(raw(p),0))[0]
    targets=defaultdict(list)
    for ci,d in enumerate(cases):
        p,h,o,t=[d[k] for k in ('parcel','head','owner','target')]
        xy=local_xy(p)[h]
        bounds=U('<4i',rd,102+t*60)
        targets[t].append((ci,xy))
        d['same_city']=U('<I',rd,94+o*60)[0]==U('<I',rd,94+t*60)[0]
        d['anchor_inside_target_rd_axis_aligned_bounds']=inside(bounds,xy)
    loc={ci:dict(rows=0,parcel_ids=set(),edges=0,nearest=None,section_rows=defaultdict(int)) for ci in range(17)}
    for p in range(len(rows)):
        b=raw(p);hits=defaultdict(set); row_counts=defaultdict(lambda:defaultdict(int))
        for sec,w in ((7,7),(8,11),(9,13)):
            buf,n=section(b,sec)
            if len(buf)!=n*w:raise ValueError('address section count')
            for i in range(0,len(buf),w):
                e,z,k=U('<HBI',buf,i)
                if k in targets:
                    if z:raise ValueError('target association has reserved nonzero tag')
                    hits[e].add(k);row_counts[k][sec]+=1
        if not hits:continue
        xy,_=s0(*section(b,0));ex,_=s0(*section(b,2),True);ww=words(b)
        for t,counts in row_counts.items():
            for ci,_ in targets[t]:
                v=loc[ci];v['parcel_ids'].add(p);v['rows']+=sum(counts.values())
                for sec,ct in counts.items():v['section_rows'][sec]+=ct
        for e,keys in hits.items():
            f,_,a,c,_=ww[e]
            polygon=canonical_line(*endpoints(a,c,f,xy,ex),find_s10(b,ww,e))
            for k in keys:
                for ci,q in targets[k]:
                    v=loc[ci];v['edges']+=1
                    dist=min(sq_segment(q,a,c) for a,c in zip(polygon,polygon[1:]))
                    trial=(dist,p,e)
                    if v['nearest'] is None or trial<v['nearest']:v['nearest']=trial
    results=[]
    for ci,d in enumerate(cases):
        o=dict(d); del o['strict'],o['weak'],o['H25_unresolved']
        v=loc[ci]; near=v['nearest']; o.update(
            exact_rows=v['rows'],exact_rows_by_section=dict(v['section_rows']),exact_distinct_edges=v['edges'],
            exact_in_anchor_parcel=o['parcel'] in v['parcel_ids'],exact_parcel_count=len(v['parcel_ids']),
            nearest=None if near is None else dict(parcel=near[1],edge=near[2],
                squared_native_angular_units=[near[0].numerator,near[0].denominator]))
        results.append(o)
    return dict(scope='Original RD identity census only; squared planar distance in native quantized angular units (not metres). No snapping, cross-node merge, or driving inference.',
                input_sha256=dict(zip(('MP0','RD'),PINS['CEZ'][:2],strict=True)),
                summary=dict(control_count=len(results),unique_target_ids=len(targets),
                     found_exact=sum(v['exact_rows']>0 for v in results),
                     anchor_inside_rd_bounds=sum(v['anchor_inside_target_rd_axis_aligned_bounds'] for v in results),
                     same_city=sum(v['same_city'] for v in results),exact_in_anchor_parcel=sum(v['exact_in_anchor_parcel'] for v in results),
                     anchor_on_an_exact_target_polyline=sum(v['nearest'] is not None and v['nearest']['squared_native_angular_units'][0]==0 for v in results)),
                cases=results)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('ce_db',type=Path);p.add_argument('h26_receipt',type=Path)
    a=p.parse_args();print(json.dumps(run(a.ce_db,json.loads(a.h26_receipt.read_bytes())),sort_keys=True,indent=2))
