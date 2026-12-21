"""Independent coarse verifier: midpoint ownership after rational seam splitting, no producer cell clipper."""
from collections import Counter
from contextlib import closing
from fractions import Fraction as F
import argparse,hashlib,json,sqlite3,struct,sys
from pathlib import Path
import multiscale_029 as m

def split(x,y,u,v,grid):
    ox,oy,endx,endy,dx,dy,nx,ny=grid[:8]
    breaks={F(0),F(1)}
    for a,b,origin,stride in [(x,u,ox,dx),(y,v,oy,dy)]:
        if a==b:continue
        lo,hi=sorted((a,b))
        for boundary in range(origin+((lo-origin)//stride+1)*stride,hi,stride):breaks.add(F(boundary-a,b-a))
    ordered=sorted(breaks)
    for a,b in zip(ordered,ordered[1:]):
        mid=(a+b)/2
        col=int((x+mid*(u-x)-ox)//dx);row=int((y+mid*(v-y)-oy)//dy)
        m.need(0<=row<ny and 0<=col<nx,'crossed coarse exterior')
        p,q=(round(x+a*(u-x)),round(y+a*(v-y))),(round(x+b*(u-x)),round(y+b*(v-y)))
        if p!=q:yield (row*nx+col,*p,*q)
def verify(repo,source,old,oldsha,new,newsha):
    r=m.setup(repo);from container_reader_028 import FeaReader
    gsha=m.pin(source);m.need(m.pin(old)==oldsha and m.pin(new)==newsha,'file pin')
    with open(new,'rb') as fi,open(old,'rb') as a:
        nh=fi.read(404);oh=a.read(404);end=struct.unpack_from('>I',oh,400)[0]
        g=struct.unpack_from('>19i',nh,328);m.need(oh[:92]==nh[:92] and nh[100:328]==oh[100:328] and end==g[-1] and g[8:14]==(190,4,50000,100000,200000,500000),'upper-only update contract')
        left=end-404
        while left:
            k=min(left,100000);prev=a.read(k);m.need(len(prev)==k and prev==fi.read(k),'changed base physical streams');left-=k
    with closing(sqlite3.connect(Path(source).resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        prof=dict(db.execute('select * from meta'))['profile'];m.expected_pair(r,prof,gsha,oldsha)
        sql="""SELECT key, ax,ay,bx,by FROM segments JOIN ways ON ways.id=segments.way_id"""
        rr=db.execute(sql+" WHERE json_extract(tags,'$.highway') IN ('trunk','primary','motorway')")
        # Independent rounding by Python exact Fraction.__round__ (half-to-even).
        def coords(x,y,u,v):return tuple(round(F(z,100)) for z in (x,y,u,v))
        targets={};counts=Counter();seen=Counter()
        def canon(z):return min(z,z[2:]+z[:2])
        for k,x,y,u,v in rr:
            z=coords(x,y,u,v)
            if z[:2]!=z[2:]:targets[canon(z)]=z
        for k,x,y,u,v in db.execute('select key,ax,ay,bx,by from segments'):
            z=canon(coords(x,y,u,v))
            if z in targets:counts[z]+=1
    with m.reader(repo,old,oldsha) as (fr,lev,h):
        for ix,(_,_,_,n) in enumerate(fr.layers[0]):
            if not n:continue
            for z in struct.iter_unpack('>BBHiiiBBiihh',fr.cell(0,ix)):
                t,fl,sub,num,ax,ay,mask,nul,x,y,dx,dy=z
                m.need((t,fl,sub,num,mask,nul,ax,ay)==(20,0,0,2,1,0,x,y),'unqualified source vector')
                k=canon((x,y,x+dx,y+dy))
                if k in targets:seen[k]+=1
    expected=Counter();admitted=0
    for k,z in targets.items():
        if counts[k]==seen[k]==1:expected.update(split(*z,g));admitted+=1
    with m.reader(repo,new,newsha) as (fr,ls,h):
        actual=Counter()
        for ix,(_,_,_,n) in enumerate(fr.layers[3]):
            if not n:continue
            body=fr.cell(3,ix);m.need(len(body)==n*30,'count drift')
            for off in range(0,len(body),30):
                m.need(body[off:off+8]==b'\xbe\x02\x04\x01\0\0\0\x02' and body[off+16:off+18]==b'\4\0','unexpected scale/type')
                x,y=struct.unpack_from('>ii',body,off+8);p,q,dx,dy=struct.unpack_from('>iihh',body,off+18);m.need((x,y)==(p,q) and (dx or dy),'bad anchor/delta')
                actual[ix,x,y,x+dx,y+dy]+=1
    m.need(actual==expected,'independent clipped physical vectors disagree')
    return dict(profile=prof,physical_fea_sha256=newsha,baseline_fea_sha256=oldsha,exact_geometry_sha256=gsha,qualifying_strokes=admitted,coarse_physical_records=sum(actual.values()),rational_midpoint_ownership='PASS',lower_streams_byte_unchanged=True,adjacent_scale_leak=False,native_acceptance=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','source','old','oldsha','new','newsha'):p.add_argument(k)
    print(json.dumps(verify(**vars(p.parse_args())),sort_keys=True,indent=2))
