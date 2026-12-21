"""End-user host pipeline: physical H26 pack, qualified A/B source locator, new FEA,
independent coarse-geometry reconstruction, edition snapshot and actual physical street lookup."""
import argparse
from collections import Counter
from contextlib import closing
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import os
import struct
import sys
import tempfile
from factory_029 import build,legacy,module,need,enc,ro,pin,query

def pieces(a,b,g):
    """Split parametrically at the crossing fractions; assign each interior midpoint to its cell."""
    x,y,X,Y,dx,dy,w,h=g
    ts={Fraction(0),Fraction(1)}
    for low,high,origin,stride in ((a[0],b[0],x,dx),(a[1],b[1],y,dy)):
        if low==high:continue
        i=(min(low,high)-origin)//stride+1
        while origin+stride*i<max(low,high):
            ts.add(Fraction(origin+stride*i-low,high-low));i+=1
    ts=sorted(ts)
    for i,start in enumerate(ts[:-1]):
        end=ts[i+1];mid=(start+end)/2
        point=lambda t:tuple(u+t*(v-u) for u,v in zip(a,b))
        ax,ay=point(mid);cell=int((ax-x)//dx+w*((ay-y)//dy))
        u,v=[tuple(map(round,point(t))) for t in (start,end)]
        if u!=v:yield (cell,*u,*v)

def inspect_coarse(prov,b,geo,oldsha,old_fea):
    actual=b.bind('FEA').sha256;f=prov.open_fea('FEA',expected_sha256=actual)
    with prov.open_member('FEA',actual) as s,open(old_fea,'rb') as f0:
        head=s.read(404);h0=f0.read(404)
        tab=struct.unpack_from('>19i',head,328);at=tab[-1];ct=at-404
        need(head[:92]==h0[:92] and head[100:328]==h0[100:328] and ct>=0 and struct.unpack_from('>i',h0,400)[0]==at and pin(old_fea)==oldsha,'lower directory differs')
        while ct:
            n=min(ct,65536);z=s.read(n);need(len(z)==n and z==f0.read(n),'lower physical streams changed');ct-=n
    need(tab[8:14]==(190,4,50000,100000,200000,500000) and tab[4]==tab[5]==4096,'unexpected LAB upper-scale grid')
    g=tab[:8];a2b=lambda x,y:(x,y) if x<y else (y,x)
    def snap(x):
        q,r=divmod(x,100);return q+(r>50 or r==50 and q%2)
    physical=Counter()
    for i,(_,_,_,n) in enumerate(f.layers[0]):
        if not n:continue
        raw=f.cell(0,i);need(len(raw)==30*n,'level zero type20 size')
        for row in struct.iter_unpack('>BBHiiiBBiihh',raw):
            t,fl,sub,c,x,y,m,fl2,p,q,du,dv=row
            need((t,c,m,p,q)==(20,2,1,x,y),'bad level zero stroke');physical[a2b((x,y),(x+du,y+dv))]+=1
    expect=Counter();multiplicity=Counter();eligible={}
    with closing(ro(geo)) as s:
        primary={w for w,tags in s.execute('select id,tags from ways') if json.loads(tags).get('highway') in ('primary','trunk','motorway')}
        for w,ax,ay,bx,by in s.execute('select way_id,ax,ay,bx,by from segments'):
            a=(snap(ax),snap(ay));z=(snap(bx),snap(by));k=a2b(a,z);multiplicity[k]+=1
            if w in primary and a!=z:eligible[k]=(a,z)
    for k,(a,z) in eligible.items():
        if physical[k]==multiplicity[k]==1:expect.update(pieces(a,z,g))
    actual_set=Counter()
    for i,(_,_,_,n) in enumerate(f.layers[3]):
        if not n:continue
        rr=f.cell(3,i);need(len(rr)==30*n,'upper cell offset/length/count')
        for t,fl,s,c,x,y,mask,zero,u,v,dx,dy in struct.iter_unpack('>BBHiiiBBiihh',rr):
            need((t,fl,s,c,mask,zero,u,v)==(190,2,1025,2,4,0,x,y) and (dx or dy),'unsupported upper record')
            actual_set[i,x,y,x+dx,y+dy]+=1
    need(expect and actual_set==expect,'upper cell geometries differ from independent boundary intersection')
    return dict(fea_sha256=actual,upper_rows=sum(actual_set.values()),lower_rows=sum(physical.values()),upper_cells=len({k[0] for k in actual_set}),oracle='parametric seam fractions, midpoint ownership, source multiplicity vs actual L0; all records',atlas=False)

def converge(repo,lanes,archive,geo,src_bundle,src_pin,work):
    repo,lanes,archive,geo,src_bundle,work=map(Path,(repo,lanes,archive,geo,src_bundle,work))
    need(not work.exists() and work.name.endswith('.NON_DRIVABLE'),'fresh LAB work directory required');work.mkdir(parents=True)
    ind=build(repo,archive,geo,src_bundle,src_pin,work/'source-locator.NON_DRIVABLE.sqlite')
    L=legacy(repo);pr,reg=L.provider_mod(repo)
    nav=module('o029_master_navigation',lanes/'nav/multiscale_029.py')
    cross=module('o029_master_cross',lanes/'provider/cross_resource_session_029.py')
    with tempfile.TemporaryDirectory(dir=work) as td:
        td=Path(td);files={}
        with reg.Bundle(repo,src_bundle,src_pin) as b:
            p=pr.Provider(b)
            for k in (*L.ROLES,'MP0','FEA'):
                f=td/k
                with f.open('xb') as o,p.open_member(k,b.stat(k)['sha256']) as s:
                    while z:=s.read(1<<18):o.write(z)
                files[k]=f
            # Qualify and build the exact literal-only TYP from this edition's RD/RL.
            search=td/'civic';search.mkdir()
            for k in L.ROLES:
                os.link(files[k],search/(k+'.NON_DRIVABLE.'+('raw' if k=='RD' else 'zip1')))
            sp=b.bind('SEARCH').sha256
            with p.open_member('SEARCH',sp) as inp:(search/'SEARCH.json').write_bytes(inp.read())
            sys.path.insert(0,str(lanes/'resource'))
            typ=module('o029_master_typ',lanes/'resource/literal_typ029.py')
            companion=td/'TYP.NON_DRIVABLE.zip1';typ.build(repo,search,sp,companion);files['TYP']=companion
            src_fea=files['FEA'];sh=pin(src_fea)
            fresh=td/'coarse';nav.build(repo,geo,src_fea,sh,fresh);files['FEA']=fresh
            # Distinct slot for the O29 locator; no stale copied SEARCH/FEA.INDEX used.
            files['SOURCE.LOCATOR']=work/'source-locator.NON_DRIVABLE.sqlite'
            ep=reg.pack(repo,work/'snapshot.NON_DRIVABLE',b.profile,pin(geo),b.layout,{k:(path,path.stat().st_size,pin(path)) for k,path in files.items()})
        typ_pin=pin(companion)
        with reg.Bundle(repo,work/'snapshot.NON_DRIVABLE',ep) as b:
            p=pr.Provider(b)
            with p.open_zip1('TYP',expected_sha256=pin(companion)) as f,p.open_member('RD',b.bind('RD').sha256) as rd:
                t=f.read(f.size);payload=rd.read();need(t[:84]==payload[:84] and len(t)==148 and struct.unpack_from('<HII',t,84)==(1,1,148) and t[94:]==bytes(54),'TYP not in qualified literal-only domain')
                need(all(r[1]==0 for r in struct.iter_unpack('<II4i36s',payload[94:])),'unprovided suffix')
            coarse=inspect_coarse(p,b,geo,sh,src_fea)
            with cross.CrossResourceSession(repo,p) as s:xx=s.find('KHARKIV','KOSMICHNA')
            need(xx['edges'] and xx['fea']['label_witnesses'],'physical cross-resource consumer did not read FEA')
            with closing(ro(files['SOURCE.LOCATOR'])) as db:
                need(p.qualify('SOURCE.LOCATOR',ind['db_sha256']).size==files['SOURCE.LOCATOR'].stat().st_size,'locator generation mismatch')
                for row in xx['edges']:
                    val=db.execute('select rd,metric,s7 from s5 where panel=? and slot=?',(row['parcel'],row['s5'])).fetchone()
                    need(val==(xx['match']['rd'],row['stored_length'],row['s7']),'independent source locator disagrees with actual route-free provider')
    return dict(edition=ep,source_edition=src_pin,scope='historical-h26/host-only',complete_roles=sorted([*L.ROLES,'MP0','FEA']),indexed=ind,graphics=coarse,companion_typ=dict(pin=typ_pin,scope='sole empty literal suffix; outside 12',rows=1),physical_query=dict(city='KHARKIV',street='KOSMICHNA',s7=len(xx['edges']),fea_stroke_matches=len(xx['fea']['geometry_witnesses']),fea_label_matches=len(xx['fea']['label_witnesses'])),native_accepted=0,release=False)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','lanes','archive','geo','src_bundle','src_pin','work'):p.add_argument(k)
    try: print(enc(converge(**vars(p.parse_args()))).decode(),end='')
    except (OSError,ValueError,KeyError,IndexError,struct.error) as e:print('REFUSED:',e,file=sys.stderr);sys.exit(2)
