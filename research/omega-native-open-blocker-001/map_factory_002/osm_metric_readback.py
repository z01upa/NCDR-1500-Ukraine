#!/usr/bin/env python3
"""Independent structural and 65-digit readback of the public straight-lab profile."""
import argparse
from collections import defaultdict
from decimal import Decimal as D, localcontext, ROUND_HALF_UP
from hashlib import sha256
import json
from pathlib import Path
import struct
import xml.etree.ElementTree as ET
import zlib

PI=D('3.141592653589793238462643383279502884197169399375105820974944592307816406286')
HEADER=b'(*$SIEMENS&^)NO_GO'+bytes(68)
def need(ok,reason):
    if not ok: raise ValueError(reason)
def sha(raw):return sha256(raw).hexdigest()
def n(raw,i,k,signed=False):
    need(0<=i<=len(raw)-k,'short field')
    return int.from_bytes(raw[i:i+k],'little',signed=signed)
def points(raw,expected,signed_x):
    out=[]; i=0
    while i<len(raw):
        npts=n(raw,i,2)+1
        need(len(out)+npts<=expected,'too many points')
        x,y=n(raw,i+2,4,True),n(raw,i+6,4,True);i+=10
        out.append((x,y))
        for _ in range(npts-1):
            x+=n(raw,i,2,signed_x);y+=n(raw,i+2,2,True)
            i+=4;out.append((x,y))
    need(i==len(raw) and len(out)==expected,'point count')
    return out
def independent(a,b):
    with localcontext() as c:
        c.prec=65
        rad=PI/18_000_000
        q=D((a[1]+b[1])//2)*rad
        total=t=D(1)
        for k in range(1,55):
            t*=-(q*q)/((2*k-1)*2*k); total+=t
        xx=D(a[0]-b[0])*D('6378137')*total
        yy=D(a[1]-b[1])*D('6356752.3')
        v=(xx*xx+yy*yy).sqrt()*rad*3937/1200
        return int(v.to_integral_value(rounding=ROUND_HALF_UP))
def verify(source,mp0,manifest):
    need(sha(source)==manifest['source_sha256'] and sha(mp0)==manifest['mp0_sha256'],'wrong file binding')
    need(source.lstrip().startswith(b'<?xml') and b'<!DOCTYPE' not in source.upper() and b'<!ENTITY' not in source.upper(),'invalid source')
    root=ET.fromstring(source)
    nd={int(v.get('id')):tuple(round(D(v.get(k))*100000) for k in ('lon','lat')) for v in root.findall('node')}
    ways={int(v.get('id')):tuple(int(e.get('ref')) for e in v.findall('nd')) for v in root.findall('way')}
    need(len(nd)==len(root.findall('node')) and len(ways)==len(root.findall('way')),'repeated source identity')
    need(mp0[:86]==HEADER and manifest['release']=='NO_GO' and not manifest['h26_used'],'different profile')
    rows={(r['parcel'],r['s5']):r for r in manifest['records']}
    need(len(rows)==len(manifest['records']),'duplicate receipt keys')
    groups=defaultdict(list); maxraw=0;maxstored=0
    np=n(mp0,86,4)
    need(np==n(mp0,112,2)==manifest['physical_parcels'] and 1<=np<=128,'catalogue count')
    cur=114+28*np
    need(not any(mp0[114+24*np:cur]),'nonzero catalogue trailer')
    logical_heads=defaultdict(list)
    for p in range(np):
        j=114+24*p
        at=n(mp0,j+16,4);rawlen=n(mp0,j+20,2);zlen=n(mp0,j+22,2)
        need(at==cur and 46<=rawlen<=65535 and 0<zlen and at+zlen<=len(mp0),'extent or 16-bit limit')
        dz=zlib.decompressobj();raw=dz.decompress(mp0[at:at+zlen],rawlen+1)
        need(dz.eof and not dz.unused_data and not dz.unconsumed_tail and len(raw)==rawlen,'compression extent')
        o=[n(raw,4*i,2) for i in range(11)]+[len(raw)]
        c=[n(raw,4*i+2,2) for i in range(11)]
        need(o==sorted(o) and o[0]==46 and o[10]+n(raw,44,2)==len(raw) and all(o[k]==o[k+1] and c[k]==0 for k in (1,3,6,7,8,9,10)),'section profile')
        local=points(raw[o[0]:o[1]],c[0],False);external=points(raw[o[2]:o[3]],c[2],True)
        incidences=defaultdict(set)
        need(o[5]-o[4]==10*c[4] and c[4]==c[0] and o[6]-o[5]==14*c[5],'S4/S5 extent')
        s=0
        while s<c[4]:
            # Continuations do not add a logical node, even though S0 includes a matching slot.
            q=o[4]+s*10;d=raw[q]&15
            need(1<=d<=7,'S4 degree')
            if d>=5:
                need(s+1<c[4] and local[s]==local[s+1],'S4 continuation')
                side=raw[q+1];base=q+4
            else: side=raw[q]>>4;base=q+2
            observed={(n(raw,base+i*2,2),(side>>i)&1) for i in range(d)}
            need(len(observed)==d,'S4 repetition')
            incidences[s]=observed
            logical_heads[local[s]].append(p)
            s+=2 if d>=5 else 1
        for e in range(c[5]):
            q=o[5]+14*e
            flags=n(raw,q,2);out=[];foreign=[]
            need(flags&~0x3000==0 and raw[q+2:q+6]==b'\0\0\xff\xff','unexpected S5 metadata')
            for side in (0,1):
                key=n(raw,q+6+2*side,2)
                f=bool(flags&(0x1000<<side));foreign.append(f)
                ls=external if f else local
                need(key<len(ls),'unknown S5 endpoint')
                if not f:
                    need((e,side) in incidences.get(key,set()),'S4/S5 incidence')
                    incidences[key].remove((e,side))
                out.append(ls[key])
            r=rows.pop((p,e));a,b=out;k=int(r['way_segment']);osm=ways[r['way']]
            need(0<=k<len(osm)-1,'unknown OSM way occurrence')
            ab=osm[k:k+2]
            need(sorted(ab)==list(r['source_nodes']) and sorted((nd[x] for x in ab))==sorted(out),'source occurrence mismatch')
            L=n(raw,q+10,4)
            need(a!=b and 2<=L<2**31 and n(raw,q+10,4)==independent(a,b)==r['length_units'],'metric formula or placeholder mismatch')
            need(tuple(out)==tuple(map(tuple,r['xy'])) and foreign==r['external'],'receipt topology drift')
            groups[r['way'],k].append((p,out,foreign,L))
        need(not any(incidences.values()),'unused S4 reference')
        cur+=zlen;maxraw=max(maxraw,rawlen);maxstored=max(maxstored,zlen)
    need(not rows and cur==len(mp0),'mixed extra bytes or missing physical row')
    physical=recip=0; lo=2**31;hi=0
    for values in groups.values():
        physical+=len(values)
        need(len(values) in (1,2),'unexpected multiplicity')
        for p,xy,external,L in values:
            for q,f in zip(xy,external):
                need(len(logical_heads[q])==1 and ((logical_heads[q][0]!=p)==f),'missing unique local/remote head')
            lo=min(lo,L);hi=max(hi,L)
        if len(values)==2:
            (p,first,a,L),(q,second,b,M)=values
            need(p!=q and first==second and L==M and a==[not t for t in b],'reciprocal geometry/word drift')
            recip+=1
        else: need(not any(values[0][2]),'missing reciprocal copy')
    need((physical,len(groups),recip,lo,hi)==tuple(manifest[k] for k in ('record_count','logical_count','reciprocal_pairs','min_length','max_length')),'receipt census drift')
    return dict(mp0_sha256=sha(mp0),source_sha256=sha(source),physical_s5=physical,logical_edges=len(groups),
                reciprocal_pairs=recip,min_word=lo,max_word=hi,parcels=np,max_raw=maxraw,max_stored=maxstored,
                decimal_digits=65,independent_readback=True,release='NO_GO',h26_used=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('source','mp0','receipt'):p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(verify(a.source.read_bytes(),a.mp0.read_bytes(),json.loads(a.receipt.read_bytes())),indent=2,sort_keys=True))
