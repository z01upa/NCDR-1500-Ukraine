"""Audit all inner FEA cell rows and streams, independently of the writer.

Stock audit checks the observed 4-level profile, not renderer compatibility.
The optional record checks cover only the handwritten synthetic geometry.
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import zlib

def bounded_plain(data,a,b,n):
    if b-a==n:
        return data[a:b]
    if not 0 < b-a < n:
        raise ValueError('compressed cell must be shorter')
    obj=zlib.decompressobj()
    try:
        raw=obj.decompress(data[a:b],n+1)
    except zlib.error as e:
        raise ValueError('invalid cell stream') from e
    if len(raw)!=n or not obj.eof or obj.unconsumed_tail or obj.unused_data:
        raise ValueError('cell stream does not terminate at exact boundary')
    return raw

def synthetic_records(body,count,level,box):
    lowx,lowy,highx,highy=box
    i=0
    features=[]
    for _ in range(count):
        if i+17>len(body):raise ValueError('record header truncated')
        kind,flag,sub,points,x,y,mask=unpack_from('>BBHiiiB',body,i)
        i+=17
        until=body.find(b'\0',i,i+35)
        end=until if until!=-1 else i+35
        if end>len(body):raise ValueError('label outside record')
        label=body[i:end]
        i=end+int(until!=-1)
        if kind not in (20,21,22,23,24,25,26,195) or not 2<=points<=1024:
            raise ValueError('unsupported synthetic feature')
        width=8*points if kind==195 else 8+4*(points-1)
        if i+width>len(body):raise ValueError('geometry extent')
        if kind==195:
            coords=[unpack_from('>ii',body,i+8*j) for j in range(points)]
            xx,yy=coords[0]
            if not(level in (1,2,3) and flag==7 and label
                   and points==2 and coords[0]==coords[1]
                   and lowx<=xx<highx and lowy<=yy<highy):
                raise ValueError('point ownership or level')
        else:
            coords=[unpack_from('>ii',body,i)]
            for j in range(points-1):
                dx,dy=unpack_from('>hh',body,i+8+j*4)
                cx,cy=coords[-1]; nx,ny=cx+dx,cy+dy
                if not (-2**31<=nx<2**31 and -2**31<=ny<2**31):
                    raise ValueError('point overflow')
                coords.append((nx,ny))
            if not(lowx<=x<highx and lowy<=y<highy):
                raise ValueError('line anchor ownership')
            if level>=2 and not all(lowx<=a<=highx and lowy<=b<=highy for a,b in coords):
                raise ValueError('coarse line crosses owning cell')
        i+=width
        features.append([kind,flag,sub,[x,y],mask,label.hex(),coords])
    if i!=len(body):raise ValueError('record count does not cover cell')
    return features

def audit(data,geometry=False):
    if len(data)<404:raise ValueError('no four-level directory')
    start=404; out=[]
    max_plain=max_stored=0
    for lvl in range(4):
        h=100+76*lvl
        x,y,_,_,dx,dy,nx,ny=unpack_from('>8i',data,h)
        (declared,)=unpack_from('>I',data,h+72)
        if min(dx,dy,nx,ny)<=0 or declared!=start:raise ValueError('level directory')
        m=nx*ny
        terminal=start+10*m
        if not terminal+10<=len(data):raise ValueError('invalid terminal')
        payload=terminal+10
        end,outlen,outcount=unpack_from('>IIH',data,terminal)
        if not payload<=end<=len(data) or outlen or outcount:
            raise ValueError('terminal extent')
        counts=Counter(cells=m,empty=0,raw=0,packed=0,records=0,decoded_bytes=0)
        geom=[]
        for j in range(m):
            a,n,c,b=unpack_from('>IIHI',data,start+10*j)
            if (j==0 and a!=payload) or not payload<=a<=b<=end or n>64000000:
                raise ValueError('bad inner cell extent')
            if not n:
                if c or b!=a:raise ValueError('empty cell mismatch')
                counts['empty']+=1
                continue
            if not c or b==a:raise ValueError('occupied cell mismatch')
            raw=bounded_plain(data,a,b,n)
            max_plain=max(max_plain,n)
            max_stored=max(max_stored,b-a)
            counts['raw' if b-a==n else 'packed']+=1
            counts['records']+=c; counts['decoded_bytes']+=n
            if geometry:
                lo=x+(j%nx)*dx; bottom=y+(j//nx)*dy
                geom.append([j,synthetic_records(raw,c,lvl,(lo,bottom,lo+dx,bottom+dy))])
        out.append({'level':lvl,**counts,**({'geometry':geom} if geometry else {})})
        start=end
    if start!=len(data):raise ValueError('trailing container bytes')
    if geometry and unpack_from('>II',data,92)!=(max_plain,max_stored):
        raise ValueError('synthetic cell buffer maxima')
    return out

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inputs',nargs='+',type=Path)
    p.add_argument('--synthetic-geometry',action='store_true')
    a=p.parse_args()
    results={}
    for path in a.inputs:
        raw=path.read_bytes()
        results[path.name]={'sha256':sha256(raw).hexdigest(),'levels':audit(raw,a.synthetic_geometry)}
    print(json.dumps(dict(scope='SYNTHETIC_RECORDS' if a.synthetic_geometry else 'STOCK_INNER_CELL_STORAGE',results=results),indent=2))
