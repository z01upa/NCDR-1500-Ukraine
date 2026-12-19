#!/usr/bin/env python3
"""Falsify simple S5 length rules on exact original BNL MP0, read only (host)."""
import argparse
from collections import Counter
import hashlib
import json
from math import isqrt
from pathlib import Path
import runpy
import struct
import sys

PIN = '773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c'
MP0_PIN = '5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'
PAIR = struct.Struct('<HH')
EDGE = struct.Struct('<HIHHI')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def need(x, message):
    if not x:
        raise ValueError(message)


def sub(raw, p, s0):
    need(len(raw) >= 46, 'short parcel')
    ix = [PAIR.unpack_from(raw,j*4) for j in range(11)]
    def sec(k):
        a,n=ix[k]
        stop=ix[k+1][0] if k<10 else len(raw)
        need(46<=a<=stop<=len(raw),'bad section')
        return raw[a:stop],n
    xy,_ = s0(*sec(0))
    other,_ = s0(*sec(2),True)
    edges,n=sec(5)
    need(len(edges)==n*EDGE.size,'S5 extent')
    s10,n10=sec(10)
    tail,=struct.unpack_from('<H',raw,44)
    need(tail==len(s10), 'S10 physical extent')
    if n10:
        stops=struct.unpack_from('<'+'H'*(n10+1),s10)
        need(stops[0]==2*(n10+1) and stops[-1]==tail and
             all(a<=b and (b-a)%4==0 for a,b in zip(stops,stops[1:])), 'S10 catalogue')
    else:
        stops=()
    k=0
    for i,(f,op,u,v,length) in enumerate(EDGE.iter_unpack(edges)):
        start=(other if f&0x1000 else xy)[u]
        end=(other if f&0x2000 else xy)[v]
        points=[start]
        if f&0x8000:
            need(k<n10,'S10 underflow')
            for x,y in struct.iter_unpack('<hh',s10[stops[k]:stops[k+1]]):
                px,py=points[-1]
                points.append((px+x,py+y))
            k+=1
        points.append(end)
        path=tuple(points)
        rev=path[::-1]
        # Direction cannot be silently discarded. Exact ordered comparison remains separate.
        yield i, f, op, length, path, min(path,rev)
    need(k==n10,'S10 unreferenced shapes')


def run(iso, reader, root, stride):
    need(1<=stride<=257,'stride outside audit')
    sys.path.insert(0,str(root/'genesis_001'))
    from physical_witness import StockISO, ROW, STOCK, decode_parcel
    need(sha(reader.read_bytes())==PIN,'wrong independent S0 reader')
    s0=runpy.run_path(str(reader))['s0']
    counts=Counter()
    examples={}
    with iso.open('rb') as f:
        disc=StockISO(f)
        item=disc.entries(disc.entries(disc.root)['DB'])['BNLZ.MP0']
        mp0=disc.file(item)
        need(sha(mp0)==MP0_PIN,'wrong MP0')
        _, total=struct.unpack_from('<HI',mp0,84)
        ix=struct.unpack_from('<H',mp0,112)[0]
        need(total==ix and 114+28*total<len(mp0),'MP0 directory')
        details=[]
        for p in range(0,total,stride):
            *_,at,raw,n=ROW.unpack_from(mp0,114+p*ROW.size)
            need(114+total*ROW.size<=at<at+n<=len(mp0),'parcel physical extent')
            _,page=decode_parcel(mp0[at:at+n],raw)
            groups={key:{} for key in ('ordered_geometry','undirected_geometry','ordered_geometry_flags_and_opaque','ordered_endpoint_pair','ordered_endpoint_flags_and_opaque')}
            for i,flags,opaque,length,path,canon in sub(page,p,s0):
                counts['S5_rows']+=1
                counts['S5_with_S10']+=len(path)>2
                counts['S5_external_endpoint']+=bool(flags&0x3000)
                for k,key in (('ordered_geometry',path),('undirected_geometry',canon),
                              ('ordered_geometry_flags_and_opaque',(path,flags,opaque)),
                              ('ordered_endpoint_pair',(path[0],path[-1])),
                              ('ordered_endpoint_flags_and_opaque',(path[0],path[-1],flags,opaque))):
                    first=groups[k].setdefault(key,(i,length,len(path),path))
                    counts[k+'_repeated_rows']+=first[0]!=i
                    if first[1]!=length:
                        counts[k+'_disagreeing_rows']+=1
                        counts[k+'_disagreeing_same_polyline']+=first[3]==path
                        if k not in examples:
                            examples[k]=dict(parcel=p,edges=[first[0],i],length_words=[first[1],length],
                                             vertices=[first[2],len(path)],full_polylines_equal=first[3]==path,shape_sha256=sha(json.dumps(key).encode()))
                d=(path[0][0]-path[-1][0])**2+(path[0][1]-path[-1][1])**2
                if not d and length:
                    counts['positive_length_equal_endpoints']+=1
                    examples.setdefault('positive_length_equal_endpoints',dict(parcel=p,edge=i,vertices=len(path),length_word=length))
                if isqrt(d)!=length:
                    counts['not_floor_euclidean_chord']+=1
            details.append(p)
    return dict(scope='read-only exact original host control, not a length writer or native route', iso_sha256=STOCK,
                member_sha256=MP0_PIN, reader_sha256=PIN, sample_stride=stride, parcels_sampled=len(details),
                parcels_available=total, counts=dict(sorted(counts.items())), examples=examples,
                OEM_length_formula_established=False, release='NO_GO')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('iso',type=Path)
    p.add_argument('reader',type=Path)
    p.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent)
    p.add_argument('--stride',type=int,default=37)
    a=p.parse_args()
    print(json.dumps(run(a.iso,a.reader,a.root,a.stride),sort_keys=True,indent=2))
