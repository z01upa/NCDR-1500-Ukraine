#!/usr/bin/env python3
"""Read-only MG cross-control: independent preservation of S5 length words."""
import argparse
from collections import Counter
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import struct

import numpy as np
from metric_exception_inputs import MEDIA, need, layout, parcel, sources

EDGE=struct.Struct('<HIHHI')
TARGETS={
    'BNL': ((3409,1),(3931,2),(848,220),(848,242),(2809,5),(1715,237),(1715,238),(216,86)),
    'SC': ((4745,4),(4745,1),(9324,2),(10070,12),(10070,13),(2385,1),(4664,2)),
}

def mg_layout(b):
    n,=struct.unpack_from('<I',b,86)
    need(b[:13]==b'(*$SIEMENS&^)' and n==struct.unpack_from('<H',b,112)[0],'MG header')
    start=114+28*n
    need(struct.unpack_from('<I',b,90)[0]==len(b)-start,'MG payload length')
    boxes=list(struct.iter_unpack('<4i',b[114:114+16*n]))
    rows=list(struct.iter_unpack('<IHH',b[114+16*n:114+24*n]))
    need(len(rows)==len(boxes)==n and not any(b[114+24*n:start]),'MG catalogue')
    at=start
    for a,raw,z in sorted(rows):
        need(a==at and raw>=46 and z>0,'MG physical catalogue order/coverage')
        at+=z
    need(at==len(b),'MG physical end')
    return boxes,rows

def all_members(iso,key,h):
    StockISO,_,_,dual,record,_,_=h
    with iso.open('rb') as f:
        need(file_digest(f,'sha256').hexdigest()==MEDIA[key][0],'unbound ISO')
        d=object.__new__(StockISO)
        d.fd=f.fileno();d.length=os.fstat(d.fd).st_size
        v=d.read(16*2048,2048)
        need(v[:7]==b'\x01CD001\x01' and dual(v,128,2)==2048 and
             v[40:72].rstrip(b' ')==MEDIA[key][1].encode(),'wrong volume descriptor')
        d.root=record(v[156:156+v[156]])
        db=d.entries(d.entries(d.root)['DB'])
        stem=MEDIA[key][2].rsplit('.',1)[0]
        return {k:d.file(db[stem+'.'+k]) for k in ('MG1','MG2','MG3','MP0')}

def in_bbox(x,b):
    return b[0]<=x[0]<=b[2] and b[1]<=x[1]<=b[3]

def sections(raw):
    need(len(raw)>=46,'MG short parcel')
    ix=list(struct.iter_unpack('<HH',raw[:44]))
    a=[q[0] for q in ix]
    need(a[0]==46 and all(x<=y for x,y in zip(a,a[1:])) and
         a[-1]+struct.unpack_from('<H',raw,44)[0]==len(raw),'MG section bounds')
    return ix,[raw[x:y] for x,y in zip(a,a[1:]+[len(raw)])]

def audit(iso,ed,h):
    bs=all_members(iso,ed,h)
    mp0=bs.pop('MP0')
    need(sha256(mp0).hexdigest()==MEDIA[ed][3],'unbound MP0')
    m=layout(mp0,h)
    refs={}
    for p,e in TARGETS[ed]:
        _,f,o,L,g,_=parcel(mp0,m[p],p,h)[e]
        refs.setdefault(tuple(sorted((g[0],g[-1]))),[]).append((p,e,f,o,L))
    result={}
    for k,b in bs.items():
        boxes,rows=mg_layout(b)
        matches=[]
        report=Counter()
        for p,(box,(a,raw,z)) in enumerate(zip(boxes,rows)):
            page=h[1](b[a:a+z],raw)[1]
            ix,payload=sections(page); n=ix[5][1];n10=ix[10][1]
            need(len(payload[5])==14*n,'MG S5 framing')
            need(len(payload[10])==8*n10,'MG section10 framing')
            report['parcels']+=1
            report['S5_rows']+=n
            report['section10_rows']+=n10
            report['counts_equal']+=n==n10
            if n==n10 and n:
                W=np.ndarray((n,),dtype='<u4',buffer=payload[5],offset=10,strides=(14,))
                w0,w1=np.frombuffer(payload[10],dtype='<u4').reshape(2,n)
                report['first_array_matches_S5']+=int(np.count_nonzero(w0==W))
                report['second_array_matches_S5_negative_control']+=int(np.count_nonzero(w1==W))
                report['adjacent_first_array_mismatch_negative_control']+=int(np.count_nonzero(w0[:-1]!=W[1:]))
                report['adjacent_first_array_compared']+=n-1
            # Catalogue excludes some remote endpoints; include rows with either
            # endpoint in the local extent. Pairing is exact endpoint XY + opaque,
            # not a guessed road name or a proof of topology/identity.
            if not any(in_bbox(x,box) or in_bbox(y,box) for x,y in refs):
                continue
            report['candidate_bbox_parcels']+=1
            xy=h[5](payload[0],ix[0][1])[0]; sec=h[5](payload[2],ix[2][1],True)[0]
            for e,(f,o,u,v,L) in enumerate(EDGE.iter_unpack(payload[5])):
                first=(sec if f&0x1000 else xy)[u]
                last=(sec if f&0x2000 else xy)[v]
                for pp,pe,pf,op,Lp in refs.get(tuple(sorted((first,last))),[]):
                    if op!=o:
                        report['same_endpoints_different_opaque']+=1
                        continue
                    report['same_endpoints_and_opaque']+=1
                    report['also_equal_S5_length']+=Lp==L
                    matches.append(dict(mp0_parcel=pp,mp0_edge=pe,mg_parcel=p,mg_edge=e,
                        mp0_flags=f'{pf:04x}',mg_flags=f'{f:04x}',opaque=f'{o:08x}',
                        mp0_length=Lp,mg_length=L,mg_tail_word2=(f'{int(w1[e]):08x}' if n==n10 and n else None)))
        result[k]=dict(sha256=sha256(b).hexdigest(),counts=report,matches=matches)
    return dict(source=ed,iso_sha256=MEDIA[ed][0],mp0_sha256=MEDIA[ed][3],resources=result)

def run(bnl,sc,reader,shape,root):
    h=sources(root,reader,shape)
    return dict(BNL=audit(bnl,'BNL',h),SC=audit(sc,'SC',h),
        scope='Read-only byte comparison of first MG section10 LE32 array with S5 and selected MP0 references',
        independence='Same original pressing per MP0/MG set; this is cross-resource storage evidence, not independently authored geometry',
        word2_semantics='not asserted', writer_contract_proven=False, release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for q in ('bnl','sc','reader','shape','root'):
        p.add_argument(q,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
