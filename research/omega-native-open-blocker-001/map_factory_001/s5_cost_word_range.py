#!/usr/bin/env python3
"""Word-range and known mode-0 cost threshold: read-only reproduction."""
from pathlib import Path
from argparse import ArgumentParser
from collections import defaultdict
from struct import unpack_from
import json
import numpy as np
from s5_endpoint_audit import read_iso, parcels, need

# Denominator indexed by the stock speed-calculation selector (flags >> 3) & 15.
# D=0 is deliberately excluded from the threshold calculation.
DENOMINATOR=(81,51,47,44,22,44,29,22,3,44,3,0,0,0,0,0)
U=np.dtype([('flags','<u2'),('opaque','<u4'),('u','<u2'),('v','<u2'),('L','<u4')])

def compare(iso):
    label,member,pin,mp=read_iso(iso)
    row=defaultdict(lambda:[0,2**32,0,0,0,0,None])
    d0=np.asarray(DENOMINATOR,dtype=np.int64)
    for p,buf in parcels(mp):
        off,n,ends=unpack_from('<HHH',buf,20)
        need(46<=off<=ends<=len(buf) and ends-off==14*n,'S5 bounds')
        if not n:continue
        w=np.frombuffer(buf,dtype=U,count=n,offset=off)
        ty=(w['flags']>>3)&15
        L=w['L'].astype(np.int64)
        D=d0[ty]
        broken=(D>0)&(L+D//2>=65536*D)
        for c0 in np.unique(ty):
            c=int(c0); ix=np.flatnonzero(ty==c)
            ll=L[ix]
            rr=row[c]
            rr[0]+=len(ix)
            rr[1]=min(rr[1],int(ll.min()))
            R=int(ll.max())
            if R>rr[2]:
                j=int(ix[ll.argmax()]);rr[2]=R;rr[6]=[p,j]
            rr[3]+=int((ll==0).sum())
            rr[4]+=int((ll==1).sum())
            rr[5]+=int(broken[ix].sum())
    return dict(scope='read-only S5 words, routing threshold arithmetic only; no native routing or acceptance claim',
                label=label,mp0_member='DB/'+member,iso_sha256=pin[0],mp0_sha256=pin[1],
                d=DENOMINATOR,columns=['count','min_word','max_word','zero','one',
                    'length_plus_floor_halfD_ge_65536D','max_witness_parcel_and_edge'],
                classes=row)

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('iso',type=Path); a=p.parse_args()
    print(json.dumps(compare(a.iso),sort_keys=True,separators=(',',':')))

