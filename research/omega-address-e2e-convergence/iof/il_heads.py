"""Read-only IOF→IL→MP0 candidate packed-key guard. Never supplies missing data."""
import hashlib, json, struct, sys
from pathlib import Path
from collections import Counter
from ncdr_mac.native_container import parts, inflate
from ncdr_mac.zip1 import read_index, iter_decoded_blocks

def logical(path):
    with path.open('rb') as f:
        ix=read_index(f,max_file_bytes=256<<20)
        return b''.join(b for _,b in iter_decoded_blocks(f,ix,page_profile='native_equal_size_stored'))

def links(iof,il):
    n,rem=divmod(len(iof)-94,6)
    if n<1 or rem or len(il)<94:raise ValueError('extent')
    at=94
    for k,(p,c) in enumerate(struct.iter_unpack('<IH',iof[94:])):
        if not p:
            if not c&32768:raise ValueError('implicit flag')
            continue
        if p!=at or c&32768 or c<2:raise ValueError('explicit span')
        seen=set()
        for _ in range(c):
            if at+12>len(il):raise ValueError('truncation')
            t,v=struct.unpack_from('<II',il,at)
            if t>=n or k==t or t in seen:raise ValueError('target')
            seen.add(t)
            at=il.index(0,at+11)+1
            yield v
    if at!=len(il):raise ValueError('tail')

def heads(d):
    p,n,e=struct.unpack_from('<HHH',d,16)
    if e-p!=10*n or e>len(d):raise ValueError('S4 extent')
    h=bytearray(n);i=0
    while i<n:
        degree=d[p+10*i]&15
        if not 1<=degree<=8:raise ValueError('degree')
        h[i]=1;i+=1+(degree>=5)
    if i!=n:raise ValueError('continuation')
    return h

def valid(v,blocks):
    b,k=divmod(v,4096)
    return b<len(blocks) and k<len(blocks[b]) and bool(blocks[b][k])

def check(mp):
    paths=[mp,mp.with_suffix('.IOF'),mp.with_suffix('.IL')]
    _,r,_,z=parts(mp.read_bytes())
    blocks=[heads(inflate(a,b[5])) for a,b in zip(z,r,strict=True)]
    keys=Counter(links(*map(logical,paths[1:])))
    invalid=sum(c for v,c in keys.items() if not valid(v,blocks))
    return dict(sha256={p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
        entries=sum(keys.values()),distinct=len(keys),bad=invalid,
        shifted_one_bad=sum(c for v,c in keys.items() if not valid(v+1,blocks)),
        parcels=len(blocks),native_accepted=False)
if __name__=='__main__':print(json.dumps([check(Path(p)) for p in sys.argv[1:]],indent=2))
