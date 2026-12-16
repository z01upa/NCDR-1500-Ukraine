"""Does the entire incoming explicit (owner, S4) multiset determine outgoing IOF mode?"""
from collections import defaultdict
from pathlib import Path
from struct import iter_unpack, unpack_from
import sys
from ncdr_mac.zip1 import read_index, iter_decoded_blocks

def load(p):
    with p.open('rb') as f:
        index=read_index(f,max_file_bytes=256<<20)
        return b''.join(b for _,b in iter_decoded_blocks(f,index,page_profile='native_equal_size_stored'))

def probe(iof,il):
    slots=list(iter_unpack('<IH',iof[94:]))
    incoming=defaultdict(list)
    at=94
    for owner,(p,n) in enumerate(slots):
        if not p and n&32768: continue
        if p!=at or not 2<=n<32768: raise ValueError('span')
        for _ in range(n):
            dst,key=unpack_from('<II',il,at)
            if dst>=len(slots): raise ValueError('target')
            incoming[dst].append((owner,key))
            at=il.index(0,at+11)+1
    if at!=len(il): raise ValueError('tail')
    # Already sorted by owner, sort ties; preserve multiplicity.
    groups={}
    for target,rows in incoming.items():
        pair=groups.setdefault(tuple(sorted(rows)),[None,None])
        pair[bool(slots[target][0])]=target
    examples=[(len(k),i,e) for k,(i,e) in groups.items() if i is not None and e is not None]
    return len(examples),sum(x[0]>=2 for x in examples),max(examples,default=None)

if __name__=='__main__':
    for p in map(Path,sys.argv[1:]):
        print(p.name,probe(load(p.with_suffix('.IOF')),load(p.with_suffix('.IL'))))
