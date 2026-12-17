"""Falsify implicit count == distinct incoming explicit S4 keys. No menu inference."""
import json, struct, sys
from pathlib import Path
from collections import Counter, defaultdict
from ncdr_mac.zip1 import read_index, iter_decoded_blocks

def read(path):
    with path.open('rb') as f:
        ix=read_index(f,max_file_bytes=256<<20)
        return b''.join(b for _,b in iter_decoded_blocks(f,ix,page_profile='native_equal_size_stored'))

def probe(iof,il,focus=None):
    slots=list(struct.iter_unpack('<IH',iof[94:]))
    hits=defaultdict(list)
    at=94
    for owner,(ptr,count) in enumerate(slots):
        if ptr==0 and count&32768: continue
        if ptr!=at or not 2<=count<32768: raise ValueError('span')
        for _ in range(count):
            target,key=struct.unpack_from('<II',il,at)
            if not slots[target][0]: hits[target].append((owner,key))
            at=il.index(0,at+11)+1
    if at!=len(il): raise ValueError('tail')
    counts=Counter()
    for target,rows in hits.items():
        low=slots[target][1]&32767
        n=len({key for _,key in rows})
        counts['less' if n<low else 'more' if n>low else 'equal']+=1
        if len(rows)>n: counts['deduplicated']+=1
    return dict(counts),hits.get(focus)
if __name__=='__main__':
    results={}
    for base in map(Path,sys.argv[1:]):
        c,focus=probe(read(base.with_suffix('.IOF')),read(base.with_suffix('.IL')),
                      357935 if base.name=='BNLZ' else None)
        results[base.name]={'counts':c,'delft_incoming_key_count':len({k for _,k in focus}) if focus is not None else None}
    print(json.dumps(results,indent=2))
