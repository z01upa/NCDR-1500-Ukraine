"""Test whether RD+4 and IOF low15 jointly determine list mode. No IL/menu inference."""
from pathlib import Path
from struct import iter_unpack, unpack_from
import sys
from ncdr_mac.zip1 import read_index, iter_decoded_blocks

def check(base):
    rd=base.with_suffix('.RD').read_bytes()
    with base.with_name(base.name+'Z.IOF').open('rb') as f:
        ix=read_index(f,max_file_bytes=256<<20)
        iof=b''.join(b for _,b in iter_decoded_blocks(f,ix,page_profile='native_equal_size_stored'))
    if len(rd)-94!=10*(len(iof)-94): raise ValueError('ordinal span')
    seen={}
    for i,(p,w) in enumerate(iter_unpack('<IH',iof[94:])):
        if bool(p)==bool(w&32768): raise ValueError('mode')
        key=unpack_from('<I',rd,94+60*i+4)[0],w&32767
        pair=seen.setdefault(key,[None,None])
        if pair[bool(p)] is None: pair[bool(p)]=i
    shared=[v for v in seen.values() if None not in v]
    return len(shared),shared[:1]
if __name__=='__main__':
    for base in map(Path,sys.argv[1:]): print(base.name,check(base))

