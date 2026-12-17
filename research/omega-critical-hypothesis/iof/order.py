"""Audit explicit IL serialization rank, not IL membership or native search."""
import hashlib
import json
import struct
import sys
import unicodedata
from functools import lru_cache
from collections import Counter
from pathlib import Path

from ncdr_mac.zip1 import read_index, iter_decoded_blocks

def logical(path):
    with path.open('rb') as f:
        ix = read_index(f, max_file_bytes=256<<20)
        return b''.join(b for _, b in iter_decoded_blocks(
            f, ix, page_profile='native_equal_size_stored'))

def rows(iof, il):
    if len(iof)<100 or (len(iof)-94)%6 or len(il)<94:
        raise ValueError("invalid IOF/IL extent")
    n=(len(iof)-94)//6
    cur=94
    for owner,(off,count) in enumerate(struct.iter_unpack('<IH',iof[94:])):
        if not off:
            if count<0x8000:
                raise ValueError("not an implicit span")
            continue
        if off!=cur or not 2<=count<0x8000:
            raise ValueError("invalid explicit span")
        listed=[]
        ids=set()
        for _ in range(count):
            if cur+12>len(il):
                raise ValueError("truncated record")
            rid,node=struct.unpack_from('<II',il,cur)
            if rid>=n or rid==owner or rid in ids or il[cur+8:cur+11]!=b'\0'*3:
                raise ValueError("invalid row")
            ids.add(rid)
            end=il.index(0,cur+11)
            listed.append((rid,node,il[cur+11:end]))
            cur=end+1
        yield listed
    if cur!=len(il):
        raise ValueError("trailing bytes")

@lru_cache(maxsize=131072)
def normalized(b, alphabet=""):
    s=b.decode("cp1252", errors="replace").upper()
    key=[]
    for char in s:
        if char in alphabet:
            key.append(chr(0x7b+alphabet.index(char)))
        else:
            char={"Æ":"AE","Ø":"O","Ł":"L","Œ":"OE"}.get(char,char)
            key.append("".join(c for c in unicodedata.normalize("NFKD",char) if not unicodedata.combining(c)))
    return "".join(key)

def audit(iof,il):
    c=Counter()
    for row in rows(iof,il):
        c.update(lists=1,entries=len(row),pairs=len(row)-1)
        for name,k in [('rd',lambda x:x[0]),('key',lambda x:x[1]),('text_unsigned_bytes',lambda x:x[2]),('folded',lambda x:normalized(x[2])),('swedish',lambda x:normalized(x[2],'ÅÄÖ')),('danish',lambda x:normalized(x[2],'ÆØÅ'))]:
            keys=list(map(k,row))
            up=sum(a<b for a,b in zip(keys,keys[1:]))
            down=sum(a>b for a,b in zip(keys,keys[1:]))
            c.update({name+"_up":up,name+"_down":down,
                      name+"_tie":len(keys)-1-up-down,
                      name+"_asc_lists":int(not down),name+"_desc_lists":int(not up)})
    return dict(c)

if __name__=='__main__':
    result={}
    for stem in map(Path,sys.argv[1:]):
        ps=[stem.with_suffix(s) for s in ('.IOF','.IL')]
        result[stem.name]={'sha256':{p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in ps},
                          'order':audit(*map(logical,ps))}
    print(json.dumps(result,indent=2,sort_keys=True))
