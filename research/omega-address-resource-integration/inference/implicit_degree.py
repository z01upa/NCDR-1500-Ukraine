"""Test whether stock IOF implicit counts can mean unique S8-coincident road ordinals."""
from collections import Counter, defaultdict
from pathlib import Path
from struct import unpack_from, iter_unpack
import hashlib, json, sys
from ncdr_mac.native_container import parts, inflate
from il_heads import logical

def local_pairs(parcel, road_count):
    off,n,end=unpack_from('<HHH',parcel,32)
    s5,m,stop=unpack_from('<HHH',parcel,20)
    if end-off!=11*n or stop-s5!=14*m or end>len(parcel) or stop>len(parcel):
        raise ValueError('record extent')
    heads=defaultdict(set)
    for edge,tag,key,_ in iter_unpack('<HBII',parcel[off:end]):
        if tag or edge>=m or key>=road_count:
            raise ValueError('S8 reference')
        i=s5+14*edge
        flags=unpack_from('<H',parcel,i)[0]
        a,b=unpack_from('<HH',parcel,i+6)
        if not flags&0x1000:heads[a].add(key)
        if not flags&0x2000:heads[b].add(key)
    for keys in heads.values():
        if 1<len(keys)<=32:
            for k in keys:
                yield k,keys-{k}

def measure(iof, graph):
    if len(iof)<94 or (len(iof)-94)%6:raise ValueError('IOF extent')
    rows=list(iter_unpack('<IH',iof[94:]))
    neighbors=defaultdict(set)
    for parcel in graph:
        for key,peers in local_pairs(parcel,len(rows)):
            neighbors[key].update(peers)
    results={}
    for label,marker in [('implicit',True),('explicit',False)]:
        c=Counter()
        for k,(p,n) in enumerate(rows):
            if bool(n&32768)!=marker:continue
            if (p==0)!=marker:raise ValueError('unexpected stock encoding')
            if k not in neighbors:continue
            c['rows_with_peers']+=1
            m=len(neighbors[k]); n&=32767
            c['matches']+=m==n
            c['observed_gt_count']+=m>n
            c['max_excess']=max(c['max_excess'],m-n)
        results[label]=dict(c)
    return results

def run(path):
    raw=path.read_bytes(); _,rows,_,streams=parts(raw)
    out=measure(logical(path.with_suffix('.IOF')),(inflate(s,r[5]) for r,s in zip(rows,streams,strict=True)))
    return dict(mp0_sha256=hashlib.sha256(raw).hexdigest(),blocks=len(rows),counts=out,
                scope='number of distinct S8 road ordinals at local S5 endpoints only, cap 32 per node; no transport/routing or implicit IOF writer')
if __name__=='__main__':print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2,sort_keys=True))
