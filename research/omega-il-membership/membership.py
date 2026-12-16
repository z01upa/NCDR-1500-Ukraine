"""Test whether locally sharing a labelled physical head suffices for explicit IL membership."""
from itertools import combinations
from collections import Counter
import json,struct,sys,hashlib
from pathlib import Path
from join import lists,endpoints
from il_heads import logical,parts,inflate

def candidates(labels, explicit, limit=32):
    for at in labels.values():
        s=sorted(at & explicit)
        if 2<=len(s)<=limit:
            yield from combinations(s,2)

def run(folder,n):
    files={k:next(folder.glob('*.'+k)) for k in ('MP0','RD','IOF','IL')}
    rd=files['RD'].read_bytes();size,=struct.unpack_from('<I',rd,86)
    if len(rd)!=94+60*size:raise ValueError('RD extent')
    io,il=(logical(files[k]) for k in ('IOF','IL'))
    esp={k for k,(p,_) in enumerate(struct.iter_unpack('<IH',io[94:])) if p}
    arcs={(u,v) for u,v,_ in lists(io,il,size) if v in esp}
    mp=files['MP0'].read_bytes();_,cat,_,streams=parts(mp)
    pairset=set(); meta=Counter()
    for row,z in zip(cat[:n],streams[:n],strict=True):
        _,head_labels=endpoints(inflate(z,row[5]),size,meta)
        pairset.update(candidates(head_labels,esp))
    c=Counter(dedup_pairs=len(pairset))
    subset=Counter()
    def identity(i):
        q=94+60*i
        return struct.unpack_from('<I',rd,q)[0],rd[q+24:q+60].partition(bytes(1))[0]
    for x,y in pairset:
        k=((x,y) in arcs)+((y,x) in arcs)
        state=('neither_direction','one_direction','both_directions')[k]
        c[state]+=1
        (c1,n1),(c2,n2)=identity(x),identity(y)
        if c1==c2 and n1 and n2 and n1!=n2:
            subset['dedup_pairs']+=1
            subset[state]+=1
    return dict(counts=dict(c),same_city_different_stem=dict(subset),n_parcels=min(len(cat),n),
                scope='original same local S4 labelled node, both roads explicit IOF, IL membership lookup across full regional database',
                sha256={k:hashlib.sha256(p.read_bytes()).hexdigest() for k,p in files.items()})
if __name__=='__main__':
    print(json.dumps([run(Path(d),int(sys.argv[1])) for d in sys.argv[2:]],indent=2,sort_keys=True))
