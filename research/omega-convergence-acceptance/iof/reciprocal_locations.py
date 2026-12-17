"""Classify unequal explicit IL reverse keys by actual S4 coordinate identity."""
from collections import Counter,defaultdict
import json,struct as s,sys,hashlib
from pathlib import Path
from join import lists
from il_heads import logical,parts,inflate,heads
from tools.NCDR224_INDEPENDENT_VERIFIER import s0

def unequal_pairs(rows, refs):
    directed={}
    for a,b,k in refs:
        if a<b and rows[b][0]:directed[a,b]=k
    for a,b,k in refs:
        if a>b and (b,a) in directed and k!=directed[b,a]:
            yield k,directed[b,a]

def compare(pairs, location):
    c=Counter()
    for a,b in pairs:
        p,q=location[a],location[b]
        c['unequal_unordered_reverse_pairs']+=1
        c['same_parcel']+=a//4096==b//4096
        c['same_xy']+=p==q
        c['same_parcel_and_xy']+=p==q and a//4096==b//4096
    return c

def run(dp):
    [iop]=dp.glob('*.IOF');[ilp]=dp.glob('*.IL');[mpp]=dp.glob('*.MP0')
    iof,il=logical(iop),logical(ilp)
    rows=list(s.iter_unpack('<IH',iof[94:]))
    # Materialize only unordered mismatches. Never infer a key from XY.
    pairs=list(unequal_pairs(rows,list(lists(iof,il,len(rows)))))
    wanted=defaultdict(set)
    for pair in pairs:
        for key in pair:
            b,k=divmod(key,4096)
            wanted[b].add(k)
    _,r,_,z=parts(mpp.read_bytes())
    out={}
    for b,keys in wanted.items():
        d=inflate(z[b],r[b][5])
        h=heads(d)
        start,n,end=s.unpack_from('<HHH',d,0)
        xy,_=s0(d[start:end],n)
        for k in keys:
            if k>=len(h) or not h[k]:raise ValueError('not a physical S4 head')
            out[b*4096+k]=xy[k]
    return dict(region=iop.stem,sha256={p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in (iop,ilp,mpp)},counts=dict(compare(pairs,out)),scope='STOCK_PHYSICAL_KEY_COUNTEREXAMPLES')
if __name__=='__main__':print(json.dumps([run(Path(x)) for x in sys.argv[1:]],indent=2))
