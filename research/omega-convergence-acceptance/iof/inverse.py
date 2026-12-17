"""Test whether implicit IOF list count equals its visible incoming IL links."""
from collections import Counter,defaultdict
import hashlib,json,struct as s,sys
from pathlib import Path
from join import lists
from il_heads import logical

def audit(iof,il):
    count,rem=divmod(len(iof)-94,6)
    if count<1 or rem:raise ValueError('IOF extent')
    rows=list(s.iter_unpack('<IH',iof[94:]))
    inward=Counter()
    out=Counter()
    explicit=defaultdict(dict)
    for a,b,k in lists(iof,il,count):
        if rows[b][0]:
            explicit[a][b]=k
        else:inward[b]+=1
    for i,(p,flag) in enumerate(rows):
        if p:continue
        lo=flag&32767
        n=inward[i]
        out['implicit_count']+=1
        out['implicit_zero_declared']+=lo==0
        out['implicit_with_visible_inward']+=n!=0
        out['implicit_declared_equals_visible']+=lo==n
        out['implicit_nonzero_equals_visible']+=lo==n and n!=0
        out['implicit_declared_smaller_than_visible']+=lo<n
        out['implicit_declared_larger_than_visible']+=lo>n
        out['implicit_declared_one']+=lo==1
    for a,adj in explicit.items():
        for b,k in adj.items():
            rev=explicit.get(b,{}).get(a)
            out['explicit_to_explicit']+=1
            out['reciprocal_key_equal']+=rev==k
            out['reciprocal_key_different']+=rev is not None and rev!=k
            out['reverse_missing']+=rev is None
    out['explicit_to_implicit']=sum(inward.values())
    return out

def run(dp):
    [iof]=dp.glob('*.IOF')
    [il]=dp.glob('*.IL')
    return dict(region=iof.stem,sha256={p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in (iof,il)}, counts=dict(audit(logical(iof),logical(il))),scope='STRUCTURAL_REFUTATION_NOT_NATIVE_ACCEPTANCE')
if __name__=='__main__':print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2))
