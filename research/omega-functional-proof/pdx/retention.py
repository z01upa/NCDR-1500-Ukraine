"""Check one-coordinate deduplication and whole-city membership hypotheses."""
from collections import Counter
import json
from pathlib import Path
import sys
import library_parity as lp

def stats(primary, secondary):
    if secondary-primary:
        raise ValueError('row population must be nested')
    grouped={}
    for field,key in [('xy',lambda r:(r.x,r.y)),('city',lambda r:r.city_key),
                      ('xy_city',lambda r:(r.x,r.y,r.city_key))]:
        p=Counter();s=Counter()
        for blob,n in primary.items():
            r,end=lp.row(blob,0,len(blob))
            if end!=len(blob):
                raise ValueError('row extent')
            p[key(r)]+=n
            s[key(r)]+=secondary[blob]
        grouped[field]=dict(groups=len(p),omitted_only=sum(not s[k] for k in p),
            included_only=sum(s[k]==n for k,n in p.items()),
            mixed=sum(0<s[k]<n for k,n in p.items()),
            omissions_without_retained_alias=sum(n for k,n in p.items() if not s[k]),
            groups_with_multiple_secondary=sum(n>1 for n in s.values()))
    return grouped

if __name__=='__main__':
    lp.parity=stats
    print(json.dumps({p.name:lp.audit(p) for p in map(Path,sys.argv[1:])},indent=2))
