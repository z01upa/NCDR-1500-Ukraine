"""Compare byte-identical library row occurrences, not just their city keys."""
from collections import Counter
from pathlib import Path
import argparse,json
from hashlib import sha256
from pdx_inspect import *

def parity(primary,secondary):
    return dict(primary=sum(primary.values()),secondary=sum(secondary.values()),
                matched=sum((primary&secondary).values()),
                primary_only=sum((primary-secondary).values()),
                secondary_only=sum((secondary-primary).values()))

def audit(path):
    raw=path.read_bytes()
    d,_=inflate(raw)
    h=FIELDS.unpack_from(d,94)
    _,p,_,end=h[6:10]
    library=None
    for _ in range(h[6]):
        _,p=string(d,p,end)
        c=CAT.unpack_from(d,p)
        if c[0]==8231:
            require(library is None,'duplicate library category')
            library=c
        p+=CAT.size
    require(p==end and library is not None,'catalogue extent or missing library')
    sections=[]
    for start,base,end,count,rel in ((h[9],h[11],h[13],library[2],library[3]),
                                      (h[13],h[15],len(d),library[8],library[9])):
        counts=Counter()
        require(rel%12==0 and start+rel+12*count<=base,'category index extent')
        for i in range(start+rel,start+rel+12*count,12):
            _,n,q=INDEX.unpack_from(d,i)
            limit=base+INDEX.unpack_from(d,i+12)[2] if i+12<base else end
            q+=base
            require(base<=q<limit<=end and 0<n<=(limit-q)//32,'bucket extent')
            for _ in range(n):
                a=q
                _,q=row(d,q,limit)
                counts[d[a:q]]+=1
            require(q==limit,'bucket under-consumed')
        sections.append(counts)
    return dict(sha256=sha256(raw).hexdigest(),declared=library[1],**parity(*sections))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('paths',nargs='+',type=Path)
    print(json.dumps({x.name:audit(x) for x in p.parse_args().paths},indent=2))
