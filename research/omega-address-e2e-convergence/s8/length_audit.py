"""Read-only test: is a greater S8 numeric span associated with greater S5 length?"""
from collections import defaultdict,Counter
import json,sys,hashlib
from pathlib import Path
from s8_fields import fields,section,parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def pairs(rows,edges):
    g=defaultdict(dict)
    for i,tag,rd,w in rows:
        a,b,f,h,d=fields(w)
        if tag or i>=len(edges):raise ValueError('bad edge')
        if f or (a,b) not in ((0,3),(1,3),(2,3),(3,0),(3,1),(3,2)):continue
        e=edges[i]
        if any(x for x,u in e['ends']):continue
        key=(rd,a,b)
        g[key][i]=(e['length_word'],abs(d)) if i not in g[key] else None
    c=Counter()
    for k,byedge in g.items():
        samples=[v for i,v in sorted(byedge.items()) if v is not None]
        label=str(min(k[1:]))
        # Non-overlapping deterministic pairs, one pair eligible per two distinct edges.
        for (length,d),(length2,d2) in zip(samples[::2],samples[1::2]):
            sign=(length-length2)*(d-d2)
            c[label+(' concordant' if sign>0 else ' discordant' if sign<0 else ' tied')]+=1
    return c

def run(p,n):
    data=p.read_bytes();_,catalog,_,streams=parts(data)
    c=Counter()
    if n>len(catalog) or n<1:raise ValueError('scope')
    for item,z in zip(catalog[:n],streams[:n]):
        raw=inflate(z,item[5])
        c.update(pairs(section(raw),read(raw)['edges']))
    return dict(name=p.name,sha256=hashlib.sha256(data).hexdigest(),first_parcels=n,counts=c,native=False)

if __name__=='__main__':
    print(json.dumps([run(Path(p),int(sys.argv[1])) for p in sys.argv[2:]],indent=2,sort_keys=True))

