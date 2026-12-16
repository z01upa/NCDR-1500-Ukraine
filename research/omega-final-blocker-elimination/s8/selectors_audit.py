"""Compare S8 numeric hypotheses at consecutive directed S5 records."""
import sys,json,hashlib
from pathlib import Path
from collections import defaultdict,Counter
from s8_fields import fields,section,parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def join(rows,edges):
    groups=defaultdict(list)
    for i,tag,rd,w in rows:
        if tag or not 0<=i<len(edges):raise ValueError('bad edge')
        a,b,flag,h,d=fields(w)
        if flag or d==0 or (a,b) not in ((0,3),(1,3),(2,3),(3,0),(3,1),(3,2)):continue
        (x,u),(y,v)=edges[i]['ends']
        if x or y or u==v:continue
        key=rd,a,b
        groups[key,u].append((0,i,h,d))
        groups[key,v].append((1,i,h,d))
    counts=Counter()
    for (key,_),group in groups.items():
        if len(group)!=2:continue
        (p,i,h,d),(q,j,k,e)=sorted(group)
        if p!=0 or q!=1 or i==j:continue
        prefix=f'{key[1]},{key[2]}:'
        counts[prefix+'joins']+=1
        for label,gap in [('stored',abs(h-(k+e))),('swapped',abs(h+d-k)),('anchors',abs(h-k))]:
            if gap in (0,1,2):counts[prefix+label+f'_gap{gap}']+=1
    return counts

def run(path,n):
    raw=path.read_bytes()
    _,catalog,_,streams=parts(raw)
    if not 1<=n<=len(catalog):raise ValueError('scope')
    counts=Counter()
    for i in range(n):
        buf=inflate(streams[i],catalog[i][5])
        counts.update(join(section(buf),read(buf)['edges']))
    return dict(name=path.name,sha256=hashlib.sha256(raw).hexdigest(),first_parcels=n,counts=counts,native=False)
if __name__=='__main__':
    print(json.dumps([run(Path(p),int(sys.argv[1])) for p in sys.argv[2:]],indent=2,sort_keys=True))

