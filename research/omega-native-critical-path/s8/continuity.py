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
        if flag or d==0 or not ((a==3 and b<2) or (b==3 and a<2)):continue
        (x,u),(y,v)=edges[i]['ends']
        if x or y or u==v:continue
        key=rd,a,b
        groups[key,u].append((0,i,h,d))
        groups[key,v].append((1,i,h,d))
    counts=Counter()
    for group in groups.values():
        if len(group)!=2:continue
        (p,i,h,d),(q,j,k,e)=sorted(group)
        if p!=0 or q!=1 or i==j:continue
        counts['joins']+=1
        for label,gap in [('stored',abs(h-(k+e))),('swapped',abs(h+d-k)),('anchors',abs(h-k))]:
            if gap==2:counts[label+'_gap2']+=1
            if gap==0:counts[label+'_equal']+=1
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
