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
        selector=min(key[1:])
        if (d>0)!=(e>0):continue
        sign=1 if e>0 else -1
        prefix=f'{selector}:{sign}:'
        counts[prefix+'same_sign_joins']+=1
        step=1 if selector==2 else 2
        for label,gap in [('stored',h-(k+e)),('swapped',h+d-k),('anchors',h-k)]:
            if gap==step*sign:counts[prefix+label+'_consistent']+=1
            if gap==-step*sign:counts[prefix+label+'_opposite']+=1
    return counts

def run(path,n):
    raw=path.read_bytes()
    _,catalog,_,streams=parts(raw)
    if not 3073<=n<=len(catalog):raise ValueError('scope')
    counts=Counter()
    for i in range(3072,n):
        buf=inflate(streams[i],catalog[i][5])
        counts.update(join(section(buf),read(buf)['edges']))
    return dict(name=path.name,sha256=hashlib.sha256(raw).hexdigest(),parcel_interval=[3072,n],counts=counts,native=False)
if __name__=='__main__':
    print(json.dumps([run(Path(p),int(sys.argv[1])) for p in sys.argv[2:]],indent=2,sort_keys=True))

