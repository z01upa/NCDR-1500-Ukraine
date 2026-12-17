"""Complementary S8 record pairs: test whether their numeric sets overlap."""
import json,sys,hashlib
from pathlib import Path
from collections import defaultdict,Counter
from s8_fields import fields,section,parts,inflate

def stats(rows):
    groups=defaultdict(list)
    for edge,tag,rd,word in rows:
        if tag:raise ValueError('unexpected tag')
        groups[edge,rd].append(fields(word))
    n=Counter()
    for group in groups.values():
        if len(group)!=2:continue
        (a,b,f,h,d),(x,y,g,k,e)=sorted(group,key=lambda s:s[0]==3)
        if f or g or b!=3 or x!=3 or a>=3 or y>=3:continue
        label=f'{a},{y}:'
        lo=max(min(h,h+d),min(k,k+e));hi=min(max(h,h+d),max(k,k+e))
        n[label+'pairs']+=1
        n[label+'interval_overlap']+=lo<=hi
        n[label+'shared_end']+=bool({h,h+d}&{k,k+e})
        n[label+'opposite_sign']+=(d*e<0)
        acceptable={0,1} if a==2 else {a}
        acceptable&=({0,1} if y==2 else {y})
        n[label+'parity_overlap']+=lo<=hi and (lo%2 in acceptable or (lo<hi and (lo+1)%2 in acceptable))
    return n

def run(p,n):
    raw=p.read_bytes();_,cat,_,z=parts(raw)
    if not 1<=n<=len(cat):raise ValueError('scope')
    count=Counter()
    for c,buf in zip(cat[:n],z[:n]):count.update(stats(section(inflate(buf,c[5]))))
    return dict(name=p.name,sha256=hashlib.sha256(raw).hexdigest(),first_parcels=n,counts=count,native=False)
if __name__=='__main__':
    print(json.dumps([run(Path(p),int(sys.argv[1])) for p in sys.argv[2:]],indent=2,sort_keys=True))

