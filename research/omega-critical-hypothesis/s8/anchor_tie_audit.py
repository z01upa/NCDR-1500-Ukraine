"""Determine if complementary S8 order encodes a simple range priority."""
import json,sys,hashlib
from pathlib import Path
from collections import defaultdict,Counter
from s8_fields import fields,section,parts,inflate
def score(rows):
    g=defaultdict(list)
    c=Counter()
    for i,tag,rd,w in rows:
        if tag:raise ValueError('unexpected tag')
        g[i,rd].append(fields(w))
    for pair in g.values():
        if len(pair)!=2:continue
        (a,b,f,h,d),(x,y,kflag,k,e)=pair
        if f or kflag:continue
        if a<3 and b==3 and x==3 and y<3:side='A_first'; p,q=a,y
        elif a==3 and b<3 and x<3 and y==3:side='B_first'; p,q=b,x
        else:continue
        lo,hi=sorted((h,h+d)); otherlo,otherhi=sorted((k,k+e))
        start=max(lo,otherlo); stop=min(hi,otherhi)
        options=({0,1} if p==2 else {p}) & ({0,1} if q==2 else {q})
        eligible=start<=stop and (start%2 in options or (start<stop and (start+1)%2 in options))
        key='ambiguous:' if eligible else 'other:'
        c[key+side]+=1
        if h==k:
            for label,L,R in [('delta',d,e),('selector',p,q),('side',a,x)]:
                c['tie_anchor:'+label+(' up' if L<R else ' down' if L>R else ' equal')]+=1
        for name,left,right in [('low',lo,otherlo),('high',hi,otherhi),('span',abs(d),abs(e)),('anchor',h,k),('selector',p,q)]:
            c[key+name+('_first_smaller' if left<right else '_second_smaller' if left>right else '_tie')]+=1
    return c
def run(p,n):
    raw=p.read_bytes();_,catalog,_,z=parts(raw);c=Counter()
    if not 2560<n<=len(catalog):raise ValueError('scope')
    for r,s in zip(catalog[2560:n],z[2560:n]):c.update(score(section(inflate(s,r[5]))))
    return dict(name=p.name,sha256=hashlib.sha256(raw).hexdigest(),parcel_interval=[2560,n],counts=c,native=False)
if __name__=='__main__':
    print(json.dumps([run(Path(p),int(sys.argv[1])) for p in sys.argv[2:]],indent=2,sort_keys=True))

