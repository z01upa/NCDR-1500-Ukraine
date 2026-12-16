"""Test whole-city-group retention at a PDX coordinate; never emit PDX."""
from collections import Counter,defaultdict
import sys,json
from pathlib import Path
import library_parity as lp

def stats(p,s):
    if s-p:raise ValueError('subset')
    g=defaultdict(Counter);k=defaultdict(Counter)
    for b,n in p.items():
        r,e=lp.row(b,0,len(b))
        if e!=len(b):raise ValueError('length')
        xy=(r.x,r.y)
        g[xy][r.city_key]+=n
        if s[b]:k[xy][r.city_key]+=s[b]
    c=Counter()
    for xy,v in g.items():
        t=k[xy]
        if len(t)!=1 or any(v[a]!=m for a,m in t.items()):raise ValueError('city group not unique or incomplete')
        if len(v)<2:continue
        a=next(iter(t))
        c['multiple_city']+=1
        c['minimum']+=a==min(v)
        c['maximum']+=a==max(v)
        c['middle']+=min(v)<a<max(v)
    return dict(c)

if __name__=='__main__':
    lp.parity=stats
    print(json.dumps({p.name:lp.audit(p) for p in map(Path,sys.argv[1:])},indent=2))
