"""Cross-validate secondary city ownership within category 8231, not for use in routing."""
from collections import Counter,defaultdict
from pathlib import Path
from hashlib import sha256
import json,sys

def predict(target, rows):
    xy,cities,ids,_=target
    if not ids:return None
    votes={owner for pos,keys,identity,owner in rows
           if keys==cities and pos!=xy and identity and identity.isdisjoint(ids)}
    return next(iter(votes)) if len(votes)==1 else None

def nearest(target, rows):
    (x,y),cities,ids,_=target
    if not ids:return None
    distance=None
    votes=set()
    for (a,b),keys,identity,owner in rows:
        if (x,y)==(a,b) or keys!=cities or not identity or not identity.isdisjoint(ids):
            continue
        d=(x-a)**2+(y-b)**2
        if distance is None or d<distance:
            distance=d
            votes={owner}
        elif d==distance:
            votes.add(owner)
    return next(iter(votes)) if len(votes)==1 else None

def score(rows, classifier=predict):
    out=Counter()
    for point in rows:
        xy,cities,ids,winner=point
        label=classifier(point,rows)
        out['targets']+=1
        if label is None:
            out['abstain']+=1
            continue
        out['hit' if label==winner else 'miss']+=1
        if winner!=min(cities):
            out['nonminimum_hit' if label==winner else 'nonminimum_miss']+=1
        if label!=min(cities):
            out['differs_from_minimum']+=1
            out['difference_hit' if label==winner else 'difference_miss']+=1
    return dict(out)

def audit(path):
    import library_parity as lp
    def run(primary,secondary):
        if secondary-primary:raise ValueError('foreign record')
        possible=defaultdict(set);retained=defaultdict(set);tokens=defaultdict(set)
        for buf,n in primary.items():
            r,end=lp.row(buf,0,len(buf))
            if end!=len(buf) or secondary[buf] not in (0,n):raise ValueError('partial')
            xy=r.x,r.y
            possible[xy].add(r.city_key)
            if secondary[buf]:retained[xy].add(r.city_key)
            for field in ['name','phone','address']:
                val=getattr(r,field).strip().upper()
                if val:tokens[xy].add((field,val))
        rows=[]
        for xy,cities in possible.items():
            if len(cities)<2:continue
            if len(retained[xy])!=1:raise ValueError('not a single city')
            rows.append((xy,cities,tokens[xy],next(iter(retained[xy]))))
        return dict(candidate_unanimity=score(rows), nearest_xy=score(rows,nearest))
    prev=lp.parity
    try:
        lp.parity=run
        return lp.audit(path)
    finally:lp.parity=prev

if __name__=='__main__':
    print(json.dumps({p.name:audit(p) for p in map(Path,sys.argv[1:])},sort_keys=True,indent=2))
