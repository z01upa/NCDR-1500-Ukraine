"""Structural S8 comparison on reciprocal S5 candidates, no identity inference."""
import hashlib, json, sys
from collections import Counter, defaultdict
from pathlib import Path
from s8_fields import fields, section, parts, inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def orient(rows, reverse):
    out=[]
    for rd,word in rows:
        a,b,r,h,d=fields(word)
        if reverse:
            a,b,h,d=b,a,h+d,-d
        out.append((rd,a,b,r,h,d))
    return sorted(out)

def compare(left,right,reverse):
    if not (left or right):
        return 'empty'
    if Counter(i for i,w in left)!=Counter(i for i,w in right):
        return 'rd_or_count_diff'
    same=orient(left,False)==orient(right,False)
    norm=orient(left,False)==orient(right,reverse)
    return ('both' if same else 'normalized_only') if norm else ('raw_only' if same else 'neither')

def audit(path,n):
    data=path.read_bytes()
    _,cat,_,streams=parts(data)
    if len(streams)!=len(cat) or not 1<=n<=len(cat):
        raise ValueError('parcel scope')
    counts,coords=Counter(),Counter()
    pairs=defaultdict(list)
    for p in range(n):
        raw=inflate(streams[p],cat[p][5])
        g=read(raw)
        coords.update(g['coordinates'][j] for j in g['nodes'])
        byedge=defaultdict(list)
        for edge,tag,rd,word in section(raw):
            if tag or edge>=len(g['edges']):
                raise ValueError('S8 key')
            byedge[edge].append((rd,word))
        for i,e in enumerate(g['edges']):
            (f,u),(t,v)=e['ends']
            if f==t:
                continue
            x=g['secondary' if f else 'coordinates'][u]
            y=g['secondary' if t else 'coordinates'][v]
            pairs[tuple(sorted((x,y)))].append((p,y if f else x,f,e['length_word'],byedge[i]))
    for (x,y),copies in pairs.items():
        if x==y or coords[x]!=1 or coords[y]!=1 or len(copies)!=2:
            counts['excluded_endpoint_or_count']+=1
            continue
        (p,i,f,l,a),(q,j,t,m,b)=copies
        if p==q or i==j or l!=m:
            counts['excluded_owner_or_length']+=1
            continue
        counts[('reversed_' if f==t else 'aligned_')+compare(a,b,f==t)]+=1
    return dict(name=path.name,sha256=hashlib.sha256(data).hexdigest(),first_parcels=n,counts=counts,
                scope='Unique coordinates within sample; not proof of edge identity, house numbers or native acceptance.')

if __name__=='__main__':
    print(json.dumps([audit(Path(p),int(sys.argv[1])) for p in sys.argv[2:]],indent=2,sort_keys=True))
