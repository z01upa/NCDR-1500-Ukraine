"""Falsify simple IL point choice on unequal reciprocal explicit original records."""
from collections import Counter,defaultdict
import hashlib,json,sys,struct
from pathlib import Path
from join import lists,endpoints
from il_heads import logical,parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import s0

def preference(actual,other,rd_row):
    a,b,dx,dy=rd_row
    def d(pt,x2,y2):
        return (2*pt[0]-x2)**2+(2*pt[1]-y2)**2
    c={}
    for name,x,y in [('min',2*a,2*b),('center',2*a+dx,2*b+dy),('max',2*(a+dx),2*(b+dy))]:
        q=d(actual,x,y)-d(other,x,y)
        c[name+('_closer' if q<0 else '_farther' if q>0 else '_tie')]=1
    return c

def run(folder):
    paths={k:next(folder.glob('*.'+k)) for k in ('RD','IOF','IL','MP0')}
    rd=paths['RD'].read_bytes();n,=struct.unpack_from('<I',rd,86)
    if len(rd)!=94+60*n:raise ValueError('RD extent')
    ix,il=(logical(paths[k]) for k in ('IOF','IL'))
    explicit={a for a,(p,c) in enumerate(struct.iter_unpack('<IH',ix[94:])) if p}
    pairs={(u,v):k for u,v,k in lists(ix,il,n) if v in explicit}
    subset=[(a,b,k,pairs[b,a]) for (a,b),k in pairs.items() if a<b and (b,a) in pairs and pairs[b,a]!=k]
    keys={k for _,_,x,y in subset for k in (x,y)}
    by=defaultdict(set)
    for k in keys:by[k>>12].add(k&4095)
    raw=paths['MP0'].read_bytes();_,cat,_,z=parts(raw)
    nodes={}
    counts=Counter()
    for p in sorted(by):
        b=inflate(z[p],cat[p][5]);h,names=endpoints(b,n,counts)
        o,m,e=struct.unpack_from('<HHH',b,0)
        xy,_=s0(b[o:e],m)
        for i in by[p]:
            if i>=len(h) or not h[i] or i>=len(xy):raise ValueError('missing physical head')
            nodes[p*4096+i]=(xy[i],names.get(i,set()))
    c=Counter(total_pairs=len(subset))
    for a,b,k,l in subset:
        x,u=nodes[k];y,v=nodes[l]
        if x==y:c['same_xy']+=1;continue
        if not {a,b}<=u or not {a,b}<=v:
            c['not_both_direct_witnesses']+=1
            continue
        c['both_nodes_have_both_local_labels']+=1
        r=[struct.unpack_from('<iiii',rd,94+60*i+8) for i in (a,b)]
        independent=[]
        for here,there,owner,target in ((x,y,r[0],r[1]),(y,x,r[1],r[0])):
            d=preference(here,there,owner)
            independent.append(d)
            c.update({'owner_'+k:v for k,v in d.items()})
            c.update({'target_'+k:v for k,v in preference(here,there,target).items()})
        c['both_closer_owner_center']+=all('center_closer' in d for d in independent)
    return dict(input_sha256={k:hashlib.sha256(p.read_bytes()).hexdigest() for k,p in paths.items()},
                scope='unequal explicit reciprocal IL pairs; ranking only where both chosen nodes witness both road labels locally',
                city_native_accepted=False,counts=dict(c))
if __name__=='__main__':print(json.dumps([run(Path(x)) for x in sys.argv[1:]],indent=2,sort_keys=True))
