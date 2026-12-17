"""Test whether physical arm separation, S5 flags and TYP explain stock IL inclusion."""
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path
from struct import unpack_from,iter_unpack
import json,sys,hashlib
from join import lists
from il_heads import logical,parts,inflate

def classify(a,b):
    x=a.keys()-b.keys(); y=b.keys()-a.keys()
    state='separate' if x and y else 'aliased_or_one_shared'
    return state, int(bool(a.keys()&b.keys())), tuple(sorted((len(x),len(y))))

def run(folder,limit):
    f={k:next(folder.glob('*.'+k)) for k in ('RD','MP0','IOF','IL')}
    rd=f['RD'].read_bytes(); n,=unpack_from('<I',rd,86)
    if len(rd)!=94+60*n:raise ValueError('RD extent')
    io,il=(logical(f[k]) for k in ('IOF','IL'))
    exp={k for k,(p,_) in enumerate(iter_unpack('<IH',io[94:])) if p}
    arcs={(u,v) for u,v,_ in lists(io,il,n) if v in exp}
    raw=f['MP0'].read_bytes();_,rr,_,zz=parts(raw)
    gr=defaultdict(list)
    cache={}
    def ident(k):
        if k not in cache:
            i=94+60*k
            c,t=unpack_from('<II',rd,i)
            cache[k]=(c,(t>>8)&65535,rd[i+24:i+60].split(b'\0',1)[0])
        return cache[k]
    for parcel,(r,z) in enumerate(zip(rr[:limit],zz[:limit],strict=True)):
        d=inflate(z,r[5]); off,num,end=unpack_from('<HHH',d,32); o,m,e=unpack_from('<HHH',d,20)
        if end-off!=num*11 or e-o!=m*14:raise ValueError('extent')
        node=defaultdict(lambda:defaultdict(dict))
        for i,tag,k,_ in iter_unpack('<HBII',d[off:end]):
            if tag or i>=m or k>=n:raise ValueError('S8 link')
            if k not in exp:continue
            p=o+14*i; flag,=unpack_from('<H',d,p); a,b=unpack_from('<HH',d,p+6)
            for bit,h in ((4096,a),(8192,b)):
                if not flag&bit:node[h][k][i]=flag & 0xfff
        for h,roads in node.items():
            if len(roads)>32:continue
            for a,b in combinations(sorted(roads),2):
                ca,ta,na=ident(a);cb,tb,nb=ident(b)
                if ca!=cb or not na or not nb or na==nb:continue
                l,u=roads[a],roads[b];st,shared,legs=classify(l,u)
                signature=(tuple(sorted((ta,tb))),tuple(sorted((tuple(sorted(l.values())),tuple(sorted(u.values()))))), legs, shared)
                gr[a,b].append((st,signature))
    total=Counter(); conditions=defaultdict(Counter); signatures=defaultdict(Counter)
    for (a,b),hits in gr.items():
        outcome='none' if (a,b) not in arcs and (b,a) not in arcs else 'both' if (a,b) in arcs and (b,a) in arcs else 'one'
        total[outcome]+=1
        arm='separate' if any(st=='separate' for st,sig in hits) else 'no_separate'
        conditions[arm][outcome]+=1
        conditions[arm + ("__one_node" if len(hits)==1 else "__multiple_nodes")][outcome]+=1
        conditions['one_node' if len(hits)==1 else 'multiple_nodes'][outcome]+=1
        ta=ident(a)[1];tb=ident(b)[1]
        conditions['equal_type' if ta==tb else 'different_type'][outcome]+=1
        if len(hits)==1:
            sig=hits[0][1]
            signatures[sig][outcome]+=1
    mixed=[c for c in signatures.values() if c['none'] and c['one']+c['both']]
    return dict(mp0=hashlib.sha256(raw).hexdigest(),n_parcels=min(limit,len(rr)),
      total=dict(total),strata={k:dict(v) for k,v in conditions.items()},
      single_node_collision_groups=len(mixed),single_node_collision_present=sum(c['one']+c['both'] for c in mixed),
      single_node_collision_absent=sum(c['none'] for c in mixed),
      scope='same CTY, distinct RD stems, both IOF explicit; signature is TYP index pair, local S5 flags and arm overlap; not complete graph context')
if __name__=='__main__':print(json.dumps([run(Path(d),int(sys.argv[1])) for d in sys.argv[2:]],sort_keys=True,indent=2))
