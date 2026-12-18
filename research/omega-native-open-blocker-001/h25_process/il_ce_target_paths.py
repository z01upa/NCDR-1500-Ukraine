"""H25 CE missing target label: distance through actual S4/S5 local paths, no inferred transfer."""
from collections import Counter,defaultdict,deque
from pathlib import Path
from hashlib import sha256
import argparse,json,struct
from il_selection_controls import PINS,pin,section,parts,inflate,s0,logical
CASES=((19487,438,472437,472436),(19487,438,472445,472436),(19487,438,472446,472436),(19487,432,472454,472469),(19489,3,472362,477232),(19489,3,472362,477210),(19489,13,472465,472502),(19489,13,472465,472362),(19489,3,472502,477232),(19489,3,472502,477210),(19489,498,474031,472502),(19489,498,474032,472502),(19489,7,474091,472502),(19489,7,474091,472362),(19489,13,474123,472502),(19489,13,474123,472362),(19489,27,474126,477211),(19489,27,474126,477169),(19489,2,474138,474123),(19489,495,477169,472502),(19489,495,477169,472362),(19489,490,477186,472502),(19489,490,477186,472362),(19489,498,477210,472502),(19489,489,477211,472502),(19489,489,477211,472362),(19489,498,477232,472502))
U=struct.unpack_from

def graph(raw,nrd):
    b,n=section(raw,5); s4,n4=section(raw,4)
    if len(b)!=14*n or len(s4)!=10*n4:raise ValueError('S4/S5 span')
    paths=defaultdict(list); head_labels=defaultdict(set)
    xyz,_=s0(*section(raw,0)); external,_=s0(*section(raw,2),True)
    heads=set();j=0
    while j<n4:
        d=s4[10*j]&15
        if not 1<=d<=8:raise ValueError('S4 degree')
        heads.add(j);j+=1+(d>=5)
    if j!=n4 or len(xyz)!=n4:raise ValueError('S4 head coverage')
    edges=[]; exits=defaultdict(list)
    for q,(f,op,a,z,w) in enumerate(struct.iter_unpack('<HIHHI',b)):
        ends=tuple(((bool(f&m)),i) for m,i in ((4096,a),(8192,z)))
        if any(i>=len(external) if e else i not in heads for e,i in ends):raise ValueError('S5 endpoint domain')
        edges.append(ends)
        if not f&0x3000:
            paths[a].append(z);paths[z].append(a)
        if f&0x3000 in (0x1000,0x2000):
            loc,far=(z,a) if f&0x1000 else (a,z)
            exits[loc].append((q,xyz[loc],external[far],w))
    for si,w in ((7,7),(8,11),(9,13)):
        p,ct=section(raw,si)
        if len(p)!=ct*w:raise ValueError('S7/8/9 span')
        for j in range(0,len(p),w):
            e,t,k=U('<HBI',p,j)
            if e>=len(edges) or t or k>=nrd:raise ValueError('address range')
            for x,i in edges[e]:
                if not x:head_labels[i].add(k)
    return xyz,exits,paths,head_labels

def bfs(g,h,target,is_alias,initial=0):
    _,_,paths,head_labels=g
    todo=deque([(h,initial)]); seen={h}; exact=alias=None
    while todo and (exact is None or alias is None):
        x,hops=todo.popleft(); entries=head_labels[x]
        if exact is None and target in entries:exact=hops
        if alias is None and any(is_alias(k) for k in entries):alias=hops
        for y in paths[x]:
            if y not in seen:
                seen.add(y);todo.append((y,hops+1))
    return exact,alias

def run(db):
    mp,rd,iof,il=(pin(next(db.glob('*.'+s)),w) for s,w in zip(('MP0','RD','IOF','IL'),PINS['CEZ'],strict=True))
    iof,il=logical(iof),logical(il)
    nrd=U('<I',rd,86)[0]
    needed=defaultdict(dict)
    for pn,h,o,t in CASES:needed[o][t]=(pn<<12)|h
    for owner,targets in needed.items():
        k,n=U('<IH',iof,94+6*owner)
        for _ in range(n):
            rd_ord,key=U('<II',il,k)
            if rd_ord in targets:
                if targets.pop(rd_ord)!=key:raise ValueError('IL key substitution')
            k=il.index(0,k+11)+1
        if targets:raise ValueError('IL witness missing')
    _,rows,_,blobs=parts(mp)
    del mp,iof,il
    def raw(p):
        r=rows[p];return blobs[p] if r[5]==r[6] else inflate(blobs[p],r[5])
    local={p:graph(raw(p),nrd) for p,_,_,_ in CASES}
    def identity(k):
        a=94+60*k
        return U('<I',rd,a)[0],rd[a+24:a+60].split(b'\0',1)[0]
    rev_need=set()
    for p,h,_,_ in CASES:
        rev_need.update((b,a,w) for _,a,b,w in local[p][1][h] if a!=b)
    remote=defaultdict(list)
    signatures=rev_need|{(b,a,w) for a,b,w in rev_need}
    need_far={b for _,b,_ in signatures}
    # Don't match by a single S2 coordinate: require both endpoints, equal
    # stored length, reversed local/external roles and unique candidates.
    for p,row in enumerate(rows):
        b=raw(p); ext,_=s0(*section(b,2),True)
        if not need_far.intersection(ext):continue
        xy,_=s0(*section(b,0)); ed,n=section(b,5)
        if len(ed)!=n*14:raise ValueError('S5 span')
        for e,(f,_,i,j,w) in enumerate(struct.iter_unpack('<HIHHI',ed)):
            mask=f&0x3000
            if mask not in (0x1000,0x2000):continue
            loc,far=(j,i) if mask==0x1000 else (i,j)
            sig=(xy[loc],ext[far],w)
            if sig in signatures:remote[sig].append((p,loc,e))
    neighbours={}
    counters=Counter(); results=[]
    for p,h,o,t in CASES:
        g=local[p]; name=identity(t)
        def alias(k):return k!=t and identity(k)==name
        assert o in g[3][h] and t not in g[3][h]
        exact,alias_distance=bfs(g,h,t,alias)
        exits=g[1][h]
        joined=[]
        for e,a,b,w in exits:
            q=remote[b,a,w]
            if a==b or len(q)!=1 or q[0][0]==p or remote[a,b,w]!=[(p,h,e)]:continue
            p2,h2,e2=q[0]
            if p2 not in neighbours: neighbours[p2]=graph(raw(p2),nrd)
            d1,d2=bfs(neighbours[p2],h2,t,alias,1)
            joined.append(dict(remote=[p2,h2,e2],edge=e,exact_hops=d1,alias_hops=d2))
        results.append(dict(parcel=p,head=h,owner=o,target=t,local_exact_hops=exact,local_alias_hops=alias_distance,
                            anchor_boundary_edges=len(exits),unique_reversed_endpoint_and_length=joined))
        counters['controls']+=1
        counters['local_exact']+=exact is not None
        counters['local_alias']+=alias_distance is not None
        counters['unique_reverse_control']+=bool(joined)
        counters['one_candidate_transfer_exact']+=any(j['exact_hops'] is not None for j in joined)
        counters['one_candidate_transfer_alias']+=any(j['alias_hops'] is not None for j in joined)
    return dict(scope='Read-only original IL witnesses; finite local graph connectivity plus optional initial unique reversed-endpoint/equal-length candidate. No direction or native remote-link membership inferred.',
                summary=dict(counters),controls=results,source_sha256=dict(zip(('MP0','RD','IOF','IL'),PINS['CEZ'])))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('ce_db',type=Path)
    print(json.dumps(run(p.parse_args().ce_db),sort_keys=True,indent=2))
