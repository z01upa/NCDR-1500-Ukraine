"""Original CE IL witness differential: strict full-shape transfers, then up to three seams."""
import argparse, json, struct
from collections import Counter, defaultdict, deque
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'h25_process'))
from il_ce_target_paths import CASES, PINS, pin, logical, section, s0, parts, inflate
U=struct.unpack_from
STEPS=128
CROSS=3

def words(raw):
    ed,n=section(raw,5)
    if len(ed)!=14*n:raise ValueError('S5 extent')
    return list(struct.iter_unpack('<HIHHI',ed))
def endpoints(a,b,f,xy,ext):
    return (ext if f&0x1000 else xy)[a],(ext if f&0x2000 else xy)[b]
def edge_signature(x,y,f,w):
    if f&0x3000==0x1000:x,y=y,x
    if x!=y:return (*x,*y,w)
def reverse_signature(z):
    return z[2],z[3],z[0],z[1],z[4]
def canonical_line(a,b,deltas):
    v=[a]
    for dx,dy in struct.iter_unpack('<hh',deltas):
        x,y=v[-1];v.append((x+dx,y+dy))
    v.append(b)
    if v[0]>v[-1]:v.reverse()
    return tuple(v)
def find_s10(raw,ww,e):
    f,_,_,_,_=ww[e]; at,c,n=U('<HHH',raw,40)
    if not f&0x8000:return b''
    mask=[bool(q[0]&0x8000) for q in ww]
    if sum(mask)!=c or n!=len(raw)-at:raise ValueError('S10 counts')
    a=U('<'+'H'*(c+1),raw,at)
    if a[0]!=2*(c+1) or a[-1]!=n or any(y<x or (y-x)%4 for x,y in zip(a,a[1:])):
        raise ValueError('S10 directory')
    rank=sum(mask[:e]);i,j=a[rank:rank+2]
    return raw[at+i:at+j]
def compare(db,prior):
    mp,rd,iof,il=(pin(next(db.glob('*.'+s)),w) for s,w in zip(('MP0','RD','IOF','IL'),PINS['CEZ'],strict=True))
    nrd=U('<I',rd,86)[0]
    iof,il=logical(iof),logical(il)
    if len(iof)!=94+6*nrd or len(rd)!=94+60*nrd:raise ValueError('RD/IOF length')
    def target_heads(o):
        p,k=U('<IH',iof,94+6*o);out={}
        if not p or k&0x8000:raise ValueError('not an explicit list')
        for _ in range(k):
            t,h=U('<II',il,p)
            if t in out or t>=nrd:raise ValueError('bad list target')
            out[t]=h;p=il.index(0,p+11)+1
        return out
    original={(p,h,o,t): not bool(
        d['local_exact_hops'] is not None or any(i['exact_hops'] is not None for i in d['unique_reversed_endpoint_and_length']))
        for d in prior['controls'] for p,h,o,t in [(d['parcel'],d['head'],d['owner'],d['target'])]}
    if original.keys()!=set(CASES) or sum(original.values())!=17:raise ValueError('H25 17-case intersection changed')
    for p,h,o,t in CASES:
        if target_heads(o).get(t)!=(p<<12)|h:raise ValueError('pinned IL anchor mismatch')
    def identity(k):
        a=94+60*k
        return U('<I',rd,a)[0],rd[a+24:a+60].split(b'\0',1)[0]
    group=defaultdict(set); target_ids={identity(t) for _,_,_,t in CASES}
    for k in range(nrd):
        x=identity(k)
        if x in target_ids:group[x].add(k)
    _,rows,_,streams=parts(mp)
    del mp
    @lru_cache(maxsize=24)
    def payload(p):
        q=rows[p];return streams[p] if q[5]==q[6] else inflate(streams[p],q[5])
    border={}; totals=Counter()
    for p in range(len(rows)):
        raw=payload(p); e2,n2=section(raw,2)
        if not n2:continue
        xy,_=s0(*section(raw,0)); ext,_=s0(e2,n2,True)
        for e,(f,_,a,b,w) in enumerate(words(raw)):
            if f&0x3000 not in (0x1000,0x2000):continue
            z=edge_signature(*endpoints(a,b,f,xy,ext),f,w)
            if z is None:
                totals['coincident_boundary_edges']+=1;continue
            loc=b if f&0x1000 else a
            old=border.get(z,False)
            border[z]=(p,loc,e) if old is False else None
            totals['ordered_boundary_edges_indexed']+=1
    totals['signature_count']=len(border)
    totals['ambiguous_ordered_signatures']=sum(x is None for x in border.values())
    @lru_cache(maxsize=25000)
    def shape(p,e):
        raw=payload(p); w=words(raw)
        f,_,a,b,_=w[e]
        xy,_=s0(*section(raw,0)); ext,_=s0(*section(raw,2),True)
        return canonical_line(*endpoints(a,b,f,xy,ext),find_s10(raw,w,e))
    @lru_cache(maxsize=256)
    def place(p):
        raw=payload(p); xy,_=s0(*section(raw,0));ext,_=s0(*section(raw,2),True)
        heads=set(); h=0; s4,n4=section(raw,4)
        if len(s4)!=10*n4 or n4!=len(xy):raise ValueError('S4 extent')
        while h<n4:
            deg=s4[h*10]&15
            if not 1<=deg<=8:raise ValueError('S4 degree')
            heads.add(h);h+=1+(deg>=5)
        if h!=n4:raise ValueError('S4 continuation')
        arcs=defaultdict(list); labels=defaultdict(set);ww=words(raw)
        for e,(f,_,a,b,w) in enumerate(ww):
            if any((i>=len(ext) if f&m else i not in heads) for m,i in ((0x1000,a),(0x2000,b))):
                raise ValueError('unresolved S4/S2 endpoint')
            mode=f&0x3000
            if not mode:
                arcs[a].append((p,b,e,0,True));arcs[b].append((p,a,e,0,True))
            elif mode in (0x1000,0x2000):
                z=edge_signature(*endpoints(a,b,f,xy,ext),f,w)
                if z is None:continue
                a0=b if f&0x1000 else a
                me,rev=border.get(z),border.get(reverse_signature(z))
                if me!=(p,a0,e) or rev is None or rev[0]==p:continue
                q,h0,i=rev
                strict=shape(p,e)==shape(q,i)
                arcs[a0].append((q,h0,e,1,strict))
        for sec,w in ((7,7),(8,11),(9,13)):
            v,n=section(raw,sec)
            if len(v)!=n*w:raise ValueError('address span')
            for k in range(0,len(v),w):
                e,z,rd_id=U('<HBI',v,k)
                if e>=len(ww) or z or rd_id>=nrd:raise ValueError('address domain')
                f,_,a,b,_=ww[e]
                for m,h in ((0x1000,a),(0x2000,b)):
                    if not f&m: labels[h].add(rd_id)
        return arcs,labels
    def walk(start,t,strict,owner):
        alias=group[identity(t)]-{t}
        selected=target_heads(owner)
        # Decreasing best hop known per exact crossing budget; record hits
        # with path and without considering coordinates as node identity.
        p,h=start; key=(p,h,0); marks={key:(None,None,0)}; q=deque((key,))
        hits={}; alt={}; omitted=None; owner_city=identity(owner)[0]
        while q:
            p0,h0,c=key=q.popleft()
            _,_,n=marks[key]; arcs,labels=place(p0); available=labels[h0]
            if t in available and c not in hits:hits[c]=key
            if alias&available and c not in alt:alt[c]=key
            if omitted is None and n>0:
                candidates=sorted(k for k in available if k!=owner and k not in selected and identity(k)[0]==owner_city and identity(k)[1])
                if candidates:omitted=(n,c,candidates[0])
            if n==STEPS:continue
            for p1,h1,e,crossing,same_shape in arcs[h0]:
                cr=c+crossing
                if cr>CROSS or (strict and not same_shape): continue
                to=(p1,h1,cr)
                if to in marks:continue
                marks[to]=(key,(p0,h0,e,p1,h1,crossing),n+1);q.append(to)
        def witness(key):
            cur=key; seq=[]
            while marks[cur][0] is not None:
                parent,edge,_=marks[cur];seq.append(edge);cur=parent
            return dict(hops=len(seq),crossings=key[2],path_index_sha256=sha256(json.dumps(seq[::-1],separators=(',',':')).encode()).hexdigest())
        def minima(xs):return [witness(xs[i]) for i in sorted(xs)]
        return dict(exact=minima(hits),alias=minima(alt),visited=len(marks),nearest_absent_other_named_same_city=omitted)
    results=[]; summaries=Counter()
    for p,h,o,t in CASES:
        a=walk((p,h),t,True,o); b=walk((p,h),t,False,o)
        unresolved=original[p,h,o,t]
        if unresolved:
            summaries['H25_unresolved']+=1
            summaries['new_strict_exact']+=bool(a['exact'])
            summaries['new_weak_exact']+=bool(b['exact'])
            summaries['new_strict_alias']+=bool(a['alias'])
            summaries['new_strict_exact_with_nearer_omitted_control']+=bool(a['exact'] and a['nearest_absent_other_named_same_city'] and
                a['nearest_absent_other_named_same_city'][0]<min(r['hops'] for r in a['exact']))
        else:
            summaries['H25_target_reachable_previous']+=1
            summaries['H25_target_reachable_in_strict_graph']+=bool(a['exact'])
        results.append(dict(parcel=p,head=h,owner=o,target=t,H25_unresolved=unresolved,strict=a,weak=b))
    return dict(inputs=dict(zip(('MP0','RD','IOF','IL'),PINS['CEZ'],strict=True)),
        limits=dict(hops=STEPS,seams=CROSS),summary=dict(summaries),boundary_scan=dict(totals),
        results=results,claims='Same-content candidate links, not authentic provider cross-edge resolution, IL membership, direction, or a legal itinerary. A no-hit is bounded by seam/hop caps and accepted links.')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('ce_db',type=Path);p.add_argument('h25_receipt',type=Path)
    a=p.parse_args()
    b=pin(a.h25_receipt,'09d768550fee1a5566198fe4c9f56ffae7852aca6c9a6dc7675ffb0499b4cbb8')
    print(json.dumps(compare(a.ce_db,json.loads(b)),sort_keys=True,indent=2))
