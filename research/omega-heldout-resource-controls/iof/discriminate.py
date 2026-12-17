"""Held-out stock test: independent-arm candidate vs explicit IL membership."""
from collections import defaultdict,Counter
from itertools import permutations
from pathlib import Path
import hashlib,json,struct as s,sys
from owner import bound
from il_heads import logical,parts,inflate,heads
from join import lists
from tools.NCDR224_INDEPENDENT_VERIFIER import s0

def arms(raw,nrd):
    h=heads(raw); a,n=s.unpack_from('<HH',raw,20); b,k,e=s.unpack_from('<HHH',raw,32)
    if e!=b+k*11 or e>len(raw) or a+n*14>b:raise ValueError('extent')
    labels=defaultdict(lambda:defaultdict(set))
    for edge,_,rd,_ in s.iter_unpack('<HBII',raw[b:e]):
        if edge>=n or rd>=nrd:raise ValueError('S8 domain')
        offset=a+edge*14; f=s.unpack_from('<H',raw,offset)[0]
        for mask,i in zip((0x1000,0x2000),s.unpack_from('<HH',raw,offset+6),strict=True):
            if not f&mask:
                if i>=len(h) or not h[i]:raise ValueError('head')
                labels[i][rd].add(edge)
    return labels

def inside(xy,r):
    x,y=xy; return r[0]<=x<=r[2] and r[1]<=y<=r[3]

def check(head_labels,xy,explicit,positive,box,c):
    for i,labels in head_labels.items():
        matched=defaultdict(list)
        for owner,target in permutations(labels,2):
            if not explicit[owner] or len(labels[owner]|labels[target])<2:continue
            listed=(owner,target,i) in positive
            rule=inside(xy[i],box[owner]) and inside(xy[i],box[target])
            conf='TP' if listed and rule else 'FN' if listed else 'FP' if rule else 'TN'
            c[conf]+=1
            matched[owner].append((listed,conf))
            if inside(xy[i],box[(owner+1)%len(box)]) and inside(xy[i],box[(target+1)%len(box)]):
                c['shifted_true' if listed else 'shifted_false']+=1

        for candidates in matched.values():
            if len({p for p,_ in candidates})==2:
                c['matched_owner_heads']+=1
                for _,conf in candidates:c['matched_'+conf]+=1

def run(dp):
    mp,rd,iof,il=[next(dp.glob('*.'+r)) for r in ('MP0','RD','IOF','IL')]
    raw=rd.read_bytes(); n=s.unpack_from('<I',raw,86)[0]
    if len(raw)!=94+60*n:raise ValueError('RD extent')
    boxes=[bound(s.unpack_from('<4i',raw,102+60*i)) for i in range(n)]
    io=logical(iof)
    explicit=[bool(p) for p,q in s.iter_unpack('<IH',io[94:])]
    positives=defaultdict(set)
    for a,b,k in lists(io,logical(il),n):
        p,i=divmod(k,4096); positives[p].add((a,b,i))
    _,r,z0,z=parts(mp.read_bytes()); out=Counter()
    for p,(row,stream) in enumerate(zip(r,z,strict=True)):
        d=inflate(stream,row[5])
        l=arms(d,n)
        a,nxy,b=s.unpack_from('<HHH',d,0)
        xy,_=s0(d[a:b],nxy)
        check(l,xy,explicit,positives.get(p,()),boxes,out)
    return dict(region=mp.stem,sha256={p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in (mp,rd,iof,il)},counts=dict(out),scope='INDEPENDENT_LOCAL_ARMS_EXPLICIT_OWNERS_ONLY')
if __name__=='__main__':print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2))
