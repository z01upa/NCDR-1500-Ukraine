"""Stock-only audit of IOF/IL packed keys against RD and labelled S5 endpoints."""
from collections import Counter, defaultdict
from pathlib import Path
import hashlib, json, struct as s, sys
from il_heads import logical, heads, parts, inflate

def lists(iof, il, n):
    if len(iof)!=94+6*n or len(il)<94:raise ValueError('IOF/RD extent')
    at=94
    for owner,(ptr,c) in enumerate(s.iter_unpack('<IH',iof[94:])):
        if not ptr:
            if not c&32768:raise ValueError('implicit flag')
            continue
        if ptr!=at or c&32768 or c<2:raise ValueError('explicit span')
        seen=set()
        for _ in range(c):
            if at+12>len(il):raise ValueError('truncation')
            target,key=s.unpack_from('<II',il,at)
            if target>=n or owner==target or target in seen:raise ValueError('target')
            seen.add(target)
            yield owner,target,key
            at=il.index(0,at+11)+1
    if at!=len(il):raise ValueError('IL tail')

def endpoints(d,nrd,counts):
    h=heads(d)
    e,ne,ee=s.unpack_from('<HHH',d,20)
    a,n,b=s.unpack_from('<HHH',d,32)
    if not 46<=e<=ee<=a<=b<=len(d) or ee-e!=14*ne or b-a!=11*n:
        raise ValueError('S5/S8 extent')
    result=defaultdict(set)
    for i,_,k,_ in s.iter_unpack('<HBII',d[a:b]):
        if k>=nrd or i>=ne:raise ValueError('S8 reference')
        flags=s.unpack_from('<H',d,e+14*i)[0]
        endpoints=s.unpack_from('<HH',d,e+14*i+6)
        for f,node in zip((0x1000,0x2000),endpoints,strict=True):
            if not flags&f:
                if node>=len(h) or not h[node]:raise ValueError('local S5 head')
                result[node].add(k)
    counts['s8_rows']+=n
    return h,result

def run(dp):
    files={}
    for role in ['MP0','RD','IOF','IL']:
        found=list(dp.glob('*.'+role))
        if len(found)!=1:raise ValueError('missing or duplicate '+role)
        files[role]=found[0]
    rd=files['RD'].read_bytes()
    nrd=s.unpack_from('<I',rd,86)[0]
    if len(rd)!=94+60*nrd:raise ValueError('RD extent')
    _,r,_,z=parts(files['MP0'].read_bytes())
    query=defaultdict(list)
    for owner,target,key in lists(logical(files['IOF']),logical(files['IL']),nrd):
        b,i=divmod(key,4096)
        if b>=len(r):raise ValueError('IL parcel domain')
        query[b].append((owner,target,i))
    c=Counter()
    for b,(row,stream) in enumerate(zip(r,z,strict=True)):
        h,labels=endpoints(inflate(stream,row[5]),nrd,c)
        for owner,target,i in query.get(b,()):
            if i>=len(h) or not h[i]:raise ValueError('IL S4 head domain')
            actual=labels.get(i,set())
            neighbor=labels.get(i+1,set())
            c.update(il_rows=1,has_s8_label=bool(actual),owner_label=owner in actual,
                     target_label=target in actual,both_labels=owner in actual and target in actual,
                     shifted_both=owner in neighbor and target in neighbor,neither_label=owner not in actual and target not in actual)
    return dict(region=files['MP0'].stem,rd_iof_rows=nrd,parcels=len(r),
                counts=dict(c),sha256={k:hashlib.sha256(p.read_bytes()).hexdigest() for k,p in files.items()},
                native_accepted=False)
if __name__=='__main__': print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2))
