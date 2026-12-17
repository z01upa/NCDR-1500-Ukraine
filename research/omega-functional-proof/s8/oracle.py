"""Independent ordering oracle. No address or native selection claim."""
import hashlib,json,sys,struct
from collections import defaultdict,Counter
from pathlib import Path
from ncdr_mac.native_container import parts,inflate

def rows(b):
    start,n,stop=struct.unpack_from('<HHH',b,32)
    if start<46 or stop!=start+11*n or stop>len(b):raise ValueError('extent')
    return struct.iter_unpack('<HBII',b[start:stop])

def audit(source):
    g=defaultdict(list)
    for i,z,rd,w in source:
        if z:raise ValueError('tag')
        a=w&3;b=w>>2&3
        if (w>>4&3) or ((a==3)==(b==3)):continue
        g[i,rd].append((w>>16,a==3,w))
    c=Counter()
    for group in g.values():
        n=len(group)
        if n<2:continue
        prefix='multi_' if n>2 else 'pair_'
        c[prefix+'groups']+=1
        c[prefix+'inversions']+=sum(l[:2]>r[:2] for l,r in zip(group,group[1:]))
        if n!=2 or group[0][0]!=group[1][0] or group[0][1]==group[1][1]:continue
        c['equal_anchor_complementary']+=1
        c['packed_word_would_reverse']+=group[0][2]>group[1][2]
    return c

def run(p,lo,hi):
    raw=p.read_bytes();_,cat,_,streams=parts(raw)
    if not 0<=lo<hi<=len(cat):raise ValueError('scope')
    c=Counter()
    for i in range(lo,hi):c.update(audit(rows(inflate(streams[i],cat[i][5]))))
    return dict(name=p.name,sha256=hashlib.sha256(raw).hexdigest(),parcel_interval=[lo,hi],counts=c,native=False)
if __name__=='__main__':
    print(json.dumps([run(Path(p),int(sys.argv[1]),int(sys.argv[2])) for p in sys.argv[3:]],indent=2,sort_keys=True))

