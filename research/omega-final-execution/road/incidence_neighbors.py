"""Targeted stock-only incidence diagnostic. Never promotes a parcel or rewrites references."""
import sys,json
from ncdr_mac.native_container import parts,inflate
import struct,hashlib
from collections import Counter
from pathlib import Path
base=Path(sys.argv[1])
expected={'CEZ':'a5ec5f9b24f1dc647bc199bd08d8d0ada75623a26ce367aeb406d718a4fe9736','SCZ':'d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a'}
report={}
for name,index,blocks in [('CEZ',7183,[19487,19489]),('SCZ',7186,[4237,16953])]:
 data=(base/f'CD_{index}/DB/{name}.MP0').read_bytes()
 _,rows,_,streams=parts(data)
 if hashlib.sha256(data).hexdigest()!=expected[name]:raise ValueError('reference SHA256')
 for k in blocks:
    raw=inflate(streams[k],rows[k][5])

    idx=[struct.unpack_from('<HH',raw,i*4) for i in range(11)]
    off,c=zip(*idx)
    if off[0]!=46 or list(off)!=sorted(off) or off[-1]+struct.unpack_from('<H',raw,44)[0]!=len(raw):
        raise ValueError('directory')
    s4=raw[off[4]:off[5]];s5=raw[off[5]:off[6]]
    if len(s4)!=10*c[4] or len(s5)!=14*c[5] or c[0]!=c[4]:raise ValueError('length')
    nodes={};j=0
    while j<len(s4):
        d=s4[j]&15
        if not 1<=d<=8:raise ValueError('degree')
        width,header=(20,4) if d>=5 else (10,2)
        if j+width>len(s4):raise ValueError('width')
        nodes[j//10]=list(struct.unpack_from('<'+'H'*d,s4,j+header));j+=width
    actual={i:Counter() for i in nodes}
    for eid in range(c[5]):
        flags=struct.unpack_from('<H',s5,14*eid)[0]
        for side in range(2):
            n=struct.unpack_from('<H',s5,14*eid+6+side*2)[0]
            if flags&(1<<(12+side)):
                if n>=c[2]:raise ValueError('foreign')
            else:
                if n not in actual:raise ValueError('not a head')
                actual[n][eid]+=1



    def coords(offset,n):
        x,y=struct.unpack_from('<ii',raw,offset+2); out=[(x,y)]
        for i in range(n-1):
            dx,dy=struct.unpack_from('<hh',raw,offset+10+4*i)
            x+=dx;y+=dy;out.append((x,y))
        return out
    xy=coords(off[0],c[0])

    s2=coords(off[2],c[2])
    pairs=[]
    for j in range(c[5]):
        flags=struct.unpack_from('<H',s5,j*14)[0]
        ab=struct.unpack_from('<HH',s5,j*14+6)
        pairs.append(tuple((s2 if flags&(1<<(12+i)) else xy)[v] for i,v in enumerate(ab)))

    bad={}; ambiguous=0
    for i,r in nodes.items():
        if actual[i]-Counter(r):raise ValueError("uncounted S5")
        if actual[i]!=Counter(r):
            if xy.count(xy[i])!=1:ambiguous+=1
            bad.setdefault(xy[i],Counter()).update(Counter(r)-actual[i])
    need=Counter({p:sum(a.values()) for p,a in bad.items()})
    local={tuple(sorted(p)) for p in pairs}
    seen=Counter()
    near=Counter()
    same=0
    for l,r in enumerate(rows):
        # Only boxes touching this one, including immediate diagonal neighbors.
        if l==k or any(r[a]>rows[k][a+2]+1 or r[a+2]+1<rows[k][a] for a in (0,1)):continue
        raw=inflate(streams[l],r[5])
        oo,cc=zip(*(struct.unpack_from('<HH',raw,i*4) for i in range(11)))
        if not cc[2]:continue
        x0=coords(oo[0],cc[0]); x2=coords(oo[2],cc[2])
        for j in range(cc[5]):
            flags=struct.unpack_from('<H',raw,oo[5]+14*j)[0]
            sides=(flags>>12)&3
            if sides not in (1,2):continue
            ab=struct.unpack_from('<HH',raw,oo[5]+j*14+6)
            p=x2[ab[sides-1]];q=x0[ab[2-sides]]
            if p not in bad or tuple(sorted((p,q))) in local:continue
            seen[p]+=1;near[l]+=1;same+=int(j in bad[p])
    report[f'{name}:{k}']=dict(distinct_coordinates=len(bad),ambiguous_heads=ambiguous,heads=sum(actual[i]!=Counter(r) for i,r in nodes.items()),excess=need.total(),matched=(seen&need).total(),remaining=(need-seen).total(),equal_ordinal=same,neighbor_counts=near)
print(json.dumps(dict(references=expected,diagnostic=report,status='NO_GO'),indent=2,sort_keys=True))
