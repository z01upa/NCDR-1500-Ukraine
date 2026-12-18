"""OEM explicit IL anchor and S7/S8/S9 arm census; no author emission."""
from collections import Counter,defaultdict
from pathlib import Path
import sys,struct,json,hashlib
from ncdr_mac.native_container import parts,inflate
from ncdr_mac.zip1 import read_index,iter_decoded_blocks
U=struct.unpack_from
def logical(p):
    with p.open('rb') as f:return b''.join(b for _,b in iter_decoded_blocks(f,read_index(f,max_file_bytes=256<<20),page_profile='native_equal_size_stored'))
def pin(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def audit(db):
    mp,rd,iof,il=[next(db.glob('*.'+s)) for s in ('MP0','RD','IOF','IL')]
    rb=rd.read_bytes(); nr=U('<I',rb,86)[0];assert len(rb)==94+60*nr
    ix,data=logical(iof),logical(il);assert len(ix)==94+6*nr
    explicit=bytearray(nr);by=defaultdict(list);counts=Counter();at=94;missing=[]
    for o,(p,k) in enumerate(struct.iter_unpack('<IH',ix[94:])):
        if not p:assert k&0x8000;continue
        assert p==at and 2<=k<0x8000;explicit[o]=1;seen=set()
        for _ in range(k):
            t,key=U('<II',data,at);assert 0<=t<nr and t!=o and t not in seen;seen.add(t)
            parcel,head=divmod(key,4096);by[parcel].append((head,o,t));at=data.index(0,at+11)+1
    assert at==len(data)
    _,rows,_,blobs=parts(mp.read_bytes());assert not by or max(by)<len(rows)
    for pn,(row,blob) in enumerate(zip(rows,blobs,strict=True)):
        if pn not in by:continue
        raw=blob if row[5]==row[6] else inflate(blob,row[5]);offs=[U('<HH',raw,4*i) for i in range(11)]
        x,n=offs[4];s5,e=offs[5];assert s5-x==10*n and offs[6][0]-s5==14*e
        heads=set();j=0
        while j<n:
            deg=raw[x+10*j]&15;assert 1<=deg<=8;heads.add(j);j+=1+(deg>=5)
        assert j==n
        listed=set(by[pn]);wanted={h for h,_,_ in listed};assert wanted<=heads
        labels=defaultdict(lambda:defaultdict(set));s8=defaultdict(set);endpoints={}
        for section,stride in ((7,7),(8,11),(9,13)):
            start,total=offs[section];end=offs[section+1][0];assert 46<=start<=end<=len(raw) and end-start==total*stride
            for j in range(start,end,stride):
                edge,_,label=U('<HBI',raw,j);assert edge<e and label<nr
                if edge not in endpoints:
                    f=U('<H',raw,s5+14*edge)[0]; a,b=U('<HH',raw,s5+14*edge+6)
                    endpoints[edge]=tuple(h for mask,h in ((0x1000,a),(0x2000,b)) if not f&mask);assert set(endpoints[edge])<=heads
                for h in endpoints[edge]:
                    if h in wanted:
                        labels[h][label].add(edge)
                        if section==8:s8[h].add(label)
        for h,o,t in by[pn]:
            a,b=labels[h].get(o,set()),labels[h].get(t,set())
            counts.update(il_rows=1,both_s8=o in s8[h] and t in s8[h],both_s789=bool(a and b),both_distinct=bool(a and b and len(a|b)>1),same_head_reverse=(h,t,o) in listed)
            if not(a and b):missing.append([pn,h,o,t,sorted(a),sorted(b)])
        for h,here in labels.items():
            candidates={(h,o,t) for o,a in here.items() if explicit[o] for t,b in here.items() if o!=t and len(a|b)>1}
            counts['candidates']+=len(candidates);counts['absent_at_exact_head']+=len(candidates-listed)
    return dict(region=mp.stem,counts=dict(counts),missing_bilateral=missing,pins={p.suffix:pin(p) for p in (mp,rd,iof,il)},native_acceptance=False)
if __name__=='__main__':
    print(json.dumps([audit(Path(s)) for s in sys.argv[1:]],sort_keys=True,indent=2))
