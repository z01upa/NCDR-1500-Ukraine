"""Original long S4 record/S5 side concordance and native single-bit controls."""
from pathlib import Path
import sys,struct,hashlib,json
from collections import Counter
from ncdr_mac.native_container import parts,inflate
from tools.s4_field_291 import VM,extract

if not __debug__:raise RuntimeError('assertions required')
rom=extract(Path(sys.argv[1]))
raw=Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e'
_,rows,_,streams=parts(raw)
counts=Counter()
for row,z in zip(rows,streams,strict=True):
    b=inflate(z,row[-2]);s4,n,s5,m=struct.unpack_from('<4H',b,16)
    j=0
    while j<n:
        p=s4+10*j; d=b[p]&15
        if d>4:
            assert 5<=d<=7 and j+1<n
            counts[d]+=1
            for i,ref in enumerate(struct.unpack_from('<'+'H'*d,b,p+4)):
                assert ref<m
                q=s5+ref*14
                flags=struct.unpack_from('<H',b,q)[0]
                ends=struct.unpack_from('<HH',b,q+6)
                sides=[k for k,v in enumerate(ends) if v==j and not flags&(4096<<k)]
                assert sides==[(b[p+1]>>i)&1]
        j+=1+(d>=5)
assert counts=={5:1712,6:222,7:21}
negative=0
for d in (4,5,6,7):
    long=d>=5
    def out(pre):
        row=(d|pre).to_bytes(4 if long else 2,'little')+struct.pack('<'+'H'*d,*range(1,d+1))
        return VM(rom).run(row.ljust(20,b'\0'))[0]
    base=out(0)
    for i in range(4,32 if long else 16):
        test=out(1<<i)
        diff=[(j,x^y) for j,(x,y) in enumerate(zip(base,test,strict=True)) if x!=y]
        side=8 if long else 4
        expected=[(18,1<<(i-side))] if side<=i<side+(8 if long else 4) else (
          [(17,1<<(i-(16 if long else 8)))] if (16 if long else 8)<=i<(24 if long else 16) else [])
        assert diff==expected
        negative+=1
print(json.dumps(dict(heads=counts,slots=sum(k*v for k,v in counts.items()),
    prefix_bit_controls=negative,turn_legality_confirmed=False,release='NO_GO'),sort_keys=True,indent=2))
