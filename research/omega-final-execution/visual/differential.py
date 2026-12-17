"""Private in-memory stock differential. No proprietary payload is exported."""
import sys,hashlib,json
from pathlib import Path
from pdx_inspect import inflate, FIELDS, CAT, INDEX, string, row
from pdx_buckets import build

def check(p):
    raw=p.read_bytes()
    blob,_=inflate(raw)
    n,base,n1,i1,decl,d1,n2,i2,_,d2=FIELDS.unpack_from(blob,94)[6:]
    cursor=base; groups=[];spans=[]
    for _ in range(n):
        _,cursor=string(blob,cursor,i1)
        cat=CAT.unpack_from(blob,cursor);cursor+=CAT.size
        count,rel=cat[2:4]; spans.append((count,rel))
        entries=[];ns=[]
        for k in range(count):
            _,num,off=INDEX.unpack_from(blob,i1+rel+12*k)
            ns.append(num); pos=d1+off
            for _ in range(num):
                r,pos=row(blob,pos,i2);entries.append(r)
        groups.append((cat[-1],entries,ns))
    index,body,rebuilt=build(groups)
    if not (index==blob[i1:d1] and body==blob[d1:i2] and rebuilt==spans):
        raise ValueError('regenerated primary differs')
    return dict(input_sha256=hashlib.sha256(raw).hexdigest(),categories=n,rows=sum(len(r) for _,r,_ in groups),buckets=n1,index_bytes=len(index),body_bytes=len(body),index_equal=True,body_equal=True,native_accepted=False)

if __name__=='__main__':print(json.dumps([check(Path(p)) for p in sys.argv[1:]],indent=2))
