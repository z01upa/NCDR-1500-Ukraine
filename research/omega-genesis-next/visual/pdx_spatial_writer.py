"""Derive PDX secondary directory from primary rows and supplied selection order. No stock selection-policy claim."""
from collections import defaultdict
from struct import pack
from pdx_buckets import encode

def spatial(bounds, groups):
    xmin,ymin,xmax,ymax=bounds
    if not all(type(i) is int for i in bounds) or xmin>=xmax or ymin>=ymax:
        raise ValueError('invalid bounds')
    index=bytearray(); body=bytearray(); spans=[]
    for dx,dy,ny,rows,selection in groups:
        if any(type(i) is not int or i<=0 for i in (dx,dy,ny)):
            raise ValueError('invalid pitch')
        buckets=defaultdict(list)
        seen=set()
        for ordinal in selection:
            if type(ordinal) is not int or not 0<=ordinal<len(rows) or ordinal in seen:
                raise ValueError('bad primary selector')
            seen.add(ordinal)
            r=rows[ordinal]
            if not (xmin<=r.x<=xmax and ymin<=r.y<=ymax):
                raise ValueError('outside envelope')
            key=((r.x-xmin)//dx)*ny+(r.y-ymin)//dy
            if key>0xffffffff: raise ValueError('key overflow')
            buckets[key].append(encode(r))
        spans.append((len(buckets),len(index)))
        for k,records in sorted(buckets.items()):
            index+=pack('>III',k,len(records),len(body))
            for record in records: body+=record
    return bytes(index),bytes(body),spans

def compare(path):
    from pdx_inspect import FIELDS,CAT,INDEX,string,row,inflate
    import hashlib
    raw=path.read_bytes()
    b,_=inflate(raw)
    h=FIELDS.unpack_from(b,94)
    n,cursor,n1,i1,_,d1,n2,i2,_,d2=h[6:]
    expected=[]; extra=[]
    def stream():
        nonlocal cursor
        q=d1; t=d2
        for _ in range(n):
            _,cursor=string(b,cursor,i1)
            cat=CAT.unpack_from(b,cursor);cursor+=CAT.size
            expected.append(cat[8:10])
            rows=[]
            for _ in range(sum(INDEX.unpack_from(b,i1+cat[3]+12*j)[1] for j in range(cat[2]))):
                r,q=row(b,q,i2);rows.append(r)
            # Extract explicit selection and order as a one-to-one
            # mapping, supplementing unmatched records. No stock keys supplied.
            available=defaultdict(list)
            for j,r in enumerate(rows):available[r].append(j)
            selection=[]
            stop=d2+INDEX.unpack_from(b,i2+cat[9]+12*cat[8])[2] if cat[9]+12*cat[8]<d2-i2 else len(b)
            while t<stop:
                r,t=row(b,t,stop)
                if not available[r]:
                    extra.append(1);available[r].append(len(rows));rows.append(r)
                selection.append(available[r].pop())
            yield cat[4],cat[5],cat[7],rows,selection
        if q!=i2 or cursor!=i1: raise ValueError('primary extent')
    idx,body,spans=spatial(h[:4],stream())
    if spans!=expected or idx!=b[i2:d2]:raise ValueError('secondary index')
    exact=total=records=0
    for _,count,pos in INDEX.iter_unpack(idx):
        a=[];c=[];p=pos;q=d2+pos
        for _ in range(count):
            r,e=row(body,p,len(body));a.append(body[p:e]);p=e
            r,e=row(b,q,len(b));c.append(b[q:e]);q=e
        if sorted(a)!=sorted(c): raise ValueError('bucket content')
        total+=1; exact+=int(a==c);records+=count
    return dict(input_sha256=hashlib.sha256(raw).hexdigest(),categories=n,rows=records,
        explicit_secondary_only_or_excess=len(extra),primary_matched=records-len(extra),secondary_buckets=total,index_bytes=len(idx),index_equal=True,spans_equal=True,
        multiset_equal_each_bucket=True,buckets_exact_order=exact,
        body_equal=body==b[d2:],native_accepted=False)

if __name__=='__main__':
    import json,sys
    from pathlib import Path
    print(json.dumps([compare(Path(p)) for p in sys.argv[1:]],indent=2))
