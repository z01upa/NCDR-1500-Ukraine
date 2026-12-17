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
