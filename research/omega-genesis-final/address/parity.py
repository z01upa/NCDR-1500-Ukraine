"""Distinguish paired S8 records by low/high parity and byte-local differences."""
from lateral import *
def audit(path):
    c=Counter(); xor=[Counter() for _ in range(4)]; signature=Counter()
    for join in points(path):
        for rows in join.values():
            if len(rows)!=2:continue
            (k,a,_),(j,b,_)=rows
            if k!=j:continue
            c['same_road_exactly_two']+=1
            xa=a.to_bytes(4,'little'); xb=b.to_bytes(4,'little')
            mask=tuple(i for i,(x,y) in enumerate(zip(xa,xb)) if x!=y)
            signature[str(mask)]+=1
            for i in mask:xor[i][xa[i]^xb[i]]+=1
            c.update(low_odd_even=(a^b)&1,high_odd_even=((a^b)>>16)&1,
                lo_sign_flip=((a^b)>>15)&1,hi_sign_flip=((a^b)>>31)&1,
                both_high_small=(a>>16)<1000 and (b>>16)<1000,
                high_distance_one=abs((a>>16)-(b>>16))==1,
                low_distance_one=abs((a&65535)-(b&65535))==1)
    return dict(totals=dict(c),different_byte_positions=dict(signature),common_xor_patterns=[x.most_common(6) for x in xor])
if __name__=='__main__':
 print(json.dumps({Path(p).parent.parent.name:audit(Path(p)) for p in sys.argv[1:]},indent=2))
