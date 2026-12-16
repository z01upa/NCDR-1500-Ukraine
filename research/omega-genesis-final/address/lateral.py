"""Test word2 associations with S5 length and same physical edge without publishing records."""
from probe import *

def points(path):
    _,rr,_,zz=parts(path.read_bytes())
    for r,z in zip(rr,zz,strict=True):
        d=inflate(z,r[5]); s5,c=st.unpack_from('<HH',d,20); a,n,b=st.unpack_from('<HHH',d,32)
        if s5+14*c>len(d) or not 46<=a<=b<=len(d) or b-a!=11*n: raise ValueError('S5/S8 extents')
        join=defaultdict(list)
        for e,f,k,v in st.iter_unpack('<HBII',d[a:b]):
            if e>=c:raise ValueError('S8 edge absent')
            length=st.unpack_from('<I',d,s5+e*14+10)[0]
            join[e].append((k,v,length))
        yield join

def scan2(path):
    q=Counter(); lq=Counter(); pair_sizes=Counter()
    for join in points(path):
        for rows in join.values():
            pair_sizes[len(rows)]+=1
            for k,v,l in rows:
                lo,hi=v&65535,v>>16
                n=lo if lo<32768 else lo-65536
                lq.update(total=1,lo_equals_S5=n==l,hi_equals_S5=hi==l,lo_negative=n<0,
                          both_u8_le_127=(lo&255)<=127 and (lo>>8)<=127)
            if len(rows)!=2:continue
            (k,x,l),(j,y,_) = rows
            q.update(pairs=1,same_road=k==j,same_word=x==y,same_high=(x>>16)==(y>>16),
                    same_low=(x&65535)==(y&65535),same_road_and_word=(k==j and x==y))
    return dict(scope='AGGREGATE_S5_ASSOCIATION_NOT_SEMANTIC_PROOF',pair_sizes=dict(pair_sizes),pairs=dict(q),length=dict(lq))
if __name__=='__main__':
 print(json.dumps({Path(p).parent.parent.name:scan2(Path(p)) for p in sys.argv[1:]},indent=2))
