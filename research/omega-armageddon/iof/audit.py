"""Read logical tables without importing a producer or using its owner plan."""
from struct import unpack_from
from pathlib import Path
import sys


def audit(rd, typ, io, il, position, *, observe=None, observe_bytes=None):
    if min(map(len, (rd, typ, io, il))) < 94:
        raise ValueError('short header')
    n, nt = (unpack_from('<I', buf, 86)[0] for buf in (rd, typ))
    if not n or len(rd)!=94+60*n or len(typ)!=94+54*nt or len(io)!=94+6*n:
        raise ValueError('domain mismatch')
    suffixes = [typ[i+13:i+54].split(b'\0',1)[0] for i in range(94,len(typ),54)]
    ptr, explicit, count = 94, 0, 0
    for owner in range(n):
        start, size = unpack_from('<IH', io, 94+6*owner)
        if not start and size & 32768:
            continue
        if start!=ptr or not 2<=size<32768:
            raise ValueError('IOF span')
        explicit += 1
        x,y,w,h = unpack_from('<iiii',rd,102+60*owner)
        targets = {owner}
        for _ in range(size):
            if ptr+12>len(il):
                raise ValueError('short IL')
            target,key = unpack_from('<II', il, ptr)
            if target>=n or target in targets:
                raise ValueError('target')
            targets.add(target)
            xy = position(*divmod(key,4096))
            if xy is None or not (min(x,x+w)<=xy[0]<=max(x,x+w) and min(y,y+h)<=xy[1]<=max(y,y+h)):
                raise ValueError('S4/owner')
            base = 94+60*target
            stem = rd[base+24:base+60].split(b'\0',1)[0]
            t = unpack_from('<H',rd,base+5)[0]
            if t>=nt:
                raise ValueError('TYP index')
            suffix = suffixes[t]
            expected = (stem+(b' '+suffix if suffix else b''))[:45]
            end = il.index(0,ptr+11,ptr+57)
            if il[ptr+11:end]!=expected:
                raise ValueError('IL label')
            if observe is not None:
                observe(owner,target,key)
            if observe_bytes is not None:
                observe_bytes(owner,target,key,bytes(il[ptr+8:ptr+11]))
            ptr=end+1
            count+=1
    if ptr!=len(il):
        raise ValueError('unowned IL')
    return n, explicit, count


def stock(folder):
    from il_heads import logical, parts, inflate, heads
    from tools.NCDR224_INDEPENDENT_VERIFIER import s0
    from functools import lru_cache
    def one(ext):
        files=list(folder.glob('*.'+ext))
        if len(files)!=1:
            raise ValueError('need one '+ext)
        return files[0]
    _,rows,_,blocks=parts(one('MP0').read_bytes())
    @lru_cache(maxsize=256)
    def parcel(p):
        d=inflate(blocks[p],rows[p][5])
        a,n,b=unpack_from('<HHH',d)
        flags=heads(d)
        if n!=len(flags):
            raise ValueError('S0/S4')
        return s0(d[a:b],n)[0],flags
    def position(p,i):
        if p>=len(rows):
            return None
        xy,flags=parcel(p)
        return xy[i] if i<len(flags) and flags[i] else None
    return audit(one('RD').read_bytes(),*(logical(one(e)) for e in ('TYP','IOF','IL')),position)


if __name__=='__main__':
    if len(sys.argv)<2:
        raise SystemExit('audit.py DB_DIRECTORY ...')
    for name in sys.argv[1:]:
        print(stock(Path(name)))
