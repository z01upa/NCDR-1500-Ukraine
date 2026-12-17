"""PDX logical grid: sampled relation only, not the row selection policy."""
import json
from pathlib import Path
from struct import unpack_from
import sys


def check(d):
    xmin, ymin, xmax, ymax, w, h, n, p, _, end, _, _, count, idx, _, base = unpack_from(">6i10I", d, 94)
    if not (d[84:86]==b'\x1a\0' and w==xmax-xmin>0 and h==ymax-ymin>0
            and n and 158==p<end<idx<base==idx+12*count<len(d)):
        raise ValueError("profile")
    exact = seen = 0
    for _ in range(n):
        p=d.find(b'\0',p,end)+1
        if not p or p+41>end:
            raise ValueError("category")
        dx,dy,nx,ny,k,off=unpack_from(">6I",d,p+16)
        if not dx or not dy or (nx,ny)!=((w-1)//dx+1,(h-1)//dy+1):
            raise ValueError("grid")
        exact+=int(w%dx==0)+int(h%dy==0)
        if off!=12*seen or seen+k>count:
            raise ValueError("extent")
        for j in range(seen,seen+k):
            if unpack_from(">I",d,idx+12*j)[0]>=nx*ny:
                raise ValueError("outside grid")
        seen+=k
        p+=41
    if p!=end or seen!=count:
        raise ValueError("coverage")
    return dict(categories=n,exact_divisions=exact,buckets=seen)


def probe(path):
    from pdx_inspect import inflate
    d=bytearray(inflate(path.read_bytes())[0])
    result=check(d)
    start=d.index(0,158)+1
    idx=unpack_from(">I",d,146)[0]
    for pos,reason in [(start+27,"grid"),(start+31,"grid"),(idx,"outside grid")]:
        d[pos]^=128
        try:
            check(d)
        except ValueError as exc:
            if str(exc)!=reason:
                raise
        else:
            raise AssertionError("accepted mutation")
        d[pos]^=128
    return dict(result,mutations_rejected=3)


if __name__=="__main__":
    print(json.dumps({p.name:probe(p) for p in map(Path,sys.argv[1:])},indent=2))
