"""Evidence-gated ordinary map metrics; no route permission; no S10 writer."""
from math import floor,hypot,cos,pi,ceil
from itertools import pairwise
RAD=pi/18000000; FT=1200/3937
def exact_chord(a,b,mid=True):
    return hypot((b[0]-a[0])*(6378137*RAD)*cos(((a[1]+b[1])//2 if mid else (a[1]+b[1])*.5)*RAD),(b[1]-a[1])*(6356752.3*RAD))/FT
def raw(path):return sum(floor(exact_chord(x,y)+.5) for x,y in pairwise(path))
def shortest(path):
    """Geometry-only candidate: shortest unrounded sum among explicitly enumerated congruent interior lifts. Not a generator."""
    from itertools import product
    end1,end2=path[0],path[-1];P=65536
    layers=[[end1]];back=[];prev=[0.]
    for j,v in enumerate(path[1:]):
        if j==len(path)-2: pool=[end2]
        else:
            coord=[]
            for a,b,w in zip(end1,end2,v):
                lo,hi=min(a,b)-P//2,max(a,b)+P//2
                coord.append(sorted({w}|{w+k*P for k in range(ceil((lo-w)/P),floor((hi-w)/P)+1)}))
            pool=list(product(*coord))
        opts=[min((c+exact_chord(a,b),i) for i,(c,a) in enumerate(zip(prev,layers[-1]))) for b in pool]
        prev=[n for n,i in opts];back.append([i for n,i in opts]);layers.append(pool)
    j=0;choice=[end2]
    for row,b in zip(layers[-2::-1],back[::-1]):
        j=b[j];choice.append(row[j])
    return tuple(reversed(choice))
def quant_bound(g):
    """Conservative absolute discrepancy bound under <=0.5 tick per coordinate and *same* E5 vertex correspondence, formula, rounding.
    Endpoint differences per axis <=1 tick; middle-lat floor changes by at most 1 tick. cos Lipschitz 1. Each rounded chord adds at most 1 unit.
    """
    X=6378137*RAD/FT;Y=6356752.3*RAD/FT
    return sum(ceil(hypot(X*(1+(abs(b[0]-a[0])+1)*RAD),Y)+1) for a,b in pairwise(g))
def compile_metric(points,*,has_s10,has_compiled_e5_endpoints,verified_domain=False):
    """One *field* only; source evidence is external. Guard contract not a complete S5 or gate."""
    import struct
    if type(has_s10)!=bool or type(has_compiled_e5_endpoints)!=bool or type(verified_domain)!=bool:raise ValueError('explicit evidence flags required')
    if not(has_compiled_e5_endpoints and verified_domain) or has_s10 or len(points)!=2:return None
    if any(type(x)!=int for p in points for x in p) or any(len(p)!=2 for p in points):raise ValueError('E5 integer endpoint pair required')
    (x,y),(z,w)=points
    if (x,y)==(z,w) or not (0<y<=9000000 and 0<w<=9000000 and abs(x)<=18000000 and abs(z)<=18000000):return None
    n=raw(points)
    if not (4<=n<=812459) or abs(z-x)>373771 or abs(w-y)>158907:return None
    return struct.pack('<I',n)
